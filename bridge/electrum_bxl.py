#!/usr/bin/env python3
"""Serveur Electrum pour BXL (protocole 1.4) : TCP, TLS et WebSocket chiffré (WSS).

Il lit les blocs du nœud par le protocole P2P et diffuse par son RPC : le nœud n'est pas modifié.
Index en mémoire, reconstruit à chaque démarrage. Sans dépendances.

  python3 electrum_bxl.py --p2p 127.0.0.1:39735 --rpc 127.0.0.1:39736 --pending attente.json \\
      --listen-tls 0.0.0.0:50002 --listen-wss 0.0.0.0:50004 --cert cert.pem --key key.pem
"""
import argparse, asyncio, base64, hashlib, json, os, ssl, struct, time, urllib.request

MAGIC = {"main": "b37ae15d", "testnet": "e64b92c8", "regtest": "d93c71a2",
         "btc-regtest": "fabfb5da"}  # Bitcoin : pour les essais seulement
WITNESS = 0x40000000
MAX_HEADERS = 2016
MAX_MESSAGE = 1_000_000
MAX_BATCH = 1000
BATCH = 128  # MAX_BLOCKS_SERVED du nœud : au-delà, les blocs en trop ne sont jamais envoyés


def sha(b): return hashlib.sha256(b).digest()
def dsha(b): return sha(sha(b))
def rhex(b): return b[::-1].hex()


def varint(n):
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xffffffff: return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


class Reader:
    def __init__(self, b): self.b, self.i = b, 0
    def take(self, n):
        v = self.b[self.i:self.i + n]
        if len(v) != n: raise ValueError("données tronquées")
        self.i += n
        return v
    def num(self, n): return int.from_bytes(self.take(n), "little")
    def var(self):
        n = self.num(1)
        return n if n < 0xfd else self.num({0xfd: 2, 0xfe: 4, 0xff: 8}[n])


def read_tx(r):
    start = r.i
    version = r.take(4)
    segwit = r.b[r.i] == 0
    if segwit: r.take(2)
    body = r.i
    ins = []
    for _ in range(r.var()):
        prev = (r.take(32), r.num(4))
        r.take(r.var()); r.take(4)
        ins.append(prev)
    outs = []
    for _ in range(r.var()):
        value = r.num(8)
        outs.append((value, sha(r.take(r.var()))[::-1].hex()))
    end = r.i
    if segwit:
        for _ in ins:
            for _ in range(r.var()): r.take(r.var())
    lock = r.take(4)
    txid = dsha(version + r.b[body:end] + lock)
    return {"id": txid, "raw": r.b[start:r.i], "in": ins, "out": outs}


def script_type(s):
    if len(s) == 25 and s[:3] == b"\x76\xa9\x14" and s[23:] == b"\x88\xac": return "pubkeyhash"
    if len(s) == 23 and s[:2] == b"\xa9\x14" and s[22] == 0x87: return "scripthash"
    if len(s) == 22 and s[:2] == b"\0\x14": return "witness_v0_keyhash"
    if len(s) == 34 and s[:2] == b"\0\x20": return "witness_v0_scripthash"
    if len(s) in (35, 67) and s[0] == len(s) - 2 and s[-1] == 0xac: return "pubkey"
    if s[:1] == b"\x6a": return "nulldata"
    return "nonstandard"


PREFIX = {"main": (53, 73, "bxl")}  # P2PKH, P2SH, bech32 : seul le vrai réseau donne les adresses


def base58(version, h):
    b = bytes([version]) + h
    b += dsha(b)[:4]
    n, text = int.from_bytes(b, "big"), ""
    while n:
        n, i = divmod(n, 58)
        text = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[i] + text
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + text


def bech32(hrp, program):
    """Adresse SegWit version 0 (BIP173)."""
    n, size = int.from_bytes(program, "big"), len(program) * 8
    n, size = n << -size % 5, size + -size % 5
    data = [0] + [n >> i & 31 for i in range(size - 5, -1, -5)]
    check = 1
    for v in [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data + [0] * 6:
        top = check >> 25
        check = (check & 0x1ffffff) << 5 ^ v
        for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            if top >> i & 1: check ^= g
    data += [(check ^ 1) >> 5 * i & 31 for i in range(5, -1, -1)]
    return hrp + "1" + "".join("qpzry9x8gf2tvdw0s3jn54khce6mua7l"[d] for d in data)


def address(s, network):
    """Adresse d'un script, ou rien. Stack Wallet reconnaît ses paiements avec elle."""
    kind = script_type(s)
    if network not in PREFIX: return {}
    pkh, p2sh, hrp = PREFIX[network]
    if kind == "pubkeyhash": return {"address": base58(pkh, s[3:23])}
    if kind == "scripthash": return {"address": base58(p2sh, s[2:22])}
    if kind.startswith("witness_v0"): return {"address": bech32(hrp, s[2:])}
    return {}


def details(raw, network="main"):
    """Transaction décodée, avec les champs de Bitcoin Core (sans `asm`, laissé vide)."""
    r = Reader(raw)
    version = int.from_bytes(r.take(4), "little", signed=True)
    segwit = raw[4] == 0
    if segwit: r.take(2)
    start, ins, outs = r.i, [], []
    for _ in range(r.var()):
        prev, n, script = r.take(32), r.num(4), r.take(r.var())
        one = {"coinbase": script.hex()} if prev == bytes(32) and n == 0xffffffff else \
            {"txid": rhex(prev), "vout": n, "scriptSig": {"asm": "", "hex": script.hex()}}
        ins.append(one | {"sequence": r.num(4)})
    for n in range(r.var()):
        value, script = r.num(8), r.take(r.var())
        outs.append({"value": value / 1e8, "n": n,
                     "scriptPubKey": {"asm": "", "hex": script.hex(), "type": script_type(script)} | address(script, network)})
    base = r.i - start + 8
    if segwit:
        for one in ins:
            stack = [r.take(r.var()).hex() for _ in range(r.var())]
            if stack: one["txinwitness"] = stack
    return {"hash": rhex(dsha(raw)), "version": version, "size": len(raw), "vsize": (3 * base + len(raw) + 3) // 4,
            "locktime": r.num(4), "vin": ins, "vout": outs, "hex": raw.hex()}


class Index:
    def __init__(self):
        self.blocks = []  # (hash, en-tête, transactions)
        self.mempool = {}
        self.reset()

    def reset(self):
        self.txs, self.out, self.spent, self.hist, self.coins = {}, {}, set(), {}, {}
        for height, (_, _, txs) in enumerate(self.blocks):
            self.apply(height, txs)

    def apply(self, height, txs):
        for t in txs:
            tid = t["id"]
            self.txs[tid] = (height, t)
            touched = set()
            for prev in t["in"]:
                if prev in self.out:
                    touched.add(self.out[prev][1])
                    self.spent.add(prev)
                    self.coins[self.out[prev][1]].pop(prev, None)
            for n, (value, sh) in enumerate(t["out"]):
                self.out[(tid, n)] = (value, sh, height)
                self.coins.setdefault(sh, {})[(tid, n)] = (value, height)
                touched.add(sh)
            for sh in touched:
                self.hist.setdefault(sh, []).append((height, tid))

    def add_block(self, header, txs):
        self.blocks.append((dsha(header), header, txs))
        self.apply(len(self.blocks) - 1, txs)
        for t in txs:
            self.mempool.pop(t["id"], None)
        # Retire les transactions en attente qui dépensent ce que la chaîne a déjà dépensé.
        for tid, t in list(self.mempool.items()):
            if any(p in self.spent for p in t["in"]):
                del self.mempool[tid]

    def cut(self, height):
        """Retire les blocs à partir de `height`. Leurs transactions redeviennent en attente."""
        gone = [t for _, _, txs in self.blocks[height:] for t in txs[1:]]
        del self.blocks[height:]
        self.reset()
        self.mempool = {t["id"]: t for t in gone} | self.mempool

    def pending(self, sh):
        """Transactions en attente qui touchent ce script : (hauteur Electrum, txid, tx)."""
        found = []
        for tid, t in self.mempool.items():
            mine = any(v[1] == sh for v in t["out"])
            unconfirmed = False
            for prev in t["in"]:
                if prev[0] in self.mempool:
                    unconfirmed = True
                    mine |= self.mempool[prev[0]]["out"][prev[1]][1] == sh
                elif prev in self.out:
                    mine |= self.out[prev][1] == sh
            if mine:
                found.append((-1 if unconfirmed else 0, tid, t))
        return sorted(found, key=lambda x: (-x[0], x[1][::-1]))

    def history(self, sh):
        h = [{"height": n, "tx_hash": rhex(t)} for n, t in self.hist.get(sh, [])]
        return h + [{"height": n, "tx_hash": rhex(t)} for n, t, _ in self.pending(sh)]

    def unspent(self, sh):
        pending = self.pending(sh)
        used = {p for t in self.mempool.values() for p in t["in"]}
        res = [{"tx_hash": rhex(k[0]), "tx_pos": k[1], "value": v[0], "height": v[1]}
               for k, v in self.coins.get(sh, {}).items() if k not in used]
        for _, tid, t in pending:
            res += [{"tx_hash": rhex(tid), "tx_pos": n, "value": v, "height": 0}
                    for n, (v, s) in enumerate(t["out"]) if s == sh and (tid, n) not in used]
        return res

    def balance(self, sh):
        confirmed = sum(v[0] for v in self.coins.get(sh, {}).values())
        total = sum(u["value"] for u in self.unspent(sh))
        return {"confirmed": confirmed, "unconfirmed": total - confirmed}

    def status(self, sh):
        h = self.history(sh)
        if not h: return None
        return sha("".join(f"{e['tx_hash']}:{e['height']}:" for e in h).encode()).hex()


class Server:
    def __init__(self, args):
        self.args, self.index, self.clients = args, Index(), set()
        self.magic = bytes.fromhex(MAGIC[args.network])
        self.rpc_headers = {"Content-Type": "application/json"}
        if args.rpc_auth:
            self.rpc_headers["Authorization"] = "Basic " + base64.b64encode(args.rpc_auth.encode()).decode()
        self.peer = None
        self.ready = asyncio.Event()
        self.recheck = asyncio.Event()  # vérifier maintenant les transactions en attente

    # --- lien avec le nœud ---
    def send(self, command, payload=b""):
        self.peer.write(self.magic + command.encode().ljust(12, b"\0") +
                        struct.pack("<I", len(payload)) + dsha(payload)[:4] + payload)

    def ask_headers(self):
        if not self.index.blocks: return
        hashes = [b[0] for b in self.index.blocks]
        locator, step, i = [], 1, len(hashes) - 1
        while i > 0:
            locator.append(hashes[i])
            if len(locator) >= 10: step *= 2
            i -= step
        locator.append(hashes[0])
        self.send("getheaders", struct.pack("<i", 70016) + varint(len(locator)) + b"".join(locator) + bytes(32))

    async def rpc(self, method, params):
        def call():
            body = json.dumps({"id": 1, "method": method, "params": params}).encode()
            with urllib.request.urlopen(urllib.request.Request(f"http://{self.args.rpc}/", body, self.rpc_headers), timeout=30) as r:
                return json.load(r)
        answer = await asyncio.to_thread(call)
        if answer.get("error"): raise ValueError(answer["error"].get("message", "erreur du nœud"))
        return answer["result"]

    async def node_link(self):
        while True:
            try:
                await self.node_session()
            except (OSError, ValueError, asyncio.IncompleteReadError, asyncio.TimeoutError) as e:
                print("Lien avec le nœud perdu :", repr(e), flush=True)
                self.ready.clear()
                if self.peer: self.peer.close()
                await asyncio.sleep(5)

    async def node_session(self):
        host, port = self.args.p2p.rsplit(":", 1)
        reader, self.peer = await asyncio.open_connection(host, int(port))
        if not self.index.blocks:
            genesis = bytes.fromhex(await self.rpc("getblockhash", [0]))[::-1]
            self.genesis = genesis
        addr = bytes(8) + bytes(10) + b"\xff\xff" + bytes(4) + bytes(2)
        agent = b"/electrum-bdlxs:0.1/"
        self.send("version", struct.pack("<iQq", 70016, 0, int(time.time())) + addr + addr +
                  struct.pack("<Q", time.time_ns() % 2**64) + varint(len(agent)) + agent +
                  struct.pack("<i", 0) + b"\x01")
        wanted, got, more = [], {}, False
        last_ask = last_block = time.monotonic()
        read = None
        while True:
            read = read or asyncio.ensure_future(reader.readexactly(24))
            done, _ = await asyncio.wait({read}, timeout=10)
            if wanted and time.monotonic() - last_block > 120: raise ValueError("les blocs n'arrivent plus")
            if not wanted and time.monotonic() - last_ask > 30 and self.index.blocks:
                self.ask_headers(); last_ask = time.monotonic()
            if not done:
                if time.monotonic() - last_ask > 120: raise ValueError("le nœud ne répond plus")
                continue
            head = read.result(); read = None
            if head[:4] != self.magic: raise ValueError("mauvais réseau")
            command = head[4:16].rstrip(b"\0").decode()
            size = int.from_bytes(head[16:20], "little")
            if size > 4_000_100: raise ValueError("message trop gros")
            data = await asyncio.wait_for(reader.readexactly(size), 60)
            r = Reader(data)
            if command == "version":
                self.send("verack")
            elif command == "verack":
                if self.index.blocks:
                    self.ask_headers()
                else:  # le bloc 0 d'abord
                    self.send("getdata", varint(1) + struct.pack("<I", 2 | WITNESS) + self.genesis)
            elif command == "ping":
                self.send("pong", data)
            elif command == "getheaders":
                self.send("headers", b"\0")
            elif command == "headers":
                headers = []
                for _ in range(r.var()):
                    headers.append(r.take(80)); r.var()
                more = len(headers) == 2000
                known = {b[0]: n for n, b in enumerate(self.index.blocks)}
                headers = [h for h in headers if dsha(h) not in known]
                if headers and not wanted:
                    if headers[0][4:36] not in known: raise ValueError("branche inconnue")
                    wanted = [dsha(h) for h in headers]
                    last_block = time.monotonic()
                    got = {}
                    self.send("getdata", varint(len(wanted[:BATCH])) + b"".join(
                        struct.pack("<I", 2 | WITNESS) + h for h in wanted[:BATCH]))
                elif not headers and not wanted:
                    if not self.ready.is_set():
                        print("Synchronisé, hauteur", len(self.index.blocks) - 1, flush=True)
                        self.recheck.set()
                    self.ready.set()
            elif command == "block":
                last_block = time.monotonic()
                header = r.take(80)
                txs = [read_tx(r) for _ in range(r.var())]
                got[dsha(header)] = (header, txs)
                if not self.index.blocks and dsha(header) == self.genesis:
                    self.index.blocks = [(self.genesis, header, [])]  # sortie non dépensable
                    got.clear()
                    self.ask_headers()
                batch = wanted[:BATCH]
                if batch and all(h in got for h in batch):
                    known = {b[0]: n for n, b in enumerate(self.index.blocks)}
                    fork = known[got[batch[0]][0][4:36]]
                    if fork + 1 < len(self.index.blocks):  # réorganisation
                        self.index.cut(fork + 1)
                    for h in batch:
                        self.index.add_block(*got.pop(h))
                    wanted = wanted[BATCH:]
                    if wanted:
                        self.send("getdata", varint(len(wanted[:BATCH])) + b"".join(
                            struct.pack("<I", 2 | WITNESS) + h for h in wanted[:BATCH]))
                    else:
                        self.ask_headers(); last_ask = time.monotonic()
                        self.recheck.set()
                        await self.notify()
            elif command == "inv":
                ask = []
                for _ in range(r.var()):
                    kind, h = r.num(4), r.take(32)
                    if kind & ~WITNESS == 1 and h not in self.index.txs: ask.append(h)
                    elif kind & ~WITNESS == 2 and not wanted: self.ask_headers()
                if ask:
                    self.send("getdata", varint(len(ask)) + b"".join(struct.pack("<I", 1 | WITNESS) + h for h in ask))
            elif command == "tx":
                t = read_tx(r)
                self.index.mempool[t["id"]] = t
                self.save_pending()
                await self.notify()
            await self.peer.drain()

    # --- transactions en attente ---
    def save_pending(self):
        if not self.args.pending: return
        with open(self.args.pending + ".tmp", "w") as f:
            json.dump([t["raw"].hex() for t in self.index.mempool.values()], f)
        os.replace(self.args.pending + ".tmp", self.args.pending)

    def load_pending(self):
        try:
            with open(self.args.pending) as f:
                for raw in json.load(f):
                    t = read_tx(Reader(bytes.fromhex(raw)))
                    self.index.mempool[t["id"]] = t
        except FileNotFoundError: pass
        except (OSError, ValueError) as e: print("Liste des transactions en attente illisible :", repr(e), flush=True)

    async def pending_link(self):
        """Le nœud ne donne pas la liste de ses transactions en attente : on lui repropose celles que
        l'on connaît. Il répond qu'il les a, les reprend (après une réorganisation) ou les refuse."""
        while True:
            try: await asyncio.wait_for(self.recheck.wait(), 60)
            except asyncio.TimeoutError: pass
            self.recheck.clear()
            await self.ready.wait()
            known, changed = self.index.mempool, False
            for tid, t in list(known.items()):
                try: await self.rpc("sendrawtransaction", [t["raw"].hex()])
                except ValueError as e:
                    if "already" in str(e): continue
                    changed |= known.pop(tid, None) is not None
                except OSError: break  # nœud injoignable : on garde tout
            self.save_pending()
            if changed: await self.notify()

    # --- côté portefeuilles ---
    def tip(self):
        return {"height": len(self.index.blocks) - 1, "hex": self.header(len(self.index.blocks) - 1)}

    def header(self, height):
        if not 0 <= height < len(self.index.blocks): raise ValueError("hauteur hors chaîne")
        return self.index.blocks[height][1].hex()

    async def notify(self):
        for c in list(self.clients):
            try:
                if c.headers and c.tip != self.tip():
                    c.tip = self.tip()
                    c.push("blockchain.headers.subscribe", [c.tip])
                for sh, old in list(c.subs.items()):
                    new = self.index.status(sh)
                    if new != old:
                        c.subs[sh] = new
                        c.push("blockchain.scripthash.subscribe", [sh, new])
            except OSError:
                self.clients.discard(c)

    async def answer(self, c, method, p):
        ix = self.index
        if method == "server.version": return ["ElectrumBDLXS 0.1", "1.4"]
        if method == "server.ping": return None
        if method == "server.banner": return "BDLXS"
        if method == "server.donation_address": return ""
        if method == "server.peers.subscribe": return []
        if method == "server.features":
            return {"genesis_hash": rhex(ix.blocks[0][0]), "hash_function": "sha256",
                    "protocol_min": "1.4", "protocol_max": "1.4", "server_version": "ElectrumBDLXS 0.1",
                    "hosts": {}, "pruning": None}
        if method == "blockchain.headers.subscribe":
            c.headers, c.tip = True, self.tip()
            return c.tip
        if method == "blockchain.block.header": return self.header(int(p[0]))
        if method == "blockchain.block.headers":
            start, count = int(p[0]), min(int(p[1]), MAX_HEADERS)
            if start < 0 or count < 0: raise ValueError("paramètres invalides")
            hs = [self.header(n) for n in range(start, min(start + count, len(ix.blocks)))]
            return {"count": len(hs), "hex": "".join(hs), "max": MAX_HEADERS}
        if method == "blockchain.scripthash.get_balance": return ix.balance(p[0])
        if method == "blockchain.scripthash.get_history": return ix.history(p[0])
        if method == "blockchain.scripthash.get_mempool":
            return [e for e in ix.history(p[0]) if e["height"] <= 0]
        if method == "blockchain.scripthash.listunspent": return ix.unspent(p[0])
        if method == "blockchain.scripthash.subscribe":
            if len(c.subs) >= 1000: raise ValueError("trop d'abonnements")
            c.subs[p[0]] = ix.status(p[0])
            return c.subs[p[0]]
        if method == "blockchain.scripthash.unsubscribe": return c.subs.pop(p[0], False) is not False
        if method == "blockchain.transaction.get":
            tid = bytes.fromhex(p[0])[::-1]
            height, t = ix.txs.get(tid, (None, ix.mempool.get(tid)))
            if t is None: raise ValueError("transaction inconnue")
            if len(p) < 2 or not p[1]: return t["raw"].hex()
            res = {"txid": p[0], "confirmations": 0} | details(t["raw"], self.args.network)
            if height is not None:
                stamp = int.from_bytes(ix.blocks[height][1][68:72], "little")
                res.update(confirmations=len(ix.blocks) - height, height=height,
                           blockhash=rhex(ix.blocks[height][0]), blocktime=stamp, time=stamp)
            return res
        if method == "blockchain.transaction.get_merkle":
            tid, height = bytes.fromhex(p[0])[::-1], int(p[1])
            self.header(height)
            row = [t["id"] for t in ix.blocks[height][2]]
            pos, branch = row.index(tid), []
            i = pos
            while len(row) > 1:
                if len(row) % 2: row.append(row[-1])
                branch.append(rhex(row[i ^ 1]))
                row = [dsha(row[n] + row[n + 1]) for n in range(0, len(row), 2)]
                i //= 2
            return {"block_height": height, "merkle": branch, "pos": pos}
        if method == "blockchain.transaction.broadcast":
            t = read_tx(Reader(bytes.fromhex(p[0])))
            await self.rpc("sendrawtransaction", [p[0]])
            ix.mempool[t["id"]] = t
            self.save_pending()
            await self.notify()
            return rhex(t["id"])
        if method in ("blockchain.estimatefee", "blockchain.relayfee"):
            rate = (await self.rpc("getmempoolinfo", [])).get("minrate") or 0
            # minrate est en unités de base par millier d'octets virtuels ; Electrum attend des BXL.
            return max(rate, 1000) / 1e8
        if method == "mempool.get_fee_histogram": return []
        raise LookupError("méthode inconnue : " + method)

    async def client(self, reader, writer, ws=False):
        if len(self.clients) >= self.args.max_clients:
            writer.close(); return
        c = Client(writer, ws)
        self.clients.add(c)
        try:
            if ws: await asyncio.wait_for(ws_open(reader, writer), 20)
            while line := await asyncio.wait_for(ws_read(reader, writer) if ws else reader.readline(), 600):
                await self.ready.wait()
                request = json.loads(line)
                if isinstance(request, list) and not 0 < len(request) <= MAX_BATCH: break
                replies = []
                for q in request if isinstance(request, list) else [request]:
                    reply = {"jsonrpc": "2.0", "id": q.get("id")}
                    try:
                        reply["result"] = await self.answer(c, q["method"], q.get("params", []))
                    except LookupError as e:
                        reply["error"] = {"code": -32601, "message": str(e)}
                    except Exception as e:
                        reply["error"] = {"code": 1, "message": str(e)}
                    replies.append(reply)
                c.send(replies if isinstance(request, list) else replies[0])
                await asyncio.wait_for(writer.drain(), 30)
        except (OSError, EOFError, ValueError, AttributeError, RecursionError, asyncio.TimeoutError):
            pass
        finally:
            self.clients.discard(c)
            writer.close()

    async def run(self):
        a, servers, tls = self.args, [], None
        if a.listen_tls or a.listen_wss:
            tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            tls.load_cert_chain(a.cert, a.key)
        for listen, context, ws in ((a.listen, None, False), (a.listen_ws, None, True), (a.listen_tls, tls, False), (a.listen_wss, tls, True)):
            if not listen: continue
            host, port = listen.rsplit(":", 1)
            serve = lambda r, w, ws=ws: self.client(r, w, ws)
            servers.append(await asyncio.start_server(serve, host, int(port), limit=MAX_MESSAGE, ssl=context))
            print("Serveur Electrum sur", listen, ("WSS" if context else "WS") if ws else "TLS" if context else "TCP", flush=True)
        if a.pending: self.load_pending()
        await asyncio.gather(self.node_link(), self.pending_link())


async def ws_open(reader, writer):
    head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1").split("\r\n")
    fields = {k.strip().lower(): v.strip() for k, _, v in (h.partition(":") for h in head[1:])}
    key = fields.get("sec-websocket-key")
    if not head[0].startswith("GET ") or fields.get("upgrade", "").lower() != "websocket" or not key:
        raise ValueError("pas un WebSocket")
    accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    writer.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                  f"Sec-WebSocket-Accept: {accept}\r\n\r\n").encode())
    await writer.drain()


def ws_frame(kind, data):
    n = len(data)
    size = bytes([n]) if n < 126 else b"\x7e" + struct.pack(">H", n) if n < 65536 else b"\x7f" + struct.pack(">Q", n)
    return bytes([0x80 | kind]) + size + data


async def ws_read(reader, writer):
    """Prochain message d'un WebSocket ; vide quand le client ferme."""
    message = b""
    while True:
        a, b = await reader.readexactly(2)
        n = b & 127
        if n == 126: n = int.from_bytes(await reader.readexactly(2), "big")
        elif n == 127: n = int.from_bytes(await reader.readexactly(8), "big")
        if not b & 128 or len(message) + n > MAX_MESSAGE: raise ValueError("trame refusée")
        mask = await reader.readexactly(4)
        data = await reader.readexactly(n)
        data = (int.from_bytes(data, "big") ^ int.from_bytes((mask * (n // 4 + 1))[:n], "big")).to_bytes(n, "big")
        kind = a & 15
        if kind == 8: return b""
        if kind == 9:
            writer.write(ws_frame(10, data)); await writer.drain()
        elif kind in (0, 1, 2):
            message += data
            if a & 128:
                if message.strip(): return message
                message = b""


class Client:
    def __init__(self, writer, ws):
        self.writer, self.ws, self.subs, self.headers, self.tip = writer, ws, {}, False, None

    def send(self, message):
        data = json.dumps(message).encode()
        self.writer.write(ws_frame(1, data) if self.ws else data + b"\n")

    def push(self, method, params):
        if self.writer.transport.get_write_buffer_size() > MAX_MESSAGE: raise OSError("client trop lent")
        self.send({"jsonrpc": "2.0", "method": method, "params": params})


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("--network", choices=MAGIC, default="main")
    a.add_argument("--p2p", default="127.0.0.1:39735", help="adresse --listen du nœud")
    a.add_argument("--rpc", default="127.0.0.1:39736")
    a.add_argument("--rpc-auth", help="utilisateur:motdepasse, si le nœud en demande un")
    a.add_argument("--listen", default="127.0.0.1:50001", help="TCP sans chiffrement : à garder en local")
    a.add_argument("--listen-ws", help="WebSocket sans chiffrement : à garder en local, derrière un tunnel")
    a.add_argument("--listen-tls")
    a.add_argument("--listen-wss")
    a.add_argument("--cert")
    a.add_argument("--key")
    a.add_argument("--pending", help="fichier où garder les transactions en attente entre deux démarrages")
    a.add_argument("--max-clients", type=int, default=500)
    asyncio.run(Server(a.parse_args()).run())
