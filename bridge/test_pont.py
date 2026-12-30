import argparse
import asyncio
import json
import struct
import unittest
from unittest.mock import AsyncMock, patch

import electrum_bxl as bxl
import pont

A = b"\x76\xa9\x14" + bytes(range(20)) + b"\x88\xac"
B = b"\0\x14" + b"b" * 20
C = b"\xa9\x14" + b"c" * 20 + b"\x87"
ADDR = bxl.address(A, "main")["address"]
COIN = pont.COIN
NULL = (bytes(32), 0xffffffff)


def compact(data):
    return bxl.varint(len(data)) + data


def transaction(prev, outputs, tag=0, witness=None):
    txin = prev[0] + struct.pack("<I", prev[1]) + compact(bytes([tag]) if prev == NULL else b"")
    txin += struct.pack("<I", 0xfffffffd if prev != NULL else 0xffffffff)
    txout = bxl.varint(len(outputs)) + b"".join(struct.pack("<Q", value) + compact(script)
                                              for value, script in outputs)
    stacks = b"" if witness is None else bxl.varint(len(witness)) + b"".join(map(compact, witness))
    raw = struct.pack("<I", 2) + (b"\x00\x01" if witness is not None else b"")
    return pont.parse_tx(raw + b"\x01" + txin + txout + stacks + struct.pack("<I", tag))


def block(ix, txs, stamp=None, version=0x20000000, bits=0x1d00ffff):
    hashes = [tx["id"] for tx in txs]
    while len(hashes) > 1:
        if len(hashes) % 2:
            hashes.append(hashes[-1])
        hashes = [bxl.dsha(hashes[i] + hashes[i + 1]) for i in range(0, len(hashes), 2)]
    prev = ix.blocks[-1][0] if ix.blocks else bytes(32)
    height = len(ix.blocks)
    header = (struct.pack("<I", version) + prev + hashes[0]
              + struct.pack("<III", 100 + 60 * height if stamp is None else stamp, bits, height))
    ix.add_block(header, txs)
    return bxl.rhex(bxl.dsha(header))


def server():
    return pont.Server(argparse.Namespace(network="main", rpc_auth=None, pending=None, max_clients=2))


def fixture(ix):
    genesis = transaction(NULL, [(50 * COIN, b"\x6a")])
    coin1 = transaction(NULL, [(25 * COIN, A), (25 * COIN, B)], 1)
    first = transaction((coin1["id"], 0), [(25 * COIN - 200, A)])
    second = transaction((coin1["id"], 1), [(25 * COIN - 900, B)], witness=[b"sig", b"key"])
    coin2 = transaction(NULL, [(50 * COIN + 1100, A), (0, b"\x6a\x01f")], 2)
    for txs in ([genesis], [coin1], [coin2, first, second]):
        block(ix, txs)
    return genesis, coin1, coin2, first, second


class ChainTests(unittest.TestCase):
    def setUp(self):
        self.ix = pont.Index()
        self.core = pont.Core(self.ix)
        self.genesis, self.coin1, self.coin2, self.first, self.second = fixture(self.ix)
        self.tip = self.core.getbestblockhash()

    def get(self, path, query=""):
        return pont.rest(self.ix, "GET", path, query)

    def test_blocks_and_genesis(self):
        for height in range(3):
            block_id = self.core.getblockhash(height)
            raw = self.get(f"/api/block/{block_id}/raw")
            self.assertEqual(self.core.getblock(block_id, 0), raw.hex())
            self.assertEqual(bxl.rhex(bxl.dsha(raw[:80])), block_id)
            self.assertEqual(self.core.getblockheader(block_id, False), raw[:80].hex())
            self.assertEqual(self.get(f"/block-height/{height}"), block_id)
        block_id = self.core.getblockhash(0)
        txid = bxl.rhex(self.genesis["id"])
        self.assertEqual(self.get(f"/block/{block_id}/txid/0"), txid)
        self.assertEqual(self.get(f"/tx/{txid}")["vout"][0]["scriptpubkey_type"], "op_return")
        self.assertEqual(self.core.getblock(block_id, 2)["tx"][0]["txid"], txid)
        self.assertIsNone(self.core.gettxout(txid, 0))
        self.assertEqual(self.core.gettxoutsetinfo("none", 0)["total_amount"], 0)
        self.assertEqual(self.get("/blocks/tip/height"), "2")
        self.assertEqual(self.get("/blocks/tip/hash"), self.tip)
        self.assertEqual(self.core.getnetworkhashps(2), (2 * 2**32) / 120)

    def test_published_genesis(self):
        version = 0x20000000
        root = bytes.fromhex("0fd032f1886ecde96b8445b13c091f4dc1a1dab9a24440c285abd165aba6f858")[::-1]
        header = struct.pack("<I", version) + bytes(32) + root + struct.pack("<III", 1797938362, 0x1d00ffff, 2161818382)
        ix = pont.Index()
        ix.blocks = [(bxl.dsha(header), header, [])]
        ix.ensure_genesis()
        self.assertEqual(ix.headers[0]["id"], "00000000bc5af3eaeb3645bd8112dfcd58c3b6ef57817a5adf18a9829cdd267e")
        self.assertEqual(ix.blocks[0][2][0]["id"], root)
        ix.reset()
        self.assertEqual(ix.utxos, [0])

    def test_esplora_transaction_and_merkle(self):
        txid = bxl.rhex(self.second["id"])
        tx = self.get(f"/tx/{txid}")
        self.assertEqual(tx["vin"][0]["witness"], ["736967", "6b6579"])
        self.assertEqual(tx["vin"][0]["prevout"]["value"], 25 * COIN)
        self.assertEqual((tx["fee"], tx["sigops"]), (900, 1))
        self.assertEqual(tx["status"], {"confirmed": True, "block_height": 2, "block_hash": self.tip, "block_time": 220})
        proof = self.get(f"/tx/{txid}/merkle-proof")
        self.assertEqual((proof["block_height"], proof["pos"]), (2, 2))
        root, pos = self.second["id"], proof["pos"]
        for sibling in proof["merkle"]:
            other = bytes.fromhex(sibling)[::-1]
            root = bxl.dsha(other + root if pos & 1 else root + other)
            pos >>= 1
        self.assertEqual(bxl.rhex(root), self.get(f"/block/{self.tip}")["merkle_root"])
        self.assertEqual(len(self.get(f"/internal/block/{self.tip}/txs")), 3)
        single = self.core.getrawtransaction(txid, True, self.tip)
        self.assertNotEqual(single["hash"], single["txid"])
        self.assertEqual(self.core.getblock(self.tip, 2)["tx"][2]["fee"], 900 / COIN)

    def test_block_stats(self):
        st = self.core.getblockstats(self.tip)
        rates = [200 * 4 // pont.decoded(self.first["raw"])["weight"],
                 900 * 4 // pont.decoded(self.second["raw"])["weight"]]
        self.assertEqual(st["feerate_percentiles"], [rates[0]] * 3 + [rates[1]] * 2)
        self.assertEqual((st["txs"], st["ins"], st["outs"], st["totalfee"], st["medianfee"]),
                         (3, 2, 4, 1100, 550))
        self.assertEqual((st["utxo_increase"], st["utxo_increase_actual"]), (2, 1))
        self.assertEqual(st["utxo_size_inc"], 2 * 75 + 3 - 25)
        self.assertEqual(st["utxo_size_inc_actual"], 75)
        self.assertEqual(st["swtotal_size"], len(self.second["raw"]))
        self.assertEqual(st["total_out"], 50 * COIN - 1100)
        self.assertEqual(self.core.getblockstats(2, ["subsidy"]), {"subsidy": 50 * COIN})
        self.assertEqual(self.core.gettxoutsetinfo("none", 1)["txouts"], 2)
        self.assertEqual(self.core.gettxoutsetinfo("none", 2)["txouts"], 3)
        coins = self.core.gettxoutsetinfo("none", 2)
        self.assertEqual(coins["total_amount"], 100)
        self.assertEqual(coins["block_info"]["prevout_spent"], 50)
        self.assertEqual(coins["block_info"]["unspendable"], 0)
        self.assertEqual(pont.scheduled_supply(10000), (50 * 9999 + 25) * COIN)
        self.assertEqual(pont.subsidy(pont.HALVING), 25 * COIN // 2)

    def test_multi_pow(self):
        self.assertTrue(pont.sha_block(10099, 0x20000200))
        self.assertFalse(pont.sha_block(10100, 0x20000200))
        self.assertTrue(pont.sha_block(10100, 0x20000000))
        with patch.object(pont, "sha_block", side_effect=lambda h, v: v & 0x0f00 == 0):
            sha_hash = block(self.ix, [transaction(NULL, [(50 * COIN, A)], 3)], bits=0x1c00ffff)
            cpu_hash = block(self.ix, [transaction(NULL, [(50 * COIN, A)], 4)], version=0x20000200)
        self.assertEqual(self.core.getblock(cpu_hash)["difficulty"], 1)
        self.assertEqual(self.core.getblock(sha_hash)["difficulty"], 256)
        self.assertEqual(self.core.getblockchaininfo()["difficulty"], 256)
        self.assertEqual(self.core.getnetworkhashps(2), (256 * 2**32) / 120)

    def test_pending_chain_and_reorg(self):
        parent = transaction((self.first["id"], 0), [(25 * COIN - 500, A)])
        child = transaction((parent["id"], 0), [(25 * COIN - 1000, B)])
        with patch.object(pont.time, "time", return_value=12345):
            for tx in (child, parent):
                self.ix.mempool[tx["id"]] = tx
        parent_id, child_id = map(bxl.rhex, (parent["id"], child["id"]))
        first_id = bxl.rhex(self.first["id"])
        coin1_id = bxl.rhex(self.coin1["id"])
        self.assertEqual(self.core.getmempoolancestors(child_id), [parent_id])
        entries = self.core.getrawmempool(True)
        self.assertEqual(entries[parent_id]["descendantcount"], 2)
        self.assertEqual(entries[child_id]["fees"]["ancestor"], 800 / COIN)
        self.assertEqual(entries[parent_id]["time"], 12345)
        self.assertEqual(self.get(f"/tx/{first_id}/outspends")[0],
                         {"spent": True, "vin": 0, "txid": parent_id, "status": {"confirmed": False}})
        self.assertTrue(self.get(f"/tx/{coin1_id}/outspend/0")["status"]["confirmed"])
        self.assertIsNone(self.core.gettxout(first_id, 0))
        self.assertIsNotNone(self.core.gettxout(first_id, 0, False))
        self.ix.cut(2)
        self.assertEqual(self.core.getblock(self.tip)["confirmations"], -1)
        self.assertEqual(self.core.getchaintips()[0], {"hash": self.tip, "height": 2,
                                                     "status": "valid-fork", "branchlen": 1})
        self.assertEqual(self.get(f"/block/{self.tip}/status"), {"in_best_chain": False})
        self.assertFalse(self.core.getrawtransaction(first_id, True, self.tip)["in_active_chain"])
        self.assertEqual(self.ix.spent_by, {})
        self.assertFalse(self.get(f"/tx/{coin1_id}/outspend/0")["status"]["confirmed"])
        self.assertCountEqual(self.core.getrawmempool(), [parent_id, child_id, first_id, bxl.rhex(self.second["id"])])
        self.assertEqual(self.core.gettxoutsetinfo()["total_amount"], 50)
        alternative = transaction((self.coin1["id"], 0), [(25 * COIN - 500, B)])
        block(self.ix, [transaction(NULL, [(50 * COIN + 500, A)], 7), alternative])
        self.assertEqual(self.get(f"/tx/{coin1_id}/outspend/0")["txid"], bxl.rhex(alternative["id"]))
        self.assertNotIn(child_id, self.core.getrawmempool())
        self.ix.reset()
        self.assertEqual(self.ix.spent_by[self.coin1["id"], 0], (alternative["id"], 0))

    def test_pagination_and_batches(self):
        for h in range(3, 31):
            block(self.ix, [transaction(NULL, [(50 * COIN, A)], h)])
        path = f"/address/{ADDR}/txs"
        first_page = self.get(path)
        next_page = self.get(path + "/chain/" + first_page[-1]["txid"])
        self.assertEqual(len(first_page), 25)
        self.assertEqual(len(next_page), 6)
        self.assertEqual(first_page[0]["status"]["block_height"], 30)
        self.assertEqual(self.get(f"/address/{ADDR}")["chain_stats"]["tx_count"], 31)
        self.assertEqual(sum(row["value"] for row in self.get(path + "/summary")),
                         sum(row["value"] for row in self.get(f"/address/{ADDR}/utxo")))
        sh = bxl.sha(A).hex()
        self.assertEqual(self.get(f"/scripthash/{sh}/txs"), first_page)
        self.assertEqual(self.get(f"/address-prefix/{ADDR[:8]}"), [ADDR])
        ids = [row["txid"] for row in first_page[:2]]
        posted = pont.rest(self.ix, "POST", "/internal/txs", body=json.dumps(ids).encode())
        self.assertEqual([row["txid"] for row in posted], ids)
        prev = bxl.rhex(self.coin1["id"])
        batch = pont.rest(self.ix, "POST", "/internal/txs/outspends/by-outpoint",
                          body=json.dumps([f"{prev}:0", f"{prev}:1"]).encode())
        self.assertEqual(batch, self.get(f"/tx/{prev}/outspends"))

    def test_mempool_page_and_cursor(self):
        txs = []
        coinbase = transaction(NULL, [(50 * COIN // 51, A)] * 51, 3)
        block(self.ix, [coinbase])
        for n in range(51):
            tx = transaction((coinbase["id"], n), [(50 * COIN // 51 - 10_000, B)])
            self.ix.mempool[tx["id"]] = tx
            txs.append(bxl.rhex(tx["id"]))
        mempool = self.get(f"/address/{ADDR}/txs/mempool")
        self.assertEqual(len(mempool), 50)
        self.assertEqual(self.get("/mempool")["count"], 51)
        self.assertEqual(self.get("/mempool/recent")[0]["txid"], txs[-1])
        page = self.get("/internal/mempool/txs", "max_txs=2")
        cursor = page[-1]["txid"]
        self.ix.mempool.pop(bytes.fromhex(cursor)[::-1])
        rest = self.get(f"/internal/mempool/txs/{cursor}", "max_txs=2")
        self.assertEqual([tx["txid"] for tx in rest], sorted(txs)[2:4])
        posted = pont.rest(self.ix, "POST", "/internal/mempool/txs", body=json.dumps([txs[-1]]).encode())
        self.assertEqual(posted[0]["txid"], txs[-1])

    def test_address_validation(self):
        for script in (A, B, C, b"\x51\x20" + bytes(range(32)), b"\x60\x02xy"):
            addr = pont.script_address(script)
            self.assertEqual(pont.address_script(addr), script)
            self.assertTrue(self.core.validateaddress(addr)["isvalid"])
            self.assertFalse(self.core.validateaddress(addr[:-1] + ("x" if addr[-1] != "x" else "y"))["isvalid"])
            if addr.startswith("bxl1"):
                self.assertEqual(pont.address_script(addr.upper()), script)
                self.assertFalse(self.core.validateaddress("B" + addr[1:])["isvalid"])
        self.assertFalse(self.core.validateaddress(bxl.base58(0, A[3:23]))["isvalid"])


class Writer:
    def __init__(self):
        self.data = bytearray()
        self.closed = False

    def write(self, data):
        self.data.extend(data)

    async def drain(self):
        pass

    def close(self):
        self.closed = True


class HTTPTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.server = server()
        fixture(self.server.index)

    async def exchange(self, raw, ready=True):
        if ready:
            self.server.ready.set()
        reader = asyncio.StreamReader(limit=pont.HEADER_LIMIT)
        reader.feed_data(raw)
        reader.feed_eof()
        writer = Writer()
        self.server.connections = 1
        await self.server.connection(reader, writer)
        self.assertTrue(writer.closed)
        self.assertEqual(self.server.connections, 0)
        return bytes(writer.data)

    @staticmethod
    def request(method="GET", path="/blocks/tip/height", data=None):
        headers = f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic dTpw\r\n"
        if data is not None:
            headers += f"Content-Length: {len(data)}\r\n"
        return (headers + "\r\n").encode() + (data or b"")

    async def test_keepalive_and_initial_sync(self):
        self.assertIn(b"503 Service Unavailable", await self.exchange(self.request(), ready=False))
        result = await self.exchange(self.request() + self.request(path="/notfound"))
        self.assertIn(b"200 OK", result)
        self.assertIn(b"\r\n\r\n2HTTP/1.1 404", result)
        self.assertTrue(result.endswith(b"Not found"))
        self.assertIn(b"400 Bad Request", await self.exchange(self.request(path="/address/nope")))

    async def test_bad_requests(self):
        for raw, status in (
            (b"garbage\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\n\r\n", 400),
            (b"GET /%xy HTTP/1.1\r\nHost: h\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: -1\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 8388609\r\n\r\n", 413),
            (b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 20\r\n\r\n{}", 400),
            (b"GET / HTTP/1.1\r\nHost: h\r\nX: " + b"x" * pont.HEADER_LIMIT + b"\r\n\r\n", 431),
        ):
            with self.subTest(status=status, prefix=raw[:64]):
                self.assertTrue((await self.exchange(raw)).startswith(f"HTTP/1.1 {status}".encode()))
        for binding in ("0.0.0.0:3390", "192.168.1.1:3390", "[::]:3390"):
            with self.assertRaises(argparse.ArgumentTypeError):
                pont.loopback(binding)
        self.assertEqual(pont.loopback("[::1]:3390"), ("::1", 3390))

    async def test_connection_limit(self):
        self.server.connections = self.server.args.max_clients
        writer = Writer()
        self.server.accept(asyncio.StreamReader(), writer)
        self.assertTrue(writer.closed)
        self.assertIn(b"503 Service Unavailable", writer.data)

    async def test_rpc_single_batch_and_errors(self):
        data = [{"id": 1, "method": "getblockcount"},
                {"id": "tip", "method": "getblockhash", "params": {"height": 2}},
                {"id": 3, "method": "getblockhash", "params": [12]},
                {"id": 4, "method": "badmethod"},
                {"id": 5, "method": "getrawtransaction", "params": ["zzz"]}]
        raw = await self.exchange(self.request("POST", "/", json.dumps(data).encode()))
        replies = json.loads(raw.partition(b"\r\n\r\n")[2])
        self.assertEqual(replies[0]["result"], 2)
        self.assertEqual(replies[1]["result"], self.server.core.getbestblockhash())
        self.assertEqual([r["error"]["code"] for r in replies[2:]], [-8, -32601, -8])
        body = b'{"jsonrpc":"2.0","id":9,"method":"getblockcount"}'
        chunk = f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n"
        raw = await self.exchange(b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n" + chunk)
        self.assertEqual(json.loads(raw.partition(b"\r\n\r\n")[2]), {"jsonrpc": "2.0", "id": 9, "result": 2})
        raw = await self.exchange(self.request("POST", "/", b"not-json"))
        self.assertEqual(json.loads(raw.partition(b"\r\n\r\n")[2])["error"]["code"], -32700)

    async def test_broadcast_mock(self):
        self.server.ready.set()
        coin = self.server.index.blocks[2][2][1]
        tx = transaction((coin["id"], 0), [(25 * COIN - 1000, B)])
        txid = bxl.rhex(tx["id"])
        self.server.rpc = AsyncMock(return_value=txid)
        raw = tx["raw"].hex()
        self.assertEqual(await self.server.handle("POST", "/tx", raw.encode()), (200, txid))
        self.server.rpc.assert_awaited_once_with("sendrawtransaction", [raw])
        self.assertIn(txid, self.server.core.getrawmempool())
        payload = json.dumps({"method": "sendrawtransaction", "params": [raw], "id": 1}).encode()
        status, reply = await self.server.handle("POST", "/", payload)
        self.assertEqual((status, reply["result"]), (200, txid))


if __name__ == "__main__":
    unittest.main()
