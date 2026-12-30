#!/usr/bin/env python3
"""Pont Esplora et JSON-RPC pour le backend mempool sur BXL."""
import argparse
import asyncio
from bisect import bisect_left
from collections import defaultdict, deque
from functools import cached_property, lru_cache
from http import HTTPStatus
import inspect
import ipaddress
from itertools import chain
import json
import logging
import math
import re
import struct
import time
from urllib.parse import parse_qs, unquote

import electrum_bxl as bxl

COIN = 100_000_000
HALVING = 2_102_400
BODY_LIMIT = 8 * 1024 * 1024
HEADER_LIMIT = 16 * 1024
MAX_BATCH = 1000
STALE_LIMIT = 144
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
HEX = re.compile(r"[0-9a-fA-F]+")
GENESIS_MESSAGE = (
    "Euronews 22/12/2026 L'Europe durcit le ton face à la Chine, "
    "mais est-elle prête à en payer le prix ?"
).encode()
STAT_KEYS = ("funded_txo_count", "funded_txo_sum", "spent_txo_count",
             "spent_txo_sum", "tx_count")
ESPLORA_TYPES = {
    "pubkeyhash": "p2pkh", "scripthash": "p2sh", "pubkey": "p2pk",
    "witness_v0_keyhash": "v0_p2wpkh", "witness_v0_scripthash": "v0_p2wsh",
    "witness_v1_taproot": "v1_p2tr", "witness_unknown": "unknown", "nulldata": "op_return",
}


class RPCError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class HTTPError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def unhex(value, size=None):
    if (not isinstance(value, str) or not HEX.fullmatch(value)
            or len(value) % 2 or (size is not None and len(value) != 2 * size)):
        raise ValueError("Invalid hex")
    return bytes.fromhex(value)


def hash_arg(value):
    try:
        return unhex(value, 32)[::-1]
    except ValueError as exc:
        raise RPCError(-8, "Invalid hash") from exc


def integer(value, low=0, high=0xffffffff):
    if type(value) is not int or not low <= value <= high:
        raise RPCError(-8, "Integer parameter out of range")
    return value


def boolean(value):
    if type(value) is not bool:
        raise RPCError(-3, "Expected boolean")
    return value


def subsidy(height):
    return (0 if height == 0 else 50 * COIN if height < 10_000
            else (25 * COIN) >> (height // HALVING))


def scheduled_supply(height):
    total = min(9999, height) * 50 * COIN
    start = 10_000
    while start <= height and (reward := subsidy(start)):
        end = min(height + 1, (start // HALVING + 1) * HALVING)
        total += (end - start) * reward
        start = end
    return total


def convert_bits(data, source, dest, pad=False):
    acc = bits = 0
    out = []
    for value in data:
        acc = (acc << source | value) & ((1 << (source + dest - 1)) - 1)
        bits += source
        while bits >= dest:
            bits -= dest
            out.append((acc >> bits) & ((1 << dest) - 1))
    if pad and bits:
        out.append((acc << (dest - bits)) & ((1 << dest) - 1))
    elif not pad and (bits >= source or (acc << (dest - bits)) & ((1 << dest) - 1)):
        raise ValueError("Invalid witness padding")
    return out


def polymod(hrp, data):
    check = 1
    for value in [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data:
        top = check >> 25
        check = (check & 0x1ffffff) << 5 ^ value
        for bit, generator in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            if top >> bit & 1:
                check ^= generator
    return check


def address_script(addr):
    pkh, p2sh, hrp = bxl.PREFIX["main"]
    if not isinstance(addr, str) or not 1 <= len(addr) <= 90:
        raise ValueError("Invalid address")
    if addr.lower().startswith(hrp + "1"):
        if (addr != addr.lower() and addr != addr.upper()) or len(addr) < len(hrp) + 8:
            raise ValueError("Invalid witness address")
        data = [BECH32.index(c) for c in addr.lower()[len(hrp) + 1:]]
        version = data[0]
        if version > 16 or polymod(hrp, data) != (1 if version == 0 else 0x2bc830a3):
            raise ValueError("Invalid witness checksum or version")
        program = bytes(convert_bits(data[1:-6], 5, 8))
        if not 2 <= len(program) <= 40 or (version == 0 and len(program) not in (20, 32)):
            raise ValueError("Invalid witness program")
        return bytes([0x50 + version if version else 0, len(program)]) + program
    number = 0
    for c in addr:
        number = number * 58 + BASE58.index(c)
    raw = bytes(len(addr) - len(addr.lstrip("1"))) + number.to_bytes((number.bit_length() + 7) // 8, "big")
    if len(raw) != 25 or bxl.dsha(raw[:-4])[:4] != raw[-4:]:
        raise ValueError("Invalid address checksum")
    if raw[0] == pkh:
        return b"\x76\xa9\x14" + raw[1:21] + b"\x88\xac"
    if raw[0] == p2sh:
        return b"\xa9\x14" + raw[1:21] + b"\x87"
    raise ValueError("Invalid address version")


def witness_version(script):
    if 4 <= len(script) <= 42 and script[1] == len(script) - 2:
        if script[0] == 0 and script[1] in (20, 32):
            return 0
        if 0x51 <= script[0] <= 0x60:
            return script[0] - 0x50
    return None


def script_address(script):
    addr = bxl.address(script, "main").get("address")
    version = witness_version(script)
    if addr is None and version:
        hrp = bxl.PREFIX["main"][2]
        data = [version] + convert_bits(script[2:], 8, 5, pad=True)
        check = polymod(hrp, data + [0] * 6) ^ 0x2bc830a3
        addr = hrp + "1" + "".join(BECH32[c] for c in data + [(check >> n) & 31 for n in range(25, -1, -5)])
    return addr


OP_NAMES = {
    0: "0", 0x4c: "OP_PUSHDATA1", 0x4d: "OP_PUSHDATA2", 0x4e: "OP_PUSHDATA4",
    0x4f: "-1", 0x61: "OP_NOP", 0x63: "OP_IF", 0x64: "OP_NOTIF", 0x67: "OP_ELSE",
    0x68: "OP_ENDIF", 0x69: "OP_VERIFY", 0x6a: "OP_RETURN", 0x75: "OP_DROP",
    0x76: "OP_DUP", 0x7c: "OP_SWAP", 0x82: "OP_SIZE", 0x87: "OP_EQUAL",
    0x88: "OP_EQUALVERIFY", 0xa6: "OP_RIPEMD160", 0xa8: "OP_SHA256",
    0xa9: "OP_HASH160", 0xaa: "OP_HASH256", 0xab: "OP_CODESEPARATOR",
    0xac: "OP_CHECKSIG", 0xad: "OP_CHECKSIGVERIFY", 0xae: "OP_CHECKMULTISIG",
    0xaf: "OP_CHECKMULTISIGVERIFY", 0xb1: "OP_CHECKLOCKTIMEVERIFY",
    0xb2: "OP_CHECKSEQUENCEVERIFY", 0xba: "OP_CHECKSIGADD",
} | {0x50 + i: str(i) for i in range(1, 17)}


def script_ops(script):
    r = bxl.Reader(script)
    while r.i < len(script):
        op = r.num(1)
        if 1 <= op <= 0x4e:
            size = op if op < 0x4c else r.num(1 << (op - 0x4c))
            yield op, r.take(size)
        else:
            yield op, None


def asm(script, electrs=False):
    parts = []
    try:
        for op, data in script_ops(script):
            name = OP_NAMES.get(op, f"OP_UNKNOWN{op:02x}")
            if electrs:
                if 1 <= op <= 75:
                    name = f"OP_PUSHBYTES_{op}"
                elif 0x51 <= op <= 0x60:
                    name = f"OP_PUSHNUM_{op - 0x50}"
                else:
                    name = {0: "OP_0", 0x4f: "OP_PUSHNUM_NEG1", 0xb1: "OP_CLTV", 0xb2: "OP_CSV"}.get(op, name)
            if electrs or data is None:
                parts.append(name)
            if data is not None:
                parts.append(data.hex())
    except ValueError:
        parts.append("[error]")
    return " ".join(parts)


def sigops(script, accurate=False):
    count, previous = 0, 0
    try:
        for op, _ in script_ops(script):
            if op in (0xac, 0xad, 0xba):
                count += 1
            if op in (0xae, 0xaf):
                count += previous - 0x50 if accurate and 0x51 <= previous <= 0x60 else 20
            previous = op
    except ValueError:
        pass
    return count


@lru_cache(maxsize=256)
def decoded(raw):
    tx = bxl.details(raw)
    base = 8 + len(bxl.varint(len(tx["vin"]))) + len(bxl.varint(len(tx["vout"])))
    for vin in tx["vin"]:
        script = bytes.fromhex(vin.get("coinbase", vin.get("scriptSig", {}).get("hex", "")))
        base += 40 + len(bxl.varint(len(script))) + len(script)
        if "scriptSig" in vin:
            vin["scriptSig"]["asm"] = asm(script)
    for out in tx["vout"]:
        info = out["scriptPubKey"]
        script = bytes.fromhex(info["hex"])
        base += 8 + len(bxl.varint(len(script))) + len(script)
        info["asm"] = asm(script)
        if addr := script_address(script):
            info["address"] = addr
        version = witness_version(script)
        if version:
            info["type"] = "witness_v1_taproot" if version == 1 and len(script) == 34 else "witness_unknown"
        elif not script:
            info["type"] = "nonstandard"
    return tx | {"weight": len(raw) + 3 * base}


def parse_tx(raw):
    try:
        r = bxl.Reader(raw)
        if len(raw) < 10 or (raw[4] == 0 and raw[5] != 1):
            raise ValueError
        tx = bxl.read_tx(r)
        if r.i != len(raw) or not tx["in"] or not tx["out"]:
            raise ValueError
        if raw[4] == 0 and not any("txinwitness" in vin for vin in bxl.details(raw)["vin"]):
            raise ValueError
        return tx
    except (ValueError, IndexError, OverflowError) as exc:
        raise RPCError(-22, "TX decode failed") from exc


def target(bits):
    exponent, mantissa = bits >> 24, bits & 0x7fffff
    return mantissa << (8 * (exponent - 3)) if exponent >= 3 else mantissa >> (8 * (3 - exponent))


def sha_block(height, version):
    return height < 10100 or version & 0x0f00 == 0


def median(values, midpoint=False):
    values = sorted(values)
    middle = len(values) // 2
    if not values:
        return 0
    if midpoint and not len(values) % 2:
        return (values[middle - 1] + values[middle]) // 2
    return values[middle]


def merkle_branch(leaves, pos):
    branch = []
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        branch.append(leaves[pos ^ 1])
        pos //= 2
        leaves = [bxl.dsha(leaves[i] + leaves[i + 1]) for i in range(0, len(leaves), 2)]
    return branch


def spendable(info):
    return info["type"] != "nulldata" and len(info["hex"]) <= 20_000


def hist_delta(tx, outputs):
    delta = defaultdict(lambda: [0, 0, 0, 0, 1])
    for value, sh in tx["out"]:
        delta[sh][0] += 1
        delta[sh][1] += value
    for prev in tx["in"]:
        if prev in outputs:
            value, sh, _ = outputs[prev]
            delta[sh][2] += 1
            delta[sh][3] += value
    return delta


def add_stats(stats, delta):
    for sh, values in delta.items():
        total = stats.setdefault(sh, [0] * len(STAT_KEYS))
        for i, value in enumerate(values):
            total[i] += value


class Pending(dict):
    def __init__(self, index):
        super().__init__()
        self.index, self.seen = index, {}

    def __setitem__(self, tid, tx):
        if tid not in self and tid not in self.index.txs:
            self.seen[tid] = (int(time.time()), max(self.index.height, 0))
            super().__setitem__(tid, tx)
            self.index.invalidate_pool()

    def __delitem__(self, tid):
        super().__delitem__(tid)
        del self.seen[tid]
        self.index.invalidate_pool()

    def pop(self, tid, default=None):
        if tid not in self:
            return default
        tx = self[tid]
        del self[tid]
        return tx


class Pool:
    def __init__(self, ix):
        self.txs, self.out, self.spent_by, self.fees = {}, {}, {}, {}
        self.parents, self.children = {}, defaultdict(set)
        self.stats, self.hist, self.coins, self.addresses = {}, defaultdict(list), defaultdict(dict), set()
        candidates = ix.mempool
        waiting = defaultdict(list)
        counts = {}
        ready = deque()
        for tid, tx in candidates.items():
            parents = {prev[0] for prev in tx["in"] if prev[0] in candidates}
            counts[tid] = len(parents)
            for parent in parents:
                waiting[parent].append(tid)
            if not parents:
                ready.append(tid)
        while ready:
            tid = ready.popleft()
            tx = candidates[tid]
            inputs = {}
            for prev in tx["in"]:
                coin = self.out.get(prev) or ix.out.get(prev)
                if (coin is None or prev in ix.spent or prev in self.spent_by
                        or prev not in self.coins.get(coin[1], {}) and prev not in ix.coins.get(coin[1], {})):
                    break
                inputs[prev] = coin
            else:
                fee = sum(v[0] for v in inputs.values()) - sum(v for v, _ in tx["out"])
                if fee < 0 or len(inputs) != len(tx["in"]):
                    continue
                self.add(tid, tx, inputs, fee)
                for child in waiting[tid]:
                    counts[child] -= 1
                    if counts[child] == 0:
                        ready.append(child)
        self.order = sorted(self.txs, key=bxl.rhex)
        self.ids = list(map(bxl.rhex, self.order))
        self.recent = sorted((tid for tid in reversed(candidates) if tid in self.txs),
                             key=lambda tid: candidates.seen[tid][0], reverse=True)
        positions = {tid: pos for pos, tid in enumerate(self.recent)}
        for history in self.hist.values():
            history.sort(key=positions.__getitem__)

    def add(self, tid, tx, inputs, fee):
        self.txs[tid], self.fees[tid] = tx, fee
        self.parents[tid] = {prev[0] for prev in inputs if prev[0] in self.txs}
        for parent in self.parents[tid]:
            self.children[parent].add(tid)
        for vin, prev in enumerate(tx["in"]):
            self.spent_by[prev] = (tid, vin)
            self.coins[inputs[prev][1]].pop(prev, None)
        for n, ((value, sh), out) in enumerate(zip(tx["out"], decoded(tx["raw"])["vout"])):
            self.out[tid, n] = (value, sh, None)
            info = out["scriptPubKey"]
            if spendable(info):
                self.coins[sh][tid, n] = (value, None)
            if "address" in info:
                self.addresses.add(info["address"])
        delta = hist_delta(tx, inputs)
        add_stats(self.stats, delta)
        for sh in delta:
            self.hist[sh].append(tid)

    @staticmethod
    def relatives(tid, graph):
        seen, todo = set(), [tid]
        while todo:
            current = todo.pop()
            if current not in seen:
                seen.add(current)
                todo.extend(graph.get(current, ()))
        return seen


class Index(bxl.Index):
    def __init__(self):
        self.genesis_tx = None
        self.stale = {}
        self.pool_sequence = 0
        super().__init__()
        self.mempool = Pending(self)

    @property
    def height(self):
        return len(self.blocks) - 1

    def invalidate_pool(self):
        self.pool_sequence += 1
        self.__dict__.pop("pool", None)
        self.__dict__.pop("address_list", None)

    @cached_property
    def pool(self):
        return Pool(self)

    @cached_property
    def address_list(self):
        return sorted(self.addresses | self.pool.addresses)

    def reset(self):
        self.heights, self.positions, self.spent_by, self.fees = {}, {}, {}, {}
        self.sizes, self.headers, self.utxos, self.stats = [], [], [], {}
        self.chain_bytes, self.block_stats_cache = [], {}
        self.coin_stats, self.unspendable = [], 0
        self.addresses = set()
        self.utxo_count = self.utxo_value = 0
        self.last_sha = self.chainwork = 0
        self.sha_work = 0.0
        self.invalidate_pool()
        super().reset()
        if self.blocks:
            self.ensure_genesis()

    def ensure_genesis(self):
        if not self.blocks or self.headers:
            return
        _, header, txs = self.blocks[0]
        if not txs:
            tx = self.genesis_tx
            if tx is None or tx["id"] != header[36:68]:
                script = b"\x04\xff\xff\x00\x1d\x01\x04\x4c" + bytes([len(GENESIS_MESSAGE)]) + GENESIS_MESSAGE
                raw = (b"\x01\x00\x00\x00\x01" + bytes(32) + b"\xff" * 4
                       + bxl.varint(len(script)) + script + b"\xff" * 4 + b"\x01"
                       + struct.pack("<Q", 50 * COIN) + b"\x01\x6a" + bytes(4))
                tx = parse_tx(raw)
            if tx["id"] != header[36:68]:
                raise ValueError("Coinbase du genesis inconnu")
            self.blocks[0] = (self.blocks[0][0], header, [tx])
        self.apply(0, self.blocks[0][2])

    def add_block(self, header, txs):
        self.ensure_genesis()
        super().add_block(header, txs)
        self.stale.pop(self.blocks[-1][0], None)
        self.invalidate_pool()

    def cut(self, height):
        pending = self.mempool
        for h in range(max(height, len(self.blocks) - STALE_LIMIT), len(self.blocks)):
            block_hash, header, txs = self.blocks[h]
            core = self.core_header(h) | {"confirmations": -1}
            core.pop("nextblockhash", None)
            fees = {tx["id"]: self.fees[tx["id"]] for tx in txs}
            self.stale[block_hash] = (core, self.sizes[h], header, txs, fees)
        while len(self.stale) > STALE_LIMIT:
            del self.stale[next(iter(self.stale))]
        super().cut(height)
        requeued = self.mempool
        self.mempool = pending
        for tid, tx in requeued.items():
            pending[tid] = tx
        self.invalidate_pool()

    def apply(self, height, txs):
        block_hash, header, _ = self.blocks[height]
        if height == 0 and not txs:
            self.ensure_genesis()
            return
        spent_value = coinbase_value = other_value = burned = genesis_value = 0
        size = 80 + len(bxl.varint(len(txs)))
        weight = size * 4
        for pos, tx in enumerate(txs):
            tid = tx["id"]
            self.positions[tid] = pos
            details = decoded(tx["raw"])
            size += details["size"]
            weight += details["weight"]
            self.fees[tid] = 0
            if not height:
                self.txs[tid] = (height, tx)
                genesis_value += sum(v for v, _ in tx["out"])
                continue
            delta = hist_delta(tx, self.out)
            add_stats(self.stats, delta)
            value_in = 0
            for vin, prev in enumerate(tx["in"]):
                if prev in self.out:
                    value, sh, _ = self.out[prev]
                    if prev in self.coins[sh]:
                        self.utxo_count -= 1
                        self.utxo_value -= value
                    self.spent_by[prev] = tid, vin
                    value_in += value
            super().apply(height, [tx])
            coinbase = "coinbase" in details["vin"][0]
            spent_value += value_in
            if not coinbase:
                self.fees[tid] = value_in - sum(v for v, _ in tx["out"])
            for n, ((value, sh), out) in enumerate(zip(tx["out"], details["vout"])):
                info = out["scriptPubKey"]
                if spendable(info):
                    self.utxo_count += 1
                    self.utxo_value += value
                    if coinbase:
                        coinbase_value += value
                    else:
                        other_value += value
                else:
                    burned += value
                    self.coins[sh].pop((tid, n), None)
                if "address" in info:
                    self.addresses.add(info["address"])
        unclaimed = subsidy(height) + spent_value - coinbase_value - other_value - burned
        self.unspendable += genesis_value + burned + unclaimed
        self.coin_stats.append((self.unspendable, spent_value, other_value, coinbase_value,
                                genesis_value, burned, unclaimed))
        self.heights[block_hash] = height
        self.utxos.append(self.utxo_count)
        version, = struct.unpack_from("<i", header)
        stamp, bits, nonce = struct.unpack_from("<III", header, 68)
        threshold = target(bits)
        difficulty = target(0x1d00ffff) / threshold if threshold else 0
        if sha_block(height, version):
            self.last_sha = height
            if height:
                self.sha_work += difficulty * 2**32
        if threshold:
            self.chainwork += (1 << 256) // (threshold + 1)
        mtp = median([h["timestamp"] for h in self.headers[-10:]] + [stamp])
        self.headers.append({
            "height": height, "id": bxl.rhex(block_hash), "version": version,
            "timestamp": stamp, "bits": bits, "nonce": nonce, "difficulty": difficulty,
            "merkle_root": bxl.rhex(header[36:68]), "mediantime": mtp,
            "previousblockhash": bxl.rhex(header[4:36]), "sha_work": self.sha_work,
            "chainwork": f"{self.chainwork:064x}",
        })
        self.sizes.append((size, weight))
        self.chain_bytes.append(size + (self.chain_bytes[-1] if self.chain_bytes else 0))

    def stats_at(self, height):
        if height not in self.block_stats_cache:
            self.block_stats_cache[height] = block_stats(self, height)
        return self.block_stats_cache[height]

    def status_for(self, height):
        if height is None:
            return {"confirmed": False}
        header = self.headers[height]
        return {"confirmed": True, "block_height": height,
                "block_hash": header["id"], "block_time": header["timestamp"]}

    def height_for(self, block_hash):
        height = self.heights.get(block_hash)
        if height is None:
            raise RPCError(-5, "Block not found")
        return height

    def block_at(self, height):
        if not 0 <= height <= self.height:
            raise RPCError(-8, "Block height out of range")
        return self.blocks[height]

    def tx_at(self, tid):
        if tid in self.txs:
            return self.txs[tid]
        if tid in self.pool.txs:
            return None, self.pool.txs[tid]
        raise RPCError(-5, "No such mempool or blockchain transaction")

    def outspend(self, tid, n):
        spending = self.spent_by.get((tid, n)) or self.pool.spent_by.get((tid, n))
        if spending is None:
            return {"spent": False}
        spender, vin = spending
        height, _ = self.tx_at(spender)
        return {"spent": True, "txid": bxl.rhex(spender), "vin": vin, "status": self.status_for(height)}

    def block_json(self, height):
        fields = self.headers[height]
        size, weight = self.sizes[height]
        return {key: value for key, value in fields.items() if key not in ("sha_work", "chainwork")} | {
            "tx_count": len(self.blocks[height][2]), "size": size, "weight": weight, "stale": False,
        }

    def raw_block(self, height):
        return serialize_block(*self.blocks[height][1:])

    def core_block_data(self, block_hash):
        if block_hash in self.stale:
            return self.stale[block_hash]
        height = self.height_for(block_hash)
        _, header, txs = self.blocks[height]
        return self.core_header(height), self.sizes[height], header, txs, self.fees

    def core_header(self, height):
        h = self.headers[height]
        answer = {
            "hash": h["id"], "confirmations": self.height - height + 1, "height": height,
            "version": h["version"], "versionHex": f'{h["version"] & 0xffffffff:08x}',
            "merkleroot": h["merkle_root"], "time": h["timestamp"], "mediantime": h["mediantime"],
            "nonce": h["nonce"], "bits": f'{h["bits"]:08x}', "difficulty": h["difficulty"],
            "chainwork": h["chainwork"], "nTx": len(self.blocks[height][2]),
        }
        if height:
            answer["previousblockhash"] = h["previousblockhash"]
        if height < self.height:
            answer["nextblockhash"] = self.headers[height + 1]["id"]
        return answer

    def core_tx(self, tx, height=None):
        tid = tx["id"]
        result = decoded(tx["raw"]) | {"txid": bxl.rhex(tid)}
        if height is not None:
            status = self.status_for(height)
            result.update(blockhash=status["block_hash"], confirmations=self.height - height + 1,
                          time=status["block_time"], blocktime=status["block_time"])
        return result

    def prevout(self, prev):
        # Les prevouts confirmés restent lisibles après leur dépense.
        if prev in self.out:
            return self.txs[prev[0]][1]
        if prev in self.pool.out:
            return self.pool.txs[prev[0]]
        return None

    def esplora_tx(self, tx, height):
        txinfo = decoded(tx["raw"])
        inputs, ops = [], 0
        for vin, prev in zip(txinfo["vin"], tx["in"]):
            coinbase = "coinbase" in vin
            script = bytes.fromhex(vin["coinbase"] if coinbase else vin["scriptSig"]["hex"])
            witness = vin.get("txinwitness", [])
            ops += sigops(script) * 4
            parent = None if coinbase else self.prevout(prev)
            prevout = None
            redeem, witness_script = b"", b""
            if parent is not None:
                info = decoded(parent["raw"])["vout"][prev[1]]["scriptPubKey"]
                prevout = esplora_out(info, parent["out"][prev[1]][0])
                program = bytes.fromhex(info["hex"])
                if info["type"] == "scripthash":
                    try:
                        pushes = list(script_ops(script))
                        if pushes and pushes[-1][1] is not None:
                            redeem = pushes[-1][1]
                            program = redeem
                            ops += 4 * sigops(redeem, accurate=True)
                    except ValueError:
                        pass
                if program[:2] == b"\0\x14" and len(program) == 22:
                    ops += 1
                elif program[:2] == b"\0\x20" and len(program) == 34 and witness:
                    witness_script = bytes.fromhex(witness[-1])
                    ops += sigops(witness_script, accurate=True)
            inputs.append({
                "txid": bxl.rhex(prev[0]), "vout": prev[1], "is_coinbase": coinbase,
                "scriptsig": script.hex(), "scriptsig_asm": asm(script, electrs=True), "prevout": prevout,
                "witness": witness, "sequence": vin["sequence"],
                "inner_redeemscript_asm": asm(redeem, electrs=True),
                "inner_witnessscript_asm": asm(witness_script, electrs=True),
            })
        outputs = []
        for (value, _), vout in zip(tx["out"], txinfo["vout"]):
            info = vout["scriptPubKey"]
            ops += sigops(bytes.fromhex(info["hex"])) * 4
            outputs.append(esplora_out(info, value))
        return {key: txinfo[key] for key in ("version", "size", "weight", "locktime")} | {
            "txid": bxl.rhex(tx["id"]), "vin": inputs, "vout": outputs, "sigops": ops,
            "fee": (self.pool.fees if height is None else self.fees)[tx["id"]],
            "status": self.status_for(height),
        }

    def mempool_entry(self, tid):
        pool = self.pool
        if tid not in pool.txs:
            raise RPCError(-5, "Transaction not in mempool")
        ancestors = pool.relatives(tid, pool.parents)
        descendants = pool.relatives(tid, pool.children)
        tx = decoded(pool.txs[tid]["raw"])
        stamp, height = self.mempool.seen[tid]
        vsize = {t: decoded(pool.txs[t]["raw"])["vsize"] for t in ancestors | descendants}
        fee = pool.fees[tid] / COIN
        return {
            "vsize": tx["vsize"], "weight": tx["weight"], "time": stamp, "height": height,
            "descendantcount": len(descendants), "descendantsize": sum(vsize[t] for t in descendants),
            "ancestorcount": len(ancestors), "ancestorsize": sum(vsize[t] for t in ancestors),
            "wtxid": tx["hash"], "depends": sorted(map(bxl.rhex, pool.parents[tid])),
            "spentby": sorted(map(bxl.rhex, pool.children[tid])),
            "bip125-replaceable": any(vin["sequence"] < 0xfffffffe for t in ancestors
                                      for vin in decoded(pool.txs[t]["raw"])["vin"]),
            "unbroadcast": False,
            "fees": {"base": fee, "modified": fee,
                     "ancestor": sum(pool.fees[t] for t in ancestors) / COIN,
                     "descendant": sum(pool.fees[t] for t in descendants) / COIN},
        }


def serialize_block(header, txs):
    return header + bxl.varint(len(txs)) + b"".join(tx["raw"] for tx in txs)


def esplora_out(info, value):
    out = {"scriptpubkey": info["hex"], "scriptpubkey_asm": asm(bytes.fromhex(info["hex"]), electrs=True),
           "scriptpubkey_type": ESPLORA_TYPES.get(info["type"], info["type"]), "value": value}
    if "address" in info:
        out["scriptpubkey_address"] = info["address"]
    return out


def utxo_size(tx):
    return sum(41 + 8 + len(bxl.varint(len(s))) + len(s)
               for s in (bytes.fromhex(v["scriptPubKey"]["hex"]) for v in tx["vout"]))


def block_stats(ix, height):
    block_hash, _, txs = ix.blocks[height]
    fees, sizes, weights, rates = [], [], [], []
    total_out = ins = outs = swtxs = swsize = swweight = utxo_bytes = actual_bytes = actual_count = 0
    for pos, tx in enumerate(txs):
        d = decoded(tx["raw"])
        outs += len(tx["out"])
        utxo_bytes += utxo_size(d)
        if height:
            for v in d["vout"]:
                info = v["scriptPubKey"]
                if spendable(info):
                    length = len(info["hex"]) // 2
                    actual_bytes += 49 + len(bxl.varint(length)) + length
                    actual_count += 1
        if pos == 0:
            continue
        ins += len(tx["in"])
        total_out += sum(v for v, _ in tx["out"])
        fees.append(ix.fees[tx["id"]])
        sizes.append(d["size"])
        weights.append(d["weight"])
        rates.append((fees[-1] * 4 // d["weight"], d["weight"]))
        if tx["raw"][4] == 0:
            swtxs += 1
            swsize += d["size"]
            swweight += d["weight"]
        for prev in tx["in"]:
            if prev in ix.out:
                parent = decoded(ix.txs[prev[0]][1]["raw"])
                length = len(parent["vout"][prev[1]]["scriptPubKey"]["hex"]) // 2
                cost = 49 + len(bxl.varint(length)) + length
                utxo_bytes -= cost
                actual_bytes -= cost
                actual_count -= 1
    total_weight, total_fee, total_size = sum(weights), sum(fees), sum(sizes)
    percentiles, seen_weight = [], 0
    for rate, weight in sorted(rates):
        seen_weight += weight
        while len(percentiles) < 5 and 100 * seen_weight >= total_weight * (10, 25, 50, 75, 90)[len(percentiles)]:
            percentiles.append(rate)
    header = ix.headers[height]
    return {
        "avgfee": total_fee // max(1, len(fees)),
        "avgfeerate": total_fee * 4 // max(1, total_weight),
        "avgtxsize": total_size // max(1, len(sizes)),
        "blockhash": bxl.rhex(block_hash), "feerate_percentiles": percentiles or [0] * 5,
        "height": height, "ins": ins, "maxfee": max(fees, default=0),
        "maxfeerate": max((r for r, _ in rates), default=0), "maxtxsize": max(sizes, default=0),
        "medianfee": median(fees, True), "mediantime": header["mediantime"], "mediantxsize": median(sizes, True),
        "minfee": min(fees, default=0), "minfeerate": min((r for r, _ in rates), default=0),
        "mintxsize": min(sizes, default=0), "outs": outs, "subsidy": subsidy(height),
        "swtotal_size": swsize, "swtotal_weight": swweight, "swtxs": swtxs,
        "time": header["timestamp"], "total_out": total_out, "total_size": total_size,
        "total_weight": total_weight, "totalfee": total_fee, "txs": len(txs),
        "utxo_increase": outs - ins, "utxo_size_inc": utxo_bytes,
        "utxo_increase_actual": actual_count, "utxo_size_inc_actual": actual_bytes,
    }


def confirmed_page(ix, sh, cursor):
    history = ix.hist.get(sh, [])
    end = len(history)
    if cursor:
        tid = hash_arg(cursor)
        if tid not in ix.txs:
            raise HTTPError(404, "Transaction not found")
        key = ix.txs[tid][0], ix.positions[tid]
        start = 0
        while start < end:
            middle = (start + end) // 2
            height, candidate = history[middle]
            if (height, ix.positions[candidate]) < key:
                start = middle + 1
            else:
                end = middle
        if end == len(history) or history[end][1] != tid:
            raise HTTPError(404, "Transaction not in address history")
    return reversed(history[max(0, end - 25):end])


def decimal(value):
    if not re.fullmatch(r"[0-9]{1,10}", value) or int(value) > 0xffffffff:
        raise HTTPError(400, "Invalid integer")
    return int(value)


def json_load(body):
    def invalid(value):
        raise ValueError(f"Invalid JSON value: {value}")
    return json.loads(body, parse_constant=invalid)


def batch_list(body):
    values = json_load(body)
    if not isinstance(values, list) or len(values) > MAX_BATCH:
        raise HTTPError(400, "Expected a JSON array with at most 1000 entries")
    return values


def tx_json(ix, tid):
    height, tx = ix.tx_at(tid)
    return ix.esplora_tx(tx, height)


def outspends(ix, tid):
    _, tx = ix.tx_at(tid)
    return [ix.outspend(tid, n) for n in range(len(tx["out"]))]


def address_route(ix, kind, value, tail):
    if kind == "address":
        sh = bxl.rhex(bxl.sha(address_script(value)))
    else:
        sh = bxl.rhex(unhex(value, 32))
    pool = ix.pool
    if not tail:
        return {kind: value, "chain_stats": dict(zip(STAT_KEYS, ix.stats.get(sh, [0] * 5))),
                "mempool_stats": dict(zip(STAT_KEYS, pool.stats.get(sh, [0] * 5)))}
    if tail == ["utxo"]:
        return [{"txid": bxl.rhex(tid), "vout": n, "value": amount, "status": ix.status_for(height)}
                for coins in (pool.coins.get(sh, {}), ix.coins.get(sh, {}))
                for (tid, n), (amount, height) in coins.items() if (tid, n) not in pool.spent_by]
    if tail == ["txs", "summary"]:
        summary = []
        rows = chain(((None, tid) for tid in pool.hist.get(sh, ())), reversed(ix.hist.get(sh, ())))
        for height, tid in rows:
            tx = pool.txs[tid] if height is None else ix.txs[tid][1]
            value = sum(v for v, s in tx["out"] if s == sh)
            for prev in tx["in"]:
                coin = ix.out.get(prev) or pool.out.get(prev)
                if coin and coin[1] == sh:
                    value -= coin[0]
            if height is None:
                summary.append({"txid": bxl.rhex(tid), "value": value, "height": 0,
                                "time": ix.mempool.seen[tid][0]})
            else:
                summary.append({"txid": bxl.rhex(tid), "value": value, "height": height,
                                "time": ix.headers[height]["timestamp"], "tx_position": ix.positions[tid]})
        return summary
    if tail == ["txs"] or tail == ["txs", "mempool"]:
        txs = [tx_json(ix, tid) for tid in pool.hist.get(sh, ())[:50]]
        if tail == ["txs"]:
            txs += [tx_json(ix, tid) for _, tid in confirmed_page(ix, sh, None)]
        return txs
    if tail[:2] == ["txs", "chain"] and len(tail) in (2, 3):
        cursor = tail[2] if len(tail) == 3 else None
        return [tx_json(ix, tid) for _, tid in confirmed_page(ix, sh, cursor)]
    raise HTTPError(404, "Not found")


def mempool_stats(ix):
    pool = ix.pool
    fees = [(pool.fees[tid], decoded(tx["raw"])["vsize"]) for tid, tx in pool.txs.items()]
    rates = sorted(((fee / size, size) for fee, size in fees), reverse=True)
    histogram, size, width = [], 0, 50_000
    for i, (rate, vsize) in enumerate(rates):
        size += vsize
        if size >= width and (i + 1 == len(rates) or rates[i + 1][0] != rate):
            histogram.append([rate, size])
            width = max(50_000, size * 11 // 10)
            size = 0
    if size:
        histogram.append([rates[-1][0], size])
    return {"count": len(fees), "vsize": sum(s for _, s in fees),
            "total_fee": sum(f for f, _ in fees), "fee_histogram": histogram}


def rest(ix, method, path, query="", body=b""):
    parts = path.split("/")[1:]
    if parts[:1] == ["api"]:
        parts = parts[1:]
    head, *tail = parts or [""]
    if method == "POST":
        if parts == ["tx"]:
            return Broadcast(body.decode("ascii").strip(), maxfeerate=0, maxburnamount=21_000_000)
        if parts == ["txs", "test"]:
            raise HTTPError(501, "Mempool acceptance testing is unavailable")
        if parts in (["internal", "txs"], ["internal", "mempool", "txs"]):
            ids = [hash_arg(value) for value in batch_list(body)]
            pool = ix.pool
            return [tx_json(ix, tid) for tid in ids if tid in pool.txs
                    or (tail == ["txs"] and tid in ix.txs)]
        if parts == ["internal", "txs", "outspends", "by-txid"]:
            ids = [hash_arg(value) for value in batch_list(body)]
            return [outspends(ix, tid) if tid in ix.txs or tid in ix.pool.txs else [] for tid in ids]
        if parts == ["internal", "txs", "outspends", "by-outpoint"]:
            values = batch_list(body)
            if any(not isinstance(value, str) or value.count(":") != 1 for value in values):
                raise HTTPError(400, "Invalid outpoint")
            return [ix.outspend(hash_arg(tid), decimal(n))
                    for tid, n in (value.split(":") for value in values)]
        raise HTTPError(404, "Not found")
    if method != "GET":
        raise HTTPError(405, "Method not allowed")
    if head in ("address", "scripthash") and tail:
        return address_route(ix, head, tail[0], tail[1:])
    if head == "address-prefix" and len(tail) == 1:
        prefix = tail[0]
        if not re.fullmatch(r"[A-Za-z0-9]{1,90}", prefix):
            raise HTTPError(400, "Invalid address prefix")
        if prefix.lower().startswith("bxl"):
            prefix = prefix.lower()
        addresses = ix.address_list
        start = bisect_left(addresses, prefix)
        return [addr for addr in addresses[start:start + 10] if addr.startswith(prefix)]
    if head == "block-height" and len(tail) == 1:
        return bxl.rhex(ix.block_at(decimal(tail[0]))[0])
    if head == "blocks":
        if tail == ["tip", "height"]:
            return str(ix.height)
        if tail == ["tip", "hash"]:
            return ix.headers[-1]["id"]
        if not tail or len(tail) == 1:
            height = decimal(tail[0]) if tail else ix.height
            ix.block_at(height)
            return [ix.block_json(h) for h in range(height, max(-1, height - 10), -1)]
    if head == "block" or parts[:2] == ["internal", "block"]:
        if head == "internal" and len(parts) != 4:
            raise HTTPError(404, "Not found")
        block_args = tail if head == "block" else parts[2:]
        if not block_args:
            raise HTTPError(404, "Not found")
        block_hash, *action = block_args
        block_id = hash_arg(block_hash)
        if block_id in ix.stale and head == "block":
            _, _, stale_header, stale_txs, _ = ix.stale[block_id]
            if action == ["status"]:
                return {"in_best_chain": False}
            if action == ["header"]:
                return stale_header.hex()
            if action == ["raw"]:
                return serialize_block(stale_header, stale_txs)
            if action == ["txids"]:
                return [bxl.rhex(tx["id"]) for tx in stale_txs]
        height = ix.height_for(block_id)
        _, header, txs = ix.blocks[height]
        if head == "internal":
            if action == ["txs"]:
                return [ix.esplora_tx(tx, height) for tx in txs]
        elif not action:
            return ix.block_json(height)
        elif action == ["header"]:
            return header.hex()
        elif action == ["raw"]:
            return ix.raw_block(height)
        elif action == ["status"]:
            return {"in_best_chain": True, "height": height} | (
                {"next_best": ix.headers[height + 1]["id"]} if height < ix.height else {})
        elif action == ["txids"]:
            return [bxl.rhex(tx["id"]) for tx in txs]
        elif action[:1] in (["txid"], ["txs"]) and len(action) <= 2:
            index = decimal(action[1]) if len(action) == 2 else 0
            if index >= len(txs):
                raise HTTPError(404, "Transaction not found")
            if action[0] == "txid" and len(action) == 2:
                return bxl.rhex(txs[index]["id"])
            if action[0] == "txs":
                return [ix.esplora_tx(tx, height) for tx in txs[index:index + 25]]
    if head == "tx" and tail:
        tid = hash_arg(tail[0])
        height, tx = ix.tx_at(tid)
        action = tail[1:]
        if not action:
            return ix.esplora_tx(tx, height)
        if action == ["hex"]:
            return tx["raw"].hex()
        if action == ["raw"]:
            return tx["raw"]
        if action == ["status"]:
            return ix.status_for(height)
        if action == ["outspends"]:
            return outspends(ix, tid)
        if action[:1] == ["outspend"] and len(action) == 2:
            n = decimal(action[1])
            if n >= len(tx["out"]):
                raise HTTPError(404, "Output not found")
            return ix.outspend(tid, n)
        if action == ["merkle-proof"]:
            if height is None:
                raise HTTPError(404, "Transaction not confirmed")
            pos = ix.positions[tid]
            branch = merkle_branch([t["id"] for t in ix.blocks[height][2]], pos)
            return {"merkle": list(map(bxl.rhex, branch)), "block_height": height, "pos": pos}
    if head == "mempool":
        pool = ix.pool
        if not tail:
            return mempool_stats(ix)
        if tail == ["txids"]:
            return pool.ids
        if tail == ["recent"]:
            return [{"txid": bxl.rhex(tid), "fee": pool.fees[tid],
                     "vsize": decoded(pool.txs[tid]["raw"])["vsize"],
                     "value": sum(v for v, _ in pool.txs[tid]["out"])}
                    for tid in pool.recent[:10]]
    if parts[:3] == ["internal", "mempool", "txs"] and len(parts) in (3, 4):
        pool = ix.pool
        max_txs = parse_qs(query, max_num_fields=16).get("max_txs", [str(MAX_BATCH)])[0]
        size = min(decimal(max_txs), MAX_BATCH)
        start = 0
        if len(parts) == 4:
            cursor = bxl.rhex(hash_arg(parts[3]))
            start = bisect_left(pool.ids, cursor)
            if start < len(pool.ids) and pool.ids[start] == cursor:
                start += 1
        return [tx_json(ix, tid) for tid in pool.order[start:start + size]]
    if parts == ["txs", "outspends"]:
        values = parse_qs(query, max_num_fields=16).get("txids", [""])
        ids = values[0].split(",")
        if len(values) != 1 or len(ids) > 50:
            raise HTTPError(400, "Invalid txids")
        return [outspends(ix, hash_arg(tid)) for tid in ids]
    if parts == ["fee-estimates"]:
        return {}
    raise HTTPError(404, "Not found")


class Broadcast:
    def __init__(self, value, maxfeerate=0.1, maxburnamount=0):
        try:
            self.tx = parse_tx(unhex(value))
        except ValueError as exc:
            raise RPCError(-22, "TX decode failed") from exc
        for amount in (maxfeerate, maxburnamount):
            if type(amount) not in (int, float) or not 0 <= amount <= 21_000_000:
                raise RPCError(-3, "Invalid amount")
        self.maxfeerate, self.maxburnamount = maxfeerate, maxburnamount

    def check(self, ix):
        tx = self.tx
        facts = decoded(tx["raw"])
        burned = sum(value for (value, _), v in zip(tx["out"], facts["vout"])
                     if not spendable(v["scriptPubKey"]))
        if burned > round(self.maxburnamount * COIN):
            raise RPCError(-25, "Unspendable output exceeds maximum configured by user")
        coins = [ix.out.get(prev) or ix.pool.out.get(prev) for prev in tx["in"]]
        if self.maxfeerate and all(coin is not None for coin in coins):
            fee = sum(coin[0] for coin in coins) - sum(value for value, _ in tx["out"])
            if fee * 1000 > round(self.maxfeerate * COIN) * facts["vsize"]:
                raise RPCError(-25, "Fee exceeds maximum configured by user")


class Core:
    def __init__(self, ix):
        self.ix = ix

    def getblockcount(self):
        return self.ix.height

    def getbestblockhash(self):
        return self.ix.headers[-1]["id"]

    def getblockhash(self, height):
        return bxl.rhex(self.ix.block_at(integer(height))[0])

    def getdifficulty(self):
        return self.ix.headers[self.ix.last_sha]["difficulty"]

    def getblockchaininfo(self):
        ix = self.ix
        h = ix.headers[-1]
        return {
            "chain": "main", "blocks": ix.height, "headers": ix.height, "bestblockhash": h["id"],
            "difficulty": self.getdifficulty(), "time": h["timestamp"], "mediantime": h["mediantime"],
            "verificationprogress": 1.0, "initialblockdownload": False, "chainwork": h["chainwork"],
            "size_on_disk": ix.chain_bytes[-1], "pruned": False, "warnings": "",
        }

    @staticmethod
    def getnetworkinfo():
        return {
            "version": 10300, "subversion": "/BXL-Pont:0.1/", "protocolversion": 70016,
            "localservices": "0000000000000000", "localservicesnames": [], "localrelay": True,
            "timeoffset": 0, "networkactive": True, "connections": 1, "connections_in": 0,
            "connections_out": 1, "networks": [], "relayfee": 0.00001, "incrementalfee": 0.00001,
            "localaddresses": [], "warnings": "",
        }

    def getblockheader(self, blockhash, verbose=True):
        info, _, header, _, _ = self.ix.core_block_data(hash_arg(blockhash))
        return info if boolean(verbose) else header.hex()

    def getblock(self, blockhash, verbosity=1):
        info, (size, weight), header, txs, fees = self.ix.core_block_data(hash_arg(blockhash))
        level = int(verbosity) if isinstance(verbosity, bool) else integer(verbosity, 0, 2)
        if level == 0:
            return serialize_block(header, txs).hex()
        if level == 1:
            transactions = [bxl.rhex(tx["id"]) for tx in txs]
        else:
            transactions = [self.ix.core_tx(tx) for tx in txs]
            for tx, data in zip(txs[1:], transactions[1:]):
                data["fee"] = fees[tx["id"]] / COIN
        return info | {"size": size, "weight": weight, "strippedsize": (weight - size) // 3,
                       "tx": transactions}

    def getblockstats(self, hash_or_height, stats=None):
        ix = self.ix
        if type(hash_or_height) is int:
            height = integer(hash_or_height, 0, ix.height)
        else:
            height = ix.height_for(hash_arg(hash_or_height))
        data = ix.stats_at(height)
        if stats is None or stats == []:
            return data
        if not isinstance(stats, list):
            raise RPCError(-3, "Expected an array of statistic names")
        if any(not isinstance(key, str) or key not in data for key in stats):
            raise RPCError(-8, "Invalid statistic name")
        return {key: data[key] for key in stats}

    def getnetworkhashps(self, nblocks=120, height=-1):
        ix = self.ix
        integer(nblocks, -0x80000000, 0x7fffffff)
        integer(height, -1, 0x7fffffff)
        end = ix.height if height == -1 or height > ix.height else height
        start = max(0, end - (nblocks if nblocks > 0 else end % 2016 + 1))
        first, last = ix.headers[start], ix.headers[end]
        elapsed = last["timestamp"] - first["timestamp"]
        return max(0.0, (last["sha_work"] - first["sha_work"]) / elapsed) if elapsed > 0 else 0.0

    def getchaintips(self):
        ix = self.ix
        parents = {header[4:36] for _, _, header, _, _ in ix.stale.values()}
        tips = [{"height": ix.height, "hash": self.getbestblockhash(), "branchlen": 0, "status": "active"}]
        for tid, (info, _, header, _, _) in ix.stale.items():
            if tid in parents:
                continue
            ancestor = header[4:36]
            depth = 1
            while ancestor in ix.stale:
                ancestor = ix.stale[ancestor][2][4:36]
                depth += 1
            tips.append({"height": info["height"], "hash": bxl.rhex(tid),
                         "branchlen": depth, "status": "valid-fork"})
        return sorted(tips, key=lambda tip: -tip["height"])

    def gettxoutsetinfo(self, hash_type="none", hash_or_height=None, use_index=True):
        ix = self.ix
        boolean(use_index)
        if hash_type != "none":
            raise RPCError(-8, "Only hash_type=none is available")
        if hash_or_height is None:
            height = ix.height
        elif type(hash_or_height) is int:
            height = integer(hash_or_height, 0, ix.height)
        else:
            height = ix.height_for(hash_arg(hash_or_height))
        value = ix.utxo_value if height == ix.height else scheduled_supply(height)
        total, spent, other, coinbase, genesis, burned, unclaimed = ix.coin_stats[height]
        return {"height": height, "bestblock": ix.headers[height]["id"],
                "txouts": ix.utxos[height], "total_amount": value / COIN,
                "total_unspendable_amount": total / COIN,
                "block_info": {"prevout_spent": spent / COIN, "coinbase": coinbase / COIN,
                               "new_outputs_ex_coinbase": other / COIN,
                               "unspendable": (genesis + burned + unclaimed) / COIN,
                               "unspendables": {"genesis_block": genesis / COIN, "bip30": 0,
                                                "scripts": burned / COIN, "unclaimed_rewards": unclaimed / COIN}}}

    def getindexinfo(self, index_name=None):
        indexes = {name: {"synced": True, "best_block_height": self.ix.height}
                   for name in ("txindex", "coinstatsindex")}
        return indexes if index_name is None else {k: v for k, v in indexes.items() if k == index_name}

    def getrawtransaction(self, txid, verbose=False, blockhash=None):
        ix = self.ix
        tid = hash_arg(txid)
        level = int(verbose) if isinstance(verbose, bool) else integer(verbose, 0, 1)
        if blockhash is None:
            height, tx = ix.tx_at(tid)
            return ix.core_tx(tx, height) if level else tx["raw"].hex()
        info, _, _, txs, _ = ix.core_block_data(hash_arg(blockhash))
        tx = next((tx for tx in txs if tx["id"] == tid), None)
        if tx is None:
            raise RPCError(-5, "No such transaction found in the provided block")
        if not level:
            return tx["raw"].hex()
        return ix.core_tx(tx) | {"blockhash": info["hash"], "blocktime": info["time"],
                                 "time": info["time"], "confirmations": info["confirmations"],
                                 "in_active_chain": info["confirmations"] > 0}

    @staticmethod
    def decoderawtransaction(hexstring, iswitness=None):
        if iswitness is not None:
            boolean(iswitness)
        try:
            tx = parse_tx(unhex(hexstring))
        except ValueError as exc:
            raise RPCError(-22, "TX decode failed") from exc
        if iswitness is False and tx["raw"][4] == 0:
            raise RPCError(-22, "TX decode failed")
        return decoded(tx["raw"]) | {"txid": bxl.rhex(tx["id"])}

    def gettxout(self, txid, n, include_mempool=True):
        ix = self.ix
        tid = hash_arg(txid)
        prev = (tid, integer(n))
        coin = ix.out.get(prev)
        if boolean(include_mempool):
            if prev in ix.pool.spent_by:
                return None
            coin = coin or ix.pool.out.get(prev)
        if coin is None:
            return None
        value, sh, height = coin
        coins = ix.pool.coins if height is None else ix.coins
        if prev not in coins.get(sh, {}):
            return None
        tx = ix.pool.txs[tid] if height is None else ix.txs[tid][1]
        d = decoded(tx["raw"])
        return {"bestblock": self.getbestblockhash(), "value": value / COIN,
                "confirmations": 0 if height is None else ix.height - height + 1,
                "scriptPubKey": d["vout"][n]["scriptPubKey"], "coinbase": "coinbase" in d["vin"][0]}

    @staticmethod
    def validateaddress(address):
        try:
            script = address_script(address)
        except ValueError:
            return {"isvalid": False}
        version = witness_version(script)
        result = {"isvalid": True, "address": script_address(script), "scriptPubKey": script.hex(),
                  "isscript": bxl.script_type(script) in ("scripthash", "witness_v0_scripthash"),
                  "iswitness": version is not None}
        if version is not None:
            result.update(witness_version=version, witness_program=script[2:].hex())
        return result

    def getmempoolinfo(self):
        pool = self.ix.pool
        size = sum(decoded(t["raw"])["vsize"] for t in pool.txs.values())
        usage = sum(len(t["raw"]) for t in pool.txs.values())
        return {"loaded": True, "size": len(pool.txs), "bytes": size, "usage": usage,
                "total_fee": sum(pool.fees.values()) / COIN, "maxmempool": 40_000_000,
                "mempoolminfee": 0.00001, "minrelaytxfee": 0.00001, "incrementalrelayfee": 0.00001,
                "unbroadcastcount": 0, "fullrbf": False}

    def getrawmempool(self, verbose=False, mempool_sequence=False):
        pool = self.ix.pool
        if boolean(verbose):
            if boolean(mempool_sequence):
                raise RPCError(-8, "Cannot combine verbose and mempool_sequence")
            return {bxl.rhex(tid): self.ix.mempool_entry(tid) for tid in pool.order}
        if boolean(mempool_sequence):
            return {"txids": pool.ids, "mempool_sequence": self.ix.pool_sequence}
        return pool.ids

    def getmempoolentry(self, txid):
        return self.ix.mempool_entry(hash_arg(txid))

    def getmempoolancestors(self, txid, verbose=False):
        tid = hash_arg(txid)
        pool = self.ix.pool
        if tid not in pool.txs:
            raise RPCError(-5, "Transaction not in mempool")
        ancestors = sorted(pool.relatives(tid, pool.parents) - {tid}, key=bxl.rhex)
        return ({bxl.rhex(t): self.ix.mempool_entry(t) for t in ancestors}
                if boolean(verbose) else list(map(bxl.rhex, ancestors)))

    @staticmethod
    def sendrawtransaction(hexstring, maxfeerate=0.1, maxburnamount=0):
        return Broadcast(hexstring, maxfeerate, maxburnamount)

    @staticmethod
    def testmempoolaccept(rawtxs, maxfeerate=0.1):
        raise RPCError(-32601, "testmempoolaccept is unavailable on the BXL node")

    @staticmethod
    def submitpackage(package, maxfeerate=0.1, maxburnamount=0):
        raise RPCError(-32601, "submitpackage is unavailable on the BXL node")

    @staticmethod
    def estimatesmartfee(conf_target, estimate_mode="unset"):
        blocks = integer(conf_target, 1, 1008)
        if not isinstance(estimate_mode, str) or estimate_mode.lower() not in ("unset", "economical", "conservative"):
            raise RPCError(-8, "Invalid estimate_mode")
        return {"blocks": max(2, blocks), "errors": ["Insufficient data or no feerate found"]}


def rpc_response(request, result=None, error=None):
    if not isinstance(request, dict):
        request = {}
    request_id = request.get("id")
    if type(request_id) not in (str, int, float, type(None)) or (
            isinstance(request_id, float) and not math.isfinite(request_id)):
        request_id = None
    reply = {"id": request_id, "result": result,
             "error": None if error is None else {"code": error.code, "message": str(error)}}
    if request.get("jsonrpc") == "2.0":
        reply["jsonrpc"] = "2.0"
        del reply["error" if error is None else "result"]
    return reply


def rpc_call(core, request):
    if (not isinstance(request, dict) or not isinstance(request.get("method"), str)
            or request.get("jsonrpc", "1.0") not in ("1.0", "2.0")
            or type(request.get("id")) not in (str, int, float, type(None))
            or (isinstance(request.get("id"), float) and not math.isfinite(request["id"]))):
        raise RPCError(-32600, "Invalid Request")
    method = request["method"]
    if not re.fullmatch(r"[a-z]+", method) or not callable(call := getattr(core, method, None)):
        raise RPCError(-32601, "Method not found")
    params = request.get("params")
    if params is None:
        params = []
    try:
        if isinstance(params, list):
            bound = inspect.signature(call).bind(*params)
        elif isinstance(params, dict):
            bound = inspect.signature(call).bind(**params)
        else:
            raise TypeError("Params must be an array or object")
    except TypeError as exc:
        raise RPCError(-32602, str(exc)) from exc
    return call(*bound.args, **bound.kwargs)


class Server(bxl.Server):
    def __init__(self, args):
        super().__init__(args)
        self.index = Index()
        self.core = Core(self.index)
        self.connections = 0

    async def load_genesis(self):
        try:
            raw = unhex(await self.rpc("getrawblock", [0]))
            header = raw[:80]
            r = bxl.Reader(raw[80:])
            if r.var() == 1:
                tx = bxl.read_tx(r)
                if r.i == len(r.b) and tx["id"] == header[36:68]:
                    self.index.genesis_tx = tx
        except (OSError, ValueError, IndexError, KeyError, TypeError):
            pass

    async def broadcast(self, call):
        call.check(self.index)
        tx = call.tx
        tid = tx["id"]
        if tid in self.index.txs:
            raise RPCError(-27, "Transaction already in block chain")
        try:
            result = await self.rpc("sendrawtransaction", [tx["raw"].hex()])
        except ValueError as exc:
            message = str(exc)
            if "already-in-mempool" in message:
                result = bxl.rhex(tid)
            else:
                code = -25 if "missing-inputs" in message else -26
                raise RPCError(code, message) from exc
        except OSError as exc:
            raise RPCError(-28, "BXL node unavailable") from exc
        if result != bxl.rhex(tid):
            raise RPCError(-32603, "Unexpected broadcast response")
        self.index.mempool[tid] = tx
        self.save_pending()
        return result

    def save_pending(self):
        try:
            super().save_pending()
        except OSError:
            logging.exception("Écriture des transactions en attente")

    async def json_rpc(self, body):
        try:
            data = json_load(body)
        except (ValueError, RecursionError):
            return 500, rpc_response(None, error=RPCError(-32700, "Parse error"))
        batch = isinstance(data, list)
        if batch and not 1 <= len(data) <= MAX_BATCH:
            return 400, rpc_response(None, error=RPCError(-32600, "Invalid batch size"))
        replies, writes, status = [], [], 200
        for request in data if batch else [data]:
            version2 = isinstance(request, dict) and request.get("jsonrpc") == "2.0"
            notify = version2 and "id" not in request and isinstance(request.get("method"), str)
            try:
                result = rpc_call(self.core, request)
                if isinstance(result, Broadcast):
                    writes.append((len(replies), request, result, notify))
                    if not notify:
                        replies.append(None)
                elif not notify:
                    replies.append(rpc_response(request, result))
            except RPCError as exc:
                if not notify or exc.code == -32600:
                    replies.append(rpc_response(request, error=exc))
                if not batch and (not version2 or exc.code == -32600):
                    status = {-32600: 400, -32601: 404}.get(exc.code, 500)
        # Toutes les lectures du lot précèdent le premier appel au nœud.
        for pos, request, call, notify in writes:
            try:
                result = await self.broadcast(call)
                if not notify:
                    replies[pos] = rpc_response(request, result)
            except RPCError as exc:
                if not notify:
                    replies[pos] = rpc_response(request, error=exc)
                if not batch and request.get("jsonrpc") != "2.0":
                    status = 500
        if not replies:
            return 204, b""
        return status, replies if batch else replies[0]

    async def handle(self, method, target, body):
        if not self.ready.is_set() or not self.index.blocks:
            return 503, "Index synchronizing"
        try:
            self.index.ensure_genesis()
            path, _, query = target.partition("?")
            if method == "POST" and path == "/":
                return await self.json_rpc(body)
            path = unquote(path, errors="strict")
            result = rest(self.index, method, path, query, body)
            if isinstance(result, Broadcast):
                result = await self.broadcast(result)
            return 200, result
        except HTTPError as exc:
            return exc.status, str(exc)
        except RPCError as exc:
            return {-5: 404, -28: 503}.get(exc.code, 400), str(exc)
        except (ValueError, RecursionError):
            return 400, "Invalid request"
        except Exception:
            logging.exception("Erreur de traitement HTTP")
            return 500, "Internal server error"

    def accept(self, reader, writer):
        if self.connections >= self.args.max_clients:
            writer.write(response(503, "Too many connections", close=True))
            writer.close()
            return
        self.connections += 1
        asyncio.create_task(self.connection(reader, writer))

    async def connection(self, reader, writer):
        try:
            while True:
                close = True
                try:
                    request = await asyncio.wait_for(read_request(reader, writer), 15)
                    if request is None:
                        return
                    method, target, body, close = request
                    status, payload = await self.handle(method, target, body)
                except HTTPError as exc:
                    status, payload = exc.status, str(exc)
                except asyncio.TimeoutError:
                    status, payload = 408, "Request timeout"
                writer.write(response(status, payload, close))
                await asyncio.wait_for(writer.drain(), 15)
                if close:
                    return
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()
            self.connections -= 1

    async def run(self, host, port):
        async with await asyncio.start_server(self.accept, host, port, limit=HEADER_LIMIT) as server:
            if self.args.pending:
                self.load_pending()
            tasks = [asyncio.create_task(link()) for link in (self.node_link, self.pending_link, self.load_genesis)]
            print(f"Pont BXL sur {self.args.listen}", flush=True)
            try:
                await server.serve_forever()
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)


REQUEST = re.compile(rb"([A-Z]+) (/[^ \x00-\x20\x7f]*) HTTP/1\.([01])")
HEADER = re.compile(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]+):([\t\x20-\x7e\x80-\xff]*)")


async def read_chunks(reader):
    body = bytearray()
    for _ in range(65536):
        line = await reader.readuntil(b"\r\n")
        size = line[:-2].split(b";", 1)[0]
        if len(size) > 16 or not re.fullmatch(rb"[0-9a-fA-F]+", size):
            raise HTTPError(400, "Invalid chunk size")
        count = int(size, 16)
        if count + len(body) > BODY_LIMIT:
            raise HTTPError(413, "Request body too large")
        if count == 0:
            length = 0
            while (line := await reader.readuntil(b"\r\n")) != b"\r\n":
                length += len(line)
                if length > HEADER_LIMIT or not HEADER.fullmatch(line[:-2]):
                    raise HTTPError(400, "Invalid trailers")
            return bytes(body)
        body += await reader.readexactly(count)
        if await reader.readexactly(2) != b"\r\n":
            raise HTTPError(400, "Invalid chunk")
    raise HTTPError(400, "Too many chunks")


async def read_request(reader, writer):
    try:
        headers = await reader.readuntil(b"\r\n\r\n")
    except asyncio.LimitOverrunError as exc:
        raise HTTPError(431, "Request headers too large") from exc
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise HTTPError(400, "Incomplete request headers") from exc
    if len(headers) > HEADER_LIMIT:
        raise HTTPError(431, "Request headers too large")
    first, *lines = headers[:-4].split(b"\r\n")
    match = REQUEST.fullmatch(first)
    if not match:
        raise HTTPError(400, "Invalid request line")
    method, path, version = match.groups()
    if not path.isascii() or b"#" in path or b"\\" in path or re.search(rb"%(?![0-9a-fA-F]{2})", path):
        raise HTTPError(400, "Invalid request target")
    options = defaultdict(list)
    for line in lines:
        match = HEADER.fullmatch(line)
        if not match:
            raise HTTPError(400, "Invalid request header")
        name, value = match.groups()
        options[name.lower()].append(value.strip())
    if version == b"1" and (len(options[b"host"]) != 1 or not options[b"host"][0]):
        raise HTTPError(400, "Invalid Host header")
    lengths, encodings = options[b"content-length"], options[b"transfer-encoding"]
    if len(lengths) > 1 or (lengths and encodings):
        raise HTTPError(400, "Ambiguous body length")
    if encodings and ([e.lower() for e in encodings] != [b"chunked"] or version == b"0"):
        raise HTTPError(501, "Unsupported transfer encoding")
    length = 0
    if lengths:
        if not re.fullmatch(rb"[0-9]+", lengths[0]):
            raise HTTPError(400, "Invalid Content-Length")
        digits = lengths[0].lstrip(b"0") or b"0"
        if len(digits) > 7 or int(digits) > BODY_LIMIT:
            raise HTTPError(413, "Request body too large")
        length = int(digits)
    if options[b"expect"]:
        if [v.lower() for v in options[b"expect"]] != [b"100-continue"] or version != b"1":
            raise HTTPError(417, "Unsupported expectation")
        writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        await writer.drain()
    try:
        body = await read_chunks(reader) if encodings else await reader.readexactly(length)
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
        raise HTTPError(400, "Invalid request body") from exc
    connection = {token.strip().lower() for field in options[b"connection"] for token in field.split(b",")}
    close = b"close" in connection or (version == b"0" and b"keep-alive" not in connection)
    return method.decode(), path.decode(), body, close


def response(status, payload, close=False):
    if isinstance(payload, bytes):
        data, content_type = payload, "application/octet-stream"
    elif isinstance(payload, str):
        data, content_type = payload.encode(), "text/plain; charset=utf-8"
    else:
        data, content_type = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode(), "application/json"
    headers = [f"HTTP/1.1 {status} {HTTPStatus(status).phrase}",
               f"Connection: {'close' if close else 'keep-alive'}"]
    if status != 204:
        headers += [f"Content-Type: {content_type}", f"Content-Length: {len(data)}"]
    return "\r\n".join(headers).encode() + b"\r\n\r\n" + data


def loopback(value):
    try:
        host, port = value.rsplit(":", 1)
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        if not ipaddress.ip_address(host).is_loopback or not 1 <= int(port) <= 65535:
            raise ValueError
        return host, int(port)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("adresse IP de bouclage et port requis") from exc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", default="127.0.0.1:3390")
    parser.add_argument("--p2p", default="127.0.0.1:39735")
    parser.add_argument("--rpc", default="127.0.0.1:39736")
    parser.add_argument("--rpc-auth", help="identifiants RPC du nœud, utilisateur:motdepasse")
    parser.add_argument("--pending", help="fichier des transactions en attente")
    parser.add_argument("--max-clients", type=int, default=32)
    parser.set_defaults(network="main")
    args = parser.parse_args()
    try:
        host, port = loopback(args.listen)
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))
    if args.max_clients <= 0:
        parser.error("--max-clients doit être positif")
    try:
        asyncio.run(Server(args).run(host, port))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
