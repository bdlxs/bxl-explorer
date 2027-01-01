import sqlite3
import unittest
from unittest.mock import patch
import watch

NOW = 1800000000


def chain(n, fork=10000):
    prev = "0" * 64
    result = []
    for h in range(1, n + 1):
        block = dict(height=h, hash=f"{h + (h > fork) * 10000:064x}",
                     previous=prev, time=NOW - 60 * (n - h),
                     pool_id="nord-2" if h % 2 else None,
                     algorithm="RandomX" if h % 3 == 0 else "SHA-256d",
                     work_hex=f"{2 if h % 2 else 1:064x}")
        result.append(block)
        prev = block["hash"]
    return result


def rpc(blocks):
    def call(method, *args):
        if method == "getnetworkstats":
            return dict(chain="main", height=len(blocks), hash=blocks[-1]["hash"],
                        block_time=60, final_height=1, time=blocks[-1]["time"], hashrate=150)
        if method == "getconnectioncount":
            return 3
        if method == "getblockchaininfo":
            return dict(initialblockdownload=False)
        if method == "getblocks":
            h, n = args
            return blocks[h-n:h][::-1]
        if method == "getblockhash":
            return blocks[args[0]-1]["hash"]
        raise AssertionError(method)
    return call


class Watch(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        watch.init(self.db)

    def test_reorg(self):
        for size, fork, expected in [(120, 120, 0), (122, 122, 0), (124, 114, 8), (124, 114, 0)]:
            call = rpc(chain(size, fork))
            with self.db:
                self.assertEqual(watch.sync(self.db, call, call("getnetworkstats"), NOW), expected)
            self.assertEqual(self.db.execute("SELECT COUNT(*) FROM blocks").fetchone()[0], size)

    def test_rollback_on_incomplete_rpc(self):
        blocks = chain(50)
        call = rpc(blocks)
        with self.db:
            watch.observe(self.db, call, [], {}, NOW)
        blocks = chain(51)
        del blocks[-1]["work_hex"]
        with self.assertRaises(KeyError), self.db:
            watch.observe(self.db, rpc(blocks), [], {}, NOW)
        self.assertEqual(self.db.execute("SELECT max(height) FROM blocks").fetchone()[0], 50)

    def test_syncing_witness(self):
        call = rpc(chain(100))
        def witness(method, *args):
            if method == "getblockchaininfo":
                return {"initialblockdownload": True}
            return call(method, *args)
        report = watch.observe(self.db, call, [witness], {}, NOW)
        self.assertEqual(report["checked"], 0)
        self.assertTrue(any("SYNCHRONISATION" in x for x in report["alerts"]))

    def test_finalized_conflict_is_persistent(self):
        with self.db:
            watch.observe(self.db, rpc(chain(100)), [], {}, NOW)
        for _ in range(2):
            with self.assertRaises(watch.FinalityConflict), self.db:
                watch.observe(self.db, rpc(chain(101, 0)), [], {}, NOW)
        self.assertEqual(self.db.execute("SELECT hash FROM checkpoint").fetchone()[0], f"{1:064x}")

    def test_many_labels(self):
        rows = [(NOW, "RandomX", "1", f"pool-{i}", None) for i in range(120)]
        rows.append((NOW, "RandomX", "1", None, None))
        result = watch.table(rows, NOW, 1, "RandomX", [])
        self.assertEqual(len(result["groups"]), 52)
        self.assertEqual(sum(r["blocks"] for r in result["groups"]), 121)
        self.assertIn(watch.UNKNOWN, [r["name"] for r in result["groups"]])

    def test_bad_chain(self):
        blocks = chain(80)
        blocks[30]["previous"] = "0" * 64
        with self.assertRaises(ValueError):
            watch.observe(self.db, rpc(blocks), [], {}, NOW)
        self.assertEqual(self.db.execute("SELECT count(*) FROM blocks").fetchone()[0], 0)

    def test_stalled(self):
        result = watch.observe(self.db, rpc(chain(9)), [], {}, NOW+999)
        self.assertTrue(any("RETARD" in a for a in result["alerts"]))
        self.assertFalse(any("CRITIQUE" in a for a in result["alerts"]))

    def test_witness(self):
        def down(*args):
            raise OSError()
        peers = [rpc(chain(120, 110)), rpc(chain(121)), down]
        result = watch.observe(self.db, rpc(chain(120)), peers, {}, NOW)
        self.assertEqual(result["checked"], 1)
        self.assertTrue(any("DIVERGENCE" in a for a in result["alerts"]))
        self.assertTrue(any("INDISPONIBLE" in a for a in result["alerts"]))

    def test_work_and_confirmation(self):
        blocks = chain(120)
        with patch("watch.attest", return_value={b["hash"] for b in blocks[:2]}):
            out = watch.observe(self.db, rpc(blocks), [], {"nord-2": "nord.example"}, NOW)
        self.assertEqual([x["count"] for x in out["tables"]], [80, 40]*3)
        rows = out["tables"][0]["groups"]
        self.assertEqual(rows[0], dict(name="nord-2", blocks=40, backed=1, level="critique", share=66.67))
        self.assertEqual(rows[1]["level"], "")
        self.assertEqual(rows[1]["backed"], 0)

    def test_thresholds(self):
        for weight, severity in [(29, ""), (30, "vigilance"), (40, "danger"), (50, "critique")]:
            rows = [(NOW, "SHA-256d", "1", "abc" if i < weight else None, None) for i in range(100)]
            out = watch.table(rows, NOW, 1, "SHA-256d", [])
            self.assertEqual(next(r for r in out["groups"] if r["name"] == "abc")["level"], severity)

    def test_windows_and_hashrate(self):
        self.db.executemany("INSERT INTO rates VALUES('SHA-256d',?,?)", [(NOW-900-i, 50) for i in range(10)])
        blocks = chain(3)
        blocks[0]["time"] -= 10 * watch.DAY
        blocks[1]["time"] -= 2 * watch.DAY
        out = watch.observe(self.db, rpc(blocks), [], {}, NOW)
        self.assertEqual([x["count"] for x in out["tables"]], [0,1,1,1,2,1])
        self.assertTrue(any("PUISSANCE" in a for a in out["alerts"]))


if __name__ == "__main__":
    unittest.main()
