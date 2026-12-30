"""python3 -m unittest daemon/tools/makerdesk/test_desk.py"""

import json
import os
import random
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ledger  # noqa: E402
import takers  # noqa: E402

GOLD = "aa" * 32
T0 = 1_800_000_000


def tx(fee=None, asset=GOLD, t=T0 + 60, **more):
    outs = [{"value": 1, "asset": asset, "scriptPubKey": {"type": "witness_v1_taproot"}}]
    if fee:
        outs.append({"value": fee / 1e8, "asset": asset, "scriptPubKey": {"type": "fee"}})
    return {"blocktime": t, "decoded": {"vout": outs, "vin": more.pop("vin", [])}, "confirmations": 1, **more}


class World:
    """A maker's directory, two wallets and a feed: gold at 100, bitcoin at 50,000."""

    def __init__(self):
        self.dir = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.dir, "paylock"))
        self.t, self.gold, self.seqtx, self.btctx, self.received = T0, 100.0, {}, {}, []
        conf = {"state_dirs": [self.dir], "prices": "", "btc_key": "tBTC", "db": os.path.join(self.dir, "l.db"), "out": self.dir,
                "assets": {GOLD: {"ticker": "GOLD", "precision": 8, "key": "GOLD"}}, "bots": [os.path.join(self.dir, "log.jsonl")]}
        self.l = ledger.Ledger(conf, btc=self.btc, seq=self.seq, now=lambda: self.t)
        self.l.read_prices = lambda: {"tBTC": 50_000.0, "GOLD": self.gold}

    def seq(self, method, txid, *a):
        if method == "gettransaction" and txid in self.seqtx:
            return self.seqtx[txid]
        raise ledger.RpcError("no")

    def btc(self, method, *a):
        if method == "gettransaction" and a[0] in self.btctx:
            return self.btctx[a[0]]
        if method == "listsinceblock":
            return {"transactions": self.received if a[4] else []}
        if method == "decoderawtransaction":
            return {"txid": a[0]}
        raise ledger.RpcError("no")

    def record(self, sid, status, role="seller", **more):
        r = {"role": role, "status": status, "key": "SECRET", "receive_key": "SECRET",
             "terms": {"asset": GOLD, "atoms": 10 * 10**8, "price_sat": 2_010_000}, "lock": {"txid": "lock" + sid}, **more}
        with open(os.path.join(self.dir, "paylock", sid + ".json"), "w") as f:
            json.dump(r, f)

    def run(self, at=0):
        self.t = T0 + at
        out = self.l.run_once()
        return out, {s["id"]: s for s in out["swaps"]}


class LedgerTest(unittest.TestCase):
    def test_a_sale_earns_its_spread_less_both_chains_fees(self):
        w = World()
        w.seqtx["locks"] = tx(500_000)                       # 0.005 GOLD: 1,000 sats
        w.record("s", "locking")
        out, s = w.run()
        self.assertEqual((s["s"]["outcome"], s["s"]["net"], out["views"]["all"]["spans"]["all"]["swaps"]), ("open", None, 0))
        w.gold = 110.0
        w.received = [{"category": "receive", "txid": "col", "time": T0}]
        w.btctx["col"] = {"decoded": {"vin": [{"txid": "pay"}], "vout": [{"value": 0.02009700}]}}
        w.seqtx["claim"] = tx(1, t=T0 + 900)
        w.record("s", "done", paid_by="pay", claim_txid="claim", collected=True)
        out, s = w.run(1000)
        s = s["s"]
        self.assertEqual(s["outcome"], "sold")
        self.assertAlmostEqual(s["spread"], 10_000)          # 10 GOLD are 0.02 BTC, sold at 0.0201
        self.assertAlmostEqual(s["fee"], 1_000 + 300)
        self.assertAlmostEqual(s["net"], 8_700)
        self.assertAlmostEqual(s["move_bps"], 1000)
        self.assertEqual(s["held"], 840)
        k = out["views"]["user"]["spans"]["today"]
        self.assertAlmostEqual(k["spread_bps"], 10_000 / 2_010_000 * 1e4)
        self.assertEqual((k["swaps"], k["unpaid"], k["unpriced"], k["fees_unknown"]), (1, 0, 0, 0))
        # Closed: the record may go, the figures stay.
        os.remove(os.path.join(w.dir, "paylock", "s.json"))
        self.assertAlmostEqual(w.run(5000)[1]["s"]["net"], 8_700)

    def test_a_lock_nobody_pays_costs_two_fees_and_its_time(self):
        w = World()
        w.seqtx.update(locku=tx(500_000), back=tx(1_000_000, t=T0 + 60 + 7200))
        w.record("u", "locking")
        w.run()
        w.record("u", "refunded", refund_txid="back")
        with open(os.path.join(w.dir, "log.jsonl"), "w") as f:
            f.write(json.dumps({"plan": "walk", "lock": "locku"}) + "\nnot json\n")
        out, s = w.run(7300)
        self.assertEqual((s["u"]["outcome"], s["u"]["who"], s["u"]["held"]), ("unpaid", "bot", 7200))
        self.assertAlmostEqual(s["u"]["net"], -3_000)
        k = out["views"]["bot"]["spans"]["all"]
        self.assertEqual((k["unpaid"], k["unpaid_share"], k["spread_bps"]), (1, 1, None))
        self.assertAlmostEqual(k["held_unpaid_btc_hours"], 0.02 * 2)
        self.assertEqual(out["views"]["user"]["spans"]["all"]["unpaid"], 0)

    def test_a_purchase_and_one_taken_back(self):
        w = World()
        w.seqtx.update(lockb=tx(9), lockc=tx(9), claimb=tx(500_000))
        w.btctx["payb"] = {"fee": -0.000004, "confirmations": 3, "decoded": {}}
        w.btctx["cancelc"] = {"fee": -0.000012, "confirmations": 1, "decoded": {}}
        w.record("b", "paid", "buyer", payment={"txid": "payb", "cancel": "x"})
        self.assertEqual(w.run()[1]["b"]["outcome"], "open")
        w.record("b", "done", "buyer", payment={"txid": "payb", "cancel": "x"}, claim_txid="claimb")
        w.record("c", "cancelled", "buyer", payment={"txid": "payc", "cancel": "cancelc"})
        _, s = w.run(60)
        self.assertEqual((s["b"]["outcome"], s["c"]["outcome"]), ("bought", "cancelled"))
        self.assertAlmostEqual(s["b"]["net"], -10_000 - 400 - 1_000)      # bought above the market
        self.assertAlmostEqual(s["c"]["net"], -1_200)

    def test_what_is_not_known_is_said_and_not_guessed(self):
        w = World()
        w.l.read_prices = lambda: {}
        w.record("p", "paid", paid_by="pay")
        out, s = w.run()
        self.assertEqual((s["p"]["spread"], s["p"]["net"], s["p"]["fee_known"]), (None, None, False))
        self.assertEqual(out["views"]["all"]["spans"]["all"]["unpriced"], 1)
        with open(os.path.join(w.dir, "paylock", "bad.json"), "w") as f:
            f.write("{")
        out, _ = w.run()
        self.assertTrue(any(p.startswith("bad:") for p in w.l.wrong))
        self.assertIn("some swaps", out["problems"])
        self.assertNotIn(w.dir, json.dumps(out), "the page names no file of the server")

    def test_no_key_reaches_the_page_or_the_database(self):
        w = World()
        w.record("k", "locking")
        w.run()
        for name in ("data.json", "l.db"):
            with open(os.path.join(w.dir, name), "rb") as f:
                self.assertNotIn(b"SECRET", f.read())

    def test_a_price_far_from_the_moment_is_not_used(self):
        w = World()
        w.run()
        self.assertEqual(w.l.price(GOLD, T0 + 10_000), None)
        self.assertAlmostEqual(w.l.price(GOLD, T0 + 100), 0.002)


class TakersTest(unittest.TestCase):
    def conf(self, **more):
        return {"btc_chain": "regtest", "dir": tempfile.mkdtemp(), "assets": {GOLD: {"min": 100, "max": 10_000}}, "seed": 7, **more}

    def test_never_on_a_real_network(self):
        with self.assertRaises(SystemExit):
            takers.Takers(self.conf(btc_chain="main"))

    def test_the_amount_fits_the_offer(self):
        t = takers.Takers(self.conf(), now=lambda: T0)
        o = {"offer_id": "o", "trade_dir": "TRADE_DIR_SELL", "base_amount": "5000", "want_amount": "50000", "min_fill": "700",
             "cross_chain": {}, "expires_at_unix": str(T0 + 999)}
        for _ in range(200):
            _, n, sat = t.pick([o], "buy", t.conf["assets"][GOLD])
            self.assertTrue(700 <= n <= 5000 and sat == n * 10)
        self.assertIsNone(t.pick([o], "sell", t.conf["assets"][GOLD]))
        self.assertIsNone(t.pick([dict(o, expires_at_unix=str(T0))], "buy", t.conf["assets"][GOLD]))
        self.assertIsNone(t.pick([dict(o, base_amount="50")], "buy", t.conf["assets"][GOLD]))

    def test_the_share_that_walks_away_and_the_daily_limit(self):
        plans = []
        t = takers.Takers(self.conf(sell=0.5, walk_away=0.2, day_btc=0), now=lambda: T0, rand=random.Random(1))
        t.book = lambda a: []
        t.note = lambda **v: plans.append(v)
        for _ in range(4000):
            t.start()
        self.assertAlmostEqual(sum(p["plan"] == "walk" for p in plans) / 4000, 0.2, delta=0.03)
        self.assertTrue(all(p["side"] == "buy" for p in plans if p["plan"] == "walk"))
        o = {"offer_id": "o", "trade_dir": "TRADE_DIR_SELL", "base_amount": "5000", "want_amount": "50000", "cross_chain": {}, "expires_at_unix": str(T0 + 999)}
        t.book, t.conf["sell"], t.conf["walk_away"] = (lambda a: [o]), 0, 0
        t.start()
        self.assertEqual(plans[-1]["end"], "daily limit")


if __name__ == "__main__":
    unittest.main()
