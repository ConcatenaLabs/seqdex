#!/usr/bin/env python3
"""The payment lock through SeqDEX: seqobd, seqob-maker and seqob-cli as separate processes.

The network is SWK's lwk_paylock/tests/regtest/paylock_finality.py: five committee members
with explicit finality, anchored to a real Bitcoin Core, and the completion service. The
asset is issued here and priced on every node, so it pays its own fees.

Cases (PAYLOCK_DEX_CASES, all by default). Each needs no other, so they can run at the same
time in separate processes with their own --tmpdir and --portseed:
  buy      a taker buys part of a maker's offer with an ordinary bitcoin payment;
  sell     a taker sells the asset to a maker that pays bitcoin;
  older    a maker without the payment lock: the taker is told so, both ways, and commits
           nothing; a maker with it still serves a hash-lock taker;
  unpaid   the buyer never pays: the maker's asset is home 60 blocks after the deadline;
  reorg    the sale is counted, then Bitcoin replaces the payment's block and the payment is
           double-spent: the claim is gone for good, and `seqob-maker -resume` refunds the
           maker. With hash locks the buyer kept both sides (seqdex #156);
  crowd    six buyers with their own wallets take slices of one maker's offer at the same
           moment, from a maker whose asset is one coin: five pay in the same Bitcoin block,
           one never does, and a seventh buys what is left while that one's lock is open;
  rush     three buyers want 8 of the 20 at once: two get it, the third is told what is left;
  restart  the maker is killed with a payment on its way; the one started after it takes the
           swap up, reports the trade and collects the bitcoin, while it sells its own offer;
  sellers  five sellers at once to one maker that buys, with three bitcoin coins.

Run from anywhere:
  PARENT_BITCOIND=<bitcoind> PAYLOCK_NODE_FUNCTIONAL=<node>/test/functional \\
    PAYLOCK_BIN=<paylock> PAYLOCK_SWK_REGTEST=<SWK>/lwk_paylock/tests/regtest \\
    SEQDEX_BIN=<directory of seqobd, seqob-maker and seqob-cli> \\
    python3 paylock_seqdex.py --configfile <node>/test/config.ini --tmpdir <dir>
"""

import json
import os
import subprocess
import sys
import time
import urllib.request
from decimal import Decimal

sys.path.insert(0, os.environ["PAYLOCK_NODE_FUNCTIONAL"])
sys.path.insert(0, os.environ["PAYLOCK_SWK_REGTEST"])
BIN = os.environ["SEQDEX_BIN"]

from paylock_finality import COIN, PAYLOCK, PayLockFinality  # noqa: E402
from test_framework.authproxy import JSONRPCException  # noqa: E402
from test_framework.script import CScript  # noqa: E402
from test_framework.util import assert_equal, get_auth_cookie, p2p_port, rpc_port  # noqa: E402

CASES = os.environ.get("PAYLOCK_DEX_CASES", "buy,sell,older,unpaid,reorg,crowd,rush,sellers,restart").split(",")
WHOLE = 20 * COIN     # the maker's offer, in atoms
SATS = 40_000_000     # and its price
KEY = "11" * 32
USERS = ["user%d" % i for i in range(7)] if {"crowd", "rush", "sellers"} & set(CASES) else []


class PayLockSeqdex(PayLockFinality):
    def set_test_params(self):
        super().set_test_params()
        self.procs = []

    def args(self, i):
        return super().args(i) + ["-blindedaddresses=0", "-con_default_blinded_addresses=0", "-fallbackfee=0.0001",
                                  "-maxtxfee=100"]

    def shutdown(self):
        for p in self.procs:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=30)
        return super().shutdown()

    # ------------------------------------------------------------ the two traders
    def fund(self):
        self.w = {}
        outs = []
        for name in ("maker", "taker"):
            self.node.createwallet(wallet_name=name, descriptors=True)
            self.w[name] = self.node.get_wallet_rpc(name)
            for _ in range(3):
                a = self.w[name].getnewaddress(address_type="bech32")
                outs.append((50 * COIN, CScript(bytes.fromhex(self.w[name].getaddressinfo(a)["scriptPubKey"]))))
            self.btc().createwallet(name)
            for _ in range(3):
                self.miner.sendtoaddress(self.btc(name).getnewaddress(), 2)
        self.coin = self.spend(self.coin, outs)
        self.wait_until(lambda: self.height_of(self.coin["txid"]), timeout=60)
        issued = self.w["maker"].issueasset(assetamount=1000, tokenamount=0, blind=False, fee_asset="bitcoin")
        self.gold = issued["asset"]
        self.wait_until(lambda: self.height_of(issued["txid"]), timeout=60)
        self.wait_until(lambda: self.balance("maker") == 1000, timeout=30)
        for i in range(2):
            t = self.w["maker"].sendtoaddress(address=self.w["taker"].getnewaddress(), amount=100, assetlabel=self.gold,
                                              fee_asset_label="bitcoin")
        for name in USERS:
            self.node.createwallet(wallet_name=name, descriptors=True)
            self.w[name] = self.node.get_wallet_rpc(name)
            self.btc().createwallet(name)
            self.miner.sendtoaddress(self.btc(name).getnewaddress(), 1)
            if "sellers" in CASES:
                t = self.w["maker"].sendtoaddress(address=self.w[name].getnewaddress(), amount=10, assetlabel=self.gold,
                                                  fee_asset_label="bitcoin")
        self.wait_until(lambda: self.height_of(t), timeout=60)
        for n in self.members:
            rates = n.getfeeexchangerates()
            rates[self.gold] = COIN
            n.setfeeexchangerates(rates)
        # The traders' coins settle under Bitcoin blocks, and Sequentia follows.
        self.advance(8)
        tip = self.btc().getblockcount()
        self.wait_until(lambda: self.node.getblockheader(self.node.getbestblockhash())["anchorheight"] >= tip, timeout=60)

    def balance(self, name):
        return self.w[name].getbalance().get(self.gold, 0)

    def url(self, chain):
        if chain == "btc":
            return "http://%s:%s@127.0.0.1:%d" % (self.btc_user, self.btc_pass, rpc_port(0))
        u, p = get_auth_cookie(self.nodes[1].datadir, self.chain)
        return "http://%s:%s@127.0.0.1:%d" % (u, p, rpc_port(1))

    def spawn(self, name, *args):
        log = open(os.path.join(self.options.tmpdir, name + ".log"), "w")
        p = subprocess.Popen([os.path.join(BIN, args[0])] + [str(a) for a in args[1:]], stdout=log, stderr=log,
                             cwd=self.options.tmpdir, env=self.env())
        p.log = log.name
        self.procs.append(p)
        return p

    def said(self, p, text):
        with open(p.log, encoding="utf8") as f:
            return text in f.read()

    def wait_said(self, p, text, timeout=90):
        def ready():
            assert p.poll() is None or self.said(p, text), open(p.log, encoding="utf8").read()[-1500:]
            return self.said(p, text)
        self.wait_until(ready, timeout=timeout)

    def start_relay(self):
        self.relay_url = "http://127.0.0.1:%d" % p2p_port(7)
        self.spawn("relay", "seqobd", "-listen", "127.0.0.1:%d" % p2p_port(7))

    def maker_args(self, pay_lock):
        a = ["-mode", "cross", "-btc-rpc", self.url("btc"), "-btc-wallet", "maker", "-btc-chain", "regtest",
             "-xseq-rpc", self.url("seq"), "-xseq-wallet", "maker", "-xstate-dir",
             os.path.join(self.options.tmpdir, "maker-state")]
        if pay_lock:
            a += ["-pay-lock-bin", PAYLOCK, "-pay-lock-service", "http://127.0.0.1:%d" % self.svc_port]
        return a

    def start_maker(self, name, side, pay_lock=True, *extra):
        self.maker = self.spawn(name, "seqob-maker", "-relay", self.relay_url, "-base", self.gold, "-quote", "BTC", "-side", side,
                                "-base-amount", WHOLE, "-quote-amount", SATS, "-maker-priv", KEY, "-expiry", "2h",
                                *self.maker_args(pay_lock), *extra)
        self.wait_said(self.maker, "OFFER_STATUS_OPEN")
        with open(self.maker.log, encoding="utf8") as f:
            self.offer = f.read().split(" offer ")[1].split()[0]

    def taker(self, name, side, *extra, service=None, wallet="taker"):
        return self.spawn(name, "seqob-cli", "xpay", "-relay", self.relay_url, "-side", side, "-asset", self.gold, "-offer-id", self.offer,
                          "-btc-rpc", self.url("btc"), "-btc-wallet", wallet, "-btc-chain", "regtest",
                          "-seq-rpc", self.url("seq"), "-seq-wallet", wallet, "-pay-lock-bin", PAYLOCK,
                          "-pay-lock-service", service or "http://127.0.0.1:%d" % self.svc_port,
                          "-state-file", os.path.join(self.options.tmpdir, name + ".json"), *extra)

    def record(self, name):
        with open(os.path.join(self.options.tmpdir, name), encoding="utf8") as f:
            return json.load(f)

    def maker_record(self, lock=None):
        d = os.path.join(self.options.tmpdir, "maker-state", "paylock")
        records = [self.record(os.path.join("maker-state", "paylock", f)) for f in os.listdir(d) if f.endswith(".json")]
        return [r for r in records if lock is None or (r.get("lock") or {}).get("txid") == lock][0]

    def end(self, p, timeout=120):
        self.wait_until(lambda: p.poll() is not None, timeout=timeout)
        with open(p.log, encoding="utf8") as f:
            return p.returncode, f.read()

    def payment(self, wallet):
        """The one swap payment waiting to be mined, which `wallet` made: no other transaction
        here (a collected payment, a wallet's coins split) carries a locktime."""
        def waiting():
            txs = [self.btc().getrawtransaction(t, True) for t in self.btc().getrawmempool()]
            return [t["txid"] for t in txs if t["locktime"]]
        self.wait_until(waiting, timeout=120)
        pool = waiting()
        assert_equal(len(pool), 1)
        assert self.btc(wallet).gettransaction(pool[0])["amount"] < 0
        return pool[0]

    # ----------------------------------------------------------------------- cases
    def case_buy(self):
        self.start_maker("maker", "sell")
        before, sats = self.balance("taker"), self.btc("maker").getbalance()
        t = self.taker("taker", "buy", "-amount", WHOLE // 4)
        pay = self.payment("taker")
        raw = self.btc().getrawtransaction(pay, True)
        s = self.record("taker.json")
        assert raw["locktime"] >= s["terms"]["floor"], raw["locktime"]
        assert_equal(self.btc("maker").getbalance(), sats)
        self.advance(1)
        code, out = self.end(t)
        assert code == 0 and "PAYMENT-LOCK SWAP DONE" in out, out[-1500:]
        self.wait_said(self.maker, "PAYMENT-LOCK SWAP SETTLED")
        got = self.balance("taker") - before
        assert Decimal("4.99") < got < 5, got
        # The bitcoin moved by itself to an ordinary address of the maker's wallet, less one small fee.
        self.advance(1)
        paid = self.btc("maker").getbalance() - sats
        assert Decimal(SATS // 4) / COIN - Decimal("0.00001") < paid < Decimal(SATS // 4) / COIN, paid
        claim = self.record("taker.json")["claim_txid"]
        assert self.node.getblockheader(self.node.getrawtransaction(claim, True)["blockhash"])["posfinal"]
        # So any ordinary send of the wallet can spend it: this one spends every coin it has.
        sent = self.btc("maker").sendall([self.address], None, "unset", 2)
        assert sent["complete"], sent
        # The maker rests the remainder.
        self.wait_until(lambda: self.active() == WHOLE - WHOLE // 4, timeout=30)

    def case_sell(self):
        self.start_maker("maker", "buy")
        before, sats = self.balance("maker"), self.btc("taker").getbalance()
        t = self.taker("taker", "sell")
        self.payment("maker")
        self.advance(1)
        code, out = self.end(t)
        assert code == 0 and "PAYMENT-LOCK SWAP PAID" in out, out[-1500:]
        self.wait_said(self.maker, "PAYMENT-LOCK SWAP SETTLED")
        self.wait_until(lambda: self.balance("maker") > before, timeout=60)
        got = self.balance("maker") - before
        assert Decimal("19.9") < got < 20, got
        self.advance(1)
        paid = self.btc("taker").getbalance() - sats
        assert Decimal(SATS) / COIN - Decimal("0.00001") < paid < Decimal(SATS) / COIN, paid

    def case_older(self):
        for side, taker_side in (("sell", "buy"), ("buy", "sell")):
            self.start_maker("older-" + side, side, pay_lock=False)
            code, out = self.end(self.taker("older-taker-" + taker_side, taker_side))
            assert code != 0 and "does not support the payment lock" in out, out[-1500:]
            assert not self.btc().getrawmempool()
            assert not os.path.exists(os.path.join(self.options.tmpdir, "older-taker-%s.json" % taker_side))
            self.maker.kill()
            self.maker.wait(timeout=30)
        # A hash-lock taker and a maker with the payment lock.
        self.start_maker("maker", "sell")
        t = self.spawn("xlift", "seqob-cli", "xlift", "-offer-id", self.offer, "-relay", self.relay_url, "-asset", self.gold, "-btc-rpc", self.url("btc"),
                       "-btc-wallet", "taker", "-btc-chain", "regtest", "-seq-rpc", self.url("seq"), "-seq-wallet", "taker",
                       "-state-file", os.path.join(self.options.tmpdir, "xlift.json"))
        self.wait_said(t, "BTC leg funded")
        # The hash lock waits for the anchor to pass its bitcoin leg, and for a buried anchor.
        for _ in range(20):
            if t.poll() is not None:
                break
            self.advance(1)
            time.sleep(6)
        code, out = self.end(t)
        assert code == 0 and "CROSS SWAP SETTLED" in out, out[-1500:]

    def refunded_after(self, s, p, text, record=None):
        """Bitcoin reaches the deadline; the lock comes home no sooner than 60 blocks on."""
        d = s["terms"]["deadline"]
        self.advance(max(0, d - self.btc().getblockcount()))
        first = self.first_anchored(d)
        self.wait_said(p, text, timeout=480)
        refund = self.height_of(self.maker_record(record)["refund_txid"])
        assert refund >= first + 60, (refund, first)
        self.wait_until(lambda: self.balance("maker") > 780, timeout=30)
        self.log.info("anchored at D in block %d, refunded in block %d", first, refund)

    def first_anchored(self, d):
        self.wait_until(lambda: self.node.getblockheader(self.node.getbestblockhash())["anchorheight"] >= d, timeout=60)
        h = self.node.getblockcount()
        while self.node.getblockheader(self.node.getblockhash(h - 1))["anchorheight"] >= d:
            h -= 1
        return h

    def case_unpaid(self):
        self.start_maker("maker", "sell")
        # A buyer whose completion service never answers does not pay.
        t = self.taker("taker", "buy", service="http://127.0.0.1:1")
        self.wait_said(t, "not paid yet")
        assert not self.btc().getrawmempool()
        s = self.record("taker.json")
        self.advance(s["terms"]["deadline"] - 3 - self.btc().getblockcount())
        code, out = self.end(t)
        assert code != 0 and "too close to the deadline" in out, out[-1500:]
        assert_equal(self.record("taker.json")["status"], "cancelled")
        assert not self.btc().getrawmempool()
        assert_equal(self.btc("taker").listlockunspent(), [])
        self.refunded_after(s, self.maker, "refunded in")

    def case_reorg(self):
        self.start_maker("maker", "sell")
        t = self.taker("taker", "buy")
        pay = self.payment("taker")
        s = self.record("taker.json")
        self.advance(2)   # the lock's own anchor stays under what is replaced below
        self.wait_said(self.maker, "PAYMENT-LOCK SWAP SETTLED")
        self.wait_until(lambda: self.maker.poll() is not None, timeout=60)   # a whole fill ends the maker
        self.wait_until(lambda: any(self.mined(c) for c in s["claims"]["txids"]), timeout=60)
        claim = [c for c in s["claims"]["txids"] if self.mined(c)][0]
        raw = self.node.getrawtransaction(claim)
        block = self.btc("taker").gettransaction(pay)["blockhash"]
        self.btc().invalidateblock(block)
        self.wait_until(lambda: pay in self.btc().getrawmempool(), timeout=20)
        self.btc().sendrawtransaction(s["payment"]["cancel"])
        self.advance(4)
        self.wait_until(lambda: not self.mined(claim), timeout=90)
        try:
            self.node.sendrawtransaction(raw)
            raise AssertionError("the claim of a payment that left Bitcoin was accepted")
        except JSONRPCException as e:
            assert "btcpay-not-in-anchor-chain" in e.error["message"], e.error
        resumed = self.spawn("resume", "seqob-maker", *self.maker_args(True), "-resume")
        self.wait_said(resumed, "resuming payment-lock seller")
        self.refunded_after(s, resumed, "refunded in")
        assert not self.mined(claim)
        assert t.poll() is None or t.returncode != 0 or "DONE" in open(t.log, encoding="utf8").read()

    # ------------------------------------------------------------- many takers, one maker
    def log_of(self, p):
        with open(p.log, encoding="utf8") as f:
            return f.read()

    def together(self, side, wants, services=None):
        """Every user takes its amount at the same moment, trying again while the relay says
        another lift holds the offer, as the web wallet does (nine tries, three seconds apart)."""
        runs = {u: [] for u in wants}

        def start(u):
            runs[u].append(self.taker("%s-%d" % (u, len(runs[u])), side, "-amount", wants[u], wallet=u,
                                      service=(services or {}).get(u)))
        for u in wants:
            start(u)
        end = time.time() + 27
        while time.time() < end:
            for u, r in runs.items():
                if r[-1].poll() is not None and "did not open the session" in self.log_of(r[-1]):
                    start(u)
            time.sleep(3)
        return {u: r[-1] for u, r in runs.items()}

    def payments(self):
        return sum(1 for t in self.btc().getrawmempool() if self.btc().getrawtransaction(t, True)["locktime"])

    def active(self):
        """What the book offers of this maker's order, in atoms (0: nothing). The order of a maker
        that was killed stays listed until it expires, and is refused when lifted."""
        with urllib.request.urlopen("%s/v1/market/%s/BTC/orderbook" % (self.relay_url, self.gold), timeout=10) as r:
            book = json.load(r)
        return sum(int(o.get("base_amount", 0)) for o in book.get("offers") or [] if o["offer_id"] == self.offer)

    def case_crowd(self):
        assert_equal(len([c for c in self.w["maker"].listunspent() if c["asset"] == self.gold]), 1)
        self.start_maker("maker", "sell")
        held = self.balance("maker")
        wants = {u: 2 * COIN for u in USERS[:6]}
        runs = self.together("buy", wants, {USERS[5]: "http://127.0.0.1:1"})
        try:
            self.wait_until(lambda: self.payments() >= 5, timeout=240)
        except AssertionError:
            for u, p in runs.items():
                self.log.info("%s: %s", u, self.log_of(p)[-300:])
            raise
        assert_equal(self.active(), WHOLE - 12 * COIN)
        self.advance(1)
        for u in USERS[:5]:
            code, out = self.end(runs[u])
            assert code == 0 and "PAYMENT-LOCK SWAP DONE" in out, out[-1500:]
            assert Decimal("1.99") < self.balance(u) < 2, self.balance(u)
        # The sixth has not paid and its lock stays open; the rest of the offer still trades.
        late = self.taker("late", "buy", "-amount", 8 * COIN, wallet=USERS[6])
        self.payment(USERS[6])
        assert_equal(self.active(), 0)
        self.advance(1)
        code, out = self.end(late)
        assert code == 0, out[-1500:]
        s = self.record(os.path.basename(runs[USERS[5]].log)[:-4] + ".json")
        self.refunded_after(s, self.maker, "refunded in", record=s["lock"]["txid"])
        # What came home is offered again, and nothing else left the maker.
        self.wait_until(lambda: self.active() == 2 * COIN, timeout=60)
        gone = held - self.balance("maker")
        assert 18 <= gone < Decimal("18.01"), gone

    def case_rush(self):
        self.start_maker("maker", "sell")
        runs = self.together("buy", {u: 8 * COIN for u in USERS[:3]})
        self.wait_until(lambda: self.payments() >= 2, timeout=240)
        self.advance(1)
        done = [self.end(p) for p in runs.values()]
        assert_equal(sorted(code == 0 for code, _ in done), [False, True, True])
        assert any("left" in out or "exceeds" in out for code, out in done if code), [o[-400:] for _, o in done]
        assert_equal(self.active(), 4 * COIN)

    def case_restart(self):
        self.start_maker("maker", "sell")
        t = self.taker("taker", "buy", "-amount", WHOLE // 4)
        self.payment("taker")
        self.maker.kill()
        self.maker.wait(timeout=30)
        self.start_maker("maker-2", "sell")
        self.wait_said(self.maker, "resuming payment-lock seller")
        self.advance(1)
        code, out = self.end(t)
        assert code == 0 and "PAYMENT-LOCK SWAP DONE" in out, out[-1500:]
        self.wait_until(lambda: self.maker_record().get("reported") and self.maker_record().get("collected"), timeout=90)
        with urllib.request.urlopen("%s/v1/markets" % self.relay_url, timeout=10) as r:
            assert Decimal(str(json.load(r)["markets"][0]["last_price"])) == Decimal("0.02")
        # The swap was not part of the new offer, which is whole.
        assert_equal(self.active(), WHOLE)
        self.advance(1)
        late = self.taker("late", "buy", "-amount", WHOLE // 4)
        self.payment("taker")
        self.advance(1)
        code, out = self.end(late)
        assert code == 0, out[-1500:]

    def case_sellers(self):
        self.start_maker("maker", "buy")
        before = self.balance("maker")
        runs = self.together("sell", {u: 2 * COIN for u in USERS[:5]})
        self.wait_until(lambda: self.payments() >= 5, timeout=240)
        self.advance(1)
        for u, p in runs.items():
            code, out = self.end(p)
            assert code == 0 and "PAYMENT-LOCK SWAP PAID" in out, out[-1500:]
        self.wait_until(lambda: self.balance("maker") > before + Decimal("9.9"), timeout=120)
        self.wait_until(lambda: self.active() == WHOLE - 10 * COIN, timeout=60)

    def mined(self, txid):
        try:
            return bool(self.height_of(txid))
        except JSONRPCException:
            return False

    def run_test(self):
        self.node = self.nodes[1]
        self.asset = self.node.dumpassetlabels()["bitcoin"]
        self.produce()
        self.wait_final(2)
        self.coin = self.genesis_coin()
        self.start_service()
        self.fund()
        self.start_relay()
        for case in CASES:
            self.log.info("case %s", case)
            getattr(self, "case_" + case)()


if __name__ == "__main__":
    PayLockSeqdex().main()
