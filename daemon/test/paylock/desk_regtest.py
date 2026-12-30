#!/usr/bin/env python3
"""The maker's ledger and the simulated customers (daemon/tools/makerdesk) on a real network: two
makers around a market price, customers that buy, sell and walk away for DESK_SECONDS, and then
the ledger's net result against what the maker's two wallets really gained.

Run as paylock_seqdex.py, whose variables it takes. DESK_KEEP=<dir> keeps the page and its data.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "tools", "makerdesk")]
import ledger  # noqa: E402
import paylock_seqdex  # noqa: E402
from paylock_seqdex import BIN, COIN, JSONRPCException, KEY, PAYLOCK, PayLockSeqdex  # noqa: E402

SECONDS = int(os.environ.get("DESK_SECONDS", "100"))
FAIR = 2_000_000                        # satoshis for one GOLD
FEED = {"tBTC": {"price": 50_000}, "GOLD": {"price": 1_000}}


class Feed(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(FEED).encode())

    def log_message(self, *a):
        pass


class Desk(PayLockSeqdex):
    def set_test_params(self):
        super().set_test_params()

    def make(self, side, price):
        a = self.maker_args(True)
        a[a.index("-xstate-dir") + 1] = os.path.join(self.options.tmpdir, "state-" + side)
        key = {"sell": KEY, "buy": "22" * 32}[side]
        m = self.spawn("maker-" + side, "seqob-maker", "-relay", self.relay_url, "-base", self.gold, "-quote", "BTC", "-side", side,
                       "-base-amount", 20 * COIN, "-quote-amount", 20 * price, "-maker-priv", key, "-expiry", "2h", *a)
        self.wait_said(m, "OFFER_STATUS_OPEN")

    def holds(self):
        """What the maker's wallets hold, in satoshis at the market price."""
        b, s = self.btc("maker").getbalances()["mine"], self.w["maker"].getbalances()["mine"]
        gold = sum(Decimal(str((s[k] or {}).get(self.gold, 0))) for k in ("trusted", "untrusted_pending"))
        return int((b["trusted"] + b["untrusted_pending"]) * COIN + gold * FAIR)

    def splits(self):
        """The fees of the transactions that only split the maker's funds into more UTXOs: they
        belong to no swap."""
        ids = set()
        for side in ("sell", "buy"):
            with open(os.path.join(self.options.tmpdir, "maker-%s.log" % side), encoding="utf8") as f:
                ids |= set(re.findall(r"split the wallet's funds into \d+ coins in ([0-9a-f]{64})", f.read()))
        btc = seq = 0
        for t in ids:
            try:
                btc += int(-self.btc("maker").gettransaction(t)["fee"] * COIN)
            except JSONRPCException:
                g = self.w["maker"].gettransaction(t, True, True)["decoded"]
                seq += sum(int(Decimal(str(o["value"])) * FAIR) for o in g["vout"] if o["scriptPubKey"]["type"] == "fee")
        return btc, seq

    def records(self):
        out = []
        for side in ("sell", "buy"):
            d = os.path.join(self.options.tmpdir, "state-" + side, "paylock")
            for f in os.listdir(d) if os.path.isdir(d) else []:
                if f.endswith(".json"):
                    with open(os.path.join(d, f), encoding="utf8") as h:
                        r = json.load(h)
                    if (r.get("lock") or {}).get("txid"):
                        out.append(r)
        return out

    def run_test(self):
        paylock_seqdex.CASES.clear()
        super().run_test()               # the network, the service, the two wallets and the relay
        tmp = self.options.tmpdir
        feed = ThreadingHTTPServer(("127.0.0.1", 0), Feed)
        threading.Thread(target=feed.serve_forever, daemon=True).start()
        out = os.path.join(tmp, "page")
        os.makedirs(out)
        shutil.copy(os.path.join(HERE, "..", "..", "tools", "makerdesk", "index.html"), out)
        before = self.holds()
        self.make("sell", FAIR * 201 // 200)          # half a percent each side
        self.make("buy", FAIR * 199 // 200)
        runs = os.path.join(tmp, "takers")
        with open(os.path.join(tmp, "takers.json"), "w", encoding="utf8") as f:
            json.dump(dict(cli=os.path.join(BIN, "seqob-cli"), pay_lock_bin=PAYLOCK, relay=self.relay_url,
                           service="http://127.0.0.1:%d" % self.svc_port, btc_rpc=self.url("btc"), seq_rpc=self.url("seq"),
                           btc_chain="regtest", btc_wallet="taker", seq_wallet="taker", every=9, walk_away=0.2, sell=0.4,
                           at_once=5, day_btc=3, dir=runs, seed=int(os.environ.get("DESK_SEED", "3")),
                           assets={self.gold: {"min": COIN // 20, "max": 3 * COIN}}), f)
        conf = dict(state_dirs=[os.path.join(tmp, "state-" + s) for s in ("sell", "buy")], btc_rpc=self.url("btc") + "/wallet/maker",
                    seq_rpc=self.url("seq") + "/wallet/maker", prices="http://127.0.0.1:%d/" % feed.server_port, btc_key="tBTC",
                    assets={self.gold: dict(ticker="GOLD", precision=8, key="GOLD")}, bots=[os.path.join(runs, "log.jsonl")],
                    db=os.path.join(tmp, "ledger.db"), out=out, network="regtest")
        book = ledger.Ledger(conf)
        book.run_once()
        t = subprocess.Popen([sys.executable, os.path.join(HERE, "..", "..", "tools", "makerdesk", "takers.py"), "--config",
                              os.path.join(tmp, "takers.json"), "--seconds", str(SECONDS)])
        self.procs.append(t)
        while t.poll() is None:
            time.sleep(6)
            self.advance(1)
            book.run_once()
        got = book.report()["views"]["all"]["spans"]["all"]
        self.log.info("customers gone: %s paid, %s open", got["swaps"], got["open"])
        # The locks nobody paid come home, and every payment is buried.
        last = max(r["terms"]["deadline"] for r in self.records())
        while self.btc().getblockcount() < last + 1:
            self.advance(1)
            time.sleep(0.5)
        self.wait_until(lambda: self.over(book), timeout=600)
        self.advance(2)
        time.sleep(3)
        data = book.run_once()
        k = data["views"]["all"]["spans"]["all"]
        btc, seq = self.splits()
        real, said = self.holds() - before, round(k["net"])
        self.log.info("ledger %s, wallets %s, splitting funds %s + %s", said, real, btc, seq)
        self.log.info(json.dumps(k))
        assert not data["problems"], data["problems"]
        assert k["swaps"] >= 3 and k["unpaid"] >= 1 and not k["open"] and not k["unpriced"] and not k["fees_unknown"], k
        assert data["views"]["user"]["spans"]["all"]["swaps"] == 0, "a simulated customer is not told apart"
        keep = os.environ.get("DESK_KEEP")
        if keep:
            shutil.copytree(out, keep, dirs_exist_ok=True)
        assert abs(real + btc + seq - said) <= k["swaps"] + k["unpaid"] + 2, (real, btc, seq, said)

    def over(self, book):
        self.advance(1)
        book.run_once()
        time.sleep(3)
        return all(r["status"] in ledger.ENDED for r in self.records())


if __name__ == "__main__":
    Desk().main()
