#!/usr/bin/env python3
"""Simulated customers for the payment-lock makers: they buy and sell for on-chain bitcoin at
random sizes and times, and a share of them has the seller lock the asset and never pays.

  takers.py --config takers.json [--seconds N]

takers.json:
  cli, pay_lock_bin       the seqob-cli and paylock programs
  relay                   the order book's URL
  service                 the completion service of the customers that pay
  btc_rpc, seq_rpc        http://user:pass@host:port      btc_chain   testnet4 or regtest
  btc_wallet, seq_wallet  the customers' own wallets, never the maker's
  assets                  {"<asset id>": {"min": atoms, "max": atoms}}  the size of one swap
  every                   seconds between two customers, on average (600)
  walk_away               the share that never pays, 0 to 1 (0.1)
  sell                    the share that sells the asset instead of buying it (0.5)
  at_once                 the most swaps open together (4)     day_btc  the most bitcoin a day (0.1)
  dir                     where the swaps' records and log.jsonl go
  seed                    optional: the same customers again

A customer that walks away is one whose completion service never answers: seqob-cli then has the
lock and sends no payment. It costs the maker what a real one costs. Only for test networks.
"""

import argparse
import json
import os
import random
import subprocess
import sys
import time
import urllib.request

NOBODY = "http://127.0.0.1:1"        # no service answers here
COIN = 100_000_000


class Takers:
    def __init__(self, conf, now=time.time, rand=None):
        if conf["btc_chain"] not in ("testnet4", "regtest"):
            raise SystemExit("simulated customers are for test networks only")
        self.conf, self.now = conf, now
        self.rand = rand or random.Random(conf.get("seed"))
        self.open, self.spent, self.count = [], [], 0
        os.makedirs(conf["dir"], mode=0o700, exist_ok=True)
        self.log = os.path.join(conf["dir"], "log.jsonl")

    def book(self, asset):
        with urllib.request.urlopen("%s/v1/market/%s/BTC/orderbook" % (self.conf["relay"], asset), timeout=20) as r:
            return json.load(r).get("offers") or []

    def pick(self, offers, side, lim):
        """An offer among the three best that a customer on this side can take, and how much."""
        want = "TRADE_DIR_SELL" if side == "buy" else "TRADE_DIR_BUY"
        fit = []
        for o in offers:
            atoms, least = int(o.get("base_amount", 0)), max(int(o.get("min_fill") or 0), lim["min"])
            if o.get("trade_dir") != want or o.get("cross_chain") is None or int(o.get("expires_at_unix", 0)) < self.now() + 60:
                continue
            btc = int(o["want_amount"] if side == "buy" else o["offer_amount"])
            if atoms >= least and btc > 0:
                fit.append((btc / atoms, o, least, min(atoms, lim["max"])))
        fit.sort(key=lambda f: f[0], reverse=side == "sell")
        if not fit:
            return None
        price, o, least, most = self.rand.choice(fit[:3])
        # Small swaps are far more common than large ones.
        n = most if least >= most else round(least * (most / least) ** self.rand.random())
        return o, n, round(n * price)

    def start(self):
        asset = self.rand.choice(sorted(self.conf["assets"]))
        # Only a buyer can leave the maker's asset locked: a customer that sells locks its own.
        side = "sell" if self.rand.random() < self.conf.get("sell", 0.5) else "buy"
        plan = "walk" if side == "buy" and self.rand.random() < self.conf.get("walk_away", 0.1) / (1 - self.conf.get("sell", 0.5) or 1) else "pay"
        got = self.pick(self.book(asset), side, self.conf["assets"][asset])
        if not got:
            return self.note(plan=plan, side=side, asset=asset, end="no offer")
        o, atoms, sat = got
        day = self.now() - 86400
        self.spent = [x for x in self.spent if x[0] > day]
        if plan == "pay" and side == "buy":
            if sum(x[1] for x in self.spent) + sat > self.conf.get("day_btc", 0.1) * COIN:
                return self.note(plan=plan, side=side, asset=asset, end="daily limit")
            self.spent.append((self.now(), sat))
        self.count += 1
        name = "%d-%d" % (self.now(), self.count)
        state = os.path.join(self.conf["dir"], name + ".json")
        c = self.conf
        args = [c["cli"], "xpay", "-relay", c["relay"], "-side", side, "-asset", asset, "-offer-id", o["offer_id"],
                "-amount", atoms, "-btc-rpc", c["btc_rpc"], "-btc-wallet", c["btc_wallet"], "-btc-chain", c["btc_chain"],
                "-seq-rpc", c["seq_rpc"], "-seq-wallet", c["seq_wallet"], "-pay-lock-bin", c["pay_lock_bin"],
                "-pay-lock-service", c["service"] if plan == "pay" else NOBODY, "-state-file", state]
        out = open(os.path.join(c["dir"], name + ".log"), "w", encoding="utf8")
        p = subprocess.Popen([str(a) for a in args], stdout=out, stderr=out, cwd=c["dir"])
        out.close()
        self.open.append({"p": p, "state": state, "name": name, "said": False, "plan": plan, "side": side, "asset": asset,
                          "atoms": atoms, "sat": sat, "t": int(self.now())})

    def note(self, **v):
        with open(self.log, "a", encoding="utf8") as f:
            f.write(json.dumps({"t": int(self.now()), **v}) + "\n")

    def look(self):
        """Writes a swap down once its lock is known, and again when its customer is done."""
        for s in list(self.open):
            code, rec = s["p"].poll(), {}
            try:
                with open(s["state"], encoding="utf8") as f:
                    rec = json.load(f)
            except (OSError, ValueError):
                pass
            lock = (rec.get("lock") or {}).get("txid")
            line = {k: s[k] for k in ("name", "plan", "side", "asset", "atoms", "sat")}
            if lock and not s["said"]:
                s["said"] = True
                self.note(lock=lock, **line)
            if code is not None:
                self.open.remove(s)
                self.note(lock=lock, end=rec.get("status") or "refused", code=code, **line)

    def run(self, seconds=None):
        stop = self.now() + seconds if seconds else None
        due = self.now()
        while stop is None or self.now() < stop:
            self.look()
            if self.now() >= due:
                due = self.now() + self.rand.expovariate(1 / self.conf.get("every", 600))
                if len(self.open) < self.conf.get("at_once", 4):
                    try:
                        self.start()
                    except (OSError, ValueError, KeyError) as e:
                        print("no customer this time: %s" % e, file=sys.stderr, flush=True)
            time.sleep(1)
        self.look()


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--config", required=True)
    p.add_argument("--seconds", type=int)
    a = p.parse_args()
    with open(a.config, encoding="utf8") as f:
        conf = json.load(f)
    Takers(conf).run(a.seconds)


if __name__ == "__main__":
    main()
