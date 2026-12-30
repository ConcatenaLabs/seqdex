#!/usr/bin/env python3
"""What a maker earns and pays on its payment-lock swaps (asset for on-chain bitcoin).

It reads the records seqob-maker writes under <-xstate-dir>/paylock, the maker's two node
wallets and a price feed, and writes data.json for index.html beside it. It changes nothing
and moves nothing. The records hold the maker's keys: none of them, and no address, is copied.

  ledger.py --config desk.json [--once]

desk.json:
  state_dirs   the makers' -xstate-dir directories
  btc_rpc      http://user:pass@host:port/wallet/<name>    the wallet that pays and collects bitcoin
  seq_rpc      the same for the Sequentia node
  prices       the price server's /prices (each entry's "price", in one currency)
  btc_key      the feed's key for bitcoin (tBTC on testnet)
  assets       {"<asset id>": {"ticker": "GOLD", "precision": 8, "key": "GOLD"}}
  bots         optional: the logs takers.py writes, to tell its swaps from other people's
  db, out      the ledger's own database, and the directory of the page
  every        seconds between two readings (60)

A swap is valued at the feed's price when the maker agreed to it: the spread earned is the
swap's price against that. What the feed did not say is left out and counted, never guessed.
"""

import argparse
import base64
import glob
import json
import os
import sqlite3
import sys
import tempfile
import time
import urllib.parse
import urllib.request

COIN = 100_000_000
NEAR = 900            # a price is a swap's if it was read within these seconds of it
ENDED = ("done", "refunded", "cancelled", "lost")
KEEP_PRICES = 120 * 86400


class RpcError(Exception):
    pass


class Rpc:
    def __init__(self, url):
        u = urllib.parse.urlsplit(url)
        self.auth = "Basic " + base64.b64encode(("%s:%s" % (urllib.parse.unquote(u.username or ""),
                                                            urllib.parse.unquote(u.password or ""))).encode()).decode()
        self.url = "%s://%s:%d%s" % (u.scheme, u.hostname, u.port, u.path or "/")

    def __call__(self, method, *params):
        body = json.dumps({"id": 1, "method": method, "params": params}).encode()
        req = urllib.request.Request(self.url, body, {"Authorization": self.auth, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                got = json.load(r)
        except urllib.error.HTTPError as e:
            try:
                got = json.load(e)
            except ValueError:
                raise RpcError("HTTP %d" % e.code) from e
        if got.get("error"):
            raise RpcError(got["error"].get("message", "error"))
        return got["result"]


def sats(v):
    return round(float(v) * COIN)


class Ledger:
    def __init__(self, conf, btc=None, seq=None, now=time.time):
        self.conf, self.now = conf, now
        self.btc = btc or Rpc(conf["btc_rpc"])
        self.seq = seq or Rpc(conf["seq_rpc"])
        self.assets = conf["assets"]
        self.db = sqlite3.connect(conf["db"])
        self.db.execute("CREATE TABLE IF NOT EXISTS swap (id TEXT PRIMARY KEY, v TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS price (t INTEGER, asset TEXT, sats REAL, PRIMARY KEY (asset, t))")
        self.db.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")
        self.wrong = []

    # ------------------------------------------------------------------ prices
    def read_prices(self):
        with urllib.request.urlopen(self.conf["prices"], timeout=20) as r:
            feed = json.load(r)
        return {k: float(v["price"] if isinstance(v, dict) else v) for k, v in feed.items()}

    def keep_prices(self, feed):
        """Satoshis for one atom of each asset, as the feed has them now."""
        t, btc = int(self.now()), feed.get(self.conf["btc_key"], 0)
        for asset, a in self.assets.items():
            p = feed.get(a["key"], 0)
            if btc > 0 and p > 0:
                self.db.execute("INSERT OR REPLACE INTO price VALUES (?,?,?)",
                                (t, asset, p / btc * COIN / 10 ** a["precision"]))
        self.db.execute("DELETE FROM price WHERE t < ?", (t - KEEP_PRICES,))

    def price(self, asset, t):
        if not t:
            return None
        row = self.db.execute("SELECT sats FROM price WHERE asset=? AND t BETWEEN ? AND ? ORDER BY abs(t-?) LIMIT 1",
                              (asset, t - NEAR, t + NEAR, t)).fetchone()
        return row and row[0]

    # ------------------------------------------------------------------ chains
    def seq_tx(self, txid):
        """(block time or None, {asset: atoms of fee}) of a transaction, or None when the node
        does not have it."""
        try:
            t = self.seq("gettransaction", txid, True, True)
            t = dict(t["decoded"], blocktime=t.get("blocktime"))
        except RpcError:
            try:
                t = self.seq("getrawtransaction", txid, True)
            except RpcError:
                return None
        fees = {}
        for o in t["vout"]:
            if o["scriptPubKey"].get("type") == "fee":
                fees[o["asset"]] = fees.get(o["asset"], 0) + sats(o["value"])
        return t.get("blocktime"), fees

    def btc_tx(self, txid):
        try:
            return self.btc("gettransaction", txid, True, True)
        except RpcError:
            return None

    def collected_fee(self, swap):
        """The fee of the transaction that moved the bitcoin received to an ordinary address."""
        paid = swap["paid_by"]
        since = (self.btc_tx(paid) or {}).get("blockhash", "")
        # It goes to a change address, which the node lists only when asked to (Bitcoin Core 24).
        for txid in {t["txid"] for t in self.btc("listsinceblock", since, 1, True, False, True)["transactions"]}:
            got = self.btc_tx(txid)
            spent = got and got["decoded"]["vin"]
            if spent and len(spent) == 1 and spent[0].get("txid") == paid:
                return swap["price_sat"] - sum(sats(o["value"]) for o in got["decoded"]["vout"])
        return None

    # ------------------------------------------------------------------- swaps
    def swaps(self):
        return {i: json.loads(v) for i, v in self.db.execute("SELECT id, v FROM swap")}

    def read_records(self):
        known, t = self.swaps(), int(self.now())
        for d in self.conf["state_dirs"]:
            for path in sorted(glob.glob(os.path.join(d, "paylock", "*.json"))):
                sid = os.path.basename(path)[:-5]
                try:
                    with open(path, encoding="utf8") as f:
                        r = json.load(f)
                    self.read_record(sid, r, known.get(sid), t)
                except (OSError, ValueError, KeyError, TypeError, RpcError, urllib.error.URLError) as e:
                    self.wrong.append("%s: %s" % (sid[:12], type(e).__name__ if isinstance(e, KeyError) else e))

    def read_record(self, sid, r, s, t):
        terms, lock = r.get("terms"), r.get("lock") or {}
        if not terms or not lock.get("txid"):
            return                                       # a price given, and no asset set aside
        if s and s.get("closed"):
            return
        s = s or {"id": sid, "seen": t, "steps": {}}
        s.update(side="sell" if r["role"] == "seller" else "buy", asset=terms["asset"], atoms=int(terms["atoms"]),
                 price_sat=int(terms["price_sat"]), lock=lock["txid"], status=r["status"],
                 paid_by=r.get("paid_by") or (r.get("payment") or {}).get("txid"),
                 claim=r.get("claim_txid"), refund=r.get("refund_txid"))
        s["steps"].setdefault(r["status"], t)
        self.fees(s, r)
        s["start"] = min(x for x in (s["seen"], s.get("locked_at")) if x)
        s["mid"] = s.get("mid") or self.price(s["asset"], s["start"])
        end = s.get("spent_at") or (s["steps"][r["status"]] if r["status"] in ENDED else None)
        if end:
            s["end"], s["mid_end"] = end, s.get("mid_end") or self.price(s["asset"], end)
        s["closed"] = r["status"] in ENDED and self.settled(s)
        self.db.execute("INSERT OR REPLACE INTO swap VALUES (?,?)", (sid, json.dumps(s)))

    def fees(self, s, r):
        """The network fees this maker paid: seq {asset: atoms}, btc sats. `missing` names what is
        still unknown."""
        seq, btc, missing = {}, 0, []

        def add(txid, ours=True):
            got = txid and self.seq_tx(txid)
            if not got:
                return None
            if ours:
                for a, n in got[1].items():
                    seq[a] = seq.get(a, 0) + n
            return got[0]
        if s["side"] == "sell":
            s["locked_at"] = add(s["lock"])
            if s["locked_at"] is None:
                missing.append("lock")
            if s["refund"]:
                s["spent_at"] = add(s["refund"])
                if s["spent_at"] is None:
                    missing.append("refund")
            elif s["claim"]:
                s["spent_at"] = add(s["claim"], ours=False)      # the buyer pays the claim
            if s["status"] in ("paid", "done"):
                if r.get("collected") and s.get("collect_fee") is None:
                    s["collect_fee"] = self.collected_fee(s)
                if s.get("collect_fee") is None:
                    missing.append("collect")
                btc += s.get("collect_fee") or 0
        else:
            s["locked_at"] = add(s["lock"], ours=False)
            pay = r.get("payment") or {}
            if pay:
                got = self.btc_tx(pay["txid"])
                if got and got.get("confirmations", 0) > 0:
                    btc += sats(-got["fee"])
                elif s["status"] == "cancelled" and pay.get("cancel"):
                    back = self.btc_tx(self.btc("decoderawtransaction", pay["cancel"])["txid"])
                    if back and back.get("confirmations", 0) > 0:
                        btc += sats(-back["fee"])
                else:
                    missing.append("payment")
            if s["claim"]:
                s["spent_at"] = add(s["claim"])
                if s["spent_at"] is None:
                    missing.append("claim")
        s["fee_seq"], s["fee_btc"], s["missing"] = seq, btc, missing

    def settled(self, s):
        return not s["missing"] or self.now() - s["steps"][s["status"]] > 7 * 86400

    # ------------------------------------------------------------------ figures
    def bots(self):
        """{lock txid: "pay" or "walk"} of the swaps takers.py made."""
        out = {}
        for path in self.conf.get("bots", []):
            try:
                with open(path, encoding="utf8") as f:
                    for line in f:
                        try:
                            v = json.loads(line)
                        except ValueError:
                            continue
                        if v.get("lock"):
                            out[v["lock"]] = v["plan"]
            except OSError as e:
                self.wrong.append("bots: %s" % e)
        return out

    def value(self, s, bots):
        """One swap for the page: amounts in satoshis at the price when it was agreed."""
        a = self.assets.get(s["asset"], {"ticker": s["asset"][:8], "precision": 8})
        mid = s.get("mid")
        outcome = {"done": "sold" if s["side"] == "sell" else "bought", "paid": "settling", "refunded": "unpaid",
                   "cancelled": "cancelled", "lost": "lost"}.get(s["status"], "open")
        if s["status"] == "paid" and s["side"] == "buy":
            outcome = "open"
        fee, unknown = s["fee_btc"], bool(s["missing"]) and outcome != "open"
        for asset, n in s["fee_seq"].items():
            p = self.price(asset, s["start"]) if asset != s["asset"] else mid
            if p is None:
                unknown = True
            else:
                fee += n * p
        worth = None if mid is None else s["atoms"] * mid
        spread = None
        if outcome in ("sold", "bought", "settling") and worth is not None:
            spread = s["price_sat"] - worth if s["side"] == "sell" else worth - s["price_sat"]
        net = None
        if outcome == "lost":
            net = -s["price_sat"] - fee                  # paid too late: the bitcoin went, no asset came
        elif outcome in ("unpaid", "cancelled"):
            net = -fee
        elif spread is not None:
            net = spread - fee
        end = s.get("end") or (int(self.now()) if s["side"] == "sell" else None)
        held = max(0, end - s["locked_at"]) if s["side"] == "sell" and s.get("locked_at") and end else None
        move = None
        if mid and s.get("mid_end"):
            move = (s["mid_end"] / mid - 1) * 1e4
        return {"id": s["id"][:12], "t": s["start"], "side": s["side"], "ticker": a["ticker"],
                "amount": s["atoms"] / 10 ** a["precision"], "price_sat": s["price_sat"], "outcome": outcome,
                "spread": spread, "fee": fee, "fee_known": not unknown, "net": net, "held": held,
                "worth": worth, "move_bps": move, "who": {"pay": "bot", "walk": "bot"}.get(bots.get(s["lock"]), "user"),
                "lock": s["lock"], "bitcoin": s["paid_by"]}

    @staticmethod
    def totals(rows):
        done = [r for r in rows if r["outcome"] in ("sold", "bought", "settling")]
        unpaid = [r for r in rows if r["outcome"] == "unpaid"]
        vol = sum(r["price_sat"] for r in done)
        fees = sum(r["fee"] for r in rows if r["outcome"] != "open")
        spread = sum(r["spread"] or 0 for r in done)
        ended = len(done) + len(unpaid)
        held = [r for r in rows if r["held"] and r["worth"]]
        return {
            "swaps": len(done), "volume": vol, "spread": spread, "fees": fees,
            "fees_unpaid": sum(r["fee"] for r in unpaid), "net": sum(r["net"] or 0 for r in rows if r["outcome"] != "open"),
            "unpaid": len(unpaid), "unpaid_share": len(unpaid) / ended if ended else None,
            "lost": sum(1 for r in rows if r["outcome"] == "lost"),
            "spread_bps": spread / vol * 1e4 if vol else None, "even_bps": fees / vol * 1e4 if vol else None,
            "held_unpaid_btc_hours": sum(r["worth"] * r["held"] for r in held if r["outcome"] == "unpaid") / COIN / 3600,
            "open": sum(1 for r in rows if r["outcome"] == "open"),
            "open_worth": sum(r["worth"] or 0 for r in rows if r["outcome"] == "open" and r["side"] == "sell"),
            "unpriced": sum(1 for r in rows if r["outcome"] in ("sold", "bought", "settling") and r["spread"] is None),
            "fees_unknown": sum(1 for r in rows if not r["fee_known"]),
        }

    def report(self):
        now, bots = int(self.now()), self.bots()
        rows = sorted((self.value(s, bots) for s in self.swaps().values()), key=lambda r: -r["t"])
        midnight = now - now % 86400
        spans = {"today": midnight, "7d": now - 7 * 86400, "30d": now - 30 * 86400, "all": 0}
        views = {}
        for who in ("all", "user", "bot"):
            mine = [r for r in rows if who == "all" or r["who"] == who]
            days = []
            for d in range(29, -1, -1):
                a = midnight - d * 86400
                got = [r for r in mine if a <= r["t"] < a + 86400]
                k = self.totals(got)
                days.append({"t": a, "net": k["net"], "spread": k["spread"], "fees": k["fees"], "swaps": k["swaps"], "unpaid": k["unpaid"]})
            views[who] = {"spans": {n: self.totals([r for r in mine if r["t"] >= a]) for n, a in spans.items()},
                          "assets": {t: self.totals([r for r in mine if r["ticker"] == t]) for t in sorted({r["ticker"] for r in mine})},
                          "days": days}
        since = self.db.execute("SELECT v FROM meta WHERE k='since'").fetchone()
        return {"updated": now, "since": int(since[0]) if since else now, "network": self.conf.get("network", "testnet"),
                "explorer": self.conf.get("explorer"), "views": views, "swaps": rows[:200], "problems": self.problems()}

    def problems(self):
        """What could not be read, for a page anyone may open: which part, never the error, which
        can name files and hosts. The errors go to the log."""
        kinds = {w.split(":")[0] if w.startswith(("prices:", "bots:")) else "swap" for w in self.wrong}
        return [{"prices": "the market prices", "bots": "the simulated customers' log", "swap": "some swaps"}[k] for k in sorted(kinds)]

    def run_once(self):
        self.wrong = []
        self.db.execute("INSERT OR IGNORE INTO meta VALUES ('since', ?)", (str(int(self.now())),))
        try:
            self.keep_prices(self.read_prices())
        except (OSError, ValueError, KeyError, TypeError) as e:
            self.wrong.append("prices: %s" % e)
        self.read_records()
        self.db.commit()
        out = self.report()
        write(os.path.join(self.conf["out"], "data.json"), out)
        return out


def write(path, v):
    """In one step, so a reader never sees half a file."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".")
    with os.fdopen(fd, "w", encoding="utf8") as f:
        json.dump(v, f, separators=(",", ":"))
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--config", required=True)
    p.add_argument("--once", action="store_true")
    a = p.parse_args()
    with open(a.config, encoding="utf8") as f:
        conf = json.load(f)
    ledger = Ledger(conf)
    while True:
        ledger.run_once()
        for w in sorted(set(ledger.wrong)):
            print(w, file=sys.stderr, flush=True)
        if a.once:
            return
        time.sleep(conf.get("every", 60))


if __name__ == "__main__":
    main()
