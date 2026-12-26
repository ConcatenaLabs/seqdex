#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license.
"""SeqOB covenant FILL leaf: no issuance or reissuance on the covenant input.

On Sequentia, spending an explicit reissuance token in a transaction input is
the sole authority to mint additional units of the underlying asset. Because
the resting order's FILL leaf is keyless (no maker signature), the leaf checks

    OP_PUSHCURRENTINPUTINDEX OP_INSPECTINPUTISSUANCE OP_0 OP_EQUALVERIFY

so no filler can attach a reissuance or new asset issuance to the covenant
input.

Every order address and FILL witness here is derived by SeqDEX's Go builder
(`seqob-covenant derive`), asserted byte-identical to `seqob_covenant.py`, and
checked by `seqob-covenant check`. Every rejection is forced into a block with
`generateblock` (`-par=1`) so consensus itself, not only mempool policy,
refuses it:

  PASS   normal full fill of a resting order offering an explicit reissuance
         token (no issuance attached)
  PASS   partial fill of a reissuance-token order, then full fill of its
         remainder (no issuance attached)
  REJECT full fill of a reissuance-token order with a reissuance attached to
         the covenant input (mempool, forced block, and `seqob-covenant check`)
  REJECT partial fill of a reissuance-token order with a reissuance attached
         to the covenant input (mempool, forced block, and `check`)
  REJECT full fill of an ordinary asset order with a new asset issuance
         attached to the covenant input (mempool, forced block, and `check`)
  PASS   multi-order fill (k=0 whole, k=1 partial) where a separate non-covenant
         input (input 2) carries a new Sequentia asset issuance, proving the
         check scopes strictly to the covenant input (as an Arca fill round
         needs)
"""

import json
import os
import subprocess
from decimal import Decimal

import seqob_env  # noqa: F401  (puts the node's test_framework on sys.path)
from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, satoshi_round, BITCOIN_ASSET
from test_framework.key import compute_xonly_pubkey, generate_privkey
from test_framework.messages import (
    COIN, CAssetIssuance, COutPoint, CTransaction, CTxIn, CTxInWitness,
    CTxOut, CTxOutAsset, CTxOutValue, uint256_from_str, tx_from_hex,
)
from test_framework.script import CScript, OP_1, taproot_construct

import seqob_covenant as cov

FEE = 5000


def go_bin():
    return seqob_env.go_bin()


def seqdex_dir():
    return seqob_env.seqdex_dir()


class SeqObCovenantIssuanceTest(BitcoinTestFramework):

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [[
            "-initialfreecoins=2100000000000000",
            "-anyonecanspendaremine=1",
            "-blindedaddresses=0",
            "-validatepegin=0",
            "-con_parent_chain_signblockscript=51",
            "-con_any_asset_fees=1",
            "-maxtxfee=100.0",
            "-txindex=1",
            "-par=1",
        ]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        if not os.path.exists(go_bin()):
            raise SkipTest("Go toolchain not found at %s (set GO_BIN)" % go_bin())
        if not os.path.isdir(os.path.join(seqdex_dir(), "daemon")):
            raise SkipTest("seqdex daemon dir not found at %s (set SEQDEX_DIR)"
                           % os.path.join(seqdex_dir(), "daemon"))

    def setup_network(self, split=False):
        self.setup_nodes()

    # --- Go CLI bridge -----------------------------------------------------

    def build_tool(self):
        go = go_bin()
        outdir = os.path.join(self.options.tmpdir, "seqob-bins")
        os.makedirs(outdir, exist_ok=True)
        env = dict(os.environ)
        env["PATH"] = os.path.dirname(go) + os.pathsep + env.get("PATH", "")
        out = os.path.join(outdir, "seqob-covenant")
        self.log.info("building seqob-covenant ...")
        subprocess.run([go, "build", "-o", out, "./cmd/seqob-covenant"],
                       cwd=os.path.join(seqdex_dir(), "daemon"), env=env, check=True)
        return out

    def tool(self, args):
        p = subprocess.run([self.tool_bin] + args, capture_output=True, text=True)
        if p.returncode != 0:
            raise AssertionError("seqob-covenant %s: %s" % (args[0], p.stderr))
        return json.loads(p.stdout)

    def derive_order(self, asset_a, asset_b, rate_num, rate_den, min_lot, maker_prog, expiry, maker_x):
        """Derive the order through Go seqob-covenant and assert byte-identity with Python."""
        d = self.tool([
            "derive",
            "-a", asset_a.hex(), "-b", asset_b.hex(),
            "-num", str(rate_num), "-den", str(rate_den),
            "-minlot", str(min_lot),
            "-prog", maker_prog.hex(),
            "-expiry", str(expiry),
            "-makerx", maker_x.hex(),
        ])
        tap, fill, refund = cov.order_taptree(
            asset_a, asset_b, rate_num, rate_den, maker_prog, min_lot, expiry, maker_x)
        assert_equal(d["fill_leaf"], bytes(fill).hex())
        assert_equal(d["refund_leaf"], bytes(refund).hex())
        assert_equal(d["scriptpubkey"], bytes(tap.scriptPubKey).hex())
        assert_equal(d["control_block"], cov.control_block(tap, "fill").hex())
        return {
            "asset_a": asset_a, "asset_b": asset_b,
            "rate_num": rate_num, "rate_den": rate_den, "min_lot": min_lot,
            "maker_prog": maker_prog, "expiry": expiry, "maker_x": maker_x,
            "fill_leaf": bytes.fromhex(d["fill_leaf"]),
            "control_block": bytes.fromhex(d["control_block"]),
            "spk": bytes.fromhex(d["scriptpubkey"]),
        }

    def check_fill(self, order, tx_hex, k, locked):
        return self.tool([
            "check",
            "-a", order["asset_a"].hex(), "-b", order["asset_b"].hex(),
            "-num", str(order["rate_num"]), "-den", str(order["rate_den"]),
            "-minlot", str(order["min_lot"]),
            "-prog", order["maker_prog"].hex(),
            "-expiry", str(order["expiry"]),
            "-makerx", order["maker_x"].hex(),
            "-tx", tx_hex, "-k", str(k), "-locked", str(locked),
        ])

    # --- node helpers ------------------------------------------------------

    def wallet_spk(self):
        addr = self.nodes[0].getnewaddress()
        unconf = self.nodes[0].getaddressinfo(addr)["unconfidential"]
        return bytes.fromhex(self.nodes[0].getaddressinfo(unconf)["scriptPubKey"])

    def asset_out(self, display_hex):
        return b"\x01" + bytes.fromhex(display_hex)[::-1]

    def ctxout(self, amount, spk, asset_out):
        return CTxOut(nValue=CTxOutValue(amount), scriptPubKey=spk, nAsset=CTxOutAsset(asset_out))

    def fresh_segwit_utxo(self, amount, asset_display=None):
        """Create and lock a distinct segwit v0 UTXO so repeated calls never alias."""
        node = self.nodes[0]
        bech = node.getnewaddress("", "bech32")
        info = node.getaddressinfo(bech)
        unconf = info["unconfidential"]
        want_spk = node.getaddressinfo(unconf)["scriptPubKey"]
        want_atoms = int(satoshi_round(amount) * COIN)
        if asset_display is None:
            txid = node.sendtoaddress(address=unconf, amount=amount, fee_asset_label=BITCOIN_ASSET)
            target = BITCOIN_ASSET
        else:
            txid = node.sendtoaddress(address=unconf, amount=amount, assetlabel=asset_display,
                                      fee_asset_label=BITCOIN_ASSET)
            target = asset_display
        self.generate(node, 1)
        for u in node.listunspent():
            if (u["txid"] == txid and u["asset"] == target
                    and int(satoshi_round(u["amount"]) * COIN) == want_atoms
                    and u["scriptPubKey"] == want_spk and u["spendable"]):
                assert node.lockunspent(False, [{"txid": u["txid"], "vout": u["vout"]}])
                return u
        raise AssertionError("no fresh segwit utxo for %s in tx %s" % (target, txid))

    def legacy_order(self, asset_a, asset_b, rate_num, rate_den, min_lot, maker_prog, expiry, maker_x):
        """Derive the pre-issuance-guard order (same FILL leaf minus the 4-byte
        OP_PUSHCURRENTINPUTINDEX OP_INSPECTINPUTISSUANCE OP_0 OP_EQUALVERIFY prefix)
        for isolation controls proving the rejection is caused solely by that guard."""
        fill = bytes(cov.build_fill_leaf(asset_a, asset_b, rate_num, rate_den, maker_prog, min_lot))
        assert_equal(fill[:4], bytes.fromhex("cdcc0088"))
        legacy_fill = CScript(fill[4:])
        refund = cov.build_refund_leaf(expiry, maker_x)
        tap = taproot_construct(cov.NUMS, [("fill", legacy_fill), ("refund", refund)])
        return {
            "fill_leaf": bytes(legacy_fill),
            "control_block": cov.control_block(tap, "fill"),
            "spk": bytes(tap.scriptPubKey),
        }

    def fund_utxo(self, asset_display, amount_atoms, dest_spk):
        node = self.nodes[0]
        utxo = [u for u in node.listunspent()
                if u["asset"] == asset_display
                and int(satoshi_round(u["amount"]) * COIN) >= amount_atoms
                and u["spendable"]][0]
        u_in = int(satoshi_round(utxo["amount"]) * COIN)
        btc = self.fresh_segwit_utxo(1)
        btc_in = int(satoshi_round(btc["amount"]) * COIN)
        a_out = self.asset_out(asset_display)

        tx = CTransaction()
        tx.nVersion = 2
        tx.vin.append(CTxIn(COutPoint(int(utxo["txid"], 16), utxo["vout"])))
        tx.vin.append(CTxIn(COutPoint(int(btc["txid"], 16), btc["vout"])))
        tx.vout.append(self.ctxout(amount_atoms, dest_spk, a_out))
        if u_in > amount_atoms:
            tx.vout.append(self.ctxout(u_in - amount_atoms, self.wallet_spk(), a_out))
        tx.vout.append(self.ctxout(btc_in - FEE, self.wallet_spk(), self.BTC_OUT))
        tx.vout.append(CTxOut(CTxOutValue(FEE)))
        signed = node.signrawtransactionwithwallet(tx.serialize().hex())
        assert signed["complete"], signed
        txid = node.sendrawtransaction(signed["hex"])
        self.generate(node, 1)
        return (txid, 0, amount_atoms)

    def assert_consensus_rejected(self, tx, want_reason):
        """Assert BOTH mempool and forced consensus block reject tx with want_reason."""
        node = self.nodes[0]
        tx_hex = tx.serialize().hex()
        res = node.testmempoolaccept([tx_hex])[0]
        assert not res["allowed"], "mempool unexpectedly accepted: %s" % res
        reason = res.get("reject-reason", "")
        self.log.info("  mempool reject: %s", reason)
        assert want_reason in reason, "expected %r in mempool reject %r" % (want_reason, reason)

        # Force into a block so consensus itself (not relay policy) is proven to reject.
        height_before = node.getblockcount()
        try:
            node.generateblock(node.getnewaddress(), [tx_hex], invalid_call=False)
        except JSONRPCException as e:
            msg = str(e)
            self.log.info("  block reject:   %s", msg)
            assert want_reason in msg, "expected %r in block reject %r" % (want_reason, msg)
        else:
            raise AssertionError("generateblock unexpectedly mined invalid tx")
        assert_equal(node.getblockcount(), height_before)

    # --- main test ---------------------------------------------------------

    def run_test(self):
        self.tool_bin = self.build_tool()
        node = self.nodes[0]
        self.generate(node, 101)
        node.sendtoaddress(address=node.getnewaddress(), amount=1000000,
                           fee_asset_label=BITCOIN_ASSET)
        self.generate(node, 1)

        self.BTC_OUT = b"\x01" + bytes.fromhex(BITCOIN_ASSET)[::-1]

        # Issue explicit asset U (10 units) with 7 explicit reissuance tokens T.
        issued = node.issueasset(assetamount=10, tokenamount=7, blind=False,
                                 fee_asset=BITCOIN_ASSET)
        u_display = issued["asset"]
        t_display = issued["token"]
        u_entropy = issued["entropy"]
        self.generate(node, 1)

        # Payment asset B and ordinary resting asset A.
        b_display = node.issueasset(assetamount=10000, tokenamount=0, blind=False,
                                    fee_asset=BITCOIN_ASSET)["asset"]
        self.generate(node, 1)
        a_display = node.issueasset(assetamount=10000, tokenamount=0, blind=False,
                                    fee_asset=BITCOIN_ASSET)["asset"]
        self.generate(node, 1)

        u_out = self.asset_out(u_display)
        t_out = self.asset_out(t_display)
        b_out = self.asset_out(b_display)
        a_out = self.asset_out(a_display)

        t_internal = bytes.fromhex(t_display)[::-1]
        b_internal = bytes.fromhex(b_display)[::-1]
        a_internal = bytes.fromhex(a_display)[::-1]

        maker_sec = generate_privkey()
        maker_x = compute_xonly_pubkey(maker_sec)[0]
        maker_spk = bytes(CScript([OP_1, maker_x]))
        expiry = node.getblockcount() + 400

        # Order offering explicit reissuance token T (1:1 for B, min_lot 1 unit).
        t_order = self.derive_order(t_internal, b_internal, 1, 1, 1 * COIN, maker_x, expiry, maker_x)
        t_legacy = self.legacy_order(t_internal, b_internal, 1, 1, 1 * COIN, maker_x, expiry, maker_x)
        # Order offering ordinary asset A (1:1 for B, min_lot 1 unit).
        a_order = self.derive_order(a_internal, b_internal, 1, 1, 1 * COIN, maker_x, expiry, maker_x)
        a_legacy = self.legacy_order(a_internal, b_internal, 1, 1, 1 * COIN, maker_x, expiry, maker_x)

        # Fund four reissuance-token orders:
        #   o_clean_full (1 T): normal full fill without issuance
        #   o_clean_part (2 T): partial fill (1 T + 1 T remainder) then full fill, without issuance
        #   o_attack     (2 T): attack target for reissuance on full fill and partial fill
        #   o_legacy_t   (2 T): pre-guard legacy order for isolation controls (proving the exact
        #                       full and partial reissuance fills succeed without the 4-byte guard)
        o_clean_full = self.fund_utxo(t_display, 1 * COIN, t_order["spk"])
        o_clean_part = self.fund_utxo(t_display, 2 * COIN, t_order["spk"])
        o_attack = self.fund_utxo(t_display, 2 * COIN, t_order["spk"])
        o_legacy_t = self.fund_utxo(t_display, 2 * COIN, t_legacy["spk"])

        # Fund ordinary asset orders for new-issuance attack, legacy control, and multi-order round.
        o_ord_attack = self.fund_utxo(a_display, 5 * COIN, a_order["spk"])
        o_legacy_a = self.fund_utxo(a_display, 5 * COIN, a_legacy["spk"])
        o_round_0 = self.fund_utxo(a_display, 4 * COIN, a_order["spk"])
        o_round_1 = self.fund_utxo(a_display, 6 * COIN, a_order["spk"])

        # -- PASS 1: clean full fill of a reissuance-token order ------------
        self.log.info("PASS 1: normal full fill of an explicit reissuance-token order")
        b_in = self.fresh_segwit_utxo(10, b_display)
        b_amt = int(satoshi_round(b_in["amount"]) * COIN)
        btc = self.fresh_segwit_utxo(1)
        btc_amt = int(satoshi_round(btc["amount"]) * COIN)

        tx = CTransaction()
        tx.nVersion = 2
        tx.vin.append(CTxIn(COutPoint(int(o_clean_full[0], 16), o_clean_full[1])))
        tx.vin.append(CTxIn(COutPoint(int(b_in["txid"], 16), b_in["vout"])))
        tx.vin.append(CTxIn(COutPoint(int(btc["txid"], 16), btc["vout"])))
        tx.vout.append(self.ctxout(1 * COIN, maker_spk, b_out))
        tx.vout.append(self.ctxout(b_amt - 1 * COIN, self.wallet_spk(), b_out))
        tx.vout.append(self.ctxout(1 * COIN, self.wallet_spk(), t_out))
        tx.vout.append(self.ctxout(btc_amt - FEE, self.wallet_spk(), self.BTC_OUT))
        tx.vout.append(CTxOut(CTxOutValue(FEE)))
        partial = node.signrawtransactionwithwallet(tx.serialize().hex())
        tx = tx_from_hex(partial["hex"])
        while len(tx.wit.vtxinwit) < len(tx.vin):
            tx.wit.vtxinwit.append(CTxInWitness())
        tx.wit.vtxinwit[0].scriptWitness.stack = [t_order["fill_leaf"], t_order["control_block"]]

        chk = self.check_fill(t_order, tx.serialize().hex(), 0, 1 * COIN)
        assert chk["ok"], chk
        txid = node.sendrawtransaction(tx.serialize().hex())
        self.generate(node, 1)
        assert_equal(node.gettxout(txid, 0)["scriptPubKey"]["hex"], maker_spk.hex())
        assert_equal(node.getwalletinfo()["balance"][u_display], Decimal("10"))

        # -- PASS 2: clean partial fill + remainder fill of reissuance token --
        self.log.info("PASS 2: partial fill + remainder fill of a reissuance-token order")
        b_in = self.fresh_segwit_utxo(10, b_display)
        b_amt = int(satoshi_round(b_in["amount"]) * COIN)
        btc = self.fresh_segwit_utxo(1)
        btc_amt = int(satoshi_round(btc["amount"]) * COIN)

        tx = CTransaction()
        tx.nVersion = 2
        tx.vin.append(CTxIn(COutPoint(int(o_clean_part[0], 16), o_clean_part[1])))
        tx.vin.append(CTxIn(COutPoint(int(b_in["txid"], 16), b_in["vout"])))
        tx.vin.append(CTxIn(COutPoint(int(btc["txid"], 16), btc["vout"])))
        tx.vout.append(self.ctxout(1 * COIN, maker_spk, b_out))
        tx.vout.append(self.ctxout(1 * COIN, t_order["spk"], t_out))            # remainder re-rested
        tx.vout.append(self.ctxout(1 * COIN, self.wallet_spk(), t_out))
        tx.vout.append(self.ctxout(b_amt - 1 * COIN, self.wallet_spk(), b_out))
        tx.vout.append(self.ctxout(btc_amt - FEE, self.wallet_spk(), self.BTC_OUT))
        tx.vout.append(CTxOut(CTxOutValue(FEE)))
        partial = node.signrawtransactionwithwallet(tx.serialize().hex())
        tx = tx_from_hex(partial["hex"])
        while len(tx.wit.vtxinwit) < len(tx.vin):
            tx.wit.vtxinwit.append(CTxInWitness())
        tx.wit.vtxinwit[0].scriptWitness.stack = [t_order["fill_leaf"], t_order["control_block"]]

        chk = self.check_fill(t_order, tx.serialize().hex(), 0, 2 * COIN)
        assert chk["ok"] and chk["partial"], chk
        ptxid = node.sendrawtransaction(tx.serialize().hex())
        self.generate(node, 1)
        assert_equal(node.gettxout(ptxid, 1)["scriptPubKey"]["hex"], t_order["spk"].hex())

        # Fill the 1-T remainder whole.
        b_in = self.fresh_segwit_utxo(10, b_display)
        b_amt = int(satoshi_round(b_in["amount"]) * COIN)
        btc = self.fresh_segwit_utxo(1)
        btc_amt = int(satoshi_round(btc["amount"]) * COIN)
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin.append(CTxIn(COutPoint(int(ptxid, 16), 1)))
        tx.vin.append(CTxIn(COutPoint(int(b_in["txid"], 16), b_in["vout"])))
        tx.vin.append(CTxIn(COutPoint(int(btc["txid"], 16), btc["vout"])))
        tx.vout.append(self.ctxout(1 * COIN, maker_spk, b_out))
        tx.vout.append(self.ctxout(b_amt - 1 * COIN, self.wallet_spk(), b_out))
        tx.vout.append(self.ctxout(1 * COIN, self.wallet_spk(), t_out))
        tx.vout.append(self.ctxout(btc_amt - FEE, self.wallet_spk(), self.BTC_OUT))
        tx.vout.append(CTxOut(CTxOutValue(FEE)))
        partial = node.signrawtransactionwithwallet(tx.serialize().hex())
        tx = tx_from_hex(partial["hex"])
        while len(tx.wit.vtxinwit) < len(tx.vin):
            tx.wit.vtxinwit.append(CTxInWitness())
        tx.wit.vtxinwit[0].scriptWitness.stack = [t_order["fill_leaf"], t_order["control_block"]]
        node.sendrawtransaction(tx.serialize().hex())
        self.generate(node, 1)

        # Shared builder for full and partial reissuance fills over a 2-T order
        # so the guarded rejections and legacy isolation controls exercise the
        # exact same transaction layouts.
        mint_amt = 5000 * COIN
        b_in = self.fresh_segwit_utxo(10, b_display)
        b_amt = int(satoshi_round(b_in["amount"]) * COIN)
        btc = self.fresh_segwit_utxo(1)
        btc_amt = int(satoshi_round(btc["amount"]) * COIN)

        iss = CAssetIssuance()
        iss.assetBlindingNonce = 1  # explicit reissuance token sentinel
        iss.assetEntropy = uint256_from_str(bytes.fromhex(u_entropy)[::-1])
        iss.nAmount = CTxOutValue(mint_amt)
        iss.denomination = 8

        def build_reissuance_fill(order_op, order_obj, partial_fill):
            ftx = CTransaction()
            ftx.nVersion = 2
            cin = CTxIn(COutPoint(int(order_op[0], 16), order_op[1]))
            cin.assetIssuance = iss
            ftx.vin.append(cin)
            ftx.vin.append(CTxIn(COutPoint(int(b_in["txid"], 16), b_in["vout"])))
            ftx.vin.append(CTxIn(COutPoint(int(btc["txid"], 16), btc["vout"])))
            if partial_fill:
                ftx.vout.append(self.ctxout(1 * COIN, maker_spk, b_out))
                ftx.vout.append(self.ctxout(1 * COIN, order_obj["spk"], t_out))
                ftx.vout.append(self.ctxout(1 * COIN, self.wallet_spk(), t_out))
                ftx.vout.append(self.ctxout(mint_amt, self.wallet_spk(), u_out))
                ftx.vout.append(self.ctxout(b_amt - 1 * COIN, self.wallet_spk(), b_out))
            else:
                ftx.vout.append(self.ctxout(2 * COIN, maker_spk, b_out))
                ftx.vout.append(self.ctxout(b_amt - 2 * COIN, self.wallet_spk(), b_out))
                ftx.vout.append(self.ctxout(2 * COIN, self.wallet_spk(), t_out))
                ftx.vout.append(self.ctxout(mint_amt, self.wallet_spk(), u_out))
            ftx.vout.append(self.ctxout(btc_amt - FEE, self.wallet_spk(), self.BTC_OUT))
            ftx.vout.append(CTxOut(CTxOutValue(FEE)))
            part = node.signrawtransactionwithwallet(ftx.serialize().hex())
            ftx = tx_from_hex(part["hex"])
            while len(ftx.wit.vtxinwit) < len(ftx.vin):
                ftx.wit.vtxinwit.append(CTxInWitness())
            ftx.wit.vtxinwit[0].scriptWitness.stack = [order_obj["fill_leaf"], order_obj["control_block"]]
            return ftx

        # -- REJECT 1: reissuance attached to full fill of reissuance token --
        self.log.info("REJECT 1: reissuance attached to full fill of reissuance-token order")
        tx = build_reissuance_fill(o_attack, t_order, partial_fill=False)
        chk = self.check_fill(t_order, tx.serialize().hex(), 0, 2 * COIN)
        assert not chk["ok"] and "asset issuance" in chk["error"], chk
        self.assert_consensus_rejected(tx, "Script failed an OP_EQUALVERIFY operation")
        assert_equal(node.getwalletinfo()["balance"][u_display], Decimal("10"))

        # -- REJECT 2: reissuance attached to partial fill of reissuance token --
        self.log.info("REJECT 2: reissuance attached to partial fill of reissuance-token order")
        tx = build_reissuance_fill(o_attack, t_order, partial_fill=True)
        chk = self.check_fill(t_order, tx.serialize().hex(), 0, 2 * COIN)
        assert not chk["ok"] and "asset issuance" in chk["error"], chk
        self.assert_consensus_rejected(tx, "Script failed an OP_EQUALVERIFY operation")
        assert_equal(node.getwalletinfo()["balance"][u_display], Decimal("10"))

        # -- CONTROL 1: identical full & partial reissuance fills accepted on pre-guard legacy leaf --
        self.log.info("CONTROL 1: identical full and partial reissuance fills are accepted on the pre-guard legacy leaf")
        for label, is_partial in [("full", False), ("partial", True)]:
            ctrl_tx = build_reissuance_fill(o_legacy_t, t_legacy, partial_fill=is_partial)
            ctrl_res = node.testmempoolaccept([ctrl_tx.serialize().hex()])[0]
            assert ctrl_res["allowed"], "legacy %s isolation control must be accepted: %s" % (label, ctrl_res)

        # -- REJECT 3: new asset issuance attached to ordinary asset order --
        self.log.info("REJECT 3: new asset issuance attached to ordinary-asset order input")
        b_in = self.fresh_segwit_utxo(20, b_display)
        b_amt = int(satoshi_round(b_in["amount"]) * COIN)
        btc = self.fresh_segwit_utxo(1)
        btc_amt = int(satoshi_round(btc["amount"]) * COIN)

        # Build the new-issuance CAssetIssuance deterministically from a 1-input template
        # for each order outpoint so rawissueasset's randomized vout insertion never shifts
        # vout[0] (maker credit) or vout[1] (non-A gap).
        def build_new_issuance_fill(order_op, order_obj):
            tmpl = CTransaction()
            tmpl.nVersion = 2
            tmpl.vin.append(CTxIn(COutPoint(int(order_op[0], 16), order_op[1])))
            tmpl.vout.append(self.ctxout(1, self.wallet_spk(), self.BTC_OUT))
            tmpl.vout.append(CTxOut(CTxOutValue(FEE)))
            iss_res = node.rawissueasset(tmpl.serialize().hex(), [{
                "asset_amount": 100,
                "asset_address": node.getnewaddress(),
                "blind": False,
            }])[0]
            new_iss = tx_from_hex(iss_res["hex"]).vin[0].assetIssuance
            new_asset_out = self.asset_out(iss_res["asset"])

            ftx = CTransaction()
            ftx.nVersion = 2
            cin = CTxIn(COutPoint(int(order_op[0], 16), order_op[1]))
            cin.assetIssuance = new_iss
            ftx.vin.append(cin)
            ftx.vin.append(CTxIn(COutPoint(int(b_in["txid"], 16), b_in["vout"])))
            ftx.vin.append(CTxIn(COutPoint(int(btc["txid"], 16), btc["vout"])))
            ftx.vout.append(self.ctxout(5 * COIN, maker_spk, b_out))                  # vout0: maker credit
            ftx.vout.append(self.ctxout(b_amt - 5 * COIN, self.wallet_spk(), b_out))  # vout1: non-A gap
            ftx.vout.append(self.ctxout(5 * COIN, self.wallet_spk(), a_out))          # vout2: taker A receipt
            ftx.vout.append(self.ctxout(100 * COIN, self.wallet_spk(), new_asset_out))  # vout3: newly issued asset
            ftx.vout.append(self.ctxout(btc_amt - FEE, self.wallet_spk(), self.BTC_OUT))
            ftx.vout.append(CTxOut(CTxOutValue(FEE)))
            assert_equal(ftx.vout[0].scriptPubKey, maker_spk)
            assert_equal(ftx.vout[0].nAsset.vchCommitment, b_out)
            assert_equal(ftx.vout[1].nAsset.vchCommitment, b_out)

            part = node.signrawtransactionwithwallet(ftx.serialize().hex())
            ftx = tx_from_hex(part["hex"])
            while len(ftx.wit.vtxinwit) < len(ftx.vin):
                ftx.wit.vtxinwit.append(CTxInWitness())
            ftx.wit.vtxinwit[0].scriptWitness.stack = [order_obj["fill_leaf"], order_obj["control_block"]]
            return ftx

        tx = build_new_issuance_fill(o_ord_attack, a_order)
        chk = self.check_fill(a_order, tx.serialize().hex(), 0, 5 * COIN)
        assert not chk["ok"] and "asset issuance" in chk["error"], chk
        self.assert_consensus_rejected(tx, "Script failed an OP_EQUALVERIFY operation")

        # Control: the exact same new-issuance fill layout succeeds on the pre-guard legacy leaf.
        ctrl_new_tx = build_new_issuance_fill(o_legacy_a, a_legacy)
        ctrl_new_res = node.testmempoolaccept([ctrl_new_tx.serialize().hex()])[0]
        assert ctrl_new_res["allowed"], "legacy new-issuance control must be accepted: %s" % ctrl_new_res

        # -- PASS 3: multi-order fill with issuance on a SEPARATE input (input 2) --
        self.log.info("PASS 3: multi-order fill (k=0 whole, k=1 partial) with issuance on non-covenant input 2")
        b_in = self.fresh_segwit_utxo(20, b_display)
        b_amt = int(satoshi_round(b_in["amount"]) * COIN)
        btc = self.fresh_segwit_utxo(1)
        btc_amt = int(satoshi_round(btc["amount"]) * COIN)
        iss_in = self.fresh_segwit_utxo(1)
        iss_amt = int(satoshi_round(iss_in["amount"]) * COIN)
        assert (btc["txid"], btc["vout"]) != (iss_in["txid"], iss_in["vout"]), "duplicate btc funding outpoints"

        # Build base tx with orders at k=0 (whole: 4 A) and k=1 (partial: 3 of 6 A, 3 A rest),
        # and wallet input at index 2 carrying a brand-new asset issuance (like an Arca round).
        # rawissueasset attaches to the first input without an issuance, so we attach the
        # issuance to input 2 directly using rawissueasset on a 1-input template to obtain the
        # exact asset id and CAssetIssuance, then assemble the multi-input transaction.
        tmpl = CTransaction()
        tmpl.nVersion = 2
        tmpl.vin.append(CTxIn(COutPoint(int(iss_in["txid"], 16), iss_in["vout"])))
        tmpl.vout.append(self.ctxout(iss_amt - FEE, self.wallet_spk(), self.BTC_OUT))
        tmpl.vout.append(CTxOut(CTxOutValue(FEE)))
        iss_info = node.rawissueasset(tmpl.serialize().hex(), [{
            "asset_amount": 1,
            "asset_address": node.getnewaddress(),
            "blind": False,
        }])[0]
        tmpl_issued = tx_from_hex(iss_info["hex"])
        batch_iss = tmpl_issued.vin[0].assetIssuance
        batch_out = self.asset_out(iss_info["asset"])

        tx = CTransaction()
        tx.nVersion = 2
        tx.vin.append(CTxIn(COutPoint(int(o_round_0[0], 16), o_round_0[1])))     # k=0: order 0 (no issuance)
        tx.vin.append(CTxIn(COutPoint(int(o_round_1[0], 16), o_round_1[1])))     # k=1: order 1 (no issuance)
        in2 = CTxIn(COutPoint(int(iss_in["txid"], 16), iss_in["vout"]))
        in2.assetIssuance = batch_iss                                            # input 2: batch issuance
        tx.vin.append(in2)
        tx.vin.append(CTxIn(COutPoint(int(b_in["txid"], 16), b_in["vout"])))
        tx.vin.append(CTxIn(COutPoint(int(btc["txid"], 16), btc["vout"])))

        # Outputs: 2*0=0 credit0, 2*0+1=1 gap0 (non-A), 2*1=2 credit1, 2*1+1=3 rest1, then tail.
        tx.vout.append(self.ctxout(4 * COIN, maker_spk, b_out))                  # vout0: credit for k=0
        tx.vout.append(self.ctxout(b_amt - 7 * COIN, self.wallet_spk(), b_out))  # vout1: gap for k=0 (B)
        tx.vout.append(self.ctxout(3 * COIN, maker_spk, b_out))                  # vout2: credit for k=1
        tx.vout.append(self.ctxout(3 * COIN, a_order["spk"], a_out))             # vout3: rest for k=1 (A)
        tx.vout.append(self.ctxout(7 * COIN, self.wallet_spk(), a_out))          # vout4: taker A receipt
        tx.vout.append(self.ctxout(1 * COIN, self.wallet_spk(), batch_out))      # vout5: newly issued batch token
        tx.vout.append(self.ctxout(iss_amt + btc_amt - FEE, self.wallet_spk(), self.BTC_OUT))
        tx.vout.append(CTxOut(CTxOutValue(FEE)))

        partial = node.signrawtransactionwithwallet(tx.serialize().hex())
        tx = tx_from_hex(partial["hex"])
        while len(tx.wit.vtxinwit) < len(tx.vin):
            tx.wit.vtxinwit.append(CTxInWitness())
        tx.wit.vtxinwit[0].scriptWitness.stack = [a_order["fill_leaf"], a_order["control_block"]]
        tx.wit.vtxinwit[1].scriptWitness.stack = [a_order["fill_leaf"], a_order["control_block"]]

        tx_hex = tx.serialize().hex()
        chk0 = self.check_fill(a_order, tx_hex, 0, 4 * COIN)
        chk1 = self.check_fill(a_order, tx_hex, 1, 6 * COIN)
        assert chk0["ok"] and not chk0["partial"], chk0
        assert chk1["ok"] and chk1["partial"], chk1

        rtxid = node.sendrawtransaction(tx_hex)
        self.generate(node, 1)
        assert_equal(node.gettxout(rtxid, 3)["scriptPubKey"]["hex"], a_order["spk"].hex())
        self.log.info("PASS 3 mined: %s (issuance on input 2 accepted beside covenant inputs 0 and 1)", rtxid)


if __name__ == "__main__":
    SeqObCovenantIssuanceTest().main()
