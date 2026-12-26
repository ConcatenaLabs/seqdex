package xchain

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// The keeper against a live bitcoind regtest node with a funded wallet, named
// by SEQDEX_BTC_REGTEST=host:port:user:password:wallet (skipped without it):
// an HTLC claim and a refund pay the going rate, and are replaced (RBF) at the
// new going rate when it rises past them while they wait, the replacement
// re-sent on a retry; an HTLC funding under the going rate is lifted by CPFP,
// its txid kept; each is dropped once in a block.

func regtestChain(t *testing.T) *BitcoinChain {
	t.Helper()
	spec := os.Getenv("SEQDEX_BTC_REGTEST")
	if spec == "" {
		t.Skip("SEQDEX_BTC_REGTEST names no bitcoind regtest node")
	}
	p := strings.Split(spec, ":")
	if len(p) != 5 {
		t.Fatalf("SEQDEX_BTC_REGTEST=host:port:user:password:wallet, not %q", spec)
	}
	port, _ := strconv.Atoi(p[1])
	c := NewBitcoinChain(NewRPC(p[0], port, p[2], p[3]), p[4], &chaincfg.RegressionNetParams)
	KeepEvery = time.Hour // the test drives pass() itself
	return c
}

func mine(t *testing.T, c *BitcoinChain) {
	t.Helper()
	var a string
	if err := c.RPC().Call(&a, "getnewaddress"); err != nil {
		t.Fatal(err)
	}
	var h []string
	if err := c.RPC().Call(&h, "generatetoaddress", 1, a); err != nil {
		t.Fatal(err)
	}
}

func rateOf(t *testing.T, c *BitcoinChain, txid string) float64 {
	t.Helper()
	var e mempoolEntry
	if err := c.RPC().Call(&e, "getmempoolentry", txid); err != nil {
		t.Fatalf("%s not in the mempool: %v", txid, err)
	}
	return e.Fees.Base * 1e8 / float64(e.VSize)
}

func inPool(c *BitcoinChain, txid string) bool {
	var e mempoolEntry
	return c.RPC().Call(&e, "getmempoolentry", txid) == nil
}

// fundedHTLC funds an HTLC of 0.1 BTC and mines it, returning the backend and the leg.
func fundedHTLC(t *testing.T, c *BitcoinChain, locktime uint32) (*Swap, *bitcoinBTCBackend, *LegLock, *Key, *Key) {
	t.Helper()
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	sw := NewSwapBitcoin(c, nil, NewHashLock(secret))
	b := sw.btcBackend.(*bitcoinBTCBackend)
	claim, _ := NewKey()
	refund, _ := NewKey()
	script, err := b.HTLCScript(claim.PubKey(), refund.PubKey(), locktime)
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := b.leg.P2SHAddress(script)
	var txid string
	if err := c.RPC().CallNamed(&txid, "sendtoaddress", map[string]interface{}{"address": addr, "amount": "0.1", "fee_rate": 5}); err != nil {
		t.Fatal(err)
	}
	mine(t, c)
	raw, _, err := c.RawTxAndConfirmations(txid)
	if err != nil {
		t.Fatal(err)
	}
	vout, amt, err := b.locateHTLCOutput(raw, script)
	if err != nil {
		t.Fatal(err)
	}
	return sw, b, &LegLock{Script: script, Funded: &FundedHTLC{TxID: txid, Vout: vout, Amount: amt}, Locktime: locktime}, claim, refund
}

func TestKeeperBumpsAClaimAndARefund(t *testing.T) {
	c := regtestChain(t)
	c.SetFeePolicy(FeePolicy{Floor: 5, Cap: 500})
	tip, _ := c.BlockCount()

	// The claim: the caller asks 1,000 sats; the going rate (5) asks more.
	sw, b, leg, claimKey, _ := fundedHTLC(t, c, uint32(tip)+100)
	tx1, err := sw.ClaimBTCLeg(leg, claimKey, 1000)
	if err != nil {
		t.Fatal(err)
	}
	r1 := rateOf(t, c, tx1)
	t.Logf("claim %s at %.2f sat/vB", tx1, r1)
	if r1 < 4.9 {
		t.Fatalf("the claim pays %.2f sat/vB, under the going rate 5", r1)
	}
	// The going rate rises past it: one pass replaces it.
	c.SetFeePolicy(FeePolicy{Floor: 25, Cap: 500})
	b.keeper().pass()
	b.keeper().mu.Lock()
	p := b.keeper().spends[leg.Funded.TxID+":"+strconv.Itoa(int(leg.Funded.Vout))+":claim"]
	b.keeper().mu.Unlock()
	if p == nil || p.txid == tx1 {
		t.Fatal("the claim was not replaced")
	}
	r2 := rateOf(t, c, p.txid)
	t.Logf("claim replaced by %s at %.2f sat/vB", p.txid, r2)
	if r2 < 24.9 || inPool(c, tx1) {
		t.Fatalf("the replacement pays %.2f sat/vB; the old claim in the pool: %v", r2, inPool(c, tx1))
	}
	// A retry re-sends the replacement, not the claim it replaced.
	tx3, err := sw.ClaimBTCLeg(leg, claimKey, 1000)
	if err != nil || tx3 != p.txid {
		t.Fatalf("a retry gave %s (%v), not the replacement %s", tx3, err, p.txid)
	}
	// At 1 confirmation it is NOT buried yet: still kept until DefaultBTCBurialDepth.
	mine(t, c)
	b.keeper().pass()
	if s, _ := b.keeper().pending(); s != 1 {
		t.Fatalf("expected 1 spend still kept after 1 block (needs %d confs), got %d", DefaultBTCBurialDepth, s)
	}
	// Buried after a second block: dropped, and nothing left to settle.
	mine(t, c)
	b.keeper().pass()
	if s, _ := b.keeper().pending(); s != 0 {
		t.Fatalf("%d spends still kept after burial", s)
	}
	if err := SettleBTCSpends(time.Second, nil); err != nil {
		t.Fatal(err)
	}

	// The refund, once its locktime is reached.
	c.SetFeePolicy(FeePolicy{Floor: 5, Cap: 500})
	tip, _ = c.BlockCount()
	sw2, b2, leg2, _, refundKey := fundedHTLC(t, c, uint32(tip)+1)
	rf1, err := sw2.RefundBTCLeg(leg2, refundKey, leg2.Locktime, 1000)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("refund %s at %.2f sat/vB", rf1, rateOf(t, c, rf1))
	c.SetFeePolicy(FeePolicy{Floor: 40, Cap: 500})
	b2.keeper().pass()
	b2.keeper().mu.Lock()
	var rf2 string
	for _, q := range b2.keeper().spends {
		rf2 = q.txid
	}
	b2.keeper().mu.Unlock()
	if rf2 == rf1 || rateOf(t, c, rf2) < 39.9 {
		t.Fatalf("the refund was not replaced at the going rate: %s", rf2)
	}
	t.Logf("refund replaced by %s at %.2f sat/vB", rf2, rateOf(t, c, rf2))
	mine(t, c)
	mine(t, c)
	if err := SettleBTCSpends(time.Second, nil); err != nil {
		t.Fatal(err)
	}
}

func TestKeeperLiftsAFundingByCPFP(t *testing.T) {
	c := regtestChain(t)
	c.SetFeePolicy(FeePolicy{Floor: 2, Cap: 500})
	var to, txid string
	_ = c.RPC().Call(&to, "getnewaddress")
	if err := c.RPC().CallNamed(&txid, "sendtoaddress", map[string]interface{}{"address": to, "amount": "1", "fee_rate": 2}); err != nil {
		t.Fatal(err)
	}
	k := newBTCKeeper(c)
	k.watchFunding(txid)
	c.SetFeePolicy(FeePolicy{Floor: 30, Cap: 500})
	k.pass()
	var e mempoolEntry
	if err := c.RPC().Call(&e, "getmempoolentry", txid); err != nil {
		t.Fatal(err)
	}
	pkg := e.Fees.Descendant * 1e8 / float64(e.DescendantSize)
	t.Logf("funding %s at %.2f sat/vB alone, %.2f with its child", txid, e.Fees.Base*1e8/float64(e.VSize), pkg)
	if pkg < 29.5 {
		t.Fatalf("the funding and its child pay %.2f sat/vB, under the going rate 30", pkg)
	}
	// The txid the other side holds is unchanged; in a block it is dropped.
	mine(t, c)
	k.pass()
	if _, f := k.pending(); f != 0 {
		t.Fatal("the funding is still kept after the block")
	}
}

// A wallet the node dropped is loaded again before a maker posts, and its spendable balance reads.
func TestEnsureWalletLoaded(t *testing.T) {
	c := regtestChain(t)
	var r struct{ Name string `json:"name"` }
	base := NewRPC(c.rpc.url[len("http://"):strings.LastIndex(c.rpc.url, ":")], func() int {
		p, _ := strconv.Atoi(c.rpc.url[strings.LastIndex(c.rpc.url, ":")+1:]); return p }(), c.rpc.user, c.rpc.pass)
	if err := base.Call(&r, "unloadwallet", c.rpc.wallet); err != nil {
		t.Fatalf("unload: %v", err)
	}
	if _, err := c.SpendableSats(); err == nil {
		t.Fatal("an unloaded wallet answered")
	}
	if err := c.EnsureWalletLoaded(); err != nil {
		t.Fatalf("not loaded again: %v", err)
	}
	if err := c.EnsureWalletLoaded(); err != nil {
		t.Fatalf("a loaded wallet: %v", err)
	}
	sats, err := c.SpendableSats()
	if err != nil || sats == 0 {
		t.Fatalf("spendable %d, %v", sats, err)
	}
	t.Logf("loaded again; spendable %d sats", sats)
}

// TestKeeperReorgPackageRBFRegtest proves end-to-end against real Bitcoin Core 28
// that after a reorganization returns an HTLC lock and its claim to the mempool
// and the payer double-spends the lock's input back to itself (evicting both),
// the keeper detects the replacement via gettxspendingprevout, emits the
// replacement signal, and displaces the double-spend via submitpackage([lock, claim], 0).
func TestKeeperReorgPackageRBFRegtest(t *testing.T) {
	c := regtestChain(t)
	c.SetFeePolicy(FeePolicy{Floor: 2, Cap: 500})

	var replacedEvents []BTCLockReplacement
	c.SetOnLockReplaced(func(ev BTCLockReplacement) {
		replacedEvents = append(replacedEvents, ev)
	})
	defer c.SetOnLockReplaced(nil)

	tip, err := c.BlockCount()
	if err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	hl := NewHashLock(secret)
	sw := NewSwapBitcoin(c, nil, hl)
	b := sw.btcBackend.(*bitcoinBTCBackend)
	claimKey, _ := NewKey()
	refundKey, _ := NewKey()
	locktime := uint32(tip) + 100
	script, err := b.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), locktime)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := b.leg.P2SHAddress(script)
	if err != nil {
		t.Fatal(err)
	}

	// Create a dedicated confirmed UTXO so the payer can build a clean double-spend
	// of the lock's exact input after the reorg.
	var fundAddr string
	if err := c.RPC().Call(&fundAddr, "getnewaddress"); err != nil {
		t.Fatal(err)
	}
	var seedTxid string
	if err := c.RPC().CallNamed(&seedTxid, "sendtoaddress", map[string]interface{}{"address": fundAddr, "amount": "0.2", "fee_rate": 2}); err != nil {
		t.Fatal(err)
	}
	mine(t, c)
	var unspents []struct {
		TxID   string  `json:"txid"`
		Vout   uint32  `json:"vout"`
		Amount float64 `json:"amount"`
	}
	if err := c.RPC().Call(&unspents, "listunspent", 1, 9999, []string{fundAddr}); err != nil {
		t.Fatal(err)
	}
	if len(unspents) == 0 {
		t.Fatal("seed UTXO not found")
	}
	seed := unspents[0]

	// Build and sign the lock tx spending seed -> 0.1 BTC to HTLC P2SH + change (low fee).
	var chgAddr string
	if err := c.RPC().Call(&chgAddr, "getrawchangeaddress"); err != nil {
		t.Fatal(err)
	}
	var lockUnsigned string
	if err := c.RPC().Call(&lockUnsigned, "createrawtransaction",
		[]map[string]interface{}{{"txid": seed.TxID, "vout": seed.Vout}},
		[]map[string]interface{}{{addr: "0.10000000"}, {chgAddr: "0.09999000"}},
		uint32(0), false,
	); err != nil {
		t.Fatal(err)
	}
	var lockSigned struct {
		Hex      string `json:"hex"`
		Complete bool   `json:"complete"`
	}
	if err := c.RPC().Call(&lockSigned, "signrawtransactionwithwallet", lockUnsigned); err != nil || !lockSigned.Complete {
		t.Fatalf("sign lock: %v complete=%v", err, lockSigned.Complete)
	}
	lockTxid, err := c.Broadcast(lockSigned.Hex)
	if err != nil {
		t.Fatalf("broadcast lock: %v", err)
	}
	mine(t, c)
	lockBlockHash, err := c.BestBlockHash()
	if err != nil {
		t.Fatal(err)
	}

	// Verify the BTC leg: RawHex and Inputs are captured automatically.
	vout, amt, err := b.locateHTLCOutput(lockSigned.Hex, script)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := sw.VerifyBTCLeg(hl.Hash, claimKey.PubKey(), refundKey.PubKey(), script, locktime, lockTxid, vout, amt, "", 1)
	if err != nil {
		t.Fatalf("VerifyBTCLeg: %v", err)
	}
	if verified.Leg.RawHex == "" || len(verified.Leg.Inputs) != 1 {
		t.Fatalf("expected RawHex and Inputs to be populated, got rawLen=%d inputs=%+v", len(verified.Leg.RawHex), verified.Leg.Inputs)
	}

	// Claim the BTC leg and mine 1 block (claim at 1 conf, NOT buried yet).
	claimTx1, err := sw.ClaimBTCLeg(verified.Leg, claimKey, 1000)
	if err != nil {
		t.Fatalf("ClaimBTCLeg: %v", err)
	}
	mine(t, c)
	b.keeper().pass()
	if s, _ := b.keeper().pending(); s != 1 {
		t.Fatalf("expected keeper to keep watching at 1 conf, pending=%d", s)
	}

	// Reorg out lockBlockHash (removes both the lock block and the claim block).
	var nothing interface{}
	if err := c.RPC().Call(&nothing, "invalidateblock", lockBlockHash); err != nil {
		t.Fatalf("invalidateblock: %v", err)
	}
	if !inPool(c, lockTxid) {
		t.Fatalf("expected lock %s back in mempool after reorg", lockTxid)
	}

	// Payer double-spends seed back to itself at a higher fee rate (~50 sat/vB),
	// evicting BOTH lockTxid and claimTx1 from Bitcoin Core 28's mempool!
	var stealAddr string
	if err := c.RPC().Call(&stealAddr, "getnewaddress"); err != nil {
		t.Fatal(err)
	}
	var dsUnsigned string
	if err := c.RPC().Call(&dsUnsigned, "createrawtransaction",
		[]map[string]interface{}{{"txid": seed.TxID, "vout": seed.Vout}},
		[]map[string]interface{}{{stealAddr: "0.19990000"}}, // 10,000 sat fee (~70 sat/vB)
		uint32(0), true,
	); err != nil {
		t.Fatal(err)
	}
	var dsSigned struct {
		Hex      string `json:"hex"`
		Complete bool   `json:"complete"`
	}
	if err := c.RPC().Call(&dsSigned, "signrawtransactionwithwallet", dsUnsigned); err != nil || !dsSigned.Complete {
		t.Fatalf("sign double-spend: %v complete=%v", err, dsSigned.Complete)
	}
	dsTxid, err := c.Broadcast(dsSigned.Hex)
	if err != nil {
		t.Fatalf("broadcast double-spend: %v", err)
	}
	if inPool(c, lockTxid) || inPool(c, claimTx1) {
		t.Fatalf("expected double-spend %s to evict lock and claim from mempool", dsTxid)
	}
	t.Logf("double-spend %s evicted lock %s and claim %s", dsTxid, lockTxid, claimTx1)

	// Keeper pass detects dsTxid via gettxspendingprevout, emits replacement signal,
	// and displaces dsTxid with submitpackage([lock, bumpedClaim], 0)!
	b.keeper().pass()
	if len(replacedEvents) == 0 || replacedEvents[0].ReplacingTxID != dsTxid || replacedEvents[0].Confirmed {
		t.Fatalf("expected mempool replacement signal for %s, got %+v", dsTxid, replacedEvents)
	}
	newClaimTxid := sw.CurrentBTCSpendTxID(lockTxid, vout, "claim")
	if !inPool(c, lockTxid) || !inPool(c, newClaimTxid) || inPool(c, dsTxid) {
		t.Fatalf("expected package RBF to restore lock %s and claim %s and evict double-spend %s (inPool lock=%v claim=%v ds=%v)",
			lockTxid, newClaimTxid, dsTxid, inPool(c, lockTxid), inPool(c, newClaimTxid), inPool(c, dsTxid))
	}
	t.Logf("package RBF succeeded: restored lock %s + bumped claim %s, evicted %s", lockTxid, newClaimTxid, dsTxid)

	// Mine 2 blocks to bury the restored [lock, claim] package -> keeper drops spend.
	mine(t, c)
	b.keeper().pass()
	if s, _ := b.keeper().pending(); s != 1 {
		t.Fatalf("expected spend still watched at 1 conf, got %d", s)
	}
	mine(t, c)
	b.keeper().pass()
	if s, _ := b.keeper().pending(); s != 0 {
		t.Fatalf("expected spend dropped after burial (2 confs), got %d", s)
	}
}

// TestPolicyRejectsTRUCAndBurnPinningRegtest verifies against real Bitcoin Core 28
// that VerifyBTCLeg rejects version-3 (TRUC) locks and positive-value OP_RETURN
// burn locks, and that SubmitPackage passes maxburnamount so a burn-bearing
// package succeeds when explicitly submitted.
func TestPolicyRejectsTRUCAndBurnPinningRegtest(t *testing.T) {
	c := regtestChain(t)
	tip, err := c.BlockCount()
	if err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	hl := NewHashLock(secret)
	sw := NewSwapBitcoin(c, nil, hl)
	b := sw.btcBackend.(*bitcoinBTCBackend)
	claimKey, _ := NewKey()
	refundKey, _ := NewKey()
	locktime := uint32(tip) + 100
	script, err := b.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), locktime)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := b.leg.P2SHAddress(script)
	if err != nil {
		t.Fatal(err)
	}

	// Helper: build and sign a custom-version tx spending a dedicated confirmed UTXO.
	fundCustomLock := func(version int32, burnSats int64) (string, string, uint32, uint64, string) {
		var seedAddr string
		if err := c.RPC().Call(&seedAddr, "getnewaddress"); err != nil {
			t.Fatal(err)
		}
		var seedTxid string
		if err := c.RPC().CallNamed(&seedTxid, "sendtoaddress", map[string]interface{}{"address": seedAddr, "amount": "0.15", "fee_rate": 2}); err != nil {
			t.Fatal(err)
		}
		mine(t, c)
		var unspents []struct {
			TxID string `json:"txid"`
			Vout uint32 `json:"vout"`
		}
		if err := c.RPC().Call(&unspents, "listunspent", 1, 9999, []string{seedAddr}); err != nil || len(unspents) == 0 {
			t.Fatalf("listunspent: %v len=%d", err, len(unspents))
		}
		var chgAddr string
		if err := c.RPC().Call(&chgAddr, "getrawchangeaddress"); err != nil {
			t.Fatal(err)
		}
		outputs := []map[string]interface{}{{addr: "0.10000000"}, {chgAddr: "0.04998000"}}
		var rawUnsigned string
		if err := c.RPC().Call(&rawUnsigned, "createrawtransaction",
			[]map[string]interface{}{{"txid": unspents[0].TxID, "vout": unspents[0].Vout}},
			outputs, uint32(0), false,
		); err != nil {
			t.Fatal(err)
		}
		rawBytes, err := hex.DecodeString(rawUnsigned)
		if err != nil {
			t.Fatal(err)
		}
		var msg wire.MsgTx
		if err := msg.Deserialize(bytes.NewReader(rawBytes)); err != nil {
			t.Fatal(err)
		}
		msg.Version = version
		if burnSats > 0 {
			burnSPK, err := txscript.NewScriptBuilder().AddOp(txscript.OP_RETURN).AddData([]byte("burn")).Script()
			if err != nil {
				t.Fatal(err)
			}
			msg.AddTxOut(wire.NewTxOut(burnSats, burnSPK))
		}
		var buf bytes.Buffer
		if err := msg.Serialize(&buf); err != nil {
			t.Fatal(err)
		}
		var signed struct {
			Hex      string `json:"hex"`
			Complete bool   `json:"complete"`
		}
		if err := c.RPC().Call(&signed, "signrawtransactionwithwallet", hex.EncodeToString(buf.Bytes())); err != nil || !signed.Complete {
			t.Fatalf("sign custom lock: %v complete=%v", err, signed.Complete)
		}
		txid, err := c.BroadcastMaxFee(signed.Hex, 0)
		if err != nil {
			t.Fatalf("broadcast custom lock (v=%d burn=%d): %v", version, burnSats, err)
		}
		mine(t, c)
		bh, err := c.BestBlockHash()
		if err != nil {
			t.Fatal(err)
		}
		vout, amt, err := b.locateHTLCOutput(signed.Hex, script)
		if err != nil {
			t.Fatal(err)
		}
		return txid, signed.Hex, vout, amt, bh
	}

	// 1. Version 3 (TRUC) lock tx mines on Core 28, but VerifyBTCLeg must refuse it.
	v3Txid, _, v3Vout, v3Amt, _ := fundCustomLock(3, 0)
	if _, err := sw.VerifyBTCLeg(hl.Hash, claimKey.PubKey(), refundKey.PubKey(), script, locktime, v3Txid, v3Vout, v3Amt, "", 1); err == nil {
		t.Fatalf("VerifyBTCLeg accepted version-3 TRUC lock %s", v3Txid)
	}

	// 2. 1-sat OP_RETURN burn lock mines on Core 28, VerifyBTCLeg must refuse it,
	// AND SubmitPackage with explicit maxburnamount accepts [burnLock, claim] after reorg.
	burnTxid, burnRaw, burnVout, burnAmt, burnBlkHash := fundCustomLock(2, 1)
	if _, err := sw.VerifyBTCLeg(hl.Hash, claimKey.PubKey(), refundKey.PubKey(), script, locktime, burnTxid, burnVout, burnAmt, "", 1); err == nil {
		t.Fatalf("VerifyBTCLeg accepted 1-sat OP_RETURN burn lock %s", burnTxid)
	}
	destSPK, err := c.NewDestScript()
	if err != nil {
		t.Fatal(err)
	}
	claimRaw, err := b.leg.BuildClaimTx(script, BitcoinSpendInput{
		TxID:   burnTxid,
		Vout:   burnVout,
		Amount: burnAmt,
		DestPK: destSPK,
		Fee:    2000,
	}, claimKey)
	if err != nil {
		t.Fatal(err)
	}
	var nothing interface{}
	if err := c.RPC().Call(&nothing, "invalidateblock", burnBlkHash); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SubmitPackage([]string{burnRaw, claimRaw}, 0); err != nil {
		t.Fatalf("SubmitPackage with maxburnamount failed on Core 28: %v", err)
	}
	mine(t, c)
}

// TestCounterpartySpentHTLCClassifiedWithoutTxIndexRegtest proves on real Bitcoin Core 28
// (specifically exercised with -txindex=0 as well as -txindex=1) that when a counterparty
// wallet funds and spends an HTLC, our non-funding wallet can still verify the lock via
// RawTxAndConfirmations and classify/bury the counterparty spend via InspectBTCSpend.
func TestCounterpartySpentHTLCClassifiedWithoutTxIndexRegtest(t *testing.T) {
	c := regtestChain(t)
	tip, err := c.BlockCount()
	if err != nil {
		t.Fatal(err)
	}

	// Create/load a separate counterparty wallet so neither the lock nor the refund is in c's wallet.
	base := NewRPC(
		c.rpc.url[len("http://"):strings.LastIndex(c.rpc.url, ":")],
		func() int { p, _ := strconv.Atoi(c.rpc.url[strings.LastIndex(c.rpc.url, ":")+1:]); return p }(),
		c.rpc.user, c.rpc.pass,
	)
	cpName := "cp-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	var cw struct{ Name string `json:"name"` }
	if err := base.Call(&cw, "createwallet", cpName); err != nil {
		t.Fatalf("create counterparty wallet: %v", err)
	}
	defer func() {
		var u struct{}
		_ = base.Call(&u, "unloadwallet", cpName)
	}()
	cpChain := NewBitcoinChain(base, cpName, &chaincfg.RegressionNetParams)

	// Fund the counterparty wallet from c and mine 1 block.
	var cpAddr string
	if err := cpChain.RPC().Call(&cpAddr, "getnewaddress"); err != nil {
		t.Fatal(err)
	}
	var seedTxid string
	if err := c.RPC().CallNamed(&seedTxid, "sendtoaddress", map[string]interface{}{"address": cpAddr, "amount": "0.2", "fee_rate": 2}); err != nil {
		t.Fatal(err)
	}
	mine(t, c)

	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	hl := NewHashLock(secret)
	cpSwap := NewSwapBitcoin(cpChain, nil, hl)
	ourSwap := NewSwapBitcoin(c, nil, hl)
	claimKey, _ := NewKey()
	refundKey, _ := NewKey()
	locktime := uint32(tip) + 1
	script, err := cpSwap.btcBackend.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), locktime)
	if err != nil {
		t.Fatal(err)
	}
	htlcAddr, err := cpSwap.btcBackend.(*bitcoinBTCBackend).leg.P2SHAddress(script)
	if err != nil {
		t.Fatal(err)
	}
	var lockTxid string
	if err := cpChain.RPC().CallNamed(&lockTxid, "sendtoaddress", map[string]interface{}{"address": htlcAddr, "amount": "0.1", "fee_rate": 2}); err != nil {
		t.Fatal(err)
	}
	mine(t, c)

	// Our wallet (which did NOT fund lockTxid) must verify it cleanly even under -txindex=0.
	cpRaw, _, err := cpChain.RawTxAndConfirmations(lockTxid)
	if err != nil {
		t.Fatal(err)
	}
	vout, amt, err := cpSwap.btcBackend.(*bitcoinBTCBackend).locateHTLCOutput(cpRaw, script)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := ourSwap.VerifyBTCLeg(hl.Hash, claimKey.PubKey(), refundKey.PubKey(), script, locktime, lockTxid, vout, amt, "", 1)
	if err != nil {
		t.Fatalf("our wallet VerifyBTCLeg failed on counterparty lock: %v", err)
	}

	// Counterparty refunds the HTLC and mines 2 blocks (neither tx is in our wallet!).
	refundTxid, err := cpSwap.RefundBTCLeg(verified.Leg, refundKey, locktime, 2000)
	if err != nil {
		t.Fatalf("counterparty RefundBTCLeg: %v", err)
	}
	mine(t, c)
	mine(t, c)

	// Our wallet inspects the spend: must classify refundTxid with 2 confs even under -txindex=0!
	sp, err := c.InspectBTCSpend(verified.Leg, strings.Repeat("aa", 32))
	if err != nil {
		t.Fatalf("our wallet InspectBTCSpend failed: %v", err)
	}
	if sp.OutputSpenderTxID != refundTxid || sp.OutputSpenderStatus != BTCHTLCSpendRefund || sp.OutputSpenderConfs != 2 {
		t.Fatalf("expected counterparty refund %s classified with 2 confs, got %+v", refundTxid, sp)
	}
}
