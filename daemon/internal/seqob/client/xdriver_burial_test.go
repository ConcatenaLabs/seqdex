package client

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

// burialFakeOps extends fakeOps with optional btcSpendInspector, btcClaimKeeper,
// and seqClaimBurialChecker hooks so unit tests can control exact confirmation
// depths, eviction, and lock replacement transitions.
type burialFakeOps struct {
	*fakeOps
	mu              sync.Mutex
	spendState      *xchain.BTCSpendState
	claimCalls      int
	driveCalls      int
	watchCalls      int
	lastBurialDepth int
	currentClaimID  string
	seqClaimConfs   int
	seqOutUnspent   bool
	seqClaimCalls   int
	watchSeqTxid    string
	watchSeqErr     error
	onDriveKeeper   func()
}

func (b *burialFakeOps) ClaimBTCLeg(leg *xchain.LegLock, key *xchain.Key, fee uint64) (string, error) {
	b.mu.Lock()
	b.claimCalls++
	id := "btc-claim-" + string(rune('0'+b.claimCalls))
	b.currentClaimID = id
	b.mu.Unlock()
	return id, nil
}

func (b *burialFakeOps) InspectBTCSpend(leg *xchain.LegLock, spendTxid string) (*xchain.BTCSpendState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.spendState == nil {
		return &xchain.BTCSpendState{SpendTxID: spendTxid, SpendInMempool: true}, nil
	}
	cp := *b.spendState
	if cp.SpendTxID == "" {
		cp.SpendTxID = spendTxid
	}
	return &cp, nil
}

func (b *burialFakeOps) WatchBTCClaim(leg *xchain.LegLock, claimKey *xchain.Key, fee uint64, existingTxid string, burialDepth int) error {
	b.mu.Lock()
	b.watchCalls++
	b.lastBurialDepth = burialDepth
	if b.currentClaimID == "" {
		b.currentClaimID = existingTxid
	}
	b.mu.Unlock()
	return nil
}

func (b *burialFakeOps) WatchSEQClaim(leg *xchain.LegLock) (string, []byte, error) {
	b.mu.Lock()
	txid, werr := b.watchSeqTxid, b.watchSeqErr
	b.mu.Unlock()
	if txid != "" || werr != nil {
		return txid, nil, werr
	}
	return b.fakeOps.WatchSEQClaim(leg)
}

func (b *burialFakeOps) DriveBTCKeeper() {
	b.mu.Lock()
	b.driveCalls++
	fn := b.onDriveKeeper
	b.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (b *burialFakeOps) CurrentBTCSpendTxID(fundTxid string, vout uint32, kind string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.currentClaimID
}

func (b *burialFakeOps) SeqTxConfirmations(txid string) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.seqClaimConfs, nil
}

func (b *burialFakeOps) SeqOutputUnspent(txid string, vout uint32) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.seqOutUnspent, nil
}

func (b *burialFakeOps) ClaimSEQLeg(leg *xchain.LegLock, key *xchain.Key, fee uint64) (string, error) {
	b.mu.Lock()
	b.seqClaimCalls++
	b.mu.Unlock()
	return b.fakeOps.ClaimSEQLeg(leg, key, fee)
}

func TestSettleMakerForwardWaitsForBTCClaimBurial(t *testing.T) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	h := sha256.Sum256(secret)
	btcClaimKey, _ := xchain.NewKey()
	seqRefundKey, _ := xchain.NewKey()

	st := &fakeChainState{
		btcTip:       100,
		seqTip:       50,
		btcConfs:     map[string]int{"btc-htlc": 2},
		seqClaimedBy: secret,
	}
	ops := &burialFakeOps{
		fakeOps:    &fakeOps{st: st, hashH: h[:]},
		spendState: &xchain.BTCSpendState{SpendInMempool: true, SpendConfs: 0},
	}
	btcLeg := &xchain.LegLock{
		Script:   []byte{0x51},
		Funded:   &xchain.FundedHTLC{TxID: "btc-htlc", Vout: 0, Amount: 50_000},
		Locktime: 200,
	}
	seqLeg := &xchain.LegLock{
		Script:   []byte{0x52},
		Funded:   &xchain.FundedHTLC{TxID: "seq-htlc", Vout: 1, Amount: 100_000, AssetID: "asset"},
		Locktime: 150,
	}

	var mu sync.Mutex
	var snapshots []MakerForwardResult
	res := &MakerForwardResult{HashH: h[:], BtcClaimKey: btcClaimKey, SeqRefundKey: seqRefundKey, BtcLeg: btcLeg, SeqLeg: seqLeg}
	done := make(chan error, 1)
	go func() {
		_, err := settleMakerForward(context.Background(), ops, res, btcLeg, seqLeg, btcClaimKey, seqRefundKey,
			200, 150, "asset", 50_000, 100_000, 1000, MinBTCLegDepth, XcTiming{Poll: 5 * time.Millisecond}, nil,
			func(r *MakerForwardResult) {
				mu.Lock()
				snapshots = append(snapshots, *r)
				mu.Unlock()
			}, func(string, ...interface{}) {})
		done <- err
	}()

	// Wait for broadcast snapshot: Settled MUST remain false at 0 confs.
	deadline := time.Now().Add(time.Second)
	for {
		mu.Lock()
		gotClaim := false
		for _, s := range snapshots {
			if s.BtcClaimTxid != "" {
				gotClaim = true
				if s.Settled {
					mu.Unlock()
					t.Fatal("settleMakerForward marked Settled=true at 0 confirmations")
				}
			}
		}
		mu.Unlock()
		if gotClaim {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for BTC claim broadcast")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Advance to 1 confirmation: MUST still not settle.
	ops.mu.Lock()
	ops.spendState = &xchain.BTCSpendState{SpendConfs: 1}
	ops.mu.Unlock()
	select {
	case err := <-done:
		t.Fatalf("settleMakerForward returned early at 1 conf (err=%v, settled=%v)", err, res.Settled)
	case <-time.After(40 * time.Millisecond):
	}

	// Advance to 2 confirmations (MinBTCLegDepth): MUST settle now.
	ops.mu.Lock()
	ops.spendState = &xchain.BTCSpendState{SpendConfs: MinBTCLegDepth}
	ops.mu.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("settleMakerForward failed after burial: %v", err)
		}
		if !res.Settled || res.BtcClaimTxid == "" {
			t.Fatalf("expected Settled=true and BtcClaimTxid set, got %+v", res)
		}
	case <-time.After(time.Second):
		t.Fatal("settleMakerForward did not settle after reaching burial depth")
	}
}

func TestSettleMakerForwardLockReplacedNeverSettlesAndRefundsUnspentSeq(t *testing.T) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	h := sha256.Sum256(secret)
	btcClaimKey, _ := xchain.NewKey()
	seqRefundKey, _ := xchain.NewKey()
	btcLeg := &xchain.LegLock{Script: []byte{0x51}, Funded: &xchain.FundedHTLC{TxID: "btc-htlc", Vout: 0, Amount: 50_000}, Locktime: 200}
	seqLeg := &xchain.LegLock{Script: []byte{0x52}, Funded: &xchain.FundedHTLC{TxID: "seq-htlc", Vout: 1, Amount: 100_000, AssetID: "asset"}, Locktime: 150}

	t.Run("seq-already-spent-returns-ErrBTCLockReplaced", func(t *testing.T) {
		st := &fakeChainState{btcTip: 100, seqTip: 50, btcConfs: map[string]int{"btc-htlc": 2}, seqClaimedBy: secret}
		ops := &burialFakeOps{
			fakeOps:       &fakeOps{st: st, hashH: h[:]},
			spendState:    &xchain.BTCSpendState{LockReplaced: true, ReplacingTxID: "ds-tx", ReplacingConfs: MinBTCLegDepth},
			seqOutUnspent: false,
			seqClaimConfs: MinSeqClaimDepth,
		}
		res, err := ResumeMakerForward(MakerForwardResumeParams{
			Ops: ops, BtcLeg: btcLeg, SeqLeg: seqLeg, BtcClaimKey: btcClaimKey, SeqRefundKey: seqRefundKey,
			HashH: h[:], Secret: secret, BtcClaimTxid: "old-claim", BtcLocktime: 200, SeqLocktime: 150,
			AssetHex: "asset", BtcAmount: 50_000, SeqAmount: 100_000, SpendFeeSats: 1000,
			Timing: XcTiming{Poll: 5 * time.Millisecond},
		})
		if !errors.Is(err, xchain.ErrBTCLockReplaced) {
			t.Fatalf("expected ErrBTCLockReplaced, got %v", err)
		}
		if res.Settled {
			t.Fatal("MUST NOT mark Settled=true when BTC lock was replaced")
		}
	})

	t.Run("seq-unspent-after-reorg-falls-back-to-seq-refund", func(t *testing.T) {
		st := &fakeChainState{btcTip: 100, seqTip: 155, btcConfs: map[string]int{"btc-htlc": 2}, seqClaimedBy: secret}
		ops := &burialFakeOps{
			fakeOps:       &fakeOps{st: st, hashH: h[:]},
			spendState:    &xchain.BTCSpendState{LockReplaced: true, ReplacingTxID: "ds-tx", ReplacingConfs: MinBTCLegDepth},
			seqOutUnspent: true,
			seqClaimConfs: MinSeqClaimDepth, // refund confirms to burial depth
		}
		res, err := ResumeMakerForward(MakerForwardResumeParams{
			Ops: ops, BtcLeg: btcLeg, SeqLeg: seqLeg, BtcClaimKey: btcClaimKey, SeqRefundKey: seqRefundKey,
			HashH: h[:], Secret: secret, BtcClaimTxid: "old-claim", BtcLocktime: 200, SeqLocktime: 150,
			AssetHex: "asset", BtcAmount: 50_000, SeqAmount: 100_000, SpendFeeSats: 1000,
			Timing: XcTiming{Poll: 5 * time.Millisecond},
		})
		if !errors.Is(err, ErrXcRefunded) {
			t.Fatalf("expected ErrXcRefunded fallback when SEQ leg returned unspent, got %v", err)
		}
		if res.Settled || !res.RefundBuried || res.SeqRefundTx == "" {
			t.Fatalf("expected Settled=false, RefundBuried=true, and SeqRefundTx set, got %+v", res)
		}
	})
}

func TestResumeMakerReverseWaitsForSEQClaimBurial(t *testing.T) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	h := sha256.Sum256(secret)
	seqClaimKey, _ := xchain.NewKey()
	btcRefundKey, _ := xchain.NewKey()
	btcLeg := &xchain.LegLock{Script: []byte{0x51}, Funded: &xchain.FundedHTLC{TxID: "btc-htlc", Vout: 0, Amount: 50_000}, Locktime: 200}
	seqLeg := &xchain.LegLock{Script: []byte{0x52}, Funded: &xchain.FundedHTLC{TxID: "seq-htlc", Vout: 1, Amount: 100_000, AssetID: "asset"}, Locktime: 150}

	st := &fakeChainState{btcTip: 100, seqTip: 50, btcConfs: map[string]int{"btc-htlc": 2}}
	ops := &burialFakeOps{
		fakeOps:       &fakeOps{st: st, hashH: h[:], secretForTest: secret},
		seqClaimConfs: 1,
		seqOutUnspent: false,
	}

	var res *MakerReverseResult
	done := make(chan error, 1)
	go func() {
		var err error
		res, err = ResumeMakerReverse(MakerReverseResumeParams{
			Ops: ops, BtcLeg: btcLeg, SeqLeg: seqLeg, SeqBlockHash: "seq-block-hash",
			SeqClaimTxid: "seq-claim-existing", Secret: secret, HashH: h[:],
			SeqClaimKey: seqClaimKey, BtcRefundKey: btcRefundKey,
			BtcLocktime: 200, SeqLocktime: 150, AssetHex: "asset", BtcAmount: 50_000, SeqAmount: 100_000,
			Timing: XcTiming{Poll: 5 * time.Millisecond},
		})
		done <- err
	}()

	// At 1 confirmation, must still wait (MinSeqClaimDepth = 6).
	select {
	case err := <-done:
		t.Fatalf("ResumeMakerReverse returned early at 1 seq conf (err=%v)", err)
	case <-time.After(40 * time.Millisecond):
	}

	// Bury to MinSeqClaimDepth: must settle now.
	ops.mu.Lock()
	ops.seqClaimConfs = MinSeqClaimDepth
	ops.mu.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ResumeMakerReverse failed: %v", err)
		}
		if !res.Settled || res.SeqClaimTxid != "seq-claim-existing" {
			t.Fatalf("unexpected result: %+v", res)
		}
	case <-time.After(time.Second):
		t.Fatal("ResumeMakerReverse did not settle after seq claim buried")
	}
}

type restrictedInspectFakeOps struct {
	*settleFakeOps
	mu         sync.Mutex
	spendState *xchain.BTCSpendState
	driveCalls int
}

func (o *restrictedInspectFakeOps) InspectBTCSpend(leg *xchain.LegLock, spendTxid string) (*xchain.BTCSpendState, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	cp := *o.spendState
	if cp.SpendTxID == "" {
		cp.SpendTxID = spendTxid
	}
	return &cp, nil
}
func (o *restrictedInspectFakeOps) WatchBTCClaim(leg *xchain.LegLock, claimKey *xchain.Key, fee uint64, existingTxid string, burialDepth int) error {
	return nil
}
func (o *restrictedInspectFakeOps) DriveBTCKeeper() {
	o.mu.Lock()
	o.driveCalls++
	o.mu.Unlock()
}
func (o *restrictedInspectFakeOps) CurrentBTCSpendTxID(fundTxid string, vout uint32, kind string) string {
	return ""
}

func TestRestrictedSellerBTCLockReplacedTriggersImmediateSequentiaCancel(t *testing.T) {
	// Before T_seq: BTC lock is replaced by a buried conflicting tx, AND the
	// anchored Sequentia reorg left our Sequentia lock absent with unspent fee inputs.
	// sellerResumeOnce MUST immediately broadcast CancelAbsentTx without waiting for T_seq.
	fx := newRestrictedSettleFixture(t, 1_700_000_000-3600) // 1 hour BEFORE T_seq
	feeIn := restricted.Outpoint{Txid: strings.Repeat("55", 32), Vout: 0}
	fx.locked.Inputs = []restricted.Outpoint{feeIn}
	fx.locked.FeeInputs = []restricted.Outpoint{feeIn}

	// Remove Sequentia lock outputs and raw/wallet txs (absent after anchored reorg),
	// while keeping the lock's fee input unspent in the UTXO set.
	delete(fx.chain.utxos, fx.locked.Txid+":0")
	delete(fx.chain.utxos, fx.locked.Txid+":1")
	delete(fx.chain.rawTxs, fx.locked.Txid)
	delete(fx.chain.walletTxs, fx.locked.Txid)
	fx.chain.utxos[feeIn.Txid+":0"] = &settleUTXO{
		txid: feeIn.Txid, vout: 0, asset: fx.locked.Terms.PotAsset, value: 50_000,
		spkHex: hex.EncodeToString(fx.reserve0.Script),
	}

	ops := &restrictedInspectFakeOps{
		settleFakeOps: fx.ops,
		spendState: &xchain.BTCSpendState{
			LockReplaced:   true,
			ReplacingTxID:  strings.Repeat("ee", 32),
			ReplacingConfs: MinBTCLegDepth,
		},
	}

	st := fx.sellerState()
	st.Secret = hex.EncodeToString(fx.secret)
	st.BtcClaimTxid = "evicted-claim"
	r := &RestrictedSwap{
		Party:         fx.sellerParty,
		BtcMedianTime: func() (int64, error) { return int64(fx.tSeq) - 3600, nil },
		RfaPerVb:      2,
		BtcFee:        1000,
		Timing:        XcTiming{Poll: 5 * time.Millisecond},
	}
	out, err := ResumeRestricted(r, st, func([]byte) (XcOps, error) { return ops, nil })
	if err == nil || !strings.Contains(err.Error(), "broadcast Sequentia lock cancel") {
		t.Fatalf("expected immediate CancelAbsentTx broadcast error waiting for burial, got err=%v out=%+v", err, out)
	}
	if out.Settled {
		t.Fatal("MUST NOT mark Settled=true when BTC lock was replaced")
	}
	if len(fx.chain.broadcastTxs) != 1 {
		t.Fatalf("expected 1 CancelAbsentTx self-spend broadcast, got %d", len(fx.chain.broadcastTxs))
	}
}

func TestRestrictedSellerEvictedZeroConfClaimRebroadcastsInsteadOfHanging(t *testing.T) {
	// Even when gettransaction would report confs=0, btcSpendInspector sees
	// LockInputsUnspent=true (both lock and claim evicted) and forces ClaimBTCLeg
	// to re-submit instead of returning "0/2 confirmations; waiting for burial".
	fx := newRestrictedSettleFixture(t, 1_700_000_000-3600)
	fx.ops.btcConfsSet = true
	fx.ops.btcConfs = 0 // simulates bitcoind gettransaction returning 0 for evicted wallet tx
	ops := &restrictedInspectFakeOps{
		settleFakeOps: fx.ops,
		spendState: &xchain.BTCSpendState{
			LockInputsUnspent: true,
		},
	}

	st := fx.sellerState()
	st.Secret = hex.EncodeToString(fx.secret)
	st.BtcClaimTxid = "evicted-claim-tx"
	r := &RestrictedSwap{
		Party:         fx.sellerParty,
		Ops:           ops,
		BtcMedianTime: func() (int64, error) { return int64(fx.tSeq) - 3600, nil },
		RfaPerVb:      2,
		BtcFee:        1000,
		Timing:        XcTiming{Poll: 5 * time.Millisecond},
	}
	confirmed, err := r.sellerClaimBTC(st, fx.btcKey, fx.secret)
	if confirmed {
		t.Fatal("must not mark confirmed while claim has 0 confs")
	}
	if err == nil {
		t.Fatal("expected waiting-for-burial error")
	}
	if fx.ops.btcClaimCalls != 1 {
		t.Fatalf("expected ClaimBTCLeg to be re-invoked for evicted claim, got %d calls", fx.ops.btcClaimCalls)
	}
	if st.BtcClaimTxid != "btc-claim-tx" {
		t.Fatalf("expected BtcClaimTxid updated to fresh claim txid, got %q", st.BtcClaimTxid)
	}
}

func TestWaitBTCClaimBuriedPropagatesConfiguredDepth(t *testing.T) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	h := sha256.Sum256(secret)
	btcClaimKey, _ := xchain.NewKey()
	st := &fakeChainState{btcTip: 100, seqTip: 50, btcConfs: map[string]int{"btc-htlc": 6}}
	ops := &burialFakeOps{
		fakeOps:    &fakeOps{st: st, hashH: h[:]},
		spendState: &xchain.BTCSpendState{SpendConfs: 6},
	}
	btcLeg := &xchain.LegLock{Script: []byte{0x51}, Funded: &xchain.FundedHTLC{TxID: "btc-htlc", Vout: 0, Amount: 50_000}, Locktime: 200}

	txid, err := waitBTCClaimBuried(context.Background(), ops, btcLeg, btcClaimKey, 1000, 200, 6, 6, "claim-6", nil, nil, nil, XcTiming{Poll: 5 * time.Millisecond}, nil)
	if err != nil || txid != "claim-6" {
		t.Fatalf("waitBTCClaimBuried failed: txid=%q err=%v", txid, err)
	}
	ops.mu.Lock()
	gotDepth := ops.lastBurialDepth
	ops.mu.Unlock()
	if gotDepth != 6 {
		t.Fatalf("expected WatchBTCClaim to receive configured burialDepth=6, got %d", gotDepth)
	}
}

func TestResumeMakerReverseFallsBackToBTCRefundWhenSEQLegLost(t *testing.T) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	h := sha256.Sum256(secret)
	seqClaimKey, _ := xchain.NewKey()
	btcRefundKey, _ := xchain.NewKey()
	btcLeg := &xchain.LegLock{Script: []byte{0x51}, Funded: &xchain.FundedHTLC{TxID: "btc-htlc", Vout: 0, Amount: 50_000}, Locktime: 200}
	seqLeg := &xchain.LegLock{Script: []byte{0x52}, Funded: &xchain.FundedHTLC{TxID: "seq-htlc", Vout: 1, Amount: 100_000, AssetID: "asset"}, Locktime: 150}

	// Simulate our prior SEQ claim evicted and taker refunding SEQ leg (ErrNoPreimage, buried),
	// with BTC tip past T_btc so ResumeMakerReverse must fall through and refund our BTC!
	st := &fakeChainState{btcTip: 205, seqTip: 160, btcConfs: map[string]int{"btc-htlc": 2}}
	ops := &burialFakeOps{
		fakeOps:       &fakeOps{st: st, hashH: h[:], secretForTest: secret},
		spendState:    &xchain.BTCSpendState{SpendConfs: MinBTCLegDepth}, // BTC refund buries
		seqClaimConfs: 0,
		seqOutUnspent: false,
		watchSeqTxid:  "taker-seq-refund",
		watchSeqErr:   xchain.ErrNoPreimage,
	}
	// Override via helper: wrap ops so SeqTxConfirmations distinguishes claim vs refund txid.
	wrapped := &reverseFallbackFakeOps{burialFakeOps: ops, confsByTx: map[string]int{
		"evicted-seq-claim": 0,
		"taker-seq-refund":  MinSeqClaimDepth,
	}}

	res, err := ResumeMakerReverse(MakerReverseResumeParams{
		Ops: wrapped, BtcLeg: btcLeg, SeqLeg: seqLeg, SeqBlockHash: "seq-block-hash",
		SeqClaimTxid: "evicted-seq-claim", Secret: secret, HashH: h[:],
		SeqClaimKey: seqClaimKey, BtcRefundKey: btcRefundKey,
		BtcLocktime: 200, SeqLocktime: 150, AssetHex: "asset", BtcAmount: 50_000, SeqAmount: 100_000,
		Timing: XcTiming{Poll: 5 * time.Millisecond},
	})
	if !errors.Is(err, ErrXcRefunded) {
		t.Fatalf("expected ErrXcRefunded fallback after SEQ leg lost, got err=%v res=%+v", err, res)
	}
	if res.Settled || !res.RefundBuried || res.BtcRefundTx == "" {
		t.Fatalf("expected Settled=false, RefundBuried=true, and BtcRefundTx set, got %+v", res)
	}
}

type reverseFallbackFakeOps struct {
	*burialFakeOps
	confsByTx map[string]int
}

func (o *reverseFallbackFakeOps) SeqTxConfirmations(txid string) (int, error) {
	return o.confsByTx[txid], nil
}

func TestRestrictedSellerPreRevealBTCLockReplacedTriggersImmediateCancel(t *testing.T) {
	// Even BEFORE the buyer reveals the secret (Secret == "", BtcClaimTxid == "")
	// and BEFORE T_seq, if the buyer's BTC lock is replaced by a buried tx and
	// the anchored Sequentia reorg left our Sequentia lock absent with unspent
	// fee inputs, sellerResumeOnce MUST detect the replacement pre-reveal and
	// immediately broadcast CancelAbsentTx!
	fx := newRestrictedSettleFixture(t, 1_700_000_000-3600) // 1 hour BEFORE T_seq
	feeIn := restricted.Outpoint{Txid: strings.Repeat("56", 32), Vout: 0}
	fx.locked.Inputs = []restricted.Outpoint{feeIn}
	fx.locked.FeeInputs = []restricted.Outpoint{feeIn}

	delete(fx.chain.utxos, fx.locked.Txid+":0")
	delete(fx.chain.utxos, fx.locked.Txid+":1")
	delete(fx.chain.rawTxs, fx.locked.Txid)
	delete(fx.chain.walletTxs, fx.locked.Txid)
	fx.chain.utxos[feeIn.Txid+":0"] = &settleUTXO{
		txid: feeIn.Txid, vout: 0, asset: fx.locked.Terms.PotAsset, value: 50_000,
		spkHex: hex.EncodeToString(fx.reserve0.Script),
	}

	ops := &restrictedInspectFakeOps{
		settleFakeOps: fx.ops,
		spendState: &xchain.BTCSpendState{
			LockReplaced:   true,
			ReplacingTxID:  strings.Repeat("ef", 32),
			ReplacingConfs: MinBTCLegDepth,
		},
	}

	st := fx.sellerState()
	// Pre-reveal: neither Secret nor BtcClaimTxid is set!
	st.Secret = ""
	st.BtcClaimTxid = ""
	r := &RestrictedSwap{
		Party:         fx.sellerParty,
		BtcMedianTime: func() (int64, error) { return int64(fx.tSeq) - 3600, nil },
		RfaPerVb:      2,
		BtcFee:        1000,
		Timing:        XcTiming{Poll: 5 * time.Millisecond},
	}
	out, err := ResumeRestricted(r, st, func([]byte) (XcOps, error) { return ops, nil })
	if err == nil || !strings.Contains(err.Error(), "broadcast Sequentia lock cancel") {
		t.Fatalf("expected immediate pre-reveal CancelAbsentTx broadcast, got err=%v out=%+v", err, out)
	}
	if out.Settled {
		t.Fatal("MUST NOT mark Settled=true when BTC lock was replaced pre-reveal")
	}
	if len(fx.chain.broadcastTxs) != 1 {
		t.Fatalf("expected 1 CancelAbsentTx broadcast, got %d", len(fx.chain.broadcastTxs))
	}
}
