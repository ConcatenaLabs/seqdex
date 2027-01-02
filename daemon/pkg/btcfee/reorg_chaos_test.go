package btcfee

import (
	"reflect"
	"sort"
	"testing"
)

// Scope note:
// Package btcfee verifies staker payout waterfalls and advances the Q64.64
// accrual ledger across confirmed Bitcoin batches in strict (Height, TxIndex)
// order within SnapshotWindowBlocks = 6. It does not track Bitcoin headers,
// MTP, or unburied mempool/tip blocks itself: in production, batches are fed to
// Ledger.ApplyAdmissible only after reaching d_credit_bury = 6 parent-chain
// confirmations, and any parent reorg deeper than 6 blocks rebuilds ledger
// state from a pre-fork checkpoint. The tests below exercise real Ledger,
// BuildBatch, Verify, ApplyAdmissible, and Snapshot invariants through a
// deterministic d_credit_bury = 6 burial harness across height bursts,
// equal-height rival tips, and 6..20-block parent-chain reorgs.

const dCreditBury = uint32(6)

type buriedChainDriver struct {
	genesis uint32
	bMin    uint16
	weights WeightsAt
	tip     uint32
	blocks  map[uint32][]BatchTx // parent height -> ordered batches in that block
}

func newBuriedChainDriver(genesis uint32, bMin uint16, weights WeightsAt) *buriedChainDriver {
	return &buriedChainDriver{
		genesis: genesis,
		bMin:    bMin,
		weights: weights,
		tip:     genesis,
		blocks:  make(map[uint32][]BatchTx),
	}
}

func (d *buriedChainDriver) buriedThrough() (uint32, bool) {
	if d.tip < d.genesis || d.tip-d.genesis+1 < dCreditBury {
		return 0, false
	}
	return d.tip - (dCreditBury - 1), true
}

// materialize replays only blocks buried by at least d_credit_bury = 6 blocks.
func (d *buriedChainDriver) materialize(t *testing.T) (*Ledger, []Decision) {
	t.Helper()
	l, err := NewLedger(d.genesis, d.bMin, d.weights)
	if err != nil {
		t.Fatal(err)
	}
	cutoff, ok := d.buriedThrough()
	if !ok {
		return l, nil
	}
	var heights []uint32
	for h := range d.blocks {
		if h >= d.genesis && h <= cutoff {
			heights = append(heights, h)
		}
	}
	sort.Slice(heights, func(i, j int) bool { return heights[i] < heights[j] })
	var decisions []Decision
	for _, h := range heights {
		txs := append([]BatchTx(nil), d.blocks[h]...)
		sort.Slice(txs, func(i, j int) bool { return txs[i].TxIndex < txs[j].TxIndex })
		for _, tx := range txs {
			dec, err := l.ApplyAdmissible(tx)
			if err != nil {
				t.Fatalf("ApplyAdmissible at height %d txIndex %d: %v", h, tx.TxIndex, err)
			}
			decisions = append(decisions, dec)
		}
	}
	return l, decisions
}

func stampConfirmed(tx BatchTx, height, txIndex uint32) BatchTx {
	tx.Height = height
	tx.TxIndex = txIndex
	tx.MerkleDepth = 4
	tx.StrippedBytes = 220
	return tx
}

func TestBtcFeeReorgChaos_RapidHeightBurstWithoutMTPAdvance(t *testing.T) {
	s1, s2, s3 := script(1), script(2), script(3)
	maker1, maker2 := script(101), script(102)
	weights := func(h uint32) map[Script22]uint64 {
		w := stake(s1, s2, s3)
		// Balanced weights with period 19 (> SnapshotWindowBlocks = 6) so all 3
		// stakers clear TauBTC = 5,000 and every height in a window has a unique split.
		w[s1] = MinStakeWeightBTC * uint64(10+((h-100)%19))
		w[s2] = MinStakeWeightBTC * 15
		w[s3] = MinStakeWeightBTC * 20
		return w
	}

	l := ledger(t, 100, weights)

	// BIP 54 / Type-0x01 64-byte stripped transactions must be rejected.
	snap100, err := l.Snapshot(100)
	if err != nil {
		t.Fatal(err)
	}
	bad64, err := BuildBatch(snap100, 30_000, 10, maker1[:])
	if err != nil {
		t.Fatal(err)
	}
	bad64 = stampConfirmed(bad64, 100, 1)
	bad64.StrippedBytes = ForbiddenSPVTxBytes
	if _, err := l.Verify(bad64); err == nil {
		t.Fatal("accepted 64-byte stripped SPV payout batch")
	}

	// Same-block multi-tx burst at height 100 (MTP does not exist in btcfee;
	// ordering is strictly (Height, TxIndex)).
	tx1, err := BuildBatch(snap100, 30_000, 10, maker1[:])
	if err != nil {
		t.Fatal(err)
	}
	dec1, err := l.ApplyAdmissible(stampConfirmed(tx1, 100, 1))
	if err != nil || dec1.Branch != BranchA || dec1.ReferenceHeight != 100 {
		t.Fatalf("tx1 decision = %+v, err = %v", dec1, err)
	}

	// Second batch in the SAME block built from the post-tx1 sequential snapshot at 100.
	snap100After1, err := l.Snapshot(100)
	if err != nil {
		t.Fatal(err)
	}
	tx2, err := BuildBatch(snap100After1, 25_000, 10, maker2[:])
	if err != nil {
		t.Fatal(err)
	}
	// Equal or lower TxIndex in the same block is rejected.
	if _, err := l.Verify(stampConfirmed(tx2, 100, 1)); err == nil {
		t.Fatal("accepted duplicate TxIndex in same-block burst")
	}
	dec2, err := l.ApplyAdmissible(stampConfirmed(tx2, 100, 2))
	if err != nil || dec2.Branch != BranchA {
		t.Fatalf("tx2 decision = %+v, err = %v", dec2, err)
	}

	// Maker 1 prepares a batch against frozen height 100, then parent height
	// bursts +6 blocks to 106 with zero MTP involvement. Age == 6 (SnapshotWindowBlocks)
	// is still admissible via BranchB!
	frozen100, err := l.Snapshot(100)
	if err != nil {
		t.Fatal(err)
	}
	txFrozenEdge, err := BuildBatch(frozen100, 90_000, 10, maker1[:])
	if err != nil {
		t.Fatal(err)
	}
	// If burst jumps +7 blocks to 107 (age 7 > SnapshotWindowBlocks=6), it is rejected.
	if _, err := l.Verify(stampConfirmed(txFrozenEdge, 107, 1)); err != errMismatch {
		t.Fatalf("age 7 verify err = %v, want %v", err, errMismatch)
	}
	// At height 106 (age 6 == SnapshotWindowBlocks), BranchB admits it and records quota.
	dec3, err := l.ApplyAdmissible(stampConfirmed(txFrozenEdge, 106, 1))
	if err != nil || dec3.Branch != BranchB || dec3.ReferenceHeight != 100 {
		t.Fatalf("age 6 BranchB decision = %+v, err = %v", dec3, err)
	}

	// Within < 6 blocks of height 106 (e.g. burst to 111, delta 5), Maker 1 cannot
	// use another stale snapshot (errQuota), while at 112 (delta 6) quota refreshes.
	frozen105, err := l.Snapshot(105)
	if err != nil {
		t.Fatal(err)
	}
	txQuotaBlocked, err := BuildBatch(frozen105, 90_000, 10, maker1[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Verify(stampConfirmed(txQuotaBlocked, 111, 1)); err != errQuota {
		t.Fatalf("delta 5 quota err = %v, want %v", err, errQuota)
	}

	frozen106, err := l.Snapshot(106)
	if err != nil {
		t.Fatal(err)
	}
	txQuotaRefreshed, err := BuildBatch(frozen106, 90_000, 10, maker1[:])
	if err != nil {
		t.Fatal(err)
	}
	dec4, err := l.ApplyAdmissible(stampConfirmed(txQuotaRefreshed, 112, 1))
	if err != nil || dec4.Branch != BranchB || dec4.ReferenceHeight != 106 {
		t.Fatalf("delta 6 refreshed BranchB decision = %+v, err = %v", dec4, err)
	}

	// Snapshot lookback outside retained 6-block window fails cleanly.
	if _, err := l.Snapshot(105); err == nil {
		t.Fatal("expected snapshot at height 105 (7 behind 112) to be outside retained window")
	}
}

func TestBtcFeeReorgChaos_EqualHeightRivalParentTips(t *testing.T) {
	s1, s2 := script(1), script(2)
	makerA, makerB := script(201), script(202)
	wFn := func(h uint32) (map[Script22]uint64, error) {
		w := stake(s1, s2)
		w[s1] = MinStakeWeightBTC * (1 + uint64(h%3))
		return w, nil
	}

	// Base chain buried through height 500 (tip = 505).
	drv := newBuriedChainDriver(500, 10, wFn)
	baseLedger, _ := drv.materialize(t)
	snap500, err := baseLedger.Snapshot(500)
	if err != nil {
		t.Fatal(err)
	}
	seedTx, err := BuildBatch(snap500, 20_000, 10, makerA[:])
	if err != nil {
		t.Fatal(err)
	}
	drv.blocks[500] = []BatchTx{stampConfirmed(seedTx, 500, 1)}
	drv.tip = 505 // height 500 now has 6 confirmations (505 - 500 + 1 == 6)

	committedBefore, decsBefore := drv.materialize(t)
	if len(decsBefore) != 1 {
		t.Fatalf("committed decisions = %d, want 1", len(decsBefore))
	}
	snapBefore, err := committedBefore.Snapshot(505)
	if err != nil {
		t.Fatal(err)
	}

	// Now construct two equal-height rival tips at height 505 (blocks 501..505 have
	// 5..1 confirmations < d_credit_bury=6):
	// Rival Tip A mines makerA's frozen-500 batch at height 504 (2 confs at tip 505).
	// Rival Tip B mines makerB's sequential batch at height 504 (2 confs at tip 505).
	txRivalA, err := BuildBatch(snap500, 15_000, 10, makerA[:])
	if err != nil {
		t.Fatal(err)
	}
	txRivalA = stampConfirmed(txRivalA, 504, 1)

	snap504, err := committedBefore.Snapshot(504)
	if err != nil {
		t.Fatal(err)
	}
	txRivalB, err := BuildBatch(snap504, 25_000, 10, makerB[:])
	if err != nil {
		t.Fatal(err)
	}
	txRivalB = stampConfirmed(txRivalB, 504, 1)

	// Dry-running Verify on both equal-height rival candidates succeeds and neither
	// mutates balances nor consumes makerA's BranchB quota on the committed ledger.
	if decA, err := committedBefore.Verify(txRivalA); err != nil || decA.Branch != BranchB {
		t.Fatalf("Verify rival A = %+v, %v", decA, err)
	}
	if decB, err := committedBefore.Verify(txRivalB); err != nil || decB.Branch != BranchA {
		t.Fatalf("Verify rival B = %+v, %v", decB, err)
	}

	// Flip active unburied tip A <-> B at equal height 505: committed buried state
	// (d_credit_bury = 6) is invariant across equal-height unburied tip oscillation.
	drv.blocks[504] = []BatchTx{txRivalA}
	afterA, decsA := drv.materialize(t)
	snapA, _ := afterA.Snapshot(505)

	drv.blocks[504] = []BatchTx{txRivalB}
	afterB, decsB := drv.materialize(t)
	snapB, _ := afterB.Snapshot(505)

	if len(decsA) != 1 || len(decsB) != 1 ||
		!reflect.DeepEqual(snapBefore.Balances, snapA.Balances) ||
		!reflect.DeepEqual(snapBefore.Balances, snapB.Balances) {
		t.Fatal("unburied equal-height rival tips mutated d_credit_bury=6 committed balances")
	}

	// Advancing winning Tip B by 4 blocks to 509 buries height 504 (509 - 504 + 1 == 6)
	// and commits txRivalB cleanly.
	drv.tip = 509
	_, decsFinal := drv.materialize(t)
	if len(decsFinal) != 2 || decsFinal[1].PaidSat != 25_000 {
		t.Fatalf("expected rival B batch to commit once buried 6 deep, got %+v", decsFinal)
	}
}

func TestBtcFeeReorgChaos_Deep6To20BlockReorgs(t *testing.T) {
	s1, s2, s3 := script(1), script(2), script(3)
	makerA, makerB := script(301), script(302)
	wFn := func(h uint32) (map[Script22]uint64, error) {
		w := stake(s1, s2, s3)
		w[s1] = MinStakeWeightBTC * uint64(10+((h-1000)%29))
		w[s2] = MinStakeWeightBTC * 15
		w[s3] = MinStakeWeightBTC * 20
		return w, nil
	}

	// 1) Shallow 5-block reorg (< d_credit_bury = 6) never affects buried state.
	shallow := newBuriedChainDriver(1000, 10, wFn)
	l0, _ := shallow.materialize(t)
	ref1000, _ := l0.Snapshot(1000)
	baseTx, err := BuildBatch(ref1000, 30_000, 10, makerA[:])
	if err != nil {
		t.Fatal(err)
	}
	shallow.blocks[1000] = []BatchTx{stampConfirmed(baseTx, 1000, 1)}
	shallow.tip = 1005 // height 1000 buried 6 deep

	committed1000, _ := shallow.materialize(t)
	ref1001, _ := committed1000.Snapshot(1001)
	unburiedTx, err := BuildBatch(ref1001, 20_000, 10, makerB[:])
	if err != nil {
		t.Fatal(err)
	}
	shallow.blocks[1001] = []BatchTx{stampConfirmed(unburiedTx, 1001, 1)} // 5 confs at tip 1005
	before5, decsBefore5 := shallow.materialize(t)
	delete(shallow.blocks, 1001) // 5-block reorg drops height 1001..1005
	after5, decsAfter5 := shallow.materialize(t)
	sBefore5, _ := before5.Snapshot(1005)
	sAfter5, _ := after5.Snapshot(1005)
	if len(decsBefore5) != 1 || len(decsAfter5) != 1 || !reflect.DeepEqual(sBefore5.Balances, sAfter5.Balances) {
		t.Fatal("5-block reorg (< d_credit_bury=6) altered buried ledger state")
	}

	// 2) Deep 6..20-block parent-chain reorgs unwinding already-buried batches and
	// replaying the winning branch from the common ancestor height.
	for _, reorgDepth := range []uint32{6, 12, 20} {
		drv := newBuriedChainDriver(2000, 10, wFn)

		// Pre-fork batch at height 2000 survives every reorg anchored at forkHeight=2002.
		initL, _ := drv.materialize(t)
		snap2000, _ := initL.Snapshot(2000)
		preForkTx, err := BuildBatch(snap2000, 40_000, 10, makerA[:])
		if err != nil {
			t.Fatal(err)
		}
		drv.blocks[2000] = []BatchTx{stampConfirmed(preForkTx, 2000, 1)}
		drv.tip = 2005
		forkL, _ := drv.materialize(t)

		// Branch A mines a batch at height 2003 and buries it by reorgDepth blocks
		// (tipA = 2003 + reorgDepth - 1, so confirmations == reorgDepth >= 6).
		snap2003, err := forkL.Snapshot(2003)
		if err != nil {
			t.Fatal(err)
		}
		txBranchA, err := BuildBatch(snap2003, 90_000, 10, makerB[:])
		if err != nil {
			t.Fatal(err)
		}
		drv.blocks[2003] = []BatchTx{stampConfirmed(txBranchA, 2003, 1)}
		drv.tip = 2003 + reorgDepth - 1

		ledgerA, decsA := drv.materialize(t)
		if len(decsA) != 2 {
			t.Fatalf("depth %d: expected 2 buried batches on branch A, got %d", reorgDepth, len(decsA))
		}
		balA, _ := ledgerA.Snapshot(drv.tip)

		// Deep reorg of reorgDepth blocks back to fork point 2002:
		// - txBranchA (built against frozen snapshot 2003) re-mines on Branch B at
		//   height 2005 (still within SnapshotWindowBlocks=6 of 2003 -> BranchB!),
		// - if instead delayed to height 2010 (age 7 > 6 from 2003), it is rejected,
		// - and an additional Branch B batch mines at height 2006.
		delete(drv.blocks, 2003)
		reminedTooLate := stampConfirmed(txBranchA, 2010, 1)
		if _, err := forkL.Verify(reminedTooLate); err == nil {
			t.Fatalf("depth %d: expected batch delayed beyond 6-block window after reorg to fail", reorgDepth)
		}

		reminedInWindow := stampConfirmed(txBranchA, 2005, 2)
		drv.blocks[2005] = []BatchTx{reminedInWindow}
		drv.tip = 2005 + reorgDepth

		midL, midDecs := drv.materialize(t)
		if len(midDecs) != 2 || midDecs[1].Branch != BranchB || midDecs[1].ReferenceHeight != 2003 {
			t.Fatalf("depth %d: expected re-mined batch to settle via BranchB(ref=2003), got %+v", reorgDepth, midDecs)
		}

		snap2006, err := midL.Snapshot(2006)
		if err != nil {
			t.Fatal(err)
		}
		txBranchB2, err := BuildBatch(snap2006, 35_000, 10, makerA[:])
		if err != nil {
			t.Fatal(err)
		}
		drv.blocks[2006] = []BatchTx{stampConfirmed(txBranchB2, 2006, 1)}
		drv.tip = 2006 + reorgDepth

		ledgerB, decsB := drv.materialize(t)
		if len(decsB) != 3 {
			t.Fatalf("depth %d: expected 3 buried batches on winning branch B, got %d", reorgDepth, len(decsB))
		}
		balB, _ := ledgerB.Snapshot(drv.tip)
		if reflect.DeepEqual(balA.Balances, balB.Balances) {
			t.Fatalf("depth %d: orphaned branch A state leaked into winning branch B", reorgDepth)
		}

		// Verify replay from scratch on a fresh reference driver matches ledgerB bit-for-bit.
		fresh := newBuriedChainDriver(2000, 10, wFn)
		fresh.blocks[2000] = drv.blocks[2000]
		fresh.blocks[2005] = drv.blocks[2005]
		fresh.blocks[2006] = drv.blocks[2006]
		fresh.tip = drv.tip
		wantL, wantDecs := fresh.materialize(t)
		wantBal, _ := wantL.Snapshot(fresh.tip)
		if !reflect.DeepEqual(decsB, wantDecs) || !reflect.DeepEqual(balB.Balances, wantBal.Balances) {
			t.Fatalf("depth %d: reorg recovery diverged from clean winning-branch replay", reorgDepth)
		}
	}
}
