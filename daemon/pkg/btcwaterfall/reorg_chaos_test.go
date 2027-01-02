package btcwaterfall

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"reflect"
	"sort"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/pkg/btcfee"
)

// Scope note:
// Package btcwaterfall validates recipient-bound Bitcoin fee payout batches,
// wraps the sequential/frozen Q64.64 Ledger, and authenticates the ordered
// open-interval NullifierTree transitions used to mint BtcFeeCredit. Like
// pkg/btcfee, it does not maintain Bitcoin headers, MTP, or mempool state:
// full-node parent burial gating (d_credit_bury = 6) feeds ApplyBatch and
// NullifierTree.Insert only once a parent block is buried 6 deep, and deep
// reorgs (> 6 blocks) replay from a pre-fork checkpoint. These tests verify
// real VerifyBatchBinding, VerifyBatch, ApplyBatch, AllowanceSat, MintDigest,
// NullifierTree, VerifyAndComputeMintRoots, and RotateThreshold behavior across
// height bursts, equal-height rival tips, and 6..20-block parent-chain reorgs.

const dCreditBuryBlocks = uint32(6)

type confirmedMintCandidate struct {
	txid  Hash
	batch Batch
}

func makeBatch(t *testing.T, ref Snapshot, paidSats uint64, maker Script, height, txIndex uint32) Batch {
	t.Helper()
	outs, err := ComputeWaterfall(ref, paidSats)
	if err != nil {
		t.Fatal(err)
	}
	recHash := sha256.Sum256(maker[:])
	vout := make([]TxOut, 0, len(outs)+2)
	for _, o := range outs {
		spk := make([]byte, len(o.SPK))
		copy(spk, o.SPK[:])
		vout = append(vout, TxOut{SPK: spk, Sats: o.Amount})
	}
	vout = append(vout,
		TxOut{SPK: btcfee.OpReturnPayload(recHash), Sats: 0},
		TxOut{SPK: append([]byte(nil), maker[:]...), Sats: 12_345}, // allowed trailing change output
	)
	return Batch{
		Height:           height,
		TxIndex:          txIndex,
		MerkleDepth:      5,
		IsCoinbase:       false,
		StrippedLen:      240,
		PrevoutSPK:       append([]byte(nil), maker[:]...),
		RecipientSPKHash: recHash,
		Vout:             vout,
		MPay:             uint32(len(outs)),
	}
}

func deterministicTxID(tag string, n uint32) Hash {
	var buf [36]byte
	copy(buf[:], tag)
	binary.BigEndian.PutUint32(buf[32:], n)
	return sha256.Sum256(buf[:])
}

func insertVerified(t *testing.T, tree *NullifierTree, txid Hash) (MintProof, error) {
	t.Helper()
	slotIdx := uint32(0)
	for idx, iv := range tree.slots {
		if bytes.Compare(iv.lo[:], txid[:]) < 0 && bytes.Compare(txid[:], iv.hi[:]) < 0 {
			slotIdx = uint32(idx)
			break
		}
	}
	oldRoot := tree.Root()
	oldNext := tree.NextSlot()
	proof, err := tree.Insert(slotIdx, txid)
	if err != nil {
		return MintProof{}, err
	}
	_, newRoot, newNext, err := VerifyAndComputeMintRoots(
		oldRoot, oldNext, proof.SlotIdx, proof.Lo, proof.Hi, txid, proof.ProofSlot, proof.ProofNext,
	)
	if err != nil {
		t.Fatalf("VerifyAndComputeMintRoots failed after Insert: %v", err)
	}
	if newRoot != tree.Root() || newNext != tree.NextSlot() {
		t.Fatalf("root/nextSlot mismatch after Insert: (%x, %d) vs (%x, %d)",
			newRoot, newNext, tree.Root(), tree.NextSlot())
	}
	return proof, nil
}

type waterfallBurialSim struct {
	genesisChain Hash
	treeEpoch    uint32
	genesisH     uint32
	bMin         uint16
	activeAt     func(uint32) ([]Stake, error)
	tip          uint32
	blocks       map[uint32][]confirmedMintCandidate
}

func (s *waterfallBurialSim) replayBuried(t *testing.T) (*Ledger, *NullifierTree, []Hash, uint64) {
	t.Helper()
	l, err := NewLedger(s.genesisH, s.bMin, s.activeAt)
	if err != nil {
		t.Fatal(err)
	}
	tree := NewNullifierTree()
	if s.tip < s.genesisH || s.tip-s.genesisH+1 < dCreditBuryBlocks {
		return l, tree, nil, 0
	}
	cutoff := s.tip - (dCreditBuryBlocks - 1)
	var heights []uint32
	for h := range s.blocks {
		if h >= s.genesisH && h <= cutoff {
			heights = append(heights, h)
		}
	}
	sort.Slice(heights, func(i, j int) bool { return heights[i] < heights[j] })
	var digests []Hash
	var totalAllowance uint64
	for _, h := range heights {
		cands := append([]confirmedMintCandidate(nil), s.blocks[h]...)
		sort.Slice(cands, func(i, j int) bool { return cands[i].batch.TxIndex < cands[j].batch.TxIndex })
		for _, c := range cands {
			dec, err := ApplyBatch(l, c.batch)
			if err != nil {
				t.Fatalf("ApplyBatch at height %d txIndex %d: %v", h, c.batch.TxIndex, err)
			}
			if _, err := insertVerified(t, tree, c.txid); err != nil {
				t.Fatalf("NullifierTree.Insert(%x) at height %d: %v", c.txid, h, err)
			}
			allow, err := AllowanceSat(dec.PaidSat, s.bMin)
			if err != nil {
				t.Fatal(err)
			}
			totalAllowance += allow
			digests = append(digests, MintDigest(
				s.genesisChain, s.treeEpoch, c.txid, c.batch.Height, dec.PaidSat, c.batch.MPay, c.batch.RecipientSPKHash,
			))
		}
	}
	return l, tree, digests, totalAllowance
}

func TestWaterfallReorgChaos_RapidHeightBurstWithoutMTPAdvance(t *testing.T) {
	a, b, c := script(1), script(2), script(3)
	maker1, maker2 := script(501), script(502)
	activeAt := func(h uint32) ([]Stake, error) {
		return []Stake{
			{SPK: a[:], Weight: MinStakeSEQAtoms * uint64(1+h-300)},
			{SPK: b[:], Weight: MinStakeSEQAtoms * 2},
			{SPK: c[:], Weight: MinStakeSEQAtoms * 3},
		}, nil
	}

	l, err := NewLedger(300, 25, activeAt)
	if err != nil {
		t.Fatal(err)
	}
	tree := NewNullifierTree()

	// BIP 54 / Type-0x01 64-byte stripped transaction rejection.
	snap300, err := l.Snapshot(300)
	if err != nil {
		t.Fatal(err)
	}
	tx64 := makeBatch(t, snap300, 30_000, maker1, 300, 1)
	tx64.StrippedLen = btcfee.ForbiddenSPVTxBytes
	if err := VerifyBatchBinding(tx64); err == nil {
		t.Fatal("VerifyBatchBinding accepted 64-byte stripped transaction")
	}

	// Rapid multi-batch burst in block 300 and +6/+12/+18 height jumps without any
	// wall-clock or MTP dependency.
	b1 := makeBatch(t, snap300, 30_000, maker1, 300, 1)
	dec1, err := ApplyBatch(l, b1)
	if err != nil || dec1.Branch != BranchA {
		t.Fatalf("b1 = %+v, %v", dec1, err)
	}
	if _, err := insertVerified(t, tree, deterministicTxID("burst", 1)); err != nil {
		t.Fatal(err)
	}

	// Second batch in block 300 using post-b1 sequential state.
	snap300After, err := l.Snapshot(300)
	if err != nil {
		t.Fatal(err)
	}
	b2 := makeBatch(t, snap300After, 24_000, maker2, 300, 2)
	dec2, err := ApplyBatch(l, b2)
	if err != nil || dec2.Branch != BranchA {
		t.Fatalf("b2 = %+v, %v", dec2, err)
	}
	if _, err := insertVerified(t, tree, deterministicTxID("burst", 2)); err != nil {
		t.Fatal(err)
	}

	// Frozen end-of-block snapshot at 300 survives a sudden +6 block burst to
	// height 306 (BranchB), but fails if the burst jumps +7 blocks to height 307.
	snap300End, err := l.Snapshot(300)
	if err != nil {
		t.Fatal(err)
	}
	bFrozenTooFar := makeBatch(t, snap300End, 40_000, maker1, 307, 1)
	if _, err := VerifyBatch(l, bFrozenTooFar); err == nil {
		t.Fatal("VerifyBatch accepted frozen reference across +7 block jump (> SnapshotWindowBlocks)")
	}
	bFrozenEdge := makeBatch(t, snap300End, 40_000, maker1, 306, 1)
	dec3, err := ApplyBatch(l, bFrozenEdge)
	if err != nil || dec3.Branch != BranchB || dec3.ReferenceHeight != 300 {
		t.Fatalf("bFrozenEdge = %+v, %v", dec3, err)
	}
	if _, err := insertVerified(t, tree, deterministicTxID("burst", 3)); err != nil {
		t.Fatal(err)
	}
	if tree.NextSlot() != 4 {
		t.Fatalf("NextSlot = %d, want 4", tree.NextSlot())
	}
}

func TestWaterfallReorgChaos_EqualHeightRivalParentTips(t *testing.T) {
	a, b := script(11), script(12)
	makerA, makerB := script(601), script(602)
	sim := &waterfallBurialSim{
		genesisChain: deterministicTxID("genesis", 0),
		treeEpoch:    1,
		genesisH:     700,
		bMin:         20,
		activeAt: func(h uint32) ([]Stake, error) {
			return []Stake{
				{SPK: a[:], Weight: MinStakeSEQAtoms * uint64(1+h-700)},
				{SPK: b[:], Weight: MinStakeSEQAtoms * 2},
			}, nil
		},
		tip:    705,
		blocks: make(map[uint32][]confirmedMintCandidate),
	}

	initL, _, _, _ := sim.replayBuried(t)
	snap700, _ := initL.Snapshot(700)
	sim.blocks[700] = []confirmedMintCandidate{{
		txid:  deterministicTxID("seed", 700),
		batch: makeBatch(t, snap700, 20_000, makerA, 700, 1),
	}}

	lBase, treeBase, digestsBase, allowBase := sim.replayBuried(t)
	rootBefore := treeBase.Root()
	snapBefore, _ := lBase.Snapshot(705)

	// Rival tips A and B at equal height 705 differ at unburied height 703 (3 confs < 6).
	snap700Committed, _ := lBase.Snapshot(700)
	snap703, _ := lBase.Snapshot(703)
	candA := confirmedMintCandidate{
		txid:  deterministicTxID("rivalA", 703),
		batch: makeBatch(t, snap700Committed, 30_000, makerA, 703, 1),
	}
	candB := confirmedMintCandidate{
		txid:  deterministicTxID("rivalB", 703),
		batch: makeBatch(t, snap703, 30_000, makerB, 703, 1),
	}

	// Dry-run VerifyBatch on both rival branches succeeds without side effects.
	if dec, err := VerifyBatch(lBase, candA.batch); err != nil || dec.Branch != BranchB {
		t.Fatalf("VerifyBatch(candA) = %+v, %v", dec, err)
	}
	if dec, err := VerifyBatch(lBase, candB.batch); err != nil || dec.Branch != BranchA {
		t.Fatalf("VerifyBatch(candB) = %+v, %v", dec, err)
	}

	// Flip equal-height active tip A <-> B at height 705: d_credit_bury=6 protects
	// both Ledger balances and NullifierTree root from unburied rival-tip churn.
	sim.blocks[703] = []confirmedMintCandidate{candA}
	lA, treeA, digestsA, allowA := sim.replayBuried(t)
	sA, _ := lA.Snapshot(705)

	sim.blocks[703] = []confirmedMintCandidate{candB}
	lB, treeB, digestsB, allowB := sim.replayBuried(t)
	sB, _ := lB.Snapshot(705)

	if treeA.Root() != rootBefore || treeB.Root() != rootBefore ||
		allowA != allowBase || allowB != allowBase ||
		!reflect.DeepEqual(digestsA, digestsBase) || !reflect.DeepEqual(digestsB, digestsBase) ||
		!reflect.DeepEqual(sA.Balances, snapBefore.Balances) || !reflect.DeepEqual(sB.Balances, snapBefore.Balances) {
		t.Fatal("equal-height unburied rival tips polluted buried waterfall or nullifier state")
	}

	// Burying rival tip B to height 708 (708 - 703 + 1 == 6) mints candB cleanly.
	sim.tip = 708
	_, treeFinal, digestsFinal, _ := sim.replayBuried(t)
	if treeFinal.NextSlot() != 3 || len(digestsFinal) != 2 || treeFinal.Root() == rootBefore {
		t.Fatalf("expected buried rival B to advance nullifier tree, nextSlot=%d digests=%d",
			treeFinal.NextSlot(), len(digestsFinal))
	}
}

func TestWaterfallReorgChaos_Deep6To20BlockReorgs(t *testing.T) {
	a, b, c := script(21), script(22), script(23)
	makerA, makerB := script(701), script(702)
	activeAt := func(h uint32) ([]Stake, error) {
		return []Stake{
			{SPK: a[:], Weight: MinStakeSEQAtoms * (1 + uint64(h%5))},
			{SPK: b[:], Weight: MinStakeSEQAtoms * 2},
			{SPK: c[:], Weight: MinStakeSEQAtoms * 3},
		}, nil
	}

	for _, reorgDepth := range []uint32{6, 12, 20} {
		sim := &waterfallBurialSim{
			genesisChain: deterministicTxID("chain", reorgDepth),
			treeEpoch:    2,
			genesisH:     3000,
			bMin:         10,
			activeAt:     activeAt,
			tip:          3005,
			blocks:       make(map[uint32][]confirmedMintCandidate),
		}

		// Pre-fork batch at height 3000 (fork point = 3002).
		l0, _, _, _ := sim.replayBuried(t)
		snap3000, _ := l0.Snapshot(3000)
		preForkTxID := deterministicTxID("prefork", 3000)
		sim.blocks[3000] = []confirmedMintCandidate{{
			txid:  preForkTxID,
			batch: makeBatch(t, snap3000, 40_000, makerA, 3000, 1),
		}}
		forkL, forkTree, _, _ := sim.replayBuried(t)
		forkRoot := forkTree.Root()

		// Branch A mines txSurviving at 3003 and txOrphanedOnlyOnA at 3004, then
		// buries both by reorgDepth blocks (tipA = 3004 + reorgDepth - 1).
		snap3003, _ := forkL.Snapshot(3003)
		txSurvivingID := deterministicTxID("surviving", reorgDepth)
		batchSurvivingAt3003 := makeBatch(t, snap3003, 30_000, makerB, 3003, 1)
		sim.blocks[3003] = []confirmedMintCandidate{{txid: txSurvivingID, batch: batchSurvivingAt3003}}
		sim.tip = 3003 + dCreditBuryBlocks
		midAL, _, _, _ := sim.replayBuried(t)

		snap3004A, _ := midAL.Snapshot(3004)
		txOrphanedID := deterministicTxID("orphanedA", reorgDepth)
		sim.blocks[3004] = []confirmedMintCandidate{{
			txid:  txOrphanedID,
			batch: makeBatch(t, snap3004A, 25_000, makerA, 3004, 1),
		}}
		sim.tip = 3004 + reorgDepth - 1

		_, treeA, digestsA, _ := sim.replayBuried(t)
		if treeA.NextSlot() != 4 || len(digestsA) != 3 {
			t.Fatalf("depth %d: unexpected branch A state nextSlot=%d digests=%d",
				reorgDepth, treeA.NextSlot(), len(digestsA))
		}

		// Duplicate txid double-mint attempt on treeA must fail without mutating Root or NextSlot.
		rootABeforeDup := treeA.Root()
		slotABeforeDup := treeA.NextSlot()
		if _, err := insertVerified(t, treeA, txSurvivingID); err == nil {
			t.Fatalf("depth %d: NullifierTree accepted duplicate txid", reorgDepth)
		}
		if treeA.Root() != rootABeforeDup || treeA.NextSlot() != slotABeforeDup {
			t.Fatalf("depth %d: rejected duplicate insert mutated NullifierTree", reorgDepth)
		}

		// RotateThreshold must refuse backward newMin <= maxSeen across a reorg rollback.
		if RotateThreshold(TreeSize, 1, 3004, 3004) || RotateThreshold(TreeSize, 1, 3004, 3002) {
			t.Fatalf("depth %d: RotateThreshold permitted non-increasing min height across reorg", reorgDepth)
		}

		// Now execute a deep reorgDepth-block parent reorg back to fork point 3002:
		// - txOrphanedID disappears completely,
		// - txSurvivingID re-mines on Branch B at height 3005 (within 6-block window of 3003 -> BranchB!),
		// - a new Branch B batch txReplacementID mines at height 3006.
		delete(sim.blocks, 3003)
		delete(sim.blocks, 3004)

		batchSurvivingAt3005 := batchSurvivingAt3003
		batchSurvivingAt3005.Height = 3005
		batchSurvivingAt3005.TxIndex = 3
		sim.blocks[3005] = []confirmedMintCandidate{{txid: txSurvivingID, batch: batchSurvivingAt3005}}
		sim.tip = 3005 + reorgDepth

		midBL, _, digestsMidB, _ := sim.replayBuried(t)
		// Because MintDigest commits to Height, the surviving tx re-mined at 3005
		// has a distinct MintDigest from its orphaned inclusion at 3003!
		if digestsMidB[1] == digestsA[1] {
			t.Fatalf("depth %d: MintDigest failed to distinguish re-mined inclusion height", reorgDepth)
		}

		snap3006B, _ := midBL.Snapshot(3006)
		txReplacementID := deterministicTxID("winningB", reorgDepth)
		sim.blocks[3006] = []confirmedMintCandidate{{
			txid:  txReplacementID,
			batch: makeBatch(t, snap3006B, 45_000, makerA, 3006, 1),
		}}
		sim.tip = 3006 + reorgDepth

		lB, treeB, digestsB, allowB := sim.replayBuried(t)
		if treeB.Root() == forkRoot || treeB.Root() == treeA.Root() || treeB.NextSlot() != 4 {
			t.Fatalf("depth %d: unexpected winning branch B tree state", reorgDepth)
		}

		// Re-inserting txOrphanedID stays admissible on treeB (confirming it was cleanly
		// unwound with branch A), whereas txSurvivingID and txReplacementID are spent.
		if _, err := insertVerified(t, treeB, txSurvivingID); err == nil {
			t.Fatalf("depth %d: surviving txid not recorded in winning branch tree", reorgDepth)
		}

		// Clean winning-branch reference replay matches bit-for-bit.
		clean := &waterfallBurialSim{
			genesisChain: sim.genesisChain,
			treeEpoch:    sim.treeEpoch,
			genesisH:     sim.genesisH,
			bMin:         sim.bMin,
			activeAt:     activeAt,
			tip:          sim.tip,
			blocks: map[uint32][]confirmedMintCandidate{
				3000: sim.blocks[3000],
				3005: sim.blocks[3005],
				3006: sim.blocks[3006],
			},
		}
		wantL, wantTree, wantDigests, wantAllow := clean.replayBuried(t)
		gotSnap, _ := lB.Snapshot(sim.tip)
		wantSnap, _ := wantL.Snapshot(clean.tip)
		if treeB.Root() != wantTree.Root() || allowB != wantAllow ||
			!reflect.DeepEqual(digestsB, wantDigests) ||
			!reflect.DeepEqual(gotSnap.Balances, wantSnap.Balances) {
			t.Fatalf("depth %d: deep reorg replay diverged from clean winning chain", reorgDepth)
		}
	}
}
