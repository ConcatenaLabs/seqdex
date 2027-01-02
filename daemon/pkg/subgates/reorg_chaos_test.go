package subgates

import "testing"

// Scope note:
// Package subgates is a pure, integer-only policy and timing gate evaluator.
// It consumes caller-verified snapshots (FinalitySnapshot, SpendOutcome,
// PaymentTx, CancelEntry) rather than tracking parent-chain headers or RPCs
// directly. Full-node parent header sync and MTP computation live in bitcoind,
// Sequentia Core, and pkg/xchain; these tests verify every PayLock and
// submarine gate boundary under rapid parent height bursts with stalled
// Sequentia/MTP progress, equal-height rival parent tips, and deep 6..20-block
// parent-chain reorgs.

func validPayLockTerms() (PayLockTerms, PaymentOutput) {
	var key [33]byte
	key[0] = 0x02
	for i := 1; i < len(key); i++ {
		key[i] = byte(i)
	}
	terms := PayLockTerms{
		OutPoint:      OutPoint{TxID: [32]byte{0xaa, 0xbb}, Vout: 1},
		SellerLockKey: key,
		PSat:          250_000,
		F:             850_000,
	}
	script, err := terms.SellerScript()
	if err != nil {
		panic(err)
	}
	return terms, PaymentOutput{Script: script[:], ValueSat: terms.PSat}
}

func TestPayLockReorgChaos_RapidHeightBurstWithoutMTPAdvance(t *testing.T) {
	terms, sellerOut := validPayLockTerms()
	const deadlineD = uint32(850_024)
	const confTarget = uint32(4)

	// Height-domain payment locktime (F < 500_000_000) is required; MTP/timestamp
	// locktimes (>= 500_000_000) and 64-byte stripped transactions are rejected.
	goodTx := PaymentTx{
		Terms:       terms,
		Inputs:      []PaymentInput{{Previous: terms.OutPoint, Sequence: LockSequence}},
		Outputs:     []PaymentOutput{sellerOut},
		LockTime:    terms.F,
		StrippedLen: 154,
	}
	checkErr(t, VerifyPaymentTxPolicy(goodTx), nil)

	mtpDomainTerms := terms
	mtpDomainTerms.F = lockTimeThreshold
	mtpTx := goodTx
	mtpTx.Terms = mtpDomainTerms
	mtpTx.LockTime = lockTimeThreshold
	checkErr(t, VerifyPaymentTxPolicy(mtpTx), ErrPaymentLock)

	size64Tx := goodTx
	size64Tx.StrippedLen = ForbiddenStrippedBytes
	checkErr(t, VerifyPaymentTxPolicy(size64Tx), ErrStrippedSize)

	// Cancel ladder is pinned to height D - CancelLadderLeadBlocks (D - 2) and
	// emergency longstop to D + 288, independent of MTP.
	floor, err := CancelLadderFeeFloor(3, 5, 140)
	checkErr(t, err, nil)
	ladder := []CancelEntry{
		{FeeSat: floor, VSize: 140, LockTime: deadlineD - CancelLadderLeadBlocks, HasP2A: true},
		{FeeSat: floor + 280, VSize: 140, LockTime: deadlineD - CancelLadderLeadBlocks, HasP2A: true},
	}
	checkErr(t, ValidateCancelLadder(ladder, floor, deadlineD), nil)
	longstop, err := EmergencyLongstopHeight(deadlineD)
	checkErr(t, err, nil)
	if longstop != deadlineD+EmergencyLongstopOffset {
		t.Fatalf("longstop = %d, want %d", longstop, deadlineD+EmergencyLongstopOffset)
	}

	// Simulate a rapid +160-block parent height burst while Sequentia's anchor
	// and SeqTip remain stationary because MTP / PoS stall escape has not moved.
	const stalledSeqAnchor = uint32(850_000)
	const stalledSeqTip = uint32(120_000)
	p := DefaultParams()
	eInBTC := stalledSeqAnchor + MinRevIncomingBTC
	fRefundBTC := stalledSeqAnchor + 18

	for burst := uint32(0); burst <= 160; burst++ {
		btcTip := stalledSeqAnchor + burst

		// 1) New lock admission halts strictly once lag exceeds 144 parent blocks.
		wantHalt := burst > MaxAnchorLagForNewLocks
		if got := ShouldHaltNewLocks(btcTip, stalledSeqAnchor); got != wantHalt {
			t.Fatalf("burst +%d: ShouldHaltNewLocks(%d, %d) = %v, want %v",
				burst, btcTip, stalledSeqAnchor, got, wantHalt)
		}

		// 2) Auto-resume shuts off once btcTip + confTarget + 2 > deadlineD.
		wantResume := btcTip+confTarget+CancelLadderLeadBlocks <= deadlineD
		if got := ShouldAutoResumePayment(btcTip, confTarget, deadlineD); got != wantResume {
			t.Fatalf("burst +%d: ShouldAutoResumePayment = %v, want %v", burst, got, wantResume)
		}

		// 3) Reverse-BTC taker claim cutoff responds strictly to parent height burst,
		// while Sequentia reverse claim cutoff remains unchanged while SeqTip is flat.
		wantBTCClaim := btcTip+TakerClaimCutoffBTC <= fRefundBTC
		if got := CanTakerClaimReverseBTC(btcTip, fRefundBTC); got != wantBTCClaim {
			t.Fatalf("burst +%d: CanTakerClaimReverseBTC = %v, want %v", burst, got, wantBTCClaim)
		}
		if !CanTakerClaimReverseSeq(stalledSeqTip, stalledSeqTip+TakerClaimCutoffSeq) {
			t.Fatalf("burst +%d: unexpected Seq claim cutoff shift on stationary SeqTip", burst)
		}

		// 4) While Sequentia cannot certify or advance across an MTP stall,
		// PoSFinal=false or non-standing AnchorStatus blocks settlement despite deep BTCTip.
		stalledSnap := FinalitySnapshot{
			PoSFinal:              false,
			AnchorStatus:          "standing",
			ChainOperational:      true,
			RawHeaderAnchorHeight: stalledSeqAnchor,
			TxAnchorHeight:        stalledSeqAnchor,
			BTCTip:                btcTip,
			SeqTip:                stalledSeqTip,
		}
		checkErr(t, VerifySeqLegSafe(stalledSnap, p.DAnchor), ErrNotPoSFinal)
		if ShouldSettleReverseBTCLate(stalledSnap, eInBTC, p) {
			t.Fatalf("burst +%d: settled reverse BTC without PoS finality", burst)
		}
	}
}

func TestPayLockReorgChaos_EqualHeightRivalTips(t *testing.T) {
	terms, sellerOut := validPayLockTerms()
	cancelOut := PaymentOutput{Script: []byte{0x00, 0x14, 1, 2, 3}, ValueSat: terms.PSat - 1_000}
	const rivalHeight = uint32(850_006)

	// Rival tip A confirms the seller payment; rival tip B at the exact same height
	// confirms the buyer's unpaid cancel. Only the active-chain provable spend counts.
	claimOnInactiveA := SpendOutcome{
		Terms:       terms,
		Spent:       terms.OutPoint,
		Provable:    true,
		ActiveChain: false,
		Height:      rivalHeight,
		Outputs:     []PaymentOutput{sellerOut},
	}
	leaf, err := VerifyPayLockComplement(claimOnInactiveA)
	if leaf != NoLeaf || err != ErrUnprovable {
		t.Fatalf("inactive rival claim got (%v, %v), want (NoLeaf, ErrUnprovable)", leaf, err)
	}

	cancelOnActiveB := SpendOutcome{
		Terms:       terms,
		Spent:       terms.OutPoint,
		Provable:    true,
		ActiveChain: true,
		Height:      rivalHeight,
		Outputs:     []PaymentOutput{cancelOut},
	}
	leaf, err = VerifyPayLockComplement(cancelOnActiveB)
	if leaf != RefundLeaf || err != nil {
		t.Fatalf("active rival cancel got (%v, %v), want (RefundLeaf, nil)", leaf, err)
	}

	// Flip equal-height active tip back to A: seller payment now classifies as ClaimLeaf
	// while B's cancel becomes inactive and unprovable.
	claimOnActiveA := claimOnInactiveA
	claimOnActiveA.ActiveChain = true
	leaf, err = VerifyPayLockComplement(claimOnActiveA)
	if leaf != ClaimLeaf || err != nil {
		t.Fatalf("active rival claim got (%v, %v), want (ClaimLeaf, nil)", leaf, err)
	}

	cancelOnInactiveB := cancelOnActiveB
	cancelOnInactiveB.ActiveChain = false
	leaf, err = VerifyPayLockComplement(cancelOnInactiveB)
	if leaf != NoLeaf || err != ErrUnprovable {
		t.Fatalf("inactive rival cancel got (%v, %v), want (NoLeaf, ErrUnprovable)", leaf, err)
	}

	// Submarine finality gates fail closed during equal-height tip conflict.
	p := DefaultParams()
	contested := FinalitySnapshot{
		PoSFinal:              true,
		AnchorStatus:          "standing",
		UnresolvedConflict:    true,
		ChainOperational:      true,
		RawHeaderAnchorHeight: 850_004,
		TxAnchorHeight:        850_004,
		BTCTip:                rivalHeight,
		SeqTip:                120_050,
	}
	checkErr(t, VerifySeqLegSafe(contested, p.DAnchor), ErrUnresolvedConflict)
	if ShouldSettleReverseBTCLate(contested, rivalHeight+2, p) ||
		ShouldSettleReverseSeqLate(contested, contested.SeqTip+5, p) {
		t.Fatal("late reverse settlement permitted during unresolved rival-tip conflict")
	}
}

func TestPayLockReorgChaos_Deep6To20BlockReorgs(t *testing.T) {
	terms, sellerOut := validPayLockTerms()
	cancelOut := PaymentOutput{Script: []byte{0x00, 0x14, 9, 9, 9}, ValueSat: terms.PSat - 700}
	const requiredDepth = uint32(6)

	for _, reorgDepth := range []uint32{6, 12, 20} {
		anchorH := terms.F + 2
		preReorgTip := anchorH + reorgDepth - 1 // buried by reorgDepth (>= 6) blocks

		// 1) Pre-reorg: transaction anchor is buried >= 6 blocks and passes finality,
		// and seller payment spend on branch A is active.
		pre := FinalitySnapshot{
			PoSFinal:              true,
			AnchorStatus:          "standing",
			ChainOperational:      true,
			RawHeaderAnchorHeight: anchorH,
			TxAnchorHeight:        anchorH,
			BTCTip:                preReorgTip,
			SeqTip:                200_000,
		}
		checkErr(t, VerifySeqLegSafe(pre, requiredDepth), nil)

		leaf, err := VerifyPayLockComplement(SpendOutcome{
			Terms: terms, Spent: terms.OutPoint, Provable: true, ActiveChain: true,
			Height: anchorH, Outputs: []PaymentOutput{sellerOut},
		})
		if leaf != ClaimLeaf || err != nil {
			t.Fatalf("depth %d pre-reorg claim got (%v, %v)", reorgDepth, leaf, err)
		}

		// 2) Mid-reorg rollback to forkPoint = anchorH - 1: BTCTip drops behind
		// TxAnchorHeight and AnchorStatus leaves "standing".
		forkTip := anchorH - 1
		rolledBack := pre
		rolledBack.BTCTip = forkTip
		checkErr(t, VerifySeqLegSafe(rolledBack, requiredDepth), ErrBTCTipBehind)

		orphaned := pre
		orphaned.AnchorStatus = "orphaned"
		checkErr(t, VerifySeqLegSafe(orphaned, requiredDepth), ErrAnchorNotStanding)

		// Branch A's seller claim is now off the active chain; if winning branch B
		// confirms the cancel ladder spend instead, PayLock classifies RefundLeaf.
		if gotLeaf, gotErr := VerifyPayLockComplement(SpendOutcome{
			Terms: terms, Spent: terms.OutPoint, Provable: true, ActiveChain: false,
			Height: anchorH, Outputs: []PaymentOutput{sellerOut},
		}); gotLeaf != NoLeaf || gotErr != ErrUnprovable {
			t.Fatalf("depth %d orphaned claim accepted: (%v, %v)", reorgDepth, gotLeaf, gotErr)
		}
		if gotLeaf, gotErr := VerifyPayLockComplement(SpendOutcome{
			Terms: terms, Spent: terms.OutPoint, Provable: true, ActiveChain: true,
			Height: anchorH + 1, Outputs: []PaymentOutput{cancelOut},
		}); gotLeaf != RefundLeaf || gotErr != nil {
			t.Fatalf("depth %d winning cancel got (%v, %v)", reorgDepth, gotLeaf, gotErr)
		}

		// 3) Re-anchoring on winning branch B at newAnchorH = anchorH + 1:
		// remains rejected through shallow confirmations 1..5, then recovers at 6.
		newAnchorH := anchorH + 1
		for confs := uint32(1); confs < requiredDepth; confs++ {
			shallow := FinalitySnapshot{
				PoSFinal:              true,
				AnchorStatus:          "standing",
				ChainOperational:      true,
				RawHeaderAnchorHeight: newAnchorH,
				TxAnchorHeight:        newAnchorH,
				BTCTip:                newAnchorH + confs - 1,
				SeqTip:                200_010 + confs,
			}
			checkErr(t, VerifySeqLegSafe(shallow, requiredDepth), ErrAnchorTooShallow)
		}
		reburied := FinalitySnapshot{
			PoSFinal:              true,
			AnchorStatus:          "standing",
			ChainOperational:      true,
			RawHeaderAnchorHeight: newAnchorH,
			TxAnchorHeight:        newAnchorH,
			BTCTip:                newAnchorH + requiredDepth - 1,
			SeqTip:                200_020,
		}
		checkErr(t, VerifySeqLegSafe(reburied, requiredDepth), nil)
	}
}
