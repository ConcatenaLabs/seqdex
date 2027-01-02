package perprelay

import "testing"

// Scope note:
// Package perprelay is an I/O-free, keyless relay, adaptor-crossing, and
// watchtower engine. It does not poll Bitcoin headers or compute MTP itself;
// callers supply monotonic or observed timestamps, verified oracle medians,
// and active-chain L1Event contest transitions. These tests exercise real
// Watchtower, QuoteBook, and CrossSession entrypoints under rapid multi-block
// bursts with stalled or dipping timestamps (zero MTP advance), equal-height
// rival parent-chain tips carrying competing contest transitions, and deep
// 6..20-hop/block parent-driven contest reorgs.

func TestPerpRelayReorgChaos_RapidHeightBurstWithoutMTPAdvance(t *testing.T) {
	// 1) Watchtower processes a rapid 25-step state burst at a single stalled
	// timestamp (MTP unchanged) and upgrades the active challenge to the tip seq.
	w := newTower(t)
	d := domain()

	act, err := w.ObserveL1Event(L1Event{
		Kind:     InitiateExit,
		VaultID:  d.VaultID,
		Epoch:    d.Epoch,
		StateSeq: 0,
		Hop:      0,
	})
	wantErr(t, err, nil)
	if act != nil {
		t.Fatalf("unexpected challenge before checkpoints: %+v", act)
	}

	const burstSteps = uint64(25)
	for seq := uint64(1); seq <= burstSteps; seq++ {
		st := atSeq(seq)
		st.Time = uint32(testNow) // zero MTP advance across the entire burst
		st.MinHeight = uint32(850_000 + seq)
		got, err := w.PutCheckpoint(checkpoint(t, alice, d, st))
		wantErr(t, err, nil)
		if got == nil || got.WinningK != seq || got.NextHop != 1 || got.RequiredBondUSDCents != 0 {
			t.Fatalf("seq %d: unexpected challenge action %+v", seq, got)
		}
	}
	latest, ok := w.Latest(d.VaultID, d.Epoch)
	if !ok || latest.StateSeq != burstSteps || latest.State.MinHeight != uint32(850_000+burstSteps) {
		t.Fatalf("unexpected latest checkpoint after burst: %+v (ok=%v)", latest, ok)
	}

	// 2) QuoteBook holds its monotonic clock watermark across stalled and regressed
	// timestamps during rapid block bursts so stale SeqNo / StateSeqHint messages
	// cannot slip back in.
	book := newBook(t, 16, 16)
	o := feeds()

	off1 := baseOffer()
	off1.SeqNo = 10
	off1.ExpiresAt = testNow + 600
	wantErr(t, book.PutOffer(signOffer(t, maker, off1), testNow+30), nil)

	// Caller observes a stalled/dipping timestamp testNow+10 (< testNow+30):
	// an older or equal SeqNo is still refused by the watermark.
	staleOff := off1
	staleOff.SeqNo = 10
	wantErr(t, book.PutOffer(signOffer(t, maker, staleOff), testNow+10), ErrStaleSeq)

	// Strictly higher SeqNo at the SAME stalled timestamp succeeds.
	off2 := off1
	off2.SeqNo = 11
	wantErr(t, book.PutOffer(signOffer(t, maker, off2), testNow+30), nil)

	q1 := baseQuote()
	q1.StateSeqHint = 5
	q1.ExpiresAt = testNow + 120
	wantErr(t, book.PutQuote(signQuote(t, maker, q1), o, testNow+30), nil)

	staleQ := q1
	staleQ.StateSeqHint = 5
	wantErr(t, book.PutQuote(signQuote(t, maker, staleQ), o, testNow+10), ErrStaleSeq)

	q2 := q1
	q2.StateSeqHint = 6
	wantErr(t, book.PutQuote(signQuote(t, maker, q2), o, testNow+30), nil)
}

func TestPerpRelayReorgChaos_EqualHeightRivalParentTips(t *testing.T) {
	w := newTower(t)
	d := domain()

	// Watch both epoch 4 and epoch 5 simultaneously while a splice is unburied
	// across equal-height rival parent tips.
	nextEpoch := aliceVault
	nextEpoch.Epoch = d.Epoch + 1
	wantErr(t, w.Watch(nextEpoch), nil)

	_, err := w.PutCheckpoint(checkpoint(t, alice, d, atSeq(10)))
	wantErr(t, err, nil)

	nextDomain := d
	nextDomain.Epoch = nextEpoch.Epoch
	_, err = w.PutCheckpoint(checkpoint(t, alice, nextDomain, atSeq(2)))
	wantErr(t, err, nil)

	// Rival Tip A confirms InitiateExit at StateSeq=3 (Hop 0) on epoch 4.
	evTipA := L1Event{Kind: InitiateExit, VaultID: d.VaultID, Epoch: d.Epoch, StateSeq: 3, Hop: 0}
	actA, err := w.ObserveL1Event(evTipA)
	wantErr(t, err, nil)
	if actA == nil || actA.WinningK != 10 || actA.NextHop != 1 {
		t.Fatalf("Tip A expected challenge to k=10 at hop 1, got %+v", actA)
	}

	// Re-observing Tip A identically is idempotent (no duplicate challenge spam).
	replayA, err := w.ObserveL1Event(evTipA)
	wantErr(t, err, nil)
	if replayA != nil {
		t.Fatalf("expected nil on exact rival-tip replay, got %+v", replayA)
	}

	// Flip to equal-height Rival Tip B where InitiateLiquidation at StateSeq=6
	// landed at Hop 0 instead: Watchtower replaces Hop 0 and re-emits challenge!
	evTipB := L1Event{Kind: InitiateLiquidation, VaultID: d.VaultID, Epoch: d.Epoch, StateSeq: 6, Hop: 0}
	actB, err := w.ObserveL1Event(evTipB)
	wantErr(t, err, nil)
	if actB == nil || actB.WinningK != 10 || actB.NextHop != 1 {
		t.Fatalf("Tip B expected replacement challenge to k=10 at hop 1, got %+v", actB)
	}

	// Flip to equal-height Rival Tip C where the honest latest StateSeq=10 was
	// initiated directly: Watchtower replaces Hop 0 and returns nil (no challenge needed).
	evTipC := L1Event{Kind: InitiateExit, VaultID: d.VaultID, Epoch: d.Epoch, StateSeq: 10, Hop: 0}
	actC, err := w.ObserveL1Event(evTipC)
	wantErr(t, err, nil)
	if actC != nil {
		t.Fatalf("Tip C initiated latest state k=10, expected nil challenge, got %+v", actC)
	}

	// Meanwhile epoch 5 remains completely isolated and independently challengeable.
	actNext, err := w.ObserveL1Event(L1Event{
		Kind: InitiateExit, VaultID: nextDomain.VaultID, Epoch: nextDomain.Epoch, StateSeq: 1, Hop: 0,
	})
	wantErr(t, err, nil)
	if actNext == nil || actNext.Epoch != nextDomain.Epoch || actNext.WinningK != 2 {
		t.Fatalf("epoch 5 isolation broken: %+v", actNext)
	}
}

func TestPerpRelayReorgChaos_Deep6To20BlockReorgs(t *testing.T) {
	for _, reorgDepth := range []uint64{6, 12, 20} {
		w := newTower(t)
		d := domain()

		bestSeq := uint64(50)
		_, err := w.PutCheckpoint(checkpoint(t, alice, d, atSeq(bestSeq)))
		wantErr(t, err, nil)

		// Branch A confirms an adversarial contest escalation spanning hops 0..reorgDepth
		// (e.g. 1 transition per block across 6..20 blocks), reaching escalated bond levels.
		act0, err := w.ObserveL1Event(L1Event{
			Kind: InitiateExit, VaultID: d.VaultID, Epoch: d.Epoch, StateSeq: 1, Hop: 0,
		})
		wantErr(t, err, nil)
		if act0 == nil || act0.NextHop != 1 || act0.RequiredBondUSDCents != 0 {
			t.Fatalf("depth %d hop 0: %+v", reorgDepth, act0)
		}

		for hop := uint64(1); hop <= reorgDepth; hop++ {
			act, err := w.ObserveL1Event(L1Event{
				Kind:     ChallengeHigherState,
				VaultID:  d.VaultID,
				Epoch:    d.Epoch,
				StateSeq: 1 + hop,
				Hop:      hop,
			})
			wantErr(t, err, nil)
			wantBond := RequiredBondUSDCents(hop + 1)
			if act == nil || act.WinningK != bestSeq || act.NextHop != hop+1 || act.RequiredBondUSDCents != wantBond {
				t.Fatalf("depth %d hop %d: got %+v, want bond %d", reorgDepth, hop, act, wantBond)
			}
		}

		// Deep parent-chain reorg of reorgDepth blocks unwinds hops 2..reorgDepth back
		// to fork hop 1, and Winning Branch B confirms a different challenge at hop 2
		// (StateSeq = 30 < bestSeq = 50).
		reorgEvHop2 := L1Event{
			Kind:     ChallengeHigherState,
			VaultID:  d.VaultID,
			Epoch:    d.Epoch,
			StateSeq: 30,
			Hop:      2,
		}
		actReorg, err := w.ObserveL1Event(reorgEvHop2)
		wantErr(t, err, nil)
		// NextHop must reset to 3 with RequiredBondUSDCents(3) == 2000 cents ($20),
		// NOT the orphaned branch's escalated hop (reorgDepth + 1) bond!
		if actReorg == nil || actReorg.NextHop != 3 || actReorg.RequiredBondUSDCents != RequiredBondUSDCents(3) || actReorg.WinningK != bestSeq {
			t.Fatalf("depth %d post-reorg hop 2: got %+v, want NextHop=3 bond=%d",
				reorgDepth, actReorg, RequiredBondUSDCents(3))
		}

		// Confirm orphaned higher hops (3..reorgDepth) were pruned: observing Branch B's
		// own hop 3 transition with the SAME tuple that Branch A once had at hop 3
		// (if Branch B later matched it) or winning StateSeq=50 is processed freshly,
		// not treated as a stale no-op from orphaned Branch A!
		sameAsOldHop3 := L1Event{
			Kind:     ChallengeHigherState,
			VaultID:  d.VaultID,
			Epoch:    d.Epoch,
			StateSeq: 4, // matches Branch A's old hop 3 StateSeq=1+3=4
			Hop:      3,
		}
		actHop3, err := w.ObserveL1Event(sameAsOldHop3)
		wantErr(t, err, nil)
		if actHop3 == nil || actHop3.NextHop != 4 || actHop3.RequiredBondUSDCents != RequiredBondUSDCents(4) {
			t.Fatalf("depth %d: orphaned hop 3 was not pruned on reorg: got %+v", reorgDepth, actHop3)
		}

		// Once Branch B lands our winning challenge at hop 4 (StateSeq == bestSeq),
		// ObserveL1Event returns nil.
		settled, err := w.ObserveL1Event(L1Event{
			Kind:     ChallengeHigherState,
			VaultID:  d.VaultID,
			Epoch:    d.Epoch,
			StateSeq: bestSeq,
			Hop:      4,
		})
		wantErr(t, err, nil)
		if settled != nil {
			t.Fatalf("depth %d: expected nil once winning state lands on branch B, got %+v", reorgDepth, settled)
		}
	}
}
