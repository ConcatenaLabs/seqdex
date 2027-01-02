package perpmaker

import (
	"testing"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
)

// Scope note:
// Package perpmaker is an I/O-free, clock-injected clearing engine over
// perpmath bilateral vaults and L1BtcMarginVault BTC pledges. It does not poll
// Bitcoin headers or compute MTP directly; parent-chain height, MTP-bounded
// timestamps, and SPV pledge burial enter through VaultState{Time, MinHeight},
// PledgeStatic{FundHeight, Longstop}, Oracle.BTCCreditActive, and the two-phase
// BeginSplice / CommitSplice / AbortSplice confirmation lifecycle. These tests
// verify real Engine, PlanSplice, and Admit invariants across rapid parent
// height bursts without MTP advance, equal-height rival parent tips, and deep
// 6..20-block parent-chain reorgs mid-flight.

func pledgeAt(fundHeight, longstop uint32, txByte byte) perpmath.PledgeStatic {
	return perpmath.PledgeStatic{
		Registered: true,
		TokenAsset: key(0x31),
		Satoshis:   uint64(usd), // 1 BTC ($50,000 at mark)
		TxID:       key(txByte),
		Vout:       0,
		FundHeight: fundHeight,
		Longstop:   longstop,
		MinBond:    5_000 * atoms,
	}
}

func oracleBonds(eachUSD uint64) (b [OracleSigners]uint64) {
	for idx := range b {
		b[idx] = eachUSD
	}
	return b
}

func TestPerpMakerReorgChaos_RapidHeightBurstWithoutMTPAdvance(t *testing.T) {
	e := newEngine(t)
	v, s, o := fixture(1)
	v.LiquidationBond = 10_000 * atoms // allows up to $100,000 raw collateral
	s.MinHeight = 850_000
	wantErr(t, e.OpenVault(v, s), nil)
	id := v.Domain.VaultID

	// 1) PledgeStatic enforces height-domain [4320, 4608] Longstop - FundHeight
	// window regardless of timestamps.
	for _, badLongstop := range []uint32{850_000 + 4319, 850_000 + 4609} {
		badReq := SpliceRequest{
			Time:            s.Time,
			MinHeight:       s.MinHeight,
			ReleaseBondFlow: int64(5_000 * atoms),
			Register: &Registration{
				Pledge:         pledgeAt(850_000, badLongstop, 0xa1),
				InitialPrice:   50_000 * usd,
				ActiveUSD:      i(0),
				OracleBondsUSD: oracleBonds(100_000 * uint64(usd)),
			},
		}
		_, err := PlanSplice(v, s, badReq, o)
		wantErr(t, err, ErrRefused)
	}

	// 2) Rapid parent height bursts (+15, +45, +180 blocks) with ZERO MTP/Time
	// advance (r.Time == s.Time) succeed sequentially across epochs, while any
	// MinHeight regression is refused.
	curH := s.MinHeight
	for stepIdx, jump := range []uint32{15, 45, 180} {
		regress := SpliceRequest{Time: uint32(now0), MinHeight: curH - 1}
		_, err := e.BeginSplice(id, regress, o, now0)
		wantErr(t, err, ErrRefused)

		curH += jump
		req := SpliceRequest{Time: uint32(now0), MinHeight: curH} // Time stays pinned at now0
		plan, err := e.BeginSplice(id, req, o, now0)
		wantErr(t, err, nil)
		if plan.State.Time != uint32(now0) || plan.State.MinHeight != curH || plan.Vault.Domain.Epoch != uint64(stepIdx+1) {
			t.Fatalf("burst %d: unexpected planned epoch state %+v", stepIdx, plan.State)
		}
		wantErr(t, e.CommitSplice(id, plan.SpliceID), nil)
	}

	// 3) Engine monotonic clock watermark: passing a stalled or dipping timestamp
	// after advancing does not rewind expiry accounting or corrupt quote holds.
	q := perprelay.PerpQuote{
		Maker:        maker,
		MarketID:     1,
		Side:         perprelay.Bid,
		PriceE8:      100 * usd,
		SizeAtoms:    usd,
		MaxIMRBPS:    1_000,
		StateSeqHint: 1,
		SessionOpen:  true,
		ExpiresAt:    now0 + 40,
		QuoteID:      key(0x71),
	}
	wantErr(t, e.PublishQuote(id, q, o, now0+20), nil)
	// Dipping timestamp now0+5 (< now0+20) keeps lastNow at now0+20; quote remains reserved.
	gotRes, _, err := e.Reserved(id, o, now0+5)
	wantErr(t, err, nil)
	if gotRes == 0 {
		t.Fatal("quote reservation vanished on regressed timestamp observation")
	}
	// Advancing to now0+40 expires the quote deterministically, and a subsequent
	// regressed timestamp now0+10 cannot resurrect it.
	e.Expire(now0 + 40)
	gotResAfter, _, err := e.Reserved(id, o, now0+10)
	wantErr(t, err, nil)
	if gotResAfter != 0 {
		t.Fatalf("expected 0 reserved after expiry, got %d", gotResAfter)
	}
}

func TestPerpMakerReorgChaos_EqualHeightRivalParentTips(t *testing.T) {
	e := newEngine(t)

	v1, s1, o := fixture(1)
	v1.LiquidationBond = 10_000 * atoms
	s1.MinHeight = 860_000
	wantErr(t, e.OpenVault(v1, s1), nil)

	v2, s2, _ := fixture(2)
	v2.LiquidationBond = 10_000 * atoms
	s2.MinHeight = 860_000
	wantErr(t, e.OpenVault(v2, s2), nil)

	// Least oracle bond is $40,000, so quorum pledge cap = 2 * $40,000 = $80,000.
	// Each 1 BTC pledge at $50,000 uses $50,000 of the $80,000 cap.
	bonds := oracleBonds(40_000 * uint64(usd))

	// Vault 1 begins an L1BtcMarginVault pledge splice funded on Rival Tip A at
	// height 860_005 (in flight while awaiting burial across equal-height Tip B).
	reqA := SpliceRequest{
		Time:            uint32(now0),
		MinHeight:       860_005,
		ReleaseBondFlow: int64(5_000 * atoms),
		Register: &Registration{
			Pledge:         pledgeAt(860_005, 860_005+4400, 0xb1),
			InitialPrice:   50_000 * usd,
			ActiveUSD:      i(0),
			OracleBondsUSD: bonds,
		},
	}
	plan1, err := e.BeginSplice(v1.Domain.VaultID, reqA, o, now0)
	wantErr(t, err, nil)

	// While unburied across equal-height rival tips:
	// - Vault 1 refuses concurrent fills and concurrent splices (ErrBusy),
	// - Vault 1 committed state remains on Epoch 0 (the enforceable epoch until burial),
	// - pendingPledgeUSD ($50,000) blocks Vault 2 from concurrently registering another
	//   $50,000 BTC pledge that would breach the $80,000 quorum cap!
	_, err = e.BeginFill(FillRequest{
		VaultID: v1.Domain.VaultID,
		Step:    one(1, usd, 100*usd, perpmath.Taker),
	}, o, now0)
	wantErr(t, err, ErrBusy)

	curV1, curS1, err := e.Vault(v1.Domain.VaultID)
	wantErr(t, err, nil)
	if curV1.Domain.Epoch != 0 || curS1.Pledge.Registered {
		t.Fatalf("unburied splice mutated enforceable epoch prematurely: %+v", curV1.Domain)
	}

	reqCompeting := SpliceRequest{
		Time:            uint32(now0),
		MinHeight:       860_005,
		ReleaseBondFlow: int64(5_000 * atoms),
		Register: &Registration{
			Pledge:         pledgeAt(860_005, 860_005+4400, 0xb2),
			InitialPrice:   50_000 * usd,
			ActiveUSD:      i(0),
			OracleBondsUSD: bonds,
		},
	}
	_, err = e.BeginSplice(v2.Domain.VaultID, reqCompeting, o, now0)
	wantErr(t, err, ErrPledgeCap)

	// If Rival Tip B wins at equal height and orphans Vault 1's unburied pledge,
	// AbortSplice frees pendingPledgeUSD immediately so Vault 2's pledge on Tip B succeeds.
	wantErr(t, e.AbortSplice(v1.Domain.VaultID, plan1.SpliceID), nil)
	plan2, err := e.BeginSplice(v2.Domain.VaultID, reqCompeting, o, now0)
	wantErr(t, err, nil)
	wantErr(t, e.CommitSplice(v2.Domain.VaultID, plan2.SpliceID), nil)
}

func TestPerpMakerReorgChaos_Deep6To20BlockReorgs(t *testing.T) {
	for _, reorgDepth := range []uint32{6, 12, 20} {
		e := newEngine(t)
		v, s, o := fixture(1)
		v.LiquidationBond = 10_000 * atoms
		// Give trader $1,000 cash so larger positions rely on the 1 BTC ($50,000) pledge.
		v.Total = v.Total - s.Trader + 1_000*atoms
		s.Trader = 1_000 * atoms
		s.MinHeight = 900_000
		wantErr(t, e.OpenVault(v, s), nil)
		id := v.Domain.VaultID
		bonds := oracleBonds(40_000 * uint64(usd))

		// Phase A: In-flight L1BtcMarginVault pledge registration at height 900_010
		// is unwound by a deep reorgDepth-block parent reorg before CommitSplice,
		// then re-mined on the winning branch at height (900_010 - reorgDepth + 7).
		branchAFundH := uint32(900_010)
		planOrphaned, err := e.BeginSplice(id, SpliceRequest{
			Time:            uint32(now0),
			MinHeight:       branchAFundH,
			ReleaseBondFlow: int64(5_000 * atoms),
			Register: &Registration{
				Pledge:         pledgeAt(branchAFundH, branchAFundH+4500, 0xc1),
				InitialPrice:   50_000 * usd,
				ActiveUSD:      i(0),
				OracleBondsUSD: bonds,
			},
		}, o, now0)
		wantErr(t, err, nil)

		// Deep parent reorg orphans branchAFundH -> abort and re-register on Branch B.
		wantErr(t, e.AbortSplice(id, planOrphaned.SpliceID), nil)
		// Double-abort or stale commit on the aborted SpliceID must fail with ErrSplice.
		wantErr(t, e.CommitSplice(id, planOrphaned.SpliceID), ErrSplice)

		branchBFundH := uint32(900_002)
		if branchAFundH > reorgDepth && branchAFundH-reorgDepth+7 > s.MinHeight {
			branchBFundH = branchAFundH - reorgDepth + 7
		}
		planWinning, err := e.BeginSplice(id, SpliceRequest{
			Time:            uint32(now0),
			MinHeight:       branchBFundH,
			ReleaseBondFlow: int64(5_000 * atoms),
			Register: &Registration{
				Pledge:         pledgeAt(branchBFundH, branchBFundH+4500, 0xc2),
				InitialPrice:   50_000 * usd,
				ActiveUSD:      i(0),
				OracleBondsUSD: bonds,
			},
		}, o, now0)
		wantErr(t, err, nil)
		wantErr(t, e.CommitSplice(id, planWinning.SpliceID), nil)

		// Phase B: With BTCCreditActive = true, the buried 1 BTC pledge backs a
		// $100,000 notional position ($1,000 cash alone could never margin it).
		// Note: Step.MinHeight must be at least the epoch's committed MinHeight.
		o.BTCCreditActive = true
		underHeightStep := one(1, 1_000*usd, 100*usd, perpmath.Taker)
		underHeightStep.MinHeight = branchBFundH - 1
		_, err = e.BeginFill(FillRequest{VaultID: id, Step: underHeightStep}, o, now0+1)
		wantErr(t, err, ErrRefused)

		openStep := one(1, 1_000*usd, 100*usd, perpmath.Taker)
		openStep.MinHeight = branchBFundH
		propOpen, err := e.BeginFill(FillRequest{
			VaultID: id,
			Step:    openStep, // 1,000 units * $100 = $100,000 notional
		}, o, now0+1)
		wantErr(t, err, nil)
		_, err = e.CommitFill(id, propOpen.Digest, yes, signer, now0+1)
		wantErr(t, err, nil)

		// Now a deep parent-chain reorg / receipt-credit loss flips BTCCreditActive = false:
		// 1) Any exposure-growing fill is immediately refused because InitialCollateral
		//    drops from $1,000 + haircut($50,000) back to $1,000 cash (< existing IM)!
		o.BTCCreditActive = false
		growStep := one(1, 10*usd, 100*usd, perpmath.Taker)
		growStep.MinHeight = branchBFundH
		_, err = e.BeginFill(FillRequest{
			VaultID: id,
			Step:    growStep,
		}, o, now0+2)
		wantErr(t, err, ErrRefused)

		// 2) Strictly risk-reducing closes STILL succeed so traders/makers can unwind!
		closeStep := one(1, -1_000*usd, 100*usd, perpmath.Taker)
		closeStep.MinHeight = branchBFundH
		propClose, err := e.BeginFill(FillRequest{
			VaultID: id,
			Step:    closeStep,
		}, o, now0+3)
		wantErr(t, err, nil)
		_, err = e.CommitFill(id, propClose.Digest, yes, signer, now0+3)
		wantErr(t, err, nil)

		// 3) Verify terminal close atom conservation for both cooperative release
		//    (ReleaseEscrow gets ReleaseBond) and certified seizure (ClearingPayout gets ReleaseBond).
		vFlat, sFlat, err := e.Vault(id)
		wantErr(t, err, nil)

		relPlan, err := PlanSplice(vFlat, sFlat, SpliceRequest{
			Terminal:     true,
			PledgeStatus: PledgeReleased,
		}, o)
		wantErr(t, err, nil)
		if relPlan.ReleaseEscrow != sFlat.ReleaseBond ||
			relPlan.TraderPayout+relPlan.ClearingPayout+relPlan.FlushAtoms+relPlan.ReleaseEscrow != vFlat.Total {
			t.Fatalf("depth %d: release close did not conserve atoms: %+v vs total %d", reorgDepth, relPlan, vFlat.Total)
		}

		seizePlan, err := PlanSplice(vFlat, sFlat, SpliceRequest{
			Terminal:     true,
			PledgeStatus: PledgeCertified,
		}, o)
		wantErr(t, err, nil)
		if seizePlan.ReleaseEscrow != 0 ||
			seizePlan.TraderPayout+seizePlan.ClearingPayout+seizePlan.FlushAtoms != vFlat.Total {
			t.Fatalf("depth %d: certified close did not conserve atoms: %+v vs total %d", reorgDepth, seizePlan, vFlat.Total)
		}
	}
}
