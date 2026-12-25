package main

import (
	"testing"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
)

func liftExecutor() *Executor {
	e := covExecutor()
	e.Caps.Esplora, e.Caps.TakerPriv, e.Caps.TakerBlinding = "http://esplora", "11", "22"
	return e
}

// A covenant ask posted on the REVERSE orientation (it sells 4000 of our quote
// for 100 of our base) is a canonical BID. Selling 40 base into it claims
// floor(40*4000/100) = 1600 of asset A (our quote) and pays at most 40 base.
func TestFlippedCovenantBidLeg(t *testing.T) {
	n := norm(mkOffer(FamCovenant, SideAsk, tQuote, tBase, 4000, 100), tBase, tQuote)
	if !n.Flipped || n.Side != SideBid || n.BaseSize != 100 || n.QuoteNum != 4000 {
		t.Fatalf("want flipped bid 100 base for 4000 quote, got %+v", n)
	}
	args, _, _, err := covExecutor().legCommand(n, 40)
	if err != nil {
		t.Fatal(err)
	}
	cmd, f := argsMap(t, args)
	if cmd != "covfill" || f["-amount"] != "1600" || f["-max-pay"] != "40" || f["-base"] != tQuote || f["-quote"] != tBase {
		t.Fatalf("covfill args %v", f)
	}
	args, _, _, _ = covExecutor().legCommand(n, 100)
	if _, f = argsMap(t, args); f["-amount"] != "0" {
		t.Fatalf("whole flipped take -amount = %s, want 0", f["-amount"])
	}
}

// min_lot of a flipped covenant is in its asset A (our quote): converted to
// canonical base atoms, rounded up.
func TestFlippedCovenantMinLot(t *testing.T) {
	n := norm(mkOffer(FamCovenant, SideAsk, tQuote, tBase, 4000, 100, withMinLot(90)), tBase, tQuote)
	if n.MinLot != 3 { // ceil(90*100/4000)
		t.Fatalf("flipped min_lot %d, want 3", n.MinLot)
	}
}

// A same-chain lift sizes -amount in the offer's own base. A flipped ask (the
// maker gives our base, wants our quote, its own base) is paid ceil(take*Q/B) of
// our quote; a flipped bid gives floor(take*Q/B) of our quote.
func TestFlippedSameChainLiftAmount(t *testing.T) {
	ask := norm(mkOffer(FamSameChain, SideBid, tQuote, tBase, 333, 100), tBase, tQuote) // maker buys 333 quote with 100 base
	if !ask.Flipped || ask.Side != SideAsk {
		t.Fatalf("want flipped ask, got %+v", ask)
	}
	args, _, _, _ := liftExecutor().legCommand(ask, 10)
	if _, f := argsMap(t, args); f["-amount"] != "34" || f["-base"] != tQuote {
		t.Fatalf("flipped ask lift args %v, want -amount 34 (ceil(10*333/100))", f)
	}
	bid := norm(mkOffer(FamSameChain, SideAsk, tQuote, tBase, 333, 100), tBase, tQuote) // maker sells 333 quote for 100 base
	args, _, _, _ = liftExecutor().legCommand(bid, 10)
	if _, f := argsMap(t, args); f["-amount"] != "33" {
		t.Fatalf("flipped bid lift args %v, want -amount 33 (floor(10*333/100))", f)
	}
	plain := norm(mkOffer(FamSameChain, SideAsk, tBase, tQuote, 100, 333), tBase, tQuote)
	args, _, _, _ = liftExecutor().legCommand(plain, 10)
	if _, f := argsMap(t, args); f["-amount"] != "10" {
		t.Fatalf("unflipped lift -amount %v, want 10", f)
	}
}

// The relays' statuses: a filled or cancelled offer leaves the union, a partly
// filled one is capped to what is left (a flipped one converted to our base),
// and the cap stops a capped whole take from being sent as -amount 0.
func TestApplyStatuses(t *testing.T) {
	open := norm(mkOffer(FamCovenant, SideAsk, tBase, tQuote, 100, 400), tBase, tQuote)
	gone := norm(mkOffer(FamSameChain, SideAsk, tBase, tQuote, 100, 400), tBase, tQuote)
	part := norm(mkOffer(FamCovenant, SideAsk, tQuote, tBase, 4000, 100), tBase, tQuote) // flipped bid
	nost := norm(mkOffer(FamSameChain, SideBid, tBase, tQuote, 100, 300), tBase, tQuote)
	st := map[string]*seqobv1.OrderStatus{
		open.ID(): {Status: seqobv1.OfferStatus_OFFER_STATUS_OPEN, ActiveAmount: 100},
		gone.ID(): {Status: seqobv1.OfferStatus_OFFER_STATUS_FILLED, ActiveAmount: 0},
		part.ID(): {Status: seqobv1.OfferStatus_OFFER_STATUS_PARTIAL, ActiveAmount: 1000},
	}
	got := ApplyStatuses([]*NormOrder{open, gone, part, nost}, st)
	if len(got) != 3 {
		t.Fatalf("kept %d offers, want 3", len(got))
	}
	if part.BaseSize != 25 || part.BaseDen != 100 { // floor(1000*100/4000)
		t.Fatalf("partial flipped capped to %d (den %d), want 25 (100)", part.BaseSize, part.BaseDen)
	}
	if part.Whole(25) || !open.Whole(100) {
		t.Fatalf("Whole: capped %v open %v", part.Whole(25), open.Whole(100))
	}
	args, _, _, _ := covExecutor().legCommand(part, 25)
	if _, f := argsMap(t, args); f["-amount"] != "1000" {
		t.Fatalf("capped flipped covfill -amount %s, want 1000", f["-amount"])
	}
}

// A cross between a flipped covenant bid and an unflipped same-chain ask is now
// a plan, sized and gated.
func TestDetectFlippedCross(t *testing.T) {
	bid := norm(mkOffer(FamCovenant, SideAsk, tQuote, tBase, 4200, 100), tBase, tQuote)  // pays 42/base
	ask := norm(mkOffer(FamSameChain, SideAsk, tBase, tQuote, 100, 4000), tBase, tQuote) // sells at 40/base
	e := liftExecutor()
	d := Detect([]*NormOrder{bid, ask}, e.Caps.Executable, GateConfig{MinProfitBps: 10, SpendFeeAtoms: 1})
	if d.Plan == nil {
		t.Fatalf("no plan: %s", d.Skip)
	}
	if d.Plan.Take != 100 || d.Plan.Cost != 4000 || d.Plan.Revenue != 4200 {
		t.Fatalf("plan %+v", d.Plan)
	}
}

// Partly filled flipped covenant bids at or near their min_lot dust floor must
// price BaseSize with ceil (matching the covenant FILL leaf and Normalize's
// MinLot), cap RevenueFor at active_amount, and emit -amount == active_amount
// with -max-pay >= ceil(active_amount * want / offer) so covfill never rejects
// by 1 atom.
func TestFlippedCovenantDustFloorCeiling(t *testing.T) {
	cases := []struct {
		name      string
		offerAmt  uint64 // asset A (our quote)
		wantAmt   uint64 // asset B (our base)
		minLot    uint64 // asset A
		active    uint64 // remaining asset A on-chain
		wantTake  uint64 // requested canonical base
		wantBase  uint64 // expected BaseSize & -max-pay
		wantCovA  string // expected covfill -amount
		wantPayB  string // expected covfill -max-pay
	}{
		{"683/24737 min_lot 148", 148422, 4098, 148, 148, 4, 5, "148", "5"},
		{"4472/151665 min_lot 151", 151665, 4472, 151, 151, 4, 5, "151", "5"},
		{"469211/200000 min_lot 200", 200000, 469211, 200, 200, 469, 470, "200", "470"},
		{"15212108/151665 min_lot 151", 151665, 15212108, 151, 151, 15145, 15146, "151", "15146"},
		{"7443421/74211 min_lot 148", 148422, 14886842, 148, 148, 14844, 14845, "148", "14845"},
		{"22121669/205588 min_lot 205", 205588, 22121669, 205, 205, 22058, 22059, "205", "22059"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := mkOffer(FamCovenant, SideAsk, tQuote, tBase, tc.offerAmt, tc.wantAmt, withMinLot(tc.minLot))
			n := norm(raw, tBase, tQuote)
			st := map[string]*seqobv1.OrderStatus{
				n.ID(): {Status: seqobv1.OfferStatus_OFFER_STATUS_PARTIAL, ActiveAmount: tc.active},
			}
			got := ApplyStatuses([]*NormOrder{n}, st)
			if len(got) != 1 {
				t.Fatalf("ApplyStatuses dropped offer")
			}
			if n.BaseSize != tc.wantBase || n.ActiveOwn != tc.active {
				t.Fatalf("BaseSize=%d ActiveOwn=%d, want %d/%d", n.BaseSize, n.ActiveOwn, tc.wantBase, tc.active)
			}
			if rev := n.RevenueFor(n.BaseSize); rev != tc.active {
				t.Fatalf("RevenueFor(BaseSize)=%d, want %d (capped at ActiveOwn)", rev, tc.active)
			}
			take, why := SizeOne(n, tc.wantTake)
			if take != tc.wantBase || why != "" {
				t.Fatalf("SizeOne(%d) = (%d, %q), want (%d, \"\")", tc.wantTake, take, why, tc.wantBase)
			}
			args, _, _, err := covExecutor().legCommand(n, take)
			if err != nil {
				t.Fatalf("legCommand: %v", err)
			}
			_, f := argsMap(t, args)
			if f["-amount"] != tc.wantCovA || f["-max-pay"] != tc.wantPayB {
				t.Fatalf("covfill -amount=%s -max-pay=%s, want %s / %s", f["-amount"], f["-max-pay"], tc.wantCovA, tc.wantPayB)
			}
		})
	}
}

// A flipped covenant with active_amount in [min_lot, 2*min_lot) cannot leave a
// valid remainder on-chain, even when BaseSize >= 2*MinLot in canonical base
// atoms due to ceiling rounding; SizeOne must either take the whole remaining
// covenant or refuse, and ClampOverlap must refuse a partial cross.
func TestFlippedCovenantWholeOnlyBelowTwoMinLots(t *testing.T) {
	// 100 A for 2 B, min_lot 100 A -> MinLot = 2 B; active = 199 A -> BaseSize = ceil(199*2/100) = 4 B == 2*MinLot!
	raw := mkOffer(FamCovenant, SideAsk, tQuote, tBase, 1000, 20, withMinLot(100))
	n := norm(raw, tBase, tQuote)
	st := map[string]*seqobv1.OrderStatus{
		n.ID(): {Status: seqobv1.OfferStatus_OFFER_STATUS_PARTIAL, ActiveAmount: 199},
	}
	got := ApplyStatuses([]*NormOrder{n}, st)
	if len(got) != 1 || n.BaseSize != 4 || n.MinLot != 2 {
		t.Fatalf("unexpected normalized state: len=%d BaseSize=%d MinLot=%d", len(got), n.BaseSize, n.MinLot)
	}
	// Requesting want=2 (limit=4 >= BaseSize) promotes to the whole remaining 4 (199 A).
	if take, why := SizeOne(n, 2); take != 4 || why != "" {
		t.Fatalf("SizeOne(2) = (%d, %q), want (4, \"\")", take, why)
	}
	// Requesting want=1 (limit=2 < BaseSize) must refuse rather than attempting a partial fill of 2.
	if take, _ := SizeOne(n, 1); take != 0 {
		t.Fatalf("SizeOne(1) = %d, want 0 (partial impossible for active=199 < 2*100)", take)
	}
	// ClampOverlap against a smaller ask (size 2) must refuse partial fill.
	ask := norm(mkOffer(FamSameChain, SideAsk, tBase, tQuote, 2, 10), tBase, tQuote)
	if take, _ := ClampOverlap(n, ask); take != 0 {
		t.Fatalf("ClampOverlap = %d, want 0 (partial impossible)", take)
	}

	// Partial-fill remainder validated in native asset-A units:
	// 1000 A / 20 B, min_lot 100 A, active 251 A -> BaseSize=6 B, MinLot=2 B.
	// maxFillA = 251-100 = 151 A, costing ceil(151*20/1000) = 4 B.
	// RevenueFor(4) and legCommand(4) both produce exactly 151 A (leaving 100 A == min_lot).
	n2 := norm(mkOffer(FamCovenant, SideAsk, tQuote, tBase, 1000, 20, withMinLot(100)), tBase, tQuote)
	ApplyStatuses([]*NormOrder{n2}, map[string]*seqobv1.OrderStatus{
		n2.ID(): {Status: seqobv1.OfferStatus_OFFER_STATUS_PARTIAL, ActiveAmount: 251},
	})
	ask4 := norm(mkOffer(FamSameChain, SideAsk, tBase, tQuote, 4, 10), tBase, tQuote)
	if take, why := ClampOverlap(n2, ask4); take != 4 || why != "" {
		t.Fatalf("ClampOverlap(251A, ask=4B) = (%d, %q), want (4, \"\")", take, why)
	}
	if rev := n2.RevenueFor(4); rev != 151 {
		t.Fatalf("RevenueFor(4) = %d, want 151 (leaves 100 A == min_lot 100 A)", rev)
	}
	args2, _, _, err := covExecutor().legCommand(n2, 4)
	if err != nil {
		t.Fatalf("legCommand(n2, 4): %v", err)
	}
	if _, f2 := argsMap(t, args2); f2["-amount"] != "151" || f2["-max-pay"] != "4" {
		t.Fatalf("n2 legCommand args = %v, want -amount=151 -max-pay=4", f2)
	}

	// Valid partial fill when floor(take*Q/B) would overshoot avail-min_lot:
	// 1000 A / 16 B, min_lot 100 A, active 200 A -> BaseSize=4 B, MinLot=2 B.
	// Filling 100 A costs ceil(100*16/1000) = 2 B and leaves 100 A == min_lot.
	n2b := norm(mkOffer(FamCovenant, SideAsk, tQuote, tBase, 1000, 16, withMinLot(100)), tBase, tQuote)
	ApplyStatuses([]*NormOrder{n2b}, map[string]*seqobv1.OrderStatus{
		n2b.ID(): {Status: seqobv1.OfferStatus_OFFER_STATUS_PARTIAL, ActiveAmount: 200},
	})
	ask2b := norm(mkOffer(FamSameChain, SideAsk, tBase, tQuote, 2, 10), tBase, tQuote)
	if take, why := ClampOverlap(n2b, ask2b); take != 2 || why != "" {
		t.Fatalf("ClampOverlap(1000A/16B active=200A, ask=2B) = (%d, %q), want (2, \"\")", take, why)
	}
	if rev := n2b.RevenueFor(2); rev != 100 {
		t.Fatalf("RevenueFor(2) = %d, want 100", rev)
	}

	// Exact inverse bound: 10 A / 15 B, min_lot 1 A, active 2 A -> BaseSize=3 B, MinLot=2 B.
	// Taking 2 B fills floor(2*10/15) = 1 A, leaving 1 A >= min_lot 1 A (valid partial!).
	n3 := norm(mkOffer(FamCovenant, SideAsk, tQuote, tBase, 10, 15, withMinLot(1)), tBase, tQuote)
	ApplyStatuses([]*NormOrder{n3}, map[string]*seqobv1.OrderStatus{
		n3.ID(): {Status: seqobv1.OfferStatus_OFFER_STATUS_PARTIAL, ActiveAmount: 2},
	})
	ask2 := norm(mkOffer(FamSameChain, SideAsk, tBase, tQuote, 2, 10), tBase, tQuote)
	if take, why := ClampOverlap(n3, ask2); take != 2 || why != "" {
		t.Fatalf("ClampOverlap(10A/15B active=2A minLot=1A, ask=2B) = (%d, %q), want (2, \"\")", take, why)
	}

	// Shrinking to maxPartial in SizeOne must still respect MinFill.
	raw4 := mkOffer(FamCovenant, SideAsk, tQuote, tBase, 1000, 20, withMinLot(100))
	raw4.MinFill = 225 // 225 A -> canonical MinFill = ceil(225*20/1000) = 5 B
	n4 := norm(raw4, tBase, tQuote)
	ApplyStatuses([]*NormOrder{n4}, map[string]*seqobv1.OrderStatus{
		n4.ID(): {Status: seqobv1.OfferStatus_OFFER_STATUS_PARTIAL, ActiveAmount: 251},
	})
	// want=3 B (limit=6 B == BaseSize=6 B -> wait use want=2? limit=4 < MinFill=5 -> rejected by MinFill;
	// use active=251, BaseSize=6, maxPartial=4, MinFill=5, want=2 -> rejected; use want=3 with BaseSize=7 by active=301?
	// Check: active=251 -> BaseSize=6, maxPartial=4, MinFill=5. With want=2 (limit=4 < 5): rejected by MinFill.
	// With active=301 -> BaseSize=7, maxPartial=ceil(201*20/1000)=5, MinFill=6 (275 A), want=3 (limit=6 < BaseSize=7):
	// MinFill raises take to 6 > maxPartial=5; shrinking to 5 violates MinFill=6 and BaseSize=7 > limit=6 -> must refuse!
	raw4.MinFill = 275 // ceil(275*20/1000) = 6 B
	n4 = norm(raw4, tBase, tQuote)
	ApplyStatuses([]*NormOrder{n4}, map[string]*seqobv1.OrderStatus{
		n4.ID(): {Status: seqobv1.OfferStatus_OFFER_STATUS_PARTIAL, ActiveAmount: 301},
	})
	if take, _ := SizeOne(n4, 3); take != 0 {
		t.Fatalf("SizeOne(want=3, MinFill=6, maxPartial=5, BaseSize=7) = %d, want 0 (must not bypass MinFill)", take)
	}

	// Native min_fill check after ShrinkTake dust adjustment:
	// 1000 A / 20 B, active 251 A, min_lot 100 A, min_fill 180 A (canonical MinFill=4 B).
	// Taking 4 B fills only 151 A (< 180 A native min_fill) after dust adjustment -> must refuse!
	raw4b := mkOffer(FamCovenant, SideAsk, tQuote, tBase, 1000, 20, withMinLot(100))
	raw4b.MinFill = 180 // canonical ceil(180*20/1000) = 4 B
	n4b := norm(raw4b, tBase, tQuote)
	ApplyStatuses([]*NormOrder{n4b}, map[string]*seqobv1.OrderStatus{
		n4b.ID(): {Status: seqobv1.OfferStatus_OFFER_STATUS_PARTIAL, ActiveAmount: 251},
	})
	if take, _ := ClampOverlap(n4b, ask4); take != 0 {
		t.Fatalf("ClampOverlap(native min_fill=180A, fillA=151A) = %d, want 0", take)
	}
	// Smaller legal partial when ceil((avail-minLot)*B/Q) == BaseSize:
	// 1000 A / 20 B, active 240 A, min_lot 10 A -> BaseSize=5 B, ceil(230*20/1000)=5 B; taking 2 B fills 100 A legally.
	n4c := norm(mkOffer(FamCovenant, SideAsk, tQuote, tBase, 1000, 20, withMinLot(10)), tBase, tQuote)
	ApplyStatuses([]*NormOrder{n4c}, map[string]*seqobv1.OrderStatus{
		n4c.ID(): {Status: seqobv1.OfferStatus_OFFER_STATUS_PARTIAL, ActiveAmount: 240},
	})
	if take, why := ClampOverlap(n4c, ask2); take != 2 || why != "" {
		t.Fatalf("ClampOverlap(240A min_lot=10A, ask=2B) = (%d, %q), want (2, \"\")", take, why)
	}
	// Untrusted relay inflating active_amount above signed offer_amount must be clamped.
	n4d := norm(mkOffer(FamCovenant, SideAsk, tQuote, tBase, 1000, 20, withMinLot(10)), tBase, tQuote)
	ApplyStatuses([]*NormOrder{n4d}, map[string]*seqobv1.OrderStatus{
		n4d.ID(): {Status: seqobv1.OfferStatus_OFFER_STATUS_OPEN, ActiveAmount: 999999},
	})
	if n4d.ActiveOwn != 1000 || n4d.RevenueFor(n4d.BaseSize) != 1000 {
		t.Fatalf("oversized active_amount not clamped: ActiveOwn=%d rev=%d", n4d.ActiveOwn, n4d.RevenueFor(n4d.BaseSize))
	}
	// Partly filled flipped covenant whose ceil BaseSize still equals BaseDen
	// must NOT be treated as Whole (would pass -amount 0 -min-fill 4000).
	n4e := norm(mkOffer(FamCovenant, SideAsk, tQuote, tBase, 4000, 100, withMinLot(10)), tBase, tQuote)
	ApplyStatuses([]*NormOrder{n4e}, map[string]*seqobv1.OrderStatus{
		n4e.ID(): {Status: seqobv1.OfferStatus_OFFER_STATUS_PARTIAL, ActiveAmount: 3990},
	})
	if n4e.Whole(100) {
		t.Fatal("partial flipped covenant with ActiveOwn 3990 < 4000 must not report Whole(100)")
	}
	args4e, _, _, err := covExecutor().legCommand(n4e, 100)
	if err != nil {
		t.Fatalf("legCommand(n4e, 100): %v", err)
	}
	if _, f4e := argsMap(t, args4e); f4e["-amount"] != "3990" || f4e["-exact-fill"] != "3990" || f4e["-max-pay"] != "100" {
		t.Fatalf("n4e legCommand args = %v, want -amount=3990 -exact-fill=3990 -max-pay=100", f4e)
	}

	// Exact canonical payment snap: 10 A / 30 B, min_lot 1 A, active 2 A -> BaseSize=6 B, MinLot=3 B.
	// Opposing ask of 5 B must snap to 3 B (1 A fill at exact cost 3 B, -max-pay 3, zero leftover B).
	n5 := norm(mkOffer(FamCovenant, SideAsk, tQuote, tBase, 10, 30, withMinLot(1)), tBase, tQuote)
	ApplyStatuses([]*NormOrder{n5}, map[string]*seqobv1.OrderStatus{
		n5.ID(): {Status: seqobv1.OfferStatus_OFFER_STATUS_PARTIAL, ActiveAmount: 2},
	})
	ask5 := norm(mkOffer(FamSameChain, SideAsk, tBase, tQuote, 5, 10), tBase, tQuote)
	if take, why := ClampOverlap(n5, ask5); take != 3 || why != "" {
		t.Fatalf("ClampOverlap(10A/30B active=2A minLot=1A, ask=5B) = (%d, %q), want (3, \"\")", take, why)
	}
	args5, _, _, err := covExecutor().legCommand(n5, 3)
	if err != nil {
		t.Fatalf("legCommand(n5, 3): %v", err)
	}
	if _, f5 := argsMap(t, args5); f5["-amount"] != "1" || f5["-max-pay"] != "3" {
		t.Fatalf("n5 legCommand args = %v, want -amount=1 -max-pay=3", f5)
	}
}
