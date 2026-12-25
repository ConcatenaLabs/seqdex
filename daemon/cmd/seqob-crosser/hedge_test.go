package main

import (
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
)

func TestSpendableIn(t *testing.T) {
	j := []byte(`{"channels":[
	 {"state":"CHANNELD_NORMAL","channel_asset":"aa11","spendable_msat":"5000000msat"},
	 {"state":"CHANNELD_NORMAL","channel_asset":"aa11","spendable_msat":2000000},
	 {"state":"CHANNELD_AWAITING_LOCKIN","channel_asset":"aa11","spendable_msat":9000000},
	 {"state":"CHANNELD_NORMAL","channel_asset":"bb22","spendable_msat":7000000},
	 {"state":"CHANNELD_NORMAL","spendable_msat":3000000}]}`)
	if got, _ := spendableIn(j, "aa11"); got != 7000 {
		t.Fatalf("an asset's usable channels only: %d", got)
	}
	if got, _ := spendableIn(j, ""); got != 3000 {
		t.Fatalf("bitcoin: the channels with no asset: %d", got)
	}
}

func TestPriceWithin(t *testing.T) {
	failedAsk := norm(mkOffer(FamCovenant, SideAsk, tBase, tQuote, 1000, 2000), tBase, tQuote) // 2.0
	near := norm(mkOffer(FamPureLN, SideAsk, tBase, tQuote, 1000, 2050), tBase, tQuote)        // +2.5%
	far := norm(mkOffer(FamPureLN, SideAsk, tBase, tQuote, 1000, 2200), tBase, tQuote)         // +10%
	if !priceWithin(near, failedAsk, 300) || priceWithin(far, failedAsk, 300) {
		t.Fatal("a buy pays at most 300 bps more")
	}
	failedBid := norm(mkOffer(FamCovenant, SideBid, tBase, tQuote, 1000, 2000), tBase, tQuote)
	lower := norm(mkOffer(FamPureLN, SideBid, tBase, tQuote, 1000, 1960), tBase, tQuote) // -2%
	much := norm(mkOffer(FamPureLN, SideBid, tBase, tQuote, 1000, 1800), tBase, tQuote)  // -10%
	if !priceWithin(lower, failedBid, 300) || priceWithin(much, failedBid, 300) {
		t.Fatal("a sell gets at most 300 bps less")
	}
}

// A failed second leg (an ask the crosser was buying from) is completed with the
// next-best asks within the bound: the first fails its preflight, the next runs
// and fails, two more fill it (the last sliced to what is left), and an ask
// outside the bound and the bids are never touched.
func TestCompleteLeg(t *testing.T) {
	failed := norm(mkOffer(FamCovenant, SideAsk, tBase, tQuote, 1000, 2000), tBase, tQuote)
	spent := norm(mkOffer(FamCovenant, SideAsk, tBase, tQuote, 600, 1200), tBase, tQuote)
	broken := norm(mkOffer(FamPureLN, SideAsk, tBase, tQuote, 600, 1205), tBase, tQuote)
	a := norm(mkOffer(FamPureLN, SideAsk, tBase, tQuote, 600, 1210), tBase, tQuote)
	b := norm(mkOffer(FamSameChain, SideAsk, tBase, tQuote, 600, 1220), tBase, tQuote)
	far := norm(mkOffer(FamPureLN, SideAsk, tBase, tQuote, 5000, 11000), tBase, tQuote)
	bid := norm(mkOffer(FamPureLN, SideBid, tBase, tQuote, 5000, 10000), tBase, tQuote)
	ran := map[string]uint64{}
	pre := func(n *NormOrder, take uint64) string {
		if n == spent {
			return "its covenant coin is spent"
		}
		return ""
	}
	run := func(n *NormOrder, take uint64) LegResult {
		ran[n.ID()] = take
		if n == broken {
			return LegResult{Err: "maker is not connected"}
		}
		return LegResult{Settled: true}
	}
	done, lines := completeLegWith([]*NormOrder{failed, spent, broken, a, b, far, bid}, failed, 1000, 300, execAll, pre, run)
	if done != 1000 {
		t.Fatalf("completed %d of 1000: %v", done, lines)
	}
	if ran[a.ID()] != 600 || ran[b.ID()] != 400 {
		t.Fatalf("the next-best asks fill it, the last sliced: %v", ran)
	}
	if _, ok := ran[failed.ID()]; ok {
		t.Fatal("the failed offer is not taken again")
	}
	if _, ok := ran[far.ID()]; ok {
		t.Fatal("an ask outside the bound is not taken")
	}
	if _, ok := ran[bid.ID()]; ok {
		t.Fatal("the other side is not taken")
	}
	all := strings.Join(lines, "\n")
	if !strings.Contains(all, "its covenant coin is spent") || !strings.Contains(all, "maker is not connected") {
		t.Fatalf("each skip and failure is said: %s", all)
	}
	// nothing within the bound: nothing taken, the drift stays booked
	if d, _ := completeLegWith([]*NormOrder{failed, far, bid}, failed, 1000, 300, execAll, pre, run); d != 0 {
		t.Fatalf("nothing within the bound: %d", d)
	}
}

// A hedge against a flipped covenant bid must never bypass SizeOne's remainder
// and canonical payment snap by resetting t = left: for 10 A / 30 B, active 2 A,
// min_lot 1 A, hedging 5 B must take 3 B (1 A fill at exact cost 3 B), leaving
// 2 B unhedged rather than falsely reporting 5 B completed.
func TestCompleteLegFlippedCovenantBoundedPartial(t *testing.T) {
	failed := norm(mkOffer(FamSameChain, SideAsk, tQuote, tBase, 10, 30), tBase, tQuote) // flipped bid 10/30
	cov := norm(mkOffer(FamCovenant, SideAsk, tQuote, tBase, 10, 30, withMinLot(1)), tBase, tQuote)
	ApplyStatuses([]*NormOrder{cov}, map[string]*seqobv1.OrderStatus{
		cov.ID(): {Status: seqobv1.OfferStatus_OFFER_STATUS_PARTIAL, ActiveAmount: 2},
	})
	var took []uint64
	run := func(_ *NormOrder, tk uint64) LegResult {
		took = append(took, tk)
		return LegResult{Settled: true}
	}
	done, _ := completeLegWith([]*NormOrder{cov}, failed, 5, 300, execAll, func(*NormOrder, uint64) string { return "" }, run)
	if done != 3 || len(took) != 1 || took[0] != 3 {
		t.Fatalf("done=%d took=%v, want done=3 took=[3]", done, took)
	}

	// Realized fill rate worse than maxBps due to dust-floor ceiling rounding must be skipped:
	// nominal 148422 A / 4098 B (~36.22 A/B), active 148 A costs 5 B -> realized 148/5 = 29.6 A/B (~18.3% worse > 300 bps).
	failed2 := norm(mkOffer(FamSameChain, SideAsk, tQuote, tBase, 148422, 4098), tBase, tQuote)
	cov2 := norm(mkOffer(FamCovenant, SideAsk, tQuote, tBase, 148422, 4098, withMinLot(148)), tBase, tQuote)
	ApplyStatuses([]*NormOrder{cov2}, map[string]*seqobv1.OrderStatus{
		cov2.ID(): {Status: seqobv1.OfferStatus_OFFER_STATUS_PARTIAL, ActiveAmount: 148},
	})
	took = nil
	done2, lines2 := completeLegWith([]*NormOrder{cov2}, failed2, 5, 300, execAll, func(*NormOrder, uint64) string { return "" }, run)
	if done2 != 0 || len(took) != 0 || !strings.Contains(strings.Join(lines2, "\n"), "realized fill rate") {
		t.Fatalf("done2=%d took=%v lines=%v, want skip on realized fill rate", done2, took, lines2)
	}

	// Dust-clamped 4 B fill (151 A, worse than 300 bps) steps down to 3 B (150 A, exact nominal rate),
	// both when targeting 4 B directly and when targeting the 6 B whole fill first.
	failed3 := norm(mkOffer(FamSameChain, SideAsk, tQuote, tBase, 1000, 20), tBase, tQuote)
	cov3 := norm(mkOffer(FamCovenant, SideAsk, tQuote, tBase, 1000, 20, withMinLot(100)), tBase, tQuote)
	ApplyStatuses([]*NormOrder{cov3}, map[string]*seqobv1.OrderStatus{
		cov3.ID(): {Status: seqobv1.OfferStatus_OFFER_STATUS_PARTIAL, ActiveAmount: 251},
	})
	took = nil
	done3, _ := completeLegWith([]*NormOrder{cov3}, failed3, 4, 300, execAll, func(*NormOrder, uint64) string { return "" }, run)
	if done3 != 3 || len(took) != 1 || took[0] != 3 {
		t.Fatalf("done3=%d took=%v, want done3=3 took=[3] (stepped down to nominal rate)", done3, took)
	}
	took = nil
	done3Whole, _ := completeLegWith([]*NormOrder{cov3}, failed3, 6, 300, execAll, func(*NormOrder, uint64) string { return "" }, run)
	if done3Whole != 3 || len(took) != 1 || took[0] != 3 {
		t.Fatalf("done3Whole=%d took=%v, want done3Whole=3 took=[3] (whole->dust-clamped->unclamped 3 B)", done3Whole, took)
	}

	// Multi-step realized-rate fallback: 6 A / 10 B, min_lot 1, target 9 B, 300 bps:
	// 5 A / 9 B and 4 A / 7 B both fail 300 bps, while 3 A / 5 B matches nominal 6/10.
	failed4 := norm(mkOffer(FamSameChain, SideAsk, tQuote, tBase, 6, 10), tBase, tQuote)
	cov4 := norm(mkOffer(FamCovenant, SideAsk, tQuote, tBase, 6, 10, withMinLot(1)), tBase, tQuote)
	took = nil
	done4, _ := completeLegWith([]*NormOrder{cov4}, failed4, 9, 300, execAll, func(*NormOrder, uint64) string { return "" }, run)
	if done4 != 5 || len(took) != 1 || took[0] != 5 {
		t.Fatalf("done4=%d took=%v, want done4=5 took=[5] (multi-step fallback to 3A/5B)", done4, took)
	}

	// Ask realized-rate jump: 2 quote per 200 base, target 150 base, 0 bps slippage:
	// CostFor(150) = 2 (rate 2/150 > 2/200), jumps straight to floor(1*200/2) = 100 base (CostFor(100) = 1).
	failedAsk := norm(mkOffer(FamSameChain, SideAsk, tBase, tQuote, 200, 2), tBase, tQuote)
	covAsk := norm(mkOffer(FamCovenant, SideAsk, tBase, tQuote, 200, 2, withMinLot(1)), tBase, tQuote)
	took = nil
	done5, _ := completeLegWith([]*NormOrder{covAsk}, failedAsk, 150, 0, execAll, func(*NormOrder, uint64) string { return "" }, run)
	if done5 != 100 || len(took) != 1 || took[0] != 100 {
		t.Fatalf("done5=%d took=%v, want done5=100 took=[100] (ask jump to exact rate)", done5, took)
	}

	// O(1) gcd exact-rate fallback beyond 32 local steps: 200 base for 202 quote,
	// min_lot 1, target 199, 0 bps slippage -> jumps to 100 base (101 quote, exact 202/200).
	failedAsk2 := norm(mkOffer(FamSameChain, SideAsk, tBase, tQuote, 200, 202), tBase, tQuote)
	covAsk2 := norm(mkOffer(FamCovenant, SideAsk, tBase, tQuote, 200, 202, withMinLot(1)), tBase, tQuote)
	took = nil
	done6, _ := completeLegWith([]*NormOrder{covAsk2}, failedAsk2, 199, 0, execAll, func(*NormOrder, uint64) string { return "" }, run)
	if done6 != 100 || len(took) != 1 || took[0] != 100 {
		t.Fatalf("done6=%d took=%v, want done6=100 took=[100] (gcd exact-rate fallback)", done6, took)
	}

	// Non-exact qualifying rate beyond 32 steps: 201 base for 203 quote, target 180, 1 bps -> 100 base (101 quote, 0.493 bps).
	failedAsk3 := norm(mkOffer(FamSameChain, SideAsk, tBase, tQuote, 201, 203), tBase, tQuote)
	covAsk3 := norm(mkOffer(FamCovenant, SideAsk, tBase, tQuote, 201, 203, withMinLot(1)), tBase, tQuote)
	took = nil
	done7, _ := completeLegWith([]*NormOrder{covAsk3}, failedAsk3, 180, 1, execAll, func(*NormOrder, uint64) string { return "" }, run)
	if done7 != 100 || len(took) != 1 || took[0] != 100 {
		t.Fatalf("done7=%d took=%v, want done7=100 took=[100] (1 bps non-exact ask fallback)", done7, took)
	}

	// Non-exact qualifying rate beyond 10000 steps (continued-fraction exact solver):
	// failed ask 100001/100010, tol 1 bps, replacement ask 400003/400000, target 180000 ->
	// 133333 base costs 133334 quote, strictly within 1 bps of 100001/100010.
	failedAsk4 := norm(mkOffer(FamSameChain, SideAsk, tBase, tQuote, 100010, 100001), tBase, tQuote)
	covAsk4 := norm(mkOffer(FamCovenant, SideAsk, tBase, tQuote, 400000, 400003, withMinLot(1)), tBase, tQuote)
	took = nil
	done8, _ := completeLegWith([]*NormOrder{covAsk4}, failedAsk4, 180000, 1, execAll, func(*NormOrder, uint64) string { return "" }, run)
	if done8 != 133333 || len(took) != 1 || took[0] != 133333 {
		t.Fatalf("done8=%d took=%v, want done8=133333 took=[133333] (exact continued-fraction ask fallback)", done8, took)
	}

	// Exhaustive cross-check of maxDenomInInterval against brute force over small rationals.
	for _, tc := range []struct {
		maxT, ln, ld, hn, hd uint64
	}{
		{50, 101, 100, 1011, 1000},
		{50, 97, 100, 99, 100},
		{100, 7, 13, 55, 100},
		{100, 203, 201, 203, 201},
		{250, 203, 201, 203, 201},
		{19, 6, 10, 61, 100},
		{9, 582, 1000, 6, 10},
	} {
		want := uint64(0)
		for cand := tc.maxT; cand >= 1; cand-- {
			// ceil(cand * ln / ld) <= floor(cand * hn / hd)
			lo := ceilMulDiv(cand, tc.ln, tc.ld)
			hi := floorMulDiv(cand, tc.hn, tc.hd)
			if lo <= hi {
				want = cand
				break
			}
		}
		got, ok := maxDenomInInterval(
			new(big.Int).SetUint64(tc.maxT),
			new(big.Int).SetUint64(tc.ln),
			new(big.Int).SetUint64(tc.ld),
			new(big.Int).SetUint64(tc.hn),
			new(big.Int).SetUint64(tc.hd),
		)
		var gotU uint64
		if ok {
			gotU = got.Uint64()
		}
		if gotU != want {
			t.Fatalf("maxDenomInInterval(%d, %d/%d, %d/%d) = (%d,%v), brute force = %d",
				tc.maxT, tc.ln, tc.ld, tc.hn, tc.hd, gotU, ok, want)
		}
	}
}

// A leg spending from the crosser's node wallet fails its preflight while that
// wallet is not loaded, and passes once it is.
func TestPreflightWalletLoaded(t *testing.T) {
	loaded := []string{"other"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Method string }
		_ = json.NewDecoder(r.Body).Decode(&q)
		switch q.Method {
		case "listwallets":
			b, _ := json.Marshal(loaded)
			fmt.Fprintf(w, `{"result":%s,"error":null}`, b)
		case "gettxout":
			fmt.Fprint(w, `{"result":{"confirmations":3},"error":null}`)
		}
	}))
	defer srv.Close()
	e := &Executor{Caps: Caps{SeqRPC: srv.URL, SeqWallet: "lsp-inventory"}}
	cov := norm(mkOffer(FamCovenant, SideAsk, tBase, tQuote, 1000, 2000), tBase, tQuote)
	if why := e.Preflight(cov, 1000); !strings.Contains(why, "lsp-inventory is not loaded") {
		t.Fatalf("an unloaded wallet fails the preflight: %q", why)
	}
	loaded = append(loaded, "lsp-inventory")
	if why := e.Preflight(cov, 1000); why != "" {
		t.Fatalf("loaded, and the coin unspent: %q", why)
	}
}
