package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/subgates"
)

func submarineSnapshot(depth uint32) subgates.FinalitySnapshot {
	return subgates.FinalitySnapshot{
		PoSFinal: true, AnchorStatus: "standing", ChainOperational: true,
		RawHeaderAnchorHeight: 100, TxAnchorHeight: 100,
		BTCTip: 99 + depth, SeqTip: 5000,
	}
}

func TestSubmarineEntryFinality(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*subgates.FinalitySnapshot)
		want   error
	}{
		{"safe", func(*subgates.FinalitySnapshot) {}, nil},
		{"pending", func(s *subgates.FinalitySnapshot) { s.PoSFinal = false }, subgates.ErrNotPoSFinal},
		{"anchor", func(s *subgates.FinalitySnapshot) { s.AnchorStatus = "ok" }, subgates.ErrAnchorNotStanding},
		{"conflict", func(s *subgates.FinalitySnapshot) { s.UnresolvedConflict = true }, subgates.ErrUnresolvedConflict},
		{"stalled", func(s *subgates.FinalitySnapshot) { s.ChainOperational = false }, subgates.ErrChainInoperative},
		{"header behind", func(s *subgates.FinalitySnapshot) { s.RawHeaderAnchorHeight-- }, subgates.ErrRawHeaderBehind},
		{"tip behind", func(s *subgates.FinalitySnapshot) { s.BTCTip = 99 }, subgates.ErrBTCTipBehind},
		{"shallow", func(s *subgates.FinalitySnapshot) { s.BTCTip-- }, subgates.ErrAnchorTooShallow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := SubmarineLegInput{
				Family: FamSubmarine, Side: SideAsk, Snapshot: submarineSnapshot(3),
				AnchorLockHeight: 100, IncomingExpiry: 156,
			}
			tc.change(&in.Snapshot)
			if tc.want != nil {
				in.IncomingExpiry = 0 // Finality must be checked first.
			}
			if err := CheckSubmarineEntryGate(in); err != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSubmarineEntryClocks(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		family                      Family
		side                        Side
		lock, expiry, refund, delta uint32
		want                        error
	}{
		{"reverse BTC short", FamSubmarine, SideAsk, 100, 155, 0, 0, subgates.ErrIncomingTooShort},
		{"reverse BTC exact", FamSubmarine, SideAsk, 100, 156, 0, 0, nil},
		{"normal BTC short", FamSubmarine, SideBid, 100, 0, 259, 0, subgates.ErrRefundTooEarly},
		{"normal BTC exact", FamSubmarine, SideBid, 100, 0, 260, 0, nil},
		{"normal BTC overflow", FamSubmarine, SideBid, ^uint32(0), 0, 260, 0, subgates.ErrHeightOverflow},
		{"route exact", FamSubmarine, SideBid, 100, 0, 260, 144, nil},
		{"route too long", FamSubmarine, SideBid, 100, 0, 260, 145, subgates.ErrRefundTooEarly},
		{"reverse Seq short", FamSubAsset, SideBid, 4900, 5259, 0, 0, subgates.ErrIncomingTooShort},
		{"reverse Seq exact", FamSubAsset, SideBid, 4900, 5260, 0, 0, nil},
		{"normal Seq short", FamSubAsset, SideAsk, 4900, 0, 6559, 0, subgates.ErrRefundTooEarly},
		{"normal Seq exact", FamSubAsset, SideAsk, 4900, 0, 6560, 0, nil},
		{"normal Seq timestamp", FamSubAsset, SideAsk, 4900, 0, 500000000, 0, subgates.ErrRefundLockDomain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := SubmarineLegInput{
				Family: tc.family, Side: tc.side, Snapshot: submarineSnapshot(5),
				AnchorLockHeight: tc.lock, IncomingExpiry: tc.expiry,
				RefundHeight: tc.refund, RouteCLTVDelta: tc.delta,
			}
			if err := CheckSubmarineEntryGate(in); err != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSubmarineEntryParamDepth(t *testing.T) {
	in := SubmarineLegInput{
		Family: FamSubmarine, Side: SideAsk, Snapshot: submarineSnapshot(5),
		AnchorLockHeight: 100, IncomingExpiry: 200, Params: subgates.DefaultParams(),
	}
	in.Params.DAnchor = 6
	if err := CheckSubmarineEntryGate(in); err != subgates.ErrAnchorTooShallow {
		t.Errorf("configured depth 6: %v", err)
	}
	in.Params.DAnchor = 0
	in.Snapshot = submarineSnapshot(2) // Invalid depth must take precedence over a shallow anchor.
	for _, tc := range []struct {
		name                 string
		family               Family
		side                 Side
		lock, expiry, refund uint32
	}{
		{"submarine ask", FamSubmarine, SideAsk, 100, 200, 0},
		{"submarine bid", FamSubmarine, SideBid, 100, 0, 260},
		{"subasset ask", FamSubAsset, SideAsk, 4900, 0, 6560},
		{"subasset bid", FamSubAsset, SideBid, 4900, 5260, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leg := in
			leg.Family, leg.Side = tc.family, tc.side
			leg.AnchorLockHeight, leg.IncomingExpiry, leg.RefundHeight = tc.lock, tc.expiry, tc.refund
			if err := CheckSubmarineEntryGate(leg); err != subgates.ErrZeroAnchorDepth {
				t.Errorf("missing depth: got %v, want %v", err, subgates.ErrZeroAnchorDepth)
			}
		})
	}
}

func TestSubmarineEntryStaleRefundWithZeroDelta(t *testing.T) {
	in := SubmarineLegInput{
		Family: FamSubmarine, Side: SideBid, Snapshot: submarineSnapshot(5),
		AnchorLockHeight: 100, RefundHeight: 260, RouteCLTVDelta: 0,
	}
	in.Snapshot.BTCTip = in.RefundHeight + 1
	if err := CheckSubmarineEntryGate(in); err != subgates.ErrRefundTooEarly {
		t.Fatalf("refund below tip: %v", err)
	}
}

func TestSubmarineEntryOverrides(t *testing.T) {
	in := SubmarineLegInput{
		Family: FamSubmarine, Side: SideBid, Snapshot: submarineSnapshot(5),
		AnchorLockHeight: 100, RefundHeight: 276, RouteCLTVDelta: 144,
		MinAnchorDepth: 6, Params: subgates.DefaultParams(),
	}
	if err := CheckSubmarineEntryGate(in); err != subgates.ErrAnchorTooShallow {
		t.Fatalf("depth override: %v", err)
	}
	in.MinAnchorDepth = 5
	// At tip 120 the default route margin fits exactly, above the refund floor.
	in.Snapshot.BTCTip = 120
	if err := CheckSubmarineEntryGate(in); err != nil {
		t.Fatalf("default route margin: %v", err)
	}
	in.Params.BTCClaim++
	if err := CheckSubmarineEntryGate(in); err != subgates.ErrRefundTooEarly {
		t.Fatalf("route margin override: %v", err)
	}
	in.RefundHeight++
	if err := CheckSubmarineEntryGate(in); err != nil {
		t.Fatal(err)
	}
}

func TestDecideReverseSettlement(t *testing.T) {
	for _, tc := range []struct {
		name   string
		family Family
		side   Side
		expiry uint32
	}{
		{"BTC", FamSubmarine, SideAsk, 113}, // tip 100, 12 settle + 2 blocks to wait
		{"Seq", FamSubAsset, SideBid, 5089}, // tip 5000, 60 settle + 30 warning
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := func(s subgates.FinalitySnapshot, expiry uint32, want SettlementDecision) {
				t.Helper()
				got := DecideReverseSettlement(tc.family, tc.side, s, expiry, subgates.Params{})
				if got != want {
					t.Fatalf("snapshot %+v expiry %d: got %d, want %d", s, expiry, got, want)
				}
			}
			check(submarineSnapshot(3), tc.expiry+100, SettlementFull)
			strict := subgates.DefaultParams()
			strict.DAnchor = 4
			if got := DecideReverseSettlement(tc.family, tc.side, submarineSnapshot(3), tc.expiry+100, strict); got != SettlementDefer {
				t.Fatalf("settled below configured depth: %d", got)
			}
			s := submarineSnapshot(1)
			check(s, tc.expiry, SettlementLate)
			check(s, tc.expiry+1, SettlementDefer)
			check(s, 99, SettlementDefer)
			s.PoSFinal = false
			check(s, tc.expiry, SettlementDefer)
			s.PoSFinal = true
			s.UnresolvedConflict = true
			check(s, tc.expiry, SettlementDefer)
		})
	}
}

func TestSubmarineUnsupportedDirection(t *testing.T) {
	for _, tc := range []struct {
		family Family
		side   Side
	}{
		{FamSubmarine, SideBid}, {FamSubAsset, SideAsk}, {FamCross, SideAsk}, {FamSubmarine, Side(42)},
	} {
		if got := DecideReverseSettlement(tc.family, tc.side, submarineSnapshot(3), 6000, subgates.Params{}); got != SettlementDefer {
			t.Errorf("settled family %d side %d", tc.family, tc.side)
		}
	}
}

func TestCanClaimReverse(t *testing.T) {
	for _, tc := range []struct {
		btc    bool
		refund uint32
		want   bool
	}{
		{true, 102, false}, {true, 103, true},
		{false, 129, false}, {false, 130, true}, {false, 500000000, false},
	} {
		if got := CanClaimReverse(tc.btc, 100, tc.refund); got != tc.want {
			t.Errorf("BTC %t refund %d: got %t, want %t", tc.btc, tc.refund, got, tc.want)
		}
	}
}

func TestCrossingPreflightRejectsUnsafeSubmarineSecondLeg(t *testing.T) {
	dir := t.TempDir()
	bin, log := fakeCLI(t, dir)
	ex := &Executor{Logf: noLog, Caps: Caps{
		SeqobCli: bin, StateDir: dir, LegTimeout: 10 * time.Second,
		Finality: func() (subgates.FinalitySnapshot, error) {
			return submarineSnapshot(2), nil
		},
	}}
	ask := norm(mkOffer(FamCross, SideAsk, tBase, "BTC", 100, 4000), tBase, "BTC")
	bid := norm(mkOffer(FamSubmarine, SideBid, tBase, "BTC", 100, 4100), tBase, "BTC")
	plan := &CrossPlan{Ask: ask, Bid: bid, First: ask, Second: bid, Take: 100, Cost: 4000, Revenue: 4100}
	ledger := NewLedger(0, nil)
	if err := ledger.Reserve(plan); err != nil {
		t.Fatal(err)
	}
	journal, _, err := OpenJournal(filepath.Join(dir, "journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	var messages strings.Builder
	logf := func(format string, args ...interface{}) { fmt.Fprintf(&messages, format, args...) }
	if executeCrossing(tBase+"/BTC", plan, ex, ledger, journal, logf, nil) {
		t.Fatal("unsafe crossing settled")
	}
	if !strings.Contains(messages.String(), "preflight: "+subgates.ErrAnchorTooShallow.Error()) {
		t.Errorf("expected preflight rejection, got %s", messages.String())
	}
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Fatalf("expected no driver calls, log stat: %v", err)
	}
}

func TestRunLegSubmarineFinality(t *testing.T) {
	unavailable := errors.New("snapshot unavailable")
	provider := func(depth uint32, err error) FinalityProvider {
		return func() (subgates.FinalitySnapshot, error) {
			return submarineSnapshot(depth), err
		}
	}
	var defaults subgates.Params
	strict := subgates.DefaultParams()
	strict.DAnchor = 4
	invalid := subgates.DefaultParams()
	invalid.DAnchor = 0
	for _, tc := range []struct {
		name     string
		family   Family
		side     Side
		quote    string
		provider FinalityProvider
		params   subgates.Params
		wantErr  error
	}{
		{"provider error", FamSubmarine, SideAsk, "BTC", provider(3, unavailable), defaults, unavailable},
		{"unsafe", FamSubAsset, SideBid, tQuote, func() (subgates.FinalitySnapshot, error) {
			return subgates.FinalitySnapshot{}, nil
		}, defaults, subgates.ErrNotPoSFinal},
		{"shallow", FamSubmarine, SideBid, "BTC", provider(2, nil), defaults, subgates.ErrAnchorTooShallow},
		{"custom depth", FamSubAsset, SideAsk, tQuote, provider(3, nil), strict, subgates.ErrAnchorTooShallow},
		{"invalid depth", FamSubmarine, SideAsk, "BTC", provider(3, nil), invalid, subgates.ErrZeroAnchorDepth},
		{"safe", FamSubmarine, SideAsk, "BTC", provider(3, nil), defaults, nil},
		{"disabled", FamSubAsset, SideBid, tQuote, nil, strict, nil},
		{"other family", FamCross, SideAsk, "BTC", provider(3, unavailable), strict, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bin, log := fakeCLI(t, dir)
			e := &Executor{Logf: noLog, Caps: Caps{
				SeqobCli: bin, StateDir: dir, LegTimeout: 10 * time.Second,
				SubmarineParams: tc.params,
			}}
			calls := 0
			if tc.provider != nil {
				e.Caps.Finality = func() (subgates.FinalitySnapshot, error) {
					calls++
					return tc.provider()
				}
			}
			n := norm(mkOffer(tc.family, tc.side, tBase, tc.quote, 100, 4000), tBase, tc.quote)
			r := e.RunLeg(n, 100)
			wantCalls := 0
			if tc.provider != nil && tc.family != FamCross {
				wantCalls = 1
			}
			if calls != wantCalls {
				t.Fatalf("provider calls %d, want %d", calls, wantCalls)
			}
			_, err := os.Stat(log)
			if tc.wantErr != nil {
				if !os.IsNotExist(err) || r.Settled || !strings.Contains(r.Err, tc.wantErr.Error()) || r.StateFile != "" || r.Resume != "" {
					t.Fatalf("want rejection %v before launch, got %+v, log stat: %v", tc.wantErr, r, err)
				}
			} else if err != nil || !r.Settled || r.Err != "" {
				t.Fatalf("want settled leg, got %+v, log stat: %v", r, err)
			}
		})
	}
}
