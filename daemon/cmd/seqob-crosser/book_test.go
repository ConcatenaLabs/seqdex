package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"google.golang.org/protobuf/encoding/protojson"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
)

func TestBuildUnionSkipsKnownUnsupportedFamiliesSilently(t *testing.T) {
	variants := []struct {
		name       string
		settlement func(*seqobv1.Offer)
	}{
		{
			name: "simplicity_covenant",
			settlement: func(o *seqobv1.Offer) {
				o.Settlement = &seqobv1.Offer_SimplicityCovenant{SimplicityCovenant: &seqobv1.SimplicityCovenantTerms{}}
			},
		},
		{
			name: "resting_leaf",
			settlement: func(o *seqobv1.Offer) {
				o.Settlement = &seqobv1.Offer_RestingLeaf{RestingLeaf: &seqobv1.RestingLeafTerms{}}
			},
		},
		{
			name: "pool",
			settlement: func(o *seqobv1.Offer) {
				o.Settlement = &seqobv1.Offer_Pool{Pool: &seqobv1.PoolTerms{}}
			},
		},
		{
			name: "round_order",
			settlement: func(o *seqobv1.Offer) {
				o.Settlement = &seqobv1.Offer_RoundOrder{RoundOrder: &seqobv1.RoundOrderTerms{}}
			},
		},
		{
			name: "restricted",
			settlement: func(o *seqobv1.Offer) {
				o.Settlement = &seqobv1.Offer_Restricted{Restricted: &seqobv1.RestrictedTerms{}}
			},
		},
		{
			name: "gated_order",
			settlement: func(o *seqobv1.Offer) {
				o.Settlement = &seqobv1.Offer_GatedOrder{GatedOrder: &seqobv1.GatedOrderTerms{}}
			},
		},
	}

	now := time.Now()
	tracker := newUnknownFamilyTracker(16, time.Minute, 10*time.Minute)
	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			o := mkOffer(FamUnknown, SideAsk, tBase, tQuote, 100, 50)
			tc.settlement(o)
			signOffer(o)

			if n, why := Normalize(o, "http://relay.test", tBase, tQuote); n != nil || why != "unsupported settlement family" {
				t.Fatalf("Normalize(%s) = (%v, %q), want (nil, unsupported settlement family)", tc.name, n, why)
			}

			var logs []string
			logf := func(f string, a ...interface{}) { logs = append(logs, fmt.Sprintf(f, a...)) }
			union := buildUnion(map[string][]*seqobv1.Offer{"http://relay.test": {o}}, tBase, tQuote, now, time.Minute, logf, tracker)
			if len(union) != 0 {
				t.Fatalf("expected empty union, got %d", len(union))
			}
			if len(logs) != 0 {
				t.Fatalf("expected zero logs for %s, got %v", tc.name, logs)
			}
		})
	}
}

func TestUnknownFamilyTrackerLogsOnceCountsSurvivesOutageAndExpires(t *testing.T) {
	now := time.Now()
	o := signOffer(mkOffer(FamUnknown, SideAsk, tBase, tQuote, 100, 50))
	rawTwoRelays := map[string][]*seqobv1.Offer{
		"http://relay-a.test": {o},
		"http://relay-b.test": {o},
	}

	var logs []string
	logf := func(f string, a ...interface{}) { logs = append(logs, fmt.Sprintf(f, a...)) }
	tracker := newUnknownFamilyTracker(4, 5*time.Minute, 10*time.Minute)

	// Pass 1: same unknown offer on two relays logs only once and uses one slot.
	buildUnion(rawTwoRelays, tBase, tQuote, now, time.Minute, logf, tracker)
	if len(logs) != 1 || !strings.Contains(logs[0], "unknown settlement family") {
		t.Fatalf("pass 1 logs = %v, want 1 unknown-family drop line", logs)
	}
	if tracker.totalTracked != 1 || tracker.suppressed != 0 {
		t.Fatalf("pass 1 tracked=%d suppressed=%d, want 1 and 0", tracker.totalTracked, tracker.suppressed)
	}
	tracker.maybeLogSummary(now, logf)
	if len(logs) != 1 {
		t.Fatalf("unexpected summary before repeats: %v", logs)
	}

	// Transient relay outage (empty fetch for 2m < 10m TTL) must not reset dedup.
	buildUnion(map[string][]*seqobv1.Offer{}, tBase, tQuote, now.Add(2*time.Minute), time.Minute, logf, tracker)
	tracker.pruneExpired(now.Add(2 * time.Minute))
	buildUnion(rawTwoRelays, tBase, tQuote, now.Add(3*time.Minute), time.Minute, logf, tracker)
	if len(logs) != 1 {
		t.Fatalf("relay recovery within TTL re-logged offer: %v", logs)
	}

	// Quiet-period check: first repeat started the 5m summary window at +3m, so +4m must not log yet.
	buildUnion(rawTwoRelays, tBase, tQuote, now.Add(4*time.Minute), time.Minute, logf, tracker)
	tracker.maybeLogSummary(now.Add(4*time.Minute), logf)
	if len(logs) != 1 {
		t.Fatalf("summary fired before interval elapsed: %v", logs)
	}

	// Once 5m elapses from the first repeat (+3m -> +8m), emit summary once.
	tracker.maybeLogSummary(now.Add(8*time.Minute), logf)
	if len(logs) != 2 || !strings.Contains(logs[1], "1 active offer(s), 2 repeat drop(s) suppressed") {
		t.Fatalf("summary logs = %v", logs)
	}

	// After a long quiet period (+20m), a new repeat starts a fresh summary window instead of logging immediately.
	// First verify TTL expiry (+14m since +4m = 10m) prunes the vanished offer.
	tracker.pruneExpired(now.Add(14 * time.Minute))
	if tracker.totalTracked != 0 {
		t.Fatalf("totalTracked = %d after TTL expiry, want 0", tracker.totalTracked)
	}

	// Reappearance after TTL expiry logs once again.
	buildUnion(rawTwoRelays, tBase, tQuote, now.Add(15*time.Minute), time.Minute, logf, tracker)
	if len(logs) != 3 {
		t.Fatalf("reappearance after TTL logs = %v, want 3 lines total", logs)
	}
	// Repeat at +16m starts a fresh 5m window; immediate check at +16m must stay quiet.
	buildUnion(rawTwoRelays, tBase, tQuote, now.Add(16*time.Minute), time.Minute, logf, tracker)
	tracker.maybeLogSummary(now.Add(16*time.Minute), logf)
	if len(logs) != 3 {
		t.Fatalf("fresh summary window fired immediately after quiet period: %v", logs)
	}
	tracker.maybeLogSummary(now.Add(21*time.Minute), logf)
	if len(logs) != 4 || !strings.Contains(logs[3], "1 active offer(s), 1 repeat drop(s) suppressed") {
		t.Fatalf("second summary logs = %v", logs)
	}
}

func TestUnknownFamilyTrackerCapTurnoverAndOverflowAccounting(t *testing.T) {
	now := time.Now()
	tracker := newUnknownFamilyTracker(2, time.Minute, 10*time.Minute)
	var logs []string
	logf := func(f string, a ...interface{}) { logs = append(logs, fmt.Sprintf(f, a...)) }

	o1 := signOffer(mkOffer(FamUnknown, SideAsk, tBase, tQuote, 100, 50))
	o2 := signOffer(mkOffer(FamUnknown, SideAsk, tBase, tQuote, 100, 50))
	o3 := signOffer(mkOffer(FamUnknown, SideAsk, tBase, tQuote, 100, 50))
	buildUnion(map[string][]*seqobv1.Offer{"http://relay.test": {o1, o2, o3}}, tBase, tQuote, now, time.Minute, logf, tracker)
	if len(logs) != 2 {
		t.Fatalf("cap=2 should log at most 2 distinct offers, got %d: %v", len(logs), logs)
	}
	if tracker.totalTracked != 2 || tracker.suppressed != 0 || tracker.overflow != 1 {
		t.Fatalf("tracked=%d suppressed=%d overflow=%d, want 2/0/1", tracker.totalTracked, tracker.suppressed, tracker.overflow)
	}
	tracker.maybeLogSummary(now.Add(time.Minute), logf)
	if len(logs) != 3 || !strings.Contains(logs[2], "1 untracked drop(s) over cap") {
		t.Fatalf("overflow summary logs = %v", logs)
	}

	// Once o1 and o2 expire, a new offer o3 succeeds on the same poll via opportunistic sweep.
	o3Fresh := signOffer(mkOffer(FamUnknown, SideAsk, tBase, tQuote, 100, 50, withExpiry(uint64(now.Add(2*time.Hour).Unix()))))
	buildUnion(map[string][]*seqobv1.Offer{"http://relay.test": {o3Fresh}}, tBase, tQuote, now.Add(11*time.Minute), time.Minute, logf, tracker)
	if len(logs) != 4 || tracker.totalTracked != 1 {
		t.Fatalf("post-TTL turnover logs=%v tracked=%d, want 4 logs and 1 tracked", logs, tracker.totalTracked)
	}

	// Inactive pair survives until TTL, then expires cleanly via pruneExpired.
	tracker.pruneExpired(now.Add(15 * time.Minute))
	if tracker.totalTracked != 1 {
		t.Fatalf("entry pruned before TTL: tracked=%d", tracker.totalTracked)
	}
	tracker.pruneExpired(now.Add(22 * time.Minute))
	if tracker.totalTracked != 0 || len(tracker.byPair) != 0 {
		t.Fatalf("pruneExpired left tracked=%d pairs=%d", tracker.totalTracked, len(tracker.byPair))
	}
}

func TestBuildUnionUnknownCopyDoesNotMaskExecutableOfferOnLaterRelay(t *testing.T) {
	now := time.Now()
	k, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	unknownCopy := mkOffer(FamUnknown, SideAsk, tBase, tQuote, 100, 50)
	unknownCopy.OfferId = "shared-id"
	unknownCopy.MakerPubkey = ""
	if err := offer.SignOffer(unknownCopy, k); err != nil {
		t.Fatal(err)
	}
	execCopy := mkOffer(FamPureLN, SideAsk, tBase, tQuote, 100, 50)
	execCopy.OfferId = "shared-id"
	execCopy.MakerPubkey = ""
	if err := offer.SignOffer(execCopy, k); err != nil {
		t.Fatal(err)
	}

	var logs []string
	logf := func(f string, a ...interface{}) { logs = append(logs, fmt.Sprintf(f, a...)) }
	tracker := newUnknownFamilyTracker(8, time.Minute, 10*time.Minute)
	union := buildUnion(map[string][]*seqobv1.Offer{
		"http://relay-a.test": {unknownCopy},
		"http://relay-b.test": {execCopy},
	}, tBase, tQuote, now, time.Minute, logf, tracker)
	if len(union) != 1 || union[0].Family != FamPureLN {
		t.Fatalf("expected executable copy from relay-b in union, got %+v", union)
	}
}

func TestShouldLogDetectionOnlyOnSkipCategoryChangeOrCross(t *testing.T) {
	st := &pairState{}
	noCross := Detection{Skip: "no cross (best bid < best ask)"}
	noBid1 := Detection{Skip: "no executable bid side (inexecutable: 1)"}
	noBid3 := Detection{Skip: "no executable bid side (inexecutable: 3)"}
	unprof1 := Detection{Skip: "unprofitable: net -10 < floor 5"}
	unprof2 := Detection{Skip: "unprofitable: net -42 < floor 5"}
	cross := Detection{Plan: &CrossPlan{}}

	if !shouldLogDetection(st, noCross, false) {
		t.Fatal("first no-cross state should log")
	}
	if shouldLogDetection(st, noCross, false) {
		t.Fatal("unchanged no-cross state should be suppressed")
	}
	if !shouldLogDetection(st, noCross, true) {
		t.Fatal("logNoCross=true should always log")
	}
	if !shouldLogDetection(st, noBid1, false) {
		t.Fatal("transition to different skip category should log")
	}
	if shouldLogDetection(st, noBid3, false) {
		t.Fatal("volatile inexecutable count within same skip category should be suppressed")
	}
	if !shouldLogDetection(st, unprof1, false) {
		t.Fatal("transition to unprofitable should log")
	}
	if shouldLogDetection(st, unprof2, false) {
		t.Fatal("volatile spread numbers within unprofitable should be suppressed")
	}
	if !shouldLogDetection(st, cross, false) {
		t.Fatal("cross plan should always log")
	}
	if !shouldLogDetection(st, cross, false) {
		t.Fatal("subsequent cross plan should always log")
	}
	if !shouldLogDetection(st, noCross, false) {
		t.Fatal("return to no-cross after a cross should log once")
	}
	if shouldLogDetection(st, noCross, false) {
		t.Fatal("repeat no-cross after return should be suppressed")
	}
}

func TestPruneIdlePairStatesPreservesBackoffAndFailureStreak(t *testing.T) {
	now := time.Now()
	states := map[string]*pairState{
		"active/pair":   {lastSkip: "no cross"},
		"idle/removed":  {lastSkip: "no cross"},
		"inflight/pair": {inFlight: true},
		"backoff/pair":  {failStreak: 2, backoffUntil: now.Add(time.Minute)},
		"streak/pair":   {failStreak: 3, backoffUntil: now.Add(-time.Minute)},
	}
	pruneIdlePairStates(states, map[string]struct{}{"active/pair": {}}, now)

	if _, ok := states["idle/removed"]; ok {
		t.Fatal("idle removed pair should be pruned")
	}
	for _, keep := range []string{"active/pair", "inflight/pair", "backoff/pair", "streak/pair"} {
		if _, ok := states[keep]; !ok {
			t.Fatalf("pair %q should be preserved", keep)
		}
	}
}

func TestDiscoverPairsDeterministicAcrossRelayOrdering(t *testing.T) {
	serveMarkets := func(pairs [][2]string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ml := &seqobv1.MarketList{}
			for _, p := range pairs {
				ml.Markets = append(ml.Markets, &seqobv1.Market{
					Pair: &seqobv1.AssetPair{BaseAsset: p[0], QuoteAsset: p[1]},
				})
			}
			b, err := protojson.Marshal(ml)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_, _ = w.Write(b)
		}))
	}

	s1 := serveMarkets([][2]string{
		{"zzzz", "aaaa"},
		{"aaaa", "zzzz"},
		{offer.BTCSentinel, "bbbb"},
		{"cccc", offer.BTCSentinel},
	})
	defer s1.Close()

	s2 := serveMarkets([][2]string{
		{"cccc", offer.BTCSentinel},
		{"bbbb", offer.BTCSentinel},
		{"aaaa", "zzzz"},
		{"zzzz", "aaaa"},
	})
	defer s2.Close()

	got1 := DiscoverPairs([]string{s1.URL}, func(string, ...interface{}) {})
	got2 := DiscoverPairs([]string{s2.URL}, func(string, ...interface{}) {})
	want := [][2]string{
		{"aaaa", "zzzz"},
		{"bbbb", offer.BTCSentinel},
		{"cccc", offer.BTCSentinel},
	}
	if len(got1) != len(want) || len(got2) != len(want) {
		t.Fatalf("got1=%v got2=%v want=%v", got1, got2, want)
	}
	for i := range want {
		if got1[i] != want[i] || got2[i] != want[i] {
			t.Fatalf("index %d: got1=%v got2=%v want=%v", i, got1, got2, want)
		}
	}
}

func TestJournalStrandedForMatchesOppositeOrientation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.json")
	j, _, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Begin("zzzz/aaaa", &ExecRecord{Pair: "zzzz/aaaa", StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	// Reopen to promote in-flight record into Stranded.
	j2, stranded, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(stranded) != 1 {
		t.Fatalf("expected 1 stranded record, got %d", len(stranded))
	}
	if !j2.StrandedFor("aaaa/zzzz") || !j2.StrandedFor("zzzz/aaaa") {
		t.Fatal("StrandedFor should match both orientations of the stranded pair")
	}
	if j2.StrandedFor("aaaa/bbbb") {
		t.Fatal("StrandedFor matched unrelated pair")
	}
}

func TestCanonicalPairKeyAndReverseListedCrossDetection(t *testing.T) {
	if got := canonicalPairKey(offer.BTCSentinel + "/assetA"); got != "assetA/"+offer.BTCSentinel {
		t.Fatalf("BTC-base canonical key = %q", got)
	}
	if got := canonicalPairKey("assetA/" + offer.BTCSentinel); got != "assetA/"+offer.BTCSentinel {
		t.Fatalf("BTC-quote canonical key = %q", got)
	}
	if got := canonicalPairKey("malformed"); got != "malformed" {
		t.Fatalf("malformed canonical key = %q", got)
	}

	// Relay only advertises and serves orders on the reverse orientation zzzz/aaaa.
	askRev := signOffer(mkOffer(FamPureLN, SideAsk, "zzzz", "aaaa", 100, 45)) // sells 100 zzzz for 45 aaaa -> canonical BID for 45 aaaa paying 100 zzzz
	bidRev := signOffer(mkOffer(FamPureLN, SideBid, "zzzz", "aaaa", 100, 50)) // buys 100 zzzz for 50 aaaa -> canonical ASK for 50 aaaa wanting 100 zzzz
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/markets":
			b, _ := protojson.Marshal(&seqobv1.MarketList{
				Markets: []*seqobv1.Market{{Pair: &seqobv1.AssetPair{BaseAsset: "zzzz", QuoteAsset: "aaaa"}}},
			})
			_, _ = w.Write(b)
		case "/v1/market/zzzz/aaaa/orderbook":
			b, _ := protojson.Marshal(&seqobv1.PublicBook{Offers: []*seqobv1.Offer{askRev, bidRev}})
			_, _ = w.Write(b)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	pairs := DiscoverPairs([]string{srv.URL}, func(string, ...interface{}) {})
	if len(pairs) != 1 || pairs[0] != [2]string{"aaaa", "zzzz"} {
		t.Fatalf("discovered pairs = %v, want [[aaaa zzzz]]", pairs)
	}
	raw, statuses := FetchPairOffers([]string{srv.URL}, pairs[0][0], pairs[0][1], func(string, ...interface{}) {})
	union := ApplyStatuses(BuildUnion(raw, pairs[0][0], pairs[0][1], time.Now(), time.Minute, func(string, ...interface{}) {}), statuses)
	d := Detect(union, execAll, gateOff())
	if d.Plan == nil {
		t.Fatalf("expected cross on canonical orientation from reverse-listed market, got skip=%q", d.Skip)
	}
}
