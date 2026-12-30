package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
)

func TestSizeOneWholeAndSlices(t *testing.T) {
	small := norm(mkOffer(FamPureLN, SideAsk, tBase, tQuote, 900, 1800), tBase, tQuote)
	if got, _ := SizeOne(small, 1000); got != 900 {
		t.Fatalf("an offer smaller than the take is taken whole: got %d", got)
	}
	big := norm(mkOffer(FamSameChain, SideAsk, tBase, tQuote, 10000, 20000), tBase, tQuote)
	if got, _ := SizeOne(big, 1000); got != 1000 {
		t.Fatalf("a sliceable offer gives the take asked: got %d", got)
	}
	whole := norm(mkOffer(FamSameChain, SideAsk, tBase, tQuote, 1500, 3000, withNoPartial()), tBase, tQuote)
	if got, _ := SizeOne(whole, 1000); got != 1500 {
		t.Fatalf("a whole-only offer within twice the take is taken whole: got %d", got)
	}
	tooBig := norm(mkOffer(FamSameChain, SideAsk, tBase, tQuote, 5000, 10000, withNoPartial()), tBase, tQuote)
	if got, why := SizeOne(tooBig, 1000); got != 0 || !strings.Contains(why, "whole-take only") {
		t.Fatalf("a whole-only offer over twice the take is refused: got %d (%s)", got, why)
	}
	minFill := norm(mkOffer(FamSameChain, SideAsk, tBase, tQuote, 10000, 20000, withMinFill(1500)), tBase, tQuote)
	if got, _ := SizeOne(minFill, 1000); got != 1500 {
		t.Fatalf("min_fill raises the take: got %d", got)
	}
	minFillFar := norm(mkOffer(FamSameChain, SideAsk, tBase, tQuote, 10000, 20000, withMinFill(5000)), tBase, tQuote)
	if got, _ := SizeOne(minFillFar, 1000); got != 0 {
		t.Fatalf("min_fill over twice the take is refused: got %d", got)
	}
}

func TestSizeOneCovenantRemainder(t *testing.T) {
	cov := norm(mkOffer(FamCovenant, SideAsk, tBase, tQuote, 10000, 20000, withMinLot(400)), tBase, tQuote)
	if got, _ := SizeOne(cov, 9800); got != 10000 {
		// 9800 would leave 200 < min_lot 400, and the whole is within twice the take
		t.Fatalf("a covenant take leaves a remainder of 0 or at least min_lot: got %d", got)
	}
	bigLot := norm(mkOffer(FamCovenant, SideAsk, tBase, tQuote, 10000, 20000, withMinLot(6000)), tBase, tQuote)
	if got, why := SizeOne(bigLot, 4000); got != 0 || !strings.Contains(why, "valid remainder") {
		// min_lot raises the take to 6000, which would leave 4000 < 6000, and the whole is over twice
		t.Fatalf("no legal size near the take is refused: got %d (%s)", got, why)
	}
	if got, _ := SizeOne(cov, 300); got != 400 {
		t.Fatalf("a covenant take is at least min_lot: got %d", got)
	}
	if got, _ := SizeOne(cov, 5100); got != 5100 {
		t.Fatalf("a covenant slice leaving at least min_lot is taken as asked: got %d", got)
	}
}

func TestPickTakeBestPriceAllowedRailOwnMakerAvoided(t *testing.T) {
	cheapCov := mkOffer(FamCovenant, SideAsk, tBase, tQuote, 10000, 19000)
	lnAsk := mkOffer(FamPureLN, SideAsk, tBase, tQuote, 10000, 20000)
	worseLN := mkOffer(FamPureLN, SideAsk, tBase, tQuote, 10000, 21000)
	bid := mkOffer(FamPureLN, SideBid, tBase, tQuote, 10000, 18000)
	orders := []*NormOrder{norm(worseLN, tBase, tQuote), norm(cheapCov, tBase, tQuote), norm(lnAsk, tBase, tQuote), norm(bid, tBase, tQuote)}

	n, take, why := PickTake(orders, "buy", 1000, nil, execAll, nil)
	if n == nil || n.Offer.GetOfferId() != cheapCov.GetOfferId() || take != 1000 {
		t.Fatalf("any rail: the best ask (the covenant) is taken, got %v %d (%s)", n, take, why)
	}
	n, _, _ = PickTake(orders, "buy", 1000, map[string]bool{"pureln": true}, execAll, nil)
	if n == nil || n.Offer.GetOfferId() != lnAsk.GetOfferId() {
		t.Fatalf("Lightning only: the best Lightning ask is taken, got %v", n)
	}
	n, _, _ = PickTake(orders, "buy", 1000, map[string]bool{"pureln": true}, execAll, map[string]bool{lnAsk.GetMakerPubkey(): true})
	if n == nil || n.Offer.GetOfferId() != worseLN.GetOfferId() {
		t.Fatalf("an avoided maker is skipped, got %v", n)
	}
	n, _, _ = PickTake(orders, "sell", 1000, nil, execAll, nil)
	if n == nil || n.Offer.GetOfferId() != bid.GetOfferId() {
		t.Fatalf("a sell takes the best bid, got %v", n)
	}
	noExec := func(*NormOrder) (bool, string) { return false, "missing -asset-ln-socket" }
	if n, _, why := PickTake(orders, "buy", 1000, nil, noExec, nil); n != nil || !strings.Contains(why, "missing -asset-ln-socket") {
		t.Fatalf("nothing executable: no offer, and why: %v %s", n, why)
	}
}

// The exact refusals covfill and the order template check print, on a txid that
// holds a "404" by chance.
var (
	tCovTxid       = strings.Repeat("ab", 30) + "404c"
	verifyReject   = "covenant " + tCovTxid + ":0 fails trustless verify: reconstructed spk != on-chain spk"
	spentReject    = "covenant " + tCovTxid + ":1 is not an unspent utxo (spent, reorged away, or never funded)"
	templateReject = `template "` + strings.Repeat("0", 64) + `" is not seqdex/order version 3 (aa), version 2 (bb) or version 1 (cc), the ones this build fills`
)

// ambiguous are failures that say nothing certain about the offer: never retried.
var ambiguous = []string{
	"transaction not found",
	`Post "http://127.0.0.1:8332/": 404 Not Found`,
	"host not found",
	"input not found",
	"missing or already spent",
	"covenant " + tCovTxid + ":0 missing or already spent",
	"wallet not found",
	"key not found",
	"sh: covfill: command not found",
	"open /x/seqob.conf: no such file or directory",
	"sendrawtransaction: timeout",
	"mempool error",
	"error: offer o1 by ab12 not found on http://relay",
	"covfill timed out after 1m0s",
	"covfill exited without SWAP SETTLED (tail: )",
}

// legScript is a leg runner that answers each offer from a table (settling the
// offers not in it) and records the order of its calls.
type legScript struct {
	results map[string]LegResult
	calls   []string
}

func (l *legScript) run(n *NormOrder, _ uint64) LegResult {
	l.calls = append(l.calls, n.ID())
	if r, ok := l.results[n.ID()]; ok {
		return r
	}
	return LegResult{Settled: true}
}

func preflightOK(*NormOrder, uint64) string { return "" }

// ask is a normalized 10000-atom ask priced at `quote`.
func ask(fam Family, quote uint64) *NormOrder {
	return norm(mkOffer(fam, SideAsk, tBase, tQuote, 10000, quote), tBase, tQuote)
}

// cliTail is the error runCLI builds when seqob-cli covfill exits on `fatal`.
func cliTail(fatal string) string {
	return "covfill: exit status 1 (tail: covenant offer o1: fills at rate 2/1 (min_lot 1), resting at " + tCovTxid + ":0, taken at input 0 | error: " + fatal + ")"
}

func TestIsPreBroadcastCovenantReject(t *testing.T) {
	for msg, want := range map[string]bool{
		verifyReject:   true,
		spentReject:    true,
		templateReject: true,
		cliTail("covenant fill: " + verifyReject):               true,
		cliTail("covenant fill: " + spentReject):                true,
		cliTail("simplicity covenant terms: " + templateReject): true,

		"":                        false,
		"wallet has only 5 atoms": false,
		"covenant abc:0 fails trustless verify: x":                                             false, // not a txid
		"fails trustless verify":                                                               false,
		"covenant " + tCovTxid + ":0 is not an unspent utxo (spent or ghost)":                  false, // the settler's wording
		`template "ab" is not seqdex/round-order cd, the one this build reads`:                 false,
		"refusing to broadcast: node would reject the FILL spend (missing or already spent)":   false,
		"signrawtransactionwithwallet: rpc error -32601: Method not found":                     false,
		"gettxout abc:0: gettxout: rpc error -32601: Method not found":                         false,
		`start seqob-cli covfill: exec: "seqob-cli": executable file not found in $PATH`:       false,
		"covfill: exit status 1 (tail: " + verifyReject + " | error: something else)":          false, // not the last line
		verifyReject + ": 404 Not Found":                                                       false,
		"covfill: exit status 1 (tail: " + verifyReject + " | error: sendrawtransaction: EOF)": false,
	} {
		if got := isPreBroadcastCovenantReject(msg); got != want {
			t.Errorf("isPreBroadcastCovenantReject(%q) = %v, want %v", msg, got, want)
		}
	}
	for _, msg := range ambiguous {
		if isPreBroadcastCovenantReject(msg) {
			t.Errorf("%q is ambiguous, not a refusal of the offer", msg)
		}
	}
	// A veto wins over a real refusal in the same text.
	for _, veto := range notCovenantRejects {
		if isPreBroadcastCovenantReject(verifyReject + " " + veto) {
			t.Errorf("%q must veto", veto)
		}
	}
}

func TestPickTakeExcludingSkipsOneOffer(t *testing.T) {
	best, next := ask(FamCovenant, 19000), ask(FamCovenant, 20000)
	next.Offer.MakerPubkey = best.Offer.MakerPubkey // the same maker's other offer stays eligible
	orders := []*NormOrder{next, best}
	n, _, why := pickTakeExcluding(orders, "buy", 1000, nil, execAll, nil, map[string]bool{best.ID(): true})
	if n != next {
		t.Fatalf("only the named offer is skipped, got %v (%s)", n, why)
	}
	if n, _, _ := PickTake(orders, "buy", 1000, nil, execAll, nil); n != best {
		t.Fatalf("PickTake skips no offer, got %v", n)
	}
}

func TestTakeFallsThroughUnverifiableCovenant(t *testing.T) {
	for _, reject := range []string{
		verifyReject,
		spentReject,
		cliTail("covenant fill: " + verifyReject),
		cliTail("covenant fill: " + spentReject),
		cliTail("simplicity covenant terms: " + templateReject),
	} {
		for _, fam := range []Family{FamCovenant, FamSameChain} {
			stale, good, worse := ask(FamCovenant, 19000), ask(fam, 20000), ask(FamSameChain, 21000)
			legs := &legScript{results: map[string]LegResult{stale.ID(): {Err: reject, Resume: "stale"}}}
			var logs []string
			logf := func(f string, a ...interface{}) { logs = append(logs, fmt.Sprintf(f, a...)) }
			res := takeWith([]*NormOrder{worse, good, stale}, "buy", 1000, nil, execAll, nil, time.Minute, preflightOK, legs.run, logf)
			if !res.Settled || res.Err != "" || res.Resume != "" || res.Offer != good.ID() || res.Family != fam.String() || res.QuoteAtoms != 2000 {
				t.Fatalf("%q: want the next offer %s settled, got %+v", reject, good.ID(), res)
			}
			if len(legs.calls) != 2 || legs.calls[0] != stale.ID() || legs.calls[1] != good.ID() {
				t.Fatalf("%q: legs %v, want the stale covenant then the next offer", reject, legs.calls)
			}
			if len(logs) != 1 || !strings.Contains(logs[0], stale.ID()) || !strings.Contains(logs[0], reject) {
				t.Fatalf("the skipped offer and its reason are logged: %v", logs)
			}
		}
	}
}

func TestTakeCovenantFallbackBound(t *testing.T) {
	for _, tc := range []struct {
		stale, calls int
		settled      bool
		err          string
	}{
		{1, 1, false, "after skipping 1 "},
		{3, 3, false, "after skipping 3 "},
		{maxCovenantFallbacks, maxCovenantFallbacks + 1, true, ""}, // the last attempt allowed settles
		{maxCovenantFallbacks + 1, maxCovenantFallbacks + 1, false, "fallback limit reached"},
		{maxCovenantFallbacks + 4, maxCovenantFallbacks + 1, false, "fallback limit reached"},
	} {
		legs := &legScript{results: map[string]LegResult{}}
		var orders []*NormOrder
		for i := 0; i < tc.stale; i++ {
			n := ask(FamCovenant, uint64(19000+i))
			legs.results[n.ID()] = LegResult{Err: fmt.Sprintf("%s #%d", verifyReject, i)}
			orders = append(orders, n)
		}
		if tc.stale >= maxCovenantFallbacks {
			orders = append(orders, ask(FamSameChain, 30000)) // a valid offer past the stale ones
		}
		res := takeWith(orders, "buy", 1000, nil, execAll, nil, time.Minute, preflightOK, legs.run, nil)
		if len(legs.calls) != tc.calls || res.Settled != tc.settled {
			t.Fatalf("%d stale: %d calls, want %d: %+v", tc.stale, len(legs.calls), tc.calls, res)
		}
		if tc.settled {
			continue
		}
		lastErr := fmt.Sprintf("%s #%d", verifyReject, tc.calls-1)
		if !strings.Contains(res.Err, tc.err) || !strings.Contains(res.Err, lastErr) || res.Offer != orders[tc.calls-1].ID() {
			t.Fatalf("%d stale: want the last attempt and its reason, got %+v", tc.stale, res)
		}
	}
}

func TestTakeFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name string
		fam  Family
		leg  LegResult
	}{
		{"state file", FamCovenant, LegResult{Err: verifyReject, StateFile: "/tmp/x.json"}},
		{"settled", FamCovenant, LegResult{Settled: true, Err: verifyReject}},
		{"pureln", FamPureLN, LegResult{Err: verifyReject}},
		{"samechain", FamSameChain, LegResult{Err: verifyReject}},
		{"xchain", FamSubAsset, LegResult{Err: verifyReject}},
	} {
		first, next := ask(tc.fam, 19000), ask(FamCovenant, 20000)
		legs := &legScript{results: map[string]LegResult{first.ID(): tc.leg}}
		res := takeWith([]*NormOrder{first, next}, "buy", 1000, nil, execAll, nil, time.Minute, preflightOK, legs.run, noLog)
		if len(legs.calls) != 1 || res.Offer != first.ID() || res.Err != tc.leg.Err || res.StateFile != tc.leg.StateFile || res.Settled != tc.leg.Settled {
			t.Errorf("%s: want one leg and its result as is, got %d calls, %+v", tc.name, len(legs.calls), res)
		}
	}

	for _, msg := range ambiguous {
		for _, err := range []string{msg, cliTail(msg)} {
			first, next := ask(FamCovenant, 19000), ask(FamCovenant, 20000)
			legs := &legScript{results: map[string]LegResult{first.ID(): {Err: err}}}
			res := takeWith([]*NormOrder{first, next}, "buy", 1000, nil, execAll, nil, time.Minute, preflightOK, legs.run, noLog)
			if len(legs.calls) != 1 || res.Settled || res.Offer != first.ID() || res.Err != err {
				t.Errorf("%q: want one leg and its error, got %d calls, %+v", err, len(legs.calls), res)
			}
		}
	}

	// The on-chain cross family trades against BTC only.
	cross := norm(mkOffer(FamCross, SideAsk, tBase, "BTC", 10000, 19000), tBase, "BTC")
	next := norm(mkOffer(FamCovenant, SideAsk, tBase, "BTC", 10000, 20000), tBase, "BTC")
	legs := &legScript{results: map[string]LegResult{cross.ID(): {Err: verifyReject}}}
	if res := takeWith([]*NormOrder{cross, next}, "buy", 1000, nil, execAll, nil, time.Minute, preflightOK, legs.run, noLog); len(legs.calls) != 1 || res.Err != verifyReject {
		t.Errorf("cross: want one leg, got %d calls, %+v", len(legs.calls), res)
	}
}

func TestTakeFallbackSkipsExpiring(t *testing.T) {
	stale, expiring, good := ask(FamCovenant, 19000), ask(FamCovenant, 20000), ask(FamSameChain, 21000)
	expiring.Offer.ExpiresAtUnix = uint64(time.Now().Add(30 * time.Second).Unix())
	run := func(minTTL time.Duration, orders ...*NormOrder) (TakeResult, []string) {
		legs := &legScript{results: map[string]LegResult{stale.ID(): {Err: verifyReject}}}
		return takeWith(orders, "buy", 1000, nil, execAll, nil, minTTL, preflightOK, legs.run, noLog), legs.calls
	}
	if res, calls := run(time.Minute, stale, expiring, good); !res.Settled || res.Offer != good.ID() || len(calls) != 2 || calls[1] != good.ID() {
		t.Fatalf("the expiring fallback never reaches RunLeg: calls %v, %+v", calls, res)
	}
	if res, calls := run(time.Second, stale, expiring, good); !res.Settled || res.Offer != expiring.ID() || len(calls) != 2 {
		t.Fatalf("a fallback that outlives minTTL is taken: calls %v, %+v", calls, res)
	}
	// Only the refused offer counts as unverifiable.
	if res, calls := run(time.Minute, stale, expiring); res.Settled || len(calls) != 1 || res.Offer != stale.ID() || !strings.Contains(res.Err, "after skipping 1 unverifiable") {
		t.Fatalf("no fallback left: calls %v, %+v", calls, res)
	}
}

func TestTakeErrorCountsSkippedOffers(t *testing.T) {
	stale, next := ask(FamCovenant, 19000), ask(FamCovenant, 20000)
	legs := &legScript{results: map[string]LegResult{stale.ID(): {Err: verifyReject}, next.ID(): {Err: "sendrawtransaction: timeout"}}}
	res := takeWith([]*NormOrder{stale, next, ask(FamCovenant, 21000)}, "buy", 1000, nil, execAll, nil, time.Minute, preflightOK, legs.run, noLog)
	if len(legs.calls) != 2 || res.Offer != next.ID() || res.Err != "sendrawtransaction: timeout (after skipping 1 unverifiable covenant offer(s))" {
		t.Fatalf("calls %v, %+v", legs.calls, res)
	}
}

func TestTakeEndsOnOffersWithoutID(t *testing.T) {
	a, b := ask(FamCovenant, 19000), ask(FamCovenant, 20000)
	for _, n := range []*NormOrder{a, b} {
		n.Offer.MakerPubkey, n.Offer.OfferId = "", ""
	}
	legs := &legScript{results: map[string]LegResult{a.ID(): {Err: verifyReject}}}
	res := takeWith([]*NormOrder{a, b}, "buy", 1000, nil, execAll, nil, time.Minute, preflightOK, legs.run, noLog)
	if len(legs.calls) != 1 || res.Settled || !strings.Contains(res.Err, "after skipping 1 ") {
		t.Fatalf("calls %v, %+v", legs.calls, res)
	}
}

func TestTakePreflightFailureIsFinal(t *testing.T) {
	stale, blocked, good := ask(FamCovenant, 19000), ask(FamCovenant, 20000), ask(FamSameChain, 21000)
	preflight := func(n *NormOrder, _ uint64) string {
		if n == blocked {
			return "its covenant coin abc:0 is missing or already spent"
		}
		return ""
	}
	for _, orders := range [][]*NormOrder{{blocked, good}, {stale, blocked, good}} {
		legs := &legScript{results: map[string]LegResult{stale.ID(): {Err: verifyReject}}}
		res := takeWith(orders, "buy", 1000, nil, execAll, nil, time.Minute, preflight, legs.run, noLog)
		if len(legs.calls) != len(orders)-2 || res.Offer != blocked.ID() || !strings.HasPrefix(res.Err, "preflight: ") || res.QuoteAtoms != 0 {
			t.Fatalf("a failed preflight ends the run: %d calls, %+v", len(legs.calls), res)
		}
	}
}

// TestRunTakeCovenantFallbackEndToEnd runs RunTake over a served book of signed
// offers with a seqob-cli that refuses the best one as covfill does.
func TestRunTakeCovenantFallbackEndToEnd(t *testing.T) {
	stale := signOffer(mkOffer(FamCovenant, SideAsk, tBase, tQuote, 10000, 19000))
	good := signOffer(mkOffer(FamCovenant, SideAsk, tBase, tQuote, 10000, 20000))
	book, err := protojson.Marshal(&seqobv1.PublicBook{Offers: []*seqobv1.Offer{good, stale}})
	if err != nil {
		t.Fatal(err)
	}
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/market/"+tBase+"/"+tQuote+"/orderbook" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(book)
	}))
	defer relay.Close()
	node := httptest.NewServer(http.NotFoundHandler()) // the preflight learns nothing and lets the leg run
	defer node.Close()

	dir := t.TempDir()
	calls := filepath.Join(dir, "calls.log")
	bin := filepath.Join(dir, "seqob-cli")
	script := "#!/bin/sh\nsleep 0.05\necho call >> " + calls + "\ncase \"$*\" in\n*" + stale.GetOfferId() +
		"*) echo 'error: covenant fill: " + verifyReject + "' >&2; exit 1;;\nesac\necho 'SWAP SETTLED: txid ab'\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	ex := &Executor{Caps: Caps{SeqobCli: bin, StateDir: dir, SeqRPC: node.URL, SeqWallet: "w", LegTimeout: 10 * time.Second}, Logf: noLog}
	res := RunTake(ex, []string{relay.URL}, tBase, tQuote, "buy", 1000, nil, nil, time.Minute, noLog)
	if !res.Settled || res.Err != "" || res.Offer != good.GetMakerPubkey()+":"+good.GetOfferId() {
		t.Fatalf("want the next covenant settled, got %+v", res)
	}
	if res.Ms < 100 {
		t.Fatalf("ms covers both attempts, got %d", res.Ms)
	}
	raw, err := os.ReadFile(calls)
	if err != nil || strings.Count(string(raw), "call") != 2 {
		t.Fatalf("want 2 covfill runs, got %q (%v)", raw, err)
	}
}
