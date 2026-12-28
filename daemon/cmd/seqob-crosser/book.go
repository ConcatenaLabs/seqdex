package main

// book.go — the per-pair UNION book. The unified view of a market is built by
// reading every relay's REST orderbook DIRECTLY (no LSP dependency): each relay
// keys markets by its exact base/quote, so both orientations are fetched, every
// offer's maker signature is verified locally (the relay is untrusted — same
// stance as seqob-cli's book command), expired offers are dropped, and the same
// signed offer served by several relays is deduped to one order.

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
)

var jsonUnmarshal = protojson.UnmarshalOptions{DiscardUnknown: true}

var httpClient = &http.Client{Timeout: 10 * time.Second}

func getProtoJSON(url string, out proto.Message) error {
	resp, err := httpClient.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d: %s", resp.StatusCode, truncate(string(body), 200))
	}
	return jsonUnmarshal.Unmarshal(body, out)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// FetchPairOffers pulls one pair's offers (BOTH orientations) from every relay.
// A relay that is down or lacks the market is skipped with a log line, never
// fatal — the union is whatever the reachable relays serve.
func FetchPairOffers(relays []string, base, quote string, logf func(string, ...interface{})) (map[string][]*seqobv1.Offer, map[string]*seqobv1.OrderStatus) {
	out := map[string][]*seqobv1.Offer{}
	statuses := map[string]*seqobv1.OrderStatus{}
	for _, r := range relays {
		var offers []*seqobv1.Offer
		for _, orient := range [][2]string{{base, quote}, {quote, base}} {
			var book seqobv1.PublicBook
			url := fmt.Sprintf("%s/v1/market/%s/%s/orderbook", r, orient[0], orient[1])
			if err := getProtoJSON(url, &book); err != nil {
				// 404/empty market on this orientation is normal; log at trace level only.
				continue
			}
			offers = append(offers, book.GetOffers()...)
			for _, st := range book.GetStatuses() {
				statuses[st.GetMakerPubkey()+":"+st.GetOfferId()] = st
			}
		}
		if len(offers) > 0 {
			out[r] = offers
		}
	}
	return out, statuses
}

// ApplyStatuses keeps the offers the relays call liftable (open, or partly
// filled with something left) and caps each one's size to what is left of it:
// the relay refuses a take over an offer's active_amount, so a leg sized to the
// signed whole of a partly filled offer could never open. active_amount is in
// the offer's own base; a flipped offer's own base is our quote. An offer
// without a status (an older relay) passes as signed.
func ApplyStatuses(union []*NormOrder, statuses map[string]*seqobv1.OrderStatus) []*NormOrder {
	out := union[:0]
	for _, n := range union {
		st, ok := statuses[n.ID()]
		if !ok {
			out = append(out, n)
			continue
		}
		switch st.GetStatus() {
		case seqobv1.OfferStatus_OFFER_STATUS_OPEN, seqobv1.OfferStatus_OFFER_STATUS_PARTIAL:
		default:
			continue
		}
		left := st.GetActiveAmount()
		if left == 0 {
			continue
		}
		if n.Family == FamCovenant && n.CovenantMinLot > 0 && left < n.CovenantMinLot {
			continue
		}
		if n.Flipped {
			// Clamp relay-reported active_amount to the signed offer's own whole
			// (n.QuoteNum) so an untrusted relay can never inflate ActiveOwn or
			// RevenueFor above the signed offer.
			if left > n.QuoteNum {
				left = n.QuoteNum
			}
			n.ActiveOwn = left
			if n.Family == FamCovenant {
				// A flipped covenant bid sells asset A (our quote) at rate
				// BaseDen/QuoteNum, rounded UP by the FILL leaf. The canonical-base
				// cost to fill all `left` remaining asset-A atoms is therefore
				// ceil(left * BaseDen / QuoteNum), matching how Normalize converts
				// MinLot. Flooring would understate a dust-floor fill by 1 atom
				// (leaving BaseSize < MinLot) and trip covfill's -max-pay ceiling.
				left = ceilMulDiv(left, n.BaseDen, n.QuoteNum)
			} else {
				left = floorMulDiv(left, n.BaseDen, n.QuoteNum)
			}
		}
		if left == 0 {
			continue
		}
		if left < n.BaseSize {
			n.BaseSize = left
		}
		out = append(out, n)
	}
	return out
}

const (
	defaultMaxTrackedUnknownOffers = 4096
	defaultUnknownSummaryInterval  = 5 * time.Minute
	defaultUnknownOfferTTL         = 10 * time.Minute
)

// unknownFamilyTracker deduplicates "unknown settlement family" drop logs so
// each unrecognized offer is logged once when first seen and repeated drops on
// subsequent polls are counted into a periodic summary. Entries are keyed by
// offer identity (maker:id) per pair and evicted after a grace TTL so transient
// relay outages do not re-trigger bursts while long-lived memory stays bounded.
type unknownFamilyTracker struct {
	mu           sync.Mutex
	byPair       map[string]map[string]time.Time
	totalTracked int
	maxTracked   int
	ttl          time.Duration
	nextExpiry   time.Time
	suppressed   uint64
	overflow     uint64
	windowStart  time.Time
	summaryEvery time.Duration
}

func newUnknownFamilyTracker(maxTracked int, summaryEvery, ttl time.Duration) *unknownFamilyTracker {
	if maxTracked <= 0 {
		maxTracked = defaultMaxTrackedUnknownOffers
	}
	if summaryEvery <= 0 {
		summaryEvery = defaultUnknownSummaryInterval
	}
	if ttl <= 0 {
		ttl = defaultUnknownOfferTTL
	}
	return &unknownFamilyTracker{
		byPair:       map[string]map[string]time.Time{},
		maxTracked:   maxTracked,
		ttl:          ttl,
		summaryEvery: summaryEvery,
	}
}

func (t *unknownFamilyTracker) sweepExpiredLocked(now time.Time) {
	var earliest time.Time
	for pairKey, pairSet := range t.byPair {
		for offerKey, lastSeen := range pairSet {
			exp := lastSeen.Add(t.ttl)
			if !now.Before(exp) {
				delete(pairSet, offerKey)
				t.totalTracked--
				continue
			}
			if earliest.IsZero() || exp.Before(earliest) {
				earliest = exp
			}
		}
		if len(pairSet) == 0 {
			delete(t.byPair, pairKey)
		}
	}
	t.nextExpiry = earliest
}

func (t *unknownFamilyTracker) observe(pairKey, relay, offerKey string, now time.Time, logf func(string, ...interface{})) {
	t.mu.Lock()
	pairSet := t.byPair[pairKey]
	if _, ok := pairSet[offerKey]; ok {
		pairSet[offerKey] = now
		if t.suppressed == 0 && t.overflow == 0 {
			t.windowStart = now
		}
		t.suppressed++
		t.mu.Unlock()
		return
	}
	if t.totalTracked >= t.maxTracked && !t.nextExpiry.IsZero() && !now.Before(t.nextExpiry) {
		// Evict expired entries once the earliest tracked entry has aged out.
		t.sweepExpiredLocked(now)
		pairSet = t.byPair[pairKey]
	}
	if t.totalTracked >= t.maxTracked {
		if t.suppressed == 0 && t.overflow == 0 {
			t.windowStart = now
		}
		t.overflow++
		t.mu.Unlock()
		return
	}
	if pairSet == nil {
		pairSet = map[string]time.Time{}
		t.byPair[pairKey] = pairSet
	}
	pairSet[offerKey] = now
	t.totalTracked++
	if exp := now.Add(t.ttl); t.nextExpiry.IsZero() || exp.Before(t.nextExpiry) {
		t.nextExpiry = exp
	}
	t.mu.Unlock()

	logf("drop offer %s from %s: unknown settlement family", offerKey, relay)
}

func (t *unknownFamilyTracker) pruneExpired(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.nextExpiry.IsZero() && !now.Before(t.nextExpiry) {
		t.sweepExpiredLocked(now)
	}
}

func (t *unknownFamilyTracker) maybeLogSummary(now time.Time, logf func(string, ...interface{})) {
	t.mu.Lock()
	if t.suppressed == 0 && t.overflow == 0 {
		t.mu.Unlock()
		return
	}
	if t.windowStart.IsZero() {
		t.windowStart = now
		t.mu.Unlock()
		return
	}
	if now.Sub(t.windowStart) < t.summaryEvery {
		t.mu.Unlock()
		return
	}
	sup := t.suppressed
	ovf := t.overflow
	active := t.totalTracked
	t.suppressed = 0
	t.overflow = 0
	t.windowStart = time.Time{}
	t.mu.Unlock()

	if ovf > 0 {
		logf("unknown settlement family: %d active offer(s), %d repeat drop(s) suppressed, %d untracked drop(s) over cap", active, sup, ovf)
		return
	}
	logf("unknown settlement family: %d active offer(s), %d repeat drop(s) suppressed", active, sup)
}

// BuildUnion normalizes, verifies, filters and dedupes one pair's raw offers
// into the union book. minTTL drops offers expiring too soon to settle a leg
// against. Pure given its inputs (now injected) — unit-tested.
func BuildUnion(offersByRelay map[string][]*seqobv1.Offer, base, quote string, now time.Time, minTTL time.Duration, logf func(string, ...interface{})) []*NormOrder {
	return buildUnion(offersByRelay, base, quote, now, minTTL, logf, nil)
}

func buildUnion(offersByRelay map[string][]*seqobv1.Offer, base, quote string, now time.Time, minTTL time.Duration, logf func(string, ...interface{}), unknownTracker *unknownFamilyTracker) []*NormOrder {
	seen := map[string]bool{}
	seenUnknown := map[string]bool{}
	pairKey := base + "/" + quote
	var out []*NormOrder
	// Deterministic relay iteration so dedupe keeps a stable representative.
	relays := make([]string, 0, len(offersByRelay))
	for r := range offersByRelay {
		relays = append(relays, r)
	}
	sort.Strings(relays)
	for _, relay := range relays {
		for _, o := range offersByRelay[relay] {
			key := o.GetMakerPubkey() + ":" + o.GetOfferId()
			if seen[key] {
				continue
			}
			// The relay is untrusted: verify the maker's signature before treating
			// the row as a genuine resting offer (same rule as seqob-cli book).
			if err := offer.VerifyOffer(o); err != nil {
				logf("drop unverified offer %s from %s: %v", key, relay, err)
				continue
			}
			if exp := o.GetExpiresAtUnix(); exp > 0 && time.Unix(int64(exp), 0).Before(now.Add(minTTL)) {
				continue // expired or expiring inside the settlement window
			}
			n, why := Normalize(o, relay, base, quote)
			if n == nil {
				switch why {
				case "not this pair", "unsupported settlement family":
				case "unknown settlement family":
					if seenUnknown[key] {
						continue
					}
					seenUnknown[key] = true
					if unknownTracker != nil {
						unknownTracker.observe(pairKey, relay, key, now, logf)
					} else {
						logf("drop offer %s from %s: %s", key, relay, why)
					}
				default:
					logf("drop offer %s from %s: %s", key, relay, why)
				}
				continue
			}
			seen[key] = true
			out = append(out, n)
		}
	}
	return out
}

// canonicalPair maps an unordered asset pair to a deterministic [base, quote]
// orientation: BTC-quoted markets always use BTC as quote (<asset>/BTC), and
// asset/asset markets order lexicographically so random map order from relay
// /v1/markets responses never flips pair keys across polls.
func canonicalPair(a, b string) [2]string {
	switch {
	case a == offer.BTCSentinel:
		return [2]string{b, a}
	case b == offer.BTCSentinel:
		return [2]string{a, b}
	case a <= b:
		return [2]string{a, b}
	default:
		return [2]string{b, a}
	}
}

func canonicalPairKey(pair string) string {
	parts := strings.SplitN(pair, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return pair
	}
	c := canonicalPair(parts[0], parts[1])
	return c[0] + "/" + c[1]
}

// DiscoverPairs asks every relay for its market list (-auto). Orientation
// dedupe: every unordered pair maps to one deterministic canonical orientation
// (preferring <asset>/BTC for BTC markets, lexicographical for asset/asset)
// and the returned slice is sorted so per-pair state (in-flight guards,
// backoff, stranded checks, and log deduplication) stays stable across polls.
func DiscoverPairs(relays []string, logf func(string, ...interface{})) [][2]string {
	seen := map[[2]string]struct{}{}
	for _, r := range relays {
		var ml seqobv1.MarketList
		if err := getProtoJSON(r+"/v1/markets", &ml); err != nil {
			logf("relay %s market list: %v", r, err)
			continue
		}
		for _, m := range ml.GetMarkets() {
			b, q := m.GetPair().GetBaseAsset(), m.GetPair().GetQuoteAsset()
			if b == "" || q == "" || b == q {
				continue
			}
			seen[canonicalPair(b, q)] = struct{}{}
		}
	}
	out := make([][2]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i][0] != out[j][0] {
			return out[i][0] < out[j][0]
		}
		return out[i][1] < out[j][1]
	})
	return out
}
