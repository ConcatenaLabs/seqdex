package relaymesh

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"math/big"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
)

const testNow = uint64(1_800_000_000)

var (
	testGenesis = func() (g [32]byte) {
		for i := range g {
			g[i] = byte(i)
		}
		return g
	}()
	genesisHex = hex.EncodeToString(testGenesis[:])
	assetA     = strings.Repeat("ab", 32)
	assetB     = strings.Repeat("0c", 32)
)

func mustTopic(t testing.TB, s string) Topic {
	t.Helper()
	topic, err := ParseTopic(s)
	if err != nil {
		t.Fatal(err)
	}
	return topic
}

func wantErr(t testing.TB, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: got error %v, want %v", what, err, want)
	}
}

// Topics

func TestTopicRoundTrip(t *testing.T) {
	root := "/seqdex/" + genesisHex + "/"
	offer := func(ns Namespace, base, quote string) Topic {
		topic, err := OfferTopic(testGenesis, ns, base, quote)
		if err != nil {
			t.Fatal(err)
		}
		return topic
	}
	for _, c := range []struct {
		topic Topic
		want  string
		kind  TopicKind
	}{
		{offer(NamespaceExplicit, "SEQ", "USDT"), root + "explicit/SEQ-USDT", TopicOffers},
		{offer(NamespaceConfidential, "tSEQ", "1INCH"), root + "confidential/tSEQ-1INCH", TopicOffers},
		{offer(NamespaceConfidential, assetA, assetB), root + "confidential/" + assetA + "-" + assetB, TopicOffers},
		{offer(NamespaceExplicit, assetA, "ABCDEFGHIJKLMNOP"), root + "explicit/" + assetA + "-ABCDEFGHIJKLMNOP", TopicOffers},
		{LocksTopic(testGenesis), root + "locks", TopicLocks},
		{PerpMakersTopic(testGenesis), root + "perp/makers", TopicPerpMakers},
		{PerpQuotesTopic(testGenesis, 0), root + "perp/0/quotes", TopicPerpQuotes},
		{PerpQuotesTopic(testGenesis, 10), root + "perp/10/quotes", TopicPerpQuotes},
		{PerpQuotesTopic(testGenesis, 255), root + "perp/255/quotes", TopicPerpQuotes},
	} {
		if got := c.topic.String(); got != c.want {
			t.Errorf("got %s, want %s", got, c.want)
		}
		back, err := ParseTopic(c.want)
		if err != nil || back != c.topic {
			t.Errorf("%s parses to %+v, %v", c.want, back, err)
		}
		if back.Kind() != c.kind || back.Genesis() != testGenesis {
			t.Errorf("%s: kind %d, genesis %x", c.want, back.Kind(), back.Genesis())
		}
	}
	p := offer(NamespaceExplicit, "SEQ", "USDT")
	if p.Namespace() != NamespaceExplicit || p.Base() != "SEQ" || p.Quote() != "USDT" {
		t.Errorf("accessors of %s", p)
	}
	if PerpQuotesTopic(testGenesis, 7).MarketID() != 7 {
		t.Error("market id accessor")
	}
	if s := (Topic{}).String(); s != "" {
		t.Errorf("the zero topic prints %q", s)
	}
	for i := 0; i < 256; i++ {
		topic := PerpQuotesTopic(testGenesis, uint8(i))
		if mustTopic(t, topic.String()) != topic {
			t.Errorf("market %d does not round trip", i)
		}
	}
}

func TestParseTopicRejects(t *testing.T) {
	root := "/seqdex/" + genesisHex + "/"
	for _, c := range []struct {
		in   string
		want error
	}{
		{"", ErrTopic},
		{"/", ErrTopic},
		{"/seqdex", ErrTopic},
		{"/seqdex/" + genesisHex, ErrTopic},
		{root, ErrTopic},
		{strings.TrimPrefix(root, "/") + "locks", ErrTopic},
		{"/" + root + "locks", ErrTopic},
		{"/seqob/" + genesisHex + "/locks", ErrTopic},
		{"/SEQDEX/" + genesisHex + "/locks", ErrTopic},
		{" " + root + "locks", ErrTopic},
		{root + strings.Repeat("a", 400), ErrTopic},

		{"/seqdex//locks", ErrGenesis},
		{"/seqdex/" + genesisHex[:62] + "/locks", ErrGenesis},
		{"/seqdex/" + genesisHex[:63] + "/locks", ErrGenesis},
		{"/seqdex/" + genesisHex + "00/locks", ErrGenesis},
		{"/seqdex/" + strings.ToUpper(genesisHex) + "/locks", ErrGenesis},
		{"/seqdex/" + genesisHex[:63] + "g/locks", ErrGenesis},
		{"/seqdex/0x" + genesisHex[2:] + "/locks", ErrGenesis},

		{root + "locks/", ErrTopic},
		{root + "locks/SEQ-USDT", ErrTopic},
		{root + "locks ", ErrTopic},
		{root + "explicit", ErrTopic},
		{root + "explicit/SEQ-USDT/", ErrTopic},
		{root + "explicit/../locks", ErrTopic},
		{root + "explicit//SEQ-USDT", ErrTopic},

		{root + "Explicit/SEQ-USDT", ErrNamespace},
		{root + "public/SEQ-USDT", ErrNamespace},
		{root + "/SEQ-USDT", ErrNamespace},
		{root + "../SEQ-USDT", ErrNamespace},

		{root + "explicit/", ErrPair},
		{root + "explicit/SEQ", ErrPair},
		{root + "explicit/-", ErrPair},
		{root + "explicit/SEQ-", ErrPair},
		{root + "explicit/-USDT", ErrPair},
		{root + "explicit/L-BTC-USDT", ErrPair},
		{root + "explicit/SEQ-SEQ", ErrPair},
		{root + "explicit/SEQ-seq", ErrPair},
		{root + "explicit/" + assetA + "-" + assetA, ErrPair},
		{root + "explicit/" + strings.ToUpper(assetA) + "-USDT", ErrPair},
		{root + "explicit/" + assetA[:63] + "B-USDT", ErrPair},
		{root + "explicit/" + assetA[:62] + "-USDT", ErrPair},
		{root + "explicit/ABCDEFGHIJKLMNOPQ-USDT", ErrPair},
		{root + "explicit/..-USDT", ErrPair},
		{root + "explicit/SEQ -USDT", ErrPair},
		{root + "explicit/SEQ-USDT\n", ErrPair},
		{root + "explicit/SEQ-US\x00DT", ErrPair},
		{root + "explicit/SEQ-US%2fDT", ErrPair},
		{root + "explicit/SEQ-\u0405EQ", ErrPair},

		{root + "perp", ErrTopic},
		{root + "perp/", ErrTopic},
		{root + "perp/makers/", ErrTopic},
		{root + "perp/Makers", ErrTopic},
		{root + "perp/1", ErrTopic},
		{root + "perp/1/quotes/", ErrTopic},
		{root + "perp/1/quote", ErrTopic},
		{root + "perp/256/quotes", ErrMarketID},
		{root + "perp/01/quotes", ErrMarketID},
		{root + "perp/00/quotes", ErrMarketID},
		{root + "perp//quotes", ErrMarketID},
		{root + "perp/-1/quotes", ErrMarketID},
		{root + "perp/+1/quotes", ErrMarketID},
		{root + "perp/1_0/quotes", ErrMarketID},
		{root + "perp/0x1/quotes", ErrMarketID},
		{root + "perp/ 1/quotes", ErrMarketID},
		{root + "perp/../quotes", ErrMarketID},
		{root + "perp/99999999999999999999999/quotes", ErrMarketID},
	} {
		topic, err := ParseTopic(c.in)
		wantErr(t, c.in, err, c.want)
		if topic != (Topic{}) {
			t.Errorf("%q: a topic came with the error", c.in)
		}
	}
}

// Envelopes

// testSign stands in for BIP-340: the signature is SHA-256(pubkey || digest).
func testSign(e *Envelope) *Envelope {
	d := e.SigningDigest()
	h := sha256.Sum256(append(e.MakerPubkey[:], d[:]...))
	copy(e.Signature[:], h[:])
	return e
}

var testVerifier = VerifierFunc(func(pubkey, digest [32]byte, sig [64]byte) bool {
	h := sha256.Sum256(append(pubkey[:], digest[:]...))
	var want [64]byte
	copy(want[:], h[:])
	return sig == want
})

func testPolicy() Policy {
	return Policy{Genesis: testGenesis, Verifier: testVerifier, MaxTTL: 1000}
}

func testBook() Topic {
	topic, err := OfferTopic(testGenesis, NamespaceExplicit, "SEQ", "USDT")
	if err != nil {
		panic(err)
	}
	return topic
}

func id32(n int) (b [32]byte) {
	binary.BigEndian.PutUint64(b[24:], uint64(n))
	return b
}

func testEnvelope(kind EnvelopeKind, maker, offer int, nonce uint64) *Envelope {
	return testSign(&Envelope{
		Topic: testBook(), Kind: kind, MakerPubkey: id32(maker), OfferID: id32(offer),
		Nonce: nonce, Timestamp: testNow, ExpiresAtUnix: testNow + 500, Payload: []byte("terms"),
	})
}

func TestRecordKeyOrder(t *testing.T) {
	first, last := [32]byte{0: 1}, [32]byte{31: 1}
	sorted := []RecordKey{{0, [32]byte{}}, {0, last}, {0, first}, {1, [32]byte{}}, {1, first}, {math.MaxUint64, last}}
	for i, a := range sorted {
		for j, b := range sorted {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := a.Compare(b); got != want {
				t.Errorf("Compare(%d, %d) = %d, want %d", i, j, got, want)
			}
		}
	}
}

func TestSigningDigest(t *testing.T) {
	e := &Envelope{
		Topic: testBook(), Kind: KindOffer, Nonce: 7, Timestamp: 1000, ExpiresAtUnix: 2000,
		Payload: []byte("payload"),
	}
	copy(e.MakerPubkey[:], bytes.Repeat([]byte{2}, 32))
	copy(e.OfferID[:], bytes.Repeat([]byte{3}, 32))
	// Computed independently from the layout in the documentation.
	const want = "121fdb71170279b302eda084a7b97020b2cb863e8957ddfe23a9ac04948308ce"
	d := e.SigningDigest()
	if hex.EncodeToString(d[:]) != want {
		t.Fatalf("digest %x, want %s", d, want)
	}
	if e.Key() != (RecordKey{1000, d}) {
		t.Error("the key is not the timestamp and the digest")
	}

	seen := map[[32]byte]string{d: "the original"}
	for name, change := range map[string]func(*Envelope){
		"genesis":   func(e *Envelope) { e.Topic = LocksTopic([32]byte{1}) },
		"topic":     func(e *Envelope) { e.Topic = LocksTopic(testGenesis) },
		"kind":      func(e *Envelope) { e.Kind = KindOfferCancel },
		"maker":     func(e *Envelope) { e.MakerPubkey[31]++ },
		"offer":     func(e *Envelope) { e.OfferID[0]++ },
		"nonce":     func(e *Envelope) { e.Nonce++ },
		"timestamp": func(e *Envelope) { e.Timestamp++ },
		"expiry":    func(e *Envelope) { e.ExpiresAtUnix++ },
		"payload":   func(e *Envelope) { e.Payload = []byte("payloae") },
		"length":    func(e *Envelope) { e.Payload = []byte("payload\x00") },
	} {
		c := *e
		change(&c)
		got := c.SigningDigest()
		if other, ok := seen[got]; ok {
			t.Errorf("changing the %s gives the digest of %s", name, other)
		}
		seen[got] = name
	}
	c := *e
	c.Signature[0] = 1
	if c.SigningDigest() != d {
		t.Error("the signature is part of the digest")
	}
}

func TestValidateEnvelope(t *testing.T) {
	p := testPolicy()
	p.MaxPayload = 100
	for _, c := range []struct {
		name   string
		change func(*Envelope)
		want   error
	}{
		{"valid", func(e *Envelope) {}, nil},
		{"valid cancellation", func(e *Envelope) { e.Kind = KindOfferCancel }, nil},
		{"zero topic", func(e *Envelope) { e.Topic = Topic{} }, ErrTopic},
		{"other chain", func(e *Envelope) { e.Topic = LocksTopic([32]byte{9}) }, ErrWrongGenesis},
		{"kind 0", func(e *Envelope) { e.Kind = 0 }, ErrKind},
		{"kind 3", func(e *Envelope) { e.Kind = 3 }, ErrKind},
		{"zero pubkey", func(e *Envelope) { e.MakerPubkey = [32]byte{} }, ErrZeroPubkey},
		{"no payload", func(e *Envelope) { e.Payload = nil }, ErrPayload},
		{"payload at the limit", func(e *Envelope) { e.Payload = make([]byte, 100) }, nil},
		{"payload over the limit", func(e *Envelope) { e.Payload = make([]byte, 101) }, ErrPayload},
		{"expired", func(e *Envelope) { e.Timestamp, e.ExpiresAtUnix = testNow-10, testNow-1 }, ErrExpired},
		{"expires now", func(e *Envelope) { e.Timestamp, e.ExpiresAtUnix = testNow-10, testNow }, ErrExpired},
		{"one second left", func(e *Envelope) { e.Timestamp, e.ExpiresAtUnix = testNow-10, testNow+1 }, nil},
		{"no expiry", func(e *Envelope) { e.ExpiresAtUnix = 0 }, ErrExpired},
		{"longest TTL", func(e *Envelope) { e.ExpiresAtUnix = testNow + 1000 }, nil},
		{"TTL too long", func(e *Envelope) { e.Timestamp, e.ExpiresAtUnix = testNow+1, testNow+1001 }, ErrTTL},
		{"expiry without end", func(e *Envelope) { e.ExpiresAtUnix = math.MaxUint64 }, ErrTTL},
		{"lifetime too long", func(e *Envelope) { e.Timestamp, e.ExpiresAtUnix = testNow-501, testNow+500 }, ErrTTL},
		{"created at expiry", func(e *Envelope) { e.Timestamp = e.ExpiresAtUnix }, ErrTimestamp},
		{"created at infinity", func(e *Envelope) { e.Timestamp = InfiniteTimestamp }, ErrTimestamp},
	} {
		e := testEnvelope(KindOffer, 1, 1, 1)
		c.change(e)
		wantErr(t, c.name, p.Validate(testSign(e), testNow), c.want)
	}

	e := testEnvelope(KindOffer, 1, 1, 1)
	e.Signature[3] ^= 1
	wantErr(t, "bad signature", p.Validate(e, testNow), ErrSignature)
	e = testEnvelope(KindOffer, 1, 1, 1)
	e.Nonce++
	wantErr(t, "changed after signing", p.Validate(e, testNow), ErrSignature)

	// Defaults, including the default bounds themselves.
	p = Policy{Genesis: testGenesis, Verifier: testVerifier}
	e = testEnvelope(KindOffer, 1, 1, 1)
	e.ExpiresAtUnix, e.Payload = testNow+DefaultMaxTTL, make([]byte, MaxFrameBytes)
	wantErr(t, "default bounds", p.Validate(testSign(e), testNow), nil)
	e.Payload = make([]byte, MaxFrameBytes+1)
	wantErr(t, "over the default payload", p.Validate(testSign(e), testNow), ErrPayload)

	for _, bad := range []Policy{{}, {Verifier: testVerifier, MaxPayload: -1}, {Verifier: testVerifier, MaxPayload: MaxFrameBytes + 1}} {
		wantErr(t, "policy", bad.Validate(e, testNow), ErrConfig)
		_, err := NewStore(StoreConfig{Policy: bad})
		wantErr(t, "store with that policy", err, ErrConfig)
	}
	_, err := NewStore(StoreConfig{Policy: testPolicy(), MaxTopics: -1})
	wantErr(t, "negative bound", err, ErrConfig)
}

// Store

func newTestStore(t testing.TB, change func(*StoreConfig)) *Store {
	t.Helper()
	cfg := StoreConfig{Policy: testPolicy()}
	if change != nil {
		change(&cfg)
	}
	s, err := NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func put(t testing.TB, s *Store, e *Envelope, now uint64, want error) {
	t.Helper()
	key, err := s.Put(e, now)
	wantErr(t, "Put", err, want)
	if err == nil && key != e.Key() {
		t.Errorf("Put returned key %v", key)
	}
}

// makers lists the maker numbers of the stored envelopes, sorted.
func makers(s *Store, now uint64) []int {
	out := []int{}
	for _, e := range s.Snapshot(testBook(), now) {
		out = append(out, int(binary.BigEndian.Uint64(e.MakerPubkey[24:])))
	}
	sort.Ints(out)
	return out
}

func wantMakers(t testing.TB, s *Store, now uint64, want ...int) {
	t.Helper()
	if got := makers(s, now); !reflect.DeepEqual(got, append([]int{}, want...)) {
		t.Errorf("stored makers %v, want %v", got, want)
	}
}

func TestStoreNonceAndReplay(t *testing.T) {
	s := newTestStore(t, nil)
	offer := testEnvelope(KindOffer, 1, 1, 5)
	put(t, s, offer, testNow, nil)
	put(t, s, offer, testNow, ErrDuplicate)
	resigned := *offer
	resigned.Signature[0]++
	put(t, s, &resigned, testNow, ErrDuplicate)
	put(t, s, testEnvelope(KindOfferCancel, 1, 1, 5), testNow, ErrStaleNonce)
	put(t, s, testEnvelope(KindOfferCancel, 1, 1, 4), testNow, ErrStaleNonce)

	forged := testEnvelope(KindOfferCancel, 1, 1, 6)
	forged.Signature[0]++
	put(t, s, forged, testNow, ErrSignature)
	if snap := s.Snapshot(testBook(), testNow); len(snap) != 1 || snap[0].Kind != KindOffer {
		t.Fatal("a refused cancellation changed the book")
	}

	cancel := testEnvelope(KindOfferCancel, 1, 1, 6)
	put(t, s, cancel, testNow, nil)
	put(t, s, cancel, testNow, ErrDuplicate)
	put(t, s, offer, testNow, ErrStaleNonce)
	put(t, s, testEnvelope(KindOffer, 1, 1, 6), testNow, ErrStaleNonce)
	snap := s.Snapshot(testBook(), testNow)
	if len(snap) != 1 || !reflect.DeepEqual(snap[0], cancel) {
		t.Fatalf("the cancellation is not what the store passes on: %+v", snap)
	}

	// The nonce belongs to one maker's offer in one topic.
	put(t, s, testEnvelope(KindOffer, 1, 2, 1), testNow, nil)
	put(t, s, testEnvelope(KindOffer, 2, 1, 1), testNow, nil)
	other := testEnvelope(KindOffer, 1, 1, 1)
	other.Topic = LocksTopic(testGenesis)
	put(t, s, testSign(other), testNow, nil)

	// A higher nonce is a new decision of the maker.
	put(t, s, testEnvelope(KindOffer, 1, 1, 7), testNow, nil)
	put(t, s, testEnvelope(KindOfferCancel, 1, 1, 7), testNow, ErrStaleNonce)

	// Cancelled before it was ever seen.
	put(t, s, testEnvelope(KindOfferCancel, 3, 1, 2), testNow, nil)
	put(t, s, testEnvelope(KindOffer, 3, 1, 1), testNow, ErrStaleNonce)
}

func TestTombstoneOutlivesEveryReplay(t *testing.T) {
	s := newTestStore(t, nil)
	// The offer with the latest possible expiry among those made by testNow.
	offer := testEnvelope(KindOffer, 1, 1, 1)
	offer.ExpiresAtUnix = testNow + 1000
	testSign(offer)
	cancel := testEnvelope(KindOfferCancel, 1, 1, 2)
	cancel.ExpiresAtUnix = testNow + 1
	put(t, s, testSign(cancel), testNow, nil)

	for _, now := range []uint64{testNow, testNow + 1, testNow + 999} {
		s.Prune(now)
		put(t, s, offer, now, ErrStaleNonce)
	}
	wantMakers(t, s, testNow+1)
	put(t, s, offer, testNow+1000, ErrExpired)
	s.Prune(testNow + 1000)
	if len(s.books) != 0 {
		t.Error("the tombstone outlived its use")
	}

	// A replaced offer is not replayable after its replacement expires either.
	s = newTestStore(t, nil)
	put(t, s, offer, testNow, nil)
	short := testEnvelope(KindOffer, 1, 1, 2)
	short.ExpiresAtUnix = testNow + 1
	put(t, s, testSign(short), testNow, nil)
	s.Prune(testNow + 1)
	put(t, s, offer, testNow+1, ErrStaleNonce)

	// A maker whose clock runs ahead is covered by that clock.
	s = newTestStore(t, nil)
	ahead := testEnvelope(KindOfferCancel, 1, 1, 2)
	ahead.Timestamp, ahead.ExpiresAtUnix = testNow+400, testNow+900
	put(t, s, testSign(ahead), testNow, nil)
	old := testEnvelope(KindOffer, 1, 1, 1)
	old.Timestamp, old.ExpiresAtUnix = testNow+400, testNow+1400
	put(t, s, testSign(old), testNow+1399, ErrStaleNonce)

	// Near the end of time the hold saturates.
	s = newTestStore(t, nil)
	late := testEnvelope(KindOfferCancel, 1, 1, 1)
	late.Timestamp, late.ExpiresAtUnix = math.MaxUint64-5, math.MaxUint64
	put(t, s, testSign(late), math.MaxUint64-5, nil)
	late.Kind, late.Nonce = KindOffer, 0
	put(t, s, testSign(late), math.MaxUint64-1, ErrStaleNonce)
}

func TestStoreExpiry(t *testing.T) {
	s := newTestStore(t, nil)
	for i := 1; i <= 3; i++ {
		e := testEnvelope(KindOffer, i, 1, 1)
		e.ExpiresAtUnix = testNow + uint64(10*i)
		put(t, s, testSign(e), testNow, nil)
	}
	wantMakers(t, s, testNow+9, 1, 2, 3)
	wantMakers(t, s, testNow+10, 2, 3) // not pruned yet, and hidden all the same
	first := testEnvelope(KindOffer, 1, 1, 1)
	first.ExpiresAtUnix = testNow + 10
	id := first.SigningDigest()
	if _, ok := s.Get(testBook(), id, testNow+9); !ok {
		t.Error("Get misses a live offer")
	}
	if _, ok := s.Get(testBook(), id, testNow+10); ok {
		t.Error("Get returns an expired offer")
	}
	if n := s.Prune(testNow + 20); n != 2 {
		t.Errorf("pruned %d, want 2", n)
	}
	if n := s.Prune(testNow + 20); n != 0 {
		t.Errorf("pruned %d more", n)
	}
	wantMakers(t, s, testNow, 3)
	if _, ok := s.Get(LocksTopic(testGenesis), id, testNow); ok || s.Snapshot(LocksTopic(testGenesis), testNow) == nil {
		t.Error("an unknown topic should read as empty")
	}
}

func TestStoreEviction(t *testing.T) {
	s := newTestStore(t, func(c *StoreConfig) { c.MaxRecordsPerTopic, c.MaxTombstonesPerTopic = 3, 2 })
	for i := 1; i <= 3; i++ {
		put(t, s, testEnvelope(KindOffer, i, 1, 2), testNow, nil)
	}
	if _, ok := s.Get(testBook(), testEnvelope(KindOffer, 1, 1, 2).SigningDigest(), testNow); !ok {
		t.Fatal("offer 1 is missing")
	}
	put(t, s, testEnvelope(KindOffer, 4, 1, 2), testNow, nil)
	wantMakers(t, s, testNow, 1, 3, 4) // 2 was the least recently used

	// The evicted offer may come back, and an older version of it may not.
	put(t, s, testEnvelope(KindOffer, 2, 1, 1), testNow, ErrStaleNonce)
	put(t, s, testEnvelope(KindOffer, 2, 1, 3), testNow, nil)
	wantMakers(t, s, testNow, 1, 2, 4)

	// Replacing a live offer evicts nothing.
	put(t, s, testEnvelope(KindOffer, 1, 1, 3), testNow, nil)
	wantMakers(t, s, testNow, 1, 2, 4)

	// Two unknown offers can be cancelled, a third cannot, a live one always can.
	put(t, s, testEnvelope(KindOfferCancel, 11, 1, 1), testNow, nil)
	put(t, s, testEnvelope(KindOfferCancel, 12, 1, 1), testNow, nil)
	put(t, s, testEnvelope(KindOfferCancel, 13, 1, 1), testNow, ErrTopicFull)
	for i, m := range []int{1, 2, 4} {
		put(t, s, testEnvelope(KindOfferCancel, m, 1, uint64(10+i)), testNow, nil)
	}
	// All five slots are tombstones now. None gives way.
	put(t, s, testEnvelope(KindOffer, 20, 1, 1), testNow, ErrTopicFull)
	for _, m := range []int{1, 2, 4, 11, 12} {
		put(t, s, testEnvelope(KindOffer, m, 1, 1), testNow, ErrStaleNonce)
	}
	late := testEnvelope(KindOffer, 20, 1, 1)
	late.Timestamp, late.ExpiresAtUnix = testNow+1000, testNow+1500
	put(t, s, testSign(late), testNow+1000, nil)
	wantMakers(t, s, testNow+1000, 20)
}

// An offer that reopened a cancelled slot can be evicted, and the slot still
// remembers the cancellation.
func TestEvictionKeepsReopenedTombstone(t *testing.T) {
	s := newTestStore(t, func(c *StoreConfig) { c.MaxRecordsPerTopic, c.MaxTombstonesPerTopic = 1, 1 })
	put(t, s, testEnvelope(KindOfferCancel, 1, 1, 2), testNow, nil)
	put(t, s, testEnvelope(KindOffer, 1, 1, 3), testNow, nil)
	put(t, s, testEnvelope(KindOffer, 2, 1, 1), testNow, nil)
	wantMakers(t, s, testNow, 2)
	put(t, s, testEnvelope(KindOffer, 3, 1, 1), testNow, nil)
	wantMakers(t, s, testNow, 3)
	put(t, s, testEnvelope(KindOffer, 1, 1, 1), testNow, ErrStaleNonce)
	put(t, s, testEnvelope(KindOfferCancel, 3, 1, 2), testNow, nil)
	put(t, s, testEnvelope(KindOffer, 4, 1, 1), testNow, ErrTopicFull)
}

func TestStoreTopicBound(t *testing.T) {
	s := newTestStore(t, func(c *StoreConfig) { c.MaxTopics = 2 })
	on := func(market uint8, created uint64) *Envelope {
		e := testEnvelope(KindOffer, 1, 1, 1)
		e.Topic, e.Timestamp, e.ExpiresAtUnix = PerpQuotesTopic(testGenesis, market), created, created+500
		return testSign(e)
	}
	put(t, s, on(1, testNow), testNow, nil)
	put(t, s, on(2, testNow), testNow, nil)
	put(t, s, on(3, testNow), testNow, ErrTooManyTopics)
	put(t, s, on(3, testNow+1000), testNow+1000, nil)
	if len(s.books) != 1 {
		t.Errorf("%d topics left, want 1", len(s.books))
	}
}

func TestSnapshotOrderAndIsolation(t *testing.T) {
	s := newTestStore(t, nil)
	rng := rand.New(rand.NewSource(1))
	for _, i := range rng.Perm(200) {
		kind := KindOffer
		if i%5 == 0 {
			kind = KindOfferCancel
		}
		e := testEnvelope(kind, i+1, 1, 1)
		e.Timestamp -= uint64(i % 3)
		put(t, s, testSign(e), testNow, nil)
	}
	snap, keys := s.Snapshot(testBook(), testNow), s.Keys(testBook(), testNow)
	if len(snap) != 200 || len(keys) != 200 {
		t.Fatalf("%d envelopes, %d keys", len(snap), len(keys))
	}
	for i := range snap {
		if snap[i].Key() != keys[i] || i > 0 && keys[i-1].Compare(keys[i]) >= 0 {
			t.Fatalf("out of order at %d", i)
		}
	}

	// Neither the caller's envelope nor a returned one is the stored one.
	e := testEnvelope(KindOffer, 999, 1, 1)
	put(t, s, e, testNow, nil)
	id := e.SigningDigest()
	e.Payload[0]++
	got, ok := s.Get(testBook(), id, testNow)
	if !ok || string(got.Payload) != "terms" {
		t.Fatal("the store shares the caller's payload")
	}
	got.Payload[0]++
	if got, _ = s.Get(testBook(), id, testNow); string(got.Payload) != "terms" {
		t.Error("the store shares its payload with the caller")
	}
}

func TestWindowLimiter(t *testing.T) {
	l, err := NewWindowLimiter(2, 10, 2)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range []struct {
		key  int
		now  uint64
		want bool
	}{
		{1, 100, true}, {1, 100, true}, {1, 100, false}, {1, 109, false},
		{1, 99, false}, // a clock that steps back opens no window
		{2, 109, true},
		{1, 110, true}, {1, 119, true}, {1, 119, false}, // opened at 110
		{3, 119, true},                                  // forgets 2, whose window is the oldest
		{1, 119, false},                                 // and not 1
		{2, 119, true}, {2, 119, true}, {2, 119, false}, // forgets 1
		{1, 119, true},
	} {
		if got := l.Allow(id32(c.key), c.now); got != c.want {
			t.Errorf("event %d: key %d at %d: %v, want %v", i, c.key, c.now, got, c.want)
		}
	}
	if len(l.keys) != 2 || l.order.Len() != 2 {
		t.Errorf("%d keys, %d windows, want 2", len(l.keys), l.order.Len())
	}
	for _, c := range [][3]int{{0, 1, 1}, {1, 0, 1}, {1, 1, 0}} {
		_, err := NewWindowLimiter(c[0], uint64(c[1]), c[2])
		wantErr(t, "limiter", err, ErrConfig)
	}
}

func TestStoreRateLimit(t *testing.T) {
	l, err := NewWindowLimiter(2, 60, 10)
	if err != nil {
		t.Fatal(err)
	}
	s := newTestStore(t, func(c *StoreConfig) { c.Limiter = l })
	first := testEnvelope(KindOffer, 1, 1, 1)
	put(t, s, first, testNow, nil)
	// Neither forgeries nor replays use up the maker's allowance.
	for i := 0; i < 5; i++ {
		forged := testEnvelope(KindOffer, 1, 2+i, 1)
		forged.Signature[0]++
		put(t, s, forged, testNow, ErrSignature)
		put(t, s, first, testNow, ErrDuplicate)
	}
	put(t, s, testEnvelope(KindOffer, 1, 2, 1), testNow, nil)
	put(t, s, testEnvelope(KindOffer, 1, 3, 1), testNow, ErrRateLimited)
	put(t, s, testEnvelope(KindOfferCancel, 1, 3, 1), testNow, ErrRateLimited)
	put(t, s, testEnvelope(KindOffer, 2, 1, 1), testNow, nil)
	// A live offer can be cancelled regardless, once.
	put(t, s, testEnvelope(KindOfferCancel, 1, 1, 2), testNow, nil)
	put(t, s, testEnvelope(KindOfferCancel, 1, 1, 3), testNow, ErrRateLimited)
	put(t, s, testEnvelope(KindOffer, 1, 3, 1), testNow+60, nil)
}

// checkStore verifies the bookkeeping of every topic.
func checkStore(t testing.TB, s *Store) {
	t.Helper()
	for _, b := range s.books {
		live, spare, tombs, envs := 0, 0, 0, 0
		for id, sl := range b.slots {
			if sl.id != id || b.queue[sl.heapIndex] != sl {
				t.Fatal("a slot is misfiled")
			}
			if sl.env != nil {
				envs++
				if b.byID[sl.key.ID] != sl || sl.env.ExpiresAtUnix > sl.holdUntil || sl.nonce != sl.env.Nonce {
					t.Fatal("a slot disagrees with its envelope")
				}
			}
			var want interface{}
			switch {
			case sl.env != nil && sl.env.Kind == KindOffer:
				live++
				want = b.live
			case sl.env == nil && !sl.cancelled:
				spare++
				want = b.spare
			}
			if want == nil && sl.in != nil || want != nil && want != interface{}(sl.in) {
				t.Fatal("a slot is on the wrong list")
			}
			if sl.cancelled {
				tombs++
			}
		}
		if live != b.live.Len() || spare != b.spare.Len() || tombs != b.tombs || envs != len(b.byID) || len(b.queue) != len(b.slots) {
			t.Fatal("the counts do not add up")
		}
		if live > b.maxLive || len(b.slots) > b.maxLive+b.maxTombs {
			t.Fatalf("over the bounds: %d live, %d slots", live, len(b.slots))
		}
	}
}

// Random traffic against one rule: once a cancellation is accepted, no envelope
// made by then with a nonce up to its own is ever accepted again.
func TestStoreRandomTraffic(t *testing.T) {
	t.Parallel()
	for seed := int64(0); seed < 20; seed++ {
		rng := rand.New(rand.NewSource(seed))
		s := newTestStore(t, func(c *StoreConfig) {
			c.Policy.MaxTTL = 50
			c.MaxRecordsPerTopic, c.MaxTombstonesPerTopic = 1+rng.Intn(8), 1+rng.Intn(8)
		})
		type mark struct{ nonce, until uint64 }
		cancelled := map[slotID]mark{}
		now, accepted := testNow, 0
		for i := 0; i < 3000; i++ {
			now += uint64(rng.Intn(3) / 2)
			kind := KindOffer
			if rng.Intn(4) == 0 {
				kind = KindOfferCancel
			}
			e := testEnvelope(kind, 1+rng.Intn(6), rng.Intn(4), uint64(rng.Intn(1+i/20)))
			e.Timestamp = now - uint64(rng.Intn(20))
			e.ExpiresAtUnix = now + 1 + uint64(rng.Intn(50))
			_, err := s.Put(testSign(e), now)
			id := slotID{e.MakerPubkey, e.OfferID}
			if err == nil {
				accepted++
				if m, ok := cancelled[id]; ok && e.Nonce <= m.nonce && e.Timestamp <= m.until {
					t.Fatalf("seed %d: accepted nonce %d after the cancellation at %d", seed, e.Nonce, m.nonce)
				}
				if kind == KindOfferCancel {
					cancelled[id] = mark{e.Nonce, now}
				}
			}
			if rng.Intn(10) == 0 {
				if keys := s.Keys(testBook(), now); len(keys) > 0 {
					s.Get(testBook(), keys[rng.Intn(len(keys))].ID, now)
				}
			}
			if rng.Intn(50) == 0 {
				s.Prune(now)
			}
			checkStore(t, s)
		}
		if accepted < 100 {
			t.Errorf("seed %d: only %d envelopes accepted", seed, accepted)
		}
	}
}

func TestStoreConcurrent(t *testing.T) {
	t.Parallel()
	l, err := NewWindowLimiter(1000, 5, 64)
	if err != nil {
		t.Fatal(err)
	}
	s := newTestStore(t, func(c *StoreConfig) {
		c.Limiter, c.MaxRecordsPerTopic, c.MaxTombstonesPerTopic, c.MaxTopics = l, 32, 32, 3
	})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(g)))
			for i := 0; i < 400; i++ {
				now := testNow + uint64(i/4)
				e := testEnvelope(KindOffer+EnvelopeKind(rng.Intn(4)/3), 1+rng.Intn(20), rng.Intn(4), uint64(i))
				e.Topic = PerpQuotesTopic(testGenesis, uint8(rng.Intn(4)))
				e.ExpiresAtUnix = now + 1 + uint64(rng.Intn(20))
				if key, err := s.Put(testSign(e), now); err == nil {
					s.Get(e.Topic, key.ID, now)
				}
				switch rng.Intn(8) {
				case 0:
					s.Snapshot(e.Topic, now)
				case 1:
					if _, err := NewIndex(s.Keys(e.Topic, now)); err != nil {
						t.Error(err)
					}
				case 2:
					s.Prune(now)
				}
			}
		}(g)
	}
	wg.Wait()
	checkStore(t, s)
}

// Only one of several identical envelopes in flight is stored and charged.
func TestStoreConcurrentDuplicates(t *testing.T) {
	l, err := NewWindowLimiter(1, 60, 4)
	if err != nil {
		t.Fatal(err)
	}
	// Hold every caller at the signature until all have passed the first check.
	const n = 8
	var gate sync.WaitGroup
	gate.Add(n)
	s := newTestStore(t, func(c *StoreConfig) {
		c.Limiter = l
		c.Policy.Verifier = VerifierFunc(func(p, d [32]byte, sig [64]byte) bool {
			gate.Done()
			gate.Wait()
			return testVerifier(p, d, sig)
		})
	})
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			_, err := s.Put(testEnvelope(KindOffer, 1, 1, 1), testNow)
			errs <- err
		}()
	}
	stored := 0
	for i := 0; i < n; i++ {
		if err := <-errs; err == nil {
			stored++
		} else {
			wantErr(t, "a copy", err, ErrDuplicate)
		}
	}
	if stored != 1 {
		t.Errorf("stored %d times", stored)
	}
}

// Fingerprints and wire format

func hashID(i int) [32]byte { return sha256.Sum256([]byte{byte(i), byte(i >> 8), byte(i >> 16)}) }

func TestFingerprint(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(3))
	ids := make([][32]byte, 300)
	sum := new(big.Int)
	for i := range ids {
		rng.Read(ids[i][:])
		if i < 3 {
			ids[i] = [32]byte{} // carries through every limb
			for j := range ids[i] {
				ids[i][j] = 0xff
			}
		}
		var be [32]byte
		for j, c := range ids[i] {
			be[31-j] = c
		}
		sum.Add(sum, new(big.Int).SetBytes(be[:]))
	}
	// The definition, written out with big integers. 300 is 0x82 0x2c as a varint.
	sum.Mod(sum, new(big.Int).Lsh(big.NewInt(1), 256))
	pre := make([]byte, 32)
	for i, c := range sum.Bytes() {
		pre[len(sum.Bytes())-1-i] = c
	}
	h := sha256.Sum256(append(pre, 0x82, 0x2c))

	for round := 0; round < 10; round++ {
		var a, left, right Accumulator
		cut := rng.Intn(len(ids))
		for i, id := range ids {
			a.Add(id)
			if i < cut {
				left.Add(id)
			} else {
				right.Add(id)
			}
		}
		if f := a.Fingerprint(); !bytes.Equal(f[:], h[:16]) {
			t.Fatalf("round %d: fingerprint %x, want %x", round, f, h[:16])
		}
		whole := right
		whole.Combine(left)
		if whole != a {
			t.Fatal("parts do not combine to the whole")
		}
		whole.Remove(right)
		if whole != left {
			t.Fatal("removing a part does not leave the other")
		}
		rng.Shuffle(len(ids), func(i, j int) { ids[i], ids[j] = ids[j], ids[i] })
	}

	// The count tells sets with equal sums apart.
	var zero Accumulator
	zero.Add([32]byte{})
	if zero.Fingerprint() == (Accumulator{}).Fingerprint() {
		t.Error("the zero ID does not count")
	}

	seen := make(map[[32]byte]bool, len(ids))
	keys := make([]RecordKey, 0, len(ids))
	for i, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		keys = append(keys, RecordKey{uint64(i / 7), id})
	}
	x, err := NewIndex(keys)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		lo := rng.Intn(len(keys) + 1)
		hi := lo + rng.Intn(len(keys)+1-lo)
		var a Accumulator
		for _, k := range x.keys[lo:hi] {
			a.Add(k.ID)
		}
		if x.fingerprint(lo, hi) != a.Fingerprint() {
			t.Fatalf("range %d to %d has the wrong fingerprint", lo, hi)
		}
	}
}

func TestVarint(t *testing.T) {
	for _, c := range []struct {
		v    uint64
		want string
	}{
		{0, "00"}, {1, "01"}, {127, "7f"}, {128, "8100"}, {300, "822c"}, {16383, "ff7f"}, {16384, "818000"},
		{1 << 63, "81808080808080808000"}, {math.MaxUint64, "81ffffffffffffffff7f"},
	} {
		b := appendVarint(nil, c.v)
		if hex.EncodeToString(b) != c.want {
			t.Errorf("%d encodes to %x, want %s", c.v, b, c.want)
		}
		d := decoder{b: b}
		if v, err := d.varint(); err != nil || v != c.v || len(d.b) != 0 {
			t.Errorf("%x decodes to %d, %v", b, v, err)
		}
	}
	for in, want := range map[string]error{
		"":                       ErrTruncated,
		"81":                     ErrTruncated,
		"8000":                   ErrVarint,
		"8001":                   ErrVarint,
		"80808001":               ErrVarint,
		"82808080808080808000":   ErrVarint, // 2^64
		"81ffffffffffffffffff7f": ErrVarint,
	} {
		b, err := hex.DecodeString(in)
		if err != nil {
			t.Fatal(err)
		}
		d := decoder{b: b}
		_, err = d.varint()
		wantErr(t, in, err, want)
	}
}

// Init messages of the protocol's JavaScript reference implementation for records
// i = 0 to n-1 with timestamp 1000+200*(i/4) and ID SHA-256(byte(i)).
func TestReferenceMessages(t *testing.T) {
	for n, want := range map[int]string{
		3: "61000002034bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01ddbc1b4c900ffe48d575b5da5c638040125f65db0fe3e24494b76ea986457d986",
		40: "61876901db01a582adbe8b80c3953814fcaf6703037b814901e5010174b67e617611ed2668f6efad5d45518149012b01a4a09a5af358" +
			"cb136aed745952fb95b9814900019ca52d473a1e7dac7f352fdcbcb188400101ef010106a38419f9ad3e2e2d70dcacebf46d814901c501" +
			"adab9fd12af59dfa0aa9c32bb6eab2468149017c0156e46de8ecc8f104dc3a2db460fd496681490001b5bbd79c0a182f3962c64e4156eb" +
			"29c50101680160b48831b12150991e9fca42e3da6cec8149000141fd42ceb8e7ad312a2e4e69eca741ae0101bd01d71b56d75e6efa6a7b" +
			"6cf593c8421a5e8149000154f247d88a27ca599c3b67e3ac8a264d01018a01feb98d8ea59e26c46b6fbd7e0a6617468149000147a2b198" +
			"21c9015872db3d7e70a7cc7c010195013bc0cf30e4e8daa6ad919c659df54de20000011b8b9591c5961384192f492e61a62171",
	} {
		var keys []RecordKey
		for i := 0; i < n; i++ {
			keys = append(keys, RecordKey{uint64(1000 + 200*(i/4)), sha256.Sum256([]byte{byte(i)})})
		}
		msg, err := newTestReconciler(t, keys, 0).Init()
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(msg) != want {
			t.Errorf("%d records:\n got %x\nwant %s", n, msg, want)
		}
	}
}

func at(timestamp uint64, prefix ...byte) Bound {
	b := Bound{Key: RecordKey{Timestamp: timestamp}}
	copy(b.Key.ID[:], prefix)
	return b
}

func TestMessageRoundTrip(t *testing.T) {
	full := hashID(1)
	ranges := []Range{
		{Min: at(0), Max: at(0, 0, 5), Mode: ModeSkip},
		{Min: at(0, 0, 5), Max: at(0, full[:]...), Mode: ModeFingerprint, Fingerprint: Fingerprint{1, 2}},
		{Min: at(0, full[:]...), Max: at(1000), Mode: ModeIdList, IDs: [][32]byte{}},
		{Min: at(1000), Max: at(math.MaxUint64 - 1), Mode: ModeIdList, IDs: [][32]byte{hashID(2), hashID(3)}},
		{Min: at(math.MaxUint64 - 1), Max: Infinity(), Mode: ModeSkip},
	}
	for n := 0; n <= len(ranges); n++ {
		msg, err := EncodeMessage(ranges[:n])
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeMessage(msg)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != n || n > 0 && !reflect.DeepEqual(got, ranges[:n]) {
			t.Errorf("%d ranges decode to %+v", n, got)
		}
	}

	many := make([]Range, MaxRanges+1)
	for i := range many {
		many[i] = Range{Min: at(uint64(i)), Max: at(uint64(i + 1))}
	}
	if _, err := EncodeMessage(many[:MaxRanges]); err != nil {
		t.Error(err)
	}
	for _, c := range []struct {
		name   string
		ranges []Range
		want   error
	}{
		{"gap at the start", []Range{{Min: at(1), Max: at(2)}}, ErrBoundOrder},
		{"gap", []Range{{Max: at(1)}, {Min: at(2), Max: at(3)}}, ErrBoundOrder},
		{"empty range", []Range{{Max: at(0)}}, ErrBoundOrder},
		{"after infinity", []Range{{Max: Infinity()}, {Min: Infinity(), Max: Infinity()}}, ErrBoundOrder},
		{"reserved timestamp", []Range{{Max: at(math.MaxUint64)}}, ErrBound},
		{"mode", []Range{{Max: at(1), Mode: 3}}, ErrMode},
		{"too many ranges", many, ErrTooManyRanges},
		{"too many IDs", []Range{{Max: at(1), Mode: ModeIdList, IDs: make([][32]byte, MaxFrameBytes/32)}}, ErrOversized},
		{"just too large", []Range{
			{Max: at(1), Mode: ModeIdList, IDs: make([][32]byte, MaxFrameBytes/32-1)},
			{Min: at(1), Max: at(2), Mode: ModeFingerprint}, {Min: at(2), Max: at(3), Mode: ModeFingerprint},
		}, ErrOversized},
	} {
		_, err := EncodeMessage(c.ranges)
		wantErr(t, c.name, err, c.want)
	}
}

func TestDecodeRejects(t *testing.T) {
	fp, id := strings.Repeat("11", 16), strings.Repeat("22", 32)
	for _, c := range []struct {
		name, in string
		want     error
	}{
		{"empty", "", ErrTruncated},
		{"version 0", "60", ErrVersion},
		{"version 2", "62000000", ErrVersion},
		{"no prefix length", "6101", ErrTruncated},
		{"no mode", "610200", ErrTruncated},
		{"short prefix", "610103aabb", ErrTruncated},
		{"long prefix", "610121" + id + "2200", ErrBound},
		{"huge prefix", "610181ffffffffffffffff7f", ErrBound},
		{"infinity with a prefix", "610001aa00", ErrBound},
		{"offset not canonical", "6180010000", ErrVarint},
		{"prefix length not canonical", "6102800000", ErrVarint},
		{"mode not canonical", "6102008000", ErrVarint},
		{"count not canonical", "610000028000", ErrVarint},
		{"offset overflows", "61828080808080808080000000", ErrVarint},
		{"reserved timestamp", "6181ffffffffffffffff7f0000", nil}, // 1 + 2^64-2, the last valid one
		{"timestamps overflow", "61020000" + "81ffffffffffffffff7f0000", ErrBound},
		{"mode 3", "61000003", ErrMode},
		{"mode 256", "6100008200", ErrMode},
		{"no fingerprint", "61000001", ErrTruncated},
		{"short fingerprint", "61000001" + fp[:30], ErrTruncated},
		{"no count", "61000002", ErrTruncated},
		{"no IDs", "6100000201", ErrTruncated},
		{"short ID", "6100000201" + id[:62], ErrTruncated},
		{"fewer IDs than announced", "6100000202" + id, ErrTruncated},
		{"absurd count", "6100000281ffffffffffffffff7f" + id, ErrTruncated},
		{"trailing byte", "6100000000", ErrTrailing},
		{"range after infinity", "61000000000000", ErrTrailing},
		{"more IDs than announced", "6100000201" + id + id, ErrTrailing},
		{"empty first range", "61010000", ErrBoundOrder},
		{"equal bounds", "61020000" + "010000", ErrBoundOrder},
		{"descending prefix", "610201bb00" + "0101aa00", ErrBoundOrder},
		{"equal but for zeros", "610201bb00" + "0102bb0000", ErrBoundOrder},
	} {
		b, err := hex.DecodeString(c.in)
		if err != nil {
			t.Fatal(c.name, err)
		}
		_, err = DecodeMessage(b)
		wantErr(t, c.name, err, c.want)

		// The session refuses it too, and ends.
		if c.want == nil {
			continue
		}
		r := newTestReconciler(t, nil, 0)
		reply, have, need, done, err := r.Step(b)
		wantErr(t, c.name+" in a session", err, c.want)
		if reply != nil || have != nil || need != nil || done {
			t.Errorf("%s: results came with the error", c.name)
		}
		_, _, _, _, err = r.Step([]byte{ProtocolVersion})
		wantErr(t, "after "+c.name, err, ErrSessionState)
	}

	_, err := DecodeMessage(make([]byte, MaxFrameBytes+1))
	wantErr(t, "oversized", err, ErrOversized)
	skips := append([]byte{ProtocolVersion}, bytes.Repeat([]byte{2, 0, 0}, MaxRanges)...)
	_, err = DecodeMessage(skips)
	wantErr(t, "most ranges", err, nil)
	_, err = DecodeMessage(append(skips, 0, 0, 0))
	wantErr(t, "too many ranges", err, ErrTooManyRanges)

	// Others may send an ID prefix with its trailing zeros.
	got, err := DecodeMessage([]byte{ProtocolVersion, 2, 2, 0xaa, 0, 0})
	if err != nil || got[0].Max != at(1, 0xaa) {
		t.Errorf("prefix with a trailing zero: %+v, %v", got, err)
	}
}

// Every prefix and random damage must decode cleanly or fail cleanly, and what
// decodes must survive a round trip.
func TestDecodeDamaged(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(5))
	msg, err := newTestReconciler(t, randomKeys(rng, 500, 3), 0).Init()
	if err != nil {
		t.Fatal(err)
	}
	list, err := newTestReconciler(t, randomKeys(rng, 20, 3), 0).Init()
	if err != nil {
		t.Fatal(err)
	}
	check := func(b []byte) {
		ranges, err := DecodeMessage(b)
		if err != nil {
			return
		}
		again, err := EncodeMessage(ranges)
		if err != nil {
			t.Fatalf("%x decodes but does not encode: %v", b, err)
		}
		back, err := DecodeMessage(again)
		if err != nil || !reflect.DeepEqual(back, ranges) {
			t.Fatalf("%x does not survive a round trip: %v", b, err)
		}
	}
	for _, m := range [][]byte{msg, list} {
		for n := range m {
			check(m[:n])
		}
		for i := 0; i < 5000; i++ {
			b := append([]byte(nil), m...)
			for j := 0; j <= rng.Intn(3); j++ {
				b[rng.Intn(len(b))] = byte(rng.Intn(256))
			}
			check(b)
		}
	}
	for i := 0; i < 20000; i++ {
		b := make([]byte, 1+rng.Intn(40))
		for j := range b {
			b[j] = byte(rng.Intn(4)) // mostly small varints and valid modes
		}
		b[0] = ProtocolVersion
		check(b)
	}
}

// Reconciliation

func newTestReconciler(t testing.TB, keys []RecordKey, limit int) *Reconciler {
	t.Helper()
	x, err := NewIndex(keys)
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewReconciler(x, ReconcilerConfig{MaxMessageBytes: limit})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// randomKeys spreads n records over the given number of timestamps.
func randomKeys(rng *rand.Rand, n, timestamps int) []RecordKey {
	keys := make([]RecordKey, n)
	for i := range keys {
		keys[i].Timestamp = uint64(rng.Intn(timestamps))
		rng.Read(keys[i].ID[:])
	}
	return keys
}

// reconcile runs a session over shared records and those only one side has, and
// checks its result, the message sizes and that no ID is reported twice. It
// returns the number of round trips.
func reconcile(t *testing.T, shared, onlyA, onlyB []RecordKey, limitA, limitB int) int {
	t.Helper()
	join := func(x, y []RecordKey) []RecordKey { return append(append([]RecordKey(nil), x...), y...) }
	a := newTestReconciler(t, join(shared, onlyA), limitA)
	b := newTestReconciler(t, join(shared, onlyB), limitB)
	size := func(msg []byte, r *Reconciler) {
		if len(msg) > r.limit {
			t.Fatalf("message of %d bytes, limit %d", len(msg), r.limit)
		}
	}
	msg, err := a.Init()
	if err != nil {
		t.Fatal(err)
	}
	var have, need [][32]byte
	for round := 1; ; round++ {
		size(msg, a)
		reply, h, n, _, err := b.Step(msg)
		if err != nil {
			t.Fatalf("round %d, responder: %v", round, err)
		}
		if h != nil || n != nil {
			t.Fatal("the responder reports a difference")
		}
		size(reply, b)
		var done bool
		msg, h, n, done, err = a.Step(reply)
		if err != nil {
			t.Fatalf("round %d, initiator: %v", round, err)
		}
		have, need = append(have, h...), append(need, n...)
		if !done {
			continue
		}
		if msg != nil {
			t.Error("a message after the end")
		}
		sameIDs(t, "have", have, onlyA)
		sameIDs(t, "need", need, onlyB)
		_, _, _, _, err = a.Step(reply)
		wantErr(t, "a step after the end", err, ErrSessionState)
		return round
	}
}

func sameIDs(t *testing.T, what string, got [][32]byte, want []RecordKey) {
	t.Helper()
	left := map[[32]byte]bool{}
	for _, k := range want {
		left[k.ID] = true
	}
	for _, id := range got {
		if !left[id] {
			t.Fatalf("%s: %x is wrong or reported twice", what, id)
		}
		delete(left, id)
	}
	if len(left) != 0 {
		t.Fatalf("%s: %d of %d IDs are missing", what, len(left), len(want))
	}
}

func TestReconcile(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(11))
	k := func(n int) []RecordKey { return randomKeys(rng, n, 1000) }
	same := func(n int) []RecordKey { return randomKeys(rng, n, 1) }
	// IDs that differ in their last bytes only, where a split needs 31 or 32 bytes.
	deep := func(n, from int) []RecordKey {
		keys := make([]RecordKey, n)
		for i := range keys {
			keys[i] = RecordKey{42, id32(from + i)}
		}
		return keys
	}
	for _, c := range []struct {
		name                 string
		shared, onlyA, onlyB []RecordKey
		maxRounds            int
	}{
		{"both empty", nil, nil, nil, 1},
		{"initiator empty", nil, nil, k(10), 1},
		{"responder empty", nil, k(10), nil, 1},
		{"initiator empty, many", nil, nil, k(1500), 1},
		{"responder empty, many", nil, k(1500), nil, 2},
		{"identical, few", k(20), nil, nil, 1},
		{"identical, many", k(2000), nil, nil, 1},
		{"disjoint, few", nil, k(20), k(20), 1},
		{"disjoint, many", nil, k(700), k(700), 3},
		{"one more at the initiator", k(1000), k(1), nil, 3},
		{"one more at the responder", k(1000), nil, k(1), 3},
		{"at the list threshold", k(IdListThreshold), nil, k(1), 2},
		{"above the list threshold", k(IdListThreshold + 1), k(1), k(1), 2},
		{"one timestamp", same(1000), same(40), same(40), 4},
		{"one timestamp, deep IDs", deep(1000, 0), deep(50, 2000), deep(50, 3000), 4},
		{"interleaved deep IDs", nil, deep(600, 0), deep(600, 600), 4},
		{"large", k(5000), k(600), k(900), 6}, // its IDs alone fill more than three messages
		{"zero key", []RecordKey{{}}, nil, k(50), 2},
	} {
		c := c
		t.Run(c.name, func(t *testing.T) {
			if n := reconcile(t, c.shared, c.onlyA, c.onlyB, 0, 0); n > c.maxRounds {
				t.Errorf("took %d rounds, want at most %d", n, c.maxRounds)
			}
		})
	}
}

func TestReconcileMessageLimits(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(13))
	for _, limits := range [][2]int{
		{MinMessageBytes, MinMessageBytes},
		{MinMessageBytes, MaxFrameBytes},
		{MaxFrameBytes, MinMessageBytes},
		{300, 1000},
		{5000, 700},
	} {
		for _, timestamps := range []int{1, 20, 100000} {
			shared := randomKeys(rng, 1200, timestamps)
			a, b := randomKeys(rng, 90, timestamps), randomKeys(rng, 130, timestamps)
			n := reconcile(t, shared, a, b, limits[0], limits[1])
			reconcile(t, nil, nil, shared, limits[0], limits[1])
			reconcile(t, nil, shared, nil, limits[0], limits[1])
			t.Logf("limits %v, %d timestamps: %d rounds", limits, timestamps, n)
		}
	}
}

func TestReconcileRandom(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(17))
	limit := func() int { return []int{0, MinMessageBytes, 600, 4096}[rng.Intn(4)] }
	for i := 0; i < 150; i++ {
		timestamps := []int{1, 3, 1 << 30}[i%3]
		k := func(max int) []RecordKey { return randomKeys(rng, rng.Intn(max), timestamps) }
		reconcile(t, k(1+rng.Intn(1500)), k(1+rng.Intn(100)), k(1+rng.Intn(100)), limit(), limit())
	}
}

// Two relays with different soft state agree after one session and a transfer.
func TestReconcileStores(t *testing.T) {
	a, b := newTestStore(t, nil), newTestStore(t, nil)
	for i := 1; i <= 120; i++ {
		e := testEnvelope(KindOffer, i, 1, 1)
		if i%3 != 0 {
			put(t, a, e, testNow, nil)
		}
		if i%4 != 0 {
			put(t, b, e, testNow, nil)
		}
	}
	// b has not heard of this one.
	put(t, a, testEnvelope(KindOfferCancel, 1, 1, 2), testNow, nil)

	topic := testBook()
	ra := newTestReconciler(t, a.Keys(topic, testNow), 0)
	rb := newTestReconciler(t, b.Keys(topic, testNow), 0)
	msg, err := ra.Init()
	for done := false; !done && err == nil; {
		var have, need [][32]byte
		if msg, _, _, _, err = rb.Step(msg); err != nil {
			break
		}
		msg, have, need, done, err = ra.Step(msg)
		for _, id := range have {
			e, ok := a.Get(topic, id, testNow)
			if !ok {
				t.Fatal("a lacks what it has")
			}
			put(t, b, e, testNow, nil)
		}
		for _, id := range need {
			e, ok := b.Get(topic, id, testNow)
			if !ok {
				// b dropped the offer when it took the cancellation.
				continue
			}
			if _, err := a.Put(e, testNow); err != nil && !errors.Is(err, ErrStaleNonce) {
				t.Fatal(err)
			}
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	// Ten of the 120 offers, the multiples of 12, were in neither store.
	if x, y := a.Snapshot(topic, testNow), b.Snapshot(topic, testNow); len(x) != 110 || !reflect.DeepEqual(x, y) {
		t.Errorf("the stores hold %d and %d envelopes, want the same 110", len(x), len(y))
	}
}

func TestSessionRules(t *testing.T) {
	r := newTestReconciler(t, nil, 0)
	if _, err := r.Init(); err != nil {
		t.Fatal(err)
	}
	_, err := r.Init()
	wantErr(t, "second Init", err, ErrSessionState)

	r = newTestReconciler(t, nil, 0)
	reply, _, _, done, err := r.Step([]byte{ProtocolVersion})
	if err != nil || !done || !bytes.Equal(reply, []byte{ProtocolVersion}) {
		t.Errorf("answer to an empty message: %x, %v, %v", reply, done, err)
	}
	_, err = r.Init()
	wantErr(t, "Init on a responder", err, ErrSessionState)

	// A peer that never agrees is cut off.
	x, err := NewIndex(randomKeys(rand.New(rand.NewSource(1)), 100, 5))
	if err != nil {
		t.Fatal(err)
	}
	if x.Len() != 100 {
		t.Errorf("Len is %d", x.Len())
	}
	r, err = NewReconciler(x, ReconcilerConfig{MaxRounds: 3})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Init(); err != nil {
		t.Fatal(err)
	}
	hostile, err := EncodeMessage([]Range{{Max: Infinity(), Mode: ModeFingerprint}})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, _, _, done, err := r.Step(hostile); err != nil || done {
			t.Fatalf("round %d: %v, %v", i, done, err)
		}
	}
	_, _, _, _, err = r.Step(hostile)
	wantErr(t, "round 4", err, ErrTooManyRounds)
	_, _, _, _, err = r.Step(hostile)
	wantErr(t, "round 5", err, ErrSessionState)

	// Repeated IDs are reported once, within a message and across messages.
	r = newTestReconciler(t, []RecordKey{{1, hashID(1)}}, 0)
	if _, err := r.Init(); err != nil {
		t.Fatal(err)
	}
	twice, err := EncodeMessage([]Range{
		{Max: at(5), Mode: ModeIdList, IDs: [][32]byte{hashID(2), hashID(2)}},
		{Min: at(5), Max: at(6), Mode: ModeIdList, IDs: [][32]byte{hashID(2), hashID(3)}},
		{Min: at(6), Max: Infinity(), Mode: ModeFingerprint},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, have, need, _, err := r.Step(twice)
	if err != nil || !reflect.DeepEqual(have, [][32]byte{hashID(1)}) || !reflect.DeepEqual(need, [][32]byte{hashID(2), hashID(3)}) {
		t.Errorf("have %x, need %x, %v", have, need, err)
	}
	_, have, need, _, err = r.Step(twice)
	if err != nil || have != nil || need != nil {
		t.Errorf("reported again: have %x, need %x, %v", have, need, err)
	}

	for _, keys := range [][]RecordKey{{{math.MaxUint64, hashID(1)}}, {{1, hashID(1)}, {2, hashID(2)}, {1, hashID(1)}}} {
		_, err := NewIndex(keys)
		wantErr(t, "index", err, ErrRecord)
	}
	_, err = NewReconciler(nil, ReconcilerConfig{})
	wantErr(t, "no index", err, ErrConfig)
	for _, cfg := range []ReconcilerConfig{
		{MaxMessageBytes: MinMessageBytes - 1}, {MaxMessageBytes: MaxFrameBytes + 1}, {MaxMessageBytes: -1}, {MaxRounds: -1},
	} {
		_, err := NewReconciler(x, cfg)
		wantErr(t, "config", err, ErrConfig)
	}
}

// Whatever arrives, a session answers within its limit or fails.
func TestReconcileHostile(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(19))
	x, err := NewIndex(randomKeys(rng, 800, 50))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2000; i++ {
		r, err := NewReconciler(x, ReconcilerConfig{MaxMessageBytes: []int{0, MinMessageBytes, 2000}[i%3]})
		if err != nil {
			t.Fatal(err)
		}
		if i%2 == 0 {
			if _, err := r.Init(); err != nil {
				t.Fatal(err)
			}
		}
		var ranges []Range
		var min Bound
		for n := rng.Intn(60); n > 0; n-- {
			max := min
			if rng.Intn(2) == 0 {
				max.Key.Timestamp += uint64(1 + rng.Intn(3))
			}
			max.Key.ID[rng.Intn(3)]++
			if max.Compare(min) <= 0 {
				continue
			}
			q := Range{Min: min, Max: max, Mode: Mode(rng.Intn(3))}
			if q.Mode == ModeIdList {
				q.IDs = make([][32]byte, rng.Intn(4))
			}
			ranges = append(ranges, q)
			min = max
		}
		msg, err := EncodeMessage(ranges)
		if err != nil {
			t.Fatal(err)
		}
		reply, _, _, _, err := r.Step(msg)
		if err != nil {
			t.Fatal(err)
		}
		if len(reply) > r.limit {
			t.Fatalf("reply of %d bytes, limit %d", len(reply), r.limit)
		}
		if reply != nil {
			if _, err := DecodeMessage(reply); err != nil {
				t.Fatalf("invalid reply: %v", err)
			}
		}
	}
}

type countLimiter struct {
	allow bool
	calls int
}

func (l *countLimiter) Allow(_ [32]byte, _ uint64) bool {
	l.calls++
	return l.allow
}

func TestReviewFixRegressions(t *testing.T) {
	// Stale concurrent now: after Prune or accepted Put at testNow+600,
	// a Put with now=testNow and ExpiresAtUnix=testNow+500 returns ErrExpired.
	s := newTestStore(t, nil)
	s.Prune(testNow + 600)
	stale := testEnvelope(KindOffer, 1, 1, 1) // ExpiresAtUnix = testNow+500
	put(t, s, stale, testNow, ErrExpired)

	s = newTestStore(t, nil)
	later := testEnvelope(KindOffer, 2, 1, 1)
	later.Timestamp, later.ExpiresAtUnix = testNow+600, testNow+1100
	put(t, s, testSign(later), testNow+600, nil)
	put(t, s, stale, testNow, ErrExpired)

	// Refused stale-nonce and rate-limited Puts do not prune expired entries,
	// and cancelling an already-expired live offer charges the limiter.
	lim := &countLimiter{allow: false}
	s = newTestStore(t, func(c *StoreConfig) { c.Limiter = lim })
	// Temporarily allow first insert.
	lim.allow = true
	exp := testEnvelope(KindOffer, 1, 1, 2)
	exp.ExpiresAtUnix = testNow + 10
	put(t, s, testSign(exp), testNow, nil)
	// Stale nonce at testNow+10 must not prune exp.
	put(t, s, testEnvelope(KindOffer, 1, 1, 1), testNow+10, ErrStaleNonce)
	if n := s.Prune(testNow + 10); n != 1 {
		t.Fatalf("expected stale-nonce refusal to leave 1 expired entry for Prune, got %d", n)
	}
	// Cancelling an already-expired live offer charges the limiter.
	lim.allow = true
	exp2 := testEnvelope(KindOffer, 1, 1, 3)
	exp2.Timestamp, exp2.ExpiresAtUnix = testNow+10, testNow+20
	put(t, s, testSign(exp2), testNow+10, nil)
	lim.allow = false
	before := lim.calls
	cancelExp := testEnvelope(KindOfferCancel, 1, 1, 4)
	cancelExp.Timestamp, cancelExp.ExpiresAtUnix = testNow+20, testNow+500
	put(t, s, testSign(cancelExp), testNow+20, ErrRateLimited)
	if lim.calls != before+1 {
		t.Fatalf("expected limiter charge on expired live cancel, got %d vs %d", lim.calls, before+1)
	}

	// NewIndex rejects duplicate record IDs across different timestamps.
	dupID := id32(77)
	_, err := NewIndex([]RecordKey{{Timestamp: 1, ID: dupID}, {Timestamp: 2, ID: dupID}})
	if !errors.Is(err, ErrRecord) {
		t.Fatalf("expected ErrRecord for duplicate ID across timestamps, got %v", err)
	}

	// NewReconciler rejects a zero-value Index instead of panicking.
	if _, err := NewReconciler(&Index{}, ReconcilerConfig{}); !errors.Is(err, ErrConfig) {
		t.Fatalf("expected ErrConfig for zero-value Index, got %v", err)
	}

	// A rejected Put that pruned expired tombstones advances lastNow so a delayed
	// concurrent Put cannot replay the cancelled offer.
	lim = &countLimiter{allow: true}
	s = newTestStore(t, func(c *StoreConfig) { c.Limiter = lim })
	cancelT := testEnvelope(KindOfferCancel, 5, 1, 2)
	cancelT.ExpiresAtUnix = testNow + 10
	put(t, s, testSign(cancelT), testNow, nil)
	lim.allow = false
	laterRejected := testEnvelope(KindOffer, 6, 1, 1)
	laterRejected.Timestamp, laterRejected.ExpiresAtUnix = testNow+1000, testNow+1500
	put(t, s, testSign(laterRejected), testNow+1000, ErrRateLimited)
	lim.allow = true
	replay := testEnvelope(KindOffer, 5, 1, 1)
	put(t, s, testSign(replay), testNow, ErrExpired)
}
