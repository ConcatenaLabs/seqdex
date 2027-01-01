package relaymesh

import (
	"bytes"
	"container/heap"
	"container/list"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
	"sync"
)

const (
	// MaxFrameBytes bounds one envelope payload and one reconciliation message.
	MaxFrameBytes = 64 << 10
	// DefaultMaxTTL is the longest an envelope may live, in seconds. It bounds the
	// announcement and not the order: a maker re-signs to keep an order listed.
	DefaultMaxTTL = 24 * 60 * 60

	DefaultMaxTopics             = 1024
	DefaultMaxRecordsPerTopic    = 4096
	DefaultMaxTombstonesPerTopic = 4096
)

const envelopeDomain = "SeqDEX/relaymesh/envelope/v1"

// Reasons an envelope is refused, for errors.Is.
var (
	ErrWrongGenesis  = errors.New("envelope is for another chain")
	ErrKind          = errors.New("unknown envelope kind")
	ErrZeroPubkey    = errors.New("maker pubkey is zero")
	ErrExpired       = errors.New("envelope has expired")
	ErrTTL           = errors.New("envelope outlives the maximum TTL")
	ErrTimestamp     = errors.New("envelope is not created before it expires")
	ErrPayload       = errors.New("payload is empty or oversized")
	ErrSignature     = errors.New("invalid envelope signature")
	ErrDuplicate     = errors.New("envelope is already stored")
	ErrStaleNonce    = errors.New("nonce does not supersede the last one")
	ErrRateLimited   = errors.New("maker exceeds its rate limit")
	ErrTopicFull     = errors.New("topic has no room")
	ErrTooManyTopics = errors.New("store has no room for another topic")
	ErrConfig        = errors.New("invalid configuration")
)

// RecordKey orders records by Timestamp, then by ID as a byte string.
type RecordKey struct {
	Timestamp uint64
	ID        [32]byte
}

// Compare returns -1, 0 or 1.
func (k RecordKey) Compare(o RecordKey) int {
	switch {
	case k.Timestamp < o.Timestamp:
		return -1
	case k.Timestamp > o.Timestamp:
		return 1
	}
	return bytes.Compare(k.ID[:], o.ID[:])
}

// EnvelopeKind tells an announcement from its withdrawal.
type EnvelopeKind uint8

const (
	// KindOffer announces what the topic carries: an offer, a lock notice, a maker
	// advertisement or a quote.
	KindOffer EnvelopeKind = iota + 1
	// KindOfferCancel withdraws the announcement with the same topic, maker and
	// OfferID.
	KindOfferCancel
)

// Envelope is the signed metadata around an opaque payload. The topic, maker and
// OfferID name one slot, and within a slot a higher Nonce replaces a lower one.
//
// A cancellation should expire no earlier than the offer it withdraws. Peers only
// pass it on until then, and one that never saw it would keep the offer.
type Envelope struct {
	Topic         Topic
	Kind          EnvelopeKind
	MakerPubkey   [32]byte // x-only
	OfferID       [32]byte
	Nonce         uint64
	Timestamp     uint64 // creation time, unix seconds
	ExpiresAtUnix uint64
	Payload       []byte
	Signature     [64]byte // over SigningDigest
}

// SigningDigest is the SHA-256 of these fields, each preceded by its length as 8
// big-endian bytes:
//
//	"SeqDEX/relaymesh/envelope/v1" | genesis | topic | kind_u8 | maker_pubkey
//	| offer_id | nonce_u64be | timestamp_u64be | expires_at_unix_u64be | payload
//
// It covers everything but the signature, so it also serves as the record ID: a
// second signature over the same envelope does not make a second record.
func (e *Envelope) SigningDigest() [32]byte {
	h := sha256.New()
	field := func(b []byte) {
		n := u64(uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	number := func(v uint64) {
		b := u64(v)
		field(b[:])
	}
	genesis := e.Topic.Genesis()
	field([]byte(envelopeDomain))
	field(genesis[:])
	field([]byte(e.Topic.String()))
	field([]byte{byte(e.Kind)})
	field(e.MakerPubkey[:])
	field(e.OfferID[:])
	number(e.Nonce)
	number(e.Timestamp)
	number(e.ExpiresAtUnix)
	field(e.Payload)
	var d [32]byte
	h.Sum(d[:0])
	return d
}

// Key is the record key of the envelope: its Timestamp and SigningDigest.
func (e *Envelope) Key() RecordKey {
	return RecordKey{Timestamp: e.Timestamp, ID: e.SigningDigest()}
}

func (e *Envelope) clone() *Envelope {
	c := *e
	c.Payload = append([]byte(nil), e.Payload...)
	return &c
}

func u64(v uint64) (b [8]byte) {
	binary.BigEndian.PutUint64(b[:], v)
	return b
}

// Verifier checks a signature, BIP-340 in production. It must be safe for
// concurrent use.
type Verifier interface {
	Verify(pubkey, digest [32]byte, sig [64]byte) bool
}

// VerifierFunc adapts a function to Verifier.
type VerifierFunc func(pubkey, digest [32]byte, sig [64]byte) bool

// Verify calls f.
func (f VerifierFunc) Verify(pubkey, digest [32]byte, sig [64]byte) bool {
	return f(pubkey, digest, sig)
}

// Policy is what a relay requires of every envelope, whatever it already stores.
type Policy struct {
	Genesis    [32]byte
	Verifier   Verifier // required
	MaxTTL     uint64   // seconds; zero is DefaultMaxTTL
	MaxPayload int      // bytes; zero is MaxFrameBytes, which is also the ceiling
}

func (p Policy) withDefaults() (Policy, error) {
	if p.Verifier == nil {
		return p, fmt.Errorf("%w: no signature verifier", ErrConfig)
	}
	if p.MaxPayload < 0 || p.MaxPayload > MaxFrameBytes {
		return p, fmt.Errorf("%w: MaxPayload %d", ErrConfig, p.MaxPayload)
	}
	if p.MaxTTL == 0 {
		p.MaxTTL = DefaultMaxTTL
	}
	if p.MaxPayload == 0 {
		p.MaxPayload = MaxFrameBytes
	}
	return p, nil
}

// Validate checks an envelope and its signature at unix time now. It holds no
// state, so it cannot judge the nonce; Store.Put does.
func (p Policy) Validate(e *Envelope, now uint64) error {
	p, err := p.withDefaults()
	if err != nil {
		return err
	}
	if err := p.checkFields(e, now); err != nil {
		return err
	}
	return p.checkSignature(e, e.SigningDigest())
}

func (p Policy) checkFields(e *Envelope, now uint64) error {
	switch {
	case e.Topic.Kind() == 0:
		return fmt.Errorf("%w: unset", ErrTopic)
	case e.Topic.Genesis() != p.Genesis:
		return fmt.Errorf("%w: %x", ErrWrongGenesis, e.Topic.Genesis())
	case e.Kind != KindOffer && e.Kind != KindOfferCancel:
		return fmt.Errorf("%w: %d", ErrKind, e.Kind)
	case e.MakerPubkey == [32]byte{}:
		return ErrZeroPubkey
	case len(e.Payload) == 0 || len(e.Payload) > p.MaxPayload:
		return fmt.Errorf("%w: %d bytes, limit %d", ErrPayload, len(e.Payload), p.MaxPayload)
	case e.ExpiresAtUnix <= now:
		return fmt.Errorf("%w: at %d, now %d", ErrExpired, e.ExpiresAtUnix, now)
	case e.ExpiresAtUnix-now > p.MaxTTL:
		return fmt.Errorf("%w: %d seconds left, limit %d", ErrTTL, e.ExpiresAtUnix-now, p.MaxTTL)
	case e.Timestamp >= e.ExpiresAtUnix:
		return fmt.Errorf("%w: created %d, expires %d", ErrTimestamp, e.Timestamp, e.ExpiresAtUnix)
	// Without a bound on the whole lifetime, an old offer dated to expire far ahead
	// would become admissible after the tombstone of its cancellation is gone.
	case e.ExpiresAtUnix-e.Timestamp > p.MaxTTL:
		return fmt.Errorf("%w: lifetime of %d seconds, limit %d", ErrTTL, e.ExpiresAtUnix-e.Timestamp, p.MaxTTL)
	}
	return nil
}

func (p Policy) checkSignature(e *Envelope, digest [32]byte) error {
	if !p.Verifier.Verify(e.MakerPubkey, digest, e.Signature) {
		return ErrSignature
	}
	return nil
}

// RateLimiter decides whether a maker may store one more envelope at unix time
// now, and counts it if so. The store calls it under its own lock, so it must not
// call the store back.
type RateLimiter interface {
	Allow(pubkey [32]byte, now uint64) bool
}

// WindowLimiter is a RateLimiter that allows each key limit events per fixed
// window. A key's window opens at its first event, so up to twice the limit can
// pass around the end of one.
//
// It tracks at most maxKeys keys and then forgets the oldest window first. Keys
// are free to make, so this does not bound a maker who uses many of them.
type WindowLimiter struct {
	mu      sync.Mutex
	limit   int
	window  uint64
	maxKeys int
	keys    map[[32]byte]*list.Element // of *keyWindow
	order   *list.List                 // oldest window first
}

type keyWindow struct {
	key   [32]byte
	start uint64
	used  int
}

// NewWindowLimiter allows limit events per window seconds.
func NewWindowLimiter(limit int, window uint64, maxKeys int) (*WindowLimiter, error) {
	if limit <= 0 || window == 0 || maxKeys <= 0 {
		return nil, fmt.Errorf("%w: limit %d, window %d, maxKeys %d", ErrConfig, limit, window, maxKeys)
	}
	return &WindowLimiter{
		limit: limit, window: window, maxKeys: maxKeys,
		keys: make(map[[32]byte]*list.Element), order: list.New(),
	}, nil
}

// Allow implements RateLimiter.
func (l *WindowLimiter) Allow(pubkey [32]byte, now uint64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	el := l.keys[pubkey]
	if el == nil {
		if len(l.keys) >= l.maxKeys {
			oldest := l.order.Front()
			delete(l.keys, oldest.Value.(*keyWindow).key)
			l.order.Remove(oldest)
		}
		el = l.order.PushBack(&keyWindow{key: pubkey, start: now})
		l.keys[pubkey] = el
	}
	w := el.Value.(*keyWindow)
	if now > w.start && now-w.start >= l.window {
		w.start, w.used = now, 0
		l.order.MoveToBack(el)
	}
	if w.used >= l.limit {
		return false
	}
	w.used++
	return true
}

// StoreConfig configures a Store. A zero bound means its default.
type StoreConfig struct {
	Policy  Policy
	Limiter RateLimiter // nil means no limit

	MaxTopics int
	// MaxRecordsPerTopic bounds live offers. One more evicts the least recently
	// used. Together with Policy.MaxPayload it bounds memory.
	MaxRecordsPerTopic int
	// MaxTombstonesPerTopic bounds cancellations of offers the store does not
	// hold.
	MaxTombstonesPerTopic int
}

// Store is the bounded soft state of a relay. It is safe for concurrent use.
// Successive calls should pass times that do not go backwards.
//
// Each cancelled slot (topic, maker, OfferID) remembers the highest nonce it
// accepted until every envelope the maker could have signed before has expired,
// and is never dropped earlier, whatever the pressure. When cancelled slots use
// up a topic's room, new slots are refused instead, and a live offer can always
// be cancelled because it already has its slot. Non-cancelled evicted offer
// slots keep their highest nonce in a spare LRU up to the combined
// MaxRecordsPerTopic + MaxTombstonesPerTopic slot cap; under pressure past that
// cap the oldest spare slot yields so offer churn cannot freeze a topic.
type Store struct {
	cfg StoreConfig

	mu      sync.RWMutex
	lastNow uint64
	books   map[Topic]*book
}

// NewStore returns an empty store.
func NewStore(cfg StoreConfig) (*Store, error) {
	var err error
	if cfg.Policy, err = cfg.Policy.withDefaults(); err != nil {
		return nil, err
	}
	for _, b := range []struct {
		v   *int
		def int
	}{
		{&cfg.MaxTopics, DefaultMaxTopics},
		{&cfg.MaxRecordsPerTopic, DefaultMaxRecordsPerTopic},
		{&cfg.MaxTombstonesPerTopic, DefaultMaxTombstonesPerTopic},
	} {
		if *b.v < 0 {
			return nil, fmt.Errorf("%w: negative bound %d", ErrConfig, *b.v)
		}
		if *b.v == 0 {
			*b.v = b.def
		}
	}
	return &Store{cfg: cfg, books: make(map[Topic]*book)}, nil
}

// Put validates an envelope at unix time now and stores a copy. A refused
// envelope leaves live entries and rate-limit state unchanged; capacity checks
// may prune already-expired entries.
//
// The maker's rate limit is charged last, so that neither a forgery nor a replay
// can use it up. Cancelling a live offer is free: the offer was already charged.
func (s *Store) Put(e *Envelope, now uint64) (RecordKey, error) {
	if err := s.cfg.Policy.checkFields(e, now); err != nil {
		return RecordKey{}, err
	}
	e = e.clone()
	key := e.Key()

	// Refuse what is already known before paying for the signature, and verify
	// that without holding the lock.
	s.mu.RLock()
	err := s.books[e.Topic].checkNonce(e, key, now)
	s.mu.RUnlock()
	if err != nil {
		return RecordKey{}, err
	}
	if err := s.cfg.Policy.checkSignature(e, key.ID); err != nil {
		return RecordKey{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if now < s.lastNow {
		now = s.lastNow
	}
	if e.ExpiresAtUnix <= now {
		return RecordKey{}, ErrExpired
	}
	b := s.books[e.Topic]
	if b != nil {
		if err := b.checkNonce(e, key, now); err != nil {
			return RecordKey{}, err
		}
	}
	if b == nil {
		if len(s.books) >= s.cfg.MaxTopics {
			if now > s.lastNow {
				s.lastNow = now
			}
			s.prune(now)
		}
		if len(s.books) >= s.cfg.MaxTopics {
			return RecordKey{}, fmt.Errorf("%w: limit %d", ErrTooManyTopics, s.cfg.MaxTopics)
		}
		b = newBook(s.cfg.MaxRecordsPerTopic, s.cfg.MaxTombstonesPerTopic)
	}
	if now > s.lastNow {
		s.lastNow = now
	}
	b.prune(now)
	if !b.hasRoom(e) {
		return RecordKey{}, ErrTopicFull
	}
	if s.cfg.Limiter != nil && !b.cancelsLive(e, now) && !s.cfg.Limiter.Allow(e.MakerPubkey, now) {
		return RecordKey{}, ErrRateLimited
	}
	// Everything the maker created up to now expires by then, by checkFields.
	hold := now
	if e.Timestamp > hold {
		hold = e.Timestamp
	}
	if hold += s.cfg.Policy.MaxTTL; hold < s.cfg.Policy.MaxTTL {
		hold = math.MaxUint64
	}
	b.insert(e, key, hold)
	s.books[e.Topic] = b
	return key, nil
}

// Get returns a copy of the unexpired envelope with that record ID and marks it
// as used.
func (s *Store) Get(t Topic, id [32]byte, now uint64) (*Envelope, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.books[t]
	if b == nil {
		return nil, false
	}
	sl := b.byID[id]
	if sl == nil || sl.env.ExpiresAtUnix <= now {
		return nil, false
	}
	b.relist(sl)
	return sl.env.clone(), true
}

// Snapshot returns copies of a topic's unexpired envelopes, cancellations
// included, in RecordKey order.
func (s *Store) Snapshot(t Topic, now uint64) []*Envelope {
	s.mu.RLock()
	defer s.mu.RUnlock()
	slots := s.books[t].current(now)
	out := make([]*Envelope, len(slots))
	for i, sl := range slots {
		out[i] = sl.env.clone()
	}
	return out
}

// Keys returns the record keys of Snapshot, for NewIndex.
func (s *Store) Keys(t Topic, now uint64) []RecordKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	slots := s.books[t].current(now)
	out := make([]RecordKey, len(slots))
	for i, sl := range slots {
		out[i] = sl.key
	}
	return out
}

// Prune drops everything that has expired at unix time now and returns how many
// envelopes that was. Put prunes the topic it writes to, so this is only needed
// for quiet ones.
func (s *Store) Prune(now uint64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now > s.lastNow {
		s.lastNow = now
	}
	return s.prune(now)
}

func (s *Store) prune(now uint64) int {
	n := 0
	for t, b := range s.books {
		n += b.prune(now)
		if len(b.slots) == 0 {
			delete(s.books, t)
		}
	}
	return n
}

type slotID struct{ maker, offer [32]byte }

// slot is in exactly one state:
//
//	live       env is an offer                  listed in book.live
//	cancelled  env is a cancellation, or gone   not listed
//	spare      env is gone, never cancelled     listed in book.spare
//
// A cancelled slot that a higher nonce reopened is live but keeps the cancelled
// mark, and returns to the cancelled state when that offer goes.
type slot struct {
	id        slotID
	env       *Envelope // nil once expired or evicted
	key       RecordKey // of env
	nonce     uint64
	cancelled bool
	holdUntil uint64 // no earlier than env.ExpiresAtUnix

	heapIndex int
	in        *list.List // nil when not listed
	el        *list.Element
}

// due is when the slot next changes by itself.
func (s *slot) due() uint64 {
	if s.env != nil {
		return s.env.ExpiresAtUnix
	}
	return s.holdUntil
}

// book is one topic. A nil book reads as an empty one.
type book struct {
	maxLive, maxTombs int

	slots map[slotID]*slot
	byID  map[[32]byte]*slot // slots with an env
	queue dueQueue           // all slots
	live  *list.List         // least recently used first
	spare *list.List         // oldest first
	tombs int                // slots marked cancelled
}

func newBook(maxLive, maxTombs int) *book {
	return &book{
		maxLive: maxLive, maxTombs: maxTombs,
		slots: make(map[slotID]*slot), byID: make(map[[32]byte]*slot),
		live: list.New(), spare: list.New(),
	}
}

func (b *book) find(e *Envelope) *slot {
	return b.slots[slotID{e.MakerPubkey, e.OfferID}]
}

func (b *book) checkNonce(e *Envelope, key RecordKey, now uint64) error {
	if b == nil {
		return nil
	}
	s := b.find(e)
	if s == nil || s.holdUntil <= now {
		return nil
	}
	if s.env != nil && s.key == key {
		return ErrDuplicate
	}
	if e.Nonce <= s.nonce {
		return fmt.Errorf("%w: %d after %d", ErrStaleNonce, e.Nonce, s.nonce)
	}
	return nil
}

func (b *book) cancelsLive(e *Envelope, now uint64) bool {
	s := b.find(e)
	return e.Kind == KindOfferCancel && s != nil && s.in == b.live && s.env != nil && s.env.ExpiresAtUnix > now
}

// hasRoom reports whether insert can keep the bounds without dropping a cancelled
// slot.
func (b *book) hasRoom(e *Envelope) bool {
	if b.find(e) != nil {
		return true
	}
	if e.Kind == KindOfferCancel && b.tombs >= b.maxTombs {
		return false
	}
	if len(b.slots) < b.maxLive+b.maxTombs || b.spare.Len() > 0 {
		return true
	}
	// The offer that insert evicts makes room if its slot can be reused.
	return e.Kind == KindOffer && b.live.Len() >= b.maxLive && !b.live.Front().Value.(*slot).cancelled
}

func (b *book) insert(e *Envelope, key RecordKey, hold uint64) {
	s := b.find(e)
	if e.Kind == KindOffer && b.live.Len() >= b.maxLive && (s == nil || s.in != b.live) {
		b.dropEnvelope(b.live.Front().Value.(*slot))
	}
	if s == nil {
		if len(b.slots) >= b.maxLive+b.maxTombs {
			b.remove(b.spare.Front().Value.(*slot))
		}
		s = &slot{id: slotID{e.MakerPubkey, e.OfferID}}
		b.slots[s.id] = s
		s.env = e // due needs it
		heap.Push(&b.queue, s)
	} else if s.env != nil {
		delete(b.byID, s.key.ID)
	}
	s.env, s.key, s.nonce = e, key, e.Nonce
	b.byID[key.ID] = s
	if hold > s.holdUntil {
		s.holdUntil = hold
	}
	if e.Kind == KindOfferCancel && !s.cancelled {
		s.cancelled = true
		b.tombs++
	}
	heap.Fix(&b.queue, s.heapIndex)
	b.relist(s)
}

// relist moves a slot to the end of the list its state calls for.
func (b *book) relist(s *slot) {
	if s.in != nil {
		s.in.Remove(s.el)
	}
	s.in, s.el = nil, nil
	switch {
	case s.env != nil && s.env.Kind == KindOffer:
		s.in = b.live
	case s.env == nil && !s.cancelled:
		s.in = b.spare
	default:
		return
	}
	s.el = s.in.PushBack(s)
}

// dropEnvelope forgets the envelope and keeps the nonce.
func (b *book) dropEnvelope(s *slot) {
	delete(b.byID, s.key.ID)
	s.env = nil
	heap.Fix(&b.queue, s.heapIndex)
	b.relist(s)
}

func (b *book) remove(s *slot) {
	heap.Remove(&b.queue, s.heapIndex)
	if s.in != nil {
		s.in.Remove(s.el)
	}
	if s.cancelled {
		b.tombs--
	}
	delete(b.slots, s.id)
}

func (b *book) prune(now uint64) int {
	n := 0
	for len(b.queue) > 0 && b.queue[0].due() <= now {
		if s := b.queue[0]; s.env != nil {
			b.dropEnvelope(s)
			n++
		} else {
			b.remove(s)
		}
	}
	return n
}

// current returns the slots with an unexpired envelope in RecordKey order.
func (b *book) current(now uint64) []*slot {
	if b == nil {
		return nil
	}
	out := make([]*slot, 0, len(b.byID))
	for _, s := range b.byID {
		if s.env.ExpiresAtUnix > now {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key.Compare(out[j].key) < 0 })
	return out
}

// dueQueue is a heap.Interface with the earliest due slot first.
type dueQueue []*slot

func (q dueQueue) Len() int           { return len(q) }
func (q dueQueue) Less(i, j int) bool { return q[i].due() < q[j].due() }
func (q dueQueue) Swap(i, j int) {
	q[i], q[j] = q[j], q[i]
	q[i].heapIndex, q[j].heapIndex = i, j
}

func (q *dueQueue) Push(x interface{}) {
	s := x.(*slot)
	s.heapIndex = len(*q)
	*q = append(*q, s)
}

func (q *dueQueue) Pop() interface{} {
	old := *q
	s := old[len(old)-1]
	old[len(old)-1] = nil
	*q = old[:len(old)-1]
	return s
}
