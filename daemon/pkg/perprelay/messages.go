// Package perprelay carries perpetuals over the SeqDEX relay mesh: the signed
// clearing offers and quotes makers gossip, the adaptor crossing that settles two
// vaults against each other, and the keyless watchtower that answers stale exits.
//
// It does no I/O, reads no clock and holds no private key. Callers supply the
// time, the oracle feeds, the signature checks and the network.
package perprelay

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"sort"
	"sync"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

const (
	// MinFeeBPS is the protocol floor of a vault's taker fee tier.
	MinFeeBPS = perpmath.TakerBPS
	// MaxReserveAtoms bounds an advertised clearing reserve.
	MaxReserveAtoms = perpmath.MaxMoney
	// MinLiqBondAtoms is $100 in a settlement asset of 6 decimals. An asset of 8
	// decimals needs 100 times as much, which perpmath.Vault checks: an offer does
	// not say how many decimals its asset has.
	MinLiqBondAtoms = 100_000_000
	MaxLiqBondAtoms = 1_000_000_000_000_000

	DefaultMaxMakers          = 4096
	DefaultMaxQuotesPerMarket = 4096

	maxBPS = 10_000

	offerDomain = "SeqDEX/perp/maker-offer"
	quoteDomain = "SeqDEX/perp/quote"
)

// Reasons a message is refused, for errors.Is.
var (
	ErrConfig     = errors.New("invalid configuration")
	ErrEncoding   = errors.New("malformed message encoding")
	ErrZeroKey    = errors.New("public key is zero")
	ErrAsset      = errors.New("settlement asset is zero")
	ErrCollateral = errors.New("invalid collateral mask")
	ErrCapacity   = errors.New("reserve capacity out of range")
	ErrLiqBond    = errors.New("liquidation bond out of range")
	ErrFee        = errors.New("invalid fee")
	ErrMarket     = errors.New("invalid market")
	ErrSide       = errors.New("invalid quote side")
	ErrPrice      = errors.New("price out of range")
	ErrSize       = errors.New("size out of range")
	ErrMargin     = errors.New("initial margin ceiling out of range")
	ErrQuoteID    = errors.New("quote id is zero")
	ErrSession    = errors.New("session flag disagrees with the oracle")
	ErrCollar     = errors.New("price outside the closed session collar")
	ErrFeed       = errors.New("missing or invalid oracle feed")
	ErrExpired    = errors.New("expired")
	ErrTTL        = errors.New("expiry is beyond the maximum TTL")
	ErrSignature  = errors.New("invalid signature")
	ErrStaleSeq   = errors.New("sequence number does not supersede the last one")
	ErrFull       = errors.New("no room")
)

// SchnorrVerifier checks a BIP-340 signature by an x-only key over a digest. It
// must be safe for concurrent use. relaymesh.VerifierFunc adapts a function.
type SchnorrVerifier = relaymesh.Verifier

// MakersTopic is the topic of ClearingVaultOffer.
func MakersTopic(genesis [32]byte) relaymesh.Topic {
	return relaymesh.PerpMakersTopic(genesis)
}

// QuotesTopic is the topic of PerpQuote. A market's USD and BTC quotes share it.
func QuotesTopic(genesis [32]byte, marketID uint8) (relaymesh.Topic, error) {
	if int(marketID) >= perpmath.MarketCount {
		return relaymesh.Topic{}, fmt.Errorf("%w: %d", ErrMarket, marketID)
	}
	return relaymesh.PerpQuotesTopic(genesis, marketID), nil
}

// Collateral is the set of collateral a clearing maker accepts.
type Collateral uint8

const (
	CollateralUSDC Collateral = 1 << iota
	CollateralUSDT
	CollateralSEQ
	CollateralL1BTC

	collateralAll = CollateralUSDC | CollateralUSDT | CollateralSEQ | CollateralL1BTC
)

// ClearingVaultOffer advertises the terms on which a maker opens vaults.
type ClearingVaultOffer struct {
	Maker        [32]byte // x-only
	SettleAsset  [32]byte // asset id in internal byte order
	ReserveAtoms uint64
	Collateral   Collateral
	LiqBondAtoms uint64
	FeeBPS       uint16
	ExpiresAt    uint64 // unix seconds
	SeqNo        uint64 // strictly increasing per maker
	Signature    [64]byte
}

// Side is the side of the book a quote rests on.
type Side uint8

const (
	Bid Side = iota + 1
	Ask
)

// PerpQuote is a resting limit quote or a firm answer to a request for quotes.
type PerpQuote struct {
	Maker    [32]byte // x-only
	MarketID uint8
	// PricedInBTC quotes the synthetic cross-pair of MarketID and market 0.
	PricedInBTC bool
	Side        Side
	// PriceE8 is the price of one whole base unit in 1/10^8 USD, or in satoshis
	// when PricedInBTC.
	PriceE8   int64
	SizeAtoms int64 // base atoms of MarketID
	// MaxIMRBPS is the most initial margin the maker will ask for. It cannot be
	// less than the rate the protocol applies to MarketID, which doubles while the
	// session is closed.
	MaxIMRBPS uint16
	// StateSeqHint is the vault state the quote was made against. A higher hint
	// replaces the maker's quote with the same QuoteID.
	StateSeqHint uint64
	SessionOpen  bool
	ExpiresAt    uint64 // unix seconds
	QuoteID      [32]byte
	Signature    [64]byte
}

// Both messages are signed over the BIP-340 tagged hash of the genesis hash and
// body, and travel as body and signature. Fields are fixed width, in struct order,
// with little-endian integers.
const (
	offerBodyLen = 32 + 32 + 8 + 1 + 8 + 2 + 8 + 8
	quoteBodyLen = 32 + 1 + 1 + 1 + 8 + 8 + 2 + 8 + 1 + 8 + 32

	// OfferLen and QuoteLen are the encoded sizes.
	OfferLen = offerBodyLen + 64
	QuoteLen = quoteBodyLen + 64
)

func (o *ClearingVaultOffer) body() []byte {
	w := writer{make([]byte, 0, OfferLen)}
	w.bytes(o.Maker[:])
	w.bytes(o.SettleAsset[:])
	w.u64(o.ReserveAtoms)
	w.u8(uint8(o.Collateral))
	w.u64(o.LiqBondAtoms)
	w.u16(o.FeeBPS)
	w.u64(o.ExpiresAt)
	w.u64(o.SeqNo)
	return w.b
}

// Digest is what the maker signs.
func (o *ClearingVaultOffer) Digest(genesis [32]byte) [32]byte {
	return taggedHash(offerDomain, genesis[:], o.body())
}

// Encode returns the relay payload of the offer.
func (o *ClearingVaultOffer) Encode() []byte { return append(o.body(), o.Signature[:]...) }

// DecodeOffer reads exactly what Encode writes. It validates nothing else.
func DecodeOffer(b []byte) (ClearingVaultOffer, error) {
	var o ClearingVaultOffer
	if len(b) != OfferLen {
		return o, fmt.Errorf("%w: offer of %d bytes", ErrEncoding, len(b))
	}
	r := reader{b: b}
	r.bytes(o.Maker[:])
	r.bytes(o.SettleAsset[:])
	o.ReserveAtoms = r.u64()
	o.Collateral = Collateral(r.u8())
	o.LiqBondAtoms = r.u64()
	o.FeeBPS = r.u16()
	o.ExpiresAt = r.u64()
	o.SeqNo = r.u64()
	r.bytes(o.Signature[:])
	return o, nil
}

func (q *PerpQuote) body() []byte {
	w := writer{make([]byte, 0, QuoteLen)}
	w.bytes(q.Maker[:])
	w.u8(q.MarketID)
	w.flag(q.PricedInBTC)
	w.u8(uint8(q.Side))
	w.u64(uint64(q.PriceE8))
	w.u64(uint64(q.SizeAtoms))
	w.u16(q.MaxIMRBPS)
	w.u64(q.StateSeqHint)
	w.flag(q.SessionOpen)
	w.u64(q.ExpiresAt)
	w.bytes(q.QuoteID[:])
	return w.b
}

// Digest is what the maker signs.
func (q *PerpQuote) Digest(genesis [32]byte) [32]byte {
	return taggedHash(quoteDomain, genesis[:], q.body())
}

// Encode returns the relay payload of the quote.
func (q *PerpQuote) Encode() []byte { return append(q.body(), q.Signature[:]...) }

// DecodeQuote reads exactly what Encode writes. It validates nothing else.
func DecodeQuote(b []byte) (PerpQuote, error) {
	var q PerpQuote
	if len(b) != QuoteLen {
		return q, fmt.Errorf("%w: quote of %d bytes", ErrEncoding, len(b))
	}
	r := reader{b: b}
	r.bytes(q.Maker[:])
	q.MarketID = r.u8()
	q.PricedInBTC = r.flag()
	q.Side = Side(r.u8())
	q.PriceE8 = int64(r.u64())
	q.SizeAtoms = int64(r.u64())
	q.MaxIMRBPS = r.u16()
	q.StateSeqHint = r.u64()
	q.SessionOpen = r.flag()
	q.ExpiresAt = r.u64()
	r.bytes(q.QuoteID[:])
	r.bytes(q.Signature[:])
	if r.bad {
		return PerpQuote{}, fmt.Errorf("%w: flag is neither 0 nor 1", ErrEncoding)
	}
	return q, nil
}

// Policy is what a relay requires of every message, whatever it already stores.
type Policy struct {
	Genesis  [32]byte
	Verifier SchnorrVerifier // required
	MaxTTL   uint64          // seconds; zero is relaymesh.DefaultMaxTTL
}

func (p Policy) withDefaults() (Policy, error) {
	if p.Verifier == nil {
		return p, fmt.Errorf("%w: no signature verifier", ErrConfig)
	}
	if p.MaxTTL == 0 {
		p.MaxTTL = relaymesh.DefaultMaxTTL
	}
	return p, nil
}

// ValidateOffer checks an offer and its signature at unix time now. It holds no
// state, so it cannot judge SeqNo; QuoteBook.PutOffer does.
func (p Policy) ValidateOffer(o *ClearingVaultOffer, now uint64) error {
	p, err := p.withDefaults()
	if err != nil {
		return err
	}
	if err := p.checkOffer(o, now); err != nil {
		return err
	}
	return p.checkSignature(o.Maker, o.Digest(p.Genesis), o.Signature)
}

// ValidateQuote checks a quote and its signature at unix time now against the
// oracle's current medians. The quote's own session flag is never trusted.
func (p Policy) ValidateQuote(q *PerpQuote, oracle perpmath.Oracle, now uint64) error {
	p, err := p.withDefaults()
	if err != nil {
		return err
	}
	if err := p.checkQuote(q, oracle, now); err != nil {
		return err
	}
	return p.checkSignature(q.Maker, q.Digest(p.Genesis), q.Signature)
}

func (p Policy) checkSignature(key, digest [32]byte, sig [64]byte) error {
	if !p.Verifier.Verify(key, digest, sig) {
		return ErrSignature
	}
	return nil
}

func (p Policy) checkExpiry(at, now uint64) error {
	if at <= now {
		return fmt.Errorf("%w: at %d, now %d", ErrExpired, at, now)
	}
	if at-now > p.MaxTTL {
		return fmt.Errorf("%w: %d seconds left, limit %d", ErrTTL, at-now, p.MaxTTL)
	}
	return nil
}

func (p Policy) checkOffer(o *ClearingVaultOffer, now uint64) error {
	switch {
	case o.Maker == [32]byte{}:
		return ErrZeroKey
	case o.SettleAsset == [32]byte{}:
		return ErrAsset
	case o.ReserveAtoms == 0 || o.ReserveAtoms > MaxReserveAtoms:
		return fmt.Errorf("%w: %d", ErrCapacity, o.ReserveAtoms)
	case o.Collateral == 0 || o.Collateral&^collateralAll != 0:
		return fmt.Errorf("%w: %#x", ErrCollateral, uint8(o.Collateral))
	case o.LiqBondAtoms < MinLiqBondAtoms || o.LiqBondAtoms > MaxLiqBondAtoms:
		return fmt.Errorf("%w: %d", ErrLiqBond, o.LiqBondAtoms)
	case o.FeeBPS < MinFeeBPS || o.FeeBPS > maxBPS:
		return fmt.Errorf("%w: %d bps", ErrFee, o.FeeBPS)
	}
	return p.checkExpiry(o.ExpiresAt, now)
}

func (p Policy) checkQuote(q *PerpQuote, oracle perpmath.Oracle, now uint64) error {
	switch {
	case q.Maker == [32]byte{}:
		return ErrZeroKey
	case q.QuoteID == [32]byte{}:
		return ErrQuoteID
	case q.Side != Bid && q.Side != Ask:
		return fmt.Errorf("%w: %d", ErrSide, q.Side)
	case q.PriceE8 <= 0 || q.PriceE8 > perpmath.MaxPrice:
		return fmt.Errorf("%w: %d", ErrPrice, q.PriceE8)
	case q.SizeAtoms <= 0 || q.SizeAtoms > perpmath.MaxQuantity:
		return fmt.Errorf("%w: %d", ErrSize, q.SizeAtoms)
	}
	if err := p.checkExpiry(q.ExpiresAt, now); err != nil {
		return err
	}
	return q.checkFeeds(oracle)
}

// checkFeeds holds the rules that a change of session can turn against a quote.
func (q *PerpQuote) checkFeeds(oracle perpmath.Oracle) error {
	m, err := quotedMarket(q.MarketID, q.PricedInBTC)
	if err != nil {
		return err
	}
	f, err := tradableFeed(oracle, m.ID)
	if err != nil {
		return err
	}
	if q.SessionOpen != f.Open {
		return fmt.Errorf("%w: quote says open=%t", ErrSession, q.SessionOpen)
	}
	imr := m.IMRBPS
	if !f.Open {
		imr *= 2
	}
	if int64(q.MaxIMRBPS) < imr || q.MaxIMRBPS > maxBPS {
		return fmt.Errorf("%w: %d bps, protocol rate %d", ErrMargin, q.MaxIMRBPS, imr)
	}
	// BTC trades around the clock, so a closed BTC feed has no price to divide by.
	if q.PricedInBTC {
		btc, err := tradableFeed(oracle, 0)
		if err != nil {
			return err
		}
		if !btc.Open {
			return fmt.Errorf("%w: BTC session is closed", ErrSession)
		}
	}
	if f.Open {
		return nil
	}
	lo, hi, err := ClosedCollar(q.MarketID, q.PricedInBTC, oracle)
	if err != nil {
		return err
	}
	if p := big.NewInt(q.PriceE8); p.Cmp(lo) < 0 || p.Cmp(hi) > 0 {
		return fmt.Errorf("%w: %d not in [%s, %s]", ErrCollar, q.PriceE8, lo, hi)
	}
	return nil
}

func quotedMarket(id uint8, pricedInBTC bool) (perpmath.Market, error) {
	m, err := perpmath.Lookup(int(id))
	if err != nil {
		return m, fmt.Errorf("%w: %d", ErrMarket, id)
	}
	if id == 0 && pricedInBTC {
		return m, fmt.Errorf("%w: BTC priced in BTC", ErrMarket)
	}
	return m, nil
}

// tradableFeed refuses halted markets. They allow closes only, which an open quote
// cannot promise.
func tradableFeed(oracle perpmath.Oracle, id int) (perpmath.Feed, error) {
	f, ok := oracle.Feeds[id]
	if !ok || f.Mark <= 0 || f.Mark > perpmath.MaxPrice {
		return f, fmt.Errorf("%w: market %d", ErrFeed, id)
	}
	if f.Halted {
		return f, fmt.Errorf("market %d: %w", id, perpmath.ErrHalted)
	}
	return f, nil
}

// ClosedCollar returns the least and greatest price, in the units of
// PerpQuote.PriceE8, at which a market may trade while its session is closed. Both
// round inward. A BTC price converts the USD collar at the BTC mark, so that the
// USD leg it implies stays inside its own collar.
func ClosedCollar(marketID uint8, pricedInBTC bool, oracle perpmath.Oracle) (lo, hi *big.Int, err error) {
	m, err := quotedMarket(marketID, pricedInBTC)
	if err != nil {
		return nil, nil, err
	}
	f, err := tradableFeed(oracle, m.ID)
	if err != nil {
		return nil, nil, err
	}
	scaled := func(n *big.Int, by, over int64) (floor, ceil *big.Int) {
		floor, rem := new(big.Int).QuoRem(new(big.Int).Mul(n, big.NewInt(by)), big.NewInt(over), new(big.Int))
		ceil = new(big.Int).Set(floor)
		if rem.Sign() > 0 {
			ceil.Add(ceil, big.NewInt(1))
		}
		return floor, ceil
	}
	mark := big.NewInt(f.Mark)
	_, lo = scaled(mark, maxBPS-m.ClosedBPS, maxBPS)
	hi, _ = scaled(mark, maxBPS+m.ClosedBPS, maxBPS)
	if pricedInBTC {
		btc, err := tradableFeed(oracle, 0)
		if err != nil {
			return nil, nil, err
		}
		_, lo = scaled(lo, perpmath.USD, btc.Mark)
		hi, _ = scaled(hi, perpmath.USD, btc.Mark)
	}
	return lo, hi, nil
}

// BookConfig configures a QuoteBook. A zero bound means its default.
type BookConfig struct {
	Policy             Policy
	MaxMakers          int
	MaxQuotesPerMarket int // for each (market, priced in BTC)
}

// QuoteBook keeps each maker's latest offer and the live quotes of every market.
// It is safe for concurrent use. If times go backwards it goes by the latest.
//
// A maker's highest SeqNo and a quote's highest StateSeqHint outlive the entry
// by MaxTTL from when it was accepted. By then every earlier message that kept
// to MaxTTL has expired too, so forgetting the watermark does not let one back
// in. At capacity new makers and new quotes are refused, and updates of existing
// ones are not. Keys are free to make, so limit rates at the envelope layer.
type QuoteBook struct {
	cfg BookConfig

	mu       sync.Mutex
	lastNow  uint64
	hasFeeds bool
	feeds    perpmath.Oracle
	offers   map[[32]byte]*offerSlot
	quotes   map[marketKey]map[quoteKey]*quoteSlot
}

type offerSlot struct {
	offer ClearingVaultOffer
	hold  uint64 // no earlier than offer.ExpiresAt
}

type marketKey struct {
	id  uint8
	btc bool
}

type quoteKey struct{ maker, id [32]byte }

type quoteSlot struct {
	quote   PerpQuote
	dropped bool   // by ApplyFeeds
	hold    uint64 // no earlier than quote.ExpiresAt
}

func cloneOracle(o perpmath.Oracle) perpmath.Oracle {
	out := o
	if o.Feeds != nil {
		out.Feeds = make(map[int]perpmath.Feed, len(o.Feeds))
		for k, v := range o.Feeds {
			out.Feeds[k] = v
		}
	}
	return out
}

func (s *quoteSlot) live(now uint64) bool { return !s.dropped && s.quote.ExpiresAt > now }

// NewQuoteBook returns an empty book.
func NewQuoteBook(cfg BookConfig) (*QuoteBook, error) {
	var err error
	if cfg.Policy, err = cfg.Policy.withDefaults(); err != nil {
		return nil, err
	}
	if cfg.MaxMakers < 0 || cfg.MaxQuotesPerMarket < 0 {
		return nil, fmt.Errorf("%w: negative bound", ErrConfig)
	}
	if cfg.MaxMakers == 0 {
		cfg.MaxMakers = DefaultMaxMakers
	}
	if cfg.MaxQuotesPerMarket == 0 {
		cfg.MaxQuotesPerMarket = DefaultMaxQuotesPerMarket
	}
	return &QuoteBook{
		cfg:    cfg,
		offers: make(map[[32]byte]*offerSlot),
		quotes: make(map[marketKey]map[quoteKey]*quoteSlot),
	}, nil
}

// PutOffer validates an offer at unix time now and makes it the maker's only one.
func (b *QuoteBook) PutOffer(o ClearingVaultOffer, now uint64) error {
	if err := b.cfg.Policy.checkOffer(&o, now); err != nil {
		return err
	}
	// Refuse a replay before paying for the signature, and verify that without
	// holding the lock.
	b.mu.Lock()
	err := b.checkOfferSeq(&o, now)
	b.mu.Unlock()
	if err != nil {
		return err
	}
	if err := b.cfg.Policy.checkSignature(o.Maker, o.Digest(b.cfg.Policy.Genesis), o.Signature); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now = b.advance(now)
	if o.ExpiresAt <= now {
		return ErrExpired
	}
	if err := b.checkOfferSeq(&o, now); err != nil {
		return err
	}
	if b.offers[o.Maker] == nil && len(b.offers) >= b.cfg.MaxMakers {
		if b.pruneOffers(now); len(b.offers) >= b.cfg.MaxMakers {
			return fmt.Errorf("%w: %d makers", ErrFull, b.cfg.MaxMakers)
		}
	}
	hold := now + b.cfg.Policy.MaxTTL
	if hold < now {
		hold = math.MaxUint64
	}
	if o.ExpiresAt > hold {
		hold = o.ExpiresAt
	}
	if old := b.offers[o.Maker]; old != nil && old.hold > hold {
		hold = old.hold
	}
	b.offers[o.Maker] = &offerSlot{offer: o, hold: hold}
	return nil
}

func (b *QuoteBook) checkOfferSeq(o *ClearingVaultOffer, now uint64) error {
	if s := b.offers[o.Maker]; s != nil && s.hold > now && o.SeqNo <= s.offer.SeqNo {
		return fmt.Errorf("%w: %d after %d", ErrStaleSeq, o.SeqNo, s.offer.SeqNo)
	}
	return nil
}

// PutQuote validates a quote at unix time now against the oracle's current medians
// and stores it, replacing the maker's quote with the same market and QuoteID if
// StateSeqHint is higher.
func (b *QuoteBook) PutQuote(q PerpQuote, oracle perpmath.Oracle, now uint64) error {
	if err := b.cfg.Policy.checkQuote(&q, oracle, now); err != nil {
		return err
	}
	b.mu.Lock()
	err := b.checkQuoteSeq(&q, now)
	b.mu.Unlock()
	if err != nil {
		return err
	}
	if err := b.cfg.Policy.checkSignature(q.Maker, q.Digest(b.cfg.Policy.Genesis), q.Signature); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now = b.advance(now)
	if q.ExpiresAt <= now {
		return ErrExpired
	}
	if err := b.checkQuoteSeq(&q, now); err != nil {
		return err
	}
	if b.hasFeeds {
		if err := q.checkFeeds(b.feeds); err != nil {
			return err
		}
	}
	mk, qk := q.keys()
	slots := b.quotes[mk]
	if slots == nil {
		slots = make(map[quoteKey]*quoteSlot)
		b.quotes[mk] = slots
	}
	hold := now + b.cfg.Policy.MaxTTL
	if hold < now {
		hold = math.MaxUint64
	}
	if q.ExpiresAt > hold {
		hold = q.ExpiresAt
	}
	if old := slots[qk]; old != nil {
		if old.hold > hold {
			hold = old.hold
		}
	} else if len(slots) >= b.cfg.MaxQuotesPerMarket {
		if pruneQuotes(slots, now); len(slots) >= b.cfg.MaxQuotesPerMarket {
			return fmt.Errorf("%w: %d quotes", ErrFull, b.cfg.MaxQuotesPerMarket)
		}
	}
	slots[qk] = &quoteSlot{quote: q, hold: hold}
	return nil
}

func (q *PerpQuote) keys() (marketKey, quoteKey) {
	return marketKey{q.MarketID, q.PricedInBTC}, quoteKey{q.Maker, q.QuoteID}
}

func (b *QuoteBook) checkQuoteSeq(q *PerpQuote, now uint64) error {
	mk, qk := q.keys()
	if s := b.quotes[mk][qk]; s != nil && s.hold > now && q.StateSeqHint <= s.quote.StateSeqHint {
		return fmt.Errorf("%w: %d after %d", ErrStaleSeq, q.StateSeqHint, s.quote.StateSeqHint)
	}
	return nil
}

// advance returns the latest time the book has seen. Callers hold the write lock.
func (b *QuoteBook) advance(now uint64) uint64 {
	if now > b.lastNow {
		b.lastNow = now
	}
	return b.lastNow
}

// Prune forgets what has expired at unix time now and returns how many entries
// that was. Reads skip expired entries anyway, so this only frees memory.
func (b *QuoteBook) Prune(now uint64) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	now = b.advance(now)
	n := b.pruneOffers(now)
	for mk, slots := range b.quotes {
		n += pruneQuotes(slots, now)
		if len(slots) == 0 {
			delete(b.quotes, mk)
		}
	}
	return n
}

func (b *QuoteBook) pruneOffers(now uint64) (n int) {
	for k, s := range b.offers {
		if s.hold <= now {
			delete(b.offers, k)
			n++
		}
	}
	return n
}

func pruneQuotes(slots map[quoteKey]*quoteSlot, now uint64) (n int) {
	for k, s := range slots {
		if s.hold <= now {
			delete(slots, k)
			n++
		}
	}
	return n
}

// ApplyFeeds withdraws the quotes that new oracle medians no longer admit, such as
// those signed for a session that has since closed, and returns how many. Pass the
// feeds of every market: a quote without one is withdrawn. Withdrawn quotes do not
// come back when the feeds do.
func (b *QuoteBook) ApplyFeeds(oracle perpmath.Oracle, now uint64) (n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now = b.advance(now)
	b.feeds = cloneOracle(oracle)
	b.hasFeeds = true
	for _, slots := range b.quotes {
		for _, s := range slots {
			if s.live(now) && s.quote.checkFeeds(b.feeds) != nil {
				s.dropped = true
				n++
			}
		}
	}
	return n
}

// Offer returns the maker's unexpired offer.
func (b *QuoteBook) Offer(maker [32]byte, now uint64) (ClearingVaultOffer, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now = b.advance(now)
	if s := b.offers[maker]; s != nil && s.offer.ExpiresAt > now {
		return s.offer, true
	}
	return ClearingVaultOffer{}, false
}

// MarketQuotes is the two sides of one book, best price first. Equal prices are
// ordered by maker and then by quote id.
type MarketQuotes struct {
	MarketID    uint8
	PricedInBTC bool
	Bids, Asks  []PerpQuote
}

// BookSnapshot is a copy of everything unexpired. Offers are ordered by maker, and
// markets by id with USD before BTC. Markets without quotes are left out.
type BookSnapshot struct {
	Offers  []ClearingVaultOffer
	Markets []MarketQuotes
}

// Snapshot returns the same value for the same contents, in whatever order they
// arrived.
func (b *QuoteBook) Snapshot(now uint64) BookSnapshot {
	b.mu.Lock()
	defer b.mu.Unlock()
	now = b.advance(now)
	var out BookSnapshot
	for _, s := range b.offers {
		if s.offer.ExpiresAt > now {
			out.Offers = append(out.Offers, s.offer)
		}
	}
	sort.Slice(out.Offers, func(i, j int) bool {
		return bytes.Compare(out.Offers[i].Maker[:], out.Offers[j].Maker[:]) < 0
	})
	for id := 0; id < perpmath.MarketCount; id++ {
		for _, btc := range []bool{false, true} {
			m := MarketQuotes{MarketID: uint8(id), PricedInBTC: btc}
			for _, s := range b.quotes[marketKey{m.MarketID, btc}] {
				switch {
				case !s.live(now):
				case s.quote.Side == Bid:
					m.Bids = append(m.Bids, s.quote)
				default:
					m.Asks = append(m.Asks, s.quote)
				}
			}
			if len(m.Bids)+len(m.Asks) > 0 {
				sortQuotes(m.Bids)
				sortQuotes(m.Asks)
				out.Markets = append(out.Markets, m)
			}
		}
	}
	return out
}

// sortQuotes orders one side of one book.
func sortQuotes(qs []PerpQuote) {
	sort.Slice(qs, func(i, j int) bool {
		a, b := &qs[i], &qs[j]
		if a.PriceE8 != b.PriceE8 {
			return (a.PriceE8 > b.PriceE8) == (a.Side == Bid)
		}
		if c := bytes.Compare(a.Maker[:], b.Maker[:]); c != 0 {
			return c < 0
		}
		return bytes.Compare(a.QuoteID[:], b.QuoteID[:]) < 0
	})
}

// taggedHash is the BIP-340 tagged hash of the concatenated parts.
func taggedHash(tag string, parts ...[]byte) (out [32]byte) {
	prefix := sha256.Sum256([]byte(tag))
	h := sha256.New()
	h.Write(prefix[:])
	h.Write(prefix[:])
	for _, p := range parts {
		h.Write(p)
	}
	h.Sum(out[:0])
	return out
}

type writer struct{ b []byte }

func (w *writer) bytes(p []byte) { w.b = append(w.b, p...) }
func (w *writer) u8(v uint8)     { w.b = append(w.b, v) }
func (w *writer) u16(v uint16) {
	var p [2]byte
	binary.LittleEndian.PutUint16(p[:], v)
	w.bytes(p[:])
}
func (w *writer) u64(v uint64) {
	var p [8]byte
	binary.LittleEndian.PutUint64(p[:], v)
	w.bytes(p[:])
}
func (w *writer) flag(v bool) {
	if v {
		w.u8(1)
	} else {
		w.u8(0)
	}
}

// reader consumes a buffer whose length the caller has checked.
type reader struct {
	b   []byte
	bad bool // a flag was neither 0 nor 1
}

func (r *reader) bytes(p []byte) { r.b = r.b[copy(p, r.b):] }
func (r *reader) u8() uint8 {
	v := r.b[0]
	r.b = r.b[1:]
	return v
}
func (r *reader) u16() uint16 {
	v := binary.LittleEndian.Uint16(r.b)
	r.b = r.b[2:]
	return v
}
func (r *reader) u64() uint64 {
	v := binary.LittleEndian.Uint64(r.b)
	r.b = r.b[8:]
	return v
}
func (r *reader) flag() bool {
	v := r.u8()
	r.bad = r.bad || v > 1
	return v == 1
}
