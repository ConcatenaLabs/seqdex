// Package perpfeed keeps what a relay serves of the perpetual markets: the prices
// a Format 3 oracle quorum signed, candles of them, and the crossings that settled.
//
// A price is the median of five committee members' signed observations of one UTC
// minute, each opened against its signer's root. A QuorumStepCert carries no mark,
// only the funding anchors, so it supplies the funding rate. Beacon coins are not
// checked against the chain here.
//
// Everything is held in memory within fixed bounds. Prices are integers in
// 1/10^8 USD. Prices in BTC are exact ratios, rounded once when they are served.
package perpfeed

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"sync"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
)

const (
	// MaxLimit bounds the candles or trades of one answer.
	MaxLimit = 1000
	// maxAge is how many seconds the last price or funding rate is served for.
	maxAge = 180
	// maxAhead is how far a signer's clock may run ahead of the relay's.
	maxAhead = 120
	// maxSteps bounds the minutes that wait for a quorum or are kept to refuse
	// a repeat. It spans the lag between the logs of two signers.
	maxSteps = 2048
	// fillWindow is how far the signed time of a crossing may be from the relay's
	// clock. A digest is remembered until it falls out of it.
	fillWindow = 900
	maxFills   = 4096

	ratioDecimals = 12
	ratioScale    = 1_000_000_000_000
	day           = 86_400
)

// Reasons a request is refused, for errors.Is.
var (
	ErrUnavailable = errors.New("no current oracle prices")
	ErrMarket      = errors.New("invalid market")
	ErrInterval    = errors.New("invalid candle interval")
)

// Unit is what prices are given in.
type Unit uint8

const (
	USD Unit = iota // 1/10^8 USD
	BTC             // 1/10^12 BTC, of the synthetic pair of a market and market 0
)

func (u Unit) String() string {
	if u == BTC {
		return "BTC"
	}
	return "USD"
}

// Decimals is how many decimals a price of the unit has.
func (u Unit) Decimals() int {
	if u == BTC {
		return ratioDecimals
	}
	return 8
}

// Market is the current state of a market. Figures of the last 24 hours are
// absent without a price in them, and funding is of the USD market only.
type Market struct {
	MarketID      int    `json:"market_id"`
	Mark          string `json:"mark"`
	TWAP60        string `json:"twap60"`
	Funding       string `json:"funding,omitempty"`
	FundingRateE8 string `json:"funding_rate_e8,omitempty"`
	Open24h       string `json:"open_24h,omitempty"`
	High24h       string `json:"high_24h,omitempty"`
	Low24h        string `json:"low_24h,omitempty"`
	VolumeUSD24h  string `json:"volume_usd_24h"`
	SessionOpen   bool   `json:"session_open"`
	Halted        bool   `json:"halted"`
}

// Candle has the oracle's prices and the base atoms of the recorded crossings.
type Candle struct {
	T int64  `json:"t"`
	O string `json:"o"`
	H string `json:"h"`
	L string `json:"l"`
	C string `json:"c"`
	V string `json:"v"`
}

// Trade is one market's fill of a settled crossing, from the taker's side.
type Trade struct {
	Price string `json:"price"`
	Size  string `json:"size"`
	Side  string `json:"side"`
	TS    int64  `json:"ts"`
}

type fill struct {
	ts, size int64
	price    price
	buy      bool
}

// observation is one signer's verified view of all markets.
type observation [perpmath.MarketCount]perpmath.Feed

// step collects the observations of one minute until five signers agree on it.
type step struct {
	seen [committeeSize]*observation
	done bool
}

// Store is safe for concurrent use.
type Store struct {
	quorum  *quorum
	signers map[[32]byte]bool
	sources []string

	mu       sync.RWMutex
	steps    map[uint32]*step
	floor    uint32 // the newest step dropped from steps
	latest   uint32
	feeds    observation
	certStep uint32
	premiums [perpmath.MarketCount]int64
	history  [perpmath.MarketCount][2]history // by market and unit
	fills    [perpmath.MarketCount][2][]fill  // oldest first
	crossed  map[[32]byte]int64               // digest to when it may be forgotten
	// lastCrossAt is the newest time digests were forgotten at. Requests read the
	// clock before they take mu, so a later one may come with an earlier time.
	lastCrossAt int64
}

// New checks the configuration. It reads no source: see Follow.
func New(c Config) (*Store, error) {
	q, err := newQuorum(c)
	if err != nil {
		return nil, err
	}
	s := &Store{quorum: q, signers: make(map[[32]byte]bool), steps: make(map[uint32]*step), crossed: make(map[[32]byte]int64)}
	for _, t := range c.TradeSigners {
		key, err := xonly(t)
		if err != nil {
			return nil, fmt.Errorf("trade_signers: %w", err)
		}
		s.signers[key] = true
	}
	for _, src := range c.Sources {
		if err := checkSource(src); err != nil {
			return nil, err
		}
		s.sources = append(s.sources, src)
	}
	return s, nil
}

// Ingest takes one line of a signer's round log or of a watcher's certificate log.
// Only signed bytes count: the other fields of a line are never read. A record
// already held is not an error.
func (s *Store) Ingest(line []byte, now int64) error {
	if len(line) > maxRead {
		return fmt.Errorf("%w: a line of over %d bytes", ErrRecord, maxRead)
	}
	var r struct {
		Kind      string `json:"kind"`
		Cert      string `json:"cert"`
		Message   string `json:"message"`
		Signature string `json:"signature"`
		Openings  []struct {
			Leaf  string   `json:"leaf"`
			Proof []string `json:"proof"`
		} `json:"openings"`
	}
	if err := json.Unmarshal(line, &r); err != nil {
		return fmt.Errorf("%w: not a JSON record", ErrRecord)
	}
	switch {
	case r.Kind == "vote":
		return nil // the watcher gathers votes into certificates
	case r.Cert != "":
		raw, err := hex.DecodeString(r.Cert)
		if err != nil {
			return fmt.Errorf("%w: cert is not hex", ErrRecord)
		}
		return s.ingestCert(raw, now)
	case r.Message == "":
		return fmt.Errorf("%w: neither a round nor a certificate", ErrRecord)
	}
	message, err := hex.DecodeString(r.Message)
	if err != nil {
		return fmt.Errorf("%w: message is not hex", ErrRecord)
	}
	signature, err := hex.DecodeString(r.Signature)
	if err != nil {
		return fmt.Errorf("%w: signature is not hex", ErrRecord)
	}
	a, err := decodeAttestation(message, signature)
	if err != nil {
		return err
	}
	signer := s.quorum.index(a.key)
	if signer < 0 {
		return ErrSigner
	}
	if int64(a.time) > now+maxAhead {
		return fmt.Errorf("%w: %d is ahead of the clock", ErrTime, a.time)
	}
	if !s.wants(a.time, signer) {
		return nil
	}
	if !a.verify() {
		return ErrSignature
	}
	if len(r.Openings) != perpmath.MarketCount {
		return fmt.Errorf("%w: %d openings for %d markets", ErrOpening, len(r.Openings), perpmath.MarketCount)
	}
	var obs observation
	var opened [perpmath.MarketCount]bool
	for _, o := range r.Openings {
		leaf, err := hex.DecodeString(o.Leaf)
		if err != nil {
			return fmt.Errorf("%w: leaf is not hex", ErrOpening)
		}
		id, feed, err := decodeLeaf(leaf, &s.quorum.identities)
		if err != nil {
			return err
		}
		if len(o.Proof) != treeDepth {
			return fmt.Errorf("%w: proof of market %d has %d hashes", ErrOpening, id, len(o.Proof))
		}
		proof := make([][]byte, treeDepth)
		for j, h := range o.Proof {
			if proof[j], err = hex.DecodeString(h); err != nil {
				return fmt.Errorf("%w: proof is not hex", ErrOpening)
			}
		}
		if opened[id] || !verifyProof(leaf, id, proof, a.root) {
			return fmt.Errorf("%w: market %d is repeated or not under the root", ErrOpening, id)
		}
		opened[id], obs[id] = true, feed
	}
	return s.observe(a.time, signer, &obs)
}

// wants reports whether a signer's observation would still count.
func (s *Store) wants(t uint32, signer int) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := s.steps[t]
	return t > s.floor && (st == nil || !st.done && st.seen[signer] == nil)
}

// observe keeps a verified observation. The first five signers of a minute settle
// it for good, and the first root of a signer is the one that counts.
func (s *Store) observe(t uint32, signer int, obs *observation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t <= s.floor {
		return nil
	}
	st := s.steps[t]
	if st == nil {
		st = &step{}
		s.steps[t] = st
		if len(s.steps) > maxSteps {
			oldest := t
			for k := range s.steps {
				oldest = min(oldest, k)
			}
			delete(s.steps, oldest)
			s.floor = oldest
			if oldest == t {
				return nil
			}
		}
	}
	if st.done || st.seen[signer] != nil {
		return nil
	}
	st.seen[signer] = obs
	var five []*observation
	for _, o := range st.seen {
		if o != nil {
			five = append(five, o)
		}
	}
	if len(five) < threshold {
		return nil
	}
	var median observation
	for id := range median {
		var leaves [threshold]perpmath.Feed
		for j, o := range five {
			leaves[j] = o[id]
		}
		var err error
		if median[id], err = perpmath.Median(leaves); err != nil {
			return err
		}
	}
	st.done, st.seen = true, [committeeSize]*observation{}
	if t > s.latest {
		s.latest, s.feeds = t, median
	}
	// A closed or halted market repeats its last price, which is no candle.
	btc := median[0]
	for id, f := range median {
		if !f.Open || f.Halted {
			continue
		}
		s.history[id][USD].addStep(t, price{f.Mark, 1})
		if id != 0 && btc.Open && !btc.Halted {
			s.history[id][BTC].addStep(t, price{f.Mark, btc.Mark})
		}
	}
	return nil
}

func (s *Store) ingestCert(raw []byte, now int64) error {
	c, err := decodeCert(raw)
	if err != nil {
		return err
	}
	if len(c.anchors) != perpmath.MarketCount {
		return ErrContext
	}
	if int64(c.step) > now+maxAhead {
		return fmt.Errorf("%w: %d is ahead of the clock", ErrTime, c.step)
	}
	s.mu.RLock()
	known := c.step <= s.certStep
	s.mu.RUnlock()
	if known {
		return nil
	}
	if err := c.verify(s.quorum); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.step > s.certStep {
		s.certStep = c.step
		for _, a := range c.anchors {
			s.premiums[a.market] = a.premium
		}
	}
	return nil
}

// RecordCross puts a settled crossing on the tape and reports whether it did. Both
// legs of a pair against BTC are recorded at once, each in its own USD market, and
// the pair's own price beside them.
//
// Anyone can complete a crossing of two invented vaults. So one leg must carry the
// signature of a configured trade signer, over a state of about now that has not
// been recorded. The caller has verified the terms and both signatures, and a and b
// are the digests they sign. A crossing without fills, or priced in BTC without a
// market beside BTC and a BTC price, is refused.
func (s *Store) RecordCross(t *perprelay.CrossTerms, a, b [32]byte, now int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	// A delayed request must not see a digest as new once it was forgotten, nor put
	// its fills behind newer ones.
	at := max(now, s.lastCrossAt)
	legs := []struct {
		leg    *perprelay.Leg
		digest [32]byte
	}{{&t.A, a}, {&t.B, b}}
	vouched := make(map[[32]byte]int64, 2)
	for _, l := range legs {
		if !s.signers[l.leg.Signer] {
			continue
		}
		signed := int64(l.leg.Next.Time)
		if _, seen := s.crossed[l.digest]; seen || signed < at-fillWindow || signed > now+fillWindow {
			return false
		}
		vouched[l.digest] = signed + fillWindow
	}
	if len(vouched) == 0 || len(t.A.Step.Fills) == 0 {
		return false
	}
	// Leg B has the same fills with the sides and roles exchanged.
	prices := make(map[int]int64, 2)
	usd := make([]*big.Int, len(t.A.Step.Fills))
	for j, f := range t.A.Step.Fills {
		var err error
		if usd[j], err = perpmath.Notional(f.MarketID, f.Delta, f.Price); err != nil {
			return false
		}
		prices[f.MarketID] = f.Price
	}
	if t.PricedInBTC && (t.MarketID == 0 || prices[0] == 0) {
		return false
	}
	s.lastCrossAt = at
	for d, until := range s.crossed {
		if until < at {
			delete(s.crossed, d)
		}
	}
	if len(s.crossed)+len(vouched) > maxFills {
		return false
	}
	for d, until := range vouched {
		s.crossed[d] = until
	}
	for j, f := range t.A.Step.Fills {
		x := fill{ts: at, size: f.Delta, price: price{f.Price, 1}, buy: (f.Delta > 0) == (f.Role == perpmath.Taker)}
		if x.size < 0 {
			x.size = -x.size
		}
		s.addFill(f.MarketID, USD, x, usd[j])
		if t.PricedInBTC && f.MarketID == int(t.MarketID) {
			x.price.den = prices[0]
			s.addFill(f.MarketID, BTC, x, usd[j])
		}
	}
	return true
}

func (s *Store) addFill(id int, unit Unit, x fill, usd *big.Int) {
	tape := s.fills[id][unit]
	if len(tape) >= MaxLimit {
		copy(tape, tape[1:])
		tape = tape[:len(tape)-1]
	}
	s.fills[id][unit] = append(tape, x)
	s.history[id][unit].addFill(x.ts, x.size, usd)
}

// Markets returns the markets of the last certified minute, in catalog order. An
// old minute is no price at all: a page takes orders against what it is given. Nor
// is one ahead of the clock, which may have been set back since.
func (s *Store) Markets(unit Unit, now int64) ([]Market, error) {
	if unit > BTC {
		return nil, ErrMarket // as checkPair has it
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.latest == 0 || now-int64(s.latest) > maxAge || int64(s.latest) > now+maxAhead {
		return nil, ErrUnavailable
	}
	out := make([]Market, 0, perpmath.MarketCount)
	btc := s.feeds[0]
	for id, f := range s.feeds {
		if unit == BTC && id == 0 {
			continue
		}
		mark, twap := price{f.Mark, 1}, price{f.TWAP, 1}
		m := Market{MarketID: id, SessionOpen: f.Open, Halted: f.Halted}
		if unit == BTC {
			mark.den, twap.den = btc.Mark, btc.TWAP
			m.SessionOpen, m.Halted = f.Open && btc.Open, f.Halted || btc.Halted
		} else {
			m.Funding = f.Funding.String()
			if s.certStep != 0 && now-int64(s.certStep) <= maxAge && int64(s.certStep) <= now+maxAhead {
				m.FundingRateE8 = "0" // nothing accrues while a market is closed
				if f.Open && !f.Halted {
					m.FundingRateE8 = strconv.FormatInt(perpmath.FundingRate(s.premiums[id]), 10)
				}
			}
		}
		if m.Mark, m.TWAP60 = mark.text(unit), twap.text(unit); m.Mark == "" || m.TWAP60 == "" {
			continue
		}
		volume := new(big.Int)
		var open, high, low price
		for _, b := range s.history[id][unit][0].bars {
			if b.t < now-day {
				continue
			}
			if b.usd != nil {
				volume.Add(volume, b.usd)
			}
			if b.first == 0 {
				continue
			}
			if open.num == 0 {
				open, high, low = b.open, b.high, b.low
			}
			if high.less(b.high) {
				high = b.high
			}
			if b.low.less(low) {
				low = b.low
			}
		}
		m.Open24h, m.High24h, m.Low24h = open.text(unit), high.text(unit), low.text(unit)
		m.VolumeUSD24h = volume.String()
		out = append(out, m)
	}
	return out, nil
}

func checkPair(id int, unit Unit) error {
	if _, err := perpmath.Lookup(id); err != nil || unit > BTC || unit == BTC && id == 0 {
		return ErrMarket
	}
	return nil
}

// Candles returns the newest candles, oldest first.
func (s *Store) Candles(id int, unit Unit, interval int64, limit int) ([]Candle, error) {
	if err := checkPair(id, unit); err != nil {
		return nil, err
	}
	which := -1
	for k, n := range Intervals {
		if n == interval {
			which = k
		}
	}
	if which < 0 {
		return nil, ErrInterval
	}
	out := []Candle{}
	s.mu.RLock()
	defer s.mu.RUnlock()
	bars := s.history[id][unit][which].bars
	for k := len(bars) - 1; k >= 0 && len(out) < limit; k-- {
		b := bars[k]
		c := Candle{b.t, b.open.text(unit), b.high.text(unit), b.low.text(unit), b.close.text(unit), "0"}
		if c.O == "" || c.H == "" || c.L == "" || c.C == "" {
			continue
		}
		if b.volume != nil {
			c.V = b.volume.String()
		}
		out = append(out, c)
	}
	for a, z := 0, len(out)-1; a < z; a, z = a+1, z-1 {
		out[a], out[z] = out[z], out[a]
	}
	return out, nil
}

// Trades returns the newest trades, newest first. In BTC they are the crossings
// that were priced in it.
func (s *Store) Trades(id int, unit Unit, limit int) ([]Trade, error) {
	if err := checkPair(id, unit); err != nil {
		return nil, err
	}
	out := []Trade{}
	s.mu.RLock()
	defer s.mu.RUnlock()
	tape := s.fills[id][unit]
	for k := len(tape) - 1; k >= 0 && len(out) < limit; k-- {
		x := tape[k]
		t := Trade{Price: x.price.text(unit), Size: strconv.FormatInt(x.size, 10), Side: "sell", TS: x.ts}
		if x.buy {
			t.Side = "buy"
		}
		if t.Price != "" {
			out = append(out, t)
		}
	}
	return out, nil
}
