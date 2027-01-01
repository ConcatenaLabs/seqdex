package lmrv2

import (
	"errors"
	"math/big"
	"sort"
)

type Asset string

const (
	BTC  Asset = "BTC"
	SEQ  Asset = "SEQ"
	USDT Asset = "USDT"
	USDC Asset = "USDC"

	maxMoney = 400_000_000 * 100_000_000
	maxSats  = 2_100_000_000_000_000
	bps      = 10_000
)

type Market struct {
	Base, Quote  Asset
	Confidential bool
}

var markets = [...]Market{
	{USDT, BTC, false}, {USDC, BTC, false}, {SEQ, BTC, false},
	{SEQ, USDT, false}, {SEQ, USDC, false}, {USDC, USDT, false},
}

// Eligible accepts only the canonical orientation on the explicit book.
func (m Market) Eligible() bool {
	for _, pair := range markets {
		if m == pair {
			return true
		}
	}
	return false
}

// Arithmetic helpers leave their arguments unchanged. A missing pool
// has zero shares by definition.
func u(n uint64) *big.Int { return new(big.Int).SetUint64(n) }

func product(x *big.Int, factors ...*big.Int) *big.Int {
	p := new(big.Int).Set(x)
	for _, f := range factors {
		p.Mul(p, f)
	}
	return p
}

func floor(n, d *big.Int) *big.Int {
	if d.Sign() == 0 {
		return u(0)
	}
	return new(big.Int).Quo(n, d)
}

func least(a, b *big.Int) *big.Int {
	if a.Cmp(b) < 0 {
		return a
	}
	return b
}

func greatest(a, b *big.Int) *big.Int {
	if a.Cmp(b) > 0 {
		return a
	}
	return b
}

var unit = new(big.Int).Lsh(u(1), 64)

// SeedQ64 encodes a positive rational seed in USDT atoms per asset atom.
func SeedQ64(num, den *big.Int) (*big.Int, error) {
	if num == nil || den == nil || num.Sign() <= 0 || den.Sign() <= 0 {
		return nil, errors.New("invalid seed ratio")
	}
	p := greatest(u(1), floor(product(num, unit), den))
	if p.BitLen() > 128 {
		return nil, errors.New("seed exceeds 128 bits")
	}
	return p, nil
}

func value(atoms uint64, price *big.Int) *big.Int {
	return new(big.Int).Rsh(product(u(atoms), price), 64)
}

// Config holds committed constants. Seed inputs are already scaled by 2^64.
// USDT and USDC seeds are derived from the decimal counts. For the
// baseline schedule use CliffBlocks, 1440 for DripThreshold and 4/5 for
// AlphaNum/AlphaDen. All balances, fees and rewards are integer atoms.
type Config struct {
	Genesis, Cliff             uint32
	Total                      uint64
	MinFeeBPS, DripThreshold   uint64
	USDTDecimals, USDCDecimals uint8
	BTCSeed, SEQSeed           *big.Int
	AlphaNum, AlphaDen         uint64
}

// Prices are unsigned UQ192.64 integers. Each published snapshot owns its data.
type Prices map[Asset]*big.Int

func (p Prices) clone() Prices {
	out := make(Prices, len(p))
	for a, v := range p {
		out[a] = new(big.Int).Set(v)
	}
	return out
}

// Benchmarks records the prior close, weighted day and week medians,
// per-asset minima for fees and the SEQ maximum for awards.
type Benchmarks struct {
	Spot, Day, Week, Fee Prices
	Award                *big.Int
}

func (b Benchmarks) clone() Benchmarks {
	return Benchmarks{b.Spot.clone(), b.Day.clone(), b.Week.clone(), b.Fee.clone(), new(big.Int).Set(b.Award)}
}

// Venue distinguishes resting templates and the four Bitcoin claim paths.
type Venue uint8

const (
	Order Venue = iota + 1
	RoundOrder
	Pool
	PassiveCredit
	InteractiveCredit
	PassiveDrip
	InteractiveDrip
)

// Fill represents a verified, attributed execution. The caller resolves asset
// IDs and validates disclosure, round registration, payout scripts, fee outputs,
// claim leaves, credit burns and the interactive verifier before attribution.
// BaseAtoms and QuoteAtoms are executed quantities with gross payment. For
// BTC claims they are the net base receipt and P_sat. NonSelf records the
// script exclusion checks for discovery only. Created is the resting output
// height, Reserved the passive lock height. Bid means the maker offers
// quote. Drip is the explicit commission and Locked the original base
// balance of a drip lock. Exclude credit mint deposits and unattributed fills.
type Fill struct {
	Market                Market
	Maker                 PubKey
	Venue                 Venue
	BaseAtoms, QuoteAtoms uint64
	Bid                   bool
	FeeBPS, Drip, Locked  uint64
	NonSelf               bool
	Created, Reserved     uint32
}

// Block describes finalized activity and the complete end-of-block resting
// snapshot. Omitted heights have no executions and no resting outputs.
type Block struct {
	Height, MTP uint32
	Fills       []Fill
	Resting     []Resting
}

func (f Fill) valid(c Config) bool {
	if !f.Market.Eligible() || f.BaseAtoms == 0 || f.BaseAtoms > maxMoney || f.QuoteAtoms == 0 {
		return false
	}
	if f.Market.Quote == BTC {
		return !f.Bid && f.QuoteAtoms <= maxSats && f.Venue >= PassiveCredit && f.Venue <= InteractiveDrip
	}
	return f.Venue >= Order && f.Venue <= Pool && f.FeeBPS >= c.MinFeeBPS && f.FeeBPS < bps && f.QuoteAtoms <= maxMoney
}

// commission floors the fee and its conversion separately for each event.
func (f Fill) commission(c Config, fees Prices) *big.Int {
	if !f.valid(c) {
		return u(0)
	}
	asset, volume, rate := f.Market.Quote, f.QuoteAtoms, f.FeeBPS
	switch f.Venue {
	case PassiveCredit, InteractiveCredit:
		return value(floor(product(u(f.QuoteAtoms), u(c.MinFeeBPS)), u(bps)).Uint64(), fees[BTC])
	case PassiveDrip, InteractiveDrip:
		if f.Locked <= f.Drip {
			return u(0)
		}
		asset, volume, rate = f.Market.Base, min64(f.BaseAtoms, f.Locked-f.Drip), c.MinFeeBPS
	default:
		if f.Bid {
			asset, volume = f.Market.Base, f.BaseAtoms
		}
	}
	if f.Drip <= c.DripThreshold {
		return u(0)
	}
	capped := floor(product(u(volume), u(rate)), u(bps))
	return value(min64(f.Drip, capped.Uint64()), fees[asset])
}

type observation struct {
	height        uint32
	price, weight *big.Int
}

type priceBook struct {
	spot, day, week     Prices
	minPrice, minWindow *big.Int
	history             map[Asset][]observation
}

func pow10(n uint8) *big.Int { return new(big.Int).Exp(u(10), u(uint64(n)), nil) }

func newBook(c Config) (*priceBook, error) {
	if c.MinFeeBPS == 0 || c.MinFeeBPS >= bps {
		return nil, errors.New("invalid fee floor")
	}
	dollars := pow10(c.USDTDecimals)
	stable := floor(product(dollars, unit), pow10(c.USDCDecimals))
	seeds := Prices{USDT: unit, USDC: stable, BTC: c.BTCSeed, SEQ: c.SEQSeed}
	for _, p := range seeds {
		if p == nil || p.Sign() <= 0 || p.BitLen() > 128 {
			return nil, errors.New("invalid seed price")
		}
	}
	// ceil(10000 * (Delta + 1) / b_min), including Delta at the uint64 limit.
	threshold := product(u(bps), new(big.Int).Add(u(c.DripThreshold), u(1)))
	threshold.Add(threshold, u(c.MinFeeBPS-1)).Quo(threshold, u(c.MinFeeBPS))
	return &priceBook{
		spot: seeds.clone(), day: seeds.clone(), week: seeds.clone(),
		minPrice:  greatest(threshold, product(u(10), dollars)),
		minWindow: product(u(10_000), dollars),
		history:   make(map[Asset][]observation),
	}, nil
}

// observe always uses the previous block for both legs. Only USDC can
// supply a second hop. It has a direct price below 2^128, and each
// quantity is bounded by maxMoney < 2^56, so prices stay below 2^184.
func (p *priceBook) observe(c Config, h uint32, f Fill) {
	if !f.valid(c) || !f.NonSelf || f.Created >= h {
		return
	}
	a, q, x, y := f.Market.Base, f.Market.Quote, f.BaseAtoms, f.QuoteAtoms
	if q == BTC {
		if f.Venue != PassiveCredit || a == SEQ || y < 50_000 || f.Created >= f.Reserved || f.Reserved >= h {
			return
		}
		a, q, x, y = q, a, y, x
	} else if f.Drip <= c.DripThreshold {
		return
	}
	weight := least(value(y, p.spot[q]), value(x, p.spot[a]))
	if weight.Cmp(p.minPrice) < 0 {
		return
	}
	price := greatest(u(1), floor(product(u(y), p.spot[q]), u(x)))
	p.history[a] = append(p.history[a], observation{h, price, weight})
}

// trailing uses inclusive endpoints. The history itself stays in height order.
func trailing(xs []observation, h, width uint32) []observation {
	i := sort.Search(len(xs), func(i int) bool { return h-xs[i].height < width })
	return xs[i:]
}

func (p *priceBook) median(xs []observation, fallback *big.Int) *big.Int {
	sum := u(0)
	for _, x := range xs {
		sum.Add(sum, x.weight)
	}
	if sum.Cmp(p.minWindow) < 0 {
		return fallback
	}
	ordered := append([]observation(nil), xs...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].price.Cmp(ordered[j].price) < 0 })
	half := sum.Rsh(sum.Add(sum, u(1)), 1)
	for _, x := range ordered[:len(ordered)-1] {
		if half.Sub(half, x.weight).Sign() <= 0 {
			return x.price
		}
	}
	return ordered[len(ordered)-1].price
}

func (p *priceBook) block(c Config, b Block) {
	for _, f := range b.Fills {
		p.observe(c, b.Height, f)
	}
	for a, xs := range p.history {
		// Recompute only on insertion or expiration, including empty blocks.
		window := trailing(xs, b.Height, 60)
		first := len(xs) - len(window)
		expired := first > 0 && b.Height-xs[first-1].height == 60
		if xs[len(xs)-1].height == b.Height || expired {
			p.spot[a] = p.median(window, p.spot[a])
		}
		// Bound retained observations during a long genesis cliff too.
		if b.Height-xs[0].height >= 7*EpochBlocks {
			recent := trailing(xs, b.Height, 7*EpochBlocks)
			if len(recent) == 0 {
				delete(p.history, a)
			} else {
				p.history[a] = recent
			}
		}
	}
}

// close freezes the next epoch's valuations, including the close at epoch zero.
func (p *priceBook) close(h uint32) Benchmarks {
	for a, xs := range p.history {
		week := trailing(xs, h, 7*EpochBlocks)
		p.day[a] = p.median(trailing(week, h, EpochBlocks), p.day[a])
		p.week[a] = p.median(week, p.week[a])
		if len(week) == 0 {
			delete(p.history, a)
		} else {
			p.history[a] = append([]observation(nil), week...)
		}
	}
	fees := make(Prices)
	for a, spot := range p.spot {
		fees[a] = least(spot, least(p.day[a], p.week[a]))
	}
	award := greatest(p.spot[SEQ], greatest(p.day[SEQ], p.week[SEQ]))
	return Benchmarks{p.spot.clone(), p.day.clone(), p.week.clone(), fees, award}
}

// Rate is the exact covenant ratio, before conversion to quote per base.
type Rate struct{ Num, Den uint64 }

func (r Rate) valid() bool { return r.Num != 0 && r.Den != 0 }

func (r Rate) inverse() Rate { return Rate{r.Den, r.Num} }

func (r Rate) rational() *big.Rat { return new(big.Rat).SetFrac(u(r.Num), u(r.Den)) }

func (r Rate) cost(n uint64) *big.Int {
	x := product(u(n), u(r.Num))
	return x.Add(x, u(r.Den-1)).Quo(x, u(r.Den))
}

// limit solves ceil(n * rate) <= room before narrowing the quotient.
func (r Rate) limit(n, room uint64) uint64 {
	return least(u(n), floor(product(u(room), u(r.Den)), u(r.Num))).Uint64()
}

// Resting is one unspent, chain-disclosed covenant or a matched pool pair.
// Supply only verified templates and terms, with registered round orders,
// validated fee scripts, paired outputs used once and no guarded orders.
// Balance is the offered amount (pool base reserve). Rate is the payment
// per offered atom (pool ask). PoolBid is quote per base. For passive
// claims, Credit is the paired balance and Bond is the minimum reserve bond.
type Resting struct {
	Market                               Market
	Maker                                PubKey
	Venue                                Venue
	Created, Expiry                      uint32
	Balance, MinLot, FeeBPS              uint64
	Bid                                  bool
	Rate                                 Rate
	PoolQuote, ReserveBase, ReserveQuote uint64
	PoolBid                              Rate
	Credit, Bond                         uint64
	BondAsset                            Asset
}

type rung struct {
	maker PubKey
	bid   bool
	price *big.Rat
	quote uint64
}

func lotLimit(n, upper, lot uint64) uint64 {
	if n < lot {
		return 0
	}
	if upper < n {
		upper = min64(upper, n-lot)
	}
	if upper < lot {
		return 0
	}
	return upper
}

// ceilSum returns sum_{0 <= i < n} ceil(i * rate). Euclidean reduction
// counts lattice points by exchanging the two axes after removing whole
// multiples. This avoids scanning atom by atom for an affordable remainder.
func (r Rate) ceilSum(n uint64) *big.Int {
	count, a, b, d := u(n), u(r.Num), u(r.Den-1), u(r.Den)
	sum := u(0)
	for count.Sign() > 0 {
		q := new(big.Int)
		q.QuoRem(a, d, a)
		tri := product(count, new(big.Int).Sub(count, u(1)))
		sum.Add(sum, product(tri.Rsh(tri, 1), q))
		q.QuoRem(b, d, b)
		sum.Add(sum, product(count, q))
		y := new(big.Int).Add(product(a, count), b)
		if y.Cmp(d) < 0 {
			break
		}
		count.QuoRem(y, d, b)
		a, d = d, a
	}
	return sum
}

// Splitting a payment costs either zero or one extra sat. With no spare
// credit, count feasible splits in [lo, hi] and locate the last by bisection.
func (o Resting) prepaid(upper uint64) uint64 {
	n, r := o.Balance, o.Rate
	full := r.cost(n)
	if full.Cmp(u(o.Credit)) > 0 {
		return 0
	}
	hi := lotLimit(n, upper, o.MinLot)
	if hi == 0 || new(big.Int).Add(r.cost(hi), r.cost(n-hi)).Cmp(u(o.Credit)) <= 0 {
		return hi
	}
	possible := func(lo uint64) bool {
		cost := new(big.Int).Sub(r.ceilSum(hi+1), r.ceilSum(lo))
		cost.Add(cost, new(big.Int).Sub(r.ceilSum(n-lo+1), r.ceilSum(n-hi)))
		return cost.Cmp(product(u(hi-lo+1), u(o.Credit+1))) < 0
	}
	lo := o.MinLot
	if !possible(lo) {
		return 0
	}
	right := hi
	for lo < right {
		mid := (lo + right + 1) / 2
		if possible(mid) {
			lo = mid
		} else {
			right = mid - 1
		}
	}
	return lo
}

func (o Resting) passiveSize(fees Prices) uint64 {
	if o.MinLot < 2 || o.MinLot > o.Balance || o.Rate.cost(o.MinLot).Cmp(u(546)) < 0 ||
		o.Credit > maxMoney || o.Bond > maxMoney || o.Balance+o.Credit+o.Bond > maxMoney-1000 ||
		(o.BondAsset != SEQ && o.BondAsset != USDT && o.BondAsset != USDC) {
		return 0
	}
	n := o.Balance
	upper := o.Rate.limit(n, maxSats)
	var size uint64
	switch o.Venue {
	case PassiveCredit:
		size = o.prepaid(upper)
	case PassiveDrip:
		if o.Credit != 0 {
			return 0
		}
		// g(f) = floor(f * (10000 + fee) / 10000). Invert g(f) <= n.
		maxNet := func(balance uint64) uint64 {
			x := product(u(balance+1), u(bps))
			return floor(x.Sub(x, u(1)), u(bps+o.FeeBPS)).Uint64()
		}
		size = maxNet(n)
		if upper < size {
			minimum := floor(product(u(o.MinLot), u(bps+o.FeeBPS)), u(bps)).Uint64()
			if minimum > n {
				return 0
			}
			size = min64(upper, maxNet(n-minimum))
		}
	}
	if size < o.MinLot || product(u(20), u(o.Bond), fees[o.BondAsset]).Cmp(product(u(size), fees[o.Market.Base])) > 0 {
		return 0
	}
	return size
}

func (o Resting) rungs(c Config, b Block, fees Prices) []rung {
	if !o.Market.Eligible() || o.Created >= b.Height || !o.Rate.valid() ||
		o.Balance == 0 || o.Balance > maxMoney-1000 || o.FeeBPS < c.MinFeeBPS || o.FeeBPS >= bps {
		return nil
	}
	lot := o.MinLot
	if lot == 0 {
		lot = 1
	}
	var out []rung
	ask := func(size uint64) {
		if size >= lot {
			quote := floor(product(u(size), u(o.Rate.Num)), u(o.Rate.Den))
			out = append(out, rung{o.Maker, false, o.Rate.rational(), quote.Uint64()})
		}
	}
	room := maxMoney - 1000 - o.Balance
	switch {
	case o.Market.Quote == BTC:
		if !o.Bid {
			ask(o.passiveSize(fees))
		}
	case o.Venue == Order || o.Venue == RoundOrder:
		if (o.Expiry < heightLimit && o.Expiry <= b.Height) || (o.Expiry >= heightLimit && o.Expiry <= b.MTP) {
			return nil
		}
		size := lotLimit(o.Balance, o.Rate.limit(o.Balance, room), lot)
		if !o.Bid {
			ask(size)
		} else if size > 0 {
			out = append(out, rung{o.Maker, true, o.Rate.inverse().rational(), size})
		}
	case o.Venue == Pool:
		if o.PoolQuote == 0 || o.PoolQuote > room || o.PoolBid.Den == 0 {
			return nil
		}
		room -= o.PoolQuote
		base, quote := o.ReserveBase, o.ReserveQuote
		if base == 0 {
			base = 1
		}
		if quote == 0 {
			quote = 1
		}
		if o.Balance > base {
			ask(o.Rate.limit(o.Balance-base, room))
		}
		if o.PoolBid.Num > 0 && o.PoolQuote > quote {
			inv := o.PoolBid.inverse()
			size := inv.limit(o.PoolQuote-quote, room)
			if size > 0 && inv.cost(size).Cmp(u(lot)) >= 0 {
				out = append(out, rung{o.Maker, true, o.PoolBid.rational(), size})
			}
		}
	}
	return out
}

type midPoint struct {
	height uint32
	price  *big.Rat
}
type midWindow struct {
	points []midPoint
	last   *big.Rat
}

func (w *midWindow) update(h uint32, rs []rung) *big.Rat {
	var bid, ask *big.Rat
	for _, r := range rs {
		if r.bid && (bid == nil || r.price.Cmp(bid) > 0) {
			bid = r.price
		}
		if !r.bid && (ask == nil || r.price.Cmp(ask) < 0) {
			ask = r.price
		}
	}
	changed := false
	for len(w.points) > 0 && h-w.points[0].height >= 60 {
		w.points = w.points[1:]
		changed = true
	}
	if bid != nil && ask != nil && bid.Cmp(ask) <= 0 {
		mid := new(big.Rat).Add(bid, ask)
		w.points = append(w.points, midPoint{h, mid.Quo(mid, big.NewRat(2, 1))})
		changed = true
	}
	if changed && len(w.points) > 0 {
		ps := append([]midPoint(nil), w.points...)
		sort.Slice(ps, func(i, j int) bool { return ps[i].price.Cmp(ps[j].price) < 0 })
		w.last = ps[(len(ps)-1)/2].price
	}
	return w.last
}

// At 50 bps, delta/delta0 = 200 * |price/mid - 1|. Keep the entire
// biweight kernel rational until the final per-rung numeraire floor.
func (r rung) depth(mid *big.Rat, quotePrice *big.Int) *big.Int {
	ratio := new(big.Rat).Quo(r.price, mid)
	diff := new(big.Int).Sub(ratio.Num(), ratio.Denom())
	diff.Mul(diff, u(200))
	d2 := product(ratio.Denom(), ratio.Denom())
	weight := new(big.Int).Sub(d2, product(diff, diff))
	if weight.Sign() <= 0 {
		return u(0)
	}
	return floor(product(u(r.quote), quotePrice, weight, weight), product(unit, d2, d2))
}

// Totals maps each contributing maker to its nonzero numeraire score.
type Totals map[PubKey]*big.Int

func (t Totals) add(k PubKey, n *big.Int) {
	if n.Sign() == 0 {
		return
	}
	if t[k] == nil {
		t[k] = u(0)
	}
	t[k].Add(t[k], n)
}

func (t Totals) sum() *big.Int {
	n := u(0)
	for _, v := range t {
		n.Add(n, v)
	}
	return n
}

// Combine each maker's rungs on each side before taking the geometric mean.
func depthScores(m Market, rs []rung, mid *big.Rat, fees Prices) Totals {
	asks, bids := Totals{}, Totals{}
	if mid == nil {
		return asks
	}
	for _, r := range rs {
		d := r.depth(mid, fees[m.Quote])
		if r.bid {
			bids.add(r.maker, d)
		} else {
			asks.add(r.maker, d)
		}
	}
	if m.Quote == BTC {
		return asks
	}
	both := Totals{}
	for k, ask := range asks {
		if bid := bids[k]; bid != nil {
			both.add(k, new(big.Int).Sqrt(product(ask, bid)))
		}
	}
	return both
}

// MarketScore exposes the inputs to the two bucket calculations. Depth
// and Fees are numeraire atoms accumulated over the current epoch.
type MarketScore struct {
	Budget      uint64
	Depth, Fees Totals
	MedianDepth *big.Int
}

// Result contains the frozen benchmarks and market budgets used to score
// Epoch. Total is the sum of Awards in maker order. If Total is positive,
// NewTree(Epoch, Awards) constructs the claim vault's reward commitment.
type Result struct {
	Epoch        uint32
	Limit, Total uint64
	Prices       Benchmarks
	Markets      map[Market]*MarketScore
	Awards       []Award
}

type marketHistory struct {
	fees   []*big.Int
	median *big.Int
}

// Scorer consumes finalized epochs in order. Use a separate scorer for
// each chain history. Results are detached from the rolling state.
type Scorer struct {
	config  Config
	next    uint32
	prices  *priceBook
	prior   Benchmarks
	mids    map[Market]*midWindow
	history map[Market]marketHistory
}

func checkBlocks(blocks []Block, after, end uint32) error {
	for _, b := range blocks {
		if b.Height <= after || b.Height > end {
			return errors.New("blocks out of order or outside interval")
		}
		after = b.Height
	}
	return nil
}

// NewScorer evaluates price discovery and midpoints through H_end(0).
// The warmup covers heights genesis+1 through genesis+cliff, inclusive.
func NewScorer(c Config, warmup []Block) (*Scorer, error) {
	if c.Total == 0 || c.AlphaNum == 0 || c.AlphaNum >= c.AlphaDen || EMax(c.Genesis, c.Cliff) == 0 {
		return nil, errors.New("invalid scoring configuration")
	}
	p, err := newBook(c)
	if err != nil {
		return nil, err
	}
	end := c.Genesis + c.Cliff
	if err := checkBlocks(warmup, c.Genesis, end); err != nil {
		return nil, err
	}
	s := &Scorer{config: c, next: 1, prices: p, mids: make(map[Market]*midWindow), history: make(map[Market]marketHistory)}
	for _, m := range markets {
		if m.Quote != BTC {
			s.mids[m] = new(midWindow)
		}
	}
	// A gap longer than 60 blocks cannot cause any further expirations.
	var last uint32
	for _, b := range warmup {
		if last != 0 {
			for h := last + 1; h < b.Height && h <= last+60; h++ {
				s.block(Block{Height: h}, nil, nil)
			}
		}
		s.block(b, nil, nil)
		last = b.Height
	}
	if last != 0 {
		for h := last + 1; h <= end && h <= last+60; h++ {
			s.block(Block{Height: h}, nil, nil)
		}
	}
	s.prior = p.close(end)
	return s, nil
}

func (s *Scorer) block(b Block, scores map[Market]*MarketScore, depths map[Market][]*big.Int) {
	s.prices.block(s.config, b)
	if scores != nil {
		for _, f := range b.Fills {
			if score := scores[f.Market]; score != nil {
				score.Fees.add(f.Maker, f.commission(s.config, s.prior.Fee))
			}
		}
	}
	book := make(map[Market][]rung)
	for _, o := range b.Resting {
		if scores == nil && o.Market.Quote == BTC {
			continue
		}
		rs := o.rungs(s.config, b, s.prior.Fee)
		if len(rs) > 0 {
			book[o.Market] = append(book[o.Market], rs...)
		}
	}
	for _, m := range markets {
		rs := book[m]
		var mid *big.Rat
		if m.Quote != BTC {
			mid = s.mids[m].update(b.Height, rs)
		} else if len(rs) > 0 {
			mid = new(big.Rat).SetFrac(s.prices.spot[m.Base], s.prices.spot[BTC])
		}
		if scores == nil || len(rs) == 0 {
			continue
		}
		ds := depthScores(m, rs, mid, s.prior.Fee)
		for k, d := range ds {
			scores[m].Depth.add(k, d)
		}
		if len(ds) > 0 {
			depths[m] = append(depths[m], ds.sum())
		}
	}
}

// Sparse lower median: every absent block contributes zero.
func medianDepth(positive []*big.Int) *big.Int {
	if len(positive) <= EpochBlocks/2 {
		return u(0)
	}
	sort.Slice(positive, func(i, j int) bool { return positive[i].Cmp(positive[j]) < 0 })
	return positive[len(positive)-EpochBlocks/2-1]
}

func (s *Scorer) budgets(limit uint64, boot map[Market]uint64) map[Market]*MarketScore {
	scheduled, totalWeight := u(0), u(0)
	weights := make(map[Market]*big.Int)
	scores := make(map[Market]*MarketScore)
	for _, m := range markets {
		scores[m] = &MarketScore{Depth: Totals{}, Fees: Totals{}}
		if n, ok := boot[m]; ok {
			scheduled.Add(scheduled, u(n))
			continue
		}
		h := s.history[m]
		if h.median == nil {
			continue
		}
		sum := u(0)
		for _, n := range h.fees {
			sum.Add(sum, n)
		}
		weights[m] = least(sum, product(u(5), h.median))
		totalWeight.Add(totalWeight, weights[m])
	}
	rest := limit
	for m, n := range boot {
		if scheduled.Cmp(u(limit)) > 0 {
			n = floor(product(u(n), u(limit)), scheduled).Uint64()
		}
		scores[m].Budget = n
		rest -= n
	}
	for m, w := range weights {
		scores[m].Budget = floor(product(u(rest), w), totalWeight).Uint64()
	}
	return scores
}

// allocate applies one floor per maker per bucket. In particular neither
// the fee cap nor the pool scaling factor is rounded to an atom first.
func (m *MarketScore) allocate(out Totals, boot bool, c Config, awardPrice *big.Int) {
	depth, fees := m.Depth.sum(), m.Fees.sum()
	budget := u(m.Budget)
	if boot {
		for k, d := range m.Depth {
			out.add(k, floor(product(budget, d), depth))
		}
		return
	}
	bd, bf := u(0), u(0)
	if depth.Sign() > 0 {
		bd = floor(product(budget, u(3)), u(5))
	}
	if fees.Sign() > 0 {
		bf = floor(product(budget, u(2)), u(5))
	}
	nCap, dCap := product(u(c.AlphaNum), unit, fees), product(u(c.AlphaDen), awardPrice)
	nBF := least(product(bf, dCap), nCap)
	pool := new(big.Int).Add(product(bd, dCap), nBF)
	scaled := least(pool, nCap)
	denA, denB := product(depth, pool), product(dCap, fees, pool)
	for k, d := range m.Depth {
		out.add(k, floor(product(bd, d, scaled), denA))
	}
	for k, f := range m.Fees {
		out.add(k, floor(product(nBF, f, scaled), denB))
	}
}

// ScoreEpoch consumes one full epoch, including empty heights. A bootstrap
// entry (even a zero schedule) excludes that market from the ordinary pool.
// The caller supplies the actual emitter state, so skipped or underfunded
// releases carry their surplus forward. Total is the amount to emit.
func (s *Scorer) ScoreEpoch(epoch uint32, cumReleased, remaining uint64, boot map[Market]uint64, blocks []Block) (Result, error) {
	c := s.config
	end, _, ok := Heights(c.Genesis, c.Cliff, epoch)
	if !ok || epoch != s.next || remaining == 0 || remaining > c.Total || c.Total-remaining != cumReleased ||
		cumReleased > Cap(c.Total, epoch, cumReleased) {
		return Result{}, errors.New("invalid emitter state or epoch")
	}
	for m := range boot {
		if !m.Eligible() {
			return Result{}, errors.New("invalid bootstrap market")
		}
	}
	if err := checkBlocks(blocks, end-EpochBlocks, end); err != nil {
		return Result{}, err
	}
	limit := AwardLimit(c.Total, epoch, cumReleased, remaining)
	scores := s.budgets(limit, boot)
	result := Result{Epoch: epoch, Limit: limit, Prices: s.prior.clone(), Markets: scores}
	depths := make(map[Market][]*big.Int)
	for h := end - EpochBlocks + 1; h <= end; h++ {
		b := Block{Height: h}
		if len(blocks) > 0 && blocks[0].Height == h {
			b, blocks = blocks[0], blocks[1:]
		}
		s.block(b, scores, depths)
	}
	payouts := Totals{}
	for m, score := range scores {
		_, bootstrap := boot[m]
		score.allocate(payouts, bootstrap, c, s.prior.Award)
		score.MedianDepth = medianDepth(depths[m])
		history := s.history[m]
		history.median = new(big.Int).Set(score.MedianDepth)
		history.fees = append(history.fees, score.Fees.sum())
		if len(history.fees) > 30 {
			history.fees = history.fees[1:]
		}
		s.history[m] = history
	}
	// Each positive integer share is bounded by its pool. The disjoint
	// budgets sum to at most limit, so both conversions and addition fit.
	for k, n := range payouts {
		result.Awards = append(result.Awards, Award{k, n.Uint64()})
		result.Total += n.Uint64()
	}
	sortAwards(result.Awards)
	s.prior = s.prices.close(end)
	s.next++
	return result, nil
}
