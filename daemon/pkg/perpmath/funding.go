package perpmath

import (
	"errors"
	"math/big"
	"sort"
)

const (
	RollSeconds    = 432_000
	FuturesFloor   = 1_000_000
	ImpactNotional = 10_000 * USD
)

var (
	ErrHalted     = errors.New("feed halted")
	errAdjustment = errors.New("invalid corporate action")
)

// Split and Dividend return new reduced factors. Genesis uses 1/1.
func Split(sigma *big.Rat, issued, previous int64) (*big.Rat, error) {
	if sigma == nil || sigma.Sign() <= 0 || issued <= 0 || previous <= 0 {
		return nil, errAdjustment
	}
	return new(big.Rat).Mul(sigma, big.NewRat(issued, previous)), nil
}

func Dividend(sigma *big.Rat, cum, cash int64) (*big.Rat, error) {
	if !validPrice(cum) || cash <= 0 {
		return nil, errAdjustment
	}
	if cash >= cum {
		return nil, ErrHalted
	}
	return Split(sigma, cum, cum-cash)
}

func AdjustedIndex(exchange int64, sigma *big.Rat) (int64, error) {
	if !validPrice(exchange) || sigma == nil || sigma.Sign() <= 0 {
		return 0, errAdjustment
	}
	p := roundHalfAway(mul(i(exchange), sigma.Num()), sigma.Denom())
	if p.Sign() == 0 {
		return 1, nil
	}
	if p.Cmp(i(MaxPrice)) > 0 {
		return 0, errPrice
	}
	return p.Int64(), nil
}

// PremiumEMA advances one 5-second sample. Use previous=0 on reopen.
// Keeping the mid as (bid+ask)/2 avoids rounding a half-atom twice.
func PremiumEMA(previous, bid, ask, index int64) (int64, error) {
	if !validPrice(index) || !validPrice(bid) || !validPrice(ask) || bid > ask {
		return 0, errPrice
	}
	sample := roundHalfAway(mul(i(bid+ask-2*index), i(USD)), i(2*index))
	p := roundHalfAway(add(mul(i(previous), i(59)), sample), i(60))
	if !p.IsInt64() {
		return 0, errors.New("premium overflow")
	}
	return p.Int64(), nil
}

func Mark(index, premium int64) (int64, error) {
	if !validPrice(index) {
		return 0, errPrice
	}
	p := roundHalfAway(mul(i(index), i(USD+clamp(premium, -2_000_000, 2_000_000))), i(USD)).Int64()
	if !validPrice(p) {
		return 0, errPrice
	}
	return p, nil
}

func TWAP60(samples [12]int64) (int64, error) {
	var sum int64
	for _, p := range samples {
		if !validPrice(p) {
			return 0, errPrice
		}
		sum += p
	}
	return roundHalfAway(i(sum), i(12)).Int64(), nil
}

// FundingRate is the hourly rate in units of 1/100000000.
func FundingRate(premium int64) int64 {
	// Outside this interval the outer clamp always saturates.
	p := clamp(premium, -100_000, 100_000)
	return clamp(p+clamp(1250-p, -50_000, 50_000), -50_000, 50_000)
}

// FundingDelta includes both the rounded 60-second base accrual and
// the certified roll offset. Rate zero isolates the pure roll.
func FundingDelta(index, rate, rollDelta int64) (*big.Int, error) {
	if !validPrice(index) {
		return nil, errPrice
	}
	if rate < -50_000 || rate > 50_000 || rollDelta <= -MaxPrice || rollDelta >= MaxPrice {
		return nil, errFunding
	}
	base := roundHalfAway(mul(mul(i(index), i(rate)), i(fundingScale)), i(60*USD))
	return add(base, mul(i(rollDelta), i(fundingScale))), nil
}

type Futures struct{ Front, Next int64 }

func (f Futures) Index(seconds int64) (int64, error) {
	// Both endpoints above the floor imply the same for the convex blend.
	if f.Front <= FuturesFloor || f.Next <= FuturesFloor {
		return FuturesFloor, ErrHalted
	}
	if !validPrice(f.Front) || !validPrice(f.Next) {
		return 0, errPrice
	}
	s := clamp(seconds, 0, RollSeconds)
	return roundHalfAway(add(mul(i(RollSeconds-s), i(f.Front)), mul(i(s), i(f.Next))), i(RollSeconds)).Int64(), nil
}

// RollDelta reprices both weights at the same certified futures and
// premium. Subtract only after both index and mark roundings.
func (f Futures) RollDelta(premium, from, to int64) (int64, error) {
	if clamp(to, 0, RollSeconds) < clamp(from, 0, RollSeconds) {
		return 0, errors.New("roll moved backwards")
	}
	at := func(s int64) (int64, error) {
		p, err := f.Index(s)
		if err != nil {
			return 0, err
		}
		return Mark(p, premium)
	}
	a, err := at(from)
	if err != nil {
		return 0, err
	}
	b, err := at(to)
	if err != nil {
		return 0, err
	}
	return b - a, nil
}

// Feed contains the independently attested fields of one market leaf.
type Feed struct {
	Mark, TWAP   int64
	Funding      *big.Int
	Open, Halted bool
}

func (f Feed) validate() error {
	if !validPrice(f.Mark) || !validPrice(f.TWAP) {
		return errPrice
	}
	if !validFunding(f.Funding) {
		return errFunding
	}
	return nil
}

// Median combines five previously authenticated observations.
func Median(leaves [5]Feed) (Feed, error) {
	var marks, twaps [5]int64
	var funds [5]*big.Int
	var open, halted int
	for j, f := range leaves {
		if err := f.validate(); err != nil {
			return Feed{}, err
		}
		marks[j], twaps[j], funds[j] = f.Mark, f.TWAP, f.Funding
		if f.Open {
			open++
		}
		if f.Halted {
			halted++
		}
	}
	sort.Slice(marks[:], func(a, b int) bool { return marks[a] < marks[b] })
	sort.Slice(twaps[:], func(a, b int) bool { return twaps[a] < twaps[b] })
	sort.Slice(funds[:], func(a, b int) bool { return funds[a].Cmp(funds[b]) < 0 })
	return Feed{marks[2], twaps[2], new(big.Int).Set(funds[2]), open >= 3, halted >= 3}, nil
}

// Anchor is the last certified funding and roll checkpoint.
type Anchor struct {
	Funding          *big.Int
	Futures          Futures
	Premium, Seconds int64
}

// Minute supplies the current index for non-roll markets, or both
// current futures for roll markets. TWAP is the result of TWAP60.
type Minute struct {
	Index, Premium, TWAP, Seconds int64
	Futures                       Futures
	Open, Halted, Certified       bool
}

// Step computes an observation and the new roll progress. Certified
// indicates a certificate for the immediately preceding minute.
func (a Anchor) Step(id int, last Feed, now Minute) (Feed, int64, error) {
	m, err := Lookup(id)
	if err != nil {
		return Feed{}, 0, err
	}
	if err = last.validate(); err != nil {
		return Feed{}, 0, err
	}
	if !validFunding(a.Funding) {
		return Feed{}, 0, errFunding
	}
	prev := clamp(a.Seconds, 0, RollSeconds)
	freeze := func(halted bool) (Feed, int64, error) {
		last.Open, last.Halted = now.Open, halted
		last.Funding = new(big.Int).Set(a.Funding)
		return last, prev, nil
	}
	if !now.Open || now.Halted {
		return freeze(now.Halted)
	}
	s, index := prev, now.Index
	var roll int64
	if m.Regime == SessionRoll {
		if now.Certified {
			s = clamp(now.Seconds, 0, RollSeconds)
		}
		index, err = now.Futures.Index(s)
		if err == ErrHalted {
			return freeze(true)
		}
		if err != nil {
			return Feed{}, 0, err
		}
		if s != prev {
			roll, err = a.Futures.RollDelta(a.Premium, prev, s)
			if err == ErrHalted {
				return freeze(true)
			}
			if err != nil {
				return Feed{}, 0, err
			}
		}
	}
	mark, err := Mark(index, now.Premium)
	if err != nil {
		return Feed{}, 0, err
	}
	fund := new(big.Int).Set(a.Funding)
	if now.Certified {
		delta, err := FundingDelta(index, FundingRate(now.Premium), roll)
		if err != nil {
			return Feed{}, 0, err
		}
		fund.Add(fund, delta)
	}
	if !last.Open || last.Halted {
		now.TWAP = mark
	}
	out := Feed{mark, now.TWAP, fund, true, false}
	if err = out.validate(); err != nil {
		return Feed{}, 0, err
	}
	return out, s, nil
}
