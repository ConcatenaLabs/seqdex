package perpmath

import (
	"errors"
	"math/big"
)

type Role uint8

const (
	Maker Role = iota + 1
	Taker
)

// Fill is one market's signed change for an atomic step.
type Fill struct {
	MarketID     int
	Delta, Price int64
	Role         Role
}

func (f Fill) TakerNotional() (*big.Int, error) {
	n, err := Notional(f.MarketID, f.Delta, f.Price)
	if err != nil {
		return nil, err
	}
	switch f.Role {
	case Maker:
		return i(0), nil
	case Taker:
		return n, nil
	default:
		return nil, errors.New("invalid execution role")
	}
}

// Fee returns the minimum section 4.2 fee in settlement atoms. Matched
// notional and the unmatched residual combine before either floor.
func Fee(fills []Fill, scale, feeBPS int64) (*big.Int, error) {
	if !validScale(scale) || feeBPS < TakerBPS || feeBPS > bps || len(fills) == 0 || len(fills) > MarketCount {
		return nil, errors.New("invalid fee parameters or fill count")
	}
	var seen [MarketCount]bool
	total, largest := i(0), i(0)
	charge := func(n *big.Int) *big.Int { return floorDiv(mul(floorDiv(n, i(scale)), i(feeBPS)), i(bps)) }
	for _, f := range fills {
		n, err := f.TakerNotional()
		if err != nil {
			return nil, err
		}
		if seen[f.MarketID] {
			return nil, errors.New("duplicate fill market")
		}
		seen[f.MarketID] = true
		if n.Cmp(largest) > 0 {
			largest = n
		}
		total.Add(total, charge(n))
	}
	if len(fills) == 2 && seen[0] && (fills[0].Delta > 0) != (fills[1].Delta > 0) {
		return charge(largest), nil
	}
	return total, nil
}

// Hedge computes signed satoshis for an entry. A rounded zero is valid
// arithmetic but cannot create a two-leg trade.
func Hedge(id int, delta, basePrice, btcPrice int64) (int64, error) {
	m, err := Lookup(id)
	if err != nil || id == 0 {
		return 0, errMarket
	}
	if !validQuantity(delta) {
		return 0, errQuantity
	}
	if !validPrice(basePrice) || !validPrice(btcPrice) {
		return 0, errPrice
	}
	q := roundHalfAway(mul(mul(i(-delta), i(basePrice)), i(USD)), mul(i(btcPrice), i(m.scale())))
	if q.CmpAbs(i(MaxQuantity)) > 0 {
		return 0, errQuantity
	}
	return q.Int64(), nil
}

// CrossEntry constructs an order for ApplyFills. To close after ratio
// drift, supply the negated original deltas at the new fill prices.
func CrossEntry(base Fill, btcPrice int64, btcRole Role) ([]Fill, error) {
	q, err := Hedge(base.MarketID, base.Delta, base.Price, btcPrice)
	if err != nil {
		return nil, err
	}
	if q == 0 {
		return nil, errors.New("hedge rounds to zero")
	}
	btc := Fill{0, q, btcPrice, btcRole}
	if _, err = base.TakerNotional(); err != nil {
		return nil, err
	}
	if _, err = btc.TakerNotional(); err != nil {
		return nil, err
	}
	return []Fill{base, btc}, nil
}

// Ratio is the price of a market in BTC, in parts of 1/scale bitcoin, rounded
// half away from zero. A scale of USD gives satoshis.
func Ratio(basePrice, btcPrice, scale int64) (*big.Int, error) {
	if !validPrice(basePrice) || !validPrice(btcPrice) || scale <= 0 {
		return nil, errPrice
	}
	return roundHalfAway(mul(i(basePrice), i(scale)), i(btcPrice)), nil
}

// CrossPnL returns the exact continuous ratio PnL and the discrete
// two-leg PnL in USD atoms, before per-position floors and funding.
func CrossPnL(id int, delta, baseEntry, btcEntry, baseMark, btcMark int64) (continuous, discrete *big.Rat, err error) {
	hedge, err := Hedge(id, delta, baseEntry, btcEntry)
	if err != nil {
		return nil, nil, err
	}
	if !validPrice(baseMark) || !validPrice(btcMark) {
		return nil, nil, errPrice
	}
	units := big.NewRat(delta, catalog[id].scale())
	diff := new(big.Rat).Sub(big.NewRat(baseMark, btcMark), big.NewRat(baseEntry, btcEntry))
	continuous = new(big.Rat).Mul(units, diff)
	continuous.Mul(continuous, big.NewRat(btcMark, 1))
	discrete = new(big.Rat).Mul(units, big.NewRat(baseMark-baseEntry, 1))
	discrete.Add(discrete, new(big.Rat).Mul(big.NewRat(hedge, USD), big.NewRat(btcMark-btcEntry, 1)))
	return continuous, discrete, nil
}

// Level quantities are positive base atoms. Books are best first.
type Level struct{ Price, Quantity int64 }
type Book struct{ Bids, Asks []Level }

// Quote prices are satoshis per whole base unit. Depth is the exact
// matched USD notional in reference atoms, including fractional atoms.
type Quote struct {
	Sats     *big.Int
	DepthUSD *big.Rat
}
type CrossBook struct{ Bids, Asks []Quote }

func (b Book) validate() error {
	for j, levels := range [][]Level{b.Bids, b.Asks} {
		for k, l := range levels {
			if !validPrice(l.Price) {
				return errPrice
			}
			if l.Quantity <= 0 || l.Quantity > MaxQuantity {
				return errQuantity
			}
			if k > 0 && ((j == 0 && l.Price > levels[k-1].Price) || (j == 1 && l.Price < levels[k-1].Price)) {
				return errors.New("unsorted book")
			}
		}
	}
	if len(b.Bids) > 0 && len(b.Asks) > 0 && b.Bids[0].Price > b.Asks[0].Price {
		return errors.New("crossed book")
	}
	return nil
}

// ImpliedBook consumes both USD ladders by cumulative notional. Keep
// exact depth across level boundaries and round only the quoted ratio.
func ImpliedBook(id int, base, btc Book) (CrossBook, error) {
	m, err := Lookup(id)
	if err != nil || id == 0 {
		return CrossBook{}, errMarket
	}
	if err = base.validate(); err != nil {
		return CrossBook{}, err
	}
	if err = btc.validate(); err != nil {
		return CrossBook{}, err
	}
	return CrossBook{
		Bids: match(base.Bids, btc.Asks, m.scale(), floorDiv),
		Asks: match(base.Asks, btc.Bids, m.scale(), ceilDiv),
	}, nil
}

func match(base, btc []Level, scale int64, round func(*big.Int, *big.Int) *big.Int) []Quote {
	var quotes []Quote
	// Every launch scale divides 10^8. Work in 1/10^8 USD atoms.
	a, b := i(0), i(0)
	for len(base) > 0 && len(btc) > 0 {
		if a.Sign() == 0 {
			a = mul(mul(i(base[0].Quantity), i(base[0].Price)), i(USD/scale))
		}
		if b.Sign() == 0 {
			b = mul(i(btc[0].Quantity), i(btc[0].Price))
		}
		depth := a
		if b.Cmp(a) < 0 {
			depth = b
		}
		price := round(mul(i(base[0].Price), i(USD)), i(btc[0].Price))
		if price.Sign() > 0 {
			quotes = append(quotes, Quote{price, new(big.Rat).SetFrac(depth, i(USD))})
		}
		a, b = sub(a, depth), sub(b, depth)
		if a.Sign() == 0 {
			base = base[1:]
		}
		if b.Sign() == 0 {
			btc = btc[1:]
		}
	}
	return quotes
}
