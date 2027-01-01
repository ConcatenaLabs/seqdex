// Package perpmath implements the integer accounting rules for perpetuals.
// Prices and PnL are in 1/100000000 USD, sizes in catalog base atoms,
// funding in 1/2^32 price atoms, and physical balances in asset atoms.
// Callers supply authenticated oracle observations and epoch parameters.
// Arithmetic never uses an input integer as a destination.
package perpmath

import (
	"errors"
	"math/big"
)

const (
	USD               = 100_000_000
	MaxPrice          = 10_000_000_000_000_000
	MaxQuantity       = 10_000_000_000_000_000
	MaxRealized       = 1_000_000_000_000_000_000
	MaxPositions      = 16
	MaxMoney          = 400_000_000 * USD
	TakerBPS          = 2
	MakerBPS          = 0
	BTCInitialBPS     = 9000
	BTCMaintenanceBPS = 9500
	bps               = 10_000
	fundingScale      = 1 << 32
)

var (
	errMarket    = errors.New("invalid market")
	errPrice     = errors.New("price outside domain")
	errQuantity  = errors.New("quantity outside domain")
	errFunding   = errors.New("funding outside domain")
	fundingLimit = new(big.Int).Lsh(mul(i(10_000_000_000), i(10_000_000_000)), 32)
)

func i(n int64) *big.Int         { return big.NewInt(n) }
func u(n uint64) *big.Int        { return new(big.Int).SetUint64(n) }
func add(a, b *big.Int) *big.Int { return new(big.Int).Add(a, b) }
func sub(a, b *big.Int) *big.Int { return new(big.Int).Sub(a, b) }
func mul(a, b *big.Int) *big.Int { return new(big.Int).Mul(a, b) }
func neg(a *big.Int) *big.Int    { return new(big.Int).Neg(a) }
func abs(a *big.Int) *big.Int    { return new(big.Int).Abs(a) }

// All divisors are positive. Div then rounds toward negative infinity.
func floorDiv(a, b *big.Int) *big.Int { return new(big.Int).Div(a, b) }
func ceilDiv(a, b *big.Int) *big.Int  { return neg(floorDiv(neg(a), b)) }
func roundHalfAway(a, b *big.Int) *big.Int {
	q, r := new(big.Int).QuoRem(abs(a), b, new(big.Int))
	if r.Lsh(r, 1).Cmp(b) >= 0 {
		q.Add(q, i(1))
	}
	if a.Sign() < 0 {
		return neg(q)
	}
	return q
}

func validPrice(p int64) bool      { return p > 0 && p <= MaxPrice }
func validQuantity(q int64) bool   { return q != 0 && q >= -MaxQuantity && q <= MaxQuantity }
func validFunding(f *big.Int) bool { return f != nil && f.CmpAbs(fundingLimit) <= 0 }
func validScale(scale int64) bool  { return scale == 1 || scale == 100 }
func clamp(n, lo, hi int64) int64 {
	if n < lo {
		return lo
	}
	if n > hi {
		return hi
	}
	return n
}
