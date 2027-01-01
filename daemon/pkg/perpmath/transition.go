package perpmath

import (
	"errors"
	"math/big"
)

// Step identifies the next signed state in the current epoch.
type Step struct {
	Time, MinHeight uint32
	Fills           []Fill
}

func checkCollar(m Market, mark, price int64) error {
	lo := ceilDiv(mul(i(mark), i(bps-m.ClosedBPS)), i(bps))
	hi := floorDiv(mul(i(mark), i(bps+m.ClosedBPS)), i(bps))
	if i(price).Cmp(lo) < 0 || i(price).Cmp(hi) > 0 {
		return errors.New("outside closed session collar")
	}
	return nil
}

// trade returns the new slot, realized USD atoms, and whether initial
// margin admission is required. A zero quantity removes the slot.
//
// Section 4.2 does not define lot merging. On increases we realize the
// existing lot at the fill and rebase the combined lot, avoiding rounded
// weighted entry prices. Partial closes retain the remaining lot's basis.
// Realized amounts stay in signed carry until an explicit settlement.
func trade(old Position, f Fill, leaf Feed) (Position, *big.Int, bool, error) {
	q := old.Quantity + f.Delta // Each input is bounded by 10^16.
	if q != 0 && !validQuantity(q) {
		return Position{}, nil, false, errQuantity
	}
	sameSide := (q > 0) == (old.Quantity > 0)
	reducing := q == 0 || (sameSide && (f.Delta > 0) != (old.Quantity > 0))
	if leaf.Halted && !reducing {
		return Position{}, nil, false, ErrHalted
	}
	if !leaf.Open && !leaf.Halted {
		if err := checkCollar(catalog[f.MarketID], leaf.Mark, f.Price); err != nil {
			return Position{}, nil, false, err
		}
	}
	next := Position{f.MarketID, q, f.Price, new(big.Int).Set(leaf.Funding)}
	if old.Quantity == 0 {
		return next, i(0), true, nil
	}
	if reducing {
		next = old
		next.Quantity = q
		old.Quantity = -f.Delta
	}
	realized, err := old.PnL(f.Price, leaf.Funding)
	return next, realized, !reducing, err
}

// ApplyFills computes an unsigned proposal. All legs share one sequence
// increment, one fee calculation and one admission check. The trader
// funds fees from physical settlement balance. No bucket can go negative.
func (v Vault) ApplyFills(s VaultState, o Oracle, step Step) (VaultState, error) {
	if err := v.Validate(s); err != nil {
		return VaultState{}, err
	}
	if s.Seq == ^uint64(0) || step.Time < s.Time || step.MinHeight < s.MinHeight {
		return VaultState{}, errors.New("invalid sequence, time or height")
	}
	fee, err := Fee(step.Fills, v.SettleScale, v.FeeBPS)
	if err != nil {
		return VaultState{}, err
	}
	if fee.Cmp(u(s.Trader)) > 0 {
		return VaultState{}, errors.New("insufficient settlement balance for fees")
	}
	next := s.clone()
	next.Seq++
	next.Time, next.MinHeight = step.Time, step.MinHeight
	next.Trader -= fee.Uint64()
	next.Fees += fee.Uint64()
	for j, a := range v.Aux {
		leaf, err := o.feed(a.MarketID)
		if err != nil {
			return VaultState{}, err
		}
		next.Aux[j].LastPrice = leaf.Mark
	}
	var slots [MarketCount]Position
	for _, p := range next.Positions {
		slots[p.MarketID] = p
	}
	carry := i(s.RealizedPnL)
	increases := false
	prices := make(map[int]int64)
	for _, f := range step.Fills {
		leaf, err := o.feed(f.MarketID)
		if err != nil {
			return VaultState{}, err
		}
		p, pnl, inc, err := trade(slots[f.MarketID], f, leaf)
		if err != nil {
			return VaultState{}, err
		}
		slots[f.MarketID] = p
		carry.Add(carry, pnl)
		increases = increases || inc
		prices[f.MarketID] = f.Price
	}
	if carry.CmpAbs(i(MaxRealized)) > 0 {
		return VaultState{}, errors.New("realized PnL overflow")
	}
	next.RealizedPnL = carry.Int64()
	next.Positions = next.Positions[:0]
	for _, p := range slots {
		if p.Quantity != 0 {
			next.Positions = append(next.Positions, p)
		}
	}
	if err = v.Validate(next); err != nil {
		return VaultState{}, err
	}
	r, err := v.margin(next, o, false, prices)
	if err != nil {
		return VaultState{}, err
	}
	if increases {
		if r.Available.Sign() < 0 {
			return VaultState{}, errors.New("insufficient initial margin")
		}
		if r.RawCollateral.Cmp(mul(u(v.LiquidationBond), i(10*v.SettleScale))) > 0 {
			return VaultState{}, errors.New("liquidation bond cap exceeded")
		}
		if mul(r.TotalPnL, i(5)).Cmp(mul(u(next.Reserve), i(4*v.SettleScale))) > 0 {
			return VaultState{}, errors.New("clearing reserve cap exceeded")
		}
	}
	return next, nil
}

// VerifyTransition checks the proposed state against the complete fill
// transition and requires both externally supplied signature verifiers.
// Each verifier must check its party's signature over the supplied digest.
func (v Vault) VerifyTransition(s, proposed VaultState, o Oracle, step Step, trader, clearing func([32]byte) bool) error {
	if trader == nil || clearing == nil {
		return errors.New("missing signature verifier")
	}
	expected, err := v.ApplyFills(s, o, step)
	if err != nil {
		return err
	}
	want, err := expected.Commitment(v.Domain)
	if err != nil {
		return err
	}
	got, err := proposed.Commitment(v.Domain)
	if err != nil {
		return err
	}
	if got != want {
		return errors.New("state differs from authorized fills")
	}
	if !trader(got) || !clearing(got) {
		return errors.New("missing bilateral authorization")
	}
	return nil
}
