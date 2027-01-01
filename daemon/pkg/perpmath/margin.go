package perpmath

import (
	"errors"
	"fmt"
	"math/big"
)

// Collateral uses the catalog decimals of its USD feed.
type Collateral struct {
	MarketID                   int
	Balance                    uint64
	InitialBPS, MaintenanceBPS int64
}

// Vault holds the immutable accounting parameters for one epoch.
type Vault struct {
	Domain                           Domain
	SettleScale, FeeBPS              int64
	Total, FeeFloor, LiquidationBond uint64
	Aux                              []Collateral
	Pledge                           PledgeStatic
}

// Oracle contains verified median leaves and the authenticated receipt
// credit bit (active and unexpired) for this vault at the same instant.
type Oracle struct {
	Feeds           map[int]Feed
	BTCCreditActive bool
}

func (o Oracle) feed(id int) (Feed, error) {
	f, ok := o.Feeds[id]
	if !ok {
		return Feed{}, fmt.Errorf("missing feed for market %d", id)
	}
	return f, f.validate()
}

func (v Vault) Validate(s VaultState) error {
	if err := s.validate(); err != nil {
		return err
	}
	if !validScale(v.SettleScale) || v.FeeBPS < TakerBPS || v.FeeBPS > bps {
		return errors.New("invalid settlement scale or fee")
	}
	minBond := uint64(100 * USD / v.SettleScale)
	if v.LiquidationBond < minBond || v.LiquidationBond > 1_000_000_000_000_000 {
		return errors.New("invalid liquidation bond")
	}
	if v.Total != s.Trader+s.Reserve+s.Fees+s.ReleaseBond || s.Fees < v.FeeFloor {
		return errors.New("settlement partition or fee floor mismatch")
	}
	if v.Pledge != s.Pledge || (s.Pledge.Registered && s.Pledge.MinBond < minBond) {
		return errors.New("pledge mismatch or insufficient minimum bond")
	}
	if len(v.Aux) != len(s.Aux) {
		return errors.New("collateral count mismatch")
	}
	// The state check above bounds the combined asset balances by MaxMoney.
	total := v.Total + v.LiquidationBond + 2*uint64(163_840*USD/v.SettleScale) + 1_000_000_000_000
	for j, a := range v.Aux {
		if _, err := Lookup(a.MarketID); err != nil {
			return err
		}
		if a.Balance != s.Aux[j].Balance || a.InitialBPS < 0 || a.InitialBPS > bps || a.MaintenanceBPS < 0 || a.MaintenanceBPS > bps || a.InitialBPS > a.MaintenanceBPS {
			return errors.New("invalid collateral weights or balance")
		}
		total += a.Balance
	}
	if total > MaxMoney {
		return errors.New("insufficient output headroom")
	}
	return nil
}

// Notional rounds the absolute USD exposure up to a reference atom.
func Notional(id int, quantity, price int64) (*big.Int, error) {
	m, err := Lookup(id)
	if err != nil {
		return nil, err
	}
	if !validQuantity(quantity) {
		return nil, errQuantity
	}
	if !validPrice(price) {
		return nil, errPrice
	}
	return m.notional(quantity, price), nil
}

// notional assumes a validated position and feed.
func (m Market) notional(quantity, price int64) *big.Int {
	return ceilDiv(mul(abs(i(quantity)), i(price)), i(m.scale()))
}

// PnL floors the combined price and funding numerator exactly once.
func (p Position) PnL(price int64, funding *big.Int) (*big.Int, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	if !validPrice(price) {
		return nil, errPrice
	}
	if !validFunding(funding) {
		return nil, errFunding
	}
	delta := sub(mul(i(price-p.EntryPrice), i(fundingScale)), sub(funding, p.EntryFunding))
	return floorDiv(mul(i(p.Quantity), delta), i(catalog[p.MarketID].scale()*fundingScale)), nil
}

// Margin reports USD reference atoms. Available is signed initial equity
// less IM. LiquidationPenalty is the target if both views breach MM.
type Margin struct {
	RawCollateral, InitialCollateral, MaintenanceCollateral *big.Int
	UnrealizedPnL, TotalPnL                                 *big.Int
	RawEquity, InitialEquity, MaintenanceEquity             *big.Int
	IM, MM, Available, LiquidationPenalty                   *big.Int
}

// Insolvent means negative equity before collateral haircuts.
func (r Margin) Insolvent() bool { return r.RawEquity.Sign() < 0 }

type Risk struct{ Mark, TWAP Margin }

func (r Risk) IsLiquidatable() bool {
	return r.Mark.MaintenanceEquity.Cmp(r.Mark.MM) < 0 && r.TWAP.MaintenanceEquity.Cmp(r.TWAP.MM) < 0
}

func (r *Margin) collateral(balance uint64, price, scale, initial, maintenance int64) {
	value := mul(u(balance), i(price))
	weighted := func(weight int64) *big.Int { return floorDiv(mul(value, i(weight)), i(scale*bps)) }
	r.RawCollateral.Add(r.RawCollateral, weighted(bps))
	r.InitialCollateral.Add(r.InitialCollateral, weighted(initial))
	r.MaintenanceCollateral.Add(r.MaintenanceCollateral, weighted(maintenance))
}

func requirement(n *big.Int, rate int64) *big.Int { return ceilDiv(mul(n, i(rate)), i(bps)) }

// Evaluate prices every position and collateral asset independently
// at mark and TWAP. Both views use the same cumulative funding.
func (v Vault) Evaluate(s VaultState, o Oracle) (Risk, error) {
	if err := v.Validate(s); err != nil {
		return Risk{}, err
	}
	mark, err := v.margin(s, o, false, nil)
	if err != nil {
		return Risk{}, err
	}
	twap, err := v.margin(s, o, true, nil)
	if err != nil {
		return Risk{}, err
	}
	return Risk{mark, twap}, nil
}

func (v Vault) margin(s VaultState, o Oracle, twap bool, closedFills map[int]int64) (Margin, error) {
	price := func(f Feed) int64 {
		if twap {
			return f.TWAP
		}
		return f.Mark
	}
	cash := mul(u(s.Trader), i(v.SettleScale))
	r := Margin{RawCollateral: cash, InitialCollateral: new(big.Int).Set(cash), MaintenanceCollateral: new(big.Int).Set(cash),
		UnrealizedPnL: i(0), IM: i(0), MM: i(0), LiquidationPenalty: i(0)}
	for _, a := range v.Aux {
		if a.Balance == 0 {
			continue
		}
		f, err := o.feed(a.MarketID)
		if err != nil {
			return Margin{}, err
		}
		r.collateral(a.Balance, price(f), catalog[a.MarketID].scale(), a.InitialBPS, a.MaintenanceBPS)
	}
	if s.Pledge.Registered && o.BTCCreditActive {
		f, err := o.feed(0)
		if err != nil {
			return Margin{}, err
		}
		r.collateral(s.Pledge.Satoshis, price(f), USD, BTCInitialBPS, BTCMaintenanceBPS)
	}
	for _, p := range s.Positions {
		m := catalog[p.MarketID]
		f, err := o.feed(m.ID)
		if err != nil {
			return Margin{}, err
		}
		px := price(f)
		pnl, err := p.PnL(px, f.Funding)
		if err != nil {
			return Margin{}, err
		}
		r.UnrealizedPnL.Add(r.UnrealizedPnL, pnl)
		n := m.notional(p.Quantity, px)
		r.MM.Add(r.MM, requirement(n, m.MMRBPS))
		r.LiquidationPenalty.Add(r.LiquidationPenalty, requirement(n, m.LiqPenaltyBPS))
		rate := m.IMRBPS
		if !f.Open {
			rate *= 2
			// The greater price requires more initial margin for either side.
			if fill := closedFills[m.ID]; fill > px {
				n = m.notional(p.Quantity, fill)
			}
		}
		r.IM.Add(r.IM, requirement(n, rate))
	}
	r.TotalPnL = add(i(s.RealizedPnL), r.UnrealizedPnL)
	r.RawEquity = add(r.RawCollateral, r.TotalPnL)
	r.InitialEquity = add(r.InitialCollateral, r.TotalPnL)
	r.MaintenanceEquity = add(r.MaintenanceCollateral, r.TotalPnL)
	r.Available = sub(r.InitialEquity, r.IM)
	return r, nil
}
