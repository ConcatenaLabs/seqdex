package perpmaker

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
)

const (
	// DripBlocks is Delta_drip, the blocks over which StakerFeeDrip pays out.
	DripBlocks = 1_440
	// FlushAtoms is the least amount a continuing vault flushes to StakerFeeDrip.
	FlushAtoms = DripBlocks + 1
	// OracleSigners is the size of the oracle quorum.
	OracleSigners = 7

	minPledgeSats  = 50_000
	maxPledgeSats  = 21_000_000 * 100_000_000
	minBondUSD     = 100 * perpmath.USD
	releaseBondBPS = 1_000
)

// Reasons a splice is refused, for errors.Is.
var (
	ErrSplice      = errors.New("no splice in flight")
	ErrBalance     = errors.New("flow overdraws or overflows a balance")
	ErrDischarge   = errors.New("transfer does not discharge realized PnL")
	ErrPositions   = errors.New("vault has open positions")
	ErrDeficit     = errors.New("trader balance does not cover realized losses")
	ErrMargin      = errors.New("splice leaves too little initial margin")
	ErrPledge      = errors.New("invalid BTC pledge")
	ErrReleaseBond = errors.New("BTC release bond below its minimum")
	ErrPledgeCap   = errors.New("active pledged BTC exceeds twice the least oracle bond")
)

// FlushAmount is how much of pending_staker_fees goes to StakerFeeDrip: all of it at
// a terminal close or from FlushAtoms up, and otherwise nothing.
func FlushAmount(pending uint64, terminal bool) uint64 {
	if terminal || pending >= FlushAtoms {
		return pending
	}
	return 0
}

// PledgeStatus is the status of a seqdex/btc-pledge-receipt.
type PledgeStatus uint8

const (
	PledgeNone PledgeStatus = iota
	PledgeActive
	PledgeReleased
	PledgeCertified
)

// PledgeUSD values a pledge in USD reference atoms, rounded down.
func PledgeUSD(satoshis uint64, btcPrice int64) (*big.Int, error) {
	if satoshis < minPledgeSats || satoshis > maxPledgeSats || btcPrice <= 0 || btcPrice > perpmath.MaxPrice {
		return nil, fmt.Errorf("%w: %d sat at %d", ErrPledge, satoshis, btcPrice)
	}
	return floorDiv(mul(u(satoshis), i(btcPrice)), i(perpmath.USD)), nil
}

// MinReleaseBond is b_rel_min_atoms of section 5.4: the greater of $100 and 10% of
// the pledge at its initial price, in settlement atoms.
func MinReleaseBond(satoshis uint64, initialPrice, settleScale int64) (uint64, error) {
	if settleScale != 1 && settleScale != 100 {
		return 0, fmt.Errorf("%w: settlement scale %d", perprelay.ErrConfig, settleScale)
	}
	usd, err := PledgeUSD(satoshis, initialPrice)
	if err != nil {
		return 0, err
	}
	bond := ceilDiv(mul(usd, i(releaseBondBPS)), i(maxBPS))
	if bond.Cmp(i(minBondUSD)) < 0 {
		bond = i(minBondUSD)
	}
	bond = ceilDiv(bond, i(settleScale))
	if bond.Cmp(i(perpmath.MaxMoney)) > 0 {
		return 0, fmt.Errorf("%w: release bond of %s atoms", ErrPledge, bond)
	}
	return bond.Uint64(), nil
}

// CheckReleaseBond requires B_rel >= b_rel_min_atoms of every active pledge.
func CheckReleaseBond(p perpmath.PledgeStatic, status PledgeStatus, bond uint64) error {
	if p.Registered && status == PledgeActive && bond < p.MinBond {
		return fmt.Errorf("%w: %d of %d atoms", ErrReleaseBond, bond, p.MinBond)
	}
	return nil
}

// CheckPledgeCap admits a new pledge worth newUSD when activeUSD is already active
// across the whole oracle quorum, not just with this maker. Both are valued at
// registration. The cap of twice the least bond stays well under the 4.75 bonds that
// a colluding quorum burns. Registrations must be checked one at a time.
func CheckPledgeCap(activeUSD, newUSD *big.Int, oracleBondsUSD [OracleSigners]uint64) error {
	if activeUSD == nil || newUSD == nil || activeUSD.Sign() < 0 || newUSD.Sign() < 0 {
		return fmt.Errorf("%w: missing or negative value", ErrPledgeCap)
	}
	least := oracleBondsUSD[0]
	for _, b := range oracleBondsUSD {
		if b < least {
			least = b
		}
	}
	total, limit := add(activeUSD, newUSD), mul(u(least), i(2))
	if total.Cmp(limit) > 0 {
		return fmt.Errorf("%w: %s of %s", ErrPledgeCap, total, limit)
	}
	return nil
}

// Registration adds a BTC pledge. The caller has verified its SPV proof.
type Registration struct {
	Pledge         perpmath.PledgeStatic
	InitialPrice   int64    // verified median BTC price
	ActiveUSD      *big.Int // quorum snapshot including committed registrations, excluding pending ones
	OracleBondsUSD [OracleSigners]uint64
}

func (r *Registration) check(settleScale int64) (*big.Int, error) {
	p := r.Pledge
	if !p.Registered {
		return nil, fmt.Errorf("%w: not registered", ErrPledge)
	}
	least, err := MinReleaseBond(p.Satoshis, r.InitialPrice, settleScale)
	if err != nil {
		return nil, err
	}
	if p.MinBond != least {
		return nil, fmt.Errorf("%w: commits a minimum bond of %d atoms, want %d", ErrPledge, p.MinBond, least)
	}
	usd, err := PledgeUSD(p.Satoshis, r.InitialPrice)
	if err != nil {
		return nil, err
	}
	return usd, CheckPledgeCap(r.ActiveUSD, usd, r.OracleBondsUSD)
}

// SpliceRequest ends a funding epoch. Flows are settlement atoms, or atoms of the
// auxiliary asset, that the splice transaction adds to a balance or, if negative,
// takes out.
type SpliceRequest struct {
	// Terminal closes the vault and pays out every balance. It allows no flows.
	Terminal        bool
	Time, MinHeight uint32 // of the first state of the next epoch

	TraderFlow, ReserveFlow, ReleaseBondFlow int64
	AuxFlow                                  []int64 // nil for none
	// PaidByTrader moves atoms from trader to clearing reserve, or back if
	// negative, and discharges as much realized PnL. It is the only thing that
	// changes realized PnL.
	PaidByTrader int64
	// LiquidationBond of the next epoch. Zero keeps the current one.
	LiquidationBond uint64

	// PledgeStatus is what the splice makes of the current pledge: PledgeActive
	// binds it to the next epoch, and the other two end it.
	PledgeStatus PledgeStatus
	Register     *Registration // nil for none
}

// SplicePlan is the outcome of a splice. With the flows of the request it accounts
// for every atom of the closing state.
type SplicePlan struct {
	SpliceID uint64 // assigned by BeginSplice, zero for an unreserved plan
	Terminal bool
	// Vault and State open the next epoch at sequence 0. They are zero if Terminal.
	Vault perpmath.Vault
	State perpmath.VaultState

	FlushAtoms uint64 // to StakerFeeDrip
	// ReleaseEscrow is the release bond of a pledge that ends without seizure.
	ReleaseEscrow uint64
	// ClearingPayout includes the release bond of a certified pledge.
	TraderPayout, ClearingPayout uint64
	AuxPayout                    []uint64 // to the trader; nil unless Terminal

	before, after perpmath.Margin // at the mark; zero if Terminal
	pledgeUSD     *big.Int        // value of a new registration, if any
}

func (p SplicePlan) clone() SplicePlan {
	if p.pledgeUSD != nil {
		p.pledgeUSD = new(big.Int).Set(p.pledgeUSD)
	}
	p.Vault, p.State = cloneVault(p.Vault), cloneState(p.State)
	p.AuxPayout = append([]uint64(nil), p.AuxPayout...)
	return p
}

func flow(balance *uint64, delta int64) error {
	n := add(u(*balance), i(delta))
	if n.Sign() < 0 || n.Cmp(i(perpmath.MaxMoney)) > 0 {
		return fmt.Errorf("%w: %d%+d", ErrBalance, *balance, delta)
	}
	*balance = n.Uint64()
	return nil
}

// PlanSplice plans the splice of a vault from its last co-signed state.
func PlanSplice(v perpmath.Vault, s perpmath.VaultState, r SpliceRequest, o perpmath.Oracle) (SplicePlan, error) {
	if err := v.Validate(s); err != nil {
		return SplicePlan{}, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	if s.Pledge.Registered != (r.PledgeStatus != PledgeNone) || r.PledgeStatus > PledgeCertified {
		return SplicePlan{}, fmt.Errorf("%w: status %d", ErrPledge, r.PledgeStatus)
	}
	if r.Terminal {
		if r.PledgeStatus == PledgeActive {
			return SplicePlan{}, fmt.Errorf("%w: terminal close requires release or certification", ErrPledge)
		}
		return planClose(v, s, r)
	}
	return planRoll(v, s, r, o)
}

// endPledge pays out the release bond: to the clearing maker if the pledged BTC is
// being seized, and otherwise to the escrow that trades it for the preimage.
func (p *SplicePlan) endPledge(status PledgeStatus, bond uint64) {
	if status == PledgeCertified {
		p.ClearingPayout += bond
	} else {
		p.ReleaseEscrow = bond
	}
}

func planClose(v perpmath.Vault, s perpmath.VaultState, r SpliceRequest) (SplicePlan, error) {
	if r.TraderFlow != 0 || r.ReserveFlow != 0 || r.ReleaseBondFlow != 0 || r.PaidByTrader != 0 || r.AuxFlow != nil || r.LiquidationBond != 0 || r.Register != nil {
		return SplicePlan{}, fmt.Errorf("%w: terminal close with flows", ErrRefused)
	}
	if len(s.Positions) != 0 {
		return SplicePlan{}, ErrPositions
	}
	// Stage 1 of the section 5.3.2 waterfall. The reserve caps what the trader wins.
	trader, clearing := s.Trader, s.Reserve
	pnl, scale := i(s.RealizedPnL), i(v.SettleScale)
	if pnl.Sign() >= 0 {
		win := floorDiv(pnl, scale).Uint64()
		if win > clearing {
			win = clearing
		}
		trader, clearing = trader+win, clearing-win
	} else {
		loss := ceilDiv(pnl.Neg(pnl), scale).Uint64()
		if loss > trader {
			return SplicePlan{}, fmt.Errorf("%w: %d of %d atoms", ErrDeficit, trader, loss)
		}
		trader, clearing = trader-loss, clearing+loss
	}
	p := SplicePlan{Terminal: true, FlushAtoms: FlushAmount(s.Fees, true), TraderPayout: trader, ClearingPayout: clearing}
	if s.Pledge.Registered {
		p.endPledge(r.PledgeStatus, s.ReleaseBond)
	}
	for _, a := range s.Aux {
		p.AuxPayout = append(p.AuxPayout, a.Balance)
	}
	return p, nil
}

func planRoll(v perpmath.Vault, s perpmath.VaultState, r SpliceRequest, o perpmath.Oracle) (SplicePlan, error) {
	if v.Domain.Epoch == ^uint64(0) || r.Time < s.Time || r.MinHeight < s.MinHeight {
		return SplicePlan{}, fmt.Errorf("%w: epoch, time or height", ErrRefused)
	}
	if r.AuxFlow != nil && len(r.AuxFlow) != len(s.Aux) {
		return SplicePlan{}, fmt.Errorf("%w: %d auxiliary flows", ErrRefused, len(r.AuxFlow))
	}
	w, t := cloneVault(v), cloneState(s)
	w.Domain.Epoch++
	t.Seq, t.Time, t.MinHeight = 0, r.Time, r.MinHeight

	p := SplicePlan{FlushAtoms: FlushAmount(s.Fees, false)}
	// What is not flushed becomes the floor, so no later state can take it back.
	t.Fees -= p.FlushAtoms
	w.FeeFloor = t.Fees

	if s.Pledge.Registered && r.PledgeStatus != PledgeActive {
		p.endPledge(r.PledgeStatus, s.ReleaseBond)
		t.Pledge, t.ReleaseBond = perpmath.PledgeStatic{}, 0
	}
	if r.Register != nil {
		if s.Pledge.Registered {
			return SplicePlan{}, fmt.Errorf("%w: another is registered", ErrPledge)
		}
		usd, err := r.Register.check(v.SettleScale)
		if err != nil {
			return SplicePlan{}, err
		}
		p.pledgeUSD = usd
		t.Pledge = r.Register.Pledge
	}
	w.Pledge = t.Pledge

	if err := flow(&t.Trader, r.TraderFlow); err != nil {
		return SplicePlan{}, fmt.Errorf("trader: %w", err)
	}
	if err := flow(&t.Reserve, r.ReserveFlow); err != nil {
		return SplicePlan{}, fmt.Errorf("reserve: %w", err)
	}
	if err := flow(&t.ReleaseBond, r.ReleaseBondFlow); err != nil {
		return SplicePlan{}, fmt.Errorf("release bond: %w", err)
	}
	// A pledge that is registered from here on is active.
	if err := CheckReleaseBond(t.Pledge, PledgeActive, t.ReleaseBond); err != nil {
		return SplicePlan{}, err
	}
	for j := range t.Aux {
		if r.AuxFlow != nil {
			if err := flow(&t.Aux[j].Balance, r.AuxFlow[j]); err != nil {
				return SplicePlan{}, fmt.Errorf("auxiliary %d: %w", j, err)
			}
		}
		w.Aux[j].Balance = t.Aux[j].Balance
		if leaf, ok := o.Feeds[w.Aux[j].MarketID]; ok {
			t.Aux[j].LastPrice = leaf.Mark
		}
	}
	if err := discharge(&t, r.PaidByTrader, v.SettleScale); err != nil {
		return SplicePlan{}, err
	}
	if r.LiquidationBond != 0 {
		w.LiquidationBond = r.LiquidationBond
	}
	w.Total = t.Trader + t.Reserve + t.Fees + t.ReleaseBond // Each is at most MaxMoney.

	before, err := v.Evaluate(s, o)
	if err != nil {
		return SplicePlan{}, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	after, err := w.Evaluate(t, o)
	if err != nil {
		return SplicePlan{}, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	// The covenant needs no oracle here, but neither party should sign away what
	// backs the other's open positions.
	if !kept(before.Mark.Available, after.Mark.Available) {
		return SplicePlan{}, ErrMargin
	}
	if err := keptCaps(v, s, before.Mark, w, t, after.Mark); err != nil {
		return SplicePlan{}, err
	}
	p.Vault, p.State, p.before, p.after = w, t, before.Mark, after.Mark
	return p, nil
}

// discharge settles realized PnL with an offsetting transfer. It may not overshoot,
// which would create a claim that no trade has.
func discharge(s *perpmath.VaultState, paidByTrader, settleScale int64) error {
	if paidByTrader == 0 {
		return nil
	}
	pnl, usd := i(s.RealizedPnL), mul(i(paidByTrader), i(settleScale))
	if pnl.Sign()*usd.Sign() >= 0 || usd.CmpAbs(pnl) > 0 {
		return fmt.Errorf("%w: %s against %s", ErrDischarge, usd, pnl)
	}
	// The value of the transfer is within that of the PnL, which bounds the atoms.
	if err := flow(&s.Trader, -paidByTrader); err != nil {
		return fmt.Errorf("trader: %w", err)
	}
	if err := flow(&s.Reserve, paidByTrader); err != nil {
		return fmt.Errorf("reserve: %w", err)
	}
	s.RealizedPnL = add(pnl, usd).Int64()
	return nil
}
