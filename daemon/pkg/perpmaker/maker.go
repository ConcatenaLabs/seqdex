// Package perpmaker is a reference clearing maker for SeqDEX perpetuals. It
// keeps the reserves of many bilateral vaults, decides which fills to co-sign,
// tracks the inventory they leave behind and plans the epoch splices between them.
//
// It does no I/O, reads no clock and holds no key. Callers supply the time, the
// verified oracle medians and the signatures. perpmath stays the authority on every
// state transition; this package only ever refuses more than it does.
package perpmaker

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"sync"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

const (
	maxBPS = 10_000
	// DefaultFillTTL is how many seconds a fill may wait for its signatures.
	DefaultFillTTL = 30
)

// Reasons a request is refused, for errors.Is. Refusals that perprelay or perpmath
// already name keep those names: perprelay.ErrConfig, ErrExpired, ErrFeed,
// ErrCollar and ErrSignature, and perpmath.ErrHalted.
var (
	ErrVault      = errors.New("unknown vault")
	ErrDuplicate  = errors.New("already registered")
	ErrBusy       = errors.New("vault has a step in flight")
	ErrQuote      = errors.New("no such live quote")
	ErrFill       = errors.New("no such fill in flight")
	ErrBudget     = errors.New("maker reserve budget exceeded")
	ErrReserve    = errors.New("insufficient unreserved clearing reserve")
	ErrReserveCap = errors.New("trader PnL exceeds 80% of the clearing reserve")
	ErrBondCap    = errors.New("trader collateral exceeds 10 times the liquidation bond")
	ErrHedge      = errors.New("legs are not a hedged cross-pair")
	ErrRefused    = errors.New("step refused")
)

func i(n int64) *big.Int         { return big.NewInt(n) }
func u(n uint64) *big.Int        { return new(big.Int).SetUint64(n) }
func add(a, b *big.Int) *big.Int { return new(big.Int).Add(a, b) }
func sub(a, b *big.Int) *big.Int { return new(big.Int).Sub(a, b) }
func mul(a, b *big.Int) *big.Int { return new(big.Int).Mul(a, b) }

// Divisors are positive, so Div rounds toward negative infinity.
func floorDiv(a, b *big.Int) *big.Int { return new(big.Int).Div(a, b) }
func ceilDiv(a, b *big.Int) *big.Int {
	q := floorDiv(new(big.Int).Neg(a), b)
	return q.Neg(q)
}

func positive(a *big.Int) *big.Int {
	if a.Sign() < 0 {
		return i(0)
	}
	return a
}

func abs64(n int64) int64 {
	if n < 0 {
		return -n
	}
	return n
}

// ReserveSlack is 4*L_0*S - 5*max(0, PnL) in USD reference atoms. The section 4.3
// limit of 80% of the reserve holds exactly when it is not negative. A non-positive
// settlement scale returns nil.
func ReserveSlack(totalPnL *big.Int, reserve uint64, settleScale int64) *big.Int {
	if settleScale <= 0 {
		return nil
	}
	return sub(mul(u(reserve), mul(i(4), i(settleScale))), mul(positive(totalPnL), i(5)))
}

// BondSlack is 10*LIQ_BOND_ATOMS*S - C_usd(raw) in USD reference atoms. The section
// 4.3 limit on trader collateral holds exactly when it is not negative. A
// non-positive settlement scale returns nil.
func BondSlack(rawCollateral *big.Int, bond uint64, settleScale int64) *big.Int {
	if settleScale <= 0 {
		return nil
	}
	return sub(mul(u(bond), mul(i(10), i(settleScale))), rawCollateral)
}

// kept reports whether a limit survives a step that adds no risk. Such a step may
// leave a limit that the market has already broken broken, or nobody could close
// out of it, but may not take it any further.
func kept(before, after *big.Int) bool { return after.Sign() >= 0 || after.Cmp(before) >= 0 }

// growth is the quantity by which a fill raises exposure: all that lies on the new
// side for an entry or a reversal, and zero for a strictly risk-reducing close.
func growth(position, delta int64) int64 {
	next := position + delta // Each is bounded by 10^16.
	switch {
	case next == 0:
		return 0
	case position == 0 || (next > 0) != (position > 0):
		return abs64(next)
	case abs64(next) > abs64(position):
		return abs64(delta)
	}
	return 0
}

func held(s perpmath.VaultState, market int) int64 {
	for _, p := range s.Positions {
		if p.MarketID == market {
			return p.Quantity
		}
	}
	return 0
}

// marginUSD is the initial margin of quantity at the greater of the fill and mark
// prices, at twice the catalog rate while the session is closed.
func marginUSD(market int, quantity, price int64, leaf perpmath.Feed) (*big.Int, error) {
	m, err := perpmath.Lookup(market)
	if err != nil {
		return nil, err
	}
	if leaf.Mark > price {
		price = leaf.Mark
	}
	n, err := perpmath.Notional(market, quantity, price)
	if err != nil {
		return nil, err
	}
	rate := m.IMRBPS
	if !leaf.Open {
		rate *= 2
	}
	return ceilDiv(mul(n, i(rate)), i(maxBPS)), nil
}

// netFills keeps one fill per market for ApplyFills and the signed proposal.
// A single fill cannot represent different prices or roles.
func netFills(fills []perpmath.Fill) ([]perpmath.Fill, error) {
	if len(fills) > perpmath.MarketCount {
		return nil, fmt.Errorf("%w: too many fills", ErrRefused)
	}
	var byMarket [perpmath.MarketCount]struct {
		first *perpmath.Fill
		delta big.Int
	}
	net := make([]perpmath.Fill, 0, len(fills))
	for j, f := range fills {
		if _, err := f.TakerNotional(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRefused, err)
		}
		m := &byMarket[f.MarketID]
		if m.first == nil {
			net = append(net, f)
			m.first = &fills[j]
		} else if f.Price != m.first.Price || f.Role != m.first.Role {
			return nil, fmt.Errorf("%w: conflicting fills for market %d", ErrRefused, f.MarketID)
		}
		m.delta.Add(&m.delta, i(f.Delta))
	}
	for j, f := range net {
		delta := &byMarket[f.MarketID].delta
		if delta.Sign() == 0 || delta.CmpAbs(i(perpmath.MaxQuantity)) > 0 {
			return nil, fmt.Errorf("%w: invalid net quantity for market %d", ErrRefused, f.MarketID)
		}
		net[j].Delta = delta.Int64()
	}
	return net, nil
}

// Admit applies the off-chain admission rules of sections 3.3.2 and 4.3 to a step
// and returns the state it leads to. margin is the initial margin, in USD reference
// atoms, of the exposure the step adds.
//
// Fills for one market must share a price and role. Their net delta determines
// the single fill used for fees, margin and the state transition.
//
// Steps that add exposure must leave both caps intact. Steps that only reduce it
// must not worsen a cap that is already broken.
func Admit(v perpmath.Vault, s perpmath.VaultState, o perpmath.Oracle, step perpmath.Step) (next perpmath.VaultState, margin *big.Int, err error) {
	return admit(v, s, o, &step)
}

func admit(v perpmath.Vault, s perpmath.VaultState, o perpmath.Oracle, step *perpmath.Step) (next perpmath.VaultState, margin *big.Int, err error) {
	fail := func(err error) (perpmath.VaultState, *big.Int, error) { return perpmath.VaultState{}, nil, err }
	before, err := v.Evaluate(s, o)
	if err != nil {
		return fail(fmt.Errorf("%w: %v", ErrRefused, err))
	}
	step.Fills, err = netFills(step.Fills)
	if err != nil {
		return fail(err)
	}
	margin = i(0)
	grows := false
	for _, f := range step.Fills {
		leaf, ok := o.Feeds[f.MarketID]
		if !ok {
			return fail(fmt.Errorf("%w: market %d", perprelay.ErrFeed, f.MarketID))
		}
		if n := growth(held(s, f.MarketID), f.Delta); n != 0 {
			if leaf.Halted {
				return fail(fmt.Errorf("market %d allows closes only: %w", f.MarketID, perpmath.ErrHalted))
			}
			im, err := marginUSD(f.MarketID, n, f.Price, leaf)
			if err != nil {
				return fail(fmt.Errorf("%w: %v", ErrRefused, err))
			}
			margin.Add(margin, im)
			grows = true
		}
		if leaf.Open || leaf.Halted {
			continue
		}
		lo, hi, err := perprelay.ClosedCollar(uint8(f.MarketID), false, o)
		if err != nil {
			return fail(err)
		}
		if p := i(f.Price); p.Cmp(lo) < 0 || p.Cmp(hi) > 0 {
			return fail(fmt.Errorf("%w: %d not in [%s, %s]", perprelay.ErrCollar, f.Price, lo, hi))
		}
	}
	// ApplyFills charges the role-aware fee, evaluates 2*IMR at the worse of fill
	// and close in a closed session, and enforces the margin gate.
	next, err = v.ApplyFills(s, o, *step)
	if err != nil {
		if grows {
			err = nameCap(v, s, o, *step, before.Mark.RawCollateral, err)
		} else {
			err = fmt.Errorf("%w: %v", ErrRefused, err)
		}
		return fail(err)
	}
	if grows {
		return next, margin, nil // ApplyFills has enforced both caps.
	}
	after, err := v.Evaluate(next, o)
	if err != nil {
		return fail(fmt.Errorf("%w: %v", ErrRefused, err))
	}
	if err := keptCaps(v, s, before.Mark, v, next, after.Mark); err != nil {
		return fail(err)
	}
	return next, margin, nil
}

// keptCaps compares both caps across a step or splice that adds no exposure.
func keptCaps(v perpmath.Vault, s perpmath.VaultState, before perpmath.Margin, w perpmath.Vault, t perpmath.VaultState, after perpmath.Margin) error {
	if !kept(ReserveSlack(before.TotalPnL, s.Reserve, v.SettleScale), ReserveSlack(after.TotalPnL, t.Reserve, w.SettleScale)) {
		return ErrReserveCap
	}
	if !kept(BondSlack(before.RawCollateral, v.LiquidationBond, v.SettleScale), BondSlack(after.RawCollateral, w.LiquidationBond, w.SettleScale)) {
		return ErrBondCap
	}
	return nil
}

// nameCap tells the caps apart from the other reasons perpmath refused a step:
// either calls for a splice, where thin margin calls for a smaller fill.
func nameCap(v perpmath.Vault, s perpmath.VaultState, o perpmath.Oracle, step perpmath.Step, raw *big.Int, cause error) error {
	// A step changes the trader's collateral by its fee alone.
	if fee, err := perpmath.Fee(step.Fills, v.SettleScale, v.FeeBPS); err == nil {
		if BondSlack(sub(raw, mul(fee, i(v.SettleScale))), v.LiquidationBond, v.SettleScale).Sign() < 0 {
			return fmt.Errorf("%w: %v", ErrBondCap, cause)
		}
	}
	// Of all the rules only the reserve cap gets easier with a larger reserve. Use
	// the room that section 4.1 leaves under MAX_MONEY.
	dust := 2*uint64(163_840*perpmath.USD/v.SettleScale) + 1_000_000_000_000
	used := add(u(v.Total), u(v.LiquidationBond))
	used.Add(used, u(dust))
	for _, a := range v.Aux {
		used.Add(used, u(a.Balance))
	}
	if used.Cmp(i(perpmath.MaxMoney)) >= 0 {
		return fmt.Errorf("%w: %v", ErrRefused, cause)
	}
	room := perpmath.MaxMoney - used.Uint64()
	v.Total += room
	s.Reserve += room
	if _, err := v.ApplyFills(cloneState(s), o, step); err == nil {
		return fmt.Errorf("%w: %v", ErrReserveCap, cause)
	}
	return fmt.Errorf("%w: %v", ErrRefused, cause)
}

// Prices is a two-sided quote. USD prices are in reference atoms and the prices of
// a cross-pair in satoshis, per whole base unit.
type Prices struct{ Bid, Ask int64 }

// CrossPrices returns the cross-pair quote implied by the maker's USD quotes of
// market id and of BTC. Both sides round in the maker's favour.
func CrossPrices(id int, base, btc Prices) (Prices, error) {
	// Only the ratio matters, so any depth will do.
	book := func(p Prices) perpmath.Book {
		return perpmath.Book{Bids: []perpmath.Level{{Price: p.Bid, Quantity: 1}}, Asks: []perpmath.Level{{Price: p.Ask, Quantity: 1}}}
	}
	x, err := perpmath.ImpliedBook(id, book(base), book(btc))
	if err != nil {
		return Prices{}, err
	}
	if len(x.Bids) == 0 || len(x.Asks) == 0 || !x.Asks[0].Sats.IsInt64() || x.Asks[0].Sats.Int64() > perpmath.MaxPrice {
		return Prices{}, perprelay.ErrPrice
	}
	return Prices{x.Bids[0].Sats.Int64(), x.Asks[0].Sats.Int64()}, nil
}

// QuoteFills returns the trader's fills for taking size base atoms of a quote.
//
// The BTC leg of a cross-pair trades at the BTC mark. Only the ratio of the legs is
// negotiated, and perprelay.ClosedCollar converts at the mark too. Were the level
// open to choice, a low one would shrink the notional that the fee is charged on.
func QuoteFills(q perprelay.PerpQuote, size int64, o perpmath.Oracle) ([]perpmath.Fill, error) {
	base := perpmath.Fill{MarketID: int(q.MarketID), Delta: size, Price: q.PriceE8, Role: perpmath.Taker}
	round := ceilDiv
	if q.Side == perprelay.Bid {
		base.Delta, round = -size, floorDiv
	}
	if !q.PricedInBTC {
		_, err := base.TakerNotional()
		return []perpmath.Fill{base}, err
	}
	btc, ok := o.Feeds[0]
	if !ok {
		return nil, fmt.Errorf("%w: market 0", perprelay.ErrFeed)
	}
	p := round(mul(i(q.PriceE8), i(btc.Mark)), i(perpmath.USD))
	if p.Sign() <= 0 || p.Cmp(i(perpmath.MaxPrice)) > 0 {
		return nil, fmt.Errorf("%w: implied USD leg at %s", perprelay.ErrPrice, p)
	}
	base.Price = p.Int64()
	return perpmath.CrossEntry(base, btc.Mark, perpmath.Taker)
}

// CheckQuotedCross requires the exact hedge even on a close. Only that
// quantity is priced by the synthetic spread when BTC executes at the mark.
func CheckQuotedCross(fills []perpmath.Fill) error {
	return checkCross(nil, fills)
}

// CheckCross holds a step to one atomic synthetic trade against the state before it:
// exactly one fill each of a market and of BTC, with opposite signs, which is also
// the shape that pays the single composite fee.
//
// An entry needs the exact hedge of section 2.4. Rounding half away leaves it within
// 0.5 sat of the quoted ratio, and the BTC PnL identity is exact up to that. The
// ratio has moved by the time of a close, so a close instead strictly reduces both
// positions.
func CheckCross(s perpmath.VaultState, fills []perpmath.Fill) error {
	return checkCross(&s, fills)
}

func checkCross(closeAgainst *perpmath.VaultState, fills []perpmath.Fill) error {
	if len(fills) != 2 {
		return fmt.Errorf("%w: %d fills", ErrHedge, len(fills))
	}
	base, btc := fills[0], fills[1]
	if base.MarketID == 0 {
		base, btc = btc, base
	}
	if base.MarketID == 0 || btc.MarketID != 0 {
		return fmt.Errorf("%w: markets %d and %d", ErrHedge, base.MarketID, btc.MarketID)
	}
	if base.Delta == 0 || btc.Delta == 0 || (base.Delta > 0) == (btc.Delta > 0) {
		return fmt.Errorf("%w: legs must be nonzero and opposite in sign", ErrHedge)
	}
	want, err := perpmath.Hedge(base.MarketID, base.Delta, base.Price, btc.Price)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrHedge, err)
	}
	if _, err := btc.TakerNotional(); err != nil {
		return fmt.Errorf("%w: %v", ErrHedge, err)
	}
	closes := closeAgainst != nil && growth(held(*closeAgainst, base.MarketID), base.Delta) == 0 &&
		growth(held(*closeAgainst, 0), btc.Delta) == 0
	if btc.Delta != want && !closes {
		return fmt.Errorf("%w: %d sat, want %d", ErrHedge, btc.Delta, want)
	}
	return nil
}

// Config configures an Engine.
type Config struct {
	Genesis [32]byte
	Maker   [32]byte // x-only key that signs the quotes
	// BudgetUSD bounds the clearing reserves of all vaults together, in USD
	// reference atoms because settlement assets differ in decimals.
	BudgetUSD   int64
	FillTTL     uint64 // seconds; zero is DefaultFillTTL
	MaxQuoteTTL uint64 // seconds; zero is relaymesh.DefaultMaxTTL
	Hedge       [perpmath.MarketCount]HedgeParams
}

// Engine is the maker's ledger. It is safe for concurrent use. If times go
// backwards it goes by the latest.
//
// A quote reserves the initial margin of its full size from the clearing reserve of
// one vault. A fill and the unfilled balance each need their own margin. A vault
// signs one step at a time, since each state builds on the last.
type Engine struct {
	cfg       Config
	policy    perprelay.Policy
	inventory *Inventory

	mu               sync.Mutex
	lastNow          uint64
	vaults           map[[32]byte]*ledger
	quotes           map[[32]byte]*quoteHold
	lastSpliceID     uint64
	pendingPledgeUSD big.Int
}

type ledger struct {
	vault    perpmath.Vault
	state    perpmath.VaultState
	reserved uint64 // atoms held by quotes and by fill
	fill     *fillHold
	splice   *SplicePlan
}

type quoteHold struct {
	vaultID   [32]byte
	quote     perprelay.PerpQuote
	remaining int64
	atoms     uint64
}

type fillHold struct {
	cross      *crossReservation
	proposal   Proposal
	quote      *quoteHold // nil without one
	size       int64
	original   uint64 // quote reservation to restore on abort
	quoteLimit uint64 // reserve left after paying positive PnL at the proposed mark
}

// NewEngine returns an engine without vaults.
func NewEngine(cfg Config) (*Engine, error) {
	if cfg.Maker == [32]byte{} || cfg.BudgetUSD <= 0 {
		return nil, fmt.Errorf("%w: maker key and reserve budget are required", perprelay.ErrConfig)
	}
	if cfg.FillTTL == 0 {
		cfg.FillTTL = DefaultFillTTL
	}
	inv, err := NewInventory(cfg.Hedge)
	if err != nil {
		return nil, err
	}
	// The maker signs a quote after reserving for it, so there is no signature yet.
	unsigned := relaymesh.VerifierFunc(func(_, _ [32]byte, _ [64]byte) bool { return true })
	return &Engine{
		cfg:       cfg,
		policy:    perprelay.Policy{Genesis: cfg.Genesis, Verifier: unsigned, MaxTTL: cfg.MaxQuoteTTL},
		inventory: inv,
		vaults:    make(map[[32]byte]*ledger),
		quotes:    make(map[[32]byte]*quoteHold),
	}, nil
}

// Inventory is the maker's exposure over the committed states of all vaults.
func (e *Engine) Inventory() *Inventory { return e.inventory }

func cloneVault(v perpmath.Vault) perpmath.Vault {
	v.Aux = append([]perpmath.Collateral(nil), v.Aux...)
	return v
}

func cloneState(s perpmath.VaultState) perpmath.VaultState {
	s.Aux = append([]perpmath.Auxiliary(nil), s.Aux...)
	s.Positions = append([]perpmath.Position(nil), s.Positions...)
	for j := range s.Positions {
		s.Positions[j].EntryFunding = new(big.Int).Set(s.Positions[j].EntryFunding)
	}
	return s
}

// OpenVault adds a vault at its latest co-signed state.
func (e *Engine) OpenVault(v perpmath.Vault, s perpmath.VaultState) error {
	if err := v.Validate(s); err != nil {
		return fmt.Errorf("%w: %v", ErrRefused, err)
	}
	if v.Domain.Genesis != e.cfg.Genesis {
		return fmt.Errorf("%w: vault is on another chain", ErrRefused)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	id := v.Domain.VaultID
	if e.vaults[id] != nil {
		return fmt.Errorf("vault %x: %w", id, ErrDuplicate)
	}
	if err := e.checkBudget(id, mul(u(s.Reserve), i(v.SettleScale))); err != nil {
		return err
	}
	l := &ledger{vault: cloneVault(v), state: cloneState(s)}
	e.vaults[id] = l
	e.inventory.set(id, l.state.Positions)
	return nil
}

// deployed is the USD value of the vault's clearing reserve. A splice counts from
// when it is planned and the old epoch until it is replaced.
func (l *ledger) deployed() *big.Int {
	atoms := l.state.Reserve
	if l.splice != nil && l.splice.State.Reserve > atoms {
		atoms = l.splice.State.Reserve
	}
	return mul(u(atoms), i(l.vault.SettleScale))
}

// checkBudget asks whether vault id may hold a reserve worth usd.
func (e *Engine) checkBudget(id [32]byte, usd *big.Int) error {
	total := new(big.Int).Set(usd)
	for other, l := range e.vaults {
		if other != id {
			total.Add(total, l.deployed())
		}
	}
	if total.Cmp(i(e.cfg.BudgetUSD)) > 0 {
		return fmt.Errorf("%w: %s of %d", ErrBudget, total, e.cfg.BudgetUSD)
	}
	return nil
}

// Deployed is the USD value of all clearing reserves, which BudgetUSD bounds.
func (e *Engine) Deployed() *big.Int {
	e.mu.Lock()
	defer e.mu.Unlock()
	total := i(0)
	for _, l := range e.vaults {
		total.Add(total, l.deployed())
	}
	return total
}

// Vault returns a copy of a vault and its latest committed state.
func (e *Engine) Vault(id [32]byte) (perpmath.Vault, perpmath.VaultState, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	l := e.vaults[id]
	if l == nil {
		return perpmath.Vault{}, perpmath.VaultState{}, ErrVault
	}
	return cloneVault(l.vault), cloneState(l.state), nil
}

// unreserved is what a clearing reserve has left after what it owes the trader at
// the mark and what is in flight. It is negative if the market has overtaken it.
func unreserved(reserve, reserved uint64, totalPnL *big.Int, scale int64) *big.Int {
	return sub(sub(u(reserve), u(reserved)), ceilDiv(positive(totalPnL), i(scale)))
}

// Reserved returns the settlement atoms a vault holds for quotes and fills in
// flight at unix time now, and what its reserve has left for more.
func (e *Engine) Reserved(id [32]byte, o perpmath.Oracle, now uint64) (reserved uint64, free *big.Int, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.advance(now)
	l := e.vaults[id]
	if l == nil {
		return 0, nil, ErrVault
	}
	free, err = l.free(o)
	if err != nil {
		return 0, nil, err
	}
	return l.reserved, free, nil
}

func (l *ledger) capacity(s perpmath.VaultState, o perpmath.Oracle) (*big.Int, error) {
	r, err := l.vault.Evaluate(s, o)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", perprelay.ErrFeed, err)
	}
	return unreserved(s.Reserve, 0, r.Mark.TotalPnL, l.vault.SettleScale), nil
}

// New quotes must fit whether the pending fill commits or aborts.
func (l *ledger) free(o perpmath.Oracle) (*big.Int, error) {
	before, err := l.capacity(l.state, o)
	if err != nil {
		return nil, err
	}
	if f := l.fill; f != nil {
		after, err := l.capacity(f.proposal.Next, o)
		if err != nil {
			return nil, err
		}
		if f.quote != nil {
			// A lower mark or a close may have freed margin needed on rollback.
			if split := f.quote.atoms + f.proposal.Reserved; split < f.original {
				before.Sub(before, u(f.original-split))
			}
		}
		if after.Cmp(before) < 0 {
			before = after
		}
		if commitCap := add(u(f.quoteLimit), u(f.proposal.Reserved)); commitCap.Cmp(before) < 0 {
			before = commitCap
		}
	}
	return sub(before, u(l.reserved)), nil
}

// idle returns a vault that can take a new step.
func (e *Engine) idle(id [32]byte) (*ledger, error) {
	l := e.vaults[id]
	if l == nil {
		return nil, ErrVault
	}
	if l.fill != nil || l.splice != nil {
		return nil, ErrBusy
	}
	return l, nil
}

// PublishQuote reserves the margin of a quote against a vault. Sign and gossip the
// quote only once this has succeeded: the signature is not checked here.
func (e *Engine) PublishQuote(vaultID [32]byte, q perprelay.PerpQuote, o perpmath.Oracle, now uint64) error {
	if q.Maker != e.cfg.Maker {
		return fmt.Errorf("%w: quote is by another maker", ErrQuote)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now = e.advance(now)
	if err := e.policy.ValidateQuote(&q, o, now); err != nil {
		return err
	}
	if e.quotes[q.QuoteID] != nil {
		return fmt.Errorf("quote %x: %w", q.QuoteID, ErrDuplicate)
	}
	l := e.vaults[vaultID]
	if l == nil {
		return ErrVault
	}
	if l.splice != nil {
		return ErrBusy
	}
	atoms, err := l.quoteAtoms(q, q.SizeAtoms, o)
	if err != nil {
		return err
	}
	free, err := l.free(o)
	if err != nil {
		return err
	}
	if atoms.Cmp(free) > 0 {
		return fmt.Errorf("%w: %s atoms needed, %s free", ErrReserve, atoms, free)
	}
	l.reserved += atoms.Uint64()
	e.quotes[q.QuoteID] = &quoteHold{vaultID: vaultID, quote: q, remaining: q.SizeAtoms, atoms: atoms.Uint64()}
	return nil
}

func (l *ledger) quoteAtoms(q perprelay.PerpQuote, size int64, o perpmath.Oracle) (*big.Int, error) {
	fills, err := QuoteFills(q, size, o)
	if err != nil {
		return nil, err
	}
	total := i(0)
	for _, f := range fills {
		im, err := marginUSD(f.MarketID, f.Delta, f.Price, o.Feeds[f.MarketID])
		if err != nil {
			return nil, err
		}
		total.Add(total, im)
	}
	return ceilDiv(total, i(l.vault.SettleScale)), nil
}

// CancelQuote releases a quote. A fill already taken from it goes on.
func (e *Engine) CancelQuote(quoteID [32]byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	h := e.quotes[quoteID]
	if h == nil {
		return ErrQuote
	}
	e.dropQuote(h)
	return nil
}

func (e *Engine) dropQuote(h *quoteHold) {
	l := e.vaults[h.vaultID]
	l.reserved -= h.atoms
	if l.fill != nil && l.fill.quote == h {
		l.fill.quote = nil
	}
	delete(e.quotes, h.quote.QuoteID)
}

// advance moves the clock and releases what has expired. Callers hold the lock.
func (e *Engine) advance(now uint64) uint64 {
	if now > e.lastNow {
		e.lastNow = now
	}
	for _, h := range e.quotes {
		if h.quote.ExpiresAt <= e.lastNow {
			e.dropQuote(h)
		}
	}
	for _, l := range e.vaults {
		if f := l.fill; f != nil && f.proposal.ExpiresAt <= e.lastNow && (f.cross == nil || !f.cross.pinned) {
			e.abort(l)
		}
	}
	return e.lastNow
}

// Expire releases everything that has expired at unix time now. Every other call
// that takes the time does so first.
func (e *Engine) Expire(now uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.advance(now)
}

// FillRequest asks for the next state of a vault.
type FillRequest struct {
	VaultID [32]byte
	// QuoteID takes Size base atoms of a published quote. Step.Fills must then be
	// empty, and the engine derives it from the quote.
	QuoteID [32]byte
	Size    int64
	// Step without a QuoteID carries fills at prices the maker has agreed to
	// elsewhere, such as a close. Role is the trader's.
	Step perpmath.Step
	// Cross holds Step.Fills to CheckCross.
	Cross bool
}

// Proposal is a step both parties may sign.
type Proposal struct {
	Step      perpmath.Step
	Next      perpmath.VaultState
	Digest    [32]byte // what both sign, and the name of the fill
	Fee       uint64   // taker fee in settlement atoms
	Reserved  uint64   // settlement atoms held until commit or abort
	ExpiresAt uint64   // unix seconds
}

func (p Proposal) clone() Proposal {
	p.Step.Fills = append([]perpmath.Fill(nil), p.Step.Fills...)
	p.Next = cloneState(p.Next)
	return p
}

// BeginFill admits a fill, reserves its margin and returns the state to sign. It
// blocks any other step of the vault until CommitFill, AbortFill or expiry.
func (e *Engine) BeginFill(r FillRequest, o perpmath.Oracle, now uint64) (Proposal, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.beginFillLocked(r, o, e.advance(now))
}

func (e *Engine) beginFillLocked(r FillRequest, o perpmath.Oracle, now uint64) (Proposal, error) {
	expires := now + e.cfg.FillTTL
	if expires < now {
		return Proposal{}, fmt.Errorf("%w: time overflows", perprelay.ErrExpired)
	}
	l, err := e.idle(r.VaultID)
	if err != nil {
		return Proposal{}, err
	}
	step := r.Step
	var h *quoteHold
	if r.QuoteID != [32]byte{} {
		h = e.quotes[r.QuoteID]
		if h == nil || h.vaultID != r.VaultID {
			return Proposal{}, ErrQuote
		}
		if len(step.Fills) != 0 || r.Size <= 0 || r.Size > h.remaining {
			return Proposal{}, fmt.Errorf("%w: %d atoms of %d left", perprelay.ErrSize, r.Size, h.remaining)
		}
		// The session may have changed since the quote was published.
		if err := e.policy.ValidateQuote(&h.quote, o, now); err != nil {
			return Proposal{}, err
		}
		if step.Fills, err = QuoteFills(h.quote, r.Size, o); err != nil {
			return Proposal{}, err
		}
	}
	if r.Cross || (h != nil && h.quote.PricedInBTC) {
		if err := CheckCross(l.state, step.Fills); err != nil {
			return Proposal{}, err
		}
	}
	next, margin, err := admit(l.vault, l.state, o, &step)
	if err != nil {
		return Proposal{}, err
	}
	digest, err := next.Commitment(l.vault.Domain)
	if err != nil {
		return Proposal{}, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	// Round each obligation independently before replacing the original hold.
	atoms := ceilDiv(margin, i(l.vault.SettleScale))
	left := i(0)
	var original uint64
	if h != nil {
		original = h.atoms
		if r.Size < h.remaining {
			left, err = l.quoteAtoms(h.quote, h.remaining-r.Size, o)
			if err != nil {
				return Proposal{}, err
			}
		}
	}
	before, err := l.capacity(l.state, o)
	if err != nil {
		return Proposal{}, err
	}
	after, err := l.capacity(next, o)
	if err != nil {
		return Proposal{}, err
	}
	total := add(u(l.reserved-original), add(atoms, left))
	// A strict close can proceed despite a shortfall. Any extra margin for
	// repricing the remainder still needs funding.
	if atoms.Sign() > 0 || left.Cmp(u(original)) > 0 {
		if total.Cmp(before) > 0 || total.Cmp(after) > 0 {
			return Proposal{}, ErrReserve
		}
	}
	if h != nil {
		h.atoms = left.Uint64()
		h.remaining -= r.Size
	}
	l.reserved = total.Uint64()
	p := Proposal{Step: step, Next: next, Digest: digest, Fee: next.Fees - l.state.Fees, Reserved: atoms.Uint64(), ExpiresAt: expires}
	l.fill = &fillHold{proposal: p, quote: h, size: r.Size, original: original, quoteLimit: positive(after).Uint64()}
	return p.clone(), nil
}

func (e *Engine) inFlight(vaultID, digest [32]byte) (*ledger, error) {
	l := e.vaults[vaultID]
	if l == nil {
		return nil, ErrVault
	}
	if l.fill == nil || l.fill.proposal.Digest != digest {
		return nil, ErrFill
	}
	if l.fill.cross != nil {
		return nil, ErrBusy
	}
	return l, nil
}

// CommitFill makes a proposal the vault's state and returns the maker's signature.
// trader checks the trader's signature over the digest; sign then makes the maker's.
// The maker's signature is thus never out while the fill can still expire. Neither
// function may call the engine back. On error the fill is still in flight.
// A close that increases trader profit may withdraw quotes to cover it at the
// mark supplied to BeginFill.
func (e *Engine) CommitFill(vaultID, digest [32]byte, trader func(digest [32]byte) bool, sign func(digest [32]byte) ([64]byte, error), now uint64) ([64]byte, error) {
	if trader == nil || sign == nil {
		return [64]byte{}, fmt.Errorf("%w: both signature functions are required", perprelay.ErrConfig)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.advance(now)
	l, err := e.inFlight(vaultID, digest)
	if err != nil {
		return [64]byte{}, err
	}
	if err := l.checkpointLocked(); err != nil {
		return [64]byte{}, err
	}
	if !trader(digest) {
		return [64]byte{}, fmt.Errorf("trader: %w", perprelay.ErrSignature)
	}
	sig, err := sign(digest)
	if err != nil {
		return [64]byte{}, fmt.Errorf("maker: %w", err)
	}
	e.commitLocked(vaultID, l)
	return sig, nil
}

// Check the exact successor before releasing a signature or changing inventory.
func (l *ledger) checkpointLocked() error {
	p := l.fill.proposal
	if !NextSequence(l.state.Seq, p.Next.Seq) {
		return perprelay.ErrStaleSeq
	}
	digest, err := p.Next.Commitment(l.vault.Domain)
	if err != nil || digest != p.Digest {
		return perprelay.ErrCheckpoint
	}
	return nil
}

// NextSequence checks a single state step within one funding epoch.
func NextSequence(prev, next uint64) bool {
	return next > prev && next-prev == 1
}

func (e *Engine) commitLocked(vaultID [32]byte, l *ledger) {
	f := l.fill
	l.state, l.fill = f.proposal.Next, nil
	l.reserved -= f.proposal.Reserved
	if h := f.quote; h != nil && h.remaining == 0 {
		e.dropQuote(h)
	}
	if l.reserved > f.quoteLimit {
		e.trimQuotes(vaultID, f.quoteLimit)
	}
	e.inventory.set(vaultID, l.state.Positions)
}

// Withdraw the fewest quotes needed to cover a close. Prefer the smallest
// quote that covers the remaining shortfall, breaking ties by quote ID.
func (e *Engine) trimQuotes(vaultID [32]byte, limit uint64) {
	l := e.vaults[vaultID]
	var quotes []*quoteHold
	for _, h := range e.quotes {
		if h.vaultID == vaultID {
			quotes = append(quotes, h)
		}
	}
	sort.Slice(quotes, func(i, j int) bool {
		a, b := quotes[i], quotes[j]
		if a.atoms != b.atoms {
			return a.atoms > b.atoms
		}
		return bytes.Compare(a.quote.QuoteID[:], b.quote.QuoteID[:]) < 0
	})
	for j, h := range quotes {
		if j+1 < len(quotes) && quotes[j+1].atoms >= l.reserved-limit {
			continue
		}
		e.dropQuote(h)
		if l.reserved <= limit {
			break
		}
	}
}

// AbortFill gives up on a fill. What it took from a quote returns to the quote if
// that is still live.
func (e *Engine) AbortFill(vaultID, digest [32]byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	l, err := e.inFlight(vaultID, digest)
	if err != nil {
		return err
	}
	e.abort(l)
	return nil
}

func (e *Engine) abort(l *ledger) {
	f := l.fill
	l.fill = nil
	l.reserved -= f.proposal.Reserved
	if h := f.quote; h != nil {
		l.reserved = l.reserved - h.atoms + f.original
		h.atoms = f.original
		h.remaining += f.size
	}
}

// BeginSplice plans the end of a vault's funding epoch from its latest state and
// blocks fills and new quotes until CommitSplice or AbortSplice. Live quotes carry
// over to the next epoch, but a terminal close needs them cancelled first.
// The returned SpliceID identifies this attempt even if the same plan is retried.
func (e *Engine) BeginSplice(vaultID [32]byte, r SpliceRequest, o perpmath.Oracle, now uint64) (SplicePlan, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.advance(now)
	l, err := e.idle(vaultID)
	if err != nil {
		return SplicePlan{}, err
	}
	plan, err := PlanSplice(l.vault, l.state, r, o)
	if err != nil {
		return SplicePlan{}, err
	}
	if plan.Terminal {
		for _, h := range e.quotes {
			if h.vaultID == vaultID {
				return SplicePlan{}, fmt.Errorf("%w: quote %x is live", ErrBusy, h.quote.QuoteID)
			}
		}
	} else {
		if plan.State.Reserve > l.state.Reserve {
			if err := e.checkBudget(vaultID, mul(u(plan.State.Reserve), i(l.vault.SettleScale))); err != nil {
				return SplicePlan{}, err
			}
		}
		before := unreserved(l.state.Reserve, l.reserved, plan.before.TotalPnL, l.vault.SettleScale)
		after := unreserved(plan.State.Reserve, l.reserved, plan.after.TotalPnL, l.vault.SettleScale)
		if l.reserved > 0 && !kept(before, after) {
			return SplicePlan{}, fmt.Errorf("%w: %d atoms are in flight", ErrReserve, l.reserved)
		}
	}
	if e.lastSpliceID == ^uint64(0) {
		return SplicePlan{}, fmt.Errorf("%w: splice IDs exhausted", ErrRefused)
	}
	if plan.pledgeUSD != nil {
		total := add(&e.pendingPledgeUSD, plan.pledgeUSD)
		if err := CheckPledgeCap(r.Register.ActiveUSD, total, r.Register.OracleBondsUSD); err != nil {
			return SplicePlan{}, err
		}
		e.pendingPledgeUSD.Set(total)
	}
	e.lastSpliceID++
	plan.SpliceID = e.lastSpliceID
	l.splice = &plan
	return plan.clone(), nil
}

func (e *Engine) finishSplice(vaultID [32]byte, spliceID uint64) (*ledger, *SplicePlan, error) {
	l := e.vaults[vaultID]
	if l == nil {
		return nil, nil, ErrVault
	}
	p := l.splice
	if p == nil || p.SpliceID != spliceID {
		return nil, nil, ErrSplice
	}
	if p.pledgeUSD != nil {
		e.pendingPledgeUSD.Sub(&e.pendingPledgeUSD, p.pledgeUSD)
	}
	l.splice = nil
	return l, p, nil
}

// CommitSplice moves the vault to its next epoch, or forgets it after a terminal
// close. Call it once the splice transaction has confirmed: until then the old
// epoch is the enforceable one.
func (e *Engine) CommitSplice(vaultID [32]byte, spliceID uint64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	l, p, err := e.finishSplice(vaultID, spliceID)
	if err != nil {
		return err
	}
	if p.Terminal {
		delete(e.vaults, vaultID)
		e.inventory.set(vaultID, nil)
		return nil
	}
	l.vault, l.state = p.Vault, p.State
	return nil
}

// AbortSplice resumes the current epoch. The splice transaction must no longer be
// able to confirm.
func (e *Engine) AbortSplice(vaultID [32]byte, spliceID uint64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, _, err := e.finishSplice(vaultID, spliceID)
	return err
}
