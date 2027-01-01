package perpmaker

import (
	"fmt"
	"math/big"
	"sync"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
)

// HedgeParams sets how one market answers to inventory. Quantities are base atoms.
type HedgeParams struct {
	// FullSkewQty is the net quantity at which the skew reaches MaxSkewBps.
	FullSkewQty int64
	MaxSkewBps  int64
	// Threshold is the greatest net quantity left unhedged.
	Threshold        int64
	MaxRebalanceStep int64
}

func (p HedgeParams) validate() error {
	if p.FullSkewQty <= 0 || p.MaxSkewBps < 0 || p.MaxSkewBps >= maxBPS || p.Threshold < 0 ||
		p.MaxRebalanceStep <= 0 || p.MaxRebalanceStep > perpmath.MaxQuantity {
		return fmt.Errorf("%w: hedge parameters %+v", perprelay.ErrConfig, p)
	}
	return nil
}

// Inventory is the maker's net exposure in every catalog market. The maker is the
// principal of each vault, so it holds the opposite of every trader position. Sums
// are exact at any number of vaults. It is safe for concurrent use.
type Inventory struct {
	params [perpmath.MarketCount]HedgeParams

	mu       sync.Mutex
	vaults   map[[32]byte][]perpmath.Position
	exposure [perpmath.MarketCount]*big.Int // sum of -q over vaults
	hedges   [perpmath.MarketCount]*big.Int
}

// NewInventory returns a flat inventory.
func NewInventory(params [perpmath.MarketCount]HedgeParams) (*Inventory, error) {
	n := &Inventory{params: params, vaults: make(map[[32]byte][]perpmath.Position)}
	for id, p := range params {
		if err := p.validate(); err != nil {
			return nil, fmt.Errorf("market %d: %w", id, err)
		}
		n.exposure[id], n.hedges[id] = i(0), i(0)
	}
	return n, nil
}

// set replaces what one vault contributes. Positions come from a validated state.
// Only quantities are read, and the engine never changes a slice it has passed.
func (n *Inventory) set(vaultID [32]byte, positions []perpmath.Position) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, p := range n.vaults[vaultID] {
		n.exposure[p.MarketID].Add(n.exposure[p.MarketID], i(p.Quantity))
	}
	for _, p := range positions {
		n.exposure[p.MarketID].Sub(n.exposure[p.MarketID], i(p.Quantity))
	}
	if len(positions) == 0 {
		delete(n.vaults, vaultID)
		return
	}
	n.vaults[vaultID] = positions
}

// Exposure is the sum of -q over all vaults.
func (n *Inventory) Exposure(id int) (*big.Int, error) {
	if _, err := perpmath.Lookup(id); err != nil {
		return nil, err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return new(big.Int).Set(n.exposure[id]), nil
}

// RecordHedge adds a signed quantity executed outside the vaults, bought if
// positive. Without it Rebalance would ask for the same hedge again.
func (n *Inventory) RecordHedge(id int, quantity int64) error {
	if _, err := perpmath.Lookup(id); err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.hedges[id].Add(n.hedges[id], i(quantity))
	return nil
}

// Net is the exposure left after hedges.
func (n *Inventory) Net(id int) (*big.Int, error) {
	if _, err := perpmath.Lookup(id); err != nil {
		return nil, err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return add(n.exposure[id], n.hedges[id]), nil
}

// Skew is what inventory adds to the half spread of each side. Positive widens.
type Skew struct{ BidBps, AskBps int64 }

// Skew grows linearly with net inventory up to MaxSkewBps, rounded toward zero. A
// long maker widens its bid and tightens its ask by the same amount, and a short one
// the reverse, so the skew moves the quote without changing its total spread.
func (n *Inventory) Skew(id int) (Skew, error) {
	net, err := n.Net(id)
	if err != nil {
		return Skew{}, err
	}
	p := n.params[id]
	bps := new(big.Int).Quo(mul(net, i(p.MaxSkewBps)), i(p.FullSkewQty))
	if limit := i(p.MaxSkewBps); bps.CmpAbs(limit) > 0 {
		if bps.Set(limit); net.Sign() < 0 {
			bps.Neg(bps)
		}
	}
	return Skew{bps.Int64(), -bps.Int64()}, nil
}

// Quote returns skewed USD prices around a mark. Both sides round away from it.
// The side that reduces inventory may pass the mark if the skew exceeds the half
// spread, but the bid never passes the ask.
func (n *Inventory) Quote(id int, mark, halfSpreadBps int64) (Prices, error) {
	s, err := n.Skew(id)
	if err != nil {
		return Prices{}, err
	}
	if mark <= 0 || mark > perpmath.MaxPrice {
		return Prices{}, fmt.Errorf("%w: mark %d", perprelay.ErrPrice, mark)
	}
	if halfSpreadBps < 0 || halfSpreadBps >= maxBPS-n.params[id].MaxSkewBps {
		return Prices{}, fmt.Errorf("%w: half spread of %d bps", perprelay.ErrConfig, halfSpreadBps)
	}
	bid := floorDiv(mul(i(mark), i(maxBPS-halfSpreadBps-s.BidBps)), i(maxBPS))
	ask := ceilDiv(mul(i(mark), i(maxBPS+halfSpreadBps+s.AskBps)), i(maxBPS))
	if bid.Sign() == 0 || ask.Cmp(i(perpmath.MaxPrice)) > 0 {
		return Prices{}, fmt.Errorf("%w: quote of %s and %s", perprelay.ErrPrice, bid, ask)
	}
	return Prices{bid.Int64(), ask.Int64()}, nil
}

// Direction is the side of a hedge order.
type Direction uint8

const (
	Buy Direction = iota + 1
	Sell
)

// Rebalance is one hedge order toward a flat inventory.
type Rebalance struct {
	MarketID  int
	Direction Direction
	TargetQty int64 // base atoms, at most MaxRebalanceStep
}

// Rebalances returns an order for every market whose net quantity exceeds its
// threshold, by market id. Record each execution before asking again.
func (n *Inventory) Rebalances() []Rebalance {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []Rebalance
	for id, p := range n.params {
		net := add(n.exposure[id], n.hedges[id])
		if net.CmpAbs(i(p.Threshold)) <= 0 {
			continue
		}
		r := Rebalance{MarketID: id, Direction: Sell, TargetQty: p.MaxRebalanceStep}
		if net.Sign() < 0 {
			r.Direction = Buy
		}
		if net.CmpAbs(i(p.MaxRebalanceStep)) < 0 {
			r.TargetQty = abs64(net.Int64())
		}
		out = append(out, r)
	}
	return out
}
