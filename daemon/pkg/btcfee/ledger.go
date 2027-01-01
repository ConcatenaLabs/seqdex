package btcfee

import (
	"errors"
	"math/big"
)

func (b Balances) clone() Balances {
	result := make(Balances, len(b))
	for spk, d := range b {
		if d != nil {
			result[spk] = new(big.Int).Set(d)
		}
	}
	return result
}

// ApplyBatch computes the sequential balance transition for supplied payouts.
// Use Ledger.ApplyAdmissible to verify and record a confirmed batch.
func ApplyBatch(current Snapshot, outputs []Output) (Balances, error) {
	paid, err := payoutSum(outputs, MaxBatchCapSats)
	if err != nil {
		return nil, err
	}
	return accrue(current, paid).settle(current.Balances, outputs), nil
}

func (a accrual) settle(prior Balances, outputs []Output) Balances {
	next := a.tilde.clone()
	for spk, d := range prior {
		if d != nil && next[spk] == nil {
			next[spk] = new(big.Int).Set(d)
		}
	}
	for _, out := range outputs {
		d := next[out.SPK]
		if d == nil {
			d = new(big.Int)
		}
		next[out.SPK] = d.Sub(d, sats(out.Amount))
	}
	return next
}

// WeightsAt supplies finalized, aggregated stake at a Bitcoin height, including
// heights with no batches. Return an error for unavailable registry data.
type WeightsAt func(height uint32) (map[Script22]uint64, error)

type checkpoint struct {
	height          uint32
	index           uint32
	state           Snapshot
	staleRecipients map[[32]byte]struct{}
}

// Ledger processes confirmations serially. Each checkpoint holds the state
// after the last accepted transaction at its height.
type Ledger struct {
	genesis   uint32
	limit     uint64
	weightsAt WeightsAt
	history   []checkpoint
}

func NewLedger(genesis uint32, bMin uint16, weightsAt WeightsAt) (*Ledger, error) {
	limit, err := MaxBatchPaid(bMin)
	if err != nil {
		return nil, err
	}
	if weightsAt == nil {
		return nil, errors.New("missing stake lookup")
	}
	return &Ledger{genesis: genesis, limit: limit, weightsAt: weightsAt}, nil
}

// snapshot uses the latest balances at or below height, even across gaps.
// Internal snapshots are immutable.
func (l *Ledger) snapshot(height uint32) (Snapshot, error) {
	var balances Balances
	for i := len(l.history) - 1; i >= 0; i-- {
		c := &l.history[i]
		if c.height == height {
			return c.state, nil
		}
		if c.height < height {
			balances = c.state.Balances
			break
		}
	}
	weights, err := l.weightsAt(height)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{Balances: balances, Weights: weights}, nil
}

// Snapshot returns a detached eligible snapshot after all confirmations
// processed through height. History is retained for the six-block lookback.
func (l *Ledger) Snapshot(height uint32) (Snapshot, error) {
	if height < l.genesis {
		return Snapshot{}, errors.New("snapshot before genesis")
	}
	if n := len(l.history); n != 0 {
		last := l.history[n-1].height
		if height < last && last-height > SnapshotWindowBlocks {
			return Snapshot{}, errors.New("snapshot outside retained window")
		}
	}
	s, err := l.snapshot(height)
	if err != nil {
		return Snapshot{}, err
	}
	weights, _ := EligibleSet(s.Weights)
	return Snapshot{Balances: s.Balances.clone(), Weights: weights}, nil
}

func (l *Ledger) quotaUsed(hash [32]byte, height uint32) bool {
	for _, c := range l.history {
		if height-c.height < SnapshotWindowBlocks {
			if _, used := c.staleRecipients[hash]; used {
				return true
			}
		}
	}
	return false
}

// ApplyAdmissible commits a verified batch in strict (height, tx_index) order.
// A rejected batch changes neither the balances nor the recipient quota.
func (l *Ledger) ApplyAdmissible(tx BatchTx) (Decision, error) {
	decision, next, err := l.verify(tx)
	if err != nil {
		return Decision{}, err
	}
	n := len(l.history)
	if n == 0 || l.history[n-1].height != tx.Height {
		// Keep one predecessor if the window starts in a gap.
		for len(l.history) > 1 && tx.Height-l.history[1].height >= SnapshotWindowBlocks {
			l.history[0] = checkpoint{}
			l.history = l.history[1:]
		}
		l.history = append(l.history, checkpoint{height: tx.Height, staleRecipients: make(map[[32]byte]struct{})})
	}
	last := &l.history[len(l.history)-1]
	last.index = tx.TxIndex
	last.state = next
	if decision.Branch == BranchB {
		last.staleRecipients[decision.RecipientHash] = struct{}{}
	}
	return decision, nil
}
