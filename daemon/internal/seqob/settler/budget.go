package settler

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"
)

// FeeBudget caps what a settler pays in network fees. The settler pays the fee
// of every joint fill it broadcasts and keeps nothing of a cross, so what it
// spends is set by what crosses, and crossing costs nothing: whoever posts
// both sides of many small crosses is credited both sides back and spends the
// settler's wallet. The budget bounds that to Limit atoms of the fee asset in
// any Window. A nil budget, or a Limit of 0, caps nothing.
type FeeBudget struct {
	Limit  uint64
	Window time.Duration
	Now    func() time.Time // time.Now when nil

	mu    sync.Mutex
	spent []feeSpend // within Window, oldest first
}

type feeSpend struct {
	at    time.Time
	atoms uint64
}

func (b *FeeBudget) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

// used drops what was spent a Window or more ago and sums the rest. The caller
// holds b.mu.
func (b *FeeBudget) used(now time.Time) uint64 {
	keep := 0
	for keep < len(b.spent) && now.Sub(b.spent[keep].at) >= b.Window {
		keep++
	}
	b.spent = b.spent[keep:]
	var sum uint64
	for _, s := range b.spent {
		if sum += s.atoms; sum < s.atoms {
			return math.MaxUint64
		}
	}
	return sum
}

// Left is what the budget still allows now.
func (b *FeeBudget) Left() uint64 {
	if b == nil || b.Limit == 0 {
		return math.MaxUint64
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if used := b.used(b.now()); used < b.Limit {
		return b.Limit - used
	}
	return 0
}

// Spend counts atoms against the budget, now. It reports false, and counts
// nothing, when the budget has less left.
func (b *FeeBudget) Spend(atoms uint64) bool {
	if b == nil || b.Limit == 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	if used := b.used(now); used > b.Limit || atoms > b.Limit-used {
		return false
	}
	b.spent = append(b.spent, feeSpend{at: now, atoms: atoms})
	return true
}

// refund takes back the latest Spend of atoms, for a transaction the node did
// not take.
func (b *FeeBudget) refund(atoms uint64) {
	if b == nil || b.Limit == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := len(b.spent) - 1; i >= 0; i-- {
		if b.spent[i].atoms == atoms {
			b.spent = append(b.spent[:i], b.spent[i+1:]...)
			return
		}
	}
}

// ErrFeeBudget refuses a transaction whose fee the budget does not allow.
var ErrFeeBudget = errors.New("the fee budget does not allow it")

// BudgetBroadcaster broadcasts through Next what Budget allows. It reads the
// fee from the transaction itself, so it counts what the transaction pays, not
// what it was meant to: a transaction paying more than the budget has left is
// not broadcast, and one the node refuses is not counted.
type BudgetBroadcaster struct {
	Next   Broadcaster
	Budget *FeeBudget
}

// isDefiniteBroadcastReject reports whether err is an explicit node rejection
// of sendrawtransaction (invalid parameter, deserialization, verify error, or
// mempool policy reject) where the transaction was definitively not accepted.
// Ambiguous transport/timeout errors and "already in chain" (-27) return false
// so the budget stays charged fail-closed.
func isDefiniteBroadcastReject(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	for _, prefix := range []string{
		"rpc error -8:",
		"rpc error -22:",
		"rpc error -25:",
		"rpc error -26:",
	} {
		if strings.Contains(msg, prefix) {
			return true
		}
	}
	return false
}

// Broadcast implements Broadcaster.
func (b BudgetBroadcaster) Broadcast(rawTxHex string) (string, error) {
	fee, err := FeeOf(rawTxHex)
	if err != nil {
		return "", err
	}
	if !b.Budget.Spend(fee) {
		return "", fmt.Errorf("%w: the transaction pays %d in fees and %d is left of %d per %s",
			ErrFeeBudget, fee, b.Budget.Left(), b.Budget.Limit, b.Budget.Window)
	}
	txid, err := b.Next.Broadcast(rawTxHex)
	if err != nil {
		if isDefiniteBroadcastReject(err) {
			b.Budget.refund(fee)
		}
		return "", err
	}
	return txid, nil
}

// FeeOf is the fee a transaction pays: the sum of its fee outputs, the outputs
// with an empty script, in atoms of whatever asset they are in. A fee output
// whose value is not explicit is an error.
func FeeOf(rawTxHex string) (uint64, error) {
	tx, err := transaction.NewTxFromHex(rawTxHex)
	if err != nil {
		return 0, fmt.Errorf("parse transaction: %w", err)
	}
	var fee uint64
	for i, o := range tx.Outputs {
		if len(o.Script) != 0 {
			continue
		}
		if len(o.Value) != 9 || o.Value[0] != 0x01 {
			return 0, fmt.Errorf("fee output %d has no explicit value", i)
		}
		v, err := elementsutil.ValueFromBytes(o.Value)
		if err != nil {
			return 0, fmt.Errorf("fee output %d: %w", i, err)
		}
		if fee += v; fee < v {
			return 0, fmt.Errorf("the fee outputs overflow")
		}
	}
	return fee, nil
}
