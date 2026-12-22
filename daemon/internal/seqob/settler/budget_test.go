package settler

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

// The budget allows Limit atoms in any Window: it refuses the spend that would
// pass it, and allows it again as earlier spends leave the window.
func TestFeeBudgetCapsSpendPerWindow(t *testing.T) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	b := &FeeBudget{Limit: 12_000, Window: time.Hour, Now: c.now}
	if b.Left() != 12_000 {
		t.Fatalf("left %d", b.Left())
	}
	for i, want := range []bool{true, true, false} {
		if got := b.Spend(5000); got != want {
			t.Fatalf("spend %d: %v", i, got)
		}
		c.t = c.t.Add(10 * time.Minute)
	}
	if b.Left() != 2000 {
		t.Fatalf("left %d after two spends", b.Left())
	}
	if !b.Spend(2000) || b.Spend(1) || b.Left() != 0 {
		t.Fatalf("the last 2000: left %d", b.Left())
	}
	// 30 minutes in: the first spend is 30 minutes old. At 59m59s it still
	// counts; at an hour it does not.
	c.t = time.Unix(1_800_000_000, 0).Add(time.Hour - time.Second)
	if b.Left() != 0 || b.Spend(5000) {
		t.Fatalf("a second before the first spend leaves the window: left %d", b.Left())
	}
	c.t = c.t.Add(time.Second)
	if b.Left() != 5000 || !b.Spend(5000) || b.Spend(1) {
		t.Fatalf("an hour after the first spend: left %d", b.Left())
	}
	c.t = c.t.Add(24 * time.Hour)
	if b.Left() != 12_000 {
		t.Fatalf("a day later: left %d", b.Left())
	}
	// A spend above the whole budget is never allowed; one of all of it is.
	if b.Spend(12_001) || !b.Spend(12_000) || b.Left() != 0 {
		t.Fatal("the whole budget")
	}
	// Sums at the top of the range do not wrap round to room.
	big := &FeeBudget{Limit: math.MaxUint64, Window: time.Hour, Now: c.now}
	if !big.Spend(math.MaxUint64-1) || big.Spend(2) || !big.Spend(1) || big.Spend(1) || big.Left() != 0 {
		t.Fatalf("at the top of the range: left %d", big.Left())
	}
	// MaxFee and the top of its range.
	if MaxFee(5000) != 5999 || MaxFee(0) != 999 || MaxFee(math.MaxUint64) != math.MaxUint64 || MaxFee(math.MaxUint64-999) != math.MaxUint64 {
		t.Fatalf("MaxFee: %d %d", MaxFee(5000), MaxFee(0))
	}
	// No budget, or no limit, caps nothing.
	var none *FeeBudget
	if !none.Spend(math.MaxUint64) || none.Left() != math.MaxUint64 || !(&FeeBudget{}).Spend(math.MaxUint64) {
		t.Fatal("no budget capped a spend")
	}
}

type countingBroadcaster struct {
	sent []string
	err  error
}

func (c *countingBroadcaster) Broadcast(raw string) (string, error) {
	if c.err != nil {
		return "", c.err
	}
	c.sent = append(c.sent, raw)
	return "txid", nil
}

// feeTx is a transaction paying the given fee outputs, beside one that is not a fee.
func feeTx(t *testing.T, fees ...uint64) string {
	t.Helper()
	tx := transaction.NewTx(2)
	h, _ := elementsutil.TxIDToBytes(repeat("cc", 32))
	tx.AddInput(transaction.NewTxInput(h, 0))
	v, _ := elementsutil.ValueToBytes(777_777)
	tx.AddOutput(transaction.NewTxOutput(assetCommit(btcAsset), v, gapScript))
	for _, f := range fees {
		fv, _ := elementsutil.ValueToBytes(f)
		tx.AddOutput(transaction.NewTxOutput(assetCommit(btcAsset), fv, []byte{}))
	}
	raw, err := tx.ToHex()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The broadcaster counts the fee each transaction really pays, refuses the one
// the budget does not allow before it reaches the node, and does not count one
// the node refuses.
func TestBudgetBroadcasterCountsWhatATransactionPays(t *testing.T) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	next := &countingBroadcaster{}
	b := BudgetBroadcaster{Next: next, Budget: &FeeBudget{Limit: 12_000, Window: time.Hour, Now: c.now}}

	// The assembled joint fill of the other tests pays 5000.
	_, tx := assembleForTest(t, 30, 30, 90, 90)
	raw, _ := tx.ToHex()
	if fee, err := FeeOf(raw); err != nil || fee != 5000 {
		t.Fatalf("fee of a joint fill: %d %v", fee, err)
	}
	if fee, err := FeeOf(feeTx(t, 5000, 600)); err != nil || fee != 5600 {
		t.Fatalf("two fee outputs: %d %v", fee, err)
	}
	if fee, err := FeeOf(feeTx(t)); err != nil || fee != 0 {
		t.Fatalf("no fee output: %d %v", fee, err)
	}
	if _, err := FeeOf("zz"); err == nil {
		t.Fatal("a transaction that does not parse has a fee")
	}

	for i := 0; i < 2; i++ {
		if _, err := b.Broadcast(raw); err != nil {
			t.Fatalf("joint fill %d: %v", i, err)
		}
	}
	// The third would bring the hour to 15,000.
	if _, err := b.Broadcast(raw); !errors.Is(err, ErrFeeBudget) || !strings.Contains(err.Error(), "pays 5000 in fees and 2000 is left of 12000") {
		t.Fatalf("the third joint fill: %v", err)
	}
	if len(next.sent) != 2 {
		t.Fatalf("%d transactions reached the node", len(next.sent))
	}
	// One paying more than it was meant to is counted at what it pays.
	if _, err := b.Broadcast(feeTx(t, 1500, 501)); !errors.Is(err, ErrFeeBudget) {
		t.Fatalf("a fee of 2001 with 2000 left: %v", err)
	}
	if _, err := b.Broadcast(feeTx(t, 1500, 500)); err != nil {
		t.Fatalf("a fee of 2000 with 2000 left: %v", err)
	}
	if b.Budget.Left() != 0 {
		t.Fatalf("left %d", b.Budget.Left())
	}
	// A transaction the node definitively refuses (JSON-RPC verify/policy reject) costs nothing.
	c.t = c.t.Add(2 * time.Hour)
	next.err = errors.New("rpc error -26: bad-txns-inputs-missingorspent")
	if _, err := b.Broadcast(raw); err == nil || errors.Is(err, ErrFeeBudget) {
		t.Fatalf("a refused transaction: %v", err)
	}
	if b.Budget.Left() != 12_000 {
		t.Fatalf("a refused transaction was counted: left %d", b.Budget.Left())
	}
	// An ambiguous transport/timeout error keeps the fee charged fail-closed so
	// an accepted-but-timed-out broadcast cannot exceed the window budget.
	next.err = errors.New("context deadline exceeded")
	if _, err := b.Broadcast(raw); err == nil || errors.Is(err, ErrFeeBudget) {
		t.Fatalf("a timed-out broadcast: %v", err)
	}
	if b.Budget.Left() != 7_000 {
		t.Fatalf("an ambiguous broadcast error refunded the fee: left %d", b.Budget.Left())
	}
	// Already-in-chain (-27) also keeps the fee charged.
	next.err = errors.New("rpc error -27: Transaction already in block chain")
	if _, err := b.Broadcast(raw); err == nil || errors.Is(err, ErrFeeBudget) {
		t.Fatalf("already-in-chain broadcast: %v", err)
	}
	if b.Budget.Left() != 2_000 {
		t.Fatalf("already-in-chain refunded the fee: left %d", b.Budget.Left())
	}
	// Without a budget everything goes through.
	next.err = nil
	free := BudgetBroadcaster{Next: next}
	for i := 0; i < 5; i++ {
		if _, err := free.Broadcast(raw); err != nil {
			t.Fatal(err)
		}
	}
}
