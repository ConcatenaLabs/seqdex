package main

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
)

// A maker account with a clock the test moves and a node that knows which coins are spent.
type cancelRig struct {
	w       *fakeConsolidateWallet
	g       *spentGuard
	c       *coinConsolidator
	clock   time.Time
	spent   map[string]bool
	known   map[string]bool // the outputs the node has; to it any other is as good as spent
	nodeErr error
	asked   int
}

func newCancelRig(coins ...testUtxo) *cancelRig {
	r := &cancelRig{w: newFakeConsolidateWallet(), g: newSpentGuard(),
		clock: time.Unix(1_700_000_000, 0), spent: map[string]bool{}, known: map[string]bool{}}
	for _, u := range coins {
		r.w.spendable = append(r.w.spendable, u)
		r.known[coinKey(u)] = true
	}
	r.g.now = func() time.Time { return r.clock }
	r.c = newCoinConsolidator(consolidateConfig{Account: "acct", MsatsPerByte: 150},
		r.w, r.g, &sync.Mutex{}, nil, func(u ports.Utxo) (bool, error) {
			r.asked++
			return r.spent[coinKey(u)] || !r.known[coinKey(u)], r.nodeErr
		})
	r.c.logf = func(string, ...interface{}) {}
	return r
}

// coSign has the maker co-sign a swap that spends exactly these coins.
func (r *cancelRig) coSign(t *testing.T, coins ...testUtxo) {
	t.Helper()
	us := make([]ports.Utxo, 0, len(coins))
	for _, u := range coins {
		us = append(us, u)
	}
	_, _, err := guardedCompleteSwap(r.g,
		func(ctx context.Context, us []ports.Utxo) error { return r.w.Transaction().LockUtxos(ctx, "acct", us) },
		func() (string, []ports.Utxo, error) { return "signed", us, nil }, nil)
	if err != nil {
		t.Fatalf("co-sign: %v", err)
	}
}

// land has the node accept a transaction this maker sent.
func (r *cancelRig) land(t *testing.T, rawTxHex string, inputs ...testUtxo) {
	t.Helper()
	for _, u := range inputs {
		r.spent[coinKey(u)] = true
	}
	a, err := newCancelAttempt(nil, rawTxHex)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range a.outputs {
		r.known[coinKey(o)] = true
	}
}

// receive waits for ch, and fails the test instead of hanging it.
func receive(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// receiveCount is receive for the result of passAsync.
func receiveCount(t *testing.T, ch <-chan int) int {
	t.Helper()
	select {
	case n := <-ch:
		return n
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the cancellation")
		return 0
	}
}

func (r *cancelRig) pass() int { return r.c.cancelStaleHalves(context.Background()) }

func (r *cancelRig) wantBroadcasts(t *testing.T, n int, when string) {
	t.Helper()
	if got := len(r.w.broadcasts); got != n {
		t.Fatalf("%s: %d transaction(s) broadcast, want %d", when, got, n)
	}
}

func (r *cancelRig) wantTracked(t *testing.T, n int, when string) {
	t.Helper()
	if got := len(r.g.halves); got != n {
		t.Fatalf("%s: %d half(s) tracked, want %d", when, got, n)
	}
}

func TestAnActiveHoldIsNotCancelled(t *testing.T) {
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
	r := newCancelRig(a)
	r.coSign(t, a)
	for _, d := range []time.Duration{0, inFlightHold / 2, inFlightHold/2 - time.Second} {
		r.clock = r.clock.Add(d)
		if n := r.pass(); n != 0 {
			t.Fatalf("cancelled %d swap(s) still in flight", n)
		}
	}
	r.wantBroadcasts(t, 0, "during the hold")
	r.wantTracked(t, 1, "during the hold")
	if r.asked != 0 || r.w.listCalls != 0 {
		t.Fatalf("an active hold cost %d node and %d wallet calls", r.asked, r.w.listCalls)
	}
}

func TestASettledSwapIsNeverCancelled(t *testing.T) {
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
	r := newCancelRig(a)
	r.coSign(t, a)
	r.clock = r.clock.Add(time.Minute)
	r.g.settle(r.g.takeLast()) // as the serve loop does on SwapComplete
	r.wantTracked(t, 0, "once settled")

	// The node and the wallet have both still to see the spend, during and after the hold.
	for _, d := range []time.Duration{inFlightHold, settledHold, 24 * time.Hour} {
		r.clock = r.clock.Add(d)
		if n := r.pass(); n != 0 {
			t.Fatal("a settled swap was cancelled")
		}
	}
	r.wantBroadcasts(t, 0, "after settlement")
}

func TestAnAbandonedHalfIsCancelledWithOneInput(t *testing.T) {
	gold := makeConfirmedUtxo("gold", testGoldAsset, 7_000)
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
	b := makeConfirmedUtxo("b", testNativeAsset, 60_000)
	other := makeConfirmedUtxo("other", testNativeAsset, 70_000)
	r := newCancelRig(gold, a, b, other)
	r.coSign(t, gold, a, b)
	r.clock = r.clock.Add(inFlightHold)
	if n := r.pass(); n != 1 {
		t.Fatalf("cancelled %d, want 1", n)
	}
	r.wantBroadcasts(t, 1, "after the hold")
	tx := r.w.broadcasts[0]
	if len(tx.inputs) != 1 || tx.inputs[0].GetTxid() != a.txid || len(tx.inputsToSign) != 1 {
		t.Fatalf("cancelled with %d input(s) %v, want only the coin that pays its own fee", len(tx.inputs), tx.inputs)
	}
	if len(tx.outputs) != 2 || tx.outputs[0].GetScript() == "" || tx.outputs[1].GetScript() != "" ||
		tx.outputs[0].GetAmount()+tx.outputs[1].GetAmount() != a.value {
		t.Fatalf("not a self-spend of the whole coin less the fee: %+v", tx.outputs)
	}

	// Done once: the spent coin is held as such, the others are free again.
	r.wantTracked(t, 0, "once cancelled")
	if !r.g.anyHeld([]ports.Utxo{a}) || r.g.anyHeld([]ports.Utxo{gold, b}) {
		t.Fatal("want only the spent input held")
	}
	r.clock = r.clock.Add(24 * time.Hour)
	r.pass()
	r.wantBroadcasts(t, 1, "a day later")
}

func TestAHalfInAnAssetThatPaysNoFeeIsCancelledWithAFeeCoin(t *testing.T) {
	gold := makeConfirmedUtxo("gold", testGoldAsset, 7_000)
	gold2 := makeConfirmedUtxo("gold2", testGoldAsset, 8_000)
	r := newCancelRig(gold, gold2,
		makeConfirmedUtxo("fee", testNativeAsset, 20_000), makeConfirmedUtxo("reserve", testNativeAsset, 90_000))
	r.coSign(t, gold, gold2)
	r.clock = r.clock.Add(inFlightHold)
	if n := r.pass(); n != 1 {
		t.Fatalf("cancelled %d, want 1", n)
	}
	ofHalf := 0
	for _, in := range r.w.broadcasts[0].inputs {
		if in.GetTxid() == gold.txid || in.GetTxid() == gold2.txid {
			ofHalf++
		}
	}
	if ofHalf != 1 || len(r.w.broadcasts[0].inputs) != 2 {
		t.Fatalf("%d of the half's inputs among %d, want 1 of 2", ofHalf, len(r.w.broadcasts[0].inputs))
	}
}

func TestAnExpiredHalfAlreadySpentIsLeftAlone(t *testing.T) {
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
	b := makeConfirmedUtxo("b", testNativeAsset, 60_000)

	// The node says so (the wallet still lists both).
	r := newCancelRig(a, b)
	r.coSign(t, a, b)
	r.spent[coinKey(b)] = true
	r.clock = r.clock.Add(inFlightHold)
	if n := r.pass(); n != 0 || r.w.lockCalls != 0 || r.w.addrSeq != 0 {
		t.Fatalf("not a no-op: cancelled=%d locks=%d addresses=%d", n, r.w.lockCalls, r.w.addrSeq)
	}
	r.wantBroadcasts(t, 0, "spent on the node")
	r.wantTracked(t, 0, "spent on the node")
}

func TestAFailedCancellationIsTriedAgain(t *testing.T) {
	down := errors.New("unavailable")
	for name, set := range map[string]func(*cancelRig, error){
		"node":      func(r *cancelRig, e error) { r.nodeErr = e },
		"list":      func(r *cancelRig, e error) { r.w.listErr = e },
		"fee rate":  func(r *cancelRig, e error) { r.w.rateErr = e },
		"estimate":  func(r *cancelRig, e error) { r.w.estimateErr = e },
		"address":   func(r *cancelRig, e error) { r.w.deriveErr = e },
		"lock":      func(r *cancelRig, e error) { r.w.lockErr = e },
		"create":    func(r *cancelRig, e error) { r.w.createErr = e },
		"sign":      func(r *cancelRig, e error) { r.w.signErr = e },
		"broadcast": func(r *cancelRig, e error) { r.w.broadcastErr = e },
	} {
		t.Run(name, func(t *testing.T) {
			a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
			r := newCancelRig(a)
			r.coSign(t, a)
			r.clock = r.clock.Add(inFlightHold)
			set(r, down)
			if n := r.pass(); n != 0 {
				t.Fatalf("reported %d cancelled", n)
			}
			r.wantBroadcasts(t, 0, "failing")
			r.wantTracked(t, 1, "failing")

			set(r, nil)
			r.pass()
			r.wantBroadcasts(t, 0, "before the retry is due")
			r.clock = r.clock.Add(cancelRetry)
			if n := r.pass(); n != 1 {
				t.Fatalf("the retry cancelled %d, want 1", n)
			}
			r.wantBroadcasts(t, 1, "retried")
			r.wantTracked(t, 0, "retried")
			if r.c.inFlight() != 0 {
				t.Fatal("still counted as in flight")
			}
		})
	}
}

// A broadcast that errors may have been accepted: the coin stays out of selection until the
// retry, which finds it spent and does not send another.
func TestAnUncertainBroadcastIsNotRepeated(t *testing.T) {
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
	r := newCancelRig(a)
	r.coSign(t, a)
	r.clock = r.clock.Add(inFlightHold)
	r.w.broadcastErr = errors.New("deadline exceeded")
	r.pass()
	if !r.g.anyHeld([]ports.Utxo{a}) {
		t.Fatal("the coin is free although its spend may have been accepted")
	}
	r.w.broadcastErr = nil
	r.land(t, r.w.sent[0], a)
	r.clock = r.clock.Add(cancelRetry)
	if n := r.pass(); n != 1 || len(r.w.sent) != 1 {
		t.Fatalf("cancelled=%d sent=%d", n, len(r.w.sent))
	}
	r.wantTracked(t, 0, "after an accepted broadcast")
}

// The taker broadcasts while the cancellation is being built: its swap stands.
func TestASwapBroadcastDuringTheCancellationStands(t *testing.T) {
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
	r := newCancelRig(a)
	r.coSign(t, a)
	r.clock = r.clock.Add(inFlightHold)
	r.c.coinSpent = func(ports.Utxo) (bool, error) { return r.w.signCalls > 0, nil }
	if n := r.pass(); n != 0 || r.w.signCalls != 1 {
		t.Fatalf("cancelled=%d signed=%d", n, r.w.signCalls)
	}
	r.wantBroadcasts(t, 0, "after the taker's broadcast")
	r.wantTracked(t, 0, "after the taker's broadcast")
}

// A newer swap reuses the stale half's coin: the older half waits for that swap's hold, and
// is dead once it settles. An input the newer swap did not take is spent at once.
func TestAReusedCoinIsNotTakenFromTheNewerSwap(t *testing.T) {
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
	b := makeConfirmedUtxo("b", testNativeAsset, 60_000)

	r := newCancelRig(a)
	r.coSign(t, a)
	r.clock = r.clock.Add(inFlightHold)
	r.coSign(t, a)
	r.pass()
	r.wantBroadcasts(t, 0, "while the newer swap is in flight")
	r.wantTracked(t, 2, "while the newer swap is in flight")
	r.clock = r.clock.Add(inFlightHold)
	r.pass()
	r.wantBroadcasts(t, 1, "both abandoned") // one spend cancels both
	r.wantTracked(t, 0, "both abandoned")

	r = newCancelRig(a, b)
	r.coSign(t, a, b)
	r.clock = r.clock.Add(inFlightHold)
	r.coSign(t, a)
	r.pass()
	r.wantBroadcasts(t, 1, "with an input to spare")
	if in := r.w.broadcasts[0].inputs; len(in) != 1 || in[0].GetTxid() != b.txid {
		t.Fatalf("spent %v, want only the input the newer swap did not take", in)
	}
	r.wantTracked(t, 1, "with an input to spare")

	// The taker of the old half claims it settled: it did not, and a is still the newer
	// swap's. Twice, as another session may share the cancelled coin.
	newer, until := r.g.halves[0], r.g.coins[coinKey(a)].until
	for i := 0; i < 2; i++ {
		if out := r.g.settle([]ports.Utxo{a, b}); out != swapCancelled {
			t.Fatalf("late completion %d: outcome %d", i, out)
		}
		r.wantTracked(t, 1, "after the late completion")
		if r.g.halves[0] != newer || !r.g.coins[coinKey(a)].until.Equal(until) {
			t.Fatal("the late completion touched the newer swap")
		}
	}
	r.clock = r.clock.Add(inFlightHold)
	if n := r.pass(); n != 1 {
		t.Fatalf("the newer swap, abandoned too: cancelled %d, want 1", n)
	}
	if in := r.w.broadcasts[1].inputs; len(in) != 1 || in[0].GetTxid() != a.txid {
		t.Fatalf("spent %v, want the newer swap's input", in)
	}
	// The holds are long over, the evidence is not.
	r.clock = r.clock.Add(24 * time.Hour)
	r.g.held()
	if out := r.g.settle([]ports.Utxo{b}); out != swapCancelled {
		t.Fatalf("a day later: outcome %d", out)
	}
}

// exitPending reports whether a half still keeps the maker from exiting (commitExit binds).
func (r *cancelRig) exitPending() bool {
	r.g.mu.Lock()
	defer r.g.mu.Unlock()
	return r.g.pending()
}

func TestAReQuoteWaitsForTheCancellationButNotForever(t *testing.T) {
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
	r := newCancelRig(a)
	if r.exitPending() {
		t.Fatal("pending with nothing co-signed")
	}
	r.coSign(t, a)
	r.clock = r.clock.Add(inFlightHold)
	if r.g.commitExit() {
		t.Fatal("an exit now would forget the half before it is cancelled")
	}
	r.w.signErr = errors.New("unavailable")
	r.pass()
	r.clock = r.clock.Add(cancelGrace)
	if r.exitPending() {
		t.Fatal("a cancellation that keeps failing keeps the maker from re-quoting")
	}
	r.w.signErr = nil
	if n := r.pass(); n != 1 {
		t.Fatal("not tried again while the maker is still up")
	}
}

// blockBroadcast makes the next broadcasts wait: entered says one began, release lets it on.
// Both directions are bounded by t.Cleanup/select so an early test failure never strands a worker.
func (r *cancelRig) blockBroadcast(t *testing.T) (entered chan struct{}, release chan struct{}) {
	t.Helper()
	entered, release = make(chan struct{}), make(chan struct{})
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	r.w.onBroadcast = func() {
		select {
		case entered <- struct{}{}:
		case <-done:
			return
		}
		select {
		case <-release:
		case <-done:
		}
	}
	return entered, release
}

func (r *cancelRig) passAsync() chan int {
	n := make(chan int, 1)
	go func() { n <- r.pass() }()
	return n
}

// The settlement arrives as the cancellation is about to be sent. Before the admission, the
// cancellation is not sent; after it, the settlement waits and learns the outcome.
func TestASettlementAndACancellationExcludeEachOther(t *testing.T) {
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)

	r := newCancelRig(a)
	r.coSign(t, a)
	r.clock = r.clock.Add(inFlightHold)
	// The last step before the admission is the node's answer about the coin.
	r.c.coinSpent = func(ports.Utxo) (bool, error) {
		if r.w.signCalls > 0 && r.g.settle([]ports.Utxo{a}) != swapSettled {
			t.Error("the settlement was told of a cancellation never sent")
		}
		return false, nil
	}
	if n := r.pass(); n != 0 || r.w.signCalls != 1 {
		t.Fatalf("cancelled=%d signed=%d", n, r.w.signCalls)
	}
	r.wantBroadcasts(t, 0, "settled before the admission")
	r.wantTracked(t, 0, "settled before the admission")
	r.clock = r.clock.Add(settledHold - time.Second)
	if !r.g.anyHeld([]ports.Utxo{a}) {
		t.Fatal("the aborted cancellation released a coin the settled swap spent")
	}

	for name, tc := range map[string]struct {
		err     error
		want    settleOutcome
		tracked int
	}{
		"accepted":       {nil, swapCancelled, 0},
		"already known":  {errors.New("rpc error: code = Internal desc = txn-already-in-mempool"), swapCancelled, 0},
		"never accepted": {errors.New("min relay fee not met"), swapSettled, 0},
		"in doubt":       {errors.New("deadline exceeded"), swapUncertain, 1},
	} {
		t.Run(name, func(t *testing.T) {
			r := newCancelRig(a)
			r.coSign(t, a)
			r.clock = r.clock.Add(inFlightHold)
			r.w.broadcastErr = tc.err
			waiting := make(chan struct{}, 1)
			r.g.onSettleWait = func() { waiting <- struct{}{} }
			entered, release := r.blockBroadcast(t)
			cancelled := r.passAsync()
			receive(t, entered, "the broadcast")
			if !r.g.mu.TryLock() {
				t.Fatal("the guard is locked across the broadcast")
			}
			r.g.mu.Unlock()
			var got settleOutcome
			settled := make(chan struct{})
			go func() { got = r.g.settle([]ports.Utxo{a}); close(settled) }()
			receive(t, waiting, "the settlement to wait for the broadcast")
			close(release)
			receive(t, settled, "the settlement")
			if got != tc.want {
				t.Fatalf("settlement outcome %d, want %d", got, tc.want)
			}
			if n := receiveCount(t, cancelled); (n == 1) != (tc.want == swapCancelled) {
				t.Fatalf("cancelled %d", n)
			}
			r.wantTracked(t, tc.tracked, "both done")
			if !r.g.anyHeld([]ports.Utxo{a}) {
				t.Fatal("the spent coin is free")
			}
		})
	}
}

// A settled swap that spends only the cancellation's fee coin stops it as well.
func TestACancellationWhoseFeeCoinIsSpentIsNotSent(t *testing.T) {
	gold := makeConfirmedUtxo("gold", testGoldAsset, 7_000)
	fee := makeConfirmedUtxo("fee", testNativeAsset, 20_000)
	r := newCancelRig(gold, fee, makeConfirmedUtxo("reserve", testNativeAsset, 90_000))
	r.coSign(t, gold)
	r.clock = r.clock.Add(inFlightHold)
	r.w.onSign = func() { r.g.settle([]ports.Utxo{fee}) }
	if n := r.pass(); n != 0 || r.w.signCalls != 1 {
		t.Fatalf("cancelled=%d signed=%d", n, r.w.signCalls)
	}
	r.wantBroadcasts(t, 0, "fee coin spent")
	r.wantTracked(t, 1, "fee coin spent")
	if !r.g.anyHeld([]ports.Utxo{fee}) || r.g.anyHeld([]ports.Utxo{gold}) {
		t.Fatal("want the spent fee coin held and the other released")
	}
}

// Co-signs and cancellations take coins under the one walletMu: whichever comes second sees
// what the first took.
func TestACoSignAndACancellationNeverTakeTheSameCoin(t *testing.T) {
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)

	// The co-sign first: it is selecting the coin when the cancellation, planned, wants it.
	r := newCancelRig(a)
	r.coSign(t, a)
	r.clock = r.clock.Add(inFlightHold)
	r.c.walletMu.Lock()
	planned := make(chan struct{}, 1)
	r.c.coinSpent = func(ports.Utxo) (bool, error) { planned <- struct{}{}; return false, nil }
	cancelled := r.passAsync()
	receive(t, planned, "the plan")
	r.coSign(t, a)
	r.c.walletMu.Unlock()
	if n := receiveCount(t, cancelled); n != 0 || r.w.signCalls != 0 {
		t.Fatalf("cancelled=%d signed=%d with a coin a newer swap took", n, r.w.signCalls)
	}
	r.wantTracked(t, 2, "co-sign first")

	// The cancellation first: a co-sign during its broadcast finds the coin held.
	r = newCancelRig(a)
	r.coSign(t, a)
	r.clock = r.clock.Add(inFlightHold)
	entered, release := r.blockBroadcast(t)
	cancelled = r.passAsync()
	receive(t, entered, "the broadcast")
	r.c.walletMu.Lock()
	if held := r.g.held(); len(held) != 1 || coinKey(held[0]) != coinKey(a) {
		t.Errorf("a co-sign would lock %v, want the coin being spent", held)
	}
	r.c.walletMu.Unlock()
	close(release)
	if n := receiveCount(t, cancelled); n != 1 {
		t.Fatalf("cancelled %d, want 1", n)
	}
}

// However a cancellation ends before its broadcast, the guard lets go of its coins, the fee
// coin too, so nothing renews the wallet's lock and it lapses. The wallet cannot unlock.
func TestACancellationNotSentReleasesItsCoins(t *testing.T) {
	down := errors.New("unavailable")
	var gold testUtxo
	for name, set := range map[string]func(*cancelRig){
		"lock":   func(r *cancelRig) { r.w.lockErr = down },
		"create": func(r *cancelRig) { r.w.createErr = down },
		"blind":  func(r *cancelRig) { r.w.blindErr = down },
		"sign":   func(r *cancelRig) { r.w.signErr = down },
		"second check fails": func(r *cancelRig) {
			r.c.coinSpent = func(ports.Utxo) (bool, error) {
				if r.w.signCalls > 0 {
					return false, down
				}
				return false, nil
			}
		},
		"found spent": func(r *cancelRig) {
			r.c.coinSpent = func(ports.Utxo) (bool, error) { return r.w.signCalls > 0, nil }
		},
		"settled": func(r *cancelRig) { r.w.onSign = func() { r.g.settle([]ports.Utxo{gold}) } },
		"exiting": func(r *cancelRig) { r.w.onSign = r.g.stopCancels },
	} {
		t.Run(name, func(t *testing.T) {
			gold = makeConfirmedUtxo("gold", testGoldAsset, 7_000)
			gold.valueBlinder = "01" // blinded, so that the cancellation is too
			fee := makeConfirmedUtxo("fee", testNativeAsset, 20_000)
			reserve := makeConfirmedUtxo("reserve", testNativeAsset, 90_000)
			r := newCancelRig(gold, fee, reserve)
			r.coSign(t, gold)
			r.clock = r.clock.Add(inFlightHold)
			set(r)
			if n := r.pass(); n != 0 || r.w.lockCalls != 1 {
				t.Fatalf("cancelled=%d locks=%d", n, r.w.lockCalls)
			}
			r.wantBroadcasts(t, 0, name)
			spent := name == "found spent" || name == "settled"
			if r.g.anyHeld([]ports.Utxo{fee}) || r.g.anyHeld([]ports.Utxo{gold}) != spent {
				t.Fatalf("held after the abort: %v", r.g.held())
			}

			// The wallet's lock window passes; the next co-sign must not renew the fee coin's.
			r.w.lockErr = nil
			r.w.lockedMap = map[string]bool{}
			r.coSign(t, reserve)
			free, _, _ := r.w.Account().ListUtxos(context.Background(), "acct")
			if !shareCoin(free, []ports.Utxo{fee}) || shareCoin(free, []ports.Utxo{gold}) != !spent {
				t.Fatalf("spendable once the locks lapsed: %v", free)
			}
		})
	}
}

// A broadcast that takes long and ends in doubt: its coins, the fee coin too, are held
// throughout, up to the retry and until the retry has asked about them.
func TestAnUncertainBroadcastHoldsItsCoinsUntilTheRetry(t *testing.T) {
	gold := makeConfirmedUtxo("gold", testGoldAsset, 7_000)
	fee := makeConfirmedUtxo("fee", testNativeAsset, 20_000)
	r := newCancelRig(gold, fee, makeConfirmedUtxo("reserve", testNativeAsset, 90_000))
	r.coSign(t, gold)
	r.clock = r.clock.Add(inFlightHold)
	held := func(when string) {
		t.Helper()
		for _, u := range []ports.Utxo{gold, fee} {
			if !r.g.anyHeld([]ports.Utxo{u}) {
				t.Fatalf("%s: %s is free", when, coinKey(u))
			}
		}
	}
	r.w.broadcastErr = errors.New("deadline exceeded")
	r.w.onBroadcast = func() {
		r.clock = r.clock.Add(2 * cancelRetry)
		held("during the broadcast")
	}
	r.pass()
	h := r.g.halves[0]
	if want := r.clock.Add(cancelRetry); !h.next.Equal(want) {
		t.Fatalf("next try at %v, want %v", h.next, want)
	}
	for _, u := range []ports.Utxo{gold, fee} {
		if until := r.g.coins[coinKey(u)].until; until.Before(h.next) {
			t.Fatalf("held until %v, before the retry at %v", until, h.next)
		}
	}
	r.clock = h.next.Add(-time.Nanosecond)
	held("just before the retry")
	r.clock = h.next.Add(cancelTick)
	held("retry due and not yet run")
	r.nodeErr = errors.New("node down")
	r.pass()
	held("the retry could not ask")

	// It was not accepted after all: the retry spends the same coins, its own hold no obstacle.
	r.nodeErr, r.w.broadcastErr, r.w.onBroadcast = nil, nil, nil
	r.clock = r.clock.Add(cancelRetry)
	if n := r.pass(); n != 1 {
		t.Fatalf("the retry cancelled %d, want 1", n)
	}
	r.wantTracked(t, 0, "retried")
}

// The separate fee coin pays the whole fee: every asset balances, and the half's coin comes
// back entire. A plan that does not balance is never locked or signed.
func TestACancellationBalancesWithASeparateFeeCoin(t *testing.T) {
	gold := makeConfirmedUtxo("gold", testGoldAsset, 7_000)
	fee := makeConfirmedUtxo("fee", testNativeAsset, 20_000)
	r := newCancelRig(gold, fee, makeConfirmedUtxo("reserve", testNativeAsset, 90_000))
	r.coSign(t, gold)
	r.clock = r.clock.Add(inFlightHold)
	if n := r.pass(); n != 1 {
		t.Fatalf("cancelled %d, want 1", n)
	}
	outs := r.w.broadcasts[0].outputs
	if err := verifyMergeBalance([]ports.Utxo{gold, fee}, outs, testNativeAsset, defaultMergeDustFloor); err != nil {
		t.Fatal(err)
	}
	if outs[0].GetAsset() != testGoldAsset || outs[0].GetAmount() != gold.value {
		t.Fatalf("the half's coin came back as %+v", outs[0])
	}
	if !r.g.anyHeld([]ports.Utxo{gold}) || !r.g.anyHeld([]ports.Utxo{fee}) {
		t.Fatal("both spent coins must be held")
	}

	one := []ports.Utxo{fee}
	bad := []ports.TxOutput{mergeTxOutput{asset: testNativeAsset, amount: 19_000, script: "00"}, mergeTxOutput{asset: testNativeAsset, amount: 999}}
	if verifySelfSpendBalance(one, bad, testNativeAsset, defaultMergeDustFloor) == nil {
		t.Fatal("an unbalanced single-input spend passed")
	}
}

// An exit and a cancellation exclude each other, past cancelGrace too.
func TestAnExitAndACancellationExcludeEachOther(t *testing.T) {
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
	r := newCancelRig(a)
	r.coSign(t, a)
	r.clock = r.clock.Add(inFlightHold + cancelGrace)
	entered, release := r.blockBroadcast(t)
	cancelled := r.passAsync()
	receive(t, entered, "the broadcast")
	if r.g.commitExit() || r.c.inFlight() != 1 {
		t.Error("an exit was let through during a cancellation")
	}
	close(release)
	if n := receiveCount(t, cancelled); n != 1 {
		t.Fatalf("cancelled %d, want 1", n)
	}
	if !r.g.commitExit() {
		t.Fatal("no exit once the cancellation is done")
	}

	r = newCancelRig(a)
	r.coSign(t, a)
	r.clock = r.clock.Add(inFlightHold + cancelGrace)
	if !r.g.commitExit() {
		t.Fatal("no exit past the grace")
	}
	if n := r.pass(); n != 0 || r.asked != 0 || r.w.listCalls != 0 {
		t.Fatalf("a cancellation started after the exit was committed: %d", n)
	}
	r.wantBroadcasts(t, 0, "exiting")
}

// With no node to ask, a coin missing from the wallet's list may be spent or the wallet may
// lag: nothing is sent and nothing forgotten, and once it is listed again the half is cancelled.
func TestACoinMissingFromTheWalletDoesNotEndTheTracking(t *testing.T) {
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
	b := makeConfirmedUtxo("b", testNativeAsset, 60_000)
	r := newCancelRig(b)
	r.c.coinSpent = nil
	r.coSign(t, a, b)
	r.coSign(t, b) // overlaps
	r.clock = r.clock.Add(inFlightHold)
	for i := 0; i < 3; i++ {
		// The overlapping half may be cancelled on its own; hide its coin as well.
		r.w.spendable = nil
		r.pass()
		r.wantBroadcasts(t, 0, "coins missing")
		r.wantTracked(t, 2, "coins missing")
		r.clock = r.clock.Add(cancelRetry)
	}
	r.w.spendable = []ports.Utxo{a, b}
	if n := r.pass(); n == 0 {
		t.Fatal("not cancelled once the wallet caught up")
	}
}

// The hold, the half and what takeLast hands over come from one reading of the clock.
func TestACoSignIsRecordedAtOneInstant(t *testing.T) {
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
	r := newCancelRig(a)
	r.g.now = func() time.Time { r.clock = r.clock.Add(time.Second); return r.clock }
	r.g.holdHalf([]ports.Utxo{a})
	if until := r.g.coins[coinKey(a)].until; !until.Equal(r.g.halves[0].ended) || !until.Equal(r.g.halves[0].next) {
		t.Fatalf("held until %v, half ends %v, due %v", until, r.g.halves[0].ended, r.g.halves[0].next)
	}
	if last := r.g.takeLast(); len(last) != 1 {
		t.Fatalf("takeLast: %v", last)
	}
}

// Any input of the half found spent voids it, not only the one the cancellation spends.
func TestACancellationIsNotSentOnceAnotherInputIsSpent(t *testing.T) {
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
	b := makeConfirmedUtxo("b", testNativeAsset, 60_000)
	r := newCancelRig(a, b)
	r.coSign(t, a, b)
	r.clock = r.clock.Add(inFlightHold)
	r.w.onSign = func() { r.g.hold([]ports.Utxo{b}, settledHold) }
	if n := r.pass(); n != 0 || r.w.signCalls != 1 {
		t.Fatalf("cancelled=%d signed=%d", n, r.w.signCalls)
	}
	r.wantBroadcasts(t, 0, "other input spent")
	r.wantTracked(t, 0, "other input spent")
}

// complete has the taker of the swap spending coins say it settled, as the serve loop does,
// and returns the outcome and how many acks went to the relay.
func (r *cancelRig) complete(t *testing.T, coins ...ports.Utxo) (settleOutcome, int) {
	t.Helper()
	acks := 0
	out, ok := r.g.settleSwap(coins, r.c.coinSpent, func() { acks++ })
	if !ok {
		t.Fatal("refused as if exiting")
	}
	return out, acks
}

// The node accepted the cancellation and the answer was lost: the swap it voided is never
// acked, whether its SwapComplete comes before the spend shows, after it, or after the retry.
func TestALostBroadcastAnswerNeverAcksAVoidedSwap(t *testing.T) {
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
	lost := func(t *testing.T) *cancelRig {
		r := newCancelRig(a)
		r.coSign(t, a)
		r.clock = r.clock.Add(inFlightHold)
		r.w.broadcastErr = errors.New("deadline exceeded")
		r.pass()
		return r
	}
	want := func(t *testing.T, r *cancelRig, want settleOutcome, wantAcks int) {
		t.Helper()
		if out, acks := r.complete(t, a); out != want || acks != wantAcks {
			t.Fatalf("outcome %d with %d ack(s), want %d with %d", out, acks, want, wantAcks)
		}
	}
	t.Run("spend not seen yet", func(t *testing.T) {
		r := lost(t)
		want(t, r, swapUncertain, 0)
		r.wantTracked(t, 1, "in doubt")
		r.nodeErr = errors.New("node down")
		want(t, r, swapUncertain, 0)
		r.nodeErr = nil
		r.land(t, r.w.sent[0], a)
		r.clock = r.clock.Add(cancelRetry)
		if n := r.pass(); n != 1 {
			t.Fatalf("the retry found %d cancelled, want 1", n)
		}
		want(t, r, swapCancelled, 0)
	})
	t.Run("before the retry", func(t *testing.T) {
		r := lost(t)
		r.land(t, r.w.sent[0], a)
		want(t, r, swapCancelled, 0)
		r.wantTracked(t, 0, "resolved")
	})
	t.Run("output spent since without guard entry", func(t *testing.T) {
		r := lost(t)
		r.land(t, r.w.sent[0], a)
		for _, o := range r.g.halves[0].attempted.outputs {
			r.spent[coinKey(o)] = true
		}
		// No guard entry exists for the cancel output: cannot prove another tx won.
		want(t, r, swapUncertain, 0)
		// Even after any temporary hold expires and is pruned, uncertainty persists.
		r.clock = r.clock.Add(settledHold + time.Second)
		r.g.held()
		want(t, r, swapUncertain, 0)
	})
	t.Run("input spent with cancel output absent", func(t *testing.T) {
		r := lost(t)
		r.spent[coinKey(a)] = true // node lacks our cancel output; still fail closed
		want(t, r, swapUncertain, 0)
		r.wantTracked(t, 0, "dropped from retry")
		if !r.g.anyHeld([]ports.Utxo{a}) {
			t.Fatal("the spent coin is free")
		}
		r.clock = r.clock.Add(settledHold + time.Second)
		r.g.held()
		want(t, r, swapUncertain, 0)
	})
	t.Run("no node", func(t *testing.T) {
		r := lost(t)
		r.c.coinSpent = nil
		want(t, r, swapUncertain, 0)
	})
}

// While one cancellation is in doubt only that very transaction is sent again, whatever a new
// plan would choose; once the node refuses it for good, a new one is planned.
func TestAnUncertainCancellationIsSentAgainAsItWas(t *testing.T) {
	retry := func(t *testing.T, r *cancelRig) {
		t.Helper()
		r.clock = r.clock.Add(cancelRetry)
		r.pass()
	}
	same := func(t *testing.T, r *cancelRig, n int) {
		t.Helper()
		if len(r.w.sent) != n || r.w.signCalls != 1 {
			t.Fatalf("sent %d (want %d), signed %d", len(r.w.sent), n, r.w.signCalls)
		}
		for _, raw := range r.w.sent {
			if raw != r.w.sent[0] {
				t.Fatal("a different transaction was sent while the first was in doubt")
			}
		}
	}
	timeout := errors.New("deadline exceeded")

	t.Run("fee eligibility changes", func(t *testing.T) {
		gold := makeConfirmedUtxo("gold", testGoldAsset, 5_000_000)
		b := makeConfirmedUtxo("b", testNativeAsset, 60_000)
		r := newCancelRig(gold, b)
		r.w.rates[testGoldAsset] = 100_000_000
		r.coSign(t, gold, b)
		r.clock = r.clock.Add(inFlightHold)
		r.w.broadcastErr = timeout
		r.pass()
		if in := r.g.halves[0].attempted.inputs; len(in) != 1 || in[0].GetTxid() != gold.txid {
			t.Fatalf("first attempt spends %v, want gold", in)
		}
		delete(r.w.rates, testGoldAsset) // a new plan would spend b
		retry(t, r)
		same(t, r, 2)

		// The other input is found spent by someone else: the half is void, and its attempt,
		// which may yet land, keeps its coin and is observed without rebroadcasting.
		r.g.hold([]ports.Utxo{b}, settledHold)
		r.clock = r.clock.Add(24 * time.Hour)
		if !r.g.anyHeld([]ports.Utxo{gold}) {
			t.Fatal("the coin of an unresolved cancellation is free")
		}
		r.w.broadcastErr = nil
		r.pass()
		same(t, r, 2)
		r.wantTracked(t, 1, "void half observed only")
		r.land(t, r.w.sent[0], gold)
		retry(t, r)
		same(t, r, 2)
		r.wantTracked(t, 0, "observed spent on the node")
	})
	t.Run("later rejection after timeout keeps attempt", func(t *testing.T) {
		gold := makeConfirmedUtxo("gold", testGoldAsset, 5_000_000)
		b := makeConfirmedUtxo("b", testNativeAsset, 60_000)
		r := newCancelRig(gold, b)
		r.w.rates[testGoldAsset] = 100_000_000
		r.coSign(t, gold, b)
		r.clock = r.clock.Add(inFlightHold)
		r.w.broadcastErr = timeout
		r.pass()
		if in := r.g.halves[0].attempted.inputs; len(in) != 1 || in[0].GetTxid() != gold.txid {
			t.Fatalf("first attempt spends %v, want gold", in)
		}
		// Retry hits a node with higher min fee, then fee eligibility changes so a fresh plan
		// would pick b. The earlier ambiguous attempt must stay protected.
		r.w.broadcastErr = errors.New("mempool min fee not met")
		retry(t, r)
		if r.g.halves[0].attempted == nil || !r.g.anyHeld([]ports.Utxo{gold}) {
			t.Fatal("later rejection discarded an earlier ambiguous attempt")
		}
		delete(r.w.rates, testGoldAsset)
		r.w.broadcastErr = nil
		retry(t, r)
		same(t, r, 3)
	})
	t.Run("overlapping half waits on unresolved attempt", func(t *testing.T) {
		a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
		b := makeConfirmedUtxo("b", testNativeAsset, 60_000)
		r := newCancelRig(a, b)
		r.coSign(t, a, b)
		r.clock = r.clock.Add(inFlightHold)
		r.w.broadcastErr = timeout
		r.pass() // H1 submits cancel spending a; outcome unknown, next try at +cancelRetry
		same(t, r, 1)
		// H2 overlaps {a, b} after H1's hold expired and becomes due while H1 is still
		// waiting on retry (or still ambiguous). H2 must NOT sign or broadcast a second tx.
		r.coSign(t, a, b)
		r.clock = r.clock.Add(inFlightHold)
		h1 := r.g.halves[0]
		h2 := r.g.halves[1]
		h1.next = r.clock.Add(cancelRetry) // keep H1 not yet due so H2 reaches hasOverlappingAttempt
		h2.next = r.clock
		r.w.broadcastErr = nil
		r.pass()
		if len(r.w.sent) != 1 || r.w.signCalls != 1 {
			t.Fatalf("sent=%d signed=%d, want H2 blocked by H1's unresolved attempt", len(r.w.sent), r.w.signCalls)
		}
		// Now H1 becomes due and succeeds; both halves clear cleanly.
		r.clock = h1.next
		r.pass()
		same(t, r, 2)
		r.wantTracked(t, 0, "H1 accepted")
	})
	t.Run("partial input observation rechecks before release", func(t *testing.T) {
		gold := makeConfirmedUtxo("gold", testGoldAsset, 7_000)
		fee := makeConfirmedUtxo("fee", testNativeAsset, 20_000)
		r := newCancelRig(gold, fee, makeConfirmedUtxo("reserve", testNativeAsset, 90_000))
		r.coSign(t, gold)
		r.clock = r.clock.Add(inFlightHold)
		r.w.broadcastErr = timeout
		r.pass()
		h := r.g.halves[0]
		attempt := h.attempted
		// Simulate cancel landing between checking gold (unspent) and fee (spent), with
		// cancel outputs subsequently absent. Recheck must catch gold spent and fail closed.
		goldReads := 0
		r.spent[coinKey(fee)] = true
		nodeFn := func(u ports.Utxo) (bool, error) {
			if coinKey(u) == coinKey(gold) {
				goldReads++
				if goldReads == 1 {
					return false, nil
				}
				return true, nil
			}
			return r.spent[coinKey(u)] || !r.known[coinKey(u)], nil
		}
		if out, acks := func() (settleOutcome, int) {
			a := 0
			o, ok := r.g.settleSwap([]ports.Utxo{gold}, nodeFn, func() { a++ })
			if !ok {
				t.Fatal("refused as if exiting")
			}
			return o, a
		}(); out != swapUncertain || acks != 0 {
			t.Fatalf("outcome=%d acks=%d, want swapUncertain with 0 acks", out, acks)
		}
		if goldReads < 2 {
			t.Fatalf("gold read %d time(s), expected recheck", goldReads)
		}
		if !r.g.anyHeld([]ports.Utxo{gold}) || !r.g.anyHeld([]ports.Utxo{fee}) {
			t.Fatal("gone inputs were prematurely released")
		}
		_ = attempt
	})
	t.Run("admitCancel rejects void half atomically", func(t *testing.T) {
		a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
		b := makeConfirmedUtxo("b", testNativeAsset, 60_000)
		r := newCancelRig(a, b)
		r.coSign(t, a, b)
		r.clock = r.clock.Add(inFlightHold)
		r.w.broadcastErr = timeout
		r.pass()
		h := r.g.halves[0]
		attempt := h.attempted
		r.g.hold([]ports.Utxo{b}, settledHold)
		if r.g.admitCancel(h, attempt) {
			t.Fatal("admitCancel allowed broadcasting a void half")
		}
		if r.g.attemptOf(h) != attempt || !r.g.anyHeld([]ports.Utxo{a}) {
			t.Fatal("void half lost its unresolved attempt reservation")
		}
	})
	t.Run("retry detects non-attempt input spent on node", func(t *testing.T) {
		a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
		b := makeConfirmedUtxo("b", testNativeAsset, 60_000)
		r := newCancelRig(a, b)
		r.coSign(t, a, b)
		r.clock = r.clock.Add(inFlightHold)
		r.w.broadcastErr = timeout
		r.pass()
		same(t, r, 1)
		// Spend b on node only (no guard.hold / settle); retry must mark void and skip broadcast.
		r.spent[coinKey(b)] = true
		r.w.broadcastErr = nil
		retry(t, r)
		same(t, r, 1)
		if !r.g.isVoid(r.g.halves[0]) || !r.g.anyHeld([]ports.Utxo{a}) {
			t.Fatal("retry did not mark half void while keeping a reserved")
		}
	})
	t.Run("no-node retry skips rebroadcast when non-attempt input missing", func(t *testing.T) {
		a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
		b := makeConfirmedUtxo("b", testNativeAsset, 60_000)
		r := newCancelRig(a, b)
		r.c.coinSpent = nil
		r.coSign(t, a, b)
		r.clock = r.clock.Add(inFlightHold)
		r.w.broadcastErr = timeout
		r.pass()
		same(t, r, 1)
		// Remove non-attempt coin b from the wallet list while keeping coinSpent nil.
		r.w.spendable = []ports.Utxo{a}
		r.w.broadcastErr = nil
		retry(t, r)
		same(t, r, 1)
		if r.g.halves[0].attempted == nil || !r.g.anyHeld([]ports.Utxo{a}) {
			t.Fatal("no-node retry dropped attempt or released coin without evidence")
		}
	})
	t.Run("recoverable uncertainty settles once transient RPC clears", func(t *testing.T) {
		gold := makeConfirmedUtxo("gold", testGoldAsset, 7_000)
		fee := makeConfirmedUtxo("fee", testNativeAsset, 20_000)
		r := newCancelRig(gold, fee, makeConfirmedUtxo("reserve", testNativeAsset, 90_000))
		r.coSign(t, gold)
		r.clock = r.clock.Add(inFlightHold)
		r.w.broadcastErr = timeout
		r.pass()
		// Transient node error during SwapComplete: uncertain, and recoverable.
		r.nodeErr = errors.New("node down")
		if out, acks := r.complete(t, gold); out != swapUncertain || acks != 0 {
			t.Fatalf("outcome=%d acks=%d, want swapUncertain/0", out, acks)
		}
		if !r.g.recoverable([]ports.Utxo{gold}) {
			t.Fatal("transient node failure must remain recoverable")
		}
		// Simulate the cancellation worker resolving the attempt in the taker's favor
		// (gold spent, fee unspent) BEFORE serve() checks recoverable().
		r.nodeErr = nil
		r.spent[coinKey(gold)] = true
		if _, resolved, err := r.g.resolveAttempt(r.g.halves[0], r.g.halves[0].attempted, r.c.coinSpent); err != nil || !resolved {
			t.Fatalf("resolveAttempt: resolved=%v err=%v", resolved, err)
		}
		if !r.g.recoverable([]ports.Utxo{gold}) {
			t.Fatal("session dropped after attempt resolved without cancelled or uncertain marker")
		}
		// Repeated completion now acknowledges exactly once.
		if out, acks := r.complete(t, gold); out != swapSettled || acks != 1 {
			t.Fatalf("outcome=%d acks=%d, want swapSettled/1 after recovery", out, acks)
		}
		// Permanent uncertainty or cancellation is NOT recoverable.
		r.g.mu.Lock()
		r.g.uncertain[coinKey(fee)] = true
		r.g.mu.Unlock()
		if r.g.recoverable([]ports.Utxo{fee}) {
			t.Fatal("permanently uncertain coin must not be recoverable")
		}
	})
	t.Run("fee coin locked", func(t *testing.T) {
		gold := makeConfirmedUtxo("gold", testGoldAsset, 7_000)
		fee := makeConfirmedUtxo("fee", testNativeAsset, 20_000)
		r := newCancelRig(gold, fee, makeConfirmedUtxo("fee2", testNativeAsset, 30_000),
			makeConfirmedUtxo("reserve", testNativeAsset, 90_000))
		r.coSign(t, gold)
		r.clock = r.clock.Add(inFlightHold)
		r.w.broadcastErr = timeout
		r.pass()
		if !r.w.lockedMap[coinKey(fee)] {
			t.Fatal("the fee coin is not locked in the wallet")
		}
		retry(t, r)
		same(t, r, 2)
		// The first one shows up after the second was sent.
		r.land(t, r.w.sent[0], gold, fee)
		retry(t, r)
		same(t, r, 2)
		r.wantTracked(t, 0, "seen on the node")
		if out, acks := r.complete(t, gold); out != swapCancelled || acks != 0 {
			t.Fatalf("outcome %d, %d ack(s)", out, acks)
		}
	})
	t.Run("fee coin spent by another", func(t *testing.T) {
		gold := makeConfirmedUtxo("gold", testGoldAsset, 7_000)
		fee := makeConfirmedUtxo("fee", testNativeAsset, 20_000)
		r := newCancelRig(gold, fee, makeConfirmedUtxo("fee2", testNativeAsset, 30_000),
			makeConfirmedUtxo("reserve", testNativeAsset, 90_000))
		r.coSign(t, gold)
		r.clock = r.clock.Add(inFlightHold)
		r.w.broadcastErr = timeout
		r.pass()
		r.w.broadcastErr = nil
		r.spent[coinKey(fee)] = true // the attempt can never land
		retry(t, r)
		r.wantTracked(t, 1, "the swap is still good")
		r.w.lockedMap = map[string]bool{}
		if n := r.pass(); n != 1 || len(r.w.sent) != 2 || r.w.sent[1] == r.w.sent[0] {
			t.Fatalf("cancelled=%d sent=%d, want a new cancellation", n, len(r.w.sent))
		}
	})
	t.Run("refused for good", func(t *testing.T) {
		a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
		r := newCancelRig(a)
		r.coSign(t, a)
		r.clock = r.clock.Add(inFlightHold)
		r.w.broadcastErr = errors.New("min relay fee not met, 10 < 20")
		r.pass()
		if r.g.halves[0].attempted != nil || r.g.anyHeld([]ports.Utxo{a}) {
			t.Fatal("a refused cancellation still holds its coin")
		}
		r.w.broadcastErr = nil
		retry(t, r)
		if r.w.signCalls != 2 {
			t.Fatal("not planned again")
		}
		r.wantTracked(t, 0, "planned again")
	})
}

// Neither holdNew, hold nor releaseKeys takes a coin from a cancellation in doubt.
func TestHoldNewKeepsAnUncertainCancellationsCoin(t *testing.T) {
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
	r := newCancelRig(a)
	r.coSign(t, a)
	r.clock = r.clock.Add(inFlightHold)
	r.w.broadcastErr = errors.New("deadline exceeded")
	r.pass()
	h, us := r.g.halves[0], []ports.Utxo{a}
	if added := r.g.holdNew(us, inFlightHold); len(added) != 0 {
		t.Fatalf("holdNew claims to have added %v", added)
	}
	check := func(when string) {
		t.Helper()
		if !r.g.anyHeld(us) || r.g.coins[coinKey(a)].by != h {
			t.Fatalf("%s: the cancellation lost its coin", when)
		}
	}
	r.clock = r.clock.Add(inFlightHold + time.Second)
	check("past holdNew's expiry")
	r.g.hold(us, settledHold)
	r.g.releaseKeys([]string{coinKey(a)})
	r.clock = r.clock.Add(settledHold + time.Second)
	check("past hold's expiry")
	r.wantTracked(t, 1, "in doubt")
}

// A settlement that begins after the exit looked at everything else, and before it commits,
// keeps it from committing until the ack is written.
func TestExitWaitsForASettlementToBeAcked(t *testing.T) {
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
	r := newCancelRig(a)
	r.coSign(t, a)
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	var exited, settled bool
	paused, resume, decided := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		idle := r.c.inFlight() == 0
		select {
		case <-func() chan struct{} { close(paused); return resume }():
		case <-done:
			return
		}
		exited = idle && r.g.commitExit()
		close(decided)
	}()
	receive(t, paused, "the exit evaluation")

	writing, written, settledDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		_, settled = r.g.settleSwap([]ports.Utxo{a}, r.c.coinSpent, func() {
			close(writing)
			select {
			case <-written:
			case <-done:
			}
		})
		close(settledDone)
	}()
	receive(t, writing, "the ack")
	r.wantTracked(t, 0, "settled")
	close(resume)
	receive(t, decided, "the exit decision")
	if exited {
		t.Fatal("an exit was committed with a settlement not yet acked")
	}
	close(written)
	receive(t, settledDone, "the settlement")
	if !settled {
		t.Fatal("the settlement was refused")
	}
	if !r.g.commitExit() {
		t.Fatal("no exit once the settlement is acked")
	}
	if _, ok := r.g.settleSwap([]ports.Utxo{a}, r.c.coinSpent, func() { t.Error("acked while exiting") }); ok {
		t.Fatal("a settlement began after the exit was committed")
	}
}

// The shutdown drain counts a cancellation from the instant it is admitted, before any work.
func TestShutdownSeesACancellationOnceAdmitted(t *testing.T) {
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
	r := newCancelRig(a)
	r.coSign(t, a)
	if !r.g.beginCancel(r.g.halves[0]) {
		t.Fatal("not admitted")
	}
	if r.c.inFlight() == 0 {
		t.Fatal("admitted and not counted")
	}
	r.g.endCancel()

	r.clock = r.clock.Add(inFlightHold)
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	working, work := make(chan struct{}), make(chan struct{})
	var workOnce sync.Once
	r.c.coinSpent = func(ports.Utxo) (bool, error) {
		workOnce.Do(func() {
			close(working)
			select {
			case <-work:
			case <-done:
			}
		})
		return false, nil
	}
	cancelled := r.passAsync()
	receive(t, working, "the cancellation")
	r.g.stopCancels()
	if r.c.inFlight() == 0 {
		t.Fatal("the drain reports idle during a cancellation")
	}
	close(work)
	if n := receiveCount(t, cancelled); n != 0 || r.c.inFlight() != 0 {
		t.Fatalf("cancelled=%d in flight=%d after the shutdown", n, r.c.inFlight())
	}
	r.wantBroadcasts(t, 0, "shut down")
}

// Settlement resolution waits for an admitted rebroadcast of the same attempt before
// committing any state transition, keeping attempt and coin ownership intact throughout.
func TestResolveAttemptWaitsForAdmittedRebroadcast(t *testing.T) {
	a := makeConfirmedUtxo("a", testNativeAsset, 50_000)
	r := newCancelRig(a)
	r.coSign(t, a)
	r.clock = r.clock.Add(inFlightHold)
	r.w.broadcastErr = errors.New("deadline exceeded")
	r.pass()
	h := r.g.halves[0]
	attempt := h.attempted

	// Mark input spent on node without cancel output; suspend resolution after RPCs.
	r.spent[coinKey(a)] = true
	rpcDone, resumeResolve := make(chan struct{}), make(chan struct{})
	var pauseOnce sync.Once
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	nodeFn := func(u ports.Utxo) (bool, error) {
		spent := r.spent[coinKey(u)] || !r.known[coinKey(u)]
		if coinKey(u) == coinKey(a) {
			pauseOnce.Do(func() {
				close(rpcDone)
				select {
				case <-resumeResolve:
				case <-done:
				}
			})
		}
		return spent, nil
	}

	resolved := make(chan struct{})
	go func() {
		defer close(resolved)
		_, _, _ = r.g.resolveAttempt(h, attempt, nodeFn)
	}()
	receive(t, rpcDone, "resolveAttempt RPCs")

	// While resolution is suspended, admit a rebroadcast and block inside broadcast.
	entered, release := r.blockBroadcast(t)
	r.w.broadcastErr = nil
	broadcasting := make(chan struct{})
	go func() {
		defer close(broadcasting)
		_, _ = r.c.broadcastCancel(context.Background(), h, attempt)
	}()
	receive(t, entered, "admitted rebroadcast")

	// Resume resolution while broadcast is still blocked: it must NOT mutate attempt/ownership.
	close(resumeResolve)
	select {
	case <-resolved:
		t.Fatal("resolveAttempt committed while rebroadcast was still in flight")
	case <-time.After(50 * time.Millisecond):
	}
	if r.g.attemptOf(h) != attempt {
		t.Fatal("attempt was cleared while rebroadcast was still in flight")
	}
	r.g.mu.Lock()
	owner := r.g.coins[coinKey(a)].by
	r.g.mu.Unlock()
	if owner != h {
		t.Fatalf("coin ownership changed during rebroadcast: %v", owner)
	}

	close(release)
	receive(t, broadcasting, "rebroadcast completion")
	receive(t, resolved, "resolveAttempt completion")
	r.wantTracked(t, 0, "both finished")
}

// If an external fee coin becomes spent on the node during signing (without a guard settle),
// the initial cancellation is not broadcast and the half remains tracked for replanning.
func TestACancellationRechecksExternalFeeCoinBeforeBroadcast(t *testing.T) {
	gold := makeConfirmedUtxo("gold", testGoldAsset, 7_000)
	fee := makeConfirmedUtxo("fee", testNativeAsset, 20_000)
	r := newCancelRig(gold, fee, makeConfirmedUtxo("reserve", testNativeAsset, 90_000))
	r.coSign(t, gold)
	r.clock = r.clock.Add(inFlightHold)
	r.w.onSign = func() { r.spent[coinKey(fee)] = true }
	if n := r.pass(); n != 0 || r.w.signCalls != 1 {
		t.Fatalf("cancelled=%d signed=%d", n, r.w.signCalls)
	}
	r.wantBroadcasts(t, 0, "external fee coin spent on node")
	r.wantTracked(t, 1, "half stays tracked for replanning")
	if !r.g.anyHeld([]ports.Utxo{fee}) || r.g.anyHeld([]ports.Utxo{gold}) {
		t.Fatal("want only spent external fee coin held")
	}
}
