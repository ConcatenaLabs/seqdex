// Cancelling a co-signed half the taker never broadcast.
//
// The maker's signature on a same-chain swap stays good for as long as its inputs are
// unspent, so a taker who walked away could still broadcast at the old price once the
// market moved. When inFlightHold ends and the swap has not settled, the maker spends
// one of the half's inputs back to itself, which makes the swap invalid for good.
package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/vulpemventures/go-elements/transaction"

	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
)

const (
	// How often the ended holds are looked for (in memory; no RPC unless one ended).
	cancelTick = 5 * time.Second
	// How long after a failed cancellation it is tried again. The coins an uncertain broadcast
	// may have spent stay held at least as long, so no co-sign takes one.
	cancelRetry = time.Minute
	// How long past the end of its hold a half may delay the exit for a re-quote.
	cancelGrace = 2 * time.Minute
)

// coSignedHalf is a swap this maker co-signed that is not known to be settled or cancelled.
// spentGuard.mu guards the fields that change.
type coSignedHalf struct {
	coins []ports.Utxo // what it spends of ours
	ended time.Time    // when its inFlightHold ends
	next  time.Time    // when to (next) try to cancel it

	attempted *cancelAttempt // a cancellation was sent and is not known to have failed or succeeded
	void      bool           // dead by another's spend, and tracked only until attempted is resolved
}

// cancelAttempt is one signed cancellation. While its outcome is unknown nothing but this very
// transaction is sent for the half: another could spend a second coin beside it.
type cancelAttempt struct {
	inputs         []ports.Utxo
	rawTxHex       string
	txid           string
	outputs        []ports.Utxo // all but the fee; known to the node once it has the transaction
	priorAmbiguous bool         // set once any broadcast left the outcome unknown; later rejections never clear it
}

// cancelOutput names an output of a cancellation, for coinSpent.
type cancelOutput struct {
	ports.Utxo
	txid  string
	index uint32
}

func (o cancelOutput) GetTxid() string  { return o.txid }
func (o cancelOutput) GetIndex() uint32 { return o.index }

func newCancelAttempt(inputs []ports.Utxo, rawTxHex string) (*cancelAttempt, error) {
	tx, err := transaction.NewTxFromHex(rawTxHex)
	if err != nil {
		return nil, fmt.Errorf("parse the signed cancellation: %w", err)
	}
	a := &cancelAttempt{inputs: inputs, rawTxHex: rawTxHex, txid: tx.TxHash().String()}
	for i, out := range tx.Outputs {
		if len(out.Script) > 0 {
			a.outputs = append(a.outputs, cancelOutput{txid: a.txid, index: uint32(i)})
		}
	}
	return a, nil
}

// cancelBroadcast is a cancellation past the point of no return: a settlement of a swap
// spending one of its inputs waits for done.
type cancelBroadcast struct {
	h       *coSignedHalf
	attempt *cancelAttempt
	done    chan struct{}
}

// holdHalf records a swap just co-signed, all at one reading of the clock: its coins are held
// and left for takeLast, and the half is cancelled if it has not settled when the hold ends.
func (g *spentGuard) holdHalf(us []ports.Utxo) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.last = us
	if len(us) == 0 {
		return
	}
	now := g.now()
	g.holdFrom(now, us, inFlightHold)
	end := now.Add(inFlightHold)
	g.halves = append(g.halves, &coSignedHalf{coins: us, ended: end, next: end})
}

// settleOutcome is what became of a swap whose taker says it settled.
type settleOutcome int

const (
	swapSettled   settleOutcome = iota
	swapCancelled               // a cancellation of ours voided it
	swapUncertain               // a cancellation of ours may have voided it
)

// settleSwap handles a SwapComplete for the swap spending us: ack is called, with no lock
// held, only for a swap that settled. No exit is committed until it returns; ok is false,
// and nothing done, if one already was.
func (g *spentGuard) settleSwap(us []ports.Utxo, coinSpent func(ports.Utxo) (bool, error), ack func()) (out settleOutcome, ok bool) {
	if !g.beginSettle() {
		return swapUncertain, false
	}
	defer g.endSettle()
	if out = g.settle(us); out == swapUncertain {
		// The usual reason is the taker's swap having won: the node can tell.
		g.resolveAttempts(us, coinSpent)
		out = g.settle(us)
	}
	if out == swapSettled {
		ack()
	}
	return out, true
}

// beginSettle registers a settlement, which keeps the process from exiting until endSettle.
// Refused once an exit is committed.
func (g *spentGuard) beginSettle() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.exiting {
		return false
	}
	g.settling++
	return true
}

func (g *spentGuard) endSettle() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.settling--
}

// settle records that the swap spending us settled, unless a cancellation of ours voided it or
// may have: then nothing is recorded, as the swap's other coins may be unspent and in a newer
// swap. Once it is recorded no cancellation spends one of us; one already being broadcast is
// waited for (perMergeTimeout at most), as only its outcome tells.
//
// The taker's word is taken for it: a SwapComplete sent without the swap ever reaching the
// chain also ends the tracking. That gap in the protocol is older than the cancellation and
// is left to a follow-up of its own.
func (g *spentGuard) settle(us []ports.Utxo) settleOutcome {
	g.mu.Lock()
	defer g.mu.Unlock()
	for g.casting != nil && shareCoin(g.casting.attempt.inputs, us) {
		done := g.casting.done
		if g.onSettleWait != nil {
			g.onSettleWait()
		}
		g.mu.Unlock()
		<-done
		g.mu.Lock()
	}
	for _, u := range us {
		if g.cancelled[coinKey(u)] {
			return swapCancelled
		}
	}
	for _, u := range us {
		if g.uncertain[coinKey(u)] {
			return swapUncertain
		}
	}
	for _, h := range g.halves {
		if h.attempted != nil && shareCoin(h.attempted.inputs, us) {
			return swapUncertain
		}
	}
	g.holdFrom(g.now(), us, settledHold)
	return swapSettled
}

// resolveAttempts asks the node about every unresolved cancellation spending one of us. One
// it cannot tell about stays unresolved.
func (g *spentGuard) resolveAttempts(us []ports.Utxo, coinSpent func(ports.Utxo) (bool, error)) {
	g.mu.Lock()
	open := make(map[*coSignedHalf]*cancelAttempt)
	for _, h := range g.halves {
		if h.attempted != nil && shareCoin(h.attempted.inputs, us) {
			open[h] = h.attempted
		}
	}
	g.mu.Unlock()
	for h, a := range open {
		if _, _, err := g.resolveAttempt(h, a, coinSpent); err != nil {
			fmt.Printf("cancel: outcome of %s unknown: %v\n", a.txid, err)
		}
	}
}

// resolveAttempt asks the node what became of a, sent for h. An input spent resolves it: by a
// itself (its txid is returned) if the node knows an output of a, else by another transaction,
// so that a can never land. With every input unspent it stays unresolved.
func (g *spentGuard) resolveAttempt(
	h *coSignedHalf, a *cancelAttempt, coinSpent func(ports.Utxo) (bool, error),
) (txid string, resolved bool, err error) {
	if coinSpent == nil {
		return "", false, nil
	}
	var gone []ports.Utxo
	for _, u := range a.inputs {
		spent, err := coinSpent(u)
		if err != nil {
			return "", false, fmt.Errorf("check coin %s: %w", coinKey(u), err)
		}
		if spent {
			gone = append(gone, u)
		}
	}
	if len(gone) == 0 {
		return "", false, nil
	}
	// After the inputs: if a spent them, its outputs are there by now.
	ours := false
	for _, o := range a.outputs {
		spent, err := coinSpent(o)
		if err != nil {
			return "", false, fmt.Errorf("check output %s: %w", coinKey(o), err)
		}
		ours = ours || !spent
	}
	// If no cancel output was found and only a subset of inputs looked spent, recheck the
	// remaining inputs so a cancel that landed between the earlier input queries is detected
	// before releasing anything.
	if !ours && len(gone) < len(a.inputs) {
		seenGone := make(map[string]bool, len(gone))
		for _, u := range gone {
			seenGone[coinKey(u)] = true
		}
		for _, u := range a.inputs {
			if seenGone[coinKey(u)] {
				continue
			}
			spent, err := coinSpent(u)
			if err != nil {
				return "", false, fmt.Errorf("recheck coin %s: %w", coinKey(u), err)
			}
			if spent {
				gone = append(gone, u)
			}
		}
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	for g.casting != nil && g.casting.attempt == a {
		done := g.casting.done
		g.mu.Unlock()
		<-done
		g.mu.Lock()
	}
	if h.attempted != a {
		return "", true, nil // resolved meanwhile
	}
	if ours {
		g.recordCancel(h, a)
		return a.txid, true, nil
	}
	g.dropAttempt(h)
	// All inputs of a are spent with no cancel output visible: our cancel may have landed and
	// had its output spent later. Mark gone coins permanently uncertain so settle() never
	// emits a false SettleAck or mutates overlapping halves. If any input of a is still
	// unspent after the recheck, transaction atomicity guarantees a cannot have landed.
	if len(gone) == len(a.inputs) {
		for _, u := range gone {
			g.uncertain[coinKey(u)] = true
		}
	}
	g.holdFrom(g.now(), gone, settledHold)
	return "", true, nil
}

// recordCancel records that a, sent for h, was accepted: every swap spending one of its inputs
// is void from now on. The caller holds g.mu.
func (g *spentGuard) recordCancel(h *coSignedHalf, a *cancelAttempt) {
	h.attempted = nil
	until := g.now().Add(settledHold)
	for _, u := range a.inputs {
		g.cancelled[coinKey(u)] = true
		g.coins[coinKey(u)] = heldCoin{utxo: u, until: until}
	}
	g.dropHalvesSpending(a.inputs)
}

// dropAttempt lets go of h's cancellation, which can never land, and of the coins held for
// it. The caller holds g.mu.
func (g *spentGuard) dropAttempt(h *coSignedHalf) {
	h.attempted = nil
	for k, c := range g.coins {
		if c.by == h {
			delete(g.coins, k)
		}
	}
	if h.void {
		for i, x := range g.halves {
			if x == h {
				g.halves = append(g.halves[:i:i], g.halves[i+1:]...)
				break
			}
		}
	}
}

func shareCoin(a, b []ports.Utxo) bool {
	for _, x := range a {
		for _, y := range b {
			if coinKey(x) == coinKey(y) {
				return true
			}
		}
	}
	return false
}

// dropHalvesSpending forgets the halves that spend any of us. One with an unresolved
// cancellation is kept until that is resolved, as it may yet spend other coins. The caller
// holds g.mu.
func (g *spentGuard) dropHalvesSpending(us []ports.Utxo) {
	var live []*coSignedHalf
	for _, h := range g.halves {
		if shareCoin(h.coins, us) {
			if h.attempted == nil {
				continue
			}
			h.void = true
		}
		live = append(live, h)
	}
	g.halves = live
}

// dueHalves is every half whose hold ended and whose cancellation is due.
func (g *spentGuard) dueHalves() []*coSignedHalf {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	var due []*coSignedHalf
	for _, h := range g.halves {
		if !h.next.After(now) {
			due = append(due, h)
		}
	}
	return due
}

// retryHalf puts off the next try at cancelling h, and extends to it the hold of the coins
// an uncertain broadcast may have spent.
func (g *spentGuard) retryHalf(h *coSignedHalf) {
	g.mu.Lock()
	defer g.mu.Unlock()
	h.next = g.now().Add(cancelRetry)
	for k, c := range g.coins {
		if c.by == h {
			c.until = h.next
			g.coins[k] = c
		}
	}
}

// tracked reports whether h is still neither settled nor cancelled. The caller holds g.mu.
func (g *spentGuard) tracked(h *coSignedHalf) bool {
	for _, x := range g.halves {
		if x == h {
			return true
		}
	}
	return false
}

// attemptOf is h's cancellation of unknown outcome, if there is one.
func (g *spentGuard) attemptOf(h *coSignedHalf) *cancelAttempt {
	g.mu.Lock()
	defer g.mu.Unlock()
	return h.attempted
}

// isVoid reports whether h was already invalidated by another spend while retaining an attempt.
func (g *spentGuard) isVoid(h *coSignedHalf) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return h.void
}

// recoverable reports whether a swap whose settlement returned swapUncertain lacks positive
// terminal evidence (cancelled or permanently uncertain), so the session should be retained
// even if a concurrent resolveAttempt cleared the attempt between settleSwap and this check.
func (g *spentGuard) recoverable(us []ports.Utxo) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, u := range us {
		if g.cancelled[coinKey(u)] || g.uncertain[coinKey(u)] {
			return false
		}
	}
	return true
}

// hasOverlappingAttempt reports whether another half has an unresolved cancellation spending
// any coin of h, so planning a fresh cancellation could cause two independent self-spends.
func (g *spentGuard) hasOverlappingAttempt(h *coSignedHalf) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, other := range g.halves {
		if other != h && other.attempted != nil && shareCoin(other.attempted.inputs, h.coins) {
			return true
		}
	}
	return false
}

// beginCancel admits a cancellation of h, which keeps the process from exiting until
// endCancel. Refused once an exit is committed, or h is settled or cancelled.
func (g *spentGuard) beginCancel(h *coSignedHalf) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.exiting || !g.tracked(h) {
		return false
	}
	g.cancels++
	return true
}

func (g *spentGuard) endCancel() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cancels--
}

// activeCancels is how many cancellations are admitted and not finished, for the shutdown drain.
func (g *spentGuard) activeCancels() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cancels
}

// commitExit reports whether the process may exit now, as far as cancellations and
// settlements go. A true answer is binding: neither starts after it.
func (g *spentGuard) commitExit() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cancels > 0 || g.settling > 0 || g.pending() {
		return false
	}
	g.exiting = true
	return true
}

// stopCancels is commitExit for a shutdown that does not ask.
func (g *spentGuard) stopCancels() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.exiting = true
}

// pending reports whether a half is in flight or its cancellation still has a claim on this
// process. It ends cancelGrace after the hold, so that a cancellation that keeps failing
// does not keep a stale quote on the book. The caller holds g.mu.
func (g *spentGuard) pending() bool {
	now := g.now()
	for _, h := range g.halves {
		if now.Before(h.ended.Add(cancelGrace)) {
			return true
		}
	}
	return false
}

// freeFor reports whether a cancellation of h may spend u: nothing else holds it.
func (g *spentGuard) freeFor(h *coSignedHalf, u ports.Utxo) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.free(h, u)
}

func (g *spentGuard) free(h *coSignedHalf, u ports.Utxo) bool {
	c, ok := g.coins[coinKey(u)]
	return !ok || c.by == h || !c.live(g.now())
}

// reserveCancel holds inputs for a cancellation of h, unless h is gone or something else took
// one of them. It returns the ones h did not hold already, for releaseCancel.
func (g *spentGuard) reserveCancel(h *coSignedHalf, inputs []ports.Utxo) (added []ports.Utxo, ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.tracked(h) {
		return nil, false
	}
	for _, u := range inputs {
		if !g.free(h, u) {
			return nil, false
		}
	}
	until := g.now().Add(cancelRetry)
	for _, u := range inputs {
		if g.coins[coinKey(u)].by != h {
			added = append(added, u)
		}
		g.coins[coinKey(u)] = heldCoin{utxo: u, until: until, by: h}
	}
	return added, true
}

// releaseCancel undoes reserveCancel, unless the cancellation was sent and may have landed. A
// coin found spent meanwhile is no longer h's and stays held.
func (g *spentGuard) releaseCancel(h *coSignedHalf, added []ports.Utxo) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if h.attempted != nil {
		return
	}
	for _, u := range added {
		if g.coins[coinKey(u)].by == h {
			delete(g.coins, coinKey(u))
		}
	}
}

// admitCancel is the last word before the broadcast of a, a cancellation of h (again, if its
// outcome is unknown). Refused if h or a swap spending one of its inputs settled, or an exit
// is committed; once it is given, settle waits for finishCancel. g.mu is not held in between.
func (g *spentGuard) admitCancel(h *coSignedHalf, a *cancelAttempt) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.exiting || g.casting != nil || h.void || !g.tracked(h) || (h.attempted != nil && h.attempted != a) {
		return false
	}
	for _, u := range a.inputs {
		if g.coins[coinKey(u)].by != h {
			return false
		}
	}
	h.attempted = a
	g.casting = &cancelBroadcast{h: h, attempt: a, done: make(chan struct{})}
	return true
}

// finishCancel records the outcome of the admitted broadcast, given its error, and reports
// whether it was accepted. In doubt, its inputs stay held and it stays h's attempt, for the
// next try to find out.
func (g *spentGuard) finishCancel(err error) (accepted bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	b := g.casting
	g.casting = nil
	close(b.done)
	switch {
	case err == nil || saysAny(err, alreadyKnown):
		g.recordCancel(b.h, b.attempt)
		return true
	case saysAny(err, neverAccepted) && !b.attempt.priorAmbiguous && b.h.attempted == b.attempt:
		g.dropAttempt(b.h)
	default:
		b.attempt.priorAmbiguous = true
	}
	return false
}

// What a node answers to a transaction it has, and to one it refuses for what it is. Any
// other error, a conflict or a timeout among them, leaves the outcome in doubt.
var (
	alreadyKnown = []string{"txn-already-in-mempool", "txn-already-known", "already in mempool",
		"already in block chain", "already in utxo set"}
	neverAccepted = []string{"min relay fee not met", "mempool min fee not met", "script-verify-flag-failed"}
)

func saysAny(err error, reasons []string) bool {
	msg := strings.ToLower(err.Error())
	for _, r := range reasons {
		if strings.Contains(msg, r) {
			return true
		}
	}
	return false
}

// runCancels cancels stale halves until ctx ends. It calls after on every tick: an exit may
// have waited for a half that was cancelled, found spent, or outlived its cancelGrace.
func (c *coinConsolidator) runCancels(ctx context.Context, after func()) {
	t := time.NewTicker(cancelTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		c.cancelStaleHalves(ctx)
		after()
	}
}

// cancelStaleHalves tries every due half once and returns how many it cancelled. One that
// fails stays tracked and is tried again after cancelRetry.
func (c *coinConsolidator) cancelStaleHalves(ctx context.Context) int {
	n := 0
	for _, h := range c.guard.dueHalves() {
		if ctx.Err() != nil {
			break
		}
		hctx, cancel := context.WithTimeout(ctx, perMergeTimeout)
		txid, err := c.cancelHalf(hctx, h)
		cancel()
		if err != nil {
			c.guard.retryHalf(h)
			c.logf("cancel: co-signed swap spending %s not cancelled, trying again in %s: %v", coinKey(h.coins[0]), cancelRetry, err)
			continue
		}
		if txid != "" {
			n++
			c.logf("cancel: abandoned co-signed swap spending %s cancelled (txid=%s)", coinKey(h.coins[0]), txid)
		}
	}
	return n
}

// cancelHalf spends one input of h back to the account and returns the txid. It answers ""
// with no error when there is nothing to do: h settled, or a newer swap holds its coins (it
// stays due, and is looked at again once that hold ends).
func (c *coinConsolidator) cancelHalf(ctx context.Context, h *coSignedHalf) (string, error) {
	if !c.guard.beginCancel(h) {
		return "", nil
	}
	defer c.guard.endCancel()

	if a := c.guard.attemptOf(h); a != nil {
		txid, resolved, err := c.guard.resolveAttempt(h, a, c.coinSpent)
		if err != nil || resolved {
			return txid, err
		}
		if c.guard.isVoid(h) {
			// Void half: observe only, never actively rebroadcast an attempt that may compete
			// with whatever invalidated the half.
			return "", nil
		}
		if c.coinSpent == nil {
			spendable, locked, err := c.wallet.Account().ListUtxos(ctx, c.cfg.Account)
			if err != nil {
				return "", fmt.Errorf("list utxos: %w", err)
			}
			if !allUnspentIn(h.coins, spendable, locked) {
				// No node to ask and the wallet no longer lists every coin of the half:
				// keep the attempt and reservations, and do not rebroadcast blind.
				return "", errors.New("the wallet does not list all its coins and there is no node to ask (-node-rpc)")
			}
		} else {
			// Check original-half inputs outside a.inputs on the node before rebroadcasting: if
			// another transaction spent one of them, mark h void while retaining a and its holds.
			for _, u := range h.coins {
				if shareCoin(a.inputs, []ports.Utxo{u}) {
					continue
				}
				spent, err := c.coinSpent(u)
				if err != nil {
					return "", fmt.Errorf("check coin %s: %w", coinKey(u), err)
				}
				if spent {
					c.guard.hold([]ports.Utxo{u}, settledHold)
					return "", nil
				}
			}
		}
		return c.broadcastCancel(ctx, h, a)
	}

	if c.guard.hasOverlappingAttempt(h) {
		return "", nil
	}

	var free []ports.Utxo
	for _, u := range h.coins {
		if c.guard.freeFor(h, u) {
			free = append(free, u)
		}
	}
	if len(free) == 0 {
		return "", nil
	}
	if spent, err := c.halfSpent(h); err != nil || spent {
		return "", err
	}

	spendable, locked, err := c.wallet.Account().ListUtxos(ctx, c.cfg.Account)
	if err != nil {
		return "", fmt.Errorf("list utxos: %w", err)
	}
	if c.coinSpent == nil && !allUnspentIn(h.coins, spendable, locked) {
		// No node to ask. The coin may be spent, or the wallet may be catching up: send
		// nothing, and keep the half, since forgetting a live one leaves the taker its option.
		return "", errors.New("the wallet does not list all its coins and there is no node to ask (-node-rpc)")
	}

	inputs, outputs, blind, err := c.planCancel(ctx, free, c.feeCandidates(h, spendable))
	if err != nil {
		return "", err
	}
	if err := verifySelfSpendBalance(inputs, outputs, normalizeAsset(c.wallet.NativeAsset()), c.cfg.DustFloor); err != nil {
		return "", err
	}

	// Under walletMu, as every co-sign is, so that no swap selects these coins meanwhile.
	c.walletMu.Lock()
	added, ok := c.guard.reserveCancel(h, inputs)
	if !ok {
		c.walletMu.Unlock()
		return "", nil
	}
	// The wallet has no call to unlock a coin: its lock lapses by itself (see LockUtxos),
	// provided the guard lets go, as every co-sign locks what the guard holds again.
	defer c.guard.releaseCancel(h, added)
	err = c.wallet.Transaction().LockUtxos(ctx, c.cfg.Account, inputs)
	c.walletMu.Unlock()
	if err != nil {
		return "", fmt.Errorf("lock utxos: %w", err)
	}

	rawTxHex, err := c.signSelfSpend(ctx, inputs, outputs, blind)
	if err != nil {
		return "", err
	}
	attempt, err := newCancelAttempt(inputs, rawTxHex)
	if err != nil {
		return "", err
	}
	// The taker may have broadcast while this was built: never compete with its swap.
	if spent, err := c.halfSpent(h); err != nil || spent {
		return "", err
	}
	// Also recheck any external fee input selected outside h.coins before broadcast.
	if c.coinSpent != nil {
		for _, u := range inputs {
			if shareCoin(h.coins, []ports.Utxo{u}) {
				continue
			}
			spent, err := c.coinSpent(u)
			if err != nil {
				return "", fmt.Errorf("check fee coin %s: %w", coinKey(u), err)
			}
			if spent {
				c.guard.hold([]ports.Utxo{u}, settledHold)
				return "", fmt.Errorf("fee coin %s spent before broadcast", coinKey(u))
			}
		}
	}
	return c.broadcastCancel(ctx, h, attempt)
}

// broadcastCancel sends a for h if it is still admitted, and returns its txid once accepted.
func (c *coinConsolidator) broadcastCancel(ctx context.Context, h *coSignedHalf, a *cancelAttempt) (string, error) {
	if !c.guard.admitCancel(h, a) {
		return "", nil
	}
	_, err := c.wallet.Transaction().BroadcastTransaction(ctx, a.rawTxHex)
	if !c.guard.finishCancel(err) {
		// Perhaps accepted all the same, or refused for the taker's swap: either way the
		// next try finds the coin spent.
		return "", fmt.Errorf("broadcast %s: %w", a.txid, err)
	}
	return a.txid, nil
}

// halfSpent asks the node whether any input of h, for which no cancellation is unresolved, is
// spent, which settles or voids it for good; the spent coins are held and h forgotten.
func (c *coinConsolidator) halfSpent(h *coSignedHalf) (bool, error) {
	if c.coinSpent == nil {
		return false, nil
	}
	var gone []ports.Utxo
	var firstErr error
	for _, u := range h.coins {
		spent, err := c.coinSpent(u)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("check coin %s: %w", coinKey(u), err)
			}
			continue
		}
		if spent {
			gone = append(gone, u)
		}
	}
	if len(gone) > 0 {
		c.guard.hold(gone, settledHold)
		return true, nil
	}
	return false, firstErr
}

// planCancel plans the self-spend of exactly one of coins: one that can pay the fee in its
// own asset when there is one, else one with a separate fee coin beside it.
func (c *coinConsolidator) planCancel(
	ctx context.Context, coins []ports.Utxo, feeCoins map[string][]ports.Utxo,
) ([]ports.Utxo, []ports.TxOutput, bool, error) {
	err := errDustOrLowValue
	for _, u := range coins {
		asset := normalizeAsset(u.GetAsset())
		rate, eligible, rerr := c.wallet.FeeExchangeRate(asset)
		if rerr != nil {
			return nil, nil, false, rerr
		}
		if !eligible || rate == 0 {
			continue
		}
		// Blinded only when the coin is: a lone explicit input cannot balance a blinded output.
		in, blind := []ports.Utxo{u}, isConfidentialUtxo(u)
		outs, _, perr := c.planOwnFee(ctx, in, asset, u.GetValue(), rate, blind)
		if perr == nil {
			return in, outs, blind, nil
		}
		if !errors.Is(perr, errDustOrLowValue) {
			return nil, nil, false, perr
		}
		err = perr
	}
	for _, u := range coins {
		asset := normalizeAsset(u.GetAsset())
		feeAsset, rate, rerr := c.resolveFeeAsset(asset)
		if rerr != nil {
			return nil, nil, false, rerr
		}
		if feeAsset == asset || u.GetValue() < c.minOut(asset) {
			continue
		}
		in := []ports.Utxo{u}
		plan, _, perr := c.pickFeeCoin(ctx, asset, in, u.GetValue(), feeAsset, rate, c.minOut, feeCoins[feeAsset])
		if perr == nil {
			return append(in, plan.coin), plan.outputs, plan.blind, nil
		}
		if !errors.Is(perr, errFeeReserveTooLow) {
			return nil, nil, false, perr
		}
		err = perr
	}
	return nil, nil, false, err
}

// feeCandidates is the account's confirmed free coins outside h, by asset, smallest first.
func (c *coinConsolidator) feeCandidates(h *coSignedHalf, spendable []ports.Utxo) map[string][]ports.Utxo {
	byAsset := make(map[string][]ports.Utxo)
	for _, u := range spendable {
		if u == nil || u.GetValue() == 0 || isSpentUtxo(u) || !isConfirmedUtxo(u) ||
			shareCoin(h.coins, []ports.Utxo{u}) || !c.guard.freeFor(h, u) {
			continue
		}
		a := normalizeAsset(u.GetAsset())
		byAsset[a] = append(byAsset[a], u)
	}
	for _, coins := range byAsset {
		sortCoinsSmallestFirst(coins)
	}
	return byAsset
}

// allUnspentIn reports whether the wallet's lists still hold every one of coins, unspent.
func allUnspentIn(coins []ports.Utxo, lists ...[]ports.Utxo) bool {
	unspent := make(map[string]bool)
	for _, l := range lists {
		for _, u := range l {
			if u != nil && !isSpentUtxo(u) {
				unspent[coinKey(u)] = true
			}
		}
	}
	for _, u := range coins {
		if !unspent[coinKey(u)] {
			return false
		}
	}
	return true
}
