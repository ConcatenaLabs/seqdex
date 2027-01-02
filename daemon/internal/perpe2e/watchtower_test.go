package perpe2e

import (
	"errors"
	"net/http"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/perpmakerd"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmaker"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

// checkEvidence verifies a challenge as the covenant would, from its own bytes.
func checkEvidence(t testing.TB, a perprelay.ChallengeAction, v perpmath.Vault, trader, maker [32]byte) {
	t.Helper()
	a = roundTrip(t, a) // as a broadcaster hands it on
	c := a.Evidence
	digest, err := c.State.Commitment(perpmath.Domain{Genesis: genesis, VaultID: a.VaultID, Epoch: a.Epoch})
	must(t, err)
	if digest != c.StateDigest || c.StateSeq != a.WinningK || c.State.Seq != c.StateSeq || c.State.Time != c.StateTimeS ||
		!verify(trader, digest, c.SigT) || !verify(maker, digest, c.SigL) {
		t.Fatalf("challenge evidence does not stand on its own: %+v", a)
	}
	must(t, v.Validate(c.State))
}

// The watchtower of the clearing maker answers stale exits with its latest
// co-signed state, doubles the bond as a contest escalates, refuses forged or
// mislabelled checkpoints, and keeps the maker from quoting or signing while its
// vault is in contest. Its inputs come through the chain file as JSON, and its
// evidence is the checkpoints of real fills and crossings.
func TestWatchtowerChallenges(t *testing.T) {
	dir := t.TempDir()
	r := newMakerRig(t, dir)
	ctx := withTimeout(t, 60*time.Second)
	must(t, r.daemon.Tick(ctx))
	cp1, _ := r.takeAsk(t, ctx, r.relay.URL, 0)
	must(t, r.daemon.Tick(ctx))
	fills := []perpmath.Fill{{MarketID: 1, Delta: 1_000_000, Price: 3_100 * perpmath.USD, Role: perpmath.Taker}}
	cpA2, cpB2 := makerCross(t, r.daemon, r.engine, r.client,
		stepLeg(t, xonly(r.traderA), r.vaultA, cp1.State, r.oracle, fills), stepLeg(t, xonly(r.maker), r.vaultB, r.stateB, r.oracle, mirror(fills)),
		r.traderA, r.traderB, r.maker, false)
	idA, idB := r.vaultA.Domain.VaultID, r.vaultB.Domain.VaultID
	keysA := perprelay.VaultEpoch{VaultID: idA, Epoch: 1, TraderKey: xonly(r.traderA), ClearKey: xonly(r.maker)}

	poll := func(view perpmakerd.ChainView) ([]perprelay.ChallengeAction, error) {
		t.Helper()
		view.Genesis = genesisHex
		writeChain(t, r.chain, view)
		err := r.daemon.PollChallenges(ctx)
		return r.tower.take(), err
	}
	// Replays of known states and of the epoch's keys change nothing.
	actions, err := poll(perpmakerd.ChainView{Watches: []perprelay.VaultEpoch{keysA}, Checkpoints: []perprelay.Checkpoint{cp1, cpA2}})
	if err != nil || len(actions) != 0 {
		t.Fatalf("replay: %v %+v", err, actions)
	}

	// The trader starts an exit from the state before both trades.
	exit := perprelay.L1Event{Kind: perprelay.InitiateExit, VaultID: idA, Epoch: 1, StateSeq: 0}
	events := []perprelay.L1Event{exit}
	actions, err = poll(perpmakerd.ChainView{Events: events})
	must(t, err)
	if len(actions) != 1 || actions[0].VaultID != idA || actions[0].WinningK != 2 || actions[0].NextHop != 1 ||
		actions[0].RequiredBondUSDCents != 0 || actions[0].Evidence.StateDigest != cpA2.StateDigest {
		t.Fatalf("exit from a stale state: %+v", actions)
	}
	checkEvidence(t, actions[0], r.vaultA, xonly(r.traderA), xonly(r.maker))

	// In contest, the daemon neither advertises nor signs.
	var before struct {
		Makers []perprelay.ClearingVaultOffer
	}
	get(t, r.relay.URL+"/v1/perp/makers", http.StatusOK, &before)
	if err := r.daemon.Tick(ctx); !errors.Is(err, perpmakerd.ErrContested) {
		t.Fatalf("tick in contest: %v", err)
	}
	var after struct {
		Makers []perprelay.ClearingVaultOffer
	}
	get(t, r.relay.URL+"/v1/perp/makers", http.StatusOK, &after)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("advertised during a contest")
	}
	_, bid := makerQuotes(t, r.relay.URL, xonly(r.maker), 1, 1)
	fill := perpmaker.FillRequest{VaultID: idA, QuoteID: bid.QuoteID, Size: 1_000, Step: perpmath.Step{Time: uint32(unix())}}
	if _, err := r.daemon.EvaluateFill(ctx, fill); !errors.Is(err, perpmakerd.ErrContested) {
		t.Fatalf("fill in contest: %v", err)
	}

	// Someone answers with a state that is higher but still stale: the contest
	// escalates and the bond of the next answer doubles from $10.
	events = append(events, perprelay.L1Event{Kind: perprelay.ChallengeHigherState, VaultID: idA, Epoch: 1, StateSeq: 1, Hop: 1})
	actions, err = poll(perpmakerd.ChainView{Events: events})
	must(t, err)
	if len(actions) != 1 || actions[0].NextHop != 2 || actions[0].RequiredBondUSDCents != 1_000 || actions[0].WinningK != 2 {
		t.Fatalf("escalation: %+v", actions)
	}
	checkEvidence(t, actions[0], r.vaultA, xonly(r.traderA), xonly(r.maker))
	// Once the winning state is on chain there is nothing left to answer.
	events = append(events, perprelay.L1Event{Kind: perprelay.ChallengeHigherState, VaultID: idA, Epoch: 1, StateSeq: 2, Hop: 2})
	if actions, err = poll(perpmakerd.ChainView{Events: events}); err != nil || len(actions) != 0 {
		t.Fatalf("answered a current state: %v %+v", err, actions)
	}
	for hop, cents := range map[uint64]uint64{1: 0, 2: 1_000, 3: 2_000, 16: 16_384_000, 17: 16_384_000, 1 << 40: 16_384_000} {
		if got := perprelay.RequiredBondUSDCents(hop); got != cents {
			t.Fatalf("bond at hop %d: %d cents, want %d", hop, got, cents)
		}
	}

	// Forged and mislabelled payloads are refused and leave the evidence as it was.
	next := cpA2
	next.State = stepLeg(t, xonly(r.traderA), r.vaultA, cpA2.State, r.oracle, mirror(fills)[:1]).Next
	next.StateSeq, next.StateTimeS = next.State.Seq, next.State.Time
	next.StateDigest, err = next.State.Commitment(r.vaultA.Domain)
	must(t, err)
	next.SigT = sign(t, r.traderA, next.StateDigest)
	onlyTrader := next
	onlyTrader.SigL = sign(t, r.traderB, next.StateDigest)
	relabelled := next
	relabelled.SigL = sign(t, r.maker, next.StateDigest)
	relabelled.StateSeq++
	otherChain := relabelled
	otherChain.StateSeq--
	otherChain.StateDigest, err = next.State.Commitment(perpmath.Domain{Genesis: [32]byte{1}, VaultID: idA, Epoch: 1})
	must(t, err)
	otherChain.SigT, otherChain.SigL = sign(t, r.traderA, otherChain.StateDigest), sign(t, r.maker, otherChain.StateDigest)
	for name, c := range map[string]struct {
		cp   perprelay.Checkpoint
		want error
	}{
		"one signature":   {onlyTrader, perprelay.ErrSignature},
		"relabelled seq":  {relabelled, perprelay.ErrCheckpoint},
		"another chain":   {otherChain, perprelay.ErrCheckpoint},
		"unwatched vault": {func() perprelay.Checkpoint { c := next; c.VaultID[0] ^= 1; return c }(), perprelay.ErrUnwatched},
	} {
		if _, err := poll(perpmakerd.ChainView{Checkpoints: []perprelay.Checkpoint{c.cp}, Events: events}); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v, want %v", name, err, c.want)
		}
	}
	other := keysA
	other.TraderKey = xonly(r.traderB)
	if _, err := poll(perpmakerd.ChainView{Watches: []perprelay.VaultEpoch{other}, Events: events}); !errors.Is(err, perprelay.ErrWatched) {
		t.Fatalf("rekeyed epoch: %v", err)
	}
	bad := perprelay.L1Event{Kind: perprelay.InitiateExit, VaultID: idA, Epoch: 1, Hop: 3}
	if _, err := poll(perpmakerd.ChainView{Events: append(events, bad)}); !errors.Is(err, perprelay.ErrEvent) {
		t.Fatalf("initiation at a later hop: %v", err)
	}
	// A reorg replaces the escalation with a liquidation from an older state. The
	// same evidence answers it, and no forged checkpoint displaced it.
	reorg := []perprelay.L1Event{{Kind: perprelay.InitiateLiquidation, VaultID: idA, Epoch: 1, StateSeq: 1}}
	actions, err = poll(perpmakerd.ChainView{Events: reorg})
	must(t, err)
	if len(actions) != 1 || actions[0].NextHop != 1 || actions[0].Evidence.StateDigest != cpA2.StateDigest {
		t.Fatalf("reorged contest: %+v", actions)
	}

	// The engine's vault B has its own tower, fed with its crossing checkpoint as
	// the chain file carries it.
	tower, err := perprelay.NewWatchtower(genesis, perprelay.SchnorrCosig{Verifier: relaymesh.VerifierFunc(verify)})
	must(t, err)
	must(t, tower.Watch(perprelay.VaultEpoch{VaultID: idB, Epoch: 1, TraderKey: xonly(r.traderB), ClearKey: xonly(r.maker)}))
	observed, err := perpmakerd.FileObserver(filepath.Join(dir, "chain-b.json")).Observe(ctx)
	if err == nil || len(observed.Checkpoints) != 0 {
		t.Fatal("observed a chain file that does not exist")
	}
	writeChain(t, filepath.Join(dir, "chain-b.json"), perpmakerd.ChainView{Genesis: genesisHex, Checkpoints: []perprelay.Checkpoint{cpB2}})
	observed, err = perpmakerd.FileObserver(filepath.Join(dir, "chain-b.json")).Observe(ctx)
	must(t, err)
	if a, err := tower.PutCheckpoint(observed.Checkpoints[0]); err != nil || a != nil {
		t.Fatalf("vault B checkpoint: %v %+v", err, a)
	}
	if _, err := tower.PutCheckpoint(observed.Checkpoints[0]); !errors.Is(err, perprelay.ErrStaleSeq) {
		t.Fatalf("replayed checkpoint: %v", err)
	}
	swapped := cpA2
	swapped.VaultID = idB
	swapped.StateSeq, swapped.State.Seq = 2, 2
	if _, err := tower.PutCheckpoint(swapped); !errors.Is(err, perprelay.ErrCheckpoint) {
		t.Fatalf("vault A state under vault B: %v", err)
	}
	a, err := tower.ObserveL1Event(perprelay.L1Event{Kind: perprelay.InitiateLiquidation, VaultID: idB, Epoch: 1, StateSeq: 0})
	must(t, err)
	if a == nil || a.WinningK != cpB2.StateSeq || a.NextHop != 1 {
		t.Fatalf("vault B liquidation: %+v", a)
	}
	checkEvidence(t, *a, r.vaultB, xonly(r.traderB), xonly(r.maker))
	if a, err := tower.ObserveL1Event(perprelay.L1Event{Kind: perprelay.InitiateLiquidation, VaultID: idB, Epoch: 1, StateSeq: 0}); err != nil || a != nil {
		t.Fatalf("replayed event: %v %+v", err, a)
	}
}
