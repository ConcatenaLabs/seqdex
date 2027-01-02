package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"

	"github.com/aejkcs50/seqdex/daemon/internal/perpmakerd"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

func TestCheckpointGuard(t *testing.T) {
	c, maker, trader := funded(t)
	c.RelayURL = "http://127.0.0.1:1"
	g, err := newGuard(c)
	must(t, err)
	genesis, err := relaymesh.ParseGenesis(c.Genesis)
	must(t, err)
	cp := func(seq uint64) perprelay.Checkpoint {
		p := g.start
		p.State.Seq, p.StateSeq = seq, seq
		p.StateDigest, err = p.State.Commitment(perpmath.Domain{Genesis: genesis, VaultID: p.VaultID, Epoch: p.FundingEpoch})
		must(t, err)
		p.SigT, p.SigL = sign(t, trader, p.StateDigest), sign(t, maker, p.StateDigest)
		return p
	}
	ctx := context.Background()
	var logs bytes.Buffer
	d, err := perpmakerd.New(c, perpmakerd.Options{Observer: g, Feed: g, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	must(t, err)
	poll := func(checkpoints []perprelay.Checkpoint, events ...perprelay.L1Event) error {
		t.Helper()
		g.source = perpmakerd.FileObserver(writeJSON(t, perpmakerd.ChainView{Genesis: c.Genesis, Checkpoints: checkpoints, Events: events}))
		logs.Reset()
		must(t, d.PollChallenges(ctx))
		_, err := g.Snapshot(ctx)
		return err
	}
	if err := poll([]perprelay.Checkpoint{cp(2)}); !errors.Is(err, perprelay.ErrStaleSeq) {
		t.Fatalf("accepted gap: %v", err)
	}
	bad := cp(1)
	bad.SigT[0] ^= 1
	if err := poll([]perprelay.Checkpoint{bad}); !errors.Is(err, perprelay.ErrSignature) {
		t.Fatalf("accepted bad signature: %v", err)
	}
	one, two := cp(1), cp(2)
	one.State.Positions, two.State.Aux = []perpmath.Position{}, []perpmath.Auxiliary{}
	must(t, poll([]perprelay.Checkpoint{one, two}))
	// Poll the same cumulative file again. A replay of an older state
	// alone also cannot roll back the highest signed evidence.
	must(t, d.PollChallenges(ctx))
	_, err = g.Snapshot(ctx)
	must(t, err)
	resigned := cp(1)
	sig, err := schnorr.Sign(trader, resigned.StateDigest[:], schnorr.CustomNonce([32]byte{1}))
	must(t, err)
	resigned.SigT = [64]byte(sig.Serialize())
	must(t, poll([]perprelay.Checkpoint{resigned}))
	if best, ok := g.tower.Latest(two.VaultID, two.FundingEpoch); !ok || best.StateDigest != two.StateDigest {
		t.Fatal("checkpoint replay rolled the tower back")
	}
	conflict := one
	conflict.State.MinHeight++
	conflict.StateDigest, err = conflict.State.Commitment(perpmath.Domain{Genesis: genesis, VaultID: one.VaultID, Epoch: one.FundingEpoch})
	must(t, err)
	conflict.SigT, conflict.SigL = sign(t, trader, conflict.StateDigest), sign(t, maker, conflict.StateDigest)
	if err := poll([]perprelay.Checkpoint{conflict, two}); !errors.Is(err, perprelay.ErrCheckpoint) {
		t.Fatalf("conflicting history: %v", err)
	}
	init := perprelay.L1Event{Kind: perprelay.InitiateExit, VaultID: g.local.VaultID, Epoch: g.local.Epoch}
	higher := init
	higher.Kind, higher.Hop, higher.StateSeq = perprelay.ChallengeHigherState, 1, 1
	if err := poll(nil, higher); !errors.Is(err, perprelay.ErrEvent) {
		t.Fatalf("missing initiation: %v", err)
	}
	must(t, poll(nil, init, higher))
	must(t, poll(nil, init, higher))
	reorg := init
	reorg.Kind = perprelay.InitiateLiquidation
	jump := higher
	jump.Hop, jump.StateSeq = 3, 3
	stale := higher
	stale.Hop++
	malformed := higher
	malformed.Kind, malformed.Hop, malformed.StateSeq = perprelay.InitiateExit, 2, 2
	for _, ev := range []perprelay.L1Event{jump, stale, malformed} {
		if err := poll(nil, ev); !errors.Is(err, perprelay.ErrEvent) {
			t.Fatalf("invalid contest %+v: %v", ev, err)
		}
		if !strings.Contains(logs.String(), "seq=2 hop=2") {
			t.Fatalf("lost pending challenge: %s", logs.String())
		}
	}
	must(t, poll(nil, init))
	must(t, poll([]perprelay.Checkpoint{cp(3)}))
	if !strings.Contains(logs.String(), "seq=3 hop=2 bond_usd_cents=1000") {
		t.Fatalf("lost stronger pending challenge: %s", logs.String())
	}
	if err := poll(nil, reorg); !errors.Is(err, perprelay.ErrEvent) || !strings.Contains(logs.String(), "seq=3 hop=1 bond_usd_cents=0") {
		t.Fatalf("replacement did not lower pending hop: %v %s", err, logs.String())
	}
	c.ChainFile = writeJSON(t, perpmakerd.ChainView{Genesis: c.Genesis, Checkpoints: []perprelay.Checkpoint{cp(3)}})
	if err := run(ctx, []string{"--config", writeJSON(t, c), "--once"}, io.Discard); !errors.Is(err, perprelay.ErrStaleSeq) {
		t.Fatalf("publication ignored skipped sequence: %v", err)
	}
}

func TestGapChallenge(t *testing.T) {
	for _, local := range []bool{true, false} {
		c, maker, trader := funded(t)
		c.RelayURL = "http://127.0.0.1:1"
		g, err := newGuard(c)
		must(t, err)
		genesis, err := relaymesh.ParseGenesis(c.Genesis)
		must(t, err)
		keys := g.local
		if !local {
			keys.Epoch++
		}
		var logs bytes.Buffer
		d, err := perpmakerd.New(c, perpmakerd.Options{Observer: g, Feed: g, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
		must(t, err)
		ctx := context.Background()
		for _, seq := range []uint64{1, 4} {
			p := g.start
			p.State.Seq, p.StateSeq, p.FundingEpoch = seq, seq, keys.Epoch
			p.StateDigest, err = p.State.Commitment(perpmath.Domain{Genesis: genesis, VaultID: keys.VaultID, Epoch: keys.Epoch})
			must(t, err)
			p.SigT, p.SigL = sign(t, trader, p.StateDigest), sign(t, maker, p.StateDigest)
			v := perpmakerd.ChainView{Genesis: c.Genesis, Watches: []perprelay.VaultEpoch{keys}, Checkpoints: []perprelay.Checkpoint{p}}
			if seq == 1 {
				v.Events = []perprelay.L1Event{{Kind: perprelay.InitiateExit, VaultID: keys.VaultID, Epoch: keys.Epoch, StateSeq: 2}}
			}
			g.source = perpmakerd.FileObserver(writeJSON(t, v))
			must(t, d.PollChallenges(ctx))
			if seq == 1 {
				v.Events[0].StateSeq = 0
				g.source = perpmakerd.FileObserver(writeJSON(t, v))
				must(t, d.PollChallenges(ctx))
				_, err = g.Snapshot(ctx)
				if !errors.Is(err, perprelay.ErrEvent) || !strings.Contains(logs.String(), "seq=1 hop=1") {
					t.Fatalf("unreported stale replacement: %v %s", err, logs.String())
				}
			}
		}
		if !strings.Contains(logs.String(), "seq=4 hop=1") {
			t.Fatalf("missing challenge for local=%t: %s", local, logs.String())
		}
		_, err = g.Snapshot(ctx)
		if !errors.Is(err, perprelay.ErrEvent) || errors.Is(err, perprelay.ErrStaleSeq) != local {
			t.Fatalf("publication guard for local=%t: %v", local, err)
		}
	}
}

type challengeRecorder []perprelay.ChallengeAction

func (r *challengeRecorder) Broadcast(_ context.Context, a perprelay.ChallengeAction) error {
	*r = append(*r, a)
	return nil
}

func TestReorgChallenges(t *testing.T) {
	c, maker, trader := funded(t)
	c.RelayURL = "http://127.0.0.1:1"
	genesis, err := relaymesh.ParseGenesis(c.Genesis)
	must(t, err)
	id, err := relaymesh.ParseGenesis(c.Vault.ID)
	must(t, err)
	c.Vault.State.Seq = 5
	digest, err := c.Vault.State.Commitment(perpmath.Domain{Genesis: genesis, VaultID: id, Epoch: c.Vault.Epoch})
	must(t, err)
	c.Vault.SigT, c.Vault.SigL = sign(t, trader, digest), sign(t, maker, digest)
	g, err := newGuard(c)
	must(t, err)
	var got challengeRecorder
	d, err := perpmakerd.New(c, perpmakerd.Options{Observer: g, Feed: g, Broadcaster: &got})
	must(t, err)
	ctx := context.Background()
	for _, tc := range []struct {
		branch   []uint64
		wantHop  uint64 // zero means no broadcast
		wantBond uint64
		wantErr  error
	}{
		{[]uint64{2, 5}, 0, 0, nil},
		{[]uint64{3}, 1, 0, perprelay.ErrEvent},
		{[]uint64{3}, 0, 0, perprelay.ErrEvent},
		{[]uint64{3, 5}, 0, 0, perprelay.ErrEvent},
		{[]uint64{1, 2}, 2, 1000, perprelay.ErrEvent},
		{[]uint64{1, 2}, 0, 0, perprelay.ErrEvent},
		// Same sequence and hop as before, but on a different branch.
		{[]uint64{0, 2}, 2, 1000, perprelay.ErrEvent},
		{[]uint64{0, 2}, 0, 0, perprelay.ErrEvent},
	} {
		v := perpmakerd.ChainView{Genesis: c.Genesis}
		for i, seq := range tc.branch {
			kind := perprelay.ChallengeHigherState
			if i == 0 {
				kind = perprelay.InitiateExit
			}
			v.Events = append(v.Events, perprelay.L1Event{
				Kind: kind, VaultID: id, Epoch: c.Vault.Epoch, StateSeq: seq, Hop: uint64(i),
			})
		}
		g.source = perpmakerd.FileObserver(writeJSON(t, v))
		got = nil
		must(t, d.PollChallenges(ctx))
		if _, err := g.Snapshot(ctx); !errors.Is(err, tc.wantErr) {
			t.Fatalf("branch %v: got %v, want %v", tc.branch, err, tc.wantErr)
		}
		if tc.wantHop == 0 {
			if len(got) != 0 {
				t.Fatalf("unexpected challenge for %v", tc.branch)
			}
			continue
		}
		if len(got) != 1 {
			t.Fatalf("branch %v: got %d challenges, want one", tc.branch, len(got))
		}
		a := got[0]
		if a.WinningK != 5 || a.Evidence.StateDigest != digest || a.NextHop != tc.wantHop || a.RequiredBondUSDCents != tc.wantBond {
			t.Fatalf("branch %v: got K=%d hop=%d bond=%d digest=%x", tc.branch, a.WinningK, a.NextHop, a.RequiredBondUSDCents, a.Evidence.StateDigest)
		}
	}
}
