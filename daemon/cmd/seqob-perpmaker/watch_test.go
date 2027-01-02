package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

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
	must(t, poll([]perprelay.Checkpoint{cp(1), cp(2)}))
	must(t, poll([]perprelay.Checkpoint{cp(2)}))
	if err := poll([]perprelay.Checkpoint{cp(1)}); !errors.Is(err, perprelay.ErrStaleSeq) {
		t.Fatalf("accepted regression: %v", err)
	}
	init := perprelay.L1Event{Kind: perprelay.InitiateExit, VaultID: g.local.VaultID, Epoch: g.local.Epoch}
	higher := init
	higher.Kind, higher.Hop, higher.StateSeq = perprelay.ChallengeHigherState, 1, 1
	must(t, poll(nil, init, higher))
	must(t, poll(nil, init))
	must(t, poll([]perprelay.Checkpoint{cp(3)}))
	if !strings.Contains(logs.String(), "seq=3 hop=2 bond_usd_cents=1000") {
		t.Fatalf("lost stronger pending challenge: %s", logs.String())
	}
	c.ChainFile = writeJSON(t, perpmakerd.ChainView{Genesis: c.Genesis, Checkpoints: []perprelay.Checkpoint{cp(3)}})
	if err := run(ctx, []string{"--config", writeJSON(t, c), "--once"}, io.Discard); !errors.Is(err, perprelay.ErrStaleSeq) {
		t.Fatalf("publication ignored skipped sequence: %v", err)
	}
}
