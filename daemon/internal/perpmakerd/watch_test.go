package perpmakerd

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
)

func signedCheckpoint(t *testing.T, c Config, trader signer, seq uint64) perprelay.Checkpoint {
	t.Helper()
	maker, err := loadSigner(c.SignerKeyPath)
	must(t, err)
	v, s, _, err := c.vault(maker.public)
	must(t, err)
	s.Seq = seq
	digest, err := s.Commitment(v.Domain)
	must(t, err)
	sigT, err := trader.sign(digest)
	must(t, err)
	sigL, err := maker.sign(digest)
	must(t, err)
	return checkpoint(v.Domain, s, digest, sigT, sigL)
}

func TestObservedCheckpointStopsStaleMaker(t *testing.T) {
	c, v, trader := fixture(t)
	ctx := context.Background()
	cp := signedCheckpoint(t, c, trader, 4)
	ev := perprelay.L1Event{Kind: perprelay.ChallengeHigherState, Hop: 1, VaultID: cp.VaultID, Epoch: cp.FundingEpoch, StateSeq: 3}
	chain := ChainView{Genesis: c.Genesis, Events: []perprelay.L1Event{ev}, Checkpoints: []perprelay.Checkpoint{cp}}
	chain.Checkpoints[0].SigL[3] ^= 1
	c.ChainFile = writeJSON(t, chain)
	var logs bytes.Buffer
	d, err := New(c, Options{Feed: StaticFeed(v), Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	must(t, err)
	if err = d.PollChallenges(ctx); !errors.Is(err, perprelay.ErrSignature) || logs.Len() != 0 {
		t.Fatal("forged checkpoint accepted")
	}
	chain.Checkpoints[0] = cp
	d.watch.observer = FileObserver(writeJSON(t, chain))
	if err = d.Tick(ctx); !errors.Is(err, perprelay.ErrStaleSeq) {
		t.Fatalf("expected stale ledger refusal, got %v", err)
	}
	if !strings.Contains(logs.String(), "seq=4 hop=2 bond_usd_cents=1000") {
		t.Fatal("missing challenge report")
	}
}

func TestStandaloneWatchDuringOutage(t *testing.T) {
	c, v, trader := fixture(t)
	cp := signedCheckpoint(t, c, trader, 8)
	maker, err := loadSigner(c.SignerKeyPath)
	must(t, err)
	keys := perprelay.VaultEpoch{VaultID: cp.VaultID, Epoch: cp.FundingEpoch, TraderKey: trader.public, ClearKey: maker.public}
	ev := perprelay.L1Event{Kind: perprelay.InitiateLiquidation, VaultID: cp.VaultID, Epoch: cp.FundingEpoch, StateSeq: 2}
	c.Vault = nil
	c.ChainFile = writeJSON(t, ChainView{Genesis: c.Genesis, Watches: []perprelay.VaultEpoch{keys}, Events: []perprelay.L1Event{ev}, Checkpoints: []perprelay.Checkpoint{cp}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer srv.Close()
	c.RelayURL = srv.URL
	var emitted int
	emit := func(_ context.Context, a perprelay.ChallengeAction) error {
		emitted++
		if a.WinningK != 8 || a.Evidence.SigL != cp.SigL || a.Evidence.SigT != cp.SigT {
			t.Error("wrong challenge evidence")
		}
		return nil
	}
	d, err := New(c, Options{Feed: StaticFeed(v), Broadcaster: broadcastFunc(emit)})
	must(t, err)
	var status *StatusError
	if err = d.Tick(context.Background()); !errors.As(err, &status) || status.Code != 503 {
		t.Fatalf("unexpected result %v", err)
	}
	must(t, d.PollChallenges(context.Background()))
	if emitted != 1 {
		t.Fatalf("emitted %d challenges", emitted)
	}
}

func TestHaltedMarketAndReserveRefusal(t *testing.T) {
	c, v, _ := fixture(t)
	f := v.Feeds[3]
	f.Halted = true
	v.Feeds[3] = f
	book := testRelay(t, &c, v)
	d, err := New(c, Options{Feed: StaticFeed(v)})
	must(t, err)
	must(t, d.Tick(context.Background()))
	snapshot := book.Snapshot(now())
	if len(snapshot.Markets) != perpmath.MarketCount-1 {
		t.Fatal("halted market should be omitted")
	}
	for _, m := range snapshot.Markets {
		if m.MarketID == 3 {
			t.Fatal("quoted halted market")
		}
	}
	c.ReserveAtoms = 1
	c.Vault.State.Reserve = 1
	d, err = New(c, Options{Feed: StaticFeed(v)})
	must(t, err)
	if err = d.Tick(context.Background()); err == nil {
		t.Fatal("insufficient reserve accepted")
	}
	if book.Snapshot(now()).Offers[0] != snapshot.Offers[0] {
		t.Fatal("published despite insufficient reserve")
	}
}

func TestReplayKeepsFailedChallenge(t *testing.T) {
	c, v, trader := fixture(t)
	cp := signedCheckpoint(t, c, trader, 4)
	events := []perprelay.L1Event{
		{Kind: perprelay.InitiateExit, VaultID: cp.VaultID, Epoch: cp.FundingEpoch, StateSeq: 1},
		{Kind: perprelay.ChallengeHigherState, VaultID: cp.VaultID, Epoch: cp.FundingEpoch, StateSeq: 2, Hop: 1},
	}
	c.ChainFile = writeJSON(t, ChainView{Genesis: c.Genesis, Checkpoints: []perprelay.Checkpoint{cp}, Events: events})
	failed := errors.New("broadcast failed")
	var hops []uint64
	emit := func(_ context.Context, a perprelay.ChallengeAction) error {
		hops = append(hops, a.NextHop)
		if len(hops) == 1 {
			return failed
		}
		return nil
	}
	d, err := New(c, Options{Feed: StaticFeed(v), Broadcaster: broadcastFunc(emit)})
	must(t, err)
	ctx := context.Background()
	if err := d.PollChallenges(ctx); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	must(t, d.PollChallenges(ctx))
	must(t, d.PollChallenges(ctx))
	if len(hops) != 2 || hops[0] != 2 || hops[1] != 2 || len(d.watch.pending) != 0 {
		t.Fatalf("unexpected retries %v", hops)
	}
}

func TestReplayHigherCheckpointKeepsChallenge(t *testing.T) {
	c, v, trader := fixture(t)
	k4 := signedCheckpoint(t, c, trader, 4)
	k5 := signedCheckpoint(t, c, trader, 5)
	events := []perprelay.L1Event{
		{Kind: perprelay.InitiateExit, VaultID: k4.VaultID, Epoch: k4.FundingEpoch, StateSeq: 1},
		{Kind: perprelay.ChallengeHigherState, VaultID: k4.VaultID, Epoch: k4.FundingEpoch, StateSeq: 2, Hop: 1},
	}
	c.ChainFile = writeJSON(t, ChainView{Genesis: c.Genesis, Checkpoints: []perprelay.Checkpoint{k4}, Events: events})
	var got []perprelay.ChallengeAction
	emit := func(_ context.Context, a perprelay.ChallengeAction) error {
		got = append(got, a)
		return nil
	}
	d, err := New(c, Options{Feed: StaticFeed(v), Broadcaster: broadcastFunc(emit)})
	must(t, err)
	ctx := context.Background()
	must(t, d.PollChallenges(ctx))
	d.watch.observer = FileObserver(writeJSON(t, ChainView{Genesis: c.Genesis, Checkpoints: []perprelay.Checkpoint{k5}, Events: events}))
	must(t, d.PollChallenges(ctx))
	must(t, d.PollChallenges(ctx))
	if len(got) != 2 || got[1].NextHop != 2 || got[1].WinningK != 5 || len(d.watch.pending) != 0 {
		t.Fatalf("lost higher-checkpoint challenge: %+v pending=%d", got, len(d.watch.pending))
	}
}

func TestReportOnlyKeepsChallenge(t *testing.T) {
	c, v, trader := fixture(t)
	cp := signedCheckpoint(t, c, trader, 4)
	c.Vault.State, c.Vault.SigT, c.Vault.SigL = cp.State, cp.SigT, cp.SigL
	ev := perprelay.L1Event{Kind: perprelay.InitiateLiquidation, VaultID: cp.VaultID, Epoch: cp.FundingEpoch}
	c.ChainFile = writeJSON(t, ChainView{Genesis: c.Genesis, Events: []perprelay.L1Event{ev}})
	var logs bytes.Buffer
	d, err := New(c, Options{Feed: StaticFeed(v), Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	must(t, err)
	ctx := context.Background()
	for i := 1; i <= 2; i++ {
		must(t, d.PollChallenges(ctx))
		if len(d.watch.pending) != 1 || strings.Count(logs.String(), "challenge required") != i {
			t.Fatalf("poll %d: %s", i, logs.String())
		}
	}
	d.cfg.Once = true
	if err := d.Run(ctx); !errors.Is(err, ErrChallengePending) || !errors.Is(err, ErrContested) {
		t.Fatalf("missing challenge or publication error: %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := d.Run(cancelled); !errors.Is(err, ErrChallengePending) || !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted challenge: %v", err)
	}
}
