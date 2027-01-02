package perpmakerd

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

var ErrChallengePending = errors.New("challenge pending broadcast")

// ChainObserver supplies trusted epoch keys and contest transitions in chain
// order. A snapshot may repeat the current checkpoint and contest.
type ChainObserver interface {
	Observe(context.Context) (ChainView, error)
}

type ChainView struct {
	Genesis     string                 `json:"genesis"`
	Watches     []perprelay.VaultEpoch `json:"watches"`
	Checkpoints []perprelay.Checkpoint `json:"checkpoints"`
	Events      []perprelay.L1Event    `json:"events"`
}

type FileObserver string

func (path FileObserver) Observe(ctx context.Context) (ChainView, error) {
	if err := ctx.Err(); err != nil {
		return ChainView{}, err
	}
	var v ChainView
	err := readJSON(string(path), &v)
	return v, err
}

// Broadcaster must tolerate retries and treat evidence as immutable.
type Broadcaster interface {
	Broadcast(context.Context, perprelay.ChallengeAction) error
}

type epoch struct {
	id     [32]byte
	number uint64
}

type challenger struct {
	tower       *perprelay.Watchtower
	observer    ChainObserver
	broadcaster Broadcaster

	pollMu    sync.Mutex
	mu        sync.Mutex
	pending   map[epoch]*perprelay.ChallengeAction
	contested map[epoch]bool
}

func (w *challenger) checkpoint(c perprelay.Checkpoint) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.checkpointLocked(c)
}

func (w *challenger) checkpointLocked(c perprelay.Checkpoint) error {
	a, err := w.tower.PutCheckpoint(c)
	if a != nil {
		w.pending[epoch{a.VaultID, a.Epoch}] = a
	}
	return err
}

func (w *challenger) event(e perprelay.L1Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	a, err := w.tower.ObserveL1Event(e)
	if err != nil {
		return err
	}
	k := epoch{e.VaultID, e.Epoch}
	w.contested[k] = true
	// The tower suppresses exact replays. A replacement branch can
	// require a lower hop, or already contain the winning state.
	if a != nil {
		w.pending[k] = a
	} else if prev := w.pending[k]; prev != nil && e.StateSeq >= prev.WinningK {
		delete(w.pending, k)
	}
	return nil
}

func (d *Daemon) observe(ctx context.Context) error {
	w := &d.watch
	if w.observer == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	v, err := w.observer.Observe(ctx)
	if err != nil {
		return err
	}
	genesis, err := parseID(v.Genesis)
	if err != nil || genesis != d.policy.Genesis {
		return relaymesh.ErrWrongGenesis
	}
	var result error
	for _, keys := range v.Watches {
		if err := w.tower.Watch(keys); err != nil {
			result = errors.Join(result, err)
		}
	}
	for _, c := range v.Checkpoints {
		if err := w.checkpoint(c); err != nil && !errors.Is(err, perprelay.ErrStaleSeq) {
			result = errors.Join(result, err)
		}
	}
	for _, ev := range v.Events {
		if err := w.event(ev); err != nil {
			result = errors.Join(result, err)
		}
	}
	return result
}

// PollChallenges runs independently of relay availability. The tower suppresses
// duplicates even on broadcast failure, so keep an action until acknowledged.
func (d *Daemon) PollChallenges(ctx context.Context) error {
	w := &d.watch
	w.pollMu.Lock()
	defer w.pollMu.Unlock()
	result := d.observe(ctx)
	w.mu.Lock()
	batch := make(map[epoch]*perprelay.ChallengeAction, len(w.pending))
	for k, a := range w.pending {
		batch[k] = a
	}
	w.mu.Unlock()
	for k, a := range batch {
		if err := ctx.Err(); err != nil {
			result = errors.Join(result, err)
			break
		}
		if w.broadcaster == nil {
			d.log.Error("higher state challenge required (report only)",
				"vault", fmt.Sprintf("%x", a.VaultID), "epoch", a.Epoch,
				"seq", a.WinningK, "hop", a.NextHop, "bond_usd_cents", a.RequiredBondUSDCents)
			continue
		}
		call, cancel := context.WithTimeout(ctx, d.timeout)
		err := w.broadcaster.Broadcast(call, *a)
		cancel()
		if err != nil {
			result = errors.Join(result, err)
			continue
		}
		w.mu.Lock()
		if w.pending[k] == a {
			delete(w.pending, k)
		}
		w.mu.Unlock()
	}
	if d.cfg.Once {
		w.mu.Lock()
		if len(w.pending) != 0 {
			result = errors.Join(result, ErrChallengePending)
		}
		w.mu.Unlock()
	}
	return result
}
