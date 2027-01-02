package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"reflect"
	"sync"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"

	"github.com/aejkcs50/seqdex/daemon/internal/perpmakerd"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmaker"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

type epoch struct {
	id     [32]byte
	number uint64
}

// The daemon polls the observer independently of publication. Reject gaps
// before forwarding a snapshot and suspend publication until a good poll.
type chainGuard struct {
	mu      sync.Mutex
	source  perpmakerd.ChainObserver
	feed    perpmakerd.FeedSource
	genesis string
	tower   *perprelay.Watchtower
	local   perprelay.VaultEpoch
	start   perprelay.Checkpoint
	events  map[epoch]perprelay.L1Event
	blocked error
	hold    string
}

// Derive the public key for independent checkpoint verification. Apply
// the same file and scalar checks as the daemon and discard key material.
func publicIdentity(path string) ([32]byte, error) {
	var pub [32]byte
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return pub, perprelay.ErrConfig
	}
	f, err := os.Open(path)
	if err != nil {
		return pub, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !os.SameFile(info, st) || st.Mode().Perm()&0177 != 0 || st.Mode().Perm()&0400 == 0 {
		return pub, perprelay.ErrConfig
	}
	buf, err := io.ReadAll(io.LimitReader(f, 67))
	defer clear(buf)
	raw := bytes.TrimSuffix(bytes.TrimSuffix(buf, []byte("\n")), []byte("\r"))
	var key btcec.PrivateKey
	defer key.Zero()
	var secret [32]byte
	defer clear(secret[:])
	if err != nil || len(raw) != 64 {
		return pub, perprelay.ErrConfig
	}
	if _, err = hex.Decode(secret[:], raw); err != nil || key.Key.SetByteSlice(secret[:]) || key.Key.IsZero() {
		return pub, perprelay.ErrConfig
	}
	copy(pub[:], schnorr.SerializePubKey(key.PubKey()))
	return pub, nil
}

func newGuard(c perpmakerd.Config) (*chainGuard, error) {
	genesis, err := relaymesh.ParseGenesis(c.Genesis)
	if err != nil {
		return nil, err
	}
	tower, err := perprelay.NewWatchtower(genesis, perprelay.SchnorrCosig{Verifier: relaymesh.VerifierFunc(verifySchnorr)})
	if err != nil {
		return nil, err
	}
	g := &chainGuard{
		source: perpmakerd.FileObserver(c.ChainFile), feed: perpmakerd.FileFeed(c.OracleFile),
		genesis: c.Genesis, tower: tower, events: make(map[epoch]perprelay.L1Event),
		blocked: errors.New("awaiting chain snapshot"),
	}
	if v := c.Vault; v != nil {
		g.hold = holdPath(c)
		id, err := relaymesh.ParseGenesis(v.ID)
		if err != nil {
			return nil, err
		}
		trader, err := relaymesh.ParseGenesis(v.TraderKey)
		if err != nil {
			return nil, err
		}
		maker, err := publicIdentity(c.SignerKeyPath)
		if err != nil {
			return nil, err
		}
		g.local = perprelay.VaultEpoch{VaultID: id, Epoch: v.Epoch, TraderKey: trader, ClearKey: maker}
		if err = tower.Watch(g.local); err != nil {
			return nil, err
		}
		digest, err := v.State.Commitment(perpmath.Domain{Genesis: genesis, VaultID: id, Epoch: v.Epoch})
		if err != nil {
			return nil, err
		}
		g.start = perprelay.Checkpoint{
			VaultID: id, FundingEpoch: v.Epoch, StateSeq: v.State.Seq,
			StateDigest: digest, State: v.State, StateTimeS: v.State.Time, SigT: v.SigT, SigL: v.SigL,
		}
		if v.State.Seq != 0 || v.SigT != [64]byte{} || v.SigL != [64]byte{} {
			if _, err = tower.PutCheckpoint(g.start); err != nil {
				return nil, err
			}
		}
	}
	return g, nil
}

func (g *chainGuard) Snapshot(ctx context.Context) (perpmakerd.View, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.hold != "" {
		if _, err := os.Lstat(g.hold); err == nil {
			return perpmakerd.View{}, perpmaker.ErrBusy
		} else if !errors.Is(err, os.ErrNotExist) {
			return perpmakerd.View{}, err
		}
	}

	if g.blocked != nil {
		return perpmakerd.View{}, g.blocked
	}
	return g.feed.Snapshot(ctx)
}

// Only verified checkpoints advance the cursor. The configured vault starts
// at its restored state. Other epochs bootstrap from their first signed state.
func (g *chainGuard) checkpointLocked(c perprelay.Checkpoint) error {
	prev, ok := g.tower.Latest(c.VaultID, c.FundingEpoch)
	if !ok && c.VaultID == g.local.VaultID && c.FundingEpoch == g.local.Epoch {
		if c.StateSeq == 0 {
			if c.StateDigest != g.start.StateDigest {
				return perprelay.ErrCheckpoint
			}
		} else {
			prev, ok = g.start, true
		}
	}
	if ok && !perpmaker.NextSequence(prev.StateSeq, c.StateSeq) {
		if reflect.DeepEqual(c, prev) {
			return nil
		}
		return perprelay.ErrStaleSeq
	}
	_, err := g.tower.PutCheckpoint(c)
	return err
}

func (g *chainGuard) Observe(ctx context.Context) (perpmakerd.ChainView, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	v, err := g.source.Observe(ctx)
	if err == nil && v.Genesis != g.genesis {
		err = relaymesh.ErrWrongGenesis
	}
	if err != nil {
		g.blocked = err
		return perpmakerd.ChainView{}, err
	}
	for _, k := range v.Watches {
		err = errors.Join(err, g.tower.Watch(k))
	}
	var checkpoints []perprelay.Checkpoint
	for _, c := range v.Checkpoints {
		if e := g.checkpointLocked(c); e != nil {
			err = errors.Join(err, e)
			continue
		}
		checkpoints = append(checkpoints, c)
	}
	v.Checkpoints = checkpoints
	// A replay must not move the tower back to a weaker contest. A later
	// checkpoint-only poll uses the last event to choose the next bond.
	var events []perprelay.L1Event
	for _, ev := range v.Events {
		k := epoch{ev.VaultID, ev.Epoch}
		if prev, ok := g.events[k]; ok && (ev.Hop <= prev.Hop || ev.StateSeq <= prev.StateSeq) {
			continue
		}
		if _, e := g.tower.ObserveL1Event(ev); e != nil {
			err = errors.Join(err, e)
			continue
		}
		g.events[k] = ev
		events = append(events, ev)
	}
	v.Events = events
	g.blocked = err
	// Keep forwarding valid contest events even when a checkpoint is bad.
	// Snapshot returns the error to the publication loop.
	return v, nil
}

func (g *chainGuard) checkVault(ctx context.Context) error {
	if _, err := g.Observe(ctx); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.blocked != nil {
		return g.blocked
	}
	id, k := g.local.VaultID, g.local.Epoch
	if _, ok := g.events[epoch{id, k}]; ok {
		return perpmakerd.ErrContested
	}
	if best, ok := g.tower.Latest(id, k); ok && best.StateDigest != g.start.StateDigest {
		return perprelay.ErrStaleSeq
	}
	return nil
}
