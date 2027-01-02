package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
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

type history struct {
	keys    perprelay.VaultEpoch
	digests map[uint64][32]byte
	events  []perprelay.L1Event
}

// The tower needs the highest signed evidence even while a gap blocks
// publication. Track the contiguous local sequence independently.
type chainGuard struct {
	mu           sync.Mutex
	source       perpmakerd.ChainObserver
	feed         perpmakerd.FeedSource
	genesis      string
	tower        *perprelay.Watchtower
	local        perprelay.VaultEpoch
	start        perprelay.Checkpoint
	watched      map[epoch]*history
	contiguous   uint64
	previousHold string
	blocked      error
	hold         string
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
		genesis: c.Genesis, tower: tower, watched: make(map[epoch]*history),
		blocked: errors.New("awaiting chain snapshot"),
	}
	if v := c.Vault; v != nil {
		g.hold = holdPath(c)
		if v.State.Seq > 0 {
			g.previousHold = holdPathAt(c, v.State.Seq-1)
		}
		g.contiguous = v.State.Seq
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
		if err = g.watch(g.local); err != nil {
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
		g.watched[epoch{id, v.Epoch}].digests[v.State.Seq] = digest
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
	if err := checkRestore(g.previousHold, g.start.StateDigest); err != nil {
		return perpmakerd.View{}, err
	}
	return g.feed.Snapshot(ctx)
}

func (g *chainGuard) watch(keys perprelay.VaultEpoch) error {
	if err := g.tower.Watch(keys); err != nil {
		return err
	}
	k := epoch{keys.VaultID, keys.Epoch}
	if g.watched[k] == nil {
		g.watched[k] = &history{keys: keys, digests: make(map[uint64][32]byte)}
	}
	return nil
}

// PutCheckpoint verifies new highs but returns ErrStaleSeq before checking
// older evidence. Verify backfills too before letting them close a local gap.
func (g *chainGuard) checkpointLocked(c perprelay.Checkpoint) (bool, error) {
	k := epoch{c.VaultID, c.FundingEpoch}
	h := g.watched[k]
	if h != nil {
		if digest, ok := h.digests[c.StateSeq]; ok && digest != c.StateDigest {
			return false, perprelay.ErrCheckpoint
		}
	}
	_, err := g.tower.PutCheckpoint(c)
	forward := err == nil
	if errors.Is(err, perprelay.ErrStaleSeq) {
		genesis, _ := relaymesh.ParseGenesis(g.genesis)
		digest, err := c.State.Commitment(perpmath.Domain{Genesis: genesis, VaultID: k.id, Epoch: k.number})
		if err != nil || digest != c.StateDigest || c.State.Seq != c.StateSeq || c.State.Time != c.StateTimeS {
			return false, perprelay.ErrCheckpoint
		}
		if !verifySchnorr(h.keys.TraderKey, digest, c.SigT) || !verifySchnorr(h.keys.ClearKey, digest, c.SigL) {
			return false, perprelay.ErrSignature
		}
	} else if err != nil {
		return false, err
	}
	h.digests[c.StateSeq] = c.StateDigest
	return forward, nil
}

func (g *chainGuard) eventLocked(ev perprelay.L1Event) (bool, error) {
	h := g.watched[epoch{ev.VaultID, ev.Epoch}]
	if h == nil {
		_, err := g.tower.ObserveL1Event(ev)
		return false, err
	}
	n := uint64(len(h.events))
	if ev.Hop < n {
		prev := h.events[ev.Hop]
		if prev == ev {
			return false, nil
		}
		// A reorg can replace a winning exit with a stale one. Keep the
		// accepted history intact and block publication, but let the
		// daemon challenge a lower, well-formed replacement at this hop.
		init := ev.Hop == 0 && (ev.Kind == perprelay.InitiateExit || ev.Kind == perprelay.InitiateLiquidation)
		challenge := ev.Hop > 0 && ev.Kind == perprelay.ChallengeHigherState && ev.StateSeq > h.events[ev.Hop-1].StateSeq
		return ev.StateSeq < prev.StateSeq && (init || challenge), perprelay.ErrEvent
	}
	if n == 0 {
		if ev.Hop != 0 {
			return false, perprelay.ErrEvent
		}
	} else if prev := h.events[n-1]; !perpmaker.NextSequence(prev.Hop, ev.Hop) || ev.StateSeq <= prev.StateSeq {
		return false, perprelay.ErrEvent
	}
	if _, err := g.tower.ObserveL1Event(ev); err != nil {
		return false, err
	}
	h.events = append(h.events, ev)
	return true, nil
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
		err = errors.Join(err, g.watch(k))
	}
	var checkpoints []perprelay.Checkpoint
	for _, c := range v.Checkpoints {
		if forward, e := g.checkpointLocked(c); e != nil {
			err = errors.Join(err, e)
		} else if forward {
			checkpoints = append(checkpoints, c)
		}
	}
	v.Checkpoints = checkpoints
	if best, ok := g.tower.Latest(g.local.VaultID, g.local.Epoch); ok && g.hold != "" {
		h := g.watched[epoch{g.local.VaultID, g.local.Epoch}]
		for g.contiguous < best.StateSeq {
			if _, ok := h.digests[g.contiguous+1]; !ok {
				err = errors.Join(err, perprelay.ErrStaleSeq)
				break
			}
			g.contiguous++
		}
	}
	var events []perprelay.L1Event
	for _, ev := range v.Events {
		forward, e := g.eventLocked(ev)
		if e != nil {
			err = errors.Join(err, e)
		}
		if forward {
			events = append(events, ev)
		}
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
	if len(g.watched[epoch{id, k}].events) != 0 {
		return perpmakerd.ErrContested
	}
	if best, ok := g.tower.Latest(id, k); ok && best.StateDigest != g.start.StateDigest {
		return perprelay.ErrStaleSeq
	}
	return nil
}
