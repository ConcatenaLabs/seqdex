package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/aejkcs50/seqdex/daemon/internal/perpmakerd"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmaker"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
)

// Retain admission inputs without copying paths or relay settings. Recovery
// still requires the configured vault state, domain and signing identities.
type admissionPolicy struct {
	SettleScale                int64
	ReserveAtoms, LiqBondAtoms uint64
	FeeBPS                     uint16
	SizeAtoms, HalfSpreadBPS   int64
	Hedge                      perpmakerd.HedgeConfig
	TTLSeconds                 uint64
	TickMS                     int64
}

func policyFor(c perpmakerd.Config) admissionPolicy {
	return admissionPolicy{
		SettleScale: c.SettleScale, ReserveAtoms: c.ReserveAtoms, LiqBondAtoms: c.LiqBondAtoms,
		FeeBPS: c.FeeBPS, SizeAtoms: c.SizeAtoms, HalfSpreadBPS: c.HalfSpreadBPS,
		Hedge: c.Hedge, TTLSeconds: c.TTLSeconds, TickMS: c.TickMS,
	}
}

func (p admissionPolicy) apply(c *perpmakerd.Config) {
	c.SettleScale, c.ReserveAtoms, c.LiqBondAtoms = p.SettleScale, p.ReserveAtoms, p.LiqBondAtoms
	c.FeeBPS, c.SizeAtoms, c.HalfSpreadBPS = p.FeeBPS, p.SizeAtoms, p.HalfSpreadBPS
	c.Hedge, c.TTLSeconds, c.TickMS = p.Hedge, p.TTLSeconds, p.TickMS
}

type signedHold struct {
	Pair, Successor [32]byte
	At              uint64
	View            perpmakerd.View
	Policy          admissionPolicy
}

func holdPath(c perpmakerd.Config) string {
	return holdPathAt(c, c.Vault.State.Seq)
}

func holdPathAt(c perpmakerd.Config, seq uint64) string {
	v := c.Vault
	return fmt.Sprintf("%s.%s.%d.%d.cross", c.ChainFile, v.ID, v.Epoch, seq)
}

// At N+1 the restored co-signed state must be the one pinned at N.
// A verified state at N+2 or later supersedes either possible successor.
func checkRestore(previous string, digest [32]byte) error {
	if previous == "" {
		return nil
	}
	var h signedHold
	if err := readRequest(previous, &h); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if h.At == 0 || h.Successor != digest {
		return perprelay.ErrCheckpoint
	}
	return nil
}

func heldPair(path string, req perpmakerd.CrossRequest, localA bool) (signedHold, error) {
	req.CompletedA = nil
	// A commits to both legs' terms before B is available. Verify B on
	// every submission against those terms and the same adaptor point.
	if localA {
		req.AdaptorB = nil
	}
	for _, leg := range []*perprelay.Leg{&req.Terms.A, &req.Terms.B} {
		if len(leg.Vault.Aux) == 0 {
			leg.Vault.Aux = nil
		}
		for _, state := range []*perpmath.VaultState{&leg.Prev, &leg.Next} {
			if len(state.Positions) == 0 {
				state.Positions = nil
			}
			if len(state.Aux) == 0 {
				state.Aux = nil
			}
		}
	}
	b, err := json.Marshal(req)
	if err != nil {
		return signedHold{}, err
	}
	id := sha256.Sum256(b)
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return signedHold{Pair: id}, nil
	}
	if err != nil {
		return signedHold{}, err
	}
	var h signedHold
	if err := decodeRequest(f, &h); err != nil {
		f.Close()
		return signedHold{}, err
	}
	if h.At == 0 || h.Pair != id {
		f.Close()
		return signedHold{}, perpmaker.ErrBusy
	}
	// The first writer may have stopped after encoding the hold but
	// before syncing it. Sync the file we just verified on every retry.
	return h, syncAndCloseHold(f)
}

// Exclusive creation serializes competing submissions. A partial write
// fails closed. Keep the file even when a later operation fails.
func (h signedHold) save(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return perpmaker.ErrBusy
	}
	if err != nil {
		return err
	}
	if err := json.NewEncoder(f).Encode(h); err != nil {
		return errors.Join(err, f.Close())
	}
	return syncAndCloseHold(f)
}

func syncAndCloseHold(f *os.File) error {
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(f.Name()))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
