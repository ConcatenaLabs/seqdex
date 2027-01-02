package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/aejkcs50/seqdex/daemon/internal/perpmakerd"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmaker"
)

// A one-shot command cannot keep an in-memory hold between lock and
// completion. Bind the input state to one signed pair before transmission.
// Retain the admission snapshot to verify a late completion after restart.
type signedHold struct {
	Pair [32]byte
	At   uint64
	View perpmakerd.View
}

func holdPath(c perpmakerd.Config) string {
	v := c.Vault
	return fmt.Sprintf("%s.%s.%d.%d.cross", c.ChainFile, v.ID, v.Epoch, v.State.Seq)
}

func heldPair(path string, req perpmakerd.CrossRequest) (signedHold, error) {
	req.CompletedA = nil
	b, err := json.Marshal(req)
	if err != nil {
		return signedHold{}, err
	}
	id := sha256.Sum256(b)
	var h signedHold
	if err := readRequest(path, &h); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return signedHold{Pair: id}, nil
		}
		return signedHold{}, err
	}
	if h.At == 0 || h.Pair != id {
		return signedHold{}, perpmaker.ErrBusy
	}
	return h, nil
}

// Exclusive creation serializes competing submissions. A partial write
// fails closed. A verified successor uses a different path.
func (h signedHold) save(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return perpmaker.ErrBusy
	}
	if err != nil {
		return err
	}
	if err = json.NewEncoder(f).Encode(h); err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}
