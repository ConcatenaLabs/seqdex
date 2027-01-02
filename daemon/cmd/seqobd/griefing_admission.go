package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/api"
)

// enableLiftPolicy turns on lift admission if SEQOB_LIFT_POLICY names a JSON
// api.LiftPolicy. Its checks read the "admission" part of the relay view, so the
// relay does not start with a policy and no SEQOB_RELAY_VIEW.
func enableLiftPolicy(srv *api.Server, path, viewPath string, logger *log.Logger) error {
	if path == "" {
		return nil
	}
	if viewPath == "" {
		return errors.New("SEQOB_LIFT_POLICY needs SEQOB_RELAY_VIEW")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var policy api.LiftPolicy
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&policy); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("unexpected data after the policy")
	}
	if err := srv.SetLiftPolicy(policy); err != nil {
		return err
	}
	logger.Printf("lift admission enabled for offers paid in on-chain bitcoin")
	return nil
}
