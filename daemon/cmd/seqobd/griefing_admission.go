package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"reflect"
	"strings"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/api"
)

// enableLiftPolicy turns on lift admission if SEQOB_LIFT_POLICY names a JSON
// api.LiftPolicy. Its checks read the "admission" part of the relay view, so the
// relay does not start with a policy and no SEQOB_RELAY_VIEW. Every field must be
// written out, zeros included. state_path names the file that keeps open exposure
// and the token epoch. The relay creates it, and it must survive restarts.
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
	if name := missingField(data, reflect.TypeOf(policy), ""); name != "" {
		return fmt.Errorf("the policy does not set %s", name)
	}
	if policy.StatePath == "" {
		return errors.New("the policy has an empty state_path")
	}
	if _, err := os.Stat(policy.StatePath); errors.Is(err, os.ErrNotExist) {
		logger.Printf("lift state %s does not exist: starting with no open exposure and a new token epoch", policy.StatePath)
	}
	if err := srv.SetLiftPolicy(policy); err != nil {
		return err
	}
	logger.Printf("lift admission enabled for offers paid in on-chain bitcoin")
	return nil
}

// missingField returns the first field of the struct type typ that the JSON object
// data omits or sets to null, or "". Decoding alone would leave it zero.
func missingField(data []byte, typ reflect.Type, prefix string) string {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		return prefix + "an object"
	}
	for _, field := range reflect.VisibleFields(typ) {
		name := strings.Split(field.Tag.Get("json"), ",")[0]
		if name == "" {
			name = field.Name
		}
		var value json.RawMessage
		for key, v := range object {
			if strings.EqualFold(key, name) { // as encoding/json matches it
				value = v
			}
		}
		if value == nil || string(value) == "null" {
			return prefix + name
		}
		if field.Type.Kind() == reflect.Struct {
			if missing := missingField(value, field.Type, prefix+name+"."); missing != "" {
				return missing
			}
		}
	}
	return ""
}
