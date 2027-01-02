package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/api"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offerstore"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/session"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/validator"
)

const testLiftPolicy = `{
	"curve": {"BaseBPS": 10, "PremiumBPS": 90, "AggregateBPS": 3000, "PerSwapBPS": 500, "SurgeBPS": 1500, "ReserveBPS": 1000},
	"tokens": {"Scheme": "blind RSA", "EpochSeconds": 86400, "WindowSeconds": 3600, "TTLSeconds": 7200,
		"IssuePerEpoch": 1000, "IssuePerWindow": 100, "RedeemPerEpoch": 1000, "RedeemPerWindow": 100},
	"tier_sats": [1000000, 10000000],
	"inventory_max_age": 60,
	"state_path": "STATE"
}`

func TestEnableLiftPolicy(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	dir := t.TempDir()
	write := func(name, data string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	newServer := func() *api.Server {
		return api.New(offerstore.New(nil), validator.New(validator.DefaultConfig(), nil), session.NewRouter(session.Options{}), logger)
	}
	status := func(srv *api.Server) int {
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/inventory", nil))
		return w.Code
	}
	statePath := filepath.Join(dir, "lift-state.json")
	policyJSON := strings.Replace(testLiftPolicy, "STATE", statePath, 1)
	policy := write("policy.json", policyJSON)
	view, err := json.Marshal(api.RelayView{
		Genesis: strings.Repeat("05", 32), ExpiresAt: uint64(time.Now().Add(time.Hour).Unix()), Height: 100,
		Admission: &api.AdmissionView{SequentiaHeight: 1000},
	})
	if err != nil {
		t.Fatal(err)
	}
	viewPath := write("view.json", string(view))

	off := newServer()
	if err := enableLiftPolicy(off, "", viewPath, logger); err != nil {
		t.Fatal(err)
	}
	if code := status(off); code != http.StatusNotFound {
		t.Fatalf("unconfigured relay got %d, want 404", code)
	}

	on := newServer()
	if err := enableLiftPolicy(on, policy, viewPath, logger); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	defer close(stop)
	if err := followRelayView(on, viewPath, stop, logger); err != nil {
		t.Fatal(err)
	}
	if code := status(on); code != http.StatusOK {
		t.Fatalf("configured relay got %d, want 200", code)
	}

	if info, err := os.Stat(statePath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v %v", info, err)
	}
	if err := enableLiftPolicy(newServer(), policy, viewPath, logger); err != nil {
		t.Fatalf("restart: %v", err)
	}

	// The first view must have the admission data.
	var bare api.RelayView
	if err := json.Unmarshal(view, &bare); err != nil {
		t.Fatal(err)
	}
	bare.Admission = nil
	data, err := json.Marshal(bare)
	if err != nil {
		t.Fatal(err)
	}
	srv, barePath := newServer(), write("bare.json", string(data))
	if err := enableLiftPolicy(srv, policy, barePath, logger); err != nil {
		t.Fatal(err)
	}
	if err := followRelayView(srv, barePath, stop, logger); err == nil {
		t.Fatal("started on a view without admission data")
	}

	for name, args := range map[string][2]string{
		"no view":       {policy, ""},
		"missing file":  {filepath.Join(dir, "none"), viewPath},
		"unknown field": {write("unknown.json", `{"curves": {}}`), viewPath},
		"trailing data": {write("trailing.json", policyJSON+"{}"), viewPath},
		"empty policy":  {write("empty.json", "{}"), viewPath},
	} {
		if err := enableLiftPolicy(newServer(), args[0], args[1], logger); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestLiftPolicyRequiresEveryField(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	dir := t.TempDir()
	// edit applies change to the object at path in the valid policy.
	edit := func(t *testing.T, path []string, change func(map[string]any, string)) string {
		t.Helper()
		var policy map[string]any
		if err := json.Unmarshal([]byte(testLiftPolicy), &policy); err != nil {
			t.Fatal(err)
		}
		policy["state_path"] = filepath.Join(dir, "state.json")
		object := policy
		for _, name := range path[:len(path)-1] {
			object = object[name].(map[string]any)
		}
		change(object, path[len(path)-1])
		data, err := json.Marshal(policy)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(t.TempDir(), "policy.json")
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	enable := func(file string) error {
		srv := api.New(offerstore.New(nil), validator.New(validator.DefaultConfig(), nil), session.NewRouter(session.Options{}), logger)
		return enableLiftPolicy(srv, file, "view.json", logger)
	}
	required := [][]string{{"curve"}, {"tokens"}, {"tier_sats"}, {"inventory_max_age"}, {"state_path"}}
	for _, name := range []string{"BaseBPS", "PremiumBPS", "AggregateBPS", "PerSwapBPS", "SurgeBPS", "ReserveBPS"} {
		required = append(required, []string{"curve", name})
	}
	for _, name := range []string{"Scheme", "EpochSeconds", "WindowSeconds", "TTLSeconds",
		"IssuePerEpoch", "IssuePerWindow", "RedeemPerEpoch", "RedeemPerWindow"} {
		required = append(required, []string{"tokens", name})
	}
	for _, path := range required {
		name := strings.Join(path, ".")
		t.Run(name, func(t *testing.T) {
			omitted := edit(t, path, func(o map[string]any, k string) { delete(o, k) })
			null := edit(t, path, func(o map[string]any, k string) { o[k] = nil })
			for _, file := range []string{omitted, null} {
				if err := enable(file); err == nil || !strings.Contains(err.Error(), "does not set "+name) {
					t.Errorf("got %v", err)
				}
			}
		})
	}
	zero := func(o map[string]any, k string) { o[k] = 0 }
	for _, name := range []string{"BaseBPS", "PremiumBPS", "SurgeBPS", "ReserveBPS"} {
		if err := enable(edit(t, []string{"curve", name}, zero)); err != nil {
			t.Errorf("explicit zero %s: %v", name, err)
		}
	}
	for _, path := range [][]string{{"curve", "AggregateBPS"}, {"curve", "PerSwapBPS"}, {"tokens", "IssuePerEpoch"}, {"inventory_max_age"}} {
		if err := enable(edit(t, path, zero)); err == nil {
			t.Errorf("explicit zero %v was accepted", path)
		}
	}
	if err := enable(edit(t, []string{"state_path"}, func(o map[string]any, k string) { o[k] = "" })); err == nil {
		t.Error("empty state_path was accepted")
	}
}
