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
	"inventory_max_age": 60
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
	policy := write("policy.json", testLiftPolicy)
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

	for name, args := range map[string][2]string{
		"no view":       {policy, ""},
		"missing file":  {filepath.Join(dir, "none"), viewPath},
		"unknown field": {write("unknown.json", `{"curves": {}}`), viewPath},
		"trailing data": {write("trailing.json", testLiftPolicy+"{}"), viewPath},
		"empty policy":  {write("empty.json", "{}"), viewPath},
	} {
		if err := enableLiftPolicy(newServer(), args[0], args[1], logger); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
