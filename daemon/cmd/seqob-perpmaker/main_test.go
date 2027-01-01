package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/perpmakerd"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
)

func testConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	genesis := strings.Repeat("12", 32)
	v := perpmakerd.View{Genesis: genesis, ExpiresAt: uint64(time.Now().Unix()) + 600, Feeds: map[int]perpmath.Feed{}}
	for id := 0; id < perpmath.MarketCount; id++ {
		v.Feeds[id] = perpmath.Feed{Mark: perpmath.USD, TWAP: perpmath.USD, Funding: big.NewInt(0), Open: true}
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	cfg := map[string]interface{}{
		"genesis": genesis, "oracle_file": write("feed.json", b),
		"signer_key_path": write("key", []byte(strings.Repeat("45", 32))),
		"settle_asset":    strings.Repeat("34", 32), "settle_scale": 100, "fee_bps": 2, "collateral": 1,
		"reserve_atoms": 1_000_000_000, "liq_bond_atoms": 100_000_000,
		"size_atoms": 10, "half_spread_bps": 10, "tick_ms": 60000, "timeout_ms": 2000, "ttl_seconds": 90,
		"hedge": map[string]int{"full_skew_qty": 100, "max_skew_bps": 5, "threshold": 10, "max_rebalance_step": 10},
	}
	b, err = json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return write("config.json", b)
}

func TestOnce(t *testing.T) {
	var posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	path := testConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var logs bytes.Buffer
	args := []string{"--config", path, "--once", "--relay-url", srv.URL, "--log-level", "debug"}
	if err := run(ctx, args, &logs); err != nil {
		t.Fatal(err)
	}
	if posts.Load() != 51 || !strings.Contains(logs.String(), "published") || strings.Contains(logs.String(), strings.Repeat("45", 32)) {
		t.Fatal("unexpected posts or logs")
	}
	for _, invalid := range [][]string{nil, {"--config", path, "--once", "--relay-url", "ws://localhost"}, {"--log-level", "verbose", "--config", path}, {"--config", path, "unexpected"}} {
		if err := run(ctx, invalid, io.Discard); err == nil {
			t.Fatal("invalid flags accepted")
		}
	}
}

func TestCancelInFlight(t *testing.T) {
	for _, once := range []bool{false, true} {
		t.Run(fmt.Sprintf("once=%t", once), func(t *testing.T) {
			testCancelInFlight(t, once)
		})
	}
}

func testCancelInFlight(t *testing.T, once bool) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		cancel()
		<-r.Context().Done()
	}))
	defer srv.Close()
	path := testConfig(t)
	done := make(chan error, 1)
	args := []string{"--config", path, "--relay-url", srv.URL}
	if once {
		args = append(args, "--once")
	}
	go func() { done <- run(ctx, args, io.Discard) }()
	select {
	case err := <-done:
		if ctx.Err() == nil || (once && !errors.Is(err, context.Canceled)) || (!once && err != nil) {
			t.Fatalf("shutdown: %v", err)
		}
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatal("shutdown timed out")
	}
}

func TestFundedVaultRequiresChainFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"vault":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), []string{"--config", path, "--once"}, io.Discard); err == nil || !strings.Contains(err.Error(), "chain_file") {
		t.Fatalf("missing watchtower warning: %v", err)
	}
}
