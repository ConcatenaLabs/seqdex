package perpmakerd

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func writeJSON(t *testing.T, v interface{}) string {
	t.Helper()
	b, err := json.Marshal(v)
	must(t, err)
	path := filepath.Join(t.TempDir(), "snapshot.json")
	must(t, os.WriteFile(path, b, 0600))
	return path
}

func keyFile(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key")
	must(t, os.WriteFile(path, []byte(contents), 0600))
	return path
}

func fixture(t *testing.T) (Config, View, signer) {
	t.Helper()
	trader, err := loadSigner(keyFile(t, strings.Repeat("31", 32)))
	must(t, err)
	c := Config{
		RelayURL: "http://127.0.0.1:9955", Genesis: strings.Repeat("ab", 32), SignerKeyPath: keyFile(t, strings.Repeat("63", 32)+"\n"),
		SettleAsset: strings.Repeat("12", 32), SettleScale: 100, ReserveAtoms: 50_000_000_000, LiqBondAtoms: 5_000_000_000,
		Collateral: perprelay.CollateralUSDC, FeeBPS: 2, SizeAtoms: 10_000, HalfSpreadBPS: 10,
		Hedge:  HedgeConfig{FullSkewQty: 10_000, MaxSkewBPS: 5, Threshold: 1000, MaxRebalanceStep: 1000},
		TickMS: 60_000, TimeoutMS: 2000, TTLSeconds: 120,
	}
	c.Vault = &VaultConfig{ID: strings.Repeat("cd", 32), Epoch: 3, TraderKey: hex.EncodeToString(trader.public[:]),
		State: perpmath.VaultState{Reserve: c.ReserveAtoms, Trader: 10_000_000_000, Time: uint32(now())}}
	v := View{Genesis: c.Genesis, ExpiresAt: now() + 600, Feeds: map[int]perpmath.Feed{}}
	for id := 0; id < perpmath.MarketCount; id++ {
		v.Feeds[id] = perpmath.Feed{Mark: 100 * perpmath.USD, TWAP: 100 * perpmath.USD, Funding: big.NewInt(0), Open: id != 9}
	}
	return c, v, trader
}

func TestConfig(t *testing.T) {
	c, v, _ := fixture(t)
	c.OracleFile = writeJSON(t, v)
	got, err := LoadConfig(writeJSON(t, c))
	must(t, err)
	if got.Genesis != c.Genesis || got.Hedge != c.Hedge || got.Vault.State.Reserve != c.ReserveAtoms {
		t.Fatal("config round trip")
	}
	c.TickMS = 86_400_000
	if c.challengeInterval() != 5*time.Second {
		t.Fatal("slow publication delayed challenge polling")
	}
	c.TickMS = 60_000
	for name, change := range map[string]func(*Config){
		"scheme":      func(c *Config) { c.RelayURL = "file:///tmp" },
		"port":        func(c *Config) { c.RelayURL = "https://localhost:65536" },
		"credentials": func(c *Config) { c.RelayURL = "https://user@localhost" },
		"query":       func(c *Config) { c.RelayURL = "https://localhost/?x" },
		"genesis":     func(c *Config) { c.Genesis = strings.Repeat("0", 64) },
		"asset":       func(c *Config) { c.SettleAsset = "0f" },
		"key":         func(c *Config) { c.SignerKeyPath = "" },
		"fee":         func(c *Config) { c.FeeBPS = 1 },
		"bond":        func(c *Config) { c.LiqBondAtoms = 1 },
		"collateral":  func(c *Config) { c.Collateral = 16 },
		"reserve":     func(c *Config) { c.ReserveAtoms = perpmath.MaxMoney + 1 },
		"scale":       func(c *Config) { c.SettleScale = 2 },
		"size":        func(c *Config) { c.SizeAtoms = -1 },
		"skew":        func(c *Config) { c.Hedge.MaxSkewBPS = 9999 },
		"threshold":   func(c *Config) { c.Hedge.Threshold = -1 },
		"step":        func(c *Config) { c.Hedge.MaxRebalanceStep = 0 },
		"spread":      func(c *Config) { c.HalfSpreadBPS = -1 },
		"qty":         func(c *Config) { c.Hedge.FullSkewQty = 0 },
		"tick":        func(c *Config) { c.TickMS = 0 },
		"overlap":     func(c *Config) { c.TTLSeconds = 121 },
		"timeout":     func(c *Config) { c.TimeoutMS = -1 },
		"ttl":         func(c *Config) { c.TTLSeconds = relaymesh.DefaultMaxTTL + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := c
			change(&changed)
			if _, err := LoadConfig(writeJSON(t, changed)); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
	b, err := json.Marshal(c)
	must(t, err)
	for _, suffix := range []string{`,"other":0}`, `,"FEE_BPS":3}`, `}{}`} {
		if _, err := LoadConfig(keyFile(t, string(b[:len(b)-1])+suffix)); err == nil {
			t.Fatal("ambiguous JSON accepted")
		}
	}
}

func TestKeyHandling(t *testing.T) {
	c, _, _ := fixture(t)
	must(t, os.Chmod(c.SignerKeyPath, 0640))
	if err := c.Validate(); err == nil {
		t.Fatal("group readable key")
	}
	must(t, os.Chmod(c.SignerKeyPath, 0400))
	s, err := loadSigner(c.SignerKeyPath)
	must(t, err)
	link := filepath.Join(t.TempDir(), "link")
	must(t, os.Symlink(c.SignerKeyPath, link))
	if _, err = loadSigner(link); err == nil {
		t.Fatal("symlink accepted")
	}
	for _, bad := range []string{strings.Repeat("z", 64), strings.Repeat("ff", 32), strings.Repeat("00", 32), strings.Repeat("ab", 31)} {
		_, err := loadSigner(keyFile(t, bad))
		if err == nil || strings.Contains(err.Error(), bad) {
			t.Fatal("invalid key handling")
		}
	}
	var wg sync.WaitGroup
	for j := 0; j < 12; j++ {
		wg.Add(1)
		go func(n byte) {
			defer wg.Done()
			msg := [32]byte{n}
			sig, err := s.sign(msg)
			if err != nil || !verify(s.public, msg, sig) {
				t.Error("signature failed")
			}
		}(byte(j))
	}
	wg.Wait()
}

func TestFileFeed(t *testing.T) {
	c, v, _ := fixture(t)
	c.OracleFile = writeJSON(t, v)
	d, err := New(c, Options{})
	must(t, err)
	_, _, err = d.oracle(context.Background())
	must(t, err)
	for _, feeds := range []string{`{"01":{}}`, `{"1":{},"01":{}}`} {
		path := keyFile(t, `{"feeds":`+feeds+"}")
		if _, err := FileFeed(path).Snapshot(context.Background()); err == nil {
			t.Fatal("accepted non-canonical market key")
		}
	}
	for j, want := range []error{relaymesh.ErrWrongGenesis, perprelay.ErrExpired, perprelay.ErrFeed, perprelay.ErrFeed, perprelay.ErrTTL} {
		_, invalid, _ := fixture(t)
		switch j {
		case 0:
			invalid.Genesis = strings.Repeat("ba", 32)
		case 1:
			invalid.ExpiresAt = now()
		case 2:
			delete(invalid.Feeds, 0)
		case 3:
			invalid.Feeds[0] = perpmath.Feed{Mark: 1, TWAP: 1}
		case 4:
			invalid.ExpiresAt = ^uint64(0)
		}
		b, err := json.Marshal(invalid)
		must(t, err)
		must(t, os.WriteFile(c.OracleFile, b, 0600))
		if err = d.Tick(context.Background()); !errors.Is(err, want) {
			t.Fatal(fmt.Errorf("case %d: %w", j, err))
		}
	}
}
