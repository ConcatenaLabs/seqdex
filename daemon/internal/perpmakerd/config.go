// Package perpmakerd runs a testnet clearing maker and challenge reporter.
package perpmakerd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmaker"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

// IDs are lowercase hex in relay byte order. SettleScale is the number of
// USD e8 units per settlement atom. Hedge quantities are in base atoms.
type Config struct {
	RelayURL      string               `json:"relay_url"`
	Genesis       string               `json:"genesis"`
	SignerKeyPath string               `json:"signer_key_path"`
	OracleFile    string               `json:"oracle_file"`
	ChainFile     string               `json:"chain_file,omitempty"`
	SettleAsset   string               `json:"settle_asset"`
	SettleScale   int64                `json:"settle_scale"`
	ReserveAtoms  uint64               `json:"reserve_atoms"`
	LiqBondAtoms  uint64               `json:"liq_bond_atoms"`
	Collateral    perprelay.Collateral `json:"collateral"`
	FeeBPS        uint16               `json:"fee_bps"`
	SizeAtoms     int64                `json:"size_atoms"`
	HalfSpreadBPS int64                `json:"half_spread_bps"`
	Hedge         HedgeConfig          `json:"hedge"`
	TickMS        int64                `json:"tick_ms"`
	TimeoutMS     int64                `json:"timeout_ms"`
	TTLSeconds    uint64               `json:"ttl_seconds"`
	Once          bool                 `json:"once,omitempty"`
	Vault         *VaultConfig         `json:"vault,omitempty"`
}

type HedgeConfig struct {
	FullSkewQty      int64 `json:"full_skew_qty"`
	MaxSkewBPS       int64 `json:"max_skew_bps"`
	Threshold        int64 `json:"threshold"`
	MaxRebalanceStep int64 `json:"max_rebalance_step"`
}

// VaultConfig binds fills to one operator-verified funded vault. Restoring
// a nonzero sequence also requires both signatures on the latest state.
type VaultConfig struct {
	ID        string              `json:"id"`
	Epoch     uint64              `json:"epoch"`
	TraderKey string              `json:"trader_key"`
	State     perpmath.VaultState `json:"state"`
	SigT      [64]byte            `json:"sig_t"`
	SigL      [64]byte            `json:"sig_l"`
}

// ReadConfig decodes the file before command line overrides. New validates
// the effective configuration.
func ReadConfig(path string) (Config, error) {
	var c Config
	if err := readJSON(path, &c); err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	return c, nil
}

func LoadConfig(path string) (Config, error) {
	c, err := ReadConfig(path)
	if err != nil {
		return Config{}, err
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func readJSON(path string, dst interface{}) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	const limit = 1 << 20
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return errors.New("expected a regular JSON file up to 1 MiB")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) > limit || !json.Valid(b) {
		return errors.New("invalid or oversized JSON file")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := checkKeys(dec, false); err != nil {
		return err
	}
	dec = json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errors.New("unknown field or invalid JSON value")
	}
	return nil
}

// Check each object before decoding. Duplicate fields otherwise silently
// override configuration, including when their capitalization differs.
func checkKeys(d *json.Decoder, markets bool) error {
	tok, err := d.Token()
	if err != nil {
		return err
	}
	if tok != json.Delim('{') && tok != json.Delim('[') {
		return nil
	}
	seen := make(map[string]bool)
	for d.More() {
		var feeds bool
		if tok == json.Delim('{') {
			k, err := d.Token()
			if err != nil {
				return err
			}
			key := strings.ToLower(k.(string))
			feeds = key == "feeds"
			if markets {
				if n, err := strconv.Atoi(key); err != nil || n < 0 || strconv.Itoa(n) != key {
					return errors.New("non-canonical market ID")
				}
			}
			if seen[key] {
				return errors.New("duplicate JSON field")
			}
			seen[key] = true
		}
		if err := checkKeys(d, feeds); err != nil {
			return err
		}
	}
	_, err = d.Token()
	return err
}

func validURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || strings.ContainsAny(raw, "?#") || strings.HasSuffix(u.Host, ":") ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") {
		return false
	}
	if port := u.Port(); port != "" {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 {
			return false
		}
	}
	return true
}

func parseID(s string) ([32]byte, error) {
	id, err := relaymesh.ParseGenesis(s)
	if err != nil || id == [32]byte{} {
		return [32]byte{}, errors.New("expected a nonzero 32-byte lowercase hex ID")
	}
	return id, nil
}

func (c Config) timeout() time.Duration  { return time.Duration(c.TimeoutMS) * time.Millisecond }
func (c Config) interval() time.Duration { return time.Duration(c.TickMS) * time.Millisecond }

func (c Config) challengeInterval() time.Duration {
	const limit = 5 * time.Second
	if c.interval() < limit {
		return c.interval()
	}
	return limit
}

func (c Config) Validate() error {
	if err := c.validateParams(); err != nil {
		return err
	}
	s, err := loadSigner(c.SignerKeyPath)
	if err != nil {
		return err
	}
	_, _, _, err = c.vault(s.public)
	return err
}

func (c Config) validateParams() error {
	if !validURL(c.RelayURL) {
		return errors.New("invalid relay_url")
	}
	if _, err := parseID(c.Genesis); err != nil {
		return fmt.Errorf("genesis: %w", err)
	}
	if _, err := parseID(c.SettleAsset); err != nil {
		return fmt.Errorf("settle_asset: %w", err)
	}
	if c.TickMS <= 0 || c.TickMS > 86_400_000 || c.TimeoutMS <= 0 || c.TimeoutMS > 300_000 ||
		c.TTLSeconds == 0 || c.TTLSeconds > relaymesh.DefaultMaxTTL {
		return errors.New("invalid tick_ms, timeout_ms or ttl_seconds")
	}
	// Limit overlapping reservations to two regularly spaced batches.
	if c.TTLSeconds*1000 > 2*uint64(c.TickMS) {
		return errors.New("ttl_seconds must not exceed two publication intervals")
	}
	if c.SettleScale != 1 && c.SettleScale != 100 {
		return errors.New("invalid settle_scale")
	}
	if c.ReserveAtoms == 0 || c.ReserveAtoms > perprelay.MaxReserveAtoms {
		return perprelay.ErrCapacity
	}
	if c.LiqBondAtoms < uint64(100*perpmath.USD/c.SettleScale) || c.LiqBondAtoms > perprelay.MaxLiqBondAtoms {
		return perprelay.ErrLiqBond
	}
	if c.FeeBPS < perprelay.MinFeeBPS || c.FeeBPS > 10000 {
		return perprelay.ErrFee
	}
	const all = perprelay.CollateralUSDC | perprelay.CollateralUSDT | perprelay.CollateralSEQ | perprelay.CollateralL1BTC
	if c.Collateral == 0 || c.Collateral & ^all != 0 {
		return perprelay.ErrCollateral
	}
	if c.SizeAtoms <= 0 || c.SizeAtoms > perpmath.MaxQuantity {
		return perprelay.ErrSize
	}
	h := c.Hedge
	if h.FullSkewQty <= 0 || h.FullSkewQty > perpmath.MaxQuantity ||
		h.MaxSkewBPS <= 0 || h.MaxSkewBPS >= 10000 ||
		h.Threshold < 0 || h.Threshold > perpmath.MaxQuantity ||
		h.MaxRebalanceStep <= 0 || h.MaxRebalanceStep > perpmath.MaxQuantity ||
		c.HalfSpreadBPS <= 0 || c.HalfSpreadBPS >= 10000-h.MaxSkewBPS {
		return errors.New("invalid hedge or half_spread_bps")
	}
	return nil
}

func (c Config) engineConfig(genesis, maker [32]byte) perpmaker.Config {
	cfg := perpmaker.Config{
		Genesis: genesis, Maker: maker, BudgetUSD: int64(c.ReserveAtoms) * c.SettleScale,
		MaxQuoteTTL: c.TTLSeconds, FillTTL: c.TTLSeconds,
	}
	for id := range cfg.Hedge {
		cfg.Hedge[id] = perpmaker.HedgeParams{
			FullSkewQty: c.Hedge.FullSkewQty, MaxSkewBps: c.Hedge.MaxSkewBPS,
			Threshold: c.Hedge.Threshold, MaxRebalanceStep: c.Hedge.MaxRebalanceStep,
		}
	}
	return cfg
}
