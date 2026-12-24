package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

type quoteTestEnv struct {
	assetHex    string
	potAssetHex string
	aid         string
	enclaveKey  *btcec.PrivateKey
	makerKey    *btcec.PrivateKey
	policyKey   *btcec.PrivateKey
	enclaveSPK  []byte
	policyURL   string

	mu            sync.Mutex
	feeRateListed bool
	enclaveAtoms  uint64
	walletAtoms   uint64
	lockCalls     int
}

func newQuoteTestEnv(t *testing.T) (*quoteTestEnv, *restricted.Party) {
	t.Helper()
	enclaveKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	makerKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	policyKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	encTree, err := covenant.EnclaveTree(restricted.XOnly(enclaveKey), restricted.XOnly(policyKey), nil)
	if err != nil {
		t.Fatal(err)
	}
	e := &quoteTestEnv{
		assetHex:      strings.Repeat("aa", 32),
		potAssetHex:   strings.Repeat("bb", 32),
		aid:           "maker-aid",
		enclaveKey:    enclaveKey,
		makerKey:      makerKey,
		policyKey:     policyKey,
		enclaveSPK:    encTree.ScriptPubKey,
		feeRateListed: true,
	}

	policySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/assets/"+e.assetHex:
			px := restricted.XOnly(e.policyKey)
			_ = json.NewEncoder(w).Encode(restricted.Asset{
				ID:        e.assetHex,
				Ticker:    "RST",
				Precision: 8,
				PolicyPub: hex.EncodeToString(px[:]),
			})
		case r.URL.Path == "/v1/users/"+e.aid+"/address":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"script_pubkey": hex.EncodeToString(e.enclaveSPK),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(policySrv.Close)
	e.policyURL = policySrv.URL

	rpcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     interface{}       `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeRes := func(res interface{}) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "result": res})
		}

		e.mu.Lock()
		defer e.mu.Unlock()
		switch req.Method {
		case "getfeeexchangerates":
			rates := map[string]int64{}
			if e.feeRateListed {
				rates[e.potAssetHex] = 100_000_000
			}
			writeRes(rates)
		case "dumpassetlabels":
			writeRes(map[string]string{})
		case "scantxoutset":
			var unspents []map[string]interface{}
			if e.enclaveAtoms > 0 {
				unspents = append(unspents, map[string]interface{}{
					"txid":   strings.Repeat("11", 32),
					"vout":   0,
					"asset":  e.assetHex,
					"amount": json.Number(fmt.Sprintf("%.8f", float64(e.enclaveAtoms)/1e8)),
				})
			}
			writeRes(map[string]interface{}{"success": true, "unspents": unspents})
		case "gettxout":
			if e.enclaveAtoms > 0 {
				writeRes(map[string]interface{}{
					"value":        json.Number(fmt.Sprintf("%.8f", float64(e.enclaveAtoms)/1e8)),
					"asset":        e.assetHex,
					"scriptPubKey": map[string]string{"hex": hex.EncodeToString(e.enclaveSPK)},
				})
				return
			}
			writeRes(nil)
		case "listunspent":
			var unspents []map[string]interface{}
			if e.walletAtoms > 0 {
				unspents = append(unspents, map[string]interface{}{
					"txid":          strings.Repeat("22", 32),
					"vout":          0,
					"asset":         e.potAssetHex,
					"amount":        json.Number(fmt.Sprintf("%.8f", float64(e.walletAtoms)/1e8)),
					"scriptPubKey":  "0014" + strings.Repeat("33", 20),
					"spendable":     true,
					"amountblinder": strings.Repeat("00", 32),
				})
			}
			writeRes(unspents)
		case "lockunspent":
			e.lockCalls++
			writeRes(true)
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":    req.ID,
				"error": map[string]interface{}{"code": -32601, "message": "unexpected rpc " + req.Method},
			})
		}
	}))
	t.Cleanup(rpcSrv.Close)

	u, err := url.Parse(rpcSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	party := &restricted.Party{
		Node:   &restricted.Node{Chain: xchain.NewChain(xchain.NewRPC(u.Hostname(), port, "u", "p"), "w")},
		Policy: restricted.NewPolicy(policySrv.URL),
		AID:    e.aid,
		Key:    enclaveKey,
		Asset:  e.assetHex,
	}
	return e, party
}

func (e *quoteTestEnv) cfg(side string) restrictedMakerConfig {
	return restrictedMakerConfig{
		cross: crossMakerConfig{
			side:      side,
			asset:     e.assetHex,
			assetAmt:  100,
			btcAmt:    50000,
			expiry:    time.Hour,
			makerKey:  e.makerKey,
			btcWallet: "btc-w",
		},
		policyServer: e.policyURL,
		aid:          e.aid,
		enclaveKey:   e.enclaveKey,
		potAsset:     e.potAssetHex,
		potAmount:    20000,
		rfaPerVb:     2,
	}
}

func TestQuoteRestrictedOfferSellRequiresPotAndEnclaveCoins(t *testing.T) {
	e, party := newQuoteTestEnv(t)
	cfg := e.cfg("sell")
	noBTC := func() (uint64, error) { return 0, nil }

	// Enclave holds asset, wallet has 0 pot-asset coins: must not post.
	e.enclaveAtoms = 100
	e.walletAtoms = 0
	if _, err := quoteRestrictedOffer(cfg, party, noBTC); err == nil || !strings.Contains(err.Error(), "the wallet holds 0") {
		t.Fatalf("sell quote with 0 pot coins = %v, want wallet holds 0", err)
	}

	// Wallet covers potAmount alone, short of lock fee (1800) + two refund fees (1600): must not post.
	e.walletAtoms = 20000
	if _, err := quoteRestrictedOffer(cfg, party, noBTC); err == nil || !strings.Contains(err.Error(), "short of 23400") {
		t.Fatalf("sell quote with pot only = %v, want short of 23400", err)
	}

	// Wallet covers pot + fees, enclave is short: must not post.
	e.walletAtoms = 23400
	e.enclaveAtoms = 50
	if _, err := quoteRestrictedOffer(cfg, party, noBTC); err == nil || !strings.Contains(err.Error(), "enclave holds 50") {
		t.Fatalf("sell quote with insufficient enclave = %v, want enclave holds 50", err)
	}

	// Both enclave and wallet meet exact requirements: posts without calling lockunspent.
	e.enclaveAtoms = 100
	e.walletAtoms = 23400
	o, err := quoteRestrictedOffer(cfg, party, noBTC)
	if err != nil {
		t.Fatalf("sell quote with sufficient coins failed: %v", err)
	}
	if o == nil || o.GetOfferId() == "" || len(o.GetMakerSig()) == 0 {
		t.Fatalf("expected signed offer, got %+v", o)
	}
	if e.lockCalls != 0 {
		t.Fatalf("quoteRestrictedOffer called lockunspent %d times, want 0", e.lockCalls)
	}
}

func TestQuoteRestrictedOfferBuyChecksBTCAndFeeRate(t *testing.T) {
	e, party := newQuoteTestEnv(t)
	cfg := e.cfg("buy")

	// Buy side needs BTC (not pot-asset wallet coins) and a listed pot-asset fee rate.
	if _, err := quoteRestrictedOffer(cfg, party, func() (uint64, error) { return 69999, nil }); err == nil {
		t.Fatal("buy quote succeeded with insufficient BTC")
	}
	o, err := quoteRestrictedOffer(cfg, party, func() (uint64, error) { return 70000, nil })
	if err != nil {
		t.Fatalf("buy quote with sufficient BTC and 0 pot wallet coins failed: %v", err)
	}
	if o == nil || len(o.GetMakerSig()) == 0 {
		t.Fatalf("expected signed buy offer, got %+v", o)
	}

	// Unlisted pot-asset fee rate is rejected on buy side too.
	e.feeRateListed = false
	if _, err := quoteRestrictedOffer(cfg, party, func() (uint64, error) { return 70000, nil }); err == nil {
		t.Fatal("buy quote succeeded when pot asset has no fee exchange rate")
	}

	// Pot too small to fit the 500-vbyte claim fee (1000 atoms at rfaPerVb=2) is rejected.
	e.feeRateListed = true
	smallPot := cfg
	smallPot.potAmount = 1000
	if _, err := quoteRestrictedOffer(smallPot, party, func() (uint64, error) { return 70000, nil }); err == nil || !strings.Contains(err.Error(), "does not fit in the pot") {
		t.Fatalf("buy quote with pot == claimFee = %v, want does not fit in the pot", err)
	}

	// Huge btcAmt near math.MaxUint64 must not wrap the +20000 fee headroom check.
	overflowCfg := cfg
	overflowCfg.cross.btcAmt = math.MaxUint64 - 1000
	if _, err := quoteRestrictedOffer(overflowCfg, party, func() (uint64, error) { return math.MaxUint64, nil }); err == nil {
		t.Fatal("buy quote wrapped uint64 check on huge btcAmt")
	}
}
