package restricted

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/vulpemventures/go-elements/transaction"

	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

func newTestRPCNode(t *testing.T, handler func(method string, params []json.RawMessage) (interface{}, int, string)) *Node {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     interface{}       `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		res, code, errMsg := handler(req.Method, req.Params)
		w.Header().Set("Content-Type", "application/json")
		if errMsg != "" {
			if code == 0 {
				code = -5
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id": req.ID, "error": map[string]interface{}{"code": code, "message": errMsg},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "result": res})
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)
	return &Node{Chain: xchain.NewChain(xchain.NewRPC(host, port, "u", "p"), "w")}
}

func TestSignOfferedHardening(t *testing.T) {
	makeTrade := func(t *testing.T) *Unsigned {
		t.Helper()
		u, err := BuildDvP(plan())
		if err != nil {
			t.Fatal(err)
		}
		return u
	}

	t.Run("signs only offered inputs and keeps txid intact", func(t *testing.T) {
		u := makeTrade(t)
		origTxid := u.Txid()
		n := newTestRPCNode(t, func(method string, params []json.RawMessage) (interface{}, int, string) {
			if method != "signrawtransactionwithwallet" {
				return nil, -32601, "unexpected " + method
			}
			var rawHex string
			_ = json.Unmarshal(params[0], &rawHex)
			tx, _ := transaction.NewTxFromHex(rawHex)
			// Sign inputs 1 (buyerCoin) and 2 (buyerFeeCoin) only.
			tx.Inputs[1].Witness = [][]byte{bytes.Repeat([]byte{0x11}, 64), bytes.Repeat([]byte{0x02}, 33)}
			tx.Inputs[2].Witness = [][]byte{bytes.Repeat([]byte{0x22}, 64), bytes.Repeat([]byte{0x03}, 33)}
			out, _ := tx.ToHex()
			return map[string]interface{}{"hex": out, "complete": false}, 0, ""
		})
		if err := n.SignOffered(u, []Coin{buyerCoin, buyerFeeCoin}); err != nil {
			t.Fatalf("SignOffered failed: %v", err)
		}
		if u.Txid() != origTxid {
			t.Fatalf("txid changed: %s -> %s", origTxid, u.Txid())
		}
		if len(u.Tx.Inputs[0].Witness) != 0 || len(u.Tx.Inputs[1].Witness) == 0 || len(u.Tx.Inputs[2].Witness) == 0 {
			t.Fatalf("unexpected witness layout after SignOffered")
		}
	})

	t.Run("refuses when wallet signs non-offered input witness", func(t *testing.T) {
		u := makeTrade(t)
		n := newTestRPCNode(t, func(method string, params []json.RawMessage) (interface{}, int, string) {
			var rawHex string
			_ = json.Unmarshal(params[0], &rawHex)
			tx, _ := transaction.NewTxFromHex(rawHex)
			tx.Inputs[0].Witness = [][]byte{bytes.Repeat([]byte{0xaa}, 64)}
			tx.Inputs[1].Witness = [][]byte{bytes.Repeat([]byte{0x11}, 64)}
			out, _ := tx.ToHex()
			return map[string]interface{}{"hex": out}, 0, ""
		})
		err := n.SignOffered(u, []Coin{buyerCoin})
		wantRefused(t, err, "a coin of ours not offered")
	})

	t.Run("refuses when wallet adds legacy scriptSig to non-offered input", func(t *testing.T) {
		u := makeTrade(t)
		n := newTestRPCNode(t, func(method string, params []json.RawMessage) (interface{}, int, string) {
			var rawHex string
			_ = json.Unmarshal(params[0], &rawHex)
			tx, _ := transaction.NewTxFromHex(rawHex)
			// Non-offered input 0 gets a legacy P2PKH scriptSig (empty witness).
			tx.Inputs[0].Script = []byte{0x47, 0x30, 0x44}
			tx.Inputs[1].Witness = [][]byte{bytes.Repeat([]byte{0x11}, 64)}
			out, _ := tx.ToHex()
			return map[string]interface{}{"hex": out}, 0, ""
		})
		err := n.SignOffered(u, []Coin{buyerCoin})
		wantRefused(t, err, "a coin of ours not offered")
	})

	t.Run("refuses when offered input gains scriptSig", func(t *testing.T) {
		u := makeTrade(t)
		n := newTestRPCNode(t, func(method string, params []json.RawMessage) (interface{}, int, string) {
			var rawHex string
			_ = json.Unmarshal(params[0], &rawHex)
			tx, _ := transaction.NewTxFromHex(rawHex)
			tx.Inputs[1].Script = []byte{0x16, 0x00, 0x14}
			tx.Inputs[1].Witness = [][]byte{bytes.Repeat([]byte{0x11}, 64)}
			out, _ := tx.ToHex()
			return map[string]interface{}{"hex": out}, 0, ""
		})
		err := n.SignOffered(u, []Coin{buyerCoin})
		wantRefused(t, err, "scriptSig")
	})

	t.Run("refuses when offered input is left unsigned", func(t *testing.T) {
		u := makeTrade(t)
		n := newTestRPCNode(t, func(method string, params []json.RawMessage) (interface{}, int, string) {
			var rawHex string
			_ = json.Unmarshal(params[0], &rawHex)
			return map[string]interface{}{"hex": rawHex}, 0, ""
		})
		err := n.SignOffered(u, []Coin{buyerCoin})
		wantRefused(t, err, "did not sign offered input")
	})

	t.Run("refuses when wallet reports signing error on offered input", func(t *testing.T) {
		u := makeTrade(t)
		n := newTestRPCNode(t, func(method string, params []json.RawMessage) (interface{}, int, string) {
			var rawHex string
			_ = json.Unmarshal(params[0], &rawHex)
			tx, _ := transaction.NewTxFromHex(rawHex)
			tx.Inputs[1].Witness = [][]byte{bytes.Repeat([]byte{0x11}, 64)}
			out, _ := tx.ToHex()
			return map[string]interface{}{
				"hex": out,
				"errors": []map[string]interface{}{
					{"txid": buyerCoin.Txid, "vout": buyerCoin.Vout, "error": "Input not found or already spent"},
				},
			}, 0, ""
		})
		err := n.SignOffered(u, []Coin{buyerCoin})
		wantRefused(t, err, "wallet signing failed")
	})

	t.Run("refuses when wallet returns mutated txid", func(t *testing.T) {
		u := makeTrade(t)
		n := newTestRPCNode(t, func(method string, params []json.RawMessage) (interface{}, int, string) {
			var rawHex string
			_ = json.Unmarshal(params[0], &rawHex)
			tx, _ := transaction.NewTxFromHex(rawHex)
			tx.Locktime = 42
			tx.Inputs[1].Witness = [][]byte{bytes.Repeat([]byte{0x11}, 64)}
			out, _ := tx.ToHex()
			return map[string]interface{}{"hex": out}, 0, ""
		})
		err := n.SignOffered(u, []Coin{buyerCoin})
		wantRefused(t, err, "different transaction")
	})
}

func TestConfirmedCoinAtAndIsOwnScript(t *testing.T) {
	assetHex := Display(tB)

	t.Run("ConfirmedCoinAt refuses 0-conf, blinded, zero-value and normalizes uppercase txid", func(t *testing.T) {
		upperTx := strings.ToUpper(tid(42))
		n := newTestRPCNode(t, func(method string, params []json.RawMessage) (interface{}, int, string) {
			if method != "gettxout" {
				return nil, -32601, "unexpected " + method
			}
			var txid string
			var vout uint32
			_ = json.Unmarshal(params[0], &txid)
			_ = json.Unmarshal(params[1], &vout)
			switch vout {
			case 0: // 0-conf unconfirmed
				return map[string]interface{}{
					"confirmations": 0, "value": json.Number("1.00000000"), "asset": assetHex,
					"scriptPubKey": map[string]string{"hex": hex.EncodeToString(buyerChange)},
				}, 0, ""
			case 1: // blinded
				return map[string]interface{}{
					"confirmations": 5, "assetcommitment": strings.Repeat("0a", 33),
					"valuecommitment": strings.Repeat("08", 33),
					"scriptPubKey":    map[string]string{"hex": hex.EncodeToString(buyerChange)},
				}, 0, ""
			case 2: // zero value
				return map[string]interface{}{
					"confirmations": 5, "value": json.Number("0.00000000"), "asset": assetHex,
					"scriptPubKey": map[string]string{"hex": hex.EncodeToString(buyerChange)},
				}, 0, ""
			case 3: // confirmed explicit
				return map[string]interface{}{
					"confirmations": 2, "value": json.Number("0.00001000"), "asset": assetHex,
					"scriptPubKey": map[string]string{"hex": hex.EncodeToString(buyerChange)},
				}, 0, ""
			}
			return nil, 0, ""
		})
		if _, err := n.ConfirmedCoinAt(upperTx, 0); err == nil || !strings.Contains(err.Error(), "unconfirmed") {
			t.Fatalf("want unconfirmed refusal, got %v", err)
		}
		if _, err := n.ConfirmedCoinAt(upperTx, 1); err == nil || !strings.Contains(err.Error(), "not explicit") {
			t.Fatalf("want blinded refusal, got %v", err)
		}
		if _, err := n.ConfirmedCoinAt(upperTx, 2); err == nil || !strings.Contains(err.Error(), "zero value") {
			t.Fatalf("want zero-value refusal, got %v", err)
		}
		c, err := n.ConfirmedCoinAt(upperTx, 3)
		if err != nil || c == nil {
			t.Fatalf("expected valid confirmed coin, got (%+v, %v)", c, err)
		}
		if c.Txid != strings.ToLower(upperTx) || c.Value != 1000 {
			t.Fatalf("unexpected normalized coin: %+v", c)
		}
	})

	t.Run("IsOwnScript detects ismine, iswatchonly, foreign, and RPC error", func(t *testing.T) {
		mineSPK := []byte{0x00, 0x14, 0xaa}
		watchSPK := []byte{0x00, 0x14, 0xbb}
		foreignSPK := []byte{0x00, 0x14, 0xcc}
		errSPK := []byte{0x00, 0x14, 0xdd}

		n := newTestRPCNode(t, func(method string, params []json.RawMessage) (interface{}, int, string) {
			switch method {
			case "decodescript":
				var h string
				_ = json.Unmarshal(params[0], &h)
				if h == hex.EncodeToString(errSPK) {
					return nil, -1, "rpc boom"
				}
				return map[string]interface{}{"address": "addr_" + h}, 0, ""
			case "getaddressinfo":
				var addr string
				_ = json.Unmarshal(params[0], &addr)
				switch addr {
				case "addr_" + hex.EncodeToString(mineSPK):
					return map[string]interface{}{"ismine": true, "iswatchonly": false}, 0, ""
				case "addr_" + hex.EncodeToString(watchSPK):
					return map[string]interface{}{"ismine": false, "iswatchonly": true}, 0, ""
				default:
					return map[string]interface{}{"ismine": false, "iswatchonly": false}, 0, ""
				}
			}
			return nil, -32601, "unexpected " + method
		})
		if own, err := n.IsOwnScript(mineSPK); err != nil || !own {
			t.Fatalf("ismine: own=%v err=%v", own, err)
		}
		if own, err := n.IsOwnScript(watchSPK); err != nil || !own {
			t.Fatalf("iswatchonly: own=%v err=%v", own, err)
		}
		if own, err := n.IsOwnScript(foreignSPK); err != nil || own {
			t.Fatalf("foreign: own=%v err=%v", own, err)
		}
		if _, err := n.IsOwnScript(errSPK); err == nil {
			t.Fatal("expected RPC error from IsOwnScript to fail closed")
		}
	})
}

func TestTxStatusNoTxIndexWalletFallback(t *testing.T) {
	const txid = "2222222222222222222222222222222222222222222222222222222222222222"
	n := newTestRPCNode(t, func(method string, params []json.RawMessage) (interface{}, int, string) {
		switch method {
		case "getrawtransaction":
			return nil, -5, "No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries."
		case "gettransaction":
			return map[string]interface{}{"blockhash": "b1", "confirmations": 4}, 0, ""
		case "getblockheader":
			return map[string]interface{}{
				"confirmations": 4, "height": 100, "anchorheight": 500, "anchordepth": 3,
				"posfinal": true, "anchorstatus": "standing", "chain_operational": true, "unresolvedconflict": false,
			}, 0, ""
		case "getanchorstatus":
			return map[string]interface{}{"anchorheight": 503, "anchorstatus": "ok"}, 0, ""
		}
		return nil, -32601, "unexpected " + method
	})
	ts, err := n.TxStatus(txid)
	if err != nil {
		t.Fatalf("TxStatus wallet fallback failed: %v", err)
	}
	if !ts.InChain || !ts.Final(2) {
		t.Fatalf("expected final tx via wallet fallback on txindex=0, got %+v", ts)
	}
}

func TestBlockTxStatusLegacyDescendantReorg(t *testing.T) {
	b101Calls := 0
	n := newTestRPCNode(t, func(method string, params []json.RawMessage) (interface{}, int, string) {
		switch method {
		case "getblockhash":
			var h int64
			_ = json.Unmarshal(params[0], &h)
			if h == 101 {
				return "b101", 0, ""
			}
			return "b102", 0, ""
		case "getblockheader":
			var bh string
			_ = json.Unmarshal(params[0], &bh)
			if bh == "b100" {
				// Confirming block remains on active chain throughout, uncertified itself.
				return map[string]interface{}{
					"confirmations": 3, "height": 100, "anchorheight": 500, "anchordepth": 3,
					"poscertified": false,
				}, 0, ""
			}
			if bh == "b101" {
				b101Calls++
				if b101Calls == 1 {
					// Certified descendant on first pass.
					return map[string]interface{}{
						"confirmations": 2, "height": 101, "poscertified": true,
					}, 0, ""
				}
				// Reorged off active chain by the time BlockTxStatus rechecks!
				return map[string]interface{}{
					"confirmations": -1, "height": 101, "poscertified": true,
				}, 0, ""
			}
		case "getanchorstatus":
			return map[string]interface{}{"anchorheight": 503, "anchorstatus": "ok"}, 0, ""
		}
		return nil, -32601, "unexpected " + method
	})
	ts, err := n.BlockTxStatus("b100")
	if err != nil {
		t.Fatalf("BlockTxStatus: %v", err)
	}
	if ts.Certified || ts.Final(2) {
		t.Fatalf("disconnected legacy certifying descendant must NOT yield Certified/Final: got %+v", ts)
	}
}

func TestEffectiveWalletName(t *testing.T) {
	t.Run("named wallet", func(t *testing.T) {
		n := newTestRPCNode(t, func(method string, params []json.RawMessage) (interface{}, int, string) {
			if method == "getwalletinfo" {
				return map[string]interface{}{"walletname": "maker-a"}, 0, ""
			}
			return nil, -32601, "unexpected"
		})
		name, ok, err := n.EffectiveWalletName()
		if err != nil || !ok || name != "maker-a" {
			t.Fatalf("want (maker-a, true, nil), got (%q, %v, %v)", name, ok, err)
		}
	})
	t.Run("method not found degrades cleanly", func(t *testing.T) {
		n := newTestRPCNode(t, func(method string, params []json.RawMessage) (interface{}, int, string) {
			return nil, -32601, "Method not found"
		})
		name, ok, err := n.EffectiveWalletName()
		if err != nil || ok || name != "" {
			t.Fatalf("want (\"\", false, nil), got (%q, %v, %v)", name, ok, err)
		}
	})
}

func TestEnclaveCoinsExactPrecisionAndMempoolFilter(t *testing.T) {
	assetHex := strings.Repeat("aa", 32)
	spk := append([]byte{0x51, 0x20}, bytes.Repeat([]byte{0x55}, 32)...)
	spkHex := hex.EncodeToString(spk)
	const (
		bigTxid   = "1111111111111111111111111111111111111111111111111111111111111111"
		spentTxid = "2222222222222222222222222222222222222222222222222222222222222222"
		// 9007199254740993 = 2^53 + 1: float64(amount)*1e8 rounds to 2^53 (loses 1 atom).
		wantExact uint64 = 9007199254740993
	)
	n := newTestRPCNode(t, func(method string, params []json.RawMessage) (interface{}, int, string) {
		switch method {
		case "scantxoutset":
			return map[string]interface{}{
				"success": true,
				"unspents": []map[string]interface{}{
					{"txid": bigTxid, "vout": 0, "asset": assetHex, "amount": json.Number("90071992.54740993")},
					{"txid": spentTxid, "vout": 0, "asset": assetHex, "amount": json.Number("5.00000000")},
				},
			}, 0, ""
		case "gettxout":
			var txid string
			_ = json.Unmarshal(params[0], &txid)
			if txid == spentTxid {
				// Spent in mempool -> gettxout(..., true) returns null.
				return nil, 0, ""
			}
			if txid == bigTxid {
				return map[string]interface{}{
					"confirmations": 6,
					"asset":         assetHex,
					"value":         json.Number("90071992.54740993"),
					"scriptPubKey":  map[string]interface{}{"hex": spkHex},
				}, 0, ""
			}
			return nil, 0, ""
		}
		return nil, -32601, "unexpected " + method
	})

	cs, err := n.EnclaveCoins(spk, assetHex)
	if err != nil {
		t.Fatalf("EnclaveCoins: %v", err)
	}
	if len(cs) != 1 {
		t.Fatalf("expected mempool-spent enclave coin filtered out, got %d coins: %+v", len(cs), cs)
	}
	if cs[0].Txid != bigTxid || cs[0].Value != wantExact {
		t.Fatalf("EnclaveCoins precision loss: got (%s, %d), want (%s, %d)", cs[0].Txid, cs[0].Value, bigTxid, wantExact)
	}
	if _, err := SumCoins([]Coin{{Value: math.MaxUint64 - 5}, {Value: 10}}); err == nil {
		t.Fatal("expected SumCoins overflow error")
	}
}
