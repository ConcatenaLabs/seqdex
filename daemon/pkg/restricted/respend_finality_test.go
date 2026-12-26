package restricted

import (
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

func TestNodeTxStatusFinality(t *testing.T) {
	const txid = "1111111111111111111111111111111111111111111111111111111111111111"

	type mockRPC struct {
		rawTx        map[string]interface{}
		rawTxErr     string
		headers      map[string]map[string]interface{}
		blockHashes  map[int64]string
		anchorStatus map[string]interface{}
		anchorErr    string
		inMempool    bool
		mempoolErr   string
	}

	run := func(t *testing.T, m mockRPC) (TxStatus, error) {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				ID     interface{}       `json:"id"`
				Method string            `json:"method"`
				Params []json.RawMessage `json:"params"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			reply := func(res interface{}, errMsg string) {
				w.Header().Set("Content-Type", "application/json")
				if errMsg != "" {
					_ = json.NewEncoder(w).Encode(map[string]interface{}{
						"id": req.ID, "error": map[string]interface{}{"code": -5, "message": errMsg},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "result": res})
			}
			switch req.Method {
			case "getrawtransaction":
				if m.rawTxErr != "" {
					reply(nil, m.rawTxErr)
					return
				}
				reply(m.rawTx, "")
			case "getblockheader":
				var bh string
				_ = json.Unmarshal(req.Params[0], &bh)
				hdr, ok := m.headers[bh]
				if !ok {
					reply(nil, "Block not found")
					return
				}
				reply(hdr, "")
			case "getblockhash":
				var h int64
				_ = json.Unmarshal(req.Params[0], &h)
				bh, ok := m.blockHashes[h]
				if !ok {
					reply(nil, "Block height out of range")
					return
				}
				reply(bh, "")
			case "getanchorstatus":
				if m.anchorErr != "" {
					reply(nil, m.anchorErr)
					return
				}
				reply(m.anchorStatus, "")
			case "getmempoolentry":
				if m.mempoolErr != "" {
					reply(nil, m.mempoolErr)
					return
				}
				if !m.inMempool {
					reply(nil, "Transaction not in mempool")
					return
				}
				reply(map[string]interface{}{"vsize": 300}, "")
			default:
				reply(nil, "unexpected rpc "+req.Method)
			}
		}))
		defer srv.Close()
		u, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		host, portStr, err := net.SplitHostPort(u.Host)
		if err != nil {
			t.Fatal(err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatal(err)
		}
		n := &Node{Chain: xchain.NewChain(xchain.NewRPC(host, port, "u", "p"), "")}
		return n.TxStatus(txid)
	}

	t.Run("1-conf uncertified is not final", func(t *testing.T) {
		ts, err := run(t, mockRPC{
			rawTx: map[string]interface{}{"blockhash": "b1", "confirmations": 1},
			headers: map[string]map[string]interface{}{
				"b1": {"confirmations": 1, "height": 100, "anchorheight": 500, "poscertified": false},
			},
			anchorStatus: map[string]interface{}{"anchorheight": 505, "anchorstatus": "ok"},
		})
		if err != nil {
			t.Fatalf("TxStatus error: %v", err)
		}
		if !ts.InChain || ts.Certified || ts.Final(2) {
			t.Fatalf("want in-chain uncertified not final, got %+v", ts)
		}
	})

	t.Run("1-conf certified but shallow anchor is not final", func(t *testing.T) {
		ts, err := run(t, mockRPC{
			rawTx: map[string]interface{}{"blockhash": "b1", "confirmations": 1},
			headers: map[string]map[string]interface{}{
				"b1": {"confirmations": 1, "height": 100, "anchorheight": 500, "poscertified": true},
			},
			anchorStatus: map[string]interface{}{"anchorheight": 501, "anchorstatus": "ok"},
		})
		if err != nil {
			t.Fatalf("TxStatus error: %v", err)
		}
		if !ts.InChain || !ts.Certified || ts.AnchorDepth != 1 || ts.Final(2) {
			t.Fatalf("want depth 1 < 2 not final, got %+v", ts)
		}
	})

	t.Run("certified and buried anchor is final", func(t *testing.T) {
		ts, err := run(t, mockRPC{
			rawTx: map[string]interface{}{"blockhash": "b1", "confirmations": 3},
			headers: map[string]map[string]interface{}{
				"b1": {
					"confirmations": 3, "height": 100, "anchorheight": 500, "anchordepth": 2,
					"posfinal": true, "anchorstatus": "standing", "chain_operational": true, "unresolvedconflict": false,
				},
			},
			anchorStatus: map[string]interface{}{"anchorheight": 502, "anchorstatus": "ok"},
		})
		if err != nil {
			t.Fatalf("TxStatus error: %v", err)
		}
		if !ts.InChain || !ts.Certified || ts.AnchorDepth != 2 || !ts.Final(2) {
			t.Fatalf("want final at depth 2, got %+v", ts)
		}
	})

	t.Run("header anchordepth lower than tip delta blocks finality", func(t *testing.T) {
		ts, err := run(t, mockRPC{
			rawTx: map[string]interface{}{"blockhash": "b1", "confirmations": 5},
			headers: map[string]map[string]interface{}{
				"b1": {
					"confirmations": 5, "height": 100, "anchorheight": 500, "anchordepth": 1,
					"posfinal": true, "anchorstatus": "standing", "chain_operational": true, "unresolvedconflict": false,
				},
			},
			anchorStatus: map[string]interface{}{"anchorheight": 504, "anchorstatus": "ok"},
		})
		if err != nil {
			t.Fatalf("TxStatus error: %v", err)
		}
		if ts.Final(2) {
			t.Fatalf("header anchordepth 1 < 2 must block finality: %+v", ts)
		}
	})

	t.Run("explicit posfinal safeguards enforced", func(t *testing.T) {
		ts, err := run(t, mockRPC{
			rawTx: map[string]interface{}{"blockhash": "b1", "confirmations": 5},
			headers: map[string]map[string]interface{}{
				"b1": {
					"confirmations": 5, "height": 100, "anchorheight": 500, "anchordepth": 3,
					"posfinal": true, "anchorstatus": "standing", "chain_operational": true, "unresolvedconflict": true,
				},
			},
			anchorStatus: map[string]interface{}{"anchorheight": 503, "anchorstatus": "ok"},
		})
		if err != nil {
			t.Fatalf("TxStatus error: %v", err)
		}
		if ts.Certified || ts.Final(2) {
			t.Fatalf("unresolved conflict must block finality: %+v", ts)
		}
	})

	t.Run("unhealthy getanchorstatus blocks finality", func(t *testing.T) {
		ts, err := run(t, mockRPC{
			rawTx: map[string]interface{}{"blockhash": "b1", "confirmations": 5},
			headers: map[string]map[string]interface{}{
				"b1": {"confirmations": 5, "height": 100, "anchorheight": 500, "poscertified": true},
			},
			anchorStatus: map[string]interface{}{"anchorheight": 505, "anchorstatus": "disconnected"},
		})
		if err != nil {
			t.Fatalf("TxStatus error: %v", err)
		}
		if ts.Final(2) {
			t.Fatalf("non-ok anchorstatus must block finality: %+v", ts)
		}
	})

	t.Run("legacy descendant certification counts", func(t *testing.T) {
		ts, err := run(t, mockRPC{
			rawTx: map[string]interface{}{"blockhash": "b1", "confirmations": 2},
			headers: map[string]map[string]interface{}{
				"b1": {"confirmations": 2, "height": 100, "anchorheight": 500, "poscertified": false},
				"b2": {"confirmations": 1, "height": 101, "anchorheight": 502, "poscertified": true},
			},
			blockHashes:  map[int64]string{101: "b2"},
			anchorStatus: map[string]interface{}{"anchorheight": 502, "anchorstatus": "ok"},
		})
		if err != nil {
			t.Fatalf("TxStatus error: %v", err)
		}
		if !ts.Certified || !ts.Final(2) {
			t.Fatalf("legacy descendant certificate should certify b1: %+v", ts)
		}
	})

	t.Run("legacy descendant lookup RPC error is propagated", func(t *testing.T) {
		_, err := run(t, mockRPC{
			rawTx: map[string]interface{}{"blockhash": "b1", "confirmations": 2},
			headers: map[string]map[string]interface{}{
				"b1": {"confirmations": 2, "height": 100, "anchorheight": 500, "poscertified": false},
			},
			blockHashes:  map[int64]string{}, // height 101 missing -> getblockhash RPC error
			anchorStatus: map[string]interface{}{"anchorheight": 502, "anchorstatus": "ok"},
		})
		if err == nil {
			t.Fatal("expected error when descendant getblockhash fails, got nil")
		}
	})

	t.Run("missing anchorheight on anchored node blocks finality", func(t *testing.T) {
		ts, err := run(t, mockRPC{
			rawTx: map[string]interface{}{"blockhash": "b1", "confirmations": 5},
			headers: map[string]map[string]interface{}{
				"b1": {"confirmations": 5, "height": 100, "poscertified": true},
			},
			anchorStatus: map[string]interface{}{"anchorheight": 505, "anchorstatus": "ok"},
		})
		if err != nil {
			t.Fatalf("TxStatus error: %v", err)
		}
		if !ts.BlockAnchorMissing || ts.Final(2) {
			t.Fatalf("missing block anchorheight must block finality: %+v", ts)
		}
	})

	t.Run("pre-upgrade node without certification fields still requires anchor burial", func(t *testing.T) {
		tsShallow, err := run(t, mockRPC{
			rawTx: map[string]interface{}{"blockhash": "b1", "confirmations": 1},
			headers: map[string]map[string]interface{}{
				"b1": {"confirmations": 1, "height": 100, "anchorheight": 500},
			},
			anchorStatus: map[string]interface{}{"anchorheight": 501, "anchorstatus": "ok"},
		})
		if err != nil || tsShallow.CertPresent || tsShallow.Final(2) {
			t.Fatalf("shallow pre-upgrade block must not be final: ts=%+v err=%v", tsShallow, err)
		}
		tsBuried, err := run(t, mockRPC{
			rawTx: map[string]interface{}{"blockhash": "b1", "confirmations": 3},
			headers: map[string]map[string]interface{}{
				"b1": {"confirmations": 3, "height": 100, "anchorheight": 500},
			},
			anchorStatus: map[string]interface{}{"anchorheight": 502, "anchorstatus": "ok"},
		})
		if err != nil || tsBuried.CertPresent || !tsBuried.Final(2) {
			t.Fatalf("buried pre-upgrade block should be final: ts=%+v err=%v", tsBuried, err)
		}
	})

	t.Run("reorged block with tx back in mempool", func(t *testing.T) {
		ts, err := run(t, mockRPC{
			rawTx:     map[string]interface{}{"blockhash": "b1_orphaned", "confirmations": 0},
			inMempool: true,
		})
		if err != nil {
			t.Fatalf("TxStatus error: %v", err)
		}
		if ts.InChain || !ts.InMempool || ts.Final(2) {
			t.Fatalf("want not-in-chain and in-mempool, got %+v", ts)
		}
	})

	t.Run("reorged block and evicted from mempool", func(t *testing.T) {
		ts, err := run(t, mockRPC{
			rawTx:     map[string]interface{}{"blockhash": "b1_orphaned", "confirmations": 0},
			inMempool: false,
		})
		if err != nil {
			t.Fatalf("TxStatus error: %v", err)
		}
		if ts.InChain || ts.InMempool || ts.Final(2) {
			t.Fatalf("want absent from both chain and mempool, got %+v", ts)
		}
	})

	t.Run("not found in chain or mempool", func(t *testing.T) {
		ts, err := run(t, mockRPC{
			rawTxErr: "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.",
		})
		if err != nil {
			t.Fatalf("TxStatus error: %v", err)
		}
		if ts.InChain || ts.InMempool {
			t.Fatalf("want absent, got %+v", ts)
		}
	})

	t.Run("missing txindex returns error not absence", func(t *testing.T) {
		_, err := run(t, mockRPC{
			rawTxErr: "No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries.",
		})
		if err == nil || !strings.Contains(err.Error(), "txindex") {
			t.Fatalf("want txindex error, got %v", err)
		}
	})

	t.Run("unanchored chain falls back to block confirmations", func(t *testing.T) {
		ts1, err := run(t, mockRPC{
			rawTx: map[string]interface{}{"blockhash": "b1", "confirmations": 1},
			headers: map[string]map[string]interface{}{
				"b1": {"confirmations": 1, "height": 10, "poscertified": true},
			},
			anchorErr: "Anchor validation is not enabled",
		})
		if err != nil || ts1.Final(2) {
			t.Fatalf("1 conf unanchored must not be final at depth 2: ts=%+v err=%v", ts1, err)
		}
		ts3, err := run(t, mockRPC{
			rawTx: map[string]interface{}{"blockhash": "b1", "confirmations": 3},
			headers: map[string]map[string]interface{}{
				"b1": {"confirmations": 3, "height": 10, "poscertified": true},
			},
			anchorErr: "Anchor validation is not enabled",
		})
		if err != nil || !ts3.Final(2) {
			t.Fatalf("3 conf unanchored should be final at depth 2: ts=%+v err=%v", ts3, err)
		}
	})
}

func TestNodeAbandonTransaction(t *testing.T) {
	var mu sync.Mutex
	var abandoned []string
	var rpcErr string
	txConfs := map[string]int{"tx3": 1, "tx4": -1}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     interface{}       `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if req.Method == "gettransaction" {
			var id string
			_ = json.Unmarshal(req.Params[0], &id)
			confs, ok := txConfs[id]
			if !ok {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id": req.ID, "error": map[string]interface{}{"code": -5, "message": "Invalid or non-wallet transaction id"},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id": req.ID, "result": map[string]interface{}{"confirmations": confs},
			})
			return
		}
		if req.Method != "abandontransaction" {
			t.Errorf("unexpected method %s", req.Method)
			return
		}
		var id string
		_ = json.Unmarshal(req.Params[0], &id)
		abandoned = append(abandoned, id)
		if rpcErr != "" {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id": req.ID, "error": map[string]interface{}{"code": -5, "message": rpcErr},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "result": nil})
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)
	n := &Node{Chain: xchain.NewChain(xchain.NewRPC(host, port, "u", "p"), "")}

	if err := n.AbandonTransaction("tx1"); err != nil {
		t.Fatalf("abandon ok: %v", err)
	}
	mu.Lock()
	rpcErr = "Invalid or non-wallet transaction id"
	mu.Unlock()
	if err := n.AbandonTransaction("tx2"); err != nil {
		t.Fatalf("non-wallet tx should be ignored, got %v", err)
	}
	mu.Lock()
	rpcErr = "Transaction not eligible for abandonment"
	mu.Unlock()
	if err := n.AbandonTransaction("tx3"); err == nil || !strings.Contains(err.Error(), "not eligible") {
		t.Fatalf("ineligible active tx should return error, got %v", err)
	}
	if err := n.AbandonTransaction("tx4"); err != nil {
		t.Fatalf("conflicted tx (confirmations < 0) should be treated as already invalidated, got %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(abandoned) != 4 {
		t.Fatalf("expected 4 abandontransaction calls, got %d", len(abandoned))
	}
}

func TestNodeRespendFeeFallbackAndLockCleanup(t *testing.T) {
	assetBHex := strings.Repeat("22", 32)
	delistedFeeHex := strings.Repeat("33", 32)
	acceptedFeeHex := strings.Repeat("44", 32)
	assetB, _ := ReverseHex(assetBHex)
	acceptedFee, _ := ReverseHex(acceptedFeeHex)

	payCoin := Coin{
		Txid:   strings.Repeat("a1", 32),
		Vout:   0,
		Asset:  assetB,
		Value:  20_000_000,
		Script: p2wpkhSPK(0x11),
	}

	t.Run("preferred fee asset delisted falls back to accepted asset", func(t *testing.T) {
		f := newFakeSeqNode(1_700_000_000)
		// Preferred fee asset is NOT in rates; acceptedFeeHex IS in rates.
		f.rates[acceptedFeeHex] = 100_000_000
		f.addChainUTXO(payCoin) // hidden in wallet by evicted trade, unspent on chain
		f.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("f1", 32),
			Vout:          0,
			Asset:         acceptedFeeHex,
			Value:         5_000_000,
			ScriptPubKey:  hex.EncodeToString(p2trSPK(0x22)),
			Spendable:     true,
			Confirmations: 6,
		})
		chain, stop := f.start(t)
		defer stop()
		node := &Node{Chain: chain}

		rt, err := node.Respend(payCoin, delistedFeeHex, 2, 1200)
		if err != nil {
			t.Fatalf("Respend fallback failed: %v", err)
		}
		if rt == "" {
			t.Fatal("expected non-empty respend txid")
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.broadcastTxs) != 1 {
			t.Fatalf("expected 1 broadcast tx, got %d", len(f.broadcastTxs))
		}
		if f.persistLockCalls != 0 {
			t.Fatalf("Respend must not use persistent locks, got %d", f.persistLockCalls)
		}
		if f.tempLockCalls != 1 {
			t.Fatalf("expected 1 temp lock call, got %d", f.tempLockCalls)
		}
		// Verify the fee output is in acceptedFeeHex and pays >= 1200*2 rfa.
		tx := f.broadcastTxs[0]
		foundFee := false
		for _, o := range tx.Outputs {
			if len(o.Script) == 0 {
				var a [32]byte
				copy(a[:], o.Asset[1:])
				if a != acceptedFee {
					t.Fatalf("fee paid in %s, want %s", Display(a), acceptedFeeHex)
				}
				v, ok := explicitValue(o.Value)
				if !ok || v < 2400 {
					t.Fatalf("fee value %d < 2400", v)
				}
				foundFee = true
			}
		}
		if !foundFee {
			t.Fatal("no fee output in respend tx")
		}
	})

	t.Run("broadcast failure unlocks temporary fee coins cleanly", func(t *testing.T) {
		f := newFakeSeqNode(1_700_000_000)
		f.rates[acceptedFeeHex] = 100_000_000
		f.broadcastErr = "txn-mempool-conflict"
		f.addChainUTXO(payCoin)
		feeTxid := strings.Repeat("f2", 32)
		f.addWalletUTXO(fakeUTXO{
			Txid:          feeTxid,
			Vout:          0,
			Asset:         acceptedFeeHex,
			Value:         5_000_000,
			ScriptPubKey:  hex.EncodeToString(p2trSPK(0x23)),
			Spendable:     true,
			Confirmations: 6,
		})
		chain, stop := f.start(t)
		defer stop()
		node := &Node{Chain: chain}

		rt, err := node.Respend(payCoin, acceptedFeeHex, 2, 1200)
		if err == nil || !strings.Contains(err.Error(), "txn-mempool-conflict") {
			t.Fatalf("expected txn-mempool-conflict, got txid=%q err=%v", rt, err)
		}
		if got := f.lockedCount(); got != 0 {
			t.Fatalf("broadcast failure leaked %d locked fee coin(s)", got)
		}
		f.mu.Lock()
		persistLocks := f.persistLockCalls
		unlockCalls := f.unlockCalls
		f.mu.Unlock()
		if persistLocks != 0 {
			t.Fatalf("expected 0 persistent lock calls, got %d", persistLocks)
		}
		if unlockCalls != 1 {
			t.Fatalf("expected 1 unlock call on broadcast failure, got %d", unlockCalls)
		}

		// Clear the broadcast error and verify the exact same fee coin is now
		// immediately reusable (unreserved and unlocked) on a retry.
		f.mu.Lock()
		f.broadcastErr = ""
		f.mu.Unlock()
		rt2, err := node.Respend(payCoin, acceptedFeeHex, 2, 1200)
		if err != nil || rt2 == "" {
			t.Fatalf("retry Respend after failed broadcast should reuse unlocked fee coin, got txid=%q err=%v", rt2, err)
		}
	})

	t.Run("signing failure unlocks temporary fee coins cleanly", func(t *testing.T) {
		f := newFakeSeqNode(1_700_000_000)
		f.rates[acceptedFeeHex] = 100_000_000
		f.signErr = "wallet locked"
		f.addChainUTXO(payCoin)
		f.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("f3", 32),
			Vout:          0,
			Asset:         acceptedFeeHex,
			Value:         5_000_000,
			ScriptPubKey:  hex.EncodeToString(p2trSPK(0x24)),
			Spendable:     true,
			Confirmations: 6,
		})
		chain, stop := f.start(t)
		defer stop()
		node := &Node{Chain: chain}

		if _, err := node.Respend(payCoin, acceptedFeeHex, 2, 1200); err == nil || !strings.Contains(err.Error(), "wallet locked") {
			t.Fatalf("expected wallet locked error, got %v", err)
		}
		if got := f.lockedCount(); got != 0 {
			t.Fatalf("signing failure leaked %d locked fee coin(s)", got)
		}
	})

	t.Run("self-funded fallback when no other fee coins exist", func(t *testing.T) {
		f := newFakeSeqNode(1_700_000_000)
		// Preferred fee asset is delisted, wallet holds no separate coins,
		// and payCoin's own asset IS accepted for fees.
		f.rates[assetBHex] = 100_000_000
		f.addChainUTXO(payCoin)
		chain, stop := f.start(t)
		defer stop()
		node := &Node{Chain: chain}

		rt, err := node.Respend(payCoin, delistedFeeHex, 2, 1200)
		if err != nil || rt == "" {
			t.Fatalf("self-funded fallback failed: txid=%q err=%v", rt, err)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.lockCalls != 0 {
			t.Fatalf("self-funded respend should not lock extra coins, got %d lock calls", f.lockCalls)
		}
		if len(f.broadcastTxs) != 1 || len(f.broadcastTxs[0].Inputs) != 1 {
			t.Fatalf("expected 1-input self-funded respend tx, got %d txs", len(f.broadcastTxs))
		}
		tx := f.broadcastTxs[0]
		outVal, ok := explicitValue(tx.Outputs[0].Value)
		feeVal, fok := explicitValue(tx.Outputs[1].Value)
		if !ok || !fok || outVal+feeVal != payCoin.Value || feeVal < 2400 {
			t.Fatalf("unexpected self-funded outputs: home=%d fee=%d (coin=%d)", outVal, feeVal, payCoin.Value)
		}
	})

	t.Run("small same-asset coin combines with wallet fee coin", func(t *testing.T) {
		f := newFakeSeqNode(1_700_000_000)
		f.rates[acceptedFeeHex] = 100_000_000
		smallCoin := Coin{
			Txid:   strings.Repeat("a2", 32),
			Vout:   0,
			Asset:  acceptedFee,
			Value:  1000, // too small to cover 1200*2 fee alone
			Script: p2wpkhSPK(0x15),
		}
		f.addChainUTXO(smallCoin)
		f.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("f4", 32),
			Vout:          0,
			Asset:         acceptedFeeHex,
			Value:         5_000_000,
			ScriptPubKey:  hex.EncodeToString(p2trSPK(0x25)),
			Spendable:     true,
			Confirmations: 6,
		})
		chain, stop := f.start(t)
		defer stop()
		node := &Node{Chain: chain}

		rt, err := node.Respend(smallCoin, acceptedFeeHex, 2, 1200)
		if err != nil || rt == "" {
			t.Fatalf("combined same-asset respend failed: txid=%q err=%v", rt, err)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.broadcastTxs) != 1 || len(f.broadcastTxs[0].Inputs) != 2 {
			t.Fatalf("expected 2-input combined respend, got %d txs", len(f.broadcastTxs))
		}
	})

	t.Run("operational SelectFeeCoins error is not swallowed on fallback", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				ID     interface{} `json:"id"`
				Method string      `json:"method"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			switch req.Method {
			case "getfeeexchangerates":
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":     req.ID,
					"result": map[string]int64{acceptedFeeHex: 100_000_000, assetBHex: 100_000_000},
				})
			case "dumpassetlabels":
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "result": map[string]string{}})
			case "listunspent":
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":    req.ID,
					"error": map[string]interface{}{"code": -28, "message": "wallet loading"},
				})
			default:
				t.Errorf("unexpected rpc %s after operational listunspent failure", req.Method)
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":    req.ID,
					"error": map[string]interface{}{"code": -1, "message": "unexpected"},
				})
			}
		}))
		defer srv.Close()
		u, _ := url.Parse(srv.URL)
		host, portStr, _ := net.SplitHostPort(u.Host)
		port, _ := strconv.Atoi(portStr)
		node := &Node{Chain: xchain.NewChain(xchain.NewRPC(host, port, "u", "p"), "")}

		_, err := node.Respend(payCoin, acceptedFeeHex, 2, 1200)
		if err == nil || !strings.Contains(err.Error(), "wallet loading") {
			t.Fatalf("expected operational listunspent error to propagate, got %v", err)
		}
	})
}
