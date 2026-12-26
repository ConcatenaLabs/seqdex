package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/vulpemventures/go-elements/transaction"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

type gatedPlaceFakeEnv struct {
	assetHex      string
	feeHex        string
	aid           string
	makerKey      *btcec.PrivateKey
	policyKey     *btcec.PrivateKey
	enclaveSPK    []byte
	genesis       [32]byte
	enclaveInTxid string
	feeInTxid     string

	mu            sync.Mutex
	medianTime    int64
	utxos         map[string]map[string]interface{}
	locked        map[string]bool
	mempool       map[string]bool
	broadcastCnt  int
	broadcastErr  string
	broadcastCode int
	broadcastDrop bool
	onBroadcast   func(txid string)
	addrSeq       int
	addrSPKs      map[string]string
	broadcastTxs  []*transaction.Transaction
	rawTxs        map[string]map[string]interface{}
	walletTxs     map[string]map[string]interface{}
	knownWalletTx map[string]bool
	lockFalseErr  string
	blocks        map[int64]string
	blockHeaders  map[string]map[string]interface{}
	blockBodies   map[string]map[string]interface{}
	tip           int64
}

func newGatedPlaceFakeEnv(t *testing.T) (*gatedPlaceFakeEnv, *restricted.Party) {
	t.Helper()
	makerKey, _ := btcec.NewPrivateKey()
	policyKey, _ := btcec.NewPrivateKey()
	encTree, err := covenant.EnclaveTree(restricted.XOnly(makerKey), restricted.XOnly(policyKey), nil)
	if err != nil {
		t.Fatal(err)
	}
	genHex := strings.Repeat("11", 32)
	gen, _ := restricted.ReverseHex(genHex)
	e := &gatedPlaceFakeEnv{
		assetHex:      strings.Repeat("1a", 32),
		feeHex:        strings.Repeat("2b", 32),
		aid:           "maker-aid",
		makerKey:      makerKey,
		policyKey:     policyKey,
		enclaveSPK:    encTree.ScriptPubKey,
		genesis:       gen,
		enclaveInTxid: strings.Repeat("41", 32),
		feeInTxid:     strings.Repeat("42", 32),
		medianTime:    time.Now().Unix(),
		utxos:         map[string]map[string]interface{}{},
		locked:        map[string]bool{},
		mempool:       map[string]bool{},
		addrSPKs:      map[string]string{},
		rawTxs:        map[string]map[string]interface{}{},
		walletTxs:     map[string]map[string]interface{}{},
		knownWalletTx: map[string]bool{},
		blocks:        map[int64]string{},
		blockHeaders:  map[string]map[string]interface{}{},
		blockBodies:   map[string]map[string]interface{}{},
		tip:           20,
	}
	e.knownWalletTx[e.feeInTxid] = true
	e.utxos[fmt.Sprintf("%s:0", e.enclaveInTxid)] = map[string]interface{}{
		"value":        json.Number("0.00000600"),
		"asset":        e.assetHex,
		"scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(e.enclaveSPK)},
	}
	e.utxos[fmt.Sprintf("%s:0", e.feeInTxid)] = map[string]interface{}{
		"value":        json.Number("0.00050000"),
		"asset":        e.feeHex,
		"scriptPubKey": map[string]interface{}{"hex": "0014" + strings.Repeat("22", 20)},
	}

	policySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/assets/"+e.assetHex:
			px := restricted.XOnly(e.policyKey)
			_ = json.NewEncoder(w).Encode(restricted.Asset{ID: e.assetHex, Ticker: "RST", Precision: 8, PolicyPub: hex.EncodeToString(px[:])})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+e.aid+"/address":
			_ = json.NewEncoder(w).Encode(map[string]string{"script_pubkey": hex.EncodeToString(e.enclaveSPK)})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cosign":
			var req restricted.CosignRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			u, err := restricted.ParseTx(req.Tx)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			assetInt, _ := restricted.ReverseHex(e.assetHex)
			feeInt, _ := restricted.ReverseHex(e.feeHex)
			feeSPK, _ := hex.DecodeString("0014" + strings.Repeat("22", 20))
			u.Coins = make([]restricted.Coin, len(u.Tx.Inputs))
			for i, in := range u.Tx.Inputs {
				op := restricted.InputOutpoint(in)
				if op.Txid == e.enclaveInTxid {
					u.Coins[i] = restricted.Coin{Txid: op.Txid, Vout: op.Vout, Asset: assetInt, Value: 600, Script: e.enclaveSPK}
				} else {
					u.Coins[i] = restricted.Coin{Txid: op.Txid, Vout: op.Vout, Asset: feeInt, Value: 50000, Script: feeSPK}
				}
			}
			encTree, _ := covenant.EnclaveTree(restricted.XOnly(e.makerKey), restricted.XOnly(e.policyKey), nil)
			tl := encTree.Leaves["transfer"]
			var sigs []restricted.CosignSig
			for _, idx := range req.Inputs {
				h := u.Sighash(idx, tl.Script, e.genesis)
				sig, _ := schnorr.Sign(e.policyKey, h[:])
				sigs = append(sigs, restricted.CosignSig{
					Input:     idx,
					Sighash:   hex.EncodeToString(h[:]),
					PolicySig: hex.EncodeToString(sig.Serialize()),
					Leaf:      hex.EncodeToString(tl.Script),
					Control:   hex.EncodeToString(tl.Control),
				})
			}
			_ = json.NewEncoder(w).Encode(restricted.CosignResponse{Sigs: sigs})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(policySrv.Close)

	rpcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     interface{}       `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		reply := func(res interface{}, code int, errMsg string) {
			w.Header().Set("Content-Type", "application/json")
			if errMsg != "" {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "error": map[string]interface{}{"code": code, "message": errMsg}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "result": res})
		}

		e.mu.Lock()
		defer e.mu.Unlock()

		switch req.Method {
		case "getblockchaininfo":
			reply(map[string]interface{}{"mediantime": e.medianTime}, 0, "")
		case "getblockhash":
			var h int64
			_ = json.Unmarshal(req.Params[0], &h)
			if h == 0 {
				reply(genHex, 0, "")
				return
			}
			if bh, ok := e.blocks[h]; ok {
				reply(bh, 0, "")
				return
			}
			reply(fmt.Sprintf("blk-%d", h), 0, "")
		case "getfeeexchangerates":
			reply(map[string]int64{e.feeHex: 100_000_000}, 0, "")
		case "dumpassetlabels":
			reply(map[string]string{}, 0, "")
		case "scantxoutset":
			reply(map[string]interface{}{
				"success": true,
				"unspents": []map[string]interface{}{
					{"txid": e.enclaveInTxid, "vout": 0, "asset": e.assetHex, "amount": json.Number("0.00000600")},
				},
			}, 0, "")
		case "listunspent":
			var out []map[string]interface{}
			k := fmt.Sprintf("%s:0", e.feeInTxid)
			if !e.locked[k] && e.utxos[k] != nil {
				out = append(out, map[string]interface{}{
					"txid":          e.feeInTxid,
					"vout":          uint32(0),
					"asset":         e.feeHex,
					"amount":        json.Number("0.00050000"),
					"scriptPubKey":  "0014" + strings.Repeat("22", 20),
					"spendable":     true,
					"confirmations": 5,
				})
			}
			if out == nil {
				out = []map[string]interface{}{}
			}
			reply(out, 0, "")
		case "lockunspent":
			var unlock bool
			var ops []struct {
				Txid string `json:"txid"`
				Vout uint32 `json:"vout"`
			}
			_ = json.Unmarshal(req.Params[0], &unlock)
			_ = json.Unmarshal(req.Params[1], &ops)
			if !unlock && e.lockFalseErr != "" {
				reply(nil, -8, e.lockFalseErr)
				return
			}
			for _, op := range ops {
				k := fmt.Sprintf("%s:%d", op.Txid, op.Vout)
				if !e.knownWalletTx[op.Txid] && e.walletTxs[op.Txid] == nil {
					reply(nil, -8, "Invalid parameter, unknown transaction")
					return
				}
				if e.utxos[k] == nil {
					reply(nil, -8, "Invalid parameter, expected unspent output")
					return
				}
				if unlock && !e.locked[k] {
					reply(nil, -8, "Invalid parameter, expected locked output")
					return
				}
			}
			for _, op := range ops {
				k := fmt.Sprintf("%s:%d", op.Txid, op.Vout)
				if unlock {
					delete(e.locked, k)
				} else {
					e.locked[k] = true
				}
			}
			reply(true, 0, "")
		case "gettxout":
			var txid string
			var vout uint32
			_ = json.Unmarshal(req.Params[0], &txid)
			_ = json.Unmarshal(req.Params[1], &vout)
			reply(e.utxos[fmt.Sprintf("%s:%d", txid, vout)], 0, "")
		case "getnewaddress":
			e.addrSeq++
			addr := fmt.Sprintf("addr-%d", e.addrSeq)
			if len(req.Params) >= 2 {
				var kind string
				_ = json.Unmarshal(req.Params[1], &kind)
				if kind == "bech32m" {
					e.addrSPKs[addr] = "5120" + strings.Repeat(fmt.Sprintf("%02x", e.addrSeq), 32)
					reply(addr, 0, "")
					return
				}
			}
			e.addrSPKs[addr] = "0014" + strings.Repeat(fmt.Sprintf("%02x", e.addrSeq), 20)
			reply(addr, 0, "")
		case "validateaddress":
			var addr string
			_ = json.Unmarshal(req.Params[0], &addr)
			reply(map[string]interface{}{"isvalid": true, "scriptPubKey": e.addrSPKs[addr]}, 0, "")
		case "signrawtransactionwithwallet":
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			tx, err := transaction.NewTxFromHex(rawHex)
			if err != nil {
				reply(nil, -22, err.Error())
				return
			}
			for i := range tx.Inputs {
				if len(tx.Inputs[i].Witness) == 0 {
					tx.Inputs[i].Witness = [][]byte{bytes.Repeat([]byte{0xaa}, 64), bytes.Repeat([]byte{0x02}, 33)}
				}
			}
			outHex, _ := tx.ToHex()
			reply(map[string]interface{}{"hex": outHex, "complete": true}, 0, "")
		case "sendrawtransaction":
			e.broadcastCnt++
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			tx, err := transaction.NewTxFromHex(rawHex)
			if err != nil {
				reply(nil, -22, err.Error())
				return
			}
			txid := tx.TxHash().String()
			if e.onBroadcast != nil {
				cb := e.onBroadcast
				e.mu.Unlock()
				cb(txid)
				e.mu.Lock()
			}
			if e.broadcastDrop {
				hj, ok := w.(http.Hijacker)
				if ok {
					conn, _, err := hj.Hijack()
					if err == nil {
						_ = conn.Close()
						return
					}
				}
				http.Error(w, "dropped", http.StatusBadGateway)
				return
			}
			if e.broadcastErr != "" {
				code := e.broadcastCode
				if code == 0 {
					code = -26
				}
				reply(nil, code, e.broadcastErr)
				return
			}
			e.mempool[txid] = true
			e.knownWalletTx[txid] = true
			e.broadcastTxs = append(e.broadcastTxs, tx)
			var vins []map[string]interface{}
			for _, in := range tx.Inputs {
				op := restricted.InputOutpoint(in)
				delete(e.utxos, fmt.Sprintf("%s:%d", op.Txid, op.Vout))
				vins = append(vins, map[string]interface{}{"txid": op.Txid, "vout": op.Vout})
			}
			e.rawTxs[txid] = map[string]interface{}{"txid": txid, "vin": vins}
			// Populate order + reserve outputs into UTXO set so crash-after-broadcast can refund!
			for i, o := range tx.Outputs {
				if len(o.Script) == 0 {
					continue
				}
				var a [32]byte
				copy(a[:], o.Asset[1:])
				var val uint64
				for _, b := range o.Value[1:] {
					val = (val << 8) | uint64(b)
				}
				e.utxos[fmt.Sprintf("%s:%d", txid, i)] = map[string]interface{}{
					"value":        json.Number(fmt.Sprintf("%.8f", float64(val)/1e8)),
					"asset":        restricted.Display(a),
					"scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(o.Script)},
				}
			}
			reply(txid, 0, "")
		case "getmempoolentry":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if e.mempool[txid] {
				reply(map[string]interface{}{"vsize": 300}, 0, "")
				return
			}
			reply(nil, -5, "Transaction not in mempool")
		case "getrawmempool":
			var out []string
			for txid := range e.mempool {
				out = append(out, txid)
			}
			if out == nil {
				out = []string{}
			}
			reply(out, 0, "")
		case "getrawtransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if rt, ok := e.rawTxs[txid]; ok {
				reply(rt, 0, "")
				return
			}
			reply(nil, -5, "No such mempool or blockchain transaction")
		case "getblockcount":
			reply(e.tip, 0, "")
		case "getbestblockhash":
			reply(fmt.Sprintf("seq-tip-%d", e.tip), 0, "")
		case "getblockheader":
			var bh string
			_ = json.Unmarshal(req.Params[0], &bh)
			if hdr, ok := e.blockHeaders[bh]; ok {
				reply(hdr, 0, "")
				return
			}
			reply(nil, -5, "Block not found")
		case "getblock":
			var bh string
			_ = json.Unmarshal(req.Params[0], &bh)
			if body, ok := e.blockBodies[bh]; ok {
				reply(body, 0, "")
				return
			}
			reply(map[string]interface{}{"hash": bh, "tx": []interface{}{}}, 0, "")
		case "gettransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if wt, ok := e.walletTxs[txid]; ok {
				reply(wt, 0, "")
				return
			}
			reply(nil, -5, "Invalid or non-wallet transaction id")
		case "abandontransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			wt, ok := e.walletTxs[txid]
			if !ok {
				reply(nil, -5, "Invalid or non-wallet transaction id")
				return
			}
			confs, _ := wt["confirmations"].(int)
			if confs != 0 {
				reply(nil, -5, "Transaction not eligible for abandonment")
				return
			}
			reply(nil, 0, "")
		default:
			reply(nil, -32601, "unsupported: "+req.Method)
		}
	}))
	t.Cleanup(rpcSrv.Close)

	u, _ := url.Parse(rpcSrv.URL)
	port, _ := strconv.Atoi(u.Port())
	party := &restricted.Party{
		Node:   &restricted.Node{Chain: xchain.NewChain(xchain.NewRPC(u.Hostname(), port, "u", "p"), "w")},
		Policy: restricted.NewPolicy(policySrv.URL),
		AID:    e.aid,
		Key:    makerKey,
		Asset:  e.assetHex,
	}
	return e, party
}

func TestPlaceGatedOrderPersistsBeforeBroadcastAndResumeReconciles(t *testing.T) {
	makeTerms := func(e *gatedPlaceFakeEnv) restricted.GatedTerms {
		return restricted.GatedTerms{
			AssetB:   e.feeHex,
			Value:    600,
			RateNum:  2,
			RateDen:  1,
			MinLot:   100,
			Expiry:   uint32(time.Now().Add(2 * time.Hour).Unix()),
			FeeAsset: e.feeHex,
		}
	}

	t.Run("state_file_exists_before_sendrawtransaction", func(t *testing.T) {
		e, party := newGatedPlaceFakeEnv(t)
		dir := t.TempDir()
		var fileExistedAtBroadcast bool
		e.onBroadcast = func(txid string) {
			b, err := os.ReadFile(filepath.Join(dir, "gated-"+txid+".json"))
			if err != nil {
				return
			}
			var st gatedState
			if err := json.Unmarshal(b, &st); err != nil || st.Placed == nil {
				return
			}
			fileExistedAtBroadcast = st.Placed.Txid == txid && len(st.Placed.Inputs) == 2 && len(st.Placed.FeeInputs) == 1
		}
		cfg := gatedMakerConfig{stateDir: dir, rfaPerVb: 2}
		pl, st, err := placeGatedOrder(cfg, party, makeTerms(e), "offer-pre-bcast")
		if err != nil || pl == nil || st == nil {
			t.Fatalf("placeGatedOrder = (%+v, %+v, %v)", pl, st, err)
		}
		if !fileExistedAtBroadcast {
			t.Fatal("gated-<txid>.json was NOT written on disk before sendrawtransaction fired")
		}
	})

	t.Run("write_failure_prevents_broadcast_and_unlocks", func(t *testing.T) {
		e, party := newGatedPlaceFakeEnv(t)
		missingDir := filepath.Join(t.TempDir(), "does-not-exist")
		cfg := gatedMakerConfig{stateDir: missingDir, rfaPerVb: 2}
		pl, _, err := placeGatedOrder(cfg, party, makeTerms(e), "offer-write-fail")
		if err == nil || pl != nil {
			t.Fatalf("expected write failure, got (%+v, %v)", pl, err)
		}
		if e.broadcastCnt != 0 {
			t.Fatalf("sendrawtransaction called %d times after write failure, want 0", e.broadcastCnt)
		}
		if len(e.locked) != 0 {
			t.Fatalf("fee coin stayed locked after write failure: %+v", e.locked)
		}
	})

	t.Run("definite_rpc_rejection_removes_state_and_unlocks", func(t *testing.T) {
		e, party := newGatedPlaceFakeEnv(t)
		e.broadcastCode = -26
		e.broadcastErr = "min relay fee not met"
		dir := t.TempDir()
		cfg := gatedMakerConfig{stateDir: dir, rfaPerVb: 2}
		if _, _, err := placeGatedOrder(cfg, party, makeTerms(e), "offer-reject"); err == nil {
			t.Fatal("expected broadcast rejection")
		}
		matches, _ := filepath.Glob(filepath.Join(dir, "gated-*.json"))
		if len(matches) != 0 {
			t.Fatalf("expected state file removed on definite rejection, found %v", matches)
		}
		if len(e.locked) != 0 {
			t.Fatalf("fee coin stayed locked after definite rejection: %+v", e.locked)
		}
	})

	t.Run("ambiguous_error_keeps_state_and_crash_before_broadcast_reconciles_in_resumeGated", func(t *testing.T) {
		e, party := newGatedPlaceFakeEnv(t)
		e.broadcastDrop = true
		dir := t.TempDir()
		terms := makeTerms(e)
		cfg := gatedMakerConfig{stateDir: dir, rfaPerVb: 2}
		if _, _, err := placeGatedOrder(cfg, party, terms, "offer-ambiguous"); err == nil {
			t.Fatal("expected transport error")
		}
		matches, _ := filepath.Glob(filepath.Join(dir, "gated-*.json"))
		if len(matches) != 1 {
			t.Fatalf("expected 1 retained gated state file, found %v", matches)
		}
		if len(e.locked) == 0 {
			t.Fatal("fee coin must remain locked on ambiguous transport error")
		}

		// Before expiry: resumeGated keeps order outstanding.
		e.broadcastDrop = false
		if owed := resumeGated(cfg, party); owed != 1 {
			t.Fatalf("before expiry resumeGated owed = %d, want 1", owed)
		}

		// After expiry: resumeGated broadcasts conflicting self-spend of feeIn and stays owed until buried!
		e.mu.Lock()
		e.medianTime = int64(terms.Expiry) + 600
		e.mu.Unlock()
		if owed := resumeGated(cfg, party); owed != 1 {
			t.Fatalf("after expiry before self-spend burial resumeGated owed = %d, want 1", owed)
		}
		if len(e.broadcastTxs) != 1 {
			t.Fatalf("expected 1 conflicting self-spend broadcast, got %d", len(e.broadcastTxs))
		}
		if len(e.locked) == 0 {
			t.Fatal("fee coin lock must stay intact while self-spend awaits burial")
		}
		respendTxid := e.broadcastTxs[0].TxHash().String()

		// While self-spend is unconfirmed in mempool: stays owed without broadcasting a second time!
		if owed := resumeGated(cfg, party); owed != 1 {
			t.Fatalf("while self-spend unconfirmed resumeGated owed = %d, want 1", owed)
		}
		if len(e.broadcastTxs) != 1 {
			t.Fatalf("must not rebroadcast self-spend while in mempool, got %d", len(e.broadcastTxs))
		}

		// Bury the self-spend RefundDepth deep: now resumeGated marks Ended cleanly!
		e.mu.Lock()
		delete(e.mempool, respendTxid)
		e.tip = 30
		e.blocks[22] = "blk-22"
		e.blockHeaders["blk-22"] = map[string]interface{}{"height": 22, "confirmations": 9}
		e.blockBodies["blk-22"] = map[string]interface{}{
			"hash": "blk-22",
			"tx": []map[string]interface{}{
				{
					"txid": respendTxid,
					"vin":  []map[string]interface{}{{"txid": e.feeInTxid, "vout": 0}},
				},
			},
		}
		e.mu.Unlock()
		if owed := resumeGated(cfg, party); owed != 0 {
			t.Fatalf("after buried self-spend resumeGated owed = %d, want 0", owed)
		}
		raw, _ := os.ReadFile(matches[0])
		var st gatedState
		_ = json.Unmarshal(raw, &st)
		if !strings.Contains(st.Ended, "never landed") {
			t.Fatalf("unexpected ended reason: %+v", st)
		}
	})

	t.Run("crash_after_broadcast_refunds_remainder_in_resumeGated", func(t *testing.T) {
		e, party := newGatedPlaceFakeEnv(t)
		dir := t.TempDir()
		terms := makeTerms(e)
		cfg := gatedMakerConfig{stateDir: dir, rfaPerVb: 2}
		pl, _, err := placeGatedOrder(cfg, party, terms, "offer-after-bcast")
		if err != nil || pl == nil {
			t.Fatalf("placeGatedOrder: %v", err)
		}
		// Advance past expiry and run resumeGated: should broadcast refund cleanly!
		e.mu.Lock()
		e.medianTime = int64(terms.Expiry) + 600
		e.mu.Unlock()
		if owed := resumeGated(cfg, party); owed != 0 {
			t.Fatalf("resumeGated after broadcast owed = %d, want 0", owed)
		}
		if len(e.broadcastTxs) != 2 {
			t.Fatalf("expected 2 broadcasts (placement + refund), got %d", len(e.broadcastTxs))
		}
		raw, _ := os.ReadFile(filepath.Join(dir, "gated-"+pl.Txid+".json"))
		var st gatedState
		_ = json.Unmarshal(raw, &st)
		if st.Refund == "" || st.Ended == "" {
			t.Fatalf("expected refund txid + ended, got %+v", st)
		}
	})

	t.Run("reserve_lock_failure_on_resume_does_not_block_gated_refund", func(t *testing.T) {
		e, party := newGatedPlaceFakeEnv(t)
		dir := t.TempDir()
		terms := makeTerms(e)
		cfg := gatedMakerConfig{stateDir: dir, rfaPerVb: 2}
		pl, _, err := placeGatedOrder(cfg, party, terms, "offer-res-lock-fail")
		if err != nil || pl == nil {
			t.Fatalf("placeGatedOrder: %v", err)
		}
		// Simulate crash between broadcast and persistent reserve lock (ReserveLockPending=true)
		// followed by lockunspent(false) failing with -8 expected unspent output on resume.
		p := filepath.Join(dir, "gated-"+pl.Txid+".json")
		raw, _ := os.ReadFile(p)
		var st gatedState
		_ = json.Unmarshal(raw, &st)
		st.ReserveLockPending = true
		if err := writeGatedState(dir, &st); err != nil {
			t.Fatal(err)
		}
		e.mu.Lock()
		e.lockFalseErr = "Invalid parameter, expected unspent output"
		e.medianTime = int64(terms.Expiry) + 600
		e.mu.Unlock()

		if owed := resumeGated(cfg, party); owed != 0 {
			t.Fatalf("resumeGated must proceed to RefundGatedAt when reserve lock fails, got owed=%d", owed)
		}
		if len(e.broadcastTxs) != 2 {
			t.Fatalf("expected 2 broadcasts (placement + refund), got %d", len(e.broadcastTxs))
		}
	})
}
