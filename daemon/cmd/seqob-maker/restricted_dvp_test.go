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

	"github.com/vulpemventures/go-elements/transaction"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/client"
	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

func TestBuildRestrictedDvPOfferMinAnchorDepth(t *testing.T) {
	var policyX [32]byte
	policyX[0] = 0x42
	assetB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	assetA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	for _, tc := range []struct {
		name       string
		configured uint32
		want       uint32
	}{
		{"zero floors at default", 0, client.DefaultDvPAnchorDepth},
		{"one floors at default", 1, client.DefaultDvPAnchorDepth},
		{"default kept", client.DefaultDvPAnchorDepth, client.DefaultDvPAnchorDepth},
		{"higher depth preserved", 6, 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := restrictedMakerConfig{
				cross: crossMakerConfig{
					asset:     assetA,
					side:      "buy",
					assetAmt:  100,
					btcAmt:    20_000_000,
					expiry:    time.Hour,
					minAnchor: tc.configured,
				},
				policyServer: "http://127.0.0.1:8080",
				aid:          "maker-aid",
			}
			o := buildRestrictedDvPOffer(cfg, assetB, "ert1qtest", policyX)
			if got := o.GetMinAnchorDepth(); got != tc.want {
				t.Fatalf("offer MinAnchorDepth = %d, want %d", got, tc.want)
			}
			if got := restrictedDvPMinAnchorDepth(cfg.cross.minAnchor); got != tc.want {
				t.Fatalf("restrictedDvPMinAnchorDepth(%d) = %d, want %d", tc.configured, got, tc.want)
			}
		})
	}
}

func TestWriteAndLockRestrictedDvPSession(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{"", ".", "..", "a/b", "a\\b", "../escape", "foo..bar"} {
		if err := writeRestrictedDvPStateErr(dir, bad, &client.RestrictedDvPState{Txid: "x"}); err == nil {
			t.Fatalf("expected invalid sid %q refused by writeRestrictedDvPStateErr", bad)
		}
		if _, ok, err := runLockedRestrictedDvPLift(dir, bad, func() (string, bool, error) { return "tx", true, nil }); err == nil || ok {
			t.Fatalf("expected invalid sid %q refused by runLockedRestrictedDvPLift", bad)
		}
	}

	unlock, err := lockRestrictedDvPSession(dir, "busy")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	called := 0
	if _, ok, err := runLockedRestrictedDvPLift(dir, "busy", func() (string, bool, error) { called++; return "tx", true, nil }); err == nil || ok || called != 0 {
		t.Fatalf("expected held flock to fail closed, got ok=%v err=%v called=%d", ok, err, called)
	}

	want := &client.RestrictedDvPState{
		SessionID:    "good",
		Role:         "buyer",
		Txid:         strings.Repeat("11", 32),
		WaitDeadline: 1_800_000_000,
	}
	if err := writeRestrictedDvPStateErr(dir, "good", want); err != nil {
		t.Fatalf("writeRestrictedDvPStateErr: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "dvp-good.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got client.RestrictedDvPState
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Txid != want.Txid || got.Role != want.Role || got.WaitDeadline != want.WaitDeadline {
		t.Fatalf("round-trip mismatch: got %+v want %+v", got, want)
	}
	// Reused session ID must fail closed instead of overwriting existing recovery state!
	if _, ok, err := runLockedRestrictedDvPLift(dir, "good", func() (string, bool, error) { called++; return "tx", true, nil }); err == nil || ok || called != 0 {
		t.Fatalf("expected existing dvp-good.json to block reused sid, got ok=%v err=%v called=%d", ok, err, called)
	}
}

func TestResumeRestrictedDvPDirectoryAndSharedResume(t *testing.T) {
	var mu sync.Mutex
	assetBHex := strings.Repeat("bb", 32)
	feeHex := strings.Repeat("cc", 32)
	payTxid := strings.Repeat("71", 32)
	feeTxid := strings.Repeat("72", 32)
	paySPK := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x71}, 20)...)
	feeSPK := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x72}, 20)...)
	medianTime := int64(1_800_001_000)

	utxos := map[string]map[string]interface{}{
		payTxid + ":0": {"confirmations": 6, "value": json.Number("0.20000000"), "asset": assetBHex, "scriptPubKey": map[string]string{"hex": hex.EncodeToString(paySPK)}},
		feeTxid + ":0": {"confirmations": 6, "value": json.Number("0.05000000"), "asset": feeHex, "scriptPubKey": map[string]string{"hex": hex.EncodeToString(feeSPK)}},
	}
	locked := map[string]bool{payTxid + ":0": true}
	mempool := map[string]bool{}
	confirmed := map[string]string{}
	blocks := map[string]map[string]interface{}{}
	blockTxs := map[string][]map[string]interface{}{}
	var respendTxid string
	var respendVins []map[string]interface{}
	anchorHeight := int64(500)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     interface{}       `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		reply := func(res interface{}, code int, errMsg string) {
			w.Header().Set("Content-Type", "application/json")
			if errMsg != "" {
				if code == 0 {
					code = -5
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "error": map[string]interface{}{"code": code, "message": errMsg}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "result": res})
		}

		mu.Lock()
		defer mu.Unlock()

		switch req.Method {
		case "getblockchaininfo":
			reply(map[string]interface{}{"mediantime": medianTime}, 0, "")
		case "getbestblockhash":
			reply("tip-25", 0, "")
		case "getblockcount":
			reply(int64(25), 0, "")
		case "getblockhash":
			var h int64
			_ = json.Unmarshal(req.Params[0], &h)
			reply(fmt.Sprintf("blk-%d", h), 0, "")
		case "getblock":
			var bh string
			_ = json.Unmarshal(req.Params[0], &bh)
			reply(map[string]interface{}{"hash": bh, "tx": blockTxs[bh]}, 0, "")
		case "getfeeexchangerates":
			reply(map[string]int64{feeHex: 100_000_000}, 0, "")
		case "dumpassetlabels":
			reply(map[string]string{}, 0, "")
		case "getanchorstatus":
			reply(map[string]interface{}{"validateanchor": true, "tipheight": 25, "anchorheight": anchorHeight, "anchorstatus": "ok"}, 0, "")
		case "gettxout":
			var txid string
			var vout uint32
			_ = json.Unmarshal(req.Params[0], &txid)
			_ = json.Unmarshal(req.Params[1], &vout)
			reply(utxos[restricted.OutpointKey(txid, vout)], 0, "")
		case "listunspent":
			out := []map[string]interface{}{}
			if !locked[feeTxid+":0"] && utxos[feeTxid+":0"] != nil {
				out = append(out, map[string]interface{}{
					"txid": feeTxid, "vout": uint32(0), "asset": feeHex,
					"amount": json.Number("0.05000000"), "scriptPubKey": hex.EncodeToString(feeSPK),
					"spendable": true, "confirmations": 6,
				})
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
			for _, op := range ops {
				k := restricted.OutpointKey(op.Txid, op.Vout)
				if unlock {
					if utxos[k] == nil {
						reply(nil, -8, "Invalid parameter, expected unspent output")
						return
					}
					delete(locked, k)
				} else {
					locked[k] = true
				}
			}
			reply(true, 0, "")
		case "getnewaddress":
			reply("addr_1", 0, "")
		case "validateaddress":
			reply(map[string]interface{}{"isvalid": true, "scriptPubKey": hex.EncodeToString(paySPK)}, 0, "")
		case "signrawtransactionwithwallet":
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			tx, _ := transaction.NewTxFromHex(rawHex)
			for i := range tx.Inputs {
				tx.Inputs[i].Witness = [][]byte{bytes.Repeat([]byte{0xaa}, 64), bytes.Repeat([]byte{0x02}, 33)}
			}
			outHex, _ := tx.ToHex()
			reply(map[string]interface{}{"hex": outHex, "complete": true}, 0, "")
		case "sendrawtransaction":
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			tx, _ := transaction.NewTxFromHex(rawHex)
			id := tx.TxHash().String()
			respendTxid = id
			respendVins = nil
			mempool[id] = true
			for _, in := range tx.Inputs {
				op := restricted.InputOutpoint(in)
				delete(utxos, restricted.OutpointKey(op.Txid, op.Vout))
				respendVins = append(respendVins, map[string]interface{}{"txid": op.Txid, "vout": op.Vout})
			}
			reply(id, 0, "")
		case "getrawtransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if mempool[txid] {
				reply(map[string]interface{}{"txid": txid, "vin": respendVins}, 0, "")
				return
			}
			if bh, ok := confirmed[txid]; ok {
				reply(map[string]interface{}{"txid": txid, "blockhash": bh, "confirmations": 3, "vin": respendVins}, 0, "")
				return
			}
			reply(nil, -5, "No such mempool or blockchain transaction")
		case "getmempoolentry":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if mempool[txid] {
				reply(map[string]interface{}{"vsize": 300}, 0, "")
				return
			}
			reply(nil, -5, "Transaction not in mempool")
		case "getblockheader":
			var bh string
			_ = json.Unmarshal(req.Params[0], &bh)
			if hdr, ok := blocks[bh]; ok {
				reply(hdr, 0, "")
				return
			}
			reply(nil, -5, "Block not found")
		case "abandontransaction":
			reply(nil, -5, "Invalid or non-wallet transaction id")
		default:
			reply(nil, -32601, "unsupported: "+req.Method)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	party := &restricted.Party{Node: &restricted.Node{Chain: xchain.NewChain(xchain.NewRPC(u.Hostname(), port, "u", "p"), "w")}}
	bAsset, _ := restricted.ReverseHex(assetBHex)

	dir := t.TempDir()
	// 1. Already settled -> skipped.
	if err := writeRestrictedDvPStateErr(dir, "d1-done", &client.RestrictedDvPState{Role: "buyer", Txid: strings.Repeat("01", 32), Settled: true}); err != nil {
		t.Fatal(err)
	}
	// 2. Pending buyer trade past WaitDeadline -> respends on first pass, ends once respend finalizes!
	if err := writeRestrictedDvPStateErr(dir, "d2-expired", &client.RestrictedDvPState{
		Role:           "buyer",
		Asset:          strings.Repeat("aa", 32),
		AssetB:         assetBHex,
		FeeAsset:       feeHex,
		RfaPerVb:       2,
		MinAnchorDepth: 2,
		Txid:           strings.Repeat("02", 32),
		Inputs:         []restricted.Outpoint{{Txid: payTxid, Vout: 0}},
		PayingCoins:    []restricted.Coin{{Txid: payTxid, Vout: 0, Asset: bAsset, Value: 20_000_000, Script: paySPK}},
		WaitDeadline:   1_800_000_000,
	}); err != nil {
		t.Fatal(err)
	}

	cfg := restrictedMakerConfig{
		cross:    crossMakerConfig{stateDir: dir, minAnchor: 2},
		potAsset: feeHex,
		rfaPerVb: 2,
		resume:   true,
	}

	// Pass 1 via shared resumeRestricted (also reconciles dvp-*.json!): broadcasts respend, stays owed=1.
	if owed := resumeRestricted(cfg, party, func() (int64, error) { return medianTime, nil }, nil); owed != 1 {
		t.Fatalf("pass 1 resumeRestricted owed = %d, want 1", owed)
	}
	mu.Lock()
	rt := respendTxid
	if rt == "" {
		mu.Unlock()
		t.Fatal("expected respend to be broadcast on pass 1")
	}
	// Finalize the respend.
	delete(mempool, rt)
	confirmed[rt] = "blk-25"
	blocks["blk-25"] = map[string]interface{}{"height": 25, "confirmations": 3, "anchorheight": 500, "poscertified": true}
	anchorHeight = 502
	mu.Unlock()

	// Pass 2 via resumeRestrictedDvP directly: respend is final -> owed=0 and state marked Ended!
	if owed := resumeRestrictedDvP(cfg, party); owed != 0 {
		t.Fatalf("pass 2 resumeRestrictedDvP owed = %d, want 0", owed)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "dvp-d2-expired.json"))
	if err != nil {
		t.Fatal(err)
	}
	var st client.RestrictedDvPState
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if st.Pending() || !strings.Contains(st.Ended, rt) {
		t.Fatalf("expected ended state naming respend %s, got %+v", rt, st)
	}
}

func TestHasPendingDvPStateFailsClosedOnDirError(t *testing.T) {
	// Missing directory: no pending state, nil error.
	if ok, err := hasPendingDvPState(filepath.Join(t.TempDir(), "does-not-exist")); err != nil || ok {
		t.Fatalf("missing dir: want (false, nil), got (%v, %v)", ok, err)
	}
	// Empty directory: no pending state, nil error.
	dir := t.TempDir()
	if ok, err := hasPendingDvPState(dir); err != nil || ok {
		t.Fatalf("empty dir: want (false, nil), got (%v, %v)", ok, err)
	}
	// Pending file: reports true.
	if err := writeRestrictedDvPStateErr(dir, "pend", &client.RestrictedDvPState{Role: "buyer", Txid: strings.Repeat("aa", 32)}); err != nil {
		t.Fatal(err)
	}
	if ok, err := hasPendingDvPState(dir); err != nil || !ok {
		t.Fatalf("pending file: want (true, nil), got (%v, %v)", ok, err)
	}
	// Non-directory path causes ReadDir error (ENOTDIR): MUST propagate error, never fail open.
	notDir := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := hasPendingDvPState(notDir); err == nil {
		t.Fatal("expected error when state dir cannot be enumerated, got nil")
	}
}
