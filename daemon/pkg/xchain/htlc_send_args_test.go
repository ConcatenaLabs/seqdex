package xchain

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The Sequentia HTLC lock names its fee asset, sets locktime 0, and disables
// opt-in RBF (replaceable false) so it stays final and non-replaceable across a
// Bitcoin-driven Sequentia reorganization.
func TestHTLCLockArgs(t *testing.T) {
	eurx := "e39685e718516156679088d9400d11a1eb82bf7cc27c5b9f5a614b8c91246d13"

	got := htlcLockArgs("XP2SH", "14.46694409", eurx)
	want := htlcLockRPCArgs{
		Outputs:     []map[string]interface{}{{"XP2SH": "14.46694409", "asset": eurx}},
		Locktime:    0,
		Replaceable: false,
		FundOptions: map[string]interface{}{"replaceable": false, "lockUnspents": false, "fee_asset": eurx},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("issued asset: got %#v, want %#v", got, want)
	}

	for _, pegged := range []string{"", "bitcoin"} {
		got = htlcLockArgs("XP2SH", "0.5", pegged)
		want = htlcLockRPCArgs{
			Outputs:     []map[string]interface{}{{"XP2SH": "0.5"}},
			Locktime:    0,
			Replaceable: false,
			FundOptions: map[string]interface{}{"replaceable": false, "lockUnspents": false, "fee_asset": "bitcoin"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("pegged asset %q: got %#v, want %#v", pegged, got, want)
		}
		if _, hasAsset := got.Outputs[0]["asset"]; hasAsset {
			t.Fatalf("pegged asset %q must omit \"asset\" key", pegged)
		}
	}
}

type mockLockRPC struct {
	mu               sync.Mutex
	peggedAsset      string
	labels           map[string]string
	signComplete     bool
	signErrMsg       string
	decodeTxid       string
	sendTxid         string
	sendTransportErr bool
	sendRPCErrOnce   bool
	sendAcceptOnFail bool
	fundedAsset      string
	fundedValue      string
	decodeLock       uint32
	decodeSeqs       []uint32 // nil defaults to [0xfffffffe]
	decodeBlind      bool
	parentUnconf     bool
	parentRBF        bool
	priorTxid        string
	priorSpent       bool
	priorAsset       string
	priorValue       string
	priorLocktime    uint32
	priorSeq         uint32 // 0 defaults to 0xfffffffe
	fundDelay        time.Duration
	fundCount        int
	sendCount        int
	calls            []string
	createParams     []interface{}
	fundParams       []interface{}
	blindParams      []interface{}
}

func (m *mockLockRPC) chain(t *testing.T) *Chain {
	t.Helper()
	const p2sh = "XP2SH_ADDR"
	const spk = "a91400112233445566778899aabbccddeeff0011223387"
	const parentTxid = "1111111111111111111111111111111111111111111111111111111111111111"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string        `json:"method"`
			Params []interface{} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode rpc request: %v", err)
			return
		}
		m.mu.Lock()
		m.calls = append(m.calls, req.Method)
		delay := m.fundDelay
		m.mu.Unlock()

		var result interface{}
		var rpcErr interface{}
		switch req.Method {
		case "getsidechaininfo":
			m.mu.Lock()
			pa := m.peggedAsset
			if pa == "" {
				pa = "b2e15d0d7a0c94e4e2ce0fe6e8691b9e451377f6e46e8045a86f7c4b5d4f0f23"
			}
			m.mu.Unlock()
			result = map[string]interface{}{"pegged_asset": pa}
		case "decodescript":
			result = map[string]interface{}{"p2sh": p2sh}
		case "validateaddress":
			result = map[string]interface{}{"scriptPubKey": spk}
		case "listtransactions":
			m.mu.Lock()
			ptx := m.priorTxid
			m.mu.Unlock()
			if ptx != "" {
				result = []map[string]interface{}{{"txid": ptx, "address": p2sh, "category": "send"}}
			} else {
				result = []interface{}{}
			}
		case "gettxout":
			m.mu.Lock()
			ptx := m.priorTxid
			spent := m.priorSpent
			unconf := m.parentUnconf
			m.mu.Unlock()
			argTxid, _ := req.Params[0].(string)
			if argTxid == parentTxid {
				confs := int64(3)
				if unconf {
					confs = 0
				}
				result = map[string]interface{}{"confirmations": confs}
			} else if !spent && argTxid == ptx && ptx != "" {
				result = map[string]interface{}{"confirmations": 0}
			} else {
				result = nil
			}
		case "scantxoutset":
			result = map[string]interface{}{"success": true, "unspents": []interface{}{}}
		case "dumpassetlabels":
			m.mu.Lock()
			result = m.labels
			m.mu.Unlock()
		case "createrawtransaction":
			m.mu.Lock()
			m.createParams = req.Params
			m.mu.Unlock()
			result = "rawhex00"
		case "fundrawtransaction":
			if delay > 0 {
				time.Sleep(delay)
			}
			m.mu.Lock()
			m.fundCount++
			m.fundParams = req.Params
			m.mu.Unlock()
			result = map[string]interface{}{"hex": "fundedhex00"}
		case "blindrawtransaction":
			m.mu.Lock()
			m.blindParams = req.Params
			m.mu.Unlock()
			result = "blindedhex00"
		case "signrawtransactionwithwallet":
			m.mu.Lock()
			res := map[string]interface{}{"hex": "signedhex00", "complete": m.signComplete}
			if m.signErrMsg != "" {
				res["errors"] = []map[string]interface{}{{"error": m.signErrMsg}}
			}
			m.mu.Unlock()
			result = res
		case "decoderawtransaction":
			m.mu.Lock()
			seqs := m.decodeSeqs
			if len(seqs) == 0 {
				seqs = []uint32{0xfffffffe}
			}
			vins := make([]map[string]interface{}, len(seqs))
			for i, s := range seqs {
				vins[i] = map[string]interface{}{"txid": parentTxid, "vout": 0, "sequence": s}
			}
			vout := map[string]interface{}{
				"n":            1,
				"scriptPubKey": map[string]interface{}{"hex": spk},
			}
			if !m.decodeBlind {
				vout["value"] = json.Number(m.fundedValue)
				vout["asset"] = m.fundedAsset
			}
			dtx := m.decodeTxid
			if dtx == "" {
				dtx = m.sendTxid
			}
			result = map[string]interface{}{
				"txid":     dtx,
				"locktime": m.decodeLock,
				"vin":      vins,
				"vout":     []map[string]interface{}{vout},
			}
			m.mu.Unlock()
		case "getmempoolentry":
			m.mu.Lock()
			rbf := m.parentRBF
			m.mu.Unlock()
			result = map[string]interface{}{"bip125-replaceable": rbf}
		case "sendrawtransaction":
			m.mu.Lock()
			m.sendCount++
			if m.sendTransportErr {
				m.sendTransportErr = false
				if m.sendAcceptOnFail {
					m.priorTxid = m.sendTxid
					m.priorAsset = m.fundedAsset
					m.priorValue = m.fundedValue
				}
				m.mu.Unlock()
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			if m.sendRPCErrOnce {
				m.sendRPCErrOnce = false
				rpcErr = map[string]interface{}{"code": -25, "message": "bad-txns-inputs-missingorspent"}
			} else {
				txid := m.sendTxid
				if txid != "" && m.priorTxid == "" {
					m.priorTxid = txid
					m.priorAsset = m.fundedAsset
					m.priorValue = m.fundedValue
				}
				result = txid
			}
			m.mu.Unlock()
		case "getrawtransaction":
			m.mu.Lock()
			argTxid, _ := req.Params[0].(string)
			verbose := true
			if len(req.Params) > 1 {
				if vb, ok := req.Params[1].(bool); ok {
					verbose = vb
				}
			}
			if argTxid == parentTxid {
				confs := int64(3)
				if m.parentUnconf {
					confs = 0
				}
				m.mu.Unlock()
				result = map[string]interface{}{"confirmations": confs}
			} else if !verbose {
				// Probe for whether a rejected txid exists on-chain/mempool.
				if argTxid != "" && argTxid == m.priorTxid {
					m.mu.Unlock()
					result = "02000000"
				} else {
					m.mu.Unlock()
					rpcErr = map[string]interface{}{"code": -5, "message": "No such mempool or blockchain transaction"}
				}
			} else {
				val := m.fundedValue
				asset := m.fundedAsset
				lt := uint32(0)
				pseq := uint32(0xfffffffe)
				if argTxid == m.priorTxid {
					if m.priorValue != "" {
						val = m.priorValue
						asset = m.priorAsset
					}
					lt = m.priorLocktime
					if m.priorSeq != 0 {
						pseq = m.priorSeq
					}
				}
				m.mu.Unlock()
				result = map[string]interface{}{
					"locktime": lt,
					"vin":      []map[string]interface{}{{"sequence": pseq}},
					"vout": []map[string]interface{}{
						{
							"value":        json.Number(val),
							"asset":        asset,
							"n":            1,
							"scriptPubKey": map[string]interface{}{"hex": spk},
						},
					},
				}
			}
		default:
			t.Errorf("unexpected RPC method %q", req.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"result": result, "error": rpcErr})
	}))
	t.Cleanup(srv.Close)

	u, _ := url.Parse(srv.URL)
	host, portStr, _ := strings.Cut(u.Host, ":")
	port, _ := strconv.Atoi(portStr)
	return NewChain(NewRPC(host, port, "u", "p"), "w")
}

func TestLockHTLCPipelineAndAssetResolution(t *testing.T) {
	eurx := "e39685e718516156679088d9400d11a1eb82bf7cc27c5b9f5a614b8c91246d13"
	pegged := "b2e15d0d7a0c94e4e2ce0fe6e8691b9e451377f6e46e8045a86f7c4b5d4f0f23"
	txid := strings.Repeat("ab", 32)

	t.Run("issued_64hex", func(t *testing.T) {
		m := &mockLockRPC{signComplete: true, sendTxid: txid, fundedAsset: eurx, fundedValue: "10"}
		got, err := m.chain(t).LockHTLC([]byte{0x51}, "10", strings.ToUpper(eurx))
		if err != nil {
			t.Fatalf("LockHTLC: %v", err)
		}
		if got.TxID != txid || got.Vout != 1 || got.Amount != 10*coin || got.AssetID != eurx {
			t.Fatalf("unexpected FundedHTLC: %+v", got)
		}
		// createrawtransaction([], [{"XP2SH_ADDR":"10","asset":eurx}], 0, false)
		if len(m.createParams) != 4 {
			t.Fatalf("createrawtransaction params len=%d, want 4", len(m.createParams))
		}
		outs := m.createParams[1].([]interface{})
		out0 := outs[0].(map[string]interface{})
		if out0["XP2SH_ADDR"] != "10" || out0["asset"] != eurx {
			t.Fatalf("createrawtransaction output: %#v", out0)
		}
		if m.createParams[2] != float64(0) || m.createParams[3] != false {
			t.Fatalf("createrawtransaction locktime/replaceable: %#v %#v", m.createParams[2], m.createParams[3])
		}
		// fundrawtransaction("rawhex00", {"replaceable":false,"fee_asset":eurx})
		fopts := m.fundParams[1].(map[string]interface{})
		if fopts["replaceable"] != false || fopts["fee_asset"] != eurx {
			t.Fatalf("fundrawtransaction options: %#v", fopts)
		}
		// blindrawtransaction("fundedhex00", true)
		if len(m.blindParams) != 2 || m.blindParams[0] != "fundedhex00" || m.blindParams[1] != true {
			t.Fatalf("blindrawtransaction params: %#v", m.blindParams)
		}
	})

	for _, label := range []string{"", "bitcoin"} {
		t.Run("pegged_"+label, func(t *testing.T) {
			m := &mockLockRPC{signComplete: true, sendTxid: txid, fundedAsset: pegged, fundedValue: "0.5"}
			got, err := m.chain(t).LockHTLC([]byte{0x51}, "0.5", label)
			if err != nil {
				t.Fatalf("LockHTLC(%q): %v", label, err)
			}
			if got.AssetID != pegged || got.Amount != coin/2 {
				t.Fatalf("unexpected FundedHTLC: %+v", got)
			}
			outs := m.createParams[1].([]interface{})
			out0 := outs[0].(map[string]interface{})
			if _, hasAsset := out0["asset"]; hasAsset {
				t.Fatalf("pegged lock must omit asset key, got %#v", out0)
			}
			if m.createParams[2] != float64(0) || m.createParams[3] != false {
				t.Fatalf("createrawtransaction locktime/replaceable: %#v %#v", m.createParams[2], m.createParams[3])
			}
			fopts := m.fundParams[1].(map[string]interface{})
			if fopts["replaceable"] != false || fopts["fee_asset"] != "bitcoin" {
				t.Fatalf("fundrawtransaction options: %#v", fopts)
			}
		})
	}

	t.Run("human_label_resolved", func(t *testing.T) {
		m := &mockLockRPC{
			labels:       map[string]string{"bitcoin": pegged, "EURx": eurx},
			signComplete: true,
			sendTxid:     txid,
			fundedAsset:  eurx,
			fundedValue:  "25",
		}
		if _, err := m.chain(t).LockHTLC([]byte{0x51}, "25", "EURx"); err != nil {
			t.Fatalf("LockHTLC(EURx): %v", err)
		}
		outs := m.createParams[1].([]interface{})
		out0 := outs[0].(map[string]interface{})
		if out0["asset"] != eurx {
			t.Fatalf("resolved asset=%v, want %s", out0["asset"], eurx)
		}
		fopts := m.fundParams[1].(map[string]interface{})
		if fopts["fee_asset"] != eurx {
			t.Fatalf("resolved fee_asset=%v, want %s", fopts["fee_asset"], eurx)
		}
	})

	t.Run("unknown_label_rejected", func(t *testing.T) {
		m := &mockLockRPC{
			labels:       map[string]string{"bitcoin": pegged},
			signComplete: true,
			sendTxid:     txid,
		}
		_, err := m.chain(t).LockHTLC([]byte{0x51}, "25", "NO_SUCH_ASSET")
		if err == nil || !strings.Contains(err.Error(), "unknown asset label") {
			t.Fatalf("expected unknown asset label error, got %v", err)
		}
		if m.createParams != nil {
			t.Fatalf("createrawtransaction must not be called for unknown label")
		}
	})

	t.Run("incomplete_sign_rejected", func(t *testing.T) {
		m := &mockLockRPC{
			signComplete: false,
			signErrMsg:   "missing private key",
			sendTxid:     txid,
		}
		_, err := m.chain(t).LockHTLC([]byte{0x51}, "1", "")
		if err == nil || !strings.Contains(err.Error(), "missing private key") {
			t.Fatalf("expected incomplete sign error, got %v", err)
		}
		for _, c := range m.calls {
			if c == "sendrawtransaction" {
				t.Fatalf("sendrawtransaction must not be called when signing is incomplete")
			}
		}
	})

	t.Run("empty_txid_rejected", func(t *testing.T) {
		m := &mockLockRPC{
			signComplete: true,
			decodeTxid:   txid,
			sendTxid:     "",
			fundedAsset:  pegged,
			fundedValue:  "1",
		}
		_, err := m.chain(t).LockHTLC([]byte{0x51}, "1", "")
		if err == nil || !strings.Contains(err.Error(), "empty txid") {
			t.Fatalf("expected empty txid error, got %v", err)
		}
	})

	t.Run("nonzero_locktime_refused_before_broadcast", func(t *testing.T) {
		m := &mockLockRPC{
			signComplete: true,
			sendTxid:     txid,
			fundedAsset:  eurx,
			fundedValue:  "10",
			decodeLock:   64,
		}
		_, err := m.chain(t).LockHTLC([]byte{0x51}, "10", eurx)
		if err == nil || !strings.Contains(err.Error(), "non-zero locktime") {
			t.Fatalf("expected non-zero locktime refusal, got %v", err)
		}
		if m.sendCount != 0 {
			t.Fatalf("sendrawtransaction called %d times, want 0", m.sendCount)
		}
	})

	t.Run("rbf_sequence_refused_before_broadcast", func(t *testing.T) {
		m := &mockLockRPC{
			signComplete: true,
			sendTxid:     txid,
			fundedAsset:  eurx,
			fundedValue:  "10",
			decodeSeqs:   []uint32{0xffffffff, 0xfffffffd},
		}
		_, err := m.chain(t).LockHTLC([]byte{0x51}, "10", eurx)
		if err == nil || !strings.Contains(err.Error(), "signals RBF") {
			t.Fatalf("expected RBF sequence refusal, got %v", err)
		}
		if m.sendCount != 0 {
			t.Fatalf("sendrawtransaction called %d times, want 0", m.sendCount)
		}
	})

	t.Run("pegged_wrong_asset_refused_before_broadcast", func(t *testing.T) {
		m := &mockLockRPC{
			peggedAsset:  pegged,
			signComplete: true,
			sendTxid:     txid,
			fundedAsset:  eurx, // wrong asset for a pegged bitcoin lock
			fundedValue:  "0.5",
		}
		_, err := m.chain(t).LockHTLC([]byte{0x51}, "0.5", "")
		if err == nil || !strings.Contains(err.Error(), "asset") {
			t.Fatalf("expected pegged asset mismatch refusal, got %v", err)
		}
		if m.sendCount != 0 {
			t.Fatalf("sendrawtransaction called %d times, want 0", m.sendCount)
		}
	})

	t.Run("prior_nonfinal_lock_refused", func(t *testing.T) {
		m := &mockLockRPC{
			priorTxid:     txid,
			priorAsset:    eurx,
			priorValue:    "10",
			priorLocktime: 42,
		}
		_, err := m.chain(t).LockHTLC([]byte{0x51}, "10", eurx)
		if err == nil || !strings.Contains(err.Error(), "non-zero locktime") {
			t.Fatalf("expected prior non-zero locktime refusal, got %v", err)
		}

		m2 := &mockLockRPC{
			priorTxid:  txid,
			priorAsset: eurx,
			priorValue: "10",
			priorSeq:   0xfffffffd,
		}
		_, err = m2.chain(t).LockHTLC([]byte{0x51}, "10", eurx)
		if err == nil || !strings.Contains(err.Error(), "signals RBF") {
			t.Fatalf("expected prior RBF sequence refusal, got %v", err)
		}
	})

	t.Run("send_timeout_retry_rebroadcasts_same_tx_without_refunding", func(t *testing.T) {
		m := &mockLockRPC{
			signComplete:     true,
			sendTxid:         txid,
			sendTransportErr: true,
			fundedAsset:      eurx,
			fundedValue:      "10",
		}
		ch := m.chain(t)
		if _, err := ch.LockHTLC([]byte{0x51}, "10", eurx); err == nil {
			t.Fatalf("expected simulated transport error on first call")
		}
		got, err := ch.LockHTLC([]byte{0x51}, "10", eurx)
		if err != nil {
			t.Fatalf("retry LockHTLC failed: %v", err)
		}
		if got.TxID != txid {
			t.Fatalf("retry txid=%s, want %s", got.TxID, txid)
		}
		if m.fundCount != 1 {
			t.Fatalf("fundrawtransaction called %d times across timeout retry, want 1", m.fundCount)
		}
		if m.sendCount != 2 {
			t.Fatalf("sendrawtransaction called %d times across timeout retry, want 2", m.sendCount)
		}
	})

	t.Run("send_transport_error_recovers_if_already_accepted", func(t *testing.T) {
		m := &mockLockRPC{
			signComplete:     true,
			sendTxid:         txid,
			sendTransportErr: true,
			sendAcceptOnFail: true,
			fundedAsset:      eurx,
			fundedValue:      "10",
		}
		got, err := m.chain(t).LockHTLC([]byte{0x51}, "10", eurx)
		if err != nil {
			t.Fatalf("expected recovery via gettxout, got err: %v", err)
		}
		if got.TxID != txid || got.Amount != 10*coin {
			t.Fatalf("unexpected recovered FundedHTLC: %+v", got)
		}
	})

	t.Run("definite_rpc_rejection_drops_cache_for_fresh_retry", func(t *testing.T) {
		m := &mockLockRPC{
			signComplete:   true,
			sendTxid:       txid,
			sendRPCErrOnce: true,
			fundedAsset:    eurx,
			fundedValue:    "10",
		}
		ch := m.chain(t)
		if _, err := ch.LockHTLC([]byte{0x51}, "10", eurx); err == nil || !strings.Contains(err.Error(), "missingorspent") {
			t.Fatalf("expected definite rpc rejection, got %v", err)
		}
		got, err := ch.LockHTLC([]byte{0x51}, "10", eurx)
		if err != nil {
			t.Fatalf("fresh retry after definite rejection failed: %v", err)
		}
		if got.TxID != txid {
			t.Fatalf("retry txid=%s, want %s", got.TxID, txid)
		}
		if m.fundCount != 2 {
			t.Fatalf("fundrawtransaction called %d times after definite rejection, want 2", m.fundCount)
		}
	})

	t.Run("spent_prior_htlc_refused_without_refunding", func(t *testing.T) {
		m := &mockLockRPC{
			priorTxid:   txid,
			priorSpent:  true,
			priorAsset:  eurx,
			priorValue:  "10",
			fundedAsset: eurx,
			fundedValue: "10",
		}
		_, err := m.chain(t).LockHTLC([]byte{0x51}, "10", eurx)
		if err == nil || !strings.Contains(err.Error(), "already funded") {
			t.Fatalf("expected spent prior HTLC refusal, got %v", err)
		}
		if m.fundCount != 0 || m.sendCount != 0 {
			t.Fatalf("must not fund or broadcast for spent prior HTLC: fund=%d send=%d", m.fundCount, m.sendCount)
		}
	})

	t.Run("inherited_rbf_unconfirmed_parent_refused_before_broadcast", func(t *testing.T) {
		m := &mockLockRPC{
			signComplete: true,
			sendTxid:     txid,
			fundedAsset:  eurx,
			fundedValue:  "10",
			parentUnconf: true,
			parentRBF:    true,
		}
		_, err := m.chain(t).LockHTLC([]byte{0x51}, "10", eurx)
		if err == nil || !strings.Contains(err.Error(), "unconfirmed replaceable ancestor") {
			t.Fatalf("expected inherited RBF ancestor refusal, got %v", err)
		}
		if m.sendCount != 0 {
			t.Fatalf("sendrawtransaction called %d times, want 0", m.sendCount)
		}
	})

	t.Run("blinded_output_refused_before_broadcast", func(t *testing.T) {
		m := &mockLockRPC{
			signComplete: true,
			sendTxid:     txid,
			fundedAsset:  eurx,
			fundedValue:  "10",
			decodeBlind:  true,
		}
		_, err := m.chain(t).LockHTLC([]byte{0x51}, "10", eurx)
		if err == nil || !strings.Contains(err.Error(), "blinded or has unexpected") {
			t.Fatalf("expected blinded output refusal, got %v", err)
		}
		if m.sendCount != 0 {
			t.Fatalf("sendrawtransaction called %d times, want 0", m.sendCount)
		}
	})

	t.Run("prior_wrong_amount_or_asset_refused", func(t *testing.T) {
		m := &mockLockRPC{
			priorTxid:  txid,
			priorAsset: eurx,
			priorValue: "9",
		}
		_, err := m.chain(t).LockHTLC([]byte{0x51}, "10", eurx)
		if err == nil || !strings.Contains(err.Error(), "amount") {
			t.Fatalf("expected prior amount mismatch error, got %v", err)
		}

		m2 := &mockLockRPC{
			priorTxid:  txid,
			priorAsset: pegged,
			priorValue: "10",
		}
		_, err = m2.chain(t).LockHTLC([]byte{0x51}, "10", eurx)
		if err == nil || !strings.Contains(err.Error(), "asset") {
			t.Fatalf("expected prior asset mismatch error, got %v", err)
		}
	})

	t.Run("concurrent_calls_serialize_to_single_broadcast", func(t *testing.T) {
		m := &mockLockRPC{
			signComplete: true,
			sendTxid:     txid,
			fundedAsset:  eurx,
			fundedValue:  "10",
			fundDelay:    25 * time.Millisecond,
		}
		ch := m.chain(t)
		var wg sync.WaitGroup
		errs := make(chan error, 2)
		res := make(chan *FundedHTLC, 2)
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				f, err := ch.LockHTLC([]byte{0x51}, "10", eurx)
				if err != nil {
					errs <- err
					return
				}
				res <- f
			}()
		}
		wg.Wait()
		close(errs)
		close(res)
		for err := range errs {
			t.Fatalf("concurrent LockHTLC failed: %v", err)
		}
		if m.sendCount != 1 {
			t.Fatalf("sendrawtransaction called %d times for 2 concurrent calls, want 1", m.sendCount)
		}
		var got []*FundedHTLC
		for f := range res {
			got = append(got, f)
		}
		if len(got) != 2 || *got[0] != *got[1] {
			t.Fatalf("concurrent calls returned different outputs: %+v", got)
		}
	})
}

// TestLockHTLCFinalityRegtest exercises Chain.LockHTLC against a live regtest
// sequentiad (transparent or confidential wallet) for issued assets and pegged
// bitcoin, asserting locktime == 0, every vin[i].sequence >= 0xfffffffe, and
// idempotent re-calls.
//
// Env:
//
//	SEQDEX_LOCKHTLC_REGTEST_RPC=127.0.0.1:<port>:<user>:<pass>
//	SEQDEX_LOCKHTLC_REGTEST_WALLET=<wallet> (default "w")
//	SEQDEX_LOCKHTLC_REGTEST_ASSET=<64-hex issued asset>
func TestLockHTLCFinalityRegtest(t *testing.T) {
	spec := os.Getenv("SEQDEX_LOCKHTLC_REGTEST_RPC")
	if spec == "" {
		t.Skip("SEQDEX_LOCKHTLC_REGTEST_RPC not set")
	}
	parts := strings.SplitN(spec, ":", 4)
	if len(parts) != 4 {
		t.Fatalf("invalid SEQDEX_LOCKHTLC_REGTEST_RPC %q", spec)
	}
	port, err := strconv.Atoi(parts[1])
	if err != nil {
		t.Fatalf("invalid port in SEQDEX_LOCKHTLC_REGTEST_RPC: %v", err)
	}
	wallet := os.Getenv("SEQDEX_LOCKHTLC_REGTEST_WALLET")
	if wallet == "" {
		wallet = "w"
	}
	issuedAsset := os.Getenv("SEQDEX_LOCKHTLC_REGTEST_ASSET")

	c := NewChain(NewRPC(parts[0], port, parts[2], parts[3]), wallet)
	peggedAsset, err := c.PeggedAsset()
	if err != nil {
		t.Fatalf("PeggedAsset: %v", err)
	}

	assertFinal := func(t *testing.T, txid string) {
		t.Helper()
		var raw struct {
			Locktime uint32 `json:"locktime"`
			Vin      []struct {
				Sequence uint32 `json:"sequence"`
			} `json:"vin"`
			Vout []struct {
				Value           json.Number `json:"value"`
				ValueCommitment string      `json:"valuecommitment"`
				Asset           string      `json:"asset"`
				ScriptPubKey    struct {
					Type string `json:"type"`
				} `json:"scriptPubKey"`
			} `json:"vout"`
		}
		if err := c.RPC().Call(&raw, "getrawtransaction", txid, true); err != nil {
			t.Fatalf("getrawtransaction %s: %v", txid, err)
		}
		if raw.Locktime != 0 {
			t.Fatalf("tx %s locktime=%d, want 0", txid, raw.Locktime)
		}
		if len(raw.Vin) == 0 {
			t.Fatalf("tx %s has no inputs", txid)
		}
		seqs := make([]string, len(raw.Vin))
		for i, in := range raw.Vin {
			seqs[i] = "0x" + strconv.FormatUint(uint64(in.Sequence), 16)
			if in.Sequence < 0xfffffffe {
				t.Fatalf("tx %s vin[%d] sequence %s < 0xfffffffe", txid, i, seqs[i])
			}
		}
		blindedOutputs := 0
		for _, o := range raw.Vout {
			if o.ValueCommitment != "" {
				blindedOutputs++
			}
		}
		t.Logf("tx %s: locktime=%d vin.sequence=%v vouts=%d blinded_outputs=%d",
			txid, raw.Locktime, seqs, len(raw.Vout), blindedOutputs)
	}

	freshScript := func() []byte {
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			t.Fatalf("rand: %v", err)
		}
		// <16-byte salt> OP_DROP OP_TRUE
		return append(append([]byte{byte(len(salt))}, salt...), 0x75, 0x51)
	}

	cases := []struct {
		name      string
		script    []byte
		amount    string
		assetArg  string
		wantAsset string
		wantAtoms uint64
	}{
		{name: "pegged_empty", script: freshScript(), amount: "0.5", assetArg: "", wantAsset: peggedAsset, wantAtoms: coin / 2},
		{name: "pegged_bitcoin", script: freshScript(), amount: "0.25", assetArg: "bitcoin", wantAsset: peggedAsset, wantAtoms: coin / 4},
	}
	if issuedAsset != "" {
		cases = append(cases, struct {
			name      string
			script    []byte
			amount    string
			assetArg  string
			wantAsset string
			wantAtoms uint64
		}{name: "issued_asset", script: freshScript(), amount: "10", assetArg: issuedAsset, wantAsset: issuedAsset, wantAtoms: 10 * coin})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			funded, err := c.LockHTLC(tc.script, tc.amount, tc.assetArg)
			if err != nil {
				t.Fatalf("LockHTLC: %v", err)
			}
			if funded.Amount != tc.wantAtoms || funded.AssetID != tc.wantAsset {
				t.Fatalf("got amount=%d asset=%s, want amount=%d asset=%s", funded.Amount, funded.AssetID, tc.wantAtoms, tc.wantAsset)
			}
			assertFinal(t, funded.TxID)

			// Idempotency: calling LockHTLC again for the same redeemScript adopts the existing output.
			again, err := c.LockHTLC(tc.script, tc.amount, tc.assetArg)
			if err != nil {
				t.Fatalf("second LockHTLC: %v", err)
			}
			if *again != *funded {
				t.Fatalf("idempotency mismatch: first=%+v second=%+v", *funded, *again)
			}
		})
	}
}
