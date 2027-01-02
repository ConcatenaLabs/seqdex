package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/vulpemventures/go-elements/transaction"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

// --- Fake Elements + Policy env for sellerLockReserved persist-before-broadcast tests ---

type sellerPersistEnv struct {
	assetHex      string
	potAssetHex   string
	sellerAID     string
	buyerAID      string
	sellerKey     *btcec.PrivateKey
	buyerKey      *btcec.PrivateKey
	policyKey     *btcec.PrivateKey
	enclaveSPK    []byte
	genesis       [32]byte
	enclaveInTxid string
	feeInTxid     string

	mu            sync.Mutex
	medianTime    int64
	lockedWallet  map[string]bool
	broadcastCnt  int
	broadcastErr  string
	broadcastCode int
	broadcastDrop bool
	onBroadcast   func(txid string)
	mempool       map[string]bool
	blockHash     map[string]string
	addrSeq       int
	addrSPKs      map[string]string
}

func newSellerPersistEnv(t *testing.T) (*sellerPersistEnv, *restricted.Party) {
	t.Helper()
	sellerKey, _ := btcec.NewPrivateKey()
	buyerKey, _ := btcec.NewPrivateKey()
	policyKey, _ := btcec.NewPrivateKey()
	encTree, err := covenant.EnclaveTree(restricted.XOnly(sellerKey), restricted.XOnly(policyKey), nil)
	if err != nil {
		t.Fatal(err)
	}
	genHex := strings.Repeat("11", 32)
	gen, _ := restricted.ReverseHex(genHex)
	e := &sellerPersistEnv{
		assetHex:      strings.Repeat("aa", 32),
		potAssetHex:   strings.Repeat("bb", 32),
		sellerAID:     "seller-aid",
		buyerAID:      "buyer-aid",
		sellerKey:     sellerKey,
		buyerKey:      buyerKey,
		policyKey:     policyKey,
		enclaveSPK:    encTree.ScriptPubKey,
		genesis:       gen,
		enclaveInTxid: strings.Repeat("31", 32),
		feeInTxid:     strings.Repeat("32", 32),
		medianTime:    time.Now().Unix(),
		lockedWallet:  map[string]bool{},
		mempool:       map[string]bool{},
		blockHash:     map[string]string{},
		addrSPKs:      map[string]string{},
	}

	policySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/assets/"+e.assetHex:
			px := restricted.XOnly(e.policyKey)
			_ = json.NewEncoder(w).Encode(restricted.Asset{ID: e.assetHex, Ticker: "RST", Precision: 8, PolicyPub: hex.EncodeToString(px[:])})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+e.buyerAID:
			bx := restricted.XOnly(e.buyerKey)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"pubkeys": []string{hex.EncodeToString(bx[:])}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+e.sellerAID+"/address":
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
			potInt, _ := restricted.ReverseHex(e.potAssetHex)
			feeSPK, _ := hex.DecodeString("0014" + strings.Repeat("22", 20))
			u.Coins = make([]restricted.Coin, len(u.Tx.Inputs))
			for i, in := range u.Tx.Inputs {
				op := restricted.InputOutpoint(in)
				if op.Txid == e.enclaveInTxid {
					u.Coins[i] = restricted.Coin{Txid: op.Txid, Vout: op.Vout, Asset: assetInt, Value: 100, Script: e.enclaveSPK}
				} else {
					u.Coins[i] = restricted.Coin{Txid: op.Txid, Vout: op.Vout, Asset: potInt, Value: 30000, Script: feeSPK}
				}
			}
			encTree, _ := covenant.EnclaveTree(restricted.XOnly(e.sellerKey), restricted.XOnly(e.policyKey), nil)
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
			reply(genHex, 0, "")
		case "getfeeexchangerates":
			reply(map[string]int64{e.potAssetHex: 100_000_000}, 0, "")
		case "dumpassetlabels":
			reply(map[string]string{}, 0, "")
		case "scantxoutset":
			reply(map[string]interface{}{
				"success": true,
				"unspents": []map[string]interface{}{
					{"txid": e.enclaveInTxid, "vout": 0, "asset": e.assetHex, "amount": json.Number("0.00000100")},
				},
			}, 0, "")
		case "listunspent":
			var out []map[string]interface{}
			k := fmt.Sprintf("%s:0", e.feeInTxid)
			if !e.lockedWallet[k] {
				out = append(out, map[string]interface{}{
					"txid":          e.feeInTxid,
					"vout":          uint32(0),
					"asset":         e.potAssetHex,
					"amount":        json.Number("0.00030000"),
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
			for _, op := range ops {
				k := fmt.Sprintf("%s:%d", op.Txid, op.Vout)
				if unlock {
					delete(e.lockedWallet, k)
				} else {
					e.lockedWallet[k] = true
				}
			}
			reply(true, 0, "")
		case "gettxout":
			var txid string
			var vout uint32
			_ = json.Unmarshal(req.Params[0], &txid)
			_ = json.Unmarshal(req.Params[1], &vout)
			if txid == e.enclaveInTxid && vout == 0 {
				reply(map[string]interface{}{
					"value":        json.Number("0.00000100"),
					"asset":        e.assetHex,
					"scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(e.enclaveSPK)},
				}, 0, "")
				return
			}
			if txid == e.feeInTxid && vout == 0 {
				reply(map[string]interface{}{
					"value":        json.Number("0.00030000"),
					"asset":        e.potAssetHex,
					"scriptPubKey": map[string]interface{}{"hex": "0014" + strings.Repeat("22", 20)},
				}, 0, "")
				return
			}
			reply(nil, 0, "")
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
			e.blockHash[txid] = "blk-mined"
			reply(txid, 0, "")
		case "getmempoolentry":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if e.mempool[txid] {
				reply(map[string]interface{}{"vsize": 300}, 0, "")
				return
			}
			reply(nil, -5, "Transaction not in mempool")
		case "getrawtransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if bh, ok := e.blockHash[txid]; ok {
				reply(map[string]interface{}{"blockhash": bh, "confirmations": 2}, 0, "")
				return
			}
			reply(nil, -5, "No such mempool or blockchain transaction")
		case "gettransaction":
			reply(nil, -5, "Invalid or non-wallet transaction id")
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
		AID:    e.sellerAID,
		Key:    sellerKey,
		Asset:  e.assetHex,
	}
	return e, party
}

type fakeAnchorOps struct {
	XcOps
	anchorH   int64
	blockHash string
}

func (o *fakeAnchorOps) SeqAnchorTip() (int64, string, error) { return o.anchorH, "ok", nil }
func (o *fakeAnchorOps) SeqBlockHashOfTx(txid string) (string, error) {
	if o.blockHash != "" {
		return o.blockHash, nil
	}
	return "blk-mined", nil
}

func TestSellerLockReservedPersistsBeforeBroadcastAndHandlesFailures(t *testing.T) {
	secret := bytes.Repeat([]byte{0x44}, 32)
	hash := sha256.Sum256(secret)
	tBtc := uint32(time.Now().Add(30 * time.Hour).Unix())

	t.Run("persists_locked_before_sendrawtransaction", func(t *testing.T) {
		e, party := newSellerPersistEnv(t)
		res := &RestrictedResult{Role: "seller", Asset: e.assetHex, TBtc: tBtc, BtcLegHeight: 100}
		var saved *RestrictedResult
		var persistedAtBroadcast bool

		e.onBroadcast = func(txid string) {
			persistedAtBroadcast = saved != nil &&
				saved.FundingStarted &&
				saved.Locked != nil &&
				saved.Locked.Txid == txid &&
				saved.HTLCAt != nil && saved.HTLCAt.Txid == txid &&
				saved.PotAt != nil && saved.PotAt.Txid == txid &&
				saved.TSeq > 0 &&
				len(saved.Locked.Inputs) == 2
		}

		r := &RestrictedSwap{
			Ctx:       context.Background(),
			Ops:       &fakeAnchorOps{anchorH: 105, blockHash: "blk-mined"},
			Party:    party,
			Value:    100,
			PotAsset: e.potAssetHex,
			PotAmount: 20000,
			RfaPerVb: 2,
			Timing:   XcTiming{Poll: 5 * time.Millisecond},
			OnUpdateErr: func(cur *RestrictedResult) error {
				cp := *cur
				saved = &cp
				return nil
			},
		}
		resv, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resv.Release() }()
		terms := restricted.SwapTerms{Hash: hash, SellerAID: e.sellerAID, BuyerAID: e.buyerAID, Value: 100, PotAsset: e.potAssetHex, PotValue: 20000}
		locked, bh, err := r.sellerLockReserved(res, terms, 100, func() (int64, error) { return 100, nil }, resv)
		if err != nil || locked == nil || bh != "blk-mined" {
			t.Fatalf("sellerLockReserved = (%+v, %q, %v)", locked, bh, err)
		}
		if !persistedAtBroadcast {
			t.Fatal("res.Locked/HTLCAt/PotAt/TSeq/FundingStarted were NOT persisted before sendrawtransaction fired")
		}
	})

	t.Run("pre_broadcast_write_failure_prevents_broadcast_and_unlocks", func(t *testing.T) {
		e, party := newSellerPersistEnv(t)
		res := &RestrictedResult{Role: "seller", Asset: e.assetHex, TBtc: tBtc, BtcLegHeight: 100}
		wantErr := errors.New("disk write failed")
		r := &RestrictedSwap{
			Ctx:       context.Background(),
			Ops:       &fakeAnchorOps{anchorH: 105},
			Party:     party,
			Value:     100,
			PotAsset:  e.potAssetHex,
			PotAmount: 20000,
			RfaPerVb:  2,
			Timing:    XcTiming{Poll: 5 * time.Millisecond},
			OnUpdateErr: func(*RestrictedResult) error {
				return wantErr
			},
		}
		resv, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
		if err != nil {
			t.Fatal(err)
		}
		terms := restricted.SwapTerms{Hash: hash, SellerAID: e.sellerAID, BuyerAID: e.buyerAID, Value: 100, PotAsset: e.potAssetHex, PotValue: 20000}
		locked, _, err := r.sellerLockReserved(res, terms, 100, func() (int64, error) { return 100, nil }, resv)
		if !errors.Is(err, wantErr) || locked != nil {
			t.Fatalf("got (%+v, %v), want (nil, %v)", locked, err, wantErr)
		}
		if err := resv.Release(); err != nil {
			t.Fatalf("Release: %v", err)
		}
		if e.broadcastCnt != 0 {
			t.Fatalf("sendrawtransaction called %d times after persist failure, want 0", e.broadcastCnt)
		}
		if len(e.lockedWallet) != 0 {
			t.Fatalf("wallet fee coin stayed locked after persist failure: %+v", e.lockedWallet)
		}
		if res.Locked != nil || res.HTLCAt != nil || res.PotAt != nil || res.FundingStarted {
			t.Fatalf("state not restored after persist failure: %+v", res)
		}
	})

	t.Run("definite_rpc_rejection_rolls_back_and_unlocks", func(t *testing.T) {
		e, party := newSellerPersistEnv(t)
		e.broadcastCode = -26
		e.broadcastErr = "min relay fee not met"
		res := &RestrictedResult{Role: "seller", Asset: e.assetHex, TBtc: tBtc, BtcLegHeight: 100}
		var lastSaved *RestrictedResult
		r := &RestrictedSwap{
			Ctx:       context.Background(),
			Ops:       &fakeAnchorOps{anchorH: 105},
			Party:     party,
			Value:     100,
			PotAsset:  e.potAssetHex,
			PotAmount: 20000,
			RfaPerVb:  2,
			Timing:    XcTiming{Poll: 5 * time.Millisecond},
			OnUpdateErr: func(cur *RestrictedResult) error {
				cp := *cur
				lastSaved = &cp
				return nil
			},
		}
		resv, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
		if err != nil {
			t.Fatal(err)
		}
		terms := restricted.SwapTerms{Hash: hash, SellerAID: e.sellerAID, BuyerAID: e.buyerAID, Value: 100, PotAsset: e.potAssetHex, PotValue: 20000}
		locked, _, err := r.sellerLockReserved(res, terms, 100, func() (int64, error) { return 100, nil }, resv)
		if err == nil || locked != nil {
			t.Fatalf("expected broadcast rejection, got (%+v, %v)", locked, err)
		}
		if err := resv.Release(); err != nil {
			t.Fatalf("Release: %v", err)
		}
		if len(e.lockedWallet) != 0 {
			t.Fatalf("wallet fee coin stayed locked after definite rejection: %+v", e.lockedWallet)
		}
		if res.Locked != nil || res.HTLCAt != nil || res.PotAt != nil || res.FundingStarted {
			t.Fatalf("in-memory state not rolled back: %+v", res)
		}
		if lastSaved == nil || lastSaved.Locked != nil || lastSaved.FundingStarted {
			t.Fatalf("persisted state not rolled back: %+v", lastSaved)
		}
	})

	t.Run("ambiguous_transport_error_keeps_locked_persisted", func(t *testing.T) {
		e, party := newSellerPersistEnv(t)
		e.broadcastDrop = true
		res := &RestrictedResult{Role: "seller", Asset: e.assetHex, TBtc: tBtc, BtcLegHeight: 100}
		var lastSaved *RestrictedResult
		r := &RestrictedSwap{
			Ctx:       context.Background(),
			Ops:       &fakeAnchorOps{anchorH: 105},
			Party:     party,
			Value:     100,
			PotAsset:  e.potAssetHex,
			PotAmount: 20000,
			RfaPerVb:  2,
			Timing:    XcTiming{Poll: 5 * time.Millisecond},
			OnUpdateErr: func(cur *RestrictedResult) error {
				cp := *cur
				lastSaved = &cp
				return nil
			},
		}
		resv, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
		if err != nil {
			t.Fatal(err)
		}
		terms := restricted.SwapTerms{Hash: hash, SellerAID: e.sellerAID, BuyerAID: e.buyerAID, Value: 100, PotAsset: e.potAssetHex, PotValue: 20000}
		_, _, err = r.sellerLockReserved(res, terms, 100, func() (int64, error) { return 100, nil }, resv)
		if err == nil {
			t.Fatal("expected transport error")
		}
		_ = resv.Release()
		if res.Locked == nil || !res.FundingStarted || lastSaved == nil || lastSaved.Locked == nil {
			t.Fatalf("ambiguous transport error must retain Locked persisted, got res=%+v saved=%+v", res, lastSaved)
		}
		if len(e.lockedWallet) == 0 {
			t.Fatal("fee coin must remain locked on ambiguous transport error")
		}
	})
}

func TestResumeRestrictedSellerCrashBeforeAndAfterBroadcast(t *testing.T) {
	t.Run("crash_before_broadcast_waits_before_tseq_and_ends_after_tseq", func(t *testing.T) {
		fx := newRestrictedSettleFixture(t, 1_700_000_000-600)
		// Remove HTLC/Pot UTXOs (tx never landed) and add unspent funding inputs.
		delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 0))
		delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 1))
		delete(fx.chain.rawTxs, fx.locked.Txid)
		delete(fx.chain.walletTxs, fx.locked.Txid)
		enclaveIn := restricted.Outpoint{Txid: strings.Repeat("71", 32), Vout: 0}
		feeIn := restricted.Outpoint{Txid: strings.Repeat("72", 32), Vout: 0}
		fx.chain.utxos[fmt.Sprintf("%s:%d", enclaveIn.Txid, enclaveIn.Vout)] = &settleUTXO{txid: enclaveIn.Txid, vout: 0, value: 600, asset: fx.chain.assetHex, spkHex: "5120" + strings.Repeat("11", 32)}
		fx.chain.utxos[fmt.Sprintf("%s:%d", feeIn.Txid, feeIn.Vout)] = &settleUTXO{txid: feeIn.Txid, vout: 0, value: 30000, asset: fx.chain.potAssetHex, spkHex: "0014" + strings.Repeat("22", 20)}
		fx.chain.locked[fmt.Sprintf("%s:%d", feeIn.Txid, feeIn.Vout)] = true

		st := fx.sellerState()
		st.Locked.Inputs = []restricted.Outpoint{enclaveIn, feeIn}
		st.Locked.FeeInputs = []restricted.Outpoint{feeIn}

		r := &RestrictedSwap{
			Party:         fx.sellerParty,
			BtcMedianTime: func() (int64, error) { return int64(fx.tSeq) - 600, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
		}
		// Before T_seq: must stay pending (never falsely end while tx might still propagate).
		out, err := ResumeRestricted(r, st, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err == nil || !out.Pending() {
			t.Fatalf("before T_seq must remain pending, got (%+v, %v)", out, err)
		}

		// After T_seq: broadcasts conflicting self-spend of feeIn and stays pending until buried!
		fx.chain.medianTime = int64(fx.tSeq) + 600
		out, err = ResumeRestricted(r, st, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err == nil || !out.Pending() || !strings.Contains(err.Error(), "conflicting self-spend") {
			t.Fatalf("after T_seq expected conflicting self-spend + pending, got (%+v, %v)", out, err)
		}
		if len(fx.chain.broadcastTxs) != 1 {
			t.Fatalf("expected 1 respend broadcast, got %d", len(fx.chain.broadcastTxs))
		}
		if !fx.chain.locked[fmt.Sprintf("%s:%d", feeIn.Txid, feeIn.Vout)] {
			t.Fatal("fee input lock must stay intact while respend awaits burial")
		}
		respendTxid := fx.chain.broadcastTxs[0].TxHash().String()

		// While self-spend is still in mempool (unconfirmed): stays pending without broadcasting again!
		out, err = ResumeRestricted(r, st, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err == nil || !out.Pending() || !strings.Contains(err.Error(), "unconfirmed conflicting spend") {
			t.Fatalf("unconfirmed self-spend must stay pending, got (%+v, %v)", out, err)
		}
		if len(fx.chain.broadcastTxs) != 1 {
			t.Fatalf("must not rebroadcast self-spend while in mempool, got %d", len(fx.chain.broadcastTxs))
		}

		// Bury the self-spend RefundDepth deep: now ResumeRestricted marks Ended cleanly!
		fx.chain.mempool = nil
		fx.chain.tipHeight = 30
		fx.chain.headersByBH["blk-22"] = map[string]interface{}{"height": 22, "confirmations": 9}
		fx.chain.blocksByH[22] = settleBlock{
			hash: "blk-22",
			txs: []map[string]interface{}{
				{
					"txid": respendTxid,
					"vin":  []map[string]interface{}{{"txid": feeIn.Txid, "vout": feeIn.Vout}},
				},
			},
		}
		out, err = ResumeRestricted(r, st, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err != nil || out.Pending() || !strings.Contains(out.Ended, "never landed") {
			t.Fatalf("after buried self-spend expected clean never-landed end, got (%+v, %v)", out, err)
		}
	})

	t.Run("crash_after_broadcast_on_chain_claims_btc_and_settles", func(t *testing.T) {
		fx := newRestrictedSettleFixture(t, 1_700_000_000-600)
		// Lock IS on-chain and buyer already claimed it revealing secret.
		enclaveIn := restricted.Outpoint{Txid: strings.Repeat("73", 32), Vout: 0}
		feeIn := restricted.Outpoint{Txid: strings.Repeat("74", 32), Vout: 0}
		delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 0))
		delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 1))
		fx.chain.walletTxs[fx.locked.Txid] = map[string]interface{}{"blockhash": "blk-10", "confirmations": 5}
		fx.chain.tipHeight = 15
		fx.chain.headersByBH["blk-10"] = map[string]interface{}{"height": 10, "confirmations": 6}
		fx.chain.blocksByH[11] = settleBlock{
			hash: "blk-11",
			txs: []map[string]interface{}{
				{
					"txid": strings.Repeat("cc", 32),
					"vin": []map[string]interface{}{
						{"txid": fx.locked.Txid, "vout": 0, "txinwitness": []string{"aabb", hex.EncodeToString(fx.secret)}},
					},
				},
			},
		}

		st := fx.sellerState()
		st.Locked.Inputs = []restricted.Outpoint{enclaveIn, feeIn}
		st.Locked.FeeInputs = []restricted.Outpoint{feeIn}

		r := &RestrictedSwap{
			Party:         fx.sellerParty,
			BtcMedianTime: func() (int64, error) { return int64(fx.tSeq) - 300, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
		}
		out, err := ResumeRestricted(r, st, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err != nil || !out.Settled || fx.ops.btcClaimCalls != 1 {
			t.Fatalf("expected crash-after-broadcast to claim BTC and settle, got (%+v, %v, claims=%d)", out, err, fx.ops.btcClaimCalls)
		}
	})

	t.Run("crash_after_broadcast_reserve_lock_error_does_not_block_secret_claim", func(t *testing.T) {
		fx := newRestrictedSettleFixture(t, 1_700_000_000-600)
		// Lock IS on-chain, ReserveLockPending=true, reserve coin is unspent in gettxout
		// (e.g. after evicted 0-conf refund) while wallet lockunspent rejects it with -8 expected unspent output.
		// ResumeRestricted must NOT hard-abort: it must still run sellerResumeOnce and claim BTC!
		enclaveIn := restricted.Outpoint{Txid: strings.Repeat("75", 32), Vout: 0}
		feeIn := restricted.Outpoint{Txid: strings.Repeat("76", 32), Vout: 0}
		delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 0))
		delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 1))
		fx.chain.walletTxs[fx.locked.Txid] = map[string]interface{}{"blockhash": "blk-10", "confirmations": 5}
		fx.chain.tipHeight = 15
		fx.chain.headersByBH["blk-10"] = map[string]interface{}{"height": 10, "confirmations": 6}
		fx.chain.blocksByH[11] = settleBlock{
			hash: "blk-11",
			txs: []map[string]interface{}{
				{
					"txid": strings.Repeat("cd", 32),
					"vin": []map[string]interface{}{
						{"txid": fx.locked.Txid, "vout": 0, "txinwitness": []string{"aabb", hex.EncodeToString(fx.secret)}},
					},
				},
			},
		}
		fx.chain.lockFalseErr = "Invalid parameter, expected unspent output"

		st := fx.sellerState()
		st.ReserveLockPending = true
		st.Locked.Inputs = []restricted.Outpoint{enclaveIn, feeIn}
		st.Locked.FeeInputs = []restricted.Outpoint{feeIn}

		r := &RestrictedSwap{
			Party:         fx.sellerParty,
			BtcMedianTime: func() (int64, error) { return int64(fx.tSeq) - 300, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
		}
		out, err := ResumeRestricted(r, st, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err != nil || !out.Settled || fx.ops.btcClaimCalls != 1 {
			t.Fatalf("reserve lock failure must NOT block seller BTC claim, got (%+v, %v, claims=%d)", out, err, fx.ops.btcClaimCalls)
		}
	})
}

// --- Buyer BTC lock pre-broadcast persist + resume reconciliation tests ---

type fakeBuyerBTCRPC struct {
	mu              sync.Mutex
	fundingInTxid   string
	fundingInVout   uint32
	utxos           map[string]map[string]interface{}
	mempool         map[string]bool
	rawTxs          map[string]map[string]interface{}
	walletTxs       map[string]map[string]interface{}
	blocks          map[int64]string
	blockBodies     map[string]map[string]interface{}
	tip             int64
	locked          map[string]bool
	knownWalletTxs  map[string]bool
	broadcastCnt    int
	broadcastErr    string
	broadcastCode   int
	broadcastDrop   bool
	onBroadcast     func(txid string)
	mempoolEntryErr string
	refundBroadcast int
}

func newFakeBuyerBTC(t *testing.T) (*fakeBuyerBTCRPC, *xchain.BitcoinChain) {
	t.Helper()
	params, err := xchain.BitcoinChainParams("testnet4")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeBuyerBTCRPC{
		fundingInTxid: strings.Repeat("21", 32),
		fundingInVout: 0,
		utxos:         map[string]map[string]interface{}{},
		mempool:       map[string]bool{},
		rawTxs:        map[string]map[string]interface{}{},
		walletTxs:     map[string]map[string]interface{}{},
		blocks:         map[int64]string{},
		blockBodies:    map[string]map[string]interface{}{},
		tip:            100,
		locked:         map[string]bool{},
		knownWalletTxs: map[string]bool{},
	}
	f.knownWalletTxs[f.fundingInTxid] = true
	f.utxos[fmt.Sprintf("%s:%d", f.fundingInTxid, f.fundingInVout)] = map[string]interface{}{"confirmations": 10, "value": json.Number("0.01000000")}

	labels := make(map[string]string)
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
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "error": map[string]interface{}{"code": code, "message": errMsg}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "result": res})
		}

		f.mu.Lock()
		defer f.mu.Unlock()

		switch req.Method {
		case "estimatesmartfee":
			reply(map[string]interface{}{"feerate": 0.0001}, 0, "")
		case "getrawmempool":
			var verbose bool
			if len(req.Params) > 0 {
				_ = json.Unmarshal(req.Params[0], &verbose)
			}
			if verbose {
				reply(map[string]interface{}{}, 0, "")
				return
			}
			var out []string
			for txid := range f.mempool {
				out = append(out, txid)
			}
			if out == nil {
				out = []string{}
			}
			reply(out, 0, "")
		case "createrawtransaction":
			var ins []struct {
				TxID string `json:"txid"`
				Vout uint32 `json:"vout"`
			}
			_ = json.Unmarshal(req.Params[0], &ins)
			var outs []map[string]json.RawMessage
			_ = json.Unmarshal(req.Params[1], &outs)
			tx := wire.NewMsgTx(2)
			for _, in := range ins {
				h, _ := chainhash.NewHashFromStr(in.TxID)
				tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(h, in.Vout), nil, nil))
			}
			for _, om := range outs {
				for addrStr, amtRaw := range om {
					addr, _ := btcutil.DecodeAddress(addrStr, params)
					spk, _ := txscript.PayToAddrScript(addr)
					var amtStr string
					_ = json.Unmarshal(amtRaw, &amtStr)
					f64, _ := strconv.ParseFloat(amtStr, 64)
					tx.AddTxOut(wire.NewTxOut(int64(f64*1e8+0.5), spk))
				}
			}
			var buf bytes.Buffer
			_ = tx.SerializeNoWitness(&buf)
			reply(hex.EncodeToString(buf.Bytes()), 0, "")
		case "fundrawtransaction":
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			rawB, _ := hex.DecodeString(rawHex)
			var tx wire.MsgTx
			_ = tx.DeserializeNoWitness(bytes.NewReader(rawB))
			h, _ := chainhash.NewHashFromStr(f.fundingInTxid)
			txin := wire.NewTxIn(wire.NewOutPoint(h, f.fundingInVout), nil, nil)
			txin.Sequence = 0xfffffffe
			tx.AddTxIn(txin)
			var buf bytes.Buffer
			_ = tx.Serialize(&buf)
			reply(map[string]interface{}{"hex": hex.EncodeToString(buf.Bytes())}, 0, "")
		case "signrawtransactionwithwallet":
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			reply(map[string]interface{}{"hex": rawHex, "complete": true}, 0, "")
		case "getaddressesbylabel":
			var label string
			_ = json.Unmarshal(req.Params[0], &label)
			if addr, ok := labels[label]; ok {
				reply(map[string]any{addr: map[string]string{"purpose": "receive"}}, 0, "")
			} else {
				reply(nil, -11, "No addresses with label")
			}
		case "getnewaddress":
			addr, _ := btcutil.NewAddressWitnessPubKeyHash(bytes.Repeat([]byte{0x11}, 20), params)
			if len(req.Params) > 0 {
				var label string
				_ = json.Unmarshal(req.Params[0], &label)
				labels[label] = addr.EncodeAddress()
			}
			reply(addr.EncodeAddress(), 0, "")
		case "getaddressinfo":
			reply(map[string]bool{"ismine": true}, 0, "")
		case "sendrawtransaction":
			f.broadcastCnt++
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			rawB, _ := hex.DecodeString(rawHex)
			var tx wire.MsgTx
			_ = tx.Deserialize(bytes.NewReader(rawB))
			txid := tx.TxHash().String()
			if f.onBroadcast != nil {
				cb := f.onBroadcast
				f.mu.Unlock()
				cb(txid)
				f.mu.Lock()
			}
			if f.broadcastDrop {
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
			if f.broadcastErr != "" {
				code := f.broadcastCode
				if code == 0 {
					code = -26
				}
				reply(nil, code, f.broadcastErr)
				return
			}
			// If this is a refund spending an existing HTLC UTXO, mark it confirmed.
			if len(tx.TxIn) == 1 && tx.LockTime > 0 {
				f.refundBroadcast++
				inKey := fmt.Sprintf("%s:%d", tx.TxIn[0].PreviousOutPoint.Hash.String(), tx.TxIn[0].PreviousOutPoint.Index)
				delete(f.utxos, inKey)
				f.walletTxs[txid] = map[string]interface{}{"hex": rawHex, "confirmations": MinBTCLegDepth}
				f.rawTxs[txid] = map[string]interface{}{"hex": rawHex, "confirmations": MinBTCLegDepth}
				reply(txid, 0, "")
				return
			}
			f.mempool[txid] = true
			delete(f.utxos, fmt.Sprintf("%s:%d", f.fundingInTxid, f.fundingInVout))
			f.utxos[fmt.Sprintf("%s:%d", txid, 0)] = map[string]interface{}{"confirmations": 0}
			f.rawTxs[txid] = map[string]interface{}{"hex": rawHex, "confirmations": 0}
			f.walletTxs[txid] = map[string]interface{}{"hex": rawHex, "confirmations": 0}
			reply(txid, 0, "")
		case "gettxout":
			var txid string
			var vout uint32
			_ = json.Unmarshal(req.Params[0], &txid)
			_ = json.Unmarshal(req.Params[1], &vout)
			reply(f.utxos[fmt.Sprintf("%s:%d", txid, vout)], 0, "")
		case "getmempoolentry":
			if f.mempoolEntryErr != "" {
				reply(nil, -1, f.mempoolEntryErr)
				return
			}
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if f.mempool[txid] {
				reply(map[string]interface{}{"vsize": 200}, 0, "")
				return
			}
			reply(nil, -5, "Transaction not in mempool")
		case "getrawtransaction":
			var txid string
			var verbose bool
			_ = json.Unmarshal(req.Params[0], &txid)
			if len(req.Params) > 1 {
				_ = json.Unmarshal(req.Params[1], &verbose)
			}
			if rt, ok := f.rawTxs[txid]; ok {
				if !verbose {
					reply(rt["hex"], 0, "")
					return
				}
				reply(rt, 0, "")
				return
			}
			reply(nil, -5, "No such mempool or blockchain transaction")
		case "gettransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if wt, ok := f.walletTxs[txid]; ok {
				reply(wt, 0, "")
				return
			}
			reply(nil, -5, "Invalid or non-wallet transaction id")
		case "abandontransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			wt, ok := f.walletTxs[txid]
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
		case "getblockcount":
			reply(f.tip, 0, "")
		case "getbestblockhash":
			reply(fmt.Sprintf("btc-tip-%d", f.tip), 0, "")
		case "getblockhash":
			var h int64
			_ = json.Unmarshal(req.Params[0], &h)
			if bh, ok := f.blocks[h]; ok {
				reply(bh, 0, "")
				return
			}
			reply(fmt.Sprintf("blk-%d", h), 0, "")
		case "getblock":
			var bh string
			_ = json.Unmarshal(req.Params[0], &bh)
			if body, ok := f.blockBodies[bh]; ok {
				reply(body, 0, "")
				return
			}
			reply(map[string]interface{}{"hash": bh, "tx": []interface{}{}}, 0, "")
		case "lockunspent":
			var unlock bool
			var ops []struct {
				TxID string `json:"txid"`
				Vout uint32 `json:"vout"`
			}
			_ = json.Unmarshal(req.Params[0], &unlock)
			_ = json.Unmarshal(req.Params[1], &ops)
			for _, op := range ops {
				k := fmt.Sprintf("%s:%d", op.TxID, op.Vout)
				if !f.knownWalletTxs[op.TxID] && f.walletTxs[op.TxID] == nil {
					reply(nil, -8, "Invalid parameter, unknown transaction")
					return
				}
				if f.utxos[k] == nil {
					reply(nil, -8, "Invalid parameter, expected unspent output")
					return
				}
				if unlock && !f.locked[k] {
					reply(nil, -8, "Invalid parameter, expected locked output")
					return
				}
			}
			for _, op := range ops {
				k := fmt.Sprintf("%s:%d", op.TxID, op.Vout)
				if unlock {
					delete(f.locked, k)
				} else {
					f.locked[k] = true
				}
			}
			reply(true, 0, "")
		case "listtransactions":
			reply([]interface{}{}, 0, "")
		default:
			reply(nil, -32601, "unsupported: "+req.Method)
		}
	}))
	t.Cleanup(srv.Close)

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	bc := xchain.NewBitcoinChain(xchain.NewRPC(u.Hostname(), port, "u", "p"), "w", params)
	bc.SetFeePolicy(xchain.FeePolicy{Floor: 1, Cap: 500})
	return f, bc
}

func TestBuyerLockBTCPersistsBeforeBroadcastAndResumeReconciles(t *testing.T) {
	secret := bytes.Repeat([]byte{0x55}, 32)
	hash := sha256.Sum256(secret)
	claimKey, _ := xchain.NewKey()
	refundKey, _ := xchain.NewKey()
	tBtc := uint32(1_800_000_000)

	t.Run("persists_btc_leg_before_sendrawtransaction", func(t *testing.T) {
		f, bc := newFakeBuyerBTC(t)
		ops := &LiveXcOps{Swap: xchain.NewSwapBitcoin(bc, nil, xchain.NewHashLock(secret)), BTC: bc}
		res := &RestrictedResult{
			Role:      "buyer",
			HashH:     hex.EncodeToString(hash[:]),
			Secret:    hex.EncodeToString(secret),
			BtcKeyHex: hex.EncodeToString(refundKey.Bytes()),
			TBtc:      tBtc,
		}
		var saved *RestrictedResult
		var persistedBeforeBcast bool
		f.onBroadcast = func(txid string) {
			persistedBeforeBcast = saved != nil &&
				saved.FundingStarted &&
				saved.BtcLeg != nil &&
				saved.BtcLeg.Funded != nil &&
				saved.BtcLeg.Funded.TxID == txid &&
				len(saved.BtcLeg.Inputs) == 1
		}
		r := &RestrictedSwap{
			Ops: ops,
			OnUpdateErr: func(cur *RestrictedResult) error {
				cp := *cur
				saved = &cp
				return nil
			},
		}
		leg, _, err := r.buyerLockBTC(res, claimKey.PubKey(), refundKey.PubKey(), "0.00050000", tBtc)
		if err != nil || leg == nil {
			t.Fatalf("buyerLockBTC = (%+v, %v)", leg, err)
		}
		if !persistedBeforeBcast {
			t.Fatal("res.BtcLeg was NOT persisted before Bitcoin sendrawtransaction fired")
		}
	})

	t.Run("write_failure_prevents_broadcast", func(t *testing.T) {
		f, bc := newFakeBuyerBTC(t)
		ops := &LiveXcOps{Swap: xchain.NewSwapBitcoin(bc, nil, xchain.NewHashLock(secret)), BTC: bc}
		res := &RestrictedResult{Role: "buyer", TBtc: tBtc}
		wantErr := errors.New("disk full")
		r := &RestrictedSwap{
			Ops:         ops,
			OnUpdateErr: func(*RestrictedResult) error { return wantErr },
		}
		leg, _, err := r.buyerLockBTC(res, claimKey.PubKey(), refundKey.PubKey(), "0.00050000", tBtc)
		if !errors.Is(err, wantErr) || leg != nil {
			t.Fatalf("got (%+v, %v), want (nil, %v)", leg, err, wantErr)
		}
		if f.broadcastCnt != 0 {
			t.Fatalf("sendrawtransaction called %d times after write failure, want 0", f.broadcastCnt)
		}
		if res.BtcLeg != nil || res.FundingStarted {
			t.Fatalf("state not restored after write failure: %+v", res)
		}
	})

	t.Run("definite_rejection_rolls_back_and_ambiguous_retains", func(t *testing.T) {
		f, bc := newFakeBuyerBTC(t)
		f.broadcastCode = -26
		f.broadcastErr = "min relay fee not met"
		ops := &LiveXcOps{Swap: xchain.NewSwapBitcoin(bc, nil, xchain.NewHashLock(secret)), BTC: bc}
		res := &RestrictedResult{Role: "buyer", TBtc: tBtc}
		var lastSaved *RestrictedResult
		r := &RestrictedSwap{
			Ops: ops,
			OnUpdateErr: func(cur *RestrictedResult) error {
				cp := *cur
				lastSaved = &cp
				return nil
			},
		}
		if _, _, err := r.buyerLockBTC(res, claimKey.PubKey(), refundKey.PubKey(), "0.00050000", tBtc); err == nil {
			t.Fatal("expected definite rejection error")
		}
		if res.BtcLeg != nil || res.FundingStarted || lastSaved == nil || lastSaved.BtcLeg != nil || lastSaved.FundingStarted {
			t.Fatalf("definite rejection did not roll back BtcLeg: res=%+v saved=%+v", res, lastSaved)
		}

		// Ambiguous transport drop retains BtcLeg on disk.
		f2, bc2 := newFakeBuyerBTC(t)
		f2.broadcastDrop = true
		ops2 := &LiveXcOps{Swap: xchain.NewSwapBitcoin(bc2, nil, xchain.NewHashLock(secret)), BTC: bc2}
		res2 := &RestrictedResult{Role: "buyer", TBtc: tBtc}
		var lastSaved2 *RestrictedResult
		r2 := &RestrictedSwap{
			Ops: ops2,
			OnUpdateErr: func(cur *RestrictedResult) error {
				cp := *cur
				lastSaved2 = &cp
				return nil
			},
		}
		if _, _, err := r2.buyerLockBTC(res2, claimKey.PubKey(), refundKey.PubKey(), "0.00050000", tBtc); err == nil {
			t.Fatal("expected transport error")
		}
		if res2.BtcLeg == nil || !res2.FundingStarted || lastSaved2 == nil || lastSaved2.BtcLeg == nil {
			t.Fatalf("ambiguous transport error must retain BtcLeg: res=%+v saved=%+v", res2, lastSaved2)
		}
	})

	t.Run("resume_crash_before_broadcast_vs_crash_after_broadcast", func(t *testing.T) {
		// 1) Crash after broadcast: BTC lock IS on-chain -> ResumeRestricted refunds BTC at T_btc.
		fOn, bcOn := newFakeBuyerBTC(t)
		opsOn := &LiveXcOps{Swap: xchain.NewSwapBitcoin(bcOn, nil, xchain.NewHashLock(secret)), BTC: bcOn}
		legOn, _, err := opsOn.LockBTCLegWithHook(claimKey.PubKey(), refundKey.PubKey(), "0.00050000", tBtc, nil)
		if err != nil {
			t.Fatalf("LockBTCLegWithHook: %v", err)
		}
		fxSeq := newRestrictedSettleFixture(t, int64(tBtc)+600)
		stOn := &RestrictedResult{
			Role:           "buyer",
			Asset:          fxSeq.chain.assetHex,
			HashH:          hex.EncodeToString(hash[:]),
			Secret:         hex.EncodeToString(secret),
			BtcKeyHex:      hex.EncodeToString(refundKey.Bytes()),
			TBtc:           tBtc,
			BtcLeg:         legOn,
			FundingStarted: true,
		}
		rOn := &RestrictedSwap{
			Party:         fxSeq.buyerParty,
			BtcMedianTime: func() (int64, error) { return int64(tBtc) + 60, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
		}
		outOn, err := ResumeRestricted(rOn, stOn, func([]byte) (XcOps, error) { return opsOn, nil })
		if err != nil || outOn.Pending() || fOn.refundBroadcast != 1 {
			t.Fatalf("crash-after-broadcast expected BTC refund + Ended, got (%+v, %v, refunds=%d)", outOn, err, fOn.refundBroadcast)
		}

		// 2) Crash right after persist BEFORE broadcast (BTC lock never landed, input still unspent).
		fOff, bcOff := newFakeBuyerBTC(t)
		opsOff := &LiveXcOps{Swap: xchain.NewSwapBitcoin(bcOff, nil, xchain.NewHashLock(secret)), BTC: bcOff}
		var preBcastLeg *xchain.LegLock
		_, _, _ = opsOff.LockBTCLegWithHook(claimKey.PubKey(), refundKey.PubKey(), "0.00050000", tBtc, func(built *xchain.LegLock) error {
			preBcastLeg = built
			return errors.New("simulated crash before broadcast")
		})
		if preBcastLeg == nil || fOff.broadcastCnt != 0 {
			t.Fatalf("expected preBcastLeg with 0 broadcasts, got leg=%+v bcast=%d", preBcastLeg, fOff.broadcastCnt)
		}
		stOff := &RestrictedResult{
			Role:           "buyer",
			Asset:          fxSeq.chain.assetHex,
			HashH:          hex.EncodeToString(hash[:]),
			Secret:         hex.EncodeToString(secret),
			BtcKeyHex:      hex.EncodeToString(refundKey.Bytes()),
			TBtc:           tBtc,
			BtcLeg:         preBcastLeg,
			FundingStarted: true,
		}
		// Before T_btc: stays pending (does not prematurely end).
		mtp := int64(tBtc) - 600
		rOff := &RestrictedSwap{
			Party:         fxSeq.buyerParty,
			BtcMedianTime: func() (int64, error) { return mtp, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
		}
		outOff, err := ResumeRestricted(rOff, stOff, func([]byte) (XcOps, error) { return opsOff, nil })
		if err == nil || !outOff.Pending() {
			t.Fatalf("before T_btc must remain pending, got (%+v, %v)", outOff, err)
		}
		// Transient RPC error: fails closed even past T_btc.
		mtp = int64(tBtc) + 600
		fOff.mempoolEntryErr = "rpc down"
		outOff, err = ResumeRestricted(rOff, stOff, func([]byte) (XcOps, error) { return opsOff, nil })
		if err == nil || !outOff.Pending() {
			t.Fatalf("transient BTC RPC error must fail closed, got (%+v, %v)", outOff, err)
		}
		// Once RPC healthy and past T_btc: broadcasts conflicting BTC self-spend and waits for burial!
		fOff.mempoolEntryErr = ""
		outOff, err = ResumeRestricted(rOff, stOff, func([]byte) (XcOps, error) { return opsOff, nil })
		if err == nil || !outOff.Pending() || !strings.Contains(err.Error(), "conflicting self-spend") {
			t.Fatalf("after T_btc expected conflicting self-spend + pending, got (%+v, %v)", outOff, err)
		}
		if fOff.broadcastCnt != 1 || fOff.refundBroadcast != 0 {
			t.Fatalf("expected 1 BTC respend broadcast and 0 HTLC refunds, got bcast=%d refunds=%d", fOff.broadcastCnt, fOff.refundBroadcast)
		}
		var respendTxid string
		for txid := range fOff.mempool {
			respendTxid = txid
		}
		// While unconfirmed in mempool: stays pending without broadcasting again!
		outOff, err = ResumeRestricted(rOff, stOff, func([]byte) (XcOps, error) { return opsOff, nil })
		if err == nil || !outOff.Pending() || !strings.Contains(err.Error(), "unconfirmed conflicting spend") {
			t.Fatalf("unconfirmed BTC self-spend must stay pending, got (%+v, %v)", outOff, err)
		}
		if fOff.broadcastCnt != 1 {
			t.Fatalf("must not rebroadcast BTC self-spend while in mempool, got %d", fOff.broadcastCnt)
		}
		// Bury the self-spend MinBTCLegDepth deep: now ResumeRestricted ends cleanly!
		delete(fOff.mempool, respendTxid)
		fOff.tip = 105
		fOff.blocks[102] = "blk-102"
		fOff.blockBodies["blk-102"] = map[string]interface{}{
			"hash": "blk-102",
			"tx": []map[string]interface{}{
				{
					"txid": respendTxid,
					"vin":  []map[string]interface{}{{"txid": fOff.fundingInTxid, "vout": fOff.fundingInVout}},
				},
			},
		}
		fOff.rawTxs[respendTxid] = map[string]interface{}{"hex": fOff.rawTxs[respendTxid]["hex"], "confirmations": MinBTCLegDepth}
		outOff, err = ResumeRestricted(rOff, stOff, func([]byte) (XcOps, error) { return opsOff, nil })
		if err != nil || outOff.Pending() || !strings.Contains(outOff.Ended, "never landed") {
			t.Fatalf("after buried BTC self-spend expected clean never-landed end, got (%+v, %v)", outOff, err)
		}
		if fOff.refundBroadcast != 0 {
			t.Fatalf("must not attempt BTC refund on non-existent lock, got %d refunds", fOff.refundBroadcast)
		}
	})

	t.Run("buyer_conflicting_spend_unlocks_remaining_inputs_and_handles_conflicted_abandon", func(t *testing.T) {
		f, bc := newFakeBuyerBTC(t)
		ops := &LiveXcOps{Swap: xchain.NewSwapBitcoin(bc, nil, xchain.NewHashLock(secret)), BTC: bc}
		fxSeq := newRestrictedSettleFixture(t, int64(tBtc)+600)

		in0 := xchain.Outpoint{TxID: f.fundingInTxid, Vout: 0}
		in1 := xchain.Outpoint{TxID: strings.Repeat("22", 32), Vout: 0}
		f.knownWalletTxs[in1.TxID] = true
		f.utxos[fmt.Sprintf("%s:%d", in1.TxID, in1.Vout)] = map[string]interface{}{"confirmations": 10, "value": json.Number("0.00500000")}
		f.locked[fmt.Sprintf("%s:%d", in0.TxID, in0.Vout)] = true
		f.locked[fmt.Sprintf("%s:%d", in1.TxID, in1.Vout)] = true

		delete(f.utxos, fmt.Sprintf("%s:%d", in0.TxID, in0.Vout))
		lockTxid := strings.Repeat("a9", 32)
		respendTxid := strings.Repeat("b9", 32)
		f.walletTxs[lockTxid] = map[string]interface{}{"confirmations": -2}
		f.tip = 105
		f.blocks[100] = "blk-100"
		f.blockBodies["blk-100"] = map[string]interface{}{
			"hash": "blk-100",
			"tx": []map[string]interface{}{
				{"txid": respendTxid, "vin": []map[string]interface{}{{"txid": in0.TxID, "vout": in0.Vout}}},
			},
		}
		respendTx := wire.NewMsgTx(2)
		inHash, _ := chainhash.NewHashFromStr(in0.TxID)
		respendTx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(inHash, in0.Vout), nil, nil))
		respendTx.AddTxOut(wire.NewTxOut(900_000, append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x11}, 20)...)))
		var buf bytes.Buffer
		_ = respendTx.Serialize(&buf)
		f.rawTxs[respendTxid] = map[string]interface{}{"hex": hex.EncodeToString(buf.Bytes()), "confirmations": MinBTCLegDepth}

		script, _ := xchain.NewBitcoinLeg(xchain.NewHashLock(secret), bc.Params()).HTLCScript(claimKey.PubKey(), refundKey.PubKey(), tBtc)
		st := &RestrictedResult{
			Role:           "buyer",
			Asset:          fxSeq.chain.assetHex,
			HashH:          hex.EncodeToString(hash[:]),
			Secret:         hex.EncodeToString(secret),
			BtcKeyHex:      hex.EncodeToString(refundKey.Bytes()),
			TBtc:           tBtc,
			BtcLeg:         &xchain.LegLock{Script: script, Funded: &xchain.FundedHTLC{TxID: lockTxid, Vout: 0, Amount: 50_000}, Locktime: tBtc, Inputs: []xchain.Outpoint{in0, in1}},
			FundingStarted: true,
		}
		r := &RestrictedSwap{
			Party:         fxSeq.buyerParty,
			BtcMedianTime: func() (int64, error) { return int64(tBtc) + 60, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
		}
		out, err := ResumeRestricted(r, st, func([]byte) (XcOps, error) { return ops, nil })
		if err != nil || out.Pending() || !strings.Contains(out.Ended, "never landed") {
			t.Fatalf("expected clean Ended with in1 unlocked, got (%+v, %v)", out, err)
		}
		if f.locked[fmt.Sprintf("%s:%d", in1.TxID, in1.Vout)] {
			t.Fatal("in1 remained locked in bitcoind after BTCTxAbsenceConflictingSpend ended the swap")
		}
	})
}
