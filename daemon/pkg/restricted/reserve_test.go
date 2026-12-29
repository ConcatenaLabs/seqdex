package restricted

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/vulpemventures/go-elements/transaction"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

type fakeLockEnv struct {
	t           *testing.T
	assetHex    string
	potAssetHex string
	sellerAID   string
	buyerAID    string
	sellerKey   *btcec.PrivateKey
	buyerKey    *btcec.PrivateKey
	policyKey   *btcec.PrivateKey
	enclaveSPK  []byte
	genesisHex  string
	genesis     [32]byte

	mu               sync.Mutex
	feeRates         map[string]int64
	enclaveCoins     []fakeEnclaveCoin
	mempoolSpent     map[string]bool
	walletCoins      []fakeWalletCoin
	lockedWallet     map[string]bool
	persistentLocked map[string]bool
	lockCalls        int
	unlockCalls      int
	failUnlockOnce   bool
	failPersistLock  bool
	lockReturnFalse  bool
	cosignErr        string
	legacyNoFeePot   bool
	cosignBodies     [][]byte
	broadcastErr     string
	broadcastInPool  bool
	mempoolTxids     map[string]bool
	broadcasted      []string
	nextAddr         int
	addrScripts      map[string]string
}

type fakeEnclaveCoin struct {
	txid   string
	vout   uint32
	asset  string
	amount string
}

type fakeWalletCoin struct {
	txid      string
	vout      uint32
	asset     string
	amount    string
	spk       string
	spendable bool
	blinded   bool
}

func newFakeLockEnv(t *testing.T) (*fakeLockEnv, *Party) {
	t.Helper()
	sellerKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	buyerKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	policyKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	policyX := XOnly(policyKey)
	encTree, err := covenant.EnclaveTree(XOnly(sellerKey), policyX, nil)
	if err != nil {
		t.Fatal(err)
	}
	genHex := strings.Repeat("11", 32)
	gen, err := ReverseHex(genHex)
	if err != nil {
		t.Fatal(err)
	}
	e := &fakeLockEnv{
		t:                t,
		assetHex:         strings.Repeat("aa", 32),
		potAssetHex:      strings.Repeat("bb", 32),
		sellerAID:        "seller-aid",
		buyerAID:         "buyer-aid",
		sellerKey:        sellerKey,
		buyerKey:         buyerKey,
		policyKey:        policyKey,
		enclaveSPK:       encTree.ScriptPubKey,
		genesisHex:       genHex,
		genesis:          gen,
		feeRates:         map[string]int64{strings.Repeat("bb", 32): 100_000_000},
		mempoolSpent:     map[string]bool{},
		lockedWallet:     map[string]bool{},
		persistentLocked: map[string]bool{},
		mempoolTxids:     map[string]bool{},
		addrScripts:      map[string]string{},
	}

	policySrv := httptest.NewServer(http.HandlerFunc(e.handlePolicy))
	t.Cleanup(policySrv.Close)
	rpcSrv := httptest.NewServer(http.HandlerFunc(e.handleRPC))
	t.Cleanup(rpcSrv.Close)

	u, err := url.Parse(rpcSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	rpc := xchain.NewRPC(u.Hostname(), port, "u", "p")
	party := &Party{
		Node:   &Node{Chain: xchain.NewChain(rpc, "w")},
		Policy: NewPolicy(policySrv.URL),
		AID:    e.sellerAID,
		Key:    sellerKey,
		Asset:  e.assetHex,
	}
	return e, party
}

func (e *fakeLockEnv) addEnclaveCoin(txid string, vout uint32, atoms uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.enclaveCoins = append(e.enclaveCoins, fakeEnclaveCoin{
		txid:   txid,
		vout:   vout,
		asset:  e.assetHex,
		amount: fmt.Sprintf("%.8f", float64(atoms)/1e8),
	})
}

func (e *fakeLockEnv) addWalletCoin(txid string, vout uint32, atoms uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.walletCoins = append(e.walletCoins, fakeWalletCoin{
		txid:      txid,
		vout:      vout,
		asset:     e.potAssetHex,
		amount:    fmt.Sprintf("%.8f", float64(atoms)/1e8),
		spk:       "0014" + strings.Repeat("22", 20),
		spendable: true,
	})
}

func (e *fakeLockEnv) handlePolicy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/assets/"+e.assetHex:
		px := XOnly(e.policyKey)
		_ = json.NewEncoder(w).Encode(Asset{
			ID:        e.assetHex,
			Ticker:    "RST",
			Precision: 8,
			PolicyPub: hex.EncodeToString(px[:]),
		})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+e.sellerAID+"/address":
		_ = json.NewEncoder(w).Encode(map[string]string{
			"script_pubkey": hex.EncodeToString(e.enclaveSPK),
		})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+e.buyerAID:
		bx := XOnly(e.buyerKey)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"pubkeys": []string{hex.EncodeToString(bx[:])},
		})
	case r.Method == http.MethodPost && (r.URL.Path == "/v1/cosign" || r.URL.Path == "/v1/check"):
		dry := r.URL.Path == "/v1/check"
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		e.mu.Lock()
		e.cosignBodies = append(e.cosignBodies, append([]byte(nil), rawBody...))
		cerr := e.cosignErr
		legacy := e.legacyNoFeePot
		e.mu.Unlock()
		if cerr != "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"code": "refused", "error": cerr})
			return
		}
		var req CosignRequest
		if legacy {
			var legReq struct {
				Tx          string `json:"tx"`
				Asset       string `json:"asset"`
				SenderAID   string `json:"sender_aid"`
				Inputs      []int  `json:"inputs,omitempty"`
				SenderSig   string `json:"sender_sig,omitempty"`
				HTLCOutputs []struct {
					Output   int    `json:"output"`
					BuyerAID string `json:"buyer_aid"`
					Hash     string `json:"hash"`
					TSeq     uint32 `json:"t_seq"`
				} `json:"htlc_outputs,omitempty"`
				HTLCInputs   []HTLCInput       `json:"htlc_inputs,omitempty"`
				OrderOutputs []OrderOutput     `json:"order_outputs,omitempty"`
				OrderInputs  []OrderInput      `json:"order_inputs,omitempty"`
				Broadcast    bool              `json:"broadcast,omitempty"`
				UserSigs     map[string]string `json:"user_sigs,omitempty"`
				ExpiresAt    int64             `json:"expires_at,omitempty"`
				ExpirySig    string            `json:"expiry_sig,omitempty"`
			}
			dec := json.NewDecoder(bytes.NewReader(rawBody))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&legReq); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			req.Tx = legReq.Tx
			req.Asset = legReq.Asset
			req.SenderAID = legReq.SenderAID
			req.Inputs = legReq.Inputs
			req.SenderSig = legReq.SenderSig
			for _, o := range legReq.HTLCOutputs {
				req.HTLCOutputs = append(req.HTLCOutputs, HTLCOutput{
					Output: o.Output, BuyerAID: o.BuyerAID, Hash: o.Hash, TSeq: o.TSeq,
				})
			}
		} else {
			dec := json.NewDecoder(bytes.NewReader(rawBody))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
		}
		u, err := ParseTx(req.Tx)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": fmt.Sprintf("tx: %v", err)})
			return
		}
		if !legacy && len(req.HTLCOutputs) > 0 {
			assetInternal, _ := ReverseHex(e.assetHex)
			potInternal, _ := ReverseHex(e.potAssetHex)
			sellerProg, _ := ProgramOf(e.enclaveSPK)
			used := map[int]bool{}
			for _, o := range req.HTLCOutputs {
				if o.Output < 0 || o.Output >= len(u.Tx.Outputs) || used[o.Output] {
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(map[string]string{"code": "htlc", "error": fmt.Sprintf("HTLC output %d invalid or already used", o.Output)})
					return
				}
				used[o.Output] = true
				if o.FeePot == nil {
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(map[string]string{"code": "htlc", "error": fmt.Sprintf("HTLC output %d requires a fee_pot", o.Output)})
					return
				}
				potIdx := o.FeePot.Output
				if potIdx < 0 || potIdx >= len(u.Tx.Outputs) || used[potIdx] {
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(map[string]string{"code": "htlc", "error": fmt.Sprintf("HTLC output %d: fee pot output %d invalid or already used", o.Output, potIdx)})
					return
				}
				used[potIdx] = true
				if o.FeePot.SellerProgram != strings.ToLower(o.FeePot.SellerProgram) {
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(map[string]string{"code": "htlc", "error": "fee_pot.seller_program must be lowercase hex"})
					return
				}
				spBytes, err := hex.DecodeString(o.FeePot.SellerProgram)
				if err != nil || len(spBytes) != 32 {
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(map[string]string{"code": "htlc", "error": "fee_pot.seller_program must be 64 hex characters"})
					return
				}
				var payoutProg [32]byte
				copy(payoutProg[:], spBytes)
				hash, err := hex32(o.Hash)
				if err != nil {
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(map[string]string{"code": "htlc", "error": "invalid hash"})
					return
				}
				htlcOut := u.Tx.Outputs[o.Output]
				htlcVal, ok := explicitValue(htlcOut.Value)
				if !ok || htlcVal == 0 || len(htlcOut.Asset) != 33 || htlcOut.Asset[0] != 1 || !bytes.Equal(htlcOut.Asset[1:], assetInternal[:]) {
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(map[string]string{"code": "htlc", "error": "HTLC output asset/value mismatch"})
					return
				}
				htlcTree, err := (covenant.SwapHTLC{
					Hash: hash, BuyerX: XOnly(e.buyerKey), PolicyX: XOnly(e.policyKey),
					TSeq: o.TSeq, SellerProgram: sellerProg, Asset: assetInternal, Value: htlcVal,
				}).Tree()
				if err != nil || !bytes.Equal(htlcTree.ScriptPubKey, htlcOut.Script) {
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(map[string]string{"code": "htlc", "error": fmt.Sprintf("output %d is not the HTLC its terms describe", o.Output)})
					return
				}
				potOut := u.Tx.Outputs[potIdx]
				potVal, ok := explicitValue(potOut.Value)
				if !ok || potVal == 0 || len(potOut.Asset) != 33 || potOut.Asset[0] != 1 || !bytes.Equal(potOut.Asset[1:], potInternal[:]) {
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(map[string]string{"code": "htlc", "error": "fee pot output asset/value mismatch"})
					return
				}
				potTree, err := (covenant.FeePot{
					Hash: hash, BuyerX: XOnly(e.buyerKey), TSeq: o.TSeq,
					SellerProgram: payoutProg, FeeAsset: potInternal, Value: potVal,
				}).Tree()
				if err != nil || !bytes.Equal(potTree.ScriptPubKey, potOut.Script) {
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(map[string]string{"code": "htlc", "error": fmt.Sprintf("HTLC output %d: output %d is not the fee pot its terms describe", o.Output, potIdx)})
					return
				}
			}
		}
		if dry {
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
			return
		}
		e.mu.Lock()
		byOutpoint := map[string]Coin{}
		assetInternal, _ := ReverseHex(e.assetHex)
		potInternal, _ := ReverseHex(e.potAssetHex)
		for _, c := range e.enclaveCoins {
			v, _ := atoms(json.Number(c.amount))
			byOutpoint[outpointKey(c.txid, c.vout)] = Coin{Txid: c.txid, Vout: c.vout, Asset: assetInternal, Value: v, Script: e.enclaveSPK}
		}
		for _, c := range e.walletCoins {
			v, _ := atoms(json.Number(c.amount))
			spk, _ := hex.DecodeString(c.spk)
			byOutpoint[outpointKey(c.txid, c.vout)] = Coin{Txid: c.txid, Vout: c.vout, Asset: potInternal, Value: v, Script: spk}
		}
		e.mu.Unlock()
		u.Coins = make([]Coin, len(u.Tx.Inputs))
		for i, in := range u.Tx.Inputs {
			op := InputOutpoint(in)
			u.Coins[i] = byOutpoint[outpointKey(op.Txid, op.Vout)]
		}
		enc, _ := covenant.EnclaveTree(XOnly(e.sellerKey), XOnly(e.policyKey), nil)
		tl := enc.Leaves["transfer"]
		var sigs []CosignSig
		for _, i := range req.Inputs {
			h := u.Sighash(i, tl.Script, e.genesis)
			sig, err := schnorr.Sign(clonePrivKey(e.policyKey), h[:])
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			sigs = append(sigs, CosignSig{
				Input:     i,
				Sighash:   hex.EncodeToString(h[:]),
				PolicySig: hex.EncodeToString(sig.Serialize()),
				Leaf:      hex.EncodeToString(tl.Script),
				Control:   hex.EncodeToString(tl.Control),
			})
		}
		_ = json.NewEncoder(w).Encode(CosignResponse{Sigs: sigs})
	default:
		http.NotFound(w, r)
	}
}

func (e *fakeLockEnv) handleRPC(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     interface{}       `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeRes := func(res interface{}, rpcErr map[string]interface{}) {
		resp := map[string]interface{}{"id": req.ID}
		if rpcErr != nil {
			resp["error"] = rpcErr
		} else {
			resp["result"] = res
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	switch req.Method {
	case "getfeeexchangerates":
		writeRes(e.feeRates, nil)
	case "dumpassetlabels":
		writeRes(map[string]string{}, nil)
	case "getblockhash":
		writeRes(e.genesisHex, nil)
	case "getblockchaininfo":
		writeRes(map[string]interface{}{"mediantime": time.Now().Unix()}, nil)
	case "scantxoutset":
		unspents := make([]map[string]interface{}, 0, len(e.enclaveCoins))
		for _, c := range e.enclaveCoins {
			unspents = append(unspents, map[string]interface{}{
				"txid":   c.txid,
				"vout":   c.vout,
				"asset":  c.asset,
				"amount": json.Number(c.amount),
			})
		}
		writeRes(map[string]interface{}{"success": true, "unspents": unspents}, nil)
	case "gettxout":
		var txid string
		var vout uint32
		_ = json.Unmarshal(req.Params[0], &txid)
		_ = json.Unmarshal(req.Params[1], &vout)
		k := outpointKey(txid, vout)
		if e.mempoolSpent[k] {
			writeRes(nil, nil)
			return
		}
		for _, c := range e.enclaveCoins {
			if c.txid == txid && c.vout == vout {
				writeRes(map[string]interface{}{
					"value":        json.Number(c.amount),
					"asset":        c.asset,
					"scriptPubKey": map[string]string{"hex": hex.EncodeToString(e.enclaveSPK)},
				}, nil)
				return
			}
		}
		writeRes(nil, nil)
	case "listunspent":
		out := make([]map[string]interface{}, 0, len(e.walletCoins))
		for _, c := range e.walletCoins {
			k := outpointKey(c.txid, c.vout)
			if e.lockedWallet[k] || e.mempoolSpent[k] {
				continue
			}
			blinder := strings.Repeat("00", 32)
			if c.blinded {
				blinder = strings.Repeat("11", 32)
			}
			out = append(out, map[string]interface{}{
				"txid":          c.txid,
				"vout":          c.vout,
				"asset":         c.asset,
				"amount":        json.Number(c.amount),
				"scriptPubKey":  c.spk,
				"spendable":     c.spendable,
				"amountblinder": blinder,
			})
		}
		writeRes(out, nil)
	case "lockunspent":
		var unlock bool
		var ops []struct {
			Txid string `json:"txid"`
			Vout uint32 `json:"vout"`
		}
		_ = json.Unmarshal(req.Params[0], &unlock)
		_ = json.Unmarshal(req.Params[1], &ops)
		persistent := false
		if len(req.Params) >= 3 {
			_ = json.Unmarshal(req.Params[2], &persistent)
		}
		if unlock {
			e.unlockCalls++
			if e.failUnlockOnce {
				e.failUnlockOnce = false
				writeRes(nil, map[string]interface{}{"code": -1, "message": "temporary wallet unlock error"})
				return
			}
			for _, op := range ops {
				k := outpointKey(op.Txid, op.Vout)
				delete(e.lockedWallet, k)
				delete(e.persistentLocked, k)
			}
		} else {
			e.lockCalls++
			if e.lockReturnFalse {
				writeRes(false, nil)
				return
			}
			if persistent && e.failPersistLock {
				writeRes(nil, map[string]interface{}{"code": -1, "message": "persistent lock db error"})
				return
			}
			for _, op := range ops {
				k := outpointKey(op.Txid, op.Vout)
				e.lockedWallet[k] = true
				if persistent {
					e.persistentLocked[k] = true
				}
			}
		}
		writeRes(true, nil)
	case "getmempoolentry":
		var txid string
		_ = json.Unmarshal(req.Params[0], &txid)
		if e.mempoolTxids[txid] {
			writeRes(map[string]interface{}{"vsize": 500}, nil)
			return
		}
		writeRes(nil, map[string]interface{}{"code": -5, "message": "Transaction not in mempool"})
	case "gettransaction":
		writeRes(nil, map[string]interface{}{"code": -5, "message": "Invalid or non-wallet transaction id"})
	case "getrawtransaction":
		var txid string
		_ = json.Unmarshal(req.Params[0], &txid)
		if e.mempoolTxids[txid] {
			writeRes(map[string]interface{}{"txid": txid}, nil)
			return
		}
		writeRes(nil, map[string]interface{}{"code": -5, "message": "No such mempool or blockchain transaction"})
	case "getnewaddress":
		e.nextAddr++
		addr := fmt.Sprintf("addr-%d", e.nextAddr)
		spk := fmt.Sprintf("5120%064x", e.nextAddr)
		e.addrScripts[addr] = spk
		writeRes(addr, nil)
	case "validateaddress":
		var addr string
		_ = json.Unmarshal(req.Params[0], &addr)
		spk := e.addrScripts[addr]
		writeRes(map[string]interface{}{"isvalid": spk != "", "scriptPubKey": spk}, nil)
	case "signrawtransactionwithwallet":
		var raw string
		_ = json.Unmarshal(req.Params[0], &raw)
		tx, err := transaction.NewTxFromHex(raw)
		if err != nil {
			writeRes(nil, map[string]interface{}{"code": -22, "message": err.Error()})
			return
		}
		for i, in := range tx.Inputs {
			if len(in.Witness) == 0 {
				tx.Inputs[i].Witness = [][]byte{{0x30, 0x01}, {0x02, 0x02}}
			}
		}
		signedHex, _ := tx.ToHex()
		writeRes(map[string]interface{}{"hex": signedHex, "complete": true}, nil)
	case "sendrawtransaction":
		var raw string
		_ = json.Unmarshal(req.Params[0], &raw)
		tx, err := transaction.NewTxFromHex(raw)
		if err != nil {
			writeRes(nil, map[string]interface{}{"code": -22, "message": err.Error()})
			return
		}
		txid := tx.TxHash().String()
		if e.broadcastErr != "" {
			if e.broadcastInPool {
				for _, in := range tx.Inputs {
					op := InputOutpoint(in)
					e.mempoolSpent[outpointKey(op.Txid, op.Vout)] = true
				}
				e.mempoolTxids[txid] = true
				e.broadcasted = append(e.broadcasted, txid)
			}
			writeRes(nil, map[string]interface{}{"code": -26, "message": e.broadcastErr})
			return
		}
		for _, in := range tx.Inputs {
			op := InputOutpoint(in)
			e.mempoolSpent[outpointKey(op.Txid, op.Vout)] = true
		}
		e.mempoolTxids[txid] = true
		e.broadcasted = append(e.broadcasted, txid)
		writeRes(txid, nil)
	default:
		writeRes(nil, map[string]interface{}{"code": -32601, "message": "method not found: " + req.Method})
	}
}

func TestCheckLockFundsAndReserveLockMissingCoins(t *testing.T) {
	e, party := newFakeLockEnv(t)
	// Rate is 1:1 with reference atoms; at rfaPerVb=2:
	// lockFee = 900*2 = 1800, refundFee = 400*2 = 800, reserve = 1600, total = 20000 + 3400 = 23400.
	const (
		value    = 100
		potValue = 20000
		rfaPerVb = 2
	)

	// Enclave holds asset, wallet holds 0 pot-asset coins.
	e.addEnclaveCoin(strings.Repeat("01", 32), 0, 100)
	if err := party.CheckLockFunds(value, e.potAssetHex, potValue, rfaPerVb); err == nil || !strings.Contains(err.Error(), "the wallet holds 0") {
		t.Fatalf("CheckLockFunds with 0 pot coins = %v, want short wallet error", err)
	}
	if _, err := party.ReserveLock(value, e.potAssetHex, potValue, rfaPerVb); err == nil || !strings.Contains(err.Error(), "the wallet holds 0") {
		t.Fatalf("ReserveLock with 0 pot coins = %v, want short wallet error", err)
	}
	if e.lockCalls != 0 {
		t.Fatalf("lockCalls = %d, want 0", e.lockCalls)
	}

	// Wallet holds potValue alone, short of lock fee and refund reserves.
	e.addWalletCoin(strings.Repeat("02", 32), 0, potValue)
	if err := party.CheckLockFunds(value, e.potAssetHex, potValue, rfaPerVb); err == nil || !strings.Contains(err.Error(), "short of 23400") {
		t.Fatalf("CheckLockFunds with pot only = %v, want short of 23400", err)
	}
	if _, err := party.ReserveLock(value, e.potAssetHex, potValue, rfaPerVb); err == nil || !strings.Contains(err.Error(), "short of 23400") {
		t.Fatalf("ReserveLock with pot only = %v, want short of 23400", err)
	}

	// Add enough wallet coins so wallet is covered, then mark enclave coin spent in mempool.
	e.addWalletCoin(strings.Repeat("03", 32), 0, 5000)
	e.mu.Lock()
	e.mempoolSpent[outpointKey(strings.Repeat("01", 32), 0)] = true
	e.mu.Unlock()
	if err := party.CheckLockFunds(value, e.potAssetHex, potValue, rfaPerVb); err == nil || !strings.Contains(err.Error(), "enclave holds 0") {
		t.Fatalf("CheckLockFunds with mempool-spent enclave coin = %v, want enclave short error", err)
	}
	if _, err := party.ReserveLock(value, e.potAssetHex, potValue, rfaPerVb); err == nil || !strings.Contains(err.Error(), "enclave holds 0") {
		t.Fatalf("ReserveLock with mempool-spent enclave coin = %v, want enclave short error", err)
	}
	if e.lockCalls != 0 {
		t.Fatalf("lockCalls after failed checks = %d, want 0", e.lockCalls)
	}

	// Unspend enclave coin: CheckLockFunds passes without locking; ReserveLock locks non-persistently.
	e.mu.Lock()
	delete(e.mempoolSpent, outpointKey(strings.Repeat("01", 32), 0))
	e.mu.Unlock()
	if err := party.CheckLockFunds(value, e.potAssetHex, potValue, rfaPerVb); err != nil {
		t.Fatalf("CheckLockFunds failed with sufficient funds: %v", err)
	}
	if e.lockCalls != 0 {
		t.Fatalf("CheckLockFunds called lockunspent %d times, want 0", e.lockCalls)
	}

	resv, err := party.ReserveLock(value, e.potAssetHex, potValue, rfaPerVb)
	if err != nil {
		t.Fatalf("ReserveLock failed with sufficient funds: %v", err)
	}
	if len(resv.EnclaveCoins()) != 1 || len(resv.FeeCoins()) != 2 {
		t.Fatalf("reserved %d enclave / %d fee coins, want 1 / 2", len(resv.EnclaveCoins()), len(resv.FeeCoins()))
	}
	e.mu.Lock()
	lockedCount := len(e.lockedWallet)
	persistentCount := len(e.persistentLocked)
	e.mu.Unlock()
	if lockedCount != 2 || persistentCount != 0 {
		t.Fatalf("lockedWallet=%d persistentLocked=%d, want 2 temporary locks", lockedCount, persistentCount)
	}

	// Release unlocks wallet coins and is idempotent.
	if err := resv.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if err := resv.Release(); err != nil {
		t.Fatalf("second Release: %v", err)
	}
	var nilResv *LockReservation
	if err := nilResv.Release(); err != nil {
		t.Fatalf("nil Release: %v", err)
	}
	e.mu.Lock()
	lockedAfter := len(e.lockedWallet)
	unlocks := e.unlockCalls
	e.mu.Unlock()
	if lockedAfter != 0 || unlocks != 1 {
		t.Fatalf("after Release: locked=%d unlocks=%d, want 0 / 1", lockedAfter, unlocks)
	}
}

func TestReserveLockConcurrencyNoDoubleReserve(t *testing.T) {
	t.Run("single_set_only_one_wins", func(t *testing.T) {
		e, party := newFakeLockEnv(t)
		e.addEnclaveCoin(strings.Repeat("10", 32), 0, 100)
		e.addWalletCoin(strings.Repeat("20", 32), 0, 30000)

		const workers = 8
		start := make(chan struct{})
		resCh := make(chan *LockReservation, workers)
		errCh := make(chan error, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				r, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
				if err != nil {
					errCh <- err
					return
				}
				resCh <- r
			}()
		}
		close(start)
		wg.Wait()
		close(resCh)
		close(errCh)

		var wins []*LockReservation
		for r := range resCh {
			wins = append(wins, r)
		}
		if len(wins) != 1 {
			t.Fatalf("got %d reservations for a single coin set, want 1", len(wins))
		}
		if err := wins[0].Release(); err != nil {
			t.Fatalf("Release: %v", err)
		}
		next, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
		if err != nil {
			t.Fatalf("ReserveLock after Release failed: %v", err)
		}
		_ = next.Release()
	})

	t.Run("two_sets_disjoint_coins", func(t *testing.T) {
		e, party := newFakeLockEnv(t)
		e.addEnclaveCoin(strings.Repeat("11", 32), 0, 100)
		e.addEnclaveCoin(strings.Repeat("12", 32), 0, 100)
		e.addWalletCoin(strings.Repeat("21", 32), 0, 30000)
		e.addWalletCoin(strings.Repeat("22", 32), 0, 30000)

		start := make(chan struct{})
		resCh := make(chan *LockReservation, 4)
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if r, err := party.ReserveLock(100, e.potAssetHex, 20000, 2); err == nil {
					resCh <- r
				}
			}()
		}
		close(start)
		wg.Wait()
		close(resCh)

		var wins []*LockReservation
		for r := range resCh {
			wins = append(wins, r)
			defer func(rr *LockReservation) { _ = rr.Release() }(r)
		}
		if len(wins) != 2 {
			t.Fatalf("got %d reservations for two coin sets, want 2", len(wins))
		}
		seen := map[string]bool{}
		for _, r := range wins {
			for _, c := range append(r.EnclaveCoins(), r.FeeCoins()...) {
				k := outpointKey(c.Txid, c.Vout)
				if seen[k] {
					t.Fatalf("coin %s double-reserved across concurrent callers", k)
				}
				seen[k] = true
			}
		}
	})
}

func TestLockReservedLifecycle(t *testing.T) {
	e, party := newFakeLockEnv(t)
	e.addEnclaveCoin(strings.Repeat("31", 32), 0, 100)
	e.addWalletCoin(strings.Repeat("41", 32), 0, 30000)

	secret := []byte("01234567890123456789012345678901")
	terms := SwapTerms{
		Hash:      sha256.Sum256(secret),
		SellerAID: e.sellerAID,
		BuyerAID:  e.buyerAID,
		TSeq:      uint32(time.Now().Add(4 * time.Hour).Unix()),
		Value:     100,
		PotAsset:  e.potAssetHex,
		PotValue:  20000,
	}

	// Failure before broadcast (cosign refused) leaves reservation unspent so Release unlocks coins.
	e.mu.Lock()
	e.cosignErr = "policy rejected"
	e.mu.Unlock()
	resv, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
	if err != nil {
		t.Fatalf("ReserveLock: %v", err)
	}
	if _, err := party.LockReserved(terms, resv); err == nil {
		t.Fatal("LockReserved succeeded despite cosign error")
	}
	if err := resv.Release(); err != nil {
		t.Fatalf("Release after cosign error: %v", err)
	}
	e.mu.Lock()
	lockedAfterFail := len(e.lockedWallet)
	e.cosignErr = ""
	e.mu.Unlock()
	if lockedAfterFail != 0 {
		t.Fatalf("wallet still has %d locked coins after failed LockReserved + Release", lockedAfterFail)
	}

	// Released reservation cannot be used.
	if _, err := party.LockReserved(terms, resv); err == nil {
		t.Fatal("LockReserved succeeded on a released reservation")
	}

	// Reserve again and succeed through broadcast.
	resv2, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
	if err != nil {
		t.Fatalf("second ReserveLock: %v", err)
	}
	// Mismatched terms are refused without consuming the reservation.
	badTerms := terms
	badTerms.Value = 99
	if _, err := party.LockReserved(badTerms, resv2); err == nil {
		t.Fatal("LockReserved accepted mismatched terms")
	}

	unlocksBefore := e.unlockCalls
	locked, err := party.LockReserved(terms, resv2)
	if err != nil {
		t.Fatalf("LockReserved: %v", err)
	}
	if locked.Txid == "" || len(locked.Reserve) != 2 {
		t.Fatalf("unexpected Locked result: %+v", locked)
	}
	// Reusing a spent reservation is refused.
	if _, err := party.LockReserved(terms, resv2); err == nil {
		t.Fatal("LockReserved reused a spent reservation")
	}
	// Release after broadcast clears in-memory reservation without calling lockunspent(true) on spent inputs.
	if err := resv2.Release(); err != nil {
		t.Fatalf("Release after broadcast: %v", err)
	}
	e.mu.Lock()
	unlocksAfter := e.unlockCalls
	persistentReserve := len(e.persistentLocked)
	e.mu.Unlock()
	if unlocksAfter != unlocksBefore {
		t.Fatalf("Release unlocked spent fee inputs: unlocks before=%d after=%d", unlocksBefore, unlocksAfter)
	}
	if persistentReserve != 2 {
		t.Fatalf("persistent refund reserve locks = %d, want 2", persistentReserve)
	}
}

func TestReleaseRetriesAfterUnlockFailure(t *testing.T) {
	e, party := newFakeLockEnv(t)
	e.addEnclaveCoin(strings.Repeat("51", 32), 0, 100)
	e.addWalletCoin(strings.Repeat("52", 32), 0, 30000)

	resv, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
	if err != nil {
		t.Fatalf("ReserveLock: %v", err)
	}
	e.mu.Lock()
	e.failUnlockOnce = true
	e.mu.Unlock()

	// First Release fails to unlock wallet coins and must NOT mark cleanup complete.
	if err := resv.Release(); err == nil {
		t.Fatal("Release succeeded despite wallet unlock error")
	}
	e.mu.Lock()
	lockedAfterFail := len(e.lockedWallet)
	e.mu.Unlock()
	if lockedAfterFail != 1 {
		t.Fatalf("expected wallet coin to remain locked after failed unlock, got %d", lockedAfterFail)
	}
	// Fee coin remains reserved in memory until unlock succeeds.
	if _, err := party.ReserveLock(100, e.potAssetHex, 20000, 2); err == nil {
		t.Fatal("ReserveLock succeeded while previous fee coin unlock had not succeeded")
	}

	// Retry Release: succeeds and frees the wallet coin for reuse.
	if err := resv.Release(); err != nil {
		t.Fatalf("retry Release failed: %v", err)
	}
	resv2, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
	if err != nil {
		t.Fatalf("ReserveLock after retry Release failed: %v", err)
	}
	_ = resv2.Release()
}

func TestLockReservedAmbiguousBroadcastAndReserveLockError(t *testing.T) {
	t.Run("ambiguous_broadcast_in_mempool", func(t *testing.T) {
		e, party := newFakeLockEnv(t)
		e.addEnclaveCoin(strings.Repeat("61", 32), 0, 100)
		e.addWalletCoin(strings.Repeat("62", 32), 0, 30000)
		e.mu.Lock()
		e.broadcastErr = "connection reset after accept"
		e.broadcastInPool = true
		e.mu.Unlock()

		resv, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
		if err != nil {
			t.Fatalf("ReserveLock: %v", err)
		}
		defer func() { _ = resv.Release() }()
		terms := SwapTerms{
			Hash:      sha256.Sum256([]byte("01234567890123456789012345678901")),
			SellerAID: e.sellerAID,
			BuyerAID:  e.buyerAID,
			TSeq:      uint32(time.Now().Add(4 * time.Hour).Unix()),
			Value:     100,
			PotAsset:  e.potAssetHex,
			PotValue:  20000,
		}
		locked, err := party.LockReserved(terms, resv)
		if err != nil || locked == nil || locked.Txid == "" {
			t.Fatalf("LockReserved did not recover tx already in mempool: locked=%+v err=%v", locked, err)
		}
	})

	t.Run("persistent_refund_lock_failure_preserves_locked", func(t *testing.T) {
		e, party := newFakeLockEnv(t)
		e.addEnclaveCoin(strings.Repeat("63", 32), 0, 100)
		e.addWalletCoin(strings.Repeat("64", 32), 0, 30000)
		e.mu.Lock()
		e.failPersistLock = true
		e.mu.Unlock()

		resv, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
		if err != nil {
			t.Fatalf("ReserveLock: %v", err)
		}
		defer func() { _ = resv.Release() }()
		terms := SwapTerms{
			Hash:      sha256.Sum256([]byte("11234567890123456789012345678901")),
			SellerAID: e.sellerAID,
			BuyerAID:  e.buyerAID,
			TSeq:      uint32(time.Now().Add(4 * time.Hour).Unix()),
			Value:     100,
			PotAsset:  e.potAssetHex,
			PotValue:  20000,
		}
		locked, err := party.LockReserved(terms, resv)
		var rle *ReserveLockError
		if locked == nil || locked.Txid == "" || !errors.As(err, &rle) {
			t.Fatalf("expected Locked + ReserveLockError, got locked=%+v err=%v", locked, err)
		}
	})

	t.Run("fee_rate_spike_after_reserve", func(t *testing.T) {
		e, party := newFakeLockEnv(t)
		e.addEnclaveCoin(strings.Repeat("65", 32), 0, 100)
		e.addWalletCoin(strings.Repeat("66", 32), 0, 23400) // exact at rate=1e8

		resv, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
		if err != nil {
			t.Fatalf("ReserveLock: %v", err)
		}
		defer func() { _ = resv.Release() }()

		// Exchange rate drops by 10x -> required fee atoms increase 10x.
		e.mu.Lock()
		e.feeRates[e.potAssetHex] = 10_000_000
		e.mu.Unlock()
		terms := SwapTerms{
			Hash:      sha256.Sum256([]byte("21234567890123456789012345678901")),
			SellerAID: e.sellerAID,
			BuyerAID:  e.buyerAID,
			TSeq:      uint32(time.Now().Add(4 * time.Hour).Unix()),
			Value:     100,
			PotAsset:  e.potAssetHex,
			PotValue:  20000,
		}
		if _, err := party.LockReserved(terms, resv); err == nil || !strings.Contains(err.Error(), "short of current requirement") {
			t.Fatalf("LockReserved after rate drop = %v, want short of current requirement", err)
		}
	})
}

func TestLockReservedConcurrentDisjoint(t *testing.T) {
	e, party := newFakeLockEnv(t)
	e.addEnclaveCoin(strings.Repeat("71", 32), 0, 100)
	e.addEnclaveCoin(strings.Repeat("72", 32), 0, 100)
	e.addWalletCoin(strings.Repeat("73", 32), 0, 30000)
	e.addWalletCoin(strings.Repeat("74", 32), 0, 30000)

	r1, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
	if err != nil {
		t.Fatalf("ReserveLock 1: %v", err)
	}
	r2, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
	if err != nil {
		t.Fatalf("ReserveLock 2: %v", err)
	}
	defer func() {
		_ = r1.Release()
		_ = r2.Release()
	}()

	start := make(chan struct{})
	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	for idx, resv := range []*LockReservation{r1, r2} {
		wg.Add(1)
		go func(i int, rv *LockReservation) {
			defer wg.Done()
			<-start
			terms := SwapTerms{
				Hash:      sha256.Sum256([]byte(fmt.Sprintf("concurrent-secret-%014d", i))),
				SellerAID: e.sellerAID,
				BuyerAID:  e.buyerAID,
				TSeq:      uint32(time.Now().Add(4 * time.Hour).Unix()),
				Value:     100,
				PotAsset:  e.potAssetHex,
				PotValue:  20000,
			}
			_, err := party.LockReserved(terms, rv)
			errCh <- err
		}(idx, resv)
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent LockReserved failed: %v", err)
		}
	}
}

func TestFeeAtomsOverflowAndWalletCoinsPersistence(t *testing.T) {
	e, party := newFakeLockEnv(t)
	e.addWalletCoin(strings.Repeat("81", 32), 0, 50000)

	// Overflow in vsize*rfaPerVb*1e8 must error instead of wrapping.
	if _, err := party.Node.FeeAtoms(e.potAssetHex, 900, math.MaxUint64/10); err == nil {
		t.Fatal("FeeAtoms did not reject overflowing fee")
	}
	if _, _, _, err := party.Node.LockFeeNeed(e.potAssetHex, math.MaxUint64-10, 2); err == nil {
		t.Fatal("LockFeeNeed did not reject overflowing total")
	}

	// WalletCoins preserves persistent locking for existing callers.
	cs, err := party.Node.WalletCoins(e.potAssetHex, 1000)
	if err != nil {
		t.Fatalf("WalletCoins: %v", err)
	}
	e.mu.Lock()
	persisted := len(e.persistentLocked)
	e.mu.Unlock()
	if persisted != len(cs) {
		t.Fatalf("WalletCoins persistent locks = %d, want %d", persisted, len(cs))
	}
	if err := party.Node.Unlock(cs); err != nil {
		t.Fatalf("Unlock: %v", err)
	}

	// lockunspent returning false is treated as an error.
	e.mu.Lock()
	e.lockReturnFalse = true
	e.mu.Unlock()
	if _, err := party.Node.WalletCoins(e.potAssetHex, 1000); err == nil {
		t.Fatal("WalletCoins succeeded when lockunspent returned false")
	}
}

func TestReservationDeepCopyAndIncompleteParty(t *testing.T) {
	e, party := newFakeLockEnv(t)
	e.addEnclaveCoin(strings.Repeat("91", 32), 0, 100)
	e.addWalletCoin(strings.Repeat("92", 32), 0, 30000)

	resv, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
	if err != nil {
		t.Fatalf("ReserveLock: %v", err)
	}
	defer func() { _ = resv.Release() }()

	enc := resv.EnclaveCoins()
	orig := enc[0].Script[0]
	enc[0].Script[0] ^= 0xff
	if resv.EnclaveCoins()[0].Script[0] != orig {
		t.Fatal("mutating EnclaveCoins().Script mutated reservation state")
	}

	incomplete := []*Party{
		nil,
		{},
		{Node: &Node{}, Policy: party.Policy, Key: party.Key, AID: "a", Asset: e.assetHex},
		{Node: party.Node, Policy: party.Policy, AID: "a", Asset: e.assetHex},
		{Node: party.Node, Policy: party.Policy, Key: party.Key, Asset: e.assetHex},
		{Node: party.Node, Policy: party.Policy, Key: party.Key, AID: "a"},
	}
	for i, p := range incomplete {
		if err := p.CheckLockFunds(100, e.potAssetHex, 20000, 2); err == nil {
			t.Fatalf("case %d: CheckLockFunds succeeded on incomplete party", i)
		}
		if _, err := p.ReserveLock(100, e.potAssetHex, 20000, 2); err == nil {
			t.Fatalf("case %d: ReserveLock succeeded on incomplete party", i)
		}
	}
}

func TestRefundRetryDoesNotUnlockActiveReservation(t *testing.T) {
	fx := newRefundFixture(t)
	defer fx.cleanup()

	// Delist the original pot asset so leg 0 falls back to altAssetHex and
	// releases its unused reserve coin (res0).
	fx.node.rates = map[string]int64{
		fx.altAssetHex: 100_000_000,
	}
	altCoin1 := fakeUTXO{
		Txid:          strings.Repeat("b1", 32),
		Vout:          0,
		Asset:         fx.altAssetHex,
		Value:         10_000,
		ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x61)),
		Confirmations: 6,
		Spendable:     true,
	}
	// altCoin2 covers leg 0's fee (~840 atoms) with no reusable change left for leg 1,
	// forcing Refund to fail on leg 1 so a retry is required.
	altCoin2 := fakeUTXO{
		Txid:          strings.Repeat("b2", 32),
		Vout:          0,
		Asset:         fx.altAssetHex,
		Value:         860,
		ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x62)),
		Confirmations: 6,
		Spendable:     true,
	}
	fx.node.addWalletUTXO(altCoin1)
	fx.node.addWalletUTXO(altCoin2)

	// Hold altCoin1 in memory as reserved; SelectFeeCoins must skip it and pick altCoin2.
	altInternal, err := ReverseHex(fx.altAssetHex)
	if err != nil {
		t.Fatal(err)
	}
	reservedAlt := Coin{Txid: altCoin1.Txid, Vout: altCoin1.Vout, Asset: altInternal, Value: altCoin1.Value, Script: p2wpkhSPK(0x61)}
	fx.party.Node.reserve([]Coin{reservedAlt})
	defer fx.party.Node.unreserve([]Coin{reservedAlt})

	txids1, err := fx.party.Refund(fx.locked, 2)
	if err == nil {
		t.Fatal("first Refund unexpectedly succeeded on leg 1")
	}
	if len(txids1) != 1 {
		t.Fatalf("first Refund broadcast %d txids, want 1", len(txids1))
	}
	if fx.node.isLocked(altCoin1.Txid, altCoin1.Vout) {
		t.Fatal("SelectFeeCoins locked an in-memory reserved coin")
	}
	res0 := fx.locked.Reserve[0]
	if fx.node.isLocked(res0.Txid, res0.Vout) {
		t.Fatal("leg 0 fallback did not unlock unused reserve coin res0")
	}

	// Simulate a concurrent seller reserving res0 before Refund retries.
	fx.node.lockCoin(res0, false)
	fx.party.Node.reserve([]Coin{res0})
	defer fx.party.Node.unreserve([]Coin{res0})

	// Fund leg 1 and retry Refund: leg 0 is now spent (c == nil) and leg 1 succeeds.
	fx.node.addWalletUTXO(fakeUTXO{
		Txid:          strings.Repeat("b3", 32),
		Vout:          0,
		Asset:         fx.altAssetHex,
		Value:         10_000,
		ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x63)),
		Confirmations: 6,
		Spendable:     true,
	})
	txids2, err := fx.party.Refund(fx.locked, 2)
	if err != nil {
		t.Fatalf("second Refund: %v", err)
	}
	if len(txids2) != 1 {
		t.Fatalf("second Refund broadcast %d txids, want 1", len(txids2))
	}
	if !fx.node.isLocked(res0.Txid, res0.Vout) {
		t.Fatal("Refund retry unlocked res0 while held by an active LockReservation")
	}
	if fx.node.isLocked(altCoin1.Txid, altCoin1.Vout) {
		t.Fatal("SelectFeeCoins touched in-memory reserved altCoin1 on retry")
	}
}
