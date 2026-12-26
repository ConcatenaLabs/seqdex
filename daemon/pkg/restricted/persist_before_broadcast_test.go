package restricted

import (
	"crypto/sha256"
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
	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

func TestLockReservedWithHookOrderingFailureAndRejection(t *testing.T) {
	terms := func(e *fakeLockEnv) SwapTerms {
		return SwapTerms{
			Hash:      sha256.Sum256([]byte("01234567890123456789012345678901")),
			SellerAID: e.sellerAID,
			BuyerAID:  e.buyerAID,
			TSeq:      uint32(time.Now().Add(4 * time.Hour).Unix()),
			Value:     100,
			PotAsset:  e.potAssetHex,
			PotValue:  20000,
		}
	}

	t.Run("hook_runs_before_broadcast_with_inputs", func(t *testing.T) {
		e, party := newFakeLockEnv(t)
		enclaveTxid := strings.Repeat("51", 32)
		feeTxid := strings.Repeat("52", 32)
		e.addEnclaveCoin(enclaveTxid, 0, 100)
		e.addWalletCoin(feeTxid, 0, 30000)

		resv, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
		if err != nil {
			t.Fatalf("ReserveLock: %v", err)
		}
		defer func() { _ = resv.Release() }()

		var hookCalled bool
		var hookTxid string
		locked, err := party.LockReservedWithHook(terms(e), resv, func(l *Locked) error {
			hookCalled = true
			hookTxid = l.Txid
			e.mu.Lock()
			bcastCount := len(e.broadcasted)
			e.mu.Unlock()
			if bcastCount != 0 {
				return fmt.Errorf("broadcast already occurred before hook (count=%d)", bcastCount)
			}
			if len(l.Inputs) != 2 {
				return fmt.Errorf("expected 2 inputs in Locked, got %+v", l.Inputs)
			}
			if len(l.FeeInputs) != 1 || l.FeeInputs[0].Txid != feeTxid {
				return fmt.Errorf("unexpected FeeInputs: %+v", l.FeeInputs)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("LockReservedWithHook: %v", err)
		}
		if !hookCalled || locked.Txid != hookTxid {
			t.Fatalf("hookCalled=%v hookTxid=%q locked=%+v", hookCalled, hookTxid, locked)
		}
	})

	t.Run("hook_failure_prevents_broadcast_and_unlocks", func(t *testing.T) {
		e, party := newFakeLockEnv(t)
		e.addEnclaveCoin(strings.Repeat("53", 32), 0, 100)
		e.addWalletCoin(strings.Repeat("54", 32), 0, 30000)

		resv, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
		if err != nil {
			t.Fatalf("ReserveLock: %v", err)
		}
		wantErr := errors.New("persist failed")
		locked, err := party.LockReservedWithHook(terms(e), resv, func(*Locked) error { return wantErr })
		if !errors.Is(err, wantErr) || locked != nil {
			t.Fatalf("got (%+v, %v), want (nil, %v)", locked, err, wantErr)
		}
		if err := resv.Release(); err != nil {
			t.Fatalf("Release: %v", err)
		}
		e.mu.Lock()
		bcast := len(e.broadcasted)
		lockedCnt := len(e.lockedWallet)
		e.mu.Unlock()
		if bcast != 0 {
			t.Fatalf("sendrawtransaction called %d times despite hook failure", bcast)
		}
		if lockedCnt != 0 {
			t.Fatalf("wallet still has %d locked coins after hook failure + Release", lockedCnt)
		}
	})

	t.Run("definite_rpc_rejection_unlocks_coins", func(t *testing.T) {
		e, party := newFakeLockEnv(t)
		e.addEnclaveCoin(strings.Repeat("55", 32), 0, 100)
		e.addWalletCoin(strings.Repeat("56", 32), 0, 30000)
		e.mu.Lock()
		e.broadcastErr = "min relay fee not met"
		e.mu.Unlock()

		resv, err := party.ReserveLock(100, e.potAssetHex, 20000, 2)
		if err != nil {
			t.Fatalf("ReserveLock: %v", err)
		}
		if _, err := party.LockReservedWithHook(terms(e), resv, func(*Locked) error { return nil }); err == nil {
			t.Fatal("expected broadcast error")
		}
		if err := resv.Release(); err != nil {
			t.Fatalf("Release: %v", err)
		}
		e.mu.Lock()
		lockedCnt := len(e.lockedWallet)
		e.mu.Unlock()
		if lockedCnt != 0 {
			t.Fatalf("wallet still has %d locked coins after definite RPC rejection", lockedCnt)
		}
	})
}

func TestNodeCheckTxAbsenceAndRefundGatedNeverLanded(t *testing.T) {
	assetHex := strings.Repeat("aa", 32)
	feeHex := strings.Repeat("bb", 32)
	assetInt, _ := ReverseHex(assetHex)
	feeInt, _ := ReverseHex(feeHex)
	policyKey, _ := btcec.NewPrivateKey()
	var makerProg, makerEnclave [32]byte
	for i := range makerProg {
		makerProg[i] = byte(0x10 + i)
		makerEnclave[i] = byte(0x50 + i)
	}
	expiry := uint32(1_700_000_000)
	order := covenant.GatedOrder{
		AssetA:       assetInt,
		AssetB:       feeInt,
		RateNum:      2,
		RateDen:      1,
		MinLot:       100,
		MakerProg:    makerProg[:],
		PolicyX:      XOnly(policyKey),
		Expiry:       expiry,
		MakerEnclave: makerEnclave,
	}
	placeTxid := strings.Repeat("dd", 32)
	enclaveIn := Outpoint{Txid: strings.Repeat("11", 32), Vout: 0}
	feeIn := Outpoint{Txid: strings.Repeat("22", 32), Vout: 1}
	placed := &Placed{
		Terms: GatedTerms{
			AssetB:   feeHex,
			Value:    600,
			RateNum:  2,
			RateDen:  1,
			MinLot:   100,
			Expiry:   expiry,
			FeeAsset: feeHex,
		},
		Order:     order,
		Txid:      placeTxid,
		Vout:      0,
		MakerProg: makerProg[:],
		Reserve:   Coin{Txid: placeTxid, Vout: 1, Asset: feeInt, Value: 800, Script: []byte{0x00, 0x14}},
		Inputs:    []Outpoint{enclaveIn, feeIn},
		FeeInputs: []Outpoint{feeIn},
	}

	type rpcState struct {
		mu              sync.Mutex
		medianTime      int64
		utxos           map[string]map[string]interface{}
		mempool         map[string]bool
		rawTxs          map[string]map[string]interface{}
		walletTxs       map[string]map[string]interface{}
		locked          map[string]bool
		blocks          map[int64]string
		blockHeaders    map[string]map[string]interface{}
		blockBodies     map[string]map[string]interface{}
		tip             int64
		mempoolEntryErr string
	}

	newParty := func(t *testing.T, st *rpcState) *Party {
		t.Helper()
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
			st.mu.Lock()
			defer st.mu.Unlock()
			switch req.Method {
			case "getblockchaininfo":
				reply(map[string]interface{}{"mediantime": st.medianTime}, 0, "")
			case "gettxout":
				var txid string
				var vout uint32
				_ = json.Unmarshal(req.Params[0], &txid)
				_ = json.Unmarshal(req.Params[1], &vout)
				reply(st.utxos[fmt.Sprintf("%s:%d", txid, vout)], 0, "")
			case "getmempoolentry":
				if st.mempoolEntryErr != "" {
					reply(nil, -1, st.mempoolEntryErr)
					return
				}
				var txid string
				_ = json.Unmarshal(req.Params[0], &txid)
				if st.mempool[txid] {
					reply(map[string]interface{}{"vsize": 200}, 0, "")
					return
				}
				reply(nil, -5, "Transaction not in mempool")
			case "getrawtransaction":
				var txid string
				_ = json.Unmarshal(req.Params[0], &txid)
				if rt, ok := st.rawTxs[txid]; ok {
					reply(rt, 0, "")
					return
				}
				reply(nil, -5, "No such mempool or blockchain transaction")
			case "gettransaction":
				var txid string
				_ = json.Unmarshal(req.Params[0], &txid)
				if wt, ok := st.walletTxs[txid]; ok {
					reply(wt, 0, "")
					return
				}
				reply(nil, -5, "Invalid or non-wallet transaction id")
			case "abandontransaction":
				reply(nil, -5, "Invalid or non-wallet transaction id")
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
						delete(st.locked, k)
					} else {
						st.locked[k] = true
					}
				}
				reply(true, 0, "")
			case "getrawmempool":
				reply([]string{}, 0, "")
			case "getblockcount":
				reply(st.tip, 0, "")
			case "getblockhash":
				var h int64
				_ = json.Unmarshal(req.Params[0], &h)
				if bh, ok := st.blocks[h]; ok {
					reply(bh, 0, "")
					return
				}
				reply(fmt.Sprintf("blk-%d", h), 0, "")
			case "getblockheader":
				var bh string
				_ = json.Unmarshal(req.Params[0], &bh)
				if hdr, ok := st.blockHeaders[bh]; ok {
					reply(hdr, 0, "")
					return
				}
				reply(nil, -5, "Block not found")
			case "getblock":
				var bh string
				_ = json.Unmarshal(req.Params[0], &bh)
				if body, ok := st.blockBodies[bh]; ok {
					reply(body, 0, "")
					return
				}
				reply(map[string]interface{}{"hash": bh, "tx": []interface{}{}}, 0, "")
			default:
				reply(nil, -32601, "unsupported: "+req.Method)
			}
		}))
		t.Cleanup(srv.Close)
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())
		return &Party{
			Node:  &Node{Chain: xchain.NewChain(xchain.NewRPC(u.Hostname(), port, "u", "p"), "w")},
			Asset: assetHex,
		}
	}

	t.Run("before_expiry_with_unspent_inputs_waits", func(t *testing.T) {
		st := &rpcState{
			medianTime: int64(expiry) - 60,
			utxos: map[string]map[string]interface{}{
				fmt.Sprintf("%s:%d", enclaveIn.Txid, enclaveIn.Vout): {"value": json.Number("0.00000600"), "asset": assetHex, "scriptPubKey": map[string]interface{}{"hex": "5120" + strings.Repeat("11", 32)}},
				fmt.Sprintf("%s:%d", feeIn.Txid, feeIn.Vout):         {"value": json.Number("0.00050000"), "asset": feeHex, "scriptPubKey": map[string]interface{}{"hex": "0014" + strings.Repeat("22", 20)}},
			},
			locked: map[string]bool{fmt.Sprintf("%s:%d", feeIn.Txid, feeIn.Vout): true},
		}
		party := newParty(t, st)
		_, err := party.RefundGatedAt(placed, 2)
		if err == nil || !strings.Contains(err.Error(), "opens at the expiry") {
			t.Fatalf("expected opens-at-expiry error, got %v", err)
		}
		if !st.locked[fmt.Sprintf("%s:%d", feeIn.Txid, feeIn.Vout)] {
			t.Fatal("fee input must remain locked before expiry when unspent")
		}
	})

	t.Run("after_expiry_never_landed_broadcasts_self_spend_and_waits_for_burial", func(t *testing.T) {
		st := &rpcState{
			medianTime: int64(expiry) + 60,
			utxos: map[string]map[string]interface{}{
				fmt.Sprintf("%s:%d", enclaveIn.Txid, enclaveIn.Vout): {"value": json.Number("0.00000600"), "asset": assetHex, "scriptPubKey": map[string]interface{}{"hex": "5120" + strings.Repeat("11", 32)}},
				fmt.Sprintf("%s:%d", feeIn.Txid, feeIn.Vout):         {"value": json.Number("0.00050000"), "asset": feeHex, "scriptPubKey": map[string]interface{}{"hex": "0014" + strings.Repeat("22", 20)}},
			},
			locked: map[string]bool{fmt.Sprintf("%s:%d", feeIn.Txid, feeIn.Vout): true},
		}
		party := newParty(t, st)
		// Without burial of a conflicting spend, RefundGatedAt must NOT prematurely return ErrGatedNeverLanded;
		// it attempts to self-spend feeIn (fails here because fake RPC omits getfeeexchangerates/sendrawtransaction)
		// and stays pending so late confirmation can never slip past Ended.
		txid, err := party.RefundGatedAt(placed, 2)
		if txid != "" || err == nil || errors.Is(err, ErrGatedNeverLanded) {
			t.Fatalf("after expiry with unspent inputs must not end without buried conflicting spend, got (%q, %v)", txid, err)
		}
		if !st.locked[fmt.Sprintf("%s:%d", feeIn.Txid, feeIn.Vout)] {
			t.Fatal("fee input lock must stay intact when cancellation respend fails")
		}
	})

	t.Run("conflicting_buried_spend_ends_even_before_expiry", func(t *testing.T) {
		otherTxid := strings.Repeat("ee", 32)
		st := &rpcState{
			medianTime: int64(expiry) - 600,
			tip:        20,
			utxos: map[string]map[string]interface{}{
				fmt.Sprintf("%s:%d", feeIn.Txid, feeIn.Vout): {"value": json.Number("0.00050000"), "asset": feeHex, "scriptPubKey": map[string]interface{}{"hex": "0014" + strings.Repeat("22", 20)}},
			},
			locked: map[string]bool{fmt.Sprintf("%s:%d", feeIn.Txid, feeIn.Vout): true},
			blocks: map[int64]string{10: "blk-10"},
			blockHeaders: map[string]map[string]interface{}{
				"blk-10": {"height": 10, "confirmations": 11},
			},
			blockBodies: map[string]map[string]interface{}{
				"blk-10": {
					"hash": "blk-10",
					"tx": []map[string]interface{}{
						{
							"txid": otherTxid,
							"vin":  []map[string]interface{}{{"txid": enclaveIn.Txid, "vout": enclaveIn.Vout}},
						},
					},
				},
			},
		}
		party := newParty(t, st)
		txid, err := party.RefundGatedAt(placed, 2)
		if txid != "" || !errors.Is(err, ErrGatedNeverLanded) {
			t.Fatalf("got (%q, %v), want (\"\", ErrGatedNeverLanded)", txid, err)
		}
		if st.locked[fmt.Sprintf("%s:%d", feeIn.Txid, feeIn.Vout)] {
			t.Fatal("fee input was not unlocked after buried conflicting spend")
		}
	})

	t.Run("transient_rpc_error_fails_closed", func(t *testing.T) {
		st := &rpcState{
			medianTime:      int64(expiry) + 60,
			utxos:           map[string]map[string]interface{}{},
			mempoolEntryErr: "rpc timeout",
		}
		party := newParty(t, st)
		_, err := party.RefundGatedAt(placed, 2)
		if err == nil || errors.Is(err, ErrGatedNeverLanded) {
			t.Fatalf("expected transient RPC error (not ErrGatedNeverLanded), got %v", err)
		}
	})
}
