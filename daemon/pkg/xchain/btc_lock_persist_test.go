package xchain

import (
	"bytes"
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

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

type fakeBTCLockRPC struct {
	mu              sync.Mutex
	params          string
	fundingInTxid   string
	fundingInVout   uint32
	utxos           map[string]map[string]interface{}
	mempool         map[string]bool
	rawTxs          map[string]map[string]interface{}
	walletTxs       map[string]map[string]interface{}
	blocks          map[int64]string
	blockBodies     map[string]map[string]interface{}
	tip             int64
	bestBlockHash   string
	flipTipOnCall   int
	bestHashCalls   int
	locked          map[string]bool
	knownWalletTxs  map[string]bool
	broadcastCount  int
	broadcastErr    string
	broadcastCode   int
	broadcastDrop   bool
	onBroadcast     func(txid string)
	gettxoutErr     string
	mempoolEntryErr string
}

func newFakeBTCLockRPC(t *testing.T) (*fakeBTCLockRPC, *BitcoinChain) {
	t.Helper()
	params, err := BitcoinChainParams("testnet4")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeBTCLockRPC{
		params:        "testnet4",
		fundingInTxid: strings.Repeat("12", 32),
		fundingInVout: 0,
		utxos:         map[string]map[string]interface{}{},
		mempool:       map[string]bool{},
		rawTxs:        map[string]map[string]interface{}{},
		walletTxs:     map[string]map[string]interface{}{},
		blocks:         map[int64]string{},
		blockBodies:    map[string]map[string]interface{}{},
		tip:            100,
		bestBlockHash:  "tip-hash-100",
		locked:         map[string]bool{},
		knownWalletTxs: map[string]bool{},
	}
	f.knownWalletTxs[f.fundingInTxid] = true
	f.utxos[fmt.Sprintf("%s:%d", f.fundingInTxid, f.fundingInVout)] = map[string]interface{}{"confirmations": 10, "value": json.Number("0.01000000")}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     interface{}       `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reply := func(res interface{}, code int, errMsg string) {
			w.Header().Set("Content-Type", "application/json")
			if errMsg != "" {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":    req.ID,
					"error": map[string]interface{}{"code": code, "message": errMsg},
				})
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
			out := make([]string, 0, len(f.mempool))
			for txid := range f.mempool {
				out = append(out, txid)
			}
			reply(out, 0, "")
		case "createrawtransaction":
			var outs []map[string]json.RawMessage
			_ = json.Unmarshal(req.Params[1], &outs)
			tx := wire.NewMsgTx(2)
			for _, om := range outs {
				for addrStr, amtRaw := range om {
					addr, err := btcutil.DecodeAddress(addrStr, params)
					if err != nil {
						reply(nil, -5, err.Error())
						return
					}
					spk, err := txscript.PayToAddrScript(addr)
					if err != nil {
						reply(nil, -5, err.Error())
						return
					}
					var amtStr string
					if err := json.Unmarshal(amtRaw, &amtStr); err != nil {
						amtStr = strings.Trim(string(amtRaw), `"`)
					}
					sats := coinsToAtoms(json.Number(amtStr))
					tx.AddTxOut(wire.NewTxOut(int64(sats), spk))
				}
			}
			var buf bytes.Buffer
			_ = tx.SerializeNoWitness(&buf)
			reply(hex.EncodeToString(buf.Bytes()), 0, "")
		case "fundrawtransaction":
			var rawHex string
			var opts map[string]interface{}
			_ = json.Unmarshal(req.Params[0], &rawHex)
			if len(req.Params) > 1 {
				_ = json.Unmarshal(req.Params[1], &opts)
			}
			rawB, _ := hex.DecodeString(rawHex)
			var tx wire.MsgTx
			_ = tx.DeserializeNoWitness(bytes.NewReader(rawB))
			h, _ := chainhash.NewHashFromStr(f.fundingInTxid)
			txin := wire.NewTxIn(wire.NewOutPoint(h, f.fundingInVout), nil, nil)
			txin.Sequence = 0xfffffffe
			tx.AddTxIn(txin)
			if lu, _ := opts["lockUnspents"].(bool); lu {
				f.locked[fmt.Sprintf("%s:%d", f.fundingInTxid, f.fundingInVout)] = true
			}
			var buf bytes.Buffer
			_ = tx.Serialize(&buf)
			reply(map[string]interface{}{"hex": hex.EncodeToString(buf.Bytes())}, 0, "")
		case "signrawtransactionwithwallet":
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			reply(map[string]interface{}{"hex": rawHex, "complete": true}, 0, "")
		case "sendrawtransaction":
			f.broadcastCount++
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
				http.Error(w, "connection dropped", http.StatusBadGateway)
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
			f.mempool[txid] = true
			delete(f.utxos, fmt.Sprintf("%s:%d", f.fundingInTxid, f.fundingInVout))
			f.utxos[fmt.Sprintf("%s:%d", txid, 0)] = map[string]interface{}{"confirmations": 0}
			f.rawTxs[txid] = map[string]interface{}{"hex": rawHex, "confirmations": 0}
			f.walletTxs[txid] = map[string]interface{}{"hex": rawHex, "confirmations": 0}
			reply(txid, 0, "")
		case "gettxout":
			if f.gettxoutErr != "" {
				reply(nil, -1, f.gettxoutErr)
				return
			}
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
		case "getblockcount":
			reply(f.tip, 0, "")
		case "getbestblockhash":
			f.bestHashCalls++
			if f.flipTipOnCall > 0 && f.bestHashCalls >= f.flipTipOnCall {
				reply(f.bestBlockHash+"-reorged", 0, "")
				return
			}
			reply(f.bestBlockHash, 0, "")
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
			// Enforce real bitcoind coins.cpp validation order:
			// unknown transaction -> expected unspent output -> expected locked output.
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

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	bc := NewBitcoinChain(NewRPC(u.Hostname(), port, "u", "p"), "w", params)
	bc.SetFeePolicy(FeePolicy{Floor: 1, Cap: 500})
	return f, bc
}

func TestLockBTCLegWithHookPersistsBeforeBroadcastAndFailsClosed(t *testing.T) {
	claimKey, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	refundKey, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	secret := bytes.Repeat([]byte{0x33}, 32)
	locktime := uint32(1_800_000_000)

	t.Run("hook_runs_before_sendrawtransaction", func(t *testing.T) {
		f, bc := newFakeBTCLockRPC(t)
		swap := NewSwapBitcoin(bc, nil, NewHashLock(secret))

		var persistedTxid string
		var persistedBeforeBroadcast bool
		f.onBroadcast = func(txid string) {
			persistedBeforeBroadcast = (persistedTxid == txid && persistedTxid != "")
		}

		leg, hp, err := swap.LockBTCLegWithHook(claimKey.PubKey(), refundKey.PubKey(), "0.00050000", locktime, func(built *LegLock) error {
			if built == nil || built.Funded == nil || built.Funded.TxID == "" {
				return errors.New("missing built txid")
			}
			if built.Funded.Amount != 50_000 {
				return fmt.Errorf("unexpected amount %d", built.Funded.Amount)
			}
			if len(built.Inputs) != 1 || built.Inputs[0].TxID != f.fundingInTxid || built.Inputs[0].Vout != f.fundingInVout {
				return fmt.Errorf("unexpected funding inputs: %+v", built.Inputs)
			}
			persistedTxid = built.Funded.TxID
			return nil
		})
		if err != nil {
			t.Fatalf("LockBTCLegWithHook: %v", err)
		}
		if hp != 0 {
			t.Fatalf("testnet4 hp = %d, want 0", hp)
		}
		if !persistedBeforeBroadcast {
			t.Fatal("beforeBroadcast hook did not persist txid before sendrawtransaction fired")
		}
		if leg.Funded.TxID != persistedTxid {
			t.Fatalf("returned txid %s != persisted %s", leg.Funded.TxID, persistedTxid)
		}
	})

	t.Run("hook_error_prevents_broadcast", func(t *testing.T) {
		f, bc := newFakeBTCLockRPC(t)
		swap := NewSwapBitcoin(bc, nil, NewHashLock(secret))
		wantErr := errors.New("disk full")

		leg, _, err := swap.LockBTCLegWithHook(claimKey.PubKey(), refundKey.PubKey(), "0.00050000", locktime, func(*LegLock) error {
			return wantErr
		})
		if !errors.Is(err, wantErr) || leg != nil {
			t.Fatalf("got (%+v, %v), want (nil, %v)", leg, err, wantErr)
		}
		if f.broadcastCount != 0 {
			t.Fatalf("sendrawtransaction called %d times after hook failure, want 0", f.broadcastCount)
		}
	})

	t.Run("definite_rejection_vs_ambiguous_transport", func(t *testing.T) {
		f, bc := newFakeBTCLockRPC(t)
		swap := NewSwapBitcoin(bc, nil, NewHashLock(secret))
		f.broadcastCode = -26
		f.broadcastErr = "min relay fee not met"

		var builtTxid string
		_, _, err := swap.LockBTCLegWithHook(claimKey.PubKey(), refundKey.PubKey(), "0.00050000", locktime, func(built *LegLock) error {
			builtTxid = built.Funded.TxID
			return nil
		})
		if err == nil {
			t.Fatal("expected broadcast rejection")
		}
		if !swap.IsDefiniteBTCBroadcastRejection(builtTxid, err) {
			t.Fatalf("expected definite broadcast rejection for %s (%v)", builtTxid, err)
		}

		// Internal/already-in-chain RPC codes (-1, -27) must NOT be classified as definite rejection.
		f3, bc3 := newFakeBTCLockRPC(t)
		swap3 := NewSwapBitcoin(bc3, nil, NewHashLock(secret))
		f3.broadcastCode = -27
		f3.broadcastErr = "Transaction already in block chain"
		var builtTxid3 string
		_, _, err3 := swap3.LockBTCLegWithHook(claimKey.PubKey(), refundKey.PubKey(), "0.00050000", locktime, func(built *LegLock) error {
			builtTxid3 = built.Funded.TxID
			return nil
		})
		if err3 == nil {
			t.Fatal("expected error for -27")
		}
		var defRej3 *DefiniteBroadcastRejectionError
		if errors.As(err3, &defRej3) || swap3.IsDefiniteBTCBroadcastRejection(builtTxid3, err3) {
			t.Fatalf("-27 must NOT be classified as definite rejection: %v", err3)
		}

		// Transport drop must NOT be classified as definite rejection.
		f2, bc2 := newFakeBTCLockRPC(t)
		swap2 := NewSwapBitcoin(bc2, nil, NewHashLock(secret))
		f2.broadcastDrop = true
		var builtTxid2 string
		_, _, err2 := swap2.LockBTCLegWithHook(claimKey.PubKey(), refundKey.PubKey(), "0.00050000", locktime, func(built *LegLock) error {
			builtTxid2 = built.Funded.TxID
			return nil
		})
		if err2 == nil {
			t.Fatal("expected transport error")
		}
		if swap2.IsDefiniteBTCBroadcastRejection(builtTxid2, err2) {
			t.Fatalf("transport drop must NOT be classified as definite rejection: %v", err2)
		}
	})
}

func TestBitcoinChainCheckTxAbsence(t *testing.T) {
	lockTxid := strings.Repeat("aa", 32)
	inTxid := strings.Repeat("12", 32)
	inputs := []Outpoint{{TxID: inTxid, Vout: 0}}

	t.Run("inputs_unspent_proves_absence_without_txindex", func(t *testing.T) {
		_, bc := newFakeBTCLockRPC(t)
		abs, err := bc.CheckTxAbsence(lockTxid, 0, nil, inputs, 2)
		if err != nil || abs != BTCTxAbsenceInputsUnspent {
			t.Fatalf("got (%v, %v), want (BTCTxAbsenceInputsUnspent, nil)", abs, err)
		}
	})

	t.Run("wallet_confirmed_tx_without_txindex_is_present", func(t *testing.T) {
		f, bc := newFakeBTCLockRPC(t)
		delete(f.utxos, fmt.Sprintf("%s:%d", inTxid, 0))
		f.walletTxs[lockTxid] = map[string]interface{}{"confirmations": 3}
		abs, err := bc.CheckTxAbsence(lockTxid, 0, nil, inputs, 2)
		if err != nil || abs != BTCTxAbsencePresent {
			t.Fatalf("got (%v, %v), want (BTCTxAbsencePresent, nil)", abs, err)
		}
	})

	t.Run("conflicting_buried_spend_proves_permanently_absent", func(t *testing.T) {
		f, bc := newFakeBTCLockRPC(t)
		delete(f.utxos, fmt.Sprintf("%s:%d", inTxid, 0))
		otherTxid := strings.Repeat("ee", 32)
		f.tip = 105
		f.blocks[100] = "blk-100"
		f.blockBodies["blk-100"] = map[string]interface{}{
			"hash": "blk-100",
			"tx": []map[string]interface{}{
				{
					"txid": otherTxid,
					"vin":  []map[string]interface{}{{"txid": inTxid, "vout": 0}},
				},
			},
		}
		f.rawTxs[otherTxid] = map[string]interface{}{"confirmations": 6}
		abs, err := bc.CheckTxAbsence(lockTxid, 0, nil, inputs, 2)
		if err != nil || abs != BTCTxAbsenceConflictingSpend {
			t.Fatalf("got (%v, %v), want (BTCTxAbsenceConflictingSpend, nil)", abs, err)
		}
	})

	t.Run("rpc_error_fails_closed", func(t *testing.T) {
		f, bc := newFakeBTCLockRPC(t)
		f.mempoolEntryErr = "node restarting"
		abs, err := bc.CheckTxAbsence(lockTxid, 0, nil, inputs, 2)
		if err == nil || abs != BTCTxAbsenceUnknown {
			t.Fatalf("got (%v, %v), want (BTCTxAbsenceUnknown, error)", abs, err)
		}
	})

	t.Run("txindex0_old_spent_input_does_not_wedge_when_other_input_unspent_or_buried", func(t *testing.T) {
		oldIn := Outpoint{TxID: strings.Repeat("91", 32), Vout: 0}
		liveIn := Outpoint{TxID: inTxid, Vout: 0}

		f, bc := newFakeBTCLockRPC(t)
		f.tip = 1000
		abs, err := bc.CheckTxAbsence(lockTxid, 0, nil, []Outpoint{oldIn, liveIn}, 2)
		if err != nil || abs != BTCTxAbsenceInputsUnspent {
			t.Fatalf("expected BTCTxAbsenceInputsUnspent despite old spent input, got (%v, %v)", abs, err)
		}

		delete(f.utxos, fmt.Sprintf("%s:%d", liveIn.TxID, liveIn.Vout))
		otherTxid := strings.Repeat("ee", 32)
		f.blocks[995] = "blk-995"
		f.blockBodies["blk-995"] = map[string]interface{}{
			"hash": "blk-995",
			"tx": []map[string]interface{}{
				{"txid": otherTxid, "vin": []map[string]interface{}{{"txid": liveIn.TxID, "vout": liveIn.Vout}}},
			},
		}
		f.rawTxs[otherTxid] = map[string]interface{}{"confirmations": 6}
		abs, err = bc.CheckTxAbsence(lockTxid, 0, nil, []Outpoint{oldIn, liveIn}, 2)
		if err != nil || abs != BTCTxAbsenceConflictingSpend {
			t.Fatalf("expected BTCTxAbsenceConflictingSpend despite old spent input, got (%v, %v)", abs, err)
		}
	})

	t.Run("tip_change_mid_scan_fails_closed", func(t *testing.T) {
		f, bc := newFakeBTCLockRPC(t)
		f.flipTipOnCall = 2
		abs, err := bc.CheckTxAbsence(lockTxid, 0, nil, inputs, 2)
		if err == nil || abs != BTCTxAbsenceUnknown || !strings.Contains(err.Error(), "chain tip changed") {
			t.Fatalf("expected tip-change fail-closed error, got (%v, %v)", abs, err)
		}
	})
}

func TestBitcoinChainAbandonAndUnlockOutpointsRealRPCBehavior(t *testing.T) {
	t.Run("abandon_conflicted_tx_succeeds_but_active_tx_fails_closed", func(t *testing.T) {
		f, bc := newFakeBTCLockRPC(t)
		conflictedTx := strings.Repeat("c1", 32)
		activeTx := strings.Repeat("c2", 32)
		f.walletTxs[conflictedTx] = map[string]interface{}{"confirmations": -2}
		f.walletTxs[activeTx] = map[string]interface{}{"confirmations": 1}

		if err := bc.AbandonTransaction(conflictedTx); err != nil {
			t.Fatalf("AbandonTransaction on conflicted tx (confirmations=-2) failed: %v", err)
		}
		if err := bc.AbandonTransaction(activeTx); err == nil {
			t.Fatal("AbandonTransaction on active confirmed tx must fail closed")
		}
	})

	t.Run("unlock_outpoints_handles_spent_unknown_and_locked_individually", func(t *testing.T) {
		f, bc := newFakeBTCLockRPC(t)
		spentIn := Outpoint{TxID: strings.Repeat("d1", 32), Vout: 0}
		lockedIn := Outpoint{TxID: f.fundingInTxid, Vout: f.fundingInVout}
		unknownIn := Outpoint{TxID: strings.Repeat("d2", 32), Vout: 0}

		f.knownWalletTxs[spentIn.TxID] = true
		f.locked[fmt.Sprintf("%s:%d", lockedIn.TxID, lockedIn.Vout)] = true

		if err := bc.UnlockOutpoints([]Outpoint{spentIn, lockedIn, unknownIn}); err != nil {
			t.Fatalf("UnlockOutpoints failed on mixed spent/locked/unknown outpoints: %v", err)
		}
		if f.locked[fmt.Sprintf("%s:%d", lockedIn.TxID, lockedIn.Vout)] {
			t.Fatal("lockedIn was not unlocked")
		}
	})
}
