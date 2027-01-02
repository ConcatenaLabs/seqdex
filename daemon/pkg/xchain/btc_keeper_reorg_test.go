package xchain

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

type fakeBTCRPCState struct {
	mu              sync.Mutex
	tipHeight       int64
	bestBlockHash   string
	utxos           map[string]map[string]interface{} // "txid:vout" -> gettxout obj (confirmed)
	mempoolUtxos    map[string]map[string]interface{} // "txid:vout" -> gettxout obj (mempool-only)
	mempool         map[string]mempoolEntry
	rawTxs          map[string]map[string]interface{} // txid -> verbose getrawtransaction
	rawHexes        map[string]string                 // txid -> raw hex
	walletTxs       map[string]map[string]interface{} // txid -> gettransaction
	spendingPrevout map[string]string                 // "txid:vout" -> spendingtxid in mempool
	blocks          map[int64]struct {
		hash string
		txs  []map[string]interface{}
	}
	labels       map[string]string
	newAddresses int

	submittedPackages [][]string
	submittedMaxRates []float64
	submittedMaxBurns []float64
	packageRejectMsg  string
	incRelayFee       float64 // BTC/kvB returned in getmempoolinfo (0 => 0.00001)
	broadcasts        []string
	broadcastMaxBurns []float64
	broadcastErr      string
	noTxIndex         bool
	onSubmitPackage   func(pkg []string, maxRate float64) (string, error)
}

func newFakeBTCRPCState(t *testing.T) (*fakeBTCRPCState, *BitcoinChain) {
	t.Helper()
	st := &fakeBTCRPCState{
		tipHeight:       200,
		bestBlockHash:   strings.Repeat("ab", 32),
		utxos:           map[string]map[string]interface{}{},
		mempoolUtxos:    map[string]map[string]interface{}{},
		mempool:         map[string]mempoolEntry{},
		rawTxs:          map[string]map[string]interface{}{},
		rawHexes:        map[string]string{},
		walletTxs:       map[string]map[string]interface{}{},
		spendingPrevout: map[string]string{},
		blocks: map[int64]struct {
			hash string
			txs  []map[string]interface{}
		}{},
		labels: map[string]string{},
	}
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
		reply := func(res interface{}, code int, msg string) {
			w.Header().Set("Content-Type", "application/json")
			if msg != "" {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":    req.ID,
					"error": map[string]interface{}{"code": code, "message": msg},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "result": res})
		}

		st.mu.Lock()
		defer st.mu.Unlock()

		switch req.Method {
		case "getblockcount":
			reply(st.tipHeight, 0, "")
		case "getbestblockhash":
			reply(st.bestBlockHash, 0, "")
		case "getaddressesbylabel":
			var label string
			_ = json.Unmarshal(req.Params[0], &label)
			if addr, ok := st.labels[label]; ok {
				reply(map[string]any{addr: map[string]string{"purpose": "receive"}}, 0, "")
			} else {
				reply(nil, -11, "No addresses with label")
			}
		case "getaddressinfo":
			reply(map[string]bool{"ismine": true}, 0, "")
		case "getnewaddress":
			st.newAddresses++
			addr, _ := btcutil.NewAddressPubKeyHash(btcutil.Hash160([]byte(strconv.Itoa(st.newAddresses))), &chaincfg.RegressionNetParams)
			if len(req.Params) > 0 {
				var label string
				_ = json.Unmarshal(req.Params[0], &label)
				st.labels[label] = addr.EncodeAddress()
			}
			reply(addr.EncodeAddress(), 0, "")
		case "getmempoolinfo":
			inc := st.incRelayFee
			if inc <= 0 {
				inc = 0.00001
			}
			reply(map[string]interface{}{"mempoolminfee": 0.00001, "incrementalrelayfee": inc}, 0, "")
		case "estimatesmartfee":
			reply(map[string]interface{}{"feerate": 0.00005}, 0, "")
		case "getmempoolentry":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if e, ok := st.mempool[txid]; ok {
				reply(e, 0, "")
				return
			}
			reply(nil, -5, "Transaction not in mempool")
		case "getrawtransaction":
			var txid string
			var verbose bool
			var blockHash string
			_ = json.Unmarshal(req.Params[0], &txid)
			if len(req.Params) > 1 {
				_ = json.Unmarshal(req.Params[1], &verbose)
			}
			if len(req.Params) > 2 {
				_ = json.Unmarshal(req.Params[2], &blockHash)
			}
			if st.noTxIndex && blockHash == "" {
				if _, inMem := st.mempool[txid]; !inMem {
					reply(nil, -5, "No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries.")
					return
				}
			}
			if blockHash != "" {
				foundInBlk := false
				for _, b := range st.blocks {
					if b.hash == blockHash {
						for _, tx := range b.txs {
							if id, _ := tx["txid"].(string); id == txid {
								foundInBlk = true
								break
							}
						}
					}
				}
				if !foundInBlk {
					reply(nil, -5, "No such transaction found in the provided block.")
					return
				}
			}
			if verbose {
				if obj, ok := st.rawTxs[txid]; ok {
					reply(obj, 0, "")
					return
				}
				reply(nil, -5, "No such mempool or blockchain transaction")
				return
			}
			if hx, ok := st.rawHexes[txid]; ok {
				reply(hx, 0, "")
				return
			}
			reply(nil, -5, "No such mempool or blockchain transaction")
		case "gettransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if wtx, ok := st.walletTxs[txid]; ok {
				reply(wtx, 0, "")
				return
			}
			reply(nil, -5, "Invalid or non-wallet transaction id")
		case "gettxout":
			var txid string
			var vout uint32
			includeMempool := true
			_ = json.Unmarshal(req.Params[0], &txid)
			_ = json.Unmarshal(req.Params[1], &vout)
			if len(req.Params) > 2 {
				_ = json.Unmarshal(req.Params[2], &includeMempool)
			}
			key := txid + ":" + strconv.FormatUint(uint64(vout), 10)
			if includeMempool {
				if _, spent := st.spendingPrevout[key]; spent {
					reply(nil, 0, "")
					return
				}
				if u, ok := st.mempoolUtxos[key]; ok {
					reply(u, 0, "")
					return
				}
			}
			if u, ok := st.utxos[key]; ok {
				reply(u, 0, "")
				return
			}
			reply(nil, 0, "")
		case "gettxspendingprevout":
			var inputs []struct {
				TxID string `json:"txid"`
				Vout uint32 `json:"vout"`
			}
			_ = json.Unmarshal(req.Params[0], &inputs)
			out := make([]PrevoutSpend, 0, len(inputs))
			for _, in := range inputs {
				key := in.TxID + ":" + strconv.FormatUint(uint64(in.Vout), 10)
				out = append(out, PrevoutSpend{
					TxID:         in.TxID,
					Vout:         in.Vout,
					SpendingTxID: st.spendingPrevout[key],
				})
			}
			reply(out, 0, "")
		case "getrawmempool":
			ids := make([]string, 0, len(st.mempool))
			for id := range st.mempool {
				ids = append(ids, id)
			}
			reply(ids, 0, "")
		case "listtransactions":
			reply([]interface{}{}, 0, "")
		case "getblockhash":
			var h int64
			_ = json.Unmarshal(req.Params[0], &h)
			if b, ok := st.blocks[h]; ok {
				reply(b.hash, 0, "")
				return
			}
			reply("blk-"+strconv.FormatInt(h, 10), 0, "")
		case "getblock":
			var bh string
			verbosity := 2
			_ = json.Unmarshal(req.Params[0], &bh)
			if len(req.Params) > 1 {
				_ = json.Unmarshal(req.Params[1], &verbosity)
			}
			for _, b := range st.blocks {
				if b.hash == bh {
					if verbosity == 1 {
						ids := make([]string, 0, len(b.txs))
						for _, tx := range b.txs {
							if id, _ := tx["txid"].(string); id != "" {
								ids = append(ids, id)
							}
						}
						reply(map[string]interface{}{"hash": bh, "tx": ids}, 0, "")
						return
					}
					reply(map[string]interface{}{"hash": bh, "tx": b.txs}, 0, "")
					return
				}
			}
			reply(map[string]interface{}{"hash": bh, "tx": []interface{}{}}, 0, "")
		case "sendrawtransaction":
			var rawHex string
			var maxBurn float64
			_ = json.Unmarshal(req.Params[0], &rawHex)
			if len(req.Params) > 2 {
				_ = json.Unmarshal(req.Params[2], &maxBurn)
			}
			st.broadcastMaxBurns = append(st.broadcastMaxBurns, maxBurn)
			if st.broadcastErr != "" {
				reply(nil, -25, st.broadcastErr)
				return
			}
			txid, err := txIDFromRawHex(rawHex)
			if err != nil {
				reply(nil, -22, err.Error())
				return
			}
			st.broadcasts = append(st.broadcasts, rawHex)
			vsize, _ := txVSizeFromRawHex(rawHex)
			st.mempool[txid] = mempoolEntry{VSize: int64(vsize), AncestorSize: int64(vsize)}
			st.rawHexes[txid] = rawHex
			st.rawTxs[txid] = map[string]interface{}{"hex": rawHex, "confirmations": 0}
			reply(txid, 0, "")
		case "submitpackage":
			var pkg []string
			var maxRate float64
			var maxBurn float64
			_ = json.Unmarshal(req.Params[0], &pkg)
			if len(req.Params) > 1 {
				_ = json.Unmarshal(req.Params[1], &maxRate)
			}
			if len(req.Params) > 2 {
				_ = json.Unmarshal(req.Params[2], &maxBurn)
			}
			st.submittedPackages = append(st.submittedPackages, append([]string(nil), pkg...))
			st.submittedMaxRates = append(st.submittedMaxRates, maxRate)
			st.submittedMaxBurns = append(st.submittedMaxBurns, maxBurn)
			if st.onSubmitPackage != nil {
				msg, err := st.onSubmitPackage(pkg, maxRate)
				if err != nil {
					reply(nil, -26, err.Error())
					return
				}
				if msg != "success" {
					reply(map[string]interface{}{"package_msg": msg, "tx-results": map[string]interface{}{}}, 0, "")
					return
				}
			}
			if st.packageRejectMsg != "" {
				reply(map[string]interface{}{"package_msg": st.packageRejectMsg, "tx-results": map[string]interface{}{}}, 0, "")
				return
			}
			txResults := map[string]interface{}{}
			for _, raw := range pkg {
				txid, err := txIDFromRawHex(raw)
				if err != nil {
					reply(nil, -22, err.Error())
					return
				}
				vsize, _ := txVSizeFromRawHex(raw)
				st.mempool[txid] = mempoolEntry{VSize: int64(vsize), AncestorSize: int64(vsize)}
				st.rawHexes[txid] = raw
				st.rawTxs[txid] = map[string]interface{}{"hex": raw, "confirmations": 0}
				txResults[txid] = map[string]interface{}{"txid": txid, "vsize": vsize}
			}
			reply(map[string]interface{}{"package_msg": "success", "tx-results": txResults}, 0, "")
		default:
			reply(nil, -32601, "unsupported method: "+req.Method)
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
	chain := NewBitcoinChain(NewRPC(u.Hostname(), port, "u", "p"), "w", &chaincfg.RegressionNetParams)
	chain.SetFeePolicy(FeePolicy{Floor: 5, Cap: 500})
	return st, chain
}

func makeFakeLockTx(t *testing.T, script []byte, prevTxid string, prevVout uint32, amount uint64) (txid, rawHex string, vout uint32) {
	t.Helper()
	addr, err := btcutil.NewAddressScriptHash(script, &chaincfg.RegressionNetParams)
	if err != nil {
		t.Fatal(err)
	}
	spk, err := txscript.PayToAddrScript(addr)
	if err != nil {
		t.Fatal(err)
	}
	prevHash, err := chainhash.NewHashFromStr(prevTxid)
	if err != nil {
		t.Fatal(err)
	}
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(prevHash, prevVout), []byte{0x00}, nil))
	tx.AddTxOut(wire.NewTxOut(int64(amount), spk))
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	return tx.TxHash().String(), hex.EncodeToString(buf.Bytes()), 0
}

func TestVerifyBTCLegPopulatesRawHexAndInputs(t *testing.T) {
	st, chain := newFakeBTCRPCState(t)
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	hl := NewHashLock(secret)
	sw := NewSwapBitcoin(chain, nil, hl)
	claimKey, _ := NewKey()
	refundKey, _ := NewKey()
	script, err := sw.btcBackend.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 300)
	if err != nil {
		t.Fatal(err)
	}
	prevTxid := strings.Repeat("11", 32)
	lockTxid, lockRaw, vout := makeFakeLockTx(t, script, prevTxid, 2, 100_000)

	st.mu.Lock()
	st.rawTxs[lockTxid] = map[string]interface{}{"hex": lockRaw, "confirmations": 2}
	st.rawHexes[lockTxid] = lockRaw
	st.mu.Unlock()

	v, err := sw.VerifyBTCLeg(hl.Hash, claimKey.PubKey(), refundKey.PubKey(), script, 300, lockTxid, vout, 100_000, "", 2)
	if err != nil {
		t.Fatalf("VerifyBTCLeg: %v", err)
	}
	if v.Leg.RawHex != lockRaw {
		t.Fatalf("expected Leg.RawHex to match funding tx hex")
	}
	if len(v.Leg.Inputs) != 1 || v.Leg.Inputs[0].TxID != prevTxid || v.Leg.Inputs[0].Vout != 2 {
		t.Fatalf("unexpected Leg.Inputs: %+v", v.Leg.Inputs)
	}
}

func TestKeeperBurialDepthAndPackageReorgRecovery(t *testing.T) {
	oldKeep := KeepEvery
	KeepEvery = time.Hour
	t.Cleanup(func() { KeepEvery = oldKeep })
	st, chain := newFakeBTCRPCState(t)
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	hl := NewHashLock(secret)
	sw := NewSwapBitcoin(chain, nil, hl)
	b := sw.btcBackend.(*bitcoinBTCBackend)
	claimKey, _ := NewKey()
	refundKey, _ := NewKey()
	script, _ := b.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 300)
	prevTxid := strings.Repeat("22", 32)
	lockTxid, lockRaw, vout := makeFakeLockTx(t, script, prevTxid, 0, 1_000_000)

	st.mu.Lock()
	st.utxos[prevTxid+":0"] = map[string]interface{}{"value": json.Number("0.01001000"), "confirmations": 10}
	st.rawTxs[lockTxid] = map[string]interface{}{"hex": lockRaw, "confirmations": 2}
	st.rawHexes[lockTxid] = lockRaw
	st.mu.Unlock()

	v, err := sw.VerifyBTCLeg(hl.Hash, claimKey.PubKey(), refundKey.PubKey(), script, 300, lockTxid, vout, 1_000_000, "", 2)
	if err != nil {
		t.Fatalf("VerifyBTCLeg: %v", err)
	}
	claimTxid, err := sw.ClaimBTCLeg(v.Leg, claimKey, 1000)
	if err != nil {
		t.Fatalf("ClaimBTCLeg: %v", err)
	}

	// 1 confirmation is NOT buried: keeper MUST continue watching.
	st.mu.Lock()
	delete(st.mempool, claimTxid)
	st.rawTxs[claimTxid] = map[string]interface{}{"hex": st.rawHexes[claimTxid], "confirmations": 1}
	st.mu.Unlock()
	if left := b.keeper().pass(); left != 1 {
		t.Fatalf("keeper dropped spend at 1 confirmation (left=%d)", left)
	}

	// Reorg removes lock & claim; lock is back in mempool, claim was evicted.
	st.mu.Lock()
	delete(st.rawTxs, claimTxid)
	delete(st.rawHexes, claimTxid)
	st.rawTxs[lockTxid] = map[string]interface{}{"hex": lockRaw, "confirmations": 0}
	st.mempool[lockTxid] = mempoolEntry{VSize: 150, AncestorSize: 150}
	st.mempoolUtxos[lockTxid+":0"] = map[string]interface{}{"confirmations": 0}
	st.mu.Unlock()

	if left := b.keeper().pass(); left != 1 {
		t.Fatalf("keeper stopped watching after reorg (left=%d)", left)
	}
	st.mu.Lock()
	if len(st.submittedPackages) != 1 || len(st.submittedPackages[0]) != 2 || st.submittedPackages[0][0] != lockRaw {
		t.Fatalf("expected submitpackage([lockRaw, claimRaw], 0), got %+v", st.submittedPackages)
	}
	if st.submittedMaxRates[0] != 0 {
		t.Fatalf("expected maxfeerate=0, got %v", st.submittedMaxRates[0])
	}
	st.mu.Unlock()

	// Now simulate BOTH lock and claim evicted from mempool, inputs still unspent.
	curClaim := sw.CurrentBTCSpendTxID(lockTxid, vout, "claim")
	st.mu.Lock()
	delete(st.mempool, curClaim)
	delete(st.rawTxs, curClaim)
	delete(st.mempool, lockTxid)
	delete(st.rawTxs, lockTxid)
	delete(st.mempoolUtxos, lockTxid+":0")
	st.mu.Unlock()

	if left := b.keeper().pass(); left != 1 {
		t.Fatalf("keeper stopped watching after full eviction (left=%d)", left)
	}
	st.mu.Lock()
	if len(st.submittedPackages) != 2 || st.submittedPackages[1][0] != lockRaw {
		t.Fatalf("expected second submitpackage([lockRaw, claimRaw], 0) after full eviction, got %d packages", len(st.submittedPackages))
	}
	st.mu.Unlock()

	// Now confirm claim to burial depth (2 confirmations): keeper MUST drop it.
	curClaim = sw.CurrentBTCSpendTxID(lockTxid, vout, "claim")
	st.mu.Lock()
	delete(st.mempool, curClaim)
	st.rawTxs[curClaim] = map[string]interface{}{"hex": st.rawHexes[curClaim], "confirmations": DefaultBTCBurialDepth}
	st.mu.Unlock()

	if left := b.keeper().pass(); left != 0 {
		t.Fatalf("keeper did not drop spend at burial depth %d (left=%d)", DefaultBTCBurialDepth, left)
	}
}

func TestKeeperDetectsMempoolAndMinedLockReplacement(t *testing.T) {
	oldKeep := KeepEvery
	KeepEvery = time.Hour
	t.Cleanup(func() { KeepEvery = oldKeep })
	st, chain := newFakeBTCRPCState(t)
	var mu sync.Mutex
	var events []BTCLockReplacement
	chain.SetOnLockReplaced(func(ev BTCLockReplacement) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})

	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	hl := NewHashLock(secret)
	sw := NewSwapBitcoin(chain, nil, hl)
	b := sw.btcBackend.(*bitcoinBTCBackend)
	claimKey, _ := NewKey()
	refundKey, _ := NewKey()
	script, _ := b.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 300)
	prevTxid := strings.Repeat("33", 32)
	lockTxid, lockRaw, vout := makeFakeLockTx(t, script, prevTxid, 1, 2_000_000)

	st.mu.Lock()
	st.utxos[prevTxid+":1"] = map[string]interface{}{"value": json.Number("0.02001000"), "confirmations": 10}
	st.rawTxs[lockTxid] = map[string]interface{}{"hex": lockRaw, "confirmations": 2}
	st.rawHexes[lockTxid] = lockRaw
	st.mu.Unlock()

	v, err := sw.VerifyBTCLeg(hl.Hash, claimKey.PubKey(), refundKey.PubKey(), script, 300, lockTxid, vout, 2_000_000, "", 2)
	if err != nil {
		t.Fatal(err)
	}
	claimTxid, err := sw.ClaimBTCLeg(v.Leg, claimKey, 1000)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate reorg + payer broadcasting replacement R in mempool spending prevTxid:1.
	replTxid := strings.Repeat("99", 32)
	st.mu.Lock()
	delete(st.mempool, claimTxid)
	delete(st.rawTxs, claimTxid)
	delete(st.rawTxs, lockTxid)
	st.spendingPrevout[prevTxid+":1"] = replTxid
	st.mempool[replTxid] = mempoolEntry{
		VSize:          140,
		DescendantSize: 140,
		Fees: struct {
			Base       float64 `json:"base"`
			Ancestor   float64 `json:"ancestor"`
			Descendant float64 `json:"descendant"`
		}{Base: 0.00014, Descendant: 0.00014}, // 100 sat/vB -> 14,000 sats
	}
	// Reject counter-bid on first pass to also verify keeper keeps watching.
	st.packageRejectMsg = "package RBF failed: insufficient feerate: does not improve feerate diagram"
	st.mu.Unlock()

	if left := b.keeper().pass(); left != 1 {
		t.Fatalf("keeper must keep watching while mempool replacement is unconfirmed (left=%d)", left)
	}
	mu.Lock()
	if len(events) != 1 || events[0].ReplacingTxID != replTxid || events[0].Confirmed || events[0].LockTxID != lockTxid {
		t.Fatalf("expected mempool replacement signal for %s, got %+v", replTxid, events)
	}
	mu.Unlock()
	st.mu.Lock()
	if len(st.submittedPackages) != 1 || st.submittedPackages[0][0] != lockRaw || st.submittedMaxRates[0] != 0 {
		t.Fatalf("expected package RBF counter-bid with maxfeerate=0, got %+v", st.submittedPackages)
	}
	// Verify counter-bid package fee strictly beats R's 100 sat/vB over [lock, claim].
	bidClaimOut, _ := txOutputSumFromRawHex(st.submittedPackages[0][1])
	bidClaimFee := uint64(2_000_000) - bidClaimOut
	lockVSize, _ := txVSizeFromRawHex(lockRaw)
	claimVSize, _ := txVSizeFromRawHex(st.submittedPackages[0][1])
	pkgRate := float64(1000+bidClaimFee) / float64(lockVSize+claimVSize)
	if pkgRate <= 100.0 {
		t.Fatalf("expected counter-bid package feerate > 100 sat/vB, got %.2f sat/vB (claim fee %d sats, pkg vsize %d)", pkgRate, bidClaimFee, lockVSize+claimVSize)
	}
	st.mu.Unlock()

	// Now mine replacement R at 1 confirmation: keeper emits Confirmed=true, keeps watching.
	st.mu.Lock()
	delete(st.spendingPrevout, prevTxid+":1")
	delete(st.mempool, replTxid)
	delete(st.utxos, prevTxid+":1")
	st.blocks[st.tipHeight] = struct {
		hash string
		txs  []map[string]interface{}
	}{
		hash: "blk-repl",
		txs: []map[string]interface{}{
			{"txid": replTxid, "vin": []map[string]interface{}{{"txid": prevTxid, "vout": 1}}},
		},
	}
	// Build a minimal valid non-HTLC replacement tx so locateInTx parses cleanly.
	rMsg := wire.NewMsgTx(2)
	pHash, _ := chainhash.NewHashFromStr(prevTxid)
	rMsg.AddTxIn(wire.NewTxIn(wire.NewOutPoint(pHash, 1), []byte{0x00}, nil))
	rMsg.AddTxOut(wire.NewTxOut(1_900_000, []byte{0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}))
	var rBuf bytes.Buffer
	_ = rMsg.Serialize(&rBuf)
	rHex := hex.EncodeToString(rBuf.Bytes())
	st.rawHexes[replTxid] = rHex
	st.rawTxs[replTxid] = map[string]interface{}{"hex": rHex, "confirmations": 1}
	st.mu.Unlock()

	if left := b.keeper().pass(); left != 1 {
		t.Fatalf("keeper must keep watching while mined replacement is at 1 conf (left=%d)", left)
	}
	mu.Lock()
	if len(events) != 2 || !events[1].Confirmed || events[1].Confirmations != 1 {
		t.Fatalf("expected confirmed replacement signal at 1 conf, got %+v", events)
	}
	mu.Unlock()

	// Bury replacement R at 2 confirmations (advance tip by 1 block): keeper stops watching cleanly.
	st.mu.Lock()
	st.tipHeight++
	st.rawTxs[replTxid] = map[string]interface{}{"hex": rHex, "confirmations": DefaultBTCBurialDepth}
	st.mu.Unlock()

	if left := b.keeper().pass(); left != 0 {
		t.Fatalf("keeper must stop watching once replacement is buried (left=%d)", left)
	}
}

func TestKeeperLegacySwapWithoutRawHex(t *testing.T) {
	oldKeep := KeepEvery
	KeepEvery = time.Hour
	t.Cleanup(func() { KeepEvery = oldKeep })
	st, chain := newFakeBTCRPCState(t)
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	hl := NewHashLock(secret)
	sw := NewSwapBitcoin(chain, nil, hl)
	b := sw.btcBackend.(*bitcoinBTCBackend)
	claimKey, _ := NewKey()
	refundKey, _ := NewKey()
	script, _ := b.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 300)

	// Construct a legacy LegLock with NO RawHex and NO Inputs, and lock absent from RPC.
	legacyLeg := &LegLock{
		Script:   script,
		Funded:   &FundedHTLC{TxID: strings.Repeat("44", 32), Vout: 0, Amount: 100_000},
		Locktime: 300,
	}
	claimTxid, err := sw.ClaimBTCLeg(legacyLeg, claimKey, 1000)
	if err != nil {
		t.Fatalf("ClaimBTCLeg: %v", err)
	}

	// Evict claim; lock is absent and has no RawHex/Inputs -> keeper exits cleanly.
	st.mu.Lock()
	delete(st.mempool, claimTxid)
	delete(st.rawTxs, claimTxid)
	st.mu.Unlock()

	if left := b.keeper().pass(); left != 0 {
		t.Fatalf("expected legacy swap without RawHex/Inputs to exit cleanly when lock disappears, left=%d", left)
	}
}

func makeTwoInputLockTx(t *testing.T, redeemScript []byte, in1, in2 Outpoint, amt uint64) (string, string, uint32) {
	t.Helper()
	h1, _ := chainhash.NewHashFromStr(in1.TxID)
	h2, _ := chainhash.NewHashFromStr(in2.TxID)
	addr, err := btcutil.NewAddressScriptHash(redeemScript, &chaincfg.RegressionNetParams)
	if err != nil {
		t.Fatal(err)
	}
	spk, err := txscript.PayToAddrScript(addr)
	if err != nil {
		t.Fatal(err)
	}
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(h1, in1.Vout), []byte{0x00}, nil))
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(h2, in2.Vout), []byte{0x00}, nil))
	tx.AddTxOut(wire.NewTxOut(int64(amt), spk))
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	return tx.TxHash().String(), hex.EncodeToString(buf.Bytes()), 0
}

func TestInspectReplacementPayingHTLCDustVsFullAmount(t *testing.T) {
	st, chain := newFakeBTCRPCState(t)
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	hl := NewHashLock(secret)
	sw := NewSwapBitcoin(chain, nil, hl)
	claimKey, _ := NewKey()
	refundKey, _ := NewKey()
	script, _ := sw.btcBackend.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 300)
	prevTxid := strings.Repeat("51", 32)
	lockTxid, lockRaw, vout := makeFakeLockTx(t, script, prevTxid, 0, 500_000)

	leg := &LegLock{
		Script:     script,
		Funded:     &FundedHTLC{TxID: lockTxid, Vout: vout, Amount: 500_000},
		Inputs:     []Outpoint{{TxID: prevTxid, Vout: 0}},
		RawHex:     lockRaw,
		LockHeight: st.tipHeight,
	}

	// Case 1: mined replacement spends input and pays DUST (546 sats) to the HTLC script.
	// Must classify as LockReplaced with ReplacementHTLC == nil (not error forever).
	// Place at tipHeight-1 so block-height confirmations = tipHeight - (tipHeight-1) + 1 = 2.
	dustTxid, dustRaw, _ := makeFakeLockTx(t, script, prevTxid, 0, 546)
	st.mu.Lock()
	st.blocks[st.tipHeight-1] = struct {
		hash string
		txs  []map[string]interface{}
	}{
		hash: "blk-dust",
		txs:  []map[string]interface{}{{"txid": dustTxid, "vin": []map[string]interface{}{{"txid": prevTxid, "vout": 0}}}},
	}
	st.rawHexes[dustTxid] = dustRaw
	st.rawTxs[dustTxid] = map[string]interface{}{"hex": dustRaw, "confirmations": 2}
	st.mu.Unlock()

	sp, err := chain.InspectBTCSpend(leg, "missing-claim")
	if err != nil {
		t.Fatalf("dust-HTLC replacement must not error indefinitely: %v", err)
	}
	if !sp.LockReplaced || sp.ReplacingTxID != dustTxid || sp.ReplacingConfs != 2 || sp.ReplacementHTLC != nil {
		t.Fatalf("expected LockReplaced=true with nil ReplacementHTLC for dust output, got %+v", sp)
	}

	// Case 2: mined replacement (distinct txid via LockTime=1) pays FULL amount (500_000 sats)
	// to the exact same HTLC script. Must populate ReplacementHTLC + full RawHex/Inputs/Height.
	fullMsg := wire.NewMsgTx(2)
	fullMsg.LockTime = 1
	pHash2, _ := chainhash.NewHashFromStr(prevTxid)
	fullMsg.AddTxIn(wire.NewTxIn(wire.NewOutPoint(pHash2, 0), []byte{0x00}, nil))
	htlcAddr, _ := btcutil.NewAddressScriptHash(script, &chaincfg.RegressionNetParams)
	htlcSPK, _ := txscript.PayToAddrScript(htlcAddr)
	fullMsg.AddTxOut(wire.NewTxOut(500_000, htlcSPK))
	var fullBuf bytes.Buffer
	_ = fullMsg.Serialize(&fullBuf)
	fullTxid := fullMsg.TxHash().String()
	fullRaw := hex.EncodeToString(fullBuf.Bytes())
	fullVout := uint32(0)
	st.mu.Lock()
	st.blocks[st.tipHeight-1] = struct {
		hash string
		txs  []map[string]interface{}
	}{
		hash: "blk-full",
		txs:  []map[string]interface{}{{"txid": fullTxid, "vin": []map[string]interface{}{{"txid": prevTxid, "vout": 0}}}},
	}
	st.rawHexes[fullTxid] = fullRaw
	st.rawTxs[fullTxid] = map[string]interface{}{"hex": fullRaw, "confirmations": 2}
	st.mu.Unlock()

	sp2, err := chain.InspectBTCSpend(leg, "missing-claim")
	if err != nil {
		t.Fatalf("full-amount HTLC replacement inspect failed: %v", err)
	}
	if !sp2.LockReplaced || sp2.ReplacementHTLC == nil || sp2.ReplacementHTLC.TxID != fullTxid || sp2.ReplacementHTLC.Vout != fullVout || sp2.ReplacementHTLC.Amount != 500_000 {
		t.Fatalf("expected ReplacementHTLC populated for full-amount re-lock, got %+v", sp2)
	}
	if sp2.ReplacementRawHex != fullRaw || len(sp2.ReplacementInputs) != 1 || sp2.ReplacementHeight != st.tipHeight-1 {
		t.Fatalf("expected ReplacementRawHex/Inputs/Height populated, got rawLen=%d ins=%+v h=%d", len(sp2.ReplacementRawHex), sp2.ReplacementInputs, sp2.ReplacementHeight)
	}
}

func TestInspectTwoInputBuriedConflictOverridesMempoolConflict(t *testing.T) {
	st, chain := newFakeBTCRPCState(t)
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	hl := NewHashLock(secret)
	sw := NewSwapBitcoin(chain, nil, hl)
	claimKey, _ := NewKey()
	refundKey, _ := NewKey()
	script, _ := sw.btcBackend.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 300)

	inA := Outpoint{TxID: strings.Repeat("61", 32), Vout: 0}
	inB := Outpoint{TxID: strings.Repeat("62", 32), Vout: 1}
	lockTxid, lockRaw, vout := makeTwoInputLockTx(t, script, inA, inB, 1_000_000)

	// Input B has a 0-conf mempool conflict; Input A has a BURIED (3-conf) mined conflict.
	mempoolRepl := strings.Repeat("71", 32)
	minedRepl := strings.Repeat("72", 32)
	rMsg := wire.NewMsgTx(2)
	pHash, _ := chainhash.NewHashFromStr(inA.TxID)
	rMsg.AddTxIn(wire.NewTxIn(wire.NewOutPoint(pHash, inA.Vout), []byte{0x00}, nil))
	rMsg.AddTxOut(wire.NewTxOut(900_000, []byte{0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}))
	var rBuf bytes.Buffer
	_ = rMsg.Serialize(&rBuf)
	minedHex := hex.EncodeToString(rBuf.Bytes())

	// Input B has a 0-conf mempool conflict; Input A has a BURIED (3-conf) mined conflict at tipHeight-2.
	st.mu.Lock()
	st.utxos[inB.TxID+":1"] = map[string]interface{}{"value": json.Number("0.00500000"), "confirmations": 10}
	st.spendingPrevout[inB.TxID+":1"] = mempoolRepl
	st.blocks[st.tipHeight-2] = struct {
		hash string
		txs  []map[string]interface{}
	}{
		hash: "blk-mined-a",
		txs:  []map[string]interface{}{{"txid": minedRepl, "vin": []map[string]interface{}{{"txid": inA.TxID, "vout": 0}}}},
	}
	st.rawHexes[minedRepl] = minedHex
	st.rawTxs[minedRepl] = map[string]interface{}{"hex": minedHex, "confirmations": 3}
	st.mu.Unlock()

	leg := &LegLock{
		Script:     script,
		Funded:     &FundedHTLC{TxID: lockTxid, Vout: vout, Amount: 1_000_000},
		Inputs:     []Outpoint{inA, inB},
		RawHex:     lockRaw,
		LockHeight: st.tipHeight,
	}
	sp, err := chain.InspectBTCSpend(leg, "missing-claim")
	if err != nil {
		t.Fatalf("InspectBTCSpend: %v", err)
	}
	if !sp.LockReplaced || sp.ReplacingTxID != minedRepl || sp.ReplacingConfs != 3 {
		t.Fatalf("expected buried mined conflict %s (3 confs) to override mempool conflict, got %+v", minedRepl, sp)
	}
}

func TestInspectMissingParentTxStaysUnresolvedNotBuried(t *testing.T) {
	st, chain := newFakeBTCRPCState(t)
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	hl := NewHashLock(secret)
	sw := NewSwapBitcoin(chain, nil, hl)
	claimKey, _ := NewKey()
	refundKey, _ := NewKey()
	script, _ := sw.btcBackend.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 300)
	parentTxid := strings.Repeat("81", 32)
	lockTxid, lockRaw, vout := makeFakeLockTx(t, script, parentTxid, 0, 500_000)

	// Parent tx is absent from UTXO set, mempool, and all blocks in reorg window,
	// with NO confirmed conflicting transaction identified anywhere.
	// Must stay unresolved (LockParentAbsent=true, LockReplaced=false) rather than
	// synthesizing buried replacement confirmations.
	leg := &LegLock{
		Script:     script,
		Funded:     &FundedHTLC{TxID: lockTxid, Vout: vout, Amount: 500_000},
		Inputs:     []Outpoint{{TxID: parentTxid, Vout: 0}},
		RawHex:     lockRaw,
		LockHeight: st.tipHeight - 5,
	}
	sp, err := chain.InspectBTCSpend(leg, "missing-claim")
	if err != nil {
		t.Fatalf("missing parent tx inspect failed: %v", err)
	}
	if sp.LockReplaced || !sp.LockParentAbsent || sp.ReplacingConfs != 0 {
		t.Fatalf("expected unresolved LockParentAbsent=true (LockReplaced=false), got %+v", sp)
	}
}

func TestInspectUnconfirmedParentMempoolConflictNotPromotedToMined(t *testing.T) {
	st, chain := newFakeBTCRPCState(t)
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	hl := NewHashLock(secret)
	sw := NewSwapBitcoin(chain, nil, hl)
	claimKey, _ := NewKey()
	refundKey, _ := NewKey()
	script, _ := sw.btcBackend.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 300)
	parentTxid := strings.Repeat("85", 32)
	lockTxid, lockRaw, vout := makeFakeLockTx(t, script, parentTxid, 0, 500_000)
	mempoolRepl := strings.Repeat("86", 32)

	// Parent tx is unconfirmed in mempool, and its output is spent in mempool by mempoolRepl.
	st.mu.Lock()
	st.mempool[parentTxid] = mempoolEntry{VSize: 120, AncestorSize: 120}
	st.spendingPrevout[parentTxid+":0"] = mempoolRepl
	st.mempool[mempoolRepl] = mempoolEntry{VSize: 140, DescendantSize: 140}
	st.mu.Unlock()

	leg := &LegLock{
		Script:     script,
		Funded:     &FundedHTLC{TxID: lockTxid, Vout: vout, Amount: 500_000},
		Inputs:     []Outpoint{{TxID: parentTxid, Vout: 0}},
		RawHex:     lockRaw,
		LockHeight: st.tipHeight,
	}
	sp, err := chain.InspectBTCSpend(leg, "missing-claim")
	if err != nil {
		t.Fatalf("InspectBTCSpend: %v", err)
	}
	if !sp.LockReplaced || sp.ReplacingTxID != mempoolRepl || sp.ReplacingConfs != 0 {
		t.Fatalf("expected 0-conf mempool conflict (not promoted to mined), got %+v", sp)
	}
}

func TestKeeperRetriesFailedCounterBidAndCounterBidsBeforeFirstBroadcast(t *testing.T) {
	oldKeep := KeepEvery
	KeepEvery = time.Hour
	t.Cleanup(func() { KeepEvery = oldKeep })
	st, chain := newFakeBTCRPCState(t)
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	hl := NewHashLock(secret)
	sw := NewSwapBitcoin(chain, nil, hl)
	b := sw.btcBackend.(*bitcoinBTCBackend)
	claimKey, _ := NewKey()
	refundKey, _ := NewKey()
	script, _ := b.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 300)
	prevTxid := strings.Repeat("91", 32)
	lockTxid, lockRaw, vout := makeFakeLockTx(t, script, prevTxid, 0, 2_000_000)
	replTxid := strings.Repeat("92", 32)

	// Simulate payer already replacing lock in mempool BEFORE our first ClaimBTCLeg!
	// Also set node incrementalrelayfee to 5 sat/vB (0.00005 BTC/kvB).
	st.mu.Lock()
	st.incRelayFee = 0.00005
	st.utxos[prevTxid+":0"] = map[string]interface{}{"value": json.Number("0.02001000"), "confirmations": 10}
	st.spendingPrevout[prevTxid+":0"] = replTxid
	st.mempool[replTxid] = mempoolEntry{
		VSize:          140,
		DescendantSize: 140,
		Fees: struct {
			Base       float64 `json:"base"`
			Ancestor   float64 `json:"ancestor"`
			Descendant float64 `json:"descendant"`
		}{Base: 0.00007, Descendant: 0.00007}, // 50 sat/vB
	}
	st.broadcastErr = "bad-txns-inputs-missingorspent"
	// First package attempt fails transiently; second succeeds.
	calls := 0
	st.onSubmitPackage = func(pkg []string, maxRate float64) (string, error) {
		calls++
		if calls <= 2 {
			// Call 1 = initial low-fee package in spend(); Call 2 = first keeper counter-bid (transient failure).
			return "package RBF failed: transient test failure", nil
		}
		// Call 3 (retry on next keeper pass) succeeds!
		delete(st.spendingPrevout, prevTxid+":0")
		delete(st.mempool, replTxid)
		return "success", nil
	}
	st.mu.Unlock()

	leg := &LegLock{
		Script:     script,
		Funded:     &FundedHTLC{TxID: lockTxid, Vout: vout, Amount: 2_000_000},
		Inputs:     []Outpoint{{TxID: prevTxid, Vout: 0}},
		RawHex:     lockRaw,
		LockHeight: st.tipHeight,
	}

	// First ClaimBTCLeg fails transiently, BUT must register the keeper so retries work!
	if _, err := sw.ClaimBTCLeg(leg, claimKey, 1000); err == nil {
		t.Fatal("expected first ClaimBTCLeg to return error when both initial package and first counter-bid fail")
	}
	if !b.keeper().isWatching(lockTxid, vout, "claim") {
		t.Fatal("expected keeper to be registered even when first ClaimBTCLeg failed")
	}

	// Next keeper pass MUST retry the failed counter-bid (not suppress it) and succeed!
	if left := b.keeper().pass(); left != 1 {
		t.Fatalf("expected keeper still watching after counter-bid accepted (left=%d)", left)
	}
	st.mu.Lock()
	gotCalls := calls
	lastPkg := st.submittedPackages[len(st.submittedPackages)-1]
	st.mu.Unlock()
	if gotCalls != 3 {
		t.Fatalf("expected 3 submitpackage calls (initial + failed bid + retried bid), got %d", gotCalls)
	}
	// Verify counter-bid respected node's 5 sat/vB incrementalrelayfee (50 + 5 = 55 sat/vB over package).
	claimOut, _ := txOutputSumFromRawHex(lastPkg[1])
	claimFee := uint64(2_000_000) - claimOut
	lockVSize, _ := txVSizeFromRawHex(lockRaw)
	claimVSize, _ := txVSizeFromRawHex(lastPkg[1])
	pkgRate := float64(1000+claimFee) / float64(lockVSize+claimVSize)
	if pkgRate < 55.0 {
		t.Fatalf("expected counter-bid package feerate >= 55 sat/vB (50 + 5 incRelay), got %.2f sat/vB", pkgRate)
	}
}

func makeCustomLockTx(t *testing.T, version int32, redeemScript []byte, prevTxid string, amt uint64, extraOuts ...*wire.TxOut) (string, string) {
	t.Helper()
	h, err := chainhash.NewHashFromStr(prevTxid)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := btcutil.NewAddressScriptHash(redeemScript, &chaincfg.RegressionNetParams)
	if err != nil {
		t.Fatal(err)
	}
	spk, err := txscript.PayToAddrScript(addr)
	if err != nil {
		t.Fatal(err)
	}
	tx := wire.NewMsgTx(version)
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(h, 0), []byte{0x00}, nil))
	tx.AddTxOut(wire.NewTxOut(int64(amt), spk))
	for _, out := range extraOuts {
		tx.AddTxOut(out)
	}
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	return tx.TxHash().String(), hex.EncodeToString(buf.Bytes())
}

func TestVerifyBTCLegRejectsTRUCAndPositiveOpReturnBurn(t *testing.T) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	hl := NewHashLock(secret)
	leg := NewBitcoinLeg(hl, &chaincfg.RegressionNetParams)
	claimKey, _ := NewKey()
	refundKey, _ := NewKey()
	script, err := leg.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 300)
	if err != nil {
		t.Fatal(err)
	}
	prev := strings.Repeat("a1", 32)

	// 1. Version 3 (TRUC) lock tx must be rejected by both VerifyFundedHTLCScript and LocateSafeReplacementHTLC.
	_, v3Raw := makeCustomLockTx(t, 3, script, prev, 500_000)
	if _, err := leg.VerifyFundedHTLCScript(v3Raw, script, hl.Hash, 500_000, 1, 1); err == nil {
		t.Fatal("expected VerifyFundedHTLCScript to reject version 3 (TRUC) lock tx")
	}
	if _, _, err := LocateSafeReplacementHTLC(&chaincfg.RegressionNetParams, v3Raw, script, 500_000); err == nil {
		t.Fatal("expected LocateSafeReplacementHTLC to reject version 3 (TRUC) replacement tx")
	}

	// 2. Positive-value OP_RETURN burn output must be rejected.
	burnScript, _ := txscript.NewScriptBuilder().AddOp(txscript.OP_RETURN).AddData([]byte("pin")).Script()
	_, burnRaw := makeCustomLockTx(t, 2, script, prev, 500_000, wire.NewTxOut(1, burnScript))
	if _, err := leg.VerifyFundedHTLCScript(burnRaw, script, hl.Hash, 500_000, 1, 1); err == nil {
		t.Fatal("expected VerifyFundedHTLCScript to reject positive-value OP_RETURN lock tx")
	}
	if _, _, err := LocateSafeReplacementHTLC(&chaincfg.RegressionNetParams, burnRaw, script, 500_000); err == nil {
		t.Fatal("expected LocateSafeReplacementHTLC to reject positive-value OP_RETURN replacement tx")
	}

	// 3. Zero-value OP_RETURN output on v2 tx remains acceptable.
	_, zeroRaw := makeCustomLockTx(t, 2, script, prev, 500_000, wire.NewTxOut(0, burnScript))
	if _, err := leg.VerifyFundedHTLCScript(zeroRaw, script, hl.Hash, 500_000, 1, 1); err != nil {
		t.Fatalf("expected 0-sat OP_RETURN v2 lock tx to be accepted, got %v", err)
	}

	// 4. TRUC-violation package error must not be treated as a fee-policy rejection.
	trucErr := errors.New("submitpackage rejected: TRUC-violation, non-version=3 tx cannot spend from version=3 tx (parent: insufficient fee)")
	if isFeePolicyRejection(trucErr) {
		t.Fatal("expected isFeePolicyRejection to return false for TRUC-violation errors")
	}
}

func TestSubmitPackageAndBroadcastPassMaxBurnAmount(t *testing.T) {
	st, chain := newFakeBTCRPCState(t)
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	leg := NewBitcoinLeg(NewHashLock(secret), &chaincfg.RegressionNetParams)
	claimKey, _ := NewKey()
	refundKey, _ := NewKey()
	script, _ := leg.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 300)
	burnScript, _ := txscript.NewScriptBuilder().AddOp(txscript.OP_RETURN).AddData([]byte("burn")).Script()
	_, burnRaw := makeCustomLockTx(t, 2, script, strings.Repeat("b2", 32), 500_000, wire.NewTxOut(250, burnScript))
	_, cleanRaw := makeCustomLockTx(t, 2, script, strings.Repeat("b3", 32), 500_000)

	if _, err := chain.BroadcastMaxFee(burnRaw, 0); err != nil {
		t.Fatalf("BroadcastMaxFee: %v", err)
	}
	if _, err := chain.SubmitPackage([]string{burnRaw, cleanRaw}, 0); err != nil {
		t.Fatalf("SubmitPackage: %v", err)
	}

	st.mu.Lock()
	bBurns := append([]float64(nil), st.broadcastMaxBurns...)
	pBurns := append([]float64(nil), st.submittedMaxBurns...)
	st.mu.Unlock()
	if len(bBurns) != 1 || bBurns[0] < 0.0000025 {
		t.Fatalf("expected BroadcastMaxFee to pass maxburnamount >= 0.0000025, got %v", bBurns)
	}
	if len(pBurns) != 1 || pBurns[0] < 0.0000025 {
		t.Fatalf("expected SubmitPackage to pass maxburnamount >= 0.0000025, got %v", pBurns)
	}
}

func TestInspectBTCSpendAndRawTxWorkWithTxIndexOff(t *testing.T) {
	st, chain := newFakeBTCRPCState(t)
	st.mu.Lock()
	st.noTxIndex = true
	st.mu.Unlock()

	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	hl := NewHashLock(secret)
	sw := NewSwapBitcoin(chain, nil, hl)
	b := sw.btcBackend.(*bitcoinBTCBackend)
	claimKey, _ := NewKey()
	refundKey, _ := NewKey()
	script, _ := b.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 190)
	prevTxid := strings.Repeat("c1", 32)
	lockTxid, lockRaw, vout := makeFakeLockTx(t, script, prevTxid, 0, 500_000)

	// Build a real counterparty refund tx spending the HTLC output (not in our wallet).
	destKey, _ := NewKey()
	destAddr, _ := btcutil.NewAddressPubKeyHash(btcutil.Hash160(destKey.PubKey()), &chaincfg.RegressionNetParams)
	destSPK, _ := txscript.PayToAddrScript(destAddr)
	refundRaw, err := b.leg.BuildRefundTx(script, BitcoinSpendInput{
		TxID:   lockTxid,
		Vout:   vout,
		Amount: 500_000,
		DestPK: destSPK,
		Fee:    1000,
	}, 190, refundKey)
	if err != nil {
		t.Fatalf("BuildRefundTx: %v", err)
	}
	refundTxid, err := txIDFromRawHex(refundRaw)
	if err != nil {
		t.Fatal(err)
	}

	// Lock mined at tipHeight-4 (5 confs), counterparty refund mined at tipHeight-1 (2 confs).
	// Neither is in mempool nor in walletTxs; getrawtransaction without blockhash returns -5!
	st.mu.Lock()
	st.blocks[st.tipHeight-4] = struct {
		hash string
		txs  []map[string]interface{}
	}{
		hash: "blk-lock-notxindex",
		txs:  []map[string]interface{}{{"txid": lockTxid, "vin": []map[string]interface{}{{"txid": prevTxid, "vout": 0}}}},
	}
	st.blocks[st.tipHeight-1] = struct {
		hash string
		txs  []map[string]interface{}
	}{
		hash: "blk-refund-notxindex",
		txs:  []map[string]interface{}{{"txid": refundTxid, "vin": []map[string]interface{}{{"txid": lockTxid, "vout": int(vout)}}}},
	}
	st.rawHexes[lockTxid] = lockRaw
	st.rawHexes[refundTxid] = refundRaw
	st.mu.Unlock()

	gotRaw, confs, err := chain.RawTxAndConfirmations(lockTxid)
	if err != nil {
		t.Fatalf("RawTxAndConfirmations failed with txindex=0: %v", err)
	}
	if gotRaw != lockRaw || confs != 5 {
		t.Fatalf("expected raw match and 5 confs, got rawMatch=%v confs=%d", gotRaw == lockRaw, confs)
	}

	leg := &LegLock{
		Script:     script,
		Funded:     &FundedHTLC{TxID: lockTxid, Vout: vout, Amount: 500_000},
		Inputs:     []Outpoint{{TxID: prevTxid, Vout: 0}},
		RawHex:     lockRaw,
		LockHeight: st.tipHeight - 4,
	}
	sp, err := chain.InspectBTCSpend(leg, "missing-claim")
	if err != nil {
		t.Fatalf("InspectBTCSpend failed with txindex=0: %v", err)
	}
	if sp.OutputSpenderTxID != refundTxid || sp.OutputSpenderStatus != BTCHTLCSpendRefund || sp.OutputSpenderConfs != 2 {
		t.Fatalf("expected counterparty refund %s classified with 2 confs under txindex=0, got %+v", refundTxid, sp)
	}
}

func TestSeqChainActiveConfirmationsAndPreimageWithTxIndexOff(t *testing.T) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	hl := NewHashLock(secret)
	htlcTxid := strings.Repeat("d1", 32)
	walletClaimTxid := strings.Repeat("d2", 32)
	otherClaimTxid := strings.Repeat("d3", 32)
	blkHash := strings.Repeat("e1", 32)

	// Minimal scriptSig containing the 32-byte secret push.
	scriptSig, err := txscript.NewScriptBuilder().AddData(secret).AddOp(txscript.OP_TRUE).Script()
	if err != nil {
		t.Fatal(err)
	}
	scriptSigHex := hex.EncodeToString(scriptSig)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     interface{}       `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		reply := func(res interface{}, code int, msg string) {
			w.Header().Set("Content-Type", "application/json")
			if msg != "" {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":    req.ID,
					"error": map[string]interface{}{"code": code, "message": msg},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "result": res})
		}
		switch req.Method {
		case "getblockcount":
			reply(int64(105), 0, "")
		case "getblockhash":
			var h int64
			_ = json.Unmarshal(req.Params[0], &h)
			if h == 100 {
				reply(blkHash, 0, "")
				return
			}
			reply("seq-blk-"+strconv.FormatInt(h, 10), 0, "")
		case "getblockheader":
			var bh string
			_ = json.Unmarshal(req.Params[0], &bh)
			if bh == blkHash {
				reply(map[string]interface{}{"hash": blkHash, "confirmations": 6, "height": 100}, 0, "")
				return
			}
			reply(nil, -5, "Block not found")
		case "getblock":
			var bh string
			_ = json.Unmarshal(req.Params[0], &bh)
			if bh == blkHash {
				reply(map[string]interface{}{
					"hash": bh,
					"tx": []map[string]interface{}{
						{"txid": otherClaimTxid, "vin": []map[string]interface{}{{"txid": htlcTxid, "vout": 0}}},
					},
				}, 0, "")
				return
			}
			reply(map[string]interface{}{"hash": bh, "tx": []interface{}{}}, 0, "")
		case "gettransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if txid == walletClaimTxid {
				reply(map[string]interface{}{"confirmations": 6, "blockhash": blkHash, "hex": ""}, 0, "")
				return
			}
			reply(nil, -5, "Invalid or non-wallet transaction id")
		case "getrawmempool":
			reply([]string{}, 0, "")
		case "gettxout":
			reply(nil, 0, "")
		case "getrawtransaction":
			var txid string
			var bh string
			_ = json.Unmarshal(req.Params[0], &txid)
			if len(req.Params) > 2 {
				_ = json.Unmarshal(req.Params[2], &bh)
			}
			if bh == "" {
				// Strict txindex=0: mined txs always return -5 without blockhash.
				reply(nil, -5, "No such mempool transaction. Use -txindex")
				return
			}
			if bh == blkHash && (txid == otherClaimTxid || txid == walletClaimTxid) {
				reply(map[string]interface{}{
					"txid":          txid,
					"confirmations": 6,
					"blockhash":     blkHash,
					"vin": []map[string]interface{}{
						{"txid": htlcTxid, "vout": 0, "scriptSig": map[string]interface{}{"hex": scriptSigHex}},
					},
				}, 0, "")
				return
			}
			reply(nil, -5, "No such transaction in block")
		default:
			reply(nil, -32601, "Method not found: "+req.Method)
		}
	}))
	t.Cleanup(srv.Close)

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	seq := NewChain(NewRPC(u.Hostname(), port, "u", "p"), "")

	confs, err := seq.TxActiveConfirmations(walletClaimTxid)
	if err != nil || confs != 6 {
		t.Fatalf("TxActiveConfirmations(wallet) = (%d, %v), want (6, nil)", confs, err)
	}
	confs2, err := seq.TxConfirmations(walletClaimTxid)
	if err != nil || confs2 != 6 {
		t.Fatalf("TxConfirmations(wallet) = (%d, %v), want (6, nil)", confs2, err)
	}
	confsOther, err := seq.TxActiveConfirmationsInBlock(otherClaimTxid, blkHash)
	if err != nil || confsOther != 6 {
		t.Fatalf("TxActiveConfirmationsInBlock(non-wallet) = (%d, %v), want (6, nil)", confsOther, err)
	}
	gotSecret, err := seq.ExtractPreimageInBlock(otherClaimTxid, blkHash, hl.Hash)
	if err != nil || !bytes.Equal(gotSecret, secret) {
		t.Fatalf("ExtractPreimageInBlock failed under txindex=0: err=%v match=%v", err, bytes.Equal(gotSecret, secret))
	}
	sw := &Swap{seq: seq, hash: hl}
	spender, watchedSec, err := sw.WatchSEQClaim(&LegLock{Funded: &FundedHTLC{TxID: htlcTxid, Vout: 0}})
	if err != nil || spender != otherClaimTxid || !bytes.Equal(watchedSec, secret) {
		t.Fatalf("WatchSEQClaim under txindex=0 = (%s, match=%v, %v)", spender, bytes.Equal(watchedSec, secret), err)
	}
}

func TestWatchBTCClaimPlaceholderUpgradedAndWatchBTCRefundAndDustFloor(t *testing.T) {
	oldKeep := KeepEvery
	KeepEvery = time.Hour
	t.Cleanup(func() { KeepEvery = oldKeep })

	_, chain := newFakeBTCRPCState(t)
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	sw := NewSwapBitcoin(chain, nil, NewHashLock(secret))
	b := sw.btcBackend.(*bitcoinBTCBackend)
	claimKey, _ := NewKey()
	refundKey, _ := NewKey()
	script, _ := b.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 300)
	lockTxid, lockRaw, vout := makeFakeLockTx(t, script, strings.Repeat("f1", 32), 0, 500_000)
	leg := &LegLock{
		Script:   script,
		Funded:   &FundedHTLC{TxID: lockTxid, Vout: vout, Amount: 500_000},
		RawHex:   lockRaw,
		Locktime: 300,
	}

	// Pre-broadcast placeholder WatchBTCClaim(existingTxid="") followed by real ClaimBTCLeg
	// must upgrade the entry with actual txid/raw/fee/vsize while keeping burialDepth=3.
	if err := sw.WatchBTCClaim(leg, claimKey, 1000, "", 3); err != nil {
		t.Fatalf("WatchBTCClaim placeholder: %v", err)
	}
	claimTxid, err := sw.ClaimBTCLeg(leg, claimKey, 1000)
	if err != nil {
		t.Fatalf("ClaimBTCLeg: %v", err)
	}
	b.keeper().mu.Lock()
	p := b.keeper().spends[spendKey(lockTxid, vout, "claim")]
	b.keeper().mu.Unlock()
	if p == nil || p.txid != claimTxid || p.raw == "" || p.burialDepth != 3 {
		t.Fatalf("placeholder was not cleanly upgraded: %+v (want txid=%s depth=3)", p, claimTxid)
	}

	// WatchBTCRefund registers a persisted unburied refund for keeper RBF bumping.
	existingRefund := strings.Repeat("f2", 32)
	if err := sw.WatchBTCRefund(leg, refundKey, 300, 1000, existingRefund, 4); err != nil {
		t.Fatalf("WatchBTCRefund: %v", err)
	}
	if cur := sw.CurrentBTCSpendTxID(lockTxid, vout, "refund"); cur != existingRefund {
		t.Fatalf("CurrentBTCSpendTxID(refund) = %q, want %q", cur, existingRefund)
	}

	// spendFee must enforce the 546-sat dust floor on small outputs.
	fee := spendFee(100, 1000, 200, 900)
	if 900-fee < 546 {
		t.Fatalf("spendFee violated 546-sat dust floor: amount=900 fee=%d output=%d", fee, 900-fee)
	}
}

func TestKeeperCleanupAndConcurrentFeeAndSecretAccess(t *testing.T) {
	oldKeep := KeepEvery
	KeepEvery = 15 * time.Millisecond
	t.Cleanup(func() { KeepEvery = oldKeep })

	st, chain := newFakeBTCRPCState(t)
	fundTxid := strings.Repeat("f9", 32)
	k := newBTCKeeper(chain)
	k.mu.Lock()
	k.noCPFP[fundTxid] = true
	k.mu.Unlock()
	st.mu.Lock()
	st.rawTxs[fundTxid] = map[string]interface{}{"confirmations": 1}
	st.mu.Unlock()

	k.watchFunding(fundTxid)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		k.mu.Lock()
		running := k.running
		_, hasNoCPFP := k.noCPFP[fundTxid]
		k.mu.Unlock()
		if !running && !hasNoCPFP {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	k.mu.Lock()
	running := k.running
	_, hasNoCPFP := k.noCPFP[fundTxid]
	k.mu.Unlock()
	if running || hasNoCPFP {
		t.Fatalf("expected keeper goroutine to exit and clear noCPFP (running=%v hasNoCPFP=%v)", running, hasNoCPFP)
	}
	keepersMu.Lock()
	_, stillRegistered := keepers[k]
	keepersMu.Unlock()
	if stillRegistered {
		t.Fatal("expected idle keeper to be pruned from global keepers map")
	}

	// Concurrent SetFeeRate / SetFeePolicy / GoingRate / InjectSecret / SecretHex must be race-free.
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	sw := NewSwapBitcoin(chain, nil, NewHashLockFromHash(NewHashLock(secret).Hash))
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				chain.SetFeeRate(float64(5 + id + j%10))
				chain.SetFeePolicy(FeePolicy{Floor: float64(2 + j%5), Cap: 500})
				_, _ = chain.GoingRate()
				_ = sw.InjectSecret(secret)
				_ = sw.SecretHex()
			}
		}(i)
	}
	wg.Wait()
}
