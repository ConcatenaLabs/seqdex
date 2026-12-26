package restricted

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/vulpemventures/go-elements/transaction"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

type lockHomeRPC struct {
	mu           sync.Mutex
	txindex      bool
	tipHeight    int64
	medianTime   int64
	rates        map[string]int64
	utxos        map[string]*fakeUTXO
	walletUTXOs  map[string]*fakeUTXO
	locked       map[string]bool
	mempool      []string
	rawTxs       map[string]map[string]interface{}
	walletTxs    map[string]map[string]interface{}
	blocksByH    map[int64]lockHomeBlock
	headersByBH  map[string]map[string]interface{}
	blockHashes  map[int64]string
	blockErrAt   map[int64]string
	bestHash     string
	onBestHash   func(call int) string
	bestCalls    int
	broadcastTxs []*transaction.Transaction
}

type lockHomeBlock struct {
	hash string
	txs  []map[string]interface{}
}

func newLockHomeRPC() *lockHomeRPC {
	return &lockHomeRPC{
		txindex:     true,
		rates:       map[string]int64{},
		utxos:       map[string]*fakeUTXO{},
		walletUTXOs: map[string]*fakeUTXO{},
		locked:      map[string]bool{},
		rawTxs:      map[string]map[string]interface{}{},
		walletTxs:   map[string]map[string]interface{}{},
		blocksByH:   map[int64]lockHomeBlock{},
		headersByBH: map[string]map[string]interface{}{},
		blockHashes: map[int64]string{},
		blockErrAt:  map[int64]string{},
	}
}

func (f *lockHomeRPC) start(t *testing.T) *Node {
	t.Helper()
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
		case "getblockchaininfo":
			reply(map[string]interface{}{"mediantime": f.medianTime}, 0, "")
		case "getfeeexchangerates":
			reply(f.rates, 0, "")
		case "dumpassetlabels":
			reply(map[string]string{}, 0, "")
		case "gettxout":
			var txid string
			var vout uint32
			_ = json.Unmarshal(req.Params[0], &txid)
			_ = json.Unmarshal(req.Params[1], &vout)
			u := f.utxos[outpointKey(txid, vout)]
			if u == nil {
				reply(nil, 0, "")
				return
			}
			reply(map[string]interface{}{
				"value": formatAtoms(u.Value),
				"asset": u.Asset,
				"scriptPubKey": map[string]interface{}{
					"hex": u.ScriptPubKey,
				},
			}, 0, "")
		case "getrawmempool":
			if f.mempool == nil {
				reply([]string{}, 0, "")
				return
			}
			reply(f.mempool, 0, "")
		case "getrawtransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			var blockHash string
			if len(req.Params) >= 3 {
				_ = json.Unmarshal(req.Params[2], &blockHash)
			}
			if !f.txindex && blockHash == "" {
				inPool := false
				for _, mt := range f.mempool {
					if mt == txid {
						inPool = true
						break
					}
				}
				if !inPool {
					reply(nil, -5, "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.")
					return
				}
			}
			if raw, ok := f.rawTxs[txid]; ok {
				reply(raw, 0, "")
				return
			}
			reply(nil, -5, "No such mempool or blockchain transaction")
		case "gettransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if wtx, ok := f.walletTxs[txid]; ok {
				reply(wtx, 0, "")
				return
			}
			reply(nil, -5, "Invalid or non-wallet transaction id")
		case "getblockcount":
			reply(f.tipHeight, 0, "")
		case "getbestblockhash":
			f.bestCalls++
			if f.onBestHash != nil {
				reply(f.onBestHash(f.bestCalls), 0, "")
				return
			}
			if f.bestHash != "" {
				reply(f.bestHash, 0, "")
				return
			}
			reply(fmt.Sprintf("tip-%d", f.tipHeight), 0, "")
		case "getblockhash":
			var h int64
			_ = json.Unmarshal(req.Params[0], &h)
			if bh, ok := f.blockHashes[h]; ok {
				reply(bh, 0, "")
				return
			}
			if b, ok := f.blocksByH[h]; ok {
				reply(b.hash, 0, "")
				return
			}
			reply(fmt.Sprintf("bh-%d", h), 0, "")
		case "getblockheader":
			var bh string
			_ = json.Unmarshal(req.Params[0], &bh)
			if hdr, ok := f.headersByBH[bh]; ok {
				reply(hdr, 0, "")
				return
			}
			reply(nil, -5, "Block not found")
		case "getblock":
			var bh string
			_ = json.Unmarshal(req.Params[0], &bh)
			for h, b := range f.blocksByH {
				if b.hash == bh {
					if msg := f.blockErrAt[h]; msg != "" {
						reply(nil, -1, msg)
						return
					}
					reply(map[string]interface{}{"hash": bh, "tx": b.txs}, 0, "")
					return
				}
			}
			reply(map[string]interface{}{"hash": bh, "tx": []map[string]interface{}{}}, 0, "")
		case "listunspent":
			out := []map[string]interface{}{}
			for k, u := range f.walletUTXOs {
				if f.locked[k] {
					continue
				}
				out = append(out, map[string]interface{}{
					"txid":          u.Txid,
					"vout":          u.Vout,
					"asset":         u.Asset,
					"amount":        formatAtoms(u.Value),
					"scriptPubKey":  u.ScriptPubKey,
					"spendable":     u.Spendable,
					"confirmations": u.Confirmations,
					"safe":          true,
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
				k := outpointKey(op.Txid, op.Vout)
				if unlock {
					delete(f.locked, k)
				} else {
					f.locked[k] = true
				}
			}
			reply(true, 0, "")
		case "getnewaddress":
			reply("chg_0", 0, "")
		case "validateaddress":
			reply(map[string]interface{}{"isvalid": true, "scriptPubKey": hex.EncodeToString(p2wpkhSPK(0x41))}, 0, "")
		case "signrawtransactionwithwallet":
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			tx, err := txFromHex(rawHex)
			if err != nil {
				reply(nil, -1, err.Error())
				return
			}
			for i := 1; i < len(tx.Inputs); i++ {
				tx.Inputs[i].Witness = [][]byte{bytes.Repeat([]byte{0xaa}, 72), bytes.Repeat([]byte{0x02}, 33)}
			}
			outHex, _ := tx.ToHex()
			reply(map[string]interface{}{"hex": outHex, "complete": true}, 0, "")
		case "sendrawtransaction":
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			tx, err := txFromHex(rawHex)
			if err != nil {
				reply(nil, -1, err.Error())
				return
			}
			f.broadcastTxs = append(f.broadcastTxs, tx)
			reply(tx.TxHash().String(), 0, "")
		default:
			reply(nil, -32601, "unsupported method: "+req.Method)
		}
	}))
	t.Cleanup(srv.Close)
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
	return &Node{Chain: xchain.NewChain(xchain.NewRPC(host, port, "u", "p"), "w")}
}

func TestLockHomeBurialAndGuards(t *testing.T) {
	lockTxid := strings.Repeat("aa", 32)
	htlcRefTx := strings.Repeat("b1", 32)
	potRefTx := strings.Repeat("b2", 32)
	claimTx := strings.Repeat("cc", 32)
	secret := bytes.Repeat([]byte{0x55}, 32)
	hash := sha256.Sum256(secret)
	refundWit := []string{"cafe", "beef"}
	claimWit := []string{hex.EncodeToString(bytes.Repeat([]byte{0x11}, 64)), hex.EncodeToString(secret), "abcd"}

	locked := &Locked{
		Terms:    SwapTerms{Hash: hash},
		Txid:     lockTxid,
		HTLCVout: 0,
		PotVout:  1,
	}

	makeBase := func() (*lockHomeRPC, *Party) {
		f := newLockHomeRPC()
		f.tipHeight = 20
		f.rawTxs[lockTxid] = map[string]interface{}{"blockhash": "blk-10", "confirmations": 11}
		f.headersByBH["blk-10"] = map[string]interface{}{"height": 10, "confirmations": 11}
		return f, &Party{Node: f.start(t)}
	}

	t.Run("unspent-coins-not-home", func(t *testing.T) {
		f, p := makeBase()
		f.utxos[outpointKey(lockTxid, 0)] = &fakeUTXO{Txid: lockTxid, Vout: 0, Value: 100}
		f.utxos[outpointKey(lockTxid, 1)] = &fakeUTXO{Txid: lockTxid, Vout: 1, Value: 100}
		home, err := p.LockHome(locked, RefundDepth)
		if err != nil || home {
			t.Fatalf("LockHome = (%v, %v), want (false, nil)", home, err)
		}
	})

	t.Run("mempool-refunds-not-home", func(t *testing.T) {
		f, p := makeBase()
		f.mempool = []string{htlcRefTx, potRefTx}
		f.rawTxs[htlcRefTx] = map[string]interface{}{
			"vin": []map[string]interface{}{{"txid": lockTxid, "vout": 0, "txinwitness": refundWit}},
		}
		f.rawTxs[potRefTx] = map[string]interface{}{
			"vin": []map[string]interface{}{{"txid": lockTxid, "vout": 1, "txinwitness": refundWit}},
		}
		home, err := p.LockHome(locked, RefundDepth)
		if err != nil || home {
			t.Fatalf("LockHome for mempool refunds = (%v, %v), want (false, nil)", home, err)
		}
	})

	t.Run("shallow-refunds-below-depth-not-home", func(t *testing.T) {
		f, p := makeBase()
		f.blocksByH[14] = lockHomeBlock{
			hash: "blk-14",
			txs:  []map[string]interface{}{{"txid": htlcRefTx, "vin": []map[string]interface{}{{"txid": lockTxid, "vout": 0, "txinwitness": refundWit}}}},
		}
		f.blocksByH[16] = lockHomeBlock{
			hash: "blk-16",
			txs:  []map[string]interface{}{{"txid": potRefTx, "vin": []map[string]interface{}{{"txid": lockTxid, "vout": 1, "txinwitness": refundWit}}}},
		}
		// HTLC refund has 7 confs, pot refund only 5 (< 6).
		f.headersByBH["blk-14"] = map[string]interface{}{"height": 14, "confirmations": 7}
		f.headersByBH["blk-16"] = map[string]interface{}{"height": 16, "confirmations": 5}
		home, err := p.LockHome(locked, RefundDepth)
		if err != nil || home {
			t.Fatalf("LockHome with 7 and 5 confs = (%v, %v), want (false, nil)", home, err)
		}

		// Once pot refund reaches 6 confs, both are buried.
		f.mu.Lock()
		f.headersByBH["blk-16"] = map[string]interface{}{"height": 16, "confirmations": 6}
		f.mu.Unlock()
		home, err = p.LockHome(locked, RefundDepth)
		if err != nil || !home {
			t.Fatalf("LockHome with 7 and 6 confs = (%v, %v), want (true, nil)", home, err)
		}
	})

	t.Run("pos-finality-enforced-when-header-fields-present", func(t *testing.T) {
		f, p := makeBase()
		f.blocksByH[14] = lockHomeBlock{
			hash: "blk-14",
			txs: []map[string]interface{}{
				{"txid": htlcRefTx, "vin": []map[string]interface{}{{"txid": lockTxid, "vout": 0, "txinwitness": refundWit}}},
				{"txid": potRefTx, "vin": []map[string]interface{}{{"txid": lockTxid, "vout": 1, "txinwitness": refundWit}}},
			},
		}
		f.headersByBH["blk-14"] = map[string]interface{}{
			"height": 14, "confirmations": 10,
			"posfinal": false, "anchorstatus": "standing", "unresolvedconflict": false, "chain_operational": true,
		}
		home, err := p.LockHome(locked, RefundDepth)
		if err != nil || home {
			t.Fatalf("uncertified posfinal=false reported home: (%v, %v)", home, err)
		}

		f.mu.Lock()
		f.headersByBH["blk-14"] = map[string]interface{}{
			"height": 14, "confirmations": 10,
			"posfinal": true, "anchorstatus": "standing", "unresolvedconflict": true, "chain_operational": true,
		}
		f.mu.Unlock()
		home, err = p.LockHome(locked, RefundDepth)
		if err != nil || home {
			t.Fatalf("posfinal with unresolvedconflict reported home: (%v, %v)", home, err)
		}

		f.mu.Lock()
		f.headersByBH["blk-14"] = map[string]interface{}{
			"height": 14, "confirmations": 10,
			"posfinal": true, "anchorstatus": "standing", "unresolvedconflict": false, "chain_operational": true,
		}
		f.mu.Unlock()
		home, err = p.LockHome(locked, RefundDepth)
		if err != nil || !home {
			t.Fatalf("final PoS block did not report home: (%v, %v)", home, err)
		}

		// Legacy poscertified: false certified by descendant block.
		f.mu.Lock()
		f.headersByBH["blk-14"] = map[string]interface{}{"height": 14, "confirmations": 7, "poscertified": false}
		f.blockHashes[15] = "blk-15"
		f.headersByBH["blk-15"] = map[string]interface{}{"height": 15, "confirmations": 6, "poscertified": true}
		f.mu.Unlock()
		home, err = p.LockHome(locked, RefundDepth)
		if err != nil || !home {
			t.Fatalf("legacy descendant-certified block did not report home: (%v, %v)", home, err)
		}
	})

	t.Run("claim-on-htlc-refuses-home-and-returns-secret", func(t *testing.T) {
		f, p := makeBase()
		f.blocksByH[12] = lockHomeBlock{
			hash: "blk-12",
			txs: []map[string]interface{}{
				{"txid": claimTx, "vin": []map[string]interface{}{{"txid": lockTxid, "vout": 0, "txinwitness": claimWit}}},
				{"txid": potRefTx, "vin": []map[string]interface{}{{"txid": lockTxid, "vout": 1, "txinwitness": refundWit}}},
			},
		}
		f.headersByBH["blk-12"] = map[string]interface{}{"height": 12, "confirmations": 9}
		home, err := p.LockHome(locked, RefundDepth)
		var claimed *ClaimDetectedError
		if home || !errors.As(err, &claimed) {
			t.Fatalf("LockHome with HTLC claim = (%v, %v), want (false, ClaimDetectedError)", home, err)
		}
		if !bytes.Equal(claimed.Secret, secret) || claimed.Txid != claimTx {
			t.Fatalf("ClaimDetectedError = (%x, %s), want (%x, %s)", claimed.Secret, claimed.Txid, secret, claimTx)
		}
	})

	t.Run("claim-on-pot-refuses-home-even-when-htlc-refunded", func(t *testing.T) {
		f, p := makeBase()
		f.blocksByH[12] = lockHomeBlock{
			hash: "blk-12",
			txs: []map[string]interface{}{
				{"txid": htlcRefTx, "vin": []map[string]interface{}{{"txid": lockTxid, "vout": 0, "txinwitness": refundWit}}},
				{"txid": claimTx, "vin": []map[string]interface{}{{"txid": lockTxid, "vout": 1, "txinwitness": claimWit}}},
			},
		}
		f.headersByBH["blk-12"] = map[string]interface{}{"height": 12, "confirmations": 9}
		home, err := p.LockHome(locked, RefundDepth)
		var claimed *ClaimDetectedError
		if home || !errors.As(err, &claimed) {
			t.Fatalf("LockHome with pot claim = (%v, %v), want (false, ClaimDetectedError)", home, err)
		}
		if !bytes.Equal(claimed.Secret, secret) || claimed.Txid != claimTx {
			t.Fatalf("ClaimDetectedError = (%x, %s), want (%x, %s)", claimed.Secret, claimed.Txid, secret, claimTx)
		}
	})

	t.Run("unknown-spender-returns-error-never-home", func(t *testing.T) {
		_, p := makeBase()
		// Both coins absent from gettxout (spent), but neither spender is found in any block.
		home, err := p.LockHome(locked, RefundDepth)
		if home || err == nil {
			t.Fatalf("LockHome with unknown spender = (%v, %v), want (false, non-nil error)", home, err)
		}
	})

	t.Run("empty-witness-spend-refuses-home", func(t *testing.T) {
		f, p := makeBase()
		f.blocksByH[14] = lockHomeBlock{
			hash: "blk-14",
			txs: []map[string]interface{}{
				{"txid": htlcRefTx, "vin": []map[string]interface{}{{"txid": lockTxid, "vout": 0, "txinwitness": []string{}}}},
				{"txid": potRefTx, "vin": []map[string]interface{}{{"txid": lockTxid, "vout": 1, "txinwitness": refundWit}}},
			},
		}
		f.headersByBH["blk-14"] = map[string]interface{}{"height": 14, "confirmations": RefundDepth}
		f.rawTxs[htlcRefTx] = map[string]interface{}{
			"vin": []map[string]interface{}{{"txid": lockTxid, "vout": 0, "txinwitness": []string{}}},
		}
		home, err := p.LockHome(locked, RefundDepth)
		if home || err == nil {
			t.Fatalf("LockHome with empty witness = (%v, %v), want (false, error)", home, err)
		}
	})

	t.Run("tip-reorg-during-check-refuses-home", func(t *testing.T) {
		f, p := makeBase()
		f.blocksByH[14] = lockHomeBlock{
			hash: "blk-14",
			txs: []map[string]interface{}{
				{"txid": htlcRefTx, "vin": []map[string]interface{}{{"txid": lockTxid, "vout": 0, "txinwitness": refundWit}}},
				{"txid": potRefTx, "vin": []map[string]interface{}{{"txid": lockTxid, "vout": 1, "txinwitness": refundWit}}},
			},
		}
		f.headersByBH["blk-14"] = map[string]interface{}{"height": 14, "confirmations": RefundDepth}
		f.onBestHash = func(call int) string {
			if call == 1 {
				return "tip-before"
			}
			return "tip-after-reorg"
		}
		home, err := p.LockHome(locked, RefundDepth)
		if home || err != nil {
			t.Fatalf("LockHome across tip change = (%v, %v), want (false, nil)", home, err)
		}
	})
}

func TestRefundGatedFollowsPartialFillsBeyondFiftyBlocksWithoutTxindex(t *testing.T) {
	assetHex := strings.Repeat("1a", 32)
	feeAssetHex := strings.Repeat("2b", 32)
	assetInt, _ := ReverseHex(assetHex)
	feeInt, _ := ReverseHex(feeAssetHex)

	policyKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	var makerProg, makerEnclave [32]byte
	for i := range makerProg {
		makerProg[i] = byte(0x20 + i)
		makerEnclave[i] = byte(0x40 + i)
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
	tree, err := order.Tree()
	if err != nil {
		t.Fatal(err)
	}

	placeTxid := strings.Repeat("ab", 32)
	fill1Txid := strings.Repeat("c1", 32)
	fill2Txid := strings.Repeat("c2", 32)
	reserveCoin := Coin{Txid: placeTxid, Vout: 1, Asset: feeInt, Value: 800, Script: p2wpkhSPK(0x71)}

	f := newLockHomeRPC()
	f.txindex = false // verify >50-block chained partial fills work even without -txindex
	f.tipHeight = 95  // fills at heights 12 and 18 are >75 blocks old (> scanWindow 50)
	f.medianTime = int64(expiry) + 600
	f.rates[feeAssetHex] = 100_000_000

	// Wallet knows our own placement tx at height 10.
	f.walletTxs[placeTxid] = map[string]interface{}{"blockhash": "blk-10", "confirmations": 86}
	f.headersByBH["blk-10"] = map[string]interface{}{"height": 10, "confirmations": 86}
	f.headersByBH["blk-12"] = map[string]interface{}{"height": 12, "confirmations": 84}
	f.headersByBH["blk-18"] = map[string]interface{}{"height": 18, "confirmations": 78}

	// Fill 1 at height 12 spends placeTxid:0 -> remainder at vout 1.
	f.blocksByH[12] = lockHomeBlock{
		hash: "blk-12",
		txs: []map[string]interface{}{
			{
				"txid": fill1Txid,
				"vin":  []map[string]interface{}{{"txid": placeTxid, "vout": 0, "txinwitness": fillWitnessHex(tree)}},
			},
		},
	}
	f.rawTxs[fill1Txid] = map[string]interface{}{
		"vin": []map[string]interface{}{{"txid": placeTxid, "vout": 0, "txinwitness": fillWitnessHex(tree)}},
		"vout": []map[string]interface{}{
			{"n": 0, "asset": feeAssetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(p2trSPK(0x91))}},
			{"n": 1, "asset": assetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(tree.ScriptPubKey)}},
		},
	}

	// Fill 2 at height 18 (non-wallet!) spends fill1Txid:1 -> remainder 250 at vout 1.
	f.blocksByH[18] = lockHomeBlock{
		hash: "blk-18",
		txs: []map[string]interface{}{
			{
				"txid": fill2Txid,
				"vin":  []map[string]interface{}{{"txid": fill1Txid, "vout": 1, "txinwitness": fillWitnessHex(tree)}},
			},
		},
	}
	f.rawTxs[fill2Txid] = map[string]interface{}{
		"vin": []map[string]interface{}{{"txid": fill1Txid, "vout": 1, "txinwitness": fillWitnessHex(tree)}},
		"vout": []map[string]interface{}{
			{"n": 0, "asset": feeAssetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(p2trSPK(0x92))}},
			{"n": 1, "asset": assetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(tree.ScriptPubKey)}},
		},
	}

	// Unspent remainder at fill2Txid:1 plus unspent reserve coin.
	f.utxos[outpointKey(fill2Txid, 1)] = &fakeUTXO{
		Txid:         fill2Txid,
		Vout:         1,
		Asset:        assetHex,
		Value:        250,
		ScriptPubKey: hex.EncodeToString(tree.ScriptPubKey),
	}
	f.utxos[outpointKey(reserveCoin.Txid, reserveCoin.Vout)] = &fakeUTXO{
		Txid:         reserveCoin.Txid,
		Vout:         reserveCoin.Vout,
		Asset:        feeAssetHex,
		Value:        reserveCoin.Value,
		ScriptPubKey: hex.EncodeToString(reserveCoin.Script),
	}

	party := &Party{Node: f.start(t), Asset: assetHex}
	placed := &Placed{
		Terms:     GatedTerms{AssetB: feeAssetHex, Value: 600, RateNum: 2, RateDen: 1, MinLot: 100, Expiry: expiry, FeeAsset: feeAssetHex},
		Order:     order,
		Txid:      placeTxid,
		Vout:      0,
		MakerProg: makerProg[:],
		Reserve:   reserveCoin,
	}

	rtxid, err := party.RefundGated(placed)
	if err != nil {
		t.Fatalf("RefundGated across >50-block partial fills failed: %v", err)
	}
	if rtxid == "" || len(f.broadcastTxs) != 1 {
		t.Fatalf("expected 1 refund tx, got txid=%q broadcasts=%d", rtxid, len(f.broadcastTxs))
	}
	tx := f.broadcastTxs[0]
	if op0 := InputOutpoint(tx.Inputs[0]); op0.Txid != fill2Txid || op0.Vout != 1 {
		t.Fatalf("refund input 0 = %+v, want final remainder %s:1", op0, fill2Txid)
	}
	_, v0 := outputAssetAndValue(t, tx.Outputs[0])
	if v0 != 250 {
		t.Fatalf("refund output 0 value = %d, want 250", v0)
	}
}
