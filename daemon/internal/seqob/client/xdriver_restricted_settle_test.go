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
	"github.com/vulpemventures/go-elements/transaction"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

type settleFakeOps struct {
	XcOps
	mu             sync.Mutex
	injectedSecret []byte
	btcClaimTxid   string
	btcClaimErr    error
	btcClaimCalls  int
	onBTCClaim     func(call int) error
	btcRefundTxid  string
	btcRefundErr   error
	btcRefundCalls int
	btcConfsSet    bool
	btcConfs       int
	btcConfsErr    error
	classifySet    bool
	classifyStatus xchain.BTCHTLCSpendStatus
	classifyConfs  int
	classifyErr    error
	verifySeqErr   error
	verifySeqCalls int
	seqBlockHash   string
	seqAnchorH     int64
	seqAnchorTip   int64
	btcBlockHash   string
}

func (o *settleFakeOps) BtcTip() (int64, error) { return 100, nil }
func (o *settleFakeOps) SeqTip() (int64, error) { return 20, nil }

func (o *settleFakeOps) ClaimBTCLeg(leg *xchain.LegLock, claimKey *xchain.Key, fee uint64) (string, error) {
	o.mu.Lock()
	o.btcClaimCalls++
	call := o.btcClaimCalls
	hook := o.onBTCClaim
	txid := o.btcClaimTxid
	err := o.btcClaimErr
	o.mu.Unlock()
	if hook != nil {
		if herr := hook(call); herr != nil {
			return "", herr
		}
	}
	if err != nil {
		return "", err
	}
	if txid == "" {
		txid = "btc-claim-tx"
	}
	return txid, nil
}
func (o *settleFakeOps) RefundBTCLeg(leg *xchain.LegLock, refundKey *xchain.Key, locktime uint32, fee uint64) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.btcRefundCalls++
	if o.btcRefundErr != nil {
		return "", o.btcRefundErr
	}
	if o.btcRefundTxid == "" {
		return "btc-refund-tx", nil
	}
	return o.btcRefundTxid, nil
}
func (o *settleFakeOps) InjectSecret(preimage []byte) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.injectedSecret = append([]byte(nil), preimage...)
	return nil
}
func (o *settleFakeOps) SeqAnchorTip() (int64, string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	h := o.seqAnchorTip
	if h == 0 {
		h = 100
	}
	return h, "ok", nil
}
func (o *settleFakeOps) SeqBlockHashOfTx(txid string) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.seqBlockHash == "" {
		return "blk-10", nil
	}
	return o.seqBlockHash, nil
}
func (o *settleFakeOps) SeqAnchorHeightOf(blockHash string) (int64, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.seqAnchorH == 0 {
		return 100, nil
	}
	return o.seqAnchorH, nil
}
func (o *settleFakeOps) SeqBlockOnActiveChain(blockHash string) (bool, error) { return true, nil }
func (o *settleFakeOps) SeqBlockCertification(blockHash string) (bool, bool, error) {
	return false, false, nil
}
func (o *settleFakeOps) SeqBlockCount() (int64, error) { return 20, nil }
func (o *settleFakeOps) BtcBlockCount() (int64, error) { return 100, nil }
func (o *settleFakeOps) BtcBlockHashAt(height int64) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.btcBlockHash == "" {
		return "btc-blk", nil
	}
	return o.btcBlockHash, nil
}
func (o *settleFakeOps) BtcConfirmations(txid string) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.btcConfsErr != nil {
		return 0, o.btcConfsErr
	}
	if o.btcConfsSet {
		return o.btcConfs, nil
	}
	return 2, nil
}
func (o *settleFakeOps) VerifySeqLegSafe(seqBlockHash string, btcLegHeight int64) (*xchain.AnchorEvidence, error) {
	o.mu.Lock()
	o.verifySeqCalls++
	verr := o.verifySeqErr
	o.mu.Unlock()
	if verr != nil {
		return nil, verr
	}
	return &xchain.AnchorEvidence{SeqBlockHash: seqBlockHash, SeqBlockAnchor: btcLegHeight + 1, BTCLegHeight: btcLegHeight, AnchorStatus: "ok", NodeAnchorHeight: btcLegHeight + 2, OK: true}, nil
}
func (o *settleFakeOps) ClassifyBTCLegSpend(leg *xchain.LegLock) (xchain.BTCHTLCSpendStatus, int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.classifySet {
		return xchain.BTCHTLCSpendUnknown, 0, errors.New("classifier disabled in test")
	}
	return o.classifyStatus, o.classifyConfs, o.classifyErr
}

type settleUTXO struct {
	txid   string
	vout   uint32
	asset  string
	value  uint64
	spkHex string
}

type settleBlock struct {
	hash string
	txs  []map[string]interface{}
}

type settleFakeChain struct {
	mu           sync.Mutex
	txindex      bool
	tipHeight    int64
	medianTime   int64
	potAssetHex  string
	assetHex     string
	utxos        map[string]*settleUTXO
	locked       map[string]bool
	mempool      []string
	rawTxs       map[string]map[string]interface{}
	walletTxs    map[string]map[string]interface{}
	blocksByH    map[int64]settleBlock
	headersByBH  map[string]map[string]interface{}
	broadcastTxs     []*transaction.Transaction
	broadcastErrCode int
	broadcastErrMsg  string
	broadcastDrop    bool // drop TCP connection to simulate ambiguous transport error
	lockFalseErr     string
	getTxOutHook     func(txid string, vout uint32)
	blockHeaderHook  func(bh string, confs int64)
	mempoolPollHook  func()
}

func newSettleFakeChain(assetHex, potAssetHex string, medianTime int64) *settleFakeChain {
	return &settleFakeChain{
		txindex:     true,
		tipHeight:   20,
		medianTime:  medianTime,
		assetHex:    assetHex,
		potAssetHex: potAssetHex,
		utxos:       map[string]*settleUTXO{},
		locked:      map[string]bool{},
		rawTxs:      map[string]map[string]interface{}{},
		walletTxs:   map[string]map[string]interface{}{},
		blocksByH:   map[int64]settleBlock{},
		headersByBH: map[string]map[string]interface{}{},
	}
}

func settleFormatAtoms(v uint64) json.Number {
	return json.Number(fmt.Sprintf("%d.%08d", v/100_000_000, v%100_000_000))
}

func (f *settleFakeChain) start(t *testing.T) *xchain.Chain {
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
		case "getblockhash":
			var h int64
			_ = json.Unmarshal(req.Params[0], &h)
			if h == 0 {
				reply(strings.Repeat("00", 31)+"01", 0, "")
				return
			}
			if b, ok := f.blocksByH[h]; ok {
				reply(b.hash, 0, "")
				return
			}
			reply(fmt.Sprintf("bh-%d", h), 0, "")
		case "getblockchaininfo":
			reply(map[string]interface{}{"mediantime": f.medianTime}, 0, "")
		case "getfeeexchangerates":
			reply(map[string]int64{f.potAssetHex: 100_000_000}, 0, "")
		case "dumpassetlabels":
			reply(map[string]string{}, 0, "")
		case "gettxout":
			var txid string
			var vout uint32
			_ = json.Unmarshal(req.Params[0], &txid)
			_ = json.Unmarshal(req.Params[1], &vout)
			if hook := f.getTxOutHook; hook != nil {
				hook(txid, vout)
			}
			u := f.utxos[fmt.Sprintf("%s:%d", txid, vout)]
			if u == nil {
				reply(nil, 0, "")
				return
			}
			reply(map[string]interface{}{
				"value":        settleFormatAtoms(u.value),
				"asset":        u.asset,
				"scriptPubKey": map[string]interface{}{"hex": u.spkHex},
			}, 0, "")
		case "getrawmempool":
			if hook := f.mempoolPollHook; hook != nil {
				hook()
			}
			if f.mempool == nil {
				reply([]string{}, 0, "")
				return
			}
			reply(f.mempool, 0, "")
		case "getmempoolentry":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			for _, mt := range f.mempool {
				if mt == txid {
					reply(map[string]interface{}{"vsize": 300}, 0, "")
					return
				}
			}
			reply(nil, -5, "Transaction not in mempool")
		case "getrawtransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			var bh string
			if len(req.Params) >= 3 {
				_ = json.Unmarshal(req.Params[2], &bh)
			}
			if !f.txindex && bh == "" {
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
		case "abandontransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if _, ok := f.walletTxs[txid]; ok {
				delete(f.walletTxs, txid)
				reply(nil, 0, "")
				return
			}
			reply(nil, -5, "Invalid or non-wallet transaction id")
		case "getblockcount":
			reply(f.tipHeight, 0, "")
		case "getbestblockhash":
			reply(fmt.Sprintf("tip-%d", f.tipHeight), 0, "")
		case "getblockheader":
			var bh string
			_ = json.Unmarshal(req.Params[0], &bh)
			if hdr, ok := f.headersByBH[bh]; ok {
				if hook := f.blockHeaderHook; hook != nil {
					var c int64
					switch v := hdr["confirmations"].(type) {
					case int:
						c = int64(v)
					case int64:
						c = v
					}
					hook(bh, c)
				}
				reply(hdr, 0, "")
				return
			}
			reply(nil, -5, "Block not found")
		case "getblock":
			var bh string
			_ = json.Unmarshal(req.Params[0], &bh)
			for _, b := range f.blocksByH {
				if b.hash == bh {
					reply(map[string]interface{}{"hash": bh, "tx": b.txs}, 0, "")
					return
				}
			}
			reply(map[string]interface{}{"hash": bh, "tx": []map[string]interface{}{}}, 0, "")
		case "lockunspent":
			var unlock bool
			var ops []struct {
				Txid string `json:"txid"`
				Vout uint32 `json:"vout"`
			}
			_ = json.Unmarshal(req.Params[0], &unlock)
			_ = json.Unmarshal(req.Params[1], &ops)
			if !unlock && f.lockFalseErr != "" {
				reply(nil, -8, f.lockFalseErr)
				return
			}
			for _, op := range ops {
				k := fmt.Sprintf("%s:%d", op.Txid, op.Vout)
				if unlock {
					if !f.locked[k] {
						reply(nil, -8, "Invalid parameter, expected locked output")
						return
					}
					delete(f.locked, k)
				} else {
					f.locked[k] = true
				}
			}
			reply(true, 0, "")
		case "getnewaddress":
			reply("chg_0", 0, "")
		case "validateaddress":
			spk := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x44}, 20)...)
			reply(map[string]interface{}{"isvalid": true, "scriptPubKey": hex.EncodeToString(spk)}, 0, "")
		case "signrawtransactionwithwallet":
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			tx, err := transaction.NewTxFromHex(rawHex)
			if err != nil {
				reply(nil, -1, err.Error())
				return
			}
			for i := 0; i < len(tx.Inputs); i++ {
				if len(tx.Inputs[i].Witness) == 0 {
					tx.Inputs[i].Witness = [][]byte{bytes.Repeat([]byte{0xaa}, 72), bytes.Repeat([]byte{0x02}, 33)}
				}
			}
			outHex, _ := tx.ToHex()
			reply(map[string]interface{}{"hex": outHex, "complete": true}, 0, "")
		case "sendrawtransaction":
			if f.broadcastDrop {
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, herr := hj.Hijack(); herr == nil {
						_ = conn.Close()
						return
					}
				}
				reply(nil, -1, "hijack unavailable")
				return
			}
			if f.broadcastErrMsg != "" {
				code := f.broadcastErrCode
				if code == 0 {
					code = -26
				}
				reply(nil, code, f.broadcastErrMsg)
				return
			}
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			tx, err := transaction.NewTxFromHex(rawHex)
			if err != nil {
				reply(nil, -1, err.Error())
				return
			}
			txid := tx.TxHash().String()
			vins := make([]map[string]interface{}, 0, len(tx.Inputs))
			for _, in := range tx.Inputs {
				op := restricted.InputOutpoint(in)
				delete(f.utxos, fmt.Sprintf("%s:%d", op.Txid, op.Vout))
				wit := make([]string, 0, len(in.Witness))
				for _, item := range in.Witness {
					wit = append(wit, hex.EncodeToString(item))
				}
				vins = append(vins, map[string]interface{}{
					"txid": op.Txid, "vout": op.Vout, "txinwitness": wit,
				})
			}
			f.mempool = append(f.mempool, txid)
			f.rawTxs[txid] = map[string]interface{}{"txid": txid, "vin": vins}
			f.broadcastTxs = append(f.broadcastTxs, tx)
			reply(txid, 0, "")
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
	return xchain.NewChain(xchain.NewRPC(u.Hostname(), port, "u", "p"), "w")
}

type restrictedSettleFixture struct {
	chain       *settleFakeChain
	ops         *settleFakeOps
	sellerParty *restricted.Party
	buyerParty  *restricted.Party
	locked      *restricted.Locked
	secret      []byte
	hash        [32]byte
	btcKey      *xchain.Key
	btcLeg      *xchain.LegLock
	tSeq        uint32
	tBtc        uint32
	htlcSPK     []byte
	potSPK      []byte
	reserve0    restricted.Coin
	reserve1    restricted.Coin
}

func newRestrictedSettleFixture(t *testing.T, medianTime int64) *restrictedSettleFixture {
	t.Helper()
	sellerKey, _ := btcec.NewPrivateKey()
	buyerKey, _ := btcec.NewPrivateKey()
	policyKey, _ := btcec.NewPrivateKey()
	payoutKey, _ := btcec.NewPrivateKey()

	policyX := restricted.XOnly(policyKey)
	buyerX := restricted.XOnly(buyerKey)
	sellerX := restricted.XOnly(sellerKey)
	payoutX := restricted.XOnly(payoutKey)
	payoutSPK := append([]byte{0x51, 0x20}, payoutX[:]...)

	sellerEnc, err := covenant.EnclaveTree(sellerX, policyX, nil)
	if err != nil {
		t.Fatal(err)
	}
	buyerEnc, err := covenant.EnclaveTree(buyerX, policyX, nil)
	if err != nil {
		t.Fatal(err)
	}

	assetHex := strings.Repeat("11", 32)
	potAssetHex := strings.Repeat("22", 32)
	sellerAID := "seller-aid"
	buyerAID := "buyer-aid"
	genesisHex := strings.Repeat("00", 31) + "01"
	genesis, _ := restricted.ReverseHex(genesisHex)

	policySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/assets/"+assetHex:
			_ = json.NewEncoder(w).Encode(restricted.Asset{ID: assetHex, Ticker: "RST", PolicyPub: hex.EncodeToString(policyX[:])})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+buyerAID:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"pubkeys": []string{hex.EncodeToString(buyerX[:])}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+sellerAID+"/address":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"script_pubkey": hex.EncodeToString(sellerEnc.ScriptPubKey)})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+buyerAID+"/address":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"script_pubkey": hex.EncodeToString(buyerEnc.ScriptPubKey)})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cosign":
			http.Error(w, "cosign not wired", http.StatusNotImplemented)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(policySrv.Close)

	secret := bytes.Repeat([]byte{0x42}, 32)
	hash := sha256.Sum256(secret)
	tSeq := uint32(1_700_000_000)
	tBtc := tSeq + uint32(25*time.Hour/time.Second)

	fc := newSettleFakeChain(assetHex, potAssetHex, medianTime)
	seqChain := fc.start(t)
	node := &restricted.Node{Chain: seqChain}

	sellerParty := &restricted.Party{
		Node: node, Policy: restricted.NewPolicy(policySrv.URL), AID: sellerAID, Key: sellerKey, Asset: assetHex,
	}
	buyerParty := &restricted.Party{
		Node: node, Policy: restricted.NewPolicy(policySrv.URL), AID: buyerAID, Key: buyerKey, Asset: assetHex,
	}

	terms := restricted.SwapTerms{
		Hash: hash, SellerAID: sellerAID, BuyerAID: buyerAID,
		TSeq: tSeq, Value: 500, PotAsset: potAssetHex, PotValue: 20_000, Payout: payoutSPK,
	}
	sw, err := sellerParty.Rebuild(terms)
	if err != nil {
		t.Fatal(err)
	}
	htlcTree, potTree, err := sw.Trees()
	if err != nil {
		t.Fatal(err)
	}

	// Wire a second policy server that knows the exact HTLC/pot coins so buyerClaim works cleanly.
	lockTxid := strings.Repeat("aa", 32)
	htlcCoin := restricted.Coin{Txid: lockTxid, Vout: 0, Asset: sw.Asset, Value: sw.Value, Script: htlcTree.ScriptPubKey}
	potCoin := restricted.Coin{Txid: lockTxid, Vout: 1, Asset: sw.PotAsset, Value: sw.PotValue, Script: potTree.ScriptPubKey}
	policySrv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/assets/"+assetHex:
			_ = json.NewEncoder(w).Encode(restricted.Asset{ID: assetHex, Ticker: "RST", PolicyPub: hex.EncodeToString(policyX[:])})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+buyerAID:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"pubkeys": []string{hex.EncodeToString(buyerX[:])}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+sellerAID+"/address":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"script_pubkey": hex.EncodeToString(sellerEnc.ScriptPubKey)})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+buyerAID+"/address":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"script_pubkey": hex.EncodeToString(buyerEnc.ScriptPubKey)})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cosign":
			var req restricted.CosignRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			u, err := restricted.ParseTx(req.Tx)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			u.Coins = []restricted.Coin{htlcCoin, potCoin}
			cl := htlcTree.Leaves["claim"]
			h0 := u.Sighash(0, cl.Script, genesis)
			sig, err := restricted.Sign(policyKey, h0)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(restricted.CosignResponse{
				Sigs: []restricted.CosignSig{{
					Input:     0,
					Sighash:   hex.EncodeToString(h0[:]),
					Leaf:      hex.EncodeToString(cl.Script),
					Control:   hex.EncodeToString(cl.Control),
					PolicySig: hex.EncodeToString(sig),
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(policySrv2.Close)
	sellerParty.Policy = restricted.NewPolicy(policySrv2.URL)
	buyerParty.Policy = restricted.NewPolicy(policySrv2.URL)

	resSPK := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x77}, 20)...)
	res0 := restricted.Coin{Txid: lockTxid, Vout: 2, Asset: sw.PotAsset, Value: 800, Script: resSPK}
	res1 := restricted.Coin{Txid: lockTxid, Vout: 3, Asset: sw.PotAsset, Value: 800, Script: resSPK}

	fc.utxos[fmt.Sprintf("%s:%d", lockTxid, 0)] = &settleUTXO{txid: lockTxid, vout: 0, asset: assetHex, value: sw.Value, spkHex: hex.EncodeToString(htlcTree.ScriptPubKey)}
	fc.utxos[fmt.Sprintf("%s:%d", lockTxid, 1)] = &settleUTXO{txid: lockTxid, vout: 1, asset: potAssetHex, value: sw.PotValue, spkHex: hex.EncodeToString(potTree.ScriptPubKey)}
	fc.utxos[fmt.Sprintf("%s:%d", res0.Txid, res0.Vout)] = &settleUTXO{txid: res0.Txid, vout: res0.Vout, asset: potAssetHex, value: res0.Value, spkHex: hex.EncodeToString(res0.Script)}
	fc.utxos[fmt.Sprintf("%s:%d", res1.Txid, res1.Vout)] = &settleUTXO{txid: res1.Txid, vout: res1.Vout, asset: potAssetHex, value: res1.Value, spkHex: hex.EncodeToString(res1.Script)}
	fc.locked[fmt.Sprintf("%s:%d", res0.Txid, res0.Vout)] = true
	fc.locked[fmt.Sprintf("%s:%d", res1.Txid, res1.Vout)] = true

	fc.rawTxs[lockTxid] = map[string]interface{}{"blockhash": "blk-10", "confirmations": 11}
	fc.walletTxs[lockTxid] = map[string]interface{}{"blockhash": "blk-10", "confirmations": 11}
	fc.headersByBH["blk-10"] = map[string]interface{}{"height": 10, "confirmations": 11}

	btcKey, err := xchain.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	btcLeg := &xchain.LegLock{
		Script:   []byte{0x51},
		Funded:   &xchain.FundedHTLC{TxID: strings.Repeat("fe", 32), Vout: 0, Amount: 50_000},
		Locktime: tBtc,
	}

	return &restrictedSettleFixture{
		chain:       fc,
		ops:         &settleFakeOps{},
		sellerParty: sellerParty,
		buyerParty:  buyerParty,
		locked:      &restricted.Locked{Terms: terms, Txid: lockTxid, HTLCVout: 0, PotVout: 1, Reserve: []restricted.Coin{res0, res1}},
		secret:      secret,
		hash:        hash,
		btcKey:      btcKey,
		btcLeg:      btcLeg,
		tSeq:        tSeq,
		tBtc:        tBtc,
		htlcSPK:     htlcTree.ScriptPubKey,
		potSPK:      potTree.ScriptPubKey,
		reserve0:    res0,
		reserve1:    res1,
	}
}

func (fx *restrictedSettleFixture) sellerState() *RestrictedResult {
	return &RestrictedResult{
		Role:      "seller",
		Asset:     fx.sellerParty.Asset,
		HashH:     hex.EncodeToString(fx.hash[:]),
		TBtc:      fx.tBtc,
		TSeq:      fx.tSeq,
		BtcLeg:    fx.btcLeg,
		BtcKeyHex: hex.EncodeToString(fx.btcKey.Bytes()),
		Terms:     &fx.locked.Terms,
		Locked:    fx.locked,
	}
}

func (fx *restrictedSettleFixture) buyerState() *RestrictedResult {
	return &RestrictedResult{
		Role:          "buyer",
		Asset:         fx.buyerParty.Asset,
		HashH:         hex.EncodeToString(fx.hash[:]),
		Secret:        hex.EncodeToString(fx.secret),
		TBtc:          fx.tBtc,
		TSeq:          fx.tSeq,
		BtcLeg:        fx.btcLeg,
		BtcLegHeight:  50,
		BtcKeyHex:     hex.EncodeToString(fx.btcKey.Bytes()),
		Terms:         &fx.locked.Terms,
		HTLCAt:        &restricted.Outpoint{Txid: fx.locked.Txid, Vout: fx.locked.HTLCVout},
		PotAt:         &restricted.Outpoint{Txid: fx.locked.Txid, Vout: fx.locked.PotVout},
		HTLCBlockHash: "blk-10",
	}
}

func TestSellerSettleClaimBeyondFiftyBlocksAndUnknownSpenderGuard(t *testing.T) {
	t.Run("claim-older-than-50-blocks-without-txindex-claims-btc", func(t *testing.T) {
		fx := newRestrictedSettleFixture(t, 1_700_000_000+600)
		fx.chain.txindex = false
		fx.chain.tipHeight = 85
		fx.chain.walletTxs[fx.locked.Txid] = map[string]interface{}{"blockhash": "blk-10", "confirmations": 76}
		fx.chain.headersByBH["blk-10"] = map[string]interface{}{"height": 10, "confirmations": 76}

		// Spend both lock outputs with buyer claim at height 12 (73 blocks ago).
		claimTxid := strings.Repeat("cc", 32)
		delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 0))
		delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 1))
		claimWit := []string{hex.EncodeToString(bytes.Repeat([]byte{0x99}, 64)), hex.EncodeToString(fx.secret)}
		fx.chain.blocksByH[12] = settleBlock{
			hash: "blk-12",
			txs: []map[string]interface{}{
				{
					"txid": claimTxid,
					"vin": []map[string]interface{}{
						{"txid": fx.locked.Txid, "vout": 0, "txinwitness": claimWit},
						{"txid": fx.locked.Txid, "vout": 1, "txinwitness": claimWit},
					},
				},
			},
		}
		fx.chain.headersByBH["blk-12"] = map[string]interface{}{"height": 12, "confirmations": 74}

		st := fx.sellerState()
		r := &RestrictedSwap{
			Party:         fx.sellerParty,
			BtcMedianTime: func() (int64, error) { return int64(fx.tSeq) + 600, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
			Timing:        XcTiming{Poll: 5 * time.Millisecond},
		}
		out, err := ResumeRestricted(r, st, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err != nil {
			t.Fatalf("ResumeRestricted failed: %v", err)
		}
		if !out.Settled || out.Ended != "" || out.BtcClaimTxid == "" || out.SeqClaimTxid != claimTxid {
			t.Fatalf("unexpected settled state: %+v", out)
		}
		if len(out.Refunds) != 0 {
			t.Fatalf("must not broadcast refunds when claim exists: %v", out.Refunds)
		}
		if !bytes.Equal(fx.ops.injectedSecret, fx.secret) {
			t.Fatalf("injected secret mismatch")
		}
		if len(fx.chain.locked) != 0 {
			t.Fatalf("unused reserve coins should be unlocked after settlement, still locked: %v", fx.chain.locked)
		}
	})

	t.Run("unknown-spender-never-marks-ended", func(t *testing.T) {
		fx := newRestrictedSettleFixture(t, 1_700_000_000+600)
		// Both coins spent (gettxout=nil), but no spender exists anywhere -> SpenderOf errors.
		delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 0))
		delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 1))

		// ResumeRestricted returns non-blocking error immediately and NEVER writes Ended.
		st := fx.sellerState()
		r := &RestrictedSwap{
			Party:         fx.sellerParty,
			BtcMedianTime: func() (int64, error) { return int64(fx.tSeq) + 600, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
			Timing:        XcTiming{Poll: 5 * time.Millisecond},
		}
		out, err := ResumeRestricted(r, st, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err == nil {
			t.Fatal("expected error from ResumeRestricted when spender is unknown")
		}
		if out.Ended != "" || !out.Pending() {
			t.Fatalf("seller resume MUST NOT mark Ended when spender is unknown: %+v", out)
		}

		// Live sellerSettle keeps polling without writing Ended until canceled.
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		r.Ctx = ctx
		r.Ops = fx.ops
		err = r.sellerSettle(st, fx.btcKey, nil)
		if !errors.Is(err, ErrXcCanceled) {
			t.Fatalf("expected ErrXcCanceled after polling with unknown spender, got %v", err)
		}
		if st.Ended != "" || !st.Pending() {
			t.Fatalf("sellerSettle MUST NOT mark Ended when spender is unknown: %+v", st)
		}
	})

	t.Run("legacy-seller-without-role-and-unconfirmed-btc-claim", func(t *testing.T) {
		fx := newRestrictedSettleFixture(t, 1_700_000_000+600)
		claimTxid := strings.Repeat("c3", 32)
		delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 0))
		delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 1))
		claimWit := []string{hex.EncodeToString(bytes.Repeat([]byte{0x99}, 64)), hex.EncodeToString(fx.secret)}
		fx.chain.blocksByH[12] = settleBlock{
			hash: "blk-12",
			txs:  []map[string]interface{}{{"txid": claimTxid, "vin": []map[string]interface{}{{"txid": fx.locked.Txid, "vout": 0, "txinwitness": claimWit}}}},
		}
		fx.chain.headersByBH["blk-12"] = map[string]interface{}{"height": 12, "confirmations": 9}

		// Legacy state without Role field; BTC claim starts at 0 confs (unconfirmed).
		st := fx.sellerState()
		st.Role = ""
		fx.ops.btcConfsSet = true
		fx.ops.btcConfs = 0

		r := &RestrictedSwap{
			Party:         fx.sellerParty,
			BtcMedianTime: func() (int64, error) { return int64(fx.tSeq) + 600, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
		}
		out, err := ResumeRestricted(r, st, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err == nil || out.Settled || !out.Pending() || out.BtcClaimTxid == "" || out.Role != "seller" {
			t.Fatalf("expected pending unconfirmed BTC claim with inferred seller role, got (%+v, %v)", out, err)
		}
		// Second pass while still 0 confs must NOT broadcast a conflicting second BTC claim.
		out, err = ResumeRestricted(r, out, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err == nil || out.Settled || fx.ops.btcClaimCalls != 1 {
			t.Fatalf("expected no duplicate BTC claim while unconfirmed, got (%+v, %v, calls=%d)", out, err, fx.ops.btcClaimCalls)
		}
		// Once BTC claim reaches MinBTCLegDepth confirmations, ResumeRestricted marks Settled.
		fx.ops.btcConfs = MinBTCLegDepth
		out, err = ResumeRestricted(r, out, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err != nil || !out.Settled || out.Pending() || fx.ops.btcClaimCalls != 1 {
			t.Fatalf("expected Settled once BTC claim buried, got (%+v, %v, calls=%d)", out, err, fx.ops.btcClaimCalls)
		}
	})
}

func TestSellerSettleRefundBurialAndClaimRace(t *testing.T) {
	t.Run("waits-until-both-refunds-buried-and-keeps-reserves-locked-until-ended", func(t *testing.T) {
		fx := newRestrictedSettleFixture(t, 1_700_000_000+600)
		st := fx.sellerState()

		var updatesMu sync.Mutex
		var refundBroadcastCh = make(chan []string, 1)
		r := &RestrictedSwap{
			Ops:           fx.ops,
			Party:         fx.sellerParty,
			BtcMedianTime: func() (int64, error) { return int64(fx.tSeq) + 600, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
			Timing:        XcTiming{Poll: 5 * time.Millisecond},
			OnUpdate: func(cur *RestrictedResult) {
				updatesMu.Lock()
				defer updatesMu.Unlock()
				if len(cur.Refunds) == 2 {
					select {
					case refundBroadcastCh <- append([]string(nil), cur.Refunds...):
					default:
					}
				}
			},
		}

		done := make(chan error, 1)
		go func() {
			done <- r.sellerSettle(st, fx.btcKey, nil)
		}()

		var refunds []string
		select {
		case refunds = <-refundBroadcastCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for refund broadcasts")
		}

		// Synchronize explicitly on observed RPC checks at depth 0 and depth 5
		// so the test proves sellerSettle actually evaluated both states.
		mempoolObserved := make(chan struct{}, 1)
		depth5Observed := make(chan struct{}, 1)
		fx.chain.mu.Lock()
		mempoolChecks := 0
		fx.chain.mempoolPollHook = func() {
			if len(fx.chain.mempool) == 2 {
				mempoolChecks++
				if mempoolChecks >= 3 {
					select {
					case mempoolObserved <- struct{}{}:
					default:
					}
				}
			}
		}
		depth5Checks := 0
		fx.chain.blockHeaderHook = func(bh string, confs int64) {
			if bh == "blk-15" && confs == 5 {
				depth5Checks++
				if depth5Checks >= 3 {
					select {
					case depth5Observed <- struct{}{}:
					default:
					}
				}
			}
		}
		fx.chain.mu.Unlock()

		// Wait until sellerSettle has actually polled mempool refunds multiple times.
		select {
		case err := <-done:
			t.Fatalf("sellerSettle returned while refunds unconfirmed: %v (ended=%q)", err, st.Ended)
		case <-mempoolObserved:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for sellerSettle to observe unconfirmed refunds")
		}

		// Mine both refunds at height 15 with only 5 confirmations (< RefundDepth=6).
		fx.chain.mu.Lock()
		r0Raw := fx.chain.rawTxs[refunds[0]]
		r1Raw := fx.chain.rawTxs[refunds[1]]
		fx.chain.mempool = nil
		fx.chain.blocksByH[15] = settleBlock{
			hash: "blk-15",
			txs:  []map[string]interface{}{r0Raw, r1Raw},
		}
		fx.chain.headersByBH["blk-15"] = map[string]interface{}{"height": 15, "confirmations": 5}
		fx.chain.tipHeight = 19
		resLockedAt5 := len(fx.chain.locked)
		fx.chain.mu.Unlock()
		if resLockedAt5 != 2 {
			t.Fatalf("reserve coins must remain locked until buried, got %d locked", resLockedAt5)
		}

		select {
		case err := <-done:
			t.Fatalf("sellerSettle returned at 5 confirmations (< RefundDepth): %v", err)
		case <-depth5Observed:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for sellerSettle to observe 5-conf refunds")
		}

		// Advance to RefundDepth (6) confirmations: sellerSettle now marks Ended and returns.
		fx.chain.mu.Lock()
		fx.chain.headersByBH["blk-15"] = map[string]interface{}{"height": 15, "confirmations": restricted.RefundDepth}
		fx.chain.tipHeight = 20
		fx.chain.mu.Unlock()

		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "refunded") {
				t.Fatalf("expected refunded error, got %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("sellerSettle did not finish once buried to RefundDepth")
		}
		if st.Ended != "refunded after T_seq" || st.Pending() {
			t.Fatalf("expected Ended='refunded after T_seq', got %+v", st)
		}
	})

	t.Run("withheld-claim-mined-replaces-unconfirmed-refunds", func(t *testing.T) {
		fx := newRestrictedSettleFixture(t, 1_700_000_000+600)
		st := fx.sellerState()
		refundBroadcastCh := make(chan struct{}, 1)

		r := &RestrictedSwap{
			Ops:           fx.ops,
			Party:         fx.sellerParty,
			BtcMedianTime: func() (int64, error) { return int64(fx.tSeq) + 600, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
			Timing:        XcTiming{Poll: 5 * time.Millisecond},
			OnUpdate: func(cur *RestrictedResult) {
				if len(cur.Refunds) >= 2 {
					select {
					case refundBroadcastCh <- struct{}{}:
					default:
					}
				}
			},
		}

		done := make(chan error, 1)
		go func() {
			done <- r.sellerSettle(st, fx.btcKey, nil)
		}()

		select {
		case <-refundBroadcastCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for refunds")
		}

		// Evict unconfirmed refunds and mine withheld buyer claim in their place.
		claimTxid := strings.Repeat("dd", 32)
		claimWit := []string{hex.EncodeToString(bytes.Repeat([]byte{0x77}, 64)), hex.EncodeToString(fx.secret)}
		fx.chain.mu.Lock()
		fx.chain.mempool = nil
		fx.chain.blocksByH[15] = settleBlock{
			hash: "blk-15",
			txs: []map[string]interface{}{
				{
					"txid": claimTxid,
					"vin": []map[string]interface{}{
						{"txid": fx.locked.Txid, "vout": 0, "txinwitness": claimWit},
						{"txid": fx.locked.Txid, "vout": 1, "txinwitness": claimWit},
					},
				},
			},
		}
		fx.chain.headersByBH["blk-15"] = map[string]interface{}{"height": 15, "confirmations": 1}
		fx.chain.mu.Unlock()

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("sellerSettle failed after withheld claim landed: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("sellerSettle did not detect withheld claim")
		}
		if !st.Settled || st.Ended != "" || st.BtcClaimTxid == "" || st.SeqClaimTxid != claimTxid {
			t.Fatalf("seller did not pivot to BTC claim: %+v", st)
		}
	})

	t.Run("claim-arriving-between-watchsecret-and-lockhome-pivots-to-btc-claim", func(t *testing.T) {
		fx := newRestrictedSettleFixture(t, 1_700_000_000+600)
		// Start with both refunds buried 6 deep ONLY until WatchSecret finishes;
		// wait: to test the exact race between WatchSecret and LockHome, start
		// with both coins unspent during WatchSecret (2 gettxout calls), then
		// during Refund (2 gettxout calls) they are spent by the buyer claim
		// right before LockHome runs!
		claimTxid := strings.Repeat("ee", 32)
		claimWit := []string{hex.EncodeToString(bytes.Repeat([]byte{0x66}, 64)), hex.EncodeToString(fx.secret)}
		calls := 0
		fx.chain.getTxOutHook = func(txid string, vout uint32) {
			if txid != fx.locked.Txid || (vout != 0 && vout != 1) {
				return
			}
			calls++
			// Calls 1 & 2 are WatchSecret (sees coins unspent).
			// On call 3 (Refund checking HTLCVout), the buyer's claim has just been mined!
			if calls == 3 {
				delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 0))
				delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 1))
				fx.chain.blocksByH[15] = settleBlock{
					hash: "blk-15",
					txs: []map[string]interface{}{
						{
							"txid": claimTxid,
							"vin": []map[string]interface{}{
								{"txid": fx.locked.Txid, "vout": 0, "txinwitness": claimWit},
								{"txid": fx.locked.Txid, "vout": 1, "txinwitness": claimWit},
							},
						},
					},
				}
				fx.chain.headersByBH["blk-15"] = map[string]interface{}{"height": 15, "confirmations": restricted.RefundDepth}
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		st := fx.sellerState()
		r := &RestrictedSwap{
			Ops:           fx.ops,
			Party:         fx.sellerParty,
			Ctx:           ctx,
			BtcMedianTime: func() (int64, error) { return int64(fx.tSeq) + 600, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
			Timing:        XcTiming{Poll: 5 * time.Millisecond},
		}
		if err := r.sellerSettle(st, fx.btcKey, nil); err != nil {
			t.Fatalf("sellerSettle failed on WatchSecret->LockHome race: %v", err)
		}
		if !st.Settled || st.Ended != "" || st.SeqClaimTxid != claimTxid || st.BtcClaimTxid == "" {
			t.Fatalf("expected immediate BTC claim via LockHome ClaimDetectedError, got %+v", st)
		}
	})

	t.Run("evicted-refund-is-rebroadcast-after-reorg", func(t *testing.T) {
		fx := newRestrictedSettleFixture(t, 1_700_000_000+600)
		st := fx.sellerState()
		firstBroadcast := make(chan struct{}, 1)
		secondBroadcast := make(chan []string, 1)

		r := &RestrictedSwap{
			Ops:           fx.ops,
			Party:         fx.sellerParty,
			BtcMedianTime: func() (int64, error) { return int64(fx.tSeq) + 600, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
			Timing:        XcTiming{Poll: 5 * time.Millisecond},
			OnUpdate: func(cur *RestrictedResult) {
				if len(cur.Refunds) == 2 {
					select {
					case firstBroadcast <- struct{}{}:
					default:
					}
				}
				if len(cur.Refunds) >= 4 {
					select {
					case secondBroadcast <- append([]string(nil), cur.Refunds...):
					default:
					}
				}
			},
		}

		done := make(chan error, 1)
		go func() { done <- r.sellerSettle(st, fx.btcKey, nil) }()

		select {
		case <-firstBroadcast:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for initial refunds")
		}

		// Simulate mempool eviction: lock outputs and reserve outputs reappear in UTXO set.
		fx.chain.mu.Lock()
		fx.chain.mempool = nil
		fx.chain.utxos[fmt.Sprintf("%s:%d", fx.locked.Txid, 0)] = &settleUTXO{txid: fx.locked.Txid, vout: 0, asset: fx.sellerParty.Asset, value: fx.locked.Terms.Value, spkHex: hex.EncodeToString(fx.htlcSPK)}
		fx.chain.utxos[fmt.Sprintf("%s:%d", fx.locked.Txid, 1)] = &settleUTXO{txid: fx.locked.Txid, vout: 1, asset: fx.locked.Terms.PotAsset, value: fx.locked.Terms.PotValue, spkHex: hex.EncodeToString(fx.potSPK)}
		fx.chain.utxos[fmt.Sprintf("%s:%d", fx.reserve0.Txid, fx.reserve0.Vout)] = &settleUTXO{txid: fx.reserve0.Txid, vout: fx.reserve0.Vout, asset: fx.locked.Terms.PotAsset, value: fx.reserve0.Value, spkHex: hex.EncodeToString(fx.reserve0.Script)}
		fx.chain.utxos[fmt.Sprintf("%s:%d", fx.reserve1.Txid, fx.reserve1.Vout)] = &settleUTXO{txid: fx.reserve1.Txid, vout: fx.reserve1.Vout, asset: fx.locked.Terms.PotAsset, value: fx.reserve1.Value, spkHex: hex.EncodeToString(fx.reserve1.Script)}
		fx.chain.mu.Unlock()

		var refunds []string
		select {
		case refunds = <-secondBroadcast:
		case <-time.After(2 * time.Second):
			t.Fatal("sellerSettle did not rebroadcast evicted refunds")
		}

		// Bury the rebroadcast refunds.
		fx.chain.mu.Lock()
		r0Raw := fx.chain.rawTxs[refunds[2]]
		r1Raw := fx.chain.rawTxs[refunds[3]]
		fx.chain.mempool = nil
		fx.chain.blocksByH[16] = settleBlock{hash: "blk-16", txs: []map[string]interface{}{r0Raw, r1Raw}}
		fx.chain.headersByBH["blk-16"] = map[string]interface{}{"height": 16, "confirmations": restricted.RefundDepth}
		fx.chain.mu.Unlock()

		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "refunded") {
				t.Fatalf("expected refunded error, got %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("sellerSettle did not finish after rebroadcast refunds buried")
		}
		if st.Ended != "refunded after T_seq" {
			t.Fatalf("expected Ended set after burial, got %+v", st)
		}
	})

	t.Run("ctx-cancel-stops-btc-claim-retry-loop", func(t *testing.T) {
		fx := newRestrictedSettleFixture(t, 1_700_000_000-600)
		ctx, cancel := context.WithCancel(context.Background())
		fx.ops.onBTCClaim = func(call int) error {
			if call == 1 {
				cancel()
			}
			return errors.New("temporary btc rpc error")
		}
		hint := make(chan []byte, 1)
		hint <- fx.secret

		st := fx.sellerState()
		r := &RestrictedSwap{
			Ops:           fx.ops,
			Party:         fx.sellerParty,
			Ctx:           ctx,
			BtcMedianTime: func() (int64, error) { return int64(fx.tSeq) - 600, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
			Timing:        XcTiming{Poll: time.Hour},
		}
		start := time.Now()
		err := r.sellerSettle(st, fx.btcKey, hint)
		if !errors.Is(err, ErrXcCanceled) {
			t.Fatalf("expected ErrXcCanceled from BTC claim retry loop, got %v", err)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("sellerSettle did not wake up promptly on cancel (%s)", time.Since(start))
		}
		if !st.Pending() || st.Secret != hex.EncodeToString(fx.secret) {
			t.Fatalf("secret should be persisted and swap remain pending: %+v", st)
		}
	})
}

func TestBuyerResumeRefundBeyondFiftyBlocksAndStates(t *testing.T) {
	t.Run("htlc-refund-older-than-50-blocks-refunds-btc", func(t *testing.T) {
		for _, txindex := range []bool{true, false} {
			name := "txindex=true"
			if !txindex {
				name = "txindex=false-hint"
			}
			t.Run(name, func(t *testing.T) {
				fx := newRestrictedSettleFixture(t, 1_700_000_000+600)
				fx.chain.txindex = txindex
				fx.chain.tipHeight = 85
				delete(fx.chain.walletTxs, fx.locked.Txid) // buyer's wallet did not create seller's lock
				fx.chain.rawTxs[fx.locked.Txid] = map[string]interface{}{"blockhash": "blk-10", "confirmations": 76}
				fx.chain.headersByBH["blk-10"] = map[string]interface{}{"height": 10, "confirmations": 76}

				// Seller refunded HTLC at height 12 (73 blocks ago, witness has no secret).
				refundTxid := strings.Repeat("b9", 32)
				delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 0))
				fx.chain.blocksByH[12] = settleBlock{
					hash: "blk-12",
					txs: []map[string]interface{}{
						{
							"txid": refundTxid,
							"vin":  []map[string]interface{}{{"txid": fx.locked.Txid, "vout": 0, "txinwitness": []string{"cafe", "beef"}}},
						},
					},
				}
				fx.chain.headersByBH["blk-12"] = map[string]interface{}{"height": 12, "confirmations": 74}

				st := fx.buyerState()
				var logs []string
				r := &RestrictedSwap{
					Party:         fx.buyerParty,
					BtcMedianTime: func() (int64, error) { return int64(fx.tBtc) + 600, nil },
					RfaPerVb:      2,
					BtcFee:        1000,
					Timing:        XcTiming{Poll: 5 * time.Millisecond},
					Log:           func(f string, a ...interface{}) { logs = append(logs, fmt.Sprintf(f, a...)) },
				}
				out, err := ResumeRestricted(r, st, func([]byte) (XcOps, error) { return fx.ops, nil })
				if err != nil {
					t.Fatalf("ResumeRestricted failed: %v", err)
				}
				if out.Settled || out.Ended == "" || !strings.Contains(out.Ended, "btc-refund-tx") {
					t.Fatalf("expected BTC refund ended state, got %+v", out)
				}
				if fx.ops.btcRefundCalls != 1 {
					t.Fatalf("btcRefundCalls = %d, want 1", fx.ops.btcRefundCalls)
				}
				joined := strings.Join(logs, "\n")
				if !strings.Contains(joined, "the HTLC went home in "+refundTxid) {
					t.Fatalf("expected historical HTLC refund %s to be explicitly identified, logs:\n%s", refundTxid, joined)
				}
				if strings.Contains(joined, "HTLC spend lookup failed") {
					t.Fatalf("historical HTLC spend lookup unexpectedly failed, logs:\n%s", joined)
				}
			})
		}
	})

	t.Run("htlc-already-claimed-with-secret-waits-for-burial-before-settled", func(t *testing.T) {
		fx := newRestrictedSettleFixture(t, 1_700_000_000-7200)
		claimTxid := strings.Repeat("c9", 32)
		delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 0))
		// First: claim sitting in mempool -> must NOT mark Settled yet.
		fx.chain.mempool = []string{claimTxid}
		fx.chain.rawTxs[claimTxid] = map[string]interface{}{
			"vin": []map[string]interface{}{{"txid": fx.locked.Txid, "vout": 0, "txinwitness": []string{"aabb", hex.EncodeToString(fx.secret)}}},
		}

		st := fx.buyerState()
		st.Role = "" // also verify legacy buyer role inference
		r := &RestrictedSwap{
			Party:         fx.buyerParty,
			BtcMedianTime: func() (int64, error) { return int64(fx.tSeq) - 7200, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
		}
		out, err := ResumeRestricted(r, st, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err == nil || out.Settled || !out.Pending() || out.SeqClaimTxid != claimTxid || out.Role != "buyer" {
			t.Fatalf("mempool buyer claim must stay Pending, got (%+v, %v)", out, err)
		}

		// Mined at 2 confirmations (< RefundDepth=6) -> still Pending.
		fx.chain.mempool = nil
		fx.chain.blocksByH[12] = settleBlock{
			hash: "blk-12",
			txs: []map[string]interface{}{
				{
					"txid": claimTxid,
					"vin":  []map[string]interface{}{{"txid": fx.locked.Txid, "vout": 0, "txinwitness": []string{"aabb", hex.EncodeToString(fx.secret)}}},
				},
			},
		}
		fx.chain.headersByBH["blk-12"] = map[string]interface{}{"height": 12, "confirmations": 2}
		out, err = ResumeRestricted(r, out, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err == nil || out.Settled || !out.Pending() {
			t.Fatalf("shallow buyer claim (2 confs) must stay Pending, got (%+v, %v)", out, err)
		}

		// Buried to RefundDepth (6) -> marks Settled without refunding BTC.
		fx.chain.headersByBH["blk-12"] = map[string]interface{}{"height": 12, "confirmations": restricted.RefundDepth}
		out, err = ResumeRestricted(r, out, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err != nil || !out.Settled || out.SeqClaimTxid != claimTxid || fx.ops.btcRefundCalls != 0 {
			t.Fatalf("expected settled once buyer claim buried, got (%+v, %v, refunds=%d)", out, err, fx.ops.btcRefundCalls)
		}
	})

	t.Run("htlc-spend-lookup-error-still-allows-btc-refund-past-tbtc", func(t *testing.T) {
		fx := newRestrictedSettleFixture(t, 1_700_000_000+600)
		// Simulate reorged/missing lock or missing txindex with no valid block hint:
		// gettxout returns nil and spender lookup fails permanently.
		fx.chain.txindex = false
		delete(fx.chain.walletTxs, fx.locked.Txid)
		delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 0))

		st := fx.buyerState()
		st.HTLCBlockHash = ""
		fx.ops.btcConfsSet = true
		fx.ops.btcConfs = 0 // first pass broadcasts BTC refund (0 confs -> stays pending)

		r := &RestrictedSwap{
			Party:         fx.buyerParty,
			BtcMedianTime: func() (int64, error) { return int64(fx.tBtc) + 600, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
		}
		out, err := ResumeRestricted(r, st, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err == nil || !out.Pending() || out.BtcRefundTxid == "" || fx.ops.btcRefundCalls != 1 {
			t.Fatalf("expected pending unconfirmed BTC refund despite HTLC lookup error, got (%+v, %v, refunds=%d)", out, err, fx.ops.btcRefundCalls)
		}
		// While BTC refund is 0-conf, second pass must not rebroadcast a conflicting refund.
		out, err = ResumeRestricted(r, out, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err == nil || !out.Pending() || fx.ops.btcRefundCalls != 1 {
			t.Fatalf("expected no duplicate BTC refund while unconfirmed, got (%+v, %v, refunds=%d)", out, err, fx.ops.btcRefundCalls)
		}
		// Once BTC refund reaches MinBTCLegDepth confirmations, marks Ended.
		fx.ops.btcConfs = MinBTCLegDepth
		out, err = ResumeRestricted(r, out, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err != nil || out.Pending() || !strings.Contains(out.Ended, "btc-refund-tx") {
			t.Fatalf("expected Ended once BTC refund buried, got (%+v, %v)", out, err)
		}
	})

	t.Run("htlc-unspent-before-cutoff-claims-asset", func(t *testing.T) {
		// Use a future T_seq so both wall-clock Now() and MTP are before T_seq - ClaimCutoff.
		now := time.Now().Unix()
		fx := newRestrictedSettleFixture(t, now)
		tSeq := uint32(now + int64(3*time.Hour/time.Second))
		tBtc := tSeq + uint32(25*time.Hour/time.Second)

		// Rebuild HTLC and pot for the future T_seq so buyerClaim verifies scripts cleanly.
		fx.tSeq, fx.tBtc = tSeq, tBtc
		fx.locked.Terms.TSeq = tSeq
		sw, err := fx.sellerParty.Rebuild(fx.locked.Terms)
		if err != nil {
			t.Fatal(err)
		}
		htlcTree, potTree, err := sw.Trees()
		if err != nil {
			t.Fatal(err)
		}
		fx.chain.utxos[fmt.Sprintf("%s:%d", fx.locked.Txid, 0)].spkHex = hex.EncodeToString(htlcTree.ScriptPubKey)
		fx.chain.utxos[fmt.Sprintf("%s:%d", fx.locked.Txid, 1)].spkHex = hex.EncodeToString(potTree.ScriptPubKey)

		// Re-point buyer policy server cosigner to the rebuilt trees.
		policyKey, _ := btcec.NewPrivateKey()
		policyX := restricted.XOnly(policyKey)
		sellerX := restricted.XOnly(fx.sellerParty.Key)
		buyerX := restricted.XOnly(fx.buyerParty.Key)
		sellerEnc, _ := covenant.EnclaveTree(sellerX, policyX, nil)
		buyerEnc, _ := covenant.EnclaveTree(buyerX, policyX, nil)
		genesis, _ := restricted.ReverseHex(strings.Repeat("00", 31) + "01")

		var htlcCoin, potCoin restricted.Coin
		var rebuiltHTLC *covenant.TapTree
		cosignSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/v1/assets/"+fx.buyerParty.Asset:
				_ = json.NewEncoder(w).Encode(restricted.Asset{ID: fx.buyerParty.Asset, Ticker: "RST", PolicyPub: hex.EncodeToString(policyX[:])})
			case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+fx.buyerParty.AID:
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"pubkeys": []string{hex.EncodeToString(buyerX[:])}})
			case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+fx.sellerParty.AID+"/address":
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"script_pubkey": hex.EncodeToString(sellerEnc.ScriptPubKey)})
			case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+fx.buyerParty.AID+"/address":
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"script_pubkey": hex.EncodeToString(buyerEnc.ScriptPubKey)})
			case r.Method == http.MethodPost && r.URL.Path == "/v1/cosign":
				var req restricted.CosignRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				u, err := restricted.ParseTx(req.Tx)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				u.Coins = []restricted.Coin{htlcCoin, potCoin}
				cl := rebuiltHTLC.Leaves["claim"]
				h0 := u.Sighash(0, cl.Script, genesis)
				sig, _ := restricted.Sign(policyKey, h0)
				_ = json.NewEncoder(w).Encode(restricted.CosignResponse{
					Sigs: []restricted.CosignSig{{
						Input: 0, Sighash: hex.EncodeToString(h0[:]),
						Leaf: hex.EncodeToString(cl.Script), Control: hex.EncodeToString(cl.Control),
						PolicySig: hex.EncodeToString(sig),
					}},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(cosignSrv.Close)
		fx.buyerParty.Policy = restricted.NewPolicy(cosignSrv.URL)
		fx.sellerParty.Policy = restricted.NewPolicy(cosignSrv.URL)
		sw, err = fx.buyerParty.Rebuild(fx.locked.Terms)
		if err != nil {
			t.Fatal(err)
		}
		rebuiltHTLC, potTree, err = sw.Trees()
		if err != nil {
			t.Fatal(err)
		}
		htlcCoin = restricted.Coin{Txid: fx.locked.Txid, Vout: 0, Asset: sw.Asset, Value: sw.Value, Script: rebuiltHTLC.ScriptPubKey}
		potCoin = restricted.Coin{Txid: fx.locked.Txid, Vout: 1, Asset: sw.PotAsset, Value: sw.PotValue, Script: potTree.ScriptPubKey}
		fx.chain.utxos[fmt.Sprintf("%s:%d", fx.locked.Txid, 0)].spkHex = hex.EncodeToString(rebuiltHTLC.ScriptPubKey)
		fx.chain.utxos[fmt.Sprintf("%s:%d", fx.locked.Txid, 1)].spkHex = hex.EncodeToString(potTree.ScriptPubKey)

		st := fx.buyerState()
		r := &RestrictedSwap{
			Party:         fx.buyerParty,
			BtcMedianTime: func() (int64, error) { return now, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
			Timing:        XcTiming{Poll: 5 * time.Millisecond},
		}
		out, err := ResumeRestricted(r, st, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err == nil || out.Settled || !out.Pending() || out.SeqClaimTxid == "" || len(fx.chain.broadcastTxs) != 1 {
			t.Fatalf("expected buyer asset claim broadcast and pending burial, got (%+v, %v, broadcasts=%d)", out, err, len(fx.chain.broadcastTxs))
		}
		// Mine and bury the buyer claim to RefundDepth -> second resume marks Settled.
		claimRaw := fx.chain.rawTxs[out.SeqClaimTxid]
		fx.chain.mempool = nil
		fx.chain.blocksByH[13] = settleBlock{hash: "blk-13", txs: []map[string]interface{}{claimRaw}}
		fx.chain.headersByBH["blk-13"] = map[string]interface{}{"height": 13, "confirmations": restricted.RefundDepth}
		out, err = ResumeRestricted(r, out, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err != nil || !out.Settled || out.Pending() {
			t.Fatalf("expected buyer claim Settled once buried, got (%+v, %v)", out, err)
		}
	})

	t.Run("before-tbtc-returns-refund-not-due-and-stays-pending", func(t *testing.T) {
		fx := newRestrictedSettleFixture(t, 1_700_000_000+600)
		delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 0))
		fx.chain.blocksByH[12] = settleBlock{
			hash: "blk-12",
			txs:  []map[string]interface{}{{"txid": strings.Repeat("b7", 32), "vin": []map[string]interface{}{{"txid": fx.locked.Txid, "vout": 0, "txinwitness": []string{"cafe"}}}}},
		}
		fx.chain.headersByBH["blk-12"] = map[string]interface{}{"height": 12, "confirmations": 9}

		st := fx.buyerState()
		r := &RestrictedSwap{
			Party:         fx.buyerParty,
			BtcMedianTime: func() (int64, error) { return int64(fx.tBtc) - 60, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
		}
		out, err := ResumeRestricted(r, st, func([]byte) (XcOps, error) { return fx.ops, nil })
		if !errors.Is(err, ErrXcRefundNotDue) || !out.Pending() {
			t.Fatalf("expected ErrXcRefundNotDue and pending, got (%+v, %v)", out, err)
		}
	})

	t.Run("non-blocking-buyer-anchor-gate-evicted-btc-and-seller-btc-refund-fallback", func(t *testing.T) {
		// 1. Under-anchored buyer resume returns immediately (non-blocking).
		now := time.Now().Unix()
		fx := newRestrictedSettleFixture(t, now)
		fx.tSeq = uint32(now + int64(3*time.Hour/time.Second))
		fx.tBtc = fx.tSeq + uint32(25*time.Hour/time.Second)
		fx.locked.Terms.TSeq = fx.tSeq
		fx.ops.verifySeqErr = errors.New("anchor not yet deep enough")

		st := fx.buyerState()
		r := &RestrictedSwap{
			Party:         fx.buyerParty,
			BtcMedianTime: func() (int64, error) { return now, nil },
			RfaPerVb:      2,
			Timing:        XcTiming{Poll: time.Hour},
		}
		start := time.Now()
		out, err := ResumeRestricted(r, st, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err == nil || !out.Pending() {
			t.Fatalf("expected non-blocking pending error, got (%+v, %v)", out, err)
		}
		if time.Since(start) > time.Second {
			t.Fatalf("buyer resume blocked on anchor gate (%s)", time.Since(start))
		}
		if fx.ops.verifySeqCalls != 1 || len(fx.chain.broadcastTxs) != 0 {
			t.Fatalf("expected VerifySeqLegSafe called once and 0 claims broadcast, got verifyCalls=%d broadcasts=%d", fx.ops.verifySeqCalls, len(fx.chain.broadcastTxs))
		}

		// 2. Evicted 0-conf BTC claim detected via outpoint classifier -> rebroadcasts cleanly.
		fx2 := newRestrictedSettleFixture(t, 1_700_000_000+600)
		fx2.ops.classifySet = true
		fx2.ops.classifyStatus = xchain.BTCHTLCSpendUnspent // outpoint unspent again -> prior claim evicted
		fx2.ops.btcConfsSet = true
		fx2.ops.btcConfs = MinBTCLegDepth
		st2 := fx2.sellerState()
		st2.Secret = hex.EncodeToString(fx2.secret)
		st2.BtcClaimTxid = "evicted-btc-claim"
		r2 := &RestrictedSwap{
			Party:         fx2.sellerParty,
			BtcMedianTime: func() (int64, error) { return int64(fx2.tSeq) + 600, nil },
			RfaPerVb:      2,
		}
		out2, err := ResumeRestricted(r2, st2, func([]byte) (XcOps, error) { return fx2.ops, nil })
		if err != nil || !out2.Settled || fx2.ops.btcClaimCalls != 1 || out2.BtcClaimTxid == "evicted-btc-claim" {
			t.Fatalf("expected evicted BTC claim rebroadcast and settled, got (%+v, %v, calls=%d)", out2, err, fx2.ops.btcClaimCalls)
		}

		// 3. Seller who saved Secret but whose BTC leg was already refunded by buyer
		//    falls through to refunding unspent Sequentia lock coins after T_seq.
		fx3 := newRestrictedSettleFixture(t, 1_700_000_000+600)
		fx3.ops.classifySet = true
		fx3.ops.classifyStatus = xchain.BTCHTLCSpendRefund
		fx3.ops.classifyConfs = MinBTCLegDepth
		st3 := fx3.sellerState()
		st3.Secret = hex.EncodeToString(fx3.secret)
		r3 := &RestrictedSwap{
			Party:         fx3.sellerParty,
			BtcMedianTime: func() (int64, error) { return int64(fx3.tBtc) + 600, nil },
			RfaPerVb:      2,
		}
		out3, err := ResumeRestricted(r3, st3, func([]byte) (XcOps, error) { return fx3.ops, nil })
		if err == nil || len(out3.Refunds) != 2 {
			t.Fatalf("expected fallback lock refunds broadcast after BTC leg refunded, got (%+v, %v)", out3, err)
		}

		// 4. Legacy file with empty Asset rejects wrong -base instead of corrupting state.
		fx4 := newRestrictedSettleFixture(t, 1_700_000_000+600)
		st4 := fx4.sellerState()
		st4.Asset = ""
		wrongParty := &restricted.Party{
			Node:   fx4.sellerParty.Node,
			Policy: fx4.sellerParty.Policy,
			AID:    fx4.sellerParty.AID,
			Key:    fx4.sellerParty.Key,
			Asset:  strings.Repeat("99", 32),
		}
		r4 := &RestrictedSwap{
			Party:         wrongParty,
			BtcMedianTime: func() (int64, error) { return int64(fx4.tSeq) + 600, nil },
			RfaPerVb:      2,
		}
		out4, err := ResumeRestricted(r4, st4, func([]byte) (XcOps, error) { return fx4.ops, nil })
		if err == nil || out4.Asset != "" {
			t.Fatalf("expected wrong -base rejected without mutating legacy Asset, got (%+v, %v)", out4, err)
		}
	})

	t.Run("claim-broadcast-definite-rejection-clears-raw-and-transport-retains", func(t *testing.T) {
		setupFutureBuyer := func(t *testing.T) (*restrictedSettleFixture, int64) {
			t.Helper()
			now := time.Now().Unix()
			fx := newRestrictedSettleFixture(t, now)
			tSeq := uint32(now + int64(3*time.Hour/time.Second))
			tBtc := tSeq + uint32(25*time.Hour/time.Second)
			fx.tSeq, fx.tBtc = tSeq, tBtc
			fx.locked.Terms.TSeq = tSeq

			policyKey, _ := btcec.NewPrivateKey()
			policyX := restricted.XOnly(policyKey)
			sellerX := restricted.XOnly(fx.sellerParty.Key)
			buyerX := restricted.XOnly(fx.buyerParty.Key)
			sellerEnc, _ := covenant.EnclaveTree(sellerX, policyX, nil)
			buyerEnc, _ := covenant.EnclaveTree(buyerX, policyX, nil)
			genesis, _ := restricted.ReverseHex(strings.Repeat("00", 31) + "01")

			var htlcCoin, potCoin restricted.Coin
			var rebuiltHTLC *covenant.TapTree
			cosignSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/v1/assets/"+fx.buyerParty.Asset:
					_ = json.NewEncoder(w).Encode(restricted.Asset{ID: fx.buyerParty.Asset, Ticker: "RST", PolicyPub: hex.EncodeToString(policyX[:])})
				case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+fx.buyerParty.AID:
					_ = json.NewEncoder(w).Encode(map[string]interface{}{"pubkeys": []string{hex.EncodeToString(buyerX[:])}})
				case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+fx.sellerParty.AID+"/address":
					_ = json.NewEncoder(w).Encode(map[string]interface{}{"script_pubkey": hex.EncodeToString(sellerEnc.ScriptPubKey)})
				case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+fx.buyerParty.AID+"/address":
					_ = json.NewEncoder(w).Encode(map[string]interface{}{"script_pubkey": hex.EncodeToString(buyerEnc.ScriptPubKey)})
				case r.Method == http.MethodPost && r.URL.Path == "/v1/cosign":
					var req restricted.CosignRequest
					_ = json.NewDecoder(r.Body).Decode(&req)
					u, err := restricted.ParseTx(req.Tx)
					if err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					u.Coins = []restricted.Coin{htlcCoin, potCoin}
					cl := rebuiltHTLC.Leaves["claim"]
					h0 := u.Sighash(0, cl.Script, genesis)
					sig, _ := restricted.Sign(policyKey, h0)
					_ = json.NewEncoder(w).Encode(restricted.CosignResponse{
						Sigs: []restricted.CosignSig{{
							Input: 0, Sighash: hex.EncodeToString(h0[:]),
							Leaf: hex.EncodeToString(cl.Script), Control: hex.EncodeToString(cl.Control),
							PolicySig: hex.EncodeToString(sig),
						}},
					})
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(cosignSrv.Close)
			fx.buyerParty.Policy = restricted.NewPolicy(cosignSrv.URL)
			fx.sellerParty.Policy = restricted.NewPolicy(cosignSrv.URL)
			sw, err := fx.buyerParty.Rebuild(fx.locked.Terms)
			if err != nil {
				t.Fatal(err)
			}
			rebuiltHTLC, potTree, err := sw.Trees()
			if err != nil {
				t.Fatal(err)
			}
			htlcCoin = restricted.Coin{Txid: fx.locked.Txid, Vout: 0, Asset: sw.Asset, Value: sw.Value, Script: rebuiltHTLC.ScriptPubKey}
			potCoin = restricted.Coin{Txid: fx.locked.Txid, Vout: 1, Asset: sw.PotAsset, Value: sw.PotValue, Script: potTree.ScriptPubKey}
			fx.chain.utxos[fmt.Sprintf("%s:%d", fx.locked.Txid, 0)].spkHex = hex.EncodeToString(rebuiltHTLC.ScriptPubKey)
			fx.chain.utxos[fmt.Sprintf("%s:%d", fx.locked.Txid, 1)].spkHex = hex.EncodeToString(potTree.ScriptPubKey)
			return fx, now
		}

		// Definite JSON-RPC rejection (-26) clears SeqClaimRaw & SeqClaimTxid so a
		// later resume past ClaimCutoff never broadcasts the unexposed secret.
		fx, now := setupFutureBuyer(t)
		fx.chain.broadcastErrCode = -26
		fx.chain.broadcastErrMsg = "min relay fee not met"
		st := fx.buyerState()
		r := &RestrictedSwap{
			Ops:           fx.ops,
			Party:         fx.buyerParty,
			BtcMedianTime: func() (int64, error) { return now, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
		}
		err := r.signPersistAndBroadcastClaim(st, *st.Terms, *st.HTLCAt, *st.PotAt, fx.secret, st.TBtc)
		if err == nil {
			t.Fatal("expected broadcast rejection error")
		}
		if st.SeqClaimRaw != "" || st.SeqClaimTxid != "" {
			t.Fatalf("definite RPC rejection must clear SeqClaimRaw and SeqClaimTxid, got txid=%q rawLen=%d", st.SeqClaimTxid, len(st.SeqClaimRaw))
		}
		// Advance past ClaimCutoff (still before T_btc): ResumeRestricted must NOT broadcast.
		fx.chain.broadcastErrMsg = ""
		fx.chain.medianTime = int64(fx.tSeq) - 300
		out, rerr := ResumeRestricted(r, st, func([]byte) (XcOps, error) { return fx.ops, nil })
		if !errors.Is(rerr, ErrXcRefundNotDue) || len(fx.chain.broadcastTxs) != 0 || !out.Pending() {
			t.Fatalf("resume past ClaimCutoff after definite rejection must not broadcast, got (%+v, %v, broadcasts=%d)", out, rerr, len(fx.chain.broadcastTxs))
		}

		// Ambiguous transport error retains SeqClaimRaw & SeqClaimTxid.
		fx2, now2 := setupFutureBuyer(t)
		fx2.chain.broadcastDrop = true
		st2 := fx2.buyerState()
		r2 := &RestrictedSwap{
			Ops:           fx2.ops,
			Party:         fx2.buyerParty,
			BtcMedianTime: func() (int64, error) { return now2, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
		}
		err2 := r2.signPersistAndBroadcastClaim(st2, *st2.Terms, *st2.HTLCAt, *st2.PotAt, fx2.secret, st2.TBtc)
		if err2 == nil {
			t.Fatal("expected transport error on dropped connection")
		}
		if st2.SeqClaimRaw == "" || st2.SeqClaimTxid == "" {
			t.Fatalf("ambiguous transport error must retain SeqClaimRaw and SeqClaimTxid, got txid=%q rawLen=%d", st2.SeqClaimTxid, len(st2.SeqClaimRaw))
		}
	})

	t.Run("unmined-buyer-claim-does-not-block-btc-refund-at-tbtc", func(t *testing.T) {
		// (a) waitBuyerClaimBuried exits cleanly when 0-conf mempool claim reaches T_btc.
		fxA := newRestrictedSettleFixture(t, 1_700_000_000+600)
		claimTxid := strings.Repeat("c5", 32)
		delete(fxA.chain.utxos, fmt.Sprintf("%s:%d", fxA.locked.Txid, 0))
		fxA.chain.mempool = []string{claimTxid}
		fxA.chain.rawTxs[claimTxid] = map[string]interface{}{
			"vin": []map[string]interface{}{{"txid": fxA.locked.Txid, "vout": 0, "txinwitness": []string{"aabb", hex.EncodeToString(fxA.secret)}}},
		}
		stA := fxA.buyerState()
		stA.SeqClaimTxid = claimTxid
		ctxA, cancelA := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelA()
		rA := &RestrictedSwap{
			Ops:           fxA.ops,
			Party:         fxA.buyerParty,
			Ctx:           ctxA,
			BtcMedianTime: func() (int64, error) { return int64(fxA.tBtc) + 60, nil },
			RfaPerVb:      2,
			Timing:        XcTiming{Poll: 5 * time.Millisecond},
		}
		errA := rA.waitBuyerClaimBuried(stA, *stA.Terms, *stA.HTLCAt, *stA.PotAt, stA.BtcLegHeight, fxA.secret)
		if errA == nil || errors.Is(errA, ErrXcCanceled) || !strings.Contains(errA.Error(), "T_btc") {
			t.Fatalf("waitBuyerClaimBuried must exit cleanly at T_btc on 0-conf mempool claim, got %v", errA)
		}

		// (b) ResumeRestricted with 0-conf mempool claim at T_btc (!btcClaimedBySeller) refunds BTC.
		fxB := newRestrictedSettleFixture(t, 1_700_000_000+600)
		delete(fxB.chain.utxos, fmt.Sprintf("%s:%d", fxB.locked.Txid, 0))
		fxB.chain.mempool = []string{claimTxid}
		fxB.chain.rawTxs[claimTxid] = map[string]interface{}{
			"vin": []map[string]interface{}{{"txid": fxB.locked.Txid, "vout": 0, "txinwitness": []string{"aabb", hex.EncodeToString(fxB.secret)}}},
		}
		stB := fxB.buyerState()
		stB.SeqClaimTxid = claimTxid
		rB := &RestrictedSwap{
			Party:         fxB.buyerParty,
			BtcMedianTime: func() (int64, error) { return int64(fxB.tBtc) + 60, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
		}
		outB, errB := ResumeRestricted(rB, stB, func([]byte) (XcOps, error) { return fxB.ops, nil })
		if errB != nil || outB.Settled || !strings.Contains(outB.Ended, "btc-refund-tx") || fxB.ops.btcRefundCalls != 1 {
			t.Fatalf("ResumeRestricted with 0-conf mempool claim at T_btc must refund BTC, got (%+v, %v, refunds=%d)", outB, errB, fxB.ops.btcRefundCalls)
		}

		// (c) ResumeRestricted with evicted SeqClaimRaw at T_btc (!btcClaimedBySeller) refunds BTC without rebroadcasting.
		fxC := newRestrictedSettleFixture(t, 1_700_000_000+600)
		stC := fxC.buyerState()
		stC.SeqClaimTxid = claimTxid
		stC.SeqClaimRaw = "02000000deadbeef"
		rC := &RestrictedSwap{
			Party:         fxC.buyerParty,
			BtcMedianTime: func() (int64, error) { return int64(fxC.tBtc) + 60, nil },
			RfaPerVb:      2,
			BtcFee:        1000,
		}
		outC, errC := ResumeRestricted(rC, stC, func([]byte) (XcOps, error) { return fxC.ops, nil })
		if errC != nil || outC.Settled || !strings.Contains(outC.Ended, "btc-refund-tx") || fxC.ops.btcRefundCalls != 1 {
			t.Fatalf("ResumeRestricted with evicted SeqClaimRaw at T_btc must refund BTC, got (%+v, %v, refunds=%d)", outC, errC, fxC.ops.btcRefundCalls)
		}
		if len(fxC.chain.broadcastTxs) != 0 {
			t.Fatalf("must not rebroadcast SeqClaimRaw at T_btc when BTC is refundable, got %d broadcasts", len(fxC.chain.broadcastTxs))
		}
	})

	t.Run("buyer-without-txindex-falls-back-to-wallet-claim-burial", func(t *testing.T) {
		fx := newRestrictedSettleFixture(t, 1_700_000_000+600)
		fx.chain.txindex = false
		fx.chain.tipHeight = 90
		delete(fx.chain.walletTxs, fx.locked.Txid)
		delete(fx.chain.utxos, fmt.Sprintf("%s:%d", fx.locked.Txid, 0))

		claimTxid := strings.Repeat("c8", 32)
		fx.chain.walletTxs[claimTxid] = map[string]interface{}{"blockhash": "blk-12", "confirmations": 79}
		fx.chain.headersByBH["blk-12"] = map[string]interface{}{"height": 12, "confirmations": 79}

		st := fx.buyerState()
		st.HTLCBlockHash = "" // forces SpendWitnessInfoSince to fail past 50 blocks without txindex
		st.SeqClaimTxid = claimTxid
		r := &RestrictedSwap{
			Party:         fx.buyerParty,
			BtcMedianTime: func() (int64, error) { return int64(fx.tBtc) + 60, nil },
			RfaPerVb:      2,
		}
		out, err := ResumeRestricted(r, st, func([]byte) (XcOps, error) { return fx.ops, nil })
		if err != nil || !out.Settled || out.Pending() || fx.ops.btcRefundCalls != 0 {
			t.Fatalf("expected Settled via wallet gettransaction burial fallback, got (%+v, %v, refunds=%d)", out, err, fx.ops.btcRefundCalls)
		}
	})

	t.Run("legacy-pre-hashh-seller-resumes-to-ended", func(t *testing.T) {
		fx := newRestrictedSettleFixture(t, 1_700_000_000)
		legacy := &RestrictedResult{
			BtcKeyHex: hex.EncodeToString(fx.btcKey.Bytes()),
			TBtc:      fx.tBtc,
		}
		r := &RestrictedSwap{
			Party:         fx.sellerParty,
			BtcMedianTime: func() (int64, error) { return int64(fx.tSeq), nil },
			RfaPerVb:      2,
		}
		out, err := ResumeRestricted(r, legacy, nil)
		if err != nil || out.Pending() || out.Role != "seller" || out.Ended == "" {
			t.Fatalf("legacy pre-HashH seller should infer seller and end cleanly, got (%+v, %v)", out, err)
		}
	})

	t.Run("unfunded-ambiguous-and-idempotent-states", func(t *testing.T) {
		fx := newRestrictedSettleFixture(t, 1_700_000_000)
		r := &RestrictedSwap{
			Party:         fx.sellerParty,
			BtcMedianTime: func() (int64, error) { return int64(fx.tSeq), nil },
			RfaPerVb:      2,
		}
		sellerUnfunded := &RestrictedResult{Role: "seller", BtcKeyHex: hex.EncodeToString(fx.btcKey.Bytes())}
		out, err := ResumeRestricted(r, sellerUnfunded, nil)
		if err != nil || out.Pending() || out.Ended == "" {
			t.Fatalf("unfunded seller should end cleanly: (%+v, %v)", out, err)
		}

		// Seller with FundingStarted=true and nil Locked is an ambiguous crash state -> must NOT end.
		sellerAmbiguous := &RestrictedResult{Role: "seller", FundingStarted: true, BtcKeyHex: hex.EncodeToString(fx.btcKey.Bytes()), BtcLeg: fx.btcLeg}
		outAmb, err := ResumeRestricted(r, sellerAmbiguous, nil)
		if err == nil || !outAmb.Pending() || outAmb.Ended != "" {
			t.Fatalf("seller with FundingStarted and nil Locked must remain pending: (%+v, %v)", outAmb, err)
		}

		// Buyer who aborted before FundingStarted ends cleanly even with HashH set.
		buyerUnfunded := &RestrictedResult{Role: "buyer", HashH: hex.EncodeToString(fx.hash[:]), BtcKeyHex: hex.EncodeToString(fx.btcKey.Bytes())}
		out2, err := ResumeRestricted(r, buyerUnfunded, nil)
		if err != nil || out2.Pending() || out2.Ended == "" {
			t.Fatalf("unfunded buyer should end cleanly: (%+v, %v)", out2, err)
		}

		// Buyer with FundingStarted=true and nil BtcLeg is an ambiguous crash state -> must NOT end.
		buyerAmbiguous := &RestrictedResult{Role: "buyer", FundingStarted: true, HashH: hex.EncodeToString(fx.hash[:]), BtcKeyHex: hex.EncodeToString(fx.btcKey.Bytes())}
		outBuyAmb, err := ResumeRestricted(r, buyerAmbiguous, nil)
		if err == nil || !outBuyAmb.Pending() || outBuyAmb.Ended != "" {
			t.Fatalf("buyer with FundingStarted and nil BtcLeg must remain pending: (%+v, %v)", outBuyAmb, err)
		}

		// Re-running ResumeRestricted on already ended state is a no-op.
		out3, err := ResumeRestricted(r, out2, nil)
		if err != nil || out3.Ended != out2.Ended {
			t.Fatalf("second ResumeRestricted altered ended state: (%+v, %v)", out3, err)
		}
	})
}
