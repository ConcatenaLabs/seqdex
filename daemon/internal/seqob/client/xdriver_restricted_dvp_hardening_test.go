package client

import (
	"bytes"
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
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/txscript"
	"github.com/vulpemventures/go-elements/transaction"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

// dvpHardeningEnv simulates a Sequentia node (including optional txindex=0,
// blocks/tip for SpenderInfo, gettransaction, decodescript, getaddressinfo)
// and OpenAMP policy server for #138 taker-side defense and #141 persistence /
// ResumeRestrictedDvP tests.
type dvpHardeningEnv struct {
	mu sync.Mutex

	assetHex  string
	assetBHex string
	feeHex    string
	makerAID  string
	takerAID  string
	makerKey  *btcec.PrivateKey
	takerKey  *btcec.PrivateKey
	policyKey *btcec.PrivateKey
	makerEnc  []byte
	takerEnc  []byte

	txIndexDisabled bool
	walletName      string
	medianTime      int64
	tipHeight       int64
	anchorHeight    int64
	anchorStatus    string
	rates           map[string]int64
	chainUTXOs      map[string]*dvpUTXO
	walletUTXOs     map[string]*dvpUTXO
	ownScripts      map[string]bool // spkHex -> ismine
	locked          map[string]bool // outpoint -> persistent
	txs             map[string]*dvpTxState
	blocks          map[string]*dvpBlockState
	blockHashByH    map[int64]string
	blockTxs        map[string][]map[string]interface{}
	mempoolRaw      map[string]map[string]interface{}

	nextAddr        int
	signAllTouchIdx int // >=0 forces signrawtransactionwithwallet to also touch this input (defense-in-depth test)
	bestBlockErr    string
	blockCountErr   string
	walletKeys      map[string]*btcec.PrivateKey // spkHex -> privkey for real Elements signing
	broadcastCalls  []string
	broadcastTxMap  map[string]*transaction.Transaction
	policyBroadcast int
	abandonedCalls  []string
	broadcastErr    string
}

func newDvPHardeningEnv(t *testing.T) (*dvpHardeningEnv, *restricted.Party, *restricted.Party) {
	t.Helper()
	makerKey, _ := btcec.NewPrivateKey()
	takerKey, _ := btcec.NewPrivateKey()
	policyKey, _ := btcec.NewPrivateKey()
	makerEnc, err := covenant.EnclaveTree(restricted.XOnly(makerKey), restricted.XOnly(policyKey), nil)
	if err != nil {
		t.Fatal(err)
	}
	takerEnc, err := covenant.EnclaveTree(restricted.XOnly(takerKey), restricted.XOnly(policyKey), nil)
	if err != nil {
		t.Fatal(err)
	}
	e := &dvpHardeningEnv{
		assetHex:        strings.Repeat("aa", 32),
		assetBHex:       strings.Repeat("bb", 32),
		feeHex:          strings.Repeat("cc", 32),
		makerAID:        "maker-aid",
		takerAID:        "taker-aid",
		makerKey:        makerKey,
		takerKey:        takerKey,
		policyKey:       policyKey,
		makerEnc:        makerEnc.ScriptPubKey,
		takerEnc:        takerEnc.ScriptPubKey,
		medianTime:      time.Now().Unix(),
		tipHeight:       20,
		anchorHeight:    500,
		anchorStatus:    "ok",
		rates:           map[string]int64{strings.Repeat("cc", 32): 100_000_000},
		chainUTXOs:      map[string]*dvpUTXO{},
		walletUTXOs:     map[string]*dvpUTXO{},
		ownScripts:      map[string]bool{},
		locked:          map[string]bool{},
		txs:             map[string]*dvpTxState{},
		blocks:          map[string]*dvpBlockState{},
		blockHashByH:    map[int64]string{},
		blockTxs:        map[string][]map[string]interface{}{},
		mempoolRaw:      map[string]map[string]interface{}{},
		walletKeys:      map[string]*btcec.PrivateKey{},
		signAllTouchIdx: -1,
		broadcastTxMap:  map[string]*transaction.Transaction{},
	}

	policySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/assets/"+e.assetHex:
			px := restricted.XOnly(e.policyKey)
			_ = json.NewEncoder(w).Encode(restricted.Asset{ID: e.assetHex, Ticker: "RST", Precision: 8, PolicyPub: hex.EncodeToString(px[:])})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+e.makerAID+"/address":
			_ = json.NewEncoder(w).Encode(map[string]string{"script_pubkey": hex.EncodeToString(e.makerEnc)})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+e.takerAID+"/address":
			_ = json.NewEncoder(w).Encode(map[string]string{"script_pubkey": hex.EncodeToString(e.takerEnc)})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/eligibility":
			_ = json.NewEncoder(w).Encode(restricted.Eligibility{Eligible: true})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/check":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"ok": true})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cosign":
			var req restricted.CosignRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			u, err := restricted.ParseTx(req.Tx)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			e.mu.Lock()
			e.policyBroadcast++
			e.mu.Unlock()
			_ = json.NewEncoder(w).Encode(restricted.CosignResponse{Txid: u.Txid()})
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
				if code == 0 {
					code = -5
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id": req.ID, "error": map[string]interface{}{"code": code, "message": errMsg},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "result": res})
		}

		e.mu.Lock()
		defer e.mu.Unlock()

		switch req.Method {
		case "getblockcount":
			if e.blockCountErr != "" {
				reply(nil, -1, e.blockCountErr)
				return
			}
			reply(e.tipHeight, 0, "")
		case "getbestblockhash":
			if e.bestBlockErr != "" {
				reply(nil, -1, e.bestBlockErr)
				return
			}
			if bh, ok := e.blockHashByH[e.tipHeight]; ok {
				reply(bh, 0, "")
				return
			}
			reply(fmt.Sprintf("tip-%d", e.tipHeight), 0, "")
		case "getblockhash":
			var h int64
			_ = json.Unmarshal(req.Params[0], &h)
			if h == 0 {
				reply(strings.Repeat("01", 32), 0, "")
				return
			}
			if bh, ok := e.blockHashByH[h]; ok {
				reply(bh, 0, "")
				return
			}
			reply(fmt.Sprintf("blk-%d", h), 0, "")
		case "getblock":
			var bh string
			_ = json.Unmarshal(req.Params[0], &bh)
			txs := e.blockTxs[bh]
			if txs == nil {
				txs = []map[string]interface{}{}
			}
			reply(map[string]interface{}{"hash": bh, "tx": txs}, 0, "")
		case "getblockchaininfo":
			reply(map[string]interface{}{"mediantime": e.medianTime}, 0, "")
		case "getfeeexchangerates":
			cp := map[string]int64{}
			for k, v := range e.rates {
				cp[k] = v
			}
			reply(cp, 0, "")
		case "dumpassetlabels":
			reply(map[string]string{}, 0, "")
		case "getanchorstatus":
			reply(map[string]interface{}{
				"validateanchor": true,
				"tipheight":      e.tipHeight,
				"anchorheight":   e.anchorHeight,
				"anchorstatus":   e.anchorStatus,
			}, 0, "")
		case "scantxoutset":
			var desc []string
			_ = json.Unmarshal(req.Params[1], &desc)
			wantSPK := ""
			if len(desc) > 0 && strings.HasPrefix(desc[0], "raw(") {
				wantSPK = strings.TrimSuffix(strings.TrimPrefix(desc[0], "raw("), ")")
			}
			var out []map[string]interface{}
			for _, u := range e.chainUTXOs {
				if u.asset == e.assetHex && strings.EqualFold(u.spkHex, wantSPK) {
					out = append(out, map[string]interface{}{
						"txid":   u.txid,
						"vout":   u.vout,
						"asset":  u.asset,
						"amount": json.Number(fmt.Sprintf("%d.%08d", u.value/100_000_000, u.value%100_000_000)),
					})
				}
			}
			reply(map[string]interface{}{"success": true, "unspents": out}, 0, "")
		case "listunspent":
			minconf := int64(1)
			if len(req.Params) >= 1 {
				_ = json.Unmarshal(req.Params[0], &minconf)
			}
			var filterAsset string
			if len(req.Params) >= 5 {
				var opts map[string]string
				_ = json.Unmarshal(req.Params[4], &opts)
				filterAsset = strings.ToLower(opts["asset"])
			}
			out := []map[string]interface{}{}
			for k, u := range e.walletUTXOs {
				if _, locked := e.locked[k]; locked {
					continue
				}
				if u.hiddenByTx != "" {
					if tx := e.txs[u.hiddenByTx]; tx != nil && !tx.abandoned {
						continue
					}
				}
				if u.confirmations < minconf {
					continue
				}
				if filterAsset != "" && !strings.EqualFold(u.asset, filterAsset) {
					continue
				}
				out = append(out, map[string]interface{}{
					"txid":          u.txid,
					"vout":          u.vout,
					"asset":         u.asset,
					"amount":        json.Number(fmt.Sprintf("%d.%08d", u.value/100_000_000, u.value%100_000_000)),
					"scriptPubKey":  u.spkHex,
					"spendable":     u.spendable,
					"confirmations": u.confirmations,
				})
			}
			reply(out, 0, "")
		case "getwalletinfo":
			if e.walletName == "" {
				reply(nil, -32601, "Method not found")
				return
			}
			reply(map[string]interface{}{"walletname": e.walletName}, 0, "")
		case "listlockunspent":
			out := []map[string]interface{}{}
			for k := range e.locked {
				parts := strings.Split(k, ":")
				vout, _ := strconv.Atoi(parts[1])
				out = append(out, map[string]interface{}{"txid": parts[0], "vout": vout})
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
			persistent := false
			if len(req.Params) >= 3 {
				_ = json.Unmarshal(req.Params[2], &persistent)
			}
			if unlock {
				for _, op := range ops {
					k := restricted.OutpointKey(op.Txid, op.Vout)
					if e.chainUTXOs[k] == nil {
						reply(nil, -8, "Invalid parameter, expected unspent output")
						return
					}
					if _, isLocked := e.locked[k]; !isLocked {
						reply(nil, -8, "Invalid parameter, expected locked output")
						return
					}
				}
				for _, op := range ops {
					delete(e.locked, restricted.OutpointKey(op.Txid, op.Vout))
				}
			} else {
				// Match Sequentia Core wallet/rpc/coins.cpp:396 & CWallet::IsSpent:
				// reject lockunspent on any coin hidden/spent by an unconfirmed
				// non-abandoned wallet transaction until abandontransaction runs.
				for _, op := range ops {
					k := restricted.OutpointKey(op.Txid, op.Vout)
					if u := e.walletUTXOs[k]; u != nil && u.hiddenByTx != "" {
						if tx := e.txs[u.hiddenByTx]; tx != nil && !tx.abandoned {
							reply(nil, -8, "Invalid parameter, expected unspent output")
							return
						}
					}
				}
				for _, op := range ops {
					e.locked[restricted.OutpointKey(op.Txid, op.Vout)] = persistent
				}
			}
			reply(true, 0, "")
		case "getnewaddress":
			e.nextAddr++
			reply(fmt.Sprintf("addr_%d", e.nextAddr), 0, "")
		case "validateaddress":
			var addr string
			_ = json.Unmarshal(req.Params[0], &addr)
			idx, _ := strconv.Atoi(strings.TrimPrefix(addr, "addr_"))
			spk := make([]byte, 22)
			spk[0], spk[1] = 0x00, 0x14
			spk[21] = byte(idx + 40)
			reply(map[string]interface{}{"isvalid": true, "scriptPubKey": hex.EncodeToString(spk)}, 0, "")
		case "gettxout":
			var txid string
			var vout uint32
			_ = json.Unmarshal(req.Params[0], &txid)
			_ = json.Unmarshal(req.Params[1], &vout)
			u := e.chainUTXOs[restricted.OutpointKey(txid, vout)]
			if u == nil {
				reply(nil, 0, "")
				return
			}
			if u.asset == "BLINDED" {
				reply(map[string]interface{}{
					"confirmations":   u.confirmations,
					"assetcommitment": strings.Repeat("0a", 33),
					"valuecommitment": strings.Repeat("08", 33),
					"scriptPubKey":    map[string]interface{}{"hex": u.spkHex},
				}, 0, "")
				return
			}
			reply(map[string]interface{}{
				"confirmations": u.confirmations,
				"value":         json.Number(fmt.Sprintf("%d.%08d", u.value/100_000_000, u.value%100_000_000)),
				"asset":         u.asset,
				"scriptPubKey":  map[string]interface{}{"hex": u.spkHex},
			}, 0, "")
		case "decodescript":
			var spkHex string
			_ = json.Unmarshal(req.Params[0], &spkHex)
			// Simulate bare P2PK (starts with 21 ... ac) having no address.
			if strings.HasPrefix(strings.ToLower(spkHex), "21") && strings.HasSuffix(strings.ToLower(spkHex), "ac") {
				reply(map[string]interface{}{"type": "pubkey"}, 0, "")
				return
			}
			reply(map[string]interface{}{"address": "spk_" + strings.ToLower(spkHex)}, 0, "")
		case "getaddressinfo":
			var addr string
			_ = json.Unmarshal(req.Params[0], &addr)
			spkHex := strings.TrimPrefix(addr, "spk_")
			isMine := e.ownScripts[spkHex]
			if !isMine {
				for _, u := range e.walletUTXOs {
					if strings.EqualFold(u.spkHex, spkHex) {
						isMine = true
						break
					}
				}
			}
			reply(map[string]interface{}{"ismine": isMine, "iswatchonly": false}, 0, "")
		case "signrawtransactionwithwallet":
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			u, err := restricted.ParseTx(rawHex)
			if err != nil {
				reply(nil, -22, err.Error())
				return
			}
			u.Coins = make([]restricted.Coin, len(u.Tx.Inputs))
			for i, in := range u.Tx.Inputs {
				op := restricted.InputOutpoint(in)
				k := restricted.OutpointKey(op.Txid, op.Vout)
				if cu := e.chainUTXOs[k]; cu != nil {
					spk, _ := hex.DecodeString(cu.spkHex)
					a, _ := restricted.ReverseHex(cu.asset)
					u.Coins[i] = restricted.Coin{Txid: cu.txid, Vout: cu.vout, Asset: a, Value: cu.value, Script: spk}
				}
			}
			gen, _ := restricted.ReverseHex(strings.Repeat("01", 32))
			for i, in := range u.Tx.Inputs {
				op := restricted.InputOutpoint(in)
				k := restricted.OutpointKey(op.Txid, op.Vout)
				if wu, owned := e.walletUTXOs[k]; owned || i == e.signAllTouchIdx {
					if wu != nil {
						if key := e.walletKeys[strings.ToLower(wu.spkHex)]; key != nil {
							if w, werr := restricted.SignStandardWalletInput(u, i, key, gen, txscript.SigHashAll); werr == nil {
								u.Tx.Inputs[i].Witness = w
								continue
							}
						}
					}
					u.Tx.Inputs[i].Witness = [][]byte{append(bytes.Repeat([]byte{0xaa}, 64), 0x01), bytes.Repeat([]byte{0x02}, 33)}
				}
			}
			outHex, _ := u.Hex()
			reply(map[string]interface{}{"hex": outHex, "complete": true}, 0, "")
		case "sendrawtransaction":
			if e.broadcastErr != "" {
				reply(nil, -26, e.broadcastErr)
				return
			}
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			u, err := restricted.ParseTx(rawHex)
			if err != nil {
				reply(nil, -22, err.Error())
				return
			}
			txid := u.Txid()
			var vins []map[string]interface{}
			for _, in := range u.Tx.Inputs {
				op := restricted.InputOutpoint(in)
				k := restricted.OutpointKey(op.Txid, op.Vout)
				if e.chainUTXOs[k] == nil {
					reply(nil, -25, "bad-txns-inputs-missingorspent")
					return
				}
				vins = append(vins, map[string]interface{}{"txid": op.Txid, "vout": op.Vout})
			}
			for _, in := range u.Tx.Inputs {
				op := restricted.InputOutpoint(in)
				k := restricted.OutpointKey(op.Txid, op.Vout)
				delete(e.chainUTXOs, k)
				// Emulate Sequentia Core CWallet::AddToWallet clearing persistent
				// coin locks whenever a wallet tx spends them.
				delete(e.locked, k)
			}
			e.broadcastCalls = append(e.broadcastCalls, txid)
			e.broadcastTxMap[txid] = u.Tx
			e.txs[txid] = &dvpTxState{inMempool: true, inWallet: true}
			e.mempoolRaw[txid] = map[string]interface{}{"txid": txid, "vin": vins}
			reply(txid, 0, "")
		case "getrawmempool":
			out := []string{}
			for txid, st := range e.txs {
				if st.inMempool {
					out = append(out, txid)
				}
			}
			reply(out, 0, "")
		case "getmempoolentry":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if st := e.txs[txid]; st != nil && st.inMempool {
				reply(map[string]interface{}{"vsize": 300}, 0, "")
				return
			}
			reply(nil, -5, "Transaction not in mempool")
		case "getrawtransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			var blockHint string
			if len(req.Params) >= 3 {
				_ = json.Unmarshal(req.Params[2], &blockHint)
			}
			buildVins := func(id string) []map[string]interface{} {
				if tx, ok := e.broadcastTxMap[id]; ok {
					var vins []map[string]interface{}
					for _, in := range tx.Inputs {
						op := restricted.InputOutpoint(in)
						vins = append(vins, map[string]interface{}{"txid": op.Txid, "vout": op.Vout})
					}
					return vins
				}
				return nil
			}
			if st := e.txs[txid]; st != nil && st.inMempool {
				if raw, ok := e.mempoolRaw[txid]; ok {
					reply(raw, 0, "")
					return
				}
				reply(map[string]interface{}{"txid": txid, "vin": buildVins(txid)}, 0, "")
				return
			}
			if e.txIndexDisabled && blockHint == "" {
				reply(nil, -5, "No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries.")
				return
			}
			st := e.txs[txid]
			if st == nil || st.blockHash == "" {
				reply(nil, -5, "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.")
				return
			}
			if blockHint != "" && st.blockHash != blockHint {
				reply(nil, -5, "No such transaction found in the provided block")
				return
			}
			res := map[string]interface{}{"txid": txid, "blockhash": st.blockHash, "confirmations": st.confirmations}
			if vins := buildVins(txid); len(vins) > 0 {
				res["vin"] = vins
			}
			reply(res, 0, "")
		case "gettransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			st := e.txs[txid]
			if st == nil || !st.inWallet {
				reply(nil, -5, "Invalid or non-wallet transaction id")
				return
			}
			res := map[string]interface{}{"txid": txid, "confirmations": st.confirmations}
			if st.blockHash != "" {
				res["blockhash"] = st.blockHash
			}
			reply(res, 0, "")
		case "getblockheader":
			var bh string
			_ = json.Unmarshal(req.Params[0], &bh)
			blk := e.blocks[bh]
			if blk == nil {
				reply(nil, -5, "Block not found")
				return
			}
			hdr := map[string]interface{}{
				"hash":          bh,
				"height":        blk.height,
				"confirmations": blk.confirmations,
				"anchorheight":  blk.anchorHeight,
				"poscertified":  blk.certified,
			}
			if blk.posFinal != nil {
				hdr["posfinal"] = *blk.posFinal
				hdr["anchorstatus"] = "standing"
				hdr["chain_operational"] = true
				hdr["unresolvedconflict"] = false
			}
			reply(hdr, 0, "")
		case "abandontransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			e.abandonedCalls = append(e.abandonedCalls, txid)
			st := e.txs[txid]
			if st == nil || !st.inWallet {
				reply(nil, -5, "Invalid or non-wallet transaction id")
				return
			}
			if st.confirmations > 0 || st.inMempool {
				reply(nil, -5, "Transaction not eligible for abandonment")
				return
			}
			st.abandoned = true
			reply(nil, 0, "")
		default:
			reply(nil, -32601, "unexpected rpc "+req.Method)
		}
	}))
	t.Cleanup(rpcSrv.Close)

	u, _ := url.Parse(rpcSrv.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)
	node := &restricted.Node{Chain: xchain.NewChain(xchain.NewRPC(host, port, "u", "p"), "w")}
	pol := restricted.NewPolicy(policySrv.URL)
	makerParty := &restricted.Party{Node: node, Policy: pol, AID: e.makerAID, Key: makerKey, Asset: e.assetHex}
	takerParty := &restricted.Party{Node: node, Policy: pol, AID: e.takerAID, Key: takerKey, Asset: e.assetHex}
	return e, makerParty, takerParty
}

// #138: Taker refuses every hostile maker dvp_coins attack before signing.
func TestTakerRestrictedDvPHardening138(t *testing.T) {
	runHostileMaker := func(t *testing.T, e *dvpHardeningEnv, taker *restricted.Party, dvpCoins []restricted.Outpoint, dvpChange []byte, signMaker func(raw string) string) (string, error) {
		t.Helper()
		mk, _ := btcec.NewPrivateKey()
		tk, _ := btcec.NewPrivateKey()
		mc, _ := NewCrypter(mk, tk.PubKey())
		tc, _ := NewCrypter(tk, mk.PubKey())
		toMaker := make(chan []byte, 8)
		toTaker := make(chan []byte, 8)
		tSend := func(b []byte) error { toMaker <- b; return nil }
		tRecv := chanRecv(toTaker)
		mRecv := chanRecv(toMaker)
		mSend := func(b []byte) error { toTaker <- b; return nil }

		done := make(chan struct{})
		go func() {
			defer close(done)
			if _, err := recvXcType(mRecv, mc, XcDvpRequest, 2*time.Second); err != nil {
				return
			}
			_ = sendXc(&XcMsg{Type: XcDvpCoins, DvpCoins: dvpCoins, DvpChange: hex.EncodeToString(dvpChange)}, mc, mSend)
			m, err := recvXcType(mRecv, mc, XcDvpTx, 2*time.Second)
			if err != nil {
				return
			}
			raw := m.DvpTx
			// Strip taker's pre-signed witnesses just as RunMakerRestrictedDvP does
			// before attaching maker's own witnesses in XcDvpSigned.
			if parsed, perr := restricted.ParseTx(raw); perr == nil {
				for _, in := range parsed.Tx.Inputs {
					in.Witness = nil
				}
				raw, _ = parsed.Hex()
			}
			if signMaker != nil {
				raw = signMaker(raw)
			}
			_ = sendXc(&XcMsg{Type: XcDvpSigned, DvpTx: raw}, mc, mSend)
		}()

		d := &RestrictedDvP{
			Party:    taker,
			Crypter:  tc,
			Value:    100,
			Price:    20_000_000,
			AssetB:   e.assetBHex,
			FeeAsset: e.feeHex,
			RfaPerVb: 2,
			Timing:   XcTiming{Poll: 10 * time.Millisecond, TermsReqWait: 2 * time.Second},
		}
		txid, err := RunTakerRestrictedDvP(d, e.makerAID, false, nil, tSend, tRecv)
		<-done
		return txid, err
	}

	setupTakerBase := func(e *dvpHardeningEnv) (takerOwnTx, hiddenOwnTx, makerValidTx, makerUnconfTx, makerBlindTx string, makerPayKey *btcec.PrivateKey) {
		takerSellTx := strings.Repeat("a1", 32)
		takerFeeTx := strings.Repeat("a2", 32)
		takerOwnTx = strings.Repeat("a3", 32)
		hiddenOwnTx = strings.Repeat("a4", 32)
		makerValidTx = strings.Repeat("a5", 32)
		makerUnconfTx = strings.Repeat("a6", 32)
		makerBlindTx = strings.Repeat("a7", 32)

		feeKey, _ := btcec.NewPrivateKey()
		makerPayKey, _ = btcec.NewPrivateKey()
		feeSPK := hex.EncodeToString(append([]byte{0x00, 0x14}, btcutil.Hash160(feeKey.PubKey().SerializeCompressed())...))
		ownSPK := hex.EncodeToString(append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x22}, 20)...))
		hiddenSPK := hex.EncodeToString(append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x23}, 20)...))
		makerSPK := hex.EncodeToString(append([]byte{0x00, 0x14}, btcutil.Hash160(makerPayKey.PubKey().SerializeCompressed())...))
		e.walletKeys[feeSPK] = feeKey

		e.chainUTXOs[takerSellTx+":0"] = &dvpUTXO{txid: takerSellTx, vout: 0, asset: e.assetHex, value: 200, spkHex: hex.EncodeToString(e.takerEnc), confirmations: 6}
		feeU := &dvpUTXO{txid: takerFeeTx, vout: 0, asset: e.feeHex, value: 5_000_000, spkHex: feeSPK, confirmations: 6, spendable: true}
		e.chainUTXOs[takerFeeTx+":0"] = feeU
		e.walletUTXOs[takerFeeTx+":0"] = feeU

		// Taker's own wallet coin of AssetB (listed in wallet).
		ownU := &dvpUTXO{txid: takerOwnTx, vout: 1, asset: e.assetBHex, value: 50_000_000, spkHex: ownSPK, confirmations: 6, spendable: true}
		e.chainUTXOs[takerOwnTx+":1"] = ownU
		e.walletUTXOs[takerOwnTx+":1"] = ownU

		// Taker's own script coin NOT listed in walletUTXOs (simulates coin hidden behind evicted tx, caught by getaddressinfo ismine).
		e.chainUTXOs[hiddenOwnTx+":0"] = &dvpUTXO{txid: hiddenOwnTx, vout: 0, asset: e.assetBHex, value: 50_000_000, spkHex: hiddenSPK, confirmations: 6}
		e.ownScripts[hiddenSPK] = true

		// Maker's legitimate confirmed coin, unconfirmed coin, and blinded coin.
		e.chainUTXOs[makerValidTx+":0"] = &dvpUTXO{txid: makerValidTx, vout: 0, asset: e.assetBHex, value: 50_000_000, spkHex: makerSPK, confirmations: 3}
		e.chainUTXOs[makerUnconfTx+":0"] = &dvpUTXO{txid: makerUnconfTx, vout: 0, asset: e.assetBHex, value: 50_000_000, spkHex: makerSPK, confirmations: 0}
		e.chainUTXOs[makerBlindTx+":0"] = &dvpUTXO{txid: makerBlindTx, vout: 0, asset: "BLINDED", value: 50_000_000, spkHex: makerSPK, confirmations: 3}
		return
	}

	signMakerInput := func(e *dvpHardeningEnv, raw string, inIdx int, key *btcec.PrivateKey) string {
		u, _ := restricted.ParseTx(raw)
		u.Coins = make([]restricted.Coin, len(u.Tx.Inputs))
		for i, in := range u.Tx.Inputs {
			op := restricted.InputOutpoint(in)
			k := restricted.OutpointKey(op.Txid, op.Vout)
			if cu := e.chainUTXOs[k]; cu != nil {
				spk, _ := hex.DecodeString(cu.spkHex)
				a, _ := restricted.ReverseHex(cu.asset)
				u.Coins[i] = restricted.Coin{Txid: cu.txid, Vout: cu.vout, Asset: a, Value: cu.value, Script: spk}
			}
		}
		gen, _ := restricted.ReverseHex(strings.Repeat("01", 32))
		w, err := restricted.SignStandardWalletInput(u, inIdx, key, gen, txscript.SigHashAll)
		if err != nil {
			t.Fatalf("signMakerInput: %v", err)
		}
		u.Tx.Inputs[inIdx].Witness = w
		h, _ := u.Hex()
		return h
	}

	makerChange := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x88}, 20)...)

	t.Run("refuses_taker_wallet_coin_lowercase_and_uppercase", func(t *testing.T) {
		for _, upper := range []bool{false, true} {
			e, _, taker := newDvPHardeningEnv(t)
			ownTx, _, _, _, _, _ := setupTakerBase(e)
			txid := ownTx
			if upper {
				txid = strings.ToUpper(ownTx)
			}
			_, err := runHostileMaker(t, e, taker, []restricted.Outpoint{{Txid: txid, Vout: 1}}, makerChange, nil)
			if err == nil || !strings.Contains(err.Error(), "a coin of ours") {
				t.Fatalf("upper=%v: want refusal naming 'a coin of ours', got %v", upper, err)
			}
			if e.policyBroadcast != 0 {
				t.Fatalf("upper=%v: policy broadcast must not run", upper)
			}
		}
	})

	t.Run("refuses_hidden_wallet_coin_detected_via_getaddressinfo_ismine", func(t *testing.T) {
		e, _, taker := newDvPHardeningEnv(t)
		_, hiddenTx, _, _, _, _ := setupTakerBase(e)
		_, err := runHostileMaker(t, e, taker, []restricted.Outpoint{{Txid: hiddenTx, Vout: 0}}, makerChange, nil)
		if err == nil || !strings.Contains(err.Error(), "a coin of ours") {
			t.Fatalf("want refusal via getaddressinfo ismine, got %v", err)
		}
	})

	t.Run("refuses_taker_enclave_coin", func(t *testing.T) {
		e, _, taker := newDvPHardeningEnv(t)
		setupTakerBase(e)
		_, err := runHostileMaker(t, e, taker, []restricted.Outpoint{{Txid: strings.Repeat("a1", 32), Vout: 0}}, makerChange, nil)
		if err == nil || !strings.Contains(err.Error(), "a coin of ours") {
			t.Fatalf("want enclave coin refusal, got %v", err)
		}
	})

	t.Run("refuses_duplicate_outpoints", func(t *testing.T) {
		e, _, taker := newDvPHardeningEnv(t)
		_, _, validTx, _, _, _ := setupTakerBase(e)
		_, err := runHostileMaker(t, e, taker, []restricted.Outpoint{{Txid: validTx, Vout: 0}, {Txid: strings.ToUpper(validTx), Vout: 0}}, makerChange, nil)
		if err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Fatalf("want duplicate coin refusal, got %v", err)
		}
	})

	t.Run("refuses_unconfirmed_and_blinded_coins", func(t *testing.T) {
		e, _, taker := newDvPHardeningEnv(t)
		_, _, _, unconfTx, blindTx, _ := setupTakerBase(e)
		if _, err := runHostileMaker(t, e, taker, []restricted.Outpoint{{Txid: unconfTx, Vout: 0}}, makerChange, nil); err == nil || !strings.Contains(err.Error(), "unconfirmed") {
			t.Fatalf("want unconfirmed refusal, got %v", err)
		}
		if _, err := runHostileMaker(t, e, taker, []restricted.Outpoint{{Txid: blindTx, Vout: 0}}, makerChange, nil); err == nil || !strings.Contains(err.Error(), "not explicit") {
			t.Fatalf("want blinded refusal, got %v", err)
		}
	})

	t.Run("refuses_unsigned_maker_response_and_defense_in_depth_SignOffered", func(t *testing.T) {
		e, _, taker := newDvPHardeningEnv(t)
		_, _, validTx, _, _, _ := setupTakerBase(e)
		// Hostile maker returns unsigned tx in XcDvpSigned.
		if _, err := runHostileMaker(t, e, taker, []restricted.Outpoint{{Txid: validTx, Vout: 0}}, makerChange, func(raw string) string {
			return raw // leaves maker input unsigned
		}); err == nil || !strings.Contains(err.Error(), "did not sign") {
			t.Fatalf("want unsigned maker refusal, got %v", err)
		}

		// Defense-in-depth: wallet unexpectedly signs non-offered input 1 (maker's coin) before XcDvpTx.
		e2, _, taker2 := newDvPHardeningEnv(t)
		_, _, validTx2, _, _, makerKey2 := setupTakerBase(e2)
		e2.signAllTouchIdx = 1
		_, err := runHostileMaker(t, e2, taker2, []restricted.Outpoint{{Txid: validTx2, Vout: 0}}, makerChange, func(raw string) string {
			return signMakerInput(e2, raw, 1, makerKey2)
		})
		if err == nil || !strings.Contains(err.Error(), "a coin of ours not offered") {
			t.Fatalf("want SignOffered defense-in-depth refusal, got %v", err)
		}
		if e2.policyBroadcast != 0 {
			t.Fatalf("policy broadcast must not run when SignOffered refuses")
		}
	})

	t.Run("honest_taker_sell_succeeds", func(t *testing.T) {
		e, _, taker := newDvPHardeningEnv(t)
		_, _, validTx, _, _, makerKey := setupTakerBase(e)
		txid, err := runHostileMaker(t, e, taker, []restricted.Outpoint{{Txid: validTx, Vout: 0}}, makerChange, func(raw string) string {
			return signMakerInput(e, raw, 1, makerKey)
		})
		if err != nil || txid == "" || e.policyBroadcast != 1 {
			t.Fatalf("honest taker sell failed: txid=%q err=%v broadcasts=%d", txid, err, e.policyBroadcast)
		}
	})

	t.Run("refuses_forged_maker_signature_and_taproot_script_path_covenant_witness_and_addressless_p2pk_script", func(t *testing.T) {
		// Forged dummy signature on P2TR payment coin must fail cryptographic verification.
		e0, _, taker0 := newDvPHardeningEnv(t)
		setupTakerBase(e0)
		a, _ := restricted.ReverseHex(e0.assetHex)
		b, _ := restricted.ReverseHex(e0.assetBHex)
		covTree, err := covenant.DefaultOrder(b, a, 1, 10, 10, make([]byte, 32), 1_800_000_000, [32]byte{9}).Derive()
		if err != nil {
			t.Fatal(err)
		}
		covTx := strings.Repeat("b7", 32)
		e0.chainUTXOs[covTx+":0"] = &dvpUTXO{txid: covTx, vout: 0, asset: e0.assetBHex, value: 50_000_000, spkHex: hex.EncodeToString(covTree.ScriptPubKey), confirmations: 3}
		_, err = runHostileMaker(t, e0, taker0, []restricted.Outpoint{{Txid: covTx, Vout: 0}}, makerChange, func(raw string) string {
			u, _ := restricted.ParseTx(raw)
			u.Tx.Inputs[1].Witness = [][]byte{bytes.Repeat([]byte{0x11}, 64)}
			h, _ := u.Hex()
			return h
		})
		if err == nil || !strings.Contains(err.Error(), "verification failed") {
			t.Fatalf("want cryptographic Schnorr verification refusal on forged covenant witness, got %v", err)
		}

		// Taproot script-path witness on a P2TR payment coin must be refused (excludes all covenants).
		e, _, taker := newDvPHardeningEnv(t)
		setupTakerBase(e)
		p2trTx := strings.Repeat("b8", 32)
		p2trSPK := hex.EncodeToString(append([]byte{0x51, 0x20}, bytes.Repeat([]byte{0x44}, 32)...))
		e.chainUTXOs[p2trTx+":0"] = &dvpUTXO{txid: p2trTx, vout: 0, asset: e.assetBHex, value: 50_000_000, spkHex: p2trSPK, confirmations: 3}
		_, err = runHostileMaker(t, e, taker, []restricted.Outpoint{{Txid: p2trTx, Vout: 0}}, makerChange, func(raw string) string {
			u, _ := restricted.ParseTx(raw)
			// 2-item script-path covenant witness instead of 1-item key-path Schnorr sig.
			u.Tx.Inputs[1].Witness = [][]byte{[]byte{0x51}, append([]byte{0xc0}, bytes.Repeat([]byte{0x01}, 32)...)}
			h, _ := u.Hex()
			return h
		})
		if err == nil || !strings.Contains(err.Error(), "key-path witness") {
			t.Fatalf("want key-path witness refusal for script-path covenant, got %v", err)
		}

		// Addressless bare P2PK script refused before signing.
		e2, _, taker2 := newDvPHardeningEnv(t)
		setupTakerBase(e2)
		p2pkTx := strings.Repeat("b9", 32)
		p2pkSPK := "21" + strings.Repeat("02", 33) + "ac"
		e2.chainUTXOs[p2pkTx+":0"] = &dvpUTXO{txid: p2pkTx, vout: 0, asset: e2.assetBHex, value: 50_000_000, spkHex: p2pkSPK, confirmations: 3}
		_, err2 := runHostileMaker(t, e2, taker2, []restricted.Outpoint{{Txid: p2pkTx, Vout: 0}}, makerChange, nil)
		if err2 == nil || !strings.Contains(err2.Error(), "addressless") {
			t.Fatalf("want addressless script refusal, got %v", err2)
		}
	})

	t.Run("makerSells_direction_refuses_taker_enclave_and_wallet_coins", func(t *testing.T) {
		e, _, taker := newDvPHardeningEnv(t)
		ownTx, _, _, _, _, _ := setupTakerBase(e)
		mk, _ := btcec.NewPrivateKey()
		tk, _ := btcec.NewPrivateKey()
		mc, _ := NewCrypter(mk, tk.PubKey())
		tc, _ := NewCrypter(tk, mk.PubKey())
		toMaker := make(chan []byte, 4)
		toTaker := make(chan []byte, 4)
		go func() {
			if _, err := recvXcType(chanRecv(toMaker), mc, XcDvpRequest, 2*time.Second); err != nil {
				return
			}
			_ = sendXc(&XcMsg{Type: XcDvpCoins, DvpCoins: []restricted.Outpoint{{Txid: strings.ToUpper(ownTx), Vout: 1}}}, mc, func(b []byte) error { toTaker <- b; return nil })
		}()
		d := &RestrictedDvP{Party: taker, Crypter: tc, Value: 100, Price: 20_000_000, AssetB: e.assetBHex, FeeAsset: e.feeHex, RfaPerVb: 2, Timing: XcTiming{Poll: 10 * time.Millisecond, TermsReqWait: 2 * time.Second}}
		_, err := RunTakerRestrictedDvP(d, e.makerAID, true, makerChange, func(b []byte) error { toMaker <- b; return nil }, chanRecv(toTaker))
		if err == nil || !strings.Contains(err.Error(), "a coin of ours") {
			t.Fatalf("makerSells=true: want refusal of taker wallet coin, got %v", err)
		}
	})
}

// #141: Maker persists DvP state BEFORE sending XcDvpSigned, keeps paying coins
// locked while pending, and unlocks multi-coin payments cleanly once final.
func TestMakerRestrictedDvPPersistBeforeSend(t *testing.T) {
	setupHandshake := func(t *testing.T, e *dvpHardeningEnv, maker *restricted.Party, onUpdateErr func(*RestrictedDvPState) error, wait time.Duration) (txid string, err error, gotSigned bool) {
		t.Helper()
		pay1 := strings.Repeat("51", 32)
		pay2 := strings.Repeat("52", 32)
		takerSell := strings.Repeat("53", 32)
		takerFee := strings.Repeat("54", 32)
		makerFee := strings.Repeat("55", 32)
		paySPK := hex.EncodeToString(append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x51}, 20)...))
		feeSPK := hex.EncodeToString(append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x52}, 20)...))
		takerRecv := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x77}, 20)...)
		takerFeeKey, _ := btcec.NewPrivateKey()
		takerFeeSPK := append([]byte{0x00, 0x14}, btcutil.Hash160(takerFeeKey.PubKey().SerializeCompressed())...)

		// Two paying coins needed to cover Price=20_000_000 (12M + 12M).
		u1 := &dvpUTXO{txid: pay1, vout: 0, asset: e.assetBHex, value: 12_000_000, spkHex: paySPK, confirmations: 6, spendable: true}
		u2 := &dvpUTXO{txid: pay2, vout: 0, asset: e.assetBHex, value: 12_000_000, spkHex: paySPK, confirmations: 6, spendable: true}
		mf := &dvpUTXO{txid: makerFee, vout: 0, asset: e.feeHex, value: 5_000_000, spkHex: feeSPK, confirmations: 6, spendable: true}
		e.chainUTXOs[pay1+":0"], e.walletUTXOs[pay1+":0"] = u1, u1
		e.chainUTXOs[pay2+":0"], e.walletUTXOs[pay2+":0"] = u2, u2
		e.chainUTXOs[makerFee+":0"], e.walletUTXOs[makerFee+":0"] = mf, mf
		e.chainUTXOs[takerSell+":0"] = &dvpUTXO{txid: takerSell, vout: 0, asset: e.assetHex, value: 100, spkHex: hex.EncodeToString(e.takerEnc), confirmations: 6}
		e.chainUTXOs[takerFee+":0"] = &dvpUTXO{txid: takerFee, vout: 0, asset: e.feeHex, value: 1_000_000, spkHex: hex.EncodeToString(takerFeeSPK), confirmations: 6}

		mk, _ := btcec.NewPrivateKey()
		tk, _ := btcec.NewPrivateKey()
		mc, _ := NewCrypter(mk, tk.PubKey())
		tc, _ := NewCrypter(tk, mk.PubKey())
		toMaker := make(chan []byte, 8)
		toTaker := make(chan []byte, 8)
		tSend := func(b []byte) error { toMaker <- b; return nil }
		tRecv := chanRecv(toTaker)
		mSend := func(b []byte) error { toTaker <- b; return nil }

		d := &RestrictedDvP{
			Party:          maker,
			Crypter:        mc,
			Value:          100,
			Price:          20_000_000,
			AssetB:         e.assetBHex,
			FeeAsset:       e.feeHex,
			RfaPerVb:       2,
			Wait:           wait,
			FinalityWait:   wait,
			MinAnchorDepth: 2,
			SessionID:      "sid-persist-test",
			Timing:         XcTiming{Poll: 10 * time.Millisecond, TermsReqWait: 2 * time.Second},
			OnUpdateErr:    onUpdateErr,
		}
		type res struct {
			txid string
			err  error
		}
		done := make(chan res, 1)
		go func() {
			id, err := RunMakerRestrictedDvP(d, false, nil, toMaker, mSend)
			done <- res{id, err}
		}()

		_ = sendXc(&XcMsg{Type: XcDvpRequest, TakerAID: e.takerAID, SeqAmount: 100}, tc, tSend)
		cm, err := recvXcType(tRecv, tc, XcDvpCoins, 2*time.Second)
		if err != nil {
			t.Fatalf("recv dvp_coins: %v", err)
		}
		mChange, _ := hex.DecodeString(cm.DvpChange)
		a, _ := restricted.ReverseHex(e.assetHex)
		b, _ := restricted.ReverseHex(e.assetBHex)
		fa, _ := restricted.ReverseHex(e.feeHex)
		paySPKB, _ := hex.DecodeString(paySPK)
		u, err := restricted.BuildDvP(restricted.DvP{
			Asset: a, Value: 100, AssetB: b, Price: 20_000_000,
			SellerEnclave: e.takerEnc, BuyerEnclave: e.makerEnc, SellerRecv: takerRecv,
			SellerCoins: []restricted.Coin{{Txid: takerSell, Vout: 0, Asset: a, Value: 100, Script: e.takerEnc}},
			BuyerCoins: []restricted.Coin{
				{Txid: pay1, Vout: 0, Asset: b, Value: 12_000_000, Script: paySPKB},
				{Txid: pay2, Vout: 0, Asset: b, Value: 12_000_000, Script: paySPKB},
			},
			BuyerChange: mChange,
			FeeCoins:    []restricted.Coin{{Txid: takerFee, Vout: 0, Asset: fa, Value: 1_000_000, Script: takerFeeSPK}},
			FeeAsset:    fa, Fee: 3000, FeeChange: takerFeeSPK,
		})
		if err != nil {
			t.Fatal(err)
		}
		gen, err := maker.Node.Genesis()
		if err != nil {
			t.Fatal(err)
		}
		for i, c := range u.Coins {
			if bytes.Equal(c.Script, takerFeeSPK) {
				w, werr := restricted.SignStandardWalletInput(u, i, takerFeeKey, gen, txscript.SigHashAll)
				if werr != nil {
					t.Fatal(werr)
				}
				u.Tx.Inputs[i].Witness = w
			}
		}
		raw, _ := u.Hex()
		_ = sendXc(&XcMsg{Type: XcDvpTx, DvpTx: raw}, tc, tSend)
		if sm, rerr := recvXcType(tRecv, tc, XcDvpSigned, 200*time.Millisecond); rerr == nil && sm.DvpTx != "" {
			gotSigned = true
		}
		r := <-done
		return r.txid, r.err, gotSigned
	}

	t.Run("persist_failure_prevents_sending_signature_and_unlocks_coins", func(t *testing.T) {
		e, maker, _ := newDvPHardeningEnv(t)
		_, err, gotSigned := setupHandshake(t, e, maker, func(*RestrictedDvPState) error {
			return errors.New("disk full")
		}, 100*time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "disk full") {
			t.Fatalf("expected persist error, got %v", err)
		}
		if gotSigned {
			t.Fatal("maker sent XcDvpSigned even though state persistence failed")
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		if len(e.locked) != 0 {
			t.Fatalf("paying coins stayed locked after pre-send persist failure: %v", e.locked)
		}
	})

	t.Run("persisted_pending_keeps_paying_coins_locked_until_resume", func(t *testing.T) {
		e, maker, _ := newDvPHardeningEnv(t)
		e.broadcastErr = "mempool full" // respend fails -> ErrDvPPending
		var snapshots []*RestrictedDvPState
		_, err, gotSigned := setupHandshake(t, e, maker, func(st *RestrictedDvPState) error {
			cp := *st
			snapshots = append(snapshots, &cp)
			return nil
		}, 60*time.Millisecond)
		if !gotSigned {
			t.Fatal("expected XcDvpSigned to be sent after persistence succeeded")
		}
		if !errors.Is(err, ErrDvPPending) {
			t.Fatalf("expected ErrDvPPending, got %v", err)
		}
		if len(snapshots) == 0 || snapshots[0].Txid == "" || len(snapshots[0].PayingCoins) != 2 {
			t.Fatalf("expected pre-send persisted state with 2 paying coins, got %+v", snapshots)
		}
		e.mu.Lock()
		lockedCount := len(e.locked)
		allPersistent := true
		for _, persistent := range e.locked {
			if !persistent {
				allPersistent = false
			}
		}
		e.mu.Unlock()
		if lockedCount != 2 || !allPersistent {
			t.Fatalf("persisted ErrDvPPending must keep both paying coins persistently locked for -resume, got locked=%d persistent=%v", lockedCount, allPersistent)
		}
	})

	t.Run("live_payer_on_txindex0_detects_absent_trade_and_respends_before_broadcast_persisted", func(t *testing.T) {
		e, maker, _ := newDvPHardeningEnv(t)
		e.txIndexDisabled = true
		var persistedRespendBeforeBroadcast bool
		var lastSnap *RestrictedDvPState
		_, err, gotSigned := setupHandshake(t, e, maker, func(st *RestrictedDvPState) error {
			cp := *st
			lastSnap = &cp
			if st.RespendTxid != "" && len(st.RespendInputs) >= 2 {
				e.mu.Lock()
				bc := len(e.broadcastCalls)
				e.mu.Unlock()
				if bc == 0 {
					persistedRespendBeforeBroadcast = true
				}
			}
			return nil
		}, 40*time.Millisecond)
		if !gotSigned {
			t.Fatal("expected XcDvpSigned sent")
		}
		if !errors.Is(err, ErrDvPPending) {
			t.Fatalf("expected ErrDvPPending while respend awaits finality, got %v", err)
		}
		if !persistedRespendBeforeBroadcast {
			t.Fatalf("expected RespendTxid + all RespendInputs persisted BEFORE sendrawtransaction; lastSnap=%+v", lastSnap)
		}
		e.mu.Lock()
		bc := len(e.broadcastCalls)
		e.mu.Unlock()
		if bc != 1 {
			t.Fatalf("expected live payer on txindex=0 to broadcast 1 respend, got %d", bc)
		}
	})
}

// #141: ResumeRestrictedDvP covers txindex=1 and txindex=0, wait deadline,
// respend burial finality, multi-coin unlock, evicted respend retry, external
// conflict finality, and seller resume.
func TestResumeRestrictedDvPMatrix(t *testing.T) {
	makeState := func(e *dvpHardeningEnv, txid string, waitDeadline int64) (*RestrictedDvPState, string, string) {
		pay1 := strings.Repeat("61", 32)
		pay2 := strings.Repeat("62", 32)
		feeTx := strings.Repeat("63", 32)
		paySPK := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x61}, 20)...)
		feeSPK := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x62}, 20)...)
		bAsset, _ := restricted.ReverseHex(e.assetBHex)

		u1 := &dvpUTXO{txid: pay1, vout: 0, asset: e.assetBHex, value: 12_000_000, spkHex: hex.EncodeToString(paySPK), confirmations: 6, spendable: true}
		u2 := &dvpUTXO{txid: pay2, vout: 0, asset: e.assetBHex, value: 12_000_000, spkHex: hex.EncodeToString(paySPK), confirmations: 6, spendable: true}
		mf := &dvpUTXO{txid: feeTx, vout: 0, asset: e.feeHex, value: 5_000_000, spkHex: hex.EncodeToString(feeSPK), confirmations: 6, spendable: true}
		e.chainUTXOs[pay1+":0"], e.walletUTXOs[pay1+":0"] = u1, u1
		e.chainUTXOs[pay2+":0"], e.walletUTXOs[pay2+":0"] = u2, u2
		e.chainUTXOs[feeTx+":0"], e.walletUTXOs[feeTx+":0"] = mf, mf
		e.locked[pay1+":0"] = true
		e.locked[pay2+":0"] = true

		st := &RestrictedDvPState{
			SessionID:      "sid-1",
			Role:           "buyer",
			Asset:          e.assetHex,
			AssetB:         e.assetBHex,
			Value:          100,
			Price:          20_000_000,
			FeeAsset:       e.feeHex,
			RfaPerVb:       2,
			MinAnchorDepth: 2,
			Txid:           txid,
			Inputs:         []restricted.Outpoint{{Txid: pay1, Vout: 0}, {Txid: pay2, Vout: 0}},
			PayingCoins: []restricted.Coin{
				{Txid: pay1, Vout: 0, Asset: bAsset, Value: 12_000_000, Script: paySPK},
				{Txid: pay2, Vout: 0, Asset: bAsset, Value: 12_000_000, Script: paySPK},
			},
			SignedAtUnix: e.medianTime - 600,
			WaitDeadline: waitDeadline,
		}
		return st, pay1, pay2
	}

	t.Run("buyer_lifecycle_wait_respend_evict_retry_final_unlock_txindex0", func(t *testing.T) {
		for _, noTxIndex := range []bool{false, true} {
			name := "txindex=1"
			if noTxIndex {
				name = "txindex=0"
			}
			t.Run(name, func(t *testing.T) {
				e, maker, _ := newDvPHardeningEnv(t)
				e.txIndexDisabled = noTxIndex
				tradeTxid := strings.Repeat("aa", 32)
				st, pay1, pay2 := makeState(e, tradeTxid, e.medianTime+300)
				d := &RestrictedDvP{Party: maker, FeeAsset: e.feeHex, RfaPerVb: 2, MinAnchorDepth: 2}

				// 1. Before WaitDeadline: stays pending, no respend broadcast.
				if _, err := ResumeRestrictedDvP(d, st); !errors.Is(err, ErrDvPPending) {
					t.Fatalf("before deadline want ErrDvPPending, got %v", err)
				}
				if len(e.broadcastCalls) != 0 || len(e.locked) != 2 {
					t.Fatalf("before deadline must not respend or unlock: broadcasts=%d locked=%v", len(e.broadcastCalls), e.locked)
				}

				// 2. Trade in mempool past deadline: wallet learns about the
				// trade, drops persistent coin locks, and considers the paying
				// coins spent by the unconfirmed wallet tx; still stays pending!
				e.medianTime = st.WaitDeadline + 60
				e.txs[tradeTxid] = &dvpTxState{inMempool: true, inWallet: true}
				delete(e.locked, pay1+":0")
				delete(e.locked, pay2+":0")
				e.walletUTXOs[pay1+":0"].hiddenByTx = tradeTxid
				e.walletUTXOs[pay2+":0"].hiddenByTx = tradeTxid
				if _, err := ResumeRestrictedDvP(d, st); !errors.Is(err, ErrDvPPending) {
					t.Fatalf("mempool trade want ErrDvPPending, got %v", err)
				}
				if len(e.broadcastCalls) != 0 {
					t.Fatalf("mempool trade must not trigger respend")
				}

				// 3. Trade evicted from mempool past deadline: MUST abandon the
				// wallet tx BEFORE re-locking paying coins (Sequentia Core rejects
				// lockunspent while CWallet::IsSpent sees the un-abandoned tx),
				// then broadcasts respend and stays pending!
				e.txs[tradeTxid].inMempool = false
				if _, err := ResumeRestrictedDvP(d, st); !errors.Is(err, ErrDvPPending) {
					t.Fatalf("after respend broadcast want ErrDvPPending until final, got %v", err)
				}
				if len(e.broadcastCalls) != 1 || st.RespendTxid == "" || !st.Pending() {
					t.Fatalf("expected 1 respend broadcast & pending state: broadcasts=%d st=%+v", len(e.broadcastCalls), st)
				}
				rt1 := st.RespendTxid
				if len(e.abandonedCalls) == 0 {
					t.Fatal("expected trade to be abandoned before respend")
				}
				if !e.locked[pay2+":0"] {
					t.Fatal("second paying coin must stay locked until respend is final")
				}

				// 4. While respend is in mempool: stays pending, does NOT double-respend!
				if _, err := ResumeRestrictedDvP(d, st); !errors.Is(err, ErrDvPPending) {
					t.Fatalf("respend in mempool want ErrDvPPending, got %v", err)
				}
				if len(e.broadcastCalls) != 1 {
					t.Fatalf("must not double-respend while in mempool, got %d", len(e.broadcastCalls))
				}

				// 5. Respend confirmed in 1 uncertified block: stays pending!
				e.txs[rt1].inMempool = false
				e.txs[rt1].blockHash = "blk-21"
				e.txs[rt1].confirmations = 1
				e.tipHeight = 21
				e.blockHashByH[21] = "blk-21"
				e.blocks["blk-21"] = &dvpBlockState{height: 21, confirmations: 1, anchorHeight: 500, certified: false}
				e.blockTxs["blk-21"] = []map[string]interface{}{{"txid": rt1, "vin": []map[string]interface{}{{"txid": pay1, "vout": 0}}}}
				if _, err := ResumeRestrictedDvP(d, st); !errors.Is(err, ErrDvPPending) {
					t.Fatalf("uncertified respend want ErrDvPPending, got %v", err)
				}
				if !st.Pending() || !e.locked[pay2+":0"] {
					t.Fatalf("uncertified respend must stay pending and keep locks: st=%+v locked=%v", st, e.locked)
				}

				// 6. Respend certified + buried to MinAnchorDepth=2: marks Ended AND unlocks pay2!
				e.txs[rt1].confirmations = 3
				e.blocks["blk-21"].confirmations = 3
				e.blocks["blk-21"].certified = true
				e.anchorHeight = 502
				out, err := ResumeRestrictedDvP(d, st)
				if err != nil || out.Pending() || out.Settled || !strings.Contains(out.Ended, rt1) {
					t.Fatalf("final respend want Ended(%s), got (%+v, %v)", rt1, out, err)
				}
				if e.locked[pay2+":0"] {
					t.Fatalf("second paying coin %s:0 leaked lock after final respend!", pay2)
				}
			})
		}
	})

	t.Run("trade_final_on_txindex0_via_spender_scan_marks_settled", func(t *testing.T) {
		e, maker, _ := newDvPHardeningEnv(t)
		e.txIndexDisabled = true
		tradeTxid := strings.Repeat("ab", 32)
		st, pay1, pay2 := makeState(e, tradeTxid, e.medianTime-60)
		// Wallet does NOT know tradeTxid (simulates txindex=0 + non-wallet lookup),
		// but pay1 was spent by tradeTxid in certified buried blk-20.
		delete(e.chainUTXOs, pay1+":0")
		delete(e.chainUTXOs, pay2+":0")
		e.tipHeight = 22
		e.blockHashByH[20] = "blk-20"
		e.blockHashByH[21] = "blk-21"
		e.blockHashByH[22] = "blk-22"
		e.blocks["blk-20"] = &dvpBlockState{height: 20, confirmations: 3, anchorHeight: 500, certified: true}
		e.blockTxs["blk-20"] = []map[string]interface{}{{"txid": tradeTxid, "vin": []map[string]interface{}{{"txid": pay1, "vout": 0}}}}
		e.anchorHeight = 502

		d := &RestrictedDvP{Party: maker, FeeAsset: e.feeHex, RfaPerVb: 2, MinAnchorDepth: 2}
		out, err := ResumeRestrictedDvP(d, st)
		if err != nil || !out.Settled || out.Pending() {
			t.Fatalf("expected Settled on txindex=0 via spender scan, got (%+v, %v)", out, err)
		}
	})

	t.Run("evicted_respend_is_abandoned_freeing_fee_coins_and_retried", func(t *testing.T) {
		e, maker, _ := newDvPHardeningEnv(t)
		tradeTxid := strings.Repeat("ac", 32)
		oldRt := strings.Repeat("de", 32)
		st, _, _ := makeState(e, tradeTxid, e.medianTime-60)
		st.RespendTxid = oldRt
		// Wallet still remembers the evicted respend, hiding its fee coin until abandoned!
		e.txs[oldRt] = &dvpTxState{inMempool: false, inWallet: true, confirmations: 0}
		e.walletUTXOs[strings.Repeat("63", 32)+":0"].hiddenByTx = oldRt
		d := &RestrictedDvP{Party: maker, FeeAsset: e.feeHex, RfaPerVb: 2, MinAnchorDepth: 2}
		if _, err := ResumeRestrictedDvP(d, st); !errors.Is(err, ErrDvPPending) {
			t.Fatalf("want ErrDvPPending after fresh respend, got %v", err)
		}
		if !e.txs[oldRt].abandoned {
			t.Fatal("evicted respend must be abandoned in wallet before retrying")
		}
		if len(e.broadcastCalls) != 1 || st.RespendTxid == oldRt || st.RespendTxid == "" {
			t.Fatalf("expected evicted respend cleared and replaced, got broadcasts=%d st=%+v", len(e.broadcastCalls), st)
		}
	})

	t.Run("unconfirmed_taker_conflict_past_deadline_does_not_block_buyer_respend", func(t *testing.T) {
		e, maker, _ := newDvPHardeningEnv(t)
		tradeTxid := strings.Repeat("b1", 32)
		takerFeeTx := strings.Repeat("b2", 32)
		takerConflict := strings.Repeat("b3", 32)
		st, pay1, pay2 := makeState(e, tradeTxid, e.medianTime-60)
		// Taker's fee input is spent by a low-fee mempool conflict, while maker's
		// paying coins remain unspent past WaitDeadline.
		st.Inputs = append(st.Inputs, restricted.Outpoint{Txid: takerFeeTx, Vout: 0})
		e.txs[takerConflict] = &dvpTxState{inMempool: true}
		e.mempoolRaw[takerConflict] = map[string]interface{}{
			"txid": takerConflict,
			"vin":  []map[string]interface{}{{"txid": takerFeeTx, "vout": 0}},
		}
		// Also verify persistent lock restoration if wallet erased locks!
		delete(e.locked, pay1+":0")
		delete(e.locked, pay2+":0")

		d := &RestrictedDvP{Party: maker, FeeAsset: e.feeHex, RfaPerVb: 2, MinAnchorDepth: 2}
		if _, err := ResumeRestrictedDvP(d, st); !errors.Is(err, ErrDvPPending) {
			t.Fatalf("want ErrDvPPending after respend broadcast, got %v", err)
		}
		if len(e.broadcastCalls) != 1 || st.RespendTxid == "" {
			t.Fatalf("unconfirmed taker conflict must NOT block buyer respend past deadline: broadcasts=%d st=%+v", len(e.broadcastCalls), st)
		}
		if !e.locked[pay2+":0"] {
			t.Fatal("expected recovery to restore persistent lock on unspent pay2")
		}
	})

	t.Run("old_untraceable_taker_input_does_not_block_buyer_respend_on_txindex0", func(t *testing.T) {
		e, maker, _ := newDvPHardeningEnv(t)
		e.txIndexDisabled = true
		e.tipHeight = 120 // advance past the 50-block fallback scan window
		tradeTxid := strings.Repeat("b4", 32)
		oldTakerIn := strings.Repeat("b5", 32)
		st, _, _ := makeState(e, tradeTxid, e.medianTime-60)
		// Counterparty input spent >50 blocks ago (not in any recent block),
		// while maker's paying coins are still unspent past WaitDeadline.
		st.Inputs = append(st.Inputs, restricted.Outpoint{Txid: oldTakerIn, Vout: 0})
		d := &RestrictedDvP{Party: maker, FeeAsset: e.feeHex, RfaPerVb: 2, MinAnchorDepth: 2}
		if _, err := ResumeRestrictedDvP(d, st); !errors.Is(err, ErrDvPPending) {
			t.Fatalf("want ErrDvPPending after respend broadcast, got %v", err)
		}
		if len(e.broadcastCalls) != 1 || st.RespendTxid == "" {
			t.Fatalf("old untraceable taker input must not block buyer respend: broadcasts=%d st=%+v", len(e.broadcastCalls), st)
		}
	})

	t.Run("unrelated_recorded_respend_refused_and_wallet_mismatch_refused", func(t *testing.T) {
		e, maker, _ := newDvPHardeningEnv(t)
		tradeTxid := strings.Repeat("c1", 32)
		unrelatedRt := strings.Repeat("c2", 32)
		st, _, _ := makeState(e, tradeTxid, e.medianTime-60)
		st.WalletName = "maker-wallet-a"
		st.WalletKnown = true
		dWrong := &RestrictedDvP{Party: maker, WalletName: "maker-wallet-b", FeeAsset: e.feeHex, RfaPerVb: 2, MinAnchorDepth: 2}
		if _, err := ResumeRestrictedDvP(dWrong, st); err == nil || !strings.Contains(err.Error(), "belongs to wallet") {
			t.Fatalf("want wallet mismatch refusal, got %v", err)
		}
		// Even when -xseq-wallet is omitted (d.WalletName == ""), getwalletinfo
		// detects that the node serves a different wallet and refuses resume.
		e.walletName = "maker-wallet-b"
		dOmitted := &RestrictedDvP{Party: maker, FeeAsset: e.feeHex, RfaPerVb: 2, MinAnchorDepth: 2}
		if _, err := ResumeRestrictedDvP(dOmitted, st); err == nil || !strings.Contains(err.Error(), "belongs to wallet") {
			t.Fatalf("want effective RPC wallet mismatch refusal when -xseq-wallet omitted, got %v", err)
		}
		e.walletName = "maker-wallet-a"
		// Recorded RespendTxid that is final on-chain but spends an UNRELATED coin must be refused!
		st.WalletName = "maker-wallet-a"
		st.RespendTxid = unrelatedRt
		unrelTx := transaction.NewTx(2)
		h, _ := hex.DecodeString(strings.Repeat("99", 32))
		unrelTx.AddInput(transaction.NewTxInput(h, 0))
		e.broadcastTxMap[unrelatedRt] = unrelTx
		e.txs[unrelatedRt] = &dvpTxState{blockHash: "blk-20", confirmations: 3, inWallet: true}
		e.blocks["blk-20"] = &dvpBlockState{height: 20, confirmations: 3, anchorHeight: 500, certified: true}
		e.anchorHeight = 502
		d := &RestrictedDvP{Party: maker, WalletName: "maker-wallet-a", FeeAsset: e.feeHex, RfaPerVb: 2, MinAnchorDepth: 2}
		if _, err := ResumeRestrictedDvP(d, st); err == nil || !strings.Contains(err.Error(), "does not spend any paying coin") {
			t.Fatalf("want refusal when recorded respend does not spend any paying coin, got %v", err)
		}
	})

	t.Run("external_final_conflict_ends_and_unlocks_remaining_coins", func(t *testing.T) {
		e, maker, _ := newDvPHardeningEnv(t)
		tradeTxid := strings.Repeat("ad", 32)
		conflictTxid := strings.Repeat("cf", 32)
		st, pay1, pay2 := makeState(e, tradeTxid, e.medianTime+600)
		delete(e.chainUTXOs, pay1+":0")
		e.tipHeight = 22
		e.blockHashByH[20] = "blk-20"
		e.blockHashByH[21] = "blk-21"
		e.blockHashByH[22] = "blk-22"
		e.blocks["blk-20"] = &dvpBlockState{height: 20, confirmations: 3, anchorHeight: 500, certified: true}
		e.blockTxs["blk-20"] = []map[string]interface{}{{"txid": conflictTxid, "vin": []map[string]interface{}{{"txid": pay1, "vout": 0}}}}
		e.anchorHeight = 502

		d := &RestrictedDvP{Party: maker, FeeAsset: e.feeHex, RfaPerVb: 2, MinAnchorDepth: 2}
		out, err := ResumeRestrictedDvP(d, st)
		if err != nil || out.Pending() || !strings.Contains(out.Ended, conflictTxid) {
			t.Fatalf("want Ended on final external conflict, got (%+v, %v)", out, err)
		}
		if e.locked[pay2+":0"] {
			t.Fatalf("pay2 stayed locked after final conflict")
		}
	})

	t.Run("seller_resume_requires_final_conflict_and_never_ends_on_expiry_alone", func(t *testing.T) {
		e, maker, _ := newDvPHardeningEnv(t)
		tradeTxid := strings.Repeat("ae", 32)
		enclaveIn := strings.Repeat("af", 32)
		conflictTx := strings.Repeat("c0", 32)
		e.chainUTXOs[enclaveIn+":0"] = &dvpUTXO{txid: enclaveIn, vout: 0, asset: e.assetHex, value: 100, spkHex: hex.EncodeToString(e.makerEnc), confirmations: 6}
		st := &RestrictedDvPState{
			Role:            "seller",
			Txid:            tradeTxid,
			Inputs:          []restricted.Outpoint{{Txid: enclaveIn, Vout: 0}},
			SellerExpiresAt: e.medianTime - 120,
			WaitDeadline:    e.medianTime - 60,
			MinAnchorDepth:  2,
		}
		d := &RestrictedDvP{Party: maker, RfaPerVb: 2, MinAnchorDepth: 2}
		// Past SellerExpiresAt without a final conflict must stay ErrDvPPending
		// because the server may have broadcast before restart.
		if _, err := ResumeRestrictedDvP(d, st); !errors.Is(err, ErrDvPPending) {
			t.Fatalf("seller resume past expiry without final conflict must stay ErrDvPPending, got %v", err)
		}
		// Once a final conflicting spend of the enclave input confirms, seller ends cleanly!
		delete(e.chainUTXOs, enclaveIn+":0")
		e.tipHeight = 22
		e.blockHashByH[20] = "blk-20"
		e.blockHashByH[21] = "blk-21"
		e.blockHashByH[22] = "blk-22"
		e.blocks["blk-20"] = &dvpBlockState{height: 20, confirmations: 3, anchorHeight: 500, certified: true}
		e.blockTxs["blk-20"] = []map[string]interface{}{{"txid": conflictTx, "vin": []map[string]interface{}{{"txid": enclaveIn, "vout": 0}}}}
		e.anchorHeight = 502
		out, err := ResumeRestrictedDvP(d, st)
		if err != nil || out.Pending() || !strings.Contains(out.Ended, conflictTx) {
			t.Fatalf("after final conflict want Ended(%s), got (%+v, %v)", conflictTx, out, err)
		}
	})

	t.Run("reorged_signed_block_hash_falls_back_to_signed_block_height_past_50_blocks", func(t *testing.T) {
		e, maker, _ := newDvPHardeningEnv(t)
		e.txIndexDisabled = true
		tradeTxid := strings.Repeat("d1", 32)
		enclaveIn := strings.Repeat("d2", 32)
		conflictTx := strings.Repeat("d3", 32)
		// Chain advanced to height 120 (>50 blocks past conflict at height 25).
		// SignedBlockHash "blk-orphaned" was disconnected by a reorg, so
		// resolveDvPTxStatus falls back through SignedBlockHeight (clamped to genesis height 0).
		e.tipHeight = 120
		e.blocks[strings.Repeat("01", 32)] = &dvpBlockState{height: 0, confirmations: 121, anchorHeight: 500, certified: true}
		for h := int64(1); h <= 120; h++ {
			bh := fmt.Sprintf("blk-%d", h)
			e.blockHashByH[h] = bh
			e.blocks[bh] = &dvpBlockState{height: h, confirmations: 121 - h, anchorHeight: 500, certified: true}
		}
		e.blocks["blk-orphaned"] = &dvpBlockState{height: 20, confirmations: -1, anchorHeight: 500}
		e.blockTxs["blk-25"] = []map[string]interface{}{{"txid": conflictTx, "vin": []map[string]interface{}{{"txid": enclaveIn, "vout": 0}}}}
		e.anchorHeight = 502

		st := &RestrictedDvPState{
			Role:              "seller",
			Txid:              tradeTxid,
			Inputs:            []restricted.Outpoint{{Txid: enclaveIn, Vout: 0}},
			SignedBlockHash:   "blk-orphaned",
			SignedBlockHeight: 20,
			SellerExpiresAt:   e.medianTime - 120,
			WaitDeadline:      e.medianTime - 60,
			MinAnchorDepth:    2,
		}
		d := &RestrictedDvP{Party: maker, RfaPerVb: 2, MinAnchorDepth: 2}
		out, err := ResumeRestrictedDvP(d, st)
		if err != nil || out.Pending() || !strings.Contains(out.Ended, conflictTx) {
			t.Fatalf("expected height fallback to find final conflict >50 blocks back after reorg, got (%+v, %v)", out, err)
		}
	})

	t.Run("txindex0_selling_maker_15_block_reorg_recovers_via_240_block_lookback", func(t *testing.T) {
		e, maker, _ := newDvPHardeningEnv(t)
		e.txIndexDisabled = true
		tradeTxid := strings.Repeat("e1", 32)
		enclaveIn := strings.Repeat("e2", 32)
		conflictTx := strings.Repeat("e3", 32)
		// Maker signed at height 300 on a branch that reorged 15 blocks deep
		// (heights 286..300 replaced). A conflicting spend confirmed at height
		// 290 (10 blocks below SignedBlockHeight, outside a 6-block lookback),
		// and the tip advanced to 380 (>50 blocks ahead). The 240-block
		// lookback starts at height 60 and finds the final conflict cleanly.
		e.tipHeight = 380
		for h := int64(1); h <= 380; h++ {
			bh := fmt.Sprintf("blk-%d", h)
			e.blockHashByH[h] = bh
			e.blocks[bh] = &dvpBlockState{height: h, confirmations: 381 - h, anchorHeight: 500, certified: true}
		}
		e.blocks["blk-reorged-300"] = &dvpBlockState{height: 300, confirmations: -1, anchorHeight: 500}
		e.blockTxs["blk-290"] = []map[string]interface{}{{"txid": conflictTx, "vin": []map[string]interface{}{{"txid": enclaveIn, "vout": 0}}}}
		e.anchorHeight = 502

		st := &RestrictedDvPState{
			Role:              "seller",
			Txid:              tradeTxid,
			Inputs:            []restricted.Outpoint{{Txid: enclaveIn, Vout: 0}},
			SignedBlockHash:   "blk-reorged-300",
			SignedBlockHeight: 300,
			SellerExpiresAt:   e.medianTime - 120,
			WaitDeadline:      e.medianTime - 60,
			MinAnchorDepth:    2,
		}
		d := &RestrictedDvP{Party: maker, RfaPerVb: 2, MinAnchorDepth: 2}
		out, err := ResumeRestrictedDvP(d, st)
		if err != nil || out.Pending() || !strings.Contains(out.Ended, conflictTx) {
			t.Fatalf("15-block reorg on txindex=0 must find final conflict at height 290, got (%+v, %v)", out, err)
		}
	})

	t.Run("respend_persist_failure_rolls_back_in_memory_state", func(t *testing.T) {
		e, maker, _ := newDvPHardeningEnv(t)
		tradeTxid := strings.Repeat("f1", 32)
		st, _, _ := makeState(e, tradeTxid, e.medianTime-60)
		d := &RestrictedDvP{
			Party:          maker,
			FeeAsset:       e.feeHex,
			RfaPerVb:       2,
			MinAnchorDepth: 2,
			OnUpdateErr:    func(*RestrictedDvPState) error { return errors.New("disk full on respend persist") },
		}
		if _, err := ResumeRestrictedDvP(d, st); !errors.Is(err, ErrDvPPending) {
			t.Fatalf("want ErrDvPPending when respend persist fails, got %v", err)
		}
		if st.RespendTxid != "" || len(st.RespendInputs) != 0 {
			t.Fatalf("failed persist must roll back in-memory RespendTxid/RespendInputs, got %+v", st)
		}
		if len(e.broadcastCalls) != 0 {
			t.Fatalf("respend must not broadcast when persist fails, got %d broadcasts", len(e.broadcastCalls))
		}
	})
}

// #139 + per-asset ReturnScripts + fail-closed tip reads: Maker end-to-end
// rejects unsigned or forged P2TR covenant.Order inputs, rejects unrestricted
// change routed into myEnclave, accepts genuine P2TR key-path & P2WPKH signed
// counterparty inputs, and fails closed if BestBlockHash/BlockCount fail.
func TestMakerRestrictedDvPHardening139AndReturnScripts(t *testing.T) {
	t.Run("buying_maker_refuses_unsigned_and_forged_covenant_order_and_enclave_change_redirect", func(t *testing.T) {
		runBuyAttack := func(t *testing.T, mode string) error {
			t.Helper()
			e, maker, _ := newDvPHardeningEnv(t)
			pay1 := strings.Repeat("71", 32)
			takerSell := strings.Repeat("72", 32)
			takerFee := strings.Repeat("73", 32)
			covTx := strings.Repeat("74", 32)

			paySPK := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x71}, 20)...)
			takerRecv := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x72}, 20)...)
			takerFeeKey, _ := btcec.NewPrivateKey()
			takerFeeSPK := append([]byte{0x51, 0x20}, schnorr.SerializePubKey(takerFeeKey.PubKey())...)

			a, _ := restricted.ReverseHex(e.assetHex)
			b, _ := restricted.ReverseHex(e.assetBHex)
			fa, _ := restricted.ReverseHex(e.feeHex)
			if mode == "covenant_unsigned" || mode == "covenant_forged_sig" {
				// Use feeAsset == AssetB so covenant.Order holding AssetB is within trade assets.
				e.feeHex = e.assetBHex
				e.rates[e.assetBHex] = 100_000_000
				fa = b
			}
			encProg, _ := restricted.ProgramOf(e.makerEnc)
			covOrder, err := covenant.DefaultOrder(b, a, 1, 10, 10, encProg[:], 1_800_000_000, [32]byte{5}).Derive()
			if err != nil {
				t.Fatal(err)
			}

			payU := &dvpUTXO{txid: pay1, vout: 0, asset: e.assetBHex, value: 100_000_000, spkHex: hex.EncodeToString(paySPK), confirmations: 6, spendable: true}
			e.chainUTXOs[pay1+":0"], e.walletUTXOs[pay1+":0"] = payU, payU
			e.chainUTXOs[takerSell+":0"] = &dvpUTXO{txid: takerSell, vout: 0, asset: e.assetHex, value: 100, spkHex: hex.EncodeToString(e.takerEnc), confirmations: 6}
			e.chainUTXOs[takerFee+":0"] = &dvpUTXO{txid: takerFee, vout: 0, asset: e.feeHex, value: 1_000_000, spkHex: hex.EncodeToString(takerFeeSPK), confirmations: 6}
			e.chainUTXOs[covTx+":0"] = &dvpUTXO{txid: covTx, vout: 0, asset: e.assetBHex, value: 20_000_000, spkHex: hex.EncodeToString(covOrder.ScriptPubKey), confirmations: 6}

			if mode == "best_block_err" {
				e.bestBlockErr = "rpc down"
			} else if mode == "block_count_err" {
				e.blockCountErr = "rpc down"
			}

			mk, _ := btcec.NewPrivateKey()
			tk, _ := btcec.NewPrivateKey()
			mc, _ := NewCrypter(mk, tk.PubKey())
			tc, _ := NewCrypter(tk, mk.PubKey())
			toMaker := make(chan []byte, 8)
			toTaker := make(chan []byte, 8)
			tSend := func(b []byte) error { toMaker <- b; return nil }
			tRecv := chanRecv(toTaker)
			mSend := func(b []byte) error { toTaker <- b; return nil }

			d := &RestrictedDvP{
				Party:          maker,
				Crypter:        mc,
				Value:          100,
				Price:          20_000_000,
				AssetB:         e.assetBHex,
				FeeAsset:       e.feeHex,
				RfaPerVb:       2,
				Wait:           50 * time.Millisecond,
				FinalityWait:   50 * time.Millisecond,
				MinAnchorDepth: 2,
				Timing:         XcTiming{Poll: 10 * time.Millisecond, TermsReqWait: 2 * time.Second},
			}
			done := make(chan error, 1)
			go func() {
				_, merr := RunMakerRestrictedDvP(d, false, nil, toMaker, mSend)
				done <- merr
			}()

			_ = sendXc(&XcMsg{Type: XcDvpRequest, TakerAID: e.takerAID, SeqAmount: 100}, tc, tSend)
			cm, err := recvXcType(tRecv, tc, XcDvpCoins, 2*time.Second)
			if err != nil {
				t.Fatalf("recv dvp_coins: %v", err)
			}
			mChange, _ := hex.DecodeString(cm.DvpChange)

			var u *restricted.Unsigned
			gen, _ := maker.Node.Genesis()
			switch mode {
			case "covenant_unsigned", "covenant_forged_sig":
				// Hostile taker inserts Maker's resting NUMS P2TR covenant.Order at input 0!
				coins := []restricted.Coin{
					{Txid: covTx, Vout: 0, Asset: b, Value: 20_000_000, Script: covOrder.ScriptPubKey},
					{Txid: takerSell, Vout: 0, Asset: a, Value: 100, Script: e.takerEnc},
					{Txid: pay1, Vout: 0, Asset: b, Value: 100_000_000, Script: paySPK},
					{Txid: takerFee, Vout: 0, Asset: fa, Value: 1_000_000, Script: takerFeeSPK},
				}
				outs := []restricted.Out{
					{Asset: a, Value: 100, Script: e.makerEnc},
					{Asset: b, Value: 40_000_000, Script: takerRecv},
					{Asset: b, Value: 80_000_000, Script: mChange},
					{Asset: fa, Value: 997_000, Script: takerFeeSPK},
					{Asset: fa, Value: 3000},
				}
				u, err = restricted.Build(coins, outs, 0)
				if err != nil {
					t.Fatal(err)
				}
				wFee, err := restricted.SignStandardWalletInput(u, 3, takerFeeKey, gen, txscript.SigHashDefault)
				if err != nil {
					t.Fatal(err)
				}
				u.Tx.Inputs[3].Witness = wFee
				if mode == "covenant_forged_sig" {
					u.Tx.Inputs[0].Witness = [][]byte{bytes.Repeat([]byte{0x22}, 64)}
				}
			case "enclave_change_redirect":
				// Hostile taker sends Maker's 80M AssetB change into myEnclave instead of mChange!
				coins := []restricted.Coin{
					{Txid: takerSell, Vout: 0, Asset: a, Value: 100, Script: e.takerEnc},
					{Txid: pay1, Vout: 0, Asset: b, Value: 100_000_000, Script: paySPK},
					{Txid: takerFee, Vout: 0, Asset: fa, Value: 1_000_000, Script: takerFeeSPK},
				}
				outs := []restricted.Out{
					{Asset: a, Value: 100, Script: e.makerEnc},
					{Asset: b, Value: 20_000_000, Script: takerRecv},
					{Asset: b, Value: 80_000_000, Script: e.makerEnc}, // redirected into enclave!
					{Asset: fa, Value: 997_000, Script: takerFeeSPK},
					{Asset: fa, Value: 3000},
				}
				u, err = restricted.Build(coins, outs, 0)
				if err != nil {
					t.Fatal(err)
				}
				wFee, err := restricted.SignStandardWalletInput(u, 2, takerFeeKey, gen, txscript.SigHashDefault)
				if err != nil {
					t.Fatal(err)
				}
				u.Tx.Inputs[2].Witness = wFee
			default:
				// Honest P2TR key-path signed fee input.
				u, err = restricted.BuildDvP(restricted.DvP{
					Asset: a, Value: 100, AssetB: b, Price: 20_000_000,
					SellerEnclave: e.takerEnc, BuyerEnclave: e.makerEnc, SellerRecv: takerRecv,
					SellerCoins: []restricted.Coin{{Txid: takerSell, Vout: 0, Asset: a, Value: 100, Script: e.takerEnc}},
					BuyerCoins:  []restricted.Coin{{Txid: pay1, Vout: 0, Asset: b, Value: 100_000_000, Script: paySPK}},
					BuyerChange: mChange,
					FeeCoins:    []restricted.Coin{{Txid: takerFee, Vout: 0, Asset: fa, Value: 1_000_000, Script: takerFeeSPK}},
					FeeAsset:    fa, Fee: 3000, FeeChange: takerFeeSPK,
				})
				if err != nil {
					t.Fatal(err)
				}
				for i, c := range u.Coins {
					if bytes.Equal(c.Script, takerFeeSPK) {
						wFee, werr := restricted.SignStandardWalletInput(u, i, takerFeeKey, gen, txscript.SigHashDefault)
						if werr != nil {
							t.Fatal(werr)
						}
						u.Tx.Inputs[i].Witness = wFee
					}
				}
			}
			raw, _ := u.Hex()
			_ = sendXc(&XcMsg{Type: XcDvpTx, DvpTx: raw}, tc, tSend)
			if sm, rerr := recvXcType(tRecv, tc, XcDvpSigned, 150*time.Millisecond); rerr == nil && sm.DvpTx != "" && mode != "honest_p2tr" {
				t.Fatalf("mode %s: maker must NOT send XcDvpSigned!", mode)
			}
			return <-done
		}

		if err := runBuyAttack(t, "covenant_unsigned"); err == nil || !strings.Contains(err.Error(), "missing its standard wallet signature") {
			t.Fatalf("covenant_unsigned: want unsigned counterparty refusal, got %v", err)
		}
		if err := runBuyAttack(t, "covenant_forged_sig"); err == nil || !strings.Contains(err.Error(), "verification failed") {
			t.Fatalf("covenant_forged_sig: want cryptographic Schnorr verification refusal, got %v", err)
		}
		if err := runBuyAttack(t, "enclave_change_redirect"); err == nil || !strings.Contains(err.Error(), "takes") {
			t.Fatalf("enclave_change_redirect: want per-asset ReturnScripts refusal, got %v", err)
		}
		if err := runBuyAttack(t, "best_block_err"); err == nil || !strings.Contains(err.Error(), "chain tip hash") {
			t.Fatalf("best_block_err: want fail-closed tip hash error, got %v", err)
		}
		if err := runBuyAttack(t, "block_count_err"); err == nil || !strings.Contains(err.Error(), "chain tip height") {
			t.Fatalf("block_count_err: want fail-closed tip height error, got %v", err)
		}
		if err := runBuyAttack(t, "honest_p2tr"); !errors.Is(err, ErrDvPPending) {
			t.Fatalf("honest_p2tr: expected maker to sign and enter awaitTrade (ErrDvPPending on unmined tx), got %v", err)
		}
	})

	t.Run("buying_maker_with_separate_pot_asset_accepts_honest_taker_fee_in_assetB", func(t *testing.T) {
		e, maker, _ := newDvPHardeningEnv(t)
		// Maker's local respend -pot-asset is e.feeHex (SEQ), while taker pays
		// the trade fee in e.assetBHex (USDX), which the node also accepts!
		e.rates[e.assetBHex] = 100_000_000
		pay1 := strings.Repeat("91", 32)
		takerSell := strings.Repeat("92", 32)
		takerFeeB := strings.Repeat("93", 32)
		paySPK := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x91}, 20)...)
		takerRecv := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x92}, 20)...)
		takerFeeKey, _ := btcec.NewPrivateKey()
		takerFeeSPK := append([]byte{0x00, 0x14}, btcutil.Hash160(takerFeeKey.PubKey().SerializeCompressed())...)

		payU := &dvpUTXO{txid: pay1, vout: 0, asset: e.assetBHex, value: 100_000_000, spkHex: hex.EncodeToString(paySPK), confirmations: 6, spendable: true}
		e.chainUTXOs[pay1+":0"], e.walletUTXOs[pay1+":0"] = payU, payU
		e.chainUTXOs[takerSell+":0"] = &dvpUTXO{txid: takerSell, vout: 0, asset: e.assetHex, value: 100, spkHex: hex.EncodeToString(e.takerEnc), confirmations: 6}
		e.chainUTXOs[takerFeeB+":0"] = &dvpUTXO{txid: takerFeeB, vout: 0, asset: e.assetBHex, value: 1_000_000, spkHex: hex.EncodeToString(takerFeeSPK), confirmations: 6}

		mk, _ := btcec.NewPrivateKey()
		tk, _ := btcec.NewPrivateKey()
		mc, _ := NewCrypter(mk, tk.PubKey())
		tc, _ := NewCrypter(tk, mk.PubKey())
		toMaker := make(chan []byte, 8)
		toTaker := make(chan []byte, 8)
		tSend := func(b []byte) error { toMaker <- b; return nil }
		tRecv := chanRecv(toTaker)
		mSend := func(b []byte) error { toTaker <- b; return nil }

		d := &RestrictedDvP{
			Party: maker, Crypter: mc, Value: 100, Price: 20_000_000,
			AssetB: e.assetBHex, FeeAsset: e.feeHex, // local -pot-asset != AssetB!
			RfaPerVb: 2, Wait: 50 * time.Millisecond, FinalityWait: 50 * time.Millisecond, MinAnchorDepth: 2,
			Timing: XcTiming{Poll: 10 * time.Millisecond, TermsReqWait: 2 * time.Second},
		}
		done := make(chan error, 1)
		go func() {
			_, merr := RunMakerRestrictedDvP(d, false, nil, toMaker, mSend)
			done <- merr
		}()
		_ = sendXc(&XcMsg{Type: XcDvpRequest, TakerAID: e.takerAID, SeqAmount: 100}, tc, tSend)
		cm, err := recvXcType(tRecv, tc, XcDvpCoins, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		mChange, _ := hex.DecodeString(cm.DvpChange)
		a, _ := restricted.ReverseHex(e.assetHex)
		b, _ := restricted.ReverseHex(e.assetBHex)
		u, err := restricted.BuildDvP(restricted.DvP{
			Asset: a, Value: 100, AssetB: b, Price: 20_000_000,
			SellerEnclave: e.takerEnc, BuyerEnclave: e.makerEnc, SellerRecv: takerRecv,
			SellerCoins: []restricted.Coin{{Txid: takerSell, Vout: 0, Asset: a, Value: 100, Script: e.takerEnc}},
			BuyerCoins:  []restricted.Coin{{Txid: pay1, Vout: 0, Asset: b, Value: 100_000_000, Script: paySPK}},
			BuyerChange: mChange,
			FeeCoins:    []restricted.Coin{{Txid: takerFeeB, Vout: 0, Asset: b, Value: 1_000_000, Script: takerFeeSPK}},
			FeeAsset:    b, Fee: 3000, FeeChange: takerFeeSPK,
		})
		if err != nil {
			t.Fatal(err)
		}
		gen, _ := maker.Node.Genesis()
		for i, c := range u.Coins {
			if bytes.Equal(c.Script, takerFeeSPK) {
				w, werr := restricted.SignStandardWalletInput(u, i, takerFeeKey, gen, txscript.SigHashAll)
				if werr != nil {
					t.Fatal(werr)
				}
				u.Tx.Inputs[i].Witness = w
			}
		}
		raw, _ := u.Hex()
		_ = sendXc(&XcMsg{Type: XcDvpTx, DvpTx: raw}, tc, tSend)
		sm, rerr := recvXcType(tRecv, tc, XcDvpSigned, 2*time.Second)
		if rerr != nil || sm.DvpTx == "" {
			t.Fatalf("buying maker with separate -pot-asset must accept honest taker paying trade fee in AssetB: sm=%+v err=%v", sm, rerr)
		}
		if merr := <-done; !errors.Is(merr, ErrDvPPending) {
			t.Fatalf("expected ErrDvPPending after signing, got %v", merr)
		}
	})

	t.Run("buying_taker_sends_unsigned_u_plus_unmineable_dvp_pop_tx_no_free_option", func(t *testing.T) {
		// End-to-end RunTakerRestrictedDvP(makerSells=true): verify XcDvpTx
		// carries a 100% UNSIGNED live u alongside a signed unmineable u_pop
		// (Locktime=0x7fffffff, Sequence=0xfffffffe), so a hostile selling
		// maker replying XcFail obtains ZERO broadcastable signatures on u.
		e, _, taker := newDvPHardeningEnv(t)
		makerSellTx := strings.Repeat("a8", 32)
		takerPayTx := strings.Repeat("a9", 32)
		takerFeeTx := strings.Repeat("aa", 32)
		takerPayKey, _ := btcec.NewPrivateKey()
		takerFeeKey, _ := btcec.NewPrivateKey()
		takerPaySPK := hex.EncodeToString(append([]byte{0x51, 0x20}, schnorr.SerializePubKey(takerPayKey.PubKey())...))
		takerFeeSPK := hex.EncodeToString(append([]byte{0x00, 0x14}, btcutil.Hash160(takerFeeKey.PubKey().SerializeCompressed())...))
		e.walletKeys[takerPaySPK] = takerPayKey
		e.walletKeys[takerFeeSPK] = takerFeeKey

		e.chainUTXOs[makerSellTx+":0"] = &dvpUTXO{txid: makerSellTx, vout: 0, asset: e.assetHex, value: 100, spkHex: hex.EncodeToString(e.makerEnc), confirmations: 6}
		payU := &dvpUTXO{txid: takerPayTx, vout: 0, asset: e.assetBHex, value: 50_000_000, spkHex: takerPaySPK, confirmations: 6, spendable: true}
		feeU := &dvpUTXO{txid: takerFeeTx, vout: 0, asset: e.feeHex, value: 5_000_000, spkHex: takerFeeSPK, confirmations: 6, spendable: true}
		e.chainUTXOs[takerPayTx+":0"], e.walletUTXOs[takerPayTx+":0"] = payU, payU
		e.chainUTXOs[takerFeeTx+":0"], e.walletUTXOs[takerFeeTx+":0"] = feeU, feeU

		mk, _ := btcec.NewPrivateKey()
		tk, _ := btcec.NewPrivateKey()
		mc, _ := NewCrypter(mk, tk.PubKey())
		tc, _ := NewCrypter(tk, mk.PubKey())
		toMaker := make(chan []byte, 8)
		toTaker := make(chan []byte, 8)
		tSend := func(b []byte) error { toMaker <- b; return nil }
		tRecv := chanRecv(toTaker)
		mRecv := chanRecv(toMaker)
		mSend := func(b []byte) error { toTaker <- b; return nil }

		makerRecv := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x66}, 20)...)
		var capturedMsg *XcMsg
		makerDone := make(chan struct{})
		go func() {
			defer close(makerDone)
			if _, err := recvXcType(mRecv, mc, XcDvpRequest, 2*time.Second); err != nil {
				return
			}
			_ = sendXc(&XcMsg{Type: XcDvpCoins, DvpCoins: []restricted.Outpoint{{Txid: makerSellTx, Vout: 0}}}, mc, mSend)
			m, err := recvXcType(mRecv, mc, XcDvpTx, 2*time.Second)
			if err != nil {
				return
			}
			capturedMsg = m
			// Hostile selling maker aborts instead of signing!
			sendXcFail(mc, mSend, "abort", "no deal")
		}()

		d := &RestrictedDvP{
			Party: taker, Crypter: tc, Value: 100, Price: 20_000_000,
			AssetB: e.assetBHex, FeeAsset: e.feeHex, RfaPerVb: 2,
			Timing: XcTiming{Poll: 10 * time.Millisecond, TermsReqWait: 2 * time.Second},
		}
		_, err := RunTakerRestrictedDvP(d, e.makerAID, true, makerRecv, tSend, tRecv)
		<-makerDone
		if err == nil {
			t.Fatal("expected error when hostile maker sends XcFail")
		}
		if capturedMsg == nil || capturedMsg.DvpTx == "" || capturedMsg.DvpPopTx == "" {
			t.Fatalf("expected both DvpTx and DvpPopTx from buying taker, got %+v", capturedMsg)
		}
		liveTx, perr := restricted.ParseTx(capturedMsg.DvpTx)
		if perr != nil {
			t.Fatal(perr)
		}
		for i, in := range liveTx.Tx.Inputs {
			if len(in.Witness) != 0 || len(in.Script) != 0 {
				t.Fatalf("buying taker must NOT pre-sign live DvpTx input %d (free option!)", i)
			}
		}
		popTx, perr := restricted.ParseTx(capturedMsg.DvpPopTx)
		if perr != nil {
			t.Fatal(perr)
		}
		if popTx.Tx.Locktime != restricted.DvPPopLocktime {
			t.Fatalf("DvpPopTx locktime = %#x, want %#x", popTx.Tx.Locktime, restricted.DvPPopLocktime)
		}
		for i, in := range popTx.Tx.Inputs {
			if in.Sequence != 0xfffffffe || len(in.Witness) == 0 {
				t.Fatalf("DvpPopTx input %d: sequence=%#x witnessLen=%d", i, in.Sequence, len(in.Witness))
			}
		}
	})

	t.Run("selling_maker_verifies_dvp_pop_tx_and_refuses_forged_covenant_or_presigned_u", func(t *testing.T) {
		runSell := func(t *testing.T, mode string) (bool, error) {
			t.Helper()
			e, maker, _ := newDvPHardeningEnv(t)
			sellTx := strings.Repeat("81", 32)
			takerPay := strings.Repeat("82", 32)
			takerFee := strings.Repeat("83", 32)
			makerRecv := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x81}, 20)...)
			takerPayKey, _ := btcec.NewPrivateKey()
			takerFeeKey, _ := btcec.NewPrivateKey()
			takerPaySPK := append([]byte{0x51, 0x20}, schnorr.SerializePubKey(takerPayKey.PubKey())...)
			takerFeeSPK := append([]byte{0x00, 0x14}, btcutil.Hash160(takerFeeKey.PubKey().SerializeCompressed())...)

			a, _ := restricted.ReverseHex(e.assetHex)
			b, _ := restricted.ReverseHex(e.assetBHex)
			fa, _ := restricted.ReverseHex(e.feeHex)
			if mode == "forged_cov" {
				covTree, err := covenant.DefaultOrder(b, a, 1, 10, 10, make([]byte, 32), 1_800_000_000, [32]byte{8}).Derive()
				if err != nil {
					t.Fatal(err)
				}
				takerPaySPK = covTree.ScriptPubKey
			}
			e.chainUTXOs[sellTx+":0"] = &dvpUTXO{txid: sellTx, vout: 0, asset: e.assetHex, value: 100, spkHex: hex.EncodeToString(e.makerEnc), confirmations: 6}
			e.chainUTXOs[takerPay+":0"] = &dvpUTXO{txid: takerPay, vout: 0, asset: e.assetBHex, value: 50_000_000, spkHex: hex.EncodeToString(takerPaySPK), confirmations: 6}
			e.chainUTXOs[takerFee+":0"] = &dvpUTXO{txid: takerFee, vout: 0, asset: e.feeHex, value: 1_000_000, spkHex: hex.EncodeToString(takerFeeSPK), confirmations: 6}

			mk, _ := btcec.NewPrivateKey()
			tk, _ := btcec.NewPrivateKey()
			mc, _ := NewCrypter(mk, tk.PubKey())
			tc, _ := NewCrypter(tk, mk.PubKey())
			toMaker := make(chan []byte, 8)
			toTaker := make(chan []byte, 8)
			tSend := func(b []byte) error { toMaker <- b; return nil }
			tRecv := chanRecv(toTaker)
			mSend := func(b []byte) error { toTaker <- b; return nil }

			d := &RestrictedDvP{
				Party:          maker,
				Crypter:        mc,
				Value:          100,
				Price:          20_000_000,
				AssetB:         e.assetBHex,
				FeeAsset:       e.feeHex,
				RfaPerVb:       2,
				Expiry:         5 * time.Minute,
				Wait:           50 * time.Millisecond,
				FinalityWait:   50 * time.Millisecond,
				MinAnchorDepth: 2,
				Timing:         XcTiming{Poll: 10 * time.Millisecond, TermsReqWait: 2 * time.Second},
			}
			done := make(chan error, 1)
			go func() {
				_, merr := RunMakerRestrictedDvP(d, true, makerRecv, toMaker, mSend)
				done <- merr
			}()

			_ = sendXc(&XcMsg{Type: XcDvpRequest, TakerAID: e.takerAID, SeqAmount: 100}, tc, tSend)
			if _, err := recvXcType(tRecv, tc, XcDvpCoins, 2*time.Second); err != nil {
				t.Fatalf("recv dvp_coins: %v", err)
			}
			u, err := restricted.BuildDvP(restricted.DvP{
				Asset: a, Value: 100, AssetB: b, Price: 20_000_000,
				SellerEnclave: e.makerEnc, BuyerEnclave: e.takerEnc, SellerRecv: makerRecv,
				SellerCoins: []restricted.Coin{{Txid: sellTx, Vout: 0, Asset: a, Value: 100, Script: e.makerEnc}},
				BuyerCoins:  []restricted.Coin{{Txid: takerPay, Vout: 0, Asset: b, Value: 50_000_000, Script: takerPaySPK}},
				BuyerChange: takerFeeSPK,
				FeeCoins:    []restricted.Coin{{Txid: takerFee, Vout: 0, Asset: fa, Value: 1_000_000, Script: takerFeeSPK}},
				FeeAsset:    fa, Fee: 3000, FeeChange: takerFeeSPK,
			})
			if err != nil {
				t.Fatal(err)
			}
			gen, _ := maker.Node.Genesis()
			var popCoins []restricted.Coin
			for _, c := range u.Coins {
				if c.Asset != a {
					popCoins = append(popCoins, c)
				}
			}
			popTxid := u.Txid()
			if mode == "wrong_txid" {
				popTxid = strings.Repeat("ff", 32)
			}
			uPop, err := restricted.BuildDvPPopTx(popCoins, popTxid)
			if err != nil {
				t.Fatal(err)
			}
			for i, c := range uPop.Coins {
				if bytes.Equal(c.Script, takerFeeSPK) {
					w, werr := restricted.SignStandardWalletInput(uPop, i, takerFeeKey, gen, txscript.SigHashAll)
					if werr != nil {
						t.Fatal(werr)
					}
					uPop.Tx.Inputs[i].Witness = w
				} else if bytes.Equal(c.Script, takerPaySPK) {
					if mode == "forged_cov" {
						uPop.Tx.Inputs[i].Witness = [][]byte{bytes.Repeat([]byte{0x33}, 64)}
					} else {
						w, werr := restricted.SignStandardWalletInput(uPop, i, takerPayKey, gen, txscript.SigHashDefault)
						if werr != nil {
							t.Fatal(werr)
						}
						uPop.Tx.Inputs[i].Witness = w
					}
				}
			}
			rawPop, _ := uPop.Hex()
			if mode == "missing_pop" {
				rawPop = ""
			}
			if mode == "presigned_u" {
				// Witness on live u itself must be refused by selling maker.
				u.Tx.Inputs[1].Witness = [][]byte{bytes.Repeat([]byte{0x44}, 64)}
			}
			raw, _ := u.Hex()
			_ = sendXc(&XcMsg{Type: XcDvpTx, DvpTx: raw, DvpPopTx: rawPop}, tc, tSend)
			gotSigned := false
			if sm, rerr := recvXcType(tRecv, tc, XcDvpSigned, 150*time.Millisecond); rerr == nil && len(sm.UserSigs) > 0 {
				gotSigned = true
			}
			return gotSigned, <-done
		}

		if gotSigned, err := runSell(t, "missing_pop"); gotSigned || err == nil || !strings.Contains(err.Error(), "missing dvp_pop_tx") {
			t.Fatalf("missing_pop: gotSigned=%v err=%v", gotSigned, err)
		}
		if gotSigned, err := runSell(t, "presigned_u"); gotSigned || err == nil || !strings.Contains(err.Error(), "pre-populated witness") {
			t.Fatalf("presigned_u: gotSigned=%v err=%v", gotSigned, err)
		}
		if gotSigned, err := runSell(t, "wrong_txid"); gotSigned || err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Fatalf("wrong_txid: gotSigned=%v err=%v", gotSigned, err)
		}
		if gotSigned, err := runSell(t, "forged_cov"); gotSigned || err == nil || !strings.Contains(err.Error(), "verification failed") {
			t.Fatalf("forged_cov: gotSigned=%v err=%v", gotSigned, err)
		}
		if gotSigned, err := runSell(t, "honest"); !gotSigned || !errors.Is(err, ErrDvPPending) {
			t.Fatalf("honest P2TR+P2WPKH dvp_pop_tx on selling maker: gotSigned=%v err=%v", gotSigned, err)
		}
	})
}
