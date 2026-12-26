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
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/txscript"
	"github.com/vulpemventures/go-elements/transaction"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

type dvpTxState struct {
	blockHash     string
	confirmations int64
	inMempool     bool
	inWallet      bool
	abandoned     bool
}

type dvpBlockState struct {
	height        int64
	confirmations int64
	anchorHeight  int64
	headerDepth   *int64
	certified     bool
	posFinal      *bool
}

type dvpUTXO struct {
	txid          string
	vout          uint32
	asset         string
	value         uint64
	spkHex        string
	confirmations int64
	spendable     bool
	hiddenByTx    string // non-empty when wallet hides the coin behind an unconfirmed/evicted tx
}

// dvpMockEnv simulates a Sequentia node and OpenAMP policy server for
// RunMakerRestrictedDvP finality, reorg, eviction, abandon, and respend tests.
type dvpMockEnv struct {
	mu sync.Mutex

	assetHex       string
	assetBHex      string
	prefFeeHex     string
	fallbackFeeHex string
	makerAID       string
	takerAID       string
	makerKey       *btcec.PrivateKey
	takerKey       *btcec.PrivateKey
	policyKey      *btcec.PrivateKey
	makerEnclave   []byte
	takerEnclave   []byte

	rates        map[string]int64
	anchorHeight int64
	anchorStatus string
	txs          map[string]*dvpTxState
	blocks       map[string]*dvpBlockState
	chainUTXOs   map[string]*dvpUTXO
	walletUTXOs  map[string]*dvpUTXO
	locked       map[string]bool // outpoint -> persistent
	nextAddr     int

	// Hooks and fault injection.
	signedReady      chan struct{}     // if non-nil, getrawtransaction waits for this before invoking onGetRawTx
	onGetRawTx       func(txid string) // called under mu on every getrawtransaction
	rawTxErr         string
	broadcastErr     string
	abandonedCalls   []string
	broadcastedTxs   []string
	broadcastedRaw   map[string]*transaction.Transaction
	tempLockCalls    int
	persistLockCalls int
	unlockCalls      int
}

func newDvPMockEnv(t *testing.T) (*dvpMockEnv, *restricted.Party) {
	t.Helper()
	makerKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	takerKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	policyKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	makerEnc, err := covenant.EnclaveTree(restricted.XOnly(makerKey), restricted.XOnly(policyKey), nil)
	if err != nil {
		t.Fatal(err)
	}
	takerEnc, err := covenant.EnclaveTree(restricted.XOnly(takerKey), restricted.XOnly(policyKey), nil)
	if err != nil {
		t.Fatal(err)
	}
	e := &dvpMockEnv{
		assetHex:       strings.Repeat("aa", 32),
		assetBHex:      strings.Repeat("bb", 32),
		prefFeeHex:     strings.Repeat("cc", 32),
		fallbackFeeHex: strings.Repeat("dd", 32),
		makerAID:       "maker-aid",
		takerAID:       "taker-aid",
		makerKey:       makerKey,
		takerKey:       takerKey,
		policyKey:      policyKey,
		makerEnclave:   makerEnc.ScriptPubKey,
		takerEnclave:   takerEnc.ScriptPubKey,
		rates: map[string]int64{
			strings.Repeat("cc", 32): 100_000_000,
			strings.Repeat("dd", 32): 100_000_000,
		},
		anchorHeight:   500,
		anchorStatus:   "ok",
		txs:            map[string]*dvpTxState{},
		blocks:         map[string]*dvpBlockState{},
		chainUTXOs:     map[string]*dvpUTXO{},
		walletUTXOs:    map[string]*dvpUTXO{},
		locked:         map[string]bool{},
		broadcastedRaw: map[string]*transaction.Transaction{},
	}

	policySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/assets/"+e.assetHex:
			px := restricted.XOnly(e.policyKey)
			_ = json.NewEncoder(w).Encode(restricted.Asset{
				ID:        e.assetHex,
				Ticker:    "RST",
				Precision: 8,
				PolicyPub: hex.EncodeToString(px[:]),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+e.makerAID+"/address":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"script_pubkey": hex.EncodeToString(e.makerEnclave),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+e.takerAID+"/address":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"script_pubkey": hex.EncodeToString(e.takerEnclave),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/eligibility":
			_ = json.NewEncoder(w).Encode(restricted.Eligibility{Eligible: true})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/check":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"ok": true})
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
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reply := func(res interface{}, errMsg string) {
			w.Header().Set("Content-Type", "application/json")
			if errMsg != "" {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id": req.ID, "error": map[string]interface{}{"code": -5, "message": errMsg},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "result": res})
		}

		e.mu.Lock()
		defer e.mu.Unlock()

		switch req.Method {
		case "getblockhash":
			reply(strings.Repeat("01", 32), "")

		case "getblockcount":
			reply(int64(100), "")

		case "getbestblockhash":
			reply("tip-100", "")

		case "scantxoutset":
			var out []map[string]interface{}
			for _, u := range e.chainUTXOs {
				if u.asset == e.assetHex && u.spkHex == hex.EncodeToString(e.makerEnclave) {
					out = append(out, map[string]interface{}{
						"txid":   u.txid,
						"vout":   u.vout,
						"asset":  u.asset,
						"amount": json.Number(fmt.Sprintf("%d.%08d", u.value/100_000_000, u.value%100_000_000)),
					})
				}
			}
			reply(map[string]interface{}{"success": true, "unspents": out}, "")

		case "getblockchaininfo":
			reply(map[string]interface{}{"mediantime": time.Now().Unix()}, "")

		case "getfeeexchangerates":
			cp := map[string]int64{}
			for k, v := range e.rates {
				cp[k] = v
			}
			reply(cp, "")

		case "dumpassetlabels":
			reply(map[string]string{}, "")

		case "getanchorstatus":
			reply(map[string]interface{}{
				"validateanchor": true,
				"tipheight":      100,
				"anchorheight":   e.anchorHeight,
				"anchorstatus":   e.anchorStatus,
			}, "")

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
				if filterAsset != "" && strings.ToLower(u.asset) != filterAsset {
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
					"safe":          u.confirmations >= 1,
				})
			}
			reply(out, "")

		case "listlockunspent":
			out := []map[string]interface{}{}
			for k := range e.locked {
				parts := strings.Split(k, ":")
				vout, _ := strconv.Atoi(parts[1])
				out = append(out, map[string]interface{}{"txid": parts[0], "vout": vout})
			}
			reply(out, "")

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
				for _, op := range ops {
					delete(e.locked, fmt.Sprintf("%s:%d", strings.ToLower(op.Txid), op.Vout))
				}
			} else {
				if persistent {
					e.persistLockCalls++
				} else {
					e.tempLockCalls++
				}
				for _, op := range ops {
					e.locked[fmt.Sprintf("%s:%d", strings.ToLower(op.Txid), op.Vout)] = persistent
				}
			}
			reply(true, "")

		case "getnewaddress":
			e.nextAddr++
			reply(fmt.Sprintf("addr_%d", e.nextAddr), "")

		case "validateaddress":
			var addr string
			_ = json.Unmarshal(req.Params[0], &addr)
			idx, _ := strconv.Atoi(strings.TrimPrefix(addr, "addr_"))
			spk := make([]byte, 22)
			spk[0], spk[1] = 0x00, 0x14
			spk[21] = byte(idx + 10)
			reply(map[string]interface{}{"isvalid": true, "scriptPubKey": hex.EncodeToString(spk)}, "")

		case "gettxout":
			var txid string
			var vout uint32
			_ = json.Unmarshal(req.Params[0], &txid)
			_ = json.Unmarshal(req.Params[1], &vout)
			u := e.chainUTXOs[fmt.Sprintf("%s:%d", strings.ToLower(txid), vout)]
			if u == nil {
				reply(nil, "")
				return
			}
			reply(map[string]interface{}{
				"confirmations": u.confirmations,
				"value":         json.Number(fmt.Sprintf("%d.%08d", u.value/100_000_000, u.value%100_000_000)),
				"asset":         u.asset,
				"scriptPubKey": map[string]interface{}{
					"hex": u.spkHex,
				},
			}, "")

		case "decodescript":
			var spkHex string
			_ = json.Unmarshal(req.Params[0], &spkHex)
			reply(map[string]interface{}{"address": "spk_" + strings.ToLower(spkHex)}, "")

		case "getaddressinfo":
			var addr string
			_ = json.Unmarshal(req.Params[0], &addr)
			spkHex := strings.TrimPrefix(addr, "spk_")
			isMine := false
			for _, u := range e.walletUTXOs {
				if strings.EqualFold(u.spkHex, spkHex) {
					isMine = true
					break
				}
			}
			reply(map[string]interface{}{"ismine": isMine, "iswatchonly": false}, "")

		case "signrawtransactionwithwallet":
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			u, err := restricted.ParseTx(rawHex)
			if err != nil {
				reply(nil, err.Error())
				return
			}
			// Sign every input owned by our wallet.
			for i, in := range u.Tx.Inputs {
				op := restricted.InputOutpoint(in)
				k := fmt.Sprintf("%s:%d", strings.ToLower(op.Txid), op.Vout)
				if _, owned := e.walletUTXOs[k]; owned {
					u.Tx.Inputs[i].Witness = [][]byte{bytes.Repeat([]byte{0xaa}, 64), bytes.Repeat([]byte{0x02}, 33)}
				}
			}
			signedHex, err := u.Hex()
			if err != nil {
				reply(nil, err.Error())
				return
			}
			reply(map[string]interface{}{"hex": signedHex, "complete": true}, "")

		case "sendrawtransaction":
			if e.broadcastErr != "" {
				reply(nil, e.broadcastErr)
				return
			}
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			u, err := restricted.ParseTx(rawHex)
			if err != nil {
				reply(nil, err.Error())
				return
			}
			// Verify every input is signed and exists unspent on chain.
			for i, in := range u.Tx.Inputs {
				if len(in.Witness) == 0 && len(in.Script) == 0 {
					reply(nil, fmt.Sprintf("unsigned input %d", i))
					return
				}
				op := restricted.InputOutpoint(in)
				k := fmt.Sprintf("%s:%d", strings.ToLower(op.Txid), op.Vout)
				if e.chainUTXOs[k] == nil {
					reply(nil, "bad-txns-inputs-missingorspent")
					return
				}
			}
			// Verify fee asset is currently accepted.
			feeOK := false
			for _, o := range u.Tx.Outputs {
				if len(o.Script) == 0 && len(o.Asset) == 33 && o.Asset[0] == 1 {
					var a [32]byte
					copy(a[:], o.Asset[1:])
					if e.rates[strings.ToLower(restricted.Display(a))] > 0 {
						feeOK = true
					}
				}
			}
			if !feeOK {
				reply(nil, "min relay fee not met")
				return
			}
			txid := u.Txid()
			e.broadcastedTxs = append(e.broadcastedTxs, txid)
			e.broadcastedRaw[txid] = u.Tx
			e.txs[txid] = &dvpTxState{inMempool: true, inWallet: true}
			reply(txid, "")

		case "getrawtransaction":
			if ch := e.signedReady; ch != nil {
				e.mu.Unlock()
				<-ch
				e.mu.Lock()
			}
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if e.onGetRawTx != nil {
				e.onGetRawTx(txid)
			}
			if e.rawTxErr != "" {
				reply(nil, e.rawTxErr)
				return
			}
			st := e.txs[txid]
			if st == nil || (st.blockHash == "" && !st.inMempool) {
				reply(nil, "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.")
				return
			}
			res := map[string]interface{}{"txid": txid}
			if st.blockHash != "" {
				res["blockhash"] = st.blockHash
				res["confirmations"] = st.confirmations
			}
			reply(res, "")

		case "getblockheader":
			var bh string
			_ = json.Unmarshal(req.Params[0], &bh)
			blk := e.blocks[bh]
			if blk == nil {
				reply(nil, "Block not found")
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
			if blk.headerDepth != nil {
				hdr["anchordepth"] = *blk.headerDepth
			}
			reply(hdr, "")

		case "getmempoolentry":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			st := e.txs[txid]
			if st == nil || !st.inMempool {
				reply(nil, "Transaction not in mempool")
				return
			}
			reply(map[string]interface{}{"vsize": 350}, "")

		case "abandontransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			e.abandonedCalls = append(e.abandonedCalls, txid)
			st := e.txs[txid]
			if st == nil || !st.inWallet {
				reply(nil, "Invalid or non-wallet transaction id")
				return
			}
			if st.confirmations > 0 || st.inMempool {
				reply(nil, "Transaction not eligible for abandonment")
				return
			}
			st.abandoned = true
			reply(nil, "")

		default:
			reply(nil, "unexpected rpc "+req.Method)
		}
	}))
	t.Cleanup(rpcSrv.Close)

	u, err := url.Parse(rpcSrv.URL)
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
	party := &restricted.Party{
		Node:   &restricted.Node{Chain: xchain.NewChain(xchain.NewRPC(host, port, "u", "p"), "")},
		Policy: restricted.NewPolicy(policySrv.URL),
		AID:    e.makerAID,
		Key:    e.makerKey,
		Asset:  e.assetHex,
	}
	return e, party
}

// runPayerMakerHandshake drives RunMakerRestrictedDvP as a paying maker
// (sell=false) through the courier handshake and invokes onSigned(txid, payKey)
// as soon as the maker signs and sends XcDvpSigned, before returning the maker's
// final result.
func (e *dvpMockEnv) runPayerMakerHandshake(
	t *testing.T,
	party *restricted.Party,
	wait, finalityWait time.Duration,
	onSigned func(txid string, payOutpoint string),
) (string, error) {
	t.Helper()

	payTxid := strings.Repeat("10", 32)
	takerSellTxid := strings.Repeat("20", 32)
	takerFeeTxid := strings.Repeat("30", 32)
	makerFallbackFeeTxid := strings.Repeat("40", 32)

	paySPK := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x55}, 20)...)
	feeSPK := append([]byte{0x51, 0x20}, bytes.Repeat([]byte{0x66}, 32)...)
	takerRecv := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x77}, 20)...)
	takerFeeKey, _ := btcec.NewPrivateKey()
	takerFeeSPK := append([]byte{0x00, 0x14}, btcutil.Hash160(takerFeeKey.PubKey().SerializeCompressed())...)

	e.mu.Lock()
	// Maker's payment coin (Asset B).
	payU := &dvpUTXO{
		txid: payTxid, vout: 0, asset: e.assetBHex, value: 100_000_000,
		spkHex: hex.EncodeToString(paySPK), confirmations: 6, spendable: true,
	}
	e.chainUTXOs[payTxid+":0"] = payU
	e.walletUTXOs[payTxid+":0"] = payU
	// Maker's fallback fee coin (accepted even when prefFeeHex is delisted).
	fbFeeU := &dvpUTXO{
		txid: makerFallbackFeeTxid, vout: 0, asset: e.fallbackFeeHex, value: 5_000_000,
		spkHex: hex.EncodeToString(feeSPK), confirmations: 6, spendable: true,
	}
	e.chainUTXOs[makerFallbackFeeTxid+":0"] = fbFeeU
	e.walletUTXOs[makerFallbackFeeTxid+":0"] = fbFeeU
	// Taker's restricted enclave coin and taker's fee coin.
	e.chainUTXOs[takerSellTxid+":0"] = &dvpUTXO{
		txid: takerSellTxid, vout: 0, asset: e.assetHex, value: 100,
		spkHex: hex.EncodeToString(e.takerEnclave), confirmations: 6,
	}
	e.chainUTXOs[takerFeeTxid+":0"] = &dvpUTXO{
		txid: takerFeeTxid, vout: 0, asset: e.prefFeeHex, value: 1_000_000,
		spkHex: hex.EncodeToString(takerFeeSPK), confirmations: 6,
	}
	e.mu.Unlock()

	mk, _ := btcec.NewPrivateKey()
	tk, _ := btcec.NewPrivateKey()
	mc, err := NewCrypter(mk, tk.PubKey())
	if err != nil {
		t.Fatal(err)
	}
	tc, err := NewCrypter(tk, mk.PubKey())
	if err != nil {
		t.Fatal(err)
	}
	toMaker := make(chan []byte, 16)
	toTaker := make(chan []byte, 16)
	tSend := func(b []byte) error { toMaker <- b; return nil }
	tRecv := chanRecv(toTaker)
	mSend := func(b []byte) error { toTaker <- b; return nil }

	d := &RestrictedDvP{
		Party:          party,
		Crypter:        mc,
		Value:          100,
		Price:          20_000_000,
		AssetB:         e.assetBHex,
		FeeAsset:       e.prefFeeHex,
		RfaPerVb:       2,
		Wait:           wait,
		FinalityWait:   finalityWait,
		MinAnchorDepth: 2,
		Timing:         XcTiming{Poll: 10 * time.Millisecond, TermsReqWait: 5 * time.Second},
		Log:            func(f string, a ...interface{}) { t.Logf(f, a...) },
	}

	e.mu.Lock()
	e.signedReady = make(chan struct{})
	e.mu.Unlock()

	type makerRes struct {
		txid string
		err  error
	}
	done := make(chan makerRes, 1)
	go func() {
		txid, err := RunMakerRestrictedDvP(d, false, nil, toMaker, mSend)
		done <- makerRes{txid, err}
	}()

	// Taker sends dvp_request.
	if err := sendXc(&XcMsg{Type: XcDvpRequest, TakerAID: e.takerAID, SeqAmount: 100}, tc, tSend); err != nil {
		t.Fatal(err)
	}
	// Maker replies dvp_coins.
	cm, err := recvXcType(tRecv, tc, XcDvpCoins, 5*time.Second)
	if err != nil {
		t.Fatalf("recv dvp_coins: %v", err)
	}
	mChange, err := hex.DecodeString(cm.DvpChange)
	if err != nil || len(mChange) == 0 {
		t.Fatalf("bad maker change script: %q %v", cm.DvpChange, err)
	}

	a, _ := restricted.ReverseHex(e.assetHex)
	b, _ := restricted.ReverseHex(e.assetBHex)
	fa, _ := restricted.ReverseHex(e.prefFeeHex)
	u, err := restricted.BuildDvP(restricted.DvP{
		Asset:         a,
		Value:         100,
		AssetB:        b,
		Price:         20_000_000,
		SellerEnclave: e.takerEnclave,
		BuyerEnclave:  e.makerEnclave,
		SellerRecv:    takerRecv,
		SellerCoins:   []restricted.Coin{{Txid: takerSellTxid, Vout: 0, Asset: a, Value: 100, Script: e.takerEnclave}},
		BuyerCoins:    []restricted.Coin{{Txid: payTxid, Vout: 0, Asset: b, Value: 100_000_000, Script: paySPK}},
		BuyerChange:   mChange,
		FeeCoins:      []restricted.Coin{{Txid: takerFeeTxid, Vout: 0, Asset: fa, Value: 1_000_000, Script: takerFeeSPK}},
		FeeAsset:      fa,
		Fee:           3000,
		FeeChange:     takerFeeSPK,
	})
	if err != nil {
		t.Fatalf("BuildDvP: %v", err)
	}
	gen, err := party.Node.Genesis()
	if err != nil {
		t.Fatalf("Genesis: %v", err)
	}
	for i, c := range u.Coins {
		if bytes.Equal(c.Script, takerFeeSPK) {
			w, werr := restricted.SignStandardWalletInput(u, i, takerFeeKey, gen, txscript.SigHashAll)
			if werr != nil {
				t.Fatalf("sign taker fee input: %v", werr)
			}
			u.Tx.Inputs[i].Witness = w
		}
	}
	raw, err := u.Hex()
	if err != nil {
		t.Fatal(err)
	}
	if err := sendXc(&XcMsg{Type: XcDvpTx, DvpTx: raw}, tc, tSend); err != nil {
		t.Fatal(err)
	}
	sm, err := recvXcType(tRecv, tc, XcDvpSigned, 5*time.Second)
	if err != nil {
		t.Fatalf("recv dvp_signed: %v", err)
	}
	if sm.DvpTx == "" {
		t.Fatal("maker returned empty signed dvp_tx")
	}
	if onSigned != nil {
		onSigned(u.Txid(), payTxid+":0")
	}
	close(e.signedReady)
	res := <-done
	return res.txid, res.err
}

// runSellerMakerHandshake drives RunMakerRestrictedDvP as a selling maker
// (sell=true) through the courier handshake and invokes onSigned(txid) before
// releasing the maker's polling loop.
func (e *dvpMockEnv) runSellerMakerHandshake(
	t *testing.T,
	party *restricted.Party,
	expiry, wait, finalityWait time.Duration,
	onSigned func(txid string),
) (string, error) {
	t.Helper()

	sellTxid := strings.Repeat("50", 32)
	takerPayTxid := strings.Repeat("60", 32)
	takerFeeTxid := strings.Repeat("70", 32)
	makerRecv := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x91}, 20)...)
	takerPayKey, _ := btcec.NewPrivateKey()
	takerFeeKey, _ := btcec.NewPrivateKey()
	takerPaySPK := append([]byte{0x00, 0x14}, btcutil.Hash160(takerPayKey.PubKey().SerializeCompressed())...)
	takerFeeSPK := append([]byte{0x00, 0x14}, btcutil.Hash160(takerFeeKey.PubKey().SerializeCompressed())...)

	e.mu.Lock()
	e.chainUTXOs[sellTxid+":0"] = &dvpUTXO{
		txid: sellTxid, vout: 0, asset: e.assetHex, value: 100,
		spkHex: hex.EncodeToString(e.makerEnclave), confirmations: 6,
	}
	e.chainUTXOs[takerPayTxid+":0"] = &dvpUTXO{
		txid: takerPayTxid, vout: 0, asset: e.assetBHex, value: 100_000_000,
		spkHex: hex.EncodeToString(takerPaySPK), confirmations: 6,
	}
	e.chainUTXOs[takerFeeTxid+":0"] = &dvpUTXO{
		txid: takerFeeTxid, vout: 0, asset: e.prefFeeHex, value: 1_000_000,
		spkHex: hex.EncodeToString(takerFeeSPK), confirmations: 6,
	}
	e.signedReady = make(chan struct{})
	e.mu.Unlock()

	mk, _ := btcec.NewPrivateKey()
	tk, _ := btcec.NewPrivateKey()
	mc, err := NewCrypter(mk, tk.PubKey())
	if err != nil {
		t.Fatal(err)
	}
	tc, err := NewCrypter(tk, mk.PubKey())
	if err != nil {
		t.Fatal(err)
	}
	toMaker := make(chan []byte, 16)
	toTaker := make(chan []byte, 16)
	tSend := func(b []byte) error { toMaker <- b; return nil }
	tRecv := chanRecv(toTaker)
	mSend := func(b []byte) error { toTaker <- b; return nil }

	d := &RestrictedDvP{
		Party:          party,
		Crypter:        mc,
		Value:          100,
		Price:          20_000_000,
		AssetB:         e.assetBHex,
		FeeAsset:       e.prefFeeHex,
		RfaPerVb:       2,
		Expiry:         expiry,
		Wait:           wait,
		FinalityWait:   finalityWait,
		MinAnchorDepth: 2,
		Timing:         XcTiming{Poll: 10 * time.Millisecond, TermsReqWait: 5 * time.Second},
		Log:            func(f string, a ...interface{}) { t.Logf(f, a...) },
	}

	type makerRes struct {
		txid string
		err  error
	}
	done := make(chan makerRes, 1)
	go func() {
		txid, err := RunMakerRestrictedDvP(d, true, makerRecv, toMaker, mSend)
		done <- makerRes{txid, err}
	}()

	if err := sendXc(&XcMsg{Type: XcDvpRequest, TakerAID: e.takerAID, SeqAmount: 100}, tc, tSend); err != nil {
		t.Fatal(err)
	}
	if _, err := recvXcType(tRecv, tc, XcDvpCoins, 5*time.Second); err != nil {
		t.Fatalf("recv dvp_coins: %v", err)
	}
	a, _ := restricted.ReverseHex(e.assetHex)
	b, _ := restricted.ReverseHex(e.assetBHex)
	fa, _ := restricted.ReverseHex(e.prefFeeHex)
	u, err := restricted.BuildDvP(restricted.DvP{
		Asset:         a,
		Value:         100,
		AssetB:        b,
		Price:         20_000_000,
		SellerEnclave: e.makerEnclave,
		BuyerEnclave:  e.takerEnclave,
		SellerRecv:    makerRecv,
		SellerCoins:   []restricted.Coin{{Txid: sellTxid, Vout: 0, Asset: a, Value: 100, Script: e.makerEnclave}},
		BuyerCoins:    []restricted.Coin{{Txid: takerPayTxid, Vout: 0, Asset: b, Value: 100_000_000, Script: takerPaySPK}},
		BuyerChange:   takerPaySPK,
		FeeCoins:      []restricted.Coin{{Txid: takerFeeTxid, Vout: 0, Asset: fa, Value: 1_000_000, Script: takerFeeSPK}},
		FeeAsset:      fa,
		Fee:           3000,
		FeeChange:     takerFeeSPK,
	})
	if err != nil {
		t.Fatalf("BuildDvP: %v", err)
	}
	gen, err := party.Node.Genesis()
	if err != nil {
		t.Fatalf("Genesis: %v", err)
	}
	var popCoins []restricted.Coin
	for _, c := range u.Coins {
		if c.Asset != a {
			popCoins = append(popCoins, c)
		}
	}
	uPop, err := restricted.BuildDvPPopTx(popCoins, u.Txid())
	if err != nil {
		t.Fatalf("BuildDvPPopTx: %v", err)
	}
	for i, c := range uPop.Coins {
		var k *btcec.PrivateKey
		if bytes.Equal(c.Script, takerPaySPK) {
			k = takerPayKey
		} else if bytes.Equal(c.Script, takerFeeSPK) {
			k = takerFeeKey
		}
		if k != nil {
			w, werr := restricted.SignStandardWalletInput(uPop, i, k, gen, txscript.SigHashAll)
			if werr != nil {
				t.Fatalf("sign taker pop input %d: %v", i, werr)
			}
			uPop.Tx.Inputs[i].Witness = w
		}
	}
	raw, err := u.Hex()
	if err != nil {
		t.Fatal(err)
	}
	rawPop, err := uPop.Hex()
	if err != nil {
		t.Fatal(err)
	}
	if err := sendXc(&XcMsg{Type: XcDvpTx, DvpTx: raw, DvpPopTx: rawPop}, tc, tSend); err != nil {
		t.Fatal(err)
	}
	sm, err := recvXcType(tRecv, tc, XcDvpSigned, 5*time.Second)
	if err != nil {
		t.Fatalf("recv dvp_signed: %v", err)
	}
	if len(sm.UserSigs) == 0 {
		t.Fatal("seller returned no user sigs")
	}
	if onSigned != nil {
		onSigned(u.Txid())
	}
	close(e.signedReady)
	res := <-done
	return res.txid, res.err
}

// 1. A 1-confirmation trade whose block is NOT yet certified or whose anchor
// is NOT yet buried MUST NOT be reported final (returns ErrDvPPending, never
// nil, and never attempts to respend while confirmed).
func TestRestrictedDvPUnfinalizedBlockNotReportedFinal(t *testing.T) {
	t.Run("1-conf uncertified block", func(t *testing.T) {
		e, party := newDvPMockEnv(t)
		txid, err := e.runPayerMakerHandshake(t, party, 200*time.Millisecond, 200*time.Millisecond, func(tradeTxid, payKey string) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.blocks["b1"] = &dvpBlockState{height: 100, confirmations: 1, anchorHeight: 500, certified: false}
			e.txs[tradeTxid] = &dvpTxState{blockHash: "b1", confirmations: 1, inWallet: true}
			e.anchorHeight = 505 // anchor buried, but block is NOT certified
		})
		if err == nil || !errors.Is(err, ErrDvPPending) || txid != "" {
			t.Fatalf("want ErrDvPPending for uncertified 1-conf block, got txid=%q err=%v", txid, err)
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		if len(e.broadcastedTxs) != 0 {
			t.Fatalf("must not respend a confirmed trade, broadcast=%v", e.broadcastedTxs)
		}
		if len(e.abandonedCalls) != 0 {
			t.Fatalf("must not abandon a confirmed trade, abandoned=%v", e.abandonedCalls)
		}
	})

	t.Run("1-conf certified block with unburied anchor", func(t *testing.T) {
		e, party := newDvPMockEnv(t)
		txid, err := e.runPayerMakerHandshake(t, party, 200*time.Millisecond, 200*time.Millisecond, func(tradeTxid, payKey string) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.blocks["b1"] = &dvpBlockState{height: 100, confirmations: 1, anchorHeight: 500, certified: true}
			e.txs[tradeTxid] = &dvpTxState{blockHash: "b1", confirmations: 1, inWallet: true}
			e.anchorHeight = 501 // depth 1 < required 2
		})
		if err == nil || !errors.Is(err, ErrDvPPending) || txid != "" {
			t.Fatalf("want ErrDvPPending for shallow anchor (depth 1 < 2), got txid=%q err=%v", txid, err)
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		if len(e.broadcastedTxs) != 0 {
			t.Fatalf("must not respend a confirmed trade, broadcast=%v", e.broadcastedTxs)
		}
	})
}

// 2. A trade confirmed in a certified block whose Bitcoin anchor reaches the
// required burial depth IS reported final cleanly.
func TestRestrictedDvPCertifiedAndBuriedReportedFinal(t *testing.T) {
	e, party := newDvPMockEnv(t)
	var tradeID string
	polls := 0
	e.onGetRawTx = func(txid string) {
		if txid != tradeID {
			return
		}
		polls++
		switch polls {
		case 1:
			// First poll: 1 confirmation, uncertified, anchor depth 0.
			e.blocks["b1"] = &dvpBlockState{height: 100, confirmations: 1, anchorHeight: 500, certified: false}
			e.txs[tradeID] = &dvpTxState{blockHash: "b1", confirmations: 1, inWallet: true}
			e.anchorHeight = 500
		case 2:
			// Second poll: certified, anchor depth 1 (still not final).
			e.blocks["b1"].confirmations = 2
			e.blocks["b1"].certified = true
			e.txs[tradeID].confirmations = 2
			e.anchorHeight = 501
		case 3:
			// Third poll: certified and anchor depth 2 -> FINAL.
			posFinal := true
			depth := int64(2)
			e.blocks["b1"].confirmations = 3
			e.blocks["b1"].posFinal = &posFinal
			e.blocks["b1"].headerDepth = &depth
			e.txs[tradeID].confirmations = 3
			e.anchorHeight = 502
		}
	}

	got, err := e.runPayerMakerHandshake(t, party, 2*time.Second, 2*time.Second, func(txid, _ string) {
		e.mu.Lock()
		tradeID = txid
		e.mu.Unlock()
	})
	if err != nil {
		t.Fatalf("expected final trade, got err=%v", err)
	}
	if got != tradeID {
		t.Fatalf("got txid %q, want %q", got, tradeID)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if polls < 3 {
		t.Fatalf("reported final too early at poll %d (want >= 3)", polls)
	}
	if len(e.broadcastedTxs) != 0 {
		t.Fatalf("unexpected respend on finalizing trade: %v", e.broadcastedTxs)
	}
}

// 3. A trade un-mined by a reorg and evicted from mempool (e.g. while its
// preferred fee asset is delisted) triggers payer abandontransaction + respend
// home (falling back to an accepted fee asset), waits for respend finality,
// and does NOT report the trade done.
func TestRestrictedDvPReorgAndEvictionTriggersRespendAndAbandon(t *testing.T) {
	e, party := newDvPMockEnv(t)
	var tradeID string
	var payOutpoint string
	tradePolls := 0
	respendPolls := 0

	e.onGetRawTx = func(txid string) {
		if txid == tradeID {
			tradePolls++
			switch tradePolls {
			case 1:
				// Confirmed at 1 conf, not yet certified/buried; wallet hides pay coin behind trade.
				e.blocks["b1"] = &dvpBlockState{height: 100, confirmations: 1, anchorHeight: 500, certified: false}
				e.txs[tradeID] = &dvpTxState{blockHash: "b1", confirmations: 1, inWallet: true}
				if u := e.walletUTXOs[payOutpoint]; u != nil {
					u.hiddenByTx = tradeID
				}
			case 2:
				// Anchor reorg disconnects b1 AND fee asset delisting evicts trade from mempool.
				e.blocks["b1"].confirmations = -1
				e.txs[tradeID].confirmations = 0
				e.txs[tradeID].inMempool = false
				delete(e.rates, e.prefFeeHex) // preferred fee asset no longer accepted
			}
			return
		}
		// Advance the respend transaction from mempool -> 1-conf uncertified -> certified & buried.
		if len(e.broadcastedTxs) > 0 && txid == e.broadcastedTxs[0] {
			respendPolls++
			switch respendPolls {
			case 1:
				// Still unfinalized at 1 conf: must not stop early.
				e.blocks["b2"] = &dvpBlockState{height: 101, confirmations: 1, anchorHeight: 500, certified: false}
				e.txs[txid].blockHash = "b2"
				e.txs[txid].confirmations = 1
				e.txs[txid].inMempool = false
			case 2:
				// Certified and anchor-buried -> respend is FINAL.
				e.blocks["b2"].confirmations = 3
				e.blocks["b2"].certified = true
				e.txs[txid].confirmations = 3
				e.anchorHeight = 502
			}
		}
	}

	got, err := e.runPayerMakerHandshake(t, party, 2*time.Second, 2*time.Second, func(txid, payKey string) {
		e.mu.Lock()
		tradeID = txid
		payOutpoint = payKey
		e.mu.Unlock()
	})
	if err == nil || got != "" {
		t.Fatalf("evicted trade must NOT be reported done: txid=%q err=%v", got, err)
	}
	if errors.Is(err, ErrDvPPending) {
		t.Fatalf("finalized respend should return terminal respend error, got pending: %v", err)
	}
	if !strings.Contains(err.Error(), "respent home") {
		t.Fatalf("expected 'respent home' error, got: %v", err)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.abandonedCalls) == 0 || e.abandonedCalls[0] != tradeID {
		t.Fatalf("expected abandontransaction(%s), got %v", tradeID, e.abandonedCalls)
	}
	if !e.txs[tradeID].abandoned {
		t.Fatal("evicted trade was not marked abandoned in wallet")
	}
	if len(e.broadcastedTxs) != 1 {
		t.Fatalf("expected 1 respend tx broadcast, got %d", len(e.broadcastedTxs))
	}
	if respendPolls < 2 {
		t.Fatalf("respend returned before finality (polls=%d, want >= 2)", respendPolls)
	}
	// Verify the respend spent the maker's payment coin and paid fee in the fallback asset.
	rtTx := e.broadcastedRaw[e.broadcastedTxs[0]]
	spendsPay := false
	for _, in := range rtTx.Inputs {
		op := restricted.InputOutpoint(in)
		if fmt.Sprintf("%s:%d", strings.ToLower(op.Txid), op.Vout) == payOutpoint {
			spendsPay = true
		}
	}
	if !spendsPay {
		t.Fatalf("respend tx %s did not spend payer coin %s", e.broadcastedTxs[0], payOutpoint)
	}
	feeInFallback := false
	for _, o := range rtTx.Outputs {
		if len(o.Script) == 0 && len(o.Asset) == 33 && o.Asset[0] == 1 {
			var a [32]byte
			copy(a[:], o.Asset[1:])
			if strings.ToLower(restricted.Display(a)) == e.fallbackFeeHex {
				feeInFallback = true
			}
		}
	}
	if !feeInFallback {
		t.Fatalf("respend tx %s did not fall back to accepted fee asset %s", e.broadcastedTxs[0], e.fallbackFeeHex)
	}
}

// 4. A trade un-mined by a reorg that returns to the mempool (not evicted) and
// is then re-mined in a certified, anchor-buried block IS reported final without
// respending.
func TestRestrictedDvPReorgBackToMempoolThenReminedFinal(t *testing.T) {
	e, party := newDvPMockEnv(t)
	var tradeID string
	polls := 0
	e.onGetRawTx = func(txid string) {
		if txid != tradeID {
			return
		}
		polls++
		switch polls {
		case 1:
			e.blocks["b1"] = &dvpBlockState{height: 100, confirmations: 1, anchorHeight: 500, certified: false}
			e.txs[tradeID] = &dvpTxState{blockHash: "b1", confirmations: 1, inWallet: true}
		case 2:
			// Reorg un-mines b1, trade returns to mempool.
			e.blocks["b1"].confirmations = -1
			e.txs[tradeID].confirmations = 0
			e.txs[tradeID].inMempool = true
		case 3:
			// Re-mined in b2, certified & anchor buried.
			e.blocks["b2"] = &dvpBlockState{height: 100, confirmations: 3, anchorHeight: 501, certified: true}
			e.txs[tradeID].blockHash = "b2"
			e.txs[tradeID].confirmations = 3
			e.txs[tradeID].inMempool = false
			e.anchorHeight = 503
		}
	}

	got, err := e.runPayerMakerHandshake(t, party, 2*time.Second, 2*time.Second, func(txid, _ string) {
		e.mu.Lock()
		tradeID = txid
		e.mu.Unlock()
	})
	if err != nil || got != tradeID {
		t.Fatalf("expected remined trade final, got txid=%q err=%v", got, err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.broadcastedTxs) != 0 {
		t.Fatalf("must not respend trade that stayed in mempool: %v", e.broadcastedTxs)
	}
}

// 5. Respend broadcast failure unlocks temporary fee coins cleanly and does NOT
// silently declare the trade done.
func TestRestrictedDvPRespendBroadcastFailureUnlocksFeeCoinsAndStaysPending(t *testing.T) {
	e, party := newDvPMockEnv(t)
	var tradeID string
	var payOutpoint string
	polls := 0

	e.onGetRawTx = func(txid string) {
		if txid != tradeID {
			return
		}
		polls++
		switch polls {
		case 1:
			e.blocks["b1"] = &dvpBlockState{height: 100, confirmations: 1, anchorHeight: 500, certified: false}
			e.txs[tradeID] = &dvpTxState{blockHash: "b1", confirmations: 1, inWallet: true}
			if u := e.walletUTXOs[payOutpoint]; u != nil {
				u.hiddenByTx = tradeID
			}
		case 2:
			// Reorg + eviction, preferred fee asset delisted, AND respend broadcast refused.
			e.blocks["b1"].confirmations = -1
			e.txs[tradeID].confirmations = 0
			e.txs[tradeID].inMempool = false
			delete(e.rates, e.prefFeeHex)
			e.broadcastErr = "min relay fee not met"
		}
	}

	got, err := e.runPayerMakerHandshake(t, party, 2*time.Second, 2*time.Second, func(txid, payKey string) {
		e.mu.Lock()
		tradeID = txid
		payOutpoint = payKey
		e.mu.Unlock()
	})
	if err == nil || got != "" {
		t.Fatalf("respend broadcast failure must NOT declare trade done: txid=%q err=%v", got, err)
	}
	if !errors.Is(err, ErrDvPPending) {
		t.Fatalf("respend broadcast failure must return ErrDvPPending, got: %v", err)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.locked) != 0 {
		t.Fatalf("respend broadcast failure leaked locked coins: %v", e.locked)
	}
	if e.tempLockCalls == 0 {
		t.Fatal("expected respend to acquire a temporary lock on fallback fee coin")
	}
	// RunMakerRestrictedDvP locks mine once persistently (and unlocks on defer);
	// Respend itself must NOT acquire any persistent lock.
	if e.persistLockCalls != 1 {
		t.Fatalf("expected only 1 persistent lock call (for maker's payment coin), got %d", e.persistLockCalls)
	}
}

// 6. A transient RPC error while polling does NOT falsely look like eviction
// and does NOT trigger abandon or respend.
func TestRestrictedDvPTransientRPCErrorDoesNotTriggerFalseEviction(t *testing.T) {
	e, party := newDvPMockEnv(t)
	var tradeID string
	polls := 0

	e.onGetRawTx = func(txid string) {
		if txid != tradeID {
			return
		}
		polls++
		switch polls {
		case 1:
			e.blocks["b1"] = &dvpBlockState{height: 100, confirmations: 1, anchorHeight: 500, certified: false}
			e.txs[tradeID] = &dvpTxState{blockHash: "b1", confirmations: 1, inWallet: true}
		case 2:
			// Transient RPC error on poll 2.
			e.rawTxErr = "work queue depth exceeded"
		default:
			// RPC recovers and block finalizes.
			e.rawTxErr = ""
			e.blocks["b1"].confirmations = 3
			e.blocks["b1"].certified = true
			e.txs[tradeID].confirmations = 3
			e.anchorHeight = 502
		}
	}

	got, err := e.runPayerMakerHandshake(t, party, 2*time.Second, 2*time.Second, func(txid, _ string) {
		e.mu.Lock()
		tradeID = txid
		e.mu.Unlock()
	})
	if err != nil || got != tradeID {
		t.Fatalf("expected trade to finalize after transient RPC error, got txid=%q err=%v", got, err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.broadcastedTxs) != 0 || len(e.abandonedCalls) != 0 {
		t.Fatalf("transient RPC error must not trigger respend/abandon: broadcast=%v abandoned=%v", e.broadcastedTxs, e.abandonedCalls)
	}
}

// 7. Seller-side finality and expiry safety: an unfinalized 1-conf block stays
// pending, a trade whose signatures have not yet expired stays pending when
// Wait < Expiry, and a certified + anchor-buried block reports final cleanly.
func TestRestrictedDvPSellerFinalityAndExpiry(t *testing.T) {
	t.Run("seller 1-conf uncertified stays pending", func(t *testing.T) {
		e, party := newDvPMockEnv(t)
		got, err := e.runSellerMakerHandshake(t, party, 5*time.Minute, 150*time.Millisecond, 150*time.Millisecond, func(txid string) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.blocks["b1"] = &dvpBlockState{height: 100, confirmations: 1, anchorHeight: 500, certified: false}
			e.txs[txid] = &dvpTxState{blockHash: "b1", confirmations: 1}
			e.anchorHeight = 505
		})
		if err == nil || !errors.Is(err, ErrDvPPending) || got != "" {
			t.Fatalf("want ErrDvPPending for uncertified seller trade, got txid=%q err=%v", got, err)
		}
	})

	t.Run("seller absent before signature expiry stays pending", func(t *testing.T) {
		e, party := newDvPMockEnv(t)
		got, err := e.runSellerMakerHandshake(t, party, 5*time.Minute, 100*time.Millisecond, 100*time.Millisecond, nil)
		if err == nil || !errors.Is(err, ErrDvPPending) || got != "" {
			t.Fatalf("want ErrDvPPending when Wait < Expiry and tx absent, got txid=%q err=%v", got, err)
		}
	})

	t.Run("seller certified and buried reports final", func(t *testing.T) {
		e, party := newDvPMockEnv(t)
		var tradeID string
		got, err := e.runSellerMakerHandshake(t, party, 5*time.Minute, 2*time.Second, 2*time.Second, func(txid string) {
			e.mu.Lock()
			defer e.mu.Unlock()
			tradeID = txid
			e.blocks["b1"] = &dvpBlockState{height: 100, confirmations: 3, anchorHeight: 500, certified: true}
			e.txs[txid] = &dvpTxState{blockHash: "b1", confirmations: 3}
			e.anchorHeight = 502
		})
		if err != nil || got != tradeID {
			t.Fatalf("want final seller trade %q, got txid=%q err=%v", tradeID, got, err)
		}
	})
}
