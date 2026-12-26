package restricted

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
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

type fakeUTXO struct {
	Txid          string
	Vout          uint32
	Asset         string // display hex
	Value         uint64 // atoms
	ScriptPubKey  string // hex
	Spendable     bool
	Confirmations int64
	Safe          bool // mirrors Sequentia wallet IsTrusted / safe flag
	AmountBlind   string
	AssetBlind    string
}

type fakeSeqNode struct {
	mu sync.Mutex

	medianTime int64
	rates      map[string]int64
	ratesErr   string
	labels     map[string]string
	labelsErr  string

	// chainUTXOs backs gettxout (key: "txid:vout").
	chainUTXOs map[string]*fakeUTXO
	// walletUTXOs backs listunspent (excluding locked ones).
	walletUTXOs map[string]*fakeUTXO
	// locked tracks locked outpoints ("txid:vout" -> persistent bool).
	locked map[string]bool

	// mempool and rawTxs back getrawmempool and getrawtransaction for spend-following tests.
	mempool []string
	rawTxs  map[string]map[string]interface{}

	changeScripts []string
	nextChange    int

	// Fault injection hooks.
	medianTimeErr       string
	newAddrErr          string
	signErr             string
	unsignable          map[string]bool // outpoints that fail wallet signing individually
	onSign              func()          // optional hook invoked without f.mu during signrawtransactionwithwallet
	partialSign         bool            // leave fee inputs unsigned with RPC errors
	partialPopulatedErr bool            // populate partial witness AND return RPC error
	oversizedWitness    int             // extra witness bytes on fee inputs to test post-sign bump
	broadcastErr        string
	unlockErr           string

	// Minimum fee rate enforced by fake broadcaster (rfa/vB, 0 disables check).
	minRelayRfaPerVb uint64

	// Recorded RPC activity.
	broadcastTxs     []*transaction.Transaction
	broadcastRaw     []string
	rpcCalls         map[string]int
	lockCalls        int
	tempLockCalls    int
	persistLockCalls int
	unlockCalls      int
}

func newFakeSeqNode(medianTime int64) *fakeSeqNode {
	return &fakeSeqNode{
		medianTime:       medianTime,
		rates:            map[string]int64{},
		labels:           map[string]string{},
		chainUTXOs:       map[string]*fakeUTXO{},
		walletUTXOs:      map[string]*fakeUTXO{},
		locked:           map[string]bool{},
		minRelayRfaPerVb: 2,
		rpcCalls:         map[string]int{},
		rawTxs:           map[string]map[string]interface{}{},
	}
}

func (f *fakeSeqNode) addChainUTXO(c Coin) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := outpointKey(c.Txid, c.Vout)
	f.chainUTXOs[k] = &fakeUTXO{
		Txid:         c.Txid,
		Vout:         c.Vout,
		Asset:        Display(c.Asset),
		Value:        c.Value,
		ScriptPubKey: hex.EncodeToString(c.Script),
	}
}

func (f *fakeSeqNode) addWalletUTXO(u fakeUTXO) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := outpointKey(u.Txid, u.Vout)
	cp := u
	if cp.Confirmations >= 1 {
		cp.Safe = true
	}
	f.walletUTXOs[k] = &cp
	f.chainUTXOs[k] = &cp
}

func (f *fakeSeqNode) lockCoin(c Coin, persistent bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.locked[outpointKey(c.Txid, c.Vout)] = persistent
}

func (f *fakeSeqNode) isLocked(txid string, vout uint32) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.locked[outpointKey(txid, vout)]
	return ok
}

func (f *fakeSeqNode) lockedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.locked)
}

func formatAtoms(v uint64) json.Number {
	return json.Number(fmt.Sprintf("%d.%08d", v/100_000_000, v%100_000_000))
}

func p2trSPK(tag byte) []byte {
	return append([]byte{0x51, 0x20}, bytes.Repeat([]byte{tag}, 32)...)
}

func p2wpkhSPK(tag byte) []byte {
	return append([]byte{0x00, 0x14}, bytes.Repeat([]byte{tag}, 20)...)
}

func p2shSPK(tag byte) []byte {
	b := append([]byte{0xa9, 0x14}, bytes.Repeat([]byte{tag}, 20)...)
	return append(b, 0x87)
}

func p2pkhSPK(tag byte) []byte {
	b := append([]byte{0x76, 0xa9, 0x14}, bytes.Repeat([]byte{tag}, 20)...)
	return append(b, 0x88, 0xac)
}

func (f *fakeSeqNode) start(t *testing.T) (*xchain.Chain, func()) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
			ID     interface{}       `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		reply := func(res interface{}, errMsg string) {
			w.Header().Set("Content-Type", "application/json")
			if errMsg != "" {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id":    req.ID,
					"error": map[string]interface{}{"code": -1, "message": errMsg},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":     req.ID,
				"result": res,
			})
		}

		f.mu.Lock()
		defer f.mu.Unlock()
		f.rpcCalls[req.Method]++

		switch req.Method {
		case "getblockchaininfo":
			if f.medianTimeErr != "" {
				reply(nil, f.medianTimeErr)
				return
			}
			reply(map[string]interface{}{"mediantime": f.medianTime}, "")

		case "getfeeexchangerates":
			if f.ratesErr != "" {
				reply(nil, f.ratesErr)
				return
			}
			reply(f.rates, "")

		case "dumpassetlabels":
			if f.labelsErr != "" {
				reply(nil, f.labelsErr)
				return
			}
			reply(f.labels, "")

		case "gettxout":
			var txid string
			var vout uint32
			_ = json.Unmarshal(req.Params[0], &txid)
			_ = json.Unmarshal(req.Params[1], &vout)
			u := f.chainUTXOs[outpointKey(txid, vout)]
			if u == nil {
				reply(nil, "")
				return
			}
			reply(map[string]interface{}{
				"value": formatAtoms(u.Value),
				"asset": u.Asset,
				"scriptPubKey": map[string]interface{}{
					"hex": u.ScriptPubKey,
				},
			}, "")

		case "listunspent":
			minconf := int64(1)
			includeUnsafe := true
			if len(req.Params) >= 1 {
				_ = json.Unmarshal(req.Params[0], &minconf)
			}
			if len(req.Params) >= 4 {
				_ = json.Unmarshal(req.Params[3], &includeUnsafe)
			}
			var out []map[string]interface{}
			for k, u := range f.walletUTXOs {
				if _, isLocked := f.locked[k]; isLocked {
					continue
				}
				if u.Confirmations < minconf {
					continue
				}
				if !includeUnsafe && !u.Safe {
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
					"safe":          u.Safe,
					"amountblinder": u.AmountBlind,
					"assetblinder":  u.AssetBlind,
				})
			}
			if out == nil {
				out = []map[string]interface{}{}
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
				f.unlockCalls++
				if f.unlockErr != "" {
					reply(nil, f.unlockErr)
					return
				}
				for _, op := range ops {
					k := outpointKey(op.Txid, op.Vout)
					if _, isLocked := f.locked[k]; !isLocked {
						reply(nil, "Invalid parameter, expected locked output")
						return
					}
					delete(f.locked, k)
				}
			} else {
				f.lockCalls++
				if persistent {
					f.persistLockCalls++
				} else {
					f.tempLockCalls++
				}
				for _, op := range ops {
					k := outpointKey(op.Txid, op.Vout)
					if _, already := f.locked[k]; already && !persistent {
						reply(nil, "Invalid parameter, output already locked")
						return
					}
					f.locked[k] = persistent
				}
			}
			reply(true, "")

		case "getnewaddress":
			if f.newAddrErr != "" {
				reply(nil, f.newAddrErr)
				return
			}
			idx := f.nextChange
			f.nextChange++
			reply(fmt.Sprintf("chg_%d", idx), "")

		case "validateaddress":
			var addr string
			_ = json.Unmarshal(req.Params[0], &addr)
			idx := 0
			if strings.HasPrefix(addr, "chg_") {
				idx, _ = strconv.Atoi(strings.TrimPrefix(addr, "chg_"))
			}
			spk := ""
			if idx < len(f.changeScripts) {
				spk = f.changeScripts[idx]
			} else {
				b := make([]byte, 22)
				b[0], b[1] = 0x00, 0x14
				b[21] = byte(idx + 1)
				spk = hex.EncodeToString(b)
			}
			reply(map[string]interface{}{"isvalid": true, "scriptPubKey": spk}, "")

		case "signrawtransactionwithwallet":
			if hook := f.onSign; hook != nil {
				f.mu.Unlock()
				hook()
				f.mu.Lock()
			}
			if f.signErr != "" {
				reply(nil, f.signErr)
				return
			}
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			tx, err := txFromHex(rawHex)
			if err != nil {
				reply(nil, err.Error())
				return
			}
			if len(f.unsignable) > 0 {
				var errs []map[string]interface{}
				for i := 1; i < len(tx.Inputs); i++ {
					op := InputOutpoint(tx.Inputs[i])
					if f.unsignable[outpointKey(op.Txid, op.Vout)] {
						errs = append(errs, map[string]interface{}{
							"txid":  op.Txid,
							"vout":  op.Vout,
							"error": "missing private key",
						})
					}
				}
				if len(errs) > 0 {
					outHex, _ := tx.ToHex()
					reply(map[string]interface{}{"hex": outHex, "complete": false, "errors": errs}, "")
					return
				}
			}
			if f.partialSign || f.partialPopulatedErr {
				var errs []map[string]interface{}
				for i := 1; i < len(tx.Inputs); i++ {
					op := InputOutpoint(tx.Inputs[i])
					if f.partialPopulatedErr {
						// Simulate partially populated multisig / redeemScript with signing error.
						tx.Inputs[i].Witness = [][]byte{bytes.Repeat([]byte{0xbb}, 32)}
					}
					errs = append(errs, map[string]interface{}{
						"txid":  op.Txid,
						"vout":  op.Vout,
						"error": "missing private key",
					})
				}
				outHex, _ := tx.ToHex()
				reply(map[string]interface{}{"hex": outHex, "complete": false, "errors": errs}, "")
				return
			}
			// Sign every unsigned input realistically according to its prevout script type.
			for i, in := range tx.Inputs {
				if len(in.Witness) > 0 || len(in.Script) > 0 {
					continue
				}
				op := InputOutpoint(in)
				u := f.chainUTXOs[outpointKey(op.Txid, op.Vout)]
				var spk []byte
				if u != nil {
					spk, _ = hex.DecodeString(u.ScriptPubKey)
				}
				switch {
				case len(spk) == 34 && spk[0] == 0x51 && spk[1] == 0x20: // P2TR keypath
					tx.Inputs[i].Witness = [][]byte{bytes.Repeat([]byte{0xaa}, 64)}
				case len(spk) == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87: // P2SH-P2WPKH
					tx.Inputs[i].Script = append([]byte{0x16, 0x00, 0x14}, bytes.Repeat([]byte{0xab}, 20)...)
					tx.Inputs[i].Witness = [][]byte{bytes.Repeat([]byte{0xaa}, 72), bytes.Repeat([]byte{0x02}, 33)}
				case len(spk) == 25 && spk[0] == 0x76 && spk[1] == 0xa9: // P2PKH
					sig := append([]byte{0x48}, bytes.Repeat([]byte{0xaa}, 72)...)
					pub := append([]byte{0x21}, bytes.Repeat([]byte{0x02}, 33)...)
					tx.Inputs[i].Script = append(sig, pub...)
				default: // P2WPKH
					tx.Inputs[i].Witness = [][]byte{bytes.Repeat([]byte{0xaa}, 72), bytes.Repeat([]byte{0x02}, 33)}
				}
				if f.oversizedWitness > 0 {
					tx.Inputs[i].Witness = append(tx.Inputs[i].Witness, bytes.Repeat([]byte{0xcc}, f.oversizedWitness))
				}
			}
			signedHex, err := tx.ToHex()
			if err != nil {
				reply(nil, err.Error())
				return
			}
			reply(map[string]interface{}{"hex": signedHex, "complete": true}, "")

		case "sendrawtransaction":
			if f.broadcastErr != "" {
				reply(nil, f.broadcastErr)
				return
			}
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			tx, err := txFromHex(rawHex)
			if err != nil {
				reply(nil, err.Error())
				return
			}
			// Verify every input is signed and exists in UTXO set, and sum inputs per asset.
			inSum := map[string]uint64{}
			for i, in := range tx.Inputs {
				if len(in.Witness) == 0 && len(in.Script) == 0 {
					reply(nil, fmt.Sprintf("unsigned input %d", i))
					return
				}
				op := InputOutpoint(in)
				u := f.chainUTXOs[outpointKey(op.Txid, op.Vout)]
				if u == nil {
					reply(nil, "bad-txns-inputs-missingorspent")
					return
				}
				inSum[strings.ToLower(u.Asset)] += u.Value
			}
			// Verify explicit asset conservation and single accepted fee output.
			outSum := map[string]uint64{}
			var feeAsset string
			var feeValue uint64
			feeOutputs := 0
			for _, o := range tx.Outputs {
				if len(o.Asset) != 33 || o.Asset[0] != 1 {
					reply(nil, "non-explicit asset output")
					return
				}
				v, ok := explicitValue(o.Value)
				if !ok || v == 0 {
					reply(nil, "invalid output value")
					return
				}
				var a [32]byte
				copy(a[:], o.Asset[1:])
				ah := strings.ToLower(Display(a))
				outSum[ah] += v
				if len(o.Script) == 0 {
					feeOutputs++
					feeAsset = ah
					feeValue = v
				}
			}
			if feeOutputs != 1 {
				reply(nil, "bad-txns-fee-outputs")
				return
			}
			if len(inSum) != len(outSum) {
				reply(nil, "bad-txns-in-belowout")
				return
			}
			for a, iv := range inSum {
				if outSum[a] != iv {
					reply(nil, fmt.Sprintf("asset %s unbalanced: in=%d out=%d", a, iv, outSum[a]))
					return
				}
			}
			// Verify fee asset is accepted and actual virtual size meets minRelayRfaPerVb.
			var feeRate uint64
			for k, r := range f.rates {
				if r <= 0 {
					continue
				}
				id := strings.ToLower(k)
				if mapped, ok := f.labels[k]; ok {
					id = strings.ToLower(mapped)
				}
				if id == feeAsset {
					feeRate = uint64(r)
					break
				}
			}
			if feeRate == 0 {
				reply(nil, "min relay fee not met")
				return
			}
			if f.minRelayRfaPerVb > 0 {
				vsize := uint64(tx.VirtualSize())
				minFee, err := feeAtomsForRate(feeRate, vsize, f.minRelayRfaPerVb)
				if err != nil || feeValue < minFee {
					reply(nil, fmt.Sprintf("min relay fee not met: fee %d < %d for vsize %d", feeValue, minFee, vsize))
					return
				}
			}
			// Spend inputs from chain and wallet UTXO sets.
			for _, in := range tx.Inputs {
				op := InputOutpoint(in)
				k := outpointKey(op.Txid, op.Vout)
				delete(f.chainUTXOs, k)
				delete(f.walletUTXOs, k)
			}
			txid := tx.TxHash().String()
			// Credit any change outputs back to the wallet as 0-conf outputs.
			// Mirror Sequentia Core IsTrusted: because input 0 is an external
			// covenant UTXO (not wallet-spendable), unconfirmed change is
			// marked Safe: false and excluded by listunspent(..., false).
			for vout, o := range tx.Outputs {
				if len(o.Script) == 0 {
					continue
				}
				spkHex := hex.EncodeToString(o.Script)
				isChange := strings.HasPrefix(spkHex, "0014")
				for _, cs := range f.changeScripts {
					if cs == spkHex {
						isChange = true
						break
					}
				}
				if !isChange {
					continue
				}
				v, ok := explicitValue(o.Value)
				if !ok || len(o.Asset) != 33 || o.Asset[0] != 1 {
					continue
				}
				var a [32]byte
				copy(a[:], o.Asset[1:])
				u := &fakeUTXO{
					Txid:          txid,
					Vout:          uint32(vout),
					Asset:         Display(a),
					Value:         v,
					ScriptPubKey:  spkHex,
					Spendable:     true,
					Confirmations: 0,
					Safe:          false,
				}
				k := outpointKey(txid, uint32(vout))
				f.walletUTXOs[k] = u
				f.chainUTXOs[k] = u
			}
			f.broadcastTxs = append(f.broadcastTxs, tx)
			f.broadcastRaw = append(f.broadcastRaw, rawHex)
			reply(txid, "")

		case "getrawmempool":
			if f.mempool == nil {
				reply([]string{}, "")
				return
			}
			reply(f.mempool, "")

		case "getrawtransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			raw, ok := f.rawTxs[txid]
			if !ok {
				reply(nil, "No such mempool or blockchain transaction")
				return
			}
			reply(raw, "")

		default:
			reply(nil, "unsupported rpc method: "+req.Method)
		}
	}))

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
	rpc := xchain.NewRPC(host, port, "user", "pass")
	return xchain.NewChain(rpc, ""), srv.Close
}

type refundFixture struct {
	party       *Party
	node        *fakeSeqNode
	locked      *Locked
	swap        Swap
	htlc        *covenant.TapTree
	pot         *covenant.TapTree
	assetHex    string
	potAssetHex string
	altAssetHex string
	cleanup     func()
}

func newRefundFixture(t *testing.T) *refundFixture {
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
	payoutKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	policyX := XOnly(policyKey)
	buyerX := XOnly(buyerKey)
	sellerX := XOnly(sellerKey)
	payoutX := XOnly(payoutKey)
	payoutSPK := append([]byte{0x51, 0x20}, payoutX[:]...)

	enclaveTree, err := covenant.EnclaveTree(sellerX, policyX, nil)
	if err != nil {
		t.Fatal(err)
	}

	assetHex := strings.Repeat("11", 32)
	potAssetHex := strings.Repeat("22", 32)
	altAssetHex := strings.Repeat("33", 32)
	sellerAID := "seller-aid"
	buyerAID := "buyer-aid"

	policySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/assets/" + assetHex:
			_ = json.NewEncoder(w).Encode(Asset{
				ID:        assetHex,
				Ticker:    "RST",
				PolicyPub: hex.EncodeToString(policyX[:]),
			})
		case "/v1/users/" + buyerAID:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"pubkeys": []string{hex.EncodeToString(buyerX[:])},
			})
		case "/v1/users/" + sellerAID + "/address":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"script_pubkey": hex.EncodeToString(enclaveTree.ScriptPubKey),
			})
		default:
			http.NotFound(w, r)
		}
	}))

	tSeq := uint32(1_700_000_000)
	fakeNode := newFakeSeqNode(int64(tSeq) + 60)
	chain, closeRPC := fakeNode.start(t)

	party := &Party{
		Node:   &Node{Chain: chain},
		Policy: NewPolicy(policySrv.URL),
		AID:    sellerAID,
		Key:    sellerKey,
		Asset:  assetHex,
	}

	secret := bytes.Repeat([]byte{0x42}, 32)
	hash := sha256.Sum256(secret)
	terms := SwapTerms{
		Hash:      hash,
		SellerAID: sellerAID,
		BuyerAID:  buyerAID,
		TSeq:      tSeq,
		Value:     500,
		PotAsset:  potAssetHex,
		PotValue:  20_000,
		Payout:    payoutSPK,
	}
	sw, err := party.Rebuild(terms)
	if err != nil {
		policySrv.Close()
		closeRPC()
		t.Fatal(err)
	}
	htlc, pot, err := sw.Trees()
	if err != nil {
		policySrv.Close()
		closeRPC()
		t.Fatal(err)
	}

	lockTxid := strings.Repeat("aa", 32)
	reserveSPK := p2wpkhSPK(0x77)
	res0 := Coin{Txid: lockTxid, Vout: 2, Asset: sw.PotAsset, Value: 800, Script: reserveSPK}
	res1 := Coin{Txid: lockTxid, Vout: 3, Asset: sw.PotAsset, Value: 800, Script: reserveSPK}

	htlcCoin := Coin{Txid: lockTxid, Vout: 0, Asset: sw.Asset, Value: sw.Value, Script: htlc.ScriptPubKey}
	potCoin := Coin{Txid: lockTxid, Vout: 1, Asset: sw.PotAsset, Value: sw.PotValue, Script: pot.ScriptPubKey}

	fakeNode.addChainUTXO(htlcCoin)
	fakeNode.addChainUTXO(potCoin)
	fakeNode.addChainUTXO(res0)
	fakeNode.addChainUTXO(res1)
	fakeNode.lockCoin(res0, true)
	fakeNode.lockCoin(res1, true)

	locked := &Locked{
		Terms:    terms,
		Txid:     lockTxid,
		HTLCVout: 0,
		PotVout:  1,
		Reserve:  []Coin{res0, res1},
	}

	cleanup := func() {
		policySrv.Close()
		closeRPC()
	}

	return &refundFixture{
		party:       party,
		node:        fakeNode,
		locked:      locked,
		swap:        sw,
		htlc:        htlc,
		pot:         pot,
		assetHex:    assetHex,
		potAssetHex: potAssetHex,
		altAssetHex: altAssetHex,
		cleanup:     cleanup,
	}
}

func outputAssetAndValue(t *testing.T, o *transaction.TxOutput) (string, uint64) {
	t.Helper()
	if len(o.Asset) != 33 || o.Asset[0] != 1 {
		t.Fatalf("expected explicit asset, got %x", o.Asset)
	}
	v, ok := explicitValue(o.Value)
	if !ok {
		t.Fatalf("expected explicit value, got %x", o.Value)
	}
	var a [32]byte
	copy(a[:], o.Asset[1:])
	return Display(a), v
}

func TestRefundUsesReserveWhenPotAssetAccepted(t *testing.T) {
	fx := newRefundFixture(t)
	defer fx.cleanup()

	// Pot asset is still accepted (resolved via label), and wallet also has an
	// accepted alternative coin that must NOT be touched.
	fx.node.labels["pot"] = fx.potAssetHex
	fx.node.rates["pot"] = 100_000_000
	fx.node.rates[fx.altAssetHex] = 100_000_000
	fx.node.addWalletUTXO(fakeUTXO{
		Txid:          strings.Repeat("bb", 32),
		Vout:          0,
		Asset:         fx.altAssetHex,
		Value:         100_000,
		ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x12)),
		Spendable:     true,
		Confirmations: 5,
	})

	txids, err := fx.party.Refund(fx.locked, 2)
	if err != nil {
		t.Fatalf("Refund failed: %v", err)
	}
	if len(txids) != 2 || len(fx.node.broadcastTxs) != 2 {
		t.Fatalf("expected 2 refund txs, got %d txids and %d broadcasts", len(txids), len(fx.node.broadcastTxs))
	}
	if fx.node.rpcCalls["listunspent"] != 0 {
		t.Fatalf("expected no listunspent calls when reserve asset is accepted, got %d", fx.node.rpcCalls["listunspent"])
	}
	if fx.node.rpcCalls["getnewaddress"] != 0 {
		t.Fatalf("expected no change address calls when reserve pays fee, got %d", fx.node.rpcCalls["getnewaddress"])
	}

	wantHomes := [][]byte{
		append([]byte{0x51, 0x20}, fx.swap.SellerEnclave[:]...),
		append([]byte{0x51, 0x20}, fx.swap.SellerPayout[:]...),
	}
	wantAssets := []string{fx.assetHex, fx.potAssetHex}
	wantValues := []uint64{fx.swap.Value, fx.swap.PotValue}
	wantLeaves := []covenant.TapLeaf{fx.htlc.Leaves["refund"], fx.pot.Leaves["refund"]}

	for i, tx := range fx.node.broadcastTxs {
		if tx.Locktime != fx.swap.TSeq {
			t.Fatalf("tx %d locktime = %d, want %d", i, tx.Locktime, fx.swap.TSeq)
		}
		if len(tx.Inputs) != 2 {
			t.Fatalf("tx %d inputs = %d, want 2 (refund coin + reserve coin)", i, len(tx.Inputs))
		}
		if len(tx.Outputs) != 2 {
			t.Fatalf("tx %d outputs = %d, want 2 (home + fee)", i, len(tx.Outputs))
		}
		if in1 := InputOutpoint(tx.Inputs[1]); in1.Txid != fx.locked.Reserve[i].Txid || in1.Vout != fx.locked.Reserve[i].Vout {
			t.Fatalf("tx %d input 1 = %+v, want reserve %+v", i, in1, fx.locked.Reserve[i])
		}
		if len(tx.Inputs[0].Witness) != 2 || !bytes.Equal(tx.Inputs[0].Witness[0], wantLeaves[i].Script) || !bytes.Equal(tx.Inputs[0].Witness[1], wantLeaves[i].Control) {
			t.Fatalf("tx %d input 0 witness mismatch", i)
		}
		a0, v0 := outputAssetAndValue(t, tx.Outputs[0])
		if a0 != wantAssets[i] || v0 != wantValues[i] || !bytes.Equal(tx.Outputs[0].Script, wantHomes[i]) {
			t.Fatalf("tx %d output 0 = (%s, %d, %x), want (%s, %d, %x)", i, a0, v0, tx.Outputs[0].Script, wantAssets[i], wantValues[i], wantHomes[i])
		}
		a1, v1 := outputAssetAndValue(t, tx.Outputs[1])
		if a1 != fx.potAssetHex || v1 != 800 || len(tx.Outputs[1].Script) != 0 {
			t.Fatalf("tx %d fee output = (%s, %d, %x), want (%s, 800, empty)", i, a1, v1, tx.Outputs[1].Script, fx.potAssetHex)
		}
	}
}

func TestRefundFallbackWhenPotAssetDropped(t *testing.T) {
	fx := newRefundFixture(t)
	defer fx.cleanup()

	// Pot asset has been dropped from the node's accepted fee assets;
	// altAsset is accepted via label at rate 50_000_000 (0.5:1 -> 2 atoms per rfa).
	fx.node.labels["alt"] = fx.altAssetHex
	fx.node.rates["alt"] = 50_000_000
	// Wallet holds only ONE confirmed P2WPKH coin of altAsset, so leg 0 spends
	// it and leg 1 spends leg 0's safe 0-conf change output seamlessly.
	feeCoinTxid := strings.Repeat("cc", 32)
	fx.node.addWalletUTXO(fakeUTXO{
		Txid:          feeCoinTxid,
		Vout:          0,
		Asset:         fx.altAssetHex,
		Value:         50_000,
		ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x34)),
		Spendable:     true,
		Confirmations: 3,
	})

	txids, err := fx.party.Refund(fx.locked, 2)
	if err != nil {
		t.Fatalf("Refund with fallback failed: %v", err)
	}
	if len(txids) != 2 || len(fx.node.broadcastTxs) != 2 {
		t.Fatalf("expected 2 fallback refund txs, got %d txids", len(txids))
	}
	// Leg 0 temp-locked the confirmed wallet coin; leg 1 reused leg 0's local
	// change output (which listunspent(..., false) hides as untrusted) without
	// locking any additional wallet coin.
	if fx.node.persistLockCalls != 0 || fx.node.tempLockCalls != 1 {
		t.Fatalf("locks: persist=%d temp=%d, want persist=0 temp=1", fx.node.persistLockCalls, fx.node.tempLockCalls)
	}

	// Expected fee for 1 P2WPKH fallback input (350 + 70 = 420 vB) at 2 rfa/vB
	// and rate 50_000_000: ceil(420 * 2 * 1e8 / 50_000_000) = 1680 atoms.
	const wantFee = uint64(1680)
	wantChange := []uint64{50_000 - wantFee, 50_000 - 2*wantFee}
	wantHomes := [][]byte{
		append([]byte{0x51, 0x20}, fx.swap.SellerEnclave[:]...),
		append([]byte{0x51, 0x20}, fx.swap.SellerPayout[:]...),
	}
	wantAssets := []string{fx.assetHex, fx.potAssetHex}
	wantValues := []uint64{fx.swap.Value, fx.swap.PotValue}

	for i, tx := range fx.node.broadcastTxs {
		if tx.Locktime != fx.swap.TSeq {
			t.Fatalf("tx %d locktime = %d, want %d", i, tx.Locktime, fx.swap.TSeq)
		}
		for j, in := range tx.Inputs {
			if in.Sequence != 0xfffffffe {
				t.Fatalf("tx %d input %d sequence = %#x, want 0xfffffffe", i, j, in.Sequence)
			}
		}
		if len(tx.Inputs) != 2 {
			t.Fatalf("tx %d inputs = %d, want 2", i, len(tx.Inputs))
		}
		if len(tx.Outputs) != 3 {
			t.Fatalf("tx %d outputs = %d, want 3 (home + change + fee)", i, len(tx.Outputs))
		}
		a0, v0 := outputAssetAndValue(t, tx.Outputs[0])
		if a0 != wantAssets[i] || v0 != wantValues[i] || !bytes.Equal(tx.Outputs[0].Script, wantHomes[i]) {
			t.Fatalf("tx %d output 0 = (%s, %d), want (%s, %d)", i, a0, v0, wantAssets[i], wantValues[i])
		}
		a1, v1 := outputAssetAndValue(t, tx.Outputs[1])
		if a1 != fx.altAssetHex || v1 != wantChange[i] || len(tx.Outputs[1].Script) == 0 {
			t.Fatalf("tx %d change output = (%s, %d, len=%d), want (%s, %d, non-empty)", i, a1, v1, len(tx.Outputs[1].Script), fx.altAssetHex, wantChange[i])
		}
		a2, v2 := outputAssetAndValue(t, tx.Outputs[2])
		if a2 != fx.altAssetHex || v2 != wantFee || len(tx.Outputs[2].Script) != 0 {
			t.Fatalf("tx %d fee output = (%s, %d, len=%d), want (%s, %d, empty)", i, a2, v2, len(tx.Outputs[2].Script), fx.altAssetHex, wantFee)
		}
	}

	// Leg 1 should have spent leg 0's change output (txids[0]:1).
	if in1 := InputOutpoint(fx.node.broadcastTxs[1].Inputs[1]); in1.Txid != txids[0] || in1.Vout != 1 {
		t.Fatalf("leg 1 fee input = %+v, want leg 0 change %s:1", in1, txids[0])
	}

	// Unused reserve coins must have been unlocked once their legs refunded via fallback.
	for i, rc := range fx.locked.Reserve {
		if fx.node.isLocked(rc.Txid, rc.Vout) {
			t.Fatalf("unused reserve coin %d (%s:%d) remained locked after fallback refund", i, rc.Txid, rc.Vout)
		}
	}
}

func TestRefundFallbackScriptTypesAndSizing(t *testing.T) {
	cases := []struct {
		name    string
		spk     []byte
		wantFee uint64
		wantSig bool // expect non-empty scriptSig
	}{
		{name: "p2tr", spk: p2trSPK(0x40), wantFee: 820, wantSig: false},
		{name: "p2sh-p2wpkh", spk: p2shSPK(0x41), wantFee: 900, wantSig: true},
		{name: "p2pkh", spk: p2pkhSPK(0x42), wantFee: 1000, wantSig: true},
		{name: "p2wpkh", spk: p2wpkhSPK(0x43), wantFee: 840, wantSig: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newRefundFixture(t)
			defer fx.cleanup()

			delete(fx.node.chainUTXOs, outpointKey(fx.locked.Txid, fx.locked.PotVout))
			fx.node.rates[fx.altAssetHex] = 100_000_000
			fx.node.addWalletUTXO(fakeUTXO{
				Txid:          strings.Repeat("b1", 32),
				Vout:          0,
				Asset:         fx.altAssetHex,
				Value:         20_000,
				ScriptPubKey:  hex.EncodeToString(tc.spk),
				Spendable:     true,
				Confirmations: 2,
			})

			txids, err := fx.party.Refund(fx.locked, 2)
			if err != nil {
				t.Fatalf("Refund with %s failed: %v", tc.name, err)
			}
			if len(txids) != 1 || len(fx.node.broadcastTxs) != 1 {
				t.Fatalf("expected 1 refund tx, got %d", len(txids))
			}
			tx := fx.node.broadcastTxs[0]
			if tc.wantSig && len(tx.Inputs[1].Script) == 0 {
				t.Fatalf("%s input expected non-empty scriptSig", tc.name)
			}
			if !tc.wantSig && len(tx.Inputs[1].Script) != 0 {
				t.Fatalf("%s input expected empty scriptSig", tc.name)
			}
			_, fee := outputAssetAndValue(t, tx.Outputs[len(tx.Outputs)-1])
			if fee != tc.wantFee {
				t.Fatalf("%s fee = %d, want %d (actual vsize %d)", tc.name, fee, tc.wantFee, tx.VirtualSize())
			}
			if uint64(tx.VirtualSize())*2 > fee {
				t.Fatalf("%s actual vsize %d requires > %d atoms", tc.name, tx.VirtualSize(), fee)
			}
		})
	}

	t.Run("oversized-signed-witness-re-sized-from-surplus-change", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		delete(fx.node.chainUTXOs, outpointKey(fx.locked.Txid, fx.locked.PotVout))
		fx.node.rates[fx.altAssetHex] = 100_000_000
		// Add 600 extra witness bytes (+150 vB) so signed vsize exceeds the initial
		// 420 vB estimate and triggers automatic fee bump from surplus change.
		fx.node.oversizedWitness = 600
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("b2", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         20_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x44)),
			Spendable:     true,
			Confirmations: 2,
		})

		txids, err := fx.party.Refund(fx.locked, 2)
		if err != nil {
			t.Fatalf("Refund with oversized witness failed: %v", err)
		}
		if len(txids) != 1 {
			t.Fatalf("expected 1 refund tx, got %d", len(txids))
		}
		tx := fx.node.broadcastTxs[0]
		_, fee := outputAssetAndValue(t, tx.Outputs[len(tx.Outputs)-1])
		if fee <= 840 || fee < uint64(tx.VirtualSize())*2 {
			t.Fatalf("expected bumped fee > 840 covering vsize %d, got %d", tx.VirtualSize(), fee)
		}
	})

	t.Run("effective-value-selection-prefers-compact-inputs", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		delete(fx.node.chainUTXOs, outpointKey(fx.locked.Txid, fx.locked.PotVout))
		fx.node.rates[fx.altAssetHex] = 100_000_000
		// 790 P2WPKH (net +650), 220 P2PKH (net -80), 200 P2WPKH (net +60):
		// effective-value sorting picks 790 + 200 = 990 >= 980 (2 P2WPKH inputs),
		// instead of picking 220 P2PKH whose 300-atom marginal cost breaks coverage.
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("b3", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         790,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x45)),
			Spendable:     true,
			Confirmations: 2,
		})
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("b4", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         220,
			ScriptPubKey:  hex.EncodeToString(p2pkhSPK(0x46)),
			Spendable:     true,
			Confirmations: 2,
		})
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("b5", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         200,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x47)),
			Spendable:     true,
			Confirmations: 2,
		})

		txids, err := fx.party.Refund(fx.locked, 2)
		if err != nil {
			t.Fatalf("effective-value coin selection failed: %v", err)
		}
		if len(txids) != 1 || len(fx.node.broadcastTxs[0].Inputs) != 3 {
			t.Fatalf("expected 1 tx with 3 inputs (htlc + 2 p2wpkh coins), got %d txs", len(txids))
		}
	})
}

func TestSignWalletPreservesPreSigningTxid(t *testing.T) {
	fx := newRefundFixture(t)
	defer fx.cleanup()

	// Create a P2SH-P2WPKH input; SignWallet (used by Lock / PlaceGated) must
	// not copy scriptSig so pre-signing txid remains stable.
	p2shTxid := strings.Repeat("b9", 32)
	var a [32]byte
	a[0] = 0x55
	c := Coin{Txid: p2shTxid, Vout: 0, Asset: a, Value: 5000, Script: p2shSPK(0x99)}
	fx.node.addChainUTXO(c)
	u, err := Build([]Coin{c}, []Out{{Asset: a, Value: 4000, Script: p2wpkhSPK(0x11)}, {Asset: a, Value: 1000}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	before := u.Txid()
	if err := fx.party.Node.SignWallet(u); err != nil {
		t.Fatal(err)
	}
	if after := u.Txid(); after != before {
		t.Fatalf("SignWallet mutated txid from %s to %s", before, after)
	}
	if len(u.Tx.Inputs[0].Script) != 0 {
		t.Fatalf("SignWallet copied non-empty scriptSig %x", u.Tx.Inputs[0].Script)
	}
}

func TestRefundFallbackFoldsDustAndSkipsConfidential(t *testing.T) {
	t.Run("sub-dust-change-folded-into-fee", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		// Only HTLC needs refunding; mark pot already spent.
		delete(fx.node.chainUTXOs, outpointKey(fx.locked.Txid, fx.locked.PotVout))
		fx.node.rates[fx.altAssetHex] = 100_000_000
		// 860 atoms vs fee 840 (P2WPKH) -> 20 change < dust (30) -> folded into fee.
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("d1", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         860,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x01)),
			Spendable:     true,
			Confirmations: 2,
		})

		txids, err := fx.party.Refund(fx.locked, 2)
		if err != nil {
			t.Fatalf("Refund failed: %v", err)
		}
		if len(txids) != 1 || len(fx.node.broadcastTxs) != 1 {
			t.Fatalf("expected 1 refund tx, got %d", len(txids))
		}
		tx := fx.node.broadcastTxs[0]
		if len(tx.Outputs) != 2 {
			t.Fatalf("expected 2 outputs (dust change folded into fee), got %d", len(tx.Outputs))
		}
		a1, v1 := outputAssetAndValue(t, tx.Outputs[1])
		if a1 != fx.altAssetHex || v1 != 860 || len(tx.Outputs[1].Script) != 0 {
			t.Fatalf("fee output = (%s, %d), want (%s, 860)", a1, v1, fx.altAssetHex)
		}
		if fx.node.rpcCalls["getnewaddress"] != 0 {
			t.Fatalf("expected no getnewaddress call when change is folded into fee, got %d", fx.node.rpcCalls["getnewaddress"])
		}
	})

	t.Run("non-dust-change-preserved-for-second-leg", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		// Two coins (1340 and 500) at 1:1 and 2 rfa/vB: leg 0 pays 840 and
		// preserves 500 change (>= 30 dust), so leg 1 combines 500 + 500 = 1000
		// to cover its 2-input estimate of 980 (folding 20 dust -> fee 1000).
		fx.node.rates[fx.altAssetHex] = 100_000_000
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("d6", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         1340,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x06)),
			Spendable:     true,
			Confirmations: 2,
		})
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("d7", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         500,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x07)),
			Spendable:     true,
			Confirmations: 2,
		})

		txids, err := fx.party.Refund(fx.locked, 2)
		if err != nil {
			t.Fatalf("two-leg refund with preserved 500-atom change failed: %v", err)
		}
		if len(txids) != 2 {
			t.Fatalf("expected 2 refund txs, got %d", len(txids))
		}
		// Leg 0 emitted 500 change; leg 1 spent both the 500 wallet coin and leg 0's 500 change.
		if len(fx.node.broadcastTxs[0].Outputs) != 3 {
			t.Fatalf("leg 0 outputs = %d, want 3 (home + 500 change + 840 fee)", len(fx.node.broadcastTxs[0].Outputs))
		}
		if len(fx.node.broadcastTxs[1].Inputs) != 3 {
			t.Fatalf("leg 1 inputs = %d, want 3 (pot + 500 wallet coin + 500 leg-0 change)", len(fx.node.broadcastTxs[1].Inputs))
		}
	})

	t.Run("unrounded-effective-value-exact-boundary", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		delete(fx.node.chainUTXOs, outpointKey(fx.locked.Txid, fx.locked.PotVout))
		// At rate 110_000_000 and 2 rfa/vB, P2WPKH coins of 763 and 128 sum to
		// 891 == ceil(980 * 2 * 1e8 / 110_000_000 / 2 -> ceil(980 / 1.1) = 891).
		// Wait: 980 atoms at 1:1 = 490 vB * 2 rfa/vB; at rate 110_000_000,
		// ceil(980 * 1e8 / 110_000_000) = 891, while unrounded marginal cost of
		// 128-atom coin is 140/1.1 = 127.27 < 128 so it MUST NOT be discarded.
		fx.node.rates[fx.altAssetHex] = 110_000_000
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("d8", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         763,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x08)),
			Spendable:     true,
			Confirmations: 2,
		})
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("d9", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         128,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x09)),
			Spendable:     true,
			Confirmations: 2,
		})

		txids, err := fx.party.Refund(fx.locked, 2)
		if err != nil {
			t.Fatalf("exact unrounded effective-value boundary failed: %v", err)
		}
		if len(txids) != 1 || len(fx.node.broadcastTxs[0].Inputs) != 3 {
			t.Fatalf("expected 1 refund tx with 3 inputs, got %d txs", len(txids))
		}
	})

	t.Run("multi-coin-selection-scales-vsize", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		delete(fx.node.chainUTXOs, outpointKey(fx.locked.Txid, fx.locked.PotVout))
		fx.node.rates[fx.altAssetHex] = 100_000_000
		// Two 800-atom P2WPKH coins: 1 coin (800) < fee(1)=840; 2 coins (1600) >= fee(2)=980;
		// change = 620 >= dust(600) -> exact change output of 620 and fee of 980.
		for vout := uint32(0); vout < 2; vout++ {
			fx.node.addWalletUTXO(fakeUTXO{
				Txid:          strings.Repeat("d2", 32),
				Vout:          vout,
				Asset:         fx.altAssetHex,
				Value:         800,
				ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x02)),
				Spendable:     true,
				Confirmations: 2,
			})
		}

		txids, err := fx.party.Refund(fx.locked, 2)
		if err != nil {
			t.Fatalf("Refund failed: %v", err)
		}
		if len(txids) != 1 {
			t.Fatalf("expected 1 refund tx, got %d", len(txids))
		}
		tx := fx.node.broadcastTxs[0]
		if len(tx.Inputs) != 3 {
			t.Fatalf("inputs = %d, want 3 (htlc + 2 wallet coins)", len(tx.Inputs))
		}
		if len(tx.Outputs) != 3 {
			t.Fatalf("outputs = %d, want 3 (home + change + fee)", len(tx.Outputs))
		}
		_, v1 := outputAssetAndValue(t, tx.Outputs[1])
		_, v2 := outputAssetAndValue(t, tx.Outputs[2])
		if v1 != 620 || v2 != 980 {
			t.Fatalf("got change=%d fee=%d, want change=620 fee=980", v1, v2)
		}
		if uint64(tx.VirtualSize())*2 > v2 {
			t.Fatalf("actual signed vsize %d exceeds paid fee %d at 2 rfa/vB", tx.VirtualSize(), v2)
		}
	})

	t.Run("confidential-coins-skipped", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		delete(fx.node.chainUTXOs, outpointKey(fx.locked.Txid, fx.locked.PotVout))
		fx.node.rates[fx.altAssetHex] = 100_000_000
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("d3", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         9_000_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x03)),
			Spendable:     true,
			Confirmations: 5,
			AmountBlind:   strings.Repeat("01", 32),
		})
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("d4", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         9_000_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x04)),
			Spendable:     true,
			Confirmations: 5,
			AssetBlind:    strings.Repeat("02", 32),
		})
		explicitTxid := strings.Repeat("d5", 32)
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          explicitTxid,
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         10_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x05)),
			Spendable:     true,
			Confirmations: 2,
			AmountBlind:   strings.Repeat("00", 32),
			AssetBlind:    strings.Repeat("00", 32),
		})

		txids, err := fx.party.Refund(fx.locked, 2)
		if err != nil {
			t.Fatalf("Refund failed: %v", err)
		}
		if len(txids) != 1 {
			t.Fatalf("expected 1 tx, got %d", len(txids))
		}
		if got := InputOutpoint(fx.node.broadcastTxs[0].Inputs[1]).Txid; got != explicitTxid {
			t.Fatalf("selected fee coin %s, want explicit coin %s", got, explicitTxid)
		}
	})
}

func TestRefundFallbackUnlocksCoinsOnFailure(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*fakeSeqNode)
	}{
		{name: "broadcast-fails", setup: func(n *fakeSeqNode) { n.broadcastErr = "mempool-min-fee-not-met" }},
		{name: "sign-fails", setup: func(n *fakeSeqNode) { n.signErr = "wallet locked" }},
		{name: "partial-sign-fails", setup: func(n *fakeSeqNode) { n.partialSign = true }},
		{name: "partial-populated-sign-error-fails", setup: func(n *fakeSeqNode) { n.partialPopulatedErr = true }},
		{name: "new-change-script-fails", setup: func(n *fakeSeqNode) { n.newAddrErr = "keypool ran out" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newRefundFixture(t)
			defer fx.cleanup()

			fx.node.rates[fx.altAssetHex] = 100_000_000
			feeTxid := strings.Repeat("e1", 32)
			fx.node.addWalletUTXO(fakeUTXO{
				Txid:          feeTxid,
				Vout:          0,
				Asset:         fx.altAssetHex,
				Value:         50_000,
				ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x55)),
				Spendable:     true,
				Confirmations: 2,
			})
			tc.setup(fx.node)

			txids, err := fx.party.Refund(fx.locked, 2)
			if err == nil {
				t.Fatalf("expected error on %s, got txids=%v", tc.name, txids)
			}
			// Fallback coin MUST be unlocked (no leaked lock).
			if fx.node.isLocked(feeTxid, 0) {
				t.Fatalf("fallback fee coin %s:0 leaked a coin lock after %s", feeTxid, tc.name)
			}
			// Original reserve coins remain locked until their legs actually succeed.
			for i, rc := range fx.locked.Reserve {
				if !fx.node.isLocked(rc.Txid, rc.Vout) {
					t.Fatalf("reserve coin %d should remain locked on failed refund", i)
				}
			}

			// Clear fault: retry succeeds using the unlocked fallback coin.
			fx.node.broadcastErr = ""
			fx.node.signErr = ""
			fx.node.partialSign = false
			fx.node.partialPopulatedErr = false
			fx.node.newAddrErr = ""
			txids, err = fx.party.Refund(fx.locked, 2)
			if err != nil {
				t.Fatalf("retry after clearing %s failed: %v", tc.name, err)
			}
			if len(txids) != 2 {
				t.Fatalf("expected 2 refund txs on retry, got %d", len(txids))
			}
		})
	}

	t.Run("unlock-failure-surfaced", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		fx.node.rates[fx.altAssetHex] = 100_000_000
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("e9", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         50_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x59)),
			Spendable:     true,
			Confirmations: 2,
		})
		fx.node.broadcastErr = "tx rejected"
		fx.node.unlockErr = "wallet rpc down"

		_, err := fx.party.Refund(fx.locked, 2)
		if err == nil || !strings.Contains(err.Error(), "tx rejected") || !strings.Contains(err.Error(), "unlock fallback coins failed") {
			t.Fatalf("expected combined broadcast + unlock error, got: %v", err)
		}
	})
}

func TestRefundErrorsWithoutLeakingLocks(t *testing.T) {
	t.Run("no-accepted-fee-asset", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("f1", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         50_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x61)),
			Spendable:     true,
			Confirmations: 2,
		})

		_, err := fx.party.Refund(fx.locked, 2)
		if err == nil || !strings.Contains(err.Error(), "no usable fee assets") {
			t.Fatalf("expected clear no-usable-fee-assets error, got: %v", err)
		}
		if fx.node.lockCalls != 0 {
			t.Fatalf("expected zero lockunspent calls, got %d", fx.node.lockCalls)
		}
		if fx.node.lockedCount() != 2 {
			t.Fatalf("expected only the 2 initial reserve locks, got %d", fx.node.lockedCount())
		}
	})

	t.Run("insufficient-wallet-coins", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		fx.node.rates[fx.altAssetHex] = 100_000_000
		for vout := uint32(0); vout < 2; vout++ {
			fx.node.addWalletUTXO(fakeUTXO{
				Txid:          strings.Repeat("f2", 32),
				Vout:          vout,
				Asset:         fx.altAssetHex,
				Value:         100,
				ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x62)),
				Spendable:     true,
				Confirmations: 2,
			})
		}

		_, err := fx.party.Refund(fx.locked, 2)
		if err == nil || !strings.Contains(err.Error(), "no explicit spendable coins covering the refund fee") {
			t.Fatalf("expected clear insufficient-coins error, got: %v", err)
		}
		if fx.node.lockCalls != 0 {
			t.Fatalf("expected zero lockunspent calls when coins are insufficient, got %d", fx.node.lockCalls)
		}
		if fx.node.lockedCount() != 2 {
			t.Fatalf("expected only the 2 initial reserve locks, got %d", fx.node.lockedCount())
		}
	})

	t.Run("only-confidential-coins-available", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		fx.node.rates[fx.altAssetHex] = 100_000_000
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("f3", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         100_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x63)),
			Spendable:     true,
			Confirmations: 2,
			AmountBlind:   strings.Repeat("ab", 32),
		})

		_, err := fx.party.Refund(fx.locked, 2)
		if err == nil || !strings.Contains(err.Error(), "no explicit spendable coins") {
			t.Fatalf("expected explicit-coins error, got: %v", err)
		}
		if fx.node.lockCalls != 0 {
			t.Fatalf("expected zero lockunspent calls, got %d", fx.node.lockCalls)
		}
	})

	t.Run("fee-rates-rpc-failure", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		fx.node.ratesErr = "connection refused"
		_, err := fx.party.Refund(fx.locked, 2)
		if err == nil || !strings.Contains(err.Error(), "connection refused") {
			t.Fatalf("expected RPC error propagation, got: %v", err)
		}
		if fx.node.lockCalls != 0 {
			t.Fatalf("expected zero lockunspent calls on RPC error, got %d", fx.node.lockCalls)
		}
	})

	t.Run("conflicting-fee-rates-rejected", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		fx.node.labels["alt"] = fx.altAssetHex
		fx.node.rates["alt"] = 100_000_000
		fx.node.rates[fx.altAssetHex] = 50_000_000
		_, err := fx.party.Node.FeeRates()
		if err == nil || !strings.Contains(err.Error(), "conflicting fee exchange rates") {
			t.Fatalf("expected conflicting rate error, got: %v", err)
		}
	})

	t.Run("dumpassetlabels-rpc-failure-propagated-for-labeled-rates", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		fx.node.rates["bitcoin"] = 100_000_000
		fx.node.labelsErr = "labels rpc failed"
		_, err := fx.party.Node.FeeRates()
		if err == nil || !strings.Contains(err.Error(), "dumpassetlabels failed") {
			t.Fatalf("expected dumpassetlabels error propagation, got: %v", err)
		}
	})
}

func TestRefundFallbackWhenReserveUndersizedOrSpent(t *testing.T) {
	t.Run("viable-compact-reserve-used-solo-via-actual-vsize", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		delete(fx.node.chainUTXOs, outpointKey(fx.locked.Txid, fx.locked.PotVout))
		// 650-atom P2WPKH reserve: actual signed no-change vsize is ~285 vB
		// (570 atoms at 2 rfa/vB), so 650 is genuinely sufficient solo and must
		// NOT fall back or touch wallet coins.
		fx.locked.Reserve[0].Value = 650
		fx.node.chainUTXOs[outpointKey(fx.locked.Reserve[0].Txid, fx.locked.Reserve[0].Vout)].Value = 650
		fx.node.rates[fx.potAssetHex] = 100_000_000
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("ca", 32),
			Vout:          0,
			Asset:         fx.potAssetHex,
			Value:         50_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x7a)),
			Spendable:     true,
			Confirmations: 3,
		})

		txids, err := fx.party.Refund(fx.locked, 2)
		if err != nil {
			t.Fatalf("viable 650-atom P2WPKH reserve failed: %v", err)
		}
		if len(txids) != 1 || fx.node.rpcCalls["listunspent"] != 0 {
			t.Fatalf("expected solo reserve refund with 0 listunspent calls, got %d txs and %d listunspent", len(txids), fx.node.rpcCalls["listunspent"])
		}
	})

	t.Run("legacy-reserve-exceeding-signed-vsize-falls-back", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		delete(fx.node.chainUTXOs, outpointKey(fx.locked.Txid, fx.locked.PotVout))
		// 700-atom P2PKH reserve: actual signed no-change vsize is ~366 vB
		// (~732 atoms at 2 rfa/vB), so post-sign VirtualSize guard detects
		// underfunding and falls back cleanly instead of broadcasting a doomed tx.
		p2pkh := p2pkhSPK(0x7b)
		fx.locked.Reserve[0].Value = 700
		fx.locked.Reserve[0].Script = p2pkh
		u := fx.node.chainUTXOs[outpointKey(fx.locked.Reserve[0].Txid, fx.locked.Reserve[0].Vout)]
		u.Value = 700
		u.ScriptPubKey = hex.EncodeToString(p2pkh)
		fx.node.rates[fx.potAssetHex] = 100_000_000
		fx.node.rates[fx.altAssetHex] = 100_000_000
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("cb", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         50_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x7c)),
			Spendable:     true,
			Confirmations: 3,
		})

		txids, err := fx.party.Refund(fx.locked, 2)
		if err != nil {
			t.Fatalf("legacy undersized reserve fallback failed: %v", err)
		}
		if len(txids) != 1 {
			t.Fatalf("expected 1 refund tx, got %d", len(txids))
		}
		aFee, vFee := outputAssetAndValue(t, fx.node.broadcastTxs[0].Outputs[len(fx.node.broadcastTxs[0].Outputs)-1])
		if aFee != fx.altAssetHex || vFee != 840 {
			t.Fatalf("fee = (%s, %d), want fallback (%s, 840)", aFee, vFee, fx.altAssetHex)
		}
	})

	t.Run("undersized-reserve-combined-with-wallet-coin", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		// Only HTLC needs refunding.
		delete(fx.node.chainUTXOs, outpointKey(fx.locked.Txid, fx.locked.PotVout))
		// Shrink reserve[0] to 450 atoms (genuinely < ~570 solo min for P2WPKH at 2 rfa/vB).
		fx.locked.Reserve[0].Value = 450
		fx.node.chainUTXOs[outpointKey(fx.locked.Reserve[0].Txid, fx.locked.Reserve[0].Vout)].Value = 450

		// Wallet has only a 550-atom coin of the same accepted pot asset:
		// neither 450 nor 550 covers the fee alone, but 450 + 550 = 1000 covers
		// the 2-input P2WPKH fee (490 * 2 = 980, dust change 20 < 30 folded -> fee 1000).
		fx.node.rates[fx.potAssetHex] = 100_000_000
		extraTxid := strings.Repeat("c0", 32)
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          extraTxid,
			Vout:          0,
			Asset:         fx.potAssetHex,
			Value:         550,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x70)),
			Spendable:     true,
			Confirmations: 3,
		})

		txids, err := fx.party.Refund(fx.locked, 2)
		if err != nil {
			t.Fatalf("Refund combining undersized reserve + wallet coin failed: %v", err)
		}
		if len(txids) != 1 || len(fx.node.broadcastTxs) != 1 {
			t.Fatalf("expected 1 refund tx, got %d", len(txids))
		}
		tx := fx.node.broadcastTxs[0]
		if len(tx.Inputs) != 3 {
			t.Fatalf("inputs = %d, want 3 (htlc + reserve + extra wallet coin)", len(tx.Inputs))
		}
		// Only the newly selected wallet coin was temp-locked (reserve was already locked).
		if fx.node.tempLockCalls != 1 {
			t.Fatalf("expected 1 temp lock call for extra wallet coin, got %d", fx.node.tempLockCalls)
		}
		aFee, vFee := outputAssetAndValue(t, tx.Outputs[len(tx.Outputs)-1])
		if aFee != fx.potAssetHex || vFee != 1000 {
			t.Fatalf("fee = (%s, %d), want (%s, 1000)", aFee, vFee, fx.potAssetHex)
		}
	})

	t.Run("reserve-rate-dropped-below-fee", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		// Pot asset is still accepted, but its rate dropped 10x so 800 atoms
		// (only 80 rfa) no longer covers 350 vB at 2 rfa/vB (700 rfa = 7000 atoms).
		fx.node.rates[fx.potAssetHex] = 10_000_000
		fx.node.rates[fx.altAssetHex] = 100_000_000
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("c1", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         50_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x71)),
			Spendable:     true,
			Confirmations: 3,
		})

		txids, err := fx.party.Refund(fx.locked, 2)
		if err != nil {
			t.Fatalf("Refund failed: %v", err)
		}
		if len(txids) != 2 {
			t.Fatalf("expected 2 refund txs, got %d", len(txids))
		}
		for i, tx := range fx.node.broadcastTxs {
			aFee, vFee := outputAssetAndValue(t, tx.Outputs[len(tx.Outputs)-1])
			if aFee != fx.altAssetHex || vFee != 840 {
				t.Fatalf("tx %d fee = (%s, %d), want fallback (%s, 840)", i, aFee, vFee, fx.altAssetHex)
			}
		}
	})

	t.Run("reserve-already-spent", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()

		fx.node.rates[fx.potAssetHex] = 100_000_000
		delete(fx.node.chainUTXOs, outpointKey(fx.locked.Reserve[0].Txid, fx.locked.Reserve[0].Vout))
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("c2", 32),
			Vout:          0,
			Asset:         fx.potAssetHex,
			Value:         50_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x72)),
			Spendable:     true,
			Confirmations: 3,
		})

		txids, err := fx.party.Refund(fx.locked, 2)
		if err != nil {
			t.Fatalf("Refund failed: %v", err)
		}
		if len(txids) != 2 {
			t.Fatalf("expected 2 refund txs, got %d", len(txids))
		}
		if len(fx.node.broadcastTxs[0].Outputs) != 3 {
			t.Fatalf("leg 0 outputs = %d, want 3 (fallback with change)", len(fx.node.broadcastTxs[0].Outputs))
		}
		if len(fx.node.broadcastTxs[1].Outputs) != 2 {
			t.Fatalf("leg 1 outputs = %d, want 2 (reserve without change)", len(fx.node.broadcastTxs[1].Outputs))
		}
	})
}

func TestBuildRefundValidationAndFeeOverflow(t *testing.T) {
	var a1, a2 [32]byte
	a1[0], a2[0] = 0x11, 0x22
	home := append([]byte{0x51, 0x20}, bytes.Repeat([]byte{0x33}, 32)...)
	chg := p2wpkhSPK(0x44)
	leaf := covenant.TapLeaf{Script: []byte{0x51}, Control: bytes.Repeat([]byte{0xc4}, 33)}
	coin := Coin{Txid: strings.Repeat("11", 32), Vout: 0, Asset: a1, Value: 500, Script: home}
	fc1 := Coin{Txid: strings.Repeat("22", 32), Vout: 0, Asset: a2, Value: 1000, Script: chg}
	fc2 := Coin{Txid: strings.Repeat("22", 32), Vout: 1, Asset: a1, Value: 1000, Script: chg}
	fcZero := Coin{Txid: strings.Repeat("22", 32), Vout: 2, Asset: a2, Value: 0, Script: chg}
	fcMax := Coin{Txid: strings.Repeat("22", 32), Vout: 3, Asset: a2, Value: math.MaxUint64, Script: chg}

	if _, err := BuildRefund(RefundPlan{Coin: coin, Leaf: leaf, FeeCoin: fc1, TSeq: 1_700_000_000}); err == nil {
		t.Fatal("expected error for empty Home script")
	}
	if _, err := BuildRefund(RefundPlan{Coin: coin, Home: home, Leaf: leaf, TSeq: 1_700_000_000}); err == nil {
		t.Fatal("expected error for missing fee coin")
	}
	if _, err := BuildRefund(RefundPlan{Coin: coin, Home: home, Leaf: leaf, FeeCoins: []Coin{fc1, fc2}, Fee: 500, FeeChange: chg, TSeq: 1_700_000_000}); err == nil {
		t.Fatal("expected error for mixed fee coin assets")
	}
	fc1Upper := fc1
	fc1Upper.Txid = strings.ToUpper(fc1.Txid)
	if _, err := BuildRefund(RefundPlan{Coin: coin, Home: home, Leaf: leaf, FeeCoins: []Coin{fc1, fc1Upper}, Fee: 500, FeeChange: chg, TSeq: 1_700_000_000}); err == nil {
		t.Fatal("expected error for mixed-case duplicate fee coins")
	}
	if _, err := BuildRefund(RefundPlan{Coin: coin, Home: home, Leaf: leaf, FeeCoins: []Coin{fc1, fc1}, Fee: 500, FeeChange: chg, TSeq: 1_700_000_000}); err == nil {
		t.Fatal("expected error for duplicate fee coins")
	}
	if _, err := BuildRefund(RefundPlan{Coin: coin, Home: home, Leaf: leaf, FeeCoins: []Coin{coin}, Fee: 100, FeeChange: chg, TSeq: 1_700_000_000}); err == nil {
		t.Fatal("expected error when fee coin duplicates refunded coin")
	}
	if _, err := BuildRefund(RefundPlan{Coin: coin, Home: home, Leaf: leaf, FeeCoins: []Coin{fcZero}, Fee: 100, TSeq: 1_700_000_000}); err == nil {
		t.Fatal("expected error for zero-valued fee coin")
	}
	if _, err := BuildRefund(RefundPlan{Coin: coin, Home: home, Leaf: leaf, FeeCoins: []Coin{fcMax, fc1}, Fee: 100, FeeChange: chg, TSeq: 1_700_000_000}); err == nil {
		t.Fatal("expected error for fee coin sum overflow")
	}
	if _, err := BuildRefund(RefundPlan{Coin: coin, Home: home, Leaf: leaf, FeeCoins: []Coin{fc1}, Fee: 1500, TSeq: 1_700_000_000}); err == nil {
		t.Fatal("expected error when fee exceeds fee coins")
	}
	if _, err := BuildRefund(RefundPlan{Coin: coin, Home: home, Leaf: leaf, FeeCoins: []Coin{fc1}, Fee: 500, TSeq: 1_700_000_000}); err == nil {
		t.Fatal("expected error when positive fee change has no FeeChange script")
	}

	if _, err := feeAtomsForRate(0, 400, 2); err == nil {
		t.Fatal("expected error for zero fee rate")
	}
	if _, err := feeAtomsForRate(1, math.MaxUint64, 2); err == nil {
		t.Fatal("expected overflow error for unrepresentable fee")
	}
}

func TestPartyRefundLegacyMixedAndIndependentLegErrors(t *testing.T) {
	// 1) Legacy + legacy, legacy + cur, cur + legacy all select the matching
	// refund leaf and control block for each leg.
	for _, tc := range []struct {
		name              string
		legHTLC, legPot   bool
	}{
		{"legacy+legacy", true, true},
		{"legacy+cur", true, false},
		{"cur+legacy", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newRefundFixture(t)
			defer fx.cleanup()
			fx.node.labels["pot"] = fx.potAssetHex
			fx.node.rates["pot"] = 100_000_000
			sw, err := fx.party.Rebuild(fx.locked.Terms)
			if err != nil {
				t.Fatal(err)
			}
			curH, curP, err := sw.Trees()
			if err != nil {
				t.Fatal(err)
			}
			legH, legP, err := sw.LegacyTrees()
			if err != nil {
				t.Fatal(err)
			}
			wantH, wantP := curH, curP
			if tc.legHTLC {
				wantH = legH
			}
			if tc.legPot {
				wantP = legP
			}
			fx.node.chainUTXOs[outpointKey(fx.locked.Txid, fx.locked.HTLCVout)].ScriptPubKey = hex.EncodeToString(wantH.ScriptPubKey)
			fx.node.chainUTXOs[outpointKey(fx.locked.Txid, fx.locked.PotVout)].ScriptPubKey = hex.EncodeToString(wantP.ScriptPubKey)

			txids, err := fx.party.Refund(fx.locked, DefaultRefundRfaPerVb)
			if err != nil {
				t.Fatalf("Refund failed: %v", err)
			}
			if len(txids) != 2 || len(fx.node.broadcastTxs) != 2 {
				t.Fatalf("expected 2 refund txs, got txids=%d broadcasts=%d", len(txids), len(fx.node.broadcastTxs))
			}
			w0 := fx.node.broadcastTxs[0].Inputs[0].Witness
			w1 := fx.node.broadcastTxs[1].Inputs[0].Witness
			if !bytes.Equal(w0[0], wantH.Leaves["refund"].Script) || !bytes.Equal(w0[1], wantH.Leaves["refund"].Control) {
				t.Fatalf("HTLC refund witness did not match expected tree")
			}
			if !bytes.Equal(w1[0], wantP.Leaves["refund"].Script) || !bytes.Equal(w1[1], wantP.Leaves["refund"].Control) {
				t.Fatalf("pot refund witness did not match expected tree")
			}
		})
	}

	// 2) Independent leg errors: an empty/mismatched HTLC script returns an
	// error without blocking the independent pot refund.
	t.Run("htlc-mismatch-does-not-block-pot-refund", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()
		fx.node.labels["pot"] = fx.potAssetHex
		fx.node.rates["pot"] = 100_000_000
		fx.node.chainUTXOs[outpointKey(fx.locked.Txid, fx.locked.HTLCVout)].ScriptPubKey = ""
		txids, err := fx.party.Refund(fx.locked, DefaultRefundRfaPerVb)
		if err == nil || !strings.Contains(err.Error(), "empty scriptPubKey") {
			t.Fatalf("expected empty scriptPubKey error, got %v", err)
		}
		if len(txids) != 1 || len(fx.node.broadcastTxs) != 1 {
			t.Fatalf("expected pot refund to still broadcast despite HTLC error, got txids=%d broadcasts=%d", len(txids), len(fx.node.broadcastTxs))
		}
	})

	// 3) Asset/value mismatch on a leg is refused.
	t.Run("asset-mismatch-refused", func(t *testing.T) {
		fx := newRefundFixture(t)
		defer fx.cleanup()
		fx.node.labels["pot"] = fx.potAssetHex
		fx.node.rates["pot"] = 100_000_000
		fx.node.chainUTXOs[outpointKey(fx.locked.Txid, fx.locked.HTLCVout)].Value = 499
		txids, err := fx.party.Refund(fx.locked, DefaultRefundRfaPerVb)
		if err == nil || !strings.Contains(err.Error(), "asset/value does not match") {
			t.Fatalf("expected asset/value mismatch error, got %v", err)
		}
		if len(txids) != 1 {
			t.Fatalf("expected pot leg to still refund, got %d txids", len(txids))
		}
	})
}
