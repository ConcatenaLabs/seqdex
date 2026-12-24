package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

type gatedFakeRPC struct {
	mu               sync.Mutex
	medianTime       int64
	rates            map[string]int64
	minRelayRfaPerVb uint64
	chainUTXOs       map[string]map[string]interface{}
	walletUTXOs      []map[string]interface{}
	locked           map[string]bool
	broadcastTxs     []*transaction.Transaction
	lockCalls        int
}

func (f *gatedFakeRPC) start(t *testing.T) (*xchain.Chain, func()) {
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

		switch req.Method {
		case "getblockchaininfo":
			reply(map[string]interface{}{"mediantime": f.medianTime}, "")
		case "getfeeexchangerates":
			reply(f.rates, "")
		case "dumpassetlabels":
			reply(map[string]string{}, "")
		case "gettxout":
			var txid string
			var vout uint32
			_ = json.Unmarshal(req.Params[0], &txid)
			_ = json.Unmarshal(req.Params[1], &vout)
			u := f.chainUTXOs[fmt.Sprintf("%s:%d", txid, vout)]
			reply(u, "")
		case "listunspent":
			var out []map[string]interface{}
			for _, u := range f.walletUTXOs {
				k := fmt.Sprintf("%s:%v", u["txid"], u["vout"])
				if f.locked[k] {
					continue
				}
				out = append(out, u)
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
			if !unlock {
				f.lockCalls++
			}
			for _, op := range ops {
				k := fmt.Sprintf("%s:%d", op.Txid, op.Vout)
				if unlock {
					delete(f.locked, k)
				} else {
					f.locked[k] = true
				}
			}
			reply(true, "")
		case "getnewaddress":
			reply("chg_0", "")
		case "validateaddress":
			spk := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x22}, 20)...)
			reply(map[string]interface{}{"isvalid": true, "scriptPubKey": hex.EncodeToString(spk)}, "")
		case "signrawtransactionwithwallet":
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			tx, err := transaction.NewTxFromHex(rawHex)
			if err != nil {
				reply(nil, err.Error())
				return
			}
			for i := 1; i < len(tx.Inputs); i++ {
				tx.Inputs[i].Witness = [][]byte{bytes.Repeat([]byte{0xaa}, 72), bytes.Repeat([]byte{0x02}, 33)}
			}
			outHex, err := tx.ToHex()
			if err != nil {
				reply(nil, err.Error())
				return
			}
			reply(map[string]interface{}{"hex": outHex, "complete": true}, "")
		case "sendrawtransaction":
			var rawHex string
			_ = json.Unmarshal(req.Params[0], &rawHex)
			tx, err := transaction.NewTxFromHex(rawHex)
			if err != nil {
				reply(nil, err.Error())
				return
			}
			var feeAsset string
			var feeVal uint64
			for _, o := range tx.Outputs {
				if len(o.Script) == 0 {
					var a [32]byte
					copy(a[:], o.Asset[1:])
					feeAsset = restricted.Display(a)
					v, _ := elementsutil.ValueFromBytes(o.Value)
					feeVal = v
				}
			}
			if f.rates[feeAsset] <= 0 {
				reply(nil, "min relay fee not met")
				return
			}
			if f.minRelayRfaPerVb > 0 {
				vsize := uint64(tx.VirtualSize())
				if feeVal < vsize*f.minRelayRfaPerVb {
					reply(nil, fmt.Sprintf("min relay fee not met: %d < %d", feeVal, vsize*f.minRelayRfaPerVb))
					return
				}
			}
			f.broadcastTxs = append(f.broadcastTxs, tx)
			reply(tx.TxHash().String(), "")
		default:
			reply(nil, "unsupported rpc: "+req.Method)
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
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)
	return xchain.NewChain(xchain.NewRPC(host, port, "user", "pass"), ""), srv.Close
}

func makeTestPlaced(t *testing.T, assetHex, feeAssetHex string, expiry uint32) (*restricted.Placed, *covenant.GatedTree) {
	t.Helper()
	assetInt, err := restricted.ReverseHex(assetHex)
	if err != nil {
		t.Fatal(err)
	}
	feeInt, err := restricted.ReverseHex(feeAssetHex)
	if err != nil {
		t.Fatal(err)
	}
	policyKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	var makerProg, makerEnclave [32]byte
	for i := range makerProg {
		makerProg[i] = byte(0x10 + i)
		makerEnclave[i] = byte(0x50 + i)
	}
	order := covenant.GatedOrder{
		AssetA:       assetInt,
		AssetB:       feeInt,
		RateNum:      2,
		RateDen:      1,
		MinLot:       100,
		MakerProg:    makerProg[:],
		PolicyX:      restricted.XOnly(policyKey),
		Expiry:       expiry,
		MakerEnclave: makerEnclave,
	}
	tree, err := order.Tree()
	if err != nil {
		t.Fatal(err)
	}
	placeTxid := strings.Repeat("ab", 32)
	reserveSPK := append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x77}, 20)...)
	return &restricted.Placed{
		Terms: restricted.GatedTerms{
			AssetB:   feeAssetHex,
			Value:    600,
			RateNum:  2,
			RateDen:  1,
			MinLot:   100,
			Expiry:   expiry,
			FeeAsset: feeAssetHex,
		},
		Order:     order,
		Txid:      placeTxid,
		Vout:      0,
		MakerProg: makerProg[:],
		Reserve: restricted.Coin{
			Txid:   placeTxid,
			Vout:   1,
			Asset:  feeInt,
			Value:  800,
			Script: reserveSPK,
		},
	}, tree
}

func TestResumeGatedFallbackWhenReserveAssetDropped(t *testing.T) {
	assetHex := strings.Repeat("1a", 32)
	oldFeeHex := strings.Repeat("2b", 32)
	altFeeHex := strings.Repeat("3c", 32)
	expiry := uint32(1_700_000_000)

	pl, tree := makeTestPlaced(t, assetHex, oldFeeHex, expiry)
	altTxid := strings.Repeat("cc", 32)
	altSPK := hex.EncodeToString(append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x33}, 20)...))

	fake := &gatedFakeRPC{
		medianTime:       int64(expiry) + 600,
		rates:            map[string]int64{altFeeHex: 100_000_000}, // oldFeeHex dropped
		minRelayRfaPerVb: 3,                                       // verify cfg.rfaPerVb=3 is honored
		chainUTXOs: map[string]map[string]interface{}{
			fmt.Sprintf("%s:%d", pl.Txid, pl.Vout): {
				"value":        json.Number("0.00000600"),
				"asset":        assetHex,
				"scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(tree.ScriptPubKey)},
			},
			fmt.Sprintf("%s:%d", pl.Reserve.Txid, pl.Reserve.Vout): {
				"value":        json.Number("0.00000800"),
				"asset":        oldFeeHex,
				"scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(pl.Reserve.Script)},
			},
		},
		walletUTXOs: []map[string]interface{}{
			{
				"txid":          altTxid,
				"vout":          uint32(0),
				"asset":         altFeeHex,
				"amount":        json.Number("0.00050000"),
				"scriptPubKey":  altSPK,
				"spendable":     true,
				"confirmations": int64(4),
				"safe":          true,
			},
		},
		locked: map[string]bool{
			fmt.Sprintf("%s:%d", pl.Reserve.Txid, pl.Reserve.Vout): true,
		},
	}
	chain, cleanup := fake.start(t)
	defer cleanup()

	dir := t.TempDir()
	st := &gatedState{Placed: pl, OfferID: "offer-162"}
	if err := writeGatedState(dir, st); err != nil {
		t.Fatal(err)
	}

	party := &restricted.Party{Node: &restricted.Node{Chain: chain}}
	owed := resumeGated(gatedMakerConfig{stateDir: dir, rfaPerVb: 3}, party)
	if owed != 0 {
		t.Fatalf("resumeGated owed = %d, want 0", owed)
	}
	if len(fake.broadcastTxs) != 1 {
		t.Fatalf("broadcastTxs = %d, want 1", len(fake.broadcastTxs))
	}
	if fake.locked[fmt.Sprintf("%s:%d", pl.Reserve.Txid, pl.Reserve.Vout)] {
		t.Fatal("unused persistent reserve coin was not unlocked")
	}

	raw, err := os.ReadFile(filepath.Join(dir, "gated-"+pl.Txid+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var updated gatedState
	if err := json.Unmarshal(raw, &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Refund != fake.broadcastTxs[0].TxHash().String() || updated.Ended == "" {
		t.Fatalf("persisted state not updated cleanly: %+v", updated)
	}
}

func TestResumeGatedKeepsOwedWhenNoAcceptedFallbackCoins(t *testing.T) {
	assetHex := strings.Repeat("1a", 32)
	oldFeeHex := strings.Repeat("2b", 32)
	expiry := uint32(1_700_000_000)

	pl, tree := makeTestPlaced(t, assetHex, oldFeeHex, expiry)
	fake := &gatedFakeRPC{
		medianTime: int64(expiry) + 600,
		rates:      map[string]int64{}, // no accepted fee assets
		chainUTXOs: map[string]map[string]interface{}{
			fmt.Sprintf("%s:%d", pl.Txid, pl.Vout): {
				"value":        json.Number("0.00000600"),
				"asset":        assetHex,
				"scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(tree.ScriptPubKey)},
			},
		},
		locked: map[string]bool{
			fmt.Sprintf("%s:%d", pl.Reserve.Txid, pl.Reserve.Vout): true,
		},
	}
	chain, cleanup := fake.start(t)
	defer cleanup()

	dir := t.TempDir()
	st := &gatedState{Placed: pl, OfferID: "offer-162-empty"}
	if err := writeGatedState(dir, st); err != nil {
		t.Fatal(err)
	}

	party := &restricted.Party{Node: &restricted.Node{Chain: chain}}
	owed := resumeGated(gatedMakerConfig{stateDir: dir, rfaPerVb: 2}, party)
	if owed != 1 {
		t.Fatalf("resumeGated owed = %d, want 1", owed)
	}
	if fake.lockCalls != 0 {
		t.Fatalf("lockCalls = %d, want 0", fake.lockCalls)
	}
	if !fake.locked[fmt.Sprintf("%s:%d", pl.Reserve.Txid, pl.Reserve.Vout)] {
		t.Fatal("reserve lock should remain intact when refund fails")
	}
}

func TestResumeGatedRejectsZeroFeeRate(t *testing.T) {
	assetHex := strings.Repeat("1a", 32)
	oldFeeHex := strings.Repeat("2b", 32)
	expiry := uint32(1_700_000_000)

	pl, tree := makeTestPlaced(t, assetHex, oldFeeHex, expiry)
	fake := &gatedFakeRPC{
		medianTime: int64(expiry) + 600,
		rates:      map[string]int64{oldFeeHex: 100_000_000},
		chainUTXOs: map[string]map[string]interface{}{
			fmt.Sprintf("%s:%d", pl.Txid, pl.Vout): {
				"value":        json.Number("0.00000600"),
				"asset":        assetHex,
				"scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(tree.ScriptPubKey)},
			},
		},
		locked: map[string]bool{
			fmt.Sprintf("%s:%d", pl.Reserve.Txid, pl.Reserve.Vout): true,
		},
	}
	chain, cleanup := fake.start(t)
	defer cleanup()

	dir := t.TempDir()
	if err := writeGatedState(dir, &gatedState{Placed: pl, OfferID: "offer-zero-rate"}); err != nil {
		t.Fatal(err)
	}

	party := &restricted.Party{Node: &restricted.Node{Chain: chain}}
	owed := resumeGated(gatedMakerConfig{stateDir: dir, rfaPerVb: 0}, party)
	if owed != 1 {
		t.Fatalf("resumeGated with rfaPerVb=0 owed = %d, want 1", owed)
	}
	if fake.lockCalls != 0 || len(fake.broadcastTxs) != 0 {
		t.Fatalf("expected no lock/broadcast activity with rfaPerVb=0, got locks=%d txs=%d", fake.lockCalls, len(fake.broadcastTxs))
	}
}

func TestResumeGatedReportsStateWriteFailure(t *testing.T) {
	assetHex := strings.Repeat("1a", 32)
	oldFeeHex := strings.Repeat("2b", 32)
	altFeeHex := strings.Repeat("3c", 32)
	expiry := uint32(1_700_000_000)

	pl, tree := makeTestPlaced(t, assetHex, oldFeeHex, expiry)
	altTxid := strings.Repeat("cd", 32)
	altSPK := hex.EncodeToString(append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x34}, 20)...))

	fake := &gatedFakeRPC{
		medianTime:       int64(expiry) + 600,
		rates:            map[string]int64{altFeeHex: 100_000_000},
		minRelayRfaPerVb: 2,
		chainUTXOs: map[string]map[string]interface{}{
			fmt.Sprintf("%s:%d", pl.Txid, pl.Vout): {
				"value":        json.Number("0.00000600"),
				"asset":        assetHex,
				"scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(tree.ScriptPubKey)},
			},
		},
		walletUTXOs: []map[string]interface{}{
			{
				"txid":          altTxid,
				"vout":          uint32(0),
				"asset":         altFeeHex,
				"amount":        json.Number("0.00050000"),
				"scriptPubKey":  altSPK,
				"spendable":     true,
				"confirmations": int64(4),
				"safe":          true,
			},
		},
		locked: map[string]bool{
			fmt.Sprintf("%s:%d", pl.Reserve.Txid, pl.Reserve.Vout): true,
		},
	}
	chain, cleanup := fake.start(t)
	defer cleanup()

	dir := t.TempDir()
	if err := writeGatedState(dir, &gatedState{Placed: pl, OfferID: "offer-ro-dir"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()

	party := &restricted.Party{Node: &restricted.Node{Chain: chain}}
	owed := resumeGated(gatedMakerConfig{stateDir: dir, rfaPerVb: 2}, party)
	if len(fake.broadcastTxs) != 1 {
		t.Fatalf("broadcastTxs = %d, want 1", len(fake.broadcastTxs))
	}
	if owed != 1 {
		t.Fatalf("expected owed = 1 when state write fails, got %d", owed)
	}
}
