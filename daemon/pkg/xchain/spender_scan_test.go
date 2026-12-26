package xchain

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type fakeSpenderChain struct {
	mu          sync.Mutex
	txindex     bool
	tipHeight   int64
	utxos       map[string]bool
	mempool     []string
	rawTxs      map[string]map[string]interface{}
	walletTxs   map[string]map[string]interface{}
	blocksByH   map[int64]fakeBlock
	headersByBH map[string]map[string]interface{}
	getBlockErr map[int64]string
}

type fakeBlock struct {
	hash string
	txs  []map[string]interface{}
}

func (f *fakeSpenderChain) start(t *testing.T, wallet string) *Chain {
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
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":     req.ID,
				"result": res,
			})
		}

		f.mu.Lock()
		defer f.mu.Unlock()

		switch req.Method {
		case "gettxout":
			var txid string
			var vout uint32
			_ = json.Unmarshal(req.Params[0], &txid)
			_ = json.Unmarshal(req.Params[1], &vout)
			if f.utxos[fmt.Sprintf("%s:%d", txid, vout)] {
				reply(map[string]interface{}{"confirmations": 1}, 0, "")
				return
			}
			reply(nil, 0, "")

		case "getrawmempool":
			if f.mempool == nil {
				reply([]string{}, 0, "")
				return
			}
			reply(f.mempool, 0, "")

		case "getrawtransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if !f.txindex {
				reply(nil, -5, "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.")
				return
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

		case "getblockhash":
			var h int64
			_ = json.Unmarshal(req.Params[0], &h)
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
					if msg := f.getBlockErr[h]; msg != "" {
						reply(nil, -1, msg)
						return
					}
					reply(map[string]interface{}{"hash": bh, "tx": b.txs}, 0, "")
					return
				}
			}
			var parsed int64
			if _, err := fmt.Sscanf(bh, "bh-%d", &parsed); err == nil {
				if msg := f.getBlockErr[parsed]; msg != "" {
					reply(nil, -1, msg)
					return
				}
			}
			reply(map[string]interface{}{"hash": bh, "tx": []map[string]interface{}{}}, 0, "")

		default:
			reply(nil, -32601, "unsupported method: "+req.Method)
		}
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, portStr, _ := strings.Cut(u.Host, ":")
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	return NewChain(NewRPC(host, port, "u", "p"), wallet)
}

func TestBlockHashOfTxWalletFallback(t *testing.T) {
	txid := strings.Repeat("11", 32)

	t.Run("falls-back-to-gettransaction-without-txindex", func(t *testing.T) {
		f := &fakeSpenderChain{
			txindex: false,
			walletTxs: map[string]map[string]interface{}{
				txid: {"blockhash": "blk-10", "confirmations": 75},
			},
		}
		c := f.start(t, "w")
		bh, err := c.BlockHashOfTx(txid)
		if err != nil || bh != "blk-10" {
			t.Fatalf("BlockHashOfTx = (%q, %v), want (\"blk-10\", nil)", bh, err)
		}
	})

	t.Run("rejects-unconfirmed-or-conflicted-wallet-tx", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			wtx  map[string]interface{}
		}{
			{"zero-confs", map[string]interface{}{"blockhash": "blk-10", "confirmations": 0}},
			{"negative-confs", map[string]interface{}{"blockhash": "blk-10", "confirmations": -1}},
			{"missing-blockhash", map[string]interface{}{"confirmations": 5}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := &fakeSpenderChain{
					txindex:   false,
					walletTxs: map[string]map[string]interface{}{txid: tc.wtx},
				}
				c := f.start(t, "w")
				if bh, err := c.BlockHashOfTx(txid); err == nil || bh != "" {
					t.Fatalf("BlockHashOfTx(%s) = (%q, %v), want error", tc.name, bh, err)
				}
			})
		}
	})

	t.Run("preserves-raw-error-when-wallet-also-fails", func(t *testing.T) {
		f := &fakeSpenderChain{
			txindex:   false,
			walletTxs: map[string]map[string]interface{}{},
		}
		c := f.start(t, "w")
		_, err := c.BlockHashOfTx(txid)
		if err == nil || !strings.Contains(err.Error(), "No such mempool or blockchain transaction") {
			t.Fatalf("expected original getrawtransaction error, got %v", err)
		}
	})
}

func TestSpenderScanBeyondFiftyBlocks(t *testing.T) {
	lockTxid := strings.Repeat("aa", 32)
	spendTxid := strings.Repeat("bb", 32)
	secret := bytes.Repeat([]byte{0x42}, 32)
	witnessHex := []string{hex.EncodeToString(secret), "deadbeef"}

	makeChain := func(txindex bool) *fakeSpenderChain {
		return &fakeSpenderChain{
			txindex:   txindex,
			tipHeight: 85, // 73 blocks after the spend at height 12 (> scanWindow 50)
			utxos:     map[string]bool{},
			rawTxs: map[string]map[string]interface{}{
				lockTxid: {"txid": lockTxid, "blockhash": "blk-10", "confirmations": 76},
			},
			walletTxs: map[string]map[string]interface{}{
				lockTxid: {"blockhash": "blk-10", "confirmations": 76},
			},
			blocksByH: map[int64]fakeBlock{
				10: {hash: "blk-10"},
				12: {
					hash: "blk-12",
					txs: []map[string]interface{}{
						{
							"txid": spendTxid,
							"vin": []map[string]interface{}{
								{"txid": lockTxid, "vout": 0, "txinwitness": witnessHex},
							},
						},
					},
				},
			},
			headersByBH: map[string]map[string]interface{}{
				"blk-10":      {"height": 10, "confirmations": 76},
				"blk-12":      {"height": 12, "confirmations": 74},
				"blk-orphan":  {"height": 10, "confirmations": -1},
			},
			getBlockErr: map[int64]string{},
		}
	}

	t.Run("with-txindex", func(t *testing.T) {
		c := makeChain(true).start(t, "w")
		info, err := c.SpenderInfo(lockTxid, 0)
		if err != nil {
			t.Fatalf("SpenderInfo failed: %v", err)
		}
		if info == nil || info.TxID != spendTxid || info.BlockHash != "blk-12" {
			t.Fatalf("SpenderInfo = %+v, want tx=%s block=blk-12", info, spendTxid)
		}
		if len(info.Witness) != 2 || !bytes.Equal(info.Witness[0], secret) {
			t.Fatalf("unexpected decoded witness: %x", info.Witness)
		}
		got, err := c.SpenderOf(lockTxid, 0)
		if err != nil || got != spendTxid {
			t.Fatalf("SpenderOf = (%q, %v), want %s", got, err, spendTxid)
		}
	})

	t.Run("without-txindex-wallet-fallback", func(t *testing.T) {
		c := makeChain(false).start(t, "w")
		info, err := c.SpenderInfo(lockTxid, 0)
		if err != nil {
			t.Fatalf("SpenderInfo without txindex failed: %v", err)
		}
		if info == nil || info.TxID != spendTxid || info.BlockHash != "blk-12" {
			t.Fatalf("SpenderInfo = %+v, want tx=%s block=blk-12", info, spendTxid)
		}
		if len(info.Witness) != 2 || !bytes.Equal(info.Witness[0], secret) {
			t.Fatalf("unexpected decoded witness: %x", info.Witness)
		}
	})

	t.Run("without-txindex-non-wallet-uses-active-hint", func(t *testing.T) {
		f := makeChain(false)
		delete(f.walletTxs, lockTxid)
		c := f.start(t, "w")

		info, err := c.SpenderInfoSince(lockTxid, 0, "blk-10")
		if err != nil {
			t.Fatalf("SpenderInfoSince with hint failed: %v", err)
		}
		if info == nil || info.TxID != spendTxid || info.BlockHash != "blk-12" {
			t.Fatalf("SpenderInfoSince = %+v, want tx=%s block=blk-12", info, spendTxid)
		}
	})

	t.Run("orphaned-hint-ignored-and-fails-closed", func(t *testing.T) {
		f := makeChain(false)
		delete(f.walletTxs, lockTxid)
		c := f.start(t, "w")

		info, err := c.SpenderInfoSince(lockTxid, 0, "blk-orphan")
		if err == nil || info != nil {
			t.Fatalf("expected error with orphaned hint for >50-block spend, got (%+v, %v)", info, err)
		}
	})

	t.Run("block-read-error-fails-closed", func(t *testing.T) {
		f := makeChain(true)
		f.getBlockErr[11] = "disk read failure"
		c := f.start(t, "w")

		info, err := c.SpenderInfo(lockTxid, 0)
		if err == nil || info != nil || !strings.Contains(err.Error(), "disk read failure") {
			t.Fatalf("expected block read error, got (%+v, %v)", info, err)
		}
	})

	t.Run("unspent-outpoint-returns-nil", func(t *testing.T) {
		f := makeChain(true)
		f.utxos[fmt.Sprintf("%s:%d", lockTxid, 0)] = true
		c := f.start(t, "w")

		info, err := c.SpenderInfo(lockTxid, 0)
		if err != nil || info != nil {
			t.Fatalf("expected (nil, nil) for unspent coin, got (%+v, %v)", info, err)
		}
	})
}
