package esplora

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/vulpemventures/go-elements/confidential"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"
)

func TestUtxoPool(t *testing.T) {
	for _, shared := range []bool{false, true} {
		t.Run(fmt.Sprint(shared), func(t *testing.T) {
			const count = 240
			tx := transaction.NewTx(2)
			asset := strings.Repeat("01", 32)
			ab, _ := elementsutil.AssetHashToBytes(asset)
			outs := make([]witnessUtxo, count)
			for i := range outs {
				v, _ := elementsutil.ValueToBytes(uint64(i + 1))
				tx.AddOutput(transaction.NewTxOutput(ab, v, []byte{0x51, byte(i)}))
				hash := fmt.Sprintf("%064x", i+1)
				if shared {
					hash = strings.Repeat("ab", 32)
				}
				outs[i] = witnessUtxo{UHash: hash, UIndex: uint32(i), UValue: uint64(i + 1), UAsset: asset, UStatus: status{Confirmed: true}}
			}
			raw, err := tx.ToHex()
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			active, maxActive := 0, 0
			calls := map[string]int{}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/address/") {
					json.NewEncoder(w).Encode(outs)
					return
				}
				if !strings.HasSuffix(r.URL.Path, "/hex") {
					t.Errorf("unexpected request %s", r.URL.Path)
					http.NotFound(w, r)
					return
				}
				mu.Lock()
				calls[r.URL.Path]++
				active++
				if active > maxActive {
					maxActive = active
				}
				mu.Unlock()
				defer func() { mu.Lock(); active--; mu.Unlock() }()
				time.Sleep(time.Millisecond)
				fmt.Fprint(w, raw)
			}))
			defer srv.Close()
			e := &esplora{srv.URL, NewHTTPClient(time.Second)}
			got, err := e.GetUnspents("test", nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != count {
				t.Fatalf("got %d outputs", len(got))
			}
			for i, u := range got {
				if u.Hash() != outs[i].UHash || u.Index() != uint32(i) || u.Value() != uint64(i+1) || u.Asset() != asset || !bytes.Equal(u.Script(), []byte{0x51, byte(i)}) || !u.IsConfirmed() {
					t.Fatalf("output %d mismatch: %#v", i, u)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if maxActive > utxoWorkerLimit {
				t.Fatalf("concurrency %d", maxActive)
			}
			expected := count
			if shared {
				expected = 1
			}
			if len(calls) != expected {
				t.Fatalf("distinct requests %d", len(calls))
			}
			for path, n := range calls {
				if n != 1 {
					t.Errorf("%s fetched %d times", path, n)
				}
			}
		})
	}
}

func TestUtxoPoolCancelsRequests(t *testing.T) {
	var mu sync.Mutex
	active := 0
	ready := make(chan struct{})
	var once sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/address/") {
			outs := make([]witnessUtxo, 100)
			for i := range outs {
				outs[i].UHash = fmt.Sprintf("%064x", i)
			}
			json.NewEncoder(w).Encode(outs)
			return
		}
		mu.Lock()
		active++
		if active == utxoWorkerLimit {
			once.Do(func() { close(ready) })
		}
		mu.Unlock()
		defer func() { mu.Lock(); active--; mu.Unlock() }()
		select {
		case <-ready:
		case <-r.Context().Done():
			return
		}
		if strings.Contains(r.URL.Path, strings.Repeat("0", 64)) {
			http.Error(w, "failed transaction", 500)
			return
		}
		<-r.Context().Done()
	}))
	defer srv.Close()
	e := &esplora{srv.URL, NewHTTPClient(3 * time.Second)}
	done := make(chan error, 1)
	go func() { _, err := e.GetUnspents("test", nil); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "failed transaction") {
			t.Fatalf("error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("workers did not stop promptly")
	}
	deadline := time.Now().Add(time.Second)
	for {
		mu.Lock()
		n := active
		mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d requests leaked", n)
		}
		time.Sleep(time.Millisecond)
	}
}

func testRand32(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func testExplicitOut(t *testing.T, asset string, v uint64, script []byte) *transaction.TxOutput {
	t.Helper()
	ab, err := elementsutil.AssetHashToBytes(asset)
	if err != nil {
		t.Fatal(err)
	}
	vb, _ := elementsutil.ValueToBytes(v)
	return transaction.NewTxOutput(ab, vb, script)
}

func TestUtxoPoolInvalidResponses(t *testing.T) {
	assetHex := strings.Repeat("25", 32)
	h := strings.Repeat("aa", 32)
	tx := transaction.NewTx(2)
	tx.AddOutput(testExplicitOut(t, assetHex, 1, []byte{0x51}))
	tx.AddOutput(testExplicitOut(t, assetHex, 2, []byte{0x52}))
	good, err := tx.ToHex()
	if err != nil {
		t.Fatal(err)
	}

	for _, vout := range []uint64{2, 3, 4294967295} {
		t.Run(fmt.Sprintf("vout_oob_%d", vout), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/address/") {
					fmt.Fprintf(w, `[{"txid":"%s","vout":0,"value":1,"asset":"%s","status":{"confirmed":true}},{"txid":"%s","vout":%d,"value":1,"asset":"%s","status":{"confirmed":true}}]`, h, assetHex, h, vout, assetHex)
					return
				}
				fmt.Fprint(w, good)
			}))
			defer srv.Close()
			e := &esplora{srv.URL, NewHTTPClient(2 * time.Second)}
			if _, err := e.GetUnspents("a", nil); err == nil || !strings.Contains(err.Error(), "out of range") {
				t.Fatalf("vout %d: expected out of range error, got %v", vout, err)
			}
		})
	}

	for _, badVout := range []string{"-1", "4294967296", "1.5", `"0"`} {
		t.Run("bad_vout_"+badVout, func(t *testing.T) {
			var hexCalls int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/address/") {
					fmt.Fprintf(w, `[{"txid":"%s","vout":%s,"value":1,"asset":"%s"}]`, h, badVout, assetHex)
					return
				}
				atomic.AddInt64(&hexCalls, 1)
				fmt.Fprint(w, good)
			}))
			defer srv.Close()
			e := &esplora{srv.URL, NewHTTPClient(2 * time.Second)}
			if _, err := e.GetUnspents("a", nil); err == nil {
				t.Fatalf("vout %s accepted", badVout)
			}
			if atomic.LoadInt64(&hexCalls) != 0 {
				t.Fatalf("vout %s fetched tx hex", badVout)
			}
		})
	}

	for name, body := range map[string]string{
		"empty":     "",
		"nonhex":    "zz",
		"truncated": good[:len(good)/2],
		"json":      `{"txid":"x"}`,
	} {
		t.Run("bad_body_"+name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/address/") {
					fmt.Fprintf(w, `[{"txid":"%s","vout":0,"value":1,"asset":"%s"}]`, h, assetHex)
					return
				}
				fmt.Fprint(w, body)
			}))
			defer srv.Close()
			e := &esplora{srv.URL, NewHTTPClient(2 * time.Second)}
			if _, err := e.GetUnspents("a", nil); err == nil {
				t.Fatalf("bad body %s accepted", name)
			}
		})
	}

	t.Run("http_404", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/address/") {
				fmt.Fprintf(w, `[{"txid":"%s","vout":0,"value":1,"asset":"%s"}]`, h, assetHex)
				return
			}
			http.Error(w, "Transaction not found", http.StatusNotFound)
		}))
		defer srv.Close()
		e := &esplora{srv.URL, NewHTTPClient(2 * time.Second)}
		if _, err := e.GetUnspents("a", nil); err == nil || !strings.Contains(err.Error(), "Transaction not found") {
			t.Fatalf("expected 404 error, got %v", err)
		}
	})
}

func TestUtxoPoolStatusShapes(t *testing.T) {
	assetHex := strings.Repeat("25", 32)
	h := strings.Repeat("aa", 32)
	tx := transaction.NewTx(2)
	tx.AddOutput(testExplicitOut(t, assetHex, 1, []byte{0x51}))
	raw, err := tx.ToHex()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		``:                              false,
		`,"status":null`:                false,
		`,"status":{}`:                  false,
		`,"status":{"confirmed":false}`: false,
		`,"status":{"confirmed":true,"block_height":7,"block_hash":"` + strings.Repeat("bb", 32) + `","block_time":1}`: true,
	}
	for frag, want := range cases {
		var statusCalls int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasPrefix(r.URL.Path, "/address/"):
				fmt.Fprintf(w, `[{"txid":"%s","vout":0,"value":1,"asset":"%s"%s}]`, h, assetHex, frag)
			case strings.HasSuffix(r.URL.Path, "/hex"):
				fmt.Fprint(w, raw)
			case strings.HasSuffix(r.URL.Path, "/status"):
				atomic.AddInt64(&statusCalls, 1)
				fmt.Fprint(w, `{"confirmed":true}`)
			default:
				http.NotFound(w, r)
			}
		}))
		e := &esplora{srv.URL, NewHTTPClient(2 * time.Second)}
		got, err := e.GetUnspents("a", nil)
		srv.Close()
		if err != nil {
			t.Fatalf("%q: %v", frag, err)
		}
		if got[0].IsConfirmed() != want {
			t.Fatalf("%q: confirmed=%v want %v", frag, got[0].IsConfirmed(), want)
		}
		if atomic.LoadInt64(&statusCalls) != 0 {
			t.Fatalf("%q: unexpected /tx/status call", frag)
		}
	}
}

func TestUtxoPoolConfidentialRoundTrip(t *testing.T) {
	assetHex := strings.Repeat("25", 32)
	recv, _ := btcec.NewPrivateKey()
	other, _ := btcec.NewPrivateKey()
	assetInternal := testRand32(t)

	makeConf := func(val uint64, script []byte) (*transaction.TxOutput, []byte, []byte) {
		eph, _ := btcec.NewPrivateKey()
		nonce, err := confidential.NonceHash(recv.PubKey().SerializeCompressed(), eph.Serialize())
		if err != nil {
			t.Fatal(err)
		}
		abf := testRand32(t)
		vbf := testRand32(t)
		ac, err := confidential.AssetCommitment(append([]byte{}, assetInternal...), append([]byte{}, abf...))
		if err != nil {
			t.Fatal(err)
		}
		vc, err := confidential.ValueCommitment(val, ac, append([]byte{}, vbf...))
		if err != nil {
			t.Fatal(err)
		}
		var vbf32 [32]byte
		copy(vbf32[:], vbf)
		rp, err := confidential.RangeProof(confidential.RangeProofArgs{
			Value: val, Nonce: nonce, Asset: append([]byte{}, assetInternal...),
			AssetBlindingFactor: append([]byte{}, abf...), ValueBlindFactor: vbf32,
			ValueCommit: vc, ScriptPubkey: script, Exp: 0, MinBits: 52,
		})
		if err != nil {
			t.Fatal(err)
		}
		sp, ok := confidential.SurjectionProof(confidential.SurjectionProofArgs{
			OutputAsset: append([]byte{}, assetInternal...), OutputAssetBlindingFactor: append([]byte{}, abf...),
			InputAssets: [][]byte{append([]byte{}, assetInternal...)}, InputAssetBlindingFactors: [][]byte{testRand32(t)},
			Seed: testRand32(t), NumberOfTargets: 1,
		})
		if !ok {
			t.Fatal("surjection proof failed")
		}
		return &transaction.TxOutput{
			Asset: ac, Value: vc, Script: script, Nonce: eph.PubKey().SerializeCompressed(),
			RangeProof: rp, SurjectionProof: sp,
		}, abf, vbf
	}

	c1, abf1, vbf1 := makeConf(123456789, append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x11}, 20)...))
	c2, abf2, vbf2 := makeConf(42, append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x22}, 20)...))

	tx := transaction.NewTx(2)
	tx.AddOutput(testExplicitOut(t, assetHex, 7, []byte{0x51}))
	tx.AddOutput(c1)
	tx.AddOutput(c2)
	raw, err := tx.ToHex()
	if err != nil {
		t.Fatal(err)
	}
	h := tx.TxHash().String()
	utxoJSON := fmt.Sprintf(`[
		{"txid":"%[1]s","vout":2,"valuecommitment":"%[2]s","assetcommitment":"%[3]s","status":{"confirmed":true}},
		{"txid":"%[1]s","vout":0,"value":7,"asset":"%[4]s","status":{"confirmed":false}},
		{"txid":"%[1]s","vout":1,"valuecommitment":"%[5]s","assetcommitment":"%[6]s","status":{"confirmed":true}}
	]`, h, hex.EncodeToString(c2.Value), hex.EncodeToString(c2.Asset), assetHex, hex.EncodeToString(c1.Value), hex.EncodeToString(c1.Asset))

	serveTx := func(t *testing.T) (*esplora, *int64) {
		var hexCalls int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/address/") {
				fmt.Fprint(w, utxoJSON)
				return
			}
			atomic.AddInt64(&hexCalls, 1)
			fmt.Fprint(w, raw)
		}))
		t.Cleanup(srv.Close)
		return &esplora{srv.URL, NewHTTPClient(2 * time.Second)}, &hexCalls
	}

	for _, tc := range []struct {
		name     string
		keys     [][]byte
		revealed bool
	}{
		{"withKey", [][]byte{other.Serialize(), recv.Serialize()}, true},
		{"noKey", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, calls := serveTx(t)
			got, err := e.GetUnspents("a", tc.keys)
			if err != nil {
				t.Fatal(err)
			}
			if atomic.LoadInt64(calls) != 1 {
				t.Fatalf("expected 1 tx hex fetch, got %d", atomic.LoadInt64(calls))
			}
			if len(got) != 3 || got[0].Index() != 2 || got[1].Index() != 0 || got[2].Index() != 1 {
				t.Fatalf("order not preserved")
			}
			for _, item := range []struct {
				idx int
				out *transaction.TxOutput
				val uint64
				abf []byte
				vbf []byte
			}{
				{0, c2, 42, abf2, vbf2},
				{2, c1, 123456789, abf1, vbf1},
			} {
				u := got[item.idx]
				if !u.IsConfidential() || !u.IsConfirmed() {
					t.Fatalf("idx %d flags mismatch", item.idx)
				}
				if !bytes.Equal(u.Script(), item.out.Script) || !bytes.Equal(u.Nonce(), item.out.Nonce) ||
					!bytes.Equal(u.RangeProof(), item.out.RangeProof) || !bytes.Equal(u.SurjectionProof(), item.out.SurjectionProof) ||
					u.ValueCommitment() != hex.EncodeToString(item.out.Value) || u.AssetCommitment() != hex.EncodeToString(item.out.Asset) {
					t.Fatalf("idx %d proof/script/commitment mismatch", item.idx)
				}
				_, po, err := u.Parse()
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(po.Asset, item.out.Asset) || !bytes.Equal(po.Value, item.out.Value) || !bytes.Equal(po.Nonce, item.out.Nonce) ||
					!bytes.Equal(po.Script, item.out.Script) || !bytes.Equal(po.RangeProof, item.out.RangeProof) || !bytes.Equal(po.SurjectionProof, item.out.SurjectionProof) {
					t.Fatalf("idx %d Parse() mismatch", item.idx)
				}
				if tc.revealed {
					if !u.IsRevealed() || u.Value() != item.val || !bytes.Equal(u.ValueBlinder(), item.vbf) || !bytes.Equal(u.AssetBlinder(), item.abf) ||
						u.Asset() != hex.EncodeToString(elementsutil.ReverseBytes(assetInternal)) {
						t.Fatalf("idx %d unblinded mismatch", item.idx)
					}
				} else if u.IsRevealed() || u.Value() != 0 {
					t.Fatalf("idx %d revealed without key", item.idx)
				}
			}
			exp := got[1]
			if exp.IsConfidential() || exp.IsConfirmed() || exp.Value() != 7 || exp.Asset() != assetHex || !bytes.Equal(exp.Script(), []byte{0x51}) {
				t.Fatalf("explicit output mismatch: %#v", exp)
			}
		})
	}

	t.Run("wrongKey", func(t *testing.T) {
		e, _ := serveTx(t)
		if _, err := e.GetUnspents("a", [][]byte{other.Serialize()}); err == nil || !strings.Contains(err.Error(), "unable to unblind") {
			t.Fatalf("expected unable to unblind error, got %v", err)
		}
	})
}
