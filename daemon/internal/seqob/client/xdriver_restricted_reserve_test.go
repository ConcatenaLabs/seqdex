package client

import (
	"context"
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

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

type restrictedTestNode struct {
	assetHex    string
	potAssetHex string
	sellerAID   string
	buyerAID    string
	sellerKey   *btcec.PrivateKey
	policyKey   *btcec.PrivateKey
	enclaveSPK  []byte

	mu           sync.Mutex
	enclaveCoins []testEnclaveCoin
	walletCoins  []testWalletCoin
	lockedWallet map[string]bool
	lockCalls    int
	unlockCalls  int
}

type testEnclaveCoin struct {
	txid   string
	vout   uint32
	amount string
}

type testWalletCoin struct {
	txid   string
	vout   uint32
	amount string
}

func newRestrictedTestParty(t *testing.T) (*restrictedTestNode, *restricted.Party) {
	t.Helper()
	sellerKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	policyKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	encTree, err := covenant.EnclaveTree(restricted.XOnly(sellerKey), restricted.XOnly(policyKey), nil)
	if err != nil {
		t.Fatal(err)
	}
	n := &restrictedTestNode{
		assetHex:     strings.Repeat("aa", 32),
		potAssetHex:  strings.Repeat("bb", 32),
		sellerAID:    "maker-aid",
		buyerAID:     "taker-aid",
		sellerKey:    sellerKey,
		policyKey:    policyKey,
		enclaveSPK:   encTree.ScriptPubKey,
		lockedWallet: map[string]bool{},
	}

	policySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/assets/"+n.assetHex:
			px := restricted.XOnly(n.policyKey)
			_ = json.NewEncoder(w).Encode(restricted.Asset{
				ID:        n.assetHex,
				Ticker:    "RST",
				Precision: 8,
				PolicyPub: hex.EncodeToString(px[:]),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/"+n.sellerAID+"/address":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"script_pubkey": hex.EncodeToString(n.enclaveSPK),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/eligibility":
			_ = json.NewEncoder(w).Encode(restricted.Eligibility{Eligible: true})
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
		writeRes := func(res interface{}) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "result": res})
		}

		n.mu.Lock()
		defer n.mu.Unlock()
		switch req.Method {
		case "getfeeexchangerates":
			writeRes(map[string]int64{n.potAssetHex: 100_000_000})
		case "dumpassetlabels":
			writeRes(map[string]string{})
		case "getblockchaininfo":
			writeRes(map[string]interface{}{"mediantime": time.Now().Unix()})
		case "scantxoutset":
			out := make([]map[string]interface{}, 0, len(n.enclaveCoins))
			for _, c := range n.enclaveCoins {
				out = append(out, map[string]interface{}{
					"txid":   c.txid,
					"vout":   c.vout,
					"asset":  n.assetHex,
					"amount": json.Number(c.amount),
				})
			}
			writeRes(map[string]interface{}{"success": true, "unspents": out})
		case "gettxout":
			var txid string
			var vout uint32
			_ = json.Unmarshal(req.Params[0], &txid)
			_ = json.Unmarshal(req.Params[1], &vout)
			for _, c := range n.enclaveCoins {
				if c.txid == txid && c.vout == vout {
					writeRes(map[string]interface{}{
						"value":        json.Number(c.amount),
						"asset":        n.assetHex,
						"scriptPubKey": map[string]string{"hex": hex.EncodeToString(n.enclaveSPK)},
					})
					return
				}
			}
			writeRes(nil)
		case "listunspent":
			out := make([]map[string]interface{}, 0, len(n.walletCoins))
			for _, c := range n.walletCoins {
				if n.lockedWallet[fmt.Sprintf("%s:%d", c.txid, c.vout)] {
					continue
				}
				out = append(out, map[string]interface{}{
					"txid":          c.txid,
					"vout":          c.vout,
					"asset":         n.potAssetHex,
					"amount":        json.Number(c.amount),
					"scriptPubKey":  "0014" + strings.Repeat("22", 20),
					"spendable":     true,
					"amountblinder": strings.Repeat("00", 32),
				})
			}
			writeRes(out)
		case "lockunspent":
			var unlock bool
			var ops []struct {
				Txid string `json:"txid"`
				Vout uint32 `json:"vout"`
			}
			_ = json.Unmarshal(req.Params[0], &unlock)
			_ = json.Unmarshal(req.Params[1], &ops)
			if unlock {
				n.unlockCalls++
				for _, op := range ops {
					delete(n.lockedWallet, fmt.Sprintf("%s:%d", op.Txid, op.Vout))
				}
			} else {
				n.lockCalls++
				for _, op := range ops {
					n.lockedWallet[fmt.Sprintf("%s:%d", op.Txid, op.Vout)] = true
				}
			}
			writeRes(true)
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"id":    req.ID,
				"error": map[string]interface{}{"code": -32601, "message": "unexpected rpc " + req.Method},
			})
		}
	}))
	t.Cleanup(rpcSrv.Close)

	u, err := url.Parse(rpcSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	party := &restricted.Party{
		Node:   &restricted.Node{Chain: xchain.NewChain(xchain.NewRPC(u.Hostname(), port, "u", "p"), "w")},
		Policy: restricted.NewPolicy(policySrv.URL),
		AID:    n.sellerAID,
		Key:    sellerKey,
		Asset:  n.assetHex,
	}
	return n, party
}

func (n *restrictedTestNode) addEnclave(txid string, vout uint32, atoms uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.enclaveCoins = append(n.enclaveCoins, testEnclaveCoin{
		txid:   txid,
		vout:   vout,
		amount: fmt.Sprintf("%.8f", float64(atoms)/1e8),
	})
}

func (n *restrictedTestNode) addWallet(txid string, vout uint32, atoms uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.walletCoins = append(n.walletCoins, testWalletCoin{
		txid:   txid,
		vout:   vout,
		amount: fmt.Sprintf("%.8f", float64(atoms)/1e8),
	})
}

func (n *restrictedTestNode) lockedCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.lockedWallet)
}

func restrictedTestCrypters(t *testing.T) (makerC, takerC *Crypter) {
	t.Helper()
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
	return mc, tc
}

func newTestRestrictedSwap(party *restricted.Party, c *Crypter, potAsset string) *RestrictedSwap {
	return &RestrictedSwap{
		Party:         party,
		Crypter:       c,
		BtcMedianTime: func() (int64, error) { return time.Now().Unix(), nil },
		Value:         100,
		BtcAmount:     50000,
		PotAsset:      potAsset,
		PotAmount:     20000,
		RfaPerVb:      2,
		BtcFee:        1000,
		Timing: XcTiming{
			TermsReqWait: 2 * time.Second,
			BtcConfWait:  300 * time.Millisecond,
			Poll:         10 * time.Millisecond,
		},
	}
}

func TestRunMakerRestrictedSellRefusesWithoutPotOrEnclaveCoinsBeforeTerms(t *testing.T) {
	t.Run("no_pot_coins", func(t *testing.T) {
		n, party := newRestrictedTestParty(t)
		n.addEnclave(strings.Repeat("01", 32), 0, 100)
		mc, tc := restrictedTestCrypters(t)

		in := make(chan []byte, 4)
		out := make(chan []byte, 4)
		reqBytes, err := (&XcMsg{Type: XcTermsRequest, TakerAID: n.buyerAID}).Seal(tc)
		if err != nil {
			t.Fatal(err)
		}
		in <- reqBytes

		r := newTestRestrictedSwap(party, mc, n.potAssetHex)
		_, runErr := RunMakerRestrictedSell(r, func([]byte) (XcOps, error) {
			t.Fatal("newOps must not be called")
			return nil, nil
		}, in, func(b []byte) error { out <- b; return nil })
		if runErr == nil || !strings.Contains(runErr.Error(), "the wallet holds 0") {
			t.Fatalf("RunMakerRestrictedSell err = %v, want wallet holds 0", runErr)
		}
		select {
		case raw := <-out:
			m, err := OpenXcMsg(raw, tc)
			if err != nil {
				t.Fatal(err)
			}
			if m.Type != XcFail || m.Code != "unavailable" {
				t.Fatalf("maker sent %+v, want XcFail(unavailable)", m)
			}
		default:
			t.Fatal("maker sent no failure message")
		}
		if len(out) != 0 {
			t.Fatalf("maker sent %d extra messages; terms must never be sent", len(out))
		}
		if n.lockedCount() != 0 {
			t.Fatalf("locked wallet coins = %d, want 0", n.lockedCount())
		}
	})

	t.Run("no_enclave_coins", func(t *testing.T) {
		n, party := newRestrictedTestParty(t)
		n.addWallet(strings.Repeat("02", 32), 0, 50000)
		mc, tc := restrictedTestCrypters(t)

		in := make(chan []byte, 4)
		out := make(chan []byte, 4)
		reqBytes, _ := (&XcMsg{Type: XcTermsRequest, TakerAID: n.buyerAID}).Seal(tc)
		in <- reqBytes

		r := newTestRestrictedSwap(party, mc, n.potAssetHex)
		_, runErr := RunMakerRestrictedSell(r, nil, in, func(b []byte) error { out <- b; return nil })
		if runErr == nil || !strings.Contains(runErr.Error(), "enclave holds 0") {
			t.Fatalf("RunMakerRestrictedSell err = %v, want enclave holds 0", runErr)
		}
		select {
		case raw := <-out:
			m, err := OpenXcMsg(raw, tc)
			if err != nil {
				t.Fatal(err)
			}
			if m.Type != XcFail || m.Code != "unavailable" {
				t.Fatalf("maker sent %+v, want XcFail(unavailable)", m)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for maker failure message")
		}
		if n.lockedCount() != 0 {
			t.Fatalf("locked wallet coins = %d, want 0", n.lockedCount())
		}
	})
}

func TestRunMakerRestrictedSellReservesAndReleasesOnEveryAbortPath(t *testing.T) {
	cases := []struct {
		name  string
		abort func(t *testing.T, tc *Crypter, in chan []byte, cancel context.CancelFunc)
	}{
		{
			name: "taker_sends_fail",
			abort: func(t *testing.T, tc *Crypter, in chan []byte, _ context.CancelFunc) {
				b, _ := (&XcMsg{Type: XcFail, Code: "abort", Message: "changed mind"}).Seal(tc)
				in <- b
			},
		},
		{
			name: "taker_disconnects",
			abort: func(_ *testing.T, _ *Crypter, in chan []byte, _ context.CancelFunc) {
				close(in)
			},
		},
		{
			name: "context_canceled",
			abort: func(_ *testing.T, _ *Crypter, _ chan []byte, cancel context.CancelFunc) {
				cancel()
			},
		},
		{
			name: "taker_timeout",
			abort: func(_ *testing.T, _ *Crypter, _ chan []byte, _ context.CancelFunc) {
				// Let BtcConfWait elapse.
			},
		},
	}

	for _, tcCase := range cases {
		t.Run(tcCase.name, func(t *testing.T) {
			n, party := newRestrictedTestParty(t)
			n.addEnclave(strings.Repeat("11", 32), 0, 100)
			n.addWallet(strings.Repeat("22", 32), 0, 50000)

			mc, tc := restrictedTestCrypters(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			in := make(chan []byte, 4)
			out := make(chan []byte, 4)
			reqBytes, _ := (&XcMsg{Type: XcTermsRequest, TakerAID: n.buyerAID}).Seal(tc)
			in <- reqBytes

			r := newTestRestrictedSwap(party, mc, n.potAssetHex)
			r.Ctx = ctx
			if tcCase.name != "taker_timeout" {
				r.Timing.BtcConfWait = 5 * time.Second
			}

			done := make(chan error, 1)
			go func() {
				_, err := RunMakerRestrictedSell(r, nil, in, func(b []byte) error { out <- b; return nil })
				done <- err
			}()

			// Wait for XcTerms: coins must already be locked/reserved when terms are sent.
			select {
			case raw := <-out:
				m, err := OpenXcMsg(raw, tc)
				if err != nil {
					t.Fatal(err)
				}
				if m.Type != XcTerms {
					t.Fatalf("expected XcTerms, got %+v", m)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for XcTerms")
			}

			if n.lockedCount() != 1 {
				t.Fatalf("while waiting after XcTerms: locked wallet coins = %d, want 1", n.lockedCount())
			}
			// Another reservation cannot take the same coins while the first lift is waiting.
			if _, err := party.ReserveLock(100, n.potAssetHex, 20000, 2); err == nil {
				t.Fatal("concurrent ReserveLock succeeded while lift held the only coins")
			}

			tcCase.abort(t, tc, in, cancel)
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("expected error on abort path")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("RunMakerRestrictedSell did not exit after abort")
			}

			if n.lockedCount() != 0 {
				t.Fatalf("after abort: locked wallet coins = %d, want 0 (lock leaked)", n.lockedCount())
			}
			// A subsequent reservation must immediately succeed.
			resv, err := party.ReserveLock(100, n.potAssetHex, 20000, 2)
			if err != nil {
				t.Fatalf("ReserveLock after abort release failed: %v", err)
			}
			_ = resv.Release()
		})
	}
}

func TestRunMakerRestrictedSellConcurrentNoDoubleReserve(t *testing.T) {
	n, party := newRestrictedTestParty(t)
	n.addEnclave(strings.Repeat("31", 32), 0, 100)
	n.addWallet(strings.Repeat("41", 32), 0, 50000)

	type lift struct {
		in     chan []byte
		out    chan []byte
		tc     *Crypter
		cancel context.CancelFunc
		done   chan error
	}
	startLift := func() *lift {
		mc, tc := restrictedTestCrypters(t)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		in := make(chan []byte, 4)
		out := make(chan []byte, 4)
		reqBytes, _ := (&XcMsg{Type: XcTermsRequest, TakerAID: n.buyerAID}).Seal(tc)
		in <- reqBytes
		r := newTestRestrictedSwap(party, mc, n.potAssetHex)
		r.Ctx = ctx
		r.Timing.BtcConfWait = 5 * time.Second
		done := make(chan error, 1)
		go func() {
			_, err := RunMakerRestrictedSell(r, nil, in, func(b []byte) error { out <- b; return nil })
			done <- err
		}()
		return &lift{in: in, out: out, tc: tc, cancel: cancel, done: done}
	}
	waitDone := func(l *lift, label string) {
		t.Helper()
		select {
		case <-l.done:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for %s to exit", label)
		}
	}

	l1 := startLift()
	l2 := startLift()

	readFirst := func(l *lift) *XcMsg {
		select {
		case raw := <-l.out:
			m, err := OpenXcMsg(raw, l.tc)
			if err != nil {
				t.Fatal(err)
			}
			return m
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for maker response")
			return nil
		}
	}
	m1 := readFirst(l1)
	m2 := readFirst(l2)

	var winner, loser *lift
	var loserMsg *XcMsg
	switch {
	case m1.Type == XcTerms && m2.Type == XcFail:
		winner, loser, loserMsg = l1, l2, m2
	case m2.Type == XcTerms && m1.Type == XcFail:
		winner, loser, loserMsg = l2, l1, m1
	default:
		t.Fatalf("expected one XcTerms and one XcFail, got %+v and %+v", m1, m2)
	}
	if loserMsg.Code != "unavailable" {
		t.Fatalf("loser code = %q, want unavailable", loserMsg.Code)
	}
	waitDone(loser, "loser lift")

	// Abort the winner and verify a third lift immediately gets XcTerms.
	winner.cancel()
	waitDone(winner, "winner lift")
	if n.lockedCount() != 0 {
		t.Fatalf("locked wallet coins after winner abort = %d, want 0", n.lockedCount())
	}

	l3 := startLift()
	m3 := readFirst(l3)
	if m3.Type != XcTerms {
		t.Fatalf("third lift after release got %+v, want XcTerms", m3)
	}
	l3.cancel()
	waitDone(l3, "third lift")
	if n.lockedCount() != 0 {
		t.Fatalf("locked wallet coins after third lift abort = %d, want 0", n.lockedCount())
	}
}

func TestVerifyBuriedStopsOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &RestrictedSwap{
		Ctx:    ctx,
		Timing: XcTiming{BtcConfWait: time.Hour, Poll: time.Hour},
	}
	r.Timing.setDefaults()
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err := r.verifyBuried(func() (*xchain.VerifiedBTCLeg, error) {
		return nil, xchain.ErrBTCLegUnconfirmed
	})
	if err == nil || !strings.Contains(err.Error(), ErrXcCanceled.Error()) {
		t.Fatalf("verifyBuried err = %v, want ErrXcCanceled", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("verifyBuried took %s after context cancel", time.Since(start))
	}
}

func TestRunTakerRestrictedSellChecksAndReleasesBeforeTermsRequest(t *testing.T) {
	// Without pot coins, selling taker fails before sending XcTermsRequest.
	n, party := newRestrictedTestParty(t)
	n.addEnclave(strings.Repeat("51", 32), 0, 100)
	_, tc := restrictedTestCrypters(t)

	sent := 0
	r := newTestRestrictedSwap(party, tc, n.potAssetHex)
	r.Ops = noOps{}
	_, err := RunTakerRestrictedSell(r, n.buyerAID, func([]byte) error {
		sent++
		return nil
	}, func(time.Duration) ([]byte, error) {
		t.Fatal("recv must not be called when coins are missing")
		return nil, nil
	})
	if err == nil || !strings.Contains(err.Error(), "the wallet holds 0") {
		t.Fatalf("RunTakerRestrictedSell err = %v, want wallet holds 0", err)
	}
	if sent != 0 {
		t.Fatalf("taker sent %d messages despite lacking pot coins", sent)
	}

	// With coins present, taker reserves before sending XcTermsRequest and releases when maker fails.
	n.addWallet(strings.Repeat("61", 32), 0, 50000)
	lockedDuringSend := 0
	_, err = RunTakerRestrictedSell(r, n.buyerAID, func([]byte) error {
		sent++
		lockedDuringSend = n.lockedCount()
		return nil
	}, func(time.Duration) ([]byte, error) {
		return nil, fmt.Errorf("maker timed out")
	})
	if err == nil {
		t.Fatal("expected error when maker timed out")
	}
	if sent != 1 || lockedDuringSend != 1 {
		t.Fatalf("sent=%d lockedDuringSend=%d, want 1 / 1", sent, lockedDuringSend)
	}
	if n.lockedCount() != 0 {
		t.Fatalf("locked wallet coins after taker abort = %d, want 0", n.lockedCount())
	}
}

func TestRestrictedSwapRefusesPotNotCoveringClaimFee(t *testing.T) {
	// Rate is 1:1 with RFA and RfaPerVb=2, so a 500-vB claim costs 1000 atoms.
	// Any pot <= 1000 must be refused before locking funds or sending terms.
	for _, pot := range []uint64{500, 1000} {
		t.Run(fmt.Sprintf("taker_buy_pot_%d", pot), func(t *testing.T) {
			n, party := newRestrictedTestParty(t)
			_, tc := restrictedTestCrypters(t)
			r := newTestRestrictedSwap(party, tc, n.potAssetHex)
			r.Ops = noOps{}
			r.PotAmount = pot
			secret := make([]byte, 32)
			refundKey, err := xchain.NewKey()
			if err != nil {
				t.Fatal(err)
			}
			sent := 0
			_, err = RunTakerRestrictedBuy(r, n.sellerAID, secret, refundKey, func([]byte) error {
				sent++
				return nil
			}, func(time.Duration) ([]byte, error) {
				t.Fatal("recv must not be called when pot cannot pay claim fee")
				return nil, nil
			})
			if !errors.Is(err, ErrXcBadTerms) || !strings.Contains(err.Error(), "does not fit in the pot") {
				t.Fatalf("RunTakerRestrictedBuy(pot=%d) err = %v, want does not fit in the pot", pot, err)
			}
			if sent != 0 {
				t.Fatalf("taker buy sent %d messages despite undersized pot", sent)
			}
		})

		t.Run(fmt.Sprintf("taker_sell_pot_%d", pot), func(t *testing.T) {
			n, party := newRestrictedTestParty(t)
			n.addEnclave(strings.Repeat("52", 32), 0, 100)
			n.addWallet(strings.Repeat("62", 32), 0, 50000)
			_, tc := restrictedTestCrypters(t)
			r := newTestRestrictedSwap(party, tc, n.potAssetHex)
			r.Ops = noOps{}
			r.PotAmount = pot
			sent := 0
			updates := 0
			r.OnUpdate = func(*RestrictedResult) { updates++ }
			_, err := RunTakerRestrictedSell(r, n.buyerAID, func([]byte) error {
				sent++
				return nil
			}, func(time.Duration) ([]byte, error) {
				t.Fatal("recv must not be called when pot cannot pay claim fee")
				return nil, nil
			})
			if !errors.Is(err, ErrXcBadTerms) || !strings.Contains(err.Error(), "does not fit in the pot") {
				t.Fatalf("RunTakerRestrictedSell(pot=%d) err = %v, want does not fit in the pot", pot, err)
			}
			if sent != 0 || updates != 0 || n.lockedCount() != 0 || n.lockCalls != 0 {
				t.Fatalf("sent=%d updates=%d locked=%d, want 0/0/0", sent, updates, n.lockedCount())
			}
		})

		t.Run(fmt.Sprintf("maker_sell_pot_%d", pot), func(t *testing.T) {
			n, party := newRestrictedTestParty(t)
			n.addEnclave(strings.Repeat("53", 32), 0, 100)
			n.addWallet(strings.Repeat("63", 32), 0, 50000)
			mc, tc := restrictedTestCrypters(t)
			r := newTestRestrictedSwap(party, mc, n.potAssetHex)
			r.PotAmount = pot
			in := make(chan []byte, 1)
			out := make(chan []byte, 2)
			reqBytes, err := (&XcMsg{Type: XcTermsRequest, TakerAID: n.buyerAID}).Seal(tc)
			if err != nil {
				t.Fatal(err)
			}
			in <- reqBytes
			_, err = RunMakerRestrictedSell(r, nil, in, func(b []byte) error { out <- b; return nil })
			if !errors.Is(err, ErrXcBadTerms) || !strings.Contains(err.Error(), "does not fit in the pot") {
				t.Fatalf("RunMakerRestrictedSell(pot=%d) err = %v, want does not fit in the pot", pot, err)
			}
			if n.lockedCount() != 0 || n.lockCalls != 0 {
				t.Fatalf("locked=%d lockCalls=%d, want 0/0", n.lockedCount(), n.lockCalls)
			}
			select {
			case raw := <-out:
				msg, oerr := OpenXcMsg(raw, tc)
				if oerr != nil || msg.Type != XcFail || msg.Code != "unavailable" {
					t.Fatalf("expected XcFail(unavailable) to taker, got %+v (err=%v)", msg, oerr)
				}
			default:
				t.Fatal("maker sell did not send XcFail to taker")
			}
		})

		t.Run(fmt.Sprintf("maker_buy_pot_%d", pot), func(t *testing.T) {
			n, party := newRestrictedTestParty(t)
			mc, tc := restrictedTestCrypters(t)
			r := newTestRestrictedSwap(party, mc, n.potAssetHex)
			r.PotAmount = pot
			in := make(chan []byte, 1)
			out := make(chan []byte, 2)
			claimKey, err := xchain.NewKey()
			if err != nil {
				t.Fatal(err)
			}
			reqBytes, err := (&XcMsg{
				Type:             XcTermsRequest,
				TakerAID:         n.buyerAID,
				TakerBtcClaimPub: hex.EncodeToString(claimKey.PubKey()),
			}).Seal(tc)
			if err != nil {
				t.Fatal(err)
			}
			in <- reqBytes
			_, err = RunMakerRestrictedBuy(r, nil, in, func(b []byte) error { out <- b; return nil })
			if !errors.Is(err, ErrXcBadTerms) || !strings.Contains(err.Error(), "does not fit in the pot") {
				t.Fatalf("RunMakerRestrictedBuy(pot=%d) err = %v, want does not fit in the pot", pot, err)
			}
			select {
			case raw := <-out:
				msg, oerr := OpenXcMsg(raw, tc)
				if oerr != nil || msg.Type != XcFail || msg.Code != "unavailable" {
					t.Fatalf("expected XcFail(unavailable) to taker, got %+v (err=%v)", msg, oerr)
				}
			default:
				t.Fatal("maker buy did not send XcFail to taker")
			}
		})
	}

	// Boundary: pot == claimFee + 1 (1001) passes checkPotCoversClaim and proceeds to send terms request.
	t.Run("taker_buy_pot_1001_passes", func(t *testing.T) {
		n, party := newRestrictedTestParty(t)
		_, tc := restrictedTestCrypters(t)
		r := newTestRestrictedSwap(party, tc, n.potAssetHex)
		r.Ops = noOps{}
		r.PotAmount = 1001
		secret := make([]byte, 32)
		refundKey, err := xchain.NewKey()
		if err != nil {
			t.Fatal(err)
		}
		sent := 0
		_, err = RunTakerRestrictedBuy(r, n.sellerAID, secret, refundKey, func([]byte) error {
			sent++
			return nil
		}, func(time.Duration) ([]byte, error) {
			return nil, fmt.Errorf("stop after terms request")
		})
		if err == nil || !strings.Contains(err.Error(), "stop after terms request") {
			t.Fatalf("RunTakerRestrictedBuy(pot=1001) err = %v, want stop after terms request", err)
		}
		if sent != 1 {
			t.Fatalf("sent = %d, want 1", sent)
		}
	})
}
