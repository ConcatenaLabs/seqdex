package xchain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/btcsuite/btcd/wire"
	"github.com/vulpemventures/go-elements/transaction"
)

func spendFixture(t *testing.T) (*LegLock, *HashLock, *Key, *Key) {
	t.Helper()
	h := NewHashLock(make([]byte, 32))
	claim, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	refund, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	script, err := h.LockScript(claim.PubKey(), refund.PubKey(), 300)
	if err != nil {
		t.Fatal(err)
	}
	return &LegLock{
		Script: script, Locktime: 300,
		Funded: &FundedHTLC{TxID: strings.Repeat("ab", 32), Vout: 1, Amount: 500_000, AssetID: strings.Repeat("cd", 32)},
	}, h, claim, refund
}

func TestElementsSpendAddresses(t *testing.T) {
	for _, network := range []string{"testnet", "elementsregtest"} {
		for _, side := range []Leg{LegSEQ, LegBTC} {
			t.Run(network+"/"+side.String(), func(t *testing.T) {
				testElementsSpendAddresses(t, network, side)
			})
		}
	}
}

func testElementsSpendAddresses(t *testing.T, network string, side Leg) {
	leg, h, claim, refund := spendFixture(t)
	var mu sync.Mutex
	labels := map[string]string{}
	var allocations int
	var broadcasts, mined []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string
			Params []any
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		var result any
		var failure *rpcErr
		switch req.Method {
		case "getfeeexchangerates":
			result = map[string]int64{leg.Funded.AssetID: 100_000_000}
		case "dumpassetlabels":
			result = map[string]string{}
		case "getaddressesbylabel":
			if addr, ok := labels[req.Params[0].(string)]; ok {
				result = map[string]any{addr: map[string]string{"purpose": "receive"}}
			} else {
				failure = &rpcErr{-11, "No addresses with label"}
			}
		case "getnewaddress":
			allocations++
			addr := fmt.Sprintf("0014%040x", allocations)
			if len(req.Params) > 0 {
				labels[req.Params[0].(string)] = addr
			}
			result = addr
		case "getaddressinfo":
			result = map[string]bool{"ismine": true}
		case "validateaddress":
			result = map[string]any{"scriptPubKey": req.Params[0]}
		case "sendrawtransaction":
			broadcasts = append(broadcasts, req.Params[0].(string))
			if len(broadcasts) == 1 {
				failure = &rpcErr{-25, "broadcast failed"}
			} else {
				result = "sent"
			}
		case "getblockchaininfo":
			result = map[string]string{"chain": network}
		case "generatetoaddress":
			mined = append(mined, req.Params[1].(string))
		default:
			t.Errorf("unexpected RPC %s", req.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": result, "error": failure})
	}))
	defer srv.Close()

	// A fresh driver has no local spend cache. Only the wallet's labels
	// survive from the previous attempt.
	type spendFunc func(vout uint32, isRefund bool) (string, error)
	newDriver := func() spendFunc {
		chain := NewChain(&RPC{url: srv.URL, http: srv.Client()}, "w")
		sub := NewSubmarineSwap(chain, nil, h)
		parent := NewSwap(chain, nil, h)
		return func(vout uint32, isRefund bool) (string, error) {
			l, f := *leg, *leg.Funded
			f.Vout = vout
			l.Funded = &f
			if side == LegSEQ {
				if isRefund {
					return sub.RefundReverseSEQ(&l, refund, 300, 1000)
				}
				return sub.ClaimSEQLeg(&l, claim, 1000)
			}
			if isRefund {
				return parent.RefundBTCLeg(&l, refund, 300, 1000)
			}
			return parent.ClaimBTCLeg(&l, claim, 1000)
		}
	}
	spend := newDriver()
	if _, err := spend(1, false); !IsRPCErrorCode(err, -25) {
		t.Fatalf("expected broadcast failure, got %v", err)
	}
	check := func(attempt spendFunc, vout uint32, isRefund bool, want int) string {
		t.Helper()
		raw, err := attempt(vout, isRefund)
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		if allocations != want {
			t.Fatalf("getnewaddress calls = %d, want %d", allocations, want)
		}
		broadcast := side == LegBTC || !isRefund
		if broadcast {
			raw = broadcasts[len(broadcasts)-1]
		}
		tx, err := transaction.NewTxFromHex(raw)
		if err != nil {
			t.Fatal(err)
		}
		dest := toHex(tx.Outputs[0].Script)
		if network == "testnet" && len(mined) != 0 {
			t.Fatal("attempted mining on testnet")
		}
		if network == "elementsregtest" && broadcast && (len(mined) == 0 || mined[len(mined)-1] != dest) {
			t.Fatalf("mined to %v, want spend address %s", mined, dest)
		}
		return dest
	}
	first := check(spend, 1, false, 1)
	if got := check(newDriver(), 1, false, 1); got != first {
		t.Fatal("resumed claim changed destination")
	}
	if got := check(newDriver(), 2, false, 2); got == first {
		t.Fatal("independent claims shared a destination")
	}
	back := check(spend, 1, true, 3)
	if back == first || check(spend, 1, true, 3) != back || check(newDriver(), 1, true, 3) != back {
		t.Fatal("refund must reuse its own destination")
	}
	mu.Lock()
	defer mu.Unlock()
	if broadcasts[0] != broadcasts[1] {
		t.Fatal("broadcast retry changed transaction")
	}
}

func TestBitcoinSpendAddresses(t *testing.T) {
	st, chain := newFakeBTCRPCState(t)
	leg, h, claim, refund := spendFixture(t)
	checkCount := func(want int) {
		t.Helper()
		st.mu.Lock()
		defer st.mu.Unlock()
		if st.newAddresses != want {
			t.Fatalf("getnewaddress calls = %d, want %d", st.newAddresses, want)
		}
	}
	destination := func(raw string) []byte {
		t.Helper()
		var tx wire.MsgTx
		b, err := fromHex(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Deserialize(bytes.NewReader(b)); err != nil {
			t.Fatal(err)
		}
		return tx.TxOut[0].PkScript
	}
	var firstClaim []byte
	for i, kind := range []string{"claim", "refund"} {
		sw := NewSwapBitcoin(chain, nil, h)
		spend := func(sw *Swap) (string, error) {
			if kind == "refund" {
				return sw.RefundBTCLeg(leg, refund, 300, 1000)
			}
			return sw.ClaimBTCLeg(leg, claim, 1000)
		}
		st.mu.Lock()
		st.broadcastErr = "broadcast failed"
		st.mu.Unlock()
		if _, err := spend(sw); !IsRPCErrorCode(err, -25) {
			t.Fatalf("expected broadcast failure, got %v", err)
		}
		checkCount(i + 1)
		st.mu.Lock()
		st.broadcastErr = ""
		st.mu.Unlock()
		txid, err := spend(sw)
		if err != nil {
			t.Fatal(err)
		}
		checkCount(i + 1)
		resumed := NewSwapBitcoin(NewBitcoinChain(chain.RPC(), "w", chain.Params()), nil, h)
		if kind == "refund" {
			err = resumed.WatchBTCRefund(leg, refund, 300, 1000, txid, 3)
		} else {
			err = resumed.WatchBTCClaim(leg, claim, 1000, txid, 3)
		}
		if err != nil {
			t.Fatal(err)
		}
		checkCount(i + 1)
		k := resumed.btcBackend.(*bitcoinBTCBackend).keeper()
		k.mu.Lock()
		p := k.spends[spendKey(leg.Funded.TxID, leg.Funded.Vout, kind)]
		raw, rebuild := p.raw, p.rebuild
		k.mu.Unlock()
		bumped, err := rebuild(5000)
		if err != nil {
			t.Fatal(err)
		}
		if kind == "claim" {
			firstClaim = destination(raw)
		} else if bytes.Equal(firstClaim, destination(raw)) {
			t.Fatal("claim and refund shared a destination")
		}
		if !bytes.Equal(destination(raw), destination(bumped)) {
			t.Fatal("keeper changed destination")
		}
		if _, err := spend(resumed); err != nil {
			t.Fatal(err)
		}
		checkCount(i + 1)
	}

	// A different funding transaction with the same vout is a new spend.
	other, funded := *leg, *leg.Funded
	funded.TxID = strings.Repeat("ef", 32)
	other.Funded = &funded
	txid, err := NewSwapBitcoin(chain, nil, h).ClaimBTCLeg(&other, claim, 1000)
	if err != nil {
		t.Fatal(err)
	}
	checkCount(3)
	st.mu.Lock()
	raw := st.rawHexes[txid]
	st.mu.Unlock()
	if bytes.Equal(firstClaim, destination(raw)) {
		t.Fatal("independent Bitcoin claims shared a destination")
	}
}

func TestConcurrentSpendAddressRecovery(t *testing.T) {
	st, chain := newFakeBTCRPCState(t)
	leg, _, _, _ := spendFixture(t)
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var spends spendCache
			if _, err := spends.address(chain.RPC(), leg.Funded, "claim"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.newAddresses != 1 {
		t.Fatalf("concurrent getnewaddress calls = %d, want 1", st.newAddresses)
	}
}

func TestSpendAddressMultipleDestinations(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string
			Params []string
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		var result any
		switch req.Method {
		case "getaddressesbylabel":
			entries := map[string]struct{}{"a-external": {}, "b-external": {}}
			if req.Params[0] == "mixed" {
				entries["d-owned"] = struct{}{}
				entries["c-owned"] = struct{}{}
			}
			result = entries
		case "getaddressinfo":
			result = map[string]bool{"ismine": strings.HasSuffix(req.Params[0], "-owned")}
		default:
			t.Errorf("unexpected RPC %s", req.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": result})
	}))
	defer srv.Close()

	rpc := &RPC{url: srv.URL, http: srv.Client()}
	for range 10 {
		if addr, err := rpc.spendAddress("mixed"); err != nil || addr != "c-owned" {
			t.Fatalf("got %q, err=%v, want c-owned", addr, err)
		}
	}
	if addr, err := rpc.spendAddress("external"); err == nil || addr != "" {
		t.Fatalf("expected rejection of external addresses, got %q, err=%v", addr, err)
	}
}

func TestSpendAddressRecoveryErrors(t *testing.T) {
	var mu sync.Mutex
	var allocations int
	var label string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string
			Params []string
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		var result any
		var failure *rpcErr
		switch req.Method {
		case "getaddressesbylabel":
			switch r.URL.Path {
			case "/unavailable":
				failure = &rpcErr{-18, "wallet unavailable"}
			case "/unowned":
				result = map[string]any{"external": map[string]string{}}
			default:
				if label == "" || label != req.Params[0] {
					failure = &rpcErr{-11, "No addresses with label"}
				} else {
					result = map[string]any{"original": map[string]string{}}
				}
			}
		case "getaddressinfo":
			result = map[string]bool{"ismine": req.Params[0] == "original"}
		case "getnewaddress":
			allocations++
			label = req.Params[0]
			failure = &rpcErr{-1, "lost reply after allocation"}
		default:
			t.Errorf("unexpected RPC %s", req.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": result, "error": failure})
	}))
	defer srv.Close()

	f := &FundedHTLC{TxID: strings.Repeat("ab", 32)}
	attempt := func(path string) (string, error) {
		var spends spendCache
		return spends.address(&RPC{url: srv.URL + path, http: srv.Client()}, f, "claim")
	}
	for _, path := range []string{"/unavailable", "/unowned", "/lost"} {
		if _, err := attempt(path); err == nil {
			t.Fatalf("expected error for %s", path)
		}
	}
	if addr, err := attempt("/lost"); err != nil || addr != "original" {
		t.Fatalf("recovered %q, err=%v", addr, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if allocations != 1 {
		t.Fatalf("getnewaddress calls = %d, want 1", allocations)
	}
}
