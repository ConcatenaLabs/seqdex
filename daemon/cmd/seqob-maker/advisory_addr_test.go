package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

type advisoryAddrEntry struct {
	addr    string
	purpose string
}

type advisoryMockWallet struct {
	unloaded       bool
	labeled        map[string][]advisoryAddrEntry
	owned          map[string]bool
	emptyLabelResp bool
}

type advisoryMockNode struct {
	mu               sync.Mutex
	genesis          string
	genesisErrCode   int
	genesisErrMsg    string
	methodNotFound   bool
	addrInfoNotFound bool
	labelErrCode     int
	labelErrMsg      string
	newAddrDelay     time.Duration
	wallets          map[string]*advisoryMockWallet
	nextAddrIdx      int
	getBlockHashCnt  atomic.Int64
	getAddrInfoCnt   atomic.Int64
	getByLabelCnt    atomic.Int64
	getNewAddrCnt    atomic.Int64
	lastNewAddrLabel string
}

func (m *advisoryMockNode) walletLocked(name string) *advisoryMockWallet {
	if m.wallets == nil {
		m.wallets = map[string]*advisoryMockWallet{}
	}
	w, ok := m.wallets[name]
	if !ok {
		w = &advisoryMockWallet{
			labeled: map[string][]advisoryAddrEntry{},
			owned:   map[string]bool{},
		}
		m.wallets[name] = w
	}
	if w.labeled == nil {
		w.labeled = map[string][]advisoryAddrEntry{}
	}
	if w.owned == nil {
		w.owned = map[string]bool{}
	}
	return w
}

func writeRPCError(w http.ResponseWriter, code int, msg string) {
	status := http.StatusInternalServerError
	if code == -32601 {
		status = http.StatusNotFound
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error": map[string]interface{}{"code": code, "message": msg},
	})
}

func (m *advisoryMockNode) start(t *testing.T) (func(wallet string) *xchain.Chain, func()) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		walletName := ""
		if strings.HasPrefix(r.URL.Path, "/wallet/") {
			walletName = strings.TrimPrefix(r.URL.Path, "/wallet/")
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "getblockhash":
			m.getBlockHashCnt.Add(1)
			m.mu.Lock()
			g, code, msg := m.genesis, m.genesisErrCode, m.genesisErrMsg
			m.mu.Unlock()
			if code != 0 {
				writeRPCError(w, code, msg)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"result": g})
		case "getaddressinfo":
			m.getAddrInfoCnt.Add(1)
			var addr string
			if len(req.Params) > 0 {
				_ = json.Unmarshal(req.Params[0], &addr)
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.addrInfoNotFound {
				writeRPCError(w, -32601, "Method not found")
				return
			}
			mw := m.walletLocked(walletName)
			if mw.unloaded {
				writeRPCError(w, -18, "Requested wallet does not exist or is not loaded")
				return
			}
			if !strings.HasPrefix(addr, "tsq1") && !strings.HasPrefix(addr, "sq1") {
				writeRPCError(w, -5, "Invalid address")
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"result": map[string]interface{}{"address": addr, "ismine": mw.owned[addr]},
			})
		case "getaddressesbylabel":
			m.getByLabelCnt.Add(1)
			var label string
			if len(req.Params) > 0 {
				_ = json.Unmarshal(req.Params[0], &label)
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.methodNotFound {
				writeRPCError(w, -32601, "Method not found")
				return
			}
			mw := m.walletLocked(walletName)
			if mw.unloaded {
				writeRPCError(w, -18, "Requested wallet does not exist or is not loaded")
				return
			}
			if m.labelErrCode != 0 {
				writeRPCError(w, m.labelErrCode, m.labelErrMsg)
				return
			}
			entries := mw.labeled[label]
			if len(entries) == 0 {
				if mw.emptyLabelResp {
					_ = json.NewEncoder(w).Encode(map[string]interface{}{"result": map[string]interface{}{}})
					return
				}
				writeRPCError(w, -11, "No addresses with label "+label)
				return
			}
			res := map[string]map[string]string{}
			for _, e := range entries {
				p := e.purpose
				if p == "" {
					p = "receive"
				}
				res[e.addr] = map[string]string{"purpose": p}
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"result": res})
		case "getnewaddress":
			m.getNewAddrCnt.Add(1)
			var label string
			if len(req.Params) > 0 {
				_ = json.Unmarshal(req.Params[0], &label)
			}
			m.mu.Lock()
			delay := m.newAddrDelay
			m.mu.Unlock()
			if delay > 0 {
				time.Sleep(delay)
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			mw := m.walletLocked(walletName)
			if mw.unloaded {
				writeRPCError(w, -18, "Requested wallet does not exist or is not loaded")
				return
			}
			m.nextAddrIdx++
			m.lastNewAddrLabel = label
			addr := "tsq1qadvisoryaddress00000000000000000" + strconv.Itoa(m.nextAddrIdx)
			mw.owned[addr] = true
			if label != "" {
				mw.labeled[label] = append(mw.labeled[label], advisoryAddrEntry{addr: addr, purpose: "receive"})
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"result": addr})
		default:
			writeRPCError(w, -32601, "unexpected method "+req.Method)
		}
	}))
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	chainFor := func(wallet string) *xchain.Chain {
		return xchain.NewChain(xchain.NewRPC(u.Hostname(), port, "u", "p"), wallet)
	}
	return chainFor, srv.Close
}

func TestResolveCrossAdvisoryRecvAddr_CachesAndVerifiesOwnership(t *testing.T) {
	m := &advisoryMockNode{genesis: strings.Repeat("a", 64)}
	chainFor, closeSrv := m.start(t)
	defer closeSrv()
	chain := chainFor("xmm")

	stateDir := t.TempDir()

	// Cold start: misses label (-11 with HTTP 500), mints one labeled address, caches to disk.
	addr1, err := resolveCrossAdvisoryRecvAddr(chain, stateDir, "xmm")
	if err != nil {
		t.Fatalf("first resolve: %v", err)
	}
	if m.getByLabelCnt.Load() != 1 || m.getNewAddrCnt.Load() != 1 {
		t.Fatalf("expected 1 getaddressesbylabel + 1 getnewaddress, got %d / %d", m.getByLabelCnt.Load(), m.getNewAddrCnt.Load())
	}
	if m.lastNewAddrLabel != crossAdvisoryAddrLabel {
		t.Fatalf("expected label %q, got %q", crossAdvisoryAddrLabel, m.lastNewAddrLabel)
	}

	// Verify no .json files were created in stateDir (resume scanner ignores dotfiles/.addr).
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			t.Fatalf("unexpected .json file in stateDir: %s", e.Name())
		}
	}

	// Subsequent restarts hit disk cache and verify ownership via getaddressinfo with ZERO keypool/label RPCs.
	for i := 0; i < 10; i++ {
		got, err := resolveCrossAdvisoryRecvAddr(chain, stateDir, "xmm")
		if err != nil {
			t.Fatalf("cached resolve %d: %v", i, err)
		}
		if got != addr1 {
			t.Fatalf("cached resolve %d = %q, want %q", i, got, addr1)
		}
	}
	if m.getByLabelCnt.Load() != 1 || m.getNewAddrCnt.Load() != 1 || m.getAddrInfoCnt.Load() != 10 {
		t.Fatalf("unexpected RPC counts: label=%d new=%d info=%d", m.getByLabelCnt.Load(), m.getNewAddrCnt.Load(), m.getAddrInfoCnt.Load())
	}

	// Wiping stateDir recovers the SAME labeled address via getaddressesbylabel without calling getnewaddress again.
	freshDir := t.TempDir()
	addr2, err := resolveCrossAdvisoryRecvAddr(chain, freshDir, "xmm")
	if err != nil {
		t.Fatalf("fresh-dir resolve: %v", err)
	}
	if addr2 != addr1 {
		t.Fatalf("fresh-dir resolve = %q, want %q", addr2, addr1)
	}
	if m.getByLabelCnt.Load() != 2 || m.getNewAddrCnt.Load() != 1 {
		t.Fatalf("expected label recovery without new key; got %d / %d", m.getByLabelCnt.Load(), m.getNewAddrCnt.Load())
	}
}

func TestResolveCrossAdvisoryRecvAddr_ConcurrentColdStartDeduplicates(t *testing.T) {
	m := &advisoryMockNode{
		genesis:      strings.Repeat("b", 64),
		newAddrDelay: 15 * time.Millisecond,
	}
	chainFor, closeSrv := m.start(t)
	defer closeSrv()
	chain := chainFor("xmm")

	stateDir := t.TempDir()
	const workers = 16
	results := make([]string, workers)
	errs := make([]error, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			results[idx], errs[idx] = resolveCrossAdvisoryRecvAddr(chain, stateDir, "xmm")
		}(i)
	}
	close(start)
	wg.Wait()

	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d err: %v", i, errs[i])
		}
		if results[i] != results[0] {
			t.Fatalf("worker %d got %q, want %q", i, results[i], results[0])
		}
	}
	if m.getByLabelCnt.Load() != 1 || m.getNewAddrCnt.Load() != 1 {
		t.Fatalf("expected exactly 1 label lookup + 1 getnewaddress across %d concurrent cold starts, got %d / %d",
			workers, m.getByLabelCnt.Load(), m.getNewAddrCnt.Load())
	}
}

func TestResolveCrossAdvisoryRecvAddr_ScopesPurposeAndWalletReplacement(t *testing.T) {
	m := &advisoryMockNode{genesis: strings.Repeat("c", 64)}
	wA := m.walletLocked("walletA")
	// "send" entry sorts lexicographically before both "receive" entries and must be ignored
	// by the purpose filter even when owned by the wallet.
	wA.labeled[crossAdvisoryAddrLabel] = []advisoryAddrEntry{
		{addr: "tsq1q0sendaddress00000000000000", purpose: "send"},
		{addr: "tsq1qzsecondreceive000000000000", purpose: "receive"},
		{addr: "tsq1qafirstreceive0000000000000", purpose: "receive"},
	}
	wA.owned["tsq1q0sendaddress00000000000000"] = true
	wA.owned["tsq1qafirstreceive0000000000000"] = true
	wA.owned["tsq1qzsecondreceive000000000000"] = true

	wB := m.walletLocked("walletB")
	wB.labeled[crossAdvisoryAddrLabel] = []advisoryAddrEntry{
		{addr: "tsq1qbwalletbaddress00000000000", purpose: "receive"},
	}
	wB.owned["tsq1qbwalletbaddress00000000000"] = true

	chainFor, closeSrv := m.start(t)
	defer closeSrv()

	stateDir := t.TempDir()
	// Picks lexicographically first "receive" address (ignoring earlier "send" entry).
	gotA, err := resolveCrossAdvisoryRecvAddr(chainFor("walletA"), stateDir, "walletA")
	if err != nil {
		t.Fatal(err)
	}
	if gotA != "tsq1qafirstreceive0000000000000" {
		t.Fatalf("walletA got %q, want first receive address", gotA)
	}

	// Distinct wallet routes to /wallet/walletB and uses a separate cache file.
	gotB, err := resolveCrossAdvisoryRecvAddr(chainFor("walletB"), stateDir, "walletB")
	if err != nil {
		t.Fatal(err)
	}
	if gotB != "tsq1qbwalletbaddress00000000000" {
		t.Fatalf("walletB got %q, want walletB address", gotB)
	}
	// Verify two distinct .addr files exist and resolving walletA again hits cache without label RPCs.
	dirEntries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	addrFileCnt := 0
	for _, e := range dirEntries {
		if strings.HasSuffix(e.Name(), ".addr") {
			addrFileCnt++
		}
	}
	if addrFileCnt != 2 {
		t.Fatalf("expected 2 distinct .addr cache files for walletA and walletB, got %d", addrFileCnt)
	}
	beforeLabel := m.getByLabelCnt.Load()
	if againA, err := resolveCrossAdvisoryRecvAddr(chainFor("walletA"), stateDir, "walletA"); err != nil || againA != gotA || m.getByLabelCnt.Load() != beforeLabel {
		t.Fatalf("expected walletA warm cache hit; got=%q err=%v labelCnt=%d->%d", againA, err, beforeLabel, m.getByLabelCnt.Load())
	}

	// Replacing walletA under the same name (old address no longer ismine, even if still present in label map)
	// invalidates cache, skips unowned label entry, and selects the owned address.
	m.mu.Lock()
	wA.owned["tsq1qafirstreceive0000000000000"] = false
	wA.labeled[crossAdvisoryAddrLabel] = []advisoryAddrEntry{
		{addr: "tsq1qafirstreceive0000000000000", purpose: "receive"},
		{addr: "tsq1qreplacedwalleta00000000000", purpose: "receive"},
	}
	wA.owned["tsq1qreplacedwalleta00000000000"] = true
	m.mu.Unlock()

	gotReplaced, err := resolveCrossAdvisoryRecvAddr(chainFor("walletA"), stateDir, "walletA")
	if err != nil {
		t.Fatalf("replaced wallet resolve: %v", err)
	}
	if gotReplaced != "tsq1qreplacedwalleta00000000000" {
		t.Fatalf("replaced wallet got %q, want new owned wallet address", gotReplaced)
	}

	// If every labeled receive entry is unowned (e.g. watch-only), mint a fresh owned labeled address.
	m.mu.Lock()
	wA.owned["tsq1qreplacedwalleta00000000000"] = false
	m.mu.Unlock()
	beforeNew := m.getNewAddrCnt.Load()
	gotMinted, err := resolveCrossAdvisoryRecvAddr(chainFor("walletA"), stateDir, "walletA")
	if err != nil {
		t.Fatalf("unowned-only label refresh: %v", err)
	}
	if gotMinted == "tsq1qreplacedwalleta00000000000" || m.getNewAddrCnt.Load() != beforeNew+1 {
		t.Fatalf("expected fresh owned mint when all labeled entries unowned; got=%q newCnt=%d->%d", gotMinted, beforeNew, m.getNewAddrCnt.Load())
	}

	// Unloading walletA causes warm cache check to fail loudly (-18) without minting.
	m.mu.Lock()
	wA.unloaded = true
	m.mu.Unlock()
	beforeUnloadedNew := m.getNewAddrCnt.Load()
	_, err = resolveCrossAdvisoryRecvAddr(chainFor("walletA"), stateDir, "walletA")
	if !xchain.IsRPCErrorCode(err, -18) || m.getNewAddrCnt.Load() != beforeUnloadedNew {
		t.Fatalf("expected -18 error and no new address when wallet unloaded; err=%v newCnt=%d->%d", err, beforeUnloadedNew, m.getNewAddrCnt.Load())
	}

	// Different genesis hash uses a separate cache entry.
	m.mu.Lock()
	wA.unloaded = false
	m.genesis = strings.Repeat("d", 64)
	wA.labeled[crossAdvisoryAddrLabel] = []advisoryAddrEntry{
		{addr: "sq1qmainnetaddress0000000000000", purpose: "receive"},
	}
	wA.owned["sq1qmainnetaddress0000000000000"] = true
	m.mu.Unlock()
	gotM, err := resolveCrossAdvisoryRecvAddr(chainFor("walletA"), stateDir, "walletA")
	if err != nil {
		t.Fatal(err)
	}
	if gotM != "sq1qmainnetaddress0000000000000" {
		t.Fatalf("mainnet got %q, want distinct address", gotM)
	}
}

func TestResolveCrossAdvisoryRecvAddr_ErrorsAndFallbacks(t *testing.T) {
	t.Run("non-11 RPC error is propagated", func(t *testing.T) {
		m := &advisoryMockNode{
			genesis:      strings.Repeat("e", 64),
			labelErrCode: -13,
			labelErrMsg:  "wallet locked",
		}
		chainFor, closeSrv := m.start(t)
		defer closeSrv()

		if _, err := resolveCrossAdvisoryRecvAddr(chainFor("xmm"), t.TempDir(), "xmm"); err == nil {
			t.Fatal("expected error for non--11 RPC failure")
		}
		if m.getNewAddrCnt.Load() != 0 {
			t.Fatalf("must not mint new address on non--11 error; got %d", m.getNewAddrCnt.Load())
		}
	})

	t.Run("unexpected getblockhash error is propagated", func(t *testing.T) {
		m := &advisoryMockNode{
			genesisErrCode: -28,
			genesisErrMsg:  "Loading block index",
		}
		chainFor, closeSrv := m.start(t)
		defer closeSrv()

		if _, err := resolveCrossAdvisoryRecvAddr(chainFor("xmm"), t.TempDir(), "xmm"); err == nil {
			t.Fatal("expected error for unexpected getblockhash failure")
		}
		if m.getNewAddrCnt.Load() != 0 {
			t.Fatalf("must not mint new address on getblockhash error; got %d", m.getNewAddrCnt.Load())
		}
	})

	t.Run("malformed getblockhash response is rejected", func(t *testing.T) {
		m := &advisoryMockNode{genesis: "not-a-64-char-hex-hash"}
		chainFor, closeSrv := m.start(t)
		defer closeSrv()

		if _, err := resolveCrossAdvisoryRecvAddr(chainFor("xmm"), t.TempDir(), "xmm"); err == nil {
			t.Fatal("expected error for malformed getblockhash result")
		}
		if m.getNewAddrCnt.Load() != 0 {
			t.Fatalf("must not mint new address on malformed genesis; got %d", m.getNewAddrCnt.Load())
		}
	})

	t.Run("method-not-found on getaddressesbylabel falls back and verifies via getaddressinfo", func(t *testing.T) {
		m := &advisoryMockNode{
			genesis:        strings.Repeat("1", 64),
			methodNotFound: true,
		}
		chainFor, closeSrv := m.start(t)
		defer closeSrv()
		chain := chainFor("xmm")
		stateDir := t.TempDir()

		addr, err := resolveCrossAdvisoryRecvAddr(chain, stateDir, "xmm")
		if err != nil {
			t.Fatalf("fallback failed: %v", err)
		}
		if !isValidAdvisoryAddr(addr) || m.getNewAddrCnt.Load() != 1 || m.lastNewAddrLabel != "" {
			t.Fatalf("unexpected fallback result addr=%q cnt=%d label=%q", addr, m.getNewAddrCnt.Load(), m.lastNewAddrLabel)
		}
		// Second call hits cache and verifies ownership via getaddressinfo without re-minting.
		addr2, err := resolveCrossAdvisoryRecvAddr(chain, stateDir, "xmm")
		if err != nil || addr2 != addr || m.getNewAddrCnt.Load() != 1 || m.getAddrInfoCnt.Load() != 1 {
			t.Fatalf("expected verified cached reuse; got addr=%q err=%v new=%d info=%d", addr2, err, m.getNewAddrCnt.Load(), m.getAddrInfoCnt.Load())
		}
		// If getaddressinfo is unavailable (-32601, e.g. -disablewallet), warm cache fails closed.
		m.mu.Lock()
		m.addrInfoNotFound = true
		m.mu.Unlock()
		if _, err := resolveCrossAdvisoryRecvAddr(chain, stateDir, "xmm"); !xchain.IsRPCErrorCode(err, -32601) {
			t.Fatalf("expected -32601 failure when getaddressinfo unavailable, got %v", err)
		}
	})

	t.Run("syntactically valid cache entry rejected with -5 is invalidated and repaired", func(t *testing.T) {
		m := &advisoryMockNode{genesis: strings.Repeat("4", 64)}
		w := m.walletLocked("xmm")
		w.labeled[crossAdvisoryAddrLabel] = []advisoryAddrEntry{
			{addr: "tsq1qvalidchainaddress000000000", purpose: "receive"},
		}
		w.owned["tsq1qvalidchainaddress000000000"] = true
		chainFor, closeSrv := m.start(t)
		defer closeSrv()
		chain := chainFor("xmm")

		stateDir := t.TempDir()
		sum := sha256.Sum256([]byte(m.genesis + "\x00" + "xmm"))
		cacheFile := filepath.Join(stateDir, fmt.Sprintf(".advisory-recv-%x.addr", sum[:8]))
		// Passes local isValidAdvisoryAddr (ASCII alnum, >=14 chars) but mock getaddressinfo returns -5.
		if err := os.WriteFile(cacheFile, []byte("badchain1qinvalid00000000000000\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := resolveCrossAdvisoryRecvAddr(chain, stateDir, "xmm")
		if err != nil {
			t.Fatalf("resolve after -5 invalidation: %v", err)
		}
		if got != "tsq1qvalidchainaddress000000000" {
			t.Fatalf("got %q, want valid chain address", got)
		}
		raw, err := os.ReadFile(cacheFile)
		if err != nil || strings.TrimSpace(string(raw)) != got {
			t.Fatalf("cache file not repaired: raw=%q err=%v", string(raw), err)
		}
		beforeLabel := m.getByLabelCnt.Load()
		got2, err := resolveCrossAdvisoryRecvAddr(chain, stateDir, "xmm")
		if err != nil || got2 != got || m.getByLabelCnt.Load() != beforeLabel {
			t.Fatalf("expected verified cache hit after -5 repair; got=%q err=%v labelCnt=%d->%d", got2, err, beforeLabel, m.getByLabelCnt.Load())
		}
	})

	t.Run("empty getaddressesbylabel map mints labeled address", func(t *testing.T) {
		m := &advisoryMockNode{genesis: strings.Repeat("2", 64)}
		m.walletLocked("xmm").emptyLabelResp = true
		chainFor, closeSrv := m.start(t)
		defer closeSrv()

		addr, err := resolveCrossAdvisoryRecvAddr(chainFor("xmm"), t.TempDir(), "xmm")
		if err != nil {
			t.Fatalf("empty-map resolve failed: %v", err)
		}
		if !isValidAdvisoryAddr(addr) || m.getNewAddrCnt.Load() != 1 || m.lastNewAddrLabel != crossAdvisoryAddrLabel {
			t.Fatalf("unexpected empty-map result addr=%q cnt=%d label=%q", addr, m.getNewAddrCnt.Load(), m.lastNewAddrLabel)
		}
	})

	t.Run("lock acquisition failure propagates without minting", func(t *testing.T) {
		genesis := strings.Repeat("3", 64)
		m := &advisoryMockNode{genesis: genesis}
		chainFor, closeSrv := m.start(t)
		defer closeSrv()

		stateDir := t.TempDir()
		sum := sha256.Sum256([]byte(genesis + "\x00" + "xmm"))
		lockPath := filepath.Join(stateDir, fmt.Sprintf(".advisory-recv-%x.lock", sum[:8]))
		if err := os.Mkdir(lockPath, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveCrossAdvisoryRecvAddr(chainFor("xmm"), stateDir, "xmm"); err == nil {
			t.Fatal("expected error when lock file cannot be opened")
		}
		if m.getNewAddrCnt.Load() != 0 {
			t.Fatalf("must not mint address on lock error; got %d", m.getNewAddrCnt.Load())
		}
	})

	t.Run("corrupted cache file is repaired on disk", func(t *testing.T) {
		m := &advisoryMockNode{genesis: strings.Repeat("f", 64)}
		w := m.walletLocked("xmm")
		w.labeled[crossAdvisoryAddrLabel] = []advisoryAddrEntry{
			{addr: "tsq1qrepairedaddress0000000000", purpose: "receive"},
		}
		w.owned["tsq1qrepairedaddress0000000000"] = true
		chainFor, closeSrv := m.start(t)
		defer closeSrv()
		chain := chainFor("xmm")

		stateDir := t.TempDir()
		addr, err := resolveCrossAdvisoryRecvAddr(chain, stateDir, "xmm")
		if err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		var cacheFile string
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".addr") {
				if cacheFile != "" {
					t.Fatalf("expected exactly one .addr file, found %s and %s", cacheFile, e.Name())
				}
				cacheFile = filepath.Join(stateDir, e.Name())
			}
		}
		if cacheFile == "" {
			t.Fatal("expected one .addr cache file")
		}
		if err := os.WriteFile(cacheFile, []byte("bad\x00with_nul_and_spaces\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := resolveCrossAdvisoryRecvAddr(chain, stateDir, "xmm")
		if err != nil {
			t.Fatalf("repair resolve: %v", err)
		}
		if got != addr {
			t.Fatalf("repaired addr = %q, want %q", got, addr)
		}
		raw, err := os.ReadFile(cacheFile)
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(string(raw)) != addr {
			t.Fatalf("repaired cache file content = %q, want %q", strings.TrimSpace(string(raw)), addr)
		}
		// Follow-up resolve uses repaired disk cache without calling getaddressesbylabel again.
		before := m.getByLabelCnt.Load()
		got2, err := resolveCrossAdvisoryRecvAddr(chain, stateDir, "xmm")
		if err != nil || got2 != addr || m.getByLabelCnt.Load() != before {
			t.Fatalf("expected repaired cache hit; got=%q err=%v labelCnt=%d->%d", got2, err, before, m.getByLabelCnt.Load())
		}
	})
}
