package elements_scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/blockchain-scanner/scanner"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/vulpemventures/neutrino-elements/pkg/repository"
)

// fakeNodeRPC is a minimal JSON-RPC stand-in node whose responses can be paused
// past the client's timeout and then restored, verifying that timeouts never
// stop scanners for good and always resume on a fresh connection.
type fakeNodeRPC struct {
	mu          sync.Mutex
	tip         uint32
	hang        bool
	hangRelease chan struct{}
	hashes      map[uint32]string
	heights     map[string]uint32
	conns       atomic.Int64
}

func newFakeNodeRPC(initialTip uint32) *fakeNodeRPC {
	n := &fakeNodeRPC{
		tip:         initialTip,
		hangRelease: make(chan struct{}),
		hashes:      make(map[uint32]string),
		heights:     make(map[string]uint32),
	}
	n.setTip(initialTip)
	return n
}

func (n *fakeNodeRPC) setTip(tip uint32) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for h := uint32(0); h <= tip; h++ {
		if _, ok := n.hashes[h]; !ok {
			hh := chainhash.DoubleHashH([]byte(fmt.Sprintf("regtest-blk-%d", h))).String()
			n.hashes[h] = hh
			n.heights[hh] = h
		}
	}
	n.tip = tip
}

func (n *fakeNodeRPC) setHang(h bool) {
	n.mu.Lock()
	if n.hang && !h {
		close(n.hangRelease)
		n.hangRelease = make(chan struct{})
	}
	n.hang = h
	n.mu.Unlock()
}

func (n *fakeNodeRPC) handler(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	hanging := n.hang
	rel := n.hangRelease
	n.mu.Unlock()
	if hanging {
		select {
		case <-rel:
		case <-r.Context().Done():
			return
		}
	}

	var req struct {
		Method string        `json:"method"`
		Params []interface{} `json:"params"`
		ID     interface{}   `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	n.mu.Lock()
	defer n.mu.Unlock()

	var result interface{}
	switch req.Method {
	case "getblockchaininfo":
		result = map[string]interface{}{"blocks": n.tip}
	case "getbestblockhash":
		result = n.hashes[n.tip]
	case "getblockhash":
		h := uint32(req.Params[0].(float64))
		hash, ok := n.hashes[h]
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"result":null,"error":{"code":-8,"message":"Block height out of range"}}`))
			return
		}
		result = hash
	case "getblockheader":
		hash := req.Params[0].(string)
		h, ok := n.heights[hash]
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"result":null,"error":{"code":-5,"message":"Block not found"}}`))
			return
		}
		prev := ""
		if h > 0 {
			prev = n.hashes[h-1]
		}
		result = map[string]interface{}{
			"hash":              hash,
			"height":            h,
			"version":           1,
			"merkleroot":        hash,
			"time":              1700000000 + h*60,
			"previousblockhash": prev,
			"confirmations":     int(n.tip-h) + 1,
		}
	case "getblockfilter":
		// Empty GCS filter (N=0 -> 1 zero byte) matches nothing.
		result = map[string]interface{}{"filter": "00"}
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"result":null,"error":{"code":-32601,"message":"Method not found"}}`))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"result": result,
		"error":  nil,
		"id":     req.ID,
	})
}

// When the node stops answering for longer than the RPC timeout and later comes
// back with new blocks, the scanner retries on a fresh connection, advances to
// the new tip, and reports healthy again.
func TestElementsScannerResumesAfterNodeOutageExceedingTimeout(t *testing.T) {
	node := newFakeNodeRPC(3)
	srv := httptest.NewServer(http.HandlerFunc(node.handler))
	defer srv.Close()

	client, err := newRpcClient(srv.URL, 1) // 1s RPC timeout
	if err != nil {
		t.Fatal(err)
	}
	headersDb := newHeadersRepo(client)
	filtersDb := newFiltersRepo(client)
	blockSvc := NewRpcBlockService(client)
	genesis, err := fetchGenesisHash(headersDb)
	if err != nil {
		t.Fatal(err)
	}

	svc := &service{
		rpcClient:        client,
		blockSvc:         blockSvc,
		scanners:         make(map[string]*scannerService),
		genesisHash:      genesis,
		filtersRepo:      filtersDb,
		headersRepo:      headersDb,
		lock:             &sync.RWMutex{},
		quit:             make(chan struct{}),
		startedAt:        time.Now(),
		healthStallAfter: 1500 * time.Millisecond,
	}
	defer svc.Stop()

	// Watch an account from height 0; verify initial catch-up to tip 3.
	svc.WatchForAccount("acct0", 0, []domain.AddressInfo{{
		Account: "acct0",
		Script:  "0014" + "0102030405060708090a0b0c0d0e0f1011121314",
	}})
	waitAccountScanned(t, svc, "acct0", 4, 5*time.Second)

	if healthy, reason := svc.ScannerHealth(); !healthy {
		t.Fatalf("expected healthy while caught up, got unhealthy: %s", reason)
	}

	// Stop the node from answering for longer than the 1s RPC timeout and advance
	// the chain while it is unresponsive.
	node.setHang(true)
	node.setTip(6)
	time.Sleep(1800 * time.Millisecond)

	// Restore the node: the scanner must reconnect and scan blocks 4..6.
	node.setHang(false)
	waitAccountScanned(t, svc, "acct0", 7, 10*time.Second)

	if healthy, reason := svc.ScannerHealth(); !healthy {
		t.Fatalf("expected healthy after resuming past outage, got unhealthy: %s", reason)
	}
}

func TestScannerHealthReportsStallBehindAdvancingTip(t *testing.T) {
	now := time.Unix(1750000000, 0)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	fake := &stubScannerProgress{low: 100, hasLow: true, lastHealthy: now}
	tip := uint32(99)
	svc := &service{
		scanners: map[string]*scannerService{
			"maker": {accountName: "maker", svc: fake},
		},
		lock:             &sync.RWMutex{},
		startedAt:        now,
		healthStallAfter: 5 * time.Minute,
		clock:            clock,
		tip: func() (uint32, error) {
			mu.Lock()
			defer mu.Unlock()
			return tip, nil
		},
	}

	// Caught up (low=100 > tip=99): healthy even after 10 minutes with no new blocks.
	advance(10 * time.Minute)
	if ok, reason := svc.ScannerHealth(); !ok {
		t.Fatalf("caught-up scanner reported unhealthy: %s", reason)
	}

	// Node tip advances past low=100, and lastHealthy is >5m old -> unhealthy!
	mu.Lock()
	tip = 105
	mu.Unlock()
	if ok, reason := svc.ScannerHealth(); ok {
		t.Fatalf("stalled scanner behind advancing tip reported healthy")
	} else if reason == "" {
		t.Fatalf("expected diagnostic reason for stalled scanner")
	}

	// Scanner advances and refreshes lastHealthy -> healthy again!
	fake.low = 106
	fake.lastHealthy = clock()
	if ok, reason := svc.ScannerHealth(); !ok {
		t.Fatalf("recovered scanner reported unhealthy: %s", reason)
	}
}

// An idle scanner (empty watch queue, e.g. a newly created account with no
// addresses yet) must not flip health to unhealthy on a transient tip RPC error.
func TestScannerHealthIdleScannerStaysServingOnTipTimeout(t *testing.T) {
	now := time.Unix(1750000000, 0)
	idle := &stubScannerProgress{low: 0, hasLow: false, lastHealthy: now}
	svc := &service{
		scanners: map[string]*scannerService{
			"empty-market": {accountName: "empty-market", svc: idle},
		},
		lock:             &sync.RWMutex{},
		startedAt:        now,
		healthStallAfter: 5 * time.Minute,
		clock:            func() time.Time { return now.Add(10 * time.Minute) },
		tip: func() (uint32, error) {
			return 0, fmt.Errorf("method getbestblockhash: request timed out after 30s")
		},
	}

	if ok, reason := svc.ScannerHealth(); !ok {
		t.Fatalf("idle scanner triggered unhealthy on tip timeout: %s", reason)
	}
}

// A panicking loader in boundedCache must clean up c.loading and unblock
// concurrent waiters with an error rather than deadlocking forever.
func TestBoundedCacheLoadPanicDoesNotDeadlockWaiters(t *testing.T) {
	c := newBoundedCache[string, int](8, 0)
	started := make(chan struct{})
	release := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 4)

	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := c.getOrLoad("k", func() (int, error) {
			close(started)
			<-release
			panic("unexpected nil rpc result")
		}, nil)
		errs <- err
	}()
	<-started

	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.getOrLoad("k", func() (int, error) { return 42, nil }, nil)
			errs <- err
		}()
	}
	time.Sleep(20 * time.Millisecond)
	close(release)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("waiters deadlocked after loader panic")
	}
	close(errs)
	for err := range errs {
		if err == nil {
			t.Fatal("expected error from panicking loader")
		}
	}
	// Subsequent calls must succeed cleanly (loading map was cleaned up).
	v, err := c.getOrLoad("k", func() (int, error) { return 7, nil }, nil)
	if err != nil || v != 7 {
		t.Fatalf("cache wedged after panic: got (%d, %v), want (7, nil)", v, err)
	}
}

// Malformed/unexpected RPC result types must return errors instead of panicking.
func TestRPCTypeAssertionSafety(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":12345,"error":null,"id":1}`))
	}))
	defer srv.Close()

	c := &rpcClient{serverAddr: srv.URL, httpClient: newHTTPClient(false, 2), timeout: 2}
	hr := newHeadersRepo(c)
	fr := newFiltersRepo(c)

	if _, err := hr.GetBlockHashByHeight(context.Background(), 1); err == nil {
		t.Fatal("expected error for non-string getblockhash result")
	}
	if _, _, err := hr.chainTipHash(); err == nil {
		t.Fatal("expected error for non-string getbestblockhash result")
	}
	h := chainhash.DoubleHashH([]byte("x"))
	if _, err := fr.GetFilter(context.Background(), repository.FilterKey{
		BlockHash:  h.CloneBytes(),
		FilterType: repository.RegularFilter,
	}); err == nil {
		t.Fatal("expected error for non-map getblockfilter result")
	}
}

type stubScannerProgress struct {
	scanner.Service
	low         uint32
	hasLow      bool
	lastHealthy time.Time
}

func (s *stubScannerProgress) LowestUnscanned() (uint32, bool) { return s.low, s.hasLow }
func (s *stubScannerProgress) LastHealthyAt() time.Time        { return s.lastHealthy }

func waitAccountScanned(t *testing.T, svc *service, acct string, wantLow uint32, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		svc.lock.RLock()
		sc := svc.scanners[acct]
		svc.lock.RUnlock()
		if sc != nil {
			if p, ok := sc.svc.(interface{ LowestUnscanned() (uint32, bool) }); ok {
				if low, ok := p.LowestUnscanned(); ok && low >= wantLow {
					return
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("account %s did not reach LowestUnscanned >= %d within %s", acct, wantLow, timeout)
}
