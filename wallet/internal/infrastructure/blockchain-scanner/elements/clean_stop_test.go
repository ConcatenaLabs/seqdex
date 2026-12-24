package elements_scanner

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/blockchain-scanner/scanner"
	"github.com/btcsuite/btcd/btcutil/gcs"
	"github.com/btcsuite/btcd/btcutil/gcs/builder"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"
)

// fakeCoinNodeRPC serves a deterministic chain with explicit coin transactions
// at selected block heights and valid GCS filters so the real elements scanner
// emits real tx + utxo reports.
type fakeCoinNodeRPC struct {
	mu      sync.Mutex
	tip     uint32
	hashes  map[uint32]string
	heights map[string]uint32
	txs     map[uint32][]*transaction.Transaction
	filters map[uint32]string
}

func newFakeCoinNodeRPC(tip uint32, txs map[uint32][]*transaction.Transaction) *fakeCoinNodeRPC {
	n := &fakeCoinNodeRPC{
		tip:     tip,
		hashes:  make(map[uint32]string, tip+1),
		heights: make(map[string]uint32, tip+1),
		txs:     txs,
		filters: make(map[uint32]string, tip+1),
	}
	for h := uint32(0); h <= tip; h++ {
		hh := chainhash.DoubleHashH([]byte(fmt.Sprintf("coin-blk-%d", h)))
		n.hashes[h] = hh.String()
		n.heights[hh.String()] = h

		items := [][]byte{[]byte("filler-item")}
		for _, tx := range txs[h] {
			for _, out := range tx.Outputs {
				if len(out.Script) > 0 {
					items = append(items, out.Script)
				}
			}
		}
		f, err := gcs.BuildGCSFilter(builder.DefaultP, builder.DefaultM, builder.DeriveKey(&hh), items)
		if err != nil {
			panic(err)
		}
		nBytes, err := f.NBytes()
		if err != nil {
			panic(err)
		}
		n.filters[h] = hex.EncodeToString(nBytes)
	}
	return n
}

func (n *fakeCoinNodeRPC) handler(w http.ResponseWriter, r *http.Request) {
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
		hash := req.Params[0].(string)
		h, ok := n.heights[hash]
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"result":null,"error":{"code":-5,"message":"Block not found"}}`))
			return
		}
		result = map[string]interface{}{"filter": n.filters[h]}
	case "getblock":
		hash := req.Params[0].(string)
		h, ok := n.heights[hash]
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"result":null,"error":{"code":-5,"message":"Block not found"}}`))
			return
		}
		txEntries := make([]map[string]interface{}, 0, len(n.txs[h]))
		for _, tx := range n.txs[h] {
			txHex, err := tx.ToHex()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			txEntries = append(txEntries, map[string]interface{}{
				"txid": tx.TxHash().String(),
				"hex":  txHex,
			})
		}
		result = map[string]interface{}{
			"hash":   hash,
			"height": h,
			"time":   1700000000 + h*60,
			"tx":     txEntries,
		}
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

func explicitCoinTx(t *testing.T, script []byte, voutSeed byte, value uint64) *transaction.Transaction {
	t.Helper()
	asset := make([]byte, 33)
	asset[0] = 0x01
	asset[32] = 0xaa
	val, err := elementsutil.ValueToBytes(value)
	if err != nil {
		t.Fatal(err)
	}
	tx := transaction.NewTx(2)
	prevHash := make([]byte, 32)
	prevHash[0] = voutSeed
	tx.AddInput(transaction.NewTxInput(prevHash, 0))
	tx.AddOutput(transaction.NewTxOutput(asset, val, script))
	return tx
}

// Reproduces #174: a coin report at block 20 is buffered in chUtxos while the
// scanner's frontier races far past the 12-block resume margin (to block 80).
// Before the listener persists and acknowledges block 20, Stop() must halt the
// scanner, close chUtxos/chTxs, and never save a checkpoint above 20. Once the
// listener drains chUtxos and acknowledges every report, SaveCheckpoints()
// advances the checkpoint to the full scanned height.
func TestElementsStopHaltsScannersAndClampsCheckpointToUnackedReports(t *testing.T) {
	script, err := hex.DecodeString("0014" + "11111111111111111111111111111111111111aa")
	if err != nil {
		t.Fatal(err)
	}
	tx20 := explicitCoinTx(t, script, 1, 50000)
	tx30 := explicitCoinTx(t, script, 2, 75000)
	node := newFakeCoinNodeRPC(80, map[uint32][]*transaction.Transaction{
		20: {tx20},
		30: {tx30},
	})
	srv := httptest.NewServer(http.HandlerFunc(node.handler))
	defer srv.Close()

	ckptFile := filepath.Join(t.TempDir(), "checkpoints.json")
	rawSvc, err := NewElementsScanner(ServiceArgs{
		RpcAddr:        srv.URL,
		Network:        "regtest",
		CheckpointFile: ckptFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc := rawSvc.(*service)
	svc.Start()

	acct := "maker0"
	svc.WatchForAccount(acct, 0, []domain.AddressInfo{{
		Account: acct,
		Script:  hex.EncodeToString(script),
	}})
	chTxs := svc.GetTxChannel(acct)
	chUtxos := svc.GetUtxoChannel(acct)

	// Acknowledge tx persistence promptly so the scanner pushes UTXO batches
	// into chUtxos and keeps scanning to tip 80 while UTXO persistence is held.
	txDone := make(chan struct{})
	go func() {
		defer close(txDone)
		for range chTxs {
			svc.AcknowledgeTransaction(acct, nil)
		}
	}()

	waitAccountScanned(t, svc, acct, 81, 10*time.Second)

	// Periodic checkpoint save while block 20 and 30 UTXOs are still buffered
	// and unacknowledged must clamp to <= 20 (well below 81-12 = 69).
	svc.SaveCheckpoints()
	if got := loadCheckpoints(ckptFile); got[acct].Height != 20 {
		t.Fatalf("pre-stop checkpoint advanced past unacked block 20: got %+v", got[acct])
	}

	// Stop halts scanners and closes channels even while chUtxos has unread
	// buffered reports; the saved checkpoint right after Stop must remain 20.
	stopDone := make(chan struct{})
	go func() {
		svc.Stop()
		close(stopDone)
	}()
	select {
	case <-stopDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Stop() hung while buffered UTXO reports were unread")
	}
	select {
	case <-txDone:
	case <-time.After(2 * time.Second):
		t.Fatal("chTxs was not closed by Stop()")
	}

	if got := loadCheckpoints(ckptFile); got[acct].Height != 20 {
		t.Fatalf("checkpoint right after Stop() advanced past unacked block 20: got %+v", got[acct])
	}

	// Drain every buffered batch from the now-closed chUtxos and acknowledge it.
	drained := 0
	for batch := range chUtxos {
		if len(batch) > 0 {
			drained++
			svc.AcknowledgeUtxos(acct, chUtxos, nil)
		}
	}
	if drained < 4 {
		// Each tx produces 1 spent-input batch + 1 new-output batch = 4 batches.
		t.Fatalf("expected at least 4 buffered UTXO batches drained, got %d", drained)
	}

	// Now that all reports are durably stored and acknowledged, SaveCheckpoints
	// can advance to the full stopped scan height (81) anchored to block 80's hash.
	svc.SaveCheckpoints()
	if got := loadCheckpoints(ckptFile); got[acct].Height != 81 || got[acct].Hash != node.hashes[80] {
		t.Fatalf("post-drain checkpoint: got %+v, want height 81 hash %s", got[acct], node.hashes[80])
	}
}

// A failed UTXO persistence write must pin the saved checkpoint at or below
// that batch's block height even if later batches succeed and the scanner
// advances far past the resume margin.
func TestElementsCheckpointNeverAdvancesPastFailedUtxoWrite(t *testing.T) {
	ckptFile := filepath.Join(t.TempDir(), "checkpoints.json")
	sc := &scannerService{
		accountName: "acct",
		svc:         &fakeSvc{low: 300},
		done:        make(chan struct{}),
		chUtxos:     make(chan []*domain.Utxo, 10),
		chTxs:       make(chan *domain.Transaction, 10),
		lock:        &sync.RWMutex{},
		reports:     &sync.WaitGroup{},
		log:         func(string, ...interface{}) {},
		warn:        func(error, string, ...interface{}) {},
	}
	s := &service{
		args:     ServiceArgs{CheckpointFile: ckptFile},
		lock:     &sync.RWMutex{},
		scanners: map[string]*scannerService{"acct": sc},
	}

	utxo := []*domain.Utxo{{UtxoKey: domain.UtxoKey{TxID: "t1"}}}
	if !sc.deliverUtxos(utxo, 120) {
		t.Fatal("deliverUtxos(120) failed")
	}
	if !sc.deliverUtxos(utxo, 150) {
		t.Fatal("deliverUtxos(150) failed")
	}

	// Block 120 fails to persist; block 150 succeeds.
	s.AcknowledgeUtxos("acct", sc.chUtxos, errors.New("simulated write failure"))
	s.AcknowledgeUtxos("acct", sc.chUtxos, nil)

	s.SaveCheckpoints()
	got := loadCheckpoints(ckptFile)
	if got["acct"].Height != 120 {
		t.Fatalf("checkpoint advanced past failed block 120: got %+v", got["acct"])
	}
	if resume := resumeHeight(got, "acct", 0); resume > 120 {
		t.Fatalf("resume height %d skips failed block 120", resume)
	}
}

// A late acknowledgment arriving from a listener attached to a replaced watch's
// channel must not pop a pending report from the replacement scanner with the
// same account/script name.
func TestElementsLateAckDoesNotReleaseReplacementScannerPendingReport(t *testing.T) {
	ckptFile := filepath.Join(t.TempDir(), "checkpoints.json")
	oldCh := make(chan []*domain.Utxo, 1)
	newCh := make(chan []*domain.Utxo, 1)
	replacement := &scannerService{
		accountName: "watch-x",
		svc:         &fakeSvc{low: 400},
		done:        make(chan struct{}),
		chUtxos:     newCh,
		chTxs:       make(chan *domain.Transaction, 1),
		lock:        &sync.RWMutex{},
		reports:     &sync.WaitGroup{},
		log:         func(string, ...interface{}) {},
		warn:        func(error, string, ...interface{}) {},
	}
	s := &service{
		args:     ServiceArgs{CheckpointFile: ckptFile},
		lock:     &sync.RWMutex{},
		scanners: map[string]*scannerService{"watch-x": replacement},
	}

	if !replacement.deliverUtxos([]*domain.Utxo{{UtxoKey: domain.UtxoKey{TxID: "new-coin"}}}, 250) {
		t.Fatal("deliverUtxos failed")
	}

	// Stale ack from oldCh must be ignored; checkpoint must stay pinned at 250.
	s.AcknowledgeUtxos("watch-x", oldCh, nil)
	s.SaveCheckpoints()
	if got := loadCheckpoints(ckptFile); got["watch-x"].Height != 250 {
		t.Fatalf("stale ack from old channel released replacement pending height: got %+v, want 250", got["watch-x"])
	}

	// Ack from the replacement's own channel releases 250.
	s.AcknowledgeUtxos("watch-x", newCh, nil)
	s.SaveCheckpoints()
	if got := loadCheckpoints(ckptFile); got["watch-x"].Height != 400 {
		t.Fatalf("replacement ack did not advance checkpoint: got %+v, want 400", got["watch-x"])
	}
}

// Stop must be bounded, deadlock-free, and idempotent under concurrent calls
// even when chUtxos is completely full with no listener reading it and
// listenToReports is blocked trying to send another batch.
func TestElementsStopIsIdempotentAndHandlesFullChannels(t *testing.T) {
	ckptFile := filepath.Join(t.TempDir(), "checkpoints.json")
	chReports := make(chan scanner.Report)
	sc := &scannerService{
		accountName:    "full",
		svc:            &fakeSvc{low: 500},
		transactionAck: make(chan error),
		chTxs:          make(chan *domain.Transaction, 10),
		chUtxos:        make(chan []*domain.Utxo, 10),
		done:           make(chan struct{}),
		reports:        &sync.WaitGroup{},
		lock:           &sync.RWMutex{},
		blindingKeys:   map[string][]byte{},
		log:            func(string, ...interface{}) {},
		warn:           func(error, string, ...interface{}) {},
	}
	// Fill chUtxos completely (capacity 10) with unacked heights 100..109.
	for i := uint32(0); i < 10; i++ {
		if !sc.deliverUtxos([]*domain.Utxo{{UtxoKey: domain.UtxoKey{TxID: fmt.Sprintf("tx-%d", i)}}}, 100+i) {
			t.Fatalf("deliver %d failed", i)
		}
	}

	// Start listenToReports and block it trying to deliver an 11th batch.
	sc.reports.Add(1)
	go func() {
		defer sc.reports.Done()
		sc.listenToReports(chReports)
	}()

	s := &service{
		args:     ServiceArgs{CheckpointFile: ckptFile},
		lock:     &sync.RWMutex{},
		quit:     make(chan struct{}),
		scanners: map[string]*scannerService{"full": sc},
	}

	// Feed an 11th report at height 110; ack its tx so listenToReports blocks on full chUtxos.
	tx := transaction.NewTx(2)
	tx.AddInput(transaction.NewTxInput(make([]byte, 32), 0))
	h := chainhash.Hash{9}
	go func() {
		<-sc.chTxs
		s.AcknowledgeTransaction("full", nil)
	}()
	chReports <- scanner.Report{Transaction: tx, BlockHash: &h, BlockHeight: 110}
	time.Sleep(30 * time.Millisecond)

	// Call Stop() concurrently from multiple goroutines.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.Stop()
		}()
	}
	stopped := make(chan struct{})
	go func() {
		wg.Wait()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("concurrent Stop() hung on full chUtxos")
	}

	if got := loadCheckpoints(ckptFile); got["full"].Height != 100 {
		t.Fatalf("saved checkpoint %+v, want 100 (lowest unacked height)", got["full"])
	}

	// Calls after Stop() must be safe no-ops returning already-closed channels.
	s.WatchForAccount("late", 10, []domain.AddressInfo{{Script: "51"}})
	lateUtxos := s.GetUtxoChannel("late")
	select {
	case _, ok := <-lateUtxos:
		if ok {
			t.Fatal("expected closed channel after Stop()")
		}
	case <-time.After(time.Second):
		t.Fatal("channel returned after Stop() was not closed")
	}
	s.StopWatchForAccount("full")
	s.StopWatchForAccount("missing")
	_ = context.Background()
}
