package elements_scanner

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/blockchain-scanner/scanner"
	"github.com/btcsuite/btcd/btcutil/gcs"
	"github.com/btcsuite/btcd/btcutil/gcs/builder"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/vulpemventures/go-elements/transaction"
)

type reorgBlock struct {
	hash   string
	prev   string
	height uint32
	active bool
	txs    []*transaction.Transaction
	filter string
}

// reorgNodeRPC simulates an Elements/Sequentia JSON-RPC node supporting chain
// reorganizations, orphaned block headers (confirmations: -1), and mempool /
// txindex getrawtransaction replies.
type reorgNodeRPC struct {
	mu             sync.Mutex
	tip            uint32
	activeByHeight map[uint32]*reorgBlock
	byHash         map[string]*reorgBlock
	mempool        map[string]*transaction.Transaction
	txIndex        map[string]*reorgBlock
	failHeaderOnce atomic.Int32
}

func newReorgNodeRPC(tip uint32, txs map[uint32][]*transaction.Transaction) *reorgNodeRPC {
	n := &reorgNodeRPC{
		tip:            tip,
		activeByHeight: make(map[uint32]*reorgBlock),
		byHash:         make(map[string]*reorgBlock),
		mempool:        make(map[string]*transaction.Transaction),
		txIndex:        make(map[string]*reorgBlock),
	}
	var prev string
	for h := uint32(0); h <= tip; h++ {
		blk := buildReorgBlock(fmt.Sprintf("orig-%d", h), prev, h, true, txs[h])
		n.activeByHeight[h] = blk
		n.byHash[blk.hash] = blk
		for _, tx := range blk.txs {
			n.txIndex[tx.TxHash().String()] = blk
		}
		prev = blk.hash
	}
	return n
}

func buildReorgBlock(tag, prev string, height uint32, active bool, txs []*transaction.Transaction) *reorgBlock {
	hh := chainhash.DoubleHashH([]byte(tag))
	items := [][]byte{[]byte("filler")}
	for _, tx := range txs {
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
	return &reorgBlock{
		hash:   hh.String(),
		prev:   prev,
		height: height,
		active: active,
		txs:    txs,
		filter: hex.EncodeToString(nBytes),
	}
}

// reorgTo replaces blocks above forkHeight with a new active branch up to newTip.
// Orphaned blocks stay in byHash with active=false so getblockheader returns confirmations=-1.
func (n *reorgNodeRPC) reorgTo(forkHeight, newTip uint32, branchTag string, newTxs map[uint32][]*transaction.Transaction) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for h := forkHeight + 1; h <= n.tip; h++ {
		if old, ok := n.activeByHeight[h]; ok {
			old.active = false
			delete(n.activeByHeight, h)
		}
	}
	prev := n.activeByHeight[forkHeight].hash
	for h := forkHeight + 1; h <= newTip; h++ {
		blk := buildReorgBlock(fmt.Sprintf("%s-%d", branchTag, h), prev, h, true, newTxs[h])
		n.activeByHeight[h] = blk
		n.byHash[blk.hash] = blk
		for _, tx := range blk.txs {
			n.txIndex[tx.TxHash().String()] = blk
			delete(n.mempool, tx.TxHash().String())
		}
		prev = blk.hash
	}
	n.tip = newTip
}

func (n *reorgNodeRPC) activeHash(h uint32) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.activeByHeight[h].hash
}

func (n *reorgNodeRPC) handler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Method string        `json:"method"`
		Params []interface{} `json:"params"`
		ID     interface{}   `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if req.Method == "getblockheader" && n.failHeaderOnce.Add(-1) >= 0 {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("Work queue depth exceeded"))
		return
	}

	n.mu.Lock()
	defer n.mu.Unlock()

	var result interface{}
	switch req.Method {
	case "getblockchaininfo":
		result = map[string]interface{}{"blocks": n.tip}
	case "getbestblockhash":
		result = n.activeByHeight[n.tip].hash
	case "getblockhash":
		h := uint32(req.Params[0].(float64))
		blk, ok := n.activeByHeight[h]
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"result":null,"error":{"code":-8,"message":"Block height out of range"}}`))
			return
		}
		result = blk.hash
	case "getblockheader":
		hash := req.Params[0].(string)
		blk, ok := n.byHash[hash]
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"result":null,"error":{"code":-5,"message":"Block not found"}}`))
			return
		}
		confs := -1
		if blk.active {
			confs = int(n.tip-blk.height) + 1
		}
		result = map[string]interface{}{
			"hash":              blk.hash,
			"height":            blk.height,
			"version":           1,
			"merkleroot":        blk.hash,
			"time":              1700000000 + blk.height*60,
			"previousblockhash": blk.prev,
			"confirmations":     confs,
		}
	case "getblockfilter":
		hash := req.Params[0].(string)
		blk, ok := n.byHash[hash]
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"result":null,"error":{"code":-5,"message":"Block not found"}}`))
			return
		}
		result = map[string]interface{}{"filter": blk.filter}
	case "getblock":
		hash := req.Params[0].(string)
		blk, ok := n.byHash[hash]
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"result":null,"error":{"code":-5,"message":"Block not found"}}`))
			return
		}
		txEntries := make([]map[string]interface{}, 0, len(blk.txs))
		for _, tx := range blk.txs {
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
			"hash":   blk.hash,
			"height": blk.height,
			"time":   1700000000 + blk.height*60,
			"tx":     txEntries,
		}
	case "getrawtransaction":
		txid := req.Params[0].(string)
		if tx, ok := n.mempool[txid]; ok {
			txHex, _ := tx.ToHex()
			result = map[string]interface{}{
				"txid": txid,
				"hex":  txHex,
			}
		} else if blk, ok := n.txIndex[txid]; ok {
			var found *transaction.Transaction
			for _, tx := range blk.txs {
				if tx.TxHash().String() == txid {
					found = tx
					break
				}
			}
			txHex, _ := found.ToHex()
			confs := 0
			if blk.active {
				confs = int(n.tip-blk.height) + 1
			}
			result = map[string]interface{}{
				"txid":          txid,
				"hex":           txHex,
				"blockhash":     blk.hash,
				"confirmations": confs,
			}
		} else {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"result":null,"error":{"code":-5,"message":"No such mempool or blockchain transaction. Use gettransaction for wallet transactions."}}`))
			return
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

// Offline reorg deeper than the 12-block resume margin: save checkpoint at
// height 50 with H50, reorg while stopped to fork height 20 (30 blocks deep),
// place a deposit at height 25 on the new branch, and restart. The scanner must
// walk back to height 20, trigger the reorg callback before delivering new-branch
// reports, detect the deposit at height 25, and update checkpoints.json to the
// new branch hash.
func TestOfflineReorgDeepWalkbackAndDepositDetection(t *testing.T) {
	script, err := hex.DecodeString("0014" + "22222222222222222222222222222222222222aa")
	if err != nil {
		t.Fatal(err)
	}
	node := newReorgNodeRPC(50, nil)
	srv := httptest.NewServer(http.HandlerFunc(node.handler))
	defer srv.Close()

	ckptFile := filepath.Join(t.TempDir(), "checkpoints.json")
	acct := "maker0"

	// Run 1: scan up to tip 50 and save hash-anchored checkpoint.
	raw1, err := NewElementsScanner(ServiceArgs{
		RpcAddr:        srv.URL,
		Network:        "regtest",
		CheckpointFile: ckptFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc1 := raw1.(*service)
	svc1.Start()
	svc1.WatchForAccount(acct, 0, []domain.AddressInfo{{Account: acct, Script: hex.EncodeToString(script)}})
	waitAccountScanned(t, svc1, acct, 51, 10*time.Second)
	svc1.Stop()

	saved1 := loadCheckpoints(ckptFile)
	if saved1[acct].Height != 51 || saved1[acct].Hash != node.activeHash(50) {
		t.Fatalf("run 1 checkpoint = %+v, want height 51 hash %s", saved1[acct], node.activeHash(50))
	}

	// Simulate offline reorg 30 blocks deep (fork at height 20) with a deposit at height 25.
	deposit25 := explicitCoinTx(t, script, 7, 123456)
	node.reorgTo(20, 55, "reorg-branch", map[uint32][]*transaction.Transaction{
		25: {deposit25},
	})

	// Run 2: restart scanner with the saved checkpoint.
	raw2, err := NewElementsScanner(ServiceArgs{
		RpcAddr:        srv.URL,
		Network:        "regtest",
		CheckpointFile: ckptFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc2 := raw2.(*service)

	var orderMu sync.Mutex
	var events []string
	var gotForkHeight uint64
	svc2.SetReorgHandler(func(_ context.Context, accountName string, forkHeight uint64) error {
		orderMu.Lock()
		defer orderMu.Unlock()
		if accountName == acct {
			gotForkHeight = forkHeight
			events = append(events, fmt.Sprintf("reorg:%d", forkHeight))
		}
		return nil
	})
	svc2.Start()
	defer svc2.Stop()

	svc2.WatchForAccount(acct, 0, []domain.AddressInfo{{Account: acct, Script: hex.EncodeToString(script)}})
	chTxs := svc2.GetTxChannel(acct)
	chUtxos := svc2.GetUtxoChannel(acct)

	var foundTxID string
	var foundHeight uint64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for tx := range chTxs {
			orderMu.Lock()
			events = append(events, fmt.Sprintf("tx:%d", tx.BlockHeight))
			if tx.TxID == deposit25.TxHash().String() {
				foundTxID = tx.TxID
				foundHeight = tx.BlockHeight
			}
			orderMu.Unlock()
			svc2.AcknowledgeTransactionForChannel(acct, chTxs, nil)
		}
	}()
	go func() {
		defer wg.Done()
		for batch := range chUtxos {
			if len(batch) == 0 {
				svc2.AcknowledgeRecoveryForChannel(acct, chUtxos, true)
				continue
			}
			svc2.AcknowledgeUtxos(acct, chUtxos, nil)
		}
	}()

	waitAccountScanned(t, svc2, acct, 56, 10*time.Second)
	svc2.Stop()
	wg.Wait()
	svc2.SaveCheckpoints()

	orderMu.Lock()
	defer orderMu.Unlock()
	if gotForkHeight != 20 {
		t.Fatalf("reorg fork height = %d, want 20", gotForkHeight)
	}
	if foundTxID != deposit25.TxHash().String() || foundHeight != 25 {
		t.Fatalf("deposit at height 25 not detected: txid=%q height=%d", foundTxID, foundHeight)
	}
	if len(events) < 2 || events[0] != "reorg:20" || events[1] != "tx:25" {
		t.Fatalf("expected reorg rollback before new-branch tx report, got events=%v", events)
	}

	saved2 := loadCheckpoints(ckptFile)
	if saved2[acct].Height != 56 || saved2[acct].Hash != node.activeHash(55) {
		t.Fatalf("run 2 checkpoint = %+v, want height 56 hash %s", saved2[acct], node.activeHash(55))
	}
}

func TestLegacyHeightOnlyCheckpointsBackwardCompatibility(t *testing.T) {
	dir := t.TempDir()
	legacyFile := filepath.Join(dir, "legacy.json")
	if err := os.WriteFile(legacyFile, []byte(`{"acctA": 190500, "acctB": 42}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got := loadCheckpoints(legacyFile)
	if got["acctA"].Height != 190500 || got["acctA"].Hash != "" || got["acctB"].Height != 42 || got["acctB"].Hash != "" {
		t.Fatalf("legacy load mismatch: %+v", got)
	}
	if h := resumeHeight(got, "acctA", 1000); h != 190500-checkpointMargin {
		t.Fatalf("legacy resumeHeight = %d, want %d", h, 190500-checkpointMargin)
	}

	mixedFile := filepath.Join(dir, "mixed.json")
	if err := os.WriteFile(mixedFile, []byte(`{"legacy": 500, "v2": {"height": 600, "hash": "abcd"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	mixed := loadCheckpoints(mixedFile)
	if mixed["legacy"].Height != 500 || mixed["legacy"].Hash != "" || mixed["v2"].Height != 600 || mixed["v2"].Hash != "abcd" {
		t.Fatalf("mixed load mismatch: %+v", mixed)
	}
}

func TestOnChainCheckpointPreserves12BlockMargin(t *testing.T) {
	node := newReorgNodeRPC(50, nil)
	srv := httptest.NewServer(http.HandlerFunc(node.handler))
	defer srv.Close()

	ckptFile := filepath.Join(t.TempDir(), "checkpoints.json")
	raw, _ := json.Marshal(map[string]checkpoint{
		"acct": {Height: 51, Hash: node.activeHash(50)},
	})
	if err := os.WriteFile(ckptFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	rawSvc, err := NewElementsScanner(ServiceArgs{
		RpcAddr:        srv.URL,
		Network:        "regtest",
		CheckpointFile: ckptFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc := rawSvc.(*service)
	defer svc.Stop()

	plan := svc.resolveResume(10, svc.checkpoints["acct"], true)
	if plan.hasStartupReorg {
		t.Fatalf("unexpected startup reorg for on-chain checkpoint: %+v", plan)
	}
	if plan.resumeHeight != 51-checkpointMargin {
		t.Fatalf("resumeHeight = %d, want %d", plan.resumeHeight, 51-checkpointMargin)
	}
}

func TestOfflineReorgTransientRPCErrorDefersWithoutFalseRollback(t *testing.T) {
	node := newReorgNodeRPC(50, nil)
	srv := httptest.NewServer(http.HandlerFunc(node.handler))
	defer srv.Close()

	rawSvc, err := NewElementsScanner(ServiceArgs{
		RpcAddr: srv.URL,
		Network: "regtest",
	})
	if err != nil {
		t.Fatal(err)
	}
	svc := rawSvc.(*service)
	defer svc.Stop()

	// Make the first getblockheader fail transiently.
	node.failHeaderOnce.Store(1)
	saved := checkpoint{Height: 51, Hash: node.activeHash(50)}
	plan := svc.resolveResume(0, saved, true)
	if plan.hasStartupReorg {
		t.Fatalf("transient RPC error must not trigger immediate startup reorg rollback: %+v", plan)
	}
	if plan.resumeHeight != 51 || plan.lastBlockHash == nil || plan.lastBlockHash.String() != saved.Hash {
		t.Fatalf("expected deferred check at height 51 with saved hash, got %+v", plan)
	}
}

func TestCheckTxReorgStatusClassifications(t *testing.T) {
	var mode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
			ID     any    `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method == "getblockchaininfo" {
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"blocks": 10}, "id": req.ID})
			return
		}
		if req.Method == "getblockhash" {
			_ = json.NewEncoder(w).Encode(map[string]any{"result": chainhash.Hash{1}.String(), "id": req.ID})
			return
		}
		switch mode.Load() {
		case 0: // mempool (no blockhash)
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"txid": "t", "hex": "00"}, "id": req.ID})
		case 1: // confirmed on active chain
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"txid": "t", "blockhash": "bb", "confirmations": 3}, "id": req.ID})
		case 2: // orphaned in txindex (blockhash present, confirmations: 0)
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"txid": "t", "blockhash": "bb", "confirmations": 0}, "id": req.ID})
		case 3: // RPC -5 missing with numeric id (exact sequentiad wire format)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"result":null,"error":{"code":-5,"message":"No such mempool or blockchain transaction. Use gettransaction for wallet transactions."},"id":12345}`))
		case 4: // RPC -5 txindex still indexing (transient!)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"result":null,"error":{"code":-5,"message":"No such mempool transaction. Blockchain transactions are still in the process of being indexed"},"id":12345}`))
		case 5: // HTTP 500 work queue depth (transient!)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("Work queue depth exceeded"))
		case 6: // RPC -5 txindex disabled (ambiguous, must NOT evict!)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"result":null,"error":{"code":-5,"message":"No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries."},"id":12345}`))
		case 7: // Malformed verbose reply: blockhash present but confirmations missing
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"txid": "t", "blockhash": "bb"}, "id": req.ID})
		}
	}))
	defer srv.Close()

	rawSvc, err := NewElementsScanner(ServiceArgs{RpcAddr: srv.URL, Network: "regtest"})
	if err != nil {
		t.Fatal(err)
	}
	svc := rawSvc.(*service)
	defer svc.Stop()

	ctx := context.Background()

	mode.Store(0)
	evicted, err := svc.CheckTxReorgStatus(ctx, "tx0")
	if err != nil || evicted {
		t.Fatalf("mempool tx: evicted=%v err=%v", evicted, err)
	}

	mode.Store(1)
	evicted, err = svc.CheckTxReorgStatus(ctx, "tx1")
	if err != nil || evicted {
		t.Fatalf("active confirmed tx: evicted=%v err=%v", evicted, err)
	}

	mode.Store(2)
	evicted, err = svc.CheckTxReorgStatus(ctx, "tx2")
	if err != nil || !evicted {
		t.Fatalf("orphaned txindex tx (confirmations=0): evicted=%v err=%v", evicted, err)
	}

	mode.Store(3)
	evicted, err = svc.CheckTxReorgStatus(ctx, "tx3")
	if err != nil || !evicted {
		t.Fatalf("missing tx (-5): evicted=%v err=%v", evicted, err)
	}

	mode.Store(4)
	evicted, err = svc.CheckTxReorgStatus(ctx, "tx4")
	if err == nil || evicted {
		t.Fatalf("txindex still indexing must be transient error, not eviction: evicted=%v err=%v", evicted, err)
	}

	mode.Store(5)
	evicted, err = svc.CheckTxReorgStatus(ctx, "tx5")
	if err == nil || evicted {
		t.Fatalf("work queue error must be transient error, not eviction: evicted=%v err=%v", evicted, err)
	}

	mode.Store(6)
	evicted, err = svc.CheckTxReorgStatus(ctx, "tx6")
	if err == nil || evicted {
		t.Fatalf("disabled txindex must not trigger eviction: evicted=%v err=%v", evicted, err)
	}

	mode.Store(7)
	evicted, err = svc.CheckTxReorgStatus(ctx, "tx7")
	if err == nil || evicted {
		t.Fatalf("missing confirmations field with blockhash must be error, not eviction: evicted=%v err=%v", evicted, err)
	}
}

func TestOfflineDeepReorgBeyond1000BlocksAndForgottenBranchFallback(t *testing.T) {
	// Build a 1,300-block chain so a 1,200-block reorg (fork at 100) exceeds 1,000 blocks.
	node := newReorgNodeRPC(1300, nil)
	savedTipHash := node.activeHash(1300)
	anchor50 := checkpointAnchor{Height: 50, Hash: node.activeHash(50)}
	anchor96 := checkpointAnchor{Height: 96, Hash: node.activeHash(96)}
	anchor200 := checkpointAnchor{Height: 200, Hash: node.activeHash(200)}
	anchor1000 := checkpointAnchor{Height: 1000, Hash: node.activeHash(1000)}

	// Reorg 1,200 blocks deep (fork at height 100).
	node.reorgTo(100, 1305, "deep-branch", nil)

	srv := httptest.NewServer(http.HandlerFunc(node.handler))
	defer srv.Close()

	rawSvc, err := NewElementsScanner(ServiceArgs{RpcAddr: srv.URL, Network: "regtest"})
	if err != nil {
		t.Fatal(err)
	}
	svc := rawSvc.(*service)
	defer svc.Stop()

	// 1. Node knows the orphaned branch: must walk past 1,000 blocks to true fork 100.
	saved := checkpoint{Height: 1301, Hash: savedTipHash}
	plan := svc.resolveResume(0, saved, true)
	if !plan.hasStartupReorg || plan.forkHeight != 100 || plan.resumeHeight != 101 {
		t.Fatalf("known 1,200-block offline reorg: got %+v, want fork=100 resume=101", plan)
	}

	// 2. Reorg deeper than account birthday (known branch): must still walk to true fork 100
	// so any transaction re-mined below birthday 250 on the replacement branch is never missed.
	planBirth := svc.resolveResume(250, saved, true)
	if !planBirth.hasStartupReorg || planBirth.forkHeight != 100 || planBirth.resumeHeight != 101 {
		t.Fatalf("offline reorg past birthday 250 (known branch): got %+v, want fork=100 resume=101", planBirth)
	}

	// 3. Node forgets orphaned branch: delete orphaned blocks from node.byHash.
	node.mu.Lock()
	for hash, blk := range node.byHash {
		if !blk.active {
			delete(node.byHash, hash)
		}
	}
	node.mu.Unlock()

	// 3a. With persisted anchors: resumes from highest active anchor (96 -> resume 97), never 1301-1000.
	savedWithAnchors := checkpoint{
		Height:  1301,
		Hash:    savedTipHash,
		Anchors: []checkpointAnchor{anchor50, anchor96, anchor200, anchor1000},
	}
	planAnchors := svc.resolveResume(0, savedWithAnchors, true)
	if !planAnchors.hasStartupReorg || planAnchors.forkHeight != 96 || planAnchors.resumeHeight != 97 {
		t.Fatalf("forgotten branch with anchors: got %+v, want fork=96 resume=97", planAnchors)
	}

	// 3b. Without persisted anchors: falls back to account birthday (150), NEVER 1301-1000=301.
	planNoAnchors := svc.resolveResume(150, saved, true)
	if !planNoAnchors.hasStartupReorg || planNoAnchors.forkHeight != 149 || planNoAnchors.resumeHeight != 150 {
		t.Fatalf("forgotten branch without anchors: got %+v, want fork=149 resume=150", planNoAnchors)
	}

	// 3c. Transient RPC error while checking anchors must defer (fail closed).
	var headerCalls atomic.Int32
	flakySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string        `json:"method"`
			Params []interface{} `json:"params"`
			ID     interface{}   `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method == "getblockchaininfo" {
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"blocks": 1305}, "id": req.ID})
			return
		}
		if req.Method == "getblockhash" {
			_ = json.NewEncoder(w).Encode(map[string]any{"result": node.activeHash(0), "id": req.ID})
			return
		}
		if req.Method == "getblockheader" {
			if headerCalls.Add(1) == 1 {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"result":null,"error":{"code":-5,"message":"Block not found"}}`))
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("Work queue depth exceeded"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer flakySrv.Close()

	rawFlaky, err := NewElementsScanner(ServiceArgs{RpcAddr: flakySrv.URL, Network: "regtest"})
	if err != nil {
		t.Fatal(err)
	}
	svcFlaky := rawFlaky.(*service)
	defer svcFlaky.Stop()

	planDeferred := svcFlaky.resolveResume(0, savedWithAnchors, true)
	if planDeferred.hasStartupReorg || planDeferred.resumeHeight != 1301 || planDeferred.lastBlockHash == nil || planDeferred.lastBlockHash.String() != savedTipHash {
		t.Fatalf("transient error during anchor fallback must defer without false rollback: %+v", planDeferred)
	}
}

func TestBlockOnActiveChainNonMinus5NotFoundIsTransientError(t *testing.T) {
	var mode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
			ID     any    `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method == "getblockchaininfo" {
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"blocks": 10}, "id": req.ID})
			return
		}
		if req.Method == "getblockhash" {
			_ = json.NewEncoder(w).Encode(map[string]any{"result": chainhash.Hash{1}.String(), "id": req.ID})
			return
		}
		switch mode.Load() {
		case 0: // HTTP 404 Not Found from proxy (no RPC code -5) -> must be transient error!
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("404 page not found"))
		case 1: // RPC -32601 Method not found -> must be transient error!
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"result":null,"error":{"code":-32601,"message":"Method not found"}}`))
		case 2: // Genuine RPC -5 Block not found -> ErrBlockNotFound
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"result":null,"error":{"code":-5,"message":"Block not found"}}`))
		}
	}))
	defer srv.Close()

	rawSvc, err := NewElementsScanner(ServiceArgs{RpcAddr: srv.URL, Network: "regtest"})
	if err != nil {
		t.Fatal(err)
	}
	svc := rawSvc.(*service)
	defer svc.Stop()

	ctx := context.Background()
	h := chainhash.Hash{2}.String()

	mode.Store(0)
	if onChain, err := svc.IsBlockOnActiveChain(ctx, h); err == nil || onChain {
		t.Fatalf("HTTP 404 must be transient error, got onChain=%v err=%v", onChain, err)
	}
	mode.Store(1)
	if onChain, err := svc.IsBlockOnActiveChain(ctx, h); err == nil || onChain {
		t.Fatalf("RPC -32601 Method not found must be transient error, got onChain=%v err=%v", onChain, err)
	}
	mode.Store(2)
	if onChain, err := svc.IsBlockOnActiveChain(ctx, h); err != nil || onChain {
		t.Fatalf("RPC -5 Block not found must return (false, nil), got onChain=%v err=%v", onChain, err)
	}
}

func TestHashlessCheckpointWithPersistedAnchorsDetectsDeepOfflineReorg(t *testing.T) {
	node := newReorgNodeRPC(1300, nil)
	anchor500 := checkpointAnchor{Height: 500, Hash: node.activeHash(500)}
	anchor960 := checkpointAnchor{Height: 960, Hash: node.activeHash(960)}

	// Reorg back to height 500 (fork at 500) so anchor 960 is orphaned while 500 is active.
	node.reorgTo(500, 1305, "hashless-reorg", nil)

	srv := httptest.NewServer(http.HandlerFunc(node.handler))
	defer srv.Close()

	rawSvc, err := NewElementsScanner(ServiceArgs{RpcAddr: srv.URL, Network: "regtest"})
	if err != nil {
		t.Fatal(err)
	}
	svc := rawSvc.(*service)
	defer svc.Stop()

	// Checkpoint has empty Hash (e.g. clamped to a height whose predecessor was pruned)
	// alongside older retained anchors.
	saved := checkpoint{
		Height:  1001,
		Hash:    "",
		Anchors: []checkpointAnchor{anchor500, anchor960},
	}

	// 1. Known orphaned branch from anchor 960: walks back to exact fork 500.
	plan := svc.resolveResume(0, saved, true)
	if !plan.hasStartupReorg || plan.forkHeight != 500 || plan.resumeHeight != 501 {
		t.Fatalf("hashless checkpoint with orphaned anchor (known branch): got %+v, want fork=500 resume=501", plan)
	}

	// 2. Forgotten orphaned branch: binary searches anchors below 960 and resumes at 501 (fork 500).
	node.mu.Lock()
	for hash, blk := range node.byHash {
		if !blk.active {
			delete(node.byHash, hash)
		}
	}
	node.mu.Unlock()
	planForgotten := svc.resolveResume(0, saved, true)
	if !planForgotten.hasStartupReorg || planForgotten.forkHeight != 500 || planForgotten.resumeHeight != 501 {
		t.Fatalf("hashless checkpoint with orphaned anchor (forgotten branch): got %+v, want fork=500 resume=501", planForgotten)
	}

	// 3. When highest anchor is STILL active (at 500), never skip unhashed gap (501..988).
	savedActiveTop := checkpoint{
		Height:  1001,
		Hash:    "",
		Anchors: []checkpointAnchor{anchor500},
	}
	planActive := svc.resolveResume(0, savedActiveTop, true)
	if planActive.hasStartupReorg {
		t.Fatalf("unexpected startup reorg when top anchor is active: %+v", planActive)
	}
	if planActive.resumeHeight != 501 {
		t.Fatalf("hashless checkpoint with active top anchor 500 must resume at 501 (not 1001-12=989), got %d", planActive.resumeHeight)
	}

	// 4. Transient RPC error validating a nearby top anchor (999, within 12 blocks of 1001)
	// must keep the deferred plan at 1000 with the orphaned anchor hash, never clamping to
	// 1001-12=989 with the replacement chain's hash at 988.
	orphaned999 := chainhash.DoubleHashH([]byte("orphaned-999")).String()
	savedNearbyOrphan := checkpoint{
		Height: 1001,
		Hash:   "",
		Anchors: []checkpointAnchor{
			anchor500,
			{Height: 999, Hash: orphaned999},
		},
	}
	node.failHeaderOnce.Store(1)
	planDeferred := svc.resolveResume(0, savedNearbyOrphan, true)
	if planDeferred.hasStartupReorg || !planDeferred.deferred {
		t.Fatalf("expected deferred plan on transient RPC error, got %+v", planDeferred)
	}
	if planDeferred.resumeHeight != 1000 || planDeferred.lastBlockHash == nil || planDeferred.lastBlockHash.String() != orphaned999 {
		t.Fatalf("transient error overwrote deferred anchor: got height=%d hash=%v, want height=1000 hash=%s",
			planDeferred.resumeHeight, planDeferred.lastBlockHash, orphaned999)
	}
}

func TestFailedWriteWatermarkRetainsPredecessorHashAfterPruning(t *testing.T) {
	sc := &scannerService{
		svc:  &fakeSvc{low: 2500},
		lock: &sync.RWMutex{},
	}
	prev1000 := chainhash.DoubleHashH([]byte("block 1000"))
	sc.recordQueuedReport(1001, &prev1000)
	wm := sc.beginReport(1001)
	sc.ackMu.Lock()
	sc.pendingUtxos = append(sc.pendingUtxos, wm)
	sc.ackMu.Unlock()
	sc.finishReport()
	// DB write fails at height 1001 while scanner moves on to 2500 (pruning scannedHashes[1000]).
	sc.acknowledgeUtxos(fmt.Errorf("disk full"))

	cp, ok := sc.checkpoint()
	if !ok {
		t.Fatal("expected checkpoint")
	}
	if cp.Height != 1001 || cp.Hash != prev1000.String() {
		t.Fatalf("checkpoint = %+v, want height 1001 hash %s", cp, prev1000.String())
	}
}

// Restarting partway through a post-reorg rescan below the account's birthday
// must resume the below-birthday rescan instead of clamping back up to birthday
// and skipping replacement blocks between the saved checkpoint and birthday.
func TestBelowBirthdayRescanPreservedAcrossRestart(t *testing.T) {
	node := newReorgNodeRPC(500, nil)
	srv := httptest.NewServer(http.HandlerFunc(node.handler))
	defer srv.Close()

	rawSvc, err := NewElementsScanner(ServiceArgs{RpcAddr: srv.URL, Network: "regtest"})
	if err != nil {
		t.Fatal(err)
	}
	svc := rawSvc.(*service)
	defer svc.Stop()

	const birthday = uint32(400)

	// 1. Mid-rescan checkpoint at height 250 (< birthday 400) with BelowBirthday=true.
	savedMid := checkpoint{
		Height:        250,
		Hash:          node.activeHash(249),
		BelowBirthday: true,
	}
	planMid := svc.resolveResume(birthday, savedMid, true)
	if planMid.hasStartupReorg {
		t.Fatalf("unexpected startup reorg for active below-birthday checkpoint: %+v", planMid)
	}
	if planMid.resumeHeight != 250-checkpointMargin || !planMid.belowBirthday {
		t.Fatalf("below-birthday restart got resume=%d belowBirthday=%v, want resume=%d belowBirthday=true",
			planMid.resumeHeight, planMid.belowBirthday, 250-checkpointMargin)
	}

	// 2. Saved at height 0 with BelowBirthday=true must resume at 0 (not birthday).
	savedGenesis := checkpoint{Height: 0, BelowBirthday: true}
	planGenesis := svc.resolveResume(birthday, savedGenesis, true)
	if planGenesis.resumeHeight != 0 || !planGenesis.belowBirthday {
		t.Fatalf("below-birthday genesis checkpoint got %+v, want resume=0 belowBirthday=true", planGenesis)
	}

	// 3. ScannerService preserves BelowBirthday on checkpoint while low < birthday,
	// honors it in startFor()/adoptBirthday(), and clears it once low >= birthday.
	fake := &fakeSvc{low: 260}
	sc := &scannerService{
		svc:                 fake,
		startingBlockHeight: 0, // late birthday adoption
		resumeFrom:          planMid.resumeHeight,
		belowBirthdayRescan: planMid.belowBirthday,
		reorgChecked:        true,
		lock:                &sync.RWMutex{},
	}
	sc.adoptBirthday(birthday, resumeHeightFor(savedMid.Height, birthday))
	if got := sc.startFor(); got != 250-checkpointMargin {
		t.Fatalf("startFor() after adoptBirthday = %d, want %d (must not jump to birthday %d)",
			got, 250-checkpointMargin, birthday)
	}
	cpLow, ok := sc.checkpoint()
	if !ok || cpLow.Height != 260 || !cpLow.BelowBirthday {
		t.Fatalf("checkpoint below birthday = %+v (ok=%v), want height 260 BelowBirthday=true", cpLow, ok)
	}

	fake.low = 405 // crossed birthday 400
	cpAbove, ok := sc.checkpoint()
	if !ok || cpAbove.Height != 405 || cpAbove.BelowBirthday {
		t.Fatalf("checkpoint above birthday = %+v (ok=%v), want height 405 BelowBirthday=false", cpAbove, ok)
	}

	// 4. A pending-reorg checkpoint clamped to a pre-reorg failed write (>= birthday)
	// must NOT clear belowBirthdayRescan while rollback is still in flight.
	fake2 := &fakeSvc{low: 250}
	sc2 := &scannerService{
		svc:                 fake2,
		startingBlockHeight: 3000,
		resumeFrom:          4988,
		resumeLastHash:      &chainhash.Hash{9},
		lock:                &sync.RWMutex{},
	}
	sc2.ackMu.Lock()
	sc2.hasFailedHeight = true
	sc2.failedReport = reportWatermark{height: 4500, prevHash: node.activeHash(450)}
	sc2.pendingReorg = true
	sc2.pendingReorgOrphaned = checkpoint{Height: 5001, Hash: node.activeHash(500)}
	sc2.ackMu.Unlock()
	sc2.noteLiveReorgRollback(2500)
	// Saving during pending rollback reads failedReport (4500 >= 3000) without clearing flag.
	_, _ = sc2.checkpoint()
	sc2.clearPendingReorg(2499)
	cpAfter, ok := sc2.checkpoint()
	if !ok || !cpAfter.BelowBirthday {
		t.Fatalf("pending-reorg failed write cleared belowBirthdayRescan prematurely: cp=%+v ok=%v", cpAfter, ok)
	}
	// noteLiveReorgRollback must also update resumeFrom/resumeLastHash so newly derived
	// addresses do not start above the rescan with the stale pre-reorg hash.
	if sc2.resumeFrom != 2500 || sc2.resumeLastHash != nil {
		t.Fatalf("live reorg rollback left stale resumeFrom=%d resumeLastHash=%v", sc2.resumeFrom, sc2.resumeLastHash)
	}

	// 5. Pending startup reorg from a BelowBirthday checkpoint preserves BelowBirthday
	// in pendingReorgOrphaned so a shutdown before rollback commits does not drop it.
	node.reorgTo(200, 505, "startup-below-birth", nil)
	planStartup := svc.resolveResume(birthday, savedMid, true)
	if !planStartup.hasStartupReorg || !planStartup.orphanedBelowBirthday {
		t.Fatalf("startup reorg from BelowBirthday checkpoint lost orphanedBelowBirthday: %+v", planStartup)
	}
}

type captureWatchSvc struct {
	fakeSvc
	reqs []*scanner.ScanRequest
}

func (c *captureWatchSvc) Watch(opts ...scanner.ScanRequestOption) {
	r := &scanner.ScanRequest{}
	for _, o := range opts {
		o(r)
	}
	c.reqs = append(c.reqs, r)
	c.starts = append(c.starts, r.StartHeight)
}

// Right after the live reorg hook (recordPendingReorg) fires — even BEFORE
// listenToReports drains r.IsReorg from chReports — concurrent WatchNewAddresses
// and WatchForAccount calls must clamp to the rolled-back height with
// LastBlockHash == nil instead of starting at stale pre-reorg resumeFrom or
// re-injecting the stale orphaned resumeLastHash.
func TestConcurrentWatchDuringPendingReorgUsesRolledBackFloorWithoutStaleHash(t *testing.T) {
	staleHash := chainhash.DoubleHashH([]byte("stale-4987"))
	orphanedTip := chainhash.DoubleHashH([]byte("stale-4999"))
	capSvc := &captureWatchSvc{fakeSvc: fakeSvc{low: 3800}}
	sc := &scannerService{
		accountName:         "acct",
		svc:                 capSvc,
		blindingKeys:        make(map[string][]byte),
		startingBlockHeight: 4000, // rollback 3800 is below birthday 4000!
		resumeFrom:          4988,
		resumeLastHash:      &staleHash,
		lock:                &sync.RWMutex{},
		log:                 func(string, ...interface{}) {},
		warn:                func(error, string, ...interface{}) {},
	}
	svc := &service{
		lock:     &sync.RWMutex{},
		scanners: map[string]*scannerService{"acct": sc},
		tip:      func() (uint32, error) { return 5000, nil },
	}

	// Simulate scanner invoking SetReorgHook synchronously before chReports is drained.
	sc.recordPendingReorg(5000, &orphanedTip, 3800)

	// Concurrent WatchNewAddresses while r.IsReorg has NOT been consumed yet.
	svc.WatchNewAddresses("acct", 4000, []domain.AddressInfo{
		{Script: "0014" + "11111111111111111111111111111111111111aa"},
	})
	// Concurrent WatchForAccount while r.IsReorg has NOT been consumed yet.
	svc.WatchForAccount("acct", 4000, []domain.AddressInfo{
		{Script: "0014" + "22222222222222222222222222222222222222bb"},
	})

	if len(capSvc.reqs) != 2 {
		t.Fatalf("expected 2 watched requests, got %d", len(capSvc.reqs))
	}
	for i, r := range capSvc.reqs {
		if r.StartHeight != 3800 {
			t.Fatalf("request %d StartHeight = %d, want rolled-back 3800 (not stale 4988 or birthday 4000)", i, r.StartHeight)
		}
		if r.LastBlockHash != nil {
			t.Fatalf("request %d attached stale LastBlockHash %s after live reorg rollback", i, r.LastBlockHash)
		}
	}
}
