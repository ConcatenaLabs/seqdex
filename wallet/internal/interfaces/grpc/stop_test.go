package grpc_interface

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	pb "github.com/aejkcs50/seqdex/wallet/api-spec/protobuf/gen/go/ocean/v1"
	appconfig "github.com/aejkcs50/seqdex/wallet/internal/app-config"
	"github.com/aejkcs50/seqdex/wallet/internal/core/application"
	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	elements_scanner "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/blockchain-scanner/elements"
	mnemonicstore "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/mnemonic-store/in-memory"
	dbbadger "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/badger"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/inmemory"
	grpc_handler "github.com/aejkcs50/seqdex/wallet/internal/interfaces/grpc/handler"
	"github.com/aejkcs50/seqdex/wallet/pkg/seqnet"
	"github.com/btcsuite/btcd/btcutil/gcs"
	"github.com/btcsuite/btcd/btcutil/gcs/builder"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	log "github.com/sirupsen/logrus"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// A stop ends every notification stream at once, so the server stops at once rather than wait
// for streams its clients keep open for good: seqdexd and every maker hold some, and a stop that
// ended only one of them waited for the rest until systemd killed the process, so the wallet's
// own stop (its scan heights saved, its store closed) never ran.
func TestAStopEndsEveryNotificationStream(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	notifications := application.NewNotificationService(inmemory.NewRepoManager(), nil)
	chClose := make(chan struct{})
	srv := grpc.NewServer()
	pb.RegisterNotificationServiceServer(srv, grpc_handler.NewNotificationHandler(notifications, chClose))
	go srv.Serve(lis)
	s := &service{grpcServer: srv, chCloseStreamConnections: chClose, closeStreams: &sync.Once{},
		log: func(string, ...interface{}) {}, warn: func(error, string, ...interface{}) {}}

	conn, err := grpc.Dial(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := pb.NewNotificationServiceClient(conn)
	ended := make(chan error, 4)
	for i := 0; i < 2; i++ {
		txs, err := client.TransactionNotifications(context.Background(), &pb.TransactionNotificationsRequest{})
		if err != nil {
			t.Fatal(err)
		}
		utxos, err := client.UtxosNotifications(context.Background(), &pb.UtxosNotificationsRequest{})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _, err := txs.Recv(); ended <- err }()
		go func() { _, err := utxos.Recv(); ended <- err }()
	}
	time.Sleep(300 * time.Millisecond) // the four streams are open on the server

	start := time.Now()
	s.stop(true)
	took := time.Since(start)
	if took > 2*time.Second {
		t.Fatalf("the stop took %s with four notification streams open", took)
	}
	for i := 0; i < 4; i++ {
		select {
		case err := <-ended:
			if err == nil {
				t.Fatalf("stream %d ended with no error", i)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("only %d of 4 streams ended", i)
		}
	}
	t.Logf("the stop took %s with four notification streams open", took)
	s.stop(true) // a second stop is harmless
}

type logCaptureHook struct {
	mu      sync.Mutex
	entries []string
}

func (h *logCaptureHook) Levels() []log.Level {
	return []log.Level{log.WarnLevel, log.ErrorLevel}
}

func (h *logCaptureHook) Fire(e *log.Entry) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	line := e.Message
	if errVal, ok := e.Data[log.ErrorKey]; ok {
		line = fmt.Sprintf("%s error=%v", line, errVal)
	}
	h.entries = append(h.entries, line)
	return nil
}

func (h *logCaptureHook) hasSubstring(sub string) (string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, e := range h.entries {
		if strings.Contains(e, sub) {
			return e, true
		}
	}
	return "", false
}

type stopTestNode struct {
	mu      sync.Mutex
	tip     uint32
	hashes  map[uint32]string
	heights map[string]uint32
	txs     map[uint32][]*transaction.Transaction
	filters map[uint32]string
}

func newStopTestNode(tip uint32) *stopTestNode {
	n := &stopTestNode{
		hashes:  make(map[uint32]string),
		heights: make(map[string]uint32),
		txs:     make(map[uint32][]*transaction.Transaction),
		filters: make(map[uint32]string),
	}
	n.extendTo(tip, nil)
	return n
}

func (n *stopTestNode) extendTo(tip uint32, newTxs map[uint32][]*transaction.Transaction) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for h, list := range newTxs {
		n.txs[h] = append(n.txs[h], list...)
	}
	for h := uint32(0); h <= tip; h++ {
		if _, ok := n.hashes[h]; !ok {
			hh := chainhash.DoubleHashH([]byte(fmt.Sprintf("stop-blk-%d", h)))
			n.hashes[h] = hh.String()
			n.heights[hh.String()] = h
		}
		hh, _ := chainhash.NewHashFromStr(n.hashes[h])
		items := [][]byte{[]byte("filler")}
		for _, tx := range n.txs[h] {
			for _, out := range tx.Outputs {
				if len(out.Script) > 0 {
					items = append(items, out.Script)
				}
			}
		}
		f, err := gcs.BuildGCSFilter(builder.DefaultP, builder.DefaultM, builder.DeriveKey(hh), items)
		if err != nil {
			panic(err)
		}
		nb, err := f.NBytes()
		if err != nil {
			panic(err)
		}
		n.filters[h] = hex.EncodeToString(nb)
	}
	if tip > n.tip {
		n.tip = tip
	}
}

func (n *stopTestNode) handler(w http.ResponseWriter, r *http.Request) {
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

func makeExplicitTx(t *testing.T, script []byte, seed byte, amount uint64) *transaction.Transaction {
	t.Helper()
	asset := make([]byte, 33)
	asset[0] = 0x01
	asset[32] = 0xbb
	val, err := elementsutil.ValueToBytes(amount)
	if err != nil {
		t.Fatal(err)
	}
	tx := transaction.NewTx(2)
	prev := make([]byte, 32)
	prev[0] = seed
	tx.AddInput(transaction.NewTxInput(prev, 0))
	tx.AddOutput(transaction.NewTxOutput(asset, val, script))
	return tx
}

type fastTestCypher struct{}

func (fastTestCypher) Encrypt(mnemonic, _ []byte) ([]byte, error) {
	out := make([]byte, len(mnemonic))
	copy(out, mnemonic)
	return out, nil
}

func (fastTestCypher) Decrypt(encrypted, _ []byte) ([]byte, error) {
	out := make([]byte, len(encrypted))
	copy(out, encrypted)
	return out, nil
}

// End-to-end regression test for #174: starts the real gRPC service with a
// real BadgerDB on disk, real elements scanner, and real AccountService; mines
// a burst of coin transactions while catching up, then calls Stop() cleanly.
// Verifies zero "DB Closed" warnings, every reported coin durably stored on
// disk (verified by reopening BadgerDB), and saved checkpoint height never
// advancing past any unstored coin.
func TestCleanStopDrainsListenersBeforeClosingDBAndPreservesCheckpoints(t *testing.T) {
	prevCypher := domain.MnemonicCypher
	prevStore := domain.MnemonicStore
	domain.MnemonicCypher = fastTestCypher{}
	domain.MnemonicStore = mnemonicstore.NewInMemoryMnemonicStore()
	defer func() {
		domain.MnemonicCypher = prevCypher
		domain.MnemonicStore = prevStore
	}()

	node := newStopTestNode(2)
	httpSrv := httptest.NewServer(http.HandlerFunc(node.handler))
	defer httpSrv.Close()

	dir := t.TempDir()
	dbDir := filepath.Join(dir, "db")
	ckptFile := filepath.Join(dir, "checkpoints.json")

	netCfg := seqnet.SequentiaRegtest
	netCfg.AssetID = "00000000000000000000000000000000000000000000000000000000000000bb"
	appCfg := &appconfig.AppConfig{
		RootPath:              "m/84'/1'",
		Network:               &netCfg,
		UtxoExpiryDuration:    time.Minute,
		DustAmount:            450,
		RepoManagerType:       "badger",
		RepoManagerConfig:     dbDir,
		BlockchainScannerType: "elements",
		BlockchainScannerConfig: elements_scanner.ServiceArgs{
			RpcAddr:        httpSrv.URL,
			Network:        "regtest",
			CheckpointFile: ckptFile,
		},
	}
	// Pick a free port within ServiceConfig's valid [1024, 49151] range.
	var port int
	for p := 28100; p < 28500; p++ {
		lis, lerr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if lerr == nil {
			port = p
			_ = lis.Close()
			break
		}
	}
	if port == 0 {
		t.Fatal("could not find free test port in [28100, 28500)")
	}
	svc, err := NewService(ServiceConfig{Host: "127.0.0.1", Port: port, NoTLS: true}, appCfg)
	if err != nil {
		t.Fatal(err)
	}

	hook := &logCaptureHook{}
	log.AddHook(hook)

	if err := svc.Start(); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	ws := appCfg.WalletService()
	as := appCfg.AccountService()
	seed, err := ws.GenSeed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.CreateWallet(ctx, seed, "pass"); err != nil {
		t.Fatal(err)
	}
	if err := ws.Unlock(ctx, "pass"); err != nil {
		t.Fatal(err)
	}
	acct, err := as.CreateAccountBIP44(ctx, "maker", false)
	if err != nil {
		t.Fatal(err)
	}
	addrs, err := as.DeriveAddressesForAccount(ctx, acct.Namespace, 1)
	if err != nil {
		t.Fatal(err)
	}
	scriptBytes, err := hex.DecodeString(addrs[0].Script)
	if err != nil {
		t.Fatal(err)
	}

	// Wait for the async WalletAccountAddressesDerived event to register the
	// watch at tip=2 before extending the chain, so WatchNewAddresses starts at 2.
	waitWatch := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitWatch) {
		if h, _ := appCfg.TransactionService().RecoveryHeight(ctx); h >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Publish 8 coin-paying blocks (heights 5..12) plus trailing empty blocks up
	// to tip 60, so the scanner bursts multiple reports while racing past the
	// 12-block resume margin.
	newTxs := make(map[uint32][]*transaction.Transaction)
	expectedTxIDs := make(map[string]uint32)
	for i := uint32(0); i < 8; i++ {
		h := 5 + i
		tx := makeExplicitTx(t, scriptBytes, byte(i+1), 10000+uint64(i))
		newTxs[h] = []*transaction.Transaction{tx}
		expectedTxIDs[tx.TxHash().String()] = h
	}
	node.extendTo(60, newTxs)

	// Wait until transactions start arriving and scanner is actively catching up,
	// then trigger clean Stop().
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		txs, _ := appCfg.RepoManager().TransactionRepository().ListTransactions(ctx)
		if len(txs) >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	svc.Stop()
	svc.Stop() // second Stop must be idempotent and harmless

	if line, found := hook.hasSubstring("DB Closed"); found {
		t.Fatalf("clean stop logged DB Closed error: %s", line)
	}

	// Read saved checkpoint from disk.
	rawCkpt, err := os.ReadFile(ckptFile)
	if err != nil {
		t.Fatalf("reading checkpoint file: %v", err)
	}
	saved := map[string]uint32{}
	if err := json.Unmarshal(rawCkpt, &saved); err != nil {
		t.Fatalf("unmarshaling checkpoints: %v", err)
	}
	savedHeight := saved[acct.Namespace]

	// Reopen BadgerDB from disk to verify durability after RepoManager().Close().
	reopened, err := dbbadger.NewRepoManager(dbDir, nil)
	if err != nil {
		t.Fatalf("reopening badger db: %v", err)
	}
	defer reopened.Close()

	utxos, err := reopened.UtxoRepository().GetAllUtxosForAccount(ctx, acct.Namespace)
	if err != nil {
		t.Fatalf("reading persisted utxos: %v", err)
	}
	storedTxIDs := make(map[string]bool, len(utxos))
	for _, u := range utxos {
		storedTxIDs[u.TxID] = true
	}

	// Fundamental invariant: for every coin block strictly below savedHeight,
	// that coin MUST already be durably persisted in BadgerDB.
	for txid, h := range expectedTxIDs {
		if h < savedHeight && !storedTxIDs[txid] {
			t.Fatalf("saved checkpoint %d is past unstored coin at block %d (tx %s); stored=%d/%d",
				savedHeight, h, txid, len(storedTxIDs), len(expectedTxIDs))
		}
	}
	if len(storedTxIDs) == 0 {
		t.Fatalf("expected at least some coins persisted during clean stop, got 0 (savedHeight=%d)", savedHeight)
	}
}
