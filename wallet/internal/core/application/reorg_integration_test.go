package application_test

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
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/application"
	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	elements_scanner "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/blockchain-scanner/elements"
	dbbadger "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/badger"
	"github.com/btcsuite/btcd/btcutil/gcs"
	"github.com/btcsuite/btcd/btcutil/gcs/builder"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/stretchr/testify/require"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"
)

type testReorgBlock struct {
	hash   string
	prev   string
	height uint32
	active bool
	txs    []*transaction.Transaction
	filter string
}

type testReorgRPC struct {
	mu             sync.Mutex
	tip            uint32
	activeByHeight map[uint32]*testReorgBlock
	byHash         map[string]*testReorgBlock
	mempool        map[string]*transaction.Transaction
	txIndex        map[string]*testReorgBlock
}

func newTestReorgRPC(tip uint32, txs map[uint32][]*transaction.Transaction) *testReorgRPC {
	n := &testReorgRPC{
		tip:            tip,
		activeByHeight: make(map[uint32]*testReorgBlock),
		byHash:         make(map[string]*testReorgBlock),
		mempool:        make(map[string]*transaction.Transaction),
		txIndex:        make(map[string]*testReorgBlock),
	}
	var prev string
	for h := uint32(0); h <= tip; h++ {
		blk := makeTestReorgBlock(fmt.Sprintf("main-%d", h), prev, h, true, txs[h])
		n.activeByHeight[h] = blk
		n.byHash[blk.hash] = blk
		for _, tx := range blk.txs {
			n.txIndex[tx.TxHash().String()] = blk
		}
		prev = blk.hash
	}
	return n
}

func makeTestReorgBlock(tag, prev string, height uint32, active bool, txs []*transaction.Transaction, prevoutScripts ...[]byte) *testReorgBlock {
	hh := chainhash.DoubleHashH([]byte(tag))
	items := [][]byte{[]byte("filler")}
	for _, tx := range txs {
		for _, out := range tx.Outputs {
			if len(out.Script) > 0 {
				items = append(items, out.Script)
			}
		}
	}
	for _, s := range prevoutScripts {
		if len(s) > 0 {
			items = append(items, s)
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
	return &testReorgBlock{
		hash:   hh.String(),
		prev:   prev,
		height: height,
		active: active,
		txs:    txs,
		filter: hex.EncodeToString(nBytes),
	}
}

func (n *testReorgRPC) mineBlock(tag string, txs []*transaction.Transaction, prevoutScripts ...[]byte) *testReorgBlock {
	n.mu.Lock()
	defer n.mu.Unlock()
	h := n.tip + 1
	prev := n.activeByHeight[n.tip].hash
	blk := makeTestReorgBlock(fmt.Sprintf("%s-%d", tag, h), prev, h, true, txs, prevoutScripts...)
	n.activeByHeight[h] = blk
	n.byHash[blk.hash] = blk
	for _, tx := range txs {
		n.txIndex[tx.TxHash().String()] = blk
		delete(n.mempool, tx.TxHash().String())
	}
	n.tip = h
	return blk
}

// reorgTo orphans blocks > forkHeight and builds a new active branch up to newTip.
// keepInMempool places listed orphaned transactions back into mempool;
// dropFromTxIndex removes unlisted orphaned transactions from txindex (simulating -5),
// otherwise they stay in txindex with confirmations: 0 (simulating -txindex=1).
func (n *testReorgRPC) reorgTo(
	forkHeight, newTip uint32,
	branchTag string,
	newTxs map[uint32][]*transaction.Transaction,
	keepInMempool map[string]*transaction.Transaction,
	dropFromTxIndex bool,
) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for h := forkHeight + 1; h <= n.tip; h++ {
		if old, ok := n.activeByHeight[h]; ok {
			old.active = false
			if dropFromTxIndex {
				for _, tx := range old.txs {
					delete(n.txIndex, tx.TxHash().String())
				}
			}
			delete(n.activeByHeight, h)
		}
	}
	for txid, tx := range keepInMempool {
		n.mempool[txid] = tx
	}
	prev := n.activeByHeight[forkHeight].hash
	for h := forkHeight + 1; h <= newTip; h++ {
		blk := makeTestReorgBlock(fmt.Sprintf("%s-%d", branchTag, h), prev, h, true, newTxs[h])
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

func (n *testReorgRPC) activeHash(h uint32) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.activeByHeight[h].hash
}

func (n *testReorgRPC) handler(w http.ResponseWriter, r *http.Request) {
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

const testAssetHex = "aa00000000000000000000000000000000000000000000000000000000000000"

func explicitReceiveTx(t *testing.T, script []byte, seed byte, value uint64) *transaction.Transaction {
	t.Helper()
	assetBytes, err := hex.DecodeString(testAssetHex)
	require.NoError(t, err)
	asset := append([]byte{0x01}, elementsutil.ReverseBytes(assetBytes)...)
	val, err := elementsutil.ValueToBytes(value)
	require.NoError(t, err)
	tx := transaction.NewTx(2)
	prevHash := make([]byte, 32)
	prevHash[0] = seed
	tx.AddInput(transaction.NewTxInput(prevHash, 0))
	tx.AddOutput(transaction.NewTxOutput(asset, val, script))
	return tx
}

func explicitSpendTx(t *testing.T, prevTxID string, prevVout uint32, changeScript []byte, changeValue uint64) *transaction.Transaction {
	t.Helper()
	prevHash, err := elementsutil.TxIDToBytes(prevTxID)
	require.NoError(t, err)
	assetBytes, err := hex.DecodeString(testAssetHex)
	require.NoError(t, err)
	asset := append([]byte{0x01}, elementsutil.ReverseBytes(assetBytes)...)
	val, err := elementsutil.ValueToBytes(changeValue)
	require.NoError(t, err)
	tx := transaction.NewTx(2)
	tx.AddInput(transaction.NewTxInput(prevHash, prevVout))
	tx.AddOutput(transaction.NewTxOutput(asset, val, changeScript))
	return tx
}

// assertBadgerBalanceMatchesFullScan checks that GetBalanceForAccount (backed by
// _acctBal:v1:) matches a full scan of every unspent UTXO in BadgerDB to the atom.
func assertBadgerBalanceMatchesFullScan(t *testing.T, repo domain.UtxoRepository, account string) map[string]*domain.Balance {
	t.Helper()
	ctx := context.Background()
	all, err := repo.GetAllUtxosForAccount(ctx, account)
	require.NoError(t, err)

	want := make(map[string]domain.Balance)
	for _, u := range all {
		if u.IsSpent() {
			continue
		}
		b := want[u.Asset]
		b.AddUtxo(u)
		want[u.Asset] = b
	}

	got, err := repo.GetBalanceForAccount(ctx, account)
	require.NoError(t, err)
	require.Len(t, got, len(want), "materialized balance assets %v != full-scan %v", got, want)
	for asset, wb := range want {
		gb, ok := got[asset]
		require.True(t, ok, "missing asset %s in materialized balance", asset)
		require.Equal(t, wb, *gb, "materialized balance mismatch for asset %s", asset)
	}
	return got
}

func waitEventually(t *testing.T, timeout time.Duration, check func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timed out waiting: %s", msg)
}

func setupReorgAccount(
	t *testing.T,
	dbDir, ckptFile, rpcURL string,
	createNew bool,
) (repoMgr interface {
	UtxoRepository() domain.UtxoRepository
	TransactionRepository() domain.TransactionRepository
	Close()
}, svc *application.AccountService, sc interface {
	Start()
	Stop()
}, accountName string, script []byte) {
	t.Helper()
	domain.MnemonicStore = newInMemoryMnemonicStore()
	rm, err := dbbadger.NewRepoManager(dbDir, nil)
	require.NoError(t, err)

	ctx := context.Background()
	wRepo := rm.WalletRepository()
	if createNew {
		w, err := domain.NewWallet(
			mnemonic, password, rootPath, regtest.Name, 1, nil,
		)
		require.NoError(t, err)
		require.NoError(t, wRepo.CreateWallet(ctx, w))
	}

	rawScanner, err := elements_scanner.NewElementsScanner(elements_scanner.ServiceArgs{
		RpcAddr:        rpcURL,
		Network:        "regtest",
		CheckpointFile: ckptFile,
	})
	require.NoError(t, err)
	acctSvc := application.NewAccountService(rm, rawScanner)
	rawScanner.Start()

	require.NoError(t, wRepo.UnlockWallet(ctx, password))

	if createNew {
		acctInfo, err := wRepo.CreateAccount(ctx, "maker", 1, false)
		require.NoError(t, err)
		accountName = acctInfo.Namespace
		addrs, err := wRepo.DeriveNextExternalAddressesForAccount(ctx, accountName, 1)
		require.NoError(t, err)
		require.Len(t, addrs, 1)
		script, err = hex.DecodeString(addrs[0].Script)
		require.NoError(t, err)
		// Ensure the newly derived address watch is registered before tests mine
		// subsequent blocks (WalletAccountAddressesDerived is dispatched async).
		rawScanner.WatchForAccount(accountName, 1, addrs)
	} else {
		w, err := wRepo.GetWallet(ctx)
		require.NoError(t, err)
		for ns := range w.Accounts {
			accountName = ns
			addrs, err := w.AllDerivedAddressesForAccount(ns)
			require.NoError(t, err)
			require.NotEmpty(t, addrs)
			script, err = hex.DecodeString(addrs[0].Script)
			require.NoError(t, err)
			break
		}
	}

	return rm, acctSvc, rawScanner, accountName, script
}

func TestLiveReorgRetractsEvictedCoinAndRestoresZeroBalance(t *testing.T) {
	for _, tc := range []struct {
		name            string
		dropFromTxIndex bool
	}{
		{name: "txindex_zero_confirmations", dropFromTxIndex: false},
		{name: "rpc_not_found", dropFromTxIndex: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := newTestReorgRPC(24, nil)
			srv := httptest.NewServer(http.HandlerFunc(node.handler))
			defer srv.Close()

			rm, acctSvc, sc, acctName, script := setupReorgAccount(t, t.TempDir(), filepath.Join(t.TempDir(), "ckpt.json"), srv.URL, true)
			defer func() {
				sc.Stop()
				_ = acctSvc.DrainListeners(context.Background())
				rm.Close()
			}()

			coinTx := explicitReceiveTx(t, script, 1, 50000)
			node.mineBlock("main", []*transaction.Transaction{coinTx})

			// Wait for initial confirmed balance = 50000.
			waitEventually(t, 10*time.Second, func() bool {
				bal, err := rm.UtxoRepository().GetBalanceForAccount(context.Background(), acctName)
				return err == nil && bal[testAssetHex] != nil && bal[testAssetHex].Confirmed == 50000
			}, "initial confirmed coin 50000")
			assertBadgerBalanceMatchesFullScan(t, rm.UtxoRepository(), acctName)

			// Reorg: orphan block 25 (fork at 20), evict coinTx, build new branch to 27.
			node.reorgTo(20, 27, "branch2", nil, nil, tc.dropFromTxIndex)

			// Wait for coin and transaction to be retracted and balance to return to 0.
			waitEventually(t, 15*time.Second, func() bool {
				bal, err := rm.UtxoRepository().GetBalanceForAccount(context.Background(), acctName)
				if err != nil || len(bal) != 0 {
					return false
				}
				_, txErr := rm.TransactionRepository().GetTransaction(context.Background(), coinTx.TxHash().String())
				return txErr != nil
			}, "retracted balance == 0 and tx removed")

			assertBadgerBalanceMatchesFullScan(t, rm.UtxoRepository(), acctName)
			all, err := rm.UtxoRepository().GetAllUtxosForAccount(context.Background(), acctName)
			require.NoError(t, err)
			require.Empty(t, all, "evicted coin must be removed from UtxoRepository")

			_, err = rm.TransactionRepository().GetTransaction(context.Background(), coinTx.TxHash().String())
			require.ErrorContains(t, err, "transaction not found")
		})
	}
}

func TestLiveReorgRestoresEvictedSpendAndRebuildsBalance(t *testing.T) {
	node := newTestReorgRPC(9, nil)
	srv := httptest.NewServer(http.HandlerFunc(node.handler))
	defer srv.Close()

	rm, acctSvc, sc, acctName, script := setupReorgAccount(t, t.TempDir(), filepath.Join(t.TempDir(), "ckpt.json"), srv.URL, true)
	defer func() {
		sc.Stop()
		_ = acctSvc.DrainListeners(context.Background())
		rm.Close()
	}()

	receiveTx := explicitReceiveTx(t, script, 10, 100000)
	node.mineBlock("main", []*transaction.Transaction{receiveTx}) // block 10
	for h := 11; h <= 24; h++ {
		node.mineBlock("main", nil)
	}
	spendTx := explicitSpendTx(t, receiveTx.TxHash().String(), 0, script, 40000)
	node.mineBlock("main", []*transaction.Transaction{spendTx}) // block 25

	// Wait until receiveTx is spent and change coin (40000) is confirmed.
	waitEventually(t, 15*time.Second, func() bool {
		bal, err := rm.UtxoRepository().GetBalanceForAccount(context.Background(), acctName)
		return err == nil && bal[testAssetHex] != nil && bal[testAssetHex].Confirmed == 40000
	}, "initial post-spend confirmed balance 40000")
	assertBadgerBalanceMatchesFullScan(t, rm.UtxoRepository(), acctName)

	// Reorg: orphan block 25 (fork at 20), evict spendTx, build new branch to 27.
	node.reorgTo(20, 27, "branch-spend-reorg", nil, nil, false)

	// Original coin (100000) must be restored as confirmed & spendable, and change (40000) removed.
	waitEventually(t, 15*time.Second, func() bool {
		bal, err := rm.UtxoRepository().GetBalanceForAccount(context.Background(), acctName)
		return err == nil && bal[testAssetHex] != nil && bal[testAssetHex].Confirmed == 100000
	}, "restored confirmed balance 100000")

	assertBadgerBalanceMatchesFullScan(t, rm.UtxoRepository(), acctName)
	spendable, err := rm.UtxoRepository().GetSpendableUtxosForAccount(context.Background(), acctName, nil)
	require.NoError(t, err)
	require.Len(t, spendable, 1)
	require.Equal(t, receiveTx.TxHash().String(), spendable[0].TxID)
	require.True(t, spendable[0].IsConfirmed())
	require.False(t, spendable[0].IsSpent())
}

func TestLiveReorgKeepsMempoolCoinUnconfirmedThenReconfirms(t *testing.T) {
	node := newTestReorgRPC(24, nil)
	srv := httptest.NewServer(http.HandlerFunc(node.handler))
	defer srv.Close()

	rm, acctSvc, sc, acctName, script := setupReorgAccount(t, t.TempDir(), filepath.Join(t.TempDir(), "ckpt.json"), srv.URL, true)
	defer func() {
		sc.Stop()
		_ = acctSvc.DrainListeners(context.Background())
		rm.Close()
	}()

	coinTx := explicitReceiveTx(t, script, 20, 75000)
	node.mineBlock("main", []*transaction.Transaction{coinTx}) // block 25

	waitEventually(t, 10*time.Second, func() bool {
		bal, err := rm.UtxoRepository().GetBalanceForAccount(context.Background(), acctName)
		return err == nil && bal[testAssetHex] != nil && bal[testAssetHex].Confirmed == 75000
	}, "initial confirmed 75000")

	// Reorg: orphan block 25 (fork at 20), KEEP coinTx in mempool, mine empty blocks to 26.
	node.reorgTo(20, 26, "mempool-reorg", nil, map[string]*transaction.Transaction{
		coinTx.TxHash().String(): coinTx,
	}, false)

	// Coin and tx must stay alive as unconfirmed (not deleted).
	waitEventually(t, 15*time.Second, func() bool {
		bal, err := rm.UtxoRepository().GetBalanceForAccount(context.Background(), acctName)
		if err != nil || bal[testAssetHex] == nil ||
			bal[testAssetHex].Confirmed != 0 || bal[testAssetHex].Unconfirmed != 75000 {
			return false
		}
		tx, err := rm.TransactionRepository().GetTransaction(context.Background(), coinTx.TxHash().String())
		return err == nil && !tx.IsConfirmed()
	}, "unconfirmed balance 75000 and unconfirmed tx after reorg")
	assertBadgerBalanceMatchesFullScan(t, rm.UtxoRepository(), acctName)

	storedTx, err := rm.TransactionRepository().GetTransaction(context.Background(), coinTx.TxHash().String())
	require.NoError(t, err)
	require.False(t, storedTx.IsConfirmed())

	// Now mine coinTx into new block 27 -> must re-confirm cleanly with new block hash.
	newBlk := node.mineBlock("mempool-reorg", []*transaction.Transaction{coinTx})

	waitEventually(t, 15*time.Second, func() bool {
		bal, err := rm.UtxoRepository().GetBalanceForAccount(context.Background(), acctName)
		if err != nil || bal[testAssetHex] == nil ||
			bal[testAssetHex].Confirmed != 75000 || bal[testAssetHex].Unconfirmed != 0 {
			return false
		}
		tx, err := rm.TransactionRepository().GetTransaction(context.Background(), coinTx.TxHash().String())
		return err == nil && tx.BlockHeight == 27 && tx.BlockHash == newBlk.hash
	}, "re-confirmed balance 75000 and tx at height 27")
	assertBadgerBalanceMatchesFullScan(t, rm.UtxoRepository(), acctName)

	gotCoins, err := rm.UtxoRepository().GetUtxosByKey(context.Background(), []domain.UtxoKey{{
		TxID: coinTx.TxHash().String(), VOut: 0,
	}})
	require.NoError(t, err)
	require.Len(t, gotCoins, 1)
	require.Equal(t, uint64(27), gotCoins[0].ConfirmedStatus.BlockHeight)
	require.Equal(t, newBlk.hash, gotCoins[0].ConfirmedStatus.BlockHash)

	storedTx, err = rm.TransactionRepository().GetTransaction(context.Background(), coinTx.TxHash().String())
	require.NoError(t, err)
	require.Equal(t, uint64(27), storedTx.BlockHeight)
	require.Equal(t, newBlk.hash, storedTx.BlockHash)
}

// End-to-end offline reorg: scan up to height 50 with a coin at height 30, stop
// cleanly, reorg 30 blocks deep (fork at height 20) while stopped — evicting the
// height-30 coin and placing a new deposit at height 25 on the new branch — then
// restart on the same BadgerDB and checkpoints.json. Assert the orphaned coin is
// retracted, the new deposit at height 25 is persisted, _acctBal:v1: matches a
// full scan, and checkpoints.json is updated to the new branch hash.
func TestOfflineReorgRetractsOrphanedCoinAndSeesNewBranchDeposit(t *testing.T) {
	node := newTestReorgRPC(29, nil)
	srv := httptest.NewServer(http.HandlerFunc(node.handler))
	defer srv.Close()

	dbDir := t.TempDir()
	ckptFile := filepath.Join(t.TempDir(), "checkpoints.json")

	// Run 1: create wallet/account, persist coin at height 30, and scan to tip 50.
	rm1, acctSvc1, sc1, acctName, script := setupReorgAccount(t, dbDir, ckptFile, srv.URL, true)

	orphanedTx := explicitReceiveTx(t, script, 30, 50000)
	node.mineBlock("main", []*transaction.Transaction{orphanedTx}) // block 30
	for h := 31; h <= 50; h++ {
		node.mineBlock("main", nil)
	}

	waitEventually(t, 15*time.Second, func() bool {
		bal, err := rm1.UtxoRepository().GetBalanceForAccount(context.Background(), acctName)
		if err != nil || bal[testAssetHex] == nil || bal[testAssetHex].Confirmed != 50000 {
			return false
		}
		if saver, ok := sc1.(interface{ SaveCheckpoints() }); ok {
			saver.SaveCheckpoints()
		}
		raw, err := os.ReadFile(ckptFile)
		if err != nil {
			return false
		}
		var saved map[string]struct {
			Height uint32 `json:"height"`
			Hash   string `json:"hash"`
		}
		return json.Unmarshal(raw, &saved) == nil && saved[acctName].Height == 51 && saved[acctName].Hash == node.activeHash(50)
	}, "run 1 caught up to 50 and saved checkpoint")
	assertBadgerBalanceMatchesFullScan(t, rm1.UtxoRepository(), acctName)

	sc1.Stop()
	require.NoError(t, acctSvc1.DrainListeners(context.Background()))
	if saver, ok := sc1.(interface{ SaveCheckpoints() }); ok {
		saver.SaveCheckpoints()
	}
	rm1.Close()

	// Offline reorg 30 blocks deep: fork at 20, evict orphanedTx (height 30),
	// place newDeposit (80000) at height 25 on new branch, mine to height 55.
	newDeposit := explicitReceiveTx(t, script, 31, 80000)
	node.reorgTo(20, 55, "offline-reorg", map[uint32][]*transaction.Transaction{
		25: {newDeposit},
	}, nil, false)

	// Run 2: restart against same BadgerDB and checkpoints.json (real WalletUnlocked flow).
	rm2, acctSvc2, sc2, acctName2, _ := setupReorgAccount(t, dbDir, ckptFile, srv.URL, false)
	require.Equal(t, acctName, acctName2)
	defer func() {
		sc2.Stop()
		_ = acctSvc2.DrainListeners(context.Background())
		rm2.Close()
	}()

	waitEventually(t, 15*time.Second, func() bool {
		bal, err := rm2.UtxoRepository().GetBalanceForAccount(context.Background(), acctName)
		return err == nil && bal[testAssetHex] != nil && bal[testAssetHex].Confirmed == 80000
	}, "run 2 retracted orphaned 50000 and confirmed new 80000")

	assertBadgerBalanceMatchesFullScan(t, rm2.UtxoRepository(), acctName)

	all, err := rm2.UtxoRepository().GetAllUtxosForAccount(context.Background(), acctName)
	require.NoError(t, err)
	require.Len(t, all, 1)
	require.Equal(t, newDeposit.TxHash().String(), all[0].TxID)
	require.Equal(t, uint64(25), all[0].ConfirmedStatus.BlockHeight)

	// Verify checkpoint updates to new branch hash at tip 55.
	waitEventually(t, 10*time.Second, func() bool {
		if saver, ok := sc2.(interface{ SaveCheckpoints() }); ok {
			saver.SaveCheckpoints()
		}
		raw, err := os.ReadFile(ckptFile)
		if err != nil {
			return false
		}
		var saved map[string]struct {
			Height uint32 `json:"height"`
			Hash   string `json:"hash"`
		}
		return json.Unmarshal(raw, &saved) == nil && saved[acctName].Height == 56 && saved[acctName].Hash == node.activeHash(55)
	}, "run 2 checkpoint updated to new branch hash")
}

// Regression test for restored spend watches: after a reorg restores a coin
// whose prior spend was evicted, a replacement transaction spending that coin
// completely to an external script (with NO wallet-owned output) must still be
// detected so the coin is marked spent and balance returns to 0.
func TestLiveReorgRestoredCoinDetectsExternalOnlyReplacementSpend(t *testing.T) {
	node := newTestReorgRPC(9, nil)
	srv := httptest.NewServer(http.HandlerFunc(node.handler))
	defer srv.Close()

	rm, acctSvc, sc, acctName, script := setupReorgAccount(t, t.TempDir(), filepath.Join(t.TempDir(), "ckpt.json"), srv.URL, true)
	defer func() {
		sc.Stop()
		_ = acctSvc.DrainListeners(context.Background())
		rm.Close()
	}()

	receiveTx := explicitReceiveTx(t, script, 41, 90000)
	node.mineBlock("main", []*transaction.Transaction{receiveTx}) // block 10
	for h := 11; h <= 24; h++ {
		node.mineBlock("main", nil)
	}
	spendTx := explicitSpendTx(t, receiveTx.TxHash().String(), 0, script, 30000)
	node.mineBlock("main", []*transaction.Transaction{spendTx}) // block 25

	waitEventually(t, 15*time.Second, func() bool {
		bal, err := rm.UtxoRepository().GetBalanceForAccount(context.Background(), acctName)
		return err == nil && bal[testAssetHex] != nil && bal[testAssetHex].Confirmed == 30000
	}, "initial post-spend balance 30000")

	// Orphan block 25 (fork at 20), restoring receiveTx (90000) and reinstalling its spend watch.
	node.reorgTo(20, 26, "external-spend-reorg", nil, nil, false)
	waitEventually(t, 15*time.Second, func() bool {
		bal, err := rm.UtxoRepository().GetBalanceForAccount(context.Background(), acctName)
		return err == nil && bal[testAssetHex] != nil && bal[testAssetHex].Confirmed == 90000
	}, "restored coin 90000")

	// Now mine a replacement spend paying 100% to an EXTERNAL script (no wallet change output).
	// BIP158 basic block filters include spent prevout scripts, so pass `script` as prevout script.
	externalScript, err := hex.DecodeString("0014" + "99999999999999999999999999999999999999ff")
	require.NoError(t, err)
	externalSpend := explicitSpendTx(t, receiveTx.TxHash().String(), 0, externalScript, 89000)
	node.mineBlock("external-spend-reorg", []*transaction.Transaction{externalSpend}, script) // block 27

	waitEventually(t, 15*time.Second, func() bool {
		bal, err := rm.UtxoRepository().GetBalanceForAccount(context.Background(), acctName)
		return err == nil && len(bal) == 0
	}, "external-only replacement spend detected and balance == 0")
	assertBadgerBalanceMatchesFullScan(t, rm.UtxoRepository(), acctName)
}

// Regression test for crash-beyond-checkpoint: checkpoint on disk is at height
// 20 (still on the active chain), wallet persisted a coin at height 30 before
// crashing without updating checkpoints.json, then a reorg at height 25 evicted
// the height-30 coin. On restart, startup orphan reconciliation must detect
// that the persisted block 30 hash is off-chain and retract the coin.
func TestOfflineCrashBeyondPeriodicCheckpointRetractsOrphanedCoin(t *testing.T) {
	node := newTestReorgRPC(19, nil)
	srv := httptest.NewServer(http.HandlerFunc(node.handler))
	defer srv.Close()

	dbDir := t.TempDir()
	ckptFile := filepath.Join(t.TempDir(), "checkpoints.json")

	// Run 1: scan up to height 20 and save a stale checkpoint {height: 21, hash: H20}.
	rm1, acctSvc1, sc1, acctName, script := setupReorgAccount(t, dbDir, ckptFile, srv.URL, true)
	node.mineBlock("main", nil) // block 20
	waitEventually(t, 10*time.Second, func() bool {
		if saver, ok := sc1.(interface{ SaveCheckpoints() }); ok {
			saver.SaveCheckpoints()
		}
		raw, err := os.ReadFile(ckptFile)
		if err != nil {
			return false
		}
		var saved map[string]struct {
			Height uint32 `json:"height"`
			Hash   string `json:"hash"`
		}
		return json.Unmarshal(raw, &saved) == nil && saved[acctName].Height == 21 && saved[acctName].Hash == node.activeHash(20)
	}, "checkpoint saved at height 20")
	staleCkpt, err := os.ReadFile(ckptFile)
	require.NoError(t, err)

	// Now mine blocks 21..30 with a coin at block 30 and persist it to BadgerDB.
	for h := 21; h <= 29; h++ {
		node.mineBlock("main", nil)
	}
	crashCoin := explicitReceiveTx(t, script, 55, 60000)
	node.mineBlock("main", []*transaction.Transaction{crashCoin}) // block 30
	waitEventually(t, 10*time.Second, func() bool {
		bal, err := rm1.UtxoRepository().GetBalanceForAccount(context.Background(), acctName)
		return err == nil && bal[testAssetHex] != nil && bal[testAssetHex].Confirmed == 60000
	}, "block 30 coin persisted")

	// Simulate crash before next periodic checkpoint save: stop and restore the stale height-20 checkpoint file.
	sc1.Stop()
	require.NoError(t, acctSvc1.DrainListeners(context.Background()))
	rm1.Close()
	require.NoError(t, os.WriteFile(ckptFile, staleCkpt, 0o600))

	// Reorg at height 25 (ABOVE the saved height-20 checkpoint!), evicting crashCoin at height 30.
	node.reorgTo(25, 32, "post-crash-branch", nil, nil, false)

	// Run 2: H20 is STILL on the active chain, yet startup reconciliation must retract crashCoin!
	rm2, acctSvc2, sc2, _, _ := setupReorgAccount(t, dbDir, ckptFile, srv.URL, false)
	defer func() {
		sc2.Stop()
		_ = acctSvc2.DrainListeners(context.Background())
		rm2.Close()
	}()

	waitEventually(t, 15*time.Second, func() bool {
		bal, err := rm2.UtxoRepository().GetBalanceForAccount(context.Background(), acctName)
		if err != nil || len(bal) != 0 {
			return false
		}
		_, txErr := rm2.TransactionRepository().GetTransaction(context.Background(), crashCoin.TxHash().String())
		return txErr != nil
	}, "orphaned post-checkpoint coin retracted on startup")
	assertBadgerBalanceMatchesFullScan(t, rm2.UtxoRepository(), acctName)
}

// End-to-end #170 regression test: a 1,200-block live reorg (fork at height 50,
// old tip at 1250) with an orphaned coin at height 150 (1,100 blocks back) and a
// new-branch payment at height 150 (1,100 blocks back). The scanner must walk past
// 1,000 blocks to fork height 50, retract the orphaned coin/tx at 150 from BadgerDB,
// and scan/credit the new-branch payment at height 150.
func TestLiveDeepReorg1200BlocksRetractsOrphanedAndCreditsNewBranchPayment(t *testing.T) {
	node := newTestReorgRPC(49, nil)
	srv := httptest.NewServer(http.HandlerFunc(node.handler))
	defer srv.Close()

	rm, acctSvc, sc, acctName, script := setupReorgAccount(t, t.TempDir(), filepath.Join(t.TempDir(), "ckpt.json"), srv.URL, true)
	defer func() {
		sc.Stop()
		_ = acctSvc.DrainListeners(context.Background())
		rm.Close()
	}()

	// Mine block 50 (the future fork point), then blocks 51..149, then orphaned coin at 150,
	// then blocks 151..1250 (so height 150 is 1,100 blocks below tip 1250).
	orphanedTx := explicitReceiveTx(t, script, 71, 44444)
	node.mu.Lock()
	prev := node.activeByHeight[node.tip].hash
	for h := uint32(50); h <= 1250; h++ {
		var txs []*transaction.Transaction
		if h == 150 {
			txs = []*transaction.Transaction{orphanedTx}
		}
		blk := makeTestReorgBlock(fmt.Sprintf("orig-%d", h), prev, h, true, txs)
		node.activeByHeight[h] = blk
		node.byHash[blk.hash] = blk
		for _, tx := range txs {
			node.txIndex[tx.TxHash().String()] = blk
		}
		prev = blk.hash
	}
	node.tip = 1250
	node.mu.Unlock()

	// Wait until scanner has scanned all the way to tip 1250 and persisted orphanedTx.
	waitEventually(t, 20*time.Second, func() bool {
		bal, err := rm.UtxoRepository().GetBalanceForAccount(context.Background(), acctName)
		if err != nil || bal[testAssetHex] == nil || bal[testAssetHex].Confirmed != 44444 {
			return false
		}
		rh, err := sc.(interface {
			RecoveryHeight(context.Context, []string) (uint64, error)
		}).RecoveryHeight(context.Background(), []string{acctName})
		return err == nil && rh >= 1250
	}, "initial scan to tip 1250 with orphaned coin 44444")
	assertBadgerBalanceMatchesFullScan(t, rm.UtxoRepository(), acctName)

	// Trigger a 1,200-block deep reorg (fork at height 50, new tip at 1255) with a new
	// payment at height 150 (1,100 blocks below old tip 1250) on the replacement branch.
	newBranchTx := explicitReceiveTx(t, script, 72, 77777)
	node.reorgTo(50, 1255, "deep-reorg-branch", map[uint32][]*transaction.Transaction{
		150: {newBranchTx},
	}, nil, true)

	// Wait for orphaned coin (44444) to be retracted and new-branch coin (77777) to be credited.
	waitEventually(t, 30*time.Second, func() bool {
		bal, err := rm.UtxoRepository().GetBalanceForAccount(context.Background(), acctName)
		if err != nil || bal[testAssetHex] == nil || bal[testAssetHex].Confirmed != 77777 {
			return false
		}
		_, oldErr := rm.TransactionRepository().GetTransaction(context.Background(), orphanedTx.TxHash().String())
		_, newErr := rm.TransactionRepository().GetTransaction(context.Background(), newBranchTx.TxHash().String())
		return oldErr != nil && newErr == nil
	}, "deep 1,200-block reorg retracted 44444 and credited 77777 at depth 1,100")

	assertBadgerBalanceMatchesFullScan(t, rm.UtxoRepository(), acctName)
	all, err := rm.UtxoRepository().GetAllUtxosForAccount(context.Background(), acctName)
	require.NoError(t, err)
	require.Len(t, all, 1)
	require.Equal(t, newBranchTx.TxHash().String(), all[0].TxID)
	require.Equal(t, uint64(150), all[0].ConfirmedStatus.BlockHeight)
}
