package application

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	cypher_aes128 "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/mnemonic-cypher/aes128"
	mnemonicstore "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/mnemonic-store/in-memory"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/inmemory"
	"github.com/aejkcs50/seqdex/wallet/pkg/seqnet"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"
)

type ancestorScannerStub struct {
	ports.BlockchainScanner
	ancestors map[string]int
}

func (s *ancestorScannerStub) GetLatestBlock() ([]byte, uint32, error) {
	return make([]byte, 32), 100, nil
}
func (s *ancestorScannerStub) WatchForAccount(string, uint32, []domain.AddressInfo) {}
func (s *ancestorScannerStub) WatchForUtxos(string, []domain.UtxoInfo)              {}
func (s *ancestorScannerStub) GetUtxoChannel(string) chan []*domain.Utxo {
	return make(chan []*domain.Utxo)
}
func (s *ancestorScannerStub) GetTxChannel(string) chan *domain.Transaction {
	return make(chan *domain.Transaction)
}
func (s *ancestorScannerStub) UnconfirmedAncestorCount(txid string) (int, bool) {
	n, ok := s.ancestors[txid]
	return n, ok
}

func chainTxHex(t *testing.T, prevTxID string, seq uint32) (string, string) {
	t.Helper()
	tx := transaction.NewTx(2)
	tx.Locktime = seq
	prevHash := make([]byte, 32)
	if prevTxID != "" {
		b, err := elementsutil.TxIDToBytes(prevTxID)
		if err != nil {
			t.Fatal(err)
		}
		prevHash = b
	}
	tx.AddInput(transaction.NewTxInput(prevHash, 0))
	asset := append([]byte{0x01}, make([]byte, 32)...)
	value := append([]byte{0x01}, make([]byte, 8)...)
	tx.AddOutput(transaction.NewTxOutput(asset, value, []byte{0x51}))
	h, err := tx.ToHex()
	if err != nil {
		t.Fatal(err)
	}
	return tx.TxHash().String(), h
}

// useAES128Cypher installs the real mnemonic cypher for the duration of the test
// and puts the previous one back afterwards: its key derivation is slow and
// takes 1 GiB per call, which the other tests of the package must not pay.
func useAES128Cypher(t *testing.T) {
	t.Helper()
	prev := domain.MnemonicCypher
	t.Cleanup(func() { domain.MnemonicCypher = prev })
	domain.MnemonicCypher = cypher_aes128.NewAES128Cypher()
}

// unlockAndWait unlocks the wallet and returns once the unlock event has been
// handed to its handlers. Services created afterwards do not receive it, so none
// of their handlers is left reading domain.MnemonicStore in the background when
// the next test replaces it.
func unlockAndWait(t *testing.T, repoMgr ports.RepoManager, ws *WalletService, password string) {
	t.Helper()
	dispatched := make(chan struct{})
	repoMgr.RegisterHandlerForWalletEvent(
		domain.WalletUnlocked, func(domain.WalletEvent) { close(dispatched) },
	)
	if err := ws.Unlock(context.Background(), password); err != nil {
		t.Fatal(err)
	}
	select {
	case <-dispatched:
	case <-time.After(10 * time.Second):
		t.Fatal("no unlock event")
	}
}

func TestSelectUtxosCapsUnconfirmedChainDepth(t *testing.T) {
	useAES128Cypher(t)
	domain.MnemonicStore = mnemonicstore.NewInMemoryMnemonicStore()
	repoMgr := inmemory.NewRepoManager()
	scannerStub := &ancestorScannerStub{ancestors: map[string]int{}}

	ctx := context.Background()
	ws := NewWalletService(repoMgr, scannerStub, "m/84'/1'", &seqnet.SequentiaRegtest, BuildInfo{})
	mnemonic, err := ws.GenSeed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.CreateWallet(ctx, mnemonic, "pass"); err != nil {
		t.Fatal(err)
	}
	unlockAndWait(t, repoMgr, ws, "pass")
	acctSvc := NewAccountService(repoMgr, scannerStub)
	acctInfo, err := acctSvc.CreateAccountBIP44(ctx, "maker", false)
	if err != nil {
		t.Fatal(err)
	}
	txSvc := NewTransactionService(repoMgr, scannerStub, &seqnet.SequentiaRegtest, time.Minute, 450)
	asset := seqnet.SequentiaRegtest.AssetID

	// Build a local chain of 20 unconfirmed transactions in TransactionRepository.
	var prev string
	var tx19, tx20 string
	for i := 1; i <= MaxUnconfirmedChain; i++ {
		txid, txHex := chainTxHex(t, prev, uint32(i))
		if _, err := repoMgr.TransactionRepository().AddTransaction(ctx, &domain.Transaction{
			TxID:     txid,
			TxHex:    txHex,
			Accounts: map[string]struct{}{acctInfo.Namespace: {}},
		}); err != nil {
			t.Fatal(err)
		}
		prev = txid
		if i == MaxUnconfirmedChain-1 {
			tx19 = txid
		}
		if i == MaxUnconfirmedChain {
			tx20 = txid
		}
	}

	// 1. A coin at depth 20 (MaxUnconfirmedChain) is excluded from selection.
	if _, err := repoMgr.UtxoRepository().AddUtxos(ctx, []*domain.Utxo{{
		UtxoKey:     domain.UtxoKey{TxID: tx20, VOut: 0},
		Value:       100_000,
		Asset:       asset,
		AccountName: acctInfo.Namespace,
	}}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := txSvc.SelectUtxos(ctx, "maker", asset, 50_000, 0); err == nil || !strings.Contains(err.Error(), "unconfirmed ancestor chain cap") {
		t.Fatalf("depth %d coin: err = %v, want unconfirmed ancestor chain cap error", MaxUnconfirmedChain, err)
	}

	// 2. A coin at depth 19 (< MaxUnconfirmedChain) IS eligible.
	if _, err := repoMgr.UtxoRepository().AddUtxos(ctx, []*domain.Utxo{{
		UtxoKey:     domain.UtxoKey{TxID: tx19, VOut: 0},
		Value:       80_000,
		Asset:       asset,
		AccountName: acctInfo.Namespace,
	}}); err != nil {
		t.Fatal(err)
	}
	selected, _, _, err := txSvc.SelectUtxos(ctx, "maker", asset, 50_000, 0)
	if err != nil {
		t.Fatalf("depth %d coin rejected: %v", MaxUnconfirmedChain-1, err)
	}
	if len(selected) != 1 || selected[0].TxID != tx19 {
		t.Fatalf("selected = %+v, want %s", selected, tx19)
	}

	// 3. Scanner-reported getmempoolentry ancestorcount >= 20 also excludes a coin
	// even if TransactionRepository has no local ancestor history for it.
	nodeDeepTx, _ := chainTxHex(t, "", 999)
	scannerStub.ancestors[nodeDeepTx] = MaxUnconfirmedChain
	if _, err := repoMgr.UtxoRepository().AddUtxos(ctx, []*domain.Utxo{{
		UtxoKey:     domain.UtxoKey{TxID: nodeDeepTx, VOut: 0},
		Value:       100_000,
		Asset:       asset,
		AccountName: acctInfo.Namespace,
	}}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := txSvc.SelectUtxos(ctx, "maker", asset, 50_000, 0); err == nil || !strings.Contains(err.Error(), "unconfirmed ancestor chain cap") {
		t.Fatalf("node-reported depth %d coin: err = %v, want unconfirmed ancestor chain cap error", MaxUnconfirmedChain, err)
	}

	// 4. A confirmed coin is always selectable regardless of scanner state.
	confTx, _ := chainTxHex(t, "", 1000)
	if _, err := repoMgr.UtxoRepository().AddUtxos(ctx, []*domain.Utxo{{
		UtxoKey:     domain.UtxoKey{TxID: confTx, VOut: 0},
		Value:       90_000,
		Asset:       asset,
		AccountName: acctInfo.Namespace,
		ConfirmedStatus: domain.UtxoStatus{
			BlockHeight: 100,
			BlockHash:   strings.Repeat("ab", 32),
		},
	}}); err != nil {
		t.Fatal(err)
	}
	selected, _, _, err = txSvc.SelectUtxos(ctx, "maker", asset, 50_000, 0)
	if err != nil || len(selected) != 1 || selected[0].TxID != confTx {
		t.Fatalf("confirmed coin selection: got (%+v, %v), want %s", selected, err, confTx)
	}
}

// Combining two separate 12-deep unconfirmed chains in one transaction would
// create a transaction with 25 unconfirmed ancestors (exceeding MaxUnconfirmedChain=20).
// Both SelectUtxos and Transfer must refuse to combine them, while still allowing
// one 12-deep coin paired with a confirmed coin.
func TestSelectUtxosAndTransferCapCombinedMultiInputUnconfirmedChains(t *testing.T) {
	useAES128Cypher(t)
	domain.MnemonicStore = mnemonicstore.NewInMemoryMnemonicStore()
	repoMgr := inmemory.NewRepoManager()
	scannerStub := &ancestorScannerStub{ancestors: map[string]int{}}

	ctx := context.Background()
	ws := NewWalletService(repoMgr, scannerStub, "m/84'/1'", &seqnet.SequentiaRegtest, BuildInfo{})
	mnemonic, err := ws.GenSeed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.CreateWallet(ctx, mnemonic, "pass"); err != nil {
		t.Fatal(err)
	}
	unlockAndWait(t, repoMgr, ws, "pass")
	acctSvc := NewAccountService(repoMgr, scannerStub)
	acctInfo, err := acctSvc.CreateAccountBIP44(ctx, "trader", false)
	if err != nil {
		t.Fatal(err)
	}
	txSvc := NewTransactionService(repoMgr, scannerStub, &seqnet.SequentiaRegtest, time.Minute, 450)
	asset := seqnet.SequentiaRegtest.AssetID

	// Build two disjoint 12-deep unconfirmed chains.
	buildChain := func(baseSeq uint32) string {
		var prev string
		for i := uint32(1); i <= 12; i++ {
			txid, txHex := chainTxHex(t, prev, baseSeq+i)
			if _, err := repoMgr.TransactionRepository().AddTransaction(ctx, &domain.Transaction{
				TxID:     txid,
				TxHex:    txHex,
				Accounts: map[string]struct{}{acctInfo.Namespace: {}},
			}); err != nil {
				t.Fatal(err)
			}
			prev = txid
		}
		return prev
	}
	chainATip := buildChain(100)
	chainBTip := buildChain(200)

	if _, err := repoMgr.UtxoRepository().AddUtxos(ctx, []*domain.Utxo{
		{
			UtxoKey:     domain.UtxoKey{TxID: chainATip, VOut: 0},
			Value:       40_000,
			Asset:       asset,
			AccountName: acctInfo.Namespace,
		},
		{
			UtxoKey:     domain.UtxoKey{TxID: chainBTip, VOut: 0},
			Value:       40_000,
			Asset:       asset,
			AccountName: acctInfo.Namespace,
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Asking for 70_000 requires combining both 12-deep chains (combined 24 >= 20):
	// SelectUtxos MUST refuse.
	if _, _, _, err := txSvc.SelectUtxos(ctx, "trader", asset, 70_000, 0); err == nil || !strings.Contains(err.Error(), "unconfirmed ancestor chain cap") {
		t.Fatalf("combining two 12-deep chains in SelectUtxos: err = %v, want unconfirmed ancestor chain cap error", err)
	}

	// Transfer for 70_000 MUST also refuse to combine the two 12-deep chains.
	outScript := append([]byte{0x00, 0x14}, make([]byte, 20)...)
	if _, err := txSvc.Transfer(ctx, "trader", Outputs{{
		Asset:  asset,
		Amount: 70_000,
		Script: outScript,
	}}, 100); err == nil || !strings.Contains(err.Error(), "unconfirmed ancestor chain cap") {
		t.Fatalf("combining two 12-deep chains in Transfer: err = %v, want unconfirmed ancestor chain cap error", err)
	}

	// Adding a confirmed 50_000 coin lets SelectUtxos pair ONE 12-deep coin +
	// the confirmed coin (combined 12 < 20) instead of combining both 12-deep chains.
	confTx, _ := chainTxHex(t, "", 900)
	if _, err := repoMgr.UtxoRepository().AddUtxos(ctx, []*domain.Utxo{{
		UtxoKey:     domain.UtxoKey{TxID: confTx, VOut: 0},
		Value:       50_000,
		Asset:       asset,
		AccountName: acctInfo.Namespace,
		ConfirmedStatus: domain.UtxoStatus{
			BlockHeight: 100,
			BlockHash:   strings.Repeat("cd", 32),
		},
	}}); err != nil {
		t.Fatal(err)
	}
	selected, _, _, err := txSvc.SelectUtxos(ctx, "trader", asset, 70_000, 0)
	if err != nil {
		t.Fatalf("pairing one 12-deep coin with confirmed coin failed: %v", err)
	}
	unconfCount := 0
	for _, u := range selected {
		if !u.IsConfirmed() {
			unconfCount++
		}
	}
	if unconfCount > 1 {
		t.Fatalf("selected %d unconfirmed 12-deep coins, want at most 1", unconfCount)
	}
}

// Runs after the tests above, so it also fails if one of them leaves the real
// cypher in place.
func TestUseAES128CypherRestoresPreviousCypher(t *testing.T) {
	prev := domain.MnemonicCypher
	if _, ok := prev.(*cypher_aes128.Cypher); ok {
		t.Fatal("an earlier test left the real mnemonic cypher in place")
	}
	t.Run("real cypher", func(t *testing.T) {
		useAES128Cypher(t)
		if _, ok := domain.MnemonicCypher.(*cypher_aes128.Cypher); !ok {
			t.Fatalf("cypher = %T, want the real one", domain.MnemonicCypher)
		}
	})
	if domain.MnemonicCypher != prev {
		t.Fatalf("cypher after the test = %T, want the previous %T", domain.MnemonicCypher, prev)
	}
}
