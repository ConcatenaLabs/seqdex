package elements_scanner

import (
	"context"
	"github.com/aejkcs50/seqdex/wallet/internal/core/application"
	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/blockchain-scanner/scanner"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/inmemory"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/stretchr/testify/require"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"
	"sync"
	"testing"
	"time"
)

func TestElementsSpendWaitsForTransactionPersistence(t *testing.T) {
	sc := &scannerService{accountName: "account", transactionAck: make(chan error), chTxs: make(chan *domain.Transaction, 1), chUtxos: make(chan []*domain.Utxo, 1), done: make(chan struct{}), log: func(string, ...interface{}) {}}
	s := &service{lock: &sync.RWMutex{}, scanners: map[string]*scannerService{"account": sc}}
	reports := make(chan scanner.Report, 1)
	finished := make(chan struct{})
	go func() { defer close(finished); sc.listenToReports(reports) }()
	defer func() { close(sc.done); <-finished }()
	tx := transaction.NewTx(2)
	tx.AddInput(transaction.NewTxInput(make([]byte, 32), 0))
	hash := chainhash.Hash{1}
	reports <- scanner.Report{Transaction: tx, BlockHash: &hash, BlockHeight: 42}
	received := <-sc.chTxs
	select {
	case <-sc.chUtxos:
		t.Fatal("spend published before transaction persistence")
	case <-time.After(50 * time.Millisecond):
	}
	repo := inmemory.NewRepoManager()
	_, err := repo.TransactionRepository().AddTransaction(context.Background(), received)
	require.NoError(t, err)
	s.AcknowledgeTransaction("account", nil)
	select {
	case coins := <-sc.chUtxos:
		require.True(t, coins[0].IsConfirmedSpent())
		got, err := repo.TransactionRepository().GetTransaction(context.Background(), coins[0].SpentStatus.Txid)
		require.NoError(t, err)
		require.Equal(t, received.TxHex, got.TxHex)
	case <-time.After(time.Second):
		t.Fatal("missing spend")
	}
}

// externalReportScanner retains the real elements report loop and acknowledgement
// path while replacing the network watch registration.
type externalReportScanner struct {
	*service
	sc *scannerService
}

func (s externalReportScanner) WatchForAccount(name string, _ uint32, _ []domain.AddressInfo) {
	s.service.lock.Lock()
	s.service.scanners[name] = s.sc
	s.service.lock.Unlock()
}
func (s externalReportScanner) GetTxChannel(string) chan *domain.Transaction { return s.sc.chTxs }
func (s externalReportScanner) GetUtxoChannel(string) chan []*domain.Utxo    { return s.sc.chUtxos }
func TestWatchExternalScriptDeliversEveryReport(t *testing.T) {
	sc := &scannerService{transactionAck: make(chan error), chTxs: make(chan *domain.Transaction), chUtxos: make(chan []*domain.Utxo), done: make(chan struct{}), lock: &sync.RWMutex{}, log: func(string, ...interface{}) {}}
	repo := inmemory.NewRepoManager()
	ns := application.NewNotificationService(repo, externalReportScanner{service: &service{lock: &sync.RWMutex{}, scanners: make(map[string]*scannerService)}, sc: sc})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events, err := ns.GetTxChannel(ctx)
	require.NoError(t, err)
	_, err = ns.WatchScript(ctx, "51", "")
	require.NoError(t, err)
	reports := make(chan scanner.Report)
	finished := make(chan struct{})
	go func() { defer close(finished); sc.listenToReports(reports) }()
	defer func() { close(sc.done); <-finished; close(sc.chTxs); close(sc.chUtxos) }()
	for i := uint32(0); i < 32; i++ {
		tx := transaction.NewTx(2)
		tx.AddInput(transaction.NewTxInput(make([]byte, 32), i))
		value, err := elementsutil.ValueToBytes(1000)
		require.NoError(t, err)
		asset := append([]byte{1}, make([]byte, 32)...)
		tx.AddOutput(transaction.NewTxOutput(asset, value, []byte{0x51}))
		item, err := scanner.NewUnspentWatchItemFromScript([]byte{0x51})
		require.NoError(t, err)
		require.True(t, item.Match(tx))
		select {
		case reports <- scanner.Report{Transaction: tx}:
		case <-time.After(time.Second):
			t.Fatal("report blocked")
		}
		select {
		case event := <-events:
			require.Equal(t, tx.TxHash().String(), event.Transaction.TxID)
		case <-time.After(time.Second):
			t.Fatal("external watch blocked on persistence acknowledgement")
		}
	}
}
