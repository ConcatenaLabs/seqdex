package application

import (
	"context"
	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/inmemory"
	"github.com/stretchr/testify/require"
	"sync"
	"testing"
	"time"
)

type gatedCoins struct {
	domain.UtxoRepository
	entered chan struct{}
	release chan struct{}
}

func (r gatedCoins) AddUtxos(ctx context.Context, coins []*domain.Utxo) (int, error) {
	close(r.entered)
	<-r.release
	return r.UtxoRepository.AddUtxos(ctx, coins)
}

type listenerRepo struct {
	ports.RepoManager
	coins domain.UtxoRepository
}

func (r listenerRepo) UtxoRepository() domain.UtxoRepository { return r.coins }

type barrierScanner struct {
	ports.BlockchainScanner
	ack chan bool
}

func (s barrierScanner) AcknowledgeRecovery(_ string, persisted bool) { s.ack <- persisted }
func TestRepeatedListenerStartsCannotPassPersistenceBarrier(t *testing.T) {
	repo := inmemory.NewRepoManager()
	entered, release := make(chan struct{}), make(chan struct{})
	ack := make(chan bool, 1)
	s := &AccountService{repoManager: listenerRepo{repo, gatedCoins{repo.UtxoRepository(), entered, release}}, bcScanner: barrierScanner{ack: ack}, log: func(string, ...interface{}) {}, warn: func(error, string, ...interface{}) {}}
	ch := make(chan []*domain.Utxo, 2)
	var wg sync.WaitGroup
	start := func() { wg.Add(1); go func() { defer wg.Done(); s.listenToUtxoChannel("account", ch) }() }
	start()
	ch <- []*domain.Utxo{{UtxoKey: domain.UtxoKey{TxID: "input"}}}
	<-entered
	// Each unlock invokes this same entry point while the previous reader persists.
	for i := 0; i < 20; i++ {
		start()
	}
	ch <- nil
	select {
	case <-ack:
		t.Fatal("duplicate reader acknowledged before persistence")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case ok := <-ack:
		require.True(t, ok)
	case <-time.After(time.Second):
		t.Fatal("missing barrier")
	}
	close(ch)
	wg.Wait()
}

type transactionBarrierScanner struct {
	ports.BlockchainScanner
	ack chan error
}

func (s transactionBarrierScanner) AcknowledgeTransaction(_ string, err error) { s.ack <- err }
func TestTransactionListenerPersistsBeforeAcknowledgment(t *testing.T) {
	repo := inmemory.NewRepoManager()
	confirmed := make(chan domain.TransactionEvent, 1)
	repo.RegisterHandlerForTxEvent(domain.TransactionConfirmed, func(event domain.TransactionEvent) { confirmed <- event })
	ack := make(chan error)
	s := &AccountService{repoManager: repo, bcScanner: transactionBarrierScanner{ack: ack}, log: func(string, ...interface{}) {}, warn: func(error, string, ...interface{}) {}}
	ch := make(chan *domain.Transaction)
	done := make(chan struct{})
	go func() { defer close(done); s.listenToTxChannel("account", ch) }()
	defer func() { close(ch); <-done }()
	ch <- &domain.Transaction{TxID: "spending", TxHex: "raw", Accounts: map[string]struct{}{"account": {}}}
	require.NoError(t, <-ack)
	got, err := repo.TransactionRepository().GetTransaction(context.Background(), "spending")
	require.NoError(t, err)
	require.Equal(t, "raw", got.TxHex)
	ch <- &domain.Transaction{TxID: "spending", TxHex: "raw", BlockHash: "block", BlockHeight: 42, Accounts: map[string]struct{}{"second": {}}}
	require.NoError(t, <-ack)
	got, err = repo.TransactionRepository().GetTransaction(context.Background(), "spending")
	require.NoError(t, err)
	require.True(t, got.IsConfirmed())
	require.Len(t, got.Accounts, 2)
	select {
	case event := <-confirmed:
		require.Equal(t, "spending", event.Transaction.TxID)
	case <-time.After(time.Second):
		t.Fatal("confirmation event was lost")
	}
}
