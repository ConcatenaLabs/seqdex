package application

import (
	"context"
	"fmt"
	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	dbbadger "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/badger"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/inmemory"
	"github.com/stretchr/testify/require"
	"strings"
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

type drainScanner struct {
	ports.BlockchainScanner
	mu        sync.Mutex
	utxoChs   map[string]chan []*domain.Utxo
	txChs     map[string]chan *domain.Transaction
	utxoAcks  []error
	utxoAckCh chan error
}

func (s *drainScanner) WatchForAccount(string, uint32, []domain.AddressInfo) {}
func (s *drainScanner) GetUtxoChannel(name string) chan []*domain.Utxo       { return s.utxoChs[name] }
func (s *drainScanner) GetTxChannel(name string) chan *domain.Transaction    { return s.txChs[name] }
func (s *drainScanner) AcknowledgeTransaction(string, error)                 {}
func (s *drainScanner) AcknowledgeUtxos(_ string, _ chan []*domain.Utxo, err error) {
	s.mu.Lock()
	s.utxoAcks = append(s.utxoAcks, err)
	s.mu.Unlock()
	if s.utxoAckCh != nil {
		s.utxoAckCh <- err
	}
}

type blockingAddUtxosRepo struct {
	domain.UtxoRepository
	once    sync.Once
	entered chan struct{}
	release chan struct{}
	mu      sync.Mutex
	calls   int
}

func (r *blockingAddUtxosRepo) AddUtxos(ctx context.Context, utxos []*domain.Utxo) (int, error) {
	r.mu.Lock()
	r.calls++
	r.mu.Unlock()
	r.once.Do(func() {
		close(r.entered)
		<-r.release
	})
	return r.UtxoRepository.AddUtxos(ctx, utxos)
}

// Reproduces the DB Closed drain race on badger: multiple coin batches are
// buffered in chUtxos while the first batch is mid-write. DrainListeners must
// finish persisting every buffered batch to BadgerDB and acknowledge each one
// before RepoManager().Close() runs, producing zero DB Closed warnings.
func TestAccountServiceDrainListenersPersistsAllBufferedReportsBeforeDBClose(t *testing.T) {
	rm, err := dbbadger.NewRepoManager("", nil)
	require.NoError(t, err)

	entered, release := make(chan struct{}), make(chan struct{})
	wrapped := listenerRepo{
		RepoManager: rm,
		coins:       &blockingAddUtxosRepo{UtxoRepository: rm.UtxoRepository(), entered: entered, release: release},
	}
	chUtxos := make(chan []*domain.Utxo, 10)
	chTxs := make(chan *domain.Transaction, 10)
	sc := &drainScanner{
		utxoChs: map[string]chan []*domain.Utxo{"acct": chUtxos},
		txChs:   map[string]chan *domain.Transaction{"acct": chTxs},
	}

	var warnMu sync.Mutex
	var warnings []string
	as := &AccountService{
		repoManager: wrapped,
		bcScanner:   sc,
		txQueue:     newTransactionQueue(),
		drainCh:     make(chan struct{}),
		log:         func(string, ...interface{}) {},
		warn: func(err error, format string, a ...interface{}) {
			warnMu.Lock()
			warnings = append(warnings, format+": "+err.Error())
			warnMu.Unlock()
		},
	}

	as.startListener(func() { as.listenToUtxoChannel("acct", chUtxos) })
	as.startListener(func() { as.listenToTxChannel("acct", chTxs) })

	// Send 5 buffered coin batches: first blocks in AddUtxos, next 4 sit in chUtxos.
	const totalBatches = 5
	for i := 0; i < totalBatches; i++ {
		chUtxos <- []*domain.Utxo{{
			UtxoKey:     domain.UtxoKey{TxID: fmt.Sprintf("%064x", i+1), VOut: 0},
			Value:       1000,
			Asset:       fmt.Sprintf("%064x", 0xaa),
			AccountName: "acct",
			ConfirmedStatus: domain.UtxoStatus{
				BlockHeight: uint64(100 + i),
				BlockHash:   fmt.Sprintf("%064x", 100+i),
			},
		}}
	}
	<-entered

	// Scanner stops and closes channels while 4 batches remain buffered and 1 is mid-write.
	close(chUtxos)
	close(chTxs)

	// Start draining listeners, then release the blocked DB write.
	drainErr := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		drainErr <- as.DrainListeners(ctx)
	}()
	time.Sleep(20 * time.Millisecond)
	close(release)

	require.NoError(t, <-drainErr)

	// Verify all 5 UTXOs are persisted in BadgerDB BEFORE closing it.
	stored, err := rm.UtxoRepository().GetAllUtxosForAccount(context.Background(), "acct")
	require.NoError(t, err)
	require.Len(t, stored, totalBatches)

	// Now close BadgerDB; no listener is running anymore so zero DB Closed errors occur.
	rm.Close()

	warnMu.Lock()
	defer warnMu.Unlock()
	for _, w := range warnings {
		require.False(t, strings.Contains(w, "DB Closed"), "unexpected DB Closed warning: %s", w)
	}
	require.Empty(t, warnings)

	sc.mu.Lock()
	defer sc.mu.Unlock()
	require.Len(t, sc.utxoAcks, totalBatches)
	for _, ackErr := range sc.utxoAcks {
		require.NoError(t, ackErr)
	}
}

// DrainListeners must respect its context deadline if a repository write hangs,
// cancel listener writes so subsequent buffered batches never touch a closed
// store, and avoid acknowledging cancelled writes.
func TestAccountServiceDrainListenersBoundedOnStuckWrite(t *testing.T) {
	rm := inmemory.NewRepoManager()
	entered, release := make(chan struct{}), make(chan struct{})

	blockingRepo := &blockingAddUtxosRepo{UtxoRepository: rm.UtxoRepository(), entered: entered, release: release}
	wrapped := listenerRepo{
		RepoManager: rm,
		coins:       blockingRepo,
	}
	chUtxos := make(chan []*domain.Utxo, 3)
	sc := &drainScanner{}
	as := &AccountService{
		repoManager: wrapped,
		bcScanner:   sc,
		txQueue:     newTransactionQueue(),
		drainCh:     make(chan struct{}),
		log:         func(string, ...interface{}) {},
		warn:        func(error, string, ...interface{}) {},
	}
	as.startListener(func() { as.listenToUtxoChannel("acct", chUtxos) })
	chUtxos <- []*domain.Utxo{{UtxoKey: domain.UtxoKey{TxID: fmt.Sprintf("%064x", 1)}}}
	chUtxos <- []*domain.Utxo{{UtxoKey: domain.UtxoKey{TxID: fmt.Sprintf("%064x", 2)}}}
	chUtxos <- []*domain.Utxo{{UtxoKey: domain.UtxoKey{TxID: fmt.Sprintf("%064x", 3)}}}
	close(chUtxos)
	<-entered

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	err := as.DrainListeners(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	// Releasing the stuck write after timeout must exit the listener without
	// writing batches 2 & 3 or acknowledging the cancelled batch.
	close(release)
	as.listenerWG.Wait()

	blockingRepo.mu.Lock()
	require.Equal(t, 1, blockingRepo.calls)
	blockingRepo.mu.Unlock()

	sc.mu.Lock()
	require.Empty(t, sc.utxoAcks)
	sc.mu.Unlock()
}

// A confirmed batch containing one already-stored unconfirmed output and one
// newly discovered output must confirm the existing output AND add the missing
// output before acknowledging the batch.
func TestAccountServicePartialConfirmedBatchPersistsMissingOutputBeforeAck(t *testing.T) {
	rm, err := dbbadger.NewRepoManager("", nil)
	require.NoError(t, err)
	defer rm.Close()

	txid := fmt.Sprintf("%064x", 0x42)
	asset := fmt.Sprintf("%064x", 0xaa)
	existing := &domain.Utxo{
		UtxoKey:     domain.UtxoKey{TxID: txid, VOut: 0},
		Value:       1000,
		Asset:       asset,
		AccountName: "acct",
	}
	_, err = rm.UtxoRepository().AddUtxos(context.Background(), []*domain.Utxo{existing})
	require.NoError(t, err)

	chUtxos := make(chan []*domain.Utxo, 1)
	sc := &drainScanner{}
	as := &AccountService{
		repoManager: rm,
		bcScanner:   sc,
		txQueue:     newTransactionQueue(),
		drainCh:     make(chan struct{}),
		log:         func(string, ...interface{}) {},
		warn:        func(error, string, ...interface{}) {},
	}
	as.startListener(func() { as.listenToUtxoChannel("acct", chUtxos) })

	status := domain.UtxoStatus{BlockHeight: 77, BlockHash: fmt.Sprintf("%064x", 77)}
	chUtxos <- []*domain.Utxo{
		{
			UtxoKey:         domain.UtxoKey{TxID: txid, VOut: 0},
			Value:           1000,
			Asset:           asset,
			AccountName:     "acct",
			ConfirmedStatus: status,
		},
		{
			UtxoKey:         domain.UtxoKey{TxID: txid, VOut: 1},
			Value:           2000,
			Asset:           asset,
			AccountName:     "acct",
			ConfirmedStatus: status,
		},
	}
	close(chUtxos)
	require.NoError(t, as.DrainListeners(context.Background()))

	stored, err := rm.UtxoRepository().GetAllUtxosForAccount(context.Background(), "acct")
	require.NoError(t, err)
	require.Len(t, stored, 2)
	for _, u := range stored {
		require.True(t, u.IsConfirmed())
		require.Equal(t, uint64(77), u.ConfirmedStatus.BlockHeight)
	}
}
