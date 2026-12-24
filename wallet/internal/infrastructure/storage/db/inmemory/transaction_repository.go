package inmemory

import (
	"context"
	"fmt"
	"sort"
	"sync"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
)

type txInmemoryStore struct {
	txs  map[string]*domain.Transaction
	lock *sync.RWMutex
}

type txRepository struct {
	done             chan struct{}
	closeOnce        sync.Once
	closed           bool
	store            *txInmemoryStore
	chEvents         chan domain.TransactionEvent
	externalChEvents chan domain.TransactionEvent
	chLock           *sync.Mutex
}

func NewTransactionRepository() domain.TransactionRepository {
	return newTransactionRepository()
}

func newTransactionRepository() *txRepository {
	return &txRepository{
		done: make(chan struct{}),
		store: &txInmemoryStore{
			txs:  make(map[string]*domain.Transaction),
			lock: &sync.RWMutex{},
		},
		chEvents:         make(chan domain.TransactionEvent),
		externalChEvents: make(chan domain.TransactionEvent),
		chLock:           &sync.Mutex{},
	}
}

func (r *txRepository) AddTransaction(
	ctx context.Context, tx *domain.Transaction,
) (bool, error) {
	r.store.lock.Lock()
	defer r.store.lock.Unlock()

	return r.addTx(ctx, tx)
}

func (r *txRepository) ConfirmTransaction(
	ctx context.Context,
	txid, blockHash string, blockheight uint64, blocktime int64,
) (bool, error) {
	r.store.lock.Lock()
	defer r.store.lock.Unlock()

	return r.confirmTx(ctx, txid, blockHash, blockheight, blocktime)
}

func (r *txRepository) GetTransaction(
	ctx context.Context, txid string,
) (*domain.Transaction, error) {
	r.store.lock.RLock()
	defer r.store.lock.RUnlock()

	return r.getTx(ctx, txid)
}

func (r *txRepository) UpdateTransaction(
	ctx context.Context, txid string,
	updateFn func(tx *domain.Transaction) (*domain.Transaction, error),
) error {
	r.store.lock.Lock()
	defer r.store.lock.Unlock()

	tx, err := r.getTx(ctx, txid)
	if err != nil {
		return err
	}

	updatedTx, err := updateFn(tx)
	if err != nil {
		return err
	}

	r.store.txs[txid] = updatedTx
	return nil
}

func (r *txRepository) RollbackTransactionsForAccount(
	ctx context.Context,
	accountName string,
	forkHeight uint64,
	evictedTxIDs map[string]bool,
	orphanedBlockHashes map[string]bool,
) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	r.store.lock.Lock()
	var unconfirmed []*domain.Transaction
	for txid, tx := range r.store.txs {
		if tx.BlockHeight <= forkHeight {
			continue
		}
		if orphanedBlockHashes != nil && tx.BlockHash != "" && !orphanedBlockHashes[tx.BlockHash] {
			continue
		}
		if _, ok := tx.Accounts[accountName]; !ok {
			continue
		}
		if evictedTxIDs[txid] {
			delete(r.store.txs, txid)
			continue
		}
		// Copy-on-write so readers and event consumers holding earlier pointers never race.
		updated := *tx
		updated.BlockHeight = 0
		updated.BlockHash = ""
		updated.BlockTime = 0
		updated.Accounts = make(map[string]struct{}, len(tx.Accounts))
		for a := range tx.Accounts {
			updated.Accounts[a] = struct{}{}
		}
		r.store.txs[txid] = &updated

		evCopy := updated
		evCopy.Accounts = make(map[string]struct{}, len(updated.Accounts))
		for a := range updated.Accounts {
			evCopy.Accounts[a] = struct{}{}
		}
		unconfirmed = append(unconfirmed, &evCopy)
	}
	r.store.lock.Unlock()

	for _, tx := range unconfirmed {
		go r.publishEvent(domain.TransactionEvent{
			EventType:   domain.TransactionUnconfirmed,
			Transaction: tx,
		})
	}
	return nil
}

func (r *txRepository) GetEventChannel() chan domain.TransactionEvent {
	return r.externalChEvents
}

func (r *txRepository) addTx(
	_ context.Context, tx *domain.Transaction,
) (bool, error) {
	if _, ok := r.store.txs[tx.TxID]; ok {
		return false, nil
	}

	r.store.txs[tx.TxID] = tx

	go r.publishEvent(domain.TransactionEvent{
		EventType:   domain.TransactionAdded,
		Transaction: tx,
	})

	return true, nil
}

func (r *txRepository) confirmTx(
	ctx context.Context,
	txid string, blockHash string, blockHeight uint64, blocktime int64,
) (bool, error) {
	tx, err := r.getTx(ctx, txid)
	if err != nil {
		return false, nil
	}

	if tx.IsConfirmed() {
		return false, nil
	}

	tx.Confirm(blockHash, blockHeight, blocktime)

	r.store.txs[txid] = tx

	go r.publishEvent(domain.TransactionEvent{
		EventType:   domain.TransactionConfirmed,
		Transaction: tx,
	})

	return true, nil
}

func (r *txRepository) getTx(
	_ context.Context, txid string,
) (*domain.Transaction, error) {
	tx, ok := r.store.txs[txid]
	if !ok {
		return nil, fmt.Errorf("transaction not found")
	}
	return tx, nil
}

func (r *txRepository) publishEvent(event domain.TransactionEvent) {
	r.chLock.Lock()
	defer r.chLock.Unlock()

	if r.closed {
		return
	}
	select {
	case <-r.done:
		return
	default:
	}
	select {
	case <-r.done:
		return
	case r.chEvents <- event:
	}
	// send over channel without blocking in case nobody is listening.
	select {
	case r.externalChEvents <- event:
	default:
	}
}

func (r *txRepository) reset() {
	r.store.lock.Lock()
	defer r.store.lock.Unlock()

	r.store.txs = make(map[string]*domain.Transaction)
}

func (r *txRepository) close() {
	r.closeOnce.Do(func() {
		close(r.done)
		r.chLock.Lock()
		r.closed = true
		close(r.chEvents)
		close(r.externalChEvents)
		r.chLock.Unlock()
	})
}

func (r *txRepository) ListTransactions(ctx context.Context, filters ...domain.TransactionFilter) ([]*domain.Transaction, error) {
	r.store.lock.RLock()
	defer r.store.lock.RUnlock()
	result := make([]*domain.Transaction, 0, len(r.store.txs))
	for _, tx := range r.store.txs {
		if len(filters) > 0 && tx.BlockHeight != 0 && tx.BlockHeight < filters[0].MinBlockHeight {
			continue
		}
		copy := *tx
		copy.Accounts = make(map[string]struct{}, len(tx.Accounts))
		for a := range tx.Accounts {
			copy.Accounts[a] = struct{}{}
		}
		result = append(result, &copy)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].TxID < result[j].TxID })
	if len(filters) > 0 && filters[0].PageSize > 0 {
		f := filters[0]
		start := uint64(f.PageSize) * uint64(f.PageNumber)
		end := start + uint64(f.PageSize)
		if start >= uint64(len(result)) {
			return nil, ctx.Err()
		}
		if end > uint64(len(result)) {
			end = uint64(len(result))
		}
		result = result[start:end]
	}
	return result, ctx.Err()
}
