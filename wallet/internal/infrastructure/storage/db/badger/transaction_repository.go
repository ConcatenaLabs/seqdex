package dbbadger

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/dgraph-io/badger/v4"
	log "github.com/sirupsen/logrus"
	"github.com/timshannon/badgerhold/v4"
)

type transactionRepository struct {
	done             chan struct{}
	closeOnce        sync.Once
	closed           bool
	store            *badgerhold.Store
	chEvents         chan domain.TransactionEvent
	externalChEvents chan domain.TransactionEvent
	lock             *sync.Mutex

	log func(format string, a ...interface{})
}

func NewTransactionRepository(
	store *badgerhold.Store,
) domain.TransactionRepository {
	return newTransactionRepository(store)
}

func newTransactionRepository(
	store *badgerhold.Store,
) *transactionRepository {
	chEvents := make(chan domain.TransactionEvent)
	extrernalChEvents := make(chan domain.TransactionEvent)
	lock := &sync.Mutex{}
	logFn := func(format string, a ...interface{}) {
		format = fmt.Sprintf("transaction repository: %s", format)
		log.Debugf(format, a...)
	}
	return &transactionRepository{
		store: store, chEvents: chEvents, externalChEvents: extrernalChEvents, lock: lock, log: logFn, done: make(chan struct{}),
	}
}

func (r *transactionRepository) AddTransaction(
	ctx context.Context, tx *domain.Transaction,
) (bool, error) {
	done, err := r.insertTx(ctx, tx)
	if done {
		go r.publishEvent(domain.TransactionEvent{
			EventType:   domain.TransactionAdded,
			Transaction: tx,
		})
	}
	return done, err
}

func (r *transactionRepository) ConfirmTransaction(
	ctx context.Context,
	txid, blockHash string, blockheight uint64, blocktime int64,
) (bool, error) {
	tx, err := r.getTx(ctx, txid)
	if err != nil {
		return false, err
	}

	if tx.IsConfirmed() {
		return false, nil
	}

	tx.Confirm(blockHash, blockheight, blocktime)

	if err := r.updateTx(ctx, *tx); err != nil {
		return false, err
	}

	go r.publishEvent(domain.TransactionEvent{
		EventType:   domain.TransactionConfirmed,
		Transaction: tx,
	})

	return true, nil
}

func (r *transactionRepository) GetTransaction(
	ctx context.Context, txid string,
) (*domain.Transaction, error) {
	return r.getTx(ctx, txid)
}

func (r *transactionRepository) UpdateTransaction(
	ctx context.Context, txid string,
	updateFn func(*domain.Transaction) (*domain.Transaction, error),
) error {
	tx, err := r.getTx(ctx, txid)
	if err != nil {
		return err
	}

	updatedTx, err := updateFn(tx)
	if err != nil {
		return err
	}

	return r.updateTx(ctx, *updatedTx)
}

func txBlockOrphaned(blockHeight uint64, blockHash string, forkHeight uint64, orphanedBlockHashes map[string]bool) bool {
	if blockHeight <= forkHeight {
		return false
	}
	if orphanedBlockHashes == nil || blockHash == "" {
		return true
	}
	return orphanedBlockHashes[blockHash]
}

func (r *transactionRepository) RollbackTransactionsForAccount(
	ctx context.Context,
	accountName string,
	forkHeight uint64,
	evictedTxIDs map[string]bool,
	orphanedBlockHashes map[string]bool,
) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	var txs []*domain.Transaction
	callerTx, hasCallerTx := ctx.Value("tx").(*badger.Txn)
	if hasCallerTx && callerTx != nil {
		query := badgerhold.Where("BlockHeight").Gt(forkHeight)
		if err := r.store.TxFind(callerTx, &txs, query); err != nil && !errors.Is(err, badgerhold.ErrNotFound) {
			return err
		}
	} else {
		var err error
		txs, err = r.ListTransactions(ctx, domain.TransactionFilter{MinBlockHeight: forkHeight + 1})
		if err != nil {
			return err
		}
	}

	affected := make([]string, 0)
	for _, tx := range txs {
		if txBlockOrphaned(tx.BlockHeight, tx.BlockHash, forkHeight, orphanedBlockHashes) {
			if _, ok := tx.Accounts[accountName]; ok {
				affected = append(affected, tx.TxID)
			}
		}
	}
	if len(affected) == 0 {
		return nil
	}

	applyChunk := func(btx *badger.Txn, chunk []string) ([]*domain.Transaction, error) {
		unconfirmed := make([]*domain.Transaction, 0, len(chunk))
		for _, txid := range chunk {
			var stored domain.Transaction
			err := r.store.TxGet(btx, txid, &stored)
			if errors.Is(err, badgerhold.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if !txBlockOrphaned(stored.BlockHeight, stored.BlockHash, forkHeight, orphanedBlockHashes) {
				continue
			}
			if _, ok := stored.Accounts[accountName]; !ok {
				continue
			}
			if evictedTxIDs[txid] {
				if err := r.store.TxDelete(btx, txid, domain.Transaction{}); err != nil {
					return nil, err
				}
				continue
			}
			stored.BlockHeight = 0
			stored.BlockHash = ""
			stored.BlockTime = 0
			if err := r.store.TxUpdate(btx, txid, stored); err != nil {
				return nil, err
			}
			cp := stored
			cp.Accounts = make(map[string]struct{}, len(stored.Accounts))
			for a := range stored.Accounts {
				cp.Accounts[a] = struct{}{}
			}
			unconfirmed = append(unconfirmed, &cp)
		}
		return unconfirmed, nil
	}

	if hasCallerTx && callerTx != nil {
		// Caller owns commit/rollback, so do not emit events before outer commit.
		_, err := applyChunk(callerTx, affected)
		return err
	}

	commitChunk := func(chunk []string) ([]*domain.Transaction, error) {
		var unconfirmed []*domain.Transaction
		var err error
		for attempt := 0; attempt < 10; attempt++ {
			if ctx != nil && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			err = r.store.Badger().Update(func(btx *badger.Txn) error {
				var aerr error
				unconfirmed, aerr = applyChunk(btx, chunk)
				return aerr
			})
			if !errors.Is(err, badger.ErrConflict) {
				break
			}
		}
		return unconfirmed, err
	}

	publishCommitted := func(list []*domain.Transaction) {
		for _, tx := range list {
			go r.publishEvent(domain.TransactionEvent{
				EventType:   domain.TransactionUnconfirmed,
				Transaction: tx,
			})
		}
	}

	for start := 0; start < len(affected); start += utxoWriteBatchSize {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		end := start + utxoWriteBatchSize
		if end > len(affected) {
			end = len(affected)
		}
		chunk := affected[start:end]
		unconfirmed, err := commitChunk(chunk)
		if errors.Is(err, badger.ErrTxnTooBig) && len(chunk) > 1 {
			for _, txid := range chunk {
				single, singleErr := commitChunk([]string{txid})
				if singleErr != nil {
					return singleErr
				}
				publishCommitted(single)
			}
			continue
		}
		if err != nil {
			return err
		}
		publishCommitted(unconfirmed)
	}
	return nil
}

func (r *transactionRepository) GetEventChannel() chan domain.TransactionEvent {
	return r.externalChEvents
}

func (r *transactionRepository) insertTx(
	ctx context.Context, tx *domain.Transaction,
) (bool, error) {
	var err error
	if ctx.Value("tx") != nil {
		t := ctx.Value("tx").(*badger.Txn)
		err = r.store.TxInsert(t, tx.TxID, tx)
	} else {
		err = r.store.Insert(tx.TxID, tx)
	}

	if err != nil {
		if err == badgerhold.ErrKeyExists {
			return false, nil
		}
		return false, err
	}

	return true, nil
}

func (r *transactionRepository) getTx(
	ctx context.Context, txid string,
) (*domain.Transaction, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	var err error
	var tx domain.Transaction

	if ctx.Value("tx") != nil {
		t := ctx.Value("tx").(*badger.Txn)
		err = r.store.TxGet(t, txid, &tx)
	} else {
		err = r.store.Get(txid, &tx)
	}

	if err != nil {
		if err == badgerhold.ErrNotFound {
			return nil, fmt.Errorf("transaction not found")
		}
		return nil, err
	}

	return &tx, nil
}

func (r *transactionRepository) updateTx(
	ctx context.Context, tx domain.Transaction,
) error {
	if ctx.Value("tx") != nil {
		t := ctx.Value("tx").(*badger.Txn)
		return r.store.TxUpdate(t, tx.TxID, tx)
	}
	return r.store.Update(tx.TxID, tx)
}

func (r *transactionRepository) publishEvent(event domain.TransactionEvent) {
	r.lock.Lock()
	defer r.lock.Unlock()

	if r.closed {
		return
	}
	select {
	case <-r.done:
		return
	default:
	}
	r.log("publish event %s", event.EventType)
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

func (r *transactionRepository) reset() {
	r.store.Badger().DropAll()
}

func (r *transactionRepository) close() {
	r.closeOnce.Do(func() {
		// Release a blocked publisher before taking its lock, then close channels
		// while no publisher can send. Late publications observe done and leave.
		close(r.done)
		r.lock.Lock()
		r.closed = true
		close(r.chEvents)
		close(r.externalChEvents)
		r.lock.Unlock()
		if r.store != nil {
			_ = r.store.Close()
		}
	})
}

func (r *transactionRepository) ListTransactions(ctx context.Context, filters ...domain.TransactionFilter) ([]*domain.Transaction, error) {
	var result []*domain.Transaction
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var query *badgerhold.Query
	if len(filters) > 0 {
		f := filters[0]
		query = badgerhold.Where("BlockHeight").MatchFunc(func(ra *badgerhold.RecordAccess) (bool, error) {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			h := ra.Record().(*domain.Transaction).BlockHeight
			return h == 0 || h >= f.MinBlockHeight, nil
		})
		if f.PageSize > 0 {
			query.Skip(int(uint64(f.PageSize) * uint64(f.PageNumber))).Limit(int(f.PageSize))
		}
	} else {
		query = badgerhold.Where("TxID").MatchFunc(func(*badgerhold.RecordAccess) (bool, error) {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			return true, nil
		})
	}
	err := r.store.Find(&result, query)
	return result, err
}
