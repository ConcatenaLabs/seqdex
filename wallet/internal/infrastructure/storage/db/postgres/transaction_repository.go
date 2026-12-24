package postgresdb

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/postgres/sqlc/queries"
	"github.com/jackc/pgconn"
	"github.com/jackc/pgx/v4/pgxpool"
)

var (
	ErrTxNotFound = errors.New("transaction not found")
)

type txRepositoryPg struct {
	done             chan struct{}
	closeOnce        sync.Once
	closed           bool
	pgxPool          *pgxpool.Pool
	querier          *queries.Queries
	chLock           *sync.Mutex
	chEvents         chan domain.TransactionEvent
	externalChEvents chan domain.TransactionEvent
}

func NewTxRepositoryPgImpl(
	pgxPool *pgxpool.Pool,
) domain.TransactionRepository {
	return newTxRepositoryPgImpl(pgxPool)
}

func newTxRepositoryPgImpl(pgxPool *pgxpool.Pool) *txRepositoryPg {
	return &txRepositoryPg{
		done:             make(chan struct{}),
		pgxPool:          pgxPool,
		querier:          queries.New(pgxPool),
		chLock:           &sync.Mutex{},
		chEvents:         make(chan domain.TransactionEvent),
		externalChEvents: make(chan domain.TransactionEvent),
	}
}

func (t *txRepositoryPg) AddTransaction(
	ctx context.Context, trx *domain.Transaction,
) (bool, error) {
	conn, err := t.pgxPool.Acquire(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Release()

	tx, err := conn.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)

	querierWithTx := t.querier.WithTx(tx)

	txPg, err := querierWithTx.InsertTransaction(
		ctx, queries.InsertTransactionParams{
			TxID:        trx.TxID,
			TxHex:       trx.TxHex,
			BlockHash:   trx.BlockHash,
			BlockHeight: int32(trx.BlockHeight),
			BlockTime:   sql.NullInt64{Int64: trx.BlockTime, Valid: true},
		},
	)
	if err != nil {
		if pqErr, ok := err.(*pgconn.PgError); pqErr != nil && ok &&
			pqErr.Code == uniqueViolation {
			return false, nil
		} else {
			return false, err
		}
	}

	for k := range trx.Accounts {
		if _, err := querierWithTx.InsertTransactionInputAccount(
			ctx, queries.InsertTransactionInputAccountParams{
				AccountName: k,
				FkTxID:      txPg.TxID,
			},
		); err != nil {
			return false, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return false, err
	}

	go t.publishEvent(domain.TransactionEvent{
		EventType:   domain.TransactionAdded,
		Transaction: trx,
	})

	return true, nil
}

func (t *txRepositoryPg) ConfirmTransaction(
	ctx context.Context,
	txid, blockhash string, blockheight uint64, blocktime int64,
) (bool, error) {
	tx, err := t.getTx(ctx, txid)
	if err != nil {
		return false, err
	}

	if tx.IsConfirmed() {
		return false, nil
	}

	tx.Confirm(blockhash, blockheight, blocktime)

	if err := t.updateTx(ctx, t.querier, *tx); err != nil {
		return false, err
	}

	go t.publishEvent(domain.TransactionEvent{
		EventType:   domain.TransactionConfirmed,
		Transaction: tx,
	})

	return true, nil
}

func (t *txRepositoryPg) GetTransaction(
	ctx context.Context, txid string,
) (*domain.Transaction, error) {
	return t.getTx(ctx, txid)
}

func (t *txRepositoryPg) UpdateTransaction(
	ctx context.Context, txid string,
	updateFn func(tx *domain.Transaction) (*domain.Transaction, error),
) error {
	tx, err := t.getTx(ctx, txid)
	if err != nil {
		return err
	}

	updatedTx, err := updateFn(tx)
	if err != nil {
		return err
	}

	return t.updateTx(ctx, t.querier, *updatedTx)
}

func (t *txRepositoryPg) RollbackTransactionsForAccount(
	ctx context.Context,
	accountName string,
	forkHeight uint64,
	evictedTxIDs map[string]bool,
	orphanedBlockHashes map[string]bool,
) error {
	conn, err := t.pgxPool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()

	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanupCtx)
	}()

	rows, err := tx.Query(
		ctx,
		"SELECT t.tx_id, t.block_hash FROM transaction t WHERE t.block_height > $2 AND EXISTS (SELECT 1 FROM tx_input_account tia WHERE tia.fk_tx_id = t.tx_id AND tia.account_name = $1) FOR UPDATE OF t",
		accountName, forkHeight,
	)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id, blockHash string
		if err := rows.Scan(&id, &blockHash); err != nil {
			rows.Close()
			return err
		}
		if orphanedBlockHashes != nil && blockHash != "" && !orphanedBlockHashes[blockHash] {
			continue
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}

	q := t.querier.WithTx(tx)
	var unconfirmed []*domain.Transaction
	for _, txid := range ids {
		if evictedTxIDs[txid] {
			if err := q.DeleteTransactionInputAccounts(ctx, txid); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "DELETE FROM transaction WHERE tx_id = $1", txid); err != nil {
				return err
			}
			continue
		}
		txRows, err := q.GetTransaction(ctx, txid)
		if err != nil {
			return err
		}
		if len(txRows) == 0 {
			continue
		}
		accounts := make(map[string]struct{}, len(txRows))
		for _, v := range txRows {
			if v.AccountName.Valid {
				accounts[v.AccountName.String] = struct{}{}
			}
		}
		updated := &domain.Transaction{
			TxID:        txRows[0].TxID,
			TxHex:       txRows[0].TxHex,
			BlockHash:   "",
			BlockHeight: 0,
			BlockTime:   0,
			Accounts:    accounts,
		}
		if _, err := q.UpdateTransaction(ctx, queries.UpdateTransactionParams{
			TxHex:       updated.TxHex,
			BlockHash:   "",
			BlockHeight: 0,
			BlockTime:   sql.NullInt64{Int64: 0, Valid: true},
			TxID:        updated.TxID,
		}); err != nil {
			return err
		}
		unconfirmed = append(unconfirmed, updated)
	}

	if err := tx.Commit(ctx); err != nil {
		return err
	}

	for _, trx := range unconfirmed {
		go t.publishEvent(domain.TransactionEvent{
			EventType:   domain.TransactionUnconfirmed,
			Transaction: trx,
		})
	}
	return nil
}

func (t *txRepositoryPg) GetEventChannel() chan domain.TransactionEvent {
	return t.externalChEvents
}

func (t *txRepositoryPg) publishEvent(event domain.TransactionEvent) {
	t.chLock.Lock()
	defer t.chLock.Unlock()

	if t.closed {
		return
	}
	select {
	case <-t.done:
		return
	default:
	}
	select {
	case <-t.done:
		return
	case t.chEvents <- event:
	}
	// send over channel without blocking in case nobody is listening.
	select {
	case t.externalChEvents <- event:
	default:
	}
}

func (t *txRepositoryPg) close() {
	t.closeOnce.Do(func() {
		close(t.done)
		t.chLock.Lock()
		t.closed = true
		close(t.chEvents)
		close(t.externalChEvents)
		t.chLock.Unlock()
	})
}

func (t *txRepositoryPg) updateTx(
	ctx context.Context, querier *queries.Queries, trx domain.Transaction,
) error {
	if _, err := querier.UpdateTransaction(ctx, queries.UpdateTransactionParams{
		TxHex:       trx.TxHex,
		BlockHash:   trx.BlockHash,
		BlockHeight: int32(trx.BlockHeight),
		BlockTime:   sql.NullInt64{Int64: trx.BlockTime, Valid: true},
		TxID:        trx.TxID,
	}); err != nil {
		return err
	}

	if err := querier.DeleteTransactionInputAccounts(ctx, trx.TxID); err != nil {
		return err
	}

	for k := range trx.Accounts {
		if _, err := querier.InsertTransactionInputAccount(
			ctx, queries.InsertTransactionInputAccountParams{
				AccountName: k,
				FkTxID:      trx.TxID,
			},
		); err != nil {
			return err
		}
	}

	return nil
}

func (t *txRepositoryPg) getTx(
	ctx context.Context, txid string,
) (*domain.Transaction, error) {
	tx, err := t.querier.GetTransaction(ctx, txid)
	if err != nil {
		return nil, err
	}

	if len(tx) == 0 {
		return nil, ErrTxNotFound
	}

	accounts := make(map[string]struct{})
	for _, v := range tx {
		if v.AccountName.Valid {
			accounts[v.AccountName.String] = struct{}{}
		}
	}

	return &domain.Transaction{
		TxID:        tx[0].TxID,
		TxHex:       tx[0].TxHex,
		BlockHash:   tx[0].BlockHash,
		BlockHeight: uint64(tx[0].BlockHeight),
		BlockTime:   tx[0].BlockTime.Int64,
		Accounts:    accounts,
	}, nil
}

func (t *txRepositoryPg) reset(
	querier *queries.Queries, ctx context.Context,
) {
	querier.ResetTransactions(ctx)
}

func (r *txRepositoryPg) ListTransactions(ctx context.Context, filters ...domain.TransactionFilter) ([]*domain.Transaction, error) {
	query := "SELECT tx_id FROM transaction ORDER BY tx_id"
	var args []interface{}
	if len(filters) > 0 {
		f := filters[0]
		query = "SELECT tx_id FROM transaction WHERE block_height >= $1 OR block_height = 0 OR block_height IS NULL ORDER BY tx_id"
		args = append(args, f.MinBlockHeight)
		if f.PageSize > 0 {
			query += " LIMIT $2 OFFSET $3"
			args = append(args, f.PageSize, uint64(f.PageSize)*uint64(f.PageNumber))
		}
	}
	rows, err := r.pgxPool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	result := make([]*domain.Transaction, 0, len(ids))
	for _, id := range ids {
		tx, err := r.GetTransaction(ctx, id)
		if err != nil {
			return nil, err
		}
		result = append(result, tx)
	}
	return result, nil
}
