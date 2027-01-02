package dbbadger

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/dgraph-io/badger/v4"
	log "github.com/sirupsen/logrus"
	"github.com/timshannon/badgerhold/v4"
)

type utxoRepository struct {
	done             chan struct{}
	closeOnce        sync.Once
	closed           bool
	store            *badgerhold.Store
	chEvents         chan domain.UtxoEvent
	externalChEvents chan domain.UtxoEvent
	lock             *sync.Mutex
	writeSem         chan struct{}
	reads            readSlots
	initErr          error

	log func(format string, a ...interface{})
}

// utxoWriteBatchSize caps the number of UTXOs mutated per BadgerDB write transaction
// during batch operations so commits stay well below Badger's transaction size limit
// while amortizing balance key updates.
const utxoWriteBatchSize = 256

func NewUtxoRepository(store *badgerhold.Store) domain.UtxoRepository {
	r := newUtxoRepository(store)
	if err := r.ensureAccountIndex(rebuildAccountIndex); err != nil {
		r.initErr = fmt.Errorf("utxo repository: initializing account index: %w", err)
		log.WithError(err).Error("utxo repository: failed to initialize account index")
	} else if err := r.ensureAccountBalances(); err != nil {
		r.initErr = fmt.Errorf("utxo repository: initializing account balances: %w", err)
		log.WithError(err).Error("utxo repository: failed to initialize account balances")
	}
	return r
}

func newUtxoRepository(store *badgerhold.Store) *utxoRepository {
	chEvents := make(chan domain.UtxoEvent)
	externalChEvents := make(chan domain.UtxoEvent)
	lock := &sync.Mutex{}
	logFn := func(format string, a ...interface{}) {
		format = fmt.Sprintf("utxo repository: %s", format)
		log.Debugf(format, a...)
	}
	return &utxoRepository{
		store:            store,
		chEvents:         chEvents,
		externalChEvents: externalChEvents,
		lock:             lock,
		writeSem:         make(chan struct{}, 1),
		reads:            newReadSlots(),
		log:              logFn,
		done:             make(chan struct{}),
	}
}

func (r *utxoRepository) AddUtxos(
	ctx context.Context, utxos []*domain.Utxo,
) (int, error) {
	return r.addUtxos(ctx, utxos)
}

func (r *utxoRepository) GetUtxosByKey(
	ctx context.Context, utxoKeys []domain.UtxoKey,
) ([]*domain.Utxo, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(utxoKeys) == 0 {
		return []*domain.Utxo{}, nil
	}

	utxos := make([]*domain.Utxo, 0, len(utxoKeys))
	readAll := func(tx *badger.Txn) error {
		for _, key := range utxoKeys {
			if ctx != nil && ctx.Err() != nil {
				return ctx.Err()
			}
			utxo, _, err := r.storedUtxoTx(tx, key)
			if err != nil {
				return err
			}
			if utxo != nil {
				utxos = append(utxos, utxo)
			}
		}
		return nil
	}
	if ctx != nil {
		if tx, ok := ctx.Value("tx").(*badger.Txn); ok && tx != nil {
			if err := readAll(tx); err != nil {
				return nil, err
			}
			return utxos, nil
		}
	}
	if err := r.store.Badger().View(readAll); err != nil {
		return nil, err
	}
	return utxos, nil
}

// GetAllUtxos, GetSpendableUtxos and GetAllUtxosForAccount read every coin in the store
// (the last, spent ones included, which only the store as a whole holds); nothing the
// daemon serves calls them. The reads of an account's unspent coins below use the index.

func (r *utxoRepository) GetAllUtxos(
	ctx context.Context,
) ([]*domain.Utxo, error) {
	return r.scanUtxos(ctx, nil)
}

func (r *utxoRepository) GetSpendableUtxos(
	ctx context.Context,
) ([]*domain.Utxo, error) {
	query := badgerhold.Where("SpentStatus").Eq(domain.UtxoStatus{}).
		And("LockTimestamp").Eq(int64(0))

	return r.scanUtxos(ctx, query)
}

func (r *utxoRepository) GetAllUtxosForAccount(
	ctx context.Context, accountName string,
) ([]*domain.Utxo, error) {
	query := badgerhold.Where("AccountName").Eq(accountName)

	return r.scanUtxos(ctx, query)
}

func (r *utxoRepository) GetSpendableUtxosForAccount(
	ctx context.Context, accountName string, scripts [][]byte,
) ([]*domain.Utxo, error) {
	return r.accountUtxos(ctx, accountName, func(u *domain.Utxo) bool {
		return !u.IsLocked() && hasScript(u, scripts)
	})
}

func (r *utxoRepository) GetLockedUtxosForAccount(
	ctx context.Context, accountName string, scripts [][]byte,
) ([]*domain.Utxo, error) {
	return r.accountUtxos(ctx, accountName, func(u *domain.Utxo) bool {
		return u.IsLocked() && hasScript(u, scripts)
	})
}

// hasScript is whether `u` pays one of `scripts`, or any script when none is given.
func hasScript(u *domain.Utxo, scripts [][]byte) bool {
	if len(scripts) <= 0 {
		return true
	}
	for _, script := range scripts {
		if bytes.Equal(u.Script, script) {
			return true
		}
	}
	return false
}

func (r *utxoRepository) GetBalanceForAccount(
	ctx context.Context, accountName string,
) (map[string]*domain.Balance, error) {
	return r.readAccountBalance(ctx, accountName)
}

func (r *utxoRepository) SpendUtxos(
	ctx context.Context, utxoKeys []domain.UtxoKey, txid string,
) (int, error) {
	return r.spendUtxos(ctx, utxoKeys, txid)
}

func (r *utxoRepository) ConfirmSpendUtxos(
	ctx context.Context, utxoKeys []domain.UtxoKey, status domain.UtxoStatus,
) (int, error) {
	return r.confirmSpendUtxos(ctx, utxoKeys, status)
}

func (r *utxoRepository) ConfirmUtxos(
	ctx context.Context, utxoKeys []domain.UtxoKey, status domain.UtxoStatus,
) (int, error) {
	return r.confirmUtxos(ctx, utxoKeys, status)
}

func (r *utxoRepository) LockUtxos(
	ctx context.Context,
	utxoKeys []domain.UtxoKey, timestamp, expiryTimestamp int64,
) (int, error) {
	return r.lockUtxos(ctx, utxoKeys, timestamp, expiryTimestamp)
}

func (r *utxoRepository) UnlockUtxos(
	ctx context.Context, utxoKeys []domain.UtxoKey,
) (int, error) {
	return r.unlockUtxos(ctx, utxoKeys)
}

// DeleteUtxosForAccount deletes every coin of the account, spent ones included, with its
// index and materialized balance keys. Standalone calls delete in bounded chunks so accounts
// with many historical spent coins never exceed Badger's transaction limit, keeping index and
// balance keys consistent after every committed chunk.
func (r *utxoRepository) DeleteUtxosForAccount(
	ctx context.Context, accountName string,
) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if ctx != nil && ctx.Value("tx") != nil {
		return r.write(ctx, func(tx *badger.Txn) error {
			query := badgerhold.Where("AccountName").Eq(accountName)
			if err := r.store.TxDeleteMatching(tx, &domain.Utxo{}, query); err != nil {
				return err
			}
			if err := deleteKeysWithPrefix(tx, accountIndexPrefixOf(accountName)); err != nil {
				return err
			}
			return deleteKeysWithPrefix(tx, accountBalancePrefixOf(accountName))
		})
	}

	for {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		var done bool
		if err := r.write(ctx, func(tx *badger.Txn) error {
			done = false
			query := badgerhold.Where("AccountName").Eq(accountName).Limit(utxoWriteBatchSize)
			var batch []*domain.Utxo
			if err := r.store.TxFind(tx, &batch, query); err != nil {
				return err
			}
			if len(batch) > 0 {
				if err := r.store.TxDeleteMatching(tx, &domain.Utxo{}, query); err != nil {
					return err
				}
			}
			if len(batch) < utxoWriteBatchSize {
				if err := deleteKeysWithPrefix(tx, accountIndexPrefixOf(accountName)); err != nil {
					return err
				}
				if err := deleteKeysWithPrefix(tx, accountBalancePrefixOf(accountName)); err != nil {
					return err
				}
				done = true
				return nil
			}
			for _, u := range batch {
				if err := indexUtxo(tx, u, nil); err != nil {
					return err
				}
				if err := balanceUtxo(tx, u, nil); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		if done {
			return nil
		}
	}
}

// RollbackUtxosForAccount retracts orphaned confirmations and spends strictly
// above forkHeight for accountName, updating each UTXO record together with its
// unspent-coin index (_acctUtxo:) and materialized balance (_acctBal:v1:) keys
// inside the same BadgerDB transaction.
func (r *utxoRepository) RollbackUtxosForAccount(
	ctx context.Context,
	accountName string,
	forkHeight uint64,
	evictedTxIDs map[string]bool,
	orphanedBlockHashes map[string]bool,
) error {
	if r.initErr != nil {
		return r.initErr
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	utxos, err := r.GetAllUtxosForAccount(ctx, accountName)
	if err != nil {
		return err
	}
	candidates := make([]domain.UtxoKey, 0)
	for _, u := range utxos {
		if statusOrphaned(u.ConfirmedStatus, forkHeight, orphanedBlockHashes) ||
			statusOrphaned(u.SpentStatus, forkHeight, orphanedBlockHashes) {
			candidates = append(candidates, u.Key())
		}
	}
	if len(candidates) == 0 {
		return nil
	}

	callerTx := ctx != nil && ctx.Value("tx") != nil
	batchSize := utxoWriteBatchSize
	if callerTx {
		batchSize = len(candidates)
	}
	for start := 0; start < len(candidates); start += batchSize {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		end := start + batchSize
		if end > len(candidates) {
			end = len(candidates)
		}
		chunk := candidates[start:end]
		err := r.rollbackUtxoChunk(ctx, accountName, forkHeight, evictedTxIDs, orphanedBlockHashes, chunk)
		if !callerTx && errors.Is(err, badger.ErrTxnTooBig) && len(chunk) > 1 {
			for _, key := range chunk {
				if singleErr := r.rollbackUtxoChunk(ctx, accountName, forkHeight, evictedTxIDs, orphanedBlockHashes, []domain.UtxoKey{key}); singleErr != nil {
					return singleErr
				}
			}
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func statusOrphaned(st domain.UtxoStatus, forkHeight uint64, orphanedBlockHashes map[string]bool) bool {
	if st.BlockHeight <= forkHeight {
		return false
	}
	if orphanedBlockHashes == nil || st.BlockHash == "" {
		return true
	}
	return orphanedBlockHashes[st.BlockHash]
}

func (r *utxoRepository) rollbackUtxoChunk(
	ctx context.Context,
	accountName string,
	forkHeight uint64,
	evictedTxIDs map[string]bool,
	orphanedBlockHashes map[string]bool,
	chunk []domain.UtxoKey,
) error {
	return r.write(ctx, func(tx *badger.Txn) error {
		for _, key := range chunk {
			if err := r.rollbackUtxoTx(ctx, tx, accountName, forkHeight, evictedTxIDs, orphanedBlockHashes, key); err != nil {
				return err
			}
		}
		return nil
	})
}

func rollbackUtxoState(
	u *domain.Utxo, forkHeight uint64, evictedTxIDs map[string]bool, orphanedBlockHashes map[string]bool,
) (deleteUtxo bool, next domain.Utxo, changed bool) {
	confOrphaned := statusOrphaned(u.ConfirmedStatus, forkHeight, orphanedBlockHashes)
	spentOrphaned := statusOrphaned(u.SpentStatus, forkHeight, orphanedBlockHashes)
	if confOrphaned && evictedTxIDs[u.TxID] {
		return true, domain.Utxo{}, true
	}
	next = *u
	if confOrphaned {
		next.ConfirmedStatus = domain.UtxoStatus{}
		changed = true
	}
	if spentOrphaned {
		if next.SpentStatus.Txid == "" || evictedTxIDs[next.SpentStatus.Txid] {
			next.SpentStatus = domain.UtxoStatus{}
			next.LockTimestamp = 0
			next.LockExpiryTimestamp = 0
		} else {
			next.SpentStatus = domain.UtxoStatus{Txid: next.SpentStatus.Txid}
		}
		changed = true
	}
	return false, next, changed
}

func (r *utxoRepository) rollbackUtxoTx(
	_ context.Context,
	tx *badger.Txn,
	accountName string,
	forkHeight uint64,
	evictedTxIDs map[string]bool,
	orphanedBlockHashes map[string]bool,
	key domain.UtxoKey,
) error {
	found, storageKey, err := r.storedUtxoTx(tx, key)
	if err != nil || found == nil {
		return err
	}
	if found.AccountName != accountName {
		return nil
	}
	prev := *found
	del, next, changed := rollbackUtxoState(&prev, forkHeight, evictedTxIDs, orphanedBlockHashes)
	if !changed {
		return nil
	}
	if del {
		return r.deleteStoredUtxoTx(tx, storageKey, &prev)
	}
	if err := r.store.TxUpdate(tx, storageKey, next); err != nil {
		return err
	}
	if err := indexUtxo(tx, &prev, &next); err != nil {
		return err
	}
	return balanceUtxo(tx, &prev, &next)
}

func (r *utxoRepository) GetEventChannel() chan domain.UtxoEvent {
	return r.externalChEvents
}

func (r *utxoRepository) addUtxos(
	ctx context.Context, utxos []*domain.Utxo,
) (int, error) {
	if len(utxos) == 0 {
		return 0, nil
	}
	callerTx := ctx != nil && ctx.Value("tx") != nil
	batchSize := utxoWriteBatchSize
	if callerTx {
		batchSize = len(utxos)
	}
	utxosInfo := make([]domain.UtxoInfo, 0, len(utxos))
	publishCommitted := func() {
		if len(utxosInfo) > 0 {
			go r.publishEvent(domain.UtxoEvent{
				EventType: domain.UtxoAdded,
				Utxos:     utxosInfo,
			})
		}
	}

	for start := 0; start < len(utxos); start += batchSize {
		if ctx != nil && ctx.Err() != nil {
			if !callerTx {
				publishCommitted()
			}
			return -1, ctx.Err()
		}
		end := start + batchSize
		if end > len(utxos) {
			end = len(utxos)
		}
		chunk := utxos[start:end]
		added, err := r.insertUtxoChunk(ctx, chunk)
		if !callerTx && errors.Is(err, badger.ErrTxnTooBig) && len(chunk) > 1 {
			for _, u := range chunk {
				done, singleErr := r.insertUtxo(ctx, u)
				if singleErr != nil {
					publishCommitted()
					return -1, singleErr
				}
				if done {
					utxosInfo = append(utxosInfo, u.Info())
				}
			}
			continue
		}
		if err != nil {
			if !callerTx {
				publishCommitted()
			}
			return -1, err
		}
		utxosInfo = append(utxosInfo, added...)
	}

	publishCommitted()
	return len(utxosInfo), nil
}

func (r *utxoRepository) insertUtxoChunk(
	ctx context.Context, chunk []*domain.Utxo,
) ([]domain.UtxoInfo, error) {
	var added []domain.UtxoInfo
	err := r.write(ctx, func(tx *badger.Txn) error {
		added = make([]domain.UtxoInfo, 0, len(chunk))
		for _, u := range chunk {
			inserted, err := r.insertUtxoTx(tx, u)
			if err != nil {
				return err
			}
			if inserted {
				added = append(added, u.Info())
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return added, nil
}

func (r *utxoRepository) spendUtxos(
	ctx context.Context, utxoKeys []domain.UtxoKey, txid string,
) (int, error) {
	return r.mutateUtxos(ctx, utxoKeys, domain.UtxoSpent, func(u *domain.Utxo) (bool, error) {
		if u.IsSpent() {
			return false, nil
		}
		if err := u.Spend(txid); err != nil {
			return false, err
		}
		return true, nil
	})
}

func (r *utxoRepository) confirmSpendUtxos(
	ctx context.Context, utxoKeys []domain.UtxoKey, status domain.UtxoStatus,
) (int, error) {
	return r.mutateUtxos(ctx, utxoKeys, domain.UtxoConfirmedSpend, func(u *domain.Utxo) (bool, error) {
		if u.IsConfirmedSpent() {
			return false, nil
		}
		if err := u.ConfirmSpend(status); err != nil {
			return false, err
		}
		return true, nil
	})
}

func (r *utxoRepository) confirmUtxos(
	ctx context.Context, utxoKeys []domain.UtxoKey, status domain.UtxoStatus,
) (int, error) {
	return r.mutateUtxos(ctx, utxoKeys, domain.UtxoConfirmed, func(u *domain.Utxo) (bool, error) {
		if u.IsConfirmed() {
			return false, nil
		}
		if err := u.Confirm(status); err != nil {
			return false, err
		}
		return true, nil
	})
}

func (r *utxoRepository) lockUtxos(
	ctx context.Context,
	utxoKeys []domain.UtxoKey, timestamp, expiryTimestamp int64,
) (int, error) {
	return r.mutateUtxos(ctx, utxoKeys, domain.UtxoLocked, func(u *domain.Utxo) (bool, error) {
		if u.IsLocked() {
			return false, nil
		}
		u.Lock(timestamp, expiryTimestamp)
		return true, nil
	})
}

func (r *utxoRepository) unlockUtxos(
	ctx context.Context, utxoKeys []domain.UtxoKey,
) (int, error) {
	return r.mutateUtxos(ctx, utxoKeys, domain.UtxoUnlocked, func(u *domain.Utxo) (bool, error) {
		if !u.IsLocked() {
			return false, nil
		}
		u.Unlock()
		return true, nil
	})
}

func (r *utxoRepository) mutateUtxos(
	ctx context.Context,
	utxoKeys []domain.UtxoKey,
	eventType domain.UtxoEventType,
	mutate func(u *domain.Utxo) (bool, error),
) (int, error) {
	if len(utxoKeys) == 0 {
		return 0, nil
	}
	callerTx := ctx != nil && ctx.Value("tx") != nil
	batchSize := utxoWriteBatchSize
	if callerTx {
		batchSize = len(utxoKeys)
	}
	utxosInfo := make([]domain.UtxoInfo, 0, len(utxoKeys))
	publishCommitted := func() {
		if len(utxosInfo) > 0 {
			go r.publishEvent(domain.UtxoEvent{
				EventType: eventType,
				Utxos:     utxosInfo,
			})
		}
	}

	for start := 0; start < len(utxoKeys); start += batchSize {
		if ctx != nil && ctx.Err() != nil {
			if !callerTx {
				publishCommitted()
			}
			return -1, ctx.Err()
		}
		end := start + batchSize
		if end > len(utxoKeys) {
			end = len(utxoKeys)
		}
		chunk := utxoKeys[start:end]
		changed, err := r.mutateUtxoChunk(ctx, chunk, mutate)
		if !callerTx && errors.Is(err, badger.ErrTxnTooBig) && len(chunk) > 1 {
			for _, key := range chunk {
				single, singleErr := r.mutateUtxoChunk(ctx, []domain.UtxoKey{key}, mutate)
				if singleErr != nil {
					publishCommitted()
					return -1, singleErr
				}
				utxosInfo = append(utxosInfo, single...)
			}
			continue
		}
		if err != nil {
			if !callerTx {
				publishCommitted()
			}
			return -1, err
		}
		utxosInfo = append(utxosInfo, changed...)
	}

	publishCommitted()
	return len(utxosInfo), nil
}

func (r *utxoRepository) mutateUtxoChunk(
	ctx context.Context,
	chunk []domain.UtxoKey,
	mutate func(u *domain.Utxo) (bool, error),
) ([]domain.UtxoInfo, error) {
	var changed []domain.UtxoInfo
	err := r.write(ctx, func(tx *badger.Txn) error {
		changed = make([]domain.UtxoInfo, 0, len(chunk))
		for _, key := range chunk {
			done, info, err := r.mutateUtxoTx(ctx, tx, key, mutate)
			if err != nil {
				return err
			}
			if done {
				changed = append(changed, *info)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return changed, nil
}

// mutateUtxoTx reads `key` by primary key (with legacy-key fallback), applies `mutate`,
// and persists the updated UTXO together with its account index and materialized balance
// keys inside `tx`.
func (r *utxoRepository) mutateUtxoTx(
	_ context.Context,
	tx *badger.Txn,
	key domain.UtxoKey,
	mutate func(u *domain.Utxo) (bool, error),
) (bool, *domain.UtxoInfo, error) {
	found, storageKey, err := r.storedUtxoTx(tx, key)
	if err != nil || found == nil {
		return false, nil, err
	}
	prev := *found
	next := *found
	ok, err := mutate(&next)
	if err != nil || !ok {
		return false, nil, err
	}
	if err := r.store.TxUpdate(tx, storageKey, next); err != nil {
		return false, nil, err
	}
	if err := indexUtxo(tx, &prev, &next); err != nil {
		return false, nil, err
	}
	if err := balanceUtxo(tx, &prev, &next); err != nil {
		return false, nil, err
	}
	info := next.Info()
	return true, &info, nil
}

// scanUtxos runs a query over the whole store, in a read slot, and stops once its caller has
// gone.
func (r *utxoRepository) scanUtxos(
	ctx context.Context, query *badgerhold.Query,
) ([]*domain.Utxo, error) {
	done, err := r.reads.take(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	stopped := func(*badgerhold.RecordAccess) (bool, error) {
		return true, ctx.Err()
	}
	if query == nil {
		return r.findUtxos(ctx, badgerhold.Where("TxID").MatchFunc(stopped))
	}
	return r.findUtxos(ctx, query.And("TxID").MatchFunc(stopped))
}

func (r *utxoRepository) findUtxos(
	ctx context.Context, query *badgerhold.Query,
) ([]*domain.Utxo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var list []domain.Utxo
	var utxos []*domain.Utxo
	var err error
	if ctx.Value("tx") != nil {
		tx := ctx.Value("tx").(*badger.Txn)
		err = r.store.TxFind(tx, &utxos, query)
	} else {
		err = r.store.Find(&utxos, query)
	}
	if err != nil {
		if err == badgerhold.ErrNotFound {
			return nil, nil
		}
		return nil, err
	}

	for i := range list {
		u := &list[i]
		utxos = append(utxos, u)
	}
	return utxos, nil
}

// rawUtxoKey40Prefix holds the BadgerHold key prefix ("bh_Utxo:" + 4-byte Gob header)
// preceding any 40-char hex UtxoKey hash encoded with badgerhold.DefaultEncode.
var rawUtxoKey40Prefix = func() []byte {
	sample := strings.Repeat("0", 40)
	enc, err := badgerhold.DefaultEncode(sample)
	if err != nil || len(enc) < 40 || string(enc[len(enc)-40:]) != sample {
		return nil
	}
	prefix := make([]byte, 0, len("bh_Utxo:")+len(enc)-40)
	prefix = append(prefix, "bh_Utxo:"...)
	return append(prefix, enc[:len(enc)-40]...)
}()

// utxoKeyPresentTx checks directly in `tx` whether a 40-char hex UtxoKey hash has
// a BadgerHold record without allocating a Gob encoder on misses.
func utxoKeyPresentTx(tx *badger.Txn, keyHash string) (bool, error) {
	if len(keyHash) != 40 || len(rawUtxoKey40Prefix) == 0 {
		return true, nil
	}
	var rawKey [64]byte
	n := copy(rawKey[:], rawUtxoKey40Prefix)
	n += copy(rawKey[n:], keyHash)
	_, err := tx.Get(rawKey[:n])
	if errors.Is(err, badger.ErrKeyNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// legacyUtxoKeyHash computes the 1-byte-VOut BadgerHold key hash used before
// UtxoKey.Hash serialized the full 4-byte uint32 VOut, keeping pre-upgrade
// records readable, updatable, and deletable without rewriting the store.
func legacyUtxoKeyHash(k domain.UtxoKey) string {
	buf, _ := hex.DecodeString(k.TxID)
	buf = append(buf, byte(k.VOut))
	return hex.EncodeToString(btcutil.Hash160(buf))
}

// sameOutpoint reports whether two UtxoKeys name the same canonical outpoint,
// matching TxID case-insensitively (consistent with hex decoding in UtxoKey.Hash)
// alongside exact uint32 VOut equality.
func sameOutpoint(a, b domain.UtxoKey) bool {
	return a.VOut == b.VOut && strings.EqualFold(a.TxID, b.TxID)
}

// utxoAt reads the UTXO of `key` under its BadgerHold key (primary 4-byte-VOut
// hash, or legacy 1-byte-VOut hash when absent under the primary key), or nil.
func (r *utxoRepository) utxoAt(ctx context.Context, key domain.UtxoKey) (*domain.Utxo, error) {
	if ctx != nil {
		if tx, ok := ctx.Value("tx").(*badger.Txn); ok && tx != nil {
			u, _, err := r.storedUtxoTx(tx, key)
			return u, err
		}
	}
	var found *domain.Utxo
	err := r.store.Badger().View(func(tx *badger.Txn) error {
		var txErr error
		found, _, txErr = r.storedUtxoTx(tx, key)
		return txErr
	})
	return found, err
}

// storedUtxoTx reads `key` inside `tx` under its primary 4-byte-VOut key hash,
// falling back to the legacy 1-byte-VOut key hash only when absent under the
// primary key, and returns the matching UTXO along with the storage key holding it.
func (r *utxoRepository) storedUtxoTx(
	tx *badger.Txn, key domain.UtxoKey,
) (*domain.Utxo, string, error) {
	primaryKey := key.Hash()
	present, err := utxoKeyPresentTx(tx, primaryKey)
	if err != nil {
		return nil, "", err
	}
	if present {
		var utxo domain.Utxo
		if err := r.store.TxGet(tx, primaryKey, &utxo); err == nil {
			if sameOutpoint(utxo.UtxoKey, key) {
				return &utxo, primaryKey, nil
			}
		} else if !errors.Is(err, badgerhold.ErrNotFound) {
			return nil, "", err
		}
	}

	legacyKey := legacyUtxoKeyHash(key)
	if legacyKey == primaryKey {
		return nil, "", nil
	}
	present, err = utxoKeyPresentTx(tx, legacyKey)
	if err != nil || !present {
		return nil, "", err
	}
	var legacy domain.Utxo
	err = r.store.TxGet(tx, legacyKey, &legacy)
	if errors.Is(err, badgerhold.ErrNotFound) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	if !sameOutpoint(legacy.UtxoKey, key) {
		return nil, "", nil
	}
	return &legacy, legacyKey, nil
}

// hasLegacyUtxoTx reports whether `key` is already stored under its legacy
// 1-byte-VOut BadgerHold key without decoding confidential proofs.
func (r *utxoRepository) hasLegacyUtxoTx(tx *badger.Txn, key domain.UtxoKey) (bool, error) {
	legacyKey := legacyUtxoKeyHash(key)
	if legacyKey == key.Hash() {
		return false, nil
	}
	present, err := utxoKeyPresentTx(tx, legacyKey)
	if err != nil || !present {
		return false, err
	}
	var c accountCoin
	err = r.store.TxGet(tx, legacyKey, &c)
	if errors.Is(err, badgerhold.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return sameOutpoint(c.UtxoKey, key), nil
}

func (r *utxoRepository) insertUtxoTx(tx *badger.Txn, utxo *domain.Utxo) (bool, error) {
	key := utxo.Key()
	existsLegacy, err := r.hasLegacyUtxoTx(tx, key)
	if err != nil || existsLegacy {
		return false, err
	}
	if err := r.store.TxInsert(tx, key.Hash(), *utxo); err != nil {
		if errors.Is(err, badgerhold.ErrKeyExists) {
			return false, nil
		}
		return false, err
	}
	if err := indexUtxo(tx, nil, utxo); err != nil {
		return false, err
	}
	if err := balanceUtxo(tx, nil, utxo); err != nil {
		return false, err
	}
	return true, nil
}

func (r *utxoRepository) deleteStoredUtxoTx(
	tx *badger.Txn, storageKey string, prev *domain.Utxo,
) error {
	if err := r.store.TxDelete(tx, storageKey, domain.Utxo{}); err != nil {
		return err
	}
	// Remove the exact unspent-index key unconditionally when deleting a coin.
	if err := tx.Delete(accountIndexKey(prev.AccountName, prev.Key())); err != nil {
		return err
	}
	return balanceUtxo(tx, prev, nil)
}

// deleteUtxo deletes the stored record of `key` (primary or legacy key), its
// unspent-coin index key, and its materialized balance contribution in one transaction.
func (r *utxoRepository) deleteUtxo(
	ctx context.Context, key domain.UtxoKey,
) (bool, error) {
	var deleted bool
	err := r.write(ctx, func(tx *badger.Txn) error {
		deleted = false
		found, storageKey, err := r.storedUtxoTx(tx, key)
		if err != nil || found == nil {
			return err
		}
		if err := r.deleteStoredUtxoTx(tx, storageKey, found); err != nil {
			return err
		}
		deleted = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return deleted, nil
}

// updateUtxo replaces the stored record of `utxo`, its index key, and its materialized
// balance, in one transaction.
func (r *utxoRepository) updateUtxo(
	ctx context.Context, utxo *domain.Utxo,
) error {
	key := utxo.Key()
	return r.write(ctx, func(tx *badger.Txn) error {
		found, storageKey, err := r.storedUtxoTx(tx, key)
		if err != nil || found == nil {
			return err
		}
		if err := r.store.TxUpdate(tx, storageKey, *utxo); err != nil {
			return err
		}
		if err := indexUtxo(tx, found, utxo); err != nil {
			return err
		}
		return balanceUtxo(tx, found, utxo)
	})
}

func (r *utxoRepository) insertUtxo(
	ctx context.Context, utxo *domain.Utxo,
) (bool, error) {
	var inserted bool
	err := r.write(ctx, func(tx *badger.Txn) error {
		var txErr error
		inserted, txErr = r.insertUtxoTx(tx, utxo)
		return txErr
	})
	if err != nil {
		return false, err
	}
	return inserted, nil
}

func (r *utxoRepository) publishEvent(event domain.UtxoEvent) {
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

func (r *utxoRepository) reset() {
	release, _ := r.takeWrite(nil)
	defer release()
	if err := r.store.Badger().DropAll(); err != nil {
		log.WithError(err).Warn("utxo repository: reset DropAll failed")
		return
	}
	now := []byte(time.Now().UTC().Format(time.RFC3339))
	if err := r.store.Badger().Update(func(tx *badger.Txn) error {
		if err := tx.Set(accountIndexMarker, now); err != nil {
			return err
		}
		return tx.Set(accountBalanceMarker, now)
	}); err != nil {
		log.WithError(err).Warn("utxo repository: reset marker write failed")
	}
}

func (r *utxoRepository) close() {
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
