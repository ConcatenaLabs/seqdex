package dbbadger

import (
	"bytes"
	"context"
	"encoding/gob"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/dgraph-io/badger/v4"
	log "github.com/sirupsen/logrus"
	"github.com/timshannon/badgerhold/v4"
)

// Per-key wallet layout in the wallet BadgerDB database.
//
// Storing the entire wallet (every account and every derived address) as a single value
// meant every address derivation re-encoded, fsynced, and renamed a multi-megabyte blob.
// Instead, the wallet is split into small keys under a dedicated prefix (disjoint from
// badgerhold's "bh_" keys):
//
//	_wallet:v1:meta                        -> gob(walletMeta)
//	_wallet:v1:acct:<namespace>            -> gob(accountMeta)
//	_wallet:v1:addr:<namespace>\x00<script> -> <derivationPath>
//
// Deriving an address writes only the new address key(s) and its account's metadata key.
// _wallet:v1:meta also serves as the atomic commit marker for one-time migration from
// legacy wallet.state files or legacy single-key badgerhold records.
var (
	walletKeyPrefix     = []byte("_wallet:v1:")
	walletMetaKey       = []byte("_wallet:v1:meta")
	walletAccountPrefix = []byte("_wallet:v1:acct:")
	walletAddrPrefix    = []byte("_wallet:v1:addr:")

	errWalletAlreadyInitialized = errors.New("wallet is already initialized")
)

func validateNamespace(namespace string) error {
	if namespace == "" {
		return fmt.Errorf("account namespace must not be empty")
	}
	if bytes.IndexByte([]byte(namespace), 0) >= 0 {
		return fmt.Errorf("account namespace %q contains NUL byte", namespace)
	}
	return nil
}

// maxSingleTxnKeys caps the number of key mutations placed in a single Badger
// transaction so bulk operations (restore, migration, deleting an account with
// tens of thousands of addresses) never hit badger.ErrTxnTooBig.
const maxSingleTxnKeys = 10000

type walletMeta struct {
	EncryptedMnemonic   []byte
	PasswordHash        []byte
	BirthdayBlockHeight uint32
	RootPath            string
	NetworkName         string
	NextAccountIndex    uint32
}

type accountMeta struct {
	Namespace         string
	Label             string
	Xpub              string
	DerivationPath    string
	Index             uint32
	BirthdayBlock     uint32
	NextExternalIndex uint
	NextInternalIndex uint
	Unconf            bool
}

func accountKey(namespace string) []byte {
	b := make([]byte, 0, len(walletAccountPrefix)+len(namespace))
	b = append(b, walletAccountPrefix...)
	return append(b, namespace...)
}

func addrPrefixOf(namespace string) []byte {
	b := make([]byte, 0, len(walletAddrPrefix)+len(namespace)+1)
	b = append(b, walletAddrPrefix...)
	b = append(b, namespace...)
	return append(b, 0)
}

func addrKey(namespace, script string) []byte {
	b := make([]byte, 0, len(walletAddrPrefix)+len(namespace)+1+len(script))
	b = append(b, walletAddrPrefix...)
	b = append(b, namespace...)
	b = append(b, 0)
	return append(b, script...)
}

func parseAddrKey(key []byte) (namespace, script string, ok bool) {
	if !bytes.HasPrefix(key, walletAddrPrefix) {
		return "", "", false
	}
	rest := key[len(walletAddrPrefix):]
	sep := bytes.IndexByte(rest, 0)
	if sep <= 0 {
		return "", "", false
	}
	return string(rest[:sep]), string(rest[sep+1:]), true
}

func encodeWalletMeta(w *domain.Wallet) ([]byte, error) {
	m := walletMeta{
		EncryptedMnemonic:   w.EncryptedMnemonic,
		PasswordHash:        w.PasswordHash,
		BirthdayBlockHeight: w.BirthdayBlockHeight,
		RootPath:            w.RootPath,
		NetworkName:         w.NetworkName,
		NextAccountIndex:    w.NextAccountIndex,
	}
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(&m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decodeWalletMeta(b []byte) (walletMeta, error) {
	var m walletMeta
	if err := gob.NewDecoder(bytes.NewReader(b)).Decode(&m); err != nil {
		return walletMeta{}, err
	}
	return m, nil
}

func encodeAccountMeta(a *domain.Account) ([]byte, error) {
	m := accountMeta{
		Namespace:         a.Namespace,
		Label:             a.Label,
		Xpub:              a.Xpub,
		DerivationPath:    a.DerivationPath,
		Index:             a.Index,
		BirthdayBlock:     a.BirthdayBlock,
		NextExternalIndex: a.NextExternalIndex,
		NextInternalIndex: a.NextInternalIndex,
		Unconf:            a.Unconf,
	}
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(&m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decodeAccountMeta(b []byte) (accountMeta, error) {
	var m accountMeta
	if err := gob.NewDecoder(bytes.NewReader(b)).Decode(&m); err != nil {
		return accountMeta{}, err
	}
	return m, nil
}

func walletMetaEqual(a, b *domain.Wallet) bool {
	return bytes.Equal(a.EncryptedMnemonic, b.EncryptedMnemonic) &&
		bytes.Equal(a.PasswordHash, b.PasswordHash) &&
		a.BirthdayBlockHeight == b.BirthdayBlockHeight &&
		a.RootPath == b.RootPath &&
		a.NetworkName == b.NetworkName &&
		a.NextAccountIndex == b.NextAccountIndex
}

func accountMetaEqual(a, b *domain.Account) bool {
	return a.Namespace == b.Namespace &&
		a.Label == b.Label &&
		a.Xpub == b.Xpub &&
		a.DerivationPath == b.DerivationPath &&
		a.Index == b.Index &&
		a.BirthdayBlock == b.BirthdayBlock &&
		a.NextExternalIndex == b.NextExternalIndex &&
		a.NextInternalIndex == b.NextInternalIndex &&
		a.Unconf == b.Unconf
}

// sameStringMap reports whether a and b refer to the same underlying map of the
// same length (or are both empty), allowing UpdateWallet to skip iterating
// untouched address maps in O(1).
func sameStringMap(a, b map[string]string) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	if len(a) != len(b) {
		return false
	}
	return reflect.ValueOf(a).Pointer() == reflect.ValueOf(b).Pointer()
}

func syncIfOnDisk(db *badger.DB) error {
	if db.Opts().InMemory {
		return nil
	}
	return db.Sync()
}

func (r *walletRepository) updateBadger(fn func(tx *badger.Txn) error) error {
	db := r.store.Badger()
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		err = db.Update(fn)
		if !errors.Is(err, badger.ErrConflict) {
			return err
		}
	}
	return err
}

func (r *walletRepository) hasWalletMetaInTxn(tx *badger.Txn) (bool, error) {
	_, err := tx.Get(walletMetaKey)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, badger.ErrKeyNotFound) {
		return false, nil
	}
	return false, err
}

func (r *walletRepository) hasWalletMeta() (bool, error) {
	var found bool
	err := r.store.Badger().View(func(tx *badger.Txn) error {
		var err error
		found, err = r.hasWalletMetaInTxn(tx)
		return err
	})
	return found, err
}

// ensureMigrated performs a one-time, crash-safe migration from a legacy wallet.state
// file (or legacy single-key badgerhold record) into the per-key Badger layout.
func (r *walletRepository) ensureMigrated() error {
	if r.migrated.Load() {
		return nil
	}
	r.migrateLock.Lock()
	defer r.migrateLock.Unlock()
	if r.migrated.Load() {
		return nil
	}
	if err := r.migrateLocked(); err != nil {
		return err
	}
	r.migrated.Store(true)
	return nil
}

func (r *walletRepository) migrateLocked() error {
	hasMeta, err := r.hasWalletMeta()
	if err != nil {
		return err
	}
	if hasMeta {
		// Already migrated. Clean up any legacy source left behind if a prior
		// run crashed between committing _wallet:v1:meta and archiving it.
		r.cleanupLegacySources(true)
		return nil
	}

	var (
		legacy        domain.Wallet
		source        string
		fromStateFile bool
		found         bool
	)

	// Legacy wallet.state takes precedence over the older badgerhold "wallet" key:
	// stores that ran with wallet.state stopped updating the badgerhold key once
	// the first write created wallet.state.
	if r.stateFile != "" {
		b, err := os.ReadFile(r.stateFile)
		if err == nil {
			if err := gob.NewDecoder(bytes.NewReader(b)).Decode(&legacy); err != nil {
				return fmt.Errorf("migrating %s: %w", r.stateFile, err)
			}
			source = r.stateFile
			fromStateFile = true
			found = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("reading %s: %w", r.stateFile, err)
		}
	}

	if !found {
		err := r.store.Get(walletKey, &legacy)
		if err == nil {
			source = "badger legacy key"
			found = true
		} else if !errors.Is(err, badgerhold.ErrNotFound) {
			return fmt.Errorf("reading legacy wallet key: %w", err)
		}
	}

	if !found {
		return nil
	}

	start := time.Now()
	db := r.store.Badger()

	// Drop any partial keys from an interrupted earlier migration attempt.
	// Safe because _wallet:v1:meta does not exist yet.
	if err := db.DropPrefix(walletKeyPrefix); err != nil {
		return fmt.Errorf("clearing partial wallet migration: %w", err)
	}

	addrCount, err := writeWalletBodyBulk(db, &legacy)
	if err != nil {
		return fmt.Errorf("writing migrated wallet entries: %w", err)
	}
	if err := syncIfOnDisk(db); err != nil {
		return fmt.Errorf("syncing migrated wallet entries: %w", err)
	}

	metaBytes, err := encodeWalletMeta(&legacy)
	if err != nil {
		return err
	}
	if err := r.updateBadger(func(tx *badger.Txn) error {
		return tx.Set(walletMetaKey, metaBytes)
	}); err != nil {
		return fmt.Errorf("committing migrated wallet metadata: %w", err)
	}
	if err := syncIfOnDisk(db); err != nil {
		return fmt.Errorf("syncing migrated wallet metadata: %w", err)
	}

	// Migration is now durably committed under _wallet:v1:meta.
	r.cleanupLegacySources(fromStateFile)

	log.Infof(
		"wallet repository: migrated wallet from %s (%d accounts, %d addresses) in %s",
		source, len(legacy.Accounts), addrCount, time.Since(start).Round(time.Millisecond),
	)
	return nil
}

func (r *walletRepository) cleanupLegacySources(archiveStateFile bool) {
	if err := r.store.Delete(walletKey, domain.Wallet{}); err != nil && !errors.Is(err, badgerhold.ErrNotFound) {
		log.Warnf("wallet repository: removing legacy badger key: %v", err)
	}
	if !archiveStateFile || r.stateFile == "" {
		return
	}
	if _, err := os.Stat(r.stateFile); errors.Is(err, os.ErrNotExist) {
		return
	}
	dst := r.stateFile + ".migrated"
	if err := os.Rename(r.stateFile, dst); err != nil {
		log.Warnf("wallet repository: archiving %s to %s: %v", r.stateFile, dst, err)
		return
	}
	_ = os.Remove(r.stateFile + ".tmp")
	if d, err := os.Open(filepath.Dir(r.stateFile)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

func writeWalletBodyBulk(db *badger.DB, w *domain.Wallet) (int, error) {
	batch := db.NewWriteBatch()
	defer batch.Cancel()
	addrCount := 0
	for ns, acc := range w.Accounts {
		if acc == nil {
			continue
		}
		a := *acc
		if a.Namespace == "" {
			a.Namespace = ns
		}
		if err := validateNamespace(a.Namespace); err != nil {
			return 0, err
		}
		acctBytes, err := encodeAccountMeta(&a)
		if err != nil {
			return 0, err
		}
		if err := batch.Set(accountKey(a.Namespace), acctBytes); err != nil {
			return 0, err
		}
		for script, p := range a.DerivationPathByScript {
			if err := batch.Set(addrKey(a.Namespace, script), []byte(p)); err != nil {
				return 0, err
			}
			addrCount++
		}
	}
	if err := batch.Flush(); err != nil {
		return 0, err
	}
	return addrCount, nil
}

func writeWalletInTxn(tx *badger.Txn, w *domain.Wallet) error {
	for ns, acc := range w.Accounts {
		if acc == nil {
			continue
		}
		a := *acc
		if a.Namespace == "" {
			a.Namespace = ns
		}
		if err := validateNamespace(a.Namespace); err != nil {
			return err
		}
		acctBytes, err := encodeAccountMeta(&a)
		if err != nil {
			return err
		}
		if err := tx.Set(accountKey(a.Namespace), acctBytes); err != nil {
			return err
		}
		for script, p := range a.DerivationPathByScript {
			if err := tx.Set(addrKey(a.Namespace, script), []byte(p)); err != nil {
				return err
			}
		}
	}
	metaBytes, err := encodeWalletMeta(w)
	if err != nil {
		return err
	}
	return tx.Set(walletMetaKey, metaBytes)
}

func loadWalletFromTxn(tx *badger.Txn) (*domain.Wallet, error) {
	item, err := tx.Get(walletMetaKey)
	if err != nil {
		if errors.Is(err, badger.ErrKeyNotFound) {
			return nil, fmt.Errorf("wallet is not initialized")
		}
		return nil, err
	}
	var meta walletMeta
	if err := item.Value(func(val []byte) error {
		var err error
		meta, err = decodeWalletMeta(val)
		return err
	}); err != nil {
		return nil, err
	}

	w := &domain.Wallet{
		EncryptedMnemonic:   meta.EncryptedMnemonic,
		PasswordHash:        meta.PasswordHash,
		BirthdayBlockHeight: meta.BirthdayBlockHeight,
		RootPath:            meta.RootPath,
		NetworkName:         meta.NetworkName,
		Accounts:            make(map[string]*domain.Account),
		AccountsByLabel:     make(map[string]string),
		NextAccountIndex:    meta.NextAccountIndex,
	}

	acctOpts := badger.DefaultIteratorOptions
	acctOpts.Prefix = walletAccountPrefix
	it := tx.NewIterator(acctOpts)
	for it.Seek(walletAccountPrefix); it.ValidForPrefix(walletAccountPrefix); it.Next() {
		var am accountMeta
		if err := it.Item().Value(func(val []byte) error {
			var err error
			am, err = decodeAccountMeta(val)
			return err
		}); err != nil {
			it.Close()
			return nil, err
		}
		acc := &domain.Account{
			AccountInfo: domain.AccountInfo{
				Namespace:      am.Namespace,
				Label:          am.Label,
				Xpub:           am.Xpub,
				DerivationPath: am.DerivationPath,
			},
			Index:                  am.Index,
			BirthdayBlock:          am.BirthdayBlock,
			NextExternalIndex:      am.NextExternalIndex,
			NextInternalIndex:      am.NextInternalIndex,
			DerivationPathByScript: make(map[string]string),
			Unconf:                 am.Unconf,
		}
		w.Accounts[acc.Namespace] = acc
		if acc.Label != "" {
			w.AccountsByLabel[acc.Label] = acc.Namespace
		}
	}
	it.Close()

	addrOpts := badger.DefaultIteratorOptions
	addrOpts.Prefix = walletAddrPrefix
	addrIt := tx.NewIterator(addrOpts)
	for addrIt.Seek(walletAddrPrefix); addrIt.ValidForPrefix(walletAddrPrefix); addrIt.Next() {
		ns, script, ok := parseAddrKey(addrIt.Item().Key())
		if !ok {
			continue
		}
		acc, exists := w.Accounts[ns]
		if !exists {
			// Ignore orphaned address keys from an account whose deletion
			// was interrupted after removing its account metadata key.
			continue
		}
		if err := addrIt.Item().Value(func(val []byte) error {
			acc.DerivationPathByScript[script] = string(val)
			return nil
		}); err != nil {
			addrIt.Close()
			return nil, err
		}
	}
	addrIt.Close()

	return w, nil
}

func (r *walletRepository) persistNewWallet(ctx context.Context, wallet *domain.Wallet) error {
	if r.beforeWrite != nil {
		if err := r.beforeWrite(); err != nil {
			return err
		}
	}
	if tx, ok := ctx.Value("tx").(*badger.Txn); ok && tx != nil {
		exists, err := r.hasWalletMetaInTxn(tx)
		if err != nil {
			return err
		}
		if exists {
			return errWalletAlreadyInitialized
		}
		return writeWalletInTxn(tx, wallet)
	}

	exists, err := r.hasWalletMeta()
	if err != nil {
		return err
	}
	if exists {
		return errWalletAlreadyInitialized
	}

	totalEntries := len(wallet.Accounts) + 1
	for _, acc := range wallet.Accounts {
		if acc != nil {
			totalEntries += len(acc.DerivationPathByScript)
		}
	}
	if totalEntries <= maxSingleTxnKeys {
		return r.updateBadger(func(tx *badger.Txn) error {
			return writeWalletInTxn(tx, wallet)
		})
	}

	db := r.store.Badger()
	if err := db.DropPrefix(walletKeyPrefix); err != nil {
		return err
	}
	if _, err := writeWalletBodyBulk(db, wallet); err != nil {
		return err
	}
	if err := syncIfOnDisk(db); err != nil {
		return err
	}
	metaBytes, err := encodeWalletMeta(wallet)
	if err != nil {
		return err
	}
	if err := r.updateBadger(func(tx *badger.Txn) error {
		return tx.Set(walletMetaKey, metaBytes)
	}); err != nil {
		return err
	}
	return syncIfOnDisk(db)
}

func (r *walletRepository) persistAccountCreated(
	ctx context.Context, w *domain.Wallet, account *domain.Account,
) error {
	if err := validateNamespace(account.Namespace); err != nil {
		return err
	}
	if r.beforeWrite != nil {
		if err := r.beforeWrite(); err != nil {
			return err
		}
	}
	metaBytes, err := encodeWalletMeta(w)
	if err != nil {
		return err
	}
	acctBytes, err := encodeAccountMeta(account)
	if err != nil {
		return err
	}
	writeFn := func(tx *badger.Txn) error {
		if err := tx.Set(walletMetaKey, metaBytes); err != nil {
			return err
		}
		if err := tx.Set(accountKey(account.Namespace), acctBytes); err != nil {
			return err
		}
		for script, p := range account.DerivationPathByScript {
			if err := tx.Set(addrKey(account.Namespace, script), []byte(p)); err != nil {
				return err
			}
		}
		return nil
	}
	if tx, ok := ctx.Value("tx").(*badger.Txn); ok && tx != nil {
		return writeFn(tx)
	}
	return r.updateBadger(writeFn)
}

func (r *walletRepository) persistDerivedAddresses(
	ctx context.Context, acc *domain.Account, addresses []domain.AddressInfo,
) error {
	if r.beforeWrite != nil {
		if err := r.beforeWrite(); err != nil {
			return err
		}
	}
	acctBytes, err := encodeAccountMeta(acc)
	if err != nil {
		return err
	}
	acctKey := accountKey(acc.Namespace)
	writeFn := func(tx *badger.Txn) error {
		for _, a := range addresses {
			if err := tx.Set(addrKey(acc.Namespace, a.Script), []byte(a.DerivationPath)); err != nil {
				return err
			}
		}
		return tx.Set(acctKey, acctBytes)
	}
	if tx, ok := ctx.Value("tx").(*badger.Txn); ok && tx != nil {
		return writeFn(tx)
	}
	if len(addresses) <= maxSingleTxnKeys {
		return r.updateBadger(writeFn)
	}
	// Very large single-call derivation batch: write and sync address keys BEFORE
	// advancing the account's next index. A crash before the index commits leaves
	// pre-derived scripts that deterministic re-derivation safely overwrites;
	// flipping the order would advance Next*Index past missing scripts.
	db := r.store.Badger()
	batch := db.NewWriteBatch()
	defer batch.Cancel()
	for _, a := range addresses {
		if err := batch.Set(addrKey(acc.Namespace, a.Script), []byte(a.DerivationPath)); err != nil {
			return err
		}
	}
	if err := batch.Flush(); err != nil {
		return err
	}
	if err := syncIfOnDisk(db); err != nil {
		return err
	}
	return r.updateBadger(func(tx *badger.Txn) error {
		return tx.Set(acctKey, acctBytes)
	})
}

func collectPrefixKeys(tx *badger.Txn, prefix []byte) [][]byte {
	var keys [][]byte
	opts := badger.DefaultIteratorOptions
	opts.PrefetchValues = false
	opts.Prefix = prefix
	it := tx.NewIterator(opts)
	defer it.Close()
	for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
		keys = append(keys, it.Item().KeyCopy(nil))
	}
	return keys
}

func deleteKeysBulk(db *badger.DB, keys [][]byte) error {
	if len(keys) == 0 {
		return nil
	}
	batch := db.NewWriteBatch()
	defer batch.Cancel()
	for _, k := range keys {
		if err := batch.Delete(k); err != nil {
			return err
		}
	}
	return batch.Flush()
}

func (r *walletRepository) persistDeletedAccount(
	ctx context.Context, w *domain.Wallet, metaChanged bool, namespace string,
) error {
	if r.beforeWrite != nil {
		if err := r.beforeWrite(); err != nil {
			return err
		}
	}
	var metaBytes []byte
	if metaChanged {
		var err error
		metaBytes, err = encodeWalletMeta(w)
		if err != nil {
			return err
		}
	}
	acctKey := accountKey(namespace)
	prefix := addrPrefixOf(namespace)

	// Caller-supplied transactions execute all deletes inside that transaction to
	// preserve the caller's rollback semantics (bounded by Badger's txn limit).
	if tx, ok := ctx.Value("tx").(*badger.Txn); ok && tx != nil {
		keys := collectPrefixKeys(tx, prefix)
		if metaChanged {
			if err := tx.Set(walletMetaKey, metaBytes); err != nil {
				return err
			}
		}
		if err := tx.Delete(acctKey); err != nil {
			return err
		}
		for _, k := range keys {
			if err := tx.Delete(k); err != nil {
				return err
			}
		}
		return nil
	}

	var keys [][]byte
	if err := r.store.Badger().View(func(tx *badger.Txn) error {
		keys = collectPrefixKeys(tx, prefix)
		return nil
	}); err != nil {
		return err
	}

	if len(keys) <= maxSingleTxnKeys {
		return r.updateBadger(func(tx *badger.Txn) error {
			if metaChanged {
				if err := tx.Set(walletMetaKey, metaBytes); err != nil {
					return err
				}
			}
			if err := tx.Delete(acctKey); err != nil {
				return err
			}
			for _, k := range keys {
				if err := tx.Delete(k); err != nil {
					return err
				}
			}
			return nil
		})
	}

	// Delete the account metadata key first (along with the first chunk of its
	// address keys) so any crash during bulk address cleanup never resurrects
	// the account, then remove the remaining address keys via WriteBatch.
	if err := r.updateBadger(func(tx *badger.Txn) error {
		if metaChanged {
			if err := tx.Set(walletMetaKey, metaBytes); err != nil {
				return err
			}
		}
		if err := tx.Delete(acctKey); err != nil {
			return err
		}
		for _, k := range keys[:maxSingleTxnKeys] {
			if err := tx.Delete(k); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return deleteKeysBulk(r.store.Badger(), keys[maxSingleTxnKeys:])
}

type addrPut struct {
	namespace string
	script    string
	path      string
}

type addrDel struct {
	namespace string
	script    string
}

func (r *walletRepository) persistWalletDiff(
	ctx context.Context, before, after *domain.Wallet,
) (bool, error) {
	metaChanged := !walletMetaEqual(before, after)

	var (
		deletedAccounts []string
		upsertAccounts  []*domain.Account
		putAddrs        []addrPut
		delAddrs        []addrDel
	)

	for ns := range before.Accounts {
		if _, ok := after.Accounts[ns]; !ok {
			deletedAccounts = append(deletedAccounts, ns)
		}
	}

	for ns, afterAcc := range after.Accounts {
		if afterAcc == nil {
			continue
		}
		acc := *afterAcc
		if acc.Namespace == "" {
			acc.Namespace = ns
		}
		if err := validateNamespace(acc.Namespace); err != nil {
			return false, err
		}
		beforeAcc, existed := before.Accounts[ns]
		if !existed {
			upsertAccounts = append(upsertAccounts, &acc)
			for script, p := range acc.DerivationPathByScript {
				putAddrs = append(putAddrs, addrPut{namespace: acc.Namespace, script: script, path: p})
			}
			continue
		}
		if !accountMetaEqual(beforeAcc, &acc) {
			upsertAccounts = append(upsertAccounts, &acc)
		}
		if !sameStringMap(beforeAcc.DerivationPathByScript, acc.DerivationPathByScript) {
			for script, p := range acc.DerivationPathByScript {
				if prev, ok := beforeAcc.DerivationPathByScript[script]; !ok || prev != p {
					putAddrs = append(putAddrs, addrPut{namespace: acc.Namespace, script: script, path: p})
				}
			}
			for script := range beforeAcc.DerivationPathByScript {
				if _, ok := acc.DerivationPathByScript[script]; !ok {
					delAddrs = append(delAddrs, addrDel{namespace: beforeAcc.Namespace, script: script})
				}
			}
		}
	}

	if !metaChanged && len(deletedAccounts) == 0 && len(upsertAccounts) == 0 &&
		len(putAddrs) == 0 && len(delAddrs) == 0 {
		return false, nil
	}

	if r.beforeWrite != nil {
		if err := r.beforeWrite(); err != nil {
			return true, err
		}
	}

	var metaBytes []byte
	if metaChanged {
		var err error
		metaBytes, err = encodeWalletMeta(after)
		if err != nil {
			return true, err
		}
	}

	type encodedAccount struct {
		key []byte
		val []byte
	}
	encodedAccounts := make([]encodedAccount, 0, len(upsertAccounts))
	for _, acc := range upsertAccounts {
		b, err := encodeAccountMeta(acc)
		if err != nil {
			return true, err
		}
		encodedAccounts = append(encodedAccounts, encodedAccount{
			key: accountKey(acc.Namespace),
			val: b,
		})
	}

	if tx, ok := ctx.Value("tx").(*badger.Txn); ok && tx != nil {
		if metaChanged {
			if err := tx.Set(walletMetaKey, metaBytes); err != nil {
				return true, err
			}
		}
		for _, ea := range encodedAccounts {
			if err := tx.Set(ea.key, ea.val); err != nil {
				return true, err
			}
		}
		for _, p := range putAddrs {
			if err := tx.Set(addrKey(p.namespace, p.script), []byte(p.path)); err != nil {
				return true, err
			}
		}
		for _, d := range delAddrs {
			if err := tx.Delete(addrKey(d.namespace, d.script)); err != nil {
				return true, err
			}
		}
		for _, ns := range deletedAccounts {
			keys := collectPrefixKeys(tx, addrPrefixOf(ns))
			if err := tx.Delete(accountKey(ns)); err != nil {
				return true, err
			}
			for _, k := range keys {
				if err := tx.Delete(k); err != nil {
					return true, err
				}
			}
		}
		return true, nil
	}

	var deletedAddrKeys [][]byte
	if len(deletedAccounts) > 0 {
		if err := r.store.Badger().View(func(tx *badger.Txn) error {
			for _, ns := range deletedAccounts {
				deletedAddrKeys = append(deletedAddrKeys, collectPrefixKeys(tx, addrPrefixOf(ns))...)
			}
			return nil
		}); err != nil {
			return true, err
		}
	}

	totalOps := len(encodedAccounts) + len(putAddrs) + len(delAddrs) + len(deletedAccounts) + len(deletedAddrKeys)
	if metaChanged {
		totalOps++
	}

	if totalOps <= maxSingleTxnKeys {
		err := r.updateBadger(func(tx *badger.Txn) error {
			if metaChanged {
				if err := tx.Set(walletMetaKey, metaBytes); err != nil {
					return err
				}
			}
			for _, ea := range encodedAccounts {
				if err := tx.Set(ea.key, ea.val); err != nil {
					return err
				}
			}
			for _, p := range putAddrs {
				if err := tx.Set(addrKey(p.namespace, p.script), []byte(p.path)); err != nil {
					return err
				}
			}
			for _, d := range delAddrs {
				if err := tx.Delete(addrKey(d.namespace, d.script)); err != nil {
					return err
				}
			}
			for _, ns := range deletedAccounts {
				if err := tx.Delete(accountKey(ns)); err != nil {
					return err
				}
			}
			for _, k := range deletedAddrKeys {
				if err := tx.Delete(k); err != nil {
					return err
				}
			}
			return nil
		})
		return true, err
	}

	// Large diff path: flush new address puts, commit metadata/account updates
	// and account deletions, then bulk-delete remaining removed address keys.
	db := r.store.Badger()
	if len(putAddrs) > 0 {
		batch := db.NewWriteBatch()
		for _, p := range putAddrs {
			if err := batch.Set(addrKey(p.namespace, p.script), []byte(p.path)); err != nil {
				batch.Cancel()
				return true, err
			}
		}
		if err := batch.Flush(); err != nil {
			return true, err
		}
		if err := syncIfOnDisk(db); err != nil {
			return true, err
		}
	}

	if err := r.updateBadger(func(tx *badger.Txn) error {
		if metaChanged {
			if err := tx.Set(walletMetaKey, metaBytes); err != nil {
				return err
			}
		}
		for _, ea := range encodedAccounts {
			if err := tx.Set(ea.key, ea.val); err != nil {
				return err
			}
		}
		for _, ns := range deletedAccounts {
			if err := tx.Delete(accountKey(ns)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return true, err
	}

	allDelKeys := make([][]byte, 0, len(delAddrs)+len(deletedAddrKeys))
	for _, d := range delAddrs {
		allDelKeys = append(allDelKeys, addrKey(d.namespace, d.script))
	}
	allDelKeys = append(allDelKeys, deletedAddrKeys...)
	if err := deleteKeysBulk(db, allDelKeys); err != nil {
		return true, err
	}
	return true, nil
}
