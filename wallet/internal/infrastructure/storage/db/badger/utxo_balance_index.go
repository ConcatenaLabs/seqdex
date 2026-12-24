package dbbadger

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/dgraph-io/badger/v4"
	log "github.com/sirupsen/logrus"
)

// Materialized per-account asset balances in the UTXO BadgerDB database.
//
// Each (account, asset) pair with at least one unspent coin is stored as a fixed 56-byte
// entry under a prefix disjoint from badgerhold ("bh_") and the unspent-coin index
// ("_acctUtxo:"):
//
//	_acctBal:v1:<uint32be(len(account))><account><asset> ->
//	    confirmed(u128) || unconfirmed(u128) || locked(u128) || count(u64)
//
// Length-prefixing the account name makes every account's prefix disjoint for arbitrary
// account and asset strings. Storing 128-bit unsigned sums keeps additions and subtractions
// exact even when an asset's balance exceeds math.MaxUint64, saturating to math.MaxUint64
// only when converted to domain.Balance on read. Tracking the unspent coin count preserves
// zero-value unspent coins in the balance map and deletes the entry once the last coin of
// that asset is spent or removed.
//
// Every UTXO write updates the balance entry in the same BadgerDB transaction as the UTXO
// record and its unspent-coin index key. A store that already has the unspent-coin index
// but no balance marker builds its balance entries once at open by walking the unspent-coin
// index without decoding proofs; a full index rebuild builds both in a single pass.
var (
	accountBalancePrefix = []byte("_acctBal:v1:")
	accountBalanceMarker = []byte("_acctBalIndex:v1")
)

const accountBalanceSize = 7 * 8

type uint128 struct {
	hi uint64
	lo uint64
}

func (u uint128) add(v uint64) uint128 {
	lo, carry := bits.Add64(u.lo, v, 0)
	hi, carry2 := bits.Add64(u.hi, 0, carry)
	if carry2 != 0 {
		return uint128{hi: math.MaxUint64, lo: math.MaxUint64}
	}
	return uint128{hi: hi, lo: lo}
}

func (u uint128) sub(v uint64) (uint128, bool) {
	lo, borrow := bits.Sub64(u.lo, v, 0)
	hi, borrow2 := bits.Sub64(u.hi, 0, borrow)
	if borrow2 != 0 {
		return uint128{}, false
	}
	return uint128{hi: hi, lo: lo}, true
}

func (u uint128) saturateUint64() uint64 {
	if u.hi > 0 {
		return math.MaxUint64
	}
	return u.lo
}

type balanceBucket uint8

const (
	bucketNone balanceBucket = iota
	bucketUnconfirmed
	bucketConfirmed
	bucketLocked
)

// utxoBalanceBucket classifies `u` into the balance bucket it contributes to,
// matching domain.Balance.AddUtxo for unspent coins and bucketNone for nil or spent coins.
func utxoBalanceBucket(u *domain.Utxo) balanceBucket {
	if u == nil || u.IsSpent() {
		return bucketNone
	}
	switch {
	case u.IsLocked():
		return bucketLocked
	case u.IsConfirmed():
		return bucketConfirmed
	default:
		return bucketUnconfirmed
	}
}

type accountAssetKey struct {
	account string
	asset   string
}

type accountAssetBalance struct {
	confirmed   uint128
	unconfirmed uint128
	locked      uint128
	count       uint64
}

func (b *accountAssetBalance) addBucket(bucket balanceBucket, value uint64) {
	switch bucket {
	case bucketConfirmed:
		b.confirmed = b.confirmed.add(value)
	case bucketUnconfirmed:
		b.unconfirmed = b.unconfirmed.add(value)
	case bucketLocked:
		b.locked = b.locked.add(value)
	default:
		return
	}
	b.count++
}

func (b *accountAssetBalance) subBucket(bucket balanceBucket, value uint64) error {
	if bucket == bucketNone {
		return nil
	}
	if b.count == 0 {
		return errors.New("utxo balance index coin count underflow")
	}
	var ok bool
	switch bucket {
	case bucketConfirmed:
		b.confirmed, ok = b.confirmed.sub(value)
	case bucketUnconfirmed:
		b.unconfirmed, ok = b.unconfirmed.sub(value)
	case bucketLocked:
		b.locked, ok = b.locked.sub(value)
	}
	if !ok {
		return errors.New("utxo balance index value underflow")
	}
	b.count--
	return nil
}

func (b accountAssetBalance) domainBalance() *domain.Balance {
	return &domain.Balance{
		Confirmed:   b.confirmed.saturateUint64(),
		Unconfirmed: b.unconfirmed.saturateUint64(),
		Locked:      b.locked.saturateUint64(),
	}
}

func (b accountAssetBalance) encode() []byte {
	buf := make([]byte, accountBalanceSize)
	binary.BigEndian.PutUint64(buf[0:8], b.confirmed.hi)
	binary.BigEndian.PutUint64(buf[8:16], b.confirmed.lo)
	binary.BigEndian.PutUint64(buf[16:24], b.unconfirmed.hi)
	binary.BigEndian.PutUint64(buf[24:32], b.unconfirmed.lo)
	binary.BigEndian.PutUint64(buf[32:40], b.locked.hi)
	binary.BigEndian.PutUint64(buf[40:48], b.locked.lo)
	binary.BigEndian.PutUint64(buf[48:56], b.count)
	return buf
}

func decodeAccountAssetBalance(raw []byte) (accountAssetBalance, error) {
	if len(raw) != accountBalanceSize {
		return accountAssetBalance{}, fmt.Errorf(
			"corrupt account balance entry: got %d bytes, want %d", len(raw), accountBalanceSize,
		)
	}
	return accountAssetBalance{
		confirmed: uint128{
			hi: binary.BigEndian.Uint64(raw[0:8]),
			lo: binary.BigEndian.Uint64(raw[8:16]),
		},
		unconfirmed: uint128{
			hi: binary.BigEndian.Uint64(raw[16:24]),
			lo: binary.BigEndian.Uint64(raw[24:32]),
		},
		locked: uint128{
			hi: binary.BigEndian.Uint64(raw[32:40]),
			lo: binary.BigEndian.Uint64(raw[40:48]),
		},
		count: binary.BigEndian.Uint64(raw[48:56]),
	}, nil
}

func accountBalancePrefixOf(account string) []byte {
	b := make([]byte, len(accountBalancePrefix)+4+len(account))
	n := copy(b, accountBalancePrefix)
	binary.BigEndian.PutUint32(b[n:], uint32(len(account)))
	copy(b[n+4:], account)
	return b
}

func accountBalanceKey(account, asset string) []byte {
	prefix := accountBalancePrefixOf(account)
	b := make([]byte, len(prefix)+len(asset))
	n := copy(b, prefix)
	copy(b[n:], asset)
	return b
}

func getAccountAssetBalance(tx *badger.Txn, key []byte) (accountAssetBalance, bool, error) {
	item, err := tx.Get(key)
	if errors.Is(err, badger.ErrKeyNotFound) {
		return accountAssetBalance{}, false, nil
	}
	if err != nil {
		return accountAssetBalance{}, false, err
	}
	var entry accountAssetBalance
	if err := item.Value(func(val []byte) error {
		var decErr error
		entry, decErr = decodeAccountAssetBalance(val)
		return decErr
	}); err != nil {
		return accountAssetBalance{}, false, err
	}
	return entry, true, nil
}

// balanceUtxo applies the state transition from `was` (nil for inserts) to `utxo`
// to the materialized per-account balance entries within `tx`.
func balanceUtxo(tx *badger.Txn, was, utxo *domain.Utxo) error {
	oldBucket := utxoBalanceBucket(was)
	newBucket := utxoBalanceBucket(utxo)
	if oldBucket == bucketNone && newBucket == bucketNone {
		return nil
	}

	if oldBucket != bucketNone && newBucket != bucketNone &&
		was.AccountName == utxo.AccountName && was.Asset == utxo.Asset {
		if oldBucket == newBucket && was.Value == utxo.Value {
			return nil
		}
		key := accountBalanceKey(utxo.AccountName, utxo.Asset)
		entry, found, err := getAccountAssetBalance(tx, key)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf(
				"utxo balance index missing entry for account %q asset %q",
				utxo.AccountName, utxo.Asset,
			)
		}
		if err := entry.subBucket(oldBucket, was.Value); err != nil {
			return fmt.Errorf("account %q asset %q: %w", utxo.AccountName, utxo.Asset, err)
		}
		entry.addBucket(newBucket, utxo.Value)
		return tx.Set(key, entry.encode())
	}

	if oldBucket != bucketNone {
		oldKey := accountBalanceKey(was.AccountName, was.Asset)
		entry, found, err := getAccountAssetBalance(tx, oldKey)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf(
				"utxo balance index missing entry for account %q asset %q",
				was.AccountName, was.Asset,
			)
		}
		if err := entry.subBucket(oldBucket, was.Value); err != nil {
			return fmt.Errorf("account %q asset %q: %w", was.AccountName, was.Asset, err)
		}
		if entry.count == 0 {
			if err := tx.Delete(oldKey); err != nil {
				return err
			}
		} else if err := tx.Set(oldKey, entry.encode()); err != nil {
			return err
		}
	}

	if newBucket != bucketNone {
		newKey := accountBalanceKey(utxo.AccountName, utxo.Asset)
		entry, _, err := getAccountAssetBalance(tx, newKey)
		if err != nil {
			return err
		}
		entry.addBucket(newBucket, utxo.Value)
		if err := tx.Set(newKey, entry.encode()); err != nil {
			return err
		}
	}

	return nil
}

// accumulateBalance adds `u`'s contribution into `balances` during a rebuild pass.
func accumulateBalance(balances map[accountAssetKey]accountAssetBalance, u *domain.Utxo) {
	bucket := utxoBalanceBucket(u)
	if bucket == bucketNone {
		return
	}
	k := accountAssetKey{account: u.AccountName, asset: u.Asset}
	entry := balances[k]
	entry.addBucket(bucket, u.Value)
	balances[k] = entry
}

func parseAccountIndexKey(k []byte) (string, domain.UtxoKey, bool) {
	if !bytes.HasPrefix(k, accountIndexPrefix) {
		return "", domain.UtxoKey{}, false
	}
	rest := k[len(accountIndexPrefix):]
	sep := bytes.IndexByte(rest, 0)
	if sep < 0 {
		return "", domain.UtxoKey{}, false
	}
	account := string(rest[:sep])
	key, ok := utxoKeyOfIndexKey(k, k[:len(accountIndexPrefix)+sep+1])
	return account, key, ok
}

// readAccountBalance reads `account`'s materialized asset balances in O(assets) time,
// independent of how many unspent coins the account holds.
func (r *utxoRepository) readAccountBalance(
	ctx context.Context, account string,
) (map[string]*domain.Balance, error) {
	if r.initErr != nil {
		return nil, r.initErr
	}
	done, err := r.reads.take(ctx)
	if err != nil {
		return nil, err
	}
	defer done()

	balance := make(map[string]*domain.Balance)
	read := func(tx *badger.Txn) error {
		prefix := accountBalancePrefixOf(account)
		opts := badger.DefaultIteratorOptions
		opts.Prefix = prefix
		it := tx.NewIterator(opts)
		defer it.Close()

		i := 0
		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			if i%readCheckEvery == 0 {
				if err := ctx.Err(); err != nil {
					return err
				}
			}
			i++
			item := it.Item()
			asset := string(item.Key()[len(prefix):])
			var entry accountAssetBalance
			if err := item.Value(func(val []byte) error {
				var decErr error
				entry, decErr = decodeAccountAssetBalance(val)
				return decErr
			}); err != nil {
				return err
			}
			if entry.count == 0 {
				continue
			}
			balance[asset] = entry.domainBalance()
		}
		return nil
	}

	if tx, ok := ctx.Value("tx").(*badger.Txn); ok {
		if err := read(tx); err != nil {
			return nil, err
		}
		return balance, nil
	}
	if err := r.store.Badger().View(read); err != nil {
		return nil, err
	}
	return balance, nil
}

// ensureAccountBalances builds materialized per-account balances once for a store that
// already has the unspent-coin index but does not yet have the balance marker.
func (r *utxoRepository) ensureAccountBalances() error {
	db := r.store.Badger()
	err := db.View(func(tx *badger.Txn) error {
		_, err := tx.Get(accountBalanceMarker)
		return err
	})
	if err == nil {
		return nil
	}
	if !errors.Is(err, badger.ErrKeyNotFound) {
		return err
	}

	start := time.Now()
	log.Infof("utxo repository: computing each account's balance, once for this store")
	// Delete the balance marker durably before dropping prefix data so a crash mid-drop
	// can never leave a surviving marker over partially dropped entries.
	if err := db.Update(func(tx *badger.Txn) error {
		return tx.Delete(accountBalanceMarker)
	}); err != nil {
		return err
	}
	if !db.Opts().InMemory {
		if err := db.Sync(); err != nil {
			return err
		}
	}
	if err := db.DropPrefix(accountBalancePrefix); err != nil {
		return err
	}

	balances := make(map[accountAssetKey]accountAssetBalance)
	var unspent int
	ctx := context.Background()
	if err := db.View(func(tx *badger.Txn) error {
		opts := badger.DefaultIteratorOptions
		opts.PrefetchValues = false
		opts.Prefix = accountIndexPrefix
		it := tx.NewIterator(opts)
		defer it.Close()

		for it.Seek(accountIndexPrefix); it.ValidForPrefix(accountIndexPrefix); it.Next() {
			account, key, ok := parseAccountIndexKey(it.Item().Key())
			if !ok {
				continue
			}
			u, err := r.accountCoinAt(ctx, tx, key)
			if err != nil {
				return err
			}
			if u == nil || u.IsSpent() || u.AccountName != account {
				continue
			}
			unspent++
			accumulateBalance(balances, u)
		}
		return nil
	}); err != nil {
		return err
	}

	batch := db.NewWriteBatch()
	defer batch.Cancel()
	for k, entry := range balances {
		if entry.count == 0 {
			continue
		}
		if err := batch.Set(accountBalanceKey(k.account, k.asset), entry.encode()); err != nil {
			return err
		}
	}
	if err := batch.Flush(); err != nil {
		return err
	}
	if !db.Opts().InMemory {
		if err := db.Sync(); err != nil {
			return err
		}
	}
	if err := db.Update(func(tx *badger.Txn) error {
		return tx.Set(accountBalanceMarker, []byte(time.Now().UTC().Format(time.RFC3339)))
	}); err != nil {
		return err
	}

	took := time.Since(start)
	log.Infof("utxo repository: computed %d account-asset balances from %d unspent coins in %s",
		len(balances), unspent, took.Round(time.Millisecond))
	return nil
}
