package dbbadger_test

import (
	"bytes"
	"context"
	"encoding/gob"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	dbbadger "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/badger"
	"github.com/dgraph-io/badger/v4"
	"github.com/dgraph-io/badger/v4/options"
	"github.com/stretchr/testify/require"
	"github.com/timshannon/badgerhold/v4"
)

func writeLegacyWalletStateFile(t *testing.T, path string, w *domain.Wallet) {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, gob.NewEncoder(&buf).Encode(w))
	require.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))
}

func countPrefixKeysOnDisk(t *testing.T, walletDir string, prefix []byte) int {
	t.Helper()
	db, err := badger.Open(badger.DefaultOptions(walletDir).WithLogger(nil).WithCompression(options.ZSTD))
	require.NoError(t, err)
	defer db.Close()
	count := 0
	require.NoError(t, db.View(func(tx *badger.Txn) error {
		opts := badger.DefaultIteratorOptions
		opts.PrefetchValues = false
		opts.Prefix = prefix
		it := tx.NewIterator(opts)
		defer it.Close()
		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			count++
		}
		return nil
	}))
	return count
}

// Migrating a legacy multi-account wallet.state (even when a stale legacy badgerhold
// "wallet" key also exists) preserves every account, label, xpub, blinding key, script,
// derivation path, and next index byte-for-byte, archives wallet.state to
// wallet.state.migrated, removes the stale badgerhold key, and never recreates
// wallet.state on subsequent derivations.
func TestMigrationFromLegacyWalletStatePreservesAllDataAndTakesPrecedenceOverStaleBadgerKey(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	// Build a stale older wallet in badgerhold ("wallet" key) with only 1 account.
	stale := newTestWallet(t)
	require.NoError(t, stale.Unlock("password"))
	_, err := stale.CreateAccount("stale-only", 1, false)
	require.NoError(t, err)
	bh, err := badgerhold.Open(badgerhold.Options{
		Encoder: badgerhold.DefaultEncode,
		Decoder: badgerhold.DefaultDecode,
		Options: badger.DefaultOptions(filepath.Join(dir, "wallet")).WithLogger(nil).WithCompression(options.ZSTD),
	})
	require.NoError(t, err)
	require.NoError(t, bh.Insert("wallet", *stale))
	require.NoError(t, bh.Close())

	// Build the authoritative legacy wallet.state with multiple accounts, external +
	// internal addresses, unconfidential flag, custom labels, and a deleted-account gap.
	legacy := newTestWallet(t)
	require.NoError(t, legacy.Unlock("password"))
	acc0, err := legacy.CreateAccount("maker-alpha", 100, false)
	require.NoError(t, err)
	acc1, err := legacy.CreateAccount("maker-deleted", 150, false)
	require.NoError(t, err)
	acc2, err := legacy.CreateAccount("maker-beta", 200, true)
	require.NoError(t, err)

	for i := 0; i < 12; i++ {
		_, err := legacy.DeriveNextExternalAddressForAccount("maker-alpha")
		require.NoError(t, err)
	}
	for i := 0; i < 7; i++ {
		_, err := legacy.DeriveNextInternalAddressForAccount("maker-alpha")
		require.NoError(t, err)
	}
	for i := 0; i < 5; i++ {
		_, err := legacy.DeriveNextExternalAddressForAccount("maker-beta")
		require.NoError(t, err)
	}
	for i := 0; i < 4; i++ {
		_, err := legacy.DeriveNextInternalAddressForAccount("maker-beta")
		require.NoError(t, err)
	}
	require.NoError(t, legacy.DeleteAccount(acc1.Namespace))

	wantAlphaAddrs, err := legacy.AllDerivedAddressesForAccount("maker-alpha")
	require.NoError(t, err)
	wantBetaAddrs, err := legacy.AllDerivedAddressesForAccount("maker-beta")
	require.NoError(t, err)
	wantAlphaMBK, err := acc0.GetMasterBlindingKey()
	require.NoError(t, err)
	wantBetaMBK, err := acc2.GetMasterBlindingKey()
	require.NoError(t, err)

	statePath := filepath.Join(dir, "wallet.state")
	writeLegacyWalletStateFile(t, statePath, legacy)

	// Open with NewRepoManager -> triggers one-time migration.
	rm, err := dbbadger.NewRepoManager(dir, nil)
	require.NoError(t, err)
	repo := rm.WalletRepository()
	require.NoError(t, repo.UnlockWallet(ctx, "password"))

	// Legacy wallet.state is archived to wallet.state.migrated.
	_, err = os.Stat(statePath)
	require.True(t, os.IsNotExist(err), "wallet.state should be renamed after migration commits")
	_, err = os.Stat(statePath + ".migrated")
	require.NoError(t, err, "wallet.state.migrated backup should exist")

	got, err := repo.GetWallet(ctx)
	require.NoError(t, err)
	require.Equal(t, legacy.EncryptedMnemonic, got.EncryptedMnemonic)
	require.Equal(t, legacy.PasswordHash, got.PasswordHash)
	require.Equal(t, legacy.BirthdayBlockHeight, got.BirthdayBlockHeight)
	require.Equal(t, legacy.RootPath, got.RootPath)
	require.Equal(t, legacy.NetworkName, got.NetworkName)
	require.Equal(t, legacy.NextAccountIndex, got.NextAccountIndex)
	require.Len(t, got.Accounts, 2)

	// Stale badgerhold-only account must NOT have been migrated.
	_, err = got.GetAccount("stale-only")
	require.ErrorIs(t, err, domain.ErrAccountNotFound)
	_, err = got.GetAccount("maker-deleted")
	require.ErrorIs(t, err, domain.ErrAccountNotFound)

	gotAlpha, err := got.GetAccount("maker-alpha")
	require.NoError(t, err)
	require.Equal(t, acc0.AccountInfo, gotAlpha.AccountInfo)
	require.Equal(t, acc0.Index, gotAlpha.Index)
	require.Equal(t, acc0.BirthdayBlock, gotAlpha.BirthdayBlock)
	require.Equal(t, acc0.NextExternalIndex, gotAlpha.NextExternalIndex)
	require.Equal(t, acc0.NextInternalIndex, gotAlpha.NextInternalIndex)
	require.Equal(t, acc0.Unconf, gotAlpha.Unconf)
	require.Equal(t, acc0.DerivationPathByScript, gotAlpha.DerivationPathByScript)

	gotBeta, err := got.GetAccount("maker-beta")
	require.NoError(t, err)
	require.Equal(t, acc2.AccountInfo, gotBeta.AccountInfo)
	require.Equal(t, acc2.Index, gotBeta.Index)
	require.Equal(t, acc2.BirthdayBlock, gotBeta.BirthdayBlock)
	require.Equal(t, acc2.NextExternalIndex, gotBeta.NextExternalIndex)
	require.Equal(t, acc2.NextInternalIndex, gotBeta.NextInternalIndex)
	require.Equal(t, acc2.Unconf, gotBeta.Unconf)
	require.Equal(t, acc2.DerivationPathByScript, gotBeta.DerivationPathByScript)

	gotAlphaAddrs, err := got.AllDerivedAddressesForAccount("maker-alpha")
	require.NoError(t, err)
	require.Equal(t, wantAlphaAddrs, gotAlphaAddrs)
	gotBetaAddrs, err := got.AllDerivedAddressesForAccount("maker-beta")
	require.NoError(t, err)
	require.Equal(t, wantBetaAddrs, gotBetaAddrs)

	gotAlphaMBK, err := gotAlpha.GetMasterBlindingKey()
	require.NoError(t, err)
	require.Equal(t, wantAlphaMBK, gotAlphaMBK)
	gotBetaMBK, err := gotBeta.GetMasterBlindingKey()
	require.NoError(t, err)
	require.Equal(t, wantBetaMBK, gotBetaMBK)

	// Derive new external & internal addresses after migration: indices increment cleanly
	// and wallet.state is never recreated.
	nextAlphaExt, err := repo.DeriveNextExternalAddressesForAccount(ctx, "maker-alpha", 2)
	require.NoError(t, err)
	require.Len(t, nextAlphaExt, 2)
	require.Equal(t, "0'/0/12", nextAlphaExt[0].DerivationPath)
	require.Equal(t, "0'/0/13", nextAlphaExt[1].DerivationPath)

	nextBetaInt, err := repo.DeriveNextInternalAddressesForAccount(ctx, "maker-beta", 2)
	require.NoError(t, err)
	require.Len(t, nextBetaInt, 2)
	require.Equal(t, "2'/1/4", nextBetaInt[0].DerivationPath)
	require.Equal(t, "2'/1/5", nextBetaInt[1].DerivationPath)

	_, err = os.Stat(statePath)
	require.True(t, os.IsNotExist(err), "subsequent derivations must not recreate wallet.state")
	rm.Close()

	// Verify legacy badgerhold key was removed and exact per-key counts exist on disk.
	walletDir := filepath.Join(dir, "wallet")
	require.Equal(t, 0, countPrefixKeysOnDisk(t, walletDir, []byte("bh_")), "legacy badgerhold key should be removed")
	require.Equal(t, 1, countPrefixKeysOnDisk(t, walletDir, []byte("_wallet:v1:meta")))
	require.Equal(t, 2, countPrefixKeysOnDisk(t, walletDir, []byte("_wallet:v1:acct:")))
	require.Equal(t, 12+7+5+4+2+2, countPrefixKeysOnDisk(t, walletDir, []byte("_wallet:v1:addr:")))

	// Reopen and verify full durability of both migrated and post-migration derivations.
	rm2, err := dbbadger.NewRepoManager(dir, nil)
	require.NoError(t, err)
	defer rm2.Close()
	require.NoError(t, rm2.WalletRepository().UnlockWallet(ctx, "password"))
	reopened, err := rm2.WalletRepository().GetWallet(ctx)
	require.NoError(t, err)

	reAlpha, err := reopened.GetAccount("maker-alpha")
	require.NoError(t, err)
	require.Equal(t, uint(14), reAlpha.NextExternalIndex)
	require.Equal(t, uint(7), reAlpha.NextInternalIndex)
	for _, a := range nextAlphaExt {
		require.Equal(t, a.DerivationPath, reAlpha.DerivationPathByScript[a.Script])
	}

	reBeta, err := reopened.GetAccount("maker-beta")
	require.NoError(t, err)
	require.Equal(t, uint(5), reBeta.NextExternalIndex)
	require.Equal(t, uint(6), reBeta.NextInternalIndex)
	for _, a := range nextBetaInt {
		require.Equal(t, a.DerivationPath, reBeta.DerivationPathByScript[a.Script])
	}
}

// Crash recovery during migration:
// 1. Crash BEFORE _wallet:v1:meta commits leaves partial per-key entries: next open
//    wipes the partial entries and cleanly completes migration from wallet.state.
// 2. Crash AFTER _wallet:v1:meta commits BEFORE wallet.state is renamed: next open
//    keeps the committed per-key state (never overwriting from older wallet.state) and
//    archives wallet.state.
func TestMigrationCrashRecoveryIsIdempotent(t *testing.T) {
	ctx := context.Background()

	t.Run("interrupted_before_meta_commit", func(t *testing.T) {
		dir := t.TempDir()
		legacy := newTestWallet(t)
		require.NoError(t, legacy.Unlock("password"))
		_, err := legacy.CreateAccount("real-acc", 1, false)
		require.NoError(t, err)
		addr, err := legacy.DeriveNextExternalAddressForAccount("real-acc")
		require.NoError(t, err)

		// Pre-populate partial/corrupt keys WITHOUT _wallet:v1:meta (simulating SIGKILL mid-migration).
		db, err := badger.Open(badger.DefaultOptions(filepath.Join(dir, "wallet")).WithLogger(nil).WithCompression(options.ZSTD))
		require.NoError(t, err)
		require.NoError(t, db.Update(func(tx *badger.Txn) error {
			if err := tx.Set([]byte("_wallet:v1:acct:ghost-account"), []byte("partial")); err != nil {
				return err
			}
			return tx.Set([]byte("_wallet:v1:addr:ghost-account\x00deadbeef"), []byte("99'/0/0"))
		}))
		require.NoError(t, db.Close())

		writeLegacyWalletStateFile(t, filepath.Join(dir, "wallet.state"), legacy)

		rm, err := dbbadger.NewRepoManager(dir, nil)
		require.NoError(t, err)
		defer rm.Close()
		require.NoError(t, rm.WalletRepository().UnlockWallet(ctx, "password"))
		w, err := rm.WalletRepository().GetWallet(ctx)
		require.NoError(t, err)
		require.Len(t, w.Accounts, 1)
		acc, err := w.GetAccount("real-acc")
		require.NoError(t, err)
		require.Equal(t, uint(1), acc.NextExternalIndex)
		require.Equal(t, addr.DerivationPath, acc.DerivationPathByScript[addr.Script])
	})

	t.Run("interrupted_after_meta_commit_before_rename", func(t *testing.T) {
		dir := t.TempDir()
		rm, err := dbbadger.NewRepoManager(dir, nil)
		require.NoError(t, err)
		repo := rm.WalletRepository()
		require.NoError(t, repo.CreateWallet(ctx, newTestWallet(t)))
		require.NoError(t, repo.UnlockWallet(ctx, "password"))
		_, err = repo.CreateAccount(ctx, "current", 1, false)
		require.NoError(t, err)
		_, err = repo.DeriveNextExternalAddressesForAccount(ctx, "current", 5)
		require.NoError(t, err)
		rm.Close()

		// Place an older wallet.state alongside the already-migrated Badger store.
		older := newTestWallet(t)
		require.NoError(t, older.Unlock("password"))
		_, err = older.CreateAccount("older-stale", 1, false)
		require.NoError(t, err)
		statePath := filepath.Join(dir, "wallet.state")
		writeLegacyWalletStateFile(t, statePath, older)

		rm2, err := dbbadger.NewRepoManager(dir, nil)
		require.NoError(t, err)
		defer rm2.Close()
		require.NoError(t, rm2.WalletRepository().UnlockWallet(ctx, "password"))
		w, err := rm2.WalletRepository().GetWallet(ctx)
		require.NoError(t, err)
		acc, err := w.GetAccount("current")
		require.NoError(t, err, "committed per-key state must not be overwritten by older wallet.state")
		require.Equal(t, uint(5), acc.NextExternalIndex)
		_, err = w.GetAccount("older-stale")
		require.ErrorIs(t, err, domain.ErrAccountNotFound)
		_, err = os.Stat(statePath)
		require.True(t, os.IsNotExist(err), "stale wallet.state should be archived")
		_, err = os.Stat(statePath + ".migrated")
		require.NoError(t, err)
	})

	t.Run("corrupt_wallet_state_fails_open", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "wallet.state"), []byte("not-a-valid-gob"), 0o600))
		_, err := dbbadger.NewRepoManager(dir, nil)
		require.Error(t, err, "corrupt wallet.state must fail startup rather than silently losing data")
	})
}

// Deleting an account cleans up its metadata key and every per-address key so no
// orphaned address keys leak in BadgerDB.
func TestDeleteAccountRemovesAllPerAddressKeys(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	rm, err := dbbadger.NewRepoManager(dir, nil)
	require.NoError(t, err)
	repo := rm.WalletRepository()
	require.NoError(t, repo.CreateWallet(ctx, newTestWallet(t)))
	require.NoError(t, repo.UnlockWallet(ctx, "password"))

	keepInfo, err := repo.CreateAccount(ctx, "keep", 1, false)
	require.NoError(t, err)
	dropInfo, err := repo.CreateAccount(ctx, "drop", 1, false)
	require.NoError(t, err)

	_, err = repo.DeriveNextExternalAddressesForAccount(ctx, "keep", 4)
	require.NoError(t, err)
	_, err = repo.DeriveNextInternalAddressesForAccount(ctx, "keep", 3)
	require.NoError(t, err)
	_, err = repo.DeriveNextExternalAddressesForAccount(ctx, "drop", 25)
	require.NoError(t, err)
	_, err = repo.DeriveNextInternalAddressesForAccount(ctx, "drop", 15)
	require.NoError(t, err)

	require.NoError(t, repo.DeleteAccount(ctx, "drop"))
	rm.Close()

	walletDir := filepath.Join(dir, "wallet")
	require.Equal(t, 0, countPrefixKeysOnDisk(t, walletDir, []byte("_wallet:v1:acct:"+dropInfo.Namespace)))
	require.Equal(t, 0, countPrefixKeysOnDisk(t, walletDir, []byte("_wallet:v1:addr:"+dropInfo.Namespace+"\x00")))
	require.Equal(t, 1, countPrefixKeysOnDisk(t, walletDir, []byte("_wallet:v1:acct:"+keepInfo.Namespace)))
	require.Equal(t, 7, countPrefixKeysOnDisk(t, walletDir, []byte("_wallet:v1:addr:"+keepInfo.Namespace+"\x00")))

	rm2, err := dbbadger.NewRepoManager(dir, nil)
	require.NoError(t, err)
	defer rm2.Close()
	require.NoError(t, rm2.WalletRepository().UnlockWallet(ctx, "password"))
	w, err := rm2.WalletRepository().GetWallet(ctx)
	require.NoError(t, err)
	_, err = w.GetAccount("drop")
	require.ErrorIs(t, err, domain.ErrAccountNotFound)
	keepAcc, err := w.GetAccount("keep")
	require.NoError(t, err)
	require.Equal(t, uint(4), keepAcc.NextExternalIndex)
	require.Equal(t, uint(3), keepAcc.NextInternalIndex)
	require.Len(t, keepAcc.DerivationPathByScript, 7)
}

// Compacting the wallet BadgerDB (copying only the latest live version of each key, as
// ocean-compact does) preserves every account, index, script, and blinding key.
func TestOceanCompactPreservesPerKeyWalletStore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	rm, err := dbbadger.NewRepoManager(dir, nil)
	require.NoError(t, err)
	repo := rm.WalletRepository()
	require.NoError(t, repo.CreateWallet(ctx, newTestWallet(t)))
	require.NoError(t, repo.UnlockWallet(ctx, "password"))
	_, err = repo.CreateAccount(ctx, "a", 1, false)
	require.NoError(t, err)
	_, err = repo.CreateAccount(ctx, "b", 2, true)
	require.NoError(t, err)
	_, err = repo.DeriveNextExternalAddressesForAccount(ctx, "a", 10)
	require.NoError(t, err)
	_, err = repo.DeriveNextInternalAddressesForAccount(ctx, "a", 5)
	require.NoError(t, err)
	_, err = repo.DeriveNextExternalAddressesForAccount(ctx, "b", 6)
	require.NoError(t, err)
	require.NoError(t, repo.UpdateWallet(ctx, func(w *domain.Wallet) (*domain.Wallet, error) {
		return w, w.SetLabelForAccount("a", "a-renamed")
	}))
	before, err := repo.GetWallet(ctx)
	require.NoError(t, err)
	wantA, err := before.AllDerivedAddressesForAccount("a-renamed")
	require.NoError(t, err)
	wantB, err := before.AllDerivedAddressesForAccount("b")
	require.NoError(t, err)
	rm.Close()

	// Compact wallet dir using the exact copyLatest pattern from cmd/ocean-compact.
	src := filepath.Join(dir, "wallet")
	dst := filepath.Join(dir, "wallet.compact")
	inDB, err := badger.Open(badger.DefaultOptions(src).WithLogger(nil).WithCompression(options.ZSTD))
	require.NoError(t, err)
	outDB, err := badger.Open(badger.DefaultOptions(dst).WithLogger(nil).WithCompression(options.ZSTD))
	require.NoError(t, err)
	wb := outDB.NewWriteBatch()
	require.NoError(t, inDB.View(func(txn *badger.Txn) error {
		it := txn.NewIterator(badger.DefaultIteratorOptions)
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			item := it.Item()
			v, err := item.ValueCopy(nil)
			if err != nil {
				return err
			}
			e := badger.NewEntry(item.KeyCopy(nil), v).WithMeta(item.UserMeta())
			if exp := item.ExpiresAt(); exp > 0 {
				e.ExpiresAt = exp
			}
			if err := wb.SetEntry(e); err != nil {
				return err
			}
		}
		return nil
	}))
	require.NoError(t, wb.Flush())
	require.NoError(t, inDB.Close())
	require.NoError(t, outDB.Close())

	require.NoError(t, os.RemoveAll(src))
	require.NoError(t, os.Rename(dst, src))

	rm2, err := dbbadger.NewRepoManager(dir, nil)
	require.NoError(t, err)
	defer rm2.Close()
	require.NoError(t, rm2.WalletRepository().UnlockWallet(ctx, "password"))
	after, err := rm2.WalletRepository().GetWallet(ctx)
	require.NoError(t, err)
	gotA, err := after.AllDerivedAddressesForAccount("a-renamed")
	require.NoError(t, err)
	gotB, err := after.AllDerivedAddressesForAccount("b")
	require.NoError(t, err)
	require.Equal(t, wantA, gotA)
	require.Equal(t, wantB, gotB)
}

// Concurrent external and internal derivations across multiple accounts produce zero
// duplicates, lose zero indices, pass -race cleanly, and persist identically across reopen.
func TestConcurrentMultiAccountDerivationsNoDuplicatesOrLostIndices(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	rm, err := dbbadger.NewRepoManager(dir, nil)
	require.NoError(t, err)
	repo := rm.WalletRepository()
	require.NoError(t, repo.CreateWallet(ctx, newTestWallet(t)))
	require.NoError(t, repo.UnlockWallet(ctx, "password"))

	const (
		numAccounts = 6
		perWorker   = 10
	)
	for i := 0; i < numAccounts; i++ {
		_, err := repo.CreateAccount(ctx, fmt.Sprintf("acct-%d", i), 1, false)
		require.NoError(t, err)
	}

	var (
		mu      sync.Mutex
		seenExt = make(map[string]map[string]struct{})
		seenInt = make(map[string]map[string]struct{})
		wg      sync.WaitGroup
	)
	for i := 0; i < numAccounts; i++ {
		name := fmt.Sprintf("acct-%d", i)
		seenExt[name] = make(map[string]struct{})
		seenInt[name] = make(map[string]struct{})
	}

	for i := 0; i < numAccounts; i++ {
		name := fmt.Sprintf("acct-%d", i)
		// 2 external workers + 2 internal workers + 1 reader per account.
		for w := 0; w < 2; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for k := 0; k < perWorker; k++ {
					addrs, err := repo.DeriveNextExternalAddressesForAccount(ctx, name, 1)
					require.NoError(t, err)
					require.Len(t, addrs, 1)
					mu.Lock()
					_, dup := seenExt[name][addrs[0].Script]
					require.False(t, dup, "duplicate external script derived for %s: %s", name, addrs[0].Script)
					seenExt[name][addrs[0].Script] = struct{}{}
					mu.Unlock()
				}
			}()

			wg.Add(1)
			go func() {
				defer wg.Done()
				for k := 0; k < perWorker; k++ {
					addrs, err := repo.DeriveNextInternalAddressesForAccount(ctx, name, 1)
					require.NoError(t, err)
					require.Len(t, addrs, 1)
					mu.Lock()
					_, dup := seenInt[name][addrs[0].Script]
					require.False(t, dup, "duplicate internal script derived for %s: %s", name, addrs[0].Script)
					seenInt[name][addrs[0].Script] = struct{}{}
					mu.Unlock()
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := 0; k < perWorker*2; k++ {
				w, err := repo.GetWallet(ctx)
				require.NoError(t, err)
				acc, err := w.GetAccount(name)
				require.NoError(t, err)
				// Actively iterate DerivationPathByScript concurrently with writers to
				// verify View() copy-on-write safety under -race.
				for script, p := range acc.DerivationPathByScript {
					require.NotEmpty(t, script)
					require.NotEmpty(t, p)
				}
			}
		}()
	}
	wg.Wait()
	rm.Close()

	rm2, err := dbbadger.NewRepoManager(dir, nil)
	require.NoError(t, err)
	defer rm2.Close()
	require.NoError(t, rm2.WalletRepository().UnlockWallet(ctx, "password"))
	w, err := rm2.WalletRepository().GetWallet(ctx)
	require.NoError(t, err)
	for i := 0; i < numAccounts; i++ {
		name := fmt.Sprintf("acct-%d", i)
		acc, err := w.GetAccount(name)
		require.NoError(t, err)
		require.Equal(t, uint(2*perWorker), acc.NextExternalIndex, "lost external index for %s", name)
		require.Equal(t, uint(2*perWorker), acc.NextInternalIndex, "lost internal index for %s", name)
		require.Len(t, acc.DerivationPathByScript, 4*perWorker)
		for script := range seenExt[name] {
			require.Contains(t, acc.DerivationPathByScript, script)
		}
		for script := range seenInt[name] {
			require.Contains(t, acc.DerivationPathByScript, script)
		}
	}
}

// Performance sanity check: deriving addresses on a wallet that already holds thousands of
// addresses across many accounts writes O(1) keys per derivation and stays fast regardless
// of total wallet size.
func TestDerivePerformanceStaysConstantWithThousandsOfAddresses(t *testing.T) {
	ctx := context.Background()

	// Seed a large legacy wallet with 20 accounts x 500 addresses = 10,000 addresses
	// (using synthetic script->path entries to seed rapidly without 10k PBKDF2 calls).
	largeDir := t.TempDir()
	largeWallet := newTestWallet(t)
	require.NoError(t, largeWallet.Unlock("password"))
	for a := 0; a < 20; a++ {
		acc, err := largeWallet.CreateAccount(fmt.Sprintf("maker-%d", a), 1, false)
		require.NoError(t, err)
		for idx := 0; idx < 500; idx++ {
			script := fmt.Sprintf("0014%08x%032x", a, idx)
			acc.DerivationPathByScript[script] = fmt.Sprintf("%d'/0/%d", acc.Index, idx)
		}
		acc.NextExternalIndex = 500
	}
	writeLegacyWalletStateFile(t, filepath.Join(largeDir, "wallet.state"), largeWallet)

	rmLarge, err := dbbadger.NewRepoManager(largeDir, nil)
	require.NoError(t, err)
	defer rmLarge.Close()
	repoLarge := rmLarge.WalletRepository()
	require.NoError(t, repoLarge.UnlockWallet(ctx, "password"))

	// Warm the cache (as the running daemon does).
	_, err = repoLarge.GetWallet(ctx)
	require.NoError(t, err)

	// Measure 25 derivations on the 10,000-address wallet.
	const sampleN = 25
	startLarge := time.Now()
	for i := 0; i < sampleN; i++ {
		_, err := repoLarge.DeriveNextExternalAddressesForAccount(ctx, "maker-0", 1)
		require.NoError(t, err)
	}
	largeDur := time.Since(startLarge)

	// Compare against a tiny wallet (1 account, 0 existing addresses).
	smallDir := t.TempDir()
	rmSmall, err := dbbadger.NewRepoManager(smallDir, nil)
	require.NoError(t, err)
	defer rmSmall.Close()
	repoSmall := rmSmall.WalletRepository()
	require.NoError(t, repoSmall.CreateWallet(ctx, newTestWallet(t)))
	require.NoError(t, repoSmall.UnlockWallet(ctx, "password"))
	_, err = repoSmall.CreateAccount(ctx, "maker-0", 1, false)
	require.NoError(t, err)

	startSmall := time.Now()
	for i := 0; i < sampleN; i++ {
		_, err := repoSmall.DeriveNextExternalAddressesForAccount(ctx, "maker-0", 1)
		require.NoError(t, err)
	}
	smallDur := time.Since(startSmall)

	t.Logf("25 derivations: small (0 addrs)=%s, large (10,000 addrs)=%s", smallDur, largeDur)
	// Per-derivation cost on a 10,000-address wallet must remain well under 100ms
	// and stay within a modest multiple of the empty-wallet derivation time.
	require.Less(t, largeDur/sampleN, 100*time.Millisecond,
		"per-derivation latency on 10,000-address wallet too slow: %s", largeDur/sampleN)
	require.Less(t, largeDur, smallDur*5+250*time.Millisecond,
		"large wallet (%s) scaled disproportionately vs small wallet (%s)", largeDur, smallDur)
}

// UpdateWallet persists account creation, label changes, password changes,
// address derivations, and account deletions accurately across reopen.
func TestUpdateWalletMutationsPersistAcrossReopen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	rm, err := dbbadger.NewRepoManager(dir, nil)
	require.NoError(t, err)
	repo := rm.WalletRepository()
	require.NoError(t, repo.CreateWallet(ctx, newTestWallet(t)))
	require.NoError(t, repo.UnlockWallet(ctx, "password"))

	var derived *domain.AddressInfo
	require.NoError(t, repo.UpdateWallet(ctx, func(w *domain.Wallet) (*domain.Wallet, error) {
		if _, err := w.CreateAccount("a", 1, false); err != nil {
			return nil, err
		}
		if _, err := w.CreateAccount("temp", 1, false); err != nil {
			return nil, err
		}
		var err error
		derived, err = w.DeriveNextExternalAddressForAccount("a")
		if err != nil {
			return nil, err
		}
		if err := w.SetLabelForAccount("a", "a-updated"); err != nil {
			return nil, err
		}
		if err := w.DeleteAccount("temp"); err != nil {
			return nil, err
		}
		return w, nil
	}))

	require.NoError(t, repo.LockWallet(ctx, "password"))
	require.NoError(t, repo.UpdateWallet(ctx, func(w *domain.Wallet) (*domain.Wallet, error) {
		return w, w.ChangePassword("password", "new-password")
	}))
	rm.Close()

	rm2, err := dbbadger.NewRepoManager(dir, nil)
	require.NoError(t, err)
	defer rm2.Close()
	require.Error(t, rm2.WalletRepository().UnlockWallet(ctx, "password"))
	require.NoError(t, rm2.WalletRepository().UnlockWallet(ctx, "new-password"))

	w, err := rm2.WalletRepository().GetWallet(ctx)
	require.NoError(t, err)
	acc, err := w.GetAccount("a-updated")
	require.NoError(t, err)
	require.Equal(t, uint(1), acc.NextExternalIndex)
	require.Equal(t, derived.DerivationPath, acc.DerivationPathByScript[derived.Script])
	_, err = w.GetAccount("temp")
	require.ErrorIs(t, err, domain.ErrAccountNotFound)
}

// Reset clears the migration guard so restoring a legacy wallet.state into the
// same repository instance migrates cleanly on the next read.
func TestResetClearsMigratedFlag(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	rm, err := dbbadger.NewRepoManager(dir, nil)
	require.NoError(t, err)
	defer rm.Close()
	repo := rm.WalletRepository()
	require.NoError(t, repo.CreateWallet(ctx, newTestWallet(t)))
	require.NoError(t, repo.UnlockWallet(ctx, "password"))
	_, err = repo.CreateAccount(ctx, "before-reset", 1, false)
	require.NoError(t, err)

	rm.Reset()

	// Restore a legacy wallet.state into the reset store.
	restored := newTestWallet(t)
	require.NoError(t, restored.Unlock("password"))
	_, err = restored.CreateAccount("after-reset-legacy", 1, false)
	require.NoError(t, err)
	writeLegacyWalletStateFile(t, filepath.Join(dir, "wallet.state"), restored)

	w, err := repo.GetWallet(ctx)
	require.NoError(t, err)
	_, err = w.GetAccount("after-reset-legacy")
	require.NoError(t, err)
	_, err = w.GetAccount("before-reset")
	require.ErrorIs(t, err, domain.ErrAccountNotFound)
}

// Creating (restoring) and deleting an account with more than maxSingleTxnKeys
// (>10,000) addresses succeeds cleanly via the bulk WriteBatch paths with zero leaked keys.
func TestLargeCreateWalletAndDeleteAccountOverSingleTxnLimit(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	big := newTestWallet(t)
	require.NoError(t, big.Unlock("password"))
	acc, err := big.CreateAccount("huge", 1, false)
	require.NoError(t, err)
	const nAddrs = 10500
	for i := 0; i < nAddrs; i++ {
		script := fmt.Sprintf("0014%040x", i)
		acc.DerivationPathByScript[script] = fmt.Sprintf("0'/0/%d", i)
	}
	acc.NextExternalIndex = nAddrs

	rm, err := dbbadger.NewRepoManager(dir, nil)
	require.NoError(t, err)
	repo := rm.WalletRepository()
	require.NoError(t, repo.CreateWallet(ctx, big))
	require.NoError(t, repo.UnlockWallet(ctx, "password"))
	rm.Close()

	walletDir := filepath.Join(dir, "wallet")
	require.Equal(t, nAddrs, countPrefixKeysOnDisk(t, walletDir, []byte("_wallet:v1:addr:")))

	rm2, err := dbbadger.NewRepoManager(dir, nil)
	require.NoError(t, err)
	repo2 := rm2.WalletRepository()
	require.NoError(t, repo2.UnlockWallet(ctx, "password"))
	got, err := repo2.GetWallet(ctx)
	require.NoError(t, err)
	gotAcc, err := got.GetAccount("huge")
	require.NoError(t, err)
	require.Len(t, gotAcc.DerivationPathByScript, nAddrs)

	require.NoError(t, repo2.DeleteAccount(ctx, "huge"))
	rm2.Close()

	require.Equal(t, 0, countPrefixKeysOnDisk(t, walletDir, []byte("_wallet:v1:acct:")))
	require.Equal(t, 0, countPrefixKeysOnDisk(t, walletDir, []byte("_wallet:v1:addr:")))
}

func BenchmarkDeriveNextExternalAddressLargeWallet(b *testing.B) {
	ctx := context.Background()
	dir := b.TempDir()

	domain.MnemonicCypher = plainCypher{}
	domain.MnemonicStore = &memMnemonic{}
	mnemonic := []string{
		"leave", "dice", "fine", "decrease", "dune", "ribbon", "ocean", "earn",
		"lunar", "account", "silver", "admit", "cheap", "fringe", "disorder", "trade",
		"because", "trade", "steak", "clock", "grace", "video", "jacket", "equal",
	}
	w, err := domain.NewWallet(mnemonic, "password", "m/84'/1'", "sequentia-regtest", 1, nil)
	if err != nil {
		b.Fatal(err)
	}
	if err := w.Unlock("password"); err != nil {
		b.Fatal(err)
	}
	for a := 0; a < 20; a++ {
		acc, err := w.CreateAccount(fmt.Sprintf("maker-%d", a), 1, false)
		if err != nil {
			b.Fatal(err)
		}
		for idx := 0; idx < 500; idx++ {
			script := fmt.Sprintf("0014%08x%032x", a, idx)
			acc.DerivationPathByScript[script] = fmt.Sprintf("%d'/0/%d", acc.Index, idx)
		}
		acc.NextExternalIndex = 500
	}
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(w); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "wallet.state"), buf.Bytes(), 0o600); err != nil {
		b.Fatal(err)
	}

	rm, err := dbbadger.NewRepoManager(dir, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer rm.Close()
	repo := rm.WalletRepository()
	if err := repo.UnlockWallet(ctx, "password"); err != nil {
		b.Fatal(err)
	}
	if _, err := repo.GetWallet(ctx); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := repo.DeriveNextExternalAddressesForAccount(ctx, "maker-0", 1); err != nil {
			b.Fatal(err)
		}
	}
}
