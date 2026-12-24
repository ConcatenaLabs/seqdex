package dbbadger_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	dbbadger "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/badger"
	"github.com/aejkcs50/seqdex/wallet/pkg/seqnet"
	"github.com/dgraph-io/badger/v4"
	"github.com/stretchr/testify/require"
	"github.com/timshannon/badgerhold/v4"
)

func newTestWallet(t *testing.T) *domain.Wallet {
	domain.MnemonicCypher = plainCypher{}
	domain.MnemonicStore = &memMnemonic{}
	mnemonic := strings.Split("leave dice fine decrease dune ribbon ocean earn lunar account silver admit cheap fringe disorder trade because trade steak clock grace video jacket equal", " ")
	w, err := domain.NewWallet(mnemonic, "password", "m/84'/1'", seqnet.Regtest, 1, nil)
	require.NoError(t, err)
	return w
}

// On disk the wallet lives in per-key Badger records: an unlock or lock writes nothing,
// wallet.state is never created, and derivations persist across reopen.
func TestPerKeyWalletUnlockWritesNothingAndDerivationsPersist(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	rm, err := dbbadger.NewRepoManager(dir, nil)
	require.NoError(t, err)
	repo := rm.WalletRepository()
	require.NoError(t, repo.CreateWallet(ctx, newTestWallet(t)))
	require.NoError(t, repo.UnlockWallet(ctx, "password"))
	_, err = repo.CreateAccount(ctx, "acc", 1, false)
	require.NoError(t, err)

	state := filepath.Join(dir, "wallet.state")
	_, err = os.Stat(state)
	require.True(t, os.IsNotExist(err), "wallet.state must not be created for per-key stores")

	var writes atomic.Int64
	dbbadger.SetWalletWriteHook(repo, func() error {
		writes.Add(1)
		return nil
	})
	for i := 0; i < 50; i++ {
		require.NoError(t, repo.UnlockWallet(ctx, "password"))
	}
	require.Equal(t, int64(0), writes.Load(), "unlock must write nothing to storage")

	// A no-op UpdateWallet also writes nothing.
	require.NoError(t, repo.UpdateWallet(ctx, func(w *domain.Wallet) (*domain.Wallet, error) {
		return w, nil
	}))
	require.Equal(t, int64(0), writes.Load(), "no-op update must write nothing to storage")

	addrs, err := repo.DeriveNextExternalAddressesForAccount(ctx, "acc", 3)
	require.NoError(t, err)
	require.Len(t, addrs, 3)
	require.Equal(t, int64(1), writes.Load(), "a single derivation batch performs one write")

	_, err = os.Stat(state)
	require.True(t, os.IsNotExist(err), "deriving addresses must not create wallet.state")
	rm.Close()

	rm2, err := dbbadger.NewRepoManager(dir, nil)
	require.NoError(t, err)
	defer rm2.Close()
	w, err := rm2.WalletRepository().GetWallet(ctx)
	require.NoError(t, err)
	acc, err := w.GetAccount("acc")
	require.NoError(t, err)
	require.Equal(t, uint(3), acc.NextExternalIndex)
	for _, a := range addrs {
		require.Equal(t, a.DerivationPath, acc.DerivationPathByScript[a.Script])
	}
	require.Error(t, rm2.WalletRepository().CreateWallet(ctx, newTestWallet(t)), "a second wallet is refused")
}

// A legacy store that holds the wallet only under the badgerhold "wallet" key migrates
// cleanly into per-key records at open and preserves all state across reopens.
func TestLegacyBadgerWalletMigratesToPerKeyLayout(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w := newTestWallet(t)
	require.NoError(t, w.Unlock("password"))
	_, err := w.CreateAccount("legacy-acct", 7, false)
	require.NoError(t, err)
	extAddr, err := w.DeriveNextExternalAddressForAccount("legacy-acct")
	require.NoError(t, err)
	intAddr, err := w.DeriveNextInternalAddressForAccount("legacy-acct")
	require.NoError(t, err)

	db, err := badgerhold.Open(badgerhold.Options{
		Encoder: badgerhold.DefaultEncode,
		Decoder: badgerhold.DefaultDecode,
		Options: badger.DefaultOptions(filepath.Join(dir, "wallet")).WithLogger(nil),
	})
	require.NoError(t, err)
	require.NoError(t, db.Insert("wallet", *w))
	require.NoError(t, db.Close())

	rm, err := dbbadger.NewRepoManager(dir, nil)
	require.NoError(t, err)
	repo := rm.WalletRepository()
	got, err := repo.GetWallet(ctx)
	require.NoError(t, err)
	require.Equal(t, w.RootPath, got.RootPath)
	require.NoError(t, repo.UnlockWallet(ctx, "password"))

	acc, err := got.GetAccount("legacy-acct")
	require.NoError(t, err)
	require.Equal(t, uint(1), acc.NextExternalIndex)
	require.Equal(t, uint(1), acc.NextInternalIndex)
	require.Equal(t, extAddr.DerivationPath, acc.DerivationPathByScript[extAddr.Script])
	require.Equal(t, intAddr.DerivationPath, acc.DerivationPathByScript[intAddr.Script])

	_, err = os.Stat(filepath.Join(dir, "wallet.state"))
	require.True(t, os.IsNotExist(err), "migration must not create wallet.state")

	_, err = repo.CreateAccount(ctx, "post-migration", 10, false)
	require.NoError(t, err)
	rm.Close()

	rm2, err := dbbadger.NewRepoManager(dir, nil)
	require.NoError(t, err)
	defer rm2.Close()
	require.NoError(t, rm2.WalletRepository().UnlockWallet(ctx, "password"))
	got, err = rm2.WalletRepository().GetWallet(ctx)
	require.NoError(t, err)
	_, err = got.GetAccount("legacy-acct")
	require.NoError(t, err)
	_, err = got.GetAccount("post-migration")
	require.NoError(t, err)
}
