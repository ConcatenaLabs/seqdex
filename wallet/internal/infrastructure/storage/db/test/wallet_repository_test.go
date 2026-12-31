package db_test

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/aejkcs50/seqdex/wallet/internal/core/application"
	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	dbbadger "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/badger"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/inmemory"
	postgresdb "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/postgres"
	"github.com/aejkcs50/seqdex/wallet/pkg/seqnet"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

var (
	mnemonic = []string{
		"leave", "dice", "fine", "decrease", "dune", "ribbon", "ocean", "earn",
		"lunar", "account", "silver", "admit", "cheap", "fringe", "disorder", "trade",
		"because", "trade", "steak", "clock", "grace", "video", "jacket", "equal",
	}
	encryptedMnemonic     = "8f29524ee5995c838ca6f28c7ded7da6dc51de804fd2703775989e65ddc1bb3b60122bf0f430bb3b7a267449aaeee103375737d679bfdabf172c3842048925e6f8952e214f6b900435d24cff938be78ad3bb303d305702fbf168534a45a57ac98ca940d4c3319f14d0c97a20b5bcb456d72857d48d0b4f0e0dcf71d1965b6a42aca8d84fcb66aadeabc812a9994cf66e7a75f8718a031418468f023c560312a02f46ec8e65d5dd65c968ddb93e10950e96c8e730ce7a74d33c6ddad9e12f45e534879f1605eb07fe90432f6592f7996091bbb3e3b2"
	password              = "password"
	newPassword           = "newPassword"
	rootPath              = "m/84'/1'"
	regtest               = seqnet.Regtest
	birthdayBlock         = uint32(1)
	ctx                   = context.Background()
	errSomethingWentWrong = fmt.Errorf("something went wrong")
	pgRepoManager         ports.RepoManager
)

func TestMain(m *testing.M) {
	mockedMnemonicCypher := &mockMnemonicCypher{}
	mockedMnemonicCypher.On("Encrypt", mock.Anything, mock.Anything).Return(h2b(encryptedMnemonic), nil)
	mockedMnemonicCypher.On("Decrypt", mock.Anything, []byte(password)).Return([]byte(strings.Join(mnemonic, " ")), nil)
	mockedMnemonicCypher.On("Decrypt", mock.Anything, []byte(newPassword)).Return([]byte(strings.Join(mnemonic, " ")), nil)
	mockedMnemonicCypher.On("Decrypt", mock.Anything, mock.Anything).Return(nil, fmt.Errorf("invalid password"))
	domain.MnemonicCypher = mockedMnemonicCypher

	pg, err := postgresdb.NewRepoManager(postgresdb.DbConfig{
		DbUser:             "root",
		DbPassword:         "secret",
		DbHost:             "127.0.0.1",
		DbPort:             5432,
		DbName:             "oceand-db-test",
		MigrationSourceURL: "file://../postgres/migration",
	})
	if err != nil {
		panic(err)
	}

	pgRepoManager = pg
	pg.Reset()
	registerUtxoHandler(pg, "postgres")

	code := m.Run()
	pg.Close()
	os.Exit(code)
}

func setupRepoManagers(t *testing.T) (memory, badger ports.RepoManager) {
	t.Helper()
	// TestMain runs once even when -count repeats the repository tests.
	t.Cleanup(pgRepoManager.Reset)

	memory = inmemory.NewRepoManager()
	t.Cleanup(memory.Close)
	badger, err := dbbadger.NewRepoManager("", nil)
	require.NoError(t, err)
	t.Cleanup(badger.Close)
	return memory, badger
}

func TestWalletRepository(t *testing.T) {
	repositories := newWalletRepositories(
		t, func(repoType string) ports.WalletEventHandler {
			return func(event domain.WalletEvent) {
				addresses := application.AddressesInfo(event.AccountAddresses).Addresses()
				fmt.Printf(
					"received event from %s repo: {EventType: %s, AccountName: %s, AccountAddresses: %v}\n",
					repoType, event.EventType, event.AccountName, addresses,
				)
			}
		},
	)

	for name, repo := range repositories {
		t.Run(name, func(t *testing.T) {
			previous := domain.MnemonicStore
			t.Cleanup(func() { domain.MnemonicStore = previous })
			domain.MnemonicStore = newInMemoryMnemonicStore()
			testWalletRepository(t, repo)
		})
	}
}

func testWalletRepository(t *testing.T, repo domain.WalletRepository) {
	testManageWallet(t, repo)

	testManageWalletAccount(t, repo)
}

func testManageWallet(t *testing.T, repo domain.WalletRepository) {
	t.Run("create_wallet", func(t *testing.T) {
		wallet, err := repo.GetWallet(ctx)
		require.Error(t, err)
		require.Nil(t, wallet)

		w, err := domain.NewWallet(
			mnemonic, password, rootPath, regtest, birthdayBlock, nil,
		)
		require.NoError(t, err)
		err = repo.CreateWallet(ctx, w)
		require.NoError(t, err)

		err = repo.CreateWallet(ctx, w)
		require.Error(t, err)

		wallet, err = repo.GetWallet(ctx)
		require.NoError(t, err)
		require.NotNil(t, wallet)
		require.Exactly(t, *w, *wallet)
		require.True(t, wallet.IsInitialized())
		require.True(t, wallet.IsLocked())
	})

	t.Run("update_unlock_wallet", func(t *testing.T) {
		err := repo.UpdateWallet(
			ctx, func(w *domain.Wallet) (*domain.Wallet, error) {
				if err := w.ChangePassword(password, newPassword); err != nil {
					return nil, err
				}
				return w, nil
			},
		)
		require.NoError(t, err)

		wallet, err := repo.GetWallet(ctx)
		require.NoError(t, err)
		require.NotNil(t, wallet)
		require.True(t, wallet.IsLocked())

		err = repo.UpdateWallet(
			ctx, func(w *domain.Wallet) (*domain.Wallet, error) {
				return nil, errSomethingWentWrong
			},
		)
		require.EqualError(t, errSomethingWentWrong, err.Error())

		err = repo.UnlockWallet(ctx, password)
		require.Error(t, err)

		wallet, err = repo.GetWallet(ctx)
		require.NoError(t, err)
		require.NotNil(t, wallet)
		require.True(t, wallet.IsLocked())

		err = repo.UnlockWallet(ctx, newPassword)
		require.NoError(t, err)

		wallet, err = repo.GetWallet(ctx)
		require.NoError(t, err)
		require.NotNil(t, wallet)
		require.False(t, wallet.IsLocked())
	})
}

func testManageWalletAccount(t *testing.T, repo domain.WalletRepository) {
	t.Run("create_wallet_account", func(t *testing.T) {
		err := repo.DeleteAccount(ctx, accountName)
		require.Error(t, err)

		account, err := repo.CreateAccount(ctx, accountName, 0, false)
		require.NoError(t, err)
		require.NotNil(t, account)

		account, err = repo.CreateAccount(ctx, account.Label, 0, false)
		require.Error(t, err)
		require.Nil(t, account)
	})

	t.Run("derive_wallet_account_addresses", func(t *testing.T) {
		addrInfo, err := repo.DeriveNextExternalAddressesForAccount(ctx, accountName, 2)
		require.NoError(t, err)
		require.Len(t, addrInfo, 2)

		addrInfo, err = repo.DeriveNextInternalAddressesForAccount(ctx, accountName, 3)
		require.NoError(t, err)
		require.Len(t, addrInfo, 3)
	})

	t.Run("delete_wallet_account", func(t *testing.T) {
		err := repo.DeleteAccount(ctx, accountName)
		require.NoError(t, err)

		wallet, err := repo.GetWallet(ctx)
		require.NoError(t, err)
		require.NotNil(t, wallet)

		account, err := wallet.GetAccount(accountName)
		require.Error(t, err)
		require.Nil(t, account)
	})
}

func newWalletRepositories(
	t *testing.T,
	handlerFactory func(repoType string) ports.WalletEventHandler,
) map[string]domain.WalletRepository {
	inmemoryRepoManager, badgerRepoManager := setupRepoManagers(t)
	handlers := []ports.WalletEventHandler{
		handlerFactory("badger"), handlerFactory("inmemory"),
	}

	repoManagers := []ports.RepoManager{badgerRepoManager, inmemoryRepoManager}

	for i, handler := range handlers {
		repoManager := repoManagers[i]
		repoManager.RegisterHandlerForWalletEvent(domain.WalletCreated, handler)
		repoManager.RegisterHandlerForWalletEvent(domain.WalletUnlocked, handler)
		repoManager.RegisterHandlerForWalletEvent(domain.WalletAccountCreated, handler)
		repoManager.RegisterHandlerForWalletEvent(domain.WalletAccountAddressesDerived, handler)
		repoManager.RegisterHandlerForWalletEvent(domain.WalletAccountDeleted, handler)
	}
	return map[string]domain.WalletRepository{
		"inmemory": inmemoryRepoManager.WalletRepository(),
		"badger":   badgerRepoManager.WalletRepository(),
		"postgres": pgRepoManager.WalletRepository(),
	}
}
