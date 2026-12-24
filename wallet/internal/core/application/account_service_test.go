package application_test

import (
	"context"
	"encoding/hex"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/application"
	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	dbbadger "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/badger"
	"github.com/stretchr/testify/require"
)

func TestAccountService(t *testing.T) {
	domain.MnemonicStore = newInMemoryMnemonicStore()
	mockedBcScanner := newMockedBcScanner()
	mockedBcScanner.On("GetLatestBlock").Return(birthdayBlockHash, birthdayBlockHeight, nil)
	repoManager, err := newRepoManagerForAccountService()
	require.NoError(t, err)
	require.NotNil(t, repoManager)

	svc := application.NewAccountService(repoManager, mockedBcScanner)
	t.Cleanup(func() {
		mockedBcScanner.StopWatchForAccount(accountName)
		drainCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := svc.DrainListeners(drainCtx); err != nil {
			t.Errorf("drain account listeners: %v", err)
			return
		}
		repoManager.Close()
	})

	addresses, err := svc.DeriveAddressesForAccount(ctx, accountName, 0)
	require.Error(t, err)
	require.Nil(t, addresses)

	accountInfo, err := svc.CreateAccountBIP44(ctx, accountName, false)
	require.NoError(t, err)
	require.NotNil(t, accountInfo)
	require.Equal(t, accountName, accountInfo.Label)
	require.Equal(t, accountNamespace, accountInfo.Namespace)
	require.NotEmpty(t, accountInfo.DerivationPath)
	require.NotEmpty(t, accountInfo.Xpub)

	addresses, err = svc.ListAddressesForAccount(ctx, accountName)
	require.NoError(t, err)
	require.Empty(t, addresses)

	addresses, err = svc.DeriveAddressesForAccount(ctx, accountName, 2)
	require.NoError(t, err)
	require.Len(t, addresses, 2)

	changeAddresses, err := svc.DeriveChangeAddressesForAccount(ctx, accountName, 0)
	require.NoError(t, err)
	require.Len(t, changeAddresses, 1)

	// Derived external and change addresses emit WalletAccountAddressesDerived
	// events asynchronously; wait for every mock UTXO batch to finish persisting
	// before listing and spending all funds.
	expectedUtxos := len(addresses) + len(changeAddresses)

	listedAddresses, err := svc.ListAddressesForAccount(ctx, accountName)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(listedAddresses), 2)

	var utxos *application.UtxoInfo
	var lastErr error
	deadline := time.Now().Add(5 * time.Second)
	for {
		utxos, lastErr = svc.ListUtxosForAccount(ctx, accountName, nil)
		if lastErr == nil && utxos != nil && len(utxos.Spendable) == expectedUtxos {
			break
		}
		if time.Now().After(deadline) {
			got := 0
			if utxos != nil {
				got = len(utxos.Spendable)
			}
			t.Fatalf(
				"timed out waiting for %d spendable utxos (got %d, lastErr=%v)",
				expectedUtxos, got, lastErr,
			)
		}
		time.Sleep(10 * time.Millisecond)
	}
	require.Len(t, utxos.Spendable, expectedUtxos)
	require.Empty(t, utxos.Locked)

	balance, err := svc.GetBalanceForAccount(ctx, accountName)
	require.NoError(t, err)
	require.NotEmpty(t, balance)

	// Cannot delete an account with non-zero balance.
	err = svc.DeleteAccount(ctx, accountName)
	require.Error(t, err)

	// Simulate withdrawing all funds by spending every spendable utxo coming
	// from ListUtxosForAccount.
	txid := hex.EncodeToString(make([]byte, 32))
	spentCount, err := repoManager.UtxoRepository().SpendUtxos(ctx, utxos.Spendable.Keys(), txid)
	require.NoError(t, err)
	require.Equal(t, expectedUtxos, spentCount)

	balance, err = svc.GetBalanceForAccount(ctx, accountName)
	require.NoError(t, err)
	require.Empty(t, balance)

	// Now deleting the account should work without errors and remove its UTXOs under namespace.
	err = svc.DeleteAccount(ctx, accountName)
	require.NoError(t, err)

	remaining, err := repoManager.UtxoRepository().GetAllUtxosForAccount(ctx, accountNamespace)
	require.NoError(t, err)
	require.Empty(t, remaining)
}

func newRepoManagerForAccountService() (ports.RepoManager, error) {
	rm, err := dbbadger.NewRepoManager("", nil)
	if err != nil {
		return nil, err
	}

	wallet, err := domain.NewWallet(
		mnemonic, password, rootPath, regtest.Name, birthdayBlockHeight, nil,
	)
	if err != nil {
		rm.Close()
		return nil, err
	}

	if err := rm.WalletRepository().CreateWallet(ctx, wallet); err != nil {
		rm.Close()
		return nil, err
	}

	if err := rm.WalletRepository().UpdateWallet(
		ctx, func(w *domain.Wallet) (*domain.Wallet, error) {
			if err := w.Unlock(password); err != nil {
				return nil, err
			}
			return w, nil
		},
	); err != nil {
		rm.Close()
		return nil, err
	}

	return rm, nil
}
