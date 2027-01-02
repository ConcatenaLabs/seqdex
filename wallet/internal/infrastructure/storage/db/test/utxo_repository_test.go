package db_test

import (
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	"github.com/stretchr/testify/require"
)

var (
	accountName      = "test1"
	wrongAccountName = "test2"
	newUtxos         []*domain.Utxo
	utxoKeys         []domain.UtxoKey
	balanceByAsset   map[string]*domain.Balance
	txid             = hex.EncodeToString(make([]byte, 32))
)

func TestUtxoRepository(t *testing.T) {
	repositories := newUtxoRepositories(t)
	for name, repo := range repositories {
		t.Run(name, func(t *testing.T) {
			testUtxoRepository(t, repo)
		})
	}
}

func testUtxoRepository(t *testing.T, repo domain.UtxoRepository) {
	newUtxos, utxoKeys, balanceByAsset = randomUtxosForAccount(accountName)
	testAddAndGetUtxos(t, repo)

	testGetBalanceForAccount(t, repo)

	testConfirmUtxos(t, repo)

	testLockUtxos(t, repo)

	testUnlockUtxos(t, repo)

	testSpendUtxos(t, repo)

	testConfirmSpentUtxos(t, repo)

	testHighVOutSameTxUtxos(t, repo)
}

func testAddAndGetUtxos(t *testing.T, repo domain.UtxoRepository) {
	t.Run("add_utxos and get_utxos", func(t *testing.T) {
		count, err := repo.AddUtxos(ctx, newUtxos)
		require.NoError(t, err)
		require.Equal(t, len(newUtxos), count)

		count, err = repo.AddUtxos(ctx, newUtxos)
		require.NoError(t, err)
		require.Zero(t, count)

		//get utxos
		utxos, err := repo.GetAllUtxos(ctx)
		require.NoError(t, err)
		require.Len(t, utxos, len(newUtxos))

		utxos, err = repo.GetAllUtxosForAccount(ctx, accountName)
		require.NoError(t, err)
		require.Len(t, utxos, len(newUtxos))

		utxos, err = repo.GetAllUtxosForAccount(ctx, wrongAccountName)
		require.NoError(t, err)
		require.Empty(t, utxos)

		utxos, err = repo.GetSpendableUtxos(ctx)
		require.NoError(t, err)
		confirmedUtxos, unconfirmedUtxos := make([]*domain.Utxo, 0), make([]*domain.Utxo, 0)
		for _, u := range utxos {
			if u.IsConfirmed() {
				confirmedUtxos = append(confirmedUtxos, u)
				continue
			}
			unconfirmedUtxos = append(unconfirmedUtxos, u)
		}
		require.Empty(t, confirmedUtxos)
		require.Len(t, unconfirmedUtxos, len(newUtxos))

		utxos, err = repo.GetSpendableUtxosForAccount(ctx, accountName, nil)
		require.NoError(t, err)
		confirmedUtxos, unconfirmedUtxos = make([]*domain.Utxo, 0), make([]*domain.Utxo, 0)
		for _, u := range utxos {
			if u.IsConfirmed() {
				confirmedUtxos = append(confirmedUtxos, u)
				continue
			}
			unconfirmedUtxos = append(unconfirmedUtxos, u)
		}
		require.Empty(t, confirmedUtxos)
		require.Len(t, unconfirmedUtxos, len(newUtxos))

		utxos, err = repo.GetLockedUtxosForAccount(ctx, accountName, nil)
		require.NoError(t, err)
		require.Empty(t, utxos)

		utxos, err = repo.GetUtxosByKey(ctx, utxoKeys)
		require.NoError(t, err)
		require.Len(t, utxos, len(newUtxos))

		otherKeys := []domain.UtxoKey{randomKey()}
		utxos, err = repo.GetUtxosByKey(ctx, otherKeys)
		require.NoError(t, err)
		require.Empty(t, utxos)

		allKeys := append(utxoKeys, otherKeys...)
		utxos, err = repo.GetUtxosByKey(ctx, allKeys)
		require.NoError(t, err)
		require.Len(t, utxos, len(newUtxos))
	})
}

func testGetBalanceForAccount(t *testing.T, repo domain.UtxoRepository) {
	t.Run("get_balance_for_account", func(t *testing.T) {
		utxoBalance, err := repo.GetBalanceForAccount(ctx, accountName)
		require.NoError(t, err)
		require.NotNil(t, utxoBalance)
		for asset, balance := range utxoBalance {
			require.Exactly(t, *balanceByAsset[asset], *balance)
		}

		utxoBalance, err = repo.GetBalanceForAccount(ctx, wrongAccountName)
		require.NoError(t, err)
		require.Empty(t, utxoBalance)
	})
}

func testConfirmUtxos(t *testing.T, repo domain.UtxoRepository) {
	t.Run("confirm_utxos", func(t *testing.T) {
		status := domain.UtxoStatus{
			BlockHeight: 1,
			BlockTime:   time.Now().Unix(),
			BlockHash:   randomHex(32),
		}
		count, err := repo.ConfirmUtxos(ctx, utxoKeys, status)
		require.NoError(t, err)
		require.Equal(t, len(newUtxos), count)

		count, err = repo.ConfirmUtxos(ctx, utxoKeys, status)
		require.NoError(t, err)
		require.Zero(t, count)

		utxos, err := repo.GetSpendableUtxos(ctx)
		require.NoError(t, err)
		confirmedUtxos, unconfirmedUtxos := make([]*domain.Utxo, 0), make([]*domain.Utxo, 0)
		for _, u := range utxos {
			if u.IsConfirmed() {
				confirmedUtxos = append(confirmedUtxos, u)
				continue
			}
			unconfirmedUtxos = append(unconfirmedUtxos, u)
		}
		require.Empty(t, unconfirmedUtxos)
		require.Len(t, confirmedUtxos, len(newUtxos))

		utxos, err = repo.GetSpendableUtxosForAccount(ctx, accountName, nil)
		require.NoError(t, err)
		confirmedUtxos, unconfirmedUtxos = make([]*domain.Utxo, 0), make([]*domain.Utxo, 0)
		for _, u := range utxos {
			if u.IsConfirmed() {
				confirmedUtxos = append(confirmedUtxos, u)
				continue
			}
			unconfirmedUtxos = append(unconfirmedUtxos, u)
		}
		require.Empty(t, unconfirmedUtxos)
		require.Len(t, confirmedUtxos, len(newUtxos))

		utxoBalance, err := repo.GetBalanceForAccount(ctx, accountName)
		require.NoError(t, err)
		require.NotNil(t, utxoBalance)
		for asset, balance := range utxoBalance {
			prevBalance := balanceByAsset[asset]
			require.Equal(t, prevBalance.Unconfirmed, balance.Confirmed)
			require.Equal(t, prevBalance.Confirmed, balance.Unconfirmed)
			require.Equal(t, prevBalance.Locked, balance.Locked)
		}
	})
}

func testLockUtxos(t *testing.T, repo domain.UtxoRepository) {
	t.Run("lock_utxos", func(t *testing.T) {
		count, err := repo.LockUtxos(ctx, utxoKeys, time.Now().Unix(), 0)
		require.NoError(t, err)
		require.Equal(t, len(newUtxos), count)

		count, err = repo.LockUtxos(ctx, utxoKeys, time.Now().Unix(), 0)
		require.NoError(t, err)
		require.Zero(t, count)

		utxos, err := repo.GetLockedUtxosForAccount(ctx, accountName, nil)
		require.NoError(t, err)
		require.Len(t, utxos, len(newUtxos))

		utxos, err = repo.GetSpendableUtxos(ctx)
		require.NoError(t, err)
		require.Empty(t, utxos)

		utxos, err = repo.GetSpendableUtxosForAccount(ctx, accountName, nil)
		require.NoError(t, err)
		require.Empty(t, utxos)

		utxoBalance, err := repo.GetBalanceForAccount(ctx, accountName)
		require.NoError(t, err)
		require.NotNil(t, utxoBalance)
		for asset, balance := range utxoBalance {
			prevBalance := balanceByAsset[asset]
			require.Zero(t, balance.Confirmed)
			require.Zero(t, balance.Unconfirmed)
			require.Equal(t, prevBalance.Unconfirmed, balance.Locked)
		}
	})
}

func testUnlockUtxos(t *testing.T, repo domain.UtxoRepository) {
	t.Run("unlock_utxos", func(t *testing.T) {
		count, err := repo.UnlockUtxos(ctx, utxoKeys)
		require.NoError(t, err)
		require.Equal(t, len(newUtxos), count)

		count, err = repo.UnlockUtxos(ctx, utxoKeys)
		require.NoError(t, err)
		require.Zero(t, count)

		utxos, err := repo.GetLockedUtxosForAccount(ctx, accountName, nil)
		require.NoError(t, err)
		require.Empty(t, utxos)

		utxos, err = repo.GetSpendableUtxos(ctx)
		require.NoError(t, err)
		require.Len(t, utxos, len(newUtxos))

		utxos, err = repo.GetSpendableUtxosForAccount(ctx, accountName, nil)
		require.NoError(t, err)
		require.Len(t, utxos, len(newUtxos))

		utxoBalance, err := repo.GetBalanceForAccount(ctx, accountName)
		require.NoError(t, err)
		require.NotNil(t, utxoBalance)
		for asset, balance := range utxoBalance {
			prevBalance := balanceByAsset[asset]
			require.Equal(t, prevBalance.Unconfirmed, balance.Confirmed)
			require.Equal(t, prevBalance.Confirmed, balance.Unconfirmed)
			require.Equal(t, prevBalance.Locked, balance.Locked)
		}
	})
}

func testSpendUtxos(t *testing.T, repo domain.UtxoRepository) {
	t.Run("spend_utxos", func(t *testing.T) {
		count, err := repo.SpendUtxos(ctx, utxoKeys, txid)
		require.NoError(t, err)
		require.Equal(t, len(newUtxos), count)

		count, err = repo.SpendUtxos(ctx, utxoKeys, txid)
		require.NoError(t, err)
		require.Zero(t, count)

		utxos, err := repo.GetSpendableUtxos(ctx)
		require.NoError(t, err)
		require.Empty(t, utxos)

		utxos, err = repo.GetSpendableUtxosForAccount(ctx, accountName, nil)
		require.NoError(t, err)
		require.Empty(t, utxos)

		utxoBalance, err := repo.GetBalanceForAccount(ctx, accountName)
		require.NoError(t, err)
		require.Empty(t, utxoBalance)
	})
}

func testConfirmSpentUtxos(t *testing.T, repo domain.UtxoRepository) {
	t.Run("confirm_spent_utxos", func(t *testing.T) {
		status := domain.UtxoStatus{
			Txid:        txid,
			BlockHeight: 1,
			BlockTime:   time.Now().Unix(),
			BlockHash:   randomHex(32),
		}
		count, err := repo.ConfirmSpendUtxos(ctx, utxoKeys, status)
		require.NoError(t, err)
		require.Equal(t, len(newUtxos), count)

		count, err = repo.ConfirmSpendUtxos(ctx, utxoKeys, status)
		require.NoError(t, err)
		require.Zero(t, count)

		utxos, err := repo.GetSpendableUtxos(ctx)
		require.NoError(t, err)
		require.Empty(t, utxos)

		utxos, err = repo.GetSpendableUtxosForAccount(ctx, accountName, nil)
		require.NoError(t, err)
		require.Empty(t, utxos)

		utxoBalance, err := repo.GetBalanceForAccount(ctx, accountName)
		require.NoError(t, err)
		require.Empty(t, utxoBalance)
	})
}

func testHighVOutSameTxUtxos(t *testing.T, repo domain.UtxoRepository) {
	t.Run("high_vout_same_tx_utxos", func(t *testing.T) {
		highAccount := "high_vout_acct"
		sharedTxID := randomHex(32)
		asset := randomHex(32)
		vouts := []uint32{0, 1, 256, 257, 65536}
		coins := make([]*domain.Utxo, 0, len(vouts))
		keys := make([]domain.UtxoKey, 0, len(vouts))
		var expectedTotal uint64
		for i, vout := range vouts {
			val := uint64(1000 * (i + 1))
			key := domain.UtxoKey{TxID: sharedTxID, VOut: vout}
			coins = append(coins, &domain.Utxo{
				UtxoKey:         key,
				Value:           val,
				Asset:           asset,
				ValueCommitment: randomValueCommitment(),
				AssetCommitment: randomAssetCommitment(),
				ValueBlinder:    randomBytes(32),
				AssetBlinder:    randomBytes(32),
				Script:          randomScript(),
				Nonce:           randomBytes(33),
				AccountName:     highAccount,
			})
			keys = append(keys, key)
			expectedTotal += val
		}

		added, err := repo.AddUtxos(ctx, coins)
		require.NoError(t, err)
		require.Equal(t, len(vouts), added)

		got, err := repo.GetUtxosByKey(ctx, keys)
		require.NoError(t, err)
		require.Len(t, got, len(vouts))

		bal, err := repo.GetBalanceForAccount(ctx, highAccount)
		require.NoError(t, err)
		require.Equal(t, expectedTotal, bal[asset].Unconfirmed)

		require.NoError(t, repo.DeleteUtxosForAccount(ctx, highAccount))
	})
}

func newUtxoRepositories(t *testing.T) map[string]domain.UtxoRepository {
	inmemoryRepoManager, badgerRepoManager := setupRepoManagers(t)
	registerUtxoHandler(inmemoryRepoManager, "inmemory")
	registerUtxoHandler(badgerRepoManager, "badger")
	return map[string]domain.UtxoRepository{
		"inmemory": inmemoryRepoManager.UtxoRepository(),
		"badger":   badgerRepoManager.UtxoRepository(),
		"postgres": pgRepoManager.UtxoRepository(),
	}
}

func registerUtxoHandler(repoManager ports.RepoManager, repoType string) {
	handler := func(event domain.UtxoEvent) {
		fmt.Printf("received event from %s repo: %+v\n", repoType, event)
	}
	repoManager.RegisterHandlerForUtxoEvent(domain.UtxoAdded, handler)
	repoManager.RegisterHandlerForUtxoEvent(domain.UtxoConfirmed, handler)
	repoManager.RegisterHandlerForUtxoEvent(domain.UtxoLocked, handler)
	repoManager.RegisterHandlerForUtxoEvent(domain.UtxoUnlocked, handler)
	repoManager.RegisterHandlerForUtxoEvent(domain.UtxoSpent, handler)
	repoManager.RegisterHandlerForUtxoEvent(domain.UtxoConfirmedSpend, handler)
}
