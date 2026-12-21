package dbbadger_test

import (
	"context"
	"fmt"
	"math"
	"math/big"
	"testing"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	dbbadger "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/badger"
	"github.com/stretchr/testify/require"
)

// 8,785 coins of 21e14 atoms add up to more than 2^64-1: the balance of the asset stays at the
// largest uint64 instead of wrapping around to a small figure, and other assets are not touched.
func TestBalanceAboveMaxUint64DoesNotWrap(t *testing.T) {
	ctx := context.Background()
	rm, err := dbbadger.NewRepoManager(t.TempDir(), nil)
	require.NoError(t, err)
	defer rm.Close()
	repo := rm.UtxoRepository()

	const coins, amount = 8785, uint64(2_100_000_000_000_000)
	bigAsset := fmt.Sprintf("%064x", 7)
	utxos := make([]*domain.Utxo, 0, coins+1)
	for i := 0; i < coins; i++ {
		u := utxoOf(i, 0)
		u.Asset, u.Value = bigAsset, amount
		utxos = append(utxos, u)
	}
	other := utxoOf(coins, 0)
	other.Asset, other.Value = fmt.Sprintf("%064x", 8), 1234
	utxos = append(utxos, other)
	_, err = repo.AddUtxos(ctx, utxos)
	require.NoError(t, err)
	require.Greater(t, new(big.Int).Mul(big.NewInt(coins), new(big.Int).SetUint64(amount)).Cmp(new(big.Int).SetUint64(math.MaxUint64)), 0)

	balance, err := repo.GetBalanceForAccount(ctx, "acc")
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), balance[bigAsset].Unconfirmed)
	require.Equal(t, uint64(math.MaxUint64), balance[bigAsset].Total())
	require.Equal(t, uint64(1234), balance[other.Asset].Unconfirmed)

	// confirmed coins cap as well
	keys := make([]domain.UtxoKey, 0, coins)
	for _, u := range utxos[:coins] {
		keys = append(keys, u.Key())
	}
	_, err = repo.ConfirmUtxos(ctx, keys, domain.UtxoStatus{BlockHeight: 1, BlockHash: "h"})
	require.NoError(t, err)
	balance, err = repo.GetBalanceForAccount(ctx, "acc")
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), balance[bigAsset].Confirmed)
	require.Zero(t, balance[bigAsset].Unconfirmed)
	require.Equal(t, uint64(math.MaxUint64), balance[bigAsset].Total())
}
