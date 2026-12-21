package inmemory_test

import (
	"context"
	"fmt"
	"math"
	"testing"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/inmemory"
	"github.com/stretchr/testify/require"
)

// 8,785 coins of 21e14 atoms add up to more than 2^64-1: the balance of the asset stays at the
// largest uint64 instead of wrapping around to a small figure, and other assets are not touched.
func TestBalanceAboveMaxUint64DoesNotWrap(t *testing.T) {
	ctx := context.Background()
	repo := inmemory.NewRepoManager().UtxoRepository()

	const coins, amount = 8785, uint64(2_100_000_000_000_000)
	bigAsset, otherAsset := fmt.Sprintf("%064x", 7), fmt.Sprintf("%064x", 8)
	mk := func(i int, asset string, value uint64) *domain.Utxo {
		return &domain.Utxo{
			UtxoKey:     domain.UtxoKey{TxID: fmt.Sprintf("%064x", i)},
			Value:       value,
			Asset:       asset,
			Script:      []byte{0x00, 0x14},
			AccountName: "acc",
		}
	}
	utxos := make([]*domain.Utxo, 0, coins+1)
	keys := make([]domain.UtxoKey, 0, coins)
	for i := 0; i < coins; i++ {
		utxos = append(utxos, mk(i, bigAsset, amount))
		keys = append(keys, utxos[i].Key())
	}
	utxos = append(utxos, mk(coins, otherAsset, 1234))
	_, err := repo.AddUtxos(ctx, utxos)
	require.NoError(t, err)

	balance, err := repo.GetBalanceForAccount(ctx, "acc")
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), balance[bigAsset].Unconfirmed)
	require.Equal(t, uint64(math.MaxUint64), balance[bigAsset].Total())
	require.Equal(t, uint64(1234), balance[otherAsset].Unconfirmed)

	_, err = repo.ConfirmUtxos(ctx, keys, domain.UtxoStatus{BlockHeight: 1, BlockHash: "h"})
	require.NoError(t, err)
	balance, err = repo.GetBalanceForAccount(ctx, "acc")
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), balance[bigAsset].Confirmed)
	require.Zero(t, balance[bigAsset].Unconfirmed)
	require.Equal(t, uint64(math.MaxUint64), balance[bigAsset].Total())

	// locked coins cap too
	_, err = repo.LockUtxos(ctx, keys, 1, 2)
	require.NoError(t, err)
	balance, err = repo.GetBalanceForAccount(ctx, "acc")
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), balance[bigAsset].Locked)
}
