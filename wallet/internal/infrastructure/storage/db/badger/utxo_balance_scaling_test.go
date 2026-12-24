package dbbadger_test

import (
	"context"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	dbbadger "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/badger"
	"github.com/stretchr/testify/require"
)

// An account holding 100,000 unspent coins reads its balance in O(1) time, comparable
// to an account holding 10 coins.
func TestBalanceOf100kCoinsReadsInConstantTime(t *testing.T) {
	if testing.Short() {
		t.Skip("fills a store with 100,000 coins")
	}

	ctx := context.Background()
	rm, err := dbbadger.NewRepoManager(t.TempDir(), nil)
	require.NoError(t, err)
	defer rm.Close()
	repo := rm.UtxoRepository()

	const smallCoins = 10
	const largeCoins = 100000

	wantSmall := make(map[string]uint64)
	smallUtxos := make([]*domain.Utxo, 0, smallCoins)
	for i := 0; i < smallCoins; i++ {
		u := coinOf("small", i, false)
		smallUtxos = append(smallUtxos, u)
		wantSmall[u.Asset] += u.Value
	}
	addCoins(t, repo, smallUtxos)

	wantLarge := make(map[string]uint64)
	largeUtxos := make([]*domain.Utxo, 0, largeCoins)
	for i := 0; i < largeCoins; i++ {
		u := coinOf("large", i, false)
		largeUtxos = append(largeUtxos, u)
		wantLarge[u.Asset] += u.Value
	}
	addCoins(t, repo, largeUtxos)

	// Warm up both accounts once.
	gotSmall, err := repo.GetBalanceForAccount(ctx, "small")
	require.NoError(t, err)
	require.Len(t, gotSmall, len(wantSmall))
	for asset, v := range wantSmall {
		require.Equal(t, v, gotSmall[asset].Confirmed)
	}

	gotLarge, err := repo.GetBalanceForAccount(ctx, "large")
	require.NoError(t, err)
	require.Len(t, gotLarge, len(wantLarge))
	for asset, v := range wantLarge {
		require.Equal(t, v, gotLarge[asset].Confirmed)
	}

	const rounds = 20
	startSmall := time.Now()
	for i := 0; i < rounds; i++ {
		b, err := repo.GetBalanceForAccount(ctx, "small")
		require.NoError(t, err)
		require.Len(t, b, len(wantSmall))
	}
	avgSmall := time.Since(startSmall) / rounds

	startLarge := time.Now()
	for i := 0; i < rounds; i++ {
		b, err := repo.GetBalanceForAccount(ctx, "large")
		require.NoError(t, err)
		require.Len(t, b, len(wantLarge))
	}
	avgLarge := time.Since(startLarge) / rounds

	t.Logf("balance read avg over %d rounds: 10 coins = %s, 100,000 coins = %s (ratio %.2fx)",
		rounds, avgSmall, avgLarge, float64(avgLarge)/float64(avgSmall))
	require.Less(t, avgLarge, 5*time.Millisecond,
		"100,000-coin balance read must stay O(1) (< 5ms)")
	require.Less(t, avgLarge, 10*avgSmall+2*time.Millisecond,
		"100,000-coin balance read must be comparable to a 10-coin account")
}
