package dbbadger_test

import (
	"context"
	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	dbbadger "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/badger"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestTransactionHistoryIncludesConfirmedAndPending(t *testing.T) {
	rm, err := dbbadger.NewRepoManager("", nil)
	require.NoError(t, err)
	defer rm.Close()
	ctx := context.Background()
	repo := rm.TransactionRepository()
	_, err = repo.AddTransaction(ctx, &domain.Transaction{TxID: "pending", TxHex: "pending hex", Accounts: map[string]struct{}{"account": {}}})
	require.NoError(t, err)
	_, err = repo.AddTransaction(ctx, &domain.Transaction{TxID: "confirmed", TxHex: "confirmed hex", BlockHash: "block", BlockHeight: 1, BlockTime: 123})
	require.NoError(t, err)
	list, err := repo.ListTransactions(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	_, err = repo.ConfirmTransaction(ctx, "pending", "next block", 2, 124)
	require.NoError(t, err)
	list, err = repo.ListTransactions(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	for _, tx := range list {
		require.True(t, tx.IsConfirmed())
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	_, err = repo.ListTransactions(ctx)
	require.ErrorIs(t, err, context.Canceled)
}

func TestRecoveryHistoryFiltersAndBoundsPages(t *testing.T) {
	rm, err := dbbadger.NewRepoManager("", nil)
	require.NoError(t, err)
	defer rm.Close()
	ctx := context.Background()
	repo := rm.TransactionRepository()
	for _, tx := range []*domain.Transaction{{TxID: "old", BlockHeight: 1}, {TxID: "recent", BlockHeight: 100}, {TxID: "pending", BlockHeight: 0}, {TxID: "pending2", BlockHeight: 0}, {TxID: "pending3", BlockHeight: 0}} {
		_, err := repo.AddTransaction(ctx, tx)
		require.NoError(t, err)
	}
	seen := map[string]bool{}
	for page := uint32(0); page < 6; page++ {
		list, err := repo.ListTransactions(ctx, domain.TransactionFilter{MinBlockHeight: 94, PageSize: 1, PageNumber: page})
		require.NoError(t, err)
		require.LessOrEqual(t, len(list), 1)
		for _, tx := range list {
			require.False(t, seen[tx.TxID])
			seen[tx.TxID] = true
		}
	}
	require.Equal(t, map[string]bool{"recent": true, "pending": true, "pending2": true, "pending3": true}, seen)
	all, err := repo.ListTransactions(ctx, domain.TransactionFilter{PageSize: 500})
	require.NoError(t, err)
	require.Len(t, all, 5)
}
