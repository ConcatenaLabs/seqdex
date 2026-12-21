package dbbadger

import (
	"context"
	"github.com/aejkcs50/seqdex/daemon/internal/core/domain"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestRecoveryQueriesOnlyPendingTrades(t *testing.T) {
	repo, err := NewRepoManager("", nil)
	require.NoError(t, err)
	defer repo.Close()
	ctx := context.Background()
	for id, status := range map[string]int{"accepted": domain.TradeStatusCodeAccepted, "completed": domain.TradeStatusCodeCompleted, "settled": domain.TradeStatusCodeSettled, "expired": domain.TradeStatusCodeExpired} {
		require.NoError(t, repo.TradeRepository().AddTrade(ctx, &domain.Trade{Id: id, Status: domain.TradeStatus{Code: status}}))
	}
	pending, err := repo.TradeRepository().GetPendingTrades(ctx)
	require.NoError(t, err)
	require.Len(t, pending, 2)
	for _, trade := range pending {
		require.True(t, trade.IsAccepted() || trade.IsCompleted())
	}
}
