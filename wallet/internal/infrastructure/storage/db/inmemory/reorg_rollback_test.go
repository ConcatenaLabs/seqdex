package inmemory

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/stretchr/testify/require"
)

func TestInmemoryRollbackUtxosAndTransactions(t *testing.T) {
	ctx := context.Background()
	rm := NewRepoManager()
	defer rm.Close()

	utxoRepo := rm.UtxoRepository()
	txRepo := rm.TransactionRepository()
	asset := fmt.Sprintf("%064x", 0xaa)

	evictedCoin := &domain.Utxo{
		UtxoKey:         domain.UtxoKey{TxID: fmt.Sprintf("%064x", 1), VOut: 0},
		Value:           5000,
		Asset:           asset,
		AccountName:     "acct",
		ConfirmedStatus: domain.UtxoStatus{BlockHeight: 25, BlockHash: "h25-old"},
	}
	mempoolCoin := &domain.Utxo{
		UtxoKey:         domain.UtxoKey{TxID: fmt.Sprintf("%064x", 2), VOut: 0},
		Value:           3000,
		Asset:           asset,
		AccountName:     "acct",
		ConfirmedStatus: domain.UtxoStatus{BlockHeight: 26, BlockHash: "h26-old"},
	}
	evictedSpendTx := fmt.Sprintf("%064x", 3)
	restoredCoin := &domain.Utxo{
		UtxoKey:         domain.UtxoKey{TxID: fmt.Sprintf("%064x", 4), VOut: 0},
		Value:           9000,
		Asset:           asset,
		AccountName:     "acct",
		ConfirmedStatus: domain.UtxoStatus{BlockHeight: 10, BlockHash: "h10"},
		SpentStatus:     domain.UtxoStatus{Txid: evictedSpendTx, BlockHeight: 27, BlockHash: "h27-old"},
	}
	mempoolSpendTx := fmt.Sprintf("%064x", 5)
	mempoolSpentCoin := &domain.Utxo{
		UtxoKey:         domain.UtxoKey{TxID: fmt.Sprintf("%064x", 6), VOut: 0},
		Value:           1200,
		Asset:           asset,
		AccountName:     "acct",
		ConfirmedStatus: domain.UtxoStatus{BlockHeight: 12, BlockHash: "h12"},
		SpentStatus:     domain.UtxoStatus{Txid: mempoolSpendTx, BlockHeight: 28, BlockHash: "h28-old"},
	}

	_, err := utxoRepo.AddUtxos(ctx, []*domain.Utxo{evictedCoin, mempoolCoin, restoredCoin, mempoolSpentCoin})
	require.NoError(t, err)

	unconfCh := make(chan domain.TransactionEvent, 2)
	rm.RegisterHandlerForTxEvent(domain.TransactionUnconfirmed, func(ev domain.TransactionEvent) {
		unconfCh <- ev
	})
	_, err = txRepo.AddTransaction(ctx, &domain.Transaction{
		TxID: evictedCoin.TxID, TxHex: "aa", BlockHash: "h25-old", BlockHeight: 25,
		Accounts: map[string]struct{}{"acct": {}},
	})
	require.NoError(t, err)
	_, err = txRepo.AddTransaction(ctx, &domain.Transaction{
		TxID: mempoolCoin.TxID, TxHex: "bb", BlockHash: "h26-old", BlockHeight: 26,
		Accounts: map[string]struct{}{"acct": {}},
	})
	require.NoError(t, err)

	evicted := map[string]bool{
		evictedCoin.TxID: true,
		evictedSpendTx:   true,
		mempoolCoin.TxID: false,
		mempoolSpendTx:   false,
	}
	require.NoError(t, utxoRepo.RollbackUtxosForAccount(ctx, "acct", 20, evicted, nil))
	require.NoError(t, txRepo.RollbackTransactionsForAccount(ctx, "acct", 20, evicted, nil))

	gotEvicted, err := utxoRepo.GetUtxosByKey(ctx, []domain.UtxoKey{evictedCoin.Key()})
	require.NoError(t, err)
	require.Empty(t, gotEvicted)

	bal, err := utxoRepo.GetBalanceForAccount(ctx, "acct")
	require.NoError(t, err)
	require.Equal(t, domain.Balance{Confirmed: 9000, Unconfirmed: 3000}, *bal[asset])

	gotMemSpent, err := utxoRepo.GetUtxosByKey(ctx, []domain.UtxoKey{mempoolSpentCoin.Key()})
	require.NoError(t, err)
	require.Len(t, gotMemSpent, 1)
	require.True(t, gotMemSpent[0].IsSpent())
	require.False(t, gotMemSpent[0].IsConfirmedSpent())

	_, err = txRepo.GetTransaction(ctx, evictedCoin.TxID)
	require.Error(t, err)
	gotTx, err := txRepo.GetTransaction(ctx, mempoolCoin.TxID)
	require.NoError(t, err)
	require.False(t, gotTx.IsConfirmed())

	select {
	case ev := <-unconfCh:
		require.Equal(t, mempoolCoin.TxID, ev.Transaction.TxID)
	case <-time.After(2 * time.Second):
		t.Fatal("expected TransactionUnconfirmed event")
	}
}
