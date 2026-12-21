package application

import (
	"context"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	"testing"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/inmemory"
	"github.com/stretchr/testify/require"
)

func TestRecoveryReadsSpentCoinsAndTransactionHistory(t *testing.T) {
	repo := inmemory.NewRepoManager()
	s := &TransactionService{repoManager: repo}
	ctx := context.Background()
	coin := &domain.Utxo{UtxoKey: domain.UtxoKey{TxID: "aa", VOut: 1}, SpentStatus: domain.UtxoStatus{Txid: "bb", BlockHash: "block", BlockTime: 123, BlockHeight: 1}}
	_, err := repo.UtxoRepository().AddUtxos(ctx, []*domain.Utxo{coin})
	require.NoError(t, err)
	_, err = repo.TransactionRepository().AddTransaction(ctx, &domain.Transaction{TxID: "bb", TxHex: "hex", BlockHash: "block", Accounts: map[string]struct{}{"account": {}}})
	require.NoError(t, err)
	coins, err := s.GetUtxos(ctx, []domain.UtxoKey{coin.UtxoKey, {TxID: "cc", VOut: 9}})
	require.NoError(t, err)
	require.Len(t, coins, 1)
	require.Equal(t, "bb", coins[0].SpentStatus.Txid)
	txs, err := s.ListTransactions(ctx)
	require.NoError(t, err)
	require.Len(t, txs, 1)
	require.Equal(t, "block", txs[0].BlockHash)
	txs[0].Accounts["extra"] = struct{}{}
	again, err := s.ListTransactions(ctx)
	require.NoError(t, err)
	require.Len(t, again[0].Accounts, 1)
}

type lockedRecoveryRepo struct{ domain.WalletRepository }

func (lockedRecoveryRepo) GetWallet(context.Context) (*domain.Wallet, error) {
	return &domain.Wallet{}, nil
}

type lockedRecoveryManager struct{ ports.RepoManager }

func (lockedRecoveryManager) WalletRepository() domain.WalletRepository { return lockedRecoveryRepo{} }
func TestLockedWalletHasNoRecoveryWatermark(t *testing.T) {
	s := &TransactionService{repoManager: lockedRecoveryManager{}}
	unlocked, timestamp, err := s.RecoveryTime(context.Background(), nil)
	require.NoError(t, err)
	require.False(t, unlocked)
	require.Zero(t, timestamp)
}
