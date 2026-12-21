package application

import (
	"context"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
)

func (s *TransactionService) GetUtxos(ctx context.Context, keys []domain.UtxoKey) (Utxos, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.repoManager.UtxoRepository().GetUtxosByKey(ctx, keys)
}
func (s *TransactionService) ListTransactions(ctx context.Context, filters ...domain.TransactionFilter) ([]*domain.Transaction, error) {
	return s.repoManager.TransactionRepository().ListTransactions(ctx, filters...)
}

func (s *TransactionService) RecoveryTime(ctx context.Context, keys []domain.UtxoKey) (bool, int64, error) {
	wallet, err := s.repoManager.WalletRepository().GetWallet(ctx)
	if err != nil {
		return false, 0, err
	}
	if wallet == nil || wallet.IsLocked() {
		return false, 0, nil
	}
	scanner, ok := s.bcScanner.(interface {
		RecoveryTime(context.Context, []string) (int64, error)
	})
	if !ok {
		return true, 0, nil
	}
	coins, err := s.GetUtxos(ctx, keys)
	if err != nil {
		return false, 0, err
	}
	names := map[string]bool{}
	for _, coin := range coins {
		if coin.AccountName != "" {
			names[coin.AccountName] = true
		}
	}
	accounts := make([]string, 0, len(names))
	for name := range names {
		accounts = append(accounts, name)
	}
	timestamp, err := scanner.RecoveryTime(ctx, accounts)
	if err != nil {
		return false, 0, err
	}
	wallet, err = s.repoManager.WalletRepository().GetWallet(ctx)
	if err != nil {
		return false, 0, err
	}
	if wallet == nil || wallet.IsLocked() {
		return false, 0, nil
	}
	return true, timestamp, nil
}

func (s *TransactionService) RecoveryHeight(ctx context.Context) (uint64, error) {
	w, err := s.repoManager.WalletRepository().GetWallet(ctx)
	if err != nil {
		return 0, err
	}
	if w == nil || w.IsLocked() {
		return 0, nil
	}
	scanner, ok := s.bcScanner.(interface {
		RecoveryHeight(context.Context, []string) (uint64, error)
	})
	if !ok {
		return 0, nil
	}
	accounts := make([]string, 0, len(w.Accounts))
	for _, a := range w.Accounts {
		accounts = append(accounts, a.Namespace)
	}
	return scanner.RecoveryHeight(ctx, accounts)
}
