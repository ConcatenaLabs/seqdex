package dbbadger

import "github.com/aejkcs50/seqdex/wallet/internal/core/domain"

// SetWalletLoadedHook makes repo call f each time it has loaded the wallet from the store,
// before it keeps what it read: a test holds a read there while it writes or resets.
func SetWalletLoadedHook(repo domain.WalletRepository, f func()) {
	repo.(*walletRepository).loaded = f
}

// SetWalletWriteHook makes repo call f before committing a write to the store: a test
// injects a write failure without mutating on-disk files.
func SetWalletWriteHook(repo domain.WalletRepository, f func() error) {
	repo.(*walletRepository).beforeWrite = f
}
