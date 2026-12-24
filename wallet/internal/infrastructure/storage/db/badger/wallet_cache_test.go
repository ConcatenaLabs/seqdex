package dbbadger_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	dbbadger "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/badger"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

// The wallet is decoded once and kept: every read after a write sees the write (an account, a
// label, derived addresses, a deleted account, a reset and a new wallet), and a reader that
// changes the wallet it was given changes nothing kept.
func TestTheKeptWalletFollowsEveryWrite(t *testing.T) {
	ctx := context.Background()
	rm, err := dbbadger.NewRepoManager(t.TempDir(), nil)
	require.NoError(t, err)
	defer rm.Close()
	repo := rm.WalletRepository()
	require.NoError(t, repo.CreateWallet(ctx, newTestWallet(t)))
	require.NoError(t, repo.UnlockWallet(ctx, "password"))

	info, err := repo.CreateAccount(ctx, "acc", 1, false)
	require.NoError(t, err)
	w, err := repo.GetWallet(ctx)
	require.NoError(t, err)
	acc, err := w.GetAccount("acc")
	require.NoError(t, err, "a read after an account is made sees it")

	addrs, err := repo.DeriveNextExternalAddressesForAccount(ctx, "acc", 2)
	require.NoError(t, err)
	w, err = repo.GetWallet(ctx)
	require.NoError(t, err)
	acc, _ = w.GetAccount("acc")
	require.Equal(t, uint(2), acc.NextExternalIndex)
	for _, a := range addrs {
		require.Contains(t, acc.DerivationPathByScript, a.Script, "a read after a derivation sees its address")
	}
	held := len(acc.DerivationPathByScript)

	// a reader that changes what it was given: the kept wallet stays as stored
	w.Accounts[info.Namespace].Label = "changed by a reader"
	w.Accounts[info.Namespace].NextExternalIndex = 99
	delete(w.AccountsByLabel, "acc")
	_, err = w.DeriveNextExternalAddressForAccount(info.Namespace)
	require.NoError(t, err)
	w2, err := repo.GetWallet(ctx)
	require.NoError(t, err)
	acc2, err := w2.GetAccount("acc")
	require.NoError(t, err)
	require.Equal(t, "acc", acc2.Label)
	require.Equal(t, uint(2), acc2.NextExternalIndex)
	require.Len(t, acc2.DerivationPathByScript, held, "a reader's derivation reached the kept wallet")

	require.NoError(t, repo.UpdateWallet(ctx, func(w *domain.Wallet) (*domain.Wallet, error) {
		return w, w.SetLabelForAccount("acc", "renamed")
	}))
	w3, err := repo.GetWallet(ctx)
	require.NoError(t, err)
	_, err = w3.GetAccount("renamed")
	require.NoError(t, err, "a read after a label is set sees it")

	require.NoError(t, repo.DeleteAccount(ctx, "renamed"))
	w4, err := repo.GetWallet(ctx)
	require.NoError(t, err)
	_, err = w4.GetAccount(info.Namespace)
	require.ErrorIs(t, err, domain.ErrAccountNotFound, "a read after a deletion does not see the account")

	rm.Reset()
	_, err = repo.GetWallet(ctx)
	require.Error(t, err, "after a reset there is no wallet")
	require.NoError(t, repo.CreateWallet(ctx, newTestWallet(t)), "a restore writes a new wallet")
	w5, err := repo.GetWallet(ctx)
	require.NoError(t, err)
	require.Empty(t, w5.Accounts, "a read after the restore sees the new wallet")
}

// Derivations at once each keep their address: none is lost to another's write.
func TestDerivationsAtOnceAreAllKept(t *testing.T) {
	ctx := context.Background()
	rm, err := dbbadger.NewRepoManager(t.TempDir(), nil)
	require.NoError(t, err)
	defer rm.Close()
	repo := rm.WalletRepository()
	require.NoError(t, repo.CreateWallet(ctx, newTestWallet(t)))
	require.NoError(t, repo.UnlockWallet(ctx, "password"))
	_, err = repo.CreateAccount(ctx, "acc", 1, false)
	require.NoError(t, err)

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := repo.DeriveNextExternalAddressesForAccount(ctx, "acc", 1)
			require.NoError(t, err)
			_, err = repo.GetWallet(ctx)
			require.NoError(t, err)
		}()
	}
	wg.Wait()
	w, err := repo.GetWallet(ctx)
	require.NoError(t, err)
	acc, _ := w.GetAccount("acc")
	require.Equal(t, uint(20), acc.NextExternalIndex)
	require.Len(t, acc.DerivationPathByScript, 20)
}

// A write whose caller has gone, or that waited longer than its limit, writes nothing.
func TestAWriteLeavesWithItsCaller(t *testing.T) {
	ctx := context.Background()
	rm, err := dbbadger.NewRepoManager(t.TempDir(), nil)
	require.NoError(t, err)
	defer rm.Close()
	repo := rm.WalletRepository()
	require.NoError(t, repo.CreateWallet(ctx, newTestWallet(t)))
	require.NoError(t, repo.UnlockWallet(ctx, "password"))
	_, err = repo.CreateAccount(ctx, "acc", 1, false)
	require.NoError(t, err)

	hold := make(chan struct{})
	held := make(chan struct{})
	go repo.UpdateWallet(ctx, func(w *domain.Wallet) (*domain.Wallet, error) {
		close(held)
		<-hold
		return w, nil
	})
	<-held

	gone, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	_, err = repo.DeriveNextExternalAddressesForAccount(gone, "acc", 1)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	dbbadger.SetWalletWriteWait(100 * time.Millisecond)
	defer dbbadger.SetWalletWriteWait(30 * time.Second)
	_, err = repo.DeriveNextExternalAddressesForAccount(ctx, "acc", 1)
	require.True(t, errors.Is(err, dbbadger.ErrWalletBusy), "got %v", err)

	close(hold)
	time.Sleep(50 * time.Millisecond)
	w, err := repo.GetWallet(ctx)
	require.NoError(t, err)
	acc, _ := w.GetAccount("acc")
	require.Equal(t, uint(0), acc.NextExternalIndex, "a derivation given up on derived nothing")
}

type badgerWarnHook struct {
	mu      sync.Mutex
	entries []string
}

func (h *badgerWarnHook) Levels() []log.Level {
	return []log.Level{log.WarnLevel}
}

func (h *badgerWarnHook) Fire(e *log.Entry) error {
	h.mu.Lock()
	h.entries = append(h.entries, e.Message)
	h.mu.Unlock()
	return nil
}

func (h *badgerWarnHook) messages() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.entries...)
}

func TestWriteLockContentionLogsSparsely(t *testing.T) {
	ctx := context.Background()
	rm, err := dbbadger.NewRepoManager(t.TempDir(), nil)
	require.NoError(t, err)
	t.Cleanup(rm.Close)
	repo := rm.WalletRepository()
	require.NoError(t, repo.CreateWallet(ctx, newTestWallet(t)))
	require.NoError(t, repo.UnlockWallet(ctx, "password"))
	_, err = repo.CreateAccount(ctx, "acc", 1, false)
	require.NoError(t, err)

	hook := &badgerWarnHook{}
	logger := log.StandardLogger()
	prevLevel := logger.GetLevel()
	if prevLevel < log.WarnLevel {
		logger.SetLevel(log.WarnLevel)
	}
	prevHooks := logger.ReplaceHooks(log.LevelHooks{})
	logger.AddHook(hook)
	t.Cleanup(func() {
		logger.ReplaceHooks(prevHooks)
		logger.SetLevel(prevLevel)
	})

	hold := make(chan struct{})
	held := make(chan struct{})
	holderDone := make(chan struct{})
	var releaseOnce sync.Once
	releaseHolder := func() {
		releaseOnce.Do(func() { close(hold) })
		<-holderDone
	}
	go func() {
		defer close(holderDone)
		_ = repo.UpdateWallet(ctx, func(w *domain.Wallet) (*domain.Wallet, error) {
			close(held)
			<-hold
			return w, nil
		})
	}()
	t.Cleanup(releaseHolder)
	<-held

	defer dbbadger.SetWalletWriteWait(30 * time.Second)

	dbbadger.SetWalletWriteWait(20 * time.Millisecond)
	for i := 0; i < 9; i++ {
		_, err = repo.DeriveNextExternalAddressesForAccount(ctx, "acc", 1)
		require.ErrorIs(t, err, dbbadger.ErrWalletBusy)
	}

	// Generous write wait and deterministic synchronization so cancellations
	// always happen while blocked in takeWriteLock's contended select.
	dbbadger.SetWalletWriteWait(5 * time.Second)
	for i := 0; i < 5; i++ {
		baseCtx, cancel := context.WithCancel(ctx)
		wctx := &notifyWaitCtx{Context: baseCtx, waiting: make(chan struct{})}
		errCh := make(chan error, 1)
		go func() {
			_, derr := repo.DeriveNextExternalAddressesForAccount(wctx, "acc", 1)
			errCh <- derr
		}()
		select {
		case <-wctx.waiting:
		case <-time.After(time.Second):
			cancel()
			t.Fatal("writer did not enter contended wait")
		}
		cancel()
		require.ErrorIs(t, <-errCh, context.Canceled)
	}

	releaseHolder()

	// Lock remains healthy and usable after refusals and abandoned waits.
	addrs, err := repo.DeriveNextExternalAddressesForAccount(ctx, "acc", 1)
	require.NoError(t, err)
	require.Len(t, addrs, 1)

	var refusedLogs, abandonedLogs []string
	for _, msg := range hook.messages() {
		switch {
		case strings.Contains(msg, "write refused after waiting "):
			refusedLogs = append(refusedLogs, msg)
		case strings.Contains(msg, "write abandoned after waiting "):
			abandonedLogs = append(abandonedLogs, msg)
		}
	}
	require.Len(t, refusedLogs, 4, "expected sparse write refusal warnings on 1,2,4,8; got %v", refusedLogs)
	for i, want := range []string{"refused=1)", "refused=2)", "refused=4)", "refused=8)"} {
		require.Contains(t, refusedLogs[i], want)
	}
	require.Len(t, abandonedLogs, 3, "expected sparse write abandoned warnings on 1,2,4; got %v", abandonedLogs)
	for i, want := range []string{"abandoned=1)", "abandoned=2)", "abandoned=4)"} {
		require.Contains(t, abandonedLogs[i], want)
	}
}

type notifyWaitCtx struct {
	context.Context
	once    sync.Once
	waiting chan struct{}
}

func (c *notifyWaitCtx) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}
