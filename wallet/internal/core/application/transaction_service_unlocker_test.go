package application

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	"github.com/stretchr/testify/require"
)

type stubRepoManager struct {
	ports.RepoManager
	utxoRepo domain.UtxoRepository
}

func (s *stubRepoManager) UtxoRepository() domain.UtxoRepository {
	return s.utxoRepo
}

type stubUtxoRepo struct {
	domain.UtxoRepository

	mu           sync.Mutex
	utxos        map[domain.UtxoKey]*domain.Utxo
	getErrors    int
	unlockErrors int
	partialOnce  bool
	beforeGet2   func()
	unlockCalls  atomic.Int32
	getCalls     atomic.Int32
}

func (r *stubUtxoRepo) GetUtxosByKey(_ context.Context, keys []domain.UtxoKey) ([]*domain.Utxo, error) {
	call := r.getCalls.Add(1)
	if call == 2 && r.beforeGet2 != nil {
		r.beforeGet2()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.getErrors > 0 {
		r.getErrors--
		return nil, errors.New("transient get error")
	}
	res := make([]*domain.Utxo, 0, len(keys))
	for _, k := range keys {
		if u, ok := r.utxos[k]; ok {
			cp := *u
			res = append(res, &cp)
		}
	}
	return res, nil
}

func (r *stubUtxoRepo) UnlockUtxos(_ context.Context, keys []domain.UtxoKey) (int, error) {
	r.mu.Lock()
	if r.unlockErrors > 0 {
		r.unlockErrors--
		r.mu.Unlock()
		r.unlockCalls.Add(1)
		return 0, errors.New("transient unlock error")
	}
	unlocked := 0
	for _, k := range keys {
		if u, ok := r.utxos[k]; ok && u.CanUnlock() {
			u.Unlock()
			unlocked++
			if r.partialOnce {
				r.partialOnce = false
				break
			}
		}
	}
	r.mu.Unlock()
	r.unlockCalls.Add(1)
	return unlocked, nil
}

func countUnlockerGoroutines() int {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	stack := string(buf[:n])
	return strings.Count(stack, "spawnUtxoUnlocker.func") +
		strings.Count(stack, "spawnUnlockersForUtxos.func")
}

func waitNoUnlockerGoroutines(t *testing.T, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if countUnlockerGoroutines() == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	require.Equal(t, 0, countUnlockerGoroutines(), "unlocker goroutines leaked")
}

func waitForCalls(t *testing.T, counter *atomic.Int32, min int32, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if counter.Load() >= min {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	require.GreaterOrEqual(t, counter.Load(), min)
}

func TestSpawnUtxoUnlockerExitsCleanly(t *testing.T) {
	t.Run("empty_and_already_unlocked_spawn_nothing", func(t *testing.T) {
		key := domain.UtxoKey{TxID: "tx-unlocked", VOut: 0}
		repo := &stubUtxoRepo{
			utxos: map[domain.UtxoKey]*domain.Utxo{
				key: {UtxoKey: key},
			},
		}
		ts := &TransactionService{
			repoManager:        &stubRepoManager{utxoRepo: repo},
			utxoExpiryDuration: 20 * time.Millisecond,
			log:                func(string, ...interface{}) {},
		}

		ts.spawnUtxoUnlocker(nil)
		require.Equal(t, int32(0), repo.getCalls.Load())
		ts.spawnUtxoUnlocker([]domain.UtxoKey{key})
		require.Equal(t, int32(1), repo.getCalls.Load())
		require.Equal(t, 0, countUnlockerGoroutines())
	})

	t.Run("unlocks_expired_and_exits_without_leak", func(t *testing.T) {
		key := domain.UtxoKey{TxID: "tx-unlock", VOut: 0}
		now := time.Now().Add(-5 * time.Second).Unix()
		repo := &stubUtxoRepo{
			utxos: map[domain.UtxoKey]*domain.Utxo{
				key: {
					UtxoKey:             key,
					LockTimestamp:       now,
					LockExpiryTimestamp: now + 1,
				},
			},
		}
		ts := &TransactionService{
			repoManager:        &stubRepoManager{utxoRepo: repo},
			utxoExpiryDuration: 20 * time.Millisecond,
			log:                func(string, ...interface{}) {},
		}

		ts.spawnUtxoUnlocker([]domain.UtxoKey{key})
		waitForCalls(t, &repo.unlockCalls, 1, 2*time.Second)
		waitNoUnlockerGoroutines(t, 2*time.Second)

		require.Equal(t, int32(1), repo.unlockCalls.Load())
		repo.mu.Lock()
		require.False(t, repo.utxos[key].IsLocked())
		repo.mu.Unlock()
	})

	t.Run("spent_utxo_exits_without_deadlock", func(t *testing.T) {
		key := domain.UtxoKey{TxID: "tx-spent", VOut: 1}
		now := time.Now().Add(-5 * time.Second).Unix()
		repo := &stubUtxoRepo{
			utxos: map[domain.UtxoKey]*domain.Utxo{
				key: {
					UtxoKey:             key,
					LockTimestamp:       now,
					LockExpiryTimestamp: now + 1,
					SpentStatus:         domain.UtxoStatus{Txid: "spend-tx"},
				},
			},
		}
		ts := &TransactionService{
			repoManager:        &stubRepoManager{utxoRepo: repo},
			utxoExpiryDuration: 20 * time.Millisecond,
			log:                func(string, ...interface{}) {},
		}

		ts.spawnUtxoUnlocker([]domain.UtxoKey{key})
		waitForCalls(t, &repo.getCalls, 2, 2*time.Second)
		waitNoUnlockerGoroutines(t, 2*time.Second)
		require.Equal(t, int32(0), repo.unlockCalls.Load())
	})

	t.Run("retries_initial_get_error_then_unlocks_and_exits", func(t *testing.T) {
		key := domain.UtxoKey{TxID: "tx-init-err", VOut: 0}
		now := time.Now().Add(-5 * time.Second).Unix()
		repo := &stubUtxoRepo{
			getErrors: 2,
			utxos: map[domain.UtxoKey]*domain.Utxo{
				key: {
					UtxoKey:             key,
					LockTimestamp:       now,
					LockExpiryTimestamp: now + 1,
				},
			},
		}
		ts := &TransactionService{
			repoManager:        &stubRepoManager{utxoRepo: repo},
			utxoExpiryDuration: 20 * time.Millisecond,
			log:                func(string, ...interface{}) {},
		}

		ts.spawnUtxoUnlocker([]domain.UtxoKey{key})
		waitForCalls(t, &repo.unlockCalls, 1, 2*time.Second)
		waitNoUnlockerGoroutines(t, 2*time.Second)

		repo.mu.Lock()
		require.False(t, repo.utxos[key].IsLocked())
		repo.mu.Unlock()
	})

	t.Run("retries_transient_unlock_error_then_exits", func(t *testing.T) {
		key := domain.UtxoKey{TxID: "tx-retry", VOut: 2}
		now := time.Now().Add(-5 * time.Second).Unix()
		repo := &stubUtxoRepo{
			unlockErrors: 2,
			utxos: map[domain.UtxoKey]*domain.Utxo{
				key: {
					UtxoKey:             key,
					LockTimestamp:       now,
					LockExpiryTimestamp: now + 1,
				},
			},
		}
		ts := &TransactionService{
			repoManager:        &stubRepoManager{utxoRepo: repo},
			utxoExpiryDuration: 20 * time.Millisecond,
			log:                func(string, ...interface{}) {},
		}

		ts.spawnUtxoUnlocker([]domain.UtxoKey{key})
		waitForCalls(t, &repo.unlockCalls, 3, 2*time.Second)
		waitNoUnlockerGoroutines(t, 2*time.Second)

		require.Equal(t, int32(3), repo.unlockCalls.Load())
		repo.mu.Lock()
		require.False(t, repo.utxos[key].IsLocked())
		repo.mu.Unlock()
	})

	t.Run("retries_partial_unlock_until_all_unlocked", func(t *testing.T) {
		k1 := domain.UtxoKey{TxID: "tx-partial", VOut: 0}
		k2 := domain.UtxoKey{TxID: "tx-partial", VOut: 1}
		now := time.Now().Add(-5 * time.Second).Unix()
		repo := &stubUtxoRepo{
			partialOnce: true,
			utxos: map[domain.UtxoKey]*domain.Utxo{
				k1: {UtxoKey: k1, LockTimestamp: now, LockExpiryTimestamp: now + 1},
				k2: {UtxoKey: k2, LockTimestamp: now, LockExpiryTimestamp: now + 1},
			},
		}
		ts := &TransactionService{
			repoManager:        &stubRepoManager{utxoRepo: repo},
			utxoExpiryDuration: 20 * time.Millisecond,
			log:                func(string, ...interface{}) {},
		}

		ts.spawnUtxoUnlocker([]domain.UtxoKey{k1, k2})
		waitForCalls(t, &repo.unlockCalls, 2, 2*time.Second)
		waitNoUnlockerGoroutines(t, 2*time.Second)

		repo.mu.Lock()
		require.False(t, repo.utxos[k1].IsLocked())
		require.False(t, repo.utxos[k2].IsLocked())
		repo.mu.Unlock()
	})

	t.Run("persistent_unlock_error_exits_after_cap", func(t *testing.T) {
		key := domain.UtxoKey{TxID: "tx-perm-err", VOut: 0}
		now := time.Now().Add(-5 * time.Second).Unix()
		repo := &stubUtxoRepo{
			unlockErrors: maxUnlockerConsecutiveErrors + 5,
			utxos: map[domain.UtxoKey]*domain.Utxo{
				key: {
					UtxoKey:             key,
					LockTimestamp:       now,
					LockExpiryTimestamp: now + 1,
				},
			},
		}
		ts := &TransactionService{
			repoManager:        &stubRepoManager{utxoRepo: repo},
			utxoExpiryDuration: 10 * time.Millisecond,
			log:                func(string, ...interface{}) {},
		}

		ts.spawnUtxoUnlocker([]domain.UtxoKey{key})
		waitForCalls(t, &repo.unlockCalls, maxUnlockerConsecutiveErrors, 3*time.Second)
		waitNoUnlockerGoroutines(t, 2*time.Second)
		require.Equal(t, int32(maxUnlockerConsecutiveErrors), repo.unlockCalls.Load())
	})

	t.Run("relocked_utxo_is_not_unlocked_by_stale_unlocker", func(t *testing.T) {
		key := domain.UtxoKey{TxID: "tx-relocked", VOut: 3}
		oldLock := time.Now().Add(-5 * time.Second).Unix()
		newLock := time.Now().Unix() + 10
		relockDone := make(chan struct{})
		enteredGet2 := make(chan struct{})
		repo := &stubUtxoRepo{
			utxos: map[domain.UtxoKey]*domain.Utxo{
				key: {
					UtxoKey:             key,
					LockTimestamp:       oldLock,
					LockExpiryTimestamp: oldLock + 1,
				},
			},
			beforeGet2: func() {
				close(enteredGet2)
				<-relockDone
			},
		}
		ts := &TransactionService{
			repoManager:        &stubRepoManager{utxoRepo: repo},
			utxoExpiryDuration: 20 * time.Millisecond,
			log:                func(string, ...interface{}) {},
		}

		ts.spawnUtxoUnlocker([]domain.UtxoKey{key})
		select {
		case <-enteredGet2:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for unlocker tick")
		}
		repo.mu.Lock()
		repo.utxos[key].LockTimestamp = newLock
		repo.utxos[key].LockExpiryTimestamp = newLock + 120
		repo.mu.Unlock()
		close(relockDone)

		waitNoUnlockerGoroutines(t, 2*time.Second)
		require.Equal(t, int32(0), repo.unlockCalls.Load())
		repo.mu.Lock()
		require.True(t, repo.utxos[key].IsLocked())
		repo.mu.Unlock()
	})

	t.Run("mixed_expiry_group_unlocks_earlier_before_later", func(t *testing.T) {
		kEarly := domain.UtxoKey{TxID: "tx-mixed", VOut: 0}
		kLate := domain.UtxoKey{TxID: "tx-mixed", VOut: 1}
		now := time.Now().Unix()
		lockTs := now - 5
		earlyExpiry := now - 1
		lateExpiry := now + 2
		repo := &stubUtxoRepo{
			utxos: map[domain.UtxoKey]*domain.Utxo{
				kEarly: {UtxoKey: kEarly, LockTimestamp: lockTs, LockExpiryTimestamp: earlyExpiry},
				kLate:  {UtxoKey: kLate, LockTimestamp: lockTs, LockExpiryTimestamp: lateExpiry},
			},
		}
		ts := &TransactionService{
			repoManager:        &stubRepoManager{utxoRepo: repo},
			utxoExpiryDuration: 20 * time.Millisecond,
			log:                func(string, ...interface{}) {},
		}

		ts.spawnUtxoUnlocker([]domain.UtxoKey{kEarly, kLate})
		// Early UTXO unlocks promptly without waiting for lateExpiry.
		waitForCalls(t, &repo.unlockCalls, 1, 500*time.Millisecond)
		repo.mu.Lock()
		require.False(t, repo.utxos[kEarly].IsLocked())
		require.True(t, repo.utxos[kLate].IsLocked())
		repo.mu.Unlock()

		// Late UTXO unlocks once its expiry passes, then all goroutines exit.
		waitForCalls(t, &repo.unlockCalls, 2, 4*time.Second)
		waitNoUnlockerGoroutines(t, 2*time.Second)
		repo.mu.Lock()
		require.False(t, repo.utxos[kLate].IsLocked())
		repo.mu.Unlock()
	})
}
