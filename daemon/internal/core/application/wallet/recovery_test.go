package wallet

import (
	"context"
	"fmt"
	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
	"github.com/stretchr/testify/require"
	"sync"
	"testing"
	"time"
)

func TestPendingHandlersDeduplicateAndUnregister(t *testing.T) {
	s := &Service{}
	var mu sync.Mutex
	calls := 0
	h := func(ports.WalletUtxoNotification) bool { mu.Lock(); defer mu.Unlock(); calls++; return true }
	s.RegisterHandlerForUtxoEvent(h, "trade")
	s.RegisterHandlerForUtxoEvent(h, "trade")
	s.dispatchPendingTrades(nil)
	s.dispatchPendingTrades(nil)
	require.Equal(t, 1, calls)
	s.pendingMu.Lock()
	require.Empty(t, s.pendingTrades)
	s.pendingMu.Unlock()
}

type recoveryWorkerWallet struct {
	ports.WalletService
	n ports.Notification
}

func (w recoveryWorkerWallet) Notification() ports.Notification { return w.n }

type recoveryWorkerNotifications struct {
	ports.Notification
	reopened chan struct{}
}

func (n recoveryWorkerNotifications) GetReconnectNotifications() <-chan struct{} { return n.reopened }
func TestRecoveryCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := recoveryWorkerNotifications{reopened: make(chan struct{})}
	s := &Service{wallet: recoveryWorkerWallet{n: n}, recoveryCtx: ctx, recoveryWake: make(chan struct{}, 1)}
	started, done := make(chan struct{}), make(chan struct{})
	s.RegisterRecoveryHandler(func(ctx context.Context) error { close(started); <-ctx.Done(); return ctx.Err() })
	go func() { defer close(done); s.listenForRecovery() }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("startup hook not invoked")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("recovery did not honor cancellation")
	}
}

func TestRecoveryBackoffAndWakeReset(t *testing.T) {
	for _, reconnect := range []bool{false, true} {
		t.Run(fmt.Sprint(reconnect), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			n := recoveryWorkerNotifications{reopened: make(chan struct{}, 1)}
			s := &Service{wallet: recoveryWorkerWallet{n: n}, recoveryCtx: ctx, recoveryWake: make(chan struct{}, 1)}
			calls := make(chan time.Time, 20)
			s.RegisterRecoveryHandler(func(context.Context) error { calls <- time.Now(); return fmt.Errorf("locked") })
			done := make(chan struct{})
			go func() { defer close(done); s.listenForRecoveryWithInterval(30 * time.Millisecond) }()
			defer func() { cancel(); <-done }()
			next := func() time.Time {
				select {
				case at := <-calls:
					return at
				case <-time.After(time.Second):
					t.Fatal("missing recovery")
					return time.Time{}
				}
			}
			previous := next()
			for _, delay := range []time.Duration{30, 60, 120} {
				at := next()
				require.GreaterOrEqual(t, at.Sub(previous), delay*time.Millisecond)
				previous = at
			}
			if reconnect {
				n.reopened <- struct{}{}
			} else {
				s.recoveryWake <- struct{}{}
			}
			at := next()
			require.Less(t, at.Sub(previous), 120*time.Millisecond)
			previous = at
			at = next()
			require.Less(t, at.Sub(previous), 120*time.Millisecond)
		})
	}
}
