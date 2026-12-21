package wallet

import (
	"context"
	"fmt"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
	log "github.com/sirupsen/logrus"
)

func (s *Service) GetUtxos(ctx context.Context, coins []ports.Utxo) ([]ports.Utxo, error) {
	r, ok := s.wallet.(ports.WalletRecovery)
	if !ok {
		return nil, fmt.Errorf("wallet does not support recovery reads")
	}
	return r.GetUtxos(ctx, coins)
}
func (s *Service) ListTransactions(ctx context.Context, visit func(ports.WalletTxNotification)) error {
	r, ok := s.wallet.(ports.WalletRecovery)
	if !ok {
		return fmt.Errorf("wallet does not support recovery reads")
	}
	return r.ListTransactions(ctx, visit)
}

// Registration also requests a startup pass. The worker coalesces simultaneous
// stream reopens, invokes callbacks without holding its registry lock, and never
// retries failed reads in a tight loop.
func (s *Service) RegisterRecoveryHandler(handler func(context.Context) error) {
	s.recoveryMu.Lock()
	s.recoveryHandlers = append(s.recoveryHandlers, handler)
	s.recoveryMu.Unlock()
	select {
	case s.recoveryWake <- struct{}{}:
	default:
	}
}

// RegisterTradeRecoveryHandler also rechecks pending trades on bounded ticks.
func (s *Service) RegisterTradeRecoveryHandler(handler func(context.Context) error) {
	s.recoveryMu.Lock()
	s.periodicRecoveryHandlers = append(s.periodicRecoveryHandlers, handler)
	s.recoveryMu.Unlock()
	s.RegisterRecoveryHandler(handler)
}

const maxRetryInterval = 60 * time.Second

type recoveryRetry struct {
	delay time.Duration
	next  time.Time
}

func (s *Service) listenForRecovery() {
	s.listenForRecoveryWithInterval(time.Second)
}

func (s *Service) listenForRecoveryWithInterval(retryInterval time.Duration) {
	if retryInterval > maxRetryInterval {
		retryInterval = maxRetryInterval
	}
	ticker := time.NewTicker(retryInterval)
	defer ticker.Stop()
	var reopened <-chan struct{}
	if n, ok := s.wallet.Notification().(ports.ReconnectNotifications); ok {
		reopened = n.GetReconnectNotifications()
	}
	failed := make(map[int]recoveryRetry)
	failedPeriodic := make(map[int]recoveryRetry)
	for {
		periodic := false
		select {
		case <-s.recoveryCtx.Done():
			return
		case _, ok := <-reopened:
			if !ok {
				reopened = nil
				continue
			}
		case <-s.recoveryWake:
		case <-ticker.C:
			periodic = true
			s.pendingMu.Lock()
			pending := len(s.pendingTrades) > 0
			s.pendingMu.Unlock()
			if !pending && len(failed) == 0 && len(failedPeriodic) == 0 {
				continue
			}
		}
		if !periodic {
			failed = make(map[int]recoveryRetry)
			failedPeriodic = make(map[int]recoveryRetry)
		}
		update := func(states map[int]recoveryRetry, i int, err error) {
			if err == nil {
				delete(states, i)
				return
			}
			delay := states[i].delay
			if delay == 0 {
				delay = retryInterval
			} else {
				delay *= 2
				if delay > maxRetryInterval {
					delay = maxRetryInterval
				}
			}
			states[i] = recoveryRetry{delay: delay, next: time.Now().Add(delay)}
		}
		s.recoveryMu.Lock()
		handlers := append([]func(context.Context) error(nil), s.recoveryHandlers...)
		periodicHandlers := append([]func(context.Context) error(nil), s.periodicRecoveryHandlers...)
		s.recoveryMu.Unlock()
		run := func(handler func(context.Context) error) error {
			ctx, cancel := context.WithTimeout(s.recoveryCtx, time.Minute)
			defer cancel()
			err := handler(ctx)
			if err != nil {
				log.WithError(err).Warn("wallet reconciliation failed; retrying on the next recovery pass")
			}
			return err
		}
		for i, handler := range handlers {
			if s.recoveryCtx.Err() != nil {
				return
			}
			if periodic && (failed[i].delay == 0 || time.Now().Before(failed[i].next)) {
				continue
			}
			update(failed, i, run(handler))
		}
		if periodic {
			s.pendingMu.Lock()
			pending := len(s.pendingTrades) > 0
			s.pendingMu.Unlock()
			if pending || len(failedPeriodic) > 0 {
				for i, handler := range periodicHandlers {
					if (!pending && failedPeriodic[i].delay == 0) || time.Now().Before(failedPeriodic[i].next) {
						continue
					}
					if s.recoveryCtx.Err() != nil {
						return
					}
					update(failedPeriodic, i, run(handler))
				}
			}
		}
	}
}

// Named trade handlers allow reconciliation to remove terminal handlers even
// when no further live notification arrives. Never call a handler under pendingMu.
func (s *Service) RegisterPendingTradeHandler(id string, h func(ports.WalletUtxoNotification) bool) {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	if s.pendingTrades == nil {
		s.pendingTrades = make(map[string]func(ports.WalletUtxoNotification) bool)
	}
	if _, exists := s.pendingTrades[id]; !exists {
		s.pendingTrades[id] = h
	}
}
func (s *Service) RemovePendingTradeHandler(id string) {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	if _, exists := s.pendingTrades[id]; exists {
		delete(s.pendingTrades, id)
	}
}
func (s *Service) dispatchPendingTrades(n ports.WalletUtxoNotification) {
	s.pendingMu.Lock()
	handlers := make(map[string]func(ports.WalletUtxoNotification) bool, len(s.pendingTrades))
	for id, h := range s.pendingTrades {
		handlers[id] = h
	}
	s.pendingMu.Unlock()
	for id, h := range handlers {
		if callSafelyUtxoHandler(h, n) {
			s.RemovePendingTradeHandler(id)
		}
	}
}

func (s *Service) GetRecoveryUtxos(ctx context.Context, coins []ports.Utxo) ([]ports.Utxo, int64, error) {
	if wallet, ok := s.wallet.(interface {
		GetRecoveryUtxos(context.Context, []ports.Utxo) ([]ports.Utxo, int64, error)
	}); ok {
		return wallet.GetRecoveryUtxos(ctx, coins)
	}
	result, err := s.GetUtxos(ctx, coins)
	return result, 0, err
}
