package trade

import (
	"context"
	"fmt"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/core/domain"
	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
	log "github.com/sirupsen/logrus"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/psetv2"
	"github.com/vulpemventures/go-elements/transaction"
)

func tradeInputs(t *domain.Trade) ([]ports.Utxo, error) {
	if t.TxHex != "" {
		tx, err := transaction.NewTxFromHex(t.TxHex)
		if err != nil {
			return nil, err
		}
		coins := make([]ports.Utxo, 0, len(tx.Inputs))
		for _, in := range tx.Inputs {
			coins = append(coins, utxo{elementsutil.TxIDFromBytes(in.Hash), in.Index})
		}
		return coins, nil
	}
	p, err := psetv2.NewPsetFromBase64(t.PsetBase64)
	if err != nil {
		return nil, err
	}
	coins := make([]ports.Utxo, 0, len(p.Inputs))
	for _, in := range p.Inputs {
		coins = append(coins, utxo{elementsutil.TxIDFromBytes(in.PreviousTxid), in.PreviousTxIndex})
	}
	return coins, nil
}
func (s *Service) checkForPendingTrades() {
	if err := s.reconcilePendingTrades(context.Background()); err != nil {
		log.WithError(err).Warn("pending trade reconciliation failed")
	}
}
func (s *Service) reconcilePendingTrades(ctx context.Context) error {
	trades, err := s.repoManager.TradeRepository().GetPendingTrades(ctx)
	if err != nil {
		return err
	}
	var firstErr error
	for i := range trades {
		if err := ctx.Err(); err != nil {
			return err
		}
		t := &trades[i]
		if !t.IsAccepted() && !t.IsCompleted() {
			continue
		}
		coins, err := tradeInputs(t)
		if err == nil {
			// Install before reading state. Live events serialize on mu and re-read state.
			s.wallet.RegisterHandlerForUtxoEvent(s.makeTradeSettledOrExpired(t.Id, coins), t.Id)
			_, err = s.reconcileTrade(ctx, t.Id, coins)
		}
		if err != nil {
			log.WithError(err).Warnf("cannot reconcile trade %s", t.Id)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}
func (s *Service) makeTradeSettledOrExpired(id string, coins []ports.Utxo) func(ports.WalletUtxoNotification) bool {
	return func(n ports.WalletUtxoNotification) bool {
		matched := false
		for _, u := range n.GetUtxos() {
			for _, c := range coins {
				if u.GetTxid() == c.GetTxid() && u.GetIndex() == c.GetIndex() {
					matched = true
				}
			}
		}
		if !matched {
			return false
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		done, err := s.reconcileTrade(ctx, id, coins)
		if err != nil {
			log.WithError(err).Warnf("cannot reconcile trade %s", id)
		}
		return done
	}
}

// Network reads run outside mu. Re-read and commit under mu to prevent stale
// recovery observations from overwriting a concurrent terminal transition.
func (s *Service) reconcileTrade(ctx context.Context, id string, inputs []ports.Utxo) (bool, error) {
	s.mu.Lock()
	t, err := s.repoManager.TradeRepository().GetTradeById(ctx, id)
	if t != nil {
		snapshot := *t
		t = &snapshot
	}
	s.mu.Unlock()
	if err != nil {
		return false, err
	}
	if !t.IsAccepted() && !t.IsCompleted() {
		s.wallet.RemovePendingTradeHandler(id)
		return true, nil
	}
	coins, syncedTime, err := s.wallet.GetRecoveryUtxos(ctx, inputs)
	if err != nil {
		return false, err
	}
	if len(coins) == 0 {
		return false, fmt.Errorf("no wallet inputs found for trade %s", id)
	}
	expected := t.TxId
	if expected == "" {
		p, err := psetv2.NewPsetFromBase64(t.PsetBase64)
		if err != nil {
			return false, err
		}
		tx, err := p.UnsignedTx()
		if err != nil {
			return false, err
		}
		expected = tx.TxHash().String()
	}

	var settledAt int64
	matched := false
	for _, coin := range coins {
		status := coin.GetSpentStatus()
		if status == nil || status.GetTxid() == "" {
			continue
		}
		same := status.GetTxid() == expected
		if !same {
			raw, err := s.wallet.Transaction().GetTransaction(ctx, status.GetTxid())
			if err != nil {
				return false, err
			}
			spending, err := transaction.NewTxFromHex(raw)
			if err != nil {
				return false, err
			}
			var unsigned *transaction.Transaction
			if t.PsetBase64 != "" {
				p, err := psetv2.NewPsetFromBase64(t.PsetBase64)
				if err != nil {
					return false, err
				}
				unsigned, err = p.UnsignedTx()
				if err != nil {
					return false, err
				}
			} else {
				unsigned, err = transaction.NewTxFromHex(t.TxHex)
				if err != nil {
					return false, err
				}
			}
			same = normalizedTxID(spending) == normalizedTxID(unsigned)
		}
		if !same {
			continue
		}
		matched = true
		block := status.GetBlockInfo()
		if block != nil && block.GetHash() != "" {
			expected = status.GetTxid()
			settledAt = block.GetTimestamp()
			if settledAt <= 0 {
				settledAt = time.Now().Unix()
			}
			break
		}
	}
	if matched && settledAt == 0 {
		return false, nil
	}
	// Without a durable scanner watermark, unspent DB rows cannot prove expiry.
	if settledAt == 0 && (t.ExpiryTime <= 0 || syncedTime < t.ExpiryTime) {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err = s.repoManager.TradeRepository().GetTradeById(ctx, id)
	if err != nil {
		return false, err
	}
	if !t.IsAccepted() && !t.IsCompleted() {
		return true, nil
	}
	updated := *t
	if settledAt > 0 {
		updated.TxId = expected
		updated.Status.Failed = false
		if _, err := updated.Settle(settledAt); err != nil {
			return false, err
		}
	} else {
		if updated.ExpiryTime <= 0 || syncedTime < updated.ExpiryTime || time.Now().Unix() < updated.ExpiryTime {
			return false, nil
		}
		if _, err := updated.Expire(); err != nil {
			return false, err
		}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := s.repoManager.TradeRepository().UpdateTrade(ctx, id, func(*domain.Trade) (*domain.Trade, error) { return &updated, nil }); err != nil {
		return false, err
	}
	s.wallet.RemovePendingTradeHandler(id)
	if updated.IsSettled() {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			balance, _ := s.wallet.Account().GetBalance(ctx, updated.MarketName)
			if err := s.pubsub.PublishTradeSettledEvent(updated.MarketName, balance, updated); err != nil {
				log.WithError(err).Warnf("failed to publish settled trade %s", id)
			}
		}()
	}
	return true, nil
}

func normalizedTxID(tx *transaction.Transaction) string {
	for _, in := range tx.Inputs {
		in.Script = nil
		in.Witness = nil
	}
	return tx.TxHash().String()
}
