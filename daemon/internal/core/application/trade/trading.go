package trade

import (
	"context"
	"fmt"

	"github.com/aejkcs50/seqdex/daemon/internal/core/domain"
	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
	pkgswap "github.com/aejkcs50/seqdex/daemon/pkg/swap"
	log "github.com/sirupsen/logrus"
)

func (s *Service) TradePreview(
	ctx context.Context, market ports.Market,
	tradeType ports.TradeType, amount uint64, asset, feeAsset string,
) (ports.TradePreview, error) {
	if asset != market.GetBaseAsset() && asset != market.GetQuoteAsset() {
		return nil, fmt.Errorf("asset must match one of those of the market")
	}

	mkt, err := s.repoManager.MarketRepository().GetMarketByAssets(
		ctx, market.GetBaseAsset(), market.GetQuoteAsset(),
	)
	if err != nil {
		log.WithError(err).Debug("failed to fetch market")
		return nil, ErrServiceUnavailable
	}

	if !mkt.IsTradable() {
		return nil, ErrMarketUnavailable
	}

	balance, err := s.wallet.Account().GetBalance(ctx, mkt.Name)
	if err != nil {
		log.WithError(err).Warn("failed to fetch market balance")
		return nil, ErrServiceUnavailable
	}

	return tradePreview(*mkt, balance, tradeType, feeAsset, asset, amount)
}

func (s *Service) TradePropose(
	ctx context.Context, market ports.Market,
	tradeType ports.TradeType, swapRequest ports.SwapRequest,
) (ports.SwapAccept, ports.SwapFail, int64, error) {
	mkt, err := s.repoManager.MarketRepository().GetMarketByAssets(
		ctx, market.GetBaseAsset(), market.GetQuoteAsset(),
	)
	if err != nil {
		log.WithError(err).Debug("failed to fetch market")
		return nil, nil, -1, ErrServiceUnavailable
	}

	if !mkt.IsTradable() {
		return nil, nil, -1, ErrMarketUnavailable
	}

	balance, err := s.wallet.Account().GetBalance(ctx, mkt.Name)
	if err != nil {
		log.WithError(err).Warn("failed to fetch market balance")
		return nil, nil, -1, ErrServiceUnavailable
	}

	trade := domain.NewTrade()

	defer func() {
		ctx := context.Background()
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := s.repoManager.TradeRepository().AddTrade(ctx, trade); err != nil {
			log.WithError(err).Warnf("failed to add trade with id %s", trade.Id)
			return
		}
		log.Debugf("added new trade with id %s", trade.Id)
		if trade.IsAccepted() {
			coins, err := tradeInputs(trade)
			if err == nil {
				s.wallet.RegisterHandlerForUtxoEvent(s.makeTradeSettledOrExpired(trade.Id, coins), trade.Id)
			}
		}
	}()

	feeAsset := swapRequest.GetFeeAsset()
	feesToAdd := tradeType.IsBuy() && feeAsset == mkt.QuoteAsset ||
		tradeType.IsSell() && feeAsset == mkt.BaseAsset

	if !isValidTradePrice(
		*mkt, balance, tradeType, swapRequest, s.priceSlippage,
	) {
		trade.Fail(
			swapRequest.GetId(), pkgswap.ErrCodeBadPricingSwapRequest,
		)
		return nil, trade.SwapFailMessage(), -1, nil
	}

	if ok, _ := trade.Propose(
		tradeTypeInfo{tradeType}.toDomain(), swapRequestInfo{swapRequest}.toDomain(),
		mkt.Name, mkt.BaseAsset, mkt.QuoteAsset,
		mkt.PercentageFee, mkt.FixedFee, nil,
	); !ok {
		return nil, trade.SwapFailMessage(), -1, nil
	}

	signedPset, selectedUtxos, tradeExpiryTime, err := s.wallet.CompleteSwap(
		mkt.Name, swapRequest, s.milliSatsPerByte, feesToAdd, true,
	)
	if err != nil {
		log.WithError(err).Warn("failed to complete swap request")
		return nil, nil, 0, ErrServiceUnavailable
	}

	unblindedIns := make([]domain.UnblindedInput, 0, len(selectedUtxos))
	for i, u := range selectedUtxos {
		unblindedIns = append(unblindedIns, domain.UnblindedInput{
			Index:         uint32(i),
			Asset:         u.GetAsset(),
			Amount:        u.GetValue(),
			AssetBlinder:  u.GetAssetBlinder(),
			AmountBlinder: u.GetValueBlinder(),
		})
	}
	if ok, _ := trade.Accept(signedPset, unblindedIns, tradeExpiryTime); !ok {
		return nil, trade.SwapFailMessage(), -1, nil
	}

	// The deferred insert registers the handler after persistence.

	return swapAcceptInfo{trade.SwapAcceptMessage()}, nil,
		trade.ExpiryTime, nil
}

func (s *Service) TradeComplete(
	ctx context.Context,
	swapComplete ports.SwapComplete, swapFail ports.SwapFail,
) (txidRes string, swapFailRes ports.SwapFail, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if swapFail != nil {
		return s.tradeFail(ctx, swapFail)
	}

	trade, err := s.repoManager.TradeRepository().GetTradeBySwapAcceptId(
		ctx, swapComplete.GetAcceptId(),
	)
	if err != nil {
		return "", nil, err
	}
	if trade.IsExpired() {
		return "", nil, fmt.Errorf("trade is expired")
	}

	defer func() {
		if _err := s.repoManager.TradeRepository().UpdateTrade(
			ctx, trade.Id, func(current *domain.Trade) (*domain.Trade, error) {
				if current.IsSettled() || current.Status.Code == domain.TradeStatusCodeExpired {
					return current, nil
				}
				return trade, nil
			},
		); _err != nil {
			err = _err
			txidRes = ""
			swapFailRes = nil
		}
	}()

	ok, _ := trade.Complete(swapComplete.GetTransaction())
	if !ok {
		return "", trade.SwapFailMessage(), nil
	}

	log.Debugf("trade with id %s completed", trade.Id)

	s.mu.Unlock()
	txid, err := s.wallet.Transaction().BroadcastTransaction(ctx, trade.TxHex)
	s.mu.Lock()
	if err != nil {
		log.WithError(err).Debugf("failed to broadcast trade with id %s", trade.Id)
		trade.Fail(
			trade.SwapAccept.Id, pkgswap.ErrCodeFailedToBroadcast,
		)
		return "", trade.SwapFailMessage(), nil
	}

	log.Debugf("trade with id %s broadcasted: %s", trade.Id, txid)

	return txid, nil, nil
}

func (s *Service) tradeFail(
	ctx context.Context, swapFail ports.SwapFail,
) (string, ports.SwapFail, error) {
	swapAcceptId := swapFail.GetMessageId()
	trade, err := s.repoManager.TradeRepository().GetTradeBySwapAcceptId(
		ctx, swapAcceptId,
	)
	if err != nil {
		return "", nil, err
	}

	trade.Fail(
		swapAcceptId, pkgswap.ErrCodeAborted,
	)

	if err := s.repoManager.TradeRepository().UpdateTrade(
		ctx, trade.Id, func(_ *domain.Trade) (*domain.Trade, error) {
			return trade, nil
		},
	); err != nil {
		log.WithError(err).Warnf("failed to abort trade with id %s", trade.Id)
		return "", nil, ErrServiceUnavailable
	}

	return "", trade.SwapFailMessage(), nil
}
