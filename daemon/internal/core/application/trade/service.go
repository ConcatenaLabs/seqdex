package trade

import (
	"context"
	"fmt"
	"math"
	"sync"

	"github.com/aejkcs50/seqdex/daemon/internal/core/application/pubsub"
	"github.com/aejkcs50/seqdex/daemon/internal/core/application/wallet"
	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
	"github.com/shopspring/decimal"
	log "github.com/sirupsen/logrus"
)

var (
	ErrServiceUnavailable = fmt.Errorf("service is unavailable, retry later")
	ErrMarketUnavailable  = fmt.Errorf("market is closed, retry later")

	minSatsPerByte = decimal.NewFromFloat(0.1)
	maxSatsPerByte = decimal.NewFromInt(10000)
)

type Service struct {
	wallet      *wallet.Service
	pubsub      *pubsub.Service
	repoManager ports.RepoManager

	priceSlippage    decimal.Decimal
	milliSatsPerByte uint64
	mu               sync.Mutex
}

func NewService(
	walletSvc *wallet.Service,
	pubsubSvc *pubsub.Service,
	repoManager ports.RepoManager,
	priceSlippage, satsPerByte decimal.Decimal,
) (*Service, error) {
	if walletSvc == nil {
		return nil, fmt.Errorf("missing wallet service")
	}
	if pubsubSvc == nil {
		return nil, fmt.Errorf("missing pubsub service")
	}
	if repoManager == nil {
		return nil, fmt.Errorf("missing repo manager")
	}
	if satsPerByte.LessThan(minSatsPerByte) ||
		satsPerByte.GreaterThan(maxSatsPerByte) {
		return nil, fmt.Errorf(
			"sats per byte ratio must be in range [%s, %s]",
			minSatsPerByte, maxSatsPerByte,
		)
	}
	msatsPerByte := satsPerByte.Mul(decimal.NewFromInt(1000)).BigInt().Uint64()

	svc := &Service{
		wallet: walletSvc, pubsub: pubsubSvc, repoManager: repoManager, priceSlippage: priceSlippage, milliSatsPerByte: msatsPerByte,
	}

	svc.wallet.RegisterTradeRecoveryHandler(svc.reconcilePendingTrades)
	return svc, nil
}

func (s *Service) GetTradableMarkets(ctx context.Context) ([]ports.MarketInfo, error) {
	markets, err := s.repoManager.MarketRepository().GetTradableMarkets(ctx)
	if err != nil {
		return nil, ErrServiceUnavailable
	}
	return marketList(markets).toPortableList(), nil
}

func (s *Service) GetMarketPrice(
	ctx context.Context, market ports.Market,
) (decimal.Decimal, uint64, error) {
	mkt, err := s.repoManager.MarketRepository().GetMarketByAssets(
		ctx, market.GetBaseAsset(), market.GetQuoteAsset(),
	)
	if err != nil {
		return decimal.Zero, 0, ErrServiceUnavailable
	}

	balance, err := s.wallet.Account().GetBalance(ctx, mkt.Name)
	if err != nil {
		return decimal.Zero, 0, ErrServiceUnavailable
	}

	baseAssetBalance := balance[mkt.BaseAsset].GetConfirmedBalance()
	quoteAssetBalance := balance[mkt.QuoteAsset].GetConfirmedBalance()

	spotPrice, err := mkt.SpotPrice(baseAssetBalance, quoteAssetBalance)
	if err != nil {
		log.WithError(err).Debug("error while retrieving spot price")
		return decimal.Zero, 0, ErrServiceUnavailable
	}

	// The min tradable amount is the max value between 1 sat of base asset amd
	// the amount corresponding for 1 sat of quote asset.
	minTradableAmount := decimal.NewFromFloat(
		math.Pow10(-int(mkt.BaseAssetPrecision)),
	)
	if amount := decimal.NewFromFloat(
		math.Pow10(-int(mkt.QuoteAssetPrecision)),
	).Mul(spotPrice.GetBasePrice()); amount.GreaterThan(minTradableAmount) {
		minTradableAmount = amount
	}
	minTradableAmount = minTradableAmount.Mul(decimal.NewFromFloat(
		math.Pow10(int(mkt.BaseAssetPrecision)),
	))

	return spotPrice.GetQuotePrice(), minTradableAmount.BigInt().Uint64(), nil
}

func (s *Service) GetMarketBalance(
	ctx context.Context, market ports.Market,
) (ports.MarketInfo, error) {
	mkt, err := s.repoManager.MarketRepository().GetMarketByAssets(
		ctx, market.GetBaseAsset(), market.GetQuoteAsset(),
	)
	if err != nil {
		return nil, err
	}

	balance, err := s.wallet.Account().GetBalance(ctx, mkt.Name)
	if err != nil {
		return nil, err
	}

	return marketInfo{*mkt, balance}, nil
}
