package operator

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/core/application/pubsub"
	"github.com/aejkcs50/seqdex/daemon/internal/core/application/wallet"
	"github.com/aejkcs50/seqdex/daemon/internal/core/domain"
	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
	"github.com/aejkcs50/seqdex/daemon/pkg/registry"
	"github.com/aejkcs50/seqdex/daemon/pkg/seqnet"
	"github.com/shopspring/decimal"
	log "github.com/sirupsen/logrus"
	"github.com/vulpemventures/go-elements/confidential"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/network"
	"github.com/vulpemventures/go-elements/slip77"
	"github.com/vulpemventures/go-elements/transaction"
)

var (
	minSatsPerByte = decimal.NewFromFloat(0.1)
	maxSatsPerByte = decimal.NewFromInt(10000)
)

type service struct {
	wallet      *wallet.Service
	pubsub      *pubsub.Service
	repoManager ports.RepoManager

	feeAccountBalanceThreshold uint64
	network                    network.Network
	accounts                   *accountMap
	milliSatsPerByte           uint64
	// registry sources an asset's precision (decimal places) at market
	// creation. It is nil when no registry URL is configured, in which case
	// precision falls back to the CLI flag / the default.
	registry *registry.Client
}

func NewService(
	walletSvc *wallet.Service, pubsubSvc *pubsub.Service,
	repoManager ports.RepoManager, feeAccountBalanceThreshold uint64,
	satsPerByte decimal.Decimal, registryURL string,
) (*service, error) {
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
	info, err := walletSvc.Wallet().Info(context.Background())
	if err != nil {
		return nil, fmt.Errorf("failed to connect to wallet: %s", err)
	}

	labelsByNamespace := make(map[string]string)
	for _, account := range info.GetAccounts() {
		labelsByNamespace[account.GetNamespace()] = account.GetLabel()
	}
	accounts := &accountMap{&sync.RWMutex{}, labelsByNamespace}

	svc := &service{
		walletSvc, pubsubSvc, repoManager, feeAccountBalanceThreshold,
		walletSvc.Network(), accounts, msatsPerByte,
		registry.NewClient(registryURL),
	}

	classify := svc.transactionClassifier()
	svc.wallet.RegisterHandlerForTxEvent(func(n ports.WalletTxNotification) bool { return classify(context.Background(), n) })
	svc.wallet.RegisterRecoveryHandler(func(ctx context.Context) error {
		status, err := svc.wallet.Wallet().Status(ctx)
		if err != nil {
			return err
		}
		if !status.IsUnlocked() {
			return fmt.Errorf("wallet locked")
		}
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		ctx = context.WithValue(ctx, replayFailureKey{}, cancel)
		ctx = context.WithValue(ctx, replayAddressesKey{}, make(map[string][]string))
		var knownTradeTxIDs map[string]struct{}
		err = svc.wallet.ListTransactions(ctx, func(n ports.WalletTxNotification) {
			// Snapshot after the wallet has fetched history, so trades committed
			// before that history read are included.
			if knownTradeTxIDs == nil {
				trades, err := svc.repoManager.TradeRepository().GetAllTrades(ctx, nil)
				if err != nil {
					cancel()
					return
				}
				knownTradeTxIDs = make(map[string]struct{}, len(trades))
				for _, trade := range trades {
					if trade.IsSettled() {
						knownTradeTxIDs[trade.TxId] = struct{}{}
					}
				}
				ctx = context.WithValue(ctx, replayTradesKey{}, knownTradeTxIDs)
			}
			classify(ctx, n)
		})
		if err != nil {
			return err
		}
		return ctx.Err()
	})
	svc.wallet.RegisterHandlerForTxEvent(svc.checkAccountsLowBalance())
	return svc, nil
}

func (s *service) ListMarkets(ctx context.Context) ([]ports.MarketInfo, error) {
	markets, err := s.repoManager.MarketRepository().GetAllMarkets(ctx)
	if err != nil {
		return nil, err
	}

	list := make([]ports.MarketInfo, 0)
	for _, market := range markets {
		balance, err := s.wallet.Account().GetBalance(ctx, market.Name)
		if err != nil {
			log.WithError(err).Warnf("failed to fetch balance for market %s", market.Name)
		}
		list = append(list, marketInfo{market, balance})
	}
	return list, nil
}

func (s *service) ListTradesForMarket(
	ctx context.Context, market ports.Market, page ports.Page,
) ([]ports.Trade, error) {
	if market == nil {
		return nil, fmt.Errorf("missing market")
	}

	mkt, err := s.repoManager.MarketRepository().GetMarketByAssets(
		ctx, market.GetBaseAsset(), market.GetQuoteAsset(),
	)
	if err != nil {
		return nil, err
	}
	if mkt == nil {
		return nil, fmt.Errorf("market not found")
	}

	trades, err := s.repoManager.TradeRepository().GetAllTradesByMarket(
		ctx, mkt.Name, page,
	)
	if err != nil {
		return nil, err
	}
	return tradeList(trades).toPortableList(), nil
}

func (s *service) ListUtxos(
	ctx context.Context, accountName string, page ports.Page,
) ([]ports.Utxo, []ports.Utxo, error) {
	return s.wallet.Account().ListUtxos(ctx, accountName)
}

func (s *service) ListDeposits(
	ctx context.Context, accountName string, page ports.Page,
) ([]ports.Deposit, error) {
	deposits, err := s.repoManager.DepositRepository().GetDepositsForAccount(
		ctx, accountName, page,
	)
	if err != nil {
		return nil, err
	}
	return depositList(deposits).toPortableList(), nil
}

func (s *service) ListWithdrawals(
	ctx context.Context, accountName string, page ports.Page,
) ([]ports.Withdrawal, error) {
	withdrawals, err := s.repoManager.WithdrawalRepository().GetWithdrawalsForAccount(
		ctx, accountName, page,
	)
	if err != nil {
		return nil, err
	}
	return withdrawalList(withdrawals).toPortableList(), nil
}

func (s *service) checkAccountsLowBalance() func(ports.WalletTxNotification) bool {
	return func(notification ports.WalletTxNotification) bool {
		publishTopic := func(
			account string, balance map[string]ports.Balance, mktInfo *marketInfo,
		) {
			if err := s.pubsub.PublisAccountLowBalanceEvent(
				account, balance, mktInfo,
			); err != nil {
				log.WithError(err).Warnf(
					"pubsub: failed to publish low account balance topic for "+
						"account %s", account,
				)
			} else {
				log.Debugf(
					"pubsub: published low account balance topic for account %s",
					account,
				)
			}
		}

		eventType := notification.GetEventType()
		if eventType.IsUnconfirmed() || eventType.IsBroadcasted() {
			for _, accountNamespace := range notification.GetAccountNames() {
				account := s.accounts.getLabel(accountNamespace)
				if account == domain.FeeFragmenterAccount ||
					account == domain.MarketFragmenterAccount {
					continue
				}
				if account != domain.FeeAccount {
					market, _ := s.repoManager.MarketRepository().GetMarketByName(
						context.Background(), account,
					)
					if market != nil {
						balance, _ := s.wallet.Account().GetBalance(
							context.Background(), account,
						)
						baseThreshold := market.FixedFee.BaseAsset
						quoteThreshold := market.FixedFee.QuoteAsset
						isLowBalance := len(balance) <= 0 ||
							balance[market.BaseAsset] == nil ||
							balance[market.QuoteAsset] == nil ||
							balance[market.BaseAsset].GetTotalBalance() <= baseThreshold ||
							balance[market.QuoteAsset].GetTotalBalance() <= quoteThreshold
						if isLowBalance {
							publishTopic(market.Name, balance, &marketInfo{*market, nil})
						}
					}
				}

				bal, _ := s.GetFeeBalance(context.Background())
				if bal == nil || bal.GetTotalBalance() < s.feeAccountBalanceThreshold {
					balance := map[string]ports.Balance{
						s.wallet.NativeAsset(): bal,
					}
					publishTopic(domain.FeeAccount, balance, nil)
				}
			}
		}
		return false
	}
}

func (s *service) classifyAndStoreTx() func(ports.WalletTxNotification) bool {
	classify := s.transactionClassifier()
	return func(n ports.WalletTxNotification) bool { return classify(context.Background(), n) }
}
func (s *service) transactionClassifier() func(context.Context, ports.WalletTxNotification) bool {
	var mu sync.Mutex
	return func(ctx context.Context, notification ports.WalletTxNotification) bool {
		mu.Lock()
		defer mu.Unlock()
		classified := false
		defer func() {
			if !classified {
				if cancel, ok := ctx.Value(replayFailureKey{}).(context.CancelFunc); ok {
					cancel()
				}
			}
		}()

		tx, err := transaction.NewTxFromHex(notification.GetTxHex())
		if err != nil {
			log.WithError(err).Warn("invalid wallet transaction")
			return false
		}
		txid := tx.TxHash().String()
		if ctx.Err() != nil {
			return false
		}
		eventType := notification.GetEventType()
		timestamp := time.Now().Unix()
		if block := notification.GetBlockDetails(); block != nil && block.GetTimestamp() > 0 {
			timestamp = block.GetTimestamp()
		}

		// Replay can first encounter a transaction after confirmation. Repository
		// insertion deduplicates both live deliveries and repeated history scans.
		if eventType.IsBroadcasted() || eventType.IsUnconfirmed() || eventType.IsConfirmed() {
			recorded := true
			for _, namespace := range notification.GetAccountNames() {
				account := s.accounts.getLabel(namespace)
				deposit, err := s.repoManager.DepositRepository().HasTransaction(ctx, account, txid)
				if err != nil {
					return false
				}
				withdrawal, err := s.repoManager.WithdrawalRepository().HasTransaction(ctx, account, txid)
				if err != nil {
					return false
				}
				if !deposit && !withdrawal {
					recorded = false
				}
			}
			if recorded {
				classified = true
				return false
			}
			known, replay := ctx.Value(replayTradesKey{}).(map[string]struct{})
			_, isTrade := known[txid]
			if !replay {
				trade, err := s.repoManager.TradeRepository().GetTradeByTxId(ctx, txid)
				if err != nil {
					return false
				}
				isTrade = trade != nil && trade.IsSettled()
			}
			if isTrade {
				classified = true
				return false
			}
			deposits := make([]domain.Deposit, 0)
			withdrawals := make([]domain.Withdrawal, 0)
			walletInfo, err := s.wallet.Wallet().Info(ctx)
			if err != nil || walletInfo == nil {
				log.WithError(err).Warn("cannot classify wallet transaction")
				return false
			}
			accountsInfo := walletInfo.GetAccounts()

			for _, accountNamespace := range notification.GetAccountNames() {
				masterBlindingKey := ""
				account := s.accounts.getLabel(accountNamespace)
				for _, info := range accountsInfo {
					if info.GetLabel() == account {
						masterBlindingKey = info.GetMasterBlindingKey()
						break
					}
				}
				txInfo, err := s.getTxInfoContext(ctx, tx, account, masterBlindingKey)
				if err != nil {
					log.WithError(err).Warn("cannot read transaction inputs for classification")
					return false
				}
				if txInfo.isDeposit() {
					deposits = append(deposits, domain.Deposit{
						AccountName:       account,
						TxID:              txid,
						Timestamp:         timestamp,
						TotAmountPerAsset: txInfo.depositAmountPerAsset(),
					})
				}
				if txInfo.isWithdrawal() {
					totAmountPerAsset := txInfo.withdrawalAmountPerAsset()
					if account == domain.FeeAccount {
						totAmountPerAsset[s.wallet.NativeAsset()] -= txInfo.fee
					}
					withdrawals = append(withdrawals, domain.Withdrawal{
						AccountName:       account,
						TxID:              txid,
						Timestamp:         timestamp,
						TotAmountPerAsset: totAmountPerAsset,
					})
				}
			}

			if len(deposits) > 0 {
				count, err := s.repoManager.DepositRepository().AddDeposits(ctx, deposits)
				if err != nil {
					log.WithError(err).Warn("failed to add deposit txs")
					return false
				} else {
					if count > 0 {
						log.Debugf("added %d new deposit(s) for account %s", count, deposits[0].AccountName)

						// Spawn go routine to publish event for account's deposit.
						go func() {
							defer recoverHandler("publishing a deposit")
							ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
							defer cancel()
							for _, deposit := range deposits {
								accountName := deposit.AccountName
								// Skip fragmenters account, we just don't want to publish
								// events for these auxiliary accounts.
								if accountName == domain.FeeFragmenterAccount ||
									accountName == domain.MarketFragmenterAccount {
									continue
								}

								balance, _ := s.wallet.Account().GetBalance(ctx, deposit.AccountName)
								var market ports.Market = nil
								if accountName != domain.FeeAccount {
									// The wallet is shared: an account that is
									// not one of this daemon's markets (a maker's
									// own account, or any account once the store
									// is closed) has no market to publish with.
									mkt, err := s.repoManager.MarketRepository().GetMarketByName(
										ctx, accountName,
									)
									if err != nil || mkt == nil {
										continue
									}
									market = marketInfo{*mkt, balance}
								}
								if err := s.pubsub.PublisAccountDepositEvent(
									deposit.AccountName, balance, deposit, market,
								); err != nil {
									log.WithError(err).Warn("failed to publish account deposit event")
								}
							}
						}()
					}
				}
			}

			if len(withdrawals) > 0 {
				count, err := s.repoManager.WithdrawalRepository().AddWithdrawals(ctx, withdrawals)
				if err != nil {
					log.WithError(err).Warn("failed to add withdrawal txs")
					return false
				} else {
					if count > 0 {
						log.Debugf("added %d new withdrawal(s) for account %s", count, withdrawals[0].AccountName)

						// Spawn go routine to publish event for account's withdrawal.
						go func() {
							defer recoverHandler("publishing a withdrawal")
							ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
							defer cancel()
							for _, withdrawal := range withdrawals {
								accountName := withdrawal.AccountName
								// Skip fragmenters account, we just don't want to publish
								// events for these auxiliary accounts.
								if accountName == domain.FeeFragmenterAccount ||
									accountName == domain.MarketFragmenterAccount {
									continue
								}

								balance, _ := s.wallet.Account().GetBalance(ctx, withdrawal.AccountName)
								var market ports.Market = nil
								if accountName != domain.FeeAccount {
									// The wallet is shared: an account that is
									// not one of this daemon's markets (a maker's
									// own account, or any account once the store
									// is closed) has no market to publish with.
									mkt, err := s.repoManager.MarketRepository().GetMarketByName(
										ctx, accountName,
									)
									if err != nil || mkt == nil {
										continue
									}
									market = marketInfo{*mkt, balance}
								}
								if err := s.pubsub.PublisAccountWithdrawEvent(
									withdrawal.AccountName, balance, withdrawal, market,
								); err != nil {
									log.WithError(err).Warn("failed to publish account withdraw event")
								}
							}
						}()
					}
				}
			}
		}

		classified = true
		return false
	}
}

func (s *service) getTxInfo(tx *transaction.Transaction, account, masterBlindingKey string) txInfo {
	info, _ := s.getTxInfoContext(context.Background(), tx, account, masterBlindingKey)
	return info
}
func (s *service) getTxInfoContext(ctx context.Context, tx *transaction.Transaction, account, masterBlindingKey string) (txInfo, error) {
	ownedInputs := make([]txOutputInfo, 0)
	notOwnedInputs := make([]txOutputInfo, 0)
	ownedOutputs := make([]txOutputInfo, 0)
	notOwnedOutputs := make([]txOutputInfo, 0)
	cache, _ := ctx.Value(replayAddressesKey{}).(map[string][]string)
	addresses, cached := cache[account]
	if !cached {
		var err error
		addresses, err = s.wallet.Account().ListAddresses(ctx, account)
		if err != nil {
			return txInfo{}, err
		}
		if cache != nil {
			cache[account] = addresses
		}
	}
	buf, _ := hex.DecodeString(masterBlindingKey)
	masterKey, _ := slip77.FromMasterKey(buf)

	findOwnedUtxo := func(out *transaction.TxOutput) *txOutputInfo {
		for _, addr := range addresses {
			script, _ := seqnet.ToOutputScript(addr, &s.network)
			if bytes.Equal(script, out.Script) {
				// A transparent output needs no key. A confidential one
				// needs the account's blinding key, which is missing while
				// the wallet is locked or unreachable: then it cannot be
				// read, and it is not counted rather than crashing.
				var blindKey []byte
				if out.IsConfidential() {
					if masterKey == nil {
						return nil
					}
					key, _, err := masterKey.DeriveKey(out.Script)
					if err != nil || key == nil {
						return nil
					}
					blindKey = key.Serialize()
				}
				unblinded, _ := confidential.UnblindOutputWithKey(out, blindKey)
				if unblinded != nil {
					return &txOutputInfo{
						hex.EncodeToString(elementsutil.ReverseBytes(unblinded.Asset)),
						unblinded.Value,
					}
				}
			}
		}
		return nil
	}

	for _, in := range tx.Inputs {
		txid := elementsutil.TxIDFromBytes(in.Hash)
		txHex, err := s.wallet.Transaction().GetTransaction(ctx, txid)
		if err != nil {
			if ctx.Err() != nil {
				return txInfo{}, ctx.Err()
			}
			// Elements cannot fetch transactions outside the wallet database.
			// Preserve other failures, including failures reading our own rows.
			if !strings.Contains(err.Error(), "not implemented") {
				return txInfo{}, err
			}
			coins, lookupErr := s.wallet.GetUtxos(ctx, []ports.Utxo{previousInput{txid: txid, index: in.Index}})
			if lookupErr != nil {
				return txInfo{}, lookupErr
			}
			if len(coins) > 0 {
				return txInfo{}, err
			}
			notOwnedInputs = append(notOwnedInputs, txOutputInfo{})
			continue
		}
		if txHex == "" {
			continue
		}
		prevoutTx, err := transaction.NewTxFromHex(txHex)
		if err != nil || int(in.Index) >= len(prevoutTx.Outputs) {
			notOwnedInputs = append(notOwnedInputs, txOutputInfo{})
			continue
		}
		prevout := prevoutTx.Outputs[in.Index]
		if ownedInput := findOwnedUtxo(prevout); ownedInput != nil {
			ownedInputs = append(ownedInputs, *ownedInput)
		} else {
			notOwnedInputs = append(notOwnedInputs, txOutputInfo{})
		}
	}

	var fee uint64
	for _, out := range tx.Outputs {
		if len(out.Script) <= 0 {
			fee, _ = elementsutil.ValueFromBytes(out.Value)
			continue
		}
		if ownedOutput := findOwnedUtxo(out); ownedOutput != nil {
			ownedOutputs = append(ownedOutputs, *ownedOutput)
		} else {
			notOwnedOutputs = append(notOwnedOutputs, txOutputInfo{})
		}
	}

	return txInfo{
		account, *tx,
		ownedInputs, notOwnedInputs, ownedOutputs, notOwnedOutputs, fee,
	}, nil
}

type replayAddressesKey struct{}

type replayFailureKey struct{}

type previousInput struct {
	ports.Utxo
	txid  string
	index uint32
}

func (u previousInput) GetTxid() string  { return u.txid }
func (u previousInput) GetIndex() uint32 { return u.index }

type replayTradesKey struct{}
