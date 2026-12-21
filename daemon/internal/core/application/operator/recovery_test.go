package operator

import (
	"context"
	"fmt"
	"github.com/aejkcs50/seqdex/daemon/internal/core/domain"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/core/application/pubsub"
	"github.com/aejkcs50/seqdex/daemon/internal/core/application/wallet"
	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
	"github.com/aejkcs50/seqdex/daemon/internal/infrastructure/storage/db/inmemory"
	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/require"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"
)

type historyWallet struct {
	account ports.Account
	*sharedWallet
	mu       sync.Mutex
	history  []ports.WalletTxNotification
	reopened chan struct{}
	read     chan struct{}
	utxos    chan ports.WalletUtxoNotification
}

func (w *historyWallet) GetUtxos(context.Context, []ports.Utxo) ([]ports.Utxo, error) {
	return nil, nil
}
func (w *historyWallet) ListTransactions(ctx context.Context, visit func(ports.WalletTxNotification)) error {
	w.mu.Lock()
	list := append([]ports.WalletTxNotification(nil), w.history...)
	w.mu.Unlock()
	for _, n := range list {
		if err := ctx.Err(); err != nil {
			return err
		}
		visit(n)
	}
	w.read <- struct{}{}
	return nil
}
func (w *historyWallet) Notification() ports.Notification                        { return w }
func (w *historyWallet) GetTxNotifications() chan ports.WalletTxNotification     { return w.ch }
func (w *historyWallet) GetUtxoNotifications() chan ports.WalletUtxoNotification { return w.utxos }
func (w *historyWallet) GetReconnectNotifications() <-chan struct{}              { return w.reopened }
func (w *historyWallet) Close()                                                  { close(w.ch); close(w.utxos) }

type confirmedEvent struct{ unconfirmed }

func (confirmedEvent) IsUnconfirmed() bool { return false }
func (confirmedEvent) IsConfirmed() bool   { return true }

type confirmedNotification struct{ txNotification }

func (confirmedNotification) GetEventType() ports.WalletTxEventType { return confirmedEvent{} }
func TestReopenClassifiesMissedConfirmedTransactionOnce(t *testing.T) {
	addr, script := newAddress(t)
	w := &historyWallet{sharedWallet: &sharedWallet{addrs: map[string]string{"sc-SEQ-USDX": addr}, ch: make(chan ports.WalletTxNotification, 20)}, reopened: make(chan struct{}, 10), read: make(chan struct{}, 10), utxos: make(chan ports.WalletUtxoNotification)}
	ws, err := wallet.NewService(w, "")
	require.NoError(t, err)
	defer ws.Close()
	repo := inmemory.NewRepoManager()
	_, err = NewService(ws, pubsub.NewService(&recordingPubSub{published: make(chan string, 10)}), repo, 0, decimal.NewFromInt(1), "")
	require.NoError(t, err)
	select {
	case <-w.read:
	case <-time.After(time.Second):
		t.Fatal("no startup replay")
	}
	tx := transaction.NewTx(2)
	tx.AddInput(transaction.NewTxInput(make([]byte, 32), 0))
	asset, _ := elementsutil.AssetHashToBytes(nativeAsset)
	value, _ := elementsutil.ValueToBytes(1000)
	tx.AddOutput(transaction.NewTxOutput(asset, value, script))
	raw, err := tx.ToHex()
	require.NoError(t, err)
	n := confirmedNotification{txNotification{accounts: []string{"bip84-account3"}, txHex: raw}}
	w.mu.Lock()
	w.history = []ports.WalletTxNotification{n}
	w.mu.Unlock()
	w.reopened <- struct{}{}
	select {
	case <-w.read:
	case <-time.After(time.Second):
		t.Fatal("no reconnect replay")
	}
	deposits, err := repo.DepositRepository().GetAllDeposits(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, deposits, 1)
	require.Equal(t, tx.TxHash().String(), deposits[0].TxID)
	// A distinct live deposit must succeed with the same external-prev-tx error.
	tx.Locktime++
	raw, err = tx.ToHex()
	require.NoError(t, err)
	live := confirmedNotification{txNotification{accounts: []string{"bip84-account3"}, txHex: raw}}
	w.ch <- live
	require.Eventually(t, func() bool {
		deposits, err := repo.DepositRepository().GetAllDeposits(context.Background(), nil)
		return err == nil && len(deposits) == 2
	}, time.Second, time.Millisecond)
	w.mu.Lock()
	w.history = append(w.history, live)
	w.mu.Unlock()
	for i := 0; i < 10; i++ {
		w.ch <- n
	}
	w.reopened <- struct{}{}
	select {
	case <-w.read:
	case <-time.After(time.Second):
		t.Fatal("no second replay")
	}
	deposits, err = repo.DepositRepository().GetAllDeposits(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, deposits, 2)
}

type replayAccount struct {
	ports.Account
	mu       sync.Mutex
	address  string
	lists    int
	gate     chan struct{}
	balances chan error
}

func (a *replayAccount) ListAddresses(context.Context, string) ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lists++
	return []string{a.address}, nil
}
func (a *replayAccount) GetBalance(ctx context.Context, _ string) (map[string]ports.Balance, error) {
	<-a.gate
	a.balances <- ctx.Err()
	return nil, ctx.Err()
}

type replayTestWallet struct {
	utxos chan ports.WalletUtxoNotification
	*sharedWallet
	account *replayAccount
}

func (w *replayTestWallet) Account() ports.Account { return w.account }

type stampedNotification struct{ confirmedNotification }
type replayBlock struct{ ports.BlockInfo }

func (replayBlock) GetTimestamp() int64                      { return 1234 }
func (stampedNotification) GetBlockDetails() ports.BlockInfo { return replayBlock{} }
func TestReplayCachesAddressesSkipsRecordedAndDetachesPublication(t *testing.T) {
	addr, script := newAddress(t)
	account := &replayAccount{address: addr, gate: make(chan struct{}), balances: make(chan error, 2)}
	w := &replayTestWallet{utxos: make(chan ports.WalletUtxoNotification), sharedWallet: &sharedWallet{ch: make(chan ports.WalletTxNotification)}, account: account}
	ws, err := wallet.NewService(w, "")
	require.NoError(t, err)
	defer ws.Close()
	repo := inmemory.NewRepoManager()
	svc := &service{wallet: ws, pubsub: pubsub.NewService(&recordingPubSub{published: make(chan string, 2)}), repoManager: repo, network: ws.Network(), accounts: &accountMap{&sync.RWMutex{}, map[string]string{"fee": "fee"}}}
	classify := svc.transactionClassifier()
	ctx, cancel := context.WithCancel(context.Background())
	ctx = context.WithValue(ctx, replayAddressesKey{}, make(map[string][]string))
	for i := uint32(0); i < 2; i++ {
		tx := transaction.NewTx(2)
		tx.AddInput(transaction.NewTxInput(make([]byte, 32), i))
		asset, _ := elementsutil.AssetHashToBytes(nativeAsset)
		value, _ := elementsutil.ValueToBytes(1000)
		tx.AddOutput(transaction.NewTxOutput(asset, value, script))
		raw, err := tx.ToHex()
		require.NoError(t, err)
		n := stampedNotification{confirmedNotification{txNotification{accounts: []string{"fee"}, txHex: raw}}}
		classify(ctx, n)
		classify(ctx, n)
	}
	cancel()
	close(account.gate)
	for i := 0; i < 2; i++ {
		select {
		case err := <-account.balances:
			require.NoError(t, err)
		case <-time.After(time.Second):
			t.Fatal("publication missing")
		}
	}
	account.mu.Lock()
	require.Equal(t, 1, account.lists)
	account.mu.Unlock()
	deposits, err := repo.DepositRepository().GetAllDeposits(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, deposits, 2)
	for _, d := range deposits {
		require.Equal(t, int64(1234), d.Timestamp)
	}
}

func (w *replayTestWallet) Notification() ports.Notification                        { return w }
func (w *replayTestWallet) GetTxNotifications() chan ports.WalletTxNotification     { return w.ch }
func (w *replayTestWallet) GetUtxoNotifications() chan ports.WalletUtxoNotification { return w.utxos }
func (w *replayTestWallet) Close()                                                  { close(w.ch); close(w.utxos) }

func (w *historyWallet) Account() ports.Account {
	if w.account != nil {
		return w.account
	}
	return w.sharedWallet.Account()
}

type lockedReplayAccount struct {
	ports.Account
	locked   atomic.Bool
	attempts atomic.Int32
}

func (a *lockedReplayAccount) ListAddresses(ctx context.Context, name string) ([]string, error) {
	a.attempts.Add(1)
	if a.locked.Load() {
		return nil, fmt.Errorf("wallet locked")
	}
	return a.Account.ListAddresses(ctx, name)
}

type countedTradeRepo struct {
	domain.TradeRepository
	scans   atomic.Int32
	lookups atomic.Int32
}

func (r *countedTradeRepo) GetAllTrades(ctx context.Context, p domain.Page) ([]domain.Trade, error) {
	r.scans.Add(1)
	return r.TradeRepository.GetAllTrades(ctx, p)
}
func (r *countedTradeRepo) GetTradeByTxId(ctx context.Context, id string) (*domain.Trade, error) {
	r.lookups.Add(1)
	return r.TradeRepository.GetTradeByTxId(ctx, id)
}

type countedRepo struct {
	ports.RepoManager
	trades *countedTradeRepo
}

func (r countedRepo) TradeRepository() domain.TradeRepository { return r.trades }
func TestLockedOperatorReplayRetriesWithoutReconnect(t *testing.T) {
	addr, script := newAddress(t)
	base := &sharedWallet{addrs: map[string]string{"sc-SEQ-USDX": addr}, ch: make(chan ports.WalletTxNotification, 20)}
	account := &lockedReplayAccount{Account: base.Account()}
	account.locked.Store(true)
	w := &historyWallet{sharedWallet: base, account: account, reopened: make(chan struct{}), read: make(chan struct{}, 10), utxos: make(chan ports.WalletUtxoNotification)}
	tx := transaction.NewTx(2)
	tx.AddInput(transaction.NewTxInput(make([]byte, 32), 0))
	asset, _ := elementsutil.AssetHashToBytes(nativeAsset)
	value, _ := elementsutil.ValueToBytes(1000)
	tx.AddOutput(transaction.NewTxOutput(asset, value, script))
	raw, err := tx.ToHex()
	require.NoError(t, err)
	w.history = []ports.WalletTxNotification{confirmedNotification{txNotification{accounts: []string{"bip84-account3"}, txHex: raw}}}
	ws, err := wallet.NewService(w, "")
	require.NoError(t, err)
	defer ws.Close()
	repo := inmemory.NewRepoManager()
	counted := &countedTradeRepo{TradeRepository: repo.TradeRepository()}
	_, err = NewService(ws, pubsub.NewService(&recordingPubSub{published: make(chan string, 10)}), countedRepo{repo, counted}, 0, decimal.NewFromInt(1), "")
	require.NoError(t, err)
	require.Eventually(t, func() bool { return account.attempts.Load() > 0 }, time.Second, time.Millisecond)
	require.Zero(t, counted.scans.Load())
	select {
	case <-w.read:
		t.Fatal("locked wallet paged history")
	default:
	}
	account.locked.Store(false)
	require.Eventually(t, func() bool {
		deposits, err := repo.DepositRepository().GetAllDeposits(context.Background(), nil)
		return err == nil && len(deposits) == 1
	}, 5*time.Second, 10*time.Millisecond)
	attempts := account.attempts.Load()
	time.Sleep(1200 * time.Millisecond)
	require.Equal(t, attempts, account.attempts.Load())
}
func TestReplayScansTradesOnce(t *testing.T) {
	base := &sharedWallet{ch: make(chan ports.WalletTxNotification)}
	w := &historyWallet{sharedWallet: base, reopened: make(chan struct{}), read: make(chan struct{}, 10), utxos: make(chan ports.WalletUtxoNotification)}
	repo := inmemory.NewRepoManager()
	for i := uint32(0); i < 2000; i++ {
		tx := transaction.NewTx(2)
		tx.AddInput(transaction.NewTxInput(make([]byte, 32), i))
		raw, err := tx.ToHex()
		require.NoError(t, err)
		trade := domain.NewTrade()
		trade.SwapRequest = &domain.Swap{}
		trade.TxId = tx.TxHash().String()
		trade.Status = domain.TradeStatus{Code: domain.TradeStatusCodeSettled}
		require.NoError(t, repo.TradeRepository().AddTrade(context.Background(), trade))
		w.history = append(w.history, confirmedNotification{txNotification{accounts: []string{"bip84-account3"}, txHex: raw}})
	}
	counted := &countedTradeRepo{TradeRepository: repo.TradeRepository()}
	ws, err := wallet.NewService(w, "")
	require.NoError(t, err)
	defer ws.Close()
	_, err = NewService(ws, pubsub.NewService(&recordingPubSub{published: make(chan string, 10)}), countedRepo{repo, counted}, 0, decimal.NewFromInt(1), "")
	require.NoError(t, err)
	select {
	case <-w.read:
	case <-time.After(10 * time.Second):
		t.Fatal("replay stalled")
	}
	require.EqualValues(t, 1, counted.scans.Load())
	require.Zero(t, counted.lookups.Load())
}

type replayStatus struct {
	ports.WalletStatus
	unlocked bool
}

func (s replayStatus) IsUnlocked() bool { return s.unlocked }
func (a sharedWalletAPI) Status(context.Context) (ports.WalletStatus, error) {
	return replayStatus{unlocked: true}, nil
}

type historyAPI struct {
	ports.Wallet
	w *historyWallet
}

func (w *historyWallet) Wallet() ports.Wallet { return historyAPI{w.sharedWallet.Wallet(), w} }
func (a historyAPI) Status(context.Context) (ports.WalletStatus, error) {
	if account, ok := a.w.account.(*lockedReplayAccount); ok {
		account.attempts.Add(1)
		return replayStatus{unlocked: !account.locked.Load()}, nil
	}
	return replayStatus{unlocked: true}, nil
}
