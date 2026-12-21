package trade

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/core/application/pubsub"
	"github.com/aejkcs50/seqdex/daemon/internal/core/application/wallet"
	"github.com/aejkcs50/seqdex/daemon/internal/core/domain"
	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
	"github.com/aejkcs50/seqdex/daemon/internal/infrastructure/storage/db/inmemory"
	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/require"
	"github.com/vulpemventures/go-elements/psetv2"
)

type recoveryWallet struct {
	ports.WalletService
	mu         sync.Mutex
	coins      []ports.Utxo
	txHex      string
	txErr      error
	syncedTime int64
	readGate   <-chan struct{}
	err        error
	reads      chan struct{}
	events     chan ports.WalletUtxoNotification
	reopened   chan struct{}
}
type recoveryWalletAPI struct{ ports.Wallet }

func (recoveryWalletAPI) Info(context.Context) (ports.WalletInfo, error) { return nil, nil }

type recoveryAccount struct{ ports.Account }

func (recoveryAccount) GetBalance(context.Context, string) (map[string]ports.Balance, error) {
	return nil, nil
}
func (w *recoveryWallet) Wallet() ports.Wallet                                    { return recoveryWalletAPI{} }
func (w *recoveryWallet) Account() ports.Account                                  { return recoveryAccount{} }
func (w *recoveryWallet) Notification() ports.Notification                        { return w }
func (w *recoveryWallet) GetUtxoNotifications() chan ports.WalletUtxoNotification { return w.events }
func (w *recoveryWallet) GetTxNotifications() chan ports.WalletTxNotification     { return nil }
func (w *recoveryWallet) GetReconnectNotifications() <-chan struct{}              { return w.reopened }
func (w *recoveryWallet) Close()                                                  { close(w.events) }
func (w *recoveryWallet) GetUtxos(ctx context.Context, _ []ports.Utxo) ([]ports.Utxo, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	select {
	case w.reads <- struct{}{}:
	default:
	}
	if w.readGate != nil {
		select {
		case <-w.readGate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return append([]ports.Utxo(nil), w.coins...), w.err
}
func (w *recoveryWallet) ListTransactions(context.Context, func(ports.WalletTxNotification)) error {
	return nil
}
func (w *recoveryWallet) set(coins []ports.Utxo, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.coins = coins
	w.err = err
}

type recoveryCoin struct {
	utxo
	spent ports.UtxoStatus
}

func (c recoveryCoin) GetSpentStatus() ports.UtxoStatus { return c.spent }

type recoveryStatus struct {
	id    string
	block ports.BlockInfo
}

func (s recoveryStatus) GetTxid() string               { return s.id }
func (s recoveryStatus) GetBlockInfo() ports.BlockInfo { return s.block }

type recoveryBlock struct{ ports.BlockInfo }

func (recoveryBlock) GetHash() string     { return "block" }
func (recoveryBlock) GetTimestamp() int64 { return 12345 }

type recoveryNotification struct {
	ports.WalletUtxoNotification
	coins []ports.Utxo
}

func (n recoveryNotification) GetUtxos() []ports.Utxo { return n.coins }

type recoveryPublisher struct {
	started chan struct{}
	release chan struct{}
	ports.SecurePubSub
	mu    sync.Mutex
	count int
}

func (p *recoveryPublisher) Publish(string, string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.count++
	if p.started != nil {
		close(p.started)
		<-p.release
	}
	return nil
}
func (p *recoveryPublisher) total() int { p.mu.Lock(); defer p.mu.Unlock(); return p.count }

type recoveryParser struct{ domain.SwapParser }

func (recoveryParser) DeserializeRequest([]byte, string, uint64) *domain.SwapRequest {
	return &domain.SwapRequest{}
}

func setupRecovery(t *testing.T, expired bool) (*Service, *recoveryWallet, *recoveryPublisher, *domain.Trade, utxo) {
	t.Helper()
	old := domain.SwapParserManager
	domain.SwapParserManager = recoveryParser{}
	t.Cleanup(func() { domain.SwapParserManager = old })
	p, err := psetv2.New([]psetv2.InputArgs{{Txid: strings.Repeat("a", 64), TxIndex: 0}}, nil, nil)
	require.NoError(t, err)
	encoded, err := p.ToBase64()
	require.NoError(t, err)
	tx, err := p.UnsignedTx()
	require.NoError(t, err)
	expiry := time.Now().Add(time.Hour).Unix()
	if expired {
		expiry = time.Now().Add(-time.Hour).Unix()
	}
	tr := &domain.Trade{Id: "pending", Status: domain.TradeStatus{Code: domain.TradeStatusCodeCompleted}, PsetBase64: encoded, TxId: tx.TxHash().String(), ExpiryTime: expiry, SwapRequest: &domain.Swap{}, MarketName: "market"}
	repo := inmemory.NewRepoManager()
	require.NoError(t, repo.TradeRepository().AddTrade(context.Background(), tr))
	key := utxo{strings.Repeat("a", 64), 0}
	w := &recoveryWallet{coins: []ports.Utxo{recoveryCoin{utxo: key}}, reads: make(chan struct{}, 100), events: make(chan ports.WalletUtxoNotification, 100), reopened: make(chan struct{}, 10)}
	ws, err := wallet.NewService(w, "")
	require.NoError(t, err)
	t.Cleanup(ws.Close)
	pub := &recoveryPublisher{}
	s := &Service{wallet: ws, pubsub: pubsub.NewService(pub), repoManager: repo}
	return s, w, pub, tr, key
}
func state(t *testing.T, s *Service) int {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	tr, err := s.repoManager.TradeRepository().GetTradeById(context.Background(), "pending")
	require.NoError(t, err)
	return tr.Status.Code
}
func confirmed(key utxo, id string) []ports.Utxo {
	return []ports.Utxo{recoveryCoin{key, recoveryStatus{id, recoveryBlock{}}}}
}
func TestStartupRecovery(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(map[bool]string{false: "before expiry", true: "after expiry"}[expired], func(t *testing.T) {
			s, w, p, tr, key := setupRecovery(t, expired)
			w.set(confirmed(key, tr.TxId), nil)
			require.NoError(t, s.reconcilePendingTrades(context.Background()))
			require.Equal(t, domain.TradeStatusCodeSettled, state(t, s))
			require.Eventually(t, func() bool { return p.total() == 1 }, time.Second, time.Millisecond)
			require.NoError(t, s.reconcilePendingTrades(context.Background()))
			require.Eventually(t, func() bool { return p.total() == 1 }, time.Second, time.Millisecond)
		})
	}
}
func TestStartupRegistersLiveHandler(t *testing.T) {
	s, w, p, tr, key := setupRecovery(t, false)
	require.NoError(t, s.reconcilePendingTrades(context.Background()))
	require.Equal(t, domain.TradeStatusCodeCompleted, state(t, s))
	w.set(confirmed(key, tr.TxId), nil)
	w.events <- recoveryNotification{coins: []ports.Utxo{key}}
	require.Eventually(t, func() bool { return state(t, s) == domain.TradeStatusCodeSettled }, time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return p.total() == 1 }, time.Second, time.Millisecond)
}
func TestExpiryAndConflictingSpends(t *testing.T) {
	for _, tc := range []struct {
		name      string
		expired   bool
		spend     string
		confirmed bool
		readError bool
		want      int
	}{
		{"unverified scanner unspent", true, "", false, false, domain.TradeStatusCodeCompleted},
		{"conflict before expiry", false, "conflict", true, false, domain.TradeStatusCodeCompleted},
		{"conflict after expiry", true, "conflict", true, false, domain.TradeStatusCodeCompleted},
		{"unconfirmed own spend", false, "own", false, false, domain.TradeStatusCodeCompleted},
		{"wallet unavailable after expiry", true, "", false, true, domain.TradeStatusCodeCompleted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, w, p, tr, key := setupRecovery(t, tc.expired)
			var status ports.UtxoStatus
			if tc.spend != "" {
				id := tc.spend
				if id == "own" {
					id = tr.TxId
				}
				var block ports.BlockInfo
				if tc.confirmed {
					block = recoveryBlock{}
				}
				status = recoveryStatus{id, block}
			}
			var readErr error
			if tc.readError {
				readErr = errors.New("offline")
			}
			w.set([]ports.Utxo{recoveryCoin{key, status}}, readErr)
			err := s.reconcilePendingTrades(context.Background())
			if tc.readError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tc.want, state(t, s))
			require.Zero(t, p.total())
		})
	}
}
func TestReopenAndConcurrentLiveRecovery(t *testing.T) {
	s, w, p, tr, key := setupRecovery(t, false)
	s.wallet.RegisterTradeRecoveryHandler(s.reconcilePendingTrades)
	select {
	case <-w.reads:
	case <-time.After(time.Second):
		t.Fatal("startup did not read wallet")
	}
	w.set(confirmed(key, tr.TxId), nil)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); require.NoError(t, s.reconcilePendingTrades(context.Background())) }()
	}
	w.reopened <- struct{}{}
	for i := 0; i < 20; i++ {
		w.events <- recoveryNotification{coins: []ports.Utxo{key}}
	}
	wg.Wait()
	require.Eventually(t, func() bool { return state(t, s) == domain.TradeStatusCodeSettled }, time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return p.total() == 1 }, time.Second, time.Millisecond)
}
func TestReopenAloneSettlesGap(t *testing.T) {
	s, w, p, tr, key := setupRecovery(t, false)
	s.wallet.RegisterTradeRecoveryHandler(s.reconcilePendingTrades)
	select {
	case <-w.reads:
	case <-time.After(time.Second):
		t.Fatal("startup did not read wallet")
	}
	// Synchronize with completion of startup before simulating the gap.
	s.mu.Lock()
	s.mu.Unlock()
	w.set(confirmed(key, tr.TxId), nil)
	w.reopened <- struct{}{}
	require.Eventually(t, func() bool { return state(t, s) == domain.TradeStatusCodeSettled }, time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return p.total() == 1 }, time.Second, time.Millisecond)
}

func TestRawCompletionAndAcceptedRecovery(t *testing.T) {
	for _, accepted := range []bool{true, false} {
		t.Run(map[bool]string{true: "accepted", false: "raw completion"}[accepted], func(t *testing.T) {
			s, w, p, tr, key := setupRecovery(t, true)
			require.NoError(t, s.repoManager.TradeRepository().UpdateTrade(context.Background(), tr.Id, func(current *domain.Trade) (*domain.Trade, error) {
				if accepted {
					current.Status.Code = domain.TradeStatusCodeAccepted
					current.TxId = ""
				} else {
					p, err := psetv2.NewPsetFromBase64(current.PsetBase64)
					require.NoError(t, err)
					tx, err := p.UnsignedTx()
					require.NoError(t, err)
					current.TxHex, err = tx.ToHex()
					require.NoError(t, err)
					current.PsetBase64 = ""
				}
				return current, nil
			}))
			w.set(confirmed(key, tr.TxId), nil)
			require.NoError(t, s.reconcilePendingTrades(context.Background()))
			require.Equal(t, domain.TradeStatusCodeSettled, state(t, s))
			require.Eventually(t, func() bool { return p.total() == 1 }, time.Second, time.Millisecond)
		})
	}
}
func TestCanceledRecoveryAndMissingCoins(t *testing.T) {
	s, w, p, _, _ := setupRecovery(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, s.reconcilePendingTrades(ctx), context.Canceled)
	w.set(nil, nil)
	require.Error(t, s.reconcilePendingTrades(context.Background()))
	require.Equal(t, domain.TradeStatusCodeCompleted, state(t, s))
	require.Zero(t, p.total())
}

type failingTradeRepo struct {
	domain.TradeRepository
	fail bool
}

func (r *failingTradeRepo) UpdateTrade(ctx context.Context, id string, f func(*domain.Trade) (*domain.Trade, error)) error {
	if r.fail {
		return errors.New("write unavailable")
	}
	return r.TradeRepository.UpdateTrade(ctx, id, f)
}

type recoveryRepoManager struct {
	ports.RepoManager
	repo domain.TradeRepository
}

func (r recoveryRepoManager) TradeRepository() domain.TradeRepository { return r.repo }
func TestWriteFailureRetainsHandlerAndDoesNotPublish(t *testing.T) {
	s, w, p, tr, key := setupRecovery(t, false)
	repo := &failingTradeRepo{TradeRepository: s.repoManager.TradeRepository(), fail: true}
	s.repoManager = recoveryRepoManager{s.repoManager, repo}
	w.set(confirmed(key, tr.TxId), nil)
	require.Error(t, s.reconcilePendingTrades(context.Background()))
	require.Zero(t, p.total())
	s.mu.Lock()
	repo.fail = false
	s.mu.Unlock()
	w.events <- recoveryNotification{coins: []ports.Utxo{key}}
	require.Eventually(t, func() bool { return state(t, s) == domain.TradeStatusCodeSettled }, time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return p.total() == 1 }, time.Second, time.Millisecond)
}

func TestReopenRetainsAcceptedTradeWithoutScannerWatermark(t *testing.T) {
	s, w, p, tr, _ := setupRecovery(t, false)
	require.NoError(t, s.repoManager.TradeRepository().UpdateTrade(context.Background(), tr.Id, func(current *domain.Trade) (*domain.Trade, error) {
		current.Status.Code = domain.TradeStatusCodeAccepted
		return current, nil
	}))
	s.wallet.RegisterTradeRecoveryHandler(s.reconcilePendingTrades)
	select {
	case <-w.reads:
	case <-time.After(time.Second):
		t.Fatal("startup did not read wallet")
	}
	s.mu.Lock()
	require.NoError(t, s.repoManager.TradeRepository().UpdateTrade(context.Background(), tr.Id, func(current *domain.Trade) (*domain.Trade, error) {
		current.ExpiryTime = time.Now().Add(-time.Hour).Unix()
		return current, nil
	}))
	s.mu.Unlock()
	w.reopened <- struct{}{}
	require.Eventually(t, func() bool { return state(t, s) == domain.TradeStatusCodeAccepted }, time.Second, time.Millisecond)
	require.Zero(t, p.total())
}

func TestNewServiceReconcilesAtStartup(t *testing.T) {
	original, w, p, tr, key := setupRecovery(t, true)
	w.set(confirmed(key, tr.TxId), nil)
	svc, err := NewService(original.wallet, original.pubsub, original.repoManager, decimal.Zero, decimal.NewFromInt(1))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return state(t, svc) == domain.TradeStatusCodeSettled }, time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return p.total() == 1 }, time.Second, time.Millisecond)
}

type recoveryTransaction struct {
	ports.Transaction
	wallet *recoveryWallet
}

func (r recoveryTransaction) GetTransaction(context.Context, string) (string, error) {
	r.wallet.mu.Lock()
	defer r.wallet.mu.Unlock()
	if r.wallet.txErr != nil {
		return "", r.wallet.txErr
	}
	if r.wallet.txHex != "" {
		return r.wallet.txHex, nil
	}
	p, _ := psetv2.New([]psetv2.InputArgs{{Txid: strings.Repeat("b", 64), TxIndex: 0}}, nil, nil)
	tx, _ := p.UnsignedTx()
	return tx.ToHex()
}
func (w *recoveryWallet) Transaction() ports.Transaction { return recoveryTransaction{wallet: w} }

func TestExpectedMempoolSpendAfterExpiryRemainsWatched(t *testing.T) {
	s, w, p, tr, key := setupRecovery(t, true)
	w.syncedTime = tr.ExpiryTime
	w.set([]ports.Utxo{recoveryCoin{key, recoveryStatus{tr.TxId, nil}}}, nil)
	require.NoError(t, s.reconcilePendingTrades(context.Background()))
	require.Equal(t, domain.TradeStatusCodeCompleted, state(t, s))
	w.set(confirmed(key, tr.TxId), nil)
	w.events <- recoveryNotification{coins: []ports.Utxo{key}}
	require.Eventually(t, func() bool { return state(t, s) == domain.TradeStatusCodeSettled && p.total() == 1 }, time.Second, time.Millisecond)
}
func TestWrappedInputSettlementUsesNormalizedTransaction(t *testing.T) {
	for _, accepted := range []bool{true, false} {
		t.Run(map[bool]string{true: "accepted", false: "completed"}[accepted], func(t *testing.T) {
			s, w, p, tr, key := setupRecovery(t, true)
			packet, err := psetv2.NewPsetFromBase64(tr.PsetBase64)
			require.NoError(t, err)
			tx, err := packet.UnsignedTx()
			require.NoError(t, err)
			// Push a v0 P2WPKH redeem script, as required for a P2SH-wrapped input.
			tx.Inputs[0].Script = append([]byte{0x16, 0x00, 0x14}, make([]byte, 20)...)
			actual := tx.TxHash().String()
			require.NotEqual(t, tr.TxId, actual)
			w.txHex, err = tx.ToHex()
			require.NoError(t, err)
			if accepted {
				require.NoError(t, s.repoManager.TradeRepository().UpdateTrade(context.Background(), tr.Id, func(t *domain.Trade) (*domain.Trade, error) {
					t.Status.Code = domain.TradeStatusCodeAccepted
					t.TxId = ""
					return t, nil
				}))
			}
			w.set(confirmed(key, actual), nil)
			require.NoError(t, s.reconcilePendingTrades(context.Background()))
			got, err := s.repoManager.TradeRepository().GetTradeById(context.Background(), tr.Id)
			require.NoError(t, err)
			require.True(t, got.IsSettled())
			require.Equal(t, actual, got.TxId)
			require.Eventually(t, func() bool { return p.total() == 1 }, time.Second, time.Millisecond)
		})
	}
}

type zeroTimeBlock struct{ recoveryBlock }

func (zeroTimeBlock) GetTimestamp() int64 { return 0 }
func TestConfirmedSpendWithoutTimestampSettles(t *testing.T) {
	s, w, p, tr, key := setupRecovery(t, true)
	w.set([]ports.Utxo{recoveryCoin{key, recoveryStatus{tr.TxId, zeroTimeBlock{}}}}, nil)
	require.NoError(t, s.reconcilePendingTrades(context.Background()))
	require.Equal(t, domain.TradeStatusCodeSettled, state(t, s))
	require.Eventually(t, func() bool { return p.total() == 1 }, time.Second, time.Millisecond)
}

func (w *recoveryWallet) GetRecoveryUtxos(ctx context.Context, inputs []ports.Utxo) ([]ports.Utxo, int64, error) {
	coins, err := w.GetUtxos(ctx, inputs)
	w.mu.Lock()
	defer w.mu.Unlock()
	return coins, w.syncedTime, err
}
func TestExpiryRequiresPersistedScanPastDeadline(t *testing.T) {
	for _, ready := range []bool{false, true} {
		t.Run(map[bool]string{false: "locked or behind", true: "scanned past expiry"}[ready], func(t *testing.T) {
			s, w, _, tr, _ := setupRecovery(t, true)
			if ready {
				w.syncedTime = tr.ExpiryTime
			}
			require.NoError(t, s.reconcilePendingTrades(context.Background()))
			want := domain.TradeStatusCodeCompleted
			if ready {
				want = domain.TradeStatusCodeExpired
			}
			require.Equal(t, want, state(t, s))
		})
	}
}

func TestWalletReadsDoNotHoldTradeMutex(t *testing.T) {
	s, w, _, _, _ := setupRecovery(t, false)
	gate := make(chan struct{})
	w.readGate = gate
	done := make(chan error, 1)
	go func() { done <- s.reconcilePendingTrades(context.Background()) }()
	select {
	case <-w.reads:
	case <-time.After(time.Second):
		t.Fatal("no wallet read")
	}
	acquired := s.mu.TryLock()
	if acquired {
		s.mu.Unlock()
	}
	close(gate)
	require.NoError(t, <-done)
	require.True(t, acquired, "wallet RPC held trade mutex")
}

func TestPublicationDoesNotHoldTradeMutex(t *testing.T) {
	s, w, p, tr, key := setupRecovery(t, false)
	p.started = make(chan struct{})
	p.release = make(chan struct{})
	w.set(confirmed(key, tr.TxId), nil)
	done := make(chan error, 1)
	go func() { done <- s.reconcilePendingTrades(context.Background()) }()
	select {
	case <-p.started:
	case <-time.After(time.Second):
		t.Fatal("no publication")
	}
	acquired := false
	deadline := time.After(time.Second)
	for !acquired {
		acquired = s.mu.TryLock()
		if acquired {
			s.mu.Unlock()
			break
		}
		select {
		case <-deadline:
			close(p.release)
			t.Fatal("publication held trade mutex")
		case <-time.After(time.Millisecond):
		}
	}
	close(p.release)
	require.NoError(t, <-done)
	require.True(t, acquired, "publication held trade mutex")
	require.Equal(t, 1, p.total())
}

func TestLiveDeferredExpiryAndDelayedLegacySpend(t *testing.T) {
	for _, spend := range []bool{false, true} {
		t.Run(map[bool]string{false: "chain time advances", true: "legacy transaction becomes available"}[spend], func(t *testing.T) {
			s, w, pub, tr, key := setupRecovery(t, true)
			require.NoError(t, s.repoManager.TradeRepository().UpdateTrade(context.Background(), tr.Id, func(tr *domain.Trade) (*domain.Trade, error) {
				tr.Status.Code = domain.TradeStatusCodeAccepted
				return tr, nil
			}))
			w.syncedTime = tr.ExpiryTime - 1
			var raw string
			if spend {
				packet, err := psetv2.NewPsetFromBase64(tr.PsetBase64)
				require.NoError(t, err)
				tx, err := packet.UnsignedTx()
				require.NoError(t, err)
				tx.Inputs[0].Script = append([]byte{0x16, 0, 0x14}, make([]byte, 20)...)
				raw, err = tx.ToHex()
				require.NoError(t, err)
				w.set(confirmed(key, tx.TxHash().String()), nil)
				w.txErr = errors.New("not implemented")
			}
			passes := make(chan struct{}, 10)
			s.wallet.RegisterTradeRecoveryHandler(func(ctx context.Context) error {
				err := s.reconcilePendingTrades(ctx)
				passes <- struct{}{}
				return err
			})
			select {
			case <-passes:
			case <-time.After(time.Second):
				t.Fatal("no recovery read")
			}
			s.makeTradeSettledOrExpired(tr.Id, []ports.Utxo{key})(recoveryNotification{coins: []ports.Utxo{key}})
			require.Eventually(t, func() bool { return state(t, s) == domain.TradeStatusCodeAccepted }, time.Second, time.Millisecond)
			w.mu.Lock()
			w.syncedTime = tr.ExpiryTime
			w.txErr = nil
			w.txHex = raw
			w.mu.Unlock()
			expected := domain.TradeStatusCodeExpired
			if spend {
				expected = domain.TradeStatusCodeSettled
			}
			require.Eventually(t, func() bool { return state(t, s) == expected && (!spend || pub.total() == 1) }, 4*time.Second, 10*time.Millisecond)
		})
	}
}
