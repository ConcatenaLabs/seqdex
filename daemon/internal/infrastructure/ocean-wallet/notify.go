package oceanwallet

import (
	"context"
	"fmt"
	"google.golang.org/grpc/metadata"
	"sync"
	"time"

	pb "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/ocean/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"
)

type notify struct {
	ctx                 context.Context
	cancel              context.CancelFunc
	wg                  sync.WaitGroup
	txStreamCancel      context.CancelFunc
	utxoStreamCancel    context.CancelFunc
	client              pb.NotificationServiceClient
	chTxNotifications   chan ports.WalletTxNotification
	chUtxoNotifications chan ports.WalletUtxoNotification
	// closed is closed by the service's Close: the streams are not opened again after it
	reopened  chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
}

func newNotify(conn *grpc.ClientConn) (*notify, error) {
	ctx, cancel := context.WithCancel(context.Background())
	svc := &notify{
		ctx: ctx, cancel: cancel,
		client:              pb.NewNotificationServiceClient(conn),
		chTxNotifications:   make(chan ports.WalletTxNotification),
		chUtxoNotifications: make(chan ports.WalletUtxoNotification),
		closed:              make(chan struct{}),
		reopened:            make(chan struct{}, 1),
	}

	txStream, err := svc.openTxStream(context.Background())
	if err != nil {
		cancel()
		return nil, fmt.Errorf(
			"failed to open stream for tx notifications: %s", err,
		)
	}

	utxoStream, err := svc.openUtxoStream(context.Background())
	if err != nil {
		cancel()
		return nil, fmt.Errorf(
			"failed to open stream for utxo notifications: %s", err,
		)
	}
	svc.wg.Add(2)
	go func() {
		defer svc.wg.Done()
		defer close(svc.chTxNotifications)
		svc.startListeningForTxNotifications(txStream)
	}()
	go func() {
		defer svc.wg.Done()
		defer close(svc.chUtxoNotifications)
		svc.startListeningForUtxoNotifications(utxoStream)
	}()

	return svc, nil
}

func (m *notify) GetTxNotifications() chan ports.WalletTxNotification {
	return m.chTxNotifications
}

func (m *notify) GetUtxoNotifications() chan ports.WalletUtxoNotification {
	return m.chUtxoNotifications
}

// giveUp ends the process when the wallet stays away longer than walletWait, as a broken
// stream always did before.
var giveUp = func(err error, what string) {
	log.WithError(err).Fatalf("notification handler: error while listenting to %s notifications", what)
}

// A stream that is opened and ends at once (a proxy, a handler that refuses while locked) must
// not be reopened in a tight loop: the pause between reopenings doubles from streamPauseMin to
// streamPauseMax, and the walletWait deadline counts from the first break. Both start again
// only once a stream has delivered a message or stayed open for streamHealthy.
var (
	streamHealthy  = 10 * time.Second
	streamPauseMin = 100 * time.Millisecond
	streamPauseMax = 5 * time.Second
)

// listen reads one stream after the other. `deliver` receives one message and hands it on; it
// returns the stream's error, or errClosed once the client is closed. `reopen` opens the
// stream again. Exit happens on close, or through giveUp once walletWait has passed since the
// first break that no healthy stream followed.
func (m *notify) listen(what string, deliver func() error, reopen func(ctx context.Context) error) {
	var (
		firstBreakAt time.Time
		pause        time.Duration
	)
	for {
		opened := time.Now()
		delivered := false
		var err error
		for {
			if err = deliver(); err != nil {
				break
			}
			delivered = true
		}
		if err == errClosed {
			return
		}
		select {
		case <-m.closed:
			return
		default:
		}

		now := time.Now()
		healthy := delivered || now.Sub(opened) >= streamHealthy
		if healthy {
			firstBreakAt, pause = time.Time{}, 0
		}
		if firstBreakAt.IsZero() {
			firstBreakAt = now
		}
		deadline := firstBreakAt.Add(walletWait)
		log.WithError(err).Warnf("notification handler: the %s notifications stream broke, opening it again", what)

		if !healthy { // it ended at once: do not open it again in a tight loop
			if pause == 0 {
				pause = streamPauseMin
			} else if pause *= 2; pause > streamPauseMax {
				pause = streamPauseMax
			}
			left := time.Until(deadline)
			if left <= 0 {
				giveUp(err, what)
				return
			}
			wait := pause
			if wait > left {
				wait = left
			}
			select {
			case <-m.closed:
				return
			case <-time.After(wait):
			}
		}

		if err = waitForWalletUntil(m.closed, deadline, reopen); err != nil {
			if err != errClosed {
				giveUp(err, what)
			}
			return
		}
		log.Infof("notification handler: the %s notifications stream is open again", what)
		m.signalReopen()
	}
}

// startListeningForTxNotifications hands every tx notification on. When the stream breaks or
// ends (the wallet daemon stopped or restarted) it is opened again as soon as the wallet answers, for up
// to walletWait; only then is the process ended. Each reopen requests state reconciliation.
func (m *notify) startListeningForTxNotifications(
	stream pb.NotificationService_TransactionNotificationsClient,
) {
	m.listen("tx", func() error {
		n, err := stream.Recv()
		if err != nil {
			return err
		}
		select {
		case m.chTxNotifications <- txNotifyInfo{n}:
			return nil
		case <-m.closed:
			return errClosed
		}
	}, func(est context.Context) error {
		s, err := m.openTxStream(est)
		if err == nil {
			stream = s
		}
		return err
	})
}

// startListeningForUtxoNotifications is startListeningForTxNotifications for utxo
// notifications.
func (m *notify) startListeningForUtxoNotifications(
	stream pb.NotificationService_UtxosNotificationsClient,
) {
	m.listen("utxo", func() error {
		n, err := stream.Recv()
		if err != nil {
			return err
		}
		select {
		case m.chUtxoNotifications <- utxoNotifyInfo{n}:
			return nil
		case <-m.closed:
			return errClosed
		}
	}, func(est context.Context) error {
		s, err := m.openUtxoStream(est)
		if err == nil {
			stream = s
		}
		return err
	})
}

type txNotifyInfo struct {
	*pb.TransactionNotificationsResponse
}

func (i txNotifyInfo) GetEventType() ports.WalletTxEventType {
	return txEventType(i.TransactionNotificationsResponse.GetEventType())
}
func (i txNotifyInfo) GetTxHex() string {
	return i.TransactionNotificationsResponse.GetTxhex()
}
func (i txNotifyInfo) GetBlockDetails() ports.BlockInfo {
	return i.TransactionNotificationsResponse.GetBlockDetails()
}

type txEventType pb.TxEventType

func (t txEventType) IsUnconfirmed() bool {
	return int(t) == int(pb.TxEventType_TX_EVENT_TYPE_UNCONFIRMED)
}
func (t txEventType) IsConfirmed() bool {
	return int(t) == int(pb.TxEventType_TX_EVENT_TYPE_CONFIRMED)
}
func (t txEventType) IsBroadcasted() bool {
	return int(t) == int(pb.TxEventType_TX_EVENT_TYPE_BROADCASTED)
}

type utxoNotifyInfo struct {
	*pb.UtxosNotificationsResponse
}

func (i utxoNotifyInfo) GetEventType() ports.WalletUtxoEventType {
	return utxoEventType(i.UtxosNotificationsResponse.GetEventType())
}
func (i utxoNotifyInfo) GetUtxos() []ports.Utxo {
	utxos := make([]ports.Utxo, 0, len(i.UtxosNotificationsResponse.GetUtxos()))
	for _, u := range i.UtxosNotificationsResponse.GetUtxos() {
		utxos = append(utxos, utxoInfo{u})
	}
	return utxos
}
func (i utxoNotifyInfo) GetBlockDetails() ports.BlockInfo {
	// utxo := i.UtxosNotificationsResponse.GetUtxos()[0]
	// if status := utxo.GetSpentStatus(); status != nil {
	// 	return status.GetBlockInfo()
	// }

	// return utxo.GetConfirmedStatus().GetBlockInfo()
	return nil
}

type utxoEventType pb.UtxoEventType

func (t utxoEventType) IsUnconfirmed() bool {
	return int(t) == int(pb.UtxoEventType_UTXO_EVENT_TYPE_NEW)
}
func (t utxoEventType) IsSpent() bool {
	return int(t) == int(pb.UtxoEventType_UTXO_EVENT_TYPE_SPENT)
}
func (t utxoEventType) IsConfirmed() bool {
	return int(t) == int(pb.UtxoEventType_UTXO_EVENT_TYPE_CONFIRMED)
}
func (t utxoEventType) IsLocked() bool {
	return int(t) == int(pb.UtxoEventType_UTXO_EVENT_TYPE_LOCKED)
}
func (t utxoEventType) IsUnlocked() bool {
	return int(t) == int(pb.UtxoEventType_UTXO_EVENT_TYPE_UNLOCKED)
}

type utxoInfo struct {
	*pb.Utxo
}

func (i utxoInfo) GetConfirmedStatus() ports.UtxoStatus {
	return utxoStatusInfo{i.Utxo.GetConfirmedStatus()}
}

func (i utxoInfo) GetSpentStatus() ports.UtxoStatus {
	return utxoStatusInfo{i.Utxo.GetSpentStatus()}
}

type utxoStatusInfo struct {
	*pb.UtxoStatus
}

func (i utxoStatusInfo) GetBlockInfo() ports.BlockInfo {
	return i.UtxoStatus.GetBlockInfo()
}

// Headers acknowledge that the server has installed the subscription before
// reconciliation begins. The connection attempt is bounded; a successful stream
// keeps the service lifetime context instead of the retry attempt's deadline.
func (m *notify) openTxStream(est context.Context) (pb.NotificationService_TransactionNotificationsClient, error) {
	if m.txStreamCancel != nil {
		m.txStreamCancel()
	}
	ctx, cancel := context.WithCancel(m.ctx)
	// `est` ends the establishment only: once the stream is open and acknowledged it is let go.
	release := context.AfterFunc(est, cancel)
	stream, err := m.client.TransactionNotifications(ctx, &pb.TransactionNotificationsRequest{})
	if err == nil {
		err = waitSubscriptionHeader(ctx, stream.Header, 10*time.Second)
	}
	if !release() && err == nil { // `est` ended first and cancelled the stream
		err = est.Err()
	}
	if err != nil {
		cancel()
		return nil, err
	}
	m.txStreamCancel = cancel
	return stream, nil
}

// Headers acknowledge that the server has installed the subscription before
// reconciliation begins. The connection attempt is bounded; a successful stream
// keeps the service lifetime context instead of the retry attempt's deadline.
func (m *notify) openUtxoStream(est context.Context) (pb.NotificationService_UtxosNotificationsClient, error) {
	if m.utxoStreamCancel != nil {
		m.utxoStreamCancel()
	}
	ctx, cancel := context.WithCancel(m.ctx)
	// `est` ends the establishment only: once the stream is open and acknowledged it is let go.
	release := context.AfterFunc(est, cancel)
	stream, err := m.client.UtxosNotifications(ctx, &pb.UtxosNotificationsRequest{})
	if err == nil {
		err = waitSubscriptionHeader(ctx, stream.Header, 10*time.Second)
	}
	if !release() && err == nil { // `est` ended first and cancelled the stream
		err = est.Err()
	}
	if err != nil {
		cancel()
		return nil, err
	}
	m.utxoStreamCancel = cancel
	return stream, nil
}

// Legacy servers send no initial headers. A timeout only ends this wait;
// the stream retains its lifetime context and still participates in recovery.
func waitSubscriptionHeader(ctx context.Context, header func() (metadata.MD, error), timeout time.Duration) error {
	result := make(chan error, 1)
	go func() { _, err := header(); result <- err }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		log.Warn("wallet subscription header timeout; continuing with legacy stream")
		return nil
	}
}
