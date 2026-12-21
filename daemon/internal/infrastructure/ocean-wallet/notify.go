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

	txStream, err := svc.openTxStream()
	if err != nil {
		cancel()
		return nil, fmt.Errorf(
			"failed to open stream for tx notifications: %s", err,
		)
	}

	utxoStream, err := svc.openUtxoStream()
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

// startListeningForTxNotifications hands every tx notification on. When the stream breaks or
// ends (the wallet daemon stopped or restarted) it is opened again as soon as the wallet answers, for up
// to walletWait; only then is the process ended. Each reopen requests state reconciliation.
func (m *notify) startListeningForTxNotifications(
	stream pb.NotificationService_TransactionNotificationsClient,
) {
	for {
		var err error
		for {
			var n *pb.TransactionNotificationsResponse
			if n, err = stream.Recv(); err != nil {
				break
			}
			select {
			case m.chTxNotifications <- txNotifyInfo{n}:
			case <-m.closed:
				return
			}
		}
		select {
		case <-m.closed:
			return
		default:
		}
		log.WithError(err).Warn("notification handler: the tx notifications stream broke, opening it again")
		if err = waitForWallet(m.closed, func(ctx context.Context) error {
			s, err := m.openTxStream()
			if err == nil {
				stream = s
			}
			return err
		}); err != nil {
			if err != errClosed {
				giveUp(err, "tx")
			}
			return
		}
		log.Info("notification handler: the tx notifications stream is open again")
		m.signalReopen()
	}
}

// startListeningForUtxoNotifications is startListeningForTxNotifications for utxo
// notifications.
func (m *notify) startListeningForUtxoNotifications(
	stream pb.NotificationService_UtxosNotificationsClient,
) {
	for {
		var err error
		for {
			var n *pb.UtxosNotificationsResponse
			if n, err = stream.Recv(); err != nil {
				break
			}
			select {
			case m.chUtxoNotifications <- utxoNotifyInfo{n}:
			case <-m.closed:
				return
			}
		}
		select {
		case <-m.closed:
			return
		default:
		}
		log.WithError(err).Warn("notification handler: the utxo notifications stream broke, opening it again")
		if err = waitForWallet(m.closed, func(ctx context.Context) error {
			s, err := m.openUtxoStream()
			if err == nil {
				stream = s
			}
			return err
		}); err != nil {
			if err != errClosed {
				giveUp(err, "utxo")
			}
			return
		}
		log.Info("notification handler: the utxo notifications stream is open again")
		m.signalReopen()
	}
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
func (m *notify) openTxStream() (pb.NotificationService_TransactionNotificationsClient, error) {
	if m.txStreamCancel != nil {
		m.txStreamCancel()
	}
	ctx, cancel := context.WithCancel(m.ctx)
	stream, err := m.client.TransactionNotifications(ctx, &pb.TransactionNotificationsRequest{})
	if err == nil {
		err = waitSubscriptionHeader(ctx, stream.Header, 10*time.Second)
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
func (m *notify) openUtxoStream() (pb.NotificationService_UtxosNotificationsClient, error) {
	if m.utxoStreamCancel != nil {
		m.utxoStreamCancel()
	}
	ctx, cancel := context.WithCancel(m.ctx)
	stream, err := m.client.UtxosNotifications(ctx, &pb.UtxosNotificationsRequest{})
	if err == nil {
		err = waitSubscriptionHeader(ctx, stream.Header, 10*time.Second)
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
