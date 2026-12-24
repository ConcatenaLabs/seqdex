package application

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	log "github.com/sirupsen/logrus"
)

// Notification service has the very simple task of making the event channels
// of the used domain.TransactionRepository and domain.UtxoRepository
// accessible by external clients so that they can get real-time updates on the
// status of the internal wallet.
//
// Each client that asks for the events (a notification stream) gets every event
// on a channel of its own, from the moment it asks until its context ends. An
// event is never held for a client that is not there: publishing used to start
// a goroutine per event that waited on one shared channel until some client
// read it, so a wallet with no stream open (the usual case) kept every event of
// every coin it ever saw, and the goroutine that held it, for as long as it ran.
type NotificationService struct {
	repoManager ports.RepoManager
	bcScanner   ports.BlockchainScanner

	mu       sync.Mutex
	utxoSubs map[chan domain.UtxoEvent]struct{}
	txSubs   map[chan domain.TransactionEvent]struct{}
	dropped  uint64

	listenerMu sync.Mutex
	stopped    bool
	listenerWG sync.WaitGroup

	log func(format string, a ...interface{})
}

// notifyBuffer is how many events a client may fall behind before its stream
// disconnects, prompting recovery instead of silently losing notifications.
const notifyBuffer = 1024

func NewNotificationService(
	repoManager ports.RepoManager, bcScanner ports.BlockchainScanner,
) *NotificationService {
	logFn := func(format string, a ...interface{}) {
		format = fmt.Sprintf("notification service: %s", format)
		log.Debugf(format, a...)
	}
	svc := &NotificationService{
		repoManager: repoManager, bcScanner: bcScanner,
		utxoSubs: map[chan domain.UtxoEvent]struct{}{},
		txSubs:   map[chan domain.TransactionEvent]struct{}{},
		log:      logFn,
	}
	svc.registerHandlersForExternalScripts()
	go svc.listenToInternalTxs()
	go svc.listenToInternalUtxos()

	return svc
}

// DrainListeners stops new external-script listener goroutines from starting
// and waits until all active external-script listeners exit or ctx expires.
func (ns *NotificationService) DrainListeners(ctx context.Context) error {
	ns.listenerMu.Lock()
	ns.stopped = true
	ns.listenerMu.Unlock()

	done := make(chan struct{})
	go func() {
		ns.listenerWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (ns *NotificationService) startListener(fn func()) {
	ns.listenerMu.Lock()
	if ns.stopped {
		ns.listenerMu.Unlock()
		return
	}
	ns.listenerWG.Add(1)
	ns.listenerMu.Unlock()
	go func() {
		defer ns.listenerWG.Done()
		fn()
	}()
}

// GetTxChannel is a channel of the transaction events from now until ctx ends.
func (ns *NotificationService) GetTxChannel(
	ctx context.Context,
) (chan domain.TransactionEvent, error) {
	ch := make(chan domain.TransactionEvent, notifyBuffer)
	ns.mu.Lock()
	ns.txSubs[ch] = struct{}{}
	ns.mu.Unlock()
	go func() {
		<-ctx.Done()
		ns.mu.Lock()
		delete(ns.txSubs, ch)
		ns.mu.Unlock()
	}()
	return ch, nil
}

// GetUtxoChannel is a channel of the coin events from now until ctx ends.
func (ns *NotificationService) GetUtxoChannel(
	ctx context.Context,
) (chan domain.UtxoEvent, error) {
	ch := make(chan domain.UtxoEvent, notifyBuffer)
	ns.mu.Lock()
	ns.utxoSubs[ch] = struct{}{}
	ns.mu.Unlock()
	go func() {
		<-ctx.Done()
		ns.mu.Lock()
		delete(ns.utxoSubs, ch)
		ns.mu.Unlock()
	}()
	return ch, nil
}

func (ns *NotificationService) WatchScript(
	ctx context.Context, scriptHex, blindingKey string,
) (string, error) {
	script, err := hex.DecodeString(scriptHex)
	if err != nil {
		return "", fmt.Errorf("invalid script: must be in hex format")
	}
	var key []byte
	if len(blindingKey) > 0 {
		buf, err := hex.DecodeString(blindingKey)
		if err != nil {
			return "", err
		}
		copy(key, buf)
	}

	buf := sha256.Sum256(script)
	hash, _ := chainhash.NewHash(buf[:])
	label := hash.String()
	externalScript := domain.AddressInfo{
		Account:     label,
		Script:      scriptHex,
		BlindingKey: key,
	}

	done, err := ns.repoManager.ExternalScriptRepository().AddScript(ctx, externalScript)
	if err != nil {
		return "", err
	}
	if done {
		ns.log("added external script with label %s", label)
	}

	return label, nil
}

func (ns *NotificationService) StopWatchingScript(
	ctx context.Context, label string,
) error {
	done, err := ns.repoManager.ExternalScriptRepository().DeleteScript(ctx, label)
	if err != nil {
		return err
	}
	if done {
		ns.log("removed script with label %s", label)
	}
	return nil
}

func (ns *NotificationService) listenToInternalTxs() {
	chTxs := ns.repoManager.TransactionRepository().GetEventChannel()
	for event := range chTxs {
		ns.publishTx(event)
	}
}

func (ns *NotificationService) listenToInternalUtxos() {
	chUtxos := ns.repoManager.UtxoRepository().GetEventChannel()
	for event := range chUtxos {
		ns.publishUtxo(event)
	}
}

// publishUtxo hands the event to every client listening, never waiting on one.
func (ns *NotificationService) publishUtxo(event domain.UtxoEvent) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	for ch := range ns.utxoSubs {
		select {
		case ch <- event:
		default:
			delete(ns.utxoSubs, ch)
			disconnectSubscriber(ch)
			ns.drop("coin")
		}
	}
}

// publishTx hands the event to every client listening, never waiting on one.
func (ns *NotificationService) publishTx(event domain.TransactionEvent) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	for ch := range ns.txSubs {
		select {
		case ch <- event:
		default:
			delete(ns.txSubs, ch)
			disconnectSubscriber(ch)
			ns.drop("transaction")
		}
	}
}

// drop counts an event a client fell too far behind to take; called with mu held.
func (ns *NotificationService) drop(what string) {
	ns.dropped++
	if ns.dropped&(ns.dropped-1) == 0 { // the 1st, 2nd, 4th, 8th…
		log.Warnf("notification service: a client %d events behind: %d overflow disconnections so far (the last a %s event)", notifyBuffer, ns.dropped, what)
	}
}

func (ns *NotificationService) registerHandlersForExternalScripts() {
	// Start watching external scripts as soon as they are persisted.
	ns.repoManager.RegisterHandlerForExternalScriptEvent(
		domain.ExternalScriptAdded, func(event domain.ExternalScriptEvent) {
			ns.bcScanner.WatchForAccount(event.Info.Account, 0, []domain.AddressInfo{event.Info})
			chUtxos := ns.bcScanner.GetUtxoChannel(event.Info.Account)
			chTxs := ns.bcScanner.GetTxChannel(event.Info.Account)
			acct := event.Info.Account
			ns.startListener(func() { ns.listenToUtxoChannel(acct, chUtxos) })
			ns.startListener(func() { ns.listenToTxChannel(acct, chTxs) })
		},
	)

	// Stop watching external scripts as soon as they are removed.
	ns.repoManager.RegisterHandlerForExternalScriptEvent(
		domain.ExternalScriptDeleted, func(event domain.ExternalScriptEvent) {
			ns.bcScanner.StopWatchForAccount(event.Info.Account)
		},
	)

	// Start watching all registered external scripts at startup.
	scripts, _ := ns.repoManager.ExternalScriptRepository().GetAllScripts(
		context.Background(),
	)
	for _, script := range scripts {
		ns.bcScanner.WatchForAccount(script.Account, 0, []domain.AddressInfo{script})
		chUtxos := ns.bcScanner.GetUtxoChannel(script.Account)
		chTxs := ns.bcScanner.GetTxChannel(script.Account)
		acct := script.Account
		ns.startListener(func() { ns.listenToUtxoChannel(acct, chUtxos) })
		ns.startListener(func() { ns.listenToTxChannel(acct, chTxs) })
	}
}

func (ns *NotificationService) listenToUtxoChannel(
	scriptHash string, chUtxos chan []*domain.Utxo,
) {
	if chUtxos == nil {
		return
	}
	ns.log("start listening to utxo channel for script %s", scriptHash)

	for utxos := range chUtxos {
		if len(utxos) == 0 {
			if scanner, ok := ns.bcScanner.(interface {
				AcknowledgeRecoveryForChannel(string, chan []*domain.Utxo, bool)
			}); ok {
				scanner.AcknowledgeRecoveryForChannel(scriptHash, chUtxos, true)
			} else if scanner, ok := ns.bcScanner.(interface{ AcknowledgeRecovery(string, bool) }); ok {
				scanner.AcknowledgeRecovery(scriptHash, true)
			}
			continue
		}
		var eventType domain.UtxoEventType
		switch {
		case utxos[0].IsConfirmedSpent():
			eventType = domain.UtxoConfirmedSpend
		case utxos[0].IsSpent():
			eventType = domain.UtxoSpent
		case utxos[0].IsConfirmed():
			eventType = domain.UtxoConfirmed
		default:
			eventType = domain.UtxoAdded
		}

		utxoInfo := make([]domain.UtxoInfo, 0, len(utxos))
		for _, u := range utxos {
			utxoInfo = append(utxoInfo, u.Info())
		}
		ns.publishUtxo(domain.UtxoEvent{
			EventType: eventType,
			Utxos:     utxoInfo,
		})
		if scanner, ok := ns.bcScanner.(interface {
			AcknowledgeUtxos(string, chan []*domain.Utxo, error)
		}); ok {
			scanner.AcknowledgeUtxos(scriptHash, chUtxos, nil)
		}
	}
}

func (ns *NotificationService) listenToTxChannel(
	scriptHash string, chTxs chan *domain.Transaction,
) {
	if chTxs == nil {
		return
	}
	ns.log("start listening to tx channel for script %s", scriptHash)

	for tx := range chTxs {
		// External watches publish notifications without persisting transactions.
		// Release the scanner's delivery barrier before publishing the event.
		if scanner, ok := ns.bcScanner.(interface {
			AcknowledgeTransactionForChannel(string, chan *domain.Transaction, error)
		}); ok {
			scanner.AcknowledgeTransactionForChannel(scriptHash, chTxs, nil)
		} else if scanner, ok := ns.bcScanner.(interface{ AcknowledgeTransaction(string, error) }); ok {
			scanner.AcknowledgeTransaction(scriptHash, nil)
		}

		eventType := domain.TransactionConfirmed
		if !tx.IsConfirmed() {
			eventType = domain.TransactionAdded
		}
		ns.publishTx(domain.TransactionEvent{
			EventType:   eventType,
			Transaction: tx,
		})
	}
}

// Called under mu, with no concurrent publishers. Discard the backlog so the
// receiver observes closure promptly and starts recovery.
func disconnectSubscriber[T any](ch chan T) {
	for {
		select {
		case <-ch:
		default:
			close(ch)
			return
		}
	}
}
