package application

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	log "github.com/sirupsen/logrus"
)

// AccountService is responsible for operations related to wallet accounts:
//   - Create a new account.
//   - Derive addresses for an existing account.
//   - List derived addresses for an existing account.
//   - Get balance of an existing account.
//   - List utxos of an existing account.
//   - Delete an existing account.
//
// The service registers 3 handlers related to the following wallet events:
//   - domain.WalletAccountCreated - whenever an account is created, the service initializes a dedicated blockchain scanner and starts listening for its reports.
//   - domain.WalletAccountAddressesDerived - whenever one or more addresses are derived for an account, they are added to the list of those watched by the account's scanner.
//   - domain.WalletAccountDeleted - whenever an account is deleted, the relative scanner is stopped and removed.
//
// The service guarantees to be always listening to notifications coming from
// each of its blockchain scanners in order to keep updated the utxo set of the
// relative accounts, ie. at startup it takes care of initializing a scanner
// for any existing account in case the wallet is already initialized and was
// just restarted.
type AccountService struct {
	repoManager   ports.RepoManager
	bcScanner     ports.BlockchainScanner
	txQueue       *transactionQueue
	listeners     sync.Map
	transactionMu sync.Mutex

	listenerMu  sync.Mutex
	stopped     bool
	drainCh     chan struct{}
	drainOnce   sync.Once
	writeCtx    context.Context
	writeCancel context.CancelFunc
	listenerWG  sync.WaitGroup

	log  func(format string, a ...interface{})
	warn func(err error, format string, a ...interface{})
}

func NewAccountService(
	repoManager ports.RepoManager, bcScanner ports.BlockchainScanner,
) *AccountService {
	txQueue := newTransactionQueue()
	logFn := func(format string, a ...interface{}) {
		format = fmt.Sprintf("account service: %s", format)
		log.Debugf(format, a...)
	}
	warnFn := func(err error, format string, a ...interface{}) {
		format = fmt.Sprintf("account service: %s", format)
		log.WithError(err).Warnf(format, a...)
	}

	writeCtx, writeCancel := context.WithCancel(context.Background())
	svc := &AccountService{
		repoManager: repoManager,
		bcScanner:   bcScanner,
		txQueue:     txQueue,
		drainCh:     make(chan struct{}),
		writeCtx:    writeCtx,
		writeCancel: writeCancel,
		log:         logFn,
		warn:        warnFn,
	}
	svc.registerHandlerForWalletEvents()
	return svc
}

func (as *AccountService) writeContext() context.Context {
	as.listenerMu.Lock()
	if as.writeCtx == nil {
		as.writeCtx, as.writeCancel = context.WithCancel(context.Background())
	}
	ctx := as.writeCtx
	as.listenerMu.Unlock()
	return ctx
}

// DrainListeners stops new account listener goroutines from starting and waits
// until all active UTXO and transaction listener goroutines have finished
// draining their channels or ctx expires. If ctx expires before listeners finish,
// active and subsequent listener writes are cancelled so no buffered batch
// touches the store after shutdown closes it.
func (as *AccountService) DrainListeners(ctx context.Context) error {
	as.listenerMu.Lock()
	as.stopped = true
	drainCh := as.drainCh
	if as.writeCtx == nil {
		as.writeCtx, as.writeCancel = context.WithCancel(context.Background())
	}
	cancelWrites := as.writeCancel
	as.listenerMu.Unlock()
	if drainCh != nil {
		as.drainOnce.Do(func() { close(drainCh) })
	}

	done := make(chan struct{})
	go func() {
		as.listenerWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		if cancelWrites != nil {
			cancelWrites()
		}
		return ctx.Err()
	}
}

func (as *AccountService) startListener(fn func()) {
	as.listenerMu.Lock()
	if as.stopped {
		as.listenerMu.Unlock()
		return
	}
	as.listenerWG.Add(1)
	as.listenerMu.Unlock()
	go func() {
		defer as.listenerWG.Done()
		fn()
	}()
}

func (as *AccountService) CreateAccountBIP44(
	ctx context.Context, label string, unconf bool,
) (*AccountInfo, error) {
	var (
		birthdayBlockHeight uint32
		err                 error
	)
	if sc, ok := as.bcScanner.(interface {
		GetLatestBlockContext(context.Context) ([]byte, uint32, error)
	}); ok {
		_, birthdayBlockHeight, err = sc.GetLatestBlockContext(ctx)
	} else {
		_, birthdayBlockHeight, err = as.bcScanner.GetLatestBlock()
	}
	if err != nil {
		return nil, err
	}
	accountInfo, err := as.repoManager.WalletRepository().CreateAccount(
		ctx, label, birthdayBlockHeight, unconf,
	)
	if err != nil {
		return nil, err
	}
	return &AccountInfo{*accountInfo}, nil
}

func (as *AccountService) SetAccountLabel(
	ctx context.Context, accountName, label string,
) (*AccountInfo, error) {
	w, err := as.repoManager.WalletRepository().GetWallet(ctx)
	if err != nil {
		return nil, err
	}

	if err := w.SetLabelForAccount(accountName, label); err != nil {
		return nil, err
	}

	if err := as.repoManager.WalletRepository().UpdateWallet(
		ctx, func(_ *domain.Wallet) (*domain.Wallet, error) {
			return w, nil
		},
	); err != nil {
		return nil, err
	}

	account, _ := w.GetAccount(label)
	return &AccountInfo{account.AccountInfo}, nil
}

func (as *AccountService) DeriveAddressesForAccount(
	ctx context.Context, accountName string, numOfAddresses uint64,
) (AddressesInfo, error) {
	if numOfAddresses == 0 {
		numOfAddresses = 1
	}

	addressesInfo, err := as.repoManager.WalletRepository().
		DeriveNextExternalAddressesForAccount(ctx, accountName, numOfAddresses)
	if err != nil {
		return nil, err
	}
	return AddressesInfo(addressesInfo), nil
}

func (as *AccountService) DeriveChangeAddressesForAccount(
	ctx context.Context, accountName string, numOfAddresses uint64,
) (AddressesInfo, error) {
	if numOfAddresses == 0 {
		numOfAddresses = 1
	}

	addressesInfo, err := as.repoManager.WalletRepository().
		DeriveNextInternalAddressesForAccount(ctx, accountName, numOfAddresses)
	if err != nil {
		return nil, err
	}
	return AddressesInfo(addressesInfo), nil
}

func (as *AccountService) ListAddressesForAccount(
	ctx context.Context, accountName string,
) (AddressesInfo, error) {
	w, err := as.repoManager.WalletRepository().GetWallet(ctx)
	if err != nil {
		return nil, err
	}

	addressesInfo, err := w.AllDerivedAddressesForAccountContext(ctx, accountName)
	if err != nil {
		return nil, err
	}
	return AddressesInfo(addressesInfo), nil
}

func (as *AccountService) GetBalanceForAccount(
	ctx context.Context, accountName string,
) (BalanceInfo, error) {
	w, err := as.repoManager.WalletRepository().GetWallet(ctx)
	if err != nil {
		return nil, err
	}

	account, err := w.GetAccount(accountName)
	if err != nil {
		return nil, err
	}

	return as.repoManager.UtxoRepository().GetBalanceForAccount(
		ctx, account.Namespace,
	)
}

func (as *AccountService) ListUtxosForAccount(
	ctx context.Context, accountName string, scripts [][]byte,
) (*UtxoInfo, error) {
	w, err := as.repoManager.WalletRepository().GetWallet(ctx)
	if err != nil {
		return nil, err
	}

	account, err := w.GetAccount(accountName)
	if err != nil {
		return nil, err
	}

	spendableUtxos, err := as.repoManager.UtxoRepository().GetSpendableUtxosForAccount(
		ctx, account.Namespace, scripts,
	)
	if err != nil {
		return nil, err
	}

	lockedUtxos, err := as.repoManager.UtxoRepository().GetLockedUtxosForAccount(
		ctx, account.Namespace, scripts,
	)
	if err != nil {
		return nil, err
	}

	return &UtxoInfo{spendableUtxos, lockedUtxos}, nil
}

func (as *AccountService) DeleteAccount(
	ctx context.Context, accountName string,
) (err error) {
	w, err := as.repoManager.WalletRepository().GetWallet(ctx)
	if err != nil {
		return
	}
	account, err := w.GetAccount(accountName)
	if err != nil {
		return
	}
	namespace := account.Namespace

	balance, err := as.repoManager.UtxoRepository().GetBalanceForAccount(
		ctx, namespace,
	)
	if err != nil {
		return
	}
	if len(balance) > 0 {
		err = fmt.Errorf(
			"account %s must have zero balance to be deleted", accountName,
		)
		return
	}

	defer func() {
		if err == nil {
			if err := as.repoManager.UtxoRepository().DeleteUtxosForAccount(
				ctx, namespace,
			); err != nil {
				as.warn(
					err, "account service: error while deleting utxos for account %s",
					namespace,
				)
			}
		}
	}()

	err = as.repoManager.WalletRepository().DeleteAccount(ctx, accountName)
	return
}

func (as *AccountService) registerHandlerForWalletEvents() {
	// Start watching all existing accounts' addresses as soon as wallet is unlocked.
	as.repoManager.RegisterHandlerForWalletEvent(
		domain.WalletUnlocked, func(event domain.WalletEvent) {
			w, _ := as.repoManager.WalletRepository().GetWallet(context.Background())

			for _, account := range w.Accounts {
				addressesInfo, _ := w.AllDerivedAddressesForAccount(account.Namespace)
				// even with no address yet: the account's scanner is made here with its
				// birthday, not later by the first caller that knows none (the channels below,
				// or a derive), which made it scan from genesis
				as.log("start watching %d addresses for account %s", len(addressesInfo), account.Namespace)
				as.bcScanner.WatchForAccount(
					account.Namespace, account.BirthdayBlock, addressesInfo,
				)
				ns := account.Namespace
				chUtxos := as.bcScanner.GetUtxoChannel(ns)
				chTxs := as.bcScanner.GetTxChannel(ns)
				as.startListener(func() { as.listenToUtxoChannel(ns, chUtxos) })
				as.startListener(func() { as.listenToTxChannel(ns, chTxs) })
			}
		},
	)
	// Start watching account as soon as it is created.
	as.repoManager.RegisterHandlerForWalletEvent(
		domain.WalletAccountCreated, func(event domain.WalletEvent) {
			as.bcScanner.WatchForAccount(
				event.AccountName, event.AccountBirthdayBlock, event.AccountAddresses,
			)
			chUtxos := as.bcScanner.GetUtxoChannel(event.AccountName)
			chTxs := as.bcScanner.GetTxChannel(event.AccountName)
			name := event.AccountName
			as.startListener(func() { as.listenToUtxoChannel(name, chUtxos) })
			as.startListener(func() { as.listenToTxChannel(name, chTxs) })
		},
	)
	// Start watching account address as soon as it's derived.
	as.repoManager.RegisterHandlerForWalletEvent(
		domain.WalletAccountAddressesDerived, func(event domain.WalletEvent) {
			// the event names no birthday: the account's own, so that a derive that comes
			// before the account's creation event is handled never starts its scan at genesis
			birthday := as.birthdayOf(event.AccountName, event.AccountBirthdayBlock)
			// an address derived now has no history: a scanner that can watches it from the tip,
			// not from where the wallet started (which rescanned every block since the start
			// for each address derived)
			if w, ok := as.bcScanner.(newAddressWatcher); ok {
				w.WatchNewAddresses(event.AccountName, birthday, event.AccountAddresses)
				return
			}
			as.bcScanner.WatchForAccount(event.AccountName, birthday, event.AccountAddresses)
		},
	)
	// Stop watching account and all its addresses as soon as it's deleted.
	as.repoManager.RegisterHandlerForWalletEvent(
		domain.WalletAccountDeleted, func(event domain.WalletEvent) {
			as.bcScanner.StopWatchForAccount(event.AccountName)
		},
	)
}

func (as *AccountService) listenToUtxoChannel(
	accountName string, chUtxos chan []*domain.Utxo,
) {
	if chUtxos == nil {
		return
	}
	if _, loaded := as.listeners.LoadOrStore(chUtxos, struct{}{}); loaded {
		return
	}
	defer as.listeners.Delete(chUtxos)
	as.log("start listening to utxo channel for account %s", accountName)

	persisted := true
	writeCtx := as.writeContext()
	for utxos := range chUtxos {
		if writeCtx.Err() != nil {
			return
		}
		if len(utxos) == 0 {
			if scanner, ok := as.bcScanner.(interface {
				AcknowledgeRecoveryForChannel(string, chan []*domain.Utxo, bool)
			}); ok {
				scanner.AcknowledgeRecoveryForChannel(accountName, chUtxos, persisted)
			} else if scanner, ok := as.bcScanner.(interface{ AcknowledgeRecovery(string, bool) }); ok {
				scanner.AcknowledgeRecovery(accountName, persisted)
			}
			continue
		}
		time.Sleep(time.Millisecond)
		if writeCtx.Err() != nil {
			return
		}

		err := as.persistUtxoBatch(writeCtx, accountName, utxos)
		if err != nil {
			persisted = false
		}
		if writeCtx.Err() != nil {
			return
		}
		if scanner, ok := as.bcScanner.(interface {
			AcknowledgeUtxos(string, chan []*domain.Utxo, error)
		}); ok {
			scanner.AcknowledgeUtxos(accountName, chUtxos, err)
		}
	}
}

func (as *AccountService) persistUtxoBatch(
	ctx context.Context, accountName string, utxos []*domain.Utxo,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	utxoKeys := make([]domain.UtxoKey, 0, len(utxos))
	for _, u := range utxos {
		utxoKeys = append(utxoKeys, u.Key())
	}

	if utxos[0].IsConfirmedSpent() {
		count, err := as.repoManager.UtxoRepository().ConfirmSpendUtxos(
			context.Background(), utxoKeys, utxos[0].SpentStatus,
		)
		if err != nil {
			as.warn(
				err, "error while updating utxos status to confirmed spend for account %s",
				accountName,
			)
			return err
		}
		if count > 0 {
			as.log("confirmed spend of %d utxos for account %s", count, accountName)
		}
		return nil
	}

	if utxos[0].IsSpent() {
		count, err := as.repoManager.UtxoRepository().SpendUtxos(
			context.Background(), utxoKeys, utxos[0].SpentStatus.Txid,
		)
		if err != nil {
			as.warn(
				err, "error while updating utxos status to spent for account %s",
				accountName,
			)
			return err
		}
		if count > 0 {
			as.log("spent %d utxos for account %s", count, accountName)
		}
		return nil
	}

	var firstErr error
	if utxos[0].IsConfirmed() {
		count, err := as.repoManager.UtxoRepository().ConfirmUtxos(
			context.Background(), utxoKeys, utxos[0].ConfirmedStatus,
		)
		if err != nil {
			firstErr = err
			as.warn(
				err, "error while updating utxos status to confirmed for account %s",
				accountName,
			)
		}
		if count > 0 {
			as.log("confirmed %d utxo(s) for account %s", count, accountName)
			if count == len(utxos) {
				return firstErr
			}
		}
		// Skip AddUtxos for confirmation-only payloads (e.g. electrum) that omit
		// output value/asset/script so partial confirmations never insert incomplete rows.
		complete := make([]*domain.Utxo, 0, len(utxos))
		for _, u := range utxos {
			if isCompleteUtxo(u) {
				complete = append(complete, u)
			}
		}
		if len(complete) == 0 {
			return firstErr
		}
		utxos = complete
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	count, err := as.repoManager.UtxoRepository().AddUtxos(
		context.Background(), utxos,
	)
	if err != nil {
		if firstErr == nil {
			firstErr = err
		}
		as.warn(err, "error while adding new utxos for account %s", accountName)
	}
	if count > 0 {
		as.log("added %d utxo(s) for account %s", count, accountName)
	}
	return firstErr
}

func isCompleteUtxo(u *domain.Utxo) bool {
	return len(u.Script) > 0 ||
		u.Asset != "" ||
		len(u.AssetCommitment) > 0 ||
		u.Value > 0 ||
		len(u.ValueCommitment) > 0
}

func (as *AccountService) listenToTxChannel(
	accountName string, chTxs chan *domain.Transaction,
) {
	if chTxs == nil {
		return
	}
	if _, loaded := as.listeners.LoadOrStore(chTxs, struct{}{}); loaded {
		return
	}
	defer as.listeners.Delete(chTxs)
	as.log("start listening to tx channel for account %s", accountName)

	// Scanners with persistence acknowledgments are saved synchronously. Other
	// scanners use a queue that is
	// emptied 1 second after the first elem is added. All the queued txs are
	// then persisted in the repository. This because it can happen to receive
	// here the same tx on 2 different channels in case the user moves
	// funds from one account to another.
	// In such cases, the queue takes care of updating a tx if it's already
	// queued, instead of doing this operation against the repo (can be slower).
	writeCtx := as.writeContext()
	for tx := range chTxs {
		if writeCtx.Err() != nil {
			return
		}
		if scanner, ok := as.bcScanner.(interface {
			AcknowledgeTransactionForChannel(string, chan *domain.Transaction, error)
		}); ok {
			err := as.persistTransaction(writeCtx, tx)
			if err != nil {
				as.warn(err, "cannot persist transaction %s", tx.TxID)
			}
			if writeCtx.Err() != nil {
				return
			}
			scanner.AcknowledgeTransactionForChannel(accountName, chTxs, err)
			continue
		}
		if scanner, ok := as.bcScanner.(interface{ AcknowledgeTransaction(string, error) }); ok {
			err := as.persistTransaction(writeCtx, tx)
			if err != nil {
				as.warn(err, "cannot persist transaction %s", tx.TxID)
			}
			if writeCtx.Err() != nil {
				return
			}
			scanner.AcknowledgeTransaction(accountName, err)
			continue
		}
		if as.txQueue.len() <= 0 {
			drainCh := as.drainCh
			as.startListener(func() {
				timer := time.NewTimer(time.Second)
				defer timer.Stop()
				if drainCh != nil {
					select {
					case <-timer.C:
					case <-drainCh:
					}
				} else {
					<-timer.C
				}
				as.storeQueuedTransactions(writeCtx)
			})
		}
		as.txQueue.pushBack(tx)
	}
	if writeCtx.Err() == nil && as.txQueue != nil && as.txQueue.len() > 0 {
		as.storeQueuedTransactions(writeCtx)
	}
}

func (as *AccountService) storeQueuedTransactions(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	txs := as.txQueue.pop()
	for _, tx := range txs {
		if ctx.Err() != nil {
			return
		}
		accounts := strings.Join(tx.GetAccounts(), ", ")
		if err := as.persistTransaction(ctx, tx); err != nil {
			as.warn(err, "error while persisting queued transaction %s for account(s) %s", tx.TxID, accounts)
			continue
		}
		as.log("persisted queued transaction %s for account(s) %s", tx.TxID, accounts)
	}
}

// newAddressWatcher is a scanner that watches addresses derived just now from the chain's tip.
type newAddressWatcher interface {
	WatchNewAddresses(accountName string, birthday uint32, addresses []domain.AddressInfo)
}

// birthdayOf is the block an account was made at: `known` when the event carries it, else the
// wallet's record of the account (0 only for an account the wallet does not know).
func (as *AccountService) birthdayOf(accountName string, known uint32) uint32 {
	if known > 0 {
		return known
	}
	w, err := as.repoManager.WalletRepository().GetWallet(context.Background())
	if err != nil || w == nil {
		return 0
	}
	if a, ok := w.Accounts[accountName]; ok {
		return a.BirthdayBlock
	}
	for _, a := range w.Accounts {
		if a.Label == accountName {
			return a.BirthdayBlock
		}
	}
	return 0
}

func (as *AccountService) persistTransaction(ctx context.Context, tx *domain.Transaction) error {
	as.transactionMu.Lock()
	defer as.transactionMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	repo := as.repoManager.TransactionRepository()
	// Check ctx.Err() before starting each repository call, but pass
	// context.Background() into each call so non-transactional backends are
	// never aborted mid-update between deleting and reinserting child rows.
	added, err := repo.AddTransaction(context.Background(), tx)
	if err != nil || added {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := repo.UpdateTransaction(context.Background(), tx.TxID, func(stored *domain.Transaction) (*domain.Transaction, error) {
		updated := *stored
		accounts := make(map[string]struct{}, len(stored.Accounts)+len(tx.Accounts))
		for name := range stored.Accounts {
			accounts[name] = struct{}{}
		}
		for name := range tx.Accounts {
			accounts[name] = struct{}{}
		}
		updated.Accounts = accounts
		return &updated, nil
	}); err != nil {
		return err
	}
	if tx.IsConfirmed() {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err = repo.ConfirmTransaction(context.Background(), tx.TxID, tx.BlockHash, tx.BlockHeight, tx.BlockTime)
	}
	return err
}
