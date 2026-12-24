package dbbadger

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/dgraph-io/badger/v4"
	log "github.com/sirupsen/logrus"
	"github.com/timshannon/badgerhold/v4"
)

const (
	// Legacy single-key badgerhold key, retained only as a one-time migration source.
	walletKey = "wallet"
)

type walletRepository struct {
	store *badgerhold.Store
	// stateFile is the legacy single-file wallet path (<baseDbDir>/wallet.state),
	// used only as a one-time migration source into the per-key Badger layout.
	stateFile        string
	chEvents         chan domain.WalletEvent
	externalChEvents chan domain.WalletEvent
	lock             *sync.Mutex
	// One write of the wallet at a time: each write reads the stored wallet, mutates
	// it, and commits its per-key diff to Badger. A write waits its turn only while
	// its caller is there, and at most writeWait.
	writeLock      chan struct{}
	writeRefused   atomic.Uint64
	writeAbandoned atomic.Uint64

	// One-time migration guard for callers that construct walletRepository directly
	// without going through NewRepoManager.
	migrateLock sync.Mutex
	migrated    atomic.Bool

	// The wallet as stored in Badger, loaded once and kept in memory. Every request
	// gets a View of it, which costs the number of accounts, not the number of derived
	// addresses. It is replaced after every committed write and dropped on write error
	// or reset.
	cacheLock sync.RWMutex
	cached    *domain.Wallet
	// cacheDrops counts the times what is kept was dropped. A read of the store runs
	// while others may write or reset the store, and keeps what it read only if nothing
	// was dropped since it began: otherwise a read that began before a write could put
	// back, after a later drop, the wallet from before that write, or a wallet after a
	// reset.
	cacheDrops uint64
	// loaded, when set, is called by a cold read after loading from Badger and before
	// keeping what it read (tests).
	loaded func()
	// beforeWrite, when set, is called before committing a write to Badger (tests).
	beforeWrite func() error

	done      chan struct{}
	closeOnce sync.Once
	closed    bool // set by close, under lock

	log func(format string, a ...interface{})
}

func NewWalletRepository(store *badgerhold.Store) domain.WalletRepository {
	return newWalletRepository(store, "")
}

func newWalletRepository(store *badgerhold.Store, stateFile string) *walletRepository {
	chEvents := make(chan domain.WalletEvent, 10)
	externalChEvents := make(chan domain.WalletEvent, 10)
	lock := &sync.Mutex{}
	logFn := func(format string, a ...interface{}) {
		format = fmt.Sprintf("wallet repository: %s", format)
		log.Debugf(format, a...)
	}
	return &walletRepository{
		store: store, stateFile: stateFile, chEvents: chEvents, externalChEvents: externalChEvents, lock: lock,
		writeLock: make(chan struct{}, 1), done: make(chan struct{}), log: logFn,
	}
}

func (r *walletRepository) CreateWallet(
	ctx context.Context, wallet *domain.Wallet,
) error {
	if err := r.insertWallet(ctx, wallet); err != nil {
		return err
	}

	go r.publishEvent(domain.WalletEvent{
		EventType: domain.WalletCreated,
	})

	return nil
}

func (r *walletRepository) GetWallet(
	ctx context.Context,
) (*domain.Wallet, error) {
	return r.getWallet(ctx)
}

func (r *walletRepository) UnlockWallet(
	ctx context.Context, password string,
) error {
	if err := r.withWriteLock(ctx, func() error {
		w, err := r.getWallet(ctx)
		if err != nil {
			return err
		}
		return w.Unlock(password)
	}); err != nil {
		return err
	}

	go r.publishEvent(domain.WalletEvent{
		EventType: domain.WalletUnlocked,
	})

	return nil
}

func (r *walletRepository) LockWallet(
	ctx context.Context, password string,
) error {
	if err := r.withWriteLock(ctx, func() error {
		w, err := r.getWallet(ctx)
		if err != nil {
			return err
		}
		return w.Lock(password)
	}); err != nil {
		return err
	}

	go r.publishEvent(domain.WalletEvent{
		EventType: domain.WalletLocked,
	})

	return nil
}

// UpdateWallet applies updateFn to a Wallet.View() and persists only the
// changed wallet, account, and derived-address keys. Callbacks must mutate
// derived addresses via domain.Wallet methods (or replace the map) rather than
// mutating Account.DerivationPathByScript in place, as View() shares untouched
// address maps with the cached wallet.
func (r *walletRepository) UpdateWallet(
	ctx context.Context, updateFn func(v *domain.Wallet) (*domain.Wallet, error),
) error {
	release, err := r.takeWriteLock(ctx)
	if err != nil {
		return err
	}
	defer release()

	before, err := r.getWallet(ctx)
	if err != nil {
		return err
	}
	wallet, err := r.getWallet(ctx)
	if err != nil {
		return err
	}

	updatedWallet, err := updateFn(wallet)
	if err != nil {
		return err
	}
	if updatedWallet == nil {
		return fmt.Errorf("updated wallet is nil")
	}

	changed, err := r.persistWalletDiff(ctx, before, updatedWallet)
	if err != nil {
		r.dropCached()
		return err
	}
	if !changed {
		return nil
	}
	if ctx.Value("tx") == nil {
		r.setCached(updatedWallet)
	} else {
		r.dropCached()
	}
	return nil
}

func (r *walletRepository) CreateAccount(
	ctx context.Context, accountName string, birthdayBlock uint32, unconf bool,
) (*domain.AccountInfo, error) {
	accountInfo, err := r.createAccount(ctx, accountName, birthdayBlock, unconf)
	if err != nil {
		return nil, err
	}

	go r.publishEvent(domain.WalletEvent{
		EventType:            domain.WalletAccountCreated,
		AccountName:          accountInfo.Namespace,
		AccountBirthdayBlock: birthdayBlock,
	})

	return accountInfo, nil
}

func (r *walletRepository) createAccount(
	ctx context.Context, accountName string, birthdayBlock uint32, unconf bool,
) (*domain.AccountInfo, error) {
	release, err := r.takeWriteLock(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	w, err := r.getWallet(ctx)
	if err != nil {
		return nil, err
	}

	account, err := w.CreateAccount(accountName, birthdayBlock, unconf)
	if err != nil {
		return nil, err
	}
	if account == nil {
		return nil, fmt.Errorf("account %s already existing", accountName)
	}

	if err := r.persistAccountCreated(ctx, w, account); err != nil {
		r.dropCached()
		return nil, err
	}
	if ctx.Value("tx") == nil {
		r.setCached(w)
	} else {
		r.dropCached()
	}

	info := account.AccountInfo
	return &info, nil
}

func (r *walletRepository) DeriveNextExternalAddressesForAccount(
	ctx context.Context, accountName string, numOfAddress uint64,
) ([]domain.AddressInfo, error) {
	addressesInfo, err := r.deriveNextAddressesForAccount(ctx, accountName, numOfAddress, false)
	if err != nil {
		return nil, err
	}

	go r.publishEvent(domain.WalletEvent{
		EventType:        domain.WalletAccountAddressesDerived,
		AccountName:      addressesInfo[0].Account,
		AccountAddresses: addressesInfo,
	})

	return addressesInfo, nil
}

func (r *walletRepository) DeriveNextInternalAddressesForAccount(
	ctx context.Context, accountName string, numOfAddress uint64,
) ([]domain.AddressInfo, error) {
	addressesInfo, err := r.deriveNextAddressesForAccount(ctx, accountName, numOfAddress, true)
	if err != nil {
		return nil, err
	}

	go r.publishEvent(domain.WalletEvent{
		EventType:        domain.WalletAccountAddressesDerived,
		AccountName:      addressesInfo[0].Account,
		AccountAddresses: addressesInfo,
	})

	return addressesInfo, nil
}

func (r *walletRepository) deriveNextAddressesForAccount(
	ctx context.Context, accountName string, numOfAddress uint64, internal bool,
) ([]domain.AddressInfo, error) {
	if numOfAddress == 0 {
		numOfAddress = 1
	}

	release, err := r.takeWriteLock(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	w, err := r.getWallet(ctx)
	if err != nil {
		return nil, err
	}

	addressesInfo := make([]domain.AddressInfo, 0, numOfAddress)
	for i := uint64(0); i < numOfAddress; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var addrInfo *domain.AddressInfo
		if internal {
			addrInfo, err = w.DeriveNextInternalAddressForAccount(accountName)
		} else {
			addrInfo, err = w.DeriveNextExternalAddressForAccount(accountName)
		}
		if err != nil {
			return nil, err
		}
		addressesInfo = append(addressesInfo, *addrInfo)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	acc, err := w.GetAccount(accountName)
	if err != nil {
		return nil, err
	}

	if err := r.persistDerivedAddresses(ctx, acc, addressesInfo); err != nil {
		r.dropCached()
		return nil, err
	}
	if ctx.Value("tx") == nil {
		r.setCached(w)
	} else {
		r.dropCached()
	}

	return addressesInfo, nil
}

func (r *walletRepository) DeleteAccount(
	ctx context.Context, accountName string,
) error {
	namespace, err := r.deleteAccount(ctx, accountName)
	if err != nil {
		return err
	}

	go r.publishEvent(domain.WalletEvent{
		EventType:   domain.WalletAccountDeleted,
		AccountName: namespace,
	})

	return nil
}

func (r *walletRepository) deleteAccount(
	ctx context.Context, accountName string,
) (string, error) {
	release, err := r.takeWriteLock(ctx)
	if err != nil {
		return "", err
	}
	defer release()

	w, err := r.getWallet(ctx)
	if err != nil {
		return "", err
	}

	beforeMeta := *w
	account, err := w.GetAccount(accountName)
	if err != nil {
		return "", err
	}
	namespace := account.Namespace
	if err := w.DeleteAccount(accountName); err != nil {
		return "", err
	}

	if err := r.persistDeletedAccount(ctx, w, !walletMetaEqual(&beforeMeta, w), namespace); err != nil {
		r.dropCached()
		return "", err
	}
	if ctx.Value("tx") == nil {
		r.setCached(w)
	} else {
		r.dropCached()
	}

	return namespace, nil
}

func (r *walletRepository) GetEventChannel() chan domain.WalletEvent {
	return r.externalChEvents
}

func (r *walletRepository) insertWallet(
	ctx context.Context, wallet *domain.Wallet,
) error {
	release, err := r.takeWriteLock(ctx)
	if err != nil {
		return err
	}
	defer release()

	if err := r.ensureMigrated(); err != nil {
		return err
	}

	if err := r.persistNewWallet(ctx, wallet); err != nil {
		if !errors.Is(err, errWalletAlreadyInitialized) {
			r.dropCached()
		}
		return err
	}
	if ctx.Value("tx") == nil {
		r.setCached(wallet)
	} else {
		r.dropCached()
	}
	return nil
}

// writeWaitNanos is the longest a write of the wallet waits for the one before it.
var writeWaitNanos atomic.Int64

func init() {
	writeWaitNanos.Store(int64(30 * time.Second))
}

// SetWalletWriteWait sets the longest a write of the wallet waits for the one before it.
func SetWalletWriteWait(d time.Duration) {
	if d > 0 {
		writeWaitNanos.Store(int64(d))
	}
}

// ErrWalletBusy is what a write gets when the writes before it took longer than writeWait.
var ErrWalletBusy = errors.New("the wallet is busy with other writes: try again")

func (r *walletRepository) recordWriteAbandoned(waited time.Duration, cause error) {
	n := r.writeAbandoned.Add(1)
	if n&(n-1) == 0 { // the 1st, 2nd, 4th, 8th...
		log.Warningf(
			"wallet repository: write abandoned after waiting %s for write lock (%v; abandoned=%d)",
			waited.Round(time.Millisecond), cause, n,
		)
	}
}

func (r *walletRepository) recordWriteRefused(waited time.Duration) {
	n := r.writeRefused.Add(1)
	if n&(n-1) == 0 { // the 1st, 2nd, 4th, 8th...
		log.Warningf(
			"wallet repository: write refused after waiting %s for write lock (refused=%d)",
			waited.Round(time.Millisecond), n,
		)
	}
}

// takeWriteLock waits for the wallet's write lock while the caller is there, at most
// writeWait. A derivation asked for by a client that has gone derives nothing.
func (r *walletRepository) takeWriteLock(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case r.writeLock <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-r.writeLock
			return nil, err
		}
		return func() { <-r.writeLock }, nil
	default:
	}
	wait := time.Duration(writeWaitNanos.Load())
	waitStart := time.Now()
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case r.writeLock <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-r.writeLock
			r.recordWriteAbandoned(time.Since(waitStart), err)
			return nil, err
		}
		return func() { <-r.writeLock }, nil
	case <-ctx.Done():
		r.recordWriteAbandoned(time.Since(waitStart), ctx.Err())
		return nil, ctx.Err()
	case <-t.C:
		if err := ctx.Err(); err != nil {
			r.recordWriteAbandoned(time.Since(waitStart), err)
			return nil, err
		}
		r.recordWriteRefused(time.Since(waitStart))
		return nil, ErrWalletBusy
	}
}

func (r *walletRepository) withWriteLock(ctx context.Context, fn func() error) error {
	release, err := r.takeWriteLock(ctx)
	if err != nil {
		return err
	}
	defer release()
	return fn()
}

func (r *walletRepository) getWallet(ctx context.Context) (*domain.Wallet, error) {
	if ctx.Value("tx") == nil {
		r.cacheLock.RLock()
		w, drops := r.cached, r.cacheDrops
		r.cacheLock.RUnlock()
		if w != nil {
			return w.View(), nil
		}
		w, err := r.loadWallet(ctx)
		if err != nil {
			return nil, err
		}
		if r.loaded != nil {
			r.loaded()
		}
		r.cacheLock.Lock()
		switch {
		case r.cached != nil:
			// a write, or another read, kept a wallet meanwhile: that one, never an older one
			w = r.cached
		case r.cacheDrops == drops:
			r.cached = w
		default:
			// What was kept was dropped while this read ran, so what it read may be from before
			// the drop. It answers this caller, whose read began before the drop, and is not kept:
			// the next read reads the store again.
		}
		r.cacheLock.Unlock()
		return w.View(), nil
	}
	return r.loadWallet(ctx)
}

func cloneForCache(w *domain.Wallet) *domain.Wallet {
	if w == nil {
		return nil
	}
	v := w.View()
	for _, acc := range v.Accounts {
		if acc.DerivationPathByScript == nil {
			acc.DerivationPathByScript = make(map[string]string)
		}
	}
	return v
}

// setCached keeps w as the stored wallet, after a committed write.
func (r *walletRepository) setCached(w *domain.Wallet) {
	r.cacheLock.Lock()
	r.cached = cloneForCache(w)
	r.cacheLock.Unlock()
}

// dropCached forgets the kept wallet, and makes every read running now forget what
// it read (cacheDrops).
func (r *walletRepository) dropCached() {
	r.cacheLock.Lock()
	r.cached = nil
	r.cacheDrops++
	r.cacheLock.Unlock()
}

// loadWallet reads and reconstructs the stored wallet from its per-key Badger layout.
func (r *walletRepository) loadWallet(ctx context.Context) (*domain.Wallet, error) {
	if err := r.ensureMigrated(); err != nil {
		return nil, err
	}
	if tx, ok := ctx.Value("tx").(*badger.Txn); ok && tx != nil {
		return loadWalletFromTxn(tx)
	}
	var wallet *domain.Wallet
	err := r.store.Badger().View(func(tx *badger.Txn) error {
		var err error
		wallet, err = loadWalletFromTxn(tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return wallet, nil
}

func (r *walletRepository) publishEvent(event domain.WalletEvent) {
	r.lock.Lock()
	defer r.lock.Unlock()
	// an event published after the store closed has nobody to go to (a send on the closed
	// channel would panic)
	if r.closed {
		return
	}
	select {
	case <-r.done:
		return
	default:
	}

	r.log("publish event %s", event.EventType)
	select {
	case <-r.done:
		return
	case r.chEvents <- event:
	}

	// send over channel without blocking in case nobody is listening.
	select {
	case r.externalChEvents <- event:
	default:
	}
}

func (r *walletRepository) reset() {
	r.writeLock <- struct{}{}
	defer func() { <-r.writeLock }()

	r.migrateLock.Lock()
	defer r.migrateLock.Unlock()

	r.dropCached()
	r.store.Badger().DropAll()
	if r.stateFile != "" {
		_ = os.Remove(r.stateFile)
		_ = os.Remove(r.stateFile + ".tmp")
	}
	r.migrated.Store(false)
	r.dropCached()
}

func (r *walletRepository) close() {
	r.closeOnce.Do(func() {
		// Release a blocked publisher before taking its lock, then close channels
		// while no publisher can send. Late publications observe done/closed and leave.
		close(r.done)
		r.lock.Lock()
		r.closed = true
		close(r.chEvents)
		close(r.externalChEvents)
		r.lock.Unlock()
		if r.store != nil {
			_ = r.store.Close()
		}
	})
}
