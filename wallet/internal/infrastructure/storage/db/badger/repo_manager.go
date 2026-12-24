package dbbadger

import (
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	"github.com/dgraph-io/badger/v4"
	"github.com/dgraph-io/badger/v4/options"
	log "github.com/sirupsen/logrus"
	"github.com/timshannon/badgerhold/v4"
)

// repoManager holds all the badgerhold stores and domain repositories
// implementations in a single data structure.
type repoManager struct {
	utxoRepository   *utxoRepository
	walletRepository *walletRepository
	txRepository     *transactionRepository
	scriptRepository *scriptRepository

	walletEventHandlers *handlerMap
	utxoEventHandlers   *handlerMap
	txEventHandlers     *handlerMap
	scriptEventHandlers *handlerMap
}

// NewRepoManager is the factory for creating a new badger implementation
// of the ports.RepoManager interface.
// It takes care of creating the db files on disk (or in-memory if no baseDbDir
// is provided - to be used only for testing purposes), and opening and closing
// the connection to them.
func NewRepoManager(baseDbDir string, logger badger.Logger) (ports.RepoManager, error) {
	var walletdbDir, utxoDir, txDir, scriptDir string
	if len(baseDbDir) > 0 {
		walletdbDir = filepath.Join(baseDbDir, "wallet")
		utxoDir = filepath.Join(baseDbDir, "utxos")
		txDir = filepath.Join(baseDbDir, "txs")
		scriptDir = filepath.Join(baseDbDir, "scripts")
	}

	walletDb, err := createDb(walletdbDir, logger, walletDbMemory)
	if err != nil {
		return nil, fmt.Errorf("opening wallet db: %w", err)
	}

	utxoDb, err := createDb(utxoDir, logger, utxoDbMemory)
	if err != nil {
		_ = walletDb.Close()
		return nil, fmt.Errorf("opening utxo db: %w", err)
	}

	txDb, err := createDb(txDir, logger, smallDb)
	if err != nil {
		_ = walletDb.Close()
		_ = utxoDb.Close()
		return nil, fmt.Errorf("opening tx db: %w", err)
	}
	scriptDb, err := createDb(scriptDir, logger, smallDb)
	if err != nil {
		_ = walletDb.Close()
		_ = utxoDb.Close()
		_ = txDb.Close()
		return nil, fmt.Errorf("opening external scripts db: %w", err)
	}

	utxoRepo := newUtxoRepository(utxoDb)
	if err := utxoRepo.ensureAccountIndex(rebuildAccountIndex); err != nil {
		_ = walletDb.Close()
		_ = utxoDb.Close()
		_ = txDb.Close()
		_ = scriptDb.Close()
		return nil, fmt.Errorf("indexing the utxo db: %w", err)
	}
	if err := utxoRepo.ensureAccountBalances(); err != nil {
		_ = walletDb.Close()
		_ = utxoDb.Close()
		_ = txDb.Close()
		_ = scriptDb.Close()
		return nil, fmt.Errorf("computing utxo balances: %w", err)
	}
	stateFile := ""
	if len(baseDbDir) > 0 {
		stateFile = filepath.Join(baseDbDir, "wallet.state")
	}
	walletRepo := newWalletRepository(walletDb, stateFile)
	if err := walletRepo.ensureMigrated(); err != nil {
		_ = walletDb.Close()
		_ = utxoDb.Close()
		_ = txDb.Close()
		_ = scriptDb.Close()
		return nil, fmt.Errorf("migrating the wallet db: %w", err)
	}
	txRepo := newTransactionRepository(txDb)
	scriptRepo := newExternalScriptRepository(scriptDb)

	rm := &repoManager{
		utxoRepository:      utxoRepo,
		walletRepository:    walletRepo,
		txRepository:        txRepo,
		scriptRepository:    scriptRepo,
		walletEventHandlers: newHandlerMap(),
		utxoEventHandlers:   newHandlerMap(),
		txEventHandlers:     newHandlerMap(),
		scriptEventHandlers: newHandlerMap(),
	}

	go rm.listenToWalletEvents()
	go rm.listenToUtxoEvents()
	go rm.listenToTxEvents()
	go rm.listenToScriptEvents()

	return rm, nil
}

func (d *repoManager) UtxoRepository() domain.UtxoRepository {
	return d.utxoRepository
}

func (d *repoManager) WalletRepository() domain.WalletRepository {
	return d.walletRepository
}

func (d *repoManager) TransactionRepository() domain.TransactionRepository {
	return d.txRepository
}

func (d *repoManager) ExternalScriptRepository() domain.ExternalScriptRepository {
	return d.scriptRepository
}

func (rm *repoManager) RegisterHandlerForWalletEvent(
	eventType domain.WalletEventType, handler ports.WalletEventHandler,
) {
	rm.walletEventHandlers.set(int(eventType), handler)
}

func (rm *repoManager) RegisterHandlerForUtxoEvent(
	eventType domain.UtxoEventType, handler ports.UtxoEventHandler,
) {
	rm.utxoEventHandlers.set(int(eventType), handler)
}

func (rm *repoManager) RegisterHandlerForTxEvent(
	eventType domain.TransactionEventType, handler ports.TxEventHandler,
) {
	rm.txEventHandlers.set(int(eventType), handler)
}

func (rm *repoManager) RegisterHandlerForExternalScriptEvent(
	eventType domain.ExternalScriptEventType, handler ports.ScriptEventHandler,
) {
	rm.scriptEventHandlers.set(int(eventType), handler)
}

func (d *repoManager) Reset() {
	d.walletRepository.reset()
	d.utxoRepository.reset()
	d.txRepository.reset()
	d.scriptRepository.reset()
}

func (d *repoManager) Close() {
	d.walletRepository.close()
	d.utxoRepository.close()
	d.txRepository.close()
	d.scriptRepository.close()
}

func (rm *repoManager) listenToWalletEvents() {
	for event := range rm.walletRepository.chEvents {
		if handlers, ok := rm.walletEventHandlers.get(int(event.EventType)); ok {
			for i := range handlers {
				handler := handlers[i]
				go handler.(ports.WalletEventHandler)(event)
			}
		}
	}
}

func (rm *repoManager) listenToUtxoEvents() {
	for event := range rm.utxoRepository.chEvents {
		if handlers, ok := rm.utxoEventHandlers.get(int(event.EventType)); ok {
			for i := range handlers {
				handler := handlers[i]
				go handler.(ports.UtxoEventHandler)(event)
			}
		}
	}
}

func (rm *repoManager) listenToTxEvents() {
	for event := range rm.txRepository.chEvents {
		if handlers, ok := rm.txEventHandlers.get(int(event.EventType)); ok {
			for i := range handlers {
				handler := handlers[i]
				go handler.(ports.TxEventHandler)(event)
			}
		}
	}
}

func (rm *repoManager) listenToScriptEvents() {
	for event := range rm.scriptRepository.chEvents {
		if handlers, ok := rm.scriptEventHandlers.get(int(event.EventType)); ok {
			for i := range handlers {
				handler := handlers[i]
				go handler.(ports.ScriptEventHandler)(event)
			}
		}
	}
}

// How often the value log is collected, and the most files one collection
// rewrites. The wallet's whole state is one value, rewritten on every change
// (an address derived, an account scanned), so the value log grows by that
// value on each: one rewrite every half hour fell behind it until the store
// held 905 GB and the daemon spent its time paging. A collection now rewrites
// file after file while each one has half its bytes discarded, and stops at
// the first that does not.
const (
	gcEvery        = 5 * time.Minute
	gcMostRewrites = 200
)

func collectValueLog(db *badger.DB, every time.Duration, most int) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for range ticker.C {
		for i := 0; i < most; i++ {
			err := db.RunValueLogGC(0.5)
			if err == badger.ErrNoRewrite || err == badger.ErrRejected {
				break
			}
			if err != nil {
				log.Warnf("garbage collector: %s", err)
				break
			}
		}
	}
}

// dbMemory is what one badger database may hold in memory, set explicitly rather than left
// at badger's defaults (a 256 MB block cache each, every table index held whatever the
// store's size, five memtables): GOMEMLIMIT does not bound them. The memtable keeps its
// default size, which sets the largest transaction a database accepts.
type dbMemory struct {
	memtables  int   // memtables held at once, 64 MB each at most
	blockCache int64 // decompressed blocks of the tables
	indexCache int64 // the tables' indexes and bloom filters
	syncWrites bool  // fsync each committed write when on disk
}

var (
	// the coins: read by every account read
	utxoDbMemory = dbMemory{memtables: 3, blockCache: 128 << 20, indexCache: 64 << 20}
	// the wallet (per-key metadata, accounts, and derived addresses; synced on commit)
	walletDbMemory = dbMemory{memtables: 2, blockCache: 16 << 20, indexCache: 16 << 20, syncWrites: true}
	// transactions, watched scripts
	smallDb = dbMemory{memtables: 2, blockCache: 16 << 20, indexCache: 16 << 20}
)

func createDb(dbDir string, logger badger.Logger, mem dbMemory) (*badgerhold.Store, error) {
	isInMemory := len(dbDir) <= 0

	opts := badger.DefaultOptions(dbDir)
	opts.Logger = logger
	opts.NumMemtables = mem.memtables
	opts.BlockCacheSize = mem.blockCache
	opts.IndexCacheSize = mem.indexCache

	if isInMemory {
		opts.InMemory = true
	} else {
		opts.Compression = options.ZSTD
		opts.SyncWrites = mem.syncWrites
	}

	db, err := badgerhold.Open(badgerhold.Options{
		Encoder:          badgerhold.DefaultEncode,
		Decoder:          badgerhold.DefaultDecode,
		SequenceBandwith: 100,
		Options:          opts,
	})
	if err != nil {
		return nil, err
	}

	if !isInMemory {
		go collectValueLog(db.Badger(), gcEvery, gcMostRewrites)
	}

	return db, nil
}

// handlerMap is a util type to prevent race conditions when registering
// or retrieving handlers for events.
type handlerMap struct {
	handlersByEventType map[int][]interface{}
	lock                *sync.RWMutex
}

func newHandlerMap() *handlerMap {
	return &handlerMap{
		handlersByEventType: make(map[int][]interface{}),
		lock:                &sync.RWMutex{},
	}
}

func (m *handlerMap) set(key int, val interface{}) {
	m.lock.Lock()
	defer m.lock.Unlock()
	m.handlersByEventType[key] = append(m.handlersByEventType[key], val)
}

func (m *handlerMap) get(key int) ([]interface{}, bool) {
	m.lock.RLock()
	defer m.lock.RUnlock()
	val, ok := m.handlersByEventType[key]
	return val, ok
}
