package elements_scanner

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/blockchain-scanner/scanner"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	log "github.com/sirupsen/logrus"
	"github.com/vulpemventures/go-elements/confidential"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"
	"github.com/vulpemventures/neutrino-elements/pkg/blockservice"
	"github.com/vulpemventures/neutrino-elements/pkg/repository"
)

// unspentWatchItem is a scanner.WatchItem that matches an output by its exact
// output script. It replaces scanner.NewUnspentWatchItemFromAddress, whose
// internal address.ToOutputScript hardcodes the Liquid network HRPs and so
// silently returns a nil item for Sequentia addresses (causing a nil-pointer
// panic in the scanner). We build the item directly from the wallet-derived
// output script, which is HRP-agnostic.
type unspentWatchItem struct {
	outputScript []byte
}

func (u *unspentWatchItem) Bytes() []byte { return u.outputScript }

func (u *unspentWatchItem) Match(tx *transaction.Transaction) bool {
	for _, out := range tx.Outputs {
		if bytes.Equal(u.outputScript, out.Script) {
			return true
		}
	}
	return false
}

func (u *unspentWatchItem) EventType() scanner.EventType {
	return scanner.UnspentUtxo
}

type reorgEvent struct {
	forkHeight     uint32
	rollbackHeight uint32
	orphanedHeight uint32
	orphanedHash   string
}

type reportWatermark struct {
	height   uint32
	prevHash string
}

type scannerService struct {
	recoveryBarrier     chan chan bool
	recoveryAck         chan bool
	transactionAck      chan error
	accountName         string
	svc                 scanner.Service
	blindingKeys        map[string][]byte
	startingBlockHeight uint32
	// resumeFrom is where every watch starts after a restart: the account's saved height
	// less the margin (or its birth when it has none), or forkHeight+1 after an offline reorg.
	resumeFrom          uint32
	resumeLastHash      *chainhash.Hash
	hasStartupReorg     bool
	deferredReorgCheck  bool
	belowBirthdayRescan bool
	reorgChecked        bool
	startupReorg     *reorgEvent
	reorgHandler     func() func(context.Context, string, uint64) error
	reconcileHandler func() func(context.Context, string, uint64) error
	chTxs            chan *domain.Transaction
	chUtxos          chan []*domain.Utxo
	lock             *sync.RWMutex
	// done ends the report loop; reports waits for it to have ended, so the channels it
	// sends on are closed only once nothing can send on them.
	done     chan struct{}
	reports  *sync.WaitGroup
	stopOnce sync.Once

	// ackMu guards the unacknowledged report heights and pending reorg state for
	// this account so checkpoints never advance past an unpersisted coin report
	// or overwrite an orphaned checkpoint before rollback commits.
	ackMu                sync.Mutex
	queuedReports        []reportWatermark
	hasActiveReport      bool
	activeReport         reportWatermark
	pendingUtxos         []reportWatermark
	hasFailedHeight      bool
	failedReport         reportWatermark
	pendingReorg         bool
	pendingReorgOrphaned checkpoint
	reorgGen             uint64

	log  func(format string, a ...interface{})
	warn func(err error, format string, a ...interface{})
}

func newScannerSvc(
	accountName string,
	startingBlockHeight uint32,
	plan resumePlan,
	reorgHandler func() func(context.Context, string, uint64) error,
	reconcileHandler func() func(context.Context, string, uint64) error,
	hasReconcile bool,
	filtersDb repository.FilterRepository,
	headersDb repository.BlockHeaderRepository,
	blockSvc blockservice.BlockService, genesisHash *chainhash.Hash,
) *scannerService {
	logFn := func(format string, a ...interface{}) {
		format = fmt.Sprintf("scanner: %s", format)
		log.Debugf(format, a...)
	}
	warnFn := func(err error, format string, a ...interface{}) {
		format = fmt.Sprintf("scanner: %s", format)
		log.WithError(err).Warnf(format, a...)
	}
	scannerSvc := &scannerService{
		recoveryBarrier:     make(chan chan bool),
		recoveryAck:         make(chan bool),
		transactionAck:      make(chan error),
		accountName:         accountName,
		svc:                 scanner.New(filtersDb, headersDb, blockSvc, genesisHash),
		blindingKeys:        make(map[string][]byte),
		startingBlockHeight: startingBlockHeight,
		resumeFrom:          plan.resumeHeight,
		resumeLastHash:      plan.lastBlockHash,
		hasStartupReorg:     plan.hasStartupReorg,
		deferredReorgCheck:  plan.deferred,
		belowBirthdayRescan: plan.belowBirthday || (plan.hasStartupReorg && (startingBlockHeight == 0 || plan.resumeHeight < startingBlockHeight)),
		reorgChecked:        plan.reorgChecked,
		reorgHandler:        reorgHandler,
		reconcileHandler:    reconcileHandler,
		chTxs:               make(chan *domain.Transaction, 10),
		chUtxos:             make(chan []*domain.Utxo, 10),
		lock:                &sync.RWMutex{},
		done:                make(chan struct{}),
		reports:             &sync.WaitGroup{},
		log:                 logFn,
		warn:                warnFn,
	}
	if plan.hasStartupReorg {
		scannerSvc.startupReorg = &reorgEvent{
			forkHeight:     plan.forkHeight,
			rollbackHeight: plan.resumeHeight,
			orphanedHeight: plan.orphanedHeight,
			orphanedHash:   plan.orphanedHash,
		}
		scannerSvc.pendingReorg = true
		scannerSvc.reorgGen = 1
		scannerSvc.pendingReorgOrphaned = checkpoint{
			Height:        plan.orphanedHeight,
			Hash:          plan.orphanedHash,
			Anchors:       plan.orphanedAnchors,
			BelowBirthday: plan.orphanedBelowBirthday,
		}
	} else if hasReconcile {
		// Hold checkpoint persistence and recovery watermarks until startup orphan
		// reconciliation completes so a stop before reconciliation never advances
		// checkpoints.json past unreconciled persisted coins.
		scannerSvc.pendingReorg = true
		scannerSvc.reorgGen = 1
	}
	if n, ok := scannerSvc.svc.(interface{ SetName(string) }); ok {
		n.SetName(accountName)
	}
	if b, ok := scannerSvc.svc.(interface{ SetBirthday(uint32) }); ok && startingBlockHeight > 0 {
		b.SetBirthday(startingBlockHeight)
	}
	if sa, ok := scannerSvc.svc.(interface{ SeedAnchors([]scanner.BlockAnchor) }); ok && len(plan.seedAnchors) > 0 {
		sa.SeedAnchors(plan.seedAnchors)
	}
	if h, ok := scannerSvc.svc.(interface {
		SetReportHook(func(uint32, *chainhash.Hash))
	}); ok {
		h.SetReportHook(scannerSvc.recordQueuedReport)
	}
	if rh, ok := scannerSvc.svc.(interface {
		SetReorgHook(func(uint32, *chainhash.Hash, uint32))
	}); ok {
		rh.SetReorgHook(scannerSvc.recordPendingReorg)
	}
	chReports, _ := scannerSvc.svc.Start()
	scannerSvc.reports.Add(1)
	go func() {
		defer scannerSvc.reports.Done()
		scannerSvc.listenToReports(chReports)
	}()
	return scannerSvc
}

func newStoppedScannerSvc(accountName string) *scannerService {
	done := make(chan struct{})
	close(done)
	chTxs := make(chan *domain.Transaction)
	close(chTxs)
	chUtxos := make(chan []*domain.Utxo)
	close(chUtxos)
	sc := &scannerService{
		recoveryBarrier: make(chan chan bool),
		recoveryAck:     make(chan bool),
		transactionAck:  make(chan error),
		accountName:     accountName,
		blindingKeys:    make(map[string][]byte),
		chTxs:           chTxs,
		chUtxos:         chUtxos,
		lock:            &sync.RWMutex{},
		done:            done,
		reports:         &sync.WaitGroup{},
		log:             func(string, ...interface{}) {},
		warn:            func(error, string, ...interface{}) {},
	}
	sc.stopOnce.Do(func() {})
	return sc
}

func (s *scannerService) stop() {
	s.stopOnce.Do(func() {
		if s.done != nil {
			close(s.done)
		}
		if s.svc != nil {
			s.svc.Stop()
		}
		if s.reports != nil {
			s.reports.Wait()
		}
		if s.chTxs != nil {
			close(s.chTxs)
		}
		if s.chUtxos != nil {
			close(s.chUtxos)
		}
	})
}

func (s *scannerService) isStopped() bool {
	if s.done == nil {
		return false
	}
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *scannerService) recordQueuedReport(blockHeight uint32, prevHash *chainhash.Hash) {
	var hashStr string
	if blockHeight > 0 && prevHash != nil {
		hashStr = prevHash.String()
	}
	s.ackMu.Lock()
	s.queuedReports = append(s.queuedReports, reportWatermark{height: blockHeight, prevHash: hashStr})
	s.ackMu.Unlock()
}

func (s *scannerService) recordPendingReorg(orphanedHeight uint32, orphanedHash *chainhash.Hash, rollbackHeight uint32) {
	var anchors []checkpointAnchor
	if orphanedHeight > 0 {
		anchors = s.anchorsBelow(orphanedHeight)
	}
	belowBirth := s.isBelowBirthday(orphanedHeight)
	s.ackMu.Lock()
	s.pendingReorg = true
	s.reorgGen++
	if orphanedHeight > 0 && orphanedHash != nil {
		s.pendingReorgOrphaned = checkpoint{
			Height:        orphanedHeight,
			Hash:          orphanedHash.String(),
			Anchors:       anchors,
			BelowBirthday: belowBirth,
		}
	}
	// Update resumeFrom, resumeLastHash, and belowBirthdayRescan synchronously
	// BEFORE the scanner rewinds the queue so concurrent WatchNewAddresses /
	// watchAddresses / watchUtxos calls immediately see the rolled-back floor
	// and never re-inject a stale orphaned resumeLastHash.
	s.noteLiveReorgRollback(rollbackHeight)
	s.ackMu.Unlock()
}

func (s *scannerService) clearPendingReorg(forkHeight uint32) {
	s.ackMu.Lock()
	s.pendingReorg = false
	s.pendingReorgOrphaned = checkpoint{}
	s.reorgGen++
	if s.hasFailedHeight && s.failedReport.height > forkHeight {
		s.hasFailedHeight = false
		s.failedReport = reportWatermark{}
	}
	s.ackMu.Unlock()
}

func (s *scannerService) isPendingReorg() bool {
	s.ackMu.Lock()
	p := s.pendingReorg
	s.ackMu.Unlock()
	return p
}

func (s *scannerService) reorgGeneration() uint64 {
	s.ackMu.Lock()
	g := s.reorgGen
	s.ackMu.Unlock()
	return g
}

func (s *scannerService) hasPendingUtxos() bool {
	s.ackMu.Lock()
	n := len(s.pendingUtxos)
	s.ackMu.Unlock()
	return n > 0
}

func (s *scannerService) beginReport(blockHeight uint32) reportWatermark {
	s.ackMu.Lock()
	wm := reportWatermark{height: blockHeight}
	if len(s.queuedReports) > 0 {
		q := s.queuedReports[0]
		copy(s.queuedReports, s.queuedReports[1:])
		s.queuedReports = s.queuedReports[:len(s.queuedReports)-1]
		if q.height == blockHeight && q.prevHash != "" {
			wm.prevHash = q.prevHash
		}
	}
	s.hasActiveReport = true
	s.activeReport = wm
	s.ackMu.Unlock()
	return wm
}

func (s *scannerService) finishReport() {
	s.ackMu.Lock()
	s.hasActiveReport = false
	s.activeReport = reportWatermark{}
	s.ackMu.Unlock()
}

func (s *scannerService) acknowledgeUtxos(err error) {
	s.ackMu.Lock()
	defer s.ackMu.Unlock()
	if len(s.pendingUtxos) == 0 {
		return
	}
	wm := s.pendingUtxos[0]
	copy(s.pendingUtxos, s.pendingUtxos[1:])
	s.pendingUtxos = s.pendingUtxos[:len(s.pendingUtxos)-1]
	if err != nil {
		if !s.hasFailedHeight || wm.height < s.failedReport.height {
			s.failedReport = wm
			s.hasFailedHeight = true
		} else if wm.height == s.failedReport.height && s.failedReport.prevHash == "" && wm.prevHash != "" {
			s.failedReport.prevHash = wm.prevHash
		}
	}
}

func (s *scannerService) lowestUnackedWatermark() (reportWatermark, bool) {
	s.ackMu.Lock()
	defer s.ackMu.Unlock()

	var low reportWatermark
	var ok bool
	consider := func(wm reportWatermark) {
		if !ok || wm.height < low.height {
			low, ok = wm, true
		} else if wm.height == low.height && low.prevHash == "" && wm.prevHash != "" {
			low.prevHash = wm.prevHash
		}
	}
	if s.hasFailedHeight {
		consider(s.failedReport)
	}
	if s.hasActiveReport {
		consider(s.activeReport)
	}
	for _, wm := range s.queuedReports {
		consider(wm)
	}
	for _, wm := range s.pendingUtxos {
		consider(wm)
	}
	return low, ok
}

func (s *scannerService) hashStringForHeight(height uint32) string {
	if height == 0 || s.svc == nil {
		return ""
	}
	if hh, hasHash := s.svc.(interface {
		HashAtHeight(uint32) (*chainhash.Hash, bool)
	}); hasHash {
		if h, found := hh.HashAtHeight(height - 1); found && h != nil {
			return h.String()
		}
	}
	return ""
}

func (s *scannerService) anchorsBelow(height uint32) []checkpointAnchor {
	if height == 0 || s.svc == nil {
		return nil
	}
	ah, ok := s.svc.(interface {
		AnchorsBelow(uint32) []scanner.BlockAnchor
	})
	if !ok {
		return nil
	}
	raw := ah.AnchorsBelow(height)
	if len(raw) == 0 {
		return nil
	}
	out := make([]checkpointAnchor, len(raw))
	for i, a := range raw {
		out[i] = checkpointAnchor{Height: a.Height, Hash: a.Hash.String()}
	}
	return out
}

func (s *scannerService) noteLiveReorgRollback(rollbackHeight uint32) {
	if s.lock == nil {
		return
	}
	s.lock.Lock()
	if s.startingBlockHeight > 0 && rollbackHeight < s.startingBlockHeight {
		s.belowBirthdayRescan = true
		if s.resumeFrom == 0 || rollbackHeight <= s.resumeFrom {
			s.resumeFrom = rollbackHeight
			s.resumeLastHash = nil
		}
	} else {
		if s.startingBlockHeight == 0 {
			s.belowBirthdayRescan = true
		}
		if rollbackHeight <= s.resumeFrom {
			s.resumeFrom = rollbackHeight
			s.resumeLastHash = nil
		}
	}
	s.lock.Unlock()
}

// isBelowBirthday is a pure read: it reports whether a checkpoint at height is
// still part of an active below-birthday rescan without mutating state.
func (s *scannerService) isBelowBirthday(height uint32) bool {
	if s.lock == nil {
		return false
	}
	s.lock.RLock()
	defer s.lock.RUnlock()
	if !s.belowBirthdayRescan {
		return false
	}
	if s.startingBlockHeight > 0 && height >= s.startingBlockHeight {
		return false
	}
	return true
}

// checkpointBelowBirthday checks and clears belowBirthdayRescan only when called
// on the non-pending-reorg checkpoint path once the scanner's real progress has
// reached the account's birthday.
func (s *scannerService) checkpointBelowBirthday(height uint32) bool {
	if s.lock == nil {
		return false
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	if !s.belowBirthdayRescan {
		return false
	}
	if s.startingBlockHeight > 0 && height >= s.startingBlockHeight {
		s.belowBirthdayRescan = false
		return false
	}
	return true
}

func (s *scannerService) pendingReorgCheckpointLocked() (checkpoint, bool) {
	orph := s.pendingReorgOrphaned
	// Never advance a saved checkpoint past an earlier failed write; on restart,
	// startup orphan reconciliation still retracts any persisted orphaned blocks
	// above the failed height.
	if s.hasFailedHeight && (orph.Height == 0 || s.failedReport.height < orph.Height) {
		wm := s.failedReport
		hashStr := wm.prevHash
		if hashStr == "" {
			hashStr = s.hashStringForHeight(wm.height)
		}
		return checkpoint{
			Height:        wm.height,
			Hash:          hashStr,
			Anchors:       s.anchorsBelow(wm.height),
			BelowBirthday: s.isBelowBirthday(wm.height),
		}, true
	}
	if orph.Height > 0 && orph.Hash != "" {
		return orph, true
	}
	return checkpoint{}, false
}

// checkpoint returns the highest block height and observed block hash safe to
// persist as this account's checkpoint: the scanner's LowestUnscanned capped by
// the lowest unacknowledged or failed coin report height. While a reorg
// rollback is pending, it keeps the orphaned checkpoint (clamped by any earlier
// failed write) so a restart repeats the rollback.
func (s *scannerService) checkpoint() (checkpoint, bool) {
	s.ackMu.Lock()
	if s.pendingReorg {
		cp, ok := s.pendingReorgCheckpointLocked()
		s.ackMu.Unlock()
		return cp, ok
	}
	genBefore := s.reorgGen
	s.ackMu.Unlock()

	if s.svc == nil {
		return checkpoint{}, false
	}
	var low uint32
	var hash *chainhash.Hash
	var ok bool
	if cp, hasCP := s.svc.(interface {
		Checkpoint() (uint32, *chainhash.Hash, bool)
	}); hasCP {
		low, hash, ok = cp.Checkpoint()
	} else if p, hasLow := s.svc.(interface{ LowestUnscanned() (uint32, bool) }); hasLow {
		low, ok = p.LowestUnscanned()
	}
	if !ok {
		return checkpoint{}, false
	}

	s.ackMu.Lock()
	if s.pendingReorg || s.reorgGen != genBefore {
		cp, ok := s.pendingReorgCheckpointLocked()
		s.ackMu.Unlock()
		return cp, ok
	}
	s.ackMu.Unlock()

	var unackedPrevHash string
	if unacked, hasUnacked := s.lowestUnackedWatermark(); hasUnacked && unacked.height < low {
		low = unacked.height
		hash = nil
		unackedPrevHash = unacked.prevHash
		if low > 0 && unackedPrevHash == "" {
			if hh, hasHash := s.svc.(interface {
				HashAtHeight(uint32) (*chainhash.Hash, bool)
			}); hasHash {
				if h, found := hh.HashAtHeight(low - 1); found {
					hash = h
				}
			}
		}
	}
	var hashStr string
	if low > 0 {
		if unackedPrevHash != "" {
			hashStr = unackedPrevHash
		} else if hash != nil {
			hashStr = hash.String()
		} else if s.lock != nil {
			s.lock.RLock()
			if s.resumeFrom == low && s.resumeLastHash != nil {
				hashStr = s.resumeLastHash.String()
			}
			s.lock.RUnlock()
		}
	}
	anchors := s.anchorsBelow(low)
	s.ackMu.Lock()
	if s.pendingReorg || s.reorgGen != genBefore {
		cp, ok := s.pendingReorgCheckpointLocked()
		s.ackMu.Unlock()
		return cp, ok
	}
	belowBirth := s.checkpointBelowBirthday(low)
	s.ackMu.Unlock()

	return checkpoint{
		Height:        low,
		Hash:          hashStr,
		Anchors:       anchors,
		BelowBirthday: belowBirth,
	}, true
}

// checkpointHeight returns the highest block height safe to persist as this
// account's checkpoint.
func (s *scannerService) checkpointHeight() (uint32, bool) {
	cp, ok := s.checkpoint()
	return cp.Height, ok
}

// deliverUtxos hands the account's listener what a report found, waiting for it
// to take it. A report must never be dropped: a dropped one is a coin the wallet
// never learns it received, or a coin it keeps offering after it was spent. It
// gives up only when the scanner stops.
func (s *scannerService) deliverUtxos(utxos []*domain.Utxo, blockHeight uint32) bool {
	return s.deliverUtxosWithWatermark(utxos, reportWatermark{height: blockHeight})
}

func (s *scannerService) deliverUtxosWithWatermark(utxos []*domain.Utxo, wm reportWatermark) bool {
	select {
	case <-s.done:
		return false
	default:
	}
	if len(utxos) > 0 {
		s.ackMu.Lock()
		s.pendingUtxos = append(s.pendingUtxos, wm)
		s.ackMu.Unlock()
	}
	select {
	case s.chUtxos <- utxos:
		return true
	case <-s.done:
		return false
	}
}

// A report cannot advance to spend publication until its transaction is durable.
// Failed writes retry with backoff; shutdown interrupts both waits.
func (s *scannerService) deliverTx(tx *domain.Transaction) bool {
	for {
		select {
		case <-s.done:
			return false
		default:
		}
		select {
		case s.chTxs <- tx:
		case <-s.done:
			return false
		}
		select {
		case err := <-s.transactionAck:
			if err == nil {
				return true
			}
		case <-s.done:
			return false
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-timer.C:
		case <-s.done:
			timer.Stop()
			return false
		}
	}
}

// startFor is where a watch starts: the height the account had been scanned to when the wallet
// started (less the margin), for every watch it sets. An address or coin the account held then was
// watched up to there by the last run; one it gains later has no history before the start. A
// watch set after the opening ones started from the account's birth before, and an account whose
// addresses were watched after the wallet was unlocked scanned 100,000 blocks again on every
// restart.
// adoptBirthday sets the account's birthday, and where its watches resume, on a scanner made
// without one; true when it did.
func (s *scannerService) adoptBirthday(birth, resume uint32) bool {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.startingBlockHeight != 0 {
		return false
	}
	s.startingBlockHeight = birth
	if b, ok := s.svc.(interface{ SetBirthday(uint32) }); ok && birth > 0 {
		b.SetBirthday(birth)
	}
	if s.hasStartupReorg || s.deferredReorgCheck || s.belowBirthdayRescan {
		return true
	}
	if s.reorgChecked {
		if birth > s.resumeFrom {
			s.resumeFrom = birth
			s.resumeLastHash = nil
		}
		return true
	}
	s.resumeFrom = resume
	return true
}

func (s *scannerService) startForLocked() uint32 {
	if s.hasStartupReorg || s.deferredReorgCheck || s.belowBirthdayRescan {
		return s.resumeFrom
	}
	if s.resumeFrom > s.startingBlockHeight {
		return s.resumeFrom
	}
	return s.startingBlockHeight
}

func (s *scannerService) startFor() uint32 {
	if s.lock != nil {
		s.lock.RLock()
		defer s.lock.RUnlock()
	}
	return s.startForLocked()
}

func (s *scannerService) initialLastBlockHash(start uint32) *chainhash.Hash {
	s.lock.RLock()
	defer s.lock.RUnlock()
	if start > 0 && start == s.resumeFrom && s.resumeLastHash != nil {
		return s.resumeLastHash
	}
	return nil
}

// watchAddresses watches addresses the account held when the wallet opened, from where the last
// run had scanned it to (startFor), computed atomically under s.lock so a concurrent live reorg
// cannot cause a stale pre-reorg start height or orphaned resumeLastHash to be enqueued.
func (s *scannerService) watchAddresses(addressesInfo []domain.AddressInfo) {
	s.lock.Lock()
	defer s.lock.Unlock()
	s.watchAddressesFromLocked(addressesInfo, s.startForLocked())
}

// watchNewAddresses computes the opening/tip/lowest-unscanned start height under
// s.lock and watches the newly derived addresses atomically with respect to live
// reorg rollback updates.
func (s *scannerService) watchNewAddresses(addressesInfo []domain.AddressInfo, tip uint32, hasTip bool) {
	s.lock.Lock()
	defer s.lock.Unlock()
	opening := s.startForLocked()
	start := opening
	if hasTip && tip > checkpointMargin && tip-checkpointMargin > start {
		start = tip - checkpointMargin
	}
	if s.svc != nil {
		if p, ok := s.svc.(interface{ LowestUnscanned() (uint32, bool) }); ok {
			if scanned, ok := p.LowestUnscanned(); ok && scanned < start {
				start = scanned
			}
		}
	}
	if start < opening {
		start = opening
	}
	s.watchAddressesFromLocked(addressesInfo, start)
}

// watchAddressesFrom watches each address not watched yet from block `start`.
func (s *scannerService) watchAddressesFrom(addressesInfo []domain.AddressInfo, start uint32) {
	s.lock.Lock()
	defer s.lock.Unlock()
	s.watchAddressesFromLocked(addressesInfo, start)
}

func (s *scannerService) watchAddressesFromLocked(addressesInfo []domain.AddressInfo, start uint32) {
	if s.svc == nil || s.isStopped() {
		return
	}

	for _, info := range addressesInfo {
		// Prevent duplicates
		if _, ok := s.blindingKeys[info.Script]; ok {
			continue
		}

		s.blindingKeys[info.Script] = info.BlindingKey
		script, err := hex.DecodeString(info.Script)
		if err != nil || len(script) == 0 {
			s.warn(err, "skip watching address with invalid script %q", info.Script)
			continue
		}
		opts := []scanner.ScanRequestOption{
			scanner.WithWatchItem(&unspentWatchItem{outputScript: script}),
			scanner.WithStartBlock(start),
			scanner.WithPersistentWatch(),
		}
		if start > 0 && start == s.resumeFrom && s.resumeLastHash != nil {
			opts = append(opts, scanner.WithLastBlockHash(s.resumeLastHash))
		}
		s.svc.Watch(opts...)
		s.log(
			"start watching address %s for account %s",
			info.DerivationPath, s.accountName,
		)
	}
}

func (s *scannerService) watchUtxos(utxos []domain.UtxoInfo) {
	// the coins known as the wallet opens: spent before the resumed height, the last run saw it
	s.lock.Lock()
	defer s.lock.Unlock()
	s.watchUtxosFromLocked(utxos, s.startForLocked(), false)
}

func (s *scannerService) watchUtxosFrom(utxos []domain.UtxoInfo, start uint32, persistent bool) {
	s.lock.Lock()
	defer s.lock.Unlock()
	s.watchUtxosFromLocked(utxos, start, persistent)
}

func (s *scannerService) watchUtxosFromLocked(utxos []domain.UtxoInfo, start uint32, persistent bool) {
	if s.svc == nil || s.isStopped() {
		return
	}

	for _, u := range utxos {
		hash, err := elementsutil.TxIDToBytes(u.TxID)
		if err != nil || len(u.Script) == 0 {
			continue
		}
		item, err := scanner.NewSpentWatchItemFromInput(
			&transaction.TxInput{Hash: hash, Index: u.VOut}, u.Script,
		)
		if err != nil || item == nil {
			continue
		}
		opts := []scanner.ScanRequestOption{
			scanner.WithWatchItem(item),
			scanner.WithStartBlock(start),
		}
		if persistent {
			opts = append(opts, scanner.WithPersistentWatch())
		}
		if start > 0 && start == s.resumeFrom && s.resumeLastHash != nil {
			opts = append(opts, scanner.WithLastBlockHash(s.resumeLastHash))
		}
		s.svc.Watch(opts...)

		s.log("start watching utxo %s for account %s from block %d", u, s.accountName, start)
	}
}

func (s *scannerService) runRetryableReorgCallback(
	label string, fn func(context.Context) error,
) bool {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-s.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	defer cancel()

	backoff := 500 * time.Millisecond
	for {
		select {
		case <-s.done:
			return false
		default:
		}
		err := fn(ctx)
		if err == nil {
			return true
		}
		s.warn(err, "%s failed for account %s (retrying in %s)", label, s.accountName, backoff)
		timer := time.NewTimer(backoff)
		select {
		case <-timer.C:
		case <-s.done:
			timer.Stop()
			return false
		}
		if backoff < 15*time.Second {
			backoff *= 2
			if backoff > 15*time.Second {
				backoff = 15 * time.Second
			}
		}
	}
}

func (s *scannerService) handleReorgEvent(forkHeight uint32) bool {
	var handler func(context.Context, string, uint64) error
	if s.reorgHandler != nil {
		handler = s.reorgHandler()
	}
	if handler != nil {
		// Drain every buffered UTXO batch from before the reorg before retracting
		// stored state so an in-flight orphaned batch cannot land after rollback.
		if s.hasPendingUtxos() {
			if !s.deliverUtxosWithWatermark(nil, reportWatermark{}) {
				return false
			}
			select {
			case <-s.recoveryAck:
			case <-s.done:
				return false
			}
		}

		label := fmt.Sprintf("reorg rollback at fork height %d", forkHeight)
		if !s.runRetryableReorgCallback(label, func(ctx context.Context) error {
			return handler(ctx, s.accountName, uint64(forkHeight))
		}) {
			return false
		}
	}
	s.clearPendingReorg(forkHeight)
	return true
}

func (s *scannerService) clearPendingReconcile() {
	s.ackMu.Lock()
	s.pendingReorg = false
	s.pendingReorgOrphaned = checkpoint{}
	s.reorgGen++
	s.ackMu.Unlock()
}

func (s *scannerService) handleStartupReconcile(fromHeight uint32) bool {
	var handler func(context.Context, string, uint64) error
	if s.reconcileHandler != nil {
		handler = s.reconcileHandler()
	}
	if handler == nil {
		s.clearPendingReconcile()
		return true
	}
	label := fmt.Sprintf("startup orphan reconciliation from height %d", fromHeight)
	if !s.runRetryableReorgCallback(label, func(ctx context.Context) error {
		return handler(ctx, s.accountName, uint64(fromHeight))
	}) {
		return false
	}
	s.clearPendingReconcile()
	return true
}

func (s *scannerService) listenToReports(chReports <-chan scanner.Report) {
	s.log("start listening to incoming reports from node")
	if s.startupReorg != nil {
		ev := s.startupReorg
		if !s.handleReorgEvent(ev.forkHeight) {
			return
		}
	} else if s.reconcileHandler != nil {
		if !s.handleStartupReconcile(s.startFor()) {
			return
		}
	}
	for {
		select {
		case <-s.done:
			return
		default:
		}
		var r scanner.Report
		var ok bool
		select {
		case result := <-s.recoveryBarrier:
			// The empty batch is an application persistence barrier, never a coin event.
			if !s.deliverUtxosWithWatermark(nil, reportWatermark{}) {
				result <- false
				return
			}
			select {
			case persisted := <-s.recoveryAck:
				result <- persisted
			case <-s.done:
				result <- false
				return
			}
			continue
		case r, ok = <-chReports:
			if !ok {
				return
			}
		case <-s.done:
			return
		}
		if r.IsReorg {
			s.beginReport(r.RollbackHeight)
			s.noteLiveReorgRollback(r.RollbackHeight)
			ok := s.handleReorgEvent(r.ReorgForkHeight)
			if r.ReorgDone != nil {
				close(r.ReorgDone)
			}
			if !ok {
				return
			}
			s.finishReport()
			continue
		}
		reportHeight := r.BlockHeight
		reportWM := s.beginReport(reportHeight)
		time.Sleep(time.Millisecond)

		if r.Transaction == nil {
			s.finishReport()
			continue
		}

		tx := r.Transaction
		txid, txHex := networkTx(tx)

		s.log("received report for tx %s", txid)

		var blockHash string
		var blockHeight uint64
		if r.BlockHash != nil {
			blockHash = r.BlockHash.String()
			blockHeight = uint64(r.BlockHeight)
		}
		if !s.deliverTx(&domain.Transaction{
			TxID:  txid,
			TxHex: txHex,
			Accounts: map[string]struct{}{
				s.accountName: {},
			},
			BlockHash:   blockHash,
			BlockHeight: blockHeight,
		}) {
			return
		}

		spentUtxos := make([]*domain.Utxo, 0, len(tx.Inputs))
		for _, in := range tx.Inputs {
			spentUtxos = append(spentUtxos, &domain.Utxo{
				UtxoKey: domain.UtxoKey{
					TxID: elementsutil.TxIDFromBytes(in.Hash),
					VOut: in.Index,
				},
				SpentStatus: domain.UtxoStatus{
					Txid:        txid,
					BlockHeight: blockHeight,
					BlockHash:   blockHash,
				},
			})
		}
		if len(spentUtxos) > 0 && !s.deliverUtxosWithWatermark(spentUtxos, reportWM) {
			return
		}

		newUtxos := make([]*domain.Utxo, 0)
		for i, out := range tx.Outputs {
			if len(out.Script) == 0 {
				continue
			}

			script := hex.EncodeToString(out.Script)
			blindingKey, ok := s.getBlindingKey(script)
			if !ok {
				continue
			}

			revealed, err := confidential.UnblindOutputWithKey(out, blindingKey)
			if err != nil {
				s.warn(err, "failed to unblind utxo with given blinding key")
				continue
			}

			var assetCommitment, valueCommitment []byte
			if out.IsConfidential() {
				valueCommitment, assetCommitment = out.Value, out.Asset
			}

			newUtxos = append(newUtxos, &domain.Utxo{
				UtxoKey: domain.UtxoKey{
					TxID: txid,
					VOut: uint32(i),
				},
				Value:           revealed.Value,
				Asset:           assetFromBytes(revealed.Asset),
				ValueCommitment: valueCommitment,
				AssetCommitment: assetCommitment,
				ValueBlinder:    revealed.ValueBlindingFactor,
				AssetBlinder:    revealed.AssetBlindingFactor,
				Script:          out.Script,
				Nonce:           out.Nonce,
				RangeProof:      out.RangeProof,
				SurjectionProof: out.SurjectionProof,
				AccountName:     s.accountName,
				ConfirmedStatus: domain.UtxoStatus{
					BlockHeight: blockHeight,
					BlockHash:   blockHash,
				},
			})
		}

		if len(newUtxos) > 0 && !s.deliverUtxosWithWatermark(newUtxos, reportWM) {
			return
		}
		s.finishReport()
	}
}

func (s *scannerService) getBlindingKey(script string) ([]byte, bool) {
	s.lock.RLock()
	defer s.lock.RUnlock()

	key, ok := s.blindingKeys[script]
	return key, ok
}

func assetFromBytes(buf []byte) string {
	return hex.EncodeToString(elementsutil.ReverseBytes(buf))
}
