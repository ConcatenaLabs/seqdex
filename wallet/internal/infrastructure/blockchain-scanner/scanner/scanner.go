package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/vulpemventures/go-elements/descriptor"

	"github.com/btcsuite/btcd/btcutil/gcs/builder"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/sirupsen/logrus"
	"github.com/vulpemventures/go-elements/block"
	"github.com/vulpemventures/go-elements/transaction"
	"github.com/vulpemventures/neutrino-elements/pkg/blockservice"
	"github.com/vulpemventures/neutrino-elements/pkg/repository"

	log "github.com/sirupsen/logrus"
)

const (
	UnspentUtxo EventType = iota
	SpentUtxo

	numOsScripts = 100
)

type EventType int

type Report struct {
	// Transaction is the transaction that includes the item that was found.
	Transaction *transaction.Transaction

	// BlockHash is the block hash of the block that includes the transaction.
	BlockHash   *chainhash.Hash
	BlockHeight uint32

	// the request resolved by the report
	Request *ScanRequest

	// IsReorg signals that the chain reorganised and blocks strictly above
	// ReorgForkHeight were orphaned. Consumers must retract any state persisted
	// from heights > ReorgForkHeight before processing subsequent reports from
	// RollbackHeight onward. When ReorgDone is non-nil, the scanner waits for
	// the consumer to close it before resuming forward scanning.
	IsReorg         bool
	ReorgForkHeight uint32
	RollbackHeight  uint32
	OrphanedHeight  uint32
	OrphanedHash    *chainhash.Hash
	ReorgDone       chan struct{}
}

type Service interface {
	// Start runs a go-routine in order to handle incoming requests via Watch
	Start() (<-chan Report, error)
	// Stop the scanner
	Stop()
	// Watch add a new request to the queue
	Watch(...ScanRequestOption)
	// WatchDescriptorWallet imports wallet descriptor, generates scripts and which
	//for specific events for those scripts
	WatchDescriptorWallet(
		requestID uuid.UUID,
		descriptor string,
		eventType []EventType,
		blockStart int,
	) error
}

type scannerService struct {
	// name says whose scanner this is in its log lines (SetName); progressAt is when it last
	// said how far a pass had got
	name          string
	progressAt    time.Time
	mu            sync.Mutex
	started       bool
	stopped       bool
	requestsQueue *scanRequestQueue
	filterDB      repository.FilterRepository
	headerDB      repository.BlockHeaderRepository
	genesisHash   *chainhash.Hash
	blockService  blockservice.BlockService
	quitCh        chan struct{}
	ctx           context.Context
	cancel        context.CancelFunc
	doneCh        chan struct{}
	onReport      func(uint32)
	onReorg       func(orphanedHeight uint32, orphanedHash *chainhash.Hash)

	scannedHashes    map[uint32]chainhash.Hash
	maxScannedHeight uint32

	retryBase     time.Duration
	retryMax      time.Duration
	caughtUpWait  time.Duration
	stopPassWait  time.Duration
	stopWait      time.Duration
	lastHealthyAt atomic.Int64
	clock         func() time.Time
}

var _ Service = (*scannerService)(nil)

// SetName names the scanner in its log lines (the account it scans for).
func (s *scannerService) SetName(name string) { s.name = name }

// SetReportHook registers a callback invoked before a matched report is sent on
// the report channel, while LowestUnscanned is still at or below the report's
// block height.
func (s *scannerService) SetReportHook(fn func(blockHeight uint32)) {
	s.mu.Lock()
	s.onReport = fn
	s.mu.Unlock()
}

func (s *scannerService) reportHook() func(uint32) {
	s.mu.Lock()
	fn := s.onReport
	s.mu.Unlock()
	return fn
}

// SetReorgHook registers a callback invoked before a reorg report is sent on
// the report channel so checkpoint persistence keeps the orphaned tip until
// the consumer finishes rolling back.
func (s *scannerService) SetReorgHook(fn func(orphanedHeight uint32, orphanedHash *chainhash.Hash)) {
	s.mu.Lock()
	s.onReorg = fn
	s.mu.Unlock()
}

func (s *scannerService) reorgHook() func(uint32, *chainhash.Hash) {
	s.mu.Lock()
	fn := s.onReorg
	s.mu.Unlock()
	return fn
}

const scannedHashWindow = 512

func (s *scannerService) recordScannedHash(height uint32, hash chainhash.Hash) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.scannedHashes == nil {
		s.scannedHashes = make(map[uint32]chainhash.Hash)
	}
	s.scannedHashes[height] = hash
	if height > s.maxScannedHeight {
		s.maxScannedHeight = height
	}
	if len(s.scannedHashes) > scannedHashWindow && s.maxScannedHeight >= scannedHashWindow {
		cutoff := s.maxScannedHeight - scannedHashWindow
		for h := range s.scannedHashes {
			if h < cutoff {
				delete(s.scannedHashes, h)
			}
		}
	}
}

func (s *scannerService) discardScannedHashesFrom(height uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for h := range s.scannedHashes {
		if h >= height {
			delete(s.scannedHashes, h)
		}
	}
	if height == 0 {
		s.maxScannedHeight = 0
	} else if s.maxScannedHeight >= height {
		s.maxScannedHeight = height - 1
	}
}

// HashAtHeight returns the block hash this scanner most recently scanned at
// height, when still within the in-memory window.
func (s *scannerService) HashAtHeight(height uint32) (*chainhash.Hash, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.scannedHashes[height]
	if !ok {
		return nil, false
	}
	cp := h
	return &cp, true
}

func (s *scannerService) context() context.Context {
	s.mu.Lock()
	ctx := s.ctx
	s.mu.Unlock()
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

// LastHealthyAt reports when the scanner last advanced a block or observed that
// it was caught up to the node tip (zero before Start).
func (s *scannerService) LastHealthyAt() time.Time {
	ns := s.lastHealthyAt.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

func (s *scannerService) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

func (s *scannerService) markHealthy() {
	s.lastHealthyAt.Store(s.now().UnixNano())
}

const (
	// progressEvery is how often a pass says how far it has got.
	progressEvery       = time.Minute
	defaultRetryBase    = time.Second
	defaultRetryMax     = 30 * time.Second
	defaultCaughtUpWait = 2 * time.Second
	defaultStopPassWait = 500 * time.Millisecond
	defaultStopWait     = 5 * time.Second
)

func (s *scannerService) retryBounds() (time.Duration, time.Duration) {
	base := s.retryBase
	if base <= 0 {
		base = defaultRetryBase
	}
	max := s.retryMax
	if max <= 0 {
		max = defaultRetryMax
	}
	if max < base {
		max = base
	}
	return base, max
}

func (s *scannerService) caughtUpDelay() time.Duration {
	if s.caughtUpWait > 0 {
		return s.caughtUpWait
	}
	return defaultCaughtUpWait
}

func (s *scannerService) stopPassDelay() time.Duration {
	if s.stopPassWait > 0 {
		return s.stopPassWait
	}
	return defaultStopPassWait
}

func (s *scannerService) stopWaitLimit() time.Duration {
	if s.stopWait > 0 {
		return s.stopWait
	}
	return defaultStopWait
}

// sleep waits d or stops early when quitCh is closed. Returns false if stopped.
func (s *scannerService) sleep(quitCh <-chan struct{}, d time.Duration) bool {
	if d <= 0 {
		select {
		case <-quitCh:
			return false
		default:
			return true
		}
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-quitCh:
		return false
	}
}

func New(
	filterDB repository.FilterRepository,
	headerDB repository.BlockHeaderRepository,
	blockSvc blockservice.BlockService,
	genesisHash *chainhash.Hash,
) Service {
	return &scannerService{
		requestsQueue: newScanRequestQueue(),
		filterDB:      filterDB,
		headerDB:      headerDB,
		blockService:  blockSvc,
		quitCh:        make(chan struct{}),
		genesisHash:   genesisHash,
	}
}

func (s *scannerService) Start() (<-chan Report, error) {
	log.Debugln("scanner: starting scanner ...")

	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return nil, fmt.Errorf("scanner already started")
	}
	if s.doneCh != nil {
		select {
		case <-s.doneCh:
		default:
			s.mu.Unlock()
			return nil, fmt.Errorf("scanner previous worker still stopping")
		}
	}

	quitCh := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan struct{})
	s.quitCh = quitCh
	s.ctx = ctx
	s.cancel = cancel
	s.doneCh = doneCh
	s.started = true
	s.stopped = false
	s.mu.Unlock()

	s.markHealthy()
	resultCh := make(chan Report)
	// start the requests manager
	go func() {
		defer func() {
			s.mu.Lock()
			if s.doneCh == doneCh {
				s.started = false
			}
			s.mu.Unlock()
			close(doneCh)
		}()
		s.requestsManager(resultCh, quitCh, ctx)
	}()

	return resultCh, nil
}

func (s *scannerService) Stop() {
	log.Debugln("scanner: stopping scanner ...")

	s.mu.Lock()
	if !s.stopped {
		s.stopped = true
		if s.quitCh != nil {
			close(s.quitCh)
			s.quitCh = nil
		}
		if s.cancel != nil {
			s.cancel()
			s.cancel = nil
		}
	}
	doneCh := s.doneCh
	waitLimit := s.stopWaitLimit()
	s.mu.Unlock()

	s.requestsQueue.broadcast()

	if doneCh != nil {
		timer := time.NewTimer(waitLimit)
		select {
		case <-doneCh:
			timer.Stop()
			s.mu.Lock()
			if s.doneCh == doneCh {
				s.started = false
			}
			s.mu.Unlock()
		case <-timer.C:
		}
	} else {
		s.mu.Lock()
		if s.doneCh == nil {
			s.started = false
		}
		s.mu.Unlock()
	}
}

// LowestUnscanned is the lowest block height some watch has not scanned yet: every block
// below it is scanned for every watch the scanner holds. ok is false while it holds none.
func (s *scannerService) LowestUnscanned() (uint32, bool) {
	return s.requestsQueue.lowestHeight()
}

// Checkpoint returns the lowest unscanned block height and the block hash of
// height-1 that this scanner observed, when known.
func (s *scannerService) Checkpoint() (uint32, *chainhash.Hash, bool) {
	height, hash, ok := s.requestsQueue.lowestCheckpoint()
	if !ok {
		return 0, nil, false
	}
	if height > 0 && hash == nil {
		if h, found := s.HashAtHeight(height - 1); found {
			hash = h
		}
	}
	return height, hash, true
}

func (s *scannerService) Watch(opts ...ScanRequestOption) {
	req := newScanRequest(opts...)
	s.requestsQueue.enqueue(req)
}

func (s *scannerService) WatchDescriptorWallet(
	requestID uuid.UUID,
	desc string,
	eventType []EventType,
	blockStart int,
) error {
	for _, v := range eventType {
		switch v {
		case UnspentUtxo:
			wallet, err := descriptor.Parse(desc)
			if err != nil {
				return err
			}

			var scripts []descriptor.ScriptResponse

			if wallet.IsRange() {
				scripts, err = wallet.Script(descriptor.WithRange(numOsScripts))
				if err != nil {
					return err
				}

				for _, v := range scripts {
					s.Watch(
						WithRequestID(requestID),
						WithStartBlock(uint32(blockStart)),
						WithWatchItem(&UnspentWatchItem{
							outputScript: v.Script,
						}),
						WithPersistentWatch(),
					)
				}
			} else {
				scripts, err = wallet.Script(nil)
				if err != nil {
					return err
				}

				s.Watch(
					WithRequestID(requestID),
					WithStartBlock(uint32(blockStart)),
					WithWatchItem(&UnspentWatchItem{
						outputScript: scripts[0].Script,
					}),
					WithPersistentWatch(),
				)
			}

		}
	}

	return nil
}

// requestsManager is responsible to resolve the requests that are waiting for in the queue.
func (s *scannerService) requestsManager(ch chan<- Report, quitCh <-chan struct{}, ctx context.Context) {
	var backoff time.Duration
	for {
		if !s.requestsQueue.waitUntilReady(quitCh) {
			return
		}

		// get the next request without removing it from the queue
		nextRequest := s.requestsQueue.peek()
		if nextRequest == nil {
			continue
		}
		err := s.requestWorkerWithContext(nextRequest, ch, quitCh, ctx)
		if err != nil {
			select {
			case <-quitCh:
				return
			default:
			}
			base, max := s.retryBounds()
			if backoff == 0 {
				backoff = base
			} else {
				backoff *= 2
				if backoff > max {
					backoff = max
				}
			}
			logrus.Errorf("error while scanning (retrying in %s): %v", backoff, err)
			// the requests are back in the queue where they stopped: back off
			// rather than hammer a node that is failing
			if !s.sleep(quitCh, backoff) {
				return
			}
		} else {
			backoff = 0
		}

		// check if we should quit the routine
		select {
		case <-quitCh:
			return
		default:
		}
	}
}

// reorgRollbackHorizon bounds how far back a reorg's fork point is looked for, and is how far a
// scan rolls back when the node no longer knows the orphaned branch.
const reorgRollbackHorizon = 1000

// activeChainReader answers from the node itself, never a cache, whether a block is on its active
// chain (the production headers repository does; elements/header_repo.go).
type activeChainReader interface {
	BlockOnActiveChain(ctx context.Context, hash chainhash.Hash) (height uint32, prev *chainhash.Hash, onChain bool, err error)
}

// heightForgetter drops cached height-to-hash answers (shared by every account's scanner).
type heightForgetter interface {
	ForgetHeights()
}

func (s *scannerService) forgetHeights() {
	if f, ok := s.headerDB.(heightForgetter); ok {
		f.ForgetHeights()
	}
}

// resumeAfterReorg is the first height to scan again after the block `last`, scanned at
// nextHeight-1, left the node's chain: the height after the newest ancestor of `last` that is
// on the node's active chain. Whether a block is on it is asked of the node itself: the cached
// height-to-hash answers every scanner shares can still name an orphaned block for a few seconds
// after a reorg, and taking such a block for the fork point would leave the new branch's blocks
// below it unscanned. A reorg also clears those answers for every scanner.
func (s *scannerService) resumeAfterReorg(last *chainhash.Hash, nextHeight uint32) uint32 {
	return s.resumeAfterReorgWithContext(s.context(), last, nextHeight)
}

func (s *scannerService) resumeAfterReorgWithContext(ctx context.Context, last *chainhash.Hash, nextHeight uint32) uint32 {
	rollback, _, _, _, err := s.walkBackReorg(ctx, last, nextHeight)
	if err != nil {
		if nextHeight > reorgRollbackHorizon {
			return nextHeight - reorgRollbackHorizon
		}
		return 0
	}
	return rollback
}

// walkBackReorg checks whether `last` (the block scanned at nextHeight-1) is still
// on the node's active chain, and if orphaned walks back along parent headers to
// locate the fork point. Returns:
//   - rollback: first height to rescan (forkHeight+1, or 0 at genesis)
//   - forkHeight: highest common ancestor height still on the active chain
//   - forkHash: hash of forkHeight on the active chain (nil on horizon fallback)
//   - isReorg: true when `last` is confirmed off the active chain
//   - err: non-nil only on transient RPC/context errors (never ErrBlockNotFound)
func (s *scannerService) walkBackReorg(
	ctx context.Context, last *chainhash.Hash, nextHeight uint32,
) (rollback uint32, forkHeight uint32, forkHash *chainhash.Hash, isReorg bool, err error) {
	s.forgetHeights()
	fallback := uint32(0) // unsigned: a chain shorter than the horizon rolls back to genesis
	if nextHeight > reorgRollbackHorizon {
		fallback = nextHeight - reorgRollbackHorizon
	}

	h := *last
	var prevHeight uint32
	hasPrevHeight := false
	lowestProvenOrphan := nextHeight
	fallbackFrom := func(bound uint32) (uint32, uint32) {
		fb := fallback
		if bound < nextHeight {
			if bound > reorgRollbackHorizon {
				if cand := bound - reorgRollbackHorizon; cand < fb {
					fb = cand
				}
			} else {
				fb = 0
			}
		}
		fbFork := uint32(0)
		if fb > 0 {
			fbFork = fb - 1
		}
		return fb, fbFork
	}
	if ac, ok := s.headerDB.(activeChainReader); ok {
		for i := 0; i <= reorgRollbackHorizon; i++ {
			height, prev, onChain, aerr := ac.BlockOnActiveChain(ctx, h)
			if aerr != nil {
				if errors.Is(aerr, repository.ErrBlockNotFound) {
					fb, fbFork := fallbackFrom(lowestProvenOrphan)
					return fb, fbFork, nil, true, nil
				}
				return 0, 0, nil, false, aerr
			}
			if hasPrevHeight && height >= prevHeight {
				fb, fbFork := fallbackFrom(lowestProvenOrphan)
				return fb, fbFork, nil, true, nil
			}
			prevHeight, hasPrevHeight = height, true
			if onChain {
				if i == 0 && height+1 >= nextHeight {
					cp := h
					return height + 1, height, &cp, false, nil
				}
				cp := h
				return height + 1, height, &cp, true, nil
			}
			if height < lowestProvenOrphan {
				lowestProvenOrphan = height
			}
			if prev == nil || height == 0 {
				return 0, 0, nil, true, nil
			}
			h = *prev
		}
		fb, fbFork := fallbackFrom(lowestProvenOrphan)
		return fb, fbFork, nil, true, nil
	}
	// a headers repository that cannot say: the walk compares with its height lookup
	for i := 0; i <= reorgRollbackHorizon; i++ {
		hdr, herr := s.headerDB.GetBlockHeader(ctx, h)
		if herr != nil {
			if errors.Is(herr, repository.ErrBlockNotFound) {
				fb, fbFork := fallbackFrom(lowestProvenOrphan)
				return fb, fbFork, nil, true, nil
			}
			return 0, 0, nil, false, herr
		}
		if hdr == nil {
			fb, fbFork := fallbackFrom(lowestProvenOrphan)
			return fb, fbFork, nil, true, nil
		}
		if hasPrevHeight && hdr.Height >= prevHeight {
			fb, fbFork := fallbackFrom(lowestProvenOrphan)
			return fb, fbFork, nil, true, nil
		}
		prevHeight, hasPrevHeight = hdr.Height, true
		onChain, cerr := s.headerDB.GetBlockHashByHeight(ctx, hdr.Height)
		if cerr != nil && !errors.Is(cerr, repository.ErrBlockNotFound) {
			return 0, 0, nil, false, cerr
		}
		if cerr == nil && onChain.IsEqual(&h) {
			if i == 0 && hdr.Height+1 >= nextHeight {
				cp := h
				return hdr.Height + 1, hdr.Height, &cp, false, nil
			}
			cp := h
			return hdr.Height + 1, hdr.Height, &cp, true, nil
		}
		if hdr.Height < lowestProvenOrphan {
			lowestProvenOrphan = hdr.Height
		}
		if hdr.Height == 0 {
			return 0, 0, nil, true, nil
		}
		prev, perr := chainhash.NewHash(hdr.PrevBlockHash)
		if perr != nil {
			fb, fbFork := fallbackFrom(lowestProvenOrphan)
			return fb, fbFork, nil, true, nil
		}
		h = *prev
	}
	fb, fbFork := fallbackFrom(lowestProvenOrphan)
	return fb, fbFork, nil, true, nil
}

// catchUp bounds how many scanners read blocks at once while they are more than catchUpLag
// blocks behind the tip (SetCatchUpParallel): every account scans for itself, and after a
// restart dozens of them catching up together took every core the wallet was given and the
// memory of dozens of passes at once. A scanner following the tip never waits for it.
var catchUp = make(chan struct{}, 4)

// catchUpLag is how far behind the tip a pass counts as catching up.
const catchUpLag = 6

// SetCatchUpParallel sets how many scanners may catch up at once (at least 1). Call it before
// any scanner starts.
func SetCatchUpParallel(n int) {
	if n < 1 {
		n = 1
	}
	catchUp = make(chan struct{}, n)
}

// errNotYet stops a pass at a block whose filter or body the node cannot give
// yet: the pass resumes there, so the block is scanned, never skipped.
var errNotYet = errors.New("block not available yet")

// filterLagBlocks is how far below the tip a block's filter may still be on its way: a block
// deeper than that with no filter is scanned in full.
const filterLagBlocks = 6

// requestWorker scans forward from the request's start height for every block
// holding a watched item. Each request it takes off the queue goes back on it,
// whatever happens, at the first height it has not scanned (with the hash of
// the last block it did scan, for the reorg check), so a pass never scans a
// block twice for the same request and an error never drops one.
func (s *scannerService) requestWorker(req *ScanRequest, reportsChan chan<- Report) error {
	s.mu.Lock()
	quitCh := s.quitCh
	ctx := s.ctx
	s.mu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	return s.requestWorkerWithContext(req, reportsChan, quitCh, ctx)
}

func (s *scannerService) requestWorkerWithContext(
	req *ScanRequest, reportsChan chan<- Report, quitCh <-chan struct{}, ctx context.Context,
) (err error) {
	nextBatch := make([]*ScanRequest, 0)
	nextHeight := req.StartHeight
	startHeight := req.StartHeight
	s.requestsQueue.setInFlightWithHash(req.StartHeight+1, req.LastBlockHash)
	var lastHash *chainhash.Hash
	defer func() {
		s.requestsQueue.finishPass(nextBatch, nextHeight, lastHash)
		if errors.Is(err, errNotYet) {
			s.sleep(quitCh, s.caughtUpDelay())
			err = nil
		}
	}()

	chainTip, err := s.headerDB.ChainTip(ctx)
	if err != nil {
		return err
	}

	// SEQUENTIA reorg handling: if this persistent request remembers the hash of the
	// last block it scanned (the block at StartHeight-1), verify that block is still
	// on the node's active chain. A deep parent-chain (Bitcoin) reorg can orphan it
	// and shorten the chain; if so we MUST follow the canonical chain rather than
	// freeze on the orphaned block (anchoring supremacy: a reorg always wins). Roll
	// the scan back to genesis and let the forward scan re-derive on the new branch;
	// the report consumer keys UTXOs by outpoint, so re-derivation is idempotent.
	if req.LastBlockHash != nil && nextHeight > 0 {
		ancHash, herr := s.headerDB.GetBlockHashByHeight(ctx, nextHeight-1)
		switch {
		case herr == nil && ancHash.IsEqual(req.LastBlockHash):
			// no reorg at/below our resume point; continue forward as normal, each block
			// linked to the one before it
			lastHash = req.LastBlockHash
		case herr == nil || errors.Is(herr, repository.ErrBlockNotFound):
			// the remembered block was orphaned (hash differs) or the chain shrank past it: a
			// reorg (anchoring supremacy: a Bitcoin reorg always wins, and this chain follows it).
			// The scan resumes at the block after the last one the orphaned branch shares with
			// the node's chain, found by walking that branch's headers back. A fixed rollback of
			// reorgRollbackHorizon blocks made each one-block reorg cost every account a thousand
			// blocks; that horizon stays only as the bound of the walk, and as the fallback when
			// the node no longer knows the orphaned branch.
			orphanedHeight := nextHeight
			orphanedHash := req.LastBlockHash
			rollback, forkHeight, forkHash, isReorg, walkErr := s.walkBackReorg(ctx, orphanedHash, orphanedHeight)
			if walkErr != nil {
				return walkErr
			}
			if !isReorg {
				lastHash = req.LastBlockHash
				break
			}
			log.Warnf("scanner %s: block %d it last scanned is no longer on the chain (a reorg, fork height %d): scanning again from %d",
				s.name, orphanedHeight-1, forkHeight, rollback)
			reorgHook := s.reorgHook()
			if reorgHook != nil {
				// Register pending rollback BEFORE rewinding the queue so a concurrent
				// checkpoint save cannot observe the rewound active fork hash first.
				reorgHook(orphanedHeight, orphanedHash)
			}
			s.discardScannedHashesFrom(rollback)
			s.requestsQueue.rollbackTo(rollback, forkHash)
			nextHeight = rollback
			lastHash = forkHash
			if hook := s.reportHook(); hook != nil {
				hook(rollback)
			}
			var reorgDone chan struct{}
			if reorgHook != nil {
				reorgDone = make(chan struct{})
			}
			select {
			case reportsChan <- Report{
				IsReorg:         true,
				ReorgForkHeight: forkHeight,
				RollbackHeight:  rollback,
				OrphanedHeight:  orphanedHeight,
				OrphanedHash:    orphanedHash,
				ReorgDone:       reorgDone,
			}:
			case <-quitCh:
				return nil
			}
			if reorgDone != nil {
				select {
				case <-reorgDone:
				case <-quitCh:
					return nil
				}
			}
		default:
			return herr
		}
	}

	// Nothing to scan yet: this request is ahead of the node's live tip (e.g. the
	// chain shrank below it after a reorg). Wait for the tip to advance instead of
	// busy-looping on a request that cannot make progress.
	if nextHeight > chainTip.Height {
		s.markHealthy()
		s.sleep(quitCh, s.caughtUpDelay())
		return nil
	}

	// a pass is linked from the block below its start: the one the request remembers, or else
	// the one the node names at that height now
	if lastHash == nil && nextHeight > 0 {
		if h, herr := s.headerDB.GetBlockHashByHeight(ctx, nextHeight-1); herr == nil {
			lastHash = h
		}
	}

	slots := catchUp
	held := false
	defer func() {
		if held {
			<-slots
		}
	}()
	for nextHeight <= chainTip.Height {
		select {
		case <-quitCh:
			return nil
		default:
		}
		// far behind the tip, a block is read only while holding one of the catch-up slots;
		// one is taken per block, so the scanners catching up take turns block by block
		if behind := chainTip.Height-nextHeight > catchUpLag; behind && !held {
			select {
			case slots <- struct{}{}:
				held = true
			case <-quitCh:
				return nil
			}
		}
		if err := s.scanOne(ctx, quitCh, &nextHeight, &lastHash, &nextBatch, chainTip, reportsChan); err != nil {
			if errors.Is(err, errStopPass) {
				// Pause when a pass ends without advancing so a transient chain
				// mismatch or shrunk tip never spins a core.
				if nextHeight == startHeight {
					s.sleep(quitCh, s.stopPassDelay())
				}
				return nil
			}
			return err
		}
		s.markHealthy()
		if held {
			<-slots
			held = false
		}
		if time.Since(s.progressAt) >= progressEvery {
			s.progressAt = time.Now()
			log.Infof("scanner %s: scanned to block %d of %d, %d to go", s.name, nextHeight-1, chainTip.Height, chainTip.Height-(nextHeight-1))
		}

		select {
		case <-quitCh:
			return nil
		default:
		}
		chainTip, err = s.headerDB.ChainTip(ctx)
		if err != nil {
			return err
		}
	}

	return nil
}

// errStopPass ends a pass without an error: the chain shrank below the next height.
var errStopPass = errors.New("the chain ends below the next height")

// scanOne scans the block at *nextHeight for every request waiting at it or carried in the
// batch, and moves *nextHeight and *lastHash past it. errStopPass: the chain ends below it.
func (s *scannerService) scanOne(
	ctx context.Context, quitCh <-chan struct{},
	nextHeight *uint32, lastHash **chainhash.Hash, nextBatch *[]*ScanRequest,
	chainTip *block.Header, reportsChan chan<- Report,
) error {
	// append all the requests with start height = nextHeight. One that remembers another block
	// below it than this pass scanned (it was matched in a block a reorg has orphaned) triggers
	// a coordinated rollback back to its fork point so every watch rescans the new branch
	// together after orphaned state is retracted.
	var hasReorg bool
	var reorgRollback, reorgFork uint32
	var reorgForkHash, reorgOrphanedHash *chainhash.Hash
	dequeued := s.requestsQueue.dequeueAtHeight(*nextHeight)
	for idx, r := range dequeued {
		if r.LastBlockHash != nil && *lastHash != nil && !r.LastBlockHash.IsEqual(*lastHash) {
			rb, fh, fHash, isReorg, werr := s.walkBackReorg(ctx, r.LastBlockHash, *nextHeight)
			if werr != nil {
				for _, rem := range dequeued[idx:] {
					s.requestsQueue.enqueue(rem)
				}
				return werr
			}
			if isReorg && rb < *nextHeight {
				if !hasReorg || rb < reorgRollback {
					hasReorg = true
					reorgRollback = rb
					reorgFork = fh
					reorgForkHash = fHash
					reorgOrphanedHash = r.LastBlockHash
				}
				r.StartHeight = rb
				r.LastBlockHash = fHash
				s.requestsQueue.enqueue(r)
				continue
			}
		}
		*nextBatch = append(*nextBatch, r)
	}
	if hasReorg {
		orphanedHeight := *nextHeight
		reorgHook := s.reorgHook()
		if reorgHook != nil {
			reorgHook(orphanedHeight, reorgOrphanedHash)
		}
		s.discardScannedHashesFrom(reorgRollback)
		for _, b := range *nextBatch {
			b.StartHeight = reorgRollback
			b.LastBlockHash = reorgForkHash
		}
		s.requestsQueue.rollbackTo(reorgRollback, reorgForkHash)
		*nextHeight = reorgRollback
		*lastHash = reorgForkHash
		if hook := s.reportHook(); hook != nil {
			hook(reorgRollback)
		}
		var reorgDone chan struct{}
		if reorgHook != nil {
			reorgDone = make(chan struct{})
		}
		select {
		case reportsChan <- Report{
			IsReorg:         true,
			ReorgForkHeight: reorgFork,
			RollbackHeight:  reorgRollback,
			OrphanedHeight:  orphanedHeight,
			OrphanedHash:    reorgOrphanedHash,
			ReorgDone:       reorgDone,
		}:
		case <-quitCh:
			return errStopPass
		}
		if reorgDone != nil {
			select {
			case <-reorgDone:
			case <-quitCh:
				return errStopPass
			}
		}
		return errStopPass
	}

	itemsBytes := make([][]byte, len(*nextBatch))
	for i, req := range *nextBatch {
		itemsBytes[i] = req.Item.Bytes()
	}

	// get the block hash for height
	var blockHash *chainhash.Hash
	if *nextHeight == 0 {
		blockHash = s.genesisHash
	} else {
		var err error
		blockHash, err = s.headerDB.GetBlockHashByHeight(ctx, *nextHeight)
		if err != nil {
			if errors.Is(err, repository.ErrBlockNotFound) {
				// the chain shrank past nextHeight mid-scan (reorg / caught up to the live
				// tip): stop here; the requests are re-enqueued and retried next cycle.
				return errStopPass
			}
			return err
		}
	}

	// each block a pass scans is the child of the one it scanned before: the shared height
	// answers can name an orphaned block for a moment after a reorg, and a pass that went from an
	// orphaned block to the new branch's next one would never scan the new branch's block at the
	// orphaned height. On a break the pass ends here; its requests keep the last block they
	// scanned, so the next pass finds the reorg and scans again from its fork point.
	if *lastHash != nil {
		hdr, err := s.headerDB.GetBlockHeader(ctx, *blockHash)
		if err != nil {
			if errors.Is(err, repository.ErrBlockNotFound) {
				return errStopPass
			}
			return err
		}
		if !bytes.Equal(hdr.PrevBlockHash, (*lastHash).CloneBytes()) {
			s.forgetHeights()
			return errStopPass
		}
	}

	// check with filterDB if the block has one of the items
	matched, err := s.blockFilterMatches(ctx, itemsBytes, blockHash)
	if errors.Is(err, errNotYet) && *nextHeight+filterLagBlocks <= chainTip.Height {
		// No filter for a block well below the tip: the node will not index it now, so the
		// block itself is read and matched in full rather than waited for, or skipped.
		matched, err = true, nil
	}
	if err != nil {
		return err
	}

	if matched {
		reports, remainReqs, err := s.extractBlockMatches(blockHash, *nextBatch)
		if err != nil {
			return err
		}

		hook := s.reportHook()
		for _, report := range reports {
			if hook != nil {
				hook(report.BlockHeight)
			}
			// send the report to the output channel; keep matched requests in
			// *nextBatch until every report for the block has been handed off so
			// stopping mid-block never advances LowestUnscanned past an unsent report.
			select {
			case reportsChan <- report:
			case <-quitCh:
				return errStopPass
			}
		}

		// the matched requests leave the batch here: each persistent one is
		// watched again below from the block after its match
		*nextBatch = remainReqs

		rewatched := make(map[*ScanRequest]bool)
		for _, report := range reports {
			// if the request is persistent, the scanner keeps watching the item from the
			// next block: once, however many of the block's transactions it matched
			if report.Request.IsPersistent && !rewatched[report.Request] {
				rewatched[report.Request] = true
				s.Watch(
					WithRequestID(report.Request.ClientID),
					WithStartBlock(report.BlockHeight+1),
					WithWatchItem(report.Request.Item),
					WithPersistentWatch(),
					WithLastBlockHash(report.BlockHash),
				)
			}
		}
	}

	// the block is scanned for every request in the batch
	s.recordScannedHash(*nextHeight, *blockHash)
	*lastHash = blockHash
	*nextHeight++
	s.requestsQueue.setInFlightWithHash(*nextHeight+1, blockHash)
	return nil
}

func (s *scannerService) blockFilterMatches(ctx context.Context, items [][]byte, blockHash *chainhash.Hash) (bool, error) {
	filterToFetchKey := repository.FilterKey{
		BlockHash:  blockHash.CloneBytes(),
		FilterType: repository.RegularFilter,
	}

	filter, err := s.filterDB.GetFilter(ctx, filterToFetchKey)
	if err != nil {
		if err == repository.ErrFilterNotFound {
			return false, errNotYet
		}
		return false, err
	}

	gcsFilter, err := filter.GcsFilter()
	if err != nil {
		return false, err
	}

	key := builder.DeriveKey(blockHash)
	matched, err := gcsFilter.MatchAny(key, items)
	if err != nil {
		return false, err
	}

	return matched, nil
}

func (s *scannerService) extractBlockMatches(blockHash *chainhash.Hash, requests []*ScanRequest) ([]Report, []*ScanRequest, error) {
	block, err := s.blockService.GetBlock(blockHash)
	if err != nil {
		if err == blockservice.ErrorBlockNotFound {
			return nil, nil, errNotYet // the block matched a filter: never skip it
		}

		return nil, nil, err
	}

	results := make([]Report, 0)

	remainRequests := make([]*ScanRequest, 0)

	for _, req := range requests {
		reqMatchedAtLeastOneTime := false
		for _, tx := range block.TransactionsData.Transactions {
			if req.Item.Match(tx) {
				reqMatchedAtLeastOneTime = true
				results = append(results, Report{
					Transaction: tx,
					BlockHash:   blockHash,
					BlockHeight: block.Header.Height,
					Request:     req,
				})
			}
		}

		if !reqMatchedAtLeastOneTime {
			remainRequests = append(remainRequests, req)
		}
	}

	return results, remainRequests, nil
}
