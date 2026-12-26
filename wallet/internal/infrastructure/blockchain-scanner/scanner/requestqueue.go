package scanner

import (
	"sync"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
)

type scanRequestQueue struct {
	requests     []*ScanRequest
	inFlight     uint32
	inFlightHash *chainhash.Hash
	reconciling  bool
	mu           sync.Mutex
	cond         *sync.Cond
}

func newScanRequestQueue() *scanRequestQueue {
	q := &scanRequestQueue{
		requests: make([]*ScanRequest, 0),
	}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func (queue *scanRequestQueue) dequeueAtHeight(height uint32) []*ScanRequest {
	reqs, _ := queue.dequeueAtHeightForReconcile(height, nil)
	return reqs
}

// dequeueAtHeightForReconcile dequeues all requests at height and, when any
// dequeued request carries a LastBlockHash that disagrees with lastHash,
// atomically sets reconciling=true under queue.mu so Checkpoint() stays
// suppressed throughout walkBackReorg until rollback or restoration completes.
func (queue *scanRequestQueue) dequeueAtHeightForReconcile(height uint32, lastHash *chainhash.Hash) ([]*ScanRequest, bool) {
	queue.mu.Lock()
	defer queue.mu.Unlock()

	var selected []*ScanRequest // requests starting at height
	var remain []*ScanRequest   // remaining requests
	var hasConflict bool

	for _, req := range queue.requests {
		if req.StartHeight == height {
			selected = append(selected, req)
			if lastHash != nil && req.LastBlockHash != nil && !req.LastBlockHash.IsEqual(lastHash) {
				hasConflict = true
			}
		} else {
			remain = append(remain, req)
		}
	}
	queue.requests = remain
	if hasConflict {
		queue.reconciling = true
	}
	return selected, hasConflict
}

func (queue *scanRequestQueue) clearReconciling() {
	queue.mu.Lock()
	queue.reconciling = false
	queue.mu.Unlock()
}

func (queue *scanRequestQueue) restoreReconciled(reqs []*ScanRequest) {
	queue.mu.Lock()
	queue.requests = append(queue.requests, reqs...)
	queue.reconciling = false
	if len(reqs) > 0 {
		queue.cond.Signal()
	}
	queue.mu.Unlock()
}

type higherAnchoredTip struct {
	startHeight uint32
	lastHash    *chainhash.Hash
}

// higherAnchoredTips returns deduplicated (StartHeight, LastBlockHash) pairs for
// all queued requests with StartHeight > height and non-nil LastBlockHash.
func (queue *scanRequestQueue) higherAnchoredTips(height uint32) []higherAnchoredTip {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	type key struct {
		h    uint32
		hash chainhash.Hash
	}
	seen := make(map[key]struct{})
	var out []higherAnchoredTip
	for _, r := range queue.requests {
		if r.StartHeight > height && r.LastBlockHash != nil {
			k := key{h: r.StartHeight, hash: *r.LastBlockHash}
			if _, ok := seen[k]; !ok {
				seen[k] = struct{}{}
				cp := *r.LastBlockHash
				out = append(out, higherAnchoredTip{startHeight: r.StartHeight, lastHash: &cp})
			}
		}
	}
	return out
}

func (queue *scanRequestQueue) enqueue(req *ScanRequest) {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	queue.requests = append(queue.requests, req)
	queue.cond.Signal()
}

func (queue *scanRequestQueue) broadcast() {
	queue.mu.Lock()
	queue.cond.Broadcast()
	queue.mu.Unlock()
}

// waitUntilReady blocks until the queue has at least one request or quit is closed.
// Returns false when quit is closed.
func (queue *scanRequestQueue) waitUntilReady(quit <-chan struct{}) bool {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	for len(queue.requests) == 0 {
		select {
		case <-quit:
			return false
		default:
		}
		queue.cond.Wait()
	}
	select {
	case <-quit:
		return false
	default:
		return true
	}
}

func (queue *scanRequestQueue) peek() *ScanRequest {
	queue.mu.Lock()
	defer queue.mu.Unlock()

	// the request with the lowest start height, so a pass takes every request
	// at or above it as it reaches their heights
	var lowest *ScanRequest
	for _, r := range queue.requests {
		if lowest == nil || r.StartHeight < lowest.StartHeight {
			lowest = r
		}
	}
	return lowest
}

func (queue *scanRequestQueue) len() int {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	return len(queue.requests)
}

func (queue *scanRequestQueue) isEmpty() bool {
	queue.mu.Lock()
	defer queue.mu.Unlock()

	return len(queue.requests) == 0
}

// hasRequestAbove reports whether any queued request is waiting at a height
// strictly greater than height. While true, a pass scanning at height is
// catching up a lower watch behind an established higher frontier and must not
// overwrite the frontier's anchor history.
func (queue *scanRequestQueue) hasRequestAbove(height uint32) bool {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	for _, r := range queue.requests {
		if r.StartHeight > height {
			return true
		}
	}
	return false
}

// lowestHeight returns the minimum unscanned block height across all queued
// requests and any active in-flight pass under a single queue mutex acquisition.
func (queue *scanRequestQueue) lowestHeight() (uint32, bool) {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	h, _, ok, _ := queue.lowestLocked()
	return h, ok
}

// lowestCheckpoint returns the minimum unscanned block height across all queued
// requests and any active in-flight pass, along with the hash of block height-1
// when known from a request or the active pass at that height. When a higher
// queued watch still holds an unreconciled LastBlockHash strictly above the
// lowest height, or when two watches/in-flight markers at the lowest height
// carry conflicting non-nil LastBlockHash values, it returns ok=false so
// checkpoint persistence never overwrites a branch identity before reconciliation.
func (queue *scanRequestQueue) lowestCheckpoint() (uint32, *chainhash.Hash, bool) {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	h, hash, ok, suppress := queue.lowestLocked()
	if !ok || suppress || queue.reconciling {
		return 0, nil, false
	}
	return h, hash, true
}

func (queue *scanRequestQueue) lowestLocked() (lowest uint32, hash *chainhash.Hash, ok bool, suppressCheckpoint bool) {
	for _, r := range queue.requests {
		if !ok || r.StartHeight < lowest {
			lowest, hash, ok = r.StartHeight, r.LastBlockHash, true
		} else if r.StartHeight == lowest && hash == nil && r.LastBlockHash != nil {
			hash = r.LastBlockHash
		}
	}
	if queue.inFlight > 0 {
		h := queue.inFlight - 1
		if !ok || h < lowest {
			lowest, hash, ok = h, queue.inFlightHash, true
		} else if h == lowest && hash == nil && queue.inFlightHash != nil {
			hash = queue.inFlightHash
		}
	}
	if ok {
		for _, r := range queue.requests {
			if r.StartHeight > lowest && r.LastBlockHash != nil {
				suppressCheckpoint = true
				break
			}
			if r.StartHeight == lowest && r.LastBlockHash != nil && hash != nil && !r.LastBlockHash.IsEqual(hash) {
				suppressCheckpoint = true
				break
			}
		}
		if !suppressCheckpoint && queue.inFlight > 0 && queue.inFlight-1 == lowest &&
			queue.inFlightHash != nil && hash != nil && !queue.inFlightHash.IsEqual(hash) {
			suppressCheckpoint = true
		}
	}
	return lowest, hash, ok, suppressCheckpoint
}

func (queue *scanRequestQueue) setInFlight(heightPlusOne uint32) {
	queue.setInFlightWithHash(heightPlusOne, nil)
}

func (queue *scanRequestQueue) setInFlightWithHash(heightPlusOne uint32, lastHash *chainhash.Hash) {
	queue.mu.Lock()
	queue.inFlight = heightPlusOne
	queue.inFlightHash = lastHash
	queue.mu.Unlock()
}

// finishPass atomically re-enqueues all requests from a pass and clears the
// in-flight marker under queue.mu so LowestUnscanned never observes a gap where
// inFlight is cleared before the pass's requests return to the queue.
func (queue *scanRequestQueue) finishPass(batch []*ScanRequest, nextHeight uint32, lastHash *chainhash.Hash) {
	queue.mu.Lock()
	for _, r := range batch {
		if r.StartHeight < nextHeight {
			r.StartHeight = nextHeight
			if lastHash != nil {
				r.LastBlockHash = lastHash
			}
		}
		queue.requests = append(queue.requests, r)
	}
	queue.inFlight = 0
	queue.inFlightHash = nil
	if len(batch) > 0 {
		queue.cond.Signal()
	}
	queue.mu.Unlock()
}

// updateStart updates a queued request's start height and last block hash under
// the queue mutex so concurrent lowestHeight reads never race with reorg rollbacks.
func (queue *scanRequestQueue) updateStart(req *ScanRequest, startHeight uint32, lastHash *chainhash.Hash) {
	queue.mu.Lock()
	req.StartHeight = startHeight
	req.LastBlockHash = lastHash
	queue.inFlight = startHeight + 1
	queue.inFlightHash = lastHash
	queue.mu.Unlock()
}

// rollbackTo resets every queued request at or above startHeight (when past
// startHeight or anchored to a different block hash) back to startHeight so all
// watches rescan the new branch together after a reorg.
func (queue *scanRequestQueue) rollbackTo(startHeight uint32, forkHash *chainhash.Hash) {
	queue.mu.Lock()
	for _, r := range queue.requests {
		if r.StartHeight > startHeight {
			r.StartHeight = startHeight
			r.LastBlockHash = forkHash
		} else if r.StartHeight == startHeight && r.LastBlockHash != nil && (forkHash == nil || !r.LastBlockHash.IsEqual(forkHash)) {
			r.LastBlockHash = forkHash
		}
	}
	queue.inFlight = startHeight + 1
	queue.inFlightHash = forkHash
	queue.mu.Unlock()
}
