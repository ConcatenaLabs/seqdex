package scanner

import (
	"sync"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
)

type scanRequestQueue struct {
	requests     []*ScanRequest
	inFlight     uint32
	inFlightHash *chainhash.Hash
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
	queue.mu.Lock()
	defer queue.mu.Unlock()

	var selected []*ScanRequest // requests starting at hash
	var remain []*ScanRequest   // remaining requests

	for _, req := range queue.requests {
		if req.StartHeight == height {
			selected = append(selected, req)
		} else {
			remain = append(remain, req)
		}
	}
	queue.requests = remain
	return selected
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

// lowestHeight returns the minimum unscanned block height across all queued
// requests and any active in-flight pass under a single queue mutex acquisition.
func (queue *scanRequestQueue) lowestHeight() (uint32, bool) {
	h, _, ok := queue.lowestCheckpoint()
	return h, ok
}

// lowestCheckpoint returns the minimum unscanned block height across all queued
// requests and any active in-flight pass, along with the hash of block height-1
// when known from a request or the active pass at that height.
func (queue *scanRequestQueue) lowestCheckpoint() (uint32, *chainhash.Hash, bool) {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	var lowest uint32
	var hash *chainhash.Hash
	ok := false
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
	return lowest, hash, ok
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
