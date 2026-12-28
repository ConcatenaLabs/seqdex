package scanner

import (
	"sort"
	"sync"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
)

type heightBucket struct {
	reqs       []*ScanRequest
	hashCounts map[chainhash.Hash]int
}

func newHeightBucket() *heightBucket {
	return &heightBucket{
		hashCounts: make(map[chainhash.Hash]int),
	}
}

func (b *heightBucket) add(req *ScanRequest) {
	b.reqs = append(b.reqs, req)
	if req.LastBlockHash != nil {
		b.hashCounts[*req.LastBlockHash]++
	}
}

type scanRequestQueue struct {
	byHeight     map[uint32]*heightBucket
	total        int
	inFlight     uint32
	inFlightHash *chainhash.Hash
	reconciling  bool
	mu           sync.Mutex
	cond         *sync.Cond
}

func newScanRequestQueue() *scanRequestQueue {
	q := &scanRequestQueue{
		byHeight: make(map[uint32]*heightBucket),
	}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func (queue *scanRequestQueue) insertLocked(req *ScanRequest) {
	b := queue.byHeight[req.StartHeight]
	if b == nil {
		b = newHeightBucket()
		queue.byHeight[req.StartHeight] = b
	}
	b.add(req)
	queue.total++
}

func (queue *scanRequestQueue) allRequests() []*ScanRequest {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	out := make([]*ScanRequest, 0, queue.total)
	for _, b := range queue.byHeight {
		out = append(out, b.reqs...)
	}
	return out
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

	b := queue.byHeight[height]
	if b == nil {
		return nil, false
	}
	delete(queue.byHeight, height)
	queue.total -= len(b.reqs)

	var hasConflict bool
	if lastHash != nil {
		for h := range b.hashCounts {
			if !h.IsEqual(lastHash) {
				hasConflict = true
				break
			}
		}
	}
	if hasConflict {
		queue.reconciling = true
	}
	return b.reqs, hasConflict
}

func (queue *scanRequestQueue) clearReconciling() {
	queue.mu.Lock()
	queue.reconciling = false
	queue.mu.Unlock()
}

func (queue *scanRequestQueue) restoreReconciled(reqs []*ScanRequest) {
	queue.mu.Lock()
	for _, r := range reqs {
		queue.insertLocked(r)
	}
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
	var out []higherAnchoredTip
	for h, b := range queue.byHeight {
		if h <= height || len(b.hashCounts) == 0 {
			continue
		}
		for hash := range b.hashCounts {
			cp := hash
			out = append(out, higherAnchoredTip{startHeight: h, lastHash: &cp})
		}
	}
	return out
}

func (queue *scanRequestQueue) enqueue(req *ScanRequest) {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	queue.insertLocked(req)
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
	for queue.total == 0 {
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
	var lowestHeight uint32
	var lowestBucket *heightBucket
	for h, b := range queue.byHeight {
		if lowestBucket == nil || h < lowestHeight {
			lowestHeight = h
			lowestBucket = b
		}
	}
	if lowestBucket == nil || len(lowestBucket.reqs) == 0 {
		return nil
	}
	return lowestBucket.reqs[0]
}

func (queue *scanRequestQueue) len() int {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	return queue.total
}

func (queue *scanRequestQueue) isEmpty() bool {
	queue.mu.Lock()
	defer queue.mu.Unlock()

	return queue.total == 0
}

// hasRequestAbove reports whether any queued request is waiting at a height
// strictly greater than height. While true, a pass scanning at height is
// catching up a lower watch behind an established higher frontier and must not
// overwrite the frontier's anchor history.
func (queue *scanRequestQueue) hasRequestAbove(height uint32) bool {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	for h := range queue.byHeight {
		if h > height {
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
	var lowestBucket *heightBucket
	for h, b := range queue.byHeight {
		if !ok || h < lowest {
			lowest, lowestBucket, ok = h, b, true
		}
	}
	if lowestBucket != nil {
		for k := range lowestBucket.hashCounts {
			cp := k
			hash = &cp
			break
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
		for h, b := range queue.byHeight {
			if h > lowest && len(b.hashCounts) > 0 {
				suppressCheckpoint = true
				break
			}
			if h == lowest {
				if len(b.hashCounts) > 1 {
					suppressCheckpoint = true
					break
				}
				if len(b.hashCounts) == 1 && hash != nil {
					for k := range b.hashCounts {
						if !k.IsEqual(hash) {
							suppressCheckpoint = true
						}
					}
					if suppressCheckpoint {
						break
					}
				}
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
		queue.insertLocked(r)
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
	oldHeight := req.StartHeight
	oldHash := req.LastBlockHash
	if b := queue.byHeight[oldHeight]; b != nil {
		if oldHeight == startHeight {
			var matches int
			for _, r := range b.reqs {
				if r == req {
					matches++
				}
			}
			if matches > 0 {
				if oldHash != nil {
					if n := b.hashCounts[*oldHash] - matches; n <= 0 {
						delete(b.hashCounts, *oldHash)
					} else {
						b.hashCounts[*oldHash] = n
					}
				}
				if lastHash != nil {
					b.hashCounts[*lastHash] += matches
				}
			}
		} else {
			kept := b.reqs[:0]
			var removed int
			for _, r := range b.reqs {
				if r == req {
					removed++
					continue
				}
				kept = append(kept, r)
			}
			for i := len(kept); i < len(b.reqs); i++ {
				b.reqs[i] = nil
			}
			b.reqs = kept
			if removed > 0 {
				if oldHash != nil {
					if n := b.hashCounts[*oldHash] - removed; n <= 0 {
						delete(b.hashCounts, *oldHash)
					} else {
						b.hashCounts[*oldHash] = n
					}
				}
				if len(b.reqs) == 0 {
					delete(queue.byHeight, oldHeight)
				}
				queue.total -= removed
			}
			req.StartHeight = startHeight
			req.LastBlockHash = lastHash
			for i := 0; i < removed; i++ {
				queue.insertLocked(req)
			}
			queue.inFlight = startHeight + 1
			queue.inFlightHash = lastHash
			queue.mu.Unlock()
			return
		}
	}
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
	dst := queue.byHeight[startHeight]
	if dst != nil && len(dst.hashCounts) > 0 {
		needsRewrite := forkHash == nil || len(dst.hashCounts) > 1
		if !needsRewrite {
			for k := range dst.hashCounts {
				if !k.IsEqual(forkHash) {
					needsRewrite = true
				}
			}
		}
		if needsRewrite {
			dst.hashCounts = make(map[chainhash.Hash]int)
			var anchored int
			for _, r := range dst.reqs {
				if r.LastBlockHash != nil && (forkHash == nil || !r.LastBlockHash.IsEqual(forkHash)) {
					r.LastBlockHash = forkHash
				}
				if r.LastBlockHash != nil {
					anchored++
				}
			}
			if anchored > 0 && forkHash != nil {
				dst.hashCounts[*forkHash] = anchored
			}
		}
	}
	var higher []uint32
	for h := range queue.byHeight {
		if h > startHeight {
			higher = append(higher, h)
		}
	}
	sort.Slice(higher, func(i, j int) bool { return higher[i] < higher[j] })
	for _, h := range higher {
		b := queue.byHeight[h]
		delete(queue.byHeight, h)
		if dst == nil {
			dst = newHeightBucket()
			queue.byHeight[startHeight] = dst
		}
		for _, r := range b.reqs {
			r.StartHeight = startHeight
			r.LastBlockHash = forkHash
		}
		dst.reqs = append(dst.reqs, b.reqs...)
		if forkHash != nil {
			dst.hashCounts[*forkHash] += len(b.reqs)
		}
	}
	queue.inFlight = startHeight + 1
	queue.inFlightHash = forkHash
	queue.mu.Unlock()
}
