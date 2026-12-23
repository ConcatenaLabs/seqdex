package scanner

import (
	"sync"
)

type scanRequestQueue struct {
	requests []*ScanRequest
	mu       sync.Mutex
	cond     *sync.Cond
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

// lowestHeight returns a value while holding the queue lock. Unlike peek, it
// does not expose a request that a worker can subsequently dequeue and mutate.
func (queue *scanRequestQueue) lowestHeight() (uint32, bool) {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	var lowest uint32
	for i, r := range queue.requests {
		if i == 0 || r.StartHeight < lowest {
			lowest = r.StartHeight
		}
	}
	return lowest, len(queue.requests) > 0
}
