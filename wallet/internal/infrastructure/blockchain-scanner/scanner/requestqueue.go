package scanner

import (
	"sync"
)

type scanRequestQueue struct {
	requests []*ScanRequest
	locker   sync.Locker
	cond     sync.Cond
}

func newScanRequestQueue() *scanRequestQueue {

	return &scanRequestQueue{
		requests: make([]*ScanRequest, 0),
		locker:   new(sync.Mutex),
		cond:     sync.Cond{L: &sync.Mutex{}},
	}
}

func (queue *scanRequestQueue) dequeueAtHeight(height uint32) []*ScanRequest {
	queue.locker.Lock()
	defer queue.locker.Unlock()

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
	queue.locker.Lock()
	defer queue.locker.Unlock()
	defer queue.cond.Signal()

	queue.requests = append(queue.requests, req)
}

func (queue *scanRequestQueue) peek() *ScanRequest {
	queue.locker.Lock()
	defer queue.locker.Unlock()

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
	queue.locker.Lock()
	defer queue.locker.Unlock()
	return len(queue.requests)
}

func (queue *scanRequestQueue) isEmpty() bool {
	queue.locker.Lock()
	defer queue.locker.Unlock()

	return len(queue.requests) == 0
}

// lowestHeight returns a value while holding the queue lock. Unlike peek, it
// does not expose a request that a worker can subsequently dequeue and mutate.
func (queue *scanRequestQueue) lowestHeight() (uint32, bool) {
	queue.locker.Lock()
	defer queue.locker.Unlock()
	var lowest uint32
	for i, r := range queue.requests {
		if i == 0 || r.StartHeight < lowest {
			lowest = r.StartHeight
		}
	}
	return lowest, len(queue.requests) > 0
}
