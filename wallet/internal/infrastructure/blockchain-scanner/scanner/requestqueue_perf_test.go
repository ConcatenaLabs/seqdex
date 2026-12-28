package scanner

import (
	"testing"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/google/uuid"
	"github.com/vulpemventures/go-elements/transaction"
)

func TestScanRequestQueueBucketInvariants(t *testing.T) {
	q := newScanRequestQueue()
	h10 := hashAt(10)
	h10Alt := &chainhash.Hash{0xaa, 0xbb, 0x10}
	h20 := hashAt(20)

	if q.peek() != nil || !q.isEmpty() || q.len() != 0 {
		t.Fatal("empty queue must report nil peek and zero length")
	}

	r1 := newScanRequest(WithStartBlock(20), WithLastBlockHash(h20), WithWatchItem(&UnspentWatchItem{outputScript: script(1)}))
	r2 := newScanRequest(WithStartBlock(10), WithLastBlockHash(h10), WithWatchItem(&UnspentWatchItem{outputScript: script(2)}))
	r3 := newScanRequest(WithStartBlock(10), WithWatchItem(&UnspentWatchItem{outputScript: script(3)}))
	q.enqueue(r1)
	q.enqueue(r2)
	q.enqueue(r3)

	if q.len() != 3 || q.isEmpty() {
		t.Fatalf("expected len 3, got %d", q.len())
	}
	if p := q.peek(); p == nil || p.StartHeight != 10 {
		t.Fatalf("expected peek at 10, got %+v", p)
	}
	if !q.hasRequestAbove(10) || q.hasRequestAbove(20) {
		t.Fatal("hasRequestAbove mismatch")
	}

	// Higher anchored watch at 20 suppresses checkpoint at 10.
	if h, ok := q.lowestHeight(); !ok || h != 10 {
		t.Fatalf("expected lowestHeight=10, got %d ok=%v", h, ok)
	}
	if _, _, ok := q.lowestCheckpoint(); ok {
		t.Fatal("checkpoint must be suppressed while a higher anchored watch exists")
	}

	tips := q.higherAnchoredTips(10)
	if len(tips) != 1 || tips[0].startHeight != 20 || !tips[0].lastHash.IsEqual(h20) {
		t.Fatalf("unexpected higherAnchoredTips: %+v", tips)
	}

	// Conflicting hash at lowest height suppresses checkpoint and flags reconcile conflict.
	r4 := newScanRequest(WithStartBlock(10), WithLastBlockHash(h10Alt), WithWatchItem(&UnspentWatchItem{outputScript: script(4)}))
	q.enqueue(r4)

	deq, conflict := q.dequeueAtHeightForReconcile(10, h10)
	if len(deq) != 3 || !conflict {
		t.Fatalf("expected 3 dequeued with conflict, got len=%d conflict=%v", len(deq), conflict)
	}
	if _, _, ok := q.lowestCheckpoint(); ok {
		t.Fatal("checkpoint must be suppressed while reconciling")
	}
	q.restoreReconciled(deq)
	if q.len() != 4 {
		t.Fatalf("expected len 4 after restore, got %d", q.len())
	}

	// Rollback merges height 20 down to 10 and rewrites conflicting hashes at 10,
	// leaving unanchored (nil LastBlockHash) watches at 10 unanchored.
	q.rollbackTo(10, h10)
	if q.hasRequestAbove(10) {
		t.Fatal("no request should remain above 10 after rollbackTo(10)")
	}
	if h, hash, ok := q.lowestCheckpoint(); !ok || h != 10 || hash == nil || !hash.IsEqual(h10) {
		t.Fatalf("expected unified checkpoint (10, h10), got (%d, %v, %v)", h, hash, ok)
	}
	var nilAnchored int
	for _, r := range q.allRequests() {
		if r.StartHeight != 10 {
			t.Fatalf("expected StartHeight 10, got %d", r.StartHeight)
		}
		if r.LastBlockHash == nil {
			nilAnchored++
		} else if !r.LastBlockHash.IsEqual(h10) {
			t.Fatalf("unexpected LastBlockHash after rollback: %v", r.LastBlockHash)
		}
	}
	if nilAnchored != 1 {
		t.Fatalf("expected unanchored watch at 10 to remain nil, got %d", nilAnchored)
	}

	// Rollback with nil forkHash clears all anchors at/above startHeight.
	q.rollbackTo(10, nil)
	if h, hash, ok := q.lowestCheckpoint(); !ok || h != 10 || hash != nil {
		t.Fatalf("expected (10, nil, true), got (%d, %v, %v)", h, hash, ok)
	}

	// updateStart moves a queued request cleanly between height buckets and preserves order on same-height updates.
	q.updateStart(r2, 5, h10)
	if p := q.peek(); p != r2 || p.StartHeight != 5 {
		t.Fatalf("expected peek r2 at height 5 after updateStart, got %+v", p)
	}
	if h, hash, ok := q.lowestCheckpoint(); !ok || h != 5 || hash == nil || !hash.IsEqual(h10) {
		t.Fatalf("expected checkpoint (5, h10, true), got (%d, %v, %v)", h, hash, ok)
	}
	// Same-height update on r3 keeps r3 in place and updates hashCounts.
	q.updateStart(r3, 10, h10Alt)
	if b := q.byHeight[10]; b == nil || b.hashCounts[*h10Alt] != 1 {
		t.Fatalf("expected h10Alt count 1 at height 10")
	}

	// Deterministic rollback order: destination entries stay first, then higher buckets in ascending height order.
	qOrd := newScanRequestQueue()
	rDst := newScanRequest(WithStartBlock(10), WithLastBlockHash(h10), WithWatchItem(&UnspentWatchItem{outputScript: script(10)}))
	r30 := newScanRequest(WithStartBlock(30), WithLastBlockHash(h20), WithWatchItem(&UnspentWatchItem{outputScript: script(30)}))
	r20 := newScanRequest(WithStartBlock(20), WithLastBlockHash(h20), WithWatchItem(&UnspentWatchItem{outputScript: script(20)}))
	r40 := newScanRequest(WithStartBlock(40), WithLastBlockHash(h20), WithWatchItem(&UnspentWatchItem{outputScript: script(40)}))
	qOrd.enqueue(r30)
	qOrd.enqueue(rDst)
	qOrd.enqueue(r40)
	qOrd.enqueue(r20)
	qOrd.rollbackTo(10, h10)
	assertQueueInvariants(t, qOrd)
	gotOrd := qOrd.dequeueAtHeight(10)
	wantOrd := []*ScanRequest{rDst, r20, r30, r40}
	if len(gotOrd) != len(wantOrd) {
		t.Fatalf("expected %d requests after rollback, got %d", len(wantOrd), len(gotOrd))
	}
	for i := range wantOrd {
		if gotOrd[i] != wantOrd[i] {
			t.Fatalf("rollback order mismatch at %d", i)
		}
	}

	// Duplicate-pointer safety across both same-height and cross-height updateStart.
	qDup := newScanRequestQueue()
	rDup := newScanRequest(WithStartBlock(10), WithLastBlockHash(h10), WithWatchItem(&UnspentWatchItem{outputScript: script(50)}))
	rOther := newScanRequest(WithStartBlock(10), WithLastBlockHash(h10), WithWatchItem(&UnspentWatchItem{outputScript: script(51)}))
	qDup.enqueue(rDup)
	qDup.enqueue(rOther)
	qDup.enqueue(rDup)
	qDup.updateStart(rDup, 10, h10Alt)
	assertQueueInvariants(t, qDup)
	if got := qDup.byHeight[10].reqs; got[0] != rDup || got[1] != rOther || got[2] != rDup {
		t.Fatal("same-height updateStart did not preserve bucket order")
	}
	qDup.updateStart(rDup, 5, h20)
	assertQueueInvariants(t, qDup)
	if qDup.len() != 3 || len(qDup.byHeight[5].reqs) != 2 || len(qDup.byHeight[10].reqs) != 1 {
		t.Fatalf("cross-height duplicate updateStart corrupted buckets: total=%d", qDup.len())
	}
}

func assertQueueInvariants(t *testing.T, q *scanRequestQueue) {
	t.Helper()
	var sum int
	for h, b := range q.byHeight {
		if len(b.reqs) == 0 {
			t.Fatalf("empty bucket retained at height %d", h)
		}
		sum += len(b.reqs)
		wantCounts := make(map[chainhash.Hash]int)
		for _, r := range b.reqs {
			if r.StartHeight != h {
				t.Fatalf("request StartHeight %d in bucket %d", r.StartHeight, h)
			}
			if r.LastBlockHash != nil {
				wantCounts[*r.LastBlockHash]++
			}
		}
		if len(wantCounts) != len(b.hashCounts) {
			t.Fatalf("bucket %d hashCounts len=%d want=%d", h, len(b.hashCounts), len(wantCounts))
		}
		for k, v := range wantCounts {
			if b.hashCounts[k] != v {
				t.Fatalf("bucket %d hash %v count=%d want=%d", h, k, b.hashCounts[k], v)
			}
		}
	}
	if sum != q.total {
		t.Fatalf("queue.total=%d want=%d", q.total, sum)
	}
}

func TestScanRequestQueueRandomizedDifferential(t *testing.T) {
	type refQueue struct {
		reqs         []*ScanRequest
		inFlight     uint32
		inFlightHash *chainhash.Hash
		reconciling  bool
	}
	refLowest := func(rq *refQueue) (lowest uint32, hash *chainhash.Hash, ok bool, suppress bool) {
		for _, r := range rq.reqs {
			if !ok || r.StartHeight < lowest {
				lowest, hash, ok = r.StartHeight, r.LastBlockHash, true
			} else if r.StartHeight == lowest && hash == nil && r.LastBlockHash != nil {
				hash = r.LastBlockHash
			}
		}
		if rq.inFlight > 0 {
			h := rq.inFlight - 1
			if !ok || h < lowest {
				lowest, hash, ok = h, rq.inFlightHash, true
			} else if h == lowest && hash == nil && rq.inFlightHash != nil {
				hash = rq.inFlightHash
			}
		}
		if ok {
			for _, r := range rq.reqs {
				if r.StartHeight > lowest && r.LastBlockHash != nil {
					suppress = true
					break
				}
				if r.StartHeight == lowest && r.LastBlockHash != nil && hash != nil && !r.LastBlockHash.IsEqual(hash) {
					suppress = true
					break
				}
			}
			if !suppress && rq.inFlight > 0 && rq.inFlight-1 == lowest &&
				rq.inFlightHash != nil && hash != nil && !rq.inFlightHash.IsEqual(hash) {
				suppress = true
			}
		}
		return
	}

	q := newScanRequestQueue()
	ref := &refQueue{}
	pair := make(map[*ScanRequest]*ScanRequest)
	hashes := []*chainhash.Hash{nil, hashAt(1), hashAt(2), hashAt(3)}
	var seed uint64 = 0x5eed123456789abc
	next := func(n int) int {
		seed ^= seed << 13
		seed ^= seed >> 7
		seed ^= seed << 17
		return int(seed % uint64(n))
	}

	for step := 0; step < 500; step++ {
		op := next(8)
		switch op {
		case 0: // enqueue
			h := uint32(next(6))
			lh := hashes[next(len(hashes))]
			qReq := newScanRequest(WithStartBlock(h), WithLastBlockHash(lh), WithWatchItem(&UnspentWatchItem{outputScript: script(step)}))
			rReq := newScanRequest(WithStartBlock(h), WithLastBlockHash(lh), WithWatchItem(&UnspentWatchItem{outputScript: script(step)}))
			pair[rReq] = qReq
			q.enqueue(qReq)
			ref.reqs = append(ref.reqs, rReq)
		case 1: // dequeue + restore or finishPass
			h := uint32(next(6))
			lh := hashes[next(len(hashes))]
			deqQ, confQ := q.dequeueAtHeightForReconcile(h, lh)
			var deqR, remR []*ScanRequest
			var confR bool
			for _, r := range ref.reqs {
				if r.StartHeight == h {
					deqR = append(deqR, r)
					if lh != nil && r.LastBlockHash != nil && !r.LastBlockHash.IsEqual(lh) {
						confR = true
					}
				} else {
					remR = append(remR, r)
				}
			}
			ref.reqs = remR
			if confR {
				ref.reconciling = true
			}
			if len(deqQ) != len(deqR) || confQ != confR {
				t.Fatalf("step %d dequeue mismatch: got (%d,%v) want (%d,%v)", step, len(deqQ), confQ, len(deqR), confR)
			}
			if next(2) == 0 {
				q.restoreReconciled(deqQ)
				ref.reqs = append(ref.reqs, deqR...)
				ref.reconciling = false
			} else {
				nh := h + uint32(next(3))
				nlh := hashes[next(len(hashes))]
				q.finishPass(deqQ, nh, nlh)
				for _, r := range deqR {
					if r.StartHeight < nh {
						r.StartHeight = nh
						if nlh != nil {
							r.LastBlockHash = nlh
						}
					}
					ref.reqs = append(ref.reqs, r)
				}
				ref.inFlight = 0
				ref.inFlightHash = nil
			}
		case 2: // rollbackTo
			sh := uint32(next(6))
			fh := hashes[next(len(hashes))]
			q.rollbackTo(sh, fh)
			for _, r := range ref.reqs {
				if r.StartHeight > sh {
					r.StartHeight = sh
					r.LastBlockHash = fh
				} else if r.StartHeight == sh && r.LastBlockHash != nil && (fh == nil || !r.LastBlockHash.IsEqual(fh)) {
					r.LastBlockHash = fh
				}
			}
			ref.inFlight = sh + 1
			ref.inFlightHash = fh
		case 3: // setInFlightWithHash
			inf := uint32(next(7))
			lh := hashes[next(len(hashes))]
			q.setInFlightWithHash(inf, lh)
			ref.inFlight = inf
			ref.inFlightHash = lh
		case 4: // clearReconciling
			q.clearReconciling()
			ref.reconciling = false
		case 5: // higherAnchoredTips set equality
			h := uint32(next(6))
			gotTips := q.higherAnchoredTips(h)
			type tk struct {
				h    uint32
				hash chainhash.Hash
			}
			gotSet := make(map[tk]struct{}, len(gotTips))
			for _, tip := range gotTips {
				gotSet[tk{tip.startHeight, *tip.lastHash}] = struct{}{}
			}
			wantSet := make(map[tk]struct{})
			for _, r := range ref.reqs {
				if r.StartHeight > h && r.LastBlockHash != nil {
					wantSet[tk{r.StartHeight, *r.LastBlockHash}] = struct{}{}
				}
			}
			if len(gotSet) != len(wantSet) || len(gotTips) != len(wantSet) {
				t.Fatalf("step %d higherAnchoredTips mismatch: got=%d want=%d", step, len(gotTips), len(wantSet))
			}
			for k := range wantSet {
				if _, ok := gotSet[k]; !ok {
					t.Fatalf("step %d missing tip %+v", step, k)
				}
			}
		case 6: // hasRequestAbove
			h := uint32(next(6))
			gotAbove := q.hasRequestAbove(h)
			var wantAbove bool
			for _, r := range ref.reqs {
				if r.StartHeight > h {
					wantAbove = true
					break
				}
			}
			if gotAbove != wantAbove {
				t.Fatalf("step %d hasRequestAbove(%d)=%v want=%v", step, h, gotAbove, wantAbove)
			}
		case 7: // updateStart
			if len(ref.reqs) == 0 {
				break
			}
			r := ref.reqs[next(len(ref.reqs))]
			nh := uint32(next(6))
			nlh := hashes[next(len(hashes))]
			q.updateStart(pair[r], nh, nlh)
			r.StartHeight = nh
			r.LastBlockHash = nlh
			ref.inFlight = nh + 1
			ref.inFlightHash = nlh
		}

		assertQueueInvariants(t, q)
		if q.len() != len(ref.reqs) {
			t.Fatalf("step %d len=%d want=%d", step, q.len(), len(ref.reqs))
		}
		gotH, gotOk := q.lowestHeight()
		wantH, wantHash, wantOk, wantSupp := refLowest(ref)
		if gotH != wantH || gotOk != wantOk {
			t.Fatalf("step %d lowestHeight=(%d,%v) want=(%d,%v)", step, gotH, gotOk, wantH, wantOk)
		}
		cpH, cpHash, cpOk := q.lowestCheckpoint()
		wantCpOk := wantOk && !wantSupp && !ref.reconciling
		if cpOk != wantCpOk {
			t.Fatalf("step %d lowestCheckpoint ok=%v want=%v", step, cpOk, wantCpOk)
		}
		if cpOk {
			if cpH != wantH {
				t.Fatalf("step %d checkpoint height=%d want=%d", step, cpH, wantH)
			}
			if (cpHash == nil) != (wantHash == nil) || (cpHash != nil && !cpHash.IsEqual(wantHash)) {
				t.Fatalf("step %d checkpoint hash=%v want=%v", step, cpHash, wantHash)
			}
		}
	}
}

type customMatchWatchItem struct {
	tag []byte
}

func (c *customMatchWatchItem) Bytes() []byte { return c.tag }
func (c *customMatchWatchItem) Match(tx *transaction.Transaction) bool {
	for _, out := range tx.Outputs {
		if string(out.Script) == string(c.tag) {
			return true
		}
	}
	return false
}
func (c *customMatchWatchItem) EventType() EventType { return UnspentUtxo }

func TestExtractBlockMatchesIndexedEquivalence(t *testing.T) {
	prevHash := hashAt(77)
	outScript := script(42)
	customTag := []byte{0x6a, 0x04, 't', 'e', 's', 't'}

	// Tx1 has duplicate outputs to outScript and spends prevHash:1 (twice in malformed test tx).
	tx1 := transaction.NewTx(2)
	tx1.AddInput(transaction.NewTxInput(prevHash.CloneBytes(), 1))
	tx1.AddInput(transaction.NewTxInput(prevHash.CloneBytes(), 1))
	tx1.AddOutput(transaction.NewTxOutput(make([]byte, 33), []byte{1, 0, 0, 0, 0, 0, 0, 0, 1}, outScript))
	tx1.AddOutput(transaction.NewTxOutput(make([]byte, 33), []byte{1, 0, 0, 0, 0, 0, 0, 0, 2}, outScript))

	// Tx2 also pays outScript and carries customTag.
	tx2 := transaction.NewTx(2)
	tx2.AddOutput(transaction.NewTxOutput(make([]byte, 33), []byte{1, 0, 0, 0, 0, 0, 0, 0, 3}, outScript))
	tx2.AddOutput(transaction.NewTxOutput(make([]byte, 33), []byte{1, 0, 0, 0, 0, 0, 0, 0, 0}, customTag))

	c := &fakeChain{tip: 100, txs: map[uint32][]*transaction.Transaction{100: {tx1, tx2}}}
	s := newTestScanner(c)

	spentMatch, err := NewSpentWatchItemFromInput(transaction.NewTxInput(prevHash.CloneBytes(), 1), outScript)
	if err != nil {
		t.Fatal(err)
	}
	spentMiss, err := NewSpentWatchItemFromInput(transaction.NewTxInput(prevHash.CloneBytes(), 2), outScript)
	if err != nil {
		t.Fatal(err)
	}
	unspentMatch, err := NewUnspentWatchItemFromScript(outScript)
	if err != nil {
		t.Fatal(err)
	}
	unspentMiss, err := NewUnspentWatchItemFromScript(script(99))
	if err != nil {
		t.Fatal(err)
	}

	reqSpentMatch := newScanRequest(WithRequestID(uuid.New()), WithStartBlock(100), WithWatchItem(spentMatch))
	reqSpentMiss := newScanRequest(WithRequestID(uuid.New()), WithStartBlock(100), WithWatchItem(spentMiss))
	reqUnspentMatch := newScanRequest(WithRequestID(uuid.New()), WithStartBlock(100), WithWatchItem(unspentMatch))
	reqUnspentMiss := newScanRequest(WithRequestID(uuid.New()), WithStartBlock(100), WithWatchItem(unspentMiss))
	reqCustom := newScanRequest(WithRequestID(uuid.New()), WithStartBlock(100), WithWatchItem(&customMatchWatchItem{tag: customTag}))

	reports, remain, err := s.extractBlockMatches(hashAt(100), []*ScanRequest{
		reqSpentMatch, reqSpentMiss, reqUnspentMatch, reqUnspentMiss, reqCustom,
	})
	if err != nil {
		t.Fatalf("extractBlockMatches failed: %v", err)
	}

	// Expected reports in exact request/tx order:
	// reqSpentMatch -> tx1 (deduped once), reqUnspentMatch -> tx1, tx2 (deduped per tx), reqCustom -> tx2.
	if len(reports) != 4 {
		t.Fatalf("expected 4 reports, got %d", len(reports))
	}
	if reports[0].Request != reqSpentMatch || reports[0].Transaction != tx1 {
		t.Fatalf("report[0] mismatch")
	}
	if reports[1].Request != reqUnspentMatch || reports[1].Transaction != tx1 {
		t.Fatalf("report[1] mismatch")
	}
	if reports[2].Request != reqUnspentMatch || reports[2].Transaction != tx2 {
		t.Fatalf("report[2] mismatch")
	}
	if reports[3].Request != reqCustom || reports[3].Transaction != tx2 {
		t.Fatalf("report[3] mismatch")
	}
	if len(remain) != 2 || remain[0] != reqSpentMiss || remain[1] != reqUnspentMiss {
		t.Fatalf("unexpected remainRequests: len=%d", len(remain))
	}
}

func BenchmarkScanRequestQueuePeek10k(b *testing.B) {
	q := newScanRequestQueue()
	h := hashAt(1000)
	for i := 0; i < 10000; i++ {
		q.enqueue(newScanRequest(WithStartBlock(1001), WithLastBlockHash(h), WithWatchItem(&UnspentWatchItem{outputScript: script(i)})))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if q.peek() == nil {
			b.Fatal("unexpected nil")
		}
	}
}
