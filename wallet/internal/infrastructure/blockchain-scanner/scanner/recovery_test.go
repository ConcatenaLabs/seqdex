package scanner

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/vulpemventures/go-elements/block"
	"github.com/vulpemventures/go-elements/transaction"
	"github.com/vulpemventures/neutrino-elements/pkg/repository"
)

// flakyTipChain simulates a node whose ChainTip calls fail (e.g. RPC timeout)
// for a configurable number of calls before recovering, and counts how many
// attempts were made so tests can verify bounded backoff (no tight spin).
type flakyTipChain struct {
	*fakeChain
	mu         sync.Mutex
	failTipFor int
	tipErr     error
	tipCalls   atomic.Int64
	stopPass   bool
	hashCalls  atomic.Int64
}

func (c *flakyTipChain) ChainTip(ctx context.Context) (*block.Header, error) {
	c.tipCalls.Add(1)
	c.mu.Lock()
	if c.failTipFor > 0 {
		c.failTipFor--
		err := c.tipErr
		c.mu.Unlock()
		return nil, err
	}
	c.mu.Unlock()
	return c.fakeChain.ChainTip(ctx)
}

func (c *flakyTipChain) GetBlockHashByHeight(ctx context.Context, h uint32) (*chainhash.Hash, error) {
	c.hashCalls.Add(1)
	c.mu.Lock()
	sp := c.stopPass
	c.mu.Unlock()
	if sp {
		return nil, repository.ErrBlockNotFound
	}
	return c.fakeChain.GetBlockHashByHeight(ctx, h)
}

func TestScannerRecoversAfterRPCTimeoutWithBackoff(t *testing.T) {
	base := &fakeChain{
		tip: 5,
		txs: map[uint32][]*transaction.Transaction{
			4: {txPaying(script(0))},
		},
	}
	chain := &flakyTipChain{
		fakeChain:  base,
		failTipFor: 4,
		tipErr:     errors.New("method getbestblockhash: request timed out after 30s"),
	}

	s := New(chain, chain, chain, hashAt(0)).(*scannerService)
	s.retryBase = 20 * time.Millisecond
	s.retryMax = 80 * time.Millisecond
	s.caughtUpWait = 20 * time.Millisecond

	ch, err := s.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()

	s.Watch(
		WithStartBlock(0),
		WithWatchItem(&UnspentWatchItem{outputScript: script(0)}),
		WithPersistentWatch(),
	)

	start := time.Now()
	select {
	case rep := <-ch:
		if rep.BlockHeight != 4 {
			t.Fatalf("got report at height %d, want 4", rep.BlockHeight)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("scanner did not recover and emit report after timeouts (tipCalls=%d)", chain.tipCalls.Load())
	}
	elapsed := time.Since(start)
	// Four failures with backoff 20+40+80+80 = 220ms minimum; ensures backoff
	// actually paused instead of busy-looping.
	if elapsed < 150*time.Millisecond {
		t.Fatalf("recovered too fast (%s): backoff did not throttle failing calls", elapsed)
	}
	if low, ok := waitLowestAtLeast(s, 6, time.Second); !ok {
		t.Fatalf("scanner did not advance past tip 5: lowest=%d", low)
	}
	if s.LastHealthyAt().IsZero() {
		t.Fatalf("expected LastHealthyAt to be recorded after recovery")
	}
}

func TestScannerDoesNotSpinOnStopPassWithoutProgress(t *testing.T) {
	base := &fakeChain{tip: 5}
	chain := &flakyTipChain{
		fakeChain: base,
		stopPass:  true,
	}

	s := New(chain, chain, chain, hashAt(0)).(*scannerService)
	s.stopPassWait = 40 * time.Millisecond
	s.caughtUpWait = 40 * time.Millisecond

	_, err := s.Start()
	if err != nil {
		t.Fatal(err)
	}
	s.Watch(
		WithStartBlock(1),
		WithWatchItem(&UnspentWatchItem{outputScript: script(0)}),
		WithPersistentWatch(),
	)

	time.Sleep(180 * time.Millisecond)
	s.Stop()

	// With a 40ms pause on errStopPass, ~180ms should produce only a handful of
	// attempts, not thousands of hot-loop iterations.
	calls := chain.hashCalls.Load()
	if calls > 20 {
		t.Fatalf("scanner spun on errStopPass without advancing: %d calls in 180ms", calls)
	}
}

func TestScannerStopUnblocksEmptyQueueAndReportSend(t *testing.T) {
	// 1. Stop while waiting on an empty queue must return immediately and be idempotent.
	empty := New(&fakeChain{tip: 0}, &fakeChain{tip: 0}, &fakeChain{tip: 0}, hashAt(0)).(*scannerService)
	if _, err := empty.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	empty.Stop()
	empty.Stop() // second Stop must not block or panic

	// 2. Stop while blocked delivering a report to an unread channel must not hang.
	chain := &fakeChain{
		tip: 2,
		txs: map[uint32][]*transaction.Transaction{
			1: {txPaying(script(0))},
		},
	}
	s := New(chain, chain, chain, hashAt(0)).(*scannerService)
	s.caughtUpWait = 20 * time.Millisecond
	if _, err := s.Start(); err != nil {
		t.Fatal(err)
	}
	s.Watch(
		WithStartBlock(0),
		WithWatchItem(&UnspentWatchItem{outputScript: script(0)}),
		WithPersistentWatch(),
	)
	time.Sleep(40 * time.Millisecond)
	done := make(chan struct{})
	go func() {
		s.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Stop() hung")
	}
}

func txPaying(sc []byte) *transaction.Transaction {
	return &transaction.Transaction{
		Outputs: []*transaction.TxOutput{{Script: sc}},
	}
}

func waitLowestAtLeast(s *scannerService, want uint32, timeout time.Duration) (uint32, bool) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if low, ok := s.LowestUnscanned(); ok && low >= want {
			return low, true
		}
		time.Sleep(10 * time.Millisecond)
	}
	low, _ := s.LowestUnscanned()
	return low, false
}
