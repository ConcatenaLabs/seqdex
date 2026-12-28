package scanner

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/vulpemventures/go-elements/block"
	"github.com/vulpemventures/go-elements/transaction"
	"github.com/vulpemventures/neutrino-elements/pkg/repository"
)

// forkChain is fakeChain plus headers, and an orphaned branch the node still knows: blocks
// staleFrom..staleTo of the branch, whose first block's parent is the main chain's.
type forkChain struct {
	*fakeChain
	staleFrom, staleTo uint32
	forget             bool // the node no longer knows the orphaned branch
	// cached: height answers still naming an orphaned block, as the scanners' shared height cache
	// can for a few seconds after a reorg; ForgetHeights drops them
	cached  map[uint32]*chainhash.Hash
	forgets int
}

func (c *forkChain) GetBlockHashByHeight(ctx context.Context, h uint32) (*chainhash.Hash, error) {
	c.mu.Lock()
	x, ok := c.cached[h]
	c.mu.Unlock()
	if ok {
		return x, nil
	}
	return c.fakeChain.GetBlockHashByHeight(ctx, h)
}

func (c *forkChain) ForgetHeights() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cached = nil
	c.forgets++
}

// BlockOnActiveChain answers as the node does, from no cache.
func (c *forkChain) BlockOnActiveChain(_ context.Context, hash chainhash.Hash) (uint32, *chainhash.Hash, bool, error) {
	if h := heightOf(c.fakeChain, &hash); h != ^uint32(0) {
		if h == 0 {
			return 0, nil, true, nil
		}
		return h, hashAt(h - 1), true, nil
	}
	if !c.forget {
		if h, ok := staleHeightOf(c.staleFrom, c.staleTo, &hash); ok {
			prev := hashAt(h - 1)
			if h > c.staleFrom {
				prev = staleAt(h - 1)
			}
			return h, prev, false, nil
		}
	}
	return 0, nil, false, repository.ErrBlockNotFound
}

func payment(to []byte) *transaction.Transaction {
	tx := transaction.NewTx(2)
	tx.AddOutput(transaction.NewTxOutput(make([]byte, 33), []byte{1, 0, 0, 0, 0, 0, 0, 0, 1}, to))
	return tx
}

func reportedAt(rs []Report, h uint32) bool {
	for _, r := range rs {
		if r.BlockHeight == h {
			return true
		}
	}
	return false
}

// Two accounts scan through the same reorg while the shared height answers still name the
// orphaned block at 4998 (read moments before by another account's pass): the fork point is asked
// of the node, so each account scans the new branch from 4998 and sees a payment there. Taking the
// cached answer for the truth made 4999 the restart and missed the payment.
func TestTwoAccountsThroughAReorgWithAStaleHeightAnswer(t *testing.T) {
	main := &fakeChain{tip: 5000, txs: map[uint32][]*transaction.Transaction{4998: {payment(script(2))}}}
	c := &forkChain{fakeChain: main, staleFrom: 4998, staleTo: 4999}
	a, b := New(c, c, c, hashAt(0)).(*scannerService), New(c, c, c, hashAt(0)).(*scannerService)
	a.Watch(WithStartBlock(5000), WithWatchItem(&UnspentWatchItem{outputScript: script(1)}), WithPersistentWatch(), WithLastBlockHash(staleAt(4999)))
	b.Watch(WithStartBlock(5000), WithWatchItem(&UnspentWatchItem{outputScript: script(2)}), WithPersistentWatch(), WithLastBlockHash(staleAt(4999)))
	for i, s := range []*scannerService{a, b} {
		c.mu.Lock()
		c.cached = map[uint32]*chainhash.Hash{4998: staleAt(4998)} // stale again for each
		c.mu.Unlock()
		if h := s.resumeAfterReorg(staleAt(4999), 5000); h != 4998 {
			t.Fatalf("account %d resumes at %d, not after the fork point 4997", i, h)
		}
	}
	c.mu.Lock()
	c.cached = map[uint32]*chainhash.Hash{4998: staleAt(4998)}
	c.mu.Unlock()
	pass(t, a)
	rs := pass(t, b)
	if !reportedAt(rs, 4998) {
		t.Fatalf("the payment in the new branch's block 4998 was not seen: %v", rs)
	}
	if c.forgets == 0 {
		t.Fatal("a reorg left the shared height answers in place")
	}
}

// A pass that crosses a reorg while the height answers are mixed (4998 still the orphaned block,
// 4999 already the new branch's) stops where the blocks stop linking, and the next pass scans the
// new branch from the fork point: the new branch's 4998 is never skipped.
func TestAPassThatCrossesAReorgScansTheNewBranch(t *testing.T) {
	main := &fakeChain{tip: 5005, txs: map[uint32][]*transaction.Transaction{4998: {payment(script(2))}}}
	c := &forkChain{fakeChain: main, staleFrom: 4998, staleTo: 4998,
		cached: map[uint32]*chainhash.Hash{4998: staleAt(4998)}}
	s := New(c, c, c, hashAt(0)).(*scannerService)
	s.Watch(WithStartBlock(4990), WithWatchItem(&UnspentWatchItem{outputScript: script(2)}), WithPersistentWatch())
	var all []Report
	for i := 0; i < 4; i++ {
		all = append(all, pass(t, s)...)
	}
	if !reportedAt(all, 4998) {
		t.Fatalf("the new branch's block 4998 was skipped: %v", all)
	}
	if r := s.requestsQueue.peek(); r == nil || r.StartHeight != 5006 {
		t.Fatalf("the watch ends at the tip: %+v", r)
	}
}


var (
	staleCacheMu   sync.RWMutex
	staleByHeight  = map[uint32]chainhash.Hash{}
	heightByStale  = map[chainhash.Hash]uint32{}
	staleCachedMax uint32
)

func ensureStaleCache(maxH uint32) {
	staleCacheMu.RLock()
	if len(staleByHeight) > 0 && maxH <= staleCachedMax {
		staleCacheMu.RUnlock()
		return
	}
	staleCacheMu.RUnlock()

	staleCacheMu.Lock()
	defer staleCacheMu.Unlock()
	start := uint32(0)
	if len(staleByHeight) > 0 {
		if maxH <= staleCachedMax {
			return
		}
		start = staleCachedMax + 1
	}
	for h := start; h <= maxH; h++ {
		x := chainhash.DoubleHashH([]byte(fmt.Sprintf("orphaned block %d", h)))
		staleByHeight[h] = x
		heightByStale[x] = h
	}
	staleCachedMax = maxH
}

func staleAt(h uint32) *chainhash.Hash {
	ensureStaleCache(h)
	staleCacheMu.RLock()
	x := staleByHeight[h]
	staleCacheMu.RUnlock()
	return &x
}

func staleHeightOf(from, to uint32, hash *chainhash.Hash) (uint32, bool) {
	if from > to {
		return 0, false
	}
	ensureStaleCache(to)
	staleCacheMu.RLock()
	h, ok := heightByStale[*hash]
	staleCacheMu.RUnlock()
	if ok && h >= from && h <= to {
		return h, true
	}
	return 0, false
}

func (c *forkChain) GetBlockHeader(_ context.Context, hash chainhash.Hash) (*block.Header, error) {
	if !c.forget {
		if h, ok := staleHeightOf(c.staleFrom, c.staleTo, &hash); ok {
			prev := hashAt(h - 1)
			if h > c.staleFrom {
				prev = staleAt(h - 1)
			}
			return &block.Header{Height: h, PrevBlockHash: prev.CloneBytes()}, nil
		}
	}
	if h := heightOf(c.fakeChain, &hash); h != ^uint32(0) {
		var prev []byte
		if h > 0 {
			prev = hashAt(h - 1).CloneBytes()
		}
		return &block.Header{Height: h, PrevBlockHash: prev}, nil
	}
	return nil, repository.ErrBlockNotFound
}

// A reorg resumes the scan at the block after the fork point, found by walking the orphaned
// branch back. A fixed rollback of 1,000 blocks made each one-block reorg cost every account of
// the wallet a thousand blocks (399 such rollbacks were logged on the testnet in one morning).
func TestAReorgRescansFromTheForkPoint(t *testing.T) {
	c := &forkChain{fakeChain: &fakeChain{tip: 5000, txs: map[uint32][]*transaction.Transaction{}}, staleFrom: 4998, staleTo: 4999}
	s := New(c, c, c, hashAt(0)).(*scannerService)
	// the watch scanned the orphaned 4998 and 4999 and waits at 5000
	s.Watch(WithStartBlock(5000), WithWatchItem(&UnspentWatchItem{outputScript: script(1)}), WithPersistentWatch(), WithLastBlockHash(staleAt(4999)))
	pass(t, s)
	if c.filterGet != 3 {
		t.Fatalf("a two-block reorg rescans the blocks from the fork point, 4998 to 5000: %d filters read", c.filterGet)
	}
	// the node no longer knows the orphaned branch and no anchors are kept: falls back to
	// account birthday (0 when unset, or the configured birthday), never a fixed depth
	c2 := &forkChain{fakeChain: &fakeChain{tip: 5000, txs: map[uint32][]*transaction.Transaction{}}, staleFrom: 4998, staleTo: 4999, forget: true}
	s2 := New(c2, c2, c2, hashAt(0)).(*scannerService)
	if h := s2.resumeAfterReorg(staleAt(4999), 5000); h != 0 {
		t.Fatalf("an unknown branch with no kept anchors and birthday 0 rolls back to 0, got %d", h)
	}
	s2.SetBirthday(3000)
	if h := s2.resumeAfterReorg(staleAt(4999), 5000); h != 3000 {
		t.Fatalf("an unknown branch with no kept anchors rolls back to birthday 3000, got %d", h)
	}
	// a block reported orphaned that is on the chain after all (a stale height lookup): nothing
	// is rescanned
	if h := s.resumeAfterReorg(hashAt(4999), 5000); h != 5000 {
		t.Fatalf("a block still on the chain: resume at %d", h)
	}
}

// headerOnlyForkChain wraps forkChain without implementing activeChainReader so
// the GetBlockHeader + GetBlockHashByHeight walkback path is exercised directly.
type headerOnlyForkChain struct {
	*forkChain
}

func (c *headerOnlyForkChain) GetBlockHeader(ctx context.Context, h chainhash.Hash) (*block.Header, error) {
	return c.forkChain.GetBlockHeader(ctx, h)
}

func (c *headerOnlyForkChain) GetBlockHashByHeight(ctx context.Context, h uint32) (*chainhash.Hash, error) {
	return c.forkChain.GetBlockHashByHeight(ctx, h)
}

func (c *headerOnlyForkChain) ChainTip(ctx context.Context) (*block.Header, error) {
	return c.forkChain.ChainTip(ctx)
}

func (c *headerOnlyForkChain) ForgetHeights() {
	c.forkChain.ForgetHeights()
}

// Exact reproducer for #170: a 1,200-block reorg (fork at 3799, orphaned 3800..4999)
// with a payment 1,100 blocks back (height 3900) on the new branch. The scanner must
// walk back past 1,000 blocks to the true fork point 3799, emit the reorg report with
// ReorgForkHeight=3799, RollbackHeight=3800, and scan/deliver the payment at 3900.
func TestDeepReorgBeyond1000BlocksScansNewBranchPayment(t *testing.T) {
	const (
		tip          = uint32(5000)
		staleFrom    = uint32(3800) // 1,200 blocks orphaned: 3800..4999 (fork at 3799)
		staleTo      = uint32(4999)
		payHeight    = uint32(3900) // 1,100 blocks back from 5000
	)
	for _, useActiveReader := range []bool{true, false} {
		name := "activeChainReader"
		if !useActiveReader {
			name = "headerOnlyFallback"
		}
		t.Run(name, func(t *testing.T) {
			main := &fakeChain{
				tip: tip,
				txs: map[uint32][]*transaction.Transaction{
					payHeight: {payment(script(2))},
				},
			}
			fc := &forkChain{fakeChain: main, staleFrom: staleFrom, staleTo: staleTo}
			var s *scannerService
			if useActiveReader {
				s = New(fc, fc, fc, hashAt(0)).(*scannerService)
			} else {
				ho := &headerOnlyForkChain{forkChain: fc}
				s = New(fc, ho, fc, hashAt(0)).(*scannerService)
			}
			s.Watch(
				WithStartBlock(tip),
				WithWatchItem(&UnspentWatchItem{outputScript: script(2)}),
				WithPersistentWatch(),
				WithLastBlockHash(staleAt(staleTo)),
			)

			rs := pass(t, s)
			if len(rs) < 2 {
				t.Fatalf("expected reorg report + payment report, got %d reports: %+v", len(rs), rs)
			}
			if !rs[0].IsReorg || rs[0].ReorgForkHeight != staleFrom-1 || rs[0].RollbackHeight != staleFrom {
				t.Fatalf("reorg report = %+v, want IsReorg=true fork=%d rollback=%d", rs[0], staleFrom-1, staleFrom)
			}
			if !reportedAt(rs[1:], payHeight) {
				t.Fatalf("payment at %d (1,100 blocks back) was missed: %+v", payHeight, rs)
			}
			if r := s.requestsQueue.peek(); r == nil || r.StartHeight != tip+1 || r.LastBlockHash == nil || !r.LastBlockHash.IsEqual(hashAt(tip)) {
				t.Fatalf("scanner did not advance to tip %d: %+v", tip+1, r)
			}
		})
	}
}

// When the node no longer knows the orphaned branch (ErrBlockNotFound), the scanner
// resumes from the highest still-active kept block anchor (never nextHeight-1000),
// or from the account's birthday when no kept anchor is active.
func TestUnknownOrphanedBranchUsesKeptAnchorsOrBirthday(t *testing.T) {
	t.Run("kept_sparse_anchors_find_active_point_beyond_1000", func(t *testing.T) {
		const (
			tip       = uint32(5000)
			staleFrom = uint32(3800) // fork at 3799 (1,200 blocks deep)
			payHeight = uint32(3900) // 1,100 blocks back
		)
		main := &fakeChain{
			tip: tip,
			txs: map[uint32][]*transaction.Transaction{
				payHeight: {payment(script(5))},
			},
		}
		fc := &forkChain{fakeChain: main, staleFrom: staleFrom, staleTo: 4999, forget: true}
		s := New(fc, fc, fc, hashAt(0)).(*scannerService)
		// Populate scanned history through the normal recordScannedHash path:
		// 0..3799 match active chain, 3800..4999 are the orphaned branch.
		for h := uint32(0); h < staleFrom; h++ {
			s.recordScannedHash(h, *hashAt(h))
		}
		for h := staleFrom; h <= 4999; h++ {
			s.recordScannedHash(h, *staleAt(h))
		}
		s.Watch(
			WithStartBlock(tip),
			WithWatchItem(&UnspentWatchItem{outputScript: script(5)}),
			WithPersistentWatch(),
			WithLastBlockHash(staleAt(4999)),
		)

		rs := pass(t, s)
		if len(rs) < 2 || !rs[0].IsReorg {
			t.Fatalf("expected reorg + payment reports, got %+v", rs)
		}
		// Must resume at or below staleFrom (3800) and strictly above 0 (using kept anchor, not genesis).
		if rs[0].RollbackHeight > staleFrom || rs[0].RollbackHeight == 0 {
			t.Fatalf("expected rollback from active kept anchor in (0, %d], got %d (fork=%d)",
				staleFrom, rs[0].RollbackHeight, rs[0].ReorgForkHeight)
		}
		if rs[0].ReorgForkHeight >= staleFrom {
			t.Fatalf("reorg fork height %d must be strictly below staleFrom %d", rs[0].ReorgForkHeight, staleFrom)
		}
		if !reportedAt(rs[1:], payHeight) {
			t.Fatalf("payment at %d (1,100 blocks back) was missed with forgotten orphaned branch", payHeight)
		}
	})

	t.Run("no_anchors_falls_back_to_birthday_not_1000", func(t *testing.T) {
		const (
			tip       = uint32(5000)
			birthday  = uint32(3200)
			payHeight = uint32(3900)
		)
		main := &fakeChain{
			tip: tip,
			txs: map[uint32][]*transaction.Transaction{
				payHeight: {payment(script(6))},
			},
		}
		fc := &forkChain{fakeChain: main, staleFrom: 3500, staleTo: 4999, forget: true}
		s := New(fc, fc, fc, hashAt(0)).(*scannerService)
		s.SetBirthday(birthday)
		s.Watch(
			WithStartBlock(tip),
			WithWatchItem(&UnspentWatchItem{outputScript: script(6)}),
			WithPersistentWatch(),
			WithLastBlockHash(staleAt(4999)),
		)

		rs := pass(t, s)
		if len(rs) < 2 || !rs[0].IsReorg {
			t.Fatalf("expected reorg + payment reports, got %+v", rs)
		}
		if rs[0].RollbackHeight != birthday || rs[0].ReorgForkHeight != birthday-1 {
			t.Fatalf("expected birthday fallback rollback=%d fork=%d, got rollback=%d fork=%d",
				birthday, birthday-1, rs[0].RollbackHeight, rs[0].ReorgForkHeight)
		}
		if !reportedAt(rs[1:], payHeight) {
			t.Fatalf("payment at %d missed after birthday fallback", payHeight)
		}
	})

	t.Run("all_kept_anchors_above_birthday_orphaned_falls_back_to_birthday", func(t *testing.T) {
		const birthday = uint32(3200)
		fc := &forkChain{fakeChain: &fakeChain{tip: 5000}, staleFrom: 3500, staleTo: 4999, forget: true}
		s := New(fc, fc, fc, hashAt(0)).(*scannerService)
		s.SetBirthday(birthday)
		// Only anchors strictly above birthday (3500..4999) exist and are orphaned:
		// birthday itself is not proven orphaned, so fall back to birthday 3200.
		for h := uint32(3500); h <= 4999; h++ {
			s.recordScannedHash(h, *staleAt(h))
		}
		rb, fh, fHash, isReorg, err := s.walkBackReorg(context.Background(), staleAt(4999), 5000)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if !isReorg || rb != birthday || fh != birthday-1 || fHash != nil {
			t.Fatalf("got (rb=%d fh=%d hash=%v reorg=%v), want (rb=%d fh=%d hash=nil reorg=true)",
				rb, fh, fHash, isReorg, birthday, birthday-1)
		}
	})

	t.Run("birthday_anchor_proven_orphaned_falls_back_to_older_anchor_or_genesis", func(t *testing.T) {
		const birthday = uint32(3200)
		fc := &forkChain{fakeChain: &fakeChain{tip: 5000}, staleFrom: 2500, staleTo: 4999, forget: true}
		s := New(fc, fc, fc, hashAt(0)).(*scannerService)
		s.SetBirthday(birthday)
		// Anchor at birthday 3200 itself is orphaned -> must NOT stop at birthday 3200;
		// with no active anchor below 3200, must fall back to genesis (0).
		for h := birthday; h <= 4999; h++ {
			s.recordScannedHash(h, *staleAt(h))
		}
		rb, fh, fHash, isReorg, err := s.walkBackReorg(context.Background(), staleAt(4999), 5000)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if !isReorg || rb != 0 || fh != 0 || fHash != nil {
			t.Fatalf("proven-orphaned birthday without older anchor: got (rb=%d fh=%d hash=%v reorg=%v), want (0, 0, nil, true)",
				rb, fh, fHash, isReorg)
		}
		// With an active anchor below birthday (at 2000), resumes from 2001 (fork 2000).
		s.SeedAnchors([]BlockAnchor{{Height: 2000, Hash: *hashAt(2000)}})
		rb, fh, fHash, isReorg, err = s.walkBackReorg(context.Background(), staleAt(4999), 5000)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if !isReorg || rb != 2001 || fh != 2000 || fHash == nil || !fHash.IsEqual(hashAt(2000)) {
			t.Fatalf("proven-orphaned birthday with active anchor at 2000: got (rb=%d fh=%d hash=%v reorg=%v), want (2001, 2000, hashAt(2000), true)",
				rb, fh, fHash, isReorg)
		}
	})
}

// Reorgs back to genesis (height 0) or below an account's birthday walk all the
// way to the true fork point without underflowing or missing payments re-mined
// below the birthday on the replacement branch.
func TestReorgToGenesisAndBelowAccountBirthday(t *testing.T) {
	t.Run("reorg_all_the_way_to_genesis", func(t *testing.T) {
		main := &fakeChain{
			tip: 1500,
			txs: map[uint32][]*transaction.Transaction{
				1: {payment(script(1))},
			},
		}
		fc := &forkChain{fakeChain: main, staleFrom: 1, staleTo: 1499}
		s := New(fc, fc, fc, hashAt(0)).(*scannerService)
		s.Watch(
			WithStartBlock(1500),
			WithWatchItem(&UnspentWatchItem{outputScript: script(1)}),
			WithPersistentWatch(),
			WithLastBlockHash(staleAt(1499)),
		)
		rs := pass(t, s)
		if len(rs) < 2 || !rs[0].IsReorg || rs[0].ReorgForkHeight != 0 || rs[0].RollbackHeight != 1 {
			t.Fatalf("expected rollback to height 1 (fork 0), got %+v", rs)
		}
		if !reportedAt(rs[1:], 1) {
			t.Fatalf("payment at height 1 missed after reorg to genesis")
		}
	})

	t.Run("shallow_reorg_below_birthday_detects_remined_payment", func(t *testing.T) {
		// Account created at tip 5000 (birthday=5000), paid at 5001, then reorg forks
		// at 4997 (4998..5001 orphaned) and payment is re-mined at 4999 on the new branch.
		const birthday = uint32(5000)
		main := &fakeChain{
			tip: 5002,
			txs: map[uint32][]*transaction.Transaction{
				4999: {payment(script(3))},
			},
		}
		fc := &forkChain{fakeChain: main, staleFrom: 4998, staleTo: 5001}
		s := New(fc, fc, fc, hashAt(0)).(*scannerService)
		s.SetBirthday(birthday)
		s.Watch(
			WithStartBlock(5002),
			WithWatchItem(&UnspentWatchItem{outputScript: script(3)}),
			WithPersistentWatch(),
			WithLastBlockHash(staleAt(5001)),
		)
		rs := pass(t, s)
		if len(rs) < 2 || !rs[0].IsReorg {
			t.Fatalf("expected reorg + payment reports, got %+v", rs)
		}
		if rs[0].ReorgForkHeight != 4997 || rs[0].RollbackHeight != 4998 {
			t.Fatalf("expected true fork 4997 rollback 4998 (below birthday 5000), got fork=%d rollback=%d",
				rs[0].ReorgForkHeight, rs[0].RollbackHeight)
		}
		if !reportedAt(rs[1:], 4999) {
			t.Fatalf("payment re-mined at 4999 (below birthday 5000) was missed: %+v", rs)
		}
	})

	t.Run("deep_reorg_below_birthday_walks_to_true_fork", func(t *testing.T) {
		const birthday = uint32(3000)
		main := &fakeChain{
			tip: 5000,
			txs: map[uint32][]*transaction.Transaction{
				2600: {payment(script(3))},
			},
		}
		// Fork at 2499 (below birthday 3000): orphaned 2500..4999, payment at 2600.
		fc := &forkChain{fakeChain: main, staleFrom: 2500, staleTo: 4999}
		s := New(fc, fc, fc, hashAt(0)).(*scannerService)
		s.SetBirthday(birthday)
		s.Watch(
			WithStartBlock(5000),
			WithWatchItem(&UnspentWatchItem{outputScript: script(3)}),
			WithPersistentWatch(),
			WithLastBlockHash(staleAt(4999)),
		)
		rs := pass(t, s)
		if len(rs) < 2 || !rs[0].IsReorg {
			t.Fatalf("expected reorg + payment reports, got %+v", rs)
		}
		if rs[0].RollbackHeight != 2500 || rs[0].ReorgForkHeight != 2499 {
			t.Fatalf("expected true fork 2499 rollback 2500, got rollback=%d fork=%d",
				rs[0].RollbackHeight, rs[0].ReorgForkHeight)
		}
		if !reportedAt(rs[1:], 2600) {
			t.Fatalf("payment at 2600 (between fork 2499 and birthday 3000) was missed")
		}
	})

	t.Run("reorg_right_at_birthday_keeps_birthday_as_fork", func(t *testing.T) {
		const birthday = uint32(3000)
		fc := &forkChain{fakeChain: &fakeChain{tip: 5000}, staleFrom: birthday + 1, staleTo: 4999}
		s := New(fc, fc, fc, hashAt(0)).(*scannerService)
		s.SetBirthday(birthday)
		rb, fh, fHash, isReorg, err := s.walkBackReorg(context.Background(), staleAt(4999), 5000)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if !isReorg || rb != birthday+1 || fh != birthday || fHash == nil || !fHash.IsEqual(hashAt(birthday)) {
			t.Fatalf("got (rb=%d fh=%d hash=%v reorg=%v), want (rb=%d fh=%d hash=%s reorg=true)",
				rb, fh, fHash, isReorg, birthday+1, birthday, hashAt(birthday))
		}
	})
}

type malformedHeaderChain struct {
	*fakeChain
	mode string // "self_loop", "non_decreasing", "zero_prev", "bogus_start_height"
}

func (c *malformedHeaderChain) BlockOnActiveChain(_ context.Context, hash chainhash.Hash) (uint32, *chainhash.Hash, bool, error) {
	if h := heightOf(c.fakeChain, &hash); h != ^uint32(0) {
		if h == 0 {
			return 0, nil, true, nil
		}
		return h, hashAt(h - 1), true, nil
	}
	switch c.mode {
	case "self_loop":
		cp := hash
		return 4999, &cp, false, nil
	case "non_decreasing":
		if staleAt(4999).IsEqual(&hash) {
			return 4999, staleAt(4998), false, nil
		}
		// Parent claims same height 4999 -> non-decreasing!
		return 4999, staleAt(4997), false, nil
	case "zero_prev":
		var zero chainhash.Hash
		return 4999, &zero, false, nil
	case "bogus_start_height":
		return 99999999, staleAt(4998), false, nil
	}
	return 0, nil, false, repository.ErrBlockNotFound
}

func (c *malformedHeaderChain) GetBlockHeader(_ context.Context, hash chainhash.Hash) (*block.Header, error) {
	if h := heightOf(c.fakeChain, &hash); h != ^uint32(0) {
		var prev []byte
		if h > 0 {
			prev = hashAt(h - 1).CloneBytes()
		}
		return &block.Header{Height: h, PrevBlockHash: prev}, nil
	}
	switch c.mode {
	case "self_loop":
		return &block.Header{Height: 4999, PrevBlockHash: hash.CloneBytes()}, nil
	case "non_decreasing":
		if staleAt(4999).IsEqual(&hash) {
			return &block.Header{Height: 4999, PrevBlockHash: staleAt(4998).CloneBytes()}, nil
		}
		return &block.Header{Height: 4999, PrevBlockHash: staleAt(4997).CloneBytes()}, nil
	case "zero_prev":
		return &block.Header{Height: 4999, PrevBlockHash: make([]byte, chainhash.HashSize)}, nil
	case "bogus_start_height":
		return &block.Header{Height: 99999999, PrevBlockHash: staleAt(4998).CloneBytes()}, nil
	}
	return nil, repository.ErrBlockNotFound
}

type headerOnlyMalformedChain struct {
	*malformedHeaderChain
}

func (c *headerOnlyMalformedChain) GetBlockHeader(ctx context.Context, h chainhash.Hash) (*block.Header, error) {
	return c.malformedHeaderChain.GetBlockHeader(ctx, h)
}

func (c *headerOnlyMalformedChain) GetBlockHashByHeight(ctx context.Context, h uint32) (*chainhash.Hash, error) {
	return c.malformedHeaderChain.GetBlockHashByHeight(ctx, h)
}

func (c *headerOnlyMalformedChain) ChainTip(ctx context.Context) (*block.Header, error) {
	return c.malformedHeaderChain.ChainTip(ctx)
}

// Malformed or cyclic RPC header responses must terminate cleanly in bounded steps
// and fall back safely to the highest active kept anchor or account birthday.
func TestMalformedAndCyclicHeadersTerminateCleanly(t *testing.T) {
	modes := []string{"self_loop", "non_decreasing", "zero_prev", "bogus_start_height"}
	for _, mode := range modes {
		for _, useActiveReader := range []bool{true, false} {
			name := fmt.Sprintf("%s/active=%v", mode, useActiveReader)
			t.Run(name, func(t *testing.T) {
				mc := &malformedHeaderChain{fakeChain: &fakeChain{tip: 5000}, mode: mode}
				var s *scannerService
				if useActiveReader {
					s = New(mc, mc, mc, hashAt(0)).(*scannerService)
				} else {
					ho := &headerOnlyMalformedChain{malformedHeaderChain: mc}
					s = New(mc, ho, mc, hashAt(0)).(*scannerService)
				}
				s.SetBirthday(2000)

				// Without anchors: falls back cleanly to birthday 2000.
				rb, fh, fHash, isReorg, err := s.walkBackReorg(context.Background(), staleAt(4999), 5000)
				if err != nil {
					t.Fatalf("unexpected err: %v", err)
				}
				if !isReorg || rb != 2000 || fh != 1999 || fHash != nil {
					t.Fatalf("without anchors: got (rb=%d fh=%d hash=%v reorg=%v), want (2000, 1999, nil, true)",
						rb, fh, fHash, isReorg)
				}

				// With an active anchor at 3500: falls back cleanly to 3501 (fork 3500).
				s.SeedAnchors([]BlockAnchor{
					{Height: 3500, Hash: *hashAt(3500)},
					{Height: 4200, Hash: *staleAt(4200)},
				})
				rb, fh, fHash, isReorg, err = s.walkBackReorg(context.Background(), staleAt(4999), 5000)
				if err != nil {
					t.Fatalf("unexpected err with anchors: %v", err)
				}
				if !isReorg || rb != 3501 || fh != 3500 || fHash == nil || !fHash.IsEqual(hashAt(3500)) {
					t.Fatalf("with anchors: got (rb=%d fh=%d hash=%v reorg=%v), want (3501, 3500, hashAt(3500), true)",
						rb, fh, fHash, isReorg)
				}
			})
		}
	}
}

type flakyReorgChain struct {
	*forkChain
	failOnHash map[chainhash.Hash]error
	failOnce   atomic.Int32
}

func (c *flakyReorgChain) BlockOnActiveChain(ctx context.Context, hash chainhash.Hash) (uint32, *chainhash.Hash, bool, error) {
	if err := c.failOnHash[hash]; err != nil {
		return 0, nil, false, err
	}
	if c.failOnce.Add(-1) >= 0 {
		return 0, nil, false, errors.New("rpc connection reset")
	}
	return c.forkChain.BlockOnActiveChain(ctx, hash)
}

// Transient RPC errors during walkback or anchor binary search must fail closed:
// never advance, never silently rewind, never corrupt queued requests, and recover
// cleanly on the next pass once the node responds again.
func TestTransientRPCErrorDuringWalkbackFailsClosed(t *testing.T) {
	t.Run("transient_error_mid_walkback", func(t *testing.T) {
		main := &fakeChain{
			tip: 5000,
			txs: map[uint32][]*transaction.Transaction{
				3900: {payment(script(4))},
			},
		}
		fc := &forkChain{fakeChain: main, staleFrom: 3800, staleTo: 4999}
		flaky := &flakyReorgChain{
			forkChain:  fc,
			failOnHash: map[chainhash.Hash]error{*staleAt(4500): errors.New("temporary rpc timeout")},
		}
		s := New(flaky, flaky, flaky, hashAt(0)).(*scannerService)
		s.Watch(
			WithStartBlock(5000),
			WithWatchItem(&UnspentWatchItem{outputScript: script(4)}),
			WithPersistentWatch(),
			WithLastBlockHash(staleAt(4999)),
		)

		ch := make(chan Report, 100)
		err := s.requestWorker(s.requestsQueue.peek(), ch)
		if err == nil {
			t.Fatal("expected transient RPC error to fail closed")
		}
		close(ch)
		if len(ch) != 0 {
			t.Fatalf("expected no reports on transient error, got %d", len(ch))
		}
		req := s.requestsQueue.peek()
		if req == nil || req.StartHeight != 5000 || req.LastBlockHash == nil || !req.LastBlockHash.IsEqual(staleAt(4999)) {
			t.Fatalf("transient error corrupted queued request: %+v", req)
		}

		// Clear transient error: next pass detects the 1,200-block reorg and scans 3900.
		delete(flaky.failOnHash, *staleAt(4500))
		rs := pass(t, s)
		if len(rs) < 2 || !rs[0].IsReorg || rs[0].ReorgForkHeight != 3799 || rs[0].RollbackHeight != 3800 {
			t.Fatalf("recovery pass reorg report = %+v", rs)
		}
		if !reportedAt(rs[1:], 3900) {
			t.Fatalf("payment at 3900 missed after transient error cleared")
		}
	})

	t.Run("transient_error_during_anchor_fallback", func(t *testing.T) {
		fc := &forkChain{fakeChain: &fakeChain{tip: 5000}, staleFrom: 3800, staleTo: 4999, forget: true}
		flaky := &flakyReorgChain{
			forkChain:  fc,
			failOnHash: map[chainhash.Hash]error{*hashAt(3500): errors.New("rpc unavailable")},
		}
		s := New(flaky, flaky, flaky, hashAt(0)).(*scannerService)
		s.SeedAnchors([]BlockAnchor{{Height: 3500, Hash: *hashAt(3500)}})
		_, _, _, isReorg, err := s.walkBackReorg(context.Background(), staleAt(4999), 5000)
		if err == nil || isReorg {
			t.Fatalf("expected transient error during anchor check to fail closed, got isReorg=%v err=%v", isReorg, err)
		}
	})

	t.Run("scanOne_transient_error_on_second_mismatched_request_leaves_queue_intact", func(t *testing.T) {
		main := &fakeChain{tip: 5005, txs: map[uint32][]*transaction.Transaction{3900: {payment(script(8))}}}
		fc := &forkChain{fakeChain: main, staleFrom: 3800, staleTo: 4999}
		flaky := &flakyReorgChain{
			forkChain:  fc,
			failOnHash: map[chainhash.Hash]error{*staleAt(4998): errors.New("temporary drop")},
		}
		s := New(flaky, flaky, flaky, hashAt(0)).(*scannerService)
		// Base request at 4999 on active chain so the pass walks into 5000 where two
		// mismatched requests wait with different orphaned hashes.
		s.Watch(WithStartBlock(4999), WithWatchItem(&UnspentWatchItem{outputScript: script(1)}), WithPersistentWatch(), WithLastBlockHash(hashAt(4998)))
		s.Watch(WithStartBlock(5000), WithWatchItem(&UnspentWatchItem{outputScript: script(8)}), WithPersistentWatch(), WithLastBlockHash(staleAt(4999)))
		s.Watch(WithStartBlock(5000), WithWatchItem(&UnspentWatchItem{outputScript: script(9)}), WithPersistentWatch(), WithLastBlockHash(staleAt(4998)))

		ch := make(chan Report, 100)
		err := s.requestWorker(s.requestsQueue.peek(), ch)
		if err == nil {
			t.Fatal("expected transient error from second mismatched request")
		}
		close(ch)
		// Verify neither 5000-height request had its StartHeight rewritten before the error.
		var found8, found9 bool
		for _, r := range s.requestsQueue.allRequests() {
			if string(r.Item.Bytes()) == string(script(8)) {
				found8 = true
				if r.StartHeight != 5000 || r.LastBlockHash == nil || !r.LastBlockHash.IsEqual(staleAt(4999)) {
					t.Fatalf("first mismatched request was mutated despite error on second: %+v", r)
				}
			}
			if string(r.Item.Bytes()) == string(script(9)) {
				found9 = true
				if r.StartHeight != 5000 || r.LastBlockHash == nil || !r.LastBlockHash.IsEqual(staleAt(4998)) {
					t.Fatalf("second mismatched request corrupted: %+v", r)
				}
			}
		}
		if !found8 || !found9 {
			t.Fatalf("missing queued requests after transient error: found8=%v found9=%v", found8, found9)
		}
	})
}

// Regression test for behind-the-frontier lower watch on a forgotten orphaned branch:
// when a newly added lower watch (with no LastBlockHash) scans the replacement branch
// up to a higher watch waiting at 5000 with an orphaned LastBlockHash, the lower pass
// must NOT overwrite the frontier's scannedHashes anchors. Otherwise scanOne's
// forgotten-branch fallback would pick an active replacement-branch anchor right below
// 5000 and skip new-branch payments and state retraction below it.
func TestLowerWatchCatchUpDoesNotPoisonForgottenBranchAnchors(t *testing.T) {
	cases := []struct {
		name             string
		forkHeight       uint32
		secondWatchStart uint32
		payHeight        uint32
		birthday         uint32
		populateAnchors  bool
	}{
		{
			name:             "shallow_fork_4989_lower_watch_4988",
			forkHeight:       4989,
			secondWatchStart: 4988,
			payHeight:        4994,
			populateAnchors:  true,
		},
		{
			name:             "deep_fork_3799_lower_watch_3700",
			forkHeight:       3799,
			secondWatchStart: 3700,
			payHeight:        3900,
			populateAnchors:  true,
		},
		{
			name:             "deep_fork_3799_lower_watch_4400_above_fork",
			forkHeight:       3799,
			secondWatchStart: 4400,
			payHeight:        3900,
			populateAnchors:  true,
		},
		{
			name:             "deep_fork_3799_no_prior_anchors_falls_back_to_birthday",
			forkHeight:       3799,
			secondWatchStart: 4988,
			payHeight:        3900,
			birthday:         3200,
			populateAnchors:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const tip = uint32(5000)
			main := &fakeChain{
				tip: tip,
				txs: map[uint32][]*transaction.Transaction{
					tc.payHeight: {payment(script(2))},
				},
			}
			fc := &forkChain{
				fakeChain: main,
				staleFrom: tc.forkHeight + 1,
				staleTo:   tip - 1,
				forget:    true,
			}
			s := New(fc, fc, fc, hashAt(0)).(*scannerService)
			if tc.birthday > 0 {
				s.SetBirthday(tc.birthday)
			}
			if tc.populateAnchors {
				for h := uint32(0); h <= tc.forkHeight; h++ {
					s.recordScannedHash(h, *hashAt(h))
				}
				for h := tc.forkHeight + 1; h < tip; h++ {
					s.recordScannedHash(h, *staleAt(h))
				}
			}

			// Existing watch sits at tip (5000) remembering orphaned block 4999.
			s.Watch(
				WithStartBlock(tip),
				WithWatchItem(&UnspentWatchItem{outputScript: script(2)}),
				WithPersistentWatch(),
				WithLastBlockHash(staleAt(tip-1)),
			)
			// Newly derived address starts lower with no LastBlockHash.
			s.Watch(
				WithStartBlock(tc.secondWatchStart),
				WithWatchItem(&UnspentWatchItem{outputScript: script(9)}),
				WithPersistentWatch(),
			)

			// Pass 1: lower watch scans up to 5000, hits main watch mismatch, emits IsReorg and stops pass.
			rs1 := pass(t, s)
			var reorgRep *Report
			for i := range rs1 {
				if rs1[i].IsReorg {
					reorgRep = &rs1[i]
					break
				}
			}
			if reorgRep == nil {
				t.Fatalf("expected IsReorg report on pass 1, got %+v", rs1)
			}
			if reorgRep.ReorgForkHeight > tc.forkHeight {
				t.Fatalf("reorg fork height %d exceeded true fork %d (lower watch poisoned anchors!)",
					reorgRep.ReorgForkHeight, tc.forkHeight)
			}
			if reorgRep.RollbackHeight > tc.forkHeight+1 {
				t.Fatalf("rollback height %d skipped new-branch blocks after fork %d",
					reorgRep.RollbackHeight, tc.forkHeight)
			}
			if !tc.populateAnchors && reorgRep.RollbackHeight != tc.birthday {
				t.Fatalf("without prior anchors expected birthday fallback %d, got %d",
					tc.birthday, reorgRep.RollbackHeight)
			}

			// Pass 2: both watches rescan from RollbackHeight to tip and see the payment for script(2).
			rs2 := pass(t, s)
			if !reportedAt(rs2, tc.payHeight) {
				t.Fatalf("payment at %d for existing watch was missed after rollback from %d: %+v",
					tc.payHeight, reorgRep.RollbackHeight, rs2)
			}
		})
	}
}

// While a lower watch catches up behind an established higher watch carrying an
// unreconciled LastBlockHash, Checkpoint() must return ok=false so a periodic
// checkpoint save never overwrites the frontier's branch hash with the lower
// pass's replacement-branch hash before the branches are reconciled.
func TestLowerWatchCatchUpDoesNotOverwriteFrontierCheckpoint(t *testing.T) {
	const tip = uint32(5000)
	var sawCheckpointDuringCatchUp atomic.Bool
	var s *scannerService
	main := &fakeChain{
		tip: tip,
		txs: map[uint32][]*transaction.Transaction{},
		onFilter: func(h uint32) {
			if h == 4500 {
				if _, _, ok := s.Checkpoint(); ok {
					sawCheckpointDuringCatchUp.Store(true)
				}
			}
		},
	}
	fc := &forkChain{fakeChain: main, staleFrom: 3800, staleTo: 4999, forget: true}
	s = New(fc, fc, fc, hashAt(0)).(*scannerService)
	s.Watch(
		WithStartBlock(tip),
		WithWatchItem(&UnspentWatchItem{outputScript: script(1)}),
		WithPersistentWatch(),
		WithLastBlockHash(staleAt(tip-1)),
	)
	s.Watch(
		WithStartBlock(4400),
		WithWatchItem(&UnspentWatchItem{outputScript: script(2)}),
		WithPersistentWatch(),
	)

	// Before pass: higher anchored watch sits above 4400 -> Checkpoint() suppressed.
	if _, _, ok := s.Checkpoint(); ok {
		t.Fatal("Checkpoint() returned ok=true while an unresolved higher watch sits above the lower watch")
	}

	// Pass 1 catches up to 5000, detects mismatch, rolls back both watches to 0.
	rs := pass(t, s)
	if sawCheckpointDuringCatchUp.Load() {
		t.Fatal("Checkpoint() returned ok=true mid-catch-up at height 4500 before reconciling with higher watch at 5000")
	}
	if len(rs) == 0 || !rs[0].IsReorg {
		t.Fatalf("expected IsReorg report, got %+v", rs)
	}

	// After rollback, both watches are aligned at 0 -> Checkpoint() works again.
	h, _, ok := s.Checkpoint()
	if !ok || h != 0 {
		t.Fatalf("after rollback expected Checkpoint()=(0, nil, true), got (%d, ok=%v)", h, ok)
	}
}

type hookActiveChain struct {
	*forkChain
	onCheck func(hash chainhash.Hash)
}

func (c *hookActiveChain) BlockOnActiveChain(ctx context.Context, hash chainhash.Hash) (uint32, *chainhash.Hash, bool, error) {
	if c.onCheck != nil {
		c.onCheck(hash)
	}
	return c.forkChain.BlockOnActiveChain(ctx, hash)
}

// Checkpoint() must remain suppressed after scanOne dequeues a conflicting higher
// watch and while walkBackReorg is still in flight, until reorgHook/rollback completes.
func TestLowerWatchWalkbackKeepsCheckpointSuppressed(t *testing.T) {
	const tip = uint32(5000)
	var checkedDuringWalk atomic.Bool
	var sawCheckpointDuringWalk atomic.Bool
	var s *scannerService
	fc := &forkChain{fakeChain: &fakeChain{tip: tip, txs: map[uint32][]*transaction.Transaction{}}, staleFrom: 3800, staleTo: 4999}
	hc := &hookActiveChain{
		forkChain: fc,
		onCheck: func(h chainhash.Hash) {
			if h.IsEqual(staleAt(4500)) {
				checkedDuringWalk.Store(true)
				if _, _, ok := s.Checkpoint(); ok {
					sawCheckpointDuringWalk.Store(true)
				}
			}
		},
	}
	s = New(hc, hc, hc, hashAt(0)).(*scannerService)
	s.Watch(WithStartBlock(tip), WithWatchItem(&UnspentWatchItem{outputScript: script(1)}), WithPersistentWatch(), WithLastBlockHash(staleAt(tip-1)))
	s.Watch(WithStartBlock(4990), WithWatchItem(&UnspentWatchItem{outputScript: script(2)}), WithPersistentWatch())

	rs := pass(t, s)
	if !checkedDuringWalk.Load() {
		t.Fatal("walkBackReorg did not inspect staleAt(4500)")
	}
	if sawCheckpointDuringWalk.Load() {
		t.Fatal("Checkpoint() returned ok=true during scanOne walkBackReorg after higher watch was dequeued")
	}
	if len(rs) == 0 || !rs[0].IsReorg || rs[0].ReorgForkHeight != 3799 {
		t.Fatalf("expected IsReorg fork=3799, got %+v", rs)
	}
}

type twoBranchForkChain struct {
	*fakeChain
	branchAFrom, branchATo uint32 // fork at branchAFrom-1
	branchBFrom, branchBTo uint32 // fork at branchBFrom-1 (shallower than A)
}

func branchBAt(h uint32) *chainhash.Hash {
	x := chainhash.DoubleHashH([]byte(fmt.Sprintf("branch-b block %d", h)))
	return &x
}

func (c *twoBranchForkChain) BlockOnActiveChain(_ context.Context, hash chainhash.Hash) (uint32, *chainhash.Hash, bool, error) {
	if h := heightOf(c.fakeChain, &hash); h != ^uint32(0) {
		if h == 0 {
			return 0, nil, true, nil
		}
		return h, hashAt(h - 1), true, nil
	}
	if h, ok := staleHeightOf(c.branchAFrom, c.branchATo, &hash); ok {
		prev := hashAt(h - 1)
		if h > c.branchAFrom {
			prev = staleAt(h - 1)
		}
		return h, prev, false, nil
	}
	for h := c.branchBFrom; h <= c.branchBTo; h++ {
		if branchBAt(h).IsEqual(&hash) {
			prev := hashAt(h - 1)
			if h > c.branchBFrom {
				prev = branchBAt(h - 1)
			}
			return h, prev, false, nil
		}
	}
	return 0, nil, false, repository.ErrBlockNotFound
}

// A B->C reorg detected on a lower catch-up watch must expand the rollback to
// cover any higher watch still anchored on an older orphaned branch A (forked
// deeper than B->C), never erasing branch A's identity with rollbackTo(4551).
func TestSecondReorgOnLowerWatchExpandsToHigherWatchFork(t *testing.T) {
	const (
		tip       = uint32(5000)
		payHeight = uint32(3900)
	)
	main := &fakeChain{
		tip: tip,
		txs: map[uint32][]*transaction.Transaction{
			payHeight: {payment(script(1))},
		},
	}
	c := &twoBranchForkChain{
		fakeChain:   main,
		branchAFrom: 3800, // branch A forked at 3799
		branchATo:   4999,
		branchBFrom: 4551, // branch B forked at 4550
		branchBTo:   4599,
	}
	s := New(c, c, c, hashAt(0)).(*scannerService)
	// Existing watch A at 5000 on orphaned branch A (fork 3799).
	s.Watch(
		WithStartBlock(tip),
		WithWatchItem(&UnspentWatchItem{outputScript: script(1)}),
		WithPersistentWatch(),
		WithLastBlockHash(staleAt(4999)),
	)
	// Lower watch B at 4600 on orphaned branch B (fork 4550).
	s.Watch(
		WithStartBlock(4600),
		WithWatchItem(&UnspentWatchItem{outputScript: script(2)}),
		WithPersistentWatch(),
		WithLastBlockHash(branchBAt(4599)),
	)

	rs := pass(t, s)
	if len(rs) < 2 || !rs[0].IsReorg {
		t.Fatalf("expected IsReorg + payment reports, got %+v", rs)
	}
	if rs[0].ReorgForkHeight != 3799 || rs[0].RollbackHeight != 3800 {
		t.Fatalf("B->C reorg must expand to higher watch A's fork 3799 (rollback 3800), got fork=%d rollback=%d",
			rs[0].ReorgForkHeight, rs[0].RollbackHeight)
	}
	if !reportedAt(rs[1:], payHeight) {
		t.Fatalf("watch A payment at %d was missed after B->C reorg", payHeight)
	}
}

// When a higher watch sits at 5000 on active branch A (retaining branch A's
// anchors) and a lower watch at 4600 is on a forgotten branch B, the lower
// watch's walkback must NOT consult branch A's anchors at 4598 and skip
// replacement blocks 4400..4598.
func TestLowerWatchForgottenBranchDoesNotUseHigherWatchAnchors(t *testing.T) {
	const (
		tip       = uint32(5000)
		birthday  = uint32(3000)
		payHeight = uint32(4500)
	)
	main := &fakeChain{
		tip: tip,
		txs: map[uint32][]*transaction.Transaction{
			payHeight: {payment(script(2))},
		},
	}
	fc := &forkChain{fakeChain: main, staleFrom: 3800, staleTo: 4999, forget: true}
	s := New(fc, fc, fc, hashAt(0)).(*scannerService)
	s.SetBirthday(birthday)
	// Frontier watch A scanned active branch A up to 4999 (all active anchors).
	for h := birthday; h < tip; h++ {
		s.recordScannedHash(h, *hashAt(h))
	}
	s.Watch(
		WithStartBlock(tip),
		WithWatchItem(&UnspentWatchItem{outputScript: script(1)}),
		WithPersistentWatch(),
		WithLastBlockHash(hashAt(4999)),
	)
	// Lower watch B sits at 4600 on forgotten branch B.
	s.Watch(
		WithStartBlock(4600),
		WithWatchItem(&UnspentWatchItem{outputScript: script(2)}),
		WithPersistentWatch(),
		WithLastBlockHash(staleAt(4599)),
	)

	rs := pass(t, s)
	if len(rs) < 2 || !rs[0].IsReorg {
		t.Fatalf("expected IsReorg + payment reports, got %+v", rs)
	}
	if rs[0].RollbackHeight != birthday {
		t.Fatalf("lower watch on forgotten branch used higher watch's anchor instead of birthday %d: rollback=%d",
			birthday, rs[0].RollbackHeight)
	}
	if !reportedAt(rs[1:], payHeight) {
		t.Fatalf("payment at %d for lower watch was missed", payHeight)
	}
}

// When the chain shrinks below a higher anchored watch (e.g. tip drops from
// 5000 to 4600) while a lower watch catches up from 4400 to 4600, reaching the
// shrunk tip must immediately detect and roll back the higher watch's reorg
// instead of waiting for the chain to regrow past 5000.
func TestLowerWatchReachingShrunkTipDetectsHigherWatchReorg(t *testing.T) {
	const (
		shrunkTip = uint32(4600)
		payHeight = uint32(3900)
	)
	main := &fakeChain{
		tip: shrunkTip,
		txs: map[uint32][]*transaction.Transaction{
			payHeight: {payment(script(1))},
		},
	}
	fc := &forkChain{fakeChain: main, staleFrom: 3800, staleTo: 4999}
	s := New(fc, fc, fc, hashAt(0)).(*scannerService)
	s.Watch(
		WithStartBlock(5000),
		WithWatchItem(&UnspentWatchItem{outputScript: script(1)}),
		WithPersistentWatch(),
		WithLastBlockHash(staleAt(4999)),
	)
	s.Watch(
		WithStartBlock(4400),
		WithWatchItem(&UnspentWatchItem{outputScript: script(2)}),
		WithPersistentWatch(),
	)

	// Pass 1 reaches shrunkTip 4600, validates the higher watch at 5000, and rolls back to 3800.
	rs1 := pass(t, s)
	if len(rs1) == 0 || !rs1[len(rs1)-1].IsReorg || rs1[len(rs1)-1].ReorgForkHeight != 3799 || rs1[len(rs1)-1].RollbackHeight != 3800 {
		t.Fatalf("expected immediate reorg rollback to 3800 (fork 3799) upon reaching shrunk tip, got %+v", rs1)
	}
	// Pass 2 scans 3800..4600 and detects the replacement payment at 3900.
	rs2 := pass(t, s)
	if !reportedAt(rs2, payHeight) {
		t.Fatalf("payment at %d missed after shrunk-tip higher-watch rollback", payHeight)
	}
}

// When an unanchored watch sits above a shrunk chainTip (e.g. WatchNewAddresses
// queued at 4800 while tip shrank to 4700) and a higher anchored watch sits at
// 5000 on an orphaned branch, the pre-loop tip check must detect the reorg,
// roll back immediately, and scan the replacement branch in the same pass.
func TestUnanchoredWatchAboveShrunkTipDetectsHigherWatchReorgImmediately(t *testing.T) {
	const (
		shrunkTip = uint32(4700)
		payHeight = uint32(3900)
	)
	main := &fakeChain{
		tip: shrunkTip,
		txs: map[uint32][]*transaction.Transaction{
			payHeight: {payment(script(1))},
		},
	}
	fc := &forkChain{fakeChain: main, staleFrom: 3800, staleTo: 4999}
	s := New(fc, fc, fc, hashAt(0)).(*scannerService)
	s.caughtUpWait = 5 * time.Millisecond
	// Higher anchored watch on orphaned branch at 5000.
	s.Watch(
		WithStartBlock(5000),
		WithWatchItem(&UnspentWatchItem{outputScript: script(1)}),
		WithPersistentWatch(),
		WithLastBlockHash(staleAt(4999)),
	)
	// Lower unanchored watch at 4800 (> shrunkTip 4700): peek() selects this one first!
	s.Watch(
		WithStartBlock(4800),
		WithWatchItem(&UnspentWatchItem{outputScript: script(2)}),
		WithPersistentWatch(),
	)

	rs := pass(t, s)
	if len(rs) < 2 || !rs[0].IsReorg || rs[0].ReorgForkHeight != 3799 || rs[0].RollbackHeight != 3800 {
		t.Fatalf("expected immediate pre-loop rollback to 3800 (fork 3799) and scan, got %+v", rs)
	}
	if !reportedAt(rs[1:], payHeight) {
		t.Fatalf("payment at %d missed in immediate replacement-branch scan", payHeight)
	}
	if low, ok := s.LowestUnscanned(); !ok || low != shrunkTip+1 {
		t.Fatalf("expected scanner to finish at shrunkTip+1=%d, got (%d, %v)", shrunkTip+1, low, ok)
	}
}

// Equal-tip reorg (higher anchored watch at StartHeight == chainTip.Height + 1)
// must be detected immediately on both the pre-loop path (unanchored watch at
// chainTip+1) and the post-loop path (lower watch catching up to chainTip).
func TestEqualTipReorgDetectedOnPreLoopAndPostLoopPaths(t *testing.T) {
	const (
		tip       = uint32(5000)
		payHeight = uint32(3900)
	)
	t.Run("pre_loop_unanchored_watch_at_tip_plus_one", func(t *testing.T) {
		main := &fakeChain{
			tip: tip,
			txs: map[uint32][]*transaction.Transaction{
				payHeight: {payment(script(1))},
			},
		}
		fc := &forkChain{fakeChain: main, staleFrom: 3800, staleTo: tip}
		s := New(fc, fc, fc, hashAt(0)).(*scannerService)
		s.caughtUpWait = 5 * time.Millisecond
		// Enqueue unanchored watch first so peek() selects it at tip+1 (5001).
		s.Watch(
			WithStartBlock(tip+1),
			WithWatchItem(&UnspentWatchItem{outputScript: script(2)}),
			WithPersistentWatch(),
		)
		s.Watch(
			WithStartBlock(tip+1),
			WithWatchItem(&UnspentWatchItem{outputScript: script(1)}),
			WithPersistentWatch(),
			WithLastBlockHash(staleAt(tip)),
		)

		rs := pass(t, s)
		if len(rs) < 2 || !rs[0].IsReorg || rs[0].ReorgForkHeight != 3799 || rs[0].RollbackHeight != 3800 {
			t.Fatalf("pre-loop equal-tip reorg expected fork=3799 rollback=3800, got %+v", rs)
		}
		if !reportedAt(rs[1:], payHeight) {
			t.Fatalf("payment at %d missed after pre-loop equal-tip reorg", payHeight)
		}
	})

	t.Run("post_loop_lower_watch_catches_up_to_tip", func(t *testing.T) {
		main := &fakeChain{
			tip: tip,
			txs: map[uint32][]*transaction.Transaction{
				payHeight: {payment(script(1))},
			},
		}
		fc := &forkChain{fakeChain: main, staleFrom: 3800, staleTo: tip}
		s := New(fc, fc, fc, hashAt(0)).(*scannerService)
		// Higher watch waits at tip+1 (5001) on orphaned branch.
		s.Watch(
			WithStartBlock(tip+1),
			WithWatchItem(&UnspentWatchItem{outputScript: script(1)}),
			WithPersistentWatch(),
			WithLastBlockHash(staleAt(tip)),
		)
		// Lower watch scans 4990..5000 on replacement branch.
		s.Watch(
			WithStartBlock(4990),
			WithWatchItem(&UnspentWatchItem{outputScript: script(2)}),
			WithPersistentWatch(),
		)

		rs1 := pass(t, s)
		if len(rs1) == 0 || !rs1[len(rs1)-1].IsReorg || rs1[len(rs1)-1].ReorgForkHeight != 3799 || rs1[len(rs1)-1].RollbackHeight != 3800 {
			t.Fatalf("post-loop equal-tip reorg expected fork=3799 rollback=3800, got %+v", rs1)
		}
		rs2 := pass(t, s)
		if !reportedAt(rs2, payHeight) {
			t.Fatalf("payment at %d missed after post-loop equal-tip reorg", payHeight)
		}
	})
}

// lowestCheckpoint() must suppress checkpoint persistence when two requests (or
// a queued request and the in-flight pass) at the SAME lowest height carry
// conflicting non-nil LastBlockHash values.
func TestLowestCheckpointSuppressesSameHeightHashConflict(t *testing.T) {
	q := newScanRequestQueue()
	q.enqueue(newScanRequest(
		WithStartBlock(5000),
		WithWatchItem(&UnspentWatchItem{outputScript: script(1)}),
		WithPersistentWatch(),
		WithLastBlockHash(staleAt(4999)),
	))
	q.enqueue(newScanRequest(
		WithStartBlock(5000),
		WithWatchItem(&UnspentWatchItem{outputScript: script(2)}),
		WithPersistentWatch(),
		WithLastBlockHash(hashAt(4999)),
	))
	if _, _, ok := q.lowestCheckpoint(); ok {
		t.Fatal("lowestCheckpoint() returned ok=true with conflicting LastBlockHash at same height 5000")
	}
	// lowestHeight() must still report 5000 for progress/recovery callers.
	if h, ok := q.lowestHeight(); !ok || h != 5000 {
		t.Fatalf("lowestHeight() = (%d, %v), want (5000, true)", h, ok)
	}

	// Also verify conflict between a queued request and inFlightHash at the same lowest height.
	q2 := newScanRequestQueue()
	q2.enqueue(newScanRequest(
		WithStartBlock(5000),
		WithWatchItem(&UnspentWatchItem{outputScript: script(1)}),
		WithPersistentWatch(),
		WithLastBlockHash(staleAt(4999)),
	))
	q2.setInFlightWithHash(5001, hashAt(4999))
	if _, _, ok := q2.lowestCheckpoint(); ok {
		t.Fatal("lowestCheckpoint() returned ok=true when inFlightHash disagrees with queued request at same height 5000")
	}

	// Agreeing hashes at the same height must still allow checkpoints.
	q3 := newScanRequestQueue()
	q3.enqueue(newScanRequest(
		WithStartBlock(5000),
		WithWatchItem(&UnspentWatchItem{outputScript: script(1)}),
		WithPersistentWatch(),
		WithLastBlockHash(hashAt(4999)),
	))
	q3.setInFlightWithHash(5001, hashAt(4999))
	h, bh, ok := q3.lowestCheckpoint()
	if !ok || h != 5000 || bh == nil || !bh.IsEqual(hashAt(4999)) {
		t.Fatalf("agreeing hashes at height 5000: got (%d, %v, %v), want (5000, hashAt(4999), true)", h, bh, ok)
	}
}

// Scanners far behind the tip read blocks at most SetCatchUpParallel at a time; a scanner
// following the tip never waits for a slot.
func TestCatchingUpIsBounded(t *testing.T) {
	SetCatchUpParallel(2)
	defer SetCatchUpParallel(4)
	var now, most atomic.Int32
	mk := func() *scannerService {
		c := &fakeChain{tip: 300, txs: map[uint32][]*transaction.Transaction{}}
		c.onFilter = func(h uint32) {
			if h+catchUpLag >= 300 {
				return // the last blocks: following the tip, no slot needed
			}
			n := now.Add(1)
			for {
				m := most.Load()
				if n <= m || most.CompareAndSwap(m, n) {
					break
				}
			}
			time.Sleep(200 * time.Microsecond)
			now.Add(-1)
		}
		s := newTestScanner(c)
		watchAll(s, 3)
		return s
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		s := mk()
		wg.Add(1)
		go func() { defer wg.Done(); pass(t, s) }()
	}
	wg.Wait()
	if m := most.Load(); m > 2 || m < 1 {
		t.Fatalf("at most 2 scanners read blocks at once while catching up: %d did", m)
	}

	// every slot taken: a scanner at the tip still scans its new block
	for i := 0; i < 2; i++ {
		catchUp <- struct{}{}
	}
	c := &fakeChain{tip: 300, txs: map[uint32][]*transaction.Transaction{}}
	s := newTestScanner(c)
	s.Watch(WithStartBlock(300), WithWatchItem(&UnspentWatchItem{outputScript: script(1)}), WithPersistentWatch())
	done := make(chan struct{})
	go func() { pass(t, s); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a scanner following the tip waited for a catch-up slot")
	}
}

// the main chain's headers: each block's parent is the block below it
func (c *fakeChain) GetBlockHeader(_ context.Context, hash chainhash.Hash) (*block.Header, error) {
	h := heightOf(c, &hash)
	if h == ^uint32(0) {
		return nil, repository.ErrBlockNotFound
	}
	var prev []byte
	if h > 0 {
		prev = hashAt(h - 1).CloneBytes()
	}
	return &block.Header{Height: h, PrevBlockHash: prev}, nil
}
