package watcher

import "github.com/aejkcs50/seqdex/daemon/internal/seqob/offerstore"

// SteadyFloor is a live-verified explicit-finality horizon anchored atomically
// to the node's active leaf tip (Confirmations == 1). Under Sequentia's
// PosForkView suffix-maximum reporting, a single atomic getblockheader(tipHash)
// response reporting Confirmations == 1, posfinal == true, anchorstatus ==
// "standing", unresolvedconflict == false, chain_operational == true, and
// anchordepth >= RefDepth guarantees that every SHA256-linked ancestor of
// tipHash has posfinal == true, anchorstatus == "standing",
// unresolvedconflict == false, and anchordepth >= RefDepth.
type SteadyFloor struct {
	RefHeight       int64
	RefHash         string
	RefAnchorHeight int64
	RefDepth        int64
	// VerifiedUpTo is the highest active height proven unbroken from previous
	// passes via a hash-linked header walk from tipHash to lastTipHash. Only
	// fills previously verified on that unbroken active chain within the same
	// continuity Epoch at height <= VerifiedUpTo are eligible for steady-horizon
	// skipping.
	VerifiedUpTo int64
	Epoch        uint64
}

// Covers reports whether a previously finalized fill at (height, blockAnchor)
// verified on the same unbroken chain epoch up to verifiedTip remains covered
// by this live steady horizon at anchorHeight for required anchor depth.
func (s SteadyFloor) Covers(height, blockAnchor, verifiedTip int64, verifiedEpoch uint64, required, anchorHeight int64) bool {
	if required < 1 {
		required = 1
	}
	return s.Epoch > 0 &&
		verifiedEpoch == s.Epoch &&
		verifiedTip > 0 &&
		verifiedTip <= s.VerifiedUpTo &&
		height > 0 &&
		height <= s.RefHeight &&
		height <= s.VerifiedUpTo &&
		blockAnchor <= s.RefAnchorHeight &&
		required <= s.RefDepth &&
		anchorHeight-blockAnchor >= required
}

// CoversTipAnchored reports whether a block already proven on tipHash's
// previousblockhash ancestry at (height, blockAnchor) is covered by this
// leaf-tip finality verdict at anchorHeight for required anchor depth.
func (s SteadyFloor) CoversTipAnchored(height, blockAnchor, required, anchorHeight int64) bool {
	if required < 1 {
		required = 1
	}
	return s.RefHash != "" &&
		height > 0 &&
		height <= s.RefHeight &&
		blockAnchor <= s.RefAnchorHeight &&
		required <= s.RefDepth &&
		anchorHeight-blockAnchor >= required
}

// AncestryCursor records an owner-scoped O(1)-memory resumable walk position
// (anchorHash -> curHash@curHeight) proving curHash is an immutable SHA256
// ancestor of anchorHash. Owned exclusively by a single steadyTracker so
// independent consumers sharing one rpcChain cannot interfere with or age out
// each other's cursors.
type AncestryCursor struct {
	AnchorHash string
	CurHash    string
	CurHeight  int64
	lastPass   uint64
}

// SteadyChain is the optional ChainView capability implemented by rpcChain for
// per-block lookups, hash-linked ancestry continuity proofs, and atomic
// leaf-tip explicit-finality probes.
type SteadyChain interface {
	BlockStatus(blockHash string) (TxStatus, error)
	IsAncestor(tipHash string, tipHeight int64, ancHash string, ancHeight int64) (bool, error)
	ExplicitSteadyRef(tipHash string, tipHeight int64, anchor AnchorTip, minDepth int64) (SteadyFloor, bool, error)
}

type resumableSteadyChain interface {
	IsAncestorResumable(tipHash string, tipHeight int64, ancHash string, ancHeight int64, cursor *AncestryCursor) (bool, error)
}

type blockStatusView interface {
	BlockStatus(blockHash string) (TxStatus, error)
}

const (
	maxOwnerCursors        = 4096
	ownerCursorStalePasses = 4
)

// steadyTracker remembers the last verified active tip, continuity epoch, and
// owner-scoped resumable ancestry cursors across passes. Each Watcher and
// Resting follower owns its own steadyTracker exclusively.
type steadyTracker struct {
	epoch         uint64
	passSeq       uint64
	lastTipHash   string
	lastTipHeight int64
	cursors       map[string]*AncestryCursor
	maxCursors    int // test override when > 0
}

func (t *steadyTracker) reset() uint64 {
	t.epoch++
	t.lastTipHash = ""
	t.lastTipHeight = 0
	return t.epoch
}

// beginPass probes the active leaf tip's atomic finality verdict and checks
// hash-linked continuity from the previous pass.
func (t *steadyTracker) beginPass(chain ChainView, tipHash string, tipHeight int64, anchor AnchorTip, anchorKnown bool, minDepth int64) (sf SteadyFloor, steadyOk bool, tipFinal bool, passEpoch uint64) {
	t.passSeq++
	if t.epoch == 0 {
		t.epoch = 1
	}
	sc, ok := chain.(SteadyChain)
	if !ok || !anchorKnown || !anchor.Anchored || anchor.Status != "ok" || tipHash == "" || tipHeight <= 0 {
		return SteadyFloor{}, false, false, t.reset()
	}
	cold := t.lastTipHash == "" || t.lastTipHeight <= 0
	if !cold {
		continuous, err := sc.IsAncestor(tipHash, tipHeight, t.lastTipHash, t.lastTipHeight)
		if err != nil || !continuous {
			t.reset()
			cold = true
		}
	}
	tipFloor, tipOK, err := sc.ExplicitSteadyRef(tipHash, tipHeight, anchor, minDepth)
	if err != nil || !tipOK {
		return SteadyFloor{}, false, false, t.epoch
	}
	if cold {
		return tipFloor, false, true, t.epoch
	}
	tipFloor.VerifiedUpTo = t.lastTipHeight
	tipFloor.Epoch = t.epoch
	return tipFloor, true, true, t.epoch
}

// checkAncestor verifies that ancHash@ancHeight is a SHA256-linked ancestor of
// tipHash@tipHeight, persisting resumable progress in this tracker's own
// cursor map (aged strictly by t.passSeq, immune to shared-rpcChain activity).
func (t *steadyTracker) checkAncestor(sc SteadyChain, tipHash string, tipHeight int64, ancHash string, ancHeight int64) (bool, error) {
	rc, resumable := sc.(resumableSteadyChain)
	if !resumable {
		return sc.IsAncestor(tipHash, tipHeight, ancHash, ancHeight)
	}
	var cur AncestryCursor
	existing, hasExisting := t.cursors[ancHash]
	if hasExisting {
		cur = *existing
	}
	ok, err := rc.IsAncestorResumable(tipHash, tipHeight, ancHash, ancHeight, &cur)
	if err != nil {
		return false, err
	}
	if ok || cur.AnchorHash == "" {
		delete(t.cursors, ancHash)
		return ok, nil
	}
	t.saveCursor(ancHash, cur)
	return false, nil
}

func (t *steadyTracker) saveCursor(ancHash string, cur AncestryCursor) {
	limit := t.maxCursors
	if limit <= 0 {
		limit = maxOwnerCursors
	}
	if t.cursors == nil {
		t.cursors = make(map[string]*AncestryCursor, 16)
	}
	cur.lastPass = t.passSeq
	if existing, ok := t.cursors[ancHash]; ok {
		*existing = cur
		return
	}
	if len(t.cursors) >= limit {
		var evictKey string
		var oldest uint64 = ^uint64(0)
		if t.passSeq > ownerCursorStalePasses {
			cutoff := t.passSeq - ownerCursorStalePasses
			for k, v := range t.cursors {
				if v.lastPass < cutoff && v.lastPass < oldest {
					oldest = v.lastPass
					evictKey = k
				}
			}
		}
		if evictKey == "" {
			return
		}
		delete(t.cursors, evictKey)
	}
	cp := cur
	t.cursors[ancHash] = &cp
}

// endPass verifies that the pass completed on the same live tipHash/tipHeight
// before committing lastTipHash/lastTipHeight. Returns true when tip stability
// is confirmed.
func (t *steadyTracker) endPass(chain ChainView, tipHash string, tipHeight int64, tipHealthy bool) bool {
	if !tipHealthy || chain == nil || tipHash == "" || tipHeight <= 0 {
		t.reset()
		return false
	}
	if _, isSteady := chain.(SteadyChain); !isSteady {
		return true
	}
	endHash, endHeight, err := chain.Tip()
	if err != nil || endHash != tipHash || endHeight != tipHeight {
		t.reset()
		return false
	}
	t.lastTipHash = tipHash
	t.lastTipHeight = tipHeight
	return true
}

// passStatusCache deduplicates TxStatus, BlockStatus, and hash-linked
// tip-ancestry checks within one watcher pass.
type passStatusCache struct {
	chain      ChainView
	bs         blockStatusView
	sc         SteadyChain
	tracker    *steadyTracker
	tipHash    string
	tipHeight  int64
	blocks     map[string]TxStatus
	txs        map[string]TxStatus
	onTipChain map[string]bool
}

func newPassStatusCache(chain ChainView, tracker *steadyTracker, tipHash string, tipHeight int64) *passStatusCache {
	c := &passStatusCache{
		chain:      chain,
		tracker:    tracker,
		tipHash:    tipHash,
		tipHeight:  tipHeight,
		blocks:     make(map[string]TxStatus),
		txs:        make(map[string]TxStatus),
		onTipChain: make(map[string]bool),
	}
	if bs, ok := chain.(blockStatusView); ok {
		c.bs = bs
	}
	if sc, ok := chain.(SteadyChain); ok {
		c.sc = sc
	}
	return c
}

// isAncestorOfTip reports whether blockHash at blockHeight is cryptographically
// linked into tipHash's previousblockhash chain (cached per block per pass).
// Immune to intra-pass ABA reorgs because header previousblockhash links are
// immutable per block hash.
func (c *passStatusCache) isAncestorOfTip(blockHash string, blockHeight int64) bool {
	if c == nil || c.sc == nil || c.tipHash == "" || c.tipHeight <= 0 || blockHash == "" || blockHeight <= 0 || blockHeight > c.tipHeight {
		return false
	}
	if ok, seen := c.onTipChain[blockHash]; seen {
		return ok
	}
	var (
		ok  bool
		err error
	)
	if c.tracker != nil {
		ok, err = c.tracker.checkAncestor(c.sc, c.tipHash, c.tipHeight, blockHash, blockHeight)
	} else {
		ok, err = c.sc.IsAncestor(c.tipHash, c.tipHeight, blockHash, blockHeight)
	}
	if err != nil {
		return false
	}
	c.onTipChain[blockHash] = ok
	return ok
}

func (c *passStatusCache) blockStatus(blockHash string) (TxStatus, error) {
	if ts, ok := c.blocks[blockHash]; ok {
		return ts, nil
	}
	ts, err := c.bs.BlockStatus(blockHash)
	if err != nil {
		return TxStatus{}, err
	}
	c.blocks[blockHash] = ts
	return ts, nil
}

// txStatus returns the current status of txid, consulting knownBlock via
// BlockStatus first when the chain supports it. If knownBlock is still in the
// active chain, txid is cryptographically committed in it and getrawtransaction
// is skipped; if knownBlock left the active chain or BlockStatus errors (e.g.
// evicted/unknown block), falls back to chain.TxStatus to detect re-mining,
// return to mempool, or node RPC failure.
func (c *passStatusCache) txStatus(txid, knownBlock string) (TxStatus, error) {
	if ts, ok := c.txs[txid]; ok {
		return ts, nil
	}
	if knownBlock != "" && c.bs != nil {
		if bs, err := c.blockStatus(knownBlock); err == nil && bs.InChain {
			c.txs[txid] = bs
			return bs, nil
		}
	}
	ts, err := c.chain.TxStatus(txid)
	if err != nil {
		return TxStatus{}, err
	}
	c.txs[txid] = ts
	if ts.InChain && ts.Block != "" {
		c.blocks[ts.Block] = ts
	}
	return ts, nil
}

type interactiveKey struct {
	order offerstore.Key
	txid  string
}

type interactiveMeta struct {
	block         string
	height        int64
	blockAnchor   int64
	verifiedTip   int64
	verifiedEpoch uint64
	final         bool
}
