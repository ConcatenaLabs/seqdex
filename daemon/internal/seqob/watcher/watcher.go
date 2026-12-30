package watcher

import (
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"

	"google.golang.org/protobuf/proto"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offerstore"
	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
)

// ChainView is the read-only node surface the watcher needs. It is deliberately
// small and total so the reconciliation loop can be driven by a fake in tests.
// Every method reads the LIVE tip; there is no cache.
type ChainView interface {
	// Tip returns the current best block hash and height. Used for reorg
	// detection and to prove each pass reads the live tip.
	Tip() (hash string, height int64, err error)
	// Inspect reports the on-chain reality of a covenant outpoint at the current
	// tip. orderSPKHex is the covenant program scriptPubKey and assetADisplay the
	// display (reversed) asset-A id; both let Inspect recognise a re-created
	// remainder covenant output (asset == asset_a, spk == the program, at index
	// 2k+1 for the covenant input's index k in the spender).
	Inspect(txid string, vout uint32, orderSPKHex, assetADisplay string) (CovState, error)
	// TxStatus reports where a transaction stands: in a block of the active
	// chain (its height, anchor and certification), in the mempool, or neither.
	TxStatus(txid string) (TxStatus, error)
	// Anchor reports the tip's Bitcoin anchor height and the node's check of it.
	Anchor() (AnchorTip, error)
}

// CovEntry is one resting covenant offer the watcher must reconcile.
type CovEntry struct {
	Key      offerstore.Key
	Offer    *seqobv1.Offer                   // the signed offer as it rests (its outpoint is outside the signed bytes)
	Terms    *seqobv1.CovenantTerms           // a tapscript order's terms, or nil
	Sim      *seqobv1.SimplicityCovenantTerms // a Simplicity order's terms, or nil
	Round    *seqobv1.RoundOrderTerms         // a round order's terms, or nil
	Gated    *seqobv1.GatedOrderTerms         // a gated order's terms, or nil
	Active   uint64                           // book's current active size (advisory; reconciled to chain)
	ReRested bool                             // F3: current outpoint is a remainder from a prior partial fill, not the original funding
}

// outpoint is where the order rests.
func (c CovEntry) outpoint() (string, uint32) {
	if c.Gated != nil {
		return c.Gated.GetCovenantTxid(), c.Gated.GetCovenantVout()
	}
	if c.Round != nil {
		return c.Round.GetCovenantTxid(), c.Round.GetCovenantVout()
	}
	if c.Sim != nil {
		return c.Sim.GetCovenantTxid(), c.Sim.GetCovenantVout()
	}
	return c.Terms.GetCovenantTxid(), c.Terms.GetCovenantVout()
}

// BookController is the covenant-aware subset of the relay's book the watcher
// drives. offerstore.Store implements it (via the storeBook adapter). These are
// distinct from RemoveByMaker (which deliberately never evicts covenant offers on
// a maker disconnect); the watcher removes covenants only on CHAIN evidence.
type BookController interface {
	// SnapshotCovenants returns every resting covenant offer to reconcile.
	SnapshotCovenants() []CovEntry
	// ReconcileLive sets a resting covenant order's active size to its on-chain
	// UTXO value (idempotent; also re-opens a fill that never confirmed).
	ReconcileLive(k offerstore.Key, active uint64) error
	// Repoint points a covenant order at an outpoint holding size atoms: the
	// remainder a partial fill rested again (reRested true), or, when a fill is
	// undone, where the order rested before it. Its terms are unchanged.
	Repoint(k offerstore.Key, txid string, vout uint32, size uint64, reRested bool) error
	// RemoveFilled removes a covenant order whose full fill is final (FILLED).
	RemoveFilled(k offerstore.Key, spenderTxid string) error
	// RemoveRefunded removes a covenant order its maker took back through
	// REFUND once that spend is final (EXPIRED, no trade).
	RemoveRefunded(k offerstore.Key, spenderTxid string) error
	// HoldForSpend hides a covenant order from matching while its spend is
	// unconfirmed, or confirmed and not yet final. A later pass re-opens it if
	// the spend drops or removes/re-rests it as the spend settles.
	HoldForSpend(k offerstore.Key, spenderTxid string) error
	// RemoveGhost removes a covenant order whose funding UTXO is gone at the tip
	// (reorg / never-confirmed): maps to OFFER_STATUS_UTXO_INVALIDATED.
	RemoveGhost(k offerstore.Key, reason string) error
	// HoldGhost hides (does NOT remove) a RE-RESTED covenant order whose remainder
	// outpoint is gone: a Bitcoin reorg may have undone the fill, so keep the entry
	// so a later pass can re-open it if the fill re-confirms (F3, reversible).
	HoldGhost(k offerstore.Key, reason string) error
	// Reopen puts back an order a final fill removed, when that fill is undone.
	Reopen(o *seqobv1.Offer, active uint64) error
	// RecordFill records a covenant fill and the trade it makes.
	RecordFill(f offerstore.CovenantFill, resting *seqobv1.Offer)
	// UpdateFill moves a recorded fill on: its finality, or undone (which
	// retracts its trade).
	UpdateFill(f offerstore.CovenantFill)
	// SetAnchorConfs shows the anchor depth of an order's settling transaction
	// on its status.
	SetAnchorConfs(k offerstore.Key, depth uint32)
}

// Logger is the minimal logging surface (satisfied by *log.Logger).
type Logger interface {
	Printf(format string, v ...interface{})
}

type nopLogger struct{}

func (nopLogger) Printf(string, ...interface{}) {}

// DefaultFinalAnchorDepth is the Bitcoin blocks that must bury a fill's anchor
// before the relay calls it final, as the Arca specification's finality rule
// counts them; an offer's min_anchor_depth raises it for that offer.
const DefaultFinalAnchorDepth = 2

// Watcher reconciles the relay's covenant book to the node's current tip, and
// keeps the record of every covenant fill it sees in a block.
type Watcher struct {
	chain ChainView
	book  BookController
	log   Logger

	finalDepth int64
	rounds     RoundSource
	now        func() time.Time

	onMedianTime  func(int64)
	lastTipHash   string
	lastTipHeight int64

	// tracks holds, per order, the fills the watcher has recorded, oldest
	// first: each spent the outpoint the one before it rested the order at.
	// A fill's block can leave the chain at any depth (an anchor reorg), so a
	// fill stays tracked, final or not, while its record is held.
	tracks map[offerstore.Key]*track

	// gatedTail holds delisted gated orders whose coins the watcher keeps
	// following unlisted until expiry is final (so fills mined during the
	// last-minute delist margin still reach /fills and /trades).
	gatedTail map[offerstore.Key]*gatedFollow

	// poolTracks holds, per side of a pool, the moves the pool follower has
	// recorded, oldest first (pools.go).
	poolTracks map[offerstore.Key][]*poolStep

	// steady tracks active-chain continuity and a live-verified explicit-finality
	// horizon so already-final fills at height <= RefHeight skip redundant RPCs.
	steady steadyTracker

	// interactiveMeta remembers per-fill block/anchor verification metadata for
	// followInteractive across passes.
	interactiveMeta map[interactiveKey]*interactiveMeta
}

// gatedFollow tracks a delisted gated order's live coin until its expiry is
// final on chain (or a final full fill/refund retires it).
type gatedFollow struct {
	entry          CovEntry
	pendingDelist  bool // past-cutoff undo restored original outpoint while RemoveGatedExpired failed
	pendingRestore bool // pre-cutoff undo failed Reopen/Repoint; retry restoration until cutoff
	needsReopen    bool // entry was removed on finality and Reopen itself failed; safe to retry Reopen
	superseded     bool // canonical predecessor superseded by a relisted alias; never compete for tail ownership
	fromUndo       bool // tail created by post-cutoff undo rather than live delist/sweep; yields to swept successors
	expirySeen     bool
	expiryBlock    string
	expiryHeight   int64
	expiryAnchor   int64
	expiryAnchored bool
}

// step is one fill (or refund) of one order the watcher has seen in a block.
type step struct {
	prevTxid     string
	prevVout     uint32
	prevSize     uint64
	prevReRested bool
	prevOffer    *seqobv1.Offer // the order as it rested before this spend

	spender    string
	k          uint32
	refund     bool
	partial    bool
	unlisted   bool // recorded after the gated order was already delisted from the book
	alias      bool // spend already attributed to another key; drives book state & reorg restore without duplicating fill records
	superseded bool // a relisted key took an alias for this spend; never compete for post-cutoff tail ownership on undo
	required   int64

	record  offerstore.CovenantFill
	held    bool // HoldForSpend succeeded for this listed non-partial spend
	final   bool
	removed bool // the order left the book when this step became final

	block         string
	height        int64
	blockAnchor   int64
	verifiedTip   int64
	verifiedEpoch uint64
}

type track struct {
	steps    []*step
	delisted bool // gated order was delisted at cutoff; undo must restore to gatedTail, never Reopen
}

// maxTrackedSteps bounds what the watcher keeps; past it, the oldest final
// steps of orders that left the book are dropped first.
const maxTrackedSteps = 20000

// New builds a Watcher over a chain view and a book controller.
func New(chain ChainView, book BookController, log Logger) *Watcher {
	if log == nil {
		log = nopLogger{}
	}
	return &Watcher{
		chain:           chain,
		book:            book,
		log:             log,
		finalDepth:      DefaultFinalAnchorDepth,
		now:             time.Now,
		tracks:          map[offerstore.Key]*track{},
		gatedTail:       map[offerstore.Key]*gatedFollow{},
		interactiveMeta: map[interactiveKey]*interactiveMeta{},
	}
}

func (w *Watcher) nowTime() time.Time {
	if w.now != nil {
		return w.now()
	}
	return time.Now()
}

// SetFinalAnchorDepth sets the anchor depth a fill needs to be final (at least
// 1; an offer's min_anchor_depth raises it for that offer).
func (w *Watcher) SetFinalAnchorDepth(d int64) {
	if d < 1 {
		d = 1
	}
	w.finalDepth = d
}

// SetRounds names the Arca operators whose rounds the watcher recognises.
func (w *Watcher) SetRounds(r RoundSource) { w.rounds = r }

// SetMedianTimeHandler registers a tip clock update before the watcher starts.
func (w *Watcher) SetMedianTimeHandler(fn func(int64)) { w.onMedianTime = fn }

// Stats summarises one reconciliation pass.
type Stats struct {
	Scanned     int
	Live        int
	PartialFill int
	Filled      int
	Final       int
	Undone      int
	Pending     int
	Ghost       int
	Errors      int
	ReorgSeen   bool
}

// ReconcileOnce runs one full reconciliation pass: read the live tip, check
// every fill already recorded against it (final, still waiting, or undone),
// then classify each resting covenant offer against the current UTXO set and
// drive the book. It is safe to call repeatedly on a ticker.
func (w *Watcher) ReconcileOnce() (Stats, error) {
	var st Stats

	tipHash, tipHeight, err := w.chain.Tip()
	if err != nil {
		return st, fmt.Errorf("read tip: %w", err)
	}
	if m, ok := w.chain.(interface{ TipMedianTime() (int64, error) }); ok && w.onMedianTime != nil {
		// Keep the last known tip time through transient RPC failures.
		if mtp, err := m.TipMedianTime(); err == nil && mtp > 0 {
			w.onMedianTime(mtp)
		}
	}
	// Reorg / rollback detection. Every pass reconciles against the live UTXO set
	// regardless (so a vanished funding UTXO is caught as GHOST anyway); tracking
	// the tip lets us log the event and know a re-scan is warranted. Anchoring
	// supremacy is enforced by the NODE (it reorgs when Bitcoin reorgs); we only
	// consume its resulting tip.
	if w.lastTipHash != "" && tipHash != w.lastTipHash {
		if tipHeight <= w.lastTipHeight {
			st.ReorgSeen = true
			w.log.Printf("watcher: reorg/rollback detected (was %s@%d, now %s@%d); re-scanning all covenant outpoints",
				short(w.lastTipHash), w.lastTipHeight, short(tipHash), tipHeight)
		}
	}
	w.lastTipHash, w.lastTipHeight = tipHash, tipHeight

	anchor, aerr := w.chain.Anchor()
	if aerr != nil {
		st.Errors++
		w.log.Printf("watcher: read anchor: %v; no fill becomes final this pass", aerr)
	}

	// 0. Drain gated orders swept by offerstore.SweepExpired BEFORE recheck and
	// SnapshotCovenants so:
	//   - an undo in step 1 always overwrites a drained stale remainder with the
	//     restored pre-spend outpoint (never the reverse), and
	//   - a sweep occurring after SnapshotCovenants stays queued for the next pass
	//     instead of being discarded by an earlier snapshot.
	if dg, ok := w.book.(interface{ DrainExpiredGated() []CovEntry }); ok {
		w.ingestDrainedGated(dg.DrainExpiredGated())
	}

	pass := newPassStatusCache(w.chain, &w.steady, tipHash, tipHeight)
	steady, steadyOk, _, passEpoch := w.steady.beginPass(w.chain, tipHash, tipHeight, anchor, aerr == nil, w.finalDepth)

	// 1. The fills already recorded: still in the chain (and final yet?), or undone.
	for k, tr := range w.tracks {
		w.recheckPass(k, tr, tipHeight, passEpoch, anchor, aerr == nil, pass, steady, steadyOk, &st)
	}

	// 1b. The interactive fills the relay recorded: their transactions' standing.
	w.followInteractive(tipHeight, passEpoch, anchor, aerr == nil, pass, steady, steadyOk, &st)

	// 2. The resting orders.
	if st.ReorgSeen {
		// On a tip rollback, re-verify expiry finality on every unlisted gated tail.
		for _, gf := range w.gatedTail {
			gf.expirySeen = false
		}
	}
	var covs []CovEntry
	if ab, ok := w.book.(interface {
		SnapshotCovenantsAndDrainExpiredGated() ([]CovEntry, []CovEntry)
	}); ok {
		var lateDrained []CovEntry
		covs, lateDrained = ab.SnapshotCovenantsAndDrainExpiredGated()
		w.ingestDrainedGated(lateDrained)
	} else {
		// Catch any sweep that occurred between Step 0 and Step 2 without
		// touching sweeps occurring after SnapshotCovenants.
		if dg, ok := w.book.(interface{ DrainExpiredGated() []CovEntry }); ok {
			w.ingestDrainedGated(dg.DrainExpiredGated())
		}
		covs = w.book.SnapshotCovenants()
	}
	inBook := make(map[offerstore.Key]bool, len(covs))
	presentInSnapshot := make(map[offerstore.Key]bool, len(covs))
	liveOutpoints := make(map[string]offerstore.Key, len(covs))
	liveOfferByOp := make(map[string]CovEntry, len(covs))
	restoredLive := make(map[string]CovEntry)
	for i, c := range covs {
		presentInSnapshot[c.Key] = true
		if gf, exists := w.gatedTail[c.Key]; exists && (gf.pendingDelist || gf.pendingRestore) {
			if gf.pendingRestore {
				if c.Gated != nil && medianNow(w.chain, w.nowTime()) >= offer.GatedDelistAt(c.Gated) {
					gf.pendingRestore = false
					gf.pendingDelist = true
					if tr := w.tracks[c.Key]; tr != nil {
						tr.delisted = true
					}
				} else {
					txid, vout := gf.entry.outpoint()
					if otherCovSupersedesOutpoint(covs, c.Key, gf.entry.Offer, txid, vout) {
						// A newer same-maker live listing already owns this funding coin;
						// retire the stale predecessor instead of duplicating liquidity.
						gf.pendingRestore = false
						gf.needsReopen = false
						gf.pendingDelist = true
						gf.superseded = true
					} else {
						// Keep Active=0 on Repoint; Step 2's Inspect -> ReconcileLive
						// activates liquidity only once the restored coin is confirmed live.
						if err := w.book.Repoint(c.Key, txid, vout, 0, gf.entry.ReRested); err != nil {
							st.Errors++
							_ = w.book.ReconcileLive(c.Key, 0)
							continue
						}
						restored := cloneCovEntry(gf.entry)
						restored.Active = 0
						covs[i] = restored
						delete(w.gatedTail, c.Key)
						inBook[c.Key] = true
						op := fmt.Sprintf("%s:%d", txid, vout)
						liveOutpoints[op] = c.Key
						liveOfferByOp[op] = restored
						restoredLive[op] = restored
						continue
					}
				}
			}
			// Undo already restored the authoritative pre-spend outpoint while
			// RemoveGatedExpired transiently failed; retry delisting and keep
			// the tail entry authoritative instead of falling back to the stale
			// book listing.
			if w.delistGated(c.Key, &st) {
				gf.pendingDelist = false
				if gf.superseded {
					delete(w.gatedTail, c.Key)
				}
			}
			continue
		}
		inBook[c.Key] = true
		delete(w.gatedTail, c.Key) // live listing is authoritative if key returned to book
		txid, vout := c.outpoint()
		op := fmt.Sprintf("%s:%d", txid, vout)
		liveOutpoints[op] = c.Key
		liveOfferByOp[op] = c
	}
	// If a pendingDelist entry is no longer present in SnapshotCovenants (e.g.
	// swept by offerstore.SweepExpired or never reopened), clear pendingDelist
	// so retirement is never blocked. For pendingRestore on an absent entry,
	// retry Reopen+Repoint while before cutoff, or fall back to unlisted tail.
	for k, gf := range w.gatedTail {
		if gf.pendingDelist && !presentInSnapshot[k] {
			gf.pendingDelist = false
			if gf.superseded {
				delete(w.gatedTail, k)
				continue
			}
		}
		if gf.pendingRestore && !presentInSnapshot[k] {
			if gf.entry.Gated != nil && medianNow(w.chain, w.nowTime()) >= offer.GatedDelistAt(gf.entry.Gated) {
				gf.pendingRestore = false
				gf.needsReopen = false
				if tr := w.tracks[k]; tr != nil {
					tr.delisted = true
				}
				continue
			}
			if !gf.needsReopen {
				// Entry left the book before cutoff outside the watcher
				// (e.g. maker cancel); do not resurrect it onto the live book.
				delete(w.gatedTail, k)
				continue
			}
			txid, vout := gf.entry.outpoint()
			if otherCovSupersedesOutpoint(covs, k, gf.entry.Offer, txid, vout) {
				// A newer same-maker live listing already owns this funding coin;
				// do not reopen a duplicate predecessor.
				delete(w.gatedTail, k)
				continue
			}
			// Reopen with 0 active size so a subsequent Repoint failure never
			// exposes uninspected or spent liquidity on the live book.
			if err := w.book.Reopen(gf.entry.Offer, 0); err != nil {
				if errors.Is(err, offerstore.ErrOutpointListed) &&
					(otherCovSupersedesOutpoint(covs, k, gf.entry.Offer, txid, vout) ||
						w.otherLiveBookSupersedesOutpoint(k, gf.entry.Offer, txid, vout)) {
					delete(w.gatedTail, k)
					continue
				}
				st.Errors++
				continue
			}
			gf.needsReopen = false
			// Keep Active=0 on Repoint; Step 2's Inspect -> ReconcileLive
			// activates liquidity only once the restored coin is confirmed live.
			if err := w.book.Repoint(k, txid, vout, 0, gf.entry.ReRested); err != nil {
				st.Errors++
				continue
			}
			restored := cloneCovEntry(gf.entry)
			restored.Active = 0
			covs = append(covs, restored)
			inBook[k] = true
			delete(w.gatedTail, k)
			op := fmt.Sprintf("%s:%d", txid, vout)
			liveOutpoints[op] = k
			liveOfferByOp[op] = restored
			restoredLive[op] = restored
		}
	}

	// Before Step 2 inspects live listings, ensure a lower-precedence live
	// listing (rival maker or older same-maker offer) never overrides a
	// watcher-followed restored tail (including one still in pendingRestore
	// after a transient Reopen/Repoint error) OR an entry just restored via
	// pendingRestore (which may have atomically evicted that rival from the
	// live store after covs was captured).
	for _, c := range covs {
		if !inBook[c.Key] {
			continue
		}
		txid, vout := c.outpoint()
		op := fmt.Sprintf("%s:%d", txid, vout)
		if owner, ok := restoredLive[op]; ok && owner.Key != c.Key && !offerSupersedes(c.Key, c.Offer, owner.Key, owner.Offer) {
			inBook[c.Key] = false
			liveOutpoints[op] = owner.Key
			liveOfferByOp[op] = owner
			if c.Gated != nil {
				w.delistGated(c.Key, &st)
			} else if err := w.book.RemoveGhost(c.Key, "superseded by authoritative gated order"); err != nil {
				_ = w.book.ReconcileLive(c.Key, 0)
			}
			continue
		}
		for tk, tgf := range w.gatedTail {
			if tk == c.Key || tgf == nil || tgf.superseded {
				continue
			}
			tt, tv := tgf.entry.outpoint()
			if tt != txid || tv != vout {
				continue
			}
			if !offerSupersedes(c.Key, c.Offer, tk, tgf.entry.Offer) {
				inBook[c.Key] = false
				if liveOutpoints[op] == c.Key {
					delete(liveOutpoints, op)
					delete(liveOfferByOp, op)
				}
				if c.Gated != nil {
					w.delistGated(c.Key, &st)
				} else if err := w.book.RemoveGhost(c.Key, "superseded by authoritative gated order"); err != nil {
					_ = w.book.ReconcileLive(c.Key, 0)
				}
				break
			}
		}
	}

	// 2b (prep). Deduplicate unlisted gated tails persistently so two tail
	// entries sharing an outpoint never double-attribute a spend across passes,
	// applying followLocked/claimLocked precedence per outpoint BEFORE unified
	// inspection so live and swept offers inspect in strict precedence order.
	tailKeys := make([]offerstore.Key, 0, len(w.gatedTail))
	for k := range w.gatedTail {
		tailKeys = append(tailKeys, k)
	}
	sort.Slice(tailKeys, func(i, j int) bool {
		if tailKeys[i].MakerPubkey != tailKeys[j].MakerPubkey {
			return tailKeys[i].MakerPubkey < tailKeys[j].MakerPubkey
		}
		return tailKeys[i].OfferID < tailKeys[j].OfferID
	})
	tailOwnerByOp := make(map[string]offerstore.Key, len(tailKeys))
	skipDupTail := make(map[offerstore.Key]bool)
	for _, k := range tailKeys {
		gf := w.gatedTail[k]
		if gf == nil || gf.superseded {
			continue
		}
		txid, vout := gf.entry.outpoint()
		op := fmt.Sprintf("%s:%d", txid, vout)
		if liveKey, dup := liveOutpoints[op]; dup && liveKey != k && !w.lastStepSuperseded(liveKey) {
			if lo, hasOffer := liveOfferByOp[op]; hasOffer && offerSupersedes(k, gf.entry.Offer, liveKey, lo.Offer) {
				delete(liveOutpoints, op)
				delete(liveOfferByOp, op)
			} else {
				w.retireSupersededTail(k)
				skipDupTail[k] = true
				continue
			}
		}
		if owner, dup := tailOwnerByOp[op]; dup && owner != k {
			if tailOutranks(k, gf, owner, w.gatedTail[owner]) {
				w.retireSupersededTail(owner)
				skipDupTail[owner] = true
				tailOwnerByOp[op] = k
			} else {
				w.retireSupersededTail(k)
				skipDupTail[k] = true
			}
			continue
		}
		tailOwnerByOp[op] = k
	}

	// Build a single precedence-ordered inspection list across BOTH live
	// listings (Step 2) and unlisted gated tails (Step 2b) so a newer
	// same-maker offer (even if already swept into gatedTail with no tracked
	// ancestry yet) ALWAYS inspects its upstream outpoint before an older
	// same-maker listing/tail on a downstream remainder can attribute fill2.
	type inspectItem struct {
		key    offerstore.Key
		cov    CovEntry
		isTail bool
	}
	type failedOfferRef struct {
		key   offerstore.Key
		offer *seqobv1.Offer
	}
	hasFailedSuperseding := func(failed []failedOfferRef, k offerstore.Key, o *seqobv1.Offer) bool {
		for _, f := range failed {
			if offerSupersedes(f.key, f.offer, k, o) {
				return true
			}
		}
		return false
	}

	items := make([]inspectItem, 0, len(covs)+len(tailKeys))
	for _, c := range covs {
		items = append(items, inspectItem{key: c.Key, cov: c, isTail: false})
	}
	for _, k := range tailKeys {
		gf := w.gatedTail[k]
		if gf == nil || gf.superseded || gf.pendingRestore || skipDupTail[k] || inBook[k] {
			continue
		}
		items = append(items, inspectItem{key: k, cov: gf.entry, isTail: true})
	}
	origReRested := func(it inspectItem) bool {
		if tr := w.tracks[it.key]; tr != nil && len(tr.steps) > 0 {
			return tr.steps[0].prevReRested
		}
		return it.cov.ReRested
	}
	sort.Slice(items, func(i, j int) bool {
		ci, cj := items[i].cov.Offer.GetCreatedAtUnix(), items[j].cov.Offer.GetCreatedAtUnix()
		if ci != cj {
			return ci > cj
		}
		ri, rj := origReRested(items[i]), origReRested(items[j])
		if ri != rj {
			return !ri
		}
		if items[i].isTail != items[j].isTail {
			return !items[i].isTail
		}
		if items[i].key.MakerPubkey != items[j].key.MakerPubkey {
			return items[i].key.MakerPubkey < items[j].key.MakerPubkey
		}
		return items[i].key.OfferID < items[j].key.OfferID
	})

	handledTail := make(map[offerstore.Key]bool)
	// failedHigher records higher-precedence same-maker offers that either
	// remain unresolved in pendingRestore, hit a transient chain/store error
	// in this pass, or just advanced onto a newly discovered partial-fill
	// remainder whose downstream chain has not been inspected yet. Any
	// lower-precedence same-maker offer defers inspection until upstream
	// ownership resolves cleanly.
	var failedHigher []failedOfferRef
	for tk, tgf := range w.gatedTail {
		if tgf != nil && !tgf.superseded && tgf.pendingRestore {
			failedHigher = append(failedHigher, failedOfferRef{key: tk, offer: tgf.entry.Offer})
		}
	}
	st.Scanned = len(covs)
	for _, item := range items {
		if !item.isTail {
			c := item.cov
			if !inBook[c.Key] {
				continue // pendingDelist tail entry takes precedence over stale listing
			}
			if w.spentWhole(c.Key) {
				continue // spent whole; held until that spend is final, and watched in step 1
			}
			tx0, v0 := c.outpoint()
			op0 := fmt.Sprintf("%s:%d", tx0, v0)
			if w.lastStepSuperseded(c.Key) || w.otherTailSupersedesOutpoint(c.Key, c.Offer, op0) || w.otherTrackSupersedesOutpoint(c.Key, c.Offer, op0, inBook) || otherLiveSupersedesOutpoint(c.Key, c.Offer, op0, liveOutpoints, liveOfferByOp) {
				// A higher-precedence same-maker successor already superseded c's
				// track or already owns c's current outpoint; never inspect c's
				// stale remainder, just retire/delist it.
				handledTail[c.Key] = true
				inBook[c.Key] = false
				if liveOutpoints[op0] == c.Key {
					delete(liveOutpoints, op0)
					delete(liveOfferByOp, op0)
				}
				if c.Gated != nil {
					if w.delistGated(c.Key, &st) {
						delete(w.gatedTail, c.Key)
					} else {
						w.gatedTail[c.Key] = &gatedFollow{entry: cloneCovEntry(c), pendingDelist: true, superseded: true}
					}
				} else if err := w.book.RemoveGhost(c.Key, "superseded by newer same-maker offer"); err != nil {
					_ = w.book.ReconcileLive(c.Key, 0)
				}
				continue
			}
			pastDelist := c.Gated != nil && medianNow(w.chain, w.nowTime()) >= offer.GatedDelistAt(c.Gated)
			if w.hasPendingSupersedingAncestor(c.Key, c.Offer, c, covs, inBook) || (c.Gated != nil && hasFailedSuperseding(failedHigher, c.Key, c.Offer)) {
				// A higher-precedence same-maker listing/tail is still at an
				// ancestor outpoint OR failed a transient chain/store RPC earlier
				// in this pass; defer inspecting c's remainder until upstream
				// ownership resolves cleanly.
				if pastDelist {
					handledTail[c.Key] = true
					if w.delistGated(c.Key, &st) {
						inBook[c.Key] = false
						if liveOutpoints[op0] == c.Key {
							delete(liveOutpoints, op0)
							delete(liveOfferByOp, op0)
						}
						if w.lastStepSuperseded(c.Key) {
							delete(w.gatedTail, c.Key)
						} else {
							w.gatedTail[c.Key] = &gatedFollow{entry: cloneCovEntry(c)}
						}
					}
				}
				continue
			}
			exp, err := c.expect()
			if err != nil {
				st.Errors++
				failedHigher = append(failedHigher, failedOfferRef{key: c.Key, offer: c.Offer})
				w.log.Printf("watcher: %s/%s: derive expected program: %v", c.Key.MakerPubkey, c.Key.OfferID, err)
				if pastDelist {
					handledTail[c.Key] = true
					if w.delistGated(c.Key, &st) {
						inBook[c.Key] = false
						if liveOutpoints[op0] == c.Key {
							delete(liveOutpoints, op0)
							delete(liveOfferByOp, op0)
						}
						if w.lastStepSuperseded(c.Key) {
							delete(w.gatedTail, c.Key)
						} else {
							w.gatedTail[c.Key] = &gatedFollow{entry: cloneCovEntry(c)}
						}
					}
				}
				continue
			}
			txid, vout := c.outpoint()
			op := fmt.Sprintf("%s:%d", txid, vout)
			clearLive := func() {
				inBook[c.Key] = false
				if liveOutpoints[op] == c.Key {
					delete(liveOutpoints, op)
					delete(liveOfferByOp, op)
				}
			}
			state, err := w.chain.Inspect(txid, vout, exp.OrderSPKHex, exp.AssetADisplay)
			if err != nil {
				st.Errors++
				failedHigher = append(failedHigher, failedOfferRef{key: c.Key, offer: c.Offer})
				w.log.Printf("watcher: %s/%s: inspect %s:%d: %v", c.Key.MakerPubkey, c.Key.OfferID, txid, vout, err)
				if pastDelist {
					handledTail[c.Key] = true
					if w.delistGated(c.Key, &st) {
						clearLive()
						if w.lastStepSuperseded(c.Key) {
							delete(w.gatedTail, c.Key)
						} else {
							w.gatedTail[c.Key] = &gatedFollow{entry: cloneCovEntry(c)}
						}
					}
				}
				continue
			}
			v := Classify(state, exp)
			// A gated order stops resting at its expiry less the margin, by the
			// later of the clock and the chain's median time, but we inspect and
			// apply any confirmed spend FIRST so a fill mined around or after the
			// delist cut-off is never lost, and we keep following the coin unlisted
			// until expiry is final.
			if pastDelist {
				handledTail[c.Key] = true
				if v.State == StatePartialFill || v.State == StateFilled {
					if v.State == StatePartialFill {
						st.PartialFill++
					} else {
						st.Filled++
					}
					rem, hasRem, err := w.recordSpend(c, state, anchor, aerr == nil, false, liveOutpoints, liveOfferByOp)
					if err != nil {
						st.Errors++
						failedHigher = append(failedHigher, failedOfferRef{key: c.Key, offer: c.Offer})
						w.log.Printf("watcher: %s/%s apply %s: %v", c.Key.MakerPubkey, c.Key.OfferID, v.State, err)
						if hasRem {
							// The partial fill was already recorded; keep following its
							// authoritative remainder even if the book mutation failed
							// (e.g. concurrent SweepExpired).
							if w.delistGated(c.Key, &st) {
								clearLive()
								if tr := w.tracks[c.Key]; tr != nil && len(tr.steps) > 0 {
									tr.steps[len(tr.steps)-1].unlisted = true
								}
								w.gatedTail[c.Key] = &gatedFollow{entry: rem}
							}
						} else if w.lastStepSuperseded(c.Key) {
							if w.delistGated(c.Key, &st) {
								clearLive()
								delete(w.gatedTail, c.Key)
							}
						} else if !w.spentWhole(c.Key) && w.delistGated(c.Key, &st) {
							clearLive()
							w.gatedTail[c.Key] = &gatedFollow{entry: cloneCovEntry(c)}
						}
						continue
					}
					if hasRem {
						// Partial fill past delist: record it, delist the remainder
						// from the live book, and keep following the remainder coin
						// unlisted until expiry is final. Also defer lower-precedence
						// same-maker offers in this pass so multi-hop remainders
						// settle upstream-first.
						failedHigher = append(failedHigher, failedOfferRef{key: c.Key, offer: c.Offer})
						if w.delistGated(c.Key, &st) {
							clearLive()
							if tr := w.tracks[c.Key]; tr != nil && len(tr.steps) > 0 {
								tr.steps[len(tr.steps)-1].unlisted = true
							}
							w.gatedTail[c.Key] = &gatedFollow{entry: rem}
						}
					} else if w.lastStepSuperseded(c.Key) {
						if w.delistGated(c.Key, &st) {
							clearLive()
							delete(w.gatedTail, c.Key)
						}
					} else if !w.spentWhole(c.Key) {
						// Spend left the block between Inspect and TxStatus: delist
						// now and keep following unlisted.
						if w.delistGated(c.Key, &st) {
							clearLive()
							w.gatedTail[c.Key] = &gatedFollow{entry: cloneCovEntry(c)}
						}
					} else {
						clearLive()
						delete(w.gatedTail, c.Key)
					}
					continue
				}
				if v.State == StateUnconfirmedSpend {
					st.Pending++
				}
				if w.delistGated(c.Key, &st) {
					clearLive()
					if w.lastStepSuperseded(c.Key) {
						delete(w.gatedTail, c.Key)
					} else {
						w.gatedTail[c.Key] = &gatedFollow{entry: cloneCovEntry(c)}
					}
				}
				continue
			}
			if ok, advanced := w.apply(c, v, state, anchor, aerr == nil, &st, liveOutpoints, liveOfferByOp); c.Gated != nil && (!ok || advanced) {
				failedHigher = append(failedHigher, failedOfferRef{key: c.Key, offer: c.Offer})
			}
			continue
		}

		// Unlisted gated tail item.
		k := item.key
		gf, ok := w.gatedTail[k]
		if !ok || gf.superseded || gf.pendingRestore || skipDupTail[k] || handledTail[k] || inBook[k] {
			continue
		}
		if w.spentWhole(k) {
			if tr := w.tracks[k]; tr != nil && len(tr.steps) > 0 && tr.steps[len(tr.steps)-1].final {
				w.retireGatedTail(k)
			}
			continue
		}
		tx0, v0 := gf.entry.outpoint()
		op0 := fmt.Sprintf("%s:%d", tx0, v0)
		if w.lastStepSuperseded(k) || w.otherTailSupersedesOutpoint(k, gf.entry.Offer, op0) || w.otherTrackSupersedesOutpoint(k, gf.entry.Offer, op0, inBook) || otherLiveSupersedesOutpoint(k, gf.entry.Offer, op0, liveOutpoints, liveOfferByOp) {
			w.retireSupersededTail(k)
			continue
		}
		if w.hasPendingSupersedingAncestor(k, gf.entry.Offer, gf.entry, covs, inBook) || hasFailedSuperseding(failedHigher, k, gf.entry.Offer) {
			continue
		}
		c := gf.entry
		txid, vout := c.outpoint()
		exp, err := c.expect()
		if err != nil {
			st.Errors++
			failedHigher = append(failedHigher, failedOfferRef{key: k, offer: c.Offer})
			w.log.Printf("watcher: %s/%s (unlisted): derive expected program: %v", k.MakerPubkey, k.OfferID, err)
			if w.gatedExpiryFinal(gf, tipHash, tipHeight, anchor, aerr == nil) {
				delete(w.gatedTail, k)
			}
			continue
		}
		state, err := w.chain.Inspect(txid, vout, exp.OrderSPKHex, exp.AssetADisplay)
		if err != nil {
			st.Errors++
			failedHigher = append(failedHigher, failedOfferRef{key: k, offer: c.Offer})
			w.log.Printf("watcher: %s/%s (unlisted): inspect %s:%d: %v", k.MakerPubkey, k.OfferID, txid, vout, err)
			continue
		}
		v := Classify(state, exp)
		switch v.State {
		case StatePartialFill, StateFilled:
			if v.State == StatePartialFill {
				st.PartialFill++
			} else {
				st.Filled++
			}
			rem, hasRem, err := w.recordSpend(c, state, anchor, aerr == nil, true, liveOutpoints, liveOfferByOp)
			if err != nil {
				st.Errors++
				failedHigher = append(failedHigher, failedOfferRef{key: k, offer: c.Offer})
				w.log.Printf("watcher: %s/%s (unlisted) apply %s: %v", k.MakerPubkey, k.OfferID, v.State, err)
				continue
			}
			if hasRem {
				gf.entry = rem
				failedHigher = append(failedHigher, failedOfferRef{key: k, offer: c.Offer})
			} else if w.spentWhole(k) && w.tracks[k].steps[len(w.tracks[k].steps)-1].final {
				w.retireGatedTail(k)
			}
		case StateUnconfirmedSpend:
			st.Pending++
		default:
			if w.gatedExpiryFinal(gf, tipHash, tipHeight, anchor, aerr == nil) {
				w.retireGatedTail(k)
			}
		}
	}
	// 3. The pools, when the book lists them.
	if pb, ok := w.book.(PoolBook); ok {
		w.reconcilePools(pb, tipHeight, passEpoch, anchor, aerr == nil, pass, steady, steadyOk, &st)
	}
	w.prune()
	w.steady.endPass(w.chain, tipHash, tipHeight, aerr == nil)
	return st, nil
}

// Run reconciles every interval until stop is closed. Errors from a pass are
// logged, not fatal (a transient node hiccup must not tear down the watcher).
func (w *Watcher) Run(interval time.Duration, stop <-chan struct{}) {
	// Reconcile once immediately so the book converges without waiting a tick.
	if _, err := w.ReconcileOnce(); err != nil {
		w.log.Printf("watcher: initial pass: %v", err)
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if _, err := w.ReconcileOnce(); err != nil {
				w.log.Printf("watcher: pass: %v", err)
			}
		}
	}
}

// finality measures a transaction in a block: its anchor depth, whether its
// block is certified, and whether that makes it final at `required`. On an
// anchored chain the depth is the tip's anchor height less the block's, and
// nothing is final while the node has not checked the tip's anchor against
// Bitcoin ("ok"). A chain without anchors (a test chain) counts its own blocks
// above the fill instead.
func finality(ts TxStatus, a AnchorTip, anchorKnown bool, required int64) (depth int64, certified, final bool) {
	certified = !ts.CertPresent || ts.Certified
	if !anchorKnown {
		return 0, certified, false
	}
	if a.Anchored {
		depth = a.Height - ts.BlockAnchor
		if depth < 0 {
			depth = 0
		}
		// Both the height difference and any reported burial must suffice.
		if ts.HeaderDepth != nil && *ts.HeaderDepth < depth {
			depth = *ts.HeaderDepth
		}
		return depth, certified, certified && a.Status == "ok" && depth >= required
	}
	depth = ts.Confirmations - 1
	return depth, certified, certified && depth >= required
}

func (w *Watcher) required(o *seqobv1.Offer) int64 {
	r := w.finalDepth
	if d := int64(o.GetMinAnchorDepth()); d > r {
		r = d
	}
	return r
}

// recheck walks an order's recorded fills, oldest first: each still in a block
// of the active chain is measured again (and finalised, removing the order
// once a full fill or a refund is final); the first that is not undoes itself
// and every fill after it, and the order rests again where it rested before.
func (w *Watcher) recheck(k offerstore.Key, tr *track, a AnchorTip, anchorKnown bool, st *Stats) {
	w.recheckPass(k, tr, 0, 0, a, anchorKnown, newPassStatusCache(w.chain, nil, "", 0), SteadyFloor{}, false, st)
}

func (w *Watcher) recheckPass(k offerstore.Key, tr *track, tipHeight int64, passEpoch uint64, a AnchorTip, anchorKnown bool, pass *passStatusCache, steady SteadyFloor, steadyOk bool, st *Stats) {
	for i, s := range tr.steps {
		if steadyOk && s.final && (s.removed || s.partial || i < len(tr.steps)-1) && steady.Covers(s.height, s.blockAnchor, s.verifiedTip, s.verifiedEpoch, s.required, a.Height) {
			continue
		}
		ts, err := pass.txStatus(s.spender, s.block)
		if err != nil {
			s.verifiedTip = 0
			s.verifiedEpoch = 0
			st.Errors++
			w.log.Printf("watcher: %s/%s: status of %s: %v", k.MakerPubkey, k.OfferID, short(s.spender), err)
			return
		}
		if !ts.InChain {
			why := "its transaction left the active chain"
			if ts.InMempool {
				why = "its block left the active chain (its transaction is in the mempool again)"
			}
			w.undo(k, tr, i, why, st)
			return
		}
		s.block = ts.Block
		s.height = ts.Height
		s.blockAnchor = ts.BlockAnchor
		if passEpoch > 0 && ts.Height > 0 && ts.Height <= tipHeight && pass.isAncestorOfTip(ts.Block, ts.Height) {
			s.verifiedTip = tipHeight
			s.verifiedEpoch = passEpoch
		} else {
			s.verifiedTip = 0
			s.verifiedEpoch = 0
		}
		depth, certified, final := finality(ts, a, anchorKnown, s.required)
		if !s.refund && !s.alias {
			rec := s.record
			rec.Block, rec.Height, rec.Certified, rec.AnchorDepth = ts.Block, ts.Height, certified, depth
			rec.State = offerstore.FillConfirmed
			if final || (s.final && !anchorKnown) {
				rec.State = offerstore.FillFinal
			}
			if rec.Block != s.record.Block || rec.Certified != s.record.Certified || rec.AnchorDepth != s.record.AnchorDepth || rec.State != s.record.State {
				w.book.UpdateFill(rec)
				s.record = rec
			}
		}
		if i == len(tr.steps)-1 && depth >= 0 && !s.unlisted {
			w.book.SetAnchorConfs(k, uint32(depth))
		}
		if final && !s.final {
			s.final = true
			if !s.alias {
				st.Final++
				w.log.Printf("watcher: %s/%s fill %s:%d FINAL (certified, anchor depth %d >= %d)", k.MakerPubkey, k.OfferID, short(s.spender), s.k, depth, s.required)
			}
		} else if !final && anchorKnown && s.final {
			s.final = false
		}
		if final && i == len(tr.steps)-1 && !s.partial && !s.removed {
			if s.unlisted {
				s.removed = true
				w.retireGatedTail(k)
			} else {
				var err error
				if s.refund {
					err = w.book.RemoveRefunded(k, s.spender)
				} else {
					err = w.book.RemoveFilled(k, s.spender)
				}
				if err != nil {
					st.Errors++
				} else {
					s.removed = true
					w.retireGatedTail(k)
				}
			}
		}
		if !s.removed && i == len(tr.steps)-1 && !s.partial && !s.unlisted && !s.held {
			if err := w.book.HoldForSpend(k, s.spender); err != nil {
				st.Errors++
				if s.prevOffer != nil && s.prevOffer.GetGatedOrder() != nil {
					_ = w.book.ReconcileLive(k, 0)
				}
			} else {
				s.held = true
			}
		}
	}
}

// undo marks steps i.. undone, newest first, and puts the order back where it
// rested before step i. When a canonical (non-alias) step is undone, any
// cross-key alias step referencing the same spend is undone in lockstep so an
// alias can never outlive its canonical fill record.
func (w *Watcher) undo(k offerstore.Key, tr *track, i int, why string, st *Stats) {
	removed := false
	hadUnlisted := false
	var undoneCanonical []*step
	for j := len(tr.steps) - 1; j >= i; j-- {
		s := tr.steps[j]
		removed = removed || s.removed
		hadUnlisted = hadUnlisted || s.unlisted
		if s.alias {
			continue
		}
		undoneCanonical = append(undoneCanonical, s)
		st.Undone++
		if s.refund {
			w.log.Printf("watcher: %s/%s refund %s UNDONE: %s", k.MakerPubkey, k.OfferID, short(s.spender), why)
			continue
		}
		rec := s.record
		rec.State, rec.Reason = offerstore.FillUndone, why
		w.book.UpdateFill(rec)
		w.log.Printf("watcher: %s/%s fill %s:%d UNDONE: %s", k.MakerPubkey, k.OfferID, short(s.spender), s.k, why)
	}
	first := tr.steps[i]
	tr.steps = tr.steps[:i]
	// Scope supersession strictly to the outpoint being restored (`first`), so
	// a superseded descendant step (e.g. a relisted remainder) never suppresses
	// restoration of an unrelated ancestor outpoint during a deep reorg.
	firstSuperseded := first.superseded
	for _, cs := range undoneCanonical {
		for ok, otr := range w.tracks {
			if ok == k || otr == nil {
				continue
			}
			for idx, os := range otr.steps {
				if os.alias && os.prevTxid == cs.prevTxid && os.prevVout == cs.prevVout && os.spender == cs.spender && os.k == cs.k {
					w.undo(ok, otr, idx, why, st)
					if cs == first && offerSupersedes(ok, os.prevOffer, k, first.prevOffer) {
						firstSuperseded = true
					}
					break
				}
			}
		}
	}
	w.restoreAfterUndo(k, tr, first, removed, hadUnlisted, firstSuperseded, st)
}

func (w *Watcher) restoreAfterUndo(k offerstore.Key, tr *track, first *step, removed, hadUnlisted, cascadedToAlias bool, st *Stats) {
	existing, inTail := w.gatedTail[k]
	if inTail && existing.pendingRestore && first.prevOffer != nil && first.prevOffer.GetGatedOrder() != nil &&
		medianNow(w.chain, w.nowTime()) < offer.GatedDelistAt(first.prevOffer.GetGatedOrder()) {
		// Still before cutoff while an earlier pre-cutoff undo awaits book
		// restoration: preserve the newly restored outpoint with pendingRestore
		// and fromUndo so cutoff transitions retain watcher-followed precedence.
		restored := repointCovEntry(first.prevOffer, k, first.prevTxid, first.prevVout, first.prevSize, first.prevReRested)
		w.gatedTail[k] = &gatedFollow{entry: restored, pendingRestore: true, needsReopen: existing.needsReopen || removed, fromUndo: true}
		return
	}
	inDelistedTail := inTail && !existing.pendingRestore
	if first.prevOffer != nil && first.prevOffer.GetGatedOrder() != nil &&
		(first.unlisted || hadUnlisted || tr.delisted || inDelistedTail || medianNow(w.chain, w.nowTime()) >= offer.GatedDelistAt(first.prevOffer.GetGatedOrder())) {
		tr.delisted = true
		pendingDelist := inDelistedTail && existing.pendingDelist
		if !first.unlisted && !removed && !inDelistedTail {
			if !w.delistGated(k, st) {
				pendingDelist = true
			}
		}
		origOp := fmt.Sprintf("%s:%d", first.prevTxid, first.prevVout)
		superseded := cascadedToAlias || (!inDelistedTail && w.otherTailSupersedesOutpoint(k, first.prevOffer, origOp))
		if superseded && !pendingDelist {
			// A surviving higher-precedence same-maker successor already owns
			// this coin; do not insert a competing tail for the predecessor.
			delete(w.gatedTail, k)
			return
		}
		restored := repointCovEntry(first.prevOffer, k, first.prevTxid, first.prevVout, first.prevSize, first.prevReRested)
		w.gatedTail[k] = &gatedFollow{entry: restored, pendingDelist: pendingDelist, superseded: superseded, fromUndo: true}
		return
	}
	if first.prevOffer != nil && first.prevOffer.GetGatedOrder() != nil &&
		(cascadedToAlias || w.otherLiveBookSupersedesOutpoint(k, first.prevOffer, first.prevTxid, first.prevVout)) {
		// A relisted successor already owns this funding coin; never reopen or
		// repoint duplicate liquidity onto it, and retire any stale remainder listing.
		if !removed {
			if !w.delistGated(k, st) {
				restored := repointCovEntry(first.prevOffer, k, first.prevTxid, first.prevVout, first.prevSize, first.prevReRested)
				w.gatedTail[k] = &gatedFollow{entry: restored, pendingDelist: true, superseded: true}
				return
			}
		}
		delete(w.gatedTail, k)
		return
	}
	bookFailed := false
	reopenFailed := false
	if removed && first.prevOffer != nil {
		openSize := first.prevSize
		if first.prevOffer.GetGatedOrder() != nil {
			// Reopen gated orders with 0 active size so a subsequent Repoint
			// failure never exposes uninspected or replacement-spent liquidity.
			openSize = 0
		}
		if err := w.book.Reopen(first.prevOffer, openSize); err != nil {
			if first.prevOffer.GetGatedOrder() != nil &&
				errors.Is(err, offerstore.ErrOutpointListed) &&
				w.otherLiveBookSupersedesOutpoint(k, first.prevOffer, first.prevTxid, first.prevVout) {
				delete(w.gatedTail, k)
				return
			}
			bookFailed = true
			reopenFailed = true
			st.Errors++
			w.log.Printf("watcher: %s/%s reopen after undo: %v", k.MakerPubkey, k.OfferID, err)
		}
	}
	if !reopenFailed {
		repointSize := first.prevSize
		if first.prevOffer != nil && first.prevOffer.GetGatedOrder() != nil {
			// Keep gated restored liquidity at 0 until Step 2 inspects the coin
			// and confirms it is still unspent via ReconcileLive.
			repointSize = 0
		}
		if err := w.book.Repoint(k, first.prevTxid, first.prevVout, repointSize, first.prevReRested); err != nil {
			bookFailed = true
			st.Errors++
			if first.prevOffer != nil && first.prevOffer.GetGatedOrder() != nil {
				// Deactivate any stale listing independently while pendingRestore
				// retries the outpoint restoration.
				_ = w.book.ReconcileLive(k, 0)
			}
		}
	}
	if bookFailed && first.prevOffer != nil && first.prevOffer.GetGatedOrder() != nil {
		restored := repointCovEntry(first.prevOffer, k, first.prevTxid, first.prevVout, first.prevSize, first.prevReRested)
		w.gatedTail[k] = &gatedFollow{entry: restored, pendingRestore: true, needsReopen: reopenFailed, fromUndo: true}
	}
}

func (w *Watcher) apply(c CovEntry, v Verdict, state CovState, a AnchorTip, anchorKnown bool, st *Stats, liveOutpoints map[string]offerstore.Key, liveOfferByOp map[string]CovEntry) (bool, bool) {
	k := c.Key
	var err error
	var advanced bool
	switch v.State {
	case StateLive:
		st.Live++
		if v.LiveSize != c.Active {
			w.log.Printf("watcher: %s/%s LIVE; reconciling active %d -> %d (on-chain)", k.MakerPubkey, k.OfferID, c.Active, v.LiveSize)
		}
		err = w.book.ReconcileLive(k, v.LiveSize)
	case StatePartialFill, StateFilled:
		if v.State == StatePartialFill {
			st.PartialFill++
		} else {
			st.Filled++
		}
		var rem CovEntry
		var hasRem bool
		rem, hasRem, err = w.recordSpend(c, state, a, anchorKnown, false, liveOutpoints, liveOfferByOp)
		advanced = hasRem
		if err == nil && hasRem && liveOutpoints != nil && liveOfferByOp != nil {
			rt, rv := rem.outpoint()
			remOp := fmt.Sprintf("%s:%d", rt, rv)
			liveOutpoints[remOp] = k
			liveOfferByOp[remOp] = rem
		}
	case StateUnconfirmedSpend:
		st.Pending++
		w.log.Printf("watcher: %s/%s spend %s unconfirmed; holding pending", k.MakerPubkey, k.OfferID, short(v.SpenderTxid))
		err = w.book.HoldForSpend(k, v.SpenderTxid)
		if err != nil && c.Gated != nil {
			_ = w.book.ReconcileLive(k, 0)
		}
	case StateGhost:
		st.Ghost++
		// F3 / anchoring supremacy: a Ghost is a funding UTXO gone at the tip. For an ORIGINAL funding
		// (never re-rested) that means it never really existed (never-confirmed / reorged-away before any
		// fill) — remove it. But for a RE-RESTED order the gone outpoint is a remainder from a prior
		// partial fill, and its disappearance most likely means a Bitcoin reorg UNDID that fill; the
		// earlier outpoint is (or will be) restored. Permanently invalidating it would violate Principle 1
		// (the trade the reorg erased should un-happen, not the order). So HOLD it (hidden, reversible):
		// if the reorg heals and the fill re-confirms, a later pass sees the remainder again and re-opens it.
		if c.ReRested {
			w.log.Printf("watcher: %s/%s GHOST of a re-rested remainder — %s; HOLDING (reorg may restore the fill), not invalidating", k.MakerPubkey, k.OfferID, v.Reason)
			err = w.book.HoldGhost(k, v.Reason)
		} else {
			w.log.Printf("watcher: %s/%s GHOST — %s; removing (anchoring supremacy: UTXO gone at tip)", k.MakerPubkey, k.OfferID, v.Reason)
			err = w.book.RemoveGhost(k, v.Reason)
		}
	}
	if err != nil {
		st.Errors++
		w.log.Printf("watcher: %s/%s apply %s: %v", k.MakerPubkey, k.OfferID, v.State, err)
		return false, advanced
	}
	return true, advanced
}

// recordSpend records a confirmed spend of an order's outpoint: a fill (its
// record read from the spender's outputs, its trade, and the order resting
// again at 2k+1 or held until the fill is final) or a refund (held, then
// removed, with no trade). When unlisted is true, the order was already
// delisted from the book (a gated order in its post-delist tail) so book
// listing mutations are skipped while fill records are still recorded and
// updated to finality. If the spend leaves a trackable remainder coin, it
// returns the repointed CovEntry and true.
func (w *Watcher) recordSpend(c CovEntry, state CovState, a AnchorTip, anchorKnown bool, unlisted bool, liveOutpoints map[string]offerstore.Key, liveOfferByOp map[string]CovEntry) (CovEntry, bool, error) {
	k := c.Key
	prevTxid, prevVout := c.outpoint()
	sp := state.Spender
	if sp == nil {
		if !unlisted && c.Gated != nil {
			_ = w.book.ReconcileLive(k, 0)
		}
		return CovEntry{}, false, fmt.Errorf("spender %s of %s:%d not decoded", short(state.SpenderTxid), prevTxid, prevVout)
	}
	// Same-key idempotency FIRST so an existing step (including an alias step
	// retrying a transient book error) is never duplicated.
	if tr := w.tracks[k]; tr != nil {
		for _, prev := range tr.steps {
			if prev.prevTxid == prevTxid && prev.prevVout == prevVout && prev.spender == sp.Txid && prev.k == sp.Input {
				if prev.superseded {
					if !unlisted {
						if c.Gated != nil {
							if gb, ok := w.book.(interface{ RemoveGatedExpired(offerstore.Key) error }); ok && gb.RemoveGatedExpired(k) == nil {
								prev.removed = true
								delete(w.gatedTail, k)
							} else {
								_ = w.book.ReconcileLive(k, 0)
								w.gatedTail[k] = &gatedFollow{entry: cloneCovEntry(c), pendingDelist: true, superseded: true}
							}
						} else if err := w.book.RemoveGhost(k, "superseded alias"); err == nil {
							prev.removed = true
						} else {
							_ = w.book.ReconcileLive(k, 0)
						}
					} else {
						w.retireSupersededTail(k)
					}
					return CovEntry{}, false, nil
				}
				if prev.partial {
					rem := repointCovEntry(c.Offer, k, sp.Txid, sp.Input*2+1, prev.record.Remainder, true)
					if !unlisted {
						size := prev.record.Remainder
						if c.Gated != nil {
							// Keep Active=0 until chain inspection confirms the remainder unspent.
							size = 0
						}
						if err := w.book.Repoint(k, sp.Txid, sp.Input*2+1, size, true); err != nil {
							if c.Gated != nil {
								_ = w.book.ReconcileLive(k, 0)
							}
							return rem, true, err
						}
					}
					return rem, true, nil
				}
				return CovEntry{}, false, nil
			}
		}
	}
	// Cross-key idempotency: another key ok already attributed this exact
	// spend (e.g. cancel+relist race or staggered sweep handoff). Never
	// duplicate the fill record, but attach an alias step to k so remainder
	// handoffs, reorg restoration, and hold/removal retries stay intact.
	for ok, otr := range w.tracks {
		if ok == k || otr == nil {
			continue
		}
		for _, prev := range otr.steps {
			if prev.prevTxid == prevTxid && prev.prevVout == prevVout && prev.spender == sp.Txid && prev.k == sp.Input {
				return w.recordAliasSpend(c, prev, sp, a, anchorKnown, unlisted, liveOutpoints, liveOfferByOp)
			}
		}
	}
	locked := sp.PrevValue
	r, err := c.readFill(sp, locked)
	if err != nil {
		if !unlisted && c.Gated != nil {
			_ = w.book.ReconcileLive(k, 0)
		}
		return CovEntry{}, false, err
	}
	ts, err := w.chain.TxStatus(sp.Txid)
	if err != nil {
		if !unlisted && c.Gated != nil {
			_ = w.book.ReconcileLive(k, 0)
		}
		return CovEntry{}, false, err
	}
	if !ts.InChain {
		if unlisted {
			return CovEntry{}, false, nil // left the block between two calls; next pass sees it
		}
		if err := w.book.HoldForSpend(k, sp.Txid); err != nil {
			if c.Gated != nil {
				_ = w.book.ReconcileLive(k, 0)
			}
			return CovEntry{}, false, err
		}
		return CovEntry{}, false, nil
	}
	// A legacy (pre-issuance-guard) partial fill is recorded for history, but
	// its unguarded remainder is not repointed onto the live book: hold it for
	// spend so it retires cleanly once final instead of failing the guarded
	// script check on the next pass.
	repoint := r.Partial && !r.Legacy
	s := &step{
		prevTxid: prevTxid, prevVout: prevVout, prevSize: locked,
		prevReRested: c.ReRested, prevOffer: c.Offer,
		spender: sp.Txid, k: sp.Input, refund: r.Refund, partial: repoint, unlisted: unlisted, required: w.required(c.Offer),
	}
	tr := w.tracks[k]
	if tr == nil {
		tr = &track{}
		w.tracks[k] = tr
	}
	depth, certified, final := finality(ts, a, anchorKnown, s.required)
	var remEntry CovEntry
	if r.Refund {
		w.log.Printf("watcher: %s/%s taken back by its maker in %s (not its FILL leaf); held until final, then removed with no trade", k.MakerPubkey, k.OfferID, short(sp.Txid))
		tr.steps = append(tr.steps, s)
		if !unlisted {
			if err := w.book.HoldForSpend(k, sp.Txid); err != nil {
				if c.Gated != nil {
					_ = w.book.ReconcileLive(k, 0)
				}
				return CovEntry{}, false, err
			}
			s.held = true
		}
	} else {
		if r.Disagrees != "" {
			w.log.Printf("watcher: %s/%s fill %s: the chain took what the leaf, as this relay reads it, refuses (%s); recording the outputs as they are", k.MakerPubkey, k.OfferID, short(sp.Txid), r.Disagrees)
		}
		rec := offerstore.CovenantFill{
			Order: k, Pair: c.Offer.GetPair(), Txid: sp.Txid, Input: sp.Input,
			Spent:  fmt.Sprintf("%s:%d", prevTxid, prevVout),
			Locked: locked, Filled: r.Filled, Remainder: r.Remainder,
			Credit: r.Credit, Rest: r.Rest, Gap: r.Gap,
			Taker: offerstore.FillTaker{Via: offerstore.TakerChain},
			Block: ts.Block, Height: ts.Height, Certified: certified, AnchorDepth: depth, RequiredDepth: s.required,
			State: offerstore.FillConfirmed,
		}
		if final {
			rec.State = offerstore.FillFinal
		}
		if r.Clearing != nil {
			rec.Taker = offerstore.FillTaker{Via: offerstore.TakerClearingRound, RoundTxid: sp.Txid,
				Clearer: hex.EncodeToString(c.Round.GetClearer()), Price: r.Clearing,
				Note: "a clearing round: every round order in it is credited at the one price its last output publishes"}
		}
		if w.rounds != nil && r.Clearing == nil {
			ri, ok, rerr := w.rounds.Round(sp.Txid, sp.Outputs)
			if rerr != nil {
				w.log.Printf("watcher: %s/%s fill %s: ask the operators whether it is a round: %v", k.MakerPubkey, k.OfferID, short(sp.Txid), rerr)
			}
			if ok {
				rec.Taker = offerstore.FillTaker{
					Via: offerstore.TakerArcaRound, Operator: ri.Operator, RoundTxid: sp.Txid, BatchVouts: ri.BatchVouts,
					Note: "the taker's side is a leaf in the round's batch: no output of the round pays the taker",
				}
			}
		}
		s.record = rec
		tr.steps = append(tr.steps, s)
		w.book.RecordFill(rec, c.Offer)
		taker := rec.Taker.Via
		if rec.Taker.Via == offerstore.TakerArcaRound {
			taker = fmt.Sprintf("Arca round of operator %s, batch %v", short(rec.Taker.Operator), rec.Taker.BatchVouts)
		}
		w.log.Printf("watcher: %s/%s FILL %s at input %d: credit %d of %s at %d; %s; taker: %s; %s (anchor depth %d of %d, certified %v)",
			k.MakerPubkey, k.OfferID, short(sp.Txid), sp.Input, rec.Credit.Value, short(rec.Credit.Asset), rec.Credit.Vout,
			restNote(rec), taker, rec.State, depth, s.required, certified)
		if repoint {
			remEntry = repointCovEntry(c.Offer, k, sp.Txid, sp.Input*2+1, r.Remainder, true)
			if unlisted {
				remOp := fmt.Sprintf("%s:%d", sp.Txid, sp.Input*2+1)
				if w.otherHigherOrEqualOwnsOutpoint(k, c.Offer, remOp, liveOutpoints, liveOfferByOp) {
					w.retireSupersededTail(k)
					return CovEntry{}, false, nil
				}
			} else {
				size := r.Remainder
				if c.Gated != nil {
					// Keep Active=0 until chain inspection confirms the remainder unspent.
					size = 0
				}
				if err := w.book.Repoint(k, sp.Txid, sp.Input*2+1, size, true); err != nil {
					if c.Gated != nil {
						_ = w.book.ReconcileLive(k, 0)
					}
					return remEntry, true, err
				}
			}
		} else if !unlisted {
			if err := w.book.HoldForSpend(k, sp.Txid); err != nil {
				if c.Gated != nil {
					_ = w.book.ReconcileLive(k, 0)
				}
				return CovEntry{}, false, err
			}
			s.held = true
		}
	}
	if !unlisted {
		w.book.SetAnchorConfs(k, uint32(depth))
	}
	if final {
		s.final = true
		if !s.partial {
			if unlisted {
				s.removed = true
			} else {
				var err error
				if s.refund {
					err = w.book.RemoveRefunded(k, sp.Txid)
				} else {
					err = w.book.RemoveFilled(k, sp.Txid)
				}
				if err != nil {
					return CovEntry{}, false, err
				}
				s.removed = true
			}
		}
	}
	return remEntry, repoint, nil
}

func (w *Watcher) recordAliasSpend(c CovEntry, prev *step, sp *SpenderTx, a AnchorTip, anchorKnown bool, unlisted bool, liveOutpoints map[string]offerstore.Key, liveOfferByOp map[string]CovEntry) (CovEntry, bool, error) {
	k := c.Key
	ts, err := w.chain.TxStatus(sp.Txid)
	if err != nil {
		if !unlisted && c.Gated != nil {
			_ = w.book.ReconcileLive(k, 0)
		}
		return CovEntry{}, false, err
	}
	if !ts.InChain {
		if unlisted {
			return CovEntry{}, false, nil
		}
		if err := w.book.HoldForSpend(k, sp.Txid); err != nil {
			if c.Gated != nil {
				_ = w.book.ReconcileLive(k, 0)
			}
			return CovEntry{}, false, err
		}
		return CovEntry{}, false, nil
	}
	req := w.required(c.Offer)
	depth, _, final := finality(ts, a, anchorKnown, req)

	if unlisted {
		if prev.partial {
			s := &step{
				prevTxid: prev.prevTxid, prevVout: prev.prevVout, prevSize: sp.PrevValue,
				prevReRested: c.ReRested, prevOffer: c.Offer,
				spender: sp.Txid, k: sp.Input,
				refund: false, partial: true, unlisted: true, alias: true, required: req,
				record: offerstore.CovenantFill{Remainder: prev.record.Remainder},
				final:  final,
			}
			tr := w.tracks[k]
			if tr == nil {
				tr = &track{delisted: true}
				w.tracks[k] = tr
			} else {
				tr.delisted = true
			}
			tr.steps = append(tr.steps, s)
			w.applyAliasPrecedence(k, s)
			remOp := fmt.Sprintf("%s:%d", sp.Txid, sp.Input*2+1)
			if s.superseded || w.otherHigherOrEqualOwnsOutpoint(k, c.Offer, remOp, liveOutpoints, liveOfferByOp) {
				// Either this alias was disqualified (e.g. rival maker) or
				// another higher/non-superseded watcher entry already follows
				// the remainder coin; retire this tail while preserving any
				// pending delist obligation so a superseded alias never follows
				// the remainder.
				w.retireSupersededTail(k)
				return CovEntry{}, false, nil
			}
			rem := repointCovEntry(c.Offer, k, sp.Txid, sp.Input*2+1, prev.record.Remainder, true)
			return rem, true, nil
		}
		s := &step{
			prevTxid: prev.prevTxid, prevVout: prev.prevVout, prevSize: sp.PrevValue,
			prevReRested: c.ReRested, prevOffer: c.Offer,
			spender: sp.Txid, k: sp.Input,
			refund: prev.refund, partial: false, unlisted: true, alias: true, required: req,
			final: final, removed: final,
		}
		tr := w.tracks[k]
		if tr == nil {
			tr = &track{delisted: true}
			w.tracks[k] = tr
		} else {
			tr.delisted = true
		}
		tr.steps = append(tr.steps, s)
		w.applyAliasPrecedence(k, s)
		if final || s.superseded {
			w.retireSupersededTail(k)
		}
		return CovEntry{}, false, nil
	}

	s := &step{
		prevTxid: prev.prevTxid, prevVout: prev.prevVout, prevSize: sp.PrevValue,
		prevReRested: c.ReRested, prevOffer: c.Offer,
		spender: sp.Txid, k: sp.Input,
		refund: prev.refund, partial: prev.partial, unlisted: false, alias: true, required: req,
		record: offerstore.CovenantFill{Remainder: prev.record.Remainder},
	}
	tr := w.tracks[k]
	if tr == nil {
		tr = &track{}
		w.tracks[k] = tr
	}
	tr.steps = append(tr.steps, s)
	w.applyAliasPrecedence(k, s)
	if s.superseded {
		// Disqualified alias (e.g. rival maker or older same-maker offer) must
		// never repoint onto or claim the canonical remainder; delist/retire it.
		if c.Gated != nil {
			if gb, ok := w.book.(interface{ RemoveGatedExpired(offerstore.Key) error }); ok && gb.RemoveGatedExpired(k) == nil {
				s.removed = true
			} else {
				_ = w.book.ReconcileLive(k, 0)
				w.gatedTail[k] = &gatedFollow{entry: cloneCovEntry(c), pendingDelist: true, superseded: true}
			}
		} else if err := w.book.RemoveGhost(k, "superseded alias"); err == nil {
			s.removed = true
		} else {
			_ = w.book.ReconcileLive(k, 0)
		}
		return CovEntry{}, false, nil
	}

	if prev.partial {
		rem := repointCovEntry(c.Offer, k, sp.Txid, sp.Input*2+1, prev.record.Remainder, true)
		size := prev.record.Remainder
		if c.Gated != nil {
			// Keep Active=0 until the next pass inspects the remainder coin
			// and confirms it is still unspent via ReconcileLive.
			size = 0
		}
		if err := w.book.Repoint(k, sp.Txid, sp.Input*2+1, size, true); err != nil {
			if c.Gated != nil {
				_ = w.book.ReconcileLive(k, 0)
			}
			return rem, true, err
		}
		w.book.SetAnchorConfs(k, uint32(depth))
		if final {
			s.final = true
		}
		return rem, true, nil
	}
	w.book.SetAnchorConfs(k, uint32(depth))
	if final {
		s.final = true
		var rerr error
		if prev.refund {
			rerr = w.book.RemoveRefunded(k, sp.Txid)
		} else {
			rerr = w.book.RemoveFilled(k, sp.Txid)
		}
		if rerr != nil {
			if herr := w.book.HoldForSpend(k, sp.Txid); herr == nil {
				s.held = true
			} else if c.Gated != nil {
				_ = w.book.ReconcileLive(k, 0)
			}
			return CovEntry{}, false, rerr
		}
		s.removed = true
		return CovEntry{}, false, nil
	}
	if err := w.book.HoldForSpend(k, sp.Txid); err != nil {
		if c.Gated != nil {
			_ = w.book.ReconcileLive(k, 0)
		}
		return CovEntry{}, false, err
	}
	s.held = true
	return CovEntry{}, false, nil
}

// offerSupersedes reports whether candidate (ck, co) outranks existing (ek, eo)
// under offerstore's followLocked/claimLocked precedence: only an offer from
// the same maker created at or after eo supersedes it.
func offerSupersedes(ck offerstore.Key, co *seqobv1.Offer, ek offerstore.Key, eo *seqobv1.Offer) bool {
	if ck == ek || ck.MakerPubkey != ek.MakerPubkey {
		return false
	}
	return co.GetCreatedAtUnix() >= eo.GetCreatedAtUnix()
}

// applyAliasPrecedence reconciles supersession between newly attached alias
// step s (on key k) and every other track referencing the same spend:
// eligibility is anchored to the canonical (non-alias) step's maker, so a
// rival-maker alias is always marked superseded and never disqualifies a
// legitimate same-maker successor. Among same-maker offers, the newest
// CreatedAtUnix (breaking ties in favor of the newly attached successor) stays
// unsuperseded while all others are marked superseded.
func (w *Watcher) applyAliasPrecedence(k offerstore.Key, s *step) {
	canonicalMaker := ""
	for ok, otr := range w.tracks {
		if otr == nil {
			continue
		}
		for _, os := range otr.steps {
			if !os.alias && os.prevTxid == s.prevTxid && os.prevVout == s.prevVout && os.spender == s.spender && os.k == s.k {
				canonicalMaker = ok.MakerPubkey
				break
			}
		}
		if canonicalMaker != "" {
			break
		}
	}
	if canonicalMaker == "" || k.MakerPubkey != canonicalMaker {
		s.superseded = true
		return
	}
	for ok, otr := range w.tracks {
		if ok == k || otr == nil || ok.MakerPubkey != canonicalMaker {
			continue
		}
		for _, os := range otr.steps {
			if os.prevTxid == s.prevTxid && os.prevVout == s.prevVout && os.spender == s.spender && os.k == s.k {
				if offerSupersedes(k, s.prevOffer, ok, os.prevOffer) {
					os.superseded = true
					// Retire predecessor ok's tail ONLY when it still sits on
					// this superseded step's immediate remainder (or the same
					// original outpoint), preserving downstream remainder tails
					// (e.g. fill2:1 after two partial fills) until k catches up.
					if gf := w.gatedTail[ok]; gf != nil {
						gt, gv := gf.entry.outpoint()
						tailOp := fmt.Sprintf("%s:%d", gt, gv)
						origOp := fmt.Sprintf("%s:%d", os.prevTxid, os.prevVout)
						remOp := fmt.Sprintf("%s:%d", os.spender, os.k*2+1)
						if tailOp == origOp || (os.partial && tailOp == remOp) {
							w.retireSupersededTail(ok)
						}
					}
				} else {
					s.superseded = true
				}
			}
		}
	}
}

// otherCovSupersedesOutpoint reports whether another live listing in covs
// outranks (k, o) at (txid, vout) under offerSupersedes.
func otherCovSupersedesOutpoint(covs []CovEntry, k offerstore.Key, o *seqobv1.Offer, txid string, vout uint32) bool {
	for _, c := range covs {
		if !offerSupersedes(c.Key, c.Offer, k, o) {
			continue
		}
		ct, cv := c.outpoint()
		if ct == txid && cv == vout {
			return true
		}
	}
	return false
}

func (w *Watcher) otherLiveBookSupersedesOutpoint(k offerstore.Key, o *seqobv1.Offer, txid string, vout uint32) bool {
	return otherCovSupersedesOutpoint(w.book.SnapshotCovenants(), k, o, txid, vout)
}

// hasPendingSupersedingAncestor reports whether any active (non-superseded)
// live listing or unlisted tail from the same maker with >= CreatedAtUnix is
// still pointing at an ancestor outpoint already spent by k's track OR at the
// spent parent outpoint of entry's current remainder outpoint (handling a
// freshly loaded older listing on fill1:1 that has no tracked steps of its own).
func (w *Watcher) hasPendingSupersedingAncestor(k offerstore.Key, o *seqobv1.Offer, entry CovEntry, covs []CovEntry, inBook map[offerstore.Key]bool) bool {
	ancestors := make(map[string]bool)
	if tr := w.tracks[k]; tr != nil {
		for _, s := range tr.steps {
			ancestors[fmt.Sprintf("%s:%d", s.prevTxid, s.prevVout)] = true
		}
	}
	curT, curV := entry.outpoint()
	curOp := fmt.Sprintf("%s:%d", curT, curV)
	// Walk tracked partial-fill ancestry transitively (e.g. fill2:1 -> fill1:1 -> X)
	// so multi-hop remainders still defer to an upstream successor on X.
	frontier := map[string]bool{curOp: true}
	for op := range ancestors {
		frontier[op] = true
	}
	for {
		added := false
		for _, otr := range w.tracks {
			if otr == nil {
				continue
			}
			for _, s := range otr.steps {
				if !s.partial {
					continue
				}
				remOp := fmt.Sprintf("%s:%d", s.spender, s.k*2+1)
				if frontier[remOp] {
					parentOp := fmt.Sprintf("%s:%d", s.prevTxid, s.prevVout)
					if !ancestors[parentOp] {
						ancestors[parentOp] = true
						frontier[parentOp] = true
						added = true
					}
				}
			}
		}
		if !added {
			break
		}
	}
	if len(ancestors) == 0 {
		return false
	}
	for _, c := range covs {
		if !inBook[c.Key] || !offerSupersedes(c.Key, c.Offer, k, o) {
			continue
		}
		t, v := c.outpoint()
		if ancestors[fmt.Sprintf("%s:%d", t, v)] {
			return true
		}
	}
	for tk, tgf := range w.gatedTail {
		if tgf == nil || tgf.superseded || !offerSupersedes(tk, tgf.entry.Offer, k, o) {
			continue
		}
		t, v := tgf.entry.outpoint()
		if ancestors[fmt.Sprintf("%s:%d", t, v)] {
			return true
		}
	}
	return false
}

// tailOutranks reports whether competing tail (ak, agf) outranks (bk, bgf) on
// the same outpoint, preserving pending book obligations and matching
// offerstore's followLocked/claimLocked precedence.
func tailOutranks(ak offerstore.Key, agf *gatedFollow, bk offerstore.Key, bgf *gatedFollow) bool {
	if agf == nil || bgf == nil {
		return agf != nil
	}
	if agf.superseded != bgf.superseded {
		return !agf.superseded
	}
	if ak.MakerPubkey == bk.MakerPubkey {
		ac, bc := agf.entry.Offer.GetCreatedAtUnix(), bgf.entry.Offer.GetCreatedAtUnix()
		if ac != bc {
			return ac > bc
		}
	}
	ap := agf.pendingDelist || agf.pendingRestore
	bp := bgf.pendingDelist || bgf.pendingRestore
	if ap != bp {
		return ap
	}
	if ak.MakerPubkey == bk.MakerPubkey {
		if agf.fromUndo != bgf.fromUndo {
			return !agf.fromUndo
		}
	} else if agf.fromUndo != bgf.fromUndo {
		// Different makers: the watcher-followed order restored by undo outranks
		// an unfollowed rival sweep on the same coin (followLocked).
		return agf.fromUndo
	}
	if ak.MakerPubkey != bk.MakerPubkey {
		return ak.MakerPubkey < bk.MakerPubkey
	}
	return ak.OfferID < bk.OfferID
}

func (w *Watcher) otherTailSupersedesOutpoint(k offerstore.Key, o *seqobv1.Offer, op string) bool {
	for other, gf := range w.gatedTail {
		if other == k || gf == nil || gf.superseded {
			continue
		}
		if !offerSupersedes(other, gf.entry.Offer, k, o) {
			continue
		}
		t, v := gf.entry.outpoint()
		if fmt.Sprintf("%s:%d", t, v) == op {
			return true
		}
	}
	return false
}

func (w *Watcher) otherTrackSupersedesOutpoint(k offerstore.Key, o *seqobv1.Offer, op string, inBook map[offerstore.Key]bool) bool {
	for other, tr := range w.tracks {
		if other == k || tr == nil || len(tr.steps) == 0 {
			continue
		}
		if !inBook[other] {
			gf := w.gatedTail[other]
			if gf == nil || gf.superseded {
				continue
			}
		}
		s := tr.steps[len(tr.steps)-1]
		if s.superseded || !s.partial || s.prevOffer == nil {
			continue
		}
		if !offerSupersedes(other, s.prevOffer, k, o) {
			continue
		}
		if fmt.Sprintf("%s:%d", s.spender, s.k*2+1) == op {
			return true
		}
	}
	return false
}

func otherLiveSupersedesOutpoint(k offerstore.Key, o *seqobv1.Offer, op string, liveOutpoints map[string]offerstore.Key, liveOfferByOp map[string]CovEntry) bool {
	owner, ok := liveOutpoints[op]
	if !ok || owner == k {
		return false
	}
	lo, hasOffer := liveOfferByOp[op]
	if !hasOffer {
		return false
	}
	return offerSupersedes(owner, lo.Offer, k, o)
}

// otherHigherOrEqualOwnsOutpoint checks whether another live listing or tail
// owns op without being superseded by (k, o). If another live listing or tail
// at op IS superseded by (k, o) (e.g. older same-maker C already on fill1:1
// while newer same-maker B aliases fill1), that superseded owner does not
// block (k, o) from claiming op.
func (w *Watcher) otherHigherOrEqualOwnsOutpoint(k offerstore.Key, o *seqobv1.Offer, op string, liveOutpoints map[string]offerstore.Key, liveOfferByOp map[string]CovEntry) bool {
	if owner, ok := liveOutpoints[op]; ok && owner != k && !w.lastStepSuperseded(owner) {
		if lo, hasOffer := liveOfferByOp[op]; hasOffer && offerSupersedes(k, o, owner, lo.Offer) {
			// Newer (k, o) supersedes live listing owner at op; clear stale
			// live claim so (k, o) takes remainder ownership.
			delete(liveOutpoints, op)
			delete(liveOfferByOp, op)
		} else {
			return true
		}
	}
	var toRetire []offerstore.Key
	for other, gf := range w.gatedTail {
		if other == k || gf == nil || gf.superseded {
			continue
		}
		t, v := gf.entry.outpoint()
		if fmt.Sprintf("%s:%d", t, v) != op {
			continue
		}
		if offerSupersedes(k, o, other, gf.entry.Offer) {
			toRetire = append(toRetire, other)
			continue
		}
		return true
	}
	for _, other := range toRetire {
		w.retireSupersededTail(other)
	}
	return false
}

func (w *Watcher) ingestDrainedGated(entries []CovEntry) {
	if len(entries) == 0 {
		return
	}
	// Snapshot tails that ALREADY owned their outpoints before this drain batch
	// and keep preExisting immutable across the whole batch so eligibility never
	// depends on Go-map drain order; defer retirement of superseded pre-existing
	// entries until after every entry in the batch has been checked.
	preExisting := make(map[offerstore.Key]*gatedFollow, len(w.gatedTail))
	for k, gf := range w.gatedTail {
		if gf != nil && !gf.superseded {
			preExisting[k] = gf
		}
	}
	toRetire := make(map[offerstore.Key]bool)
	for _, c := range entries {
		if c.Gated == nil {
			continue
		}
		if tr := w.tracks[c.Key]; tr != nil {
			tr.delisted = true
		}
		if w.lastStepSuperseded(c.Key) {
			continue
		}
		if _, exists := w.gatedTail[c.Key]; exists {
			continue
		}
		entry := w.authoritativeGatedEntry(c)
		txid, vout := entry.outpoint()
		op := fmt.Sprintf("%s:%d", txid, vout)
		blocked := false
		var superseded []offerstore.Key
		for other, ogf := range preExisting {
			if other == c.Key {
				continue
			}
			ot, ov := ogf.entry.outpoint()
			if fmt.Sprintf("%s:%d", ot, ov) != op {
				continue
			}
			if !offerSupersedes(c.Key, entry.Offer, other, ogf.entry.Offer) {
				blocked = true
				break
			}
			// A pre-existing pending book obligation (pendingDelist/pendingRestore)
			// yields to a strictly newer same-maker successor, while an equal-timestamp
			// duplicate cannot knock off an in-flight pendingDelist.
			if (ogf.pendingDelist || ogf.pendingRestore) &&
				entry.Offer.GetCreatedAtUnix() == ogf.entry.Offer.GetCreatedAtUnix() {
				blocked = true
				break
			}
			superseded = append(superseded, other)
		}
		if !blocked {
			for _, other := range superseded {
				toRetire[other] = true
			}
			w.gatedTail[c.Key] = &gatedFollow{entry: entry}
		}
	}
	for other := range toRetire {
		w.retireSupersededTail(other)
	}
}

func (w *Watcher) retireGatedTail(k offerstore.Key) {
	if gf, ok := w.gatedTail[k]; ok && !gf.pendingDelist && !gf.pendingRestore {
		delete(w.gatedTail, k)
	}
}

// retireSupersededTail retires a tail that lost outpoint ownership to a live
// listing or higher-precedence tail while preserving any pending book delist
// obligation as superseded (so Step 2 still retries delisting without Step 2b
// ever attributing spends to it).
func (w *Watcher) retireSupersededTail(k offerstore.Key) {
	gf, ok := w.gatedTail[k]
	if !ok {
		return
	}
	if !gf.pendingDelist && !gf.pendingRestore {
		delete(w.gatedTail, k)
		return
	}
	if gf.pendingRestore {
		gf.pendingRestore = false
		gf.needsReopen = false
		gf.pendingDelist = true
	}
	gf.superseded = true
}

func (w *Watcher) lastStepSuperseded(k offerstore.Key) bool {
	tr := w.tracks[k]
	return tr != nil && len(tr.steps) > 0 && tr.steps[len(tr.steps)-1].superseded
}

func (w *Watcher) spentWhole(k offerstore.Key) bool {
	tr := w.tracks[k]
	return tr != nil && len(tr.steps) > 0 && !tr.steps[len(tr.steps)-1].partial
}

func (w *Watcher) delistGated(k offerstore.Key, st *Stats) bool {
	gb, ok := w.book.(interface{ RemoveGatedExpired(offerstore.Key) error })
	if !ok {
		_ = w.book.ReconcileLive(k, 0)
		return false
	}
	if err := gb.RemoveGatedExpired(k); err != nil {
		st.Errors++
		w.log.Printf("watcher: %s/%s: delist the expired gated order: %v", k.MakerPubkey, k.OfferID, err)
		_ = w.book.ReconcileLive(k, 0)
		return false
	}
	if tr := w.tracks[k]; tr != nil {
		tr.delisted = true
	}
	return true
}

func (w *Watcher) authoritativeGatedEntry(c CovEntry) CovEntry {
	if tr := w.tracks[c.Key]; tr != nil && len(tr.steps) > 0 {
		last := tr.steps[len(tr.steps)-1]
		txid, vout := c.outpoint()
		if !last.superseded && last.partial && last.prevTxid == txid && last.prevVout == vout {
			return repointCovEntry(c.Offer, c.Key, last.spender, last.k*2+1, last.record.Remainder, true)
		}
	}
	return cloneCovEntry(c)
}

func cloneCovEntry(c CovEntry) CovEntry {
	if c.Offer == nil {
		return c
	}
	o := proto.Clone(c.Offer).(*seqobv1.Offer)
	return CovEntry{
		Key: c.Key, Offer: o,
		Terms: o.GetCovenant(), Sim: o.GetSimplicityCovenant(), Round: o.GetRoundOrder(), Gated: o.GetGatedOrder(),
		Active: c.Active, ReRested: c.ReRested,
	}
}

func repointCovEntry(src *seqobv1.Offer, k offerstore.Key, txid string, vout uint32, size uint64, reRested bool) CovEntry {
	o := proto.Clone(src).(*seqobv1.Offer)
	offer.SetCovenantOutpoint(o, txid, vout)
	return CovEntry{
		Key: k, Offer: o,
		Terms: o.GetCovenant(), Sim: o.GetSimplicityCovenant(), Round: o.GetRoundOrder(), Gated: o.GetGatedOrder(),
		Active: size, ReRested: reRested,
	}
}

// gatedExpiryFinal reports whether a delisted gated order's expiry has passed
// on chain AND the block at which expiry passed is final (certified and buried
// to the order's required anchor depth).
//
// When the chain view exposes BlockStatus (production rpcChain), median time
// past is read directly from the header of the block whose finality is being
// checked, so tip advances between Tip() and Inspect() can never attribute a
// later block's MTP to an earlier block.
func (w *Watcher) gatedExpiryFinal(gf *gatedFollow, tipHash string, tipHeight int64, a AnchorTip, anchorKnown bool) bool {
	if gf == nil || gf.entry.Gated == nil {
		return true
	}
	expiry := int64(gf.entry.Gated.GetExpiry())
	req := w.required(gf.entry.Offer)

	if bsv, ok := w.chain.(interface {
		BlockStatus(string) (TxStatus, error)
	}); ok && tipHash != "" {
		if !anchorKnown {
			return false
		}
		if !gf.expirySeen {
			bs, err := bsv.BlockStatus(tipHash)
			if err != nil || !bs.InChain || bs.MedianTime < expiry {
				return false
			}
			gf.expirySeen = true
			gf.expiryBlock = tipHash
			gf.expiryHeight = bs.Height
			_, _, final := finality(bs, a, anchorKnown, req)
			return final
		}
		bs, err := bsv.BlockStatus(gf.expiryBlock)
		if err != nil {
			return false
		}
		if !bs.InChain {
			tbs, terr := bsv.BlockStatus(tipHash)
			if terr != nil || !tbs.InChain || tbs.MedianTime < expiry {
				gf.expirySeen = false
				return false
			}
			gf.expiryBlock = tipHash
			gf.expiryHeight = tbs.Height
			_, _, final := finality(tbs, a, anchorKnown, req)
			return final
		}
		if bs.MedianTime < expiry {
			gf.expirySeen = false
			return false
		}
		_, _, final := finality(bs, a, anchorKnown, req)
		return final
	}

	// Fallback for minimal test ChainViews without BlockStatus.
	if m, ok := w.chain.(interface{ TipMedianTime() (int64, error) }); ok {
		mtp, err := m.TipMedianTime()
		if err != nil {
			return false
		}
		if mtp < expiry {
			gf.expirySeen = false
			return false
		}
	} else if w.nowTime().Unix() < expiry {
		gf.expirySeen = false
		return false
	}
	if !anchorKnown {
		return false
	}
	if gf.expirySeen && (tipHeight < gf.expiryHeight || a.Anchored != gf.expiryAnchored) {
		gf.expirySeen = false
	}
	if !gf.expirySeen {
		if a.Anchored && a.Status != "ok" {
			return false
		}
		gf.expirySeen = true
		gf.expiryHeight = tipHeight
		gf.expiryAnchor = a.Height
		gf.expiryAnchored = a.Anchored
	}
	if a.Anchored {
		if a.Status != "ok" {
			return false
		}
		if a.Height < gf.expiryAnchor {
			gf.expiryAnchor = a.Height
			return false
		}
		return a.Height-gf.expiryAnchor >= req
	}
	return tipHeight-gf.expiryHeight >= req
}

func restNote(f offerstore.CovenantFill) string {
	switch {
	case f.Rest != nil:
		return fmt.Sprintf("rests again with %d at %d", f.Remainder, f.Rest.Vout)
	case f.Gap != nil:
		return fmt.Sprintf("filled whole (%d of %s at %d)", f.Gap.Value, short(f.Gap.Asset), f.Gap.Vout)
	default:
		return "filled whole"
	}
}

// prune drops the oldest final steps of orders that left the book once the
// watcher holds more than maxTrackedSteps.
func (w *Watcher) prune() {
	n := 0
	for _, tr := range w.tracks {
		n += len(tr.steps)
	}
	if n <= maxTrackedSteps {
		return
	}
	for k, tr := range w.tracks {
		if n <= maxTrackedSteps {
			return
		}
		if len(tr.steps) > 0 && tr.steps[len(tr.steps)-1].removed {
			n -= len(tr.steps)
			delete(w.tracks, k)
		}
	}
}

// expectFromTerms derives the covenant program (scriptPubKey + display asset id)
// from the advertised CovenantTerms using pkg/covenant — the golden-vector-proven
// module — rather than trusting the advertised spk.
func expectFromTerms(t *seqobv1.CovenantTerms) (Expect, error) {
	o, err := orderFromTerms(t)
	if err != nil {
		return Expect{}, err
	}
	tap, err := o.Derive()
	if err != nil {
		return Expect{}, fmt.Errorf("derive taptree: %w", err)
	}
	return Expect{
		OrderSPKHex:   hex.EncodeToString(tap.ScriptPubKey),
		AssetADisplay: reverseHex(t.GetAssetA()),
		MinLot:        t.GetMinLot(),
	}, nil
}

// orderFromTerms rebuilds a covenant.Order from CovenantTerms. Asset ids are
// INTERNAL-order hex (as on-chain introspection returns them); maker_prog,
// maker_x and internal_key are raw bytes. Mirrors settler.orderFromTerms.
func orderFromTerms(t *seqobv1.CovenantTerms) (covenant.Order, error) {
	var o covenant.Order
	a, err := hex32(t.GetAssetA())
	if err != nil {
		return o, fmt.Errorf("asset_a: %w", err)
	}
	b, err := hex32(t.GetAssetB())
	if err != nil {
		return o, fmt.Errorf("asset_b: %w", err)
	}
	if len(t.GetMakerProg()) != 32 {
		return o, fmt.Errorf("maker_prog must be 32 bytes")
	}
	if len(t.GetMakerX()) != 32 {
		return o, fmt.Errorf("maker_x must be 32 bytes")
	}
	var mx, ik [32]byte
	copy(mx[:], t.GetMakerX())
	if ikb := t.GetInternalKey(); len(ikb) == 32 {
		copy(ik[:], ikb)
	} else {
		ik = covenant.NUMS
	}
	return covenant.Order{
		AssetA:         a,
		AssetB:         b,
		RateNum:        t.GetRateNum(),
		RateDen:        t.GetRateDen(),
		MakerProg:      t.GetMakerProg(),
		MakerVer:       int(t.GetMakerProgVer()),
		MinLot:         t.GetMinLot(),
		ExpiryLocktime: int64(t.GetExpiryLocktime()),
		MakerX:         mx,
		InternalKey:    ik,
	}, nil
}

func hex32(s string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(s)
	if err != nil {
		return out, err
	}
	if len(b) != 32 {
		return out, fmt.Errorf("want 32 bytes, got %d", len(b))
	}
	copy(out[:], b)
	return out, nil
}

// reverseHex reverses the byte order of a hex string (internal <-> display asset
// id). Returns "" on malformed input (caller compares, so a mismatch is safe).
func reverseHex(s string) string {
	b, err := hex.DecodeString(s)
	if err != nil {
		return ""
	}
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return hex.EncodeToString(b)
}

func short(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}
