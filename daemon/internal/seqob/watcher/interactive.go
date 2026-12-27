package watcher

import (
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offerstore"
)

// InteractiveBook is the part of the book that holds the interactive fills the
// relay recorded when their makers acknowledged them (offerstore's
// WatchInteractiveFill). The watcher follows each one's transaction under the
// same finality rule as a covenant fill. A book without it has none to follow.
type InteractiveBook interface {
	InteractiveWatches() []offerstore.InteractiveWatch
	InteractiveRecord(k offerstore.Key, txid string, w offerstore.InteractiveWatch) (offerstore.CovenantFill, bool)
	SetInteractiveTraded(k offerstore.Key, txid string, traded bool)
}

// followInteractive measures every followed interactive fill against the live
// tip: pending until its transaction is in a block, then confirmed, final once
// certified and its anchor buried the required depth, undone (its trade
// retracted) when its block leaves the active chain, and recorded again with
// its trade when it is mined again.
func (w *Watcher) followInteractive(tipHeight int64, passEpoch uint64, a AnchorTip, anchorKnown bool, pass *passStatusCache, steady SteadyFloor, steadyOk bool, st *Stats) {
	ib, ok := w.book.(InteractiveBook)
	if !ok {
		return
	}
	if w.interactiveMeta == nil {
		w.interactiveMeta = make(map[interactiveKey]*interactiveMeta)
	}
	watches := ib.InteractiveWatches()
	seenKeys := make(map[interactiveKey]struct{}, len(watches))
	for _, iw := range watches {
		k := iw.Order
		mk := interactiveKey{order: k, txid: iw.Txid}
		seenKeys[mk] = struct{}{}
		required := w.finalDepth
		if iw.Required > required {
			required = iw.Required
		}
		meta := w.interactiveMeta[mk]
		rec, live := ib.InteractiveRecord(k, iw.Txid, iw)
		if steadyOk && meta != nil && meta.final && live && rec.State == offerstore.FillFinal && rec.Block == meta.block &&
			steady.Covers(meta.height, meta.blockAnchor, meta.verifiedTip, meta.verifiedEpoch, required, a.Height) {
			continue
		}
		knownBlock := ""
		if meta != nil {
			knownBlock = meta.block
		}
		ts, err := pass.txStatus(iw.Txid, knownBlock)
		if err != nil {
			if meta != nil {
				meta.verifiedTip = 0
				meta.verifiedEpoch = 0
			}
			st.Errors++
			w.log.Printf("watcher: %s/%s interactive fill %s: status: %v", k.MakerPubkey, k.OfferID, short(iw.Txid), err)
			continue
		}
		if !ts.InChain {
			delete(w.interactiveMeta, mk)
			if live && rec.State != offerstore.FillPending {
				why := "its transaction left the active chain"
				if ts.InMempool {
					why = "its block left the active chain (its transaction is in the mempool again)"
				}
				rec.State, rec.Reason = offerstore.FillUndone, why
				w.book.UpdateFill(rec)
				ib.SetInteractiveTraded(k, iw.Txid, false)
				st.Undone++
				w.log.Printf("watcher: %s/%s interactive fill %s UNDONE: %s", k.MakerPubkey, k.OfferID, short(iw.Txid), why)
			}
			continue
		}
		depth, certified, final := finality(ts, a, anchorKnown, required)
		if meta == nil {
			meta = &interactiveMeta{}
			w.interactiveMeta[mk] = meta
		}
		meta.block = ts.Block
		meta.height = ts.Height
		meta.blockAnchor = ts.BlockAnchor
		if passEpoch > 0 && ts.Height > 0 && ts.Height <= tipHeight && pass.isAncestorOfTip(ts.Block, ts.Height) {
			meta.verifiedTip = tipHeight
			meta.verifiedEpoch = passEpoch
		} else {
			meta.verifiedTip = 0
			meta.verifiedEpoch = 0
		}
		meta.final = final
		next := rec
		if !live {
			next = offerstore.CovenantFill{Order: k, Pair: iw.Offer.GetPair(), Txid: iw.Txid, Filled: iw.Filled,
				Taker: offerstore.FillTaker{Via: offerstore.TakerInteractive}}
		}
		next.Block, next.Height, next.Certified, next.AnchorDepth, next.RequiredDepth = ts.Block, ts.Height, certified, depth, required
		next.Reason = ""
		next.State = offerstore.FillConfirmed
		if final || (live && rec.State == offerstore.FillFinal && !anchorKnown) {
			next.State = offerstore.FillFinal
		}
		switch {
		case !live:
			w.book.RecordFill(next, nil)
			ib.SetInteractiveTraded(k, iw.Txid, true)
			w.log.Printf("watcher: %s/%s interactive fill %s mined again (%s)", k.MakerPubkey, k.OfferID, short(iw.Txid), next.State)
		case next.Block != rec.Block || next.Certified != rec.Certified || next.AnchorDepth != rec.AnchorDepth || next.State != rec.State:
			w.book.UpdateFill(next)
			if next.State == offerstore.FillFinal && rec.State != offerstore.FillFinal {
				st.Final++
				w.log.Printf("watcher: %s/%s interactive fill %s FINAL (certified, anchor depth %d >= %d)", k.MakerPubkey, k.OfferID, short(iw.Txid), depth, required)
			}
		}
	}
	for mk := range w.interactiveMeta {
		if _, ok := seenKeys[mk]; !ok {
			delete(w.interactiveMeta, mk)
		}
	}
}

func (b *storeBook) InteractiveWatches() []offerstore.InteractiveWatch {
	return b.s.InteractiveWatches()
}

func (b *storeBook) InteractiveRecord(k offerstore.Key, txid string, w offerstore.InteractiveWatch) (offerstore.CovenantFill, bool) {
	return b.s.InteractiveRecord(k, w.Offer.GetPair(), txid)
}

func (b *storeBook) SetInteractiveTraded(k offerstore.Key, txid string, traded bool) {
	b.s.SetInteractiveTraded(k, txid, traded)
}
