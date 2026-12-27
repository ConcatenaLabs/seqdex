package watcher

import (
	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offerstore"
)

// storeBook adapts an *offerstore.Store to the BookController interface. It is
// the in-process wiring the relay uses (the watcher runs as a goroutine holding
// the same store). A remote deployment would implement BookController over an
// admin RPC to the relay instead; the reconciliation core is agnostic.
type storeBook struct{ s *offerstore.Store }

// NewStoreBook returns a BookController backed by store.
func NewStoreBook(store *offerstore.Store) BookController { return &storeBook{s: store} }

func (b *storeBook) SnapshotCovenants() []CovEntry {
	src := b.s.SnapshotCovenants()
	out := make([]CovEntry, 0, len(src))
	for _, c := range src {
		out = append(out, CovEntry{Key: c.Key, Offer: c.Offer, Terms: c.Terms, Sim: c.Sim, Round: c.Round, Gated: c.Gated, Active: c.Active, ReRested: c.ReRested})
	}
	return out
}

func (b *storeBook) ReconcileLive(k offerstore.Key, active uint64) error {
	return b.s.ReconcileCovenantActive(k, active)
}

func (b *storeBook) Repoint(k offerstore.Key, txid string, vout uint32, size uint64, reRested bool) error {
	return b.s.RepointCovenant(k, txid, vout, size, reRested)
}

func (b *storeBook) RemoveRefunded(k offerstore.Key, spenderTxid string) error {
	return b.s.RemoveCovenantRefunded(k, spenderTxid)
}

func (b *storeBook) Reopen(o *seqobv1.Offer, active uint64) error { return b.s.Reopen(o, active) }

func (b *storeBook) RecordFill(f offerstore.CovenantFill, resting *seqobv1.Offer) {
	b.s.RecordCovenantFill(f, resting)
}

func (b *storeBook) UpdateFill(f offerstore.CovenantFill) { b.s.UpdateCovenantFill(f) }

func (b *storeBook) SetAnchorConfs(k offerstore.Key, depth uint32) {
	b.s.SetCovenantAnchorConfs(k, depth)
}

func (b *storeBook) RemoveFilled(k offerstore.Key, spenderTxid string) error {
	return b.s.RemoveCovenantFilled(k, spenderTxid)
}

func (b *storeBook) HoldForSpend(k offerstore.Key, spenderTxid string) error {
	return b.s.HoldCovenantForSpend(k, spenderTxid)
}

func (b *storeBook) RemoveGhost(k offerstore.Key, reason string) error {
	// A ghost's funding UTXO is gone at the tip: map to UTXO_INVALIDATED, the
	// existing "the maker's coins moved / are unusable" removal.
	return b.s.MarkInvalidated(k)
}

func (b *storeBook) HoldGhost(k offerstore.Key, reason string) error {
	return b.s.HoldCovenantGhost(k, reason)
}

// The pool follower's part (pools.go).
func (b *storeBook) SnapshotPools() []offerstore.PoolEntry { return b.s.SnapshotPools() }

func (b *storeBook) RepointPool(k offerstore.Key, baseTxid string, baseVout uint32, quoteTxid string, quoteVout uint32, active uint64) {
	b.s.RepointPool(k, baseTxid, baseVout, quoteTxid, quoteVout, active)
}

func (b *storeBook) ReconcilePool(k offerstore.Key, active uint64) { b.s.ReconcilePool(k, active) }

func (b *storeBook) RemovePool(k offerstore.Key, status seqobv1.OfferStatus) error {
	return b.s.RemovePool(k, status)
}

func (b *storeBook) RecordPoolMove(m offerstore.PoolMove) { b.s.RecordPoolMove(m) }

var _ PoolBook = (*storeBook)(nil)

// RemoveGatedExpired delists a gated order at its expiry.
func (b *storeBook) RemoveGatedExpired(k offerstore.Key) error { return b.s.RemoveGatedExpired(k) }

// DrainExpiredGated hands off gated orders swept by offerstore.SweepExpired so
// the watcher keeps following their coins unlisted until expiry is final.
func (b *storeBook) DrainExpiredGated() []CovEntry {
	return toCovEntries(b.s.DrainExpiredGated())
}

// SnapshotCovenantsAndDrainExpiredGated atomically reads the live covenant
// snapshot and drains any gated orders swept before it under one store lock.
func (b *storeBook) SnapshotCovenantsAndDrainExpiredGated() ([]CovEntry, []CovEntry) {
	live, expired := b.s.SnapshotCovenantsAndDrainExpiredGated()
	return toCovEntries(live), toCovEntries(expired)
}

func toCovEntries(src []offerstore.CovenantEntry) []CovEntry {
	if len(src) == 0 {
		return nil
	}
	out := make([]CovEntry, 0, len(src))
	for _, c := range src {
		out = append(out, CovEntry{Key: c.Key, Offer: c.Offer, Terms: c.Terms, Sim: c.Sim, Round: c.Round, Gated: c.Gated, Active: c.Active, ReRested: c.ReRested})
	}
	return out
}
