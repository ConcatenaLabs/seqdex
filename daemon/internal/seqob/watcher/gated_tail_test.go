package watcher

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offerstore"
	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
)

// mutableMTPChain lets a test advance MTP, tip hash/height, anchor, and
// BlockStatus (with per-block MedianTime) across reconciliation passes.
type mutableMTPChain struct {
	*fakeChain
	mtp    int64
	blocks map[string]TxStatus
}

func (c *mutableMTPChain) TipMedianTime() (int64, error) { return c.mtp, nil }

func (c *mutableMTPChain) BlockStatus(hash string) (TxStatus, error) {
	return c.blocks[hash], nil
}

func makeGatedFixture(t *testing.T, id string) (*seqobv1.GatedOrderTerms, *seqobv1.Offer, offerstore.Key, covenant.GatedOrder, *covenant.GatedTree) {
	t.Helper()
	gt := gatedTerms()
	gt.Expiry = 2_100_000_000
	o, err := offer.GatedOrderOf(gt)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := o.Tree()
	if err != nil {
		t.Fatal(err)
	}
	off := &seqobv1.Offer{
		OfferId:        id,
		MakerPubkey:    "m",
		BaseAmount:     500,
		OfferAmount:    500,
		MinAnchorDepth: 2,
		ExpiresAtUnix:  uint64(offer.GatedDelistAt(gt)),
		Pair:           &seqobv1.AssetPair{BaseAsset: "A", QuoteAsset: "B"},
		Settlement:     &seqobv1.Offer_GatedOrder{GatedOrder: gt},
	}
	key := offerstore.Key{MakerPubkey: "m", OfferID: id}
	return gt, off, key, o, tr
}

func signGatedOffer(t *testing.T, off *seqobv1.Offer, gt *seqobv1.GatedOrderTerms) offerstore.Key {
	t.Helper()
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	off.MakerPubkey = hex.EncodeToString(priv.PubKey().SerializeCompressed())
	off.SchemaVersion = 1
	off.TradeDir = seqobv1.TradeDir_TRADE_DIR_SELL
	off.OfferAsset = "A"
	off.WantAsset = "B"
	off.WantAmount = 500_000
	off.CreatedAtUnix = uint64(offer.GatedDelistAt(gt) - 100)
	if err := offer.SignOffer(off, priv); err != nil {
		t.Fatalf("SignOffer: %v", err)
	}
	return offerstore.Key{MakerPubkey: off.MakerPubkey, OfferID: off.OfferId}
}

func makeGatedFillSpender(o covenant.GatedOrder, tr *covenant.GatedTree, txid string, locked, filled uint64) *SpenderTx {
	rem := locked - filled
	creditVal := filled * o.RateNum / o.RateDen
	outs := []covenant.Output{
		covenant.Explicit(o.AssetB, creditVal, append([]byte{0x51, 0x20}, o.MakerProg...)),
	}
	if rem > 0 {
		outs = append(outs, covenant.Explicit(o.AssetA, rem, tr.ScriptPubKey))
	} else {
		outs = append(outs, covenant.Explicit(o.AssetA, filled, []byte{0x51, 0x20, 9}))
	}
	return &SpenderTx{
		Txid:      txid,
		Input:     0,
		PrevValue: locked,
		Witness:   [][]byte{make([]byte, 64), tr.FillLeaf, tr.FillControl},
		Outputs:   outs,
	}
}

// A fill mined before the watcher runs past GatedDelistAt must be applied
// before delisting so it is never lost from /fills and /trades.
func TestGatedFillMinedAtDelistRecordedBeforeDelistCheck(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-mined-at-delist")
	fillTx := strings.Repeat("11", 32)

	fc := newFakeChain()
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fillTx, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fillTx, 500, 500),
	}
	fc.txs[fillTx] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	book := &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) + 10, blocks: map[string]TxStatus{}}
	w := New(ch, book, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)-100, 0) }

	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatalf("pass 1: %v", err)
	}
	fills := book.fillsOf(off.OfferId)
	if len(fills) != 1 || fills[0].Txid != fillTx || fills[0].Filled != 500 || fills[0].State != offerstore.FillConfirmed {
		t.Fatalf("pass 1 fills = %+v, want confirmed fill of 500", fills)
	}
	if len(book.delisted) != 0 {
		t.Fatalf("full fill should not be delisted as expired: delisted=%v", book.delisted)
	}

	// Advance anchor to finality: fill becomes FillFinal and order is removed as filled.
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatalf("pass 2: %v", err)
	}
	fills = book.fillsOf(off.OfferId)
	if len(fills) != 1 || fills[0].State != offerstore.FillFinal {
		t.Fatalf("pass 2 fills = %+v, want FillFinal", fills)
	}
	if ops := book.ops(off.OfferId); len(ops) == 0 || ops[len(ops)-1] != "filled" {
		t.Fatalf("pass 2 ops = %v, want terminal filled", ops)
	}
}

// A partial fill discovered right at GatedDelistAt is recorded, its remainder
// is delisted from the active book, and the remainder is followed unlisted to
// catch a subsequent fill before expiry.
func TestGatedPartialFillAtDelistDelistsAndFollowsRemainder(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-part-at-delist")
	fill1 := strings.Repeat("15", 32)
	fill2 := strings.Repeat("16", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	book := &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt), blocks: map[string]TxStatus{}}
	w := New(ch, book, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt), 0) }

	// Pass 1: partial fill recorded, remainder delisted from live book, moved into gatedTail at fill1:1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatalf("pass 1: %v", err)
	}
	if _, ok := book.entry(off.OfferId); ok {
		t.Fatal("pass 1: remainder should be delisted from live book")
	}
	if len(book.delisted) != 1 {
		t.Fatalf("pass 1: delisted = %d, want 1", len(book.delisted))
	}
	gf, ok := w.gatedTail[key]
	if !ok {
		t.Fatal("pass 1: expected remainder in gatedTail")
	}
	if txid, vout := gf.entry.outpoint(); txid != fill1 || vout != 1 {
		t.Fatalf("pass 1 tail outpoint = %s:%d, want %s:1", txid, vout, fill1)
	}

	// Pass 2: fill2 spends fill1:1 before expiry -> both fills recorded, no duplicate of fill1.
	fc.states[fill1+":1"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatalf("pass 2: %v", err)
	}
	fills := book.fillsOf(off.OfferId)
	if len(fills) != 2 || fills[0].Txid != fill1 || fills[1].Txid != fill2 || fills[1].Filled != 300 {
		t.Fatalf("pass 2 fills = %+v, want fill1 then fill2", fills)
	}
}

// A gated order delisted at GatedDelistAt while unspent is still followed
// unlisted during its last minute: chained partial + full fills mined after
// delist both reach /fills and advance to FillFinal.
func TestGatedUnlistedTailFollowsChainedLastMinuteFills(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-last-min")
	fill1 := strings.Repeat("21", 32)
	fill2 := strings.Repeat("22", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}

	book := &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt), blocks: map[string]TxStatus{}}
	w := New(ch, book, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt), 0) }

	// Pass 1: at GatedDelistAt, coin is still live -> delisted from book by watcher, moved into unlisted tail.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatalf("pass 1: %v", err)
	}
	if len(book.delisted) != 1 {
		t.Fatalf("pass 1: delisted = %d, want 1", len(book.delisted))
	}
	if _, ok := book.entry(off.OfferId); ok {
		t.Fatal("pass 1: watcher did not remove delisted gated order from book")
	}
	if _, ok := w.gatedTail[key]; !ok {
		t.Fatal("pass 1: expected order in unlisted gatedTail")
	}

	// Pass 2: 20s into the last minute, a partial fill of 200 (remainder 300 at fill1:1) is mined.
	ch.mtp = offer.GatedDelistAt(gt) + 20
	fc.hash = "b101"
	fc.height = 101
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}

	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatalf("pass 2: %v", err)
	}
	fills := book.fillsOf(off.OfferId)
	if len(fills) != 1 || fills[0].Txid != fill1 || fills[0].Filled != 200 || fills[0].Remainder != 300 || fills[0].State != offerstore.FillConfirmed {
		t.Fatalf("pass 2 fills = %+v, want partial fill1 (200/300)", fills)
	}
	if _, ok := book.entry(off.OfferId); ok {
		t.Fatal("pass 2: unlisted gated order must remain off the live book")
	}

	// Pass 3: 45s into the last minute, the remainder at fill1:1 is filled whole by fill2.
	ch.mtp = offer.GatedDelistAt(gt) + 45
	fc.hash = "b102"
	fc.height = 102
	fc.states[fill1+":1"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b102", Height: 102, CertPresent: true, Certified: true, BlockAnchor: 101}

	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatalf("pass 3: %v", err)
	}
	fills = book.fillsOf(off.OfferId)
	if len(fills) != 2 || fills[1].Txid != fill2 || fills[1].Filled != 300 || fills[1].Remainder != 0 || fills[1].State != offerstore.FillConfirmed {
		t.Fatalf("pass 3 fills = %+v, want fill1 + fill2", fills)
	}

	// Pass 4: anchor advances to 103 (depth >= 2 for both fills) -> both become FillFinal and tail cleans up.
	fc.anchor = AnchorTip{Anchored: true, Height: 103, Status: "ok"}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatalf("pass 4: %v", err)
	}
	fills = book.fillsOf(off.OfferId)
	if len(fills) != 2 || fills[0].State != offerstore.FillFinal || fills[1].State != offerstore.FillFinal {
		t.Fatalf("pass 4 fills = %+v, want both FillFinal", fills)
	}
	if _, ok := w.gatedTail[key]; ok {
		t.Fatal("pass 4: gatedTail should be cleared once final full fill retires order")
	}
}

// When offerstore.SweepExpired removes a gated order before the watcher runs,
// DrainExpiredGated hands it to the watcher so a last-minute fill still reaches
// the real store's /fills and /trades, reaches FillFinal, and if reorged after
// finality does NOT reopen onto the live book.
func TestOfferstoreSweepAndFinalReorgWithRealStore(t *testing.T) {
	gt, off, _, o, tr := makeGatedFixture(t, "G-swept")
	key := signGatedOffer(t, off, gt)
	fillTx := strings.Repeat("33", 32)

	now := time.Unix(offer.GatedDelistAt(gt)-10, 0)
	store := offerstore.New(func() time.Time { return now })
	if _, err := store.Submit(off); err != nil {
		t.Fatalf("store.Submit: %v", err)
	}
	// Advance clock to GatedDelistAt and sweep BEFORE watcher ever runs.
	now = time.Unix(offer.GatedDelistAt(gt), 0)
	if n := store.SweepExpired(); n != 1 {
		t.Fatalf("SweepExpired = %d, want 1", n)
	}
	if _, ok := store.Get(key); ok {
		t.Fatal("order still in store after SweepExpired")
	}

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fillTx, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fillTx, 500, 500),
	}
	fc.txs[fillTx] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) + 15, blocks: map[string]TxStatus{}}
	w := New(ch, NewStoreBook(store), nil)
	w.now = func() time.Time { return now }

	// Pass 1: immediately FillFinal (anchor depth 2 >= 2) and reaches /fills and /trades.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatalf("pass 1: %v", err)
	}
	fills := store.CovenantFills(off.Pair, 10)
	if len(fills) != 1 || fills[0].Txid != fillTx || fills[0].Filled != 500 || fills[0].State != offerstore.FillFinal {
		t.Fatalf("pass 1 store fills = %+v, want FillFinal", fills)
	}
	trades := store.TradesFor(off.Pair, 10)
	if len(trades) != 1 || trades[0].Txid != fillTx {
		t.Fatalf("pass 1 store trades = %+v, want trade recorded", trades)
	}

	// Pass 2: reorg undoes the FINAL fill -> fill becomes FillUndone, order stays
	// OFF the live store (not reopened), and coin returns to gatedTail.
	fc.txs[fillTx] = TxStatus{InChain: false}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.hash = "b100-reorg"
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatalf("pass 2: %v", err)
	}
	fills = store.CovenantFills(off.Pair, 10)
	if len(fills) != 1 || fills[0].State != offerstore.FillUndone {
		t.Fatalf("pass 2 store fills = %+v, want FillUndone", fills)
	}
	if _, ok := store.Get(key); ok {
		t.Fatal("pass 2: expired gated order must NOT be reopened in real store after final fill undo")
	}
	if _, ok := w.gatedTail[key]; !ok {
		t.Fatal("pass 2: coin must be restored to gatedTail after final fill undo")
	}
}

// Block-header MTP binding + expiry finality + orphaned expiry block replacement:
//   - A tip block whose own MedianTime < Expiry cannot establish expiry finality
//     even if TipMedianTime() has moved ahead.
//   - If the observed expiry block is orphaned while MTP stays >= Expiry (even at
//     a higher tip height), the watcher adopts the replacement block and keeps
//     following until that replacement block is certified and buried.
func TestGatedTailFollowsUntilExpiryBlockIsFinal(t *testing.T) {
	gt, off, key, _, tr := makeGatedFixture(t, "G-expiry-final")

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}

	book := &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}
	ch := &mutableMTPChain{
		fakeChain: fc,
		mtp:       offer.GatedDelistAt(gt),
		blocks:    map[string]TxStatus{},
	}
	w := New(ch, book, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt), 0) }

	// Pass 1: delist at GatedDelistAt -> enters gatedTail.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.gatedTail[key]; !ok {
		t.Fatal("pass 1: expected entry in gatedTail")
	}

	// Pass 2: tip b100 header still has MedianTime < Expiry, even though
	// TipMedianTime() jumped ahead (simulating tip advancing mid-pass).
	// Block-header binding must refuse to retire on b100!
	ch.mtp = int64(gt.Expiry) + 10
	ch.blocks["b100"] = TxStatus{InChain: true, Block: "b100", Height: 100, MedianTime: int64(gt.Expiry) - 1, CertPresent: true, Certified: true, BlockAnchor: 95}
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.gatedTail[key]; !ok {
		t.Fatal("pass 2: must NOT retire on block whose own MedianTime < Expiry")
	}

	// Pass 3: b101 crosses Expiry (anchor 100, depth 0 < 2).
	fc.hash = "b101"
	fc.height = 101
	ch.blocks["b101"] = TxStatus{InChain: true, Block: "b101", Height: 101, MedianTime: int64(gt.Expiry), CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.gatedTail[key]; !ok {
		t.Fatal("pass 3: must keep following before expiry block is buried to required depth")
	}

	// Pass 4: b101 is orphaned while MTP STAYS >= Expiry at higher tip b102 (uncertified / depth 0).
	// Exercises the !bs.InChain replacement branch directly without height rollback.
	ch.blocks["b101"] = TxStatus{InChain: false}
	fc.hash = "b102"
	fc.height = 102
	ch.blocks["b102"] = TxStatus{InChain: true, Block: "b102", Height: 102, MedianTime: int64(gt.Expiry) + 5, CertPresent: true, Certified: false, BlockAnchor: 102}
	fc.anchor = AnchorTip{Anchored: true, Height: 104, Status: "ok"}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if gf, ok := w.gatedTail[key]; !ok || gf.expiryBlock != "b102" {
		t.Fatalf("pass 4: expected tail retained with adopted expiryBlock=b102, got ok=%v gf=%+v", ok, gf)
	}

	// Pass 5: b102 is certified and buried at depth 2 >= required 2 -> expiry is final!
	ch.blocks["b102"] = TxStatus{InChain: true, Block: "b102", Height: 102, MedianTime: int64(gt.Expiry) + 5, CertPresent: true, Certified: true, BlockAnchor: 102}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.gatedTail[key]; ok {
		t.Fatal("pass 5: gatedTail should be cleared once replacement expiry block is certified and final")
	}
}

// Listed partial -> delisted -> reorg undoing the partial AND rolling MTP below
// GatedDelistAt: the tail must restore the original funding outpoint instead of
// staying stuck on the orphaned remainder, and catch a replacement fill once.
func TestGatedListedPartialDelistThenReorgBelowCutoff(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-part-reorg")
	fill1 := strings.Repeat("51", 32)
	fill2 := strings.Repeat("52", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	book := &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 30, blocks: map[string]TxStatus{}}
	w := New(ch, book, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)-30, 0) }

	// Pass 1: listed partial fill before cutoff repoints book to fill1:1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if fills := book.fillsOf(off.OfferId); len(fills) != 1 || fills[0].Txid != fill1 {
		t.Fatalf("pass 1 fills = %+v", fills)
	}

	// Pass 2: MTP hits GatedDelistAt (wall clock still before) -> delisted into gatedTail at fill1:1.
	ch.mtp = offer.GatedDelistAt(gt)
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.gatedTail[key]; !ok {
		t.Fatal("pass 2: expected remainder in gatedTail")
	}

	// Pass 3: reorg removes fill1 AND rolls MTP back below GatedDelistAt; fill2 spends original coin.
	ch.mtp = offer.GatedDelistAt(gt) - 10
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b100b", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	fc.hash = "b100b"
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	fills := book.fillsOf(off.OfferId)
	if len(fills) != 2 || fills[0].State != offerstore.FillUndone || fills[1].Txid != fill2 || fills[1].Filled != 500 {
		t.Fatalf("pass 3 fills = %+v, want fill1 undone + fill2 recorded", fills)
	}
}

// If a final partial fill is followed by a second spend whose TxStatus reports
// !InChain (reorg between Inspect and TxStatus), the tail must NOT be dropped
// because of the earlier final partial step; the next pass still records fill2.
func TestGatedFinalPartialThenTransientUnconfirmedSpendKeepsTail(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-h2")
	fill1 := strings.Repeat("61", 32)
	fill2 := strings.Repeat("62", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	// fill1 is ALREADY final on pass 1 (depth 2 >= 2).
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	book := &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt), blocks: map[string]TxStatus{}}
	w := New(ch, book, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt), 0) }

	// Pass 1: partial fill1 recorded as FillFinal, remainder in gatedTail.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.gatedTail[key]; !ok {
		t.Fatal("pass 1: expected remainder in gatedTail")
	}

	// Pass 2: Inspect sees fill2 confirmed, but TxStatus reports !InChain (mid-reorg).
	fc.states[fill1+":1"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
	}
	fc.txs[fill2] = TxStatus{InChain: false, InMempool: true}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.gatedTail[key]; !ok {
		t.Fatal("pass 2: gatedTail was prematurely deleted while second spend was deferred")
	}

	// Pass 3: fill2 re-confirms -> recorded cleanly!
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 101}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	fills := book.fillsOf(off.OfferId)
	if len(fills) != 2 || fills[1].Txid != fill2 || fills[1].Filled != 300 {
		t.Fatalf("pass 3 fills = %+v, want fill1 + fill2", fills)
	}
}

// Cancelling a gated order and relisting the same coin under a new OfferID must
// not put the cancelled order into gatedTail or double-attribute one fill.
func TestGatedCancelAndRelistDoesNotDoubleAttributeFill(t *testing.T) {
	gt, off1, key1, o, tr := makeGatedFixture(t, "G-old")
	gt2, off2, key2, _, _ := makeGatedFixture(t, "G-new")
	fillTx := strings.Repeat("71", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}

	book := &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key1, Offer: off1, Gated: gt, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 100, blocks: map[string]TxStatus{}}
	w := New(ch, book, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)-100, 0) }

	// Pass 1: watcher sees G-old live.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Maker cancels G-old and relists the same outpoint under G-new; fill mines.
	book.remove(key1)
	book.covs = append(book.covs, CovEntry{Key: key2, Offer: off2, Gated: gt2, Active: 500})
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fillTx, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fillTx, 500, 500),
	}
	fc.txs[fillTx] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}

	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(book.fillsOf("G-old")) != 0 {
		t.Fatalf("cancelled G-old must not record fill: %+v", book.fillsOf("G-old"))
	}
	if fills := book.fillsOf("G-new"); len(fills) != 1 || fills[0].Txid != fillTx {
		t.Fatalf("relisted G-new fills = %+v, want single fill", fills)
	}
	if _, ok := w.gatedTail[key1]; ok {
		t.Fatal("cancelled G-old must not enter gatedTail")
	}
}

// An Inspect RPC error past GatedDelistAt must still delist the expired order
// from the live book and retry in gatedTail on the next pass.
func TestGatedInspectErrorPastDelistStillDelistsAndRetriesUnlisted(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-inspect-err")
	fillTx := strings.Repeat("81", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.errs = map[string]error{gt.CovenantTxid + ":0": errors.New("temporary rpc error")}

	book := &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt), blocks: map[string]TxStatus{}}
	w := New(ch, book, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt), 0) }

	// Pass 1: Inspect fails, yet expired order IS delisted and moved to gatedTail.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := book.entry(off.OfferId); ok {
		t.Fatal("pass 1: expired gated order stayed listed despite being past GatedDelistAt")
	}
	if _, ok := w.gatedTail[key]; !ok {
		t.Fatal("pass 1: expected order in gatedTail for retry")
	}

	// Pass 2: RPC recovers and reveals a fill -> recorded unlisted!
	delete(fc.errs, gt.CovenantTxid+":0")
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fillTx, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fillTx, 500, 500),
	}
	fc.txs[fillTx] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if fills := book.fillsOf(off.OfferId); len(fills) != 1 || fills[0].Txid != fillTx {
		t.Fatalf("pass 2 fills = %+v, want fill recorded after retry", fills)
	}
}

// Listed partial -> store.SweepExpired (queuing remainder) -> reorg removes
// partial before next pass -> Step 0 drain must NOT overwrite the original
// funding outpoint restored by Step 1 undo; replacement fill is recorded once.
func TestGatedListedPartialStoreSweepThenReorgBeforeDrain(t *testing.T) {
	gt, off, _, o, tr := makeGatedFixture(t, "G-sweep-reorg")
	_ = signGatedOffer(t, off, gt)
	fill1 := strings.Repeat("91", 32)
	fill2 := strings.Repeat("92", 32)

	now := time.Unix(offer.GatedDelistAt(gt)-30, 0)
	store := offerstore.New(func() time.Time { return now })
	if _, err := store.Submit(off); err != nil {
		t.Fatalf("store.Submit: %v", err)
	}

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 30, blocks: map[string]TxStatus{}}
	w := New(ch, NewStoreBook(store), nil)
	w.now = func() time.Time { return now }

	// Pass 1: listed partial fill1 repoints real store entry to fill1:1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if fills := store.CovenantFills(off.Pair, 10); len(fills) != 1 || fills[0].Txid != fill1 {
		t.Fatalf("pass 1 fills = %+v", fills)
	}

	// Store sweeps expired gated order at fill1:1, THEN reorg orphans fill1
	// and fill2 spends the original funding coin BEFORE the watcher's next pass.
	now = time.Unix(offer.GatedDelistAt(gt), 0)
	if n := store.SweepExpired(); n != 1 {
		t.Fatalf("SweepExpired = %d, want 1", n)
	}
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b100b", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	fc.hash = "b100b"

	// Pass 2: drain runs in Step 0, undo restores original funding coin in Step 1,
	// Step 2b inspects original coin and records fill2!
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	fills := store.CovenantFills(off.Pair, 10)
	if len(fills) != 2 || fills[0].State != offerstore.FillUndone || fills[1].Txid != fill2 || fills[1].Filled != 500 {
		t.Fatalf("pass 2 fills = %+v, want fill1 undone + fill2 recorded", fills)
	}
}

// Listed partial -> delist -> final unlisted full fill (which clears gatedTail)
// -> deep reorg invalidating BOTH fills and rolling MTP below cutoff: must NOT
// reopen onto the live book and must restore original funding coin in gatedTail.
func TestGatedListedPartialDelistFinalFullFillThenDeepReorgBelowCutoff(t *testing.T) {
	gt, off, _, o, tr := makeGatedFixture(t, "G-deep-reorg")
	key := signGatedOffer(t, off, gt)
	fill1 := strings.Repeat("a1", 32)
	fill2 := strings.Repeat("a2", 32)
	fill3 := strings.Repeat("a3", 32)

	now := time.Unix(offer.GatedDelistAt(gt)-30, 0)
	store := offerstore.New(func() time.Time { return now })
	if _, err := store.Submit(off); err != nil {
		t.Fatal(err)
	}

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 30, blocks: map[string]TxStatus{}}
	w := New(ch, NewStoreBook(store), nil)
	w.now = func() time.Time { return now }

	// Pass 1: listed partial fill1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: MTP reaches cutoff -> delisted into gatedTail at fill1:1.
	ch.mtp = offer.GatedDelistAt(gt)
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 3: unlisted full fill2 reaches finality immediately -> gatedTail cleared.
	fc.states[fill1+":1"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 101}
	fc.anchor = AnchorTip{Anchored: true, Height: 103, Status: "ok"}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.gatedTail[key]; ok {
		t.Fatal("pass 3: expected gatedTail cleared after final full fill")
	}

	// Pass 4: deep reorg invalidates BOTH fill1 and fill2 and rolls MTP below cutoff;
	// fill3 spends the original coin. Must NOT reopen in store; must record fill3.
	ch.mtp = offer.GatedDelistAt(gt) - 10
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.txs[fill2] = TxStatus{InChain: false}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill3, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill3, 500, 500),
	}
	fc.txs[fill3] = TxStatus{InChain: true, Block: "b100c", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	fc.hash = "b100c"
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Get(key); ok {
		t.Fatal("pass 4: previously delisted gated order must NOT reopen in store after deep reorg")
	}
	fills := store.CovenantFills(off.Pair, 10)
	if len(fills) != 3 || fills[0].State != offerstore.FillUndone || fills[1].State != offerstore.FillUndone || fills[2].Txid != fill3 {
		t.Fatalf("pass 4 fills = %+v, want fill1+fill2 undone and fill3 recorded", fills)
	}
}

// raceBook simulates a SweepExpired occurring AFTER SnapshotCovenants while
// RemoveGatedExpired returns an error on the already-removed key. Because
// DrainExpiredGated runs at Step 0 (before SnapshotCovenants), the swept entry
// stays queued for the next pass and is never lost.
type raceBook struct {
	*fakeBook
	onSnapshot func()
	drained    []CovEntry
	delistErr  error
}

func (b *raceBook) SnapshotCovenants() []CovEntry {
	out := b.fakeBook.SnapshotCovenants()
	if b.onSnapshot != nil {
		fn := b.onSnapshot
		b.onSnapshot = nil
		fn()
	}
	return out
}

func (b *raceBook) DrainExpiredGated() []CovEntry {
	out := b.drained
	b.drained = nil
	return out
}

func (b *raceBook) RemoveGatedExpired(k offerstore.Key) error {
	if b.delistErr != nil {
		return b.delistErr
	}
	b.remove(k)
	return nil
}

func TestGatedSweepAfterSnapshotWithAbsentRemoveErrorNeverDropsOrder(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-race")
	fillTx := strings.Repeat("b1", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}

	rb := &raceBook{
		fakeBook:  newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500}),
		delistErr: errors.New("not found"),
	}
	rb.onSnapshot = func() {
		// Sweep removes from book and queues handoff AFTER SnapshotCovenants.
		rb.remove(key)
		rb.drained = append(rb.drained, CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})
	}

	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt), blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt), 0) }

	// Pass 1: sweep raced after SnapshotCovenants and RemoveGatedExpired errored,
	// so rb.drained is STILL intact for Pass 2.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(rb.drained) != 1 {
		t.Fatalf("pass 1: expected swept entry preserved in queue, len=%d", len(rb.drained))
	}

	// Pass 2: fill confirms -> Step 0 drains rb.drained, Step 2b records fill!
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fillTx, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fillTx, 500, 500),
	}
	fc.txs[fillTx] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if fills := rb.fillsOf(off.OfferId); len(fills) != 1 || fills[0].Txid != fillTx {
		t.Fatalf("pass 2 fills = %+v, want fill recorded after racing sweep", fills)
	}
}

// Two tail entries referencing the same outpoint must be persistently
// deduplicated in deterministic key order so a fill is never double-attributed
// across multiple reconciliation passes.
func TestGatedDuplicateTailOutpointDeduplicatedAcrossPasses(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-dup-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-dup-B")
	fillTx := strings.Repeat("c1", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fillTx, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fillTx, 500, 500),
	}
	fc.txs[fillTx] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	book := &gatedBook{fakeBook: newFakeBook()}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) + 10, blocks: map[string]TxStatus{}}
	w := New(ch, book, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)+10, 0) }
	w.gatedTail[keyA] = &gatedFollow{entry: CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500}}
	w.gatedTail[keyB] = &gatedFollow{entry: CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500}}

	// Pass 1: A wins deterministically and records the final fill; B is permanently dropped.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2 & Pass 3: B must NOT resurface or record the same spend again.
	for pass := 2; pass <= 3; pass++ {
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
	}
	if len(book.fills) != 1 || book.fills[0].Order != keyA || book.fills[0].Txid != fillTx {
		t.Fatalf("fills across 3 passes = %+v, want single fill attributed to %v", book.fills, keyA)
	}
}

// If RemoveGatedExpired transiently fails during undo while the stale remainder
// listing stays in SnapshotCovenants, the watcher must keep the restored
// original funding outpoint authoritative (not discard it) and record a
// replacement fill while retrying delisting.
func TestGatedUndoDelistFailurePreservesRestoredOutpoint(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-undo-delist-err")
	fill1 := strings.Repeat("d1", 32)
	fill2 := strings.Repeat("d2", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &raceBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 30, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)-30, 0) }

	// Pass 1: listed partial fill1 repoints rb to fill1:1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Pass 2: past cutoff, fill1 is reorged out and fill2 spends the original coin,
	// while RemoveGatedExpired transiently errors (so stale fill1:1 stays in rb).
	ch.mtp = offer.GatedDelistAt(gt) + 5
	rb.delistErr = errors.New("transient delist error")
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b100b", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	fc.hash = "b100b"
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	fills := rb.fillsOf(off.OfferId)
	if len(fills) != 2 || fills[0].State != offerstore.FillUndone || fills[1].Txid != fill2 || fills[1].Filled != 500 {
		t.Fatalf("pass 2 fills = %+v, want fill1 undone + fill2 recorded despite transient delist failure", fills)
	}

	// Pass 3: RemoveGatedExpired recovers -> stale listing is cleaned up cleanly.
	rb.delistErr = nil
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(off.OfferId); ok {
		t.Fatal("pass 3: stale listing should be removed once RemoveGatedExpired recovers")
	}
}

// Staggered duplicate handoffs across successive passes (A finishes final fill
// on pass 1, B is drained on pass 2 with the same outpoint) must NOT record the
// same on-chain spend twice.
func TestGatedStaggeredDuplicateTailHandoffDoesNotDoubleAttribute(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-stag-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-stag-B")
	fillTx := strings.Repeat("e1", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fillTx, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fillTx, 500, 500),
	}
	fc.txs[fillTx] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &raceBook{fakeBook: newFakeBook()}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) + 10, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)+10, 0) }

	// Pass 1: A arrives and records final fill, retiring A's tail.
	rb.drained = []CovEntry{{Key: keyA, Offer: offA, Gated: gtA, Active: 500}}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(rb.fills) != 1 {
		t.Fatalf("pass 1 fills = %+v, want 1", rb.fills)
	}

	// Pass 2: B arrives late referencing the exact same spent outpoint.
	rb.drained = []CovEntry{{Key: keyB, Offer: offB, Gated: gtB, Active: 500}}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(rb.fills) != 1 || rb.fills[0].Order != keyA {
		t.Fatalf("pass 2 fills = %+v, want single fill attributed to A only", rb.fills)
	}
	if _, ok := w.gatedTail[keyB]; ok {
		t.Fatal("pass 2: duplicate B tail should be retired after cross-key spend match")
	}
}

// A second undo while pendingDelist is still set must preserve pendingDelist
// (so the stale listing cannot overwrite the restored tail), and once the stale
// listing disappears from SnapshotCovenants (e.g. swept externally), pendingDelist
// clears so final retirement completes cleanly.
func TestGatedSecondUndoPreservesPendingDelistAndRetiresWhenSwept(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-undo2-pending")
	fill1 := strings.Repeat("f1", 32)
	fill2 := strings.Repeat("f2", 32)
	fill3 := strings.Repeat("f3", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &raceBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 30, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)-30, 0) }

	// Pass 1: listed partial fill1 repoints rb to fill1:1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Pass 2: past cutoff, fill1 undone + fill2 recorded while RemoveGatedExpired fails -> pendingDelist=true.
	ch.mtp = offer.GatedDelistAt(gt) + 5
	rb.delistErr = errors.New("still failing")
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b100b", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	fc.hash = "b100b"
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if gf := w.gatedTail[key]; gf == nil || !gf.pendingDelist {
		t.Fatalf("pass 2: want pendingDelist=true, got %+v", gf)
	}

	// Pass 3: fill2 ALSO reorgs out while stale listing is STILL in rb and RemoveGatedExpired still fails;
	// fill3 spends original coin -> pendingDelist must stay true so fill3 is still recorded!
	fc.txs[fill2] = TxStatus{InChain: false}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill3, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill3, 500, 500),
	}
	fc.txs[fill3] = TxStatus{InChain: true, Block: "b100c", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	fc.hash = "b100c"
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	fills := rb.fillsOf(off.OfferId)
	if len(fills) != 3 || fills[0].State != offerstore.FillUndone || fills[1].State != offerstore.FillUndone || fills[2].Txid != fill3 {
		t.Fatalf("pass 3 fills = %+v, want fill1+fill2 undone and fill3 recorded", fills)
	}

	// Pass 4: stale listing removed externally (e.g. SweepExpired) and fill3 reaches finality ->
	// pendingDelist clears automatically and tail retires cleanly!
	rb.remove(key)
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.gatedTail[key]; ok {
		t.Fatal("pass 4: gatedTail should retire cleanly once stale listing disappears and fill3 is final")
	}
}

// Tail deduplication must preserve pendingDelist even if a competing duplicate
// tail sorts lexicographically earlier, so a subsequent undo still keeps
// pendingDelist and records the next replacement fill without duplicating.
func TestGatedDuplicateTailPreservesPendingDelistAcrossUndo(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-z-owner")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-a-dup")
	fill1 := strings.Repeat("1a", 32)
	fill2 := strings.Repeat("1b", 32)
	fill3 := strings.Repeat("1c", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &raceBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 30, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-30, 0) }

	// Pass 1: listed partial fill1 repoints rb to fill1:1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Pass 2: past cutoff, fill1 undone + fill2 recorded while RemoveGatedExpired fails -> pendingDelist=true on keyA.
	ch.mtp = offer.GatedDelistAt(gtA) + 5
	rb.delistErr = errors.New("still failing")
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b100b", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	fc.hash = "b100b"
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Pass 3: competing duplicate keyB (sorts BEFORE keyA) is drained with same original outpoint.
	// keyA's pendingDelist must survive and keyB must be dropped without duplicating fill2.
	rb.drained = []CovEntry{{Key: keyB, Offer: offB, Gated: gtB, Active: 500}}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if gf := w.gatedTail[keyA]; gf == nil || !gf.pendingDelist {
		t.Fatalf("pass 3: keyA pendingDelist lost during dedup: %+v", gf)
	}
	if _, ok := w.gatedTail[keyB]; ok {
		t.Fatal("pass 3: duplicate keyB should be dropped")
	}

	// Pass 4: fill2 is orphaned and fill3 spends original coin while stale listing still fails delist.
	fc.txs[fill2] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill3, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill3, 500, 500),
	}
	fc.txs[fill3] = TxStatus{InChain: true, Block: "b100c", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	fc.hash = "b100c"
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	fills := rb.fillsOf(offA.OfferId)
	if len(fills) != 3 || fills[0].State != offerstore.FillUndone || fills[1].State != offerstore.FillUndone || fills[2].Txid != fill3 {
		t.Fatalf("pass 4 fills = %+v, want fill1+fill2 undone and fill3 recorded", fills)
	}
}

type repointErrBook struct {
	*fakeBook
	repointErr error
}

func (b *repointErrBook) Repoint(k offerstore.Key, txid string, vout uint32, size uint64, reRested bool) error {
	if b.repointErr != nil {
		return b.repointErr
	}
	return b.fakeBook.Repoint(k, txid, vout, size, reRested)
}

// A transient book.Repoint error on a listed partial fill before cutoff must be
// retried on the next pass without recording a duplicate fill, so subsequent
// remainder fills are still detected.
func TestGatedTransientRepointErrorRetriesWithoutDuplicateFill(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-repoint-retry")
	fill1 := strings.Repeat("2a", 32)
	fill2 := strings.Repeat("2b", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	eb := &repointErrBook{
		fakeBook:   newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500}),
		repointErr: errors.New("transient repoint failure"),
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 100, blocks: map[string]TxStatus{}}
	w := New(ch, eb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)-100, 0) }

	// Pass 1: fill1 recorded once, but Repoint fails transiently so listing stays at original outpoint.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if fills := eb.fillsOf(off.OfferId); len(fills) != 1 || fills[0].Txid != fill1 {
		t.Fatalf("pass 1 fills = %+v", fills)
	}
	if e, ok := eb.entry(off.OfferId); !ok || e.Active != 0 {
		t.Fatalf("pass 1 entry = %+v (ok=%v), want deactivated Active=0 on failed Repoint", e, ok)
	}

	// Pass 2: Repoint recovers -> retries repoint to fill1:1 with Active=0
	// (uninspected remainder) WITHOUT duplicating fill1!
	eb.repointErr = nil
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if fills := eb.fillsOf(off.OfferId); len(fills) != 1 {
		t.Fatalf("pass 2 duplicated fill1: %+v", fills)
	}
	e, ok := eb.entry(off.OfferId)
	if !ok {
		t.Fatal("pass 2: entry missing")
	}
	if txid, vout := e.outpoint(); txid != fill1 || vout != 1 || e.Active != 0 {
		t.Fatalf("pass 2 entry = %s:%d active=%d, want %s:1 active=0", txid, vout, e.Active, fill1)
	}

	// Pass 3: fill2 spends fill1:1 -> recorded cleanly!
	fc.states[fill1+":1"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if fills := eb.fillsOf(off.OfferId); len(fills) != 2 || fills[1].Txid != fill2 {
		t.Fatalf("pass 3 fills = %+v, want fill1 + fill2", fills)
	}
}

// Before cutoff, a transient Repoint error during undo must NOT delist the
// still-valid gated order; it retries Repoint on the next pass and keeps the
// order live on the book at its restored original outpoint.
func TestGatedPreCutoffUndoTransientRepointFailureRestoresListing(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-pre-undo-repoint")
	fill1 := strings.Repeat("3a", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	eb := &repointErrBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, eb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)-300, 0) }

	// Pass 1: listed partial fill1 repoints book to fill1:1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Pass 2: still well before cutoff, fill1 is reorged out while Repoint fails transiently.
	eb.repointErr = errors.New("transient undo repoint error")
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.hash = "b100b"
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if gf := w.gatedTail[key]; gf == nil || !gf.pendingRestore || gf.pendingDelist {
		t.Fatalf("pass 2: want pendingRestore=true, pendingDelist=false, got %+v", gf)
	}
	if e, ok := eb.entry(off.OfferId); !ok || e.Active != 0 {
		t.Fatalf("pass 2: orphaned remainder listing exposed Active=%d (ok=%v) while Repoint failed", e.Active, ok)
	}

	// Pass 3: Repoint recovers while still before cutoff -> order stays LIVE on the
	// book at its original funding outpoint and gatedTail is cleared!
	eb.repointErr = nil
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.gatedTail[key]; ok {
		t.Fatal("pass 3: gatedTail should be cleared after pre-cutoff restore succeeds")
	}
	e, ok := eb.entry(off.OfferId)
	if !ok {
		t.Fatal("pass 3: still-valid gated order was mistakenly delisted")
	}
	if txid, vout := e.outpoint(); txid != gt.CovenantTxid || vout != 0 || e.Active != 500 {
		t.Fatalf("pass 3 entry = %s:%d active=%d, want original %s:0 active=500", txid, vout, e.Active, gt.CovenantTxid)
	}
}

type removeErrBook struct {
	*gatedBook
	removeErr error
}

func (b *removeErrBook) RemoveFilled(k offerstore.Key, spender string) error {
	if b.removeErr != nil {
		return b.removeErr
	}
	return b.gatedBook.RemoveFilled(k, spender)
}

// A transient RemoveFilled error on finality must be retried on subsequent
// passes instead of leaving the finalized order stuck in the book.
func TestGatedFinalRemoveFilledRetriesAfterTransientError(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-rm-retry")
	fillTx := strings.Repeat("4a", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fillTx, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fillTx, 500, 500),
	}
	fc.txs[fillTx] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &removeErrBook{
		gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})},
		removeErr: errors.New("transient remove error"),
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) + 10, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)+10, 0) }

	// Pass 1: confirmed fill recorded (not yet final).
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: reaches finality, RemoveFilled fails transiently -> entry still in book.
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(off.OfferId); !ok {
		t.Fatal("pass 2: expected entry still in book while RemoveFilled errored")
	}
	// Pass 3: RemoveFilled recovers -> retried cleanly and order removed as filled!
	rb.removeErr = nil
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(off.OfferId); ok {
		t.Fatal("pass 3: finalized order should be removed once RemoveFilled recovers")
	}
}

// An immediately-final fill or refund whose RemoveFilled/RemoveRefunded fails
// on discovery must retry removal on the next pass (not leave s.removed=true).
func TestGatedImmediatelyFinalRemoveRetriesAfterTransientError(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-imm-rm-retry")
	fillTx := strings.Repeat("5a", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"} // already depth 2 >= 2
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fillTx, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fillTx, 500, 500),
	}
	fc.txs[fillTx] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &removeErrBook{
		gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})},
		removeErr: errors.New("transient immediate remove error"),
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) + 10, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)+10, 0) }

	// Pass 1: immediately final fill recorded, RemoveFilled fails -> must NOT
	// fall through to RemoveGatedExpired; entry stays in book for terminal retry.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(rb.delisted) != 0 {
		t.Fatalf("pass 1: failed immediate RemoveFilled fell through to RemoveGatedExpired: %v", rb.delisted)
	}
	if _, ok := rb.entry(off.OfferId); !ok {
		t.Fatal("pass 1: expected entry still in book after failed immediate removal")
	}
	// Pass 2: RemoveFilled recovers -> retried and order removed as filled!
	rb.removeErr = nil
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(off.OfferId); ok {
		t.Fatal("pass 2: immediately-final order should be removed once RemoveFilled recovers")
	}
	if ops := rb.ops(off.OfferId); len(ops) == 0 || ops[len(ops)-1] != "filled" {
		t.Fatalf("pass 2 ops = %v, want terminal filled", ops)
	}
}

// A replacement full fill landing while pendingRestore is active must NOT
// restore the spent coin back onto the book when Repoint recovers; instead it
// retires the listing via RemoveFilled once final.
func TestGatedFullFillDuringPendingRestoreRemovesListingWhenFinal(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-pend-restore-fill")
	fill1 := strings.Repeat("6a", 32)
	fill2 := strings.Repeat("6b", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	eb := &repointErrBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, eb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)-300, 0) }

	// Pass 1: listed partial fill1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: pre-cutoff undo fails Repoint -> pendingRestore=true; replacement full fill2 lands!
	eb.repointErr = errors.New("transient repoint failure")
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b100b", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	fc.hash = "b100b"
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 3: Repoint recovers AND fill2 becomes final -> listing is removed (NOT repointed live!).
	eb.repointErr = nil
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := eb.entry(off.OfferId); ok {
		t.Fatal("pass 3: fully spent order must be removed, not restored onto live book")
	}
	if _, ok := w.gatedTail[key]; ok {
		t.Fatal("pass 3: gatedTail should be cleared after final full fill removes listing")
	}
}

// A replacement partial fill after pre-cutoff restoration recovers must stay
// listed (unlisted=false), so a subsequent pre-cutoff reorg of that replacement
// restores the order back onto the live book rather than delisting it.
func TestGatedPreCutoffUndoRestoreThenReplacementPartialReorgStaysListed(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-undo2-restore")
	fill1 := strings.Repeat("7a", 32)
	fill2 := strings.Repeat("7b", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	eb := &repointErrBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, eb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)-300, 0) }

	// Pass 1: listed partial fill1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: pre-cutoff undo fails Repoint -> pendingRestore=true.
	eb.repointErr = errors.New("still failing")
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 150),
	}
	fc.states[fill2+":1"] = CovState{
		Unspent: true, Value: 350, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b100b", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	fc.hash = "b100b"
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 3: Repoint recovers while still pre-cutoff -> restores original coin,
	// then Step 2 inspects it and records fill2 as a normal listed partial (unlisted=false)!
	eb.repointErr = nil
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 4: fill2 ALSO reorgs out while still pre-cutoff -> restores cleanly on live book!
	fc.txs[fill2] = TxStatus{InChain: false}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.hash = "b100c"
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	e, ok := eb.entry(off.OfferId)
	if !ok {
		t.Fatal("pass 4: still-valid order should remain live after second pre-cutoff undo")
	}
	if txid, vout := e.outpoint(); txid != gt.CovenantTxid || vout != 0 || e.Active != 500 {
		t.Fatalf("pass 4 entry = %s:%d active=%d, want original %s:0 active=500", txid, vout, e.Active, gt.CovenantTxid)
	}
	if _, ok := w.gatedTail[key]; ok {
		t.Fatal("pass 4: gatedTail should remain empty for pre-cutoff live order")
	}
}

type reopenHoldErrBook struct {
	*gatedBook
	reopenErr error
	holdErr   error
}

func (b *reopenHoldErrBook) Reopen(o *seqobv1.Offer, active uint64) error {
	if b.reopenErr != nil {
		return b.reopenErr
	}
	k := offerstore.Key{MakerPubkey: o.GetMakerPubkey(), OfferID: o.GetOfferId()}
	if b.find(k) < 0 {
		b.covs = append(b.covs, CovEntry{Key: k, Offer: o, Terms: o.GetCovenant(), Sim: o.GetSimplicityCovenant(), Gated: o.GetGatedOrder(), Active: active})
	}
	return nil
}

func (b *reopenHoldErrBook) HoldForSpend(k offerstore.Key, spender string) error {
	if b.holdErr != nil {
		return b.holdErr
	}
	return b.gatedBook.HoldForSpend(k, spender)
}

// Failed Reopen during pre-cutoff undo followed by a second undo (while still
// absent) and then Reopen recovery with an immediately-final replacement fill
// must inspect and retire the reopened order on the very same pass.
func TestGatedFailedReopenSecondUndoThenRecoveryWithFinalFill(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-reopen-rec")
	fill1 := strings.Repeat("8a", 32)
	fill2 := strings.Repeat("8b", 32)
	fill3 := strings.Repeat("8c", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)-300, 0) }

	// Pass 1: listed partial fill1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: final full fill2 removes listing.
	fc.states[fill1+":1"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(off.OfferId); ok {
		t.Fatal("pass 2: expected listing removed after final fill2")
	}

	// Pass 3: fill2 undone before cutoff while Reopen fails -> pendingRestore at fill1:1.
	rb.reopenErr = errors.New("transient reopen failure")
	fc.txs[fill2] = TxStatus{InChain: false}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if gf := w.gatedTail[key]; gf == nil || !gf.pendingRestore {
		t.Fatalf("pass 3: want pendingRestore=true, got %+v", gf)
	}

	// Pass 4: fill1 ALSO undone while still absent and Reopen still fails ->
	// pendingRestore preserved at original funding outpoint (not dropped!).
	fc.txs[fill1] = TxStatus{InChain: false}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if gf := w.gatedTail[key]; gf == nil || !gf.pendingRestore {
		t.Fatalf("pass 4: want pendingRestore preserved at original outpoint, got %+v", gf)
	}
	if txid, vout := w.gatedTail[key].entry.outpoint(); txid != gt.CovenantTxid || vout != 0 {
		t.Fatalf("pass 4 outpoint = %s:%d, want original %s:0", txid, vout, gt.CovenantTxid)
	}

	// Pass 5: Reopen recovers while immediately-final fill3 spends original coin ->
	// inspected and removed as filled in the VERY SAME pass!
	rb.reopenErr = nil
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill3, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill3, 500, 500),
	}
	fc.txs[fill3] = TxStatus{InChain: true, Block: "b100b", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(off.OfferId); ok {
		t.Fatal("pass 5: immediately-final fill3 must remove reopened listing in same pass")
	}
	fills := rb.fillsOf(off.OfferId)
	if len(fills) != 3 || fills[2].Txid != fill3 || fills[2].State != offerstore.FillFinal {
		t.Fatalf("pass 5 fills = %+v, want fill3 FillFinal", fills)
	}
}

// A transient HoldForSpend error on a non-final whole fill must be retried in
// recheck() so the spent order is held at Active=0 before finality.
func TestGatedFailedHoldForSpendRetriesInRecheck(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-hold-retry")
	fillTx := strings.Repeat("9a", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fillTx, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fillTx, 500, 500),
	}
	fc.txs[fillTx] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenHoldErrBook{
		gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})},
		holdErr:   errors.New("transient hold error"),
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) + 10, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)+10, 0) }

	// Pass 1: fill recorded, HoldForSpend fails -> ReconcileLive(0) immediately
	// drops Active to 0, NOT delisted as expired, and s.held remains false for retry.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(rb.delisted) != 0 {
		t.Fatalf("pass 1: failed HoldForSpend fell through to RemoveGatedExpired: %v", rb.delisted)
	}
	if e, ok := rb.entry(off.OfferId); !ok || e.Active != 0 {
		t.Fatalf("pass 1 entry = %+v (ok=%v), want Active=0 fallback on failed HoldForSpend", e, ok)
	}
	if ops := rb.ops(off.OfferId); len(ops) > 0 && ops[len(ops)-1] == "hold" {
		t.Fatalf("pass 1: unexpected hold op before retry: %v", ops)
	}

	// Pass 2: HoldForSpend recovers (still not final) -> recheck retries HoldForSpend!
	rb.holdErr = nil
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if e, ok := rb.entry(off.OfferId); !ok || e.Active != 0 {
		t.Fatalf("pass 2 entry = %+v (ok=%v), want held Active=0 after retry", e, ok)
	}
	if ops := rb.ops(off.OfferId); len(ops) == 0 || ops[len(ops)-1] != "hold" {
		t.Fatalf("pass 2 ops = %v, want retried hold op", ops)
	}
}

type reopenRepointRemoveHoldBook struct {
	*reopenHoldErrBook
	repointErr error
	removeErr  error
	onSnapshot func()
}

func (b *reopenRepointRemoveHoldBook) SnapshotCovenants() []CovEntry {
	out := b.reopenHoldErrBook.SnapshotCovenants()
	if b.onSnapshot != nil {
		fn := b.onSnapshot
		b.onSnapshot = nil
		fn()
	}
	return out
}

func (b *reopenRepointRemoveHoldBook) Repoint(k offerstore.Key, txid string, vout uint32, size uint64, reRested bool) error {
	if b.repointErr != nil {
		return b.repointErr
	}
	return b.reopenHoldErrBook.Repoint(k, txid, vout, size, reRested)
}

func (b *reopenRepointRemoveHoldBook) RemoveFilled(k offerstore.Key, spender string) error {
	if b.removeErr != nil {
		return b.removeErr
	}
	return b.reopenHoldErrBook.RemoveFilled(k, spender)
}

// Reopen succeeding while Repoint fails must keep the reopened entry at
// Active=0 so spent liquidity is never exposed on the live book.
func TestGatedReopenSuccessWithFailedRepointDoesNotExposeActiveLiquidity(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-reopen-no-active")
	fill1 := strings.Repeat("aa", 32)
	fill2 := strings.Repeat("ab", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 500),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenRepointRemoveHoldBook{
		reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}},
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)-300, 0) }

	// Pass 1: final fill1 removes listing.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: fill1 undone while Reopen fails -> pendingRestore=true.
	rb.reopenErr = errors.New("reopen fail")
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b100b", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 3: Reopen succeeds, Repoint fails -> reopened entry MUST have Active=0!
	rb.reopenErr = nil
	rb.repointErr = errors.New("repoint fail")
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if e, ok := rb.entry(off.OfferId); ok && e.Active != 0 {
		t.Fatalf("pass 3: reopened entry exposed Active=%d while Repoint failed", e.Active)
	}
	// Pass 4: Repoint recovers -> immediately-final fill2 retires the listing!
	rb.repointErr = nil
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(off.OfferId); ok {
		t.Fatal("pass 4: spent listing should be removed once Repoint recovers")
	}
}

// If HoldForSpend failed before finality AND RemoveFilled fails on finality,
// recheck() must still retry HoldForSpend as a fallback so Active drops to 0.
func TestGatedFinalRemoveFailureStillRetriesHoldForSpend(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-final-hold-fb")
	fillTx := strings.Repeat("ba", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fillTx, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fillTx, 500, 500),
	}
	fc.txs[fillTx] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenRepointRemoveHoldBook{
		reopenHoldErrBook: &reopenHoldErrBook{
			gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})},
			holdErr:   errors.New("transient hold error"),
		},
		removeErr: errors.New("persistent remove error"),
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) + 10, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)+10, 0) }

	// Pass 1: non-final fill, HoldForSpend fails.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: reaches finality while RemoveFilled fails, HoldForSpend recovers -> Active drops to 0!
	rb.holdErr = nil
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if e, ok := rb.entry(off.OfferId); !ok || e.Active != 0 {
		t.Fatalf("pass 2 entry = %+v (ok=%v), want held Active=0 while RemoveFilled still errors", e, ok)
	}
}

// Cancel A + relist same coin as B mid-pass after SnapshotCovenants: A records
// partial fill1, next pass B hits cross-key idempotency, repoints B to fill1:1
// WITHOUT duplicating fill1, and catches remainder fill2!
func TestGatedCancelRelistMidPassProgressesRemainderWithoutDuplicateFill(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-race-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-race-B")
	fill1 := strings.Repeat("ca", 32)
	fill2 := strings.Repeat("cb", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenRepointRemoveHoldBook{
		reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
	}
	rb.onSnapshot = func() {
		// Maker cancels A and relists the same outpoint as B right after snapshot.
		rb.remove(keyA)
		rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: stale snapshot records fill1 under A.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: B sees fill1 via cross-key guard -> repoints B to fill1:1 with
	// Active=0 (uninspected remainder) WITHOUT duplicating fill1!
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(rb.fills) != 1 || rb.fills[0].Txid != fill1 {
		t.Fatalf("pass 2 fills = %+v, want exactly 1 fill (no duplicate)", rb.fills)
	}
	if e, ok := rb.entry(offB.OfferId); !ok || e.Active != 0 {
		t.Fatalf("pass 2: B entry = %+v (ok=%v), want Active=0 until remainder is inspected", e, ok)
	}
	// Pass 3: B inspects fill1:1 -> records fill2 and holds B at Active=0!
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(rb.fills) != 2 || rb.fills[0].Txid != fill1 || rb.fills[1].Txid != fill2 {
		t.Fatalf("pass 3 fills = %+v, want exactly [fill1, fill2]", rb.fills)
	}
	if e, ok := rb.entry(offB.OfferId); ok && e.Active != 0 {
		t.Fatalf("pass 3: B still has Active=%d after full remainder fill2", e.Active)
	}
}

type drainableReopenBook struct {
	*reopenRepointRemoveHoldBook
	drained []CovEntry
}

func (b *drainableReopenBook) DrainExpiredGated() []CovEntry {
	out := b.drained
	b.drained = nil
	return out
}

// Cancel A + relist as B mid-pass, A records partial fill1, THEN B is swept
// before pass 2 -> B's unlisted tail must take over tracking fill1:1 (since
// canceled A owns neither a listing nor a tail) and record fill2 without
// duplicating fill1.
func TestGatedCancelRelistMidPassSweptHandoffFollowsRemainder(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-sw-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-sw-B")
	fill1 := strings.Repeat("da", 32)
	fill2 := strings.Repeat("db", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}

	db := &drainableReopenBook{
		reopenRepointRemoveHoldBook: &reopenRepointRemoveHoldBook{
			reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
		},
	}
	db.onSnapshot = func() {
		db.remove(keyA)
		db.covs = append(db.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, db, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: stale snapshot records fill1 under canceled A.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Between pass 1 and pass 2, SweepExpired removes B and queues its original outpoint.
	db.remove(keyB)
	db.drained = append(db.drained, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	ch.mtp = offer.GatedDelistAt(gtB)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtB), 0) }

	// Pass 2: B drains into gatedTail, hits cross-key fill1, advances to fill1:1 (no dup fill1).
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(db.fills) != 1 || db.fills[0].Txid != fill1 {
		t.Fatalf("pass 2 fills = %+v, want single fill1", db.fills)
	}
	if gf := w.gatedTail[keyB]; gf == nil {
		t.Fatal("pass 2: expected B tail retained at fill1:1")
	} else if txid, vout := gf.entry.outpoint(); txid != fill1 || vout != 1 {
		t.Fatalf("pass 2 tail outpoint = %s:%d, want %s:1", txid, vout, fill1)
	}

	// Pass 3: B's unlisted tail inspects fill1:1 -> records fill2!
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(db.fills) != 2 || db.fills[0].Txid != fill1 || db.fills[1].Txid != fill2 {
		t.Fatalf("pass 3 fills = %+v, want [fill1, fill2]", db.fills)
	}
}

// Initial undo() where Reopen succeeds and Repoint fails must still reopen the
// gated entry with Active=0 so spent liquidity is never advertised on the book.
func TestGatedInitialUndoReopenSuccessFailedRepointKeepsZeroActive(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-init-undo-0")
	fill1 := strings.Repeat("ea", 32)
	fill2 := strings.Repeat("eb", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 500),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenRepointRemoveHoldBook{
		reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}},
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)-300, 0) }

	// Pass 1: final fill1 removes listing.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: fill1 undone before cutoff; initial Reopen succeeds, initial Repoint fails.
	rb.repointErr = errors.New("repoint fail")
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b100b", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if e, ok := rb.entry(off.OfferId); !ok || e.Active != 0 {
		t.Fatalf("pass 2 entry = %+v (ok=%v), want reopened with Active=0 while Repoint fails", e, ok)
	}
	// Pass 3: Repoint recovers -> fill2 retires listing.
	rb.repointErr = nil
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(off.OfferId); ok {
		t.Fatal("pass 3: expected listing retired by immediately-final fill2")
	}
}

// Cancel A + relist B -> A records partial fill1 -> B advances to fill1:1 via
// cross-key alias -> fill1 is orphaned: B must restore to the original funding
// outpoint, canceled A must NOT be resurrected, and replacement fill2 is recorded once.
func TestGatedCancelRelistCrossKeyPartialReorgRestoresRelistedOrder(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-reorg-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-reorg-B")
	fill1 := strings.Repeat("fa", 32)
	fill2 := strings.Repeat("fb", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenRepointRemoveHoldBook{
		reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
	}
	rb.onSnapshot = func() {
		rb.remove(keyA)
		rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: stale snapshot records fill1 under canceled A.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: B advances to fill1:1 via cross-key alias.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if e, ok := rb.entry(offB.OfferId); !ok {
		t.Fatal("pass 2: B missing from book")
	} else if txid, vout := e.outpoint(); txid != fill1 || vout != 1 {
		t.Fatalf("pass 2: B outpoint = %s:%d, want %s:1", txid, vout, fill1)
	}

	// Pass 3: fill1 is orphaned and replacement fill2 spends original funding coin!
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b100b", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	fc.hash = "b100b"
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(offA.OfferId); ok {
		t.Fatal("pass 3: canceled listing A must NOT be resurrected")
	}
	if e, ok := rb.entry(offB.OfferId); !ok || e.Active != 0 {
		t.Fatalf("pass 3: B entry = %+v (ok=%v), want held Active=0 after replacement fill2", e, ok)
	}
	if len(rb.fills) != 2 || rb.fills[0].Txid != fill1 || rb.fills[0].State != offerstore.FillUndone || rb.fills[1].Txid != fill2 || rb.fills[1].Order != keyB {
		t.Fatalf("pass 3 fills = %+v, want [fill1 undone, fill2 under B]", rb.fills)
	}
}

// Cancel A + relist B -> A records immediately-final full fill1 -> B hits
// cross-key terminal branch while RemoveFilled fails: B must fall back to
// HoldForSpend (Active=0) and retry RemoveFilled on the next pass.
func TestGatedCancelRelistCrossKeyFinalRemoveFailureHoldsRelistedOrder(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-fin-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-fin-B")
	fill1 := strings.Repeat("1f", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 500),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenRepointRemoveHoldBook{
		reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
	}
	rb.onSnapshot = func() {
		rb.remove(keyA)
		rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: stale snapshot records final full fill1 under canceled A.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: B hits cross-key final branch while RemoveFilled fails -> HoldForSpend drops Active to 0!
	rb.removeErr = errors.New("transient remove error")
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if e, ok := rb.entry(offB.OfferId); !ok || e.Active != 0 {
		t.Fatalf("pass 2: B entry = %+v (ok=%v), want held Active=0 on failed RemoveFilled", e, ok)
	}
	// Pass 3: RemoveFilled recovers -> recheck removes B!
	rb.removeErr = nil
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(offB.OfferId); ok {
		t.Fatal("pass 3: expected B removed once RemoveFilled recovered")
	}
	if len(rb.fills) != 1 || rb.fills[0].Txid != fill1 {
		t.Fatalf("pass 3 fills = %+v, want single fill1 (no duplicate)", rb.fills)
	}
}

// Pre-cutoff undo with failed Repoint (pendingRestore=true, needsReopen=false)
// followed by SweepExpired at cutoff must transition the restored original
// outpoint into the unlisted tail instead of dropping it.
func TestGatedPendingRestoreSurvivesStoreSweepAtCutoff(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-pr-sweep")
	fill1 := strings.Repeat("2a", 32)
	fill2 := strings.Repeat("2b", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	db := &drainableReopenBook{
		reopenRepointRemoveHoldBook: &reopenRepointRemoveHoldBook{
			reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}},
		},
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, db, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)-300, 0) }

	// Pass 1: listed partial fill1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: pre-cutoff undo fails Repoint -> pendingRestore=true, needsReopen=false.
	db.repointErr = errors.New("transient repoint fail")
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b100b", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if gf := w.gatedTail[key]; gf == nil || !gf.pendingRestore || gf.needsReopen {
		t.Fatalf("pass 2 gatedTail = %+v, want pendingRestore=true needsReopen=false", gf)
	}

	// Between pass 2 and pass 3: cutoff arrives and SweepExpired removes key from book.
	db.remove(key)
	db.drained = append(db.drained, repointCovEntry(off, key, fill1, 1, 300, true))
	ch.mtp = offer.GatedDelistAt(gt)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt), 0) }

	// Pass 3: pendingRestore transitions into unlisted tail at original outpoint -> records fill2!
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(db.fills) != 2 || db.fills[0].State != offerstore.FillUndone || db.fills[1].Txid != fill2 {
		t.Fatalf("pass 3 fills = %+v, want [fill1 undone, fill2 recorded]", db.fills)
	}
}

// Restoring a pre-cutoff gated order via Repoint must keep Active=0 if Inspect
// fails transiently, so replacement-spent liquidity is never exposed before
// chain inspection confirms the coin is still unspent.
func TestGatedRestoredOrderInspectErrorKeepsZeroActive(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-insp-0")
	fill1 := strings.Repeat("3a", 32)
	fill2 := strings.Repeat("3b", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 500),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenRepointRemoveHoldBook{
		reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}},
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)-300, 0) }

	// Pass 1: final fill1 removes listing.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: fill1 undone before cutoff; Reopen succeeds, Repoint fails -> pendingRestore=true.
	rb.repointErr = errors.New("repoint fail")
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b100b", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Pass 3: Repoint succeeds, but Inspect fails transiently -> Active MUST remain 0!
	rb.repointErr = nil
	fc.errs = map[string]error{gt.CovenantTxid + ":0": errors.New("transient inspect rpc error")}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if e, ok := rb.entry(off.OfferId); !ok || e.Active != 0 {
		t.Fatalf("pass 3 entry = %+v (ok=%v), want Active=0 while Inspect fails", e, ok)
	}

	// Pass 4: Inspect recovers -> sees final replacement fill2 and removes listing.
	delete(fc.errs, gt.CovenantTxid+":0")
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(off.OfferId); ok {
		t.Fatal("pass 4: expected listing removed after final replacement fill2")
	}
}

// If RemoveFilled fails at finality and a reorg subsequently reduces the same
// tx's burial below required depth, recheck must NOT retry terminal removal
// while the fill is no longer final (keeping it held until finality returns).
func TestGatedTerminalRemoveNotRetriedAfterFinalityLoss(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-fin-reg")
	fillTx := strings.Repeat("4a", 32)

	fc := newFakeChain()
	fc.hash = "b102"
	fc.height = 102
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fillTx, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fillTx, 500, 500),
	}
	fc.txs[fillTx] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenRepointRemoveHoldBook{
		reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}},
		removeErr:         errors.New("transient remove error"),
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)-300, 0) }

	// Pass 1: final fill recorded, held at Active=0, RemoveFilled fails.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if e, ok := rb.entry(off.OfferId); !ok || e.Active != 0 {
		t.Fatalf("pass 1 entry = %+v (ok=%v), want held Active=0", e, ok)
	}

	// Pass 2: reorg re-mines fillTx at shallower burial (anchor depth 0 < 2),
	// while RemoveFilled recovers. Must NOT remove while fill is non-final!
	rb.removeErr = nil
	fc.txs[fillTx] = TxStatus{InChain: true, Block: "b102b", Height: 102, CertPresent: true, Certified: true, BlockAnchor: 102}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if e, ok := rb.entry(off.OfferId); !ok || e.Active != 0 {
		t.Fatalf("pass 2 entry = %+v (ok=%v), want still held while fill lost finality", e, ok)
	}
	if fills := rb.fillsOf(off.OfferId); len(fills) != 1 || fills[0].State != offerstore.FillConfirmed {
		t.Fatalf("pass 2 fills = %+v, want FillConfirmed", fills)
	}

	// Pass 3: anchor advances to depth 2 again -> now RemoveFilled retires it!
	fc.anchor = AnchorTip{Anchored: true, Height: 104, Status: "ok"}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(off.OfferId); ok {
		t.Fatal("pass 3: expected listing removed once finality returned")
	}
	if fills := rb.fillsOf(off.OfferId); len(fills) != 1 || fills[0].State != offerstore.FillFinal {
		t.Fatalf("pass 3 fills = %+v, want FillFinal", fills)
	}
}

// Initial partial fill on a gated order must repoint with Active=0 so an
// already-spent remainder is never advertised before chain inspection; once
// inspection confirms the remainder is live, ReconcileLive activates it.
func TestGatedInitialPartialRepointKeepsZeroActiveUntilInspected(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-part-0")
	fill1 := strings.Repeat("5a", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	book := &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, book, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)-300, 0) }

	// Pass 1: partial fill1 repoints to fill1:1 with Active=0 (not yet inspected).
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if e, ok := book.entry(off.OfferId); !ok || e.Active != 0 {
		t.Fatalf("pass 1 entry = %+v (ok=%v), want Active=0 until fill1:1 is inspected", e, ok)
	}
	// Pass 2: Inspect confirms fill1:1 is live -> ReconcileLive sets Active=300!
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if e, ok := book.entry(off.OfferId); !ok || e.Active != 300 {
		t.Fatalf("pass 2 entry = %+v (ok=%v), want Active=300 after live inspection", e, ok)
	}
}

// If a listed partial fill's remainder was activated (Active=300) and then an
// undo at cutoff encounters a failed RemoveGatedExpired, delistGated must
// immediately deactivate the stale remainder listing (Active=0) while
// pendingDelist retries removal.
func TestGatedUndoFailedDelistDeactivatesOrphanedRemainder(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-delist-0")
	fill1 := strings.Repeat("6a", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &raceBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)-300, 0) }

	// Pass 1: partial fill1 repoints to fill1:1 (Active=0).
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: live inspection activates remainder (Active=300).
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if e, ok := rb.entry(off.OfferId); !ok || e.Active != 300 {
		t.Fatalf("pass 2 entry = %+v (ok=%v), want Active=300", e, ok)
	}

	// Pass 3: cutoff arrives and fill1 is orphaned while RemoveGatedExpired fails ->
	// stale remainder listing MUST immediately drop to Active=0 while pendingDelist=true!
	rb.delistErr = errors.New("transient delist failure")
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	ch.mtp = offer.GatedDelistAt(gt)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt), 0) }
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if e, ok := rb.entry(off.OfferId); !ok || e.Active != 0 {
		t.Fatalf("pass 3 entry = %+v (ok=%v), want Active=0 while RemoveGatedExpired fails", e, ok)
	}
	if gf := w.gatedTail[key]; gf == nil || !gf.pendingDelist {
		t.Fatalf("pass 3 gatedTail = %+v, want pendingDelist=true", gf)
	}

	// Pass 4: RemoveGatedExpired recovers -> listing removed and tail stays at original coin.
	rb.delistErr = nil
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(off.OfferId); ok {
		t.Fatal("pass 4: expected stale listing removed once RemoveGatedExpired recovered")
	}
}

type txStatusErrChain struct {
	*mutableMTPChain
	txStatusErr error
}

func (c *txStatusErrChain) TxStatus(txid string) (TxStatus, error) {
	if c.txStatusErr != nil {
		return TxStatus{}, c.txStatusErr
	}
	return c.mutableMTPChain.TxStatus(txid)
}

// A transient TxStatus RPC error after Inspect sees a confirmed spend on a
// listed gated order must immediately deactivate liquidity (Active=0) and
// record the fill cleanly once TxStatus recovers.
func TestGatedTxStatusErrorDeactivatesSpentOrderUntilRecovery(t *testing.T) {
	gt, off, key, o, tr := makeGatedFixture(t, "G-txst-err")
	fillTx := strings.Repeat("7a", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gt.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fillTx, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fillTx, 500, 500),
	}
	fc.txs[fillTx] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	book := &gatedBook{fakeBook: newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 500})}
	ch := &txStatusErrChain{
		mutableMTPChain: &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gt) - 300, blocks: map[string]TxStatus{}},
		txStatusErr:     errors.New("transient txstatus rpc error"),
	}
	w := New(ch, book, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gt)-300, 0) }

	// Pass 1: Inspect sees confirmed spend, TxStatus fails -> Active drops to 0 immediately!
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if e, ok := book.entry(off.OfferId); !ok || e.Active != 0 {
		t.Fatalf("pass 1 entry = %+v (ok=%v), want Active=0 on TxStatus error", e, ok)
	}
	if fills := book.fillsOf(off.OfferId); len(fills) != 0 {
		t.Fatalf("pass 1 fills = %+v, want none before TxStatus recovers", fills)
	}

	// Pass 2: TxStatus recovers -> fill recorded cleanly and order held!
	ch.txStatusErr = nil
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if fills := book.fillsOf(off.OfferId); len(fills) != 1 || fills[0].Txid != fillTx {
		t.Fatalf("pass 2 fills = %+v, want fill recorded after TxStatus recovery", fills)
	}
}

type scriptedTxStatusChain struct {
	*mutableMTPChain
	onTxStatus func(txid string) (TxStatus, error, bool)
}

func (c *scriptedTxStatusChain) TxStatus(txid string) (TxStatus, error) {
	if c.onTxStatus != nil {
		if ts, err, handled := c.onTxStatus(txid); handled {
			return ts, err
		}
	}
	return c.mutableMTPChain.TxStatus(txid)
}

// Asymmetric TxStatus during a reorg (one track sees !InChain while the other
// would see a transient RPC error) must cascade-undo the surviving alias so
// that when the same fill tx is re-mined, it is recorded as confirmed again
// instead of staying permanently FillUndone.
func TestGatedAsymmetricTxStatusCascadeUndoesAliasAndRecordsReminedFill(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-asym-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-asym-B")
	fill1 := strings.Repeat("8f", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenRepointRemoveHoldBook{
		reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
	}
	rb.onSnapshot = func() {
		rb.remove(keyA)
		rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	}
	ch := &scriptedTxStatusChain{
		mutableMTPChain: &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}},
	}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: stale snapshot records fill1 under canceled A.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: B acquires cross-key alias step for fill1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Pass 3 (single asymmetric recheck, no extra !InChain pass): B's TxStatus
	// fails transiently while A's TxStatus sees !InChain. A's canonical undo
	// must immediately cascade-undo B's alias step so re-mining fill1 next pass
	// records it fresh as FillConfirmed (never leaving it permanently FillUndone).
	var st Stats
	ch.onTxStatus = func(txid string) (TxStatus, error, bool) {
		return TxStatus{}, errors.New("transient rpc blip on B"), true
	}
	w.recheck(keyB, w.tracks[keyB], fc.anchor, true, &st)
	if len(w.tracks[keyB].steps) != 1 {
		t.Fatalf("expected B alias step still present after transient RPC error")
	}
	ch.onTxStatus = func(txid string) (TxStatus, error, bool) {
		return TxStatus{InChain: false}, nil, true
	}
	w.recheck(keyA, w.tracks[keyA], fc.anchor, true, &st)
	if len(w.tracks[keyB].steps) != 0 {
		t.Fatalf("expected B alias step immediately cascade-undone on A's undo, still has %d steps", len(w.tracks[keyB].steps))
	}

	// Pass 4: immediately (with NO intervening !InChain reconciliation) the
	// same fill1 tx is re-mined -> B records it fresh as FillConfirmed!
	ch.onTxStatus = nil
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(rb.fills) != 2 || rb.fills[0].State != offerstore.FillUndone || rb.fills[1].Txid != fill1 || rb.fills[1].State != offerstore.FillConfirmed || rb.fills[1].Order != keyB {
		t.Fatalf("pass 4 fills = %+v, want [FillUndone, fresh FillConfirmed under B]", rb.fills)
	}
}

// Cancel A + relist B (where A sorts before B) -> A records partial fill1 ->
// B acquires alias -> AFTER cutoff fill1 is orphaned: canonical undo of A must
// NOT outrank relisted B's tail during deduplication; replacement fill2 must
// be attributed to relisted B, never canceled A.
func TestGatedCancelRelistPostCutoffReorgAttributesReplacementFillToRelistedOrder(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-post-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-post-B")
	fill1 := strings.Repeat("9e", 32)
	fill2 := strings.Repeat("9f", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenRepointRemoveHoldBook{
		reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
	}
	rb.onSnapshot = func() {
		rb.remove(keyA)
		rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: stale snapshot records fill1 under canceled A.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: B acquires cross-key alias for fill1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Pass 3: test BOTH recheck orderings deterministically:
	// explicitly recheck alias B BEFORE canonical A, then run ReconcileOnce ->
	// relisted B must STILL win tail ownership (even though "G-post-A" < "G-post-B")
	// and replacement fill2 must be attributed to B!
	ch.mtp = offer.GatedDelistAt(gtA)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	var st Stats
	w.recheck(keyB, w.tracks[keyB], fc.anchor, true, &st)
	w.recheck(keyA, w.tracks[keyA], fc.anchor, true, &st)
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.gatedTail[keyA]; ok {
		t.Fatal("pass 3: superseded canceled A must not remain in gatedTail")
	}
	if len(rb.fills) != 2 || rb.fills[0].State != offerstore.FillUndone || rb.fills[1].Txid != fill2 || rb.fills[1].Order != keyB {
		t.Fatalf("pass 3 fills = %+v, want [fill1 undone, fill2 attributed to relisted B]", rb.fills)
	}
}

// Cancel A + relist B mid-pass -> A records partial fill1 -> BEFORE B ever
// reconciles (no alias step yet), B is swept at cutoff AND fill1 is orphaned
// with replacement fill2 spending the original coin -> swept B already owns
// the restored outpoint, so undo(A) yields and fill2 is attributed to relisted B!
func TestGatedCancelRelistSweptBeforeAliasReorgAttributesFillToRelistedOrder(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-swa-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-swa-B")
	fill1 := strings.Repeat("ae", 32)
	fill2 := strings.Repeat("af", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	db := &drainableReopenBook{
		reopenRepointRemoveHoldBook: &reopenRepointRemoveHoldBook{
			reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
		},
	}
	db.onSnapshot = func() {
		db.remove(keyA)
		db.covs = append(db.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, db, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: stale snapshot records partial fill1 under canceled A.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Before pass 2 (B has never reconciled / acquired an alias):
	// B is swept at cutoff AND fill1 is orphaned with replacement fill2!
	db.remove(keyB)
	db.drained = append(db.drained, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	ch.mtp = offer.GatedDelistAt(gtB)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtB), 0) }
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}

	// Pass 2: Step 0 drains B, Step 1 undoes A (yielding to swept B), Step 2b attributes fill2 to B!
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.gatedTail[keyA]; ok {
		t.Fatal("pass 2: canceled predecessor A must not remain in gatedTail")
	}
	if len(db.fills) != 2 || db.fills[0].State != offerstore.FillUndone || db.fills[1].Txid != fill2 || db.fills[1].Order != keyB {
		t.Fatalf("pass 2 fills = %+v, want [fill1 undone, fill2 attributed to swept relisted B]", db.fills)
	}

	// Rival-maker and older-same-maker swept listings must NOT supersede
	// canonical A when fill1 reorgs before alias attachment: A keeps ownership
	// and receives replacement fill2!
	for _, tc := range []struct {
		name       string
		rivalMaker bool
		bCreated   uint64
	}{
		{"rival_maker_swept_yields_to_A", true, 1750000200},
		{"older_same_maker_swept_yields_to_A", false, 1750000050},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-swp-A")
			gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-swp-B")
			offA.CreatedAtUnix = 1750000100
			offB.CreatedAtUnix = tc.bCreated
			if tc.rivalMaker {
				offB.MakerPubkey = "a-rival-maker" // sorts BEFORE "m" to stress tie-breaking
				keyB.MakerPubkey = "a-rival-maker"
			}
			f1 := strings.Repeat("e8", 32)
			f2 := strings.Repeat("e9", 32)

			fc := newFakeChain()
			fc.hash = "b100"
			fc.height = 100
			fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
			fc.states[gtA.CovenantTxid+":0"] = CovState{
				Unspent: false, SpenderTxid: f1, SpenderConfirmed: true,
				Spender: makeGatedFillSpender(o, tr, f1, 500, 500),
			}
			fc.txs[f1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

			db := &drainableReopenBook{
				reopenRepointRemoveHoldBook: &reopenRepointRemoveHoldBook{
					reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
				},
			}
			ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
			w := New(ch, db, nil)
			w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

			// Pass 1: A records final fill f1 and leaves book.
			if _, err := w.ReconcileOnce(); err != nil {
				t.Fatal(err)
			}

			// Rival or older B is swept at cutoff AND f1 reorgs with replacement f2 before B gets an alias!
			db.drained = append(db.drained, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
			ch.mtp = offer.GatedDelistAt(gtA)
			w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }
			fc.txs[f1] = TxStatus{InChain: false}
			fc.states[gtA.CovenantTxid+":0"] = CovState{
				Unspent: false, SpenderTxid: f2, SpenderConfirmed: true,
				Spender: makeGatedFillSpender(o, tr, f2, 500, 500),
			}
			fc.txs[f2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}

			// Pass 2: A must NOT yield to rival/older B -> replacement f2 attributed to A!
			if _, err := w.ReconcileOnce(); err != nil {
				t.Fatal(err)
			}
			if len(db.fills) != 2 || db.fills[0].State != offerstore.FillUndone || db.fills[1].Txid != f2 || db.fills[1].Order != keyA {
				t.Fatalf("pass 2 fills = %+v, want [f1 undone, f2 attributed to canonical A]", db.fills)
			}
		})
	}
}

// Sweep occurring AFTER Step 0 drain and BEFORE Step 2 snapshot must still
// resolve relisted B ahead of canceled A's post-cutoff undo so replacement
// fill2 is attributed to B, never canceled A.
func TestGatedCancelRelistSweptBetweenDrainAndSnapshotAttributesFillToRelistedOrder(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-mid-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-mid-B")
	fill1 := strings.Repeat("be", 32)
	fill2 := strings.Repeat("bf", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	db := &drainableReopenBook{
		reopenRepointRemoveHoldBook: &reopenRepointRemoveHoldBook{
			reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
		},
	}
	db.onSnapshot = func() {
		db.remove(keyA)
		db.covs = append(db.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	}
	ch := &scriptedTxStatusChain{
		mutableMTPChain: &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}},
	}
	w := New(ch, db, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: stale snapshot records partial fill1 under canceled A.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Pass 2: Step 0 drains nothing. RIGHT DURING Step 1 (when A's TxStatus is
	// queried), SweepExpired sweeps B and queues B's handoff BEFORE Step 2!
	ch.mtp = offer.GatedDelistAt(gtB)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtB), 0) }
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	swept := false
	ch.onTxStatus = func(txid string) (TxStatus, error, bool) {
		if txid == fill1 {
			if !swept {
				swept = true
				db.remove(keyB)
				db.drained = append(db.drained, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
			}
			return TxStatus{InChain: false}, nil, true
		}
		return TxStatus{}, nil, false
	}

	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(db.fills) != 2 || db.fills[0].State != offerstore.FillUndone || db.fills[1].Txid != fill2 || db.fills[1].Order != keyB {
		t.Fatalf("pass 2 fills = %+v, want [fill1 undone, fill2 attributed to swept relisted B]", db.fills)
	}
}

// Cancel A + relist B -> A records immediately-final full fill1 -> swept B
// encounters the already-final fill1 (attaching final removed alias + marking
// A superseded) -> deep reorg orphans fill1 -> replacement fill2 must be
// attributed to relisted B, never canceled A!
func TestGatedImmediatelyFinalUnlistedAliasReorgAttributesFillToRelistedOrder(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-fa-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-fa-B")
	fill1 := strings.Repeat("ce", 32)
	fill2 := strings.Repeat("cf", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 500),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	db := &drainableReopenBook{
		reopenRepointRemoveHoldBook: &reopenRepointRemoveHoldBook{
			reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
		},
	}
	db.onSnapshot = func() {
		db.remove(keyA)
		db.covs = append(db.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, db, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: stale snapshot records immediately-final full fill1 under canceled A.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Pass 2: B is swept at cutoff and encounters already-final fill1 -> attaches
	// final removed alias, marks A superseded, and retires B's tail.
	db.remove(keyB)
	db.drained = append(db.drained, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	ch.mtp = offer.GatedDelistAt(gtB)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtB), 0) }
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.gatedTail[keyB]; ok {
		t.Fatal("pass 2: expected B tail retired after final full fill1")
	}

	// Pass 3: deep reorg orphans fill1 and replacement fill2 spends original coin ->
	// B restores to gatedTail, A yields as superseded, fill2 is attributed to B!
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(db.fills) != 2 || db.fills[0].State != offerstore.FillUndone || db.fills[1].Txid != fill2 || db.fills[1].Order != keyB {
		t.Fatalf("pass 3 fills = %+v, want [fill1 undone, fill2 attributed to relisted B]", db.fills)
	}
}

// A records partial F1 (creating remainder R = F1:1). Maker cancels A and
// relists R as B mid-pass while A's stale snapshot records F2 spending R. B
// acquires an alias for F2 (marking A's F2 superseded, NOT F1). After cutoff,
// a deep reorg invalidates BOTH F1 and F2 and replacement F3 spends the
// original funding coin: A MUST restore the original funding outpoint and
// record F3 regardless of whether A or B is rechecked first!
func TestGatedDeepReorgPreservesOriginalOutpointWhenOnlyDescendantWasSuperseded(t *testing.T) {
	for _, bFirst := range []bool{false, true} {
		name := "A_before_B"
		if bFirst {
			name = "B_before_A"
		}
		t.Run(name, func(t *testing.T) {
			gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-deep-A")
			gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-deep-B")
			fill1 := strings.Repeat("d1", 32)
			fill2 := strings.Repeat("d2", 32)
			fill3 := strings.Repeat("d3", 32)

			fc := newFakeChain()
			fc.hash = "b100"
			fc.height = 100
			fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
			fc.states[gtA.CovenantTxid+":0"] = CovState{
				Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
				Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
			}
			fc.states[fill1+":1"] = CovState{
				Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
			}
			fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

			rb := &reopenRepointRemoveHoldBook{
				reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
			}
			ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
			w := New(ch, rb, nil)
			w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

			// Pass 1: A records partial fill1 -> repoints to fill1:1.
			if _, err := w.ReconcileOnce(); err != nil {
				t.Fatal(err)
			}

			// Pass 2: F2 spends remainder fill1:1; maker cancels A and relists
			// remainder fill1:1 as B right after snapshot.
			gtB.CovenantTxid = fill1
			gtB.CovenantVout = 1
			fc.states[fill1+":1"] = CovState{
				Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
				Spender: makeGatedFillSpender(o, tr, fill2, 300, 100),
			}
			fc.states[fill2+":1"] = CovState{
				Unspent: true, Value: 200, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
			}
			fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
			rb.onSnapshot = func() {
				rb.remove(keyA)
				rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 300})
			}
			if _, err := w.ReconcileOnce(); err != nil {
				t.Fatal(err)
			}

			// Pass 3: B acquires alias for F2 (marking A's F2 superseded, NOT F1).
			if _, err := w.ReconcileOnce(); err != nil {
				t.Fatal(err)
			}

			// Pass 4: cutoff arrives, deep reorg invalidates BOTH F1 and F2,
			// and replacement F3 spends the original funding coin!
			ch.mtp = offer.GatedDelistAt(gtA)
			w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }
			fc.txs[fill1] = TxStatus{InChain: false}
			fc.txs[fill2] = TxStatus{InChain: false}
			fc.states[gtA.CovenantTxid+":0"] = CovState{
				Unspent: false, SpenderTxid: fill3, SpenderConfirmed: true,
				Spender: makeGatedFillSpender(o, tr, fill3, 500, 500),
			}
			fc.txs[fill3] = TxStatus{InChain: true, Block: "b101b", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
			var st Stats
			if bFirst {
				w.recheck(keyB, w.tracks[keyB], fc.anchor, true, &st)
				w.recheck(keyA, w.tracks[keyA], fc.anchor, true, &st)
			} else {
				w.recheck(keyA, w.tracks[keyA], fc.anchor, true, &st)
				w.recheck(keyB, w.tracks[keyB], fc.anchor, true, &st)
			}
			if _, err := w.ReconcileOnce(); err != nil {
				t.Fatal(err)
			}
			if len(rb.fills) != 3 || rb.fills[0].State != offerstore.FillUndone || rb.fills[1].State != offerstore.FillUndone || rb.fills[2].Txid != fill3 {
				t.Fatalf("pass 4 fills = %+v, want [F1 undone, F2 undone, F3 recorded]", rb.fills)
			}
		})
	}
}

// Three-key cancel+relist chain A -> B -> C: C's alias must supersede BOTH A
// and B so a post-cutoff reorg of F1 always attributes replacement fill2 to C,
// even when B is rechecked before C and A.
func TestGatedMultiHopCancelRelistABCRecordsReplacementFillOnC(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-abc-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-abc-B")
	gtC, offC, keyC, _, _ := makeGatedFixture(t, "G-abc-C")
	fill1 := strings.Repeat("e1", 32)
	fill2 := strings.Repeat("e2", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenRepointRemoveHoldBook{
		reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: cancel A + relist B mid-pass; A records partial fill1.
	rb.onSnapshot = func() {
		rb.remove(keyA)
		rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Pass 2: cancel B + relist C mid-pass; B acquires alias for fill1.
	rb.onSnapshot = func() {
		rb.remove(keyB)
		rb.covs = append(rb.covs, CovEntry{Key: keyC, Offer: offC, Gated: gtC, Active: 500})
	}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Pass 3: C acquires alias for fill1 -> supersedes BOTH A and B!
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if !w.tracks[keyA].steps[0].superseded || !w.tracks[keyB].steps[0].superseded || w.tracks[keyC].steps[0].superseded {
		t.Fatalf("superseded flags: A=%v B=%v C=%v, want true/true/false",
			w.tracks[keyA].steps[0].superseded, w.tracks[keyB].steps[0].superseded, w.tracks[keyC].steps[0].superseded)
	}

	// Pass 4: post-cutoff reorg orphans fill1; explicitly recheck B before C before A ->
	// C must win tail ownership and attribute replacement fill2 to C!
	ch.mtp = offer.GatedDelistAt(gtA)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	var st Stats
	w.recheck(keyB, w.tracks[keyB], fc.anchor, true, &st)
	w.recheck(keyC, w.tracks[keyC], fc.anchor, true, &st)
	w.recheck(keyA, w.tracks[keyA], fc.anchor, true, &st)
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(rb.fills) != 2 || rb.fills[0].State != offerstore.FillUndone || rb.fills[1].Txid != fill2 || rb.fills[1].Order != keyC {
		t.Fatalf("pass 4 fills = %+v, want [fill1 undone, fill2 attributed to C]", rb.fills)
	}
}

// Pre-cutoff undo of a final removed fill whose spend was superseded by a
// relisted alias B must reopen ONLY B onto the live book, never superseded A.
func TestGatedPreCutoffUndoDoesNotReopenSupersededPredecessor(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-pre-sup-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-pre-sup-B")
	fill1 := strings.Repeat("f1", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 500),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenRepointRemoveHoldBook{
		reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: A records immediately-final full fill1 and is removed.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Relist same coin as B; pass 2 B acquires final removed alias (superseding A).
	rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(offA.OfferId); ok {
		t.Fatal("pass 2: A should be removed")
	}
	if _, ok := rb.entry(offB.OfferId); ok {
		t.Fatal("pass 2: B should be removed")
	}

	// Pass 3: fill1 is orphaned before cutoff and coin is unspent again ->
	// ONLY B reopens onto the live book; superseded A must NOT reopen!
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(offA.OfferId); ok {
		t.Fatal("pass 3: superseded predecessor A must NOT reopen onto live book")
	}
	if e, ok := rb.entry(offB.OfferId); !ok || e.Active != 500 {
		t.Fatalf("pass 3: relisted B entry = %+v (ok=%v), want reopened and live Active=500", e, ok)
	}
}

// If A was removed on final fill1, fill1 reorgs out, and the maker relists the
// restored funding coin as B BEFORE the next reconciliation (so B has no alias
// step yet), undo(A) must detect live B on that outpoint and NOT reopen A!
func TestGatedPreCutoffUndoBeforeAliasDoesNotReopenWhenRelistedLive(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-relist-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-relist-B")
	fill1 := strings.Repeat("f2", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 500),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenRepointRemoveHoldBook{
		reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: A records immediately-final full fill1 and is removed.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Fill1 reorgs out AND maker relists the restored coin as B BEFORE Pass 2!
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})

	// Pass 2: undo(A) sees live B already owns the funding coin -> does NOT reopen A!
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(offA.OfferId); ok {
		t.Fatal("pass 2: predecessor A must NOT reopen while relisted B already owns the funding coin")
	}
	if e, ok := rb.entry(offB.OfferId); !ok || e.Active != 500 {
		t.Fatalf("pass 2: relisted B entry = %+v (ok=%v), want live Active=500", e, ok)
	}
}

// Pre-cutoff partial-fill undo (both immediate and after a pendingRestore
// Repoint retry) must NOT repoint A onto funding coin X when maker has already
// relisted X as B; stale predecessor A is retired and only B stays live.
func TestGatedPreCutoffPartialUndoDoesNotDuplicateRelistedLiveOrder(t *testing.T) {
	for _, viaPendingRestore := range []bool{false, true} {
		name := "immediate"
		if viaPendingRestore {
			name = "pendingRestore_retry"
		}
		t.Run(name, func(t *testing.T) {
			gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-pdup-A")
			gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-pdup-B")
			fill1 := strings.Repeat("f3", 32)

			fc := newFakeChain()
			fc.hash = "b100"
			fc.height = 100
			fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
			fc.states[gtA.CovenantTxid+":0"] = CovState{
				Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
				Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
			}
			fc.states[fill1+":1"] = CovState{
				Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
			}
			fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

			rb := &reopenRepointRemoveHoldBook{
				reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
			}
			ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
			w := New(ch, rb, nil)
			w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

			// Pass 1: A records partial fill1 -> moves to remainder fill1:1.
			if _, err := w.ReconcileOnce(); err != nil {
				t.Fatal(err)
			}

			// Fill1 reorgs out before cutoff, restoring original funding coin X.
			fc.txs[fill1] = TxStatus{InChain: false}
			fc.states[gtA.CovenantTxid+":0"] = CovState{
				Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
			}
			if viaPendingRestore {
				// First undo fails Repoint -> A stays in book with pendingRestore=true, Active=0.
				rb.repointErr = errors.New("transient repoint fail")
				if _, err := w.ReconcileOnce(); err != nil {
					t.Fatal(err)
				}
				rb.repointErr = nil
				// Maker now relists X as B before the pendingRestore retry!
				rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
			} else {
				// Maker relists X as B BEFORE Pass 2's immediate undo!
				rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
			}

			// Next pass: A must be retired (never repointed to X alongside B); only B is live at Active=500!
			if _, err := w.ReconcileOnce(); err != nil {
				t.Fatal(err)
			}
			if _, ok := rb.entry(offA.OfferId); ok {
				t.Fatal("stale predecessor A must be retired when relisted B already owns X")
			}
			if e, ok := rb.entry(offB.OfferId); !ok || e.Active != 500 {
				t.Fatalf("relisted B entry = %+v (ok=%v), want live Active=500", e, ok)
			}
		})
	}
}

// Real offerstore.Store atomic outpoint enforcement: Reopen(gated, 0) preserves
// ActiveAmount=0 (never expanding to BaseAmount), and atomic followLocked inside
// Reopen/RepointCovenant prevents duplicate live listings even on concurrent relist.
func TestGatedRealStoreAtomicOutpointUniquenessAndZeroReopen(t *testing.T) {
	gtA, offA, _, o, tr := makeGatedFixture(t, "G-store-A")
	gtB, offB, _, _, _ := makeGatedFixture(t, "G-store-B")
	// Sign both A and B with the SAME maker key, with B created later.
	makerPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	offA.MakerPubkey = ""
	offA.ExpiresAtUnix = uint64(offer.GatedDelistAt(gtA))
	if err := offer.SignOffer(offA, makerPriv); err != nil {
		t.Fatal(err)
	}
	keyA := offerstore.Key{MakerPubkey: offA.GetMakerPubkey(), OfferID: offA.GetOfferId()}

	offB.MakerPubkey = ""
	offB.CreatedAtUnix = offA.CreatedAtUnix + 10
	offB.ExpiresAtUnix = uint64(offer.GatedDelistAt(gtB))
	if err := offer.SignOffer(offB, makerPriv); err != nil {
		t.Fatal(err)
	}
	keyB := offerstore.Key{MakerPubkey: offB.GetMakerPubkey(), OfferID: offB.GetOfferId()}
	fill1 := strings.Repeat("f4", 32)

	now := time.Unix(offer.GatedDelistAt(gtA)-300, 0)
	store := offerstore.New(func() time.Time { return now })
	if _, err := store.Submit(offA); err != nil {
		t.Fatal(err)
	}

	// Verify real Store.Reopen(gated, 0) keeps ActiveAmount=0!
	if err := store.RemoveCovenantFilled(keyA, fill1); err != nil {
		t.Fatal(err)
	}
	if err := store.Reopen(offA, 0); err != nil {
		t.Fatalf("Reopen(gated, 0): %v", err)
	}
	if e, ok := store.Get(keyA); !ok || e.ActiveAmount != 0 {
		t.Fatalf("Reopen(gated, 0) entry = %+v (ok=%v), want ActiveAmount=0", e, ok)
	}

	// Now test atomic conflict on concurrent relist B:
	// 1. Repoint A to fill1:1 (partial fill), then submit relisted B at original coin X.
	if err := store.RepointCovenant(keyA, fill1, 1, 0, true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Submit(offB); err != nil {
		t.Fatalf("Submit relisted B: %v", err)
	}
	// 2. Concurrent RepointCovenant(A, original X) atomically evicts older A under s.mu!
	if err := store.RepointCovenant(keyA, gtA.CovenantTxid, 0, 0, false); err != nil {
		t.Fatalf("RepointCovenant(A, X): %v", err)
	}
	if _, ok := store.Get(keyA); ok {
		t.Fatal("real Store.RepointCovenant must atomically evict older A when newer B already owns X")
	}
	if _, ok := store.Get(keyB); !ok {
		t.Fatal("relisted B must remain on the live book")
	}
	// 3. Reopen(A, 0) against live B fails atomically with ErrOutpointListed!
	if err := store.Reopen(offA, 0); !errors.Is(err, offerstore.ErrOutpointListed) {
		t.Fatalf("Reopen(A, 0) against live B = %v, want ErrOutpointListed", err)
	}
	_ = o
	_ = tr
}

// A competing listing from a DIFFERENT maker referencing funding coin X must
// NOT block legitimate order A's partial-fill undo: followLocked inside the
// real offerstore evicts the rival maker's listing and restores A!
func TestGatedRealStoreDifferentMakerCompetingListingYieldsOnPartialUndo(t *testing.T) {
	gtA, offA, _, o, tr := makeGatedFixture(t, "G-rival-A")
	keyA := signGatedOffer(t, offA, gtA)
	gtB, offB, _, _, _ := makeGatedFixture(t, "G-rival-B")
	// Sign B with a DIFFERENT maker key!
	offB.CreatedAtUnix = offA.CreatedAtUnix + 10
	keyB := signGatedOffer(t, offB, gtB)
	fill1 := strings.Repeat("f5", 32)

	now := time.Unix(offer.GatedDelistAt(gtA)-300, 0)
	store := offerstore.New(func() time.Time { return now })
	if _, err := store.Submit(offA); err != nil {
		t.Fatal(err)
	}

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, NewStoreBook(store), nil)
	w.now = func() time.Time { return now }

	// Pass 1: A partially fills and repoints to fill1:1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Fill1 reorgs out before cutoff AND a DIFFERENT maker submits B claiming original coin X!
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	if _, err := store.Submit(offB); err != nil {
		t.Fatalf("rival Submit(B): %v", err)
	}

	// Pass 2: undo(A) must NOT yield to rival maker B; followLocked evicts B and restores A live at Active=500!
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Get(keyB); ok {
		t.Fatal("pass 2: rival maker's competing listing B must be evicted by followLocked")
	}
	if e, ok := store.Get(keyA); !ok || e.ActiveAmount != 500 {
		t.Fatalf("pass 2: legitimate order A = %+v (ok=%v), want restored live ActiveAmount=500", e, ok)
	}
}

// An older offer B (B.CreatedAtUnix < A.CreatedAtUnix) from the same maker
// submitted after A was removed on final fill1 must NOT supersede newer A when
// fill1 reorgs before cutoff: A must reopen live and older B must stay absent.
func TestGatedPreCutoffUndoOlderOfferAliasDoesNotSupersedeNewerOrder(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-old-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-old-B")
	offA.CreatedAtUnix = 1750000100
	offB.CreatedAtUnix = 1750000050 // strictly older than A!
	fill1 := strings.Repeat("f6", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 500),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenRepointRemoveHoldBook{
		reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: newer A records final fill1 and is removed.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Older B from same maker is submitted and acquires final alias in pass 2.
	rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if w.tracks[keyA].steps[0].superseded || !w.tracks[keyB].steps[0].superseded {
		t.Fatalf("superseded: A=%v B=%v, want false/true", w.tracks[keyA].steps[0].superseded, w.tracks[keyB].steps[0].superseded)
	}

	// Pass 3: fill1 reorgs out before cutoff -> newer A restores live, older B stays absent!
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(offB.OfferId); ok {
		t.Fatal("pass 3: older offer B must NOT reopen over newer order A")
	}
	if e, ok := rb.entry(offA.OfferId); !ok || e.Active != 500 {
		t.Fatalf("pass 3: newer order A = %+v (ok=%v), want restored live Active=500", e, ok)
	}
}

// Mixed-maker alias chain: A (maker M) -> rival B (maker N) -> newer C (maker M).
// Rival B is rejected/superseded and must NEVER disqualify legitimate successor C;
// on a pre-cutoff reorg, ONLY C restores live onto the book!
func TestGatedMixedMakerAliasDoesNotSuppressNewerSameMakerSuccessor(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-mix-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-mix-B")
	gtC, offC, keyC, _, _ := makeGatedFixture(t, "G-mix-C")
	// B belongs to a rival maker N; A and C belong to maker M with C newer.
	offB.MakerPubkey = "rival-maker"
	keyB.MakerPubkey = "rival-maker"
	offA.CreatedAtUnix = 1750000100
	offB.CreatedAtUnix = 1750000150
	offC.CreatedAtUnix = 1750000200
	fill1 := strings.Repeat("f7", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 500),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenRepointRemoveHoldBook{
		reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: A (maker M) records final fill1 and is removed.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: rival B (maker N) acquires final alias -> marked superseded (A stays unsuperseded).
	rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 3: newer C (maker M) acquires final alias -> supersedes A, NOT disqualified by rival B!
	rb.covs = append(rb.covs, CovEntry{Key: keyC, Offer: offC, Gated: gtC, Active: 500})
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if !w.tracks[keyA].steps[0].superseded || !w.tracks[keyB].steps[0].superseded || w.tracks[keyC].steps[0].superseded {
		t.Fatalf("superseded flags: A=%v B=%v C=%v, want true/true/false",
			w.tracks[keyA].steps[0].superseded, w.tracks[keyB].steps[0].superseded, w.tracks[keyC].steps[0].superseded)
	}

	// Pass 4: pre-cutoff reorg orphans fill1 -> ONLY C restores live onto the book!
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(offA.OfferId); ok {
		t.Fatal("pass 4: superseded A must NOT reopen")
	}
	if _, ok := rb.entry(offB.OfferId); ok {
		t.Fatal("pass 4: rival B must NOT reopen")
	}
	if e, ok := rb.entry(offC.OfferId); !ok || e.Active != 500 {
		t.Fatalf("pass 4: successor C = %+v (ok=%v), want restored live Active=500", e, ok)
	}
}

// Even when canonical A already has an existing delisted tail (at remainder R)
// and a rival maker B (sorting lexicographically before A) is swept at original
// funding outpoint X, undoing A's partial fill must preserve watcher-followed
// precedence (fromUndo=true) so A wins X and receives replacement fill2!
func TestGatedExistingDelistedTailUndoOutranksRivalSweep(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-ex-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-ex-B")
	offB.MakerPubkey = "a-rival-maker"
	keyB.MakerPubkey = "a-rival-maker"
	fill1 := strings.Repeat("e3", 32)
	fill2 := strings.Repeat("e4", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	db := &drainableReopenBook{
		reopenRepointRemoveHoldBook: &reopenRepointRemoveHoldBook{
			reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
		},
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, db, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: A partially fills -> moves to remainder fill1:1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Cutoff: A is swept at remainder fill1:1 AND rival B is swept at original coin X!
	db.remove(keyA)
	db.drained = append(db.drained,
		repointCovEntry(offA, keyA, fill1, 1, 300, true),
		CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500},
	)
	ch.mtp = offer.GatedDelistAt(gtA)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }

	// Fill1 is orphaned and replacement fill2 spends X!
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}

	// Pass 2: Step 0 ingests both tails, Step 1 restores A to X with fromUndo=true,
	// Step 2b lets A outrank rival B and attributes fill2 to A!
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(db.fills) != 2 || db.fills[0].State != offerstore.FillUndone || db.fills[1].Txid != fill2 || db.fills[1].Order != keyA {
		t.Fatalf("pass 2 fills = %+v, want [fill1 undone, fill2 attributed to A]", db.fills)
	}
}

// Post-cutoff undo restoring A into gatedTail must outrank a still-live rival
// maker B or older same-maker B on the same outpoint X during Step 2, so B
// does not steal replacement fill2 or retire A's tail.
func TestGatedPostCutoffRestoredTailOutranksLiveRivalAndOlderOffer(t *testing.T) {
	for _, tc := range []struct {
		name       string
		rivalMaker bool
		bCreated   uint64
	}{
		{"live_rival_maker_yields", true, 1750000200},
		{"live_older_same_maker_yields", false, 1750000050},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-lr-A")
			gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-lr-B")
			offA.CreatedAtUnix = 1750000100
			offB.CreatedAtUnix = tc.bCreated
			// Give B a later expiry so B is still live when A crosses cutoff!
			gtB.Expiry = gtA.Expiry + 600
			if tc.rivalMaker {
				offB.MakerPubkey = "a-rival-maker"
				keyB.MakerPubkey = "a-rival-maker"
			}
			fill1 := strings.Repeat("e5", 32)
			fill2 := strings.Repeat("e6", 32)

			fc := newFakeChain()
			fc.hash = "b100"
			fc.height = 100
			fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
			fc.states[gtA.CovenantTxid+":0"] = CovState{
				Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
				Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
			}
			fc.states[fill1+":1"] = CovState{
				Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
			}
			fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

			rb := &reopenRepointRemoveHoldBook{
				reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
			}
			ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
			w := New(ch, rb, nil)
			w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

			// Pass 1: A partially fills -> moves to remainder fill1:1.
			if _, err := w.ReconcileOnce(); err != nil {
				t.Fatal(err)
			}
			// Rival or older B is now live on original coin X while A crosses cutoff and fill1 reorgs!
			rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
			ch.mtp = offer.GatedDelistAt(gtA)
			w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }
			fc.txs[fill1] = TxStatus{InChain: false}
			fc.states[gtA.CovenantTxid+":0"] = CovState{
				Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
				Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
			}
			fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}

			// Pass 2: A's post-cutoff restored tail outranks live rival/older B ->
			// B is delisted and replacement fill2 is attributed to canonical A!
			if _, err := w.ReconcileOnce(); err != nil {
				t.Fatal(err)
			}
			if _, ok := rb.entry(offB.OfferId); ok {
				t.Fatal("pass 2: lower-precedence live B must be delisted in favor of A's restored tail")
			}
			if len(rb.fills) != 2 || rb.fills[0].State != offerstore.FillUndone || rb.fills[1].Txid != fill2 || rb.fills[1].Order != keyA {
				t.Fatalf("pass 2 fills = %+v, want [fill1 undone, fill2 attributed to canonical A]", rb.fills)
			}
		})
	}
}

// Pending restoration (fromUndo=true) transitioning at cutoff must retain
// watcher-followed precedence over both competing live rivals and swept rivals.
func TestGatedPendingRestoreAtCutoffOutranksLiveAndSweptRivals(t *testing.T) {
	for _, liveRival := range []bool{false, true} {
		name := "swept_rival"
		if liveRival {
			name = "live_rival"
		}
		t.Run(name, func(t *testing.T) {
			gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-prr-A")
			gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-prr-B")
			offB.MakerPubkey = "a-rival-maker"
			keyB.MakerPubkey = "a-rival-maker"
			gtB.Expiry = gtA.Expiry + 600
			fill1 := strings.Repeat("b3", 32)
			fill2 := strings.Repeat("b4", 32)

			fc := newFakeChain()
			fc.hash = "b100"
			fc.height = 100
			fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
			fc.states[gtA.CovenantTxid+":0"] = CovState{
				Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
				Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
			}
			fc.states[fill1+":1"] = CovState{
				Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
			}
			fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

			db := &drainableReopenBook{
				reopenRepointRemoveHoldBook: &reopenRepointRemoveHoldBook{
					reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
				},
			}
			ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
			w := New(ch, db, nil)
			w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

			// Pass 1: A partially fills.
			if _, err := w.ReconcileOnce(); err != nil {
				t.Fatal(err)
			}
			// Pass 2: pre-cutoff undo fails Repoint -> pendingRestore=true, fromUndo=true.
			db.repointErr = errors.New("transient repoint fail")
			fc.txs[fill1] = TxStatus{InChain: false}
			fc.states[gtA.CovenantTxid+":0"] = CovState{
				Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
				Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
			}
			fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
			if _, err := w.ReconcileOnce(); err != nil {
				t.Fatal(err)
			}

			// Cutoff arrives: A is swept while rival B claims the original outpoint (live or swept).
			db.remove(keyA)
			db.drained = append(db.drained, repointCovEntry(offA, keyA, fill1, 1, 300, true))
			if liveRival {
				db.covs = append(db.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
			} else {
				db.drained = append(db.drained, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
			}
			ch.mtp = offer.GatedDelistAt(gtA)
			w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }

			// Pass 3: A keeps watcher-followed precedence and receives replacement fill2!
			if _, err := w.ReconcileOnce(); err != nil {
				t.Fatal(err)
			}
			if len(db.fills) != 2 || db.fills[0].State != offerstore.FillUndone || db.fills[1].Txid != fill2 || db.fills[1].Order != keyA {
				t.Fatalf("pass 3 fills = %+v, want [fill1 undone, fill2 attributed to A]", db.fills)
			}
		})
	}
}

// A swept newer same-maker successor B encountering an existing partial fill F1
// whose remainder R is already followed by predecessor A's tail must STILL
// record its alias & supersede A before retiring its duplicate tail, so if F1
// later reorgs out, B restores X and receives replacement fill2!
func TestGatedSweptSuccessorRetainsReorgOwnershipWhenPredecessorFollowsRemainder(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-sr-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-sr-B")
	offA.CreatedAtUnix = 1750000100
	offB.CreatedAtUnix = 1750000200 // newer same-maker successor
	fill1 := strings.Repeat("b5", 32)
	fill2 := strings.Repeat("b6", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	db := &drainableReopenBook{
		reopenRepointRemoveHoldBook: &reopenRepointRemoveHoldBook{
			reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
		},
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, db, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: A records partial fill1 -> repoints to fill1:1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Cutoff: A is swept at remainder fill1:1 AND newer B is swept at original coin X!
	db.remove(keyA)
	db.drained = append(db.drained,
		repointCovEntry(offA, keyA, fill1, 1, 300, true),
		CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500},
	)
	ch.mtp = offer.GatedDelistAt(gtA)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }

	// Pass 2: F1 still confirmed. A follows fill1:1, B hits cross-key F1 ->
	// attaches alias, supersedes A, and retires duplicate tail at fill1:1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if !w.tracks[keyA].steps[0].superseded || w.tracks[keyB] == nil || len(w.tracks[keyB].steps) != 1 {
		t.Fatalf("pass 2: expected A superseded and B alias retained; A=%+v B=%+v", w.tracks[keyA], w.tracks[keyB])
	}

	// Pass 3: F1 reorgs out and replacement fill2 spends original coin X ->
	// B restores X and receives fill2 (A yields as superseded)!
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(db.fills) != 2 || db.fills[0].State != offerstore.FillUndone || db.fills[1].Txid != fill2 || db.fills[1].Order != keyB {
		t.Fatalf("pass 3 fills = %+v, want [fill1 undone, fill2 attributed to newer successor B]", db.fills)
	}
}

// When a pending pre-cutoff restoration succeeds in Step 2, any lower-precedence
// rival listing B that was already captured earlier in the same snapshot covs
// (before A's Repoint displaced B) must be excluded before spend inspection so
// a replacement fill is attributed to restored A, not displaced rival B!
func TestGatedPendingRestoreRecoveryExcludesEarlierSnapshotRivalBeforeInspection(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-pr-disp-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-pr-disp-B")
	offB.MakerPubkey = "a-rival-maker"
	keyB.MakerPubkey = "a-rival-maker"
	fill1 := strings.Repeat("b7", 32)
	fill2 := strings.Repeat("b8", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenRepointRemoveHoldBook{
		reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: A partially fills -> moves to remainder fill1:1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: pre-cutoff undo fails Repoint -> A enters pendingRestore at original X.
	rb.repointErr = errors.New("transient repoint fail")
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Rival B is inserted BEFORE A in covs so snapshot order visits B first!
	// First keep rb.repointErr set for one extra pass so A remains in
	// pendingRestore: B must STILL be excluded and must NOT steal fill2!
	rb.covs = append([]CovEntry{{Key: keyB, Offer: offB, Gated: gtB, Active: 500}}, rb.covs...)
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(rb.fills) != 1 || rb.fills[0].State != offerstore.FillUndone {
		t.Fatalf("pass 3 (still pendingRestore) fills = %+v, want rival B excluded (only fill1 undone)", rb.fills)
	}

	// Re-insert rival B BEFORE A (in case pass 3 delisted B) and let A's
	// pendingRestore succeed now: B must be excluded before inspection and
	// replacement fill2 attributed to canonical A!
	if _, ok := rb.entry(offB.OfferId); !ok {
		rb.covs = append([]CovEntry{{Key: keyB, Offer: offB, Gated: gtB, Active: 500}}, rb.covs...)
	}
	rb.repointErr = nil
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(offB.OfferId); ok {
		t.Fatal("pass 4: displaced rival B must be delisted after A's pendingRestore succeeded")
	}
	if len(rb.fills) != 2 || rb.fills[0].State != offerstore.FillUndone || rb.fills[1].Txid != fill2 || rb.fills[1].Order != keyA {
		t.Fatalf("pass 4 fills = %+v, want [fill1 undone, fill2 attributed to restored A]", rb.fills)
	}
}

// Same protection when A is absent from the book with pendingRestore+needsReopen
// and Reopen continues failing transiently while rival B appears at the same outpoint.
func TestGatedPendingRestoreAbsentReopenFailExcludesRivalBeforeInspection(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-pr-abs-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-pr-abs-B")
	offB.MakerPubkey = "a-rival-maker"
	keyB.MakerPubkey = "a-rival-maker"
	fill1 := strings.Repeat("b9", 32)
	fill2 := strings.Repeat("ba", 32)

	fc := newFakeChain()
	fc.hash = "b102"
	fc.height = 102
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 500),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &reopenRepointRemoveHoldBook{
		reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: A fills whole and reaches final depth -> RemoveFinal removes A from book (removed=true).
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(offA.OfferId); ok {
		t.Fatal("pass 1: expected final whole fill to remove A from live book")
	}

	// Pass 2: deep reorg undoes fill1 before cutoff, Reopen fails -> A enters pendingRestore+needsReopen.
	rb.reopenErr = errors.New("transient reopen fail")
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Pass 3: rival B appears in live book while A's Reopen STILL fails -> B must NOT steal fill2!
	rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(rb.fills) != 1 || rb.fills[0].State != offerstore.FillUndone {
		t.Fatalf("pass 3 (Reopen failing) fills = %+v, want rival B excluded (only fill1 undone)", rb.fills)
	}

	// Pass 4: Reopen succeeds (clearing needsReopen) while Repoint fails transiently,
	// with rival B re-inserted -> B must STILL be excluded and must NOT steal fill2!
	rb.reopenErr = nil
	rb.repointErr = errors.New("transient repoint fail after reopen")
	if _, ok := rb.entry(offB.OfferId); !ok {
		rb.covs = append([]CovEntry{{Key: keyB, Offer: offB, Gated: gtB, Active: 500}}, rb.covs...)
	}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(rb.fills) != 1 || rb.fills[0].State != offerstore.FillUndone {
		t.Fatalf("pass 4 (Reopen ok, Repoint failing) fills = %+v, want rival B excluded (only fill1 undone)", rb.fills)
	}

	// Pass 5: Repoint recovers -> A restores and attributes replacement fill2 to A!
	rb.repointErr = nil
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(rb.fills) != 2 || rb.fills[0].State != offerstore.FillUndone || rb.fills[1].Txid != fill2 || rb.fills[1].Order != keyA {
		t.Fatalf("pass 5 fills = %+v, want [fill1 undone, fill2 attributed to restored A]", rb.fills)
	}
}

// A normally delisted/swept gated order (fromUndo=false) must STILL protect
// its outpoint against a lower-precedence live rival (different maker or older
// same-maker offer) appearing in covs before Step 2 inspection.
func TestGatedDelistedTailProtectsOutpointFromLowerPrecedenceRival(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-del-prot-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-del-prot-B")
	offB.MakerPubkey = "a-rival-maker"
	keyB.MakerPubkey = "a-rival-maker"
	fillTxid := strings.Repeat("bc", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}

	db := &drainableReopenBook{
		reopenRepointRemoveHoldBook: &reopenRepointRemoveHoldBook{
			reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
		},
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA), blocks: map[string]TxStatus{}}
	w := New(ch, db, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }

	// Pass 1: A is delisted normally at cutoff (fromUndo=false) and moves into gatedTail.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.gatedTail[keyA]; !ok {
		t.Fatal("pass 1: expected A in gatedTail after normal cutoff delist")
	}

	// Pass 2: a lower-precedence rival B enters the live book at the same outpoint
	// while a late fill confirms on-chain. A must exclude rival B and receive the fill!
	db.covs = append(db.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fillTxid, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fillTxid, 500, 500),
	}
	fc.txs[fillTxid] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := db.entry(offB.OfferId); ok {
		t.Fatal("pass 2: lower-precedence rival B must be delisted before inspection")
	}
	if len(db.fills) != 1 || db.fills[0].Txid != fillTxid || db.fills[0].Order != keyA {
		t.Fatalf("pass 2 fills = %+v, want [fill attributed to delisted tail A]", db.fills)
	}
}

// Against a real offerstore.Store, if Reopen after a deep reorg undo fails with
// ErrOutpointListed because a lower-precedence rival B now occupies the outpoint,
// restoreAfterUndo / Step 2 must NOT discard A's restoration: Step 2 evicts rival
// B before inspection, and A reopens cleanly on the next pass and receives fill2.
func TestGatedRealStoreErrOutpointListedByRivalRetainsRestoreAndEvictsRival(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-real-rival-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-real-rival-B")
	makerPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	rivalPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	offA.MakerPubkey = ""
	offA.ExpiresAtUnix = uint64(offer.GatedDelistAt(gtA))
	if err := offer.SignOffer(offA, makerPriv); err != nil {
		t.Fatal(err)
	}
	keyA.MakerPubkey = offA.MakerPubkey
	offB.MakerPubkey = ""
	offB.ExpiresAtUnix = uint64(offer.GatedDelistAt(gtB))
	if err := offer.SignOffer(offB, rivalPriv); err != nil {
		t.Fatal(err)
	}
	keyB.MakerPubkey = offB.MakerPubkey

	fill1 := strings.Repeat("bd", 32)
	fill2 := strings.Repeat("be", 32)
	fc := newFakeChain()
	fc.hash = "b102"
	fc.height = 102
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 500),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	now := time.Unix(offer.GatedDelistAt(gtA)-300, 0)
	st := offerstore.New(func() time.Time { return now })
	if _, err := st.Submit(offA); err != nil {
		t.Fatal(err)
	}
	book := NewStoreBook(st)
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, book, nil)
	w.now = func() time.Time { return now }

	// Pass 1: A fills whole and reaches final depth -> RemoveFinal removes A from real store.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Rival maker B now lists the same outpoint in the real store (allowed while A is removed).
	if _, err := st.Submit(offB); err != nil {
		t.Fatalf("submit rival B to real store: %v", err)
	}

	// Pass 2: Deep reorg undoes fill1 and replacement fill2 confirms on-chain.
	// A's Reopen hits ErrOutpointListed from rival B, must NOT discard A, and
	// Step 2 must evict rival B before inspection without letting B steal fill2!
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	for _, f := range st.CovenantFills(offA.GetPair(), 10) {
		if f.Order == keyB {
			t.Fatalf("pass 2: rival B stole fill: %+v", f)
		}
	}
	if _, ok := st.Get(keyB); ok {
		t.Fatal("pass 2: rival B must be delisted from real store")
	}

	// Pass 3: Rival B is gone -> A's Reopen succeeds in real store and attributes fill2 to A!
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	var fillsA []offerstore.CovenantFill
	for _, f := range st.CovenantFills(offA.GetPair(), 10) {
		if f.Order == keyA {
			fillsA = append(fillsA, f)
		}
	}
	var sawUndone, sawFill2 bool
	for _, f := range fillsA {
		if f.Txid == fill1 && f.State == offerstore.FillUndone {
			sawUndone = true
		}
		if f.Txid == fill2 && (f.State == offerstore.FillConfirmed || f.State == offerstore.FillFinal) {
			sawFill2 = true
		}
	}
	if len(fillsA) != 2 || !sawUndone || !sawFill2 {
		t.Fatalf("pass 3 fillsA = %+v, want [fill1 undone, fill2 confirmed for A]", fillsA)
	}
}

// A swept rival B (even with a lexicographically smaller MakerPubkey) must NOT
// steal an outpoint already owned by normally delisted tail A, whereas a newer
// same-maker swept successor C DOES supersede A.
func TestGatedSweptRivalCannotStealFromExistingDelistedTail(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-swept-prot-A")
	offA.CreatedAtUnix = 1000
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-swept-prot-B")
	offB.MakerPubkey = "0-lex-smaller-rival"
	keyB.MakerPubkey = "0-lex-smaller-rival"
	fillTxid := strings.Repeat("bf", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}

	db := &drainableReopenBook{
		reopenRepointRemoveHoldBook: &reopenRepointRemoveHoldBook{
			reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}},
		},
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA), blocks: map[string]TxStatus{}}
	w := New(ch, db, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }

	// Pass 1: A is delisted normally (fromUndo=false) into gatedTail.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}

	// Pass 2: Rival B (different maker, lex-smaller key) AND older same-maker O
	// are drained at the same outpoint while a fill confirms. Neither may displace A!
	gtOld, offOld, keyOld, _, _ := makeGatedFixture(t, "G-swept-prot-old")
	offA.CreatedAtUnix = 1000
	offOld.CreatedAtUnix = 900
	db.drained = append(db.drained,
		CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500},
		CovEntry{Key: keyOld, Offer: offOld, Gated: gtOld, Active: 500},
	)
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fillTxid, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fillTxid, 500, 500),
	}
	fc.txs[fillTxid] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(db.fills) != 1 || db.fills[0].Txid != fillTxid || db.fills[0].Order != keyA {
		t.Fatalf("pass 2 fills = %+v, want [fill attributed to existing delisted tail A]", db.fills)
	}

	// Also verify a newer same-maker swept successor C DOES supersede existing A!
	gtA2, offA2, keyA2, o2, tr2 := makeGatedFixture(t, "G-swept-succ-A")
	gtC, offC, keyC, _, _ := makeGatedFixture(t, "G-swept-succ-C")
	offA2.CreatedAtUnix = 1000
	offC.CreatedAtUnix = 2000
	fc2 := newFakeChain()
	fc2.hash = "b100"
	fc2.height = 100
	fc2.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc2.states[gtA2.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr2.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	db2 := &drainableReopenBook{
		reopenRepointRemoveHoldBook: &reopenRepointRemoveHoldBook{
			reopenHoldErrBook: &reopenHoldErrBook{gatedBook: &gatedBook{fakeBook: newFakeBook(CovEntry{Key: keyA2, Offer: offA2, Gated: gtA2, Active: 500})}},
		},
	}
	ch2 := &mutableMTPChain{fakeChain: fc2, mtp: offer.GatedDelistAt(gtA2), blocks: map[string]TxStatus{}}
	w2 := New(ch2, db2, nil)
	w2.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA2), 0) }
	if _, err := w2.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	db2.drained = append(db2.drained, CovEntry{Key: keyC, Offer: offC, Gated: gtC, Active: 500})
	fc2.states[gtA2.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fillTxid, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o2, tr2, fillTxid, 500, 500),
	}
	fc2.txs[fillTxid] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w2.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(db2.fills) != 1 || db2.fills[0].Txid != fillTxid || db2.fills[0].Order != keyC {
		t.Fatalf("newer successor fills = %+v, want [fill attributed to newer same-maker C]", db2.fills)
	}
}

// A non-gated rival holding the same outpoint in a real offerstore.Store must
// be evicted via RemoveGhost (MarkInvalidated) so A's Reopen does not fail
// forever with ErrOutpointListed.
func TestGatedRealStoreNonGatedRivalEvictedViaRemoveGhost(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-ng-rival-A")
	makerPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	rivalPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	offA.MakerPubkey = ""
	offA.ExpiresAtUnix = uint64(offer.GatedDelistAt(gtA))
	if err := offer.SignOffer(offA, makerPriv); err != nil {
		t.Fatal(err)
	}
	keyA.MakerPubkey = offA.MakerPubkey

	// Construct a non-gated covenant offer B claiming the exact same funding outpoint.
	makerProg := make([]byte, 32)
	makerX := make([]byte, 32)
	for i := range makerProg {
		makerProg[i] = 0x44
		makerX[i] = 0x55
	}
	offB := &seqobv1.Offer{
		OfferId:       "NG-rival-B",
		SchemaVersion: 1,
		Pair:          offA.GetPair(),
		TradeDir:      seqobv1.TradeDir_TRADE_DIR_SELL,
		BaseAmount:    500,
		OfferAsset:    "A",
		OfferAmount:   500,
		WantAsset:     "B",
		WantAmount:    500_000,
		CreatedAtUnix: offA.GetCreatedAtUnix(),
		ExpiresAtUnix: offA.GetExpiresAtUnix(),
		Settlement: &seqobv1.Offer_Covenant{
			Covenant: &seqobv1.CovenantTerms{
				AssetA:         strings.Repeat("0a", 32),
				AssetB:         strings.Repeat("0b", 32),
				RateNum:        1000,
				RateDen:        1,
				MakerProg:      makerProg,
				MakerProgVer:   1,
				MakerX:         makerX,
				MinLot:         10,
				ExpiryLocktime: gtA.GetExpiry(),
				CovenantTxid:   gtA.GetCovenantTxid(),
				CovenantVout:   gtA.GetCovenantVout(),
			},
		},
	}
	if err := offer.SignOffer(offB, rivalPriv); err != nil {
		t.Fatal(err)
	}
	keyB := offerstore.Key{MakerPubkey: offB.GetMakerPubkey(), OfferID: offB.GetOfferId()}

	fill1 := strings.Repeat("c1", 32)
	fill2 := strings.Repeat("c2", 32)
	fc := newFakeChain()
	fc.hash = "b102"
	fc.height = 102
	fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 500),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	now := time.Unix(offer.GatedDelistAt(gtA)-300, 0)
	st := offerstore.New(func() time.Time { return now })
	if _, err := st.Submit(offA); err != nil {
		t.Fatal(err)
	}
	w := New(&mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}, NewStoreBook(st), nil)
	w.now = func() time.Time { return now }

	// Pass 1: A fills whole and is removed as final.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Non-gated rival B submits at the same outpoint in the real store.
	if _, err := st.Submit(offB); err != nil {
		t.Fatalf("submit non-gated rival B: %v", err)
	}

	// Pass 2: Deep reorg undoes fill1 -> A enters pendingRestore, Step 2 evicts non-gated B via RemoveGhost!
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Get(keyB); ok {
		t.Fatal("pass 2: non-gated rival B must be removed from real store via RemoveGhost")
	}

	// Pass 3: A's Reopen succeeds in real store and attributes fill2 to A!
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	var sawFill2 bool
	for _, f := range st.CovenantFills(offA.GetPair(), 10) {
		if f.Order == keyB {
			t.Fatalf("non-gated rival B stole fill: %+v", f)
		}
		if f.Order == keyA && f.Txid == fill2 {
			sawFill2 = true
		}
	}
	if !sawFill2 {
		t.Fatal("pass 3: expected fill2 attributed to restored A after evicting non-gated rival B")
	}
}

// A superseded tail retained while pendingDelist fails must never be inspected
// in Step 2b even if its successor is absent.
func TestGatedSupersededPendingDelistTailIsNeverInspected(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-sup-noinsp-A")
	fillTxid := strings.Repeat("c3", 32)
	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fillTxid, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fillTxid, 500, 500),
	}
	fc.txs[fillTxid] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	gb := &raceBook{
		fakeBook:  newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500}),
		delistErr: errors.New("delist fail"),
	}
	w := New(&mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA), blocks: map[string]TxStatus{}}, gb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }
	w.gatedTail[keyA] = &gatedFollow{
		entry:         CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500},
		pendingDelist: true,
		superseded:    true,
	}

	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(gb.fills) != 0 {
		t.Fatalf("superseded pendingDelist tail recorded fills = %+v, want 0", gb.fills)
	}

	// And if a valid competing tail B shares the outpoint with superseded A,
	// Step 2b ownership selection skips superseded A and attributes the fill to B!
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-sup-noinsp-B")
	w.gatedTail[keyB] = &gatedFollow{
		entry: CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500},
	}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(gb.fills) != 1 || gb.fills[0].Order != keyB || gb.fills[0].Txid != fillTxid {
		t.Fatalf("competing tail B fills = %+v, want [fill attributed to non-superseded B]", gb.fills)
	}
}

// On a pre-cutoff cascadedToAlias undo of partial fill1 on A (where newer alias B
// claimed the original outpoint), A's orphaned remainder listing MUST be delisted
// (and retain superseded pendingDelist if delisting transiently fails).
func TestGatedPreCutoffCascadedToAliasDelistsStaleRemainderAndRetainsPendingDelist(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-cas-pre-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-cas-pre-B")
	offA.CreatedAtUnix = 1000
	offB.CreatedAtUnix = 2000
	fill1 := strings.Repeat("c4", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &raceBook{
		fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500}),
	}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

	// Pass 1: A partially fills -> repointed to remainder fill1:1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Newer same-maker B lists original coin X and records alias for fill1
	// while delisting transiently fails so stale A remains listed into pass 3.
	rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	rb.delistErr = errors.New("transient delist fail")
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	delete(w.gatedTail, keyA)

	// Pass 3: fill1 reorgs out BEFORE cutoff while delisting still fails ->
	// cascadedToAlias must try to delist A's stale remainder and retain superseded pendingDelist!
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if gf := w.gatedTail[keyA]; gf == nil || !gf.pendingDelist || !gf.superseded {
		t.Fatalf("pass 3 gatedTail[A] = %+v, want pendingDelist=true superseded=true", gf)
	}

	// Pass 4: delist recovers -> A's stale remainder is removed from live book and tail cleared!
	rb.delistErr = nil
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(offA.OfferId); ok {
		t.Fatal("pass 4: stale remainder A must be delisted after recovery")
	}
	if _, ok := w.gatedTail[keyA]; ok {
		t.Fatal("pass 4: superseded tail A must be cleared once delisted")
	}
}

// When A has a non-superseded pendingDelist after undo and a strictly newer
// same-maker C is swept onto the restored outpoint, C owns the spend while A's
// delist obligation is preserved separately as superseded pendingDelist.
func TestGatedNewerSameMakerSweptSuccessorOutranksPendingDelistPredecessor(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-pd-succ-A")
	gtC, offC, keyC, _, _ := makeGatedFixture(t, "G-pd-succ-C")
	offA.CreatedAtUnix = 1000
	offC.CreatedAtUnix = 2000
	fill1 := strings.Repeat("c5", 32)
	fill2 := strings.Repeat("c6", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &raceBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 30, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-30, 0) }

	// Pass 1: A partially fills -> repointed to remainder fill1:1.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: past cutoff, fill1 reorgs out while RemoveGatedExpired fails -> A has pendingDelist at original X.
	ch.mtp = offer.GatedDelistAt(gtA) + 5
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)+5, 0) }
	rb.delistErr = errors.New("delist still failing")
	fc.txs[fill1] = TxStatus{InChain: false}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if gf := w.gatedTail[keyA]; gf == nil || !gf.pendingDelist || gf.superseded {
		t.Fatalf("pass 2 gatedTail[A] = %+v, want pendingDelist=true superseded=false", gf)
	}

	// Pass 3: newer same-maker C is swept onto X and fill2 confirms while A's delist still fails ->
	// C receives fill2, while A keeps pendingDelist=true (now superseded=true)!
	rb.drained = []CovEntry{{Key: keyC, Offer: offC, Gated: gtC, Active: 500}}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 500, 500),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if gf := w.gatedTail[keyA]; gf == nil || !gf.pendingDelist || !gf.superseded {
		t.Fatalf("pass 3 gatedTail[A] = %+v, want pendingDelist=true superseded=true", gf)
	}
	if len(rb.fills) != 2 || rb.fills[1].Txid != fill2 || rb.fills[1].Order != keyC {
		t.Fatalf("pass 3 fills = %+v, want [fill1 undone, fill2 attributed to newer same-maker C]", rb.fills)
	}

	// Pass 4: delist recovers -> A is removed from live book and cleared from gatedTail!
	rb.delistErr = nil
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(offA.OfferId); ok {
		t.Fatal("pass 4: predecessor A must be delisted once RemoveGatedExpired recovers")
	}
	if _, ok := w.gatedTail[keyA]; ok {
		t.Fatal("pass 4: superseded tail A must be cleared once delisted")
	}
}

// Equal-timestamp same-maker successor C with a lexicographically LATER OfferID
// still supersedes a pre-existing normally delisted tail A when swept later.
func TestGatedEqualTimestampLexLaterSameMakerSuccessorSupersedesPreExistingTail(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-eq-a-pre")
	gtC, offC, keyC, _, _ := makeGatedFixture(t, "G-eq-z-succ")
	offA.CreatedAtUnix = 1500
	offC.CreatedAtUnix = 1500
	fillTxid := strings.Repeat("c7", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}

	rb := &raceBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA), blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }

	// Pass 1: A is delisted normally into gatedTail.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Pass 2: equal-timestamp same-maker C (with lex-later OfferID "G-eq-z-succ") is swept
	// while a fill confirms -> C must supersede A and receive the fill!
	rb.drained = []CovEntry{{Key: keyC, Offer: offC, Gated: gtC, Active: 500}}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fillTxid, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fillTxid, 500, 500),
	}
	fc.txs[fillTxid] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if len(rb.fills) != 1 || rb.fills[0].Txid != fillTxid || rb.fills[0].Order != keyC {
		t.Fatalf("fills = %+v, want [fill attributed to equal-timestamp lex-later successor C]", rb.fills)
	}
}

// Co-drained contenders without a pre-existing owner resolve deterministically
// regardless of drain slice order ([A, B] vs [B, A]).
func TestGatedCoDrainedContendersDeterministicAcrossBothOrders(t *testing.T) {
	fillTxid := strings.Repeat("c8", 32)
	runOrder := func(reverse bool) offerstore.Key {
		gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-codrain-A")
		gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-codrain-B")
		offA.MakerPubkey = "maker-alpha"
		keyA.MakerPubkey = "maker-alpha"
		offB.MakerPubkey = "maker-beta"
		keyB.MakerPubkey = "maker-beta"

		fc := newFakeChain()
		fc.hash = "b101"
		fc.height = 101
		fc.anchor = AnchorTip{Anchored: true, Height: 101, Status: "ok"}
		fc.states[gtA.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: fillTxid, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fillTxid, 500, 500),
		}
		fc.txs[fillTxid] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}

		entries := []CovEntry{
			{Key: keyA, Offer: offA, Gated: gtA, Active: 500},
			{Key: keyB, Offer: offB, Gated: gtB, Active: 500},
		}
		if reverse {
			entries[0], entries[1] = entries[1], entries[0]
		}
		rb := &raceBook{fakeBook: newFakeBook(), drained: entries}
		ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA), blocks: map[string]TxStatus{}}
		w := New(ch, rb, nil)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 1 {
			t.Fatalf("reverse=%v fills = %+v, want 1 fill", reverse, rb.fills)
		}
		return rb.fills[0].Order
	}
	w1 := runOrder(false)
	w2 := runOrder(true)
	if w1 != w2 || w1.MakerPubkey != "maker-alpha" {
		t.Fatalf("co-drained owners differ across input orders: forward=%+v reverse=%+v", w1, w2)
	}
}

// Mixed drain batch with a pre-existing tail A (beta), a newer same-maker C (beta),
// and a lexicographically smaller rival B (alpha) must select C in BOTH drain orders
// ([B, C] and [C, B]).
func TestGatedMixedDrainBatchWithPreExistingOwnerOrderIndependent(t *testing.T) {
	fillTxid := strings.Repeat("c9", 32)
	runOrder := func(cFirst bool) offerstore.Key {
		gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-mix-A")
		gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-mix-B")
		gtC, offC, keyC, _, _ := makeGatedFixture(t, "G-mix-C")
		offA.MakerPubkey, keyA.MakerPubkey = "beta", "beta"
		offC.MakerPubkey, keyC.MakerPubkey = "beta", "beta"
		offB.MakerPubkey, keyB.MakerPubkey = "alpha", "alpha"
		offA.CreatedAtUnix = 1000
		offB.CreatedAtUnix = 3000
		offC.CreatedAtUnix = 2000

		fc := newFakeChain()
		fc.hash = "b100"
		fc.height = 100
		fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
		fc.states[gtA.CovenantTxid+":0"] = CovState{
			Unspent: true, Value: 500, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
		}

		rb := &raceBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}
		ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA), blocks: map[string]TxStatus{}}
		w := New(ch, rb, nil)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}

		batch := []CovEntry{
			{Key: keyB, Offer: offB, Gated: gtB, Active: 500},
			{Key: keyC, Offer: offC, Gated: gtC, Active: 500},
		}
		if cFirst {
			batch[0], batch[1] = batch[1], batch[0]
		}
		rb.drained = batch
		fc.states[gtA.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: fillTxid, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fillTxid, 500, 500),
		}
		fc.txs[fillTxid] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 1 {
			t.Fatalf("cFirst=%v fills = %+v, want 1", cFirst, rb.fills)
		}
		return rb.fills[0].Order
	}
	wBC := runOrder(false)
	wCB := runOrder(true)
	if wBC != wCB || wBC.MakerPubkey != "beta" || wBC.OfferID != "G-mix-C" {
		t.Fatalf("mixed drain owners differ: [B,C]=%+v [C,B]=%+v, want beta/G-mix-C", wBC, wCB)
	}
}

// A superseded rival-maker alias (both listed and unlisted) must NOT repoint
// onto or follow the canonical remainder of a partial fill, even if no other
// entry is currently tracking that remainder.
func TestGatedSupersededRivalAliasNeverFollowsCanonicalRemainder(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-ralias-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-ralias-B")
	offB.MakerPubkey, keyB.MakerPubkey = "rival-maker", "rival-maker"
	fill1 := strings.Repeat("ca", 32)
	fill2 := strings.Repeat("cb", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	// Subcase 1: Listed rival alias B sees canonical fill1 after A was removed ->
	// B is marked superseded and delisted instead of repointing to fill1:1!
	rb := &raceBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	rb.remove(keyA) // simulate A no longer tracking fill1:1
	rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := rb.entry(offB.OfferId); ok {
		t.Fatal("listed superseded rival alias B must be delisted instead of repointing onto fill1:1")
	}

	// Subcase 2: Unlisted rival alias B2 sees canonical fill1 when no entry owns fill1:1 ->
	// B2 must retire and NOT follow fill1:1 to record fill2!
	gtB2, offB2, keyB2, _, _ := makeGatedFixture(t, "G-ralias-B2")
	offB2.MakerPubkey, keyB2.MakerPubkey = "rival-maker-2", "rival-maker-2"
	w.gatedTail[keyB2] = &gatedFollow{entry: CovEntry{Key: keyB2, Offer: offB2, Gated: gtB2, Active: 500}}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.gatedTail[keyB2]; ok {
		t.Fatal("unlisted superseded rival alias B2 must retire instead of following fill1:1")
	}
	fc.states[fill1+":1"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
	}
	fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	for _, f := range rb.fills {
		if f.Order == keyB || f.Order == keyB2 {
			t.Fatalf("superseded rival alias received fill: %+v", f)
		}
	}

	// Subcase 3: Cutoff retry path — a listed superseded partial alias B3 whose
	// first RemoveGatedExpired fails inside recordAliasSpend, followed by a
	// succeeding delistGated (and drain recovery check), must NOT overwrite its
	// superseded tail with an ordinary tail or follow fill1:1 via same-key idempotency!
	gtB3, offB3, keyB3, _, _ := makeGatedFixture(t, "G-ralias-B3")
	offB3.MakerPubkey, keyB3.MakerPubkey = "rival-maker-3", "rival-maker-3"
	fc3 := newFakeChain()
	fc3.hash = "b100"
	fc3.height = 100
	fc3.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc3.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc3.states[fill1+":1"] = CovState{
		Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
	}
	fc3.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
	fc3.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
	rb3 := &failFirstDelistRaceBook{
		raceBook:       &raceBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})},
		failDelistLeft: 0,
	}
	ch3 := &mutableMTPChain{fakeChain: fc3, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w3 := New(ch3, rb3, nil)
	w3.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }
	if _, err := w3.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	rb3.remove(keyA)
	// Move past cutoff and insert rival B3; first RemoveGatedExpired (in recordAliasSpend)
	// fails, second RemoveGatedExpired (in pastDelist handler) succeeds!
	ch3.mtp = offer.GatedDelistAt(gtA) + 10
	w3.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)+10, 0) }
	rb3.covs = append(rb3.covs, CovEntry{Key: keyB3, Offer: offB3, Gated: gtB3, Active: 500})
	rb3.failDelistLeft = 1
	if _, err := w3.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w3.gatedTail[keyB3]; ok {
		t.Fatalf("cutoff retry: superseded alias B3 must NOT remain in gatedTail after delist succeeded: %+v", w3.gatedTail[keyB3])
	}
	// Also verify drain recovery ignores superseded B3 and does not repoint it to fill1:1!
	w3.ingestDrainedGated([]CovEntry{{Key: keyB3, Offer: offB3, Gated: gtB3, Active: 500}})
	if _, ok := w3.gatedTail[keyB3]; ok {
		t.Fatalf("drain recovery: superseded alias B3 must NOT be ingested into gatedTail: %+v", w3.gatedTail[keyB3])
	}
	if _, err := w3.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	for _, f := range rb3.fills {
		if f.Order == keyB3 {
			t.Fatalf("cutoff retry superseded alias B3 stole fill: %+v", f)
		}
	}
}

type failFirstDelistRaceBook struct {
	*raceBook
	failDelistLeft int
	failDelistKey  offerstore.Key
}

func (b *failFirstDelistRaceBook) RemoveGatedExpired(k offerstore.Key) error {
	if b.failDelistLeft > 0 && (b.failDelistKey == (offerstore.Key{}) || b.failDelistKey == k) {
		b.failDelistLeft--
		return errors.New("first delist transient failure")
	}
	return b.raceBook.RemoveGatedExpired(k)
}

// Directly verify tailOutranks timestamp precedence ahead of pendingDelist AND
// equal-timestamp pendingDelist preservation through ingestDrainedGated.
func TestGatedTailOutranksTimestampPrecedenceAndEqualTimestampPendingDelist(t *testing.T) {
	gtA, offA, keyA, _, _ := makeGatedFixture(t, "G-to-A")
	gtC, offC, keyC, _, _ := makeGatedFixture(t, "G-to-C")
	offA.CreatedAtUnix = 1000
	offC.CreatedAtUnix = 2000
	gfA := &gatedFollow{entry: CovEntry{Key: keyA, Offer: offA, Gated: gtA}, pendingDelist: true, fromUndo: true}
	gfC := &gatedFollow{entry: CovEntry{Key: keyC, Offer: offC, Gated: gtC}}
	if !tailOutranks(keyC, gfC, keyA, gfA) || tailOutranks(keyA, gfA, keyC, gfC) {
		t.Fatal("tailOutranks: strictly newer same-maker C must outrank pendingDelist A")
	}
	offC.CreatedAtUnix = 1000
	if !tailOutranks(keyA, gfA, keyC, gfC) || tailOutranks(keyC, gfC, keyA, gfA) {
		t.Fatal("tailOutranks: equal-timestamp pendingDelist A must keep priority over non-pending C")
	}
	// Exercise ingestDrainedGated directly: equal-timestamp C must NOT displace
	// pendingDelist A, whereas strictly newer D MUST supersede A while preserving A.pendingDelist.
	w := New(newFakeChain(), newFakeBook(), nil)
	w.gatedTail[keyA] = &gatedFollow{entry: CovEntry{Key: keyA, Offer: offA, Gated: gtA}, pendingDelist: true, fromUndo: true}
	w.ingestDrainedGated([]CovEntry{{Key: keyC, Offer: offC, Gated: gtC, Active: 500}})
	if _, ok := w.gatedTail[keyC]; ok {
		t.Fatal("ingestDrainedGated: equal-timestamp duplicate C must be blocked by pendingDelist A")
	}
	if gf := w.gatedTail[keyA]; gf == nil || !gf.pendingDelist || gf.superseded {
		t.Fatalf("ingestDrainedGated: pendingDelist A = %+v, want pendingDelist=true superseded=false", gf)
	}
	gtD, offD, keyD, _, _ := makeGatedFixture(t, "G-to-D")
	offD.CreatedAtUnix = 2000
	w.ingestDrainedGated([]CovEntry{{Key: keyD, Offer: offD, Gated: gtD, Active: 500}})
	if _, ok := w.gatedTail[keyD]; !ok {
		t.Fatal("ingestDrainedGated: strictly newer same-maker D must be admitted")
	}
	if gf := w.gatedTail[keyA]; gf == nil || !gf.pendingDelist || !gf.superseded {
		t.Fatalf("ingestDrainedGated: superseded pendingDelist A = %+v, want pendingDelist=true superseded=true", gf)
	}
}

// When A already follows unlisted remainder fill1:1 and a newer same-maker
// swept successor B arrives referencing the original funding coin, B supersedes
// A, transfers remainder ownership to B in BOTH tail iteration orders, and
// receives subsequent fill2 on fill1:1.
func TestGatedUnlistedNewerSameMakerAliasTransfersRemainderInBothOrders(t *testing.T) {
	fill1 := strings.Repeat("cc", 32)
	fill2 := strings.Repeat("cd", 32)
	run := func(idA, idB string) {
		gtA, offA, keyA, o, tr := makeGatedFixture(t, idA)
		gtB, offB, keyB, _, _ := makeGatedFixture(t, idB)
		offA.CreatedAtUnix = 1000
		offB.CreatedAtUnix = 2000

		fc := newFakeChain()
		fc.hash = "b100"
		fc.height = 100
		fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
		fc.states[gtA.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
		}
		fc.states[fill1+":1"] = CovState{
			Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
		}
		fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

		rb := &raceBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}
		ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
		w := New(ch, rb, nil)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

		// Pass 1: A partially fills -> moves to fill1:1.
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		// Cutoff: A is swept at remainder fill1:1 AND newer B is swept at original X.
		rb.remove(keyA)
		rb.drained = []CovEntry{
			repointCovEntry(offA, keyA, fill1, 1, 300, true),
			{Key: keyB, Offer: offB, Gated: gtB, Active: 500},
		}
		ch.mtp = offer.GatedDelistAt(gtA)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }

		// Pass 2: B hits cross-key fill1, supersedes A, retires A's remainder tail, and takes fill1:1!
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if _, ok := w.gatedTail[keyA]; ok {
			t.Fatalf("%s/%s pass 2: superseded predecessor A still in gatedTail", idA, idB)
		}
		if gfB := w.gatedTail[keyB]; gfB == nil {
			t.Fatalf("%s/%s pass 2: newer successor B missing from gatedTail", idA, idB)
		} else if txid, vout := gfB.entry.outpoint(); txid != fill1 || vout != 1 {
			t.Fatalf("%s/%s pass 2: B tail outpoint = %s:%d, want %s:1", idA, idB, txid, vout, fill1)
		}

		// Pass 3: fill2 spends remainder fill1:1 -> attributed to B, not A!
		fc.states[fill1+":1"] = CovState{
			Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
		}
		fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 2 || rb.fills[1].Txid != fill2 || rb.fills[1].Order != keyB {
			t.Fatalf("%s/%s pass 3 fills = %+v, want [fill1 on A, fill2 on B]", idA, idB, rb.fills)
		}
	}
	run("G-tr-a-old", "G-tr-z-new")
	run("G-tr-z-old", "G-tr-a-new")

	// Also test: (a) mixed live-A on remainder + swept-B on original coin at cutoff
	// (Step 2 delists A and must clear A from liveOutpoints so B takes fill1:1), AND
	// (b) fill2 ALREADY confirmed on the same pass B arrives, in BOTH ID orders!
	runSamePassFill2 := func(idA, idB string, liveA bool) {
		gtA, offA, keyA, o, tr := makeGatedFixture(t, idA)
		gtB, offB, keyB, _, _ := makeGatedFixture(t, idB)
		offA.CreatedAtUnix = 1000
		offB.CreatedAtUnix = 2000

		fc := newFakeChain()
		fc.hash = "b100"
		fc.height = 100
		fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
		fc.states[gtA.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
		}
		fc.states[fill1+":1"] = CovState{
			Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
		}
		fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

		rb := &raceBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}
		ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
		w := New(ch, rb, nil)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}

		ch.mtp = offer.GatedDelistAt(gtA)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }
		// Confirm fill2 BEFORE reconciliation in BOTH liveA=true and liveA=false!
		fc.states[fill1+":1"] = CovState{
			Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
		}
		fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
		if liveA {
			// A is still live on fill1:1 at cutoff; B is swept on original X!
			rb.drained = []CovEntry{{Key: keyB, Offer: offB, Gated: gtB, Active: 500}}
		} else {
			// Both swept, AND fill2 is ALREADY confirmed on fill1:1 in the same pass B arrives!
			rb.remove(keyA)
			rb.drained = []CovEntry{
				repointCovEntry(offA, keyA, fill1, 1, 300, true),
				{Key: keyB, Offer: offB, Gated: gtB, Active: 500},
			}
		}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 2 || rb.fills[1].Txid != fill2 || rb.fills[1].Order != keyB {
			t.Fatalf("%s/%s liveA=%v fills = %+v, want [fill1 on A, fill2 on B]", idA, idB, liveA, rb.fills)
		}
	}
	runSamePassFill2("G-mixls-a-old", "G-mixls-z-new", true)
	runSamePassFill2("G-mixls-z-old", "G-mixls-a-new", true)
	runSamePassFill2("G-samep-a-old", "G-samep-z-new", false)
	runSamePassFill2("G-samep-z-old", "G-samep-a-new", false)

	// Transient Inspect AND TxStatus failures on swept successor B must defer
	// predecessor A's remainder attribution until B's RPC recovers!
	runTransientFailure := func(failTxStatus bool) {
		gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-trf-a-old")
		gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-trf-z-new")
		offA.CreatedAtUnix = 1000
		offB.CreatedAtUnix = 2000

		fc := newFakeChain()
		fc.hash = "b100"
		fc.height = 100
		fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
		fc.states[gtA.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
		}
		fc.states[fill1+":1"] = CovState{
			Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
		}
		fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

		rb := &raceBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}
		ch := &perTxStatusErrChain{mutableMTPChain: &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}}
		w := New(ch, rb, nil)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}

		// Cutoff: A swept at fill1:1, B swept at original X, fill2 ALREADY confirmed on fill1:1,
		// AND B hits a transient Inspect or TxStatus failure!
		rb.remove(keyA)
		rb.drained = []CovEntry{
			repointCovEntry(offA, keyA, fill1, 1, 300, true),
			{Key: keyB, Offer: offB, Gated: gtB, Active: 500},
		}
		ch.mtp = offer.GatedDelistAt(gtA)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }
		fc.states[fill1+":1"] = CovState{
			Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
		}
		fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
		if failTxStatus {
			ch.txStatusErr = map[string]error{fill1: errors.New("txstatus timeout")}
		} else {
			fc.errs = map[string]error{gtA.CovenantTxid + ":0": errors.New("inspect timeout")}
		}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		// A must NOT have stolen fill2 while B's RPC failed!
		if len(rb.fills) != 1 {
			t.Fatalf("failTxStatus=%v pass 2 fills = %+v, want only fill1 (A deferred)", failTxStatus, rb.fills)
		}

		// Clear transient RPC failure: B catches up, retires A, and attributes fill2 to B!
		ch.txStatusErr = nil
		fc.errs = nil
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 2 || rb.fills[1].Txid != fill2 || rb.fills[1].Order != keyB {
			t.Fatalf("failTxStatus=%v recovered fills = %+v, want [fill1 on A, fill2 on B]", failTxStatus, rb.fills)
		}
	}
	runTransientFailure(false)
	runTransientFailure(true)

	// Mixed live-B / live-A at cutoff (with fill2 already confirmed) in BOTH
	// snapshot orders, asserting stale A receives ZERO Inspect calls once B
	// supersedes A AND covering A-first ordering with a single failed delist on A
	// so Step 2b's liveOutpoints check does NOT retire B's authoritative remainder!
	for _, tc := range []struct {
		name            string
		bFirst          bool
		failFirstDelist bool
	}{
		{"B-first", true, false},
		{"A-first", false, false},
		{"A-first-single-delist-fail", false, true},
	} {
		gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-liveBA-A-"+tc.name)
		gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-liveBA-B-"+tc.name)
		offA.CreatedAtUnix = 1000
		offB.CreatedAtUnix = 2000

		fc := newFakeChain()
		fc.hash = "b100"
		fc.height = 100
		fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
		fc.states[gtA.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
		}
		fc.states[fill1+":1"] = CovState{
			Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
		}
		fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

		rb := &failFirstDelistRaceBook{
			raceBook: &raceBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})},
		}
		ch := &countingInspectChain{mutableMTPChain: &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}, counts: map[string]int{}}
		w := New(ch, rb, nil)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}

		// Cutoff: both A (at fill1:1) and B (at original X) are LIVE, and fill2 is already confirmed!
		ch.counts = map[string]int{}
		ch.mtp = offer.GatedDelistAt(gtA)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }
		fc.states[fill1+":1"] = CovState{
			Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
		}
		fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
		if tc.failFirstDelist {
			rb.failDelistLeft = 1
			rb.failDelistKey = keyA
		}
		if tc.bFirst {
			rb.covs = append([]CovEntry{{Key: keyB, Offer: offB, Gated: gtB, Active: 500}}, rb.covs...)
		} else {
			rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
		}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if tc.bFirst && ch.counts[fill1+":1"] != 0 {
			t.Fatalf("%s pass 2: superseded A was inspected %d times on %s:1, want 0", tc.name, ch.counts[fill1+":1"], fill1)
		}
		if tc.failFirstDelist {
			if _, ok := w.gatedTail[keyB]; !ok {
				t.Fatalf("%s pass 2: Step 2b mistakenly retired B's authoritative remainder due to superseded A in liveOutpoints", tc.name)
			}
		}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if _, ok := rb.entry(offA.OfferId); ok {
			t.Fatalf("%s pass 3: superseded A must be delisted", tc.name)
		}
		if len(rb.fills) != 2 || rb.fills[1].Txid != fill2 || rb.fills[1].Order != keyB {
			t.Fatalf("%s fills = %+v, want [fill1 on A, fill2 on B]", tc.name, rb.fills)
		}
	}

	// Mixed live-A / swept-B where RemoveGatedExpired(A) transiently fails:
	// A stays in liveOutpoints during Pass 2, B still takes remainder ownership
	// because otherOwnsOutpoint ignores superseded A, and A never steals fill2!
	{
		gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-delFail-A")
		gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-delFail-B")
		offA.CreatedAtUnix = 1000
		offB.CreatedAtUnix = 2000

		fc := newFakeChain()
		fc.hash = "b100"
		fc.height = 100
		fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
		fc.states[gtA.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
		}
		fc.states[fill1+":1"] = CovState{
			Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
		}
		fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

		rb := &raceBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}
		ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
		w := New(ch, rb, nil)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}

		// Cutoff: A is live on fill1:1 with delist failing, B is swept on original X, fill2 already confirmed!
		ch.mtp = offer.GatedDelistAt(gtA)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }
		rb.delistErr = errors.New("transient delist error on A")
		rb.drained = []CovEntry{{Key: keyB, Offer: offB, Gated: gtB, Active: 500}}
		fc.states[fill1+":1"] = CovState{
			Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
		}
		fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		// Recover delist error and run next pass -> B gets fill2 and A is cleanly delisted!
		rb.delistErr = nil
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if _, ok := rb.entry(offA.OfferId); ok {
			t.Fatal("delistFail recovery: superseded A must be delisted")
		}
		if len(rb.fills) != 2 || rb.fills[1].Txid != fill2 || rb.fills[1].Order != keyB {
			t.Fatalf("delistFail recovery fills = %+v, want [fill1 on A, fill2 on B]", rb.fills)
		}
	}

	// Three-key precedence case: A recorded fill1 and was cancelled/removed,
	// older same-maker C already follows remainder fill1:1, and newer same-maker
	// B arrives at original funding coin X. B's alias must supersede C (not yield
	// to C) and receive subsequent fill2 on fill1:1!
	{
		gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-3key-A")
		gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-3key-B-new")
		_, offC, keyC, _, _ := makeGatedFixture(t, "G-3key-C-old")
		offA.CreatedAtUnix = 1500
		offC.CreatedAtUnix = 1000
		offB.CreatedAtUnix = 2000

		fc := newFakeChain()
		fc.hash = "b100"
		fc.height = 100
		fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
		fc.states[gtA.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
		}
		fc.states[fill1+":1"] = CovState{
			Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
		}
		fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

		rb := &raceBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}
		ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
		w := New(ch, rb, nil)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

		// Pass 1: A records fill1 -> moves to fill1:1; then A is cancelled/removed.
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		rb.remove(keyA)

		// Pass 2: Cutoff arrives; older same-maker C already follows fill1:1 while
		// newer same-maker B is swept at original coin X.
		ch.mtp = offer.GatedDelistAt(gtA)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }
		w.gatedTail[keyC] = &gatedFollow{entry: repointCovEntry(offC, keyC, fill1, 1, 300, true)}
		rb.drained = []CovEntry{{Key: keyB, Offer: offB, Gated: gtB, Active: 500}}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if _, ok := w.gatedTail[keyC]; ok {
			t.Fatal("3-key case pass 2: older same-maker C must be retired by newer B")
		}
		if gfB := w.gatedTail[keyB]; gfB == nil {
			t.Fatal("3-key case pass 2: newer same-maker B must take remainder ownership")
		}

		// Pass 3: fill2 spends fill1:1 -> attributed to newer B, not older C!
		fc.states[fill1+":1"] = CovState{
			Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
		}
		fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 2 || rb.fills[1].Txid != fill2 || rb.fills[1].Order != keyB {
			t.Fatalf("3-key case pass 3 fills = %+v, want [fill1 on A, fill2 on newer B]", rb.fills)
		}
	}

	// Three-key LIVE C case: older C is a live listing on fill1:1 with NO prior
	// tracked steps, delist transiently fails on C, fill2 is ALREADY confirmed,
	// and newer B is swept on original X -> C defers via hasPendingSupersedingAncestor,
	// B claims fill1:1 (superseding live C in liveOutpoints), and B receives fill2!
	{
		gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-3klive-A")
		gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-3klive-B-new")
		_, offC, keyC, _, _ := makeGatedFixture(t, "G-3klive-C-old")
		offA.CreatedAtUnix = 1500
		offC.CreatedAtUnix = 1000
		offB.CreatedAtUnix = 2000

		fc := newFakeChain()
		fc.hash = "b100"
		fc.height = 100
		fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
		fc.states[gtA.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
		}
		fc.states[fill1+":1"] = CovState{
			Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
		}
		fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

		rb := &raceBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}
		ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
		w := New(ch, rb, nil)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		rb.remove(keyA)

		// Cutoff: live older C sits on fill1:1 (delist failing!), fill2 is ALREADY confirmed,
		// and newer B is swept on original X!
		ch.mtp = offer.GatedDelistAt(gtA)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }
		rb.covs = append(rb.covs, repointCovEntry(offC, keyC, fill1, 1, 300, true))
		rb.delistErr = errors.New("delist failing on live C")
		rb.drained = []CovEntry{{Key: keyB, Offer: offB, Gated: gtB, Active: 500}}
		fc.states[fill1+":1"] = CovState{
			Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
		}
		fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if _, ok := w.gatedTail[keyB]; !ok {
			t.Fatal("3-key live C pass 2: newer B must claim fill1:1 despite failed delist on older live C")
		}
		rb.delistErr = nil
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 2 || rb.fills[1].Txid != fill2 || rb.fills[1].Order != keyB {
			t.Fatalf("3-key live C pass 3 fills = %+v, want [fill1 on A, fill2 on newer B]", rb.fills)
		}
	}

	// Two-hop downstream preservation: A recorded fill1 -> fill2 and follows fill2:1;
	// B aliases fill1 at X while B subsequently hits an inspection error on fill1:1 ->
	// A's downstream tail on fill2:1 must remain preserved (not retired by fill1 supersession)
	// until B catches up!
	{
		gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-2hop-A")
		gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-2hop-B")
		offA.CreatedAtUnix = 1000
		offB.CreatedAtUnix = 2000
		fill3 := strings.Repeat("cf", 32)

		fc := newFakeChain()
		fc.hash = "b100"
		fc.height = 100
		fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
		fc.states[gtA.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill1, 500, 100),
		}
		fc.states[fill1+":1"] = CovState{
			Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill2, 400, 100),
		}
		fc.states[fill2+":1"] = CovState{
			Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
		}
		fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
		fc.txs[fill2] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

		rb := &raceBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}
		ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
		w := New(ch, rb, nil)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }

		// Pass 1 & 2: A follows fill1 -> fill2 -> sits on fill2:1.
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		// Cutoff: A is swept on fill2:1, B is swept on original X, and fill1:1 inspect fails!
		rb.remove(keyA)
		ch.mtp = offer.GatedDelistAt(gtA)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }
		rb.drained = []CovEntry{
			repointCovEntry(offA, keyA, fill2, 1, 300, true),
			{Key: keyB, Offer: offB, Gated: gtB, Active: 500},
		}
		fc.errs = map[string]error{fill1 + ":1": errors.New("persistent inspect err on fill1:1")}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		// Pass 3: B aliases fill1 and moves to fill1:1; Pass 4: B ACTUALLY attempts
		// to inspect fill1:1 and hits the persistent inspect error while A's downstream
		// tail on fill2:1 MUST survive!
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if gfA := w.gatedTail[keyA]; gfA == nil {
			t.Fatal("2-hop pass 4: A's downstream tail on fill2:1 was prematurely retired when B failed inspect on fill1:1")
		} else if txid, vout := gfA.entry.outpoint(); txid != fill2 || vout != 1 {
			t.Fatalf("2-hop pass 4: A tail = %s:%d, want %s:1", txid, vout, fill2)
		}

		// Once fill1:1 inspection recovers, B aliases fill2, retires A's fill2:1 tail, and receives fill3!
		fc.errs = nil
		fc.states[fill2+":1"] = CovState{
			Unspent: false, SpenderTxid: fill3, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill3, 300, 300),
		}
		fc.txs[fill3] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 3 || rb.fills[2].Txid != fill3 || rb.fills[2].Order != keyB {
			t.Fatalf("2-hop recovery fills = %+v, want [fill1 on A, fill2 on A, fill3 on B]", rb.fills)
		}
	}

	// Live-B processed BEFORE live older C (with no tracked steps on C) at cutoff:
	// B aliases fill1 and moves to fill1:1 in gatedTail; Step 2's current-outpoint
	// precedence check (otherTailSupersedesOutpoint) retires C without inspecting fill1:1!
	{
		gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-liveBC-A")
		gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-liveBC-B-new")
		_, offC, keyC, _, _ := makeGatedFixture(t, "G-liveBC-C-old")
		offA.CreatedAtUnix = 1500
		offC.CreatedAtUnix = 1000
		offB.CreatedAtUnix = 2000

		fc := newFakeChain()
		fc.hash = "b100"
		fc.height = 100
		fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
		fc.states[gtA.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
		}
		fc.states[fill1+":1"] = CovState{
			Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
		}
		fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

		rb := &raceBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}
		ch := &countingInspectChain{mutableMTPChain: &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}, counts: map[string]int{}}
		w := New(ch, rb, nil)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		rb.remove(keyA)

		ch.counts = map[string]int{}
		ch.mtp = offer.GatedDelistAt(gtA)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }
		// Live B appears BEFORE live older C (which has 0 prior tracked steps), with fill2 already confirmed!
		rb.covs = []CovEntry{
			{Key: keyB, Offer: offB, Gated: gtB, Active: 500},
			repointCovEntry(offC, keyC, fill1, 1, 300, true),
		}
		fc.states[fill1+":1"] = CovState{
			Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
		}
		fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if ch.counts[fill1+":1"] != 0 {
			t.Fatalf("live-B-before-live-C pass 2: older C inspected %s:1 %d times, want 0", fill1, ch.counts[fill1+":1"])
		}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 2 || rb.fills[1].Txid != fill2 || rb.fills[1].Order != keyB {
			t.Fatalf("live-B-before-live-C fills = %+v, want [fill1 on A, fill2 on B]", rb.fills)
		}
	}

	// Live older C (with 0 tracked steps) processed BEFORE live newer B at cutoff
	// with a single failed delist on C: C stays in liveOutpoints while B aliases
	// fill1 and moves its tail to fill1:1. Step 2b must check live-owner precedence
	// before retiring B so B keeps fill1:1 and receives fill2!
	{
		gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-liveCB-A")
		gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-liveCB-B-new")
		_, offC, keyC, _, _ := makeGatedFixture(t, "G-liveCB-C-old")
		offA.CreatedAtUnix = 1500
		offC.CreatedAtUnix = 1000
		offB.CreatedAtUnix = 2000

		fc := newFakeChain()
		fc.hash = "b100"
		fc.height = 100
		fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
		fc.states[gtA.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
		}
		fc.states[fill1+":1"] = CovState{
			Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
		}
		fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

		rb := &failFirstDelistRaceBook{
			raceBook: &raceBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})},
		}
		ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
		w := New(ch, rb, nil)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		rb.remove(keyA)

		ch.mtp = offer.GatedDelistAt(gtA)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }
		// C appears FIRST (0 tracked steps) and its single delist fails; B appears SECOND and delists into fill1:1!
		rb.covs = []CovEntry{
			repointCovEntry(offC, keyC, fill1, 1, 300, true),
			{Key: keyB, Offer: offB, Gated: gtB, Active: 500},
		}
		rb.failDelistLeft = 1
		rb.failDelistKey = keyC
		fc.states[fill1+":1"] = CovState{
			Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
		}
		fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if _, ok := w.gatedTail[keyB]; !ok {
			t.Fatal("live-C-first-delist-fail pass 2: Step 2b mistakenly retired B's authoritative remainder")
		}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if _, ok := rb.entry(offC.OfferId); ok {
			t.Fatal("live-C-first-delist-fail pass 3: older C must be delisted")
		}
		if len(rb.fills) != 2 || rb.fills[1].Txid != fill2 || rb.fills[1].Order != keyB {
			t.Fatalf("live-C-first-delist-fail fills = %+v, want [fill1 on A, fill2 on B]", rb.fills)
		}
	}

	// Transitive 2-hop ancestry: A recorded X -> fill1:1 -> fill2:1, older live C
	// sits at fill2:1 with NO tracked steps, newer swept B sits at X, and fill3 is
	// ALREADY confirmed on fill2:1 -> C defers transitively until B catches up!
	{
		gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-trans-A")
		gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-trans-B-new")
		_, offC, keyC, _, _ := makeGatedFixture(t, "G-trans-C-old")
		offA.CreatedAtUnix = 1500
		offC.CreatedAtUnix = 1000
		offB.CreatedAtUnix = 2000
		fill3 := strings.Repeat("d0", 32)

		fc := newFakeChain()
		fc.hash = "b100"
		fc.height = 100
		fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
		fc.states[gtA.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill1, 500, 100),
		}
		fc.states[fill1+":1"] = CovState{
			Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill2, 400, 100),
		}
		fc.states[fill2+":1"] = CovState{
			Unspent: true, Value: 300, SPKHex: hexOf(tr.ScriptPubKey), AssetDisplay: strings.Repeat("0a", 32),
		}
		fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
		fc.txs[fill2] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

		rb := &raceBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}
		ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
		w := New(ch, rb, nil)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		rb.remove(keyA)

		// Cutoff: older live C starts at fill2:1 (0 tracked steps), newer swept B starts at X,
		// and fill3 is ALREADY confirmed on fill2:1!
		ch.mtp = offer.GatedDelistAt(gtA)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA), 0) }
		rb.covs = []CovEntry{repointCovEntry(offC, keyC, fill2, 1, 300, true)}
		rb.drained = []CovEntry{{Key: keyB, Offer: offB, Gated: gtB, Active: 500}}
		fc.states[fill2+":1"] = CovState{
			Unspent: false, SpenderTxid: fill3, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill3, 300, 300),
		}
		fc.txs[fill3] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
		// Pass 3: C defers transitively, B aliases fill1 -> fill1:1.
		// Pass 4: C still defers transitively, B aliases fill2 -> fill2:1 (retiring C).
		// Pass 5: B records fill3 on fill2:1!
		for i := 0; i < 3; i++ {
			if _, err := w.ReconcileOnce(); err != nil {
				t.Fatal(err)
			}
		}
		if len(rb.fills) != 3 || rb.fills[2].Txid != fill3 || rb.fills[2].Order != keyB {
			t.Fatalf("transitive 2-hop fills = %+v, want [fill1 on A, fill2 on A, fill3 on B]", rb.fills)
		}
	}

	// Canonical partial-fill remainder arbitration: newer B (on X) and older C
	// (on fill1:1) are both swept with NO prior tracked ancestry and BOTH fill1
	// and fill2 already confirmed. B records fill1 canonically, retires older C
	// on fill1:1 before C can inspect in the same pass, and receives fill2!
	{
		gtB, offB, keyB, o, tr := makeGatedFixture(t, "G-canon-B-new")
		_, offC, keyC, _, _ := makeGatedFixture(t, "G-canon-C-old")
		offC.CreatedAtUnix = 1000
		offB.CreatedAtUnix = 2000

		fc := newFakeChain()
		fc.hash = "b101"
		fc.height = 101
		fc.anchor = AnchorTip{Anchored: true, Height: 101, Status: "ok"}
		fc.states[gtB.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
		}
		fc.states[fill1+":1"] = CovState{
			Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
		}
		fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
		fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}

		rb := &raceBook{
			fakeBook: newFakeBook(),
			drained: []CovEntry{
				repointCovEntry(offC, keyC, fill1, 1, 300, true),
				{Key: keyB, Offer: offB, Gated: gtB, Active: 500},
			},
		}
		ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtB), blocks: map[string]TxStatus{}}
		w := New(ch, rb, nil)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtB), 0) }

		// Pass 1: B runs first (not ReRested), records fill1 canonically, retires C on fill1:1!
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if _, ok := w.gatedTail[keyC]; ok {
			t.Fatal("canonical partial fill pass 1: older C on fill1:1 must be retired when newer B advances onto fill1:1")
		}
		// Pass 2: B inspects fill1:1 and records fill2!
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 2 || rb.fills[0].Order != keyB || rb.fills[0].Txid != fill1 || rb.fills[1].Order != keyB || rb.fills[1].Txid != fill2 {
			t.Fatalf("canonical partial fill fills = %+v, want [fill1 on B, fill2 on B]", rb.fills)
		}
	}
}

type perTxStatusErrChain struct {
	*mutableMTPChain
	txStatusErr map[string]error
}

func (c *perTxStatusErrChain) TxStatus(txid string) (TxStatus, error) {
	if err := c.txStatusErr[txid]; err != nil {
		return TxStatus{}, err
	}
	return c.mutableMTPChain.TxStatus(txid)
}

type countingInspectChain struct {
	*mutableMTPChain
	counts map[string]int
}

func (c *countingInspectChain) Inspect(txid string, vout uint32, spk, asset string) (CovState, error) {
	c.counts[fmt.Sprintf("%s:%d", txid, vout)]++
	return c.mutableMTPChain.Inspect(txid, vout, spk, asset)
}

// Verify past-cutoff Inspect error on a superseded listing does not re-create an
// ordinary tail, AND verify the same-key superseded idempotency branch directly.
func TestGatedSupersededCutoffErrorPathAndSameKeyIdempotency(t *testing.T) {
	gtA, offA, keyA, o, tr := makeGatedFixture(t, "G-sup-idem-A")
	gtB, offB, keyB, _, _ := makeGatedFixture(t, "G-sup-idem-B")
	offB.MakerPubkey, keyB.MakerPubkey = "rival-maker", "rival-maker"
	fill1 := strings.Repeat("ce", 32)

	fc := newFakeChain()
	fc.hash = "b100"
	fc.height = 100
	fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
	fc.states[gtA.CovenantTxid+":0"] = CovState{
		Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
		Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
	}
	fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

	rb := &raceBook{fakeBook: newFakeBook(CovEntry{Key: keyA, Offer: offA, Gated: gtA, Active: 500})}
	ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtA) - 300, blocks: map[string]TxStatus{}}
	w := New(ch, rb, nil)
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)-300, 0) }
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	rb.remove(keyA)

	// Insert rival B while delist fails -> B records superseded alias and stays in book with pendingDelist.
	rb.covs = append(rb.covs, CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500})
	rb.delistErr = errors.New("delist failing")
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	// Directly exercise same-key superseded idempotency on B while still listed -> must return hasRem=false!
	rem, hasRem, err := w.recordSpend(CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 0}, fc.states[gtA.CovenantTxid+":0"], fc.anchor, true, false, nil, nil)
	if err != nil || hasRem || rem.Offer != nil {
		t.Fatalf("same-key superseded idempotency = (%+v, %v, %v), want empty/false/nil", rem, hasRem, err)
	}

	// Now simulate past-cutoff Inspect error on a superseded listing whose delist succeeds ->
	// must NOT insert an ordinary tail!
	delete(w.gatedTail, keyB)
	rb.delistErr = nil
	fc.errs = map[string]error{gtA.CovenantTxid + ":0": errors.New("rpc timeout")}
	ch.mtp = offer.GatedDelistAt(gtA) + 10
	w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtA)+10, 0) }
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.gatedTail[keyB]; ok {
		t.Fatalf("past-cutoff Inspect error re-created tail for superseded B: %+v", w.gatedTail[keyB])
	}
}

// Verify canonical remainder arbitration across inspection orderings:
//  1. Live older C on fill1:1 + swept newer B on X with no tracked ancestry:
//     B inspects X before C inspects fill1:1, retires/delists C, and receives fill2.
//  2. Both swept (B on X, C on fill1:1) with transient TxStatus(fill1) failure:
//     C defers during B's transient RPC error so B takes fill1 and fill2 on recovery.
func TestGatedCanonicalRemainderLiveSweptAndTransientRPCOrder(t *testing.T) {
	fill1 := strings.Repeat("e1", 32)
	fill2 := strings.Repeat("e2", 32)

	// Subcase 1: live older C on fill1:1, swept newer B on X, no tracked ancestry.
	{
		gtB, offB, keyB, o, tr := makeGatedFixture(t, "G-ord-B-new")
		_, offC, keyC, _, _ := makeGatedFixture(t, "G-ord-C-old")
		offC.CreatedAtUnix = 1000
		offB.CreatedAtUnix = 2000

		fc := newFakeChain()
		fc.hash = "b101"
		fc.height = 101
		fc.anchor = AnchorTip{Anchored: true, Height: 101, Status: "ok"}
		fc.states[gtB.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
		}
		fc.states[fill1+":1"] = CovState{
			Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
		}
		fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
		fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}

		cEntry := repointCovEntry(offC, keyC, fill1, 1, 300, true)
		rb := &raceBook{
			fakeBook: newFakeBook(cEntry),
			drained:  []CovEntry{{Key: keyB, Offer: offB, Gated: gtB, Active: 500}},
		}
		ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtB) - 300, blocks: map[string]TxStatus{}}
		w := New(ch, rb, nil)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtB)-300, 0) }

		// Pass 1: swept newer B runs before live older C, records fill1, and C is delisted without recording fill2.
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 1 || rb.fills[0].Order != keyB || rb.fills[0].Txid != fill1 {
			t.Fatalf("live-C/swept-B pass 1 fills = %+v, want [fill1 on B]", rb.fills)
		}
		if _, ok := rb.entry(offC.OfferId); ok {
			t.Fatal("live-C/swept-B pass 1: older live C must be delisted once newer swept B claims fill1:1")
		}
		// Pass 2: B inspects fill1:1 and canonically records fill2!
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 2 || rb.fills[0].Order != keyB || rb.fills[0].Txid != fill1 || rb.fills[1].Order != keyB || rb.fills[1].Txid != fill2 {
			t.Fatalf("live-C/swept-B pass 2 fills = %+v, want [fill1 on B, fill2 on B]", rb.fills)
		}
	}

	// Subcase 2: both swept, transient TxStatus(fill1) RPC failure on B in pass 1.
	{
		gtB, offB, keyB, o, tr := makeGatedFixture(t, "G-ord-rpc-B")
		_, offC, keyC, _, _ := makeGatedFixture(t, "G-ord-rpc-C")
		offC.CreatedAtUnix = 1000
		offB.CreatedAtUnix = 2000

		fc := newFakeChain()
		fc.hash = "b101"
		fc.height = 101
		fc.anchor = AnchorTip{Anchored: true, Height: 101, Status: "ok"}
		fc.states[gtB.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
		}
		fc.states[fill1+":1"] = CovState{
			Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
		}
		fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
		fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}

		rb := &raceBook{
			fakeBook: newFakeBook(),
			drained: []CovEntry{
				repointCovEntry(offC, keyC, fill1, 1, 300, true),
				{Key: keyB, Offer: offB, Gated: gtB, Active: 500},
			},
		}
		ch := &perTxStatusErrChain{
			mutableMTPChain: &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtB), blocks: map[string]TxStatus{}},
			txStatusErr:     map[string]error{fill1: errors.New("transient rpc error")},
		}
		w := New(ch, rb, nil)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtB), 0) }

		// Pass 1: B fails TxStatus(fill1); C MUST defer rather than canonically recording fill2!
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 0 {
			t.Fatalf("transient-rpc pass 1 fills = %+v, want 0 (C must defer while B failed)", rb.fills)
		}
		// Pass 2: TxStatus(fill1) recovers -> B records fill1 and retires C.
		delete(ch.txStatusErr, fill1)
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 1 || rb.fills[0].Order != keyB || rb.fills[0].Txid != fill1 {
			t.Fatalf("transient-rpc pass 2 fills = %+v, want [fill1 on B]", rb.fills)
		}
		// Pass 3: B inspects fill1:1 and canonically records fill2!
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 2 || rb.fills[0].Order != keyB || rb.fills[0].Txid != fill1 || rb.fills[1].Order != keyB || rb.fills[1].Txid != fill2 {
			t.Fatalf("transient-rpc pass 3 fills = %+v, want [fill1 on B, fill2 on B]", rb.fills)
		}
	}

	// Subcase 3: untracked multi-hop remainders
	// X -> fill1:1 -> fill2:1 -> fill3, tested for BOTH strictly newer B AND
	// equal-timestamp B & C (where B gains steps on pass 1 while C has 0 steps).
	for _, eqTS := range []bool{false, true} {
		fill3 := strings.Repeat("e3", 32)
		suffix := "newer"
		if eqTS {
			suffix = "eqts"
		}
		gtB, offB, keyB, o, tr := makeGatedFixture(t, "G-ord-mh-B-"+suffix)
		_, offC, keyC, _, _ := makeGatedFixture(t, "G-ord-mh-C-"+suffix)
		offC.CreatedAtUnix = 1000
		if eqTS {
			offB.CreatedAtUnix = 1000
		} else {
			offB.CreatedAtUnix = 2000
		}

		fc := newFakeChain()
		fc.hash = "b102"
		fc.height = 102
		fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
		fc.states[gtB.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill1, 500, 100),
		}
		fc.states[fill1+":1"] = CovState{
			Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill2, 400, 150),
		}
		fc.states[fill2+":1"] = CovState{
			Unspent: false, SpenderTxid: fill3, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill3, 250, 250),
		}
		fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
		fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}
		fc.txs[fill3] = TxStatus{InChain: true, Block: "b102", Height: 102, CertPresent: true, Certified: true, BlockAnchor: 100}

		cEntry := repointCovEntry(offC, keyC, fill2, 1, 250, true)
		rb := &raceBook{
			fakeBook: newFakeBook(cEntry),
			drained:  []CovEntry{{Key: keyB, Offer: offB, Gated: gtB, Active: 500}},
		}
		ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtB) - 300, blocks: map[string]TxStatus{}}
		w := New(ch, rb, nil)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtB)-300, 0) }

		// Pass 1: B records fill1 (X -> fill1:1); C defers rather than recording fill3!
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 1 || rb.fills[0].Order != keyB || rb.fills[0].Txid != fill1 {
			t.Fatalf("multi-hop(%s) pass 1 fills = %+v, want [fill1 on B]", suffix, rb.fills)
		}
		// Pass 2: B STILL runs before C (origReRested=false vs true), records fill2 (fill1:1 -> fill2:1) and delists C!
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 2 || rb.fills[1].Order != keyB || rb.fills[1].Txid != fill2 {
			t.Fatalf("multi-hop(%s) pass 2 fills = %+v, want [fill1, fill2 on B]", suffix, rb.fills)
		}
		if _, ok := rb.entry(offC.OfferId); ok {
			t.Fatalf("multi-hop(%s) pass 2: older live C on fill2:1 must be delisted once B claims fill2:1", suffix)
		}
		// Pass 3: B inspects fill2:1 and canonically records fill3!
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 3 || rb.fills[2].Order != keyB || rb.fills[2].Txid != fill3 {
			t.Fatalf("multi-hop(%s) pass 3 fills = %+v, want [fill1, fill2, fill3 on B]", suffix, rb.fills)
		}
	}

	// Subcase 4: newer B stuck in pendingRestore after failed Reopen
	// (no tracked ancestry) while older live C sits on replacement fill1:1 with fill2
	// already confirmed: C must defer until B restores and catches up!
	{
		gtB, offB, keyB, o, tr := makeGatedFixture(t, "G-ord-pr-B")
		_, offC, keyC, _, _ := makeGatedFixture(t, "G-ord-pr-C")
		offC.CreatedAtUnix = 1000
		offB.CreatedAtUnix = 2000

		fc := newFakeChain()
		fc.hash = "b101"
		fc.height = 101
		fc.anchor = AnchorTip{Anchored: true, Height: 101, Status: "ok"}
		fc.states[gtB.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: fill1, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill1, 500, 200),
		}
		fc.states[fill1+":1"] = CovState{
			Unspent: false, SpenderTxid: fill2, SpenderConfirmed: true,
			Spender: makeGatedFillSpender(o, tr, fill2, 300, 300),
		}
		fc.txs[fill1] = TxStatus{InChain: true, Block: "b100", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}
		fc.txs[fill2] = TxStatus{InChain: true, Block: "b101", Height: 101, CertPresent: true, Certified: true, BlockAnchor: 100}

		cEntry := repointCovEntry(offC, keyC, fill1, 1, 300, true)
		rb := &reopenRepointRemoveHoldBook{
			reopenHoldErrBook: &reopenHoldErrBook{
				gatedBook: &gatedBook{fakeBook: newFakeBook(cEntry)},
				reopenErr: errors.New("reopen failing"),
			},
		}
		ch := &mutableMTPChain{fakeChain: fc, mtp: offer.GatedDelistAt(gtB) - 300, blocks: map[string]TxStatus{}}
		w := New(ch, rb, nil)
		w.now = func() time.Time { return time.Unix(offer.GatedDelistAt(gtB)-300, 0) }
		w.gatedTail[keyB] = &gatedFollow{
			entry:          CovEntry{Key: keyB, Offer: offB, Gated: gtB, Active: 500},
			pendingRestore: true,
			needsReopen:    true,
			fromUndo:       true,
		}

		// Pass 1: B's Reopen fails -> stays pendingRestore; C MUST defer rather than recording fill2!
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 0 {
			t.Fatalf("pendingRestore-fail pass 1 fills = %+v, want 0 (C must defer while B pendingRestore)", rb.fills)
		}
		// Pass 2: Reopen recovers -> B restores, records fill1, and delists C!
		rb.reopenErr = nil
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 1 || rb.fills[0].Order != keyB || rb.fills[0].Txid != fill1 {
			t.Fatalf("pendingRestore-fail pass 2 fills = %+v, want [fill1 on B]", rb.fills)
		}
		// Pass 3: B inspects fill1:1 and canonically records fill2!
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if len(rb.fills) != 2 || rb.fills[1].Order != keyB || rb.fills[1].Txid != fill2 {
			t.Fatalf("pendingRestore-fail pass 3 fills = %+v, want [fill1, fill2 on B]", rb.fills)
		}
	}
}
