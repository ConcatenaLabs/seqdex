package watcher

import (
	"bytes"
	"strings"
	"testing"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offerstore"
	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
)

func gatedTerms() *seqobv1.GatedOrderTerms {
	return &seqobv1.GatedOrderTerms{
		CovenantTxid: strings.Repeat("ab", 32), AssetA: strings.Repeat("0a", 32), AssetB: strings.Repeat("0b", 32),
		RateNum: 1000, RateDen: 1, MinLot: 10, MakerProg: bytes.Repeat([]byte{0xc3}, 32), MakerProgVer: 1,
		Expiry: 1_800_000_000, PolicyX: bytes.Repeat([]byte{0x02}, 32), MakerEnclaveProg: bytes.Repeat([]byte{0xe5}, 32),
		PolicyServer: "https://policy.example", MakerAid: strings.Repeat("aa", 20),
	}
}

// A spend through the policy gate is a fill: the credit at 2k, the rest at
// 2k+1 when it is the order's own script. The keyless refund is no fill.
func TestReadGatedFill(t *testing.T) {
	o, err := offer.GatedOrderOf(gatedTerms())
	if err != nil {
		t.Fatal(err)
	}
	tr, err := o.Tree()
	if err != nil {
		t.Fatal(err)
	}
	outs := []covenant.Output{
		covenant.Explicit(o.AssetB, 100_000, append([]byte{0x51, 0x20}, o.MakerProg...)),
		covenant.Explicit(o.AssetA, 400, tr.ScriptPubKey),
		covenant.Explicit(o.AssetA, 100, []byte{0x51, 0x20, 9}),
	}
	fill := [][]byte{make([]byte, 64), tr.FillLeaf, tr.FillControl}
	r, err := ReadGatedFill(o, &SpenderTx{Txid: "t", Witness: fill, Outputs: outs}, 500)
	if err != nil || !r.Partial || r.Filled != 100 || r.Remainder != 400 || r.Refund {
		t.Fatalf("a partial fill: %v %+v", err, r)
	}
	// The rest at another script is no rest: the whole order was filled.
	outs[1] = covenant.Explicit(o.AssetA, 400, []byte{0x51, 0x20, 8})
	if r, _ := ReadGatedFill(o, &SpenderTx{Txid: "t", Witness: fill, Outputs: outs}, 500); r.Partial || r.Filled != 500 {
		t.Fatalf("a rest elsewhere: %+v", r)
	}
	if r, _ := ReadGatedFill(o, &SpenderTx{Txid: "t", Witness: [][]byte{tr.RefundLeaf, tr.FillControl}, Outputs: outs}, 500); !r.Refund {
		t.Fatalf("the refund read as a fill: %+v", r)
	}
	// The watcher derives the script it expects at the outpoint from the terms.
	exp, err := CovEntry{Gated: gatedTerms()}.expect()
	if err != nil || exp.MinLot != 10 || !strings.EqualFold(exp.OrderSPKHex, hexOf(tr.ScriptPubKey)) {
		t.Fatalf("expect: %v %+v", err, exp)
	}

	// Historical legacy fills (pre-issuance-guard leaf) are still classified
	// accurately rather than dropped as refunds or miscounted as whole fills.
	legacyTr, err := o.LegacyTree()
	if err != nil {
		t.Fatal(err)
	}
	legacyOuts := []covenant.Output{
		covenant.Explicit(o.AssetB, 200_000, append([]byte{0x51, 0x20}, o.MakerProg...)),
		covenant.Explicit(o.AssetA, 400, legacyTr.ScriptPubKey),
	}
	legacyFill := [][]byte{make([]byte, 64), legacyTr.FillLeaf, legacyTr.FillControl}
	lr, err := ReadGatedFill(o, &SpenderTx{Txid: "t-leg", Witness: legacyFill, Outputs: legacyOuts}, 600)
	if err != nil || lr.Refund || !lr.Legacy || !lr.Partial || lr.Filled != 200 || lr.Remainder != 400 {
		t.Fatalf("legacy gated partial fill: %v %+v", err, lr)
	}

	plain := covenant.DefaultOrder(o.AssetA, o.AssetB, o.RateNum, o.RateDen, o.MinLot, o.MakerProg, int64(o.Expiry), o.PolicyX)
	legacyPlain, err := plain.DeriveLegacy()
	if err != nil {
		t.Fatal(err)
	}
	plainOuts := []covenant.Output{
		covenant.Explicit(o.AssetB, 200_000, append([]byte{0x51, 0x20}, o.MakerProg...)),
		covenant.Explicit(o.AssetA, 400, legacyPlain.ScriptPubKey),
	}
	pr, err := ReadFill(plain, &SpenderTx{Txid: "t-plain-leg", Witness: legacyPlain.FillWitness(covenant.NUMS), Outputs: plainOuts}, 600)
	if err != nil || pr.Refund || !pr.Legacy || !pr.Partial || pr.Filled != 200 || pr.Remainder != 400 {
		t.Fatalf("legacy plain partial fill: %v %+v", err, pr)
	}
}

// A clawback spend when IssuerX == PolicyX shares the <PolicyX> OP_CHECKSIGVERIFY
// prefix with the gated fill leaf, so exact leaf matching is required to classify
// it as a non-fill (Refund) rather than a fill.
func TestReadGatedFillSameKeyClawNotFill(t *testing.T) {
	gt := gatedTerms()
	gt.IssuerX = append([]byte(nil), gt.PolicyX...) // IssuerX == PolicyX
	o, err := offer.GatedOrderOf(gt)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := o.Tree()
	if err != nil {
		t.Fatal(err)
	}
	if !covenant.GatedFillPath([][]byte{make([]byte, 64), make([]byte, 64), tr.ClawLeaf, tr.FillControl}, o.PolicyX) {
		t.Fatal("precondition: same-key ClawLeaf shares GatedFillPrefix")
	}
	outs := []covenant.Output{
		covenant.Explicit(o.AssetB, 100_000, append([]byte{0x51, 0x20}, o.MakerProg...)),
		covenant.Explicit(o.AssetA, 400, tr.ScriptPubKey),
	}
	clawWitness := [][]byte{make([]byte, 64), make([]byte, 64), tr.ClawLeaf, tr.FillControl}
	r, err := ReadGatedFill(o, &SpenderTx{Txid: "t-claw", Witness: clawWitness, Outputs: outs}, 500)
	if err != nil {
		t.Fatalf("ReadGatedFill on same-key clawback: %v", err)
	}
	if !r.Refund || r.Filled != 0 || r.Partial {
		t.Fatalf("same-key clawback misclassified as fill: %+v", r)
	}
}

// A pre-upgrade legacy partial fill (both gated and plain covenant) must record
// the historical fill event without repointing the deprecated unguarded remainder
// onto the live book, and retire cleanly via RemoveFilled once final (never
// trapping in HoldGhost).
func TestWatcherLegacyPartialFillRetiresWithoutRepointOrHoldGhost(t *testing.T) {
	checkNoRepointOrHoldGhost := func(t *testing.T, ops []string) {
		t.Helper()
		for _, op := range ops {
			if op == "repoint" || op == "holdghost" {
				t.Fatalf("unexpected %q in watcher ops %v", op, ops)
			}
		}
	}

	t.Run("legacy-gated-partial-fill", func(t *testing.T) {
		gt := gatedTerms()
		o, err := offer.GatedOrderOf(gt)
		if err != nil {
			t.Fatal(err)
		}
		legacyTr, err := o.LegacyTree()
		if err != nil {
			t.Fatal(err)
		}
		off := &seqobv1.Offer{
			OfferId: "G-leg", MakerPubkey: "m", MinAnchorDepth: 1,
			Pair:       &seqobv1.AssetPair{BaseAsset: "A", QuoteAsset: "B"},
			Settlement: &seqobv1.Offer_GatedOrder{GatedOrder: gt},
		}
		key := offerstore.Key{MakerPubkey: "m", OfferID: "G-leg"}
		spendTx := strings.Repeat("cc", 32)
		outs := []covenant.Output{
			covenant.Explicit(o.AssetB, 200_000, append([]byte{0x51, 0x20}, o.MakerProg...)),
			covenant.Explicit(o.AssetA, 400, legacyTr.ScriptPubKey),
		}
		fc := newFakeChain()
		fc.height = 100
		fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
		fc.states[gt.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: spendTx, SpenderConfirmed: true,
			Spender: &SpenderTx{
				Txid: spendTx, Input: 0, PrevValue: 600,
				Witness: [][]byte{make([]byte, 64), legacyTr.FillLeaf, legacyTr.FillControl},
				Outputs: outs,
			},
		}
		// Pass 1: confirmed at anchor height 100 (depth 0 < required 1).
		fc.txs[spendTx] = TxStatus{InChain: true, Block: "b1", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

		book := newFakeBook(CovEntry{Key: key, Offer: off, Gated: gt, Active: 600})
		w := New(mtpChain{fc, int64(gt.Expiry) - 86400}, book, nil)

		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		fills := book.fillsOf("G-leg")
		if len(fills) != 1 || fills[0].Filled != 200 || fills[0].Remainder != 400 || fills[0].Rest == nil || fills[0].State != offerstore.FillConfirmed {
			t.Fatalf("pass 1 fills = %+v", fills)
		}
		if e, ok := book.entry("G-leg"); !ok || e.Active != 0 {
			t.Fatalf("pass 1 entry = %+v (ok=%v), want held with Active=0", e, ok)
		}
		checkNoRepointOrHoldGhost(t, book.ops("G-leg"))

		// Pass 2: anchor advances to 101 (depth 1 == required 1 -> final).
		fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		fills = book.fillsOf("G-leg")
		if len(fills) != 1 || fills[0].State != offerstore.FillFinal {
			t.Fatalf("pass 2 fills = %+v, want single FillFinal", fills)
		}
		if _, ok := book.entry("G-leg"); ok {
			t.Fatal("pass 2: legacy gated order still in book after final spend")
		}
		ops := book.ops("G-leg")
		checkNoRepointOrHoldGhost(t, ops)
		if ops[len(ops)-1] != "filled" {
			t.Fatalf("pass 2 ops = %v, want terminal RemoveFilled ('filled')", ops)
		}
	})

	t.Run("legacy-plain-partial-fill", func(t *testing.T) {
		ct := &seqobv1.CovenantTerms{
			CovenantTxid: strings.Repeat("de", 32), CovenantVout: 0,
			AssetA: strings.Repeat("0a", 32), AssetB: strings.Repeat("0b", 32),
			RateNum: 1000, RateDen: 1, MinLot: 10,
			MakerProg: bytes.Repeat([]byte{0xc3}, 32), MakerProgVer: 1,
			ExpiryLocktime: 1000, MakerX: bytes.Repeat([]byte{0x02}, 32),
			InternalKey: covenant.NUMS[:],
		}
		var aA, aB, mx [32]byte
		copy(aA[:], bytes.Repeat([]byte{0x0a}, 32))
		copy(aB[:], bytes.Repeat([]byte{0x0b}, 32))
		copy(mx[:], bytes.Repeat([]byte{0x02}, 32))
		plain := covenant.DefaultOrder(aA, aB, 1000, 1, 10, bytes.Repeat([]byte{0xc3}, 32), 1000, mx)
		legacyTap, err := plain.DeriveLegacy()
		if err != nil {
			t.Fatal(err)
		}
		off := &seqobv1.Offer{
			OfferId: "P-leg", MakerPubkey: "m", MinAnchorDepth: 1,
			Pair:       &seqobv1.AssetPair{BaseAsset: "A", QuoteAsset: "B"},
			Settlement: &seqobv1.Offer_Covenant{Covenant: ct},
		}
		key := offerstore.Key{MakerPubkey: "m", OfferID: "P-leg"}
		spendTx := strings.Repeat("dd", 32)
		outs := []covenant.Output{
			covenant.Explicit(plain.AssetB, 200_000, append([]byte{0x51, 0x20}, plain.MakerProg...)),
			covenant.Explicit(plain.AssetA, 400, legacyTap.ScriptPubKey),
		}
		fc := newFakeChain()
		fc.height = 100
		fc.anchor = AnchorTip{Anchored: true, Height: 100, Status: "ok"}
		fc.states[ct.CovenantTxid+":0"] = CovState{
			Unspent: false, SpenderTxid: spendTx, SpenderConfirmed: true,
			Spender: &SpenderTx{
				Txid: spendTx, Input: 0, PrevValue: 600,
				Witness: legacyTap.FillWitness(covenant.NUMS),
				Outputs: outs,
			},
		}
		fc.txs[spendTx] = TxStatus{InChain: true, Block: "b1", Height: 100, CertPresent: true, Certified: true, BlockAnchor: 100}

		book := newFakeBook(CovEntry{Key: key, Offer: off, Terms: ct, Active: 600})
		w := New(fc, book, nil)

		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatalf("pass 1: %v", err)
		}
		fills := book.fillsOf("P-leg")
		if len(fills) != 1 || fills[0].Filled != 200 || fills[0].Remainder != 400 || fills[0].Rest == nil || fills[0].State != offerstore.FillConfirmed {
			t.Fatalf("pass 1 fills = %+v", fills)
		}
		if e, ok := book.entry("P-leg"); !ok || e.Active != 0 {
			t.Fatalf("pass 1 entry = %+v (ok=%v), want held with Active=0", e, ok)
		}
		checkNoRepointOrHoldGhost(t, book.ops("P-leg"))

		fc.anchor = AnchorTip{Anchored: true, Height: 102, Status: "ok"}
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatalf("pass 2: %v", err)
		}
		fills = book.fillsOf("P-leg")
		if len(fills) != 1 || fills[0].State != offerstore.FillFinal {
			t.Fatalf("pass 2 fills = %+v, want single FillFinal", fills)
		}
		if _, ok := book.entry("P-leg"); ok {
			t.Fatal("pass 2: legacy plain order still in book after final spend")
		}
		ops := book.ops("P-leg")
		checkNoRepointOrHoldGhost(t, ops)
		if ops[len(ops)-1] != "filled" {
			t.Fatalf("pass 2 ops = %v, want terminal RemoveFilled ('filled')", ops)
		}
	})
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}

// mtpChain is a fake chain whose tip carries a median time past.
type mtpChain struct {
	*fakeChain
	mtp int64
}

func (c mtpChain) TipMedianTime() (int64, error) { return c.mtp, nil }

// gatedBook records the gated orders the watcher delists.
type gatedBook struct {
	*fakeBook
	delisted []offerstore.Key
}

func (b *gatedBook) RemoveGatedExpired(k offerstore.Key) error {
	b.delisted = append(b.delisted, k)
	b.remove(k)
	return nil
}

// PV5 Q1: a gated order stops resting at its expiry less the margin, by the
// later of the clock and the chain's median time, even while its coin is
// unspent: its policy server refuses every fill from then.
func TestGatedOrderDelistedAtItsExpiry(t *testing.T) {
	terms := gatedTerms()
	o := &seqobv1.Offer{OfferId: "G", Settlement: &seqobv1.Offer_GatedOrder{GatedOrder: terms}}
	k := offerstore.Key{MakerPubkey: "m", OfferID: "G"}
	for _, c := range []struct {
		name   string
		mtp    int64
		delist bool
	}{
		{"a day before", int64(terms.GetExpiry()) - 86400, false},
		{"the median time a minute short of the margin", offer.GatedDelistAt(terms) - 60, false},
		{"the median time at the margin, the clock long before", offer.GatedDelistAt(terms), true},
		{"after the expiry", int64(terms.GetExpiry()) + 6, true},
	} {
		book := &gatedBook{fakeBook: newFakeBook(CovEntry{Key: k, Offer: o, Gated: terms, Active: 500})}
		w := New(mtpChain{newFakeChain(), c.mtp}, book, nil)
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if got := len(book.delisted) == 1; got != c.delist {
			t.Fatalf("%s: delisted %v, want %v", c.name, got, c.delist)
		}
	}
}

// ProbeListing refuses to admit or readmit a gated order once the chain's
// median time past has reached its delist time, even when the relay's local
// clock is still behind the chain tip.
func TestSubmitProbeRefusesGatedOrderPastMedianTimeExpiry(t *testing.T) {
	terms := gatedTerms()
	// Put expiry well in the future of time.Now() so only chain MTP triggers expiry.
	terms.Expiry = 2_100_000_000
	goOrder, err := offer.GatedOrderOf(terms)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := goOrder.Tree()
	if err != nil {
		t.Fatal(err)
	}
	o := &seqobv1.Offer{
		OfferId:     "G",
		OfferAmount: 500,
		BaseAmount:  500,
		Settlement:  &seqobv1.Offer_GatedOrder{GatedOrder: terms},
	}

	chain := newFakeChain()
	chain.states[terms.CovenantTxid+":0"] = CovState{
		Unspent:      true,
		Value:        500,
		SPKHex:       hexOf(tr.ScriptPubKey),
		AssetDisplay: strings.Repeat("0a", 32),
	}

	// Before delist time: admitted at the funded outpoint size.
	listed, err := ProbeListing(mtpChain{chain, offer.GatedDelistAt(terms) - 1}, nil, o)
	if err != nil || listed != 500 {
		t.Fatalf("before delist: got (%d, %v), want (500, nil)", listed, err)
	}

	// At delist time by MTP: refused before inspecting the outpoint.
	if _, err := ProbeListing(mtpChain{chain, offer.GatedDelistAt(terms)}, nil, o); err == nil || !strings.Contains(err.Error(), "already passed") {
		t.Fatalf("at delist by MTP: err = %v, want expiry error", err)
	}

	// Past expiry by MTP: refused.
	if _, err := ProbeListing(mtpChain{chain, int64(terms.GetExpiry()) + 60}, nil, o); err == nil || !strings.Contains(err.Error(), "already passed") {
		t.Fatalf("past expiry by MTP: err = %v, want expiry error", err)
	}
}

func TestWatcherPublishesMedianTimeWithEmptyBook(t *testing.T) {
	chain := &mutableMTPChain{fakeChain: newFakeChain()}
	w := New(chain, newFakeBook(), nil)
	var got int64
	w.SetMedianTimeHandler(func(mtp int64) { got = mtp })
	for _, mtp := range []int64{1750000000, 1750000600, 1750000300} {
		chain.mtp = mtp
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
		if got != mtp {
			t.Fatalf("published median time %d, want %d", got, mtp)
		}
	}
}
