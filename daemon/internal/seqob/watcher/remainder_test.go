package watcher

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offerstore"
)

// signedOrder is a signed offer of sampleTerms' order (90,000,000 of A, min_lot
// 5,000,000) resting at txid:vout, under k.
func signedOrder(t *testing.T, k *btcec.PrivateKey, id, txid string, vout uint32) *seqobv1.Offer {
	t.Helper()
	terms := sampleTerms(txid, vout)
	o := &seqobv1.Offer{
		OfferId: id, SchemaVersion: 1, TradeDir: seqobv1.TradeDir_TRADE_DIR_SELL,
		Pair:       &seqobv1.AssetPair{BaseAsset: reverseHex(terms.GetAssetA()), QuoteAsset: reverseHex(terms.GetAssetB())},
		OfferAsset: reverseHex(terms.GetAssetA()), WantAsset: reverseHex(terms.GetAssetB()),
		BaseAmount: 90_000_000, OfferAmount: 90_000_000, WantAmount: 30_000_000, AllowPartial: true,
		CreatedAtUnix: 1750000000, ExpiresAtUnix: 1750003600,
		Settlement: &seqobv1.Offer_Covenant{Covenant: terms},
	}
	if err := offer.SignOffer(o, k); err != nil {
		t.Fatal(err)
	}
	return o
}

func newKey(t *testing.T) *btcec.PrivateKey {
	t.Helper()
	k, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func keyOf(o *seqobv1.Offer) offerstore.Key {
	return offerstore.Key{MakerPubkey: o.GetMakerPubkey(), OfferID: o.GetOfferId()}
}

// An order's terms are public, and the remainder a part fill leaves is known
// as soon as the fill is in the mempool. Another key that signs an offer over
// those terms and names the remainder is refused at the door, while the fill
// is unconfirmed and once it is in a block; and were its offer in the book all
// the same, the watcher leaves the order at its remainder, not the copy.
func TestAnOrdersRemainderIsItsMakersToList(t *testing.T) {
	ctx := context.Background()
	store := offerstore.New(nil)
	chain := newFakeChain()
	probe := SubmitProbe{Chain: chain, Book: store}
	w := New(chain, NewStoreBook(store), nil)
	maker, other := newKey(t), newKey(t)

	order := signedOrder(t, maker, "order", "aa", 0)
	chain.unspent(t, "aa", 0, 90_000_000)
	listed, err := probe.CheckOffer(ctx, order)
	if err != nil || listed != 90_000_000 {
		t.Fatalf("the order at its funding: %d %v", listed, err)
	}
	if _, err := store.SubmitAt(order, listed); err != nil {
		t.Fatal(err)
	}

	// A part fill of 53,000,000 in the mempool: the order rests again at f1:1.
	chain.spend(t, []spent{{"aa", 0, 90_000_000, 53_000_000}}, "f1", 101, 100)
	chain.mempool("f1")
	chain.unspent(t, "f1", 1, 37_000_000)
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	if e, ok := store.Get(keyOf(order)); !ok || e.ActiveAmount != 0 {
		t.Fatalf("the order while its fill is unconfirmed: %+v %v", e, ok)
	}
	copyOf := signedOrder(t, other, "copy", "f1", 1)
	refused := func(when string) {
		t.Helper()
		_, err := probe.CheckOffer(ctx, copyOf)
		if err == nil || !strings.Contains(err.Error(), "resting again after a fill of aa:0") || !strings.Contains(err.Error(), order.GetMakerPubkey()+"/order") {
			t.Fatalf("another key's offer for the remainder, %s: %v", when, err)
		}
	}
	refused("the fill unconfirmed")
	// The fill is in a block, and the watcher has not passed yet.
	chain.spend(t, []spent{{"aa", 0, 90_000_000, 53_000_000}}, "f1", 101, 100)
	refused("the fill in a block")
	// The maker's own offer for it is taken as before, at what the remainder holds.
	if listed, err := probe.CheckOffer(ctx, signedOrder(t, maker, "relist", "f1", 1)); err != nil || listed != 37_000_000 {
		t.Fatalf("the maker's own offer for its remainder: %d %v", listed, err)
	}

	// The copy in the book all the same, as when the node could not be asked.
	if _, err := store.SubmitAt(copyOf, 37_000_000); err != nil {
		t.Fatal(err)
	}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatal(err)
	}
	e, ok := store.Get(keyOf(order))
	if !ok || e.ActiveAmount != 37_000_000 || e.Status != seqobv1.OfferStatus_OFFER_STATUS_PARTIAL {
		t.Fatalf("the order after its fill: %+v %v", e, ok)
	}
	if tx, v, _ := offer.CovenantOutpoint(e.Offer); tx != "f1" || v != 1 {
		t.Fatalf("the order rests at %s:%d", tx, v)
	}
	if _, ok := store.Get(keyOf(copyOf)); ok {
		t.Fatal("the copy still rests")
	}
	if covs := store.SnapshotCovenants(); len(covs) != 1 || covs[0].Key != keyOf(order) {
		t.Fatalf("the book lists %+v", covs)
	}
	if fills := store.CovenantFills(order.GetPair(), 0); len(fills) != 1 || fills[0].Order != keyOf(order) || fills[0].Filled != 53_000_000 {
		t.Fatalf("the fill's record: %+v", fills)
	}
	// The order stays through the passes that follow, and the copy stays out.
	for i := 0; i < 2; i++ {
		if _, err := w.ReconcileOnce(); err != nil {
			t.Fatal(err)
		}
	}
	if e, ok := store.Get(keyOf(order)); !ok || e.ActiveAmount != 37_000_000 {
		t.Fatalf("the order after later passes: %+v %v", e, ok)
	}
	if _, err := store.SubmitAt(copyOf, 37_000_000); !errors.Is(err, offerstore.ErrOutpointListed) {
		t.Fatalf("the copy posted again: %v", err)
	}
}

// listings is a book for the probe: outpoint to the offer listed there.
type listings map[string]*seqobv1.Offer

func (l listings) OfferAt(txid string, vout uint32) (*seqobv1.Offer, bool) {
	o, ok := l[fmt.Sprintf("%s:%d", strings.ToLower(txid), vout)]
	return o, ok
}

// blindChain is a chain view that cannot name what an input spends.
type blindChain struct{ *fakeChain }

func (blindChain) InputOutpoint(string, uint32) (string, uint32, error) {
	return "", 0, errors.New("no such transaction")
}

// The refusal is of a listed order's remainder and of nothing else.
func TestSubmitProbeRefusesOnlyAnotherMakersRemainder(t *testing.T) {
	ctx := context.Background()
	exp, err := expectFromTerms(sampleTerms("x", 0))
	if err != nil {
		t.Fatal(err)
	}
	listedOrder := &seqobv1.Offer{OfferId: "order", MakerPubkey: "maker", OfferAmount: 90_000_000,
		Settlement: &seqobv1.Offer_Covenant{Covenant: sampleTerms("aa", 0)}}
	// An order of other terms, and so of another program.
	otherTerms := sampleTerms("aa", 0)
	otherTerms.RateNum = 2
	otherOrder := &seqobv1.Offer{OfferId: "other", MakerPubkey: "maker", OfferAmount: 90_000_000,
		Settlement: &seqobv1.Offer_Covenant{Covenant: otherTerms}}
	at := func(maker, txid string, vout uint32) *seqobv1.Offer {
		return &seqobv1.Offer{OfferId: "new", MakerPubkey: maker, OfferAmount: 90_000_000,
			Settlement: &seqobv1.Offer_Covenant{Covenant: sampleTerms(txid, vout)}}
	}
	live := CovState{Unspent: true, Value: 37_000_000, AssetDisplay: exp.AssetADisplay, SPKHex: exp.OrderSPKHex}
	cases := []struct {
		name   string
		book   Listings
		input  string // what ff's input (vout-1)/2 spends
		vout   uint32
		maker  string
		refuse bool
	}{
		{"another key, the remainder of a listed order", listings{"aa:0": listedOrder}, "aa:0", 1, "other", true},
		{"the order's own key", listings{"aa:0": listedOrder}, "aa:0", 1, "maker", false},
		{"at input 1, its remainder at 3", listings{"aa:0": listedOrder}, "aa:0", 3, "other", true},
		{"an order no offer lists", listings{}, "aa:0", 1, "other", false},
		{"an input that spends another outpoint", listings{"aa:0": listedOrder}, "bb:0", 1, "other", false},
		{"a listed order of another program, filled whole", listings{"aa:0": otherOrder}, "aa:0", 1, "other", false},
		{"an even output is no remainder", listings{"aa:0": listedOrder}, "aa:0", 2, "other", false},
		{"a listed offer that is no covenant order", listings{"aa:0": {OfferId: "plain", MakerPubkey: "maker"}}, "aa:0", 1, "other", false},
		{"no book", nil, "aa:0", 1, "other", false},
	}
	for _, c := range cases {
		chain := newFakeChain()
		chain.states[fmt.Sprintf("ff:%d", c.vout)] = live
		if c.vout%2 == 1 {
			chain.inputs[fmt.Sprintf("ff:%d", (c.vout-1)/2)] = c.input
		}
		for name, p := range map[string]interface {
			CheckOffer(context.Context, *seqobv1.Offer) (uint64, error)
		}{"SubmitProbe": SubmitProbe{Chain: chain, Book: c.book}, "Probes": Probes{Chain: chain, Book: c.book}} {
			listed, err := p.CheckOffer(ctx, at(c.maker, "ff", c.vout))
			if c.refuse && (err == nil || !strings.Contains(err.Error(), "only that order's maker lists it")) {
				t.Errorf("%s, %s: listed %d, err %v", c.name, name, listed, err)
			}
			if !c.refuse && (err != nil || listed != 37_000_000) {
				t.Errorf("%s, %s: listed %d, err %v", c.name, name, listed, err)
			}
		}
	}
	// A chain that cannot name the input is no evidence: the offer passes, and
	// the book's own rule decides when the watcher follows the order.
	chain := newFakeChain()
	chain.states["ff:1"] = live
	if listed, err := (SubmitProbe{Chain: blindChain{chain}, Book: listings{"aa:0": listedOrder}}).CheckOffer(ctx, at("other", "ff", 1)); err != nil || listed != 37_000_000 {
		t.Fatalf("a chain that cannot name the input: %d %v", listed, err)
	}
	// The outpoint's own checks still come first.
	chain.states["ff:1"] = CovState{}
	if _, err := (SubmitProbe{Chain: chain, Book: listings{"aa:0": listedOrder}}).CheckOffer(ctx, at("maker", "ff", 1)); !errors.Is(err, ErrNotUnspent) {
		t.Fatalf("a spent outpoint: %v", err)
	}
}
