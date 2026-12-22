package validator

import (
	"bytes"
	"context"
	"encoding/hex"
	"strings"
	"testing"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
)

func covTerms(num, den, minLot uint64) *seqobv1.Offer_Covenant {
	return &seqobv1.Offer_Covenant{Covenant: &seqobv1.CovenantTerms{
		CovenantTxid: strings.Repeat("ab", 32), AssetA: "aa", AssetB: "bb",
		RateNum: num, RateDen: den, MinLot: minLot, MakerProgVer: 1, ExpiryLocktime: 400,
		MakerProg: bytes.Repeat([]byte{0xc3}, 32), MakerX: bytes.Repeat([]byte{0xd4}, 32),
	}}
}

// The covenant's baked-in rate is what the chain enforces; the offer's amounts are
// what takers price from. The relay refuses a covenant offer whose two prices differ,
// and one whose arithmetic the FILL leaf cannot evaluate.
func TestCovenantTermsMustMatchOffer(t *testing.T) {
	v := New(cfg(), nil)
	check := func(name string, mut func(*seqobv1.Offer), wantErr string) {
		t.Helper()
		o := signed(t, key(t), mut)
		err := v.ValidateOffer(context.Background(), o, "")
		if wantErr == "" && err != nil {
			t.Fatalf("%s: unexpected %v", name, err)
		}
		if wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)) {
			t.Fatalf("%s: err = %v, want containing %q", name, err, wantErr)
		}
	}
	// offer 100 A for 45 B: rate 45/100 (or reduced 9/20) is the same price.
	check("consistent", func(o *seqobv1.Offer) { o.Settlement = covTerms(45, 100, 1) }, "")
	check("reduced", func(o *seqobv1.Offer) { o.Settlement = covTerms(9, 20, 1) }, "")
	check("rate above offer", func(o *seqobv1.Offer) { o.Settlement = covTerms(100, 1, 1) }, "does not equal the offer's want/offer")
	check("rate below offer", func(o *seqobv1.Offer) { o.Settlement = covTerms(1, 100, 1) }, "does not equal")
	check("zero den", func(o *seqobv1.Offer) { o.Settlement = covTerms(45, 0, 1) }, "must be >= 1")
	check("min_lot above lock", func(o *seqobv1.Offer) { o.Settlement = covTerms(45, 100, 101) }, "exceeds the locked amount")
	check("leaf overflow", func(o *seqobv1.Offer) {
		o.OfferAmount, o.BaseAmount = 1e10, 1e10
		o.WantAmount = 4e11 + 1
		o.Settlement = covTerms(4e11+1, 1e10, 1)
	}, "overflows the FILL leaf")

	// With real 32-byte ids, asset A must be the offer_asset (internal vs display order).
	a := strings.Repeat("01", 31) + "ff"
	aInternal := "ff" + strings.Repeat("01", 31)
	b := strings.Repeat("02", 31) + "ee"
	bInternal := "ee" + strings.Repeat("02", 31)
	real := func(o *seqobv1.Offer) {
		o.Pair = &seqobv1.AssetPair{BaseAsset: a, QuoteAsset: b}
		o.OfferAsset, o.WantAsset = a, b
		ct := covTerms(45, 100, 1)
		ct.Covenant.AssetA, ct.Covenant.AssetB = aInternal, bInternal
		o.Settlement = ct
	}
	check("real assets consistent", real, "")
	check("real assets swapped", func(o *seqobv1.Offer) {
		real(o)
		ct := o.GetCovenant()
		ct.AssetA, ct.AssetB = bInternal, aInternal
	}, "is not the offer_asset")
}

// An order's REFUND lock may be a block height or a median time (from
// 500,000,000): the same leaf takes both, and so does the relay.
func TestCovenantRefundLockIsAHeightOrAMedianTime(t *testing.T) {
	v := New(cfg(), nil)
	for _, lock := range []uint32{400, 499_999_999, 500_000_000, 1_792_611_631} {
		o := signed(t, key(t), func(o *seqobv1.Offer) {
			ct := covTerms(45, 100, 1)
			ct.Covenant.ExpiryLocktime = lock
			o.Settlement = ct
		})
		if err := v.ValidateOffer(context.Background(), o, ""); err != nil {
			t.Fatalf("expiry_locktime %d refused: %v", lock, err)
		}
	}
	o := signed(t, key(t), func(o *seqobv1.Offer) {
		ct := covTerms(45, 100, 1)
		ct.Covenant.ExpiryLocktime = 0
		o.Settlement = ct
	})
	if err := v.ValidateOffer(context.Background(), o, ""); err == nil || !strings.Contains(err.Error(), "expiry_locktime must be set") {
		t.Fatalf("an order with no refund lock: %v", err)
	}
}

// A covenant output is a Sequentia coin. Its asset id has to be the asset the
// offer advertises. The BTC sentinel is not a 32-byte id: it is accepted only
// when the covenant asset is the network's pegged bitcoin. Any other label on
// a real covenant asset is unverified. Cross-chain offers keep the sentinel;
// they do not lock a covenant output for the BTC leg.
func TestCovenantBTCLabelBindsToPeggedBitcoin(t *testing.T) {
	pegged := strings.Repeat("01", 31) + "ff"         // display order
	peggedInternal := "ff" + strings.Repeat("01", 31) // internal order
	other := strings.Repeat("02", 31) + "ee"
	otherInternal := "ee" + strings.Repeat("02", 31)

	sellPegged := func(o *seqobv1.Offer) {
		o.Pair = &seqobv1.AssetPair{BaseAsset: offer.BTCSentinel, QuoteAsset: other}
		o.OfferAsset, o.WantAsset = offer.BTCSentinel, other
		ct := covTerms(45, 100, 1)
		ct.Covenant.AssetA, ct.Covenant.AssetB = peggedInternal, otherInternal
		o.Settlement = ct
	}
	buyForPegged := func(o *seqobv1.Offer) {
		o.Pair = &seqobv1.AssetPair{BaseAsset: other, QuoteAsset: offer.BTCSentinel}
		o.OfferAsset, o.WantAsset = other, offer.BTCSentinel
		ct := covTerms(45, 100, 1)
		ct.Covenant.AssetA, ct.Covenant.AssetB = otherInternal, peggedInternal
		o.Settlement = ct
	}

	withPegged := cfg()
	withPegged.PeggedBTC = pegged
	v := New(withPegged, nil)
	bare := New(cfg(), nil)
	otherPeg := cfg()
	otherPeg.PeggedBTC = other
	wrongPeg := New(otherPeg, nil)
	upper := cfg()
	upper.PeggedBTC = strings.ToUpper(pegged)

	if err := v.ValidateOffer(context.Background(), signed(t, key(t), sellPegged), ""); err != nil {
		t.Fatalf("selling the pegged bitcoin under the BTC label: %v", err)
	}
	if err := v.ValidateOffer(context.Background(), signed(t, key(t), buyForPegged), ""); err != nil {
		t.Fatalf("wanting the pegged bitcoin under the BTC label: %v", err)
	}
	// The label is an alias, not a different asset. Case and surrounding space
	// still have to name the pegged coin.
	if err := v.ValidateOffer(context.Background(), signed(t, key(t), func(o *seqobv1.Offer) {
		sellPegged(o)
		o.Pair.BaseAsset, o.OfferAsset = " btc ", " btc "
	}), ""); err != nil {
		t.Fatalf("BTC label is case-insensitive: %v", err)
	}

	cases := []struct {
		name string
		v    *Validator
		mut  func(*seqobv1.Offer)
		want string
	}{
		{"no pegged asset configured", bare, sellPegged, "is not the pegged bitcoin"},
		{"configured peg is a different asset", wrongPeg, sellPegged, "is not the pegged bitcoin"},
		{"BTC label on a coin that is not the peg", v, func(o *seqobv1.Offer) {
			sellPegged(o)
			o.GetCovenant().AssetA = otherInternal // locked coin is not the pegged bitcoin
		}, "is not the pegged bitcoin"},
		{"placeholder covenant cannot wear the BTC label", bare, func(o *seqobv1.Offer) {
			o.Pair.QuoteAsset, o.WantAsset = offer.BTCSentinel, offer.BTCSentinel
			o.Settlement = covTerms(45, 100, 1) // asset_a/asset_b are the "aa"/"bb" fixtures
		}, "unverified BTC label"},
		{"real covenant asset with a fixture name", bare, func(o *seqobv1.Offer) {
			ct := covTerms(45, 100, 1)
			ct.Covenant.AssetA, ct.Covenant.AssetB = peggedInternal, otherInternal
			o.Settlement = ct // offer assets stay "gold"/"usdx"
		}, "unverified asset label"},
		{"uppercase pegged id still matches", New(upper, nil), sellPegged, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.v.ValidateOffer(context.Background(), signed(t, key(t), tc.mut), "")
			if tc.want == "" {
				if err != nil {
					t.Fatalf("unexpected %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}

	// A pegged id written in display hex, not the sentinel, is the ordinary
	// 32-byte binding and does not need PeggedBTC.
	if err := bare.ValidateOffer(context.Background(), signed(t, key(t), func(o *seqobv1.Offer) {
		o.Pair = &seqobv1.AssetPair{BaseAsset: pegged, QuoteAsset: other}
		o.OfferAsset, o.WantAsset = pegged, other
		ct := covTerms(45, 100, 1)
		ct.Covenant.AssetA, ct.Covenant.AssetB = peggedInternal, otherInternal
		o.Settlement = ct
	}), ""); err != nil {
		t.Fatalf("32-byte pegged id without a BTC label: %v", err)
	}
}

// Cross-chain offers advertise the BTC sentinel for the parent-chain HTLC.
// They are not covenant offers and must keep validating when a covenant offer
// that misuses the same label is refused.
func TestCrossChainBTCOfferIsNotACovenant(t *testing.T) {
	k := key(t)
	pub := hex.EncodeToString(k.PubKey().SerializeCompressed())
	o := signed(t, k, func(o *seqobv1.Offer) {
		o.Pair = &seqobv1.AssetPair{BaseAsset: "gold", QuoteAsset: offer.BTCSentinel}
		o.OfferAsset, o.WantAsset = "gold", offer.BTCSentinel
		o.Settlement = &seqobv1.Offer_CrossChain{CrossChain: &seqobv1.CrossChainTerms{
			Direction:        offer.DirBTCToAsset,
			BtcSentinel:      offer.BTCSentinel,
			MakerClaimPub:    pub,
			MakerRefundPub:   pub,
			MakerLegLocktime: 100,
		}}
	})
	if err := New(cfg(), nil).ValidateOffer(context.Background(), o, ""); err != nil {
		t.Fatalf("cross-chain BTC offer: %v", err)
	}
}
