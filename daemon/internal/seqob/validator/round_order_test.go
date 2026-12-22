package validator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
)

// A round order selling amount of A for B at limitNum of B per limitDen of A.
func roundOffer(o *seqobv1.Offer, amount, limitNum, limitDen, minLot uint64) {
	a := strings.Repeat("01", 31) + "ff"
	b := strings.Repeat("02", 31) + "ee"
	o.Pair = &seqobv1.AssetPair{BaseAsset: a, QuoteAsset: b}
	o.OfferAsset, o.WantAsset = a, b
	o.BaseAmount, o.OfferAmount, o.WantAmount = amount, amount, amount/limitDen*limitNum
	k := sha256.Sum256([]byte("round"))
	_, pub := btcec.PrivKeyFromBytes(k[:])
	o.Settlement = &seqobv1.Offer_RoundOrder{RoundOrder: &seqobv1.RoundOrderTerms{
		CovenantTxid: strings.Repeat("ab", 32), AssetA: "ff" + strings.Repeat("01", 31), AssetB: "ee" + strings.Repeat("02", 31),
		LimitNum: limitNum, LimitDen: limitDen, MinLot: minLot,
		MakerScript: append([]byte{0x00, 0x14}, bytes.Repeat([]byte{7}, 20)...), ExpiryLocktime: 1_792_611_631,
		RefundKey: schnorr.SerializePubKey(pub), Clearer: schnorr.SerializePubKey(pub), TemplateHash: covenant.RoundOrderTemplateHash,
	}}
}

func TestRoundOrderOffer(t *testing.T) {
	v := New(cfg(), nil)
	check := func(name string, amount, limitNum, limitDen, minLot uint64, mut func(*seqobv1.RoundOrderTerms, *seqobv1.Offer), wantErr string) {
		t.Helper()
		o := signed(t, key(t), func(o *seqobv1.Offer) {
			roundOffer(o, amount, limitNum, limitDen, minLot)
			if mut != nil {
				mut(o.GetRoundOrder(), o)
			}
		})
		err := v.ValidateOffer(context.Background(), o, "")
		if wantErr == "" && err != nil {
			t.Fatalf("%s: unexpected %v", name, err)
		}
		if wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)) {
			t.Fatalf("%s: err = %v, want containing %q", name, err, wantErr)
		}
	}
	check("at its limit, near parity", 4_000_000, 105, 100, 1000, nil, "")
	check("paid in the cheaper asset, min_lot of one atom", 50, 100_000, 1, 1, nil, "")
	check("another template", 4_000_000, 105, 100, 1000, func(rt *seqobv1.RoundOrderTerms, _ *seqobv1.Offer) { rt.TemplateHash = strings.Repeat("0", 64) }, "is not seqdex/round-order")
	check("a limit that is not the offer's price", 4_000_000, 105, 100, 1000, func(rt *seqobv1.RoundOrderTerms, _ *seqobv1.Offer) { rt.LimitNum++ }, "does not equal the offer's want/offer")
	check("min_lot above the lock", 4_000_000, 105, 100, 1000, func(rt *seqobv1.RoundOrderTerms, o *seqobv1.Offer) { rt.MinLot = o.OfferAmount + 1 }, "exceeds the locked amount")

	// Paid in an asset whose atom is worth 100,000 of the one it sells: a
	// min_lot of one atom, or of one under an atom's worth, is refused; an
	// atom's worth is taken.
	const dear = "is worth less than one atom of asset_b"
	check("min_lot of one atom, paid in the dearer asset", 5_000_000, 1, 100_000, 1, nil, dear)
	check("min_lot one atom under an atom's worth", 5_000_000, 1, 100_000, 99_999, nil, dear)
	check("min_lot an atom's worth", 5_000_000, 1, 100_000, 100_000, nil, "")
	check("a limit of 3/7: two atoms are worth less than one", 7_000_000, 3, 7, 2, nil, dear)
	check("a limit of 3/7: three are worth more", 7_000_000, 3, 7, 3, nil, "")
	// Terms at the top of their range are compared without overflow.
	check("a limit and a min_lot near 2^64", 1<<63, 1<<63, 1<<63, 1<<62, nil, "")
}
