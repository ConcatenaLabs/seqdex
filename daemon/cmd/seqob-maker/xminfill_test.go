package main

// xminfill_test.go: the maker's minimum-slice wiring — buildCrossOffer advertises
// a dust+fee-floor min_fill, and the serve loop's re-rest never leaves a sub-
// min_fill dust remainder (it drops to a full fill instead).

import (
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/client"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
)

// TestBuildCrossOfferMinFill: a cross offer advertises min_fill = the dust+fee
// floor slice for its price, in (0, base_amount], for both SELL and BUY, and the
// signed offer still verifies.
func TestBuildCrossOfferMinFill(t *testing.T) {
	key, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	want := client.MinFillBase(25_000, 5_000_000, 1000)

	sell := buildCrossOffer("gold", "sell", 5_000_000, 25_000, 1000, "", time.Hour, 0, "seqaddr", pubHex(key), "sell-oid")
	if sell.GetMinFill() != want {
		t.Fatalf("sell min_fill = %d, want %d", sell.GetMinFill(), want)
	}
	if sell.GetMinFill() == 0 || sell.GetMinFill() > sell.GetBaseAmount() {
		t.Fatalf("sell min_fill %d must be in (0, base=%d]", sell.GetMinFill(), sell.GetBaseAmount())
	}
	if err := offer.SignOffer(sell, key); err != nil {
		t.Fatal(err)
	}
	if err := offer.VerifyOffer(sell); err != nil {
		t.Fatalf("sell offer with min_fill fails verify: %v", err)
	}

	buy := buildCrossOffer("gold", "buy", 5_000_000, 25_000, 1000, "", time.Hour, 0, "seqaddr", pubHex(key), "buy-oid")
	if buy.GetMinFill() != want {
		t.Fatalf("buy min_fill = %d, want %d", buy.GetMinFill(), want)
	}
	if buy.GetMinFill() == 0 || buy.GetMinFill() > buy.GetBaseAmount() {
		t.Fatalf("buy min_fill %d must be in (0, base=%d]", buy.GetMinFill(), buy.GetBaseAmount())
	}

	// The smallest safe slice prices to a BTC leg at/above the floor on both the
	// ceil (SELL) and floor (BUY) pricing paths, so the advertised min_fill is
	// genuinely settleable.
	if leg := client.ProportionalBtc(25_000, want, 5_000_000); leg < client.MinSafeBtcLegSats(1000) {
		t.Fatalf("SELL BTC leg at min_fill = %d, below floor %d", leg, client.MinSafeBtcLegSats(1000))
	}
	if leg := client.ProportionalBtcFloor(25_000, want, 5_000_000); leg < client.MinSafeBtcLegSats(1000) {
		t.Fatalf("BUY BTC leg at min_fill = %d, below floor %d", leg, client.MinSafeBtcLegSats(1000))
	}
}

// TestSubAssetSellReRestRemainder: the sub-asset SELL maker re-rests a partial
// fill's remainder priced at the offer's OWN rate with ceil — the BTC (offer)
// side of a live remainder is NEVER zero, so real asset is never re-rested as
// unpriceable/free, and the asset side is the exact remainder.
func TestSubAssetSellReRestRemainder(t *testing.T) {
	// Non-divisible amounts: ceil(1_000_001 * 2_000_000 / 3_000_000) = 666_668.
	if ra, rb := rerestSubAssetSellRemainder(1_000_001, 3_000_000, 1_000_000); ra != 2_000_000 || rb != 666_668 {
		t.Fatalf("remainder priced %d asset / %d sats, want 2000000 / 666668 (ceil at the offer's rate)", ra, rb)
	}
	// A low-priced offer's last sliver still prices to >= 1 sat: never a zero
	// (unpriceable) BTC side for a non-empty remainder.
	if ra, rb := rerestSubAssetSellRemainder(2, 5_000_000, 4_999_999); ra != 1 || rb == 0 {
		t.Fatalf("sliver remainder priced %d asset / %d sats; the BTC side must never be zero", ra, rb)
	}
	// Even a 1-sat whole offer keeps a 1-sat remainder price.
	if _, rb := rerestSubAssetSellRemainder(1, 1_000_000, 999_999); rb == 0 {
		t.Fatalf("1-sat offer re-rested its remainder for 0 sats")
	}
	// Half of an evenly divisible offer re-rests at exactly half the BTC.
	if ra, rb := rerestSubAssetSellRemainder(10_000, 1_000_000, 500_000); ra != 500_000 || rb != 5_000 {
		t.Fatalf("even split priced %d / %d, want 500000 / 5000", ra, rb)
	}
}
