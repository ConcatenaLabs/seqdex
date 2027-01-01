package seqdex1

import (
	"crypto/sha256"
	"math"
	"math/big"
	"math/rand"
	"reflect"
	"testing"
)

func TestPriceCmp(t *testing.T) {
	const m = math.MaxUint64
	for _, c := range []struct {
		a, b Price
		want int
	}{
		{Price{1, 2}, Price{2, 4}, 0},
		{Price{1, 3}, Price{1, 2}, -1},
		{Price{0, 1}, Price{1, m}, -1},
		{Price{0, 1}, Price{0, m}, 0},
		{Price{m, m}, Price{1, 1}, 0},
		// These differ by one part in 2^128; as floats both are 1.
		{Price{m - 1, m}, Price{m - 2, m - 1}, 1},
		{Price{m, m - 1}, Price{m - 1, m - 2}, -1},
		{Price{m, 1}, Price{m - 1, 1}, 1},
		{Price{1, m}, Price{1, m - 1}, -1},
		// Cross-products wrapped to 64 bits would order these the other way.
		{Price{1 << 63, 1}, Price{1, 2}, 1},
	} {
		got, err := c.a.Cmp(c.b)
		if err != nil || got != c.want {
			t.Errorf("%v against %v: %d, %v, want %d", c.a, c.b, got, err, c.want)
		}
		if back, _ := c.b.Cmp(c.a); back != -c.want {
			t.Errorf("%v against %v: %d, not antisymmetric", c.b, c.a, back)
		}
	}
	for _, pair := range [][2]Price{{{1, 0}, {1, 1}}, {{1, 1}, {1, 0}}, {{0, 0}, {0, 0}}} {
		_, err := pair[0].Cmp(pair[1])
		wantErr(t, "zero offer", err, ErrZeroOffer)
	}
}

func TestPriceCmpMatchesBigRat(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	pick := func() uint64 {
		if r.Intn(2) == 0 {
			return math.MaxUint64 - uint64(r.Intn(4))
		}
		return r.Uint64()>>uint(r.Intn(64)) | 1
	}
	rat := func(p Price) *big.Rat {
		return new(big.Rat).SetFrac(new(big.Int).SetUint64(p.Want), new(big.Int).SetUint64(p.Offer))
	}
	for i := 0; i < 20000; i++ {
		a, b := Price{pick(), pick()}, Price{pick(), pick()}
		if got, _ := a.Cmp(b); got != rat(a).Cmp(rat(b)) {
			t.Fatalf("%v against %v: %d", a, b, got)
		}
	}
}

func TestSortFundedOffers(t *testing.T) {
	// The walk, in order.
	want := []FundedOffer{
		{Price: Price{1, 3}, BlockHeight: 900, TxIndex: 9, Vout: 9, OfferID: "best price, latest"},
		{Price: Price{1, 2}, BlockHeight: 10, TxIndex: 5, Vout: 7, OfferID: "z"},
		{Price: Price{2, 4}, BlockHeight: 11, TxIndex: 0, Vout: 1, OfferID: "y"},
		{Price: Price{1, 2}, BlockHeight: 11, TxIndex: 0, Vout: 2, OfferID: "x"},
		{Price: Price{3, 6}, BlockHeight: 11, TxIndex: 2, Vout: 0, OfferID: "w"},
		{Price: Price{1, 2}, BlockHeight: 11, TxIndex: 10, Vout: 0, OfferID: "v"},
		{Price: Price{1, 1}, BlockHeight: 1, MakerPubkey: "a", OfferID: "b"},
		{Price: Price{1, 1}, BlockHeight: 1, MakerPubkey: "b", OfferID: "a"},
		{Price: Price{1, 1}, BlockHeight: 1, MakerPubkey: "b", OfferID: "b"},
	}
	r := rand.New(rand.NewSource(4))
	for i := 0; i < 500; i++ {
		in := append([]FundedOffer{}, want...)
		r.Shuffle(len(in), func(i, j int) { in[i], in[j] = in[j], in[i] })
		before := append([]FundedOffer{}, in...)
		got, err := SortFundedOffers(in)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("walk %v, want %v", got, want)
		}
		if !reflect.DeepEqual(in, before) {
			t.Fatal("the input was reordered")
		}
	}
	_, err := SortFundedOffers([]FundedOffer{want[0], {}})
	wantErr(t, "zero offer", err, ErrZeroOffer)
	if got, err := SortFundedOffers(nil); err != nil || len(got) != 0 {
		t.Errorf("no offers: %v, %v", got, err)
	}
}

func TestSortUnfundedOffers(t *testing.T) {
	// Two ids whose hashes order them against their text.
	lo, hi := "a", "b"
	for c := byte('b'); ; c++ {
		x, y := sha256.Sum256([]byte("a")), sha256.Sum256([]byte{c})
		if string(y[:]) < string(x[:]) {
			lo, hi = string([]byte{c}), "a"
			break
		}
	}
	p := Price{1, 2}
	want := []UnfundedOffer{
		{Price: Price{1, 3}, SignedCreatedAt: 900, LocalFirstSeen: 900, OfferID: "best price, latest"},
		{Price: p, SignedCreatedAt: 10, LocalFirstSeen: 99, OfferID: "signed first"},
		{Price: Price{2, 4}, SignedCreatedAt: 99, LocalFirstSeen: 11, OfferID: "seen first"},
		{Price: p, SignedCreatedAt: 20, LocalFirstSeen: 50, MakerPubkey: "z", OfferID: lo},
		{Price: p, SignedCreatedAt: 50, LocalFirstSeen: 20, MakerPubkey: "m", OfferID: hi},
		{Price: p, SignedCreatedAt: 20, LocalFirstSeen: 20, MakerPubkey: "n", OfferID: hi},
	}
	r := rand.New(rand.NewSource(5))
	for i := 0; i < 500; i++ {
		in := append([]UnfundedOffer{}, want...)
		r.Shuffle(len(in), func(i, j int) { in[i], in[j] = in[j], in[i] })
		before := append([]UnfundedOffer{}, in...)
		got, err := SortUnfundedOffers(in)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("walk %v, want %v", got, want)
		}
		if !reflect.DeepEqual(in, before) {
			t.Fatal("the input was reordered")
		}
	}
	_, err := SortUnfundedOffers([]UnfundedOffer{want[0], {}})
	wantErr(t, "zero offer", err, ErrZeroOffer)
}
