package main

import (
	"math/rand"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/client"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
)

// bookRelay keeps the one offer a relay would show, and the trades it would record.
type bookRelay struct {
	mu             sync.Mutex
	base, sats     uint64
	lastExpiry     uint64
	posts          int
	traded, earned uint64
	bad            string
}

func (r *bookRelay) write(to *seqobv1.To) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if o := to.GetOfferSubmit(); o != nil {
		if err := offer.VerifyOffer(o); err != nil {
			r.bad = err.Error()
		}
		if o.GetExpiresAtUnix() <= r.lastExpiry {
			r.bad = "the same bytes could be signed twice"
		}
		if o.GetMinFill() == 0 || o.GetMinFill() > o.GetBaseAmount() {
			r.bad = "min_fill out of range"
		}
		r.lastExpiry, r.posts = o.GetExpiresAtUnix(), r.posts+1
		r.base, r.sats = o.GetBaseAmount(), o.GetWantAmount()
		if o.GetTradeDir() == seqobv1.TradeDir_TRADE_DIR_BUY {
			r.sats = o.GetOfferAmount()
		}
	}
	if to.GetOfferCancel() != nil {
		r.base = 0
	}
	if st := to.GetSettledTrade(); st != nil {
		if st.GetFillBase() != r.base {
			r.bad = "a trade reported against an offer of another size"
		}
		r.traded, r.earned, r.base = r.traded+st.GetFillBase(), r.earned+r.sats, 0
	}
	return nil
}

func testBook(t *testing.T, side string, atoms, sats uint64) (*crossBook, *bookRelay) {
	t.Helper()
	key, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	o := buildCrossOffer("gold", side, atoms, sats, 1000, "", time.Hour, 0, "addr", pubHex(key), "id")
	r := &bookRelay{base: atoms, sats: sats}
	return newCrossBook(o, crossMakerConfig{spendFee: 1000, expiry: time.Hour, makerKey: key}, r), r
}

func TestCrossBookServesManyAtOnce(t *testing.T) {
	b, r := testBook(t, "sell", 2000, 40_000_000)
	for i := 0; i < 3; i++ {
		if err := b.take(500); err != nil {
			t.Fatal(err)
		}
		b.rest()
		if want := uint64(2000 - 500*(i+1)); r.base != want {
			t.Fatalf("after %d takes the book shows %d, want %d", i+1, r.base, want)
		}
	}
	if err := b.take(501); err == nil {
		t.Fatal("more than is left was taken")
	} else if code, _ := refusal(err); code != "partly_taken" {
		t.Fatal(code)
	}
	// One is paid, one never is, and the third's payment is dropped by Bitcoin later.
	b.sell(500, 500, b.price(500), "a")
	b.giveBack(500)
	b.sell(500, 500, b.price(500), "c")
	if r.base != 1000 || b.done() {
		t.Fatalf("%d left in the book", r.base)
	}
	b.unsell(500)
	if r.base != 1500 || r.traded != 1000 || r.earned != 20_000_000 {
		t.Fatalf("%+v", r)
	}
	if err := b.take(1500); err != nil {
		t.Fatal(err)
	}
	b.rest()
	if r.base != 0 || b.done() {
		t.Fatal("an offer with nothing left rests, or ended with a trade open")
	}
	if err := b.take(1); err == nil {
		t.Fatal("taken twice")
	}
	b.sell(1500, 1500, b.price(1500), "d")
	if !b.done() || r.base != 0 {
		t.Fatal("not done")
	}
	b.refill()
	if r.base != 2000 || r.sats != 40_000_000 {
		t.Fatalf("refilled to %d for %d", r.base, r.sats)
	}
	if r.bad != "" {
		t.Fatal(r.bad)
	}
}

// However takers split an offer, whichever signed copy each of them read, the maker never
// does worse than its first quote, and it accepts the price each taker computed.
func TestCrossBookPricesEverySplit(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	for round := 0; round < 300; round++ {
		for _, side := range []string{"sell", "buy"} {
			atoms, sats := uint64(1_000_000+rnd.Intn(1e9)), uint64(100_000+rnd.Intn(1e8))
			b, r := testBook(t, side, atoms, sats)
			seenBase, seenSats, total, moved := r.base, r.sats, uint64(0), uint64(0)
			for n := 0; n < 12 && r.base > 0; n++ {
				if rnd.Intn(2) == 0 {
					seenBase, seenSats = r.base, r.sats // else this taker acts on an older copy
				}
				take := r.base/20 + uint64(rnd.Int63n(int64(r.base)))/3
				asked := client.ProportionalBtc(seenSats, take, seenBase)
				if side == "buy" {
					asked = client.ProportionalBtcFloor(seenSats, take, seenBase)
				}
				if b.take(take) != nil {
					continue
				}
				got := b.priceFor(take, asked)
				if got != asked {
					t.Fatalf("%s: a taker that computed %d was quoted %d", side, asked, got)
				}
				b.rest()
				b.sell(take, take, got, "x")
				total, moved = total+got, moved+take
			}
			exact := client.ProportionalBtc(sats, moved, atoms)
			if side == "sell" && total < exact || side == "buy" && total > exact {
				t.Fatalf("%s: %d atoms for %d sats, the quote says %d", side, moved, total, exact)
			}
			if b.priceFor(atoms/2, 1) != b.price(atoms/2) {
				t.Fatal("a taker named its own price")
			}
			if r.bad != "" {
				t.Fatal(r.bad)
			}
		}
	}
}

func TestCrossBookHidesDust(t *testing.T) {
	b, r := testBook(t, "sell", 1_000_000, 100_000)
	min := b.minFill()
	if err := b.take(min - 1); err == nil {
		t.Fatal("a slice below min_fill was reserved")
	}
	take := 1_000_000 - min/2
	if err := b.take(take); err != nil {
		t.Fatal(err)
	}
	b.rest()
	if r.base != 0 {
		t.Fatal("a remainder nobody can settle rests")
	}
	b.sell(take, take, b.price(take), "x")
	if !b.done() {
		t.Fatal("an offer with only dust left is not done")
	}
}
