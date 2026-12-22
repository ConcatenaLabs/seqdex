package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/settler"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/watcher"
	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"
)

func asset(b byte) string { return hex.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

// crossing is two covenant offers of one market that cross at one price: one
// selling size of x for as much y, the other selling as much y for x. who
// names each side's maker: its refund key and payout program.
func crossing(n int, x, y string, size uint64, whoA, whoB byte) []*seqobv1.Offer {
	side := func(dir seqobv1.TradeDir, sells, wants string, who byte, vout uint32) *seqobv1.Offer {
		return &seqobv1.Offer{
			OfferId: fmt.Sprintf("o%d-%d", n, vout), TradeDir: dir, OfferAsset: sells, WantAsset: wants,
			OfferAmount: size, WantAmount: size, BaseAmount: size,
			Settlement: &seqobv1.Offer_Covenant{Covenant: &seqobv1.CovenantTerms{
				CovenantTxid: fmt.Sprintf("%064x", n+1), CovenantVout: vout, AssetA: sells, AssetB: wants,
				RateNum: 1, RateDen: 1, MinLot: 1, ExpiryLocktime: 400, MakerProgVer: 1,
				MakerProg: bytes.Repeat([]byte{who}, 32), MakerX: bytes.Repeat([]byte{who + 0x40}, 32), InternalKey: covenant.NUMS[:],
			}},
		}
	}
	return []*seqobv1.Offer{
		side(seqobv1.TradeDir_TRADE_DIR_SELL, x, y, whoA, 0),
		side(seqobv1.TradeDir_TRADE_DIR_BUY, y, x, whoB, 1),
	}
}

// echoView shows every covenant unspent, as its terms say, holding size.
type echoView struct{ size uint64 }

func (v echoView) Inspect(_ string, _ uint32, spk, assetA string) (watcher.CovState, error) {
	return watcher.CovState{Unspent: true, Value: v.size, SPKHex: spk, AssetDisplay: assetA}, nil
}

// feeAssembler stands in for the node wallet: each joint fill it assembles
// pays fee.
type feeAssembler struct {
	fee       uint64
	assembled int
}

func (a *feeAssembler) Assemble(s *settler.Settlement) (string, error) {
	a.assembled++
	tx := transaction.NewTx(2)
	for _, in := range []settler.UTXO{s.In0, s.In1} {
		h, err := elementsutil.TxIDToBytes(in.Txid)
		if err != nil {
			return "", err
		}
		tx.AddInput(transaction.NewTxInput(h, in.Vout))
	}
	v, _ := elementsutil.ValueToBytes(a.fee)
	tx.AddOutput(transaction.NewTxOutput(append([]byte{0x01}, bytes.Repeat([]byte{0xee}, 32)...), v, []byte{}))
	return tx.ToHex()
}

type sentBroadcaster struct{ sent int }

func (b *sentBroadcaster) Broadcast(string) (string, error) {
	b.sent++
	return fmt.Sprintf("tx%d", b.sent), nil
}

// rig is a settler loop over a relay serving one book per market, a chain that
// shows every covenant funded, and a wallet whose joint fills pay 5000.
type rig struct {
	loop *settlerLoop
	asm  *feeAssembler
	sent *sentBroadcaster
	now  time.Time
}

func newRig(t *testing.T, books map[string][]*seqobv1.Offer, size uint64, budget uint64) *rig {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/") // v1/market/{base}/{quote}/orderbook
		if len(parts) != 5 {
			http.NotFound(w, r)
			return
		}
		b, err := protojson.Marshal(&seqobv1.PublicBook{Offers: books[parts[2]+"/"+parts[3]]})
		if err != nil {
			t.Error(err)
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	r := &rig{asm: &feeAssembler{fee: 5000}, sent: &sentBroadcaster{}, now: time.Unix(1_800_000_000, 0)}
	fb := &settler.FeeBudget{Limit: budget, Window: time.Hour, Now: func() time.Time { return r.now }}
	r.loop = &settlerLoop{
		relay: srv.URL, view: echoView{size: size}, asm: r.asm,
		bc:   settler.BudgetBroadcaster{Next: r.sent, Budget: fb},
		http: srv.Client(), settled: map[string]time.Time{},
		budget: fb, fee: 5000, feeAsset: asset(0xee), minCross: 5000,
	}
	for m := range books {
		p := strings.SplitN(m, "/", 2)
		r.loop.markets = append(r.loop.markets, pair{base: p[0], quote: p[1]})
	}
	return r
}

func (r *rig) tick(t *testing.T) int {
	t.Helper()
	n, err := r.loop.tick()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// One party on both sides of a cross is credited both sides back, so the cross
// costs it nothing and the settler a fee. Such a pair is no candidate, whether
// the two orders share a refund key or a payout program; two makers' orders at
// the same terms are settled.
func TestSettlerLeavesAMakersCrossWithItself(t *testing.T) {
	x, y := asset(0x11), asset(0x22)
	self := crossing(0, x, y, 1_000_000, 7, 7)
	r := newRig(t, map[string][]*seqobv1.Offer{"x/y": self}, 1_000_000, 0)
	if n := r.tick(t); n != 0 || r.asm.assembled != 0 || r.sent.sent != 0 {
		t.Fatalf("a self-cross: %d settled, %d assembled, %d broadcast", n, r.asm.assembled, r.sent.sent)
	}
	// The same refund key under two payout programs, and the reverse.
	for name, mut := range map[string]func(a, b *seqobv1.CovenantTerms){
		"one refund key":     func(a, b *seqobv1.CovenantTerms) { b.MakerProg = bytes.Repeat([]byte{9}, 32) },
		"one payout program": func(a, b *seqobv1.CovenantTerms) { b.MakerX = bytes.Repeat([]byte{9}, 32) },
	} {
		pairOf := crossing(0, x, y, 1_000_000, 7, 7)
		mut(pairOf[0].GetCovenant(), pairOf[1].GetCovenant())
		if !sameMaker(pairOf[0].GetCovenant(), pairOf[1].GetCovenant()) {
			t.Fatalf("%s: not read as one maker", name)
		}
		r := newRig(t, map[string][]*seqobv1.Offer{"x/y": pairOf}, 1_000_000, 0)
		if n := r.tick(t); n != 0 || r.sent.sent != 0 {
			t.Fatalf("%s: %d settled", name, n)
		}
	}
	two := newRig(t, map[string][]*seqobv1.Offer{"x/y": crossing(0, x, y, 1_000_000, 7, 8)}, 1_000_000, 0)
	if n := two.tick(t); n != 1 || two.sent.sent != 1 {
		t.Fatalf("two makers' cross: %d settled, %d broadcast", n, two.sent.sent)
	}
}

// Many crosses, each of two makers: the settler pays for as many as its budget
// allows in the window and no more, assembles nothing it cannot pay for, and
// takes up the rest as the window moves on.
func TestSettlerSpendsNoMoreThanItsFeeBudget(t *testing.T) {
	books := map[string][]*seqobv1.Offer{}
	for i := 0; i < 7; i++ {
		m := fmt.Sprintf("x%d/y", i)
		books[m] = crossing(i, asset(byte(0x10+i)), asset(0x99), 1_000_000, byte(1+2*i), byte(2+2*i))
	}
	// 12,000 an hour pays two joint fills of 5000, and not a third.
	r := newRig(t, books, 1_000_000, 12_000)
	if n := r.tick(t); n != 2 || r.sent.sent != 2 || r.asm.assembled != 2 {
		t.Fatalf("first pass: %d settled, %d assembled, %d broadcast", n, r.asm.assembled, r.sent.sent)
	}
	for i := 0; i < 3; i++ {
		r.now = r.now.Add(10 * time.Minute)
		if n := r.tick(t); n != 0 {
			t.Fatalf("pass %d within the hour: %d settled", i, n)
		}
	}
	if r.sent.sent != 2 || r.asm.assembled != 2 {
		t.Fatalf("within the hour: %d assembled, %d broadcast", r.asm.assembled, r.sent.sent)
	}
	// An hour after the first two, two more; and so on until none is left.
	r.now = time.Unix(1_800_000_000, 0).Add(time.Hour)
	if n := r.tick(t); n != 2 || r.sent.sent != 4 {
		t.Fatalf("the next window: %d settled, %d broadcast in all", n, r.sent.sent)
	}
	r.now = r.now.Add(time.Hour)
	if n := r.tick(t); n != 2 {
		t.Fatalf("the third window: %d settled", n)
	}
	r.now = r.now.Add(time.Hour)
	if n := r.tick(t); n != 1 || r.sent.sent != 7 {
		t.Fatalf("the last cross: %d settled, %d broadcast in all", n, r.sent.sent)
	}
	// Without a budget all seven settle at once.
	free := newRig(t, books, 1_000_000, 0)
	if n := free.tick(t); n != 7 {
		t.Fatalf("no budget: %d settled", n)
	}
	// A joint fill that pays more than it was set to is counted at what it pays.
	dear := newRig(t, books, 1_000_000, 12_000)
	dear.asm.fee = 7000
	if n := dear.tick(t); n != 1 || dear.sent.sent != 1 {
		t.Fatalf("joint fills paying 7000: %d settled, %d broadcast", n, dear.sent.sent)
	}
}

// A cross of the fee asset that moves less of it than the floor costs more to
// settle than it is worth: it is left. One at the floor is settled, and so is a
// cross of two other assets, which cannot be weighed.
func TestSettlerLeavesACrossBelowTheFloor(t *testing.T) {
	fee, y := asset(0xee), asset(0x22)
	for _, c := range []struct {
		name  string
		x     string
		size  uint64
		swap  bool
		wants int
	}{
		{"the fee asset sold, one atom under the floor", fee, 4999, false, 0},
		{"the fee asset sold, at the floor", fee, 5000, false, 1},
		{"the fee asset bought, one atom under the floor", fee, 4999, true, 0},
		{"the fee asset bought, at the floor", fee, 5000, true, 1},
		{"two other assets, one atom", asset(0x11), 1, false, 1},
	} {
		offers := crossing(0, c.x, y, c.size, 7, 8)
		if c.swap {
			offers = crossing(0, y, c.x, c.size, 7, 8)
		}
		r := newRig(t, map[string][]*seqobv1.Offer{"x/y": offers}, c.size, 0)
		if n := r.tick(t); n != c.wants || r.sent.sent != c.wants || r.asm.assembled != c.wants {
			t.Errorf("%s: %d settled, %d assembled", c.name, n, r.asm.assembled)
		}
	}
}
