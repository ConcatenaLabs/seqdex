package covenant

import (
	"fmt"
	"math"
	"math/big"
	"math/rand"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

func market() (base, quote [32]byte) {
	base[0], quote[0] = 1, 2
	return base, quote
}

func fillsByID(fills []Fill) map[string]Fill {
	m := map[string]Fill{}
	for _, f := range fills {
		m[f.ID] = f
	}
	return m
}

// gain is what a fill is credited beyond what it sells, in atoms of base and
// of quote at p: got less sold, each valued at the price.
func gain(f Fill, p Price) (inBase, inQuote *big.Rat) {
	u := func(v uint64) *big.Rat { return new(big.Rat).SetInt(new(big.Int).SetUint64(v)) }
	pr := p.Rat()
	q := new(big.Rat)
	if f.Ask {
		q.Sub(u(f.Got), new(big.Rat).Mul(u(f.Sold), pr))
	} else {
		q.Sub(new(big.Rat).Mul(u(f.Got), pr), u(f.Sold))
	}
	return new(big.Rat).Quo(q, pr), q
}

// A round bid of one quote atom, where a base atom is worth 100,000 of them,
// would be credited a whole base atom: 50 of them against an ask of 50 base
// would take 4,999,950 quote atoms from whoever funds the round. No such side
// fills, at any size that is not worth what it is credited.
func TestAllocateFillsNoSideForLessThanItIsCredited(t *testing.T) {
	base, quote := market()
	p := Price{Base: base, Quote: quote, N: 100_000, D: 1}
	limit := rat(100_000, 1)
	ask := Side{ID: "ask", Ask: true, Size: 50, Limit: limit, MinLot: 1}
	dust := func(size uint64) []Side {
		sides := []Side{ask}
		for i := 0; i < 50; i++ {
			sides = append(sides, Side{ID: fmt.Sprintf("dust%d", i), Size: size, Limit: limit, MinLot: 1, Seq: 1 + i})
		}
		return sides
	}
	// Nothing but dust on the bid side: the round has nothing to clear.
	if fills, sb, sq, err := Allocate(dust(1), p); err == nil || !strings.Contains(err.Error(), "no legal fill on one side") {
		t.Fatalf("one-atom bids cleared: %+v short %d/%d err %v", fills, sb, sq, err)
	}
	// Beside an honest bid the dust is skipped and the honest sides clear, the
	// round short by nothing.
	honest := Side{ID: "bid", Size: 3_000_000, Limit: limit, MinLot: 1, Seq: 99}
	fills, sb, sq, err := Allocate(append(dust(1), honest), p)
	if err != nil {
		t.Fatal(err)
	}
	got := fillsByID(fills)
	if len(fills) != 2 || got["ask"].Sold != 30 || got["ask"].Got != 3_000_000 || got["bid"].Sold != 3_000_000 || got["bid"].Got != 30 || sb != 0 || sq != 0 {
		t.Fatalf("fills %+v short %d/%d", fills, sb, sq)
	}
	// A bid of an atom over a base atom's worth is credited one base atom for
	// 100,000 of its quote and keeps the atom; it is not credited two.
	fills, sb, sq, err = Allocate(dust(100_001), p)
	if err != nil {
		t.Fatal(err)
	}
	if len(fills) != 51 || sb != 0 || sq != 0 {
		t.Fatalf("%d fills, short %d/%d", len(fills), sb, sq)
	}
	for _, f := range fills {
		if !f.Ask && (f.Sold != 100_000 || f.Got != 1) {
			t.Fatalf("bid filled %+v", f)
		}
	}
	// One that may only fill whole cannot leave the atom behind: it does not fill.
	whole := dust(100_001)
	for i := range whole[1:] {
		whole[1+i].MinLot = 100_001
	}
	if fills, _, _, err := Allocate(whole, p); err == nil {
		t.Fatalf("bids that must fill whole were credited two atoms for one: %+v", fills)
	}
	// Two atoms under an atom's worth gains two atoms: refused. One atom under
	// gains one: filled whole.
	for size, want := range map[uint64]bool{99_998: false, 99_999: true, 100_000: true, 199_998: false, 199_999: true} {
		fills, _, _, err := Allocate([]Side{ask, {ID: "b", Size: size, Limit: limit, MinLot: size, Seq: 1}}, p)
		if (err == nil) != want {
			t.Errorf("a bid of %d: fills %+v err %v, want filled %v", size, fills, err, want)
		}
	}
}

// The same where the quote atom is the dearer one: an ask of one base atom
// would be credited a whole quote atom.
func TestAllocateFillsNoAskForLessThanItIsCredited(t *testing.T) {
	base, quote := market()
	p := Price{Base: base, Quote: quote, N: 1, D: 100_000}
	limit := rat(1, 100_000)
	sides := []Side{{ID: "bid", Size: 50, Limit: limit, MinLot: 1}}
	for i := 0; i < 50; i++ {
		sides = append(sides, Side{ID: fmt.Sprintf("dust%d", i), Ask: true, Size: 1, Limit: limit, MinLot: 1, Seq: 1 + i})
	}
	if fills, _, _, err := Allocate(sides, p); err == nil {
		t.Fatalf("one-atom asks cleared: %+v", fills)
	}
	sides = append(sides, Side{ID: "ask", Ask: true, Size: 2_050_000, Limit: limit, MinLot: 1000, Seq: 99})
	fills, sb, sq, err := Allocate(sides, p)
	if err != nil {
		t.Fatal(err)
	}
	got := fillsByID(fills)
	if len(fills) != 2 || got["ask"].Sold != 2_000_000 || got["ask"].Got != 20 || !got["ask"].Ask || got["bid"].Sold != 20 || got["bid"].Got != 2_000_000 || sb != 0 || sq != 0 {
		t.Fatalf("fills %+v short %d/%d", fills, sb, sq)
	}
}

// A pool is held to the same bound on either side: it neither sells base for a
// quote atom worth far more, nor takes base in for nothing.
func TestAllocateHoldsPoolsToTheSameBound(t *testing.T) {
	base, quote := market()
	p := Price{Base: base, Quote: quote, N: 1, D: 100_000}
	limit := rat(1, 100_000)
	// The pool's ask lists 150,000 base, min_lot 1000: one quote atom buys
	// 100,000 of it, and the 50,000 over stay.
	fills, sb, sq, err := Allocate([]Side{
		{ID: "pool", Ask: true, Pool: true, Size: 150_000, Limit: limit, MinLot: 1000},
		{ID: "bid", Size: 7, Limit: limit, MinLot: 1, Seq: 1},
	}, p)
	if err != nil {
		t.Fatal(err)
	}
	got := fillsByID(fills)
	if got["pool"].Sold != 100_000 || got["pool"].Got != 1 || got["bid"].Sold != 1 || got["bid"].Got != 100_000 || sb != 0 || sq != 0 {
		t.Fatalf("fills %+v short %d/%d", fills, sb, sq)
	}
	// A pool's ask of less than a quote atom's worth does not fill.
	if fills, _, _, err := Allocate([]Side{
		{ID: "pool", Ask: true, Pool: true, Size: 99_998, Limit: limit, MinLot: 1000},
		{ID: "bid", Size: 7, Limit: limit, MinLot: 1, Seq: 1},
	}, p); err == nil {
		t.Fatalf("a pool sold %+v", fills)
	}
	// The pool's bid pays whole quote atoms and takes what each is worth.
	fills, sb, sq, err = Allocate([]Side{
		{ID: "ask", Ask: true, Size: 250_000, Limit: limit, MinLot: 1},
		{ID: "pool", Pool: true, Size: 3, Limit: limit, MinLot: 1000, Seq: 1},
	}, p)
	if err != nil {
		t.Fatal(err)
	}
	got = fillsByID(fills)
	if got["pool"].Sold != 2 || got["pool"].Got != 200_000 || got["ask"].Sold != 200_000 || got["ask"].Got != 2 || sb != 0 || sq != 0 {
		t.Fatalf("fills %+v short %d/%d", fills, sb, sq)
	}
}

// A pool side that cannot move its min_lot is skipped, not filled below it (its
// program would refuse the round), and a pool's bid pays the round's price for
// the base it takes, never more.
func TestAllocateFillsAPoolOnlyAsItsProgramAllows(t *testing.T) {
	base, quote := market()
	p := Price{Base: base, Quote: quote, N: 9, D: 10}
	fills, _, _, err := Allocate([]Side{
		{ID: "thin", Ask: true, Pool: true, Size: 999, Limit: rat(9, 10), MinLot: 1000},
		{ID: "ask", Ask: true, Size: 200_000, Limit: rat(9, 10), MinLot: 1000, Seq: 1},
		{ID: "pool", Pool: true, Size: 95_000, Limit: rat(9, 10), MinLot: 1000, Seq: 2},
	}, p)
	if err != nil {
		t.Fatal(err)
	}
	got := fillsByID(fills)
	if _, ok := got["thin"]; ok {
		t.Fatalf("a pool side below its min_lot filled: %+v", fills)
	}
	// 95,000 quote pay for 105,555 base at 9/10, worth 94,999 quote.
	if got["pool"].Got != 105_555 || got["pool"].Sold != 94_999 || got["ask"].Sold != 105_555 {
		t.Fatalf("fills %+v", fills)
	}
}

// overpays and the shortfall bound, at the edges of their arithmetic.
func TestRoundingBounds(t *testing.T) {
	for _, c := range []struct {
		sold, got, n, d uint64
		want            bool
	}{
		{1, 1, 1, 100_000, true},       // one atom credited an atom worth 100,000
		{99_998, 1, 1, 100_000, true},  // two atoms under its worth
		{99_999, 1, 1, 100_000, false}, // one atom under
		{100_000, 1, 1, 100_000, false},
		{5_000_000, 4_347_827, 20, 23, false}, // a whole fill at 23/20: 1.05 atoms over
		{10, 23, 23, 10, false},               // credited in the cheaper asset
		{10, 9, 1, 1, false},                  // credited less than it sells
		{math.MaxUint64, math.MaxUint64, 1, 1, false},
		{math.MaxUint64 - 1, math.MaxUint64, math.MaxUint64, math.MaxUint64, false},
		{1, math.MaxUint64, math.MaxUint64, 1, false},
		{1, math.MaxUint64, 1, math.MaxUint64, true},
	} {
		if got := overpays(c.sold, c.got, c.n, c.d); got != c.want {
			t.Errorf("overpays(%d, %d, %d, %d) = %v", c.sold, c.got, c.n, c.d, got)
		}
	}
	base, quote := market()
	for _, c := range []struct {
		n, d, sb, sq uint64
		sides        int
		ok           bool
	}{
		{23, 20, 0, 4, 2, true},
		{23, 20, 0, 5, 2, false},
		{23, 20, 3, 0, 2, true},         // 3.45 quote atoms
		{23, 20, 4, 0, 2, false},        // 4.6
		{100_000, 1, 0, 100, 50, true},  // the cheaper asset is quote
		{100_000, 1, 0, 101, 50, false}, //
		{100_000, 1, 1, 0, 50, false},   // a base atom is 100,000 of them
		{1, 100_000, 100, 0, 50, true},  // the cheaper asset is base
		{1, 100_000, 0, 1, 50, false},   //
		{1, 1, 0, 0, 0, true},
		{1, 1, 1, 0, 0, false},
		{math.MaxUint64, 1, math.MaxUint64, math.MaxUint64, 1, false},
	} {
		err := Price{Base: base, Quote: quote, N: c.n, D: c.d}.checkShortfall(c.sb, c.sq, c.sides)
		if (err == nil) != c.ok {
			t.Errorf("at %d/%d short %d/%d over %d sides: %v", c.n, c.d, c.sb, c.sq, c.sides, err)
		}
	}
}

// randomBook is a book of orders and pool sides of every size, from single
// atoms up, with limits near the price so that most of it crosses.
func randomBook(r *rand.Rand, p Price, pools bool) []Side {
	near := func(up bool) *big.Rat {
		f := big.NewRat(int64(1000+r.Intn(300)), 1000)
		if !up {
			f.Inv(f)
		}
		return f.Mul(f, p.Rat())
	}
	size := func() uint64 {
		switch r.Intn(5) {
		case 0:
			return uint64(1 + r.Intn(3))
		case 1:
			return uint64(1 + r.Intn(300))
		case 2:
			return uint64(1 + r.Intn(300_000))
		default:
			return uint64(1 + r.Intn(2_000_000_000))
		}
	}
	var sides []Side
	for i, n := 0, 2+r.Intn(10); i < n; i++ {
		s := Side{ID: fmt.Sprintf("s%d", i), Ask: r.Intn(2) == 0, Size: size(), Seq: i}
		s.Limit = near(!s.Ask)
		if r.Intn(3) == 0 {
			s.Limit = near(s.Ask)
		}
		switch r.Intn(3) {
		case 0:
			s.MinLot = 1
		case 1:
			s.MinLot = 1 + s.Size/uint64(2+r.Intn(8))
		default:
			s.MinLot = size()
		}
		s.Pool = pools && r.Intn(4) == 0
		sides = append(sides, s)
	}
	return sides
}

// randomPrice draws from every regime: near parity, either asset the dearer by
// a little or by many orders of magnitude, and terms that share no factor.
func randomPrice(r *rand.Rand) (n, d uint64) {
	big := func() uint64 { return uint64(1 + r.Intn(1_000_000_000)) }
	small := func() uint64 { return uint64(1 + r.Intn(40)) }
	switch r.Intn(6) {
	case 0:
		return small(), small()
	case 1:
		return big(), small()
	case 2:
		return small(), big()
	case 3:
		return big(), big()
	case 4:
		return uint64(2 + r.Intn(3)), 1
	default:
		return 1, uint64(2 + r.Intn(3))
	}
}

// Whatever the book and the price, every fill Allocate returns is one its side
// may take, the round exchanges each atom of the dearer asset for one, and no
// side gains two atoms of the cheaper asset or more: the round is short by
// under two such atoms a side, however many sides sell dust.
func TestAllocateNeverOverpaysASide(t *testing.T) {
	base, quote := market()
	r := rand.New(rand.NewSource(20261222))
	two := big.NewRat(roundingAtoms, 1)
	cleared := 0
	for it := 0; it < 60_000; it++ {
		n, d := randomPrice(r)
		p := Price{Base: base, Quote: quote, N: n, D: d}
		sides := randomBook(r, p, it%2 == 0)
		fills, sb, sq, err := Allocate(sides, p)
		if err != nil {
			continue
		}
		cleared++
		byID := map[string]Side{}
		for _, s := range sides {
			byID[s.ID] = s
		}
		var baseIn, baseOut, quoteIn, quoteOut uint64
		seen := map[string]bool{}
		for _, f := range fills {
			s := byID[f.ID]
			if seen[f.ID] || f.Ask != s.Ask || f.Pool != s.Pool {
				t.Fatalf("at %d/%d: fill %+v of side %+v", n, d, f, s)
			}
			seen[f.ID] = true
			if f.Sold > s.Size || f.Got == 0 {
				t.Fatalf("at %d/%d: fill %+v of side %+v", n, d, f, s)
			}
			moved := f.Sold // the base a pool's fill moves
			if !f.Ask {
				moved = f.Got
			}
			switch {
			case s.Pool && moved < s.MinLot:
				t.Fatalf("at %d/%d: pool fill %+v moves under min_lot %d", n, d, f, s.MinLot)
			case !s.Pool && (f.Sold < s.MinLot || (f.Sold < s.Size && s.Size-f.Sold < s.MinLot)):
				t.Fatalf("at %d/%d: fill %+v breaks min_lot %d of %d", n, d, f, s.MinLot, s.Size)
			}
			if !s.Pool {
				// An order is credited exactly the ceiling of what it sells.
				num, den := n, d
				if !f.Ask {
					num, den = d, n
				}
				if want, err := ceilMulDiv(f.Sold, num, den); err != nil || want != f.Got {
					t.Fatalf("at %d/%d: order fill %+v is not credited ceil = %d (%v)", n, d, f, want, err)
				}
			}
			gb, gq := gain(f, p)
			if gb.Cmp(two) >= 0 || gq.Cmp(two) >= 0 {
				t.Fatalf("at %d/%d: fill %+v gains %s base atoms and %s quote atoms", n, d, f, gb.FloatString(3), gq.FloatString(3))
			}
			if s.Pool && (gb.Sign() < 0 || gq.Sign() < 0) {
				t.Fatalf("at %d/%d: pool fill %+v is paid under the round's price", n, d, f)
			}
			if f.Ask {
				baseIn, quoteOut = baseIn+f.Sold, quoteOut+f.Got
			} else {
				quoteIn, baseOut = quoteIn+f.Sold, baseOut+f.Got
			}
		}
		wantSB, wantSQ := uint64(0), uint64(0)
		if baseOut > baseIn {
			wantSB = baseOut - baseIn
		}
		if quoteOut > quoteIn {
			wantSQ = quoteOut - quoteIn
		}
		if sb != wantSB || sq != wantSQ {
			t.Fatalf("at %d/%d: shortfall %d/%d, the fills make %d/%d", n, d, sb, sq, wantSB, wantSQ)
		}
		// One asset changes hands atom for atom, the dearer one wherever its atom
		// is worth two of the other or more; only the other is short.
		if d/2 >= n && (quoteIn != quoteOut || sq != 0) || d/2 < n && (baseIn != baseOut || sb != 0) {
			t.Fatalf("at %d/%d: base %d in %d out, quote %d in %d out", n, d, baseIn, baseOut, quoteIn, quoteOut)
		}
		if err := p.checkShortfall(sb, sq, len(fills)); err != nil {
			t.Fatalf("%v", err)
		}
		if cheap := sb + sq; cheap >= uint64(roundingAtoms*len(fills)) {
			t.Fatalf("at %d/%d: short %d/%d over %d fills", n, d, sb, sq, len(fills))
		}
	}
	if cleared < 5_000 {
		t.Fatalf("only %d books cleared: the test checks too little", cleared)
	}
}

// book is a market of real round orders and pools, and the sides they make as
// the round command reads them.
type book struct {
	base, quote [32]byte
	orders      []RoundOrder
	orderCoins  []RoundCoin
	pools       []SimPool
	poolCoins   [][2]RoundCoin
	sides       []Side
	clearer     *btcec.PrivateKey
}

func newBook(t testing.TB) *book {
	t.Helper()
	b := &book{}
	b.base, b.quote = market()
	b.clearer, _ = btcec.NewPrivateKey()
	return b
}

func (b *book) key() (k [32]byte) {
	copy(k[:], schnorr.SerializePubKey(b.clearer.PubKey()))
	return k
}

func txidOf(i int) string { return fmt.Sprintf("%064x", i+1) }

// order adds a round order selling size of base (ask) or of quote at the limit
// n/d, quote per base.
func (b *book) order(t testing.TB, ask bool, size, minLot, n, d uint64) {
	t.Helper()
	o := RoundOrder{AssetA: b.quote, AssetB: b.base, LimitNum: d, LimitDen: n, MinLot: minLot,
		MakerScript: []byte{0x51, 0x20, byte(len(b.orders))}, Expiry: 100, RefundKey: b.key(), Clearer: b.key()}
	if ask {
		o.AssetA, o.AssetB, o.LimitNum, o.LimitDen = b.base, b.quote, n, d
	}
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	spk, err := o.Script()
	if err != nil {
		t.Fatal(err)
	}
	k := len(b.orders)
	b.orders = append(b.orders, o)
	b.orderCoins = append(b.orderCoins, RoundCoin{Txid: txidOf(k), Asset: o.AssetA, Value: size, Script: spk})
	b.sides = append(b.sides, Side{ID: fmt.Sprintf("order:%d", k), Ask: ask, Size: size, MinLot: minLot, Seq: k,
		Limit: new(big.Rat).SetFrac(new(big.Int).SetUint64(n), new(big.Int).SetUint64(d))})
}

// pool adds a pool holding x of base and y of quote.
func (b *book) pool(t testing.TB, p SimPool, x, y uint64) {
	t.Helper()
	p.Base, p.Quote, p.MakerKey = b.base, b.quote, b.key()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	spk, err := p.Script()
	if err != nil {
		t.Fatal(err)
	}
	i := len(b.pools)
	b.pools = append(b.pools, p)
	b.poolCoins = append(b.poolCoins, [2]RoundCoin{
		{Txid: txidOf(1000 + i), Vout: 0, Asset: p.Base, Value: x, Script: spk},
		{Txid: txidOf(1000 + i), Vout: 1, Asset: p.Quote, Value: y, Script: spk}})
	rt := func(n, d uint64) *big.Rat {
		return new(big.Rat).SetFrac(new(big.Int).SetUint64(n), new(big.Int).SetUint64(d))
	}
	ab, bq := p.Depth(x, y)
	if ab > 0 {
		b.sides = append(b.sides, Side{ID: fmt.Sprintf("pool:%d:ask", i), Ask: true, Size: ab, Limit: rt(p.AskNum, p.AskDen), MinLot: p.MinLot, Pool: true, Seq: 1_000_000 + i})
	}
	if bq > 0 {
		b.sides = append(b.sides, Side{ID: fmt.Sprintf("pool:%d:bid", i), Size: bq, Limit: rt(p.BidNum, p.BidDen), MinLot: p.MinLot, Pool: true, Seq: 1_000_000 + i})
	}
}

// round is the round the fills make, funded with gap atoms of each asset.
func (b *book) round(t testing.TB, p Price, fills []Fill, gap uint64) Round {
	t.Helper()
	var fee [32]byte
	fee[0] = 3
	r := Round{Price: p, ChangeScript: []byte{0x51}, FeeAsset: fee, Fee: 1000}
	for _, f := range fills {
		var k, i int
		var side string
		if _, err := fmt.Sscanf(f.ID, "order:%d", &k); err == nil && !f.Pool {
			r.Orders = append(r.Orders, RoundTake{Order: b.orders[k], Coin: b.orderCoins[k], Filled: f.Sold})
			continue
		}
		if _, err := fmt.Sscanf(f.ID, "pool:%d:%s", &i, &side); err != nil {
			t.Fatalf("fill %s", f.ID)
		}
		rp := RoundPool{Pool: b.pools[i], BaseCoin: b.poolCoins[i][0], QuoteCoin: b.poolCoins[i][1]}
		if f.Ask {
			rp.Sell, rp.Base, rp.Quote = true, f.Sold, f.Got
		} else {
			rp.Base, rp.Quote = f.Got, f.Sold
		}
		r.Pools = append(r.Pools, rp)
	}
	r.Funding = []RoundCoin{
		{Txid: txidOf(5000), Asset: fee, Value: 1000, Script: []byte{0x51}},
		{Txid: txidOf(5001), Asset: b.base, Value: gap, Script: []byte{0x51}},
		{Txid: txidOf(5002), Asset: b.quote, Value: gap, Script: []byte{0x51}},
	}
	return r
}

// The dust book as a round: an ask of 50 base and 50 one-atom bids at 100,000
// quote a base atom. Allocate clears none of it; and a round that fills them
// anyway, which each order's own program accepts, is refused before it has a
// digest to sign, whatever coins stand ready to fund it.
func TestBuildRoundRefusesToFundTheRoundingOfDust(t *testing.T) {
	b := newBook(t)
	b.order(t, true, 50, 1, 100_000, 1)
	for i := 0; i < 50; i++ {
		b.order(t, false, 1, 1, 100_000, 1)
	}
	p := Price{Base: b.base, Quote: b.quote, N: 100_000, D: 1}
	if got, ok, err := ClearPrice(b.sides, b.base, b.quote); err != nil || !ok || got != p {
		t.Fatalf("price %+v ok %v err %v", got, ok, err)
	}
	if fills, _, _, err := Allocate(b.sides, p); err == nil {
		t.Fatalf("the dust round cleared: %+v", fills)
	}
	// Every side whole, as the allocation once had it.
	var fills []Fill
	for k, s := range b.sides {
		f := Fill{ID: s.ID, Ask: s.Ask, Sold: s.Size, Got: 1}
		if s.Ask {
			f.Got = 5_000_000
		}
		fills = append(fills, f)
		// Each order's program accepts its part of it.
		if c, err := b.orders[k].Credit(s.Size, p); err != nil || c != f.Got {
			t.Fatalf("order %d: credit %d err %v", k, c, err)
		}
	}
	_, err := BuildRound(b.round(t, p, fills, 10_000_000), [32]byte{7})
	if err == nil || !strings.Contains(err.Error(), "the round is short 0 of base and 4999950 of quote") {
		t.Fatalf("the dust round was laid out: %v", err)
	}
	// One honest bid in place of the dust, and the same round is laid out.
	h := newBook(t)
	h.order(t, true, 50, 1, 100_000, 1)
	h.order(t, false, 5_000_000, 1, 100_000, 1)
	hf, sb, sq, err := Allocate(h.sides, p)
	if err != nil || sb != 0 || sq != 0 {
		t.Fatalf("fills %+v short %d/%d err %v", hf, sb, sq, err)
	}
	if _, err := BuildRound(h.round(t, p, hf, 0), [32]byte{7}); err != nil {
		t.Fatal(err)
	}
}

// A round naming a pool of another market is refused: its coins could not be
// valued at the round's price.
func TestBuildRoundRefusesAPoolOfAnotherMarket(t *testing.T) {
	b := newBook(t)
	b.order(t, true, 4_000_000, 1000, 1, 1)
	b.order(t, false, 5_000_000, 1000, 5, 4)
	b.pool(t, SimPool{BidNum: 9, BidDen: 10, AskNum: 11, AskDen: 10, MinLot: 1000, ReserveBase: 5000, ReserveQuote: 5000}, 500_000, 500_000)
	p := Price{Base: b.base, Quote: b.quote, N: 23, D: 20}
	fills, _, _, err := Allocate(b.sides, p)
	if err != nil {
		t.Fatal(err)
	}
	r := b.round(t, p, fills, 1000)
	if len(r.Pools) != 1 {
		t.Fatalf("fills %+v", fills)
	}
	if _, err := BuildRound(r, [32]byte{7}); err != nil {
		t.Fatal(err)
	}
	r.Pools[0].Pool.Quote[5] ^= 1
	if _, err := BuildRound(r, [32]byte{7}); err == nil || !strings.Contains(err.Error(), "not of the round's market") {
		t.Fatalf("a pool of another market: %v", err)
	}
}

// Whatever orders and pools a book holds, at whatever price it clears, the
// round Allocate makes is one every order's and pool's program accepts, and a
// clearer holding two atoms of each asset per side can fund it.
func TestAllocatedRoundsLayOut(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	laid, pooled := 0, 0
	for it := 0; it < 500; it++ {
		b := newBook(t)
		n, d := randomPrice(r)
		at := Price{Base: b.base, Quote: b.quote, N: n, D: d}
		// Limits as fractions of the price, with terms that fit 64 bits.
		lim := func(up bool) (uint64, uint64) {
			k := uint64(100 + r.Intn(30))
			if up {
				return n * k, d * 100
			}
			return n * 100, d * k
		}
		size := func() uint64 {
			switch r.Intn(4) {
			case 0:
				return uint64(1 + r.Intn(5))
			case 1:
				return uint64(1 + r.Intn(5000))
			default:
				return uint64(1 + r.Intn(1_000_000_000))
			}
		}
		for i, m := 0, 2+r.Intn(6); i < m; i++ {
			ask := r.Intn(2) == 0
			ln, ld := lim(!ask)
			s := size()
			lot := uint64(1)
			if r.Intn(2) == 0 {
				lot = 1 + s/uint64(2+r.Intn(6))
			}
			b.order(t, ask, s, lot, ln, ld)
		}
		for i, m := 0, r.Intn(3); i < m; i++ {
			bn, bd := lim(false)
			an, ad := lim(true)
			b.pool(t, SimPool{BidNum: bn, BidDen: bd, AskNum: an, AskDen: ad, MinLot: uint64(1 + r.Intn(2000)),
				ReserveBase: uint64(1 + r.Intn(5000)), ReserveQuote: uint64(1 + r.Intn(5000))}, size(), size())
		}
		p, ok, err := ClearPrice(b.sides, b.base, b.quote)
		if err != nil || !ok {
			p = at
		}
		fills, sb, sq, err := Allocate(b.sides, p)
		if err != nil {
			continue
		}
		rd := b.round(t, p, fills, uint64(roundingAtoms*len(fills)))
		l, err := BuildRound(rd, [32]byte{7})
		if err != nil {
			t.Fatalf("book %d at %d/%d: fills %+v short %d/%d: %v", it, p.N, p.D, fills, sb, sq, err)
		}
		if len(l.Fills) != len(rd.Orders) || len(l.Moves) != len(rd.Pools) {
			t.Fatalf("book %d: %d fills and %d moves judged", it, len(l.Fills), len(l.Moves))
		}
		laid++
		if len(rd.Pools) > 0 {
			pooled++
		}
	}
	if laid < 100 || pooled < 20 {
		t.Fatalf("only %d rounds laid out, %d with a pool: the test checks too little", laid, pooled)
	}
}
