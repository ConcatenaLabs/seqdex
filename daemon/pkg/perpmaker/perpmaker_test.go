package perpmaker

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/ioutil"
	"math/big"
	"math/rand"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
)

const (
	usd   = int64(perpmath.USD)
	atoms = uint64(1_000_000) // one dollar of a 6 decimal settlement asset
	now0  = uint64(1_798_000_000)
	nvda  = 8
)

var (
	maker   = key(0x4d)
	genesis = key(0xee)
)

func key(n byte) (k [32]byte) {
	for j := range k {
		k[j] = n
	}
	return k
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got error %v, want %v", err, want)
	}
}

func equal(t *testing.T, got *big.Int, want int64) {
	t.Helper()
	if got == nil || got.Cmp(i(want)) != 0 {
		t.Fatalf("got %v, want %d", got, want)
	}
}

// fixture is a flat vault with $10,000 of collateral, a $50,000 reserve and a $5,000
// liquidation bond. Every market is open at $100, except BTC at $50,000.
func fixture(id byte) (perpmath.Vault, perpmath.VaultState, perpmath.Oracle) {
	v := perpmath.Vault{Domain: perpmath.Domain{Genesis: genesis, VaultID: key(id)}, SettleScale: 100, FeeBPS: 2, Total: 60_000 * atoms, LiquidationBond: 5_000 * atoms}
	s := perpmath.VaultState{Time: uint32(now0), Trader: 10_000 * atoms, Reserve: 50_000 * atoms}
	o := perpmath.Oracle{Feeds: map[int]perpmath.Feed{}}
	for m := 0; m < perpmath.MarketCount; m++ {
		o.Feeds[m] = perpmath.Feed{Mark: 100 * usd, TWAP: 100 * usd, Funding: i(0), Open: true}
	}
	o.Feeds[0] = perpmath.Feed{Mark: 50_000 * usd, TWAP: 50_000 * usd, Funding: i(0), Open: true}
	return v, s, o
}

func setTrader(v *perpmath.Vault, s *perpmath.VaultState, n uint64) {
	v.Total += n - s.Trader
	s.Trader = n
}

func hold(s *perpmath.VaultState, market int, q, price int64) {
	s.Positions = append(s.Positions, perpmath.Position{MarketID: market, Quantity: q, EntryPrice: price, EntryFunding: i(0)})
}

func setFeed(o perpmath.Oracle, market int, change func(*perpmath.Feed)) {
	f := o.Feeds[market]
	change(&f)
	o.Feeds[market] = f
}

func one(market int, delta, price int64, role perpmath.Role) perpmath.Step {
	return perpmath.Step{Time: uint32(now0), Fills: []perpmath.Fill{{MarketID: market, Delta: delta, Price: price, Role: role}}}
}

func admitErr(v perpmath.Vault, s perpmath.VaultState, o perpmath.Oracle, step perpmath.Step) error {
	_, _, err := Admit(v, s, o, step)
	return err
}

func TestSlack(t *testing.T) {
	equal(t, ReserveSlack(i(80), 1, 100), 0)
	equal(t, ReserveSlack(i(81), 1, 100), -5)
	equal(t, ReserveSlack(i(-1_000), 1, 100), 400)
	equal(t, BondSlack(i(1_000), 1, 100), 0)
	equal(t, BondSlack(i(1_001), 1, 100), -1)
	// Beyond 64 bits.
	if got := ReserveSlack(i(1), perpmath.MaxMoney, 100).String(); got != "15999999999999999995" {
		t.Fatal(got)
	}
	const scale = 1 << 62
	if ReserveSlack(i(0), 1, scale).Cmp(mul(i(4), i(scale))) != 0 || BondSlack(i(0), 1, scale).Cmp(mul(i(10), i(scale))) != 0 {
		t.Fatal("settlement scale overflow")
	}
	for _, scale := range []int64{0, -1} {
		if ReserveSlack(i(0), 1, scale) != nil || BondSlack(i(0), 1, scale) != nil {
			t.Fatalf("accepted settlement scale %d", scale)
		}
	}
}

func TestGrowth(t *testing.T) {
	for _, c := range [][3]int64{
		{0, 5, 5}, {0, -5, 5}, {3, 2, 2}, {-3, -2, 2}, {3, -2, 0}, {-3, 2, 0}, {3, -3, 0}, {-3, 3, 0},
		{3, -4, 1}, {3, -6, 3}, {3, -9, 6}, {-3, 9, 6},
	} {
		if got := growth(c[0], c[1]); got != c[2] {
			t.Errorf("growth(%d, %d) = %d", c[0], c[1], got)
		}
	}
}

func TestReserveCap(t *testing.T) {
	v, s, o := fixture(1)
	limit := 40_000 * usd // 80% of $50,000
	entry := one(1, usd, 100*usd, perpmath.Maker)
	s.RealizedPnL = limit
	wantErr(t, admitErr(v, s, o, entry), nil)
	s.RealizedPnL++
	wantErr(t, admitErr(v, s, o, entry), ErrReserveCap)

	// A close at the mark leaves a broken cap as it was. One at a price that pays
	// the trader more does not.
	hold(&s, 1, 2*usd, 100*usd)
	wantErr(t, admitErr(v, s, o, entry), ErrReserveCap)
	wantErr(t, admitErr(v, s, o, one(1, -usd, 100*usd, perpmath.Taker)), nil)
	wantErr(t, admitErr(v, s, o, one(1, -usd, 99*usd, perpmath.Taker)), nil)
	wantErr(t, admitErr(v, s, o, one(1, -usd, 100*usd+1, perpmath.Taker)), ErrReserveCap)
	// Within the cap the same close is fine.
	s.RealizedPnL = limit - 1
	wantErr(t, admitErr(v, s, o, one(1, -usd, 100*usd+1, perpmath.Taker)), nil)
	// Losses never count against the reserve.
	s.RealizedPnL = -usd
	wantErr(t, admitErr(v, s, o, entry), nil)
}

func TestNameCapHeadroom(t *testing.T) {
	v, s, o := fixture(1)
	hold(&s, nvda, 100, 100*usd)
	step := one(nvda, 100, 100*usd, perpmath.Maker)
	dust := 2*uint64(163_840*usd/v.SettleScale) + 1_000_000_000_000
	v.Total = perpmath.MaxMoney - v.LiquidationBond - dust
	s.Reserve = v.Total - s.Trader
	raw := mul(u(s.Trader), i(v.SettleScale))
	wantErr(t, v.Validate(s), nil)
	wantErr(t, nameCap(v, s, o, step, raw, ErrRefused), ErrRefused)
	v.Total++
	s.Reserve++
	wantErr(t, nameCap(v, s, o, step, raw, ErrRefused), ErrRefused)
	v.Total--
	s.Reserve--
	v.Aux = []perpmath.Collateral{{MarketID: 1, Balance: 1}}
	s.Aux = []perpmath.Auxiliary{{Balance: 1, LastPrice: 100 * usd}}
	wantErr(t, nameCap(v, s, o, step, raw, ErrRefused), ErrRefused)
}

func TestBondCap(t *testing.T) {
	v, s, o := fixture(1)
	limit := 50_000 * atoms // 10 times $5,000
	setTrader(&v, &s, limit)
	wantErr(t, admitErr(v, s, o, one(1, usd, 100*usd, perpmath.Maker)), nil)
	setTrader(&v, &s, limit+1)
	wantErr(t, admitErr(v, s, o, one(1, usd, 100*usd, perpmath.Maker)), ErrBondCap)
	// The fee comes out of the collateral first.
	wantErr(t, admitErr(v, s, o, one(1, usd, 100*usd, perpmath.Taker)), nil)
	setTrader(&v, &s, limit+20_001) // 2 bps of $100 is 20,000 atoms.
	wantErr(t, admitErr(v, s, o, one(1, usd, 100*usd, perpmath.Taker)), ErrBondCap)
	hold(&s, 1, usd, 100*usd)
	wantErr(t, admitErr(v, s, o, one(1, -usd, 100*usd, perpmath.Maker)), nil)

	// Collateral counts at its raw value, not its weighted one.
	v, s, o = fixture(1)
	setTrader(&v, &s, 0)
	v.Aux = []perpmath.Collateral{{MarketID: 3, Balance: uint64(500 * usd), InitialBPS: 5000, MaintenanceBPS: 6000}}
	s.Aux = []perpmath.Auxiliary{{Balance: uint64(500 * usd), LastPrice: usd}}
	wantErr(t, admitErr(v, s, o, one(1, usd, 100*usd, perpmath.Maker)), nil)
	setFeed(o, 3, func(f *perpmath.Feed) { f.Mark++ })
	wantErr(t, admitErr(v, s, o, one(1, usd, 100*usd, perpmath.Maker)), ErrBondCap)
}

func TestHalted(t *testing.T) {
	for _, open := range []bool{true, false} {
		for _, sign := range []int64{1, -1} {
			v, s, o := fixture(1)
			setFeed(o, nvda, func(f *perpmath.Feed) { f.Halted, f.Open = true, open })
			wantErr(t, admitErr(v, s, o, one(nvda, sign, 100*usd, perpmath.Taker)), perpmath.ErrHalted)
			hold(&s, nvda, 5_000_000*sign, 100*usd)
			for _, c := range []struct {
				delta int64
				want  error
			}{{1, perpmath.ErrHalted}, {-1, nil}, {-4_999_999, nil}, {-5_000_000, nil}, {-5_000_001, perpmath.ErrHalted}, {-10_000_000, perpmath.ErrHalted}} {
				// No collar binds a halted market.
				wantErr(t, admitErr(v, s, o, one(nvda, c.delta*sign, 120*usd, perpmath.Taker)), c.want)
			}
			// Another market still trades.
			wantErr(t, admitErr(v, s, o, one(1, usd, 100*usd, perpmath.Taker)), nil)
		}
	}
}

func TestSplitReversal(t *testing.T) {
	v, s, o := fixture(1)
	hold(&s, nvda, 100, 100*usd)
	step := one(nvda, -100, 100*usd, perpmath.Taker)
	step.Fills = append(step.Fills, step.Fills[0])
	before := cloneState(s)
	for _, open := range []bool{true, false} {
		setFeed(o, nvda, func(f *perpmath.Feed) { f.Open, f.Halted = open, true })
		wantErr(t, admitErr(v, s, o, step), perpmath.ErrHalted)
		setFeed(o, nvda, func(f *perpmath.Feed) { f.Halted = false })
		// 100 atoms at $100 add 1,000,000 USD atoms of short exposure.
		want := int64(50_000)
		if !open {
			want *= 2
		}
		next, margin, err := Admit(v, s, o, step)
		wantErr(t, err, nil)
		equal(t, margin, want)
		if got := held(next, nvda); got != -100 {
			t.Fatalf("position %d, want -100", got)
		}
		e := newEngine(t)
		wantErr(t, e.OpenVault(v, s), nil)
		p, err := e.BeginFill(FillRequest{VaultID: v.Domain.VaultID, Step: step}, o, now0)
		wantErr(t, err, nil)
		if p.Reserved != uint64(want/v.SettleScale) || len(p.Step.Fills) != 1 || p.Step.Fills[0].Delta != -200 {
			t.Fatalf("reserved %d for %+v", p.Reserved, p.Step.Fills)
		}
		wantErr(t, v.VerifyTransition(s, p.Next, o, p.Step, yes, yes), nil)
	}
	s.RealizedPnL = 40_000*usd + 1
	wantErr(t, admitErr(v, s, o, step), ErrReserveCap)
	s.RealizedPnL = 0
	if !reflect.DeepEqual(s, before) || step.Fills[0].Delta != -100 || step.Fills[1].Delta != -100 {
		t.Fatal("admission changed caller state or fills")
	}
	setTrader(&v, &s, 50_000*atoms+5)
	wantErr(t, admitErr(v, s, o, step), ErrBondCap)
}

func TestNetFills(t *testing.T) {
	v, s, o := fixture(1)
	hold(&s, nvda, 100, 100*usd)
	setFeed(o, nvda, func(f *perpmath.Feed) { f.Halted = true })
	step := one(nvda, -150, 100*usd, perpmath.Maker)
	step.Fills = append(step.Fills, step.Fills[0])
	step.Fills[1].Delta = 50
	next, margin, err := Admit(v, s, o, step)
	wantErr(t, err, nil)
	equal(t, margin, 0)
	if len(next.Positions) != 0 {
		t.Fatal(next.Positions)
	}
	for _, f := range []perpmath.Fill{
		{MarketID: nvda, Delta: 50, Price: 101 * usd, Role: perpmath.Maker},
		{MarketID: nvda, Delta: 50, Price: 100 * usd, Role: perpmath.Taker},
		{MarketID: nvda, Delta: 150, Price: 100 * usd, Role: perpmath.Maker},
		{MarketID: nvda, Delta: -perpmath.MaxQuantity, Price: 100 * usd, Role: perpmath.Maker},
	} {
		step.Fills[1] = f
		wantErr(t, admitErr(v, s, o, step), ErrRefused)
	}
}

func TestClosedSession(t *testing.T) {
	v, s, o := fixture(1)
	mark := 100*usd + 1 // The 5% collar rounds inward to [9500000001, 10500000001].
	setFeed(o, nvda, func(f *perpmath.Feed) { f.Mark, f.Open = mark, false })
	for _, c := range []struct {
		price int64
		want  error
	}{{9_500_000_000, perprelay.ErrCollar}, {9_500_000_001, nil}, {10_500_000_001, nil}, {10_500_000_002, perprelay.ErrCollar}} {
		wantErr(t, admitErr(v, s, o, one(nvda, 1_000_000, c.price, perpmath.Taker)), c.want)
	}
	// Closes keep to the collar too.
	hold(&s, nvda, 1_000_000, 100*usd)
	wantErr(t, admitErr(v, s, o, one(nvda, -1_000_000, 106*usd, perpmath.Taker)), perprelay.ErrCollar)

	// 100 units with a mark of $100. Collateral must cover the fee, the loss at the
	// mark and 10% of notional at the greater of fill and mark.
	for _, c := range []struct {
		delta, price int64
		need         uint64 // cents
	}{
		{100_000_000, 105 * usd, 210 + 50_000 + 105_000},
		{-100_000_000, 95 * usd, 190 + 50_000 + 100_000},
	} {
		v, s, o := fixture(1)
		setFeed(o, nvda, func(f *perpmath.Feed) { f.Open = false })
		need := c.need * atoms / 100
		setTrader(&v, &s, need)
		_, margin, err := Admit(v, s, o, one(nvda, c.delta, c.price, perpmath.Taker))
		wantErr(t, err, nil)
		if c.delta > 0 {
			equal(t, margin, 1_050*usd)
		} else {
			equal(t, margin, 1_000*usd)
		}
		setTrader(&v, &s, need-1)
		wantErr(t, admitErr(v, s, o, one(nvda, c.delta, c.price, perpmath.Taker)), ErrRefused)
	}
}

func TestAdmitRefusals(t *testing.T) {
	v, s, o := fixture(1)
	good := one(1, usd, 100*usd, perpmath.Taker)
	bad := v
	bad.Total++
	wantErr(t, admitErr(bad, s, o, good), ErrRefused)
	wantErr(t, admitErr(v, s, o, one(25, usd, 100*usd, perpmath.Taker)), ErrRefused)
	wantErr(t, admitErr(v, s, o, one(1, usd, 100*usd, 0)), ErrRefused)
	wantErr(t, admitErr(v, s, o, perpmath.Step{Time: s.Time}), ErrRefused)
	wantErr(t, admitErr(v, s, o, one(1, 10_000*usd, 100*usd, perpmath.Taker)), ErrRefused)
	setFeed(o, 1, func(f *perpmath.Feed) { f.Mark = perpmath.MaxPrice + 1 })
	wantErr(t, admitErr(v, s, o, good), ErrRefused)
	setFeed(o, 1, func(f *perpmath.Feed) { f.Mark, f.Open = 0, false })
	wantErr(t, admitErr(v, s, o, good), perprelay.ErrFeed)
	delete(o.Feeds, 1)
	wantErr(t, admitErr(v, s, o, good), perprelay.ErrFeed)
}

func quote(id byte, market uint8, side perprelay.Side, price, size int64) perprelay.PerpQuote {
	return perprelay.PerpQuote{Maker: maker, MarketID: market, Side: side, PriceE8: price, SizeAtoms: size, MaxIMRBPS: 10_000,
		SessionOpen: true, ExpiresAt: now0 + 60, QuoteID: key(id)}
}

// The expected hedge, bound and fee come from section 2.4 and 4.2 directly.
func TestCrossIdentityAndFee(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for market := 1; market < perpmath.MarketCount; market++ {
		m, err := perpmath.Lookup(market)
		wantErr(t, err, nil)
		scale := new(big.Int).Exp(i(10), i(int64(m.Decimals)), nil)
		for n := 0; n < 200; n++ {
			_, _, o := fixture(1)
			btc := (20_000+rng.Int63n(100_000))*usd + rng.Int63n(usd)
			setFeed(o, 0, func(f *perpmath.Feed) { f.Mark = btc })
			q := quote(1, uint8(market), perprelay.Bid, 1_000+rng.Int63n(usd), 1)
			if n%2 == 0 {
				q.Side = perprelay.Ask
			}
			q.PricedInBTC = true
			size := scale.Int64() + rng.Int63n(1_000*scale.Int64())
			fills, err := QuoteFills(q, size, o)
			wantErr(t, err, nil)
			a, b := fills[0], fills[1]
			if (a.Delta > 0) != (q.Side == perprelay.Ask) || (a.Delta > 0) == (b.Delta > 0) || b.MarketID != 0 || b.Price != btc {
				t.Fatal(fills)
			}
			// The USD leg is never worse for the maker than quoted, by under an atom.
			gap := sub(mul(i(a.Price), i(usd)), mul(i(q.PriceE8), i(btc)))
			if (q.Side == perprelay.Ask && gap.Sign() < 0) || (q.Side == perprelay.Bid && gap.Sign() > 0) || gap.CmpAbs(i(usd)) >= 0 {
				t.Fatal(gap)
			}
			// |q_0/10^8 + q_m/10^d * P_m/P_0| <= 0.5 * 10^-8
			units := new(big.Rat).SetFrac(i(a.Delta), scale)
			ratio := big.NewRat(a.Price, b.Price)
			residual := new(big.Rat).Add(big.NewRat(b.Delta, usd), new(big.Rat).Mul(units, ratio))
			half := big.NewRat(1, 2*usd)
			if new(big.Rat).Abs(residual).Cmp(half) > 0 {
				t.Fatal(residual)
			}
			// PnL of both legs at any later prices, in BTC, is that of the ratio.
			pm, p0 := 1+rng.Int63n(1_000_000*usd), 1+rng.Int63n(1_000_000*usd)
			legs := new(big.Rat).Mul(units, big.NewRat(pm-a.Price, 1))
			legs.Add(legs, new(big.Rat).Mul(big.NewRat(b.Delta, usd), big.NewRat(p0-b.Price, 1)))
			want := new(big.Rat).Mul(units, new(big.Rat).Sub(big.NewRat(pm, p0), ratio))
			want.Mul(want, big.NewRat(p0, 1))
			want.Add(want, new(big.Rat).Mul(residual, big.NewRat(p0-b.Price, 1)))
			if legs.Cmp(want) != 0 {
				t.Fatal(legs, want)
			}
			wantErr(t, CheckCross(perpmath.VaultState{}, fills), nil)
			wantErr(t, CheckCross(perpmath.VaultState{}, []perpmath.Fill{b, a}), nil)
			off := []perpmath.Fill{a, b}
			off[1].Delta++
			if off[1].Delta != 0 {
				wantErr(t, CheckCross(perpmath.VaultState{}, off), ErrHedge)
			}

			na, nb := ceilDiv(mul(i(abs64(a.Delta)), i(a.Price)), scale), ceilDiv(mul(i(abs64(b.Delta)), i(b.Price)), i(usd))
			if nb.Cmp(na) > 0 {
				na = nb
			}
			due := floorDiv(mul(floorDiv(na, i(100)), i(2)), i(10_000))
			fee, err := perpmath.Fee(fills, 100, 2)
			wantErr(t, err, nil)
			if fee.Cmp(due) != 0 {
				t.Fatal(fee, due)
			}
		}
	}
}

func TestCrossFeesByRole(t *testing.T) {
	v, s, o := fixture(1)
	// 10 ETH against 0.02 BTC, both $1,000, and then a BTC leg of $1,500.
	eth, btc := perpmath.Fill{MarketID: 1, Delta: 10 * usd, Price: 100 * usd}, perpmath.Fill{Delta: -2_000_000, Price: 50_000 * usd}
	for _, c := range []struct {
		eth, btc perpmath.Role
		delta    int64
		extra    bool
		fee      uint64
	}{
		{perpmath.Taker, perpmath.Taker, -2_000_000, false, 200_000},
		{perpmath.Taker, perpmath.Taker, -3_000_000, false, 300_000},
		{perpmath.Taker, perpmath.Maker, -3_000_000, false, 200_000},
		{perpmath.Maker, perpmath.Taker, -3_000_000, false, 300_000},
		{perpmath.Maker, perpmath.Maker, -3_000_000, false, 0},
		{perpmath.Taker, perpmath.Taker, 2_000_000, false, 400_000}, // same sign
		{perpmath.Taker, perpmath.Taker, -2_000_000, true, 420_000}, // third market
	} {
		eth.Role, btc.Role, btc.Delta = c.eth, c.btc, c.delta
		step := perpmath.Step{Time: s.Time, Fills: []perpmath.Fill{eth, btc}}
		if c.extra {
			step.Fills = append(step.Fills, perpmath.Fill{MarketID: 3, Delta: usd, Price: 100 * usd, Role: perpmath.Taker})
		}
		next, _, err := Admit(v, s, o, step)
		wantErr(t, err, nil)
		if next.Fees != c.fee || next.Trader != s.Trader-c.fee || next.Seq != 1 {
			t.Errorf("%+v: fee %d", c, next.Fees)
		}
	}
}

func TestCheckCross(t *testing.T) {
	eth := perpmath.Fill{MarketID: 1, Delta: 10 * usd, Price: 100 * usd, Role: perpmath.Taker}
	btc := perpmath.Fill{Delta: -2_000_000, Price: 50_000 * usd, Role: perpmath.Taker}
	flat := perpmath.VaultState{}
	with := func(f perpmath.Fill, change func(*perpmath.Fill)) perpmath.Fill { change(&f); return f }
	for name, fills := range map[string][]perpmath.Fill{
		"one leg":      {eth},
		"three legs":   {eth, btc, {MarketID: 3}},
		"no BTC":       {eth, with(eth, func(f *perpmath.Fill) { f.MarketID = 2 })},
		"only BTC":     {btc, btc},
		"same sign":    {eth, with(btc, func(f *perpmath.Fill) { f.Delta = 2_000_000 })},
		"zero base":    {with(eth, func(f *perpmath.Fill) { f.Delta = 0 }), btc},
		"zero BTC":     {eth, with(btc, func(f *perpmath.Fill) { f.Delta = 0 })},
		"over hedged":  {eth, with(btc, func(f *perpmath.Fill) { f.Delta-- })},
		"bad market":   {with(eth, func(f *perpmath.Fill) { f.MarketID = 99 }), btc},
		"bad quantity": {eth, with(btc, func(f *perpmath.Fill) { f.Delta = -perpmath.MaxQuantity - 1 })},
	} {
		if err := CheckCross(flat, fills); !errors.Is(err, ErrHedge) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// After the ratio has moved, the original quantities still close the trade.
	open := flat
	hold(&open, 0, -2_000_000, 50_000*usd)
	hold(&open, 1, 10*usd, 100*usd)
	closing := []perpmath.Fill{{MarketID: 1, Delta: -10 * usd, Price: 130 * usd, Role: perpmath.Taker}, {Delta: 2_000_000, Price: 50_000 * usd, Role: perpmath.Taker}}
	wantErr(t, CheckCross(open, closing), nil)
	wantErr(t, CheckCross(flat, closing), ErrHedge)
	closing[1].Delta++
	wantErr(t, CheckCross(open, closing), ErrHedge)
}

func TestCrossPrices(t *testing.T) {
	p, err := CrossPrices(1, Prices{99 * usd, 101 * usd}, Prices{49_999 * usd, 50_001 * usd})
	wantErr(t, err, nil)
	// floor(99e8/50001) and ceil(101e8/49999)
	if p != (Prices{197_996, 202_005}) {
		t.Fatal(p)
	}
	for _, c := range []struct {
		id        int
		base, btc Prices
	}{
		{0, Prices{1, 1}, Prices{1, 1}},
		{1, Prices{2, 1}, Prices{1, 1}},
		{1, Prices{1, 1}, Prices{perpmath.MaxPrice, perpmath.MaxPrice}},
		{1, Prices{perpmath.MaxPrice, perpmath.MaxPrice}, Prices{1, 1}},
	} {
		if _, err := CrossPrices(c.id, c.base, c.btc); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

func TestQuoteFillRefusals(t *testing.T) {
	_, _, o := fixture(1)
	q := quote(1, 1, perprelay.Ask, 100*usd, usd)
	_, err := QuoteFills(q, 0, o)
	if err == nil {
		t.Fatal("accepted an empty fill")
	}
	q.PricedInBTC = true
	q.PriceE8 = perpmath.MaxPrice
	_, err = QuoteFills(q, usd, o)
	wantErr(t, err, perprelay.ErrPrice)
	q.PriceE8, q.Side = 1, perprelay.Bid
	setFeed(o, 0, func(f *perpmath.Feed) { f.Mark = 1 })
	_, err = QuoteFills(q, usd, o)
	wantErr(t, err, perprelay.ErrPrice)
	delete(o.Feeds, 0)
	_, err = QuoteFills(q, usd, o)
	wantErr(t, err, perprelay.ErrFeed)
}

func hedgeParams() (p [perpmath.MarketCount]HedgeParams) {
	for j := range p {
		p[j] = HedgeParams{FullSkewQty: 1_000, MaxSkewBps: 50, Threshold: 100, MaxRebalanceStep: 250}
	}
	return p
}

func newEngine(t *testing.T) *Engine {
	t.Helper()
	e, err := NewEngine(Config{Genesis: genesis, Maker: maker, BudgetUSD: 150_000 * usd, Hedge: hedgeParams()})
	wantErr(t, err, nil)
	return e
}

func withVault(t *testing.T) (*Engine, [32]byte, perpmath.Oracle) {
	t.Helper()
	e := newEngine(t)
	v, s, o := fixture(1)
	wantErr(t, e.OpenVault(v, s), nil)
	return e, v.Domain.VaultID, o
}

func reserved(t *testing.T, e *Engine, id [32]byte, o perpmath.Oracle, now, want uint64) {
	t.Helper()
	got, free, err := e.Reserved(id, o, now)
	wantErr(t, err, nil)
	if got != want {
		t.Fatalf("%d atoms reserved, want %d", got, want)
	}
	_, s, err := e.Vault(id)
	wantErr(t, err, nil)
	if len(s.Positions) == 0 && s.RealizedPnL == 0 {
		equal(t, free, int64(s.Reserve-want))
	}
}

func yes([32]byte) bool { return true }

func signer([32]byte) ([64]byte, error) { return [64]byte{9}, nil }

func take(id [32]byte, quoteID byte, size int64) FillRequest {
	return FillRequest{VaultID: id, QuoteID: key(quoteID), Size: size, Step: perpmath.Step{Time: uint32(now0)}}
}

func TestEngineConfig(t *testing.T) {
	good := Config{Maker: maker, BudgetUSD: 1, Hedge: hedgeParams()}
	for _, change := range []func(*Config){
		func(c *Config) { c.Maker = [32]byte{} },
		func(c *Config) { c.BudgetUSD = 0 },
		func(c *Config) { c.Hedge[24].FullSkewQty = 0 },
		func(c *Config) { c.Hedge[0].MaxSkewBps = 10_000 },
		func(c *Config) { c.Hedge[0].MaxSkewBps = -1 },
		func(c *Config) { c.Hedge[0].Threshold = -1 },
		func(c *Config) { c.Hedge[0].MaxRebalanceStep = 0 },
		func(c *Config) { c.Hedge[0].MaxRebalanceStep = perpmath.MaxQuantity + 1 },
	} {
		c := good
		change(&c)
		_, err := NewEngine(c)
		wantErr(t, err, perprelay.ErrConfig)
	}
}

func TestBudget(t *testing.T) {
	e := newEngine(t)
	for n := byte(1); n <= 4; n++ {
		v, s, _ := fixture(n)
		want := error(nil)
		if n == 4 {
			want = ErrBudget // Three reserves of $50,000 fill it exactly.
		}
		wantErr(t, e.OpenVault(v, s), want)
	}
	equal(t, e.Deployed(), 150_000*usd)
	v, s, o := fixture(1)
	wantErr(t, e.OpenVault(v, s), ErrDuplicate)
	v.Total++
	wantErr(t, e.OpenVault(v, s), ErrRefused)
	v, s, _ = fixture(5)
	v.Domain.Genesis = key(1)
	wantErr(t, e.OpenVault(v, s), ErrRefused)

	_, err := e.BeginSplice(key(1), SpliceRequest{Time: uint32(now0), ReserveFlow: 1}, o, now0)
	wantErr(t, err, ErrBudget)
	// A reserve on its way out counts until the splice confirms, and one on its way
	// in counts at once.
	p, err := e.BeginSplice(key(1), SpliceRequest{Time: uint32(now0), ReserveFlow: -10 * int64(atoms)}, o, now0)
	wantErr(t, err, nil)
	_, err = e.BeginSplice(key(2), SpliceRequest{Time: uint32(now0), ReserveFlow: 1}, o, now0)
	wantErr(t, err, ErrBudget)
	wantErr(t, e.CommitSplice(key(1), p.SpliceID), nil)
	_, err = e.BeginSplice(key(2), SpliceRequest{Time: uint32(now0), ReserveFlow: 10 * int64(atoms)}, o, now0)
	wantErr(t, err, nil)
	equal(t, e.Deployed(), 150_000*usd)
	_, err = e.BeginSplice(key(3), SpliceRequest{Time: uint32(now0), ReserveFlow: 1}, o, now0)
	wantErr(t, err, ErrBudget)
}

func TestQuoteLifecycle(t *testing.T) {
	e, id, o := withVault(t)
	// 1 ETH at $101 needs 4% of initial margin.
	q := quote(1, 1, perprelay.Ask, 101*usd, usd)
	margin := 404 * atoms / 100
	wantErr(t, e.PublishQuote(id, q, o, now0), nil)
	reserved(t, e, id, o, now0, margin)
	wantErr(t, e.PublishQuote(id, q, o, now0), ErrDuplicate)

	// Under the mark, a bid still reserves at the mark.
	wantErr(t, e.PublishQuote(id, quote(2, 1, perprelay.Bid, 99*usd, usd), o, now0), nil)
	reserved(t, e, id, o, now0, margin+4*atoms)
	wantErr(t, e.CancelQuote(key(2)), nil)
	wantErr(t, e.CancelQuote(key(2)), ErrQuote)
	reserved(t, e, id, o, now0, margin)

	// A third of it in flight, then back, then committed.
	p, err := e.BeginFill(take(id, 1, usd/3), o, now0)
	wantErr(t, err, nil)
	if p.Reserved != 1_346_667 || p.Fee != 6_733 || p.ExpiresAt != now0+DefaultFillTTL || p.Next.Positions[0].Quantity != usd/3 {
		t.Fatalf("%+v", p)
	}
	reserved(t, e, id, o, now0, margin+1)
	_, err = e.BeginFill(take(id, 1, 1), o, now0)
	wantErr(t, err, ErrBusy)
	_, err = e.BeginSplice(id, SpliceRequest{Time: uint32(now0)}, o, now0)
	wantErr(t, err, ErrBusy)
	wantErr(t, e.AbortFill(id, key(7)), ErrFill)
	wantErr(t, e.AbortFill(key(7), p.Digest), ErrVault)
	wantErr(t, e.AbortFill(id, p.Digest), nil)
	wantErr(t, e.AbortFill(id, p.Digest), ErrFill)
	reserved(t, e, id, o, now0, margin)

	for _, size := range []int64{0, -1, usd + 1} {
		_, err = e.BeginFill(take(id, 1, size), o, now0)
		wantErr(t, err, perprelay.ErrSize)
	}
	p, err = e.BeginFill(take(id, 1, usd/4), o, now0)
	wantErr(t, err, nil)
	// A caller's copy is its own.
	p.Next.Positions[0].EntryFunding.SetInt64(77)
	p.Next.Positions[0].Quantity = 77
	_, err = e.CommitFill(id, p.Digest, nil, signer, now0)
	wantErr(t, err, perprelay.ErrConfig)
	_, err = e.CommitFill(id, p.Digest, func(d [32]byte) bool { return d != p.Digest }, signer, now0)
	wantErr(t, err, perprelay.ErrSignature)
	offline := errors.New("offline")
	_, err = e.CommitFill(id, p.Digest, yes, func([32]byte) ([64]byte, error) { return [64]byte{}, offline }, now0)
	wantErr(t, err, offline)
	sig, err := e.CommitFill(id, p.Digest, yes, signer, now0)
	wantErr(t, err, nil)
	v, s, err := e.Vault(id)
	wantErr(t, err, nil)
	digest, err := s.Commitment(v.Domain)
	wantErr(t, err, nil)
	if sig != [64]byte{9} || digest != p.Digest || s.Seq != 1 {
		t.Fatal("committed another state")
	}
	reserved(t, e, id, o, now0, margin*3/4)
	net, err := e.Inventory().Net(1)
	wantErr(t, err, nil)
	equal(t, net, -usd/4)

	// Taking the rest uses the quote up.
	p, err = e.BeginFill(take(id, 1, usd*3/4), o, now0)
	wantErr(t, err, nil)
	_, err = e.CommitFill(id, p.Digest, yes, signer, now0)
	wantErr(t, err, nil)
	reserved(t, e, id, o, now0, 0)
	wantErr(t, e.CancelQuote(key(1)), ErrQuote)
}

func TestQuotedFillRounding(t *testing.T) {
	e, id, o := withVault(t)
	wantErr(t, e.PublishQuote(id, quote(1, 1, perprelay.Ask, 100*usd, 50), o, now0), nil)
	reserved(t, e, id, o, now0, 2)

	// Splitting the quote needs one extra atom. A failed split leaves it intact.
	wantErr(t, e.PublishQuote(id, quote(2, 1, perprelay.Ask, 100*usd, 12_500*usd-50), o, now0), nil)
	_, err := e.BeginFill(take(id, 1, 1), o, now0)
	wantErr(t, err, ErrReserve)
	wantErr(t, e.CancelQuote(key(2)), nil)
	reserved(t, e, id, o, now0, 2)

	p, err := e.BeginFill(take(id, 1, 1), o, now0)
	wantErr(t, err, nil)
	if p.Reserved != 1 {
		t.Fatalf("one atom fill reserved %d", p.Reserved)
	}
	reserved(t, e, id, o, now0, 3)
	wantErr(t, e.AbortFill(id, p.Digest), nil)
	reserved(t, e, id, o, now0, 2)
	p, err = e.BeginFill(take(id, 1, 1), o, now0)
	wantErr(t, err, nil)
	wantErr(t, e.CancelQuote(key(1)), nil)
	reserved(t, e, id, o, now0, 1)
	wantErr(t, e.AbortFill(id, p.Digest), nil)
	reserved(t, e, id, o, now0, 0)
}

func TestQuoteRefusals(t *testing.T) {
	e, id, o := withVault(t)
	q := quote(1, 1, perprelay.Ask, 100*usd, usd)
	other := q
	other.Maker = key(1)
	wantErr(t, e.PublishQuote(id, other, o, now0), ErrQuote)
	wantErr(t, e.PublishQuote(key(9), q, o, now0), ErrVault)
	wantErr(t, e.PublishQuote(id, q, o, q.ExpiresAt), perprelay.ErrExpired)

	e, id, o = withVault(t)
	setFeed(o, 1, func(f *perpmath.Feed) { f.Halted = true })
	wantErr(t, e.PublishQuote(id, q, o, now0), perpmath.ErrHalted)
	setFeed(o, 1, func(f *perpmath.Feed) { f.Halted = false; f.Funding = nil })
	hedged := q
	hedged.PricedInBTC, hedged.PriceE8, hedged.SizeAtoms = true, 1, 1
	if err := e.PublishQuote(id, hedged, o, now0); err == nil {
		t.Fatal("published a cross quote whose hedge rounds to zero")
	}

	// $50,000 of reserve is the margin of $1,250,000 of ETH, and not an atom more.
	_, _, o = fixture(1)
	big := quote(2, 1, perprelay.Ask, 100*usd, 12_500*usd)
	big.SizeAtoms++
	wantErr(t, e.PublishQuote(id, big, o, now0), ErrReserve)
	big.SizeAtoms--
	wantErr(t, e.PublishQuote(id, big, o, now0), nil)
	wantErr(t, e.PublishQuote(id, q, o, now0), ErrReserve)
	_, err := e.BeginFill(FillRequest{VaultID: id, Step: one(3, usd, 100*usd, perpmath.Maker)}, o, now0)
	wantErr(t, err, ErrReserve)

	_, err = e.BeginFill(take(key(9), 2, usd), o, now0)
	wantErr(t, err, ErrVault)
	_, err = e.BeginFill(take(id, 3, usd), o, now0)
	wantErr(t, err, ErrQuote)
	r := take(id, 2, usd)
	r.Step = one(1, usd, usd, perpmath.Taker)
	_, err = e.BeginFill(r, o, now0)
	wantErr(t, err, perprelay.ErrSize)
	_, err = e.BeginFill(take(id, 2, 12_500*usd), o, now0) // beyond the trader's margin
	wantErr(t, err, ErrRefused)
	reserved(t, e, id, o, now0, 50_000*atoms)
	_, err = e.BeginFill(take(id, 2, usd), o, ^uint64(0))
	wantErr(t, err, perprelay.ErrExpired)
}

func TestSessionChangeWithdrawsQuote(t *testing.T) {
	e, id, o := withVault(t)
	wantErr(t, e.PublishQuote(id, quote(1, nvda, perprelay.Ask, 100*usd, 1_000_000), o, now0), nil)
	setFeed(o, nvda, func(f *perpmath.Feed) { f.Open = false })
	_, err := e.BeginFill(take(id, 1, 1_000_000), o, now0)
	wantErr(t, err, perprelay.ErrSession)
	// Closed, the same size holds twice the margin: 10% of $100.
	q := quote(2, nvda, perprelay.Ask, 100*usd, 1_000_000)
	q.SessionOpen = false
	wantErr(t, e.PublishQuote(id, q, o, now0), nil)
	reserved(t, e, id, o, now0, 15*atoms)
}

func TestExpiry(t *testing.T) {
	e, id, o := withVault(t)
	q := quote(1, 1, perprelay.Ask, 100*usd, usd)
	wantErr(t, e.PublishQuote(id, q, o, now0), nil)
	p, err := e.BeginFill(take(id, 1, usd/2), o, now0)
	wantErr(t, err, nil)
	_, err = e.CommitFill(id, p.Digest, yes, signer, p.ExpiresAt)
	wantErr(t, err, ErrFill)
	reserved(t, e, id, o, p.ExpiresAt, 4*atoms)
	// The clock does not go back. This fill outlives its quote.
	p, err = e.BeginFill(take(id, 1, usd/2), o, now0+50)
	wantErr(t, err, nil)
	e.Expire(q.ExpiresAt)
	reserved(t, e, id, o, 0, 2*atoms)
	_, err = e.CommitFill(id, p.Digest, yes, signer, q.ExpiresAt)
	wantErr(t, err, nil)
	reserved(t, e, id, o, 0, 0)

	// Nor does an aborted fill go back to a quote that was cancelled, even if its
	// id is in use again.
	q.ExpiresAt += 60
	wantErr(t, e.PublishQuote(id, q, o, 0), nil)
	p, err = e.BeginFill(take(id, 1, usd/2), o, 0)
	wantErr(t, err, nil)
	wantErr(t, e.CancelQuote(key(1)), nil)
	reserved(t, e, id, o, 0, 2*atoms)
	wantErr(t, e.PublishQuote(id, q, o, 0), nil)
	wantErr(t, e.AbortFill(id, p.Digest), nil)
	reserved(t, e, id, o, 0, 4*atoms)
	wantErr(t, e.CancelQuote(key(1)), nil)
	reserved(t, e, id, o, 0, 0)
}

func TestCrossThroughEngine(t *testing.T) {
	e, id, o := withVault(t)
	q := quote(1, 1, perprelay.Ask, 200_000, 10*usd) // 0.002 BTC, or $100
	q.PricedInBTC = true
	wantErr(t, e.PublishQuote(id, q, o, now0), nil)
	reserved(t, e, id, o, now0, 65*atoms) // 4% and 2.5% of $1,000
	p, err := e.BeginFill(take(id, 1, 10*usd), o, now0)
	wantErr(t, err, nil)
	if p.Fee != 200_000 || p.Step.Fills[1].Delta != -2_000_000 {
		t.Fatalf("%+v", p)
	}
	_, err = e.CommitFill(id, p.Digest, yes, signer, now0)
	wantErr(t, err, nil)
	for market, want := range []int64{2_000_000, -10 * usd} {
		net, err := e.Inventory().Exposure(market)
		wantErr(t, err, nil)
		equal(t, net, want)
	}

	// ETH gains 30% on BTC. The one-step close pays 2 bps of the larger leg.
	setFeed(o, 1, func(f *perpmath.Feed) { f.Mark = 130 * usd })
	r := FillRequest{VaultID: id, Cross: true, Step: perpmath.Step{Time: uint32(now0), Fills: []perpmath.Fill{
		{MarketID: 1, Delta: -10 * usd, Price: 130 * usd, Role: perpmath.Taker}, {Delta: 2_000_001, Price: 50_000 * usd, Role: perpmath.Taker}}}}
	_, err = e.BeginFill(r, o, now0)
	wantErr(t, err, ErrHedge)
	r.Step.Fills[1].Delta--
	p, err = e.BeginFill(r, o, now0)
	wantErr(t, err, nil)
	if p.Fee != 260_000 || p.Reserved != 0 || p.Next.RealizedPnL != 300*usd || len(p.Next.Positions) != 0 {
		t.Fatalf("%+v", p)
	}
	_, err = e.CommitFill(id, p.Digest, yes, signer, now0)
	wantErr(t, err, nil)
}

func TestProposedProfitLimitsReservations(t *testing.T) {
	e, id, o := withVault(t)
	// The entry needs $4 of margin and gives the trader $1 of marked profit.
	big := quote(1, 1, perprelay.Ask, 100*usd, 12_499*usd)
	wantErr(t, e.PublishQuote(id, big, o, now0), nil)
	_, err := e.BeginFill(FillRequest{VaultID: id, Step: one(1, usd, 99*usd, perpmath.Maker)}, o, now0)
	wantErr(t, err, ErrReserve)
	wantErr(t, e.PublishQuote(id, quote(2, 1, perprelay.Ask, 99*usd, usd), o, now0), nil)
	_, err = e.BeginFill(take(id, 2, usd), o, now0)
	wantErr(t, err, ErrReserve)
	wantErr(t, e.CancelQuote(key(1)), nil)
	p, err := e.BeginFill(take(id, 2, usd), o, now0)
	wantErr(t, err, nil)
	_, free, err := e.Reserved(id, o, now0)
	wantErr(t, err, nil)
	equal(t, free, 49_995*int64(atoms))
	wantErr(t, e.PublishQuote(id, big, o, now0), ErrReserve)
	wantErr(t, e.AbortFill(id, p.Digest), nil)
	wantErr(t, e.PublishQuote(id, big, o, now0), nil)
}

func TestQuotedCloseProtectsRollback(t *testing.T) {
	e := newEngine(t)
	v, s, o := fixture(1)
	id := v.Domain.VaultID
	hold(&s, 1, usd, 99*usd)
	wantErr(t, e.OpenVault(v, s), nil)
	wantErr(t, e.PublishQuote(id, quote(1, 1, perprelay.Bid, 99*usd, usd), o, now0), nil)
	p, err := e.BeginFill(take(id, 1, usd), o, now0)
	wantErr(t, err, nil)
	// Abort would restore both the $4 quote and $1 of marked profit.
	q := quote(2, 1, perprelay.Ask, 100*usd, 12_499*usd)
	wantErr(t, e.PublishQuote(id, q, o, now0), ErrReserve)
	q.SizeAtoms -= usd / 4
	wantErr(t, e.PublishQuote(id, q, o, now0), nil)
	wantErr(t, e.AbortFill(id, p.Digest), nil)
	reserved(t, e, id, o, now0, 49_999*atoms)
}

func TestProfitableCloseWithFullyReservedQuotes(t *testing.T) {
	e := newEngine(t)
	v, s, o := fixture(1)
	id := v.Domain.VaultID
	hold(&s, 1, usd, 100*usd)
	wantErr(t, e.OpenVault(v, s), nil)
	wantErr(t, e.PublishQuote(id, quote(1, 1, perprelay.Ask, 100*usd, 12_499*usd), o, now0), nil)
	wantErr(t, e.PublishQuote(id, quote(2, 1, perprelay.Ask, 100*usd, usd), o, now0), nil)
	reserved(t, e, id, o, now0, s.Reserve)
	r := FillRequest{VaultID: id, Step: one(1, -usd, 101*usd, perpmath.Taker)}
	p, err := e.BeginFill(r, o, now0)
	wantErr(t, err, nil)
	if p.Next.RealizedPnL != usd || p.Reserved != 0 {
		t.Fatalf("profit %d, reserved %d", p.Next.RealizedPnL, p.Reserved)
	}
	_, free, err := e.Reserved(id, o, now0)
	wantErr(t, err, nil)
	equal(t, free, -int64(atoms))
	wantErr(t, e.AbortFill(id, p.Digest), nil)
	reserved(t, e, id, o, now0, s.Reserve)
	p, err = e.BeginFill(r, o, now0)
	wantErr(t, err, nil)
	_, err = e.CommitFill(id, p.Digest, yes, signer, now0)
	wantErr(t, err, nil)
	held, free, err := e.Reserved(id, o, now0)
	wantErr(t, err, nil)
	if held != 49_996*atoms {
		t.Fatalf("held %d, free %s", held, free)
	}
	equal(t, free, 3*int64(atoms))
}

func TestCloseNeedsNoReserve(t *testing.T) {
	e := newEngine(t)
	v, s, o := fixture(1)
	hold(&s, 1, 100*usd, 100*usd)
	wantErr(t, e.OpenVault(v, s), nil)
	setFeed(o, 1, func(f *perpmath.Feed) { f.Mark = 700 * usd }) // $60,000 of profit
	_, free, err := e.Reserved(key(1), o, now0)
	wantErr(t, err, nil)
	equal(t, free, -10_000*int64(atoms))
	wantErr(t, e.PublishQuote(key(1), quote(1, 3, perprelay.Ask, 100*usd, 1), o, now0), ErrReserve)
	_, err = e.BeginFill(FillRequest{VaultID: key(1), Step: one(1, -100*usd, 700*usd, perpmath.Taker)}, o, now0)
	wantErr(t, err, nil)
	delete(o.Feeds, 1)
	_, _, err = e.Reserved(key(1), o, now0)
	wantErr(t, err, perprelay.ErrFeed)
	wantErr(t, e.PublishQuote(key(1), quote(1, 3, perprelay.Ask, 100*usd, 1), o, now0), perprelay.ErrFeed)
}

func TestInventory(t *testing.T) {
	n, err := NewInventory(hedgeParams())
	wantErr(t, err, nil)
	// 2,000 vaults at the largest position sum to beyond int64.
	for j := 0; j < 2_000; j++ {
		n.set([32]byte{byte(j), byte(j >> 8)}, []perpmath.Position{{MarketID: 24, Quantity: perpmath.MaxQuantity}})
	}
	net, err := n.Net(24)
	wantErr(t, err, nil)
	if net.String() != "-20000000000000000000" {
		t.Fatal(net)
	}
	if got := n.Rebalances(); !reflect.DeepEqual(got, []Rebalance{{24, Buy, 250}}) {
		t.Fatal(got)
	}
	s, err := n.Skew(24)
	wantErr(t, err, nil)
	if s != (Skew{-50, 50}) {
		t.Fatal(s)
	}
	for j := 0; j < 2_000; j++ {
		n.set([32]byte{byte(j), byte(j >> 8)}, nil)
	}
	net, err = n.Net(24)
	wantErr(t, err, nil)
	if net.Sign() != 0 || len(n.Rebalances()) != 0 || len(n.vaults) != 0 {
		t.Fatal("inventory left behind")
	}
	for _, id := range []int{-1, perpmath.MarketCount} {
		_, e1 := n.Net(id)
		_, e2 := n.Exposure(id)
		_, e3 := n.Skew(id)
		_, e4 := n.Quote(id, usd, 1)
		for _, err := range []error{e1, e2, e3, e4, n.RecordHedge(id, 1)} {
			if err == nil {
				t.Fatal("accepted an unknown market")
			}
		}
	}
}

func TestSkewAndRebalance(t *testing.T) {
	for _, c := range []struct {
		net  int64
		skew int64
		want []Rebalance
	}{
		{0, 0, nil},
		{19, 0, nil},
		{20, 1, nil},
		{100, 5, nil},
		{101, 5, []Rebalance{{5, Sell, 101}}},
		{250, 12, []Rebalance{{5, Sell, 250}}},
		{999, 49, []Rebalance{{5, Sell, 250}}},
		{1_000, 50, []Rebalance{{5, Sell, 250}}},
		{5_000, 50, []Rebalance{{5, Sell, 250}}},
	} {
		for _, sign := range []int64{1, -1} {
			n, err := NewInventory(hedgeParams())
			wantErr(t, err, nil)
			n.set(key(1), []perpmath.Position{{MarketID: 5, Quantity: -c.net * sign}})
			s, err := n.Skew(5)
			wantErr(t, err, nil)
			if s != (Skew{c.skew * sign, -c.skew * sign}) {
				t.Errorf("net %d: %+v", c.net*sign, s)
			}
			var want []Rebalance
			for _, r := range c.want {
				if sign < 0 {
					r.Direction = Buy
				}
				want = append(want, r)
			}
			if got := n.Rebalances(); !reflect.DeepEqual(got, want) {
				t.Errorf("net %d: %+v", c.net*sign, got)
			}
			// An executed hedge settles it, without touching the vault exposure.
			wantErr(t, n.RecordHedge(5, -c.net*sign), nil)
			exposure, err := n.Exposure(5)
			wantErr(t, err, nil)
			equal(t, exposure, c.net*sign)
			if got := n.Rebalances(); got != nil {
				t.Errorf("hedged: %+v", got)
			}
		}
	}
}

func TestSkewedQuote(t *testing.T) {
	n, err := NewInventory(hedgeParams())
	wantErr(t, err, nil)
	for _, c := range []struct {
		hedge, mark, half int64 // hedge adds to those before it
		want              Prices
	}{
		{0, 1_000_001, 10, Prices{999_000, 1_001_002}},
		{1_000, 1_000_000, 10, Prices{994_000, 996_000}},      // long: both lower
		{-2_000, 1_000_000, 10, Prices{1_004_000, 1_006_000}}, // short: both higher
		{2_000, 1_000_000, 0, Prices{995_000, 995_000}},
	} {
		wantErr(t, n.RecordHedge(2, c.hedge), nil)
		p, err := n.Quote(2, c.mark, c.half)
		wantErr(t, err, nil)
		if p != c.want {
			t.Errorf("%+v: %+v", c, p)
		}
	}
	for _, c := range []struct {
		mark, half int64
		want       error
	}{{0, 1, perprelay.ErrPrice}, {perpmath.MaxPrice + 1, 1, perprelay.ErrPrice}, {1, 0, perprelay.ErrPrice}, {perpmath.MaxPrice, 100, perprelay.ErrPrice},
		{usd, -1, perprelay.ErrConfig}, {usd, 9_950, perprelay.ErrConfig}} {
		_, err := n.Quote(2, c.mark, c.half)
		wantErr(t, err, c.want)
	}
}

func TestFlushAmount(t *testing.T) {
	for _, c := range []struct {
		pending  uint64
		terminal bool
		want     uint64
	}{{0, false, 0}, {1_440, false, 0}, {1_441, false, 1_441}, {9_999, false, 9_999}, {0, true, 0}, {1, true, 1}, {1_440, true, 1_440}} {
		if got := FlushAmount(c.pending, c.terminal); got != c.want {
			t.Errorf("%+v: %d", c, got)
		}
	}
}

func TestMinReleaseBond(t *testing.T) {
	for _, c := range []struct {
		sats         uint64
		price, scale int64
		want         uint64
	}{
		{50_000, 50_000 * usd, 100, 100 * atoms},         // $25: the floor
		{2_000_000, 50_000 * usd, 100, 100 * atoms},      // $1,000: 10% is the floor
		{2_000_000, 50_000*usd + 50, 100, 100*atoms + 1}, // one USD atom over
		{2_000_000, 50_000*usd + 50, 1, 100*uint64(usd) + 1},
		{2_000_000, 50_000*usd + 49, 100, 100 * atoms}, // value rounds down
		{uint64(usd), 50_000 * usd, 100, 5_000 * atoms},
	} {
		got, err := MinReleaseBond(c.sats, c.price, c.scale)
		wantErr(t, err, nil)
		if got != c.want {
			t.Errorf("%+v: %d", c, got)
		}
	}
	for _, c := range []struct {
		sats  uint64
		price int64
	}{{49_999, usd}, {maxPledgeSats + 1, usd}, {50_000, 0}, {50_000, perpmath.MaxPrice + 1}, {maxPledgeSats, perpmath.MaxPrice}} {
		_, err := MinReleaseBond(c.sats, c.price, 1)
		wantErr(t, err, ErrPledge)
	}
	_, err := MinReleaseBond(50_000, usd, 10)
	wantErr(t, err, perprelay.ErrConfig)
}

func TestCheckReleaseBond(t *testing.T) {
	p := perpmath.PledgeStatic{Registered: true, MinBond: 10}
	wantErr(t, CheckReleaseBond(p, PledgeActive, 10), nil)
	wantErr(t, CheckReleaseBond(p, PledgeActive, 9), ErrReleaseBond)
	wantErr(t, CheckReleaseBond(p, PledgeReleased, 0), nil)
	wantErr(t, CheckReleaseBond(p, PledgeCertified, 0), nil)
	wantErr(t, CheckReleaseBond(perpmath.PledgeStatic{}, PledgeActive, 0), nil)
}

func TestPledgeCap(t *testing.T) {
	bonds := [OracleSigners]uint64{9, 8, 7, 5, 6, 7, 8}
	wantErr(t, CheckPledgeCap(i(4), i(6), bonds), nil)
	wantErr(t, CheckPledgeCap(i(5), i(6), bonds), ErrPledgeCap)
	wantErr(t, CheckPledgeCap(nil, i(6), bonds), ErrPledgeCap)
	wantErr(t, CheckPledgeCap(i(1), nil, bonds), ErrPledgeCap)
	wantErr(t, CheckPledgeCap(i(-1), i(6), bonds), ErrPledgeCap)
	bonds[6] = 0
	wantErr(t, CheckPledgeCap(i(0), i(1), bonds), ErrPledgeCap)
	// Twice the least bond does not wrap.
	for j := range bonds {
		bonds[j] = ^uint64(0)
	}
	wantErr(t, CheckPledgeCap(u(^uint64(0)), u(^uint64(0)), bonds), nil)
}

func pledge() perpmath.PledgeStatic { // 1 BTC at $50,000
	return perpmath.PledgeStatic{Registered: true, TokenAsset: key(3), Satoshis: uint64(usd), FundHeight: 1_000, Longstop: 5_500, MinBond: 5_000 * atoms}
}

func roll() SpliceRequest { return SpliceRequest{Time: uint32(now0)} }

func TestRollCarriesState(t *testing.T) {
	v, s, o := fixture(1)
	v.Domain.Epoch, v.FeeFloor = 7, 1_000
	v.Aux = []perpmath.Collateral{{MarketID: 3, Balance: 50, InitialBPS: 5000, MaintenanceBPS: 6000}}
	s.Aux = []perpmath.Auxiliary{{Balance: 50, LastPrice: 1}}
	s.Seq, s.RealizedPnL = 99, -12_345
	hold(&s, 1, usd, 100*usd)
	for _, c := range []struct{ fees, flush uint64 }{{1_440, 0}, {1_441, 1_441}} {
		v, s := cloneVault(v), cloneState(s)
		s.Fees = c.fees
		v.Total += c.fees
		r := roll()
		r.TraderFlow, r.ReserveFlow, r.AuxFlow = -100, 200, []int64{-20}
		p, err := PlanSplice(v, s, r, o)
		wantErr(t, err, nil)
		if p.FlushAtoms != c.flush || p.State.Fees != c.fees-c.flush || p.Vault.FeeFloor != p.State.Fees {
			t.Fatalf("%+v", p)
		}
		if p.Vault.Domain.Epoch != 8 || p.State.Seq != 0 || p.State.RealizedPnL != -12_345 || !reflect.DeepEqual(p.State.Positions, s.Positions) {
			t.Fatalf("%+v", p)
		}
		if p.State.Aux[0] != (perpmath.Auxiliary{Balance: 30, LastPrice: 100 * usd}) || p.Vault.Aux[0].Balance != 30 {
			t.Fatalf("%+v", p)
		}
		if p.Vault.Total+p.FlushAtoms != v.Total+100 {
			t.Fatal("atoms lost")
		}
		if s.Aux[0].Balance != 50 || v.Aux[0].Balance != 50 || s.Seq != 99 {
			t.Fatal("inputs changed")
		}
	}
}

func TestDischarge(t *testing.T) {
	for _, c := range []struct {
		pnl, paid, left int64
		want            error
	}{
		{-250, 2, -50, nil},
		{-250, 3, 0, ErrDischarge}, // overshoots
		{-250, -1, 0, ErrDischarge},
		{250, -2, 50, nil},
		{250, 1, 0, ErrDischarge},
		{0, 1, 0, ErrDischarge},
		{-200, 2, 0, nil},
		{-250, 0, -250, nil},
		{-1_000_000 * usd, 10_001 * int64(atoms), 0, ErrBalance},
		{1_000_000 * usd, -50_001 * int64(atoms), 0, ErrBalance},
	} {
		v, s, o := fixture(1)
		s.RealizedPnL = c.pnl
		r := roll()
		r.PaidByTrader = c.paid
		p, err := PlanSplice(v, s, r, o)
		wantErr(t, err, c.want)
		if err == nil && (p.State.RealizedPnL != c.left || p.State.Trader != s.Trader-uint64(c.paid) || p.State.Reserve != s.Reserve+uint64(c.paid) || p.Vault.Total != v.Total) {
			t.Errorf("%+v: %+v", c, p.State)
		}
	}
}

func TestRollLimits(t *testing.T) {
	v, s, o := fixture(1)
	hold(&s, 1, 100*usd, 100*usd) // $10,000 of ETH, $400 of initial margin
	plan := func(change func(*SpliceRequest)) error {
		r := roll()
		change(&r)
		_, err := PlanSplice(v, s, r, o)
		return err
	}
	dollars := func(n int64) int64 { return n * int64(atoms) }
	wantErr(t, plan(func(r *SpliceRequest) { r.TraderFlow = dollars(-9_600) }), nil)
	wantErr(t, plan(func(r *SpliceRequest) { r.TraderFlow = dollars(-9_600) - 1 }), ErrMargin)
	wantErr(t, plan(func(r *SpliceRequest) { r.TraderFlow = dollars(-10_000) - 1 }), ErrBalance)
	wantErr(t, plan(func(r *SpliceRequest) { r.TraderFlow = dollars(40_000) }), nil)
	wantErr(t, plan(func(r *SpliceRequest) { r.TraderFlow = dollars(40_000) + 1 }), ErrBondCap)
	wantErr(t, plan(func(r *SpliceRequest) { r.TraderFlow = dollars(40_000) + 10; r.LiquidationBond = 5_000*atoms + 1 }), nil)
	wantErr(t, plan(func(r *SpliceRequest) { r.LiquidationBond = 1 }), ErrRefused)
	wantErr(t, plan(func(r *SpliceRequest) { r.ReleaseBondFlow = 1 }), ErrRefused)
	wantErr(t, plan(func(r *SpliceRequest) { r.ReleaseBondFlow = -1 }), ErrBalance)
	wantErr(t, plan(func(r *SpliceRequest) { r.AuxFlow = []int64{1} }), ErrRefused)
	wantErr(t, plan(func(r *SpliceRequest) { r.Time-- }), ErrRefused)
	wantErr(t, plan(func(r *SpliceRequest) { r.PledgeStatus = PledgeActive }), ErrPledge)

	setFeed(o, 1, func(f *perpmath.Feed) { f.Mark = 200 * usd }) // $10,000 of profit
	wantErr(t, plan(func(r *SpliceRequest) { r.ReserveFlow = dollars(-37_500) }), nil)
	wantErr(t, plan(func(r *SpliceRequest) { r.ReserveFlow = dollars(-37_500) - 1 }), ErrReserveCap)
	// A top-up that does not yet mend a broken cap is welcome.
	setFeed(o, 1, func(f *perpmath.Feed) { f.Mark = 600 * usd })
	wantErr(t, plan(func(r *SpliceRequest) { r.ReserveFlow = dollars(1) }), nil)
	wantErr(t, plan(func(r *SpliceRequest) { r.ReserveFlow = -1 }), ErrReserveCap)

	delete(o.Feeds, 1)
	wantErr(t, plan(func(*SpliceRequest) {}), ErrRefused)
	v.Domain.Epoch = ^uint64(0)
	wantErr(t, plan(func(*SpliceRequest) {}), ErrRefused)
	v.Total++
	wantErr(t, plan(func(*SpliceRequest) {}), ErrRefused)

	v, s, o = fixture(1)
	v.Aux = []perpmath.Collateral{{MarketID: 3}}
	s.Aux = []perpmath.Auxiliary{{LastPrice: 1}}
	wantErr(t, plan(func(r *SpliceRequest) { r.AuxFlow = []int64{-1} }), ErrBalance)
}

func TestPledgeSplices(t *testing.T) {
	v, s, o := fixture(1)
	v.LiquidationBond, v.Total = 10_000*atoms, v.Total+1_000*atoms
	s.Fees = 1_000 * atoms
	o.BTCCreditActive = true
	bonds := [OracleSigners]uint64{}
	for j := range bonds {
		bonds[j] = uint64(50_000 * usd)
	}
	register := func(change func(*Registration)) (SplicePlan, error) {
		g := &Registration{Pledge: pledge(), InitialPrice: 50_000 * usd, ActiveUSD: i(50_000 * usd), OracleBondsUSD: bonds}
		r := roll()
		r.ReleaseBondFlow, r.Register = 5_000*int64(atoms), g
		change(g)
		return PlanSplice(v, s, r, o)
	}
	for _, c := range []struct {
		change func(*Registration)
		want   error
	}{
		{func(g *Registration) { g.Pledge.Registered = false }, ErrPledge},
		{func(g *Registration) { g.Pledge.MinBond-- }, ErrPledge},
		{func(g *Registration) { g.InitialPrice = 0 }, ErrPledge},
		{func(g *Registration) { g.Pledge.Longstop = 0 }, ErrRefused},
		{func(g *Registration) { g.ActiveUSD = i(50_000*usd + 1) }, ErrPledgeCap},
		{func(g *Registration) { g.OracleBondsUSD[3]-- }, ErrPledgeCap},
	} {
		_, err := register(c.change)
		wantErr(t, err, c.want)
	}
	r := roll()
	r.ReleaseBondFlow = 5_000*int64(atoms) - 1
	r.Register = &Registration{Pledge: pledge(), InitialPrice: 50_000 * usd, ActiveUSD: i(0), OracleBondsUSD: bonds}
	_, err := PlanSplice(v, s, r, o)
	wantErr(t, err, ErrReleaseBond)

	p, err := register(func(*Registration) {})
	wantErr(t, err, nil)
	if p.Vault.Pledge != pledge() || p.State.Pledge != pledge() || p.State.ReleaseBond != 5_000*atoms || p.FlushAtoms != 1_000*atoms {
		t.Fatalf("%+v", p)
	}

	// From here the pledge is active.
	v, s = p.Vault, p.State
	_, err = PlanSplice(v, s, SpliceRequest{Terminal: true, PledgeStatus: PledgeActive}, o)
	wantErr(t, err, ErrPledge)
	_, err = register(func(*Registration) {})
	wantErr(t, err, ErrPledge)
	_, err = PlanSplice(v, s, roll(), o)
	wantErr(t, err, ErrPledge)
	r = roll()
	r.PledgeStatus = PledgeActive
	p, err = PlanSplice(v, s, r, o)
	wantErr(t, err, nil)
	if p.State.Pledge != pledge() || p.State.ReleaseBond != 5_000*atoms || p.ReleaseEscrow != 0 {
		t.Fatalf("%+v", p)
	}
	r.ReleaseBondFlow = -1
	_, err = PlanSplice(v, s, r, o)
	wantErr(t, err, ErrReleaseBond)
	r.ReleaseBondFlow, r.Register = 0, &Registration{}
	_, err = PlanSplice(v, s, r, o)
	wantErr(t, err, ErrPledge)
	r.PledgeStatus = PledgeCertified + 1
	_, err = PlanSplice(v, s, r, o)
	wantErr(t, err, ErrPledge)

	for _, c := range []struct {
		status           PledgeStatus
		escrow, clearing uint64
	}{{PledgeReleased, 5_000 * atoms, 0}, {PledgeCertified, 0, 5_000 * atoms}} {
		r := roll()
		r.PledgeStatus = c.status
		p, err := PlanSplice(v, s, r, o)
		wantErr(t, err, nil)
		if p.State.Pledge.Registered || p.State.ReleaseBond != 0 || p.ReleaseEscrow != c.escrow || p.ClearingPayout != c.clearing || p.Vault.Total+5_000*atoms != v.Total {
			t.Fatalf("%+v", p)
		}
		r.Terminal = true
		p, err = PlanSplice(v, s, r, o)
		wantErr(t, err, nil)
		if p.ReleaseEscrow != c.escrow || p.ClearingPayout != s.Reserve+c.clearing {
			t.Fatalf("%+v", p)
		}
	}
}

func TestPendingPledgeCap(t *testing.T) {
	e, id, o := withVault(t)
	v, s, _ := fixture(2)
	wantErr(t, e.OpenVault(v, s), nil)
	r := roll()
	r.ReleaseBondFlow = 5_000 * int64(atoms)
	r.Register = &Registration{Pledge: pledge(), InitialPrice: 50_000 * usd, ActiveUSD: i(50_000 * usd)}
	for j := range r.Register.OracleBondsUSD {
		r.Register.OracleBondsUSD[j] = uint64(50_000 * usd)
	}

	// Either registration fits the $100,000 cap alone. Only one can be pending.
	type result struct {
		vault [32]byte
		plan  SplicePlan
		err   error
	}
	results := make(chan result, 2)
	for _, vault := range [][32]byte{id, v.Domain.VaultID} {
		go func(vault [32]byte) {
			p, err := e.BeginSplice(vault, r, o, now0)
			results <- result{vault, p, err}
		}(vault)
	}
	a, b := <-results, <-results
	if a.err != nil {
		a, b = b, a
	}
	wantErr(t, a.err, nil)
	wantErr(t, b.err, ErrPledgeCap)
	wantErr(t, e.AbortSplice(a.vault, a.plan.SpliceID), nil)
	p, err := e.BeginSplice(b.vault, r, o, now0)
	wantErr(t, err, nil)
	wantErr(t, e.CommitSplice(b.vault, p.SpliceID), nil)
	// The committed pledge now counts in the caller's snapshot only.
	r.Register.ActiveUSD = i(100_000 * usd)
	_, err = e.BeginSplice(a.vault, r, o, now0)
	wantErr(t, err, ErrPledgeCap)
	r.Register.ActiveUSD = i(50_000 * usd)
	_, err = e.BeginSplice(a.vault, r, o, now0)
	wantErr(t, err, nil)
}

func TestTerminalClose(t *testing.T) {
	_, _, o := fixture(1)
	for _, c := range []struct {
		pnl           int64
		trader, clear uint64
		want          error
	}{
		{0, 10_000 * atoms, 50_000 * atoms, nil},
		{199, 10_000*atoms + 1, 50_000*atoms - 1, nil},
		{-101, 10_000*atoms - 2, 50_000*atoms + 2, nil},
		{50_001 * usd, 60_000 * atoms, 0, nil}, // the reserve is the most there is
		{-10_000 * usd, 0, 60_000 * atoms, nil},
		{-10_000*usd - 1, 0, 0, ErrDeficit},
	} {
		v, s, _ := fixture(1)
		s.Fees, s.RealizedPnL = 1, c.pnl
		v.Total++
		v.Aux = []perpmath.Collateral{{MarketID: 3, Balance: 5}}
		s.Aux = []perpmath.Auxiliary{{Balance: 5, LastPrice: 1}}
		p, err := PlanSplice(v, s, SpliceRequest{Terminal: true}, o)
		wantErr(t, err, c.want)
		if err != nil {
			continue
		}
		if p.TraderPayout != c.trader || p.ClearingPayout != c.clear || p.FlushAtoms != 1 || !reflect.DeepEqual(p.AuxPayout, []uint64{5}) {
			t.Errorf("%+v: %+v", c, p)
		}
		if p.TraderPayout+p.ClearingPayout+p.FlushAtoms != v.Total {
			t.Error("atoms lost")
		}
	}
	v, s, _ := fixture(1)
	_, err := PlanSplice(v, s, SpliceRequest{Terminal: true, TraderFlow: 1}, o)
	wantErr(t, err, ErrRefused)
	hold(&s, 1, 1, 1)
	_, err = PlanSplice(v, s, SpliceRequest{Terminal: true}, o)
	wantErr(t, err, ErrPositions)
}

func TestSpliceThroughEngine(t *testing.T) {
	e, id, o := withVault(t)
	_, err := e.BeginSplice(key(9), roll(), o, now0)
	wantErr(t, err, ErrVault)
	wantErr(t, e.CommitSplice(key(9), 1), ErrVault)
	wantErr(t, e.CommitSplice(id, 1), ErrSplice)
	wantErr(t, e.AbortSplice(id, 1), ErrSplice)
	_, _, err = e.Vault(key(9))
	wantErr(t, err, ErrVault)
	_, _, err = e.Reserved(key(9), o, now0)
	wantErr(t, err, ErrVault)

	// A quote that holds $40,000 of the reserve lives through the splice.
	wantErr(t, e.PublishQuote(id, quote(1, 1, perprelay.Ask, 100*usd, 10_000*usd), o, now0), nil)
	r := roll()
	r.ReserveFlow = -10_000*int64(atoms) - 1
	_, err = e.BeginSplice(id, r, o, now0)
	wantErr(t, err, ErrReserve)
	r.TraderFlow = -10_001 * int64(atoms)
	_, err = e.BeginSplice(id, r, o, now0)
	wantErr(t, err, ErrBalance)
	_, err = e.BeginSplice(id, SpliceRequest{Terminal: true}, o, now0)
	wantErr(t, err, ErrBusy)
	r = roll()
	r.ReserveFlow = -10_000 * int64(atoms)
	p, err := e.BeginSplice(id, r, o, now0)
	wantErr(t, err, nil)
	_, err = e.BeginFill(take(id, 1, usd), o, now0)
	wantErr(t, err, ErrBusy)
	wantErr(t, e.PublishQuote(id, quote(2, 1, perprelay.Ask, 100*usd, 1), o, now0), ErrBusy)
	wantErr(t, e.AbortSplice(id, p.SpliceID), nil)
	_, s, err := e.Vault(id)
	wantErr(t, err, nil)
	if s.Reserve != 50_000*atoms {
		t.Fatal("aborted splice took effect")
	}
	retry, err := e.BeginSplice(id, r, o, now0)
	wantErr(t, err, nil)
	if p.SpliceID == 0 || retry.SpliceID <= p.SpliceID {
		t.Fatalf("splice IDs %d then %d", p.SpliceID, retry.SpliceID)
	}
	wantErr(t, e.CommitSplice(id, p.SpliceID), ErrSplice)
	wantErr(t, e.AbortSplice(id, p.SpliceID), ErrSplice)
	wantErr(t, e.CommitSplice(id, retry.SpliceID), nil)
	v, s, err := e.Vault(id)
	wantErr(t, err, nil)
	if v.Domain.Epoch != 1 || !reflect.DeepEqual(s, p.State) {
		t.Fatalf("%+v", s)
	}
	reserved(t, e, id, o, now0, 40_000*atoms)
	f, err := e.BeginFill(take(id, 1, usd), o, now0)
	wantErr(t, err, nil)
	_, err = e.CommitFill(id, f.Digest, yes, signer, now0)
	wantErr(t, err, nil)

	// Close the position, then the vault.
	wantErr(t, e.CancelQuote(key(1)), nil)
	f, err = e.BeginFill(FillRequest{VaultID: id, Step: one(1, -usd, 100*usd, perpmath.Taker)}, o, now0)
	wantErr(t, err, nil)
	_, err = e.CommitFill(id, f.Digest, yes, signer, now0)
	wantErr(t, err, nil)
	p, err = e.BeginSplice(id, SpliceRequest{Terminal: true}, o, now0)
	wantErr(t, err, nil)
	if p.FlushAtoms != 40_000 {
		t.Fatalf("%+v", p)
	}
	wantErr(t, e.CommitSplice(id, p.SpliceID), nil)
	wantErr(t, e.CommitSplice(id, p.SpliceID), ErrVault)
	if e.Deployed().Sign() != 0 || len(e.Inventory().vaults) != 0 {
		t.Fatal("closed vault left behind")
	}
}

// Whatever the order of operations, the reserved total is what the live quotes and
// fills hold, it never exceeds the reserve while prices stand still, and inventory
// matches the committed states.
func TestRandomLedger(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	e := newEngine(t)
	var o perpmath.Oracle
	for n := byte(1); n <= 3; n++ {
		v, s, feeds := fixture(n)
		wantErr(t, e.OpenVault(v, s), nil)
		o = feeds
	}
	now, next := now0, 0
	commits := 0
	for step := 0; step < 4_000; step++ {
		id := key(byte(1 + rng.Intn(3)))
		l := e.vaults[id]
		switch rng.Intn(7) {
		case 0, 1:
			next++
			q := quote(0, uint8(rng.Intn(perpmath.MarketCount)), perprelay.Side(1+rng.Intn(2)), 100*usd, 1+rng.Int63n(300_000_000))
			if q.MarketID == 0 {
				q.PriceE8 = 50_000 * usd
			} else if q.MarketID < 7 && rng.Intn(2) == 0 {
				q.PricedInBTC, q.PriceE8 = true, 200_000
			}
			q.QuoteID = [32]byte{1, byte(next), byte(next >> 8)}
			q.ExpiresAt = now + 1 + uint64(rng.Intn(60))
			_ = e.PublishQuote(id, q, o, now)
		case 2, 3:
			for qid, h := range e.quotes {
				if h.vaultID == id && h.remaining > 0 {
					_, _ = e.BeginFill(FillRequest{VaultID: id, QuoteID: qid, Size: 1 + rng.Int63n(h.remaining), Step: perpmath.Step{Time: uint32(now)}}, o, now)
					break
				}
			}
		case 4:
			if l.fill != nil {
				if _, err := e.CommitFill(id, l.fill.proposal.Digest, yes, signer, now); err == nil {
					commits++
				}
			}
		case 5:
			if l.fill != nil {
				wantErr(t, e.AbortFill(id, l.fill.proposal.Digest), nil)
			} else {
				for qid := range e.quotes {
					wantErr(t, e.CancelQuote(qid), nil)
					break
				}
			}
		case 6:
			now += uint64(rng.Intn(10))
			e.Expire(now)
		}
		held := map[[32]byte]uint64{}
		for _, h := range e.quotes {
			held[h.vaultID] += h.atoms
		}
		want := make([]*big.Int, perpmath.MarketCount)
		for m := range want {
			want[m] = i(0)
		}
		for vid, l := range e.vaults {
			if l.fill != nil {
				held[vid] += l.fill.proposal.Reserved
			}
			if l.reserved != held[vid] || l.reserved > l.state.Reserve {
				t.Fatalf("step %d: %d reserved, %d held", step, l.reserved, held[vid])
			}
			if l.state.Trader+l.state.Reserve+l.state.Fees != l.vault.Total {
				t.Fatal("atoms lost")
			}
			for _, p := range l.state.Positions {
				want[p.MarketID].Sub(want[p.MarketID], i(p.Quantity))
			}
		}
		for m := range want {
			got, err := e.Inventory().Exposure(m)
			wantErr(t, err, nil)
			if got.Cmp(want[m]) != 0 {
				t.Fatalf("market %d: %s, want %s", m, got, want[m])
			}
		}
	}
	if commits < 100 {
		t.Fatalf("only %d commits", commits)
	}
	e.Expire(now + 1_000)
	for _, l := range e.vaults {
		if l.reserved != 0 {
			t.Fatal("reservation outlived everything")
		}
	}
}

func TestConcurrentFills(t *testing.T) {
	e, id, o := withVault(t)
	wantErr(t, e.PublishQuote(id, quote(1, 1, perprelay.Ask, 100*usd, 50), o, now0), nil)
	var wg sync.WaitGroup
	for n := 0; n < 50; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				p, err := e.BeginFill(take(id, 1, 1), o, now0)
				if errors.Is(err, ErrBusy) {
					continue
				}
				if err == nil {
					_, err = e.CommitFill(id, p.Digest, yes, signer, now0)
				}
				if err != nil {
					t.Error(err)
				}
				e.Inventory().Rebalances()
				return
			}
		}()
	}
	wg.Wait()
	_, s, err := e.Vault(id)
	wantErr(t, err, nil)
	if s.Seq != 50 || s.Positions[0].Quantity != 50 {
		t.Fatalf("%+v", s)
	}
	reserved(t, e, id, o, now0, 0)
}

func TestSourceRules(t *testing.T) {
	names, err := filepath.Glob("*.go")
	wantErr(t, err, nil)
	if len(names) < 4 {
		t.Fatalf("found only %v", names)
	}
	for _, name := range names {
		src, err := ioutil.ReadFile(name)
		wantErr(t, err, nil)
		for _, banned := range []string{"\u2013", "\u2014", "nat" + "ive"} {
			if strings.Contains(strings.ToLower(string(src)), banned) {
				t.Errorf("%s contains %q", name, banned)
			}
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
		wantErr(t, err, nil)
		ast.Inspect(f, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.BasicLit:
				if n.Kind == token.FLOAT || n.Kind == token.IMAG {
					t.Errorf("%s: %s", name, n.Value)
				}
			case *ast.Ident:
				switch n.Name {
				case "float32", "float64", "complex64", "complex128", "Float", "Float32", "Float64", "NewFloat", "SetFloat64":
					t.Errorf("%s: %s", name, n.Name)
				}
			}
			return true
		})
	}
}
