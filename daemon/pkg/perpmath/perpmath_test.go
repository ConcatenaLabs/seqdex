package perpmath

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/big"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func reject(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected rejection")
	}
}
func equal(t *testing.T, got *big.Int, want int64) {
	t.Helper()
	if got == nil || got.Cmp(i(want)) != 0 {
		t.Fatalf("got %v, want %d", got, want)
	}
}
func repeated(n byte) (r [32]byte) {
	for k := range r {
		r[k] = n
	}
	return
}

func TestSignedRounding(t *testing.T) {
	for _, v := range [][5]int64{
		{-9, 4, -3, -2, -2}, {-6, 4, -2, -1, -2}, {-1, 2, -1, 0, -1}, {-6, 3, -2, -2, -2},
		{0, 2, 0, 0, 0}, {1, 3, 0, 1, 0}, {1, 2, 0, 1, 1}, {5, 2, 2, 3, 3}, {7, 4, 1, 2, 2},
	} {
		a, b := i(v[0]), i(v[1])
		equal(t, floorDiv(a, b), v[2])
		equal(t, ceilDiv(a, b), v[3])
		equal(t, roundHalfAway(a, b), v[4])
		equal(t, a, v[0])
		equal(t, b, v[1])
	}
}

func TestCatalog(t *testing.T) {
	symbols := strings.Fields("BTC ETH SOL SEQ XRP HYPE ZEC DOGE NVDA TSLA MSTR AAPL AMZN GOOGL META MSFT COIN HOOD SP500 US100 XAU XAG WTI BRENT COPPER")
	if MarketCount != len(symbols) {
		t.Fatal(MarketCount)
	}
	h := sha256.New()
	for id, symbol := range symbols {
		m, err := Lookup(id)
		ok(t, err)
		if m.ID != id || m.Symbol != symbol+"-USD" || m.MaxLeverage != (10000+m.IMRBPS/2)/m.IMRBPS {
			t.Fatal(m)
		}
		d, err := Descriptor(id, repeated(0xab))
		ok(t, err)
		h.Write(d[:])
	}
	// Independent little-endian packing of the 25 section 2.3 rows.
	if fmt.Sprintf("%x", h.Sum(nil)) != "aebfec1aba5eaa0854c30c2aab928f725952aaee229db1f9eba8d063c9703819" {
		t.Fatalf("%x", h.Sum(nil))
	}
	_, err := Descriptor(-1, [32]byte{})
	reject(t, err)
}

func TestCanonicalCommitment(t *testing.T) {
	p := PledgeStatic{Registered: true, TokenAsset: repeated(1), Satoshis: 50000, TxID: repeated(3), Vout: 4, TraderKey: repeated(5), ClearingKey: repeated(6), ClearingScript: "abc", ReleaseHash: repeated(7), FundHeight: 1000, Longstop: 5320, MinBond: 100 * USD, VaultKey: repeated(8)}
	copy(p.RegistrationOutpoint[:], bytes.Repeat([]byte{2}, 36))
	s := VaultState{42, 1798000000, 123, 1000000000, 2000000000, 1441, 100 * USD, -17, []Auxiliary{{23, 100000001}}, p,
		[]Position{{0, -3333333, 123456789, i(-123456789)}, {22, 12345, 7199634005, new(big.Int).Set(fundingLimit)}}}
	d := Domain{repeated(9), repeated(10), 11}
	data, err := s.MarshalBinary()
	ok(t, err)
	// Independently packed signed fields in section 4.2 order.
	if len(data) != 411 || fmt.Sprintf("%x", data[343:]) != "00002b23cdffffffffff15cd5b0700000000eb32a4f8ffffffffffffffffffffffff1600393000000000000055b221ad0100000000000000000010632d5ec76b05000000" {
		t.Fatalf("%x", data)
	}
	digest, err := s.Commitment(d)
	ok(t, err)
	if fmt.Sprintf("%x", digest) != "5ceab7b17a5ae7e83dd9b7d47c41751630097a74d5ef5aee452b86c832e869d5" {
		t.Fatalf("%x", digest)
	}
	for _, other := range []Domain{{d.Genesis, d.VaultID, 12}, {d.Genesis, repeated(0), 11}, {repeated(0), d.VaultID, 11}} {
		got, err := s.Commitment(other)
		ok(t, err)
		if got == digest {
			t.Fatal("domain collision")
		}
	}
	s.Positions[0], s.Positions[1] = s.Positions[1], s.Positions[0]
	_, err = s.Commitment(d)
	reject(t, err)
}

func TestCorporateActions(t *testing.T) {
	genesis := big.NewRat(1, 1)
	split, err := Split(genesis, 3, 2)
	ok(t, err)
	div, err := Dividend(split, 100, 10)
	ok(t, err)
	if genesis.String() != "1/1" || split.String() != "3/2" || div.String() != "5/3" {
		t.Fatal(genesis, split, div)
	}
	for _, v := range []struct {
		p    int64
		s    *big.Rat
		want int64
	}{{150, genesis, 150}, {100, split, 150}, {90, div, 150}, {1, split, 2}, {1, big.NewRat(1, 10), 1}} {
		got, err := AdjustedIndex(v.p, v.s)
		ok(t, err)
		if got != v.want {
			t.Fatal(got)
		}
	}
	reverse, err := Split(split, 2, 3)
	ok(t, err)
	if reverse.Cmp(genesis) != 0 {
		t.Fatal(reverse)
	}
	if _, err = Dividend(split, 100, 100); err != ErrHalted {
		t.Fatal(err)
	}
	_, err = Dividend(split, 100, 0)
	reject(t, err)
	_, err = Split(nil, 1, 1)
	reject(t, err)
	_, err = AdjustedIndex(MaxPrice, split)
	reject(t, err)
	_, err = AdjustedIndex(0, split)
	reject(t, err)
}

func TestFundingAndPremium(t *testing.T) {
	for _, v := range [][3]int64{
		{0, 1250, 6442123457218}, {-50000, 0, 0}, {51400, 1400, 7215178272084},
		{-70000, -20000, -103073975315482}, {2500000, 50000, 257684938288704}, {-2500000, -50000, -257684938288704},
	} {
		rate := FundingRate(v[0])
		if rate != v[1] {
			t.Fatal(v, rate)
		}
		f, err := FundingDelta(7199634005, rate, 0)
		ok(t, err)
		equal(t, f, v[2])
	}
	p, err := PremiumEMA(0, 99, 100, 100)
	ok(t, err)
	if p != -8333 {
		t.Fatal(p)
	}
	p, err = Mark(100, 3000000)
	ok(t, err)
	if p != 102 {
		t.Fatal(p)
	}
	p, err = TWAP60([12]int64{2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1})
	ok(t, err)
	if p != 2 {
		t.Fatal(p)
	}
	_, err = PremiumEMA(0, 2, 1, 1)
	reject(t, err)
	_, err = TWAP60([12]int64{})
	reject(t, err)
	_, err = Mark(MaxPrice, 2_000_000)
	reject(t, err)
	_, err = Mark(0, 0)
	reject(t, err)
	_, err = FundingDelta(0, 0, 0)
	reject(t, err)
	_, err = FundingDelta(1, -50001, 0)
	reject(t, err)
}

func TestProverRollNeutrality(t *testing.T) {
	for _, v := range []struct {
		f                                            Futures
		premium, from, to, prev, cur, delta, fund, q int64
	}{
		{Futures{7199000000, 14399000000}, 1000000, 0, 60, 7270990000, 7272000000, 1010000, 4337916968960000, 1000000},
		{Futures{7000000000, 7072000000}, -50000, 0, 60, 6996500000, 6996509995, 9995, 42928198123520, 1000000000000},
		{Futures{7199634005, 7200000525}, 1400000, 431940, 432000, 7300800481, 7300800532, 51, 219043332096, 1000000000000},
	} {
		for _, w := range [][2]int64{{v.from, v.prev}, {v.to, v.cur}} {
			idx, err := v.f.Index(w[0])
			ok(t, err)
			mark, err := Mark(idx, v.premium)
			ok(t, err)
			if mark != w[1] {
				t.Fatalf("mark %d", mark)
			}
		}
		roll, err := v.f.RollDelta(v.premium, v.from, v.to)
		ok(t, err)
		if roll != v.delta {
			t.Fatal(roll)
		}
		fund, err := FundingDelta(v.cur, 0, roll)
		ok(t, err)
		equal(t, fund, v.fund)
		for _, q := range []int64{v.q, -v.q, 1, -1, MaxQuantity} {
			p := Position{22, q, v.prev, i(0)}
			pnl, err := p.PnL(v.cur, fund)
			ok(t, err)
			equal(t, pnl, 0)
		}
	}
}
func TestCertifiedStepAndFreeze(t *testing.T) {
	a := Anchor{i(-123), Futures{7199634005, 7200000525}, 1400000, 431940}
	last := Feed{7300800481, 7300800400, i(1000), true, false}
	now := Minute{Premium: 1400000, TWAP: 7300800500, Seconds: 432100, Futures: a.Futures, Open: true, Certified: true}
	got, s, err := a.Step(22, last, now)
	ok(t, err)
	if s != 432000 || got.Mark != 7300800532 {
		t.Fatal(got, s)
	}
	equal(t, got.Funding, 257917099882455)
	now.Certified = false
	got, s, err = a.Step(22, last, now)
	ok(t, err)
	if s != a.Seconds || got.Mark != last.Mark {
		t.Fatal(got, s)
	}
	equal(t, got.Funding, -123)
	for _, m := range []Minute{{}, {Open: true, Halted: true}, {Open: true, Futures: Futures{FuturesFloor, MaxPrice}}, {Open: true, Futures: Futures{MaxPrice, -1}}} {
		got, s, err = a.Step(22, last, m)
		ok(t, err)
		if s != a.Seconds || got.Mark != last.Mark || got.TWAP != last.TWAP || got.Open != m.Open || got.Halted != m.Open {
			t.Fatal(got, s)
		}
		equal(t, got.Funding, -123)
		got.Funding.SetInt64(42)
		equal(t, a.Funding, -123)
		equal(t, last.Funding, 1000)
	}
	last.Open = false
	got, _, err = a.Step(8, last, Minute{Open: true, Index: 100})
	ok(t, err)
	if got.TWAP != 100 {
		t.Fatal(got)
	}
	equal(t, a.Funding, -123)
	_, err = a.Futures.RollDelta(0, 60, 0)
	reject(t, err)
	_, err = (Futures{-1, 1}).RollDelta(0, 0, 60)
	reject(t, err)
	_, err = (Futures{MaxPrice + 1, USD}).Index(10)
	reject(t, err)
	a.Funding = new(big.Int).Set(fundingLimit)
	_, _, err = a.Step(1, last, Minute{Index: USD, Open: true, Certified: true})
	reject(t, err)
}

func TestQuorumSubsets(t *testing.T) {
	// All 21 choices of two faulty signers and all 21 five-leaf subsets.
	for x := 0; x < 7; x++ {
		for y := x + 1; y < 7; y++ {
			for a := 0; a < 7; a++ {
				for b := a + 1; b < 7; b++ {
					var leaves [5]Feed
					j := 0
					for k := 0; k < 7; k++ {
						if k == a || k == b {
							continue
						}
						leaves[j] = Feed{6996509995, 6996500000, i(42928198123520), true, false}
						if k == x || k == y {
							leaves[j] = Feed{1_000_000_000_000_000, 1, mul(i(MaxRealized), i(fundingScale)), false, true}
						}
						j++
					}
					got, err := Median(leaves)
					ok(t, err)
					if got.Mark != 6996509995 || got.TWAP != 6996500000 || !got.Open || got.Halted {
						t.Fatal(got)
					}
					equal(t, got.Funding, 42928198123520)
				}
			}
		}
	}
	_, err := Median([5]Feed{})
	reject(t, err)
}

func TestProverBounds(t *testing.T) {
	limit := new(big.Int).Lsh(new(big.Int).Exp(i(10), i(20), nil), 32)
	for _, q := range []int64{MaxQuantity, -MaxQuantity} {
		for _, prices := range [][2]int64{{1, MaxPrice}, {MaxPrice, 1}} {
			for _, entry := range []*big.Int{limit, neg(limit)} {
				p := Position{7, q, prices[0], entry}
				got, err := p.PnL(prices[1], neg(entry))
				ok(t, err)
				if got.BitLen() >= 154 {
					t.Fatal(got)
				}
				if q > 0 && prices[0] == 1 && entry.Sign() > 0 && got.String() != "200009999999999999999000000000000" {
					t.Fatal(got)
				}
			}
		}
	}
	p := Position{7, 1, 1, i(0)}
	got, err := p.PnL(1, i(1))
	ok(t, err)
	equal(t, got, -1)
	_, err = p.PnL(1, add(limit, i(1)))
	reject(t, err)
	_, err = p.PnL(0, i(0))
	reject(t, err)
}

func fixture() (Vault, VaultState, Oracle) {
	s := VaultState{Time: 1798000000, Trader: 10_000_000_000, Reserve: 100_000_000_000}
	v := Vault{SettleScale: 100, FeeBPS: 2, Total: s.Trader + s.Reserve, LiquidationBond: 1_000_000_000}
	return v, s, Oracle{Feeds: map[int]Feed{
		0: {60000 * USD, 60000 * USD, i(0), true, false},
		1: {3000 * USD, 3000 * USD, i(0), true, false},
		2: {150 * USD, 150 * USD, i(0), true, false},
	}}
}

func TestPortfolio(t *testing.T) {
	v, s, o := fixture()
	s.Trader = 100_000_000
	s.ReleaseBond = 100_000_000
	s.Pledge = PledgeStatic{Registered: true, Satoshis: 50000, MinBond: s.ReleaseBond, Longstop: 4320}
	v.Pledge = s.Pledge
	v.Total = s.Trader + s.Reserve + s.ReleaseBond
	s.Aux = []Auxiliary{{123456789, USD}}
	v.Aux = []Collateral{{3, 123456789, 6000, 8000}}
	s.RealizedPnL = -12345678
	s.Positions = []Position{{1, 100000001, 3000 * USD, i(0)}}
	o.BTCCreditActive = true
	o.Feeds[0] = Feed{50000 * USD, 51000 * USD, i(0), true, false}
	o.Feeds[1] = Feed{2700 * USD, 2750 * USD, i(123456789), true, true}
	o.Feeds[3] = Feed{2 * USD, 3 * USD, i(0), true, false}
	r, err := v.Evaluate(s, o)
	ok(t, err)
	if !r.IsLiquidatable() || !r.Mark.Insolvent() {
		t.Fatal("missed breach")
	}
	equal(t, r.Mark.RawCollateral, 12746913578)
	equal(t, r.Mark.InitialCollateral, 12398148146)
	equal(t, r.Mark.MaintenanceCollateral, 12572530862)
	equal(t, r.Mark.TotalPnL, -30012345979)
	equal(t, r.Mark.IM, 10800000108)
	equal(t, r.Mark.MM, 5400000054)
	equal(t, r.Mark.Available, -28414197941)
	equal(t, r.Mark.LiquidationPenalty, 1620000017)
	equal(t, r.TWAP.RawEquity, -12091975562)
	equal(t, r.TWAP.MaintenanceEquity, -12293549636)
	equal(t, r.TWAP.MM, 5500000055)
	o.BTCCreditActive = false
	r, err = v.Evaluate(s, o)
	ok(t, err)
	equal(t, r.Mark.InitialCollateral, 10148148146)
	equal(t, r.Mark.MaintenanceCollateral, 10197530862)
	o.Feeds[1] = Feed{2700 * USD, 3000 * USD, i(123456789), true, true}
	r, err = v.Evaluate(s, o)
	ok(t, err)
	if r.IsLiquidatable() {
		t.Fatal("mark alone triggered liquidation")
	}
}

func TestStrictMaintenance(t *testing.T) {
	v, s, o := fixture()
	s.Trader = 60_000_000
	v.Total = s.Trader + s.Reserve
	s.Positions = []Position{{1, USD, 3000 * USD, i(0)}}
	r, err := v.Evaluate(s, o)
	ok(t, err)
	if r.IsLiquidatable() {
		t.Fatal("equality")
	}
	s.RealizedPnL = -1
	r, err = v.Evaluate(s, o)
	ok(t, err)
	if !r.IsLiquidatable() || r.Mark.Insolvent() {
		t.Fatal("maintenance is distinct from insolvency")
	}
}

func TestProverHeadroom(t *testing.T) {
	for _, scale := range []int64{1, 100} {
		for _, aux := range []uint64{0, 39_000_000_000_000, 10_000_000_000_000_000} {
			for _, bond := range []uint64{uint64(100 * USD / scale), 5_000_000_000_000, 1_000_000_000_000_000} {
				total := MaxMoney - aux - bond - 2*uint64(163840*USD/scale) - 1_000_000_000_000
				v := Vault{Total: total, SettleScale: scale, FeeBPS: 2, LiquidationBond: bond, Aux: []Collateral{{3, aux, 5000, 7500}}}
				s := VaultState{Time: 500000000, Trader: total, Aux: []Auxiliary{{aux, USD}}}
				ok(t, v.Validate(s))
				v.Total++
				s.Trader++
				reject(t, v.Validate(s))
			}
		}
	}
}
func TestUSDFills(t *testing.T) {
	v, s, o := fixture()
	open := Step{s.Time + 1, 1, []Fill{{1, USD, 3000 * USD, Taker}}}
	a, err := v.ApplyFills(s, o, open)
	ok(t, err)
	if a.Seq != 1 || a.Fees != 600000 || a.Trader != s.Trader-600000 || a.Positions[0].Quantity != USD {
		t.Fatal(a)
	}
	// Funding of one USD per contract, then a half close.
	o.Feeds[1] = Feed{3100 * USD, 3100 * USD, i(USD * fundingScale), true, false}
	b, err := v.ApplyFills(a, o, Step{a.Time, 1, []Fill{{1, -USD / 2, 3100 * USD, Maker}}})
	ok(t, err)
	if b.RealizedPnL != 4950000000 || b.Positions[0].EntryPrice != 3000*USD || b.Fees != a.Fees {
		t.Fatal(b)
	}
	r, err := v.Evaluate(b, o)
	ok(t, err)
	equal(t, r.Mark.UnrealizedPnL, 4950000000)
	equal(t, r.Mark.TotalPnL, 9900000000)
	c, err := v.ApplyFills(b, o, Step{b.Time, 1, []Fill{{1, USD / 2, 3100 * USD, Maker}}})
	ok(t, err)
	if c.RealizedPnL != 9900000000 || c.Positions[0].Quantity != USD || c.Positions[0].EntryPrice != 3100*USD {
		t.Fatal(c)
	}
	equal(t, c.Positions[0].EntryFunding, USD*fundingScale)
	d, err := v.ApplyFills(c, o, Step{c.Time, 1, []Fill{{1, -2 * USD, 3000 * USD, Maker}}})
	ok(t, err)
	if d.RealizedPnL != -USD || d.Positions[0].Quantity != -USD || d.Seq != 4 {
		t.Fatal(d)
	}
}

func TestAtomicCross(t *testing.T) {
	v, s, o := fixture()
	fills, err := CrossEntry(Fill{1, 100000001, 3000 * USD, Taker}, 60000*USD, Taker)
	ok(t, err)
	a, err := v.ApplyFills(s, o, Step{s.Time, 0, fills})
	ok(t, err)
	want := []Position{{0, -5000000, 60000 * USD, i(0)}, {1, 100000001, 3000 * USD, i(0)}}
	if !reflect.DeepEqual(a.Positions, want) || a.Seq != 1 || a.Fees != 600000 {
		t.Fatal(a)
	}
	// Two bases share a single BTC slot.
	more, err := CrossEntry(Fill{2, 1000000, 150 * USD, Maker}, 60000*USD, Taker)
	ok(t, err)
	b, err := v.ApplyFills(a, o, Step{s.Time, 0, more})
	ok(t, err)
	if len(b.Positions) != 3 || b.Positions[0].Quantity != -5250000 || b.Fees != 630000 || b.Seq != 2 {
		t.Fatal(b)
	}
	o.Feeds[1] = Feed{3100 * USD, 3100 * USD, i(0), true, false}
	o.Feeds[0] = Feed{61000 * USD, 61000 * USD, i(0), true, false}
	close := []Fill{{0, 5000000, 61000 * USD, Taker}, {1, -100000001, 3100 * USD, Taker}}
	c, err := v.ApplyFills(a, o, Step{s.Time + 1, 0, close})
	ok(t, err)
	if len(c.Positions) != 0 || c.Seq != 2 || c.RealizedPnL != 5000000100 || c.Fees != 1220000 || c.Trader+c.Fees != s.Trader {
		t.Fatal(c)
	}
}

func TestRoleAndExclusivity(t *testing.T) {
	a := Fill{1, USD, 3000 * USD, Taker}
	b := Fill{0, -1, 60000 * USD, Taker}
	for _, v := range []struct {
		a, b Role
		want int64
	}{{Taker, Taker, 600000}, {Maker, Taker, 0}, {Taker, Maker, 600000}, {Maker, Maker, 0}} {
		a.Role, b.Role = v.a, v.b
		got, err := Fee([]Fill{a, b}, 100, 2)
		ok(t, err)
		equal(t, got, v.want)
	}
	a.Role, b.Role = Taker, Taker
	// One satoshi cannot shrink the base fee.
	got, err := Fee([]Fill{b, a}, 1, 2)
	ok(t, err)
	equal(t, got, 60000000)
	b.Delta = USD
	c := Fill{2, -1000000, 150 * USD, Taker}
	for _, v := range []struct {
		fills []Fill
		want  int64
	}{
		{[]Fill{a, b}, 12600000}, {[]Fill{a, c}, 630000}, {[]Fill{a, b, c}, 12630000},
		{[]Fill{a, {0, -USD, 60000 * USD, Taker}, c}, 12630000},
		{[]Fill{{1, 1, 499999*USD + 1, Taker}}, 1},
	} {
		got, err := Fee(v.fills, 100, 2)
		ok(t, err)
		equal(t, got, v.want)
	}
}

func TestProverCrossVectors(t *testing.T) {
	// First example of each scale from the prover seed 2027010101.
	for _, v := range []struct {
		id                           int
		q, pa, pb, endA, endB, hedge int64
		notionals                    [4]string
	}{
		{1, -51293932454, 6336877791157, 14416456793846, 25597535528, 75614424545206, 22546689942, [4]string{"3250433813888599", "3250433813930852", "13129982583621", "17048549853635141"}},
		{7, 47269290536, 8378832724327, 39623259356760, 2910391133493, 30231365587479, -99956814464125, [4]string{"39606147839875735807", "39606147839875642116", "13757212406247897753", "30218310010247716852"}},
		{2, 27199778910, 8370443113113, 29520293116282, 8552254772928, 51190126267241, -771246413979, [4]string{"227674202055405722", "227674202055414514", "232619439005633854", "394802013147418343"}},
	} {
		q, err := Hedge(v.id, v.q, v.pa, v.pb)
		ok(t, err)
		if q != v.hedge {
			t.Fatal(q)
		}
		for j, f := range []Fill{{v.id, v.q, v.pa, Taker}, {0, q, v.pb, Taker}, {v.id, -v.q, v.endA, Taker}, {0, -q, v.endB, Taker}} {
			n, err := f.TakerNotional()
			ok(t, err)
			if n.String() != v.notionals[j] {
				t.Fatal(n)
			}
		}
	}
	for _, q := range []int64{-1, 1} {
		h, err := Hedge(1, q, 1, 2)
		ok(t, err)
		if h != -q {
			t.Fatal("half satoshi tie", h)
		}
	}
}

func TestRandomCrossIdentityAndFees(t *testing.T) {
	rng := rand.New(rand.NewSource(2027010101))
	draw := func(lo, hi int64) int64 { return lo + rng.Int63n(hi-lo+1) }
	for k := 0; k < 10000; k++ {
		id := 1 + k%24
		q := draw(1, 100000000000)
		if rng.Intn(2) == 0 {
			q = -q
		}
		pa, pb := draw(10000000, 100000*USD), draw(10000*USD, 500000*USD)
		endA, endB := draw(1000000, 100000*USD), draw(5000*USD, 1000000*USD)
		h, err := Hedge(id, q, pa, pb)
		ok(t, err)
		ratio, discrete, err := CrossPnL(id, q, pa, pb, endA, endB)
		ok(t, err)
		units := big.NewRat(q, catalog[id].scale())
		ideal := new(big.Rat).Mul(units, big.NewRat(pa, pb))
		lhs := new(big.Rat).Mul(units, big.NewRat(endA-pa, 1))
		lhs.Sub(lhs, new(big.Rat).Mul(ideal, big.NewRat(endB-pb, 1)))
		if lhs.Cmp(ratio) != 0 {
			t.Fatal(k, "continuous identity")
		}
		residual := new(big.Rat).Add(ideal, big.NewRat(h, USD))
		if residual.Abs(residual).Cmp(big.NewRat(1, 2*USD)) > 0 {
			t.Fatal(k, "hedge residual")
		}
		diff := new(big.Rat).Sub(discrete, ratio)
		bound := big.NewRat(endB-pb, 2*USD)
		if diff.Abs(diff).Cmp(bound.Abs(bound)) > 0 {
			t.Fatal(k, "PnL bound")
		}
		if h == 0 {
			continue
		}
		for _, fills := range [][]Fill{
			{{id, q, pa, Taker}, {0, h, pb, Taker}}, {{0, -h, endB, Taker}, {id, -q, endA, Taker}},
		} {
			if rng.Intn(3) == 0 {
				fills[0].Role = Maker
			}
			if rng.Intn(3) == 0 {
				fills[1].Role = Maker
			}
			scale := []int64{1, 100}[rng.Intn(2)]
			a, err := fills[0].TakerNotional()
			ok(t, err)
			b, err := fills[1].TakerNotional()
			ok(t, err)
			if a.Cmp(b) > 0 {
				a, b = b, a
			}
			split := add(a, abs(sub(a, b)))
			want := new(big.Int).Quo(split, i(5000*scale))
			got, err := Fee(fills, scale, 2)
			ok(t, err)
			if got.Cmp(want) != 0 {
				t.Fatal(k, got, want)
			}
		}
	}
}

func TestImpliedBook(t *testing.T) {
	base := Book{[]Level{{3000 * USD, USD}}, []Level{{3001 * USD, USD}, {3002 * USD, USD}}}
	btc := Book{[]Level{{60000 * USD, 6000000}, {59999 * USD, USD}}, []Level{{60001 * USD, USD}}}
	book, err := ImpliedBook(1, base, btc)
	ok(t, err)
	if len(book.Bids) != 1 || len(book.Asks) != 3 {
		t.Fatal(book)
	}
	equal(t, book.Bids[0].Sats, 4999916)
	for j, v := range [][2]int64{{5001667, 3001}, {5003334, 599}, {5003417, 2403}} {
		equal(t, book.Asks[j].Sats, v[0])
		if book.Asks[j].DepthUSD.Cmp(big.NewRat(v[1]*USD, 1)) != 0 {
			t.Fatal(book)
		}
	}
	book, err = ImpliedBook(7, Book{Asks: []Level{{2, 1}}}, Book{Bids: []Level{{3, 1}, {2, 2}}})
	ok(t, err)
	if len(book.Asks) != 2 || book.Asks[0].DepthUSD.Cmp(big.NewRat(3, USD)) != 0 {
		t.Fatal(book)
	}
	equal(t, book.Asks[0].Sats, 66666667)
}
func TestAuthorizationAndImmutability(t *testing.T) {
	v, s, o := fixture()
	v.Aux = []Collateral{{2, 1, 7000, 8000}}
	s.Aux = []Auxiliary{{1, 100 * USD}}
	s.Positions = []Position{{0, -1, 60000 * USD, i(-9)}}
	step := Step{s.Time + 1, 1, []Fill{{1, USD, 3000 * USD, Taker}}}
	before, err := s.MarshalBinary()
	ok(t, err)
	next, err := v.ApplyFills(s, o, step)
	ok(t, err)
	if next.Aux[0].LastPrice != 150*USD {
		t.Fatal(next.Aux)
	}
	hash, err := next.Commitment(v.Domain)
	ok(t, err)
	signed := func(d [32]byte) bool { return d == hash }
	unsigned := func([32]byte) bool { return false }
	ok(t, v.VerifyTransition(s, next, o, step, signed, signed))
	reject(t, v.VerifyTransition(s, next, o, step, signed, unsigned))
	reject(t, v.VerifyTransition(s, next, o, step, unsigned, signed))
	reject(t, v.VerifyTransition(s, next, o, step, nil, signed))
	v.Domain.Epoch++
	reject(t, v.VerifyTransition(s, next, o, step, signed, signed))
	v.Domain.Epoch--
	reject(t, v.VerifyTransition(s, s, o, step, signed, signed))
	altered := next.clone()
	altered.Fees--
	altered.Trader++
	reject(t, v.VerifyTransition(s, altered, o, step, signed, signed))
	altered.Positions[0].Quantity = 0
	reject(t, v.VerifyTransition(s, altered, o, step, signed, signed))
	reject(t, v.VerifyTransition(s, next, o, Step{}, signed, signed))
	next.Positions[0].EntryFunding.SetInt64(9)
	next.Positions[1].EntryFunding.SetInt64(10)
	next.Aux[0].Balance++
	equal(t, o.Feeds[1].Funding, 0)
	after, err := s.MarshalBinary()
	ok(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("state mutation")
	}
}

func TestClosedAndHalted(t *testing.T) {
	v, s, o := fixture()
	o.Feeds[8] = Feed{101, 101, i(0), false, false}
	apply := func(q, price int64) (VaultState, error) {
		return v.ApplyFills(s, o, Step{s.Time, 0, []Fill{{8, q, price, Maker}}})
	}
	for _, p := range []int64{95, 107} {
		_, err := apply(1000000, p)
		reject(t, err)
	}
	for _, p := range []int64{96, 106} {
		_, err := apply(1000000, p)
		ok(t, err)
	}
	// At the high collar a short needs IM on 106, even though mark is 101.
	s.Trader = 51
	v.Total = s.Reserve + s.Trader
	_, err := apply(-1000000000, 106)
	reject(t, err)
	s.Trader = 56
	v.Total = s.Reserve + s.Trader
	a, err := apply(-1000000000, 106)
	ok(t, err)
	r, err := v.Evaluate(a, o)
	ok(t, err)
	equal(t, r.Mark.IM, 10100)
	s = a
	o.Feeds[8] = Feed{101, 101, i(0), true, true}
	for _, q := range []int64{-1, 1000000001} {
		if _, err = apply(q, 101); err != ErrHalted {
			t.Fatal(err)
		}
	}
	s.RealizedPnL = -1000000
	for _, q := range []int64{1, 1000000000} {
		_, err = apply(q, 101)
		ok(t, err)
	}
}

func TestAdmissionLimits(t *testing.T) {
	v, s, o := fixture()
	step := Step{s.Time, 0, []Fill{{1, USD, 3000 * USD, Maker}}}
	apply := func() error { _, err := v.ApplyFills(s, o, step); return err }
	// Exactly 10 times the bond and 80 percent of the reserve.
	s.RealizedPnL = 8_000_000_000_000
	ok(t, apply())
	s.RealizedPnL++
	reject(t, apply())
	s.RealizedPnL = 0
	v.LiquidationBond--
	reject(t, apply())
	v.LiquidationBond++
	s.Trader = 1
	v.Total = s.Trader + s.Reserve
	reject(t, apply())
	step.Fills[0].Role = Taker
	reject(t, apply())
	v, s, o = fixture()
	s.Seq = ^uint64(0)
	reject(t, apply())
	s.Seq = 0
	s.Positions = []Position{{1, MaxQuantity, 3000 * USD, i(0)}}
	reject(t, apply())
	s.Positions[0].Quantity = USD
	s.RealizedPnL = MaxRealized
	step.Fills[0] = Fill{1, -USD, 3001 * USD, Maker}
	reject(t, apply())
	s.RealizedPnL = 0
	step.Fills[0].MarketID = 4
	reject(t, apply())
	s.Positions = nil
	for id := 0; id < 16; id++ {
		s.Positions = append(s.Positions, Position{id, 1, USD, i(0)})
		o.Feeds[id] = Feed{USD, USD, i(0), true, false}
	}
	ok(t, v.Validate(s))
	o.Feeds[16] = o.Feeds[15]
	step.Fills[0] = Fill{16, 1, USD, Maker}
	reject(t, apply())
	step.Fills = append(step.Fills, Fill{0, -1, USD, Maker})
	ok(t, apply())
}

func TestMalformedState(t *testing.T) {
	v, s, o := fixture()
	for _, change := range []func(*VaultState){
		func(x *VaultState) { x.Time = 499999999 },
		func(x *VaultState) { x.Trader = ^uint64(0) },
		func(x *VaultState) { x.Trader = 0; x.Reserve = 0 },
		func(x *VaultState) { x.Fees++ },
		func(x *VaultState) { x.ReleaseBond = 1 },
		func(x *VaultState) { x.Pledge.Registered = true },
		func(x *VaultState) { x.Aux = []Auxiliary{{1, 0}} },
		func(x *VaultState) { x.Aux = []Auxiliary{{1, 1}} },
		func(x *VaultState) { x.Positions = []Position{{25, 1, 1, i(0)}} },
		func(x *VaultState) { x.Positions = []Position{{1, 1, 0, i(0)}} },
		func(x *VaultState) { x.Positions = []Position{{1, 1, 1, nil}} },
		func(x *VaultState) { x.Positions = []Position{{1, 1, 1, i(0)}, {1, -1, 1, i(0)}} },
	} {
		x := s.clone()
		change(&x)
		_, err := v.Evaluate(x, o)
		reject(t, err)
	}
	for _, change := range []func(*Vault){
		func(x *Vault) { x.SettleScale = 10 },
		func(x *Vault) { x.FeeBPS = 1 },
		func(x *Vault) { x.FeeFloor = 1 },
		func(x *Vault) { x.LiquidationBond = 1 },
		func(x *Vault) { x.Pledge.Registered = true },
	} {
		x := v
		change(&x)
		reject(t, x.Validate(s))
	}
	v.Aux = []Collateral{{3, 1, 1000, 2000}}
	s.Aux = []Auxiliary{{1, 1}}
	_, err := v.Evaluate(s, o)
	reject(t, err)
	_, err = v.ApplyFills(s, o, Step{s.Time, 0, []Fill{{1, USD, 3000 * USD, Taker}}})
	reject(t, err)
	v.Aux[0].InitialBPS = 10001
	reject(t, v.Validate(s))
	v.Aux[0].MarketID = -1
	reject(t, v.Validate(s))
}

func TestMalformedOrders(t *testing.T) {
	for _, f := range []Fill{
		{-1, 1, 1, Maker}, {25, 1, 1, Maker}, {1, 0, 1, Maker}, {1, 1, 0, Taker}, {1, 1, MaxPrice + 1, Maker},
		{1, -1 << 63, 1, Taker}, {1, MaxQuantity + 1, 1, Taker}, {1, 1, 1, 0},
	} {
		_, err := Fee([]Fill{f}, 1, 2)
		reject(t, err)
		_, err = CrossEntry(f, 1, Taker)
		reject(t, err)
	}
	f := Fill{1, 1, 1, Taker}
	_, err := Fee([]Fill{f, f}, 1, 2)
	reject(t, err)
	_, err = Fee(nil, 1, 2)
	reject(t, err)
	_, err = CrossEntry(f, 1, 0)
	reject(t, err)
	_, err = CrossEntry(f, 3, Taker)
	reject(t, err)
	_, err = CrossEntry(Fill{0, 1, 1, Maker}, 1, Taker)
	reject(t, err)
	_, err = Hedge(1, MaxQuantity, MaxPrice, 1)
	reject(t, err)
	_, _, err = CrossPnL(1, 1, 1, 0, 1, 1)
	reject(t, err)
	_, _, err = CrossPnL(1, 1, 1, 1, 0, 1)
	reject(t, err)
	_, err = ImpliedBook(0, Book{}, Book{})
	reject(t, err)
	for _, book := range []Book{
		{Bids: []Level{{0, 1}}}, {Asks: []Level{{100, -1}}}, {Bids: []Level{{100, 1}, {101, 1}}},
		{Bids: []Level{{101, 1}}, Asks: []Level{{100, 1}}},
	} {
		_, err = ImpliedBook(1, book, Book{})
		reject(t, err)
		_, err = ImpliedBook(1, Book{}, book)
		reject(t, err)
	}
}

// Exercise the first eight-decimal prover trade through the full vault.
// The two legs must not be admitted, charged or sequenced separately.
func TestProverTradeRoundTrip(t *testing.T) {
	v, s, o := fixture()
	s.Trader, s.Reserve = 3_000_000_000_000, 220_000_000_000_000
	v.Total = s.Trader + s.Reserve
	v.LiquidationBond = s.Trader / 10
	const entryA, entryB = 6336877791157, 14416456793846
	const exitA, exitB = 25597535528, 75614424545206
	o.Feeds[1] = Feed{entryA, entryA, i(0), true, false}
	o.Feeds[0] = Feed{entryB, entryB, i(0), true, false}
	fills, err := CrossEntry(Fill{1, -51293932454, entryA, Taker}, entryB, Taker)
	ok(t, err)
	open, err := v.ApplyFills(s, o, Step{s.Time, 0, fills})
	ok(t, err)
	if open.Seq != 1 || open.Fees != 6500867627 || open.Positions[0].Quantity != 22546689942 {
		t.Fatal(open)
	}
	o.Feeds[1] = Feed{exitA, exitA, i(0), true, false}
	o.Feeds[0] = Feed{exitB, exitB, i(0), true, false}
	risk, err := v.Evaluate(open, o)
	ok(t, err)
	equal(t, risk.Mark.TotalPnL, 17035419871009265)
	close := []Fill{{1, 51293932454, exitA, Taker}, {0, -22546689942, exitB, Taker}}
	end, err := v.ApplyFills(open, o, Step{s.Time + 1, 0, close})
	ok(t, err)
	if end.Seq != 2 || len(end.Positions) != 0 || end.RealizedPnL != 17035419871009265 || end.Fees-open.Fees != 34097099707 {
		t.Fatal(end)
	}
}

func TestRandomAtomicIsolation(t *testing.T) {
	rng := rand.New(rand.NewSource(2026123103))
	for k := 0; k < 720; k++ {
		v, s, o := fixture()
		id := 1 + k%24
		scale := catalog[id].scale()
		price := (1 + rng.Int63n(2500)) * USD
		quantity := scale + rng.Int63n(scale)
		if rng.Intn(2) == 0 {
			quantity = -quantity
		}
		fund := rng.Int63() - rng.Int63()
		o.Feeds[id] = Feed{price, price, i(fund), true, false}
		s.Positions = []Position{{0, 1, 60000 * USD, i(-123456789)}}
		before, err := s.Commitment(v.Domain)
		ok(t, err)
		fills, err := CrossEntry(Fill{id, quantity, price, Taker}, 60000*USD, Taker)
		ok(t, err)
		next, err := v.ApplyFills(s, o, Step{s.Time + 1, 1, fills})
		ok(t, err)
		if len(next.Positions) != 2 || next.Positions[0].Quantity != 1+fills[1].Delta || next.Positions[1].Quantity != quantity || next.Trader+next.Fees != s.Trader {
			t.Fatal(k, next)
		}
		equal(t, next.Positions[1].EntryFunding, fund)
		next.Positions[0].EntryFunding.SetInt64(42)
		next.Positions[1].EntryFunding.SetInt64(42)
		equal(t, o.Feeds[id].Funding, fund)
		equal(t, o.Feeds[0].Funding, 0)
		fills[1].Price = 0
		_, err = v.ApplyFills(s, o, Step{s.Time + 1, 1, fills})
		reject(t, err)
		after, err := s.Commitment(v.Domain)
		ok(t, err)
		if before != after {
			t.Fatal(k, "input changed")
		}
	}
}

func TestReviewFixRegressions(t *testing.T) {
	// M1: pure risk-reducing closes bypass liquidation-bond and clearing-reserve caps.
	v, s, o := fixture()
	s.Positions = []Position{{1, USD, 3000 * USD, i(0)}}
	s.RealizedPnL = 8_000_000_000_000 + 1
	_, err := v.ApplyFills(s, o, Step{s.Time, 0, []Fill{{1, -USD, 3000 * USD, Maker}}})
	ok(t, err)
	_, err = v.ApplyFills(s, o, Step{s.Time, 0, []Fill{{1, USD, 3000 * USD, Maker}}})
	reject(t, err)

	v, s, o = fixture()
	s.Positions = []Position{{1, USD, 3000 * USD, i(0)}}
	v.LiquidationBond--
	_, err = v.ApplyFills(s, o, Step{s.Time, 0, []Fill{{1, -USD, 3000 * USD, Maker}}})
	ok(t, err)
	_, err = v.ApplyFills(s, o, Step{s.Time, 0, []Fill{{1, USD, 3000 * USD, Maker}}})
	reject(t, err)

	// RollDelta ErrHalted freezes at anchor funding/seconds instead of erroring.
	haltedAnchor := Anchor{i(-123), Futures{FuturesFloor, 7200000525}, 1400000, 431940}
	last := Feed{7300800481, 7300800400, i(1000), true, false}
	now := Minute{Premium: 1400000, TWAP: 7300800500, Seconds: 432100, Futures: Futures{7199634005, 7200000525}, Open: true, Certified: true}
	got, sec, err := haltedAnchor.Step(22, last, now)
	ok(t, err)
	if sec != 431940 || !got.Halted || got.Mark != last.Mark {
		t.Fatal(got, sec)
	}
	equal(t, got.Funding, -123)

	// L1: InitialBPS > MaintenanceBPS is rejected.
	v, s, _ = fixture()
	v.Aux = []Collateral{{3, 1, 5000, 4000}}
	s.Aux = []Auxiliary{{1, USD}}
	reject(t, v.Validate(s))

	// L2: BIP-65 height-domain upper bound (< 500,000,000).
	v, s, _ = fixture()
	s.MinHeight = 500_000_000
	reject(t, v.Validate(s))
	s.MinHeight = 0
	p := PledgeStatic{
		Registered: true,
		Satoshis:   50_000,
		MinBond:    uint64(100 * USD / v.SettleScale),
		FundHeight: 500_000_000 - 4320,
		Longstop:   500_000_000,
	}
	s.Pledge, v.Pledge = p, p
	s.ReleaseBond = p.MinBond
	s.Trader -= p.MinBond
	reject(t, v.Validate(s))

	// L5: implied bids that floor to zero satoshis are omitted.
	base := Book{Bids: []Level{{1, USD}}}
	btc := Book{Asks: []Level{{2 * USD, USD}}}
	cb, err := ImpliedBook(1, base, btc)
	ok(t, err)
	if len(cb.Bids) != 0 {
		t.Fatalf("expected zero-sat bid dropped, got %+v", cb.Bids)
	}
}

func TestRatio(t *testing.T) {
	for _, c := range []struct{ base, btc, scale, want int64 }{
		{3000 * USD, 60000 * USD, USD, 5_000_000}, {1, 2, 1, 1}, {1, 3, 1, 0}, {2, 3, 1_000_000_000_000, 666_666_666_667},
	} {
		if got, err := Ratio(c.base, c.btc, c.scale); err != nil || got.Cmp(big.NewInt(c.want)) != 0 {
			t.Errorf("%+v: %v, %v", c, got, err)
		}
	}
	if got, err := Ratio(MaxPrice, 1, 1_000_000_000_000); err != nil || got.String() != "1"+strings.Repeat("0", 28) {
		t.Errorf("largest: %v, %v", got, err)
	}
	for _, c := range [][3]int64{{0, 1, 1}, {1, 0, 1}, {MaxPrice + 1, 1, 1}, {1, -1, 1}, {1, 1, 0}} {
		if _, err := Ratio(c[0], c[1], c[2]); err == nil {
			t.Errorf("%v accepted", c)
		}
	}
}
