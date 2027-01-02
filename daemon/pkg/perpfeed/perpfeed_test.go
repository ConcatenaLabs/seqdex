package perpfeed_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"math/big"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpfeed"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpfeed/feedtest"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
)

const t0 = 1_798_000_020 / 604800 * 604800 // starts a bucket of every interval

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newStore(t *testing.T, c perpfeed.Config) *perpfeed.Store {
	t.Helper()
	s, err := perpfeed.New(c)
	must(t, err)
	return s
}

// quorumStep has the first five signers agree on a minute.
func quorumStep(t *testing.T, c *feedtest.Committee, s *perpfeed.Store, step uint32, f feedtest.Feeds) {
	t.Helper()
	for j := 0; j < 5; j++ {
		must(t, s.Ingest(feedtest.Line(c.Round(j, step, f)), int64(step)))
	}
}

func candles(t *testing.T, s *perpfeed.Store, id int, u perpfeed.Unit, interval int64) []perpfeed.Candle {
	t.Helper()
	out, err := s.Candles(id, u, interval, perpfeed.MaxLimit)
	must(t, err)
	return out
}

// The vector is vectors/perp-format3.json of sequentia-oracle, written by its own
// signer code. It pins the builder of these tests and the reader to one encoding.
func TestOracleVector(t *testing.T) {
	t.Parallel()
	var v struct {
		Leaf  string
		Proof []string
		Root  struct{ Message, Signature string }
		QC    struct {
			Committee []string
			ChainID   string `json:"chain_id"`
			CertHex   string `json:"cert_hex"`
		}
	}
	data, err := os.ReadFile("testdata/perp-format3.json")
	must(t, err)
	must(t, json.Unmarshal(data, &v))
	const step = 1_798_000_020
	c := feedtest.New()
	cfg := c.Config()
	if !reflect.DeepEqual(cfg.Committee, v.QC.Committee) {
		t.Fatal("other test keys")
	}
	cfg.ChainID = v.QC.ChainID
	s := newStore(t, cfg)

	feeds := feedtest.Flat(1)
	for id := range feeds {
		feeds[id].Mark, feeds[id].TWAP = 10_000_000_000+int64(id), 10_000_000_000-int64(id)
		feeds[id].Funding = big.NewInt(-123456789)
	}
	r := c.Round(0, step, feeds)
	if r.Openings[22].Leaf != v.Leaf || !reflect.DeepEqual(r.Openings[22].Proof, v.Proof) || r.Message[76:140] != v.Root.Message[76:140] {
		t.Fatal("leaf, proof or root differ from the oracle's")
	}
	// The oracle's own signature is taken, and then those of four others.
	r.Message, r.Signature = v.Root.Message, v.Root.Signature
	must(t, s.Ingest(feedtest.Line(r), step))
	for j := 1; j < 5; j++ {
		if _, err := s.Markets(perpfeed.USD, step); !errors.Is(err, perpfeed.ErrUnavailable) {
			t.Fatalf("a price from %d signers: %v", j, err)
		}
		must(t, s.Ingest(feedtest.Line(c.Round(j, step, feeds)), step))
	}
	got, err := s.Markets(perpfeed.USD, step)
	must(t, err)
	want := perpfeed.Market{MarketID: 22, Mark: "10000000022", TWAP60: "9999999978", Funding: "-123456789",
		Open24h: "10000000022", High24h: "10000000022", Low24h: "10000000022", VolumeUSD24h: "0", SessionOpen: true}
	if len(got) != perpmath.MarketCount || got[22] != want {
		t.Fatalf("got %+v", got)
	}

	// Its certificate verifies, and covers two markets only.
	line := feedtest.Line(feedtest.Cert{Kind: "cert", Step: step, Cert: v.QC.CertHex})
	if err := s.Ingest(line, step); !errors.Is(err, perpfeed.ErrContext) {
		t.Fatalf("partial certificate: %v", err)
	}
}

func flip(h string, at int) string {
	b, _ := hex.DecodeString(h)
	if at < 0 {
		at += len(b)
	}
	b[at] ^= 1
	return hex.EncodeToString(b)
}

func TestIngestRefusesBadRounds(t *testing.T) {
	t.Parallel()
	c := feedtest.New()
	other := feedtest.New()
	other.Seq[0]++
	f := feedtest.Flat(100)
	cases := map[string]struct {
		change func(*feedtest.Round)
		want   error
	}{
		"signature":       {func(r *feedtest.Round) { r.Signature = flip(r.Signature, -1) }, perpfeed.ErrSignature},
		"root":            {func(r *feedtest.Round) { r.Message = flip(r.Message, 40) }, perpfeed.ErrSignature},
		"short signature": {func(r *feedtest.Round) { r.Signature = r.Signature[2:] }, perpfeed.ErrRecord},
		"not hex":         {func(r *feedtest.Round) { r.Message = "zz" }, perpfeed.ErrRecord},
		"version":         {func(r *feedtest.Round) { r.Message = flip(r.Message, 0) }, perpfeed.ErrRecord},
		"depth":           {func(r *feedtest.Round) { r.Message = flip(r.Message, 37) }, perpfeed.ErrRecord},
		"no beacon":       {func(r *feedtest.Round) { r.Message = r.Message[:156] + strings.Repeat("0", 64) }, perpfeed.ErrRecord},
		"foreign key":     {func(r *feedtest.Round) { r.Message = flip(r.Message, 1) }, perpfeed.ErrSigner},
		"no message":      {func(r *feedtest.Round) { r.Message = "" }, perpfeed.ErrRecord},
		"mark":            {func(r *feedtest.Round) { r.Openings[3].Leaf = flip(r.Openings[3].Leaf, 67) }, perpfeed.ErrOpening},
		"identity":        {func(r *feedtest.Round) { r.Openings[3].Leaf = flip(r.Openings[3].Leaf, 5) }, perpfeed.ErrOpening},
		"decimals":        {func(r *feedtest.Round) { r.Openings[3].Leaf = flip(r.Openings[3].Leaf, 99) }, perpfeed.ErrOpening},
		"unknown market":  {func(r *feedtest.Round) { r.Openings[24].Leaf = flip(r.Openings[24].Leaf, 2) }, perpfeed.ErrOpening},
		"leaf prefix":     {func(r *feedtest.Round) { r.Openings[3].Leaf = flip(r.Openings[3].Leaf, 0) }, perpfeed.ErrOpening},
		"leaf not hex":    {func(r *feedtest.Round) { r.Openings[3].Leaf = "x" }, perpfeed.ErrOpening},
		"proof":           {func(r *feedtest.Round) { r.Openings[3].Proof[7] = flip(r.Openings[3].Proof[7], 0) }, perpfeed.ErrOpening},
		"proof length":    {func(r *feedtest.Round) { r.Openings[3].Proof = r.Openings[3].Proof[:7] }, perpfeed.ErrOpening},
		"missing opening": {func(r *feedtest.Round) { r.Openings = r.Openings[1:] }, perpfeed.ErrOpening},
		"repeated":        {func(r *feedtest.Round) { r.Openings[3] = r.Openings[4] }, perpfeed.ErrOpening},
		"seconds":         {func(r *feedtest.Round) { *r = c.Round(0, t0+1, f) }, perpfeed.ErrTime},
		"ahead":           {func(r *feedtest.Round) { *r = c.Round(0, t0+180, f) }, perpfeed.ErrTime},
		"other SEQ":       {func(r *feedtest.Round) { *r = other.Round(0, t0, f) }, perpfeed.ErrOpening},
		"price range":     {func(r *feedtest.Round) { *r = c.Round(0, t0, feedtest.Flat(perpmath.MaxPrice+1)) }, perpfeed.ErrOpening},
		"no price":        {func(r *feedtest.Round) { *r = c.Round(0, t0, feedtest.Flat(0)) }, perpfeed.ErrOpening},
		"funding range": {func(r *feedtest.Round) {
			g := feedtest.Flat(1)
			g[9].Funding = new(big.Int).Lsh(big.NewInt(-1), 127)
			*r = c.Round(0, t0, g)
		}, perpfeed.ErrOpening},
	}
	s := newStore(t, c.Config())
	for name, x := range cases {
		r := c.Round(0, t0, f)
		x.change(&r)
		if err := s.Ingest(feedtest.Line(r), t0); !errors.Is(err, x.want) {
			t.Errorf("%s: got %v, want %v", name, err, x.want)
		}
	}
	for _, line := range []string{"", "null", "[]", "{", "{}", `{"message":1}`, `{"cert":"zz"}`, `{"cert":"00"}`, "\xff"} {
		if err := s.Ingest([]byte(line), t0); !errors.Is(err, perpfeed.ErrRecord) {
			t.Errorf("%q: %v", line, err)
		}
	}
	must(t, s.Ingest([]byte(`{"kind":"vote","checkpoint":"00"}`), t0))
	// A line is bounded before it is parsed.
	vote := append([]byte(`{"kind":"vote"}`), bytes.Repeat([]byte{' '}, 1<<20)...)
	must(t, s.Ingest(vote[:1<<20], t0))
	if err := s.Ingest(vote[:1<<20+1], t0); !errors.Is(err, perpfeed.ErrRecord) {
		t.Errorf("a line over the bound: %v", err)
	}
	// Nothing refused was counted: signer 0 still is one of the five.
	quorumStep(t, c, s, t0, f)
	if _, err := s.Markets(perpfeed.USD, t0); err != nil {
		t.Fatal(err)
	}
}

func TestQuorum(t *testing.T) {
	t.Parallel()
	c := feedtest.New()
	s := newStore(t, c.Config())
	// One signer's repeats and second thoughts are one voice.
	for j := 0; j < 6; j++ {
		must(t, s.Ingest(feedtest.Line(c.Round(0, t0, feedtest.Flat(int64(900+j)))), t0))
	}
	// A minute is settled by observations of that minute alone.
	for j := 1; j < 5; j++ {
		must(t, s.Ingest(feedtest.Line(c.Round(j, t0+60, feedtest.Flat(1))), t0+60))
	}
	if _, err := s.Markets(perpfeed.USD, t0); !errors.Is(err, perpfeed.ErrUnavailable) {
		t.Fatal(err)
	}
	for j, p := range []int64{100, 101, 102, 103} {
		f := feedtest.Flat(p)
		f[5].Open = j > 1    // three of five with signer 0
		f[6].Halted = j > 1  // two of five
		f[7].Halted = j != 0 // three of five
		must(t, s.Ingest(feedtest.Line(c.Round(j+1, t0, f)), t0))
	}
	got, err := s.Markets(perpfeed.USD, t0)
	must(t, err)
	if got[1].Mark != "102" || !got[5].SessionOpen || got[6].Halted || !got[7].Halted {
		t.Fatalf("median: %+v", got)
	}
	// A late signer changes nothing that was served.
	for j := 5; j < 7; j++ {
		must(t, s.Ingest(feedtest.Line(c.Round(j, t0, feedtest.Flat(1))), t0))
	}
	again, err := s.Markets(perpfeed.USD, t0)
	must(t, err)
	if !reflect.DeepEqual(got, again) {
		t.Fatal("a settled minute changed")
	}
	if c := candles(t, s, 7, perpfeed.USD, 60); len(c) != 0 {
		t.Fatalf("candles of a halted market: %+v", c)
	}
	if _, err := s.Markets(perpfeed.USD, t0+181); !errors.Is(err, perpfeed.ErrUnavailable) {
		t.Fatal("old prices served")
	}
	if c := candles(t, s, 1, perpfeed.USD, 60); len(c) != 1 {
		t.Fatal("the history went with the price")
	}
}

func TestCertificates(t *testing.T) {
	t.Parallel()
	c := feedtest.New()
	s := newStore(t, c.Config())
	f := feedtest.Flat(100)
	f[9].Open = false
	quorumStep(t, c, s, t0, f)
	rate := func(id int, now int64) string {
		t.Helper()
		m, err := s.Markets(perpfeed.USD, now)
		must(t, err)
		return m[id].FundingRateE8
	}
	premiums := [perpmath.MarketCount]int64{1: -80_000, 2: 90_000, 9: 90_000}
	good := c.Cert(t0, premiums, 0, 2, 3, 4, 6)
	wrongChain, wrongEpoch := feedtest.New(), feedtest.New()
	wrongChain.Chain[0]++
	wrongEpoch.Epoch++
	tamper := func(at int) feedtest.Cert { x := good; x.Cert = flip(x.Cert, at); return x }
	for name, x := range map[string]struct {
		cert feedtest.Cert
		want error
	}{
		"four votes":      {c.Cert(t0, premiums, 0, 1, 2, 3), perpfeed.ErrRecord},
		"one vote twice":  {c.Cert(t0, premiums, 0, 0, 1, 2, 3), perpfeed.ErrRecord},
		"chain":           {wrongChain.Cert(t0, premiums, 0, 1, 2, 3, 4), perpfeed.ErrContext},
		"epoch":           {wrongEpoch.Cert(t0, premiums, 0, 1, 2, 3, 4), perpfeed.ErrContext},
		"ahead":           {c.Cert(t0+180, premiums, 0, 1, 2, 3, 4), perpfeed.ErrTime},
		"vote":            {tamper(-1), perpfeed.ErrSignature},
		"premium":         {tamper(4 + 78 + 34), perpfeed.ErrSignature},
		"futures of BTC":  {tamper(4 + 78 + 18), perpfeed.ErrRecord},
		"length":          {feedtest.Cert{Kind: "cert", Cert: good.Cert + "00"}, perpfeed.ErrRecord},
		"truncated":       {feedtest.Cert{Kind: "cert", Cert: good.Cert[:40]}, perpfeed.ErrRecord},
		"length overflow": {feedtest.Cert{Kind: "cert", Cert: "ffffffff" + good.Cert[8:]}, perpfeed.ErrRecord},
	} {
		if err := s.Ingest(feedtest.Line(x.cert), t0); !errors.Is(err, x.want) {
			t.Errorf("%s: got %v, want %v", name, err, x.want)
		}
	}
	if r := rate(1, t0); r != "" {
		t.Fatalf("funding rate %q without a certificate", r)
	}
	must(t, s.Ingest(feedtest.Line(good), t0))
	for id, want := range map[int]string{0: "1250", 1: "-30000", 2: "40000", 9: "0"} {
		if r := rate(id, t0); r != want {
			t.Errorf("market %d: rate %s, want %s", id, r, want)
		}
	}
	// An older certificate does not replace it, and an old one is not current.
	must(t, s.Ingest(feedtest.Line(c.Cert(t0-60, [perpmath.MarketCount]int64{}, 0, 1, 2, 3, 4)), t0))
	if r := rate(1, t0); r != "-30000" {
		t.Fatal(r)
	}
	quorumStep(t, c, s, t0+240, f)
	if r := rate(1, t0+240); r != "" {
		t.Fatalf("funding rate %q of a stale certificate", r)
	}
}

// The candles are compared with a plain model of them, in big.Rat, whatever order
// the minutes arrive in.
func TestCandlesModel(t *testing.T) {
	t.Parallel()
	const minutes, id = 70, 24 // over an hour
	c := feedtest.New()
	rnd := rand.New(rand.NewSource(1))
	base, btc := make([]int64, minutes), make([]int64, minutes)
	lines := make([][][]byte, minutes)
	var signing sync.WaitGroup
	for k := range lines {
		base[k], btc[k] = 1+rnd.Int63n(perpmath.MaxPrice/100), perpmath.MaxPrice-rnd.Int63n(perpmath.MaxPrice/2)
		f := feedtest.Flat(btc[k])
		f[id].Mark = base[k]
		signing.Add(1)
		go func() {
			defer signing.Done()
			for j := 0; j < 5; j++ {
				lines[k] = append(lines[k], feedtest.Line(c.Round(j, uint32(t0+60*k), f)))
			}
		}()
	}
	signing.Wait()
	model := func(u perpfeed.Unit, interval int64) []perpfeed.Candle {
		var out []perpfeed.Candle
		var o, h, l, cl *big.Rat
		text := func(r *big.Rat) string {
			scale := int64(1)
			if u == perpfeed.BTC {
				scale = 1_000_000_000_000
			}
			return new(big.Rat).Mul(r, big.NewRat(scale, 1)).FloatString(0) // half away from zero
		}
		for k := 0; k < minutes; k++ {
			p := big.NewRat(base[k], 1)
			if u == perpfeed.BTC {
				p = big.NewRat(base[k], btc[k])
			}
			ts := int64(t0 + 60*k)
			if n := len(out); n == 0 || out[n-1].T != ts-ts%interval {
				out = append(out, perpfeed.Candle{T: ts - ts%interval, V: "0"})
				o, h, l = p, p, p
			}
			cl = p
			if p.Cmp(h) > 0 {
				h = p
			}
			if p.Cmp(l) < 0 {
				l = p
			}
			x := &out[len(out)-1]
			x.O, x.H, x.L, x.C = text(o), text(h), text(l), text(cl)
		}
		return out
	}
	for _, order := range [][]int{rnd.Perm(minutes), rnd.Perm(minutes)} {
		s := newStore(t, c.Config())
		for _, k := range order {
			for _, line := range lines[k] {
				must(t, s.Ingest(line, t0+60*minutes))
			}
		}
		for _, u := range []perpfeed.Unit{perpfeed.USD, perpfeed.BTC} {
			for _, interval := range perpfeed.Intervals {
				if got, want := candles(t, s, id, u, interval), model(u, interval); !reflect.DeepEqual(got, want) {
					t.Fatalf("%v %d: got %+v, want %+v", u, interval, got, want)
				}
			}
		}
		last, err := s.Candles(id, perpfeed.USD, 60, 3)
		must(t, err)
		if want := model(perpfeed.USD, 60)[minutes-3:]; !reflect.DeepEqual(last, want) {
			t.Fatalf("the newest three: %+v", last)
		}
	}
	s := newStore(t, c.Config())
	for _, x := range []struct {
		id       int
		unit     perpfeed.Unit
		interval int64
		want     error
	}{{-1, 0, 60, perpfeed.ErrMarket}, {perpmath.MarketCount, 0, 60, perpfeed.ErrMarket}, {0, perpfeed.BTC, 60, perpfeed.ErrMarket},
		{1, 7, 60, perpfeed.ErrMarket}, {1, 0, 61, perpfeed.ErrInterval}, {1, 0, 0, perpfeed.ErrInterval}} {
		if _, err := s.Candles(x.id, x.unit, x.interval, 1); !errors.Is(err, x.want) {
			t.Errorf("%+v: %v", x, err)
		}
	}
}

func TestClosedSessionsAndDay(t *testing.T) {
	t.Parallel()
	c := feedtest.New()
	s := newStore(t, c.Config())
	step := func(at uint32, usd, btc int64, open bool) {
		f := feedtest.Flat(usd)
		f[0].Mark, f[0].TWAP = btc, btc
		f[8].Open = open
		quorumStep(t, c, s, at, f)
	}
	step(t0, 50, 1000, true)
	step(t0+3600, 400, 1000, true)
	step(t0+7200, 200, 500, true)
	step(t0+90000, 300, 1000, false) // 25 hours after the first
	now := int64(t0 + 90000)
	usd, err := s.Markets(perpfeed.USD, now)
	must(t, err)
	btc, err := s.Markets(perpfeed.BTC, now)
	must(t, err)
	m := usd[8]
	if m.Mark != "300" || m.SessionOpen || m.Open24h != "400" || m.High24h != "400" || m.Low24h != "200" {
		t.Errorf("closed market: %+v", m)
	}
	if m = usd[1]; m.Low24h != "200" || m.High24h != "400" || m.Open24h != "400" || !m.SessionOpen {
		t.Errorf("open market: %+v", m)
	}
	if len(btc) != perpmath.MarketCount-1 || btc[0].MarketID != 1 {
		t.Fatalf("pairs against BTC: %+v", btc)
	}
	want := perpfeed.Market{MarketID: 8, Mark: "300000000000", TWAP60: "300000000000", Open24h: "400000000000", High24h: "400000000000", Low24h: "400000000000", VolumeUSD24h: "0"}
	if btc[7] != want {
		t.Errorf("pair: %+v", btc[7])
	}
	if c := candles(t, s, 8, perpfeed.USD, 86400); len(c) != 1 || c[0].C != "200" {
		t.Errorf("a closed hour made a candle: %+v", c)
	}
	step(t0+180000, 300, 1000, false)
	usd, err = s.Markets(perpfeed.USD, t0+180000)
	must(t, err)
	if m = usd[8]; m.Open24h != "" || m.High24h != "" || m.Low24h != "" {
		t.Errorf("a day without prices: %+v", m)
	}
}

func signerOf(c *feedtest.Committee, j int) (key [32]byte) {
	copy(key[:], schnorr.SerializePubKey(c.Keys[j].PubKey()))
	return
}

func crossing(signerA, signerB [32]byte, at uint32, fills ...perpmath.Fill) *perprelay.CrossTerms {
	t := &perprelay.CrossTerms{MarketID: uint8(fills[0].MarketID), PricedInBTC: len(fills) == 2}
	t.A.Signer, t.B.Signer = signerA, signerB
	t.A.Next.Time, t.B.Next.Time = at, at
	t.A.Step.Fills = fills
	return t
}

func TestRecordCross(t *testing.T) {
	t.Parallel()
	c := feedtest.New()
	maker, trader := signerOf(c, 0), signerOf(c, 1)
	cfg := c.Config()
	cfg.TradeSigners = []string{hex.EncodeToString(maker[:])}
	s := newStore(t, cfg)
	quorumStep(t, c, s, t0, feedtest.Flat(3000*perpmath.USD))

	eth := perpmath.Fill{MarketID: 1, Delta: 2 * perpmath.USD, Price: 3000 * perpmath.USD, Role: perpmath.Taker}
	btc := perpmath.Fill{MarketID: 0, Delta: -10_000_000, Price: 60_000 * perpmath.USD, Role: perpmath.Taker}
	d := func(n byte) [32]byte { return [32]byte{n} }
	if s.RecordCross(crossing(trader, trader, t0, eth), d(1), d(2), t0) {
		t.Fatal("recorded a crossing nobody vouched for")
	}
	if s.RecordCross(crossing(maker, trader, t0-901, eth), d(1), d(2), t0) || s.RecordCross(crossing(maker, trader, t0+901, eth), d(1), d(2), t0) {
		t.Fatal("recorded a state of another time")
	}
	if !s.RecordCross(crossing(trader, maker, t0, eth, btc), d(1), d(2), t0) {
		t.Fatal("refused a good crossing")
	}
	// The maker's leg is spent, whatever it is paired with, and until its time is up.
	if s.RecordCross(crossing(maker, trader, t0, eth, btc), d(2), d(9), t0+900) || s.RecordCross(crossing(maker, trader, t0, eth), d(2), d(9), t0+901) {
		t.Fatal("recorded twice")
	}
	sell := eth
	sell.Delta, sell.Role = 1, perpmath.Maker // the other side took it, and sold
	if !s.RecordCross(crossing(maker, trader, t0+60, sell), d(3), d(4), t0+60) {
		t.Fatal("refused a good crossing")
	}
	trades := func(id int, u perpfeed.Unit) []perpfeed.Trade {
		t.Helper()
		out, err := s.Trades(id, u, 10)
		must(t, err)
		return out
	}
	first := perpfeed.Trade{Price: "300000000000", Size: "200000000", Side: "buy", TS: t0}
	if got := trades(1, perpfeed.USD); !reflect.DeepEqual(got, []perpfeed.Trade{{Price: "300000000000", Size: "1", Side: "sell", TS: t0 + 60}, first}) {
		t.Errorf("ETH-USD: %+v", got)
	}
	if got := trades(0, perpfeed.USD); !reflect.DeepEqual(got, []perpfeed.Trade{{Price: "6000000000000", Size: "10000000", Side: "sell", TS: t0}}) {
		t.Errorf("BTC-USD: %+v", got)
	}
	first.Price = "50000000000" // 3000/60000 in 1/10^12
	if got := trades(1, perpfeed.BTC); !reflect.DeepEqual(got, []perpfeed.Trade{first}) {
		t.Errorf("ETH-BTC: %+v", got)
	}
	if got, _ := s.Trades(1, perpfeed.USD, 1); len(got) != 1 || got[0].Size != "1" {
		t.Errorf("the newest: %+v", got)
	}
	if got := candles(t, s, 1, perpfeed.USD, 3600); len(got) != 1 || got[0].V != "200000001" {
		t.Errorf("volume: %+v", got)
	}
	if got := candles(t, s, 1, perpfeed.BTC, 3600); len(got) != 1 || got[0].V != "200000000" {
		t.Errorf("volume in BTC: %+v", got)
	}
	m, err := s.Markets(perpfeed.USD, t0+60)
	must(t, err)
	if m[1].VolumeUSD24h != "600000003000" || m[0].VolumeUSD24h != "600000000000" {
		t.Errorf("volumes: %+v", m[:2])
	}
	// Volume alone makes no candle, and the tape is bounded.
	eth.Delta = 1
	for k := 0; k < perpfeed.MaxLimit+5; k++ {
		if !s.RecordCross(crossing(maker, trader, t0+120, eth), [32]byte{7, byte(k), byte(k >> 8)}, d(0), t0+120) {
			t.Fatal(k)
		}
	}
	if got := candles(t, s, 1, perpfeed.USD, 60); len(got) != 1 {
		t.Errorf("candles: %+v", got)
	}
	if got, _ := s.Trades(1, perpfeed.USD, 5000); len(got) != perpfeed.MaxLimit || got[len(got)-1].TS != t0+120 {
		t.Errorf("tape of %d", len(got))
	}
}

func TestRecordCrossRefusesBadTerms(t *testing.T) {
	t.Parallel()
	c := feedtest.New()
	maker := signerOf(c, 0)
	cfg := c.Config()
	cfg.TradeSigners = cfg.Committee[:1]
	s := newStore(t, cfg)
	eth := perpmath.Fill{MarketID: 1, Delta: 1, Price: 3000, Role: perpmath.Taker}
	btc := perpmath.Fill{MarketID: 0, Delta: -1, Price: 60_000, Role: perpmath.Taker}
	empty := crossing(maker, maker, t0, eth)
	empty.A.Step.Fills = nil
	ofBTC := crossing(maker, maker, t0, btc)
	ofBTC.PricedInBTC = true
	noBTC := crossing(maker, maker, t0, eth)
	noBTC.PricedInBTC = true
	a, b := [32]byte{1}, [32]byte{2}
	for name, x := range map[string]*perprelay.CrossTerms{"no fills": empty, "BTC in BTC": ofBTC, "no BTC price": noBTC} {
		if s.RecordCross(x, a, b, t0) {
			t.Errorf("%s: recorded", name)
		}
	}
	// Nothing refused has spent a digest.
	if !s.RecordCross(crossing(maker, maker, t0, eth, btc), a, b, t0) {
		t.Fatal("refused a good crossing")
	}
}

// Requests read the clock before they wait for the store, so they may come to it
// in another order than that of their times.
func TestRecordCrossOutOfOrder(t *testing.T) {
	t.Parallel()
	c := feedtest.New()
	maker, trader := signerOf(c, 0), signerOf(c, 1)
	cfg := c.Config()
	cfg.TradeSigners = cfg.Committee[:1]
	fillOf := func(size int64) perpmath.Fill {
		return perpmath.Fill{MarketID: 1, Delta: size, Price: 1, Role: perpmath.Taker}
	}
	tape := func(s *perpfeed.Store) []perpfeed.Trade {
		t.Helper()
		out, err := s.Trades(1, perpfeed.USD, perpfeed.MaxLimit)
		must(t, err)
		return out
	}

	s := newStore(t, cfg)
	old, other := crossing(maker, trader, t0, fillOf(1)), [32]byte{99}
	if !s.RecordCross(old, [32]byte{1}, other, t0) || !s.RecordCross(crossing(maker, trader, t0+901, fillOf(2)), [32]byte{2}, other, t0+901) {
		t.Fatal("refused a good crossing")
	}
	// The second one had the first digest forgotten.
	if s.RecordCross(old, [32]byte{1}, other, t0) || s.RecordCross(old, [32]byte{1}, other, t0+900) {
		t.Fatal("a delayed request recorded a forgotten digest again")
	}
	if !s.RecordCross(crossing(maker, trader, t0+30, fillOf(3)), [32]byte{3}, other, t0+30) {
		t.Fatal("refused a delayed crossing")
	}
	want := []perpfeed.Trade{{Price: "1", Size: "3", Side: "buy", TS: t0 + 901}, {Price: "1", Size: "2", Side: "buy", TS: t0 + 901}, {Price: "1", Size: "1", Side: "buy", TS: t0}}
	if got := tape(s); !reflect.DeepEqual(got, want) {
		t.Fatalf("tape: %+v", got)
	}

	// Each crossing is sent twice, over more than a window of times, all at once.
	const n = 200
	s = newStore(t, cfg)
	var wg sync.WaitGroup
	for _, k := range rand.New(rand.NewSource(1)).Perm(2 * n) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k := k % n
			at := uint32(t0 + 10*k)
			s.RecordCross(crossing(maker, trader, at, fillOf(int64(k+1))), [32]byte{byte(k), 1}, other, int64(at))
		}()
	}
	wg.Wait()
	got, seen := tape(s), make(map[string]bool)
	if len(got) == 0 {
		t.Fatal("nothing recorded")
	}
	for k, x := range got {
		if seen[x.Size] {
			t.Errorf("crossing %s is on the tape twice", x.Size)
		}
		seen[x.Size] = true
		if k > 0 && x.TS > got[k-1].TS {
			t.Errorf("trade at %d is listed after one at %d", x.TS, got[k-1].TS)
		}
	}
}

func TestConfig(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*perpfeed.Config){
		"six keys":    func(c *perpfeed.Config) { c.Committee = c.Committee[1:] },
		"key twice":   func(c *perpfeed.Config) { c.Committee[1] = c.Committee[0] },
		"not a point": func(c *perpfeed.Config) { c.Committee[1] = strings.Repeat("f", 64) },
		"chain":       func(c *perpfeed.Config) { c.ChainID = "00" },
		"asset":       func(c *perpfeed.Config) { c.SeqAsset = "" },
		"signer":      func(c *perpfeed.Config) { c.TradeSigners = []string{"02" + c.Committee[0]} },
		"source":      func(c *perpfeed.Config) { c.Sources = []string{""} },
		"url":         func(c *perpfeed.Config) { c.Sources = []string{"http://"} },
	} {
		c := feedtest.New().Config()
		change(&c)
		if _, err := perpfeed.New(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	path := filepath.Join(t.TempDir(), "feed.json")
	good := string(feedtest.Line(feedtest.New().Config()))
	for text, ok := range map[string]bool{good: true, good + "{}": false, strings.Replace(good, "{", `{"extra":1,`, 1): false, "": false} {
		must(t, os.WriteFile(path, []byte(text), 0o600))
		if _, err := perpfeed.Load(path); (err == nil) != ok {
			t.Errorf("%.40q: %v", text, err)
		}
	}
}

type syncBuffer struct {
	sync.Mutex
	bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.Lock()
	defer b.Unlock()
	return b.Buffer.Write(p)
}

func (b *syncBuffer) String() string {
	b.Lock()
	defer b.Unlock()
	return b.Buffer.String()
}

// Five logs over HTTP and files, with a broken source beside them, while readers run.
func TestFollow(t *testing.T) {
	t.Parallel()
	c := feedtest.New()
	now := uint32(time.Now().Unix() / 60 * 60)
	dir := t.TempDir()
	cfg := c.Config()
	srv := httptest.NewServer(http.FileServer(http.Dir(dir)))
	defer srv.Close()
	for j := 0; j < 5; j++ {
		var b bytes.Buffer
		b.WriteString("not a record\n")
		for k := uint32(0); k < 60; k++ { // over one read of 1 MiB
			b.Write(feedtest.Line(c.Round(j, now-60*(59-k), feedtest.Flat(int64(1000+k)))))
			b.WriteByte('\n')
		}
		b.WriteString(`{"message":"unfinished`)
		name := strconv.Itoa(j) + ".log"
		must(t, os.WriteFile(filepath.Join(dir, name), b.Bytes(), 0o600))
		src := filepath.Join(dir, name)
		if j%2 == 0 {
			src = srv.URL + "/" + name
		}
		cfg.Sources = append(cfg.Sources, src)
	}
	cfg.Sources = append(cfg.Sources, srv.URL+"/none?token=hidden", dir)
	s := newStore(t, cfg)
	stop := make(chan struct{})
	defer close(stop)
	var out syncBuffer
	s.Follow(stop, log.New(&out, "", 0))
	deadline := time.Now().Add(30 * time.Second)
	for {
		got := candles(t, s, 1, perpfeed.USD, 60)
		if len(got) == 60 && got[59].C == "1059" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("read %d minutes: %s", len(got), out.String())
		}
		if _, err := s.Markets(perpfeed.BTC, int64(now)); err != nil && !errors.Is(err, perpfeed.ErrUnavailable) {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	for !strings.Contains(out.String(), "source 6: answered HTTP 404") || !strings.Contains(out.String(), "source 7: not a regular file") || !strings.Contains(out.String(), "record refused") {
		if time.Now().After(deadline) {
			t.Fatalf("log: %s", out.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if strings.Contains(out.String(), "hidden") {
		t.Fatal("a source URL was logged")
	}
}

// A server may answer a range with less than was asked for, here with less than one
// line. Without a logger the standard one is used.
func TestFollowShortRanges(t *testing.T) {
	var out syncBuffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	const chunk, minutes = 16 << 10, 10
	c := feedtest.New()
	now := uint32(time.Now().Unix() / 60 * 60)
	var b bytes.Buffer
	for k := uint32(0); k < minutes; k++ {
		for j := 0; j < 5; j++ {
			line := feedtest.Line(c.Round(j, now-60*(minutes-1-k), feedtest.Flat(int64(1000+k))))
			// As long as a signer's own, which has fields that are not read.
			line = append([]byte(`{"unread":"`+strings.Repeat("x", 6<<10)+`",`), line[1:]...)
			if len(line) <= 20<<10 {
				t.Fatalf("a line of %d bytes", len(line))
			}
			b.Write(append(line, '\n'))
		}
	}
	if b.Len() <= 1<<20 {
		t.Fatalf("%d bytes are a single read", b.Len())
	}
	data := b.Bytes()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		from, to, _ := strings.Cut(strings.TrimPrefix(r.Header.Get("Range"), "bytes="), "-")
		first, err1 := strconv.Atoi(from)
		last, err2 := strconv.Atoi(to)
		if err1 != nil || err2 != nil || first > last {
			t.Errorf("range %q", r.Header.Get("Range"))
		}
		if first >= len(data) {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		end := min(last+1, first+chunk, len(data))
		w.Header().Set("Content-Range", "bytes "+strconv.Itoa(first)+"-"+strconv.Itoa(end-1)+"/"+strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(data[first:end])
	}))
	defer srv.Close()
	cfg := c.Config()
	cfg.Sources = []string{srv.URL, filepath.Join(t.TempDir(), "none")}
	s := newStore(t, cfg)
	stop := make(chan struct{})
	defer close(stop)
	s.Follow(stop, nil)
	deadline := time.Now().Add(30 * time.Second)
	for len(candles(t, s, 1, perpfeed.USD, 60)) != minutes || !strings.Contains(out.String(), "perp feed source 2: ") {
		if time.Now().After(deadline) {
			t.Fatalf("read %d minutes: %s", len(candles(t, s, 1, perpfeed.USD, 60)), out.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if strings.Contains(out.String(), "source 1") {
		t.Fatalf("log: %s", out.String())
	}
}

// Closing stop ends a request the server never answers, and is not logged.
func TestFollowStops(t *testing.T) {
	t.Parallel()
	asked, ended := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(asked)
		<-r.Context().Done()
		close(ended)
	}))
	defer srv.Close()
	cfg := feedtest.New().Config()
	cfg.Sources = []string{srv.URL}
	var out syncBuffer
	stop := make(chan struct{})
	newStore(t, cfg).Follow(stop, log.New(&out, "", 0))
	<-asked
	closed := time.Now()
	close(stop)
	<-ended
	if d := time.Since(closed); d > 5*time.Second { // the client gives up after ten
		t.Fatalf("the request ended after %v", d)
	}
	if out.String() != "" {
		t.Fatalf("log: %s", out.String())
	}
}

func TestConcurrentUse(t *testing.T) {
	t.Parallel()
	c := feedtest.New()
	maker := signerOf(c, 0)
	cfg := c.Config()
	cfg.TradeSigners = cfg.Committee[:1]
	s := newStore(t, cfg)
	var wg sync.WaitGroup
	for j := 0; j < 7; j++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for k := uint32(0); k < 20; k++ {
				if err := s.Ingest(feedtest.Line(c.Round(j, t0+60*k, feedtest.Flat(int64(k+1)))), t0+1200); err != nil {
					t.Error(err)
				}
				s.RecordCross(crossing(maker, maker, t0, perpmath.Fill{MarketID: 1, Delta: 1, Price: 1, Role: perpmath.Taker}), [32]byte{byte(j), byte(k), 1}, [32]byte{byte(j), byte(k), 2}, t0)
			}
		}()
		go func() {
			defer wg.Done()
			for k := 0; k < 50; k++ {
				_, _ = s.Markets(perpfeed.USD, t0+1200)
				_, _ = s.Candles(1, perpfeed.BTC, 300, 10)
				_, _ = s.Trades(1, perpfeed.USD, 10)
			}
		}()
	}
	wg.Wait()
	if got := candles(t, s, 1, perpfeed.USD, 60); len(got) != 20 {
		t.Fatalf("%d candles", len(got))
	}
	if got, _ := s.Trades(1, perpfeed.USD, 1000); len(got) != 140 {
		t.Fatalf("%d trades", len(got))
	}
}
