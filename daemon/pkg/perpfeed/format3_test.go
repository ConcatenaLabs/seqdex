package perpfeed

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
)

// The votes of the oracle's own certificate. It is of two markets, so Ingest would
// refuse it before it looks at them.
func TestOracleVectorCertificate(t *testing.T) {
	t.Parallel()
	var v struct {
		SeqAsset string `json:"seq_asset_internal"`
		QC       struct {
			Committee []string
			ChainID   string `json:"chain_id"`
			CertHex   string `json:"cert_hex"`
		}
	}
	data, err := os.ReadFile("testdata/perp-format3.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Committee: v.QC.Committee, ChainID: v.QC.ChainID, Epoch: 7, SeqAsset: v.SeqAsset}
	q, err := newQuorum(cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(v.QC.CertHex)
	if err != nil {
		t.Fatal(err)
	}
	c, err := decodeCert(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.verify(q); err != nil {
		t.Fatal(err)
	}
	if c.step != 1_798_000_020 || len(c.anchors) != 2 || c.anchors[1] != (anchor{22, 1_400_000}) {
		t.Fatalf("%+v", c.checkpoint)
	}
	raw[len(raw)-1] ^= 1
	if c, err = decodeCert(raw); err != nil {
		t.Fatal(err)
	}
	if err := c.verify(q); !errors.Is(err, ErrSignature) {
		t.Fatalf("a changed vote: %v", err)
	}
	// The committee hash binds the order of the keys.
	cfg.Committee[0], cfg.Committee[1] = cfg.Committee[1], cfg.Committee[0]
	if q, err = newQuorum(cfg); err != nil {
		t.Fatal(err)
	}
	if err := c.verify(q); !errors.Is(err, ErrContext) {
		t.Fatalf("another committee: %v", err)
	}
}

func TestSeriesBound(t *testing.T) {
	t.Parallel()
	var s series
	for k := int64(maxBars + 10); k > 10; k-- { // newest first
		s.at(k*60+59, 60).addStep(uint32(k*60), price{k, 1})
	}
	if s.at(60, 60) != nil {
		t.Fatal("made a bar older than a full series")
	}
	for k := int64(maxBars + 11); k < maxBars+20; k++ {
		s.at(k*60, 60).addStep(uint32(k*60), price{k, 1})
	}
	s.at((maxBars+15)*60, 60)
	if len(s.bars) != maxBars {
		t.Fatalf("%d bars", len(s.bars))
	}
	for k, b := range s.bars {
		if want := int64(k + 20); b.t != want*60 || b.open.num != want {
			t.Fatalf("bar %d: %+v", k, b)
		}
	}
	// A gap filled late in a full series costs the oldest bar.
	s = series{}
	for k := int64(0); k < maxBars; k++ {
		s.at(k*120, 60)
	}
	if b := s.at(180, 60); b == nil || b.t != 180 || len(s.bars) != maxBars || s.bars[0].t != 120 || s.bars[1].t != 180 || s.bars[2].t != 240 {
		t.Fatalf("%+v", s.bars[:3])
	}
}

func TestStepBound(t *testing.T) {
	t.Parallel()
	s := &Store{steps: make(map[uint32]*step)}
	for k := uint32(1); k <= maxSteps+5; k++ {
		if err := s.observe(k*60, 0, &observation{}); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.steps) != maxSteps || s.floor != 300 || s.wants(300, 1) || !s.wants(360, 1) || s.wants(360, 0) {
		t.Fatalf("%d steps above %d", len(s.steps), s.floor)
	}
	// One older than all that wait is refused, and stays so.
	s.floor = 0
	if err := s.observe(120, 0, &observation{}); err != nil || len(s.steps) != maxSteps || s.floor != 120 {
		t.Fatalf("%v: %d steps above %d", err, len(s.steps), s.floor)
	}
}

func TestPriceText(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		p    price
		unit Unit
		want string
	}{
		{price{}, USD, ""}, {price{7, 1}, USD, "7"}, {price{1e16, 1}, USD, "10000000000000000"},
		{price{1, 3}, BTC, "333333333333"}, {price{2, 3}, BTC, "666666666667"}, {price{1, 2e12}, BTC, "1"},
		{price{1, 1e16}, BTC, ""}, // under half a part
		{price{1e16, 1}, BTC, ""}, // over what a price may be
		{price{1e16, 1e12}, BTC, "10000000000000000"},
	} {
		if got := x.p.text(x.unit); got != x.want {
			t.Errorf("%+v in %v: %q, want %q", x.p, x.unit, got, x.want)
		}
	}
	if a, b := (price{1e16 - 1, 1e16}), (price{1e16 - 2, 1e16 - 1}); !b.less(a) || a.less(b) || a.less(a) {
		t.Error("ratios that differ by 1 in 10^32 compare wrongly")
	}
}

// The states Ingest does not lead to unless the clock is set back.
func TestMarketsBounds(t *testing.T) {
	t.Parallel()
	const now = 120 // less than maxAge, so a zero step is not old by itself
	ready := func(latest, cert uint32) *Store {
		s := &Store{latest: latest, certStep: cert}
		for id := range s.feeds {
			s.feeds[id] = perpmath.Feed{Mark: 1, TWAP: 1, Funding: new(big.Int), Open: true}
		}
		return s
	}
	for _, s := range []*Store{{}, ready(60, 60)} {
		if _, err := s.Markets(Unit(2), now); !errors.Is(err, ErrMarket) {
			t.Errorf("unknown unit: %v", err)
		}
	}
	for _, x := range []struct {
		latest, cert uint32
		err          error
		rate         bool
	}{
		{0, 0, ErrUnavailable, false},
		{60, 0, nil, false},
		{60, 60, nil, true},
		{now + maxAhead, now + maxAhead, nil, true},
		{60, now + maxAhead + 1, nil, false},
		{now + maxAhead + 1, 60, ErrUnavailable, false},
	} {
		m, err := ready(x.latest, x.cert).Markets(USD, now)
		if !errors.Is(err, x.err) {
			t.Errorf("%+v: %v", x, err)
		} else if err == nil && (m[1].FundingRateE8 != "") != x.rate {
			t.Errorf("%+v: rate %q", x, m[1].FundingRateE8)
		}
	}
}
