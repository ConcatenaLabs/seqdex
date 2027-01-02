package perpfeed

import (
	"math/big"
	"math/bits"
	"sort"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
)

// Intervals are the candle lengths served, in seconds. Buckets align to the epoch.
var Intervals = [...]int64{60, 300, 900, 3600, 14400, 86400, 604800}

// maxBars bounds each series. At 60 seconds it must cover the 24-hour figures.
const maxBars = 1500

// price is an exact ratio of two oracle prices. In USD the divisor is 1. In BTC it
// is the BTC mark of the same step, so nothing is rounded until a price is served.
type price struct{ num, den int64 }

func (p price) less(q price) bool {
	ah, al := bits.Mul64(uint64(p.num), uint64(q.den))
	bh, bl := bits.Mul64(uint64(q.num), uint64(p.den))
	return ah < bh || ah == bh && al < bl
}

// bar holds the steps and fills of one bucket. Until a step falls into it, it has
// volume and no prices.
type bar struct {
	t                      int64
	first, last            uint32 // the steps of open and close
	open, high, low, close price
	volume, usd            *big.Int // base atoms and 1/10^8 USD, nil for none
}

// series is ordered by time. Steps may arrive in any order: the result does not
// depend on it.
type series struct{ bars []bar }

// at finds or makes the bar of time ts. It is nil for a time older than a full
// series reaches.
func (s *series) at(ts, interval int64) *bar {
	t := ts - ts%interval
	k := sort.Search(len(s.bars), func(k int) bool { return s.bars[k].t >= t })
	if k < len(s.bars) && s.bars[k].t == t {
		return &s.bars[k]
	}
	if len(s.bars) >= maxBars {
		if k == 0 {
			return nil
		}
		copy(s.bars, s.bars[1:k])
		k--
	} else {
		s.bars = append(s.bars, bar{})
		copy(s.bars[k+1:], s.bars[k:])
	}
	s.bars[k] = bar{t: t}
	return &s.bars[k]
}

func (b *bar) addStep(step uint32, p price) {
	if b.first == 0 {
		b.first, b.last = step, step
		b.open, b.high, b.low, b.close = p, p, p, p
		return
	}
	if step < b.first {
		b.first, b.open = step, p
	}
	if step > b.last {
		b.last, b.close = step, p
	}
	if b.high.less(p) {
		b.high = p
	}
	if p.less(b.low) {
		b.low = p
	}
}

func (b *bar) addFill(size int64, usd *big.Int) {
	if b.volume == nil {
		b.volume, b.usd = new(big.Int), new(big.Int)
	}
	b.volume.Add(b.volume, big.NewInt(size))
	b.usd.Add(b.usd, usd)
}

// history is one market in one unit, at every interval.
type history [len(Intervals)]series

func (h *history) addStep(step uint32, p price) {
	for k, interval := range Intervals {
		if b := h[k].at(int64(step), interval); b != nil {
			b.addStep(step, p)
		}
	}
}

func (h *history) addFill(ts, size int64, usd *big.Int) {
	for k, interval := range Intervals {
		if b := h[k].at(ts, interval); b != nil {
			b.addFill(size, usd)
		}
	}
}

// text writes a price in the unit's smallest parts. It is empty for one outside
// the domain of prices, which no reader would take.
func (p price) text(unit Unit) string {
	if p.num == 0 {
		return ""
	}
	n := big.NewInt(p.num)
	if unit == BTC {
		var err error
		if n, err = perpmath.Ratio(p.num, p.den, ratioScale); err != nil {
			return ""
		}
	}
	if n.Sign() <= 0 || n.Cmp(big.NewInt(perpmath.MaxPrice)) > 0 {
		return ""
	}
	return n.String()
}
