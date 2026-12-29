package paylock

import "testing"

func TestSplit(t *testing.T) {
	for _, c := range []struct {
		have  []uint64
		total uint64
		share uint64
		need  bool
	}{
		{[]uint64{80_000}, 20_000, 2_500, true},                               // one coin serves one taker
		{[]uint64{2_500, 2_500, 2_500, 2_500, 70_000}, 20_000, 2_500, false},  // half used up: enough still
		{[]uint64{2_500, 2_500, 70_000, 10, 10, 10, 10}, 20_000, 2_500, true}, // dust serves nobody
		{[]uint64{8_000}, 20_000, 980, true},                                  // no more than the wallet has, less its fee
		{nil, 20_000, 0, false},
	} {
		if share, need := split(c.have, c.total, 8); share != c.share || need != c.need {
			t.Errorf("%v for %d: %d %v", c.have, c.total, share, need)
		}
	}
}
