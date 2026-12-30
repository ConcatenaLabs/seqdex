package lmr

import (
	"bytes"
	"errors"
	"math/big"
	"sort"
)

type DepthSample struct {
	MakerPubKey      []byte
	Pair             string
	FundedDepthAtoms uint64
	DurationBlocks   uint64
	SpreadBps        uint64
}

// FillFee is preverified by the caller. Source labels the settlement path.
type FillFee struct {
	MakerPubKey              []byte
	VerifiedFeeSeqEquivAtoms uint64
	Source                   string
}

type EpochResult struct {
	EpochBudgetAtoms uint64
	UnallocatedAtoms uint64
	Claims           []Claim
}

func integer(n uint64) *big.Int { return new(big.Int).SetUint64(n) }

func bps(n *big.Int, rate uint64) *big.Int {
	product := new(big.Int).Mul(n, integer(rate))
	return product.Quo(product, integer(BasisPoints))
}

// ExpectedFeeAtoms rounds down using the configured fee on a validated config.
func (c Config) ExpectedFeeAtoms(notionalAtoms uint64) uint64 {
	return bps(integer(notionalAtoms), c.FeeBps).Uint64()
}

func (c Config) bounds(index uint64) (start, end *big.Int) {
	period := integer(c.EpochBlocks)
	start = new(big.Int).Mul(integer(index), period)
	return start, new(big.Int).Add(start, period)
}

// EpochBudgetAtoms uses zero-based epochs (start,end]. Differences of
// cumulative floors carry fractional atoms across epoch boundaries.
func (c Config) EpochBudgetAtoms(epochIndex uint64) (uint64, error) {
	if err := c.Validate(); err != nil {
		return 0, err
	}
	emitted := func(height *big.Int) uint64 {
		elapsed := new(big.Int).Sub(height, integer(c.CliffBlocks))
		if elapsed.Sign() <= 0 {
			return 0
		}
		duration := integer(c.Stage1Blocks)
		if elapsed.Cmp(duration) >= 0 {
			return c.TotalAllocationAtoms
		}
		elapsed.Mul(elapsed, integer(c.TotalAllocationAtoms))
		return elapsed.Quo(elapsed, duration).Uint64()
	}
	start, end := c.bounds(epochIndex)
	return emitted(end) - emitted(start), nil
}

type scores map[string]*big.Int

func (s scores) add(key []byte, value *big.Int) error {
	if !validKey(key) {
		return errors.New("invalid maker key length")
	}
	k := string(key)
	if s[k] == nil {
		s[k] = new(big.Int)
	}
	s[k].Add(s[k], value)
	return nil
}

// distribute awards the remaining atoms in descending fractional order.
// Each positive score can receive at most one extra atom.
func (s scores) distribute(budget uint64) map[string]uint64 {
	out := make(map[string]uint64)
	if budget == 0 || len(s) == 0 {
		return out
	}
	total := new(big.Int)
	for _, v := range s {
		total.Add(total, v)
	}
	type fraction struct {
		maker     string
		remainder *big.Int
	}
	fractions := make([]fraction, 0, len(s))
	left := budget
	for maker, v := range s {
		scaled := new(big.Int).Mul(v, integer(budget))
		q, r := new(big.Int).QuoRem(scaled, total, new(big.Int))
		out[maker] = q.Uint64()
		left -= out[maker]
		fractions = append(fractions, fraction{maker, r})
	}
	sort.Slice(fractions, func(i, j int) bool {
		a, b := fractions[i], fractions[j]
		if cmp := a.remainder.Cmp(b.remainder); cmp != 0 {
			return cmp > 0
		}
		return a.maker < b.maker
	})
	for _, f := range fractions[:left] {
		out[f.maker]++
	}
	return out
}

// truncateClaims keeps the largest claims up to limit, preferring lower maker
// keys on equal amounts, and returns them in raw maker byte order.
// It reorders the input slice.
func truncateClaims(claims []Claim, limit int) []Claim {
	byMaker := func(a, b Claim) bool { return bytes.Compare(a.MakerPubKey, b.MakerPubKey) < 0 }
	if len(claims) > limit {
		sort.Slice(claims, func(i, j int) bool {
			a, b := claims[i], claims[j]
			if a.AmountAtoms != b.AmountAtoms {
				return a.AmountAtoms > b.AmountAtoms
			}
			return byMaker(a, b)
		})
		claims = claims[:limit]
	}
	sort.Slice(claims, func(i, j int) bool { return byMaker(claims[i], claims[j]) })
	return claims
}

// ScoreEpoch floors the depth budget and assigns the split remainder to
// fills. Empty buckets and amounts above individual caps stay unallocated,
// as do the smallest claims beyond MaxClaims.
// Claims start at the closing block of the epoch.
func (c Config) ScoreEpoch(index uint64, samples []DepthSample, fills []FillFee) (EpochResult, error) {
	budget, err := c.EpochBudgetAtoms(index)
	if err != nil {
		return EpochResult{}, err
	}
	result := EpochResult{EpochBudgetAtoms: budget, UnallocatedAtoms: budget}
	if budget == 0 {
		return result, nil
	}
	depth, fees := scores{}, scores{}
	for _, s := range samples {
		weight := c.PairWeights[s.Pair]
		if weight == 0 || s.FundedDepthAtoms == 0 || s.DurationBlocks == 0 || s.SpreadBps > c.MaxDepthSpreadBps {
			continue
		}
		i := sort.Search(len(c.SpreadTiers), func(i int) bool { return c.SpreadTiers[i].MaxSpreadBps >= s.SpreadBps })
		score := integer(s.FundedDepthAtoms)
		score.Mul(score, integer(s.DurationBlocks))
		score.Mul(score, integer(c.SpreadTiers[i].WeightBps))
		score.Mul(score, integer(weight))
		if err := depth.add(s.MakerPubKey, score); err != nil {
			return EpochResult{}, err
		}
	}
	for _, f := range fills {
		if f.VerifiedFeeSeqEquivAtoms == 0 {
			continue
		}
		if f.Source == "" {
			return EpochResult{}, errors.New("missing verified fee source")
		}
		if err := fees.add(f.MakerPubKey, integer(f.VerifiedFeeSeqEquivAtoms)); err != nil {
			return EpochResult{}, err
		}
	}
	depthBudget := bps(integer(budget), c.DepthWeightBps).Uint64()
	awards := depth.distribute(depthBudget)
	for maker, amount := range fees.distribute(budget - depthBudget) {
		capAtoms := bps(fees[maker], c.FeeRebateCapBps)
		if capAtoms.Cmp(integer(amount)) < 0 {
			amount = capAtoms.Uint64()
		}
		awards[maker] += amount
	}
	makers := make([]string, 0, len(awards))
	for k, n := range awards {
		if n > 0 {
			makers = append(makers, k)
		}
	}
	if len(makers) == 0 {
		return result, nil
	}
	_, end := c.bounds(index)
	if !end.IsUint64() {
		return EpochResult{}, errors.New("claim block height overflow")
	}
	start := end.Uint64()
	if start >= heightLimit || c.Stage2Blocks >= heightLimit-start {
		return EpochResult{}, errors.New("claim block height overflow")
	}
	digest := c.Digest()
	claims := make([]Claim, 0, len(makers))
	for _, k := range makers {
		claims = append(claims, Claim{
			Asset:                c.Asset,
			VestCMR:              c.VestCMR,
			ConfigDigest:         digest,
			EpochIndex:           index,
			ClaimStartBlock:      start,
			Stage2UnlockEndBlock: start + c.Stage2Blocks,
			StakingLockEndBlock:  start + c.StakingLockBlocks,
			MakerPubKey:          []byte(k),
			AmountAtoms:          awards[k],
		})
	}
	result.Claims = truncateClaims(claims, MaxClaims)
	for _, claim := range result.Claims {
		result.UnallocatedAtoms -= claim.AmountAtoms
	}
	return result, nil
}
