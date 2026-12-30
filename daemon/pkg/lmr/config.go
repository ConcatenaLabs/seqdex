// Package lmr scores liquidity rewards from funded depth and verified fees.
package lmr

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sort"
	"strings"
)

const (
	BasisPoints                 uint64 = 10_000
	DefaultTotalAllocationAtoms uint64 = 100_000_000 * 100_000_000
	blocksPerMonth              uint64 = 43_200
	DefaultCliffBlocks                 = blocksPerMonth
	DefaultStage1Blocks                = 60 * blocksPerMonth
	DefaultStage2Blocks                = 12 * blocksPerMonth
	DefaultStakingLockBlocks           = 6 * blocksPerMonth
	DefaultEpochBlocks                 = blocksPerMonth
	DefaultDepthWeightBps       uint64 = 6_000
	DefaultFillWeightBps        uint64 = 4_000
	DefaultFeeRebateCapBps      uint64 = 8_000
	DefaultFeeBps               uint64 = 5
	DefaultMaxDepthSpreadBps    uint64 = 100
	defaultTightSpreadBps              = 25
	defaultWideWeightBps               = 5_000
	defaultPair                        = "SEQ/BTC"
	defaultPairWeight                  = 1
	configDomain                       = "SeqDEX/LMR/config/v1"
)

type SpreadTier struct {
	MaxSpreadBps uint64
	WeightBps    uint64
}

type Config struct {
	TotalAllocationAtoms uint64
	CliffBlocks          uint64
	Stage1Blocks         uint64
	Stage2Blocks         uint64
	StakingLockBlocks    uint64
	EpochBlocks          uint64
	DepthWeightBps       uint64
	FillWeightBps        uint64
	FeeRebateCapBps      uint64
	FeeBps               uint64
	MaxDepthSpreadBps    uint64
	SpreadTiers          []SpreadTier
	PairWeights          map[string]uint64
}

func DefaultConfig() Config {
	return Config{
		TotalAllocationAtoms: DefaultTotalAllocationAtoms,
		CliffBlocks:          DefaultCliffBlocks,
		Stage1Blocks:         DefaultStage1Blocks,
		Stage2Blocks:         DefaultStage2Blocks,
		StakingLockBlocks:    DefaultStakingLockBlocks,
		EpochBlocks:          DefaultEpochBlocks,
		DepthWeightBps:       DefaultDepthWeightBps,
		FillWeightBps:        DefaultFillWeightBps,
		FeeRebateCapBps:      DefaultFeeRebateCapBps,
		FeeBps:               DefaultFeeBps,
		MaxDepthSpreadBps:    DefaultMaxDepthSpreadBps,
		SpreadTiers: []SpreadTier{
			{defaultTightSpreadBps, BasisPoints},
			{DefaultMaxDepthSpreadBps, defaultWideWeightBps},
		},
		PairWeights: map[string]uint64{defaultPair: defaultPairWeight},
	}
}

// Validate allows a zero cliff, a disabled bucket and a zero rebate cap.
// Pair names are opaque, case-sensitive identifiers supplied by the caller.
func (c Config) Validate() error {
	switch {
	case c.TotalAllocationAtoms == 0:
		return errors.New("allocation must be positive")
	case c.Stage1Blocks == 0 || c.Stage2Blocks == 0 || c.StakingLockBlocks == 0 || c.EpochBlocks == 0:
		return errors.New("stage, lock and epoch durations must be positive")
	case c.CliffBlocks > ^uint64(0)-c.Stage1Blocks:
		return errors.New("stage 1 end overflows block height")
	case c.DepthWeightBps > BasisPoints || c.FillWeightBps != BasisPoints-c.DepthWeightBps:
		return errors.New("bucket weights must total 10000 bps")
	case c.FeeRebateCapBps > BasisPoints:
		return errors.New("rebate cap exceeds 10000 bps")
	case c.FeeBps == 0 || c.FeeBps >= BasisPoints:
		return errors.New("fee must be between 1 and 9999 bps")
	case c.MaxDepthSpreadBps == 0 || len(c.SpreadTiers) == 0:
		return errors.New("positive spread limit and tiers required")
	}
	var prev uint64
	for _, t := range c.SpreadTiers {
		if t.MaxSpreadBps <= prev || t.WeightBps == 0 {
			return errors.New("spread thresholds must increase and weights must be positive")
		}
		prev = t.MaxSpreadBps
	}
	if prev != c.MaxDepthSpreadBps {
		return errors.New("last tier must end at maximum spread")
	}
	for p, w := range c.PairWeights {
		if p == "" || strings.TrimSpace(p) != p || w == 0 {
			return errors.New("invalid pair name or weight")
		}
	}
	return nil
}

// Digest encodes integers, counts and byte lengths as big-endian uint64.
// Tiers retain threshold order. Pair names sort by raw bytes.
func (c Config) Digest() [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte(configDomain))
	put := func(n uint64) {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], n)
		h.Write(b[:])
	}
	for _, n := range []uint64{
		c.TotalAllocationAtoms, c.CliffBlocks, c.Stage1Blocks, c.Stage2Blocks, c.StakingLockBlocks, c.EpochBlocks,
		c.DepthWeightBps, c.FillWeightBps, c.FeeRebateCapBps, c.FeeBps, c.MaxDepthSpreadBps,
	} {
		put(n)
	}
	put(uint64(len(c.SpreadTiers)))
	for _, t := range c.SpreadTiers {
		put(t.MaxSpreadBps)
		put(t.WeightBps)
	}
	pairs := make([]string, 0, len(c.PairWeights))
	for p := range c.PairWeights {
		pairs = append(pairs, p)
	}
	sort.Strings(pairs)
	put(uint64(len(pairs)))
	for _, p := range pairs {
		put(uint64(len(p)))
		h.Write([]byte(p))
		put(c.PairWeights[p])
	}
	var d [sha256.Size]byte
	h.Sum(d[:0])
	return d
}
