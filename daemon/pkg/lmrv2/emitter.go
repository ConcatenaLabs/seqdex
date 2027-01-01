// Package lmrv2 computes liquidity rewards and claim proofs for version 2 vaults.
package lmrv2

const (
	EpochBlocks  = 1_440
	CliffBlocks  = 43_200
	Stage1Epochs = 1_800
	Stage2Blocks = 518_400
	heightLimit  = 500_000_000
)

// EMax returns the last epoch whose vest ends in the BIP-65 height domain.
// Zero means that even epoch one would end too late.
func EMax(genesis, cliff uint32) uint32 {
	offset := uint64(genesis) + uint64(cliff) + Stage2Blocks
	if offset >= heightLimit {
		return 0
	}
	return uint32((heightLimit - 1 - offset) / EpochBlocks)
}

// Heights checks the horizon before narrowing either height to 32 bits.
func Heights(genesis, cliff, epoch uint32) (claimStart, stage2End uint32, ok bool) {
	if epoch == 0 || epoch > EMax(genesis, cliff) {
		return 0, 0, false
	}
	start := genesis + cliff + epoch*EpochBlocks
	return start, start + Stage2Blocks, true
}

// share computes floor(x * total / 1800) for x <= 1800. Both products
// and their final sum fit even at the largest possible reserve.
func share(total uint64, x uint32) uint64 {
	q, r := total/Stage1Epochs, total%Stage1Epochs
	return uint64(x)*q + uint64(x)*r/Stage1Epochs
}

// Baseline is the periodic first difference E_e.
func Baseline(total uint64, epoch uint32) uint64 {
	if epoch == 0 {
		return 0
	}
	m := (epoch - 1) % Stage1Epochs
	return share(total, m+1) - share(total, m)
}

// RateCap is twice E_e, including after stage one.
func RateCap(total uint64, epoch uint32) uint64 { return 2 * Baseline(total, epoch) }

// Cap is the cumulative release ceiling. Test the remaining room before
// adding the final stage-one increment, since the sum can overflow.
func Cap(total uint64, epoch uint32, cumReleased uint64) uint64 {
	if epoch <= Stage1Epochs {
		return share(total, epoch)
	}
	last := Baseline(total, Stage1Epochs)
	if cumReleased >= total-last {
		return total
	}
	return cumReleased + last
}

func min64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

// AwardLimit mirrors the emitter's award_limit. As in the contract, the
// caller checks Heights and reserve conservation separately. An overdrawn
// stage-one cap has no available award.
func AwardLimit(total uint64, epoch uint32, cumReleased, remaining uint64) uint64 {
	room := Baseline(total, Stage1Epochs)
	if epoch <= Stage1Epochs {
		cap := share(total, epoch)
		if cumReleased >= cap {
			return 0
		}
		room = cap - cumReleased
	}
	return min64(remaining, min64(room, RateCap(total, epoch)))
}
