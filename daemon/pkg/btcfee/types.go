// Package btcfee builds and verifies Bitcoin staker payout batches.
package btcfee

import (
	"crypto/sha256"
	"errors"
	"math/big"
)

const (
	MinStakeWeightBTC    = 40_000 * 100_000_000
	TauBTC               = 5_000
	MaxBatchOutputs      = 256
	SnapshotWindowBlocks = 6
	GammaOver            = 500_000
	MaxMoneySeq          = 400_000_000 * 100_000_000
	MaxMoneySeqReserve   = 1_000_000_000_000
	MaxBatchCapSats      = 100_000_000_000
	MaxSPVTxBytes        = 100_000
	ForbiddenSPVTxBytes  = 64
	MaxSPVMerkleDepth    = 24
	MaxSPVTxIndex        = (1 << 24) - 1
)

// Q64 is one satoshi in balance units. Treat it as read-only.
var Q64 = sats(1)

func integer(n uint64) *big.Int { return new(big.Int).SetUint64(n) }
func sats(n uint64) *big.Int    { return new(big.Int).Lsh(integer(n), 64) }

type Script22 [22]byte

// Balances holds signed Q64.64 values at arbitrary precision, including
// values outside signed 128-bit storage. Missing entries represent zero.
type Balances map[Script22]*big.Int

type Snapshot struct {
	Balances Balances
	Weights  map[Script22]uint64
}

type Output struct {
	SPK    Script22
	Amount uint64
}

// BatchTx describes the payout prefix and the immediately following OP_RETURN.
// The caller authenticates PrevoutSPK against vin[0] and supplies confirmed
// Bitcoin transaction metadata before verification.
type BatchTx struct {
	PrevoutSPK []byte
	Outputs    []Output
	OpReturn   []byte

	Height        uint32
	TxIndex       uint32
	MerkleDepth   uint8
	IsCoinbase    bool
	StrippedBytes uint32
}

func IsValidP2WPKH(spk []byte) bool {
	return len(spk) == 22 && spk[0] == 0 && spk[1] == 0x14
}

// EligibleSet filters stake already aggregated by payout script.
func EligibleSet(weights map[Script22]uint64) (map[Script22]uint64, *big.Int) {
	eligible := make(map[Script22]uint64)
	total := new(big.Int)
	for spk, w := range weights {
		if w >= MinStakeWeightBTC && IsValidP2WPKH(spk[:]) {
			eligible[spk] = w
			total.Add(total, integer(w))
		}
	}
	return eligible, total
}

func MaxBatchPaid(bMin uint16) (uint64, error) {
	if bMin == 0 || bMin >= 10_000 {
		return 0, errors.New("b_min outside [1, 9999]")
	}
	// The available amount is exactly divisible by 10,000. Divide first
	// so the product fits in uint64 even at 9,999 basis points.
	const perBasisPoint = (MaxMoneySeq - MaxMoneySeqReserve) / 10_000
	limit := perBasisPoint * uint64(bMin)
	if limit > MaxBatchCapSats {
		limit = MaxBatchCapSats
	}
	return limit, nil
}

func AllowanceSat(paidSat uint64, bMin uint16) (uint64, error) {
	limit, err := MaxBatchPaid(bMin)
	if err != nil {
		return 0, err
	}
	if paidSat > limit {
		return 0, errors.New("batch exceeds payout ceiling")
	}
	return 10_000 * paidSat / uint64(bMin), nil
}

func RecipientSPKHash(prevoutSPK []byte) ([32]byte, error) {
	if !IsValidP2WPKH(prevoutSPK) {
		return [32]byte{}, errors.New("vin[0] prevout must be P2WPKH")
	}
	return sha256.Sum256(prevoutSPK), nil
}

func OpReturnPayload(hash [32]byte) []byte {
	return append([]byte{0x6a, 0x20}, hash[:]...)
}
