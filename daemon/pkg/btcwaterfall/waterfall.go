// Package btcwaterfall validates recipient-bound Bitcoin fee batches and
// the interval tree transitions used to mint BtcFeeCredit.
package btcwaterfall

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math/big"

	"github.com/aejkcs50/seqdex/daemon/pkg/btcfee"
)

const (
	MinStakeSEQAtoms     = btcfee.MinStakeWeightBTC
	MaxBatchOutputs      = btcfee.MaxBatchOutputs
	MinBatchPayoutSats   = btcfee.TauBTC
	MaxBatchPayoutSats   = btcfee.MaxBatchCapSats
	MaxMoneySEQ          = btcfee.MaxMoneySeq
	SnapshotWindowBlocks = btcfee.SnapshotWindowBlocks
	GammaOverSats        = btcfee.GammaOver
	MinFeeBPS            = 1
	MaxFeeBPS            = 9_999
)

// SignedQ64 holds a signed deficit in units of 2^-64 satoshis.
// A missing balance means zero. Snapshot inputs are read-only.
type SignedQ64 = *big.Int

type Script = btcfee.Script22
type Output = btcfee.Output
type Snapshot = btcfee.Snapshot

// Stake is one active position, including delegated stake. SPK is decoded.
type Stake struct {
	SPK    []byte
	Weight uint64
}

// EligibleSet applies the floor after pooling all positions by script.
// An empty set can still be the current state when settling a frozen batch.
func EligibleSet(active []Stake) (map[Script]uint64, error) {
	weights := make(map[Script]uint64)
	for _, stake := range active {
		if !btcfee.IsValidP2WPKH(stake.SPK) {
			continue
		}
		var key Script
		copy(key[:], stake.SPK)
		if stake.Weight > ^uint64(0)-weights[key] {
			return nil, errors.New("stake sum overflows uint64")
		}
		weights[key] += stake.Weight
	}
	for key, weight := range weights {
		if weight < MinStakeSEQAtoms {
			delete(weights, key)
		}
	}
	return weights, nil
}

// ComputeWaterfall shares btcfee's exact Q64.64 accrual and allocation
// with the verifier. Carry limits are admission checks, separate from ranking.
func ComputeWaterfall(ref Snapshot, paidSats uint64) ([]Output, error) {
	if paidSats > MaxBatchPayoutSats {
		return nil, errors.New("batch exceeds payout ceiling")
	}
	return btcfee.Waterfall(ref, paidSats)
}

// MaxBatchPayoutForFeeBPS reserves 10^12 atoms below MaxMoneySEQ.
func MaxBatchPayoutForFeeBPS(bMin uint16) (uint64, error) {
	return btcfee.MaxBatchPaid(bMin)
}

// AllowanceSat returns floor(10000 * paidSats / bMin) for a valid batch size.
func AllowanceSat(paidSats uint64, bMin uint16) (uint64, error) {
	if paidSats < MinBatchPayoutSats {
		return 0, errors.New("batch below minimum payout")
	}
	return btcfee.AllowanceSat(paidSats, bMin)
}

// TxOut is an output from the confirmed transaction, in wire order.
type TxOut struct {
	SPK  []byte
	Sats uint64
}

// Batch describes a confirmed transaction. The caller supplies the spent
// vin[0] script from chain state and the metadata from the inclusion proof.
type Batch struct {
	Height, TxIndex  uint32
	MerkleDepth      uint8
	IsCoinbase       bool
	StrippedLen      uint32
	PrevoutSPK       []byte
	RecipientSPKHash [32]byte
	Vout             []TxOut
	MPay             uint32
}

// VerifyBatchBinding checks the Type 0x01 bounds and the exact commitment
// immediately following the payout prefix. Later change outputs are allowed.
func VerifyBatchBinding(tx Batch) error {
	if tx.IsCoinbase || tx.TxIndex == 0 || tx.TxIndex > btcfee.MaxSPVTxIndex ||
		tx.MerkleDepth == 0 || tx.MerkleDepth > btcfee.MaxSPVMerkleDepth ||
		tx.TxIndex>>tx.MerkleDepth != 0 || tx.StrippedLen == 0 ||
		tx.StrippedLen == btcfee.ForbiddenSPVTxBytes || tx.StrippedLen > btcfee.MaxSPVTxBytes {
		return errors.New("invalid Bitcoin inclusion metadata")
	}
	if !btcfee.IsValidP2WPKH(tx.PrevoutSPK) || sha256.Sum256(tx.PrevoutSPK) != tx.RecipientSPKHash {
		return errors.New("recipient does not match vin[0]")
	}
	if tx.MPay == 0 || tx.MPay > MaxBatchOutputs || int(tx.MPay) >= len(tx.Vout) ||
		!bytes.Equal(tx.Vout[tx.MPay].SPK, btcfee.OpReturnPayload(tx.RecipientSPKHash)) {
		return errors.New("missing or invalid recipient commitment at m_pay")
	}
	return nil
}

func (tx Batch) payoutTx() (btcfee.BatchTx, error) {
	if err := VerifyBatchBinding(tx); err != nil {
		return btcfee.BatchTx{}, err
	}
	outs := make([]Output, tx.MPay)
	for i, out := range tx.Vout[:tx.MPay] {
		if !btcfee.IsValidP2WPKH(out.SPK) {
			return btcfee.BatchTx{}, errors.New("invalid payout script")
		}
		copy(outs[i].SPK[:], out.SPK)
		outs[i].Amount = out.Sats
	}
	return btcfee.BatchTx{
		Height: tx.Height, TxIndex: tx.TxIndex, MerkleDepth: tx.MerkleDepth,
		IsCoinbase: tx.IsCoinbase, StrippedBytes: tx.StrippedLen,
		PrevoutSPK: tx.PrevoutSPK, Outputs: outs, OpReturn: tx.Vout[tx.MPay].SPK,
	}, nil
}

type Decision = btcfee.Decision
type Branch = btcfee.Branch

const (
	BranchA = btcfee.BranchA
	BranchB = btcfee.BranchB
)

// Ledger processes confirmations serially. The same btcfee ledger owns
// the sequential balances, frozen checkpoints and per-recipient quota.
type Ledger struct {
	state *btcfee.Ledger
}

// NewLedger needs finalized active positions even for heights without batches.
// An unavailable snapshot must return an error, distinct from an empty set.
func NewLedger(genesisHeight uint32, bMin uint16, activeAt func(uint32) ([]Stake, error)) (*Ledger, error) {
	if activeAt == nil {
		return nil, errors.New("missing active stake lookup")
	}
	state, err := btcfee.NewLedger(genesisHeight, bMin, func(h uint32) (map[Script]uint64, error) {
		active, err := activeAt(h)
		if err != nil {
			return nil, err
		}
		return EligibleSet(active)
	})
	if err != nil {
		return nil, err
	}
	return &Ledger{state: state}, nil
}

// Snapshot returns a detached copy including balances of inactive scripts.
func (l *Ledger) Snapshot(height uint32) (Snapshot, error) {
	return l.state.Snapshot(height)
}

// VerifyBatch first tries the sequential waterfall. Only a mismatch permits
// a frozen reference. Both carry checks run without consuming quota.
func VerifyBatch(l *Ledger, tx Batch) (Decision, error) {
	candidate, err := tx.payoutTx()
	if err != nil {
		return Decision{}, err
	}
	return l.state.Verify(candidate)
}

// ApplyBatch verifies and commits in increasing (height, tx_index) order.
// Accrual uses current stake, while every payout is debited even after exit.
func ApplyBatch(l *Ledger, tx Batch) (Decision, error) {
	candidate, err := tx.payoutTx()
	if err != nil {
		return Decision{}, err
	}
	return l.state.ApplyAdmissible(candidate)
}
