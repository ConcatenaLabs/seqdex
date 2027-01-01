package btcfee

import (
	"bytes"
	"errors"
	"math/big"
)

type Branch byte

const (
	BranchA Branch = 'a' // sequential
	BranchB Branch = 'b' // frozen
)

type Decision struct {
	Branch          Branch
	ReferenceHeight uint32
	RecipientHash   [32]byte
	PaidSat         uint64
}

var (
	errReferenceCarry  = errors.New("reference carry exceeds cap")
	errSequentialCarry = errors.New("sequential carry exceeds cap")
	errQuota           = errors.New("recipient already used a stale snapshot in this window")
	errMismatch        = errors.New("payouts do not match an eligible waterfall")
)

func payoutSum(outs []Output, limit uint64) (uint64, error) {
	if len(outs) == 0 || len(outs) > MaxBatchOutputs {
		return 0, errors.New("invalid payout count")
	}
	seen := make(map[Script22]bool, len(outs))
	var paid uint64
	for _, out := range outs {
		if !IsValidP2WPKH(out.SPK[:]) || seen[out.SPK] {
			return 0, errors.New("invalid or duplicate payout script")
		}
		seen[out.SPK] = true
		if out.Amount < TauBTC || out.Amount > limit-paid {
			return 0, errors.New("payout outside batch bounds")
		}
		paid += out.Amount
	}
	return paid, nil
}

func (l *Ledger) validate(tx BatchTx) (Decision, error) {
	if tx.Height < l.genesis {
		return Decision{}, errors.New("confirmation before genesis")
	}
	if n := len(l.history); n != 0 {
		last := l.history[n-1]
		if tx.Height < last.height || (tx.Height == last.height && tx.TxIndex <= last.index) {
			return Decision{}, errors.New("out of order confirmation")
		}
	}
	if tx.TxIndex == 0 || tx.TxIndex > MaxSPVTxIndex || tx.IsCoinbase ||
		tx.MerkleDepth == 0 || tx.MerkleDepth > MaxSPVMerkleDepth ||
		tx.TxIndex>>tx.MerkleDepth != 0 ||
		tx.StrippedBytes == 0 || tx.StrippedBytes == ForbiddenSPVTxBytes || tx.StrippedBytes > MaxSPVTxBytes {
		return Decision{}, errors.New("invalid SPV metadata")
	}
	hash, err := RecipientSPKHash(tx.PrevoutSPK)
	if err != nil {
		return Decision{}, err
	}
	if !bytes.Equal(tx.OpReturn, OpReturnPayload(hash)) {
		return Decision{}, errors.New("invalid recipient commitment")
	}
	paid, err := payoutSum(tx.Outputs, l.limit)
	if err != nil {
		return Decision{}, err
	}
	return Decision{RecipientHash: hash, PaidSat: paid}, nil
}

func carryCapOK(deficitQ64, weight, totalWeight *big.Int) bool {
	if deficitQ64.Cmp(sats(2*TauBTC)) <= 0 {
		return true
	}
	if weight.Sign() <= 0 || totalWeight.Sign() <= 0 {
		return false
	}
	left := new(big.Int).Mul(deficitQ64, totalWeight)
	right := new(big.Int).Mul(sats(GammaOver), weight)
	return left.Cmp(right) <= 0
}

func (a accrual) referenceCarryOK(outs []Output) bool {
	for _, out := range outs {
		deficit := new(big.Int).Sub(sats(out.Amount), a.tilde[out.SPK])
		if !carryCapOK(deficit, integer(a.weights[out.SPK]), a.total) {
			return false
		}
	}
	return true
}

func (a accrual) matches(outs []Output, paid uint64) bool {
	expected, err := a.waterfall(paid)
	if err != nil || len(expected) != len(outs) {
		return false
	}
	for i := range outs {
		if expected[i] != outs[i] {
			return false
		}
	}
	return true
}

func (l *Ledger) selectReference(tx BatchTx, d Decision, current accrual) (Decision, error) {
	if current.matches(tx.Outputs, d.PaidSat) {
		// Matching branch (a) is binding even if a carry check fails.
		if !current.referenceCarryOK(tx.Outputs) {
			return Decision{}, errReferenceCarry
		}
		d.Branch, d.ReferenceHeight = BranchA, tx.Height
		return d, nil
	}
	if l.quotaUsed(d.RecipientHash, tx.Height) {
		return Decision{}, errQuota
	}
	// Branch (b) needs some admissible reference. Prefer the newest one.
	reason := errMismatch
	for age := uint32(1); age <= SnapshotWindowBlocks && age <= tx.Height-l.genesis; age++ {
		height := tx.Height - age
		ref, err := l.snapshot(height)
		if err != nil {
			return Decision{}, err
		}
		frozen := accrue(ref, d.PaidSat)
		if !frozen.matches(tx.Outputs, d.PaidSat) {
			continue
		}
		if !frozen.referenceCarryOK(tx.Outputs) {
			reason = errReferenceCarry
			continue
		}
		d.Branch, d.ReferenceHeight = BranchB, height
		return d, nil
	}
	return Decision{}, reason
}

// Verify checks admissibility at the next confirmation position without
// updating the ledger or consuming branch (b) quota.
func (l *Ledger) Verify(tx BatchTx) (Decision, error) {
	d, _, err := l.verify(tx)
	return d, err
}

func (l *Ledger) verify(tx BatchTx) (Decision, Snapshot, error) {
	d, err := l.validate(tx)
	if err != nil {
		return Decision{}, Snapshot{}, err
	}
	current, err := l.snapshot(tx.Height)
	if err != nil {
		return Decision{}, Snapshot{}, err
	}
	a := accrue(current, d.PaidSat)
	d, err = l.selectReference(tx, d, a)
	if err != nil {
		return Decision{}, Snapshot{}, err
	}
	next := a.settle(current.Balances, tx.Outputs)
	for _, out := range tx.Outputs {
		deficit := new(big.Int).Neg(next[out.SPK])
		if !carryCapOK(deficit, integer(a.weights[out.SPK]), a.total) {
			return Decision{}, Snapshot{}, errSequentialCarry
		}
	}
	return d, Snapshot{Balances: next, Weights: a.weights}, nil
}
