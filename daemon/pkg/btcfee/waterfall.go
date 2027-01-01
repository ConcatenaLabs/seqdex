package btcfee

import (
	"bytes"
	"errors"
	"math/big"
	"sort"
)

// accrual contains pre-payout balances for eligible scripts only.
type accrual struct {
	weights map[Script22]uint64
	total   *big.Int
	tilde   Balances
}

func accrue(ref Snapshot, paid uint64) accrual {
	weights, total := EligibleSet(ref.Weights)
	tilde := make(Balances, len(weights))
	budget := sats(paid)
	for spk, w := range weights {
		d := new(big.Int).Mul(budget, integer(w))
		d.Quo(d, total)
		if prior := ref.Balances[spk]; prior != nil {
			d.Add(d, prior)
		}
		tilde[spk] = d
	}
	return accrual{weights, total, tilde}
}

// Waterfall constructs the unique payout sequence for a nonempty reference.
// The batch ceiling and carry limits are separate admissibility conditions.
func Waterfall(ref Snapshot, paid uint64) ([]Output, error) {
	return accrue(ref, paid).waterfall(paid)
}

func (a accrual) waterfall(paid uint64) ([]Output, error) {
	if paid < TauBTC {
		return nil, errors.New("batch below minimum payout")
	}
	if len(a.weights) == 0 {
		return nil, errors.New("empty eligible set")
	}

	keys := make([]Script22, 0, len(a.tilde))
	for spk := range a.tilde {
		keys = append(keys, spk)
	}
	sort.Slice(keys, func(i, j int) bool {
		x, y := keys[i], keys[j]
		if cmp := a.tilde[x].Cmp(a.tilde[y]); cmp != 0 {
			return cmp > 0
		}
		return bytes.Compare(x[:], y[:]) < 0
	})

	count := len(keys)
	if count > MaxBatchOutputs {
		count = MaxBatchOutputs
	}
	if affordable := paid / TauBTC; affordable < uint64(count) {
		count = int(affordable)
	}
	outs := make([]Output, 0, count)
	remaining := paid
	for _, spk := range keys[:count] {
		// Arithmetic right shift floors signed Q64.64. Saturate a positive
		// target wider than uint64 at the remaining budget.
		target := new(big.Int).Rsh(a.tilde[spk], 64)
		amount := uint64(TauBTC)
		if target.Sign() > 0 && !target.IsUint64() {
			amount = remaining
		} else if target.IsUint64() && target.Uint64() > amount {
			amount = target.Uint64()
		}
		if amount >= remaining || remaining-amount < TauBTC {
			amount = remaining
		}
		outs = append(outs, Output{spk, amount})
		remaining -= amount
		if remaining == 0 {
			return outs, nil
		}
	}

	// All slots are filled. Give the first slots the indivisible satoshis.
	for k := range outs {
		outs[k].Amount += remaining / uint64(count)
		if uint64(k) < remaining%uint64(count) {
			outs[k].Amount++
		}
	}
	return outs, nil
}

// BuildBatch binds a canonical allocation to the maker. Confirmation metadata
// and the sequential carry check depend on the block that includes the batch.
func BuildBatch(ref Snapshot, paid uint64, bMin uint16, prevoutSPK []byte) (BatchTx, error) {
	hash, err := RecipientSPKHash(prevoutSPK)
	if err != nil {
		return BatchTx{}, err
	}
	if _, err := AllowanceSat(paid, bMin); err != nil {
		return BatchTx{}, err
	}
	a := accrue(ref, paid)
	outs, err := a.waterfall(paid)
	if err != nil {
		return BatchTx{}, err
	}
	if !a.referenceCarryOK(outs) {
		return BatchTx{}, errReferenceCarry
	}
	return BatchTx{
		PrevoutSPK: append([]byte(nil), prevoutSPK...),
		Outputs:    outs,
		OpReturn:   OpReturnPayload(hash),
	}, nil
}
