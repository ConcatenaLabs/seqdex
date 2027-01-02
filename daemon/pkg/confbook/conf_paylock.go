package confbook

import (
	"bytes"
	"math/bits"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

type FeeMode string

const (
	PrepaidCredit  FeeMode = "PREPAID_CREDIT"
	SeqDrip        FeeMode = "SEQ_DRIP"
	SighashDefault byte    = 0

	ErrTerms     Rejection = "invalid confidential lock terms"
	ErrLadder    Rejection = "missing or misplaced ladder entry"
	ErrSignature Rejection = "expected valid default leaf signature"
	ErrReblind   Rejection = "expected fresh confidential asset generator"
	ErrCredit    Rejection = "invalid credit escrow settlement"
	ErrCarrier   Rejection = "invalid blinding carrier"
	ErrFee       Rejection = "invalid explicit fee funding or change"
	ErrFeeOrder  Rejection = "fee and feerate must increase"
)

type Leaf uint8

const (
	ClaimLeaf Leaf = iota + 1
	RefundLeaf
	EmergencyRefundLeaf
)

// LadderEntry contains decoded transaction data and openings for vout[0]
// and vout[2]. The wallet supplies the actual virtual size and computes Digest
// locally as the Elements TapSighash for vin[0] and this leaf from the complete
// transaction and prevouts. VerifyPayLockTerms checks the signature against
// Digest without recomputing it. Never accept a digest from a counterparty.
type LadderEntry struct {
	Leaf      Leaf
	Inputs    []Input
	Outputs   []Output
	VSize     uint64
	Sighash   byte
	Digest    [32]byte
	Signature []byte

	ReceiptOpening, CarrierOpening *Opening
}

// PayLockTerms binds all three ladders to one disclosed lock and escrow.
// BuyerKey and SellerKey are the authenticated x-only leaf keys.
type PayLockTerms struct {
	FeeMode                        FeeMode
	LockTxID                       [32]byte
	Lock                           Coin
	LockOpening                    *Opening
	BtcFeeCredit                   AssetID
	PSat                           uint64
	BuyerKey, SellerKey            [32]byte
	BuyerSPK, MakerRefundSPK       []byte
	Claim, Refund, EmergencyRefund []LadderEntry
}

// VerifyPayLockTerms enforces the confidential branch of Appendix A.2.
func VerifyPayLockTerms(t PayLockTerms) error {
	if t.FeeMode != PrepaidCredit || t.PSat == 0 || t.Lock.Value == 0 ||
		t.Lock.Supervised || !t.Lock.confidential() || t.Lock.Asset == t.BtcFeeCredit ||
		!spendable(t.BuyerSPK) || !spendable(t.MakerRefundSPK) {
		return ErrTerms
	}
	if t.LockOpening == nil || t.Lock.verify(*t.LockOpening) != nil {
		return ErrOpening
	}
	for i, ladder := range [][]LadderEntry{t.Claim, t.Refund, t.EmergencyRefund} {
		leaf := Leaf(i + 1)
		if len(ladder) == 0 {
			return ErrLadder
		}
		key, script := t.SellerKey, t.MakerRefundSPK
		creditScript := t.MakerRefundSPK
		if leaf == ClaimLeaf {
			key, script = t.BuyerKey, t.BuyerSPK
			creditScript = []byte{0x6a}
		}
		pub, err := schnorr.ParsePubKey(key[:])
		if err != nil {
			return ErrTerms
		}
		var prevFee, prevSize uint64
		var feeAsset AssetID
		for j, e := range ladder {
			if e.Leaf != leaf {
				return ErrLadder
			}
			fee, err := t.checkEntry(e, script, creditScript)
			if err != nil {
				return err
			}
			if j > 0 && (e.Inputs[2].Asset != feeAsset || fee <= prevFee || !higherRate(fee, e.VSize, prevFee, prevSize)) {
				return ErrFeeOrder
			}
			sig, err := schnorr.ParseSignature(e.Signature)
			if e.Sighash != SighashDefault || err != nil || !sig.Verify(e.Digest[:], pub) {
				return ErrSignature
			}
			prevFee, prevSize, feeAsset = fee, e.VSize, e.Inputs[2].Asset
		}
	}
	return nil
}

// Compare fees per virtual byte as exact 128-bit cross products.
func higherRate(fee, size, prevFee, prevSize uint64) bool {
	hi, lo := bits.Mul64(fee, prevSize)
	h, l := bits.Mul64(prevFee, size)
	return hi > h || hi == h && lo > l
}

func (t PayLockTerms) checkEntry(e LadderEntry, recipient, escrow []byte) (uint64, error) {
	in, out := e.Inputs, e.Outputs
	credit := Coin{Amount: Amount{Asset: t.BtcFeeCredit, Value: t.PSat}}
	if len(in) != 3 || in[0].Previous != (OutPoint{t.LockTxID, 0}) || in[0].Coin != t.Lock ||
		in[1].Previous != (OutPoint{t.LockTxID, 1}) || in[1].Coin != credit ||
		in[2].Previous == in[0].Previous || in[2].Previous == in[1].Previous {
		return 0, ErrInputs
	}
	if len(out) != 4 && len(out) != 5 {
		return 0, ErrOutputs
	}
	// A surjection proof needs a generator other than those of the inputs.
	creditGen, err := credit.generator()
	if err != nil {
		return 0, err
	}
	generators := map[Point]bool{t.Lock.AssetGenerator: true, creditGen: true}
	// Funding that is not explicit is rejected with the fee checks below.
	if in[2].explicit() {
		fundingGen, err := in[2].Coin.generator()
		if err != nil {
			return 0, ErrFee
		}
		generators[fundingGen] = true
	}
	if out[0].Amount != t.Lock.Amount || !out[0].confidential() || !validNonce(out[0].Nonce) ||
		!bytes.Equal(out[0].Script, recipient) || generators[out[0].AssetGenerator] {
		return 0, ErrReblind
	}
	if out[1].Coin != credit || !null(out[1].Nonce) || !bytes.Equal(out[1].Script, escrow) {
		return 0, ErrCredit
	}
	carrier := out[2]
	// Even at zero value, a surjection proof needs an input of the carrier's asset.
	if carrier.Asset != t.Lock.Asset && carrier.Asset != credit.Asset && carrier.Asset != in[2].Asset {
		return 0, ErrCarrier
	}
	if carrier.Supervised || carrier.Value != 0 || !carrier.confidential() ||
		generators[carrier.AssetGenerator] || !IsDataFreeBurn(carrier.Script, carrier.Nonce) {
		return 0, ErrCarrier
	}
	if e.ReceiptOpening == nil || out[0].verify(*e.ReceiptOpening) != nil ||
		e.CarrierOpening == nil || carrier.verify(*e.CarrierOpening) != nil {
		return 0, ErrOpening
	}
	// The escrow and fee paths are explicit. Only the re-blinded receipt
	// and carrier can contribute to the lock's commitment balance.
	lock, _ := parse(t.Lock.ValueCommitment)
	receipt, _ := parse(out[0].ValueCommitment)
	if compress(subtract(lock, receipt)) != carrier.ValueCommitment {
		return 0, ErrBalance
	}

	funding, fee := in[2], out[len(out)-1]
	if e.VSize == 0 || funding.Supervised || !funding.explicit() ||
		fee.Supervised || !fee.explicit() || !null(fee.Nonce) || len(fee.Script) != 0 ||
		fee.Asset != funding.Asset || fee.Value == 0 || fee.Value > funding.Value {
		return 0, ErrFee
	}
	change := funding.Value - fee.Value
	if len(out) == 5 {
		c := out[3]
		if change == 0 || !spendable(c.Script) || !null(c.Nonce) ||
			c.Coin != (Coin{Amount: Amount{Asset: funding.Asset, Value: change}}) {
			return 0, ErrFee
		}
	} else if change != 0 {
		return 0, ErrFee
	}
	return fee.Value, nil
}
