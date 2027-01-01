package subgates

import (
	"bytes"
	"crypto/sha256"
	"math/bits"
	"strings"
)

const (
	MaxPaymentTxStrippedBytes = 400
	ForbiddenStrippedBytes    = 64
	EmergencyLongstopOffset   = 288
	MaxAnchorLagForNewLocks   = 144
	MinCancelFeerateSatPerVB  = 2
	CancelLadderLeadBlocks    = 2
	LockSequence              = 0xfffffffd
	MinCompletionServices     = 3

	lockTimeThreshold = 500_000_000
)

const (
	ErrSellerKey      Rejection = "expected compressed seller lock key"
	ErrZeroPrice      Rejection = "payment price must be positive"
	ErrPaymentAmount  Rejection = "payment below agreed price"
	ErrWrongOutpoint  Rejection = "expected spend of the bound outpoint"
	ErrPaymentOutputs Rejection = "expected exactly one payment output"
	ErrPaymentScript  Rejection = "incorrect seller witness program"
	ErrPaymentLock    Rejection = "incorrect payment locktime"
	ErrSequence       Rejection = "incorrect payment sequence"
	ErrStrippedSize   Rejection = "inadmissible stripped payment size"
	ErrUnprovable     Rejection = "spend lacks an active-chain inclusion proof"
	ErrCancelSize     Rejection = "zero virtual size"
	ErrFeeOverflow    Rejection = "cancel fee exceeds uint64"
	ErrEmptyLadder    Rejection = "missing cancel ladder"
	ErrCancelLock     Rejection = "incorrect cancel locktime"
	ErrMissingP2A     Rejection = "missing P2A anchor"
	ErrFeeFloor       Rejection = "cancel fee below floor"
	ErrFeeOrder       Rejection = "cancel feerate must increase"
	ErrFanout         Rejection = "insufficient distinct completion services"
)

// OutPoint identifies the Bitcoin output committed by the lock.
type OutPoint struct {
	TxID [32]byte
	Vout uint32
}

// PayLockTerms contains the authenticated outpoint, tweaked compressed
// seller key, minimum payment in satoshis and funding height.
type PayLockTerms struct {
	OutPoint      OutPoint
	SellerLockKey [33]byte
	PSat          uint64
	F             uint32
}

// SellerScript returns the compact SegWit v0 script (version || SHA256).
// Its 33 bytes omit the fixed push opcode from the wire script 00 20 <hash>.
// The caller authenticates the tweaked curve point when accepting terms.
func (terms PayLockTerms) SellerScript() ([33]byte, error) {
	var script [33]byte
	if terms.SellerLockKey[0] != 0x02 && terms.SellerLockKey[0] != 0x03 {
		return script, ErrSellerKey
	}
	// <33-byte key> OP_CHECKSIGVERIFY OP_1 OP_CHECKSEQUENCEVERIFY
	witness := append([]byte{0x21}, terms.SellerLockKey[:]...)
	witness = append(witness, 0xad, 0x51, 0xb2)
	digest := sha256.Sum256(witness)
	copy(script[1:], digest[:])
	return script, nil
}

type PaymentInput struct {
	Previous OutPoint
	Sequence uint32
}

type PaymentOutput struct {
	Script   []byte // compact witness script as returned by SellerScript
	ValueSat uint64
}

// PaymentOutputFromWire decodes a Bitcoin scriptPubKey for the payment
// predicate. Other scripts retain their output position with a nil program.
func PaymentOutputFromWire(pkScript []byte, valueSat uint64) PaymentOutput {
	out := PaymentOutput{ValueSat: valueSat}
	if len(pkScript) == 34 && pkScript[0] == 0 && pkScript[1] == 0x20 {
		out.Script = append([]byte{0}, pkScript[2:]...)
	}
	return out
}

// PaymentTx supplies decoded transaction data alongside the agreed terms.
// StrippedLen must come from the transaction's non-witness serialization.
type PaymentTx struct {
	Terms       PayLockTerms
	Inputs      []PaymentInput
	Outputs     []PaymentOutput
	LockTime    uint32
	StrippedLen uint32
}

// VerifyPaymentTxPolicy enforces the wallet's single-output policy. Change
// and all other additional outputs are excluded.
func VerifyPaymentTxPolicy(tx PaymentTx) error {
	found := false
	for _, in := range tx.Inputs {
		if in.Sequence != LockSequence {
			return ErrSequence
		}
		if in.Previous == tx.Terms.OutPoint {
			if found {
				return ErrWrongOutpoint
			}
			found = true
		}
	}
	switch {
	case !found:
		return ErrWrongOutpoint
	case len(tx.Outputs) != 1:
		return ErrPaymentOutputs
	case tx.LockTime != tx.Terms.F || tx.LockTime >= lockTimeThreshold:
		return ErrPaymentLock
	case tx.StrippedLen == 0 || tx.StrippedLen > MaxPaymentTxStrippedBytes || tx.StrippedLen == ForbiddenStrippedBytes:
		return ErrStrippedSize
	}

	return tx.Terms.checkPayment(tx.Outputs)
}

// checkPayment evaluates P_pay using only vout[0]. Invalid terms are
// distinct from a proven mismatch so they cannot authorize a refund.
func (terms PayLockTerms) checkPayment(outputs []PaymentOutput) error {
	if terms.PSat == 0 {
		return ErrZeroPrice
	}
	expected, err := terms.SellerScript()
	if err != nil {
		return err
	}
	if len(outputs) == 0 || !bytes.Equal(outputs[0].Script, expected[:]) {
		return ErrPaymentScript
	}
	if outputs[0].ValueSat < terms.PSat {
		return ErrPaymentAmount
	}
	return nil
}

// SpendOutcome describes a spend verified by the caller. Provable covers
// Type-0x01 admissibility, including size and linking-header limits. Spent
// is the outpoint identified in the proof. Height is informational only.
type SpendOutcome struct {
	Terms       PayLockTerms
	Spent       OutPoint
	Provable    bool
	ActiveChain bool
	Height      uint32
	Outputs     []PaymentOutput
}

// PayLockLeaf identifies the payment predicate satisfied by a proof.
// A conflict refund additionally requires the seller's signature.
type PayLockLeaf uint8

const (
	NoLeaf PayLockLeaf = iota
	ClaimLeaf
	RefundLeaf
)

// VerifyPayLockComplement classifies only provable active-chain spends of
// the bound outpoint. Neither F nor D restricts inclusion height. The
// emergency longstop is a separate spending path.
func VerifyPayLockComplement(outcome SpendOutcome) (PayLockLeaf, error) {
	if !outcome.Provable || !outcome.ActiveChain {
		return NoLeaf, ErrUnprovable
	}
	if outcome.Spent != outcome.Terms.OutPoint {
		return NoLeaf, ErrWrongOutpoint
	}
	switch err := outcome.Terms.checkPayment(outcome.Outputs); err {
	case nil:
		return ClaimLeaf, nil
	case ErrPaymentScript, ErrPaymentAmount:
		return RefundLeaf, nil
	default:
		return NoLeaf, err
	}
}

// ShouldAutoResumePayment leaves two blocks for cancellation.
func ShouldAutoResumePayment(btcTip, confTarget, deadlineD uint32) bool {
	return uint64(btcTip)+uint64(confTarget)+CancelLadderLeadBlocks <= uint64(deadlineD)
}

// ShouldHaltNewLocks treats an anchor ahead of the tip as zero lag.
func ShouldHaltNewLocks(btcTip, seqAnchorHeight uint32) bool {
	return btcTip > seqAnchorHeight && btcTip-seqAnchorHeight > MaxAnchorLagForNewLocks
}

// CancelLadderFeeFloor takes whole sat/vB quotes and returns satoshis.
// Both factors are integers, so the exact product already equals its ceiling.
func CancelLadderFeeFloor(rCancelMinSatVB, rBtcEstSatVB, cancelVSize uint64) (uint64, error) {
	if cancelVSize == 0 {
		return 0, ErrCancelSize
	}
	rate := rCancelMinSatVB
	if rate < MinCancelFeerateSatPerVB {
		rate = MinCancelFeerateSatPerVB
	}
	if rate < rBtcEstSatVB {
		rate = rBtcEstSatVB
	}
	hi, fee := bits.Mul64(rate, cancelVSize)
	if hi != 0 {
		return 0, ErrFeeOverflow
	}
	return fee, nil
}

// CancelEntry describes a signed cancel candidate with its actual fee and size.
type CancelEntry struct {
	FeeSat   uint64
	VSize    uint64
	LockTime uint32
	HasP2A   bool
}

// higherRate compares rational feerates using full-width cross products.
func (c CancelEntry) higherRate(prev CancelEntry) bool {
	hi, lo := bits.Mul64(c.FeeSat, prev.VSize)
	prevHi, prevLo := bits.Mul64(prev.FeeSat, c.VSize)
	return hi > prevHi || hi == prevHi && lo > prevLo
}

// ValidateCancelLadder requires each cancel to be mineable from D-1.
// floorFee is an absolute fee in satoshis.
func ValidateCancelLadder(ladder []CancelEntry, floorFee uint64, deadlineD uint32) error {
	if len(ladder) == 0 {
		return ErrEmptyLadder
	}
	if deadlineD < CancelLadderLeadBlocks || deadlineD-CancelLadderLeadBlocks >= lockTimeThreshold {
		return ErrCancelLock
	}
	for i, entry := range ladder {
		switch {
		case entry.LockTime != deadlineD-CancelLadderLeadBlocks:
			return ErrCancelLock
		case !entry.HasP2A:
			return ErrMissingP2A
		case entry.VSize == 0:
			return ErrCancelSize
		case entry.FeeSat < floorFee || entry.FeeSat/entry.VSize < MinCancelFeerateSatPerVB:
			return ErrFeeFloor
		case i > 0 && (!entry.higherRate(ladder[i-1]) || entry.FeeSat <= ladder[i-1].FeeSat):
			return ErrFeeOrder
		}
	}
	return nil
}

// EmergencyLongstopHeight computes D + 288 in Bitcoin's height-based locktime domain.
func EmergencyLongstopHeight(deadlineD uint32) (uint32, error) {
	longstop, err := addBlocks(deadlineD, EmergencyLongstopOffset)
	if err != nil {
		return 0, err
	}
	if longstop >= lockTimeThreshold {
		return 0, ErrRefundLockDomain
	}
	return longstop, nil
}

// ValidateCompletionFanout counts distinct non-empty endpoint identifiers.
func ValidateCompletionFanout(endpoints []string) error {
	seen := make(map[string]struct{})
	for _, endpoint := range endpoints {
		if id := strings.TrimSpace(endpoint); id != "" {
			seen[id] = struct{}{}
			if len(seen) >= MinCompletionServices {
				return nil
			}
		}
	}
	return ErrFanout
}
