package seqdex1

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math/bits"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
)

const (
	// DefaultMinFeeBPS is b_min, the least staker commission a relay forwards.
	DefaultMinFeeBPS = 5
	// bpsDenominator is the basis points in a whole.
	bpsDenominator = 10_000
)

// Reasons terms are refused, for errors.Is.
var (
	ErrPolicy       = errors.New("invalid relay policy")
	ErrTerms        = errors.New("terms cannot fill")
	ErrFeeBPS       = errors.New("FEE_BPS out of range")
	ErrFeeScript    = errors.New("FEE_SCRIPT is not the hash of the drip script")
	ErrMinLot       = errors.New("a fill of MIN_LOT owes no fee")
	ErrMakerHash    = errors.New("payout script is not the preimage of MAKER")
	ErrRestrictPool = errors.New("a pool cannot hold a restricted asset")
)

// Policy is a relay's rule for the terms it forwards.
type Policy struct {
	// MinFeeBPS is b_min; zero means DefaultMinFeeBPS.
	MinFeeBPS uint64
	// DripScript is S_drip, the seqdex/fee-drip scriptPubKey every fee pays.
	DripScript []byte
	// Restricted validates payout scripts in restricted assets; nil refuses them.
	Restricted RestrictedHook
}

// ValidateTapData decodes a data leaf and judges its terms.
//
// assetARequiresFee and assetBRequiresFee are false only when the respective
// asset is restricted by OpenDAMP or OpenAMP, whose rules bar an output to the
// keyless drip script. When AssetB is restricted an order must commit
// FEE_BPS = 0. A consensus-supervised asset requires the fee. A pool holds and
// is paid in both of its assets, so it refuses any restricted asset on either
// side.
func (p Policy) ValidateTapData(id TemplateID, raw []byte, assetARequiresFee, assetBRequiresFee bool) (*TapData, error) {
	t, err := DecodeTapData(id, raw)
	if err != nil {
		return nil, err
	}
	switch {
	case t.AssetA == t.AssetB:
		return nil, fmt.Errorf("%w: one asset on both sides", ErrTerms)
	case t.RateNum == 0 || t.RateDen == 0:
		return nil, fmt.Errorf("%w: rate %d/%d", ErrTerms, t.RateNum, t.RateDen)
	case id == TemplatePool && t.BidDen == 0: // BID_NUM = 0 is an ask-only pool
		return nil, fmt.Errorf("%w: bid %d/0", ErrTerms, t.BidNum)
	case t.MinLot == 0:
		return nil, fmt.Errorf("%w: MIN_LOT is zero", ErrTerms)
	}
	if id == TemplatePool && (!assetARequiresFee || !assetBRequiresFee) {
		return nil, ErrRestrictPool
	}
	if !assetBRequiresFee {
		if t.FeeBPS != 0 {
			return nil, fmt.Errorf("%w: %d on a restricted payment asset, which cannot pay it", ErrFeeBPS, t.FeeBPS)
		}
		return t, nil
	}
	if err := p.checkFee(t); err != nil {
		return nil, err
	}
	return t, nil
}

func (p Policy) checkFee(t *TapData) error {
	floor := p.MinFeeBPS
	if floor == 0 {
		floor = DefaultMinFeeBPS
	}
	if floor >= bpsDenominator {
		return fmt.Errorf("%w: minimum fee of %d bps", ErrPolicy, floor)
	}
	// SHA256 of no script is the hash of a network fee output.
	if len(p.DripScript) == 0 {
		return fmt.Errorf("%w: no drip script", ErrPolicy)
	}
	if t.FeeBPS < floor || t.FeeBPS >= bpsDenominator {
		return fmt.Errorf("%w: %d, not %d to %d", ErrFeeBPS, t.FeeBPS, floor, bpsDenominator-1)
	}
	if t.FeeScript != sha256.Sum256(p.DripScript) {
		return ErrFeeScript
	}
	// The fee is taken from the payment, so the floor is on what a fill of
	// MIN_LOT pays, which is not MIN_LOT itself when AssetB is the payment. A
	// round pays at least its limit. A pool is paid in QUOTE when it sells and,
	// when its bid is enabled (BidNum > 0), in at least MIN_LOT of BASE when it
	// buys.
	payment := covenant.CeilPrice(t.MinLot, t.RateNum, t.RateDen)
	if feeAtoms(payment, t.FeeBPS) == 0 {
		return fmt.Errorf("%w: it pays %d atoms of the payment asset at %d bps", ErrMinLot, payment, t.FeeBPS)
	}
	if t.Template == TemplatePool && t.BidNum > 0 && feeAtoms(t.MinLot, t.FeeBPS) == 0 {
		return fmt.Errorf("%w: a buy pays %d atoms of BASE at %d bps", ErrMinLot, t.MinLot, t.FeeBPS)
	}
	return nil
}

// feeAtoms is floor(payment * bps / 10,000), for bps below 10,000: the 128-bit
// product's high word is then below the divisor and the quotient fits.
func feeAtoms(payment, bps uint64) uint64 {
	hi, lo := bits.Mul64(payment, bps)
	q, _ := bits.Div64(hi, lo, bpsDenominator)
	return q
}

// ValidateDisclosure judges everything a disclosure says about its offer: the
// terms (see ValidateTapData), and that the payout script is the preimage of the
// terms' MAKER and is one holder's. A restricted payment asset must be paid to a
// script the Restricted hook accepts, and any other asset never is.
//
// It does not see the transaction: that the output at Vout is the template's
// output for these terms is the caller's to check.
func (p Policy) ValidateDisclosure(d *Disclosure, assetARequiresFee, assetBRequiresFee bool) (*TapData, error) {
	if err := d.check(); err != nil {
		return nil, err
	}
	t, err := p.ValidateTapData(d.Template, d.TapData, assetARequiresFee, assetBRequiresFee)
	if err != nil {
		return nil, err
	}
	if d.Template == TemplatePool {
		return t, nil
	}
	if t.MakerHash != sha256.Sum256(d.MakerPayoutSPK) {
		return nil, ErrMakerHash
	}
	if assetBRequiresFee {
		err = VerifyMakerPayout(d.MakerPayoutSPK, d.OptionalKey, nil)
	} else {
		err = verifyRestrictedPayout(d.MakerPayoutSPK, d.OptionalKey, p.Restricted)
	}
	if err != nil {
		return nil, err
	}
	return t, nil
}
