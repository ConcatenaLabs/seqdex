package seqdex1

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/txscript"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
)

// RestrictedHook judges the payout script of a restricted (OpenDAMP or OpenAMP)
// asset: it must recompute the asset's canonical holder script from optionalKey,
// the maker's x-only key, and return nil only if spk is that script.
type RestrictedHook func(spk []byte, optionalKey [32]byte) error

// Reasons a payout script is refused, for errors.Is.
var (
	ErrPayoutScript     = errors.New("payout script is neither P2WPKH nor P2TR")
	ErrUnexpectedKey    = errors.New("P2WPKH payout script comes with a verification key")
	ErrMissingKey       = errors.New("P2TR payout script comes without a verification key")
	ErrInvalidKey       = errors.New("verification key is not an x-only point")
	ErrNotKeyOnly       = errors.New("P2TR payout script is not the key-only output of its internal key")
	ErrRestrictedPayout = errors.New("payout script is not a validated restricted holder script")
)

func isP2WPKH(spk []byte) bool {
	return len(spk) == 22 && spk[0] == txscript.OP_0 && spk[1] == 20
}

func isP2TR(spk []byte) bool {
	return len(spk) == 34 && spk[0] == txscript.OP_1 && spk[1] == 32
}

// VerifyMakerPayout accepts a payout script one holder controls: P2WPKH with no
// key, or P2TR whose output key is optionalKey tweaked with no script tree.
// Any script with a hidden branch could be a covenant whose own outputs satisfy
// the maker's credit, which would let a taker keep the payment.
//
// A P2TR that is not key-only goes to restricted, if there is one. No hook can
// admit any other kind of script.
func VerifyMakerPayout(spk []byte, optionalKey [32]byte, restricted RestrictedHook) error {
	if isP2WPKH(spk) {
		if optionalKey != ([32]byte{}) {
			return ErrUnexpectedKey
		}
		return nil
	}
	if !isP2TR(spk) {
		return fmt.Errorf("%w: %d bytes", ErrPayoutScript, len(spk))
	}
	if optionalKey == ([32]byte{}) {
		return ErrMissingKey
	}
	out, _, err := covenant.KeyOnlyOutputKey(optionalKey)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	if bytes.Equal(out[:], spk[2:]) {
		return nil
	}
	if restricted == nil {
		return ErrNotKeyOnly
	}
	return verifyRestrictedPayout(spk, optionalKey, restricted)
}

// verifyRestrictedPayout accepts only what the hook does, and nothing without one.
func verifyRestrictedPayout(spk []byte, optionalKey [32]byte, restricted RestrictedHook) error {
	if !isP2TR(spk) {
		return fmt.Errorf("%w: %d bytes", ErrPayoutScript, len(spk))
	}
	if optionalKey == ([32]byte{}) {
		return ErrMissingKey
	}
	if restricted == nil {
		return fmt.Errorf("%w: no validator for restricted assets", ErrRestrictedPayout)
	}
	if err := restricted(spk, optionalKey); err != nil {
		return fmt.Errorf("%w: %v", ErrRestrictedPayout, err)
	}
	return nil
}
