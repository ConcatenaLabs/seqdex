// Package seqdex1 is the SEQDEX1 self-disclosure envelope of a funded SeqDEX
// offer, the relay policy on the covenant terms it discloses, and the order walk
// every client computes from the same book.
//
// A fresh covenant output shows only a taproot key. Its maker discloses the
// terms behind it in the same transaction, in the witness of a co-spent tapscript
// input, so that the book can be rebuilt from blocks alone. This package holds no
// state and does no I/O.
package seqdex1

import (
	"errors"
	"fmt"
)

// Magic opens every payload.
const Magic = "SEQDEX1"

// MaxPayloadLen bounds the payload, inside the 520 bytes consensus allows one
// script element (MAX_SCRIPT_ELEMENT_SIZE).
const MaxPayloadLen = 450

// NoPair is pair_vout_u8 of a template that rests in one output.
const NoPair = 0xff

const (
	headerLen = len(Magic) + 3 // magic, vout, pair_vout, template_id
	keyLen    = 32
)

// Reasons a disclosure is refused, for errors.Is.
var (
	ErrOversized      = errors.New("payload exceeds 450 bytes")
	ErrTruncated      = errors.New("payload is truncated")
	ErrMagic          = errors.New("payload does not start with SEQDEX1")
	ErrTemplate       = errors.New("unknown template id")
	ErrTapDataLen     = errors.New("wrong TapData length")
	ErrPayoutLen      = errors.New("bytes after spk_len are neither the payout script nor the script and a 32-byte key")
	ErrZeroKey        = errors.New("optional key is present but zero")
	ErrPairVout       = errors.New("invalid pair_vout for the template")
	ErrPayoutPresence = errors.New("payout script presence does not match the template")
)

// Disclosure is a decoded payload:
//
//	"SEQDEX1" || vout_u8 || pair_vout_u8 || template_id_u8 || raw_tapdata_bytes
//	|| spk_len_u8 || maker_payout_spk[spk_len_u8] || optional_key_32B
//
// Framing. raw_tapdata_bytes carries no length of its own: template_id fixes it
// (TemplateID.TapDataLen), which puts spk_len at a known offset. What follows
// the payout script is then exactly 0 or exactly 32 bytes, so a payload has one
// reading. An absent optional key is encoded as no bytes, and a present key of
// zeros is refused (no curve point has x = 0), so each Disclosure also has one
// encoding.
type Disclosure struct {
	Vout uint8 // the covenant output; on a pool, its BASE coin
	// PairVout is a pool's QUOTE coin, and NoPair on any other template.
	PairVout uint8
	Template TemplateID
	TapData  []byte // the data leaf, byte for byte
	// MakerPayoutSPK is the preimage of the data leaf's MAKER. A pool pays itself
	// and has none.
	MakerPayoutSPK []byte
	// OptionalKey verifies MakerPayoutSPK: P_internal of a key-only P2TR, or
	// X_maker of a restricted asset's holder script. Zero is no key.
	OptionalKey [32]byte
}

// check holds the rules the encoder and the decoder share. It does not judge the
// terms or the payout script; Policy.ValidateDisclosure does.
func (d *Disclosure) check() error {
	n, err := d.Template.TapDataLen()
	if err != nil {
		return err
	}
	if len(d.TapData) != n {
		return fmt.Errorf("%w: %d bytes for template 0x%02x, not %d", ErrTapDataLen, len(d.TapData), uint8(d.Template), n)
	}
	if d.Template == TemplatePool {
		if d.PairVout == NoPair {
			return fmt.Errorf("%w: a pool requires a paired output, not %d", ErrPairVout, NoPair)
		}
		if d.PairVout == d.Vout {
			return fmt.Errorf("%w: a pool's two coins are both output %d", ErrPairVout, d.Vout)
		}
		if len(d.MakerPayoutSPK) != 0 || d.OptionalKey != ([32]byte{}) {
			return fmt.Errorf("%w: a pool has no payout script or key", ErrPayoutPresence)
		}
		return nil
	}
	if d.PairVout != NoPair {
		return fmt.Errorf("%w: %d on an unpaired template, not 255", ErrPairVout, d.PairVout)
	}
	if len(d.MakerPayoutSPK) == 0 {
		return fmt.Errorf("%w: an order needs its payout script", ErrPayoutPresence)
	}
	return nil
}

// MarshalPayload encodes the disclosure.
func (d *Disclosure) MarshalPayload() ([]byte, error) {
	if err := d.check(); err != nil {
		return nil, err
	}
	n := headerLen + len(d.TapData) + 1 + len(d.MakerPayoutSPK)
	hasKey := d.OptionalKey != [32]byte{}
	if hasKey {
		n += keyLen
	}
	// The bound also keeps the payout script's length within its one byte.
	if n > MaxPayloadLen {
		return nil, fmt.Errorf("%w: %d", ErrOversized, n)
	}
	b := make([]byte, 0, n)
	b = append(b, Magic...)
	b = append(b, d.Vout, d.PairVout, uint8(d.Template))
	b = append(b, d.TapData...)
	b = append(b, uint8(len(d.MakerPayoutSPK)))
	b = append(b, d.MakerPayoutSPK...)
	if hasKey {
		b = append(b, d.OptionalKey[:]...)
	}
	return b, nil
}

// ParsePayload decodes a payload, accepting exactly what MarshalPayload writes.
func ParsePayload(b []byte) (*Disclosure, error) {
	if len(b) > MaxPayloadLen {
		return nil, fmt.Errorf("%w: %d", ErrOversized, len(b))
	}
	if len(b) < headerLen {
		return nil, fmt.Errorf("%w: %d bytes", ErrTruncated, len(b))
	}
	if string(b[:len(Magic)]) != Magic {
		return nil, ErrMagic
	}
	h := b[len(Magic):headerLen]
	d := &Disclosure{Vout: h[0], PairVout: h[1], Template: TemplateID(h[2])}
	n, err := d.Template.TapDataLen()
	if err != nil {
		return nil, err
	}
	rest := b[headerLen:]
	if len(rest) < n+1 {
		return nil, fmt.Errorf("%w: no room for %d bytes of TapData and spk_len", ErrTruncated, n)
	}
	d.TapData = append([]byte(nil), rest[:n]...)
	spkLen := int(rest[n])
	rest = rest[n+1:]
	if len(rest) < spkLen {
		return nil, fmt.Errorf("%w: %d bytes left for a payout script of %d", ErrTruncated, len(rest), spkLen)
	}
	d.MakerPayoutSPK = append([]byte(nil), rest[:spkLen]...)
	switch key := rest[spkLen:]; len(key) {
	case 0:
	case keyLen:
		copy(d.OptionalKey[:], key)
		if d.OptionalKey == ([32]byte{}) {
			return nil, ErrZeroKey
		}
	default:
		return nil, fmt.Errorf("%w: %d bytes after the script", ErrPayoutLen, len(key))
	}
	if err := d.check(); err != nil {
		return nil, err
	}
	return d, nil
}
