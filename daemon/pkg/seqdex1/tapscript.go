package seqdex1

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/txscript"
)

const (
	// LeafVersion is the Elements tapscript leaf version.
	LeafVersion = 0xc4
	// MaxStackItemLen is the relay limit on a tapscript's argument stack items
	// (MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE). The payload sits in the script,
	// so the signature is the only such item.
	MaxStackItemLen = 80

	sigLen          = 64 // BIP340 under SIGHASH_DEFAULT, with no sighash byte
	controlBaseLen  = 33
	controlNodeLen  = 32
	controlMaxDepth = 128
)

// Reasons an envelope is refused, for errors.Is.
var (
	ErrScriptForm     = errors.New("tapscript is not <payload> OP_DROP <discloser> OP_CHECKSIG")
	ErrNonMinimalPush = errors.New("tapscript push is not minimal")
	ErrDiscloserKey   = errors.New("discloser key is not an x-only point")
	ErrStackLen       = errors.New("witness stack is not [signature, tapscript, control block]")
	ErrSigLen         = errors.New("signature is not 64 bytes")
	ErrControlBlock   = errors.New("malformed control block")
	ErrLeafVersion    = errors.New("leaf version is not 0xc4")
)

// Tapscript builds the disclosure's leaf,
// <payload> OP_DROP <discloser> OP_CHECKSIG, with minimal pushes.
func (d *Disclosure) Tapscript(discloser [32]byte) ([]byte, error) {
	payload, err := d.MarshalPayload()
	if err != nil {
		return nil, err
	}
	if _, err := schnorr.ParsePubKey(discloser[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDiscloserKey, err)
	}
	return buildTapscript(payload, discloser[:])
}

func buildTapscript(payload, discloser []byte) ([]byte, error) {
	return txscript.NewScriptBuilder().
		AddData(payload).AddOp(txscript.OP_DROP).
		AddData(discloser).AddOp(txscript.OP_CHECKSIG).Script()
}

// ParseTapscript reads a leaf built by Disclosure.Tapscript, and no other form of
// the same script: it builds the leaf again from what it read and compares.
func ParseTapscript(script []byte) (*Disclosure, [32]byte, error) {
	var discloser [32]byte
	t := txscript.MakeScriptTokenizer(0, script)
	if !t.Next() || t.Data() == nil {
		return nil, discloser, ErrScriptForm
	}
	payload := t.Data()
	if !t.Next() || t.Opcode() != txscript.OP_DROP {
		return nil, discloser, ErrScriptForm
	}
	if !t.Next() || len(t.Data()) != len(discloser) {
		return nil, discloser, ErrScriptForm
	}
	key := t.Data()
	if !t.Next() || t.Opcode() != txscript.OP_CHECKSIG || t.Next() || t.Err() != nil {
		return nil, discloser, ErrScriptForm
	}
	d, err := ParsePayload(payload)
	if err != nil {
		return nil, discloser, err
	}
	canonical, err := buildTapscript(payload, key)
	if err != nil {
		return nil, discloser, err
	}
	if !bytes.Equal(script, canonical) {
		return nil, discloser, ErrNonMinimalPush
	}
	if _, err := schnorr.ParsePubKey(key); err != nil {
		return nil, discloser, fmt.Errorf("%w: %v", ErrDiscloserKey, err)
	}
	copy(discloser[:], key)
	return d, discloser, nil
}

// ParseWitness reads the disclosure and the discloser's key from the witness
// stack [signature, tapscript, control block]. An annex makes a fourth item and
// is refused.
//
// It judges the stack's form alone. It does not verify the signature, or that the
// control block commits the leaf to the spent output: consensus has done both for
// a transaction in a block, and for any other the caller must.
func ParseWitness(stack [][]byte) (*Disclosure, [32]byte, error) {
	if len(stack) != 3 {
		return nil, [32]byte{}, fmt.Errorf("%w: %d items", ErrStackLen, len(stack))
	}
	sig, script, control := stack[0], stack[1], stack[2]
	if len(sig) != sigLen {
		return nil, [32]byte{}, fmt.Errorf("%w: %d", ErrSigLen, len(sig))
	}
	path := len(control) - controlBaseLen
	if path < 0 || path%controlNodeLen != 0 || path > controlMaxDepth*controlNodeLen {
		return nil, [32]byte{}, fmt.Errorf("%w: %d bytes", ErrControlBlock, len(control))
	}
	if control[0]&0xfe != LeafVersion {
		return nil, [32]byte{}, fmt.Errorf("%w: 0x%02x", ErrLeafVersion, control[0]&0xfe)
	}
	return ParseTapscript(script)
}
