package covenant

import (
	"encoding/binary"
	"fmt"
)

// ReadOutputs reads a serialized Sequentia transaction's outputs as a FILL
// leaf reads them, from the raw bytes alone.
//
// It does not use go-elements, which cannot read every Sequentia transaction:
// an asset issuance carries a field Elements does not have (CAssetIssuance
// ends with its denomination, a 1-byte uint8 after the inflation keys), so a
// transaction with an issuance in it, an Arca round issuing its batch token
// among them, fails to parse there or parses into nonsense.
func ReadOutputs(raw []byte) ([]Output, error) {
	_, outs, err := ReadTx(raw)
	return outs, err
}

// ReadTx extracts a serialized Sequentia transaction's per-input issuance
// flags and outputs as a FILL leaf reads them, without go-elements. It
// validates the structural fields needed to parse inputs and outputs (leaving
// full consensus transaction validation to the node).
func ReadTx(raw []byte) (inIssuance []bool, outs []Output, err error) {
	c := &cursor{b: raw}
	if err := c.skip(4); err != nil { // version
		return nil, nil, err
	}
	flag, err := c.byte() // Elements witness flag (0x00 or 0x01)
	if err != nil {
		return nil, nil, err
	}
	if flag != 0 && flag != 1 {
		return nil, nil, fmt.Errorf("unsupported transaction witness flag 0x%02x", flag)
	}
	nIn, err := c.varInt()
	if err != nil {
		return nil, nil, err
	}
	if nIn > uint64(len(raw)) {
		return nil, nil, fmt.Errorf("input count %d exceeds the transaction's %d bytes", nIn, len(raw))
	}
	for i := uint64(0); i < nIn; i++ {
		if err := c.skip(32); err != nil { // prevout hash
			return nil, nil, err
		}
		index, err := c.uint32()
		if err != nil {
			return nil, nil, err
		}
		if err := c.varSlice(nil); err != nil { // scriptSig
			return nil, nil, err
		}
		if err := c.skip(4); err != nil { // sequence
			return nil, nil, err
		}
		hasIssuance := index != 0xffffffff && index&(1<<31) != 0
		inIssuance = append(inIssuance, hasIssuance)
		if !hasIssuance {
			continue
		}
		// An issuance: blinding nonce (32), entropy (32), amount, inflation
		// keys, and Sequentia's 1-byte uint8 denomination.
		if err := c.skip(64); err != nil {
			return nil, nil, err
		}
		amtNull, err := c.issuanceValue()
		if err != nil {
			return nil, nil, err
		}
		tokNull, err := c.issuanceValue()
		if err != nil {
			return nil, nil, err
		}
		if amtNull && tokNull {
			return nil, nil, fmt.Errorf("input %d: superfluous null issuance record", i)
		}
		if _, err := c.byte(); err != nil { // uint8_t nDenomination
			return nil, nil, err
		}
	}
	nOut, err := c.varInt()
	if err != nil {
		return nil, nil, err
	}
	if nOut > uint64(len(raw)) {
		return nil, nil, fmt.Errorf("output count %d exceeds the transaction's %d bytes", nOut, len(raw))
	}
	capHint := nOut
	if maxPossible := uint64(len(raw)-c.pos) / 35; capHint > maxPossible {
		capHint = maxPossible
	}
	outs = make([]Output, 0, capHint)
	for i := uint64(0); i < nOut; i++ {
		var o Output
		p, err := c.byte()
		if err != nil {
			return nil, nil, err
		}
		switch p {
		case 1:
			b, err := c.take(32)
			if err != nil {
				return nil, nil, err
			}
			copy(o.Asset[:], b)
			o.AssetExplicit = true
		case 10, 11:
			if err := c.skip(32); err != nil {
				return nil, nil, err
			}
		default:
			return nil, nil, fmt.Errorf("output %d: asset prefix %d", i, p)
		}
		v, explicit, isNull, err := c.valueWithNull()
		if err != nil {
			return nil, nil, fmt.Errorf("output %d: %w", i, err)
		}
		if isNull {
			return nil, nil, fmt.Errorf("output %d: null value", i)
		}
		o.Value, o.ValueExplicit = v, explicit
		np, err := c.byte() // nonce: 0x00 (null) or 0x01/0x02/0x03 followed by 32 bytes
		if err != nil {
			return nil, nil, err
		}
		switch np {
		case 0:
		case 1, 2, 3:
			if err := c.skip(32); err != nil {
				return nil, nil, err
			}
			o.HasNonce = true
		default:
			return nil, nil, fmt.Errorf("output %d: nonce prefix %d", i, np)
		}
		if err := c.varSlice(&o.Script); err != nil {
			return nil, nil, err
		}
		outs = append(outs, o)
	}
	if err := c.skip(4); err != nil { // lock time
		return nil, nil, err
	}
	if flag == 0 {
		if c.pos != len(c.b) {
			return nil, nil, fmt.Errorf("trailing %d bytes after transaction", len(c.b)-c.pos)
		}
		return inIssuance, outs, nil
	}
	// Witness section (Elements CTxWitness: nIn CTxInWitness then nOut CTxOutWitness).
	hasWitness := false
	for i := uint64(0); i < nIn; i++ {
		if n, err := c.varSliceLen(); err != nil { // vchIssuanceAmountRangeproof
			return nil, nil, fmt.Errorf("input %d witness issuance rangeproof: %w", i, err)
		} else if n > 0 {
			hasWitness = true
		}
		if n, err := c.varSliceLen(); err != nil { // vchInflationKeysRangeproof
			return nil, nil, fmt.Errorf("input %d witness inflation rangeproof: %w", i, err)
		} else if n > 0 {
			hasWitness = true
		}
		if nonEmpty, err := c.skipWitnessStack(); err != nil { // scriptWitness.stack
			return nil, nil, fmt.Errorf("input %d script witness: %w", i, err)
		} else if nonEmpty {
			hasWitness = true
		}
		if nonEmpty, err := c.skipWitnessStack(); err != nil { // m_pegin_witness.stack
			return nil, nil, fmt.Errorf("input %d pegin witness: %w", i, err)
		} else if nonEmpty {
			hasWitness = true
		}
	}
	for i := uint64(0); i < nOut; i++ {
		if n, err := c.varSliceLen(); err != nil { // vchSurjectionproof
			return nil, nil, fmt.Errorf("output %d surjection proof: %w", i, err)
		} else if n > 0 {
			hasWitness = true
		}
		if n, err := c.varSliceLen(); err != nil { // vchRangeproof
			return nil, nil, fmt.Errorf("output %d rangeproof: %w", i, err)
		} else if n > 0 {
			hasWitness = true
		}
	}
	if !hasWitness {
		return nil, nil, fmt.Errorf("superfluous witness record")
	}
	if c.pos != len(c.b) {
		return nil, nil, fmt.Errorf("trailing %d bytes after transaction witness", len(c.b)-c.pos)
	}
	return inIssuance, outs, nil
}

type cursor struct {
	b   []byte
	pos int
}

func (c *cursor) take(n int) ([]byte, error) {
	if n < 0 || n > len(c.b)-c.pos {
		return nil, fmt.Errorf("transaction truncated at byte %d", c.pos)
	}
	b := c.b[c.pos : c.pos+n]
	c.pos += n
	return b, nil
}

func (c *cursor) skip(n int) error { _, err := c.take(n); return err }

func (c *cursor) byte() (byte, error) {
	b, err := c.take(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (c *cursor) uint32() (uint32, error) {
	b, err := c.take(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

// maxCompactSize matches Sequentia's MAX_SIZE in src/serialize.h.
const maxCompactSize = 0x02000000

func (c *cursor) varInt() (uint64, error) {
	p, err := c.byte()
	if err != nil {
		return 0, err
	}
	var v uint64
	switch p {
	case 0xfd:
		b, err := c.take(2)
		if err != nil {
			return 0, err
		}
		v = uint64(binary.LittleEndian.Uint16(b))
		if v < 0xfd {
			return 0, fmt.Errorf("non-canonical CompactSize %d", v)
		}
	case 0xfe:
		b, err := c.take(4)
		if err != nil {
			return 0, err
		}
		v = uint64(binary.LittleEndian.Uint32(b))
		if v < 0x10000 {
			return 0, fmt.Errorf("non-canonical CompactSize %d", v)
		}
	case 0xff:
		b, err := c.take(8)
		if err != nil {
			return 0, err
		}
		v = binary.LittleEndian.Uint64(b)
		if v < 0x100000000 {
			return 0, fmt.Errorf("non-canonical CompactSize %d", v)
		}
	default:
		v = uint64(p)
	}
	if v > maxCompactSize {
		return 0, fmt.Errorf("CompactSize %d exceeds max size %d", v, maxCompactSize)
	}
	return v, nil
}

func (c *cursor) varSliceLen() (uint64, error) {
	n, err := c.varInt()
	if err != nil {
		return 0, err
	}
	if err := c.skip(int(n)); err != nil {
		return 0, err
	}
	return n, nil
}

func (c *cursor) skipWitnessStack() (bool, error) {
	count, err := c.varInt()
	if err != nil {
		return false, err
	}
	for j := uint64(0); j < count; j++ {
		if _, err := c.varSliceLen(); err != nil {
			return false, err
		}
	}
	return count > 0, nil
}

func (c *cursor) varSlice(into *[]byte) error {
	n, err := c.varInt()
	if err != nil {
		return err
	}
	if n > uint64(len(c.b)) {
		return fmt.Errorf("length %d exceeds the transaction", n)
	}
	b, err := c.take(int(n))
	if err != nil {
		return err
	}
	if into != nil {
		*into = append([]byte(nil), b...)
	}
	return nil
}

func (c *cursor) issuanceValue() (isNull bool, err error) {
	_, _, isNull, err = c.valueWithNull()
	return isNull, err
}

// valueWithNull reads a confidential value: null (0x00), explicit (0x01 + 8
// bytes big-endian), or a 33-byte commitment (0x08/0x09 + 32 bytes).
func (c *cursor) valueWithNull() (uint64, bool, bool, error) {
	p, err := c.byte()
	if err != nil {
		return 0, false, false, err
	}
	switch p {
	case 0:
		return 0, false, true, nil
	case 1:
		b, err := c.take(8)
		if err != nil {
			return 0, false, false, err
		}
		return binary.BigEndian.Uint64(b), true, false, nil
	case 8, 9:
		return 0, false, false, c.skip(32)
	}
	return 0, false, false, fmt.Errorf("value prefix %d at byte %d", p, c.pos-1)
}
