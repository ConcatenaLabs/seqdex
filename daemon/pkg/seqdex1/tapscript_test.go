package seqdex1

import (
	"bytes"
	"testing"
)

func script(t *testing.T, d *Disclosure) ([]byte, [32]byte) {
	t.Helper()
	key, _ := xonly(5)
	s, err := d.Tapscript(key)
	if err != nil {
		t.Fatal(err)
	}
	return s, key
}

func TestTapscriptRoundTrip(t *testing.T) {
	long := disclosure(TemplateRoundOrder)
	long.OptionalKey, _ = xonly(3)
	for _, c := range []struct {
		name   string
		d      *Disclosure
		prefix func(n int) []byte
	}{
		{"PUSHDATA1", disclosure(TemplateOrder), func(n int) []byte { return []byte{0x4c, byte(n)} }},
		{"PUSHDATA2", long, func(n int) []byte { return []byte{0x4d, byte(n), byte(n >> 8)} }},
		{"pool", disclosure(TemplatePool), func(n int) []byte { return []byte{0x4c, byte(n)} }},
	} {
		s, key := script(t, c.d)
		p := payload(t, c.d)
		want := append(c.prefix(len(p)), p...)
		want = append(want, 0x75, 0x20)
		want = append(append(want, key[:]...), 0xac)
		if !bytes.Equal(s, want) {
			t.Errorf("%s: script %x, want %x", c.name, s, want)
		}
		d, got, err := ParseTapscript(s)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got != key || !bytes.Equal(payload(t, d), p) {
			t.Errorf("%s: read back another disclosure", c.name)
		}
	}
}

func TestTapscriptPushBoundary(t *testing.T) {
	for _, n := range []int{255, 256} {
		d := disclosure(TemplateRoundOrder)
		d.MakerPayoutSPK = make([]byte, n-headerLen-RoundOrderTapDataLen-1)
		s, _ := script(t, d)
		if want := map[int]byte{255: 0x4c, 256: 0x4d}[n]; s[0] != want {
			t.Errorf("payload of %d: opcode 0x%02x, want 0x%02x", n, s[0], want)
		}
		if _, _, err := ParseTapscript(s); err != nil {
			t.Errorf("payload of %d: %v", n, err)
		}
	}
}

func TestTapscriptRefusals(t *testing.T) {
	p := payload(t, disclosure(TemplateOrder))
	key, _ := xonly(5)
	cat := func(parts ...[]byte) (out []byte) {
		for _, x := range parts {
			out = append(out, x...)
		}
		return out
	}
	push1 := cat([]byte{0x4c, byte(len(p))}, p)
	tail := cat([]byte{0x75, 0x20}, key[:], []byte{0xac})
	good := cat(push1, tail)
	if _, _, err := ParseTapscript(good); err != nil {
		t.Fatal(err)
	}
	badMagic := append([]byte{}, p...)
	badMagic[0] = 'X'
	offCurve := [32]byte{31: 5} // x = 5 is on no point of the curve
	over := append(append([]byte{}, p...), make([]byte, MaxPayloadLen+1-len(p))...)

	for _, c := range []struct {
		name string
		s    []byte
		want error
	}{
		{"empty", nil, ErrScriptForm},
		{"payload by PUSHDATA2", cat([]byte{0x4d, byte(len(p)), 0}, p, tail), ErrNonMinimalPush},
		{"payload by PUSHDATA4", cat([]byte{0x4e, byte(len(p)), 0, 0, 0}, p, tail), ErrNonMinimalPush},
		{"key by PUSHDATA1", cat(push1, []byte{0x75, 0x4c, 0x20}, key[:], []byte{0xac}), ErrNonMinimalPush},
		{"key by PUSHDATA2", cat(push1, []byte{0x75, 0x4d, 0x20, 0}, key[:], []byte{0xac}), ErrNonMinimalPush},
		{"no payload", tail, ErrScriptForm},
		{"OP_0 payload", cat([]byte{0x00}, tail), ErrScriptForm},
		{"OP_2DROP", cat(push1, []byte{0x6d, 0x20}, key[:], []byte{0xac}), ErrScriptForm},
		{"CHECKSIGVERIFY", cat(good[:len(good)-1], []byte{0xad}), ErrScriptForm},
		{"no CHECKSIG", good[:len(good)-1], ErrScriptForm},
		{"trailing opcode", cat(good, []byte{0x51}), ErrScriptForm},
		{"trailing broken push", cat(good, []byte{0x4c}), ErrScriptForm},
		{"leading opcode", cat([]byte{0x61}, good), ErrScriptForm},
		{"33-byte key", cat(push1, []byte{0x75, 0x21, 2}, key[:], []byte{0xac}), ErrScriptForm},
		{"31-byte key", cat(push1, []byte{0x75, 0x1f}, key[1:], []byte{0xac}), ErrScriptForm},
		{"key off the curve", cat(push1, []byte{0x75, 0x20}, offCurve[:], []byte{0xac}), ErrDiscloserKey},
		{"bad payload", cat([]byte{0x4c, byte(len(p))}, badMagic, tail), ErrMagic},
		{"oversized payload", cat([]byte{0x4d, byte(len(over)), byte(len(over) >> 8)}, over, tail), ErrOversized},
	} {
		_, _, err := ParseTapscript(c.s)
		wantErr(t, c.name, err, c.want)
	}
	for n := range good {
		if _, _, err := ParseTapscript(good[:n]); err == nil {
			t.Errorf("accepted a prefix of %d bytes", n)
		}
	}
	_, err := disclosure(TemplateOrder).Tapscript(offCurve)
	wantErr(t, "building with a key off the curve", err, ErrDiscloserKey)
	_, err = disclosure(TemplateOrder).Tapscript([32]byte{})
	wantErr(t, "building with a zero key", err, ErrDiscloserKey)
}

func TestParseWitness(t *testing.T) {
	s, key := script(t, disclosure(TemplateOrder))
	sig := make([]byte, 64)
	control := func(first byte, n int) []byte {
		b := make([]byte, n)
		if n > 0 {
			b[0] = first
		}
		return b
	}
	for _, c := range []struct {
		name  string
		stack [][]byte
		want  error
	}{
		{"one leaf", [][]byte{sig, s, control(0xc4, 33)}, nil},
		{"odd output key", [][]byte{sig, s, control(0xc5, 33)}, nil},
		{"depth 1", [][]byte{sig, s, control(0xc4, 65)}, nil},
		{"depth 128", [][]byte{sig, s, control(0xc4, 33+32*128)}, nil},
		{"depth 129", [][]byte{sig, s, control(0xc4, 33+32*129)}, ErrControlBlock},
		{"empty control block", [][]byte{sig, s, nil}, ErrControlBlock},
		{"control block of 32", [][]byte{sig, s, control(0xc4, 32)}, ErrControlBlock},
		{"control block of 34", [][]byte{sig, s, control(0xc4, 34)}, ErrControlBlock},
		{"Bitcoin leaf version", [][]byte{sig, s, control(0xc0, 33)}, ErrLeafVersion},
		{"Simplicity leaf version", [][]byte{sig, s, control(0xbe, 33)}, ErrLeafVersion},
		{"leaf version 0xc6", [][]byte{sig, s, control(0xc6, 33)}, ErrLeafVersion},
		{"no items", nil, ErrStackLen},
		{"two items", [][]byte{s, control(0xc4, 33)}, ErrStackLen},
		{"annex", [][]byte{sig, s, control(0xc4, 33), {0x50}}, ErrStackLen},
		{"payload on the stack", [][]byte{sig, sig, s, control(0xc4, 33)}, ErrStackLen},
		{"empty signature", [][]byte{nil, s, control(0xc4, 33)}, ErrSigLen},
		{"65-byte signature", [][]byte{make([]byte, 65), s, control(0xc4, 33)}, ErrSigLen},
		{"bad script", [][]byte{sig, s[1:], control(0xc4, 33)}, ErrScriptForm},
	} {
		d, got, err := ParseWitness(c.stack)
		wantErr(t, c.name, err, c.want)
		if c.want == nil && err == nil && (got != key || d.Template != TemplateOrder) {
			t.Errorf("%s: wrong disclosure", c.name)
		}
	}
	if sigLen > MaxStackItemLen {
		t.Error("the signature exceeds the relay limit on stack items")
	}
}
