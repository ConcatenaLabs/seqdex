package lightverify

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"testing"
)

func decode(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAnchorCodec(t *testing.T) {
	raw := append([]byte{0x78, 0x56, 0x34, 0x12}, bytes.Repeat([]byte{0x01, 0x02}, 16)...)
	a, err := ParseAnchor(raw)
	if err != nil || a.Height != 0x12345678 || !bytes.Equal(a.Hash[:], raw[4:]) {
		t.Fatalf("anchor %+v, %v", a, err)
	}
	encoded, err := a.MarshalBinary()
	if err != nil || !bytes.Equal(encoded, raw) {
		t.Fatalf("encoded %x, %v", encoded, err)
	}
	for _, bad := range [][]byte{nil, raw[:35], append(raw, 0), make([]byte, 36)} {
		if _, err := ParseAnchor(bad); err == nil {
			t.Errorf("accepted anchor %x", bad)
		}
	}
	if _, err := (Anchor{}).MarshalBinary(); err == nil {
		t.Error("encoded a null anchor")
	}
}

func TestBitcoinGenesis(t *testing.T) {
	raw := decode(t, "01000000"+"0000000000000000000000000000000000000000000000000000000000000000"+
		"3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"+"29ab5f49ffff001d1dac2b7c")
	h, err := ParseBitcoinHeader(raw)
	if err != nil || h.Version != 1 || h.Parent != (Hash{}) || h.Timestamp != 1231006505 ||
		h.Nonce != 2083236893 || h.Bits != 0x1d00ffff || !bytes.Equal(h.MerkleRoot[:], raw[36:68]) {
		t.Fatalf("genesis %+v, %v", h, err)
	}
	hash := h.Hash()
	if hex.EncodeToString(hash[:]) != "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000" {
		t.Fatalf("genesis hash %x", hash)
	}
	ref := BlockRef{Hash: hash}
	if err := VerifyBitcoinChain(ref, ref, [][]byte{raw}, ref); err != nil {
		t.Fatal(err)
	}
	h.Nonce++
	if VerifyPoW(h.Hash(), h.Bits) == nil {
		t.Error("accepted a changed nonce")
	}
	for _, bad := range [][]byte{raw[:79], append(raw, 0)} {
		if _, err := ParseBitcoinHeader(bad); err == nil {
			t.Errorf("accepted %d bytes", len(bad))
		}
	}
}

func TestCompactTarget(t *testing.T) {
	for bits, want := range map[uint32]*big.Int{
		0x01123456: big.NewInt(0x12), 0x02123456: big.NewInt(0x1234), 0x03123456: big.NewInt(0x123456),
		0x04123456: big.NewInt(0x12345600), 0x1d00ffff: new(big.Int).Lsh(big.NewInt(65535), 208),
		0x2100ffff: new(big.Int).Lsh(big.NewInt(65535), 240), 0x220000ff: new(big.Int).Lsh(big.NewInt(255), 248),
	} {
		got, err := CompactTarget(bits)
		if err != nil || got.Cmp(want) != 0 {
			t.Errorf("%08x got %v, %v want %v", bits, got, err, want)
		}
	}
	for _, bits := range []uint32{0, 0x007fffff, 0x01001234, 0x020000ff, 0x1d000000, 0x1d80ffff, 0x21010000, 0x22000100, 0x23000001, 0xff7fffff} {
		if VerifyPoW(Hash{}, bits) == nil {
			t.Errorf("accepted target %08x", bits)
		}
	}
	if VerifyPoW(Hash{0x34, 0x12}, 0x02123400) != nil || VerifyPoW(Hash{0x35, 0x12}, 0x02123400) == nil ||
		VerifyPoW(Hash{31: 1}, 0x02123400) == nil {
		t.Error("target comparison must be inclusive and little-endian")
	}
}

func TestAnchorDepth(t *testing.T) {
	const max = ^uint32(0)
	for _, c := range []struct {
		anchor, tip, depth uint32
		ok                 bool
	}{
		{0, 0, 1, true}, {0, 0, 0, false}, {1, 0, 1, false}, {5, 6, 3, false}, {5, 7, 3, true},
		{max, max, 1, true}, {max, max, 2, false}, {max - 1, max, 3, false}, {0, max, max, true}, {max, 0, 2, false},
	} {
		if (CheckAnchorDepth(c.anchor, c.tip, c.depth) == nil) != c.ok {
			t.Errorf("depth %+v", c)
		}
	}
}

// Mine a short deterministic chain at regtest difficulty.
func chain(t *testing.T) ([][]byte, []BlockRef) {
	t.Helper()
	headers := make([][]byte, 3)
	refs := make([]BlockRef, len(headers))
	var parent Hash
	for i := range headers {
		raw := make([]byte, 80)
		copy(raw[4:], parent[:])
		binary.LittleEndian.PutUint32(raw[72:], 0x207fffff)
		for n := uint32(0); ; n++ {
			binary.LittleEndian.PutUint32(raw[76:], n)
			parent = doubleSHA256(raw)
			if parent[31] < 0x7f {
				break
			}
			if n == 100 {
				t.Fatal("no test header found")
			}
		}
		headers[i], refs[i] = raw, BlockRef{Height: 100 + uint32(i), Hash: parent}
	}
	return headers, refs
}

func TestBitcoinChain(t *testing.T) {
	headers, refs := chain(t)
	start, mid, tip := refs[0], refs[1], refs[2]
	if err := VerifyBitcoinChain(start, tip, headers, refs...); err != nil {
		t.Fatal(err)
	}
	bad := make([]byte, 80)
	for _, c := range []struct {
		name     string
		from, to BlockRef
		hs       [][]byte
		a        Anchor
	}{
		{"wrong checkpoint", BlockRef{100, mid.Hash}, tip, headers, mid},
		{"wrong tip", start, BlockRef{102, mid.Hash}, headers, mid},
		{"too few", start, tip, headers[1:], mid},
		{"backwards", tip, start, headers, mid},
		{"truncated", start, tip, [][]byte{headers[0], bad[:79], headers[2]}, mid},
		{"wrong parent", start, tip, [][]byte{headers[0], headers[2], headers[1]}, mid},
		{"bad PoW", BlockRef{100, doubleSHA256(bad)}, tip, [][]byte{bad, headers[1], headers[2]}, mid},
		{"orphan", start, tip, headers, Anchor{101, start.Hash}},
		{"before", start, tip, headers, Anchor{99, start.Hash}},
		{"after", start, tip, headers, Anchor{103, tip.Hash}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if VerifyBitcoinChain(c.from, c.to, c.hs, c.a) == nil {
				t.Error("accepted invalid chain")
			}
		})
	}
}

func TestBitcoinQuorum(t *testing.T) {
	a, tip := Anchor{9, Hash{1}}, BlockRef{10, Hash{2}}
	p, q := BitcoinPeer{"p", a, tip}, BitcoinPeer{"q", a, tip}
	for _, bad := range [][]BitcoinPeer{
		{p}, {p, p}, {p, q, {"", a, tip}}, {p, q, {"q ", a, tip}}, {p, q, {"r", tip, tip}},
		{p, q, {"r", a, a}}, {{"p", a, BlockRef{8, Hash{2}}}, q}, {{"p", a, BlockRef{9, Hash{2}}}, q},
	} {
		if _, err := VerifyBitcoinQuorum(bad, a); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	p.Tip, q.Tip = a, a
	if got, err := VerifyBitcoinQuorum([]BitcoinPeer{p, q}, a); err != nil || got != a {
		t.Errorf("single confirmation %v %v", got, err)
	}
}
