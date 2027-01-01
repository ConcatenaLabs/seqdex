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

func bitcoinGenesis(t *testing.T) []byte {
	t.Helper()
	return decode(t, "01000000"+"0000000000000000000000000000000000000000000000000000000000000000"+
		"3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"+"29ab5f49ffff001d1dac2b7c")
}

func targetFor(t *testing.T, bits uint32) *big.Int {
	t.Helper()
	target, err := CompactTarget(bits)
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func TestBitcoinGenesis(t *testing.T) {
	raw := bitcoinGenesis(t)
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
	cfg := Config{Checkpoint: ref, PoWLimit: targetFor(t, h.Bits), MinWork: big.NewInt(4295032833)}
	if err := VerifyBitcoinChain(cfg, ref, [][]byte{raw}, ref); err != nil {
		t.Fatal(err)
	}
	cfg.MinWork = big.NewInt(4295032834)
	if VerifyBitcoinChain(cfg, ref, [][]byte{raw}) == nil {
		t.Error("overstated genesis work")
	}
	h.Nonce++
	if _, err := VerifyPoW(h.Hash(), h.Bits, cfg.PoWLimit); err == nil {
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
		if _, err := CompactTarget(bits); err == nil {
			t.Errorf("accepted target %08x", bits)
		}
	}
	for hash, ok := range map[Hash]bool{{0x34, 0x12}: true, {0x35, 0x12}: false, {31: 1}: false} {
		if _, err := VerifyPoW(hash, 0x02123400, big.NewInt(0x1234)); (err == nil) != ok {
			t.Error("target comparison must be inclusive and little-endian")
		}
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

func mineHeader(t *testing.T, parent Hash, bits uint32) []byte {
	t.Helper()
	return mineHeaderAt(t, parent, bits, 0)
}

func mineHeaderAt(t *testing.T, parent Hash, bits, timestamp uint32) []byte {
	t.Helper()
	raw := make([]byte, BitcoinHeaderSize)
	copy(raw[4:], parent[:])
	binary.LittleEndian.PutUint32(raw[68:], timestamp)
	binary.LittleEndian.PutUint32(raw[72:], bits)
	limit := targetFor(t, bits)
	for n := uint32(0); n < 1000; n++ {
		binary.LittleEndian.PutUint32(raw[76:], n)
		if _, err := VerifyPoW(doubleSHA256(raw), bits, limit); err == nil {
			return raw
		}
	}
	t.Fatal("no test header found")
	return nil
}

// Mine a short deterministic chain at regtest difficulty.
func chain(t *testing.T) ([][]byte, []BlockRef) {
	t.Helper()
	headers := make([][]byte, 3)
	refs := make([]BlockRef, len(headers))
	var parent Hash
	for i := range headers {
		raw := mineHeader(t, parent, 0x207fffff)
		parent = doubleSHA256(raw)
		headers[i], refs[i] = raw, BlockRef{Height: 100 + uint32(i), Hash: parent}
	}
	return headers, refs
}

func TestBitcoinChain(t *testing.T) {
	headers, refs := chain(t)
	start, mid, tip := refs[0], refs[1], refs[2]
	cfg := Config{Checkpoint: start, PoWLimit: targetFor(t, 0x207fffff)}
	if err := VerifyBitcoinChain(cfg, tip, headers, refs...); err != nil {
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
			cfg.Checkpoint = c.from
			if VerifyBitcoinChain(cfg, c.to, c.hs, c.a) == nil {
				t.Error("accepted invalid chain")
			}
		})
	}
}

func TestForgedMainnetChain(t *testing.T) {
	headers := [][]byte{bitcoinGenesis(t)}
	start := BlockRef{Hash: doubleSHA256(headers[0])}
	tip := start
	for tip.Height < 1000 {
		raw := mineHeader(t, tip.Hash, 0x2100ffff)
		headers = append(headers, raw)
		tip = BlockRef{tip.Height + 1, doubleSHA256(raw)}
	}
	cfg := Config{Checkpoint: start, PoWLimit: targetFor(t, 0x1d00ffff)}
	if VerifyBitcoinChain(cfg, tip, headers) == nil {
		t.Fatal("accepted 1000 easy headers after mainnet genesis")
	}
}

func TestBitcoinMinDifficulty(t *testing.T) {
	// Use easy targets so each testnet4 transition can be mined locally.
	const realBits, limitBits = 0x20100000, 0x207fffff
	first := mineHeaderAt(t, Hash{}, realBits, 1000)
	for _, tc := range []struct {
		name                                     string
		allow                                    bool
		height, delay, bits, nextDelay, nextBits uint32
		ok                                       bool
	}{
		{"strict", false, 2014, 1201, limitBits, 100, realBits, false},
		{"before threshold", true, 2014, 1199, limitBits, 100, realBits, false},
		{"at threshold", true, 2014, 1200, limitBits, 100, realBits, false},
		{"restore real difficulty", true, 2014, 1201, limitBits, 100, realBits, true},
		{"late non-limit", true, 2014, 1201, realBits, 100, realBits, false},
		{"no early repeat", true, 2014, 1201, limitBits, 1200, limitBits, false},
		{"late repeat", true, 2014, 1201, limitBits, 1201, limitBits, true},
		{"retarget from real difficulty", true, 2015, 1201, limitBits, 100, 0x20080000, true},
		{"retarget too easy", true, 2015, 1201, limitBits, 1201, limitBits, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := BlockRef{tc.height - 1, doubleSHA256(first)}
			cfg := Config{Checkpoint: start, PoWLimit: targetFor(t, limitBits), AllowMinDifficulty: tc.allow}
			mid := mineHeaderAt(t, start.Hash, tc.bits, 1000+tc.delay)
			next := mineHeaderAt(t, doubleSHA256(mid), tc.nextBits, 1000+tc.delay+tc.nextDelay)
			headers := [][]byte{first, mid, next}
			if tc.height == 2015 {
				// The first block after the retarget must use the new period's bits.
				headers = append(headers, mineHeaderAt(t, doubleSHA256(next), tc.nextBits, 3500))
			}
			tip := BlockRef{start.Height + uint32(len(headers)-1), doubleSHA256(headers[len(headers)-1])}
			if err := VerifyBitcoinChain(cfg, tip, headers); (err == nil) != tc.ok {
				t.Fatalf("chain verification error %v", err)
			}
		})
	}
}

func TestBitcoinWorkLimits(t *testing.T) {
	headers, refs := chain(t)
	for _, limit := range []*big.Int{nil, big.NewInt(0), big.NewInt(-1), new(big.Int).Lsh(big.NewInt(1), 256), targetFor(t, 0x207ffffe)} {
		cfg := Config{Checkpoint: refs[0], PoWLimit: limit}
		if VerifyBitcoinChain(cfg, refs[2], headers) == nil {
			t.Errorf("accepted PoW limit %v", limit)
		}
	}
	for _, tc := range []struct {
		name     string
		height   uint32
		from, to uint32
		minWork  int64
		ok       bool
	}{
		{"before boundary", 2015, 0x20100000, 0x20400000, 0, false},
		{"after boundary", 2017, 0x20100000, 0x20400000, 0, false},
		{"same target different bits", 2017, 0x20400000, 0x21004000, 0, false},
		{"over limit at boundary", 2016, 0x20400000, 0x2100ffff, 0, false},
		{"over four times", 2016, 0x20100000, 0x20400001, 0, false},
		{"under one quarter", 2016, 0x20400000, 0x200fffff, 0, false},
		{"one quarter", 2016, 0x20400000, 0x20100000, 0, true},
		{"compact rounded quarter", 2016, 0x20400001, 0x20100000, 0, true},
		{"below rounded quarter", 2016, 0x20400001, 0x200fffff, 0, false},
		// Targets 2^252 and 2^254 contribute exactly 15 and 3.
		{"four times", 2016, 0x20100000, 0x20400000, 18, true},
		{"one work short", 2016, 0x20100000, 0x20400000, 19, false},
		{"negative floor", 2016, 0x20100000, 0x20400000, -1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := mineHeader(t, Hash{}, tc.from)
			start := BlockRef{tc.height - 1, doubleSHA256(first)}
			last := mineHeader(t, start.Hash, tc.to)
			tip := BlockRef{tc.height, doubleSHA256(last)}
			cfg := Config{Checkpoint: start, PoWLimit: targetFor(t, 0x207fffff), MinWork: big.NewInt(tc.minWork)}
			if err := VerifyBitcoinChain(cfg, tip, [][]byte{first, last}); (err == nil) != tc.ok {
				t.Fatalf("chain verification error %v", err)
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
