package lmrv2

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"math/rand"
	"reflect"
	"sync"
	"testing"
)

const max64 = ^uint64(0)

func TestHeights(t *testing.T) {
	if EMax(0, CliffBlocks) != 346_832 || EMax(^uint32(0), ^uint32(0)) != 0 {
		t.Fatal("horizon")
	}
	for _, tt := range []struct{ genesis, cliff, epoch, start uint32 }{
		{100, CliffBlocks, 3, 47_620}, {0, CliffBlocks, 346_832, 499_481_280},
		{0, CliffBlocks, 346_833, 0}, {0, 0, 0, 0}, {0, 0, ^uint32(0), 0},
		{499_999_999 - Stage2Blocks - EpochBlocks, 0, 1, 499_999_999 - Stage2Blocks},
		{heightLimit - Stage2Blocks - EpochBlocks, 0, 1, 0},
	} {
		start, end, ok := Heights(tt.genesis, tt.cliff, tt.epoch)
		if ok != (tt.start != 0) || start != tt.start || ok && end != start+Stage2Blocks {
			t.Fatalf("%+v got %d,%d,%t", tt, start, end, ok)
		}
	}
}

// Use unbounded products of the absolute epoch, independent of the emitter's
// quotient/remainder split and periodic reduction.
func TestEmitter(t *testing.T) {
	if Baseline(100, 0) != 0 || AwardLimit(100, 0, 0, 100) != 0 {
		t.Fatal("epoch zero")
	}
	rng := rand.New(rand.NewSource(42))
	for _, total := range []uint64{0, 1, 1799, 1800, 1801, 3599, 10_000_000_000_000_000, max64 - 1, max64} {
		absolute := func(e uint32) *big.Int {
			n := new(big.Int).Mul(u(total), u(uint64(e)))
			return n.Div(n, u(1800))
		}
		for e := uint32(1); e <= 3600; e++ {
			for _, epoch := range []uint32{e, 346_832, ^uint32(0) - e} {
				base := new(big.Int).Sub(absolute(epoch), absolute(epoch-1)).Uint64()
				if Baseline(total, epoch) != base || RateCap(total, epoch) != 2*base {
					t.Fatalf("baseline %d %d", total, epoch)
				}
				for _, cum := range []uint64{0, total, total / 2, rng.Uint64() & total} {
					cap := absolute(epoch)
					if epoch > 1800 {
						cap.Sub(u(total), absolute(1799)).Add(cap, u(cum))
						if cap.Cmp(u(total)) > 0 {
							cap.SetUint64(total)
						}
					}
					if Cap(total, epoch, cum) != cap.Uint64() {
						t.Fatalf("cap %d %d %d", total, epoch, cum)
					}
					var want uint64
					if cap.Uint64() > cum {
						want = cap.Uint64() - cum
					}
					if want > 2*base {
						want = 2 * base
					}
					if got := AwardLimit(total, epoch, cum, total-cum); got != want {
						t.Fatalf("limit %d %d %d: %d != %d", total, epoch, cum, got, want)
					}
				}
			}
		}
	}
	// Post-stage headroom retains E_1800 even when E_1801 is zero.
	if Cap(1, 1801, 0) != 1 || AwardLimit(1, 1801, 0, 1) != 0 || AwardLimit(1, 3600, 0, 1) != 1 {
		t.Fatal("tiny reserve")
	}
	if AwardLimit(1801, 1800, 0, 1801) != 4 || AwardLimit(max64, 1801, max64-1, 1) != 1 {
		t.Fatal("boundary")
	}
}

func decode(t *testing.T, s string) (out Hash) {
	t.Helper()
	if n, err := hex.Decode(out[:], []byte(s)); err != nil || n != 32 {
		t.Fatal(s)
	}
	return out
}

func checkHash(t *testing.T, h Hash, s string) {
	t.Helper()
	if h != decode(t, s) {
		t.Fatalf("got %x, want %s", h, s)
	}
}

func tagged(tag string, parts ...[]byte) (out Hash) {
	prefix := sha256.Sum256([]byte(tag))
	h := sha256.New()
	h.Write(prefix[:])
	h.Write(prefix[:])
	for _, p := range parts {
		h.Write(p)
	}
	copy(out[:], h.Sum(nil))
	return out
}

func vaultState(epoch uint32, depth uint8, root Hash) Hash {
	asset := sha256.Sum256([]byte("SEQ"))
	var data [77]byte
	copy(data[:], asset[:])
	binary.BigEndian.PutUint32(data[32:], 100)
	binary.BigEndian.PutUint32(data[36:], CliffBlocks)
	binary.BigEndian.PutUint32(data[40:], epoch)
	data[44] = depth
	copy(data[45:], root[:])
	return sha256.Sum256(data[:])
}

func TestVaultVectors(t *testing.T) {
	// seqdex_lmr_vault_2/vectors.json commits the outer Taproot tree.
	// The Rust example_vaults fixture first builds Epoch::new at epoch 3,
	// then changes only the vault state epoch to select branch order and parity.
	maker := Award{PubKey(decode(t, "07c81dc2cd0ff38cc15e688ccca3d8b8766f4d2fb01cf5747ddd3b9a6ebd8b69")), 5000}
	other := Award{PubKey(decode(t, "53fd1af2ef9cd4fe2b96ed6bd67a97d8830984bd0769be74209387bf7c9cf5d2")), 7}
	checkHash(t, LeafHash(3, maker), "9cf1f3a9df88f5320152ef6e4f4e4b239d80f48649f1ddc5eb26d255454326e2")
	checkHash(t, LeafHash(3, other), "e6dd816953fcb40ddd68a062904012894258fbc8b7a63024b9301ee8dc6b2ffb")
	checkHash(t, NodeHash(LeafHash(3, other), LeafHash(3, maker)), "f009593d82145b6834f2a749d6345db961611af96e2c359573e912f65c736010")
	cmr := decode(t, "08e5f39bb26269ee8d205b285442029868cbe31df073bb5cbfe53104018729b9")
	vault := tagged("TapLeaf/elements", []byte{0xbe, 32}, cmr[:])
	checkHash(t, vault, "ed88a56ea1fbb9598051f4791c120d7a4592ba7eb3ae099919815f1c82ec6efa")
	for _, v := range []struct {
		depth                    uint8
		epoch                    uint32
		inner, state, leaf, root string
	}{
		{16, 2, "30ceda41632661c9ebd8f6acc86121ea8d29f4fd8733956ef463e00f5142ba59",
			"ff9018d550240c3941cf1ce3bb9009f4d0cfc49bc30b44c975b3d772b8d02b6a",
			"b0513b22ea75f27d13c442ddc843f5285591c2e8b16862bdc7ff5e0ece2dae76",
			"31ca5d8ecd274fe135c17b42591c9ab7e537b2c115865f7372f73c17ecbf14f8"},
		{24, 1, "63bf46bc5fdf2557ccbee7b8f086bdfb46337cf20bea81d39ca7e651ccddb587",
			"13dc03346bf0f2f35844953f6ce76736382baf180f152bb54527200741c7fccc",
			"9ba8a388dd080ce4e9c99b63c7970eaf94070e6da4ec77c232cddfd54817f112",
			"29c1d9ea324ce168ea8e2b2edb42ca160e6a86d91f8c2cb5b320f5d436ef08d4"},
		{47, 5, "33283017e19a3ba39b9e0d083767df3d23815fc30a766da0084a0795b9bb8f79",
			"c4e154185851c6a9a75164fa21d8c2f60e936c2cde939ff47b3aa743483edb14",
			"f29a6e4c41b0dc1e99fd5276abbf1eaa0c7e35bd2aed8527fb2d9155720b6df4",
			"a1a78e536280a5119d09abfd6c0d2044ff29cf19abff5bb06d35361cb480678d"},
		{48, 27, "0cef5edff5dfa7f5bd07ee271509c187fefa3b4933692b26ef506a8326b6d9bc",
			"78159f127fb23307b333af855a298ef6b77790c70969ab1734dcc5ff7e954e59",
			"edc2b20b307f8a3b4dfe9dea70e8dbee372e44cdc4dfe06d26d98be720811d95",
			"9da06f5bf8607840bee3d05972b9d1308f77d2d4330a9978c9534a3deeea0420"},
	} {
		tree, err := NewSparseTree(3, v.depth, map[uint64]Award{0: other, 4: other, 5: maker, 7: other, 1<<v.depth - 1: other})
		if err != nil {
			t.Fatal(err)
		}
		checkHash(t, tree.Root(), v.inner)
		state := vaultState(v.epoch, v.depth, tree.Root())
		checkHash(t, state, v.state)
		leaf := tagged("TapData", state[:])
		checkHash(t, leaf, v.leaf)
		a, b := leaf, vault
		if bytes.Compare(a[:], b[:]) > 0 {
			a, b = b, a
		}
		checkHash(t, tagged("TapBranch/elements", a[:], b[:]), v.root)
	}
}

func TestDocumentedClaim(t *testing.T) {
	a := Award{PubKey(decode(t, "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")), 5000}
	checkHash(t, LeafHash(3, a), "bf69bb3e1a9a23587d5886dd06764a75e121bd9d7a60074429b68d61f47d8e22")
	tree, err := NewSparseTree(3, 16, map[uint64]Award{5: a})
	if err != nil {
		t.Fatal(err)
	}
	old, next, err := tree.Spend(5, a)
	if err != nil {
		t.Fatal(err)
	}
	checkHash(t, old, "0cac11398873eab0b99b61741d090041438ac7ecee90b8f06a7f4c6d6d3962cb")
	checkHash(t, vaultState(3, 16, old), "62aee043b286ce906cd92ac88c40b9f366874d24ecca99803e9b4f169051856b")
	checkHash(t, next, "bbc84bb1eca9b98b546708cadcf829983dd03da168f65aeae21724003072c21a")
}

func key(i uint64) (k PubKey) {
	binary.BigEndian.PutUint64(k[24:], i)
	return k
}

func TestSparseProofs(t *testing.T) {
	for n, d := range map[uint64]uint8{0: 16, 1: 16, 65536: 16, 65537: 17, 1 << 17: 17, 1<<17 + 1: 18, 1 << 48: 48, max64: 48} {
		if AdaptiveDepth(n) != d {
			t.Fatal(n)
		}
	}
	for _, d := range []uint8{15, 49} {
		if _, err := NewSparseTree(1, d, nil); err == nil {
			t.Fatal(d)
		}
	}
	if _, err := NewTree(0, nil); err == nil {
		t.Fatal("epoch zero")
	}
	if _, err := NewTree(1, []Award{{key(1), 2}, {key(1), 3}}); err == nil {
		t.Fatal("duplicate")
	}
	if _, err := NewTree(1, []Award{{key(1), 0}}); err == nil {
		t.Fatal("zero")
	}
	for _, d := range []uint8{16, 17, 24, 48} {
		limit := uint64(1) << d
		left := map[uint64]Award{0: {key(1), 3}, 3: {key(2), 4}, limit/2 + 27: {key(3), max64}, limit - 1: {key(4), 1}}
		tree, err := NewSparseTree(7, d, left)
		if err != nil || tree.Depth() != d {
			t.Fatal(err)
		}
		if _, err := NewSparseTree(7, d, map[uint64]Award{limit: left[0]}); err == nil {
			t.Fatal("overflow index")
		}
		if _, err := tree.Proof(limit); err == nil {
			t.Fatal("overflow proof")
		}
		for _, i := range []uint64{limit - 1, 3, 0, limit/2 + 27} {
			a := left[i]
			p, err := tree.Proof(i)
			root := tree.Root()
			if err != nil || !p.Verify(root, 7, a) || p.Verify(root, 8, a) {
				t.Fatal(d, i, err)
			}
			bad := p
			bad.Index += limit
			if bad.Verify(root, 7, a) {
				t.Fatal("high bits")
			}
			bad = p
			bad.Siblings[d-1][1] ^= 1
			if bad.Verify(root, 7, a) {
				t.Fatal("bad sibling")
			}
			if d < 48 {
				p.Siblings[d][0] = 42
			}
			old, next, err := p.Roots(7, a)
			if err != nil || old != root {
				t.Fatal("proof roots")
			}
			got, want, err := tree.Spend(i, a)
			if err != nil || old != got || next != want || tree.Root() != next || p.Verify(next, 7, a) {
				t.Fatal("spend")
			}
			delete(left, i)
			rebuilt, err := NewSparseTree(7, d, left)
			if err != nil || rebuilt.Root() != next {
				t.Fatal("rebuild")
			}
			if _, _, err := tree.Spend(i, a); err == nil {
				t.Fatal("double spend")
			}
		}
	}
}

func config() Config {
	return Config{Total: 1_800_000, MinFeeBPS: 100, AlphaNum: 4, AlphaDen: 5, BTCSeed: q64(1), SEQSeed: q64(1)}
}

func q64(n uint64) *big.Int { return new(big.Int).Lsh(u(n), 64) }

func equal(t *testing.T, got, want *big.Int) {
	t.Helper()
	if got == nil || got.Cmp(want) != 0 {
		t.Fatalf("got %v want %v", got, want)
	}
}

func fill(m Market, x, y uint64) Fill {
	f := Fill{Market: m, Maker: key(1), Venue: Order, BaseAtoms: x, QuoteAtoms: y, FeeBPS: 100, Drip: 1000, NonSelf: true}
	if m.Quote == BTC {
		f.Venue = PassiveCredit
		f.Reserved = 1
	}
	return f
}

func order(m Market, k PubKey, bid bool, n uint64) Resting {
	return Resting{Maker: k, Market: m, Venue: Order, Rate: Rate{1, 1}, Bid: bid, Balance: n, FeeBPS: 100, MinLot: 1, Expiry: 100_000}
}

func TestIntegerArithmetic(t *testing.T) {
	for _, file := range []string{"emitter.go", "scorer.go", "merkle.go"} {
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BasicLit:
				if x.Kind == token.FLOAT || x.Kind == token.IMAG {
					t.Errorf("noninteger literal %v", x)
				}
			case *ast.Ident:
				if x.Name == "float32" || x.Name == "float64" || x.Name == "Float" {
					t.Errorf("noninteger type %v", x)
				}
			}
			return true
		})
	}
	third, err := SeedQ64(u(1), u(3))
	if err != nil {
		t.Fatal(err)
	}
	equal(t, third, u(6148914691236517205))
	equal(t, value(3, third), u(0))
	tiny, err := SeedQ64(u(1), q64(2))
	if err != nil {
		t.Fatal(err)
	}
	equal(t, tiny, u(1))
	bound := new(big.Int).Lsh(u(1), 128)
	for _, args := range [][2]*big.Int{{nil, u(1)}, {u(0), u(1)}, {u(1), u(0)}, {unit, u(1)}} {
		if _, err := SeedQ64(args[0], args[1]); err == nil {
			t.Fatal("bad seed")
		}
	}
	c := config()
	c.SEQSeed = bound
	if _, err := newBook(c); err == nil {
		t.Fatal("oversized seed")
	}
	c.SEQSeed = new(big.Int).Sub(bound, u(1))
	c.USDTDecimals = 19
	p, err := newBook(c)
	if err != nil {
		t.Fatal(err)
	}
	equal(t, p.spot[USDC], q64(10_000_000_000_000_000_000))
	c.USDTDecimals = 20
	if _, err := newBook(c); err == nil {
		t.Fatal("oversized stable seed")
	}
	c.USDTDecimals = 0
	c.USDCDecimals = 20
	if _, err := newBook(c); err == nil {
		t.Fatal("zero stable seed")
	}
	c.USDCDecimals = 0
	p, _ = newBook(c)
	p.spot[USDC] = new(big.Int).Sub(bound, u(1))
	p.block(c, Block{Height: 1, Fills: []Fill{fill(markets[4], 1, maxMoney)}})
	if p.spot[SEQ].BitLen() != 184 {
		t.Fatal(p.spot[SEQ])
	}
	p.block(c, Block{Height: 2, Fills: []Fill{fill(markets[4], 1, maxMoney+1)}})
	if len(p.history[SEQ]) != 1 {
		t.Fatal("quantity bound")
	}
}

func TestCoreMarketsAndCommission(t *testing.T) {
	c := config()
	c.DripThreshold = 1440
	fees := Prices{BTC: q64(4), USDT: q64(1), SEQ: q64(3), USDC: q64(2)}
	for _, m := range []Market{{USDT, BTC, false}, {USDC, BTC, false}, {SEQ, BTC, false}, {SEQ, USDT, false}, {SEQ, USDC, false}, {USDC, USDT, false}} {
		f := fill(m, 200_000, 300_000)
		f.Drip = 1441
		if !m.Eligible() || f.commission(c, fees).Sign() <= 0 {
			t.Fatal(m)
		}
		for _, bad := range []Market{{m.Base, m.Quote, true}, {m.Quote, m.Base, false}, {m.Base, m.Base, false}, {"ABC", m.Quote, false}, {m.Base, "XYZ", false}} {
			f.Market = bad
			if bad.Eligible() || f.commission(c, fees).Sign() != 0 || len(order(bad, key(2), false, 100).rungs(c, Block{Height: 5}, fees)) > 0 {
				t.Fatal(bad)
			}
		}
	}
	f := fill(markets[4], 200_000, 300_000)
	f.Drip = 1440
	equal(t, f.commission(c, fees), u(0))
	f.Drip++
	equal(t, f.commission(c, fees), u(2882))
	f.Bid = true
	f.Drip = 9000
	equal(t, f.commission(c, fees), u(6000))
	f = fill(markets[2], 200_000, 300_000)
	f.Venue = InteractiveCredit
	equal(t, f.commission(c, fees), u(12_000))
	f.Venue = InteractiveDrip
	f.Drip = 1900
	f.Locked = 101_900
	equal(t, f.commission(c, fees), u(3000))
	f.Locked = 1
	equal(t, f.commission(c, fees), u(0))
	c.MinFeeBPS = 9999
	equal(t, fill(markets[0], 2000, maxSats).commission(c, fees), u(8_399_160_000_000_000))
	c = config()
	c.SEQSeed, _ = SeedQ64(u(2), u(3))
	f = fill(markets[3], 100, 200)
	f.Bid = true
	f.NonSelf = false
	s, _ := NewScorer(c, nil)
	res, err := s.ScoreEpoch(1, 0, c.Total, nil, []Block{{Height: 1, Fills: []Fill{f, f, f}}})
	if err != nil || len(res.Markets[f.Market].Fees) != 0 {
		t.Fatal("conversion must floor each event", err)
	}
}

func TestPriceWindows(t *testing.T) {
	c := config()
	c.MinFeeBPS = 7
	c.DripThreshold = 1440
	p, _ := newBook(c)
	equal(t, p.minPrice, u(2_058_572))
	c.USDTDecimals = 6
	p, _ = newBook(c)
	equal(t, p.minPrice, u(10_000_000))
	equal(t, p.minWindow, u(10_000_000_000))
	c = config()
	p, _ = newBook(c)
	m := markets[3]
	for _, f := range []Fill{fill(m, 99, 500_000), fill(m, 500_000, 99), fill(m, 100, 200)} {
		p.observe(c, 1, f)
	}
	if len(p.history[SEQ]) != 1 {
		t.Fatal("two-leg floor")
	}
	p.block(c, Block{Height: 2, Fills: []Fill{fill(m, 4899, 14_697), fill(m, 5000, 10_000)}})
	equal(t, p.spot[SEQ], unit)
	p.block(c, Block{Height: 60, Fills: []Fill{fill(m, 100, 300)}})
	equal(t, p.spot[SEQ], q64(2))
	p.block(c, Block{Height: 61})
	equal(t, p.spot[SEQ], q64(2)) // 9,999 atoms left, carry the prior observation
	p = mustBook(t, c)
	p.block(c, Block{Height: 1, Fills: []Fill{fill(m, 10_000, 20_000), fill(m, 10_000, 30_000)}})
	equal(t, p.spot[SEQ], q64(2)) // exact half
	p.block(c, Block{Height: 2, Fills: []Fill{fill(m, 6000, 30_000)}})
	equal(t, p.spot[SEQ], q64(3))
	p.block(c, Block{Height: 61})
	equal(t, p.spot[SEQ], q64(5)) // expiration alone moves the median
	a := p.close(61)
	equal(t, a.Day[SEQ], q64(3))
	equal(t, a.Award, q64(5))
	equal(t, a.Fee[SEQ], q64(3))
	p.block(c, Block{Height: 1502, Fills: []Fill{fill(m, 10_000, 10_000)}})
	a = p.close(1502)
	equal(t, a.Week[SEQ], q64(3))
	equal(t, a.Day[SEQ], unit)
	equal(t, a.Award, q64(3))
	p.block(c, Block{Height: 2 + 7*EpochBlocks})
	if len(p.history[SEQ]) != 1 {
		t.Fatal("week boundary")
	}
	p.block(c, Block{Height: 1502 + 7*EpochBlocks})
	a = p.close(1502 + 7*EpochBlocks)
	equal(t, a.Week[SEQ], q64(3))
	if len(p.history) != 0 {
		t.Fatal("expired history")
	}
}

func mustBook(t *testing.T, c Config) *priceBook {
	t.Helper()
	p, err := newBook(c)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDiscoveryAndPriorClose(t *testing.T) {
	c := config()
	c.Cliff = CliffBlocks
	a, b, d := fill(markets[5], 100_000, 200_000), fill(markets[4], 10_000, 30_000), fill(markets[1], 200_000, 50_000)
	for _, fills := range [][]Fill{{a, b, d}, {d, b, a}} {
		s, err := NewScorer(c, []Block{{Height: c.Cliff - 100, Fills: fills}, {Height: c.Cliff - 20}})
		if err != nil {
			t.Fatal(err)
		}
		r, err := s.ScoreEpoch(1, 0, c.Total, nil, []Block{{Height: c.Cliff + 1, Fills: []Fill{b, d}}})
		if err != nil {
			t.Fatal(err)
		}
		equal(t, r.Prices.Award, q64(3))
		equal(t, r.Prices.Fee[BTC], q64(4))
		equal(t, r.Prices.Spot[USDC], q64(2))
		equal(t, r.Markets[b.Market].Fees[b.Maker], u(600))
		equal(t, r.Markets[d.Market].Fees[d.Maker], u(2000))
		r.Prices.Spot[SEQ].SetUint64(0)
		next, err := s.ScoreEpoch(2, 0, c.Total, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		equal(t, next.Prices.Spot[SEQ], q64(6))
		equal(t, next.Prices.Spot[BTC], q64(8))
		equal(t, next.Prices.Award, q64(6))
	}
	p := mustBook(t, c)
	for _, bad := range []func(*Fill){
		func(f *Fill) { f.NonSelf = false }, func(f *Fill) { f.Created = 1 }, func(f *Fill) { f.Reserved = 2 },
		func(f *Fill) { f.QuoteAtoms = 49_999 }, func(f *Fill) { f.Venue = InteractiveCredit },
		func(f *Fill) { f.Market = markets[2] }, func(f *Fill) { f.Market.Confidential = true },
	} {
		f := d
		bad(&f)
		p.observe(c, 2, f)
	}
	a.Drip = 0
	b.Created = 2
	p.block(c, Block{Height: 2, Fills: []Fill{a, b}})
	if len(p.history) != 0 {
		t.Fatal("ineligible discovery")
	}
}

func TestConcurrentProofs(t *testing.T) {
	awards := []Award{{key(2), 9}, {key(1), 5}}
	tree, err := NewTree(2, awards)
	if err != nil {
		t.Fatal(err)
	}
	if awards[0].Maker != key(2) {
		t.Fatal("mutated caller")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				p, err := tree.Proof(0)
				if err != nil || !p.Verify(tree.Root(), 2, awards[1]) {
					t.Error("verification")
				}
				other, err := NewTree(2, []Award{awards[1], awards[0]})
				if err != nil || !reflect.DeepEqual(tree.Root(), other.Root()) {
					t.Error("order")
				}
			}
		}()
	}
	wg.Wait()
}

func TestRungs(t *testing.T) {
	c := config()
	prices := mustBook(t, c).spot
	block := Block{Height: 10, MTP: heightLimit + 2}
	m, k := markets[3], key(7)
	o := order(m, k, false, 10)
	rungs := func() []rung { return o.rungs(c, block, prices) }
	o.Rate = Rate{2, 3}
	if r := rungs(); len(r) != 1 || r[0].quote != 6 {
		t.Fatal(r)
	}
	o.Bid = true
	o.Venue = RoundOrder
	if r := rungs(); len(r) != 1 || r[0].quote != 10 || r[0].price.Cmp(big.NewRat(3, 2)) != 0 {
		t.Fatal(r)
	}
	o.Created = 10
	if len(rungs()) != 0 {
		t.Fatal("creation block")
	}
	o.Created = 0
	for _, expiry := range []uint32{block.Height, block.MTP} {
		o.Expiry = expiry
		if len(rungs()) != 0 {
			t.Fatal("expired")
		}
		o.Expiry++
		if len(rungs()) != 1 {
			t.Fatal("active")
		}
	}
	o.Rate = Rate{2, 1}
	o.Balance = maxMoney - 1000 - 21
	if r := rungs(); len(r) != 1 || r[0].quote != 10 {
		t.Fatal("money ceiling")
	}
	o.MinLot = 11
	if len(rungs()) != 0 || lotLimit(20, 19, 5) != 15 || lotLimit(4, 4, 5) != 0 {
		t.Fatal("lot")
	}
	o = order(m, k, false, 100)
	o.Venue = Pool
	o.PoolQuote = 51
	o.PoolBid = Rate{1, 1}
	r := rungs()
	if len(r) != 2 || r[0].quote != 99 || r[1].quote != 50 {
		t.Fatal("pool")
	}
	o.ReserveBase, o.ReserveQuote = 10, 20
	o.MinLot = 32
	if r := rungs(); len(r) != 1 || r[0].quote != 90 {
		t.Fatal(r)
	}
	o.PoolBid.Num = 0
	if len(rungs()) != 1 {
		t.Fatal("ask only")
	}
	o.PoolQuote = maxMoney
	if len(rungs()) > 0 {
		t.Fatal("pool capacity")
	}
}

func TestBitcoinDepth(t *testing.T) {
	c := config()
	m, k := markets[0], key(4)
	o := order(m, k, false, 10_000)
	o.Venue = PassiveCredit
	o.MinLot = 546
	o.BondAsset, o.Bond, o.Credit = USDT, 500, 10_000
	s, _ := NewScorer(c, nil)
	res, err := s.ScoreEpoch(1, 0, c.Total, map[Market]uint64{m: 77}, []Block{{Height: 1, Resting: []Resting{o}}})
	if err != nil || res.Total != 77 {
		t.Fatal(res.Total, err)
	}
	equal(t, res.Markets[m].Depth[k], u(10_000))
	size := func() uint64 { return o.passiveSize(res.Prices.Fee) }
	o.Bond++
	if size() != 0 {
		t.Fatal("bond")
	}
	o.Bond = 1
	o.Credit--
	if size() != 0 {
		t.Fatal("insufficient credit")
	}
	o.Venue = PassiveDrip
	if size() != 0 {
		t.Fatal("unexpected credit")
	}
	o.Credit = 0
	if size() != 9901 {
		t.Fatal(size())
	}
	o.MinLot = 1
	if size() != 0 {
		t.Fatal("minimum payment")
	}
	o.MinLot = 600
	o.Rate = Rate{maxSats / 9800, 1}
	if size() != 9301 {
		t.Fatal("partial net", size())
	}
}

func TestPrepaidRounding(t *testing.T) {
	// Compare the logarithmic search with enumeration over small contracts.
	rng := rand.New(rand.NewSource(17))
	for j := 0; j < 800; j++ {
		n := uint64(5 + rng.Intn(80))
		rate := Rate{uint64(1 + rng.Intn(200)), uint64(1 + rng.Intn(120))}
		pay := func(i uint64) uint64 { return (i*rate.Num + rate.Den - 1) / rate.Den }
		o := Resting{Balance: n, Rate: rate, Credit: pay(n), MinLot: 2}
		top := uint64(rng.Intn(int(n) + 1))
		var want uint64
		for i := uint64(2); i <= top; i++ {
			if n-i != 1 && pay(i)+pay(n-i) <= o.Credit {
				want = i
			}
		}
		if got := o.prepaid(top); got != want {
			t.Fatalf("%v %d %d: %d != %d", rate, n, top, got, want)
		}
	}
}

func TestDepthKernelAndMidpoints(t *testing.T) {
	k := key(1)
	var w midWindow
	r := func(n, d int64, bid bool, v uint64) rung { return rung{k, bid, big.NewRat(n, d), v} }
	crossed := []rung{r(2, 1, true, 1), r(1, 1, false, 1)}
	if w.update(1, crossed) != nil {
		t.Fatal("crossed")
	}
	w.update(2, []rung{r(3, 1, true, 10), r(5, 1, false, 10)})
	pair := []rung{r(1, 1, true, 10), r(1, 1, false, 5), r(1, 1, false, 10)}
	mid := w.update(3, pair)
	if mid.Cmp(big.NewRat(1, 1)) != 0 || w.update(63, nil) != mid {
		t.Fatal("lower median or carry")
	}
	equal(t, r(401, 400, true, 16).depth(mid, unit), u(9))
	equal(t, r(199, 200, true, 16).depth(mid, unit), u(0))
	equal(t, r(101, 100, true, 16).depth(mid, unit), u(0))
	m := markets[3]
	fees := Prices{USDT: unit}
	equal(t, depthScores(m, pair, mid, fees)[k], u(12))
	pair[0].maker = key(2)
	if len(depthScores(m, pair, mid, fees)) != 0 || len(depthScores(m, pair, nil, fees)) != 0 {
		t.Fatal("split sides")
	}
	if medianDepth(make([]*big.Int, 720)).Sign() != 0 {
		t.Fatal("lower median")
	}
}

func TestBuckets(t *testing.T) {
	c := config()
	a, b := key(1), key(2)
	score := MarketScore{Budget: 100, Depth: Totals{a: u(3), b: u(1)}, Fees: Totals{a: u(1), b: u(2)}}
	out := Totals{}
	score.allocate(out, false, c, unit)
	// N_cap/D_cap = 2.4, pool = 62.4. The first 45 units of depth
	// receive floor(45 * 2.4 / 62.4) = 1. No residual redistribution.
	equal(t, out[a], u(1))
	if len(out) != 1 {
		t.Fatal(out)
	}
	score.Fees = Totals{a: u(100), b: u(300)}
	out = Totals{}
	score.allocate(out, false, c, unit)
	equal(t, out[a], u(55))
	equal(t, out[b], u(45))
	score.Depth = nil
	score.Fees = Totals{a: u(4), b: u(1)}
	out = Totals{}
	score.allocate(out, false, c, unit)
	equal(t, out[a], u(3))
	if out[b] != nil {
		t.Fatal("zero dust")
	}
	score.Fees = Totals{a: u(4), b: u(7)}
	out = Totals{}
	score.allocate(out, false, c, unit)
	equal(t, out[a], u(3)) // floor(floor(8.8) * 4 / 11) would lose one
	equal(t, out[b], u(5))
	score.Depth = Totals{a: u(1)}
	score.Fees = nil
	out = Totals{}
	score.allocate(out, false, c, unit)
	if len(out) > 0 {
		t.Fatal("zero volume")
	}
	score.Budget = max64
	score.Fees = Totals{a: new(big.Int).Lsh(u(1), 300)}
	score.allocate(out, false, c, new(big.Int).Lsh(u(1), 183))
	equal(t, out[a], u(max64))
}

func TestBudgetHistoryAndPermutation(t *testing.T) {
	c := config()
	a, b := markets[3], markets[5]
	x, y := key(17), key(3)
	orders := []Resting{order(a, x, true, 100), order(a, x, false, 100), order(b, y, true, 400), order(b, y, false, 400)}
	fx, fy := fill(a, 100_000, 100_000), fill(b, 100_000, 100_000)
	fx.Maker, fy.Maker = x, y
	fx.NonSelf, fy.NonSelf = false, false
	var prev Result
	for j := 0; j < 2; j++ {
		s, err := NewScorer(c, nil)
		if err != nil {
			t.Fatal(err)
		}
		blocks := make([]Block, 721)
		for i := range blocks {
			blocks[i] = Block{Height: uint32(i + 1), Resting: orders}
		}
		blocks[0].Fills = []Fill{fx, fy}
		first, err := s.ScoreEpoch(1, 0, c.Total, nil, blocks)
		if err != nil || first.Total != 0 || len(first.Awards) != 0 {
			t.Fatal("first epoch", err)
		}
		equal(t, first.Markets[a].MedianDepth, u(100))
		equal(t, first.Markets[b].MedianDepth, u(400))
		// With the first market capped at 5*100, weights are 500:1000.
		// Fee input changes in the second epoch cannot affect that ratio.
		first.Markets[a].MedianDepth.SetUint64(0)
		first.Markets[b].Fees[y].SetUint64(0)
		second, err := s.ScoreEpoch(2, 0, c.Total, nil, []Block{{Height: 1441, Resting: orders, Fills: []Fill{fx, fy}}})
		if err != nil {
			t.Fatal(err)
		}
		if second.Markets[a].Budget != 666 || second.Markets[b].Budget != 1333 {
			t.Fatal("lagged budgets")
		}
		if second.Limit != 2000 || second.Total != 1464 || !reflect.DeepEqual(second.Awards, []Award{{y, 799}, {x, 665}}) {
			t.Fatal(second.Total, second.Awards)
		}
		if j > 0 && !reflect.DeepEqual(prev, second) {
			t.Fatal("permutation")
		}
		prev = second
		for i := range blocks {
			blocks[i].Height += 2 * EpochBlocks
		}
		blocks[0].Fills = nil
		skip, err := s.ScoreEpoch(3, second.Total, c.Total-second.Total, nil, blocks)
		if err != nil || skip.Total != 0 {
			t.Fatal("skip", err)
		}
		for epoch := uint32(4); epoch <= 33; epoch++ {
			r, err := s.ScoreEpoch(epoch, second.Total, c.Total-second.Total, nil, nil)
			if err != nil || r.Total != 0 {
				t.Fatal(err)
			}
		}
		for _, h := range s.history {
			if len(h.fees) != 30 {
				t.Fatal("lookback")
			}
			for _, fee := range h.fees {
				equal(t, fee, u(0))
			}
		}
		fx, fy = fy, fx
		for i, n := 0, len(orders)-1; i < n; i, n = i+1, n-1 {
			orders[i], orders[n] = orders[n], orders[i]
		}
	}
}

func TestBootstrapAndNoRankCutoff(t *testing.T) {
	c := config()
	s, _ := NewScorer(c, nil)
	a, b := markets[3], markets[5]
	boot := map[Market]uint64{a: max64, b: max64}
	book := []Resting{order(a, key(8), true, 1), order(a, key(8), false, 1), order(a, key(4), true, 2), order(a, key(4), false, 2)}
	r, err := s.ScoreEpoch(1, 0, c.Total, boot, []Block{{Height: 1, Resting: book}})
	if err != nil || r.Total != 499 || !reflect.DeepEqual(r.Awards, []Award{{key(4), 333}, {key(8), 166}}) {
		t.Fatal(err, r)
	}
	const n = 65537
	c.Total = n * Stage1Epochs
	s, err = NewScorer(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	pool := order(a, key(1), false, 101)
	pool.Venue, pool.PoolQuote, pool.PoolBid = Pool, 101, Rate{1, 1}
	book = make([]Resting, n)
	for i := range book {
		pool.Maker = key(uint64(n - i))
		book[i] = pool
	}
	r, err = s.ScoreEpoch(1, 0, c.Total, map[Market]uint64{a: n}, []Block{{Height: 1, Resting: book}})
	if err != nil || r.Total != n || len(r.Awards) != n {
		t.Fatal(err, r.Total, len(r.Awards))
	}
	for i, award := range r.Awards {
		if award.Maker != key(uint64(i+1)) || award.Amount != 1 {
			t.Fatal("incorrect award", i)
		}
	}
	tree, err := NewTree(r.Epoch, r.Awards)
	if err != nil || tree.Depth() != 17 {
		t.Fatal(err)
	}
	p, err := tree.Proof(n - 1)
	if err != nil || !p.Verify(tree.Root(), r.Epoch, Award{key(n), 1}) {
		t.Fatal("last maker")
	}
}

func TestInvalidInputs(t *testing.T) {
	if _, err := NewScorer(Config{}, nil); err == nil {
		t.Fatal("zero config")
	}
	c := config()
	c.MinFeeBPS = 0
	if _, err := NewScorer(c, nil); err == nil {
		t.Fatal("fee")
	}
	c = config()
	if _, err := NewScorer(c, []Block{{Height: 1}}); err == nil {
		t.Fatal("warmup")
	}
	s, _ := NewScorer(c, nil)
	if _, err := s.ScoreEpoch(1, 1, c.Total, nil, nil); err == nil {
		t.Fatal("reserve")
	}
	if _, err := s.ScoreEpoch(1, 0, c.Total, map[Market]uint64{{}: 1}, nil); err == nil {
		t.Fatal("market")
	}
	if _, err := s.ScoreEpoch(1, 0, c.Total, nil, []Block{{Height: 1}, {Height: 1}}); err == nil {
		t.Fatal("duplicate block")
	}
	if _, err := s.ScoreEpoch(1, 0, c.Total, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ScoreEpoch(1, 0, c.Total, nil, nil); err == nil {
		t.Fatal("epoch replay")
	}
}

// Compare scaled shares to an independent rational calculation and verify
// both conservation bounds across arbitrary fee/depth distributions.
func TestRationalShares(t *testing.T) {
	rng := rand.New(rand.NewSource(29))
	c := config()
	for trial := 0; trial < 250; trial++ {
		m := MarketScore{Budget: uint64(1 + rng.Intn(20000)), Fees: Totals{}, Depth: Totals{}}
		price, err := SeedQ64(u(uint64(1+rng.Intn(20))), u(uint64(1+rng.Intn(20))))
		if err != nil {
			t.Fatal(err)
		}
		var depth, fees int64
		for i := uint64(1); i <= 8; i++ {
			d, f := rng.Int63n(2000), rng.Int63n(1000)
			m.Depth[key(i)], m.Fees[key(i)] = big.NewInt(d), big.NewInt(f)
			depth += d
			fees += f
		}
		got := Totals{}
		m.allocate(got, false, c, price)
		cap := new(big.Rat).Quo(big.NewRat(fees*4, 5), new(big.Rat).SetFrac(price, q64(1)))
		bd, bf := big.NewRat(int64(3*m.Budget/5), 1), big.NewRat(int64(2*m.Budget/5), 1)
		if bf.Cmp(cap) > 0 {
			bf = cap
		}
		pool := new(big.Rat).Add(bd, bf)
		scale := big.NewRat(1, 1)
		if pool.Cmp(cap) > 0 {
			scale.Quo(cap, pool)
		}
		share := func(bucket *big.Rat, part *big.Int, total int64) *big.Int {
			x := new(big.Rat).Mul(bucket, big.NewRat(part.Int64(), total))
			x.Mul(x, scale)
			return new(big.Int).Div(x.Num(), x.Denom())
		}
		for k, d := range m.Depth {
			a, b := share(bd, d, depth), share(bf, m.Fees[k], fees)
			want := new(big.Int).Add(a, b)
			if want.Sign() == 0 && got[k] == nil {
				continue
			}
			equal(t, got[k], want)
		}
		sum := got.sum()
		if sum.Cmp(u(m.Budget)) > 0 || new(big.Rat).SetInt(sum).Cmp(cap) > 0 {
			t.Fatal("market overpayment", sum, cap, m.Budget)
		}
	}
}

func TestConcurrentClaims(t *testing.T) {
	a := Award{key(1), 5}
	tree, err := NewTree(1, []Award{a})
	if err != nil {
		t.Fatal(err)
	}
	before := tree.Root()
	const attempts = 16
	results := make(chan bool, attempts)
	for i := 0; i < attempts; i++ {
		go func() {
			old, next, err := tree.Spend(0, a)
			if err == nil && (old != before || next != empty[MinDepth]) {
				t.Error("claim roots")
			}
			results <- err == nil
		}()
	}
	winners := 0
	for i := 0; i < attempts; i++ {
		if <-results {
			winners++
		}
	}
	if winners != 1 || tree.Root() != empty[MinDepth] {
		t.Fatal("claim count", winners)
	}
}

func TestFeeOnlySybilBound(t *testing.T) {
	c := config()
	for splits := 1; splits <= 50; splits++ {
		m := MarketScore{Budget: 100_000, Depth: Totals{key(0): u(100)}, Fees: Totals{key(0): u(120)}}
		for i := 1; i <= splits; i++ {
			m.Fees[key(uint64(i))] = u(37)
		}
		awards := Totals{}
		m.allocate(awards, false, c, q64(3))
		delete(awards, key(0))
		// Each fresh key has zero depth, even when the incumbent has both.
		if awards.sum().Uint64() > uint64(splits*37*4/15) {
			t.Fatal("fresh keys exceeded rebate cap")
		}
	}
}
