package lmr

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"
	"math/rand"
	"reflect"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
)

const max = ^uint64(0)

// testConfig uses the example reward asset of the vest descriptor vectors.
func testConfig() Config {
	c := DefaultConfig()
	c.Asset = mustHash("6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b")
	return c
}

func singleEpoch(amount, depth uint64) Config {
	c := testConfig()
	c.TotalAllocationAtoms, c.DepthWeightBps, c.FillWeightBps = amount, depth, BasisPoints-depth
	c.CliffBlocks, c.Stage1Blocks, c.EpochBlocks = 0, 1, 1
	return c
}

func makerKey(k string) []byte { return bytes.Repeat([]byte(k), 32) }

func sample(k string, n uint64) DepthSample { return DepthSample{makerKey(k), defaultPair, n, 1, 0} }
func fee(k string, n uint64) FillFee        { return FillFee{makerKey(k), n, "staker_fee_drip"} }

func score(t *testing.T, c Config, index uint64, d []DepthSample, f []FillFee) EpochResult {
	t.Helper()
	r, err := c.ScoreEpoch(index, d, f)
	if err != nil {
		t.Fatal(err)
	}
	total := new(big.Int).SetUint64(r.UnallocatedAtoms)
	prev := ""
	for _, a := range r.Claims {
		if string(a.MakerPubKey) <= prev || a.AmountAtoms == 0 || a.ConfigDigest != c.Digest() || a.EpochIndex != index {
			t.Fatalf("invalid claim %+v", a)
		}
		prev = string(a.MakerPubKey)
		total.Add(total, new(big.Int).SetUint64(a.AmountAtoms))
	}
	budget, err := c.EpochBudgetAtoms(index)
	if err != nil || !total.IsUint64() || total.Uint64() != budget || r.EpochBudgetAtoms != budget {
		t.Fatalf("conservation failed %+v", r)
	}
	return r
}

func check(t *testing.T, r EpochResult, left uint64, want ...uint64) {
	t.Helper()
	if r.UnallocatedAtoms != left || len(r.Claims) != len(want) {
		t.Fatalf("unexpected result %+v", r)
	}
	for i, n := range want {
		if r.Claims[i].AmountAtoms != n {
			t.Fatalf("claim %d want %d got %d", i, n, r.Claims[i].AmountAtoms)
		}
	}
}

func TestSchedule(t *testing.T) {
	c := testConfig()
	for _, amount := range []uint64{50_000_000 * 100_000_000, DefaultTotalAllocationAtoms, 150_000_000 * 100_000_000, max} {
		c.TotalAllocationAtoms = amount
		var sum uint64
		for i := uint64(0); i <= 61; i++ {
			r := score(t, c, i, []DepthSample{sample("a", 1)}, nil)
			if i == 0 || i == 61 {
				check(t, r, 0)
			} else if r.EpochBudgetAtoms < amount/60 || r.EpochBudgetAtoms > amount/60+1 {
				t.Fatal(i, r)
			}
			if r.EpochBudgetAtoms > amount-sum {
				t.Fatal("over emission")
			}
			sum += r.EpochBudgetAtoms
		}
		if sum != amount {
			t.Fatal(sum)
		}
	}
	c.TotalAllocationAtoms, c.CliffBlocks, c.Stage1Blocks, c.EpochBlocks = 17, 5, 10, 4
	c.Stage2Blocks, c.StakingLockBlocks = 7, 2
	for i, n := range []uint64{0, 5, 6, 6, 0} {
		r := score(t, c, uint64(i), []DepthSample{sample("a", 1)}, nil)
		if r.EpochBudgetAtoms != n {
			t.Fatal(i, r)
		}
		if n > 0 {
			a := r.Claims[0]
			start := uint64(i+1) * 4
			if a.ClaimStartBlock != start || a.Stage2UnlockEndBlock != start+7 || a.StakingLockEndBlock != start+2 {
				t.Fatal(a)
			}
		}
	}
}

func TestParameters(t *testing.T) {
	for _, weight := range []uint64{7000, 5000} {
		c := singleEpoch(10_000, weight)
		for _, rate := range []uint64{3, 8, 10} {
			c.FeeBps = rate
			if c.ExpectedFeeAtoms(10_001) != rate {
				t.Fatal(rate)
			}
			check(t, score(t, c, 0, []DepthSample{sample("a", 1)}, []FillFee{fee("b", 10000)}), 0, weight, 10000-weight)
		}
	}
}

func TestFeeCaps(t *testing.T) {
	c := singleEpoch(100, 0)
	check(t, score(t, c, 0, nil, []FillFee{fee("a", 11)}), 92, 8)
	fills := []FillFee{fee("a", 1), {makerKey("a"), 9, "btc_fee_credit"}, {makerKey("b"), 21, "atomic_l1_btc"}}
	for _, rate := range []uint64{0, 5000, 8000, 9000, 10000} {
		c.FeeRebateCapBps = rate
		r := score(t, c, 0, nil, fills)
		a, b := 10*rate/10000, 21*rate/10000
		if rate == 0 {
			check(t, r, 100)
		} else {
			check(t, r, 100-a-b, a, b)
		}
	}
	c.TotalAllocationAtoms = 9
	check(t, score(t, c, 0, nil, fills), 0, 3, 6)
}

func TestDepthAndPermutation(t *testing.T) {
	c := singleEpoch(19, 6000)
	c.PairWeights["X/Y"] = 2
	d := []DepthSample{sample("c", 1), sample("b", 2), sample("c", 1), {makerKey("a"), "X/Y", 1, 2, 100}}
	f := []FillFee{fee("a", 10), fee("b", 20), fee("c", 20), fee("a", 10)}
	want := score(t, c, 0, d, f)
	// Equal depth scores split 11 as 4/4/3. Fees split 8 as 3/3/2.
	check(t, want, 0, 7, 7, 5)
	tree, err := BuildClaimTree(want.Claims)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 100; i++ {
		rng.Shuffle(len(d), func(i, j int) { d[i], d[j] = d[j], d[i] })
		rng.Shuffle(len(f), func(i, j int) { f[i], f[j] = f[j], f[i] })
		got := score(t, c, 0, d, f)
		other, err := BuildClaimTree(got.Claims)
		if err != nil || !reflect.DeepEqual(got, want) || tree.Root() != other.Root() {
			t.Fatal(i, got, err)
		}
	}
}

func TestEmptyAndOverflow(t *testing.T) {
	c := singleEpoch(max, 6000)
	check(t, score(t, c, 0, nil, nil), max)
	d := []DepthSample{sample("a", 0), {nil, defaultPair, 1, 0, 1}, {nil, "unknown", 1, 1, 0}, {nil, defaultPair, 1, 1, 101}}
	check(t, score(t, c, 0, d, []FillFee{{}}), max)
	c.PairWeights[defaultPair] = max
	c.SpreadTiers[0].WeightBps = max
	d = []DepthSample{{makerKey("a"), defaultPair, max, max, 0}}
	check(t, score(t, c, 0, d, []FillFee{fee("a", max), fee("a", max)}), 0, max)
	if c.ExpectedFeeAtoms(max) != 9223372036854775 {
		t.Fatal("fee overflow")
	}
	c.EpochBlocks = max
	check(t, score(t, c, max, d, nil), 0)
	if _, err := c.ScoreEpoch(0, d, nil); err == nil {
		t.Fatal("claim height overflow")
	}
}

func testClaim(key []byte) Claim {
	c := testConfig()
	return Claim{Asset: c.Asset, VestCMR: c.VestCMR, MakerPubKey: key, AmountAtoms: 6, EpochIndex: 1, ClaimStartBlock: 2, Stage2UnlockEndBlock: 6, StakingLockEndBlock: 4}
}

func TestMerkle(t *testing.T) {
	for _, n := range []int{1, 2, 3, 5, 8} {
		claims := make([]Claim, n)
		for i := range claims {
			claims[i] = testClaim(bytes.Repeat([]byte{byte(n - i)}, 32))
		}
		tree, err := BuildClaimTree(claims)
		if err != nil {
			t.Fatal(err)
		}
		for j, a := range claims {
			root := tree.Root()
			proof, err := tree.Proof(a.MakerPubKey)
			if err != nil || !VerifyProof(root, a, proof) {
				t.Fatal(n, a, err)
			}
			for _, change := range []func(*Claim){
				func(x *Claim) { x.AmountAtoms++ },
				func(x *Claim) { x.Asset[0]++ },
				func(x *Claim) { x.VestCMR[0]++ },
				func(x *Claim) { x.MakerPubKey = makerKey("z") },
				func(x *Claim) { x.ConfigDigest[0]++ },
				func(x *Claim) { x.EpochIndex++ },
				func(x *Claim) { x.ClaimStartBlock++ },
				func(x *Claim) { x.Stage2UnlockEndBlock++ },
				func(x *Claim) { x.StakingLockEndBlock++ },
			} {
				bad := a
				change(&bad)
				if VerifyProof(root, bad, proof) {
					t.Fatal("accepted altered claim", bad)
				}
			}
			for d, step := range proof {
				if step.SiblingLeft != (((n-j-1)>>d)&1 != 0) {
					t.Fatal("incorrect maker position")
				}
			}
			if err := tree.MarkSpent(a.MakerPubKey); err != nil {
				t.Fatal(err)
			}
			next := tree.Root()
			if !VerifyUpdate(root, next, a, proof) || VerifyUpdate(root, root, a, proof) || VerifyUpdate(next, root, a, proof) || VerifyProof(next, a, proof) {
				t.Fatal("incorrect update")
			}
			if tree.MarkSpent(a.MakerPubKey) == nil {
				t.Fatal("repeat spend")
			}
			if _, err := tree.Proof(a.MakerPubKey); err == nil {
				t.Fatal("spent proof")
			}
			bad := proof
			bad[ClaimTreeDepth-1].SiblingLeft = !bad[ClaimTreeDepth-1].SiblingLeft
			if VerifyProof(root, a, bad) {
				t.Fatal("changed direction")
			}
			if n > 1 {
				proof[0].Sibling[0] ^= 1
				if VerifyProof(root, a, proof) || VerifyUpdate(root, next, a, proof) {
					t.Fatal("accepted altered sibling")
				}
			}
		}
	}
}

func TestInvalidInputs(t *testing.T) {
	if (&ClaimTree{}).Root() != (Hash{}) {
		t.Fatal("zero-value root")
	}
	tree, err := BuildClaimTree(nil)
	if err != nil || tree.Root() != mustHash(emptyRoot) {
		t.Fatal(err)
	}
	if _, err := tree.Proof(nil); err == nil {
		t.Fatal("missing proof")
	}
	a := testClaim(makerKey("a"))
	if _, err := BuildClaimTree([]Claim{a, a}); err == nil {
		t.Fatal("duplicate key")
	}
	if _, err := BuildClaimTree(make([]Claim, MaxClaims+1)); err != errTooManyClaims {
		t.Fatal("capacity", err)
	}
	if _, err := tree.Proof(a.MakerPubKey); err == nil {
		t.Fatal("absent maker")
	}
	c := singleEpoch(10, 5000)
	for _, key := range [][]byte{nil, make([]byte, 31), make([]byte, 33), make([]byte, 65536)} {
		if _, err := tree.Proof(key); err == nil || tree.MarkSpent(key) == nil || VerifyProof(tree.Root(), testClaim(key), Proof{}) {
			t.Fatal("invalid proof key")
		}
		if _, err := BuildClaimTree([]Claim{testClaim(key)}); err == nil {
			t.Fatal("invalid key")
		}
		if _, err := c.ScoreEpoch(0, []DepthSample{{key, defaultPair, 1, 1, 0}}, nil); err == nil {
			t.Fatal("invalid depth")
		}
		if _, err := c.ScoreEpoch(0, nil, []FillFee{{key, 1, "fee"}}); err == nil {
			t.Fatal("invalid fee")
		}
	}
	if _, err := c.ScoreEpoch(0, nil, []FillFee{{makerKey("a"), 1, ""}}); err == nil {
		t.Fatal("missing source")
	}
}

func TestConfig(t *testing.T) {
	a, b := testConfig(), testConfig()
	a.PairWeights["X/Y"] = 3
	b.PairWeights = map[string]uint64{"X/Y": 3, defaultPair: 1}
	if a.Digest() != b.Digest() {
		t.Fatal("pair ordering")
	}
	base := testConfig().Digest()
	for i, change := range []func(*Config){
		func(c *Config) { c.TotalAllocationAtoms = 0 },
		func(c *Config) { c.CliffBlocks = max },
		func(c *Config) { c.Stage1Blocks = 0 },
		func(c *Config) { c.Stage2Blocks = 0 },
		func(c *Config) { c.StakingLockBlocks = c.Stage2Blocks + 1 },
		func(c *Config) { c.StakingLockBlocks = 0 },
		func(c *Config) { c.EpochBlocks = 0 },
		func(c *Config) { c.DepthWeightBps++ },
		func(c *Config) { c.FillWeightBps++ },
		func(c *Config) { c.DepthWeightBps = max; c.FillWeightBps = 10001 },
		func(c *Config) { c.FeeRebateCapBps = 10001 },
		func(c *Config) { c.FeeBps = 0 },
		func(c *Config) { c.FeeBps = 10000 },
		func(c *Config) { c.MaxDepthSpreadBps = 0 },
		func(c *Config) { c.SpreadTiers = nil },
		func(c *Config) { c.SpreadTiers[0].MaxSpreadBps = 100 },
		func(c *Config) { c.SpreadTiers[0].WeightBps = 0 },
		func(c *Config) { c.SpreadTiers[1].MaxSpreadBps++ },
		func(c *Config) { c.PairWeights[""] = 1 },
		func(c *Config) { c.PairWeights[defaultPair] = 0 },
	} {
		c := testConfig()
		change(&c)
		if c.Digest() == base || c.Validate() == nil {
			t.Fatal("unchecked field", i)
		}
		if _, err := c.ScoreEpoch(0, nil, nil); err == nil {
			t.Fatal("invalid config", i)
		}
	}
}

func TestDefaultAssetUnset(t *testing.T) {
	c := DefaultConfig()
	if c.Asset != (Hash{}) || c.Validate() == nil {
		t.Fatal("accepted unset asset")
	}
	if _, err := c.ScoreEpoch(1, []DepthSample{sample("a", 1)}, nil); err == nil {
		t.Fatal("scored unset asset")
	}
	c.Asset = testConfig().Asset
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestLatestClaimEnd(t *testing.T) {
	c := testConfig()
	c.CliffBlocks, c.Stage1Blocks, c.StakingLockBlocks, c.EpochBlocks = 5, 10, 2, 4
	c.Stage2Blocks = heightLimit - 20
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	score(t, c, 3, []DepthSample{sample("a", 1)}, nil)
	for i, change := range []func(*Config){
		func(c *Config) { c.CliffBlocks++ },
		func(c *Config) { c.Stage1Blocks++ },
		func(c *Config) { c.Stage2Blocks++ },
		func(c *Config) { c.EpochBlocks++ },
		func(c *Config) { c.EpochBlocks = heightLimit - 1 },
		func(c *Config) { c.Stage2Blocks = max },
		func(c *Config) { c.Stage2Blocks, c.EpochBlocks = max, max },
	} {
		bad := c
		change(&bad)
		if bad.Validate() == nil {
			t.Fatal("accepted late claim end", i)
		}
	}
}

func TestTruncateClaims(t *testing.T) {
	claim := func(k string, n uint64) Claim {
		c := testClaim(makerKey(k))
		c.AmountAtoms = n
		return c
	}
	for _, v := range []struct {
		limit int
		want  string
	}{{5, "abcde"}, {4, "bcde"}, {3, "bce"}, {2, "be"}, {1, "e"}} {
		claims := []Claim{claim("d", 2), claim("e", 3), claim("a", 1), claim("c", 2), claim("b", 2)}
		got := truncateClaims(claims, v.limit)
		var keys string
		for _, c := range got {
			keys += string(c.MakerPubKey[:1])
		}
		if keys != v.want {
			t.Fatalf("limit %d want %s got %s", v.limit, v.want, keys)
		}
		if _, err := BuildClaimTree(got); err != nil {
			t.Fatal(err)
		}
	}
}

func TestClaimCapacity(t *testing.T) {
	const n = MaxClaims + 2
	key := func(i int) []byte {
		k := make([]byte, 32)
		binary.BigEndian.PutUint64(k, uint64(i))
		return k
	}
	// The budget equals the total score, so each award equals its score.
	// Maker 0 earns 1 atom, the last maker 3 and all others 2.
	c := singleEpoch(2*n, BasisPoints)
	d := make([]DepthSample, n)
	for i := range d {
		d[i] = DepthSample{key(i), defaultPair, 2, 1, 0}
	}
	d[0].FundedDepthAtoms, d[n-1].FundedDepthAtoms = 1, 3
	rng := rand.New(rand.NewSource(7))
	var want EpochResult
	for round := 0; round < 2; round++ {
		rng.Shuffle(n, func(i, j int) { d[i], d[j] = d[j], d[i] })
		r := score(t, c, 0, d, nil)
		// Dropped: maker 0 as the smallest, then the highest key among ties.
		if len(r.Claims) != MaxClaims || r.UnallocatedAtoms != 3 {
			t.Fatal(len(r.Claims), r.UnallocatedAtoms)
		}
		for i, a := range r.Claims {
			maker, amount := i+1, uint64(2)
			if i == MaxClaims-1 {
				maker, amount = n-1, 3
			}
			if !bytes.Equal(a.MakerPubKey, key(maker)) || a.AmountAtoms != amount {
				t.Fatal(i, a)
			}
		}
		if round == 0 {
			want = r
		} else if !reflect.DeepEqual(r, want) {
			t.Fatal("result depends on input order")
		}
	}
}

func TestCustomSpreadTiers(t *testing.T) {
	c := singleEpoch(17, BasisPoints)
	c.MaxDepthSpreadBps = 9
	c.SpreadTiers = []SpreadTier{{3, 7}, {9, 2}}
	c.PairWeights = map[string]uint64{"A/B": 1, "C/D": 3}
	d := []DepthSample{
		{makerKey("a"), "A/B", 1, 1, 3},
		{makerKey("b"), "A/B", 1, 2, 4},
		{makerKey("c"), "C/D", 1, 1, 9},
		{makerKey("d"), "C/D", max, max, 10},
	}
	check(t, score(t, c, 0, d, nil), 0, 7, 4, 6)
}

func TestVaultValidation(t *testing.T) {
	for _, h := range [][3]uint64{{2, 2, 2}, {2, 4, 1}, {2, 4, 5}, {1, heightLimit, 2}, {1, 1<<32 + 3, 2}, {1, 4, 1<<32 + 2}, {1<<32 + 1, 4, 2}} {
		a := testClaim(makerKey("a"))
		a.ClaimStartBlock, a.Stage2UnlockEndBlock, a.StakingLockEndBlock = h[0], h[1], h[2]
		if _, err := VaultLeafHash(a); err == nil {
			t.Fatal(h)
		}
		if h[0]|h[1]|h[2] < 1<<32 {
			if _, err := LMRTerms(a.Asset, Hash{}, 1, uint32(h[0]), uint32(h[1]), uint32(h[2])); err == nil {
				t.Fatal(h)
			}
		}
	}
	for _, lock := range []uint32{0, heightLimit - 1} {
		if _, err := LMRTerms(Hash{}, Hash{}, 1, 0, heightLimit-1, lock); err != nil {
			t.Fatal(err)
		}
	}
	c := singleEpoch(10, BasisPoints)
	c.EpochBlocks = heightLimit - c.Stage2Blocks
	if _, err := c.ScoreEpoch(0, []DepthSample{sample("a", 1)}, nil); err == nil {
		t.Fatal("invalid vest end")
	}
	c = testConfig()
	digest := c.Digest()
	c.VestCMR[0]++
	c.Asset[0]++
	a := score(t, c, 1, []DepthSample{sample("a", 1)}, nil).Claims[0]
	if a.Asset != c.Asset || a.VestCMR != c.VestCMR || a.ConfigDigest != digest {
		t.Fatal("vault parameters")
	}
	c.Asset = Hash{}
	if c.Validate() == nil {
		t.Fatal("missing asset")
	}
	c = testConfig()
	c.VestCMR = Hash{}
	if c.Validate() == nil {
		t.Fatal("missing vest CMR")
	}
}

func TestDescriptorVectors(t *testing.T) {
	c := testConfig()
	vaultCMR := mustHash("872f53f21f1fb7f8411be891283918aaa5ef3def52af489870519126ad95de2d")
	for _, v := range []struct{ state, script string }{
		{"b286bb4c9117ed6d55e9a3040527d54da3149568d89bfecf44513da15c6c4f33", "5120874b48ee6ae55eb78b745157586598ebc9c0ed357af80f7bdedd68e49f4d81b7"},
		{"3887b33e8ec01cfe3b8d43f412dec2fef822d0ffa8aa8c1dfe051e511f8a1492", "51203fea7108c6e773476a8ac83d76b8ac9854c26638e8d69aeae2d68b4b41612e84"},
		{"a3da54ed1870289b867073f99adf945406dc831b3dc4bfb8c7a508b528842c9e", "512051bdf2e0c986957a4b075ff0873d7e82e823d90c6ae442d9abad300c60dc6ef0"},
		{"b1b1da8d2c8468c526a7ee7d7215ec5efd008b58e1af509e9a02ea443a8da231", "5120f86cf0ea3fb48fb91261dc5d4d09c0edd46171b0fe48ab306eb061709606be6e"},
	} {
		state := mustHash(v.state)
		tree, err := covenant.DeriveDataTreeFromHash(vaultCMR, covenant.TapDataHash(state[:]))
		if err != nil || fmt.Sprintf("%x", tree.ScriptPubKey) != v.script {
			t.Fatal(v, err)
		}
	}
	if c.VestCMR != mustHash("77597fe6217434aa8daf20ec2bbfdfabce8e8d028a2ac60354e27e21438cc091") {
		t.Fatal("vest CMR")
	}
	for _, v := range []struct {
		asset, maker     string
		amount           uint64
		start, end, lock uint32
		terms, script    string
	}{
		{"6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b", "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", 65536, 128, 160, 144,
			"d4c4abb3228c4e1addc41434448d36700f4053ed49d267920ef32abd08a31e1d", "512070d89f4bedd1e90ca007d5a2463adcbf6de29be0c41e554a1f619627f39731ef"},
		{"d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35", "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", 65536, 128, 160, 144,
			"a1765096644a1dd991ecfcba1275496181244f0590db2d76c34cda92cae951d5", "51200a7ff12dab0c87fa401ebebefd0552c71bdf877f1493a734bb1dbe08f5d4349b"},
		{"4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce", "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", 65536, 128, 160, 144,
			"24d2baf57252478dc87724e7bbab056c18de871933349a788759f798f5f209b8", "5120af1e322b34408fb96f4aef00a2d48f8c74e568cb48c4c17cb6e3fac4581d1aa3"},
		{"19581e27de7ced00ff1ce50b2047e7a567c76b1cbaebabe5ef03f7c3017bb5b7", "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", 65536, 128, 160, 144,
			"504f8676c57876ce91b7b0be9082088b2bad52039c2892d281b80d81a7d621d6", "5120562cc165dc3b750b10f2107afa2925793f31c685c41d2e004e05b9c13a7e077c"},
	} {
		terms, err := LMRTerms(mustHash(v.asset), mustHash(v.maker), v.amount, v.start, v.end, v.lock)
		if err != nil || terms != mustHash(v.terms) {
			t.Fatal(v, err)
		}
		spk, err := VestScriptSPK(c.VestCMR, terms)
		if err != nil || fmt.Sprintf("%x", spk) != v.script {
			t.Fatal(v, err)
		}
	}
}

// The recorded final root is independent of the randomly generated maker.
const emptyRoot = "bbc84bb1eca9b98b546708cadcf829983dd03da168f65aeae21724003072c21a"

// Use the first vest example's key and asset with the three-claim schedule.
// The harness reuses a maker, so exercise its positions below the unique-key API.
func TestSequentialVaultVectors(t *testing.T) {
	maker := mustHash("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	vectors := []struct {
		amount            uint64
		terms, vest, leaf string
	}{
		{1000003,
			"88bd7ee134197749a5bd4f68cc061de03f0069078498a5520977f7891d6e1688",
			"d8ccb2684ff4c3f183303558aac5c0d20c2e708ef7742ddd444979a905e282bf",
			"0a0de9e30d63cf16ab1af1e187b3d03f6e8fbd0eaa3cd30afcef676741f22615"},
		{2000000,
			"331081928b03ea0a0c2c5221544b59ff7fdd2a6d0d705d8025e0c0772fbab1b3",
			"ad7af62ddd14d55d77c8ecfc0c52ad0b9248972efe42f5775ad4509fa953ec62",
			"220a421da12ff7c352ddccef1490bd568f934b458660375f99c7f8e2fbcc8121"},
		{3000000,
			"f50027272cec3526155bd2cfee9afca26c41424a5c90318d86fce712e674f6c3",
			"7ed17ce037254e45c10544779e8ab8255628dad0130d3b2904f582206bcde066",
			"41ad9169078152db1ceb423df9b808514eb6d1fc67006acbdc3def819a9bb093"},
	}
	roots := []Hash{
		mustHash("da919358474cd62bdc3c935acee297be84392916f94d64d2610f4cbb659fb023"),
		mustHash("9e20bdaf41080e7aeeb7a2fa3c7da97ee41b1828eac92959bb3ac59dce0a9e84"),
		mustHash("a24e1bbc59e832b47508bbce046408cccd0df1bfbefec31ff471b086a48801ba"),
		mustHash(emptyRoot),
	}
	claims := make([]Claim, len(vectors))
	leaves := make([]Hash, len(vectors))
	for i, v := range vectors {
		a := testClaim(maker[:])
		a.ConfigDigest = sha256.Sum256([]byte("x7 allocation"))
		a.EpochIndex, a.AmountAtoms = 7, v.amount
		a.ClaimStartBlock, a.Stage2UnlockEndBlock, a.StakingLockEndBlock = 113, 130, 119
		terms, err := LMRTerms(a.Asset, maker, v.amount, 113, 130, 119)
		if err != nil || terms != mustHash(v.terms) {
			t.Fatalf("terms %d: %x %v", i, terms, err)
		}
		vest, err := VestScriptHash(a.VestCMR, terms)
		if err != nil || vest != mustHash(v.vest) {
			t.Fatalf("vest %d: %x %v", i, vest, err)
		}
		leaf, err := VaultLeafHash(a)
		if err != nil || leaf != mustHash(v.leaf) {
			t.Fatalf("leaf %d: %x %v", i, leaf, err)
		}
		claims[i], leaves[i] = a, leaf
	}
	tree := newClaimTree(leaves)
	for i, a := range claims {
		old, p := tree.Root(), tree.proofAt(i)
		tree.spendAt(i)
		next := tree.Root()
		if old != roots[i] || next != roots[i+1] || !VerifyUpdate(old, next, a, p) || VerifyUpdate(old, Hash{}, a, p) {
			t.Fatalf("claim %d: %x -> %x", i, old, next)
		}
	}
}
