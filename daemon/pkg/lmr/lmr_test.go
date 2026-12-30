package lmr

import (
	"fmt"
	"math/big"
	"math/rand"
	"reflect"
	"testing"
)

const max = ^uint64(0)

func singleEpoch(amount, depth uint64) Config {
	c := DefaultConfig()
	c.TotalAllocationAtoms, c.DepthWeightBps, c.FillWeightBps = amount, depth, BasisPoints-depth
	c.CliffBlocks, c.Stage1Blocks, c.EpochBlocks = 0, 1, 1
	return c
}

func sample(k string, n uint64) DepthSample { return DepthSample{[]byte(k), defaultPair, n, 1, 0} }
func fee(k string, n uint64) FillFee        { return FillFee{[]byte(k), n, "staker_fee_drip"} }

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
	c := DefaultConfig()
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
	fills := []FillFee{fee("a", 1), {[]byte("a"), 9, "btc_fee_credit"}, {[]byte("b"), 21, "atomic_l1_btc"}}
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
	d := []DepthSample{sample("c", 1), sample("b", 2), sample("c", 1), {[]byte("a"), "X/Y", 1, 2, 100}}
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
	d = []DepthSample{{[]byte("a"), defaultPair, max, max, 0}}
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

func TestMerkle(t *testing.T) {
	for _, n := range []int{1, 2, 3, 5, 8} {
		claims := make([]Claim, n)
		for i := range claims {
			claims[i] = Claim{Hash{}, 1, 2, 3, 4, []byte{byte(n - i)}, 6}
		}
		tree, err := BuildClaimTree(claims)
		if err != nil {
			t.Fatal(err)
		}
		root := tree.Root()
		if n == 2 && fmt.Sprintf("%x", root) != "6c183a0e462121c884dcd7eafe80c75916c1663f82abc696511d6e67a04ead1c" {
			t.Fatal("encoding mismatch")
		}
		for _, a := range claims {
			proof, err := tree.Proof(a.MakerPubKey)
			if err != nil || !VerifyProof(root, a, proof) {
				t.Fatal(n, a, err)
			}
			for _, change := range []func(*Claim){
				func(x *Claim) { x.AmountAtoms++ },
				func(x *Claim) { x.MakerPubKey = []byte("other") },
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
			if n > 1 {
				proof[0].Sibling[0] ^= 1
				if VerifyProof(root, a, proof) {
					t.Fatal("accepted altered sibling")
				}
			}
		}
	}
}

func TestInvalidInputs(t *testing.T) {
	tree, err := BuildClaimTree(nil)
	if err != nil || tree.Root() != (Hash{}) {
		t.Fatal(err)
	}
	if _, err := tree.Proof(nil); err == nil {
		t.Fatal("missing proof")
	}
	a := Claim{MakerPubKey: []byte("a")}
	if _, err := BuildClaimTree([]Claim{a, a}); err == nil {
		t.Fatal("duplicate key")
	}
	c := singleEpoch(10, 5000)
	for _, key := range [][]byte{nil, make([]byte, 65536)} {
		if _, err := BuildClaimTree([]Claim{{MakerPubKey: key}}); err == nil {
			t.Fatal("invalid key")
		}
		if _, err := c.ScoreEpoch(0, []DepthSample{sample(string(key), 1)}, nil); err == nil {
			t.Fatal("invalid depth")
		}
		if _, err := c.ScoreEpoch(0, nil, []FillFee{fee(string(key), 1)}); err == nil {
			t.Fatal("invalid fee")
		}
	}
	if _, err := c.ScoreEpoch(0, nil, []FillFee{{[]byte("a"), 1, ""}}); err == nil {
		t.Fatal("missing source")
	}
}

func TestConfig(t *testing.T) {
	a, b := DefaultConfig(), DefaultConfig()
	a.PairWeights["X/Y"] = 3
	b.PairWeights = map[string]uint64{"X/Y": 3, defaultPair: 1}
	if a.Digest() != b.Digest() {
		t.Fatal("pair ordering")
	}
	base := DefaultConfig().Digest()
	for i, change := range []func(*Config){
		func(c *Config) { c.TotalAllocationAtoms = 0 },
		func(c *Config) { c.CliffBlocks = max },
		func(c *Config) { c.Stage1Blocks = 0 },
		func(c *Config) { c.Stage2Blocks = 0 },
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
		c := DefaultConfig()
		change(&c)
		if c.Digest() == base || c.Validate() == nil {
			t.Fatal("unchecked field", i)
		}
		if _, err := c.ScoreEpoch(0, nil, nil); err == nil {
			t.Fatal("invalid config", i)
		}
	}
}

func TestCustomSpreadTiers(t *testing.T) {
	c := singleEpoch(17, BasisPoints)
	c.MaxDepthSpreadBps = 9
	c.SpreadTiers = []SpreadTier{{3, 7}, {9, 2}}
	c.PairWeights = map[string]uint64{"A/B": 1, "C/D": 3}
	d := []DepthSample{
		{[]byte("a"), "A/B", 1, 1, 3},
		{[]byte("b"), "A/B", 1, 2, 4},
		{[]byte("c"), "C/D", 1, 1, 9},
		{[]byte("d"), "C/D", max, max, 10},
	}
	check(t, score(t, c, 0, d, nil), 0, 7, 4, 6)
}
