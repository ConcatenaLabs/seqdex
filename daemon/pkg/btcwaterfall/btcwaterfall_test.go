package btcwaterfall

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func script(id uint32) Script {
	s := Script{0, 0x14}
	binary.BigEndian.PutUint32(s[18:], id)
	return s
}

func positions(keys ...Script) []Stake {
	var active []Stake
	for i := range keys {
		active = append(active, Stake{keys[i][:], MinStakeSEQAtoms})
	}
	return active
}

func reference(t *testing.T, active []Stake) Snapshot {
	t.Helper()
	w, err := EligibleSet(active)
	if err != nil {
		t.Fatal(err)
	}
	return Snapshot{Weights: w, Balances: make(map[Script]SignedQ64)}
}

func q(n int64) SignedQ64 { return new(big.Int).Lsh(big.NewInt(n), 64) }

func TestEligibility(t *testing.T) {
	a, b, c := script(5), script(7), script(9)
	bad := a
	bad[1] = 0x15
	active := []Stake{
		{a[:], MinStakeSEQAtoms - 1}, {b[:], MinStakeSEQAtoms - 1}, {a[:], 1},
		{c[:], 2 * MinStakeSEQAtoms}, {bad[:], MinStakeSEQAtoms},
		{a[:21], MinStakeSEQAtoms}, {append(a[:], 0), MinStakeSEQAtoms},
		{nil, MinStakeSEQAtoms}, {append([]byte{1}, a[1:]...), MinStakeSEQAtoms},
	}
	ref := reference(t, active)
	if !reflect.DeepEqual(ref.Weights, map[Script]uint64{a: 4_000_000_000_000, c: 8_000_000_000_000}) {
		t.Fatalf("unexpected weights %v", ref.Weights)
	}
	if _, err := EligibleSet([]Stake{{a[:], ^uint64(0)}, {a[:], 1}}); err == nil {
		t.Fatal("accepted overflowing weight")
	}
	for _, s := range []Snapshot{{}, {Weights: map[Script]uint64{bad: MinStakeSEQAtoms, b: MinStakeSEQAtoms - 1}}} {
		if _, err := ComputeWaterfall(s, 5000); err == nil {
			t.Fatal("accepted empty eligibility")
		}
	}
}

func TestWaterfallDeterminism(t *testing.T) {
	a, b, c := script(255), script(256), script(1)
	active := []Stake{{a[:], MinStakeSEQAtoms}, {b[:], MinStakeSEQAtoms / 2},
		{c[:], 3 * MinStakeSEQAtoms}, {b[:], MinStakeSEQAtoms / 2}}
	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 100; i++ {
		rng.Shuffle(len(active), func(i, j int) { active[i], active[j] = active[j], active[i] })
		ref := reference(t, active)
		got, err := ComputeWaterfall(ref, 50_000)
		want := []Output{{SPK: c, Amount: 30_000}, {SPK: a, Amount: 10_000}, {SPK: b, Amount: 10_000}}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("shuffle %d got %v, %v", i, got, err)
		}
	}
}

func TestWaterfallRounding(t *testing.T) {
	a, b, c := script(1), script(2), script(3)
	ref := reference(t, positions(a, b, c))
	ref.Balances[b] = big.NewInt(1)
	got, err := ComputeWaterfall(ref, 9_999)
	if err != nil || !reflect.DeepEqual(got, []Output{{SPK: b, Amount: 9_999}}) {
		t.Fatalf("one subunit should break tie and absorb dust, got %v, %v", got, err)
	}
	if ref.Balances[b].Cmp(big.NewInt(1)) != 0 {
		t.Fatal("modified reference")
	}
	for _, s := range []Script{a, b, c} {
		ref.Balances[s] = q(-20_000)
	}
	got, err = ComputeWaterfall(ref, 30_002)
	want := []Output{{SPK: a, Amount: 10_001}, {SPK: b, Amount: 10_001}, {SPK: c, Amount: 10_000}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("residual got %v, %v", got, err)
	}
	ref = reference(t, positions(a, b))
	ref.Balances[b] = q(2500)
	got, err = ComputeWaterfall(ref, 15_000)
	if err != nil || !reflect.DeepEqual(got, []Output{{SPK: b, Amount: 10_000}, {SPK: a, Amount: 5_000}}) {
		t.Fatalf("absorbed exact minimum, got %v, %v", got, err)
	}
	ref.Balances[b] = q(2501)
	got, err = ComputeWaterfall(ref, 15_000)
	if err != nil || !reflect.DeepEqual(got, []Output{{SPK: b, Amount: 15_000}}) {
		t.Fatalf("left dust, got %v, %v", got, err)
	}
}

func TestOutputLimitsAndConservation(t *testing.T) {
	var keys []Script
	for i := uint32(0); i < 512; i++ {
		keys = append(keys, script(i))
	}
	ref := reference(t, positions(keys...))
	for _, paid := range []uint64{5000, 9999, 10000, 15001, 256*5000 - 1, 512*10000 + 7, MaxBatchPayoutSats} {
		outs, err := ComputeWaterfall(ref, paid)
		n := paid / 5000
		if n > 256 {
			n = 256
		}
		if err != nil || uint64(len(outs)) != n {
			t.Fatalf("paid %d got %d outputs, %v", paid, len(outs), err)
		}
		var sum uint64
		for i, out := range outs {
			if out.Amount < 5000 || out.SPK != keys[i] {
				t.Fatalf("slot %d got %v", i, out)
			}
			if paid == 512*10000+7 {
				want := uint64(20000)
				if i < 7 {
					want++
				}
				if out.Amount != want {
					t.Fatalf("slot %d got %d, want %d", i, out.Amount, want)
				}
			}
			sum += out.Amount
		}
		if sum != paid {
			t.Fatalf("sum %d, want %d", sum, paid)
		}
	}
	for _, paid := range []uint64{0, 4999, MaxBatchPayoutSats + 1, ^uint64(0)} {
		if _, err := ComputeWaterfall(ref, paid); err == nil {
			t.Fatalf("accepted %d sats", paid)
		}
	}
}

func TestAllowanceCeiling(t *testing.T) {
	const ceiling = 40_000_000_000_000_000 - 1_000_000_000_000
	if MaxMoneySEQ-1_000_000_000_000 != ceiling {
		t.Fatal("incorrect headroom")
	}
	for b := uint16(MinFeeBPS); b <= MaxFeeBPS; b++ {
		limit, err := MaxBatchPayoutForFeeBPS(b)
		if err != nil || limit != 100_000_000_000 {
			t.Fatalf("limit at %d got %d, %v", b, limit, err)
		}
		got, err := AllowanceSat(limit, b)
		if err != nil || got > ceiling || got != 1_000_000_000_000_000/uint64(b) {
			t.Fatalf("allowance at %d got %d, %v", b, got, err)
		}
	}
	for _, b := range []uint16{0, 10_000, 65_535} {
		if _, err := MaxBatchPayoutForFeeBPS(b); err == nil {
			t.Fatalf("accepted fee %d", b)
		}
		if _, err := AllowanceSat(5000, b); err == nil {
			t.Fatalf("allowed fee %d", b)
		}
	}
	for _, paid := range []uint64{4999, MaxBatchPayoutSats + 1, ^uint64(0)} {
		if _, err := AllowanceSat(paid, 1); err == nil {
			t.Fatalf("allowed %d sats", paid)
		}
	}
}

func batch(height, index, maker uint32, outs ...Output) Batch {
	prev := script(maker)
	hash := sha256.Sum256(prev[:])
	tx := Batch{Height: height, TxIndex: index, PrevoutSPK: prev[:], RecipientSPKHash: hash,
		MPay: uint32(len(outs)), StrippedLen: uint32(94 + 31*len(outs)), MerkleDepth: 24}
	for i := range outs {
		tx.Vout = append(tx.Vout, TxOut{outs[i].SPK[:], outs[i].Amount})
	}
	tx.Vout = append(tx.Vout, TxOut{SPK: append([]byte{0x6a, 0x20}, hash[:]...)})
	return tx
}

func single(h, index, maker uint32, spk Script, sats uint64) Batch {
	return batch(h, index, maker, Output{SPK: spk, Amount: sats})
}

func ledger(t *testing.T, genesis uint32, at func(uint32) []Stake) *Ledger {
	t.Helper()
	l, err := NewLedger(genesis, 1, func(h uint32) ([]Stake, error) { return at(h), nil })
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func confirm(t *testing.T, l *Ledger, tx Batch, branch Branch, ref uint32) {
	t.Helper()
	preview, err := VerifyBatch(l, tx)
	if err != nil {
		t.Fatalf("verify (%d,%d) failed %v", tx.Height, tx.TxIndex, err)
	}
	d, err := ApplyBatch(l, tx)
	if err != nil || d != preview || d.Branch != branch || d.ReferenceHeight != ref || d.RecipientHash != tx.RecipientSPKHash {
		t.Fatalf("apply (%d,%d) got %+v, %v, preview %+v", tx.Height, tx.TxIndex, d, err, preview)
	}
}

func reject(t *testing.T, l *Ledger, tx Batch) {
	t.Helper()
	if d, err := VerifyBatch(l, tx); err == nil {
		t.Fatalf("verified invalid batch %+v", d)
	}
	if d, err := ApplyBatch(l, tx); err == nil {
		t.Fatalf("applied invalid batch %+v", d)
	}
}

func snapshot(t *testing.T, l *Ledger, h uint32) Snapshot {
	t.Helper()
	s, err := l.Snapshot(h)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestBinding(t *testing.T) {
	a := script(1)
	valid := func() Batch { return single(9, 1, 7, a, 5000) }
	tx := valid()
	tx.Vout = append(tx.Vout, TxOut{tx.PrevoutSPK, 1000})
	tx.TxIndex, tx.StrippedLen = 1<<24-1, 100_000
	if err := VerifyBatchBinding(tx); err != nil {
		t.Fatal(err)
	}
	for i, mutate := range []func(*Batch){
		func(b *Batch) { b.TxIndex = 0 },
		func(b *Batch) { b.TxIndex = 1 << 24 },
		func(b *Batch) { b.MerkleDepth = 0 },
		func(b *Batch) { b.MerkleDepth = 25 },
		func(b *Batch) { b.MerkleDepth = 2; b.TxIndex = 4 },
		func(b *Batch) { b.IsCoinbase = true },
		func(b *Batch) { b.StrippedLen = 0 },
		func(b *Batch) { b.StrippedLen = 64 },
		func(b *Batch) { b.StrippedLen = 100_001 },
		func(b *Batch) { b.PrevoutSPK = b.PrevoutSPK[:21] },
		func(b *Batch) {
			b.PrevoutSPK[1] = 0x20
			b.RecipientSPKHash = sha256.Sum256(b.PrevoutSPK)
			copy(b.Vout[1].SPK[2:], b.RecipientSPKHash[:])
		},
		func(b *Batch) { b.RecipientSPKHash[1] ^= 1; copy(b.Vout[1].SPK[2:], b.RecipientSPKHash[:]) },
		func(b *Batch) { b.MPay = 0 },
		func(b *Batch) { b.MPay = 257 },
		func(b *Batch) { b.Vout = b.Vout[:1] },
		func(b *Batch) { b.Vout[0], b.Vout[1] = b.Vout[1], b.Vout[0] },
		func(b *Batch) { b.Vout[1].SPK[0]++ },
		func(b *Batch) { b.Vout[1].SPK[1]++ },
		func(b *Batch) { b.Vout[1].SPK[33] ^= 1 },
		func(b *Batch) { b.Vout[1].SPK = append(b.Vout[1].SPK, 0) },
	} {
		tx := valid()
		mutate(&tx)
		if err := VerifyBatchBinding(tx); err == nil {
			t.Fatalf("accepted binding mutation %d", i)
		}
	}
}

func TestAdmissionFailures(t *testing.T) {
	a, b := script(1), script(2)
	l := ledger(t, 10, func(uint32) []Stake { return positions(a, b) })
	valid := func() Batch { return batch(10, 1, 8, Output{SPK: a, Amount: 5000}, Output{SPK: b, Amount: 5000}) }
	for _, mutate := range []func(*Batch){
		func(tx *Batch) { tx.Height-- },
		func(tx *Batch) { tx.RecipientSPKHash[0]++ },
		func(tx *Batch) { tx.Vout[0].SPK = append(tx.Vout[0].SPK, 0) },
		func(tx *Batch) { tx.Vout[1].SPK = tx.Vout[0].SPK },
		func(tx *Batch) { tx.Vout[1].Sats = 4999 },
		func(tx *Batch) { tx.Vout[1].Sats = ^uint64(0) },
		func(tx *Batch) { tx.Vout[0], tx.Vout[1] = tx.Vout[1], tx.Vout[0] },
		func(tx *Batch) { tx.Vout[0].Sats += 2 },
	} {
		tx := valid()
		mutate(&tx)
		reject(t, l, tx)
	}
	confirm(t, l, valid(), BranchA, 10)
	reject(t, ledger(t, 10, func(uint32) []Stake { return nil }), valid())
}

func TestRegistryErrors(t *testing.T) {
	if _, err := NewLedger(1, 1, nil); err == nil {
		t.Fatal("missing registry accepted")
	}
	missing := errors.New("unavailable")
	at := func(uint32) ([]Stake, error) { return nil, missing }
	if _, err := NewLedger(1, 0, at); err == nil {
		t.Fatal("invalid fee accepted")
	}
	l, err := NewLedger(1, 1, at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyBatch(l, single(1, 1, 2, script(1), 5000)); !errors.Is(err, missing) {
		t.Fatalf("registry error lost %v", err)
	}
}

func TestSequentialPrecedenceAndQuota(t *testing.T) {
	a, b, c := script(1), script(2), script(3)
	l := ledger(t, 0, func(h uint32) []Stake {
		switch h {
		case 0:
			return positions(a)
		case 6:
			return positions(c)
		default:
			return positions(b)
		}
	})
	// Both current and frozen states pay b. The next batch still has quota.
	confirm(t, l, single(2, 1, 7, b, 5000), BranchA, 2)
	confirm(t, l, single(2, 2, 7, a, 5000), BranchB, 0)
	confirm(t, l, single(2, 3, 7, b, 5000), BranchA, 2)
	reject(t, l, single(2, 4, 7, a, 5000))
	confirm(t, l, single(2, 4, 8, a, 5000), BranchB, 0)
	reject(t, l, single(7, 1, 7, c, 5000))
	confirm(t, l, single(8, 1, 7, c, 5000), BranchB, 6)
}

func TestFrozenWindowAndOrdering(t *testing.T) {
	a, b, c, d := script(1), script(2), script(3), script(4)
	l := ledger(t, 100, func(h uint32) []Stake {
		if h == 100 {
			return positions(a, b, c)
		}
		return positions(d)
	})
	confirm(t, l, single(100, 2, 12, a, 5000), BranchA, 100)
	reject(t, l, single(100, 3, 12, a, 5000))
	confirm(t, l, single(100, 4, 12, b, 5000), BranchA, 100)
	for _, i := range []uint32{1, 4} {
		reject(t, l, single(100, i, 12, c, 5000))
	}
	ref := snapshot(t, l, 100)
	share := new(big.Int).Quo(q(5000), big.NewInt(3))
	total := new(big.Int).Add(share, share)
	if ref.Balances[c].Cmp(total) != 0 {
		t.Fatalf("wrong Q64 accrual %s", ref.Balances[c])
	}
	ref.Balances[c].SetInt64(0)
	delete(ref.Weights, c)
	// Only the state after the last batch at height 100 qualifies.
	reject(t, l, single(101, 1, 12, a, 5000))
	reject(t, l, single(101, 1, 12, b, 5000))
	reject(t, l, single(107, 1, 12, c, 5000))
	confirm(t, l, single(106, 1, 12, c, 5000), BranchB, 100)
	reject(t, l, single(105, 10, 12, d, 5000))
	s := snapshot(t, l, 106)
	if s.Balances[d].Cmp(q(5000)) != 0 || s.Balances[c].Cmp(new(big.Int).Sub(total, q(5000))) != 0 {
		t.Fatalf("wrong sequential settlement %v", s.Balances)
	}
}

func TestNegativeCarryRestake(t *testing.T) {
	a, b := script(1), script(2)
	l := ledger(t, 1, func(h uint32) []Stake {
		if h > 1 && h < 90 {
			return positions(b)
		}
		return positions(a, b)
	})
	confirm(t, l, single(1, 1, 7, a, 5000), BranchA, 1)
	for h := uint32(2); h < 90; h++ {
		confirm(t, l, single(h, 1, 7, b, 10000), BranchA, h)
	}
	for _, h := range []uint32{89, 90} {
		if got := snapshot(t, l, h).Balances[a]; got.Cmp(q(-2500)) != 0 {
			t.Fatalf("lost carry at %d got %v", h, got)
		}
	}
	confirm(t, l, single(90, 1, 7, b, 5000), BranchA, 90)
	if snapshot(t, l, 90).Balances[a].Sign() != 0 {
		t.Fatal("restaked script did not accrue")
	}
}

func TestZeroWeightCarry(t *testing.T) {
	a := script(1)
	for _, current := range [][]Stake{nil, positions(script(2))} {
		l := ledger(t, 1, func(h uint32) []Stake {
			if h == 1 {
				return positions(a)
			}
			return current
		})
		reject(t, l, single(2, 1, 9, a, 10001))
		confirm(t, l, single(2, 1, 9, a, 10000), BranchB, 1)
		reject(t, l, single(2, 2, 10, a, 5000))
		if snapshot(t, l, 2).Balances[a].Cmp(q(-10000)) != 0 {
			t.Fatal("incorrect debit after exit")
		}
	}
}

func TestProportionalCarry(t *testing.T) {
	a, b := script(1), script(2)
	l := ledger(t, 1, func(h uint32) []Stake {
		if h == 1 {
			return positions(a)
		}
		return positions(a, b)
	})
	// Half a satoshi over a 250000 sat cap must still fail.
	reject(t, l, single(2, 1, 7, a, 500001))
	confirm(t, l, single(2, 1, 7, a, 500000), BranchB, 1)
	if snapshot(t, l, 2).Balances[a].Cmp(q(-250000)) != 0 {
		t.Fatal("wrong proportional cap")
	}
}

func TestReferenceCarry(t *testing.T) {
	var keys []Script
	for i := uint32(0); i < 512; i++ {
		keys = append(keys, script(i))
	}
	full, half := positions(keys...), positions(keys[:256]...)
	outs, err := ComputeWaterfall(reference(t, full), 512*12000)
	if err != nil {
		t.Fatal(err)
	}
	// Identical payout prefixes overpay each script by 12000 in the
	// larger set. Only the smaller reference passes its own carry cap.
	current := positions(keys[:256]...)
	current[0].Weight *= 2
	l := ledger(t, 1, func(h uint32) []Stake {
		switch h {
		case 1:
			return half
		case 2:
			return full
		default:
			return current
		}
	})
	reject(t, l, batch(2, 1, 10, outs...))
	reject(t, l, batch(8, 1, 10, outs...))
	confirm(t, l, batch(3, 1, 10, outs...), BranchB, 1)
}

func checkHash(t *testing.T, got Hash, want string) {
	t.Helper()
	if hex.EncodeToString(got[:]) != want {
		t.Fatalf("got %x, want %s", got, want)
	}
}

func sequence(start byte) (h Hash) {
	for i := range h {
		h[i] = start + byte(i)
	}
	return h
}

func TestHashVectors(t *testing.T) {
	a, b := sequence(0), sequence(32)
	checkHash(t, LeafHash(0x123456, a, b), "9f17d427dd5a9c9b0749589c8bdce4c119192e53557309d29044400b1a88c1cc")
	checkHash(t, NodeHash(a, b), "1a378704c17da31e2d05b6d121c2bb2c7d76f6ee6fa8f983e596c2d034963c57")
}

var rebuildDefaults = flag.Bool("rebuild-defaults", false, "derive the empty subtree table from all leaves")

func TestDefaultHashes(t *testing.T) {
	const checksum = "a2cc6f1849b8ffa93be76ec1b105cfaef2bea0261fe98233ce9f408b5cc77fdf"
	if !*rebuildDefaults {
		checkHash(t, sha256.Sum256([]byte(defaults)), checksum)
		return
	}
	// Stream leaves into a stack. On each right child, record its root
	// if needed and combine it with the most recent left child.
	table := make([]byte, 32*(cacheSize+TreeDepth-cachedLevels))
	store := func(i uint32, h Hash) { copy(table[i*32:], h[:]) }
	var stack [TreeDepth]Hash
	for slot := uint32(0); slot < TreeSize; slot++ {
		lo := upperBound
		if slot == 0 {
			lo = Hash{}
		}
		h := LeafHash(slot, lo, upperBound)
		node := TreeSize + slot
		for level := uint32(0); ; level++ {
			if node == 1 {
				store(0, h)
				break
			}
			if node%2 == 0 {
				stack[level] = h
				break
			}
			if node/2 < cacheSize {
				store(node/2, h)
			} else if slot+1 == 2<<level {
				store(cacheSize+level, h)
			}
			h = NodeHash(stack[level], h)
			node /= 2
		}
	}
	checkHash(t, sha256.Sum256(table), checksum)
	if err := os.WriteFile("defaults.bin", table, 0644); err != nil {
		t.Fatal(err)
	}
}

func TestMintRoundTrip(t *testing.T) {
	tree := NewNullifierTree()
	checkHash(t, tree.Root(), "34b5e0a9d364040ec371e48e58e615ee5fa403818dcc9646bdcf99a6faec6a7f")
	if tree.NextSlot() != 1 {
		t.Fatal("incorrect initial slot")
	}
	for _, step := range []struct {
		slot         uint32
		txid, lo, hi Hash
	}{
		{0, Hash{128}, Hash{}, upperBound},
		{0, Hash{32}, Hash{}, Hash{128}},
		{2, Hash{32, 1}, Hash{32}, Hash{128}},
		{1, Hash{192}, Hash{128}, upperBound},
		{3, Hash{64}, Hash{32, 1}, Hash{128}},
	} {
		root, next := tree.Root(), tree.NextSlot()
		p, err := tree.Insert(step.slot, step.txid)
		if err != nil || p.Lo != step.lo || p.Hi != step.hi || p.SlotIdx != step.slot {
			t.Fatalf("slot %d wrong interval %x %x, %v", step.slot, p.Lo, p.Hi, err)
		}
		mid, updated, n, err := VerifyAndComputeMintRoots(root, next, p.SlotIdx, p.Lo, p.Hi, step.txid, p.ProofSlot, p.ProofNext)
		if err != nil || mid == root || updated == mid || updated != tree.Root() || n != next+1 || tree.NextSlot() != n {
			t.Fatalf("slot %d incorrect transition %x %x %d, %v", step.slot, mid, updated, n, err)
		}
		if _, _, _, err := VerifyAndComputeMintRoots(updated, n, p.SlotIdx, p.Lo, p.Hi, step.txid, p.ProofSlot, p.ProofNext); err == nil {
			t.Fatal("accepted replay")
		}
		for _, idx := range []uint32{step.slot, next, n} {
			if _, err := tree.Insert(idx, step.txid); err == nil || tree.Root() != updated || tree.NextSlot() != n {
				t.Fatalf("duplicate changed slot %d", idx)
			}
		}
	}
}

func TestMintInvalidProofs(t *testing.T) {
	tree := NewNullifierTree()
	old := tree.Root()
	id := Hash{1}
	p, err := tree.Insert(0, id)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(next, slot uint32, txid Hash, proof MintProof) {
		t.Helper()
		mid, root, n, err := VerifyAndComputeMintRoots(old, next, slot, proof.Lo, proof.Hi, txid, proof.ProofSlot, proof.ProofNext)
		if err == nil || n != 0 || mid != (Hash{}) || root != (Hash{}) {
			t.Fatal("invalid transition returned state")
		}
	}
	verify(0, 0, id, p)
	verify(TreeSize, 0, id, p)
	verify(1, 1, id, p)
	verify(1, 0, Hash{}, p)
	verify(1, 0, upperBound, p)
	for i := range p.ProofSlot {
		bad := p
		bad.ProofSlot[i][2] ^= 1
		verify(1, 0, id, bad)
		bad = p
		bad.ProofNext[i][3] ^= 1
		verify(1, 0, id, bad)
	}
	// A genuine proof for slot 1 against the old root must fail.
	p.ProofNext[0] = LeafHash(0, Hash{}, upperBound)
	verify(1, 0, id, p)
}

func TestLastSlot(t *testing.T) {
	// Synthetic sibling subtrees exercise the high slot bits and terminal state.
	const s = TreeSize - 2
	lo, hi, id := Hash{10}, Hash{20}, Hash{15}
	var first, second Proof
	first[0] = LeafHash(s+1, upperBound, upperBound)
	second[0] = LeafHash(s, lo, id)
	old := fold(s, LeafHash(s, lo, hi), first)
	_, _, n, err := VerifyAndComputeMintRoots(old, s+1, s, lo, hi, id, first, second)
	if err != nil || n != TreeSize {
		t.Fatalf("last slot got %d, %v", n, err)
	}
}

func TestSubtreeBoundary(t *testing.T) {
	tree := NewNullifierTree()
	for slot := uint32(0); slot < 2050; slot++ {
		var id Hash
		binary.BigEndian.PutUint32(id[28:], slot+1)
		old := tree.Root()
		p, err := tree.Insert(slot, id)
		if err != nil {
			t.Fatal(err)
		}
		if slot%128 == 0 || slot%128 == 127 {
			_, root, _, err := VerifyAndComputeMintRoots(old, slot+1, slot, p.Lo, p.Hi, id, p.ProofSlot, p.ProofNext)
			if err != nil || root != tree.Root() {
				t.Fatalf("subtree at slot %d failed %v", slot, err)
			}
		}
	}
}

func TestMintDigest(t *testing.T) {
	digest := func() Hash {
		return MintDigest(sequence(0), 0xdeadbeef, sequence(32), 0x778899, 0x102030405, 254, sequence(64))
	}
	got := digest()
	checkHash(t, got, "36e7b1ecaf466d3941f4e1b4ee38975e4394314fa1afc762e7790a3c15e3e3a8")
	if got != digest() || got == MintDigest(sequence(0), 0xdeadbeee, sequence(32), 0x778899, 0x102030405, 254, sequence(64)) {
		t.Fatal("incorrect digest domain")
	}
}

func TestRotateThreshold(t *testing.T) {
	const start = TreeSize - 2_097_152
	for _, tc := range []struct {
		next, backlog, seen, min uint32
		want                     bool
	}{
		{start - 1, 0, 1, 2, false}, {start - 1, 1, 1, 2, true}, {start, 0, 1, 2, true},
		{TreeSize, 0, 0, 0x7fff_ffff - 5, true}, {TreeSize, 1, 0, 0x7fff_ffff - 4, false},
		{1, ^uint32(0), 5, 6, true}, {0, ^uint32(0), 5, 6, false}, {TreeSize + 1, 0, 5, 6, false},
		{TreeSize, 0, 9, 9, false}, {TreeSize, 0, 9, 8, false},
	} {
		if got := RotateThreshold(tc.next, tc.backlog, tc.seen, tc.min); got != tc.want {
			t.Fatalf("rotation %+v got %v", tc, got)
		}
	}
}

func TestNoFloatingPoint(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("package files %v, %v", files, err)
	}
	fs := token.NewFileSet()
	for _, name := range files {
		f, err := parser.ParseFile(fs, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.BasicLit:
				if n.Kind == token.FLOAT || n.Kind == token.IMAG {
					t.Errorf("%v invalid literal %s", fs.Position(n.Pos()), n.Value)
				}
			case *ast.Ident:
				switch n.Name {
				case "float32", "float64", "complex64", "complex128", "complex", "real", "imag", "Float", "NewFloat", "Float32", "Float64", "SetFloat64":
					t.Errorf("%v invalid identifier %s", fs.Position(n.Pos()), n.Name)
				}
			}
			return true
		})
	}
}

func BenchmarkTreeInitAndInsert(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		tree := NewNullifierTree()
		if _, err := tree.Insert(0, Hash{1}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyMint(b *testing.B) {
	tree := NewNullifierTree()
	old := tree.Root()
	p, err := tree.Insert(0, Hash{1})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, _, err := VerifyAndComputeMintRoots(old, 1, 0, p.Lo, p.Hi, Hash{1}, p.ProofSlot, p.ProofNext); err != nil {
			b.Fatal(err)
		}
	}
}
