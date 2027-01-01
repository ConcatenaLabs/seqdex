package btcfee

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
	"math/rand"
	"reflect"
	"testing"
)

func script(id int) Script22 {
	s := Script22{0, 0x14}
	binary.BigEndian.PutUint32(s[18:], uint32(id))
	return s
}

func stake(keys ...Script22) map[Script22]uint64 {
	w := make(map[Script22]uint64)
	for _, k := range keys {
		w[k] = MinStakeWeightBTC
	}
	return w
}

func TestEligibleSet(t *testing.T) {
	a, b, low, invalid := script(1), script(2), script(3), script(4)
	invalid[0] = 1
	for _, spk := range [][]byte{nil, a[:21], append(a[:], 0), invalid[:], make([]byte, 22)} {
		if IsValidP2WPKH(spk) {
			t.Fatalf("accepted %x", spk)
		}
	}
	weights := stake(a, low, invalid)
	weights[b] = ^uint64(0)
	weights[low]--
	got, total := EligibleSet(weights)
	want := new(big.Int).Add(integer(MinStakeWeightBTC), integer(^uint64(0)))
	if len(got) != 2 || got[a] != MinStakeWeightBTC || got[b] != weights[b] || total.Cmp(want) != 0 {
		t.Fatalf("eligible %v, total %v", got, total)
	}
	delete(got, a)
	if weights[a] == 0 {
		t.Fatal("filter modified input")
	}
	if _, err := Waterfall(Snapshot{Weights: stake(invalid)}, TauBTC); err == nil {
		t.Fatal("accepted empty eligibility")
	}
	if _, err := Waterfall(Snapshot{Weights: weights}, TauBTC-1); err == nil {
		t.Fatal("accepted undersized budget")
	}
}

func TestMoneyBounds(t *testing.T) {
	for _, b := range []uint16{0, 10_000, 65_535} {
		if _, err := MaxBatchPaid(b); err == nil {
			t.Fatalf("accepted b_min %d", b)
		}
		if _, err := AllowanceSat(1, b); err == nil {
			t.Fatalf("allowed b_min %d", b)
		}
	}
	for _, b := range []uint16{1, 3, 5_000, 9_999} {
		max, err := MaxBatchPaid(b)
		if err != nil || max != MaxBatchCapSats {
			t.Fatalf("limit %d, %v", max, err)
		}
		got, err := AllowanceSat(max, b)
		if err != nil || got != 1_000_000_000_000_000/uint64(b) || got > MaxMoneySeq-MaxMoneySeqReserve {
			t.Fatalf("allowance %d, %v", got, err)
		}
		if _, err := AllowanceSat(max+1, b); err == nil {
			t.Fatal("accepted excessive batch")
		}
	}
	if got, err := AllowanceSat(1, 3); err != nil || got != 3333 {
		t.Fatalf("allowance floor %d, %v", got, err)
	}
}

func TestWaterfall(t *testing.T) {
	a, b, c := script(1), script(2), script(3)
	equal := stake(c, b, a)
	weighted := stake(a, b, c)
	weighted[b] *= 3
	weighted[c] *= 2
	negative := new(big.Int).Neg(sats(20_000))
	huge := new(big.Int).Lsh(big.NewInt(1), 150)
	for _, tc := range []struct {
		name string
		ref  Snapshot
		paid uint64
		want []Output
	}{
		{"weighted", Snapshot{Weights: weighted}, 36_000, []Output{{b, 18_000}, {c, 12_000}, {a, 6_000}}},
		{"tie", Snapshot{Weights: equal}, 15_000, []Output{{a, 5_000}, {b, 5_000}, {c, 5_000}}},
		{"minimum", Snapshot{Weights: equal}, TauBTC, []Output{{a, 5_000}}},
		{"fractional rank", Snapshot{Weights: equal, Balances: Balances{c: big.NewInt(1)}}, 9_999, []Output{{c, 9_999}}},
		{"floor", Snapshot{Weights: stake(a, b), Balances: Balances{b: big.NewInt(-1)}}, 16_000, []Output{{a, 8_000}, {b, 8_000}}},
		{"dust", Snapshot{Weights: stake(a, b), Balances: Balances{b: sats(2501)}}, 15_000, []Output{{b, 15_000}}},
		{"exact remainder", Snapshot{Weights: stake(a, b), Balances: Balances{b: sats(2500)}}, 15_000, []Output{{b, 10_000}, {a, 5_000}}},
		{"residual", Snapshot{Weights: equal, Balances: Balances{a: negative, b: negative, c: negative}}, 30_002, []Output{{a, 10_001}, {b, 10_001}, {c, 10_000}}},
		{"huge target", Snapshot{Weights: equal, Balances: Balances{b: huge}}, 20_000, []Output{{b, 20_000}}},
		{"maximum", Snapshot{Weights: stake(a, b)}, MaxBatchCapSats, []Output{{a, 50_000_000_000}, {b, 50_000_000_000}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := tc.ref.Balances.clone()
			got, err := Waterfall(tc.ref, tc.paid)
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, %v, want %v", got, err, tc.want)
			}
			if tc.ref.Balances != nil && !reflect.DeepEqual(before, tc.ref.Balances) {
				t.Fatal("input balances changed")
			}
		})
	}
}

func TestWaterfallOutputCap(t *testing.T) {
	weights := stake()
	for i := 0; i < 512; i++ {
		weights[script(i)] = MinStakeWeightBTC
	}
	outs, err := Waterfall(Snapshot{Weights: weights}, 512*10_000+3)
	if err != nil || len(outs) != 256 {
		t.Fatalf("output count %d, %v", len(outs), err)
	}
	for i, out := range outs {
		want := uint64(20_000)
		if i < 3 {
			want++
		}
		if out != (Output{script(i), want}) {
			t.Fatalf("slot %d: %v", i, out)
		}
	}
}

func TestBuildBatch(t *testing.T) {
	maker, a := script(123), script(1)
	ref := Snapshot{Weights: stake(a)}
	tx, err := BuildBatch(ref, TauBTC, 1, maker[:])
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(maker[:])
	if !bytes.Equal(tx.OpReturn, append([]byte{0x6a, 0x20}, hash[:]...)) ||
		!reflect.DeepEqual(tx.Outputs, []Output{{a, TauBTC}}) {
		t.Fatalf("unexpected batch %+v", tx)
	}
	maker[0]++
	if tx.PrevoutSPK[0] != 0 {
		t.Fatal("aliased maker script")
	}
	if _, err := BuildBatch(ref, TauBTC, 1, maker[:]); err == nil {
		t.Fatal("bad prevout")
	}
	if _, err := BuildBatch(ref, MaxBatchCapSats+1, 1, tx.PrevoutSPK); err == nil {
		t.Fatal("overpaid")
	}
	if _, err := BuildBatch(ref, TauBTC-1, 1, tx.PrevoutSPK); err == nil {
		t.Fatal("underpaid")
	}
	ref.Balances = Balances{a: new(big.Int).Neg(sats(GammaOver + 1))}
	if _, err := BuildBatch(ref, TauBTC, 1, tx.PrevoutSPK); err != errReferenceCarry {
		t.Fatalf("carry: %v", err)
	}
}

func ledger(t *testing.T, genesis uint32, weights func(uint32) map[Script22]uint64) *Ledger {
	t.Helper()
	l, err := NewLedger(genesis, 1, func(h uint32) (map[Script22]uint64, error) { return weights(h), nil })
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func batch(h, index uint32, maker int, outs ...Output) BatchTx {
	spk := script(maker)
	return BatchTx{
		PrevoutSPK: spk[:], OpReturn: OpReturnPayload(sha256.Sum256(spk[:])),
		Outputs: outs, Height: h, TxIndex: index, MerkleDepth: 24, StrippedBytes: 200,
	}
}

func confirm(t *testing.T, l *Ledger, tx BatchTx, branch Branch, ref uint32) {
	t.Helper()
	d, err := l.ApplyAdmissible(tx)
	if err != nil || d.Branch != branch || d.ReferenceHeight != ref || d.RecipientHash != sha256.Sum256(tx.PrevoutSPK) {
		t.Fatalf("confirmation at (%d,%d) got %+v, %v, want %c at %d", tx.Height, tx.TxIndex, d, err, branch, ref)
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

func TestAdmissibilityBounds(t *testing.T) {
	a, b := script(1), script(2)
	l := ledger(t, 10, func(uint32) map[Script22]uint64 { return stake(a, b) })
	valid := func() BatchTx { return batch(10, 1, 20, Output{a, TauBTC}, Output{b, TauBTC}) }
	for _, tc := range []struct {
		name   string
		change func(*BatchTx)
	}{
		{"pre genesis", func(tx *BatchTx) { tx.Height-- }},
		{"zero index", func(tx *BatchTx) { tx.TxIndex = 0 }},
		{"index overflow", func(tx *BatchTx) { tx.TxIndex = 1 << 24 }},
		{"zero depth", func(tx *BatchTx) { tx.MerkleDepth = 0 }},
		{"depth overflow", func(tx *BatchTx) { tx.MerkleDepth = 25 }},
		{"index exceeds depth", func(tx *BatchTx) { tx.MerkleDepth = 1; tx.TxIndex = 2 }},
		{"coinbase", func(tx *BatchTx) { tx.IsCoinbase = true }},
		{"zero bytes", func(tx *BatchTx) { tx.StrippedBytes = 0 }},
		{"forbidden bytes", func(tx *BatchTx) { tx.StrippedBytes = 64 }},
		{"oversize", func(tx *BatchTx) { tx.StrippedBytes = 100_001 }},
		{"invalid prevout", func(tx *BatchTx) { tx.PrevoutSPK[1] = 0x20 }},
		{"spoofed hash", func(tx *BatchTx) { tx.OpReturn[33] ^= 1 }},
		{"wrong push", func(tx *BatchTx) { tx.OpReturn[1]++ }},
		{"extra byte", func(tx *BatchTx) { tx.OpReturn = append(tx.OpReturn, 0) }},
		{"no outputs", func(tx *BatchTx) { tx.Outputs = nil }},
		{"too many", func(tx *BatchTx) { tx.Outputs = make([]Output, 257) }},
		{"bad script", func(tx *BatchTx) { tx.Outputs[0].SPK[0] = 1 }},
		{"duplicate", func(tx *BatchTx) { tx.Outputs[1].SPK = a }},
		{"zero payout", func(tx *BatchTx) { tx.Outputs[1].Amount = 0 }},
		{"dust", func(tx *BatchTx) { tx.Outputs[1].Amount = TauBTC - 1 }},
		{"over ceiling", func(tx *BatchTx) { tx.Outputs[0].Amount = MaxBatchCapSats - TauBTC + 1 }},
		{"overflow", func(tx *BatchTx) { tx.Outputs[1].Amount = ^uint64(0) }},
		{"wrong order", func(tx *BatchTx) { tx.Outputs[0], tx.Outputs[1] = tx.Outputs[1], tx.Outputs[0] }},
		{"wrong split", func(tx *BatchTx) { tx.Outputs[0].Amount += 2 }},
		{"wrong count", func(tx *BatchTx) { tx.Outputs = []Output{{a, 2 * TauBTC}} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := valid()
			tc.change(&tx)
			if _, err := l.ApplyAdmissible(tx); err == nil {
				t.Fatal("accepted invalid transaction")
			}
		})
	}
	tx := valid()
	tx.MerkleDepth = 1
	confirm(t, l, tx, BranchA, 10)
	tx.TxIndex, tx.MerkleDepth, tx.StrippedBytes = MaxSPVTxIndex, 24, 100_000
	tx.Outputs[0].Amount, tx.Outputs[1].Amount = MaxBatchCapSats/2, MaxBatchCapSats/2
	confirm(t, l, tx, BranchA, 10)
}

func TestPrecedenceAndQuota(t *testing.T) {
	a, b, c := script(1), script(2), script(3)
	l := ledger(t, 10, func(h uint32) map[Script22]uint64 {
		switch h {
		case 10:
			return stake(b)
		case 16:
			return stake(c)
		default:
			return stake(a)
		}
	})
	// Height 11 and the current state both select a.
	confirm(t, l, batch(12, 1, 20, Output{a, TauBTC}), BranchA, 12)
	stale := batch(12, 2, 20, Output{b, TauBTC})
	if d, err := l.Verify(stale); err != nil || d.Branch != BranchB || d.PaidSat != TauBTC {
		t.Fatalf("preview %+v, %v", d, err)
	}
	confirm(t, l, stale, BranchB, 10)
	// A sequential match still wins with the stale quota exhausted.
	confirm(t, l, batch(12, 3, 20, Output{a, TauBTC}), BranchA, 12)
	if _, err := l.ApplyAdmissible(batch(12, 4, 20, Output{b, TauBTC})); err != errQuota {
		t.Fatalf("same block quota: %v", err)
	}
	confirm(t, l, batch(12, 4, 21, Output{b, TauBTC}), BranchB, 10)
	if _, err := l.ApplyAdmissible(batch(17, 1, 20, Output{c, TauBTC})); err != errQuota {
		t.Fatalf("fifth block quota: %v", err)
	}
	confirm(t, l, batch(18, 1, 20, Output{c, TauBTC}), BranchB, 16)
}

func TestSnapshotWindow(t *testing.T) {
	a, b := script(1), script(2)
	l := ledger(t, 0, func(h uint32) map[Script22]uint64 {
		if h == 0 {
			return stake(a)
		}
		return stake(b)
	})
	if _, err := l.Verify(batch(7, 1, 20, Output{a, TauBTC})); err != errMismatch {
		t.Fatalf("height h-7: %v", err)
	}
	confirm(t, l, batch(6, 1, 20, Output{a, TauBTC}), BranchB, 0)
	confirm(t, l, batch(9, 1, 20, Output{b, TauBTC}), BranchA, 9)
	confirm(t, l, batch(22, 1, 20, Output{b, TauBTC}), BranchA, 22)
	if _, err := l.Snapshot(15); err == nil {
		t.Fatal("expired snapshot returned")
	}
	if snapshot(t, l, 16).Balances[a].Cmp(new(big.Int).Neg(sats(TauBTC))) != 0 {
		t.Fatal("balance lost across empty blocks")
	}
}

func TestSameHeightIsNotFrozen(t *testing.T) {
	a, b := script(1), script(2)
	l := ledger(t, 100, func(uint32) map[Script22]uint64 { return stake(a, b) })
	confirm(t, l, batch(100, 1, 20, Output{a, TauBTC}), BranchA, 100)
	// This matches only the pre-transaction state at h, and h is genesis.
	if _, err := l.ApplyAdmissible(batch(100, 2, 20, Output{a, TauBTC})); err != errMismatch {
		t.Fatalf("used a same-height snapshot: %v", err)
	}
	confirm(t, l, batch(100, 2, 20, Output{b, TauBTC}), BranchA, 100)
}

func TestFrozenSnapshotAndOrder(t *testing.T) {
	a, b, c, d := script(1), script(2), script(3), script(4)
	start := stake(a, b, c)
	l := ledger(t, 90, func(h uint32) map[Script22]uint64 {
		if h == 100 {
			return start
		}
		return stake(d)
	})
	confirm(t, l, batch(100, 2, 20, Output{a, TauBTC}), BranchA, 100)
	for _, tx := range []BatchTx{
		batch(100, 2, 20, Output{b, TauBTC}),
		batch(100, 1, 20, Output{b, TauBTC}),
		batch(99, 10, 20, Output{d, TauBTC}),
	} {
		if _, err := l.ApplyAdmissible(tx); err == nil {
			t.Fatal("accepted out of order batch")
		}
	}
	confirm(t, l, batch(100, 3, 20, Output{b, TauBTC}), BranchA, 100)
	frozen := snapshot(t, l, 100)
	delete(start, c)
	frozen.Balances[c].SetInt64(0)
	delete(frozen.Weights, c)
	// The initial and intermediate waterfalls paid a and b. Only the
	// state after both transactions at height 100 now selects c.
	for _, key := range []Script22{a, b} {
		if _, err := l.Verify(batch(101, 1, 20, Output{key, TauBTC})); err != errMismatch {
			t.Fatalf("matched intermediate state: %v", err)
		}
	}
	confirm(t, l, batch(101, 1, 20, Output{c, TauBTC}), BranchB, 100)
	got := snapshot(t, l, 100)
	share := new(big.Int).Quo(sats(TauBTC), big.NewInt(3))
	want := new(big.Int).Add(share, share)
	if got.Balances[c].Cmp(want) != 0 || got.Weights[c] != MinStakeWeightBTC {
		t.Fatalf("frozen snapshot changed: %v", got)
	}
	if snapshot(t, l, 101).Balances[c].Cmp(new(big.Int).Sub(want, sats(TauBTC))) != 0 {
		t.Fatal("stale payout did not debit the current ledger")
	}
}

func TestCarryCapExact(t *testing.T) {
	if Q64.String() != "18446744073709551616" {
		t.Fatal("incorrect scale")
	}
	zero, one := big.NewInt(0), big.NewInt(1)
	floor := sats(2 * TauBTC)
	over := new(big.Int).Add(floor, one)
	if !carryCapOK(floor, zero, zero) || carryCapOK(over, zero, zero) ||
		carryCapOK(over, one, zero) || carryCapOK(over, zero, one) {
		t.Fatal("zero stake cap")
	}
	third := new(big.Int).Quo(sats(GammaOver), big.NewInt(3))
	if !carryCapOK(third, one, big.NewInt(3)) || carryCapOK(new(big.Int).Add(third, one), one, big.NewInt(3)) {
		t.Fatal("fractional proportional cap")
	}
}

func TestReferenceCarry(t *testing.T) {
	// With 512 equal scripts, redistributing the remainder gives the top
	// 256 scripts twice their share, an excess of 12,000 sats each.
	full, half := stake(), stake()
	for i := 0; i < 512; i++ {
		full[script(i)] = MinStakeWeightBTC
		if i < 256 {
			half[script(i)] = MinStakeWeightBTC
		}
	}
	outs, err := Waterfall(Snapshot{Weights: full}, 512*12_000)
	if err != nil {
		t.Fatal(err)
	}
	l := ledger(t, 1, func(h uint32) map[Script22]uint64 {
		switch h {
		case 1:
			return half
		case 2:
			return full
		case 3:
			w, _ := EligibleSet(half)
			w[script(0)] *= 2
			return w
		default:
			return stake(script(800))
		}
	})
	// A valid older match cannot override branch (a).
	if _, err := l.Verify(batch(2, 1, 900, outs...)); err != errReferenceCarry {
		t.Fatalf("sequential reference: %v", err)
	}
	if _, err := l.Verify(batch(8, 1, 900, outs...)); err != errReferenceCarry {
		t.Fatalf("stale reference: %v", err)
	}
	// Both frozen allocations match, but only height 1 meets the cap.
	confirm(t, l, batch(3, 1, 900, outs...), BranchB, 1)
}

func TestSequentialCarry(t *testing.T) {
	a, b := script(1), script(2)
	for _, current := range []map[Script22]uint64{nil, stake(b)} {
		l := ledger(t, 1, func(h uint32) map[Script22]uint64 {
			if h == 1 {
				return stake(a)
			}
			return current
		})
		if _, err := l.ApplyAdmissible(batch(2, 1, 20, Output{a, 10_001})); err != errSequentialCarry {
			t.Fatalf("unbonded excess: %v", err)
		}
		confirm(t, l, batch(2, 1, 20, Output{a, 10_000}), BranchB, 1)
		if _, err := l.ApplyAdmissible(batch(2, 2, 21, Output{a, TauBTC})); err != errSequentialCarry {
			t.Fatalf("stacked negative carry: %v", err)
		}
		state := snapshot(t, l, 2)
		if state.Balances[a].Cmp(new(big.Int).Neg(sats(10_000))) != 0 {
			t.Fatal("wrong unbonded debit")
		}
		if current != nil && state.Balances[b].Cmp(sats(10_000)) != 0 {
			t.Fatal("missing current accrual")
		}
	}
}

func TestCarryOnlyOnPaidScripts(t *testing.T) {
	a, b := script(1), script(2)
	l := ledger(t, 0, func(h uint32) map[Script22]uint64 {
		switch h {
		case 0:
			return stake(a)
		case 1:
			return stake(a, b)
		default:
			return stake(b)
		}
	})
	// Half the payout is accrued to a, so the exact cap is 250,000 sats.
	if _, err := l.Verify(batch(1, 1, 20, Output{a, 500_001})); err != errSequentialCarry {
		t.Fatalf("half-satoshi excess: %v", err)
	}
	confirm(t, l, batch(1, 1, 20, Output{a, 500_000}), BranchB, 0)
	// Unbonding reduces a's cap to 10,000 but a receives no new payout.
	confirm(t, l, batch(2, 1, 20, Output{b, TauBTC}), BranchA, 2)
	if snapshot(t, l, 2).Balances[a].Cmp(new(big.Int).Neg(sats(250_000))) != 0 {
		t.Fatal("unpaid script lost its negative balance")
	}
}

func TestUnbondAndRestake(t *testing.T) {
	a, b := script(1), script(2)
	l := ledger(t, 0, func(h uint32) map[Script22]uint64 {
		w := stake(a, b)
		if h == 1 {
			w[a]--
		}
		return w
	})
	confirm(t, l, batch(0, 1, 20, Output{a, TauBTC}), BranchA, 0)
	confirm(t, l, batch(1, 1, 20, Output{b, 50_000}), BranchA, 1)
	for h := uint32(0); h <= 2; h++ {
		if snapshot(t, l, h).Balances[a].Cmp(new(big.Int).Neg(sats(2500))) != 0 {
			t.Fatalf("lost carry at %d", h)
		}
	}
	confirm(t, l, batch(2, 1, 20, Output{b, TauBTC}), BranchA, 2)
	if snapshot(t, l, 2).Balances[a].Sign() != 0 {
		t.Fatal("incorrect restake accrual")
	}
}

func TestMissingStakeData(t *testing.T) {
	missing := errors.New("missing height")
	lookup := func(h uint32) (map[Script22]uint64, error) {
		if h == 3 {
			return nil, missing
		}
		return nil, nil
	}
	if _, err := NewLedger(1, 0, lookup); err == nil {
		t.Fatal("accepted zero b_min")
	}
	if _, err := NewLedger(1, 1, nil); err == nil {
		t.Fatal("accepted nil lookup")
	}
	l, err := NewLedger(1, 1, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Snapshot(0); err == nil {
		t.Fatal("pre-genesis snapshot")
	}
	if _, err := l.Snapshot(3); err != missing {
		t.Fatalf("snapshot: %v", err)
	}
	for _, h := range []uint32{3, 4} {
		if _, err := l.Verify(batch(h, 1, 20, Output{script(1), TauBTC})); err != missing {
			t.Fatalf("lookup at %d: %v", h, err)
		}
	}
	if _, err := l.Verify(batch(2, 1, 20, Output{script(1), TauBTC})); err != errMismatch {
		t.Fatalf("empty references: %v", err)
	}
	if _, err := ApplyBatch(Snapshot{}, nil); err == nil {
		t.Fatal("empty batch")
	}
}

func TestConservation(t *testing.T) {
	rng := rand.New(rand.NewSource(71))
	const n = 37
	ref := Snapshot{Weights: stake()}
	for i := 0; i < n; i++ {
		ref.Weights[script(i)] = MinStakeWeightBTC + uint64(rng.Int63n(100*MinStakeWeightBTC))
	}
	for round := 1; round <= 250; round++ {
		paid := uint64(TauBTC + rng.Int63n(1_000_000))
		outs, err := Waterfall(ref, paid)
		if err != nil {
			t.Fatal(err)
		}
		again, err := Waterfall(ref, paid)
		if err != nil || !reflect.DeepEqual(outs, again) {
			t.Fatalf("nondeterministic round %d", round)
		}
		if len(outs) == 0 || len(outs) > n || uint64(len(outs)) > paid/TauBTC {
			t.Fatalf("invalid count %d", len(outs))
		}
		var sum uint64
		seen := make(map[Script22]bool)
		for _, out := range outs {
			if out.Amount < TauBTC || seen[out.SPK] || ref.Weights[out.SPK] == 0 {
				t.Fatalf("invalid payout %+v", out)
			}
			seen[out.SPK] = true
			sum += out.Amount
		}
		if sum != paid {
			t.Fatalf("round %d paid %d, want %d", round, sum, paid)
		}
		before := ref.Balances.clone()
		next, err := ApplyBatch(ref, outs)
		if err != nil {
			t.Fatal(err)
		}
		drift := new(big.Int)
		for spk, d := range next {
			if d == ref.Balances[spk] || (before[spk] != nil && before[spk].Cmp(ref.Balances[spk]) != 0) {
				t.Fatal("balance alias or mutation")
			}
			drift.Add(drift, d)
		}
		if drift.Sign() > 0 || drift.Cmp(big.NewInt(-int64(n*round))) <= 0 {
			t.Fatalf("round %d drift %v", round, drift)
		}
		ref.Balances = next
	}
}
