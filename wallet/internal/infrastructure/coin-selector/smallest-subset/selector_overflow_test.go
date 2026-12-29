package smallestsubset_selector

import (
	"math"
	"math/big"
	"math/rand"
	"sort"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/stretchr/testify/require"
)

// exactSelect is the strategy carried out as it reads, on totals that have no limit (math/big):
// all the asset's coins when they total the target exactly; else the first combination, by size
// and then by position, whose total fits in a uint64 and is from the target to ten times it;
// else the first whose total fits in a uint64 and reaches the target. Candidate combinations
// whose total exceeds uint64 are skipped; ErrAmountOverflow is returned only when no fitting
// combination covers the target while an overflowing one did.
func exactSelect(utxos []*domain.Utxo, target uint64, asset string) ([]*domain.Utxo, uint64, error) {
	sort.Slice(utxos, func(i, j int) bool { return utxos[i].Value < utxos[j].Value })
	var coins []*domain.Utxo
	for _, u := range utxos {
		if u.IsConfidential() && !u.IsRevealed() {
			return nil, 0, ErrBlindedUtxos
		}
		if u.Asset == asset {
			coins = append(coins, u)
		}
	}
	big64 := func(v uint64) *big.Int { return new(big.Int).SetUint64(v) }
	totalOf := func(positions []int) *big.Int {
		t := new(big.Int)
		for _, p := range positions {
			t.Add(t, big64(coins[p].Value))
		}
		return t
	}
	all := make([]int, len(coins))
	for i := range all {
		all[i] = i
	}
	tgt := big64(target)
	if totalOf(all).Cmp(tgt) == 0 {
		return coins, 0, nil
	}

	var combos [][]int // every combination of positions: by size, then lexicographic
	var walk func(size, from int, cur []int)
	walk = func(size, from int, cur []int) {
		if size == 0 {
			combos = append(combos, append([]int(nil), cur...))
			return
		}
		for i := from; i <= len(coins)-size; i++ {
			walk(size-1, i+1, append(cur, i))
		}
	}
	for size := 1; size <= len(coins); size++ {
		walk(size, 0, nil)
	}
	ten := new(big.Int).Mul(tgt, big.NewInt(10))
	var chosen []int
	var chosenTotal uint64
	overflowed := false
	for _, c := range combos {
		if t := totalOf(c); t.Cmp(tgt) >= 0 && t.Cmp(ten) <= 0 {
			if !t.IsUint64() {
				overflowed = true
				continue
			}
			chosen = c
			chosenTotal = t.Uint64()
			break
		}
	}
	if chosen == nil {
		for _, c := range combos {
			if t := totalOf(c); t.Cmp(tgt) >= 0 {
				if !t.IsUint64() {
					overflowed = true
					continue
				}
				chosen = c
				chosenTotal = t.Uint64()
				break
			}
		}
	}
	if chosen == nil {
		if overflowed {
			return nil, 0, ErrAmountOverflow
		}
		return nil, 0, ErrTargetAmountNotReached
	}
	selected := make([]*domain.Utxo, 0, len(chosen))
	for _, p := range chosen {
		selected = append(selected, coins[p])
	}
	return selected, chosenTotal - target, nil
}

// fastExactSelect carries out the same exhaustive combination enumeration as exactSelect using
// 128-bit sums so high-volume randomized tests avoid per-combination big.Int allocations.
func fastExactSelect(utxos []*domain.Utxo, target uint64, asset string) ([]*domain.Utxo, uint64, error) {
	sort.Slice(utxos, func(i, j int) bool { return utxos[i].Value < utxos[j].Value })
	coins := make([]*domain.Utxo, 0, len(utxos))
	var allTotal u128
	for _, u := range utxos {
		if u.IsConfidential() && !u.IsRevealed() {
			return nil, 0, ErrBlindedUtxos
		}
		if u.Asset == asset {
			coins = append(coins, u)
			allTotal = allTotal.add64(u.Value)
		}
	}
	if allTotal.hi == 0 && allTotal.lo == target {
		return coins, 0, nil
	}
	if allTotal.cmp64(target) < 0 {
		return nil, 0, ErrTargetAmountNotReached
	}

	tenTimes := uint64(math.MaxUint64)
	if target <= math.MaxUint64/10 {
		tenTimes = target * 10
	}

	n := len(coins)
	cur := make([]int, 0, n)
	findInBand := func(hi uint64) ([]int, uint64, bool) {
		var found []int
		var foundTotal uint64
		var walk func(rem, from int, sum u128) bool
		walk = func(rem, from int, sum u128) bool {
			if rem == 0 {
				if sum.hi == 0 && sum.lo >= target && sum.lo <= hi {
					found = append([]int(nil), cur...)
					foundTotal = sum.lo
					return true
				}
				return false
			}
			for i := from; i <= n-rem; i++ {
				cur = append(cur, i)
				ok := walk(rem-1, i+1, sum.add64(coins[i].Value))
				cur = cur[:len(cur)-1]
				if ok {
					return true
				}
			}
			return false
		}
		for size := 1; size <= n; size++ {
			if walk(size, 0, u128{}) {
				return found, foundTotal, true
			}
		}
		return nil, 0, false
	}

	chosen, chosenTotal, ok := findInBand(tenTimes)
	if !ok && tenTimes < math.MaxUint64 {
		chosen, chosenTotal, ok = findInBand(math.MaxUint64)
	}
	if !ok {
		return nil, 0, ErrAmountOverflow
	}
	selected := make([]*domain.Utxo, 0, len(chosen))
	for _, p := range chosen {
		selected = append(selected, coins[p])
	}
	return selected, chosenTotal - target, nil
}

// sameAsExact runs the selector and the unlimited enumeration on the same coins, and requires
// the same coins, change and error. A selection never falls short of its target.
func sameAsExact(t *testing.T, utxos []*domain.Utxo, target uint64, asset string) ([]*domain.Utxo, uint64, error) {
	t.Helper()
	a := append([]*domain.Utxo(nil), utxos...)
	b := append([]*domain.Utxo(nil), utxos...)
	c := append([]*domain.Utxo(nil), utxos...)
	wantUs, wantChange, wantErr := exactSelect(a, target, asset)
	fastUs, fastChange, fastErr := fastExactSelect(c, target, asset)
	require.Equal(t, wantErr, fastErr, "fast oracle err mismatch for target %d", target)
	require.Equal(t, keysOf(wantUs), keysOf(fastUs), "fast oracle keys mismatch for target %d", target)
	require.Equal(t, wantChange, fastChange, "fast oracle change mismatch for target %d", target)

	gotUs, gotChange, gotErr := NewSmallestSubsetCoinSelector().SelectUtxos(b, target, asset)
	require.Equal(t, wantErr, gotErr, "target %d", target)
	require.Equal(t, keysOf(wantUs), keysOf(gotUs), "target %d", target)
	require.Equal(t, wantChange, gotChange, "target %d", target)
	if gotErr == nil {
		total := new(big.Int)
		for _, u := range gotUs {
			total.Add(total, new(big.Int).SetUint64(u.Value))
		}
		require.True(t, total.IsUint64(), "selected total must fit in uint64")
		want := new(big.Int).Add(new(big.Int).SetUint64(target), new(big.Int).SetUint64(gotChange))
		require.Zero(t, total.Cmp(want), "the coins total the target plus the change, counted without a limit")
	}
	return gotUs, gotChange, gotErr
}

const (
	two60 = uint64(1) << 60
	two61 = uint64(1) << 61
	two62 = uint64(1) << 62
	two63 = uint64(1) << 63
	max64 = uint64(math.MaxUint64)
)

// Amounts near the largest uint64: no total wraps around, in the selection or in what it returns.
func TestSelectNearTheLargestAmount(t *testing.T) {
	t.Run("a target above a tenth of the largest amount: ten times it is more than any coin", func(t *testing.T) {
		// 10 x 2^61 wraps to 2^62: the coin of 2^63 then looked too large, and two small ones were taken
		us, change, err := sameAsExact(t, coins(assetA, two60, two60+1, two60+2, two63), two61, assetA)
		require.NoError(t, err)
		require.Len(t, us, 1)
		require.Equal(t, two63, us[0].Value)
		require.Equal(t, two63-two61, change)
	})
	t.Run("small coins that total more than the largest amount: the fewest are still found", func(t *testing.T) {
		// 2^63 + 2^63 wraps to 0: the coins then looked short of the target
		us, change, err := sameAsExact(t, coins(assetA, two62, two62, two63, two63), two63+10, assetA)
		require.NoError(t, err)
		require.Len(t, us, 2)
		require.Equal(t, two62-10, change)
	})
	t.Run("a balance that wraps onto the target is not the target", func(t *testing.T) {
		// 2^63 + 2^63 + 100 wraps to 100: all three coins were returned for 100, with no change
		us, change, err := sameAsExact(t, coins(assetA, two63, two63, 100), 100, assetA)
		require.NoError(t, err)
		require.Len(t, us, 1)
		require.Equal(t, uint64(100), us[0].Value)
		require.Zero(t, change)
	})
	t.Run("coins covering the target that total more than the largest amount: an error, no wrapped total", func(t *testing.T) {
		_, _, err := sameAsExact(t, coins(assetA, two63, two63+5), max64, assetA)
		require.ErrorIs(t, err, ErrAmountOverflow)
	})
	t.Run("the largest target and coin", func(t *testing.T) {
		us, change, err := sameAsExact(t, coins(assetA, 1, max64), max64, assetA)
		require.NoError(t, err)
		require.Len(t, us, 1)
		require.Zero(t, change)
		_, _, err = sameAsExact(t, coins(assetA, 1, max64-2), max64, assetA)
		require.ErrorIs(t, err, ErrTargetAmountNotReached)
	})
	t.Run("an account holding more of an asset than a uint64 counts still selects", func(t *testing.T) {
		// 10,000 coins of the largest amount one output carries (21e14): 2.1e19 in all
		const most = uint64(21_000_000 * 100_000_000)
		many := coins(assetA, repeat(most, 10000)...)
		us, change, err := NewSmallestSubsetCoinSelector().SelectUtxos(many, 5*most-7, assetA)
		require.NoError(t, err)
		require.Len(t, us, 5)
		require.Equal(t, uint64(7), change)

		// 8,784 coins of 21e14 fit in uint64; 8,785 exceed MaxUint64.
		us, change, err = NewSmallestSubsetCoinSelector().SelectUtxos(coins(assetA, repeat(most, 10000)...), 8784*most, assetA)
		require.NoError(t, err)
		require.Len(t, us, 8784)
		require.Zero(t, change)

		_, _, err = NewSmallestSubsetCoinSelector().SelectUtxos(coins(assetA, repeat(most, 10000)...), max64, assetA)
		require.ErrorIs(t, err, ErrAmountOverflow)
	})
	t.Run("overflowing earlier pairs are skipped when a later pair fits (#196)", func(t *testing.T) {
		vals := []uint64{
			1803,
			2792,
			4534,
			9223372036854775092,
			9223372036854775216,
			9223372036854775303,
			9223372036854775475,
			9223372036854775619,
			9223372036854775701,
			18446744073709550720,
			18446744073709550853,
		}
		const target = uint64(18446744073709550880)
		us, change, err := sameAsExact(t, coins(assetA, vals...), target, assetA)
		require.NoError(t, err)
		require.Len(t, us, 2)
		require.Equal(t, []uint64{9223372036854775216, 9223372036854775701}, []uint64{us[0].Value, us[1].Value})
		require.Equal(t, uint64(37), change)

		// Permuting the input coins yields the same pair and change.
		rng := rand.New(rand.NewSource(1960))
		for i := 0; i < 16; i++ {
			perm := append([]uint64(nil), vals...)
			rng.Shuffle(len(perm), func(a, b int) { perm[a], perm[b] = perm[b], perm[a] })
			gotUs, gotChange, gotErr := sameAsExact(t, coins(assetA, perm...), target, assetA)
			require.NoError(t, gotErr)
			require.Len(t, gotUs, 2)
			require.Equal(t, []uint64{9223372036854775216, 9223372036854775701}, []uint64{gotUs[0].Value, gotUs[1].Value})
			require.Equal(t, uint64(37), gotChange)
		}
	})
	t.Run("two MaxUint64 coins against MaxUint64 vs smaller coins that must overflow", func(t *testing.T) {
		// Total balance is 2*MaxUint64, yet one coin covers MaxUint64 exactly without overflow.
		us, change, err := sameAsExact(t, coins(assetA, max64, max64), max64, assetA)
		require.NoError(t, err)
		require.Len(t, us, 1)
		require.Equal(t, max64, us[0].Value)
		require.Zero(t, change)

		// Single exact match among overflowing balance.
		us, change, err = sameAsExact(t, coins(assetA, max64), max64, assetA)
		require.NoError(t, err)
		require.Len(t, us, 1)
		require.Equal(t, max64, us[0].Value)
		require.Zero(t, change)

		us, change, err = sameAsExact(t, coins(assetA, 500, max64, max64), 500, assetA)
		require.NoError(t, err)
		require.Len(t, us, 1)
		require.Equal(t, uint64(500), us[0].Value)
		require.Zero(t, change)

		// Every covering subset totals more than MaxUint64: truly impossible without overflow.
		_, _, err = sameAsExact(t, coins(assetA, max64-1, max64-1), max64, assetA)
		require.ErrorIs(t, err, ErrAmountOverflow)

		_, _, err = sameAsExact(t, coins(assetA, 20, max64-10, max64-10), max64, assetA)
		require.ErrorIs(t, err, ErrAmountOverflow)
	})
	t.Run("insufficient funds vs exact match vs overflow at the MaxUint64 boundary", func(t *testing.T) {
		// Total = MaxUint64 - 1 < MaxUint64: insufficient funds.
		_, _, err := sameAsExact(t, coins(assetA, two63-1, two63-1), max64, assetA)
		require.ErrorIs(t, err, ErrTargetAmountNotReached)

		// Total = MaxUint64: exact match, zero change.
		us, change, err := sameAsExact(t, coins(assetA, two63-1, two63), max64, assetA)
		require.NoError(t, err)
		require.Len(t, us, 2)
		require.Zero(t, change)

		// Total = MaxUint64 + 1 > MaxUint64 and neither coin alone reaches MaxUint64: overflow.
		_, _, err = sameAsExact(t, coins(assetA, two63, two63), max64, assetA)
		require.ErrorIs(t, err, ErrAmountOverflow)
	})
	t.Run("zero target with empty, zero, and overflowing balances", func(t *testing.T) {
		us, change, err := sameAsExact(t, nil, 0, assetA)
		require.NoError(t, err)
		require.Empty(t, us)
		require.Zero(t, change)

		us, change, err = sameAsExact(t, coins(assetA, 0, max64, max64), 0, assetA)
		require.NoError(t, err)
		require.Len(t, us, 1)
		require.Zero(t, us[0].Value)
		require.Zero(t, change)

		us, change, err = sameAsExact(t, coins(assetA, 5, max64, max64), 0, assetA)
		require.NoError(t, err)
		require.Len(t, us, 1)
		require.Equal(t, uint64(5), us[0].Value)
		require.Equal(t, uint64(5), change)
	})
	t.Run("all covering pairs overflow while a triple or quadruple fits", func(t *testing.T) {
		// Every covering pair involves max64-10 and overflows; the triple sums to max64.
		us, change, err := sameAsExact(t, coins(assetA, two62, two62, two63-1, max64-10, max64-10), max64, assetA)
		require.NoError(t, err)
		require.Len(t, us, 3)
		require.Equal(t, []uint64{two62, two62, two63 - 1}, []uint64{us[0].Value, us[1].Value, us[2].Value})
		require.Zero(t, change)

		// Leading zero-value coins are never mixed into a positive-target selection.
		us, change, err = sameAsExact(t, coins(assetA, 0, 0, two62, two62, two63-1, max64-10, max64-10), max64, assetA)
		require.NoError(t, err)
		require.Len(t, us, 3)
		require.Equal(t, []uint64{two62, two62, two63 - 1}, []uint64{us[0].Value, us[1].Value, us[2].Value})
		require.Zero(t, change)

		// Every covering pair and triple overflows; the 4-coin set sums to max64.
		us, change, err = sameAsExact(t, coins(assetA, two61, two61, two62, two63-1, max64-10, max64-10), max64, assetA)
		require.NoError(t, err)
		require.Len(t, us, 4)
		require.Equal(t, []uint64{two61, two61, two62, two63 - 1}, []uint64{us[0].Value, us[1].Value, us[2].Value, us[3].Value})
		require.Zero(t, change)
	})
}

// The selector against the unlimited enumeration on random coins and targets drawn around the
// places a uint64 total wraps: 2^61 to 2^64, a tenth of the largest amount, and small amounts.
func TestSelectIsExactAtAnyAmount(t *testing.T) {
	rng := rand.New(rand.NewSource(182))
	amount := func() uint64 {
		near := []uint64{0, 50, max64 / 10, two60, two61, two62, two63, max64 - 60}[rng.Intn(8)]
		return near + uint64(rng.Intn(60))
	}
	for round := 0; round < 30000; round++ {
		vals := make([]uint64, rng.Intn(9))
		for i := range vals {
			vals[i] = amount()
		}
		target := amount()
		switch rng.Intn(4) {
		case 0: // the total of some of the coins, when it fits, or one atom either side
			sum, fits := uint64(0), true
			for _, v := range vals {
				if rng.Intn(2) == 0 && fits {
					sum, fits = addChecked(sum, v)
				}
			}
			if fits {
				target = sum + uint64(rng.Intn(3)) - 1
			}
		case 1:
			target = max64 - uint64(rng.Intn(3))
		}
		us := coins(assetA, vals...)
		if rng.Intn(3) == 0 {
			us = append(us, coins(assetB, amount(), amount())...)
		}
		sameAsExact(t, us, target, assetA)
	}
}

// TestSelectOverflowProperty200k runs 200,000 deterministic seeded cases around uint64
// boundaries:
//   - 150,000 exhaustive-oracle cases (up to 11 coins, including values just below 2^62, 2^63,
//     MaxUint64/3, MaxUint64/10, and MaxUint64) checked for exact coin, change, and error
//     equivalence with fastExactSelect;
//   - 50,000 planted-subset cases (up to 24 coins) where a valid non-overflowing covering
//     subset is surrounded by crumbs and near-2^64 coins whose naive combinations overflow,
//     asserting the selector always succeeds and never wraps around uint64.
func TestSelectOverflowProperty200k(t *testing.T) {
	const (
		totalCases = 200_000
		exactCases = 150_000
	)
	rng := rand.New(rand.NewSource(196))
	sel := NewSmallestSubsetCoinSelector()

	anchors := []uint64{
		0,
		2500,
		max64 / 10,
		max64 / 4,
		max64 / 3,
		two61,
		two62,
		two63,
		max64 - 500,
	}
	drawAmount := func() uint64 {
		base := anchors[rng.Intn(len(anchors))]
		delta := int64(rng.Intn(2001)) - 1000
		if delta >= 0 {
			if sum, ok := addChecked(base, uint64(delta)); ok {
				return sum
			}
			return max64
		}
		sub := uint64(-delta)
		if base < sub {
			return 0
		}
		return base - sub
	}

	verifyNoWrap := func(round int, pool []*domain.Utxo, target uint64, got []*domain.Utxo, change uint64, err error) {
		var allBig big.Int
		allowed := make(map[string]uint64, len(pool))
		for _, u := range pool {
			if u.Asset == assetA {
				allBig.Add(&allBig, new(big.Int).SetUint64(u.Value))
				allowed[u.TxID] = u.Value
			}
		}
		tgtBig := new(big.Int).SetUint64(target)

		if err != nil {
			if err == ErrTargetAmountNotReached {
				if allBig.Cmp(tgtBig) >= 0 {
					t.Fatalf("round %d: ErrTargetAmountNotReached when pool total %s >= target %d", round, &allBig, target)
				}
				return
			}
			if err == ErrAmountOverflow {
				if allBig.Cmp(tgtBig) < 0 {
					t.Fatalf("round %d: ErrAmountOverflow when pool total %s < target %d", round, &allBig, target)
				}
				return
			}
			t.Fatalf("round %d: unexpected error %v", round, err)
		}

		var selBig big.Int
		seen := make(map[string]struct{}, len(got))
		for _, u := range got {
			if u.Asset != assetA {
				t.Fatalf("round %d: selected wrong asset %q", round, u.Asset)
			}
			val, ok := allowed[u.TxID]
			if !ok || val != u.Value {
				t.Fatalf("round %d: selected unknown coin %s", round, u.TxID)
			}
			if _, dup := seen[u.TxID]; dup {
				t.Fatalf("round %d: duplicate coin %s", round, u.TxID)
			}
			seen[u.TxID] = struct{}{}
			selBig.Add(&selBig, new(big.Int).SetUint64(u.Value))
		}
		if !selBig.IsUint64() {
			t.Fatalf("round %d: selected coins overflowed uint64 (%s)", round, &selBig)
		}
		if selBig.Cmp(tgtBig) < 0 {
			t.Fatalf("round %d: selected total %s < target %d", round, &selBig, target)
		}
		wantBig := new(big.Int).Add(tgtBig, new(big.Int).SetUint64(change))
		if selBig.Cmp(wantBig) != 0 {
			t.Fatalf("round %d: selected total %s != target %d + change %d", round, &selBig, target, change)
		}
	}

	for round := 0; round < exactCases; round++ {
		n := rng.Intn(12)
		vals := make([]uint64, n)
		for i := range vals {
			if i > 0 && rng.Intn(6) == 0 {
				vals[i] = vals[i-1]
			} else {
				vals[i] = drawAmount()
			}
		}

		var target uint64
		switch rng.Intn(5) {
		case 0:
			target = max64 - uint64(rng.Intn(1000))
		case 1:
			sum, fits := uint64(0), true
			for _, v := range vals {
				if rng.Intn(3) == 0 && fits {
					sum, fits = addChecked(sum, v)
				}
			}
			if fits {
				offset := int64(rng.Intn(41)) - 20
				if offset >= 0 {
					if s, ok := addChecked(sum, uint64(offset)); ok {
						target = s
					} else {
						target = max64
					}
				} else if sum >= uint64(-offset) {
					target = sum - uint64(-offset)
				}
			} else {
				target = max64 - uint64(rng.Intn(500))
			}
		case 2:
			target = 0
		default:
			target = drawAmount()
		}

		pool := coins(assetA, vals...)
		if rng.Intn(4) == 0 {
			pool = append(pool, coins(assetB, drawAmount(), max64)...)
		}

		wantUs, wantChange, wantErr := fastExactSelect(append([]*domain.Utxo(nil), pool...), target, assetA)
		gotUs, gotChange, gotErr := sel.SelectUtxos(append([]*domain.Utxo(nil), pool...), target, assetA)
		if wantErr != gotErr || wantChange != gotChange || len(wantUs) != len(gotUs) {
			t.Fatalf("round %d (vals=%v target=%d): got (%d coins, change=%d, err=%v), want (%d coins, change=%d, err=%v)",
				round, vals, target, len(gotUs), gotChange, gotErr, len(wantUs), wantChange, wantErr)
		}
		for i := range wantUs {
			if wantUs[i].Value != gotUs[i].Value {
				t.Fatalf("round %d (vals=%v target=%d): value mismatch at %d: got %d, want %d",
					round, vals, target, i, gotUs[i].Value, wantUs[i].Value)
			}
		}
		if !equalKeys(wantUs, gotUs) {
			t.Fatalf("round %d (vals=%v target=%d): key mismatch: got %v, want %v",
				round, vals, target, keysOf(gotUs), keysOf(wantUs))
		}
		verifyNoWrap(round, pool, target, gotUs, gotChange, gotErr)
	}

	for round := exactCases; round < totalCases; round++ {
		// Build a guaranteed non-overflowing subset of kPlanted coins (1..5) totaling plantedSum,
		// choose target <= plantedSum, then surround it with crumbs and near-MaxUint64 coins.
		kPlanted := 1 + rng.Intn(5)
		plantedSum := two63 + uint64(rng.Int63n(int64(two63-1)))
		if rng.Intn(4) == 0 {
			plantedSum = max64 - uint64(rng.Intn(1000))
		}
		vals := make([]uint64, 0, 24)
		rem := plantedSum
		for i := 0; i < kPlanted-1; i++ {
			part := rem / uint64(kPlanted-i)
			jitter := uint64(rng.Intn(1000))
			if part > jitter {
				part -= jitter
			}
			vals = append(vals, part)
			rem -= part
		}
		vals = append(vals, rem)

		slack := uint64(rng.Intn(500))
		target := plantedSum
		if target > slack {
			target -= slack
		}

		extra := 1 + rng.Intn(24-kPlanted)
		for i := 0; i < extra; i++ {
			switch rng.Intn(4) {
			case 0:
				vals = append(vals, uint64(rng.Intn(5000)))
			case 1:
				vals = append(vals, max64-uint64(rng.Intn(1500)))
			case 2:
				vals = append(vals, two63-uint64(rng.Intn(1500)))
			default:
				vals = append(vals, drawAmount())
			}
		}
		rng.Shuffle(len(vals), func(i, j int) { vals[i], vals[j] = vals[j], vals[i] })

		pool := coins(assetA, vals...)
		if rng.Intn(3) == 0 {
			pool = append(pool, coins(assetB, max64, uint64(rng.Intn(1000)))...)
		}
		gotUs, gotChange, gotErr := sel.SelectUtxos(append([]*domain.Utxo(nil), pool...), target, assetA)
		if gotErr != nil {
			t.Fatalf("round %d: planted fitting subset of %d coins (sum=%d >= target=%d) failed with %v (vals=%v)",
				round, kPlanted, plantedSum, target, gotErr, vals)
		}
		verifyNoWrap(round, pool, target, gotUs, gotChange, gotErr)
	}
}

func equalKeys(a, b []*domain.Utxo) bool {
	if len(a) != len(b) {
		return false
	}
	ka, kb := keysOf(a), keysOf(b)
	for i := range ka {
		if ka[i] != kb[i] {
			return false
		}
	}
	return true
}

// TestU128AgainstBigInt checks u128 addition, subtraction, and uint64 comparison against math/big
// across carry/borrow boundaries and randomized prefix-sum chains.
func TestU128AgainstBigInt(t *testing.T) {
	u128ToBig := func(x u128) *big.Int {
		hi := new(big.Int).SetUint64(x.hi)
		hi.Lsh(hi, 64)
		return hi.Add(hi, new(big.Int).SetUint64(x.lo))
	}
	checkCmp := func(x u128, rhs uint64) {
		t.Helper()
		want := u128ToBig(x).Cmp(new(big.Int).SetUint64(rhs))
		got := x.cmp64(rhs)
		require.Equal(t, want, got, "u128(%#x,%#x).cmp64(%#x)", x.hi, x.lo, rhs)
	}

	boundaryU64 := []uint64{0, 1, 2, two60, two63 - 1, two63, two63 + 1, max64 - 1, max64}
	boundaryU128 := []u128{
		{0, 0},
		{0, 1},
		{0, two63},
		{0, max64 - 1},
		{0, max64},
		{1, 0},
		{1, 1},
		{1, max64 - 1},
		{1, max64},
		{2, 0},
		{2, 5},
		{17, max64},
	}

	for _, a := range boundaryU128 {
		aBig := u128ToBig(a)
		for _, v := range boundaryU64 {
			checkCmp(a, v)
			gotAdd := a.add64(v)
			wantAdd := new(big.Int).Add(aBig, new(big.Int).SetUint64(v))
			require.Zero(t, u128ToBig(gotAdd).Cmp(wantAdd), "add64(%v, %d)", a, v)
		}
		for _, b := range boundaryU128 {
			bBig := u128ToBig(b)
			if aBig.Cmp(bBig) >= 0 {
				gotSub := a.sub(b)
				wantSub := new(big.Int).Sub(aBig, bBig)
				require.Zero(t, u128ToBig(gotSub).Cmp(wantSub), "sub(%v, %v)", a, b)
			}
		}
	}

	rng := rand.New(rand.NewSource(128))
	const chainLen = 256
	for round := 0; round < 400; round++ {
		uPref := make([]u128, chainLen+1)
		bPref := make([]*big.Int, chainLen+1)
		bPref[0] = new(big.Int)
		for i := 0; i < chainLen; i++ {
			var v uint64
			switch rng.Intn(4) {
			case 0:
				v = max64 - uint64(rng.Intn(16))
			case 1:
				v = two63 + uint64(rng.Intn(32)) - 16
			case 2:
				v = uint64(rng.Intn(4))
			default:
				v = rng.Uint64()
			}
			uPref[i+1] = uPref[i].add64(v)
			bPref[i+1] = new(big.Int).Add(bPref[i], new(big.Int).SetUint64(v))
			require.Zero(t, u128ToBig(uPref[i+1]).Cmp(bPref[i+1]))
		}
		for q := 0; q < 25; q++ {
			l := rng.Intn(chainLen + 1)
			r := l + rng.Intn(chainLen+1-l)
			diffU := uPref[r].sub(uPref[l])
			diffB := new(big.Int).Sub(bPref[r], bPref[l])
			require.Zero(t, u128ToBig(diffU).Cmp(diffB))
			probe := rng.Uint64()
			if diffU.hi == 0 && rng.Intn(2) == 0 {
				probe = diffU.lo
			}
			checkCmp(diffU, probe)
		}
	}
}

// TestSelectAdversarialBoundedRuntime exercises clustered and bimodal inputs near math.MaxUint64
// that trigger combinatorial explosion in unbounded subset-sum backtracking, verifying bounded
// latency (< 500ms), permutation invariance on coin values, and overflow safety.
func TestSelectAdversarialBoundedRuntime(t *testing.T) {
	const budget = 500 * time.Millisecond
	sel := NewSmallestSubsetCoinSelector()

	valuesOf := func(us []*domain.Utxo) []uint64 {
		out := make([]uint64, len(us))
		for i, u := range us {
			out[i] = u.Value
		}
		sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
		return out
	}

	assertValidSelection := func(t *testing.T, us []*domain.Utxo, target, change uint64) {
		t.Helper()
		var total big.Int
		for _, u := range us {
			total.Add(&total, new(big.Int).SetUint64(u.Value))
		}
		require.True(t, total.IsUint64(), "selected total overflowed uint64: %s", &total)
		want := new(big.Int).Add(new(big.Int).SetUint64(target), new(big.Int).SetUint64(change))
		require.Zero(t, total.Cmp(want), "selected total %s != target %d + change %d", &total, target, change)
	}

	t.Run("60 distinct multiples of 2^20 near 2^64/30 against MaxUint64", func(t *testing.T) {
		const step = uint64(1) << 20
		base := ((max64 / 30) >> 20) << 20
		vals := make([]uint64, 60)
		for i := range vals {
			vals[i] = base - 15*step + uint64(i)*step
		}
		start := time.Now()
		_, _, err := sel.SelectUtxos(coins(assetA, vals...), max64, assetA)
		elapsed := time.Since(start)
		require.ErrorIs(t, err, ErrAmountOverflow)
		require.Less(t, elapsed, budget)
	})

	t.Run("distinct odd coins near 2^60 and 2^61 against MaxUint64", func(t *testing.T) {
		vals60 := make([]uint64, 60)
		for i := range vals60 {
			vals60[i] = two60 - 61 + uint64(2*i)
		}
		start := time.Now()
		_, _, err := sel.SelectUtxos(coins(assetA, vals60...), max64, assetA)
		elapsed := time.Since(start)
		require.ErrorIs(t, err, ErrAmountOverflow)
		require.Less(t, elapsed, budget)

		vals200 := make([]uint64, 200)
		for i := range vals200 {
			vals200[i] = two61 - 201 + uint64(2*i)
		}
		start = time.Now()
		_, _, err = sel.SelectUtxos(coins(assetA, vals200...), max64, assetA)
		elapsed = time.Since(start)
		require.ErrorIs(t, err, ErrAmountOverflow)
		require.Less(t, elapsed, budget)
	})

	t.Run("10000 distinct even coins <= 21e14 against MaxUint64 and achievable even target", func(t *testing.T) {
		vals := make([]uint64, 10_000)
		var first8785 uint64
		for i := range vals {
			vals[i] = 2_099_800_122_210_000 + uint64(2*i)
			if i < 8785 {
				first8785 += vals[i]
			}
		}

		start := time.Now()
		_, _, err := sel.SelectUtxos(coins(assetA, vals...), max64, assetA)
		elapsed := time.Since(start)
		require.ErrorIs(t, err, ErrAmountOverflow)
		require.Less(t, elapsed, budget)

		// Achievable 8,785-coin target exercises deep iterative stack selection without call-stack growth.
		start = time.Now()
		us, change, err := sel.SelectUtxos(coins(assetA, vals...), first8785, assetA)
		elapsed = time.Since(start)
		require.NoError(t, err)
		require.Len(t, us, 8785)
		require.Less(t, elapsed, budget)
		assertValidSelection(t, us, first8785, change)
	})

	t.Run("301-coin exact non-contiguous subset found iteratively above size 256", func(t *testing.T) {
		const x = (max64 - 15) / 300
		vals := make([]uint64, 0, 304)
		vals = append(vals, 11, 15, 16)
		vals = append(vals, repeat(x, 300)...)
		vals = append(vals, x+6)

		want := append([]uint64{15}, repeat(x, 300)...)

		start := time.Now()
		us, change, err := sel.SelectUtxos(coins(assetA, vals...), max64, assetA)
		elapsed := time.Since(start)
		require.NoError(t, err)
		require.Len(t, us, 301)
		require.Zero(t, change)
		require.Equal(t, want, valuesOf(us))
		require.Less(t, elapsed, budget)
		assertValidSelection(t, us, max64, change)

		rng := rand.New(rand.NewSource(304))
		perm := append([]uint64(nil), vals...)
		rng.Shuffle(len(perm), func(i, j int) { perm[i], perm[j] = perm[j], perm[i] })
		pUs, pChange, pErr := sel.SelectUtxos(coins(assetA, perm...), max64, assetA)
		require.NoError(t, pErr)
		require.Zero(t, pChange)
		require.Equal(t, want, valuesOf(pUs))
	})

	t.Run("100 bimodal distinct coins with a 32-coin fitting subset deep in index order", func(t *testing.T) {
		const (
			two59 = uint64(1) << 59
			mod20 = uint64(1) << 20
			half  = uint64(1) << 15
		)
		// 52 lower-mode coins (0 mod 2^20), 32 deep coins at indices 52..83 uniquely summing to
		// MaxUint64 (-1 mod 2^20), and 16 upper-mode coins (0 mod 2^20): 100 distinct values.
		vals := make([]uint64, 0, 100)
		for i := 0; i < 52; i++ {
			vals = append(vals, two59-mod20*uint64(120-i))
		}
		planted := make([]uint64, 0, 32)
		planted = append(planted, two59-31*mod20-half)
		for k := 1; k <= 30; k++ {
			base := int64(k - 15)
			if base < 0 {
				planted = append(planted, two59-uint64(-base)*mod20-half)
			} else {
				planted = append(planted, two59+uint64(base)*mod20-half)
			}
		}
		planted = append(planted, two59+16*mod20+31*half-1)
		vals = append(vals, planted...)
		for i := 0; i < 16; i++ {
			vals = append(vals, two59+mod20*uint64(69+i))
		}
		require.Len(t, vals, 100)
		for i := 1; i < len(vals); i++ {
			require.Less(t, vals[i-1], vals[i], "coins must be strictly distinct")
		}

		start := time.Now()
		us, change, err := sel.SelectUtxos(coins(assetA, vals...), max64, assetA)
		elapsed := time.Since(start)
		require.NoError(t, err)
		require.Len(t, us, 32)
		require.Zero(t, change)
		require.Equal(t, planted, valuesOf(us))
		require.Less(t, elapsed, budget)
		assertValidSelection(t, us, max64, change)

		// Permutation invariance on coin values across shuffled input orders.
		rng := rand.New(rand.NewSource(1964))
		for p := 0; p < 8; p++ {
			perm := append([]uint64(nil), vals...)
			rng.Shuffle(len(perm), func(i, j int) { perm[i], perm[j] = perm[j], perm[i] })
			pStart := time.Now()
			pUs, pChange, pErr := sel.SelectUtxos(coins(assetA, perm...), max64, assetA)
			pElapsed := time.Since(pStart)
			require.NoError(t, pErr)
			require.Equal(t, change, pChange)
			require.Equal(t, planted, valuesOf(pUs))
			require.Less(t, pElapsed, budget)
		}

		// Bimodal crumbs + medium coins + trailing near-MaxUint64 decoy with a non-contiguous
		// 32-coin fitting subset (31 medium coins + 1 crumb, since 32 medium coins overflow).
		bimodal := make([]uint64, 0, 100)
		for i := 0; i < 49; i++ {
			bimodal = append(bimodal, uint64(100+2*i))
		}
		const mBase = max64 / 31
		var mediumSum uint64
		for i := 0; i < 50; i++ {
			v := mBase - 2000 + uint64(37*i)
			bimodal = append(bimodal, v)
			if i >= 19 { // 31 largest medium coins sum to max64 - 23_017
				mediumSum += v
			}
		}
		bimodal = append(bimodal, max64-50_000) // below target, and overflows with any medium coin
		require.Len(t, bimodal, 100)
		nonContigTarget := mediumSum + bimodal[48] // max64 - 22_821: needs 31 medium coins + crumb

		start = time.Now()
		bUs, bChange, bErr := sel.SelectUtxos(coins(assetA, bimodal...), nonContigTarget, assetA)
		elapsed = time.Since(start)
		require.NoError(t, bErr)
		require.Len(t, bUs, 32)
		require.Less(t, elapsed, budget)
		assertValidSelection(t, bUs, nonContigTarget, bChange)
	})
}
