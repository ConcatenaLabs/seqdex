package smallestsubset_selector

import (
	"fmt"
	"math"
	"math/bits"
	"sort"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
)

var (
	ErrBlindedUtxos           = fmt.Errorf("error on utxos: all confidential utxos must be already revealed")
	ErrTargetAmountNotReached = fmt.Errorf("not found enough utxos to cover target amount")
	// ErrAmountOverflow is returned when the asset's utxos cover the target, yet every
	// covering subset found within the selector's deterministic search budget (and linear
	// fallback scans) totals more than math.MaxUint64.
	ErrAmountOverflow = fmt.Errorf("the utxos covering the target amount total more than can be counted")
)

// maxOverflowSearchSteps bounds total backtracking work in firstFittingCombination so
// adversarial coin sets near math.MaxUint64 cannot stall selection in exponential search.
const maxOverflowSearchSteps = 65_536

// addChecked is a+b, and whether it fits in a uint64.
func addChecked(a, b uint64) (uint64, bool) {
	sum, carry := bits.Add64(a, b, 0)
	return sum, carry == 0
}

// addCapped is a+b, or the largest uint64 when a+b is more than that. Every total it is used
// for is only ever compared with a target, which is a uint64: a capped total is at least any
// target, as the true one is.
func addCapped(a, b uint64) uint64 {
	if sum, ok := addChecked(a, b); ok {
		return sum
	}
	return math.MaxUint64
}

// u128 holds an exact unsigned 128-bit sum of uint64 coin values.
type u128 struct {
	hi, lo uint64
}

func (a u128) add64(b uint64) u128 {
	lo, carry := bits.Add64(a.lo, b, 0)
	return u128{hi: a.hi + carry, lo: lo}
}

func (a u128) sub(b u128) u128 {
	lo, borrow := bits.Sub64(a.lo, b.lo, 0)
	return u128{hi: a.hi - b.hi - borrow, lo: lo}
}

func (a u128) cmp64(b uint64) int {
	if a.hi > 0 || a.lo > b {
		return 1
	}
	if a.lo < b {
		return -1
	}
	return 0
}

func sumFits(values []uint64, indexes []int) bool {
	var total uint64
	for _, idx := range indexes {
		var fits bool
		if total, fits = addChecked(total, values[idx]); !fits {
			return false
		}
	}
	return true
}

type selector struct{}

func NewSmallestSubsetCoinSelector() ports.CoinSelector {
	return &selector{}
}

func (s *selector) SelectUtxos(
	utxos []*domain.Utxo, targetAmount uint64, targetAsset string,
) ([]*domain.Utxo, uint64, error) {
	sort.Slice(utxos, func(i, j int) bool {
		return utxos[i].Value < utxos[j].Value
	})

	targetUtxos := make([]*domain.Utxo, 0)
	// balance is the total of the asset's utxos while it fits in a uint64 (balanceFits). One
	// that does not fit is more than any target, and never equal to one.
	balance, balanceFits := uint64(0), true
	for i := range utxos {
		utxo := utxos[i]
		if utxo.IsConfidential() && !utxo.IsRevealed() {
			return nil, 0, ErrBlindedUtxos
		}
		if utxo.Asset == targetAsset {
			targetUtxos = append(targetUtxos, utxo)
			if balanceFits {
				balance, balanceFits = addChecked(balance, utxo.Value)
			}
		}
	}

	if balanceFits {
		if balance < targetAmount {
			return nil, 0, ErrTargetAmountNotReached
		}
		if balance == targetAmount {
			return targetUtxos, 0, nil
		}
	}

	indexes := selectUtxos(targetAmount, targetUtxos)
	if len(indexes) <= 0 {
		if !balanceFits {
			return nil, 0, ErrAmountOverflow
		}
		return nil, 0, ErrTargetAmountNotReached
	}

	selectedUtxos := make([]*domain.Utxo, 0, len(indexes))
	totalAmount := uint64(0)
	for _, v := range indexes {
		var fits bool
		if totalAmount, fits = addChecked(totalAmount, targetUtxos[v].Value); !fits {
			return nil, 0, ErrAmountOverflow
		}
		selectedUtxos = append(selectedUtxos, targetUtxos[v])
	}
	if totalAmount < targetAmount {
		// never met: what bestCombination selects reaches the target
		return nil, 0, ErrTargetAmountNotReached
	}

	change := totalAmount - targetAmount
	return selectedUtxos, change, nil
}

// selectUtxos returns the indexes of the utxos to select, `utxos` being sorted by value,
// smallest first. The goal of this strategy is to select as few utxos as possible covering
// the target amount.
func selectUtxos(targetAmount uint64, utxos []*domain.Utxo) []int {
	values := make([]uint64, 0, len(utxos))
	for _, u := range utxos {
		values = append(values, u.Value)
	}
	return bestCombination(values, targetAmount)
}

// bestCombination is the first, in the order below, of the combinations of `values` (sorted,
// smallest first) whose total fits in a uint64, is at least `target`, and is at most ten times it:
//
//	the combinations of 1 value, then of 2, then of 3, and so on, each size in lexicographic
//	order of the values' positions;
//
// or, when there is none, the first whose total fits in a uint64 and is at least `target`; or
// nothing, when no non-overflowing combination covers `target`. It returns the positions of the
// values it selects.
//
// This strategy used to be carried out as written: every combination of each size was made and
// kept until one fitted, C(n, k) of them, which for an account of a thousand small coins and a
// target needing three is 166 million slices, several gigabytes for one request, and it took the
// wallet daemon past its memory limit (seqdex #181). The same answer is found directly:
//
//   - A value from target to ten times it is a combination of 1 that fits: the first is the
//     smallest such value.
//   - Otherwise every value is either below the target ("small") or above ten times it, and a
//     combination holding one of the latter totals more than ten times the target. So the
//     combinations that fit hold small values only. The fewest that can reach the target is the
//     smallest k whose k largest small values reach it, and the first combination of k small
//     values to reach it is built position by position: each takes the smallest value that
//     still lets the remaining positions, filled with the largest values after it, reach the
//     target. Its first k-1 values total less than the target (k is the fewest), and its last
//     is small, so its total is below twice the target: when that total fits in a uint64, it is
//     the first fitting combination; when target > 2^63 and that first combination exceeds
//     math.MaxUint64, firstFittingCombination skips overflowing combinations in order
//     (seqdex #196).
//   - Otherwise the small values together fall short, no combination fits, and the first that
//     reaches the target is the smallest value above it, if there is one.
//
// No total here wraps around. Ten times a target above a tenth of the largest uint64 is more
// than any value, so every value from the target up fits it. The totals of several values are
// capped at the largest uint64 (addCapped) and only compared with the target.
//
// selector_internal_test.go checks it against the old enumeration, and selector_overflow_test.go
// against an enumeration that adds without a limit and skips overflowing combinations.
func bestCombination(values []uint64, target uint64) []int {
	n := len(values)
	tenTimes := uint64(math.MaxUint64)
	if target <= math.MaxUint64/10 {
		tenTimes = target * 10
	}
	// the first value of at least `target`
	firstAtLeast := sort.Search(n, func(i int) bool { return values[i] >= target })
	if firstAtLeast < n && values[firstAtLeast] <= tenTimes {
		return []int{firstAtLeast}
	}

	small := values[:firstAtLeast] // every value below the target
	m := len(small)
	// tail[j] is the total of the j largest small values
	tail := make([]uint64, m+1)
	for j := 1; j <= m; j++ {
		tail[j] = addCapped(tail[j-1], small[m-j])
	}
	k := 0
	for j := 1; j <= m; j++ {
		if tail[j] >= target {
			k = j
			break
		}
	}
	if k == 0 {
		if firstAtLeast < n {
			return []int{firstAtLeast}
		}
		return nil
	}

	picked := make([]int, 0, k)
	var total uint64
	from := 0
	for p := 1; p <= k; p++ {
		rest := k - p // positions left after this one, filled with the largest values
		last := m - rest
		// the smallest value at a position in [from, last) that still lets the target be reached
		need := uint64(0)
		if reached := addCapped(total, tail[rest]); target > reached {
			need = target - reached
		}
		i := from + sort.Search(last-from, func(j int) bool { return small[from+j] >= need })
		picked = append(picked, i)
		total = addCapped(total, small[i])
		from = i + 1
	}
	if sumFits(values, picked) {
		return picked
	}
	return firstFittingCombination(values, target, k)
}

type searchFrame struct {
	rem    int
	cur    uint64
	needHi uint64
	i      int
	limit  int
}

// firstFittingCombination returns the first combination of `values` (sorted smallest first),
// by size from `minSize` (>= 2) upwards and then in lexicographic order of positions, whose
// exact total is in [target, math.MaxUint64], or nil when no fitting combination is found.
//
// It is reached only when the unbounded minimal-size combination overflowed uint64, which
// implies minSize >= 2, target > 2^63 (so 10*target > math.MaxUint64 and every fitting covering
// combination is in band), and every single value is below target. Since target > 0, no
// minimal-size fitting combination holds a zero-value coin: removing a zero coin leaves the same
// total with one coin fewer.
//
// Exact `(size, lexicographic)` backtracking runs on an explicit slice stack (avoiding Go call
// stack growth even when hundreds or thousands of coins are selected) and is deterministically
// bounded to at most maxOverflowSearchSteps steps (counting every node entry, inner two-pointer
// step, and outer size check, with at most O(log n) binary-search work per step). When that
// budget is exhausted on an adversarial input, fallbackFittingCombination runs O(n) deterministic
// scans over the sorted values; if those also find no fitting subset, nil is returned and
// SelectUtxos reports ErrAmountOverflow. Combined with the O(n log n) sort in SelectUtxos,
// worst-case runtime is O((n + maxOverflowSearchSteps) * log n) and depends only on the multiset
// of coin values.
func firstFittingCombination(values []uint64, target uint64, minSize int) []int {
	n := len(values)
	firstPos := sort.Search(n, func(i int) bool { return values[i] > 0 })
	if n-firstPos < minSize {
		return nil
	}

	prefix := make([]u128, n+1)
	for i, v := range values {
		prefix[i+1] = prefix[i].add64(v)
	}

	// Trim trailing coins that cannot belong to any non-overflowing covering subset: if values[i]
	// plus every smaller positive coin <= MaxUint64 - values[i] still falls short of target, i
	// cannot be the largest coin of a valid subset. As i decreases, MaxUint64 - values[i] grows
	// monotonically, so capIdx advances at most n times (O(n) total).
	capIdx := firstPos
	top := firstPos
	for i := n - 1; i >= firstPos; i-- {
		remCap := math.MaxUint64 - values[i]
		for capIdx < i && values[capIdx] <= remCap {
			capIdx++
		}
		limit := capIdx
		if limit > i {
			limit = i
		}
		if prefix[limit].sub(prefix[firstPos]).add64(values[i]).cmp64(target) >= 0 {
			top = i + 1
			break
		}
	}
	n = top
	maxSize := n - firstPos
	if maxSize < minSize {
		return nil
	}
	if prefix[n].sub(prefix[firstPos]).cmp64(target) < 0 {
		return nil
	}
	minSize += sort.Search(maxSize-minSize+1, func(d int) bool {
		sz := minSize + d
		return prefix[n].sub(prefix[n-sz]).cmp64(target) >= 0
	})

	var (
		picked    []int
		stack     []searchFrame
		steps     int
		exhausted bool
	)

	// enter validates and prunes a node (rem >= 2, from, cur). For rem == 2 it runs the
	// two-pointer base case directly; for rem >= 3 it pushes an active frame onto stack.
	enter := func(rem, from int, cur uint64) bool {
		steps++
		if steps > maxOverflowSearchSteps {
			exhausted = true
			return false
		}

		var needLo uint64
		if target > cur {
			needLo = target - cur
		}
		needHi := math.MaxUint64 - cur

		// Even the `rem` smallest coins from `from` overflow uint64.
		if prefix[from+rem].sub(prefix[from]).cmp64(needHi) > 0 {
			return false
		}

		// Any valid subset of `rem` coins from `from` has `rem-1` coins of total at least
		// minOthers, so no coin in the subset can exceed needHi - minOthers.
		minOthers := prefix[from+rem-1].sub(prefix[from]).lo
		maxCoin := needHi - minOthers
		base := from + rem - 1
		end := base + sort.Search(n-base, func(j int) bool {
			return values[base+j] > maxCoin
		})

		// Even the `rem` largest usable coins in values[from:end] fall short of target.
		if prefix[end].sub(prefix[end-rem]).cmp64(needLo) < 0 {
			return false
		}

		// Skip leading coins that cannot reach target even paired with the `rem-1` largest
		// usable coins in values[from:end].
		start := from
		maxAfter := prefix[end].sub(prefix[end-(rem-1)])
		if maxAfter.cmp64(needLo) < 0 {
			minFirst := needLo - maxAfter.lo
			limit := end - rem + 1
			start = from + sort.Search(limit-from, func(j int) bool {
				return values[from+j] >= minFirst
			})
		}

		if rem == 2 {
			if start > end-2 {
				return false
			}
			var lo0 uint64
			if needLo > values[start] {
				lo0 = needLo - values[start]
			}
			j := start + 1 + sort.Search(end-(start+1), func(d int) bool {
				return values[start+1+d] >= lo0
			})
			for i := start; i <= end-2; i++ {
				steps++
				if steps > maxOverflowSearchSteps {
					exhausted = true
					return false
				}
				vi := values[i]
				if vi > needHi || values[i+1] > needHi-vi {
					break
				}
				var lo uint64
				if needLo > vi {
					lo = needLo - vi
				}
				for j > i+1 && values[j-1] >= lo {
					steps++
					if steps > maxOverflowSearchSteps {
						exhausted = true
						return false
					}
					j--
				}
				cand := j
				if cand <= i {
					cand = i + 1
				}
				if cand < end && values[cand] >= lo && values[cand] <= needHi-vi {
					picked = append(picked, i, cand)
					return true
				}
			}
			return false
		}

		limit := end - rem
		if start > limit || prefix[start+rem].sub(prefix[start]).cmp64(needHi) > 0 {
			return false
		}
		stack = append(stack, searchFrame{
			rem:    rem,
			cur:    cur,
			needHi: needHi,
			i:      start,
			limit:  limit,
		})
		return false
	}

	searchSize := func(size int) bool {
		initCap := size
		if initCap > 64 {
			initCap = 64
		}
		picked = make([]int, 0, initCap)
		stack = stack[:0]
		if enter(size, firstPos, 0) {
			return true
		}
		for len(stack) > 0 && !exhausted {
			frame := &stack[len(stack)-1]
			if len(picked) == len(stack) {
				picked = picked[:len(picked)-1]
				vi := values[frame.i]
				frame.i += 1 + sort.Search(frame.limit-frame.i, func(d int) bool {
					return values[frame.i+1+d] > vi
				})
			}
			if frame.i > frame.limit || prefix[frame.i+frame.rem].sub(prefix[frame.i]).cmp64(frame.needHi) > 0 {
				stack = stack[:len(stack)-1]
				continue
			}
			idx := frame.i
			nextRem := frame.rem - 1
			nextCur := frame.cur + values[idx]
			picked = append(picked, idx)
			if enter(nextRem, idx+1, nextCur) {
				return true
			}
		}
		return false
	}

	for size := minSize; size <= maxSize; size++ {
		steps++
		if steps > maxOverflowSearchSteps {
			exhausted = true
			break
		}
		if prefix[firstPos+size].sub(prefix[firstPos]).cmp64(math.MaxUint64) > 0 {
			break
		}
		if searchSize(size) {
			return picked
		}
		if exhausted {
			break
		}
	}
	if exhausted {
		return fallbackFittingCombination(values, prefix, firstPos, n, target)
	}
	return nil
}

// fallbackFittingCombination runs O(n) deterministic passes over values[firstPos:n] when exact
// backtracking hits its step budget: a two-pointer scan for the shortest (then earliest)
// contiguous window in [target, math.MaxUint64], and a greedy downward fill from the largest
// usable coins, returning whichever valid subset uses fewer coins (breaking ties lexicographically).
func fallbackFittingCombination(values []uint64, prefix []u128, firstPos, n int, target uint64) []int {
	bestStart, bestLen := -1, 0
	r := firstPos
	for l := firstPos; l < n; l++ {
		if r <= l {
			r = l + 1
		}
		for r < n && prefix[r].sub(prefix[l]).cmp64(target) < 0 {
			r++
		}
		sum := prefix[r].sub(prefix[l])
		if sum.cmp64(target) >= 0 && sum.cmp64(math.MaxUint64) <= 0 {
			winLen := r - l
			if bestStart < 0 || winLen < bestLen {
				bestStart = l
				bestLen = winLen
			}
		}
	}

	var greedyRev []int
	var cur uint64
	greedyOK := false
	for i := n - 1; i >= firstPos; i-- {
		v := values[i]
		if v <= math.MaxUint64-cur {
			cur += v
			greedyRev = append(greedyRev, i)
			if cur >= target {
				greedyOK = true
				break
			}
		}
	}

	var greedy []int
	if greedyOK {
		greedy = make([]int, len(greedyRev))
		for i, idx := range greedyRev {
			greedy[len(greedyRev)-1-i] = idx
		}
	}

	if bestStart < 0 {
		return greedy
	}
	if !greedyOK || bestLen < len(greedy) {
		win := make([]int, bestLen)
		for i := range win {
			win[i] = bestStart + i
		}
		return win
	}
	if len(greedy) < bestLen {
		return greedy
	}
	for i := 0; i < bestLen; i++ {
		winIdx := bestStart + i
		if greedy[i] != winIdx {
			if greedy[i] < winIdx {
				return greedy
			}
			win := make([]int, bestLen)
			for j := range win {
				win[j] = bestStart + j
			}
			return win
		}
	}
	return greedy
}
