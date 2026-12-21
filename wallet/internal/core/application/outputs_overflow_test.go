package application

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

// Outputs of one asset that add up to more than 2^64-1 must not wrap around to a small amount
// that any balance covers.
func TestOutputsAboveMaxUint64AreRefused(t *testing.T) {
	outs := Outputs{
		{Asset: "a", Amount: math.MaxUint64 - 1},
		{Asset: "a", Amount: 5},
		{Asset: "b", Amount: 7},
	}
	require.Equal(t, uint64(math.MaxUint64), outs.totalAmountByAsset()["a"])
	require.Equal(t, uint64(7), outs.totalAmountByAsset()["b"])
	require.Error(t, outs.checkTotals())

	require.NoError(t, Outputs{
		{Asset: "a", Amount: math.MaxUint64 / 2},
		{Asset: "b", Amount: math.MaxUint64 / 2},
		{Asset: "a", Amount: 1000},
	}.checkTotals())
}

// A total of exactly 2^64-1 fits; only a carry out of the sum is refused.
func TestOutputsTotalAtMaxUint64(t *testing.T) {
	require.NoError(t, Outputs{
		{Asset: "a", Amount: math.MaxUint64 - 1},
		{Asset: "a", Amount: 1},
	}.checkTotals())
	require.NoError(t, Outputs{{Asset: "a", Amount: math.MaxUint64}}.checkTotals())

	require.Error(t, Outputs{
		{Asset: "a", Amount: math.MaxUint64},
		{Asset: "a", Amount: 1},
	}.checkTotals())
	// two assets do not add to each other
	require.NoError(t, Outputs{
		{Asset: "a", Amount: math.MaxUint64},
		{Asset: "b", Amount: 1},
	}.checkTotals())
}
