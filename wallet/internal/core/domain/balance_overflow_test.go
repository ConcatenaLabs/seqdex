package domain_test

import (
	"math"
	"testing"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/stretchr/testify/require"
)

func TestSaturatingAdd(t *testing.T) {
	require.Equal(t, uint64(5), domain.SaturatingAdd(2, 3))
	require.Equal(t, uint64(math.MaxUint64), domain.SaturatingAdd(math.MaxUint64, 0))
	require.Equal(t, uint64(math.MaxUint64), domain.SaturatingAdd(math.MaxUint64, 1))
	require.Equal(t, uint64(math.MaxUint64), domain.SaturatingAdd(math.MaxUint64-1, 2))
	require.Equal(t, uint64(math.MaxUint64), domain.SaturatingAdd(math.MaxUint64, math.MaxUint64))
}

// Confirmed and unconfirmed amounts that together exceed 2^64-1 read as the largest uint64,
// not as the small figure the sum wraps around to.
func TestBalanceTotalDoesNotWrap(t *testing.T) {
	b := domain.Balance{Confirmed: math.MaxUint64 - 5, Unconfirmed: 10}
	require.Equal(t, uint64(math.MaxUint64), b.Total())
	require.Equal(t, uint64(7), (&domain.Balance{Confirmed: 3, Unconfirmed: 4}).Total())
}

func TestBalanceAddUtxoDoesNotWrap(t *testing.T) {
	confirmed := domain.UtxoStatus{BlockHeight: 1, BlockHash: "h"}
	b := &domain.Balance{}
	for _, u := range []*domain.Utxo{
		{Value: math.MaxUint64},
		{Value: math.MaxUint64},
		{Value: math.MaxUint64, ConfirmedStatus: confirmed},
		{Value: 1, ConfirmedStatus: confirmed},
		{Value: math.MaxUint64, LockTimestamp: 1},
		{Value: 2, LockTimestamp: 1},
	} {
		b.AddUtxo(u)
	}
	require.Equal(t, uint64(math.MaxUint64), b.Unconfirmed)
	require.Equal(t, uint64(math.MaxUint64), b.Confirmed)
	require.Equal(t, uint64(math.MaxUint64), b.Locked)
	require.Equal(t, uint64(math.MaxUint64), b.Total())
}
