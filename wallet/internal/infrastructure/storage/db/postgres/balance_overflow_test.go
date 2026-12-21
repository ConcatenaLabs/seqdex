package postgresdb

import (
	"database/sql"
	"fmt"
	"math"
	"testing"

	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/postgres/sqlc/queries"
	"github.com/stretchr/testify/require"
)

// Rows as the store returns them, 8,785 coins of 21e14 atoms of one asset, are mapped to coins
// and summed into a balance that stays at the largest uint64 instead of wrapping around.
func TestBalanceAboveMaxUint64DoesNotWrap(t *testing.T) {
	for _, confirmed := range []bool{false, true} {
		t.Run(fmt.Sprintf("confirmed=%v", confirmed), func(t *testing.T) { balanceAboveMax(t, confirmed) })
	}
}

func balanceAboveMax(t *testing.T, confirmed bool) {
	t.Helper()
	const coins, amount = 8785, int64(2_100_000_000_000_000)
	bigAsset, otherAsset := fmt.Sprintf("%064x", 7), fmt.Sprintf("%064x", 8)
	rows := make([]queries.GetAllUtxosRow, 0, coins+2)
	for i := 0; i < coins; i++ {
		row := queries.GetUtxosForAccountRow{TxID: fmt.Sprintf("%064x", i), Value: amount, Asset: bigAsset}
		if confirmed {
			row.Status = sql.NullInt32{Int32: utxoConfirmed, Valid: true}
			row.BlockHeight = sql.NullInt32{Int32: 1, Valid: true}
			row.BlockHash = sql.NullString{String: "h", Valid: true}
		}
		rows = append(rows, toGetAllUtxosRow(row))
	}
	rows = append(rows, toGetAllUtxosRow(queries.GetUtxosForAccountRow{TxID: fmt.Sprintf("%064x", coins), Value: 1234, Asset: otherAsset}))
	// a spent coin is not counted
	rows = append(rows, toGetAllUtxosRow(queries.GetUtxosForAccountRow{
		TxID: fmt.Sprintf("%064x", coins+1), Value: 99, Asset: otherAsset,
		TxID_2: sql.NullString{String: "spending", Valid: true}, Status: sql.NullInt32{Int32: utxoSpent, Valid: true},
	}))

	coinsByKey, err := (&utxoRepositoryPg{}).convertToUtxos(rows)
	require.NoError(t, err)
	balance := balanceOf(coinsByKey)
	b := balance[bigAsset]
	require.Equal(t, uint64(math.MaxUint64), b.Total())
	if confirmed {
		require.Equal(t, uint64(math.MaxUint64), b.Confirmed)
		require.Zero(t, b.Unconfirmed)
	} else {
		require.Equal(t, uint64(math.MaxUint64), b.Unconfirmed)
		require.Zero(t, b.Confirmed)
	}
	require.Equal(t, uint64(1234), balance[otherAsset].Unconfirmed, "the spent coin is not counted")
}
