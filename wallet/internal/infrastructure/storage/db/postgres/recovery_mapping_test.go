package postgresdb

import (
	"database/sql"
	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/postgres/sqlc/queries"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestRecoverySpentStatusUsesSpendingTransaction(t *testing.T) {
	row := queries.GetUtxosForAccountRow{TxID: "funding", TxID_2: sql.NullString{String: "spending", Valid: true}, Status: sql.NullInt32{Int32: utxoSpent, Valid: true}}
	converted := toGetAllUtxosRow(row)
	require.Equal(t, "spending", converted.TxID_2.String)
	coins, err := (&utxoRepositoryPg{}).convertToUtxos([]queries.GetAllUtxosRow{converted})
	require.NoError(t, err)
	require.Equal(t, "spending", coins[domain.UtxoKey{TxID: "funding"}].SpentStatus.Txid)
}
