package inmemory

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/stretchr/testify/require"
)

func TestInmemoryHighVOutSameTransaction(t *testing.T) {
	ctx := context.Background()
	rm := NewRepoManager()
	defer rm.Close()

	repo := rm.UtxoRepository()
	txid := fmt.Sprintf("%064x", 0x123456)
	asset := fmt.Sprintf("%064x", 0xab)
	acct := "acct"

	vouts := []uint32{0, 256, 1, 257, 65536}
	coins := make([]*domain.Utxo, 0, len(vouts))
	keys := make([]domain.UtxoKey, 0, len(vouts))
	var wantTotal uint64
	for i, vout := range vouts {
		val := uint64(1000) << i
		key := domain.UtxoKey{TxID: txid, VOut: vout}
		coins = append(coins, &domain.Utxo{
			UtxoKey:     key,
			Value:       val,
			Asset:       asset,
			Script:      []byte{0x00, 0x14, byte(i)},
			AccountName: acct,
		})
		keys = append(keys, key)
		wantTotal += val
	}

	added, err := repo.AddUtxos(ctx, coins)
	require.NoError(t, err)
	require.Equal(t, len(vouts), added)

	bal, err := repo.GetBalanceForAccount(ctx, acct)
	require.NoError(t, err)
	require.Equal(t, domain.Balance{Unconfirmed: wantTotal}, *bal[asset])

	got, err := repo.GetUtxosByKey(ctx, keys)
	require.NoError(t, err)
	require.Len(t, got, len(vouts))

	// Confirm, lock, unlock, and spend vout=256 independently of vout=0.
	c, err := repo.ConfirmUtxos(ctx, []domain.UtxoKey{{TxID: txid, VOut: 256}}, domain.UtxoStatus{
		BlockHeight: 5, BlockHash: "h5",
	})
	require.NoError(t, err)
	require.Equal(t, 1, c)

	now := time.Now().Unix()
	l, err := repo.LockUtxos(ctx, []domain.UtxoKey{{TxID: txid, VOut: 256}}, now, now-1)
	require.NoError(t, err)
	require.Equal(t, 1, l)

	u, err := repo.UnlockUtxos(ctx, []domain.UtxoKey{{TxID: txid, VOut: 256}})
	require.NoError(t, err)
	require.Equal(t, 1, u)

	s, err := repo.SpendUtxos(ctx, []domain.UtxoKey{{TxID: txid, VOut: 256}}, fmt.Sprintf("%064x", 99))
	require.NoError(t, err)
	require.Equal(t, 1, s)

	got0, err := repo.GetUtxosByKey(ctx, []domain.UtxoKey{{TxID: txid, VOut: 0}})
	require.NoError(t, err)
	require.Len(t, got0, 1)
	require.False(t, got0[0].IsConfirmed())
	require.False(t, got0[0].IsSpent())

	bal, err = repo.GetBalanceForAccount(ctx, acct)
	require.NoError(t, err)
	require.Equal(t, wantTotal-2000, bal[asset].Unconfirmed)
}
