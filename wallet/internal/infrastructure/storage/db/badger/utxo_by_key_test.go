package dbbadger_test

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	dbbadger "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/badger"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/inmemory"
	"github.com/stretchr/testify/require"
)

func utxoOf(tx int, vout uint32) *domain.Utxo {
	return &domain.Utxo{
		UtxoKey:     domain.UtxoKey{TxID: fmt.Sprintf("%064x", tx), VOut: vout},
		Value:       1000,
		Asset:       fmt.Sprintf("%064x", 1),
		Script:      []byte{0x00, 0x14},
		AccountName: "acc",
	}
}

// Confirming, spending, locking and unlocking find each UTXO under its key: 3,000 UTXOs are
// confirmed one by one, as the scanner reports them, in a fraction of what a scan of the store
// for each would take, and every state change reads back.
func TestUtxosAreFoundUnderTheirKey(t *testing.T) {
	ctx := context.Background()
	rm, err := dbbadger.NewRepoManager(t.TempDir(), nil)
	require.NoError(t, err)
	defer rm.Close()
	repo := rm.UtxoRepository()
	const n = 3000
	utxos := make([]*domain.Utxo, n)
	keys := make([]domain.UtxoKey, n)
	for i := range utxos {
		utxos[i] = utxoOf(i, 0)
		keys[i] = utxos[i].Key()
	}
	added, err := repo.AddUtxos(ctx, utxos)
	require.NoError(t, err)
	require.Equal(t, n, added)

	start := time.Now()
	for _, k := range keys {
		c, err := repo.ConfirmUtxos(ctx, []domain.UtxoKey{k}, domain.UtxoStatus{BlockHeight: 7})
		require.NoError(t, err)
		require.Equal(t, 1, c)
	}
	took := time.Since(start)
	t.Logf("confirmed %d UTXOs one by one in %s", n, took)
	require.Less(t, took, 30*time.Second)

	got, err := repo.GetUtxosByKey(ctx, keys[:3])
	require.NoError(t, err)
	require.Len(t, got, 3)
	for i, u := range got {
		require.Equal(t, keys[i], u.Key())
		require.True(t, u.IsConfirmed())
	}
	c, err := repo.ConfirmUtxos(ctx, keys[:1], domain.UtxoStatus{BlockHeight: 8})
	require.NoError(t, err)
	require.Equal(t, 0, c, "a confirmed UTXO is not confirmed again")

	l, err := repo.LockUtxos(ctx, keys[1:2], time.Now().Unix(), time.Now().Add(time.Minute).Unix())
	require.NoError(t, err)
	require.Equal(t, 1, l)
	got, err = repo.GetUtxosByKey(ctx, keys[1:2])
	require.NoError(t, err)
	require.True(t, got[0].IsLocked())
	u, err := repo.UnlockUtxos(ctx, keys[1:2])
	require.NoError(t, err)
	require.Equal(t, 1, u)

	s, err := repo.SpendUtxos(ctx, keys[2:3], fmt.Sprintf("%064x", 999999))
	require.NoError(t, err)
	require.Equal(t, 1, s)
	got, err = repo.GetUtxosByKey(ctx, keys[2:3])
	require.NoError(t, err)
	require.True(t, got[0].IsSpent())
	require.Equal(t, uint64(1000), got[0].Value, "the rest of the record is kept")
}

// An output 256 apart from one stored in the same transaction has a distinct 4-byte-VOut key hash
// and is never taken for the stored output.
func TestAnOutputSharingAKeyHashIsNotTakenForAnother(t *testing.T) {
	ctx := context.Background()
	rm, err := dbbadger.NewRepoManager(t.TempDir(), nil)
	require.NoError(t, err)
	defer rm.Close()
	repo := rm.UtxoRepository()
	_, err = repo.AddUtxos(ctx, []*domain.Utxo{utxoOf(1, 0)})
	require.NoError(t, err)
	other := domain.UtxoKey{TxID: fmt.Sprintf("%064x", 1), VOut: 256}
	got, err := repo.GetUtxosByKey(ctx, []domain.UtxoKey{other})
	require.NoError(t, err)
	require.Empty(t, got)
	c, err := repo.ConfirmUtxos(ctx, []domain.UtxoKey{other}, domain.UtxoStatus{BlockHeight: 7})
	require.NoError(t, err)
	require.Equal(t, 0, c)
	got, err = repo.GetUtxosByKey(ctx, []domain.UtxoKey{{TxID: fmt.Sprintf("%064x", 1), VOut: 0}})
	require.NoError(t, err)
	require.False(t, got[0].IsConfirmed(), "the stored output is untouched")
}

// A spend the scanner sees of an output the wallet never held is answered from the key's hash,
// holding nothing, without a scan of the store: 3,000 of them beside 3,000 stored UTXOs.
func TestASpendOfAnOutputNeverHeldIsNoScan(t *testing.T) {
	ctx := context.Background()
	rm, err := dbbadger.NewRepoManager(t.TempDir(), nil)
	require.NoError(t, err)
	defer rm.Close()
	repo := rm.UtxoRepository()
	const n = 3000
	utxos := make([]*domain.Utxo, n)
	for i := range utxos {
		utxos[i] = utxoOf(i, 0)
	}
	_, err = repo.AddUtxos(ctx, utxos)
	require.NoError(t, err)
	start := time.Now()
	for i := 0; i < n; i++ {
		c, err := repo.ConfirmSpendUtxos(ctx, []domain.UtxoKey{{TxID: fmt.Sprintf("%064x", n+i), VOut: 1}}, domain.UtxoStatus{BlockHeight: 9})
		require.NoError(t, err)
		require.Equal(t, 0, c)
	}
	took := time.Since(start)
	t.Logf("%d spends of outputs never held in %s", n, took)
	require.Less(t, took, 10*time.Second)
}

func TestHighVOutSameTransactionAcrossBadgerAndInMemory(t *testing.T) {
	factories := map[string]func(t *testing.T) ports.RepoManager{
		"inmemory": func(t *testing.T) ports.RepoManager {
			rm := inmemory.NewRepoManager()
			t.Cleanup(rm.Close)
			return rm
		},
		"badger": func(t *testing.T) ports.RepoManager {
			rm, err := dbbadger.NewRepoManager(t.TempDir(), nil)
			require.NoError(t, err)
			t.Cleanup(rm.Close)
			return rm
		},
	}

	for name, makeRM := range factories {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			rm := makeRM(t)
			repo := rm.UtxoRepository()

			txid := fmt.Sprintf("%064x", 0xabcde)
			asset := fmt.Sprintf("%064x", 0x42)
			acct := "batch-acct"

			specs := []struct {
				vout  uint32
				value uint64
				tag   byte
			}{
				{vout: 0, value: 1000, tag: 0x10},
				{vout: 256, value: 2000, tag: 0x11},
				{vout: 1, value: 4000, tag: 0x12},
				{vout: 257, value: 8000, tag: 0x13},
				{vout: 65536, value: 16000, tag: 0x14},
			}

			coins := make([]*domain.Utxo, 0, len(specs))
			keys := make([]domain.UtxoKey, 0, len(specs))
			var totalValue uint64
			for _, sp := range specs {
				c := &domain.Utxo{
					UtxoKey:         domain.UtxoKey{TxID: txid, VOut: sp.vout},
					Value:           sp.value,
					Asset:           asset,
					Script:          []byte{0x00, 0x14, sp.tag},
					RangeProof:      bytes.Repeat([]byte{sp.tag}, 64),
					SurjectionProof: bytes.Repeat([]byte{sp.tag ^ 0xff}, 32),
					AccountName:     acct,
				}
				coins = append(coins, c)
				keys = append(keys, c.Key())
				totalValue += sp.value
			}

			added, err := repo.AddUtxos(ctx, coins)
			require.NoError(t, err)
			require.Equal(t, len(specs), added)

			// Duplicate insert adds nothing and does not alter balances.
			addedAgain, err := repo.AddUtxos(ctx, coins)
			require.NoError(t, err)
			require.Zero(t, addedAgain)

			all, err := repo.GetAllUtxos(ctx)
			require.NoError(t, err)
			require.Len(t, all, len(specs))

			acctAll, err := repo.GetAllUtxosForAccount(ctx, acct)
			require.NoError(t, err)
			require.Len(t, acctAll, len(specs))

			spendable, err := repo.GetSpendableUtxosForAccount(ctx, acct, nil)
			require.NoError(t, err)
			require.Len(t, spendable, len(specs))

			bal, err := repo.GetBalanceForAccount(ctx, acct)
			require.NoError(t, err)
			require.Equal(t, domain.Balance{Unconfirmed: totalValue}, *bal[asset])

			// Direct lookup of each output returns the exact coin and proofs without mixing vout and vout+256.
			for i, sp := range specs {
				got, err := repo.GetUtxosByKey(ctx, []domain.UtxoKey{keys[i]})
				require.NoError(t, err)
				require.Len(t, got, 1)
				require.Equal(t, sp.vout, got[0].VOut)
				require.Equal(t, sp.value, got[0].Value)
				require.Equal(t, bytes.Repeat([]byte{sp.tag}, 64), got[0].RangeProof)
			}
			missing, err := repo.GetUtxosByKey(ctx, []domain.UtxoKey{
				{TxID: txid, VOut: 512},
				{TxID: txid, VOut: 513},
				{TxID: txid, VOut: 65537},
			})
			require.NoError(t, err)
			require.Empty(t, missing)

			// Confirm only vout=256 and vout=1; vout=0, vout=257, and vout=65536 stay unconfirmed.
			confirmedCount, err := repo.ConfirmUtxos(ctx, []domain.UtxoKey{
				{TxID: txid, VOut: 256},
				{TxID: txid, VOut: 1},
			}, domain.UtxoStatus{BlockHeight: 15, BlockTime: 1700000015, BlockHash: "b15"})
			require.NoError(t, err)
			require.Equal(t, 2, confirmedCount)

			got0, err := repo.GetUtxosByKey(ctx, []domain.UtxoKey{{TxID: txid, VOut: 0}})
			require.NoError(t, err)
			require.False(t, got0[0].IsConfirmed())
			got256, err := repo.GetUtxosByKey(ctx, []domain.UtxoKey{{TxID: txid, VOut: 256}})
			require.NoError(t, err)
			require.True(t, got256[0].IsConfirmed())

			bal, err = repo.GetBalanceForAccount(ctx, acct)
			require.NoError(t, err)
			require.Equal(t, domain.Balance{
				Confirmed:   2000 + 4000,
				Unconfirmed: 1000 + 8000 + 16000,
			}, *bal[asset])

			// Lock vout=0 (expired) and vout=257 (future expiry), then unlock.
			now := time.Now().Unix()
			lockedCount, err := repo.LockUtxos(
				ctx, []domain.UtxoKey{{TxID: txid, VOut: 0}}, now, now-10,
			)
			require.NoError(t, err)
			require.Equal(t, 1, lockedCount)
			lockedCount, err = repo.LockUtxos(
				ctx, []domain.UtxoKey{{TxID: txid, VOut: 257}}, now, now+3600,
			)
			require.NoError(t, err)
			require.Equal(t, 1, lockedCount)

			lockedCoins, err := repo.GetLockedUtxosForAccount(ctx, acct, nil)
			require.NoError(t, err)
			require.Len(t, lockedCoins, 2)

			bal, err = repo.GetBalanceForAccount(ctx, acct)
			require.NoError(t, err)
			require.Equal(t, domain.Balance{
				Confirmed:   2000 + 4000,
				Unconfirmed: 16000,
				Locked:      1000 + 8000,
			}, *bal[asset])

			// Unlocking both keys unlocks expired vout=0 while active vout=257 stays locked.
			unlockedCount, err := repo.UnlockUtxos(ctx, []domain.UtxoKey{
				{TxID: txid, VOut: 0},
				{TxID: txid, VOut: 257},
			})
			require.NoError(t, err)
			require.Equal(t, 2, unlockedCount)

			lockedCoins, err = repo.GetLockedUtxosForAccount(ctx, acct, nil)
			require.NoError(t, err)
			require.Len(t, lockedCoins, 1)
			require.Equal(t, uint32(257), lockedCoins[0].VOut)

			// Spend and confirm-spend vout=256 while vout=0 stays unspent.
			spendTx := fmt.Sprintf("%064x", 0x9999)
			spentCount, err := repo.SpendUtxos(ctx, []domain.UtxoKey{{TxID: txid, VOut: 256}}, spendTx)
			require.NoError(t, err)
			require.Equal(t, 1, spentCount)

			got0, err = repo.GetUtxosByKey(ctx, []domain.UtxoKey{{TxID: txid, VOut: 0}})
			require.NoError(t, err)
			require.False(t, got0[0].IsSpent())

			confSpentCount, err := repo.ConfirmSpendUtxos(ctx, []domain.UtxoKey{{TxID: txid, VOut: 256}}, domain.UtxoStatus{
				Txid:        spendTx,
				BlockHeight: 20,
				BlockTime:   1700000020,
				BlockHash:   "b20",
			})
			require.NoError(t, err)
			require.Equal(t, 1, confSpentCount)

			bal, err = repo.GetBalanceForAccount(ctx, acct)
			require.NoError(t, err)
			require.Equal(t, domain.Balance{
				Confirmed:   4000,
				Unconfirmed: 1000 + 16000,
				Locked:      8000,
			}, *bal[asset])

			// Rollback spend at height 20 with evicted spendTx restores vout=256 without disturbing vout=0 or vout=1.
			require.NoError(t, repo.RollbackUtxosForAccount(
				ctx, acct, 18, map[string]bool{spendTx: true}, map[string]bool{"b20": true},
			))
			bal, err = repo.GetBalanceForAccount(ctx, acct)
			require.NoError(t, err)
			require.Equal(t, domain.Balance{
				Confirmed:   2000 + 4000,
				Unconfirmed: 1000 + 16000,
				Locked:      8000,
			}, *bal[asset])

			// Delete account cleans up all five outputs.
			require.NoError(t, repo.DeleteUtxosForAccount(ctx, acct))
			bal, err = repo.GetBalanceForAccount(ctx, acct)
			require.NoError(t, err)
			require.Empty(t, bal)
			remaining, err := repo.GetAllUtxosForAccount(ctx, acct)
			require.NoError(t, err)
			require.Empty(t, remaining)
		})
	}
}
