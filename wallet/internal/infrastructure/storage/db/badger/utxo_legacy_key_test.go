package dbbadger

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/dgraph-io/badger/v4"
	"github.com/stretchr/testify/require"
)

// plantLegacyUtxo writes `u` under the historical 1-byte-VOut BadgerHold key hash
// together with its unspent-coin index and materialized balance keys, matching an
// on-disk store produced prior to the 4-byte-VOut key hash fix.
func plantLegacyUtxo(t *testing.T, r *utxoRepository, u *domain.Utxo) string {
	t.Helper()
	legacyKey := legacyUtxoKeyHash(u.Key())
	require.NotEqual(t, legacyKey, u.Key().Hash(), "legacy 1-byte and 4-byte hashes must differ")
	require.NoError(t, r.store.Badger().Update(func(tx *badger.Txn) error {
		if err := r.store.TxInsert(tx, legacyKey, *u); err != nil {
			return err
		}
		if err := indexUtxo(tx, nil, u); err != nil {
			return err
		}
		return balanceUtxo(tx, nil, u)
	}))
	return legacyKey
}

func TestDirectKeyUpdateAndDeleteWithSameTxHighVOuts(t *testing.T) {
	ctx := context.Background()
	rm, r := openRepo(t, t.TempDir())
	defer rm.Close()

	txid := fmt.Sprintf("%064x", 0x7777)
	asset := fmt.Sprintf("%064x", 0x11)
	acct := "acct-high"
	accounts := []string{acct}

	u0 := &domain.Utxo{
		UtxoKey:     domain.UtxoKey{TxID: txid, VOut: 0},
		Value:       1000,
		Asset:       asset,
		Script:      []byte{0x00, 0x14, 1},
		AccountName: acct,
	}
	u256 := &domain.Utxo{
		UtxoKey:     domain.UtxoKey{TxID: txid, VOut: 256},
		Value:       2000,
		Asset:       asset,
		Script:      []byte{0x00, 0x14, 3},
		AccountName: acct,
	}
	u1 := &domain.Utxo{
		UtxoKey:     domain.UtxoKey{TxID: txid, VOut: 1},
		Value:       4000,
		Asset:       asset,
		Script:      []byte{0x00, 0x14, 1},
		AccountName: acct,
	}
	u257 := &domain.Utxo{
		UtxoKey:     domain.UtxoKey{TxID: txid, VOut: 257},
		Value:       8000,
		Asset:       asset,
		Script:      []byte{0x00, 0x14, 3},
		AccountName: acct,
	}
	u65536 := &domain.Utxo{
		UtxoKey:     domain.UtxoKey{TxID: txid, VOut: 65536},
		Value:       16000,
		Asset:       asset,
		Script:      []byte{0x00, 0x14, 2},
		AccountName: acct,
	}

	added, err := r.AddUtxos(ctx, []*domain.Utxo{u0, u256, u1, u257, u65536})
	require.NoError(t, err)
	require.Equal(t, 5, added)
	requireReadsMatchScan(t, r, accounts, "after initial high-vout add")

	// Direct updateUtxo on vout=256 confirms and locks it without touching vout=0.
	updated256 := *u256
	updated256.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 12, BlockHash: "h12"}
	updated256.LockTimestamp = time.Now().Unix()
	updated256.LockExpiryTimestamp = time.Now().Add(time.Hour).Unix()
	require.NoError(t, r.updateUtxo(ctx, &updated256))
	requireReadsMatchScan(t, r, accounts, "after updateUtxo on vout=256")

	got, err := r.GetUtxosByKey(ctx, []domain.UtxoKey{u0.Key(), u256.Key()})
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.False(t, got[0].IsConfirmed())
	require.False(t, got[0].IsLocked())
	require.True(t, got[1].IsConfirmed())
	require.True(t, got[1].IsLocked())

	// Direct deleteUtxo on absent vout=512 is a no-op and leaves vout=0 and vout=256 intact.
	deleted, err := r.deleteUtxo(ctx, domain.UtxoKey{TxID: txid, VOut: 512})
	require.NoError(t, err)
	require.False(t, deleted)
	requireReadsMatchScan(t, r, accounts, "after deleteUtxo on absent vout=512")

	// Direct deleteUtxo on vout=256 removes only vout=256 and keeps vout=0, vout=1, vout=257, vout=65536.
	deleted, err = r.deleteUtxo(ctx, u256.Key())
	require.NoError(t, err)
	require.True(t, deleted)
	requireReadsMatchScan(t, r, accounts, "after deleteUtxo on vout=256")

	gotAfterDel, err := r.GetUtxosByKey(ctx, []domain.UtxoKey{u0.Key(), u256.Key(), u1.Key(), u257.Key(), u65536.Key()})
	require.NoError(t, err)
	require.Len(t, gotAfterDel, 4)

	bal, err := r.GetBalanceForAccount(ctx, acct)
	require.NoError(t, err)
	require.Equal(t, domain.Balance{Unconfirmed: 1000 + 4000 + 8000 + 16000}, *bal[asset])
}

func TestLegacyOneByteVOutUpgradeCompatibility(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	rm, r := openRepo(t, dir)
	defer func() {
		if rm != nil {
			rm.Close()
		}
	}()

	txA := fmt.Sprintf("%064x", 0xa001)
	txB := fmt.Sprintf("%064x", 0xb002)
	txC := fmt.Sprintf("%064x", 0xc003)
	txD := fmt.Sprintf("%064x", 0xd004)
	asset := fmt.Sprintf("%064x", 0x99)
	acct := "upgraded"
	accounts := []string{acct}

	proof0 := bytes.Repeat([]byte{0x5a}, 128)
	surj0 := bytes.Repeat([]byte{0xa5}, 64)
	legacyA0 := &domain.Utxo{
		UtxoKey:         domain.UtxoKey{TxID: txA, VOut: 0},
		Value:           1100,
		Asset:           asset,
		Script:          []byte{0x00, 0x14, 1},
		RangeProof:      proof0,
		SurjectionProof: surj0,
		AccountName:     acct,
	}
	legacyA1 := &domain.Utxo{
		UtxoKey:     domain.UtxoKey{TxID: txA, VOut: 1},
		Value:       2200,
		Asset:       asset,
		Script:      []byte{0x00, 0x14, 3},
		AccountName: acct,
	}
	legacyB5 := &domain.Utxo{
		UtxoKey:     domain.UtxoKey{TxID: txB, VOut: 5},
		Value:       3300,
		Asset:       asset,
		Script:      []byte{0x00, 0x14, 1},
		AccountName: acct,
	}
	legacyC7 := &domain.Utxo{
		UtxoKey:         domain.UtxoKey{TxID: txC, VOut: 7},
		Value:           4400,
		Asset:           asset,
		Script:          []byte{0x00, 0x14, 3},
		AccountName:     acct,
		ConfirmedStatus: domain.UtxoStatus{BlockHeight: 30, BlockHash: "h30-old"},
	}
	// Pre-existing legacy coin whose VOut >= 256 was stored under byte(256) == 0.
	legacyD256 := &domain.Utxo{
		UtxoKey:     domain.UtxoKey{TxID: txD, VOut: 256},
		Value:       5500,
		Asset:       asset,
		Script:      []byte{0x00, 0x14, 1},
		AccountName: acct,
	}

	legacyKeyA0 := plantLegacyUtxo(t, r, legacyA0)
	plantLegacyUtxo(t, r, legacyA1)
	plantLegacyUtxo(t, r, legacyB5)
	plantLegacyUtxo(t, r, legacyC7)
	plantLegacyUtxo(t, r, legacyD256)

	// Reopen DB via NewRepoManager as on daemon upgrade.
	rm.Close()
	rm, r = openRepo(t, dir)
	requireReadsMatchScan(t, r, accounts, "immediately after reopening legacy store")

	// 1. Reading pre-existing legacy rows works and preserves proofs; colliding absent vout=256 is NOT returned.
	gotA0, err := r.GetUtxosByKey(ctx, []domain.UtxoKey{legacyA0.Key()})
	require.NoError(t, err)
	require.Len(t, gotA0, 1)
	require.Equal(t, uint64(1100), gotA0[0].Value)
	require.Equal(t, proof0, gotA0[0].RangeProof)
	require.Equal(t, surj0, gotA0[0].SurjectionProof)

	gotD256, err := r.GetUtxosByKey(ctx, []domain.UtxoKey{legacyD256.Key()})
	require.NoError(t, err)
	require.Len(t, gotD256, 1)
	require.Equal(t, uint32(256), gotD256[0].VOut)

	absentCollisions, err := r.GetUtxosByKey(ctx, []domain.UtxoKey{
		{TxID: txA, VOut: 256},
		{TxID: txA, VOut: 257},
		{TxID: txD, VOut: 0},
	})
	require.NoError(t, err)
	require.Empty(t, absentCollisions, "legacy row must never be returned for a colliding vout +/- 256")

	// Operations targeting absent (txA, 256) must be no-ops and leave legacy (txA, 0) untouched.
	cnt, err := r.ConfirmUtxos(ctx, []domain.UtxoKey{{TxID: txA, VOut: 256}}, domain.UtxoStatus{BlockHeight: 9, BlockHash: "h9"})
	require.NoError(t, err)
	require.Zero(t, cnt)
	deleted, err := r.deleteUtxo(ctx, domain.UtxoKey{TxID: txA, VOut: 256})
	require.NoError(t, err)
	require.False(t, deleted)

	// 2. Re-inserting an existing legacy row is deduplicated; inserting vout=256/257/65536 of the
	// same txA (and vout=0 of txD) stores all new coins without overwriting or colliding with legacy rows.
	newA256 := &domain.Utxo{
		UtxoKey:     domain.UtxoKey{TxID: txA, VOut: 256},
		Value:       10000,
		Asset:       asset,
		Script:      []byte{0x00, 0x14, 1},
		AccountName: acct,
	}
	newA257 := &domain.Utxo{
		UtxoKey:     domain.UtxoKey{TxID: txA, VOut: 257},
		Value:       20000,
		Asset:       asset,
		Script:      []byte{0x00, 0x14, 3},
		AccountName: acct,
	}
	newA65536 := &domain.Utxo{
		UtxoKey:     domain.UtxoKey{TxID: txA, VOut: 65536},
		Value:       40000,
		Asset:       asset,
		Script:      []byte{0x00, 0x14, 1},
		AccountName: acct,
	}
	newD0 := &domain.Utxo{
		UtxoKey:     domain.UtxoKey{TxID: txD, VOut: 0},
		Value:       500,
		Asset:       asset,
		Script:      []byte{0x00, 0x14, 3},
		AccountName: acct,
	}

	added, err := r.AddUtxos(ctx, []*domain.Utxo{legacyA0, legacyD256, newA256, newA257, newA65536, newD0})
	require.NoError(t, err)
	require.Equal(t, 4, added, "pre-existing legacy rows must be skipped while colliding vout siblings are inserted")
	requireReadsMatchScan(t, r, accounts, "after inserting vout+256 siblings beside legacy rows")

	// Verify legacyA0 still resides under legacyKeyA0 and newA256 resides under newA256.Key().Hash().
	var rawLegacy domain.Utxo
	require.NoError(t, r.store.Get(legacyKeyA0, &rawLegacy))
	require.Equal(t, uint32(0), rawLegacy.VOut)
	var rawNew domain.Utxo
	require.NoError(t, r.store.Get(newA256.Key().Hash(), &rawNew))
	require.Equal(t, uint32(256), rawNew.VOut)

	// 3. Confirm, lock, read locked, and unlock legacyA0 while newA256 coexists in the same tx.
	cnt, err = r.ConfirmUtxos(ctx, []domain.UtxoKey{legacyA0.Key()}, domain.UtxoStatus{
		BlockHeight: 11, BlockHash: "h11",
	})
	require.NoError(t, err)
	require.Equal(t, 1, cnt)
	requireReadsMatchScan(t, r, accounts, "after confirming legacyA0")

	now := time.Now().Unix()
	cnt, err = r.LockUtxos(ctx, []domain.UtxoKey{legacyA0.Key()}, now, now-5)
	require.NoError(t, err)
	require.Equal(t, 1, cnt)
	lockedList, err := r.GetLockedUtxosForAccount(ctx, acct, nil)
	require.NoError(t, err)
	require.Len(t, lockedList, 1)
	require.Equal(t, legacyA0.Key(), lockedList[0].Key())
	requireReadsMatchScan(t, r, accounts, "after locking legacyA0")

	cnt, err = r.UnlockUtxos(ctx, []domain.UtxoKey{legacyA0.Key()})
	require.NoError(t, err)
	require.Equal(t, 1, cnt)
	requireReadsMatchScan(t, r, accounts, "after unlocking legacyA0")

	// 4. Spend and confirm-spend legacyA1 while newA257 in the same tx remains spendable.
	spendTx := fmt.Sprintf("%064x", 0xeeee)
	cnt, err = r.SpendUtxos(ctx, []domain.UtxoKey{legacyA1.Key()}, spendTx)
	require.NoError(t, err)
	require.Equal(t, 1, cnt)
	cnt, err = r.ConfirmSpendUtxos(ctx, []domain.UtxoKey{legacyA1.Key()}, domain.UtxoStatus{
		Txid: spendTx, BlockHeight: 14, BlockHash: "h14",
	})
	require.NoError(t, err)
	require.Equal(t, 1, cnt)
	gotA257, err := r.GetUtxosByKey(ctx, []domain.UtxoKey{newA257.Key()})
	require.NoError(t, err)
	require.Len(t, gotA257, 1)
	require.False(t, gotA257[0].IsSpent())
	requireReadsMatchScan(t, r, accounts, "after spending legacyA1")

	// 5. Update legacyB5 via updateUtxo, then delete it via deleteUtxo, then re-insert under new key.
	updatedB5 := *legacyB5
	updatedB5.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 16, BlockHash: "h16"}
	require.NoError(t, r.updateUtxo(ctx, &updatedB5))
	requireReadsMatchScan(t, r, accounts, "after updateUtxo on legacyB5")

	deleted, err = r.deleteUtxo(ctx, legacyB5.Key())
	require.NoError(t, err)
	require.True(t, deleted)
	gotB5, err := r.GetUtxosByKey(ctx, []domain.UtxoKey{legacyB5.Key()})
	require.NoError(t, err)
	require.Empty(t, gotB5)
	requireReadsMatchScan(t, r, accounts, "after deleteUtxo on legacyB5")

	addedB5, err := r.AddUtxos(ctx, []*domain.Utxo{legacyB5})
	require.NoError(t, err)
	require.Equal(t, 1, addedB5)
	requireReadsMatchScan(t, r, accounts, "after re-adding deleted legacyB5 under 4-byte key")

	// 6. Reorg rollback evicting legacyC7 deletes the legacy row cleanly.
	require.NoError(t, r.RollbackUtxosForAccount(
		ctx, acct, 20, map[string]bool{txC: true}, map[string]bool{"h30-old": true},
	))
	gotC7, err := r.GetUtxosByKey(ctx, []domain.UtxoKey{legacyC7.Key()})
	require.NoError(t, err)
	require.Empty(t, gotC7)
	requireReadsMatchScan(t, r, accounts, "after rollback eviction of legacyC7")

	// 7. Rebuilding balances from _acctUtxo: (via accountCoinAt) and full index rebuild both preserve mixed legacy+new store.
	require.NoError(t, r.store.Badger().DropPrefix(accountBalanceMarker, accountBalancePrefix))
	rm.Close()
	rm, r = openRepo(t, dir)
	requireReadsMatchScan(t, r, accounts, "after balance rebuild over mixed legacy and 4-byte keys")
	rm.Close()

	SetRebuildAccountIndex(true)
	defer SetRebuildAccountIndex(false)
	rm, r = openRepo(t, dir)
	requireReadsMatchScan(t, r, accounts, "after full index rebuild over mixed legacy and 4-byte keys")

	// 8. DeleteUtxosForAccount removes all remaining legacy and 4-byte-keyed records.
	require.NoError(t, r.DeleteUtxosForAccount(ctx, acct))
	requireReadsMatchScan(t, r, accounts, "after DeleteUtxosForAccount")
	allLeft, err := r.GetAllUtxos(ctx)
	require.NoError(t, err)
	require.Empty(t, allLeft)
}

func TestAbsentCollidingLegacyVOut256DoesNotScanStore(t *testing.T) {
	ctx := context.Background()
	rm, r := openRepo(t, t.TempDir())
	defer rm.Close()

	asset := fmt.Sprintf("%064x", 1)
	const n = 3000
	for i := 0; i < n; i++ {
		plantLegacyUtxo(t, r, &domain.Utxo{
			UtxoKey:     domain.UtxoKey{TxID: fmt.Sprintf("%064x", i+1), VOut: 0},
			Value:       1000,
			Asset:       asset,
			Script:      []byte{0x00, 0x14},
			AccountName: "legacy-bulk",
		})
	}

	start := time.Now()
	for i := 0; i < n; i++ {
		collidingAbsent := domain.UtxoKey{TxID: fmt.Sprintf("%064x", i+1), VOut: 256}
		got, err := r.GetUtxosByKey(ctx, []domain.UtxoKey{collidingAbsent})
		require.NoError(t, err)
		require.Empty(t, got)

		c, err := r.SpendUtxos(ctx, []domain.UtxoKey{collidingAbsent}, fmt.Sprintf("%064x", 900000+i))
		require.NoError(t, err)
		require.Zero(t, c)
	}
	took := time.Since(start)
	t.Logf("%d lookups and spends of absent vout=256 colliding with legacy vout=0 rows finished in %s", n, took)
	require.Less(t, took, 10*time.Second)

	bal, err := r.GetBalanceForAccount(ctx, "legacy-bulk")
	require.NoError(t, err)
	require.Equal(t, uint64(n*1000), bal[asset].Unconfirmed)
}

func TestLegacyAndCurrentUtxoCaseInsensitiveTxIDDeduplicationAndSpend(t *testing.T) {
	ctx := context.Background()
	rm, r := openRepo(t, t.TempDir())
	defer rm.Close()

	txLower := "0123456789abcdeffedcba98765432100123456789abcdeffedcba9876543210"
	txUpper := strings.ToUpper(txLower)
	txMixed := strings.ToUpper(txLower[:32]) + txLower[32:]
	require.NotEqual(t, txLower, txUpper)
	require.NotEqual(t, txLower, txMixed)
	require.NotEqual(t, txUpper, txMixed)

	asset := fmt.Sprintf("%064x", 0x77)
	acct := "legacy-case"
	accounts := []string{acct}

	legacyCoin := &domain.Utxo{
		UtxoKey:     domain.UtxoKey{TxID: txLower, VOut: 3},
		Value:       4200,
		Asset:       asset,
		Script:      []byte{0x00, 0x14, 0x09},
		AccountName: acct,
	}
	plantLegacyUtxo(t, r, legacyCoin)
	requireReadsMatchScan(t, r, accounts, "after planting lowercase legacy coin")

	// Re-adding the legacy coin with uppercase and mixed-case TxID must deduplicate
	// without inserting a second row under the 4-byte key or double-counting balance.
	upperDup := *legacyCoin
	upperDup.TxID = txUpper
	mixedDup := *legacyCoin
	mixedDup.TxID = txMixed

	added, err := r.AddUtxos(ctx, []*domain.Utxo{&upperDup, &mixedDup})
	require.NoError(t, err)
	require.Zero(t, added, "differently-cased re-delivery of legacy outpoint must deduplicate")

	all, err := r.GetAllUtxos(ctx)
	require.NoError(t, err)
	require.Len(t, all, 1, "store must hold exactly one UTXO row")

	bal, err := r.GetBalanceForAccount(ctx, acct)
	require.NoError(t, err)
	require.Equal(t, domain.Balance{Unconfirmed: 4200}, *bal[asset], "balance must remain unchanged")
	requireReadsMatchScan(t, r, accounts, "after uppercase and mixed-case re-add of legacy coin")

	// Direct key reads and accountCoinAt resolve uppercase and mixed-case TxIDs,
	// while still rejecting colliding VOut + 256.
	for _, qTx := range []string{txLower, txUpper, txMixed} {
		got, err := r.GetUtxosByKey(ctx, []domain.UtxoKey{{TxID: qTx, VOut: 3}})
		require.NoError(t, err)
		require.Len(t, got, 1)
		require.Equal(t, uint64(4200), got[0].Value)

		absent, err := r.GetUtxosByKey(ctx, []domain.UtxoKey{{TxID: qTx, VOut: 3 + 256}})
		require.NoError(t, err)
		require.Empty(t, absent)

		require.NoError(t, r.store.Badger().View(func(tx *badger.Txn) error {
			coin, err := r.accountCoinAt(ctx, tx, domain.UtxoKey{TxID: qTx, VOut: 3})
			if err != nil {
				return err
			}
			require.NotNil(t, coin)
			require.Equal(t, uint64(4200), coin.Value)
			return nil
		}))
	}

	// Spending (and confirm-spending) the legacy coin cleans up the unspent index and balance cleanly.
	spendTx := fmt.Sprintf("%064x", 0xbeef)
	spent, err := r.SpendUtxos(ctx, []domain.UtxoKey{{TxID: txUpper, VOut: 3}}, spendTx)
	require.NoError(t, err)
	require.Equal(t, 1, spent)

	spendable, err := r.GetSpendableUtxosForAccount(ctx, acct, nil)
	require.NoError(t, err)
	require.Empty(t, spendable)

	bal, err = r.GetBalanceForAccount(ctx, acct)
	require.NoError(t, err)
	require.Empty(t, bal)
	requireReadsMatchScan(t, r, accounts, "after spending legacy coin with uppercase TxID")

	confirmedSpent, err := r.ConfirmSpendUtxos(ctx, []domain.UtxoKey{{TxID: txMixed, VOut: 3}}, domain.UtxoStatus{
		Txid: spendTx, BlockHeight: 21, BlockHash: "h21",
	})
	require.NoError(t, err)
	require.Equal(t, 1, confirmedSpent)

	gotSpent, err := r.GetUtxosByKey(ctx, []domain.UtxoKey{{TxID: txLower, VOut: 3}})
	require.NoError(t, err)
	require.Len(t, gotSpent, 1)
	require.True(t, gotSpent[0].IsConfirmedSpent())
	requireReadsMatchScan(t, r, accounts, "after confirm-spending legacy coin with mixed-case TxID")

	// Current 4-byte-keyed coins also match case-insensitively across reads, updates, spends, and deletes.
	currentCoin := &domain.Utxo{
		UtxoKey:     domain.UtxoKey{TxID: txLower, VOut: 259},
		Value:       7100,
		Asset:       asset,
		Script:      []byte{0x00, 0x14, 0x0a},
		AccountName: acct,
	}
	added, err = r.AddUtxos(ctx, []*domain.Utxo{currentCoin})
	require.NoError(t, err)
	require.Equal(t, 1, added)

	currentUpper := *currentCoin
	currentUpper.TxID = txUpper
	added, err = r.AddUtxos(ctx, []*domain.Utxo{&currentUpper})
	require.NoError(t, err)
	require.Zero(t, added)

	// updateUtxo with differently-cased TxID replaces the unspent-index key without leaving duplicates.
	updatedMixed := *currentCoin
	updatedMixed.TxID = txMixed
	updatedMixed.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 22, BlockHash: "h22"}
	require.NoError(t, r.updateUtxo(ctx, &updatedMixed))
	requireReadsMatchScan(t, r, accounts, "after updateUtxo with mixed-case TxID on 4-byte coin")

	deleted, err := r.deleteUtxo(ctx, domain.UtxoKey{TxID: txUpper, VOut: 259})
	require.NoError(t, err)
	require.True(t, deleted)
	requireReadsMatchScan(t, r, accounts, "after deleteUtxo with uppercase TxID on 4-byte coin")
}

func TestDeleteUtxoResetsDeletedFlagAcrossConflictRetries(t *testing.T) {
	ctx := context.Background()
	rm, r := openRepo(t, t.TempDir())
	defer rm.Close()

	asset := fmt.Sprintf("%064x", 0x33)
	acct := "del-race"

	for round := 0; round < 40; round++ {
		u := &domain.Utxo{
			UtxoKey:     domain.UtxoKey{TxID: fmt.Sprintf("%064x", 0x5000+round), VOut: 1},
			Value:       1500,
			Asset:       asset,
			Script:      []byte{0x00, 0x14, 0x01},
			AccountName: acct,
		}
		added, err := r.AddUtxos(ctx, []*domain.Utxo{u})
		require.NoError(t, err)
		require.Equal(t, 1, added)

		start := make(chan struct{})
		var wg sync.WaitGroup
		var repoDeleted, extDeleted bool
		var repoErr, extErr error

		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			repoDeleted, repoErr = r.deleteUtxo(ctx, u.Key())
		}()
		go func() {
			defer wg.Done()
			<-start
			for attempt := 0; attempt < 10; attempt++ {
				extDeleted = false
				extErr = r.store.Badger().Update(func(tx *badger.Txn) error {
					found, storageKey, err := r.storedUtxoTx(tx, u.Key())
					if err != nil || found == nil {
						return err
					}
					if err := r.deleteStoredUtxoTx(tx, storageKey, found); err != nil {
						return err
					}
					extDeleted = true
					return nil
				})
				if !errors.Is(extErr, badger.ErrConflict) {
					break
				}
			}
		}()
		close(start)
		wg.Wait()

		require.NoError(t, repoErr)
		require.NoError(t, extErr)
		require.NotEqual(t, repoDeleted, extDeleted, "round %d: exactly one concurrent delete must report true", round)
	}
	requireReadsMatchScan(t, r, []string{acct}, "after concurrent delete rounds")
}
