package dbbadger

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/stretchr/testify/require"
)

func TestRollbackUtxosEvictedAndMempoolTransitions(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	rm, r := openRepo(t, dir)
	defer rm.Close()

	assetA := fmt.Sprintf("%064x", 0xa1)
	assetB := fmt.Sprintf("%064x", 0xb2)
	accounts := []string{"acct", "other"}

	// Coin 1: confirmed below fork (height 10), untouched.
	belowFork := testCoinWith("acct", assetA, 1000, 1)
	belowFork.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 10, BlockHash: "h10"}

	// Coin 2: confirmed in orphaned block 25, tx evicted -> must be deleted.
	evictedReceive := testCoinWith("acct", assetA, 2500, 2)
	evictedReceive.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 25, BlockHash: "h25-old"}

	// Coin 3: confirmed in orphaned block 26, tx stays in mempool -> must become unconfirmed.
	mempoolReceive := testCoinWith("acct", assetB, 4000, 3)
	mempoolReceive.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 26, BlockHash: "h26-old"}

	// Coin 4: confirmed at height 12, spent in orphaned block 27 by evicted tx -> restored spendable.
	evictedSpendTx := fmt.Sprintf("%064x", 0xe001)
	restoredCoin := testCoinWith("acct", assetA, 7000, 4)
	restoredCoin.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 12, BlockHash: "h12"}
	restoredCoin.SpentStatus = domain.UtxoStatus{Txid: evictedSpendTx, BlockHeight: 27, BlockHash: "h27-old"}
	restoredCoin.LockTimestamp = time.Now().Unix()
	restoredCoin.LockExpiryTimestamp = time.Now().Add(time.Hour).Unix()

	// Coin 5: confirmed at height 15, spent in orphaned block 28 by mempool tx -> stays unconfirmed spent.
	mempoolSpendTx := fmt.Sprintf("%064x", 0xe002)
	mempoolSpentCoin := testCoinWith("acct", assetA, 3300, 5)
	mempoolSpentCoin.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 15, BlockHash: "h15"}
	mempoolSpentCoin.SpentStatus = domain.UtxoStatus{Txid: mempoolSpendTx, BlockHeight: 28, BlockHash: "h28-old"}

	// Coin 6: confirmed in orphaned block 29 AND spent in orphaned block 30, creation tx evicted -> deleted without underflow.
	evictedAndSpent := testCoinWith("acct", assetB, 900, 6)
	evictedAndSpent.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 29, BlockHash: "h29-old"}
	evictedAndSpent.SpentStatus = domain.UtxoStatus{Txid: fmt.Sprintf("%064x", 0xe003), BlockHeight: 30, BlockHash: "h30-old"}

	// Coin 7: belongs to another account at height 25 -> must remain untouched.
	otherAcct := testCoinWith("other", assetA, 5500, 7)
	otherAcct.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 25, BlockHash: "h25-old"}

	_, err := r.AddUtxos(ctx, []*domain.Utxo{
		belowFork, evictedReceive, mempoolReceive, restoredCoin,
		mempoolSpentCoin, evictedAndSpent, otherAcct,
	})
	require.NoError(t, err)
	requireBalancesMatchFullScan(t, r, accounts, "initial")

	evicted := map[string]bool{
		evictedReceive.TxID:  true,
		evictedSpendTx:       true,
		evictedAndSpent.TxID: true,
		mempoolReceive.TxID:  false,
		mempoolSpendTx:       false,
	}

	require.NoError(t, r.RollbackUtxosForAccount(ctx, "acct", 20, evicted, nil))
	requireBalancesMatchFullScan(t, r, accounts, "after rollback")

	// Idempotent second rollback must not double-count restored coins or drift balances.
	require.NoError(t, r.RollbackUtxosForAccount(ctx, "acct", 20, evicted, nil))
	requireBalancesMatchFullScan(t, r, accounts, "after idempotent second rollback")

	// Verify exact state of every coin.
	got, err := r.GetUtxosByKey(ctx, []domain.UtxoKey{evictedReceive.Key(), evictedAndSpent.Key()})
	require.NoError(t, err)
	require.Empty(t, got, "evicted coins must be removed")

	gotMempool, err := r.GetUtxosByKey(ctx, []domain.UtxoKey{mempoolReceive.Key()})
	require.NoError(t, err)
	require.Len(t, gotMempool, 1)
	require.False(t, gotMempool[0].IsConfirmed(), "mempool coin must be unconfirmed")

	gotRestored, err := r.GetUtxosByKey(ctx, []domain.UtxoKey{restoredCoin.Key()})
	require.NoError(t, err)
	require.Len(t, gotRestored, 1)
	require.True(t, gotRestored[0].IsConfirmed())
	require.False(t, gotRestored[0].IsSpent(), "evicted spend must be reverted")
	require.False(t, gotRestored[0].IsLocked(), "restored coin lock must be cleared")

	gotMempoolSpent, err := r.GetUtxosByKey(ctx, []domain.UtxoKey{mempoolSpentCoin.Key()})
	require.NoError(t, err)
	require.Len(t, gotMempoolSpent, 1)
	require.True(t, gotMempoolSpent[0].IsSpent())
	require.False(t, gotMempoolSpent[0].IsConfirmedSpent())
	require.Equal(t, mempoolSpendTx, gotMempoolSpent[0].SpentStatus.Txid)

	// Spendable index must contain belowFork, mempoolReceive, and restoredCoin.
	spendable, err := r.GetSpendableUtxosForAccount(ctx, "acct", nil)
	require.NoError(t, err)
	require.Len(t, spendable, 3)

	// Materialized balances must reflect exact post-rollback values.
	bal, err := r.GetBalanceForAccount(ctx, "acct")
	require.NoError(t, err)
	require.Equal(t, domain.Balance{Confirmed: 8000, Unconfirmed: 0, Locked: 0}, *bal[assetA])
	require.Equal(t, domain.Balance{Confirmed: 0, Unconfirmed: 4000, Locked: 0}, *bal[assetB])

	// Re-confirming mempoolReceive on the new branch works cleanly.
	cnt, err := r.ConfirmUtxos(ctx, []domain.UtxoKey{mempoolReceive.Key()}, domain.UtxoStatus{
		BlockHeight: 27, BlockHash: "h27-new",
	})
	require.NoError(t, err)
	require.Equal(t, 1, cnt)
	requireBalancesMatchFullScan(t, r, accounts, "after re-confirm")

	// Other account was untouched.
	otherBal, err := r.GetBalanceForAccount(ctx, "other")
	require.NoError(t, err)
	require.Equal(t, uint64(5500), otherBal[assetA].Confirmed)
}

func TestRollbackUtxosMultiChunkAndHashCollisionAndReopen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	rm, r := openRepo(t, dir)
	defer func() {
		if rm != nil {
			rm.Close()
		}
	}()

	asset := fmt.Sprintf("%064x", 0xc3)
	const total = utxoWriteBatchSize + 64
	utxos := make([]*domain.Utxo, 0, total+2)
	evicted := make(map[string]bool)

	for i := 0; i < total; i++ {
		u := testCoinWith("bulk", asset, uint64(100+i), i)
		switch i % 3 {
		case 0:
			u.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 50, BlockHash: "h50-old"}
			evicted[u.TxID] = true
		case 1:
			u.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 50, BlockHash: "h50-old"}
		case 2:
			u.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 10, BlockHash: "h10"}
			spendTx := fmt.Sprintf("%064x", 0xf0000+i)
			u.SpentStatus = domain.UtxoStatus{Txid: spendTx, BlockHeight: 51, BlockHash: "h51-old"}
			evicted[spendTx] = true
		}
		utxos = append(utxos, u)
	}

	// Verify that a coin confirmed on a replacement active block hash is preserved
	// when orphanedBlockHashes lists only the orphaned block hashes.
	replacementCoin := testCoinWith("bulk", asset, 3333, total+10)
	replacementCoin.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 52, BlockHash: "h52-new"}
	utxos = append(utxos, replacementCoin)

	added, err := r.AddUtxos(ctx, utxos)
	require.NoError(t, err)
	require.Equal(t, len(utxos), added)
	requireBalancesMatchFullScan(t, r, []string{"bulk"}, "before multi-chunk rollback")

	orphanedBlocks := map[string]bool{
		"h50-old": true,
		"h51-old": true,
		"h52-new": false,
	}
	require.NoError(t, r.RollbackUtxosForAccount(ctx, "bulk", 20, evicted, orphanedBlocks))
	requireBalancesMatchFullScan(t, r, []string{"bulk"}, "after multi-chunk rollback")

	gotRepl, err := r.GetUtxosByKey(ctx, []domain.UtxoKey{replacementCoin.Key()})
	require.NoError(t, err)
	require.Len(t, gotRepl, 1)
	require.True(t, gotRepl[0].IsConfirmed(), "active replacement block coin must not be rolled back")
	require.Equal(t, "h52-new", gotRepl[0].ConfirmedStatus.BlockHash)

	rm.Close()
	rm, r = openRepo(t, dir)
	requireBalancesMatchFullScan(t, r, []string{"bulk"}, "after reopen")
}

func TestRollbackTransactionsForAccount(t *testing.T) {
	ctx := context.Background()
	rm, err := NewRepoManager("", nil)
	require.NoError(t, err)
	defer rm.Close()

	txRepo := rm.TransactionRepository()
	unconfCh := make(chan domain.TransactionEvent, 4)
	rm.RegisterHandlerForTxEvent(domain.TransactionUnconfirmed, func(ev domain.TransactionEvent) {
		unconfCh <- ev
	})

	txBelow := &domain.Transaction{
		TxID:        fmt.Sprintf("%064x", 1),
		TxHex:       "01",
		BlockHash:   "h10",
		BlockHeight: 10,
		BlockTime:   1000,
		Accounts:    map[string]struct{}{"acct": {}},
	}
	txEvicted := &domain.Transaction{
		TxID:        fmt.Sprintf("%064x", 2),
		TxHex:       "02",
		BlockHash:   "h25-old",
		BlockHeight: 25,
		BlockTime:   2500,
		Accounts:    map[string]struct{}{"acct": {}},
	}
	txMempool := &domain.Transaction{
		TxID:        fmt.Sprintf("%064x", 3),
		TxHex:       "03",
		BlockHash:   "h26-old",
		BlockHeight: 26,
		BlockTime:   2600,
		Accounts:    map[string]struct{}{"acct": {}},
	}
	txOther := &domain.Transaction{
		TxID:        fmt.Sprintf("%064x", 4),
		TxHex:       "04",
		BlockHash:   "h27-old",
		BlockHeight: 27,
		BlockTime:   2700,
		Accounts:    map[string]struct{}{"other": {}},
	}

	// Shared transaction already re-confirmed on replacement branch by another account.
	txReplacement := &domain.Transaction{
		TxID:        fmt.Sprintf("%064x", 5),
		TxHex:       "05",
		BlockHash:   "h25-new",
		BlockHeight: 25,
		BlockTime:   2550,
		Accounts:    map[string]struct{}{"acct": {}, "other": {}},
	}

	for _, tx := range []*domain.Transaction{txBelow, txEvicted, txMempool, txOther, txReplacement} {
		added, err := txRepo.AddTransaction(ctx, tx)
		require.NoError(t, err)
		require.True(t, added)
	}

	orphanedBlocks := map[string]bool{
		"h25-old": true,
		"h26-old": true,
		"h25-new": false,
	}
	err = txRepo.RollbackTransactionsForAccount(ctx, "acct", 20, map[string]bool{
		txEvicted.TxID:     true,
		txMempool.TxID:     false,
		txReplacement.TxID: true, // even if listed, active block hash must protect it
	}, orphanedBlocks)
	require.NoError(t, err)

	// Shared replacement-branch confirmation must remain intact.
	gotRepl, err := txRepo.GetTransaction(ctx, txReplacement.TxID)
	require.NoError(t, err)
	require.True(t, gotRepl.IsConfirmed())
	require.Equal(t, "h25-new", gotRepl.BlockHash)

	// Below-fork tx untouched.
	got, err := txRepo.GetTransaction(ctx, txBelow.TxID)
	require.NoError(t, err)
	require.Equal(t, uint64(10), got.BlockHeight)

	// Evicted tx deleted.
	_, err = txRepo.GetTransaction(ctx, txEvicted.TxID)
	require.Error(t, err)

	// Mempool tx unconfirmed and can be re-confirmed on new branch.
	got, err = txRepo.GetTransaction(ctx, txMempool.TxID)
	require.NoError(t, err)
	require.False(t, got.IsConfirmed())
	require.Equal(t, uint64(0), got.BlockHeight)
	require.Equal(t, int64(0), got.BlockTime)

	select {
	case ev := <-unconfCh:
		require.Equal(t, txMempool.TxID, ev.Transaction.TxID)
	case <-time.After(2 * time.Second):
		t.Fatal("expected TransactionUnconfirmed event")
	}

	confirmed, err := txRepo.ConfirmTransaction(ctx, txMempool.TxID, "h27-new", 27, 2700)
	require.NoError(t, err)
	require.True(t, confirmed)

	// Other account's tx untouched.
	got, err = txRepo.GetTransaction(ctx, txOther.TxID)
	require.NoError(t, err)
	require.Equal(t, uint64(27), got.BlockHeight)
}
