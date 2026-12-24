package dbbadger

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand"
	"sync"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/dgraph-io/badger/v4"
	"github.com/stretchr/testify/require"
)

func fullScanAllBalances(t *testing.T, r *utxoRepository) map[string]map[string]domain.Balance {
	t.Helper()
	all, err := r.GetAllUtxos(context.Background())
	require.NoError(t, err)
	out := make(map[string]map[string]domain.Balance)
	for _, u := range all {
		if u.IsSpent() {
			continue
		}
		acctMap := out[u.AccountName]
		if acctMap == nil {
			acctMap = make(map[string]domain.Balance)
			out[u.AccountName] = acctMap
		}
		b := acctMap[u.Asset]
		b.AddUtxo(u)
		acctMap[u.Asset] = b
	}
	return out
}

func requireBalancesMatchFullScan(t *testing.T, r *utxoRepository, accounts []string, step string) {
	t.Helper()
	ctx := context.Background()
	allWant := fullScanAllBalances(t, r)
	for _, account := range accounts {
		want := allWant[account]
		got, err := r.GetBalanceForAccount(ctx, account)
		require.NoError(t, err, "%s: account %q", step, account)
		require.Len(t, got, len(want), "%s: account %q asset count mismatch (got=%v want=%v)", step, account, got, want)
		for asset, wb := range want {
			gb, ok := got[asset]
			require.True(t, ok, "%s: account %q missing asset %q", step, account, asset)
			require.Equal(t, wb, *gb, "%s: account %q asset %q", step, account, asset)
		}
	}
}

func testCoinWith(account, asset string, value uint64, seq int) *domain.Utxo {
	h := sha256.Sum256([]byte(fmt.Sprintf("bal/%s/%s/%d", account, asset, seq)))
	return &domain.Utxo{
		UtxoKey:     domain.UtxoKey{TxID: hex.EncodeToString(h[:]), VOut: uint32(seq % 8)},
		Value:       value,
		Asset:       asset,
		Script:      []byte{0x00, 0x14, byte(seq % 7)},
		AccountName: account,
	}
}

// Randomized differential test: every state transition (add, confirm, lock with past and
// future expiries, unlock, spend, direct confirm-spend, reorg rollback via updateUtxo,
// account delete, and DB reopen) keeps GetBalanceForAccount identical to a full-store scan.
func TestBalanceDifferentialMatchesFullScan(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	rm, r := openRepo(t, dir)
	defer func() {
		if rm != nil {
			rm.Close()
		}
	}()

	rng := rand.New(rand.NewSource(180))
	accounts := []string{"a", "b", "ab", "c", "a\x00b", ""}
	assets := []string{
		fmt.Sprintf("%064x", 1),
		fmt.Sprintf("%064x", 2),
		fmt.Sprintf("%064x", 3),
		fmt.Sprintf("%064x", 4),
	}

	var held []domain.UtxoKey
	nextSeq := 0
	pick := func(n int) []domain.UtxoKey {
		if len(held) == 0 {
			return nil
		}
		keys := make([]domain.UtxoKey, 0, n)
		for i := 0; i < n; i++ {
			keys = append(keys, held[rng.Intn(len(held))])
		}
		return keys
	}

	for step := 0; step < 600; step++ {
		var what string
		switch op := rng.Intn(26); {
		case op < 6:
			what = "add"
			batchLen := 1 + rng.Intn(6)
			utxos := make([]*domain.Utxo, 0, batchLen+1)
			for i := 0; i < batchLen; i++ {
				acct := accounts[rng.Intn(len(accounts))]
				asset := assets[rng.Intn(len(assets))]
				var val uint64
				switch rng.Intn(6) {
				case 0:
					val = 0 // zero-value coin keeps asset in balance map until spent
				case 1:
					val = 1
				default:
					val = uint64(10 + rng.Intn(100000))
				}
				u := testCoinWith(acct, asset, val, nextSeq)
				nextSeq++
				switch rng.Intn(10) {
				case 0:
					u.SpentStatus = domain.UtxoStatus{Txid: fmt.Sprintf("%064x", step+1)}
				case 1:
					u.ConfirmedStatus = domain.UtxoStatus{BlockHeight: uint64(10 + step), BlockHash: "bb"}
				case 2:
					u.LockTimestamp = time.Now().Unix()
					u.LockExpiryTimestamp = time.Now().Add(time.Hour).Unix()
				case 3:
					u.ConfirmedStatus = domain.UtxoStatus{BlockHeight: uint64(10 + step), BlockHash: "bb"}
					u.LockTimestamp = time.Now().Unix()
					u.LockExpiryTimestamp = time.Now().Add(-time.Minute).Unix()
				}
				utxos = append(utxos, u)
				held = append(held, u.Key())
			}
			if rng.Intn(3) == 0 && len(utxos) > 0 {
				utxos = append(utxos, utxos[0]) // duplicate within batch
			}
			_, err := r.AddUtxos(ctx, utxos)
			require.NoError(t, err)

		case op < 10:
			what = "confirm"
			keys := pick(3)
			if len(keys) > 0 && rng.Intn(3) == 0 {
				keys = append(keys, keys[0]) // duplicate key in batch
			}
			_, err := r.ConfirmUtxos(ctx, keys, domain.UtxoStatus{BlockHeight: uint64(100 + step), BlockHash: "cc"})
			require.NoError(t, err)

		case op < 13:
			what = "lock_expired"
			// Lock with past expiry so subsequent UnlockUtxos will unlock.
			_, err := r.LockUtxos(ctx, pick(3), time.Now().Unix(), time.Now().Add(-time.Minute).Unix())
			require.NoError(t, err)

		case op < 16:
			what = "lock_active"
			// Lock with future expiry so subsequent UnlockUtxos must leave it locked.
			ts := time.Now().Unix()
			if rng.Intn(5) == 0 {
				ts = 0 // timestamp <= 0 must not lock the coin
			}
			_, err := r.LockUtxos(ctx, pick(3), ts, time.Now().Add(time.Hour).Unix())
			require.NoError(t, err)

		case op < 19:
			what = "unlock"
			_, err := r.UnlockUtxos(ctx, pick(4))
			require.NoError(t, err)

		case op < 21:
			what = "spend"
			_, err := r.SpendUtxos(ctx, pick(3), fmt.Sprintf("%064x", 10000+step))
			require.NoError(t, err)

		case op < 23:
			what = "confirm_spend"
			_, err := r.ConfirmSpendUtxos(ctx, pick(3), domain.UtxoStatus{
				Txid:        fmt.Sprintf("%064x", 20000+step),
				BlockHeight: uint64(200 + step),
				BlockHash:   "dd",
			})
			require.NoError(t, err)

		case op < 24:
			what = "reorg_rollback"
			if keys := pick(1); len(keys) == 1 {
				u, err := r.utxoAt(ctx, keys[0])
				require.NoError(t, err)
				if u != nil {
					// Simulate reorg unconfirm or spend rollback via updateUtxo.
					if u.IsSpent() {
						u.SpentStatus = domain.UtxoStatus{}
					} else if u.IsConfirmed() {
						u.ConfirmedStatus = domain.UtxoStatus{}
					} else {
						u.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 55, BlockHash: "reorg"}
					}
					require.NoError(t, r.updateUtxo(ctx, u))
				}
			}

		case op < 25:
			what = "missing_key"
			missing := domain.UtxoKey{TxID: fmt.Sprintf("%064x", 1<<45+step), VOut: 9}
			_, err := r.SpendUtxos(ctx, []domain.UtxoKey{missing}, fmt.Sprintf("%064x", step+1))
			require.NoError(t, err)

		default:
			what = "delete_account"
			acct := accounts[rng.Intn(len(accounts))]
			require.NoError(t, r.DeleteUtxosForAccount(ctx, acct))
		}

		requireBalancesMatchFullScan(t, r, accounts, fmt.Sprintf("step %d (%s)", step, what))

		if (step+1)%150 == 0 {
			rm.Close()
			rm, r = openRepo(t, dir)
			requireBalancesMatchFullScan(t, r, accounts, fmt.Sprintf("after reopen at step %d", step))
		}
	}
}

// Explicit lock-expiry semantics: UnlockUtxos before expiry leaves the coin in Locked;
// UnlockUtxos after expiry moves it back to Confirmed or Unconfirmed; ConfirmSpendUtxos
// on a locked coin followed by UnlockUtxos does not drift the balance.
func TestBalanceLockExpiryTransitions(t *testing.T) {
	ctx := context.Background()
	rm, r := openRepo(t, t.TempDir())
	defer rm.Close()

	asset := fmt.Sprintf("%064x", 9)
	unconf := testCoinWith("acct", asset, 500, 1)
	conf := testCoinWith("acct", asset, 700, 2)
	conf.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 10, BlockHash: "aa"}
	directSpend := testCoinWith("acct", asset, 300, 3)
	directSpend.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 11, BlockHash: "bb"}

	_, err := r.AddUtxos(ctx, []*domain.Utxo{unconf, conf, directSpend})
	require.NoError(t, err)

	// Lock all three with a future expiry.
	now := time.Now().Unix()
	future := time.Now().Add(time.Hour).Unix()
	_, err = r.LockUtxos(ctx, []domain.UtxoKey{unconf.Key(), conf.Key(), directSpend.Key()}, now, future)
	require.NoError(t, err)

	bal, err := r.GetBalanceForAccount(ctx, "acct")
	require.NoError(t, err)
	require.Equal(t, domain.Balance{Locked: 1500}, *bal[asset])

	// UnlockUtxos before expiry must leave all coins locked (balance unchanged).
	_, err = r.UnlockUtxos(ctx, []domain.UtxoKey{unconf.Key(), conf.Key()})
	require.NoError(t, err)
	bal, err = r.GetBalanceForAccount(ctx, "acct")
	require.NoError(t, err)
	require.Equal(t, domain.Balance{Locked: 1500}, *bal[asset])
	requireBalancesMatchFullScan(t, r, []string{"acct"}, "unlock before expiry")

	// Confirm the locked unconfirmed coin: remains in Locked while locked.
	_, err = r.ConfirmUtxos(ctx, []domain.UtxoKey{unconf.Key()}, domain.UtxoStatus{BlockHeight: 12, BlockHash: "cc"})
	require.NoError(t, err)
	bal, err = r.GetBalanceForAccount(ctx, "acct")
	require.NoError(t, err)
	require.Equal(t, domain.Balance{Locked: 1500}, *bal[asset])

	// Direct ConfirmSpendUtxos on a locked coin removes it from Locked without clearing LockTimestamp;
	// a later UnlockUtxos on that spent coin must be a no-op for the balance.
	_, err = r.ConfirmSpendUtxos(ctx, []domain.UtxoKey{directSpend.Key()}, domain.UtxoStatus{
		Txid:        fmt.Sprintf("%064x", 77),
		BlockHeight: 13,
		BlockHash:   "dd",
	})
	require.NoError(t, err)
	bal, err = r.GetBalanceForAccount(ctx, "acct")
	require.NoError(t, err)
	require.Equal(t, domain.Balance{Locked: 1200}, *bal[asset])

	// Force past expiry on the locked coins via updateUtxo (simulating time passing).
	for _, key := range []domain.UtxoKey{unconf.Key(), conf.Key(), directSpend.Key()} {
		u, err := r.utxoAt(ctx, key)
		require.NoError(t, err)
		u.LockExpiryTimestamp = time.Now().Add(-time.Minute).Unix()
		require.NoError(t, r.updateUtxo(ctx, u))
	}
	_, err = r.UnlockUtxos(ctx, []domain.UtxoKey{unconf.Key(), conf.Key(), directSpend.Key()})
	require.NoError(t, err)

	bal, err = r.GetBalanceForAccount(ctx, "acct")
	require.NoError(t, err)
	require.Equal(t, domain.Balance{Confirmed: 1200}, *bal[asset])
	requireBalancesMatchFullScan(t, r, []string{"acct"}, "after unlock of expired and spent")
}

// A store that already has the unspent-coin index (_acctUtxo:) but no balance marker
// computes exact balances once at open from the unspent-coin index and cleans up any
// partial balance entries.
func TestBalanceMigrationFromUnspentIndexOnly(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	rm, r := openRepo(t, dir)

	accounts := []string{"a", "b", "ab"}
	assets := []string{fmt.Sprintf("%064x", 1), fmt.Sprintf("%064x", 2)}
	utxos := make([]*domain.Utxo, 0, 600)
	for i := 0; i < 600; i++ {
		acct := accounts[i%len(accounts)]
		asset := assets[i%len(assets)]
		val := uint64(100 + i)
		if i%29 == 0 {
			val = 0
		}
		u := testCoinWith(acct, asset, val, i)
		switch i % 6 {
		case 0, 1:
			u.SpentStatus = domain.UtxoStatus{Txid: fmt.Sprintf("%064x", i+1)}
		case 2:
			u.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 5, BlockHash: "aa"}
		case 3:
			u.LockTimestamp = 100
			u.LockExpiryTimestamp = 200
		case 4:
			u.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 6, BlockHash: "bb"}
			u.LockTimestamp = 100
			u.LockExpiryTimestamp = time.Now().Add(time.Hour).Unix()
		}
		utxos = append(utxos, u)
	}
	_, err := r.AddUtxos(ctx, utxos)
	require.NoError(t, err)

	// Simulate an existing store from before materialized balances: keep _acctUtxo: and
	// accountIndexMarker, drop accountBalanceMarker and _acctBal:v1:, and plant a stale entry.
	require.NoError(t, r.store.Badger().DropPrefix(accountBalanceMarker, accountBalancePrefix))
	require.NoError(t, r.store.Badger().Update(func(tx *badger.Txn) error {
		return tx.Set(accountBalanceKey("stale-account", assets[0]), accountAssetBalance{
			confirmed: uint128{lo: 999999},
			count:     1,
		}.encode())
	}))
	rm.Close()

	// Reopen: ensureAccountBalances builds balances once from _acctUtxo: and removes stale keys.
	rm, r = openRepo(t, dir)
	requireBalancesMatchFullScan(t, r, append(accounts, "stale-account"), "after balance migration")
	staleBal, err := r.GetBalanceForAccount(ctx, "stale-account")
	require.NoError(t, err)
	require.Empty(t, staleBal)

	// Verify the balance marker was persisted and subsequent opens do not re-run migration.
	require.NoError(t, r.store.Badger().View(func(tx *badger.Txn) error {
		_, err := tx.Get(accountBalanceMarker)
		return err
	}))
	// Write a raw UTXO + unspent index key bypassing balance maintenance; a normal reopen must
	// not recompute balances since the marker is already set.
	extra := testCoinWith("late", assets[0], 42, 99999)
	require.NoError(t, r.store.Insert(extra.Key().Hash(), *extra))
	require.NoError(t, r.store.Badger().Update(func(tx *badger.Txn) error {
		return tx.Set(accountIndexKey(extra.AccountName, extra.Key()), []byte{})
	}))
	rm.Close()

	rm, r = openRepo(t, dir)
	lateBal, err := r.GetBalanceForAccount(ctx, "late")
	require.NoError(t, err)
	require.Empty(t, lateBal, "balance migration must not run again when marker is present")
	rm.Close()

	// A forced rebuild picks up everything.
	SetRebuildAccountIndex(true)
	defer SetRebuildAccountIndex(false)
	rm, r = openRepo(t, dir)
	defer rm.Close()
	requireBalancesMatchFullScan(t, r, append(accounts, "late"), "after forced rebuild")
	lateBal, err = r.GetBalanceForAccount(ctx, "late")
	require.NoError(t, err)
	require.Equal(t, uint64(42), lateBal[assets[0]].Unconfirmed)
}

// Exact 128-bit tracking above math.MaxUint64: crossing above MaxUint64 and moving coins
// between buckets or spending back below MaxUint64 always produces exact balances.
func TestBalanceOverflowExactAboveAndBelowMaxUint64(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	rm, r := openRepo(t, dir)
	defer func() {
		if rm != nil {
			rm.Close()
		}
	}()

	const coins = 8785
	const amount = uint64(2_100_000_000_000_000)
	asset := fmt.Sprintf("%064x", 7)

	utxos := make([]*domain.Utxo, 0, coins)
	keys := make([]domain.UtxoKey, 0, coins)
	for i := 0; i < coins; i++ {
		u := testCoinWith("whale", asset, amount, i)
		utxos = append(utxos, u)
		keys = append(keys, u.Key())
	}
	_, err := r.AddUtxos(ctx, utxos)
	require.NoError(t, err)

	bal, err := r.GetBalanceForAccount(ctx, "whale")
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), bal[asset].Unconfirmed)
	require.Equal(t, uint64(math.MaxUint64), bal[asset].Total())

	// Confirm 4,000 coins: both buckets drop below MaxUint64 with exact sums.
	_, err = r.ConfirmUtxos(ctx, keys[:4000], domain.UtxoStatus{BlockHeight: 1, BlockHash: "h1"})
	require.NoError(t, err)
	bal, err = r.GetBalanceForAccount(ctx, "whale")
	require.NoError(t, err)
	require.Equal(t, uint64(4000)*amount, bal[asset].Confirmed)
	require.Equal(t, uint64(4785)*amount, bal[asset].Unconfirmed)

	// Confirm the rest: Confirmed saturates at MaxUint64, Unconfirmed reaches exactly 0.
	_, err = r.ConfirmUtxos(ctx, keys[4000:], domain.UtxoStatus{BlockHeight: 2, BlockHash: "h2"})
	require.NoError(t, err)
	bal, err = r.GetBalanceForAccount(ctx, "whale")
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), bal[asset].Confirmed)
	require.Zero(t, bal[asset].Unconfirmed)

	// Lock all 8,785 coins with expired lock, verify Locked saturates and Confirmed is 0.
	_, err = r.LockUtxos(ctx, keys, time.Now().Unix(), time.Now().Add(-time.Minute).Unix())
	require.NoError(t, err)
	bal, err = r.GetBalanceForAccount(ctx, "whale")
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), bal[asset].Locked)
	require.Zero(t, bal[asset].Confirmed)

	// Unlock 100 coins, then the remaining 8,685.
	_, err = r.UnlockUtxos(ctx, keys[:100])
	require.NoError(t, err)
	bal, err = r.GetBalanceForAccount(ctx, "whale")
	require.NoError(t, err)
	require.Equal(t, uint64(100)*amount, bal[asset].Confirmed)
	require.Equal(t, uint64(8685)*amount, bal[asset].Locked)

	_, err = r.UnlockUtxos(ctx, keys[100:])
	require.NoError(t, err)
	bal, err = r.GetBalanceForAccount(ctx, "whale")
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), bal[asset].Confirmed)
	require.Zero(t, bal[asset].Locked)

	// Reopen DB and spend 10 coins: Confirmed drops back below MaxUint64 to the exact sum.
	rm.Close()
	rm, r = openRepo(t, dir)
	_, err = r.SpendUtxos(ctx, keys[:10], fmt.Sprintf("%064x", 999))
	require.NoError(t, err)
	bal, err = r.GetBalanceForAccount(ctx, "whale")
	require.NoError(t, err)
	require.Equal(t, uint64(coins-10)*amount, bal[asset].Confirmed)

	// Spend all remaining coins: asset entry is deleted cleanly.
	_, err = r.SpendUtxos(ctx, keys[10:], fmt.Sprintf("%064x", 1000))
	require.NoError(t, err)
	bal, err = r.GetBalanceForAccount(ctx, "whale")
	require.NoError(t, err)
	require.Empty(t, bal)
}

// Concurrent mutations and balance reads on the same account never conflict, race, or drift.
func TestBalanceConcurrentWritesAndReads(t *testing.T) {
	ctx := context.Background()
	rm, r := openRepo(t, t.TempDir())
	defer rm.Close()

	asset := fmt.Sprintf("%064x", 5)
	const workers = 6
	const coinsPerWorker = 40

	var wg sync.WaitGroup
	errCh := make(chan error, workers*2)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			keys := make([]domain.UtxoKey, 0, coinsPerWorker)
			for i := 0; i < coinsPerWorker; i++ {
				u := testCoinWith("shared", asset, uint64(100+i), worker*1000+i)
				if _, err := r.AddUtxos(ctx, []*domain.Utxo{u}); err != nil {
					errCh <- err
					return
				}
				keys = append(keys, u.Key())
			}
			if _, err := r.ConfirmUtxos(ctx, keys[:coinsPerWorker/2], domain.UtxoStatus{BlockHeight: 7, BlockHash: "aa"}); err != nil {
				errCh <- err
				return
			}
			if _, err := r.LockUtxos(ctx, keys[:coinsPerWorker/4], time.Now().Unix(), time.Now().Add(-time.Second).Unix()); err != nil {
				errCh <- err
				return
			}
			if _, err := r.UnlockUtxos(ctx, keys[:coinsPerWorker/8]); err != nil {
				errCh <- err
				return
			}
			if _, err := r.SpendUtxos(ctx, keys[coinsPerWorker/2:3*coinsPerWorker/4], fmt.Sprintf("%064x", worker+1)); err != nil {
				errCh <- err
				return
			}
		}(w)
	}

	stopReads := make(chan struct{})
	var readWG sync.WaitGroup
	for i := 0; i < 4; i++ {
		readWG.Add(1)
		go func() {
			defer readWG.Done()
			for {
				select {
				case <-stopReads:
					return
				default:
					if _, err := r.GetBalanceForAccount(ctx, "shared"); err != nil {
						errCh <- err
						return
					}
				}
			}
		}()
	}

	wg.Wait()
	close(stopReads)
	readWG.Wait()
	close(errCh)

	for err := range errCh {
		require.NoError(t, err)
	}
	requireBalancesMatchFullScan(t, r, []string{"shared"}, "after concurrent writes and reads")
}

// Reset drops all coins and balances while keeping markers intact for subsequent writes.
func TestBalanceResetPreservesMarkersAndZeroesBalance(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	rm, r := openRepo(t, dir)

	asset := fmt.Sprintf("%064x", 3)
	_, err := r.AddUtxos(ctx, []*domain.Utxo{testCoinWith("acc", asset, 500, 1)})
	require.NoError(t, err)
	bal, err := r.GetBalanceForAccount(ctx, "acc")
	require.NoError(t, err)
	require.Equal(t, uint64(500), bal[asset].Unconfirmed)

	rm.Reset()
	bal, err = r.GetBalanceForAccount(ctx, "acc")
	require.NoError(t, err)
	require.Empty(t, bal)

	_, err = r.AddUtxos(ctx, []*domain.Utxo{testCoinWith("acc", asset, 750, 2)})
	require.NoError(t, err)
	rm.Close()

	rm, r = openRepo(t, dir)
	defer rm.Close()
	bal, err = r.GetBalanceForAccount(ctx, "acc")
	require.NoError(t, err)
	require.Equal(t, uint64(750), bal[asset].Unconfirmed)
	requireBalancesMatchFullScan(t, r, []string{"acc"}, "after reset and reopen")
}

// A legacy store written without either the unspent-coin index or the balance index
// rebuilds both in one pass at open, including sums that exceed math.MaxUint64.
func TestBalanceMigrationFromLegacyStoreWithoutAnyIndex(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	rm, r := openRepo(t, dir)

	assetBig := fmt.Sprintf("%064x", 77)
	assetZero := fmt.Sprintf("%064x", 78)
	require.NoError(t, r.store.Badger().DropPrefix(
		accountIndexMarker, accountIndexPrefix, accountBalanceMarker, accountBalancePrefix,
	))

	coins := []*domain.Utxo{
		testCoinWith("legacy", assetBig, math.MaxUint64-10, 1),
		testCoinWith("legacy", assetBig, 50, 2), // sum exceeds MaxUint64
		testCoinWith("legacy", assetZero, 0, 3), // zero-value coin keeps asset in map
	}
	coins[0].ConfirmedStatus = domain.UtxoStatus{BlockHeight: 1, BlockHash: "a"}
	coins[1].ConfirmedStatus = domain.UtxoStatus{BlockHeight: 2, BlockHash: "b"}
	writeAsBefore(t, r, coins)
	rm.Close()

	rm, r = openRepo(t, dir)
	defer rm.Close()
	requireBalancesMatchFullScan(t, r, []string{"legacy"}, "after legacy full rebuild")

	bal, err := r.GetBalanceForAccount(ctx, "legacy")
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64), bal[assetBig].Confirmed)
	require.Contains(t, bal, assetZero)
	require.Equal(t, domain.Balance{}, *bal[assetZero])

	// Spending the 50-atom coin drops the exact 128-bit sum back to MaxUint64-10.
	_, err = r.SpendUtxos(ctx, []domain.UtxoKey{coins[1].Key()}, fmt.Sprintf("%064x", 555))
	require.NoError(t, err)
	bal, err = r.GetBalanceForAccount(ctx, "legacy")
	require.NoError(t, err)
	require.Equal(t, uint64(math.MaxUint64-10), bal[assetBig].Confirmed)
}

// Deleting an account with more coins than a single write batch deletes every coin,
// index key, and balance key in bounded chunks without affecting other accounts.
func TestDeleteUtxosForAccountMultiChunk(t *testing.T) {
	ctx := context.Background()
	rm, r := openRepo(t, t.TempDir())
	defer rm.Close()

	asset := fmt.Sprintf("%064x", 81)
	const n = utxoWriteBatchSize*2 + 73
	utxos := make([]*domain.Utxo, 0, n+5)
	for i := 0; i < n; i++ {
		u := testCoinWith("doomed", asset, uint64(10+i), i)
		if i%3 == 0 {
			u.SpentStatus = domain.UtxoStatus{Txid: fmt.Sprintf("%064x", i+1)}
		} else if i%3 == 1 {
			u.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 4, BlockHash: "aa"}
		}
		utxos = append(utxos, u)
	}
	for i := 0; i < 5; i++ {
		utxos = append(utxos, testCoinWith("keeper", asset, 100, n+i))
	}
	_, err := r.AddUtxos(ctx, utxos)
	require.NoError(t, err)
	requireBalancesMatchFullScan(t, r, []string{"doomed", "keeper"}, "before multi-chunk delete")

	require.NoError(t, r.DeleteUtxosForAccount(ctx, "doomed"))
	requireBalancesMatchFullScan(t, r, []string{"doomed", "keeper"}, "after multi-chunk delete")

	balDoomed, err := r.GetBalanceForAccount(ctx, "doomed")
	require.NoError(t, err)
	require.Empty(t, balDoomed)
	require.Zero(t, indexKeys(t, r, "doomed"))
	allDoomed, err := r.GetAllUtxosForAccount(ctx, "doomed")
	require.NoError(t, err)
	require.Empty(t, allDoomed)

	balKeeper, err := r.GetBalanceForAccount(ctx, "keeper")
	require.NoError(t, err)
	require.Equal(t, uint64(500), balKeeper[asset].Unconfirmed)
}

// Constructing a repository directly with NewUtxoRepository migrates an existing
// store that lacks balance entries.
func TestNewUtxoRepositoryDirectMigratesExistingStore(t *testing.T) {
	ctx := context.Background()
	rm, r := openRepo(t, t.TempDir())
	defer rm.Close()

	asset := fmt.Sprintf("%064x", 82)
	u := testCoinWith("direct", asset, 12345, 1)
	u.ConfirmedStatus = domain.UtxoStatus{BlockHeight: 9, BlockHash: "cc"}
	_, err := r.AddUtxos(ctx, []*domain.Utxo{u})
	require.NoError(t, err)

	require.NoError(t, r.store.Badger().DropPrefix(accountBalanceMarker, accountBalancePrefix))

	direct := NewUtxoRepository(r.store)
	bal, err := direct.GetBalanceForAccount(ctx, "direct")
	require.NoError(t, err)
	require.Len(t, bal, 1)
	require.Equal(t, uint64(12345), bal[asset].Confirmed)
}

// A write waiting for the standalone write semaphore stops promptly when its context is cancelled.
func TestWriteRespectsContextCancellation(t *testing.T) {
	rm, r := openRepo(t, t.TempDir())
	defer rm.Close()

	release, err := r.takeWrite(context.Background())
	require.NoError(t, err)
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = r.AddUtxos(ctx, []*domain.Utxo{testCoinWith("blocked", fmt.Sprintf("%064x", 83), 10, 1)})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(start), time.Second)
}
