package dbbadger

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/dgraph-io/badger/v4"
	"github.com/stretchr/testify/require"
	"github.com/timshannon/badgerhold/v4"
)

func openInMemoryBadgerStore(t *testing.T) *badgerhold.Store {
	t.Helper()
	opts := badgerhold.DefaultOptions
	opts.Options = badger.DefaultOptions("").WithInMemory(true).WithLogger(nil)
	store, err := badgerhold.Open(opts)
	require.NoError(t, err)
	return store
}

func waitForLockContention(t *testing.T, mu *sync.Mutex) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !mu.TryLock() {
			return
		}
		mu.Unlock()
		runtime.Gosched()
	}
	t.Fatal("timed out waiting for publisher to block under publish lock")
}

func TestCloseReleasesBlockedAndLatePublishers(t *testing.T) {
	for _, kind := range []string{"wallet", "utxo", "transaction", "script"} {
		t.Run(kind, func(t *testing.T) {
			store := openInMemoryBadgerStore(t)
			var publish, closeRepo func()
			var waitClosed func()
			var publishLock *sync.Mutex
			var prefill int

			switch kind {
			case "wallet":
				repo := newWalletRepository(store, "")
				publish = func() { repo.publishEvent(domain.WalletEvent{EventType: domain.WalletCreated}) }
				closeRepo = repo.close
				publishLock = repo.lock
				prefill = cap(repo.chEvents)
				waitClosed = func() {
					for range repo.chEvents {
					}
					for range repo.externalChEvents {
					}
				}
			case "utxo":
				repo := newUtxoRepository(store)
				publish = func() { repo.publishEvent(domain.UtxoEvent{EventType: domain.UtxoAdded}) }
				closeRepo = repo.close
				publishLock = repo.lock
				waitClosed = func() {
					for range repo.chEvents {
					}
					for range repo.externalChEvents {
					}
				}
			case "transaction":
				repo := newTransactionRepository(store)
				publish = func() { repo.publishEvent(domain.TransactionEvent{EventType: domain.TransactionAdded}) }
				closeRepo = repo.close
				publishLock = repo.lock
				waitClosed = func() {
					for range repo.chEvents {
					}
					for range repo.externalChEvents {
					}
				}
			case "script":
				repo := newExternalScriptRepository(store)
				publish = func() { repo.publishEvent(domain.ExternalScriptEvent{EventType: domain.ExternalScriptAdded}) }
				closeRepo = repo.close
				publishLock = repo.lock
				waitClosed = func() {
					for range repo.chEvents {
					}
				}
			}

			// Fill any internal buffer so the next publisher is guaranteed to block on chEvents.
			for i := 0; i < prefill; i++ {
				publish()
			}

			var pubWg sync.WaitGroup
			for i := 0; i < 32; i++ {
				pubWg.Add(1)
				go func() {
					defer pubWg.Done()
					publish()
				}()
			}

			// Wait until a publisher holds the publish lock and is blocked on chEvents.
			waitForLockContention(t, publishLock)

			done := make(chan struct{})
			go func() {
				// Release multiple first-time close callers simultaneously.
				startClose := make(chan struct{})
				var closeWg sync.WaitGroup
				for i := 0; i < 4; i++ {
					closeWg.Add(1)
					go func() {
						defer closeWg.Done()
						<-startClose
						closeRepo()
					}()
				}
				close(startClose)
				closeWg.Wait()

				pubWg.Wait()
				// Late publication after close must be a safe no-op.
				publish()
				waitClosed()
				close(done)
			}()

			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("close blocked on publication")
			}
		})
	}
}

func TestRepoManagerConcurrentWriteAndCloseStress(t *testing.T) {
	ctx := context.Background()
	for round := 0; round < 30; round++ {
		rm, err := NewRepoManager("", nil)
		require.NoError(t, err)

		walletRepo := rm.WalletRepository()
		utxoRepo := rm.UtxoRepository()
		txRepo := rm.TransactionRepository()
		scriptRepo := rm.ExternalScriptRepository()

		// Complete storage writes before closing Badger, leaving their asynchronous
		// publishEvent goroutines racing directly against concurrent Close() calls.
		require.NoError(t, walletRepo.CreateWallet(ctx, &domain.Wallet{
			EncryptedMnemonic: []byte("mnemonic"),
			PasswordHash:      []byte("hash"),
			RootPath:          "m/84'/1'",
			NetworkName:       "regtest",
		}))
		for i := 0; i < 4; i++ {
			addedUtxos, err := utxoRepo.AddUtxos(ctx, []*domain.Utxo{{
				UtxoKey: domain.UtxoKey{
					TxID: fmt.Sprintf("tx-%d-%d", round, i),
					VOut: uint32(i),
				},
				AccountName: "acct",
				Asset:       "asset",
				Value:       100,
			}})
			require.NoError(t, err)
			require.Equal(t, 1, addedUtxos)

			addedTx, err := txRepo.AddTransaction(ctx, &domain.Transaction{
				TxID: fmt.Sprintf("tx-%d-%d", round, i),
			})
			require.NoError(t, err)
			require.True(t, addedTx)

			addedScript, err := scriptRepo.AddScript(ctx, domain.AddressInfo{
				Account: fmt.Sprintf("script-%d-%d", round, i),
				Script:  fmt.Sprintf("deadbeef%02x", i),
			})
			require.NoError(t, err)
			require.True(t, addedScript)
		}

		done := make(chan struct{})
		go func() {
			startClose := make(chan struct{})
			var closeWg sync.WaitGroup
			for i := 0; i < 4; i++ {
				closeWg.Add(1)
				go func() {
					defer closeWg.Done()
					<-startClose
					rm.Close()
				}()
			}
			close(startClose)
			closeWg.Wait()
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: repoManager.Close timed out", round)
		}
	}
}
