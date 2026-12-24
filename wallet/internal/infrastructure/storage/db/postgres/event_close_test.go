package postgresdb

import (
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
)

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
			var publish, closeRepo func()
			var waitClosed func()
			var publishLock *sync.Mutex

			switch kind {
			case "wallet":
				repo := newWalletRepositoryPgImpl(nil)
				publish = func() { repo.publishEvent(domain.WalletEvent{EventType: domain.WalletCreated}) }
				closeRepo = repo.close
				publishLock = repo.chLock
				waitClosed = func() {
					for range repo.chEvents {
					}
					for range repo.externalChEvents {
					}
				}
			case "utxo":
				repo := newUtxoRepositoryPgImpl(nil)
				publish = func() { repo.publishEvent(domain.UtxoEvent{EventType: domain.UtxoAdded}) }
				closeRepo = repo.close
				publishLock = repo.chLock
				waitClosed = func() {
					for range repo.chEvents {
					}
					for range repo.externalChEvents {
					}
				}
			case "transaction":
				repo := newTxRepositoryPgImpl(nil)
				publish = func() { repo.publishEvent(domain.TransactionEvent{EventType: domain.TransactionAdded}) }
				closeRepo = repo.close
				publishLock = repo.chLock
				waitClosed = func() {
					for range repo.chEvents {
					}
					for range repo.externalChEvents {
					}
				}
			case "script":
				repo := newExternalScriptRepositoryPgImpl(nil)
				publish = func() { repo.publishEvent(domain.ExternalScriptEvent{EventType: domain.ExternalScriptAdded}) }
				closeRepo = repo.close
				publishLock = repo.chLock
				waitClosed = func() {
					for range repo.chEvents {
					}
				}
			}

			var pubWg sync.WaitGroup
			for i := 0; i < 32; i++ {
				pubWg.Add(1)
				go func() {
					defer pubWg.Done()
					publish()
				}()
			}

			waitForLockContention(t, publishLock)

			done := make(chan struct{})
			go func() {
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

func TestConcurrentPublishAndCloseStress(t *testing.T) {
	for round := 0; round < 50; round++ {
		walletRepo := newWalletRepositoryPgImpl(nil)
		utxoRepo := newUtxoRepositoryPgImpl(nil)
		txRepo := newTxRepositoryPgImpl(nil)
		scriptRepo := newExternalScriptRepositoryPgImpl(nil)

		// Drain internal channels like repoManager's listener goroutines do.
		var listeners sync.WaitGroup
		listeners.Add(4)
		go func() {
			defer listeners.Done()
			for range walletRepo.chEvents {
			}
		}()
		go func() {
			defer listeners.Done()
			for range utxoRepo.chEvents {
			}
		}()
		go func() {
			defer listeners.Done()
			for range txRepo.chEvents {
			}
		}()
		go func() {
			defer listeners.Done()
			for range scriptRepo.chEvents {
			}
		}()

		var publishers sync.WaitGroup
		for i := 0; i < 8; i++ {
			publishers.Add(4)
			go func() {
				defer publishers.Done()
				walletRepo.publishEvent(domain.WalletEvent{EventType: domain.WalletCreated})
			}()
			go func() {
				defer publishers.Done()
				utxoRepo.publishEvent(domain.UtxoEvent{EventType: domain.UtxoAdded})
			}()
			go func() {
				defer publishers.Done()
				txRepo.publishEvent(domain.TransactionEvent{EventType: domain.TransactionAdded})
			}()
			go func() {
				defer publishers.Done()
				scriptRepo.publishEvent(domain.ExternalScriptEvent{EventType: domain.ExternalScriptAdded})
			}()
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
					walletRepo.close()
					utxoRepo.close()
					txRepo.close()
					scriptRepo.close()
				}()
			}
			close(startClose)
			closeWg.Wait()
			publishers.Wait()
			listeners.Wait()
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: concurrent publish/close timed out", round)
		}
	}
}
