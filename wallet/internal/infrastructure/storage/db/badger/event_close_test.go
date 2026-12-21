package dbbadger

import (
	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/dgraph-io/badger/v4"
	"github.com/stretchr/testify/require"
	"github.com/timshannon/badgerhold/v4"
	"sync"
	"testing"
	"time"
)

func TestCloseReleasesBlockedAndLatePublishers(t *testing.T) {
	for _, kind := range []string{"utxo", "transaction"} {
		t.Run(kind, func(t *testing.T) {
			opts := badgerhold.DefaultOptions
			opts.Options = badger.DefaultOptions("").WithInMemory(true).WithLogger(nil)
			store, err := badgerhold.Open(opts)
			require.NoError(t, err)
			var publish, closeRepo func()
			if kind == "utxo" {
				repo := newUtxoRepository(store)
				publish = func() { repo.publishEvent(domain.UtxoEvent{}) }
				closeRepo = repo.close
			} else {
				repo := newTransactionRepository(store)
				publish = func() { repo.publishEvent(domain.TransactionEvent{}) }
				closeRepo = repo.close
			}
			var wg sync.WaitGroup
			for i := 0; i < 20; i++ {
				wg.Add(1)
				go func() { defer wg.Done(); publish() }()
			}
			done := make(chan struct{})
			go func() { closeRepo(); wg.Wait(); publish(); closeRepo(); close(done) }()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("close blocked on publication")
			}
		})
	}
}
