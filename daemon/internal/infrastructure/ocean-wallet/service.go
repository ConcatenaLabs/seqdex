package oceanwallet

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type service struct {
	replayMu     sync.Mutex
	replayHeight uint64
	addr         string
	conn         *grpc.ClientConn

	wallet  *wallet
	account *account
	tx      *tx
	notify  *notify
}

// readRetryServiceConfig configures bounded gRPC retries with exponential
// backoff strictly for safe, idempotent unary read RPCs when the wallet daemon
// reports transient overload (RESOURCE_EXHAUSTED) or disconnects (UNAVAILABLE).
// Mutating, address-deriving, signing, broadcasting, and coin-locking RPCs
// (SelectUtxos, LockUtxos, Transfer, Mint, Burn, DeriveAddresses, SignPset,
// BroadcastTransaction, etc.) are intentionally excluded so callers control
// whether and how to retry them.
const readRetryServiceConfig = `{
  "methodConfig": [{
    "name": [
      {"service": "ocean.v1.AccountService", "method": "Balance"},
      {"service": "ocean.v1.AccountService", "method": "ListUtxos"},
      {"service": "ocean.v1.AccountService", "method": "ListAddresses"},
      {"service": "ocean.v1.WalletService", "method": "Status"},
      {"service": "ocean.v1.WalletService", "method": "GetInfo"},
      {"service": "ocean.v1.TransactionService", "method": "GetTransaction"},
      {"service": "ocean.v1.TransactionService", "method": "EstimateFees"},
      {"service": "ocean.v1.RecoveryService", "method": "GetUtxos"}
    ],
    "retryPolicy": {
      "maxAttempts": 4,
      "initialBackoff": "0.2s",
      "maxBackoff": "2s",
      "backoffMultiplier": 2,
      "retryableStatusCodes": ["RESOURCE_EXHAUSTED", "UNAVAILABLE"]
    }
  }]
}`

// maxWalletRecvMsgSize raises the gRPC client receive ceiling above the 4 MiB
// default so large ListUtxos/ListAddresses responses on busy maker accounts do
// not fail with ResourceExhausted. The Ocean gRPC server uses gRPC-Go's default
// MaxSendMsgSize (math.MaxInt32).
const maxWalletRecvMsgSize = 64 << 20

func walletDialOptions() []grpc.DialOption {
	return []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDisableServiceConfig(),
		grpc.WithDefaultServiceConfig(readRetryServiceConfig),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxWalletRecvMsgSize)),
	}
}

func NewService(addr string) (ports.WalletService, error) {
	conn, err := grpc.Dial(addr, walletDialOptions()...)
	if err != nil {
		return nil, err
	}
	svc := &service{
		addr:    addr,
		conn:    conn,
		wallet:  newWallet(conn),
		account: newAccount(conn),
		tx:      newTx(conn),
	}
	if err := waitForWallet(nil, func(ctx context.Context) error {
		_, err := svc.Wallet().Status(ctx)
		return err
	}); err != nil {
		conn.Close()
		return nil, err
	}
	svc.notify, err = newNotify(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}

	return svc, nil
}

func (s *service) Wallet() ports.Wallet {
	return s.wallet
}

func (s *service) Account() ports.Account {
	return s.account
}

func (s *service) Transaction() ports.Transaction {
	return s.tx
}

func (s *service) Notification() ports.Notification {
	return s.notify
}

func (s *service) Close() {
	if s.notify != nil {
		s.notify.closeOnce.Do(func() { close(s.notify.closed); s.notify.cancel() })
		s.notify.wg.Wait()
	}
	s.conn.Close()
}

// walletWait is how long a client waits for the wallet daemon to answer, at its start and when
// a stream to it breaks, before it gives up as it did before it waited. The wallet daemon is
// restarted 10 s after it stops (its unit's RestartSec) and answers a few seconds later; a
// client that exited instead came back with every other one at the same moment, and lost what
// it held in memory, such as the handlers of the trades it had accepted.
var walletWait = 3 * time.Minute

// errClosed is what waitForWallet returns once the client is closed.
var errClosed = errors.New("the wallet client is closed")

// waitForWallet calls `try` until it succeeds or walletWait has passed, 1 s apart at first and
// at most 10 s apart, and returns the last error; or errClosed as soon as `closed` is closed.
// Each call gets a context that ends at the deadline; `try` bounds only the establishment of
// what it opens by it, and must not tie what it opened to it.
func waitForWallet(closed <-chan struct{}, try func(ctx context.Context) error) error {
	return waitForWalletUntil(closed, time.Now().Add(walletWait), try)
}

// waitForWalletUntil is waitForWallet with the deadline given. No call is made once the
// deadline has passed.
func waitForWalletUntil(closed <-chan struct{}, deadline time.Time, try func(ctx context.Context) error) error {
	pause := time.Second
	var err error
	for attempt := 1; ; attempt++ {
		left := time.Until(deadline)
		if left <= 0 {
			if err == nil {
				err = fmt.Errorf("the wallet wait ended before an attempt: %w", context.DeadlineExceeded)
			}
			return err
		}
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		err = try(ctx)
		cancel()
		if err == nil {
			if attempt > 1 {
				log.Infof("ocean wallet: answering again after %d attempts", attempt)
			}
			return nil
		}
		if left = time.Until(deadline); left <= 0 {
			return err
		}
		if pause > left {
			pause = left
		}
		log.WithError(err).Warnf("ocean wallet: not answering, trying again in %s", pause.Round(time.Millisecond))
		select {
		case <-closed:
			return errClosed
		case <-time.After(pause):
		}
		if pause *= 2; pause > 10*time.Second {
			pause = 10 * time.Second
		}
	}
}
