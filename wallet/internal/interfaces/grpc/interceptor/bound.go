package grpc_interceptor

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The requests whose work grows with an account: its coins (a balance, a list, a coin
// selection, a spend that selects its coins) or its derived addresses (a list of them, each
// derived again). The daemon runs at most heavyParallel of them at once, whatever the number of
// clients: after a restart every maker and the swap daemon ask at the same moment, and run all
// at once they took the daemon past its memory limit again (seqdex #181).
var heavyMethods = map[string]bool{
	"/ocean.v1.AccountService/ListAddresses":   true,
	"/ocean.v1.AccountService/Balance":         true,
	"/ocean.v1.AccountService/ListUtxos":       true,
	"/ocean.v1.TransactionService/SelectUtxos": true,
	"/ocean.v1.TransactionService/Transfer":    true,
	"/ocean.v1.TransactionService/Mint":        true,
	"/ocean.v1.TransactionService/Burn":        true,
}

type heavyBoundConfig struct {
	limit int
	wait  time.Duration
	slots chan struct{}
}

// HeavyRequestStatsSnapshot is an approximate concurrent snapshot of the
// heavy-request bound counters (each field is read via an independent atomic load).
type HeavyRequestStatsSnapshot struct {
	Limit     int
	Running   int64
	Waiting   int64
	Refused   uint64
	Abandoned uint64
}

var (
	heavyBound     atomic.Pointer[heavyBoundConfig]
	heavyRunning   atomic.Int64
	heavyWaiting   atomic.Int64
	heavyRefused   atomic.Uint64
	heavyAbandoned atomic.Uint64
)

func init() {
	SetHeavyRequestBound(16, 30*time.Second)
}

// SetHeavyRequestBound sets how many of the heavy requests run at once (n, at least 1) and how
// long one waits for its turn (wait) before it is refused with codes.ResourceExhausted.
// Idempotent read RPCs are retried with bounded backoff by ocean-wallet clients; non-idempotent
// mutating and coin-locking RPCs (SelectUtxos, Transfer, Mint, Burn) are left to callers.
// Called before the server starts.
func SetHeavyRequestBound(n int, wait time.Duration) {
	if n < 1 {
		n = 1
	}
	if wait <= 0 {
		wait = time.Second
	}
	heavyBound.Store(&heavyBoundConfig{
		limit: n,
		wait:  wait,
		slots: make(chan struct{}, n),
	})
	heavyRefused.Store(0)
	heavyAbandoned.Store(0)
}

// HeavyRequestStats returns an approximate concurrent snapshot of the current
// heavy-request concurrency and refusal counts.
func HeavyRequestStats() HeavyRequestStatsSnapshot {
	cfg := heavyBound.Load()
	return HeavyRequestStatsSnapshot{
		Limit:     cfg.limit,
		Running:   heavyRunning.Load(),
		Waiting:   heavyWaiting.Load(),
		Refused:   heavyRefused.Load(),
		Abandoned: heavyAbandoned.Load(),
	}
}

func isPowerOfTwo(n uint64) bool {
	return n > 0 && n&(n-1) == 0
}

func recordHeavyRefused(method string, waited time.Duration, limit int, waiting int64) {
	n := heavyRefused.Add(1)
	if isPowerOfTwo(n) { // the 1st, 2nd, 4th, 8th...
		log.Warningf(
			"grpc: heavy request %s refused after waiting %s (running=%d/%d, waiting=%d, refused=%d)",
			method, waited.Round(time.Millisecond), heavyRunning.Load(), limit, waiting, n,
		)
	}
}

func recordHeavyAbandoned(method string, waited time.Duration, limit int, waiting int64, cause error) {
	n := heavyAbandoned.Add(1)
	if isPowerOfTwo(n) { // the 1st, 2nd, 4th, 8th...
		log.Warningf(
			"grpc: heavy request %s abandoned after waiting %s (%v; running=%d/%d, waiting=%d, abandoned=%d)",
			method, waited.Round(time.Millisecond), cause, heavyRunning.Load(), limit, waiting, n,
		)
	}
}

func callOrShutdownErr(ctx, shutdownCtx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if shutdownCtx != nil {
		return shutdownCtx.Err()
	}
	return nil
}

func isShutdownErr(shutdownCtx context.Context) bool {
	return shutdownCtx != nil && shutdownCtx.Err() != nil
}

func acquireHeavySlot(
	ctx, shutdownCtx context.Context,
	shutdownDone <-chan struct{},
	cfg *heavyBoundConfig,
	method string,
) error {
	select {
	case cfg.slots <- struct{}{}:
		if err := callOrShutdownErr(ctx, shutdownCtx); err != nil {
			<-cfg.slots
			return status.FromContextError(err).Err()
		}
		return nil
	default:
	}

	waitStart := time.Now()
	heavyWaiting.Add(1)
	t := time.NewTimer(cfg.wait)
	defer t.Stop()
	select {
	case cfg.slots <- struct{}{}:
		waiting := heavyWaiting.Add(-1)
		if err := callOrShutdownErr(ctx, shutdownCtx); err != nil {
			<-cfg.slots
			if !isShutdownErr(shutdownCtx) {
				recordHeavyAbandoned(method, time.Since(waitStart), cfg.limit, waiting, ctx.Err())
			}
			return status.FromContextError(err).Err()
		}
		return nil
	case <-shutdownDone:
		heavyWaiting.Add(-1)
		return status.FromContextError(shutdownCtx.Err()).Err()
	case <-ctx.Done():
		waiting := heavyWaiting.Add(-1)
		if isShutdownErr(shutdownCtx) {
			return status.FromContextError(shutdownCtx.Err()).Err()
		}
		recordHeavyAbandoned(method, time.Since(waitStart), cfg.limit, waiting, ctx.Err())
		return status.FromContextError(ctx.Err()).Err()
	case <-t.C:
		waiting := heavyWaiting.Add(-1)
		if isShutdownErr(shutdownCtx) {
			return status.FromContextError(shutdownCtx.Err()).Err()
		}
		if err := ctx.Err(); err != nil {
			recordHeavyAbandoned(method, time.Since(waitStart), cfg.limit, waiting, err)
			return status.FromContextError(err).Err()
		}
		recordHeavyRefused(method, time.Since(waitStart), cfg.limit, waiting)
		return status.Error(codes.ResourceExhausted, fmt.Sprintf(
			"the wallet is busy: %d requests that read an account are running and this one waited %s; try again",
			cfg.limit, cfg.wait))
	}
}

// boundHeavy runs a heavy request once one of the slots is free. A request waits while its
// caller is there, at most heavyWait; then it is refused, never left hanging.
func boundHeavy(
	ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler,
) (interface{}, error) {
	return boundHeavyWithShutdown(nil)(ctx, req, info, handler)
}

func boundHeavyWithShutdown(shutdownCtx context.Context) grpc.UnaryServerInterceptor {
	var shutdownDone <-chan struct{}
	if shutdownCtx != nil {
		shutdownDone = shutdownCtx.Done()
	}
	return func(
		ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler,
	) (interface{}, error) {
		if !heavyMethods[info.FullMethod] {
			return handler(ctx, req)
		}
		if err := callOrShutdownErr(ctx, shutdownCtx); err != nil {
			return nil, status.FromContextError(err).Err()
		}
		cfg := heavyBound.Load()
		if err := acquireHeavySlot(ctx, shutdownCtx, shutdownDone, cfg, info.FullMethod); err != nil {
			return nil, err
		}
		defer func() { <-cfg.slots }()
		heavyRunning.Add(1)
		defer heavyRunning.Add(-1)
		return handler(ctx, req)
	}
}
