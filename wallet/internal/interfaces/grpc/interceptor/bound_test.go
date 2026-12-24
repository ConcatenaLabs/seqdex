package grpc_interceptor

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type warnCaptureHook struct {
	mu      sync.Mutex
	entries []string
}

func (h *warnCaptureHook) Levels() []log.Level {
	return []log.Level{log.WarnLevel}
}

func (h *warnCaptureHook) Fire(e *log.Entry) error {
	h.mu.Lock()
	h.entries = append(h.entries, e.Message)
	h.mu.Unlock()
	return nil
}

func (h *warnCaptureHook) messages() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.entries...)
}

func captureWarnLogs(t *testing.T) *warnCaptureHook {
	t.Helper()
	hook := &warnCaptureHook{}
	logger := log.StandardLogger()
	prevLevel := logger.GetLevel()
	if prevLevel < log.WarnLevel {
		logger.SetLevel(log.WarnLevel)
	}
	prevHooks := logger.ReplaceHooks(log.LevelHooks{})
	logger.AddHook(hook)
	t.Cleanup(func() {
		logger.ReplaceHooks(prevHooks)
		logger.SetLevel(prevLevel)
	})
	return hook
}

// Over the bound a request waits its turn while its caller is there, at most the wait, and is
// then refused with ResourceExhausted: never left hanging. Requests outside the bound and those
// that find a free slot run at once.
func TestHeavyRequestsAreBounded(t *testing.T) {
	SetHeavyRequestBound(1, 200*time.Millisecond)
	defer SetHeavyRequestBound(16, 30*time.Second)
	heavy := &grpc.UnaryServerInfo{FullMethod: "/ocean.v1.AccountService/Balance"}
	light := &grpc.UnaryServerInfo{FullMethod: "/ocean.v1.WalletService/Status"}
	ok := func(context.Context, interface{}) (interface{}, error) { return "done", nil }

	release := make(chan struct{})
	running := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = boundHeavy(context.Background(), nil, heavy, func(context.Context, interface{}) (interface{}, error) {
			close(running)
			<-release
			return nil, nil
		})
	}()
	<-running

	// a light request does not wait
	res, err := boundHeavy(context.Background(), nil, light, ok)
	require.NoError(t, err)
	require.Equal(t, "done", res)

	// a heavy one waits up to the bound's wait, then is refused with an error to retry
	start := time.Now()
	_, err = boundHeavy(context.Background(), nil, heavy, ok)
	require.Equal(t, codes.ResourceExhausted, status.Code(err), "%v", err)
	require.GreaterOrEqual(t, time.Since(start), 200*time.Millisecond)
	require.Less(t, time.Since(start), 2*time.Second)

	// one whose caller leaves first gets the caller's error at once
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start = time.Now()
	_, err = boundHeavy(ctx, nil, heavy, ok)
	require.Equal(t, codes.DeadlineExceeded, status.Code(err), "%v", err)
	require.Less(t, time.Since(start), 150*time.Millisecond)

	// once the slot is free, the next one runs
	close(release)
	<-done
	require.Eventually(t, func() bool {
		res, err := boundHeavy(context.Background(), nil, heavy, ok)
		return err == nil && res == "done"
	}, time.Second, 10*time.Millisecond)
}

func holdHeavySlot(t *testing.T, info *grpc.UnaryServerInfo) func() {
	t.Helper()
	release := make(chan struct{})
	started := make(chan struct{})
	done := make(chan struct{})
	var once sync.Once
	releaseFn := func() {
		once.Do(func() { close(release) })
		<-done
	}
	go func() {
		defer close(done)
		_, _ = boundHeavy(context.Background(), nil, info, func(context.Context, interface{}) (interface{}, error) {
			close(started)
			<-release
			return nil, nil
		})
	}()
	t.Cleanup(releaseFn)
	<-started
	return releaseFn
}

func TestHeavyRequestRefusalStatsAndSparseWarningLogs(t *testing.T) {
	SetHeavyRequestBound(1, 25*time.Millisecond)
	defer SetHeavyRequestBound(16, 30*time.Second)
	hook := captureWarnLogs(t)

	balance := &grpc.UnaryServerInfo{FullMethod: "/ocean.v1.AccountService/Balance"}
	ok := func(context.Context, interface{}) (interface{}, error) { return "done", nil }

	releaseHolder := holdHeavySlot(t, balance)

	st := HeavyRequestStats()
	require.Equal(t, 1, st.Limit)
	require.Equal(t, int64(1), st.Running)
	require.Equal(t, int64(0), st.Waiting)
	require.Equal(t, uint64(0), st.Refused)
	require.Equal(t, uint64(0), st.Abandoned)

	// Trigger 9 refusals: warnings must fire only on 1, 2, 4, 8.
	for i := 0; i < 9; i++ {
		_, err := boundHeavy(context.Background(), nil, balance, ok)
		require.Equal(t, codes.ResourceExhausted, status.Code(err))
	}

	releaseHolder()

	st = HeavyRequestStats()
	require.Equal(t, int64(0), st.Running)
	require.Equal(t, int64(0), st.Waiting)
	require.Equal(t, uint64(9), st.Refused)
	require.Equal(t, uint64(0), st.Abandoned)

	var refusedLogs []string
	for _, msg := range hook.messages() {
		if strings.Contains(msg, " refused after waiting ") {
			refusedLogs = append(refusedLogs, msg)
		}
	}
	require.Len(t, refusedLogs, 4, "expected sparse refusal warnings on 1,2,4,8; got %v", refusedLogs)
	for i, want := range []string{"refused=1)", "refused=2)", "refused=4)", "refused=8)"} {
		require.Contains(t, refusedLogs[i], "/ocean.v1.AccountService/Balance")
		require.Contains(t, refusedLogs[i], "running=1/1")
		require.Contains(t, refusedLogs[i], "waiting=0")
		require.Contains(t, refusedLogs[i], want)
	}
}

func TestHeavyRequestAbandonedStatsAndSparseWarningLogs(t *testing.T) {
	// Generous wait bound so explicit cancellations can never race the refusal timer.
	SetHeavyRequestBound(1, 5*time.Second)
	defer SetHeavyRequestBound(16, 30*time.Second)
	hook := captureWarnLogs(t)

	balance := &grpc.UnaryServerInfo{FullMethod: "/ocean.v1.AccountService/Balance"}
	listUtxos := &grpc.UnaryServerInfo{FullMethod: "/ocean.v1.AccountService/ListUtxos"}
	ok := func(context.Context, interface{}) (interface{}, error) { return "done", nil }

	releaseHolder := holdHeavySlot(t, balance)

	// Queue 9 waiters one by one, confirm Waiting==1, then cancel explicitly.
	for i := 0; i < 9; i++ {
		waitCtx, waitCancel := context.WithCancel(context.Background())
		waitDone := make(chan error, 1)
		go func() {
			_, err := boundHeavy(waitCtx, nil, listUtxos, ok)
			waitDone <- err
		}()
		require.Eventually(t, func() bool {
			return HeavyRequestStats().Waiting == 1
		}, time.Second, time.Millisecond)
		waitCancel()
		require.Equal(t, codes.Canceled, status.Code(<-waitDone))
		require.Equal(t, int64(0), HeavyRequestStats().Waiting)
	}

	releaseHolder()

	st := HeavyRequestStats()
	require.Equal(t, int64(0), st.Running)
	require.Equal(t, int64(0), st.Waiting)
	require.Equal(t, uint64(0), st.Refused)
	require.Equal(t, uint64(9), st.Abandoned)

	var abandonedLogs []string
	for _, msg := range hook.messages() {
		if strings.Contains(msg, " abandoned after waiting ") {
			abandonedLogs = append(abandonedLogs, msg)
		}
	}
	require.Len(t, abandonedLogs, 4, "expected sparse abandoned warnings on 1,2,4,8; got %v", abandonedLogs)
	for i, want := range []string{"abandoned=1)", "abandoned=2)", "abandoned=4)", "abandoned=8)"} {
		require.Contains(t, abandonedLogs[i], "/ocean.v1.AccountService/ListUtxos")
		require.Contains(t, abandonedLogs[i], "running=1/1")
		require.Contains(t, abandonedLogs[i], "waiting=0")
		require.Contains(t, abandonedLogs[i], want)
	}
}

func TestHeavyRequestShutdownCancellationIsNotAbandoned(t *testing.T) {
	SetHeavyRequestBound(1, 5*time.Second)
	defer SetHeavyRequestBound(16, 30*time.Second)
	hook := captureWarnLogs(t)

	shutdownCtx, cancelShutdown := context.WithCancel(context.Background())
	unary := unaryChainWithShutdown(shutdownCtx)
	heavy := &grpc.UnaryServerInfo{FullMethod: "/ocean.v1.AccountService/Balance"}

	activeStarted := make(chan struct{})
	activeDone := make(chan error, 1)
	go func() {
		_, err := unary(context.Background(), nil, heavy, func(ctx context.Context, _ interface{}) (interface{}, error) {
			close(activeStarted)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		activeDone <- err
	}()
	<-activeStarted

	queuedDone := make(chan error, 1)
	go func() {
		_, err := unary(context.Background(), nil, heavy, func(context.Context, interface{}) (interface{}, error) {
			return "ok", nil
		})
		queuedDone <- err
	}()

	require.Eventually(t, func() bool {
		return HeavyRequestStats().Waiting == 1
	}, time.Second, 2*time.Millisecond)

	cancelShutdown()
	require.Error(t, <-activeDone)
	require.Error(t, <-queuedDone)

	st := HeavyRequestStats()
	require.Equal(t, int64(0), st.Running)
	require.Equal(t, int64(0), st.Waiting)
	require.Equal(t, uint64(0), st.Refused)
	require.Equal(t, uint64(0), st.Abandoned)
	require.Empty(t, hook.messages(), "shutdown cancellation must not emit abandonment warnings")
}

func TestHeavyRequestPanicReleasesSlotAndCounter(t *testing.T) {
	SetHeavyRequestBound(1, 200*time.Millisecond)
	defer SetHeavyRequestBound(16, 30*time.Second)

	heavy := &grpc.UnaryServerInfo{FullMethod: "/ocean.v1.AccountService/Balance"}
	panicking := func(context.Context, interface{}) (interface{}, error) {
		panic("boom")
	}
	_, err := unaryChain()(context.Background(), nil, heavy, panicking)
	require.Equal(t, codes.Internal, status.Code(err))

	st := HeavyRequestStats()
	require.Equal(t, int64(0), st.Running)
	require.Equal(t, int64(0), st.Waiting)

	res, err := unaryChain()(context.Background(), nil, heavy, func(context.Context, interface{}) (interface{}, error) {
		return "recovered", nil
	})
	require.NoError(t, err)
	require.Equal(t, "recovered", res)
}
