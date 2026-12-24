package grpc_interceptor

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// A handler that panics refuses its one call with Internal; the process, and
// every other call, stream and scan in it, carries on.
func TestAPanickingHandlerRefusesItsCallAndNothingElse(t *testing.T) {
	panicking := func(context.Context, interface{}) (interface{}, error) {
		var p *struct{ x int }
		return p.x, nil
	}
	info := &grpc.UnaryServerInfo{FullMethod: "/ocean.v1.WalletService/GetInfo"}

	var err error
	require.NotPanics(t, func() {
		_, err = unaryChain()(context.Background(), nil, info, panicking)
	})
	require.Equal(t, codes.Internal, status.Code(err))

	streaming := func(interface{}, grpc.ServerStream) error {
		var p *struct{ x int }
		_ = p.x
		return nil
	}
	sinfo := &grpc.StreamServerInfo{FullMethod: "/ocean.v1.NotificationService/TransactionNotifications"}
	require.NotPanics(t, func() {
		err = streamChain()(nil, fakeStream{}, sinfo, streaming)
	})
	require.Equal(t, codes.Internal, status.Code(err))
}

type fakeStream struct{ grpc.ServerStream }

func (fakeStream) Context() context.Context { return context.Background() }

func TestShutdownInterceptorCancelsActiveAndQueuedCalls(t *testing.T) {
	SetHeavyRequestBound(1, 5*time.Second)
	defer SetHeavyRequestBound(16, 30*time.Second)

	shutdownCtx, cancelShutdown := context.WithCancel(context.Background())
	unary := unaryChainWithShutdown(shutdownCtx)
	stream := streamChainWithShutdown(shutdownCtx)
	heavyInfo := &grpc.UnaryServerInfo{FullMethod: "/ocean.v1.AccountService/Balance"}
	streamInfo := &grpc.StreamServerInfo{FullMethod: "/ocean.v1.RecoveryService/ListTransactions"}

	activeStarted := make(chan struct{})
	activeDone := make(chan error, 1)
	go func() {
		_, err := unary(context.Background(), nil, heavyInfo, func(ctx context.Context, _ interface{}) (interface{}, error) {
			close(activeStarted)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		activeDone <- err
	}()
	<-activeStarted

	queuedDone := make(chan error, 1)
	go func() {
		_, err := unary(context.Background(), nil, heavyInfo, func(ctx context.Context, _ interface{}) (interface{}, error) {
			return "ok", nil
		})
		queuedDone <- err
	}()

	streamStarted := make(chan struct{})
	streamDone := make(chan error, 1)
	go func() {
		err := stream(nil, fakeStream{}, streamInfo, func(_ interface{}, ss grpc.ServerStream) error {
			close(streamStarted)
			<-ss.Context().Done()
			return ss.Context().Err()
		})
		streamDone <- err
	}()
	<-streamStarted

	// Let the queued request block in boundHeavy and confirm it is still waiting.
	time.Sleep(50 * time.Millisecond)
	select {
	case err := <-queuedDone:
		t.Fatalf("queued call returned before shutdown cancellation: %v", err)
	default:
	}
	cancelShutdown()

	for name, ch := range map[string]chan error{
		"active": activeDone,
		"queued": queuedDone,
		"stream": streamDone,
	} {
		select {
		case err := <-ch:
			require.Error(t, err, "%s call should fail on shutdown cancellation", name)
		case <-time.After(time.Second):
			t.Fatalf("%s call did not abort after shutdown cancellation", name)
		}
	}
}
