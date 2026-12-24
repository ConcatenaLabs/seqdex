package grpc_interceptor

import (
	"context"
	"runtime/debug"

	middleware "github.com/grpc-ecosystem/go-grpc-middleware"
	grpc_recovery "github.com/grpc-ecosystem/go-grpc-middleware/recovery"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// recoverPanic turns a panic in a handler into an Internal error for that one
// call, logged with its stack. Without it a single request answered in a
// state the handler did not expect (a locked wallet, a closed store) takes the
// whole daemon down, with every account's scan and every stream with it.
func recoverPanic(p interface{}) error {
	log.Errorf("grpc: a handler panicked, the call is refused: %v\n%s", p, debug.Stack())
	return status.Errorf(codes.Internal, "internal error")
}

func withShutdownContext(ctx, shutdownCtx context.Context) (context.Context, func()) {
	if shutdownCtx == nil {
		return ctx, func() {}
	}
	if shutdownCtx.Err() != nil {
		c, cancel := context.WithCancel(ctx)
		cancel()
		return c, cancel
	}
	c, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(shutdownCtx, cancel)
	return c, func() {
		stop()
		cancel()
	}
}

func unaryShutdown(shutdownCtx context.Context) grpc.UnaryServerInterceptor {
	return func(
		ctx context.Context,
		req interface{},
		info *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (interface{}, error) {
		callCtx, cleanup := withShutdownContext(ctx, shutdownCtx)
		defer cleanup()
		if err := callCtx.Err(); err != nil {
			return nil, status.FromContextError(err).Err()
		}
		return handler(callCtx, req)
	}
}

type shutdownServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *shutdownServerStream) Context() context.Context {
	return s.ctx
}

func streamShutdown(shutdownCtx context.Context) grpc.StreamServerInterceptor {
	return func(
		srv interface{},
		stream grpc.ServerStream,
		info *grpc.StreamServerInfo,
		handler grpc.StreamHandler,
	) error {
		callCtx, cleanup := withShutdownContext(stream.Context(), shutdownCtx)
		defer cleanup()
		if err := callCtx.Err(); err != nil {
			return status.FromContextError(err).Err()
		}
		return handler(srv, &shutdownServerStream{ServerStream: stream, ctx: callCtx})
	}
}

func unaryChain() grpc.UnaryServerInterceptor {
	return unaryChainWithShutdown(nil)
}

func unaryChainWithShutdown(shutdownCtx context.Context) grpc.UnaryServerInterceptor {
	return middleware.ChainUnaryServer(
		grpc_recovery.UnaryServerInterceptor(
			grpc_recovery.WithRecoveryHandler(recoverPanic),
		),
		unaryLogger,
		unaryShutdown(shutdownCtx),
		boundHeavyWithShutdown(shutdownCtx),
	)
}

func streamChain() grpc.StreamServerInterceptor {
	return streamChainWithShutdown(nil)
}

func streamChainWithShutdown(shutdownCtx context.Context) grpc.StreamServerInterceptor {
	return middleware.ChainStreamServer(
		grpc_recovery.StreamServerInterceptor(
			grpc_recovery.WithRecoveryHandler(recoverPanic),
		),
		streamLogger,
		streamShutdown(shutdownCtx),
	)
}

// UnaryInterceptor returns the unary interceptor.
func UnaryInterceptor() grpc.ServerOption {
	return grpc.UnaryInterceptor(unaryChain())
}

// UnaryInterceptorWithShutdown returns the unary interceptor wired to cancel
// active handler contexts when shutdownCtx is cancelled.
func UnaryInterceptorWithShutdown(shutdownCtx context.Context) grpc.ServerOption {
	return grpc.UnaryInterceptor(unaryChainWithShutdown(shutdownCtx))
}

// StreamInterceptor returns the stream interceptor with a logrus log.
func StreamInterceptor() grpc.ServerOption {
	return grpc.StreamInterceptor(streamChain())
}

// StreamInterceptorWithShutdown returns the stream interceptor wired to cancel
// active stream contexts when shutdownCtx is cancelled.
func StreamInterceptorWithShutdown(shutdownCtx context.Context) grpc.ServerOption {
	return grpc.StreamInterceptor(streamChainWithShutdown(shutdownCtx))
}
