package grpc_interface

import (
	"context"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	log "github.com/sirupsen/logrus"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
)

type scannerHealthChecker interface {
	ScannerHealth() (bool, string)
}

type scannerHealthContextChecker interface {
	ScannerHealthContext(context.Context) (bool, string)
}

// healthServer implements grpc.health.v1.Health so watchers and probes see
// NOT_SERVING whenever a scanner stalls behind the node's tip.
type healthServer struct {
	healthpb.UnimplementedHealthServer
	scanner       ports.BlockchainScanner
	closeStreams  <-chan struct{}
	watchInterval time.Duration
}

func newHealthServer(scanner ports.BlockchainScanner, closeStreams <-chan struct{}) *healthServer {
	return &healthServer{
		scanner:       scanner,
		closeStreams:  closeStreams,
		watchInterval: 5 * time.Second,
	}
}

func (h *healthServer) servingStatus(ctx context.Context) healthpb.HealthCheckResponse_ServingStatus {
	if hc, ok := h.scanner.(scannerHealthContextChecker); ok {
		if healthy, reason := hc.ScannerHealthContext(ctx); !healthy {
			log.Warnf("health: scanner not serving: %s", reason)
			return healthpb.HealthCheckResponse_NOT_SERVING
		}
		return healthpb.HealthCheckResponse_SERVING
	}
	if hc, ok := h.scanner.(scannerHealthChecker); ok {
		if healthy, reason := hc.ScannerHealth(); !healthy {
			log.Warnf("health: scanner not serving: %s", reason)
			return healthpb.HealthCheckResponse_NOT_SERVING
		}
	}
	return healthpb.HealthCheckResponse_SERVING
}

func (h *healthServer) Check(
	ctx context.Context, _ *healthpb.HealthCheckRequest,
) (*healthpb.HealthCheckResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	st := h.servingStatus(ctx)
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	return &healthpb.HealthCheckResponse{Status: st}, nil
}

func (h *healthServer) Watch(
	_ *healthpb.HealthCheckRequest, stream healthpb.Health_WatchServer,
) error {
	watchCtx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	if h.closeStreams != nil {
		go func() {
			select {
			case <-h.closeStreams:
				cancel()
			case <-watchCtx.Done():
			}
		}()
	}

	last := h.servingStatus(watchCtx)
	if h.closeStreams != nil {
		select {
		case <-h.closeStreams:
			return nil
		default:
		}
	}
	if err := stream.Context().Err(); err != nil {
		return err
	}
	if err := stream.Send(&healthpb.HealthCheckResponse{Status: last}); err != nil {
		return err
	}
	interval := h.watchInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case <-h.closeStreams:
			return nil
		case <-t.C:
			cur := h.servingStatus(watchCtx)
			if h.closeStreams != nil {
				select {
				case <-h.closeStreams:
					return nil
				default:
				}
			}
			if err := stream.Context().Err(); err != nil {
				return err
			}
			if cur != last {
				last = cur
				if err := stream.Send(&healthpb.HealthCheckResponse{Status: cur}); err != nil {
					return err
				}
			}
		}
	}
}
