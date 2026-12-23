package grpc_interface

import (
	"context"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	log "github.com/sirupsen/logrus"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

type scannerHealthChecker interface {
	ScannerHealth() (bool, string)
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

func (h *healthServer) servingStatus() healthpb.HealthCheckResponse_ServingStatus {
	if hc, ok := h.scanner.(scannerHealthChecker); ok {
		if healthy, reason := hc.ScannerHealth(); !healthy {
			log.Warnf("health: scanner not serving: %s", reason)
			return healthpb.HealthCheckResponse_NOT_SERVING
		}
	}
	return healthpb.HealthCheckResponse_SERVING
}

func (h *healthServer) Check(
	_ context.Context, _ *healthpb.HealthCheckRequest,
) (*healthpb.HealthCheckResponse, error) {
	return &healthpb.HealthCheckResponse{Status: h.servingStatus()}, nil
}

func (h *healthServer) Watch(
	_ *healthpb.HealthCheckRequest, stream healthpb.Health_WatchServer,
) error {
	last := h.servingStatus()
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
			cur := h.servingStatus()
			if cur != last {
				last = cur
				if err := stream.Send(&healthpb.HealthCheckResponse{Status: cur}); err != nil {
					return err
				}
			}
		}
	}
}
