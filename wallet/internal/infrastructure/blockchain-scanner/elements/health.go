package elements_scanner

import (
	"context"
	"fmt"
	"time"
)

// defaultHealthStallAfter is how long a scanner may sit behind the node's tip
// without advancing (or with the node unreachable) before ScannerHealth reports
// the daemon as unhealthy.
const defaultHealthStallAfter = 5 * time.Minute

type scannerLiveness interface {
	LowestUnscanned() (uint32, bool)
	LastHealthyAt() time.Time
}

func (s *service) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

func (s *service) stallThreshold() time.Duration {
	if s.healthStallAfter > 0 {
		return s.healthStallAfter
	}
	return defaultHealthStallAfter
}

// ScannerHealth reports whether every account scanner is keeping up with the
// node's tip. When no scanners exist yet it returns healthy. When any scanner
// is behind the tip and has not advanced for the stall threshold, or the node's
// tip has been unreachable for that long while scanners are active, it returns
// false with a diagnostic reason.
func (s *service) ScannerHealth() (bool, string) {
	return s.ScannerHealthContext(context.Background())
}

// ScannerHealthContext is like ScannerHealth but bounds the node tip lookup by ctx.
func (s *service) ScannerHealthContext(ctx context.Context) (bool, string) {
	type snapshot struct {
		name string
		svc  scannerLiveness
	}
	s.lock.RLock()
	active := make([]snapshot, 0, len(s.scanners))
	for name, sc := range s.scanners {
		if sc == nil {
			continue
		}
		if live, ok := sc.svc.(scannerLiveness); ok {
			active = append(active, snapshot{name: name, svc: live})
		}
	}
	startedAt := s.startedAt
	s.lock.RUnlock()

	if len(active) == 0 {
		return true, ""
	}

	now := s.now()
	limit := s.stallThreshold()

	tip, tipErr := s.tipHeightContext(ctx)
	if tipErr != nil {
		if ctx != nil && ctx.Err() != nil {
			return false, ctx.Err().Error()
		}
		for _, sc := range active {
			if _, hasWatches := sc.svc.LowestUnscanned(); !hasWatches {
				continue
			}
			since := sc.svc.LastHealthyAt()
			if since.IsZero() {
				since = startedAt
			}
			if !since.IsZero() && now.Sub(since) >= limit {
				return false, fmt.Sprintf("node tip unreachable for %s (scanner %s): %v", now.Sub(since).Round(time.Second), sc.name, tipErr)
			}
		}
		return true, ""
	}

	for _, sc := range active {
		low, ok := sc.svc.LowestUnscanned()
		if !ok || low > tip {
			continue
		}
		since := sc.svc.LastHealthyAt()
		if since.IsZero() {
			since = startedAt
		}
		if !since.IsZero() && now.Sub(since) >= limit {
			return false, fmt.Sprintf("scanner %s stalled at height %d (tip %d) for %s", sc.name, low, tip, now.Sub(since).Round(time.Second))
		}
	}
	return true, ""
}
