package profiler

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	log "github.com/sirupsen/logrus"
)

const (
	minPort = 1024
	maxPort = 49151
)

// Service opts holds configuration options for the profiler service.
type ServiceOpts struct {
	Port          int
	StatsInterval time.Duration
	Datadir       string
	// ExtraStats, when set, returns additional key-value metrics appended to
	// each periodic statistics log line.
	ExtraStats func() string
}

func (o ServiceOpts) validate() error {
	if len(o.Datadir) == 0 {
		return fmt.Errorf("missing profiler datadir")
	}
	if o.Port < minPort || o.Port > maxPort {
		return fmt.Errorf("port must be in range [%d, %d]", minPort, maxPort)
	}
	return nil
}

func (o ServiceOpts) address() string {
	// only this host: the profiles name the daemon's code and its memory, for its operator
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(o.Port))
}

// ProfilerService is the data structure representing a profiler webserver.
type ProfilerService struct {
	opts   ServiceOpts
	server *http.Server

	mu        sync.Mutex
	started   bool
	stopped   bool
	ln        net.Listener
	stopFn    context.CancelFunc
	ticker    *time.Ticker
	serveDone chan struct{}
	statsDone chan struct{}
	stopDone  chan struct{}

	log  func(level log.Level, format string, a ...interface{})
	warn func(err error, format string, a ...interface{})
}

// NewService returns a new Profiler instance.
func NewService(opts ServiceOpts) (*ProfilerService, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	server := &http.Server{
		Addr:              opts.address(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	logFn := func(level log.Level, format string, a ...interface{}) {
		format = fmt.Sprintf("profiler: %s", format)
		var logFn func(format string, args ...interface{})
		switch level {
		case log.InfoLevel:
			logFn = log.Infof
		default:
			logFn = log.Debugf
		}
		logFn(format, a...)
	}
	warnFn := func(err error, format string, a ...interface{}) {
		format = fmt.Sprintf("profiler: %s", format)
		log.WithError(err).Warnf(format, a...)
	}
	return &ProfilerService{
		opts:   opts,
		server: server,
		log:    logFn,
		warn:   warnFn,
	}, nil
}

// Addr returns the bound listener address once started, or nil if not started.
func (s *ProfilerService) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

// Start starts the profiler.
func (s *ProfilerService) Start() error {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return fmt.Errorf("profiler already started")
	}
	if s.stopped {
		s.mu.Unlock()
		return fmt.Errorf("profiler already stopped")
	}

	addr := s.opts.address()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		s.warn(err, "failed to bind profiler on %s", addr)
		return fmt.Errorf("failed to bind profiler on %s: %w", addr, err)
	}

	// one blocking event sampled per 10 ms spent blocked: a rate of 1 recorded every channel and
	// lock wait of every scanner, a cost paid on each of them for as long as the wallet ran
	runtime.SetBlockProfileRate(int(10 * time.Millisecond))

	ctx, cancelStats := context.WithCancel(context.Background())
	var ticker *time.Ticker
	if s.opts.StatsInterval > 0 {
		ticker = time.NewTicker(s.opts.StatsInterval)
	}

	s.started = true
	s.ln = ln
	s.stopFn = cancelStats
	s.ticker = ticker
	s.serveDone = make(chan struct{})
	s.statsDone = make(chan struct{})
	s.stopDone = make(chan struct{})
	serveDone := s.serveDone
	statsDone := s.statsDone
	boundAddr := ln.Addr().String()

	go func() {
		defer close(serveDone)
		if err := s.server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.warn(err, "not listening on %s, no profiles can be read", boundAddr)
		}
	}()
	s.enableMemoryStatistics(ctx, s.opts.Datadir, ticker, statsDone)
	s.mu.Unlock()

	s.log(
		log.InfoLevel,
		"start at url http://%s/debug/pprof/", boundAddr,
	)
	return nil
}

// Stop stops the profiler.
func (s *ProfilerService) Stop() {
	s.mu.Lock()
	if !s.started {
		s.stopped = true
		s.mu.Unlock()
		return
	}
	alreadyStopping := s.stopped
	s.stopped = true
	stopFn := s.stopFn
	ticker := s.ticker
	serveDone := s.serveDone
	statsDone := s.statsDone
	stopDone := s.stopDone
	s.mu.Unlock()

	if alreadyStopping {
		<-stopDone
		return
	}
	defer close(stopDone)

	stopFn()
	// a profile being taken does not hold the wallet's stop
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.server.Shutdown(ctx); err != nil {
		_ = s.server.Close()
	}
	if ticker != nil {
		ticker.Stop()
	}
	<-serveDone
	statsTimer := time.NewTimer(5 * time.Second)
	select {
	case <-statsDone:
		statsTimer.Stop()
	case <-statsTimer.C:
	}
	s.log(log.InfoLevel, "shutdown")
}

// enableMemoryStatistics starts a goroutine that periodically logs memory
// usage of the go process to stdout.
func (s *ProfilerService) enableMemoryStatistics(
	ctx context.Context, path string, ticker *time.Ticker, done chan struct{},
) {
	var tickC <-chan time.Time
	if ticker != nil {
		tickC = ticker.C
	}
	go func() {
		defer close(done)
		for {
			select {
			case <-tickC:
				s.printMemoryStatistics()
				s.printNumOfRoutines()
			case <-ctx.Done():
				if err := s.dumpPrometheusDefaults(path); err != nil {
					s.warn(err, "error while dumping Prometheus defaults")
				}
				return
			}
		}
	}()
}

// printMemoryStatistics logs memory statistics to stdout.
func (s *ProfilerService) printMemoryStatistics() {
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)

	bytesTotalAllocated := memStats.TotalAlloc
	bytesHeapAllocated := memStats.HeapAlloc
	countMalloc := memStats.Mallocs
	countFrees := memStats.Frees

	extra := ""
	if s.opts.ExtraStats != nil {
		if suffix := s.opts.ExtraStats(); suffix != "" {
			extra = ", " + suffix
		}
	}

	s.log(
		log.DebugLevel,
		"total allocated: %.3fGB, heap allocated: %.3fGB, "+
			"allocated objects count: %v, freed objects count: %v%s",
		toGigabytes(bytesTotalAllocated),
		toGigabytes(bytesHeapAllocated),
		countMalloc,
		countFrees,
		extra,
	)
}

// printNumOfRoutines logs on stdout the number of go routines currently
// running.
func (s *ProfilerService) printNumOfRoutines() {
	s.log(
		log.DebugLevel,
		"num of go routines: %v\n", runtime.NumGoroutine(),
	)
}

// dumpPrometheusDefaults writes default Prometheus metrics to the given file
// path.
func (s *ProfilerService) dumpPrometheusDefaults(path string) error {
	filename := filepath.Join(path, time.Now().Format(time.RFC3339))
	file, err := os.OpenFile(
		filename, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0644,
	)
	if err != nil {
		return err
	}
	defer file.Close()

	writer := bufio.NewWriter(file)
	defer writer.Flush()

	metricFamily, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		return err
	}
	for _, v := range metricFamily {
		if _, err := writer.WriteString(v.String() + "\n"); err != nil {
			return err
		}
	}

	s.log(log.InfoLevel, "dumped Prometheus metrics to file %s", filename)

	return nil
}

// toGigabytes returns given memory in bytes to gigabytes.
func toGigabytes(bytes uint64) float64 {
	return float64(bytes) / math.Pow10(9)
}
