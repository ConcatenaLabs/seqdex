package profiler

import (
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	_ "net/http/pprof"
	"strings"
	"sync"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func reservePortInRange(t *testing.T) (net.Listener, int) {
	t.Helper()
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	span := maxPort - 20000
	start := 20000 + rng.Intn(span)
	for i := 0; i < span; i++ {
		port := 20000 + (start-20000+i)%span
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			return ln, port
		}
	}
	t.Fatal("could not find a free port in valid profiler range")
	return nil, 0
}

func startServiceOnFreePort(t *testing.T) (*ProfilerService, int, *[]string, *[]string, *sync.Mutex) {
	t.Helper()
	datadir := t.TempDir()
	for attempt := 0; attempt < 16; attempt++ {
		ln, port := reservePortInRange(t)
		require.NoError(t, ln.Close())

		svc, err := NewService(ServiceOpts{
			Port:          port,
			StatsInterval: time.Hour,
			Datadir:       datadir,
		})
		require.NoError(t, err)

		var mu sync.Mutex
		var infoLogs []string
		var warnLogs []string
		svc.log = func(_ log.Level, format string, a ...interface{}) {
			mu.Lock()
			defer mu.Unlock()
			infoLogs = append(infoLogs, fmt.Sprintf(format, a...))
		}
		svc.warn = func(err error, format string, a ...interface{}) {
			mu.Lock()
			defer mu.Unlock()
			warnLogs = append(warnLogs, fmt.Sprintf(format, a...)+": "+err.Error())
		}

		if err := svc.Start(); err != nil {
			if strings.Contains(err.Error(), "address already in use") {
				continue
			}
			require.NoError(t, err)
		}
		t.Cleanup(svc.Stop)
		return svc, port, &infoLogs, &warnLogs, &mu
	}
	t.Fatal("failed to bind profiler on a free port after retries")
	return nil, 0, nil, nil, nil
}

func TestProfilerBindsLoopbackServesPprofAndStopsCleanly(t *testing.T) {
	svc, port, infoLogs, warnLogs, mu := startServiceOnFreePort(t)

	addr := svc.Addr()
	require.NotNil(t, addr)
	tcpAddr, ok := addr.(*net.TCPAddr)
	require.True(t, ok, "expected *net.TCPAddr, got %T", addr)
	require.True(t, tcpAddr.IP.IsLoopback(), "expected loopback IP, got %s", tcpAddr.IP)
	require.True(t, tcpAddr.IP.Equal(net.ParseIP("127.0.0.1")), "expected 127.0.0.1, got %s", tcpAddr.IP)
	require.Equal(t, port, tcpAddr.Port)

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://%s/debug/pprof/", addr.String()))
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Contains(t, string(body), "goroutine")

	mu.Lock()
	infoSnapshot := append([]string(nil), (*infoLogs)...)
	warnSnapshot := append([]string(nil), (*warnLogs)...)
	mu.Unlock()
	require.NotEmpty(t, infoSnapshot)
	require.Contains(t, infoSnapshot[0], fmt.Sprintf("start at url http://127.0.0.1:%d/debug/pprof/", port))
	require.Empty(t, warnSnapshot)

	// Concurrent Stop callers must all complete cleanly without panic or race.
	startStop := make(chan struct{})
	var stopWg sync.WaitGroup
	for i := 0; i < 4; i++ {
		stopWg.Add(1)
		go func() {
			defer stopWg.Done()
			<-startStop
			svc.Stop()
		}()
	}
	close(startStop)
	stopWg.Wait()

	mu.Lock()
	warnAfterStop := append([]string(nil), (*warnLogs)...)
	mu.Unlock()
	require.Empty(t, warnAfterStop, "normal shutdown should not log serve warnings")

	// Listener must be closed and port immediately reusable.
	rebind, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	require.NoError(t, err, "port should be released after Stop")
	require.NoError(t, rebind.Close())
}

func TestProfilerImmediateStopAfterStart(t *testing.T) {
	for i := 0; i < 10; i++ {
		svc, _, _, warnLogs, mu := startServiceOnFreePort(t)
		svc.Stop()
		mu.Lock()
		warnSnapshot := append([]string(nil), (*warnLogs)...)
		mu.Unlock()
		require.Empty(t, warnSnapshot)
	}
}

func TestProfilerLogsUnexpectedServeError(t *testing.T) {
	svc, _, _, warnLogs, mu := startServiceOnFreePort(t)

	// Force an unexpected Serve error by closing the underlying listener without calling Stop.
	svc.mu.Lock()
	ln := svc.ln
	serveDone := svc.serveDone
	svc.mu.Unlock()
	require.NoError(t, ln.Close())

	select {
	case <-serveDone:
	case <-time.After(2 * time.Second):
		t.Fatal("serve goroutine did not exit after listener close")
	}

	mu.Lock()
	warnSnapshot := append([]string(nil), (*warnLogs)...)
	mu.Unlock()
	require.NotEmpty(t, warnSnapshot, "expected warning when Serve exits with non-ErrServerClosed error")
	require.Contains(t, warnSnapshot[0], "not listening on")

	svc.Stop()
}

func TestProfilerOccupiedPortLogsErrorWithoutStartupMessage(t *testing.T) {
	occupier, port := reservePortInRange(t)
	defer occupier.Close()

	svc, err := NewService(ServiceOpts{
		Port:          port,
		StatsInterval: time.Hour,
		Datadir:       t.TempDir(),
	})
	require.NoError(t, err)

	var mu sync.Mutex
	var infoLogs []string
	var warnLogs []string
	svc.log = func(_ log.Level, format string, a ...interface{}) {
		mu.Lock()
		defer mu.Unlock()
		infoLogs = append(infoLogs, fmt.Sprintf(format, a...))
	}
	svc.warn = func(err error, format string, a ...interface{}) {
		mu.Lock()
		defer mu.Unlock()
		warnLogs = append(warnLogs, fmt.Sprintf(format, a...)+": "+err.Error())
	}

	err = svc.Start()
	require.Error(t, err)
	require.Contains(t, err.Error(), fmt.Sprintf("127.0.0.1:%d", port))
	require.Nil(t, svc.Addr())

	mu.Lock()
	infoSnapshot := append([]string(nil), infoLogs...)
	warnSnapshot := append([]string(nil), warnLogs...)
	mu.Unlock()
	for _, msg := range infoSnapshot {
		require.False(t, strings.Contains(msg, "start at url"), "must not log startup on bind failure: %s", msg)
	}
	require.Len(t, warnSnapshot, 1)
	require.Contains(t, warnSnapshot[0], fmt.Sprintf("failed to bind profiler on 127.0.0.1:%d", port))

	// Stop after failed Start must not panic.
	svc.Stop()
}

func TestProfilerIncludesExtraStatsInPeriodicLog(t *testing.T) {
	datadir := t.TempDir()
	var svc *ProfilerService
	var mu sync.Mutex
	var logs []string

	for attempt := 0; attempt < 16; attempt++ {
		ln, port := reservePortInRange(t)
		require.NoError(t, ln.Close())

		candidate, err := NewService(ServiceOpts{
			Port:          port,
			StatsInterval: 20 * time.Millisecond,
			Datadir:       datadir,
			ExtraStats: func() string {
				return "heavy requests running: 2/16, waiting: 3, refused: 4, abandoned: 1"
			},
		})
		require.NoError(t, err)
		candidate.log = func(_ log.Level, format string, a ...interface{}) {
			mu.Lock()
			logs = append(logs, fmt.Sprintf(format, a...))
			mu.Unlock()
		}
		if err := candidate.Start(); err != nil {
			if strings.Contains(err.Error(), "address already in use") {
				continue
			}
			require.NoError(t, err)
		}
		svc = candidate
		break
	}
	require.NotNil(t, svc)
	defer svc.Stop()

	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, line := range logs {
			if strings.Contains(line, "total allocated:") &&
				strings.Contains(line, "heavy requests running: 2/16, waiting: 3, refused: 4, abandoned: 1") {
				return true
			}
		}
		return false
	}, 2*time.Second, 10*time.Millisecond)
}
