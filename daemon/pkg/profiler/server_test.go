package profiler

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	_ "net/http/pprof"
	"sync"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func reserveLoopbackPort(t *testing.T) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	return ln, ln.Addr().(*net.TCPAddr).Port
}

func TestDaemonProfilerBindsLoopbackServesPprofAndStopsCleanly(t *testing.T) {
	var buf syncBuffer
	origOut := log.StandardLogger().Out
	log.SetOutput(&buf)
	defer log.SetOutput(origOut)

	// Port 0 lets the kernel allocate a free loopback port without TOCTOU races.
	ps, err := Start(0)
	require.NoError(t, err)
	require.NotNil(t, ps)
	t.Cleanup(ps.Stop)

	addr := ps.Addr()
	require.NotNil(t, addr)
	tcpAddr, ok := addr.(*net.TCPAddr)
	require.True(t, ok, "expected *net.TCPAddr, got %T", addr)
	require.True(t, tcpAddr.IP.IsLoopback(), "expected loopback IP, got %s", tcpAddr.IP)
	require.True(t, tcpAddr.IP.Equal(net.ParseIP("127.0.0.1")), "expected 127.0.0.1, got %s", tcpAddr.IP)
	port := tcpAddr.Port

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://%s/debug/pprof/", addr.String()))
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Contains(t, string(body), "goroutine")

	require.Contains(t, buf.String(), fmt.Sprintf("start at url http://127.0.0.1:%d/debug/pprof/", port))

	startStop := make(chan struct{})
	var stopWg sync.WaitGroup
	for i := 0; i < 4; i++ {
		stopWg.Add(1)
		go func() {
			defer stopWg.Done()
			<-startStop
			ps.Stop()
		}()
	}
	close(startStop)
	stopWg.Wait()

	require.NotContains(t, buf.String(), "server error on")

	rebind, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	require.NoError(t, err, "port should be released after Stop")
	require.NoError(t, rebind.Close())
}

func TestDaemonProfilerLogsUnexpectedServeError(t *testing.T) {
	var buf syncBuffer
	origOut := log.StandardLogger().Out
	log.SetOutput(&buf)
	defer log.SetOutput(origOut)

	ps, err := Start(0)
	require.NoError(t, err)
	t.Cleanup(ps.Stop)

	require.NoError(t, ps.ln.Close())
	select {
	case <-ps.done:
	case <-time.After(2 * time.Second):
		t.Fatal("profiler serve goroutine did not exit after listener close")
	}

	require.Contains(t, buf.String(), "server error on")
	ps.Stop()
}

func TestDaemonProfilerOccupiedPortLogsErrorWithoutStartupMessage(t *testing.T) {
	occupier, port := reserveLoopbackPort(t)
	defer occupier.Close()

	var buf syncBuffer
	origOut := log.StandardLogger().Out
	log.SetOutput(&buf)
	defer log.SetOutput(origOut)

	ps, err := Start(port)
	require.Error(t, err)
	require.Nil(t, ps)
	require.Contains(t, err.Error(), fmt.Sprintf("127.0.0.1:%d", port))

	logged := buf.String()
	require.NotContains(t, logged, "start at url")
	require.Contains(t, logged, fmt.Sprintf("failed to bind profiler on 127.0.0.1:%d", port))

	// Nil Stop must not panic.
	ps.Stop()
}
