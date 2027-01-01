package elements_scanner

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// openSockets counts this process's open socket file descriptors.
func openSockets(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("no /proc/self/fd here")
	}
	n := 0
	for _, e := range ents {
		if l, err := os.Readlink("/proc/self/fd/" + e.Name()); err == nil && strings.HasPrefix(l, "socket:") {
			n++
		}
	}
	return n
}

func socketInodes(t *testing.T) map[string]bool {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("no /proc/self/fd here")
	}
	mine := map[string]bool{}
	for _, e := range ents {
		if l, err := os.Readlink("/proc/self/fd/" + e.Name()); err == nil && strings.HasPrefix(l, "socket:[") {
			mine[strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")] = true
		}
	}
	return mine
}

// clientConns counts this process's established and connecting sockets to the
// node. The server's end can outlive an abandoned call.
func clientConns(t *testing.T, port string) int {
	t.Helper()
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	far := fmt.Sprintf(":%04X", p)
	scan := func() int {
		mine := socketInodes(t)
		active := map[string]bool{}
		for _, f := range []string{"/proc/self/net/tcp", "/proc/self/net/tcp6"} {
			b, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			// sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode ...
			for _, line := range strings.Split(string(b), "\n")[1:] {
				fs := strings.Fields(line)
				// Only TCP_ESTABLISHED (01) and TCP_SYN_SENT (02) count.
				if len(fs) > 9 && (fs[3] == "01" || fs[3] == "02") && strings.HasSuffix(fs[2], far) && mine[fs[9]] {
					active[fs[9]] = true
				}
			}
		}
		n := 0
		for inode := range socketInodes(t) {
			if active[inode] {
				n++
			}
		}
		return n
	}
	// net/http's persistConn.closeLocked calls decConnsPerHost before
	// pc.conn.Close(). A replacement dial can therefore start before a closing
	// socket disappears from /proc. Rebuild the active set on up to two fresh
	// rescans spaced 50ms apart so a persistent cap breach with turnover still
	// fails while a transient closeLocked overlap settles.
	n := scan()
	for retry := 0; retry < 2 && n > rpcMaxConns; retry++ {
		time.Sleep(50 * time.Millisecond)
		n = scan()
	}
	return n
}

// A node that answers every third call slower than the client waits, as a node
// whose work queue is full does: the calls that time out must give their
// connections back, and the client must never hold more connections than its
// bound, however many callers there are at once.
func TestRpcClientHoldsNoConnectionAfterATimeout(t *testing.T) {
	var calls int64
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt64(&calls, 1)%3 == 0 {
			select { // slower than the client's timeout
			case <-release:
			case <-r.Context().Done(): // the client gave up and closed its end
			case <-time.After(5 * time.Second):
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{"blocks":1},"error":null,"id":1}`))
	}))
	defer srv.Close()
	defer close(release)

	c := &rpcClient{serverAddr: srv.URL, httpClient: newHTTPClient(false, 1), timeout: 1}
	tr, ok := c.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected transport type %T", c.httpClient.Transport)
	}
	if tr.MaxConnsPerHost != rpcMaxConns || tr.MaxIdleConnsPerHost != rpcMaxConns {
		t.Fatalf("transport limits MaxConnsPerHost=%d MaxIdleConnsPerHost=%d, want %d",
			tr.MaxConnsPerHost, tr.MaxIdleConnsPerHost, rpcMaxConns)
	}
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	before, goBefore := openSockets(t), runtime.NumGoroutine()

	var wg sync.WaitGroup
	var mu sync.Mutex
	var maxOpen, maxClient int
	for i := 0; i < 120; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = c.call("getblockchaininfo", nil)
			open, client := openSockets(t), clientConns(t, u.Port())
			mu.Lock()
			if open > maxOpen {
				maxOpen = open
			}
			if client > maxClient {
				maxClient = client
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	// the slow answers arrive after the callers gave up on them
	time.Sleep(6 * time.Second)
	c.httpClient.CloseIdleConnections()
	time.Sleep(200 * time.Millisecond)
	after, goAfter := openSockets(t), runtime.NumGoroutine()
	t.Logf("sockets: %d before, at most %d during 120 calls (%d timed out; at most %d of them the client's), %d after; goroutines %d before, %d after",
		before, maxOpen, atomic.LoadInt64(&calls)/3, maxClient, after, goBefore, goAfter)
	if after > before+2 {
		t.Fatalf("%d sockets still open after the calls ended (%d before)", after, before)
	}
	if goAfter > goBefore+5 {
		t.Fatalf("%d goroutines left behind (%d before)", goAfter, goBefore)
	}
	if maxClient > rpcMaxConns {
		t.Fatalf("%d connections to the node open at once, past the client's bound of %d", maxClient, rpcMaxConns)
	}
}
