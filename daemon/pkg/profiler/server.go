package profiler

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const DefaultPort = 8024

// Server serves net/http/pprof endpoints strictly on IPv4 loopback.
type Server struct {
	server   *http.Server
	ln       net.Listener
	done     chan struct{}
	stopOnce sync.Once
}

// Start binds to 127.0.0.1:<port> before logging startup and serves pprof on
// http.DefaultServeMux. If binding fails, it logs a warning without claiming
// startup and returns the error.
func Start(port int) (*Server, error) {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.WithError(err).Warnf("profiler: failed to bind profiler on %s", addr)
		return nil, fmt.Errorf("failed to bind profiler on %s: %w", addr, err)
	}

	runtime.SetBlockProfileRate(int(10 * time.Millisecond))

	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
	}
	ps := &Server{
		server: srv,
		ln:     ln,
		done:   make(chan struct{}),
	}
	boundAddr := ln.Addr().String()
	go func() {
		defer close(ps.done)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.WithError(err).Warnf("profiler: server error on %s", boundAddr)
		}
	}()

	log.Infof("profiler: start at url http://%s/debug/pprof/", boundAddr)
	return ps, nil
}

// Addr returns the listener's bound address, or nil if unset.
func (ps *Server) Addr() net.Addr {
	if ps == nil || ps.ln == nil {
		return nil
	}
	return ps.ln.Addr()
}

// Stop gracefully shuts down the profiler server and waits for its listener to close.
func (ps *Server) Stop() {
	if ps == nil {
		return
	}
	ps.stopOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := ps.server.Shutdown(ctx); err != nil {
			_ = ps.server.Close()
		}
		<-ps.done
		log.Info("profiler: shutdown")
	})
}
