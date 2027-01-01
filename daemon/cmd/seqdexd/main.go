// Command seqdexd runs a relay mesh with an optional seqob HTTP and WS proxy.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
	"github.com/aejkcs50/seqdex/daemon/pkg/relayp2p"
	"github.com/libp2p/go-libp2p/core/peer"
)

type options struct {
	mesh     relayp2p.Config
	peers    []peer.AddrInfo
	httpAddr string
	upstream *url.URL
}

func parseOptions(args []string) (options, error) {
	var opts options
	f := flag.NewFlagSet("seqdexd", flag.ContinueOnError)
	genesis := f.String("genesis", "", "chain genesis hash in lowercase hex (required)")
	f.StringVar(&opts.httpAddr, "http", "127.0.0.1:9946", "HTTP status and proxy listen address")
	upstream := f.String("seqob-upstream", "", "optional HTTP(S) origin for /seqob*")
	cert := f.String("tls-cert", "", "WSS certificate chain file")
	key := f.String("tls-key", "", "WSS private key file")
	f.DurationVar(&opts.mesh.SyncInterval, "sync-interval", relayp2p.DefaultSyncInterval, "Negentropy interval (negative disables)")
	f.DurationVar(&opts.mesh.SyncTimeout, "sync-timeout", 10*time.Second, "deadline for each Negentropy stream")
	f.Func("listen", "libp2p listen multiaddr (repeatable, defaults to loopback TCP)", func(s string) error {
		opts.mesh.Listen = append(opts.mesh.Listen, s)
		return nil
	})
	f.Func("peer", "bootstrap multiaddr ending in /p2p/<peer ID> (repeatable)", func(s string) error {
		p, err := peer.AddrInfoFromString(s)
		if err != nil {
			return err
		}
		opts.peers = append(opts.peers, *p)
		return nil
	})
	f.Func("topic", "canonical /seqdex/... topic (repeatable, defaults to locks and perp makers)", func(s string) error {
		t, err := relaymesh.ParseTopic(s)
		if err != nil {
			return err
		}
		opts.mesh.Topics = append(opts.mesh.Topics, t)
		return nil
	})
	if err := f.Parse(args); err != nil {
		return opts, err
	}
	if f.NArg() != 0 {
		return opts, fmt.Errorf("unexpected argument %q", f.Arg(0))
	}
	g, err := relaymesh.ParseGenesis(*genesis)
	if err != nil {
		return opts, fmt.Errorf("-genesis: %w", err)
	}
	opts.mesh.Store.Policy.Genesis = g
	if len(opts.mesh.Topics) == 0 {
		opts.mesh.Topics = []relaymesh.Topic{relaymesh.LocksTopic(g), relaymesh.PerpMakersTopic(g)}
	}
	if *cert != "" || *key != "" {
		pair, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			return opts, err
		}
		opts.mesh.WSSTLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	}
	if *upstream != "" {
		u, err := url.Parse(*upstream)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return opts, errors.New("-seqob-upstream must be an HTTP(S) origin")
		}
		opts.upstream = u
	}
	return opts, nil
}

type status struct {
	PeerID      string   `json:"peer_id"`
	ListenAddrs []string `json:"listen_addrs"`
	Peers       []string `json:"peers"`
	Topics      []string `json:"topics"`
}

func snapshot(m *relayp2p.Mesh, topics []relaymesh.Topic) status {
	s := status{PeerID: m.ID().String(), Peers: []string{}}
	for _, a := range m.Addrs() {
		s.ListenAddrs = append(s.ListenAddrs, a.String())
	}
	for _, id := range m.Host().Network().Peers() {
		s.Peers = append(s.Peers, id.String())
	}
	for _, t := range topics {
		s.Topics = append(s.Topics, t.String())
	}
	sort.Strings(s.ListenAddrs)
	sort.Strings(s.Peers)
	return s
}

func handler(m *relayp2p.Mesh, opts options) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/p2p/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(snapshot(m, opts.mesh.Topics))
	})
	if opts.upstream == nil {
		return mux
	}
	proxy := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(opts.upstream)
		pr.Out.Host = pr.In.Host
		pr.SetXForwarded()
	}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/seqob") {
			proxy.ServeHTTP(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func run(ctx context.Context, opts options, listener net.Listener) error {
	defer listener.Close()
	m, err := relayp2p.New(ctx, opts.mesh)
	if err != nil {
		return err
	}
	defer m.Close()
	log.Printf("peer ID %s", m.ID())
	for _, addr := range m.Addrs() {
		log.Printf("listen %s/p2p/%s", addr, m.ID())
	}
	for _, topic := range opts.mesh.Topics {
		log.Printf("subscribed %s", topic)
	}
	server := &http.Server{
		Handler: handler(m, opts), ReadHeaderTimeout: 5 * time.Second,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	log.Printf("HTTP listening on %s", listener.Addr())
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	for _, p := range opts.peers {
		dial, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := m.Host().Connect(dial, p)
		cancel()
		if err != nil {
			log.Printf("connect %s: %v", p.ID, err)
		}
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			server.Close()
			return err
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

func main() {
	opts, err := parseOptions(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	listener, err := net.Listen("tcp", opts.httpAddr)
	if err != nil {
		log.Fatal(err)
	}
	if err := run(ctx, opts, listener); err != nil {
		log.Fatal(err)
	}
}
