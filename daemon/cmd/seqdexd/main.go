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
	"regexp"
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
	httpAddr string
	mounts   map[string]*url.URL

	bridge         *url.URL // seqobd origin, nil without a bridge
	bridgeInterval time.Duration
}

var mountPath = regexp.MustCompile(`^(/[a-zA-Z0-9_-]+)+$`)

func parseOrigin(origin string) (*url.URL, error) {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || (u.EscapedPath() != "" && u.EscapedPath() != "/") || strings.ContainsAny(origin, "?#") {
		return nil, errors.New("expected an HTTP(S) origin")
	}
	return u, nil
}

func (opts *options) addMount(mapping string) error {
	mount, origin, ok := strings.Cut(mapping, "=")
	if !ok || !mountPath.MatchString(mount) || mount == "/v1/p2p/status" {
		return errors.New("expected /mount=origin")
	}
	u, err := parseOrigin(origin)
	if err != nil {
		return err
	}
	if opts.mounts[mount] != nil {
		return fmt.Errorf("duplicate mount %q", mount)
	}
	opts.mounts[mount] = u
	return nil
}

func parseOptions(args []string) (options, error) {
	opts := options{mounts: make(map[string]*url.URL)}
	f := flag.NewFlagSet("seqdexd", flag.ContinueOnError)
	genesis := f.String("genesis", "", "chain genesis hash in lowercase hex (required)")
	f.StringVar(&opts.httpAddr, "http", "127.0.0.1:9946", "HTTP status and proxy listen address")
	identityFile := f.String("identity-file", "", "load or create a private Ed25519 identity (default ephemeral)")
	f.IntVar(&opts.mesh.MakerPerMinute, "maker-per-minute", relayp2p.DefaultMakerPerMinute, "maker records per minute")
	f.IntVar(&opts.mesh.PeerPerMinute, "peer-per-minute", relayp2p.DefaultPeerPerMinute, "new gossip and sync records per peer per minute, with room for 4 gossip duplicates each")
	f.Func("seqob-mount", "/mount=http(s)://origin with prefix stripped (repeatable)", opts.addMount)
	f.Func("seqob-upstream", "shorthand for -seqob-mount=/seqob=origin", func(origin string) error { return opts.addMount("/seqob=" + origin) })
	f.Func("seqob-bridge", "http(s)://origin of a seqobd whose locks, perp makers and perp quotes are kept in step with the mesh", func(origin string) (err error) {
		opts.bridge, err = parseOrigin(origin)
		return err
	})
	f.DurationVar(&opts.bridgeInterval, "bridge-interval", 30*time.Second, "interval between reconciliations with -seqob-bridge")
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
		opts.mesh.Bootstrap = append(opts.mesh.Bootstrap, *p)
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
	if opts.bridge != nil {
		if opts.bridgeInterval <= 0 {
			return opts, errors.New("-bridge-interval must be positive")
		}
		if _, err := bridgeTopics(opts.mesh.Topics); err != nil {
			return opts, fmt.Errorf("-seqob-bridge: %w", err)
		}
	}
	if *cert != "" || *key != "" {
		pair, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			return opts, err
		}
		opts.mesh.WSSTLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	}
	if *identityFile != "" {
		opts.mesh.Identity, err = identity(*identityFile)
		if err != nil {
			return opts, fmt.Errorf("-identity-file: %w", err)
		}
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
	for mount, target := range opts.mounts {
		proxy := http.StripPrefix(mount, &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
			pr.SetXForwarded()
		}})
		mux.Handle(mount, proxy)
		mux.Handle(mount+"/", proxy)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Inspect the decoded path before ServeMux can redirect a traversal.
		for _, part := range strings.Split(r.URL.Path, "/") {
			if part == ".." || part == "." || strings.Contains(part, "\\") {
				http.Error(w, "invalid path", http.StatusBadRequest)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func run(ctx context.Context, opts options, listener net.Listener) error {
	defer listener.Close()
	var b *bridge
	if opts.bridge != nil {
		var err error
		if b, err = newBridge(opts); err != nil {
			return err
		}
		opts.mesh.Deliver = b.deliver
	}
	m, err := relayp2p.New(ctx, opts.mesh)
	if err != nil {
		return err
	}
	defer m.Close()
	if b != nil {
		// Stop the bridge before closing the mesh it publishes to.
		bridgeCtx, stop := context.WithCancel(ctx)
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			b.run(bridgeCtx, m)
		}()
		defer func() { stop(); <-stopped }()
		log.Printf("bridging %d topics with %s", len(b.topics), opts.bridge)
	}
	log.Printf("peer ID %s", m.ID())
	for _, addr := range m.Addrs() {
		log.Printf("listen %s/p2p/%s", addr, m.ID())
	}
	for _, topic := range opts.mesh.Topics {
		log.Printf("subscribed %s", topic)
	}
	server := &http.Server{
		Handler: handler(m, opts), ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout: 60 * time.Second,
	}
	log.Printf("HTTP listening on %s", listener.Addr())
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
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
