// Package relayp2p connects relaymesh stores over GossipSub and Negentropy.
package relayp2p

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
	"github.com/libp2p/go-libp2p"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	"github.com/libp2p/go-libp2p/p2p/transport/webrtc"
	"github.com/libp2p/go-libp2p/p2p/transport/websocket"
	"github.com/libp2p/go-libp2p/p2p/transport/webtransport"
	ma "github.com/multiformats/go-multiaddr"
)

const DefaultSyncInterval = 30 * time.Second

type Config struct {
	Listen       []string              // multiaddrs, default loopback TCP
	Identity     crypto.PrivKey        // nil generates a fresh identity
	WSSTLS       *tls.Config           // server certificate for /wss or /tls/ws
	Store        relaymesh.StoreConfig // defaults to BIP-340 verification
	Topics       []relaymesh.Topic
	SyncInterval time.Duration // zero selects 30s, negative disables periodic sync
	SyncTimeout  time.Duration // total per stream, default 10s
}

// Mesh owns the libp2p host and the store shared by both protocols.
type Mesh struct {
	host    host.Host
	store   *relaymesh.Store
	topics  map[relaymesh.Topic]*pubsub.Topic
	ctx     context.Context
	cancel  context.CancelFunc
	timeout time.Duration
	wg      sync.WaitGroup
}

func newHost(cfg Config) (host.Host, error) {
	opts := []libp2p.Option{libp2p.NoListenAddrs, libp2p.DisableRelay()}
	if cfg.Identity != nil {
		opts = append(opts, libp2p.Identity(cfg.Identity))
	}
	// The default transport set supports all five transports. Override it
	// only when we need to supply a server certificate to WebSocket.
	if cfg.WSSTLS != nil {
		opts = append(opts,
			libp2p.Transport(tcp.NewTCPTransport),
			libp2p.Transport(libp2pquic.NewTransport),
			libp2p.Transport(websocket.New, websocket.WithTLSConfig(cfg.WSSTLS)),
			libp2p.Transport(libp2pwebtransport.New),
			libp2p.Transport(libp2pwebrtc.New))
	}
	h, err := libp2p.New(opts...)
	if err != nil {
		return nil, err
	}
	if len(cfg.Listen) == 0 {
		cfg.Listen = []string{"/ip4/127.0.0.1/tcp/0"}
	}
	// Listen one by one so a successful bind cannot mask another's failure.
	for _, addr := range cfg.Listen {
		a, err := ma.NewMultiaddr(addr)
		if err == nil {
			err = h.Network().Listen(a)
		}
		if err != nil {
			h.Close()
			return nil, fmt.Errorf("listen %s: %w", addr, err)
		}
	}
	return h, nil
}

// New starts the host, subscriptions and periodic reconciliation. Call Close
// to release the listeners even when the parent context has been canceled.
func New(parent context.Context, cfg Config) (*Mesh, error) {
	if cfg.SyncTimeout < 0 {
		return nil, fmt.Errorf("%w: negative sync timeout", relaymesh.ErrConfig)
	}
	if cfg.SyncTimeout == 0 {
		cfg.SyncTimeout = 10 * time.Second
	}
	if cfg.SyncInterval == 0 {
		cfg.SyncInterval = DefaultSyncInterval
	}
	if cfg.Store.Policy.Verifier == nil {
		cfg.Store.Policy.Verifier = relaymesh.VerifierFunc(verify)
	}
	store, err := relaymesh.NewStore(cfg.Store)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, t := range cfg.Topics {
		if t.Kind() == 0 {
			return nil, relaymesh.ErrTopic
		}
		if t.Genesis() != cfg.Store.Policy.Genesis {
			return nil, relaymesh.ErrWrongGenesis
		}
		names = append(names, t.String())
	}
	h, err := newHost(cfg)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	m := &Mesh{
		host: h, store: store, topics: make(map[relaymesh.Topic]*pubsub.Topic),
		ctx: ctx, cancel: cancel, timeout: cfg.SyncTimeout,
	}
	ps, err := pubsub.NewGossipSub(ctx, h,
		pubsub.WithGossipSubProtocols([]protocol.ID{pubsub.GossipSubID_v11}, pubsub.GossipSubDefaultFeatures),
		pubsub.WithSubscriptionFilter(pubsub.NewAllowlistSubscriptionFilter(names...)))
	if err != nil {
		m.Close()
		return nil, err
	}
	for _, t := range cfg.Topics {
		if m.topics[t] != nil {
			continue
		}
		if err := m.subscribe(ps, t); err != nil {
			m.Close()
			return nil, err
		}
	}
	h.SetStreamHandler(SyncProtocol, m.handleSync)
	if cfg.SyncInterval > 0 {
		m.wg.Add(1)
		go m.periodicSync(cfg.SyncInterval)
	}
	return m, nil
}

func (m *Mesh) subscribe(ps *pubsub.PubSub, t relaymesh.Topic) error {
	if err := ps.RegisterTopicValidator(t.String(), m.validate); err != nil {
		return err
	}
	topic, err := ps.Join(t.String())
	if err != nil {
		return err
	}
	sub, err := topic.Subscribe()
	if err != nil {
		return err
	}
	m.topics[t] = topic
	// The validator stores accepted messages. Drain local deliveries to
	// keep the subscription active without applying an envelope twice.
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer sub.Cancel()
		for {
			if _, err := sub.Next(m.ctx); err != nil {
				return
			}
		}
	}()
	return nil
}

func now() uint64 { return uint64(time.Now().Unix()) }

func (m *Mesh) validate(_ context.Context, _ peer.ID, msg *pubsub.Message) pubsub.ValidationResult {
	e, err := DecodeEnvelope(msg.Data)
	if err != nil || e.Topic.String() != msg.GetTopic() {
		return pubsub.ValidationReject
	}
	_, err = m.store.Put(e, now())
	switch {
	case err == nil:
		return pubsub.ValidationAccept
	case errors.Is(err, relaymesh.ErrDuplicate), errors.Is(err, relaymesh.ErrStaleNonce),
		errors.Is(err, relaymesh.ErrRateLimited), errors.Is(err, relaymesh.ErrTopicFull), errors.Is(err, relaymesh.ErrTooManyTopics):
		return pubsub.ValidationIgnore
	default:
		return pubsub.ValidationReject
	}
}

func (m *Mesh) Host() host.Host         { return m.host }
func (m *Mesh) Store() *relaymesh.Store { return m.store }
func (m *Mesh) ID() peer.ID             { return m.host.ID() }

// Addrs includes current certificate hashes for WebTransport and WebRTC direct.
func (m *Mesh) Addrs() []ma.Multiaddr { return m.host.Network().ListenAddresses() }

// BrowserMetadata returns the TLS indication and all certificate hashes
// advertised in a listen address, including overlapping WebTransport pins.
// WebRTC direct advertises its DTLS fingerprint as a certificate hash.
func BrowserMetadata(addr ma.Multiaddr) (usesTLS bool, certHashes []string) {
	for _, part := range addr {
		switch part.Protocol().Code {
		case ma.P_TLS, ma.P_WSS, ma.P_WEBTRANSPORT:
			usesTLS = true
		case ma.P_CERTHASH:
			certHashes = append(certHashes, part.Value())
		}
	}
	return usesTLS, certHashes
}

// Publish passes through the same validator and store as remote messages.
func (m *Mesh) Publish(ctx context.Context, e *relaymesh.Envelope) error {
	b, err := EncodeEnvelope(e)
	if err != nil {
		return err
	}
	t := m.topics[e.Topic]
	if t == nil {
		return relaymesh.ErrTopic
	}
	return t.Publish(ctx, b)
}

func (m *Mesh) Close() error {
	m.cancel()
	m.host.RemoveStreamHandler(SyncProtocol)
	err := m.host.Close()
	m.wg.Wait()
	return err
}
