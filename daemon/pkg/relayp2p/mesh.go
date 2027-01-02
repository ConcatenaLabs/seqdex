// Package relayp2p connects relaymesh stores over GossipSub and Negentropy.
package relayp2p

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
	"github.com/libp2p/go-libp2p"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	"github.com/libp2p/go-libp2p/p2p/transport/webrtc"
	"github.com/libp2p/go-libp2p/p2p/transport/websocket"
	ma "github.com/multiformats/go-multiaddr"
)

const (
	DefaultSyncInterval   = 30 * time.Second
	DefaultMakerPerMinute = 120
	DefaultPeerPerMinute  = 600
)

type Config struct {
	Bootstrap      []peer.AddrInfo
	MakerPerMinute int                   // zero selects the default, ignored with a custom store limiter
	PeerPerMinute  int                   // new records, shared by gossip and sync, zero selects the default
	Listen         []string              // multiaddrs, default loopback TCP
	Identity       crypto.PrivKey        // nil generates a fresh identity
	WSSTLS         *tls.Config           // server certificate for /wss or /tls/ws
	Store          relaymesh.StoreConfig // defaults to BIP-340 verification
	Topics         []relaymesh.Topic
	SyncInterval   time.Duration // zero selects 30s, negative disables periodic sync
	SyncTimeout    time.Duration // total per stream, default 10s
	// Deliver, if set, receives every envelope accepted from gossip or Publish,
	// but not those from sync. Calls for one topic are sequential. It must not
	// block: a slow receiver misses envelopes, which remain in the store.
	Deliver func(*relaymesh.Envelope)
}

// Mesh owns the libp2p host and the store shared by both protocols.
type Mesh struct {
	host        host.Host
	peerLimiter *relaymesh.WindowLimiter // new records
	rpcLimiter  *relaymesh.WindowLimiter // gossip publishes, duplicates included
	seen        *seenCache
	deliver     func(*relaymesh.Envelope)
	store       *relaymesh.Store
	topics      map[relaymesh.Topic]*pubsub.Topic
	ctx         context.Context
	cancel      context.CancelFunc
	timeout     time.Duration
	wg          sync.WaitGroup

	inboundMu     sync.Mutex
	inbound       int
	inboundByPeer map[peer.ID]int
}

func newHost(cfg Config) (host.Host, error) {
	// Keep WebTransport disabled while libp2p depends on webtransport-go v0.9.0.
	opts := []libp2p.Option{
		libp2p.NoListenAddrs, libp2p.DisableRelay(), libp2p.NoTransports,
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Transport(libp2pquic.NewTransport),
		libp2p.Transport(websocket.New, websocket.WithTLSConfig(cfg.WSSTLS)),
		libp2p.Transport(libp2pwebrtc.New),
	}
	if cfg.Identity != nil {
		opts = append(opts, libp2p.Identity(cfg.Identity))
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
		cfg.Store.Policy.Verifier = relaymesh.VerifierFunc(VerifySchnorr)
	}
	if cfg.Store.Limiter == nil {
		if cfg.MakerPerMinute == 0 {
			cfg.MakerPerMinute = DefaultMakerPerMinute
		}
		limiter, err := relaymesh.NewWindowLimiter(cfg.MakerPerMinute, 60, 16384)
		if err != nil {
			return nil, err
		}
		cfg.Store.Limiter = limiter
	}
	if cfg.PeerPerMinute == 0 {
		cfg.PeerPerMinute = DefaultPeerPerMinute
	}
	peerLimiter, err := relaymesh.NewWindowLimiter(cfg.PeerPerMinute, 60, 4096)
	if err != nil {
		return nil, err
	}
	rpcLimiter, err := relaymesh.NewWindowLimiter(gossipBudget(cfg.PeerPerMinute), 60, 4096)
	if err != nil {
		return nil, err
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
		host: h, store: store, peerLimiter: peerLimiter, rpcLimiter: rpcLimiter,
		seen: newSeenCache(maxSeen, seenTTL), deliver: cfg.Deliver,
		inboundByPeer: make(map[peer.ID]int),
		topics:        make(map[relaymesh.Topic]*pubsub.Topic),
		ctx:           ctx, cancel: cancel, timeout: cfg.SyncTimeout,
	}
	ps, err := pubsub.NewGossipSub(ctx, h,
		pubsub.WithMaxMessageSize(128<<10),
		pubsub.WithAppSpecificRpcInspector(m.inspectRPC),
		peerScore(names),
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
	bootstrap := make(map[peer.ID][]ma.Multiaddr)
	for _, p := range cfg.Bootstrap {
		bootstrap[p.ID] = append(bootstrap[p.ID], p.Addrs...)
	}
	for id, addrs := range bootstrap {
		m.wg.Add(1)
		go m.redial(peer.AddrInfo{ID: id, Addrs: addrs})
	}
	return m, nil
}

func (m *Mesh) redial(p peer.AddrInfo) {
	defer m.wg.Done()
	delay := time.Second
	for m.ctx.Err() == nil {
		if m.host.Network().Connectedness(p.ID) == network.Connected {
			delay = time.Second
		} else {
			ctx, cancel := context.WithTimeout(m.ctx, 10*time.Second)
			err := m.host.Connect(ctx, p)
			cancel()
			if err != nil && m.ctx.Err() == nil {
				log.Printf("connect %s: %v", p.ID, err)
				delay = min(2*delay, time.Minute)
			} else {
				delay = time.Second
			}
		}
		select {
		case <-m.ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func peerScore(names []string) pubsub.Option {
	topics := make(map[string]*pubsub.TopicScoreParams, len(names))
	for _, name := range names {
		topics[name] = &pubsub.TopicScoreParams{
			TopicWeight: 1, TimeInMeshQuantum: time.Second,
			InvalidMessageDeliveriesWeight: -1,
			InvalidMessageDeliveriesDecay:  pubsub.ScoreParameterDecay(5 * time.Minute),
		}
	}
	return pubsub.WithPeerScore(&pubsub.PeerScoreParams{
		Topics: topics, AppSpecificScore: func(peer.ID) float64 { return 0 },
		DecayInterval: time.Second, DecayToZero: 0.01, RetainScore: 10 * time.Minute,
	}, &pubsub.PeerScoreThresholds{
		GossipThreshold: -4, PublishThreshold: -9, GraylistThreshold: -36,
		AcceptPXThreshold: 10,
	})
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
			msg, err := sub.Next(m.ctx)
			if err != nil {
				return
			}
			if m.deliver == nil {
				continue
			}
			if e, err := DecodeEnvelope(msg.Data); err == nil {
				m.deliver(e)
			}
		}
	}()
	return nil
}

func now() uint64 { return uint64(time.Now().Unix()) }

func benign(err error) bool {
	return errors.Is(err, relaymesh.ErrDuplicate) || errors.Is(err, relaymesh.ErrStaleNonce) ||
		errors.Is(err, relaymesh.ErrRateLimited) || errors.Is(err, relaymesh.ErrTopicFull) ||
		errors.Is(err, relaymesh.ErrTooManyTopics) || errors.Is(err, relaymesh.ErrExpired) || errors.Is(err, relaymesh.ErrTTL)
}

// Peer IDs have variable length. Key the windows by the full forwarding ID.
func peerKey(id peer.ID) [32]byte { return sha256.Sum256([]byte(id)) }

func (m *Mesh) allowPeer(id peer.ID) bool {
	return m.peerLimiter.Allow(peerKey(id), now())
}

// GossipSub marks IDs seen before topic validation. Trim excess publishes
// here so another peer can deliver them and mixed RPCs keep their control
// messages and subscriptions.
//
// A copy of a stored envelope is dropped without charging the record budget, so
// neighbors that deliver the same records do not use up each other's room. The
// content decides, because a replay can carry a fresh GossipSub ID that would cost
// a signature check and a place in the GossipSub cache. Every publish first counts
// against a larger budget, which bounds the hashing a peer can cause.
func (m *Mesh) inspectRPC(from peer.ID, rpc *pubsub.RPC) error {
	kept := rpc.Publish[:0]
	for _, msg := range rpc.Publish {
		if !m.rpcLimiter.Allow(peerKey(from), now()) {
			break
		}
		if m.seen.has(sha256.Sum256(msg.GetData()), now()) {
			continue
		}
		if !m.allowPeer(from) {
			break
		}
		kept = append(kept, msg)
	}
	clear(rpc.Publish[len(kept):])
	rpc.Publish = kept
	return nil
}

func (m *Mesh) validate(_ context.Context, _ peer.ID, msg *pubsub.Message) pubsub.ValidationResult {
	e, err := DecodeEnvelope(msg.Data)
	if err != nil || e.Topic.String() != msg.GetTopic() {
		return pubsub.ValidationReject
	}
	err = m.put(e, msg.Data)
	switch {
	case err == nil:
		return pubsub.ValidationAccept
	case benign(err):
		return pubsub.ValidationIgnore
	default:
		return pubsub.ValidationReject
	}
}

func (m *Mesh) Host() host.Host         { return m.host }
func (m *Mesh) Store() *relaymesh.Store { return m.store }
func (m *Mesh) ID() peer.ID             { return m.host.ID() }

// Addrs includes the certificate hashes for WebRTC direct.
func (m *Mesh) Addrs() []ma.Multiaddr { return m.host.Network().ListenAddresses() }

// BrowserMetadata returns the TLS indication and all certificate hashes
// advertised in a listen address.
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
