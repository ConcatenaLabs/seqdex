package relayp2p

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/libp2p/go-libp2p"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	pb "github.com/libp2p/go-libp2p-pubsub/pb"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/transport/websocket"
	ma "github.com/multiformats/go-multiaddr"
)

const tcpAddr = "/ip4/127.0.0.1/tcp/0"

var genesis = [32]byte{1}
var locks = relaymesh.LocksTopic(genesis)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func config() Config {
	return Config{Topics: []relaymesh.Topic{locks}, Store: relaymesh.StoreConfig{Policy: relaymesh.Policy{Genesis: genesis}}, SyncInterval: -1}
}

func mesh(t *testing.T, c Config) *Mesh {
	t.Helper()
	m, err := New(context.Background(), c)
	check(t, err)
	t.Cleanup(func() { check(t, m.Close()) })
	return m
}

func connect(t *testing.T, h host.Host, m *Mesh) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	check(t, h.Connect(ctx, peer.AddrInfo{ID: m.ID(), Addrs: m.Addrs()}))
}

func eventually(t *testing.T, ok func() bool) {
	t.Helper()
	until := time.Now().Add(6 * time.Second)
	for !ok() {
		if time.Now().After(until) {
			t.Fatal("condition timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func signed(t *testing.T, topic relaymesh.Topic, id byte, size int, expired bool) *relaymesh.Envelope {
	t.Helper()
	key, _ := btcec.PrivKeyFromBytes([]byte{1})
	ts := now()
	if expired {
		ts -= 600
	}
	e := &relaymesh.Envelope{
		Topic: topic, Kind: relaymesh.KindOffer, OfferID: [32]byte{id}, Nonce: 1,
		Timestamp: ts, ExpiresAtUnix: ts + 300, Payload: bytes.Repeat([]byte{id}, size),
	}
	copy(e.MakerPubkey[:], schnorr.SerializePubKey(key.PubKey()))
	digest := e.SigningDigest()
	sig, err := schnorr.Sign(key, digest[:])
	check(t, err)
	copy(e.Signature[:], sig.Serialize())
	return e
}

// Wait for both edges to be grafted, without forwarding the readiness probe.
func ready(t *testing.T, m *Mesh, topic relaymesh.Topic) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	data, err := EncodeEnvelope(signed(t, topic, 255, 1, false))
	check(t, err)
	check(t, m.topics[topic].Publish(ctx, data, pubsub.WithLocalPublication(true), pubsub.WithReadiness(pubsub.MinTopicSize(2))))
}

func TestGossip(t *testing.T) {
	offers, err := relaymesh.OfferTopic(genesis, relaymesh.NamespaceExplicit, "SEQ", "BTC")
	check(t, err)
	for transport, addr := range map[string]string{"tcp": tcpAddr, "quic-v1": "/ip4/127.0.0.1/udp/0/quic-v1", "websocket": tcpAddr + "/ws"} {
		t.Run(transport, func(t *testing.T) {
			cfg := config()
			cfg.Listen = []string{addr}
			cfg.Topics = append(cfg.Topics, offers, relaymesh.PerpMakersTopic(genesis), relaymesh.PerpQuotesTopic(genesis, 3))
			a, b, c := mesh(t, cfg), mesh(t, cfg), mesh(t, cfg)
			connect(t, a.Host(), b)
			connect(t, c.Host(), b)
			for _, conn := range b.Host().Network().Conns() {
				if got := conn.ConnState().Transport; got != transport {
					t.Fatalf("transport %q", got)
				}
			}
			for _, topic := range cfg.Topics {
				ready(t, b, topic)
				e := signed(t, topic, 1, 16, false)
				check(t, a.Publish(context.Background(), e))
				eventually(t, func() bool {
					got, ok := c.Store().Get(topic, e.SigningDigest(), now())
					return ok && reflect.DeepEqual(e, got)
				})
			}
			if len(a.Host().Network().Peers()) != 1 {
				t.Fatal("unexpected direct path")
			}
			found := false
			for _, s := range a.Host().Network().ConnsToPeer(b.ID())[0].GetStreams() {
				if s.Protocol() == pubsub.GossipSubID_v11 {
					found = true
				}
			}
			if !found {
				t.Fatal("missing v1.1 stream")
			}
		})
	}
}

func TestBrowserListeners(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	cfg := config()
	cfg.Listen = []string{tcpAddr + "/wss", "/ip4/127.0.0.1/udp/0/quic-v1/webtransport", "/ip4/127.0.0.1/udp/0/webrtc-direct"}
	cfg.WSSTLS = &tls.Config{Certificates: server.TLS.Certificates}
	m := mesh(t, cfg)
	if len(m.Addrs()) != 3 {
		t.Fatalf("listeners %v", m.Addrs())
	}
	for _, a := range m.Addrs() {
		usesTLS, hashes := BrowserMetadata(a)
		if strings.HasSuffix(a.String(), "/tls/ws") {
			if !usesTLS {
				t.Fatal("missing WSS TLS indication")
			}
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			dialer, err := libp2p.New(libp2p.NoListenAddrs, libp2p.Transport(websocket.New,
				websocket.WithTLSClientConfig(&tls.Config{RootCAs: roots})))
			check(t, err)
			defer dialer.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err = dialer.Connect(ctx, peer.AddrInfo{ID: m.ID(), Addrs: []ma.Multiaddr{a}})
			cancel()
			check(t, err)
			continue
		}
		if len(hashes) == 0 || usesTLS != strings.Contains(a.String(), "/webtransport/") {
			t.Fatalf("unexpected browser metadata for %s", a)
		}
		// A fresh peer for each address prevents connection reuse.
		client := mesh(t, config())
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := client.Host().Connect(ctx, peer.AddrInfo{ID: m.ID(), Addrs: []ma.Multiaddr{a}})
		cancel()
		check(t, err)
		e := signed(t, locks, byte(len(m.Store().Keys(locks, now()))+1), 32, false)
		_, err = client.Store().Put(e, now())
		check(t, err)
		check(t, client.Sync(context.Background(), m.ID(), locks))
		if _, ok := m.Store().Get(locks, e.SigningDigest(), now()); !ok {
			t.Fatalf("missing record via %s", a)
		}
	}
}

// Use unfiltered peers at both ends so the middle relay is the only validator.
func barePeer(t *testing.T, mid *Mesh) (*pubsub.Topic, *pubsub.Subscription) {
	t.Helper()
	h, err := newHost(Config{})
	check(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); check(t, h.Close()) })
	ps, err := pubsub.NewGossipSub(ctx, h)
	check(t, err)
	topic, err := ps.Join(locks.String())
	check(t, err)
	sub, err := topic.Subscribe()
	check(t, err)
	connect(t, h, mid)
	return topic, sub
}

func TestRejectBeforeForwarding(t *testing.T) {
	mid := mesh(t, config())
	src, _ := barePeer(t, mid)
	_, sink := barePeer(t, mid)
	ready(t, mid, locks)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	encode := func(e *relaymesh.Envelope) []byte {
		b, err := EncodeEnvelope(e)
		check(t, err)
		return b
	}
	valid := encode(signed(t, locks, 1, 1, false))
	forged := bytes.Clone(valid)
	forged[len(forged)-1] ^= 1
	name := locks.String()
	for label, data := range map[string][]byte{
		"malformed":     {1, 2},
		"expired":       encode(signed(t, locks, 2, 1, true)),
		"oversized":     append(encode(signed(t, locks, 3, relaymesh.MaxFrameBytes, false)), 0),
		"wrong genesis": encode(signed(t, relaymesh.LocksTopic([32]byte{2}), 4, 1, false)),
		"wrong topic":   encode(signed(t, relaymesh.PerpMakersTopic(genesis), 5, 1, false)),
		"forged":        forged,
	} {
		msg := &pubsub.Message{Message: &pb.Message{Topic: &name, Data: data}}
		if mid.validate(ctx, "", msg) != pubsub.ValidationReject {
			t.Fatalf("did not reject %s", label)
		}
		check(t, src.Publish(ctx, data, pubsub.WithReadiness(pubsub.MinTopicSize(1))))
	}
	check(t, src.Publish(ctx, valid))
	msg, err := sink.Next(ctx)
	check(t, err)
	if !bytes.Equal(msg.Data, valid) {
		t.Fatal("invalid message forwarded")
	}
	quiet, stop := context.WithTimeout(ctx, 350*time.Millisecond)
	defer stop()
	if _, err := sink.Next(quiet); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unexpected delivery: %v", err)
	}
	if n := len(mid.Store().Keys(locks, now())); n != 2 {
		t.Fatalf("stored %d, want valid and readiness probe", n)
	}
}

func TestSync(t *testing.T) {
	a, b := mesh(t, config()), mesh(t, config())
	for i := 1; i <= 80; i++ {
		m := a
		if i%2 == 0 {
			m = b
		}
		size := 1
		if i <= 2 {
			size = relaymesh.MaxFrameBytes
		}
		_, err := m.Store().Put(signed(t, locks, byte(i), size, false), now())
		check(t, err)
	}
	connect(t, a.Host(), b)
	check(t, a.Sync(context.Background(), b.ID(), locks))
	x, y := a.Store().Snapshot(locks, now()), b.Store().Snapshot(locks, now())
	if len(x) != 80 || !reflect.DeepEqual(x, y) {
		t.Fatalf("different stores: %d and %d", len(x), len(y))
	}
	check(t, b.Sync(context.Background(), a.ID(), locks))
}

func TestSyncValidatesTransfers(t *testing.T) {
	m := mesh(t, config())
	for _, test := range []struct {
		name  string
		topic relaymesh.Topic
		want  error
	}{
		{"other topic", relaymesh.PerpMakersTopic(genesis), relaymesh.ErrTopic},
		{"invalid signature", locks, relaymesh.ErrSignature},
		{"unrequested ID", locks, relaymesh.ErrRecord},
	} {
		t.Run(test.name, func(t *testing.T) {
			e := signed(t, test.topic, 1, 1, false)
			var wanted map[[32]byte]bool
			switch test.want {
			case relaymesh.ErrSignature:
				e.Signature[0] ^= 1
			case relaymesh.ErrRecord:
				wanted = map[[32]byte]bool{}
			}
			h, err := header(e)
			check(t, err)
			var frames bytes.Buffer
			for _, frame := range [][]byte{h, e.Payload, end} {
				check(t, writeFrame(&frames, frame))
			}
			if err := m.receiveRecords(&frames, locks, wanted); !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
			if len(m.Store().Keys(test.topic, now())) != 0 {
				t.Fatal("unexpected record")
			}
		})
	}
}

func TestPeriodicSync(t *testing.T) {
	cfg := config()
	cfg.SyncInterval = 50 * time.Millisecond
	a, b := mesh(t, cfg), mesh(t, config())
	connect(t, a.Host(), b)
	_, err := b.Store().Put(signed(t, locks, 1, 1, false), now())
	check(t, err)
	eventually(t, func() bool { return len(a.Store().Keys(locks, now())) == 1 })
}

func TestSyncBounds(t *testing.T) {
	cfg := config()
	cfg.SyncTimeout = 250 * time.Millisecond
	a, b := mesh(t, cfg), mesh(t, cfg)
	connect(t, a.Host(), b)
	oversize := binary.BigEndian.AppendUint32(nil, relaymesh.MaxFrameBytes+1)
	if _, err := readFrame(bytes.NewReader(oversize)); !errors.Is(err, relaymesh.ErrOversized) {
		t.Fatal(err)
	}
	if err := writeFrame(io.Discard, make([]byte, relaymesh.MaxFrameBytes+1)); !errors.Is(err, relaymesh.ErrOversized) {
		t.Fatal(err)
	}
	for _, data := range [][]byte{oversize, {0, 0}} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		s, err := a.Host().NewStream(ctx, b.ID(), "/seqdex/negentropy/1.0.0")
		cancel()
		check(t, err)
		check(t, s.SetDeadline(time.Now().Add(2*time.Second)))
		start := time.Now()
		_, err = s.Write(data)
		check(t, err)
		_, err = s.Read(make([]byte, 1))
		s.Close()
		if err == nil || time.Since(start) > time.Second {
			t.Fatalf("stream was not reset promptly: %v", err)
		}
	}
	b.Host().SetStreamHandler(SyncProtocol, func(s network.Stream) {
		defer s.Close()
		io.Copy(io.Discard, s)
	})
	start := time.Now()
	err := a.Sync(context.Background(), b.ID(), locks)
	if err == nil || time.Since(start) > time.Second {
		t.Fatalf("unbounded sync: %v", err)
	}
}
