package relayp2p

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
	protoio "github.com/gogo/protobuf/io"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	pb "github.com/libp2p/go-libp2p-pubsub/pb"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

func records(t *testing.T, envelopes ...*relaymesh.Envelope) *bytes.Buffer {
	t.Helper()
	var frames bytes.Buffer
	for _, e := range envelopes {
		h, err := header(e)
		check(t, err)
		check(t, writeFrame(&frames, h))
		check(t, writeFrame(&frames, e.Payload))
	}
	check(t, writeFrame(&frames, end))
	return &frames
}

func validate(t *testing.T, m *Mesh, from peer.ID, e *relaymesh.Envelope, want pubsub.ValidationResult) {
	t.Helper()
	name := e.Topic.String()
	b, err := EncodeEnvelope(e)
	check(t, err)
	msg := &pubsub.Message{Message: &pb.Message{Topic: &name, Data: b}}
	if got := m.validate(context.Background(), from, msg); got != want {
		t.Fatalf("validation from %s got %v, want %v", from, got, want)
	}
}

func TestSharedPeerBudget(t *testing.T) {
	cfg := config()
	cfg.PeerPerMinute = 1
	m := mesh(t, cfg)
	publishes := func(id peer.ID) int {
		t.Helper()
		rpc := &pubsub.RPC{RPC: pb.RPC{Control: &pb.ControlMessage{}}}
		check(t, m.inspectRPC(id, rpc))
		rpc.Publish = []*pb.Message{{}, {}}
		check(t, m.inspectRPC(id, rpc))
		return len(rpc.Publish)
	}
	if publishes("first") != 1 {
		t.Fatal("expected one publish within budget")
	}
	b := signed(t, locks, 2, 1, false)
	check(t, m.receiveRecords(records(t, b), "first", locks, nil))
	if _, ok := m.Store().Get(locks, b.SigningDigest(), now()); ok {
		t.Fatal("sync exceeded gossip budget")
	}
	check(t, m.receiveRecords(records(t, b), "second", locks, nil))
	if _, ok := m.Store().Get(locks, b.SigningDigest(), now()); !ok {
		t.Fatal("second peer was limited")
	}
	if publishes("second") != 0 {
		t.Fatal("gossip exceeded sync budget")
	}
	if publishes("third") != 1 {
		t.Fatal("third peer was limited")
	}
}

func TestOverBudgetPublishDoesNotSuppressRedelivery(t *testing.T) {
	cfg := config()
	cfg.PeerPerMinute = 1
	m := mesh(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	// Capture one signed publication locally so both forwarders use the
	// same author, sequence number and signature.
	src, sub := barePeer(t, m)
	e := signed(t, locks, 1, 1, false)
	data, err := EncodeEnvelope(e)
	check(t, err)
	check(t, src.Publish(ctx, data, pubsub.WithLocalPublication(true)))
	msg, err := sub.Next(ctx)
	check(t, err)

	deliveries, err := m.topics[locks].Subscribe()
	check(t, err)
	defer deliveries.Cancel()
	forward := func(exhausted bool) peer.ID {
		t.Helper()
		h, err := newHost(Config{})
		check(t, err)
		t.Cleanup(func() { h.Close() })
		h.SetStreamHandler(pubsub.GossipSubID_v11, func(s network.Stream) {
			defer s.Close()
			io.Copy(io.Discard, s)
		})
		connect(t, h, m)
		if exhausted && !m.allowPeer(h.ID()) {
			t.Fatal("missing initial peer budget")
		}
		s, err := h.NewStream(ctx, m.ID(), pubsub.GossipSubID_v11)
		check(t, err)
		defer s.Close()
		// The subscription confirms processing of this RPC even when
		// the publish is over budget.
		name, subscribe := locks.String(), true
		check(t, protoio.NewDelimitedWriter(s).WriteMsg(&pb.RPC{
			Subscriptions: []*pb.RPC_SubOpts{{Topicid: &name, Subscribe: &subscribe}},
			Publish:       []*pb.Message{msg.Message},
		}))
		eventually(t, func() bool { return slices.Contains(m.topics[locks].ListPeers(), h.ID()) })
		return h.ID()
	}
	forward(true)
	honest := forward(false)
	got, err := deliveries.Next(ctx)
	check(t, err)
	if got.ReceivedFrom != honest || !bytes.Equal(got.Data, data) {
		t.Fatal("expected the signed publication from the honest peer")
	}
	if _, ok := m.Store().Get(locks, e.SigningDigest(), now()); !ok {
		t.Fatal("missing redelivered record")
	}
}

func TestMakerBudgetAndBenignValidation(t *testing.T) {
	cfg := config()
	cfg.MakerPerMinute = 1
	m := mesh(t, cfg)
	a, b := signed(t, locks, 1, 1, false), signed(t, locks, 2, 1, false)
	validate(t, m, "first", a, pubsub.ValidationAccept)
	validate(t, m, "second", a, pubsub.ValidationIgnore)
	if _, err := m.Store().Put(b, now()); !errors.Is(err, relaymesh.ErrRateLimited) {
		t.Fatal(err)
	}
	validate(t, m, "second", b, pubsub.ValidationIgnore)
	validate(t, m, "second", signed(t, locks, 3, 1, true), pubsub.ValidationIgnore)
	long := signed(t, locks, 4, 1, false)
	long.ExpiresAtUnix += relaymesh.DefaultMaxTTL
	sign(t, long)
	validate(t, m, "second", long, pubsub.ValidationIgnore)
}

func TestInvalidDeliveryPenalty(t *testing.T) {
	h, err := newHost(Config{})
	check(t, err)
	defer h.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	name := locks.String()
	var scored, penalized atomic.Bool
	inspect := pubsub.PeerScoreInspectFn(func(scores map[peer.ID]float64) {
		for _, score := range scores {
			scored.Store(true)
			if score < -2 {
				penalized.Store(true)
			}
		}
	})
	wait := func(what string, ok func() bool) {
		t.Helper()
		for !ok() {
			select {
			case <-ctx.Done():
				t.Fatal(what)
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	ps, err := pubsub.NewGossipSub(ctx, h, peerScore([]string{name}), pubsub.WithPeerScoreInspect(inspect, 20*time.Millisecond))
	check(t, err)
	m := mesh(t, config())
	check(t, ps.RegisterTopicValidator(name, m.validate))
	topic, err := ps.Join(name)
	check(t, err)
	sub, err := topic.Subscribe()
	check(t, err)
	defer sub.Cancel()
	// The first rejection makes the score negative, which costs the sender its
	// place in the mesh. Flood publishing needs only the subscription.
	src, _ := barePeer(t, &Mesh{host: h}, pubsub.WithFloodPublish(true))
	wait("missing subscription", func() bool { return slices.Contains(src.ListPeers(), h.ID()) })
	// GossipSub can announce its subscriptions to a peer, and get messages back,
	// before it starts to score that peer. Those would go unpunished.
	wait("the sender is not scored", scored.Load)
	for i := range 3 {
		check(t, src.Publish(ctx, []byte{byte(i)}))
	}
	wait("repeated invalid deliveries did not reduce the score", penalized.Load)
}

func TestSyncSkipsCapacityAndTTL(t *testing.T) {
	cfg := config()
	cfg.Store.MaxTombstonesPerTopic = 1
	m := mesh(t, cfg)
	cancel := func(id byte) *relaymesh.Envelope {
		e := signed(t, locks, id, 1, false)
		e.Kind = relaymesh.KindOfferCancel
		sign(t, e)
		return e
	}
	_, err := m.Store().Put(cancel(1), now())
	check(t, err)
	full := cancel(2)
	if _, err = m.Store().Put(full, now()); !errors.Is(err, relaymesh.ErrTopicFull) {
		t.Fatal(err)
	}
	validate(t, m, "remote", full, pubsub.ValidationIgnore)
	long := signed(t, locks, 3, 1, false)
	long.ExpiresAtUnix += relaymesh.DefaultMaxTTL
	sign(t, long)
	valid := signed(t, locks, 4, 1, false)
	check(t, m.receiveRecords(records(t, full, long, valid), "remote", locks, nil))
	if _, ok := m.Store().Get(locks, valid.SigningDigest(), now()); !ok {
		t.Fatal("missing record after skipped records")
	}
}

func TestBootstrapReconnect(t *testing.T) {
	b := mesh(t, config())
	cfg := config()
	cfg.Bootstrap = []peer.AddrInfo{{ID: b.ID(), Addrs: b.Addrs()}}
	a := mesh(t, cfg)
	connected := func() bool { return a.Host().Network().Connectedness(b.ID()) == network.Connected }
	eventually(t, connected)
	old := a.Host().Network().ConnsToPeer(b.ID())[0]
	check(t, a.Host().Network().ClosePeer(b.ID()))
	eventually(t, func() bool {
		for _, conn := range a.Host().Network().ConnsToPeer(b.ID()) {
			if conn.ID() != old.ID() {
				return true
			}
		}
		return false
	})
}

func TestStalledSyncDoesNotBlockPeer(t *testing.T) {
	cfg := config()
	cfg.SyncInterval = 30 * time.Millisecond
	cfg.SyncTimeout = 15 * time.Second
	a, slow, healthy := mesh(t, cfg), mesh(t, config()), mesh(t, config())
	var calls atomic.Int32
	slow.Host().SetStreamHandler(SyncProtocol, func(s network.Stream) {
		defer s.Close()
		calls.Add(1)
		io.Copy(io.Discard, s)
	})
	connect(t, a.Host(), slow)
	eventually(t, func() bool { return calls.Load() > 0 })
	_, err := healthy.Store().Put(signed(t, locks, 1, 1, false), now())
	check(t, err)
	connect(t, a.Host(), healthy)
	eventually(t, func() bool { return len(a.Store().Keys(locks, now())) == 1 })
	if calls.Load() != 1 {
		t.Fatal("overlapping syncs to a stalled peer")
	}
}

func TestInboundSyncCap(t *testing.T) {
	server, busy, honest := mesh(t, config()), mesh(t, config()), mesh(t, config())
	connect(t, busy.Host(), server)
	connect(t, honest.Host(), server)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	open := func(client *Mesh) network.Stream {
		t.Helper()
		s, err := client.Host().NewStream(ctx, server.ID(), SyncProtocol)
		check(t, err)
		check(t, s.SetDeadline(time.Now().Add(5*time.Second)))
		_, err = s.Write([]byte{0})
		check(t, err)
		return s
	}
	expectReset := func(client *Mesh) {
		t.Helper()
		extra := open(client)
		defer extra.Close()
		check(t, extra.SetReadDeadline(time.Now().Add(time.Second)))
		if _, err := extra.Read(make([]byte, 1)); !errors.Is(err, network.ErrReset) {
			t.Fatalf("excess stream: %v", err)
		}
	}
	waitFor := func(n int) {
		t.Helper()
		eventually(t, func() bool {
			server.inboundMu.Lock()
			defer server.inboundMu.Unlock()
			return server.inbound == n && (n != 0 || len(server.inboundByPeer) == 0)
		})
	}
	var streams []network.Stream
	for range maxInboundSyncPerPeer {
		streams = append(streams, open(busy))
	}
	waitFor(len(streams))
	expectReset(busy)
	check(t, honest.Sync(ctx, server.ID(), locks))
	waitFor(len(streams))

	// Fill the remaining slots with distinct peers to exercise the global cap.
	for len(streams) < maxInboundSync {
		client := mesh(t, config())
		connect(t, client.Host(), server)
		for range maxInboundSyncPerPeer {
			streams = append(streams, open(client))
		}
	}
	waitFor(maxInboundSync)
	expectReset(honest)
	for _, s := range streams {
		s.Reset()
	}
	waitFor(0)
	check(t, busy.Sync(ctx, server.ID(), locks))
}

func TestWebTransportDisabled(t *testing.T) {
	const addr = "/ip4/127.0.0.1/udp/0/quic-v1/webtransport"
	for _, cert := range []*tls.Config{nil, {}} {
		cfg := config()
		cfg.WSSTLS = cert
		m := mesh(t, cfg)
		if err := m.Host().Network().Listen(ma.StringCast(addr)); err == nil {
			t.Fatal("WebTransport listener enabled")
		}
	}
}

func TestSyncFailureBackoff(t *testing.T) {
	cfg := config()
	cfg.SyncInterval = 30 * time.Millisecond
	a, b := mesh(t, cfg), mesh(t, config())
	calls := make(chan time.Time, 2)
	b.Host().SetStreamHandler(SyncProtocol, func(s network.Stream) {
		select {
		case calls <- time.Now():
		default:
		}
		s.Reset()
	})
	connect(t, a.Host(), b)
	next := func() time.Time {
		select {
		case at := <-calls:
			return at
		case <-time.After(5 * time.Second):
			t.Fatal("missing sync attempt")
		}
		return time.Time{}
	}
	first := next()
	if gap := next().Sub(first); gap < time.Second {
		t.Fatalf("retried after %v", gap)
	}
}
