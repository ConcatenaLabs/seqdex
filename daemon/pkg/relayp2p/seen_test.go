package relayp2p

import (
	"bytes"
	"context"
	"crypto/sha256"
	"math"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	pb "github.com/libp2p/go-libp2p-pubsub/pb"
	"github.com/libp2p/go-libp2p/core/peer"
)

func encoded(t *testing.T, e *relaymesh.Envelope) []byte {
	t.Helper()
	b, err := EncodeEnvelope(e)
	check(t, err)
	return b
}

// inspect returns the publishes of one RPC that pass the peer budgets.
func inspect(t *testing.T, m *Mesh, from peer.ID, data ...[]byte) [][]byte {
	t.Helper()
	rpc := &pubsub.RPC{}
	for _, d := range data {
		rpc.Publish = append(rpc.Publish, &pb.Message{Data: d})
	}
	check(t, m.inspectRPC(from, rpc))
	var kept [][]byte
	for _, msg := range rpc.Publish {
		kept = append(kept, msg.Data)
	}
	return kept
}

func TestDuplicatesSpareRecordBudget(t *testing.T) {
	cfg := config()
	cfg.PeerPerMinute = 2
	m := mesh(t, cfg)
	gossiped, synced := signed(t, locks, 1, 1, false), signed(t, locks, 2, 1, false)
	validate(t, m, "origin", gossiped, pubsub.ValidationAccept)
	check(t, m.receiveRecords(records(t, synced), "origin", locks, nil))

	// Duplicates come before, between and after the new records of one RPC.
	a, b := encoded(t, gossiped), encoded(t, synced)
	x, y, z := encoded(t, signed(t, locks, 3, 1, false)), encoded(t, signed(t, locks, 4, 1, false)), encoded(t, signed(t, locks, 5, 1, false))
	kept := inspect(t, m, "neighbor", a, b, x, a, y, b)
	if len(kept) != 2 || !bytes.Equal(kept[0], x) || !bytes.Equal(kept[1], y) {
		t.Fatalf("kept %d publishes, want the two new ones", len(kept))
	}
	if len(inspect(t, m, "neighbor", z)) != 0 {
		t.Fatal("new records exceeded their budget")
	}
}

func TestReplayBudget(t *testing.T) {
	cfg := config()
	cfg.PeerPerMinute = 2
	m := mesh(t, cfg)
	e := signed(t, locks, 1, 1, false)
	validate(t, m, "origin", e, pubsub.ValidationAccept)
	replay, fresh := encoded(t, e), encoded(t, signed(t, locks, 2, 1, false))
	for range gossipBudget(cfg.PeerPerMinute) {
		if len(inspect(t, m, "replayer", replay)) != 0 {
			t.Fatal("replay reached GossipSub")
		}
	}
	// Out of budget, even a new record is dropped before it is hashed.
	if len(inspect(t, m, "replayer", fresh)) != 0 {
		t.Fatal("replays are unbounded")
	}
	// The replayer used up neither the budget of others nor its own for sync.
	if len(inspect(t, m, "honest", replay, fresh)) != 1 {
		t.Fatal("honest peer starved")
	}
	synced := signed(t, locks, 3, 1, false)
	check(t, m.receiveRecords(records(t, synced), "replayer", locks, nil))
	if _, ok := m.Store().Get(locks, synced.SigningDigest(), now()); !ok {
		t.Fatal("replays used up the sync budget")
	}
}

// grafted signals when GossipSub adds a peer to the mesh of a topic.
type grafted chan struct{}

func (g grafted) Trace(e *pb.TraceEvent) {
	if e.GetType() == pb.TraceEvent_GRAFT {
		select {
		case g <- struct{}{}:
		default:
		}
	}
}

// GossipSub gives every publication a fresh ID, so its own cache does not stop
// one envelope from being published over and over.
func TestReplayWithFreshMessageIDs(t *testing.T) {
	cfg := config()
	cfg.PeerPerMinute = 5
	m := mesh(t, cfg)
	graft := make(grafted, 1)
	src, _ := barePeer(t, m, pubsub.WithEventTracer(graft))
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	// MinTopicSize also counts a peer whose subscription arrives before the
	// router knows its protocol. If the router learns it before the publish is
	// routed, the peer is not in the mesh yet and the message is lost.
	select {
	case <-graft:
	case <-ctx.Done():
		t.Fatal("the relay was not grafted")
	}
	first, last := signed(t, locks, 1, 1, false), signed(t, locks, 2, 1, false)
	publish := func(e *relaymesh.Envelope) {
		t.Helper()
		check(t, src.Publish(ctx, encoded(t, e)))
	}
	stored := func(e *relaymesh.Envelope) func() bool {
		return func() bool { _, ok := m.Store().Get(locks, e.SigningDigest(), now()); return ok }
	}
	publish(first)
	eventually(t, stored(first))
	// The relay stores an envelope just before it remembers the encoding. A
	// replay in between is charged like a new record.
	eventually(t, func() bool { return m.seen.has(sha256.Sum256(encoded(t, first)), now()) })
	for range 3 * cfg.PeerPerMinute {
		publish(first)
	}
	publish(last)
	eventually(t, stored(last))
}

func TestOnlyStoredEnvelopesAreSeen(t *testing.T) {
	cfg := config()
	cfg.MakerPerMinute = 1
	m := mesh(t, cfg)
	good := signed(t, locks, 1, 1, false)
	forged := signed(t, locks, 2, 1, false)
	forged.Signature[0] ^= 1
	validate(t, m, "peer", forged, pubsub.ValidationReject)
	validate(t, m, "peer", good, pubsub.ValidationAccept)
	// The same record under another signature is a duplicate to the store, but
	// its sender may not fill the cache with such variants.
	variant := *good
	variant.Signature[0] ^= 1
	validate(t, m, "peer", &variant, pubsub.ValidationIgnore)
	limited := signed(t, locks, 3, 1, false)
	validate(t, m, "peer", limited, pubsub.ValidationIgnore)
	for _, e := range []*relaymesh.Envelope{forged, &variant, limited} {
		if m.seen.has(sha256.Sum256(encoded(t, e)), now()) {
			t.Fatal("remembered an envelope that was not stored")
		}
	}
	if !m.seen.has(sha256.Sum256(encoded(t, good)), now()) {
		t.Fatal("forgot a stored envelope")
	}
}

func TestSeenCacheBounds(t *testing.T) {
	c := newSeenCache(3, 10)
	for i := byte(0); i < 5; i++ {
		c.add([32]byte{i}, 100)
		c.add([32]byte{i}, 100)
	}
	if len(c.byKey) != 3 || c.order.Len() != 3 || c.has([32]byte{1}, 100) || !c.has([32]byte{2}, 100) {
		t.Fatalf("%d keys, %d in order", len(c.byKey), c.order.Len())
	}
	if !c.has([32]byte{4}, 109) || c.has([32]byte{4}, 110) {
		t.Fatal("wrong lifetime")
	}
	if len(c.byKey) != 0 || c.order.Len() != 0 {
		t.Fatal("expired entries were kept")
	}
	if got := gossipBudget(math.MaxInt); got <= 0 {
		t.Fatalf("budget overflow: %d", got)
	}
}

func TestSeenCacheReplacesExpiredKey(t *testing.T) {
	c, key := newSeenCache(3, 10), [32]byte{1}
	c.add(key, 100)
	c.add(key, 111)
	if !c.has(key, 111) || !c.has(key, 120) {
		t.Fatal("lost a key that was added again after it expired")
	}
	if c.has(key, 121) || len(c.byKey) != 0 || c.order.Len() != 0 {
		t.Fatal("wrong lifetime of the replacement")
	}
}

func TestDeliver(t *testing.T) {
	got := make(chan *relaymesh.Envelope, 4)
	cfg := config()
	cfg.Deliver = func(e *relaymesh.Envelope) { got <- e }
	a, b := mesh(t, config()), mesh(t, cfg)
	connect(t, a.Host(), b)
	_, err := b.Store().Put(signed(t, locks, 9, 1, false), now())
	check(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	e := signed(t, locks, 1, 8, false)
	check(t, a.topics[locks].Publish(ctx, encoded(t, e), pubsub.WithReadiness(pubsub.MinTopicSize(1))))
	select {
	case d := <-got:
		if d.SigningDigest() != e.SigningDigest() || d.Signature != e.Signature {
			t.Fatal("delivered another envelope")
		}
	case <-time.After(6 * time.Second):
		t.Fatal("envelope was not delivered")
	}
}
