package main

import (
	"context"
	"log"
	"net/http"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
	"github.com/aejkcs50/seqdex/daemon/pkg/relayp2p"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

const (
	// seqobd admits a burst of 60 POSTs and then one per second from an address.
	bridgePause     = 5 * time.Second
	maxBridgeRetry  = 10 * time.Minute
	bridgeQueue     = 1024
	lockEnvelopeTTL = 60 * 60 // seconds, renewed while seqobd lists the notice
)

// bridge keeps the records of one seqobd and the mesh in step.
//
// Gossiped records are posted to seqobd at once. Every interval, a Negentropy
// session over /v1/relay/sync finds the records that only one side holds, which
// also covers those that reached the mesh by sync. Records that only seqobd holds
// are announced to the mesh.
//
// seqobd returns bare records, so the bridge signs the envelope of what it
// announces with a key of its own. That key vouches for nothing: each record
// carries its author's signature, and receivers must check that one. The key
// lasts as long as the process, since peers match records and not envelopes.
type bridge struct {
	mesh     *relayp2p.Mesh
	client   *relayClient
	key      *btcec.PrivateKey
	pub      [32]byte
	interval time.Duration
	topics   []*bridgeTopic
	byTopic  map[relaymesh.Topic]*bridgeTopic
	turn     int
	events   chan *relaymesh.Envelope
}

// bridgeTopic is used by the goroutine of bridge.run only. Its maps hold no more
// than the mesh store does, plus what was gossiped since the last round.
type bridgeTopic struct {
	topic relaymesh.Topic
	path  string
	// ready means that the last session succeeded. Lock notices do not name a
	// chain, and only the sync endpoint refuses a topic of another one.
	ready     bool
	paused    time.Time
	lastError string
	envelopes map[[32]byte]bridgeEnvelope // by envelope ID
	posts     map[[32]byte]postState      // by record ID
	withdrawn map[[32]byte]uint64         // record IDs, until this time
}

type envelopeSlot struct{ maker, offer [32]byte }

type bridgeEnvelope struct {
	slot    envelopeSlot
	expires uint64
	cancel  bool
	record  *record // nil if unusable
}

// postState holds back a record that seqobd already has or has refused. A refusal
// need not be final, as its relay view may lag behind the mesh.
type postState struct {
	next  time.Time
	delay time.Duration
}

// bridgeTopics returns those topics that seqobd serves.
func bridgeTopics(topics []relaymesh.Topic) ([]*bridgeTopic, error) {
	var out []*bridgeTopic
	known := make(map[relaymesh.Topic]bool)
	for _, t := range topics {
		if known[t] || t.Kind() == relaymesh.TopicOffers {
			continue
		}
		known[t] = true
		path, err := bridgePath(t)
		if err != nil {
			return nil, err
		}
		out = append(out, &bridgeTopic{
			topic: t, path: path, envelopes: make(map[[32]byte]bridgeEnvelope),
			posts: make(map[[32]byte]postState), withdrawn: make(map[[32]byte]uint64),
		})
	}
	if len(out) == 0 {
		return nil, errTopic
	}
	return out, nil
}

func newBridge(opts options) (*bridge, error) {
	topics, err := bridgeTopics(opts.mesh.Topics)
	if err != nil {
		return nil, err
	}
	key, err := btcec.NewPrivateKey()
	if err != nil {
		return nil, err
	}
	b := &bridge{
		client: newRelayClient(opts.bridge), key: key, interval: opts.bridgeInterval, topics: topics,
		byTopic: make(map[relaymesh.Topic]*bridgeTopic), events: make(chan *relaymesh.Envelope, bridgeQueue),
	}
	copy(b.pub[:], schnorr.SerializePubKey(key.PubKey()))
	for _, t := range topics {
		b.byTopic[t.topic] = t
	}
	return b, nil
}

// deliver queues a gossiped envelope. The next round finds what does not fit.
func (b *bridge) deliver(e *relaymesh.Envelope) {
	if b.byTopic[e.Topic] == nil || e.MakerPubkey == b.pub {
		return
	}
	select {
	case b.events <- e:
	default:
	}
}

func (b *bridge) run(ctx context.Context, m *relayp2p.Mesh) {
	b.mesh = m
	ticker := time.NewTicker(b.interval)
	defer ticker.Stop()
	b.reconcile(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.reconcile(ctx)
		case e := <-b.events:
			t := b.byTopic[e.Topic]
			env := t.read(e.SigningDigest(), e)
			if t.ready && !env.cancel && env.record != nil {
				if err := b.post(ctx, t, env.record); err != nil && ctx.Err() == nil {
					t.report(err)
				}
			}
		}
	}
}

// report logs a change of state rather than every failure.
func (t *bridgeTopic) report(err error) {
	text := ""
	if err != nil {
		text = err.Error()
	}
	switch {
	case text == t.lastError:
	case err != nil:
		log.Printf("bridge %s: %v", t.topic, err)
	default:
		log.Printf("bridge %s: recovered", t.topic)
	}
	t.lastError = text
}

func unix() uint64 { return uint64(time.Now().Unix()) }

// read parses an envelope once and remembers the result.
func (t *bridgeTopic) read(id [32]byte, e *relaymesh.Envelope) bridgeEnvelope {
	env, ok := t.envelopes[id]
	if ok {
		return env
	}
	env = bridgeEnvelope{
		slot: envelopeSlot{e.MakerPubkey, e.OfferID}, expires: e.ExpiresAtUnix,
		cancel: e.Kind == relaymesh.KindOfferCancel,
	}
	if !env.cancel {
		// Anyone may relay a record, so its maker need not have signed e.
		env.record, _ = parsePayload(t.topic, e.Payload, unix())
	}
	t.envelopes[id] = env
	return env
}

// load returns the records on the mesh by ID and by slot, keeping the latest of
// each slot.
func (t *bridgeTopic) load(store *relaymesh.Store) (byID, bySlot map[[32]byte]*record) {
	now := unix()
	live := make(map[[32]byte]bridgeEnvelope)
	cancels := make(map[envelopeSlot]uint64)
	for _, key := range store.Keys(t.topic, now) {
		env, ok := t.envelopes[key.ID]
		if !ok {
			e, found := store.Get(t.topic, key.ID, now)
			if !found {
				continue
			}
			env = t.read(key.ID, e)
		}
		live[key.ID] = env
		if env.cancel {
			cancels[env.slot] = env.expires
		}
	}
	// seqobd cannot withdraw a record. Do not announce one again that its maker
	// has taken off the mesh.
	for _, env := range t.envelopes {
		until, cancelled := cancels[env.slot]
		if cancelled && env.record != nil && env.record.maker == env.slot.maker {
			t.withdrawn[env.record.id] = until
		}
	}
	for id, until := range t.withdrawn {
		if until <= now {
			delete(t.withdrawn, id)
		}
	}
	t.envelopes = live

	bySlot = make(map[[32]byte]*record)
	for _, env := range live {
		r := env.record
		if r == nil || (r.expires != 0 && r.expires <= now) {
			continue
		}
		if best := bySlot[r.slot]; best == nil || r.seq > best.seq || r.seq == best.seq && string(r.id[:]) < string(best.id[:]) {
			bySlot[r.slot] = r
		}
	}
	byID = make(map[[32]byte]*record, len(bySlot))
	for _, r := range bySlot {
		byID[r.id] = r
	}
	for id := range t.posts {
		if byID[id] == nil {
			delete(t.posts, id)
		}
	}
	return byID, bySlot
}

// reconcile runs one round over all topics, or up to the first failed exchange so
// that a silent seqobd costs one timeout and not one for each topic.
func (b *bridge) reconcile(ctx context.Context) {
	var busy []*bridgeTopic
	queues := make(map[*bridgeTopic][]*record)
	for i := range b.topics {
		t := b.topics[(b.turn+i)%len(b.topics)]
		queue, err := b.compare(ctx, t)
		if ctx.Err() != nil {
			return
		}
		t.report(err)
		if unreachable(err) {
			return
		}
		if len(queue) > 0 {
			busy, queues[t] = append(busy, t), queue
		}
	}
	b.turn++
	// Take turns, so that a flood on one topic leaves room for the others.
	for len(busy) > 0 {
		var next []*bridgeTopic
		for _, t := range busy {
			err := b.post(ctx, t, queues[t][0])
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				t.report(err)
				if unreachable(err) {
					return
				}
				continue
			}
			if queues[t] = queues[t][1:]; len(queues[t]) > 0 {
				next = append(next, t)
			}
		}
		busy = next
	}
}

// compare finds the difference for one topic. It announces what only seqobd holds
// and returns what only the mesh holds, which an error does not invalidate.
func (b *bridge) compare(ctx context.Context, t *bridgeTopic) ([]*record, error) {
	ours, bySlot := t.load(b.mesh.Store())
	have, more, err := b.client.missing(ctx, t.topic, ours)
	// The sync endpoint shares its rate limit with the other POSTs, and GET has
	// none. A busy inbound direction must not hold up the outbound one.
	limited := statusCode(err) == http.StatusTooManyRequests && t.ready
	if t.ready = err == nil || limited; !t.ready {
		return nil, err
	}
	if !limited {
		lacks := make(map[[32]byte]bool, len(have))
		for _, id := range have {
			lacks[id] = true
		}
		for id := range ours {
			if !lacks[id] {
				t.posts[id] = postState{next: time.Now().Add(b.interval)}
			}
		}
	}
	var queue []*record
	for _, id := range have {
		queue = append(queue, ours[id])
	}
	if !more && !limited {
		return queue, nil
	}
	body, err := b.client.do(ctx, t.path, nil)
	if err != nil {
		return queue, err
	}
	listed, err := parseList(t.topic, body, unix())
	if err != nil {
		return queue, err
	}
	return queue, b.announce(ctx, t, listed, ours, bySlot)
}

// announce publishes the listed records that are new to the mesh, in the order of
// seqobd, which puts the best quotes first. It stops at the first refusal: that is
// a full topic or the rate limit of our key, and the next round goes on from there.
func (b *bridge) announce(ctx context.Context, t *bridgeTopic, listed []*record, ours, bySlot map[[32]byte]*record) error {
	for _, r := range listed {
		if _, withdrawn := t.withdrawn[r.id]; withdrawn || ours[r.id] != nil {
			continue
		}
		if latest := bySlot[r.slot]; latest != nil && latest.seq >= r.seq {
			continue
		}
		e, err := b.envelope(t.topic, r)
		if err != nil {
			return err
		}
		if err := b.mesh.Publish(ctx, e); err != nil {
			return err
		}
		t.posts[r.id] = postState{next: time.Now().Add(b.interval)}
	}
	return nil
}

func (b *bridge) envelope(t relaymesh.Topic, r *record) (*relaymesh.Envelope, error) {
	at := time.Now()
	e := &relaymesh.Envelope{
		Topic: t, Kind: relaymesh.KindOffer, MakerPubkey: b.pub, OfferID: r.slot,
		// Renewing an envelope takes a higher nonce than its last one.
		Nonce: uint64(at.UnixNano()), Timestamp: uint64(at.Unix()),
		ExpiresAtUnix: r.expires, Payload: r.payload,
	}
	if r.expires == 0 {
		e.ExpiresAtUnix = e.Timestamp + lockEnvelopeTTL
	}
	digest := e.SigningDigest()
	sig, err := schnorr.Sign(b.key, digest[:])
	if err != nil {
		return nil, err
	}
	copy(e.Signature[:], sig.Serialize())
	return e, nil
}

// post offers a record to seqobd unless it is held back. An error means that the
// topic should rest, and not that the record was refused.
func (b *bridge) post(ctx context.Context, t *bridgeTopic, r *record) error {
	now := time.Now()
	state := t.posts[r.id]
	if now.Before(state.next) || now.Before(t.paused) || r.expires != 0 && r.expires <= unix() {
		return nil
	}
	_, err := b.client.do(ctx, t.path, r.message)
	switch statusCode(err) {
	case http.StatusBadRequest, http.StatusConflict:
		state.delay = min(max(b.interval, 2*state.delay), max(b.interval, maxBridgeRetry))
		state.next, err = now.Add(state.delay), nil
	case 0:
		if err != nil {
			t.paused = now.Add(bridgePause)
			return err
		}
		state = postState{next: now.Add(b.interval)}
	default:
		t.paused = now.Add(bridgePause)
		return err
	}
	t.posts[r.id] = state
	return err
}
