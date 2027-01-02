package main

import (
	"context"
	"log"
	"net/http"
	"slices"
	"sort"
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
	maxWithdrawn    = 16384   // records per topic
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
	ready bool
	// silent means that an exchange got no answer, and no session has succeeded
	// since.
	silent    bool
	paused    time.Time
	lastError string
	envelopes map[[32]byte]bridgeEnvelope // by envelope ID
	posts     map[[32]byte]postState      // by record ID
	// withdrawn holds the withdrawn records of each record slot, each until its
	// own cancellation expires. A maker cancels an envelope, but the bridge
	// withdraws the record in it: no other envelope, whoever signed it, brings
	// back that record or one it replaced, in either direction. To list again,
	// the maker signs a record that supersedes it. An older record is kept only
	// if it stays withdrawn for longer than every newer one, so a slot runs from
	// its latest record and first expiry to its oldest record and last expiry.
	// Past maxWithdrawn, those that expire first go.
	withdrawn map[[32]byte][]withdrawal
}

type withdrawal struct {
	record *record
	until  uint64 // unix seconds
}

type envelopeSlot struct{ maker, offer [32]byte }

type bridgeEnvelope struct {
	slot    envelopeSlot
	nonce   uint64
	expires uint64
	cancel  bool
	record  *record // nil if unusable
}

// postState holds back a record that seqobd already has, has replaced or has
// refused. A refusal need not be final, as its relay view may lag behind the mesh.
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
			posts: make(map[[32]byte]postState), withdrawn: make(map[[32]byte][]withdrawal),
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
			b.gossip(ctx, e)
		}
	}
}

// gossip handles one envelope that the mesh just accepted.
func (b *bridge) gossip(ctx context.Context, e *relaymesh.Envelope) {
	t := b.byTopic[e.Topic]
	env := t.read(e.SigningDigest(), e)
	switch {
	case env.cancel:
		t.withdraw(map[envelopeSlot]bridgeEnvelope{env.slot: env})
	case t.ready && env.record != nil:
		if err := b.post(ctx, t, env.record); err != nil && ctx.Err() == nil {
			t.report(err)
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
		slot: envelopeSlot{e.MakerPubkey, e.OfferID}, nonce: e.Nonce,
		expires: e.ExpiresAtUnix, cancel: e.Kind == relaymesh.KindOfferCancel,
	}
	if !env.cancel {
		// Anyone may relay a record, so its maker need not have signed e.
		env.record, _ = parsePayload(t.topic, e.Payload, unix())
	}
	t.envelopes[id] = env
	return env
}

// withdraw marks the records of cancelled envelopes. Only the maker of a record
// can withdraw it, and only by cancelling an envelope the bridge has read.
func (t *bridgeTopic) withdraw(cancels map[envelopeSlot]bridgeEnvelope) {
	now := unix()
	for _, env := range t.envelopes {
		c, ok := cancels[env.slot]
		r := env.record
		// A queued cancellation may be older than an envelope read from the store.
		if !ok || env.nonce >= c.nonce || r == nil || r.maker != env.slot.maker {
			continue
		}
		if c.expires > now {
			t.withdrawn[r.slot] = addWithdrawal(t.withdrawn[r.slot], withdrawal{r, c.expires})
		}
	}
	type expiry struct {
		slot  [32]byte
		until uint64
	}
	var all []expiry
	for slot, list := range t.withdrawn {
		for _, w := range list {
			all = append(all, expiry{slot, w.until})
		}
	}
	excess := len(all) - maxWithdrawn
	if excess <= 0 {
		return
	}
	sort.Slice(all, func(i, j int) bool { return all[i].until < all[j].until })
	for _, e := range all[:excess] {
		// The first of a slot expires first.
		t.keepWithdrawn(e.slot, t.withdrawn[e.slot][1:])
	}
}

// covers reports whether w withholds all that o does, for at least as long.
func (w withdrawal) covers(o withdrawal) bool {
	return !o.record.supersedes(w.record) && w.until >= o.until
}

// addWithdrawal keeps the order that bridgeTopic.withdrawn describes. No record
// lends its expiry to another.
func addWithdrawal(list []withdrawal, w withdrawal) []withdrawal {
	if slices.ContainsFunc(list, func(o withdrawal) bool { return o.covers(w) }) {
		return list
	}
	list = append(slices.DeleteFunc(list, w.covers), w)
	sort.Slice(list, func(i, j int) bool { return list[i].until < list[j].until })
	return list
}

func (t *bridgeTopic) keepWithdrawn(slot [32]byte, list []withdrawal) {
	if len(list) == 0 {
		delete(t.withdrawn, slot)
		return
	}
	t.withdrawn[slot] = list
}

// latestWithdrawn returns the latest record of a slot that is still withdrawn, or
// nil. It withholds all that the older ones do.
func (t *bridgeTopic) latestWithdrawn(slot [32]byte, now uint64) *record {
	for _, w := range t.withdrawn[slot] {
		if w.until > now {
			return w.record
		}
	}
	return nil
}

// withheld reports whether r or a record that replaced it is withdrawn.
func (t *bridgeTopic) withheld(r *record, now uint64) bool {
	return !r.supersedes(t.latestWithdrawn(r.slot, now))
}

// load returns the latest record on the mesh for each slot. byID leaves out the
// withdrawn ones. bySlot keeps them, even when no envelope carries them any more,
// as an older record that they replaced must not take their place.
func (t *bridgeTopic) load(store *relaymesh.Store) (byID, bySlot map[[32]byte]*record) {
	now := unix()
	live := make(map[[32]byte]bridgeEnvelope)
	cancels := make(map[envelopeSlot]bridgeEnvelope)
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
			cancels[env.slot] = env
		}
	}
	// seqobd cannot withdraw a record. Do not pass one on, either way, that its
	// maker has taken off the mesh.
	t.withdraw(cancels)
	for slot, list := range t.withdrawn {
		t.keepWithdrawn(slot, slices.DeleteFunc(list, func(w withdrawal) bool { return w.until <= now }))
	}
	t.envelopes = live

	bySlot = make(map[[32]byte]*record)
	for _, env := range live {
		r := env.record
		if r == nil || (r.expires != 0 && r.expires <= now) {
			continue
		}
		if r.supersedes(bySlot[r.slot]) {
			bySlot[r.slot] = r
		}
	}
	for slot := range t.withdrawn {
		if r := t.latestWithdrawn(slot, now); r != nil && r.supersedes(bySlot[slot]) {
			bySlot[slot] = r
		}
	}
	byID = make(map[[32]byte]*record, len(bySlot))
	for _, r := range bySlot {
		if !t.withheld(r, now) {
			byID[r.id] = r
		}
	}
	for id := range t.posts {
		if byID[id] == nil {
			delete(t.posts, id)
		}
	}
	return byID, bySlot
}

// reconcile runs one round over all topics, or up to the first failed exchange so
// that a silent seqobd costs one timeout and not one for each topic. Each round
// starts at another topic, however the last one ended.
func (b *bridge) reconcile(ctx context.Context) {
	start := b.turn
	b.turn++
	var busy []*bridgeTopic
	queues := make(map[*bridgeTopic][]*record)
	for i := range b.topics {
		t := b.topics[(start+i)%len(b.topics)]
		if t.silent {
			// This may end the round, so first post what the others have queued.
			if !b.drain(ctx, busy, queues) {
				return
			}
			busy = nil
		}
		queue, err := b.compare(ctx, t)
		if ctx.Err() != nil {
			return
		}
		t.report(err)
		if t.silent = unreachable(err); t.silent {
			return
		}
		if len(queue) > 0 {
			busy, queues[t] = append(busy, t), queue
		}
	}
	b.drain(ctx, busy, queues)
}

// drain posts the queues of the busy topics. It reports whether the round may go
// on, which a failed exchange ends. The topics take turns, so that a flood on one
// leaves room for the others.
func (b *bridge) drain(ctx context.Context, busy []*bridgeTopic, queues map[*bridgeTopic][]*record) bool {
	for len(busy) > 0 {
		var next []*bridgeTopic
		for _, t := range busy {
			err := b.post(ctx, t, queues[t][0])
			if ctx.Err() != nil {
				return false
			}
			if err != nil {
				t.report(err)
				if unreachable(err) {
					return false
				}
				continue
			}
			if queues[t] = queues[t][1:]; len(queues[t]) > 0 {
				next = append(next, t)
			}
		}
		busy = next
	}
	return true
}

// compare finds the difference for one topic. It announces what only seqobd holds
// and returns what only the mesh holds, which an error does not invalidate. What
// seqobd is seen to have replaced is not returned.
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
	return t.dropSuperseded(queue, listed, b.interval), b.announce(ctx, t, listed, ours, bySlot)
}

// dropSuperseded takes those records off the queue that seqobd lists itself or has
// replaced, as it would only refuse them. It also holds them back for an interval,
// since gossip that is still to be handled may carry them too.
func (t *bridgeTopic) dropSuperseded(queue, listed []*record, interval time.Duration) []*record {
	listedBySlot := make(map[[32]byte]*record, len(listed))
	for _, r := range listed {
		if r.supersedes(listedBySlot[r.slot]) {
			listedBySlot[r.slot] = r
		}
	}
	next := time.Now().Add(interval)
	return slices.DeleteFunc(queue, func(r *record) bool {
		if r.supersedes(listedBySlot[r.slot]) {
			return false
		}
		// A longer delay after a refusal stands.
		if state := t.posts[r.id]; state.next.Before(next) {
			state.next = next
			t.posts[r.id] = state
		}
		return true
	})
}

// announce publishes the listed records that are new to the mesh, in the order of
// seqobd, which puts the best quotes first. It stops at the first refusal: that is
// a full topic or the rate limit of our key, and the next round goes on from there.
// bySlot also holds back what is withdrawn.
func (b *bridge) announce(ctx context.Context, t *bridgeTopic, listed []*record, ours, bySlot map[[32]byte]*record) error {
	for _, r := range listed {
		if ours[r.id] != nil || !r.supersedes(bySlot[r.slot]) {
			continue
		}
		// The mesh would refuse a record that expires on the way.
		if r.expires != 0 && r.expires <= unix()+1 {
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

// post offers a record to seqobd unless it is withdrawn or held back. An error
// means that the topic should rest, and not that the record was refused.
func (b *bridge) post(ctx context.Context, t *bridgeTopic, r *record) error {
	// The withdrawal may have expired since the last round.
	if t.withheld(r, unix()) {
		return nil
	}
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
			t.silent = unreachable(err)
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
