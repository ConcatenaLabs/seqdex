package perpe2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/aejkcs50/seqdex/daemon/pkg/griefing"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
	"github.com/aejkcs50/seqdex/daemon/pkg/relayp2p"
)

// A lock notice travels on the mesh as the fields of LockTerms.Digest, in that
// order and encoding, then the BIP-322 signature. seqobd names a notice in
// /v1/relay/sync by the SHA-256 of exactly these bytes.
func encodeLock(n griefing.LockNotice) []byte {
	b := append([]byte(nil), n.Bitcoin.TxID[:]...)
	b = binary.LittleEndian.AppendUint32(b, n.Bitcoin.Vout)
	b = append(b, n.LockScript[:]...)
	b = binary.LittleEndian.AppendUint32(b, n.Deadline)
	b = append(b, n.Maker[:]...)
	return append(b, n.Signature...)
}

const lockTermsLen = 32 + 4 + 34 + 4 + 32

func decodeLock(b []byte) (griefing.LockNotice, error) {
	var n griefing.LockNotice
	if len(b) <= lockTermsLen {
		return n, errors.New("short lock notice")
	}
	copy(n.Bitcoin.TxID[:], b)
	n.Bitcoin.Vout = binary.LittleEndian.Uint32(b[32:])
	copy(n.LockScript[:], b[36:])
	n.Deadline = binary.LittleEndian.Uint32(b[70:])
	copy(n.Maker[:], b[74:])
	n.Signature = append([]byte(nil), b[lockTermsLen:]...)
	return n, nil
}

func lockID(n griefing.LockNotice) [32]byte { return sha256.Sum256(encodeLock(n)) }

func relayPath(t relaymesh.Topic) string {
	switch t.Kind() {
	case relaymesh.TopicLocks:
		return "/v1/locks"
	case relaymesh.TopicPerpMakers:
		return "/v1/perp/makers"
	}
	return fmt.Sprintf("/v1/perp/markets/%d/quotes", t.MarketID())
}

// record is one signed message as seqobd lists it and as the mesh carries it.
type record struct {
	id, slot [32]byte
	expires  uint64
	payload  []byte
	message  interface{}
}

func recordOf(topic relaymesh.Topic, payload []byte) (record, error) {
	r := record{payload: payload}
	switch topic.Kind() {
	case relaymesh.TopicLocks:
		n, err := decodeLock(payload)
		if err != nil {
			return r, err
		}
		r.id, r.message = lockID(n), n
		r.slot, r.expires = r.id, unix()+3600
	case relaymesh.TopicPerpMakers:
		o, err := perprelay.DecodeOffer(payload)
		if err != nil {
			return r, err
		}
		r.id, r.slot, r.expires, r.message = o.Digest(genesis), o.Maker, o.ExpiresAt, o
	case relaymesh.TopicPerpQuotes:
		q, err := perprelay.DecodeQuote(payload)
		if err != nil {
			return r, err
		}
		slot := append(append([]byte(nil), q.Maker[:]...), q.QuoteID[:]...)
		if q.PricedInBTC {
			slot = append(slot, 1)
		}
		r.id, r.slot, r.expires, r.message = q.Digest(genesis), sha256.Sum256(slot), q.ExpiresAt, q
	default:
		return r, relaymesh.ErrTopic
	}
	return r, nil
}

// listing reads what seqobd serves for a topic, as records.
func listing(t testing.TB, relay string, topic relaymesh.Topic) []record {
	t.Helper()
	var list struct {
		Locks  []griefing.LockNotice          `json:"locks"`
		Makers []perprelay.ClearingVaultOffer `json:"makers"`
		Quotes []perprelay.PerpQuote          `json:"quotes"`
	}
	get(t, relay+relayPath(topic), http.StatusOK, &list)
	var out []record
	add := func(payload []byte) {
		r, err := recordOf(topic, payload)
		must(t, err)
		out = append(out, r)
	}
	for _, n := range list.Locks {
		add(encodeLock(n))
	}
	for _, o := range list.Makers {
		add(o.Encode())
	}
	for _, q := range list.Quotes {
		add(q.Encode())
	}
	return out
}

func ids(rs []record) [][32]byte {
	out := make([][32]byte, len(rs))
	for j, r := range rs {
		out[j] = r.id
	}
	return out
}

// relayDiff runs a Negentropy session against seqobd's /v1/relay/sync, with ours
// as the local set at time zero as seqobd keys them. It returns the IDs only we
// hold and those only seqobd holds.
func relayDiff(t testing.TB, relay string, topic relaymesh.Topic, ours [][32]byte) (have, need [][32]byte) {
	t.Helper()
	keys := make([]relaymesh.RecordKey, len(ours))
	for j, id := range ours {
		keys[j] = relaymesh.RecordKey{ID: id}
	}
	index, err := relaymesh.NewIndex(keys)
	must(t, err)
	r, err := relaymesh.NewReconciler(index, relaymesh.ReconcilerConfig{})
	must(t, err)
	msg, err := r.Init()
	must(t, err)
	for {
		var answer struct {
			Reply []byte `json:"reply"`
			Done  bool   `json:"done"`
		}
		post(t, relay+"/v1/relay/sync", map[string]interface{}{"topic": topic.String(), "message": msg}, http.StatusOK, &answer)
		next, h, n, done, err := r.Step(answer.Reply)
		must(t, err)
		have, need = append(have, h...), append(need, n...)
		if done {
			return have, need
		}
		msg = next
	}
}

// peerNode is a relay peer: a libp2p mesh node and a bridge to its seqobd. Like
// cmd/seqdexd, it posts what the mesh delivers to seqobd and announces seqobd's
// records in envelopes of a key of its own, which vouches for nothing: each
// record carries its author's signature, which seqobd checks.
type peerNode struct {
	mesh  *relayp2p.Mesh
	relay string
	key   *btcec.PrivateKey
	pub   [32]byte
	in    chan *relaymesh.Envelope

	mu     sync.Mutex
	status map[[32]byte]map[int]bool // by record ID, every answer of seqobd
	got    map[[32]byte]bool         // envelope IDs the mesh delivered
}

func startPeer(t testing.TB, name, relay string, topics []relaymesh.Topic, bootstrap ...*peerNode) *peerNode {
	t.Helper()
	p := &peerNode{relay: relay, key: key("bridge " + name), in: make(chan *relaymesh.Envelope, 256), status: make(map[[32]byte]map[int]bool), got: make(map[[32]byte]bool)}
	p.pub = xonly(p.key)
	cfg := relayp2p.Config{
		Topics: topics, SyncInterval: -1, Deliver: p.deliver,
		Store: relaymesh.StoreConfig{Policy: relaymesh.Policy{Genesis: genesis}},
	}
	for _, b := range bootstrap {
		cfg.Bootstrap = append(cfg.Bootstrap, peer.AddrInfo{ID: b.mesh.ID(), Addrs: b.mesh.Addrs()})
	}
	ctx, cancel := context.WithCancel(context.Background())
	m, err := relayp2p.New(ctx, cfg)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	p.mesh = m
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case e := <-p.in:
				p.forward(ctx, e.Topic, e.Payload)
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		must(t, m.Close())
	})
	for _, b := range bootstrap {
		eventually(t, "a connection to the bootstrap peer", func() bool {
			return m.Host().Network().Connectedness(b.mesh.ID()) == network.Connected
		})
	}
	return p
}

func (p *peerNode) deliver(e *relaymesh.Envelope) {
	if e.MakerPubkey == p.pub {
		return
	}
	p.mu.Lock()
	p.got[e.SigningDigest()] = true
	p.mu.Unlock()
	select {
	case p.in <- e:
	default:
	}
}

// ready waits until gossip from p reaches every other peer on a topic. It sends
// probes that no seqobd would take, as the mesh forms its links a heartbeat or
// two after peers connect.
func (p *peerNode) ready(t testing.TB, topic relaymesh.Topic, others ...*peerNode) {
	t.Helper()
	until := time.Now().Add(20 * time.Second)
	for n := 0; ; n++ {
		probe := record{payload: []byte{0}, expires: unix() + 60}
		probe.slot = sha256.Sum256([]byte(fmt.Sprintf("probe %s %d %d", topic, n, time.Now().UnixNano())))
		e := p.envelope(t, topic, probe, relaymesh.KindOffer)
		must(t, p.mesh.Publish(withTimeout(t, 5*time.Second), e))
		end := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(end) {
			all := true
			for _, o := range others {
				o.mu.Lock()
				all = all && o.got[e.SigningDigest()]
				o.mu.Unlock()
			}
			if all {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		if time.Now().After(until) {
			t.Fatalf("gossip on %s does not reach every peer", topic)
		}
	}
}

// forward posts one record to seqobd. It runs off the test goroutine, so it
// reports by status only.
func (p *peerNode) forward(ctx context.Context, topic relaymesh.Topic, payload []byte) {
	r, err := recordOf(topic, payload)
	if err != nil {
		return
	}
	body, err := json.Marshal(r.message)
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.relay+relayPath(topic), bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	code := 0
	if res, err := http.DefaultClient.Do(req); err == nil {
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		code = res.StatusCode
	}
	p.mu.Lock()
	if p.status[r.id] == nil {
		p.status[r.id] = make(map[int]bool)
	}
	p.status[r.id][code] = true
	p.mu.Unlock()
}

// answered reports whether seqobd ever gave this answer to a record. A record
// the mesh delivers again after seqobd took it is a conflict.
func (p *peerNode) answered(id [32]byte, code int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.status[id][code]
}

// envelope wraps a record for the mesh. Renewing one takes a higher nonce.
func (p *peerNode) envelope(t testing.TB, topic relaymesh.Topic, r record, kind relaymesh.EnvelopeKind) *relaymesh.Envelope {
	t.Helper()
	at := time.Now()
	e := &relaymesh.Envelope{
		Topic: topic, Kind: kind, MakerPubkey: p.pub, OfferID: r.slot,
		Nonce: uint64(at.UnixNano()), Timestamp: uint64(at.Unix()), ExpiresAtUnix: r.expires, Payload: r.payload,
	}
	digest := e.SigningDigest()
	sig, err := schnorr.Sign(p.key, digest[:])
	must(t, err)
	copy(e.Signature[:], sig.Serialize())
	return e
}

// announce publishes seqobd's records of a topic to the mesh.
func (p *peerNode) announce(t testing.TB, topic relaymesh.Topic) []record {
	t.Helper()
	rs := listing(t, p.relay, topic)
	for _, r := range rs {
		must(t, p.mesh.Publish(withTimeout(t, 5*time.Second), p.envelope(t, topic, r, relaymesh.KindOffer)))
	}
	return rs
}

// drain posts every record the mesh store holds for a topic, as a bridge does
// with what a Negentropy session brought in.
func (p *peerNode) drain(t testing.TB, topic relaymesh.Topic) {
	t.Helper()
	for _, e := range p.mesh.Store().Snapshot(topic, unix()) {
		if e.Kind == relaymesh.KindOffer {
			p.forward(withTimeout(t, 5*time.Second), topic, e.Payload)
		}
	}
}
