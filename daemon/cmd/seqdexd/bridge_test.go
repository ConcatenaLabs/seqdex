package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/api"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offerstore"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/session"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/validator"
	"github.com/aejkcs50/seqdex/daemon/pkg/griefing"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
	"github.com/aejkcs50/seqdex/daemon/pkg/relayp2p"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/libp2p/go-libp2p/core/peer"
)

const quotesPath = "/v1/perp/markets/1/quotes"

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for until := time.Now().Add(10 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatal("timed out: " + what)
		}
	}
}

type signer struct {
	key *btcec.PrivateKey
	pub [32]byte
}

func newSigner(t *testing.T) signer {
	t.Helper()
	key, err := btcec.NewPrivateKey()
	must(t, err)
	return signer{key, [32]byte(schnorr.SerializePubKey(key.PubKey()))}
}

func (s signer) sign(t *testing.T, digest [32]byte) [64]byte {
	t.Helper()
	sig, err := schnorr.Sign(s.key, digest[:])
	must(t, err)
	return [64]byte(sig.Serialize())
}

func chainID(t *testing.T) [32]byte {
	t.Helper()
	g, err := relaymesh.ParseGenesis(chain)
	must(t, err)
	return g
}

func (s signer) offer(t *testing.T, seq uint64) perprelay.ClearingVaultOffer {
	o := perprelay.ClearingVaultOffer{
		Maker: s.pub, SettleAsset: [32]byte{1}, ReserveAtoms: 1000, Collateral: perprelay.CollateralUSDC,
		LiqBondAtoms: perprelay.MinLiqBondAtoms, FeeBPS: perprelay.MinFeeBPS, ExpiresAt: unix() + 600, SeqNo: seq,
	}
	o.Signature = s.sign(t, o.Digest(chainID(t)))
	return o
}

func (s signer) quote(t *testing.T, id byte) perprelay.PerpQuote {
	q := perprelay.PerpQuote{
		Maker: s.pub, MarketID: 1, Side: perprelay.Bid, PriceE8: 3000 * perpmath.USD, SizeAtoms: 100,
		MaxIMRBPS: 10000, StateSeqHint: 1, SessionOpen: true, ExpiresAt: unix() + 600, QuoteID: [32]byte{id},
	}
	q.Signature = s.sign(t, q.Digest(chainID(t)))
	return q
}

// lock returns a notice with a BIP-322 key-path proof and its chain evidence.
func lock(t *testing.T, id byte) (griefing.LockNotice, griefing.LockEvidence) {
	t.Helper()
	owner := newSigner(t)
	script := append([]byte{txscript.OP_1, txscript.OP_DATA_32}, owner.pub[:]...)
	n := griefing.LockNotice{LockTerms: griefing.LockTerms{
		Bitcoin: griefing.Outpoint{TxID: [32]byte{id}, Vout: 2}, LockScript: [34]byte(script),
		Deadline: 112, Maker: newSigner(t).pub,
	}}
	digest := n.Digest()
	h := chainhash.TaggedHash([]byte("BIP0322-signed-message"), digest[:])
	spend, sign := wire.NewMsgTx(0), wire.NewMsgTx(0)
	spend.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: ^uint32(0)},
		SignatureScript: append([]byte{txscript.OP_0, txscript.OP_DATA_32}, h[:]...)})
	spend.AddTxOut(wire.NewTxOut(0, script))
	sign.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: spend.TxHash()}})
	sign.AddTxOut(wire.NewTxOut(0, []byte{txscript.OP_RETURN}))
	prev := txscript.NewCannedPrevOutputFetcher(script, 0)
	hash, err := txscript.CalcTaprootSignatureHash(txscript.NewTxSigHashes(sign, prev), txscript.SigHashDefault, sign, 0, prev)
	must(t, err)
	sig := owner.sign(t, [32]byte(hash))
	n.Signature = append([]byte{1, 64}, sig[:]...)
	return n, griefing.LockEvidence{
		Terms: n.LockTerms, OwnerScript: script, Anchor: 100, Created: 95, StrippedBytes: 100,
		Unspent: true, LadderVerified: true, PriceSat: 1000, ValueSat: 1100, FeeSat: 100,
	}
}

// seqobd serves the real API and counts the requests for each route.
type seqobd struct {
	*httptest.Server
	mu    sync.Mutex
	calls map[string]int
}

func (s *seqobd) count(route string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[route]
}

func counted(t *testing.T, h http.Handler) *seqobd {
	s := &seqobd{calls: make(map[string]int)}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.calls[r.Method+" "+r.URL.Path]++
		s.mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func newSeqobd(t *testing.T, genesis string, evidence ...griefing.LockEvidence) *seqobd {
	t.Helper()
	srv := api.New(offerstore.New(nil), validator.New(validator.DefaultConfig(), nil), session.NewRouter(session.Options{}), nil)
	feed := func(price int64) perpmath.Feed {
		return perpmath.Feed{Mark: price, TWAP: price, Funding: big.NewInt(0), Open: true}
	}
	must(t, srv.SetRelayView(api.RelayView{
		Genesis: genesis, ExpiresAt: unix() + 3600, Height: 100, Evidence: evidence,
		Feeds: map[int]perpmath.Feed{0: feed(60000 * perpmath.USD), 1: feed(3000 * perpmath.USD)},
	}))
	return counted(t, srv.Handler())
}

func (s *seqobd) post(t *testing.T, path string, message interface{}) {
	t.Helper()
	body, err := json.Marshal(message)
	must(t, err)
	res, err := s.Client().Post(s.URL+path, "application/json", bytes.NewReader(body))
	must(t, err)
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		text, _ := io.ReadAll(res.Body)
		t.Fatalf("POST %s: %s %s", path, res.Status, text)
	}
}

func (s *seqobd) get(t *testing.T, path string) string {
	t.Helper()
	res, err := s.Client().Get(s.URL + path)
	must(t, err)
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	must(t, err)
	return string(body)
}

// node is a mesh with a bridge that runs, or that the test drives itself.
type node struct {
	*relayp2p.Mesh
	*bridge
}

func bridgeOptions(t *testing.T, origin string, extra ...string) options {
	t.Helper()
	topic := "/seqdex/" + chain
	opts, err := parseOptions(append([]string{
		"-genesis", chain, "-seqob-bridge", origin, "-bridge-interval", "1s", "-sync-interval", "-1s",
		"-topic", topic + "/locks", "-topic", topic + "/perp/makers", "-topic", topic + "/perp/1/quotes",
	}, extra...))
	must(t, err)
	return opts
}

func newNode(t *testing.T, opts options, run bool) node {
	t.Helper()
	b, err := newBridge(opts)
	must(t, err)
	opts.mesh.Deliver = b.deliver
	m, err := relayp2p.New(context.Background(), opts.mesh)
	must(t, err)
	b.mesh = m
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if run {
			b.run(ctx, m)
		}
	}()
	t.Cleanup(func() { cancel(); <-done; m.Close() })
	return node{m, b}
}

// envelope signs a record as its maker would for the mesh.
func (s signer) envelope(t *testing.T, topic relaymesh.Topic, id byte, payload []byte) *relaymesh.Envelope {
	t.Helper()
	e := &relaymesh.Envelope{
		Topic: topic, Kind: relaymesh.KindOffer, MakerPubkey: s.pub, OfferID: [32]byte{id}, Nonce: 1,
		Timestamp: unix(), ExpiresAtUnix: unix() + 300, Payload: payload,
	}
	e.Signature = s.sign(t, e.SigningDigest())
	return e
}

func (n node) put(t *testing.T, e *relaymesh.Envelope) {
	t.Helper()
	_, err := n.Store().Put(e, unix())
	must(t, err)
}

// Two seqobd that only share the mesh come to serve the same records.
func TestBridge(t *testing.T) {
	lockA, evidenceA := lock(t, 1)
	lockB, evidenceB := lock(t, 2)
	sA, sB := newSeqobd(t, chain, evidenceA, evidenceB), newSeqobd(t, chain, evidenceA, evidenceB)
	makerA, makerB := newSigner(t), newSigner(t)
	sA.post(t, "/v1/locks", lockA)
	sA.post(t, "/v1/perp/makers", makerA.offer(t, 1))
	sA.post(t, quotesPath, makerA.quote(t, 1))

	a, b := newNode(t, bridgeOptions(t, sA.URL), true), newNode(t, bridgeOptions(t, sB.URL), true)
	must(t, a.Host().Connect(context.Background(), peer.AddrInfo{ID: b.ID(), Addrs: b.Addrs()}))
	// These were announced before the peers met, so Negentropy has to carry them.
	for _, topic := range a.topics {
		eventually(t, "announcement", func() bool { return len(a.Store().Keys(topic.topic, unix())) == 1 })
		eventually(t, "mesh sync", func() bool {
			return a.Sync(context.Background(), b.ID(), topic.topic) == nil && len(b.Store().Keys(topic.topic, unix())) == 1
		})
	}
	paths := []string{"/v1/locks", "/v1/perp/makers", quotesPath}
	equal := func(field string, n int) func() bool {
		return func() bool {
			for _, path := range paths {
				body := sA.get(t, path)
				if strings.Count(body, field) != n || body != sB.get(t, path) {
					return false
				}
			}
			return true
		}
	}
	eventually(t, "records from A", equal(`"Maker"`, 1))

	// These travel the other way by gossip.
	sB.post(t, "/v1/locks", lockB)
	sB.post(t, "/v1/perp/makers", makerB.offer(t, 1))
	sB.post(t, quotesPath, makerB.quote(t, 2))
	eventually(t, "records from B", equal(`"Maker"`, 2))

	// A newer offer replaces the old one on both sides.
	sB.post(t, "/v1/perp/makers", makerB.offer(t, 2))
	eventually(t, "newer offer", func() bool { return strings.Contains(sA.get(t, "/v1/perp/makers"), `"SeqNo":2`) })

	// In step, neither side posts or announces anything again.
	keys := make(map[relaymesh.Topic][]relaymesh.RecordKey)
	for _, topic := range a.topics {
		keys[topic.topic] = a.Store().Keys(topic.topic, unix())
	}
	var before []int
	for _, path := range paths {
		before = append(before, sA.count("POST "+path), sB.count("POST "+path))
	}
	syncsA, syncsB := sA.count("POST /v1/relay/sync"), sB.count("POST /v1/relay/sync")
	eventually(t, "two more rounds on both sides", func() bool {
		return sA.count("POST /v1/relay/sync") >= syncsA+2*len(paths) && sB.count("POST /v1/relay/sync") >= syncsB+2*len(paths)
	})
	var after []int
	for _, path := range paths {
		after = append(after, sA.count("POST "+path), sB.count("POST "+path))
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("records went around in circles: %v then %v", before, after)
	}
	for topic, want := range keys {
		if got := a.Store().Keys(topic, unix()); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: %d envelopes became %d", topic, len(want), len(got))
		}
	}
}

// A record that seqobd has replaced goes to the mesh in its new form only, and the
// old one is not posted back. The other records of the mesh still are.
func TestBridgeDoesNotPostSuperseded(t *testing.T) {
	ctx, g := context.Background(), chainID(t)
	offer := func(s signer, seq uint64) (interface{}, []byte, [32]byte) {
		o := s.offer(t, seq)
		return o, o.Encode(), o.Digest(g)
	}
	quote := func(s signer, seq uint64) (interface{}, []byte, [32]byte) {
		q := s.quote(t, 1)
		q.StateSeqHint = seq
		q.Signature = s.sign(t, q.Digest(g))
		return q, q.Encode(), q.Digest(g)
	}
	for _, test := range []struct {
		name, path string
		topic      relaymesh.Topic
		record     func(signer, uint64) (message interface{}, payload []byte, id [32]byte)
	}{
		{"offer", "/v1/perp/makers", relaymesh.PerpMakersTopic(g), offer},
		{"quote", quotesPath, relaymesh.PerpQuotesTopic(g, 1), quote},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := newSeqobd(t, chain)
			// Nothing is held back at first, and what is held back stays so.
			n := newNode(t, bridgeOptions(t, s.URL, "-bridge-interval", "1h"), false)
			topic := n.byTopic[test.topic]
			posts := func() int { return s.count("POST " + test.path) }
			onMesh := func(want ...[32]byte) {
				t.Helper()
				byID, _ := topic.load(n.Store())
				for _, id := range want {
					if byID[id] == nil {
						t.Fatalf("the mesh lacks %x", id)
					}
				}
				if len(byID) != len(want) {
					t.Fatalf("%d records on the mesh, want %d", len(byID), len(want))
				}
			}

			maker := newSigner(t)
			oldMessage, oldPayload, _ := test.record(maker, 1)
			newMessage, _, newID := test.record(maker, 2)
			old := maker.envelope(t, test.topic, 1, oldPayload)
			n.put(t, old)
			s.post(t, test.path, oldMessage)
			s.post(t, test.path, newMessage)
			before := posts()
			n.reconcile(ctx)
			if c := posts() - before; c != 0 {
				t.Fatalf("posted a superseded record %d times", c)
			}
			// Gossip that was queued during the round does not bring it back either.
			n.gossip(ctx, old)
			if c := posts() - before; c != 0 {
				t.Fatalf("posted a superseded record %d times after gossip", c)
			}
			onMesh(newID)

			// In one round, seqobd replaces a record, lacks another, and holds an
			// older one than the mesh does.
			replaced, missing, outdated := newSigner(t), newSigner(t), newSigner(t)
			_, payload, _ := test.record(replaced, 1)
			n.put(t, replaced.envelope(t, test.topic, 1, payload))
			message, _, replacedID := test.record(replaced, 2)
			s.post(t, test.path, message)
			_, payload, missingID := test.record(missing, 1)
			n.put(t, missing.envelope(t, test.topic, 1, payload))
			message, _, _ = test.record(outdated, 1)
			s.post(t, test.path, message)
			_, payload, latestID := test.record(outdated, 2)
			n.put(t, outdated.envelope(t, test.topic, 1, payload))
			before = posts()
			n.reconcile(ctx)
			if c := posts() - before; c != 2 {
				t.Fatalf("%d posts, want the missing and the latest record", c)
			}
			want := [][32]byte{newID, replacedID, missingID, latestID}
			onMesh(want...)
			listed, err := parseList(test.topic, []byte(s.get(t, test.path)), unix())
			must(t, err)
			served := make(map[[32]byte]bool)
			for _, r := range listed {
				served[r.id] = true
			}
			for _, id := range want {
				if !served[id] || len(served) != len(want) {
					t.Fatalf("seqobd serves %d records, want %d with %x", len(served), len(want), id)
				}
			}
		})
	}
}

func TestBridgeMakerEnvelopes(t *testing.T) {
	s := newSeqobd(t, chain)
	n := newNode(t, bridgeOptions(t, s.URL), false)
	g, maker := chainID(t), newSigner(t)
	makers, quotes := relaymesh.PerpMakersTopic(g), relaymesh.PerpQuotesTopic(g, 1)
	old, latest, q := maker.offer(t, 1), maker.offer(t, 2), maker.quote(t, 1)
	forged, elsewhere := newSigner(t).offer(t, 1), maker.quote(t, 2)
	forged.ReserveAtoms++
	elsewhere.MarketID = 0
	elsewhere.Signature = maker.sign(t, elsewhere.Digest(g))
	n.put(t, maker.envelope(t, makers, 1, old.Encode()))
	n.put(t, maker.envelope(t, makers, 2, latest.Encode()))
	n.put(t, maker.envelope(t, makers, 3, forged.Encode()))
	n.put(t, maker.envelope(t, makers, 4, []byte("junk")))
	n.put(t, maker.envelope(t, quotes, 1, q.Encode()))
	n.put(t, maker.envelope(t, quotes, 2, elsewhere.Encode()))
	n.reconcile(context.Background())
	var got struct {
		Makers []perprelay.ClearingVaultOffer
		Quotes []perprelay.PerpQuote
	}
	must(t, json.Unmarshal([]byte(s.get(t, "/v1/perp/makers")), &got))
	must(t, json.Unmarshal([]byte(s.get(t, quotesPath)), &got))
	if !reflect.DeepEqual(got.Makers, []perprelay.ClearingVaultOffer{latest}) || !reflect.DeepEqual(got.Quotes, []perprelay.PerpQuote{q}) {
		t.Fatalf("seqobd holds %+v", got)
	}
	// Superseded, forged, misplaced and malformed records cost no request.
	if a, b := s.count("POST /v1/perp/makers"), s.count("POST "+quotesPath); a != 1 || b != 1 {
		t.Fatalf("%d offers and %d quotes posted", a, b)
	}

	// Once withdrawn by its maker, an offer stays off the mesh.
	cancel := maker.envelope(t, makers, 2, []byte("x"))
	cancel.Kind, cancel.Nonce = relaymesh.KindOfferCancel, 2
	cancel.Signature = maker.sign(t, cancel.SigningDigest())
	n.put(t, cancel)
	before := len(n.Store().Keys(makers, unix()))
	n.reconcile(context.Background())
	n.reconcile(context.Background())
	if after := len(n.Store().Keys(makers, unix())); after != before {
		t.Fatalf("announced a withdrawn offer: %d envelopes, then %d", before, after)
	}
}

func TestBridgeOtherChain(t *testing.T) {
	n, e := lock(t, 1)
	s := newSeqobd(t, strings.Repeat("cd", 32), e)
	node := newNode(t, bridgeOptions(t, s.URL), false)
	topic := relaymesh.LocksTopic(chainID(t))
	relay := newSigner(t)
	node.put(t, relay.envelope(t, topic, 1, encodeLock(n)))
	node.reconcile(context.Background())
	if c := s.count("POST /v1/locks"); c != 0 {
		t.Fatal("posted a notice to another chain")
	}
	if node.byTopic[topic].ready || node.byTopic[topic].lastError == "" {
		t.Fatal("did not report the other chain")
	}
	other, _ := lock(t, 2)
	s2 := newSeqobd(t, strings.Repeat("cd", 32), e)
	s2.post(t, "/v1/locks", n)
	node = newNode(t, bridgeOptions(t, s2.URL), false)
	node.put(t, relay.envelope(t, topic, 1, encodeLock(other)))
	node.reconcile(context.Background())
	if len(node.Store().Keys(topic, unix())) != 1 {
		t.Fatal("announced a notice of another chain")
	}
}

// fakeSeqobd answers every record POST with one status.
func fakeSeqobd(t *testing.T, syncCode, postCode *int) *seqobd {
	return counted(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := http.StatusOK
		switch {
		case r.URL.Path == "/v1/relay/sync":
			code = *syncCode
		case r.Method == http.MethodPost:
			code = *postCode
		}
		if code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		switch r.URL.Path {
		case "/v1/relay/sync":
			var req struct{ Message []byte }
			if json.NewDecoder(r.Body).Decode(&req) != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			index, _ := relaymesh.NewIndex(nil)
			session, _ := relaymesh.NewReconciler(index, relaymesh.ReconcilerConfig{})
			reply, _, _, _, err := session.Step(req.Message)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			json.NewEncoder(w).Encode(map[string][]byte{"reply": reply})
		case "/v1/locks":
			fmt.Fprint(w, `{"locks":[]}`)
		case "/v1/perp/makers":
			fmt.Fprint(w, `{"makers":[]}`)
		default:
			fmt.Fprint(w, `{"market_id":1,"quotes":[]}`)
		}
	}))
}

func TestBridgeHoldsBackRefusals(t *testing.T) {
	ok, refuse := http.StatusOK, http.StatusBadRequest
	s := fakeSeqobd(t, &ok, &refuse)
	n := newNode(t, bridgeOptions(t, s.URL, "-bridge-interval", "1h"), false)
	maker := newSigner(t)
	makers := relaymesh.PerpMakersTopic(chainID(t))
	first := maker.offer(t, 1)
	n.put(t, maker.envelope(t, makers, 1, first.Encode()))
	for range 3 {
		n.reconcile(context.Background())
	}
	if c := s.count("POST /v1/perp/makers"); c != 1 {
		t.Fatalf("posted a refused offer %d times", c)
	}
	topic := n.byTopic[makers]
	// The refusal is not final: seqobd may not have had the evidence yet.
	state := topic.posts[first.Digest(chainID(t))]
	state.next = time.Time{}
	topic.posts[first.Digest(chainID(t))] = state
	n.reconcile(context.Background())
	if c := s.count("POST /v1/perp/makers"); c != 2 {
		t.Fatalf("%d posts after the delay", c)
	}

	// An overloaded seqobd rests the topic and refuses no record.
	refuse = http.StatusTooManyRequests
	for range 5 {
		k := newSigner(t)
		o := k.offer(t, 1)
		n.put(t, k.envelope(t, makers, 1, o.Encode()))
	}
	n.reconcile(context.Background())
	n.reconcile(context.Background())
	if c := s.count("POST /v1/perp/makers"); c != 3 {
		t.Fatalf("%d posts to an overloaded seqobd", c)
	}
	refuse, topic.paused = http.StatusOK, time.Time{}
	n.reconcile(context.Background())
	if c := s.count("POST /v1/perp/makers"); c != 8 {
		t.Fatalf("%d posts after recovery", c)
	}
}

// POSTs share one rate limit in seqobd. Without a sync session the bridge still
// announces what it can list, provided it has confirmed the chain before.
func TestBridgeAnnouncesWhenSyncIsLimited(t *testing.T) {
	real := newSeqobd(t, chain)
	limited := false
	s := counted(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if limited && r.Method == http.MethodPost {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		real.Config.Handler.ServeHTTP(w, r)
	}))
	n := newNode(t, bridgeOptions(t, s.URL), false)
	makers := relaymesh.PerpMakersTopic(chainID(t))
	real.post(t, "/v1/perp/makers", newSigner(t).offer(t, 1))
	limited = true
	n.reconcile(context.Background())
	if len(n.Store().Keys(makers, unix())) != 0 {
		t.Fatal("announced before confirming the chain")
	}
	limited = false
	n.reconcile(context.Background())
	real.post(t, "/v1/perp/makers", newSigner(t).offer(t, 1))
	limited = true
	n.reconcile(context.Background())
	if c := len(n.Store().Keys(makers, unix())); c != 2 {
		t.Fatalf("%d offers announced", c)
	}
}

func TestBridgeStopsAtUnreachableSeqobd(t *testing.T) {
	s := newSeqobd(t, chain)
	n := newNode(t, bridgeOptions(t, s.URL), false)
	n.reconcile(context.Background())
	s.Close()
	n.reconcile(context.Background())
	failed := 0
	for _, topic := range n.topics {
		if topic.lastError != "" {
			failed++
		}
	}
	if failed != 1 {
		t.Fatalf("%d topics tried", failed)
	}
}

// Topics that never answer cost one failed exchange in a round and do not keep
// the others from reconciling in both directions.
func TestBridgeSilentTopicsDoNotStarveOthers(t *testing.T) {
	g := chainID(t)
	locks, makers, quotes := relaymesh.LocksTopic(g), relaymesh.PerpMakersTopic(g), relaymesh.PerpQuotesTopic(g, 1)
	for _, test := range []struct {
		name    string
		syncs   []relaymesh.Topic // whose sync gets no answer
		post    string            // path whose POST gets no answer
		healthy []relaymesh.Topic
	}{
		{"first sync", []relaymesh.Topic{locks}, "", []relaymesh.Topic{makers, quotes}},
		{"middle sync", []relaymesh.Topic{makers}, "", []relaymesh.Topic{quotes}},
		{"two syncs", []relaymesh.Topic{locks, makers}, "", []relaymesh.Topic{quotes}},
		{"record posts", nil, "/v1/perp/makers", []relaymesh.Topic{quotes}},
	} {
		t.Run(test.name, func(t *testing.T) {
			real := newSeqobd(t, chain)
			var failures atomic.Int32
			s := counted(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				silent := r.Method == http.MethodPost && r.URL.Path == test.post
				for _, topic := range test.syncs {
					silent = silent || r.URL.Path == "/v1/relay/sync" && strings.Contains(string(body), topic.String())
				}
				if silent {
					failures.Add(1)
					panic(http.ErrAbortHandler) // the client sees no response
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
				real.Config.Handler.ServeHTTP(w, r)
			}))
			n := newNode(t, bridgeOptions(t, s.URL), false)
			if len(n.topics) != 3 {
				t.Fatalf("%d topics", len(n.topics))
			}
			paths := map[relaymesh.Topic]string{makers: "/v1/perp/makers", quotes: quotesPath}
			// Several records for each topic, as one may slip through before a failure.
			const each = 3
			for i := byte(1); i <= each; i++ {
				ours, theirs := newSigner(t), newSigner(t)
				offer, quote := ours.offer(t, 1), ours.quote(t, i)
				n.put(t, ours.envelope(t, makers, i, offer.Encode()))
				n.put(t, ours.envelope(t, quotes, i, quote.Encode()))
				real.post(t, paths[makers], theirs.offer(t, 1))
				real.post(t, paths[quotes], theirs.quote(t, i))
			}
			for round := range 2 * len(n.topics) {
				before := failures.Load()
				n.byTopic[makers].paused = time.Time{} // as if bridgePause had passed
				n.reconcile(context.Background())
				if failed := failures.Load() - before; failed > 1 {
					t.Fatalf("round %d had %d failed exchanges", round, failed)
				}
			}
			if failed := failures.Load(); failed < 2 {
				t.Fatalf("only %d failed exchanges", failed)
			}
			for _, topic := range test.healthy {
				if c := strings.Count(real.get(t, paths[topic]), `"Maker"`); c != 2*each {
					t.Errorf("%s: seqobd has %d records, want %d", topic, c, 2*each)
				}
				if c := len(n.Store().Keys(topic, unix())); c != 2*each {
					t.Errorf("%s: the mesh has %d records, want %d", topic, c, 2*each)
				}
			}
		})
	}
}

func (s signer) cancel(t *testing.T, topic relaymesh.Topic, id byte, nonce uint64) *relaymesh.Envelope {
	t.Helper()
	e := s.envelope(t, topic, id, []byte("x"))
	e.Kind, e.Nonce = relaymesh.KindOfferCancel, nonce
	e.Signature = s.sign(t, e.SigningDigest())
	return e
}

// A withdrawal is for the record, whatever other envelopes still carry it.
func TestBridgeWithdrawnRecordInOtherEnvelopes(t *testing.T) {
	ctx := context.Background()
	makers := relaymesh.PerpMakersTopic(chainID(t))
	for _, gossiped := range []bool{false, true} {
		t.Run(fmt.Sprintf("gossiped=%v", gossiped), func(t *testing.T) {
			s := newSeqobd(t, chain)
			n := newNode(t, bridgeOptions(t, s.URL), false)
			n.reconcile(ctx)
			topic := n.byTopic[makers]
			posts := func() int { return s.count("POST /v1/perp/makers") }
			maker, relay := newSigner(t), newSigner(t)
			old, latest := maker.offer(t, 1), maker.offer(t, 2)

			n.put(t, maker.envelope(t, makers, 1, latest.Encode()))
			n.put(t, maker.envelope(t, makers, 2, latest.Encode()))
			n.put(t, relay.envelope(t, makers, 3, latest.Encode()))
			n.put(t, relay.envelope(t, makers, 4, old.Encode()))
			if byID, _ := topic.load(n.Store()); len(byID) != 1 || byID[latest.Digest(chainID(t))] == nil {
				t.Fatalf("%d records before the withdrawal", len(byID))
			}
			// Only the maker of a record can withdraw it.
			n.put(t, relay.cancel(t, makers, 3, 2))
			if byID, _ := topic.load(n.Store()); len(byID) != 1 {
				t.Fatal("a relay withdrew the record of a maker")
			}
			cancel := maker.cancel(t, makers, 1, 2)
			n.put(t, cancel)
			duplicate := relay.envelope(t, makers, 5, latest.Encode())
			n.put(t, duplicate)
			if gossiped {
				n.gossip(ctx, cancel)
				n.gossip(ctx, duplicate)
			}
			n.reconcile(ctx)
			n.gossip(ctx, duplicate)
			if c := posts(); c != 0 {
				t.Fatalf("%d posts of a withdrawn offer or the one it replaced", c)
			}

			// Nor does it return to the mesh from a seqobd that lists it.
			s.post(t, "/v1/perp/makers", latest)
			before := len(n.Store().Keys(makers, unix()))
			n.reconcile(ctx)
			if after := len(n.Store().Keys(makers, unix())); after != before {
				t.Fatalf("announced a withdrawn offer: %d envelopes, then %d", before, after)
			}

			// A new record in the cancelled slot is not withdrawn, even if the
			// cancellation is still queued when the bridge reads it.
			next := maker.offer(t, 3)
			reopened := maker.envelope(t, makers, 1, next.Encode())
			reopened.Nonce = 3
			reopened.Signature = maker.sign(t, reopened.SigningDigest())
			n.put(t, reopened)
			topic.load(n.Store())
			n.gossip(ctx, cancel)
			n.reconcile(ctx)
			if !strings.Contains(s.get(t, "/v1/perp/makers"), `"SeqNo":3`) {
				t.Fatal("held back a new offer")
			}
		})
	}
}

// Two records with one sequence number are ordered alike in both directions.
func TestBridgeEqualSequence(t *testing.T) {
	g, maker, relay := chainID(t), newSigner(t), newSigner(t)
	makers := relaymesh.PerpMakersTopic(g)
	low, high := maker.offer(t, 1), maker.offer(t, 1)
	high.ReserveAtoms++
	high.Signature = maker.sign(t, high.Digest(g))
	if a, b := low.Digest(g), high.Digest(g); bytes.Compare(a[:], b[:]) > 0 {
		low, high = high, low
	}
	for _, test := range []struct {
		name         string
		mesh, seqobd perprelay.ClearingVaultOffer
		envelopes    int
	}{
		{"seqobd has the winner", high, low, 2},
		{"mesh has the winner", low, high, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := newSeqobd(t, chain)
			s.post(t, "/v1/perp/makers", test.seqobd)
			n := newNode(t, bridgeOptions(t, s.URL), false)
			n.put(t, maker.envelope(t, makers, 1, test.mesh.Encode()))
			for range 3 {
				n.reconcile(context.Background())
				if c := len(n.Store().Keys(makers, unix())); c != test.envelopes {
					t.Fatalf("%d envelopes, want %d", c, test.envelopes)
				}
			}
			n.put(t, relay.envelope(t, makers, 1, high.Encode()))
			if byID, _ := n.byTopic[makers].load(n.Store()); len(byID) != 1 || byID[low.Digest(g)] == nil {
				t.Fatal("the mesh side picked the other record")
			}
		})
	}
}

func TestRecordEncoding(t *testing.T) {
	g := chainID(t)
	notice, _ := lock(t, 1)
	maker := newSigner(t)
	offer, quote := maker.offer(t, 1), maker.quote(t, 1)
	wantLen := 32 + 4 + 34 + 4 + 32 + len(notice.Signature)
	if b := encodeLock(notice); len(b) != wantLen {
		t.Fatalf("lock of %d bytes, want %d", len(b), wantLen)
	}
	for _, test := range []struct {
		topic   relaymesh.Topic
		payload []byte
		id      [32]byte
		message interface{}
	}{
		{relaymesh.LocksTopic(g), encodeLock(notice), lockID(encodeLock(notice)), notice},
		{relaymesh.PerpMakersTopic(g), offer.Encode(), offer.Digest(g), offer},
		{relaymesh.PerpQuotesTopic(g, 1), quote.Encode(), quote.Digest(g), quote},
	} {
		r, err := parsePayload(test.topic, test.payload, unix())
		must(t, err)
		if r.id != test.id || !bytes.Equal(r.payload, test.payload) || !reflect.DeepEqual(r.message, test.message) {
			t.Fatalf("%s: %+v", test.topic, r)
		}
		for _, bad := range [][]byte{nil, test.payload[:32+4+34+4+32], append(bytes.Clone(test.payload), make([]byte, maxLockSignature)...)} {
			if _, err := parsePayload(test.topic, bad, unix()); err == nil {
				t.Fatalf("%s: accepted %d bytes", test.topic, len(bad))
			}
		}
		for _, body := range []string{"", "{}", `{"locks":null,"makers":null,"market_id":1,"quotes":null}`, `{"market_id":2,"quotes":[]}`} {
			if _, err := parseList(test.topic, []byte(body), unix()); err == nil {
				t.Fatalf("%s: accepted %q", test.topic, body)
			}
		}
	}
	dollars, bitcoin := quote, quote
	bitcoin.PricedInBTC = true
	bitcoin.Signature = maker.sign(t, bitcoin.Digest(g))
	x, err := quoteRecord(relaymesh.PerpQuotesTopic(g, 1), dollars, unix())
	must(t, err)
	y, err := quoteRecord(relaymesh.PerpQuotesTopic(g, 1), bitcoin, unix())
	must(t, err)
	if x.slot == y.slot {
		t.Fatal("quotes of two books share a slot")
	}
}

func TestBridgeOptions(t *testing.T) {
	opts, err := parseOptions([]string{"-genesis", chain, "-seqob-bridge", "http://localhost:9955"})
	must(t, err)
	if opts.bridge.Host != "localhost:9955" || opts.bridgeInterval != 30*time.Second {
		t.Fatalf("unexpected defaults: %v %v", opts.bridge, opts.bridgeInterval)
	}
	topic := "/seqdex/" + chain
	for _, args := range [][]string{
		{"-seqob-bridge", "localhost:9955"},
		{"-seqob-bridge", "http://localhost/v1"},
		{"-seqob-bridge", "http://localhost", "-bridge-interval", "0s"},
		{"-seqob-bridge", "http://localhost", "-topic", topic + "/explicit/SEQ-BTC"},
		{"-seqob-bridge", "http://localhost", "-topic", topic + "/perp/255/quotes"},
	} {
		if _, err := parseOptions(append([]string{"-genesis", chain}, args...)); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}

// Package api has the same vector, as both must compute the same ID.
func TestLockIDVector(t *testing.T) {
	n := griefing.LockNotice{
		LockTerms: griefing.LockTerms{
			Bitcoin: griefing.Outpoint{TxID: [32]byte{1}, Vout: 2}, LockScript: [34]byte{0x51, 32, 3},
			Deadline: 112, Maker: [32]byte{4},
		},
		Signature: append([]byte{1, 64}, bytes.Repeat([]byte{5}, 64)...),
	}
	const want = "ea1856ffd9fc36ab5375337556b99779334e76acbabea230b43d4db7e1019482"
	if got := fmt.Sprintf("%x", lockID(encodeLock(n))); got != want {
		t.Fatalf("lock ID %s, want %s", got, want)
	}
}

// Anyone can attach a bad signature to the terms of a lock. That must not keep the
// signed notice from crossing the bridge in either direction.
func TestBridgeForgedLockDoesNotBlockNotice(t *testing.T) {
	ctx := context.Background()
	topic := relaymesh.LocksTopic(chainID(t))
	setup := func(t *testing.T) (*seqobd, node, griefing.LockNotice, []*relaymesh.Envelope) {
		n, evidence := lock(t, 1)
		s := newSeqobd(t, chain, evidence)
		node := newNode(t, bridgeOptions(t, s.URL), false)
		node.reconcile(ctx)
		// Several, as one of two records with the same ID would win by chance.
		var forged []*relaymesh.Envelope
		for i := range 20 {
			bad := n
			bad.Signature = bytes.Clone(n.Signature)
			bad.Signature[2+i] ^= 1
			forged = append(forged, newSigner(t).envelope(t, topic, 1, encodeLock(bad)))
		}
		return s, node, n, forged
	}
	serves := func(t *testing.T, s *seqobd, n griefing.LockNotice) {
		t.Helper()
		var got struct{ Locks []griefing.LockNotice }
		must(t, json.Unmarshal([]byte(s.get(t, "/v1/locks")), &got))
		if !reflect.DeepEqual(got.Locks, []griefing.LockNotice{n}) {
			t.Fatalf("seqobd serves %+v", got.Locks)
		}
	}
	t.Run("seqobd to mesh", func(t *testing.T) {
		s, node, n, forged := setup(t)
		for _, e := range forged {
			node.put(t, e)
		}
		s.post(t, "/v1/locks", n)
		node.reconcile(ctx)
		for _, e := range node.Store().Snapshot(topic, unix()) {
			if bytes.Equal(e.Payload, encodeLock(n)) {
				return
			}
		}
		t.Fatal("the signed notice did not reach the mesh")
	})
	t.Run("mesh to seqobd by gossip", func(t *testing.T) {
		s, node, n, forged := setup(t)
		real := newSigner(t).envelope(t, topic, 1, encodeLock(n))
		for _, e := range []*relaymesh.Envelope{forged[0], real} {
			node.put(t, e)
			node.gossip(ctx, e)
		}
		serves(t, s, n)
	})
	t.Run("mesh to seqobd by reconciliation", func(t *testing.T) {
		s, node, n, forged := setup(t)
		for _, e := range append(forged, newSigner(t).envelope(t, topic, 1, encodeLock(n))) {
			node.put(t, e)
		}
		node.reconcile(ctx)
		serves(t, s, n)
	})
}

// The cancellation takes the place of the only envelope with the latest offer. The
// offer that it replaced is still on the mesh or in seqobd, and must stay there.
func TestBridgeWithdrawalDoesNotReviveOlderRecord(t *testing.T) {
	ctx := context.Background()
	makers := relaymesh.PerpMakersTopic(chainID(t))
	for _, test := range []struct {
		name             string
		gossiped, listed bool
	}{
		{"reconciled", false, false},
		{"gossiped", true, false},
		{"listed by seqobd", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := newSeqobd(t, chain)
			n := newNode(t, bridgeOptions(t, s.URL), false)
			n.reconcile(ctx)
			topic := n.byTopic[makers]
			maker, otherBridge := newSigner(t), newSigner(t)
			old, latest := maker.offer(t, 1), maker.offer(t, 2)
			n.put(t, maker.envelope(t, makers, 1, latest.Encode()))
			older := otherBridge.envelope(t, makers, 1, old.Encode())
			posts := 0
			if test.listed {
				s.post(t, "/v1/perp/makers", old)
				posts++
			} else {
				n.put(t, older)
			}
			topic.load(n.Store())
			cancel := maker.cancel(t, makers, 1, 2)
			n.put(t, cancel)
			if test.gossiped {
				n.gossip(ctx, cancel)
				n.gossip(ctx, older)
			}
			before := n.Store().Keys(makers, unix())
			for range 3 {
				n.reconcile(ctx)
			}
			n.gossip(ctx, older)
			if c := s.count("POST /v1/perp/makers"); c != posts {
				t.Fatalf("%d posts, want %d", c, posts)
			}
			if after := n.Store().Keys(makers, unix()); !reflect.DeepEqual(after, before) {
				t.Fatalf("%d envelopes became %d", len(before), len(after))
			}
		})
	}
}

func TestBridgeWithdrawalExpiry(t *testing.T) {
	s := newSeqobd(t, chain)
	n := newNode(t, bridgeOptions(t, s.URL), false)
	topic := n.byTopic[relaymesh.PerpMakersTopic(chainID(t))]
	r, err := offerRecord(topic.topic, newSigner(t).offer(t, 1), unix())
	must(t, err)
	for want, until := range []uint64{unix() + 60, unix()} {
		topic.withdrawn[r.slot] = []withdrawal{{r, until}}
		must(t, n.post(context.Background(), topic, r))
		if c := s.count("POST /v1/perp/makers"); c != want {
			t.Fatalf("%d posts, want %d", c, want)
		}
	}
}

// Each withdrawal lasts as long as its own cancellation, whatever other records of
// the slot are withdrawn and in whatever order the bridge learns of it.
func TestBridgeWithdrawalsExpireSeparately(t *testing.T) {
	ctx := context.Background()
	makers := relaymesh.PerpMakersTopic(chainID(t))
	type step struct {
		seq   int
		until uint64 // after the start
	}
	for _, test := range []struct {
		name  string
		steps []step
		// held is the highest seq withheld at the start, and after 100 and 200.
		held [3]int
	}{
		{"newer for shorter", []step{{1, 200}, {2, 100}}, [3]int{2, 1, 0}},
		{"newer for shorter, seen first", []step{{2, 100}, {1, 200}}, [3]int{2, 1, 0}},
		{"newer for longer", []step{{1, 100}, {2, 200}}, [3]int{2, 2, 0}},
		{"newer for longer, seen first", []step{{2, 200}, {1, 100}}, [3]int{2, 2, 0}},
		{"same record again", []step{{2, 100}, {2, 200}}, [3]int{2, 2, 0}},
		{"three records", []step{{2, 150}, {1, 200}, {3, 100}}, [3]int{3, 2, 0}},
	} {
		t.Run(test.name, func(t *testing.T) {
			topics, err := bridgeTopics([]relaymesh.Topic{makers})
			must(t, err)
			topic, maker, start := topics[0], newSigner(t), unix()+1000
			var records [5]*record
			for seq := 1; seq < len(records); seq++ {
				records[seq], err = offerRecord(makers, maker.offer(t, uint64(seq)), unix())
				must(t, err)
			}
			for i, s := range test.steps {
				slot := envelopeSlot{maker.pub, [32]byte{byte(i)}}
				topic.envelopes[[32]byte{byte(i)}] = bridgeEnvelope{slot: slot, nonce: 1, record: records[s.seq]}
				topic.withdraw(map[envelopeSlot]bridgeEnvelope{
					slot: {slot: slot, nonce: 2, cancel: true, expires: start + s.until},
				})
			}
			for i, held := range test.held {
				for seq := 1; seq < len(records); seq++ {
					if got := topic.withheld(records[seq], start+100*uint64(i)); got != (seq <= held) {
						t.Errorf("after %d: offer %d withheld: %v", 100*i, seq, got)
					}
				}
			}
		})
	}

	// Through the bridge, the newer offer returns once its own cancellation has
	// expired, and the older one does not.
	s := newSeqobd(t, chain)
	n := newNode(t, bridgeOptions(t, s.URL), false)
	topic, maker, relay := n.byTopic[makers], newSigner(t), newSigner(t)
	older, err := offerRecord(makers, maker.offer(t, 1), unix())
	must(t, err)
	newer, err := offerRecord(makers, maker.offer(t, 2), unix())
	must(t, err)
	topic.withdrawn[older.slot] = []withdrawal{{newer, unix()}, {older, unix() + 600}}
	n.put(t, relay.envelope(t, makers, 1, older.payload))
	n.reconcile(ctx)
	if c := s.count("POST /v1/perp/makers"); c != 0 {
		t.Fatalf("%d posts of the older offer", c)
	}
	n.put(t, relay.envelope(t, makers, 2, newer.payload))
	n.reconcile(ctx)
	if !strings.Contains(s.get(t, "/v1/perp/makers"), `"SeqNo":2`) {
		t.Fatal("held back the newer offer after its cancellation expired")
	}
}

func TestBridgeWithdrawalsAreBounded(t *testing.T) {
	topics, err := bridgeTopics([]relaymesh.Topic{relaymesh.PerpMakersTopic(chainID(t))})
	must(t, err)
	topic := topics[0]
	const extra = 10
	cancels := make(map[envelopeSlot]bridgeEnvelope)
	key := func(i int) [32]byte { return [32]byte{byte(i), byte(i >> 8), 1} }
	for i := range maxWithdrawn + extra {
		slot := envelopeSlot{maker: key(i)}
		r := &record{id: key(i), slot: key(i), maker: key(i)}
		topic.envelopes[key(i)] = bridgeEnvelope{slot: slot, nonce: 1, record: r}
		cancels[slot] = bridgeEnvelope{slot: slot, nonce: 2, cancel: true, expires: unix() + 100 + uint64(i)}
	}
	topic.withdraw(cancels)
	if len(topic.withdrawn) != maxWithdrawn {
		t.Fatalf("%d withdrawals", len(topic.withdrawn))
	}
	for i := range extra {
		if _, ok := topic.withdrawn[key(i)]; ok {
			t.Fatalf("kept withdrawal %d, which expires before others", i)
		}
	}
}

// A listed offer on the verge of expiry does not end the announcements.
func TestBridgeAnnounceSkipsExpiring(t *testing.T) {
	n := newNode(t, bridgeOptions(t, newSeqobd(t, chain).URL), false)
	makers := relaymesh.PerpMakersTopic(chainID(t))
	var listed []*record
	for _, left := range []uint64{0, 1, 600} {
		maker := newSigner(t)
		o := maker.offer(t, 1)
		r, err := offerRecord(makers, o, unix())
		must(t, err)
		r.expires = unix() + left
		listed = append(listed, r)
	}
	must(t, n.announce(context.Background(), n.byTopic[makers], listed, nil, nil))
	got := n.Store().Snapshot(makers, unix())
	if len(got) != 1 || !bytes.Equal(got[0].Payload, listed[2].payload) {
		t.Fatalf("%d offers announced", len(got))
	}
}

func TestStaticRecordChecks(t *testing.T) {
	g, maker := chainID(t), newSigner(t)
	quote := func(market uint8, change func(*perprelay.PerpQuote)) error {
		q := maker.quote(t, 1)
		q.MarketID = market
		change(&q)
		q.Signature = maker.sign(t, q.Digest(g))
		_, err := quoteRecord(relaymesh.PerpQuotesTopic(g, market), q, unix())
		return err
	}
	imr := func(market int) uint16 {
		m, err := perpmath.Lookup(market)
		must(t, err)
		return uint16(m.IMRBPS)
	}
	for name, change := range map[string]func(*perprelay.PerpQuote){
		"ask":           func(q *perprelay.PerpQuote) { q.Side = perprelay.Ask },
		"priced in BTC": func(q *perprelay.PerpQuote) { q.PricedInBTC = true },
		"limits":        func(q *perprelay.PerpQuote) { q.PriceE8, q.SizeAtoms = perpmath.MaxPrice, perpmath.MaxQuantity },
		"least margin":  func(q *perprelay.PerpQuote) { q.MaxIMRBPS = imr(1) },
		"closed margin": func(q *perprelay.PerpQuote) { q.SessionOpen, q.MaxIMRBPS = false, 2*imr(1) },
	} {
		if err := quote(1, change); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, test := range []struct {
		name   string
		market uint8
		change func(*perprelay.PerpQuote)
		want   error
	}{
		{"no quote ID", 1, func(q *perprelay.PerpQuote) { q.QuoteID = [32]byte{} }, perprelay.ErrQuoteID},
		{"no side", 1, func(q *perprelay.PerpQuote) { q.Side = 0 }, perprelay.ErrSide},
		{"other side", 1, func(q *perprelay.PerpQuote) { q.Side = perprelay.Ask + 1 }, perprelay.ErrSide},
		{"no price", 1, func(q *perprelay.PerpQuote) { q.PriceE8 = 0 }, perprelay.ErrPrice},
		{"high price", 1, func(q *perprelay.PerpQuote) { q.PriceE8 = perpmath.MaxPrice + 1 }, perprelay.ErrPrice},
		{"negative size", 1, func(q *perprelay.PerpQuote) { q.SizeAtoms = -1 }, perprelay.ErrSize},
		{"large size", 1, func(q *perprelay.PerpQuote) { q.SizeAtoms = perpmath.MaxQuantity + 1 }, perprelay.ErrSize},
		{"BTC in BTC", 0, func(q *perprelay.PerpQuote) { q.PricedInBTC = true }, perprelay.ErrMarket},
		{"low margin", 1, func(q *perprelay.PerpQuote) { q.MaxIMRBPS = imr(1) - 1 }, perprelay.ErrMargin},
		{"low closed margin", 1, func(q *perprelay.PerpQuote) { q.SessionOpen, q.MaxIMRBPS = false, 2*imr(1)-1 }, perprelay.ErrMargin},
		{"high margin", 1, func(q *perprelay.PerpQuote) { q.MaxIMRBPS = maxBPS + 1 }, perprelay.ErrMargin},
	} {
		if err := quote(test.market, test.change); !errors.Is(err, test.want) {
			t.Errorf("%s: %v, want %v", test.name, err, test.want)
		}
	}

	// A witness stack of items, each shorter than 253 bytes.
	stack := func(items ...[]byte) []byte {
		b := []byte{byte(len(items))}
		for _, item := range items {
			b = append(append(b, byte(len(item))), item...)
		}
		return b
	}
	// DER with R = S = 1, or with another S, and a hash type.
	der := func(hashType byte, s ...byte) []byte {
		b := append([]byte{0x30, byte(5 + len(s)), 2, 1, 1, 2, byte(len(s))}, s...)
		return append(b, hashType)
	}
	key, err := btcec.NewPrivateKey()
	must(t, err)
	signed := append(ecdsa.Sign(key, make([]byte, 32)).Serialize(), 1)
	highS := new(big.Int).Sub(btcec.S256().N, big.NewInt(1)).Bytes()
	ending := func(n int, last byte) []byte { return append(make([]byte, n-1), last) }
	pub := append([]byte{2}, make([]byte, 32)...)
	good, _ := lock(t, 1)
	for name, change := range map[string]func(*griefing.LockNotice){
		"unchanged":     func(*griefing.LockNotice) {},
		"explicit ALL":  func(n *griefing.LockNotice) { n.Signature = stack(ending(65, 1)) },
		"P2WPKH":        func(n *griefing.LockNotice) { n.Signature = stack(signed, pub) },
		"P2WPKH short":  func(n *griefing.LockNotice) { n.Signature = stack(der(1, 1), pub) },
		"last deadline": func(n *griefing.LockNotice) { n.Deadline = maxLockDeadline },
	} {
		n := good
		change(&n)
		if _, err := lockRecord(n); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, change := range map[string]func(*griefing.LockNotice){
		"null vout":        func(n *griefing.LockNotice) { n.Bitcoin.Vout = ^uint32(0) },
		"zero output key":  func(n *griefing.LockNotice) { n.LockScript = [34]byte{0x51, 32} },
		"no deadline":      func(n *griefing.LockNotice) { n.Deadline = 0 },
		"late deadline":    func(n *griefing.LockNotice) { n.Deadline = maxLockDeadline + 1 },
		"no signature":     func(n *griefing.LockNotice) { n.Signature = nil },
		"no items":         func(n *griefing.LockNotice) { n.Signature = stack() },
		"empty item":       func(n *griefing.LockNotice) { n.Signature = stack(nil) },
		"three items":      func(n *griefing.LockNotice) { n.Signature = stack(ending(64, 1), pub, pub) },
		"short item":       func(n *griefing.LockNotice) { n.Signature = stack(ending(63, 1)) },
		"other hash type":  func(n *griefing.LockNotice) { n.Signature = stack(ending(65, 2)) },
		"P2WPKH hash type": func(n *griefing.LockNotice) { n.Signature = stack(der(2, 1), pub) },
		"P2WPKH key":       func(n *griefing.LockNotice) { n.Signature = stack(der(1, 1), pub[:32]) },
		"P2WPKH not DER":   func(n *griefing.LockNotice) { n.Signature = stack(ending(72, 1), pub) },
		"P2WPKH no DER":    func(n *griefing.LockNotice) { n.Signature = stack([]byte{1}, pub) },
		"P2WPKH zero S":    func(n *griefing.LockNotice) { n.Signature = stack(der(1, 0), pub) },
		"P2WPKH padded S":  func(n *griefing.LockNotice) { n.Signature = stack(der(1, 0, 1), pub) },
		"P2WPKH high S":    func(n *griefing.LockNotice) { n.Signature = stack(der(1, append([]byte{0}, highS...)...), pub) },
		"P2WPKH trailing":  func(n *griefing.LockNotice) { n.Signature = stack(append(der(1, 1), 1), pub) },
		"cut short":        func(n *griefing.LockNotice) { n.Signature = good.Signature[:60] },
		"trailing byte":    func(n *griefing.LockNotice) { n.Signature = append(bytes.Clone(good.Signature), 0) },
	} {
		n := good
		change(&n)
		if _, err := lockRecord(n); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
