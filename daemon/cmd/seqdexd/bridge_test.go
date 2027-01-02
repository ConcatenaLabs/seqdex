package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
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
	syncs := sA.count("POST /v1/relay/sync")
	eventually(t, "two more rounds", func() bool { return sA.count("POST /v1/relay/sync") >= syncs+2*len(paths) })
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
		{relaymesh.LocksTopic(g), encodeLock(notice), notice.Digest(), notice},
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
