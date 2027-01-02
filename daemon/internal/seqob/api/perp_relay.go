package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"

	"github.com/aejkcs50/seqdex/daemon/pkg/griefing"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

// RelayView comes only from the operator. Publish complete, immutable snapshots
// with verified medians and independently checked Bitcoin funding and ladders.
type RelayView struct {
	Genesis   string                  `json:"genesis"`
	ExpiresAt uint64                  `json:"expires_at"`
	Feeds     map[int]perpmath.Feed   `json:"feeds"`
	Height    uint32                  `json:"bitcoin_height"`
	Evidence  []griefing.LockEvidence `json:"evidence"`
	Admission *AdmissionView          `json:"admission,omitempty"` // only used with a LiftPolicy
}

const (
	defaultRelayPostRate  = 1.0
	defaultRelayPostBurst = 60.0
	maxRelayRateClients   = 4096

	maxLockTerm = 12 // Bitcoin blocks from anchor to deadline
)

type relayBucket struct {
	tokens float64
	last   time.Time
}

type relayLimiter struct {
	mu        sync.Mutex
	rate      float64
	burst     float64
	maxKeys   int
	lastSweep time.Time
	overflow  relayBucket
	clients   map[string]relayBucket
}

func bucketKey(raw string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return raw
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

// relayClientKey resolves the rate-limit key without trusting spoofed headers
// from directly connected peers. X-Forwarded-For is consulted only when the
// immediate peer is loopback (local reverse proxy), taking the rightmost
// non-loopback address. IPv6 clients are collapsed to /64.
func relayClientKey(r *http.Request) string {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && h != "" {
		host = h
	}
	peer, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	if peer.IsLoopback() {
		parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		for i := len(parts) - 1; i >= 0; i-- {
			raw := strings.TrimSpace(parts[i])
			cand, err := netip.ParseAddr(raw)
			if err != nil {
				ap, err := netip.ParseAddrPort(raw)
				if err != nil {
					break
				}
				cand = ap.Addr()
			}
			cand = cand.Unmap()
			if !cand.IsLoopback() {
				return bucketKey(cand.String())
			}
		}
	}
	return bucketKey(peer.String())
}

func (l *relayLimiter) take(b relayBucket, now time.Time) (relayBucket, bool) {
	if b.last.IsZero() {
		b = relayBucket{tokens: l.burst, last: now}
	} else if dt := now.Sub(b.last).Seconds(); dt > 0 {
		b.tokens += dt * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return b, false
	}
	b.tokens--
	return b, true
}

func (l *relayLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.clients == nil {
		l.clients = make(map[string]relayBucket)
	}
	b, ok := l.clients[key]
	if !ok {
		if len(l.clients) >= l.maxKeys {
			if l.lastSweep.IsZero() || now.Sub(l.lastSweep) >= time.Second {
				l.lastSweep = now
				cutoff := now.Add(-time.Duration(l.burst/l.rate+1) * time.Second)
				for k, v := range l.clients {
					if v.last.Before(cutoff) {
						delete(l.clients, k)
					}
				}
			}
			if len(l.clients) >= l.maxKeys {
				next, allowed := l.take(l.overflow, now)
				l.overflow = next
				return allowed
			}
		}
	}
	next, allowed := l.take(b, now)
	l.clients[key] = next
	return allowed
}

// perpRelay stores validated offers, quotes, and lock notices in memory.
// Sequence high-water marks are not persisted across restarts, so superseded
// entries remain bounded by their original expiry window.
type perpRelay struct {
	mu       sync.RWMutex
	genesis  [32]byte
	book     *perprelay.QuoteBook
	locks    *griefing.LockBook
	notices  map[griefing.Outpoint]griefing.LockNotice
	evidence map[griefing.Outpoint]griefing.LockEvidence
	oracle   perpmath.Oracle
	expires  uint64
	height   uint32
	limiter  relayLimiter

	admission *liftAdmission // nil unless SetLiftPolicy was called
}

// init binds both books to a single network for the life of the server.
// A standalone server without a view uses the zero genesis for announcements.
func (p *perpRelay) init(genesis [32]byte) error {
	if p.book != nil {
		if p.genesis != genesis {
			return relaymesh.ErrWrongGenesis
		}
		return nil
	}
	book, err := perprelay.NewQuoteBook(perprelay.BookConfig{Policy: perprelay.Policy{
		Genesis: genesis, Verifier: relaymesh.VerifierFunc(verifySchnorr),
	}})
	if err != nil {
		return err
	}
	locks, err := griefing.NewLockBook(maxLockTerm, verifyBIP322)
	if err != nil {
		return err
	}
	p.genesis, p.book, p.locks = genesis, book, locks
	p.notices = make(map[griefing.Outpoint]griefing.LockNotice)
	if p.limiter.rate == 0 {
		p.limiter.rate = defaultRelayPostRate
		p.limiter.burst = defaultRelayPostBurst
		p.limiter.maxKeys = maxRelayRateClients
	}
	return nil
}

// SetRelayView pins genesis before Handler and refreshes the trusted view.
// Existing quotes and notices are reconciled on the same update.
func (s *Server) SetRelayView(v RelayView) error {
	genesis, err := relaymesh.ParseGenesis(v.Genesis)
	if err != nil {
		return err
	}
	now := uint64(s.now().Unix())
	if v.ExpiresAt <= now {
		return perprelay.ErrExpired
	}
	evidence := make(map[griefing.Outpoint]griefing.LockEvidence, len(v.Evidence))
	for _, e := range v.Evidence {
		if _, ok := evidence[e.Terms.Bitcoin]; ok {
			return griefing.ErrNotice
		}
		e.OwnerScript = append([]byte(nil), e.OwnerScript...)
		evidence[e.Terms.Bitcoin] = e
	}
	feeds := make(map[int]perpmath.Feed, len(v.Feeds))
	for id, feed := range v.Feeds {
		if feed.Funding != nil {
			feed.Funding = new(big.Int).Set(feed.Funding)
		}
		feeds[id] = feed
	}
	p := &s.relay
	p.mu.RLock()
	gated, first := p.admission != nil, p.expires == 0
	p.mu.RUnlock()
	var admission *admissionState
	if gated {
		if first && v.Admission == nil {
			return fmt.Errorf("%w: lift admission needs it in the first relay view", errAdmissionView)
		}
		if admission, err = parseAdmissionView(v.Admission, int64(now)); err != nil {
			return err
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.init(genesis); err != nil {
		return err
	}
	if err := p.locks.Prune(v.Height); err != nil {
		return err
	}
	for out := range p.notices {
		if !p.locks.Open(out) {
			delete(p.notices, out)
		}
	}
	p.height, p.evidence, p.expires = v.Height, evidence, v.ExpiresAt
	p.oracle = perpmath.Oracle{Feeds: feeds}
	p.book.ApplyFeeds(p.oracle, now)
	p.book.Prune(now)
	return p.admission.update(p, admission, int64(now))
}

func (s *Server) registerPerpRelay(mux *http.ServeMux) {
	p := &s.relay
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.init(p.genesis); err != nil {
		panic(err) // fixed book configuration
	}
	mux.HandleFunc("/v1/perp/makers", s.handlePerpMakers)
	mux.HandleFunc("/v1/perp/markets", s.handlePerpMarkets)
	mux.HandleFunc("/v1/perp/markets/", s.handlePerpQuotes)
	mux.HandleFunc("/v1/perp/market/", s.handlePerpMarket)
	mux.HandleFunc("/v1/perp/cross", s.handlePerpCross)
	mux.HandleFunc("/v1/locks", s.handleLocks)
	mux.HandleFunc("/v1/relay/sync", s.handleRelaySync)
	if p.admission != nil {
		s.registerLiftAdmission(mux)
	}
}

func relayError(w http.ResponseWriter, err error) {
	code := http.StatusBadRequest
	switch {
	case errors.Is(err, perprelay.ErrStaleSeq), errors.Is(err, griefing.ErrLocked):
		code = http.StatusConflict
	case errors.Is(err, perprelay.ErrFull):
		code = http.StatusTooManyRequests
	case errors.Is(err, errViewUnavailable):
		code = http.StatusServiceUnavailable
	}
	httpErr(w, code, err.Error())
}

var errViewUnavailable = errors.New("current relay view unavailable")

func (s *Server) relayPost(w http.ResponseWriter, r *http.Request, dst interface{}, allow string) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", allow)
		httpErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return false
	}
	if !s.relay.limiter.allow(relayClientKey(r), s.now()) {
		httpErr(w, http.StatusTooManyRequests, "rate limit exceeded")
		return false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		httpErr(w, http.StatusRequestEntityTooLarge, "request too large")
		return false
	}
	if err != nil || !utf8.Valid(body) || !json.Valid(body) || bytes.TrimSpace(body)[0] != '{' {
		httpErr(w, http.StatusBadRequest, "expected one JSON object")
		return false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		relayError(w, err)
		return false
	}
	shape := json.NewDecoder(bytes.NewReader(body))
	shape.UseNumber()
	if !relayJSONShape(shape, reflect.TypeOf(dst).Elem()) {
		httpErr(w, http.StatusBadRequest, "duplicate field, unexpected null or invalid array length")
		return false
	}
	return true
}

// After typed decoding, reject ambiguities encoding/json otherwise accepts.
// In particular, fixed byte arrays must never be silently padded or truncated.
func relayJSONShape(d *json.Decoder, typ reflect.Type) bool {
	token, err := d.Token()
	if err != nil {
		return false
	}
	if token == nil {
		return typ.Kind() == reflect.Slice && typ.Elem().Kind() != reflect.Uint8
	}
	if typ.Kind() == reflect.Ptr {
		typ = typ.Elem()
	}
	switch token {
	case json.Delim('{'):
		if typ.Kind() != reflect.Struct {
			return false
		}
		fields := make(map[string]reflect.Type)
		for _, field := range reflect.VisibleFields(typ) {
			name := strings.Split(field.Tag.Get("json"), ",")[0]
			if name == "" {
				name = field.Name
			}
			fields[strings.ToLower(name)] = field.Type
		}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return false
			}
			name := strings.ToLower(key.(string))
			field := fields[name]
			if field == nil || !relayJSONShape(d, field) {
				return false
			}
			delete(fields, name)
		}
	case json.Delim('['):
		if typ.Kind() != reflect.Array && typ.Kind() != reflect.Slice {
			return false
		}
		n := 0
		for d.More() {
			if !relayJSONShape(d, typ.Elem()) {
				return false
			}
			n++
		}
		if typ.Kind() == reflect.Array && n != typ.Len() {
			return false
		}
	default:
		return true
	}
	_, err = d.Token()
	return err == nil
}

func (p *perpRelay) putOffer(o perprelay.ClearingVaultOffer, now uint64) error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.expires == 0 || p.expires <= now {
		return errViewUnavailable
	}
	return p.book.PutOffer(o, now)
}

func (p *perpRelay) putQuote(q perprelay.PerpQuote, now uint64) error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if now >= p.expires || len(p.oracle.Feeds) == 0 {
		return errViewUnavailable
	}
	return p.book.PutQuote(q, p.oracle, now)
}

func (s *Server) handlePerpMakers(w http.ResponseWriter, r *http.Request) {
	p := &s.relay
	if r.Method == http.MethodGet {
		now := uint64(s.now().Unix())
		p.book.Prune(now)
		offers := p.book.Snapshot(now).Offers
		if offers == nil {
			offers = []perprelay.ClearingVaultOffer{}
		}
		writeJSON(w, map[string]interface{}{"makers": offers})
		return
	}
	var o perprelay.ClearingVaultOffer
	if !s.relayPost(w, r, &o, "GET, POST") {
		return
	}
	if err := p.putOffer(o, uint64(s.now().Unix())); err != nil {
		relayError(w, err)
		return
	}
	writeJSON(w, o)
}

// Preserve the book's USD then BTC order, with best bids then best asks.
func (p *perpRelay) quotes(id uint8, now uint64) ([]perprelay.PerpQuote, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.expires != 0 && p.expires <= now {
		return nil, errViewUnavailable
	}
	out := []perprelay.PerpQuote{}
	for _, m := range p.book.Snapshot(now).Markets {
		if m.MarketID == id {
			out = append(out, m.Bids...)
			out = append(out, m.Asks...)
		}
	}
	return out, nil
}

func (s *Server) handlePerpQuotes(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/perp/markets/"), "/")
	if len(parts) != 2 || parts[1] != "quotes" {
		httpErr(w, http.StatusNotFound, "expected /v1/perp/markets/{market_id}/quotes")
		return
	}
	id, err := perpMarketID(parts[0])
	if err != nil {
		relayError(w, err)
		return
	}
	p := &s.relay
	if r.Method == http.MethodGet {
		quotes, err := p.quotes(id, uint64(s.now().Unix()))
		if err != nil {
			relayError(w, err)
			return
		}
		writeJSON(w, map[string]interface{}{"market_id": id, "quotes": quotes})
		return
	}
	var q perprelay.PerpQuote
	if !s.relayPost(w, r, &q, "GET, POST") {
		return
	}
	if q.MarketID != id {
		relayError(w, perprelay.ErrMarket)
		return
	}
	if err := p.putQuote(q, uint64(s.now().Unix())); err != nil {
		relayError(w, err)
		return
	}
	writeJSON(w, q)
}

type crossRequest struct {
	Terms      perprelay.CrossTerms  `json:"terms"`
	AdaptorA   *perprelay.AdaptorSig `json:"adaptor_a,omitempty"`
	AdaptorB   *perprelay.AdaptorSig `json:"adaptor_b,omitempty"`
	CompletedA *[64]byte             `json:"completed_a,omitempty"`
}

// Crossing is stateless. Terms alone return the digests. Both adaptor
// signatures lock the exchange, and a completed A also completes B. Only then
// may the trade feed keep the fills (perpfeed.Store.RecordCross).
func (s *Server) handlePerpCross(w http.ResponseWriter, r *http.Request) {
	var req crossRequest
	if !s.relayPost(w, r, &req, "POST") {
		return
	}
	p := &s.relay
	t := req.Terms
	if t.A.Vault.Domain.Genesis != p.genesis || t.B.Vault.Domain.Genesis != p.genesis {
		relayError(w, relaymesh.ErrWrongGenesis)
		return
	}
	if (req.AdaptorA == nil) != (req.AdaptorB == nil) || req.CompletedA != nil && req.AdaptorA == nil {
		relayError(w, perprelay.ErrLegOrder)
		return
	}
	if _, err := btcec.ParsePubKey(t.Point[:]); err != nil {
		relayError(w, perprelay.ErrAdaptor)
		return
	}
	for _, leg := range []*perprelay.Leg{&t.A, &t.B} {
		if _, err := schnorr.ParsePubKey(leg.Signer[:]); err != nil {
			relayError(w, err)
			return
		}
	}
	now := uint64(s.now().Unix())
	p.mu.RLock()
	oracle, expires := p.oracle, p.expires
	p.mu.RUnlock()
	if now >= expires || len(oracle.Feeds) == 0 {
		relayError(w, errViewUnavailable)
		return
	}
	session, err := perprelay.NewCrossSession(t, oracle, adaptorOps{}, now)
	if err != nil {
		relayError(w, err)
		return
	}
	a, b := session.Digests()
	out := map[string]interface{}{"digest_a": hex.EncodeToString(a[:]), "digest_b": hex.EncodeToString(b[:])}
	if req.AdaptorA != nil {
		if err := session.LockLegA(*req.AdaptorA, now); err != nil {
			relayError(w, err)
			return
		}
		err = session.LockLegB(func([32]byte, perprelay.AdaptorPoint) (perprelay.AdaptorSig, error) {
			return *req.AdaptorB, nil
		}, now)
		if err != nil {
			relayError(w, err)
			return
		}
	}
	if req.CompletedA != nil {
		completed, err := session.Settle(*req.CompletedA, now)
		if err != nil {
			relayError(w, err)
			return
		}
		out["completed_b"] = completed
		if f := s.perpFeed.Load(); f != nil {
			f.RecordCross(&t, a, b, int64(now))
		}
	}
	out["state"] = session.State(now).String()
	writeJSON(w, out)
}

func (p *perpRelay) registerLock(n griefing.LockNotice, now uint64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.height == 0 || p.expires <= now {
		return errViewUnavailable
	}
	if err := p.locks.Register(n, p.evidence[n.Bitcoin], p.height); err != nil {
		return err
	}
	// The book keeps only digests. Retain the signed notice for GET and sync.
	p.notices[n.Bitcoin] = n
	return nil
}

// openLocks serves both GET and sync. Visibility depends only on the current
// view, so relays with the same notices and snapshot agree whatever views they
// saw before. The evidence must still pass every check that admits a notice: a
// reorg can commit the same outpoint to another lock, or move its anchor or
// funding. Hidden notices are retained until expiry and can reappear.
func (p *perpRelay) openLocks(now uint64) ([]griefing.LockNotice, error) {
	p.mu.RLock()
	if p.expires != 0 && p.expires <= now {
		p.mu.RUnlock()
		return nil, errViewUnavailable
	}
	// An empty book applies the admission checks without the history of p.locks.
	// The signatures were verified on registration.
	current, err := griefing.NewLockBook(maxLockTerm, func([]byte, [32]byte, []byte) bool { return true })
	if err != nil {
		p.mu.RUnlock()
		return nil, err
	}
	out := make([]griefing.LockNotice, 0, len(p.notices))
	for outpoint, n := range p.notices {
		if current.Register(n, p.evidence[outpoint], p.height) == nil {
			out = append(out, n)
		}
	}
	p.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].Bitcoin, out[j].Bitcoin
		if a.TxID != b.TxID {
			return bytes.Compare(a.TxID[:], b.TxID[:]) < 0
		}
		return a.Vout < b.Vout
	})
	return out, nil
}

func (s *Server) handleLocks(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		locks, err := s.relay.openLocks(uint64(s.now().Unix()))
		if err != nil {
			relayError(w, err)
			return
		}
		writeJSON(w, map[string]interface{}{"locks": locks})
		return
	}
	var n griefing.LockNotice
	if !s.relayPost(w, r, &n, "GET, POST") {
		return
	}
	if err := s.relay.registerLock(n, uint64(s.now().Unix())); err != nil {
		relayError(w, err)
		return
	}
	writeJSON(w, n)
}

// lockID is the hash of a notice as it travels on the relay mesh: the fields of
// LockTerms.Digest in the same order and encoding, then the signature. Without the
// signature, a forged copy of the terms would have the ID of the real notice.
// cmd/seqdexd computes the same ID.
func lockID(n griefing.LockNotice) [32]byte {
	b := append([]byte(nil), n.Bitcoin.TxID[:]...)
	b = binary.LittleEndian.AppendUint32(b, n.Bitcoin.Vout)
	b = append(b, n.LockScript[:]...)
	b = binary.LittleEndian.AppendUint32(b, n.Deadline)
	b = append(b, n.Maker[:]...)
	return sha256.Sum256(append(b, n.Signature...))
}

// These signed messages have no creation timestamp. Use zero and their signing
// digests, or lockID, so independent relays agree regardless of arrival order.
func (p *perpRelay) relayKeys(topic relaymesh.Topic, now uint64) ([]relaymesh.RecordKey, error) {
	if topic.Genesis() != p.genesis {
		return nil, relaymesh.ErrWrongGenesis
	}
	var keys []relaymesh.RecordKey
	switch topic.Kind() {
	case relaymesh.TopicPerpMakers:
		for _, o := range p.book.Snapshot(now).Offers {
			keys = append(keys, relaymesh.RecordKey{ID: o.Digest(p.genesis)})
		}
	case relaymesh.TopicPerpQuotes:
		if _, err := perprelay.QuotesTopic(p.genesis, topic.MarketID()); err != nil {
			return nil, err
		}
		quotes, err := p.quotes(topic.MarketID(), now)
		if err != nil {
			return nil, err
		}
		for _, q := range quotes {
			keys = append(keys, relaymesh.RecordKey{ID: q.Digest(p.genesis)})
		}
	case relaymesh.TopicLocks:
		locks, err := p.openLocks(now)
		if err != nil {
			return nil, err
		}
		for _, n := range locks {
			keys = append(keys, relaymesh.RecordKey{ID: lockID(n)})
		}
	default:
		return nil, relaymesh.ErrTopic
	}
	return keys, nil
}

func (s *Server) handleRelaySync(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Topic   string `json:"topic"`
		Message []byte `json:"message"`
	}
	if !s.relayPost(w, r, &req, "POST") {
		return
	}
	topic, err := relaymesh.ParseTopic(req.Topic)
	if err != nil {
		relayError(w, err)
		return
	}
	if len(req.Message) == 0 || len(req.Message) > relaymesh.MaxFrameBytes {
		httpErr(w, http.StatusBadRequest, "invalid sync message length")
		return
	}
	keys, err := s.relay.relayKeys(topic, uint64(s.now().Unix()))
	if err != nil {
		relayError(w, err)
		return
	}
	index, err := relaymesh.NewIndex(keys)
	if err != nil {
		httpErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	peer, err := relaymesh.NewReconciler(index, relaymesh.ReconcilerConfig{})
	if err != nil {
		httpErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	reply, _, _, done, err := peer.Step(req.Message)
	if errors.Is(err, relaymesh.ErrVersion) {
		reply = []byte{relaymesh.ProtocolVersion}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
	} else if err != nil {
		relayError(w, err)
		return
	}
	writeJSON(w, map[string]interface{}{"reply": reply, "done": done})
}

// BIP-322 simple proofs for P2WPKH and key-path P2TR. The message is the
// raw lock digest and the signature is the serialized witness stack.
func bip322Tx(script []byte, message [32]byte) *wire.MsgTx {
	h := chainhash.TaggedHash([]byte("BIP0322-signed-message"), message[:])
	spend := wire.NewMsgTx(0)
	spend.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{Index: ^uint32(0)},
		SignatureScript:  append([]byte{txscript.OP_0, txscript.OP_DATA_32}, h[:]...),
	})
	spend.AddTxOut(wire.NewTxOut(0, script))
	sign := wire.NewMsgTx(0)
	sign.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: spend.TxHash()}})
	sign.AddTxOut(wire.NewTxOut(0, []byte{txscript.OP_RETURN}))
	return sign
}

func verifyBIP322(script []byte, message [32]byte, signature []byte) bool {
	reader := bytes.NewReader(signature)
	count, err := wire.ReadVarInt(reader, 0)
	if err != nil || !(count == 1 && txscript.IsPayToTaproot(script) ||
		count == 2 && txscript.IsPayToWitnessPubKeyHash(script)) {
		return false
	}
	witness := make(wire.TxWitness, count)
	for i := range witness {
		witness[i], err = wire.ReadVarBytes(reader, 0, 73, "witness")
		if err != nil {
			return false
		}
	}
	sig := witness[0]
	if reader.Len() != 0 || len(sig) == 0 {
		return false
	}
	defaultHash := count == 1 && len(sig) == schnorr.SignatureSize
	if !defaultHash && sig[len(sig)-1] != byte(txscript.SigHashAll) {
		return false
	}
	tx := bip322Tx(script, message)
	tx.TxIn[0].Witness = witness
	prev := txscript.NewCannedPrevOutputFetcher(script, 0)
	hashes := txscript.NewTxSigHashes(tx, prev)
	vm, err := txscript.NewEngine(script, tx, 0, txscript.StandardVerifyFlags, nil, hashes, 0, prev)
	return err == nil && vm.Execute() == nil
}

func verifySchnorr(pub, msg [32]byte, sig [64]byte) bool {
	key, err := schnorr.ParsePubKey(pub[:])
	if err != nil {
		return false
	}
	s, err := schnorr.ParseSignature(sig[:])
	return err == nil && s.Verify(msg[:], key)
}

// adaptorOps supplies the public btcec operations required by CrossSession.
type adaptorOps struct{}

func (adaptorOps) VerifySig(pub, msg [32]byte, sig [64]byte) bool {
	return verifySchnorr(pub, msg, sig)
}

func (adaptorOps) VerifyAdaptor(pub, msg [32]byte, point perprelay.AdaptorPoint, sig perprelay.AdaptorSig) bool {
	key, err := schnorr.ParsePubKey(pub[:])
	if err != nil {
		return false
	}
	r, err := btcec.ParsePubKey(sig[:33])
	if err != nil {
		return false
	}
	t, err := btcec.ParsePubKey(point[:])
	var s, challenge btcec.ModNScalar
	if err != nil || s.SetByteSlice(sig[33:]) {
		return false
	}
	// Check sG = +/- (R - T) + eP with the completed nonce's parity.
	h := chainhash.TaggedHash(chainhash.TagBIP0340Challenge, sig[1:33], pub[:], msg[:])
	challenge.SetByteSlice(h[:])
	var R, T, P, nonce, eP, sum, left btcec.JacobianPoint
	r.AsJacobian(&R)
	t.AsJacobian(&T)
	key.AsJacobian(&P)
	T.Y.Negate(1).Normalize()
	btcec.AddNonConst(&R, &T, &nonce)
	if nonce.Z.IsZero() {
		return false
	}
	nonce.ToAffine()
	if sig[0] == 3 {
		nonce.Y.Negate(1).Normalize()
	}
	btcec.ScalarMultNonConst(&challenge, &P, &eP)
	btcec.AddNonConst(&nonce, &eP, &sum)
	btcec.ScalarBaseMultNonConst(&s, &left)
	sum.ToAffine()
	left.ToAffine()
	return left.X.Equals(&sum.X) && left.Y.Equals(&sum.Y)
}

func (adaptorOps) Adapt(sig perprelay.AdaptorSig, secret [32]byte) (out [64]byte, err error) {
	var s, x btcec.ModNScalar
	if s.SetByteSlice(sig[33:]) || x.SetByteSlice(secret[:]) || x.IsZero() {
		return out, perprelay.ErrAdaptor
	}
	if sig[0] == 3 {
		x.Negate()
	}
	s.Add(&x)
	copy(out[:32], sig[1:33])
	s.PutBytesUnchecked(out[32:])
	return out, nil
}

func (adaptorOps) Extract(sig perprelay.AdaptorSig, completed [64]byte, point perprelay.AdaptorPoint) ([32]byte, error) {
	var x, s btcec.ModNScalar
	if !bytes.Equal(sig[1:33], completed[:32]) || x.SetByteSlice(sig[33:]) || s.SetByteSlice(completed[32:]) {
		return [32]byte{}, perprelay.ErrAdaptor
	}
	x.Negate().Add(&s)
	if sig[0] == 3 {
		x.Negate()
	}
	var got btcec.JacobianPoint
	btcec.ScalarBaseMultNonConst(&x, &got)
	got.ToAffine()
	if x.IsZero() || !bytes.Equal(btcec.NewPublicKey(&got.X, &got.Y).SerializeCompressed(), point[:]) {
		return [32]byte{}, perprelay.ErrAdaptor
	}
	return x.Bytes(), nil
}
