package perpe2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/api"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offerstore"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/session"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/validator"
	"github.com/aejkcs50/seqdex/daemon/pkg/griefing"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpfeed"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpfeed/feedtest"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
)

// The chain every daemon of a test runs on.
var genesis = sha256.Sum256([]byte("seqdex perpetuals end-to-end"))

var genesisHex = hex.EncodeToString(genesis[:])

const (
	btcMark = 60_000 * perpmath.USD
	ethMark = 3_000 * perpmath.USD
	// closedMarket is a session market whose session is closed in every view.
	closedMarket = 9
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func unix() uint64 { return uint64(time.Now().Unix()) }

// eventually polls ok until it holds or the deadline passes.
func eventually(t testing.TB, what string, ok func() bool) {
	t.Helper()
	until := time.Now().Add(15 * time.Second)
	for !ok() {
		if time.Now().After(until) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// key derives a fixed test key from a name.
func key(name string) *btcec.PrivateKey {
	secret := sha256.Sum256([]byte("perpe2e key " + name))
	k, _ := btcec.PrivKeyFromBytes(secret[:])
	return k
}

func xonly(k *btcec.PrivateKey) (out [32]byte) {
	copy(out[:], schnorr.SerializePubKey(k.PubKey()))
	return out
}

func sign(t testing.TB, k *btcec.PrivateKey, digest [32]byte) (out [64]byte) {
	t.Helper()
	sig, err := schnorr.Sign(k, digest[:])
	must(t, err)
	copy(out[:], sig.Serialize())
	return out
}

func verify(pub, digest [32]byte, sig [64]byte) bool {
	k, err := schnorr.ParsePubKey(pub[:])
	if err != nil {
		return false
	}
	s, err := schnorr.ParseSignature(sig[:])
	return err == nil && s.Verify(digest[:], k)
}

// feeds is one observation of the whole catalog: BTC, ETH and 100 USD for the
// rest, with every session open but one.
func feeds(btc, eth int64) feedtest.Feeds {
	f := feedtest.Flat(100 * perpmath.USD)
	f[0].Mark, f[0].TWAP = btc, btc
	f[1].Mark, f[1].TWAP = eth, eth
	f[closedMarket].Open = false
	return f
}

func oracleOf(f feedtest.Feeds) map[int]perpmath.Feed {
	out := make(map[int]perpmath.Feed, len(f))
	for id, feed := range f {
		feed.Funding = new(big.Int).Set(feed.Funding)
		out[id] = feed
	}
	return out
}

// writeView writes the operator's relay view. seqobd (SEQOB_RELAY_VIEW) and the
// clearing maker (oracle_file) read the same file.
func writeView(t testing.TB, dir string, view api.RelayView) string {
	t.Helper()
	data, err := json.Marshal(view)
	must(t, err)
	path := filepath.Join(dir, "view.json")
	tmp := path + ".tmp"
	must(t, os.WriteFile(tmp, data, 0o600))
	must(t, os.Rename(tmp, path))
	return path
}

func relayView(f feedtest.Feeds, evidence ...griefing.LockEvidence) api.RelayView {
	return api.RelayView{
		Genesis: genesisHex, ExpiresAt: unix() + 300, Feeds: oracleOf(f),
		Height: 100, Evidence: evidence,
	}
}

// loadView reads a view file the way cmd/seqobd does: one strict JSON object.
func loadView(t testing.TB, s *api.Server, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	must(t, err)
	var v api.RelayView
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	must(t, d.Decode(&v))
	must(t, s.SetRelayView(v))
}

// relayNode is one seqobd: its API on a real listener, behind a local reverse
// proxy as in production.
type relayNode struct {
	server *api.Server
	feed   *perpfeed.Store
	direct *httptest.Server
	proxy  *httptest.Server
	// URL is the proxy. It gives each request another client address, so the
	// per-address POST limit does not pace the test. Direct is the listener
	// itself, where every request comes from one loopback address.
	URL string
}

var clientAddr atomic.Uint32

func nextClient() string {
	n := clientAddr.Add(1)
	return fmt.Sprintf("198.18.%d.%d", n>>8&0xff, n&0xff)
}

func startRelay(t testing.TB, viewPath string, feed *perpfeed.Config) *relayNode {
	t.Helper()
	logger := log.New(io.Discard, "", 0)
	s := api.New(offerstore.New(nil), validator.New(validator.DefaultConfig(), nil), session.NewRouter(session.Options{}), logger)
	loadView(t, s, viewPath)
	n := &relayNode{server: s}
	if feed != nil {
		f, err := perpfeed.New(*feed)
		must(t, err)
		stop := make(chan struct{})
		t.Cleanup(func() { close(stop) })
		s.SetPerpFeed(f)
		f.Follow(stop, logger)
		n.feed = f
	}
	n.direct = httptest.NewServer(s.Handler())
	t.Cleanup(n.direct.Close)
	target, err := url.Parse(n.direct.URL)
	must(t, err)
	n.proxy = httptest.NewServer(&httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(target)
		pr.Out.Header.Set("X-Forwarded-For", nextClient())
	}})
	t.Cleanup(n.proxy.Close)
	n.URL = n.proxy.URL
	return n
}

// call makes one JSON request and returns the status and body.
func call(t testing.TB, method, u string, body interface{}) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		data, ok := body.([]byte)
		if !ok {
			var err error
			data, err = json.Marshal(body)
			must(t, err)
		}
		r = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, u, r)
	must(t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := http.DefaultClient.Do(req)
	must(t, err)
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	must(t, err)
	if ct := res.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("%s %s: content type %q", method, u, ct)
	}
	return res.StatusCode, data
}

// get fetches JSON and fails the test unless it answers want.
func get(t testing.TB, u string, want int, out interface{}) {
	t.Helper()
	code, data := call(t, http.MethodGet, u, nil)
	if code != want {
		t.Fatalf("GET %s: %d %s, want %d", u, code, data, want)
	}
	if out != nil {
		must(t, json.Unmarshal(data, out))
	}
}

func post(t testing.TB, u string, body interface{}, want int, out interface{}) {
	t.Helper()
	code, data := call(t, http.MethodPost, u, body)
	if code != want {
		t.Fatalf("POST %s: %d %s, want %d", u, code, data, want)
	}
	if out != nil {
		must(t, json.Unmarshal(data, out))
	}
}

// oracleLogs serves the append-only logs of the quorum over HTTP, with byte
// ranges as a file server answers them.
type oracleLogs struct {
	mu    sync.Mutex
	files map[string][]byte
	srv   *httptest.Server
}

func newOracleLogs(t testing.TB) *oracleLogs {
	t.Helper()
	o := &oracleLogs{files: make(map[string][]byte)}
	o.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.mu.Lock()
		data, ok := o.files[r.URL.Path]
		o.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		http.ServeContent(w, r, r.URL.Path, time.Time{}, bytes.NewReader(data))
	}))
	t.Cleanup(o.srv.Close)
	return o
}

func (o *oracleLogs) url(name string) string { return o.srv.URL + "/" + name }

func (o *oracleLogs) append(name string, line []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.files["/"+name] = append(append(o.files["/"+name], line...), '\n')
}

// quorum signs the minutes of a Format 3 committee into the logs of five of its
// seven signers and certifies the funding of the last one.
type quorum struct {
	committee *feedtest.Committee
	logs      *oracleLogs
}

func newQuorum(t testing.TB) *quorum {
	return &quorum{committee: feedtest.New(), logs: newOracleLogs(t)}
}

func (q *quorum) config(tradeSigners ...[32]byte) perpfeed.Config {
	cfg := q.committee.Config()
	for j := 0; j < 5; j++ {
		cfg.Sources = append(cfg.Sources, q.logs.url(fmt.Sprintf("signer%d/perp-rounds.log", j)))
	}
	cfg.Sources = append(cfg.Sources, q.logs.url("watcher/perp-certs.log"))
	for _, k := range tradeSigners {
		cfg.TradeSigners = append(cfg.TradeSigners, hex.EncodeToString(k[:]))
	}
	return cfg
}

func (q *quorum) round(step uint32, f feedtest.Feeds) {
	for j := 0; j < 5; j++ {
		q.logs.append(fmt.Sprintf("signer%d/perp-rounds.log", j), feedtest.Line(q.committee.Round(j, step, f)))
	}
}

func (q *quorum) cert(step uint32, premiums [perpmath.MarketCount]int64) {
	q.logs.append("watcher/perp-certs.log", feedtest.Line(q.committee.Cert(step, premiums, 0, 1, 2, 3, 4)))
}

// minute is the start of the current UTC minute.
func minute() uint32 {
	now := uint32(time.Now().Unix())
	return now - now%60
}

// Adaptor signatures, written from BIP-340 for the test so that the relay's own
// arithmetic is checked against an independent one.

func scalar(b []byte) *btcec.ModNScalar {
	var s btcec.ModNScalar
	s.SetByteSlice(b)
	return &s
}

// adaptorSign makes an adaptor signature over msg that the discrete logarithm of
// point completes.
func adaptorSign(t testing.TB, k *btcec.PrivateKey, msg [32]byte, point perprelay.AdaptorPoint) perprelay.AdaptorSig {
	t.Helper()
	d := k.Key
	if k.PubKey().SerializeCompressed()[0] == 3 {
		d.Negate()
	}
	T, err := btcec.ParsePubKey(point[:])
	must(t, err)
	nonce, err := btcec.NewPrivateKey()
	must(t, err)
	var kG, tJ, R btcec.JacobianPoint
	btcec.ScalarBaseMultNonConst(&nonce.Key, &kG)
	T.AsJacobian(&tJ)
	btcec.AddNonConst(&kG, &tJ, &R)
	R.ToAffine()
	var sig perprelay.AdaptorSig
	sig[0] = 2
	x := nonce.Key
	if R.Y.IsOdd() {
		// The completed nonce is -R, so the adaptor scalar is -k + ed and the
		// secret is subtracted on completion.
		sig[0] = 3
		x.Negate()
	}
	R.X.PutBytesUnchecked(sig[1:33])
	pub := xonly(k)
	h := chainhash.TaggedHash(chainhash.TagBIP0340Challenge, sig[1:33], pub[:], msg[:])
	e := scalar(h[:])
	e.Mul(&d).Add(&x)
	e.PutBytesUnchecked(sig[33:])
	return sig
}

// testOps is perprelay.AdaptorOps for the engine side of a crossing.
type testOps struct{}

func (testOps) VerifySig(pub, msg [32]byte, sig [64]byte) bool { return verify(pub, msg, sig) }

func (testOps) VerifyAdaptor(pub, msg [32]byte, point perprelay.AdaptorPoint, sig perprelay.AdaptorSig) bool {
	// s'G must equal +/-(R - T) + eP.
	P, err := schnorr.ParsePubKey(pub[:])
	if err != nil {
		return false
	}
	R, err1 := btcec.ParsePubKey(sig[:33])
	T, err2 := btcec.ParsePubKey(point[:])
	if err1 != nil || err2 != nil {
		return false
	}
	var rJ, tJ, pJ, lhs, eP, rhs, adapted btcec.JacobianPoint
	R.AsJacobian(&rJ)
	T.AsJacobian(&tJ)
	P.AsJacobian(&pJ)
	tJ.Y.Negate(1).Normalize()
	btcec.AddNonConst(&rJ, &tJ, &adapted)
	adapted.ToAffine()
	if sig[0] == 3 {
		adapted.Y.Negate(1).Normalize()
	}
	h := chainhash.TaggedHash(chainhash.TagBIP0340Challenge, sig[1:33], pub[:], msg[:])
	btcec.ScalarMultNonConst(scalar(h[:]), &pJ, &eP)
	btcec.AddNonConst(&adapted, &eP, &rhs)
	btcec.ScalarBaseMultNonConst(scalar(sig[33:]), &lhs)
	lhs.ToAffine()
	rhs.ToAffine()
	return lhs.X.Equals(&rhs.X) && lhs.Y.Equals(&rhs.Y)
}

func (testOps) Adapt(sig perprelay.AdaptorSig, secret [32]byte) (out [64]byte, err error) {
	s, x := scalar(sig[33:]), scalar(secret[:])
	if sig[0] == 3 {
		x.Negate()
	}
	s.Add(x)
	copy(out[:32], sig[1:33])
	s.PutBytesUnchecked(out[32:])
	return out, nil
}

func (testOps) Extract(sig perprelay.AdaptorSig, completed [64]byte, point perprelay.AdaptorPoint) ([32]byte, error) {
	if !bytes.Equal(sig[1:33], completed[:32]) {
		return [32]byte{}, perprelay.ErrAdaptor
	}
	t := scalar(sig[33:])
	t.Negate().Add(scalar(completed[32:]))
	if sig[0] == 3 {
		t.Negate()
	}
	var got btcec.JacobianPoint
	btcec.ScalarBaseMultNonConst(t, &got)
	got.ToAffine()
	if !bytes.Equal(btcec.NewPublicKey(&got.X, &got.Y).SerializeCompressed(), point[:]) {
		return [32]byte{}, perprelay.ErrAdaptor
	}
	return t.Bytes(), nil
}

// adaptorSecret is a fresh adaptor secret and its point.
func adaptorSecret(t testing.TB) ([32]byte, perprelay.AdaptorPoint) {
	t.Helper()
	k, err := btcec.NewPrivateKey()
	must(t, err)
	var p perprelay.AdaptorPoint
	copy(p[:], k.PubKey().SerializeCompressed())
	return k.Key.Bytes(), p
}

// lockNotice signs a lock notice with a BIP-322 key-path proof and returns the
// evidence a relay's nodes would report for it.
func lockNotice(t testing.TB, maker [32]byte, id byte) (griefing.LockNotice, griefing.LockEvidence) {
	t.Helper()
	owner := key(fmt.Sprintf("lock owner %d", id))
	script := append([]byte{txscript.OP_1, txscript.OP_DATA_32}, schnorr.SerializePubKey(owner.PubKey())...)
	n := griefing.LockNotice{LockTerms: griefing.LockTerms{
		Bitcoin: griefing.Outpoint{TxID: sha256.Sum256([]byte{id}), Vout: 1}, Deadline: 112, Maker: maker,
	}}
	copy(n.LockScript[:], script)
	digest := n.Digest()
	h := chainhash.TaggedHash([]byte("BIP0322-signed-message"), digest[:])
	spend := wire.NewMsgTx(0)
	spend.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: ^uint32(0)}, SignatureScript: append([]byte{txscript.OP_0, txscript.OP_DATA_32}, h[:]...)})
	spend.AddTxOut(wire.NewTxOut(0, script))
	tx := wire.NewMsgTx(0)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: spend.TxHash()}})
	tx.AddTxOut(wire.NewTxOut(0, []byte{txscript.OP_RETURN}))
	prev := txscript.NewCannedPrevOutputFetcher(script, 0)
	hash, err := txscript.CalcTaprootSignatureHash(txscript.NewTxSigHashes(tx, prev), txscript.SigHashDefault, tx, 0, prev)
	must(t, err)
	sig := sign(t, owner, [32]byte(hash))
	n.Signature = append([]byte{1, 64}, sig[:]...)
	ev := griefing.LockEvidence{
		Terms: n.LockTerms, OwnerScript: script, Anchor: 100, Created: 95, StrippedBytes: 100,
		Unspent: true, LadderVerified: true, PriceSat: 1000, ValueSat: 1100, FeeSat: 100,
	}
	return n, ev
}

func withTimeout(t testing.TB, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}
