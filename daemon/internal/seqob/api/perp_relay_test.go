package api

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/txscript"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offerstore"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/session"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/validator"
	"github.com/aejkcs50/seqdex/daemon/pkg/griefing"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

const (
	makersURL = "/v1/perp/makers"
	quotesURL = "/v1/perp/markets/1/quotes"
	crossURL  = "/v1/perp/cross"
	locksURL  = "/v1/locks"
	syncURL   = "/v1/relay/sync"
	relayTime = 1800000000
)

var relayGenesis = [32]byte{5}

func relayView() RelayView {
	feed := func(price int64) perpmath.Feed {
		return perpmath.Feed{Mark: price, TWAP: price, Funding: big.NewInt(0), Open: true}
	}
	return RelayView{
		Genesis: hex.EncodeToString(relayGenesis[:]), ExpiresAt: relayTime + 3600, Height: 100,
		Feeds: map[int]perpmath.Feed{0: feed(60000 * perpmath.USD), 1: feed(3000 * perpmath.USD)},
	}
}

func relayServer(t *testing.T, view *RelayView) *Server {
	t.Helper()
	s := New(offerstore.New(nil), validator.New(validator.DefaultConfig(), nil), session.NewRouter(session.Options{}), nil)
	s.nowFn = func() time.Time { return time.Unix(relayTime, 0) }
	if view != nil {
		if err := s.SetRelayView(*view); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func relayHTTP(t *testing.T, h http.Handler, method, path string, body interface{}, want int, result interface{}) {
	t.Helper()
	data, ok := body.([]byte)
	if !ok && body != nil {
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			t.Error(err)
			return
		}
	}
	r := httptest.NewRequest(method, path, bytes.NewReader(data))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != want || w.Header().Get("Content-Type") != "application/json" || !json.Valid(w.Body.Bytes()) {
		t.Errorf("%s %s got %d %q, want JSON %d", method, path, w.Code, w.Body.String(), want)
	}
	if want == 405 && w.Header().Get("Allow") == "" {
		t.Error("missing Allow header")
	}
	if result != nil {
		if err := json.Unmarshal(w.Body.Bytes(), result); err != nil {
			t.Error(err)
			return
		}
	}
}

func relayPub(k *btcec.PrivateKey) (pub [32]byte) {
	copy(pub[:], schnorr.SerializePubKey(k.PubKey()))
	return
}

func relaySign(t *testing.T, k *btcec.PrivateKey, digest [32]byte) (out [64]byte) {
	t.Helper()
	sig, err := schnorr.Sign(k, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	copy(out[:], sig.Serialize())
	return
}

func makerOffer(t *testing.T, k *btcec.PrivateKey) perprelay.ClearingVaultOffer {
	o := perprelay.ClearingVaultOffer{
		Maker: relayPub(k), SettleAsset: [32]byte{1}, ReserveAtoms: 1000, Collateral: perprelay.CollateralUSDC,
		LiqBondAtoms: perprelay.MinLiqBondAtoms, FeeBPS: perprelay.MinFeeBPS, ExpiresAt: relayTime + 60, SeqNo: 1,
	}
	o.Signature = relaySign(t, k, o.Digest(relayGenesis))
	return o
}

func marketQuote(t *testing.T, k *btcec.PrivateKey, id byte, side perprelay.Side, price int64, btc bool) perprelay.PerpQuote {
	q := perprelay.PerpQuote{
		Maker: relayPub(k), MarketID: 1, PricedInBTC: btc, Side: side, PriceE8: price,
		SizeAtoms: 100, MaxIMRBPS: 10000, StateSeqHint: 1, SessionOpen: true,
		ExpiresAt: relayTime + 60, QuoteID: [32]byte{id},
	}
	q.Signature = relaySign(t, k, q.Digest(relayGenesis))
	return q
}

func TestRelayHTTPValidation(t *testing.T) {
	v := relayView()
	h := relayServer(t, &v).Handler()
	for _, path := range []string{makersURL, quotesURL, crossURL, locksURL, syncURL} {
		t.Run(path, func(t *testing.T) {
			relayHTTP(t, h, "DELETE", path, nil, 405, nil)
			for _, body := range []string{"", "null", "[]", "{", "{}", "{} {}", "{} x"} {
				relayHTTP(t, h, "POST", path, []byte(body), 400, nil)
			}
			relayHTTP(t, h, "POST", path, []byte("{}"+strings.Repeat(" ", maxBodyBytes)), 413, nil)
		})
	}
	for _, path := range []string{crossURL, syncURL} {
		relayHTTP(t, h, "GET", path, nil, 405, nil)
	}
	for _, id := range []string{"x", "01", "-1", "256", strconv.Itoa(perpmath.MarketCount)} {
		relayHTTP(t, h, "GET", "/v1/perp/markets/"+id+"/quotes", nil, 400, nil)
	}
	relayHTTP(t, h, "GET", quotesURL+"/more", nil, 404, nil)
	o := makerOffer(t, key(t))
	data, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{`"extra":1`, `"SeqNo":1`, `"seqno":1`, `"Maker":null`} {
		body := []byte("{" + extra + "," + string(data[1:]))
		relayHTTP(t, h, "POST", makersURL, body, 400, nil)
	}
	asset, _ := json.Marshal(o.SettleAsset)
	long := strings.TrimSuffix(string(asset), "]") + ",0]"
	for _, bad := range []string{"[1]", "[1,null]", long} {
		body := bytes.Replace(data, asset, []byte(bad), 1)
		relayHTTP(t, h, "POST", makersURL, body, 400, nil)
	}
	relayHTTP(t, h, "POST", makersURL, data, 200, nil)
}

func TestRelayMakers(t *testing.T) {
	v := relayView()
	s := relayServer(t, &v)
	h := s.Handler()
	k := key(t)
	o := makerOffer(t, k)
	bad := o
	bad.Signature[0] ^= 1
	relayHTTP(t, h, "POST", makersURL, bad, 400, nil)
	bad = o
	bad.Collateral = 0
	bad.Signature = relaySign(t, k, bad.Digest(relayGenesis))
	relayHTTP(t, h, "POST", makersURL, bad, 400, nil)
	relayHTTP(t, h, "POST", makersURL, o, 200, nil)
	relayHTTP(t, h, "POST", makersURL, o, 409, nil)
	o.SeqNo++
	o.Signature = relaySign(t, k, o.Digest(relayGenesis))
	relayHTTP(t, h, "POST", makersURL, o, 200, nil)
	var got struct {
		Makers []perprelay.ClearingVaultOffer
	}
	relayHTTP(t, s.Handler(), "GET", makersURL, nil, 200, &got)
	if !reflect.DeepEqual(got.Makers, []perprelay.ClearingVaultOffer{o}) {
		t.Fatalf("makers: %+v", got)
	}
	s.nowFn = func() time.Time { return time.Unix(relayTime+60, 0) }
	relayHTTP(t, h, "GET", makersURL, nil, 200, &got)
	if got.Makers == nil || len(got.Makers) != 0 {
		t.Fatal("expired maker still visible or null list")
	}
	relayHTTP(t, h, "POST", makersURL, o, 400, nil)
}

func TestRelayQuoteOrderAndExpiry(t *testing.T) {
	v := relayView()
	s := relayServer(t, &v)
	h := s.Handler()
	k := key(t)
	quote := func(id byte, side perprelay.Side, price int64, btc bool) perprelay.PerpQuote {
		return marketQuote(t, k, id, side, price, btc)
	}
	ordered := []perprelay.PerpQuote{
		quote(1, perprelay.Bid, 110, false), quote(2, perprelay.Bid, 110, false), quote(3, perprelay.Bid, 100, false),
		quote(4, perprelay.Ask, 120, false), quote(5, perprelay.Ask, 130, false), quote(6, perprelay.Bid, 200, true),
	}
	bad := ordered[0]
	bad.PriceE8++
	relayHTTP(t, h, "POST", quotesURL, bad, 400, nil)
	bad.SessionOpen = false
	bad.Signature = relaySign(t, k, bad.Digest(relayGenesis))
	relayHTTP(t, h, "POST", quotesURL, bad, 400, nil)
	other := "/v1/perp/markets/0/quotes"
	relayHTTP(t, h, "POST", other, ordered[0], 400, nil)
	for i := len(ordered) - 1; i >= 0; i-- {
		relayHTTP(t, h, "POST", quotesURL, ordered[i], 200, nil)
	}
	relayHTTP(t, h, "POST", quotesURL, ordered[0], 409, nil)
	var got struct{ Quotes []perprelay.PerpQuote }
	relayHTTP(t, h, "GET", other, nil, 200, &got)
	if got.Quotes == nil || len(got.Quotes) != 0 {
		t.Fatal("wrong market")
	}
	for i := 0; i < 3; i++ {
		relayHTTP(t, h, "GET", quotesURL, nil, 200, &got)
		if !reflect.DeepEqual(got.Quotes, ordered) {
			t.Fatalf("quote order: %+v", got)
		}
	}
	newer := ordered[0]
	newer.StateSeqHint++
	newer.ExpiresAt = relayTime + 5
	newer.Signature = relaySign(t, k, newer.Digest(relayGenesis))
	relayHTTP(t, h, "POST", quotesURL, newer, 200, nil)
	s.nowFn = func() time.Time { return time.Unix(relayTime+5, 0) }
	relayHTTP(t, h, "GET", quotesURL, nil, 200, &got)
	if !reflect.DeepEqual(got.Quotes, ordered[1:]) {
		t.Fatal("expired quote")
	}
	relayHTTP(t, h, "POST", quotesURL, ordered[0], 409, nil)
	relayHTTP(t, h, "POST", quotesURL, newer, 400, nil)
	closed := relayView()
	delete(closed.Feeds, 1)
	if err := s.SetRelayView(closed); err != nil {
		t.Fatal(err)
	}
	relayHTTP(t, h, "GET", quotesURL, nil, 200, &got)
	if len(got.Quotes) != 0 {
		t.Fatal("quotes survived missing feed")
	}
}

func relayCross(t *testing.T, btc bool) (crossRequest, [64]byte) {
	t.Helper()
	oracle := perpmath.Oracle{Feeds: relayView().Feeds}
	fills := []perpmath.Fill{{MarketID: 1, Delta: perpmath.USD, Price: 3000 * perpmath.USD, Role: perpmath.Taker}}
	if btc {
		var err error
		fills, err = perpmath.CrossEntry(fills[0], 60000*perpmath.USD, perpmath.Taker)
		if err != nil {
			t.Fatal(err)
		}
	}
	secret := key(t)
	terms := perprelay.CrossTerms{MarketID: 1, PricedInBTC: btc, ExpiresAt: relayTime + 60}
	copy(terms.Point[:], secret.PubKey().SerializeCompressed())
	leg := func(id byte) (perprelay.Leg, *perprelay.AdaptorSig, [64]byte) {
		k := key(t)
		prev := perpmath.VaultState{Time: relayTime, Trader: 10000000000, Reserve: 100000000000}
		v := perpmath.Vault{Domain: perpmath.Domain{Genesis: relayGenesis, VaultID: [32]byte{id}, Epoch: 1},
			SettleScale: 100, FeeBPS: 2, Total: prev.Trader + prev.Reserve, LiquidationBond: 1000000000}
		step := perpmath.Step{Time: relayTime + 1, Fills: append([]perpmath.Fill(nil), fills...)}
		if id == 2 {
			for i := range step.Fills {
				step.Fills[i].Delta *= -1
				step.Fills[i].Role = perpmath.Maker
			}
		}
		next, err := v.ApplyFills(prev, oracle, step)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := next.Commitment(v.Domain)
		if err != nil {
			t.Fatal(err)
		}
		full := relaySign(t, k, digest)
		// Form the adaptor from a known completion and the test point.
		var sig perprelay.AdaptorSig
		sig[0] = id + 1
		copy(sig[1:33], full[:32])
		var scalar btcec.ModNScalar
		scalar.SetByteSlice(full[32:])
		x := secret.Key
		if sig[0] == 2 {
			x.Negate()
		}
		scalar.Add(&x).PutBytesUnchecked(sig[33:])
		return perprelay.Leg{Signer: relayPub(k), Vault: v, Prev: prev, Next: next, Step: step}, &sig, full
	}
	var a, b *perprelay.AdaptorSig
	var fullA, fullB [64]byte
	terms.A, a, fullA = leg(1)
	terms.B, b, fullB = leg(2)
	return crossRequest{terms, a, b, &fullA}, fullB
}

func TestRelayCross(t *testing.T) {
	v := relayView()
	h := relayServer(t, &v).Handler()
	for _, btc := range []bool{false, true} {
		t.Run(fmt.Sprintf("btc=%t", btc), func(t *testing.T) {
			req, fullB := relayCross(t, btc)
			var got struct {
				State      string
				DigestA    string   `json:"digest_a"`
				CompletedB [64]byte `json:"completed_b"`
			}
			relayHTTP(t, h, "POST", crossURL, crossRequest{Terms: req.Terms}, 200, &got)
			want, _ := req.Terms.A.Next.Commitment(req.Terms.A.Vault.Domain)
			if got.State != "pending" || got.DigestA != hex.EncodeToString(want[:]) {
				t.Fatalf("pending: %+v", got)
			}
			locked := req
			locked.CompletedA = nil
			relayHTTP(t, h, "POST", crossURL, locked, 200, &got)
			if got.State != "locked" {
				t.Fatal(got.State)
			}
			relayHTTP(t, h, "POST", crossURL, req, 200, &got)
			if got.State != "settled" || got.CompletedB != fullB {
				t.Fatalf("settled: %+v", got)
			}
			for _, change := range []func(*crossRequest){
				func(q *crossRequest) { q.Terms.ExpiresAt = relayTime },
				func(q *crossRequest) { q.Terms.B.Vault.Domain.Genesis[0]++ },
				func(q *crossRequest) { q.Terms.B.Next.Fees++ },
				func(q *crossRequest) { q.Terms.A.Next.Seq++ },
				func(q *crossRequest) { q.Terms.PricedInBTC = !btc },
				func(q *crossRequest) { q.Terms.B.Step.Fills = nil },
				func(q *crossRequest) { q.AdaptorA = nil },
				func(q *crossRequest) { q.AdaptorB = &perprelay.AdaptorSig{} },
				func(q *crossRequest) { q.CompletedA = &[64]byte{} },
			} {
				bad := req
				change(&bad)
				relayHTTP(t, h, "POST", crossURL, bad, 400, nil)
			}
			if btc {
				req.Terms.A.Step.Fills = req.Terms.A.Step.Fills[:1]
				relayHTTP(t, h, "POST", crossURL, req, 400, nil)
			}
		})
	}
}

func relayNotice(t *testing.T, id byte) (griefing.LockNotice, griefing.LockEvidence) {
	t.Helper()
	k := key(t)
	script := append([]byte{txscript.OP_1, txscript.OP_DATA_32}, schnorr.SerializePubKey(k.PubKey())...)
	n := griefing.LockNotice{LockTerms: griefing.LockTerms{
		Bitcoin: griefing.Outpoint{TxID: [32]byte{id}, Vout: 2}, Deadline: 112, Maker: relayPub(key(t)),
	}}
	copy(n.LockScript[:], script)
	e := griefing.LockEvidence{
		Terms: n.LockTerms, OwnerScript: script, Anchor: 100, Created: 95, StrippedBytes: 100,
		Unspent: true, LadderVerified: true, PriceSat: 1000, ValueSat: 1100, FeeSat: 100,
	}
	tx := bip322Tx(script, n.Digest())
	prev := txscript.NewCannedPrevOutputFetcher(script, 0)
	hash, err := txscript.CalcTaprootSignatureHash(txscript.NewTxSigHashes(tx, prev), txscript.SigHashDefault, tx, 0, prev)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := schnorr.Sign(k, hash)
	if err != nil {
		t.Fatal(err)
	}
	n.Signature = append([]byte{1, 64}, sig.Serialize()...)
	return n, e
}

func TestRelayLockWitnessPubKeyHash(t *testing.T) {
	n, e := relayNotice(t, 3)
	k := key(t)
	script := append([]byte{txscript.OP_0, txscript.OP_DATA_20}, btcutil.Hash160(k.PubKey().SerializeCompressed())...)
	e.OwnerScript = script
	v := relayView()
	v.Evidence = []griefing.LockEvidence{e}
	h := relayServer(t, &v).Handler()
	tx := bip322Tx(script, n.Digest())
	hashes := txscript.NewTxSigHashes(tx, txscript.NewCannedPrevOutputFetcher(script, 0))
	for _, mode := range []txscript.SigHashType{txscript.SigHashNone, txscript.SigHashAll} {
		witness, err := txscript.WitnessSignature(tx, hashes, 0, 0, script, mode, k, true)
		if err != nil {
			t.Fatal(err)
		}
		n.Signature = []byte{2}
		for _, item := range witness {
			n.Signature = append(n.Signature, byte(len(item)))
			n.Signature = append(n.Signature, item...)
		}
		if mode != txscript.SigHashAll {
			relayHTTP(t, h, "POST", locksURL, n, 400, nil)
			continue
		}
		bad := n
		bad.Signature = append(n.Signature, 0)
		relayHTTP(t, h, "POST", locksURL, bad, 400, nil)
		relayHTTP(t, h, "POST", locksURL, n, 200, nil)
	}
}

func TestRelayLocks(t *testing.T) {
	n, e := relayNotice(t, 1)
	v := relayView()
	v.Evidence = []griefing.LockEvidence{e}
	s := relayServer(t, &v)
	h := s.Handler()
	bad := n
	bad.Signature = append([]byte(nil), n.Signature...)
	bad.Signature[10] ^= 1
	relayHTTP(t, h, "POST", locksURL, bad, 400, nil)
	bad = n
	bad.Deadline++
	relayHTTP(t, h, "POST", locksURL, bad, 400, nil)
	relayHTTP(t, h, "POST", locksURL, struct {
		griefing.LockNotice
		Evidence griefing.LockEvidence
		Height   uint32
	}{n, e, 100}, 400, nil)
	v.Evidence[0].LadderVerified = false
	if err := s.SetRelayView(v); err != nil {
		t.Fatal(err)
	}
	relayHTTP(t, h, "POST", locksURL, n, 400, nil)
	v.Evidence[0] = e
	if err := s.SetRelayView(v); err != nil {
		t.Fatal(err)
	}
	relayHTTP(t, h, "POST", locksURL, n, 200, nil)
	relayHTTP(t, h, "POST", locksURL, n, 409, nil)
	var got struct{ Locks []griefing.LockNotice }
	v.Height = n.Deadline + griefing.LongstopBlocks - 1
	if err := s.SetRelayView(v); err != nil {
		t.Fatal(err)
	}
	relayHTTP(t, h, "GET", locksURL, nil, 200, &got)
	if !reflect.DeepEqual(got.Locks, []griefing.LockNotice{n}) {
		t.Fatalf("locks: %+v", got)
	}
	v.Height++
	if err := s.SetRelayView(v); err != nil {
		t.Fatal(err)
	}
	relayHTTP(t, h, "GET", locksURL, nil, 200, &got)
	if got.Locks == nil || len(got.Locks) != 0 {
		t.Fatal("expired lock")
	}
	relayHTTP(t, h, "POST", locksURL, n, 400, nil)
}

func TestRelayViewRequired(t *testing.T) {
	s := relayServer(t, nil)
	h := s.Handler()
	n, e := relayNotice(t, 2)
	o := makerOffer(t, key(t))
	q := marketQuote(t, key(t), 1, perprelay.Bid, 10, false)
	relayHTTP(t, h, "POST", makersURL, o, 503, nil)
	relayHTTP(t, h, "POST", quotesURL, q, 503, nil)
	relayHTTP(t, h, "POST", locksURL, n, 503, nil)
	v := relayView()
	v.Evidence = []griefing.LockEvidence{e}
	s = relayServer(t, &v)
	h = s.Handler()
	relayHTTP(t, h, "POST", locksURL, n, 200, nil)
	// Spent evidence hides the notice from GET /v1/locks without dropping it from LockBook;
	// if a reorg restores Unspent: true, the notice reappears cleanly.
	spent := v
	eSpent := e
	eSpent.Unspent = false
	spent.Evidence = []griefing.LockEvidence{eSpent}
	if err := s.SetRelayView(spent); err != nil {
		t.Fatal(err)
	}
	var gotLocks struct{ Locks []griefing.LockNotice }
	relayHTTP(t, h, "GET", locksURL, nil, 200, &gotLocks)
	if len(gotLocks.Locks) != 0 {
		t.Fatalf("spent notice still advertised: %+v", gotLocks.Locks)
	}
	// A view that omits the outpoint hides the notice until a view reports Unspent: true.
	omitted := v
	omitted.Evidence = nil
	if err := s.SetRelayView(omitted); err != nil {
		t.Fatal(err)
	}
	relayHTTP(t, h, "GET", locksURL, nil, 200, &gotLocks)
	if len(gotLocks.Locks) != 0 {
		t.Fatalf("omitted spent notice reappeared: %+v", gotLocks.Locks)
	}
	if err := s.SetRelayView(v); err != nil {
		t.Fatal(err)
	}
	relayHTTP(t, h, "GET", locksURL, nil, 200, &gotLocks)
	if len(gotLocks.Locks) != 1 {
		t.Fatalf("reorg-restored notice missing: %+v", gotLocks.Locks)
	}
	v.Genesis = strings.Repeat("0", 64)
	if err := s.SetRelayView(v); err != relaymesh.ErrWrongGenesis {
		t.Fatalf("genesis change: %v", err)
	}
	s.nowFn = func() time.Time { return time.Unix(int64(v.ExpiresAt), 0) }
	relayHTTP(t, h, "POST", makersURL, o, 503, nil)
	relayHTTP(t, h, "POST", quotesURL, q, 503, nil)
	relayHTTP(t, h, "POST", locksURL, n, 503, nil)
	relayHTTP(t, h, "GET", quotesURL, nil, 503, nil)
	relayHTTP(t, h, "GET", locksURL, nil, 503, nil)
	req, _ := relayCross(t, false)
	relayHTTP(t, h, "POST", crossURL, req, 503, nil)
}

func TestRelayRateLimit(t *testing.T) {
	now := time.Unix(relayTime, 0)
	l := relayLimiter{rate: 1, burst: 2, maxKeys: 2}
	if !l.allow("198.51.100.1", now) || !l.allow("198.51.100.1", now) || l.allow("198.51.100.1", now) {
		t.Fatal("primary client bucket did not enforce burst 2")
	}
	if !l.allow("198.51.100.1", now.Add(time.Second)) {
		t.Fatal("refill did not restore a token after 1s")
	}
	if !l.allow("198.51.100.2", now) || !l.allow("198.51.100.2", now) {
		t.Fatal("independent client was blocked by another client")
	}
	// Overflow bucket allows unseen clients up to overflow burst rather than locking everyone out.
	if !l.allow("198.51.100.3", now) || !l.allow("198.51.100.4", now) || l.allow("198.51.100.5", now) {
		t.Fatal("overflow bucket did not allow bounded unseen clients")
	}
	// Stale eviction clears expired entries after refill window and inserts the new client.
	if !l.allow("198.51.100.9", now.Add(10*time.Second)) {
		t.Fatal("stale eviction did not reclaim space")
	}
	if _, ok := l.clients["198.51.100.9"]; !ok {
		t.Fatal("eviction did not insert new client into clients map")
	}
	if _, ok := l.clients["198.51.100.1"]; ok {
		t.Fatal("stale client was not evicted")
	}
	// A second sweep within one second is skipped even when a stale entry exists.
	l.clients["198.51.100.2"] = relayBucket{tokens: 2, last: now}
	if !l.allow("198.51.100.10", now.Add(10*time.Second)) {
		t.Fatal("expected second client within maxKeys to succeed")
	}
	l.clients["198.51.100.11"] = relayBucket{tokens: 2, last: now}
	delete(l.clients, "198.51.100.9")
	_ = l.allow("198.51.100.12", now.Add(10*time.Second+500*time.Millisecond))
	if _, ok := l.clients["198.51.100.2"]; !ok {
		t.Fatal("sweep ran again within one second")
	}
	// Loopback reverse proxy honors rightmost non-loopback X-Forwarded-For; direct peer ignores it.
	reqProxy := func(xff ...string) *http.Request {
		req, _ := http.NewRequest("POST", makersURL, nil)
		req.RemoteAddr = "127.0.0.1:4000"
		for _, line := range xff {
			req.Header.Add("X-Forwarded-For", line)
		}
		return req
	}
	if got := relayClientKey(reqProxy("192.0.2.1, 198.51.100.10, 127.0.0.1")); got != "198.51.100.10" {
		t.Fatalf("proxy rightmost client key: %q", got)
	}
	if got := relayClientKey(reqProxy("192.0.2.1", "198.51.100.11")); got != "198.51.100.11" {
		t.Fatalf("multi-line X-Forwarded-For client key: %q", got)
	}
	if got := relayClientKey(reqProxy("192.0.2.1, 198.51.100.12:5555")); got != "198.51.100.12" {
		t.Fatalf("host:port X-Forwarded-For client key: %q", got)
	}
	if got := relayClientKey(reqProxy("192.0.2.1, unknown")); got != "127.0.0.1" {
		t.Fatalf("unparseable rightmost X-Forwarded-For fell through: %q", got)
	}
	if got := relayClientKey(reqProxy("2001:db8:abcd:1234::1")); got != relayClientKey(reqProxy("2001:db8:abcd:1234::99")) {
		t.Fatal("IPv6 /64 addresses did not collapse to one bucket")
	}
	direct, _ := http.NewRequest("POST", makersURL, nil)
	direct.RemoteAddr = "203.0.113.5:9000"
	direct.Header.Set("X-Forwarded-For", "198.51.100.77")
	if got := relayClientKey(direct); got != "203.0.113.5" {
		t.Fatalf("direct peer spoofed X-Forwarded-For: %q", got)
	}
	// Every POST route enforces 429 once its bucket is drained.
	for _, path := range []string{makersURL, quotesURL, crossURL, locksURL, syncURL} {
		v := relayView()
		s := relayServer(t, &v)
		s.relay.limiter = relayLimiter{rate: 1, burst: 1, maxKeys: 4}
		h := s.Handler()
		relayHTTP(t, h, "POST", path, []byte("{}"), 400, nil)
		relayHTTP(t, h, "POST", path, []byte("{}"), 429, nil)
	}
}

func TestRelaySync(t *testing.T) {
	n, e := relayNotice(t, 1)
	v := relayView()
	v.Evidence = []griefing.LockEvidence{e}
	s := relayServer(t, &v)
	h := s.Handler()
	o := makerOffer(t, key(t))
	q := marketQuote(t, key(t), 1, perprelay.Bid, 100, false)
	relayHTTP(t, h, "POST", makersURL, o, 200, nil)
	relayHTTP(t, h, "POST", quotesURL, q, 200, nil)
	relayHTTP(t, h, "POST", locksURL, n, 200, nil)
	makers := perprelay.MakersTopic(relayGenesis).String()
	for topic, id := range map[string][32]byte{
		makers: o.Digest(relayGenesis),
		relaymesh.PerpQuotesTopic(relayGenesis, 1).String(): q.Digest(relayGenesis),
		relaymesh.LocksTopic(relayGenesis).String():         lockID(n),
	} {
		ours := [32]byte{99}
		idx, err := relaymesh.NewIndex([]relaymesh.RecordKey{{ID: ours}})
		if err != nil {
			t.Fatal(err)
		}
		peer, err := relaymesh.NewReconciler(idx, relaymesh.ReconcilerConfig{})
		if err != nil {
			t.Fatal(err)
		}
		msg, err := peer.Init()
		if err != nil {
			t.Fatal(err)
		}
		var answer struct {
			Reply []byte
			Done  bool
		}
		relayHTTP(t, h, "POST", syncURL, map[string]interface{}{"topic": topic, "message": msg}, 200, &answer)
		_, have, need, done, err := peer.Step(answer.Reply)
		if err != nil || !done || !reflect.DeepEqual(have, [][32]byte{ours}) || !reflect.DeepEqual(need, [][32]byte{id}) {
			t.Fatalf("topic %s have %x need %x done %v err %v", topic, have, need, done, err)
		}
	}
	for _, topic := range []string{"bad", relaymesh.LocksTopic([32]byte{}).String(), relaymesh.PerpQuotesTopic(relayGenesis, 255).String()} {
		relayHTTP(t, h, "POST", syncURL, map[string]interface{}{"topic": topic, "message": []byte{relaymesh.ProtocolVersion}}, 400, nil)
	}
	for _, msg := range [][]byte{{}, {relaymesh.ProtocolVersion, 1}, {0x62}, make([]byte, relaymesh.MaxFrameBytes+1)} {
		relayHTTP(t, h, "POST", syncURL, map[string]interface{}{"topic": makers, "message": msg}, 400, nil)
	}
}

// Lock visibility must depend on the current snapshot, not on earlier views.
func TestRelayLockViewHistory(t *testing.T) {
	n, e := relayNotice(t, 1)
	unspent := relayView()
	unspent.Evidence = []griefing.LockEvidence{e}
	e.Unspent = false
	spent := relayView()
	spent.Evidence = []griefing.LockEvidence{e}
	omitted := relayView()
	e.Unspent = true
	e.LadderVerified = false
	unverified := relayView()
	unverified.Evidence = []griefing.LockEvidence{e}
	e.LadderVerified = true
	e.Terms.Deadline++
	replaced := relayView()
	replaced.Evidence = []griefing.LockEvidence{e}

	idx, err := relaymesh.NewIndex(nil)
	if err != nil {
		t.Fatal(err)
	}
	topic := relaymesh.LocksTopic(relayGenesis).String()
	// observe returns the raw GET body, the raw sync body and the synced IDs.
	observe := func(t *testing.T, h http.Handler) (string, string, [][32]byte) {
		t.Helper()
		var locks, answer json.RawMessage
		relayHTTP(t, h, "GET", locksURL, nil, 200, &locks)
		peer, err := relaymesh.NewReconciler(idx, relaymesh.ReconcilerConfig{})
		if err != nil {
			t.Fatal(err)
		}
		msg, err := peer.Init()
		if err != nil {
			t.Fatal(err)
		}
		relayHTTP(t, h, "POST", syncURL, map[string]interface{}{"topic": topic, "message": msg}, 200, &answer)
		var decoded struct{ Reply []byte }
		if err := json.Unmarshal(answer, &decoded); err != nil {
			t.Fatal(err)
		}
		_, _, need, done, err := peer.Step(decoded.Reply)
		if err != nil || !done {
			t.Fatalf("sync done %v err %v", done, err)
		}
		return string(locks), string(answer), need
	}

	for _, tc := range []struct {
		name    string
		final   RelayView
		visible bool
	}{
		{"omitted", omitted, false},
		{"unspent", unspent, true},
		{"spent", spent, false},
		{"unverified ladder", unverified, false},
		{"other terms", replaced, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gets, syncs []string
			for _, history := range [][]RelayView{nil, {spent}, {omitted}, {spent, omitted}, {unverified}, {replaced}} {
				s := relayServer(t, &unspent)
				h := s.Handler()
				relayHTTP(t, h, "POST", locksURL, n, 200, nil)
				for _, view := range append(history, tc.final) {
					if err := s.SetRelayView(view); err != nil {
						t.Fatal(err)
					}
				}
				get, sync, ids := observe(t, h)
				var got struct{ Locks []griefing.LockNotice }
				if err := json.Unmarshal([]byte(get), &got); err != nil {
					t.Fatal(err)
				}
				want := 0
				if tc.visible {
					want = 1
				}
				if len(got.Locks) != want || len(ids) != want {
					t.Fatalf("after %d earlier views: GET %d locks, sync %d ids, want visible %v",
						len(history), len(got.Locks), len(ids), tc.visible)
				}
				if tc.visible && (!reflect.DeepEqual(got.Locks[0], n) || ids[0] != lockID(n)) {
					t.Fatalf("wrong notice: GET %+v sync %x", got.Locks[0], ids[0])
				}
				gets, syncs = append(gets, get), append(syncs, sync)
			}
			for i := range gets {
				if gets[i] != gets[0] || syncs[i] != syncs[0] {
					t.Fatalf("history %d diverged: GET %s vs %s, sync %s vs %s",
						i, gets[i], gets[0], syncs[i], syncs[0])
				}
			}
		})
	}
}

// A relay that saw the evidence change must agree with one that only ever had
// the later evidence, which refuses the notice outright.
func TestRelayLockEvidenceReplaced(t *testing.T) {
	n, e := relayNotice(t, 1)
	for name, change := range map[string]func(*griefing.LockEvidence){
		"deadline": func(e *griefing.LockEvidence) { e.Terms.Deadline-- },
		"maker":    func(e *griefing.LockEvidence) { e.Terms.Maker[0] ^= 1 },
		"script":   func(e *griefing.LockEvidence) { e.Terms.LockScript[33] ^= 1 },
		"ladder":   func(e *griefing.LockEvidence) { e.LadderVerified = false },
		"anchor":   func(e *griefing.LockEvidence) { e.Anchor = 101 },
		"term":     func(e *griefing.LockEvidence) { e.Anchor = 99 },
		"created":  func(e *griefing.LockEvidence) { e.Created = 101 },
		"surge":    func(e *griefing.LockEvidence) { e.Created, e.Surge = 96, true },
		"fee":      func(e *griefing.LockEvidence) { e.FeeSat++ },
	} {
		t.Run(name, func(t *testing.T) {
			before, after := relayView(), relayView()
			before.Evidence = []griefing.LockEvidence{e}
			changed := e
			change(&changed)
			after.Evidence = []griefing.LockEvidence{changed}

			early, late := relayServer(t, &before), relayServer(t, &after)
			relayHTTP(t, early.Handler(), "POST", locksURL, n, 200, nil)
			relayHTTP(t, late.Handler(), "POST", locksURL, n, 400, nil)
			if err := early.SetRelayView(after); err != nil {
				t.Fatal(err)
			}
			for _, s := range []*Server{early, late} {
				var got struct{ Locks []griefing.LockNotice }
				relayHTTP(t, s.Handler(), "GET", locksURL, nil, 200, &got)
				keys, err := s.relay.relayKeys(relaymesh.LocksTopic(relayGenesis), relayTime)
				if err != nil || len(got.Locks) != 0 || len(keys) != 0 {
					t.Fatalf("GET %d locks, sync %d keys, err %v", len(got.Locks), len(keys), err)
				}
			}
			// Restored evidence brings the retained notice back.
			if err := early.SetRelayView(before); err != nil {
				t.Fatal(err)
			}
			keys, err := early.relay.relayKeys(relaymesh.LocksTopic(relayGenesis), relayTime)
			if err != nil || len(keys) != 1 || keys[0].ID != lockID(n) {
				t.Fatalf("restored keys %x, err %v", keys, err)
			}
		})
	}
}

func TestRelayConcurrentAccess(t *testing.T) {
	const count = 10
	v := relayView()
	var notices []griefing.LockNotice
	for i := 1; i <= count; i++ {
		n, e := relayNotice(t, byte(i))
		v.Evidence = append(v.Evidence, e)
		notices = append(notices, n)
	}
	s := relayServer(t, &v)
	h := s.Handler()
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < count; i++ {
		k := key(t)
		o := makerOffer(t, k)
		q := marketQuote(t, k, 1, perprelay.Bid, 100, false)
		n := notices[i]
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			relayHTTP(t, h, "POST", makersURL, o, 200, nil)
			relayHTTP(t, h, "POST", quotesURL, q, 200, nil)
			relayHTTP(t, h, "POST", locksURL, n, 200, nil)
		}()
		go func() {
			defer wg.Done()
			<-start
			if err := s.SetRelayView(v); err != nil {
				t.Error(err)
			}
			for _, path := range []string{makersURL, quotesURL, locksURL} {
				relayHTTP(t, h, "GET", path, nil, 200, nil)
			}
			relayHTTP(t, h, "POST", syncURL, map[string]interface{}{
				"topic": relaymesh.LocksTopic(relayGenesis).String(), "message": []byte{relaymesh.ProtocolVersion},
			}, 200, nil)
		}()
	}
	close(start)
	wg.Wait()
	for path, field := range map[string]string{makersURL: "makers", quotesURL: "quotes", locksURL: "locks"} {
		var got map[string]json.RawMessage
		relayHTTP(t, h, "GET", path, nil, 200, &got)
		var entries []json.RawMessage
		if err := json.Unmarshal(got[field], &entries); err != nil || len(entries) != count {
			t.Fatalf("%s: %d entries, %v", path, len(entries), err)
		}
	}
}

// Package cmd/seqdexd has the same vector, as both must compute the same ID.
func TestLockIDVector(t *testing.T) {
	n := griefing.LockNotice{
		LockTerms: griefing.LockTerms{
			Bitcoin: griefing.Outpoint{TxID: [32]byte{1}, Vout: 2}, LockScript: [34]byte{0x51, 32, 3},
			Deadline: 112, Maker: [32]byte{4},
		},
		Signature: append([]byte{1, 64}, bytes.Repeat([]byte{5}, 64)...),
	}
	const want = "ea1856ffd9fc36ab5375337556b99779334e76acbabea230b43d4db7e1019482"
	if got := fmt.Sprintf("%x", lockID(n)); got != want {
		t.Fatalf("lock ID %s, want %s", got, want)
	}
}
