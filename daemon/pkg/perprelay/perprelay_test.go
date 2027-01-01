package perprelay

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/ioutil"
	"math"
	"math/big"
	"math/rand"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chaincfg/chainhash"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

const (
	testNow = uint64(1_798_000_000)
	usd     = int64(perpmath.USD)
)

var testGenesis = id(0xee)

func id(n byte) (r [32]byte) {
	for j := range r {
		r[j] = n
	}
	return r
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got error %v, want %v", err, want)
	}
}

func flip(s [64]byte) [64]byte { s[40] ^= 1; return s }

// Real BIP-340 signatures and adaptor signatures over btcec.

type signer struct {
	priv *btcec.PrivateKey
	pub  [32]byte
}

func newSigner(seed string) signer {
	d := chainhash.HashB([]byte(seed))
	priv, pub := btcec.PrivKeyFromBytes(d)
	s := signer{priv: priv}
	copy(s.pub[:], schnorr.SerializePubKey(pub))
	return s
}

func (s signer) sign(t testing.TB, digest [32]byte) (out [64]byte) {
	t.Helper()
	sig, err := schnorr.Sign(s.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	copy(out[:], sig.Serialize())
	return out
}

func verifyBIP340(pub, msg [32]byte, sig [64]byte) bool {
	p, err := schnorr.ParsePubKey(pub[:])
	if err != nil {
		return false
	}
	parsed, err := schnorr.ParseSignature(sig[:])
	return err == nil && parsed.Verify(msg[:], p)
}

var realVerifier = relaymesh.VerifierFunc(verifyBIP340)

type curveOps struct{}

func parsePoint(b []byte) (p btcec.JacobianPoint, ok bool) {
	k, err := btcec.ParsePubKey(b)
	if err != nil {
		return p, false
	}
	k.AsJacobian(&p)
	return p, true
}

func negate(p *btcec.JacobianPoint) {
	p.Y.Negate(1)
	p.Y.Normalize()
}

func baseMult(k *btcec.ModNScalar) (p btcec.JacobianPoint) {
	btcec.ScalarBaseMultNonConst(k, &p)
	p.ToAffine()
	return p
}

func compressed(p *btcec.JacobianPoint) (out [33]byte) {
	copy(out[:], btcec.NewPublicKey(&p.X, &p.Y).SerializeCompressed())
	return out
}

func challengeScalar(rx []byte, pub, msg [32]byte) *btcec.ModNScalar {
	h := chainhash.TaggedHash(chainhash.TagBIP0340Challenge, rx, pub[:], msg[:])
	var e btcec.ModNScalar
	e.SetByteSlice(h[:])
	return &e
}

func (s signer) adaptor(digest [32]byte, point AdaptorPoint) (AdaptorSig, error) {
	var out AdaptorSig
	T, ok := parsePoint(point[:])
	if !ok {
		return out, errors.New("bad adaptor point")
	}
	d := s.priv.Key
	if s.priv.PubKey().SerializeCompressed()[0] == 3 {
		d.Negate()
	}
	db := d.Bytes()
	nonce := chainhash.TaggedHash([]byte("test/adaptor-nonce"), db[:], digest[:], point[:])
	var k btcec.ModNScalar
	k.SetByteSlice(nonce[:])
	R0 := baseMult(&k)
	var R btcec.JacobianPoint
	btcec.AddNonConst(&R0, &T, &R)
	R.ToAffine()
	rc := compressed(&R)
	if rc[0] == 3 {
		k.Negate()
	}
	e := challengeScalar(rc[1:], s.pub, digest)
	e.Mul(&d).Add(&k)
	copy(out[:33], rc[:])
	sb := e.Bytes()
	copy(out[33:], sb[:])
	return out, nil
}

func (curveOps) VerifyAdaptor(pub, msg [32]byte, point AdaptorPoint, sig AdaptorSig) bool {
	T, ok1 := parsePoint(point[:])
	R, ok2 := parsePoint(sig[:33])
	P, ok3 := parsePoint(append([]byte{2}, pub[:]...))
	var s btcec.ModNScalar
	if !ok1 || !ok2 || !ok3 || s.SetByteSlice(sig[33:]) {
		return false
	}
	negate(&T)
	var R0, eP, sum btcec.JacobianPoint
	btcec.AddNonConst(&R, &T, &R0)
	R0.ToAffine()
	if sig[0] == 3 {
		negate(&R0)
	}
	btcec.ScalarMultNonConst(challengeScalar(sig[1:33], pub, msg), &P, &eP)
	btcec.AddNonConst(&R0, &eP, &sum)
	sum.ToAffine()
	left := baseMult(&s)
	return left.X.Equals(&sum.X) && left.Y.Equals(&sum.Y)
}

func (curveOps) Adapt(sig AdaptorSig, secret [32]byte) (out [64]byte, err error) {
	var s, x btcec.ModNScalar
	if s.SetByteSlice(sig[33:]) || x.SetByteSlice(secret[:]) || x.IsZero() {
		return out, errors.New("scalar out of range")
	}
	if sig[0] == 3 {
		x.Negate()
	}
	s.Add(&x)
	sb := s.Bytes()
	copy(out[:32], sig[1:33])
	copy(out[32:], sb[:])
	return out, nil
}

func (curveOps) Extract(sig AdaptorSig, completed [64]byte, point AdaptorPoint) (secret [32]byte, err error) {
	if !bytes.Equal(sig[1:33], completed[:32]) {
		return secret, errors.New("nonce differs")
	}
	var x, s btcec.ModNScalar
	if x.SetByteSlice(sig[33:]) || s.SetByteSlice(completed[32:]) {
		return secret, errors.New("scalar out of range")
	}
	x.Negate()
	x.Add(&s)
	if sig[0] == 3 {
		x.Negate()
	}
	if got := baseMult(&x); x.IsZero() || compressed(&got) != point {
		return secret, errors.New("not the secret of the adaptor point")
	}
	return x.Bytes(), nil
}

func (curveOps) VerifySig(pub, msg [32]byte, sig [64]byte) bool { return verifyBIP340(pub, msg, sig) }

func newSecret(seed string) (secret [32]byte, point AdaptorPoint) {
	var x btcec.ModNScalar
	x.SetByteSlice(chainhash.HashB([]byte(seed)))
	p := baseMult(&x)
	return x.Bytes(), compressed(&p)
}

func TestCurveOps(t *testing.T) {
	var ops curveOps
	seen := map[[3]byte]bool{} // parities of the nonce, adaptor point and key
	for n := 0; n < 64; n++ {
		s := newSigner("key" + string(rune('A'+n)))
		secret, point := newSecret("secret" + string(rune('A'+n)))
		msg := chainhash.HashH([]byte{byte(n)})
		sig, err := s.adaptor(msg, point)
		wantErr(t, err, nil)
		seen[[3]byte{sig[0], point[0], s.priv.PubKey().SerializeCompressed()[0]}] = true
		if !ops.VerifyAdaptor(s.pub, msg, point, sig) {
			t.Fatalf("%d: adaptor signature refused", n)
		}
		full, err := ops.Adapt(sig, secret)
		wantErr(t, err, nil)
		if !ops.VerifySig(s.pub, msg, full) {
			t.Fatalf("%d: completed signature refused", n)
		}
		got, err := ops.Extract(sig, full, point)
		wantErr(t, err, nil)
		if got != secret {
			t.Fatalf("%d: wrong secret", n)
		}
		var raw [64]byte
		copy(raw[:], sig[1:])
		if ops.VerifySig(s.pub, msg, raw) {
			t.Fatalf("%d: valid before completion", n)
		}
		_, other := newSecret("other")
		bad := sig
		bad[64] ^= 1
		if ops.VerifyAdaptor(s.pub, msg, other, sig) || ops.VerifyAdaptor(s.pub, id(1), point, sig) ||
			ops.VerifyAdaptor(newSigner("x").pub, msg, point, sig) || ops.VerifyAdaptor(s.pub, msg, point, bad) {
			t.Fatalf("%d: forged adaptor signature accepted", n)
		}
	}
	if len(seen) != 8 {
		t.Fatalf("covered %d of 8 parity combinations", len(seen))
	}
}

// Messages.

func feeds() perpmath.Oracle {
	feed := func(mark int64, open bool) perpmath.Feed {
		return perpmath.Feed{Mark: mark, TWAP: mark, Funding: big.NewInt(0), Open: open}
	}
	return perpmath.Oracle{Feeds: map[int]perpmath.Feed{
		0: feed(60000*usd, true),
		1: feed(3000*usd, true),
		2: feed(150*usd, true),
		8: feed(101*usd, false),
	}}
}

func with(o perpmath.Oracle, market int, change func(*perpmath.Feed)) perpmath.Oracle {
	out := perpmath.Oracle{Feeds: map[int]perpmath.Feed{}}
	for k, f := range o.Feeds {
		if k == market {
			change(&f)
		}
		out.Feeds[k] = f
	}
	return out
}

var maker = newSigner("maker")

func baseOffer() ClearingVaultOffer {
	return ClearingVaultOffer{
		Maker: maker.pub, SettleAsset: id(0x55), ReserveAtoms: 1_000_000_000_000,
		Collateral:   CollateralUSDC | CollateralSEQ | CollateralL1BTC,
		LiqBondAtoms: 1_000_000_000, FeeBPS: 2, ExpiresAt: testNow + 600, SeqNo: 7,
	}
}

func signOffer(t testing.TB, s signer, o ClearingVaultOffer) ClearingVaultOffer {
	o.Maker = s.pub
	o.Signature = s.sign(t, o.Digest(testGenesis))
	return o
}

func baseQuote() PerpQuote {
	return PerpQuote{
		Maker: maker.pub, MarketID: 1, Side: Bid, PriceE8: 2999 * usd, SizeAtoms: usd,
		MaxIMRBPS: 400, StateSeqHint: 3, SessionOpen: true, ExpiresAt: testNow + 30, QuoteID: id(1),
	}
}

func signQuote(t testing.TB, s signer, q PerpQuote) PerpQuote {
	q.Maker = s.pub
	q.Signature = s.sign(t, q.Digest(testGenesis))
	return q
}

func testPolicy() Policy { return Policy{Genesis: testGenesis, Verifier: realVerifier} }

func newBook(t testing.TB, makers, quotes int) *QuoteBook {
	t.Helper()
	b, err := NewQuoteBook(BookConfig{Policy: testPolicy(), MaxMakers: makers, MaxQuotesPerMarket: quotes})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTopics(t *testing.T) {
	root := "/seqdex/" + hex.EncodeToString(testGenesis[:]) + "/perp/"
	if got := MakersTopic(testGenesis).String(); got != root+"makers" {
		t.Fatal(got)
	}
	for m, want := range map[uint8]string{0: "0/quotes", 24: "24/quotes"} {
		topic, err := QuotesTopic(testGenesis, m)
		wantErr(t, err, nil)
		if topic.String() != root+want {
			t.Fatal(topic)
		}
	}
	for _, m := range []uint8{25, 255} {
		_, err := QuotesTopic(testGenesis, m)
		wantErr(t, err, ErrMarket)
	}
}

// binary.Write lays a struct out field by field, independently of the encoder.
func TestEncodingAndDigest(t *testing.T) {
	plain := func(v interface{}) []byte {
		var b bytes.Buffer
		wantErr(t, binary.Write(&b, binary.LittleEndian, v), nil)
		return b.Bytes()
	}
	digest := func(tag string, encoded []byte) [32]byte {
		return *chainhash.TaggedHash([]byte(tag), testGenesis[:], encoded[:len(encoded)-64])
	}
	o := signOffer(t, maker, baseOffer())
	if enc := o.Encode(); len(enc) != OfferLen || !bytes.Equal(enc, plain(o)) {
		t.Fatalf("offer encoding %x", enc)
	}
	if o.Digest(testGenesis) != digest("SeqDEX/perp/maker-offer", o.Encode()) {
		t.Fatal("offer digest")
	}
	back, err := DecodeOffer(o.Encode())
	wantErr(t, err, nil)
	if back != o {
		t.Fatal("offer round trip")
	}
	q := baseQuote()
	q.PricedInBTC, q.Side, q.SessionOpen = true, Ask, false
	q = signQuote(t, maker, q)
	if enc := q.Encode(); len(enc) != QuoteLen || !bytes.Equal(enc, plain(q)) {
		t.Fatalf("quote encoding %x", enc)
	}
	if q.Digest(testGenesis) != digest("SeqDEX/perp/quote", q.Encode()) {
		t.Fatal("quote digest")
	}
	qback, err := DecodeQuote(q.Encode())
	wantErr(t, err, nil)
	if qback != q {
		t.Fatal("quote round trip")
	}
	for _, n := range []int{0, OfferLen - 1, OfferLen + 1} {
		_, err := DecodeOffer(make([]byte, n))
		wantErr(t, err, ErrEncoding)
	}
	for _, n := range []int{0, QuoteLen - 1, QuoteLen + 1} {
		_, err := DecodeQuote(make([]byte, n))
		wantErr(t, err, ErrEncoding)
	}
	for _, at := range []int{33, 32 + 3 + 16 + 2 + 8} { // the two flags
		enc := q.Encode()
		enc[at] = 2
		_, err := DecodeQuote(enc)
		wantErr(t, err, ErrEncoding)
	}
}

// Changing any byte of a message, or the chain, must invalidate its signature.
func TestSignatureCoversEverything(t *testing.T) {
	o := signOffer(t, maker, baseOffer())
	q := signQuote(t, maker, baseQuote())
	for at := 0; at < offerBodyLen; at++ {
		enc := o.Encode()
		enc[at] ^= 1
		m, err := DecodeOffer(enc)
		wantErr(t, err, nil)
		if verifyBIP340(maker.pub, m.Digest(testGenesis), m.Signature) {
			t.Fatalf("offer byte %d is not signed", at)
		}
	}
	for at := 0; at < quoteBodyLen; at++ {
		enc := q.Encode()
		enc[at] ^= 1
		m, err := DecodeQuote(enc)
		wantErr(t, err, nil)
		if verifyBIP340(maker.pub, m.Digest(testGenesis), m.Signature) {
			t.Fatalf("quote byte %d is not signed", at)
		}
	}
	p := testPolicy()
	wantErr(t, p.ValidateOffer(&o, testNow), nil)
	wantErr(t, p.ValidateQuote(&q, feeds(), testNow), nil)
	p.Genesis = id(0xef)
	wantErr(t, p.ValidateOffer(&o, testNow), ErrSignature)
	wantErr(t, p.ValidateQuote(&q, feeds(), testNow), ErrSignature)
}

func TestOfferInvariants(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*ClearingVaultOffer)
		want   error
	}{
		"zero asset":      {func(o *ClearingVaultOffer) { o.SettleAsset = [32]byte{} }, ErrAsset},
		"no reserve":      {func(o *ClearingVaultOffer) { o.ReserveAtoms = 0 }, ErrCapacity},
		"max reserve":     {func(o *ClearingVaultOffer) { o.ReserveAtoms = MaxReserveAtoms }, nil},
		"over reserve":    {func(o *ClearingVaultOffer) { o.ReserveAtoms = MaxReserveAtoms + 1 }, ErrCapacity},
		"no collateral":   {func(o *ClearingVaultOffer) { o.Collateral = 0 }, ErrCollateral},
		"all collateral":  {func(o *ClearingVaultOffer) { o.Collateral = 15 }, nil},
		"unknown bit":     {func(o *ClearingVaultOffer) { o.Collateral = 17 }, ErrCollateral},
		"min bond":        {func(o *ClearingVaultOffer) { o.LiqBondAtoms = MinLiqBondAtoms }, nil},
		"under bond":      {func(o *ClearingVaultOffer) { o.LiqBondAtoms = MinLiqBondAtoms - 1 }, ErrLiqBond},
		"max bond":        {func(o *ClearingVaultOffer) { o.LiqBondAtoms = MaxLiqBondAtoms }, nil},
		"over bond":       {func(o *ClearingVaultOffer) { o.LiqBondAtoms = MaxLiqBondAtoms + 1 }, ErrLiqBond},
		"1 bps":           {func(o *ClearingVaultOffer) { o.FeeBPS = 1 }, ErrFee},
		"10000 bps":       {func(o *ClearingVaultOffer) { o.FeeBPS = 10000 }, nil},
		"10001 bps":       {func(o *ClearingVaultOffer) { o.FeeBPS = 10001 }, ErrFee},
		"expires now":     {func(o *ClearingVaultOffer) { o.ExpiresAt = testNow }, ErrExpired},
		"expires next":    {func(o *ClearingVaultOffer) { o.ExpiresAt = testNow + 1 }, nil},
		"longest life":    {func(o *ClearingVaultOffer) { o.ExpiresAt = testNow + relaymesh.DefaultMaxTTL }, nil},
		"too long a life": {func(o *ClearingVaultOffer) { o.ExpiresAt = testNow + relaymesh.DefaultMaxTTL + 1 }, ErrTTL},
		"endless":         {func(o *ClearingVaultOffer) { o.ExpiresAt = math.MaxUint64 }, ErrTTL},
	} {
		o := baseOffer()
		c.change(&o)
		o = signOffer(t, maker, o)
		if err := testPolicy().ValidateOffer(&o, testNow); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
		if err := newBook(t, 0, 0).PutOffer(o, testNow); !errors.Is(err, c.want) {
			t.Errorf("%s: book: got %v, want %v", name, err, c.want)
		}
	}
	o := baseOffer()
	o.Maker = [32]byte{}
	wantErr(t, testPolicy().ValidateOffer(&o, testNow), ErrZeroKey)
}

func TestQuoteInvariants(t *testing.T) {
	type change = func(*PerpQuote)
	btc := func(m uint8, price int64) change {
		return func(q *PerpQuote) { q.MarketID, q.PricedInBTC, q.PriceE8, q.MaxIMRBPS = m, true, price, 1000 }
	}
	closed := func(price int64, imr uint16) change {
		return func(q *PerpQuote) { q.MarketID, q.SessionOpen, q.PriceE8, q.MaxIMRBPS = 8, false, price, imr }
	}
	for name, c := range map[string]struct {
		change change
		want   error
	}{
		"ask":                 {func(q *PerpQuote) { q.Side = Ask }, nil},
		"no side":             {func(q *PerpQuote) { q.Side = 0 }, ErrSide},
		"side 3":              {func(q *PerpQuote) { q.Side = 3 }, ErrSide},
		"market 0":            {func(q *PerpQuote) { q.MarketID = 0 }, nil},
		"market 0 in BTC":     {btc(0, usd), ErrMarket},
		"market 1 in BTC":     {btc(1, 5_000_000), nil},
		"market 25":           {func(q *PerpQuote) { q.MarketID = 25 }, ErrMarket},
		"market 25 in BTC":    {btc(25, usd), ErrMarket},
		"no feed":             {func(q *PerpQuote) { q.MarketID = 24 }, ErrFeed},
		"zero price":          {func(q *PerpQuote) { q.PriceE8 = 0 }, ErrPrice},
		"negative price":      {func(q *PerpQuote) { q.PriceE8 = -1 }, ErrPrice},
		"max price":           {func(q *PerpQuote) { q.PriceE8 = perpmath.MaxPrice }, nil},
		"over price":          {func(q *PerpQuote) { q.PriceE8 = perpmath.MaxPrice + 1 }, ErrPrice},
		"zero size":           {func(q *PerpQuote) { q.SizeAtoms = 0 }, ErrSize},
		"negative size":       {func(q *PerpQuote) { q.SizeAtoms = -1 }, ErrSize},
		"over size":           {func(q *PerpQuote) { q.SizeAtoms = perpmath.MaxQuantity + 1 }, ErrSize},
		"margin below rate":   {func(q *PerpQuote) { q.MaxIMRBPS = 399 }, ErrMargin},
		"margin over all":     {func(q *PerpQuote) { q.MaxIMRBPS = 10001 }, ErrMargin},
		"zero id":             {func(q *PerpQuote) { q.QuoteID = [32]byte{} }, ErrQuoteID},
		"expired":             {func(q *PerpQuote) { q.ExpiresAt = testNow }, ErrExpired},
		"too long a life":     {func(q *PerpQuote) { q.ExpiresAt = testNow + 86401 }, ErrTTL},
		"claims closed":       {func(q *PerpQuote) { q.SessionOpen = false }, ErrSession},
		"claims open":         {func(q *PerpQuote) { q.MarketID, q.MaxIMRBPS = 8, 1000 }, ErrSession},
		"closed low":          {closed(9595000000, 1000), nil},
		"closed under":        {closed(9594999999, 1000), ErrCollar},
		"closed high":         {closed(10605000000, 1000), nil},
		"closed over":         {closed(10605000001, 1000), ErrCollar},
		"closed needs 2x IMR": {closed(101*usd, 999), ErrMargin},
	} {
		q := baseQuote()
		c.change(&q)
		q = signQuote(t, maker, q)
		if err := testPolicy().ValidateQuote(&q, feeds(), testNow); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
		if err := newBook(t, 0, 0).PutQuote(q, feeds(), testNow); !errors.Is(err, c.want) {
			t.Errorf("%s: book: got %v, want %v", name, err, c.want)
		}
	}
	q := baseQuote()
	q.Maker = [32]byte{}
	wantErr(t, testPolicy().ValidateQuote(&q, feeds(), testNow), ErrZeroKey)
}

func TestQuoteFeeds(t *testing.T) {
	check := func(q PerpQuote, o perpmath.Oracle) error {
		q = signQuote(t, maker, q)
		return testPolicy().ValidateQuote(&q, o, testNow)
	}
	halt := func(f *perpmath.Feed) { f.Halted = true }
	shut := func(f *perpmath.Feed) { f.Open = false }
	q := baseQuote()
	wantErr(t, check(q, with(feeds(), 1, halt)), perpmath.ErrHalted)
	wantErr(t, check(q, with(feeds(), 0, halt)), nil)
	wantErr(t, check(q, with(feeds(), 1, func(f *perpmath.Feed) { f.Mark = 0 })), ErrFeed)
	wantErr(t, check(q, with(feeds(), 1, func(f *perpmath.Feed) { f.Mark = perpmath.MaxPrice + 1 })), ErrFeed)
	wantErr(t, check(q, perpmath.Oracle{}), ErrFeed)
	q.PricedInBTC, q.PriceE8 = true, 5_000_000
	wantErr(t, check(q, feeds()), nil)
	wantErr(t, check(q, with(feeds(), 0, halt)), perpmath.ErrHalted)
	wantErr(t, check(q, with(feeds(), 0, shut)), ErrSession)
	noBTC := with(feeds(), -1, nil)
	delete(noBTC.Feeds, 0)
	wantErr(t, check(q, noBTC), ErrFeed)

	// NVDA-BTC while NVDA is closed: 95.95/60000 and 106.05/60000 BTC in satoshis
	// are 159916.66 and 176750.
	q.MarketID, q.SessionOpen, q.MaxIMRBPS = 8, false, 1000
	for price, want := range map[int64]error{159916: ErrCollar, 159917: nil, 176750: nil, 176751: ErrCollar} {
		q.PriceE8 = price
		wantErr(t, check(q, feeds()), want)
	}
}

func TestClosedCollar(t *testing.T) {
	for _, c := range []struct {
		market uint8
		btc    bool
		oracle perpmath.Oracle
		want   error
	}{
		{0, true, feeds(), ErrMarket},
		{25, false, feeds(), ErrMarket},
		{24, false, feeds(), ErrFeed},
		{1, true, with(feeds(), 0, func(f *perpmath.Feed) { f.Mark = -1 }), ErrFeed},
	} {
		_, _, err := ClosedCollar(c.market, c.btc, c.oracle)
		wantErr(t, err, c.want)
	}
	rng := rand.New(rand.NewSource(1))
	for n := 0; n < 300; n++ {
		mark := 1 + rng.Int63n(5000)
		if n%3 == 0 {
			mark = 1 + rng.Int63n(1_000_000*usd)
		}
		btcMark := 1 + rng.Int63n(100_000*usd)
		market := uint8(8 + rng.Intn(17))
		o := perpmath.Oracle{Feeds: map[int]perpmath.Feed{
			0:           {Mark: btcMark, TWAP: btcMark, Funding: big.NewInt(0), Open: true},
			int(market): {Mark: mark, TWAP: mark, Funding: big.NewInt(0)},
		}}
		lo, hi, err := ClosedCollar(market, false, o)
		wantErr(t, err, nil)
		// The state transition is the authority on the USD collar.
		v := newVault(1)
		for price, want := range map[int64]bool{
			lo.Int64() - 1: false, lo.Int64(): true, hi.Int64(): true, hi.Int64() + 1: false,
		} {
			_, err := v.ApplyFills(newState(), o, perpmath.Step{Time: uint32(testNow), Fills: []perpmath.Fill{
				{MarketID: int(market), Delta: 1, Price: price, Role: perpmath.Maker}}})
			if (err == nil) != want {
				t.Fatalf("mark %d price %d: %v", mark, price, err)
			}
		}
		// A BTC price is inside iff the exact USD price it implies is.
		blo, bhi, err := ClosedCollar(market, true, o)
		wantErr(t, err, nil)
		inside := func(sats *big.Int) bool {
			implied := new(big.Int).Mul(sats, big.NewInt(btcMark))
			return implied.Cmp(new(big.Int).Mul(lo, big.NewInt(usd))) >= 0 &&
				implied.Cmp(new(big.Int).Mul(hi, big.NewInt(usd))) <= 0
		}
		one := big.NewInt(1)
		if blo.Cmp(bhi) <= 0 && (!inside(blo) || !inside(bhi)) ||
			inside(new(big.Int).Sub(blo, one)) || inside(new(big.Int).Add(bhi, one)) {
			t.Fatalf("BTC collar [%s, %s] for mark %d at %d", blo, bhi, mark, btcMark)
		}
	}
}

func TestBookConfig(t *testing.T) {
	_, err := NewQuoteBook(BookConfig{})
	wantErr(t, err, ErrConfig)
	_, err = NewQuoteBook(BookConfig{Policy: testPolicy(), MaxMakers: -1})
	wantErr(t, err, ErrConfig)
	o, q := baseOffer(), baseQuote()
	wantErr(t, Policy{}.ValidateOffer(&o, testNow), ErrConfig)
	wantErr(t, Policy{}.ValidateQuote(&q, feeds(), testNow), ErrConfig)
}

func TestOfferSequence(t *testing.T) {
	b := newBook(t, 0, 0)
	put := func(seq, expires, now uint64) error {
		o := baseOffer()
		o.SeqNo, o.ExpiresAt = seq, expires
		return b.PutOffer(signOffer(t, maker, o), now)
	}
	wantErr(t, put(7, testNow+80000, testNow), nil)
	wantErr(t, put(7, testNow+80000, testNow), ErrStaleSeq)
	wantErr(t, put(6, testNow+80001, testNow), ErrStaleSeq)
	forged := baseOffer()
	forged.SeqNo = 99
	forged = signOffer(t, maker, forged)
	forged.Signature = flip(forged.Signature)
	wantErr(t, b.PutOffer(forged, testNow), ErrSignature)
	wantErr(t, put(8, testNow+10, testNow), nil) // a forgery does not use up numbers

	// The replacement expires first. The longer-lived original must stay out.
	if _, ok := b.Offer(maker.pub, testNow+9); !ok {
		t.Fatal("offer missing")
	}
	later := testNow + 11
	if n := b.Prune(later); n != 0 {
		t.Fatalf("forgot %d sequence numbers", n)
	}
	if _, ok := b.Offer(maker.pub, later); ok || len(b.Snapshot(later).Offers) != 0 {
		t.Fatal("expired offer is listed")
	}
	wantErr(t, put(7, testNow+80000, later), ErrStaleSeq)
	wantErr(t, put(9, later+1, later), nil)
	// Time does not run backwards to revive anything.
	b.Prune(later + 1)
	if _, ok := b.Offer(maker.pub, testNow); ok || len(b.Snapshot(testNow).Offers) != 0 {
		t.Fatal("expired offer is back")
	}
	wantErr(t, put(10, later, testNow), ErrExpired)
	if n := b.Prune(later + relaymesh.DefaultMaxTTL); n != 1 {
		t.Fatalf("pruned %d", n)
	}
}

func TestOfferAtEndOfTime(t *testing.T) {
	b := newBook(t, 0, 0)
	o := baseOffer()
	o.ExpiresAt = math.MaxUint64
	o = signOffer(t, maker, o)
	wantErr(t, b.PutOffer(o, math.MaxUint64-5), nil)
	wantErr(t, b.PutOffer(o, math.MaxUint64-5), ErrStaleSeq)
}

func TestQuoteSequence(t *testing.T) {
	b := newBook(t, 0, 0)
	put := func(hint, expires, now uint64) error {
		q := baseQuote()
		q.StateSeqHint, q.ExpiresAt = hint, expires
		return b.PutQuote(signQuote(t, maker, q), feeds(), now)
	}
	wantErr(t, put(3, testNow+100, testNow), nil)
	wantErr(t, put(3, testNow+100, testNow), ErrStaleSeq)
	wantErr(t, put(4, testNow+10, testNow), nil)
	if s := b.Snapshot(testNow); len(s.Markets) != 1 || len(s.Markets[0].Bids) != 1 || s.Markets[0].Bids[0].StateSeqHint != 4 {
		t.Fatalf("%+v", s)
	}
	wantErr(t, put(3, testNow+100, testNow+50), ErrStaleSeq) // replay of the replaced quote
	wantErr(t, put(2, testNow+20, testNow+20), ErrExpired)
	if n := b.Prune(testNow + 50); n != 0 {
		t.Fatalf("pruned %d", n)
	}
	wantErr(t, put(9, testNow+40, testNow+20), ErrExpired) // the book is at +50
	bad := signQuote(t, newSigner("mallory"), baseQuote())
	bad.Maker = maker.pub
	bad.StateSeqHint = 50
	wantErr(t, b.PutQuote(bad, feeds(), testNow), ErrSignature)
	if n := b.Prune(testNow + relaymesh.DefaultMaxTTL - 1); n != 0 {
		t.Fatalf("pruned %d", n)
	}
	if n := b.Prune(testNow + relaymesh.DefaultMaxTTL); n != 1 || len(b.quotes) != 0 {
		t.Fatalf("pruned %d", n)
	}
}

func TestQuoteSequenceSupersessionAcrossShortExpiry(t *testing.T) {
	b := newBook(t, 0, 0)
	q2 := baseQuote()
	q2.StateSeqHint, q2.ExpiresAt = 2, testNow+5
	wantErr(t, b.PutQuote(signQuote(t, maker, q2), feeds(), testNow), nil)
	q1 := baseQuote()
	q1.StateSeqHint, q1.ExpiresAt = 1, testNow+30
	wantErr(t, b.PutQuote(signQuote(t, maker, q1), feeds(), testNow+5), ErrStaleSeq)
	if s := b.Snapshot(testNow + 5); len(s.Markets) != 0 {
		t.Fatalf("unexpected quote served: %+v", s)
	}
	qEnd := baseQuote()
	qEnd.StateSeqHint, qEnd.ExpiresAt = 3, math.MaxUint64
	wantErr(t, b.PutQuote(signQuote(t, maker, qEnd), feeds(), math.MaxUint64-5), nil)
	wantErr(t, b.PutQuote(signQuote(t, maker, qEnd), feeds(), math.MaxUint64-5), ErrStaleSeq)
}

func TestBookCapacity(t *testing.T) {
	b := newBook(t, 1, 1)
	other := newSigner("other")
	wantErr(t, b.PutOffer(signOffer(t, maker, baseOffer()), testNow), nil)
	wantErr(t, b.PutOffer(signOffer(t, other, baseOffer()), testNow), ErrFull)
	o := baseOffer()
	o.SeqNo++
	wantErr(t, b.PutOffer(signOffer(t, maker, o), testNow), nil)
	wantErr(t, b.PutQuote(signQuote(t, maker, baseQuote()), feeds(), testNow), nil)
	wantErr(t, b.PutQuote(signQuote(t, other, baseQuote()), feeds(), testNow), ErrFull)
	q := baseQuote()
	q.StateSeqHint++
	wantErr(t, b.PutQuote(signQuote(t, maker, q), feeds(), testNow), nil)
	// Other markets have their own room, and expiry after MaxTTL makes some.
	q = baseQuote()
	q.PricedInBTC, q.PriceE8 = true, 5_000_000
	wantErr(t, b.PutQuote(signQuote(t, other, q), feeds(), testNow), nil)
	q = baseQuote()
	q.ExpiresAt = testNow + relaymesh.DefaultMaxTTL + 1
	wantErr(t, b.PutQuote(signQuote(t, other, q), feeds(), testNow+relaymesh.DefaultMaxTTL), nil)
	o.ExpiresAt = testNow + relaymesh.DefaultMaxTTL + 1
	wantErr(t, b.PutOffer(signOffer(t, other, o), testNow+relaymesh.DefaultMaxTTL), nil)
}

func TestApplyFeedsRevalidatesPutQuoteAndClones(t *testing.T) {
	b := newBook(t, 0, 0)
	closed := feeds()
	open := with(feeds(), 8, func(f *perpmath.Feed) { f.Open = true })
	if n := b.ApplyFeeds(closed, testNow); n != 0 {
		t.Fatalf("dropped %d", n)
	}
	// Mutating the caller's map after ApplyFeeds must not alter stored feeds.
	f8 := closed.Feeds[8]
	f8.Open = true
	closed.Feeds[8] = f8

	nvda := baseQuote()
	nvda.MarketID, nvda.PriceE8, nvda.MaxIMRBPS = 8, 200*usd, 1000
	wantErr(t, b.PutQuote(signQuote(t, maker, nvda), open, testNow), ErrSession)
	if s := b.Snapshot(testNow); len(s.Markets) != 0 {
		t.Fatalf("stale quote admitted: %+v", s)
	}
}

func TestReadAdvancesClock(t *testing.T) {
	b := newBook(t, 0, 0)
	o := baseOffer()
	o.ExpiresAt = testNow + 30
	q := baseQuote()
	q.ExpiresAt = testNow + 30
	wantErr(t, b.PutOffer(signOffer(t, maker, o), testNow), nil)
	wantErr(t, b.PutQuote(signQuote(t, maker, q), feeds(), testNow), nil)
	if _, ok := b.Offer(maker.pub, testNow+30); ok {
		t.Fatal("offer should be expired at +30")
	}
	if _, ok := b.Offer(maker.pub, testNow+10); ok {
		t.Fatal("offer resurrected by out-of-order read")
	}

	b2 := newBook(t, 0, 0)
	wantErr(t, b2.PutOffer(signOffer(t, maker, o), testNow), nil)
	wantErr(t, b2.PutQuote(signQuote(t, maker, q), feeds(), testNow), nil)
	if s := b2.Snapshot(testNow + 30); len(s.Offers) != 0 || len(s.Markets) != 0 {
		t.Fatalf("expected empty snapshot at +30, got %+v", s)
	}
	if s := b2.Snapshot(testNow + 10); len(s.Offers) != 0 || len(s.Markets) != 0 {
		t.Fatalf("snapshot resurrected expired entries at +10: %+v", s)
	}
}

func TestApplyFeeds(t *testing.T) {
	b := newBook(t, 0, 0)
	o := with(feeds(), 8, func(f *perpmath.Feed) { f.Open = true })
	nvda := baseQuote()
	nvda.MarketID, nvda.PriceE8, nvda.MaxIMRBPS = 8, 200*usd, 1000
	wantErr(t, b.PutQuote(signQuote(t, maker, nvda), o, testNow), nil)
	wantErr(t, b.PutQuote(signQuote(t, maker, baseQuote()), o, testNow), nil)
	if n := b.ApplyFeeds(o, testNow); n != 0 {
		t.Fatalf("dropped %d", n)
	}
	if n := b.ApplyFeeds(feeds(), testNow); n != 1 { // the session closes
		t.Fatalf("dropped %d", n)
	}
	if n := b.ApplyFeeds(o, testNow); n != 0 {
		t.Fatalf("dropped %d", n)
	}
	if s := b.Snapshot(testNow); len(s.Markets) != 1 || s.Markets[0].MarketID != 1 {
		t.Fatalf("%+v", s)
	}
	wantErr(t, b.PutQuote(signQuote(t, maker, nvda), o, testNow), ErrStaleSeq)
}

func TestSnapshotOrder(t *testing.T) {
	makers := []signer{newSigner("m1"), newSigner("m2"), newSigner("m3")}
	var offers []ClearingVaultOffer
	var quotes []PerpQuote
	for _, m := range makers {
		offers = append(offers, signOffer(t, m, baseOffer()))
		for n := 0; n < 12; n++ {
			q := baseQuote()
			q.QuoteID = id(byte(n + 1))
			q.MarketID = uint8(1 + n%2)
			q.MaxIMRBPS = 1000
			q.PricedInBTC = n%3 == 0
			q.Side = Side(1 + n%4/2)
			q.PriceE8 = int64(100 + n/8)
			quotes = append(quotes, signQuote(t, m, q))
		}
	}
	rng := rand.New(rand.NewSource(2))
	var first BookSnapshot
	for round := 0; round < 5; round++ {
		rng.Shuffle(len(offers), func(i, j int) { offers[i], offers[j] = offers[j], offers[i] })
		rng.Shuffle(len(quotes), func(i, j int) { quotes[i], quotes[j] = quotes[j], quotes[i] })
		b := newBook(t, 0, 0)
		// Even rounds insert concurrently.
		var wg sync.WaitGroup
		run := func(f func() error) {
			if round%2 == 1 {
				wantErr(t, f(), nil)
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := f(); err != nil {
					t.Error(err)
				}
				b.Snapshot(testNow)
				b.ApplyFeeds(feeds(), testNow)
			}()
		}
		for j := range offers {
			o := offers[j]
			run(func() error { return b.PutOffer(o, testNow) })
		}
		for j := range quotes {
			q := quotes[j]
			run(func() error { return b.PutQuote(q, feeds(), testNow) })
		}
		wg.Wait()
		s := b.Snapshot(testNow)
		if round == 0 {
			first = s
		} else if !reflect.DeepEqual(s, first) {
			t.Fatal("snapshot depends on arrival order")
		}
	}
	if len(first.Offers) != 3 || len(first.Markets) != 4 {
		t.Fatalf("%d offers, %d markets", len(first.Offers), len(first.Markets))
	}
	total := 0
	for n, m := range first.Markets {
		if want := (MarketQuotes{MarketID: uint8(1 + n/2), PricedInBTC: n%2 == 1}); m.MarketID != want.MarketID || m.PricedInBTC != want.PricedInBTC {
			t.Fatalf("market %d is %d, %t", n, m.MarketID, m.PricedInBTC)
		}
		for side, qs := range [][]PerpQuote{m.Bids, m.Asks} {
			total += len(qs)
			for j := 1; j < len(qs); j++ {
				a, b := qs[j-1], qs[j]
				better := a.PriceE8 > b.PriceE8
				if side == 1 {
					better = a.PriceE8 < b.PriceE8
				}
				tie := bytes.Compare(append(a.Maker[:], a.QuoteID[:]...), append(b.Maker[:], b.QuoteID[:]...)) < 0
				if !better && !(a.PriceE8 == b.PriceE8 && tie) {
					t.Fatalf("market %d side %d is out of order at %d", n, side, j)
				}
			}
		}
	}
	if total != len(quotes) {
		t.Fatalf("%d quotes listed", total)
	}
}

func TestConcurrentSequence(t *testing.T) {
	b := newBook(t, 0, 0)
	var wg sync.WaitGroup
	for n := uint64(1); n <= 40; n++ {
		o := baseOffer()
		o.SeqNo = n
		o = signOffer(t, maker, o)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := b.PutOffer(o, testNow); err != nil && !errors.Is(err, ErrStaleSeq) {
				t.Error(err)
			}
			b.Prune(testNow)
		}()
	}
	wg.Wait()
	if o, ok := b.Offer(maker.pub, testNow); !ok || o.SeqNo != 40 {
		t.Fatalf("kept %d", o.SeqNo)
	}
}

// Crossings.

var (
	alice    = newSigner("alice")
	bob      = newSigner("bob")
	clearing = newSigner("clearing")
)

func newState() perpmath.VaultState {
	return perpmath.VaultState{Time: uint32(testNow), Trader: 10_000_000_000, Reserve: 100_000_000_000}
}

func newVault(n byte) perpmath.Vault {
	s := newState()
	return perpmath.Vault{
		Domain:      perpmath.Domain{Genesis: testGenesis, VaultID: id(n), Epoch: 4},
		SettleScale: 100, FeeBPS: 2, Total: s.Trader + s.Reserve, LiquidationBond: 1_000_000_000,
	}
}

func newLeg(t testing.TB, s signer, v perpmath.Vault, prev perpmath.VaultState, fills ...perpmath.Fill) Leg {
	t.Helper()
	step := perpmath.Step{Time: prev.Time + 1, Fills: fills}
	next, err := v.ApplyFills(prev, feeds(), step)
	if err != nil {
		t.Fatal(err)
	}
	return Leg{Signer: s.pub, Vault: v, Prev: prev, Next: next, Step: step}
}

func opposite(fills []perpmath.Fill) []perpmath.Fill {
	var out []perpmath.Fill
	for _, f := range fills {
		f.Delta, f.Role = -f.Delta, perpmath.Maker+perpmath.Taker-f.Role
		out = append([]perpmath.Fill{f}, out...) // the order of fills is free
	}
	return out
}

func cross(t testing.TB, point AdaptorPoint, market uint8, fills ...perpmath.Fill) CrossTerms {
	return CrossTerms{
		MarketID: market, PricedInBTC: len(fills) == 2, Point: point, ExpiresAt: testNow + 60,
		A: newLeg(t, alice, newVault(1), newState(), fills...),
		B: newLeg(t, bob, newVault(2), newState(), opposite(fills)...),
	}
}

func ethBTC(t testing.TB) []perpmath.Fill {
	fills, err := perpmath.CrossEntry(perpmath.Fill{MarketID: 1, Delta: usd, Price: 3000 * usd, Role: perpmath.Taker}, 60000*usd, perpmath.Taker)
	if err != nil {
		t.Fatal(err)
	}
	return fills
}

func TestCrossSettles(t *testing.T) {
	for n, c := range []struct {
		market     uint8
		fills      []perpmath.Fill
		feeA, feeB uint64
	}{
		// $3000 is 3 * 10^9 atoms, and 2 bps of that are 600000.
		{1, []perpmath.Fill{{MarketID: 1, Delta: usd, Price: 3000 * usd, Role: perpmath.Taker}}, 600_000, 0},
		{1, []perpmath.Fill{{MarketID: 1, Delta: -usd, Price: 3000 * usd, Role: perpmath.Maker}}, 0, 600_000},
		{0, []perpmath.Fill{{MarketID: 0, Delta: 5_000_000, Price: 60000 * usd, Role: perpmath.Taker}}, 600_000, 0},
		// The pair pays for one side, not for two.
		{1, ethBTC(t), 600_000, 0},
		// After drift the larger side counts: $3300 against $3000.
		{1, []perpmath.Fill{
			{MarketID: 1, Delta: -usd, Price: 3300 * usd, Role: perpmath.Taker},
			{MarketID: 0, Delta: 5_000_000, Price: 60000 * usd, Role: perpmath.Taker}}, 660_000, 0},
		// With mixed roles each trader pays for the side taken.
		{1, []perpmath.Fill{
			{MarketID: 1, Delta: usd, Price: 3300 * usd, Role: perpmath.Maker},
			{MarketID: 0, Delta: -5_000_000, Price: 60000 * usd, Role: perpmath.Taker}}, 600_000, 660_000},
	} {
		secret, point := newSecret("cross" + string(rune('0'+n)))
		terms := cross(t, point, c.market, c.fills...)
		if terms.A.Next.Fees != c.feeA || terms.B.Next.Fees != c.feeB {
			t.Fatalf("case %d: fees %d and %d", n, terms.A.Next.Fees, terms.B.Next.Fees)
		}
		s, err := NewCrossSession(terms, feeds(), curveOps{}, testNow)
		wantErr(t, err, nil)
		a, b := s.Digests()
		if want, _ := terms.A.Next.Commitment(terms.A.Vault.Domain); a != want {
			t.Fatal("digest A")
		}
		sigA, err := alice.adaptor(a, point)
		wantErr(t, err, nil)
		wantErr(t, s.LockLegA(sigA, testNow), nil)
		wantErr(t, s.LockLegB(bob.adaptor, testNow), nil)
		if s.State(testNow) != CrossLocked {
			t.Fatal(s.State(testNow))
		}
		fullA, err := curveOps{}.Adapt(sigA, secret)
		wantErr(t, err, nil)
		fullB, err := s.Settle(fullA, testNow+59)
		wantErr(t, err, nil)
		if !verifyBIP340(bob.pub, b, fullB) {
			t.Fatal("leg B signature")
		}
		gotA, gotB, ok := s.Completed()
		if !ok || gotA != fullA || gotB != fullB || s.State(testNow+1000) != CrossSettled {
			t.Fatal("not settled")
		}
		_, err = s.Settle(fullA, testNow)
		wantErr(t, err, ErrSettled)
		wantErr(t, s.Abort(), ErrSettled)
		wantErr(t, s.LockLegA(sigA, testNow), ErrSettled)
	}
}

func TestCrossTermsRefused(t *testing.T) {
	_, point := newSecret("terms")
	eth := perpmath.Fill{MarketID: 1, Delta: usd, Price: 3000 * usd, Role: perpmath.Taker}
	fee := func(l *Leg, by int64) { // moves atoms between the trader and the fees
		l.Next.Fees = uint64(int64(l.Next.Fees) + by)
		l.Next.Trader = uint64(int64(l.Next.Trader) - by)
	}
	for name, c := range map[string]struct {
		pair   bool
		change func(*CrossTerms)
		want   error
	}{
		"fee short by one":       {false, func(x *CrossTerms) { fee(&x.A, -1) }, ErrFee},
		"fee over by one":        {false, func(x *CrossTerms) { fee(&x.A, 1) }, ErrFee},
		"maker pays":             {false, func(x *CrossTerms) { fee(&x.B, 1) }, ErrFee},
		"pair short by one":      {true, func(x *CrossTerms) { fee(&x.A, -1) }, ErrFee},
		"pair charged per leg":   {true, func(x *CrossTerms) { fee(&x.A, 600_000) }, ErrFee},
		"fees shrink":            {false, func(x *CrossTerms) { x.A.Prev.Fees = x.A.Next.Fees + 1 }, ErrFee},
		"1 bps tier":             {false, func(x *CrossTerms) { x.A.Vault.FeeBPS = 1 }, ErrFee},
		"no role":                {false, func(x *CrossTerms) { x.A.Step.Fills = []perpmath.Fill{{MarketID: 1, Delta: usd, Price: 3000 * usd}} }, ErrFee},
		"other state":            {false, func(x *CrossTerms) { x.A.Next.RealizedPnL++ }, ErrState},
		"skipped sequence":       {false, func(x *CrossTerms) { x.B.Next.Seq++ }, ErrState},
		"invalid state":          {false, func(x *CrossTerms) { x.B.Next.Time = 0 }, errAny},
		"impossible step":        {false, func(x *CrossTerms) { x.B.Prev.Seq = math.MaxUint64 }, errAny},
		"no signer":              {false, func(x *CrossTerms) { x.B.Signer = [32]byte{} }, ErrZeroKey},
		"one vault":              {false, func(x *CrossTerms) { x.B.Vault = x.A.Vault }, ErrCross},
		"two chains":             {false, func(x *CrossTerms) { x.B.Vault.Domain.Genesis = id(9) }, ErrCross},
		"expired":                {false, func(x *CrossTerms) { x.ExpiresAt = testNow }, ErrExpired},
		"no point":               {false, func(x *CrossTerms) { x.Point = AdaptorPoint{} }, ErrAdaptor},
		"other market":           {false, func(x *CrossTerms) { x.MarketID = 2 }, ErrCross},
		"no such market":         {false, func(x *CrossTerms) { x.MarketID = 25 }, ErrMarket},
		"BTC in BTC":             {true, func(x *CrossTerms) { x.MarketID = 0 }, ErrMarket},
		"single called a pair":   {false, func(x *CrossTerms) { x.PricedInBTC = true }, ErrCross},
		"pair called a single":   {true, func(x *CrossTerms) { x.PricedInBTC = false }, ErrCross},
		"pair of another market": {true, func(x *CrossTerms) { x.MarketID = 2 }, ErrCross},
		"same direction": {true, func(x *CrossTerms) {
			fills := ethBTC(t)
			fills[1].Delta = -fills[1].Delta
			x.A = newLeg(t, alice, newVault(1), newState(), fills...)
		}, ErrCross},
		"both buy": {false, func(x *CrossTerms) {
			f := eth
			f.Role = perpmath.Maker
			x.B = newLeg(t, bob, newVault(2), newState(), f)
		}, ErrCross},
		"sizes differ": {false, func(x *CrossTerms) {
			x.B = newLeg(t, bob, newVault(2), newState(), perpmath.Fill{MarketID: 1, Delta: -usd + 1, Price: eth.Price, Role: perpmath.Maker})
		}, ErrCross},
		"prices differ": {false, func(x *CrossTerms) {
			x.B = newLeg(t, bob, newVault(2), newState(), perpmath.Fill{MarketID: 1, Delta: -usd, Price: eth.Price + 1, Role: perpmath.Maker})
		}, ErrCross},
		"two takers": {false, func(x *CrossTerms) {
			x.B = newLeg(t, bob, newVault(2), newState(), perpmath.Fill{MarketID: 1, Delta: -usd, Price: eth.Price, Role: perpmath.Taker})
		}, ErrCross},
		// Two makers would leave nobody paying the fee.
		"two makers": {false, func(x *CrossTerms) {
			f := eth
			f.Role = perpmath.Maker
			x.A = newLeg(t, alice, newVault(1), newState(), f)
		}, ErrCross},
	} {
		fills := []perpmath.Fill{eth}
		if c.pair {
			fills = ethBTC(t)
		}
		x := cross(t, point, 1, fills...)
		c.change(&x)
		_, err := NewCrossSession(x, feeds(), curveOps{}, testNow)
		if err == nil || c.want != errAny && !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	_, err := NewCrossSession(cross(t, point, 1, eth), feeds(), nil, testNow)
	wantErr(t, err, ErrConfig)
}

var errAny = errors.New("any error")

func newCross(t testing.TB, seed string, ops AdaptorOps) (s *CrossSession, sigA AdaptorSig, fullA [64]byte) {
	t.Helper()
	secret, point := newSecret(seed)
	s, err := NewCrossSession(cross(t, point, 1, ethBTC(t)...), feeds(), ops, testNow)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Digests()
	if sigA, err = alice.adaptor(a, point); err != nil {
		t.Fatal(err)
	}
	if fullA, err = (curveOps{}).Adapt(sigA, secret); err != nil {
		t.Fatal(err)
	}
	return s, sigA, fullA
}

func TestCrossOrderAndForgery(t *testing.T) {
	s, sigA, fullA := newCross(t, "order", curveOps{})
	asked := false
	spy := func(d [32]byte, p AdaptorPoint) (AdaptorSig, error) {
		asked = true
		return bob.adaptor(d, p)
	}
	wantErr(t, s.LockLegB(spy, testNow), ErrLegOrder)
	bad := sigA
	bad[50] ^= 1
	wantErr(t, s.LockLegA(bad, testNow), ErrAdaptor)
	wantErr(t, s.LockLegB(spy, testNow), ErrLegOrder)
	if asked {
		t.Fatal("leg B signed before leg A was verified")
	}
	_, err := s.Settle(fullA, testNow)
	wantErr(t, err, ErrPhase)
	wantErr(t, s.LockLegA(sigA, testNow), nil)
	wantErr(t, s.LockLegA(sigA, testNow), ErrPhase)
	_, err = s.Settle(fullA, testNow)
	wantErr(t, err, ErrPhase)

	wantErr(t, s.LockLegB(nil, testNow), ErrConfig)
	refusal := errors.New("signer refuses")
	wantErr(t, s.LockLegB(func([32]byte, AdaptorPoint) (AdaptorSig, error) { return AdaptorSig{}, refusal }, testNow), refusal)
	_, otherPoint := newSecret("elsewhere")
	wantErr(t, s.LockLegB(func(d [32]byte, _ AdaptorPoint) (AdaptorSig, error) { return bob.adaptor(d, otherPoint) }, testNow), ErrAdaptor)
	wantErr(t, s.LockLegB(alice.adaptor, testNow), ErrAdaptor)
	if s.State(testNow) != CrossPending {
		t.Fatal(s.State(testNow))
	}
	wantErr(t, s.LockLegB(spy, testNow), nil)
	wantErr(t, s.LockLegB(spy, testNow), ErrPhase)

	_, err = s.Settle(flip(fullA), testNow)
	wantErr(t, err, ErrSignature)
	// A plain signature by Alice is valid but reveals nothing.
	a, _ := s.Digests()
	_, err = s.Settle(alice.sign(t, a), testNow)
	wantErr(t, err, ErrAdaptor)
	if _, _, ok := s.Completed(); ok || s.State(testNow) != CrossLocked {
		t.Fatal("a bad signature moved the session")
	}
	_, err = s.Settle(fullA, testNow)
	wantErr(t, err, nil)
}

func TestCrossExpiryAndAbort(t *testing.T) {
	end := testNow + 60
	for _, steps := range []int{0, 1, 2} {
		for _, abort := range []bool{false, true} {
			s, sigA, fullA := newCross(t, "expiry", curveOps{})
			if steps > 0 {
				wantErr(t, s.LockLegA(sigA, end-1), nil)
			}
			if steps > 1 {
				wantErr(t, s.LockLegB(bob.adaptor, end-1), nil)
			}
			if abort {
				wantErr(t, s.Abort(), nil)
				wantErr(t, s.Abort(), nil)
			} else {
				var err error
				switch steps {
				case 0:
					err = s.LockLegA(sigA, end)
				case 1:
					err = s.LockLegB(bob.adaptor, end)
				case 2:
					_, err = s.Settle(fullA, end)
				}
				wantErr(t, err, ErrExpired)
			}
			// It stays aborted, even if the clock steps back.
			wantErr(t, s.LockLegA(sigA, testNow), ErrAborted)
			wantErr(t, s.LockLegB(bob.adaptor, testNow), ErrAborted)
			_, err := s.Settle(fullA, testNow)
			wantErr(t, err, ErrAborted)
			if s.State(testNow) != CrossAborted {
				t.Fatal(s.State(testNow))
			}
		}
	}
	s, _, _ := newCross(t, "expiry", curveOps{})
	if s.State(end-1) != CrossPending || s.State(end) != CrossAborted {
		t.Fatal("state does not follow the clock")
	}
	var names []string
	for st := CrossState(0); st <= CrossAborted; st++ {
		names = append(names, st.String())
	}
	if got := strings.Join(names, " "); got != "invalid pending locked settled aborted" {
		t.Fatal(got)
	}
}

// badOps fails after leg A has been verified.
type badOps struct {
	curveOps
	adapt func(AdaptorSig, [32]byte) ([64]byte, error)
}

func (o badOps) Adapt(s AdaptorSig, x [32]byte) ([64]byte, error) { return o.adapt(s, x) }

func TestCrossChecksLegB(t *testing.T) {
	for _, c := range []struct {
		adapt func(AdaptorSig, [32]byte) ([64]byte, error)
		want  error
	}{
		{func(AdaptorSig, [32]byte) ([64]byte, error) { return [64]byte{}, errors.New("broken") }, ErrAdaptor},
		{func(AdaptorSig, [32]byte) ([64]byte, error) { return [64]byte{1}, nil }, ErrSignature},
	} {
		s, sigA, fullA := newCross(t, "legb", badOps{adapt: c.adapt})
		wantErr(t, s.LockLegA(sigA, testNow), nil)
		wantErr(t, s.LockLegB(bob.adaptor, testNow), nil)
		_, err := s.Settle(fullA, testNow)
		wantErr(t, err, c.want)
		if s.State(testNow) != CrossLocked {
			t.Fatal("settled without leg B")
		}
	}
}

func TestConcurrentSettle(t *testing.T) {
	s, sigA, fullA := newCross(t, "race", curveOps{})
	wantErr(t, s.LockLegA(sigA, testNow), nil)
	wantErr(t, s.LockLegB(bob.adaptor, testNow), nil)
	var wg sync.WaitGroup
	var mu sync.Mutex
	won := 0
	for n := 0; n < 16; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.Settle(fullA, testNow)
			s.State(testNow)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				won++
			} else if !errors.Is(err, ErrSettled) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if won != 1 {
		t.Fatalf("settled %d times", won)
	}
}

// Watchtower.

func checkpoint(t testing.TB, trader signer, d perpmath.Domain, s perpmath.VaultState) Checkpoint {
	t.Helper()
	digest, err := s.Commitment(d)
	if err != nil {
		t.Fatal(err)
	}
	return Checkpoint{
		VaultID: d.VaultID, FundingEpoch: d.Epoch, StateSeq: s.Seq, StateDigest: digest,
		SigT: trader.sign(t, digest), SigL: clearing.sign(t, digest), StateTimeS: s.Time, State: s,
	}
}

func atSeq(k uint64) perpmath.VaultState {
	s := newState()
	s.Seq = k
	s.Aux = []perpmath.Auxiliary{{Balance: 5, LastPrice: usd}}
	s.Positions = []perpmath.Position{{MarketID: 1, Quantity: 1, EntryPrice: usd, EntryFunding: big.NewInt(9)}}
	return s
}

var aliceVault = VaultEpoch{VaultID: id(1), Epoch: 4, TraderKey: alice.pub, ClearKey: clearing.pub}

func newTower(t testing.TB) *Watchtower {
	t.Helper()
	w, err := NewWatchtower(testGenesis, SchnorrCosig{realVerifier})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Watch(aliceVault); err != nil {
		t.Fatal(err)
	}
	return w
}

func domain() perpmath.Domain { return newVault(1).Domain }

func TestBondSchedule(t *testing.T) {
	for hop, want := range map[uint64]uint64{
		0: 0, 1: 0, 2: 1000, 3: 2000, 4: 4000, 5: 8000, 6: 16000, 7: 32000, 8: 64000, 9: 128000, 10: 256000,
		11: 512000, 12: 1024000, 13: 2048000, 14: 4096000, 15: 8192000, 16: 16384000, 17: 16384000,
		18: 16384000, 100: 16384000, 101: 16384000, math.MaxUint64: 16384000,
	} {
		if got := RequiredBondUSDCents(hop); got != want {
			t.Errorf("hop %d: %d cents, want %d", hop, got, want)
		}
	}
}

func TestWatchRegistration(t *testing.T) {
	_, err := NewWatchtower(testGenesis, nil)
	wantErr(t, err, ErrConfig)
	w := newTower(t)
	wantErr(t, w.Watch(aliceVault), nil)
	v := aliceVault
	v.TraderKey = bob.pub
	wantErr(t, w.Watch(v), ErrWatched)
	v.TraderKey = clearing.pub
	wantErr(t, w.Watch(v), ErrConfig)
	v.TraderKey = [32]byte{}
	wantErr(t, w.Watch(v), ErrZeroKey)
	if (SchnorrCosig{}).VerifyCosig(alice.pub, clearing.pub, id(1), [64]byte{}, [64]byte{}) {
		t.Fatal("no verifier, yet verified")
	}
	// Re-watching the same epoch must not lose its state.
	_, err = w.PutCheckpoint(checkpoint(t, alice, domain(), atSeq(3)))
	wantErr(t, err, nil)
	wantErr(t, w.Watch(aliceVault), nil)
	if c, ok := w.Latest(id(1), 4); !ok || c.StateSeq != 3 {
		t.Fatal("lost the checkpoint")
	}
	w.Unwatch(id(1), 4)
	w.Unwatch(id(1), 4)
	if _, ok := w.Latest(id(1), 4); ok || len(w.vaults) != 0 {
		t.Fatal("still watched")
	}
	_, err = w.ObserveL1Event(L1Event{Kind: InitiateExit, VaultID: id(1), Epoch: 4})
	wantErr(t, err, ErrUnwatched)
}

func TestCheckpoints(t *testing.T) {
	w := newTower(t)
	good := checkpoint(t, alice, domain(), atSeq(5))
	otherEpoch := domain()
	otherEpoch.Epoch = 5
	otherVault := domain()
	otherVault.VaultID = id(2)
	otherChain := domain()
	otherChain.Genesis = id(3)
	relabel := func(d perpmath.Domain) Checkpoint { // a real co-signature, moved here
		c := checkpoint(t, alice, d, atSeq(6))
		c.VaultID, c.FundingEpoch = id(1), 4
		return c
	}
	change := func(f func(*Checkpoint)) Checkpoint {
		c := good.clone()
		f(&c)
		return c
	}
	for name, c := range map[string]struct {
		c    Checkpoint
		want error
	}{
		"raised sequence":    {change(func(c *Checkpoint) { c.StateSeq = 1000 }), ErrCheckpoint},
		"raised both":        {change(func(c *Checkpoint) { c.StateSeq, c.State.Seq = 1000, 1000 }), ErrCheckpoint},
		"other time":         {change(func(c *Checkpoint) { c.StateTimeS++ }), ErrCheckpoint},
		"other digest":       {change(func(c *Checkpoint) { c.StateDigest[0] ^= 1 }), ErrCheckpoint},
		"no funding":         {change(func(c *Checkpoint) { c.State.Positions[0].EntryFunding = nil }), ErrCheckpoint},
		"bad trader sig":     {change(func(c *Checkpoint) { c.SigT = flip(c.SigT) }), ErrSignature},
		"bad clearing sig":   {change(func(c *Checkpoint) { c.SigL = flip(c.SigL) }), ErrSignature},
		"swapped sigs":       {change(func(c *Checkpoint) { c.SigT, c.SigL = c.SigL, c.SigT }), ErrSignature},
		"other trader":       {checkpoint(t, bob, domain(), atSeq(5)), ErrSignature},
		"of another epoch":   {relabel(otherEpoch), ErrCheckpoint},
		"of another vault":   {relabel(otherVault), ErrCheckpoint},
		"of another chain":   {relabel(otherChain), ErrCheckpoint},
		"unwatched epoch":    {checkpoint(t, alice, otherEpoch, atSeq(5)), ErrEpoch},
		"unwatched vault":    {checkpoint(t, alice, otherVault, atSeq(5)), ErrUnwatched},
		"invalid state time": {change(func(c *Checkpoint) { c.State.Time = 1 }), ErrCheckpoint},
	} {
		if _, err := w.PutCheckpoint(c.c); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	if _, ok := w.Latest(id(1), 4); ok {
		t.Fatal("kept a forgery")
	}
	// Sequence 0 is a state like any other.
	_, err := w.PutCheckpoint(checkpoint(t, alice, domain(), atSeq(0)))
	wantErr(t, err, nil)
	_, err = w.PutCheckpoint(good)
	wantErr(t, err, nil)
	for _, k := range []uint64{0, 4, 5} {
		_, err = w.PutCheckpoint(checkpoint(t, alice, domain(), atSeq(k)))
		wantErr(t, err, ErrStaleSeq)
	}
	// What the caller holds does not alias what the tower keeps.
	good.State.Aux[0].Balance = 0
	good.State.Positions[0].EntryFunding.SetInt64(0)
	c, _ := w.Latest(id(1), 4)
	c.State.Positions[0].EntryFunding.SetInt64(1)
	c, _ = w.Latest(id(1), 4)
	if got, err := c.State.Commitment(domain()); err != nil || got != c.StateDigest {
		t.Fatal("stored state changed")
	}
}

func TestChallenges(t *testing.T) {
	w := newTower(t)
	observe := func(kind EventKind, k, hop uint64) *ChallengeAction {
		t.Helper()
		a, err := w.ObserveL1Event(L1Event{Kind: kind, VaultID: id(1), Epoch: 4, StateSeq: k, Hop: hop})
		wantErr(t, err, nil)
		return a
	}
	want := func(a *ChallengeAction, k, hop, bond uint64) {
		t.Helper()
		if a == nil {
			t.Fatal("no challenge")
		}
		if a.VaultID != id(1) || a.Epoch != 4 || a.WinningK != k || a.NextHop != hop || a.RequiredBondUSDCents != bond {
			t.Fatalf("%d at hop %d for %d cents", a.WinningK, a.NextHop, a.RequiredBondUSDCents)
		}
		if a.Evidence.StateSeq != k || !verifyBIP340(alice.pub, a.Evidence.StateDigest, a.Evidence.SigT) ||
			!verifyBIP340(clearing.pub, a.Evidence.StateDigest, a.Evidence.SigL) {
			t.Fatal("evidence does not prove the winning state")
		}
	}
	none := func(a *ChallengeAction) {
		t.Helper()
		if a != nil {
			t.Fatalf("unexpected challenge %d at hop %d", a.WinningK, a.NextHop)
		}
	}
	put := func(k uint64) *ChallengeAction {
		t.Helper()
		a, err := w.PutCheckpoint(checkpoint(t, alice, domain(), atSeq(k)))
		wantErr(t, err, nil)
		return a
	}
	none(observe(InitiateExit, 3, 0)) // nothing to answer with yet
	want(put(10), 10, 1, 0)           // now there is
	none(observe(InitiateExit, 3, 0))
	none(observe(InitiateExit, 10, 0))
	none(observe(InitiateLiquidation, 11, 0))
	want(observe(InitiateLiquidation, 9, 0), 10, 1, 0)
	for _, c := range [][2]uint64{{1, 1000}, {2, 2000}, {14, 8192000}, {15, 16384000}, {16, 16384000}, {17, 16384000}, {100, 16384000}} {
		want(observe(ChallengeHigherState, 4, c[0]), 10, c[0]+1, c[1]) // same state, higher hop
		none(observe(ChallengeHigherState, 4, c[0]))
	}
	want(observe(ChallengeHigherState, 4, math.MaxUint64-1), 10, math.MaxUint64, 16384000)
}

func TestLaterCheckpointReopensChallenge(t *testing.T) {
	w := newTower(t)
	put := func(k uint64) *ChallengeAction {
		t.Helper()
		a, err := w.PutCheckpoint(checkpoint(t, alice, domain(), atSeq(k)))
		wantErr(t, err, nil)
		return a
	}
	ev := L1Event{Kind: ChallengeHigherState, VaultID: id(1), Epoch: 4, StateSeq: 5, Hop: 1}
	if put(5) != nil {
		t.Fatal("challenge without a contest")
	}
	a, err := w.ObserveL1Event(ev)
	if a != nil || err != nil {
		t.Fatal(a, err)
	}
	if a = put(6); a == nil || a.WinningK != 6 || a.NextHop != 2 || a.RequiredBondUSDCents != 1000 {
		t.Fatalf("%+v", a)
	}
	if a, _ = w.ObserveL1Event(ev); a != nil {
		t.Fatal("repeated")
	}
	if a = put(8); a == nil || a.WinningK != 8 || a.NextHop != 2 {
		t.Fatalf("%+v", a)
	}
}

func TestMalformedEvents(t *testing.T) {
	w := newTower(t)
	for _, c := range []struct {
		ev   L1Event
		want error
	}{
		{L1Event{VaultID: id(1), Epoch: 4}, ErrEvent},
		{L1Event{Kind: 4, VaultID: id(1), Epoch: 4}, ErrEvent},
		{L1Event{Kind: InitiateExit, VaultID: id(1), Epoch: 4, Hop: 1}, ErrEvent},
		{L1Event{Kind: InitiateLiquidation, VaultID: id(1), Epoch: 4, Hop: 1}, ErrEvent},
		{L1Event{Kind: ChallengeHigherState, VaultID: id(1), Epoch: 4}, ErrEvent},
		{L1Event{Kind: ChallengeHigherState, VaultID: id(1), Epoch: 4, Hop: math.MaxUint64}, ErrEvent},
		{L1Event{Kind: InitiateExit, VaultID: id(1), Epoch: 3}, ErrEpoch},
		{L1Event{Kind: InitiateExit, VaultID: id(7), Epoch: 4}, ErrUnwatched},
	} {
		_, err := w.ObserveL1Event(c.ev)
		wantErr(t, err, c.want)
	}
}

func TestEpochsAreIndependent(t *testing.T) {
	w := newTower(t)
	next := aliceVault
	next.Epoch = 5
	wantErr(t, w.Watch(next), nil)
	d := domain()
	d.Epoch = 5
	_, err := w.PutCheckpoint(checkpoint(t, alice, domain(), atSeq(9)))
	wantErr(t, err, nil)
	_, err = w.PutCheckpoint(checkpoint(t, alice, d, atSeq(2)))
	wantErr(t, err, nil)
	a, err := w.ObserveL1Event(L1Event{Kind: InitiateExit, VaultID: id(1), Epoch: 5, StateSeq: 2})
	if a != nil || err != nil {
		t.Fatal("epoch 4 state used in epoch 5")
	}
	a, err = w.ObserveL1Event(L1Event{Kind: InitiateExit, VaultID: id(1), Epoch: 4, StateSeq: 2})
	if err != nil || a == nil || a.Epoch != 4 || a.WinningK != 9 {
		t.Fatalf("%+v %v", a, err)
	}
	w.Unwatch(id(1), 4)
	if c, ok := w.Latest(id(1), 5); !ok || c.StateSeq != 2 {
		t.Fatal("epoch 5 went with epoch 4")
	}
}

// The epoch may change hands while a signature is being checked.
func TestUnwatchDuringVerification(t *testing.T) {
	c := checkpoint(t, alice, domain(), atSeq(5))
	for _, step := range []struct {
		during func(*Watchtower)
		want   error
	}{
		{func(w *Watchtower) { w.Unwatch(id(1), 4) }, ErrUnwatched},
		{func(w *Watchtower) {
			w.Unwatch(id(1), 4)
			v := aliceVault
			v.TraderKey = bob.pub
			if err := w.Watch(v); err != nil {
				t.Error(err)
			}
		}, ErrUnwatched},
	} {
		var w *Watchtower
		var once sync.Once
		w, err := NewWatchtower(testGenesis, SchnorrCosig{relaymesh.VerifierFunc(func(p, d [32]byte, s [64]byte) bool {
			once.Do(func() { step.during(w) })
			return verifyBIP340(p, d, s)
		})})
		wantErr(t, err, nil)
		wantErr(t, w.Watch(aliceVault), nil)
		_, err = w.PutCheckpoint(c)
		wantErr(t, err, step.want)
		if _, ok := w.Latest(id(1), 4); ok {
			t.Fatal("stored under other keys")
		}
	}
}

func TestConcurrentWatchtower(t *testing.T) {
	w := newTower(t)
	const top = 24
	var wg sync.WaitGroup
	var mu sync.Mutex
	got := map[[2]uint64]int{}
	record := func(a *ChallengeAction) {
		if a != nil {
			mu.Lock()
			got[[2]uint64{a.WinningK, a.NextHop}]++
			mu.Unlock()
		}
	}
	for k := uint64(1); k <= top; k++ {
		c := checkpoint(t, alice, domain(), atSeq(k))
		wg.Add(2)
		go func() {
			defer wg.Done()
			a, err := w.PutCheckpoint(c)
			if err != nil && !errors.Is(err, ErrStaleSeq) {
				t.Error(err)
			}
			record(a)
		}()
		go func() {
			defer wg.Done()
			a, err := w.ObserveL1Event(L1Event{Kind: InitiateExit, VaultID: id(1), Epoch: 4})
			if err != nil {
				t.Error(err)
			}
			record(a)
			w.Latest(id(1), 4)
		}()
	}
	wg.Wait()
	if c, ok := w.Latest(id(1), 4); !ok || c.StateSeq != top {
		t.Fatalf("kept %d", c.StateSeq)
	}
	if got[[2]uint64{top, 1}] != 1 {
		t.Fatal("the highest state was not sent exactly once")
	}
	for k, n := range got {
		if n != 1 {
			t.Fatalf("challenge %v sent %d times", k, n)
		}
	}
}

// A quote crosses the mesh, two traders settle ETH-BTC on it, and a watchtower
// answers every attempt to exit on the state from before the trade.
func TestEndToEnd(t *testing.T) {
	oracle := feeds()
	mesh, err := relaymesh.NewStore(relaymesh.StoreConfig{Policy: relaymesh.Policy{Genesis: testGenesis, Verifier: realVerifier}})
	wantErr(t, err, nil)
	gossip := func(topic relaymesh.Topic, slot [32]byte, s signer, expires uint64, payload []byte) []byte {
		e := &relaymesh.Envelope{Topic: topic, Kind: relaymesh.KindOffer, MakerPubkey: s.pub, OfferID: slot,
			Nonce: 1, Timestamp: testNow, ExpiresAtUnix: expires, Payload: payload}
		e.Signature = s.sign(t, e.SigningDigest())
		_, err := mesh.Put(e, testNow)
		wantErr(t, err, nil)
		return mesh.Snapshot(topic, testNow)[0].Payload
	}
	book := newBook(t, 0, 0)
	offer := signOffer(t, clearing, baseOffer())
	offer, err = DecodeOffer(gossip(MakersTopic(testGenesis), id(1), clearing, offer.ExpiresAt, offer.Encode()))
	wantErr(t, err, nil)
	wantErr(t, book.PutOffer(offer, testNow), nil)
	quote := baseQuote()
	quote.PricedInBTC, quote.Side, quote.PriceE8 = true, Ask, 5_000_000 // 0.05 BTC
	quote = signQuote(t, bob, quote)
	topic, err := QuotesTopic(testGenesis, quote.MarketID)
	wantErr(t, err, nil)
	quote, err = DecodeQuote(gossip(topic, quote.QuoteID, bob, quote.ExpiresAt, quote.Encode()))
	wantErr(t, err, nil)
	wantErr(t, book.PutQuote(quote, oracle, testNow), nil)

	// Alice takes it. One ETH at 0.05 BTC and BTC at $60000 is $3000.
	snap := book.Snapshot(testNow)
	best := snap.Markets[0].Asks[0]
	btc := oracle.Feeds[0].Mark
	price := new(big.Int).Mul(big.NewInt(best.PriceE8), big.NewInt(btc))
	price.Div(price, big.NewInt(usd))
	fills, err := perpmath.CrossEntry(perpmath.Fill{MarketID: int(best.MarketID), Delta: best.SizeAtoms, Price: price.Int64(), Role: perpmath.Taker}, btc, perpmath.Taker)
	wantErr(t, err, nil)
	if fills[1].Delta != -best.PriceE8 {
		t.Fatalf("hedge of %d sat", fills[1].Delta)
	}
	secret, point := newSecret("end to end")
	terms := cross(t, point, best.MarketID, fills...)
	if terms.A.Vault.FeeBPS != int64(snap.Offers[0].FeeBPS) {
		t.Fatal("vault is not on the offered fee tier")
	}

	// Both vaults start out replicated.
	tower := newTower(t)
	wantErr(t, tower.Watch(VaultEpoch{VaultID: id(2), Epoch: 4, TraderKey: bob.pub, ClearKey: clearing.pub}), nil)
	replicate := func(s signer, v perpmath.Vault, st perpmath.VaultState, sigT [64]byte) {
		c := checkpoint(t, s, v.Domain, st)
		c.SigT = sigT
		a, err := tower.PutCheckpoint(c)
		if a != nil || err != nil {
			t.Fatal(a, err)
		}
	}
	for _, l := range []struct {
		s   signer
		leg Leg
	}{{alice, terms.A}, {bob, terms.B}} {
		d, err := l.leg.Prev.Commitment(l.leg.Vault.Domain)
		wantErr(t, err, nil)
		replicate(l.s, l.leg.Vault, l.leg.Prev, l.s.sign(t, d))
	}

	session, err := NewCrossSession(terms, oracle, curveOps{}, testNow)
	wantErr(t, err, nil)
	digestA, _ := session.Digests()
	adaptorA, err := alice.adaptor(digestA, point)
	wantErr(t, err, nil)
	wantErr(t, session.LockLegA(adaptorA, testNow), nil)
	wantErr(t, session.LockLegB(bob.adaptor, testNow), nil)
	sigA, err := curveOps{}.Adapt(adaptorA, secret)
	wantErr(t, err, nil)
	sigB, err := session.Settle(sigA, testNow+1)
	wantErr(t, err, nil)
	if fees := terms.A.Next.Fees + terms.B.Next.Fees; fees != 600_000 {
		t.Fatalf("fees of %d atoms", fees)
	}
	replicate(alice, terms.A.Vault, terms.A.Next, sigA)
	replicate(bob, terms.B.Vault, terms.B.Next, sigB)

	for _, vault := range []byte{1, 2} {
		for hop, bond := range map[uint64]uint64{0: 0, 1: 1000, 2: 2000, 16: 16384000, 17: 16384000, 100: 16384000} {
			ev := L1Event{Kind: ChallengeHigherState, VaultID: id(vault), Epoch: 4, Hop: hop}
			if hop == 0 {
				ev.Kind = InitiateExit
			}
			a, err := tower.ObserveL1Event(ev)
			wantErr(t, err, nil)
			if a == nil || a.VaultID != id(vault) || a.WinningK != 1 || a.NextHop != hop+1 || a.RequiredBondUSDCents != bond {
				t.Fatalf("hop %d: %+v", hop, a)
			}
			if a, _ = tower.ObserveL1Event(ev); a != nil {
				t.Fatal("repeated")
			}
		}
		a, err := tower.ObserveL1Event(L1Event{Kind: ChallengeHigherState, VaultID: id(vault), Epoch: 4, StateSeq: 1, Hop: 101})
		if a != nil || err != nil {
			t.Fatal("challenged the winning state")
		}
	}
}

// Source rules.

func TestSourceRules(t *testing.T) {
	names, err := filepath.Glob("*.go")
	wantErr(t, err, nil)
	if len(names) < 4 {
		t.Fatalf("found only %v", names)
	}
	for _, name := range names {
		src, err := ioutil.ReadFile(name)
		wantErr(t, err, nil)
		for _, banned := range []string{"\u2013", "\u2014", "nat" + "ive"} {
			if strings.Contains(strings.ToLower(string(src)), banned) {
				t.Errorf("%s contains %q", name, banned)
			}
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
		wantErr(t, err, nil)
		ast.Inspect(f, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.BasicLit:
				if n.Kind == token.FLOAT || n.Kind == token.IMAG {
					t.Errorf("%s: %s", name, n.Value)
				}
			case *ast.Ident:
				switch n.Name {
				case "float32", "float64", "complex64", "complex128", "Float", "Float32", "Float64", "NewFloat", "SetFloat64":
					t.Errorf("%s: %s", name, n.Name)
				}
			}
			return true
		})
	}
}
