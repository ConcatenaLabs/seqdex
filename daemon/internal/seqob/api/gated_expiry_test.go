package api

import (
	"bytes"
	"encoding/hex"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offerstore"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/session"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/validator"
)

func signedGatedOffer(t *testing.T, priv *btcec.PrivateKey, id string, now time.Time, gatedExpiry uint32, expiresAt uint64) *seqobv1.Offer {
	t.Helper()
	a := strings.Repeat("01", 31) + "ff"
	b := strings.Repeat("02", 31) + "ee"
	o := &seqobv1.Offer{
		SchemaVersion: 1,
		OfferId:       id,
		MakerPubkey:   hex.EncodeToString(priv.PubKey().SerializeCompressed()),
		Pair:          &seqobv1.AssetPair{BaseAsset: a, QuoteAsset: b},
		TradeDir:      seqobv1.TradeDir_TRADE_DIR_SELL,
		OfferAsset:    a,
		WantAsset:     b,
		OfferAmount:   100,
		WantAmount:    45,
		BaseAmount:    100,
		CreatedAtUnix: uint64(now.Unix()),
		ExpiresAtUnix: expiresAt,
		Settlement: &seqobv1.Offer_GatedOrder{GatedOrder: &seqobv1.GatedOrderTerms{
			CovenantTxid:     strings.Repeat("ab", 32),
			AssetA:           "ff" + strings.Repeat("01", 31),
			AssetB:           "ee" + strings.Repeat("02", 31),
			RateNum:          45,
			RateDen:          100,
			MinLot:           1,
			MakerProg:        bytes.Repeat([]byte{0xc3}, 32),
			MakerProgVer:     1,
			Expiry:           gatedExpiry,
			PolicyX:          bytes.Repeat([]byte{0x02}, 32),
			MakerEnclaveProg: bytes.Repeat([]byte{0xe5}, 32),
			PolicyServer:     "https://policy.example/openamp",
			MakerAid:         strings.Repeat("aa", 20),
		}},
	}
	if err := offer.SignOffer(o, priv); err != nil {
		t.Fatal(err)
	}
	return o
}

// Takers must stop seeing a gated order on REST orderbook and markets endpoints
// as soon as its gated delist time passes, even before the periodic expiry
// sweep has run, and POST /v1/offers must reject gated listings whose
// expires_at_unix extends past the gated delist margin.
func TestGatedOrderFilteredAtReadTimeAndRejectedWhenOutlivingExpiry(t *testing.T) {
	now := time.Unix(1750000000, 0)
	clock := func() time.Time { return now }

	store := offerstore.New(clock)
	vcfg := validator.DefaultConfig()
	vcfg.Now = clock
	v := validator.New(vcfg, nil)
	srv := New(store, v, session.NewRouter(session.Options{}), nil)
	srv.nowFn = clock
	h := srv.Handler()

	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	gatedExpiry := uint32(now.Unix() + 600)
	delistAt := uint64(offer.GatedDelistAt(&seqobv1.GatedOrderTerms{Expiry: gatedExpiry}))

	// 1. Refuse a gated offer whose expires_at_unix is later than expiry - margin.
	bad := signedGatedOffer(t, priv, "bad-gated", now, gatedExpiry, delistAt+1)
	rawBad, _ := jsonMarshal.Marshal(bad)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/offers", bytes.NewReader(rawBad)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for gated offer outliving expiry, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Admit a valid gated offer whose expires_at_unix <= expiry - margin.
	good := signedGatedOffer(t, priv, "good-gated", now, gatedExpiry, delistAt)
	rawGood, _ := jsonMarshal.Marshal(good)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/offers", bytes.NewReader(rawGood)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid gated offer, got %d: %s", rec.Code, rec.Body.String())
	}

	pairPath := "/v1/market/" + good.GetPair().GetBaseAsset() + "/" + good.GetPair().GetQuoteAsset() + "/orderbook"

	// Before delist time: visible in both orderbook and markets.
	now = time.Unix(int64(delistAt)-1, 0)
	var book seqobv1.PublicBook
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, pairPath, nil))
	if err := jsonUnmarshal.Unmarshal(rec.Body.Bytes(), &book); err != nil {
		t.Fatal(err)
	}
	if len(book.GetOffers()) != 1 {
		t.Fatalf("before delist: got %d offers, want 1", len(book.GetOffers()))
	}
	if ms := srv.markets(); len(ms) != 1 || ms[0].GetNOrders() != 1 {
		t.Fatalf("before delist: markets = %+v, want 1 market with 1 order", ms)
	}

	// At delist time (BEFORE SweepExpired runs): hidden immediately from both
	// orderbook and markets.
	now = time.Unix(int64(delistAt), 0)
	book.Reset()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, pairPath, nil))
	if err := jsonUnmarshal.Unmarshal(rec.Body.Bytes(), &book); err != nil {
		t.Fatal(err)
	}
	if len(book.GetOffers()) != 0 {
		t.Fatalf("at delist (pre-sweep): got %d offers, want 0", len(book.GetOffers()))
	}
	if ms := srv.markets(); len(ms) != 0 {
		t.Fatalf("at delist (pre-sweep): markets = %+v, want 0", ms)
	}

	// SweepExpired then removes it from the backing store cleanly.
	if n := store.SweepExpired(); n != 1 {
		t.Fatalf("SweepExpired = %d, want 1", n)
	}
}

// POST /v1/lift (and WS openLift) must refuse a gated order and direct the
// taker to the order's policy server fill endpoint without opening a session.
func TestLiftRefusesGatedOrder(t *testing.T) {
	now := time.Unix(1750000000, 0)
	clock := func() time.Time { return now }

	store := offerstore.New(clock)
	vcfg := validator.DefaultConfig()
	vcfg.Now = clock
	v := validator.New(vcfg, nil)
	router := session.NewRouter(session.Options{})
	var opened int
	router.SetNotifyMaker(func(*session.Session) { opened++ })
	srv := New(store, v, router, nil)
	srv.nowFn = clock
	h := srv.Handler()

	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	gatedExpiry := uint32(now.Unix() + 600)
	delistAt := uint64(offer.GatedDelistAt(&seqobv1.GatedOrderTerms{Expiry: gatedExpiry}))
	good := signedGatedOffer(t, priv, "gated-no-lift", now, gatedExpiry, delistAt)
	good.GetGatedOrder().PolicyServer = "https://policy.example/openamp/"
	if err := offer.SignOffer(good, priv); err != nil {
		t.Fatal(err)
	}
	rawGood, err := jsonMarshal.Marshal(good)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/offers", bytes.NewReader(rawGood)))
	if rec.Code != http.StatusOK {
		t.Fatalf("admit gated offer: %d %s", rec.Code, rec.Body.String())
	}

	takerKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	sl := &seqobv1.StartLift{
		OfferId:            good.GetOfferId(),
		MakerPubkey:        good.GetMakerPubkey(),
		TakeAmount:         50,
		TakerSessionPubkey: takerKey.PubKey().SerializeCompressed(),
	}
	rawLift, err := jsonMarshal.Marshal(sl)
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/lift", bytes.NewReader(rawLift)))
	if rec.Code != http.StatusConflict {
		t.Fatalf("POST /v1/lift on gated order: got %d (%s), want 409", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "https://policy.example/openamp/v1/cosign") {
		t.Fatalf("POST /v1/lift body = %q, want policy server /v1/cosign hint", rec.Body.String())
	}
	if sess, err := srv.openLift(sl); err == nil || sess != nil || !strings.Contains(err.Error(), "https://policy.example/openamp/v1/cosign") {
		t.Fatalf("openLift on gated order = (sess=%+v, err=%v), want /v1/cosign refusal", sess, err)
	}
	if opened != 0 {
		t.Fatalf("router opened %d session(s), want 0", opened)
	}
}

func TestGatedPostDelistClock(t *testing.T) {
	now := time.Unix(1750000000, 0)
	clock := func() time.Time { return now }
	key, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	expiry := uint32(now.Unix() + 600)
	delist := offer.GatedDelistAt(&seqobv1.GatedOrderTerms{Expiry: expiry})
	o := signedGatedOffer(t, key, "clock-gated", now, expiry, uint64(delist))
	raw, err := jsonMarshal.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name      string
		wall, mtp int64
		want      int
	}{
		{"at median cutoff", delist - 300, delist, http.StatusBadRequest},
		{"past median cutoff", delist - 300, delist + 1, http.StatusBadRequest},
		{"before both cutoffs", delist - 300, delist - 1, http.StatusOK},
		{"wall ahead", delist, delist - 300, http.StatusBadRequest},
		{"unknown median before cutoff", delist - 300, 0, http.StatusOK},
		{"unknown median at cutoff", delist, 0, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now = time.Unix(tc.wall, 0)
			cfg := validator.DefaultConfig()
			cfg.Now = clock
			srv := New(offerstore.New(clock), validator.New(cfg, nil), session.NewRouter(session.Options{}), nil)
			srv.nowFn = clock
			srv.SetMedianTimePast(tc.mtp)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/offers", bytes.NewReader(raw)))
			if rec.Code != tc.want {
				t.Fatalf("post got %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
			if tc.want == http.StatusOK {
				if len(srv.markets()) != 1 {
					t.Fatal("missing live gated order")
				}
				srv.SetMedianTimePast(delist)
			}
			if len(srv.markets()) != 0 {
				t.Fatal("delisted gated order visible")
			}
		})
	}
}

func TestClockBehindMedianTimeWarning(t *testing.T) {
	now := time.Unix(1750000000, 0)
	clock := func() time.Time { return now }
	var buf bytes.Buffer
	srv := New(offerstore.New(clock), validator.New(validator.DefaultConfig(), nil), session.NewRouter(session.Options{}), log.New(&buf, "", 0))
	srv.nowFn = clock
	srv.SetMedianTimePast(0)
	srv.SetMedianTimePast(now.Unix() - 1)
	srv.SetMedianTimePast(now.Unix())
	if buf.Len() != 0 {
		t.Fatalf("unexpected warning: %s", buf.String())
	}
	for i := 0; i < 300; i++ {
		srv.SetMedianTimePast(now.Unix() + 90)
		now = now.Add(time.Second)
	}
	if strings.Count(buf.String(), "behind chain tip MTP") != 1 {
		t.Fatalf("want one warning over five minutes: %s", buf.String())
	}
	srv.SetMedianTimePast(now.Unix() + 90)
	if strings.Count(buf.String(), "behind chain tip MTP") != 2 {
		t.Fatalf("missing repeat warning: %s", buf.String())
	}
}
