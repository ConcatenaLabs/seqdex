package api

import (
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/proto"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offerstore"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/session"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/validator"
)

func newServerWithHandle(t *testing.T) (*httptest.Server, *Server, *offerstore.Store) {
	t.Helper()
	store := offerstore.New(nil)
	v := validator.New(validator.DefaultConfig(), nil)
	router := session.NewRouter(session.Options{Deadline: time.Minute})
	srv := New(store, v, router, nil)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, srv, store
}

func mkSignedCrossOffer(t *testing.T, k *btcec.PrivateKey, id string) *seqobv1.Offer {
	t.Helper()
	pubHex := hex.EncodeToString(k.PubKey().SerializeCompressed())
	o := &seqobv1.Offer{
		OfferId:       id,
		SchemaVersion: 1,
		Pair:          &seqobv1.AssetPair{BaseAsset: "gold", QuoteAsset: offer.BTCSentinel},
		TradeDir:      seqobv1.TradeDir_TRADE_DIR_SELL,
		BaseAmount:    100,
		OfferAmount:   100,
		OfferAsset:    "gold",
		WantAmount:    5000,
		WantAsset:     offer.BTCSentinel,
		AllowPartial:  true,
		CreatedAtUnix: uint64(time.Now().Unix()),
		ExpiresAtUnix: uint64(time.Now().Add(time.Hour).Unix()),
		Settlement: &seqobv1.Offer_CrossChain{CrossChain: &seqobv1.CrossChainTerms{
			BtcSentinel:      offer.BTCSentinel,
			MakerClaimPub:    pubHex,
			MakerRefundPub:   pubHex,
			MakerLegLocktime: 36,
			MakerRecvAddress: "addr",
			Direction:        0,
		}},
	}
	if err := offer.SignOffer(o, k); err != nil {
		t.Fatal(err)
	}
	return o
}

// wsInbox pumps inbound From frames from c into a buffered channel without ever
// setting a short read deadline on gorilla/websocket (a read timeout in gorilla
// permanently poisons the connection for subsequent reads).
func wsInbox(t *testing.T, c *websocket.Conn) <-chan *seqobv1.From {
	t.Helper()
	ch := make(chan *seqobv1.From, 16)
	go func() {
		defer close(ch)
		for {
			_, data, err := c.ReadMessage()
			if err != nil {
				return
			}
			var from seqobv1.From
			if err := jsonUnmarshal.Unmarshal(data, &from); err != nil {
				continue
			}
			ch <- &from
		}
	}()
	return ch
}

func readInbox(t *testing.T, ch <-chan *seqobv1.From) *seqobv1.From {
	t.Helper()
	select {
	case f, ok := <-ch:
		if !ok {
			t.Fatal("ws inbox closed unexpectedly")
		}
		return f
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ws frame")
		return nil
	}
}

func waitForRouting(t *testing.T, description string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", description)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func expectNoInboxFrame(t *testing.T, ch <-chan *seqobv1.From, wait time.Duration) {
	t.Helper()
	select {
	case f, ok := <-ch:
		if ok {
			t.Fatalf("expected no frame within %v, but received: %+v", wait, f)
		}
	case <-time.After(wait):
	}
}

// Two maker processes sharing one maker_pubkey serve distinct offers A and B concurrently.
// Lifts of A must route to Process A and lifts of B must route to Process B, with E2E
// courier frames delivered to the matching process and zero cross-talk.
func TestMultiProcessSameKeyConcurrentOfferRouting(t *testing.T) {
	ts, _, _ := newServerWithHandle(t)
	mk := key(t)
	offerA := mkSignedOffer(t, mk, "offer-a")
	offerB := mkSignedOffer(t, mk, "offer-b")

	procA := dialWS(t, ts)
	defer procA.Close()
	inA := wsInbox(t, procA)
	sendTo(t, procA, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: offerA}})
	if st := readInbox(t, inA).GetOrderStatus(); st == nil || st.GetOfferId() != "offer-a" {
		t.Fatalf("procA submit ack = %+v", st)
	}

	// Process B connects second under the SAME maker_pubkey.
	procB := dialWS(t, ts)
	defer procB.Close()
	inB := wsInbox(t, procB)
	sendTo(t, procB, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: offerB}})
	if st := readInbox(t, inB).GetOrderStatus(); st == nil || st.GetOfferId() != "offer-b" {
		t.Fatalf("procB submit ack = %+v", st)
	}

	// Taker 1 lifts Offer A (posted by Process A, which connected first).
	tk1 := key(t)
	taker1 := dialWS(t, ts)
	defer taker1.Close()
	sendTo(t, taker1, &seqobv1.To{Msg: &seqobv1.To_StartLift{StartLift: &seqobv1.StartLift{
		OfferId: "offer-a", MakerPubkey: offerA.GetMakerPubkey(), TakeAmount: 40,
		TakerSessionPubkey: tk1.PubKey().SerializeCompressed(),
	}}})
	la1 := readFrom(t, taker1).GetLiftAccepted()
	if la1 == nil {
		t.Fatal("taker1 lift of offer-a was not accepted")
	}

	// Process A MUST receive LiftRequested for offer-a (NOT Process B).
	lrA := readInbox(t, inA).GetLiftRequested()
	if lrA == nil || lrA.GetOfferId() != "offer-a" || lrA.GetSessionId() != la1.GetSessionId() {
		t.Fatalf("procA expected lift_requested for offer-a, got %+v", lrA)
	}
	expectNoInboxFrame(t, inB, 100*time.Millisecond)

	// Concurrently, Taker 2 lifts Offer B.
	tk2 := key(t)
	taker2 := dialWS(t, ts)
	defer taker2.Close()
	sendTo(t, taker2, &seqobv1.To{Msg: &seqobv1.To_StartLift{StartLift: &seqobv1.StartLift{
		OfferId: "offer-b", MakerPubkey: offerB.GetMakerPubkey(), TakeAmount: 60,
		TakerSessionPubkey: tk2.PubKey().SerializeCompressed(),
	}}})
	la2 := readFrom(t, taker2).GetLiftAccepted()
	if la2 == nil {
		t.Fatal("taker2 lift of offer-b was not accepted")
	}

	// Process B MUST receive LiftRequested for offer-b (NOT Process A).
	lrB := readInbox(t, inB).GetLiftRequested()
	if lrB == nil || lrB.GetOfferId() != "offer-b" || lrB.GetSessionId() != la2.GetSessionId() {
		t.Fatalf("procB expected lift_requested for offer-b, got %+v", lrB)
	}
	expectNoInboxFrame(t, inA, 100*time.Millisecond)

	// Courier frames in both concurrent sessions route to their respective makers and takers.
	sendTo(t, taker1, &seqobv1.To{Msg: &seqobv1.To_SwapMsg{SwapMsg: &seqobv1.SwapMsg{
		SessionId: la1.GetSessionId(), Ciphertext: []byte("for-proc-a"),
	}}})
	sendTo(t, taker2, &seqobv1.To{Msg: &seqobv1.To_SwapMsg{SwapMsg: &seqobv1.SwapMsg{
		SessionId: la2.GetSessionId(), Ciphertext: []byte("for-proc-b"),
	}}})
	if sm := readInbox(t, inA).GetSwapMsg(); sm == nil || string(sm.GetCiphertext()) != "for-proc-a" {
		t.Fatalf("procA courier frame = %+v", sm)
	}
	if sm := readInbox(t, inB).GetSwapMsg(); sm == nil || string(sm.GetCiphertext()) != "for-proc-b" {
		t.Fatalf("procB courier frame = %+v", sm)
	}
}

// When one sibling process disconnects, the other sibling under the same maker_pubkey
// must remain connected, keep its resting offers, and continue receiving lifts. Meanwhile,
// lifts to the departed sibling's durable offer must be refused immediately rather than
// spilling onto the surviving sibling.
func TestSiblingDisconnectDoesNotStrandSurvivingMaker(t *testing.T) {
	ts, _, store := newServerWithHandle(t)
	mk := key(t)

	// Case 1: same-chain offers. Disconnecting procB must evict ONLY offer-b, leaving offer-a live.
	offerA := mkSignedOffer(t, mk, "same-a")
	offerB := mkSignedOffer(t, mk, "same-b")

	procA := dialWS(t, ts)
	defer procA.Close()
	sendTo(t, procA, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: offerA}})
	readFrom(t, procA)

	procB := dialWS(t, ts)
	sendTo(t, procB, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: offerB}})
	readFrom(t, procB)

	procB.Close()
	// Wait for procB's closeConn to evict same-b.
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, okB := store.Get(offerstore.Key{MakerPubkey: offerB.GetMakerPubkey(), OfferID: "same-b"})
		if !okB {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("departed procB's same-chain offer was not evicted")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// procA's same-chain offer must still rest and accept lifts.
	if _, okA := store.Get(offerstore.Key{MakerPubkey: offerA.GetMakerPubkey(), OfferID: "same-a"}); !okA {
		t.Fatal("surviving procA's same-chain offer was evicted when sibling procB closed")
	}
	taker := dialWS(t, ts)
	defer taker.Close()
	sendTo(t, taker, &seqobv1.To{Msg: &seqobv1.To_StartLift{StartLift: &seqobv1.StartLift{
		OfferId: "same-a", MakerPubkey: offerA.GetMakerPubkey(), TakeAmount: 10,
		TakerSessionPubkey: key(t).PubKey().SerializeCompressed(),
	}}})
	if la := readFrom(t, taker).GetLiftAccepted(); la == nil {
		t.Fatal("surviving procA was stranded when sibling procB disconnected")
	}
	if lr := readFrom(t, procA).GetLiftRequested(); lr == nil || lr.GetOfferId() != "same-a" {
		t.Fatalf("procA expected lift_requested for same-a, got %+v", lr)
	}
}

// Reconnecting Process A on a fresh socket for Offer A must replace only Offer A's route
// without disrupting Process B (Offer B), and the old Process A socket closing afterwards
// must NOT delete the new Process A socket's ownership or evict Offer A.
func TestReconnectReplacementNotDeletedByOldClose(t *testing.T) {
	ts, srv, store := newServerWithHandle(t)
	mk := key(t)
	offerA := mkSignedOffer(t, mk, "offer-a")
	offerB := mkSignedOffer(t, mk, "offer-b")

	procA1 := dialWS(t, ts)
	sendTo(t, procA1, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: offerA}})
	readFrom(t, procA1)
	oldOwner, live := srv.makerConnForOffer(offerstore.Key{MakerPubkey: offerA.GetMakerPubkey(), OfferID: "offer-a"})
	if !live {
		t.Fatal("procA1 was not registered")
	}

	procB := dialWS(t, ts)
	defer procB.Close()
	sendTo(t, procB, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: offerB}})
	readFrom(t, procB)

	// Process A reconnects on procA2 with a refreshed Offer A BEFORE procA1 closes.
	refreshedA := proto.Clone(offerA).(*seqobv1.Offer)
	refreshedA.CreatedAtUnix++
	refreshedA.ExpiresAtUnix++
	refreshedA.MakerSig = nil
	if err := offer.SignOffer(refreshedA, mk); err != nil {
		t.Fatal(err)
	}
	procA2 := dialWS(t, ts)
	defer procA2.Close()
	sendTo(t, procA2, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: refreshedA}})
	if st := readFrom(t, procA2).GetOrderStatus(); st == nil {
		t.Fatal("procA2 refresh submit was not acked")
	}

	// Now the old procA1 closes.
	procA1.Close()
	waitForRouting(t, "procA1 to unregister", func() bool {
		srv.makerConns.mu.Lock()
		defer srv.makerConns.mu.Unlock()
		_, registered := srv.makerConns.connMakers[oldOwner]
		return !registered
	})

	// Both Offer A and Offer B must still be resting.
	if _, ok := store.Get(offerstore.Key{MakerPubkey: offerA.GetMakerPubkey(), OfferID: "offer-a"}); !ok {
		t.Fatal("closing old procA1 evicted offer-a despite procA2 taking over")
	}
	if _, ok := store.Get(offerstore.Key{MakerPubkey: offerB.GetMakerPubkey(), OfferID: "offer-b"}); !ok {
		t.Fatal("closing old procA1 evicted sibling offer-b")
	}

	// Lifts of Offer A route to procA2; lifts of Offer B route to procB.
	tA := dialWS(t, ts)
	defer tA.Close()
	sendTo(t, tA, &seqobv1.To{Msg: &seqobv1.To_StartLift{StartLift: &seqobv1.StartLift{
		OfferId: "offer-a", MakerPubkey: offerA.GetMakerPubkey(), TakeAmount: 20,
		TakerSessionPubkey: key(t).PubKey().SerializeCompressed(),
	}}})
	if la := readFrom(t, tA).GetLiftAccepted(); la == nil {
		t.Fatal("lift of offer-a after procA1 close was rejected")
	}
	if lr := readFrom(t, procA2).GetLiftRequested(); lr == nil || lr.GetOfferId() != "offer-a" {
		t.Fatalf("procA2 expected lift_requested for offer-a, got %+v", lr)
	}

	tB := dialWS(t, ts)
	defer tB.Close()
	sendTo(t, tB, &seqobv1.To{Msg: &seqobv1.To_StartLift{StartLift: &seqobv1.StartLift{
		OfferId: "offer-b", MakerPubkey: offerB.GetMakerPubkey(), TakeAmount: 20,
		TakerSessionPubkey: key(t).PubKey().SerializeCompressed(),
	}}})
	if la := readFrom(t, tB).GetLiftAccepted(); la == nil {
		t.Fatal("lift of offer-b after procA1 close was rejected")
	}
	if lr := readFrom(t, procB).GetLiftRequested(); lr == nil || lr.GetOfferId() != "offer-b" {
		t.Fatalf("procB expected lift_requested for offer-b, got %+v", lr)
	}
}

// A legacy/wildcard maker that posted an offer over REST (no per-offer WS owner) and
// registered its key via WS continues receiving lifts for all its offers.
func TestLegacyWildcardFallbackForRESTPostedOffer(t *testing.T) {
	ts, _, _ := newServerWithHandle(t)
	mk := key(t)

	// Offer R posted via REST: no WS owner on record.
	offerR := mkSignedOffer(t, mk, "rest-r")
	resp := postProto(t, ts.URL+"/v1/offers", offerR)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("REST submit status = %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Single-process maker connects over WS and posts another offer W.
	offerW := mkSignedOffer(t, mk, "ws-w")
	maker := dialWS(t, ts)
	defer maker.Close()
	sendTo(t, maker, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: offerW}})
	readFrom(t, maker)

	// Lifting the REST-posted offer R falls back to the maker's live key-level connection.
	taker := dialWS(t, ts)
	defer taker.Close()
	sendTo(t, taker, &seqobv1.To{Msg: &seqobv1.To_StartLift{StartLift: &seqobv1.StartLift{
		OfferId: "rest-r", MakerPubkey: offerR.GetMakerPubkey(), TakeAmount: 25,
		TakerSessionPubkey: key(t).PubKey().SerializeCompressed(),
	}}})
	if la := readFrom(t, taker).GetLiftAccepted(); la == nil {
		t.Fatal("lift of REST-posted offer-r was not accepted")
	}
	if lr := readFrom(t, maker).GetLiftRequested(); lr == nil || lr.GetOfferId() != "rest-r" {
		t.Fatalf("wildcard maker expected lift_requested for rest-r, got %+v", lr)
	}
}

// An abandoned lift must notify the connection that owns THAT offer, not whichever
// sibling under the same maker_pubkey registered last.
func TestAbandonedLiftNotifiesOwningProcess(t *testing.T) {
	orig := takerReattachGrace.Get()
	takerReattachGrace.Set(50 * time.Millisecond)
	t.Cleanup(func() { takerReattachGrace.Set(orig) })

	ts, _, _ := newServerWithHandle(t)
	mk := key(t)
	offerA := mkSignedOffer(t, mk, "ab-a")
	offerB := mkSignedOffer(t, mk, "ab-b")

	procA := dialWS(t, ts)
	defer procA.Close()
	sendTo(t, procA, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: offerA}})
	readFrom(t, procA)

	procB := dialWS(t, ts)
	defer procB.Close()
	inB := wsInbox(t, procB)
	sendTo(t, procB, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: offerB}})
	readInbox(t, inB)

	taker := dialWS(t, ts)
	sendTo(t, taker, &seqobv1.To{Msg: &seqobv1.To_StartLift{StartLift: &seqobv1.StartLift{
		OfferId: "ab-a", MakerPubkey: offerA.GetMakerPubkey(), TakeAmount: 20,
		TakerSessionPubkey: key(t).PubKey().SerializeCompressed(),
	}}})
	lr := readFrom(t, procA).GetLiftRequested()
	if lr == nil {
		t.Fatal("procA did not receive lift_requested")
	}
	readFrom(t, taker) // lift_accepted
	taker.Close()      // abandon lift

	// procA must receive the taker-gone notice naming the session; procB must receive nothing.
	ef := readFrom(t, procA).GetError()
	if ef == nil || !strings.Contains(ef.GetMessage(), lr.GetSessionId()) {
		t.Fatalf("procA expected taker-gone error naming session %s, got %+v", lr.GetSessionId(), ef)
	}
	expectNoInboxFrame(t, inB, 100*time.Millisecond)
}

// Durable cross-chain sibling disconnect:
//   - Disconnecting procB leaves surviving procA's cross-chain offer liftable.
//   - While procB is gone (within reconnect grace), lifting procB's offer is refused
//     immediately (409) instead of misrouting onto procA.
//   - If procB reconnects before grace expires, its offer routes to procB2 and survives
//     the grace timer.
//   - Only procC's offer is evicted after grace because procC never reconnects.
func TestDurableSiblingDisconnectRefusesDeadOfferAndReclaimsOnReconnect(t *testing.T) {
	const grace = 400 * time.Millisecond
	orig := makerReconnectGrace.Get()
	makerReconnectGrace.Set(grace)
	t.Cleanup(func() { makerReconnectGrace.Set(orig) })

	ts, srv, store := newServerWithHandle(t)
	mk := key(t)
	offerA := mkSignedCrossOffer(t, mk, "cross-a")
	offerB := mkSignedCrossOffer(t, mk, "cross-b")
	offerC := mkSignedCrossOffer(t, mk, "cross-c")

	procA := dialWS(t, ts)
	defer procA.Close()
	inA := wsInbox(t, procA)
	sendTo(t, procA, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: offerA}})
	readInbox(t, inA)

	procB := dialWS(t, ts)
	sendTo(t, procB, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: offerB}})
	readFrom(t, procB)

	procC := dialWS(t, ts)
	sendTo(t, procC, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: offerC}})
	readFrom(t, procC)

	// Client Close returns before the server necessarily unregisters either maker.
	keyB := offerstore.Key{MakerPubkey: offerB.GetMakerPubkey(), OfferID: "cross-b"}
	keyC := offerstore.Key{MakerPubkey: offerC.GetMakerPubkey(), OfferID: "cross-c"}
	procB.Close()
	procC.Close()
	waitForRouting(t, "procB and procC to unregister", func() bool {
		_, liveB := srv.makerConnForOffer(keyB)
		_, liveC := srv.makerConnForOffer(keyC)
		return !liveB && !liveC
	})

	// The first lift after unregistering must be refused.
	takerCheck := dialWS(t, ts)
	defer takerCheck.Close()
	sendTo(t, takerCheck, &seqobv1.To{Msg: &seqobv1.To_StartLift{StartLift: &seqobv1.StartLift{
		OfferId: "cross-b", MakerPubkey: offerB.GetMakerPubkey(), TakeAmount: 10,
		TakerSessionPubkey: key(t).PubKey().SerializeCompressed(),
	}}})
	fr := readFrom(t, takerCheck)
	if fr.GetLiftAccepted() != nil {
		t.Fatal("lift of departed procB's offer was accepted instead of refused")
	}
	if e := fr.GetError(); e == nil || e.GetCode() != 409 || !strings.Contains(e.GetMessage(), "maker is not connected") {
		t.Fatalf("expected 409 maker is not connected for cross-b, got %+v", fr)
	}

	// procB reconnects on procB2 BEFORE grace expires and refreshes cross-b.
	refreshedB := proto.Clone(offerB).(*seqobv1.Offer)
	refreshedB.CreatedAtUnix++
	refreshedB.ExpiresAtUnix++
	refreshedB.MakerSig = nil
	if err := offer.SignOffer(refreshedB, mk); err != nil {
		t.Fatal(err)
	}
	procB2 := dialWS(t, ts)
	defer procB2.Close()
	sendTo(t, procB2, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: refreshedB}})
	if st := readFrom(t, procB2).GetOrderStatus(); st == nil {
		t.Fatal("procB2 refresh submit was not acked")
	}

	// Watch procA for a misrouted lift_requested through the end of the grace window.
	expectNoInboxFrame(t, inA, grace+50*time.Millisecond)
	waitForRouting(t, "cross-c eviction after grace", func() bool {
		_, ok := store.Get(keyC)
		return !ok
	})
	if _, ok := store.Get(offerstore.Key{MakerPubkey: offerA.GetMakerPubkey(), OfferID: "cross-a"}); !ok {
		t.Fatal("surviving procA's cross-a must remain after sibling grace eviction")
	}
	if _, ok := store.Get(keyB); !ok {
		t.Fatal("reconnected procB2's cross-b must survive old procB's grace timer")
	}

	// Lifts route to procA for cross-a and procB2 for cross-b.
	tA := dialWS(t, ts)
	defer tA.Close()
	sendTo(t, tA, &seqobv1.To{Msg: &seqobv1.To_StartLift{StartLift: &seqobv1.StartLift{
		OfferId: "cross-a", MakerPubkey: offerA.GetMakerPubkey(), TakeAmount: 10,
		TakerSessionPubkey: key(t).PubKey().SerializeCompressed(),
	}}})
	if la := readFrom(t, tA).GetLiftAccepted(); la == nil {
		t.Fatal("cross-a lift was rejected")
	}
	if lr := readInbox(t, inA).GetLiftRequested(); lr == nil || lr.GetOfferId() != "cross-a" {
		t.Fatalf("procA expected cross-a lift, got %+v", lr)
	}

	tB := dialWS(t, ts)
	defer tB.Close()
	sendTo(t, tB, &seqobv1.To{Msg: &seqobv1.To_StartLift{StartLift: &seqobv1.StartLift{
		OfferId: "cross-b", MakerPubkey: offerB.GetMakerPubkey(), TakeAmount: 10,
		TakerSessionPubkey: key(t).PubKey().SerializeCompressed(),
	}}})
	if la := readFrom(t, tB).GetLiftAccepted(); la == nil {
		t.Fatal("cross-b lift after reconnect was rejected")
	}
	if lr := readFrom(t, procB2).GetLiftRequested(); lr == nil || lr.GetOfferId() != "cross-b" {
		t.Fatalf("procB2 expected cross-b lift, got %+v", lr)
	}
}

// Per-key connection cap enforcement:
//   - Multiple connections up to the cap coexist under one maker_pubkey.
//   - Submitting additional offers on an already-registered connection does NOT consume
//     extra slots.
//   - A new connection beyond the cap is rejected (429) without polluting the book.
//   - Closing one existing connection frees a slot for a new connection.
func TestPerKeyConnectionCapEnforcement(t *testing.T) {
	ts, srv, store := newServerWithHandle(t)
	if srv.makerConns.makerCap() != defaultMaxConnsPerMaker {
		t.Fatalf("default maker cap = %d, want %d", srv.makerConns.makerCap(), defaultMaxConnsPerMaker)
	}
	srv.makerConns.maxPerMaker = 2

	mk := key(t)
	c1 := dialWS(t, ts)
	defer c1.Close()
	o1 := mkSignedOffer(t, mk, "cap-1")
	sendTo(t, c1, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: o1}})
	if st := readFrom(t, c1).GetOrderStatus(); st == nil {
		t.Fatal("c1 submit rejected")
	}

	// Same socket submitting a second offer (ladder rung) must NOT consume another slot.
	o1b := mkSignedOffer(t, mk, "cap-1b")
	sendTo(t, c1, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: o1b}})
	if st := readFrom(t, c1).GetOrderStatus(); st == nil {
		t.Fatal("c1 second offer on same socket rejected")
	}

	c2 := dialWS(t, ts)
	o2 := mkSignedOffer(t, mk, "cap-2")
	sendTo(t, c2, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: o2}})
	if st := readFrom(t, c2).GetOrderStatus(); st == nil {
		t.Fatal("c2 submit rejected")
	}

	// 3rd distinct connection exceeds maxPerMaker=2 -> 429 and offer NOT stored.
	c3 := dialWS(t, ts)
	defer c3.Close()
	o3 := mkSignedOffer(t, mk, "cap-3")
	sendTo(t, c3, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: o3}})
	if ef := readFrom(t, c3).GetError(); ef == nil || ef.GetCode() != 429 {
		t.Fatalf("expected 429 on connection cap, got %+v", ef)
	}
	if _, ok := store.Get(offerstore.Key{MakerPubkey: o3.GetMakerPubkey(), OfferID: "cap-3"}); ok {
		t.Fatal("rejected offer cap-3 must not remain in the store")
	}

	// Strictly-newer refresh or edit from c3 while at cap must ALSO return 429 without
	// mutating the resting offer in the store.
	refresh1 := proto.Clone(o1).(*seqobv1.Offer)
	refresh1.CreatedAtUnix++
	refresh1.WantAmount = 99
	refresh1.MakerSig = nil
	if err := offer.SignOffer(refresh1, mk); err != nil {
		t.Fatal(err)
	}
	sendTo(t, c3, &seqobv1.To{Msg: &seqobv1.To_OfferEdit{OfferEdit: refresh1}})
	if ef := readFrom(t, c3).GetError(); ef == nil || ef.GetCode() != 429 {
		t.Fatalf("expected 429 on capped To_OfferEdit, got %+v", ef)
	}
	if e, ok := store.Get(offerstore.Key{MakerPubkey: o1.GetMakerPubkey(), OfferID: "cap-1"}); !ok || e.Offer.GetWantAmount() != 45 {
		t.Fatalf("capped To_OfferEdit mutated resting offer: ok=%v want=%d", ok, e.Offer.GetWantAmount())
	}
	sendTo(t, c3, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: refresh1}})
	if ef := readFrom(t, c3).GetError(); ef == nil || ef.GetCode() != 429 {
		t.Fatalf("expected 429 on capped refresh submit, got %+v", ef)
	}
	if e, ok := store.Get(offerstore.Key{MakerPubkey: o1.GetMakerPubkey(), OfferID: "cap-1"}); !ok || e.Offer.GetWantAmount() != 45 {
		t.Fatalf("capped refresh submit mutated resting offer: ok=%v want=%d", ok, e.Offer.GetWantAmount())
	}

	// Closing c2 frees a slot; c3 can now submit cap-3.
	c2.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, ok := store.Get(offerstore.Key{MakerPubkey: o2.GetMakerPubkey(), OfferID: "cap-2"}); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("c2 close did not run in time")
		}
		time.Sleep(10 * time.Millisecond)
	}
	sendTo(t, c3, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: o3}})
	if st := readFrom(t, c3).GetOrderStatus(); st == nil {
		t.Fatal("c3 submit after c2 closed should succeed")
	}
}

// Auth and hijack prevention:
//   - Another pubkey cannot hijack an offer's routing (bad signature rejected 400).
//   - A same-second variant replayed via To_OfferEdit on a third-party socket cannot
//     steal the offer's owner route.
func TestOfferRoutingAuthAndEditHijackPrevention(t *testing.T) {
	ts, srv, _ := newServerWithHandle(t)
	mk := key(t)
	other := key(t)

	offerA := mkSignedOffer(t, mk, "auth-a")
	makerConn := dialWS(t, ts)
	defer makerConn.Close()
	sendTo(t, makerConn, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: offerA}})
	if st := readFrom(t, makerConn).GetOrderStatus(); st == nil {
		t.Fatal("maker submit rejected")
	}
	k := offerstore.Key{MakerPubkey: offerA.GetMakerPubkey(), OfferID: "auth-a"}
	origOwner, ok := srv.makerConnForOffer(k)
	if !ok {
		t.Fatal("offer owner not registered")
	}

	// Attacker signs an offer claiming maker's pubkey with a different key -> 400.
	attacker := dialWS(t, ts)
	defer attacker.Close()
	inAtt := wsInbox(t, attacker)
	forged := proto.Clone(offerA).(*seqobv1.Offer)
	forged.CreatedAtUnix++
	forged.MakerPubkey = ""
	forged.MakerSig = nil
	if err := offer.SignOffer(forged, other); err != nil {
		t.Fatal(err)
	}
	forged.MakerPubkey = offerA.GetMakerPubkey() // claim victim pubkey with other's sig
	sendTo(t, attacker, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: forged}})
	if ef := readInbox(t, inAtt).GetError(); ef == nil || ef.GetCode() != 400 {
		t.Fatalf("forged offer must be rejected 400, got %+v", ef)
	}

	// Captured same-second maker-signed variant sent via To_OfferEdit must NOT hijack ownership.
	variant := proto.Clone(offerA).(*seqobv1.Offer)
	variant.ExpiresAtUnix++
	variant.MakerSig = nil
	if err := offer.SignOffer(variant, mk); err != nil {
		t.Fatal(err)
	}
	sendTo(t, attacker, &seqobv1.To{Msg: &seqobv1.To_OfferEdit{OfferEdit: variant}})
	if st := readInbox(t, inAtt).GetOrderStatus(); st == nil {
		t.Fatal("same-second edit should ack status")
	}
	if cur, ok := srv.makerConnForOffer(k); !ok || cur != origOwner {
		t.Fatal("same-second To_OfferEdit hijacked the offer's owner connection")
	}

	// Lifts must still reach makerConn, not attacker.
	taker := dialWS(t, ts)
	defer taker.Close()
	sendTo(t, taker, &seqobv1.To{Msg: &seqobv1.To_StartLift{StartLift: &seqobv1.StartLift{
		OfferId: "auth-a", MakerPubkey: offerA.GetMakerPubkey(), TakeAmount: 10,
		TakerSessionPubkey: key(t).PubKey().SerializeCompressed(),
	}}})
	if la := readFrom(t, taker).GetLiftAccepted(); la == nil {
		t.Fatal("lift rejected")
	}
	if lr := readFrom(t, makerConn).GetLiftRequested(); lr == nil || lr.GetOfferId() != "auth-a" {
		t.Fatalf("makerConn expected lift_requested, got %+v", lr)
	}
	expectNoInboxFrame(t, inAtt, 50*time.Millisecond)
}

// SessionReattach by a maker for an in-flight lift of Offer A re-binds Offer A to the
// reconnected socket without disturbing sibling Process B (Offer B).
func TestMakerSessionReattachPreservesSiblingOffer(t *testing.T) {
	ts, srv, _ := newServerWithHandle(t)
	mk := key(t)
	offerA := mkSignedCrossOffer(t, mk, "ra-a")
	offerB := mkSignedCrossOffer(t, mk, "ra-b")

	procA1 := dialWS(t, ts)
	sendTo(t, procA1, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: offerA}})
	readFrom(t, procA1)

	procB := dialWS(t, ts)
	defer procB.Close()
	sendTo(t, procB, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: offerB}})
	readFrom(t, procB)

	// Taker lifts Offer A; then procA1 drops mid-session.
	takerA := dialWS(t, ts)
	defer takerA.Close()
	sendTo(t, takerA, &seqobv1.To{Msg: &seqobv1.To_StartLift{StartLift: &seqobv1.StartLift{
		OfferId: "ra-a", MakerPubkey: offerA.GetMakerPubkey(), TakeAmount: 20,
		TakerSessionPubkey: key(t).PubKey().SerializeCompressed(),
	}}})
	lrA := readFrom(t, procA1).GetLiftRequested()
	if lrA == nil {
		t.Fatal("procA1 did not receive lift_requested")
	}
	readFrom(t, takerA) // lift_accepted
	procA1.Close()
	waitForRouting(t, "procA1 to unregister", func() bool {
		_, live := srv.makerConnForOffer(offerstore.Key{MakerPubkey: offerA.GetMakerPubkey(), OfferID: "ra-a"})
		return !live
	})

	// procA2 reconnects and re-attaches to the in-flight session.
	procA2 := dialWS(t, ts)
	defer procA2.Close()
	sendTo(t, procA2, &seqobv1.To{Msg: &seqobv1.To_SessionReattach{SessionReattach: &seqobv1.SessionReattach{
		SessionId: lrA.GetSessionId(), Role: "maker", Sig: offer.SignReattach(lrA.GetSessionId(), "maker", mk),
	}}})
	if ra := readFrom(t, procA2).GetSessionReattached(); ra == nil || ra.GetSessionId() != lrA.GetSessionId() {
		t.Fatalf("procA2 reattach failed: %+v", ra)
	}

	// Courier frame from takerA reaches procA2.
	sendTo(t, takerA, &seqobv1.To{Msg: &seqobv1.To_SwapMsg{SwapMsg: &seqobv1.SwapMsg{
		SessionId: lrA.GetSessionId(), Ciphertext: []byte("after-maker-reattach"),
	}}})
	if sm := readFrom(t, procA2).GetSwapMsg(); sm == nil || string(sm.GetCiphertext()) != "after-maker-reattach" {
		t.Fatalf("procA2 did not receive courier frame, got %+v", sm)
	}

	// Sibling Offer B still routes cleanly to procB.
	takerB := dialWS(t, ts)
	defer takerB.Close()
	sendTo(t, takerB, &seqobv1.To{Msg: &seqobv1.To_StartLift{StartLift: &seqobv1.StartLift{
		OfferId: "ra-b", MakerPubkey: offerB.GetMakerPubkey(), TakeAmount: 20,
		TakerSessionPubkey: key(t).PubKey().SerializeCompressed(),
	}}})
	if la := readFrom(t, takerB).GetLiftAccepted(); la == nil {
		t.Fatal("lift of sibling ra-b rejected after procA2 reattach")
	}
	if lrB := readFrom(t, procB).GetLiftRequested(); lrB == nil || lrB.GetOfferId() != "ra-b" {
		t.Fatalf("procB expected ra-b lift, got %+v", lrB)
	}
}

// SweepExpired must remove byOffer ownership entries atomically so a long-lived
// connection whose offers expire by TTL does not accumulate stale ownership records.
func TestSweepExpiredCleansOfferOwnership(t *testing.T) {
	now := time.Now()
	var clockNs atomic.Int64
	clockNs.Store(now.UnixNano())
	nowFn := func() time.Time { return time.Unix(0, clockNs.Load()) }
	store := offerstore.New(nowFn)
	vCfg := validator.DefaultConfig()
	vCfg.Now = nowFn
	v := validator.New(vCfg, nil)
	router := session.NewRouter(session.Options{Deadline: time.Minute})
	srv := New(store, v, router, nil)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	mk := key(t)
	o := mkSignedOffer(t, mk, "exp-1")
	c := dialWS(t, ts)
	defer c.Close()
	sendTo(t, c, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: o}})
	if st := readFrom(t, c).GetOrderStatus(); st == nil {
		t.Fatal("submit rejected")
	}
	k := offerstore.Key{MakerPubkey: o.GetMakerPubkey(), OfferID: "exp-1"}

	srv.makerConns.mu.Lock()
	_, ownedBefore := srv.makerConns.byOffer[k]
	srv.makerConns.mu.Unlock()
	if !ownedBefore {
		t.Fatal("expected offer ownership before expiry")
	}

	// Advance clock past expiry and sweep.
	clockNs.Store(now.Add(2 * time.Hour).UnixNano())
	if n := store.SweepExpired(); n != 1 {
		t.Fatalf("SweepExpired = %d, want 1", n)
	}

	srv.makerConns.mu.Lock()
	_, ownedAfter := srv.makerConns.byOffer[k]
	srv.makerConns.mu.Unlock()
	if ownedAfter {
		t.Fatal("SweepExpired leaked stale byOffer ownership entry")
	}
}
