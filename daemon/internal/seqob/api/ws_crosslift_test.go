package api

import (
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
)

// A cross maker that signs what is left of its offer lets the next taker in while the first
// swap still runs; until it does, and for every other kind of offer, one lift holds it.
func TestSignedAgainCrossOfferServesTheNextTaker(t *testing.T) {
	ts, _ := newServer(t)
	mk := key(t)
	o := mkSignedOffer(t, mk, "cross")
	o.Pair.QuoteAsset, o.WantAsset, o.WantAmount = offer.BTCSentinel, offer.BTCSentinel, 45_000
	o.Settlement = &seqobv1.Offer_CrossChain{CrossChain: &seqobv1.CrossChainTerms{BtcSentinel: offer.BTCSentinel,
		MakerRecvAddress: "addr", MakerClaimPub: o.GetMakerPubkey(), MakerRefundPub: o.GetMakerPubkey(),
		MakerLegLocktime: 144, Direction: offer.DirBTCToAsset}}
	sign := func(base uint64) {
		o.BaseAmount, o.OfferAmount, o.ExpiresAtUnix = base, base, o.GetExpiresAtUnix()+1
		o.MakerSig = nil
		if err := offer.SignOffer(o, mk); err != nil {
			t.Fatal(err)
		}
	}
	sign(100)
	maker := dialWS(t, ts)
	defer maker.Close()
	post := func() {
		sendTo(t, maker, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: o}})
		if f := readFrom(t, maker); f.GetOrderStatus() == nil {
			t.Fatalf("the relay did not take the offer: %v", f)
		}
	}
	post()
	lift := func(k *btcec.PrivateKey, take uint64) *seqobv1.From {
		c := dialWS(t, ts)
		t.Cleanup(func() { c.Close() })
		sendTo(t, c, &seqobv1.To{Msg: &seqobv1.To_StartLift{StartLift: &seqobv1.StartLift{OfferId: "cross",
			MakerPubkey: o.GetMakerPubkey(), TakeAmount: take, TakerSessionPubkey: k.PubKey().SerializeCompressed()}}})
		return readFrom(t, c)
	}
	first := lift(key(t), 40).GetLiftAccepted()
	if first == nil || readFrom(t, maker).GetLiftRequested() == nil {
		t.Fatal("the first lift was not opened")
	}
	if e := lift(key(t), 40).GetError(); e == nil {
		t.Fatal("two lifts of an offer its maker did not sign again")
	}
	sign(60)
	post()
	if e := lift(key(t), 61).GetError(); e == nil {
		t.Fatal("more than is left was lifted")
	}
	if la := lift(key(t), 60).GetLiftAccepted(); la == nil || la.GetSessionId() == first.GetSessionId() {
		t.Fatal("the rest could not be lifted while the first swap runs")
	}
	lr := readFrom(t, maker).GetLiftRequested()
	if lr == nil {
		t.Fatal("the maker was not told of the second lift")
	}
	// The first session is still there.
	sendTo(t, maker, &seqobv1.To{Msg: &seqobv1.To_SwapMsg{SwapMsg: &seqobv1.SwapMsg{SessionId: first.GetSessionId(), Ciphertext: []byte("x")}}})
	time.Sleep(50 * time.Millisecond)
	sendTo(t, maker, &seqobv1.To{Msg: &seqobv1.To_SwapMsg{SwapMsg: &seqobv1.SwapMsg{SessionId: "none", Ciphertext: []byte("x")}}})
	if e := readFrom(t, maker).GetError(); e == nil {
		t.Fatal("the first error must be the unknown session's")
	}
}
