package perpe2e

import (
	"bytes"
	"fmt"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

func signOffer(t testing.TB, k *btcec.PrivateKey, seq, expires uint64) perprelay.ClearingVaultOffer {
	t.Helper()
	o := perprelay.ClearingVaultOffer{
		Maker: xonly(k), SettleAsset: [32]byte{0x12, 0x34}, ReserveAtoms: 50_000_000_000,
		Collateral: perprelay.CollateralUSDC | perprelay.CollateralL1BTC, LiqBondAtoms: liqBond,
		FeeBPS: feeBPS, ExpiresAt: expires, SeqNo: seq,
	}
	o.Signature = sign(t, k, o.Digest(genesis))
	return o
}

type quoteSpec struct {
	market uint8
	btc    bool
	side   perprelay.Side
	price  int64
	hint   uint64
	id     byte
}

func signQuote(t testing.TB, k *btcec.PrivateKey, s quoteSpec, expires uint64) perprelay.PerpQuote {
	t.Helper()
	m, err := perpmath.Lookup(int(s.market))
	must(t, err)
	open := int(s.market) != closedMarket
	imr := m.IMRBPS
	if !open {
		imr *= 2
	}
	q := perprelay.PerpQuote{
		Maker: xonly(k), MarketID: s.market, PricedInBTC: s.btc, Side: s.side, PriceE8: s.price,
		SizeAtoms: 1_000_000, MaxIMRBPS: uint16(imr), StateSeqHint: s.hint, SessionOpen: open,
		ExpiresAt: expires, QuoteID: [32]byte{s.id},
	}
	q.Signature = sign(t, k, q.Digest(genesis))
	return q
}

// sameBook reports whether two relays serve the same bytes for every topic.
func sameBook(t testing.TB, a, b *relayNode, topics []relaymesh.Topic) bool {
	t.Helper()
	return bookDiff(t, a, b, topics) == ""
}

// bookDiff describes the first topic two relays serve differently.
func bookDiff(t testing.TB, a, b *relayNode, topics []relaymesh.Topic) string {
	t.Helper()
	for _, topic := range topics {
		ca, da := call(t, http.MethodGet, a.URL+relayPath(topic), nil)
		cb, db := call(t, http.MethodGet, b.URL+relayPath(topic), nil)
		if ca != http.StatusOK || cb != http.StatusOK || !bytes.Equal(da, db) {
			return fmt.Sprintf("%s: %d %s\nversus %d %s", topic, ca, da, cb, db)
		}
	}
	return ""
}

// Signed clearing offers, quotes in USD and in BTC, and lock notices posted to one
// seqobd reach two others over GossipSub v1.1 and Negentropy between relay peers
// on loopback sockets. Every relay checks each record's own signature and its
// relay view, whoever signed the envelope around it.
func TestMeshPropagation(t *testing.T) {
	m1, m2 := key("mesh maker 1"), key("mesh maker 2")
	notice, evidence := lockNotice(t, xonly(m1), 1)
	view := writeView(t, t.TempDir(), relayView(feeds(btcMark, ethMark), evidence))
	relayA, relayB, relayC := startRelay(t, view, nil), startRelay(t, view, nil), startRelay(t, view, nil)
	topics := []relaymesh.Topic{
		relaymesh.LocksTopic(genesis), perprelay.MakersTopic(genesis),
		relaymesh.PerpQuotesTopic(genesis, 1), relaymesh.PerpQuotesTopic(genesis, 2), relaymesh.PerpQuotesTopic(genesis, closedMarket),
	}
	expires := unix() + 120
	for _, o := range []perprelay.ClearingVaultOffer{signOffer(t, m1, 7, expires), signOffer(t, m2, 3, expires)} {
		post(t, relayA.URL+"/v1/perp/makers", o, http.StatusOK, nil)
	}
	specs := []quoteSpec{
		{1, false, perprelay.Bid, 2_999 * perpmath.USD, 1, 1},
		{1, false, perprelay.Ask, 3_001 * perpmath.USD, 1, 2},
		{1, true, perprelay.Bid, 4_990_000, 1, 3}, // 0.0499 BTC in satoshis
		{2, false, perprelay.Ask, 101 * perpmath.USD, 1, 4},
		{closedMarket, false, perprelay.Bid, 99 * perpmath.USD, 1, 5}, // inside the closed collar
	}
	quotes := make([]perprelay.PerpQuote, len(specs))
	for j, s := range specs {
		quotes[j] = signQuote(t, m1, s, expires)
		post(t, relayA.URL+relayPath(relaymesh.PerpQuotesTopic(genesis, s.market)), quotes[j], http.StatusOK, nil)
	}
	post(t, relayA.URL+"/v1/locks", notice, http.StatusOK, nil)

	// Gossip: B learns every record A announces and posts it to its seqobd.
	a := startPeer(t, "A", relayA.URL, topics)
	b := startPeer(t, "B", relayB.URL, topics, a)
	gossip := func(what string, from *peerNode, to *relayNode, announce []relaymesh.Topic) {
		t.Helper()
		until := time.Now().Add(20 * time.Second)
		for {
			for _, topic := range announce {
				from.announce(t, topic)
			}
			end := time.Now().Add(time.Second)
			for time.Now().Before(end) {
				if sameBook(t, relayA, to, topics) {
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			if time.Now().After(until) {
				t.Fatalf("%s did not propagate", what)
			}
		}
	}
	gossip("the first announcements", a, relayB, topics)
	v11 := false
	for _, conn := range b.mesh.Host().Network().ConnsToPeer(a.mesh.ID()) {
		for _, s := range conn.GetStreams() {
			v11 = v11 || s.Protocol() == pubsub.GossipSubID_v11
		}
	}
	if !v11 {
		t.Fatal("the peers do not speak GossipSub v1.1")
	}
	for _, topic := range topics {
		theirs := listing(t, relayA.URL, topic)
		if len(theirs) == 0 {
			t.Fatalf("%s is empty", topic)
		}
		for _, r := range theirs {
			if !b.answered(r.id, http.StatusOK) {
				t.Fatalf("%s: seqobd B never took %x", topic, r.id)
			}
		}
		// seqobd B names records by the signed digest or lock ID, whatever
		// envelope carried them, so it agrees with A record by record.
		have, need := relayDiff(t, relayB.URL, topic, ids(theirs))
		if len(have) != 0 || len(need) != 0 {
			t.Fatalf("%s: relay B differs from A: have %x need %x", topic, have, need)
		}
		have, need = relayDiff(t, relayB.URL, topic, ids(theirs)[1:])
		if len(have) != 0 || !reflect.DeepEqual(need, ids(theirs)[:1]) {
			t.Fatalf("%s: missing record not found: have %x need %x", topic, have, need)
		}
	}

	// Negentropy: a record B took in by an earlier reconciliation is stored
	// without gossip, so a late peer C can only learn it by syncing with B.
	quotesTopic := relaymesh.PerpQuotesTopic(genesis, 1)
	late := signQuote(t, m2, quoteSpec{1, false, perprelay.Ask, 3_002 * perpmath.USD, 1, 6}, expires)
	lateRecord, err := recordOf(quotesTopic, late.Encode())
	must(t, err)
	lateEnvelope := b.envelope(t, quotesTopic, lateRecord, relaymesh.KindOffer)
	_, err = b.mesh.Store().Put(lateEnvelope, unix())
	must(t, err)
	post(t, relayA.URL+relayPath(quotesTopic), late, http.StatusOK, nil)
	c := startPeer(t, "C", relayC.URL, topics)
	if _, ok := c.mesh.Store().Get(quotesTopic, lateEnvelope.SigningDigest(), unix()); ok {
		t.Fatal("late peer holds a record before syncing")
	}
	ctx := withTimeout(t, 20*time.Second)
	must(t, c.mesh.Host().Connect(ctx, peer.AddrInfo{ID: b.mesh.ID(), Addrs: b.mesh.Addrs()}))
	for _, topic := range topics {
		must(t, c.mesh.Sync(ctx, b.mesh.ID(), topic))
		theirs := b.mesh.Store().Keys(topic, unix())
		if got := c.mesh.Store().Keys(topic, unix()); !reflect.DeepEqual(got, theirs) {
			t.Fatalf("%s: after sync C holds %d records, B %d", topic, len(got), len(theirs))
		}
		c.drain(t, topic)
	}
	if got, ok := c.mesh.Store().Get(quotesTopic, lateEnvelope.SigningDigest(), unix()); !ok || !reflect.DeepEqual(got, lateEnvelope) {
		t.Fatal("sync lost or changed the late record")
	}
	eventually(t, "relay C to serve what relay A does", func() bool { return sameBook(t, relayA, relayC, topics) })

	// A quote made against a later state replaces the earlier one everywhere.
	newer := quotes[1]
	newer.StateSeqHint, newer.PriceE8 = 2, 3_003*perpmath.USD
	newer.Signature = sign(t, m1, newer.Digest(genesis))
	post(t, relayA.URL+relayPath(quotesTopic), newer, http.StatusOK, nil)
	post(t, relayA.URL+relayPath(quotesTopic), quotes[1], http.StatusConflict, nil)
	a.ready(t, quotesTopic, b, c)
	gossip("a superseding quote", a, relayB, []relaymesh.Topic{quotesTopic})
	until := time.Now().Add(15 * time.Second)
	for diff := bookDiff(t, relayA, relayC, topics); diff != ""; diff = bookDiff(t, relayA, relayC, topics) {
		if time.Now().After(until) {
			t.Fatalf("relay C did not take the superseding quote: %s\nB store %d, C store %d", diff,
				len(b.mesh.Store().Keys(quotesTopic, unix())), len(c.mesh.Store().Keys(quotesTopic, unix())))
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, r := range listing(t, relayC.URL, quotesTopic) {
		if r.id == quotes[1].Digest(genesis) {
			t.Fatal("relay C still serves the superseded quote")
		}
	}

	// Envelopes a peer signs properly around records seqobd must refuse.
	// A forged quote in a fresh slot fails its signature; in a held slot it fails
	// its sequence first, as seqobd checks that before paying for a signature.
	forged := quotes[0]
	forged.QuoteID[31] = 1
	forged.PriceE8++
	replayed := quotes[0]
	replayed.PriceE8++
	wrongMarket := quotes[3] // a market 2 quote on the market 1 topic
	openFlag := signQuote(t, m1, quoteSpec{closedMarket, false, perprelay.Ask, 101 * perpmath.USD, 1, 7}, expires)
	openFlag.SessionOpen, openFlag.MaxIMRBPS = true, 500
	openFlag.Signature = sign(t, m1, openFlag.Digest(genesis))
	badLock := notice
	badLock.Signature = append([]byte(nil), notice.Signature...)
	badLock.Signature[9] ^= 1
	for _, bad := range []struct {
		topic   relaymesh.Topic
		payload []byte
		want    int
	}{
		{quotesTopic, forged.Encode(), http.StatusBadRequest},
		{quotesTopic, replayed.Encode(), http.StatusConflict},
		{quotesTopic, wrongMarket.Encode(), http.StatusBadRequest},
		{relaymesh.PerpQuotesTopic(genesis, closedMarket), openFlag.Encode(), http.StatusBadRequest},
		{relaymesh.LocksTopic(genesis), encodeLock(badLock), http.StatusBadRequest},
	} {
		r, err := recordOf(bad.topic, bad.payload)
		must(t, err)
		must(t, a.mesh.Publish(ctx, a.envelope(t, bad.topic, r, relaymesh.KindOffer)))
		eventually(t, "seqobd B to refuse a record", func() bool { return b.answered(r.id, bad.want) })
	}
	if !sameBook(t, relayA, relayB, topics) {
		t.Fatal("a refused record changed relay B")
	}
	post(t, relayB.URL+"/v1/relay/sync", map[string]interface{}{
		"topic": relaymesh.LocksTopic([32]byte{1}).String(), "message": []byte{relaymesh.ProtocolVersion},
	}, http.StatusBadRequest, nil)

	// A cancellation withdraws the envelope of an offer on every peer.
	makers := perprelay.MakersTopic(genesis)
	offer := listing(t, relayA.URL, makers)[0]
	cancel := a.envelope(t, makers, offer, relaymesh.KindOfferCancel)
	a.ready(t, makers, b, c)
	must(t, a.mesh.Publish(ctx, cancel))
	for _, p := range []*peerNode{b, c} {
		eventually(t, "the cancellation", func() bool {
			got, ok := p.mesh.Store().Get(makers, cancel.SigningDigest(), unix())
			if !ok || got.Kind != relaymesh.KindOfferCancel {
				return false
			}
			for _, e := range p.mesh.Store().Snapshot(makers, unix()) {
				if e.MakerPubkey == a.pub && e.OfferID == offer.slot && e.Kind == relaymesh.KindOffer {
					return false
				}
			}
			return true
		})
	}
}
