package watcher

import (
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offerstore"
	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
)

// poolRig is a pool listed in a real book, a fake chain holding its coins, and
// the watcher that follows it. The pool bids 9/10 and asks 11/10, moves 1000
// base or more, and keeps 5000 of each asset; it rests at b1:0 with 100,000
// base and q1:0 with 100,000 quote, so each side lists 95,000.
type poolRig struct {
	t        *testing.T
	pool     covenant.SimPool
	spk      []byte
	chain    *fakeChain
	store    *offerstore.Store
	w        *Watcher
	ask, bid offerstore.Key
	key      string
	made     map[string][]coin // the coins each fill made
}

type coin struct {
	txid  string
	vout  uint32
	value uint64
}

func (c coin) op() string { return fmt.Sprintf("%s:%d", c.txid, c.vout) }

func newPoolRig(t *testing.T) *poolRig {
	return newPoolRigWithTemplate(t, covenant.SimPoolV2)
}

func newPoolRigWithTemplate(t *testing.T, tmpl *covenant.PoolTemplate) *poolRig {
	t.Helper()
	mk, _ := btcec.NewPrivateKey()
	p := covenant.SimPool{BidNum: 9, BidDen: 10, AskNum: 11, AskDen: 10, MinLot: 1000, ReserveBase: 5000, ReserveQuote: 5000, Template: tmpl}
	p.Base[0], p.Quote[0] = 0xa1, 0xb2
	copy(p.MakerKey[:], schnorr.SerializePubKey(mk.PubKey()))
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	spk, err := p.Script()
	if err != nil {
		t.Fatal(err)
	}
	r := &poolRig{t: t, pool: p, spk: spk, chain: newFakeChain(), store: offerstore.New(nil), made: map[string][]coin{}}
	r.w = New(r.chain, NewStoreBook(r.store), nil)
	k, _ := btcec.NewPrivateKey()
	side := func(id string, ask bool) offerstore.Key {
		sells, wants := displayOf(p.Base), displayOf(p.Quote)
		if !ask {
			sells, wants = wants, sells
		}
		o := &seqobv1.Offer{
			OfferId: id, SchemaVersion: 1, TradeDir: seqobv1.TradeDir_TRADE_DIR_SELL, AllowPartial: true,
			Pair:       &seqobv1.AssetPair{BaseAsset: sells, QuoteAsset: wants},
			OfferAsset: sells, WantAsset: wants, BaseAmount: 1_000_000, OfferAmount: 1_000_000, WantAmount: 1_100_000,
			CreatedAtUnix: 1750000000, ExpiresAtUnix: 1750003600,
			Settlement: &seqobv1.Offer_Pool{Pool: &seqobv1.PoolTerms{
				BaseTxid: "b1", BaseVout: 0, QuoteTxid: "q1", QuoteVout: 0,
				Base: hex.EncodeToString(p.Base[:]), Quote: hex.EncodeToString(p.Quote[:]),
				BidNum: p.BidNum, BidDen: p.BidDen, AskNum: p.AskNum, AskDen: p.AskDen, MinLot: p.MinLot,
				ReserveBase: p.ReserveBase, ReserveQuote: p.ReserveQuote, MakerKey: p.MakerKey[:], TemplateHash: p.Tmpl().TemplateHash,
			}},
		}
		if err := offer.SignOffer(o, k); err != nil {
			t.Fatal(err)
		}
		if offer.PoolIsAsk(o) != ask {
			t.Fatalf("side %s reads as ask=%v", id, !ask)
		}
		r.key, _ = offer.PoolKey(o)
		listed, err := ProbePool(r.chain, o)
		if err != nil || listed != 95_000 {
			t.Fatalf("side %s at the door: %d %v", id, listed, err)
		}
		key, err := r.store.SubmitAt(o, listed)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	r.unspent(coin{"b1", 0, 100_000}, true)
	r.unspent(coin{"q1", 0, 100_000}, false)
	r.ask, r.bid = side("ask", true), side("bid", false)
	return r
}

// unspent puts a coin of the pool's base (or quote) at the pool's script.
func (r *poolRig) unspent(c coin, base bool) {
	asset := r.pool.Quote
	if base {
		asset = r.pool.Base
	}
	r.chain.states[c.op()] = CovState{Unspent: true, Value: c.value, AssetDisplay: displayOf(asset), SPKHex: hex.EncodeToString(r.spk), ConfirmedUTXO: true}
}

// fill makes txid a fill of the pool in a block: the base coin x at input j and
// the quote coin y at j+1, moving db of base for dq of quote, the pool again
// at 2j and 2j+1. It is a fill the pool's program accepts. It returns the coins
// the pool rests at after it.
func (r *poolRig) fill(txid string, j uint32, x, y coin, sell bool, db, dq uint64) (coin, coin) {
	r.t.Helper()
	x1, y1 := x.value+db, y.value-dq
	if sell {
		x1, y1 = x.value-db, y.value+dq
	}
	outs := make([]covenant.Output, 2*j+3)
	for i := range outs {
		outs[i] = covenant.Explicit(r.pool.Quote, 1, []byte{0x51})
	}
	outs[2*j], outs[2*j+1] = covenant.Explicit(r.pool.Base, x1, r.spk), covenant.Explicit(r.pool.Quote, y1, r.spk)
	if _, err := r.pool.CheckFill(covenant.Explicit(r.pool.Base, x.value, r.spk), covenant.Explicit(r.pool.Quote, y.value, r.spk), outs, j, sell); err != nil {
		r.t.Fatalf("fill %s is not one the pool's program accepts: %v", txid, err)
	}
	fw, _ := r.pool.FillWitness(sell)
	pw, _ := r.pool.PairWitness()
	r.chain.states[x.op()] = CovState{SpenderTxid: txid, SpenderConfirmed: true, Spender: &SpenderTx{Txid: txid, Input: j, Witness: fw, Outputs: outs, PrevValue: x.value}}
	r.chain.states[y.op()] = CovState{SpenderTxid: txid, SpenderConfirmed: true, Spender: &SpenderTx{Txid: txid, Input: j + 1, Witness: pw, Outputs: outs, PrevValue: y.value}}
	nx, ny := coin{txid, 2 * j, x1}, coin{txid, 2*j + 1, y1}
	r.unspent(nx, true)
	r.unspent(ny, false)
	r.made[txid] = []coin{nx, ny}
	r.chain.txs[txid] = TxStatus{InChain: true, Block: "blk_" + txid, Height: 101, Confirmations: 1, BlockAnchor: 100, CertPresent: true, Certified: true}
	return nx, ny
}

// unconfirm puts txid back in the mempool, as before its block.
func (r *poolRig) unconfirm(txid string) { r.chain.mempool(txid) }

// leave takes the fill txid off the chain: the base and quote coin it spent
// are unspent again, and the coins it made are gone.
func (r *poolRig) leave(txid string, x, y coin) {
	r.chain.txs[txid] = TxStatus{}
	r.unspent(x, true)
	r.unspent(y, false)
	for _, c := range r.made[txid] {
		delete(r.chain.states, c.op())
	}
}

// undone runs the pass that sees a fill gone, which puts the pool back where
// it rested and lists nothing, and the pass after it, which reads the coins.
func (r *poolRig) undone(when string, x, y coin) {
	r.t.Helper()
	if st := r.pass(); st.Undone == 0 {
		r.t.Fatalf("%s: nothing undone: %+v", when, st)
	}
	r.want(when+", the pass that undoes it", x, y, 0, 0)
	r.pass()
}

func (r *poolRig) pass() Stats {
	r.t.Helper()
	st, err := r.w.ReconcileOnce()
	if err != nil {
		r.t.Fatal(err)
	}
	return st
}

// want checks where both sides rest and what each lists.
func (r *poolRig) want(when string, x, y coin, ask, bid uint64) {
	r.t.Helper()
	for _, s := range []struct {
		k    offerstore.Key
		list uint64
	}{{r.ask, ask}, {r.bid, bid}} {
		e, ok := r.store.Get(s.k)
		if !ok {
			r.t.Fatalf("%s: side %s left the book", when, s.k.OfferID)
		}
		bt, bv, qt, qv, _ := offer.PoolCoins(e.Offer)
		if bt != x.txid || bv != x.vout || qt != y.txid || qv != y.vout || e.ActiveAmount != s.list {
			r.t.Fatalf("%s: side %s rests at %s:%d and %s:%d listing %d; want %s and %s listing %d",
				when, s.k.OfferID, bt, bv, qt, qv, e.ActiveAmount, x.op(), y.op(), s.list)
		}
		if err := offer.VerifyOffer(e.Offer); err != nil {
			r.t.Fatalf("%s: side %s: %v", when, s.k.OfferID, err)
		}
	}
}

func (r *poolRig) move(txid string) offerstore.PoolMove {
	r.t.Helper()
	for _, m := range r.store.PoolMoves(r.key) {
		if m.Txid == txid {
			return m
		}
	}
	r.t.Fatalf("no move %s recorded", txid)
	return offerstore.PoolMove{}
}

var b1, q1 = coin{"b1", 0, 100_000}, coin{"q1", 0, 100_000}

// A fill of both listed coins moves both sides to the coins it re-creates the
// pool at, at whatever input the pool's base coin stands, and a fill that
// leaves the chain puts them back.
func TestPoolFollowerFollowsAFill(t *testing.T) {
	r := newPoolRig(t)
	r.pass()
	r.want("at rest", b1, q1, 95_000, 95_000)

	// The pool sells 10,000 base for 11,000 quote at inputs 4 and 5.
	x, y := r.fill("f1", 4, b1, q1, true, 10_000, 11_000)
	r.unconfirm("f1")
	if st := r.pass(); st.Pending != 2 {
		t.Fatalf("stats %+v", st)
	}
	r.want("the fill unconfirmed", b1, q1, 0, 0)
	r.fill("f1", 4, b1, q1, true, 10_000, 11_000)
	r.pass()
	if x.vout != 8 || y.vout != 9 {
		t.Fatalf("coins %v %v", x, y)
	}
	r.want("after the fill", x, y, 85_000, 106_000)
	if m := r.move("f1"); !m.Sell || m.Input != 4 || m.Base != 10_000 || m.X1 != 90_000 || m.Y1 != 111_000 || m.State != offerstore.FillConfirmed {
		t.Fatalf("move %+v", m)
	}
	r.pass()
	r.want("a pass later", x, y, 85_000, 106_000)

	// It buys 20,000 back for 18,000.
	x2, y2 := r.fill("f2", 0, x, y, false, 20_000, 18_000)
	r.pass()
	r.want("after the second fill", x2, y2, 105_000, 88_000)

	// The second fill's block leaves the chain: the pool is back at the first's coins.
	r.leave("f2", x, y)
	r.undone("the second fill", x, y)
	r.want("the second fill undone", x, y, 85_000, 106_000)
	if m := r.move("f2"); m.State != offerstore.FillUndone {
		t.Fatalf("move %+v", m)
	}
}

// Anyone can pay a base coin to the pool's address and fill it beside the
// pool's quote coin: the listed base coin is then unspent and the listed quote
// coin spent. That is a fill, not the maker's withdrawal. The pool stays
// listed: its quote side at the coin the fill re-created, its base side where
// it was.
func TestPoolStaysListedWhenItsQuoteCoinIsFilledBesideAnotherBaseCoin(t *testing.T) {
	for _, dq := range []uint64{0, 900} {
		r := newPoolRig(t)
		r.pass()
		// One atom of base paid to the pool's address, then sold into the pool
		// with min_lot more beside the pool's quote coin, for dq.
		stray := coin{"s1", 0, 1}
		r.unspent(stray, true)
		_, y := r.fill("g1", 0, stray, q1, false, 1000, dq)
		r.unconfirm("g1")
		r.pass()
		r.want("the fill unconfirmed", b1, q1, 0, 0)
		r.fill("g1", 0, stray, q1, false, 1000, dq)
		if st := r.pass(); st.PartialFill != 2 {
			t.Fatalf("stats %+v", st)
		}
		r.want("after the fill", b1, y, 95_000, 95_000-dq)
		if m := r.move("g1"); m.Sell || m.Withdrawn || m.Input != 0 || m.Quote != dq || m.X1 != 100_000 || m.Y1 != 100_000-dq {
			t.Fatalf("move %+v", m)
		}
		r.pass()
		r.want("a pass later", b1, y, 95_000, 95_000-dq)

		// The pool fills on from there as any pool does.
		x2, y2 := r.fill("g2", 0, b1, y, true, 10_000, 11_000)
		r.pass()
		r.want("after a fill of its own coins", x2, y2, 85_000, 106_000-dq)

		// Both leave the chain, the later first: the pool is back at its coins.
		r.leave("g2", b1, y)
		r.undone("the later fill", b1, y)
		r.want("the later fill undone", b1, y, 95_000, 95_000-dq)
		r.leave("g1", stray, q1)
		r.undone("the first fill", b1, q1)
		r.want("both undone", b1, q1, 95_000, 95_000)
		if m := r.move("g1"); m.State != offerstore.FillUndone {
			t.Fatalf("move %+v", m)
		}
	}
}

// The same at any input: the quote coin at input 3 is followed to output 5,
// beside the base coin at input 2.
func TestPoolQuoteCoinIsFollowedFromAnyInput(t *testing.T) {
	r := newPoolRig(t)
	stray := coin{"s1", 0, 5000}
	r.unspent(stray, true)
	_, y := r.fill("g1", 2, stray, q1, false, 2000, 1800)
	r.pass()
	if y.vout != 5 {
		t.Fatalf("coin %v", y)
	}
	r.want("after the fill", b1, y, 95_000, 93_200)
	if m := r.move("g1"); m.Input != 2 || m.Quote != 1800 {
		t.Fatalf("move %+v", m)
	}
}

// Anyone can pay a quote coin to the pool's address and fill the pool's base
// coin beside it. The base side moves with its coin; the quote side stays at
// the pool's own quote coin, not at the stranger's.
func TestPoolListingStaysOnItsQuoteCoinWhenItsBaseCoinIsFilledBesideAnother(t *testing.T) {
	r := newPoolRig(t)
	r.pass()
	// One atom of quote paid to the pool's address, then the pool's base coin
	// bought from beside it at the pool's ask.
	stray := coin{"s1", 0, 1}
	r.unspent(stray, false)
	x, strayAfter := r.fill("h1", 0, b1, stray, true, 10_000, 11_000)
	if st := r.pass(); st.PartialFill != 2 {
		t.Fatalf("stats %+v", st)
	}
	r.want("after the fill", x, q1, 85_000, 95_000)
	if strayAfter.value != 11_001 {
		t.Fatalf("the stranger's coin holds %d", strayAfter.value)
	}
	if m := r.move("h1"); !m.Sell || m.Base != 10_000 || m.X1 != 90_000 || m.Y1 != 100_000 {
		t.Fatalf("move %+v", m)
	}
	r.pass()
	r.want("a pass later", x, q1, 85_000, 95_000)

	// A fill of the pool's own two coins follows as ever.
	x2, y2 := r.fill("h2", 1, x, q1, false, 5000, 4500)
	r.pass()
	r.want("after a fill of its own coins", x2, y2, 90_000, 90_500)

	// The fills leave the chain: the pool is back where it rested.
	r.leave("h2", x, q1)
	r.leave("h1", b1, stray)
	r.undone("both fills", b1, q1)
	r.want("undone", b1, q1, 95_000, 95_000)
}

// Both listed coins filled in one pass, each beside a stranger's coin and in
// its own transaction: each is followed by its own spend.
func TestPoolCoinsFilledApartAreEachFollowed(t *testing.T) {
	r := newPoolRig(t)
	r.pass()
	sb, sq := coin{"s1", 0, 1}, coin{"s2", 0, 1}
	r.unspent(sb, true)
	r.unspent(sq, false)
	x, _ := r.fill("h1", 0, b1, sq, true, 10_000, 11_000)
	_, y := r.fill("g1", 0, sb, q1, false, 1000, 900)
	// The pass that reads the base coin's fill finds the quote coin spent
	// elsewhere and lists nothing; the next follows the quote coin too.
	r.pass()
	r.want("after the first pass", x, q1, 0, 0)
	r.pass()
	r.want("after the second pass", x, y, 85_000, 94_100)
}

// The quote coin taken by the maker's key while the base coin rests is a
// withdrawal: nothing can fill the pool, and its sides list nothing.
func TestPoolIsHeldWhenItsQuoteCoinIsWithdrawn(t *testing.T) {
	r := newPoolRig(t)
	r.pass()
	ww, _ := r.pool.WithdrawWitness([64]byte{})
	out := []covenant.Output{covenant.Explicit(r.pool.Quote, 100_000, []byte{0x51})}
	r.chain.states[q1.op()] = CovState{SpenderTxid: "w1", SpenderConfirmed: true, Spender: &SpenderTx{Txid: "w1", Input: 0, Witness: ww, Outputs: out, PrevValue: 100_000}}
	r.chain.txs["w1"] = TxStatus{InChain: true, Block: "blk_w1", Height: 101, Confirmations: 1, BlockAnchor: 100, CertPresent: true, Certified: true}
	r.pass()
	r.want("its quote coin withdrawn", b1, q1, 0, 0)
	if moves := r.store.PoolMoves(r.key); len(moves) != 0 {
		t.Fatalf("moves %+v", moves)
	}
	// Beside the base coin's own withdrawal, at input 1 on the pair path, with
	// outputs that are not the pool again: the same.
	r2 := newPoolRig(t)
	pw, _ := r2.pool.PairWitness()
	r2.chain.states[q1.op()] = CovState{SpenderTxid: "w1", SpenderConfirmed: true, Spender: &SpenderTx{Txid: "w1", Input: 1, Witness: pw, Outputs: out, PrevValue: 100_000}}
	r2.chain.txs["w1"] = r.chain.txs["w1"]
	r2.pass()
	r2.want("its quote coin withdrawn beside another base coin", b1, q1, 0, 0)
}

// The maker's withdrawal of the base coin holds both sides until it is final,
// then delists them, as before.
func TestPoolIsDelistedOnceItsWithdrawalIsFinal(t *testing.T) {
	r := newPoolRig(t)
	r.pass()
	ww, _ := r.pool.WithdrawWitness([64]byte{})
	out := []covenant.Output{covenant.Explicit(r.pool.Base, 100_000, []byte{0x51}), covenant.Explicit(r.pool.Quote, 100_000, []byte{0x51})}
	r.chain.states[b1.op()] = CovState{SpenderTxid: "w1", SpenderConfirmed: true, Spender: &SpenderTx{Txid: "w1", Input: 0, Witness: ww, Outputs: out, PrevValue: 100_000}}
	r.chain.states[q1.op()] = CovState{SpenderTxid: "w1", SpenderConfirmed: true, Spender: &SpenderTx{Txid: "w1", Input: 1, Witness: ww, Outputs: out, PrevValue: 100_000}}
	r.chain.txs["w1"] = TxStatus{InChain: true, Block: "blk_w1", Height: 101, Confirmations: 1, BlockAnchor: 100, CertPresent: true, Certified: true}
	r.pass()
	r.want("withdrawn, not yet final", b1, q1, 0, 0)
	if m := r.move("w1"); !m.Withdrawn {
		t.Fatalf("move %+v", m)
	}
	r.chain.anchor.Height = 102
	r.pass()
	if n := len(r.store.SnapshotPools()); n != 0 {
		t.Fatalf("%d sides still listed after the withdrawal is final", n)
	}
}

// A node that cannot say what became of the quote coin when the base coin's
// fill is read: nothing is recorded and nothing moved until it can.
func TestPoolFillWaitsForTheQuoteCoinToBeRead(t *testing.T) {
	r := newPoolRig(t)
	r.pass()
	x, y := r.fill("f1", 0, b1, q1, true, 10_000, 11_000)
	r.chain.errs = map[string]error{q1.op(): errors.New("node unavailable")}
	if st := r.pass(); st.Errors != 2 {
		t.Fatalf("stats %+v", st)
	}
	r.want("the quote coin unread", b1, q1, 0, 0)
	if moves := r.store.PoolMoves(r.key); len(moves) != 0 {
		t.Fatalf("moves %+v", moves)
	}
	r.chain.errs = nil
	r.pass()
	r.want("read", x, y, 85_000, 106_000)
}

// Legacy version 1 pools are still followed through fills and distinguish their
// witness version strictly from version 2.
func TestLegacyPoolV1FillAndCrossVersionRejection(t *testing.T) {
	r := newPoolRigWithTemplate(t, covenant.SimPoolV1)
	if want := fmt.Sprintf("pool:%x", r.pool.Terms()); r.key != want {
		t.Fatalf("legacy v1 PoolKey = %q, want %q", r.key, want)
	}
	r.pass()
	x, y := r.fill("f1", 0, b1, q1, true, 10_000, 11_000)
	r.pass()
	r.want("v1 fill", x, y, 85_000, 106_000)
	if m := r.move("f1"); m.Withdrawn || !m.Sell || m.Base != 10_000 {
		t.Fatalf("v1 move = %+v, want sell 10000", m)
	}
	// A version 2 witness on a version 1 pool must not classify as a fill.
	p2 := r.pool
	p2.Template = covenant.SimPoolV2
	w2, err := p2.FillWitness(true)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.pool.Path(w2); got != "" {
		t.Fatalf("v1 pool accepted v2 witness path %q", got)
	}
}
