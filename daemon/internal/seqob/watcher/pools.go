package watcher

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offerstore"
	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
)

// A pool (seqdex/pool) rests at two coins, its base coin and its quote coin,
// at one address. Each of its two offers lists what its own coin holds above
// that coin's reserve: a pool lists only what it holds. A fill spends both
// coins, the base coin at input j, and re-creates the pool at the spender's
// outputs 2j and 2j+1; the maker's withdrawal spends them anywhere.
//
// The follower reads the pool's base coin every pass. Unspent: both coins are
// checked and each side listed at its depth. Spent by an unconfirmed
// transaction: both sides are held at 0 (nothing can fill them until it
// settles). Spent in a block: a fill moves both offers to the new coins; a
// withdrawal holds them at 0 until it is final, then delists them. Every move
// is kept, and when its transaction leaves the active chain (a Bitcoin-driven
// reorg) the pool returns to the coins it rested at before it.
//
// The pool's program pairs a base coin with any quote coin at the pool's
// script, and anyone can pay a coin to that script. So a fill of one listed
// coin need not spend the other: the base coin may be filled beside a quote
// coin the pool does not list, and the listed quote coin beside such a base
// coin. Each listed coin is therefore followed by its own spend: the base coin
// at input j to output 2j, the quote coin at input j+1 to output 2j+1, and a
// coin the fill did not spend stays where it is. Neither a coin left unspent
// nor a coin a stranger paid in takes the listing off the pool's own coins.

// PoolBook is the part of the order book the pool follower moves.
type PoolBook interface {
	SnapshotPools() []offerstore.PoolEntry
	RepointPool(k offerstore.Key, baseTxid string, baseVout uint32, quoteTxid string, quoteVout uint32, active uint64)
	ReconcilePool(k offerstore.Key, active uint64)
	RemovePool(k offerstore.Key, status seqobv1.OfferStatus) error
	RecordPoolMove(m offerstore.PoolMove)
}

type poolCoins struct {
	baseTxid  string
	baseVout  uint32
	quoteTxid string
	quoteVout uint32
}

type poolStep struct {
	prev          poolCoins
	spender       string
	withdraw      bool
	required      int64
	final         bool
	removed       bool
	move          offerstore.PoolMove
	block         string
	height        int64
	blockAnchor   int64
	verifiedTip   int64
	verifiedEpoch uint64
}

// poolSide is what the follower needs of one listed side.
type poolSide struct {
	pool  covenant.SimPool
	spk   []byte
	key   string
	ask   bool
	coins poolCoins
}

func readPoolSide(o *seqobv1.Offer) (poolSide, error) {
	var s poolSide
	p, err := offer.PoolOf(o.GetPool())
	if err != nil {
		return s, err
	}
	spk, err := p.Script()
	if err != nil {
		return s, err
	}
	bt, bv, qt, qv, _ := offer.PoolCoins(o)
	k, _ := offer.PoolKey(o)
	return poolSide{pool: p, spk: spk, key: k, ask: offer.PoolIsAsk(o), coins: poolCoins{bt, bv, qt, qv}}, nil
}

// depth is what this side lists from what the coins hold, never above what its
// maker signed: the ask what the base coin holds above its reserve, the bid
// what the quote coin holds above its.
func (s poolSide) depth(x, y uint64, o *seqobv1.Offer) uint64 {
	a, b := s.pool.Depth(x, y)
	d := b
	if s.ask {
		d = a
	}
	if d > o.GetOfferAmount() {
		d = o.GetOfferAmount()
	}
	return d
}

func readCoin(chain ChainView, txid string, vout uint32, spk []byte, asset [32]byte) (CovState, error) {
	st, err := chain.Inspect(txid, vout, hex.EncodeToString(spk), displayOf(asset))
	if err != nil {
		return st, err
	}
	if st.Unspent {
		switch {
		case !strings.EqualFold(st.SPKHex, hex.EncodeToString(spk)):
			return st, fmt.Errorf("pool coin %s:%d does not pay the pool's script, the one its terms make", txid, vout)
		case st.Confidential:
			return st, fmt.Errorf("pool coin %s:%d is confidential: the pool's program reads only explicit amounts", txid, vout)
		case !strings.EqualFold(st.AssetDisplay, displayOf(asset)):
			return st, fmt.Errorf("pool coin %s:%d holds asset %s, not %s", txid, vout, st.AssetDisplay, displayOf(asset))
		}
	}
	return st, nil
}

// ErrPoolDrained is ProbePool's refusal of a side whose coin holds nothing
// above its reserve. A post is refused for it; a side the relay already listed
// (read back from its covenant book) is kept, held at 0, and the follower lists
// it again once a fill refills its coin.
var ErrPoolDrained = errors.New("holds nothing above its reserve")

// ProbePool checks a side of a pool when it is posted: both coins unspent at
// the pool's script, holding the pool's two assets explicitly, and something
// above the side's reserve. It returns what the side lists (offer units,
// never above offer_amount); 0 when the chain could not be asked.
func ProbePool(chain ChainView, o *seqobv1.Offer) (uint64, error) {
	if !offer.IsPool(o) || chain == nil {
		return 0, nil
	}
	s, err := readPoolSide(o)
	if err != nil {
		return 0, fmt.Errorf("pool terms: %w", err)
	}
	xs, err := readCoin(chain, s.coins.baseTxid, s.coins.baseVout, s.spk, s.pool.Base)
	if err != nil {
		if xs.Unspent {
			return 0, err
		}
		return 0, nil // the node could not be asked: no evidence
	}
	ys, err := readCoin(chain, s.coins.quoteTxid, s.coins.quoteVout, s.spk, s.pool.Quote)
	if err != nil {
		if ys.Unspent {
			return 0, err
		}
		return 0, nil
	}
	if !xs.Unspent {
		return 0, fmt.Errorf("the pool's base coin %s:%d %w", s.coins.baseTxid, s.coins.baseVout, ErrNotUnspent)
	}
	if !ys.Unspent {
		return 0, fmt.Errorf("the pool's quote coin %s:%d %w", s.coins.quoteTxid, s.coins.quoteVout, ErrNotUnspent)
	}
	d := s.depth(xs.Value, ys.Value, o)
	if d == 0 {
		side, reserve := "quote coin", s.pool.ReserveQuote
		if s.ask {
			side, reserve = "base coin", s.pool.ReserveBase
		}
		return 0, fmt.Errorf("the pool's %s %w %d: this side has nothing to fill", side, ErrPoolDrained, reserve)
	}
	return d, nil
}

// reconcilePools runs the pool follower over every listed side.
func (w *Watcher) reconcilePools(pb PoolBook, tipHeight int64, passEpoch uint64, a AnchorTip, anchorKnown bool, pass *passStatusCache, steady SteadyFloor, steadyOk bool, st *Stats) {
	if w.poolTracks == nil {
		w.poolTracks = map[offerstore.Key][]*poolStep{}
	}
	for _, e := range pb.SnapshotPools() {
		s, err := readPoolSide(e.Offer)
		if err != nil {
			st.Errors++
			continue
		}
		if !w.recheckPool(pb, e, s, tipHeight, passEpoch, a, anchorKnown, pass, steady, steadyOk, st) {
			continue
		}
		if w.lastWithdrawn(e.Key) {
			continue
		}
		xs, err := readCoin(w.chain, s.coins.baseTxid, s.coins.baseVout, s.spk, s.pool.Base)
		if err != nil {
			st.Errors++
			w.log.Printf("watcher: pool %s/%s: base coin: %v", e.Key.MakerPubkey, e.Key.OfferID, err)
			pb.ReconcilePool(e.Key, 0)
			continue
		}
		switch {
		case xs.Unspent:
			ys, err := readCoin(w.chain, s.coins.quoteTxid, s.coins.quoteVout, s.spk, s.pool.Quote)
			switch {
			case err != nil:
				pb.ReconcilePool(e.Key, 0)
			case ys.Unspent:
				st.Live++
				pb.ReconcilePool(e.Key, s.depth(xs.Value, ys.Value, e.Offer))
			case ys.SpenderTxid != "" && !ys.SpenderConfirmed:
				st.Pending++
				pb.ReconcilePool(e.Key, 0)
			case ys.Spender != nil:
				// The quote coin is spent and the base coin is not: a fill beside
				// another base coin at the pool's script, or the maker's withdrawal.
				w.recordQuoteSpend(pb, e, s, xs.Value, ys.Spender, a, anchorKnown, st)
			default:
				st.Ghost++
				pb.ReconcilePool(e.Key, 0)
			}
		case xs.SpenderTxid != "" && !xs.SpenderConfirmed:
			st.Pending++
			pb.ReconcilePool(e.Key, 0)
		case xs.Spender != nil:
			w.recordPoolSpend(pb, e, s, xs.Spender, a, anchorKnown, st)
		default:
			st.Ghost++
			pb.ReconcilePool(e.Key, 0)
		}
	}
}

func (w *Watcher) lastWithdrawn(k offerstore.Key) bool {
	tr := w.poolTracks[k]
	return len(tr) > 0 && tr[len(tr)-1].withdraw
}

// recheckPool measures every recorded move of a side, oldest first; the first
// whose transaction left the active chain undoes it and every move after it,
// and the pool rests again where it rested before. It returns false when the
// side left the book.
func (w *Watcher) recheckPool(pb PoolBook, e offerstore.PoolEntry, s poolSide, tipHeight int64, passEpoch uint64, a AnchorTip, anchorKnown bool, pass *passStatusCache, steady SteadyFloor, steadyOk bool, st *Stats) bool {
	tr := w.poolTracks[e.Key]
	for i, step := range tr {
		if steadyOk && step.final && (!step.withdraw || step.removed || i < len(tr)-1) && steady.Covers(step.height, step.blockAnchor, step.verifiedTip, step.verifiedEpoch, step.required, a.Height) {
			continue
		}
		ts, err := pass.txStatus(step.spender, step.block)
		if err != nil {
			step.verifiedTip = 0
			step.verifiedEpoch = 0
			st.Errors++
			return true
		}
		if !ts.InChain {
			why := "its transaction left the active chain"
			if ts.InMempool {
				why = "its block left the active chain (its transaction is in the mempool again)"
			}
			for j := len(tr) - 1; j >= i; j-- {
				m := tr[j].move
				m.State, m.Reason = offerstore.FillUndone, why
				pb.RecordPoolMove(m)
				st.Undone++
				w.log.Printf("watcher: pool %s/%s move %s UNDONE: %s", e.Key.MakerPubkey, e.Key.OfferID, short(tr[j].spender), why)
			}
			p := tr[i].prev
			pb.RepointPool(e.Key, p.baseTxid, p.baseVout, p.quoteTxid, p.quoteVout, 0)
			w.poolTracks[e.Key] = tr[:i]
			return true
		}
		step.block = ts.Block
		step.height = ts.Height
		step.blockAnchor = ts.BlockAnchor
		if passEpoch > 0 && ts.Height > 0 && ts.Height <= tipHeight && pass.isAncestorOfTip(ts.Block, ts.Height) {
			step.verifiedTip = tipHeight
			step.verifiedEpoch = passEpoch
		} else {
			step.verifiedTip = 0
			step.verifiedEpoch = 0
		}
		depth, _, final := finality(ts, a, anchorKnown, step.required)
		m := step.move
		m.Block, m.Height, m.AnchorDepth, m.State = ts.Block, ts.Height, depth, offerstore.FillConfirmed
		if final {
			m.State = offerstore.FillFinal
		}
		if m != step.move {
			pb.RecordPoolMove(m)
			step.move = m
		}
		if final && !step.final {
			step.final = true
			st.Final++
		} else if !final && anchorKnown && step.final {
			step.final = false
		}
		if final && step.withdraw && i == len(tr)-1 && !step.removed {
			w.log.Printf("watcher: pool %s/%s withdrawn by its maker in %s, FINAL: delisted", e.Key.MakerPubkey, e.Key.OfferID, short(step.spender))
			if err := pb.RemovePool(e.Key, seqobv1.OfferStatus_OFFER_STATUS_CANCELLED); err != nil {
				st.Errors++
			} else {
				step.removed = true
			}
			return false
		}
	}
	return true
}

// poolAgain reads output i of a spend as the pool resting again in asset: an
// explicit output of it at the pool's script, without a nonce.
func (s poolSide) poolAgain(outs []covenant.Output, i uint64, asset [32]byte) (uint64, bool) {
	if i >= uint64(len(outs)) {
		return 0, false
	}
	o := outs[i]
	ok := o.AssetExplicit && o.ValueExplicit && o.Asset == asset && !o.HasNonce && string(o.Script) == string(s.spk)
	return o.Value, ok
}

// roundPrice is the price of the clearing round outs belong to, if any.
func roundPrice(outs []covenant.Output) *offerstore.RoundPrice {
	if len(outs) > 0 {
		if p, ok := covenant.ReadClearing(outs[len(outs)-1].Script); ok {
			return &offerstore.RoundPrice{Base: displayOf(p.Base), Quote: displayOf(p.Quote), N: p.N, D: p.D}
		}
	}
	return nil
}

// recordPoolSpend records a confirmed spend of a side's base coin: a fill that
// re-creates the pool at 2j and 2j+1, or anything else, the maker's withdrawal
// (held at 0, delisted once final). A fill moves the base coin to 2j. It moves
// the quote coin to 2j+1 only when the coin it spent at input j+1 is the one
// this side lists; beside any other quote coin at the pool's script, the
// listed quote coin is where it was.
func (w *Watcher) recordPoolSpend(pb PoolBook, e offerstore.PoolEntry, s poolSide, sp *SpenderTx, a AnchorTip, anchorKnown bool, st *Stats) {
	ts, err := w.chain.TxStatus(sp.Txid)
	if err != nil || !ts.InChain {
		pb.ReconcilePool(e.Key, 0)
		return
	}
	j := uint64(sp.Input)
	outs := sp.Outputs
	path := s.pool.Path(sp.Witness)
	x1, okx := s.poolAgain(outs, 2*j, s.pool.Base)
	y1, oky := s.poolAgain(outs, 2*j+1, s.pool.Quote)
	step := &poolStep{prev: s.coins, spender: sp.Txid, required: w.required(e.Offer)}
	m := offerstore.PoolMove{Pool: s.key, Txid: sp.Txid, Input: sp.Input, Block: ts.Block, Height: ts.Height,
		State: offerstore.FillConfirmed}
	depth, _, final := finality(ts, a, anchorKnown, step.required)
	m.AnchorDepth = depth
	if final {
		m.State = offerstore.FillFinal
	}
	if (path == "sell" || path == "buy") && okx && oky {
		ys, err := readCoin(w.chain, s.coins.quoteTxid, s.coins.quoteVout, s.spk, s.pool.Quote)
		if err != nil {
			// Which quote coin the fill spent cannot be told now: the next pass asks again.
			st.Errors++
			pb.ReconcilePool(e.Key, 0)
			return
		}
		quoteTxid, quoteVout, y, active := sp.Txid, uint32(2*j+1), y1, s.depth(x1, y1, e.Offer)
		if paired := !ys.Unspent && ys.SpenderTxid == sp.Txid && ys.Spender != nil && uint64(ys.Spender.Input) == j+1; !paired {
			// The fill took another quote coin: the listed one is as the chain
			// shows it, and a later pass follows it if it was spent elsewhere.
			quoteTxid, quoteVout, y, active = s.coins.quoteTxid, s.coins.quoteVout, 0, 0
			if ys.Unspent {
				y, active = ys.Value, s.depth(x1, ys.Value, e.Offer)
			}
		}
		x0 := sp.PrevValue
		m.Sell, m.X1, m.Y1 = path == "sell", x1, y
		if m.Sell && x0 >= x1 {
			m.Base = x0 - x1
		} else if !m.Sell && x1 >= x0 {
			m.Base = x1 - x0
		}
		m.Price = roundPrice(outs)
		step.move = m
		step.final = final
		w.poolTracks[e.Key] = append(w.poolTracks[e.Key], step)
		pb.RecordPoolMove(m)
		st.PartialFill++
		w.log.Printf("watcher: pool %s/%s FILL %s (%s %d base): rests again at %s:%d and %s:%d, %d base and %d quote",
			e.Key.MakerPubkey, e.Key.OfferID, short(sp.Txid), path, m.Base, short(sp.Txid), 2*j, short(quoteTxid), quoteVout, x1, y)
		pb.RepointPool(e.Key, sp.Txid, uint32(2*j), quoteTxid, quoteVout, active)
		return
	}
	m.Withdrawn = true
	step.move, step.withdraw, step.final = m, true, final
	w.poolTracks[e.Key] = append(w.poolTracks[e.Key], step)
	pb.RecordPoolMove(m)
	st.Filled++
	pb.ReconcilePool(e.Key, 0)
	w.log.Printf("watcher: pool %s/%s withdrawn by its maker in %s; held until final, then delisted", e.Key.MakerPubkey, e.Key.OfferID, short(sp.Txid))
	if final {
		if err := pb.RemovePool(e.Key, seqobv1.OfferStatus_OFFER_STATUS_CANCELLED); err != nil {
			st.Errors++
		} else {
			step.removed = true
		}
	}
}

// recordQuoteSpend records a confirmed spend of a side's quote coin while its
// base coin, holding x, is unspent. The quote coin leaves only beside a base
// coin at the input before it; when that is another base coin at the pool's
// script and the spend re-creates the pool at that coin's 2j and 2j+1, it is a
// fill: the quote coin rests again at 2j+1 and the listed base coin where it
// was. Anything else is the maker's withdrawal of the quote coin, and the side
// is held at 0.
func (w *Watcher) recordQuoteSpend(pb PoolBook, e offerstore.PoolEntry, s poolSide, x uint64, sp *SpenderTx, a AnchorTip, anchorKnown bool, st *Stats) {
	ts, err := w.chain.TxStatus(sp.Txid)
	if err != nil || !ts.InChain || sp.Input == 0 || s.pool.Path(sp.Witness) != "pair" {
		pb.ReconcilePool(e.Key, 0)
		return
	}
	j := uint64(sp.Input) - 1
	_, okx := s.poolAgain(sp.Outputs, 2*j, s.pool.Base)
	y1, oky := s.poolAgain(sp.Outputs, 2*j+1, s.pool.Quote)
	if !okx || !oky {
		pb.ReconcilePool(e.Key, 0)
		return
	}
	step := &poolStep{prev: s.coins, spender: sp.Txid, required: w.required(e.Offer)}
	// A sell takes quote in and a buy pays it out; the base that moved did so on
	// a coin this side does not list.
	y0 := sp.PrevValue
	m := offerstore.PoolMove{Pool: s.key, Txid: sp.Txid, Input: uint32(j), Block: ts.Block, Height: ts.Height,
		Sell: y1 > y0, X1: x, Y1: y1, Price: roundPrice(sp.Outputs), State: offerstore.FillConfirmed}
	if m.Quote = y0 - y1; m.Sell {
		m.Quote = y1 - y0
	}
	depth, _, final := finality(ts, a, anchorKnown, step.required)
	m.AnchorDepth = depth
	if final {
		m.State = offerstore.FillFinal
	}
	step.move, step.final = m, final
	w.poolTracks[e.Key] = append(w.poolTracks[e.Key], step)
	pb.RecordPoolMove(m)
	st.PartialFill++
	w.log.Printf("watcher: pool %s/%s FILL %s beside another base coin (%d quote): its quote coin rests again at %s:%d with %d, its base coin where it was",
		e.Key.MakerPubkey, e.Key.OfferID, short(sp.Txid), m.Quote, short(sp.Txid), 2*j+1, y1)
	pb.RepointPool(e.Key, s.coins.baseTxid, s.coins.baseVout, sp.Txid, uint32(2*j+1), s.depth(x, y1, e.Offer))
}
