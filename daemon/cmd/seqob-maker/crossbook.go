package main

// crossbook.go keeps what a cross maker still offers, so many takers can trade against one
// offer at the same time. A lift reserves its slice; the offer on the relay is signed again
// at what is left, which also tells the relay that it can be lifted again; the slice comes
// back if its trade falls through. All prices come from the offer as first quoted, rounded
// in the maker's favour, so any split of it costs the maker no more than taking it whole.

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/client"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
)

type crossBook struct {
	mu       sync.Mutex
	o        *seqobv1.Offer // as last signed; its amounts are what rests while posted > 0
	posted   uint64         // base atoms resting on the relay, 0 for none
	base     uint64         // the offer as first quoted: base atoms, and the sats for them
	sats     uint64
	reverse  bool // the maker buys the asset and pays the BTC
	left     uint64
	reserved uint64 // in trades that may still fall through
	sold     uint64
	spendFee uint64
	expiry   time.Duration
	key      *btcec.PrivateKey
	ws       relayWriter
}

// relayWriter is the maker's connection to the relay (crossWS).
type relayWriter interface{ write(*seqobv1.To) error }

func newCrossBook(o *seqobv1.Offer, cfg crossMakerConfig, ws relayWriter) *crossBook {
	b := &crossBook{o: o, posted: o.GetBaseAmount(), base: o.GetBaseAmount(), left: o.GetBaseAmount(),
		sats: o.GetWantAmount(), reverse: o.GetCrossChain().GetDirection() == offer.DirAssetToBTC,
		spendFee: cfg.spendFee, expiry: cfg.expiry, key: cfg.makerKey, ws: ws}
	if b.reverse {
		b.sats = o.GetOfferAmount()
	}
	return b
}

// price is what `atoms` cost at the first quote's rate, rounded in the maker's favour.
func (b *crossBook) price(atoms uint64) uint64 {
	if b.reverse {
		return client.ProportionalBtcFloor(b.sats, atoms, b.base)
	}
	return client.ProportionalBtc(b.sats, atoms, b.base)
}

// priceFor is the price of a slice for a taker that computed `asked` from the signed offer
// it read. That offer may be a remainder, whose own rounding moves a slice by one sat: the
// taker's figure stands when it is the maker's or one sat better for the maker.
func (b *crossBook) priceFor(atoms, asked uint64) uint64 {
	p := b.price(atoms)
	if (!b.reverse && asked == p+1) || (b.reverse && asked > 0 && asked+1 == p) {
		return asked
	}
	return p
}

// restingPrice is what a hash-lock taker, which does not say what it computed, expects for a
// slice: the rate of the offer that rests.
func (b *crossBook) restingPrice(atoms uint64) uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.reverse {
		return client.ProportionalBtcFloor(b.o.GetOfferAmount(), atoms, b.o.GetBaseAmount())
	}
	return client.ProportionalBtc(b.o.GetWantAmount(), atoms, b.o.GetBaseAmount())
}

func (b *crossBook) remaining() uint64 { b.mu.Lock(); defer b.mu.Unlock(); return b.left }

// minFill is the least slice that settles above dust at the first quote's rate. Less than
// that left over is not offered.
func (b *crossBook) minFill() uint64 { return client.MinFillBase(b.sats, b.base, b.spendFee) }

type errSlice struct{ code, msg string }

func (e *errSlice) Error() string { return e.msg }

// take reserves a slice.
func (b *crossBook) take(atoms uint64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case atoms == 0:
		return &errSlice{"below_min_fill", "nothing was asked for"}
	case b.left == 0:
		return &errSlice{"offer_filled", "offer already taken; nothing is left"}
	case atoms > b.left:
		return &errSlice{"partly_taken", fmt.Sprintf("other trades took part of this offer; %d left", b.left)}
	case atoms < b.minFill():
		return &errSlice{"below_min_fill", fmt.Sprintf("take %d is below this offer's min_fill %d", atoms, b.minFill())}
	}
	b.left -= atoms
	b.reserved += atoms
	return nil
}

// giveBack returns a reserved slice whose trade fell through.
func (b *crossBook) giveBack(atoms uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reserved -= atoms
	b.left += atoms
	b.publish()
}

// unsell returns a slice that was sold until Bitcoin dropped its payment.
func (b *crossBook) unsell(atoms uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sold -= atoms
	b.left += atoms
	b.publish()
}

// lose ends a reserved slice that cannot be offered again.
func (b *crossBook) lose(atoms uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reserved -= atoms
	b.sold += atoms
}

// sell counts what was sold of a reserved slice (all of it, but for a hash-lock taker that
// funded less than it asked for) and reports the trade.
func (b *crossBook) sell(slice, atoms, sats uint64, txid string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if atoms > slice {
		atoms = slice
	}
	b.reserved -= slice
	b.left += slice - atoms
	b.sold += atoms
	b.report(atoms, sats, txid)
	b.publish()
}

// recordTrade reports a trade of an earlier process of this maker.
func (b *crossBook) recordTrade(atoms, sats uint64, txid string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.report(atoms, sats, txid)
	b.publish()
}

// report has the relay record a trade. It records one against a resting offer, at that
// offer's price, and takes its size off it: so the offer rests for a moment as exactly
// this trade, and publish then puts back what is left.
func (b *crossBook) report(atoms, sats uint64, txid string) {
	if atoms != b.posted || sats != b.restingSats() {
		b.submit(atoms, sats)
	}
	reportSettledTrade(b.ws, b.o, b.key, atoms, txid)
	b.posted = 0
}

func (b *crossBook) restingSats() uint64 {
	if b.reverse {
		return b.o.GetOfferAmount()
	}
	return b.o.GetWantAmount()
}

// refill quotes the whole size again once everything is sold (-requote).
func (b *crossBook) refill() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.left, b.sold = b.base-b.reserved, 0
	b.publish()
}

// done says nothing is left to trade and nothing can come back.
func (b *crossBook) done() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.reserved == 0 && b.sold > 0 && b.left < b.minFill()
}

// rest publishes what is left.
func (b *crossBook) rest() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.publish()
}

// again posts what is left on a new connection: the relay drops a maker's offers with its
// connection.
func (b *crossBook) again() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.posted = 0
	b.publish()
}

// publish makes the relay's copy what is left: the offer signed again at that size, or no
// offer when it is less than the least slice that settles. Signing again with nothing
// changed still tells the relay that the offer can be lifted.
func (b *crossBook) publish() {
	if b.left < b.minFill() {
		b.cancel()
		return
	}
	b.submit(b.left, b.price(b.left))
}

func (b *crossBook) submit(atoms, sats uint64) {
	b.o.BaseAmount, b.o.MinFill = atoms, client.MinFillBase(sats, atoms, b.spendFee)
	if b.reverse {
		b.o.OfferAmount, b.o.WantAmount = sats, atoms
	} else {
		b.o.OfferAmount, b.o.WantAmount = atoms, sats
	}
	// Never the bytes that rest already: the relay takes those for a replay and changes nothing.
	expires := uint64(time.Now().Add(b.expiry).Unix())
	if expires <= b.o.GetExpiresAtUnix() {
		expires = b.o.GetExpiresAtUnix() + 1
	}
	b.o.CreatedAtUnix, b.o.ExpiresAtUnix = uint64(time.Now().Unix()), expires
	if err := offer.SignOffer(b.o, b.key); err != nil {
		fmt.Printf("offer %s: re-sign failed: %v (not posted)\n", b.o.GetOfferId(), err)
		return
	}
	// A connection that is down posts it when it is back (again).
	if err := b.ws.write(&seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: b.o}}); err != nil {
		fmt.Printf("offer %s: not posted: %v\n", b.o.GetOfferId(), err)
		return
	}
	b.posted = atoms
}

func (b *crossBook) cancel() {
	if b.posted == 0 {
		return
	}
	b.posted = 0
	c := &seqobv1.OfferCancel{OfferId: b.o.GetOfferId(), Nonce: uint64(time.Now().UnixNano())}
	if err := offer.SignCancel(c, b.key); err != nil {
		fmt.Printf("offer %s: cancel: %v\n", b.o.GetOfferId(), err)
		return
	}
	if err := b.ws.write(&seqobv1.To{Msg: &seqobv1.To_OfferCancel{OfferCancel: c}}); err != nil {
		fmt.Printf("offer %s: cancel: %v\n", b.o.GetOfferId(), err)
	}
}

func (b *crossBook) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return fmt.Sprintf("%d of %d left, %d in open trades, %d traded", b.left, b.base, b.reserved, b.sold)
}

// refusal is what a taker is told of an error from take.
func refusal(err error) (code, msg string) {
	var e *errSlice
	if errors.As(err, &e) {
		return e.code, e.msg
	}
	return "failed", err.Error()
}
