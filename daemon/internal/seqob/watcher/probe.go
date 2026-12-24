package watcher

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
)

// SubmitProbe is the relay validator's liveness probe backed by the chain view:
// a COVENANT offer is accepted only if its advertised outpoint exists unspent at
// the tip, pays the program derived from its own signed terms, carries asset A
// explicitly, and holds at least the order's min_lot and at most the
// offer_amount its maker signed. Every other offer passes (the interactive and
// cross rails are proven at settlement, not at submit).
//
// An outpoint holding less than offer_amount is the order resting at its
// remainder: a part fill re-creates it under the same program at 2k+1, and the
// maker's signature (which leaves the outpoint out) still covers it. The probe
// returns what the outpoint holds and the relay lists the order at that size,
// so the signed offer can be posted again at its remainder, by its maker or by
// anyone holding it, after a relay restart. The rest of the order is the
// maker's signed terms; nothing in it is listed beyond what the maker signed.
//
// Without this, a submitted covenant with a bogus outpoint rested in the book
// until the watcher's next pass and cost that pass a window of getblock scans;
// and a maker could advertise more than it had locked.
//
// A node that cannot be asked is not chain evidence: the probe passes on an RPC
// error and leaves the decision to the watcher, which reconciles within its
// interval. It fails closed only on what the chain actually says.
//
// With Book set, the probe also refuses the remainder of a listed order to any
// key but the one that lists it (remainderOfAnother).
type SubmitProbe struct {
	Chain ChainView
	Book  Listings
}

// Listings is the part of the order book the submit probe reads.
// offerstore.Store implements it.
type Listings interface {
	// OfferAt is the offer listed at a covenant outpoint, if any.
	OfferAt(txid string, vout uint32) (*seqobv1.Offer, bool)
}

// InputReader is the part of a chain view that names the outpoint an input of
// a transaction spends, in a block or in the mempool. The node view has it.
type InputReader interface {
	InputOutpoint(txid string, input uint32) (prevTxid string, prevVout uint32, err error)
}

// ErrNotUnspent is the probe's refusal of an outpoint that is not in the UTXO
// set at the tip: spent (a fill or a refund), or gone.
var ErrNotUnspent = errors.New("is not an unspent output at the tip")

// CheckOffer implements validator.LivenessProbe.
func (p SubmitProbe) CheckOffer(_ context.Context, o *seqobv1.Offer) (uint64, error) {
	return ProbeListing(p.Chain, p.Book, o)
}

// ProbeCovenant is ProbeListing without a book: it checks the outpoint alone.
func ProbeCovenant(chain ChainView, o *seqobv1.Offer) (uint64, error) {
	return ProbeListing(chain, nil, o)
}

// ProbeListing is CheckOffer without the interface. It returns the atoms of
// asset A the order's outpoint holds, which the relay lists it at; 0 (no chain
// evidence: list at the signed size) for a non-covenant offer or when the chain
// could not be asked; and an error when the chain contradicts the offer, or
// when the outpoint is another listed maker's order resting again.
func ProbeListing(chain ChainView, book Listings, o *seqobv1.Offer) (uint64, error) {
	if offer.IsPool(o) {
		return ProbePool(chain, o)
	}
	if !offer.IsCovenant(o) || chain == nil {
		return 0, nil
	}
	if gt := o.GetGatedOrder(); gt != nil && medianNow(chain, time.Now()) >= offer.GatedDelistAt(gt) {
		return 0, fmt.Errorf("gated order expiry %d (delist at %d) has already passed", gt.GetExpiry(), offer.GatedDelistAt(gt))
	}
	c := CovEntry{Offer: o, Terms: o.GetCovenant(), Sim: o.GetSimplicityCovenant(), Round: o.GetRoundOrder(), Gated: o.GetGatedOrder()}
	exp, err := c.expect()
	if err != nil {
		return 0, fmt.Errorf("covenant terms: %w", err)
	}
	txid, vout := c.outpoint()
	st, err := chain.Inspect(txid, vout, exp.OrderSPKHex, exp.AssetADisplay)
	if err != nil {
		return 0, nil // node unavailable: not evidence; the watcher reconciles
	}
	if !st.Unspent {
		return 0, fmt.Errorf("covenant outpoint %s:%d %w", txid, vout, ErrNotUnspent)
	}
	if !strings.EqualFold(st.SPKHex, exp.OrderSPKHex) {
		return 0, fmt.Errorf("covenant outpoint does not pay the program derived from its terms")
	}
	if st.Confidential {
		return 0, fmt.Errorf("covenant outpoint %s:%d is confidential (its asset or amount is a commitment): the order's leaf reads only explicit amounts, so no fill can spend it", txid, vout)
	}
	if !strings.EqualFold(st.AssetDisplay, exp.AssetADisplay) {
		return 0, fmt.Errorf("covenant outpoint holds asset %s, not asset_a %s", st.AssetDisplay, exp.AssetADisplay)
	}
	if st.Value > o.GetOfferAmount() {
		return 0, fmt.Errorf("covenant outpoint holds %d atoms, more than the offer_amount %d its maker signed", st.Value, o.GetOfferAmount())
	}
	if st.Value < exp.MinLot {
		return 0, fmt.Errorf("covenant outpoint holds %d atoms, below the order's min_lot %d: no fill can take it", st.Value, exp.MinLot)
	}
	if err := remainderOfAnother(chain, book, o, txid, vout, exp); err != nil {
		return 0, err
	}
	return st.Value, nil
}

// remainderOfAnother refuses an outpoint that is a listed order resting again
// after a part fill, offered by another key than the one that lists the order.
//
// A part fill at input k re-creates the order at output 2k+1, and the watcher
// moves the listed order there once the fill is in a block. Until it has, the
// remainder is an unspent output at the order's program that no offer lists,
// and an order's terms are public: any key can sign an offer over them and
// name it. Such an offer would rest beside the order it copies, and take its
// fills' records, until the watcher followed the order there. The outpoint is
// that order's own, so only the maker that lists the order may name it.
//
// The outpoint is a remainder of a listed order when its index is 2k+1, input
// k of its transaction spends an outpoint the book lists, and that listed
// offer's terms make the same program. An output at 2k+1 under another program
// is not that order's remainder (a whole fill leaves the slot free). Where the
// chain cannot be asked there is no evidence and nothing is refused.
func remainderOfAnother(chain ChainView, book Listings, o *seqobv1.Offer, txid string, vout uint32, exp Expect) error {
	in, ok := chain.(InputReader)
	if book == nil || !ok || vout%2 == 0 {
		return nil
	}
	prevTxid, prevVout, err := in.InputOutpoint(txid, (vout-1)/2)
	if err != nil {
		return nil
	}
	listed, ok := book.OfferAt(prevTxid, prevVout)
	if !ok || listed.GetMakerPubkey() == o.GetMakerPubkey() {
		return nil
	}
	if !offer.IsCovenant(listed) {
		return nil
	}
	lc := CovEntry{Offer: listed, Terms: listed.GetCovenant(), Sim: listed.GetSimplicityCovenant(), Round: listed.GetRoundOrder(), Gated: listed.GetGatedOrder()}
	if le, err := lc.expect(); err != nil || !strings.EqualFold(le.OrderSPKHex, exp.OrderSPKHex) {
		return nil
	}
	return fmt.Errorf("covenant outpoint %s:%d is the order %s/%s resting again after a fill of %s:%d: until the relay has followed it there, only that order's maker lists it",
		txid, vout, listed.GetMakerPubkey(), listed.GetOfferId(), prevTxid, prevVout)
}
