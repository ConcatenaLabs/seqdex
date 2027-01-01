package seqdex1

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"strings"
)

// ErrZeroOffer refuses a price with no offered amount.
var ErrZeroOffer = errors.New("price has a zero offer_amount")

// Price is the exact rational want_amount / offer_amount. The lower it is, the
// better for the taker.
type Price struct {
	Want, Offer uint64
}

// Cmp is -1, 0 or 1 as p is below, equal to or above q. It compares
// cross-products at 128 bits, so no amount overflows and nothing is rounded.
func (p Price) Cmp(q Price) (int, error) {
	if p.Offer == 0 || q.Offer == 0 {
		return 0, ErrZeroOffer
	}
	return p.cmp(q), nil
}

func (p Price) cmp(q Price) int {
	ph, pl := bits.Mul64(p.Want, q.Offer)
	qh, ql := bits.Mul64(q.Want, p.Offer)
	if c := cmpU64(ph, qh); c != 0 {
		return c
	}
	return cmpU64(pl, ql)
}

func cmpU64(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// FundedOffer is an offer resting in a confirmed output.
type FundedOffer struct {
	Price
	// The output's position in the chain.
	BlockHeight, TxIndex, Vout uint32
	MakerPubkey, OfferID       string
}

// UnfundedOffer is an interactive or quoted offer, which only its maker settles.
type UnfundedOffer struct {
	Price
	SignedCreatedAt uint64 // unix seconds, signed by the maker
	LocalFirstSeen  uint64 // unix seconds, when this client first saw the offer
	// MakerPubkey and OfferID together identify the offer.
	MakerPubkey, OfferID string
}

// SortFundedOffers returns the order walk over one side of one market: price
// ascending, then (block height, transaction index, output index) ascending.
// Every client with the same set computes the same walk.
//
// Only one offer rests in an output. If a set names an output twice at one price,
// the maker key and then the offer id order the two, so that the input order
// still does not matter. offers is left as it was.
func SortFundedOffers(offers []FundedOffer) ([]FundedOffer, error) {
	out := append([]FundedOffer(nil), offers...)
	for i := range out {
		if out[i].Offer == 0 {
			return nil, fmt.Errorf("offer %d: %w", i, ErrZeroOffer)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := &out[i], &out[j]
		return firstNonZero(
			a.Price.cmp(b.Price),
			cmpU64(uint64(a.BlockHeight), uint64(b.BlockHeight)),
			cmpU64(uint64(a.TxIndex), uint64(b.TxIndex)),
			cmpU64(uint64(a.Vout), uint64(b.Vout)),
			strings.Compare(a.MakerPubkey, b.MakerPubkey),
			strings.Compare(a.OfferID, b.OfferID),
		) < 0
	})
	return out, nil
}

// SortUnfundedOffers returns the order walk over one side of one market: price
// ascending, then min(SignedCreatedAt, LocalFirstSeen), then SHA256(OfferID) as
// bytes. Two makers can choose one offer id, so the maker key is last. offers is
// left as it was.
func SortUnfundedOffers(offers []UnfundedOffer) ([]UnfundedOffer, error) {
	type keyed struct {
		UnfundedOffer
		time uint64
		id   [32]byte
	}
	ks := make([]keyed, len(offers))
	for i, o := range offers {
		if o.Offer == 0 {
			return nil, fmt.Errorf("offer %d: %w", i, ErrZeroOffer)
		}
		t := o.SignedCreatedAt
		if o.LocalFirstSeen < t {
			t = o.LocalFirstSeen
		}
		ks[i] = keyed{o, t, sha256.Sum256([]byte(o.OfferID))}
	}
	sort.Slice(ks, func(i, j int) bool {
		a, b := &ks[i], &ks[j]
		return firstNonZero(
			a.Price.cmp(b.Price),
			cmpU64(a.time, b.time),
			bytes.Compare(a.id[:], b.id[:]),
			strings.Compare(a.MakerPubkey, b.MakerPubkey),
		) < 0
	})
	out := make([]UnfundedOffer, len(ks))
	for i := range ks {
		out[i] = ks[i].UnfundedOffer
	}
	return out, nil
}

func firstNonZero(cs ...int) int {
	for _, c := range cs {
		if c != 0 {
			return c
		}
	}
	return 0
}
