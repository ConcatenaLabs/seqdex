package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/aejkcs50/seqdex/daemon/pkg/griefing"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
	"github.com/aejkcs50/seqdex/daemon/pkg/relayp2p"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// record is one signed message that seqobd serves as JSON and the mesh carries as
// the payload of an envelope.
type record struct {
	id      [32]byte // what /v1/relay/sync uses: the signed digest, or lockID
	slot    [32]byte // within a topic, a higher seq replaces a lower one
	seq     uint64
	maker   [32]byte
	expires uint64 // unix seconds, zero if set by block height
	payload []byte
	message interface{} // JSON body
}

// supersedes is the one order of records in a slot, for both directions of the
// bridge. Authors must raise seq with every new record. If one signs two records
// with the same seq, the lower ID wins, so that all bridges pick the same one in
// whatever order they see them. seqobd itself keeps the one it accepted first.
func (r *record) supersedes(o *record) bool {
	return o == nil || r.seq > o.seq || r.seq == o.seq && bytes.Compare(r.id[:], o.id[:]) < 0
}

var (
	errTopic      = errors.New("topic has no seqobd endpoint")
	errLockNotice = errors.New("malformed lock notice")
	verifier      = relaymesh.VerifierFunc(relayp2p.VerifySchnorr)
)

// bridgePath is the seqobd endpoint for a topic's records.
func bridgePath(t relaymesh.Topic) (string, error) {
	switch t.Kind() {
	case relaymesh.TopicLocks:
		return "/v1/locks", nil
	case relaymesh.TopicPerpMakers:
		return "/v1/perp/makers", nil
	case relaymesh.TopicPerpQuotes:
		if int(t.MarketID()) < perpmath.MarketCount {
			return fmt.Sprintf("/v1/perp/markets/%d/quotes", t.MarketID()), nil
		}
	}
	return "", fmt.Errorf("%w: %s", errTopic, t)
}

// parsePayload reads the payload of an envelope on topic t. Both perprelay
// messages travel in their own relay encoding.
func parsePayload(t relaymesh.Topic, payload []byte, now uint64) (*record, error) {
	switch t.Kind() {
	case relaymesh.TopicLocks:
		n, err := decodeLock(payload)
		if err != nil {
			return nil, err
		}
		return lockRecord(n)
	case relaymesh.TopicPerpMakers:
		o, err := perprelay.DecodeOffer(payload)
		if err != nil {
			return nil, err
		}
		return offerRecord(t, o, now)
	case relaymesh.TopicPerpQuotes:
		q, err := perprelay.DecodeQuote(payload)
		if err != nil {
			return nil, err
		}
		return quoteRecord(t, q, now)
	}
	return nil, errTopic
}

// parseList reads the answer to a GET of the topic's endpoint. It leaves out
// records that no peer could use.
func parseList(t relaymesh.Topic, body []byte, now uint64) ([]*record, error) {
	var list struct {
		Locks    []griefing.LockNotice          `json:"locks"`
		Makers   []perprelay.ClearingVaultOffer `json:"makers"`
		MarketID *uint8                         `json:"market_id"`
		Quotes   []perprelay.PerpQuote          `json:"quotes"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, err
	}
	var out []*record
	add := func(r *record, err error) {
		if err == nil {
			out = append(out, r)
		}
	}
	missing := false
	switch t.Kind() {
	case relaymesh.TopicLocks:
		missing = list.Locks == nil
		for _, n := range list.Locks {
			add(lockRecord(n))
		}
	case relaymesh.TopicPerpMakers:
		missing = list.Makers == nil
		for _, o := range list.Makers {
			add(offerRecord(t, o, now))
		}
	case relaymesh.TopicPerpQuotes:
		missing = list.Quotes == nil || list.MarketID == nil || *list.MarketID != t.MarketID()
		for _, q := range list.Quotes {
			add(quoteRecord(t, q, now))
		}
	}
	if missing {
		return nil, errResponse
	}
	return out, nil
}

func offerRecord(t relaymesh.Topic, o perprelay.ClearingVaultOffer, now uint64) (*record, error) {
	policy := perprelay.Policy{Genesis: t.Genesis(), Verifier: verifier}
	if err := policy.ValidateOffer(&o, now); err != nil {
		return nil, err
	}
	return &record{
		id: o.Digest(t.Genesis()), slot: o.Maker, seq: o.SeqNo, maker: o.Maker,
		expires: o.ExpiresAt, payload: o.Encode(), message: o,
	}, nil
}

const maxBPS = 10_000

// quoteRecord checks what needs no oracle, by the rules of perprelay. seqobd
// checks the quote against the medians of its relay view.
func quoteRecord(t relaymesh.Topic, q perprelay.PerpQuote, now uint64) (*record, error) {
	id := q.Digest(t.Genesis())
	market, err := perpmath.Lookup(int(q.MarketID))
	if err != nil || q.MarketID != t.MarketID() || q.MarketID == 0 && q.PricedInBTC {
		return nil, perprelay.ErrMarket
	}
	// seqobd refuses a quote whose session flag is wrong, so go by the flag.
	imr := market.IMRBPS
	if !q.SessionOpen {
		imr *= 2
	}
	switch {
	case q.QuoteID == [32]byte{}:
		return nil, perprelay.ErrQuoteID
	case q.Side != perprelay.Bid && q.Side != perprelay.Ask:
		return nil, perprelay.ErrSide
	case q.PriceE8 <= 0 || q.PriceE8 > perpmath.MaxPrice:
		return nil, perprelay.ErrPrice
	case q.SizeAtoms <= 0 || q.SizeAtoms > perpmath.MaxQuantity:
		return nil, perprelay.ErrSize
	case int64(q.MaxIMRBPS) < imr || q.MaxIMRBPS > maxBPS:
		return nil, perprelay.ErrMargin
	case q.ExpiresAt <= now:
		return nil, perprelay.ErrExpired
	case q.ExpiresAt-now > relaymesh.DefaultMaxTTL:
		return nil, perprelay.ErrTTL
	case !verifier.Verify(q.Maker, id, q.Signature):
		return nil, perprelay.ErrSignature
	}
	slot := append(q.Maker[:], q.QuoteID[:]...)
	if q.PricedInBTC {
		slot = append(slot, 1)
	}
	return &record{
		id: id, slot: sha256.Sum256(slot), seq: q.StateSeqHint, maker: q.Maker,
		expires: q.ExpiresAt, payload: q.Encode(), message: q,
	}, nil
}

// A lock notice travels as the fields of LockTerms.Digest, in that order and
// encoding, followed by the BIP-322 signature: wire txid, vout_u32le,
// lock_script, deadline_u32le, maker, signature.
const (
	lockTermsLen     = 32 + 4 + 34 + 4 + 32
	maxLockSignature = 512 // a simple P2WPKH proof takes 109 bytes
)

func encodeLock(n griefing.LockNotice) []byte {
	b := make([]byte, 0, lockTermsLen+len(n.Signature))
	b = append(b, n.Bitcoin.TxID[:]...)
	b = binary.LittleEndian.AppendUint32(b, n.Bitcoin.Vout)
	b = append(b, n.LockScript[:]...)
	b = binary.LittleEndian.AppendUint32(b, n.Deadline)
	b = append(b, n.Maker[:]...)
	return append(b, n.Signature...)
}

func decodeLock(b []byte) (griefing.LockNotice, error) {
	var n griefing.LockNotice
	if len(b) <= lockTermsLen || len(b) > lockTermsLen+maxLockSignature {
		return n, errLockNotice
	}
	copy(n.Bitcoin.TxID[:], b)
	n.Bitcoin.Vout = binary.LittleEndian.Uint32(b[32:])
	copy(n.LockScript[:], b[36:])
	n.Deadline = binary.LittleEndian.Uint32(b[70:])
	copy(n.Maker[:], b[74:])
	n.Signature = append([]byte(nil), b[lockTermsLen:]...)
	return n, nil
}

// A deadline is a block height after that of the lock's anchor, and leaves room
// for the emergency refund.
const (
	minLockDeadline = 2
	maxLockDeadline = txscript.LockTimeThreshold - griefing.LongstopBlocks - 1
)

// lockRecord checks the form only, by the rules of griefing. The signature is over
// a script that just seqobd's own evidence can name. As anyone can attach a bad
// signature to the terms of a lock, the ID must cover the signature too, so that
// such a notice never stands for the real one. Conflicting notices for one
// outpoint are likewise kept apart, for that evidence to pick one.
func lockRecord(n griefing.LockNotice) (*record, error) {
	if n.Maker == [32]byte{} || n.Bitcoin.TxID == [32]byte{} || n.Bitcoin.Vout == ^uint32(0) ||
		n.LockScript[0] != 0x51 || n.LockScript[1] != 32 || n.LockScript == [34]byte{0x51, 32} ||
		n.Deadline < minLockDeadline || n.Deadline > maxLockDeadline || !lockWitness(n.Signature) {
		return nil, errLockNotice
	}
	payload := encodeLock(n)
	id := lockID(payload)
	return &record{id: id, slot: id, maker: n.Maker, payload: payload, message: n}, nil
}

// lockID must match the one in package api, which /v1/relay/sync uses.
func lockID(payload []byte) [32]byte { return sha256.Sum256(payload) }

// lockWitness reports whether a BIP-322 signature is the witness stack of a
// key-path P2TR or a P2WPKH spend, the only ones that seqobd accepts.
func lockWitness(signature []byte) bool {
	reader := bytes.NewReader(signature)
	count, err := wire.ReadVarInt(reader, 0)
	if err != nil || count != 1 && count != 2 {
		return false
	}
	var items [2][]byte
	for i := range items[:count] {
		if items[i], err = wire.ReadVarBytes(reader, 0, 73, "witness"); err != nil {
			return false
		}
	}
	sig, key := items[0], items[1]
	if reader.Len() != 0 || len(sig) == 0 {
		return false
	}
	all := sig[len(sig)-1] == byte(txscript.SigHashAll)
	if count == 1 {
		return len(sig) == schnorr.SignatureSize || len(sig) == schnorr.SignatureSize+1 && all
	}
	return all && len(key) == 33 && (key[0] == 2 || key[0] == 3) && canonicalDER(sig[:len(sig)-1])
}

// canonicalDER applies the signature encoding rules of txscript. The parser alone
// would let trailing bytes and a high S pass, which encoding it again does not.
func canonicalDER(der []byte) bool {
	sig, err := ecdsa.ParseDERSignature(der)
	return err == nil && bytes.Equal(sig.Serialize(), der)
}
