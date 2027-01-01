// Package relaymesh is the transport-independent core of the SeqDEX relay mesh:
// canonical gossip topics, the rules a signed soft-state envelope must pass, a
// bounded store of the envelopes that did, and the range-based set
// reconciliation two peers use to find what each is missing.
//
// It does no I/O and reads no clock. Callers supply the time, the signature
// verifier and the network.
package relaymesh

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Reasons a topic is refused, for errors.Is.
var (
	ErrTopic     = errors.New("malformed topic")
	ErrGenesis   = errors.New("invalid genesis hash")
	ErrNamespace = errors.New("invalid namespace")
	ErrPair      = errors.New("invalid asset pair")
	ErrMarketID  = errors.New("invalid perp market id")
)

// Namespace separates the explicit book from the confidential one.
type Namespace string

const (
	NamespaceExplicit     Namespace = "explicit"
	NamespaceConfidential Namespace = "confidential"
)

// TopicKind is the shape of a topic.
type TopicKind uint8

const (
	TopicOffers     TopicKind = iota + 1 // /seqdex/<genesis>/<namespace>/<base>-<quote>
	TopicLocks                           // /seqdex/<genesis>/locks
	TopicPerpMakers                      // /seqdex/<genesis>/perp/makers
	TopicPerpQuotes                      // /seqdex/<genesis>/perp/<market_id>/quotes
)

// MaxTickerLen bounds an asset named by ticker rather than by asset id.
const MaxTickerLen = 16

const (
	topicRoot   = "seqdex"
	assetHexLen = 64
	// The longest topic is a confidential pair of two asset ids.
	maxTopicLen = len("/"+topicRoot+"/") + 64 + len("/confidential/") + 2*assetHexLen + 1
)

// Topic is a valid topic. Only the constructors and ParseTopic make one, so each
// Topic has exactly one string form and Topics can be compared with ==. The zero
// Topic is not valid.
type Topic struct {
	genesis     [32]byte
	kind        TopicKind
	namespace   Namespace
	base, quote string
	marketID    uint8
}

// OfferTopic is the topic of one pair's book. Each asset is a 64-digit lowercase
// hex asset id or a ticker of 1 to MaxTickerLen ASCII letters and digits. Ticker
// case is preserved, but a pair may not differ by case alone.
func OfferTopic(genesis [32]byte, ns Namespace, base, quote string) (Topic, error) {
	if ns != NamespaceExplicit && ns != NamespaceConfidential {
		return Topic{}, fmt.Errorf("%w: %q", ErrNamespace, string(ns))
	}
	for _, a := range []string{base, quote} {
		if err := checkAsset(a); err != nil {
			return Topic{}, err
		}
	}
	if strings.EqualFold(base, quote) {
		return Topic{}, fmt.Errorf("%w: base and quote are both %s", ErrPair, base)
	}
	return Topic{genesis: genesis, kind: TopicOffers, namespace: ns, base: base, quote: quote}, nil
}

// LocksTopic is the topic of open-lock notices.
func LocksTopic(genesis [32]byte) Topic {
	return Topic{genesis: genesis, kind: TopicLocks}
}

// PerpMakersTopic is the topic of clearing maker advertisements.
func PerpMakersTopic(genesis [32]byte) Topic {
	return Topic{genesis: genesis, kind: TopicPerpMakers}
}

// PerpQuotesTopic is the topic of one perp market's firm quotes.
func PerpQuotesTopic(genesis [32]byte, marketID uint8) Topic {
	return Topic{genesis: genesis, kind: TopicPerpQuotes, marketID: marketID}
}

// Genesis is the chain's genesis hash, in the byte order of its hex form.
func (t Topic) Genesis() [32]byte { return t.genesis }

// Kind is zero for the zero Topic only.
func (t Topic) Kind() TopicKind { return t.kind }

// Namespace is empty unless Kind is TopicOffers.
func (t Topic) Namespace() Namespace { return t.namespace }

// Base is empty unless Kind is TopicOffers.
func (t Topic) Base() string { return t.base }

// Quote is empty unless Kind is TopicOffers.
func (t Topic) Quote() string { return t.quote }

// MarketID is meaningful when Kind is TopicPerpQuotes.
func (t Topic) MarketID() uint8 { return t.marketID }

// String is the canonical form, or "" for the zero Topic.
func (t Topic) String() string {
	root := "/" + topicRoot + "/" + hex.EncodeToString(t.genesis[:]) + "/"
	switch t.kind {
	case TopicOffers:
		return root + string(t.namespace) + "/" + t.base + "-" + t.quote
	case TopicLocks:
		return root + "locks"
	case TopicPerpMakers:
		return root + "perp/makers"
	case TopicPerpQuotes:
		return root + "perp/" + strconv.Itoa(int(t.marketID)) + "/quotes"
	}
	return ""
}

// ParseTopic accepts exactly the strings Topic.String writes.
func ParseTopic(s string) (Topic, error) {
	if len(s) > maxTopicLen {
		return Topic{}, fmt.Errorf("%w: %d bytes", ErrTopic, len(s))
	}
	// A leading slash makes the first segment empty.
	seg := strings.Split(s, "/")
	if len(seg) < 4 || seg[0] != "" || seg[1] != topicRoot {
		return Topic{}, fmt.Errorf("%w: %q", ErrTopic, s)
	}
	genesis, err := ParseGenesis(seg[2])
	if err != nil {
		return Topic{}, err
	}
	rest := seg[3:]
	switch {
	case rest[0] == "locks" && len(rest) == 1:
		return LocksTopic(genesis), nil
	case rest[0] == "perp" && len(rest) == 2 && rest[1] == "makers":
		return PerpMakersTopic(genesis), nil
	case rest[0] == "perp" && len(rest) == 3 && rest[2] == "quotes":
		id, err := parseMarketID(rest[1])
		if err != nil {
			return Topic{}, err
		}
		return PerpQuotesTopic(genesis, id), nil
	case rest[0] != "locks" && rest[0] != "perp" && len(rest) == 2:
		assets := strings.Split(rest[1], "-")
		if len(assets) != 2 {
			return Topic{}, fmt.Errorf("%w: %q is not <base>-<quote>", ErrPair, rest[1])
		}
		return OfferTopic(genesis, Namespace(rest[0]), assets[0], assets[1])
	}
	return Topic{}, fmt.Errorf("%w: %q", ErrTopic, s)
}

// ParseGenesis reads a genesis hash of exactly 64 lowercase hex digits.
func ParseGenesis(s string) ([32]byte, error) {
	var g [32]byte
	if len(s) != hex.EncodedLen(len(g)) || !isLowerHex(s) {
		return g, fmt.Errorf("%w: %q is not 64 lowercase hex digits", ErrGenesis, s)
	}
	_, err := hex.Decode(g[:], []byte(s))
	return g, err
}

func parseMarketID(s string) (uint8, error) {
	n, err := strconv.ParseUint(s, 10, 8)
	// The round trip refuses leading zeros.
	if err != nil || strconv.FormatUint(n, 10) != s {
		return 0, fmt.Errorf("%w: %q is not a decimal in 0..255", ErrMarketID, s)
	}
	return uint8(n), nil
}

func checkAsset(s string) error {
	if len(s) == assetHexLen {
		if !isLowerHex(s) {
			return fmt.Errorf("%w: asset id %q is not lowercase hex", ErrPair, s)
		}
		return nil
	}
	if len(s) == 0 || len(s) > MaxTickerLen {
		return fmt.Errorf("%w: asset %q is neither an asset id nor a ticker", ErrPair, s)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z') {
			return fmt.Errorf("%w: asset %q has a character outside A-Z, a-z and 0-9", ErrPair, s)
		}
	}
	return nil
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}
