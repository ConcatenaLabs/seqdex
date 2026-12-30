package offer

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
)

// LockNotice carries a buyer's notice from maker to maker (pkg/paylock): Body is the notice's
// JSON exactly as the maker signed it.
type LockNotice struct {
	Maker string `json:"maker"` // the key the maker signs its offers with, hex
	Body  string `json:"body"`
	Sig   []byte `json:"sig"` // DER, low-S, over lockNoticeHash (base64 in JSON)
}

func lockNoticeHash(n *LockNotice) [32]byte {
	return sha256.Sum256([]byte("seqob-lock-notice-v1|" + strings.ToLower(n.Maker) + "|" + n.Body))
}

// SignLockNotice fills n.Maker (from priv) and n.Sig.
func SignLockNotice(n *LockNotice, priv *btcec.PrivateKey) {
	n.Maker = fmt.Sprintf("%x", priv.PubKey().SerializeCompressed())
	h := lockNoticeHash(n)
	n.Sig = ecdsa.Sign(priv, h[:]).Serialize()
}

// ParseLockNotice checks that the maker a notice names signed it, and returns what names it: a
// maker's later notice of the same lock takes the place of the first. What the notice says is
// checked by the makers who use it.
func ParseLockNotice(n *LockNotice) (id string, err error) {
	if n.Maker != strings.ToLower(n.Maker) {
		return "", errors.New("the maker's key is in lower-case hex")
	}
	pub, err := parsePubkeyHex(n.Maker)
	if err != nil {
		return "", err
	}
	sig, err := parseCanonicalSig(n.Sig, "lock notice sig")
	if err != nil {
		return "", err
	}
	h := lockNoticeHash(n)
	if !sig.Verify(h[:], pub) {
		return "", errors.New("lock notice sig verification failed")
	}
	var b struct {
		Maker string `json:"maker"`
		Terms struct {
			Seller string `json:"seller"`
			Buyer  string `json:"buyer"`
		} `json:"terms"`
		Coins []json.RawMessage `json:"coins"`
	}
	if err := json.Unmarshal([]byte(n.Body), &b); err != nil {
		return "", fmt.Errorf("the notice's body: %w", err)
	}
	if b.Maker != n.Maker || len(b.Terms.Seller) != 64 || len(b.Terms.Buyer) != 64 || len(b.Coins) == 0 {
		return "", errors.New("the body is not this maker's notice of a lock")
	}
	return n.Maker + ":" + b.Terms.Seller + ":" + b.Terms.Buyer, nil
}
