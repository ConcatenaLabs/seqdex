package perpfeed

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chaincfg/chainhash"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
)

// The signed records of oracle Format 3, as doc/format.md of sequentia-oracle
// defines them. All integers are little-endian.
const (
	committeeSize = 7
	threshold     = 5
	treeDepth     = 8
	minTime       = 500_000_000

	rootLen     = 1 + 32 + 4 + 1 + 32 + 8 + 32
	leafLen     = 1 + 2 + 32 + 32 + 8 + 8 + 16 + 1 + 1
	cpHeaderLen = 32 + 32 + 8 + 4 + 2
	rowLen      = 2 + 16 + 8 + 8 + 8 + 4 + 4
	voteLen     = 32 + 64

	flagOpen   = 1
	flagHalted = 2
)

// Reasons a record is refused, for errors.Is.
var (
	ErrRecord    = errors.New("malformed oracle record")
	ErrSigner    = errors.New("signer is not in the committee")
	ErrSignature = errors.New("invalid oracle signature")
	ErrOpening   = errors.New("invalid market opening")
	ErrContext   = errors.New("certificate of another chain, committee, epoch or market set")
	ErrTime      = errors.New("oracle step out of range")
)

var (
	rootTag = []byte("Sequentia/oracle/perp-root")
	certTag = []byte("Sequentia/oracle/perp-qc")

	maxFunding = new(big.Int).Lsh(new(big.Int).Exp(big.NewInt(10), big.NewInt(20), nil), 32)
)

func verifySig(key [32]byte, tag, message, sig []byte) bool {
	pub, err := schnorr.ParsePubKey(key[:])
	if err != nil {
		return false
	}
	s, err := schnorr.ParseSignature(sig)
	if err != nil {
		return false
	}
	digest := chainhash.TaggedHash(tag, message)
	return s.Verify(digest[:], pub)
}

func checkStep(t uint32) error {
	if t < minTime || t%60 != 0 {
		return fmt.Errorf("%w: %d is not a UTC minute", ErrTime, t)
	}
	return nil
}

func int128(b []byte) *big.Int {
	n := new(big.Int).SetUint64(binary.LittleEndian.Uint64(b[8:16]))
	n.Lsh(n, 64).Or(n, new(big.Int).SetUint64(binary.LittleEndian.Uint64(b[:8])))
	if b[15]&0x80 != 0 {
		n.Sub(n, new(big.Int).Lsh(big.NewInt(1), 128))
	}
	return n
}

// attestation is a signer's root over all its markets at one time.
type attestation struct {
	key, root [32]byte
	time      uint32
	message   []byte
	signature []byte
}

func decodeAttestation(message, signature []byte) (attestation, error) {
	var a attestation
	if len(message) != rootLen || len(signature) != schnorr.SignatureSize {
		return a, fmt.Errorf("%w: wrong root or signature length", ErrRecord)
	}
	if message[0] != 3 || message[37] != treeDepth {
		return a, fmt.Errorf("%w: wrong format version or tree depth", ErrRecord)
	}
	if bytes.Equal(message[78:], make([]byte, 32)) {
		return a, fmt.Errorf("%w: no beacon", ErrRecord)
	}
	copy(a.key[:], message[1:33])
	a.time = binary.LittleEndian.Uint32(message[33:37])
	copy(a.root[:], message[38:70])
	a.message, a.signature = message, signature
	return a, checkStep(a.time)
}

func (a *attestation) verify() bool { return verifySig(a.key, rootTag, a.message, a.signature) }

// decodeLeaf reads a market leaf and holds it to the catalog identity of its
// market: the 65 bytes of base, quote and decimals.
func decodeLeaf(b []byte, identities *[perpmath.MarketCount][65]byte) (int, perpmath.Feed, error) {
	var f perpmath.Feed
	if len(b) != leafLen || b[0] != 0 {
		return 0, f, fmt.Errorf("%w: not a market leaf", ErrOpening)
	}
	id := int(binary.LittleEndian.Uint16(b[1:3]))
	if id >= perpmath.MarketCount {
		return 0, f, fmt.Errorf("%w: unknown market %d", ErrOpening, id)
	}
	if !bytes.Equal(b[3:67], identities[id][:64]) || b[99] != identities[id][64] {
		return 0, f, fmt.Errorf("%w: market %d is not the one of the catalog", ErrOpening, id)
	}
	mark, twap := binary.LittleEndian.Uint64(b[67:75]), binary.LittleEndian.Uint64(b[75:83])
	flags := b[100]
	f.Funding = int128(b[83:99])
	if mark == 0 || mark > perpmath.MaxPrice || twap == 0 || twap > perpmath.MaxPrice ||
		f.Funding.CmpAbs(maxFunding) > 0 || flags > flagOpen|flagHalted {
		return 0, f, fmt.Errorf("%w: figures of market %d out of range", ErrOpening, id)
	}
	f.Mark, f.TWAP = int64(mark), int64(twap)
	f.Open, f.Halted = flags&flagOpen != 0, flags&flagHalted != 0
	return id, f, nil
}

// verifyProof checks that a leaf sits at the slot of its market under root. The
// siblings run from the bottom up.
func verifyProof(leaf []byte, id int, proof [][]byte, root [32]byte) bool {
	if len(proof) != treeDepth {
		return false
	}
	h := sha256.Sum256(leaf)
	node := make([]byte, 65)
	node[0] = 1
	for bit, sibling := range proof {
		if len(sibling) != 32 {
			return false
		}
		left, right := h[:], sibling
		if id>>bit&1 == 1 {
			left, right = sibling, h[:]
		}
		copy(node[1:], left)
		copy(node[33:], right)
		h = sha256.Sum256(node)
	}
	return h == root
}

// anchor is one market's row of a checkpoint. Only the premium is served; the
// other fields are checked and dropped.
type anchor struct {
	market  int
	premium int64
}

type checkpoint struct {
	chain, committee [32]byte
	epoch            uint64
	step             uint32
	anchors          []anchor
}

func decodeCheckpoint(b []byte) (checkpoint, error) {
	var c checkpoint
	if len(b) < cpHeaderLen {
		return c, fmt.Errorf("%w: no checkpoint header", ErrRecord)
	}
	copy(c.chain[:], b)
	copy(c.committee[:], b[32:])
	c.epoch = binary.LittleEndian.Uint64(b[64:])
	c.step = binary.LittleEndian.Uint32(b[72:])
	n := int(binary.LittleEndian.Uint16(b[76:]))
	if n == 0 || n > perpmath.MarketCount || len(b) != cpHeaderLen+n*rowLen {
		return c, fmt.Errorf("%w: wrong checkpoint length", ErrRecord)
	}
	if err := checkStep(c.step); err != nil {
		return c, err
	}
	prev := -1
	for row := b[cpHeaderLen:]; len(row) > 0; row = row[rowLen:] {
		id := int(binary.LittleEndian.Uint16(row))
		if id <= prev || id >= perpmath.MarketCount {
			return c, fmt.Errorf("%w: unordered or unknown market %d", ErrRecord, id)
		}
		prev = id
		m, err := perpmath.Lookup(id)
		if err != nil {
			return c, err
		}
		futures := row[18:34]
		roll, cycle := binary.LittleEndian.Uint32(row[42:]), binary.LittleEndian.Uint32(row[46:])
		rolls := m.Regime == perpmath.SessionRoll
		if int128(row[2:18]).CmpAbs(maxFunding) > 0 || roll > perpmath.RollSeconds ||
			!rolls && (roll != 0 || cycle != 0 || !bytes.Equal(futures, make([]byte, 16))) {
			return c, fmt.Errorf("%w: anchor of market %d out of range", ErrRecord, id)
		}
		c.anchors = append(c.anchors, anchor{id, int64(binary.LittleEndian.Uint64(row[34:]))})
	}
	return c, nil
}

// cert is a QuorumStepCert in its canonical encoding.
type cert struct {
	checkpoint
	message []byte
	votes   []byte // whole votes of key and signature, by ascending key
}

func decodeCert(b []byte) (cert, error) {
	var c cert
	if len(b) < 5 {
		return c, fmt.Errorf("%w: no certificate length", ErrRecord)
	}
	n := uint64(binary.LittleEndian.Uint32(b))
	if uint64(len(b)) < 4+n+1 {
		return c, fmt.Errorf("%w: truncated certificate", ErrRecord)
	}
	c.message = b[4 : 4+n]
	votes := int(b[4+n])
	c.votes = b[4+n+1:]
	if votes < threshold || votes > committeeSize || len(c.votes) != votes*voteLen {
		return c, fmt.Errorf("%w: expected five to seven votes", ErrRecord)
	}
	for v := c.votes[voteLen:]; len(v) > 0; v = v[voteLen:] {
		if prev := c.votes[len(c.votes)-len(v)-voteLen:]; bytes.Compare(prev[:32], v[:32]) >= 0 {
			return c, fmt.Errorf("%w: unordered votes", ErrRecord)
		}
	}
	var err error
	c.checkpoint, err = decodeCheckpoint(c.message)
	return c, err
}

// verify checks every vote against the pinned quorum.
func (c *cert) verify(q *quorum) error {
	if c.chain != q.chain || c.committee != q.digest || c.epoch != q.epoch {
		return ErrContext
	}
	for v := c.votes; len(v) > 0; v = v[voteLen:] {
		key := [32]byte(v[:32])
		if q.index(key) < 0 {
			return ErrSigner
		}
		if !verifySig(key, certTag, c.message, v[32:voteLen]) {
			return ErrSignature
		}
	}
	return nil
}

// quorum is the committee and context a relay pins.
type quorum struct {
	committee     [committeeSize][32]byte
	digest, chain [32]byte
	epoch         uint64
	identities    [perpmath.MarketCount][65]byte
}

func (q *quorum) index(key [32]byte) int {
	for j, k := range q.committee {
		if k == key {
			return j
		}
	}
	return -1
}

func hex32(s string) (out [32]byte, err error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, errors.New("expected 64 hex digits")
	}
	return [32]byte(b), nil
}

func xonly(s string) ([32]byte, error) {
	key, err := hex32(s)
	if err == nil {
		_, err = schnorr.ParsePubKey(key[:])
	}
	return key, err
}

func newQuorum(c Config) (*quorum, error) {
	q := &quorum{epoch: c.Epoch}
	if len(c.Committee) != committeeSize {
		return nil, fmt.Errorf("committee lists %d keys, not %d", len(c.Committee), committeeSize)
	}
	h := sha256.New()
	for j, s := range c.Committee {
		key, err := xonly(s)
		if err != nil {
			return nil, fmt.Errorf("committee key %d: %w", j+1, err)
		}
		if q.index(key) >= 0 {
			return nil, fmt.Errorf("committee key %d is listed twice", j+1)
		}
		q.committee[j] = key
		h.Write(key[:])
	}
	h.Sum(q.digest[:0])
	var err error
	if q.chain, err = hex32(c.ChainID); err != nil {
		return nil, fmt.Errorf("chain_id: %w", err)
	}
	// Written as a node prints it, which is the reverse of what is signed.
	seq, err := hex32(c.SeqAsset)
	if err != nil {
		return nil, fmt.Errorf("seq_asset: %w", err)
	}
	for a, b := 0, 31; a < b; a, b = a+1, b-1 {
		seq[a], seq[b] = seq[b], seq[a]
	}
	for id := range q.identities {
		d, err := perpmath.Descriptor(id, seq)
		if err != nil {
			return nil, err
		}
		copy(q.identities[id][:], d[2:67])
	}
	return q, nil
}
