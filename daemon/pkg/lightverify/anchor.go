// Package lightverify checks funded SeqDEX offers against a snapshot of
// independent peer responses. It performs no network or disk I/O.
package lightverify

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// Hash is in serialized (internal) byte order throughout this package.
type Hash = [32]byte

// BlockRef identifies a block at an absolute height.
type BlockRef struct {
	Height uint32
	Hash   Hash
}

// Anchor is the Bitcoin block committed by a Sequentia header.
type Anchor = BlockRef

const (
	AnchorSize        = 36
	BitcoinHeaderSize = 80
	MinBitcoinPeers   = 2
)

// ParseAnchor accepts genesis height but never a null block reference.
func ParseAnchor(raw []byte) (Anchor, error) {
	if len(raw) != AnchorSize {
		return Anchor{}, fmt.Errorf("anchor length %d, want 36", len(raw))
	}
	a := Anchor{Height: binary.LittleEndian.Uint32(raw)}
	copy(a.Hash[:], raw[4:])
	if a.Hash == (Hash{}) {
		return Anchor{}, errors.New("null anchor hash")
	}
	return a, nil
}

// MarshalBinary encodes m_anchor_height followed by m_anchor_hash.
func (a BlockRef) MarshalBinary() ([]byte, error) {
	if a.Hash == (Hash{}) {
		return nil, errors.New("null block hash")
	}
	raw := make([]byte, AnchorSize)
	binary.LittleEndian.PutUint32(raw, a.Height)
	copy(raw[4:], a.Hash[:])
	return raw, nil
}

func doubleSHA256(b []byte) Hash {
	first := sha256.Sum256(b)
	return sha256.Sum256(first[:])
}

// BitcoinHeader contains the fields of an 80-byte Bitcoin block header.
type BitcoinHeader struct {
	Version                int32
	Parent, MerkleRoot     Hash
	Timestamp, Bits, Nonce uint32
}

func ParseBitcoinHeader(raw []byte) (BitcoinHeader, error) {
	if len(raw) != BitcoinHeaderSize {
		return BitcoinHeader{}, fmt.Errorf("Bitcoin header length %d, want 80", len(raw))
	}
	le := binary.LittleEndian
	h := BitcoinHeader{
		Version: int32(le.Uint32(raw)), Timestamp: le.Uint32(raw[68:]),
		Bits: le.Uint32(raw[72:]), Nonce: le.Uint32(raw[76:]),
	}
	copy(h.Parent[:], raw[4:36])
	copy(h.MerkleRoot[:], raw[36:68])
	return h, nil
}

func (h BitcoinHeader) Hash() Hash {
	var raw [BitcoinHeaderSize]byte
	le := binary.LittleEndian
	le.PutUint32(raw[:], uint32(h.Version))
	copy(raw[4:36], h.Parent[:])
	copy(raw[36:68], h.MerkleRoot[:])
	le.PutUint32(raw[68:], h.Timestamp)
	le.PutUint32(raw[72:], h.Bits)
	le.PutUint32(raw[76:], h.Nonce)
	return doubleSHA256(raw[:])
}

// CompactTarget expands nBits using a base-256 exponent and signed mantissa.
// Truncation for small exponents can itself produce zero.
func CompactTarget(bits uint32) (*big.Int, error) {
	if bits&0x00800000 != 0 {
		return nil, errors.New("negative PoW target")
	}
	size := uint(bits >> 24)
	target := new(big.Int).SetUint64(uint64(bits & 0x007fffff))
	if size <= 3 {
		target.Rsh(target, 8*(3-size))
	} else {
		target.Lsh(target, 8*(size-3))
	}
	if target.Sign() == 0 || target.BitLen() > 256 {
		return nil, errors.New("zero or overflowing PoW target")
	}
	return target, nil
}

// VerifyPoW returns the target after checking the network limit and the
// little-endian uint256 header hash.
func VerifyPoW(hash Hash, bits uint32, powLimit *big.Int) (*big.Int, error) {
	if powLimit == nil || powLimit.Sign() <= 0 || powLimit.BitLen() > 256 {
		return nil, errors.New("missing or invalid PoW limit")
	}
	target, err := CompactTarget(bits)
	if err != nil {
		return nil, err
	}
	if target.Cmp(powLimit) > 0 {
		return nil, errors.New("Bitcoin target exceeds PoW limit")
	}
	for i := 0; i < len(hash)/2; i++ {
		j := len(hash) - 1 - i
		hash[i], hash[j] = hash[j], hash[i]
	}
	if new(big.Int).SetBytes(hash[:]).Cmp(target) > 0 {
		return nil, errors.New("Bitcoin header hash exceeds target")
	}
	return target, nil
}

// The smallest permitted target is encoded in nBits after division by four.
func validRetarget(previous, target *big.Int) bool {
	lower := new(big.Int).Rsh(previous, 2)
	// Compact encoding keeps three leading bytes, including a sign bit.
	if size := (lower.BitLen() + 1 + 7) / 8; size > 3 {
		shift := uint(size-3) * 8
		lower.Rsh(lower, shift).Lsh(lower, shift)
	}
	return target.Cmp(lower) >= 0 && target.Cmp(new(big.Int).Lsh(previous, 2)) <= 0
}

// VerifyBitcoinChain checks every header from the trusted checkpoint through
// the agreed tip, inclusive. At retargets it bounds the change by a factor
// of four without reconstructing the full period's timestamp history.
func VerifyBitcoinChain(cfg Config, tip BlockRef, headers [][]byte, anchors ...Anchor) error {
	checkpoint := cfg.Checkpoint
	if tip.Height < checkpoint.Height || uint64(len(headers)) != uint64(tip.Height)-uint64(checkpoint.Height)+1 {
		return errors.New("header count does not span checkpoint to tip")
	}
	if cfg.MinWork != nil && cfg.MinWork.Sign() < 0 {
		return errors.New("negative minimum chain work")
	}
	var prev Hash
	var prevTime, periodRealBits uint32
	var periodRealTarget *big.Int
	var work, blockWork big.Int
	two256 := new(big.Int).Lsh(big.NewInt(1), 256)
	for i, raw := range headers {
		h, err := ParseBitcoinHeader(raw)
		if err != nil {
			return err
		}
		hash := h.Hash()
		if i == 0 && hash != checkpoint.Hash {
			return errors.New("Bitcoin checkpoint mismatch")
		}
		if i > 0 && h.Parent != prev {
			return fmt.Errorf("broken parent link at header %d", i)
		}
		target, err := VerifyPoW(hash, h.Bits, cfg.PoWLimit)
		if err != nil {
			return fmt.Errorf("header %d: %w", i, err)
		}
		height := checkpoint.Height + uint32(i)
		switch {
		case i == 0 || height%2016 == 0:
			if i > 0 && !validRetarget(periodRealTarget, target) {
				return fmt.Errorf("retarget exceeds factor of four at height %d", height)
			}
			periodRealBits, periodRealTarget = h.Bits, target
		case cfg.AllowMinDifficulty && uint64(h.Timestamp) > uint64(prevTime)+1200:
			if target.Cmp(cfg.PoWLimit) != 0 {
				return fmt.Errorf("expected minimum difficulty at height %d", height)
			}
		case h.Bits != periodRealBits:
			return fmt.Errorf("nBits changed within period at height %d", height)
		}
		// Floor each header's work before summing.
		blockWork.Add(target, big.NewInt(1))
		blockWork.Quo(two256, &blockWork)
		work.Add(&work, &blockWork)
		prev, prevTime = hash, h.Timestamp
	}
	if prev != tip.Hash {
		return errors.New("Bitcoin tip hash mismatch")
	}
	if cfg.MinWork != nil && work.Cmp(cfg.MinWork) < 0 {
		return errors.New("insufficient Bitcoin chain work")
	}
	for _, a := range anchors {
		if a.Height < checkpoint.Height || a.Height > tip.Height || doubleSHA256(headers[a.Height-checkpoint.Height]) != a.Hash {
			return fmt.Errorf("anchor absent at height %d", a.Height)
		}
	}
	return nil
}

// CheckAnchorDepth counts the anchor itself as the first confirmation.
func CheckAnchorDepth(anchorHeight, tipHeight, minDepth uint32) error {
	if minDepth == 0 || tipHeight < anchorHeight || uint64(tipHeight)-uint64(anchorHeight)+1 < uint64(minDepth) {
		return errors.New("invalid or insufficient anchor depth")
	}
	return nil
}

type BitcoinPeer struct {
	PeerID string
	Anchor Anchor
	Tip    BlockRef
}

type peerSet map[string]bool

func (seen peerSet) add(id string) error {
	if id == "" || strings.TrimSpace(id) != id || seen[id] {
		return errors.New("empty, malformed or repeated peer ID")
	}
	seen[id] = true
	return nil
}

// VerifyBitcoinQuorum requires unanimity, including peers beyond the minimum.
func VerifyBitcoinQuorum(peers []BitcoinPeer, anchor Anchor) (BlockRef, error) {
	if len(peers) < MinBitcoinPeers || anchor.Hash == (Hash{}) {
		return BlockRef{}, errors.New("missing Bitcoin quorum or anchor")
	}
	tip := peers[0].Tip
	if tip.Hash == (Hash{}) || tip.Height < anchor.Height || (tip.Height == anchor.Height) != (tip.Hash == anchor.Hash) {
		return BlockRef{}, errors.New("inconsistent Bitcoin tip")
	}
	seen := peerSet{}
	for _, p := range peers {
		if err := seen.add(p.PeerID); err != nil {
			return BlockRef{}, err
		}
		if p.Anchor != anchor || p.Tip != tip {
			return BlockRef{}, errors.New("Bitcoin peers disagree on anchor or tip")
		}
	}
	return tip, nil
}
