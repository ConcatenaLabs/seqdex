// Package lightverify checks funded SeqDEX offers against a snapshot of
// independent peer responses. It performs no network or disk I/O.
package lightverify

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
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

	TestNet4Magic        uint32 = 0x1c163f28
	TestNet4DefaultPort  uint16 = 48333
	TestNet4PoWLimitBits uint32 = 0x1d00ffff

	TestNet5Magic        uint32 = 0x46495645
	TestNet5DefaultPort  uint16 = 18353
	TestNet5PoWLimitBits uint32 = 0x1a0fffff
	TestNet5BIP54Height  uint32 = 1
)

// BitcoinParentParams holds consensus header verification parameters for a
// Bitcoin parent network.
type BitcoinParentParams struct {
	Name               string
	Magic              uint32 // P2P message-start magic in wire byte order
	DefaultPort        uint16
	Genesis            BlockRef
	PoWLimitBits       uint32
	PoWLimit           *big.Int
	AllowMinDifficulty bool
	BIP54Height        uint32
}

// Apply copies the network's PoW limit, minimum-difficulty policy, and BIP 54
// activation height onto cfg, and sets Checkpoint to Genesis when unset.
func (p BitcoinParentParams) Apply(cfg *Config) {
	if cfg == nil {
		return
	}
	if p.PoWLimit != nil {
		cfg.PoWLimit = new(big.Int).Set(p.PoWLimit)
	}
	cfg.AllowMinDifficulty = p.AllowMinDifficulty
	cfg.BIP54Height = p.BIP54Height
	if cfg.Checkpoint == (BlockRef{}) {
		cfg.Checkpoint = p.Genesis
	}
}

func mustDisplayHash(displayHex string) Hash {
	raw, err := hex.DecodeString(displayHex)
	if err != nil || len(raw) != 32 {
		panic("invalid 32-byte display hash")
	}
	var h Hash
	for i := range h {
		h[i] = raw[31-i]
	}
	return h
}

// BitcoinParentNetwork returns parent-chain consensus header parameters for a
// named Bitcoin network ("mainnet", "testnet4", "testnet5", or "regtest").
func BitcoinParentNetwork(name string) (BitcoinParentParams, error) {
	mk := func(n string, magic uint32, port uint16, genesisHex string, bits uint32, allowMinDiff bool, bip54 uint32) BitcoinParentParams {
		limit, err := CompactTarget(bits)
		if err != nil {
			panic(err)
		}
		return BitcoinParentParams{
			Name:               n,
			Magic:              magic,
			DefaultPort:        port,
			Genesis:            BlockRef{Height: 0, Hash: mustDisplayHash(genesisHex)},
			PoWLimitBits:       bits,
			PoWLimit:           limit,
			AllowMinDifficulty: allowMinDiff,
			BIP54Height:        bip54,
		}
	}
	switch name {
	case "mainnet", "main":
		return mk("mainnet", 0xf9beb4d9, 8333, "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f", 0x1d00ffff, false, 0), nil
	case "testnet4":
		return mk("testnet4", TestNet4Magic, TestNet4DefaultPort, "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043", TestNet4PoWLimitBits, true, 0), nil
	case "testnet5":
		return mk("testnet5", TestNet5Magic, TestNet5DefaultPort, "00000000000008c1637e7d3252dc1c333d4546fd6fff6a474b200d674a91d497", TestNet5PoWLimitBits, false, TestNet5BIP54Height), nil
	case "regtest":
		return mk("regtest", 0xfabfb5da, 18444, "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206", 0x207fffff, true, 0), nil
	default:
		return BitcoinParentParams{}, fmt.Errorf("unknown Bitcoin parent network %q (want mainnet|testnet4|testnet5|regtest)", name)
	}
}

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
// of four without reconstructing the full period's timestamp history. When
// cfg.BIP54Height is non-zero, untrusted period-end headers (height % 2016 == 2015)
// at or above BIP54Height require headers to include their period-start ancestor.
func VerifyBitcoinChain(cfg Config, tip BlockRef, headers [][]byte, anchors ...Anchor) error {
	checkpoint := cfg.Checkpoint
	if tip.Height < checkpoint.Height || uint64(len(headers)) != uint64(tip.Height)-uint64(checkpoint.Height)+1 {
		return errors.New("header count does not span checkpoint to tip")
	}
	if cfg.MinWork != nil && cfg.MinWork.Sign() < 0 {
		return errors.New("negative minimum chain work")
	}
	var prev Hash
	var prevTime, periodStartTime, periodRealBits uint32
	var hasPeriodStart bool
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
		if cfg.BIP54Height > 0 && height >= cfg.BIP54Height && i > 0 {
			if height%2016 == 0 && uint64(h.Timestamp)+7200 < uint64(prevTime) {
				return fmt.Errorf("BIP 54 retarget timestamp regression at height %d", height)
			}
			if height%2016 == 2015 {
				if !hasPeriodStart {
					return fmt.Errorf("BIP 54 period-end check requires period-start ancestor at height %d", height)
				}
				if h.Timestamp < periodStartTime {
					return fmt.Errorf("BIP 54 period end timestamp below period start at height %d", height)
				}
			}
		}
		if height%2016 == 0 {
			periodStartTime, hasPeriodStart = h.Timestamp, true
		}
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
