package lightverify

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

const MinSequentiaPeers = 3

// SequentiaHeader is derived locally from the header's SER_GETHASH bytes.
type SequentiaHeader struct {
	Block              BlockRef
	Parent, MerkleRoot Hash
	Anchor             Anchor
}

// ParseSequentiaHeader expects the signed preimage including the challenge
// or dynafed parameters, excluding solutions and witnesses. The anchor follows
// version, parent, Merkle root, time and height. The opaque suffix is hashed too.
func ParseSequentiaHeader(raw []byte) (SequentiaHeader, error) {
	const anchorOffset = 76
	if len(raw) <= anchorOffset+AnchorSize {
		return SequentiaHeader{}, errors.New("truncated anchored Sequentia header")
	}
	a, err := ParseAnchor(raw[anchorOffset : anchorOffset+AnchorSize])
	if err != nil {
		return SequentiaHeader{}, err
	}
	h := SequentiaHeader{
		Block:  BlockRef{Height: binary.LittleEndian.Uint32(raw[72:76]), Hash: doubleSHA256(raw)},
		Anchor: a,
	}
	copy(h.Parent[:], raw[4:36])
	copy(h.MerkleRoot[:], raw[36:68])
	return h, nil
}

// SequentiaPeer reports the confirmed block, active tip and funding transaction.
// Unspent must cover both named outputs for pools. Witness is the disclosure
// input's script witness from this peer's copy of the confirmed transaction.
type SequentiaPeer struct {
	PeerID             string
	Block, Tip         BlockRef
	Anchor             Anchor
	AnchorDepth        uint64
	PosFinal           bool
	ChainOperational   bool
	UnresolvedConflict bool
	AnchorStatus       string
	TxID               Hash
	TxIndex, TxCount   uint32
	Vout, PairVout     uint8
	Unspent            bool
	Witness            [][]byte
}

// VerifySequentiaQuorum checks every source against the locally hashed header.
func VerifySequentiaQuorum(peers []SequentiaPeer, h SequentiaHeader) (BlockRef, error) {
	if len(peers) < MinSequentiaPeers || h.Block.Hash == (Hash{}) || h.Anchor.Hash == (Hash{}) {
		return BlockRef{}, errors.New("missing Sequentia quorum or header")
	}
	tip := peers[0].Tip
	if tip.Hash == (Hash{}) || tip.Height < h.Block.Height || (tip.Height == h.Block.Height) != (tip.Hash == h.Block.Hash) {
		return BlockRef{}, errors.New("inconsistent Sequentia tip")
	}
	seen := peerSet{}
	for _, p := range peers {
		if err := seen.add(p.PeerID); err != nil {
			return BlockRef{}, err
		}
		if p.Block != h.Block || p.Anchor != h.Anchor || p.Tip != tip {
			return BlockRef{}, errors.New("Sequentia peers disagree on block, anchor or tip")
		}
	}
	return tip, nil
}

// FinalityDigest implements Sequentia Core's PosFinalSigDigest. The signed
// block hash commits to the anchor, parent and transaction Merkle root.
func FinalityDigest(genesis Hash, height, epoch uint32, block Hash) Hash {
	const tag = "SEQ/FINAL/2"
	var msg [len(tag) + 32 + 4 + 4 + 32]byte
	n := copy(msg[:], tag)
	n += copy(msg[n:], genesis[:])
	binary.LittleEndian.PutUint32(msg[n:], height)
	binary.LittleEndian.PutUint32(msg[n+4:], epoch)
	copy(msg[n+8:], block[:])
	return sha256.Sum256(msg[:])
}

// BLSVerifier checks a same-message aggregate in the Sequentia FINAL domain
// (SEQ_FINAL_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_). Implementations must reject
// invalid encodings, infinity and points outside the correct subgroups.
type BLSVerifier interface {
	VerifyAggregate(keys [][48]byte, digest Hash, signature [96]byte) error
}

type Validator struct {
	ID        uint32
	PublicKey [48]byte
	Seats     uint64
}

// Committee holds trusted seat counts for the target block's parent. Public
// keys must have verified proofs of possession at registration.
type Committee struct {
	Epoch      uint32
	Validators []Validator
}

// FinalityProof is a decoded posfinproof with its signer set expanded to IDs.
type FinalityProof struct {
	Block     BlockRef
	Parent    Hash
	Epoch     uint32
	Signers   []uint32
	Signature [96]byte
}

// VerifyFinality binds a certificate to its target before counting seats.
func VerifyFinality(genesis Hash, h SequentiaHeader, c Committee, proof FinalityProof, bls BLSVerifier) error {
	if genesis == (Hash{}) || h.Block.Hash == (Hash{}) || h.Parent == (Hash{}) || h.Block.Height == 0 ||
		proof.Block != h.Block || proof.Parent != h.Parent || proof.Epoch != c.Epoch {
		return errors.New("finality target or epoch mismatch")
	}
	if bls == nil || proof.Signature == ([96]byte{}) {
		return errors.New("missing aggregate verifier or signature")
	}
	byID := make(map[uint32]Validator, len(c.Validators))
	seen := make(map[[48]byte]bool, len(c.Validators))
	var total, signed, seats big.Int
	for _, v := range c.Validators {
		_, duplicate := byID[v.ID]
		if duplicate || seen[v.PublicKey] || v.PublicKey == ([48]byte{}) || v.Seats == 0 {
			return fmt.Errorf("invalid or duplicate validator %d", v.ID)
		}
		byID[v.ID], seen[v.PublicKey] = v, true
		total.Add(&total, seats.SetUint64(v.Seats))
	}
	if total.Sign() == 0 {
		return errors.New("no committee seats")
	}
	var keys [][48]byte
	for _, id := range proof.Signers {
		v, ok := byID[id]
		if !ok {
			return fmt.Errorf("unknown or repeated signer %d", id)
		}
		delete(byID, id)
		signed.Add(&signed, seats.SetUint64(v.Seats))
		keys = append(keys, v.PublicKey)
	}
	// PosPublicQuorum(K) = min(K, K/2 + 1 + K%2).
	quorum := new(big.Int).Rsh(&total, 1)
	quorum.Add(quorum, big.NewInt(1+int64(total.Bit(0))))
	if quorum.Cmp(&total) > 0 {
		quorum.Set(&total)
	}
	if signed.Cmp(quorum) < 0 {
		return errors.New("signed seats below committee quorum")
	}
	digest := FinalityDigest(genesis, h.Block.Height, c.Epoch, h.Block.Hash)
	return bls.VerifyAggregate(keys, digest, proof.Signature)
}
