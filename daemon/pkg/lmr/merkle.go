package lmr

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sort"
)

const (
	claimDomain = "SeqDEX/LMR/claim/v1"
	nodeDomain  = "SeqDEX/LMR/node/v1"
	maxKeyBytes = 1<<16 - 1
)

type Hash = [sha256.Size]byte

type Claim struct {
	ConfigDigest         Hash
	EpochIndex           uint64
	ClaimStartBlock      uint64
	Stage2UnlockEndBlock uint64
	StakingLockEndBlock  uint64
	MakerPubKey          []byte
	AmountAtoms          uint64
}

func validKey(key []byte) bool { return len(key) > 0 && len(key) <= maxKeyBytes }

// Callers check key length before encoding it in two bytes.
func leaf(c Claim) Hash {
	h := sha256.New()
	h.Write([]byte(claimDomain))
	h.Write(c.ConfigDigest[:])
	var buf [8]byte
	for _, n := range []uint64{c.EpochIndex, c.ClaimStartBlock, c.Stage2UnlockEndBlock, c.StakingLockEndBlock} {
		binary.BigEndian.PutUint64(buf[:], n)
		h.Write(buf[:])
	}
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(len(c.MakerPubKey)))
	h.Write(size[:])
	h.Write(c.MakerPubKey)
	binary.BigEndian.PutUint64(buf[:], c.AmountAtoms)
	h.Write(buf[:])
	var d Hash
	h.Sum(d[:0])
	return d
}

func node(left, right Hash) Hash {
	h := sha256.New()
	h.Write([]byte(nodeDomain))
	h.Write(left[:])
	h.Write(right[:])
	var d Hash
	h.Sum(d[:0])
	return d
}

type ClaimTree struct {
	keys   []string
	levels [][]Hash
}

type ProofStep struct {
	Sibling     Hash
	SiblingLeft bool
}

// BuildClaimTree sorts raw maker bytes and rejects duplicates. An odd
// trailing node advances unchanged, so padding cannot mimic an extra leaf.
// Distinct domains prevent interpreting a leaf as a pair of children.
func BuildClaimTree(claims []Claim) (*ClaimTree, error) {
	t := &ClaimTree{}
	leaves := make(map[string]Hash, len(claims))
	for _, c := range claims {
		if !validKey(c.MakerPubKey) {
			return nil, errors.New("invalid maker key length")
		}
		k := string(c.MakerPubKey)
		if _, ok := leaves[k]; ok {
			return nil, errors.New("duplicate maker")
		}
		t.keys = append(t.keys, k)
		leaves[k] = leaf(c)
	}
	sort.Strings(t.keys)
	level := make([]Hash, len(claims))
	for i, k := range t.keys {
		level[i] = leaves[k]
	}
	for len(level) > 0 {
		t.levels = append(t.levels, level)
		if len(level) == 1 {
			break
		}
		next := make([]Hash, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			parent := level[i]
			if i+1 < len(level) {
				parent = node(parent, level[i+1])
			}
			next = append(next, parent)
		}
		level = next
	}
	return t, nil
}

// Root returns the zero hash for an empty tree.
func (t *ClaimTree) Root() Hash {
	if len(t.levels) == 0 {
		return Hash{}
	}
	return t.levels[len(t.levels)-1][0]
}

func (t *ClaimTree) Proof(makerPubKey []byte) ([]ProofStep, error) {
	k := string(makerPubKey)
	i := sort.SearchStrings(t.keys, k)
	if i == len(t.keys) || t.keys[i] != k {
		return nil, errors.New("maker absent from tree")
	}
	var proof []ProofStep
	for _, level := range t.levels {
		sibling := i ^ 1
		if sibling < len(level) {
			proof = append(proof, ProofStep{level[sibling], sibling < i})
		}
		i /= 2
	}
	return proof, nil
}

func VerifyProof(root Hash, claim Claim, proof []ProofStep) bool {
	if !validKey(claim.MakerPubKey) {
		return false
	}
	d := leaf(claim)
	for _, p := range proof {
		if p.SiblingLeft {
			d = node(p.Sibling, d)
		} else {
			d = node(d, p.Sibling)
		}
	}
	return root == d
}
