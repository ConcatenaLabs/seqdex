package lmr

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sort"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
)

const (
	ClaimTreeDepth = 16
	MaxClaims      = 1 << ClaimTreeDepth
	heightLimit    = 500_000_000
)

var errTooManyClaims = errors.New("too many vault claims")

type Hash = [sha256.Size]byte

type Claim struct {
	Asset                Hash
	VestCMR              Hash
	ConfigDigest         Hash
	EpochIndex           uint64
	ClaimStartBlock      uint64
	Stage2UnlockEndBlock uint64
	StakingLockEndBlock  uint64
	MakerPubKey          []byte
	AmountAtoms          uint64
}

func validKey(key []byte) bool { return len(key) == 32 }

func validateHeights(start, end, lock uint64) error {
	if start >= end || end >= heightLimit || lock < start || lock > end {
		return errors.New("invalid vest heights")
	}
	return nil
}

func (c Claim) ValidateForVault() error {
	if !validKey(c.MakerPubKey) {
		return errors.New("expected 32-byte maker key")
	}
	if c.AmountAtoms == 0 {
		return errors.New("claim amount must be positive")
	}
	if c.Asset == (Hash{}) || c.VestCMR == (Hash{}) {
		return errors.New("reward asset and vest CMR required")
	}
	return validateHeights(c.ClaimStartBlock, c.Stage2UnlockEndBlock, c.StakingLockEndBlock)
}

// The maker and payout fields have identical encoding in both commitments.
func payoutFields(maker Hash, amount uint64, start, end, lock uint32) (b [52]byte) {
	copy(b[:], maker[:])
	binary.BigEndian.PutUint64(b[32:], amount)
	binary.BigEndian.PutUint32(b[40:], start)
	binary.BigEndian.PutUint32(b[44:], end)
	binary.BigEndian.PutUint32(b[48:], lock)
	return b
}

func termsHash(asset Hash, fields [52]byte) Hash {
	return covenant.TapDataHash(append(asset[:], fields[:]...))
}

// LMRTerms returns the TapData commitment to a vest payout.
func LMRTerms(asset, maker Hash, amount uint64, start, end, lock uint32) (Hash, error) {
	if err := validateHeights(uint64(start), uint64(end), uint64(lock)); err != nil {
		return Hash{}, err
	}
	return termsHash(asset, payoutFields(maker, amount, start, end, lock)), nil
}

// VestScriptSPK derives the 34-byte vest script from the CMR and terms hash.
func VestScriptSPK(vestCMR, terms Hash) ([34]byte, error) {
	var spk [34]byte
	tree, err := covenant.DeriveDataTreeFromHash(vestCMR, terms)
	if err != nil {
		return spk, err
	}
	copy(spk[:], tree.ScriptPubKey)
	return spk, nil
}

func VestScriptHash(vestCMR, terms Hash) (Hash, error) {
	spk, err := VestScriptSPK(vestCMR, terms)
	if err != nil {
		return Hash{}, err
	}
	return sha256.Sum256(spk[:]), nil
}

func VaultLeafHash(c Claim) (Hash, error) {
	if err := c.ValidateForVault(); err != nil {
		return Hash{}, err
	}
	var maker Hash
	copy(maker[:], c.MakerPubKey)
	fields := payoutFields(maker, c.AmountAtoms, uint32(c.ClaimStartBlock), uint32(c.Stage2UnlockEndBlock), uint32(c.StakingLockEndBlock))
	vest, err := VestScriptHash(c.VestCMR, termsHash(c.Asset, fields))
	if err != nil {
		return Hash{}, err
	}
	h := sha256.New()
	h.Write([]byte("LMR1"))
	h.Write(c.ConfigDigest[:])
	var epoch [8]byte
	binary.BigEndian.PutUint64(epoch[:], c.EpochIndex)
	h.Write(epoch[:])
	h.Write(fields[:])
	h.Write(vest[:])
	// Prefix the payout digest with the Merkle leaf domain byte.
	var leaf [33]byte
	return sha256.Sum256(h.Sum(leaf[:1])), nil
}

func node(left, right Hash) Hash {
	var b [65]byte
	b[0] = 1
	copy(b[1:], left[:])
	copy(b[33:], right[:])
	return sha256.Sum256(b[:])
}

type ClaimTree struct {
	keys   []string
	levels [ClaimTreeDepth + 1][]Hash
}

type ProofStep struct {
	Sibling     Hash
	SiblingLeft bool
}

// Proof lists siblings from leaf to root.
type Proof [ClaimTreeDepth]ProofStep

// BuildClaimTree assigns consecutive positions in raw maker byte order.
func BuildClaimTree(claims []Claim) (*ClaimTree, error) {
	if len(claims) > MaxClaims {
		return nil, errTooManyClaims
	}
	keys := make([]string, 0, len(claims))
	byKey := make(map[string]Hash, len(claims))
	for _, c := range claims {
		leaf, err := VaultLeafHash(c)
		if err != nil {
			return nil, err
		}
		k := string(c.MakerPubKey)
		if _, ok := byKey[k]; ok {
			return nil, errors.New("duplicate maker")
		}
		keys = append(keys, k)
		byKey[k] = leaf
	}
	sort.Strings(keys)
	leaves := make([]Hash, len(keys))
	for i, k := range keys {
		leaves[i] = byKey[k]
	}
	t := newClaimTree(leaves)
	t.keys = keys
	return t, nil
}

// Store one padding sibling on odd levels. An empty tree is equivalent
// to one spent position with empty siblings all the way to the root.
func newClaimTree(level []Hash) *ClaimTree {
	t := &ClaimTree{}
	if len(level) == 0 {
		level = []Hash{{}}
	}
	var empty Hash
	for d := 0; d < ClaimTreeDepth; d++ {
		if len(level)%2 != 0 {
			level = append(level, empty)
		}
		t.levels[d] = level
		next := make([]Hash, len(level)/2)
		for i := range next {
			next[i] = node(level[2*i], level[2*i+1])
		}
		level = next
		empty = node(empty, empty)
	}
	t.levels[ClaimTreeDepth] = level
	return t
}

// Root returns the zero hash for a zero-value tree.
func (t *ClaimTree) Root() Hash {
	if len(t.levels[ClaimTreeDepth]) == 0 {
		return Hash{}
	}
	return t.levels[ClaimTreeDepth][0]
}

func (t *ClaimTree) position(key []byte) (int, error) {
	if !validKey(key) {
		return 0, errors.New("expected 32-byte maker key")
	}
	k := string(key)
	i := sort.SearchStrings(t.keys, k)
	if i == len(t.keys) || t.keys[i] != k || t.levels[0][i] == (Hash{}) {
		return 0, errors.New("maker absent or spent")
	}
	return i, nil
}

func (t *ClaimTree) Proof(key []byte) (Proof, error) {
	i, err := t.position(key)
	if err != nil {
		return Proof{}, err
	}
	return t.proofAt(i), nil
}

func (t *ClaimTree) proofAt(i int) (p Proof) {
	for d := range p {
		p[d] = ProofStep{t.levels[d][i^1], i&1 != 0}
		i >>= 1
	}
	return p
}

// MarkSpent clears a leaf without changing the positions of other makers.
func (t *ClaimTree) MarkSpent(key []byte) error {
	i, err := t.position(key)
	if err != nil {
		return err
	}
	t.spendAt(i)
	return nil
}

func (t *ClaimTree) spendAt(i int) {
	t.levels[0][i] = Hash{}
	for d := 0; d < ClaimTreeDepth; d++ {
		level := t.levels[d]
		i >>= 1
		t.levels[d+1][i] = node(level[2*i], level[2*i+1])
	}
}

func (p Proof) fold(h Hash) Hash {
	for _, s := range p {
		if s.SiblingLeft {
			h = node(s.Sibling, h)
		} else {
			h = node(h, s.Sibling)
		}
	}
	return h
}

func VerifyProof(root Hash, c Claim, p Proof) bool {
	leaf, err := VaultLeafHash(c)
	return err == nil && p.fold(leaf) == root
}

// VerifyUpdate checks inclusion and replacement by a raw zero with the same path.
func VerifyUpdate(oldRoot, newRoot Hash, c Claim, p Proof) bool {
	return oldRoot != newRoot && VerifyProof(oldRoot, c, p) && p.fold(Hash{}) == newRoot
}
