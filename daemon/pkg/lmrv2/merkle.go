package lmrv2

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/bits"
	"sort"
	"sync"
)

const (
	MinDepth = 16
	MaxDepth = 48
)

type Hash [32]byte
type PubKey [32]byte

type Award struct {
	Maker  PubKey
	Amount uint64
}

// AdaptiveDepth returns the minimum supported depth, saturating at 48.
// NewTree rejects an award set larger than the maximum capacity.
func AdaptiveDepth(count uint64) uint8 {
	if count <= 1<<MinDepth {
		return MinDepth
	}
	if count > 1<<MaxDepth {
		return MaxDepth
	}
	return uint8(bits.Len64(count - 1))
}

func LeafHash(epoch uint32, a Award) Hash {
	var buf [47]byte
	copy(buf[:], "LMR")
	binary.BigEndian.PutUint32(buf[3:7], epoch)
	copy(buf[7:39], a.Maker[:])
	binary.BigEndian.PutUint64(buf[39:], a.Amount)
	return sha256.Sum256(buf[:])
}

func NodeHash(left, right Hash) Hash {
	var buf [65]byte
	buf[0] = 1
	copy(buf[1:33], left[:])
	copy(buf[33:], right[:])
	return sha256.Sum256(buf[:])
}

// Level zero is the all-zero empty or spent marker.
var empty = func() (h [MaxDepth + 1]Hash) {
	for i := 1; i <= MaxDepth; i++ {
		h[i] = NodeHash(h[i-1], h[i-1])
	}
	return h
}()

// Proof matches the fixed-width witness. Levels above the committed depth
// are ignored. Depth and Index must be checked against the vault and claim.
type Proof struct {
	Depth    uint8
	Index    uint64
	Siblings [MaxDepth]Hash
}

func validIndex(depth uint8, index uint64) bool {
	return depth >= MinDepth && depth <= MaxDepth && index>>depth == 0
}

// Roots folds both the award and the spent marker along the same path.
// A claimant must compare oldRoot with the current vault commitment.
func (p Proof) Roots(epoch uint32, a Award) (oldRoot, newRoot Hash, err error) {
	if !validIndex(p.Depth, p.Index) || epoch == 0 || a.Amount == 0 {
		return Hash{}, Hash{}, errors.New("invalid claim")
	}
	oldRoot = LeafHash(epoch, a)
	index := p.Index
	for _, sibling := range p.Siblings[:p.Depth] {
		if index&1 == 0 {
			oldRoot, newRoot = NodeHash(oldRoot, sibling), NodeHash(newRoot, sibling)
		} else {
			oldRoot, newRoot = NodeHash(sibling, oldRoot), NodeHash(sibling, newRoot)
		}
		index >>= 1
	}
	if oldRoot == newRoot {
		return Hash{}, Hash{}, errors.New("unchanged root")
	}
	return oldRoot, newRoot, nil
}

func (p Proof) Verify(root Hash, epoch uint32, a Award) bool {
	old, _, err := p.Roots(epoch, a)
	return err == nil && old == root
}

// Tree stores only occupied paths. Its methods may be used concurrently.
type Tree struct {
	mu     sync.RWMutex
	epoch  uint32
	depth  uint8
	levels []map[uint64]Hash
}

func sortAwards(awards []Award) {
	sort.Slice(awards, func(i, j int) bool {
		return bytes.Compare(awards[i].Maker[:], awards[j].Maker[:]) < 0
	})
}

// NewTree assigns contiguous indices in maker order without changing awards.
func NewTree(epoch uint32, awards []Award) (*Tree, error) {
	if uint64(len(awards)) > 1<<MaxDepth {
		return nil, errors.New("too many awards")
	}
	ordered := append([]Award(nil), awards...)
	sortAwards(ordered)
	entries := make(map[uint64]Award, len(ordered))
	for i, a := range ordered {
		if i > 0 && ordered[i-1].Maker == a.Maker {
			return nil, errors.New("duplicate maker")
		}
		entries[uint64(i)] = a
	}
	return NewSparseTree(epoch, AdaptiveDepth(uint64(len(ordered))), entries)
}

// NewSparseTree restores an explicitly indexed tree, including gaps left by claims.
func NewSparseTree(epoch uint32, depth uint8, entries map[uint64]Award) (*Tree, error) {
	if epoch == 0 || !validIndex(depth, 0) {
		return nil, errors.New("invalid vault parameters")
	}
	t := &Tree{epoch: epoch, depth: depth, levels: make([]map[uint64]Hash, depth+1)}
	t.levels[0] = make(map[uint64]Hash, len(entries))
	for i, a := range entries {
		if !validIndex(depth, i) || a.Amount == 0 {
			return nil, errors.New("invalid award")
		}
		t.levels[0][i] = LeafHash(epoch, a)
	}
	for l := uint8(0); l < depth; l++ {
		parents := make(map[uint64]Hash)
		for i := range t.levels[l] {
			if _, ok := parents[i>>1]; !ok {
				parents[i>>1] = NodeHash(t.at(l, i&^1), t.at(l, i|1))
			}
		}
		t.levels[l+1] = parents
	}
	return t, nil
}

func (t *Tree) at(level uint8, index uint64) Hash {
	if h, ok := t.levels[level][index]; ok {
		return h
	}
	return empty[level]
}

func (t *Tree) Depth() uint8 { return t.depth }

func (t *Tree) Root() Hash {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.at(t.depth, 0)
}

func (t *Tree) Proof(index uint64) (Proof, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if _, ok := t.levels[0][index]; !ok {
		return Proof{}, errors.New("no unspent award")
	}
	p := Proof{Index: index, Depth: t.depth}
	for l := uint8(0); l < t.depth; l++ {
		p.Siblings[l] = t.at(l, index^1)
		index >>= 1
	}
	return p, nil
}

// Spend checks the award and updates only its path, in O(depth) time.
func (t *Tree) Spend(index uint64, a Award) (oldRoot, newRoot Hash, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if leaf, ok := t.levels[0][index]; !ok || leaf != LeafHash(t.epoch, a) {
		return Hash{}, Hash{}, errors.New("award missing or mismatched")
	}
	oldRoot = t.at(t.depth, 0)
	delete(t.levels[0], index)
	for l := uint8(0); l < t.depth; l++ {
		left, right := t.at(l, index&^1), t.at(l, index|1)
		index >>= 1
		if left == empty[l] && right == empty[l] {
			delete(t.levels[l+1], index)
		} else {
			t.levels[l+1][index] = NodeHash(left, right)
		}
	}
	return oldRoot, t.at(t.depth, 0), nil
}
