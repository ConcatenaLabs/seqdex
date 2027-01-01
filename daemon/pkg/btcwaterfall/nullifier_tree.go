package btcwaterfall

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"errors"
)

const (
	TreeDepth       = 24
	TreeSize        = 1 << TreeDepth
	rotationReserve = 1 << 21
	maxBuriedHeight = 0x7fff_ffff - 5
)

type Hash = [32]byte

// Proof lists sibling hashes from the leaf up to the root.
type Proof [TreeDepth]Hash

var upperBound = func() (h Hash) {
	for i := range h {
		h[i] = 0xff
	}
	return h
}()

func LeafHash(slot uint32, lo, hi Hash) Hash {
	var data [69]byte
	binary.BigEndian.PutUint32(data[1:5], slot)
	copy(data[5:37], lo[:])
	copy(data[37:], hi[:])
	return sha256.Sum256(data[:])
}

func NodeHash(left, right Hash) Hash {
	var data [65]byte
	data[0] = 1
	copy(data[1:33], left[:])
	copy(data[33:], right[:])
	return sha256.Sum256(data[:])
}

func parent(slot uint32, child, sibling Hash) Hash {
	if slot&1 == 0 {
		return NodeHash(child, sibling)
	}
	return NodeHash(sibling, child)
}

func fold(slot uint32, leaf Hash, proof Proof) Hash {
	for _, sibling := range proof {
		leaf = parent(slot, leaf, sibling)
		slot >>= 1
	}
	return leaf
}

func checkSplit(nextSlot, slotIdx uint32, lo, hi, txid Hash) error {
	if nextSlot == 0 || nextSlot >= TreeSize || slotIdx >= nextSlot {
		return errors.New("invalid interval slot or full tree")
	}
	if bytes.Compare(lo[:], txid[:]) >= 0 || bytes.Compare(txid[:], hi[:]) >= 0 {
		return errors.New("txid outside open interval")
	}
	return nil
}

// VerifyAndComputeMintRoots authenticates the split against oldRoot and the
// empty append slot against the intermediate root. TreeSize denotes exhaustion.
func VerifyAndComputeMintRoots(oldRoot Hash, nextSlot, slotIdx uint32, lo, hi, txid Hash,
	proofSlot, proofNext Proof) (Hash, Hash, uint32, error) {
	if err := checkSplit(nextSlot, slotIdx, lo, hi, txid); err != nil {
		return Hash{}, Hash{}, 0, err
	}
	if fold(slotIdx, LeafHash(slotIdx, lo, hi), proofSlot) != oldRoot {
		return Hash{}, Hash{}, 0, errors.New("invalid interval proof")
	}
	mid := fold(slotIdx, LeafHash(slotIdx, lo, txid), proofSlot)
	if fold(nextSlot, LeafHash(nextSlot, upperBound, upperBound), proofNext) != mid {
		return Hash{}, Hash{}, 0, errors.New("invalid empty slot proof")
	}
	return mid, fold(nextSlot, LeafHash(nextSlot, txid, hi), proofNext), nextSlot + 1, nil
}

// Heap indices start at 1, with leaves at TreeSize + slot. Since slots
// fill from the left, every missing sibling is a right subtree. Its hash
// depends on position. Entry 0 holds the initial root. Entry i (1..16383)
// holds the root at 2*i+1. The final ten entries complete slot 0's proof.
// TestDefaultHashes describes the full bottom-up derivation.
//
//go:generate go test -run ^TestDefaultHashes$ -args -rebuild-defaults
//go:embed defaults.bin
var defaults string

const cachedLevels = 14
const cacheSize = 1 << cachedLevels

func defaultHash(index uint32) (h Hash) {
	copy(h[:], defaults[index*32:(index+1)*32])
	return h
}

// Below the table, at most 1023 unused leaves need hashing per append.
func emptySubtree(node uint32) Hash {
	if node >= TreeSize {
		return LeafHash(node-TreeSize, upperBound, upperBound)
	}
	return NodeHash(emptySubtree(2*node), emptySubtree(2*node+1))
}

type interval struct {
	lo, hi Hash
}

// NullifierTree stores occupied intervals in insertion order. The caller
// selects the slot containing the txid. Verification needs only the root,
// next slot and the two proofs, independent of this in-memory store.
type NullifierTree struct {
	slots []interval
	nodes map[uint32]Hash
}

func NewNullifierTree() *NullifierTree {
	return &NullifierTree{
		slots: []interval{{Hash{}, upperBound}},
		nodes: map[uint32]Hash{1: defaultHash(0)},
	}
}

func (t *NullifierTree) Root() Hash       { return t.nodes[1] }
func (t *NullifierTree) NextSlot() uint32 { return uint32(len(t.slots)) }

// MintProof carries the interval before the split and both authentication paths.
type MintProof struct {
	SlotIdx              uint32
	Lo, Hi               Hash
	ProofSlot, ProofNext Proof
}

// write records the siblings before replacing a leaf and its ancestors.
func (t *NullifierTree) write(slot uint32, value interval) (proof Proof) {
	node := TreeSize + slot
	current := LeafHash(slot, value.lo, value.hi)
	for level := range proof {
		t.nodes[node] = current
		sibling, ok := t.nodes[node^1]
		if !ok {
			switch {
			case node/2 < cacheSize:
				sibling = defaultHash(node / 2)
			case slot == 0:
				sibling = defaultHash(cacheSize + uint32(level))
			default:
				sibling = emptySubtree(node ^ 1)
			}
			t.nodes[node^1] = sibling
		}
		proof[level] = sibling
		current = parent(node, current, sibling)
		node >>= 1
	}
	t.nodes[1] = current
	return proof
}

// Insert splits slotIdx in place and appends the upper interval. A rejected
// insert leaves both the committed root and the next slot unchanged.
func (t *NullifierTree) Insert(slotIdx uint32, txid Hash) (MintProof, error) {
	next := t.NextSlot()
	if slotIdx >= next {
		return MintProof{}, errors.New("unknown slot")
	}
	old := t.slots[slotIdx]
	if err := checkSplit(next, slotIdx, old.lo, old.hi, txid); err != nil {
		return MintProof{}, err
	}
	t.slots[slotIdx].hi = txid
	t.slots = append(t.slots, interval{txid, old.hi})
	p := MintProof{SlotIdx: slotIdx, Lo: old.lo, Hi: old.hi}
	p.ProofSlot = t.write(slotIdx, t.slots[slotIdx])
	p.ProofNext = t.write(next, t.slots[next])
	return p, nil
}

// MintDigest commits the fixed-width big-endian fields under the BIP-340 tag.
func MintDigest(genesis Hash, treeEpoch uint32, txid Hash, height uint32, paidSats uint64,
	mPay uint32, recipientSPKHash Hash) Hash {
	tag := sha256.Sum256([]byte("SeqDEX/btc-waterfall"))
	var data [180]byte
	copy(data[:32], tag[:])
	copy(data[32:64], tag[:])
	copy(data[64:96], genesis[:])
	binary.BigEndian.PutUint32(data[96:100], treeEpoch)
	copy(data[100:132], txid[:])
	binary.BigEndian.PutUint32(data[132:136], height)
	binary.BigEndian.PutUint64(data[136:144], paidSats)
	binary.BigEndian.PutUint32(data[144:148], mPay)
	copy(data[148:], recipientSPKHash[:])
	return sha256.Sum256(data[:])
}

// RotateThreshold combines the drain announcement policy with the covenant
// height bounds. A backlog larger than the remaining space also triggers it.
func RotateThreshold(nextSlot, backlog, maxSeen, newMin uint32) bool {
	return nextSlot >= 1 && nextSlot <= TreeSize &&
		int64(TreeSize-nextSlot)-int64(backlog) <= rotationReserve &&
		maxSeen < newMin && newMin <= maxBuriedHeight
}
