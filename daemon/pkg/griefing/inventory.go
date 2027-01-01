// Package griefing implements maker-local admission policy. Chain observations,
// block heights and clocks must come from the maker's trusted local view.
package griefing

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
)

var (
	ErrInventory = errors.New("invalid or stale inventory proof")
	ErrNotice    = errors.New("malformed lock notice")
	ErrFunding   = errors.New("ineligible bitcoin funding or cancel ladder")
	ErrSignature = errors.New("invalid outpoint owner signature")
	ErrStale     = errors.New("stale or out-of-range lock height")
	ErrLocked    = errors.New("outpoint already locked")
	ErrRelease   = errors.New("no matching confirmed lock closure")
)

const (
	heightLimit    = 500000000
	LongstopBlocks = 288
)

// Outpoint uses transaction IDs in wire order.
type Outpoint struct {
	TxID [32]byte
	Vout uint32
}

func (o Outpoint) valid() bool {
	return o.TxID != [32]byte{} && o.Vout != ^uint32(0)
}

// InventoryProof is advertised before the buyer discloses a Bitcoin outpoint.
// Height and BlockHash identify the Sequentia snapshot, not the creation block.
type InventoryProof struct {
	Outpoint                Outpoint
	Asset, Maker, BlockHash [32]byte
	Amount                  uint64
	Height                  uint32
	Proof                   []byte
}

// Digest commits the maker to one inventory snapshot. All fields are fixed
// width, with vout, amount and height encoded little-endian.
func (p InventoryProof) Digest() [32]byte {
	const domain = "SeqDEX/inventory/v1\x00"
	buf := append([]byte(domain), p.Outpoint.TxID[:]...)
	var word [8]byte
	binary.LittleEndian.PutUint32(word[:], p.Outpoint.Vout)
	buf = append(buf, word[:4]...)
	buf = append(buf, p.Asset[:]...)
	buf = append(buf, p.Maker[:]...)
	binary.LittleEndian.PutUint64(word[:], p.Amount)
	buf = append(buf, word[:]...)
	binary.LittleEndian.PutUint32(word[:], p.Height)
	buf = append(buf, word[:4]...)
	buf = append(buf, p.BlockHash[:]...)
	return sha256.Sum256(buf)
}

// InventoryVerifier authenticates the maker's control of the advertised asset
// and amount at the active-chain snapshot and checks it is still unspent.
type InventoryVerifier func(proof InventoryProof, digest [32]byte) bool

// Verify requires an inclusive maximum snapshot age and a positive offer size.
func (p InventoryProof) Verify(tip, maxAge uint32, required uint64, verify InventoryVerifier) error {
	if !p.Outpoint.valid() || p.Asset == [32]byte{} || p.Maker == [32]byte{} ||
		p.BlockHash == [32]byte{} || required == 0 || p.Amount < required ||
		p.Height == 0 || p.Height > tip || tip-p.Height > maxAge ||
		len(p.Proof) == 0 || verify == nil || !verify(p, p.Digest()) {
		return ErrInventory
	}
	return nil
}

// LockTerms are the four fields signed by the owner of U_btc. LockScript
// is a Taproot scriptPubKey and Maker is the x-only maker key.
type LockTerms struct {
	Bitcoin    Outpoint
	LockScript [34]byte
	Deadline   uint32
	Maker      [32]byte
}

// Digest hashes the versioned domain (including NUL), wire outpoint, fixed
// script, little-endian D and maker key. The BIP-322 message is the raw digest.
func (t LockTerms) Digest() [32]byte {
	const domain = "SeqDEX/outpoint-lock/v1\x00"
	buf := make([]byte, 0, len(domain)+36+34+4+32)
	buf = append(buf, domain...)
	buf = append(buf, t.Bitcoin.TxID[:]...)
	var word [4]byte
	binary.LittleEndian.PutUint32(word[:], t.Bitcoin.Vout)
	buf = append(buf, word[:]...)
	buf = append(buf, t.LockScript[:]...)
	binary.LittleEndian.PutUint32(word[:], t.Deadline)
	buf = append(buf, word[:]...)
	buf = append(buf, t.Maker[:]...)
	return sha256.Sum256(buf)
}

type LockNotice struct {
	LockTerms
	Signature []byte
}

// LockEvidence must be independently obtained from the two local nodes.
// Terms and Anchor (F) come from the committed lock. OwnerScript is the
// actual Bitcoin prevout script. LadderVerified covers all pre-signatures
// and both fee endpoints. Never take these observations from a notice.
type LockEvidence struct {
	Terms                             LockTerms
	Anchor, Created                   uint32
	StrippedBytes                     uint32
	Unspent, Coinbase, LadderVerified bool
	ValueSat, PriceSat, FeeSat        uint64
	OwnerScript                       []byte
	Surge                             bool
}

// BIP322Verifier checks the message against the actual funding script.
type BIP322Verifier func(ownerScript []byte, message [32]byte, signature []byte) bool

func (n LockNotice) check(height, maxTerm uint32, e LockEvidence) error {
	if !n.Bitcoin.valid() || n.Maker == [32]byte{} ||
		n.LockScript[0] != 0x51 || n.LockScript[1] != 32 ||
		n.LockScript == [34]byte{0x51, 32} || len(n.Signature) == 0 || e.Terms != n.LockTerms {
		return ErrNotice
	}
	if e.Anchor == 0 || e.Anchor > height || n.Deadline <= e.Anchor ||
		n.Deadline-e.Anchor > maxTerm || n.Deadline >= heightLimit-LongstopBlocks ||
		height >= n.Deadline+LongstopBlocks {
		return ErrStale
	}
	if !e.Unspent || e.Coinbase || !e.LadderVerified || len(e.OwnerScript) == 0 ||
		e.Created == 0 || e.Created > e.Anchor || (e.Surge && height-e.Created < 5) ||
		e.StrippedBytes == 0 || e.StrippedBytes == 64 || e.StrippedBytes > 100000 ||
		e.PriceSat == 0 || e.ValueSat < e.PriceSat || e.ValueSat-e.PriceSat < e.FeeSat {
		return ErrFunding
	}
	return nil
}

type lockEntry struct {
	digest         [32]byte
	anchor, expiry uint32
}

// LockBook serializes admission per Bitcoin outpoint. After closure it keeps
// a cutoff for overlapping anchors and a digest for each released signature.
// Prune on new blocks to discard both once the notices cannot be live.
type LockBook struct {
	mu              sync.Mutex
	verify          BIP322Verifier
	maxTerm, height uint32
	live            map[Outpoint]lockEntry
	closed          map[Outpoint]uint32
	retired         map[[32]byte]uint32
}

// NewLockBook bounds D-F in Bitcoin blocks (baseline 12).
func NewLockBook(maxTerm uint32, verify BIP322Verifier) (*LockBook, error) {
	if maxTerm == 0 || maxTerm >= heightLimit-LongstopBlocks || verify == nil {
		return nil, ErrNotice
	}
	return &LockBook{
		verify: verify, maxTerm: maxTerm,
		live:    make(map[Outpoint]lockEntry),
		closed:  make(map[Outpoint]uint32),
		retired: make(map[[32]byte]uint32),
	}, nil
}

// advance records the trusted tip even when a notice at that tip is invalid.
// The caller holds b.mu.
func (b *LockBook) advance(height uint32) error {
	if height < b.height || height >= heightLimit {
		return ErrStale
	}
	b.height = height
	return nil
}

// Register accepts propagated locks up to the exclusive emergency refund
// height. D alone does not close an unpaid lock. Verification runs outside
// the mutex and the final height and uniqueness checks are atomic.
func (b *LockBook) Register(n LockNotice, e LockEvidence, height uint32) error {
	b.mu.Lock()
	err := b.advance(height)
	b.mu.Unlock()
	if err != nil {
		return err
	}
	if err := n.check(height, b.maxTerm, e); err != nil {
		return err
	}
	digest := n.Digest()
	if !b.verify(e.OwnerScript, digest, n.Signature) {
		return ErrSignature
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if height < b.height || e.Anchor <= b.closed[n.Bitcoin] || height < b.retired[digest] {
		return ErrStale
	}
	if current, ok := b.live[n.Bitcoin]; ok {
		if height < current.expiry {
			return ErrLocked
		}
		if e.Anchor < current.expiry {
			return ErrStale
		}
	}
	b.live[n.Bitcoin] = lockEntry{digest, e.Anchor, n.Deadline + LongstopBlocks}
	return nil
}

// Release requires a locally confirmed spend or refund for this exact lock.
// A zero confirmation height denotes a mempool observation. Fresh locks must
// have a later anchor and independently pass the unspent check.
func (b *LockBook) Release(t LockTerms, confirmed, height uint32) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.advance(height); err != nil {
		return err
	}
	entry, ok := b.live[t.Bitcoin]
	if !ok || entry.digest != t.Digest() || confirmed <= entry.anchor ||
		confirmed > height || height >= entry.expiry {
		return ErrRelease
	}
	delete(b.live, t.Bitcoin)
	b.closed[t.Bitcoin] = confirmed
	b.retired[entry.digest] = entry.expiry
	return nil
}

// Prune expires locks and forgets cutoffs once no stale notice can be live.
func (b *LockBook) Prune(height uint32) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.advance(height); err != nil {
		return err
	}
	for digest, expiry := range b.retired {
		if height >= expiry {
			delete(b.retired, digest)
		}
	}
	for point, entry := range b.live {
		if height >= entry.expiry {
			delete(b.live, point)
			b.closed[point] = entry.expiry - 1
		}
	}
	for point, cutoff := range b.closed {
		if height-cutoff >= b.maxTerm+LongstopBlocks {
			delete(b.closed, point)
		}
	}
	return nil
}

// Open reports whether the outpoint is locked at the book's latest height.
func (b *LockBook) Open(point Outpoint) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.live[point].expiry > b.height
}
