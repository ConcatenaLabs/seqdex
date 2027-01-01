package relaymesh

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"sort"
)

// The messages are those of Negentropy protocol V1:
// https://github.com/hoytech/negentropy/blob/master/docs/negentropy-protocol-v1.md
const (
	// ProtocolVersion opens every message.
	ProtocolVersion = 0x61
	// IdListThreshold is the most records a range may hold for its IDs to be listed
	// unprompted. A larger range is split into SplitBuckets fingerprints.
	IdListThreshold = 32
	SplitBuckets    = 16
	// MaxRanges bounds the ranges of one message. Ranges worth sending reach
	// MaxFrameBytes first.
	MaxRanges = 8192
	// MinMessageBytes is the least MaxMessageBytes that always lets a message make
	// progress.
	MinMessageBytes  = 256
	DefaultMaxRounds = 1024

	// InfiniteTimestamp is reserved. No record may carry it.
	InfiniteTimestamp uint64 = math.MaxUint64
)

const (
	maxVarintLen = 10
	maxBoundLen  = maxVarintLen + 1 + 32
	maxSkipLen   = maxBoundLen + 1
	// What closing a message early can take: a Skip, then a fingerprint up to
	// infinity of two bytes of bound, the mode and the fingerprint.
	closeLen = maxSkipLen + 2 + 1 + 16
	// What an IdList costs beside its IDs, with a Skip before it.
	listOverhead = maxSkipLen + maxBoundLen + 1 + maxVarintLen
)

// Reasons a message or a session is refused, for errors.Is.
var (
	ErrVersion       = errors.New("unsupported protocol version")
	ErrTruncated     = errors.New("message is truncated")
	ErrTrailing      = errors.New("bytes after the range that ends at infinity")
	ErrOversized     = errors.New("message is oversized")
	ErrVarint        = errors.New("varint is not canonical or overflows")
	ErrBound         = errors.New("invalid range bound")
	ErrBoundOrder    = errors.New("range bounds do not ascend")
	ErrMode          = errors.New("unknown range mode")
	ErrTooManyRanges = errors.New("message has too many ranges")
	ErrRecord        = errors.New("invalid record set")
	ErrSessionState  = errors.New("reconciliation session cannot continue")
	ErrTooManyRounds = errors.New("reconciliation did not finish in time")
)

// Mode says what a range carries.
type Mode uint8

const (
	ModeSkip        Mode = 0 // nothing: the sender is done with the range
	ModeFingerprint Mode = 1 // the fingerprint of the sender's records in it
	ModeIdList      Mode = 2 // the IDs of all of them
)

// Fingerprint identifies a set of IDs, whatever their order.
type Fingerprint [16]byte

// Accumulator is the sum mod 2^256 of IDs read as little-endian integers, and
// their count. The zero value is the empty set.
type Accumulator struct {
	sum   [4]uint64 // least significant first
	count uint64
}

// Add adds one ID.
func (a *Accumulator) Add(id [32]byte) {
	b := Accumulator{count: 1}
	for i := range b.sum {
		b.sum[i] = binary.LittleEndian.Uint64(id[8*i:])
	}
	a.Combine(b)
}

// Combine adds all IDs of a disjoint set.
func (a *Accumulator) Combine(b Accumulator) {
	var carry uint64
	for i := range a.sum {
		a.sum[i], carry = bits.Add64(a.sum[i], b.sum[i], carry)
	}
	a.count += b.count
}

// Remove takes out all IDs of a subset.
func (a *Accumulator) Remove(b Accumulator) {
	var borrow uint64
	for i := range a.sum {
		a.sum[i], borrow = bits.Sub64(a.sum[i], b.sum[i], borrow)
	}
	a.count -= b.count
}

// Fingerprint is the first 16 bytes of SHA-256(sum_le32 || varint(count)).
func (a Accumulator) Fingerprint() Fingerprint {
	b := make([]byte, 32, 32+maxVarintLen)
	for i, limb := range a.sum {
		binary.LittleEndian.PutUint64(b[8*i:], limb)
	}
	h := sha256.Sum256(appendVarint(b, a.count))
	var f Fingerprint
	copy(f[:], h[:])
	return f
}

// Bound is a position between records: just before Key, or past every record if
// Infinite. Key is then ignored.
type Bound struct {
	Key      RecordKey
	Infinite bool
}

// Infinity is the bound past every record.
func Infinity() Bound { return Bound{Infinite: true} }

// Compare returns -1, 0 or 1.
func (b Bound) Compare(o Bound) int {
	switch {
	case b.Infinite && o.Infinite:
		return 0
	case b.Infinite:
		return 1
	case o.Infinite:
		return -1
	}
	return b.Key.Compare(o.Key)
}

// boundBetween is the shortest bound above prev and not above next, for
// prev < next.
func boundBetween(prev, next RecordKey) Bound {
	b := Bound{Key: RecordKey{Timestamp: next.Timestamp}}
	if prev.Timestamp == next.Timestamp {
		n := 0
		for prev.ID[n] == next.ID[n] {
			n++
		}
		copy(b.Key.ID[:], next.ID[:n+1])
	}
	return b
}

// Range is one section of the record space, with the field its Mode calls for.
type Range struct {
	Min         Bound // inclusive
	Max         Bound // exclusive
	Mode        Mode
	Fingerprint Fingerprint
	IDs         [][32]byte
}

// EncodeMessage encodes ranges that start at the zero Bound and follow each other
// without gaps. They may end before infinity, which the receiver reads as a Skip
// of the rest.
func EncodeMessage(ranges []Range) ([]byte, error) {
	if len(ranges) > MaxRanges {
		return nil, fmt.Errorf("%w: %d", ErrTooManyRanges, len(ranges))
	}
	b := []byte{ProtocolVersion}
	var at Bound
	var lastTimestamp uint64
	for i := range ranges {
		r := &ranges[i]
		if r.Min.Compare(at) != 0 || r.Max.Compare(r.Min) <= 0 {
			return nil, fmt.Errorf("%w: range %d", ErrBoundOrder, i)
		}
		if !r.Max.Infinite && r.Max.Key.Timestamp == InfiniteTimestamp {
			return nil, fmt.Errorf("%w: range %d ends at the reserved timestamp", ErrBound, i)
		}
		if r.Mode > ModeIdList {
			return nil, fmt.Errorf("%w: %d", ErrMode, r.Mode)
		}
		if len(b)+32*len(r.IDs) > MaxFrameBytes {
			return nil, ErrOversized
		}
		b = appendRange(b, &lastTimestamp, r)
		at = r.Max
	}
	if len(b) > MaxFrameBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrOversized, len(b))
	}
	return b, nil
}

// DecodeMessage decodes an untrusted message.
//
// It is as strict as the protocol allows. One freedom remains: an ID prefix may
// end in zero bytes, which the encoder here leaves out but others may send.
func DecodeMessage(b []byte) ([]Range, error) {
	if len(b) > MaxFrameBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrOversized, len(b))
	}
	d := decoder{b: b}
	version, err := d.take(1)
	if err != nil {
		return nil, err
	}
	if version[0] != ProtocolVersion {
		return nil, fmt.Errorf("%w: 0x%02x", ErrVersion, version[0])
	}
	var ranges []Range
	var at Bound
	for len(d.b) > 0 {
		if at.Infinite {
			return nil, fmt.Errorf("%w: %d", ErrTrailing, len(d.b))
		}
		if len(ranges) == MaxRanges {
			return nil, fmt.Errorf("%w: limit %d", ErrTooManyRanges, MaxRanges)
		}
		r, err := d.rang(at)
		if err != nil {
			return nil, fmt.Errorf("range %d: %w", len(ranges), err)
		}
		ranges = append(ranges, r)
		at = r.Max
	}
	return ranges, nil
}

func appendVarint(b []byte, v uint64) []byte {
	// Base 128, most significant digit first.
	for shift := 7 * ((bits.Len64(v|1) - 1) / 7); shift > 0; shift -= 7 {
		b = append(b, byte(v>>uint(shift))|0x80)
	}
	return append(b, byte(v)&0x7f)
}

func appendRange(b []byte, lastTimestamp *uint64, r *Range) []byte {
	if r.Max.Infinite {
		b = append(b, 0, 0)
	} else {
		k := &r.Max.Key
		b = appendVarint(b, 1+k.Timestamp-*lastTimestamp)
		*lastTimestamp = k.Timestamp
		prefix := bytes.TrimRight(k.ID[:], "\x00")
		b = append(b, byte(len(prefix)))
		b = append(b, prefix...)
	}
	b = append(b, byte(r.Mode))
	switch r.Mode {
	case ModeFingerprint:
		b = append(b, r.Fingerprint[:]...)
	case ModeIdList:
		b = appendVarint(b, uint64(len(r.IDs)))
		for i := range r.IDs {
			b = append(b, r.IDs[i][:]...)
		}
	}
	return b
}

type decoder struct {
	b             []byte
	lastTimestamp uint64
}

func (d *decoder) take(n int) ([]byte, error) {
	if n > len(d.b) {
		return nil, fmt.Errorf("%w: %d bytes left, %d needed", ErrTruncated, len(d.b), n)
	}
	out := d.b[:n]
	d.b = d.b[n:]
	return out, nil
}

func (d *decoder) varint() (uint64, error) {
	var v uint64
	for i := 0; ; i++ {
		c, err := d.take(1)
		if err != nil {
			return 0, err
		}
		// A leading zero digit is not minimal, and seven more bits must fit.
		if i == 0 && c[0] == 0x80 || v > math.MaxUint64>>7 {
			return 0, ErrVarint
		}
		v = v<<7 | uint64(c[0]&0x7f)
		if c[0] < 0x80 {
			return v, nil
		}
	}
}

func (d *decoder) bound() (Bound, error) {
	offset, err := d.varint()
	if err != nil {
		return Bound{}, err
	}
	n, err := d.varint()
	if err != nil {
		return Bound{}, err
	}
	if n > 32 || offset == 0 && n != 0 {
		return Bound{}, fmt.Errorf("%w: ID prefix of %d bytes", ErrBound, n)
	}
	prefix, err := d.take(int(n))
	if err != nil {
		return Bound{}, err
	}
	if offset == 0 {
		return Infinity(), nil
	}
	offset--
	if offset >= InfiniteTimestamp-d.lastTimestamp {
		return Bound{}, fmt.Errorf("%w: timestamp out of range", ErrBound)
	}
	d.lastTimestamp += offset
	b := Bound{Key: RecordKey{Timestamp: d.lastTimestamp}}
	copy(b.Key.ID[:], prefix)
	return b, nil
}

func (d *decoder) rang(min Bound) (Range, error) {
	r := Range{Min: min}
	var err error
	if r.Max, err = d.bound(); err != nil {
		return r, err
	}
	if r.Max.Compare(min) <= 0 {
		return r, ErrBoundOrder
	}
	mode, err := d.varint()
	if err != nil {
		return r, err
	}
	if mode > uint64(ModeIdList) {
		return r, fmt.Errorf("%w: %d", ErrMode, mode)
	}
	r.Mode = Mode(mode)
	switch r.Mode {
	case ModeFingerprint:
		f, err := d.take(len(r.Fingerprint))
		if err != nil {
			return r, err
		}
		copy(r.Fingerprint[:], f)
	case ModeIdList:
		n, err := d.varint()
		if err != nil {
			return r, err
		}
		// Checked before allocating.
		if n > uint64(len(d.b)/32) {
			return r, fmt.Errorf("%w: %d IDs announced in %d bytes", ErrTruncated, n, len(d.b))
		}
		r.IDs = make([][32]byte, n)
		for i := range r.IDs {
			id, err := d.take(32)
			if err != nil {
				return r, err
			}
			copy(r.IDs[i][:], id)
		}
	}
	return r, nil
}

// Index is an immutable sorted record set that fingerprints any range in constant
// time. Any number of sessions may share one.
type Index struct {
	keys   []RecordKey
	prefix []Accumulator // prefix[i] covers keys[:i]
}

// NewIndex indexes records in any order. Record IDs must be unique, as those of
// stored envelopes are. Equal keys are refused.
func NewIndex(keys []RecordKey) (*Index, error) {
	x := &Index{
		keys:   append([]RecordKey(nil), keys...),
		prefix: make([]Accumulator, len(keys)+1),
	}
	sort.Slice(x.keys, func(i, j int) bool { return x.keys[i].Compare(x.keys[j]) < 0 })
	seen := make(map[[32]byte]struct{}, len(x.keys))
	for i, k := range x.keys {
		if k.Timestamp == InfiniteTimestamp {
			return nil, fmt.Errorf("%w: %x has the reserved timestamp", ErrRecord, k.ID)
		}
		if _, dup := seen[k.ID]; dup {
			return nil, fmt.Errorf("%w: %x is there twice", ErrRecord, k.ID)
		}
		seen[k.ID] = struct{}{}
		x.prefix[i+1] = x.prefix[i]
		x.prefix[i+1].Add(k.ID)
	}
	return x, nil
}

// Len is the number of records.
func (x *Index) Len() int { return len(x.keys) }

func (x *Index) fingerprint(lo, hi int) Fingerprint {
	a := x.prefix[hi]
	a.Remove(x.prefix[lo])
	return a.Fingerprint()
}

// search returns the first position from lo on that is not below b.
func (x *Index) search(lo int, b Bound) int {
	if b.Infinite {
		return len(x.keys)
	}
	return lo + sort.Search(len(x.keys)-lo, func(i int) bool { return x.keys[lo+i].Compare(b.Key) >= 0 })
}

// ReconcilerConfig configures a session. A zero field means its default.
type ReconcilerConfig struct {
	// MaxMessageBytes bounds the messages this side sends, between MinMessageBytes
	// and MaxFrameBytes, the default. The two sides need not agree: each accepts
	// up to MaxFrameBytes.
	MaxMessageBytes int
	// MaxRounds bounds the messages this side accepts, so that a hostile peer
	// cannot keep a session alive. The default is ample at the default message
	// size. Large differences over small messages may need more.
	MaxRounds int
}

// Reconciler is one side of a session. The side that calls Init is the initiator
// and learns the difference. The other side only answers. It is not safe for
// concurrent use.
type Reconciler struct {
	index     *Index
	limit     int
	rounds    int // left
	started   bool
	initiator bool
	closed    bool
	reported  map[[32]byte]struct{} // IDs returned as have or need
}

// NewReconciler starts a session over index.
func NewReconciler(index *Index, cfg ReconcilerConfig) (*Reconciler, error) {
	if index == nil || len(index.prefix) != len(index.keys)+1 {
		return nil, fmt.Errorf("%w: no index", ErrConfig)
	}
	if cfg.MaxMessageBytes == 0 {
		cfg.MaxMessageBytes = MaxFrameBytes
	}
	if cfg.MaxRounds == 0 {
		cfg.MaxRounds = DefaultMaxRounds
	}
	if cfg.MaxMessageBytes < MinMessageBytes || cfg.MaxMessageBytes > MaxFrameBytes {
		return nil, fmt.Errorf("%w: MaxMessageBytes %d", ErrConfig, cfg.MaxMessageBytes)
	}
	if cfg.MaxRounds < 0 {
		return nil, fmt.Errorf("%w: MaxRounds %d", ErrConfig, cfg.MaxRounds)
	}
	return &Reconciler{index: index, limit: cfg.MaxMessageBytes, rounds: cfg.MaxRounds, reported: make(map[[32]byte]struct{})}, nil
}

// Init makes this side the initiator and returns its first message.
func (r *Reconciler) Init() ([]byte, error) {
	if r.started {
		return nil, fmt.Errorf("%w: already started", ErrSessionState)
	}
	r.started, r.initiator = true, true
	f := r.newFrame()
	f.split(0, r.index.Len(), Infinity())
	return f.b, nil
}

// Step takes the peer's message and returns the answer to it.
//
// On the initiator, have lists IDs only this side holds and need IDs only the peer
// holds, as far as this message settles them. Each ID comes up once per session,
// even if the peer goes over a range again. A hostile peer can still lie about what
// it holds. At done the difference is complete and reply is nil.
//
// On the responder, have and need are always empty and reply is always to be
// sent. done then means that the reply leaves the initiator nothing to ask, but
// the initiator may also finish without it, so the responder drops the session
// when the initiator stops.
//
// A session does not survive an error. After ErrVersion, a responder should send
// back the single byte ProtocolVersion.
func (r *Reconciler) Step(msg []byte) (reply []byte, have, need [][32]byte, done bool, err error) {
	if r.closed {
		return nil, nil, nil, false, fmt.Errorf("%w: it is over", ErrSessionState)
	}
	r.started = true
	if r.rounds == 0 {
		r.closed = true
		return nil, nil, nil, false, ErrTooManyRounds
	}
	r.rounds--
	ranges, err := DecodeMessage(msg)
	if err != nil {
		r.closed = true
		return nil, nil, nil, false, err
	}

	f := r.newFrame()
	lo, open := 0, true
	for i := 0; i < len(ranges) && open; i++ {
		q := &ranges[i]
		hi := r.index.search(lo, q.Max)
		switch q.Mode {
		case ModeSkip:
			f.skip(hi, q.Max)
		case ModeFingerprint:
			if r.index.fingerprint(lo, hi) == q.Fingerprint {
				f.skip(hi, q.Max)
			} else {
				open = f.split(lo, hi, q.Max)
			}
		case ModeIdList:
			mine, theirs := diff(r.index.keys[lo:hi], q.IDs)
			if r.initiator {
				have = r.report(have, mine)
				need = r.report(need, theirs)
			}
			if r.initiator || len(mine)+len(theirs) == 0 {
				f.skip(hi, q.Max)
			} else {
				open = f.list(lo, hi, q.Max)
			}
		}
		lo = hi
	}
	done = f.ranges == 0
	if done && r.initiator {
		r.closed = true
		return nil, have, need, true, nil
	}
	return f.b, have, need, done, nil
}

// report appends the IDs not returned before.
func (r *Reconciler) report(to, ids [][32]byte) [][32]byte {
	for _, id := range ids {
		if _, ok := r.reported[id]; !ok {
			r.reported[id] = struct{}{}
			to = append(to, id)
		}
	}
	return to
}

// diff returns the IDs only in keys and the IDs only in ids, each once.
func diff(keys []RecordKey, ids [][32]byte) (mine, theirs [][32]byte) {
	other := make(map[[32]byte]struct{}, len(ids))
	for _, id := range ids {
		other[id] = struct{}{}
	}
	for _, k := range keys {
		if _, ok := other[k.ID]; ok {
			delete(other, k.ID)
		} else {
			mine = append(mine, k.ID)
		}
	}
	// What is left in other is theirs, in the order they sent it.
	for _, id := range ids {
		if _, ok := other[id]; ok {
			delete(other, id)
			theirs = append(theirs, id)
		}
	}
	return mine, theirs
}

// frame builds one outgoing message within its limit.
//
// When a range does not fit, the message ends with one fingerprint of everything
// after the last range that did or was settled, and the next round resumes there.
// The closeLen bytes this takes are kept free at all times, so a settled range is
// never opened again. MinMessageBytes leaves room for a Skip and one range beside
// them, and both split and list hand over less than they were asked about, so
// each message narrows or settles the first open range and a session between
// honest peers ends.
type frame struct {
	index *Index
	limit int

	b             []byte
	lastTimestamp uint64
	ranges        int
	at            int // records before it are covered by b

	// A Skip is held back until another range follows, and so merges with the next.
	skipping bool
	skipAt   int
	skipMax  Bound
}

func (r *Reconciler) newFrame() *frame {
	return &frame{index: r.index, limit: r.limit, b: []byte{ProtocolVersion}}
}

func (f *frame) skip(hi int, max Bound) {
	f.skipping, f.skipAt, f.skipMax = true, hi, max
}

func (f *frame) write(r Range, hi int) {
	f.b = appendRange(f.b, &f.lastTimestamp, &r)
	f.ranges++
	f.at = hi
}

// add writes a range that ends before record hi. If it does not fit, add closes
// the message and returns false.
func (f *frame) add(r Range, hi int) bool {
	before := *f
	if f.skipping {
		f.skipping = false
		f.write(Range{Mode: ModeSkip, Max: f.skipMax}, f.skipAt)
	}
	f.write(r, hi)
	if len(f.b) <= f.limit-closeLen && f.ranges <= MaxRanges-2 {
		return true
	}
	*f = before // appending wrote only past the end of before.b
	f.close()
	return false
}

// close ends the message with a fingerprint of all that it does not cover.
func (f *frame) close() {
	if f.skipping {
		f.write(Range{Mode: ModeSkip, Max: f.skipMax}, f.skipAt)
	}
	n := f.index.Len()
	f.write(Range{Mode: ModeFingerprint, Max: Infinity(), Fingerprint: f.index.fingerprint(f.at, n)}, n)
}

// split sends records lo to hi as SplitBuckets fingerprints, or lists them if they
// are few. Distinct keys always have a bound between them, if need be inside the
// ID, so each bucket is smaller than the whole.
func (f *frame) split(lo, hi int, max Bound) bool {
	n := hi - lo
	if n <= IdListThreshold {
		return f.list(lo, hi, max)
	}
	for i := 0; i < SplitBuckets; i++ {
		end, bound := hi, max
		if i < SplitBuckets-1 {
			end = lo + n/SplitBuckets
			if i < n%SplitBuckets {
				end++
			}
			bound = boundBetween(f.index.keys[end-1], f.index.keys[end])
		}
		if !f.add(Range{Mode: ModeFingerprint, Max: bound, Fingerprint: f.index.fingerprint(lo, end)}, end) {
			return false
		}
		lo = end
	}
	return true
}

// list sends the IDs of records lo to hi. If they do not fit, it sends as many as
// do, for the part of the range they fill, and closes the message.
func (f *frame) list(lo, hi int, max Bound) bool {
	room := (f.limit - closeLen - len(f.b) - listOverhead) / 32
	if room <= 0 {
		f.close()
		return false
	}
	end := hi
	if hi-lo > room {
		end = lo + room
		max = boundBetween(f.index.keys[end-1], f.index.keys[end])
	}
	ids := make([][32]byte, end-lo)
	for i := range ids {
		ids[i] = f.index.keys[lo+i].ID
	}
	if !f.add(Range{Mode: ModeIdList, Max: max, IDs: ids}, end) {
		return false
	}
	if end < hi {
		f.close()
		return false
	}
	return true
}
