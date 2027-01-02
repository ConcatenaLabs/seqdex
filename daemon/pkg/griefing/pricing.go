package griefing

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math/big"
	"slices"
	"sync"
)

var (
	ErrPricing    = errors.New("invalid pricing parameters or inventory")
	ErrCapacity   = errors.New("unpaid inventory limit exceeded")
	ErrPolicy     = errors.New("invalid token policy")
	ErrClock      = errors.New("negative or decreasing token time")
	ErrCompletion = errors.New("invalid or already credited completion")
	ErrToken      = errors.New("invalid, expired or undersized token")
	ErrReplay     = errors.New("token serial already spent")
	ErrQuota      = errors.New("token quota exhausted")
	ErrLedger     = errors.New("inconsistent token ledger state")
)

const basis = 10000

// Curve prices the exposure to an unpaid option. PremiumBPS is the extra
// spread at the aggregate cap, calibrated by the maker to its lock horizon.
type Curve struct {
	BaseBPS, PremiumBPS                            uint64
	AggregateBPS, PerSwapBPS, SurgeBPS, ReserveBPS uint64
}

func DefaultCurve(base, premium uint64) Curve {
	return Curve{base, premium, 3000, 500, 1500, 1000}
}

// Quote requires successful redemption before committing reserved inventory.
type Quote struct {
	SpreadBPS            uint64
	Surge, TokenRequired bool
}

func scaled(n, multiplier uint64) *big.Int {
	return new(big.Int).Mul(new(big.Int).SetUint64(n), new(big.Int).SetUint64(multiplier))
}

// Price uses pre-trade utilization u = unpaid / inventory and charges
// base + ceil(premium * (u / aggregateLimit)^2). Thresholds use exact cross
// products. A swap touching the reserved tranche needs a token during surge.
// Use size zero to query the spread without requesting new inventory.
func (c Curve) Price(inventory, unpaid, size uint64) (Quote, error) {
	if inventory == 0 || unpaid > inventory || c.AggregateBPS == 0 || c.AggregateBPS > basis ||
		c.PerSwapBPS == 0 || c.PerSwapBPS > c.AggregateBPS || c.ReserveBPS > c.AggregateBPS ||
		c.SurgeBPS > c.AggregateBPS-c.ReserveBPS || c.BaseBPS > ^uint64(0)-c.PremiumBPS {
		return Quote{}, ErrPricing
	}
	capacity := scaled(inventory, c.AggregateBPS)
	current := scaled(unpaid, basis)
	if size > inventory-unpaid || scaled(size, basis).Cmp(scaled(inventory, c.PerSwapBPS)) > 0 ||
		scaled(unpaid+size, basis).Cmp(capacity) > 0 {
		return Quote{}, ErrCapacity
	}
	surge := current.Cmp(scaled(inventory, c.SurgeBPS)) > 0
	reserved := scaled(inventory, c.AggregateBPS-c.ReserveBPS)
	needsToken := surge && size > 0 && scaled(unpaid+size, basis).Cmp(reserved) > 0

	num := new(big.Int).Mul(current, current)
	num.Mul(num, new(big.Int).SetUint64(c.PremiumBPS))
	den := new(big.Int).Mul(capacity, capacity)
	extra, rem := new(big.Int).QuoRem(num, den, new(big.Int))
	if rem.Sign() > 0 {
		extra.Add(extra, big.NewInt(1))
	}
	return Quote{c.BaseBPS + extra.Uint64(), surge, needsToken}, nil
}

type BlindScheme string

const (
	BlindBLS BlindScheme = "blind BLS"
	BlindRSA BlindScheme = "blind RSA"
)

// TokenPolicy uses Unix seconds and fixed, epoch-aligned windows. TTL starts
// at the issuance window boundary and never extends past the epoch.
type TokenPolicy struct {
	Scheme                                  BlindScheme
	EpochSeconds, WindowSeconds, TTLSeconds int64
	IssuePerEpoch, IssuePerWindow           uint64
	RedeemPerEpoch, RedeemPerWindow         uint64
}

// TokenClass selects the issuer's public verification key. Tier is an
// ordered, positive notional bucket shared by issuance and redemption.
type TokenClass struct {
	Epoch, Window int64
	Tier          uint64
}

type Token struct {
	Class     TokenClass
	Serial    [32]byte
	Signature []byte
}

// BlindVerifier must verify SHA256(serial) with the configured scheme and
// authenticate every class field, e.g. using distinct keys per class.
// It may run concurrently. No blind Schnorr signing path is supported.
type BlindVerifier func(BlindScheme, TokenClass, [32]byte, []byte) bool

type counts struct {
	issued, redeemed uint64
}

// TokenLedger is local to one issuer. Preserve the ledger for the entire
// epoch. No serial or blinded message is supplied to Issue.
type TokenLedger struct {
	mu            sync.Mutex
	policy        TokenPolicy
	verify        BlindVerifier
	now           int64
	epoch, window counts
	completed     map[[32]byte]bool
	spent         map[[32]byte]int64
}

func NewTokenLedger(p TokenPolicy, verify BlindVerifier) (*TokenLedger, error) {
	if (p.Scheme != BlindBLS && p.Scheme != BlindRSA) || verify == nil ||
		p.WindowSeconds <= 0 || p.EpochSeconds <= 0 || p.EpochSeconds%p.WindowSeconds != 0 ||
		p.TTLSeconds < p.WindowSeconds || p.TTLSeconds > p.EpochSeconds ||
		p.IssuePerEpoch == 0 || p.IssuePerWindow == 0 ||
		p.RedeemPerEpoch == 0 || p.RedeemPerWindow == 0 {
		return nil, ErrPolicy
	}
	return &TokenLedger{policy: p, verify: verify, completed: make(map[[32]byte]bool), spent: make(map[[32]byte]int64)}, nil
}

// advance runs under the mutex before any validation, even for requests
// that fail. Once a serial expires, no call can restore its validity.
func (l *TokenLedger) advance(now int64) error {
	if now < l.now {
		return ErrClock
	}
	p := l.policy
	if now/p.EpochSeconds != l.now/p.EpochSeconds {
		l.epoch = counts{}
		l.completed = make(map[[32]byte]bool)
		l.spent = make(map[[32]byte]int64)
	}
	if now/p.WindowSeconds != l.now/p.WindowSeconds {
		l.window = counts{}
	}
	l.now = now
	return nil
}

// Issue authorizes one blind signature for a locally confirmed swap ID,
// completion time and tier. The issuer signs only for the returned class.
// A completion can be credited once, in its own epoch.
func (l *TokenLedger) Issue(id [32]byte, completedAt int64, tier uint64, now int64) (TokenClass, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.advance(now); err != nil {
		return TokenClass{}, err
	}
	p := l.policy
	epoch := now / p.EpochSeconds
	if id == [32]byte{} || completedAt < 0 || completedAt > now ||
		completedAt/p.EpochSeconds != epoch || tier == 0 || l.completed[id] {
		return TokenClass{}, ErrCompletion
	}
	if l.epoch.issued >= p.IssuePerEpoch || l.window.issued >= p.IssuePerWindow {
		return TokenClass{}, ErrQuota
	}
	l.completed[id] = true
	l.epoch.issued++
	l.window.issued++
	return TokenClass{epoch, now / p.WindowSeconds, tier}, nil
}

func (l *TokenLedger) validWindow(window, now int64) bool {
	p := l.policy
	// Check the index before multiplying, so the product cannot overflow.
	return window >= 0 && window <= now/p.WindowSeconds &&
		window*p.WindowSeconds/p.EpochSeconds == now/p.EpochSeconds &&
		now-window*p.WindowSeconds < p.TTLSeconds
}

// Redeem consumes a completion token once for a swap in the same or a
// smaller tier. Admission to the reserved tranche also requires Price.
// The issuer signature proves issuance without a link to a completion ID.
func (l *TokenLedger) Redeem(token Token, tier uint64, now int64) error {
	l.mu.Lock()
	err := l.advance(now)
	l.mu.Unlock()
	if err != nil {
		return err
	}
	c, p := token.Class, l.policy
	if tier == 0 || tier > c.Tier || c.Epoch != now/p.EpochSeconds ||
		!l.validWindow(c.Window, now) || token.Serial == [32]byte{} || len(token.Signature) == 0 {
		return ErrToken
	}
	serial := sha256.Sum256(token.Serial[:])
	if !l.verify(p.Scheme, c, serial, token.Signature) {
		return ErrToken
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if now < l.now {
		return ErrClock
	}
	if _, used := l.spent[serial]; used {
		return ErrReplay
	}
	if l.epoch.redeemed >= p.RedeemPerEpoch || l.window.redeemed >= p.RedeemPerWindow {
		return ErrQuota
	}
	l.spent[serial] = c.Window
	l.window.redeemed++
	l.epoch.redeemed++
	return nil
}

// Prune forgets expired serials. Epoch changes also clear them automatically.
// Completion IDs and epoch quotas survive shorter token lifetimes.
func (l *TokenLedger) Prune(now int64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.advance(now); err != nil {
		return err
	}
	for serial, window := range l.spent {
		if !l.validWindow(window, now) {
			delete(l.spent, serial)
		}
	}
	return nil
}

// LedgerState is a copy of a TokenLedger, for an issuer that keeps its epoch
// across restarts. Completed and Spent are sorted.
type LedgerState struct {
	Now                          int64
	EpochIssued, EpochRedeemed   uint64
	WindowIssued, WindowRedeemed uint64
	Completed                    [][32]byte
	Spent                        []SpentSerial
}

// SpentSerial is the hash of a redeemed serial and the window of its token.
type SpentSerial struct {
	Hash   [32]byte
	Window int64
}

// Snapshot copies the ledger.
func (l *TokenLedger) Snapshot() LedgerState {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := LedgerState{
		Now: l.now, EpochIssued: l.epoch.issued, EpochRedeemed: l.epoch.redeemed,
		WindowIssued: l.window.issued, WindowRedeemed: l.window.redeemed,
		Completed: make([][32]byte, 0, len(l.completed)), Spent: make([]SpentSerial, 0, len(l.spent)),
	}
	for id := range l.completed {
		s.Completed = append(s.Completed, id)
	}
	for hash, window := range l.spent {
		s.Spent = append(s.Spent, SpentSerial{hash, window})
	}
	slices.SortFunc(s.Completed, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	slices.SortFunc(s.Spent, func(a, b SpentSerial) int { return bytes.Compare(a.Hash[:], b.Hash[:]) })
	return s
}

// Restore replaces the contents of the ledger with a snapshot taken under the
// same epoch, window and TTL.
func (l *TokenLedger) Restore(s LedgerState) error {
	completed, spent := make(map[[32]byte]bool, len(s.Completed)), make(map[[32]byte]int64, len(s.Spent))
	for _, id := range s.Completed {
		completed[id] = true
	}
	for _, t := range s.Spent {
		spent[t.Hash] = t.Window
	}
	// Each credit has its own ID, and each redemption its own serial.
	if s.Now < 0 || len(completed) != len(s.Completed) || len(spent) != len(s.Spent) ||
		uint64(len(completed)) != s.EpochIssued || uint64(len(spent)) > s.EpochRedeemed ||
		s.WindowIssued > s.EpochIssued || s.WindowRedeemed > s.EpochRedeemed {
		return ErrLedger
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.now, l.completed, l.spent = s.Now, completed, spent
	l.epoch, l.window = counts{s.EpochIssued, s.EpochRedeemed}, counts{s.WindowIssued, s.WindowRedeemed}
	return nil
}
