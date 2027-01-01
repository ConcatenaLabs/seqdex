package perprelay

import (
	"errors"
	"fmt"
	"math/big"
	"sync"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
)

// Reasons a crossing is refused, for errors.Is.
var (
	ErrCross    = errors.New("legs do not cross")
	ErrState    = errors.New("state is not the one the fills lead to")
	ErrAdaptor  = errors.New("invalid adaptor signature")
	ErrLegOrder = errors.New("leg A is not locked")
	ErrPhase    = errors.New("wrong state for this step")
	ErrAborted  = errors.New("session was aborted")
	ErrSettled  = errors.New("session has already settled")
)

// AdaptorPoint is a compressed secp256k1 point T = t*G.
type AdaptorPoint [33]byte

// AdaptorSig is a BIP-340 signature missing the secret t: the compressed nonce
// point R the completed signature will commit to, then a 32-byte scalar. R's
// parity says whether completing the scalar adds t or subtracts it.
type AdaptorSig [65]byte

// AdaptorOps is the elliptic curve arithmetic of a crossing. It must be safe for
// concurrent use.
type AdaptorOps interface {
	// VerifyAdaptor reports whether sig becomes a valid signature by pub over msg
	// once completed with the discrete logarithm of point.
	VerifyAdaptor(pub, msg [32]byte, point AdaptorPoint, sig AdaptorSig) bool
	// Adapt completes sig with the secret.
	Adapt(sig AdaptorSig, secret [32]byte) ([64]byte, error)
	// Extract returns the secret that completed sig. It fails unless that secret is
	// the discrete logarithm of point.
	Extract(sig AdaptorSig, completed [64]byte, point AdaptorPoint) ([32]byte, error)
	// VerifySig checks a BIP-340 signature.
	VerifySig(pub, msg [32]byte, sig [64]byte) bool
}

// Leg is one trader's side of a crossing: a single state step of that trader's
// vault with the clearing maker.
type Leg struct {
	Signer     [32]byte // x-only key whose signature completes the step
	Vault      perpmath.Vault
	Prev, Next perpmath.VaultState
	Step       perpmath.Step
}

// CrossTerms describes two vault steps that must both complete or neither.
type CrossTerms struct {
	MarketID uint8
	// PricedInBTC crosses the synthetic pair: each leg fills MarketID and market 0
	// in one step, in opposite directions.
	PricedInBTC bool
	// Point must be fresh for every crossing. Settling one reveals its secret, and
	// with it completes every other signature locked to the same point.
	Point     AdaptorPoint
	A, B      Leg
	ExpiresAt uint64 // unix seconds
}

// CrossState is the progress of a CrossSession.
type CrossState uint8

const (
	CrossPending CrossState = iota + 1 // waiting for either adaptor signature
	CrossLocked                        // holding both
	CrossSettled
	CrossAborted
)

func (s CrossState) String() string {
	switch s {
	case CrossPending:
		return "pending"
	case CrossLocked:
		return "locked"
	case CrossSettled:
		return "settled"
	case CrossAborted:
		return "aborted"
	}
	return "invalid"
}

// CrossSession takes one crossing from agreed terms to two completed signatures.
// It is safe for concurrent use.
//
// Expiry ends the session, not the signatures. Nothing can recall an adaptor
// signature that has left its signer, so after an abort in CrossLocked both vaults
// must co-sign a higher state before their parties act as if the trade is off.
type CrossSession struct {
	ops       AdaptorOps
	point     AdaptorPoint
	expiresAt uint64
	legs      [2]sessionLeg

	mu    sync.Mutex
	state CrossState
	haveA bool
}

// sessionLeg is what the session needs of a leg once its terms have been checked.
type sessionLeg struct {
	signer, digest [32]byte
	adaptor        AdaptorSig
	completed      [64]byte
}

// NewCrossSession recomputes both state steps from their fills, so the signatures
// it goes on to accept can only be over the agreed prices, sizes and exact fees.
func NewCrossSession(t CrossTerms, oracle perpmath.Oracle, ops AdaptorOps, now uint64) (*CrossSession, error) {
	if ops == nil {
		return nil, fmt.Errorf("%w: no adaptor operations", ErrConfig)
	}
	if t.ExpiresAt <= now {
		return nil, fmt.Errorf("%w: at %d, now %d", ErrExpired, t.ExpiresAt, now)
	}
	if t.Point[0] != 2 && t.Point[0] != 3 {
		return nil, fmt.Errorf("%w: adaptor point is not compressed", ErrAdaptor)
	}
	if _, err := quotedMarket(t.MarketID, t.PricedInBTC); err != nil {
		return nil, err
	}
	a, b := t.A.Vault.Domain, t.B.Vault.Domain
	if a.Genesis != b.Genesis {
		return nil, fmt.Errorf("%w: vaults are on different chains", ErrCross)
	}
	if a.VaultID == b.VaultID {
		return nil, fmt.Errorf("%w: both legs are in one vault", ErrCross)
	}
	s := &CrossSession{ops: ops, point: t.Point, expiresAt: t.ExpiresAt, state: CrossPending}
	for j, leg := range []*Leg{&t.A, &t.B} {
		digest, err := leg.check(t.MarketID, t.PricedInBTC, oracle)
		if err != nil {
			return nil, fmt.Errorf("leg %c: %w", 'A'+j, err)
		}
		s.legs[j] = sessionLeg{signer: leg.Signer, digest: digest}
	}
	if err := checkOpposite(t.A.Step.Fills, t.B.Step.Fills); err != nil {
		return nil, err
	}
	return s, nil
}

// check returns the digest to be signed for the leg.
func (l *Leg) check(marketID uint8, pricedInBTC bool, oracle perpmath.Oracle) ([32]byte, error) {
	if l.Signer == [32]byte{} {
		return [32]byte{}, ErrZeroKey
	}
	if err := checkShape(l.Step.Fills, int(marketID), pricedInBTC); err != nil {
		return [32]byte{}, err
	}
	// ApplyFills charges the same fee. Checking it first names the error.
	fee, err := perpmath.Fee(l.Step.Fills, l.Vault.SettleScale, l.Vault.FeeBPS)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: %v", ErrFee, err)
	}
	charged := new(big.Int).SetUint64(l.Next.Fees)
	charged.Sub(charged, new(big.Int).SetUint64(l.Prev.Fees))
	if charged.Cmp(fee) != 0 {
		return [32]byte{}, fmt.Errorf("%w: %s atoms charged, %s due", ErrFee, charged, fee)
	}
	want, err := l.Vault.ApplyFills(l.Prev, oracle, l.Step)
	if err != nil {
		return [32]byte{}, err
	}
	digest, err := want.Commitment(l.Vault.Domain)
	if err != nil {
		return [32]byte{}, err
	}
	got, err := l.Next.Commitment(l.Vault.Domain)
	if err != nil {
		return [32]byte{}, err
	}
	if got != digest {
		return [32]byte{}, ErrState
	}
	return digest, nil
}

// checkShape holds a leg to the one fill, or the two opposite ones, that its
// market calls for. Only the latter shape pays the single composite fee.
func checkShape(fills []perpmath.Fill, marketID int, pricedInBTC bool) error {
	if !pricedInBTC {
		if len(fills) != 1 || fills[0].MarketID != marketID {
			return fmt.Errorf("%w: want one fill of market %d", ErrCross, marketID)
		}
		return nil
	}
	if len(fills) != 2 ||
		!(fills[0].MarketID == marketID && fills[1].MarketID == 0 ||
			fills[0].MarketID == 0 && fills[1].MarketID == marketID) {
		return fmt.Errorf("%w: want one fill each of markets %d and 0", ErrCross, marketID)
	}
	if (fills[0].Delta > 0) == (fills[1].Delta > 0) {
		return fmt.Errorf("%w: BTC fill does not hedge market %d", ErrCross, marketID)
	}
	return nil
}

// checkOpposite requires that in every market one trader takes, at one price,
// exactly what the other makes. This leaves the clearing maker flat. Both sides
// have passed Leg.check, so deltas are in range and markets are distinct.
func checkOpposite(a, b []perpmath.Fill) error {
	other := make(map[int]perpmath.Fill, len(b))
	for _, f := range b {
		other[f.MarketID] = f
	}
	for _, f := range a {
		g := other[f.MarketID]
		if f.Delta != -g.Delta || f.Price != g.Price {
			return fmt.Errorf("%w: sizes or prices differ in market %d", ErrCross, f.MarketID)
		}
		if f.Role == g.Role {
			return fmt.Errorf("%w: market %d needs one maker and one taker", ErrCross, f.MarketID)
		}
	}
	return nil
}

// Digests returns the state digests that legs A and B sign.
func (s *CrossSession) Digests() (a, b [32]byte) { return s.legs[0].digest, s.legs[1].digest }

// State is the state at unix time now.
func (s *CrossSession) State(now uint64) CrossState {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire(now)
	return s.state
}

// expire aborts an unsettled session that is out of time, for good.
func (s *CrossSession) expire(now uint64) bool {
	if now < s.expiresAt || s.state == CrossSettled || s.state == CrossAborted {
		return false
	}
	s.state = CrossAborted
	return true
}

// enter checks that the session is in the given state at unix time now.
func (s *CrossSession) enter(want CrossState, now uint64) error {
	if s.expire(now) {
		return fmt.Errorf("%w: at %d, now %d", ErrExpired, s.expiresAt, now)
	}
	switch {
	case s.state == want:
		return nil
	case s.state == CrossSettled:
		return ErrSettled
	case s.state == CrossAborted:
		return ErrAborted
	}
	return fmt.Errorf("%w: session is %s", ErrPhase, s.state)
}

// LockLegA accepts leg A's adaptor signature.
func (s *CrossSession) LockLegA(sig AdaptorSig, now uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter(CrossPending, now); err != nil {
		return err
	}
	if s.haveA {
		return fmt.Errorf("%w: leg A is locked", ErrPhase)
	}
	if !s.verifyAdaptor(0, sig) {
		return fmt.Errorf("leg A: %w", ErrAdaptor)
	}
	s.legs[0].adaptor, s.haveA = sig, true
	return nil
}

// LockLegB asks for leg B's adaptor signature, but only once leg A's has been
// verified, so a signer behind sign never commits first. It moves the session to
// CrossLocked. sign gets the state digest and the adaptor point. It must not call
// the session back.
func (s *CrossSession) LockLegB(sign func(digest [32]byte, point AdaptorPoint) (AdaptorSig, error), now uint64) error {
	if sign == nil {
		return fmt.Errorf("%w: no signer for leg B", ErrConfig)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter(CrossPending, now); err != nil {
		return err
	}
	if !s.haveA {
		return ErrLegOrder
	}
	sig, err := sign(s.legs[1].digest, s.point)
	if err != nil {
		return fmt.Errorf("leg B: %w", err)
	}
	if !s.verifyAdaptor(1, sig) {
		return fmt.Errorf("leg B: %w", ErrAdaptor)
	}
	s.legs[1].adaptor, s.state = sig, CrossLocked
	return nil
}

func (s *CrossSession) verifyAdaptor(leg int, sig AdaptorSig) bool {
	l := &s.legs[leg]
	return s.ops.VerifyAdaptor(l.signer, l.digest, s.point, sig)
}

// Settle takes the completed signature of leg A, learns the secret from it and
// returns the completed signature of leg B. It succeeds at most once, and on error
// the session is as it was unless it has expired.
func (s *CrossSession) Settle(completedA [64]byte, now uint64) ([64]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.enter(CrossLocked, now); err != nil {
		return [64]byte{}, err
	}
	a, b := &s.legs[0], &s.legs[1]
	if !s.ops.VerifySig(a.signer, a.digest, completedA) {
		return [64]byte{}, fmt.Errorf("leg A: %w", ErrSignature)
	}
	secret, err := s.ops.Extract(a.adaptor, completedA, s.point)
	if err != nil {
		return [64]byte{}, fmt.Errorf("leg A: %w: %v", ErrAdaptor, err)
	}
	completedB, err := s.ops.Adapt(b.adaptor, secret)
	if err != nil {
		return [64]byte{}, fmt.Errorf("leg B: %w: %v", ErrAdaptor, err)
	}
	if !s.ops.VerifySig(b.signer, b.digest, completedB) {
		return [64]byte{}, fmt.Errorf("leg B: %w", ErrSignature)
	}
	a.completed, b.completed = completedA, completedB
	s.state = CrossSettled
	return completedB, nil
}

// Completed returns both completed signatures of a settled session.
// AdaptorLocked reports whether leg A's adaptor signature has been accepted.
// Once true, expiry or abort cannot recall a released signature.
func (s *CrossSession) AdaptorLocked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.haveA
}

func (s *CrossSession) Completed() (a, b [64]byte, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.legs[0].completed, s.legs[1].completed, s.state == CrossSettled
}

// Abort ends an unsettled session. Aborting twice is not an error.
func (s *CrossSession) Abort() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == CrossSettled {
		return ErrSettled
	}
	s.state = CrossAborted
	return nil
}
