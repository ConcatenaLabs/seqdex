package perprelay

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"sync"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
)

const (
	// escalationCap is the hop from which the supersession bond stops doubling.
	escalationCap = 16
	// firstBondUSDCents is the bond at hop 2.
	firstBondUSDCents = 1000
)

// Reasons the watchtower refuses an input, for errors.Is.
var (
	ErrUnwatched  = errors.New("vault is not watched")
	ErrEpoch      = errors.New("vault is not watched in this funding epoch")
	ErrWatched    = errors.New("vault epoch is already watched with other keys")
	ErrCheckpoint = errors.New("checkpoint fields disagree with the signed state")
	ErrEvent      = errors.New("malformed contest event")
)

// VaultEpoch names one funding epoch of a vault and the keys that co-sign in it.
type VaultEpoch struct {
	VaultID             [32]byte
	Epoch               uint64
	TraderKey, ClearKey [32]byte // x-only
}

// Checkpoint is a co-signed state as replicated to watchtowers.
//
// State is the preimage of StateDigest. Without it a genuine old signature pair
// could be passed off under any StateSeq, and a challenge needs it as a witness.
type Checkpoint struct {
	VaultID      [32]byte
	FundingEpoch uint64
	StateSeq     uint64
	StateDigest  [32]byte
	SigT, SigL   [64]byte
	StateTimeS   uint32
	State        perpmath.VaultState
}

func (c Checkpoint) clone() Checkpoint {
	c.State.Aux = append([]perpmath.Auxiliary(nil), c.State.Aux...)
	c.State.Positions = append([]perpmath.Position(nil), c.State.Positions...)
	for j := range c.State.Positions {
		p := &c.State.Positions[j]
		// A nil value is left for Commitment to refuse.
		if p.EntryFunding != nil {
			p.EntryFunding = new(big.Int).Set(p.EntryFunding)
		}
	}
	return c
}

// CosigVerifier checks both parties' signatures over a state digest. It must be
// safe for concurrent use.
type CosigVerifier interface {
	VerifyCosig(traderKey, clearKey, digest [32]byte, sigT, sigL [64]byte) bool
}

// SchnorrCosig is the CosigVerifier of two separate BIP-340 signatures.
type SchnorrCosig struct{ Verifier SchnorrVerifier }

// VerifyCosig implements CosigVerifier.
func (s SchnorrCosig) VerifyCosig(traderKey, clearKey, digest [32]byte, sigT, sigL [64]byte) bool {
	return s.Verifier != nil && s.Verifier.Verify(traderKey, digest, sigT) && s.Verifier.Verify(clearKey, digest, sigL)
}

// EventKind is the L1 transition that put a state into contest.
type EventKind uint8

const (
	InitiateExit EventKind = iota + 1
	InitiateLiquidation
	ChallengeHigherState
)

// L1Event is a contest transition seen on chain. Hop is the contest's hop after
// it: zero for the two initiations, and at least one for a challenge.
type L1Event struct {
	Kind     EventKind
	VaultID  [32]byte
	Epoch    uint64
	StateSeq uint64
	Hop      uint64
}

// ChallengeAction tells the caller to post CHALLENGE_HIGHER_STATE. Doing so takes
// no spending key: Evidence holds everything the covenant verifies, and the bond
// and network fee can come from any coin. The covenant refunds the bond if no
// higher state follows.
type ChallengeAction struct {
	VaultID              [32]byte
	Epoch                uint64
	WinningK             uint64
	NextHop              uint64
	RequiredBondUSDCents uint64
	Evidence             Checkpoint
}

// RequiredBondUSDCents is the supersession bond for the challenge that takes a
// contest to hop hopNext: nothing for the first, then $10 doubling with every hop
// up to $163,840 from hop 16 on.
func RequiredBondUSDCents(hopNext uint64) uint64 {
	if hopNext <= 1 {
		return 0
	}
	if hopNext > escalationCap {
		hopNext = escalationCap
	}
	return firstBondUSDCents << (hopNext - 2)
}

// Watchtower holds the highest co-signed state of every vault epoch it watches and
// answers any contest over a lower one. It is safe for concurrent use.
type Watchtower struct {
	genesis [32]byte
	cosig   CosigVerifier

	mu     sync.Mutex
	vaults map[[32]byte]map[uint64]*watch
}

type watch struct {
	trader, clear [32]byte
	best          *Checkpoint
	// contest is the last transition seen, or nil.
	contest *L1Event
	// emitted is the winning state last sent against each (state, hop).
	emitted map[contestPoint]uint64
}

type contestPoint struct{ seq, hop uint64 }

// NewWatchtower returns a watchtower for one chain.
func NewWatchtower(genesis [32]byte, cosig CosigVerifier) (*Watchtower, error) {
	if cosig == nil {
		return nil, fmt.Errorf("%w: no co-signature verifier", ErrConfig)
	}
	return &Watchtower{genesis: genesis, cosig: cosig, vaults: make(map[[32]byte]map[uint64]*watch)}, nil
}

// Watch starts watching a vault epoch. Epochs are independent: the last one stays
// enforceable until the next confirms, so watch both until then.
func (w *Watchtower) Watch(v VaultEpoch) error {
	if v.TraderKey == [32]byte{} || v.ClearKey == [32]byte{} {
		return ErrZeroKey
	}
	if v.TraderKey == v.ClearKey {
		return fmt.Errorf("%w: trader and clearing keys are equal", ErrConfig)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	epochs := w.vaults[v.VaultID]
	if epochs == nil {
		epochs = make(map[uint64]*watch)
		w.vaults[v.VaultID] = epochs
	}
	if old := epochs[v.Epoch]; old != nil {
		if old.trader != v.TraderKey || old.clear != v.ClearKey {
			return ErrWatched
		}
		return nil
	}
	epochs[v.Epoch] = &watch{trader: v.TraderKey, clear: v.ClearKey, emitted: make(map[contestPoint]uint64)}
	return nil
}

// Unwatch forgets a vault epoch, once its contest or its successor is final.
func (w *Watchtower) Unwatch(vaultID [32]byte, epoch uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.vaults[vaultID], epoch)
	if len(w.vaults[vaultID]) == 0 {
		delete(w.vaults, vaultID)
	}
}

func (w *Watchtower) find(vaultID [32]byte, epoch uint64) (*watch, error) {
	epochs := w.vaults[vaultID]
	if epochs == nil {
		return nil, ErrUnwatched
	}
	v := epochs[epoch]
	if v == nil {
		return nil, fmt.Errorf("%w: %d", ErrEpoch, epoch)
	}
	return v, nil
}

// PutCheckpoint verifies a checkpoint and keeps it if its StateSeq is the highest
// of the vault epoch. If that makes the state in the last observed contest stale,
// it returns the challenge to post.
func (w *Watchtower) PutCheckpoint(c Checkpoint) (*ChallengeAction, error) {
	c = c.clone()
	w.mu.Lock()
	v, err := w.find(c.VaultID, c.FundingEpoch)
	if err == nil {
		err = v.checkSeq(c.StateSeq)
	}
	w.mu.Unlock()
	if err != nil {
		return nil, err
	}
	// The digest covers the chain, the vault and the epoch, so a state signed for
	// another of these fails here.
	digest, err := c.State.Commitment(perpmath.Domain{Genesis: w.genesis, VaultID: c.VaultID, Epoch: c.FundingEpoch})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCheckpoint, err)
	}
	if digest != c.StateDigest || c.State.Seq != c.StateSeq || c.State.Time != c.StateTimeS {
		return nil, ErrCheckpoint
	}
	// Keys never change while an epoch is watched.
	if !w.cosig.VerifyCosig(v.trader, v.clear, digest, c.SigT, c.SigL) {
		return nil, ErrSignature
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	// Look again: the epoch may have been unwatched, and even watched anew with
	// other keys, or a higher state stored.
	if again, err := w.find(c.VaultID, c.FundingEpoch); err != nil {
		return nil, err
	} else if again != v {
		return nil, ErrUnwatched
	}
	if err := v.checkSeq(c.StateSeq); err != nil {
		return nil, err
	}
	v.best = &c
	if v.contest == nil {
		return nil, nil
	}
	return v.challenge(*v.contest), nil
}

func (v *watch) checkSeq(seq uint64) error {
	if v.best != nil && seq <= v.best.StateSeq {
		return fmt.Errorf("%w: %d after %d", ErrStaleSeq, seq, v.best.StateSeq)
	}
	return nil
}

// Latest returns a copy of the highest checkpoint of a vault epoch.
func (w *Watchtower) Latest(vaultID [32]byte, epoch uint64) (Checkpoint, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	v, err := w.find(vaultID, epoch)
	if err != nil || v.best == nil {
		return Checkpoint{}, false
	}
	return v.best.clone(), true
}

// ObserveL1Event returns the challenge to post against the state an event put into
// contest, or nil if that state is not stale or the same challenge was returned
// before. Pass events in chain order.
func (w *Watchtower) ObserveL1Event(ev L1Event) (*ChallengeAction, error) {
	switch ev.Kind {
	case InitiateExit, InitiateLiquidation:
		if ev.Hop != 0 {
			return nil, fmt.Errorf("%w: initiation at hop %d", ErrEvent, ev.Hop)
		}
	case ChallengeHigherState:
		if ev.Hop == 0 || ev.Hop == math.MaxUint64 {
			return nil, fmt.Errorf("%w: challenge at hop %d", ErrEvent, ev.Hop)
		}
	default:
		return nil, fmt.Errorf("%w: kind %d", ErrEvent, ev.Kind)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	v, err := w.find(ev.VaultID, ev.Epoch)
	if err != nil {
		return nil, err
	}
	v.contest = &ev
	return v.challenge(ev), nil
}

// challenge returns nil if there is nothing new to post. A state that a later
// checkpoint beats again is a new challenge, not a repeat.
func (v *watch) challenge(ev L1Event) *ChallengeAction {
	if v.best == nil || ev.StateSeq >= v.best.StateSeq {
		return nil
	}
	at := contestPoint{ev.StateSeq, ev.Hop}
	if k, ok := v.emitted[at]; ok && k == v.best.StateSeq {
		return nil
	}
	v.emitted[at] = v.best.StateSeq
	return &ChallengeAction{
		VaultID: ev.VaultID, Epoch: ev.Epoch,
		WinningK:             v.best.StateSeq,
		NextHop:              ev.Hop + 1,
		RequiredBondUSDCents: RequiredBondUSDCents(ev.Hop + 1),
		Evidence:             v.best.clone(),
	}
}
