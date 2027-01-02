package perpmaker

import (
	"slices"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
)

// CrossHold identifies one attempt, even if a retry has identical state digests.
// The session stays private so expiry cannot race an adaptor signing attempt.
type CrossHold struct{ id [32]byte }

// Only the engine owns the mutable reservation and the signature state.
type crossReservation struct {
	handle              *CrossHold
	trader              [32]byte
	localA, traderSigns bool
	session             *perprelay.CrossSession
	ops                 perprelay.AdaptorOps
	pinned              bool
	lockedAt            uint64
	adaptorA            perprelay.AdaptorSig
}

// The state commitment does not include the vault's accounting parameters.
func sameVault(a, b perpmath.Vault) bool {
	return a.Domain == b.Domain && a.SettleScale == b.SettleScale && a.FeeBPS == b.FeeBPS &&
		a.Total == b.Total && a.FeeFloor == b.FeeFloor && a.LiquidationBond == b.LiquidationBond &&
		a.Pledge == b.Pledge && slices.Equal(a.Aux, b.Aux)
}

// BeginCross reserves the local vault's entire step. The other vault must
// exchange the same quantities at the same prices, including both BTC legs.
// The caller supplies the trusted local trader key and signature checks.
func (e *Engine) BeginCross(id, trader [32]byte, t perprelay.CrossTerms, o perpmath.Oracle, ops perprelay.AdaptorOps, now uint64) (*CrossHold, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now = e.advance(now)
	l, err := e.idle(id)
	if err != nil {
		return nil, err
	}
	local := t.A
	if local.Vault.Domain.VaultID != id {
		local = t.B
	}
	prev, err := local.Prev.Commitment(local.Vault.Domain)
	current, currentErr := l.state.Commitment(l.vault.Domain)
	if id == [32]byte{} || trader == [32]byte{} || trader == e.cfg.Maker ||
		(local.Signer != trader && local.Signer != e.cfg.Maker) ||
		!sameVault(local.Vault, l.vault) || err != nil || currentErr != nil || prev != current {
		return nil, ErrVault
	}
	if t.ExpiresAt > now && t.ExpiresAt-now > e.cfg.FillTTL {
		return nil, perprelay.ErrTTL
	}
	session, err := perprelay.NewCrossSession(t, o, ops, now)
	if err != nil {
		return nil, err
	}
	if t.PricedInBTC {
		for _, leg := range []*perprelay.Leg{&t.A, &t.B} {
			if err := CheckQuotedCross(leg.Step.Fills); err != nil {
				return nil, err
			}
		}
	}
	p, err := e.beginFillLocked(FillRequest{VaultID: id, Step: local.Step, Cross: t.PricedInBTC}, o, now)
	if err != nil {
		return nil, err
	}
	x := &crossReservation{
		handle: &CrossHold{id: id}, trader: trader, localA: t.A.Vault.Domain.VaultID == id,
		traderSigns: local.Signer == trader, session: session, ops: ops,
	}
	a, b := session.Digests()
	if (x.localA && a != p.Digest) || (!x.localA && b != p.Digest) {
		e.abort(l)
		return nil, perprelay.ErrState
	}
	l.fill.proposal.ExpiresAt = t.ExpiresAt
	l.fill.cross = x
	return x.handle, nil
}

func (e *Engine) crossLocked(x *CrossHold) (*ledger, error) {
	if x == nil {
		return nil, ErrFill
	}
	l := e.vaults[x.id]
	if l == nil || l.fill == nil || l.fill.cross == nil || l.fill.cross.handle != x {
		return nil, ErrFill
	}
	return l, nil
}

// AbortCross returns the reservation only while the local signature is
// recallable. In particular it never aborts a session needed for recovery.
func (e *Engine) AbortCross(x *CrossHold) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	l, err := e.crossLocked(x)
	if err != nil {
		return err
	}
	if l.fill.cross.pinned {
		return ErrBusy
	}
	e.abort(l)
	return nil
}

// LockCross verifies A before requesting B. A remote A alone cannot pin B.
// Once local signing starts, even an error may mean a signature escaped.
// Supply the same A on retry. After expiry signB must only return an existing
// signature for recovery. Neither callback may call the engine.
func (e *Engine) LockCross(handle *CrossHold, a perprelay.AdaptorSig, signB func([32]byte, perprelay.AdaptorPoint) (perprelay.AdaptorSig, error), now uint64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now = e.advance(now)
	l, err := e.crossLocked(handle)
	if err != nil {
		return err
	}
	x := l.fill.cross
	if x.pinned {
		// The first attempt may already have released a signature.
		now = x.lockedAt
	} else if now >= l.fill.proposal.ExpiresAt {
		return perprelay.ErrExpired
	}
	if !x.session.AdaptorLocked() {
		if err := x.session.LockLegA(a, now); err != nil {
			e.abort(l)
			return err
		}
		x.pinned, x.lockedAt = x.localA, now
		x.adaptorA = a
	} else if a != x.adaptorA {
		return perprelay.ErrAdaptor
	}
	if signB == nil {
		return perprelay.ErrLegOrder
	}
	x.pinned, x.lockedAt = true, now
	return x.session.LockLegB(signB, now)
}

// CommitCross verifies both completions and the other local co-signature.
// Expiry prevents new signatures. It cannot revoke a previously locked pair,
// so recovery verifies the completion against the session at lock time.
func (e *Engine) CommitCross(handle *CrossHold, completedA, other [64]byte, now uint64) (perprelay.Checkpoint, [64]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.advance(now)
	var c perprelay.Checkpoint
	l, err := e.crossLocked(handle)
	if err != nil {
		return c, [64]byte{}, err
	}
	if err := l.checkpointLocked(); err != nil {
		return c, [64]byte{}, err
	}
	x := l.fill.cross
	a, b, ok := x.session.Completed()
	if !ok {
		if !x.pinned {
			return c, [64]byte{}, perprelay.ErrPhase
		}
		b, err = x.session.Settle(completedA, x.lockedAt)
		if err != nil {
			return c, [64]byte{}, err
		}
		a = completedA
	}
	if a != completedA {
		return c, [64]byte{}, perprelay.ErrSignature
	}
	sigT, sigL := other, a
	if !x.localA {
		sigL = b
	}
	if x.traderSigns {
		sigT, sigL = sigL, sigT
	}
	p := l.fill.proposal
	if !x.ops.VerifySig(x.trader, p.Digest, sigT) || !x.ops.VerifySig(e.cfg.Maker, p.Digest, sigL) {
		return c, [64]byte{}, perprelay.ErrSignature
	}
	c = perprelay.Checkpoint{
		VaultID: handle.id, FundingEpoch: l.vault.Domain.Epoch, StateSeq: p.Next.Seq,
		StateDigest: p.Digest, StateTimeS: p.Next.Time, State: cloneState(p.Next), SigT: sigT, SigL: sigL,
	}
	e.commitLocked(handle.id, l)
	return c, b, nil
}
