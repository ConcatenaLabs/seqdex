package perpmakerd

import (
	"context"
	"errors"
	"slices"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmaker"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
)

func (v *VaultConfig) signed() bool {
	return v.State.Seq != 0 || v.SigT != [64]byte{} || v.SigL != [64]byte{}
}

// Without a funded vault use a reserve-only ledger for quotation. Its
// zero ID is never eligible for a state signature.
func (c Config) vault(maker [32]byte) (v perpmath.Vault, s perpmath.VaultState, trader [32]byte, err error) {
	v.Domain.Genesis, _ = parseID(c.Genesis)
	v.SettleScale = c.SettleScale
	v.FeeBPS = int64(c.FeeBPS)
	v.LiquidationBond = c.LiqBondAtoms
	s = perpmath.VaultState{Reserve: c.ReserveAtoms, Time: uint32(now())}
	if cfg := c.Vault; cfg != nil {
		v.Domain.VaultID, err = parseID(cfg.ID)
		if err != nil {
			return v, s, trader, perpmaker.ErrVault
		}
		v.Domain.Epoch = cfg.Epoch
		trader, err = parseID(cfg.TraderKey)
		if err != nil || trader == maker {
			return v, s, trader, perprelay.ErrConfig
		}
		if _, err = schnorr.ParsePubKey(trader[:]); err != nil {
			return v, s, trader, perprelay.ErrConfig
		}
		s = cfg.State
		if s.Reserve != c.ReserveAtoms || uint64(s.Time) > now() || s.Pledge.Registered {
			return v, s, trader, perpmaker.ErrRefused
		}
		if cfg.signed() {
			digest, err := s.Commitment(v.Domain)
			if err != nil {
				return v, s, trader, err
			}
			if !verify(trader, digest, cfg.SigT) || !verify(maker, digest, cfg.SigL) {
				return v, s, trader, perprelay.ErrSignature
			}
		}
	}
	v.Total = s.Trader + s.Reserve + s.Fees
	return v, s, trader, v.Validate(s)
}

var ErrContested = errors.New("vault epoch is in contest")

// Caller holds watch.mu through admission and signing.
// A replicated state ahead of this ledger requires restoring that state
// before quoting or authorizing another transition.
func (d *Daemon) currentVault() (perpmath.Vault, perpmath.VaultState, error) {
	v, s, err := d.engine.Vault(d.vaultID)
	if err != nil {
		return v, s, err
	}
	if best, ok := d.watch.tower.Latest(d.vaultID, v.Domain.Epoch); ok {
		digest, err := s.Commitment(v.Domain)
		if err != nil || best.StateDigest != digest {
			return v, s, perprelay.ErrStaleSeq
		}
	}
	if d.watch.contested[epoch{d.vaultID, v.Domain.Epoch}] {
		return v, s, ErrContested
	}
	return v, s, nil
}

func checkpoint(domain perpmath.Domain, s perpmath.VaultState, digest [32]byte, t, l [64]byte) perprelay.Checkpoint {
	return perprelay.Checkpoint{
		VaultID: domain.VaultID, FundingEpoch: domain.Epoch, StateSeq: s.Seq,
		StateDigest: digest, SigT: t, SigL: l, StateTimeS: s.Time, State: s,
	}
}

func (d *Daemon) validStep(step perpmath.Step, prev perpmath.VaultState, at uint64) bool {
	return uint64(step.Time) <= at && at-uint64(step.Time) < d.cfg.TTLSeconds && step.MinHeight == prev.MinHeight
}

// Enforce the current spread, inventory skew, role and size on every leg.
func (d *Daemon) checkPrices(step perpmath.Step, o perpmath.Oracle) error {
	for _, f := range step.Fills {
		if f.Role != perpmath.Taker || f.Delta == 0 || f.Delta > d.cfg.SizeAtoms || f.Delta < -d.cfg.SizeAtoms {
			return perpmaker.ErrRefused
		}
		feed, ok := o.Feeds[f.MarketID]
		if !ok || feed.Halted {
			return perprelay.ErrFeed
		}
		prices, err := d.engine.Inventory().Quote(f.MarketID, feed.Mark, d.cfg.HalfSpreadBPS)
		if err != nil {
			return err
		}
		if (f.Delta > 0 && f.Price < prices.Ask) || (f.Delta < 0 && f.Price > prices.Bid) {
			return perprelay.ErrPrice
		}
	}
	return nil
}

// EvaluateFill returns an unsigned preview. Fill repeats admission against
// current inventory, reservations and medians before signing.
func (d *Daemon) EvaluateFill(ctx context.Context, r perpmaker.FillRequest) (perpmaker.Proposal, error) {
	p, _, err := d.fill(ctx, r, nil)
	return p, err
}

// Fill returns the signed state even if watchtower replication fails after
// commit. A caller receiving a checkpoint must retain it even on error.
func (d *Daemon) Fill(ctx context.Context, r perpmaker.FillRequest, traderSig [64]byte) (perprelay.Checkpoint, error) {
	_, c, err := d.fill(ctx, r, &traderSig)
	return c, err
}

func (d *Daemon) fill(ctx context.Context, r perpmaker.FillRequest, sig *[64]byte) (perpmaker.Proposal, perprelay.Checkpoint, error) {
	var empty perpmaker.Proposal
	var c perprelay.Checkpoint
	if r.VaultID == [32]byte{} || r.VaultID != d.vaultID {
		return empty, c, perpmaker.ErrVault
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	o, until, err := d.oracle(ctx)
	if err != nil {
		return empty, c, err
	}
	w := &d.watch
	w.mu.Lock()
	defer w.mu.Unlock()
	v, s, err := d.currentVault()
	if err != nil {
		return empty, c, err
	}
	at := now()
	if !d.validStep(r.Step, s, at) {
		return empty, c, perpmaker.ErrRefused
	}
	if r.QuoteID == [32]byte{} {
		if !r.Cross || r.Size != 0 || len(r.Step.Fills) != 2 {
			return empty, c, perpmaker.ErrQuote
		}
		if err = d.checkPrices(r.Step, o); err != nil {
			return empty, c, err
		}
	} else {
		expiry := d.live[r.QuoteID]
		if expiry <= at {
			return empty, c, perpmaker.ErrQuote
		}
		if expiry < until {
			until = expiry
		}
	}
	d.expireCross(at)
	if d.cross != nil {
		return empty, c, perpmaker.ErrBusy
	}
	p, err := d.engine.BeginFill(r, o, at)
	if err != nil {
		return empty, c, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = d.engine.AbortFill(d.vaultID, p.Digest)
		}
	}()

	// BeginFill derives quoted prices and checks relay policy. Recheck
	// those fills against the maker's current inventory before signing.
	if r.QuoteID != [32]byte{} {
		if err = d.checkPrices(p.Step, o); err != nil {
			return empty, c, err
		}
	}
	if sig == nil {
		return p, c, nil
	}
	trader := func(digest [32]byte) bool { return verify(d.trader, digest, *sig) }
	sign := func(digest [32]byte) ([64]byte, error) {
		if err := ctx.Err(); err != nil {
			return [64]byte{}, err
		}
		if now() >= until {
			return [64]byte{}, perprelay.ErrExpired
		}
		return d.signer.sign(digest)
	}
	signed, err := d.engine.CommitFill(d.vaultID, p.Digest, trader, sign, now())
	if err != nil {
		return empty, c, err
	}
	committed = true
	c = checkpoint(v.Domain, p.Next, p.Digest, *sig, signed)
	return p, c, w.checkpointLocked(c)
}

type crossReservation struct {
	session             *perprelay.CrossSession
	proposal            perpmaker.Proposal
	domain              perpmath.Domain
	expires             uint64
	localA, traderSigns bool
}

// The engine hold lasts at least as long as the session. Release shorter
// unsettled sessions on the next admission or publication under d.mu.
// Once an adaptor signature is accepted, keep the reservation held.
func (d *Daemon) expireCross(at uint64) {
	if x := d.cross; x != nil && at >= x.expires && !x.session.AdaptorLocked() {
		_ = x.session.Abort()
		_ = d.engine.AbortFill(d.vaultID, x.proposal.Digest)
		d.cross = nil
	}
}

// sameVault compares the accounting parameters, which the state commitment
// leaves out. Terms arrive as JSON, where an empty list and a missing one
// differ, so lists compare by their elements as perpmaker.Engine does.
func sameVault(a, b perpmath.Vault) bool {
	return a.Domain == b.Domain && a.SettleScale == b.SettleScale && a.FeeBPS == b.FeeBPS &&
		a.Total == b.Total && a.FeeFloor == b.FeeFloor && a.LiquidationBond == b.LiquidationBond &&
		a.Pledge == b.Pledge && slices.Equal(a.Aux, b.Aux)
}

// sameState compares two states by the digest both parties sign.
func sameState(a, b perpmath.VaultState, d perpmath.Domain) bool {
	x, errA := a.Commitment(d)
	y, errB := b.Commitment(d)
	return errA == nil && errB == nil && x == y
}

// EvaluateCross checks a two-vault exchange locally before a caller sends
// adaptor material. No relay response can commit a maker state.
func (d *Daemon) EvaluateCross(ctx context.Context, t perprelay.CrossTerms, ops perprelay.AdaptorOps) (*perprelay.CrossSession, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	o, until, err := d.oracle(ctx)
	if err != nil {
		return nil, err
	}
	at := now()
	if t.ExpiresAt > until || t.ExpiresAt > at+d.cfg.TTLSeconds {
		return nil, perprelay.ErrTTL
	}
	if _, err := btcec.ParsePubKey(t.Point[:]); err != nil {
		return nil, perprelay.ErrAdaptor
	}
	for _, key := range [][32]byte{t.A.Signer, t.B.Signer} {
		if _, err := schnorr.ParsePubKey(key[:]); err != nil {
			return nil, perprelay.ErrSignature
		}
	}
	session, err := perprelay.NewCrossSession(t, o, ops, at)
	if err != nil {
		return nil, err
	}
	local := t.A
	if local.Vault.Domain.VaultID != d.vaultID {
		local = t.B
	}
	d.watch.mu.Lock()
	defer d.watch.mu.Unlock()
	v, s, err := d.currentVault()
	if err != nil {
		return nil, err
	}
	if d.vaultID == [32]byte{} || !sameVault(local.Vault, v) || !sameState(local.Prev, s, v.Domain) ||
		(local.Signer != d.trader && local.Signer != d.signer.public) {
		return nil, perpmaker.ErrVault
	}
	if !d.validStep(local.Step, s, at) {
		return nil, perpmaker.ErrRefused
	}
	if err = d.checkPrices(local.Step, o); err != nil {
		return nil, err
	}
	d.expireCross(at)
	if d.cross != nil {
		return nil, perpmaker.ErrBusy
	}
	r := perpmaker.FillRequest{VaultID: d.vaultID, Step: local.Step, Cross: t.PricedInBTC}
	p, err := d.engine.BeginFill(r, o, at)
	if err != nil {
		return nil, err
	}
	if now() >= t.ExpiresAt {
		_ = d.engine.AbortFill(d.vaultID, p.Digest)
		return nil, perprelay.ErrExpired
	}
	d.cross = &crossReservation{
		session: session, proposal: p, domain: v.Domain, expires: t.ExpiresAt,
		localA: t.A.Vault.Domain.VaultID == d.vaultID, traderSigns: local.Signer == d.trader,
	}
	return session, nil
}

// AbortCross ends an unsettled session and releases its local reservation.
// Once an adaptor signature is accepted, the session cannot be safely cleared.
func (d *Daemon) AbortCross(session *perprelay.CrossSession) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	x := d.cross
	if x == nil || x.session != session {
		return perpmaker.ErrFill
	}
	if session.AdaptorLocked() {
		if _, _, ok := session.Completed(); ok {
			return perprelay.ErrSettled
		}
		_ = session.Abort()
		return perpmaker.ErrBusy
	}
	if err := session.Abort(); err != nil {
		return err
	}
	d.cross = nil
	return d.engine.AbortFill(d.vaultID, x.proposal.Digest)
}

// CommitCross records a settled session with the other local party's
// signature. Both signatures must verify over the reserved state.
func (d *Daemon) CommitCross(session *perprelay.CrossSession, other [64]byte) (perprelay.Checkpoint, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var c perprelay.Checkpoint
	x := d.cross
	if x == nil || x.session != session {
		return c, perpmaker.ErrFill
	}
	at := now()
	a, b, ok := session.Completed()
	if !ok {
		if at >= x.expires {
			d.expireCross(at)
			return c, perprelay.ErrExpired
		}
		return c, perprelay.ErrPhase
	}
	sigT, sigL := other, a
	if !x.localA {
		sigL = b
	}
	if x.traderSigns {
		sigT, sigL = sigL, sigT
	}
	p := x.proposal
	if !verify(d.trader, p.Digest, sigT) || !verify(d.signer.public, p.Digest, sigL) {
		return c, perprelay.ErrSignature
	}
	c = checkpoint(x.domain, p.Next, p.Digest, sigT, sigL)
	d.watch.mu.Lock()
	defer d.watch.mu.Unlock()
	_, _, vaultErr := d.currentVault()
	watchErr := d.watch.checkpointLocked(c)
	if vaultErr != nil {
		return c, errors.Join(vaultErr, watchErr)
	}
	trader := func(digest [32]byte) bool { return verify(d.trader, digest, sigT) }
	maker := func(digest [32]byte) ([64]byte, error) {
		if !verify(d.signer.public, digest, sigL) {
			return [64]byte{}, perprelay.ErrSignature
		}
		return sigL, nil
	}
	if _, err := d.engine.CommitFill(d.vaultID, p.Digest, trader, maker, at); err != nil {
		return c, errors.Join(err, watchErr)
	}
	d.cross = nil
	return c, watchErr
}
