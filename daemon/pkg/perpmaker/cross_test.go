package perpmaker

import (
	"errors"
	"sync"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
)

type testOps struct{}

func (testOps) VerifySig(pub, _ [32]byte, s [64]byte) bool { return s[0] == pub[0] }
func (testOps) VerifyAdaptor(pub, _ [32]byte, _ perprelay.AdaptorPoint, s perprelay.AdaptorSig) bool {
	return s[0] == pub[0]
}
func (testOps) Adapt(s perprelay.AdaptorSig, _ [32]byte) ([64]byte, error) {
	return [64]byte{s[0]}, nil
}
func (testOps) Extract(perprelay.AdaptorSig, [64]byte, perprelay.AdaptorPoint) ([32]byte, error) {
	return [32]byte{1}, nil
}

func pair(t *testing.T, localA bool) (*Engine, [32]byte, perpmath.Oracle, perprelay.CrossTerms) {
	t.Helper()
	e, id, o := withVault(t)
	fills, err := perpmath.CrossEntry(one(1, usd, 100*usd, perpmath.Taker).Fills[0], 50_000*usd, perpmath.Taker)
	wantErr(t, err, nil)
	leg := func(n byte) perprelay.Leg {
		v, s, _ := fixture(n)
		step := perpmath.Step{Time: uint32(now0), Fills: append([]perpmath.Fill(nil), fills...)}
		signer := maker
		if n == 2 {
			signer = key(2)
			for i := range step.Fills {
				step.Fills[i].Delta *= -1
				step.Fills[i].Role = perpmath.Maker
			}
		}
		next, err := v.ApplyFills(s, o, step)
		wantErr(t, err, nil)
		return perprelay.Leg{Signer: signer, Vault: v, Prev: s, Next: next, Step: step}
	}
	terms := perprelay.CrossTerms{A: leg(1), B: leg(2), MarketID: 1, PricedInBTC: true, Point: perprelay.AdaptorPoint{2}, ExpiresAt: now0 + 10}
	if !localA {
		terms.A, terms.B = terms.B, terms.A
	}
	return e, id, o, terms
}

func TestAbortCross(t *testing.T) {
	e, id, o, terms := pair(t, false)
	begin := func() *CrossHold {
		x, err := e.BeginCross(id, key(3), terms, o, testOps{}, now0)
		wantErr(t, err, nil)
		reserved(t, e, id, o, now0, 6_500_000)
		return x
	}
	x := begin()
	wantErr(t, e.AbortCross(x), nil)
	y := begin()
	wantErr(t, e.AbortCross(x), ErrFill)
	wantErr(t, e.LockCross(y, perprelay.AdaptorSig{}, nil, now0), perprelay.ErrAdaptor)
	reserved(t, e, id, o, now0, 0)
	// Remote A without a B signing attempt must not pin local B.
	y = begin()
	wantErr(t, e.LockCross(y, perprelay.AdaptorSig{2}, nil, now0), perprelay.ErrLegOrder)
	reserved(t, e, id, o, terms.ExpiresAt, 0)
	wantErr(t, e.AbortCross(y), ErrFill)
	_, err := e.BeginCross(id, key(3), terms, o, testOps{}, now0)
	wantErr(t, err, perprelay.ErrExpired)
}

func TestSignedCrossSurvivesExpiry(t *testing.T) {
	for _, localA := range []bool{false, true} {
		e, id, o, terms := pair(t, localA)
		x, err := e.BeginCross(id, key(3), terms, o, testOps{}, now0)
		wantErr(t, err, nil)
		a, b := terms.A.Signer[0], terms.B.Signer[0]
		failed := errors.New("signer unavailable")
		err = e.LockCross(x, perprelay.AdaptorSig{a}, func([32]byte, perprelay.AdaptorPoint) (perprelay.AdaptorSig, error) {
			return perprelay.AdaptorSig{}, failed
		}, now0)
		wantErr(t, err, failed)
		late := now0 + 100
		e.Expire(late)
		wantErr(t, e.AbortCross(x), ErrBusy)
		err = e.LockCross(x, perprelay.AdaptorSig{a}, func([32]byte, perprelay.AdaptorPoint) (perprelay.AdaptorSig, error) {
			return perprelay.AdaptorSig{b}, nil
		}, late)
		wantErr(t, err, nil)
		local := terms.A
		if !localA {
			local = terms.B
		}
		digest, err := local.Next.Commitment(local.Vault.Domain)
		wantErr(t, err, nil)
		wantErr(t, e.AbortFill(id, digest), ErrBusy)
		_, err = e.CommitFill(id, digest, yes, signer, late)
		wantErr(t, err, ErrBusy)
		_, err = e.BeginSplice(id, roll(), o, late)
		wantErr(t, err, ErrBusy)
		_, _, err = e.CommitCross(x, [64]byte{a}, [64]byte{}, late)
		wantErr(t, err, perprelay.ErrSignature)
		wantErr(t, e.AbortCross(x), ErrBusy)
		reserved(t, e, id, o, late, 6_500_000)
		cp, completed, err := e.CommitCross(x, [64]byte{a}, [64]byte{3}, late)
		wantErr(t, err, nil)
		if completed[0] != b || cp.StateSeq != 1 || cp.StateDigest != digest || len(cp.State.Positions) != 2 {
			t.Fatal("lost atomic step")
		}
		reserved(t, e, id, o, late, 0)
		wantErr(t, e.AbortCross(x), ErrFill)
	}
}

func TestConcurrentAbortCross(t *testing.T) {
	for i := 0; i < 32; i++ {
		e, id, o, terms := pair(t, false)
		x, err := e.BeginCross(id, key(3), terms, o, testOps{}, now0)
		wantErr(t, err, nil)
		var wg sync.WaitGroup
		var lock, abort error
		wg.Add(2)
		go func() {
			defer wg.Done()
			lock = e.LockCross(x, perprelay.AdaptorSig{2}, func([32]byte, perprelay.AdaptorPoint) (perprelay.AdaptorSig, error) {
				return perprelay.AdaptorSig{maker[0]}, nil
			}, now0)
		}()
		go func() { defer wg.Done(); abort = e.AbortCross(x) }()
		wg.Wait()
		if lock == nil {
			wantErr(t, abort, ErrBusy)
			reserved(t, e, id, o, now0+100, 6_500_000)
		} else {
			wantErr(t, abort, nil)
			wantErr(t, lock, ErrFill)
			reserved(t, e, id, o, now0+100, 0)
		}
	}
}

func TestCheckpointBeforeSigning(t *testing.T) {
	for _, seq := range []uint64{3, 4, 6, ^uint64(0)} {
		v, s, o := fixture(1)
		s.Seq = 4
		e := newEngine(t)
		id := v.Domain.VaultID
		wantErr(t, e.OpenVault(v, s), nil)
		p, err := e.BeginFill(FillRequest{VaultID: id, Step: one(1, usd, 100*usd, perpmath.Taker)}, o, now0)
		wantErr(t, err, nil)
		e.vaults[id].fill.proposal.Next.Seq = seq
		_, err = e.CommitFill(id, p.Digest, yes, func([32]byte) ([64]byte, error) { t.Fatal("signed invalid step"); return [64]byte{}, nil }, now0)
		wantErr(t, err, perprelay.ErrStaleSeq)
		wantErr(t, e.AbortFill(id, p.Digest), nil)
		reserved(t, e, id, o, now0, 0)
	}
	if NextSequence(^uint64(0), 0) {
		t.Fatal("sequence wrapped")
	}
}
