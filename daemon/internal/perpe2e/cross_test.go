package perpe2e

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/aejkcs50/seqdex/daemon/internal/perpmakerd"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
)

const (
	settleScale = 100 // USD e8 units per settlement atom: a 6 decimal stablecoin
	feeBPS      = 2
	liqBond     = 5_000_000_000
)

// openVault is a funded vault epoch of the test chain at its first state.
func openVault(name string, trader, reserve uint64) (perpmath.Vault, perpmath.VaultState) {
	var id [32]byte
	copy(id[:], []byte("vault "+name))
	s := perpmath.VaultState{Time: uint32(unix() - 30), Trader: trader, Reserve: reserve}
	v := perpmath.Vault{
		Domain:      perpmath.Domain{Genesis: genesis, VaultID: id, Epoch: 1},
		SettleScale: settleScale, FeeBPS: feeBPS, LiquidationBond: liqBond, Total: trader + reserve,
	}
	return v, s
}

// mirror is the other side of the same fills.
func mirror(fills []perpmath.Fill) []perpmath.Fill {
	out := append([]perpmath.Fill(nil), fills...)
	for j := range out {
		out[j].Delta = -out[j].Delta
		if out[j].Role == perpmath.Taker {
			out[j].Role = perpmath.Maker
		} else {
			out[j].Role = perpmath.Taker
		}
	}
	return out
}

// stepLeg applies fills to a vault state at the current second.
func stepLeg(t testing.TB, signer [32]byte, v perpmath.Vault, prev perpmath.VaultState, o perpmath.Oracle, fills []perpmath.Fill) perprelay.Leg {
	t.Helper()
	step := perpmath.Step{Time: uint32(unix()), MinHeight: prev.MinHeight, Fills: fills}
	next, err := v.ApplyFills(prev, o, step)
	must(t, err)
	return perprelay.Leg{Signer: signer, Vault: v, Prev: prev, Next: next, Step: step}
}

func digests(t testing.TB, terms perprelay.CrossTerms) (a, b [32]byte) {
	t.Helper()
	a, err := terms.A.Next.Commitment(terms.A.Vault.Domain)
	must(t, err)
	b, err = terms.B.Next.Commitment(terms.B.Vault.Domain)
	must(t, err)
	return a, b
}

// crossing is one exchange taken through its three relay phases. Leg A's signer
// holds the adaptor secret and completes first.
type crossing struct {
	terms              perprelay.CrossTerms
	secret             [32]byte
	adaptorA, adaptorB perprelay.AdaptorSig
	completedA         [64]byte
}

func newCrossing(t testing.TB, a, b perprelay.Leg, keyA, keyB *btcec.PrivateKey, pricedInBTC bool) *crossing {
	t.Helper()
	x := &crossing{terms: perprelay.CrossTerms{
		MarketID: 1, PricedInBTC: pricedInBTC, A: a, B: b, ExpiresAt: unix() + 60,
	}}
	x.secret, x.terms.Point = adaptorSecret(t)
	da, db := digests(t, x.terms)
	x.adaptorA = adaptorSign(t, keyA, da, x.terms.Point)
	x.adaptorB = adaptorSign(t, keyB, db, x.terms.Point)
	var err error
	x.completedA, err = testOps{}.Adapt(x.adaptorA, x.secret)
	must(t, err)
	if !verify(a.Signer, da, x.completedA) {
		t.Fatal("adaptor A does not complete to a signature")
	}
	return x
}

func (x *crossing) request(phase int) perpmakerd.CrossRequest {
	r := perpmakerd.CrossRequest{Terms: x.terms}
	if phase >= 1 {
		a, b := x.adaptorA, x.adaptorB
		r.AdaptorA, r.AdaptorB = &a, &b
	}
	if phase >= 2 {
		c := x.completedA
		r.CompletedA = &c
	}
	return r
}

// settle takes the crossing through the relay with the clearing maker's HTTP
// client, which checks every answer, and returns leg B's completed signature.
func (x *crossing) settle(t testing.TB, client *perpmakerd.Client) [64]byte {
	t.Helper()
	ctx := withTimeout(t, 10*time.Second)
	da, db := digests(t, x.terms)
	for phase, want := range []string{"pending", "locked", "settled"} {
		res, err := client.SubmitCross(ctx, x.request(phase))
		must(t, err)
		if res.State != want || res.DigestA != hex.EncodeToString(da[:]) || res.DigestB != hex.EncodeToString(db[:]) {
			t.Fatalf("phase %d: %+v", phase, res)
		}
		if phase == 2 {
			want, err := testOps{}.Adapt(x.adaptorB, x.secret)
			must(t, err)
			if *res.CompletedB != want || !verify(x.terms.B.Signer, db, want) {
				t.Fatal("relay completed leg B with another signature")
			}
			return want
		}
	}
	panic("unreachable")
}
