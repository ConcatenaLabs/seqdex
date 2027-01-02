package perpmakerd

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/griefing"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmaker"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
)

func TestClientRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		body string
		want error
	}{
		{"busy", 429, "", nil}, {"unavailable", 503, "", nil}, {"bad", 400, "", nil}, {"redirect", 307, "", nil},
		{"oversized", 200, strings.Repeat("x", maxResponse+1), ErrTooLarge},
		{"malformed", 200, `{"locks":[]}{}`, ErrResponse}, {"missing", 200, "{}", ErrResponse},
		{"timeout", 200, "", context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.code == 307 {
					w.Header().Set("Location", "/elsewhere")
				}
				w.WriteHeader(tc.code)
				if tc.want == context.DeadlineExceeded {
					w.(http.Flusher).Flush()
					<-r.Context().Done()
					return
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			timeout := 2 * time.Second
			if tc.want == context.DeadlineExceeded {
				timeout = 50 * time.Millisecond
			}
			client, err := NewClient(srv.URL, timeout)
			must(t, err)
			locks, err := client.GetLocks(context.Background())
			if locks != nil || err == nil {
				t.Fatal("relay failure accepted")
			}
			if tc.want != nil {
				if !errors.Is(err, tc.want) {
					t.Fatalf("got %v", err)
				}
			} else {
				var status *StatusError
				if !errors.As(err, &status) || status.Code != tc.code {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestClientRoutes(t *testing.T) {
	var n griefing.LockNotice
	n.Deadline = 75
	n.Signature = []byte{1, 2}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/perp/makers":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"makers": []perprelay.ClearingVaultOffer{{SeqNo: 20}}})
		case "POST /v1/locks":
			var notice griefing.LockNotice
			if err := json.NewDecoder(r.Body).Decode(&notice); err != nil || notice.Deadline != 75 {
				t.Error("wrong notice")
			}
			_ = json.NewEncoder(w).Encode(n)
		case "GET /v1/locks":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"locks": []griefing.LockNotice{n}})
		case "GET /v1/perp/markets/2/quotes", "GET /v1/perp/markets/3/quotes":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"market_id": 2, "quotes": []perprelay.PerpQuote{{MarketID: 2, PriceE8: 500}}})
		case "POST /v1/perp/makers":
			_, _ = w.Write([]byte("{}"))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()
	client, err := NewClient(srv.URL+"/", time.Second)
	must(t, err)
	ctx := context.Background()
	makers, err := client.GetMakers(ctx)
	must(t, err)
	if len(makers) != 1 || makers[0].SeqNo != 20 {
		t.Fatal("wrong makers")
	}
	must(t, client.PostLock(ctx, n))
	locks, err := client.GetLocks(ctx)
	must(t, err)
	if len(locks) != 1 || locks[0].Deadline != 75 || len(locks[0].Signature) != 2 {
		t.Fatal("wrong notice")
	}
	q, err := client.GetQuotes(ctx, 2)
	must(t, err)
	if len(q) != 1 || q[0].PriceE8 != 500 {
		t.Fatal("wrong quote")
	}
	if _, err = client.GetQuotes(ctx, 3); !errors.Is(err, ErrResponse) {
		t.Fatal("accepted wrong market")
	}
	if _, err = client.GetQuotes(ctx, 25); !errors.Is(err, perprelay.ErrMarket) {
		t.Fatal("accepted invalid market")
	}
	if err = client.PostOffer(ctx, perprelay.ClearingVaultOffer{}); !errors.Is(err, ErrResponse) {
		t.Fatal("accepted malformed acknowledgement")
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = client.GetLocks(cancelCtx); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation")
	}
}

// Terms reach the maker as JSON, where a client may write an empty list as []
// and Go writes null. Both name the same vault and state, as seqobd and
// perpmaker.Engine already agree, so only what differs in value is refused.
func TestEvaluateCrossEmptyLists(t *testing.T) {
	c, v, trader := fixture(t)
	ctx := context.Background()
	d, err := New(c, Options{Feed: StaticFeed(v)})
	must(t, err)
	vault, prev, err := d.engine.Vault(d.vaultID)
	must(t, err)
	makeLeg := func(vault perpmath.Vault, prev perpmath.VaultState, delta int64, role perpmath.Role, key [32]byte) perprelay.Leg {
		step := perpmath.Step{Time: uint32(now()), Fills: []perpmath.Fill{{MarketID: 1, Delta: delta, Price: 10010000000, Role: role}}}
		next, err := vault.ApplyFills(prev, perpmath.Oracle{Feeds: v.Feeds}, step)
		must(t, err)
		return perprelay.Leg{Signer: key, Vault: vault, Prev: prev, Next: next, Step: step}
	}
	other := vault
	other.Domain.VaultID[0] ^= 1
	terms := func(vault perpmath.Vault, prev perpmath.VaultState) perprelay.CrossTerms {
		t := perprelay.CrossTerms{MarketID: 1, ExpiresAt: now() + 60,
			A: makeLeg(vault, prev, 100, perpmath.Taker, d.signer.public),
			B: makeLeg(other, prev, -100, perpmath.Maker, trader.public)}
		t.Point[0] = 2
		copy(t.Point[1:], trader.public[:])
		return t
	}
	empty := vault
	empty.Aux = []perpmath.Collateral{}
	listed := prev
	listed.Aux, listed.Positions = []perpmath.Auxiliary{}, []perpmath.Position{}
	data, err := json.Marshal(terms(empty, listed))
	must(t, err)
	if !strings.Contains(string(data), `"Aux":[]`) || !strings.Contains(string(data), `"Positions":[]`) {
		t.Fatalf("no empty lists in %s", data)
	}
	var sent perprelay.CrossTerms
	must(t, json.Unmarshal(data, &sent))
	session, err := d.EvaluateCross(ctx, sent, digestOnly{})
	must(t, err)
	must(t, d.AbortCross(session))

	bond := vault
	bond.LiquidationBond++
	if _, err = d.EvaluateCross(ctx, terms(bond, prev), digestOnly{}); !errors.Is(err, perpmaker.ErrVault) {
		t.Fatalf("other vault parameters: %v", err)
	}
	earlier := prev
	earlier.Time--
	if _, err = d.EvaluateCross(ctx, terms(vault, earlier), digestOnly{}); !errors.Is(err, perpmaker.ErrVault) {
		t.Fatalf("other previous state: %v", err)
	}
}

// Digest negotiation never invokes adaptor signing operations.
type digestOnly struct{ perprelay.AdaptorOps }

// Use predetermined leg signatures to exercise local settlement and storage.
type settledLegs struct{ b [64]byte }

func (s settledLegs) VerifySig(pub, msg [32]byte, sig [64]byte) bool {
	return verify(pub, msg, sig)
}
func (s settledLegs) VerifyAdaptor([32]byte, [32]byte, perprelay.AdaptorPoint, perprelay.AdaptorSig) bool {
	return true
}
func (s settledLegs) Extract(perprelay.AdaptorSig, [64]byte, perprelay.AdaptorPoint) ([32]byte, error) {
	return [32]byte{}, nil
}
func (s settledLegs) Adapt(perprelay.AdaptorSig, [32]byte) ([64]byte, error) {
	return s.b, nil
}

func TestTwoVaultCross(t *testing.T) {
	c, v, trader := fixture(t)
	ctx := context.Background()
	d, err := New(c, Options{Feed: StaticFeed(v)})
	must(t, err)
	vault, prev, err := d.engine.Vault(d.vaultID)
	must(t, err)
	makeLeg := func(vault perpmath.Vault, delta int64, role perpmath.Role, key [32]byte) perprelay.Leg {
		step := perpmath.Step{Time: uint32(now()), Fills: []perpmath.Fill{{MarketID: 1, Delta: delta, Price: 10010000000, Role: role}}}
		next, err := vault.ApplyFills(prev, perpmath.Oracle{Feeds: v.Feeds}, step)
		must(t, err)
		return perprelay.Leg{Signer: key, Vault: vault, Prev: prev, Next: next, Step: step}
	}
	other := vault
	other.Domain.VaultID[0] ^= 1
	terms := perprelay.CrossTerms{MarketID: 1, ExpiresAt: now() + 60,
		A: makeLeg(vault, 100, perpmath.Taker, d.signer.public),
		B: makeLeg(other, -100, perpmath.Maker, trader.public)}
	terms.Point[0] = 2
	copy(terms.Point[1:], trader.public[:])
	fills, err := perpmath.CrossEntry(terms.A.Step.Fills[0], 9990000000, perpmath.Taker)
	must(t, err)
	r := perpmaker.FillRequest{VaultID: d.vaultID, Cross: true, Step: perpmath.Step{Time: uint32(now()), Fills: fills}}
	p, err := d.EvaluateFill(ctx, r)
	must(t, err)
	sig, err := trader.sign(p.Digest)
	must(t, err)
	session, err := d.EvaluateCross(ctx, terms, digestOnly{})
	must(t, err)
	if _, err = d.Fill(ctx, r, sig); !errors.Is(err, perpmaker.ErrBusy) {
		t.Fatalf("conflicting fill while cross pending: %v", err)
	}
	if _, err = d.CommitCross(session, sig); !errors.Is(err, perprelay.ErrPhase) {
		t.Fatalf("committed pending cross: %v", err)
	}
	a, b := session.Digests()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Terms perprelay.CrossTerms `json:"terms"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if r.Method != "POST" || r.URL.Path != "/v1/perp/cross" || dec.Decode(&req) != nil || req.Terms.Point != terms.Point {
			t.Error("wrong cross request")
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"digest_a": hex.EncodeToString(a[:]), "digest_b": hex.EncodeToString(b[:]), "state": "pending"})
	}))
	defer srv.Close()
	client, err := NewClient(srv.URL, time.Second)
	must(t, err)
	result, err := client.SubmitCross(ctx, CrossRequest{Terms: terms})
	must(t, err)
	if result.State != "pending" {
		t.Fatal("bad phase")
	}
	must(t, d.AbortCross(session))
	_, err = d.EvaluateFill(ctx, r)
	must(t, err)
	expiring, err := d.EvaluateCross(ctx, terms, digestOnly{})
	must(t, err)
	d.expireCross(terms.ExpiresAt)
	if expiring.State(now()) != perprelay.CrossAborted {
		t.Fatal("expired cross still active")
	}
	valid := terms
	terms.A.Next.Seq++
	if _, err = client.SubmitCross(ctx, CrossRequest{Terms: terms}); !errors.Is(err, ErrResponse) {
		t.Fatal("accepted wrong digest")
	}
	if _, err = d.EvaluateCross(ctx, terms, digestOnly{}); !errors.Is(err, perprelay.ErrState) {
		t.Fatalf("wrong state: %v", err)
	}
	terms.A = makeLeg(vault, c.SizeAtoms+1, perpmath.Taker, d.signer.public)
	terms.B = makeLeg(other, -c.SizeAtoms-1, perpmath.Maker, trader.public)
	if _, err = d.EvaluateCross(ctx, terms, digestOnly{}); !errors.Is(err, perpmaker.ErrRefused) {
		t.Fatal("maker size limit ignored")
	}

	sigB, err := trader.sign(b)
	must(t, err)
	session, err = d.EvaluateCross(ctx, valid, settledLegs{sigB})
	must(t, err)
	must(t, session.LockLegA(perprelay.AdaptorSig{}, now()))
	must(t, session.LockLegB(func([32]byte, perprelay.AdaptorPoint) (perprelay.AdaptorSig, error) {
		return perprelay.AdaptorSig{}, nil
	}, now()))
	sigA, err := d.signer.sign(a)
	must(t, err)
	_, err = session.Settle(sigA, now())
	must(t, err)
	if _, err = d.CommitCross(session, sigB); !errors.Is(err, perprelay.ErrSignature) {
		t.Fatalf("wrong local signature: %v", err)
	}
	sigT, err := trader.sign(a)
	must(t, err)
	cp, err := d.CommitCross(session, sigT)
	must(t, err)
	if cp.StateDigest != a || cp.SigT != sigT || cp.SigL != sigA || d.cross != nil {
		t.Fatal("missing committed cross")
	}
}

func TestCrossLockedAndSettledReservations(t *testing.T) {
	c, v, trader := fixture(t)
	ctx := context.Background()
	setup := func() (*Daemon, perprelay.CrossTerms, perpmaker.FillRequest, [64]byte) {
		d, err := New(c, Options{Feed: StaticFeed(v)})
		must(t, err)
		vault, prev, err := d.engine.Vault(d.vaultID)
		must(t, err)
		makeLeg := func(vt perpmath.Vault, delta int64, role perpmath.Role, key [32]byte) perprelay.Leg {
			step := perpmath.Step{Time: uint32(now()), Fills: []perpmath.Fill{{MarketID: 1, Delta: delta, Price: 10010000000, Role: role}}}
			next, err := vt.ApplyFills(prev, perpmath.Oracle{Feeds: v.Feeds}, step)
			must(t, err)
			return perprelay.Leg{Signer: key, Vault: vt, Prev: prev, Next: next, Step: step}
		}
		other := vault
		other.Domain.VaultID[0] ^= 1
		terms := perprelay.CrossTerms{MarketID: 1, ExpiresAt: now() + 60,
			A: makeLeg(vault, 100, perpmath.Taker, d.signer.public),
			B: makeLeg(other, -100, perpmath.Maker, trader.public)}
		terms.Point[0] = 2
		copy(terms.Point[1:], trader.public[:])
		fills, err := perpmath.CrossEntry(terms.A.Step.Fills[0], 9990000000, perpmath.Taker)
		must(t, err)
		r := perpmaker.FillRequest{VaultID: d.vaultID, Cross: true, Step: perpmath.Step{Time: uint32(now()), Fills: fills}}
		p, err := d.EvaluateFill(ctx, r)
		must(t, err)
		sig, err := trader.sign(p.Digest)
		must(t, err)
		return d, terms, r, sig
	}

	// Locked cross cannot be cleared by expiry or abort.
	d, terms, r, sig := setup()
	locked, err := d.EvaluateCross(ctx, terms, settledLegs{})
	must(t, err)
	must(t, locked.LockLegA(perprelay.AdaptorSig{}, now()))
	d.expireCross(terms.ExpiresAt)
	if d.cross == nil {
		t.Fatal("expired locked cross cleared reservation")
	}
	if err = d.AbortCross(locked); !errors.Is(err, perpmaker.ErrBusy) || d.cross == nil {
		t.Fatalf("aborted locked cross cleared reservation: %v", err)
	}
	if _, err = d.Fill(ctx, r, sig); !errors.Is(err, perpmaker.ErrBusy) {
		t.Fatalf("fill bypassed locked cross: %v", err)
	}
	if _, err = d.EvaluateCross(ctx, terms, digestOnly{}); !errors.Is(err, perpmaker.ErrBusy) {
		t.Fatalf("evaluate bypassed locked cross: %v", err)
	}

	// Settled cross committed after expiry still stores n+1 checkpoint in the watchtower.
	d, terms, _, _ = setup()
	probe, err := d.EvaluateCross(ctx, terms, digestOnly{})
	must(t, err)
	a, b := probe.Digests()
	must(t, d.AbortCross(probe))
	sigB, err := trader.sign(b)
	must(t, err)
	settled, err := d.EvaluateCross(ctx, terms, settledLegs{sigB})
	must(t, err)
	must(t, settled.LockLegA(perprelay.AdaptorSig{}, now()))
	must(t, settled.LockLegB(func([32]byte, perprelay.AdaptorPoint) (perprelay.AdaptorSig, error) {
		return perprelay.AdaptorSig{}, nil
	}, now()))
	sigA, err := d.signer.sign(a)
	must(t, err)
	_, err = settled.Settle(sigA, now())
	must(t, err)
	d.expireCross(terms.ExpiresAt)
	if d.cross == nil {
		t.Fatal("expired settled cross cleared reservation")
	}
	sigT, err := trader.sign(a)
	must(t, err)
	cp, err := d.CommitCross(settled, sigT)
	must(t, err)
	if cp.State.Seq != 1 || d.cross != nil {
		t.Fatalf("expected committed settled cross, seq=%d cross=%v", cp.State.Seq, d.cross)
	}

	// Settled cross committed after a contest event still records n+1 checkpoint in the watchtower.
	d, terms, _, _ = setup()
	probe2, err := d.EvaluateCross(ctx, terms, digestOnly{})
	must(t, err)
	a2, b2 := probe2.Digests()
	must(t, d.AbortCross(probe2))
	sigB2, err := trader.sign(b2)
	must(t, err)
	settled2, err := d.EvaluateCross(ctx, terms, settledLegs{sigB2})
	must(t, err)
	must(t, settled2.LockLegA(perprelay.AdaptorSig{}, now()))
	must(t, settled2.LockLegB(func([32]byte, perprelay.AdaptorPoint) (perprelay.AdaptorSig, error) {
		return perprelay.AdaptorSig{}, nil
	}, now()))
	sigA2, err := d.signer.sign(a2)
	must(t, err)
	_, err = settled2.Settle(sigA2, now())
	must(t, err)
	ev := perprelay.L1Event{Kind: perprelay.InitiateExit, VaultID: d.vaultID, Epoch: c.Vault.Epoch, StateSeq: 0}
	must(t, d.watch.event(ev))
	sigT2, err := trader.sign(a2)
	must(t, err)
	cp2, err := d.CommitCross(settled2, sigT2)
	if !errors.Is(err, ErrContested) || cp2.State.Seq != 1 {
		t.Fatalf("expected ErrContested with seq 1 checkpoint, got seq=%d err=%v", cp2.State.Seq, err)
	}
	key := epoch{d.vaultID, c.Vault.Epoch}
	if act := d.watch.pending[key]; act == nil || act.WinningK != 1 || act.NextHop != 1 {
		t.Fatalf("watchtower missing challenge for contested settled cross: %+v", act)
	}
}
