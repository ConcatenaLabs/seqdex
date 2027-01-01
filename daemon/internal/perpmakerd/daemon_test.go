package perpmakerd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmaker"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

func testRelay(t *testing.T, c *Config, v View) *perprelay.QuoteBook {
	t.Helper()
	g, err := parseID(c.Genesis)
	must(t, err)
	b, err := perprelay.NewQuoteBook(perprelay.BookConfig{Policy: perprelay.Policy{Genesis: g, Verifier: relaymesh.VerifierFunc(verify)}})
	must(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("wrong request method or type")
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		var err error
		var result interface{}
		if r.URL.Path == "/v1/perp/makers" {
			var offer perprelay.ClearingVaultOffer
			if err = dec.Decode(&offer); err == nil {
				err = b.PutOffer(offer, now())
			}
			result = offer
		} else {
			var q perprelay.PerpQuote
			if err = dec.Decode(&q); err == nil {
				err = b.PutQuote(q, perpmath.Oracle{Feeds: v.Feeds}, now())
			}
			if r.URL.Path != fmt.Sprintf("/v1/perp/markets/%d/quotes", q.MarketID) {
				t.Errorf("bad route %s", r.URL.Path)
			}
			result = q
		}
		if err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		_ = json.NewEncoder(w).Encode(result)
	}))
	t.Cleanup(srv.Close)
	c.RelayURL = srv.URL
	return b
}

type broadcastFunc func(context.Context, perprelay.ChallengeAction) error

func (f broadcastFunc) Broadcast(ctx context.Context, a perprelay.ChallengeAction) error {
	return f(ctx, a)
}

func TestPublishFillAndChallenge(t *testing.T) {
	ctx := context.Background()
	c, v, trader := fixture(t)
	book := testRelay(t, &c, v)
	id, err := parseID(c.Vault.ID)
	must(t, err)
	ev := perprelay.L1Event{Kind: perprelay.InitiateExit, VaultID: id, Epoch: c.Vault.Epoch}
	c.ChainFile = writeJSON(t, ChainView{Genesis: c.Genesis, Events: []perprelay.L1Event{ev}})
	var actions []perprelay.ChallengeAction
	unavailable := errors.New("broadcast unavailable")
	emit := func(_ context.Context, a perprelay.ChallengeAction) error {
		actions = append(actions, a)
		if len(actions) == 1 {
			return unavailable
		}
		return nil
	}
	d, err := New(c, Options{Feed: StaticFeed(v), Broadcaster: broadcastFunc(emit)})
	must(t, err)
	must(t, d.Tick(ctx))
	first := book.Snapshot(now())
	if len(first.Offers) != 1 || len(first.Markets) != 25 {
		t.Fatal("incomplete publication")
	}
	o := first.Offers[0]
	if o.ReserveAtoms != c.ReserveAtoms || o.FeeBPS != c.FeeBPS || o.Maker != d.signer.public || o.LiqBondAtoms != c.LiqBondAtoms || o.Collateral != c.Collateral || o.SeqNo == 0 {
		t.Fatal("wrong clearing terms")
	}
	for id, m := range first.Markets {
		if int(m.MarketID) != id || len(m.Asks) != 1 || len(m.Bids) != 1 || m.Asks[0].PriceE8 <= m.Bids[0].PriceE8 || m.Bids[0].SessionOpen != v.Feeds[id].Open || m.Asks[0].Maker != o.Maker || m.Bids[0].SizeAtoms != c.SizeAtoms {
			t.Fatalf("market %d", id)
		}
	}
	ask := first.Markets[1].Asks[0]
	r := perpmaker.FillRequest{VaultID: id, QuoteID: ask.QuoteID, Size: ask.SizeAtoms, Step: perpmath.Step{Time: uint32(now())}}
	prop, err := d.EvaluateFill(ctx, r)
	must(t, err)
	if _, err = d.Fill(ctx, r, [64]byte{}); !errors.Is(err, perprelay.ErrSignature) {
		t.Fatalf("forged fill: %v", err)
	}
	sig, err := trader.sign(prop.Digest)
	must(t, err)
	cp, err := d.Fill(ctx, r, sig)
	must(t, err)
	if cp.StateSeq != 1 || !verify(d.signer.public, prop.Digest, cp.SigL) {
		t.Fatal("missing clearing signature")
	}
	if _, err = d.Fill(ctx, r, sig); !errors.Is(err, perpmaker.ErrQuote) {
		t.Fatalf("replayed fill: %v", err)
	}
	if err = d.PollChallenges(ctx); !errors.Is(err, unavailable) {
		t.Fatalf("missed challenge: %v", err)
	}
	must(t, d.Tick(ctx))
	must(t, d.PollChallenges(ctx))
	if len(actions) != 2 || actions[1].Evidence.StateDigest != cp.StateDigest || actions[1].WinningK != 1 || actions[1].NextHop != 1 {
		t.Fatal("expected a single retry with winning evidence")
	}
	second := book.Snapshot(now())
	if second.Offers[0].SeqNo <= o.SeqNo {
		t.Fatal("offer sequence did not advance")
	}
	asks := second.Markets[1].Asks
	if len(asks) != 2 || asks[1].StateSeqHint != 1 || asks[1].PriceE8 <= ask.PriceE8 || second.Markets[1].Bids[0].PriceE8 <= first.Markets[1].Bids[0].PriceE8 {
		t.Fatal("short maker inventory did not raise both prices")
	}
	c.Vault.State, c.Vault.SigT, c.Vault.SigL = cp.State, cp.SigT, cp.SigL
	_, err = New(c, Options{Feed: StaticFeed(v)})
	must(t, err)
	c.Vault.SigT[10] ^= 1
	if _, err = New(c, Options{Feed: StaticFeed(v)}); !errors.Is(err, perprelay.ErrSignature) {
		t.Fatal("restored forged state")
	}
}

func TestPartialPublication(t *testing.T) {
	c, v, _ := fixture(t)
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch n.Add(1) {
		case 1:
			w.WriteHeader(503)
		case 4:
			w.WriteHeader(429)
		default:
			b, _ := io.ReadAll(r.Body)
			_, _ = w.Write(b)
		}
	}))
	defer srv.Close()
	c.RelayURL = srv.URL
	d, err := New(c, Options{Feed: StaticFeed(v)})
	must(t, err)
	for i, status := range []int{503, 429} {
		err = d.Tick(context.Background())
		var se *StatusError
		if !errors.As(err, &se) || se.Code != status {
			t.Fatalf("unexpected error %v", err)
		}
		reserved, _, err := d.engine.Reserved(d.vaultID, perpmath.Oracle{Feeds: v.Feeds}, now())
		must(t, err)
		if len(d.live) != i || (reserved == 0) != (i == 0) {
			t.Fatalf("bad rollback: %d live, %d reserved", len(d.live), reserved)
		}
	}
	must(t, d.Tick(context.Background()))
	if len(d.live) != 51 {
		t.Fatal("did not recover")
	}
}

func TestConcurrentTickAndFill(t *testing.T) {
	ctx := context.Background()
	c, v, trader := fixture(t)
	book := testRelay(t, &c, v)
	d, err := New(c, Options{Feed: StaticFeed(v)})
	must(t, err)
	must(t, d.Tick(ctx))
	q := book.Snapshot(now()).Markets[0].Bids[0]
	r := perpmaker.FillRequest{VaultID: d.vaultID, QuoteID: q.QuoteID, Size: q.SizeAtoms, Step: perpmath.Step{Time: uint32(now())}}
	p, err := d.EvaluateFill(ctx, r)
	must(t, err)
	sig, err := trader.sign(p.Digest)
	must(t, err)
	var done sync.WaitGroup
	var fills atomic.Int32
	for i := 0; i < 10; i++ {
		done.Add(1)
		go func(n int) {
			defer done.Done()
			if n < 2 {
				if err := d.Tick(ctx); err != nil {
					t.Error(err)
				}
			} else if _, err := d.Fill(ctx, r, sig); err == nil {
				fills.Add(1)
			} else if !errors.Is(err, perpmaker.ErrQuote) {
				t.Error(err)
			}
		}(i)
	}
	done.Wait()
	if fills.Load() != 1 {
		t.Fatalf("committed %d times", fills.Load())
	}
}

func TestCrossPairAdmission(t *testing.T) {
	c, v, trader := fixture(t)
	d, err := New(c, Options{Feed: StaticFeed(v)})
	must(t, err)
	ctx := context.Background()
	base := perpmath.Fill{MarketID: 1, Delta: 5000, Price: 10010000000, Role: perpmath.Taker}
	fills, err := perpmath.CrossEntry(base, 9990000000, perpmath.Taker)
	must(t, err)
	r := perpmaker.FillRequest{VaultID: d.vaultID, Cross: true, Step: perpmath.Step{Time: uint32(now()), Fills: fills}}
	r.Step.Fills[1].Delta++
	if _, err = d.EvaluateFill(ctx, r); !errors.Is(err, perpmaker.ErrHedge) {
		t.Fatalf("bad hedge: %v", err)
	}
	r.Step.Fills[1].Delta--
	r.Step.Fills[0].Price = 1
	if _, err = d.EvaluateFill(ctx, r); !errors.Is(err, perprelay.ErrPrice) {
		t.Fatalf("bad price: %v", err)
	}
	r.Step.Fills[0] = base
	p, err := d.EvaluateFill(ctx, r)
	must(t, err)
	sig, err := trader.sign(p.Digest)
	must(t, err)
	cp, err := d.Fill(ctx, r, sig)
	must(t, err)
	if len(cp.State.Positions) != 2 {
		t.Fatal("missing cross leg")
	}
}
