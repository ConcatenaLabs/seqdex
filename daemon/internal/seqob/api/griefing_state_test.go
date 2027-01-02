package api

import (
	"bytes"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/session"
	"github.com/aejkcs50/seqdex/daemon/pkg/griefing"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

func (e *admissionEnv) takers(n int) []*taker {
	e.t.Helper()
	var out []*taker
	for i := 1; i <= n; i++ {
		out = append(out, e.taker(byte(i), lot*satsPerAtom))
	}
	return out
}

func (e *admissionEnv) notices(takers ...*taker) {
	e.t.Helper()
	for _, b := range takers {
		e.call("POST", locksURL, b.notice, 200)
	}
}

func (e *admissionEnv) withToken(b *taker, token *griefing.Token) admissionRequest {
	r := e.request(b, lot)
	r.Token = token
	return r
}

func (e *admissionEnv) liftRefused(b *taker, reason error) {
	e.t.Helper()
	if got := e.lift(b, lot, 409); !strings.Contains(got, reason.Error()) {
		e.t.Errorf("lift: got %s, want %q", got, reason)
	}
}

// race posts the same path from all bodies at once and counts the status codes.
func (e *admissionEnv) race(path string, bodies ...interface{}) map[int]int {
	e.t.Helper()
	start, codes := make(chan struct{}), make(chan int)
	for _, body := range bodies {
		data, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		go func() {
			<-start
			w := httptest.NewRecorder()
			e.h.ServeHTTP(w, httptest.NewRequest("POST", path, bytes.NewReader(data)))
			codes <- w.Code
		}()
	}
	close(start)
	got := make(map[int]int)
	for range bodies {
		got[<-codes]++
	}
	return got
}

func TestLiftAdmissionOfferReplaced(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*seqobv1.Offer){
		"price":         func(o *seqobv1.Offer) { o.WantAmount++ },
		"cheaper":       func(o *seqobv1.Offer) { o.WantAmount /= 2 },
		"size":          func(o *seqobv1.Offer) { o.BaseAmount, o.OfferAmount = 20000, 20000 },
		"asset":         func(o *seqobv1.Offer) { o.Pair.BaseAsset = strings.Repeat("ab", 32); o.OfferAsset = o.Pair.BaseAsset },
		"min_fill":      func(o *seqobv1.Offer) { o.MinFill = lot + 1 },
		"allow_partial": func(o *seqobv1.Offer) { o.AllowPartial = false },
		"expiry":        func(o *seqobv1.Offer) { o.ExpiresAtUnix++ },
	} {
		t.Run(name, func(t *testing.T) {
			e := newAdmissionEnv(t)
			b := e.takers(1)[0]
			e.start()
			e.admitted(b)
			replaced := proto.Clone(e.offer).(*seqobv1.Offer)
			change(replaced)
			if err := offer.SignOffer(replaced, e.maker); err != nil {
				t.Fatal(err)
			}
			if err := e.s.store.Edit(replaced); err != nil {
				t.Fatal(err)
			}
			if sess, err := e.s.openLift(e.startLift(b, lot)); sess != nil || !errors.Is(err, errOfferChanged) {
				t.Fatalf("replaced offer: %v %v", sess, err)
			}
			// The refusal did not use up the admission of the original offer.
			if err := e.s.store.Edit(e.offer); err != nil {
				t.Fatal(err)
			}
			e.lift(b, lot, 200)
		})
	}

	// The price committed in the lock is checked again as well.
	e := newAdmissionEnv(t)
	b := e.takers(1)[0]
	e.start()
	e.admitted(b)
	e.view.Evidence[0].PriceSat--
	e.refresh()
	e.liftRefused(b, griefing.ErrFunding)
}

func TestLiftAdmissionRestart(t *testing.T) {
	t.Parallel()
	e := newAdmissionEnv(t)
	b := e.takers(10)
	e.start()
	e.admitted(b[:4]...)
	var tokens []*griefing.Token
	for _, paid := range b[1:3] {
		e.closeLock(paid, true)
		tokens = append(tokens, e.token(paid, 2))
	}
	e.closeLock(b[3], true) // paid, and not credited yet
	pending := e.tokenRequest(b[3], e.blind(2))
	e.admitted(b[4:7]...)
	e.notices(b[7])
	e.call("POST", admissionURL, e.withToken(b[7], tokens[0]), 200)
	e.lift(b[0], lot, 200)
	ledger := e.s.relay.admission.ledger.Snapshot()
	if info, err := os.Stat(e.policy.StatePath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v %v", info, err)
	}
	if left, err := filepath.Glob(e.policy.StatePath + ".*"); err != nil || len(left) != 0 {
		t.Fatalf("temporary files left: %v %v", left, err)
	}

	if err := e.boot(); err != nil {
		t.Fatal(err)
	}
	if got := e.s.relay.admission.ledger.Snapshot(); !reflect.DeepEqual(got, ledger) {
		t.Fatalf("restored ledger %+v, want %+v", got, ledger)
	}
	// The lock of b[4] was paid while the relay was down. The new view does not
	// carry the evidence of b[5] yet.
	e.view.Admission.Closures = append(e.view.Admission.Closures, LockClosure{Terms: b[4].notice.LockTerms, Confirmed: 101, Paid: true})
	evidence := e.view.Evidence[5]
	e.view.Evidence[5] = griefing.LockEvidence{Terms: griefing.LockTerms{Bitcoin: griefing.Outpoint{TxID: [32]byte{0xff}}}}
	e.start()
	e.liftRefused(b[5], griefing.ErrNotice)
	e.view.Evidence[5] = evidence
	e.refresh()

	// 2000 atoms are still unpaid, so the free tranche is full.
	e.notices(b[8], b[9])
	e.refused("POST", admissionURL, e.request(b[8], lot), 403, errTokenNeeded)
	e.refused("POST", admissionURL, e.withToken(b[8], tokens[0]), 409, griefing.ErrReplay)
	e.call("POST", admissionURL, e.withToken(b[8], tokens[1]), 200)
	e.refused("POST", admissionURL, e.withToken(b[9], tokens[1]), 409, griefing.ErrReplay)

	e.refused("POST", tokensURL, e.tokenRequest(b[1], e.blind(2)), 409, griefing.ErrCompletion)
	e.call("POST", tokensURL, pending, 200) // blinded before the restart
	e.refused("POST", tokensURL, pending, 409, griefing.ErrCompletion)
	e.token(b[4], 2)

	e.refused("POST", admissionURL, e.request(b[5], lot), 409, errAdmitted)
	e.liftRefused(b[0], errAdmitted) // opened before the restart
	e.lift(b[5], lot, 200)
}

func TestLiftAdmissionStateFile(t *testing.T) {
	t.Parallel()
	e := newAdmissionEnv(t)
	b := e.takers(1)[0]
	e.start()
	e.admitted(b)
	path := e.policy.StatePath
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.boot(); err != nil {
		t.Fatal(err)
	}
	e.view.Genesis = strings.Repeat("07", 32)
	if err := e.s.SetRelayView(e.view); !errors.Is(err, relaymesh.ErrWrongGenesis) {
		t.Fatalf("state of another network: %v", err)
	}

	for name, data := range map[string][]byte{
		"empty":     {},
		"truncated": good[:len(good)/2],
		"no fields": []byte("{}"),
		"trailing":  append(bytes.Clone(good), "{}"...),
		"version":   bytes.Replace(good, []byte(`"version":1`), []byte(`"version":2`), 1),
		"signature": bytes.Replace(good, []byte(`"Deadline":112`), []byte(`"Deadline":111`), -1),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := e.boot(); err == nil {
			t.Errorf("%s: started", name)
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) {
			t.Errorf("%s: a refused state was overwritten", name)
		}
	}
	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}

	// Tokens and quotas mean something else under other tiers, until the epoch ends.
	e.policy.TierSats = []uint64{5000}
	if err := e.boot(); err == nil {
		t.Error("new tiers within an epoch were accepted")
	}
	e.now += e.policy.Tokens.EpochSeconds
	if err := e.boot(); err != nil || len(e.s.relay.admission.grants) != 1 {
		t.Errorf("new tiers in the next epoch: %v", err)
	}
	e.policy.StatePath = filepath.Join(t.TempDir(), "missing", "state.json")
	if err := e.boot(); !errors.Is(err, errLiftState) {
		t.Errorf("unusable path: %v", err)
	}
}

// A change that cannot be stored is undone, and costs neither token nor credit.
func TestLiftAdmissionStateUnavailable(t *testing.T) {
	t.Parallel()
	e := newAdmissionEnv(t)
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.policy.StatePath = filepath.Join(dir, "lift.json")
	if err := e.boot(); err != nil {
		t.Fatal(err)
	}
	move := func(from, to string) {
		t.Helper()
		if err := os.Rename(from, to); err != nil {
			t.Fatal(err)
		}
	}
	b := e.takers(6)
	e.start()
	e.admitted(b[:4]...)
	e.closeLock(b[0], true)
	r := e.tokenRequest(b[0], e.blind(2))
	move(dir, dir+".gone")
	got := e.call("POST", tokensURL, r, 503)
	if !strings.Contains(got, errLiftState.Error()) || strings.Contains(got, dir) {
		t.Fatalf("token without a state file: %s", got)
	}
	move(dir+".gone", dir)
	token := e.token(b[0], 2)
	e.admitted(b[4])
	e.notices(b[5])
	move(dir, dir+".gone")
	e.refused("POST", admissionURL, e.withToken(b[5], token), 503, errLiftState)
	e.liftRefused(b[1], errLiftState)
	move(dir+".gone", dir)
	e.call("POST", admissionURL, e.withToken(b[5], token), 200)
	e.lift(b[1], lot, 200)
}

// Once the state file is replaced, a directory that cannot be synced undoes
// nothing: the relay, its replies and a restart agree on every change.
func TestLiftAdmissionDirectorySyncFailure(t *testing.T) {
	t.Parallel()
	e := newAdmissionEnv(t)
	b := e.takers(6)
	e.start()
	e.admitted(b[:4]...)
	e.closeLock(b[0], true)

	type state struct {
		ledger    griefing.LedgerState
		opened    map[[32]byte]bool // every grant, by lock digest
		lifts     int
		completed map[[32]byte]completion
	}
	snapshot := func(s *Server) state {
		a := s.relay.admission
		st := state{a.ledger.Snapshot(), make(map[[32]byte]bool), len(a.lifts), make(map[[32]byte]completion)}
		for lock, g := range a.grants {
			st.opened[lock] = g.opened
		}
		for lock, c := range a.completed {
			st.completed[lock] = *c
		}
		return st
	}
	a := e.s.relay.admission
	failures := 0
	// agree checks that the last change met the failure, and restarts beside e.
	agree := func(change string) {
		t.Helper()
		if failures == 0 || !a.unsaved {
			t.Fatalf("%s: %d failed syncs, unsaved %t", change, failures, a.unsaved)
		}
		failures = 0
		restarted := *e
		if err := restarted.boot(); err != nil {
			t.Fatalf("%s: %v", change, err)
		}
		if got, want := snapshot(restarted.s), snapshot(e.s); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: a restart has %+v, the relay %+v", change, got, want)
		}
	}
	fail := func(string) error {
		failures++
		return errors.New("injected directory sync failure")
	}
	a.syncDir = fail

	// No token is blinded for a new key until the key is sure to survive.
	e.refused("GET", tokensURL, nil, 503, errLiftState)
	a.syncDir, failures = syncDir, 0
	e.blind(2)
	a.syncDir = fail

	token := e.token(b[0], 2)
	agree("issue")
	if got := a.ledger.Snapshot(); got.EpochIssued != 1 || len(a.completed) != 0 {
		t.Fatalf("issued %d tokens, %d completions left", got.EpochIssued, len(a.completed))
	}
	e.refused("POST", tokensURL, e.tokenRequest(b[0], e.blind(2)), 409, griefing.ErrCompletion)

	e.admitted(b[4])
	agree("admit")
	e.notices(b[5])
	e.call("POST", admissionURL, e.withToken(b[5], token), 200)
	agree("redeem")
	e.refused("POST", admissionURL, e.withToken(b[5], token), 409, errAdmitted)

	e.lift(b[1], lot, 200)
	agree("open")

	// The next view saves again.
	a.syncDir = syncDir
	e.refresh()
	if a.unsaved {
		t.Fatal("the next view did not save the state")
	}
	if err := e.boot(); err != nil {
		t.Fatal(err)
	}
	e.start()
	e.refused("POST", tokensURL, e.tokenRequest(b[0], e.blind(2)), 409, griefing.ErrCompletion)
	e.refused("POST", admissionURL, e.request(b[5], lot), 409, errAdmitted)
	e.liftRefused(b[1], errAdmitted)
	e.lift(b[5], lot, 200)
}

func TestLiftAdmissionRequestTerms(t *testing.T) {
	t.Parallel()
	e := newAdmissionEnv(t)
	b := e.takers(6)
	e.start()
	submit := func(id string, base, minFill uint64, partial bool) {
		t.Helper()
		o := proto.Clone(e.offer).(*seqobv1.Offer)
		o.OfferId, o.BaseAmount, o.OfferAmount, o.WantAmount = id, base, base, base*satsPerAtom
		o.MinFill, o.AllowPartial = minFill, partial
		if err := offer.SignOffer(o, e.maker); err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.store.Submit(o); err != nil {
			t.Fatal(err)
		}
	}
	submit("min", 10000, lot+1, true)
	submit("whole", 10000, 0, false)
	submit("exact", lot, lot, false)
	e.admitted(b[:4]...)
	e.closeLock(b[0], true)
	token := e.token(b[0], 2)
	e.admitted(b[4])
	e.notices(b[5])

	a := e.s.relay.admission
	before, grants := a.ledger.Snapshot(), len(a.grants)
	off := bytes.Repeat([]byte{0xff}, 33) // an x above the field prime
	off[0] = 2
	for name, test := range map[string]struct {
		offer   string
		session []byte
		reason  error
	}{
		"no key":           {"sell", []byte{}, errSessionKey},
		"x-only key":       {"sell", b[5].session[1:], errSessionKey},
		"uncompressed key": {"sell", key(t).PubKey().SerializeUncompressed(), errSessionKey},
		"key not on curve": {"sell", off, errSessionKey},
		"below min_fill":   {"min", b[5].session, errTake},
		"partial":          {"whole", b[5].session, errTake},
	} {
		r := admissionRequest{
			OfferID: test.offer, MakerPubkey: e.offer.MakerPubkey, TakeAmount: lot,
			TakerSessionPubkey: test.session, Bitcoin: b[5].notice.Bitcoin, Token: token,
		}
		r.Signature = bip322Sign(t, b[5].k, admissionDigest(relayGenesis, b[5].notice.Digest(), &r))
		if got := e.call("POST", admissionURL, r, 400); !strings.Contains(got, test.reason.Error()) {
			t.Errorf("%s: %s", name, got)
		}
	}
	if after := a.ledger.Snapshot(); !reflect.DeepEqual(after, before) || len(a.grants) != grants {
		t.Fatalf("a refused request changed the ledger or the grants: %+v", after)
	}
	// The same token still admits a whole take.
	r := e.withToken(b[5], token)
	r.OfferID = "exact"
	r.Signature = bip322Sign(t, b[5].k, admissionDigest(relayGenesis, b[5].notice.Digest(), &r))
	e.call("POST", admissionURL, r, 200)
}

func TestSurgeTokenSigningFailure(t *testing.T) {
	t.Parallel()
	e := newAdmissionEnv(t)
	b := e.takers(1)[0]
	e.start()
	e.admitted(b)
	e.closeLock(b, true)
	blind := e.blind(2)
	r := e.tokenRequest(b, blind)

	a := e.s.relay.admission
	entry := a.keys.keys[blind.class]
	good := entry.key
	entry.mu.Lock()
	entry.key = &rsa.PrivateKey{PublicKey: good.PublicKey, D: new(big.Int).Add(good.D, big.NewInt(2))}
	entry.mu.Unlock()
	e.refused("POST", tokensURL, r, 500, errSigning)
	if got := a.ledger.Snapshot(); got.EpochIssued != 0 || a.completed[r.Lock] == nil {
		t.Fatal("a failed signature used the completion")
	}
	entry.mu.Lock()
	entry.key = good
	entry.mu.Unlock()

	// The window ends while the token is being signed.
	clock := e.s.nowFn
	calls := 0
	e.s.nowFn = func() time.Time {
		if calls++; calls > 1 {
			return time.Unix(e.now+3600, 0)
		}
		return time.Unix(e.now, 0)
	}
	if _, err := e.s.issueToken(&r); !errors.Is(err, errTokenClass) {
		t.Fatalf("token of an ended window: %v", err)
	}
	e.s.nowFn = clock

	// None of it cost the taker its token. Of several requests one is signed.
	if got := e.race(tokensURL, r, r, r, r, r, r, r, r); got[200] != 1 || got[409] != 7 {
		t.Fatalf("one completion: %v", got)
	}
	if got := a.ledger.Snapshot(); got.EpochIssued != 1 || len(a.completed) != 0 {
		t.Fatalf("one completion issued %d tokens", got.EpochIssued)
	}
}

func TestSurgeTokenConcurrentRedemption(t *testing.T) {
	t.Parallel()
	e := newAdmissionEnv(t)
	b := e.takers(7)
	e.start()
	e.admitted(b[:4]...)
	e.closeLock(b[0], true)
	token := e.token(b[0], 2)
	e.admitted(b[4])
	e.notices(b[5:]...)
	// Two locks and two lifts, each within the limits, with one token.
	if got := e.race(admissionURL, e.withToken(b[5], token), e.withToken(b[6], token)); got[200] != 1 || got[409] != 1 {
		t.Fatalf("one serial: %v", got)
	}
	a := e.s.relay.admission
	if got := a.ledger.Snapshot(); got.EpochRedeemed != 1 || len(a.grants) != 5 {
		t.Fatalf("redeemed %d tokens for %d grants", got.EpochRedeemed, len(a.grants))
	}
}

func TestLiftAdmissionConcurrentOpen(t *testing.T) {
	t.Parallel()
	for i := 0; i < 5; i++ {
		e := newAdmissionEnv(t)
		b := e.takers(1)[0]
		e.refresh()
		ts := httptest.NewServer(e.h)
		defer ts.Close()
		dial := func() *websocket.Conn {
			c := dialWS(t, ts)
			t.Cleanup(func() { c.Close() })
			return c
		}
		maker, c := dial(), dial()
		sendTo(t, maker, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: e.offer}})
		if from := readFrom(t, maker); from.GetOrderStatus() == nil {
			t.Fatalf("offer: %v", from)
		}
		for _, p := range e.proofs {
			e.call("POST", inventoryURL, p, 200)
		}
		e.admitted(b)

		lift := e.startLift(b, lot)
		body, err := protojson.Marshal(lift)
		if err != nil {
			t.Fatal(err)
		}
		start, rest := make(chan struct{}), make(chan int)
		go func() {
			<-start
			w := httptest.NewRecorder()
			e.h.ServeHTTP(w, httptest.NewRequest("POST", liftURL, bytes.NewReader(body)))
			rest <- w.Code
		}()
		close(start)
		sendTo(t, c, &seqobv1.To{Msg: &seqobv1.To_StartLift{StartLift: lift}})
		code, from := <-rest, readFrom(t, c)
		accepted := from.GetLiftAccepted().GetSessionId() != ""
		if !(code == 200 && from.GetError().GetCode() == 409 || code == 409 && accepted) {
			t.Fatalf("REST got %d and WebSocket %v", code, from)
		}
		// The reply to a message of its own follows the only notice to the maker.
		if from := readFrom(t, maker); from.GetLiftRequested() == nil {
			t.Fatalf("maker: %v", from)
		}
		sendTo(t, maker, &seqobv1.To{Msg: &seqobv1.To_StartLift{StartLift: &seqobv1.StartLift{OfferId: "none", MakerPubkey: "none"}}})
		if from := readFrom(t, maker); from.GetError() == nil {
			t.Fatalf("maker got a second notice: %v", from)
		}
	}

	// The offer's single lift slot can hide the race above, so open past it too.
	e := newAdmissionEnv(t)
	b := e.takers(1)[0]
	e.start()
	e.admitted(b)
	errs := make(chan error)
	for i := 0; i < 8; i++ {
		go func() {
			_, err := e.s.sessions.StartLift(session.OpenReq{
				OfferID: e.offer.OfferId, MakerPubkey: e.offer.MakerPubkey, TakeAmount: lot, TakerSessionPubkey: b.session,
			})
			errs <- err
		}()
	}
	opened := 0
	for i := 0; i < 8; i++ {
		if err := <-errs; err == nil {
			opened++
		} else if !errors.Is(err, errAdmitted) {
			t.Errorf("refused with %v", err)
		}
	}
	if opened != 1 {
		t.Fatalf("one admission opened %d lifts", opened)
	}
}
