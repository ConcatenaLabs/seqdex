package api

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/txscript"
	"google.golang.org/protobuf/encoding/protojson"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
	"github.com/aejkcs50/seqdex/daemon/pkg/griefing"
)

const (
	inventoryURL = "/v1/inventory"
	admissionURL = "/v1/lift/admission"
	tokensURL    = "/v1/surge-tokens"
	liftURL      = "/v1/lift"

	satsPerAtom = 10
	lot         = 500 // 5% of the proven inventory, the limit for one swap
)

func liftPolicy() LiftPolicy {
	return LiftPolicy{
		Curve: griefing.DefaultCurve(10, 90),
		Tokens: griefing.TokenPolicy{
			Scheme: griefing.BlindRSA, EpochSeconds: 86400, WindowSeconds: 3600, TTLSeconds: 7200,
			IssuePerEpoch: 100, IssuePerWindow: 100, RedeemPerEpoch: 100, RedeemPerWindow: 100,
		},
		TierSats: []uint64{2500, 5000, 10000}, InventoryMaxAge: 10,
	}
}

func p2tr(k *btcec.PrivateKey) []byte {
	return append([]byte{txscript.OP_1, txscript.OP_DATA_32}, schnorr.SerializePubKey(k.PubKey())...)
}

// bip322Sign signs for the key-path P2TR script of k.
func bip322Sign(t *testing.T, k *btcec.PrivateKey, digest [32]byte) []byte {
	t.Helper()
	script := p2tr(k)
	tx := bip322Tx(script, digest)
	prev := txscript.NewCannedPrevOutputFetcher(script, 0)
	hash, err := txscript.CalcTaprootSignatureHash(txscript.NewTxSigHashes(tx, prev), txscript.SigHashDefault, tx, 0, prev)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := schnorr.Sign(k, hash)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte{1, 64}, sig.Serialize()...)
}

// admissionEnv is a relay with lift admission, one maker and its offer.
type admissionEnv struct {
	t      *testing.T
	policy LiftPolicy
	s      *Server
	h      http.Handler
	view   RelayView
	maker  *btcec.PrivateKey
	offer  *seqobv1.Offer
	proofs []griefing.InventoryProof
	now    int64
}

type taker struct {
	k       *btcec.PrivateKey
	session []byte
	notice  griefing.LockNotice
}

func newAdmissionEnv(t *testing.T) *admissionEnv {
	t.Helper()
	e := &admissionEnv{t: t, policy: liftPolicy(), maker: key(t), view: relayView(), now: relayTime}
	e.policy.StatePath = filepath.Join(t.TempDir(), "lift-state.json")
	e.view.ExpiresAt = relayTime + 86400
	block := [32]byte{0xb1}
	asset := [32]byte{1, 2, 3}
	e.view.Admission = &AdmissionView{SequentiaHeight: 1000, Blocks: []BlockRef{{Height: 995, Hash: block}}}
	for i, amount := range []uint64{6000, 4000} {
		owner := key(t)
		proof := griefing.InventoryProof{
			Outpoint: griefing.Outpoint{TxID: [32]byte{0xc0, byte(i)}}, Asset: asset,
			Maker: relayPub(e.maker), BlockHash: block, Amount: amount, Height: 995,
		}
		sig := relaySign(t, e.maker, proof.Digest())
		proof.Proof = append(sig[:], bip322Sign(t, owner, proof.Digest())...)
		e.proofs = append(e.proofs, proof)
		e.view.Admission.Coins = append(e.view.Admission.Coins, InventoryCoin{
			Outpoint: proof.Outpoint, Asset: asset, Amount: amount, Height: 900, OwnerScript: p2tr(owner),
		})
	}
	slices.Reverse(asset[:])
	e.offer = mkSignedCrossOffer(t, e.maker, "sell")
	e.offer.Pair.BaseAsset = hex.EncodeToString(asset[:])
	e.offer.OfferAsset = e.offer.Pair.BaseAsset
	e.offer.BaseAmount, e.offer.OfferAmount, e.offer.WantAmount = 10000, 10000, 10000*satsPerAtom
	if err := offer.SignOffer(e.offer, e.maker); err != nil {
		t.Fatal(err)
	}

	if err := e.boot(); err != nil {
		t.Fatal(err)
	}
	return e
}

// boot makes a new server on the same policy and state file, as a restart does.
func (e *admissionEnv) boot() error {
	e.h = nil
	e.s = relayServer(e.t, nil)
	e.s.nowFn = func() time.Time { return time.Unix(e.now, 0) }
	return e.s.SetLiftPolicy(e.policy)
}

// start rests the offer, sets the view and posts the inventory proofs.
func (e *admissionEnv) start() {
	e.t.Helper()
	if _, err := e.s.store.Submit(e.offer); err != nil {
		e.t.Fatal(err)
	}
	e.refresh()
	for _, p := range e.proofs {
		e.call("POST", inventoryURL, p, 200)
	}
}

func (e *admissionEnv) refresh() {
	e.t.Helper()
	if err := e.s.SetRelayView(e.view); err != nil {
		e.t.Fatal(err)
	}
	if e.h == nil {
		e.h = e.s.Handler() // the first view pins the genesis
	}
}

func (e *admissionEnv) call(method, path string, body interface{}, want int) string {
	e.t.Helper()
	var raw json.RawMessage
	relayHTTP(e.t, e.h, method, path, body, want, &raw)
	return string(raw)
}

func (e *admissionEnv) refused(method, path string, body interface{}, want int, reason error) {
	e.t.Helper()
	if got := e.call(method, path, body, want); !strings.Contains(got, reason.Error()) {
		e.t.Errorf("%s %s: got %s, want %q", method, path, got, reason)
	}
}

// taker has a funded, confirmed coin and a lock that pays priceSat for it.
func (e *admissionEnv) taker(id byte, priceSat uint64) *taker {
	e.t.Helper()
	b := &taker{k: key(e.t), session: key(e.t).PubKey().SerializeCompressed()}
	b.notice.LockTerms = griefing.LockTerms{
		Bitcoin: griefing.Outpoint{TxID: [32]byte{id}, Vout: 1}, Deadline: 112, Maker: relayPub(e.maker),
	}
	copy(b.notice.LockScript[:], p2tr(key(e.t)))
	b.sign(e.t)
	e.view.Evidence = append(e.view.Evidence, griefing.LockEvidence{
		Terms: b.notice.LockTerms, OwnerScript: p2tr(b.k), Anchor: 100, Created: 95, StrippedBytes: 200,
		Unspent: true, LadderVerified: true, PriceSat: priceSat, ValueSat: priceSat + 1000, FeeSat: 100,
	})
	e.view.Admission.Transactions = append(e.view.Admission.Transactions, ConfirmedTx{TxID: [32]byte{id}, Height: 95})
	return b
}

func (b *taker) sign(t *testing.T) { b.notice.Signature = bip322Sign(t, b.k, b.notice.Digest()) }

func (e *admissionEnv) request(b *taker, amount uint64) admissionRequest {
	r := admissionRequest{
		OfferID: e.offer.OfferId, MakerPubkey: e.offer.MakerPubkey, TakeAmount: amount,
		TakerSessionPubkey: b.session, Bitcoin: b.notice.Bitcoin,
	}
	r.Signature = bip322Sign(e.t, b.k, admissionDigest(relayGenesis, b.notice.Digest(), &r))
	return r
}

func (e *admissionEnv) startLift(b *taker, amount uint64) *seqobv1.StartLift {
	return &seqobv1.StartLift{
		OfferId: e.offer.OfferId, MakerPubkey: e.offer.MakerPubkey, TakeAmount: amount, TakerSessionPubkey: b.session,
	}
}

func (e *admissionEnv) lift(b *taker, amount uint64, want int) string {
	e.t.Helper()
	body, err := protojson.Marshal(e.startLift(b, amount))
	if err != nil {
		e.t.Fatal(err)
	}
	return e.call("POST", liftURL, body, want)
}

// admitted posts notices and admissions for one lot each.
func (e *admissionEnv) admitted(takers ...*taker) {
	e.t.Helper()
	for _, b := range takers {
		e.call("POST", locksURL, b.notice, 200)
		e.call("POST", admissionURL, e.request(b, lot), 200)
	}
}

// blindToken is the client of RFC 9474 (RSABSSA-SHA384-PSS-Deterministic).
type blindToken struct {
	class    griefing.TokenClass
	n        *big.Int
	unmask   *big.Int
	serial   [32]byte
	blinded  []byte
	keyBytes int
}

func (e *admissionEnv) blind(tier uint64) *blindToken {
	e.t.Helper()
	var list struct {
		Keys []struct {
			Class    griefing.TokenClass
			Modulus  []byte
			Exponent int64
		}
	}
	if err := json.Unmarshal([]byte(e.call("GET", tokensURL, nil, 200)), &list); err != nil {
		e.t.Fatal(err)
	}
	k := list.Keys[tier-1]
	b := &blindToken{class: k.Class, n: new(big.Int).SetBytes(k.Modulus), keyBytes: len(k.Modulus)}
	if _, err := rand.Read(b.serial[:]); err != nil {
		e.t.Fatal(err)
	}
	// EMSA-PSS-ENCODE with a 48-byte salt.
	message := sha256.Sum256(b.serial[:])
	hash := sha512.Sum384(message[:])
	salt := make([]byte, 48)
	if _, err := rand.Read(salt); err != nil {
		e.t.Fatal(err)
	}
	h := sha512.Sum384(slices.Concat(make([]byte, 8), hash[:], salt))
	db := make([]byte, b.keyBytes-len(h)-1)
	copy(db[len(db)-len(salt):], salt)
	db[len(db)-len(salt)-1] = 1
	for i := 0; i*len(h) < len(db); i++ {
		mask := sha512.Sum384(binary.BigEndian.AppendUint32(h[:len(h):len(h)], uint32(i)))
		for j := 0; j < len(mask) && i*len(h)+j < len(db); j++ {
			db[i*len(h)+j] ^= mask[j]
		}
	}
	db[0] &= 0x7f
	m := new(big.Int).SetBytes(slices.Concat(db, h[:], []byte{0xbc}))
	r, err := rand.Int(rand.Reader, b.n)
	if err != nil {
		e.t.Fatal(err)
	}
	b.unmask = new(big.Int).ModInverse(r, b.n)
	m.Mul(m, r.Exp(r, big.NewInt(k.Exponent), b.n)).Mod(m, b.n)
	b.blinded = m.FillBytes(make([]byte, b.keyBytes))
	return b
}

func (e *admissionEnv) tokenRequest(b *taker, blind *blindToken) tokenRequest {
	r := tokenRequest{Lock: b.notice.Digest(), Class: blind.class, Blinded: blind.blinded}
	r.Signature = bip322Sign(e.t, b.k, tokenDigest(relayGenesis, &r))
	return r
}

// token earns a token with the paid lock of b.
func (e *admissionEnv) token(b *taker, tier uint64) *griefing.Token {
	e.t.Helper()
	blind := e.blind(tier)
	var reply struct {
		Signature []byte `json:"blind_signature"`
	}
	if err := json.Unmarshal([]byte(e.call("POST", tokensURL, e.tokenRequest(b, blind), 200)), &reply); err != nil {
		e.t.Fatal(err)
	}
	s := new(big.Int).SetBytes(reply.Signature)
	s.Mul(s, blind.unmask).Mod(s, blind.n)
	return &griefing.Token{Class: blind.class, Serial: blind.serial, Signature: s.FillBytes(make([]byte, blind.keyBytes))}
}

func (e *admissionEnv) closeLock(b *taker, paid bool) {
	e.t.Helper()
	e.view.Height = 101
	e.view.Admission.Closures = append(e.view.Admission.Closures, LockClosure{Terms: b.notice.LockTerms, Confirmed: 101, Paid: paid})
	e.refresh()
}

func TestLiftAdmissionHonestTaker(t *testing.T) {
	e := newAdmissionEnv(t)
	b := e.taker(1, lot*satsPerAtom)
	e.start()
	if got := e.lift(b, lot, 409); !strings.Contains(got, errNotAdmitted.Error()) {
		t.Fatalf("lift without admission: %s", got)
	}
	e.refused("POST", admissionURL, e.request(b, lot), 403, griefing.ErrNotice)
	e.admitted(b)
	e.refused("POST", admissionURL, e.request(b, lot), 409, errAdmitted)
	// Only the admitted amount and session key open the lift, and only once.
	e.lift(b, lot-1, 409)
	e.lift(&taker{session: key(t).PubKey().SerializeCompressed()}, lot, 409)
	var accepted seqobv1.LiftAccepted
	if err := jsonUnmarshal.Unmarshal([]byte(e.lift(b, lot, 200)), &accepted); err != nil || accepted.SessionId == "" {
		t.Fatalf("lift: %v %v", err, &accepted)
	}
	e.s.sessions.Abort(accepted.SessionId)
	if got := e.lift(b, lot, 409); !strings.Contains(got, errAdmitted.Error()) {
		t.Fatalf("replayed lift: %s", got)
	}
}

func TestLiftAdmissionWebSocket(t *testing.T) {
	e := newAdmissionEnv(t)
	b := e.taker(1, lot*satsPerAtom)
	e.refresh()
	ts := httptest.NewServer(e.h)
	defer ts.Close()
	maker := dialWS(t, ts)
	defer maker.Close()
	sendTo(t, maker, &seqobv1.To{Msg: &seqobv1.To_OfferSubmit{OfferSubmit: e.offer}})
	if from := readFrom(t, maker); from.GetOrderStatus() == nil {
		t.Fatalf("offer: %v", from)
	}
	for _, p := range e.proofs {
		e.call("POST", inventoryURL, p, 200)
	}
	c := dialWS(t, ts)
	defer c.Close()
	start := &seqobv1.To{Msg: &seqobv1.To_StartLift{StartLift: e.startLift(b, lot)}}
	sendTo(t, c, start)
	if from := readFrom(t, c); from.GetError().GetCode() != 409 || from.GetError().GetMessage() != errNotAdmitted.Error() {
		t.Fatalf("lift without admission: %v", from)
	}
	e.admitted(b)
	sendTo(t, c, start)
	if from := readFrom(t, c); from.GetLiftAccepted().GetSessionId() == "" {
		t.Fatalf("admitted lift: %v", from)
	}
	// The refused lift never reached the maker.
	if from := readFrom(t, maker); from.GetLiftRequested() == nil {
		t.Fatalf("maker: %v", from)
	}
}

func TestLiftAdmissionInventory(t *testing.T) {
	e := newAdmissionEnv(t)
	b := e.taker(1, lot*satsPerAtom)
	if _, err := e.s.store.Submit(e.offer); err != nil {
		t.Fatal(err)
	}
	e.refresh()
	e.call("POST", locksURL, b.notice, 200)
	e.refused("POST", admissionURL, e.request(b, lot), 403, griefing.ErrInventory)

	for name, change := range map[string]func(*griefing.InventoryProof){
		"amount":          func(p *griefing.InventoryProof) { p.Amount++ },
		"asset":           func(p *griefing.InventoryProof) { p.Asset[0]++ },
		"unknown coin":    func(p *griefing.InventoryProof) { p.Outpoint.Vout++ },
		"other chain":     func(p *griefing.InventoryProof) { p.BlockHash[0]++ },
		"maker signature": func(p *griefing.InventoryProof) { p.Proof[0] ^= 1 },
		"coin signature":  func(p *griefing.InventoryProof) { p.Proof[len(p.Proof)-1] ^= 1 },
		"no proof":        func(p *griefing.InventoryProof) { p.Proof = []byte{} },
		"stolen coin": func(p *griefing.InventoryProof) {
			thief := key(t)
			p.Maker = relayPub(thief)
			sig := relaySign(t, thief, p.Digest())
			copy(p.Proof, sig[:])
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := e.proofs[0]
			p.Proof = bytes.Clone(p.Proof)
			change(&p)
			e.refused("POST", inventoryURL, p, 403, griefing.ErrInventory)
		})
	}

	e.call("POST", inventoryURL, e.proofs[0], 200)
	// 6000 proven atoms allow 300 in one swap.
	e.refused("POST", admissionURL, e.request(b, lot), 429, griefing.ErrCapacity)
	e.call("POST", inventoryURL, e.proofs[1], 200)
	e.call("POST", admissionURL, e.request(b, lot), 200)

	// The lift checks again: here the maker has spent its coins.
	coins := e.view.Admission.Coins
	e.view.Admission.Coins = nil
	e.refresh()
	if got := e.call("GET", inventoryURL, nil, 200); got != `{"inventory":[]}` {
		t.Fatalf("spent inventory: %s", got)
	}
	if got := e.lift(b, lot, 409); !strings.Contains(got, griefing.ErrInventory.Error()) {
		t.Fatalf("lift of spent inventory: %s", got)
	}
	// And a proof too old for the tip is no longer one.
	e.view.Admission.Coins = coins
	e.view.Admission.SequentiaHeight = 1006
	e.refresh()
	e.refused("POST", inventoryURL, e.proofs[0], 403, griefing.ErrInventory)
}

func TestLiftAdmissionRefusals(t *testing.T) {
	e := newAdmissionEnv(t)
	good, cheap, other := e.taker(1, lot*satsPerAtom), e.taker(2, lot*satsPerAtom-1), e.taker(3, lot*satsPerAtom)
	other.notice.Maker = relayPub(key(t))
	other.sign(t)
	e.view.Evidence[2].Terms = other.notice.LockTerms
	e.start()

	bad := good.notice
	bad.Signature = bip322Sign(t, key(t), bad.Digest())
	e.refused("POST", locksURL, bad, 400, griefing.ErrSignature)
	for _, b := range []*taker{good, cheap, other} {
		e.call("POST", locksURL, b.notice, 200)
	}
	e.refused("POST", locksURL, good.notice, 409, griefing.ErrLocked)
	e.refused("POST", admissionURL, e.request(cheap, lot), 403, griefing.ErrFunding)
	e.refused("POST", admissionURL, e.request(other, lot), 403, griefing.ErrNotice)

	// Another taker cannot use a public notice, or change a signed request.
	stolen := e.request(&taker{k: key(t), session: other.session, notice: good.notice}, lot)
	e.refused("POST", admissionURL, stolen, 403, griefing.ErrSignature)
	changed := e.request(good, lot)
	changed.TakerSessionPubkey = other.session
	e.refused("POST", admissionURL, changed, 403, griefing.ErrSignature)

	e.refused("POST", admissionURL, e.request(good, 0), 404, errNoOffer)
	e.refused("POST", admissionURL, e.request(good, 10001), 404, errNoOffer)
	e.call("POST", admissionURL, []byte(`{"offer_id":"sell","unknown":1}`), 400)
	e.call("GET", admissionURL, nil, 405)

	plain := mkSignedOffer(t, e.maker, "plain")
	if _, err := e.s.store.Submit(plain); err != nil {
		t.Fatal(err)
	}
	r := e.request(good, 1)
	r.OfferID = "plain"
	e.refused("POST", admissionURL, r, 400, errNotGated)

	// Spent funding, an expired notice and an expired view all refuse.
	e.call("POST", admissionURL, e.request(good, lot), 200)
	e.view.Evidence[0].Unspent = false
	e.refresh()
	if got := e.lift(good, lot, 409); !strings.Contains(got, griefing.ErrFunding.Error()) {
		t.Fatalf("spent funding: %s", got)
	}
	e.view.Evidence[0].Unspent = true
	e.view.Height = good.notice.Deadline + griefing.LongstopBlocks
	e.refresh()
	e.refused("POST", admissionURL, e.request(good, lot), 403, griefing.ErrNotice)
	if got := e.lift(good, lot, 409); !strings.Contains(got, errNotAdmitted.Error()) {
		t.Fatalf("expired notice: %s", got)
	}
	e.now = int64(e.view.ExpiresAt)
	e.refused("POST", admissionURL, e.request(good, lot), 503, errViewUnavailable)
	e.refused("GET", inventoryURL, nil, 503, errViewUnavailable)
	if got := e.lift(good, lot, 409); !strings.Contains(got, errViewUnavailable.Error()) {
		t.Fatalf("expired view: %s", got)
	}
}

func TestLiftAdmissionAncestry(t *testing.T) {
	e := newAdmissionEnv(t)
	a := e.view.Admission
	filler := []*taker{e.taker(1, 5000), e.taker(2, 5000), e.taker(3, 5000)}
	deep, late := e.taker(4, 5000), e.taker(5, 5000)
	cancelled, locked, shallow := e.taker(6, 5000), e.taker(7, 5000), e.taker(8, 5000)
	link := func(b *taker, parents ...griefing.Outpoint) {
		for i := range a.Transactions {
			if a.Transactions[i].TxID == b.notice.Bitcoin.TxID {
				a.Transactions[i].Inputs = parents
			}
		}
	}
	// 30 transactions behind each of the two deep coins, clean as far as they go.
	parent := func(i byte) griefing.Outpoint { return griefing.Outpoint{TxID: [32]byte{0xdd, i}} }
	for i := byte(0); i < 30; i++ {
		tx := ConfirmedTx{TxID: parent(i).TxID, Height: 90}
		if i < 29 {
			tx.Inputs = []griefing.Outpoint{parent(i + 1)}
		}
		a.Transactions = append(a.Transactions, tx)
	}
	link(deep, parent(0))
	link(late, parent(0))
	unpaid, open := griefing.Outpoint{TxID: [32]byte{0xee, 1}}, griefing.Outpoint{TxID: [32]byte{0xee, 2}}
	link(cancelled, unpaid)
	link(locked, open)
	a.Transactions = append(a.Transactions, ConfirmedTx{TxID: unpaid.TxID, Height: 80})
	a.Restrictions = []griefing.Restriction{
		{Outpoint: unpaid, Height: 80, CancelTime: relayTime - griefing.CooldownSeconds + 1},
		{Outpoint: open, Height: 81},
		{Outpoint: shallow.notice.Bitcoin, Height: 100}, // the view may list its own lock
	}
	e.start()
	for _, b := range []*taker{cancelled, locked} {
		e.call("POST", locksURL, b.notice, 200)
	}
	e.refused("POST", admissionURL, e.request(cancelled, lot), 403, errors.New(string(griefing.UnpaidCancel)))
	e.refused("POST", admissionURL, e.request(locked, lot), 403, errors.New(string(griefing.OpenLock)))
	e.admitted(shallow)

	// A trace over 25 transactions is let through until the maker is in surge.
	e.admitted(deep)
	e.admitted(filler[:2]...)
	e.call("POST", locksURL, late.notice, 200)
	e.refused("POST", admissionURL, e.request(late, lot), 403, errors.New(string(griefing.LimitSurge)))

	// The cooldown of an unpaid cancel ends after 24 hours.
	e.now++
	e.closeLock(shallow, false)
	e.closeLock(filler[0], false)
	e.call("POST", admissionURL, e.request(cancelled, lot), 200)
}

func TestLiftAdmissionSurgeTokens(t *testing.T) {
	e := newAdmissionEnv(t)
	var b []*taker
	for i := byte(1); i <= 8; i++ {
		b = append(b, e.taker(i, lot*satsPerAtom))
	}
	large := e.taker(9, 6000)
	e.start()
	e.admitted(b[:4]...) // 2000 of 10000 atoms unpaid: surge, and the free tranche is full
	for _, next := range append(b[4:], large) {
		e.call("POST", locksURL, next.notice, 200)
	}
	e.refused("POST", admissionURL, e.request(b[4], lot), 403, errTokenNeeded)

	// An open or refunded lock earns nothing. A paid one earns one token.
	blind := e.blind(2)
	e.refused("POST", tokensURL, e.tokenRequest(b[0], blind), 409, griefing.ErrCompletion)
	e.closeLock(b[1], false)
	e.refused("POST", tokensURL, e.tokenRequest(b[1], blind), 409, griefing.ErrCompletion)
	e.closeLock(b[0], true)
	forged := e.tokenRequest(b[0], blind)
	forged.Signature = bip322Sign(t, key(t), tokenDigest(relayGenesis, &forged))
	e.refused("POST", tokensURL, forged, 403, griefing.ErrSignature)
	e.refused("POST", tokensURL, e.tokenRequest(b[0], e.blind(3)), 409, errTokenClass)
	tooBig := *blind
	tooBig.blinded = bytes.Repeat([]byte{0xff}, blind.keyBytes)
	e.refused("POST", tokensURL, e.tokenRequest(b[0], &tooBig), 400, errBlinded)
	old := *blind
	old.class.Window--
	e.refused("POST", tokensURL, e.tokenRequest(b[0], &old), 409, errTokenClass)
	token := e.token(b[0], 2)
	e.refused("POST", tokensURL, e.tokenRequest(b[0], e.blind(2)), 409, griefing.ErrCompletion)
	e.refresh() // the closure is still in the view
	e.refused("POST", tokensURL, e.tokenRequest(b[0], e.blind(2)), 409, griefing.ErrCompletion)

	// The two closed locks freed 1000 atoms, so two takers need no token.
	e.call("POST", admissionURL, e.request(b[4], lot), 200)
	e.call("POST", admissionURL, e.request(b[5], lot), 200)
	with := func(next *taker, token griefing.Token) admissionRequest {
		r := e.request(next, lot)
		r.Token = &token
		return r
	}
	e.refused("POST", admissionURL, e.request(b[6], lot), 403, errTokenNeeded)
	forgedToken := *token
	forgedToken.Serial[0] ^= 1
	e.refused("POST", admissionURL, with(b[6], forgedToken), 403, griefing.ErrToken)
	e.refused("POST", admissionURL, with(large, *token), 403, griefing.ErrToken) // a larger tier
	late := e.now + 7200
	e.now, late = late, e.now
	e.refused("POST", admissionURL, with(b[6], *token), 403, griefing.ErrToken) // expired
	// The ledger's clock never goes back, so the same token stays refused.
	e.now = late
	e.refused("POST", admissionURL, with(b[6], *token), 503, griefing.ErrClock)
}

func TestLiftAdmissionTokenReplay(t *testing.T) {
	e := newAdmissionEnv(t)
	var b []*taker
	for i := byte(1); i <= 7; i++ {
		b = append(b, e.taker(i, lot*satsPerAtom))
	}
	e.start()
	e.admitted(b[:4]...)
	e.closeLock(b[0], true)
	token := e.token(b[0], 2)
	e.admitted(b[4])
	e.call("POST", locksURL, b[5].notice, 200)
	e.call("POST", locksURL, b[6].notice, 200)
	r := e.request(b[5], lot)
	r.Token = token
	var admitted struct {
		Spread uint64 `json:"spread_bps"`
		Surge  bool
	}
	// 2000 of the 3000 atoms the curve allows: 10 + 90 * (2/3)^2.
	if err := json.Unmarshal([]byte(e.call("POST", admissionURL, r, 200)), &admitted); err != nil ||
		admitted.Spread != 50 || !admitted.Surge {
		t.Fatalf("surge quote: %+v %v", admitted, err)
	}
	e.lift(b[5], lot, 200)
	r = e.request(b[6], lot)
	r.Token = token
	e.refused("POST", admissionURL, r, 409, griefing.ErrReplay)
}

func TestLiftAdmissionDisabled(t *testing.T) {
	e := newAdmissionEnv(t)
	b := e.taker(1, lot*satsPerAtom)
	// Without a policy the admission data is not read, so a bad one does no harm.
	e.view.Admission.Coins = append(e.view.Admission.Coins, e.view.Admission.Coins[0])
	e.s = relayServer(t, &e.view)
	e.h = e.s.Handler()
	if _, err := e.s.store.Submit(e.offer); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{inventoryURL, admissionURL, tokensURL} {
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, httptest.NewRequest("POST", path, strings.NewReader("{}")))
		if w.Code != 404 {
			t.Errorf("%s got %d, want 404", path, w.Code)
		}
	}
	e.lift(b, lot, 200)
}

func TestLiftAdmissionFailsClosed(t *testing.T) {
	e := newAdmissionEnv(t)
	b := e.taker(1, lot*satsPerAtom)
	if _, err := e.s.store.Submit(e.offer); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.openLift(e.startLift(b, lot)); !errors.Is(err, errViewUnavailable) {
		t.Fatalf("lift without a view: %v", err)
	}
	data := e.view.Admission
	for _, bad := range []*AdmissionView{nil, {}} {
		e.view.Admission = bad
		if err := e.s.SetRelayView(e.view); !errors.Is(err, errAdmissionView) {
			t.Fatalf("first view with admission %v: %v", bad, err)
		}
	}
	// A later view may lose its admission data. Lifts are then refused.
	e.view.Admission = data
	e.refresh()
	e.view.Admission = nil
	e.refresh()
	e.refused("POST", admissionURL, e.request(b, lot), 503, errViewUnavailable)
	// Same-chain offers are not covered and lift as before.
	plain := mkSignedOffer(t, e.maker, "plain")
	if _, err := e.s.store.Submit(plain); err != nil {
		t.Fatal(err)
	}
	body, err := protojson.Marshal(&seqobv1.StartLift{OfferId: "plain", MakerPubkey: plain.MakerPubkey, TakeAmount: 1})
	if err != nil {
		t.Fatal(err)
	}
	e.call("POST", liftURL, body, 200)

	data.Coins = append(data.Coins, data.Coins[0])
	e.view.Admission = data
	if err := e.s.SetRelayView(e.view); !errors.Is(err, errAdmissionView) {
		t.Fatalf("duplicate coin: %v", err)
	}
	if err := e.s.SetLiftPolicy(liftPolicy()); !errors.Is(err, errLiftPolicy) {
		t.Fatalf("second policy: %v", err)
	}
	for name, change := range map[string]func(*LiftPolicy){
		"curve":     func(p *LiftPolicy) { p.Curve.AggregateBPS = 0 },
		"scheme":    func(p *LiftPolicy) { p.Tokens.Scheme = griefing.BlindBLS },
		"quota":     func(p *LiftPolicy) { p.Tokens.IssuePerEpoch = 0 },
		"age":       func(p *LiftPolicy) { p.InventoryMaxAge = 0 },
		"no tiers":  func(p *LiftPolicy) { p.TierSats = nil },
		"unordered": func(p *LiftPolicy) { p.TierSats = []uint64{2, 2} },
	} {
		p := liftPolicy()
		change(&p)
		if err := relayServer(t, nil).SetLiftPolicy(p); !errors.Is(err, errLiftPolicy) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLiftAdmissionConcurrent(t *testing.T) {
	e := newAdmissionEnv(t)
	b := e.taker(1, lot*satsPerAtom)
	e.start()
	e.call("POST", locksURL, b.notice, 200)
	body, err := json.Marshal(e.request(b, lot))
	if err != nil {
		t.Fatal(err)
	}
	codes := make(chan int)
	for i := 0; i < 8; i++ {
		go func() {
			w := httptest.NewRecorder()
			e.h.ServeHTTP(w, httptest.NewRequest("POST", admissionURL, bytes.NewReader(body)))
			codes <- w.Code
		}()
	}
	e.refresh()
	got := make(map[int]int)
	for i := 0; i < 8; i++ {
		got[<-codes]++
	}
	if got[200] != 1 || got[409] != 7 {
		t.Fatalf("one notice admitted: %v", got)
	}
}
