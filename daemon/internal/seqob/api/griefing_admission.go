package api

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"slices"
	"sort"
	"sync"

	"github.com/btcsuite/btcd/btcec/v2"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/client"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offerstore"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/session"
	"github.com/aejkcs50/seqdex/daemon/pkg/griefing"
)

// Lift admission applies pkg/griefing to lifts in which the taker pays on-chain
// bitcoin for an asset a maker holds on the chain. It is off without a LiftPolicy.
//
// The maker posts inventory proofs to /v1/inventory. The taker posts its
// outpoint-lock notice to /v1/locks, then asks /v1/lift/admission to admit one
// lift against that notice. StartLift, over REST or WebSocket, opens a session
// only for an admitted lift, so neither message changes. A buyer whose lock was
// paid can have one surge token signed blind at /v1/surge-tokens.
//
// LiftPolicy.StatePath names the file that keeps admitted lifts, completions, the
// token ledger and the token keys across a restart (see griefing_state.go).

// LiftPolicy is set by the operator of the relay.
type LiftPolicy struct {
	Curve  griefing.Curve       `json:"curve"`
	Tokens griefing.TokenPolicy `json:"tokens"`
	// TierSats holds the largest price of each token tier, in rising order.
	// A swap above the last one neither earns nor spends a token.
	TierSats []uint64 `json:"tier_sats"`
	// InventoryMaxAge is in Sequentia blocks.
	InventoryMaxAge uint32 `json:"inventory_max_age"`
	// StatePath is a file in an existing directory. Without one, a restart forgets
	// open exposure and the token epoch, so cmd/seqobd requires it.
	StatePath string `json:"state_path"`
}

// AdmissionView is the part of RelayView that lift admission needs. Hashes and
// asset IDs are in wire order.
type AdmissionView struct {
	SequentiaHeight uint32                 `json:"sequentia_height"`
	Blocks          []BlockRef             `json:"blocks"` // active chain, within InventoryMaxAge
	Coins           []InventoryCoin        `json:"coins"`
	Restrictions    []griefing.Restriction `json:"restrictions"`
	Transactions    []ConfirmedTx          `json:"transactions"` // ancestry of the funding coins
	Closures        []LockClosure          `json:"closures"`
}

// BlockRef names a Sequentia block on the active chain.
type BlockRef struct {
	Height uint32   `json:"height"`
	Hash   [32]byte `json:"hash"`
}

// InventoryCoin is an unspent Sequentia output with an explicit asset and amount.
type InventoryCoin struct {
	Outpoint    griefing.Outpoint `json:"outpoint"`
	Asset       [32]byte          `json:"asset"`
	Amount      uint64            `json:"amount"`
	Height      uint32            `json:"height"` // of its block
	OwnerScript []byte            `json:"owner_script"`
}

// ConfirmedTx is a Bitcoin transaction with all of its inputs.
type ConfirmedTx struct {
	TxID   [32]byte            `json:"txid"`
	Height uint32              `json:"height"`
	Inputs []griefing.Outpoint `json:"inputs"`
}

// LockClosure reports a payment or refund that is buried deep enough for the
// operator to treat it as final. Keep it in the view until the lock expires.
type LockClosure struct {
	Terms     griefing.LockTerms `json:"terms"`
	Confirmed uint32             `json:"confirmed"` // Bitcoin height
	Paid      bool               `json:"paid"`
}

var (
	errLiftPolicy    = errors.New("invalid lift policy")
	errAdmissionView = errors.New("invalid admission view")
	errNoOffer       = errors.New("offer not found or too small")
	errNotGated      = errors.New("this offer needs no lift admission")
	errNotAdmitted   = errors.New("lift not admitted: post to /v1/lift/admission first")
	errAdmitted      = errors.New("lock notice or lift already used for an admission")
	errTokenNeeded   = errors.New("surge completion token required")
	errTokenClass    = errors.New("token class is not the current one for this swap")
	errBlinded       = errors.New("invalid blinded message")
	errAncestry      = errors.New("bitcoin funding refused")
	errTake          = errors.New("take_amount is not one this offer allows")
	errSessionKey    = errors.New("taker_session_pubkey is not a compressed public key")
	errOfferChanged  = errors.New("offer changed since the lift was admitted")
	errSigning       = errors.New("blind signing failed")
	errInFlight      = errors.New("a token is already being signed for this completion")
)

const (
	maxTokenTiers   = 16
	makerProofBytes = 64
	tokenKeyBits    = 2048
	tokenSaltBytes  = 48
)

type admissionState struct {
	height       uint32
	blocks       map[uint32][32]byte
	coins        map[griefing.Outpoint]InventoryCoin
	restrictions []griefing.Restriction
	graph        griefing.Graph
	closures     []LockClosure
}

func parseAdmissionView(v *AdmissionView, now int64) (*admissionState, error) {
	if v == nil {
		return nil, nil
	}
	if v.SequentiaHeight == 0 {
		return nil, fmt.Errorf("%w: no Sequentia height", errAdmissionView)
	}
	a := &admissionState{
		height: v.SequentiaHeight, blocks: make(map[uint32][32]byte),
		coins: make(map[griefing.Outpoint]InventoryCoin), graph: make(griefing.Graph),
		restrictions: slices.Clone(v.Restrictions), closures: slices.Clone(v.Closures),
	}
	for _, b := range v.Blocks {
		if _, dup := a.blocks[b.Height]; dup {
			return nil, fmt.Errorf("%w: duplicate block height", errAdmissionView)
		}
		a.blocks[b.Height] = b.Hash
	}
	for _, c := range v.Coins {
		if _, dup := a.coins[c.Outpoint]; dup {
			return nil, fmt.Errorf("%w: duplicate coin", errAdmissionView)
		}
		c.OwnerScript = bytes.Clone(c.OwnerScript)
		a.coins[c.Outpoint] = c
	}
	for _, tx := range v.Transactions {
		if _, dup := a.graph[tx.TxID]; dup {
			return nil, fmt.Errorf("%w: duplicate transaction", errAdmissionView)
		}
		a.graph[tx.TxID] = griefing.Transaction{Height: tx.Height, Inputs: slices.Clone(tx.Inputs)}
	}
	if _, err := griefing.NewTraceSet(a.restrictions, now); err != nil {
		return nil, fmt.Errorf("%w: %v", errAdmissionView, err)
	}
	return a, nil
}

// liftKey identifies a lift by what StartLift carries.
type liftKey struct {
	offerID, maker, session string
	amount                  uint64
}

// liftGrant is one admitted lift. Its lock is unpaid exposure of the maker until
// it closes or expires, whether or not the lift was opened.
type liftGrant struct {
	key       liftKey
	offerHash [32]byte // the signed offer it was admitted against
	asset     [32]byte
	notice    griefing.LockNotice
	evidence  griefing.LockEvidence // at admission
	height    uint32                // Bitcoin height at admission
	opened    bool
}

type completion struct {
	at      int64 // when this relay learned of the payment
	tier    uint64
	owner   []byte
	signing bool // reserved by a request that is being signed
}

// liftAdmission is guarded by perpRelay.mu, except for keys.
type liftAdmission struct {
	policy    LiftPolicy
	ledger    *griefing.TokenLedger
	keys      *tokenKeys
	view      *admissionState // nil until a view carries one
	proofs    map[griefing.Outpoint]griefing.InventoryProof
	grants    map[[32]byte]*liftGrant // by lock digest
	lifts     map[liftKey]*liftGrant
	completed map[[32]byte]*completion // by lock digest, until credited
	unsaved   bool                     // the state file is behind, or its directory is not synced
	syncDir   func(string) error       // syncDir, except in tests
	log       *log.Logger
}

// SetLiftPolicy turns lift admission on. Call it before SetRelayView and Handler.
// Lifts it covers are refused until a view with an AdmissionView is set.
func (s *Server) SetLiftPolicy(policy LiftPolicy) error {
	if _, err := policy.Curve.Price(1, 0, 0); err != nil {
		return fmt.Errorf("%w: %v", errLiftPolicy, err)
	}
	if policy.Tokens.Scheme != griefing.BlindRSA || policy.InventoryMaxAge == 0 ||
		len(policy.TierSats) == 0 || len(policy.TierSats) > maxTokenTiers || policy.TierSats[0] == 0 {
		return errLiftPolicy
	}
	for i := 1; i < len(policy.TierSats); i++ {
		if policy.TierSats[i] <= policy.TierSats[i-1] {
			return errLiftPolicy
		}
	}
	policy.TierSats = slices.Clone(policy.TierSats)
	keys := &tokenKeys{policy: policy.Tokens, keys: make(map[griefing.TokenClass]*tokenKey)}
	ledger, err := griefing.NewTokenLedger(policy.Tokens, keys.verify)
	if err != nil {
		return fmt.Errorf("%w: %v", errLiftPolicy, err)
	}
	p := &s.relay
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.admission != nil || p.expires != 0 {
		return fmt.Errorf("%w: set it once, before the relay view", errLiftPolicy)
	}
	a := &liftAdmission{
		policy: policy, ledger: ledger, keys: keys, syncDir: syncDir, log: s.log,
		proofs:    make(map[griefing.Outpoint]griefing.InventoryProof),
		grants:    make(map[[32]byte]*liftGrant),
		lifts:     make(map[liftKey]*liftGrant),
		completed: make(map[[32]byte]*completion),
	}
	if err := a.load(p, s.now().Unix()); err != nil {
		return fmt.Errorf("lift state %s: %w", policy.StatePath, err)
	}
	// Writing it now finds an unusable path before any lift depends on it.
	if _, err := a.save(p); err != nil {
		return err
	}
	p.admission = a
	s.sessions.SetAdmit(s.openAdmittedLift)
	return nil
}

func (s *Server) registerLiftAdmission(mux *http.ServeMux) {
	mux.HandleFunc("/v1/inventory", s.handleInventory)
	mux.HandleFunc("/v1/lift/admission", s.handleLiftAdmission)
	mux.HandleFunc("/v1/surge-tokens", s.handleSurgeTokens)
}

// update takes over a new view. The caller holds p.mu and has set p.height and
// pruned p.locks at that height. On an error the view is in use, and the next one
// saves the state file again.
func (a *liftAdmission) update(p *perpRelay, view *admissionState, now int64) error {
	if a == nil {
		return nil
	}
	a.view = view
	changed := a.unsaved
	if view != nil {
		for _, c := range view.closures {
			// Closures stay in the view, so most of them were released before.
			if p.locks.Release(c.Terms, c.Confirmed, p.height) != nil {
				continue
			}
			delete(p.notices, c.Terms.Bitcoin)
			digest := c.Terms.Digest()
			if g := a.grants[digest]; g != nil && c.Paid {
				a.completed[digest] = &completion{at: now, tier: a.tier(g.evidence.PriceSat), owner: g.evidence.OwnerScript}
			}
		}
		for out, proof := range a.proofs {
			if !a.proven(proof, false) {
				delete(a.proofs, out)
			}
		}
	}
	for digest, g := range a.grants {
		if n, ok := p.notices[g.notice.Bitcoin]; !ok || n.LockTerms != g.notice.LockTerms {
			delete(a.grants, digest)
			delete(a.lifts, g.key)
			changed = true
		}
	}
	for digest, c := range a.completed {
		if c.at/a.policy.Tokens.EpochSeconds != now/a.policy.Tokens.EpochSeconds {
			delete(a.completed, digest)
			changed = true
		}
	}
	// On ErrClock the serials are only kept for longer.
	_ = a.ledger.Prune(now)
	if changed {
		_, err := a.save(p)
		return err
	}
	return nil
}

// tier is the bucket of a price, or zero above the last one.
func (a *liftAdmission) tier(priceSat uint64) uint64 {
	for i, limit := range a.policy.TierSats {
		if priceSat <= limit {
			return uint64(i + 1)
		}
	}
	return 0
}

// proven checks a proof against the current view. Proof is the maker's BIP-340
// signature of the digest, then the coin owner's BIP-322 witness for it.
func (a *liftAdmission) proven(p griefing.InventoryProof, signatures bool) bool {
	return p.Verify(a.view.height, a.policy.InventoryMaxAge, 1, func(p griefing.InventoryProof, digest [32]byte) bool {
		hash, ok := a.view.blocks[p.Height]
		coin, found := a.view.coins[p.Outpoint]
		if !ok || hash != p.BlockHash || !found || coin.Asset != p.Asset || coin.Amount != p.Amount ||
			coin.Height == 0 || coin.Height > p.Height || len(p.Proof) <= makerProofBytes {
			return false
		}
		return !signatures || verifySchnorr(p.Maker, digest, [64]byte(p.Proof[:makerProofBytes])) &&
			verifyBIP322(coin.OwnerScript, digest, p.Proof[makerProofBytes:])
	}) == nil
}

func addSaturating(a, b uint64) uint64 {
	if a+b < a {
		return ^uint64(0)
	}
	return a + b
}

// quote prices a lift against the maker's proven coins and its other open locks.
// Coins already moved into a lock leave the proofs, which only lowers the limits.
func (a *liftAdmission) quote(g *liftGrant) (griefing.Quote, error) {
	var inventory, unpaid uint64
	for _, proof := range a.proofs {
		if proof.Maker == g.notice.Maker && proof.Asset == g.asset {
			inventory = addSaturating(inventory, proof.Amount)
		}
	}
	if inventory == 0 {
		return griefing.Quote{}, griefing.ErrInventory
	}
	for _, o := range a.grants {
		if o != g && o.notice.Maker == g.notice.Maker && o.asset == g.asset {
			unpaid = addSaturating(unpaid, o.key.amount)
		}
	}
	if unpaid > inventory {
		return griefing.Quote{}, griefing.ErrCapacity
	}
	return a.policy.Curve.Price(inventory, unpaid, g.key.amount)
}

// evaluate runs every check that depends on the current view, for a new
// admission and again when the lift opens. The caller holds p.mu.
func (a *liftAdmission) evaluate(p *perpRelay, g *liftGrant, now int64) (griefing.Quote, error) {
	n, ok := p.notices[g.notice.Bitcoin]
	if !ok || n.LockTerms != g.notice.LockTerms {
		return griefing.Quote{}, griefing.ErrNotice
	}
	quote, err := a.quote(g)
	if err != nil {
		return quote, err
	}
	// As in openLocks, an empty book applies the checks without the history.
	current, err := griefing.NewLockBook(maxLockTerm, func([]byte, [32]byte, []byte) bool { return true })
	if err != nil {
		return quote, err
	}
	e := p.evidence[g.notice.Bitcoin]
	e.Surge = e.Surge || quote.Surge
	if err := current.Register(n, e, p.height); err != nil {
		return quote, err
	}
	// The view may list this lock among the open ones. It does not bar itself.
	// Locks admitted here restrict descendants of their coins as well.
	var restrictions []griefing.Restriction
	open := map[griefing.Outpoint]bool{g.notice.Bitcoin: true}
	for _, r := range a.view.restrictions {
		if r.CancelTime == 0 {
			if open[r.Outpoint] {
				continue
			}
			open[r.Outpoint] = true
		}
		restrictions = append(restrictions, r)
	}
	for _, o := range a.grants {
		if !open[o.notice.Bitcoin] {
			restrictions = append(restrictions, griefing.Restriction{Outpoint: o.notice.Bitcoin, Height: o.evidence.Anchor})
		}
	}
	set, err := griefing.NewTraceSet(restrictions, now)
	if err != nil {
		return quote, err
	}
	if d := set.Check(g.notice.Bitcoin, e.Created, a.view.graph, e.Surge); !d.Accepted {
		return quote, fmt.Errorf("%w: %s", errAncestry, d.Reason)
	}
	return quote, nil
}

// paysBitcoin reports whether the taker pays on-chain bitcoin for an asset the
// maker holds on the chain. Offers with a Lightning leg are not covered.
func paysBitcoin(o *seqobv1.Offer) bool {
	return o.GetTradeDir() == seqobv1.TradeDir_TRADE_DIR_SELL &&
		offer.IsBTCSentinel(o.GetPair().GetQuoteAsset()) &&
		(o.GetCrossChain() != nil || offer.IsRestricted(o))
}

func (a *liftAdmission) ready(p *perpRelay, now int64) bool {
	return a.view != nil && p.height != 0 && p.expires > uint64(now)
}

// admissionRequest asks to admit one lift against a notice open at /v1/locks.
// Signature is the coin owner's BIP-322 witness for admissionDigest. Notices are
// public, so without it anyone could lift with another buyer's notice.
type admissionRequest struct {
	OfferID            string            `json:"offer_id"`
	MakerPubkey        string            `json:"maker_pubkey"`
	TakeAmount         uint64            `json:"take_amount"`
	TakerSessionPubkey []byte            `json:"taker_session_pubkey"`
	Bitcoin            griefing.Outpoint `json:"bitcoin"`
	Signature          []byte            `json:"signature"`
	Token              *griefing.Token   `json:"token,omitempty"`
}

// admissionDigest binds the lift to the network, the lock and the session key.
func admissionDigest(genesis, lock [32]byte, r *admissionRequest) [32]byte {
	b := append([]byte("SeqDEX/lift-admission/v1\x00"), genesis[:]...)
	b = append(b, lock[:]...)
	for _, field := range [][]byte{[]byte(r.OfferID), []byte(r.MakerPubkey), r.TakerSessionPubkey} {
		h := sha256.Sum256(field)
		b = append(b, h[:]...)
	}
	return sha256.Sum256(binary.LittleEndian.AppendUint64(b, r.TakeAmount))
}

// checkTake applies the offer's own size limits, as seqob-maker does. Both are
// relative to base_amount: an offer without allow_partial is taken whole.
func checkTake(o *seqobv1.Offer, take uint64) error {
	if take < o.GetMinFill() || !o.GetAllowPartial() && take != o.GetBaseAmount() {
		return errTake
	}
	return nil
}

// fundingSats is the least bitcoin price of a take, computed as the maker does.
func fundingSats(o *seqobv1.Offer, take uint64) uint64 {
	return client.ProportionalBtc(o.GetWantAmount(), take, o.GetBaseAmount())
}

func (s *Server) admitLift(r *admissionRequest) (griefing.Quote, error) {
	var none griefing.Quote
	entry, ok := s.store.Get(offerstore.Key{MakerPubkey: r.MakerPubkey, OfferID: r.OfferID})
	if !ok || r.TakeAmount == 0 || r.TakeAmount > entry.ActiveAmount {
		return none, errNoOffer
	}
	o := entry.Offer
	if !paysBitcoin(o) {
		return none, errNotGated
	}
	if err := checkTake(o, r.TakeAmount); err != nil {
		return none, err
	}
	// The maker derives the session cipher from this key (NewMakerCrypterFromLift).
	if _, err := btcec.ParsePubKey(r.TakerSessionPubkey); err != nil ||
		len(r.TakerSessionPubkey) != btcec.PubKeyBytesLenCompressed {
		return none, errSessionKey
	}
	offerHash, err := offer.OfferHash(o)
	if err != nil {
		return none, err
	}
	asset, err := hex.DecodeString(o.GetPair().GetBaseAsset())
	maker, makerErr := hex.DecodeString(r.MakerPubkey)
	if err != nil || makerErr != nil || len(asset) != 32 || len(maker) != 33 {
		return none, errNoOffer
	}
	slices.Reverse(asset) // the offer has it in display order

	p := &s.relay
	p.mu.Lock()
	defer p.mu.Unlock()
	a, now := p.admission, s.now().Unix()
	if !a.ready(p, now) {
		return none, errViewUnavailable
	}
	n, ok := p.notices[r.Bitcoin]
	if !ok || !bytes.Equal(n.Maker[:], maker[1:]) {
		return none, griefing.ErrNotice
	}
	lock, e := n.Digest(), p.evidence[r.Bitcoin]
	g := &liftGrant{
		key:       liftKey{r.OfferID, r.MakerPubkey, string(r.TakerSessionPubkey), r.TakeAmount},
		offerHash: offerHash, asset: [32]byte(asset), notice: n, evidence: e, height: p.height,
	}
	if !verifyBIP322(e.OwnerScript, admissionDigest(p.genesis, lock, r), r.Signature) {
		return none, griefing.ErrSignature
	}
	if a.grants[lock] != nil || a.lifts[g.key] != nil {
		return none, errAdmitted
	}
	if e.PriceSat < fundingSats(o, r.TakeAmount) {
		return none, griefing.ErrFunding
	}
	quote, err := a.evaluate(p, g, now)
	if err != nil {
		return none, err
	}
	// Last, so that no other refusal costs the taker its token.
	var before *griefing.LedgerState
	if quote.TokenRequired {
		if r.Token == nil {
			return none, errTokenNeeded
		}
		ledger := a.ledger.Snapshot()
		before = &ledger
		if err := a.ledger.Redeem(*r.Token, a.tier(e.PriceSat), now); err != nil {
			return none, err
		}
	}
	a.grants[lock], a.lifts[g.key] = g, g
	if replaced, err := a.save(p); err != nil && !replaced {
		delete(a.grants, lock)
		delete(a.lifts, g.key)
		if before != nil {
			err = errors.Join(err, a.ledger.Restore(*before))
		}
		return none, err
	}
	return quote, nil
}

// openAdmittedLift is the session router's check, run for REST and WebSocket.
func (s *Server) openAdmittedLift(req session.OpenReq) error {
	entry, ok := s.store.Get(offerstore.Key{MakerPubkey: req.MakerPubkey, OfferID: req.OfferID})
	if !ok {
		return errNoOffer
	}
	o := entry.Offer
	if !paysBitcoin(o) {
		return nil
	}
	offerHash, err := offer.OfferHash(o)
	if err != nil {
		return err
	}
	p := &s.relay
	p.mu.Lock()
	defer p.mu.Unlock()
	a, now := p.admission, s.now().Unix()
	if !a.ready(p, now) {
		return errViewUnavailable
	}
	g := a.lifts[liftKey{req.OfferID, req.MakerPubkey, string(req.TakerSessionPubkey), req.TakeAmount}]
	if g == nil {
		return errNotAdmitted
	}
	if g.opened {
		return errAdmitted
	}
	// The maker may have replaced the offer under the same ID.
	if offerHash != g.offerHash {
		return errOfferChanged
	}
	if err := checkTake(o, g.key.amount); err != nil {
		return err
	}
	if _, err := a.evaluate(p, g, now); err != nil {
		return err
	}
	if p.evidence[g.notice.Bitcoin].PriceSat < fundingSats(o, g.key.amount) {
		return griefing.ErrFunding
	}
	g.opened = true
	if replaced, err := a.save(p); err != nil && !replaced {
		g.opened = false
		return err
	}
	return nil
}

func admissionError(w http.ResponseWriter, err error) {
	code := http.StatusForbidden
	switch {
	case errors.Is(err, errViewUnavailable), errors.Is(err, griefing.ErrClock), errors.Is(err, errLiftState):
		code = http.StatusServiceUnavailable
	case errors.Is(err, errSigning):
		code = http.StatusInternalServerError
	case errors.Is(err, errNoOffer):
		code = http.StatusNotFound
	case errors.Is(err, errNotGated), errors.Is(err, errBlinded),
		errors.Is(err, errTake), errors.Is(err, errSessionKey):
		code = http.StatusBadRequest
	case errors.Is(err, errAdmitted), errors.Is(err, griefing.ErrReplay),
		errors.Is(err, griefing.ErrCompletion), errors.Is(err, errTokenClass), errors.Is(err, errInFlight):
		code = http.StatusConflict
	case errors.Is(err, griefing.ErrCapacity), errors.Is(err, griefing.ErrQuota):
		code = http.StatusTooManyRequests
	}
	httpErr(w, code, err.Error())
}

func (s *Server) handleLiftAdmission(w http.ResponseWriter, r *http.Request) {
	var req admissionRequest
	if !s.relayPost(w, r, &req, "POST") {
		return
	}
	quote, err := s.admitLift(&req)
	if err != nil {
		admissionError(w, err)
		return
	}
	// The spread is advice to both sides. The offer's signed price stands.
	writeJSON(w, map[string]interface{}{"admitted": true, "spread_bps": quote.SpreadBPS, "surge": quote.Surge})
}

func (p *perpRelay) registerInventory(proof griefing.InventoryProof, now int64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	a := p.admission
	if !a.ready(p, now) {
		return errViewUnavailable
	}
	if proof.Height < a.proofs[proof.Outpoint].Height || !a.proven(proof, true) {
		return griefing.ErrInventory
	}
	a.proofs[proof.Outpoint] = proof
	return nil
}

func (p *perpRelay) inventory(now int64) ([]griefing.InventoryProof, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.admission.ready(p, now) {
		return nil, errViewUnavailable
	}
	out := make([]griefing.InventoryProof, 0, len(p.admission.proofs))
	for _, proof := range p.admission.proofs {
		out = append(out, proof)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].Outpoint, out[j].Outpoint
		if a.TxID != b.TxID {
			return bytes.Compare(a.TxID[:], b.TxID[:]) < 0
		}
		return a.Vout < b.Vout
	})
	return out, nil
}

func (s *Server) handleInventory(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		proofs, err := s.relay.inventory(s.now().Unix())
		if err != nil {
			admissionError(w, err)
			return
		}
		writeJSON(w, map[string]interface{}{"inventory": proofs})
		return
	}
	var proof griefing.InventoryProof
	if !s.relayPost(w, r, &proof, "GET, POST") {
		return
	}
	if err := s.relay.registerInventory(proof, s.now().Unix()); err != nil {
		admissionError(w, err)
		return
	}
	writeJSON(w, proof)
}

// tokenRequest asks for a blind signature for the payment of Lock, the digest of
// its LockTerms. Blinded is the RFC 9474 blinded message under the key of Class.
// Signature is the coin owner's BIP-322 witness for tokenDigest.
type tokenRequest struct {
	Lock      [32]byte            `json:"lock"`
	Class     griefing.TokenClass `json:"class"`
	Blinded   []byte              `json:"blinded"`
	Signature []byte              `json:"signature"`
}

func tokenDigest(genesis [32]byte, r *tokenRequest) [32]byte {
	b := append([]byte("SeqDEX/surge-token/v1\x00"), genesis[:]...)
	b = append(b, r.Lock[:]...)
	for _, n := range []uint64{uint64(r.Class.Epoch), uint64(r.Class.Window), r.Class.Tier} {
		b = binary.LittleEndian.AppendUint64(b, n)
	}
	return sha256.Sum256(append(b, r.Blinded...))
}

// issueToken spends the completion of a paid lock on one blind signature. The
// completion is only reserved while the key is used, so a failure leaves it to be
// tried again.
func (s *Server) issueToken(r *tokenRequest) ([]byte, error) {
	p := &s.relay
	now := s.now().Unix()
	a := p.admission
	// Only current classes have a key, so a stray class costs no key generation.
	if r.Class.Tier == 0 || r.Class.Tier > uint64(len(a.policy.TierSats)) || r.Class != a.keys.class(r.Class.Tier, now) {
		return nil, errTokenClass
	}
	key, err := s.tokenKey(r.Class, now)
	if err != nil {
		return nil, err
	}
	blinded := new(big.Int).SetBytes(r.Blinded)
	if len(r.Blinded) != key.Size() || blinded.Sign() == 0 || blinded.Cmp(key.N) >= 0 {
		return nil, errBlinded
	}
	c, err := p.reserveCompletion(r)
	if err != nil {
		return nil, err
	}
	defer p.releaseCompletion(c)
	sig, err := blindSign(key, blinded)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errSigning, err)
	}
	if err := s.creditToken(r, c); err != nil {
		return nil, err
	}
	return sig, nil
}

func (p *perpRelay) reserveCompletion(r *tokenRequest) (*completion, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.admission.completed[r.Lock]
	if c == nil {
		return nil, griefing.ErrCompletion
	}
	if !verifyBIP322(c.owner, tokenDigest(p.genesis, r), r.Signature) {
		return nil, griefing.ErrSignature
	}
	if c.tier != r.Class.Tier {
		return nil, errTokenClass
	}
	if c.signing {
		return nil, errInFlight
	}
	c.signing = true
	return c, nil
}

func (p *perpRelay) releaseCompletion(c *completion) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c.signing = false
}

// creditToken commits a signed token. Key generation and signing take time, so the
// class and the completion may have expired since the request came in.
func (s *Server) creditToken(r *tokenRequest, c *completion) error {
	p := &s.relay
	p.mu.Lock()
	defer p.mu.Unlock()
	a, now := p.admission, s.now().Unix()
	if r.Class != a.keys.class(r.Class.Tier, now) {
		return errTokenClass
	}
	if a.completed[r.Lock] != c {
		return griefing.ErrCompletion
	}
	before := a.ledger.Snapshot()
	if _, err := a.ledger.Issue(r.Lock, c.at, c.tier, now); err != nil {
		return err
	}
	delete(a.completed, r.Lock)
	if replaced, err := a.save(p); err != nil && !replaced {
		a.completed[r.Lock] = c
		return errors.Join(err, a.ledger.Restore(before))
	}
	return nil
}

// tokenKey returns the key of a current class once the state file has it, so that
// no token is blinded for a key that a restart would lose.
func (s *Server) tokenKey(class griefing.TokenClass, now int64) (*rsa.PrivateKey, error) {
	p := &s.relay
	key, saved, err := p.admission.keys.get(class, now)
	if err != nil || saved {
		return key, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.admission.save(p); err != nil {
		return nil, err
	}
	return key, nil
}

func (s *Server) handleSurgeTokens(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		type publicKey struct {
			Class    griefing.TokenClass `json:"class"`
			MaxSats  uint64              `json:"max_sats"`
			Modulus  []byte              `json:"modulus"`
			Exponent int                 `json:"exponent"`
		}
		a, now := s.relay.admission, s.now().Unix()
		keys := make([]publicKey, len(a.policy.TierSats))
		for i, limit := range a.policy.TierSats {
			class := a.keys.class(uint64(i+1), now)
			key, err := s.tokenKey(class, now)
			if err != nil {
				code := http.StatusInternalServerError
				if errors.Is(err, errLiftState) {
					code = http.StatusServiceUnavailable
				}
				httpErr(w, code, err.Error())
				return
			}
			keys[i] = publicKey{class, limit, key.N.Bytes(), key.E}
		}
		writeJSON(w, map[string]interface{}{"scheme": a.policy.Tokens.Scheme, "keys": keys})
		return
	}
	var req tokenRequest
	if !s.relayPost(w, r, &req, "GET, POST") {
		return
	}
	sig, err := s.issueToken(&req)
	if err != nil {
		admissionError(w, err)
		return
	}
	writeJSON(w, map[string]interface{}{"class": req.Class, "blind_signature": sig})
}

// tokenKeys holds one RSA key per token class, made on first use and dropped with
// its class. They only sign tokens (RFC 9474, RSABSSA-SHA384-PSS-Deterministic).
type tokenKeys struct {
	policy griefing.TokenPolicy
	mu     sync.Mutex
	keys   map[griefing.TokenClass]*tokenKey
}

type tokenKey struct {
	once  sync.Once
	mu    sync.Mutex // guards the rest, so that verify never waits for generation
	key   *rsa.PrivateKey
	pkcs1 []byte
	saved bool // in the state file
	err   error
}

func (k *tokenKeys) class(tier uint64, now int64) griefing.TokenClass {
	return griefing.TokenClass{Epoch: now / k.policy.EpochSeconds, Window: now / k.policy.WindowSeconds, Tier: tier}
}

// get returns the key of a current class, and whether the state file has it.
func (k *tokenKeys) get(class griefing.TokenClass, now int64) (*rsa.PrivateKey, bool, error) {
	k.mu.Lock()
	for c := range k.keys {
		if now-c.Window*k.policy.WindowSeconds >= k.policy.TTLSeconds {
			delete(k.keys, c)
		}
	}
	entry := k.keys[class]
	if entry == nil {
		entry = new(tokenKey)
		k.keys[class] = entry
	}
	k.mu.Unlock()
	entry.once.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, tokenKeyBits)
		var pkcs1 []byte
		if err == nil {
			pkcs1 = x509.MarshalPKCS1PrivateKey(key)
		}
		entry.mu.Lock()
		entry.key, entry.pkcs1, entry.err = key, pkcs1, err
		entry.mu.Unlock()
	})
	entry.mu.Lock()
	defer entry.mu.Unlock()
	return entry.key, entry.saved, entry.err
}

// verify is the ledger's griefing.BlindVerifier. The message is the serial hash.
func (k *tokenKeys) verify(_ griefing.BlindScheme, class griefing.TokenClass, serial [32]byte, sig []byte) bool {
	k.mu.Lock()
	entry := k.keys[class]
	k.mu.Unlock()
	if entry == nil {
		return false
	}
	entry.mu.Lock()
	key := entry.key
	entry.mu.Unlock()
	if key == nil {
		return false
	}
	hash := sha512.Sum384(serial[:])
	return rsa.VerifyPSS(&key.PublicKey, crypto.SHA384, hash[:], sig, &rsa.PSSOptions{SaltLength: tokenSaltBytes}) == nil
}

// blindSign is BlindSign of RFC 9474. big.Int is not constant time, so the
// exponentiation runs on a value the requester does not know.
func blindSign(key *rsa.PrivateKey, blinded *big.Int) ([]byte, error) {
	e := big.NewInt(int64(key.E))
	var mask, unmask *big.Int
	for unmask == nil {
		var err error
		if mask, err = rand.Int(rand.Reader, key.N); err != nil {
			return nil, err
		}
		unmask = new(big.Int).ModInverse(mask, key.N)
	}
	s := new(big.Int).Exp(mask, e, key.N)
	s.Mul(s, blinded).Mod(s, key.N)
	s.Exp(s, key.D, key.N)
	s.Mul(s, unmask).Mod(s, key.N)
	if new(big.Int).Exp(s, e, key.N).Cmp(blinded) != 0 {
		return nil, errors.New("blind signature check failed")
	}
	return s.FillBytes(make([]byte, key.Size())), nil
}
