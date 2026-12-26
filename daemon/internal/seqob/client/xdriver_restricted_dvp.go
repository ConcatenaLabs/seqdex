package client

// A restricted asset for another asset over the relay courier: offer member
// 29 (RestrictedTerms) whose quote is an asset. One transaction moves both
// legs (delivery against payment); the asset's policy server checks it before
// anyone signs and broadcasts it once both have, so its signature never
// exists apart from a broadcast (pkg/restricted/dvp.go).
//
//	taker -> maker  dvp_request  its account, the amount
//	maker -> taker  dvp_coins    the coins the maker puts in, and its change script
//	taker -> maker  dvp_tx       the trade, built by the taker and checked at the policy server
//	maker -> taker  dvp_signed   the seller of the asset: its input and expiry signatures;
//	                             the payer: the trade with its own inputs signed
//	taker -> maker  dvp_done     the txid the policy server broadcast
//
// Each side runs the same check on the whole transaction before it signs
// anything (restricted.CheckTrade): no lock time and no relative lock, so no
// time-gated refund shares the trade; every input of its own one it offered;
// each output it counts its own and counted once; per asset, what it gives and
// gets as agreed; the fee at or above its floor; no input signalling
// replacement. A side's wallet signs only the inputs that spend the coins it
// offered (restricted.Node.SignOffered): a wallet that would sign any other
// input refuses the trade, because the wallet's list of its own coins is not
// complete enough to check against.
//
// The trade signals no replacement (restricted.Sequence): a reorg that
// un-mines it returns it to the mempool, and it is mined again as agreed.
// A trade is reported final only once its confirming block is certified and its
// Bitcoin anchor is buried to MinAnchorDepth. The seller's signatures carry an
// expiry the server enforces before it broadcasts. The payer's do not, so a
// payer whose trade is not mined in time — or disappears from both chain and
// mempool before finality — abandons it in the wallet and spends its coin home
// (falling back to any accepted fee asset); the trade can then never be mined
// once that respend is final. That spend is refused while the payer's own
// mempool holds the trade, which may then still be mined: the trade is reported
// pending (ErrDvPPending), never failed. So is a trade confirmed in a block
// that is not yet final, or broadcast and not yet contradicted by a spend of
// its inputs in a block.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

// ErrDvPPending: the trade was signed and broadcast and may still be mined.
var ErrDvPPending = errors.New("restricted trade pending")

// dvpFeeVBytes is the size a trade's fee is reckoned for.
const dvpFeeVBytes = 1200

// DefaultDvPAnchorDepth is the Bitcoin blocks that must bury a restricted
// trade's anchor (with its Sequentia block certified) before it is reported
// final. Matches watcher.DefaultFinalAnchorDepth.
const DefaultDvPAnchorDepth = 2

const (
	XcDvpRequest XcMsgType = "dvp_request"
	XcDvpCoins   XcMsgType = "dvp_coins"
	XcDvpTx      XcMsgType = "dvp_tx"
	XcDvpSigned  XcMsgType = "dvp_signed"
	XcDvpDone    XcMsgType = "dvp_done"
)

// RestrictedDvP is what either side of a delivery against payment needs.
type RestrictedDvP struct {
	Party    *restricted.Party // this side's account, key, node and wallet
	Crypter  *Crypter
	Value    uint64 // the restricted asset's atoms
	Price    uint64 // AssetB's atoms paid for Value
	AssetB   string // display hex
	FeeAsset string // display hex: the taker pays the fee in it
	RfaPerVb uint64
	// Expiry is how long the seller's signatures stay usable (default 5 min).
	Expiry time.Duration
	// Wait is how long the maker waits for the trade (or its respend) to be mined.
	Wait time.Duration
	// FinalityWait is how long the maker waits, once the trade (or its respend)
	// is confirmed in a block, for that block to be certified and its Bitcoin
	// anchor buried to MinAnchorDepth.
	FinalityWait time.Duration
	// MinAnchorDepth is the Bitcoin anchor burial depth required alongside
	// block certification before a trade (or its respend) is reported final
	// (default DefaultDvPAnchorDepth).
	MinAnchorDepth int64
	Timing         XcTiming
	Log            func(format string, args ...interface{})
	// SessionID identifies this lift in persisted state, when set.
	SessionID string
	// WalletName records which Sequentia wallet owns the paying coins so
	// ResumeRestrictedDvP refuses to reconcile against a different wallet.
	WalletName string
	// OnUpdateErr, when set, persists the maker's DvP state atomically BEFORE
	// sending XcDvpSigned and whenever state advances. If it returns an error
	// before sending XcDvpSigned, the maker refuses to send its signature and
	// releases its coin locks.
	OnUpdateErr func(*RestrictedDvPState) error
	// BeforeBroadcast, when set, runs on the taker just before it asks the
	// policy server to broadcast (tests hold a trade there).
	BeforeBroadcast func()
}

// RestrictedDvPState is the maker's persisted recovery state for one
// restricted asset-for-asset (DvP) lift. It is written atomically before the
// maker sends its signed DvP payment so a crash or restart during the wait can
// still settle or abandon and respend the paying coin(s) and release wallet
// locks only once finality is reached.
type RestrictedDvPState struct {
	SessionID         string                `json:"session_id,omitempty"`
	WalletName        string                `json:"wallet_name,omitempty"`
	WalletKnown       bool                  `json:"wallet_known,omitempty"`
	Role              string                `json:"role"` // "buyer" (paying maker) or "seller" (selling maker)
	Asset             string                `json:"asset"`
	AssetB            string                `json:"asset_b"`
	Value             uint64                `json:"value"`
	Price             uint64                `json:"price"`
	FeeAsset          string                `json:"fee_asset,omitempty"`
	RfaPerVb          uint64                `json:"rfa_per_vb,omitempty"`
	MinAnchorDepth    int64                 `json:"min_anchor_depth,omitempty"`
	Txid              string                `json:"txid"`
	Inputs            []restricted.Outpoint `json:"inputs,omitempty"`
	Outputs           []uint32              `json:"outputs,omitempty"`
	PayingCoins       []restricted.Coin     `json:"paying_coins,omitempty"`
	SignedAtUnix      int64                 `json:"signed_at_unix"`
	SignedBlockHash   string                `json:"signed_block_hash,omitempty"`
	SignedBlockHeight int64                 `json:"signed_block_height,omitempty"`
	WaitDeadline      int64                 `json:"wait_deadline_unix"`
	SellerExpiresAt   int64                 `json:"seller_expires_at,omitempty"`
	Seen              bool                  `json:"seen,omitempty"`
	RespendTxid       string                `json:"respend_txid,omitempty"`
	RespendInputs     []restricted.Outpoint `json:"respend_inputs,omitempty"`
	Settled           bool                  `json:"settled,omitempty"`
	Ended             string                `json:"ended,omitempty"`
}

// Pending reports whether this DvP lift still needs on-chain reconciliation.
func (s *RestrictedDvPState) Pending() bool {
	return s != nil && !s.Settled && s.Ended == ""
}

func (d *RestrictedDvP) persist(st *RestrictedDvPState) error {
	if d == nil || d.OnUpdateErr == nil || st == nil {
		return nil
	}
	return d.OnUpdateErr(st)
}

func (d *RestrictedDvP) logf(f string, a ...interface{}) {
	if d.Log != nil {
		d.Log(f, a...)
	}
}

func (d *RestrictedDvP) defaults() error {
	d.Timing.setDefaults()
	if d.Expiry == 0 {
		d.Expiry = 5 * time.Minute
	}
	defaultWait := d.Wait == 0
	if d.Wait == 0 {
		d.Wait = d.Expiry + 10*time.Minute
	}
	if d.FinalityWait == 0 {
		if defaultWait {
			d.FinalityWait = 45 * time.Minute
		} else {
			d.FinalityWait = d.Wait
		}
	}
	if d.MinAnchorDepth <= 0 {
		d.MinAnchorDepth = DefaultDvPAnchorDepth
	}
	if d.Party == nil || d.Crypter == nil || d.Value == 0 || d.Price == 0 || d.AssetB == "" || d.RfaPerVb == 0 {
		return errors.New("restricted trade: incomplete params")
	}
	if strings.EqualFold(d.AssetB, d.Party.Asset) {
		return errors.New("restricted trade: the price is in the restricted asset itself")
	}
	return nil
}

// coinsAt reads the outpoints as unspent explicit coins.
func coinsAt(n *restricted.Node, ops []restricted.Outpoint) ([]restricted.Coin, error) {
	var cs []restricted.Coin
	for _, o := range ops {
		c, err := n.CoinAt(o.Txid, o.Vout)
		if err != nil {
			return nil, err
		}
		if c == nil {
			return nil, fmt.Errorf("%s:%d is not an unspent explicit coin", o.Txid, o.Vout)
		}
		cs = append(cs, *c)
	}
	return cs, nil
}

// confirmedCoinsAt reads the outpoints as confirmed (>= 1 conf), unspent
// explicit coins, rejecting empty lists and duplicate outpoints.
func confirmedCoinsAt(n *restricted.Node, ops []restricted.Outpoint) ([]restricted.Coin, error) {
	if len(ops) == 0 {
		return nil, fmt.Errorf("no coins named")
	}
	seen := make(map[string]bool, len(ops))
	cs := make([]restricted.Coin, 0, len(ops))
	for _, o := range ops {
		k := restricted.OutpointKey(o.Txid, o.Vout)
		if seen[k] {
			return nil, fmt.Errorf("duplicate coin %s", k)
		}
		seen[k] = true
		c, err := n.ConfirmedCoinAt(o.Txid, o.Vout)
		if err != nil {
			return nil, err
		}
		if c == nil {
			return nil, fmt.Errorf("%s:%d is not an unspent explicit coin", o.Txid, o.Vout)
		}
		cs = append(cs, *c)
	}
	return cs, nil
}

func txInputOutpoints(u *restricted.Unsigned) []restricted.Outpoint {
	if u == nil || u.Tx == nil {
		return nil
	}
	ops := make([]restricted.Outpoint, 0, len(u.Tx.Inputs))
	for _, in := range u.Tx.Inputs {
		ops = append(ops, restricted.InputOutpoint(in))
	}
	return ops
}

func txNonFeeOutputs(u *restricted.Unsigned) []uint32 {
	if u == nil || u.Tx == nil {
		return nil
	}
	var outs []uint32
	for i, o := range u.Tx.Outputs {
		if len(o.Script) > 0 {
			outs = append(outs, uint32(i))
		}
	}
	return outs
}

func outpoints(cs []restricted.Coin) []restricted.Outpoint {
	var ops []restricted.Outpoint
	for _, c := range cs {
		ops = append(ops, restricted.Outpoint{Txid: c.Txid, Vout: c.Vout})
	}
	return ops
}

// unsignedFrom reads a trade's hex with the confirmed, unspent explicit coins
// its inputs spend, rejecting duplicate or unconfirmed inputs.
func unsignedFrom(n *restricted.Node, raw string) (*restricted.Unsigned, error) {
	u, err := restricted.ParseTx(raw)
	if err != nil {
		return nil, err
	}
	var ops []restricted.Outpoint
	for _, in := range u.Tx.Inputs {
		ops = append(ops, restricted.InputOutpoint(in))
	}
	if u.Coins, err = confirmedCoinsAt(n, ops); err != nil {
		return nil, err
	}
	return u, nil
}

// feeFloor is the least fee a side accepts, at its own rate.
func (d *RestrictedDvP) feeFloor(a [32]byte) (uint64, error) {
	return d.Party.Node.FeeAtoms(restricted.Display(a), dvpFeeVBytes, d.RfaPerVb)
}

// inputsAt are the indices of the inputs spending coins at spk.
func inputsAt(u *restricted.Unsigned, spk []byte) []int {
	var ins []int
	for i, c := range u.Coins {
		if bytes.Equal(c.Script, spk) {
			ins = append(ins, i)
		}
	}
	return ins
}

const (
	dvpGenericEligibilityRefusal = "the asset's policy server does not admit this trade now"
	dvpMaxPolicyReasonRunes      = 300
	dvpMaxOnboardingNameRunes    = 80
	dvpMaxOnboardingURLBytes     = 512
)

// sanitizePolicyText collapses whitespace onto a single line, strips control
// and Unicode format (bidi/invisible) characters, and caps the rune length.
func sanitizePolicyText(s string, maxRunes int) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := true
	runes := 0
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !lastSpace && runes < maxRunes {
				b.WriteByte(' ')
				runes++
				lastSpace = true
			}
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		if runes >= maxRunes {
			break
		}
		b.WriteRune(r)
		runes++
		lastSpace = false
	}
	return strings.TrimRight(b.String(), " ")
}

// parseOnboardingURL validates an onboarding link from the policy server:
// bounded length, no control/whitespace chars, no userinfo, non-empty host,
// and https scheme (or http for loopback only).
func parseOnboardingURL(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > dvpMaxOnboardingURLBytes {
		return "", false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", false
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", false
	}
	switch scheme {
	case "https":
		return s, true
	case "http":
		if host == "localhost" || host == "127.0.0.1" || host == "::1" {
			return s, true
		}
		return "", false
	default:
		return "", false
	}
}

// formatPolicyRefusalText formats a sanitized policy server reason and the
// first valid onboarding link (preferring asset Onboarding over
// OperatorOnboarding).
func formatPolicyRefusalText(e *restricted.Eligibility) string {
	if e == nil {
		return ""
	}
	msg := sanitizePolicyText(e.Reason, dvpMaxPolicyReasonRunes)
	if msg == "" {
		return ""
	}
	for _, ob := range []*restricted.Onboarding{e.Onboarding, e.OperatorOnboarding} {
		if ob == nil {
			continue
		}
		if u, ok := parseOnboardingURL(ob.URL); ok {
			if name := sanitizePolicyText(ob.Name, dvpMaxOnboardingNameRunes); name != "" {
				return fmt.Sprintf("%s — see %s: %s", msg, name, u)
			}
			return fmt.Sprintf("%s — see %s", msg, u)
		}
	}
	return msg
}

// takerSideEligibilityCode reports whether a policy server refusal code
// pertains to the taker (or an asset-wide lock-in) rather than maker-private
// state. Unknown or empty codes fail closed (false) so maker status is never
// leaked across future policy server additions.
func takerSideEligibilityCode(sell bool, code string) bool {
	c := strings.ToLower(strings.TrimSpace(code))
	if sell {
		// Maker is the seller, taker is the buyer.
		switch c {
		case "frozen", "category", "category_denied", "holder_cap", "lockin":
			return true
		}
		return false
	}
	// Maker is the buyer, taker is the seller.
	switch c {
	case "sender_frozen", "velocity", "vesting", "pledged", "lockin":
		return true
	}
	return false
}

// formatDvpEligibilityRefusal turns a policy server Eligibility refusal into a
// taker-facing sentence (including the onboarding link when present), using a
// fail-closed allowlist so maker-private rules and unclassified codes always
// fall back to dvpGenericEligibilityRefusal.
func formatDvpEligibilityRefusal(sell bool, e *restricted.Eligibility) string {
	if e == nil || !takerSideEligibilityCode(sell, e.Code) {
		return dvpGenericEligibilityRefusal
	}
	if msg := formatPolicyRefusalText(e); msg != "" {
		return msg
	}
	return dvpGenericEligibilityRefusal
}

// RunMakerRestrictedDvP serves one lift of a maker's asset quote. sell: the
// maker sells the restricted asset, paid to recv; otherwise it buys it, paying
// from its wallet. It returns the trade's txid once mined.
func RunMakerRestrictedDvP(d *RestrictedDvP, sell bool, recv []byte, in <-chan []byte, send XcSend) (string, error) {
	if err := d.defaults(); err != nil {
		return "", err
	}
	rcv := chanRecv(in)
	p := d.Party
	req, err := recvXcType(rcv, d.Crypter, XcDvpRequest, d.Timing.TermsReqWait)
	if err != nil {
		return "", err
	}
	if req.SeqAmount != d.Value {
		sendXcFail(d.Crypter, send, "whole_fill_only", fmt.Sprintf("this quote trades %d", d.Value))
		return "", fmt.Errorf("%w: amount %d", ErrXcBadTerms, req.SeqAmount)
	}
	if req.TakerAID == "" || req.TakerAID == p.AID {
		sendXcFail(d.Crypter, send, "not_eligible", "invalid taker account")
		return "", fmt.Errorf("%w: invalid taker aid %q", ErrXcBadTerms, req.TakerAID)
	}
	takerEnclave, err := p.Policy.EnclaveScript(req.TakerAID, p.Asset)
	if err != nil {
		var ref *restricted.Refusal
		if errors.As(err, &ref) && ref.Status == http.StatusNotFound {
			msg := "your account is not known to the asset's policy server"
			// Query registration status only (unregistered is checked before
			// sender/recipient direction in openampd) and surface only an
			// explicit "unregistered" refusal.
			if e, eerr := p.Policy.Eligible(p.Asset, req.TakerAID, "", d.Value); eerr == nil && e != nil && !e.Eligible &&
				strings.EqualFold(strings.TrimSpace(e.Code), "unregistered") {
				if formatted := formatPolicyRefusalText(e); formatted != "" {
					msg = formatted
				}
			}
			sendXcFail(d.Crypter, send, "not_eligible", msg)
		} else {
			sendXcFail(d.Crypter, send, "unavailable", "the asset's policy server could not verify your account right now")
		}
		return "", err
	}
	myEnclave, _, _, err := p.Enclave()
	if err != nil {
		return "", err
	}
	seller, buyer := p.AID, req.TakerAID
	if !sell {
		seller, buyer = req.TakerAID, p.AID
	}
	e, err := p.Policy.Eligible(p.Asset, buyer, seller, d.Value)
	if err != nil || e == nil {
		sendXcFail(d.Crypter, send, "unavailable", "the asset's policy server could not verify eligibility right now")
		return "", fmt.Errorf("eligibility check failed: %v %+v", err, e)
	}
	if !e.Eligible {
		sendXcFail(d.Crypter, send, "not_eligible", formatDvpEligibilityRefusal(sell, e))
		return "", fmt.Errorf("not eligible: %+v", e)
	}
	var mine []restricted.Coin
	var change []byte
	keepLocked := false
	alreadyUnlocked := false
	if sell {
		cs, err := p.Node.EnclaveCoins(myEnclave, p.Asset)
		if err != nil {
			return "", err
		}
		var sum uint64
		for _, c := range cs {
			if sum >= d.Value {
				break
			}
			next, serr := restricted.SumCoins([]restricted.Coin{{Value: sum}, c})
			if serr != nil {
				return "", fmt.Errorf("enclave coin sum overflow: %w", serr)
			}
			mine = append(mine, c)
			sum = next
		}
		if sum < d.Value {
			sendXcFail(d.Crypter, send, "unavailable", "the maker no longer holds this amount")
			return "", fmt.Errorf("the enclave holds %d of %d", sum, d.Value)
		}
	} else {
		if mine, err = p.Node.WalletCoinsTemp(d.AssetB, d.Price); err != nil {
			sendXcFail(d.Crypter, send, "unavailable", "the maker cannot pay now")
			return "", err
		}
		defer func() {
			if !keepLocked && !alreadyUnlocked {
				_ = p.Node.UnlockEach(mine)
			}
		}()
		if change, err = p.Node.NewScript(); err != nil {
			return "", err
		}
	}
	if err := sendXc(&XcMsg{Type: XcDvpCoins, DvpCoins: outpoints(mine), DvpChange: hex.EncodeToString(change)}, d.Crypter, send); err != nil {
		return "", err
	}
	m, err := recvXcType(rcv, d.Crypter, XcDvpTx, d.Timing.TermsReqWait)
	if err != nil {
		return "", err
	}
	u, err := unsignedFrom(p.Node, m.DvpTx)
	if err != nil {
		sendXcFail(d.Crypter, send, "bad_tx", err.Error())
		return "", err
	}
	// Extract any taker-supplied witnesses from XcDvpTx and strip u to a clean
	// unsigned transaction before CheckTrade, CheckDvPWithServer, and
	// SignOffered. When sell==true, u itself must arrive completely unsigned
	// (the taker proves control via the unmineable DvpPopTx so the maker never
	// holds a broadcastable pre-signed trade); when sell==false, the taker
	// pre-signs its non-enclave fee inputs directly on u while holding back its
	// enclave SellerSigs.
	takerWitnesses := make([][][]byte, len(u.Tx.Inputs))
	for i, in := range u.Tx.Inputs {
		if len(in.Script) > 0 {
			sendXcFail(d.Crypter, send, "bad_tx", "non-empty scriptSig")
			return "", fmt.Errorf("input %d carries a non-empty scriptSig", i)
		}
		if len(in.Witness) > 0 {
			if sell {
				sendXcFail(d.Crypter, send, "bad_tx", "unexpected pre-populated witness")
				return "", fmt.Errorf("input %d carries an unexpected pre-populated witness", i)
			}
			takerWitnesses[i] = in.Witness
			in.Witness = nil
		}
	}
	owns, err := p.Node.WalletOutpoints()
	if err != nil {
		return "", err
	}
	offeredSet := make(map[string]bool, len(mine))
	for _, c := range mine {
		offeredSet[restricted.OutpointKey(c.Txid, c.Vout)] = true
	}
	for _, c := range u.Coins {
		k := restricted.OutpointKey(c.Txid, c.Vout)
		if offeredSet[k] || owns[k] {
			continue
		}
		ownScript, oerr := p.Node.IsOwnScript(c.Script)
		if oerr != nil {
			return "", oerr
		}
		if ownScript {
			owns[k] = true
		}
	}
	a, _ := restricted.ReverseHex(p.Asset)
	b, _ := restricted.ReverseHex(d.AssetB)
	sellerEnclave := myEnclave
	if !sell {
		sellerEnclave = takerEnclave
	}
	side := restricted.TradeSide{
		Offered:                            mine,
		WalletOwns:                         owns,
		FeeFloor:                           d.feeFloor,
		AssetInputScript:                   map[[32]byte][]byte{a: sellerEnclave},
		RequireStandardCounterpartyScripts: true,
	}
	if sell {
		side.Ours = [][]byte{myEnclave, recv}
		side.ReturnScripts = map[[32]byte][][]byte{a: {myEnclave}, b: {recv}}
		side.Gives = map[[32]byte]uint64{a: d.Value}
		side.Gets = []restricted.Out{{Asset: b, Value: d.Price, Script: recv}}
	} else {
		side.Ours = [][]byte{myEnclave, change}
		side.ReturnScripts = map[[32]byte][][]byte{a: {myEnclave}, b: {change}}
		side.Gives = map[[32]byte]uint64{b: d.Price}
		side.Gets = []restricted.Out{{Asset: a, Value: d.Value, Script: myEnclave}}
		side.DisallowCounterpartyAssetUnlessFee = map[[32]byte]bool{b: true}
	}
	if err = restricted.CheckTrade(u, side); err != nil {
		sendXcFail(d.Crypter, send, "bad_tx", err.Error())
		return "", err
	}
	// Cryptographically verify every counterparty non-enclave input carries a
	// genuine P2WPKH ECDSA (SIGHASH_ALL) or P2TR key-path BIP340 Schnorr
	// signature before we sign: NUMS-keyed covenants (covenant.Order, SimOrder,
	// SimPool, gated orders, HTLCs, fee pots) cannot forge a key-path signature.
	genesis, err := p.Node.Genesis()
	if err != nil {
		return "", fmt.Errorf("reading chain genesis hash before signing: %w", err)
	}
	if sell {
		var popCoins []restricted.Coin
		for _, c := range u.Coins {
			k := restricted.OutpointKey(c.Txid, c.Vout)
			if offeredSet[k] || c.Asset == a {
				continue
			}
			popCoins = append(popCoins, c)
		}
		if len(popCoins) == 0 {
			sendXcFail(d.Crypter, send, "bad_tx", "missing counterparty inputs")
			return "", errors.New("trade has no counterparty wallet inputs")
		}
		if m.DvpPopTx == "" {
			sendXcFail(d.Crypter, send, "bad_tx", "missing proof-of-ownership transaction")
			return "", errors.New("missing dvp_pop_tx proof-of-ownership transaction")
		}
		expectedPop, perr := restricted.BuildDvPPopTx(popCoins, u.Txid())
		if perr != nil {
			sendXcFail(d.Crypter, send, "bad_tx", perr.Error())
			return "", fmt.Errorf("building expected dvp_pop_tx: %w", perr)
		}
		popParsed, perr := restricted.ParseTx(m.DvpPopTx)
		if perr != nil || popParsed.Tx == nil || len(popParsed.Tx.Inputs) != len(expectedPop.Tx.Inputs) || popParsed.Txid() != expectedPop.Txid() {
			sendXcFail(d.Crypter, send, "bad_tx", "dvp_pop_tx does not match trade")
			return "", errors.New("dvp_pop_tx does not match the trade's counterparty inputs and txid")
		}
		for i, in := range popParsed.Tx.Inputs {
			if len(in.Script) > 0 {
				sendXcFail(d.Crypter, send, "bad_tx", "dvp_pop_tx carries non-empty scriptSig")
				return "", fmt.Errorf("dvp_pop_tx input %d carries non-empty scriptSig", i)
			}
			if len(in.Witness) == 0 {
				sendXcFail(d.Crypter, send, "bad_tx", "dvp_pop_tx input is unsigned")
				return "", fmt.Errorf("dvp_pop_tx input %d is missing its standard wallet signature", i)
			}
			if werr := restricted.VerifyStandardWalletWitness(expectedPop, i, in.Witness, genesis); werr != nil {
				sendXcFail(d.Crypter, send, "bad_tx", werr.Error())
				return "", fmt.Errorf("dvp_pop_tx input %d: %w", i, werr)
			}
		}
	} else {
		for i, c := range u.Coins {
			k := restricted.OutpointKey(c.Txid, c.Vout)
			if offeredSet[k] || c.Asset == a {
				if len(takerWitnesses[i]) > 0 {
					sendXcFail(d.Crypter, send, "bad_tx", "unexpected pre-populated witness")
					return "", fmt.Errorf("input %d carries an unexpected pre-populated witness", i)
				}
				continue
			}
			if len(takerWitnesses[i]) == 0 {
				sendXcFail(d.Crypter, send, "bad_tx", "counterparty input is unsigned")
				return "", fmt.Errorf("counterparty input %d (%s) is missing its standard wallet signature", i, k)
			}
			if werr := restricted.VerifyStandardWalletWitness(u, i, takerWitnesses[i], genesis); werr != nil {
				sendXcFail(d.Crypter, send, "bad_tx", werr.Error())
				return "", fmt.Errorf("counterparty input %d (%s): %w", i, k, werr)
			}
		}
	}
	// The seller signs the inputs it offered and no other: an input the
	// taker added at its enclave was refused above.
	sellerIns := restricted.OfferedInputs(u, mine)
	if !sell {
		sellerIns = inputsAt(u, takerEnclave)
	}
	if err := p.Policy.CheckDvPWithServer(u, p.Asset, seller, sellerIns); err != nil {
		sendXcFail(d.Crypter, send, "refused", err.Error())
		return "", err
	}
	txid := u.Txid()
	now := p.Node.Now()
	signedBlockHash, err := p.Node.Chain.BestBlockHash()
	if err != nil || signedBlockHash == "" {
		return "", fmt.Errorf("reading chain tip hash before signing: %v", err)
	}
	signedBlockHeight, err := p.Node.Chain.BlockCount()
	if err != nil || signedBlockHeight < 0 {
		return "", fmt.Errorf("reading chain tip height before signing: %v", err)
	}
	walletName, walletKnown := d.WalletName, d.WalletName != ""
	if effWallet, ok, werr := p.Node.EffectiveWalletName(); werr == nil && ok {
		walletName, walletKnown = effWallet, true
	}
	role := "buyer"
	if sell {
		role = "seller"
	}
	st := &RestrictedDvPState{
		SessionID:         d.SessionID,
		WalletName:        walletName,
		WalletKnown:       walletKnown,
		Role:              role,
		Asset:             p.Asset,
		AssetB:            d.AssetB,
		Value:             d.Value,
		Price:             d.Price,
		FeeAsset:          d.FeeAsset,
		RfaPerVb:          d.RfaPerVb,
		MinAnchorDepth:    d.MinAnchorDepth,
		Txid:              txid,
		Inputs:            txInputOutpoints(u),
		Outputs:           txNonFeeOutputs(u),
		SignedAtUnix:      now.Unix(),
		SignedBlockHash:   signedBlockHash,
		SignedBlockHeight: signedBlockHeight,
		WaitDeadline:      now.Add(d.Wait).Unix(),
	}
	var sellerExp int64
	if sell {
		sellerExp = now.Add(d.Expiry).Unix()
		st.SellerExpiresAt = sellerExp
		sigs, es, err := p.SellerSigs(u, sellerIns, sellerExp)
		if err != nil {
			return "", err
		}
		if err := d.persist(st); err != nil {
			return "", fmt.Errorf("persist DvP state before sending signature: %w", err)
		}
		if err := sendXc(&XcMsg{Type: XcDvpSigned, UserSigs: sigs, ExpiresAt: sellerExp, ExpirySig: es}, d.Crypter, send); err != nil {
			// A transport error does not prove the counterparty missed the
			// signed message; stay in awaitTrade so we reconcile cleanly.
			d.logf("sending signed trade %s failed (%v); reconciling on chain", txid, err)
		}
	} else {
		st.PayingCoins = append([]restricted.Coin(nil), mine...)
		if err := p.Node.SignOffered(u, mine); err != nil {
			sendXcFail(d.Crypter, send, "bad_tx", err.Error())
			return "", err
		}
		// Persist atomically BEFORE acquiring persistent locks or sending the
		// signed payment: if persisting fails, no signature leaves this process
		// and mine's temporary lock is released by defer.
		if err := d.persist(st); err != nil {
			return "", fmt.Errorf("persist DvP state before sending signature: %w", err)
		}
		// Upgrade temporary lock to persistent lock now that state is durable.
		if err := p.Node.Lock(mine); err != nil {
			st.Ended = fmt.Sprintf("aborted before sending signature: persistent lock failed: %v", err)
			_ = d.persist(st)
			return "", fmt.Errorf("persistently lock paying coins for %s: %w", txid, err)
		}
		// Once we attempt to send XcDvpSigned with persistence enabled, keep
		// mine persistently locked until finality of either the trade or its
		// respend (here or in ResumeRestrictedDvP).
		if d.OnUpdateErr != nil {
			keepLocked = true
		}
		raw, _ := u.Hex()
		if err := sendXc(&XcMsg{Type: XcDvpSigned, DvpTx: raw}, d.Crypter, send); err != nil {
			// A transport error does not prove the counterparty missed our
			// signed payment; proceed to awaitTrade so the live process waits
			// and respends the paying coin if the trade does not settle.
			d.logf("sending signed payment %s failed (%v); continuing to wait/respend", txid, err)
		}
	}
	d.logf("signed the trade %s; waiting for it to be mined", txid)
	resTxid, unlocked, err := d.awaitTrade(u, txid, sell, sellerExp, mine, st)
	if unlocked {
		keepLocked = false
		alreadyUnlocked = true
	}
	return resTxid, err
}

// awaitTrade waits for a signed trade to become final (its confirming block
// certified and its Bitcoin anchor buried to MinAnchorDepth). If a paying
// maker's trade disappears from both chain and mempool before finality (e.g.
// un-mined by a reorg and evicted from mempool), or is not mined in time, the
// payer abandons it in the wallet and spends its coin home, reporting whichever
// of the trade or respend becomes final; any trade that may still be mined or
// is confirmed but not yet final is reported pending (ErrDvPPending), never
// done and never failed.
func (d *RestrictedDvP) awaitTrade(u *restricted.Unsigned, txid string, sell bool, sellerExp int64, mine []restricted.Coin, st *RestrictedDvPState) (string, bool, error) {
	p := d.Party
	fromBlock := ""
	var fromHeight int64
	var allInputs []restricted.Outpoint
	if st != nil {
		fromBlock = st.SignedBlockHash
		fromHeight = st.SignedBlockHeight
		allInputs = dvpAllInputs(st)
	} else if u != nil {
		allInputs = txInputOutpoints(u)
	}
	payingSet := coinKeySet(mine)
	markSeen := func() {
		if st != nil && !st.Seen {
			st.Seen = true
			if perr := d.persist(st); perr != nil {
				d.logf("warning: persisting seen flag for %s: %v", txid, perr)
			}
		}
	}
	markSettled := func() (string, bool, error) {
		if len(mine) > 0 {
			_ = p.Node.UnlockEach(mine)
		}
		if st != nil {
			st.Settled = true
			if perr := d.persist(st); perr != nil {
				d.logf("warning: persisting settled DvP state for %s: %v", txid, perr)
			}
		}
		return txid, true, nil
	}
	markEnded := func(why string) (string, bool, error) {
		// Release any remaining wallet coin locks BEFORE recording terminal
		// Ended so a failure to unlock leaves state pending for -resume.
		if !sell && len(mine) > 0 {
			if uerr := p.Node.UnlockEach(mine); uerr != nil {
				return "", false, fmt.Errorf("%w: unlock paying coins before ending %s: %v", ErrDvPPending, txid, uerr)
			}
		}
		if st != nil {
			prev := st.Ended
			st.Ended = why
			if perr := d.persist(st); perr != nil {
				st.Ended = prev
				return "", false, fmt.Errorf("%w: persist ended DvP state for %s: %v", ErrDvPPending, txid, perr)
			}
		}
		return "", true, errors.New(why)
	}
	// queryStatus checks txid directly and falls back to input scanning on
	// txindex=0 nodes so live awaitTrade works without -txindex.
	queryStatus := func(id string, inputs []restricted.Outpoint) (restricted.TxStatus, *dvpInputScan, error) {
		ts, err := p.Node.TxStatus(id)
		if err == nil {
			return ts, nil, nil
		}
		if !strings.Contains(err.Error(), "txindex") {
			return ts, nil, err
		}
		ts2, scan, serr := resolveDvPTxStatus(p.Node, id, inputs, payingSet, fromBlock, fromHeight, d.MinAnchorDepth)
		return ts2, scan, serr
	}
	sleepUntil := func(deadline time.Time) {
		rem := time.Until(deadline)
		if rem <= 0 {
			return
		}
		if d.Timing.Poll < rem {
			rem = d.Timing.Poll
		}
		time.Sleep(rem)
	}

	seen := st != nil && st.Seen
	confirmedBlock := ""
	start := time.Now()
	initialDeadline := start.Add(d.Wait)
	maxDeadline := start.Add(d.Wait + 3*d.FinalityWait)
	var finalityDeadline time.Time
	var lastStatus restricted.TxStatus
	var lastErr error

	for {
		ts, _, err := queryStatus(txid, allInputs)
		lastStatus, lastErr = ts, err
		if err == nil {
			if ts.InChain {
				seen = true
				markSeen()
				if ts.BlockHash != confirmedBlock {
					confirmedBlock = ts.BlockHash
					finalityDeadline = time.Now().Add(d.FinalityWait)
					if finalityDeadline.After(maxDeadline) {
						finalityDeadline = maxDeadline
					}
					d.logf("trade %s confirmed in %s; waiting for certification and anchor depth %d", txid, ts.BlockHash, d.MinAnchorDepth)
				}
				if ts.Final(d.MinAnchorDepth) {
					return markSettled()
				}
			} else if ts.InMempool {
				seen = true
				markSeen()
			} else if seen && !sell {
				// The trade was in a block or mempool and has disappeared from
				// both (e.g. un-mined by a reorg and evicted from mempool). Do
				// not wait out the deadline while the counterparty holds an
				// option: abandon it in the wallet and respend our coin home.
				d.logf("trade %s left chain and mempool before finality; respending coin home", txid)
				break
			}
		}
		deadline := initialDeadline
		if confirmedBlock != "" {
			deadline = finalityDeadline
		}
		if !time.Now().Before(deadline) {
			break
		}
		sleepUntil(deadline)
	}

	// Re-check once before acting so a just-finalized or still-confirmed block
	// is never treated as unmined, and an RPC outage never triggers a blind respend.
	if ts, _, err := queryStatus(txid, allInputs); err == nil {
		lastStatus, lastErr = ts, nil
		if ts.Final(d.MinAnchorDepth) {
			return markSettled()
		}
		if ts.InChain {
			markSeen()
			return "", false, fmt.Errorf("%w: the trade %s is confirmed in %s (certified=%v, anchor depth %d of %d) and is not yet final",
				ErrDvPPending, txid, ts.BlockHash, !ts.CertPresent || ts.Certified, ts.AnchorDepth, d.MinAnchorDepth)
		}
		if ts.InMempool {
			seen = true
			markSeen()
		}
	} else {
		lastErr = err
		return "", false, fmt.Errorf("%w: could not confirm final status of trade %s: %v", ErrDvPPending, txid, err)
	}

	if !sell && len(mine) > 0 {
		// When the trade is definitively absent from both chain and mempool,
		// mark it abandoned in the wallet so the wallet stops hiding its inputs
		// and stops rebroadcasting it while we respend our coin home.
		if lastErr == nil && !lastStatus.InChain && !lastStatus.InMempool {
			if aerr := p.Node.AbandonTransaction(txid); aerr != nil {
				d.logf("abandoning trade %s in wallet failed: %v", txid, aerr)
			}
			// Re-lock unspent paying coins persistently when persistence is
			// active, since Sequentia Core clears persistent coin locks when a
			// wallet transaction spends them. Fail closed if locks cannot be
			// restored so remaining paying coins are never left unprotected.
			if d.OnUpdateErr != nil {
				if lerr := relockUnspentCoins(p.Node, mine); lerr != nil {
					return "", false, fmt.Errorf("%w: restoring persistent locks on paying coins of %s: %v", ErrDvPPending, txid, lerr)
				}
			}
		}
		// Persist the respend txid and all its inputs BEFORE broadcast so a
		// crash right after sendrawtransaction still leaves recovery state.
		var beforeRespend func(rtxid string, ins []restricted.Outpoint) error
		if st != nil && d.OnUpdateErr != nil {
			beforeRespend = func(rtxid string, ins []restricted.Outpoint) error {
				prevRt, prevIns := st.RespendTxid, st.RespendInputs
				st.RespendTxid = rtxid
				st.RespendInputs = append([]restricted.Outpoint(nil), ins...)
				if err := d.persist(st); err != nil {
					st.RespendTxid, st.RespendInputs = prevRt, prevIns
					return err
				}
				return nil
			}
		}
		rt, rerr := p.Node.RespendWithHook(mine[0], d.FeeAsset, d.RfaPerVb, dvpFeeVBytes, beforeRespend)
		if rerr != nil {
			var defRej *xchain.DefiniteBroadcastRejectionError
			if st != nil && d.OnUpdateErr != nil && st.RespendTxid != "" && errors.As(rerr, &defRej) {
				st.RespendTxid = ""
				st.RespendInputs = nil
				_ = d.persist(st)
			}
			d.logf("respending the coin of trade %s failed: %v", txid, rerr)
		} else {
			respendIns := st.RespendInputs
			if len(respendIns) == 0 {
				respendIns = []restricted.Outpoint{{Txid: mine[0].Txid, Vout: mine[0].Vout}}
			}
			d.logf("respent coin of trade %s home in %s; waiting for finality", txid, rt)
			rtStart := time.Now()
			rtInitialDeadline := rtStart.Add(d.Wait)
			rtMaxDeadline := rtStart.Add(d.Wait + 3*d.FinalityWait)
			var rtFinalityDeadline time.Time
			txBlock, rtBlock := "", ""
			var lastTxErr, lastRtErr error
			extendFinality := func() {
				next := time.Now().Add(d.FinalityWait)
				if next.After(rtMaxDeadline) {
					next = rtMaxDeadline
				}
				if next.After(rtFinalityDeadline) {
					rtFinalityDeadline = next
				}
			}
			for {
				tsTx, _, errTx := queryStatus(txid, allInputs)
				lastTxErr = errTx
				if errTx == nil {
					if tsTx.Final(d.MinAnchorDepth) {
						return markSettled()
					}
					if tsTx.InChain && tsTx.BlockHash != txBlock {
						markSeen()
						txBlock = tsTx.BlockHash
						extendFinality()
					}
				}
				tsRt, _, errRt := queryStatus(rt, respendIns)
				lastRtErr = errRt
				if errRt == nil {
					if tsRt.Final(d.MinAnchorDepth) {
						if errTx == nil && !tsTx.InChain && !tsTx.InMempool {
							if aerr := p.Node.AbandonTransaction(txid); aerr != nil {
								d.logf("abandoning trade %s after respend %s finalized failed: %v", txid, rt, aerr)
							}
						}
						return markEnded(fmt.Sprintf("the trade %s was not mined; its coin was respent home in %s, so it never can be", txid, rt))
					}
					if tsRt.InChain && tsRt.BlockHash != rtBlock {
						rtBlock = tsRt.BlockHash
						extendFinality()
					}
				}
				end := rtInitialDeadline
				if txBlock != "" || rtBlock != "" {
					end = rtFinalityDeadline
				}
				if !time.Now().Before(end) {
					break
				}
				sleepUntil(end)
			}
			if lastTxErr != nil || lastRtErr != nil {
				return "", false, fmt.Errorf("%w: could not confirm finality of trade %s (err=%v) or respend %s (err=%v)", ErrDvPPending, txid, lastTxErr, rt, lastRtErr)
			}
			return "", false, fmt.Errorf("%w: the trade %s is not final, nor yet the respend %s of its coin; either may be", ErrDvPPending, txid, rt)
		}
	}

	ts, _, err := queryStatus(txid, allInputs)
	if err != nil {
		return "", false, fmt.Errorf("%w: could not confirm final status of trade %s: %v", ErrDvPPending, txid, err)
	}
	if ts.Final(d.MinAnchorDepth) {
		return markSettled()
	}
	if ts.InChain {
		markSeen()
		return "", false, fmt.Errorf("%w: the trade %s is confirmed in %s (certified=%v, anchor depth %d of %d) and is not yet final",
			ErrDvPPending, txid, ts.BlockHash, !ts.CertPresent || ts.Certified, ts.AnchorDepth, d.MinAnchorDepth)
	}
	if ts.InMempool {
		markSeen()
		return "", false, fmt.Errorf("%w: the trade %s was broadcast and may still be mined; it is not failed", ErrDvPPending, txid)
	}
	if sell {
		// Apply the same terminal-state criteria as ResumeRestrictedDvP:
		// signature expiry only stops the policy server from co-signing new
		// requests, never confirmation of a transaction already broadcast
		// before expiry (e.g. during a network partition). Require either
		// final settlement or a final conflicting spend before declaring Ended.
		ts2, scan, serr := resolveDvPTxStatus(p.Node, txid, allInputs, payingSet, fromBlock, fromHeight, d.MinAnchorDepth)
		if serr == nil {
			if ts2.Final(d.MinAnchorDepth) {
				return markSettled()
			}
			if scan != nil && scan.finalConflict != nil {
				return markEnded(fmt.Sprintf("the trade %s was not mined; an input was spent in %s", txid, scan.finalConflict.TxID))
			}
		}
		if seen {
			return "", false, fmt.Errorf("%w: the trade %s was broadcast and may still be mined; it is not failed", ErrDvPPending, txid)
		}
		if sellerExp > 0 && p.Node.Now().Unix() < sellerExp {
			return "", false, fmt.Errorf("%w: the trade %s was not mined yet; its signatures do not expire until %d", ErrDvPPending, txid, sellerExp)
		}
		return "", false, fmt.Errorf("%w: the trade %s is absent after seller expiry %d without a final conflicting spend; confirm on chain or spend an input", ErrDvPPending, txid, sellerExp)
	}
	return "", false, fmt.Errorf("%w: the trade %s was not finalized, and its coin could not be respent", ErrDvPPending, txid)
}

// RunTakerRestrictedDvP lifts a maker's asset quote. makerSells: the taker
// buys the restricted asset, paying to makerRecv; otherwise it sells it. It
// returns the txid the policy server broadcast.
func RunTakerRestrictedDvP(d *RestrictedDvP, makerAID string, makerSells bool, makerRecv []byte, send XcSend, recv XcRecv) (string, error) {
	if err := d.defaults(); err != nil {
		return "", err
	}
	p := d.Party
	if d.FeeAsset == "" || strings.EqualFold(d.FeeAsset, p.Asset) {
		return "", errors.New("restricted trade: the taker's fee asset is required, and never the restricted asset")
	}
	myEnclave, _, _, err := p.Enclave()
	if err != nil {
		return "", err
	}
	makerEnclave, err := p.Policy.EnclaveScript(makerAID, p.Asset)
	if err != nil {
		return "", err
	}
	if err := sendXc(&XcMsg{Type: XcDvpRequest, TakerAID: p.AID, SeqAmount: d.Value}, d.Crypter, send); err != nil {
		return "", err
	}
	m, err := recvXcType(recv, d.Crypter, XcDvpCoins, d.Timing.TermsReqWait)
	if err != nil {
		return "", err
	}
	theirs, err := confirmedCoinsAt(p.Node, m.DvpCoins)
	if err != nil {
		sendXcFail(d.Crypter, send, "bad_terms", err.Error())
		return "", fmt.Errorf("%w: %v", ErrXcBadTerms, err)
	}
	owns, err := p.Node.WalletOutpoints()
	if err != nil {
		return "", err
	}
	theirSet := make(map[string]bool, len(theirs))
	for _, c := range theirs {
		k := restricted.OutpointKey(c.Txid, c.Vout)
		theirSet[k] = true
		ownScript, addressable, oerr := p.Node.InspectScriptOwnership(c.Script)
		if oerr != nil {
			return "", oerr
		}
		if ownScript {
			owns[k] = true
		}
		if owns[k] || bytes.Equal(c.Script, myEnclave) {
			sendXcFail(d.Crypter, send, "bad_terms", "the maker's coins include ours")
			return "", fmt.Errorf("%w: the maker names %s:%d, a coin of ours", ErrXcBadTerms, c.Txid, c.Vout)
		}
		if !makerSells && !addressable {
			sendXcFail(d.Crypter, send, "bad_terms", "the maker's payment coin uses a non-standard addressless script")
			return "", fmt.Errorf("%w: the maker names %s:%d with an addressless script", ErrXcBadTerms, c.Txid, c.Vout)
		}
	}
	a, _ := restricted.ReverseHex(p.Asset)
	b, err := restricted.ReverseHex(d.AssetB)
	if err != nil {
		return "", err
	}
	fa, err := restricted.ReverseHex(d.FeeAsset)
	if err != nil {
		return "", err
	}
	fee, err := p.Node.FeeAtoms(d.FeeAsset, dvpFeeVBytes, d.RfaPerVb)
	if err != nil {
		return "", err
	}
	var locked []restricted.Coin
	defer func() { _ = p.Node.UnlockEach(locked) }()
	feeCoins, err := p.Node.WalletCoinsTemp(d.FeeAsset, fee)
	if err != nil {
		return "", err
	}
	locked = append(locked, feeCoins...)
	for _, c := range feeCoins {
		if theirSet[restricted.OutpointKey(c.Txid, c.Vout)] {
			sendXcFail(d.Crypter, send, "bad_terms", "the maker's coins include ours")
			return "", fmt.Errorf("%w: the maker names %s:%d, a coin of ours", ErrXcBadTerms, c.Txid, c.Vout)
		}
	}
	feeChange, err := p.Node.NewScript()
	if err != nil {
		return "", err
	}
	sellerEnclave := makerEnclave
	if !makerSells {
		sellerEnclave = myEnclave
	}
	side := restricted.TradeSide{
		WalletOwns:                         owns,
		FeeFloor:                           d.feeFloor,
		AssetInputScript:                   map[[32]byte][]byte{a: sellerEnclave},
		RequireStandardCounterpartyScripts: true,
	}
	plan := restricted.DvP{Asset: a, Value: d.Value, AssetB: b, Price: d.Price, FeeCoins: feeCoins, FeeAsset: fa, Fee: fee, FeeChange: feeChange}
	if makerSells {
		for _, c := range theirs {
			if c.Asset != a || !bytes.Equal(c.Script, makerEnclave) {
				return "", fmt.Errorf("%w: the maker's coins are not its enclave's", ErrXcBadTerms)
			}
		}
		pay, err := p.Node.WalletCoinsTemp(d.AssetB, d.Price)
		if err != nil {
			return "", err
		}
		locked = append(locked, pay...)
		for _, c := range pay {
			if theirSet[restricted.OutpointKey(c.Txid, c.Vout)] {
				sendXcFail(d.Crypter, send, "bad_terms", "the maker's coins include ours")
				return "", fmt.Errorf("%w: the maker names %s:%d, a coin of ours", ErrXcBadTerms, c.Txid, c.Vout)
			}
		}
		ch, err := p.Node.NewScript()
		if err != nil {
			return "", err
		}
		plan.SellerCoins, plan.SellerEnclave, plan.SellerRecv = theirs, makerEnclave, makerRecv
		plan.BuyerCoins, plan.BuyerEnclave, plan.BuyerChange = pay, myEnclave, ch
		side.Offered = append(append([]restricted.Coin{}, pay...), feeCoins...)
		side.Ours = [][]byte{myEnclave, ch, feeChange}
		if fa == b {
			side.ReturnScripts = map[[32]byte][][]byte{a: {myEnclave}, b: {ch, feeChange}}
		} else {
			side.ReturnScripts = map[[32]byte][][]byte{a: {myEnclave}, b: {ch}, fa: {feeChange}}
		}
		side.Gives = map[[32]byte]uint64{b: d.Price}
		side.Gives[fa] += fee
		side.Gets = []restricted.Out{{Asset: a, Value: d.Value, Script: myEnclave}}
	} else {
		for _, c := range theirs {
			if c.Asset != b {
				return "", fmt.Errorf("%w: the maker's coins are not the price's asset", ErrXcBadTerms)
			}
		}
		mc, err := hex.DecodeString(m.DvpChange)
		if err != nil || len(mc) == 0 {
			return "", fmt.Errorf("%w: the maker's change script", ErrXcBadTerms)
		}
		cs, err := p.Node.EnclaveCoins(myEnclave, p.Asset)
		if err != nil {
			return "", err
		}
		var sell []restricted.Coin
		var sum uint64
		for _, c := range cs {
			if sum >= d.Value {
				break
			}
			next, serr := restricted.SumCoins([]restricted.Coin{{Value: sum}, c})
			if serr != nil {
				return "", fmt.Errorf("enclave coin sum overflow: %w", serr)
			}
			sell = append(sell, c)
			sum = next
		}
		for _, c := range sell {
			if theirSet[restricted.OutpointKey(c.Txid, c.Vout)] {
				sendXcFail(d.Crypter, send, "bad_terms", "the maker's coins include ours")
				return "", fmt.Errorf("%w: the maker names %s:%d, a coin of ours", ErrXcBadTerms, c.Txid, c.Vout)
			}
		}
		recvB, err := p.Node.NewScript()
		if err != nil {
			return "", err
		}
		plan.SellerCoins, plan.SellerEnclave, plan.SellerRecv = sell, myEnclave, recvB
		plan.BuyerCoins, plan.BuyerEnclave, plan.BuyerChange = theirs, makerEnclave, mc
		side.Offered = append(append([]restricted.Coin{}, sell...), feeCoins...)
		side.Ours = [][]byte{myEnclave, recvB, feeChange}
		if fa == b {
			side.ReturnScripts = map[[32]byte][][]byte{a: {myEnclave}, b: {recvB, feeChange}}
		} else {
			side.ReturnScripts = map[[32]byte][][]byte{a: {myEnclave}, b: {recvB}, fa: {feeChange}}
		}
		side.Gives = map[[32]byte]uint64{a: d.Value}
		side.Gives[fa] += fee
		side.Gets = []restricted.Out{{Asset: b, Value: d.Price, Script: recvB}}
	}
	u, err := restricted.BuildDvP(plan)
	if err != nil {
		return "", err
	}
	if err := restricted.CheckTrade(u, side); err != nil {
		sendXcFail(d.Crypter, send, "bad_terms", err.Error())
		return "", fmt.Errorf("%w: %v", ErrXcBadTerms, err)
	}
	seller := makerAID
	if !makerSells {
		seller = p.AID
	}
	sellerIns := plan.SellerInputs()
	if err := p.Policy.CheckDvPWithServer(u, p.Asset, seller, sellerIns); err != nil {
		sendXcFail(d.Crypter, send, "refused", err.Error())
		return "", err
	}
	// Prove standard-wallet control of our non-enclave inputs BEFORE the maker
	// signs, without ever handing a hostile selling maker a broadcastable
	// pre-signed trade:
	//   - makerSells == true: keep u completely unsigned in XcDvpTx and send a
	//     signed unmineable proof-of-ownership transaction (DvpPopTx, locktime
	//     0x7fffffff, sequence 0xfffffffe, OP_RETURN committing to u.Txid());
	//     sign u last, right before BroadcastDvP.
	//   - makerSells == false: sign only our fee inputs on u (we hold back our
	//     enclave SellerSigs so the maker cannot broadcast u).
	var rawPop string
	if makerSells {
		var popCoins []restricted.Coin
		for _, c := range u.Coins {
			if c.Asset != a {
				popCoins = append(popCoins, c)
			}
		}
		uPop, perr := restricted.BuildDvPPopTx(popCoins, u.Txid())
		if perr != nil {
			return "", fmt.Errorf("build dvp_pop_tx: %w", perr)
		}
		if err := p.Node.SignOffered(uPop, popCoins); err != nil {
			sendXcFail(d.Crypter, send, "bad_terms", err.Error())
			return "", fmt.Errorf("%w: %v", ErrXcBadTerms, err)
		}
		rawPop, err = uPop.Hex()
		if err != nil {
			return "", err
		}
	} else {
		if err := p.Node.SignOffered(u, feeCoins); err != nil {
			sendXcFail(d.Crypter, send, "bad_terms", err.Error())
			return "", fmt.Errorf("%w: %v", ErrXcBadTerms, err)
		}
	}
	raw, _ := u.Hex()
	if err := sendXc(&XcMsg{Type: XcDvpTx, DvpTx: raw, DvpPopTx: rawPop}, d.Crypter, send); err != nil {
		return "", err
	}
	sm, err := recvXcType(recv, d.Crypter, XcDvpSigned, d.Timing.TermsReqWait)
	if err != nil {
		return "", err
	}
	if d.BeforeBroadcast != nil {
		d.BeforeBroadcast()
	}
	var txid string
	// Re-verify counterparty inputs are still confirmed, unspent, and explicit
	// right before completing/broadcasting (guards against a reorg during wait).
	for _, c := range theirs {
		live, cerr := p.Node.ConfirmedCoinAt(c.Txid, c.Vout)
		if cerr != nil {
			sendXcFail(d.Crypter, send, "bad_terms", cerr.Error())
			return "", fmt.Errorf("%w: re-verify maker coin %s:%d: %v", ErrXcBadTerms, c.Txid, c.Vout, cerr)
		}
		if live == nil || live.Asset != c.Asset || live.Value != c.Value || !bytes.Equal(live.Script, c.Script) {
			sendXcFail(d.Crypter, send, "bad_terms", "maker coin changed before signing")
			return "", fmt.Errorf("%w: maker coin %s:%d is no longer the verified unspent coin", ErrXcBadTerms, c.Txid, c.Vout)
		}
	}
	if makerSells {
		if sm.ExpiresAt <= p.Node.Now().Unix() {
			return "", fmt.Errorf("%w: the maker's signatures have already expired", ErrXcBadTerms)
		}
		if err := p.Node.SignOffered(u, side.Offered); err != nil {
			sendXcFail(d.Crypter, send, "bad_terms", err.Error())
			return "", fmt.Errorf("%w: %v", ErrXcBadTerms, err)
		}
		txid, err = p.Policy.BroadcastDvP(u, p.Asset, seller, sellerIns, sm.UserSigs, sm.ExpiresAt, sm.ExpirySig)
	} else {
		signed, perr := restricted.ParseTx(sm.DvpTx)
		if perr != nil || signed.Tx == nil || len(signed.Tx.Inputs) != len(u.Tx.Inputs) || signed.Txid() != u.Txid() {
			return "", fmt.Errorf("%w: the maker signed another transaction", ErrXcBadTerms)
		}
		makerIns := restricted.OfferedInputs(u, theirs)
		if len(makerIns) != len(theirs) {
			return "", fmt.Errorf("%w: the maker's inputs do not match the trade", ErrXcBadTerms)
		}
		makerInSet := make(map[int]bool, len(makerIns))
		for _, i := range makerIns {
			makerInSet[i] = true
		}
		// Reject any unexpected witness/scriptSig supplied by the maker on
		// non-maker inputs.
		for i, in := range signed.Tx.Inputs {
			if len(in.Script) > 0 {
				return "", fmt.Errorf("%w: the maker supplied a non-empty scriptSig on input %d", ErrXcBadTerms, i)
			}
			if !makerInSet[i] && len(in.Witness) > 0 {
				return "", fmt.Errorf("%w: the maker supplied a witness on non-maker input %d", ErrXcBadTerms, i)
			}
		}
		genesis, gerr := p.Node.Genesis()
		if gerr != nil {
			return "", fmt.Errorf("reading chain genesis hash before signing: %w", gerr)
		}
		// Cryptographically verify every maker payment witness (P2WPKH ECDSA
		// SIGHASH_ALL or P2TR key-path BIP340 Schnorr) before signing our
		// enclave inputs.
		for _, i := range makerIns {
			if len(signed.Tx.Inputs[i].Witness) == 0 {
				return "", fmt.Errorf("%w: the maker did not sign input %d", ErrXcBadTerms, i)
			}
			if werr := restricted.VerifyStandardWalletWitness(u, i, signed.Tx.Inputs[i].Witness, genesis); werr != nil {
				sendXcFail(d.Crypter, send, "bad_terms", werr.Error())
				return "", fmt.Errorf("%w: input %d: %v", ErrXcBadTerms, i, werr)
			}
		}
		for _, i := range makerIns {
			u.Tx.Inputs[i].Witness = signed.Tx.Inputs[i].Witness
		}
		exp := p.Node.Now().Add(d.Expiry).Unix()
		sigs, es, serr := p.SellerSigs(u, sellerIns, exp)
		if serr != nil {
			return "", serr
		}
		txid, err = p.Policy.BroadcastDvP(u, p.Asset, seller, sellerIns, sigs, exp, es)
	}
	if err != nil {
		sendXcFail(d.Crypter, send, "broadcast_refused", err.Error())
		return "", err
	}
	locked = nil
	_ = sendXc(&XcMsg{Type: XcDvpDone, SettleTxid: txid}, d.Crypter, send)
	d.logf("traded: %s", txid)
	return txid, nil
}
