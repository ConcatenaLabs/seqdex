package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

// xdriver_submarine.go runs the SUBMARINE-SWAP lift handshake (xcourier_submarine.go)
// over the opaque relay courier, settling with the proven pkg/xchain submarine
// engine (SubmarineSwap). It is the Lightning sibling of xdriver.go; it does NOT
// reimplement settlement. v1 = the NORMAL direction (offer sells a Sequentia asset
// for BTC-LN; secret holder = TAKER), which needs no hold-invoice plugin.
//
// The BTC leg is a BOLT11 the taker mints on its chosen preimage P; the maker pays
// it (learning P) and claims the asset. The maker's Sequentia-safety gate (the
// asset funding must be Bitcoin-anchor-buried >= min_anchor_depth before it pays)
// lives inside SubmarineSwap.RunNormal, so this driver only carries the handshake.

// SubMakerOps is the narrow settlement seam the maker driver runs against.
// LiveSubMakerOps binds it to a real *xchain.SubmarineSwap; tests fake it.
type SubMakerOps interface {
	// RunNormal verifies the taker's funded asset HTLC, waits for it to be
	// anchor-buried, pays the BOLT11 (learning P), and claims the asset with P.
	RunNormal(p xchain.NormalParams, makerClaimKey *xchain.Key, seqClaimFee uint64) (*xchain.NormalResult, error)
}

// SubTakerOps is the settlement seam the taker driver runs against.
type SubTakerOps interface {
	SeqTip() (int64, error)
	// LockSEQLeg funds the asset HTLC (claim=maker, refund=taker) from the taker's
	// wallet, returning the leg and the confirming Sequentia block hash.
	LockSEQLeg(claimPub, refundPub []byte, amountCoins, assetLabel string, locktime uint32) (*xchain.LegLock, string, error)
	// MintInvoice mints a plain BOLT11 on the taker's node bound to preimage P.
	MintInvoice(preimage []byte, amountMsat uint64, cltv uint32, label, desc string) (string, error)
	// AwaitInvoicePaid blocks until that invoice is paid (the taker's BTC-LN).
	AwaitInvoicePaid(label string, timeout time.Duration) (uint64, error)
	// RefundSEQLeg reclaims the asset HTLC via its CLTV branch after T_seq.
	RefundSEQLeg(leg *xchain.LegLock, key *xchain.Key, nLockTime uint32, fee uint64) (string, error)
	// SeqBlockAnchorHeightOf reports a Sequentia block's Bitcoin-anchor height
	// (conveyed to the maker for transparency; the maker re-reads it).
	SeqBlockAnchorHeightOf(blockHash string) (int64, error)
}

// LiveSubMakerOps implements SubMakerOps over a real submarine swap.
type LiveSubMakerOps struct{ Sub *xchain.SubmarineSwap }

func (o *LiveSubMakerOps) RunNormal(p xchain.NormalParams, key *xchain.Key, fee uint64) (*xchain.NormalResult, error) {
	return o.Sub.RunNormal(p, key, fee)
}
func (o *LiveSubMakerOps) SeqTip() (int64, error) {
	if o.Sub == nil || o.Sub.SeqChain() == nil {
		return 0, fmt.Errorf("missing SEQ chain")
	}
	return o.Sub.SeqChain().BlockCount()
}
func (o *LiveSubMakerOps) SeqTxConfirmations(txid string) (int, error) {
	if o.Sub == nil || o.Sub.SeqChain() == nil {
		return 0, fmt.Errorf("missing SEQ chain")
	}
	seq := o.Sub.SeqChain()
	bh, err := seq.BlockHashOfTx(txid)
	if err != nil || bh == "" {
		return 0, err
	}
	active, err := seq.BlockOnActiveChain(bh)
	if err != nil {
		return 0, err
	}
	if !active {
		return 0, nil
	}
	return seq.TxConfirmations(txid)
}
func (o *LiveSubMakerOps) SeqOutputUnspent(txid string, vout uint32) (bool, error) {
	if o.Sub == nil || o.Sub.SeqChain() == nil {
		return false, fmt.Errorf("missing SEQ chain")
	}
	return o.Sub.SeqChain().OutputUnspent(txid, vout)
}
func (o *LiveSubMakerOps) WatchSEQClaim(leg *xchain.LegLock) (string, []byte, error) {
	return o.Sub.WatchSEQClaim(leg)
}
func (o *LiveSubMakerOps) ClaimSEQLeg(leg *xchain.LegLock, key *xchain.Key, fee uint64) (string, error) {
	return o.Sub.ClaimSEQLeg(leg, key, fee)
}

// LiveSubTakerOps implements SubTakerOps over a real submarine swap + its SEQ node.
type LiveSubTakerOps struct {
	Sub *xchain.SubmarineSwap
	SEQ *xchain.Chain
}

func (o *LiveSubTakerOps) SeqTip() (int64, error) { return o.SEQ.BlockCount() }
func (o *LiveSubTakerOps) LockSEQLeg(claimPub, refundPub []byte, amountCoins, assetLabel string, locktime uint32) (*xchain.LegLock, string, error) {
	return o.Sub.LockSEQLeg(claimPub, refundPub, amountCoins, assetLabel, locktime)
}
func (o *LiveSubTakerOps) MintInvoice(preimage []byte, amountMsat uint64, cltv uint32, label, desc string) (string, error) {
	return o.Sub.MintInvoice(preimage, amountMsat, cltv, label, desc)
}
func (o *LiveSubTakerOps) AwaitInvoicePaid(label string, timeout time.Duration) (uint64, error) {
	return o.Sub.AwaitInvoicePaid(label, timeout)
}
func (o *LiveSubTakerOps) RefundSEQLeg(leg *xchain.LegLock, key *xchain.Key, nLockTime uint32, fee uint64) (string, error) {
	return o.Sub.RefundReverseSEQ(leg, key, nLockTime, fee)
}
func (o *LiveSubTakerOps) SeqBlockAnchorHeightOf(blockHash string) (int64, error) {
	return o.SEQ.BlockAnchorHeight(blockHash)
}

// --- NORMAL maker -----------------------------------------------------------

// MakerSubmarineParams configures RunMakerSubmarineNormal. Amounts come from the
// SIGNED offer; the courier peer and relay are untrusted beyond it.
type MakerSubmarineParams struct {
	// NewMakerOps binds the settlement engine once H arrives (the maker knows only
	// H, so it builds the SubmarineSwap with NewHashLockFromHash(H)).
	NewMakerOps func(hashH []byte) SubMakerOps
	Crypter     *Crypter
	SeqTip      func() (int64, error)

	AssetHex string // SEQ asset the offer sells
	// SeqAmount is the WHOLE signed offer, in atoms. It is the maximum a taker may
	// take, not the amount every lift settles: the taker names its slice in the
	// terms request and this maker locks exactly that (see MakerSubmarineResult
	// .FilledSeq / .RemainderSeq).
	SeqAmount uint64
	// InvoiceMsat is the BTC-LN the WHOLE offer wants. A partial is priced
	// proportionally from it, so both sides derive the number from the same signed
	// offer rather than trusting a quoted one.
	InvoiceMsat uint64

	SeqLocktimeDelta uint32 // T_seq above the current SEQ tip (default 240)
	MinAnchorDepth   int64  // the funding anchor-depth gate before paying (default 3, >=2)
	Max0ConfAmount   uint64 // 0-conf LP-fronting cap (asset atoms); value <= it skips the bury wait
	SpendFeeAtoms    uint64 // NATIVE-sats target for the maker's asset-claim spend (sized per-asset; default 1000)
	AnchorTimeout    time.Duration
	Ctx              context.Context
	Timing           XcTiming
	Log              func(format string, args ...interface{})
	// OnUpdate is invoked at every value-relevant transition (terms minted, taker
	// leg received, paid/claimed) so the caller can PERSIST the session. Without
	// it a requote-killed submarine maker took its per-lift claim key to the
	// grave: with the taker's HTLC already funded, the redeem script became
	// unreconstructable by anyone and the locked asset was burned outright
	// (seen live 2026-08-11, 6.42 USDX). The cross rail has persisted sessions
	// from the start; this is the submarine rail catching up.
	OnUpdate func(*MakerSubmarineResult)
}

// MakerSubmarineResult is returned even alongside an error, carrying whatever was
// accomplished (for retry: the maker holds P after a successful pay).
type MakerSubmarineResult struct {
	HashH        []byte
	SeqClaimKey  *xchain.Key
	SeqLocktime  uint32
	Preimage     []byte
	SeqClaimTxid string
	Settled      bool
	// The taker's refund pub + funded leg, recorded the moment they arrive: with
	// these persisted the asset-leg script is reconstructable after any crash.
	TakerSeqRefundPub []byte
	SeqLeg            *xchain.LegLock
	Bolt11            string
	InvoiceMsat       uint64
	AssetHex          string

	// FilledSeq / FilledMsat are what THIS lift settled: the asset atoms received
	// and the invoice msat paid. For a whole-HTLC lift they equal the offer.
	FilledSeq  uint64
	FilledMsat uint64
	// RemainderSeq is what is left of the offer after this lift. Non-zero means
	// the caller should RE-REST that much rather than retire the offer — the
	// supervisor does exactly this on the cross rail, which is where partial fills
	// are already proven end to end.
	RemainderSeq uint64
}

func (p *MakerSubmarineParams) logf(format string, args ...interface{}) {
	if p.Log != nil {
		p.Log(format, args...)
	}
}

// RunMakerSubmarineNormal executes the NORMAL submarine handshake as the maker:
// advertise per-lift terms with a fresh SEQ-claim key, receive the taker's funded
// asset HTLC + BOLT11, and settle (verify -> anchor-gate -> pay -> claim) via
// SubmarineSwap.RunNormal. `in` delivers sealed courier frames for this session.
func RunMakerSubmarineNormal(p MakerSubmarineParams, in <-chan []byte, send XcSend) (*MakerSubmarineResult, error) {
	p.Timing.setDefaults()
	if p.NewMakerOps == nil || p.Crypter == nil || p.SeqTip == nil {
		return nil, errors.New("maker submarine: incomplete params")
	}
	if p.AssetHex == "" || p.SeqAmount == 0 || p.InvoiceMsat == 0 {
		return nil, errors.New("maker submarine: offer amounts required")
	}
	if p.SeqLocktimeDelta == 0 {
		p.SeqLocktimeDelta = 240
	}
	if p.MinAnchorDepth < 2 {
		p.MinAnchorDepth = 3
	}
	if p.SpendFeeAtoms == 0 {
		p.SpendFeeAtoms = 1000
	}
	if p.AnchorTimeout <= 0 {
		// The maker must WAIT for the taker's asset funding to bury to
		// MinAnchorDepth Bitcoin blocks before it pays; a zero timeout would make
		// the gate fail on the first check. ~1 Bitcoin block/min, several deep.
		p.AnchorTimeout = 20 * time.Minute
	}
	recv := chanRecv(in)
	res := &MakerSubmarineResult{}

	// 1. Terms request -> mint per-lift terms with a FRESH SEQ-claim key.
	//
	// PARTIAL FILLS. The request now carries the slice the taker wants
	// (XcMsg.SeqAmount, a field the cross rail already uses). It used to carry no
	// fields at all, so the maker had nothing to size by and locked the WHOLE
	// offer on every lift — a taker wanting a tenth of an offer either took all of
	// it or nothing. Zero (or the whole) keeps the classic whole-HTLC lift, so an
	// older taker that sends an empty request is unaffected.
	req, err := recvXcType(recv, p.Crypter, XcSubTermsRequest, p.Timing.TermsReqWait)
	if err != nil {
		return res, err
	}
	takeSeq := req.SeqAmount
	if takeSeq == 0 {
		takeSeq = p.SeqAmount
	}
	if takeSeq > p.SeqAmount {
		sendXcFail(p.Crypter, send, "BAD_AMOUNT", "requested slice exceeds the offer")
		return res, fmt.Errorf("submarine maker: take %d exceeds the offer's %d", takeSeq, p.SeqAmount)
	}
	// Price the slice from the SIGNED offer's ratio, rounding in the direction that
	// favours us — we RECEIVE the asset and PAY the invoice, so the invoice floors.
	// The taker recomputes this identically and requires it exactly, so neither
	// side has to trust a quoted price.
	invoiceMsat := ProportionalBtcFloor(p.InvoiceMsat, takeSeq, p.SeqAmount)
	if invoiceMsat == 0 {
		sendXcFail(p.Crypter, send, "DUST", "that slice prices to zero")
		return res, fmt.Errorf("submarine maker: take %d of %d prices to 0 msat", takeSeq, p.SeqAmount)
	}
	res.FilledSeq = takeSeq
	res.FilledMsat = invoiceMsat
	res.RemainderSeq = p.SeqAmount - takeSeq
	makerSeqClaim, err := xchain.NewKey()
	if err != nil {
		return res, err
	}
	res.SeqClaimKey = makerSeqClaim
	seqTip, err := p.SeqTip()
	if err != nil {
		return res, err
	}
	seqLocktime := uint32(seqTip) + p.SeqLocktimeDelta
	res.SeqLocktime = seqLocktime

	if err := sendXc(&XcMsg{
		Type:             XcSubTerms,
		MakerSeqClaimPub: hex.EncodeToString(makerSeqClaim.PubKey()),
		SeqLocktime:      seqLocktime,
		SeqAmount:        takeSeq,
		BtcAmount:        invoiceMsat,
		MinAnchorDepth:   uint32(p.MinAnchorDepth),
	}, p.Crypter, send); err != nil {
		return res, err
	}
	p.logf("submarine maker: sent terms (seq_amount=%d of %d, invoice_msat=%d, seq_locktime=%d, min_anchor_depth=%d)",
		takeSeq, p.SeqAmount, invoiceMsat, seqLocktime, p.MinAnchorDepth)
	res.AssetHex = p.AssetHex
	res.InvoiceMsat = invoiceMsat
	if p.OnUpdate != nil {
		p.OnUpdate(res) // the claim key is minted: from here a crash must never lose it
	}

	// 2. Receive the taker's funded asset HTLC + the BOLT11 to pay.
	funded, err := recvXcType(recv, p.Crypter, XcSubAssetFunded, p.Timing.BtcFundWait)
	if err != nil {
		return res, err
	}
	hashH, err := hex.DecodeString(funded.HashH)
	if err != nil || len(hashH) != 32 {
		sendXcFail(p.Crypter, send, "BAD_HASH", "hash_h must be 32-byte hex")
		return res, errors.New("submarine maker: bad hash_h")
	}
	res.HashH = hashH
	takerSeqRefundPub, err := hex.DecodeString(funded.TakerSeqRefundPub)
	if err != nil || len(takerSeqRefundPub) != 33 {
		sendXcFail(p.Crypter, send, "BAD_PUBKEY", "taker_seq_refund_pub must be 33-byte hex")
		return res, errors.New("submarine maker: bad taker_seq_refund_pub")
	}
	leg := funded.Leg
	if leg == nil || funded.Bolt11 == "" {
		sendXcFail(p.Crypter, send, "MISSING_LEG", "asset leg and bolt11 are required")
		return res, errors.New("submarine maker: missing asset leg / bolt11")
	}
	// Bind the leg to the SIGNED offer: amount + asset must match our terms; the
	// script/locktime/P2SH/value are re-derived and byte-checked inside RunNormal
	// (VerifySEQLeg) against the terms we pass, so a lying taker cannot inflate.
	if leg.Amount != takeSeq {
		sendXcFail(p.Crypter, send, "BAD_AMOUNT", "asset leg amount != agreed slice")
		return res, fmt.Errorf("submarine maker: asset leg amount %d != agreed slice %d", leg.Amount, takeSeq)
	}
	if leg.Asset != "" && leg.Asset != p.AssetHex {
		sendXcFail(p.Crypter, send, "BAD_ASSET", "asset leg asset != offer")
		return res, fmt.Errorf("submarine maker: asset leg asset %s != offer %s", leg.Asset, p.AssetHex)
	}
	script, err := hex.DecodeString(leg.RedeemScript)
	if err != nil {
		sendXcFail(p.Crypter, send, "BAD_SCRIPT", "redeem_script must be hex")
		return res, errors.New("submarine maker: bad redeem_script")
	}

	res.TakerSeqRefundPub = takerSeqRefundPub
	res.SeqLeg = &xchain.LegLock{Script: script,
		Funded:   &xchain.FundedHTLC{TxID: leg.Txid, Vout: leg.Vout, Amount: leg.Amount, AssetID: p.AssetHex},
		Locktime: seqLocktime}
	res.Bolt11 = funded.Bolt11
	if p.OnUpdate != nil {
		p.OnUpdate(res) // the taker's leg is known: a crash between here and the claim is now recoverable
	}

	// 3. Settle: verify -> wait anchor-buried -> pay -> claim.
	ops := p.NewMakerOps(hashH)
	nr, err := ops.RunNormal(xchain.NormalParams{
		HashH:             hashH,
		MakerSeqClaimPub:  makerSeqClaim.PubKey(),
		TakerSeqRefundPub: takerSeqRefundPub,
		SeqRedeemScript:   script,
		SeqLocktime:       seqLocktime,
		SeqTxID:           leg.Txid,
		SeqVout:           leg.Vout,
		SeqAmountAtoms:    takeSeq,
		SeqAssetID:        p.AssetHex,
		SeqMinConf:        1,
		Bolt11:            funded.Bolt11,
		InvoiceMsat:       invoiceMsat,
		MinAnchorDepth:    p.MinAnchorDepth,
		Max0ConfAmount:    p.Max0ConfAmount,
		AnchorTimeout:     p.AnchorTimeout,
		// Pass the NATIVE-sats target; SubmarineSwap.ClaimSEQLeg sizes it into the
		// leg's own asset via the fee market and clamps it to half the leg (so a
		// valuable asset never trips maxfeerate, nor a small leg go negative).
	}, makerSeqClaim, p.SpendFeeAtoms)
	if nr != nil {
		res.Preimage = nr.Preimage
		res.SeqClaimTxid = nr.SeqClaimTxID
	}
	if p.OnUpdate != nil {
		p.OnUpdate(res) // paid/claimed material (P, claim txid) — persist before any further wait
	}
	if err != nil {
		sendXcFail(p.Crypter, send, "SETTLE_FAILED", err.Error())
		return res, fmt.Errorf("submarine maker settle: %w", err)
	}
	if subBurial, ok := ops.(seqSubBurialOps); ok {
		p.logf("submarine maker: broadcast asset claim %s; waiting for %d confirmations before settling", res.SeqClaimTxid, MinSeqClaimDepth)
		finalTxid, berr := waitSubmarineSEQClaimBuried(p.Ctx, subBurial, res.SeqLeg, makerSeqClaim, p.SpendFeeAtoms, seqLocktime, res.SeqClaimTxid,
			func(updated string) {
				res.SeqClaimTxid = updated
				if p.OnUpdate != nil {
					p.OnUpdate(res)
				}
			}, p.Timing, p.logf)
		if berr != nil {
			return res, fmt.Errorf("submarine maker claim %s burial: %w", finalTxid, berr)
		}
		res.SeqClaimTxid = finalTxid
	}
	res.Settled = true
	if p.OnUpdate != nil {
		p.OnUpdate(res)
	}
	p.logf("submarine maker: settled, claimed asset in %s (buried)", res.SeqClaimTxid)

	// 4. Courtesy notice (the taker already has its BTC-LN).
	_ = sendXc(&XcMsg{Type: XcSubSettled, SettleTxid: res.SeqClaimTxid}, p.Crypter, send)
	return res, nil
}

// --- NORMAL taker -----------------------------------------------------------

// TakerSubmarineParams configures RunTakerSubmarineNormal. Expectations come from
// the SIGNED offer the taker verified before lifting.
type TakerSubmarineParams struct {
	Ops     SubTakerOps
	Crypter *Crypter

	Secret       []byte      // 32-byte preimage P (taker chooses; the invoice is minted on it)
	SeqRefundKey *xchain.Key // refunds the asset HTLC after T_seq

	ExpectAsset       string // SEQ asset hex the offer sells (required)
	ExpectSeqAmount   uint64 // atoms the WHOLE signed offer promises (required)
	ExpectInvoiceMsat uint64 // BTC-LN the WHOLE offer pays (a slice is priced from this)

	// TakeSeqAmount is the slice of the offer to sell (asset atoms). 0 (or a value
	// at/above the whole) sells into the WHOLE offer, reducing to the classic
	// whole-HTLC lift. For a partial the maker pays
	// ProportionalBtcFloor(ExpectInvoiceMsat, TakeSeqAmount, ExpectSeqAmount) —
	// floor, in the maker's favour since the MAKER PAYS here — and we fund exactly
	// TakeSeqAmount of the asset. We recompute that figure from OUR OWN verified
	// offer values and require it exactly, so a maker cannot re-price the slice.
	TakeSeqAmount uint64

	MinSeqClaimWindow uint32 // refuse terms whose T_seq leaves less than this window (default 120)
	InvoiceCLTV       uint32 // min_final_cltv on the minted invoice (0 = node default)
	SpendFeeAtoms     uint64 // refund fee (default 1000)
	Timing            XcTiming
	Log               func(format string, args ...interface{})

	// OnAssetFunded is invoked the moment the asset HTLC is funded, so the caller
	// persists the leg + keys + secret before the (potentially long) settle wait.
	OnAssetFunded func(*TakerSubmarineResult)
}

// TakerSubmarineResult is returned even alongside an error once the asset HTLC is
// funded, so the caller can persist it and refund after T_seq.
type TakerSubmarineResult struct {
	Terms        *XcMsg
	SeqLeg       *xchain.LegLock
	SeqBlock     string
	SeqLocktime  uint32
	Bolt11       string
	InvoiceLabel string
	PaidMsat     uint64
	Settled      bool

	// FilledSeq / FilledMsat are what THIS lift sold: the asset atoms funded and
	// the invoice msat minted for them. Equal to the whole offer on a whole-HTLC
	// lift; the caller reports these rather than the offer's headline size.
	FilledSeq  uint64
	FilledMsat uint64
}

func (p *TakerSubmarineParams) logf(format string, args ...interface{}) {
	if p.Log != nil {
		p.Log(format, args...)
	}
}

// RunTakerSubmarineNormal executes the NORMAL submarine handshake as the taker:
// request terms, mint a BOLT11 on P, fund the asset HTLC (claim=maker), announce
// both, and wait for the invoice to be paid (its BTC-LN). If the maker never pays
// before T_seq, the caller refunds the asset HTLC (RefundTakerSubmarine).
func RunTakerSubmarineNormal(p TakerSubmarineParams, send XcSend, recv XcRecv) (*TakerSubmarineResult, error) {
	p.Timing.setDefaults()
	if p.Ops == nil || p.Crypter == nil || len(p.Secret) != 32 || p.SeqRefundKey == nil {
		return nil, errors.New("taker submarine: incomplete params")
	}
	if p.ExpectAsset == "" || p.ExpectSeqAmount == 0 || p.ExpectInvoiceMsat == 0 {
		return nil, errors.New("taker submarine: offer expectations required")
	}
	if p.MinSeqClaimWindow == 0 {
		p.MinSeqClaimWindow = 120
	}
	if p.SpendFeeAtoms == 0 {
		p.SpendFeeAtoms = 1000
	}
	res := &TakerSubmarineResult{}

	// PARTIAL FILLS. Decide the slice up front and TELL the maker: the request used
	// to carry no fields at all, so the maker had nothing to size by and locked the
	// whole offer every time. XcMsg already carries SeqAmount — the cross rail uses
	// exactly this field — so nothing new goes on the wire.
	takeSeq := p.TakeSeqAmount
	if takeSeq == 0 || takeSeq > p.ExpectSeqAmount {
		takeSeq = p.ExpectSeqAmount
	}
	// Price it OURSELVES from the signed offer. Whatever the maker quotes, this is
	// the only number we will accept.
	wantMsat := ProportionalBtcFloor(p.ExpectInvoiceMsat, takeSeq, p.ExpectSeqAmount)
	if wantMsat == 0 {
		return res, fmt.Errorf("%w: take %d of %d prices to 0 msat (dust)", ErrXcBadTerms, takeSeq, p.ExpectSeqAmount)
	}
	res.FilledSeq, res.FilledMsat = takeSeq, wantMsat

	// 1. Request terms, naming the slice.
	//
	// WIRE NOTE: seq_amount must ride as a JSON NUMBER. Go's json.Unmarshal
	// rejects a quoted string into a uint64 field, leaving 0 — which here would
	// silently read as "the whole offer" and lock far more than intended.
	if err := sendXc(&XcMsg{Type: XcSubTermsRequest, SeqAmount: takeSeq}, p.Crypter, send); err != nil {
		return res, err
	}
	terms, err := recvXcType(recv, p.Crypter, XcSubTerms, p.Timing.TermsWait)
	if err != nil {
		return res, err
	}
	res.Terms = terms

	// 2. Validate terms against the signed offer.
	makerSeqClaimPub, err := hex.DecodeString(terms.MakerSeqClaimPub)
	if err != nil || len(makerSeqClaimPub) != 33 {
		sendXcFail(p.Crypter, send, "BAD_PUBKEY", "maker_seq_claim_pub must be 33-byte hex")
		return res, fmt.Errorf("%w: maker_seq_claim_pub", ErrXcBadTerms)
	}
	if terms.SeqAmount != takeSeq {
		sendXcFail(p.Crypter, send, "BAD_AMOUNT", "seq_amount != the slice we asked for")
		return res, fmt.Errorf("%w: seq_amount %d != the %d we asked for", ErrXcBadTerms, terms.SeqAmount, takeSeq)
	}
	// The maker must pay the proportional invoice we derived from the SIGNED offer.
	// A maker that quotes anything else is re-pricing the slice; refuse before a
	// single atom is committed. (An older maker sends no BtcAmount at all, which is
	// only acceptable for a whole-offer lift, where the price cannot have moved.)
	if terms.BtcAmount != 0 && terms.BtcAmount != wantMsat {
		sendXcFail(p.Crypter, send, "BAD_AMOUNT", "invoice_msat != the offer's proportional price")
		return res, fmt.Errorf("%w: maker priced the slice at %d msat, the offer's ratio gives %d",
			ErrXcBadTerms, terms.BtcAmount, wantMsat)
	}
	if terms.BtcAmount == 0 && takeSeq != p.ExpectSeqAmount {
		sendXcFail(p.Crypter, send, "NO_PARTIAL", "this maker does not price partial fills")
		return res, fmt.Errorf("%w: maker did not price the partial slice", ErrXcBadTerms)
	}
	seqTip, err := p.Ops.SeqTip()
	if err != nil {
		return res, err
	}
	if terms.SeqLocktime <= uint32(seqTip) || terms.SeqLocktime-uint32(seqTip) < p.MinSeqClaimWindow {
		sendXcFail(p.Crypter, send, "BAD_LOCKTIME", "seq_locktime leaves too small a refund window")
		return res, fmt.Errorf("%w: seq_locktime %d vs tip %d (min window %d)", ErrXcBadTerms, terms.SeqLocktime, seqTip, p.MinSeqClaimWindow)
	}
	res.SeqLocktime = terms.SeqLocktime

	// 3. Mint the BOLT11 on P (payment_hash = H); we receive its BTC-LN.
	h := sha256.Sum256(p.Secret)
	label := "seqob-sub-normal-" + hex.EncodeToString(h[:8])
	res.InvoiceLabel = label
	bolt11, err := p.Ops.MintInvoice(p.Secret, wantMsat, p.InvoiceCLTV, label, "SeqOB submarine (asset -> BTC-LN)")
	if err != nil {
		return res, fmt.Errorf("taker submarine mint invoice: %w", err)
	}
	res.Bolt11 = bolt11

	// 4. Fund the asset HTLC (claim=maker, refund=taker).
	seqLeg, seqBlock, err := p.Ops.LockSEQLeg(makerSeqClaimPub, p.SeqRefundKey.PubKey(), atomsToCoins(takeSeq), p.ExpectAsset, terms.SeqLocktime)
	if seqLeg != nil {
		res.SeqLeg = seqLeg
		res.SeqBlock = seqBlock
		if p.OnAssetFunded != nil {
			p.OnAssetFunded(res)
		}
	}
	if err != nil {
		return res, fmt.Errorf("taker submarine lock asset HTLC: %w", err)
	}
	p.logf("submarine taker: asset HTLC funded %s:%d in block %s", seqLeg.Funded.TxID, seqLeg.Funded.Vout, seqBlock)

	// 5. Announce the funded leg + the invoice.
	anchorHeight, _ := p.Ops.SeqBlockAnchorHeightOf(seqBlock)
	if err := sendXc(&XcMsg{
		Type:              XcSubAssetFunded,
		HashH:             hex.EncodeToString(h[:]),
		TakerSeqRefundPub: hex.EncodeToString(p.SeqRefundKey.PubKey()),
		Bolt11:            bolt11,
		Leg: &XcLeg{
			Txid:         seqLeg.Funded.TxID,
			Vout:         seqLeg.Funded.Vout,
			Amount:       seqLeg.Funded.Amount,
			Asset:        p.ExpectAsset,
			RedeemScript: hex.EncodeToString(seqLeg.Script),
			Locktime:     seqLeg.Locktime,
			BlockHash:    seqBlock,
			AnchorHeight: anchorHeight,
		},
	}, p.Crypter, send); err != nil {
		return res, err
	}

	// 6. Wait for our invoice to be paid (the BTC-LN we wanted). If it never pays
	// before the anchor+claim window, the caller refunds the asset HTLC after T_seq.
	paid, err := p.Ops.AwaitInvoicePaid(label, p.Timing.BtcConfWait)
	if err != nil {
		return res, fmt.Errorf("taker submarine await payment (refund asset after T_seq): %w", err)
	}
	res.PaidMsat = paid
	res.Settled = true
	p.logf("submarine taker: received %d msat over BTC-LN; asset claimed by maker", paid)
	return res, nil
}

// RefundTakerSubmarine reclaims the taker's asset HTLC via its CLTV branch after
// T_seq, for a NORMAL swap where the maker never paid. Mirrors RefundTakerBTC.
func RefundTakerSubmarine(ops SubTakerOps, leg *xchain.LegLock, key *xchain.Key, seqLocktime uint32, spendFeeAtoms uint64) (string, error) {
	tip, err := ops.SeqTip()
	if err != nil {
		return "", err
	}
	if uint32(tip) < seqLocktime {
		return "", fmt.Errorf("%w: seq tip %d < T_seq %d", ErrXcRefundNotDue, tip, seqLocktime)
	}
	fee := spendFeeAtoms
	if leg != nil && leg.Funded != nil {
		fee = xcSafeFee(spendFeeAtoms, leg.Funded.Amount)
	}
	return ops.RefundSEQLeg(leg, key, seqLocktime, fee)
}

// chanRecv adapts a <-chan []byte to the XcRecv signature used by recvXcType.
func chanRecv(in <-chan []byte) XcRecv {
	return func(timeout time.Duration) ([]byte, error) {
		select {
		case sealed, ok := <-in:
			if !ok {
				return nil, errors.New("session closed")
			}
			return sealed, nil
		case <-time.After(timeout):
			return nil, errors.New("courier timeout")
		}
	}
}
