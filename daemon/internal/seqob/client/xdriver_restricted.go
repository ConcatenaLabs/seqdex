package client

// xdriver_restricted.go runs a restricted (OpenAMP) asset's swap for on-chain
// BTC over the relay courier (offer member 29, RestrictedTerms, with the BTC
// sentinel as quote). The Bitcoin side is the proven pkg/xchain HTLC, with a
// time lock T_btc. The Sequentia side is the asset's policy server's swap HTLC
// and fee pot (pkg/restricted, pkg/covenant/htlc.go): the seller locks it as a
// move of its own coin, co-signed by the policy server; the buyer claims it
// with the secret and the policy server's signature, which is the transfer
// decision; after T_seq anyone sends it home, with no key.
//
// The buyer of the asset pays the BTC, holds the secret and locks first, in
// both directions:
//
//	BUY   (TRADE_DIR_SELL: the maker sells; the taker buys and holds s)
//	  taker -> terms_request{taker_aid}
//	  maker  : the taker may receive the amount from it (eligibility), else fail
//	  maker -> terms{maker_btc_claim_pub, btc_locktime T_btc, amounts, pot}
//	  taker  : may itself receive (eligibility); locks BTC, waits its confirmation
//	  taker -> btc_leg_funded{hash_h, leg(BTC), taker_btc_refund_pub}
//	  maker  : verifies the BTC leg; waits for its anchor to reach it; locks the
//	           HTLC and pot with T_seq (PickTSeq)
//	  maker -> seq_leg_locked{leg(HTLC, T_seq), pot_vout, payout}
//	  taker  : rebuilds both from the terms; anchor gate; claims before the
//	           cut-off (revealing s in the pot's witness)
//	  maker  : reads s from the pot's spend and claims the BTC at once; or, with
//	           no claim by T_seq, sends both home
//
//	SELL  (TRADE_DIR_BUY: the maker buys and holds s; the taker sells)
//	  taker -> terms_request{taker_aid, taker_btc_claim_pub}
//	  maker  : may receive the amount from the taker, else fail; locks BTC
//	  maker -> btc_leg_locked{hash_h, leg(BTC), maker_refund_pub, T_btc, amounts, pot}
//	  taker  : verifies the BTC leg; waits for its anchor; locks the HTLC and pot
//	  taker -> seq_leg_funded{leg(HTLC, T_seq), pot_vout, payout}
//	  maker  : rebuilds; anchor gate; claims before the cut-off
//	  maker -> secret_revealed{preimage}
//	  taker  : claims the BTC at once (s also read from the pot's spend); or
//	           sends both home after T_seq
//
// Every lock is a Unix time, on one clock for both chains, with
// T_btc - T_seq >= 24 h. The buyer never reveals s after T_seq - 1 h, nor once
// Bitcoin's median time is within 12 h of T_btc.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

// MinBTCLegDepth is the least burial of the BTC leg before the seller locks
// the asset. At 0 the payer can replace its lock in the mempool after the
// seller locks; at 1 a one-block reorg, the common orphan, can remove it.
// Greater depth reduces reorg risk without eliminating it. The seller checks
// the BTC leg in the best chain after every wait and just before locking.
// If Bitcoin replaces the anchor of the Sequentia lock block, that block
// leaves the chain. Its transactions remain valid, return to the mempool,
// and can be re-mined without the BTC leg (ConcatenaLabs/seqdex#136).
const MinBTCLegDepth = 2

// RestrictedSwap is what a restricted swap's driver needs on either side.
type RestrictedSwap struct {
	Ops     XcOps             // the BTC leg and the anchor reads
	Party   *restricted.Party // this side's account, enclave key, node and wallet
	Crypter *Crypter
	Ctx     context.Context

	// BtcMedianTime reads Bitcoin's median time past.
	BtcMedianTime func() (int64, error)

	Value      uint64 // the asset's atoms traded
	BtcAmount  uint64 // sats
	PotAsset   string // display hex, from the signed offer
	PotAmount  uint64
	RfaPerVb   uint64 // the Sequentia fee rate, reference atoms per vbyte
	BtcFee     uint64 // sats for a BTC claim or refund
	MinBTCConf int

	Timing XcTiming
	Log    func(format string, args ...interface{})

	// OnUpdate is called whenever the swap gains recoverable state: persist it.
	OnUpdate func(*RestrictedResult)
	// OnUpdateErr, when set, persists recoverable state and returns any write
	// error. Pre-broadcast persistence calls fail closed when OnUpdateErr
	// returns an error (refusing to broadcast). When nil, OnUpdate is used.
	OnUpdateErr func(*RestrictedResult) error
}

// RestrictedResult is a restricted swap's state as its side persists it.
type RestrictedResult struct {
	HashH        string
	Secret       string // the buyer's from the start; the seller's once read
	TBtc, TSeq   uint32
	BtcLeg       *xchain.LegLock
	BtcLegHeight int64
	BtcKeyHex    string // this side's BTC key: the buyer's refund key, the seller's claim key
	Terms        *restricted.SwapTerms
	Locked       *restricted.Locked // the seller's lock
	// HTLCAt and PotAt are the lock's outputs, as the buyer learnt them.
	HTLCAt, PotAt *restricted.Outpoint
	// HTLCBlockHash records the lock's confirming block hash when known,
	// allowing spender scans to start at the lock's height even without -txindex.
	HTLCBlockHash string `json:",omitempty"`
	SeqClaimTxid  string
	// SeqClaimRaw holds the signed Sequentia claim transaction hex persisted
	// before broadcast so an eviction after the cut-off can be rebroadcast
	// without re-requesting a policy co-signature.
	SeqClaimRaw   string `json:",omitempty"`
	BtcClaimTxid       string
	BtcRefundTxid      string `json:",omitempty"`
	BtcLockAbsentSince int64  `json:"btc_lock_absent_since,omitempty"`
	Refunds            []string
	// FundingStarted is persisted right before broadcasting this side's own
	// lock (HTLC+pot for seller, BTC leg for buyer) so ResumeRestricted can
	// distinguish a clean pre-funding abort from a crash during lock broadcast.
	FundingStarted bool `json:",omitempty"`
	// ReserveLockPending is persisted true before broadcasting a seller lock
	// and cleared once the refund reserve outputs are persistently locked in
	// the wallet, so resume retries locking only when needed without spamming
	// lockunspent or blocking settlement.
	ReserveLockPending bool `json:",omitempty"`
	Settled            bool
	// Role is this side's part: "seller" (it locks the asset and claims the
	// BTC) or "buyer" (it locks the BTC and claims the asset).
	Role string
	// Asset is the restricted asset traded (display hex).
	Asset string
	// Ended says why a swap that did not settle needs nothing more: every
	// coin it locked is home. ResumeRestricted skips it.
	Ended string
}

// Pending reports whether a saved swap may still need this side to act.
func (res *RestrictedResult) Pending() bool { return !res.Settled && res.Ended == "" }

func (r *RestrictedSwap) logf(f string, a ...interface{}) {
	if r.Log != nil {
		r.Log(f, a...)
	}
}

func (r *RestrictedSwap) updateErr(res *RestrictedResult) error {
	if r.OnUpdateErr != nil {
		return r.OnUpdateErr(res)
	}
	if r.OnUpdate != nil {
		r.OnUpdate(res)
	}
	return nil
}

func (r *RestrictedSwap) update(res *RestrictedResult) {
	if err := r.updateErr(res); err != nil {
		r.logf("state write failed: %v", err)
	}
}

func (r *RestrictedSwap) defaults() error {
	r.Timing.setDefaults()
	if r.Ctx == nil {
		r.Ctx = context.Background()
	}
	if r.Ops == nil || r.Party == nil || r.Crypter == nil || r.BtcMedianTime == nil {
		return errors.New("restricted swap: incomplete params")
	}
	if r.Value == 0 || r.BtcAmount == 0 || r.PotAsset == "" || r.PotAmount == 0 || r.RfaPerVb == 0 {
		return errors.New("restricted swap: amounts, pot and fee rate required")
	}
	if r.BtcFee == 0 {
		r.BtcFee = 1000
	}
	if r.MinBTCConf < MinBTCLegDepth {
		r.MinBTCConf = MinBTCLegDepth
	}
	return nil
}

// checkPotCoversClaim refuses a swap whose fee pot cannot cover a claim
// transaction (500 vB, matching BuildSignedClaim) at this party's own fee rate
// (matching restricted.BuildClaim's Fee < PotValue requirement).
func (r *RestrictedSwap) checkPotCoversClaim() error {
	if r.Party == nil || r.Party.Node == nil || r.Party.Node.Chain == nil {
		return errors.New("restricted swap: node chain required to check pot fee")
	}
	claimFee, err := r.Party.Node.FeeAtoms(r.PotAsset, 500, r.RfaPerVb)
	if err != nil {
		return err
	}
	if claimFee >= r.PotAmount {
		return fmt.Errorf("%w: the claim fee %d in %s does not fit in the pot %d", ErrXcBadTerms, claimFee, r.PotAsset, r.PotAmount)
	}
	return nil
}

// checkTBtc is what the BTC payer's counterparty and the BTC payer each check
// of T_btc before anything is locked: far enough ahead for a T_seq at least
// MinTSeqAhead ahead and a day before T_btc, with an hour to spare for the BTC
// leg's confirmation, and no further than 48 h.
func checkTBtc(now time.Time, tBtc uint32) error {
	min := now.Add(restricted.BtcAfterSeq + restricted.MinTSeqAhead + time.Hour).Unix()
	max := now.Add(48 * time.Hour).Unix()
	if int64(tBtc) < min || int64(tBtc) > max {
		return fmt.Errorf("%w: T_btc %d is not between %d and %d", ErrXcBadTerms, tBtc, min, max)
	}
	return nil
}

// eligible asks the policy server whether aid may receive the amount from
// sender, and returns a refusal sentence when it may not.
func (r *RestrictedSwap) eligible(aid, sender string) error {
	e, err := r.Party.Policy.Eligible(r.Party.Asset, aid, sender, r.Value)
	if err != nil {
		return err
	}
	if !e.Eligible {
		return fmt.Errorf("not_eligible: %s", e.Reason)
	}
	return nil
}

// fundDeadline is the context the seller's anchor wait runs under: past
// T_btc - 24 h - MinTSeqAhead, no T_seq is possible.
func (r *RestrictedSwap) fundDeadline(tBtc uint32) (context.Context, context.CancelFunc) {
	at := time.Unix(int64(tBtc), 0).Add(-restricted.BtcAfterSeq - restricted.MinTSeqAhead)
	return context.WithDeadline(r.Ctx, at)
}

func chanRecvCtx(ctx context.Context, in <-chan []byte) XcRecv {
	return func(timeout time.Duration) ([]byte, error) {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case sealed, ok := <-in:
			if !ok {
				return nil, errors.New("session closed")
			}
			return sealed, nil
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %v", ErrXcCanceled, ctx.Err())
		case <-timer.C:
			return nil, errors.New("courier timeout")
		}
	}
}

// sellerLock waits until our node's anchor reaches the BTC leg's height, then
// locks the HTLC and pot, and waits for the lock's confirmation.
//
// reverify checks the BTC leg again in the best chain (same outpoint, script
// and amount, buried MinBTCConf deep) and returns its height: it runs after
// every anchor wait, so the asset is never locked against a leg a reorg or a
// replacement removed meanwhile.
func (r *RestrictedSwap) sellerLock(res *RestrictedResult, terms restricted.SwapTerms, hp int64, reverify func() (int64, error)) (*restricted.Locked, string, error) {
	return r.sellerLockReserved(res, terms, hp, reverify, nil)
}

func (r *RestrictedSwap) sellerLockReserved(res *RestrictedResult, terms restricted.SwapTerms, hp int64, reverify func() (int64, error), resv *restricted.LockReservation) (*restricted.Locked, string, error) {
	ctx, cancel := r.fundDeadline(res.TBtc)
	defer cancel()
	for {
		if err := waitSeqAnchorReachesBTCLeg(ctx, r.Ops, hp, fundWindow{}, r.Timing, r.logf); err != nil {
			return nil, "", fmt.Errorf("asset not locked: %w", err)
		}
		h, err := reverify()
		if err != nil {
			return nil, "", fmt.Errorf("asset not locked: the BTC leg no longer verifies: %w", err)
		}
		if h == hp {
			break
		}
		r.logf("the BTC leg moved from height %d to %d: waiting for the anchor again", hp, h)
		hp, res.BtcLegHeight = h, h
		r.update(res)
	}
	tSeq, err := restricted.PickTSeq(r.Party.Node.Now(), res.TBtc)
	if err != nil {
		return nil, "", err
	}
	terms.TSeq = tSeq
	prevTSeq, prevLocked, prevTerms := res.TSeq, res.Locked, res.Terms
	prevHTLCAt, prevPotAt, prevStarted := res.HTLCAt, res.PotAt, res.FundingStarted
	prevReservePending := res.ReserveLockPending
	var builtLocked *restricted.Locked
	beforeBroadcast := func(l *restricted.Locked) error {
		termsCopy := l.Terms
		res.TSeq = tSeq
		res.Locked = l
		res.Terms = &termsCopy
		res.HTLCAt = &restricted.Outpoint{Txid: l.Txid, Vout: l.HTLCVout}
		res.PotAt = &restricted.Outpoint{Txid: l.Txid, Vout: l.PotVout}
		res.FundingStarted = true
		res.ReserveLockPending = true
		if uerr := r.updateErr(res); uerr != nil {
			res.TSeq, res.Locked, res.Terms = prevTSeq, prevLocked, prevTerms
			res.HTLCAt, res.PotAt, res.FundingStarted = prevHTLCAt, prevPotAt, prevStarted
			res.ReserveLockPending = prevReservePending
			return fmt.Errorf("persist lock before broadcast: %w", uerr)
		}
		builtLocked = l
		return nil
	}
	var locked *restricted.Locked
	if resv != nil {
		locked, err = r.Party.LockReservedWithHook(terms, resv, beforeBroadcast)
	} else {
		locked, err = r.Party.LockWithHook(terms, r.RfaPerVb, beforeBroadcast)
	}
	reserveLockFailed := false
	if err != nil {
		var rle *restricted.ReserveLockError
		if locked != nil && errors.As(err, &rle) {
			reserveLockFailed = true
			r.logf("warning: %v (lock %s is broadcast; continuing)", rle, locked.Txid)
		} else {
			var defRej *xchain.DefiniteBroadcastRejectionError
			if builtLocked != nil && errors.As(err, &defRej) {
				if resv != nil {
					if rerr := resv.Release(); rerr != nil {
						// Keep pre-broadcast state persisted if unlocking wallet coins failed.
						return nil, "", fmt.Errorf("lock: %w (release lock reservation failed: %v)", err, rerr)
					}
				}
				res.TSeq, res.Locked, res.Terms = prevTSeq, prevLocked, prevTerms
				res.HTLCAt, res.PotAt, res.FundingStarted = prevHTLCAt, prevPotAt, prevStarted
				res.ReserveLockPending = prevReservePending
				if rerr := r.updateErr(res); rerr != nil {
					termsCopy := builtLocked.Terms
					res.TSeq, res.Locked, res.Terms = tSeq, builtLocked, &termsCopy
					res.HTLCAt = &restricted.Outpoint{Txid: builtLocked.Txid, Vout: builtLocked.HTLCVout}
					res.PotAt = &restricted.Outpoint{Txid: builtLocked.Txid, Vout: builtLocked.PotVout}
					res.FundingStarted = true
					res.ReserveLockPending = true
					return nil, "", fmt.Errorf("lock: %w (rollback state write failed: %v)", err, rerr)
				}
			}
			return nil, "", fmt.Errorf("lock: %w", err)
		}
	}
	termsCopy := locked.Terms
	res.TSeq, res.Locked, res.Terms = tSeq, locked, &termsCopy
	res.HTLCAt = &restricted.Outpoint{Txid: locked.Txid, Vout: locked.HTLCVout}
	res.PotAt = &restricted.Outpoint{Txid: locked.Txid, Vout: locked.PotVout}
	res.ReserveLockPending = reserveLockFailed
	r.update(res)
	r.logf("locked %d of %s in the HTLC %s:%d, T_seq %d", r.Value, r.Party.Asset, locked.Txid, locked.HTLCVout, tSeq)
	for {
		if bh, err := r.Ops.SeqBlockHashOfTx(locked.Txid); err == nil && bh != "" {
			res.HTLCBlockHash = bh
			r.update(res)
			return locked, bh, nil
		}
		if r.Party.Node.Now().Unix() >= int64(tSeq) {
			return locked, "", fmt.Errorf("the lock %s was not mined before T_seq", locked.Txid)
		}
		time.Sleep(r.Timing.Poll)
	}
}

// buyerClaim checks the lock against the terms, runs the anchor gate, and
// claims before the cut-off.
func (r *RestrictedSwap) buyerClaim(res *RestrictedResult, terms restricted.SwapTerms, htlc, pot restricted.Outpoint, hp int64, secret []byte) error {
	if err := restricted.CheckLocks(terms.TSeq, res.TBtc); err != nil {
		return fmt.Errorf("%w: %v", ErrXcBadTerms, err)
	}
	if now := r.Party.Node.Now(); int64(terms.TSeq) > now.Add(restricted.TSeqAhead+10*time.Minute).Unix() {
		return fmt.Errorf("%w: T_seq %d is further ahead than a lock gives", ErrXcBadTerms, terms.TSeq)
	}
	cutoff := time.Unix(int64(terms.TSeq), 0).Add(-restricted.ClaimCutoff)
	ctx, cancel := context.WithDeadline(r.Ctx, cutoff)
	defer cancel()
	// The window inside gateSeqLeg counts blocks; the cut-off here is a time,
	// carried by the context, so the block window is left open.
	ev, err := gateSeqLeg(ctx, r.Ops, htlc.Txid, hp, claimWindow{SeqLocktime: math.MaxUint32, Margin: 1}, r.Timing, r.logf)
	if err != nil {
		return fmt.Errorf("anchor gate did not pass before the cut-off: %w (the BTC refunds at T_btc %d)", err, res.TBtc)
	}
	if ev != nil && ev.SeqBlockHash != "" && res.HTLCBlockHash != ev.SeqBlockHash {
		res.HTLCBlockHash = ev.SeqBlockHash
		r.update(res)
	}
	btcMTP, err := r.BtcMedianTime()
	if err != nil {
		return err
	}
	if err := restricted.ClaimAllowed(r.Party.Node.Now(), btcMTP, terms.TSeq, res.TBtc); err != nil {
		return err
	}
	return r.signPersistAndBroadcastClaim(res, terms, htlc, pot, secret, res.TBtc)
}

func (r *RestrictedSwap) signPersistAndBroadcastClaim(res *RestrictedResult, terms restricted.SwapTerms, htlc, pot restricted.Outpoint, secret []byte, tBtc uint32) error {
	txid, rawHex, err := r.Party.BuildSignedClaim(terms, htlc, pot, secret, r.RfaPerVb)
	if err != nil {
		return fmt.Errorf("claim: %w (the BTC refunds at T_btc %d)", err, tBtc)
	}
	prevTxid, prevRaw := res.SeqClaimTxid, res.SeqClaimRaw
	res.SeqClaimTxid = txid
	res.SeqClaimRaw = rawHex
	if uerr := r.updateErr(res); uerr != nil {
		res.SeqClaimTxid = prevTxid
		res.SeqClaimRaw = prevRaw
		return fmt.Errorf("persist claim before broadcast: %w (the BTC refunds at T_btc %d)", uerr, tBtc)
	}
	btxid, err := r.Party.Node.Chain.Broadcast(rawHex)
	if err != nil {
		// Only clear the persisted signed claim when the node returned a
		// definite JSON-RPC rejection and confirmed txid is absent from both
		// the mempool and chain (never exposed). Retain SeqClaimRaw on
		// transport/timeout errors where exposure cannot be ruled out.
		if r.Party.Node.Chain.IsDefiniteBroadcastRejection(txid, err) {
			res.SeqClaimTxid = ""
			res.SeqClaimRaw = ""
			r.update(res)
		}
		return fmt.Errorf("claim broadcast: %w (the BTC refunds at T_btc %d)", err, tBtc)
	}
	if btxid != "" && btxid != res.SeqClaimTxid {
		res.SeqClaimTxid = btxid
		r.update(res)
	}
	r.logf("claimed the HTLC: %s (the secret is on the chain)", res.SeqClaimTxid)
	return nil
}

// buyerClaimOnce runs a single non-blocking anchor-gate check and claims the
// HTLC if the gate passes and claiming is still allowed. Used by
// ResumeRestricted so one under-anchored buyer swap never blocks later swaps.
func (r *RestrictedSwap) buyerClaimOnce(res *RestrictedResult, terms restricted.SwapTerms, htlc, pot restricted.Outpoint, hp int64, secret []byte) error {
	tBtc := res.TBtc
	if tBtc == 0 && res.BtcLeg != nil {
		tBtc = res.BtcLeg.Locktime
	}
	if err := restricted.CheckLocks(terms.TSeq, tBtc); err != nil {
		return fmt.Errorf("%w: %v", ErrXcBadTerms, err)
	}
	if now := r.Party.Node.Now(); int64(terms.TSeq) > now.Add(restricted.TSeqAhead+10*time.Minute).Unix() {
		return fmt.Errorf("%w: T_seq %d is further ahead than a lock gives", ErrXcBadTerms, terms.TSeq)
	}
	blockHash, err := r.Ops.SeqBlockHashOfTx(htlc.Txid)
	if err != nil || blockHash == "" {
		return fmt.Errorf("HTLC lock %s is not yet confirmed on the active chain: %v", htlc.Txid, err)
	}
	ev, err := r.Ops.VerifySeqLegSafe(blockHash, hp)
	if err != nil {
		return fmt.Errorf("anchor gate not yet passed for %s: %w", htlc.Txid, err)
	}
	if ev != nil && ev.SeqBlockHash != "" && res.HTLCBlockHash != ev.SeqBlockHash {
		res.HTLCBlockHash = ev.SeqBlockHash
		r.update(res)
	}
	// Refresh Bitcoin MTP and check ClaimAllowed immediately before signing and
	// broadcasting so slow anchor/RPC calls can never push a claim past cut-off.
	btcMTP, err := r.BtcMedianTime()
	if err != nil {
		return err
	}
	if err := restricted.ClaimAllowed(r.Party.Node.Now(), btcMTP, terms.TSeq, tBtc); err != nil {
		return err
	}
	return r.signPersistAndBroadcastClaim(res, terms, htlc, pot, secret, tBtc)
}

// waitBuyerClaimBuried waits until the buyer's claim carrying secret is buried
// RefundDepth deep on the active chain, rebroadcasting if evicted (using the
// saved signed raw claim even after the cut-off, since s is already public).
// Honors r.Ctx and returns a refundable error once Bitcoin's MTP passes T_btc.
func (r *RestrictedSwap) waitBuyerClaimBuried(res *RestrictedResult, terms restricted.SwapTerms, htlc, pot restricted.Outpoint, hp int64, secret []byte) error {
	if r.Ctx == nil {
		r.Ctx = context.Background()
	}
	r.Timing.setDefaults()
	for {
		if err := r.Ctx.Err(); err != nil {
			return fmt.Errorf("%w: buyer claim %s is not yet buried; resume this swap's state to finish it", ErrXcCanceled, res.SeqClaimTxid)
		}
		info, w, err := r.Party.Node.SpendWitnessInfoSince(htlc.Txid, htlc.Vout, res.HTLCBlockHash)
		if err != nil {
			r.logf("checking buyer claim %s burial: %v", res.SeqClaimTxid, err)
			if btcMTP, merr := r.BtcMedianTime(); merr == nil && btcMTP >= int64(res.TBtc) {
				return fmt.Errorf("buyer claim %s not confirmed by T_btc %d (spend lookup: %w); resume to refund BTC", res.SeqClaimTxid, res.TBtc, err)
			}
		} else if info != nil && info.TxID != "" {
			if claimedWith(w, secret) {
				if res.SeqClaimTxid != info.TxID {
					res.SeqClaimTxid = info.TxID
					r.update(res)
				}
				if info.BlockHash != "" {
					buried, berr := r.Party.Node.BlockBuried(info.BlockHash, restricted.RefundDepth)
					if berr != nil {
						r.logf("checking buyer claim %s block burial: %v", info.TxID, berr)
					} else if buried {
						res.Settled = true
						r.update(res)
						return nil
					}
				}
				if btcMTP, merr := r.BtcMedianTime(); merr == nil && btcMTP >= int64(res.TBtc) {
					return fmt.Errorf("buyer claim %s is not buried by T_btc %d; resume to reconcile or refund BTC", info.TxID, res.TBtc)
				}
			} else {
				return fmt.Errorf("HTLC %s:%d was spent without the swap secret (%s); refund BTC at T_btc %d", htlc.Txid, htlc.Vout, info.TxID, res.TBtc)
			}
		} else {
			// If Bitcoin's median time has already reached T_btc while the claim
			// is unmined/evicted, stop rebroadcasting and let recovery refund BTC.
			if btcMTP, merr := r.BtcMedianTime(); merr == nil && btcMTP >= int64(res.TBtc) {
				return fmt.Errorf("buyer claim %s still unmined at T_btc %d; resume to reconcile or refund BTC", res.SeqClaimTxid, res.TBtc)
			}
			// Claim disappeared (evicted or reorged). If we already persisted the
			// signed raw claim (secret already public), rebroadcast it regardless
			// of cut-off; otherwise only build a new claim before cut-off.
			if res.SeqClaimRaw != "" {
				if btxid, berr := r.Party.Node.Chain.Broadcast(res.SeqClaimRaw); berr != nil {
					r.logf("rebroadcasting saved buyer claim %s: %v", res.SeqClaimTxid, berr)
				} else if btxid != "" {
					r.logf("rebroadcast saved buyer claim %s", btxid)
				}
			} else {
				btcMTP, merr := r.BtcMedianTime()
				if merr != nil {
					r.logf("reading Bitcoin median time for claim retry: %v", merr)
				} else if cerr := restricted.ClaimAllowed(r.Party.Node.Now(), btcMTP, terms.TSeq, res.TBtc); cerr == nil {
					if rerr := r.buyerClaimOnce(res, terms, htlc, pot, hp, secret); rerr != nil {
						r.logf("rebroadcasting buyer claim: %v", rerr)
					}
				} else {
					return fmt.Errorf("buyer claim %s evicted after cut-off; resume to refund BTC at T_btc %d", res.SeqClaimTxid, res.TBtc)
				}
			}
		}
		timer := time.NewTimer(r.Timing.Poll)
		select {
		case <-r.Ctx.Done():
			timer.Stop()
			return fmt.Errorf("%w: buyer claim %s is not yet buried; resume this swap's state to finish it", ErrXcCanceled, res.SeqClaimTxid)
		case <-timer.C:
		}
	}
}

// btcLegClassifier is an optional capability on XcOps (implemented by
// LiveXcOps) that classifies the BTC HTLC outpoint directly via
// BitcoinChain.ClassifyBTCHTLCSpend so evicted 0-conf wallet txs, lost
// broadcast txids, and confirmed counterparty refunds are all detected cleanly.
type btcLegClassifier interface {
	ClassifyBTCLegSpend(leg *xchain.LegLock) (status xchain.BTCHTLCSpendStatus, confs int, err error)
}

// btcLegHookLocker is an optional capability on XcOps (implemented by
// LiveXcOps) that persists the built BTC lock transaction before broadcasting.
type btcLegHookLocker interface {
	LockBTCLegWithHook(claimPub, refundPub []byte, amountCoins string, locktime uint32, beforeBroadcast func(*xchain.LegLock) error) (*xchain.LegLock, int64, error)
	IsDefiniteBTCBroadcastRejection(txid string, err error) bool
}

// btcTxAbsenceChecker is an optional capability on XcOps (implemented by
// LiveXcOps) that checks whether a persisted pre-broadcast BTC lock never landed.
type btcTxAbsenceChecker interface {
	CheckBTCTxAbsence(leg *xchain.LegLock, minConf int) (xchain.BTCTxAbsence, error)
}

// btcTxAbandoner is an optional capability on XcOps (implemented by LiveXcOps)
// that abandons an unmined wallet transaction when proven absent.
type btcTxAbandoner interface {
	AbandonBTCTx(txid string) error
}

// btcInputRespender is an optional capability on XcOps (implemented by
// LiveXcOps) that sweeps the largest unspent wallet funding input back to the
// wallet to permanently invalidate an unconfirmed/evicted BTC lock transaction.
type btcInputRespender interface {
	RespendBTCInputs(inputs []xchain.Outpoint) (string, error)
}

// btcInputUnlocker is an optional capability on XcOps (implemented by
// LiveXcOps) that unlocks remaining wallet funding inputs once an absent BTC
// lock has been permanently invalidated by a buried conflicting spend.
type btcInputUnlocker interface {
	UnlockBTCInputs(inputs []xchain.Outpoint) error
}

// buyerLockBTC builds, persists (fail-closed before broadcast), and broadcasts
// the buyer's BTC HTLC leg. On definite Bitcoin RPC broadcast rejection it
// rolls back res.BtcLeg and res.FundingStarted; on ambiguous transport errors
// it retains res.BtcLeg so -resume reconciles against the chain.
func (r *RestrictedSwap) buyerLockBTC(res *RestrictedResult, claimPub, refundPub []byte, amountCoins string, locktime uint32) (*xchain.LegLock, int64, error) {
	if hl, ok := r.Ops.(btcLegHookLocker); ok {
		prevLeg, prevStarted := res.BtcLeg, res.FundingStarted
		var builtLeg *xchain.LegLock
		beforeBroadcast := func(leg *xchain.LegLock) error {
			res.BtcLeg = leg
			res.FundingStarted = true
			if uerr := r.updateErr(res); uerr != nil {
				res.BtcLeg = prevLeg
				res.FundingStarted = prevStarted
				return fmt.Errorf("persist BTC lock before broadcast: %w", uerr)
			}
			builtLeg = leg
			return nil
		}
		leg, hp, err := hl.LockBTCLegWithHook(claimPub, refundPub, amountCoins, locktime, beforeBroadcast)
		if err != nil {
			var defRej *xchain.DefiniteBroadcastRejectionError
			if builtLeg != nil && errors.As(err, &defRej) {
				res.BtcLeg = prevLeg
				res.FundingStarted = prevStarted
				if rerr := r.updateErr(res); rerr != nil {
					res.BtcLeg = builtLeg
					res.FundingStarted = true
					return nil, 0, fmt.Errorf("%w (rollback state write failed: %v)", err, rerr)
				}
			}
			return nil, 0, err
		}
		if leg != res.BtcLeg {
			res.BtcLeg = leg
			r.update(res)
		}
		return leg, hp, nil
	}
	// Legacy/mock XcOps fallback (all live backends use LiveXcOps which
	// implements btcLegHookLocker): persist FundingStarted before LockBTCLeg
	// so any crash before res.BtcLeg is written remains pending on resume.
	prevStarted := res.FundingStarted
	res.FundingStarted = true
	if uerr := r.updateErr(res); uerr != nil {
		res.FundingStarted = prevStarted
		return nil, 0, fmt.Errorf("persist before BTC lock: %w", uerr)
	}
	leg, hp, err := r.Ops.LockBTCLeg(claimPub, refundPub, amountCoins, locktime)
	if err != nil {
		return nil, 0, err
	}
	res.BtcLeg = leg
	r.update(res)
	return leg, hp, nil
}

var errBTCLegRefunded = errors.New("the BTC leg has already been refunded")

// unlockReserveCoins unlocks any still-unspent, still-locked refund reserve
// coins individually so an already-spent or already-unlocked coin never blocks
// unlocking the rest. Returns any unexpected RPC error so callers can retry
// cleanup before marking a swap terminal.
func unlockReserveCoins(node *restricted.Node, reserve []restricted.Coin, logf func(string, ...interface{})) error {
	var firstErr error
	for _, c := range reserve {
		if c.Txid == "" {
			continue
		}
		if node != nil && node.Chain != nil {
			live, cerr := node.CoinAt(c.Txid, c.Vout)
			if cerr == nil && live == nil {
				continue // already spent on chain/mempool
			}
		}
		if uerr := node.UnlockUnreserved([]restricted.Coin{c}); uerr != nil {
			msg := uerr.Error()
			if strings.Contains(msg, "expected locked output") ||
				strings.Contains(msg, "expected unspent output") ||
				strings.Contains(msg, "unknown transaction") {
				continue
			}
			if logf != nil {
				logf("unlocking unused refund reserve coin %s:%d: %v", c.Txid, c.Vout, uerr)
			}
			if firstErr == nil {
				firstErr = uerr
			}
		}
	}
	return firstErr
}

func isMissingTxErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "Invalid or non-wallet") ||
		strings.Contains(msg, "No such mempool or blockchain transaction") ||
		strings.Contains(msg, "No such mempool transaction")
}

func (r *RestrictedSwap) btcFinalDepth() int {
	if r.MinBTCConf >= MinBTCLegDepth {
		return r.MinBTCConf
	}
	return MinBTCLegDepth
}

// sellerClaimBTC ensures a seller's BTC claim with secret is broadcast and
// checks whether it is buried on Bitcoin (>= MinBTCLegDepth confs). When r.Ops
// supports btcSpendInspector it watches both the lock's output and its funding
// inputs (detecting mempool/mined lock replacements via gettxspendingprevout,
// driving [lock, claim] package re-submission through the keeper, and returning
// xchain.ErrBTCLockReplaced once a conflicting replacement is buried). When
// r.Ops only implements btcLegClassifier it falls back to outpoint
// classification and confirmation checks.
func (r *RestrictedSwap) sellerClaimBTC(res *RestrictedResult, btcKey *xchain.Key, secret []byte) (confirmed bool, err error) {
	l := res.Locked
	minConf := r.btcFinalDepth()
	finishSettled := func(msg string) (bool, error) {
		if uerr := unlockReserveCoins(r.Party.Node, l.Reserve, r.logf); uerr != nil {
			return false, fmt.Errorf("unlocking unused refund reserve coins before settling: %w", uerr)
		}
		res.Settled = true
		r.update(res)
		r.logf("%s", msg)
		return true, nil
	}
	ensureSecret := func() error {
		if secret != nil {
			if hexS := hex.EncodeToString(secret); res.Secret != hexS {
				res.Secret = hexS
				r.update(res)
			}
			return r.Ops.InjectSecret(secret)
		}
		return nil
	}

	keeper, hasKeeper := r.Ops.(btcClaimKeeper)
	if hasKeeper && res.BtcLeg != nil && res.BtcLeg.Funded != nil {
		if res.BtcClaimTxid != "" {
			if err := ensureSecret(); err == nil {
				_ = keeper.WatchBTCClaim(res.BtcLeg, btcKey, r.BtcFee, res.BtcClaimTxid, minConf)
			}
		}
		if cur := keeper.CurrentBTCSpendTxID(res.BtcLeg.Funded.TxID, res.BtcLeg.Funded.Vout, "claim"); cur != "" && cur != res.BtcClaimTxid {
			res.BtcClaimTxid = cur
			r.update(res)
		}
	}

	if insp, ok := r.Ops.(btcSpendInspector); ok && res.BtcLeg != nil {
		st, ierr := insp.InspectBTCSpend(res.BtcLeg, res.BtcClaimTxid)
		if ierr != nil {
			return false, fmt.Errorf("inspecting BTC claim %s: %w", res.BtcClaimTxid, ierr)
		}
		if !st.LockParentAbsent && !st.LegacyLockMissing && res.BtcLockAbsentSince != 0 {
			res.BtcLockAbsentSince = 0
			r.update(res)
		}
		if st.SpendConfs >= minConf {
			return finishSettled(fmt.Sprintf("BTC claim confirmed: %s (%d confs)", res.BtcClaimTxid, st.SpendConfs))
		}
		if st.SpendConfs > 0 {
			return false, fmt.Errorf("BTC claim %s has %d/%d confirmations; waiting for burial", res.BtcClaimTxid, st.SpendConfs, minConf)
		}
		if st.SpendInMempool {
			if hasKeeper {
				keeper.DriveBTCKeeper()
				if cur := keeper.CurrentBTCSpendTxID(res.BtcLeg.Funded.TxID, res.BtcLeg.Funded.Vout, "claim"); cur != "" && cur != res.BtcClaimTxid {
					res.BtcClaimTxid = cur
					r.update(res)
				}
			}
			return false, fmt.Errorf("BTC claim %s is in the mempool (0/%d confirmations); waiting for burial", res.BtcClaimTxid, minConf)
		}
		if st.LockReplaced {
			if st.ReplacementHTLC != nil && res.BtcLeg.Funded != nil && st.ReplacementHTLC.Amount >= res.BtcLeg.Funded.Amount {
				r.logf("BTC lock %s replaced by %s:%d paying %d sats to same HTLC script; adopting and claiming",
					res.BtcLeg.Funded.TxID, st.ReplacementHTLC.TxID, st.ReplacementHTLC.Vout, st.ReplacementHTLC.Amount)
				res.BtcLeg = adoptReplacementHTLC(res.BtcLeg, st)
				res.BtcClaimTxid = ""
				r.update(res)
			} else if st.ReplacingConfs >= minConf {
				return false, fmt.Errorf("%w: BTC lock %s replaced by buried tx %s (%d confs)",
					xchain.ErrBTCLockReplaced, res.BtcLeg.Funded.TxID, st.ReplacingTxID, st.ReplacingConfs)
			} else if st.ReplacingConfs == 0 {
				if hasKeeper {
					if err := ensureSecret(); err == nil {
						_ = keeper.WatchBTCClaim(res.BtcLeg, btcKey, r.BtcFee, res.BtcClaimTxid, minConf)
					}
					keeper.DriveBTCKeeper()
					if cur := keeper.CurrentBTCSpendTxID(res.BtcLeg.Funded.TxID, res.BtcLeg.Funded.Vout, "claim"); cur != "" && cur != res.BtcClaimTxid {
						res.BtcClaimTxid = cur
						r.update(res)
					}
				}
				if res.BtcClaimTxid == "" {
					// Not yet broadcast/registered: fall through to ClaimBTCLeg
					// so [lock, claim] package submission is attempted.
				} else {
					return false, fmt.Errorf("BTC lock %s replaced in mempool by %s; counter-bidding and waiting", res.BtcLeg.Funded.TxID, st.ReplacingTxID)
				}
			} else {
				return false, fmt.Errorf("BTC lock %s replaced by unburied tx %s (%d/%d confs); watching",
					res.BtcLeg.Funded.TxID, st.ReplacingTxID, st.ReplacingConfs, minConf)
			}
		} else if st.OutputSpenderTxID != "" {
			switch st.OutputSpenderStatus {
			case xchain.BTCHTLCSpendClaim:
				if res.BtcClaimTxid != st.OutputSpenderTxID {
					res.BtcClaimTxid = st.OutputSpenderTxID
					r.update(res)
				}
				if st.OutputSpenderConfs >= minConf {
					return finishSettled(fmt.Sprintf("BTC claim confirmed: %s (%d confs)", st.OutputSpenderTxID, st.OutputSpenderConfs))
				}
				return false, fmt.Errorf("BTC claim %s has %d/%d confirmations; waiting for burial", st.OutputSpenderTxID, st.OutputSpenderConfs, minConf)
			case xchain.BTCHTLCSpendRefund:
				if st.OutputSpenderConfs >= minConf {
					return false, errBTCLegRefunded
				}
				if res.BtcClaimTxid != "" {
					res.BtcClaimTxid = ""
					r.update(res)
				}
			default:
				if st.OutputSpenderConfs >= minConf {
					return false, fmt.Errorf("BTC leg %s:%d spent by buried tx %s (%d confs)",
						res.BtcLeg.Funded.TxID, res.BtcLeg.Funded.Vout, st.OutputSpenderTxID, st.OutputSpenderConfs)
				}
				return false, fmt.Errorf("BTC leg %s:%d spent by unburied tx %s (%d/%d confs); watching",
					res.BtcLeg.Funded.TxID, res.BtcLeg.Funded.Vout, st.OutputSpenderTxID, st.OutputSpenderConfs, minConf)
			}
		} else if st.LockOutputUnspent || st.LockInputsUnspent {
			if res.BtcClaimTxid != "" {
				r.logf("previously broadcast BTC claim %s was evicted (lock unspent=%v, inputs unspent=%v); re-submitting",
					res.BtcClaimTxid, st.LockOutputUnspent, st.LockInputsUnspent)
				res.BtcClaimTxid = ""
				r.update(res)
			}
		} else if st.LockParentAbsent {
			if checker, ok := r.Ops.(btcTxAbsenceChecker); ok {
				if abs, aerr := checker.CheckBTCTxAbsence(res.BtcLeg, minConf); aerr == nil && abs == xchain.BTCTxAbsenceConflictingSpend {
					return false, fmt.Errorf("%w: BTC lock %s funding parent absent and conflicting spend buried", xchain.ErrBTCLockReplaced, res.BtcLeg.Funded.TxID)
				}
			}
			return false, r.trackBTCLockAbsent(res, minConf, "funding parent absent")
		} else if st.LegacyLockMissing {
			if checker, ok := r.Ops.(btcTxAbsenceChecker); ok {
				if abs, aerr := checker.CheckBTCTxAbsence(res.BtcLeg, minConf); aerr == nil && abs == xchain.BTCTxAbsenceConflictingSpend {
					return false, fmt.Errorf("%w: legacy BTC lock %s invalidated by buried conflicting spend", xchain.ErrBTCLockReplaced, res.BtcLeg.Funded.TxID)
				}
			}
			return false, r.trackBTCLockAbsent(res, minConf, "missing from chain and mempool (legacy)")
		} else {
			return false, fmt.Errorf("BTC lock %s disposition indeterminate; waiting", res.BtcLeg.Funded.TxID)
		}
	} else {
		if clf, ok := r.Ops.(btcLegClassifier); ok && res.BtcLeg != nil {
			st, confs, cerr := clf.ClassifyBTCLegSpend(res.BtcLeg)
			if cerr == nil {
				switch st {
				case xchain.BTCHTLCSpendClaim:
					if confs >= minConf {
						return finishSettled(fmt.Sprintf("BTC claim confirmed (%d confs)", confs))
					}
					return false, fmt.Errorf("BTC claim has %d/%d confirmations; waiting for burial", confs, minConf)
				case xchain.BTCHTLCSpendRefund:
					if confs >= minConf {
						return false, errBTCLegRefunded
					}
					// Unburied counterparty refund: attempt our claim immediately.
					if res.BtcClaimTxid != "" {
						res.BtcClaimTxid = ""
						r.update(res)
					}
				case xchain.BTCHTLCSpendUnspent:
					// Outpoint is unspent in chain and mempool: any prior BtcClaimTxid was evicted.
					if res.BtcClaimTxid != "" {
						r.logf("previously broadcast BTC claim %s was evicted (outpoint unspent); rebroadcasting", res.BtcClaimTxid)
						res.BtcClaimTxid = ""
						r.update(res)
					}
				}
			} else if checker, ok := r.Ops.(btcTxAbsenceChecker); ok {
				if abs, aerr := checker.CheckBTCTxAbsence(res.BtcLeg, minConf); aerr == nil && abs == xchain.BTCTxAbsenceConflictingSpend {
					return false, fmt.Errorf("%w: BTC lock %s invalidated by buried conflicting spend", xchain.ErrBTCLockReplaced, res.BtcLeg.Funded.TxID)
				}
			}
		}

		if res.BtcClaimTxid != "" {
			confs, cerr := r.Ops.BtcConfirmations(res.BtcClaimTxid)
			if cerr == nil && confs >= minConf {
				return finishSettled(fmt.Sprintf("BTC claim confirmed: %s (%d confs)", res.BtcClaimTxid, confs))
			}
			if cerr == nil && confs >= 0 {
				return false, fmt.Errorf("BTC claim %s has %d/%d confirmations; waiting for burial", res.BtcClaimTxid, confs, minConf)
			}
			if cerr != nil && !isMissingTxErr(cerr) {
				return false, fmt.Errorf("checking BTC claim %s confirmations: %w", res.BtcClaimTxid, cerr)
			}
			r.logf("previously recorded BTC claim %s no longer active (%v, confs=%d); retrying", res.BtcClaimTxid, cerr, confs)
			res.BtcClaimTxid = ""
			r.update(res)
		}
	}

	if err := ensureSecret(); err != nil {
		return false, err
	}
	txid, err := r.Ops.ClaimBTCLeg(res.BtcLeg, btcKey, r.BtcFee)
	if err != nil {
		return false, err
	}
	res.BtcClaimTxid = txid
	r.update(res)
	if insp, ok := r.Ops.(btcSpendInspector); ok && res.BtcLeg != nil {
		if st, ierr := insp.InspectBTCSpend(res.BtcLeg, txid); ierr == nil && st.SpendConfs >= minConf {
			return finishSettled(fmt.Sprintf("claimed the BTC: %s", txid))
		}
	} else if confs, cerr := r.Ops.BtcConfirmations(txid); cerr == nil && confs >= minConf {
		return finishSettled(fmt.Sprintf("claimed the BTC: %s", txid))
	}
	r.logf("broadcast BTC claim %s; waiting for %d confirmations", txid, minConf)
	return false, fmt.Errorf("BTC claim %s broadcast; waiting for %d confirmations", txid, minConf)
}

// sellerCancelOnBTCLockReplaced acts on the Sequentia side when the BTC lock
// was provably replaced by a buried conflicting spend: if the anchored
// Sequentia reorg also removed our Sequentia lock from the chain and mempool,
// immediately cancel it via CancelAbsentTx (without waiting for T_seq) so it
// can never confirm; if already invalidated by a buried conflict, mark Ended.
// Returns (handled, err): handled=true means either res.Ended was persisted
// (err==nil) or the cancel is in flight waiting for RefundDepth burial
// (err!=nil). handled=false means the Sequentia lock is still present on-chain
// and the caller should fall back to T_seq refund (sellerRefundAndCheckHome).
func (r *RestrictedSwap) sellerCancelOnBTCLockReplaced(res *RestrictedResult) (handled bool, err error) {
	l := res.Locked
	if l == nil || len(l.Inputs) == 0 || r.Party == nil || r.Party.Node == nil {
		return false, nil
	}
	abs, aerr := r.Party.Node.CheckTxAbsence(l.Txid, []uint32{l.HTLCVout, l.PotVout}, l.Inputs)
	if aerr != nil {
		return true, fmt.Errorf("BTC lock replaced; checking Sequentia lock %s presence: %w", l.Txid, aerr)
	}
	switch abs {
	case restricted.TxAbsencePresent:
		return false, nil
	case restricted.TxAbsenceConflictingSpend:
		if abErr := r.Party.Node.AbandonTransaction(l.Txid); abErr != nil {
			return true, fmt.Errorf("abandon unmined lock %s after BTC lock replacement: %w", l.Txid, abErr)
		}
		if uerr := r.Party.Node.UnlockOutpoints(l.FeeInputs); uerr != nil {
			return true, fmt.Errorf("unlocking lock fee inputs after BTC lock replacement: %w", uerr)
		}
		if uerr := unlockReserveCoins(r.Party.Node, l.Reserve, r.logf); uerr != nil {
			return true, fmt.Errorf("unlocking refund reserve coins after BTC lock replacement: %w", uerr)
		}
		res.Ended = "BTC lock replaced; Sequentia lock cancelled"
		r.update(res)
		r.logf("BTC lock replaced and Sequentia lock %s cancelled (buried conflicting spend)", l.Txid)
		return true, nil
	case restricted.TxAbsenceConflictingUnconfirmed:
		return true, fmt.Errorf("BTC lock replaced; Sequentia lock %s cancel spend waiting for %d confirmations", l.Txid, restricted.RefundDepth)
	case restricted.TxAbsenceInputsUnspent:
		if abErr := r.Party.Node.AbandonTransaction(l.Txid); abErr != nil {
			return true, fmt.Errorf("abandon unmined lock %s after BTC lock replacement: %w", l.Txid, abErr)
		}
		rtxid, cerr := r.Party.Node.CancelAbsentTx(l.Txid, l.FeeInputs, l.Terms.PotAsset, r.RfaPerVb)
		if cerr != nil {
			return true, fmt.Errorf("cancel absent Sequentia lock %s after BTC lock replacement: %w", l.Txid, cerr)
		}
		r.logf("BTC lock replaced; cancelled absent Sequentia lock %s via self-spend %s", l.Txid, rtxid)
		return true, fmt.Errorf("BTC lock replaced; broadcast Sequentia lock cancel %s and waiting for %d confirmations", rtxid, restricted.RefundDepth)
	default:
		return false, nil
	}
}

// sellerRefundAndCheckHome broadcasts any unspent lock refunds after T_seq and
// checks whether both coins are spent by non-claim spends buried RefundDepth
// deep. On ClaimDetectedError, returns the detected secret so the caller can
// claim the BTC.
func (r *RestrictedSwap) sellerRefundAndCheckHome(res *RestrictedResult) (home bool, claimed *restricted.ClaimDetectedError, err error) {
	l := res.Locked
	txids, rerr := r.Party.Refund(l, r.RfaPerVb)
	if len(txids) > 0 {
		res.Refunds = append(res.Refunds, txids...)
		r.update(res)
	}
	if rerr != nil {
		return false, nil, fmt.Errorf("refund: %w", rerr)
	}
	ok, herr := r.Party.LockHomeSince(l, restricted.RefundDepth, res.HTLCBlockHash)
	var cd *restricted.ClaimDetectedError
	if errors.As(herr, &cd) {
		return false, cd, nil
	}
	if herr != nil {
		return false, nil, herr
	}
	if !ok {
		return false, nil, nil
	}
	if uerr := unlockReserveCoins(r.Party.Node, l.Reserve, r.logf); uerr != nil {
		return false, nil, fmt.Errorf("unlocking unused refund reserve coins: %w", uerr)
	}
	res.Ended = "refunded after T_seq"
	r.update(res)
	return true, nil, nil
}

// trackBTCLockAbsent bounds LockParentAbsent (ancestor-chain double-spend) and
// LegacyLockMissing across minConf Bitcoin blocks on the active chain so
// neither pre-reveal cancellation nor post-reveal T_seq refund fallthrough can
// wedge indefinitely.
func (r *RestrictedSwap) trackBTCLockAbsent(res *RestrictedResult, minConf int, reason string) error {
	if res == nil || res.BtcLeg == nil || res.BtcLeg.Funded == nil {
		return fmt.Errorf("BTC lock %s; waiting", reason)
	}
	if tip, err := r.Ops.BtcTip(); err == nil && tip > 0 {
		if res.BtcLockAbsentSince == 0 {
			res.BtcLockAbsentSince = tip
			r.update(res)
		} else if tip-res.BtcLockAbsentSince >= int64(minConf) {
			return fmt.Errorf("%w: BTC lock %s %s for %d blocks (>= %d)",
				xchain.ErrBTCLockReplaced, res.BtcLeg.Funded.TxID, reason, tip-res.BtcLockAbsentSince, minConf)
		}
	}
	return fmt.Errorf("BTC lock %s %s; waiting", res.BtcLeg.Funded.TxID, reason)
}

// sellerWatchBTCLockPreReveal watches the buyer's BTC lock BEFORE the secret
// is revealed: re-broadcasts an evicted lock while its inputs remain unspent,
// adopts a confirmed full-amount replacement HTLC, and surfaces a buried
// replacement or bounded parent/legacy absence (ErrBTCLockReplaced) so
// sellerCancelOnBTCLockReplaced can immediately cancel an absent Sequentia
// lock without waiting for T_seq.
func (r *RestrictedSwap) sellerWatchBTCLockPreReveal(res *RestrictedResult) error {
	insp, ok := r.Ops.(btcSpendInspector)
	if !ok || res.BtcLeg == nil || res.BtcLeg.Funded == nil {
		return nil
	}
	minConf := r.MinBTCConf
	if minConf < MinBTCLegDepth {
		minConf = MinBTCLegDepth
	}
	st, err := insp.InspectBTCSpend(res.BtcLeg, "")
	if err != nil {
		return nil
	}
	if !st.LockParentAbsent && !st.LegacyLockMissing && res.BtcLockAbsentSince != 0 {
		res.BtcLockAbsentSince = 0
		r.update(res)
	}
	if st.LockInputsUnspent && res.BtcLeg.RawHex != "" {
		if bcast, ok := r.Ops.(btcRawBroadcaster); ok {
			if _, berr := bcast.BroadcastBTCRaw(res.BtcLeg.RawHex); berr == nil {
				r.logf("re-broadcast evicted BTC lock %s before reveal", res.BtcLeg.Funded.TxID)
			}
		}
		return nil
	}
	if st.LockReplaced {
		if st.ReplacementHTLC != nil && st.ReplacementHTLC.Amount >= res.BtcLeg.Funded.Amount {
			r.logf("BTC lock %s replaced pre-reveal by %s:%d paying %d sats to same HTLC script; adopting",
				res.BtcLeg.Funded.TxID, st.ReplacementHTLC.TxID, st.ReplacementHTLC.Vout, st.ReplacementHTLC.Amount)
			res.BtcLeg = adoptReplacementHTLC(res.BtcLeg, st)
			r.update(res)
			return nil
		}
		if st.ReplacingConfs >= minConf {
			return fmt.Errorf("%w: BTC lock %s replaced pre-reveal by buried tx %s (%d confs)",
				xchain.ErrBTCLockReplaced, res.BtcLeg.Funded.TxID, st.ReplacingTxID, st.ReplacingConfs)
		}
	}
	if st.LockParentAbsent {
		if checker, ok := r.Ops.(btcTxAbsenceChecker); ok {
			if abs, aerr := checker.CheckBTCTxAbsence(res.BtcLeg, minConf); aerr == nil && abs == xchain.BTCTxAbsenceConflictingSpend {
				return fmt.Errorf("%w: BTC lock %s funding parent absent pre-reveal and conflicting spend buried", xchain.ErrBTCLockReplaced, res.BtcLeg.Funded.TxID)
			}
		}
		if aerr := r.trackBTCLockAbsent(res, minConf, "funding parent absent pre-reveal"); errors.Is(aerr, xchain.ErrBTCLockReplaced) {
			return aerr
		}
	} else if st.LegacyLockMissing {
		if checker, ok := r.Ops.(btcTxAbsenceChecker); ok {
			if abs, aerr := checker.CheckBTCTxAbsence(res.BtcLeg, minConf); aerr == nil && abs == xchain.BTCTxAbsenceConflictingSpend {
				return fmt.Errorf("%w: legacy BTC lock %s invalidated pre-reveal by buried conflicting spend", xchain.ErrBTCLockReplaced, res.BtcLeg.Funded.TxID)
			}
		}
		if aerr := r.trackBTCLockAbsent(res, minConf, "missing pre-reveal (legacy)"); errors.Is(aerr, xchain.ErrBTCLockReplaced) {
			return aerr
		}
	}
	return nil
}

// sellerResumeOnce runs one non-blocking settlement pass for a resumed seller
// swap: claims BTC (or checks confirmation of an already-broadcast BTC claim),
// falls through to refunding an unspent lock after T_seq if the BTC leg was
// already refunded, broadcasts refunds after T_seq, and marks Ended only once
// both lock coins are spent by non-claim spends buried RefundDepth deep.
func (r *RestrictedSwap) sellerResumeOnce(res *RestrictedResult, btcKey *xchain.Key, hint []byte) error {
	l := res.Locked
	tSeq := res.TSeq
	if tSeq == 0 {
		tSeq = l.Terms.TSeq
	}
	var secret []byte
	if len(hint) == 32 && sha256.Sum256(hint) == l.Terms.Hash {
		secret = hint
	}
	btcLost := false
	var btcLostErr error
	var btcWaitErr error
	if res.BtcClaimTxid != "" {
		confirmed, err := r.sellerClaimBTC(res, btcKey, secret)
		if confirmed {
			return nil
		}
		if errors.Is(err, xchain.ErrBTCLockReplaced) {
			if handled, cerr := r.sellerCancelOnBTCLockReplaced(res); handled {
				return cerr
			}
			btcLost = true
			btcLostErr = err
		} else if errors.Is(err, errBTCLegRefunded) {
			btcLost = true
			btcLostErr = err
		} else if r.Party.Node.Now().Unix() <= int64(tSeq) {
			return err
		} else {
			btcWaitErr = err
		}
	}
	if !btcLost && btcWaitErr == nil {
		if secret == nil {
			if lerr := r.sellerWatchBTCLockPreReveal(res); errors.Is(lerr, xchain.ErrBTCLockReplaced) {
				if handled, cerr := r.sellerCancelOnBTCLockReplaced(res); handled {
					return cerr
				}
				btcLost = true
				btcLostErr = lerr
			}
		}
		if !btcLost && secret == nil {
			s, txid, err := r.Party.WatchSecretSince(l, res.HTLCBlockHash)
			if err != nil {
				r.logf("watching the pot: %v", err)
			}
			if s != nil {
				secret = s
				res.SeqClaimTxid = txid
			}
		}
		if secret != nil {
			confirmed, err := r.sellerClaimBTC(res, btcKey, secret)
			if confirmed {
				return nil
			}
			if errors.Is(err, xchain.ErrBTCLockReplaced) {
				if handled, cerr := r.sellerCancelOnBTCLockReplaced(res); handled {
					return cerr
				}
				btcLost = true
				btcLostErr = err
			} else if errors.Is(err, errBTCLegRefunded) {
				btcLost = true
				btcLostErr = err
			} else if r.Party.Node.Now().Unix() <= int64(tSeq) {
				return err
			} else {
				btcWaitErr = err
			}
		}
	}
	if r.Party.Node.Now().Unix() <= int64(tSeq) {
		if btcLost {
			return fmt.Errorf("%w; lock %s refund opens at T_seq %d", btcLostErr, l.Txid, tSeq)
		}
		return fmt.Errorf("lock %s is still active until T_seq %d", l.Txid, tSeq)
	}
	home, claimed, err := r.sellerRefundAndCheckHome(res)
	if claimed != nil {
		res.SeqClaimTxid = claimed.Txid
		if btcLost {
			return fmt.Errorf("%w after lock claim %s", btcLostErr, claimed.Txid)
		}
		if btcWaitErr != nil && secret != nil {
			return btcWaitErr
		}
		confirmed, cerr := r.sellerClaimBTC(res, btcKey, claimed.Secret)
		if confirmed {
			return nil
		}
		return cerr
	}
	if err != nil {
		return err
	}
	if !home {
		if btcWaitErr != nil {
			return fmt.Errorf("refunds for lock %s are not yet buried to %d confirmations (BTC claim: %v)", l.Txid, restricted.RefundDepth, btcWaitErr)
		}
		return fmt.Errorf("refunds for lock %s are not yet buried to %d confirmations", l.Txid, restricted.RefundDepth)
	}
	r.logf("no claim by T_seq: the HTLC and the pot went home (%v)", res.Refunds)
	return nil
}

// sellerSettle watches the lock for the buyer's claim and claims the BTC at
// once with s; with no claim by T_seq, it sends the HTLC and the pot home and
// keeps watching until both spends are buried RefundDepth deep.
func (r *RestrictedSwap) sellerSettle(res *RestrictedResult, btcKey *xchain.Key, hint <-chan []byte) error {
	if r.Ctx == nil {
		r.Ctx = context.Background()
	}
	r.Timing.setDefaults()
	l := res.Locked
	tSeq := res.TSeq
	if tSeq == 0 {
		tSeq = l.Terms.TSeq
	}
	sleepPoll := func() error {
		timer := time.NewTimer(r.Timing.Poll)
		defer timer.Stop()
		select {
		case <-r.Ctx.Done():
			return r.Ctx.Err()
		case <-timer.C:
			return nil
		}
	}
	btcLost := false
	var btcLostErr error
	for {
		if err := r.Ctx.Err(); err != nil {
			return fmt.Errorf("%w: the lock %s is unsettled; resume this swap's state to finish it", ErrXcCanceled, l.Txid)
		}
		if btcLost && errors.Is(btcLostErr, xchain.ErrBTCLockReplaced) {
			handled, cerr := r.sellerCancelOnBTCLockReplaced(res)
			if handled {
				if cerr == nil {
					return fmt.Errorf("%w; Sequentia lock cancelled", btcLostErr)
				}
				r.logf("%v; watching", cerr)
				if err := sleepPoll(); err != nil {
					return fmt.Errorf("%w: the lock %s is unsettled; resume this swap's state to finish it", ErrXcCanceled, l.Txid)
				}
				continue
			}
		}
		var secret []byte
		if !btcLost {
			select {
			case s := <-hint:
				if sha256.Sum256(s) == l.Terms.Hash {
					secret = s
				}
			default:
			}
			if secret == nil && res.BtcClaimTxid == "" {
				if lerr := r.sellerWatchBTCLockPreReveal(res); errors.Is(lerr, xchain.ErrBTCLockReplaced) {
					btcLost = true
					btcLostErr = lerr
					r.logf("%v; checking Sequentia-side cancel/refund", lerr)
					continue
				}
				s, txid, err := r.Party.WatchSecretSince(l, res.HTLCBlockHash)
				if err != nil {
					r.logf("watching the pot: %v", err)
				}
				if s != nil {
					secret = s
					res.SeqClaimTxid = txid
				}
			}
		}
		if (btcLost || (secret == nil && res.BtcClaimTxid == "")) && r.Party.Node.Now().Unix() > int64(tSeq) {
			home, claimed, err := r.sellerRefundAndCheckHome(res)
			if claimed != nil {
				res.SeqClaimTxid = claimed.Txid
				if btcLost {
					return fmt.Errorf("%w after lock claim %s", btcLostErr, claimed.Txid)
				}
				secret = claimed.Secret
			} else if err != nil {
				r.logf("the refunds: %v; watching", err)
			} else if home {
				r.logf("no claim by T_seq: the HTLC and the pot went home (%v)", res.Refunds)
				return fmt.Errorf("no claim by T_seq; refunded %v", res.Refunds)
			}
		}
		if !btcLost && (secret != nil || res.BtcClaimTxid != "") {
			if secret != nil {
				res.Secret = hex.EncodeToString(secret)
				r.update(res)
			}
			for {
				if err := r.Ctx.Err(); err != nil {
					return fmt.Errorf("%w: the BTC claim is unmade; resume this swap's state to finish it", ErrXcCanceled)
				}
				confirmed, err := r.sellerClaimBTC(res, btcKey, secret)
				if confirmed {
					return nil
				}
				if errors.Is(err, xchain.ErrBTCLockReplaced) {
					btcLost = true
					btcLostErr = err
					r.logf("%v; checking Sequentia-side cancel/refund", err)
					break
				}
				if errors.Is(err, errBTCLegRefunded) {
					btcLost = true
					btcLostErr = err
					r.logf("%v; falling back to lock refund", err)
					break
				}
				r.logf("BTC claim: %v; retrying", err)
				if r.Party.Node.Now().Unix() > int64(tSeq) {
					home, claimed, rerr := r.sellerRefundAndCheckHome(res)
					if claimed != nil && secret == nil {
						secret = claimed.Secret
						res.SeqClaimTxid = claimed.Txid
						res.Secret = hex.EncodeToString(secret)
						r.update(res)
					} else if rerr != nil {
						r.logf("the refunds: %v; watching", rerr)
					} else if home {
						r.logf("BTC claim stalled and lock went home after T_seq (%v)", res.Refunds)
						return fmt.Errorf("BTC claim stalled after T_seq; refunded %v", res.Refunds)
					}
				}
				if res.BtcClaimTxid == "" {
					if btcMTP, e := r.BtcMedianTime(); e == nil && btcMTP >= int64(res.TBtc) {
						return fmt.Errorf("the BTC refund has opened before the claim landed: %w", err)
					}
				}
				if err := sleepPoll(); err != nil {
					return fmt.Errorf("%w: the BTC claim is unmade; resume this swap's state to finish it", ErrXcCanceled)
				}
			}
		}
		if err := sleepPoll(); err != nil {
			return fmt.Errorf("%w: the lock %s is unsettled; resume this swap's state to finish it", ErrXcCanceled, l.Txid)
		}
	}
}

// verifyBuried retries the seller's first verification of the BTC leg while
// it is only too shallow, until BtcConfWait: every other failure is final.
func (r *RestrictedSwap) verifyBuried(verify func() (*xchain.VerifiedBTCLeg, error)) (*xchain.VerifiedBTCLeg, error) {
	deadline := time.Now().Add(r.Timing.BtcConfWait)
	for {
		if r.Ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %v", ErrXcCanceled, r.Ctx.Err())
		}
		v, err := verify()
		if err == nil || !errors.Is(err, xchain.ErrBTCLegUnconfirmed) || time.Now().After(deadline) {
			return v, err
		}
		timer := time.NewTimer(r.Timing.Poll)
		select {
		case <-r.Ctx.Done():
			timer.Stop()
			return nil, fmt.Errorf("%w: %v", ErrXcCanceled, r.Ctx.Err())
		case <-timer.C:
		}
	}
}

func btcLegHeight(r *RestrictedSwap, txid string) (int64, error) {
	deadline := time.Now().Add(r.Timing.BtcConfWait)
	for {
		h, _, err := btcLegConfirmedHeight(r.Ops, txid, r.MinBTCConf)
		if err == nil {
			return h, nil
		}
		if time.Now().After(deadline) {
			return 0, fmt.Errorf("btc leg %s: no %d-conf within %s", txid, r.MinBTCConf, r.Timing.BtcConfWait)
		}
		time.Sleep(r.Timing.Poll)
	}
}

func decodePub(h string) ([]byte, error) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 33 {
		return nil, fmt.Errorf("%w: bad public key %q", ErrXcBadTerms, h)
	}
	return b, nil
}

// --- the taker buys -------------------------------------------------------

// RunTakerRestrictedBuy is the taker buying the asset for BTC from a maker
// whose account is makerAID. secret is the taker's s, persisted by the caller
// before this runs.
func RunTakerRestrictedBuy(r *RestrictedSwap, makerAID string, secret []byte, btcRefund *xchain.Key, send XcSend, recv XcRecv) (*RestrictedResult, error) {
	if err := r.defaults(); err != nil {
		return nil, err
	}
	if len(secret) != 32 || btcRefund == nil {
		return nil, errors.New("restricted buy: a 32-byte secret and a refund key")
	}
	h := sha256.Sum256(secret)
	res := &RestrictedResult{Role: "buyer", Asset: r.Party.Asset, HashH: hex.EncodeToString(h[:]), Secret: hex.EncodeToString(secret), BtcKeyHex: hex.EncodeToString(btcRefund.Bytes())}
	// Refuse a pot that cannot pay the claim fee at our own rate before any
	// courier exchange or BTC lock.
	if err := r.checkPotCoversClaim(); err != nil {
		return res, err
	}
	// Approved before anything moves: never lock BTC for an asset we could not receive.
	if err := r.eligible(r.Party.AID, makerAID); err != nil {
		return res, err
	}
	if err := sendXc(&XcMsg{Type: XcTermsRequest, TakerAID: r.Party.AID}, r.Crypter, send); err != nil {
		return res, err
	}
	terms, err := recvXcType(recv, r.Crypter, XcTerms, r.Timing.TermsWait)
	if err != nil {
		return res, err
	}
	if terms.SeqAmount != r.Value || terms.BtcAmount != r.BtcAmount || terms.PotAsset != r.PotAsset || terms.PotAmount != r.PotAmount {
		sendXcFail(r.Crypter, send, "terms_mismatch", "the terms are not the signed offer's")
		return res, fmt.Errorf("%w: terms %d/%d/%s/%d are not the offer's", ErrXcBadTerms, terms.SeqAmount, terms.BtcAmount, terms.PotAsset, terms.PotAmount)
	}
	if err := checkTBtc(r.Party.Node.Now(), terms.BtcLocktime); err != nil {
		sendXcFail(r.Crypter, send, "terms_mismatch", err.Error())
		return res, err
	}
	makerClaim, err := decodePub(terms.MakerBtcClaimPub)
	if err != nil {
		return res, err
	}
	res.TBtc = terms.BtcLocktime
	leg, hp, err := r.buyerLockBTC(res, makerClaim, btcRefund.PubKey(), atomsToCoins(r.BtcAmount), terms.BtcLocktime)
	if err != nil {
		sendXcFail(r.Crypter, send, "btc_lock_failed", err.Error())
		return res, err
	}
	{ // buried MinBTCConf deep before the seller is told: it locks against nothing shallower
		if hp, err = btcLegHeight(r, leg.Funded.TxID); err != nil {
			sendXcFail(r.Crypter, send, "btc_conf_timeout", err.Error())
			return res, err
		}
	}
	res.BtcLegHeight = hp
	r.update(res)
	if err := sendXc(&XcMsg{Type: XcBtcLegFunded, HashH: res.HashH, TakerBtcRefundPub: hex.EncodeToString(btcRefund.PubKey()),
		SeqAmount: r.Value, BtcAmount: r.BtcAmount,
		Leg: &XcLeg{Txid: leg.Funded.TxID, Vout: leg.Funded.Vout, Amount: leg.Funded.Amount,
			RedeemScript: hex.EncodeToString(leg.Script), Locktime: terms.BtcLocktime, Height: hp}}, r.Crypter, send); err != nil {
		return res, err
	}
	cutoff := time.Unix(int64(terms.BtcLocktime), 0).Add(-restricted.BtcAfterSeq - restricted.ClaimCutoff)
	locked, err := recvXcTypeWhile(recv, r.Crypter, XcSeqLegLocked, r.Timing.SeqLockWait, func() error {
		if r.Ctx.Err() != nil {
			return fmt.Errorf("%w (the BTC refunds at T_btc %d)", ErrXcCanceled, terms.BtcLocktime)
		}
		if r.Party.Node.Now().After(cutoff) {
			return fmt.Errorf("no asset locked before any claim could be made (the BTC refunds at T_btc %d)", terms.BtcLocktime)
		}
		return nil
	}, r.logf)
	if err != nil {
		return res, err
	}
	if locked.Leg == nil || locked.PotVout == nil {
		return res, errors.New("seq_leg_locked without the HTLC and the pot")
	}
	payout, err := hex.DecodeString(locked.Payout)
	if err != nil {
		return res, fmt.Errorf("%w: payout", ErrXcBadTerms)
	}
	st := restricted.SwapTerms{Hash: h, SellerAID: makerAID, BuyerAID: r.Party.AID, TSeq: locked.Leg.Locktime,
		Value: r.Value, PotAsset: r.PotAsset, PotValue: r.PotAmount, Payout: payout}
	res.TSeq, res.Terms = st.TSeq, &st
	res.HTLCAt = &restricted.Outpoint{Txid: locked.Leg.Txid, Vout: locked.Leg.Vout}
	res.PotAt = &restricted.Outpoint{Txid: locked.Leg.Txid, Vout: *locked.PotVout}
	if locked.Leg.BlockHash != "" {
		res.HTLCBlockHash = locked.Leg.BlockHash
	}
	r.update(res)
	if err := r.buyerClaim(res, st, *res.HTLCAt, *res.PotAt, hp, secret); err != nil {
		return res, err
	}
	if err := r.waitBuyerClaimBuried(res, st, *res.HTLCAt, *res.PotAt, hp, secret); err != nil {
		return res, err
	}
	return res, nil
}

// --- the maker sells --------------------------------------------------------

// RunMakerRestrictedSell is the maker selling the asset for BTC. NewOps binds
// the BTC engine to the taker's hash once it arrives.
func RunMakerRestrictedSell(r *RestrictedSwap, newOps func(hashH []byte) (XcOps, error), in <-chan []byte, send XcSend) (res *RestrictedResult, retErr error) {
	if r.Ops == nil {
		r.Ops = noOps{}
	}
	if err := r.defaults(); err != nil {
		return nil, err
	}
	recv := chanRecvCtx(r.Ctx, in)
	res = &RestrictedResult{Role: "seller", Asset: r.Party.Asset}
	req, err := recvXcType(recv, r.Crypter, XcTermsRequest, r.Timing.TermsReqWait)
	if err != nil {
		return res, err
	}
	if err := r.checkPotCoversClaim(); err != nil {
		sendXcFail(r.Crypter, send, "unavailable", "the swap's fee pot does not cover the claim fee")
		return res, err
	}
	if err := r.eligible(req.TakerAID, r.Party.AID); err != nil {
		sendXcFail(r.Crypter, send, "not_eligible", err.Error())
		return res, err
	}
	resv, err := r.Party.ReserveLock(r.Value, r.PotAsset, r.PotAmount, r.RfaPerVb)
	if err != nil {
		sendXcFail(r.Crypter, send, "unavailable", err.Error())
		return res, err
	}
	defer func() {
		if rerr := resv.Release(); rerr != nil {
			r.logf("releasing lock reservation: %v", rerr)
			retErr = errors.Join(retErr, fmt.Errorf("release lock reservation: %w", rerr))
		}
	}()
	if r.Ctx.Err() != nil {
		return res, fmt.Errorf("%w: %v", ErrXcCanceled, r.Ctx.Err())
	}
	claimKey, err := xchain.NewKey()
	if err != nil {
		return res, err
	}
	res.BtcKeyHex = hex.EncodeToString(claimKey.Bytes())
	res.TBtc = uint32(r.Party.Node.Now().Add(restricted.TBtcAhead).Unix())
	r.update(res)
	if err := sendXc(&XcMsg{Type: XcTerms, MakerBtcClaimPub: hex.EncodeToString(claimKey.PubKey()), BtcLocktime: res.TBtc,
		BtcAmount: r.BtcAmount, SeqAmount: r.Value, PotAsset: r.PotAsset, PotAmount: r.PotAmount, FeeBtc: r.BtcFee}, r.Crypter, send); err != nil {
		return res, err
	}
	funded, err := recvXcType(recv, r.Crypter, XcBtcLegFunded, r.Timing.BtcConfWait)
	if err != nil {
		return res, err
	}
	hb, err := hex.DecodeString(funded.HashH)
	if err != nil || len(hb) != 32 || funded.Leg == nil {
		sendXcFail(r.Crypter, send, "bad_leg", "hash_h and the BTC leg are required")
		return res, fmt.Errorf("%w: btc_leg_funded", ErrXcBadTerms)
	}
	refundPub, err := decodePub(funded.TakerBtcRefundPub)
	if err != nil {
		return res, err
	}
	ops, err := newOps(hb)
	if err != nil {
		return res, err
	}
	r.Ops = ops
	script, err := hex.DecodeString(funded.Leg.RedeemScript)
	if err != nil {
		return res, err
	}
	v, err := r.verifyBuried(func() (*xchain.VerifiedBTCLeg, error) {
		return ops.VerifyBTCLeg(hb, claimKey.PubKey(), refundPub, script, res.TBtc, funded.Leg.Txid, funded.Leg.Vout, r.BtcAmount, r.MinBTCConf)
	})
	if err != nil {
		sendXcFail(r.Crypter, send, "btc_leg_invalid", err.Error())
		return res, err
	}
	res.HashH, res.BtcLeg, res.BtcLegHeight = funded.HashH, v.Leg, v.Height
	r.update(res)
	var h [32]byte
	copy(h[:], hb)
	reverify := func() (int64, error) {
		v, err := ops.VerifyBTCLeg(hb, claimKey.PubKey(), refundPub, script, res.TBtc, funded.Leg.Txid, funded.Leg.Vout, r.BtcAmount, r.MinBTCConf)
		if err != nil {
			return 0, err
		}
		return v.Height, nil
	}
	locked, blockHash, err := r.sellerLockReserved(res, restricted.SwapTerms{Hash: h, SellerAID: r.Party.AID, BuyerAID: req.TakerAID,
		Value: r.Value, PotAsset: r.PotAsset, PotValue: r.PotAmount}, v.Height, reverify, resv)
	if err != nil {
		sendXcFail(r.Crypter, send, "lock_failed", err.Error())
		if locked == nil {
			return res, err
		}
		return res, r.sellerSettle(res, claimKey, nil)
	}
	anchorH, _ := ops.SeqAnchorHeightOf(blockHash)
	pv := locked.PotVout
	if err := sendXc(&XcMsg{Type: XcSeqLegLocked, PotVout: &pv, Payout: hex.EncodeToString(locked.Terms.Payout),
		Leg: &XcLeg{Txid: locked.Txid, Vout: locked.HTLCVout, Amount: r.Value, Asset: r.Party.Asset, Locktime: locked.Terms.TSeq,
			BlockHash: blockHash, AnchorHeight: anchorH}}, r.Crypter, send); err != nil {
		r.logf("announcing the lock: %v (settling regardless)", err)
	}
	return res, r.sellerSettle(res, claimKey, nil)
}

// --- the taker sells -------------------------------------------------------

// RunTakerRestrictedSell is the taker selling the asset for BTC to a maker
// whose account is makerAID; the maker holds s.
func RunTakerRestrictedSell(r *RestrictedSwap, makerAID string, send XcSend, recv XcRecv) (res *RestrictedResult, retErr error) {
	if err := r.defaults(); err != nil {
		return nil, err
	}
	if err := r.checkPotCoversClaim(); err != nil {
		return nil, err
	}
	claimKey, err := xchain.NewKey()
	if err != nil {
		return nil, err
	}
	res = &RestrictedResult{Role: "seller", Asset: r.Party.Asset, BtcKeyHex: hex.EncodeToString(claimKey.Bytes())}
	r.update(res)
	if err := r.eligible(makerAID, r.Party.AID); err != nil {
		return res, err
	}
	resv, err := r.Party.ReserveLock(r.Value, r.PotAsset, r.PotAmount, r.RfaPerVb)
	if err != nil {
		return res, err
	}
	defer func() {
		if rerr := resv.Release(); rerr != nil {
			r.logf("releasing lock reservation: %v", rerr)
			retErr = errors.Join(retErr, fmt.Errorf("release lock reservation: %w", rerr))
		}
	}()
	if r.Ctx.Err() != nil {
		return res, fmt.Errorf("%w: %v", ErrXcCanceled, r.Ctx.Err())
	}
	if err := sendXc(&XcMsg{Type: XcTermsRequest, TakerAID: r.Party.AID, TakerBtcClaimPub: hex.EncodeToString(claimKey.PubKey())}, r.Crypter, send); err != nil {
		return res, err
	}
	m, err := recvXcType(recv, r.Crypter, XcBtcLegLocked, r.Timing.BtcConfWait)
	if err != nil {
		return res, err
	}
	if m.SeqAmount != r.Value || m.BtcAmount != r.BtcAmount || m.PotAsset != r.PotAsset || m.PotAmount != r.PotAmount || m.Leg == nil {
		sendXcFail(r.Crypter, send, "terms_mismatch", "the terms are not the signed offer's")
		return res, fmt.Errorf("%w: btc_leg_locked does not match the offer", ErrXcBadTerms)
	}
	if err := checkTBtc(r.Party.Node.Now().Add(-r.Timing.BtcConfWait), m.BtcLocktime); err != nil {
		sendXcFail(r.Crypter, send, "terms_mismatch", err.Error())
		return res, err
	}
	hb, err := hex.DecodeString(m.HashH)
	if err != nil || len(hb) != 32 {
		return res, fmt.Errorf("%w: hash_h", ErrXcBadTerms)
	}
	refundPub, err := decodePub(m.MakerRefundPub)
	if err != nil {
		return res, err
	}
	script, err := hex.DecodeString(m.Leg.RedeemScript)
	if err != nil {
		return res, err
	}
	v, err := r.verifyBuried(func() (*xchain.VerifiedBTCLeg, error) {
		return r.Ops.VerifyBTCLeg(hb, claimKey.PubKey(), refundPub, script, m.BtcLocktime, m.Leg.Txid, m.Leg.Vout, r.BtcAmount, r.MinBTCConf)
	})
	if err != nil {
		sendXcFail(r.Crypter, send, "btc_leg_invalid", err.Error())
		return res, err
	}
	res.HashH, res.TBtc, res.BtcLeg, res.BtcLegHeight = m.HashH, m.BtcLocktime, v.Leg, v.Height
	r.update(res)
	var h [32]byte
	copy(h[:], hb)
	reverify := func() (int64, error) {
		v, err := r.Ops.VerifyBTCLeg(hb, claimKey.PubKey(), refundPub, script, m.BtcLocktime, m.Leg.Txid, m.Leg.Vout, r.BtcAmount, r.MinBTCConf)
		if err != nil {
			return 0, err
		}
		return v.Height, nil
	}
	locked, blockHash, err := r.sellerLockReserved(res, restricted.SwapTerms{Hash: h, SellerAID: r.Party.AID, BuyerAID: makerAID,
		Value: r.Value, PotAsset: r.PotAsset, PotValue: r.PotAmount}, v.Height, reverify, resv)
	if err != nil {
		sendXcFail(r.Crypter, send, "lock_failed", err.Error())
		if locked == nil {
			return res, err
		}
		return res, r.sellerSettle(res, claimKey, nil)
	}
	anchorH, _ := r.Ops.SeqAnchorHeightOf(blockHash)
	pv := locked.PotVout
	if err := sendXc(&XcMsg{Type: XcSeqLegFunded, PotVout: &pv, Payout: hex.EncodeToString(locked.Terms.Payout),
		Leg: &XcLeg{Txid: locked.Txid, Vout: locked.HTLCVout, Amount: r.Value, Asset: r.Party.Asset, Locktime: locked.Terms.TSeq,
			BlockHash: blockHash, AnchorHeight: anchorH}}, r.Crypter, send); err != nil {
		r.logf("announcing the lock: %v (settling regardless)", err)
	}
	// The maker's secret_revealed is a hint only; the pot's spend is the source.
	hint := make(chan []byte, 1)
	hintCtx, cancelHint := context.WithCancel(r.Ctx)
	var hintWG sync.WaitGroup
	hintWG.Add(1)
	go func() {
		defer hintWG.Done()
		step := r.Timing.Poll
		if step <= 0 || step > 500*time.Millisecond {
			step = 500 * time.Millisecond
		}
		deadline := time.Unix(int64(locked.Terms.TSeq), 0)
		sm, err := recvXcTypeWhile(recv, r.Crypter, XcSecretRevealed, step, func() error {
			if err := hintCtx.Err(); err != nil {
				return err
			}
			if !time.Now().Before(deadline) {
				return errXcRecvWindowElapsed
			}
			return nil
		}, nil)
		if err == nil {
			if s, derr := hex.DecodeString(sm.Preimage); derr == nil {
				select {
				case hint <- s:
				default:
				}
			}
		}
	}()
	err = r.sellerSettle(res, claimKey, hint)
	cancelHint()
	hintWG.Wait()
	return res, err
}

// --- the maker buys ----------------------------------------------------------

// RunMakerRestrictedBuy is the maker buying the asset for BTC; it holds s.
// newOps binds the BTC engine to the maker's own hash.
func RunMakerRestrictedBuy(r *RestrictedSwap, newOps func(hashH []byte) (XcOps, error), in <-chan []byte, send XcSend) (*RestrictedResult, error) {
	if r.Ops == nil {
		r.Ops = noOps{}
	}
	if err := r.defaults(); err != nil {
		return nil, err
	}
	recv := chanRecvCtx(r.Ctx, in)
	req, err := recvXcType(recv, r.Crypter, XcTermsRequest, r.Timing.TermsReqWait)
	if err != nil {
		return nil, err
	}
	if err := r.checkPotCoversClaim(); err != nil {
		sendXcFail(r.Crypter, send, "unavailable", "the swap's fee pot does not cover the claim fee")
		return nil, err
	}
	if err := r.eligible(r.Party.AID, req.TakerAID); err != nil {
		sendXcFail(r.Crypter, send, "not_eligible", "the maker cannot receive this asset from you now")
		return nil, err
	}
	takerClaim, err := decodePub(req.TakerBtcClaimPub)
	if err != nil {
		sendXcFail(r.Crypter, send, "terms_mismatch", err.Error())
		return nil, err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	h := sha256.Sum256(secret)
	refundKey, err := xchain.NewKey()
	if err != nil {
		return nil, err
	}
	res := &RestrictedResult{Role: "buyer", Asset: r.Party.Asset, HashH: hex.EncodeToString(h[:]), Secret: hex.EncodeToString(secret), BtcKeyHex: hex.EncodeToString(refundKey.Bytes()),
		TBtc: uint32(r.Party.Node.Now().Add(restricted.TBtcAhead).Unix())}
	r.update(res)
	ops, err := newOps(h[:])
	if err != nil {
		return res, err
	}
	r.Ops = ops
	leg, hp, err := r.buyerLockBTC(res, takerClaim, refundKey.PubKey(), atomsToCoins(r.BtcAmount), res.TBtc)
	if err != nil {
		sendXcFail(r.Crypter, send, "btc_lock_failed", err.Error())
		return res, err
	}
	{ // buried MinBTCConf deep before the seller is told: it locks against nothing shallower
		if hp, err = btcLegHeight(r, leg.Funded.TxID); err != nil {
			sendXcFail(r.Crypter, send, "btc_conf_timeout", err.Error())
			return res, err
		}
	}
	res.BtcLegHeight = hp
	r.update(res)
	if err := sendXc(&XcMsg{Type: XcBtcLegLocked, HashH: res.HashH, MakerRefundPub: hex.EncodeToString(refundKey.PubKey()),
		BtcLocktime: res.TBtc, BtcAmount: r.BtcAmount, SeqAmount: r.Value, PotAsset: r.PotAsset, PotAmount: r.PotAmount,
		Leg: &XcLeg{Txid: leg.Funded.TxID, Vout: leg.Funded.Vout, Amount: leg.Funded.Amount, RedeemScript: hex.EncodeToString(leg.Script),
			Locktime: res.TBtc, Height: hp}}, r.Crypter, send); err != nil {
		return res, err
	}
	cutoff := time.Unix(int64(res.TBtc), 0).Add(-restricted.BtcAfterSeq - restricted.ClaimCutoff)
	funded, err := recvXcTypeWhile(recv, r.Crypter, XcSeqLegFunded, r.Timing.SeqLockWait, func() error {
		if r.Ctx.Err() != nil {
			return fmt.Errorf("%w (the BTC refunds at T_btc %d)", ErrXcCanceled, res.TBtc)
		}
		if r.Party.Node.Now().After(cutoff) {
			return fmt.Errorf("no asset locked before any claim could be made (the BTC refunds at T_btc %d)", res.TBtc)
		}
		return nil
	}, r.logf)
	if err != nil {
		return res, err
	}
	if funded.Leg == nil || funded.PotVout == nil {
		return res, errors.New("seq_leg_funded without the HTLC and the pot")
	}
	payout, err := hex.DecodeString(funded.Payout)
	if err != nil {
		return res, fmt.Errorf("%w: payout", ErrXcBadTerms)
	}
	st := restricted.SwapTerms{Hash: h, SellerAID: req.TakerAID, BuyerAID: r.Party.AID, TSeq: funded.Leg.Locktime,
		Value: r.Value, PotAsset: r.PotAsset, PotValue: r.PotAmount, Payout: payout}
	res.TSeq, res.Terms = st.TSeq, &st
	res.HTLCAt = &restricted.Outpoint{Txid: funded.Leg.Txid, Vout: funded.Leg.Vout}
	res.PotAt = &restricted.Outpoint{Txid: funded.Leg.Txid, Vout: *funded.PotVout}
	if funded.Leg.BlockHash != "" {
		res.HTLCBlockHash = funded.Leg.BlockHash
	}
	r.update(res)
	if err := r.buyerClaim(res, st, *res.HTLCAt, *res.PotAt, hp, secret); err != nil {
		return res, err
	}
	_ = sendXc(&XcMsg{Type: XcSecretRevealed, Preimage: res.Secret}, r.Crypter, send)
	if err := r.waitBuyerClaimBuried(res, st, *res.HTLCAt, *res.PotAt, hp, secret); err != nil {
		return res, err
	}
	return res, nil
}

// noOps stands in before the BTC engine is bound to a hash; nothing calls it.
type noOps struct{ XcOps }

// RefundRestrictedBTC sends a restricted swap's BTC leg back to its payer once
// Bitcoin's median time has passed T_btc, a time (BIP113), not a height. With
// wait=false it returns ErrXcRefundNotDue when early.
func RefundRestrictedBTC(r *RestrictedSwap, leg *xchain.LegLock, key *xchain.Key, tBtc uint32, wait bool) (string, error) {
	r.Timing.setDefaults()
	ctx := r.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		mtp, err := r.BtcMedianTime()
		if err != nil {
			return "", err
		}
		if mtp >= int64(tBtc) {
			break
		}
		if !wait {
			return "", fmt.Errorf("%w: Bitcoin's median time %d < T_btc %d", ErrXcRefundNotDue, mtp, tBtc)
		}
		timer := time.NewTimer(r.Timing.Poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", fmt.Errorf("%w: %v", ErrXcCanceled, ctx.Err())
		case <-timer.C:
		}
	}
	fee := r.BtcFee
	if fee == 0 {
		fee = 1000
	}
	return r.Ops.RefundBTCLeg(leg, key, tBtc, xcSafeFee(fee, leg.Funded.Amount))
}
