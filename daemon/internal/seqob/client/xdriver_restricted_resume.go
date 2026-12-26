package client

// Resuming a restricted swap from its saved state (RestrictedResult): what a
// side still owes after its process stopped mid-swap. Nothing here needs the
// counterparty or the relay; every step reads the chains. Each ResumeRestricted
// call runs one non-blocking pass so one unsettled swap never starves others.
//
// The seller (it locked the asset):
//   - no lock and no BTC leg verified: nothing of ours was locked; ends.
//   - BTC leg verified without a recorded lock: ambiguous crash state; stays
//     pending with an error for operator inspection.
//   - a lock: claims the BTC with the secret read from the lock's spend (or
//     saved Secret) and waits for >= 1 Bitcoin confirmation before marking
//     Settled; if the BTC leg was already refunded, falls through to refunding
//     any unspent Sequentia lock coins after T_seq; after T_seq with no claim,
//     broadcasts refunds and marks Ended only once both lock coins are spent
//     by non-claim spends buried RefundDepth deep.
//
// The buyer (it locked the BTC and holds the secret):
//   - no BTC lock and no HashH generated: nothing was locked; ends.
//   - HashH generated without a recorded BTC leg: ambiguous crash state; stays
//     pending with an error.
//   - its claim on-chain (witness carries the secret): marks Settled only once
//     buried RefundDepth deep (keeping it pending while unconfirmed/shallow so
//     an eviction before cut-off can be rebroadcast).
//   - lock outputs known, confirmed unspent, anchor gate passed, and cut-off
//     not passed: claims the asset in one non-blocking pass (leaving Pending
//     until buried).
//   - otherwise (HTLC refunded, cut-off passed, or HTLC spend lookup failed):
//     refunds the BTC once Bitcoin's median time passes T_btc and marks Ended
//     once the BTC refund has >= 1 confirmation.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

// inferRestrictedRole recovers Role for state files persisted before Role was
// recorded. Returns "" when ambiguous so ResumeRestricted fails closed.
func inferRestrictedRole(res *RestrictedResult, party *restricted.Party) string {
	if res.Role != "" {
		return res.Role
	}
	if res.Locked != nil {
		return "seller"
	}
	if res.Terms != nil && party != nil && party.AID != "" {
		if res.Terms.SellerAID == party.AID {
			return "seller"
		}
		if res.Terms.BuyerAID == party.AID {
			return "buyer"
		}
	}
	if res.Secret != "" && res.BtcLeg != nil {
		return "buyer"
	}
	// Legacy seller state files persisted BtcKeyHex (and TBtc) before receiving
	// XcBtcLegFunded (HashH/BtcLeg/Locked/Secret all empty).
	if res.Locked == nil && res.BtcLeg == nil && res.Terms == nil && res.Secret == "" && res.HashH == "" && res.BtcKeyHex != "" {
		return "seller"
	}
	return ""
}

// resolveLegacyAsset validates the configured party asset for a legacy state
// file that did not persist Asset, checking against the unspent HTLC coin when
// available so an operator passing the wrong -base cannot corrupt the state.
func resolveLegacyAsset(res *RestrictedResult, party *restricted.Party) error {
	if res.Asset != "" {
		return nil
	}
	// Unfunded states need no asset.
	if res.Locked == nil && res.HTLCAt == nil && res.Terms == nil {
		return nil
	}
	if party == nil || party.Asset == "" {
		return errors.New("resume: legacy state has no asset; pass -base matching the swap's restricted asset")
	}
	var htlcTxid string
	var htlcVout uint32
	switch {
	case res.Locked != nil:
		htlcTxid, htlcVout = res.Locked.Txid, res.Locked.HTLCVout
	case res.HTLCAt != nil:
		htlcTxid, htlcVout = res.HTLCAt.Txid, res.HTLCAt.Vout
	}
	if htlcTxid != "" && party.Node != nil && party.Node.Chain != nil {
		if c, err := party.Node.CoinAt(htlcTxid, htlcVout); err == nil && c != nil {
			onChainAsset := restricted.Display(c.Asset)
			if !strings.EqualFold(onChainAsset, party.Asset) {
				return fmt.Errorf("resume: -base %s does not match on-chain HTLC asset %s", party.Asset, onChainAsset)
			}
			res.Asset = onChainAsset
		}
	}
	return nil
}

// ResumeRestricted performs one non-blocking settlement pass on a saved swap.
// r carries this side's party, the BTC median time reader, the fees and
// OnUpdate; its Ops are bound here from the saved hash (newOps). It returns
// the state it leaves, settled or ended, or an error while something is still
// owed (run it again later).
func ResumeRestricted(r *RestrictedSwap, res *RestrictedResult, newOps func(hashH []byte) (XcOps, error)) (*RestrictedResult, error) {
	if res == nil {
		return nil, errors.New("resume: state is nil")
	}
	if !res.Pending() {
		return res, nil
	}
	if r == nil {
		return res, errors.New("resume: swap params are nil")
	}
	r.Timing.setDefaults()
	if r.Party == nil || r.BtcMedianTime == nil {
		return res, errors.New("resume: incomplete params")
	}
	if r.BtcFee == 0 {
		r.BtcFee = 1000
	}
	if r.RfaPerVb == 0 {
		r.RfaPerVb = restricted.DefaultRefundRfaPerVb
	}
	if res.Asset != "" && res.Asset != r.Party.Asset {
		r.Party = &restricted.Party{
			Node:   r.Party.Node,
			Policy: r.Party.Policy,
			AID:    r.Party.AID,
			Key:    r.Party.Key,
			Asset:  res.Asset,
		}
	}
	if r.Ctx == nil {
		r.Ctx = context.Background()
	}
	end := func(why string) (*RestrictedResult, error) {
		prevEnded := res.Ended
		res.Ended = why
		if uerr := r.updateErr(res); uerr != nil {
			res.Ended = prevEnded
			return res, fmt.Errorf("persist ended state (%s): %w", why, uerr)
		}
		r.logf("resume: %s", why)
		return res, nil
	}
	role := inferRestrictedRole(res, r.Party)
	if role != "" && res.Role == "" {
		res.Role = role
		r.update(res)
	}
	if err := resolveLegacyAsset(res, r.Party); err != nil {
		return res, err
	}
	key, err := hex.DecodeString(res.BtcKeyHex)
	if err != nil || len(key) != 32 {
		return res, fmt.Errorf("resume: the saved BTC key does not read")
	}
	btcKey := xchain.KeyFromBytes(key)
	bind := func() error {
		if newOps == nil {
			return errors.New("resume: newOps is required")
		}
		h, err := hex.DecodeString(res.HashH)
		if err != nil || len(h) != 32 {
			return fmt.Errorf("resume: the saved hash does not read")
		}
		ops, err := newOps(h)
		if err != nil {
			return err
		}
		r.Ops = ops
		return nil
	}

	switch role {
	case "seller":
		if res.Locked == nil {
			if !res.FundingStarted {
				return end("nothing of ours was locked")
			}
			txid := ""
			if res.BtcLeg != nil && res.BtcLeg.Funded != nil {
				txid = res.BtcLeg.Funded.TxID
			}
			return res, fmt.Errorf("resume: lock funding started for BTC leg %s without a recorded lock; inspect the chain before ending", txid)
		}
		if res.BtcLeg == nil {
			return res, errors.New("resume: a lock without the BTC leg it answered")
		}
		if err := bind(); err != nil {
			return res, err
		}
		if res.BtcClaimTxid == "" && res.Secret == "" && len(res.Locked.Inputs) > 0 {
			l := res.Locked
			tSeq := res.TSeq
			if tSeq == 0 {
				tSeq = l.Terms.TSeq
			}
			abs, aerr := r.Party.Node.CheckTxAbsence(l.Txid, []uint32{l.HTLCVout, l.PotVout}, l.Inputs)
			if aerr != nil {
				return res, fmt.Errorf("checking lock %s presence: %w", l.Txid, aerr)
			}
			switch abs {
			case restricted.TxAbsencePresent:
				// If the seller crashed between broadcast and persistent locking
				// of l.Reserve, attempt to restore persistent wallet locks on
				// still-unspent reserve coins. Failures (e.g. -8 expected unspent
				// output after an evicted 0-conf refund) are logged as warnings
				// and never block sellerResumeOnce (BTC secret claim / re-refund).
				if res.ReserveLockPending {
					allHandled := true
					for _, rc := range l.Reserve {
						if rc.Txid == "" {
							continue
						}
						live, cerr := r.Party.Node.CoinAt(rc.Txid, rc.Vout)
						if cerr != nil {
							r.logf("warning: checking pending refund reserve %s:%d: %v (continuing settlement)", rc.Txid, rc.Vout, cerr)
							allHandled = false
							continue
						}
						if live != nil {
							if lerr := r.Party.Node.Lock([]restricted.Coin{rc}); lerr != nil {
								r.logf("warning: restoring persistent lock on refund reserve %s:%d: %v (continuing settlement)", rc.Txid, rc.Vout, lerr)
								allHandled = false
							}
						}
					}
					if allHandled {
						res.ReserveLockPending = false
						r.update(res)
					}
				}
			case restricted.TxAbsenceConflictingSpend:
				if abErr := r.Party.Node.AbandonTransaction(l.Txid); abErr != nil {
					return res, fmt.Errorf("abandon unmined lock %s: %w", l.Txid, abErr)
				}
				if uerr := r.Party.Node.UnlockOutpoints(l.FeeInputs); uerr != nil {
					return res, fmt.Errorf("unlocking unused lock fee inputs: %w", uerr)
				}
				return end("lock never landed on chain (funding input spent elsewhere)")
			case restricted.TxAbsenceConflictingUnconfirmed:
				return res, fmt.Errorf("lock %s invalidated by unconfirmed conflicting spend; waiting for %d confirmations", l.Txid, restricted.RefundDepth)
			case restricted.TxAbsenceInputsUnspent:
				mtp, merr := r.Party.Node.MedianTime()
				if merr != nil {
					return res, fmt.Errorf("reading Sequentia median time for absent lock %s: %w", l.Txid, merr)
				}
				if mtp <= int64(tSeq) {
					if lerr := r.sellerWatchBTCLockPreReveal(res); errors.Is(lerr, xchain.ErrBTCLockReplaced) {
						if handled, cerr := r.sellerCancelOnBTCLockReplaced(res); handled {
							return res, cerr
						}
					}
					return res, fmt.Errorf("lock %s is absent from chain and mempool; waiting until T_seq %d (median time %d)", l.Txid, tSeq, mtp)
				}
				if abErr := r.Party.Node.AbandonTransaction(l.Txid); abErr != nil {
					return res, fmt.Errorf("abandon unmined lock %s: %w", l.Txid, abErr)
				}
				rtxid, cerr := r.Party.Node.CancelAbsentTx(l.Txid, l.FeeInputs, l.Terms.PotAsset, r.RfaPerVb)
				if cerr != nil {
					return res, cerr
				}
				return res, fmt.Errorf("lock %s never landed; broadcast conflicting self-spend %s and waiting for %d confirmations before ending", l.Txid, rtxid, restricted.RefundDepth)
			}
		}
		var hint []byte
		if s, err := hex.DecodeString(res.Secret); err == nil && len(s) == 32 {
			hint = s
		}
		if err := r.sellerResumeOnce(res, btcKey, hint); err != nil {
			return res, err
		}
		return res, nil

	case "buyer":
		if res.BtcLeg == nil {
			if !res.FundingStarted {
				return end("no BTC was locked")
			}
			return res, fmt.Errorf("resume: BTC lock funding started for swap %s without a recorded BTC leg; inspect the BTC wallet before ending", res.HashH)
		}
		if err := bind(); err != nil {
			return res, err
		}
		secret, err := hex.DecodeString(res.Secret)
		if err != nil || len(secret) != 32 {
			return res, errors.New("resume: the buyer's saved secret does not read")
		}
		h := sha256.Sum256(secret)
		if !strings.EqualFold(hex.EncodeToString(h[:]), res.HashH) {
			return res, errors.New("resume: the buyer's saved secret does not match hash_h")
		}
		minBtcConf := r.btcFinalDepth()
		tBtc := res.TBtc
		if tBtc == 0 {
			tBtc = res.BtcLeg.Locktime
		}
		if res.BtcRefundTxid == "" && res.SeqClaimTxid == "" && res.BtcLeg.Funded != nil && len(res.BtcLeg.Inputs) > 0 {
			if checker, ok := r.Ops.(btcTxAbsenceChecker); ok {
				abs, aerr := checker.CheckBTCTxAbsence(res.BtcLeg, minBtcConf)
				if aerr != nil {
					return res, fmt.Errorf("checking BTC lock %s presence: %w", res.BtcLeg.Funded.TxID, aerr)
				}
				switch abs {
				case xchain.BTCTxAbsenceConflictingSpend:
					if ab, ok := r.Ops.(btcTxAbandoner); ok {
						if abErr := ab.AbandonBTCTx(res.BtcLeg.Funded.TxID); abErr != nil {
							return res, fmt.Errorf("abandon unmined BTC lock %s: %w", res.BtcLeg.Funded.TxID, abErr)
						}
					}
					if ul, ok := r.Ops.(btcInputUnlocker); ok {
						if uerr := ul.UnlockBTCInputs(res.BtcLeg.Inputs); uerr != nil {
							return res, fmt.Errorf("unlocking unused BTC funding inputs: %w", uerr)
						}
					}
					return end("BTC lock never landed on chain (funding input spent elsewhere)")
				case xchain.BTCTxAbsenceConflictingUnconfirmed:
					return res, fmt.Errorf("BTC lock %s invalidated by unconfirmed conflicting spend; waiting for %d confirmations", res.BtcLeg.Funded.TxID, minBtcConf)
				case xchain.BTCTxAbsenceInputsUnspent:
					btcMTP, merr := r.BtcMedianTime()
					if merr != nil {
						return res, merr
					}
					if btcMTP < int64(tBtc) {
						return res, fmt.Errorf("BTC lock %s is absent from chain and mempool; waiting until T_btc %d", res.BtcLeg.Funded.TxID, tBtc)
					}
					if ab, ok := r.Ops.(btcTxAbandoner); ok {
						if abErr := ab.AbandonBTCTx(res.BtcLeg.Funded.TxID); abErr != nil {
							return res, fmt.Errorf("abandon unmined BTC lock %s: %w", res.BtcLeg.Funded.TxID, abErr)
						}
					}
					resp, ok := r.Ops.(btcInputRespender)
					if !ok {
						return res, fmt.Errorf("BTC lock %s absent past T_btc %d with unspent inputs; cannot self-spend input to invalidate", res.BtcLeg.Funded.TxID, tBtc)
					}
					rtxid, rerr := resp.RespendBTCInputs(res.BtcLeg.Inputs)
					if rerr != nil {
						return res, fmt.Errorf("BTC lock %s never landed; failed to self-spend funding input: %w", res.BtcLeg.Funded.TxID, rerr)
					}
					return res, fmt.Errorf("BTC lock %s never landed; broadcast conflicting self-spend %s and waiting for %d confirmations before ending", res.BtcLeg.Funded.TxID, rtxid, minBtcConf)
				}
			}
		}
		btcClaimedBySeller := false

		// Reconcile the BTC leg outpoint when the backend supports classification
		// (detects evicted 0-conf BTC refunds, buried counterparty claims, and
		// recovers buried refunds whose txid was lost before state persistence).
		if clf, ok := r.Ops.(btcLegClassifier); ok {
			st, confs, cerr := clf.ClassifyBTCLegSpend(res.BtcLeg)
			if cerr == nil {
				switch st {
				case xchain.BTCHTLCSpendRefund:
					if confs >= minBtcConf {
						msg := "the BTC went home at T_btc"
						if res.BtcRefundTxid != "" {
							msg += ": " + res.BtcRefundTxid
						}
						return end(msg)
					}
					return res, fmt.Errorf("BTC refund has %d/%d confirmations; waiting for burial", confs, minBtcConf)
				case xchain.BTCHTLCSpendClaim:
					if confs >= minBtcConf {
						btcClaimedBySeller = true
						r.logf("resume: BTC leg was claimed by seller (%d confs); must claim Sequentia HTLC", confs)
					}
				case xchain.BTCHTLCSpendUnspent:
					if res.BtcRefundTxid != "" {
						r.logf("resume: previously broadcast BTC refund %s was evicted (outpoint unspent); retrying", res.BtcRefundTxid)
						res.BtcRefundTxid = ""
						r.update(res)
					}
				}
			}
		}

		// If a BTC refund was already broadcast in an earlier run, check its
		// burial before taking any other action.
		if res.BtcRefundTxid != "" && !btcClaimedBySeller {
			confs, cerr := r.Ops.BtcConfirmations(res.BtcRefundTxid)
			if cerr == nil && confs >= minBtcConf {
				return end("the BTC went home at T_btc: " + res.BtcRefundTxid)
			}
			if cerr == nil && confs >= 0 {
				return res, fmt.Errorf("BTC refund %s has %d/%d confirmations; waiting for burial", res.BtcRefundTxid, confs, minBtcConf)
			}
			if cerr != nil && !isMissingTxErr(cerr) {
				return res, fmt.Errorf("checking BTC refund %s confirmations: %w", res.BtcRefundTxid, cerr)
			}
			r.logf("resume: previously broadcast BTC refund %s no longer active (%v, confs=%d); retrying", res.BtcRefundTxid, cerr, confs)
			res.BtcRefundTxid = ""
			r.update(res)
		}

		htlcSpent := false
		htlcUnknown := false
		var spendErr error
		if res.HTLCAt != nil {
			// The HTLC spent by a claim (its witness carries our secret) is
			// settled only once buried RefundDepth deep; spent by the refund,
			// the BTC must come home. On a lookup error (e.g. reorged lock or
			// unreadable block without -txindex), block any new claim so s is
			// not revealed, check our saved SeqClaimTxid via wallet fallback,
			// and still allow BTC refund once T_btc has passed.
			info, w, err := r.Party.Node.SpendWitnessInfoSince(res.HTLCAt.Txid, res.HTLCAt.Vout, res.HTLCBlockHash)
			if err != nil {
				htlcUnknown = true
				spendErr = err
				r.logf("resume: HTLC spend lookup failed (%v); refusing new claim and checking BTC refund", err)
			} else if info != nil && info.TxID != "" {
				htlcSpent = true
				if claimedWith(w, secret) {
					if res.SeqClaimTxid != info.TxID {
						res.SeqClaimTxid = info.TxID
						r.update(res)
					}
					if info.BlockHash == "" {
						// If the claim is still only 0-conf in the mempool once
						// T_btc has passed and the seller has not taken the BTC,
						// fall through to refunding the BTC instead of stranding it.
						if !btcClaimedBySeller {
							if btcMTP, merr := r.BtcMedianTime(); merr == nil && btcMTP >= int64(tBtc) {
								r.logf("resume: buyer claim %s is still unconfirmed in mempool at T_btc %d; refunding BTC", info.TxID, tBtc)
								goto refundBTC
							}
						}
						return res, fmt.Errorf("buyer claim %s is still in the mempool; waiting for %d confirmations", info.TxID, restricted.RefundDepth)
					}
					buried, berr := r.Party.Node.BlockBuried(info.BlockHash, restricted.RefundDepth)
					if berr != nil {
						return res, fmt.Errorf("checking buyer claim %s burial: %w", info.TxID, berr)
					}
					if !buried {
						return res, fmt.Errorf("buyer claim %s is not yet buried to %d confirmations", info.TxID, restricted.RefundDepth)
					}
					res.Settled = true
					r.update(res)
					return res, nil
				}
				r.logf("resume: the HTLC went home in %s", info.TxID)
			} else if res.SeqClaimTxid != "" {
				r.logf("resume: our claim %s is not mined and the HTLC is unspent: claiming again", res.SeqClaimTxid)
			}
		}
		if (res.HTLCAt == nil || htlcUnknown) && res.SeqClaimTxid != "" {
			// Legacy state without HTLCAt, or non-txindex node where HTLC spend
			// lookup failed past 50 blocks: confirm our own claim via wallet
			// gettransaction fallback and BlockBuried.
			if bh, berr := r.Party.Node.Chain.BlockHashOfTx(res.SeqClaimTxid); berr == nil && bh != "" {
				if buried, err := r.Party.Node.BlockBuried(bh, restricted.RefundDepth); err == nil && buried {
					res.Settled = true
					r.update(res)
					return res, nil
				}
			}
		}
		if !htlcSpent && !htlcUnknown && res.HTLCAt != nil {
			// If we already signed and persisted a claim (exposing s), rebroadcast
			// it whenever the HTLC is unspent — unless T_btc has already passed
			// without the seller claiming the BTC, in which case refund BTC.
			if res.SeqClaimRaw != "" {
				pastTBtc := false
				if !btcClaimedBySeller {
					btcMTP, merr := r.BtcMedianTime()
					if merr != nil {
						return res, merr
					}
					pastTBtc = btcMTP >= int64(tBtc)
				}
				if pastTBtc {
					r.logf("resume: saved buyer claim %s is unmined at T_btc %d; refunding BTC instead of rebroadcasting", res.SeqClaimTxid, tBtc)
					goto refundBTC
				}
				hc, err := r.Party.Node.CoinAt(res.HTLCAt.Txid, res.HTLCAt.Vout)
				if err != nil {
					return res, err
				}
				if hc != nil {
					if btxid, berr := r.Party.Node.Chain.Broadcast(res.SeqClaimRaw); berr == nil {
						if btxid != "" && res.SeqClaimTxid != btxid {
							res.SeqClaimTxid = btxid
							r.update(res)
						}
						return res, fmt.Errorf("rebroadcast saved claim %s; waiting for %d confirmations", res.SeqClaimTxid, restricted.RefundDepth)
					} else {
						r.logf("resume: rebroadcast saved claim %s failed: %v", res.SeqClaimTxid, berr)
					}
				}
			}
			if res.Terms != nil && res.PotAt != nil {
				btcMTP, err := r.BtcMedianTime()
				if err != nil {
					return res, err
				}
				if restricted.ClaimAllowed(r.Party.Node.Now(), btcMTP, res.Terms.TSeq, tBtc) == nil {
					hc, err := r.Party.Node.CoinAt(res.HTLCAt.Txid, res.HTLCAt.Vout)
					if err != nil {
						return res, err
					}
					if hc != nil {
						if err := r.buyerClaimOnce(res, *res.Terms, *res.HTLCAt, *res.PotAt, res.BtcLegHeight, secret); err == nil {
							// Leave Pending until the claim is buried RefundDepth deep so an
							// eviction or reorg before the cut-off is caught and rebroadcast.
							return res, fmt.Errorf("claimed HTLC in %s; waiting for %d confirmations", res.SeqClaimTxid, restricted.RefundDepth)
						} else if !errors.Is(err, restricted.ErrNoClaim) {
							r.logf("resume: claim: %v; will retry or refund BTC at T_btc", err)
						}
					}
				}
			}
		}
	refundBTC:
		if btcClaimedBySeller {
			return res, fmt.Errorf("BTC leg already claimed by seller; Sequentia HTLC is not settled yet")
		}
		// No claim: the BTC comes home at T_btc. Never reveal s from here on.
		txid, err := RefundRestrictedBTC(r, res.BtcLeg, btcKey, tBtc, false)
		if err != nil {
			if spendErr != nil {
				return res, fmt.Errorf("%w (HTLC spend lookup: %v)", err, spendErr)
			}
			return res, err
		}
		res.BtcRefundTxid = txid
		res.Refunds = append(res.Refunds, txid)
		r.update(res)
		if confs, cerr := r.Ops.BtcConfirmations(txid); cerr == nil && confs >= minBtcConf {
			return end("the BTC went home at T_btc: " + txid)
		}
		return res, fmt.Errorf("BTC refund %s broadcast; waiting for %d confirmations", txid, minBtcConf)
	}
	return res, fmt.Errorf("resume: unknown role %q", role)
}

// claimedWith reports whether a spend's witness carries the secret: the
// HTLC's claim leaf takes <policy sig> <buyer sig> <s> <leaf> <control>.
func claimedWith(w [][]byte, secret []byte) bool {
	for _, it := range w {
		if len(it) == 32 && bytes.Equal(it, secret) {
			return true
		}
	}
	return false
}
