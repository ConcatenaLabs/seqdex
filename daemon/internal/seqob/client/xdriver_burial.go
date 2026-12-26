package client

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

// MinSeqClaimDepth is the minimum active-chain Sequentia confirmations
// required before a Sequentia HTLC claim is recorded as settled (matches
// restricted.RefundDepth).
const MinSeqClaimDepth = 6

// btcSpendInspector is an optional capability on XcOps / SubAsset*Ops
// (implemented by LiveXcOps, LiveSubAssetMakerOps, LiveSubAssetSellTakerOps)
// that inspects the live chain/mempool disposition of a BTC HTLC spend and its
// parent lock transaction (including lock-input watching via
// gettxspendingprevout).
type btcSpendInspector interface {
	InspectBTCSpend(leg *xchain.LegLock, spendTxid string) (*xchain.BTCSpendState, error)
}

// errSEQLegLost is returned by waitSEQClaimBuried when the Sequentia HTLC
// output was spent in a buried transaction that carries no matching preimage
// (for example, a counterparty timelock refund after our claim was evicted).
var errSEQLegLost = errors.New("seq HTLC spent without secret in buried transaction")

// minClaimDepthProvider is implemented by same-chain Sequentia sub-asset ops
// adapters so waitBTCClaimBuried enforces MinSeqClaimDepth instead of Bitcoin's
// MinBTCLegDepth.
type minClaimDepthProvider interface {
	MinClaimBurialDepth() int
}

// btcClaimKeeper is an optional capability on live BTC-backed ops that lets
// settle and resume loops register claims with the Bitcoin keeper at the
// required burial depth, drive immediate recovery passes, and read the latest
// RBF/package txid.
type btcClaimKeeper interface {
	WatchBTCClaim(leg *xchain.LegLock, claimKey *xchain.Key, fee uint64, existingTxid string, burialDepth int) error
	DriveBTCKeeper()
	CurrentBTCSpendTxID(fundTxid string, vout uint32, kind string) string
}

// btcRefundKeeper is an optional capability on live BTC-backed ops that
// registers an existing or newly broadcast BTC refund with the keeper so RBF
// bumping and package recovery run across restarts until burial.
type btcRefundKeeper interface {
	WatchBTCRefund(leg *xchain.LegLock, refundKey *xchain.Key, nLockTime uint32, fee uint64, existingTxid string, burialDepth int) error
}

// seqSubBurialOps is implemented by live submarine ops adapters so submarine
// claims wait for MinSeqClaimDepth active-chain confirmations before settling.
type seqSubBurialOps interface {
	SeqTip() (int64, error)
	SeqTxConfirmations(txid string) (int, error)
	SeqOutputUnspent(txid string, vout uint32) (bool, error)
	WatchSEQClaim(leg *xchain.LegLock) (string, []byte, error)
	ClaimSEQLeg(leg *xchain.LegLock, key *xchain.Key, fee uint64) (string, error)
}

// Compile-time checks ensuring every live production ops adapter enforces
// claim burial and never falls through to the minimal-mock bypass.
var (
	_ btcSpendInspector     = (*LiveXcOps)(nil)
	_ btcClaimKeeper        = (*LiveXcOps)(nil)
	_ btcRefundKeeper       = (*LiveXcOps)(nil)
	_ btcRawBroadcaster     = (*LiveXcOps)(nil)
	_ seqClaimBurialChecker = (*LiveXcOps)(nil)
	_ btcSpendInspector     = (*LiveSubAssetMakerOps)(nil)
	_ btcClaimKeeper        = (*LiveSubAssetMakerOps)(nil)
	_ btcSpendInspector     = (*LiveSubAssetMakerOpsSeq)(nil)
	_ minClaimDepthProvider = (*LiveSubAssetMakerOpsSeq)(nil)
	_ btcSpendInspector     = (*LiveSubAssetSellTakerOps)(nil)
	_ btcClaimKeeper        = (*LiveSubAssetSellTakerOps)(nil)
	_ btcSpendInspector     = (*LiveSubAssetSellTakerOpsSeq)(nil)
	_ minClaimDepthProvider = (*LiveSubAssetSellTakerOpsSeq)(nil)
	_ seqSubBurialOps       = (*LiveSubMakerOps)(nil)
	_ seqSubBurialOps       = (*LiveSubReverseTakerOps)(nil)
)

// btcRawBroadcaster is an optional capability on live BTC-backed ops that lets
// pre-reveal lock watchers re-broadcast an evicted BTC lock transaction when
// all of its funding inputs remain unspent after a reorg.
type btcRawBroadcaster interface {
	BroadcastBTCRaw(rawHex string) (string, error)
}

// seqClaimBurialChecker is an optional capability on XcOps (implemented by
// LiveXcOps) that checks active-chain confirmations of a Sequentia claim tx
// and whether the Sequentia HTLC output is still unspent.
type seqClaimBurialChecker interface {
	SeqTxConfirmations(txid string) (int, error)
	SeqOutputUnspent(txid string, vout uint32) (bool, error)
}

// btcClaimOps is the minimal subset of ops shared by every driver that claims
// a Bitcoin HTLC (cross forward maker, cross reverse taker, sub-asset BUY
// maker, sub-asset SELL taker).
type btcClaimOps interface {
	BtcTip() (int64, error)
	ClaimBTCLeg(leg *xchain.LegLock, key *xchain.Key, fee uint64) (string, error)
}

// btcClaimBurialDepth returns the Bitcoin confirmation depth required before
// recording a BTC HTLC claim as settled: at least MinBTCLegDepth (2) blocks,
// or minBTCConf when higher.
func btcClaimBurialDepth(minBTCConf int) int {
	if minBTCConf >= MinBTCLegDepth {
		return minBTCConf
	}
	return MinBTCLegDepth
}

func pollSleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// adoptReplacementHTLC constructs a fresh LegLock for a confirmed replacement
// transaction that pays >= old.Funded.Amount to the exact same HTLC P2SH
// script, preserving its raw hex, inputs, and height so crash recovery keeps
// full package-RBF material without mutating the old LegLock in place.
func adoptReplacementHTLC(old *xchain.LegLock, st *xchain.BTCSpendState) *xchain.LegLock {
	if old == nil || st == nil || st.ReplacementHTLC == nil {
		return old
	}
	fundedCopy := *st.ReplacementHTLC
	return &xchain.LegLock{
		Script:     append([]byte(nil), old.Script...),
		Funded:     &fundedCopy,
		Locktime:   old.Locktime,
		RawHex:     st.ReplacementRawHex,
		Inputs:     append([]xchain.Outpoint(nil), st.ReplacementInputs...),
		LockHeight: st.ReplacementHeight,
	}
}

// WaitBTCClaimBuried is the exported entry point for cmd/seqob-maker resume
// recovery to wait until a BTC HTLC claim reaches minBurial confirmations
// while driving package-RBF recovery.
func WaitBTCClaimBuried(
	ctx context.Context,
	ops btcClaimOps,
	btcLeg *xchain.LegLock,
	claimKey *xchain.Key,
	fee uint64,
	btcLocktime uint32,
	minBurial int,
	claimTxid string,
	onClaimTxid func(string),
	onLegAdopted func(*xchain.LegLock),
	onLockReplaced func(xchain.BTCLockReplacement),
	timing XcTiming,
	logf func(string, ...interface{}),
) (string, error) {
	return waitBTCClaimBuried(ctx, ops, btcLeg, claimKey, fee, btcLocktime, 0, minBurial, claimTxid, onClaimTxid, onLegAdopted, onLockReplaced, timing, logf)
}

// waitBTCClaimBuried waits until a broadcast (or resumed) BTC HTLC claim is
// buried to minBurial confirmations on Bitcoin. While waiting it drives the
// Bitcoin keeper so evicted claims and reorged locks are re-submitted via
// submitpackage, tracks any bumped txid via onClaimTxid, notifies adopted
// replacement locks via onLegAdopted, emits replacement signals via
// onLockReplaced, and returns xchain.ErrBTCLockReplaced (or errBTCLegRefunded)
// if the lock is provably lost to a buried conflicting transaction.
func waitBTCClaimBuried(
	ctx context.Context,
	ops btcClaimOps,
	btcLeg *xchain.LegLock,
	claimKey *xchain.Key,
	fee uint64,
	btcLocktime uint32,
	claimMargin uint32,
	minBurial int,
	claimTxid string,
	onClaimTxid func(string),
	onLegAdopted func(*xchain.LegLock),
	onLockReplaced func(xchain.BTCLockReplacement),
	timing XcTiming,
	logf func(string, ...interface{}),
) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	timing.setDefaults()
	minBurial = btcClaimBurialDepth(minBurial)
	if dp, ok := ops.(minClaimDepthProvider); ok {
		if d := dp.MinClaimBurialDepth(); d > minBurial {
			minBurial = d
		}
	}
	if logf == nil {
		logf = func(string, ...interface{}) {}
	}
	setClaimTxid := func(txid string) {
		if txid != "" && txid != claimTxid {
			claimTxid = txid
			if onClaimTxid != nil {
				onClaimTxid(txid)
			}
		}
	}

	keeper, hasKeeper := ops.(btcClaimKeeper)
	ensureKeeper := func() {
		if !hasKeeper || btcLeg == nil {
			return
		}
		if err := keeper.WatchBTCClaim(btcLeg, claimKey, fee, claimTxid, minBurial); err != nil {
			logf("registering BTC claim %s with keeper: %v", claimTxid, err)
		}
	}
	if claimTxid != "" {
		ensureKeeper()
	}

	insp, hasInsp := ops.(btcSpendInspector)
	confReader, hasConf := ops.(btcConfReader)
	if !hasInsp && !hasConf {
		// Minimal test mock with no confirmation reader.
		return claimTxid, nil
	}

	var lastReplacedTxid string
	var lastReplacedConfs int
	var legacyMissingSinceTip int64
	var legacyMissingSeen bool
	var parentAbsentSinceTip int64
	var parentAbsentSeen bool

	for {
		if err := ctx.Err(); err != nil {
			return claimTxid, fmt.Errorf("%w: BTC claim %s is not yet buried (%d confs required)", ErrXcCanceled, claimTxid, minBurial)
		}

		// Sync any txid the keeper bumped or package-submitted on a prior pass.
		if hasKeeper && btcLeg != nil && btcLeg.Funded != nil {
			if cur := keeper.CurrentBTCSpendTxID(btcLeg.Funded.TxID, btcLeg.Funded.Vout, "claim"); cur != "" {
				setClaimTxid(cur)
			}
		}

		if hasInsp && btcLeg != nil {
			st, err := insp.InspectBTCSpend(btcLeg, claimTxid)
			if err != nil {
				logf("inspecting BTC claim %s burial: %v", claimTxid, err)
				if perr := pollSleep(ctx, timing.Poll); perr != nil {
					return claimTxid, fmt.Errorf("%w: BTC claim %s is not yet buried", ErrXcCanceled, claimTxid)
				}
				continue
			}

			if !st.LegacyLockMissing {
				legacyMissingSeen = false
				legacyMissingSinceTip = 0
			}
			if !st.LockParentAbsent {
				parentAbsentSeen = false
				parentAbsentSinceTip = 0
			}

			if st.SpendConfs >= minBurial {
				return claimTxid, nil
			}
			if st.SpendConfs > 0 {
				if perr := pollSleep(ctx, timing.Poll); perr != nil {
					return claimTxid, fmt.Errorf("%w: BTC claim %s has %d/%d confs", ErrXcCanceled, claimTxid, st.SpendConfs, minBurial)
				}
				continue
			}
			if st.SpendInMempool {
				if hasKeeper {
					keeper.DriveBTCKeeper()
					if btcLeg.Funded != nil {
						if cur := keeper.CurrentBTCSpendTxID(btcLeg.Funded.TxID, btcLeg.Funded.Vout, "claim"); cur != "" {
							setClaimTxid(cur)
						}
					}
				}
				if perr := pollSleep(ctx, timing.Poll); perr != nil {
					return claimTxid, fmt.Errorf("%w: BTC claim %s is in mempool (0/%d confs)", ErrXcCanceled, claimTxid, minBurial)
				}
				continue
			}

			if st.LockReplaced {
				// If the confirmed conflicting tx still pays >= expected amount
				// to the exact same HTLC P2SH script, adopt a fresh LegLock
				// (with full raw hex, inputs, and height) and claim it instead
				// of polling the obsolete outpoint forever.
				if st.ReplacementHTLC != nil && btcLeg.Funded != nil && st.ReplacementHTLC.Amount >= btcLeg.Funded.Amount {
					logf("BTC lock %s replaced by %s:%d paying %d sats to same HTLC script; adopting and claiming",
						btcLeg.Funded.TxID, st.ReplacementHTLC.TxID, st.ReplacementHTLC.Vout, st.ReplacementHTLC.Amount)
					btcLeg = adoptReplacementHTLC(btcLeg, st)
					if onLegAdopted != nil {
						onLegAdopted(btcLeg)
					}
					claimTxid = ""
					if txid, cerr := ops.ClaimBTCLeg(btcLeg, claimKey, fee); cerr == nil && txid != "" {
						setClaimTxid(txid)
						ensureKeeper()
					}
					if perr := pollSleep(ctx, timing.Poll); perr != nil {
						return claimTxid, fmt.Errorf("%w: adopted replacement HTLC claim not yet buried", ErrXcCanceled)
					}
					continue
				}
				if onLockReplaced != nil && (st.ReplacingTxID != lastReplacedTxid || st.ReplacingConfs > lastReplacedConfs) {
					lastReplacedTxid = st.ReplacingTxID
					lastReplacedConfs = st.ReplacingConfs
					onLockReplaced(xchain.BTCLockReplacement{
						LockTxID:      btcLeg.Funded.TxID,
						LockVout:      btcLeg.Funded.Vout,
						SpendKind:     "claim",
						ReplacingTxID: st.ReplacingTxID,
						Confirmed:     st.ReplacingConfs > 0,
						Confirmations: st.ReplacingConfs,
					})
				}
				if st.ReplacingConfs >= minBurial {
					return claimTxid, fmt.Errorf("%w: BTC lock %s replaced by buried tx %s (%d confs)",
						xchain.ErrBTCLockReplaced, btcLeg.Funded.TxID, st.ReplacingTxID, st.ReplacingConfs)
				}
				if st.ReplacingConfs == 0 {
					// Mempool replacement: ensure keeper is registered at minBurial
					// and attempt a [lock, claim] package RBF counter-bid immediately.
					if hasKeeper {
						ensureKeeper()
						keeper.DriveBTCKeeper()
						if cur := keeper.CurrentBTCSpendTxID(btcLeg.Funded.TxID, btcLeg.Funded.Vout, "claim"); cur != "" {
							setClaimTxid(cur)
						}
					} else {
						if txid, cerr := ops.ClaimBTCLeg(btcLeg, claimKey, fee); cerr == nil && txid != "" {
							setClaimTxid(txid)
						}
					}
				}
				if perr := pollSleep(ctx, timing.Poll); perr != nil {
					return claimTxid, fmt.Errorf("%w: BTC lock %s replaced by unburied tx %s (%d/%d confs)",
						ErrXcCanceled, btcLeg.Funded.TxID, st.ReplacingTxID, st.ReplacingConfs, minBurial)
				}
				continue
			}

			if st.OutputSpenderTxID != "" {
				if st.OutputSpenderStatus == xchain.BTCHTLCSpendClaim {
					setClaimTxid(st.OutputSpenderTxID)
					if st.OutputSpenderConfs >= minBurial {
						return claimTxid, nil
					}
					if perr := pollSleep(ctx, timing.Poll); perr != nil {
						return claimTxid, fmt.Errorf("%w: BTC claim %s has %d/%d confs", ErrXcCanceled, claimTxid, st.OutputSpenderConfs, minBurial)
					}
					continue
				}
				if st.OutputSpenderStatus == xchain.BTCHTLCSpendRefund {
					if st.OutputSpenderConfs >= minBurial {
						return claimTxid, fmt.Errorf("%w: BTC leg %s:%d refunded in %s (%d confs)",
							errBTCLegRefunded, btcLeg.Funded.TxID, btcLeg.Funded.Vout, st.OutputSpenderTxID, st.OutputSpenderConfs)
					}
					// Unburied counterparty refund: drive keeper first; fall back to
					// direct claim retry only if keeper did not restore it to mempool.
					recovered := false
					if hasKeeper {
						ensureKeeper()
						keeper.DriveBTCKeeper()
						if cur := keeper.CurrentBTCSpendTxID(btcLeg.Funded.TxID, btcLeg.Funded.Vout, "claim"); cur != "" {
							setClaimTxid(cur)
						}
						if st2, err2 := insp.InspectBTCSpend(btcLeg, claimTxid); err2 == nil && (st2.SpendInMempool || st2.SpendConfs > 0) {
							recovered = true
						}
					}
					if !recovered {
						if txid, cerr := ops.ClaimBTCLeg(btcLeg, claimKey, fee); cerr == nil && txid != "" {
							setClaimTxid(txid)
						}
					}
					if perr := pollSleep(ctx, timing.Poll); perr != nil {
						return claimTxid, fmt.Errorf("%w: BTC leg %s has unburied refund %s", ErrXcCanceled, btcLeg.Funded.TxID, st.OutputSpenderTxID)
					}
					continue
				}
				if st.OutputSpenderConfs >= minBurial {
					return claimTxid, fmt.Errorf("BTC leg %s:%d spent by buried transaction %s (%d confs)",
						btcLeg.Funded.TxID, btcLeg.Funded.Vout, st.OutputSpenderTxID, st.OutputSpenderConfs)
				}
				if perr := pollSleep(ctx, timing.Poll); perr != nil {
					return claimTxid, fmt.Errorf("%w: BTC leg %s spent by unburied tx %s", ErrXcCanceled, btcLeg.Funded.TxID, st.OutputSpenderTxID)
				}
				continue
			}

			if st.LockOutputUnspent || st.LockInputsUnspent {
				// Claim (and possibly lock) evicted from mempool: drive keeper
				// first (which re-submits [lock, claim] at going rate); only fall
				// back to direct ClaimBTCLeg if keeper did not restore it.
				recovered := false
				if hasKeeper {
					ensureKeeper()
					keeper.DriveBTCKeeper()
					if cur := keeper.CurrentBTCSpendTxID(btcLeg.Funded.TxID, btcLeg.Funded.Vout, "claim"); cur != "" {
						setClaimTxid(cur)
					}
					if st2, err2 := insp.InspectBTCSpend(btcLeg, claimTxid); err2 == nil && (st2.SpendInMempool || st2.SpendConfs > 0) {
						recovered = true
					}
				}
				if !recovered {
					if txid, cerr := ops.ClaimBTCLeg(btcLeg, claimKey, fee); cerr == nil && txid != "" {
						setClaimTxid(txid)
					} else if cerr != nil {
						// Keep retrying while the output/inputs remain unspent:
						// the claim remains valid up to and even past T_btc
						// until a conflicting spend is buried.
						logf("btc claim recovery retrying: %v", cerr)
					}
				}
				if perr := pollSleep(ctx, timing.Poll); perr != nil {
					return claimTxid, fmt.Errorf("%w: BTC claim %s not yet buried", ErrXcCanceled, claimTxid)
				}
				continue
			}

			// Lock input's parent tx is absent without an identified confirmed
			// conflicting tx: watch for minBurial new blocks in case the parent
			// returns, then return ErrBTCLockReplaced so callers do not hang
			// forever if an ancestor was double-spent.
			if st.LockParentAbsent {
				if tip, terr := ops.BtcTip(); terr == nil {
					if !parentAbsentSeen {
						parentAbsentSeen = true
						parentAbsentSinceTip = tip
					} else if tip-parentAbsentSinceTip >= int64(minBurial) {
						return claimTxid, fmt.Errorf("%w: BTC lock %s funding parent absent for %d blocks",
							xchain.ErrBTCLockReplaced, btcLeg.Funded.TxID, tip-parentAbsentSinceTip)
					}
				}
				logf("BTC lock %s funding parent currently absent (unresolved); watching", btcLeg.Funded.TxID)
				if perr := pollSleep(ctx, timing.Poll); perr != nil {
					return claimTxid, fmt.Errorf("%w: BTC lock %s parent absent", ErrXcCanceled, btcLeg.Funded.TxID)
				}
				continue
			}

			// Legacy swap without stored lock raw hex or inputs, and lock is
			// absent from chain + mempool. Do not declare ErrBTCLockReplaced on
			// a single observation without conflicting-spend evidence: wait for
			// minBurial blocks to advance while it stays absent.
			if st.LegacyLockMissing {
				tip, terr := ops.BtcTip()
				if terr == nil {
					if !legacyMissingSeen {
						legacyMissingSeen = true
						legacyMissingSinceTip = tip
					} else if tip-legacyMissingSinceTip >= int64(minBurial) {
						return claimTxid, fmt.Errorf("%w: legacy BTC lock %s absent for %d blocks (no stored raw tx or inputs)",
							xchain.ErrBTCLockReplaced, btcLeg.Funded.TxID, tip-legacyMissingSinceTip)
					}
				}
				if perr := pollSleep(ctx, timing.Poll); perr != nil {
					return claimTxid, fmt.Errorf("%w: legacy BTC lock %s missing", ErrXcCanceled, btcLeg.Funded.TxID)
				}
				continue
			}
			return claimTxid, fmt.Errorf("%w: BTC lock %s is no longer present on chain or mempool", xchain.ErrBTCLockReplaced, btcLeg.Funded.TxID)
		}

		// Fallback when ops provides BtcConfirmations without InspectBTCSpend.
		confs, cerr := confReader.BtcConfirmations(claimTxid)
		if cerr == nil && confs >= minBurial {
			return claimTxid, nil
		}
		if (cerr == nil && confs < 0) || (cerr != nil && isMissingTxErr(cerr)) {
			logf("BTC claim %s no longer active (confs=%d, err=%v); retrying", claimTxid, confs, cerr)
			if txid, rerr := ops.ClaimBTCLeg(btcLeg, claimKey, fee); rerr == nil && txid != "" {
				setClaimTxid(txid)
			} else if rerr != nil {
				logf("BTC claim retry failed (retrying): %v", rerr)
			}
		}
		if perr := pollSleep(ctx, timing.Poll); perr != nil {
			return claimTxid, fmt.Errorf("%w: BTC claim %s is not yet buried", ErrXcCanceled, claimTxid)
		}
	}
}

// waitSEQClaimBuried waits until a broadcast Sequentia HTLC claim is confirmed
// on the active chain to at least MinSeqClaimDepth confirmations, rebroadcasting
// if evicted while the Sequentia HTLC output remains unspent. When ops does not
// implement seqClaimBurialChecker (minimal mocks), it returns immediately.
func waitSEQClaimBuried(
	ctx context.Context,
	ops XcOps,
	seqLeg *xchain.LegLock,
	claimKey *xchain.Key,
	fee uint64,
	seqLocktime uint32,
	claimTxid string,
	onClaimTxid func(string),
	timing XcTiming,
	logf func(string, ...interface{}),
) (string, error) {
	checker, ok := ops.(seqClaimBurialChecker)
	if !ok {
		return claimTxid, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timing.setDefaults()
	if logf == nil {
		logf = func(string, ...interface{}) {}
	}
	setClaimTxid := func(txid string) {
		if txid != "" && txid != claimTxid {
			claimTxid = txid
			if onClaimTxid != nil {
				onClaimTxid(txid)
			}
		}
	}

	for {
		if err := ctx.Err(); err != nil {
			return claimTxid, fmt.Errorf("%w: SEQ claim %s is not yet buried (%d confs required)", ErrXcCanceled, claimTxid, MinSeqClaimDepth)
		}
		if claimTxid != "" {
			confs, err := checker.SeqTxConfirmations(claimTxid)
			if err == nil && confs >= MinSeqClaimDepth {
				return claimTxid, nil
			}
			if err == nil && confs > 0 {
				if perr := pollSleep(ctx, timing.Poll); perr != nil {
					return claimTxid, fmt.Errorf("%w: SEQ claim %s has %d/%d confs", ErrXcCanceled, claimTxid, confs, MinSeqClaimDepth)
				}
				continue
			}
		}
		if seqLeg != nil && seqLeg.Funded != nil {
			unspent, uerr := checker.SeqOutputUnspent(seqLeg.Funded.TxID, seqLeg.Funded.Vout)
			if uerr == nil && unspent {
				if txid, cerr := ops.ClaimSEQLeg(seqLeg, claimKey, fee); cerr == nil && txid != "" {
					setClaimTxid(txid)
				} else if cerr != nil {
					logf("seq claim rebroadcast retrying: %v", cerr)
					if seqLocktime > 0 {
						if tip, terr := ops.SeqTip(); terr == nil && uint32(tip) >= seqLocktime {
							return claimTxid, fmt.Errorf("seq claim evicted and failing at/past T_seq %d: %w", seqLocktime, cerr)
						}
					}
				}
			} else if uerr == nil && !unspent {
				// Output spent on-chain or in mempool: check if it was spent by a claim carrying the secret.
				spenderTxid, secret, werr := ops.WatchSEQClaim(seqLeg)
				if werr == nil && spenderTxid != "" && len(secret) > 0 {
					setClaimTxid(spenderTxid)
					if confs, cerr := checker.SeqTxConfirmations(spenderTxid); cerr == nil && confs >= MinSeqClaimDepth {
						return spenderTxid, nil
					}
				} else if spenderTxid != "" && errors.Is(werr, xchain.ErrNoPreimage) {
					// Decoded cleanly and carries no matching preimage (counterparty refund after T_seq).
					if confs, cerr := checker.SeqTxConfirmations(spenderTxid); cerr == nil && confs >= MinSeqClaimDepth {
						return claimTxid, fmt.Errorf("%w: seq HTLC %s:%d spent in buried tx %s (%d confs)",
							errSEQLegLost, seqLeg.Funded.TxID, seqLeg.Funded.Vout, spenderTxid, confs)
					}
				} else if werr != nil {
					logf("watch seq claim %s transient error (retrying): %v", spenderTxid, werr)
					if seqLocktime > 0 {
						if tip, terr := ops.SeqTip(); terr == nil && uint32(tip) >= seqLocktime+uint32(MinSeqClaimDepth) {
							return claimTxid, fmt.Errorf("%w: seq HTLC %s:%d absent/unspendable past T_seq %d (%v)",
								errSEQLegLost, seqLeg.Funded.TxID, seqLeg.Funded.Vout, seqLocktime, werr)
						}
					}
				} else if spenderTxid == "" && seqLocktime > 0 {
					if tip, terr := ops.SeqTip(); terr == nil && uint32(tip) >= seqLocktime+uint32(MinSeqClaimDepth) {
						return claimTxid, fmt.Errorf("%w: seq HTLC %s:%d absent past T_seq %d",
							errSEQLegLost, seqLeg.Funded.TxID, seqLeg.Funded.Vout, seqLocktime)
					}
				}
			}
		}
		if perr := pollSleep(ctx, timing.Poll); perr != nil {
			return claimTxid, fmt.Errorf("%w: SEQ claim %s is not yet buried", ErrXcCanceled, claimTxid)
		}
	}
}

// waitSubmarineSEQClaimBuried waits until a submarine Sequentia HTLC claim is
// confirmed on the active chain to at least MinSeqClaimDepth confirmations,
// rebroadcasting if evicted while the HTLC output remains unspent.
func waitSubmarineSEQClaimBuried(
	ctx context.Context,
	ops seqSubBurialOps,
	seqLeg *xchain.LegLock,
	claimKey *xchain.Key,
	fee uint64,
	seqLocktime uint32,
	claimTxid string,
	onClaimTxid func(string),
	timing XcTiming,
	logf func(string, ...interface{}),
) (string, error) {
	if ops == nil {
		return claimTxid, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timing.setDefaults()
	if logf == nil {
		logf = func(string, ...interface{}) {}
	}
	setClaimTxid := func(txid string) {
		if txid != "" && txid != claimTxid {
			claimTxid = txid
			if onClaimTxid != nil {
				onClaimTxid(txid)
			}
		}
	}
	for {
		if err := ctx.Err(); err != nil {
			return claimTxid, fmt.Errorf("%w: submarine SEQ claim %s is not yet buried (%d confs required)", ErrXcCanceled, claimTxid, MinSeqClaimDepth)
		}
		if claimTxid != "" {
			confs, err := ops.SeqTxConfirmations(claimTxid)
			if err == nil && confs >= MinSeqClaimDepth {
				return claimTxid, nil
			}
			if err == nil && confs > 0 {
				if perr := pollSleep(ctx, timing.Poll); perr != nil {
					return claimTxid, fmt.Errorf("%w: submarine SEQ claim %s has %d/%d confs", ErrXcCanceled, claimTxid, confs, MinSeqClaimDepth)
				}
				continue
			}
		}
		if seqLeg != nil && seqLeg.Funded != nil {
			unspent, uerr := ops.SeqOutputUnspent(seqLeg.Funded.TxID, seqLeg.Funded.Vout)
			if uerr == nil && unspent && claimKey != nil {
				if txid, cerr := ops.ClaimSEQLeg(seqLeg, claimKey, fee); cerr == nil && txid != "" {
					setClaimTxid(txid)
				} else if cerr != nil {
					logf("submarine seq claim rebroadcast retrying: %v", cerr)
					if seqLocktime > 0 {
						if tip, terr := ops.SeqTip(); terr == nil && uint32(tip) >= seqLocktime {
							return claimTxid, fmt.Errorf("submarine seq claim evicted and failing at/past T_seq %d: %w", seqLocktime, cerr)
						}
					}
				}
			} else if uerr == nil && !unspent {
				spenderTxid, secret, werr := ops.WatchSEQClaim(seqLeg)
				if werr == nil && spenderTxid != "" && len(secret) > 0 {
					setClaimTxid(spenderTxid)
					if confs, cerr := ops.SeqTxConfirmations(spenderTxid); cerr == nil && confs >= MinSeqClaimDepth {
						return spenderTxid, nil
					}
				} else if spenderTxid != "" && errors.Is(werr, xchain.ErrNoPreimage) {
					if confs, cerr := ops.SeqTxConfirmations(spenderTxid); cerr == nil && confs >= MinSeqClaimDepth {
						return claimTxid, fmt.Errorf("%w: submarine seq HTLC %s:%d spent in buried tx %s (%d confs)",
							errSEQLegLost, seqLeg.Funded.TxID, seqLeg.Funded.Vout, spenderTxid, confs)
					}
				} else if seqLocktime > 0 {
					if tip, terr := ops.SeqTip(); terr == nil && uint32(tip) >= seqLocktime+uint32(MinSeqClaimDepth) {
						return claimTxid, fmt.Errorf("%w: submarine seq HTLC %s:%d absent past T_seq %d",
							errSEQLegLost, seqLeg.Funded.TxID, seqLeg.Funded.Vout, seqLocktime)
					}
				}
			}
		}
		if perr := pollSleep(ctx, timing.Poll); perr != nil {
			return claimTxid, fmt.Errorf("%w: submarine SEQ claim %s is not yet buried", ErrXcCanceled, claimTxid)
		}
	}
}

// isErrBTCLockLost reports whether err indicates the BTC leg can no longer be
// claimed (either its lock was replaced by a buried conflicting spend or its
// output was spent by a buried counterparty refund).
func isErrBTCLockLost(err error) bool {
	return errors.Is(err, xchain.ErrBTCLockReplaced) || errors.Is(err, errBTCLegRefunded)
}

// inspectSeqClaimAsBTCSpend adapts a Sequentia-chain HTLC claim (mixed
// same-chain sub-asset rails) to BTCSpendState so waitBTCClaimBuried can wait
// for active-chain burial, detect eviction, and classify rediscovered spends
// on the Sequentia chain.
func inspectSeqClaimAsBTCSpend(seq *xchain.Chain, swap *xchain.Swap, leg *xchain.LegLock, spendTxid string) (*xchain.BTCSpendState, error) {
	if seq == nil || leg == nil || leg.Funded == nil {
		return nil, fmt.Errorf("inspect seq claim: missing chain or leg")
	}
	st := &xchain.BTCSpendState{SpendTxID: spendTxid}
	if spendTxid != "" {
		if confs, cerr := seq.TxActiveConfirmations(spendTxid); cerr == nil && confs > 0 {
			st.SpendConfs = confs
			return st, nil
		}
		if mp, merr := seq.InMempool(spendTxid); merr == nil && mp {
			st.SpendInMempool = true
			return st, nil
		}
	}
	unspent, err := seq.OutputUnspent(leg.Funded.TxID, leg.Funded.Vout)
	if err != nil {
		return nil, err
	}
	if unspent {
		st.LockOutputUnspent = true
		return st, nil
	}
	info, serr := seq.SpenderInfo(leg.Funded.TxID, leg.Funded.Vout)
	if serr != nil {
		return nil, serr
	}
	if info != nil && info.TxID != "" {
		spender := info.TxID
		st.OutputSpenderTxID = spender
		if strings.EqualFold(spender, spendTxid) {
			st.OutputSpenderStatus = xchain.BTCHTLCSpendClaim
		} else if swap != nil {
			if _, secret, werr := swap.WatchSEQClaim(leg); werr == nil && len(secret) > 0 {
				st.OutputSpenderStatus = xchain.BTCHTLCSpendClaim
			} else if errors.Is(werr, xchain.ErrNoPreimage) {
				st.OutputSpenderStatus = xchain.BTCHTLCSpendRefund
			}
		}
		if confs, cerr := seq.TxActiveConfirmationsInBlock(spender, info.BlockHash); cerr == nil && confs > 0 {
			st.OutputSpenderConfs = confs
		}
	}
	return st, nil
}
