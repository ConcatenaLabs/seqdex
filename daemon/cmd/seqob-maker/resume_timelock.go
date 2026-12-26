package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/client"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

// resumeTimelockSession recovers the three directions whose only recovery is a
// timelock refund or a claim with a persisted preimage:
//
//   - "submarine-reverse": the maker locked the asset for a taker that never paid.
//     After T_seq the asset is refunded with the identity-derived key.
//   - "subasset-sell":     the maker locked BTC (or the quote asset) for a taker that
//     never paid the asset hold. After T_btc the leg is refunded.
//   - "subasset":          the maker paid the asset over Lightning and learned P but
//     died before claiming the taker's on-chain leg. Claimed with P and the
//     identity-derived claim key at any time before T_btc.
//
// Each pass is idempotent: a leg already spent is recorded as terminal, a timelock
// not yet reached is reported and left for the next pass (every maker start runs
// this), and nothing is broadcast twice (the engine's spend cache re-sends the same
// transaction).
func resumeTimelockSession(st *xmakerSessionState, btcChain *xchain.BitcoinChain, seqChain *xchain.Chain, spendFee uint64, dir, name string) {
	switch st.Direction {
	case "submarine-reverse":
		resumeSubmarineReverseRefund(st, seqChain, spendFee, dir, name)
	case "subasset-sell":
		resumeSubAssetSellRefund(st, btcChain, seqChain, spendFee, dir, name)
	case "subasset":
		resumeSubAssetClaim(st, btcChain, seqChain, spendFee, dir, name)
	}
}

func legFromState(txid string, vout uint32, amount uint64, asset, scriptHex string, locktime uint32, rawHex string, lockHeight int64) (*xchain.LegLock, error) {
	script, err := hex.DecodeString(scriptHex)
	if err != nil || len(script) == 0 {
		return nil, fmt.Errorf("bad leg script hex")
	}
	leg := &xchain.LegLock{
		Script:     script,
		Locktime:   locktime,
		Funded:     &xchain.FundedHTLC{TxID: txid, Vout: vout, Amount: amount, AssetID: asset},
		RawHex:     rawHex,
		LockHeight: lockHeight,
	}
	if rawHex != "" {
		if ins, ierr := xchain.TxInputsFromRawHex(rawHex); ierr == nil {
			leg.Inputs = ins
		}
	}
	return leg, nil
}

func seqTxActiveBuried(seqChain *xchain.Chain, txid string, minDepth int) (bool, int) {
	if seqChain == nil || txid == "" {
		return false, 0
	}
	confs, err := seqChain.TxActiveConfirmations(txid)
	if err != nil {
		return false, 0
	}
	return confs >= minDepth, confs
}

func resumeSubmarineReverseRefund(st *xmakerSessionState, seqChain *xchain.Chain, spendFee uint64, dir, name string) {
	if st.SeqLegTxid == "" || st.SeqLegScriptHex == "" || st.SeqRefundPrivHex == "" {
		fmt.Printf("%s: reverse submarine session with no locked asset leg / refund key; nothing to recover\n", name)
		return
	}
	if st.SeqRefundTx != "" {
		if buried, confs := seqTxActiveBuried(seqChain, st.SeqRefundTx, client.MinSeqClaimDepth); buried {
			fmt.Printf("%s: asset refund %s buried (%d confs); marking terminal\n", name, st.SeqRefundTx, confs)
			st.RefundBuried = true
			writeSessionState(dir, st.SessionID, st)
			return
		} else if confs > 0 {
			fmt.Printf("%s: asset refund %s has %d/%d confs; waiting for burial\n", name, st.SeqRefundTx, confs, client.MinSeqClaimDepth)
			return
		}
		if mp, merr := seqChain.InMempool(st.SeqRefundTx); merr == nil && mp {
			fmt.Printf("%s: asset refund %s still in mempool; waiting for %d confs\n", name, st.SeqRefundTx, client.MinSeqClaimDepth)
			return
		}
	}
	unspent, err := seqChain.OutputUnspent(st.SeqLegTxid, st.SeqLegVout)
	if err != nil {
		fmt.Printf("%s: gettxout: %v\n", name, err)
		return
	}
	if !unspent {
		// Verify an actual buried spender before marking terminal: gettxout
		// returns null for mempool spends and for evicted funding txs alike.
		spender, serr := seqChain.SpenderOf(st.SeqLegTxid, st.SeqLegVout)
		if serr != nil {
			fmt.Printf("%s: check spender of %s:%d: %v\n", name, st.SeqLegTxid, st.SeqLegVout, serr)
			return
		}
		if spender == "" {
			fmt.Printf("%s: asset leg %s:%d is absent from UTXO set with no verified spender (possible mempool/eviction); keeping pending\n", name, st.SeqLegTxid, st.SeqLegVout)
			return
		}
		if buried, confs := seqTxActiveBuried(seqChain, spender, client.MinSeqClaimDepth); buried {
			// Distinguish taker claim (carries preimage) from our refund before
			// choosing Settled vs RefundBuried.
			hashH, _ := hex.DecodeString(st.HashHex)
			if len(hashH) == 32 {
				if sec, eerr := seqChain.ExtractPreimage(spender, hashH); eerr == nil && len(sec) > 0 {
					st.Settled = true
				} else {
					st.RefundBuried = true
				}
			} else {
				st.RefundBuried = true
			}
			fmt.Printf("%s: asset leg %s:%d spent by buried tx %s (%d confs); marking terminal (settled=%v refund_buried=%v)\n",
				name, st.SeqLegTxid, st.SeqLegVout, spender, confs, st.Settled, st.RefundBuried)
			writeSessionState(dir, st.SessionID, st)
			return
		} else {
			fmt.Printf("%s: asset leg %s:%d spent by unburied tx %s (%d/%d confs); waiting for burial\n", name, st.SeqLegTxid, st.SeqLegVout, spender, confs, client.MinSeqClaimDepth)
			return
		}
	}
	tip, err := seqChain.BlockCount()
	if err != nil {
		fmt.Printf("%s: seq tip: %v\n", name, err)
		return
	}
	if int64(st.SeqLocktime) > tip {
		fmt.Printf("%s: asset leg refundable at T_seq=%d (tip %d); waiting for a later pass\n", name, st.SeqLocktime, tip)
		return
	}
	keyBytes, err := hex.DecodeString(st.SeqRefundPrivHex)
	if err != nil || len(keyBytes) != 32 {
		fmt.Printf("%s: bad refund key hex\n", name)
		return
	}
	leg, err := legFromState(st.SeqLegTxid, st.SeqLegVout, st.SeqLegAmount, st.SeqLegAsset, st.SeqLegScriptHex, st.SeqLocktime, "", 0)
	if err != nil {
		fmt.Printf("%s: %v\n", name, err)
		return
	}
	hashH, _ := hex.DecodeString(st.HashHex)
	sub := xchain.NewSubmarineSwap(seqChain, nil, xchain.NewHashLockFromHash(hashH))
	raw, err := sub.RefundReverseSEQ(leg, xchain.KeyFromBytes(keyBytes), st.SeqLocktime, xcSafeFeeAtoms(spendFee, leg.Funded.Amount))
	if err != nil {
		fmt.Printf("%s: build asset refund: %v\n", name, err)
		return
	}
	txid, err := seqChain.Broadcast(raw)
	if err != nil {
		fmt.Printf("%s: broadcast asset refund: %v\n", name, err)
		return
	}
	st.SeqRefundTx = txid
	writeSessionState(dir, st.SessionID, st)
	fmt.Printf("%s: ASSET LEG REFUNDED in %s (T_seq=%d passed, taker never paid)\n", name, txid, st.SeqLocktime)
}

// onchainSwapFor builds the on-chain-leg swap for a sub-asset rail from the
// persisted backend name, binding it to the session's H.
func onchainSwapFor(backend string, hashH []byte, btcChain *xchain.BitcoinChain, seqChain *xchain.Chain) (*xchain.Swap, func() (int64, error), error) {
	lock := xchain.NewHashLockFromHash(hashH)
	switch {
	case backend == "" || backend == "bitcoin":
		if btcChain == nil {
			return nil, nil, fmt.Errorf("no bitcoind configured (-btc-rpc) for the BTC leg")
		}
		return xchain.NewSwapBitcoin(btcChain, nil, lock), btcChain.BlockCount, nil
	case strings.HasPrefix(backend, "seq:"):
		if seqChain == nil {
			return nil, nil, fmt.Errorf("no Sequentia node configured (-xseq-rpc) for the quote-asset leg")
		}
		return xchain.NewSwapAsset(seqChain, strings.TrimPrefix(backend, "seq:"), lock), seqChain.BlockCount, nil
	}
	return nil, nil, fmt.Errorf("unknown on-chain backend %q", backend)
}

func resumeSubAssetSellRefund(st *xmakerSessionState, btcChain *xchain.BitcoinChain, seqChain *xchain.Chain, spendFee uint64, dir, name string) {
	if st.BtcLegTxid == "" || st.BtcLegScriptHex == "" || st.BtcRefundPrivHex == "" {
		fmt.Printf("%s: sub-asset SELL session with no funded on-chain leg / refund key; nothing to recover\n", name)
		return
	}
	hashH, _ := hex.DecodeString(st.HashHex)
	swap, tipFn, err := onchainSwapFor(st.BtcLegBackend, hashH, btcChain, seqChain)
	if err != nil {
		fmt.Printf("%s: %v\n", name, err)
		return
	}
	tip, err := tipFn()
	if err != nil {
		fmt.Printf("%s: on-chain tip: %v\n", name, err)
		return
	}
	if int64(st.BtcLocktime) > tip {
		fmt.Printf("%s: on-chain leg refundable at T_btc=%d (tip %d); waiting for a later pass\n", name, st.BtcLocktime, tip)
		return
	}
	keyBytes, err := hex.DecodeString(st.BtcRefundPrivHex)
	if err != nil || len(keyBytes) != 32 {
		fmt.Printf("%s: bad refund key hex\n", name)
		return
	}
	leg, err := legFromState(st.BtcLegTxid, st.BtcLegVout, st.BtcLegAmount, "", st.BtcLegScriptHex, st.BtcLocktime, st.BtcLegRawHex, st.BtcLegHeight)
	if err != nil {
		fmt.Printf("%s: %v\n", name, err)
		return
	}
	isBTC := st.BtcLegBackend == "" || st.BtcLegBackend == "bitcoin"
	minBurial := client.MinSeqClaimDepth
	if isBTC {
		minBurial = client.MinBTCLegDepth
		if st.MinBTCConf > minBurial {
			minBurial = st.MinBTCConf
		}
	}
	if isBTC && btcChain != nil {
		insp, ierr := btcChain.InspectBTCSpend(leg, st.BtcRefundTx)
		if ierr != nil {
			fmt.Printf("%s: inspect on-chain leg %s:%d: %v\n", name, leg.Funded.TxID, leg.Funded.Vout, ierr)
			return
		}
		if insp.SpendConfs >= minBurial {
			fmt.Printf("%s: on-chain refund %s buried (%d confs); marking terminal\n", name, st.BtcRefundTx, insp.SpendConfs)
			st.RefundBuried = true
			writeSessionState(dir, st.SessionID, st)
			return
		}
		if insp.SpendConfs > 0 || insp.SpendInMempool {
			if st.BtcRefundTx != "" {
				_ = swap.WatchBTCRefund(leg, xchain.KeyFromBytes(keyBytes), st.BtcLocktime, xcSafeFeeAtoms(spendFee, leg.Funded.Amount), st.BtcRefundTx, minBurial)
				swap.DriveBTCKeeper()
				if cur := swap.CurrentBTCSpendTxID(leg.Funded.TxID, leg.Funded.Vout, "refund"); cur != "" && cur != st.BtcRefundTx {
					st.BtcRefundTx = cur
					writeSessionState(dir, st.SessionID, st)
				}
			}
			fmt.Printf("%s: on-chain refund %s not yet buried (%d/%d confs, mempool=%v); keeping pending\n", name, st.BtcRefundTx, insp.SpendConfs, minBurial, insp.SpendInMempool)
			return
		}
		if insp.OutputSpenderTxID != "" {
			if insp.OutputSpenderConfs >= minBurial {
				if insp.OutputSpenderStatus == xchain.BTCHTLCSpendClaim {
					st.Settled = true
				} else {
					st.RefundBuried = true
				}
				fmt.Printf("%s: on-chain leg spent by buried tx %s (%d confs); marking terminal (settled=%v refund_buried=%v)\n",
					name, insp.OutputSpenderTxID, insp.OutputSpenderConfs, st.Settled, st.RefundBuried)
				writeSessionState(dir, st.SessionID, st)
				return
			}
			fmt.Printf("%s: on-chain leg spent by unburied tx %s (%d/%d confs); keeping pending\n", name, insp.OutputSpenderTxID, insp.OutputSpenderConfs, minBurial)
			return
		}
		if insp.LockReplaced {
			if insp.ReplacingConfs >= minBurial {
				fmt.Printf("%s: on-chain lock %s replaced by buried tx %s (%d confs); keeping pending/manual review\n", name, leg.Funded.TxID, insp.ReplacingTxID, insp.ReplacingConfs)
			} else {
				fmt.Printf("%s: on-chain lock %s replaced by unburied tx %s (%d confs); keeping pending\n", name, leg.Funded.TxID, insp.ReplacingTxID, insp.ReplacingConfs)
			}
			return
		}
	} else if !isBTC && seqChain != nil {
		if st.BtcRefundTx != "" {
			if buried, confs := seqTxActiveBuried(seqChain, st.BtcRefundTx, minBurial); buried {
				fmt.Printf("%s: on-chain refund %s buried (%d confs); marking terminal\n", name, st.BtcRefundTx, confs)
				st.RefundBuried = true
				writeSessionState(dir, st.SessionID, st)
				return
			} else if confs > 0 {
				fmt.Printf("%s: on-chain refund %s has %d/%d confs; waiting for burial\n", name, st.BtcRefundTx, confs, minBurial)
				return
			}
			if mp, merr := seqChain.InMempool(st.BtcRefundTx); merr == nil && mp {
				fmt.Printf("%s: on-chain refund %s in mempool; waiting for %d confs\n", name, st.BtcRefundTx, minBurial)
				return
			}
		}
		if unspent, uerr := seqChain.OutputUnspent(leg.Funded.TxID, leg.Funded.Vout); uerr == nil && !unspent {
			if info, serr := seqChain.SpenderInfo(leg.Funded.TxID, leg.Funded.Vout); serr == nil && info != nil && info.TxID != "" {
				spender := info.TxID
				if confs, cerr := seqChain.TxActiveConfirmationsInBlock(spender, info.BlockHash); cerr == nil && confs >= minBurial {
					if len(hashH) == 32 {
						if sec, eerr := seqChain.ExtractPreimageInBlock(spender, info.BlockHash, hashH); eerr == nil && len(sec) > 0 {
							st.Settled = true
						} else {
							st.RefundBuried = true
						}
					} else {
						st.RefundBuried = true
					}
					fmt.Printf("%s: on-chain leg spent by buried tx %s (%d confs); marking terminal (settled=%v refund_buried=%v)\n",
						name, spender, confs, st.Settled, st.RefundBuried)
					writeSessionState(dir, st.SessionID, st)
					return
				}
				fmt.Printf("%s: on-chain leg spent by unburied tx %s; waiting for burial\n", name, spender)
				return
			}
			fmt.Printf("%s: on-chain leg %s:%d absent from UTXO set with no verified spender; keeping pending\n", name, leg.Funded.TxID, leg.Funded.Vout)
			return
		}
	}
	txid, err := swap.RefundBTCLeg(leg, xchain.KeyFromBytes(keyBytes), st.BtcLocktime, xcSafeFeeAtoms(spendFee, leg.Funded.Amount))
	if err != nil {
		fmt.Printf("%s: refund on-chain leg: %v\n", name, err)
		return
	}
	st.BtcRefundTx = txid
	if isBTC && btcChain != nil {
		_ = swap.WatchBTCRefund(leg, xchain.KeyFromBytes(keyBytes), st.BtcLocktime, xcSafeFeeAtoms(spendFee, leg.Funded.Amount), txid, minBurial)
	}
	writeSessionState(dir, st.SessionID, st)
	fmt.Printf("%s: ON-CHAIN LEG REFUND broadcast in %s (T_btc=%d passed; waiting for %d confs)\n", name, txid, st.BtcLocktime, minBurial)
}

func resumeSubAssetClaim(st *xmakerSessionState, btcChain *xchain.BitcoinChain, seqChain *xchain.Chain, spendFee uint64, dir, name string) {
	if st.SecretHex == "" || st.BtcLegTxid == "" || st.BtcLegScriptHex == "" {
		fmt.Printf("%s: sub-asset BUY session without P / leg; nothing claimable\n", name)
		return
	}
	secret, err := hex.DecodeString(st.SecretHex)
	if err != nil || len(secret) != xchain.PreimageLen {
		fmt.Printf("%s: bad persisted preimage\n", name)
		return
	}
	hashH, _ := hex.DecodeString(st.HashHex)
	swap, tipFn, err := onchainSwapFor(st.BtcLegBackend, hashH, btcChain, seqChain)
	if err != nil {
		fmt.Printf("%s: %v\n", name, err)
		return
	}
	if err := swap.InjectSecret(secret); err != nil {
		fmt.Printf("%s: %v\n", name, err)
		return
	}
	leg, err := legFromState(st.BtcLegTxid, st.BtcLegVout, st.BtcLegAmount, "", st.BtcLegScriptHex, st.BtcLocktime, st.BtcLegRawHex, st.BtcLegHeight)
	if err != nil {
		fmt.Printf("%s: %v\n", name, err)
		return
	}
	claimKey := resumeIdentityKey()
	if claimKey == nil {
		fmt.Printf("%s: the sub-asset BUY claim key is the maker identity key; pass -maker-priv to -resume\n", name)
		return
	}
	isBTC := st.BtcLegBackend == "" || st.BtcLegBackend == "bitcoin"
	minBurial := client.MinSeqClaimDepth
	if isBTC {
		minBurial = client.MinBTCLegDepth
		if st.MinBTCConf > minBurial {
			minBurial = st.MinBTCConf
		}
	}
	claimFee := xcSafeFeeAtoms(spendFee, leg.Funded.Amount)
	if isBTC && btcChain != nil {
		liveOps := &client.LiveSubAssetMakerOps{Swap: swap, BTC: btcChain}
		_ = swap.WatchBTCClaim(leg, claimKey, claimFee, st.BtcClaimTxid, minBurial)
		if st.BtcClaimTxid == "" {
			if tip, err := tipFn(); err == nil && int64(st.BtcLocktime) <= tip {
				fmt.Printf("%s: WARNING: T_btc=%d already reachable at tip %d; claiming anyway (first spend wins against the taker's refund)\n", name, st.BtcLocktime, tip)
			}
			if txid, cerr := swap.ClaimBTCLeg(leg, claimKey, claimFee); cerr == nil && txid != "" {
				st.BtcClaimTxid = txid
				writeSessionState(dir, st.SessionID, st)
				fmt.Printf("%s: ON-CHAIN LEG CLAIM broadcast in %s; waiting for %d confirmations before settling\n", name, txid, minBurial)
			} else if cerr != nil {
				fmt.Printf("%s: initial BTC claim attempt (%v); entering burial/recovery watch\n", name, cerr)
			}
		}
		finalTxid, berr := client.WaitBTCClaimBuried(
			context.Background(),
			liveOps,
			leg,
			claimKey,
			claimFee,
			st.BtcLocktime,
			minBurial,
			st.BtcClaimTxid,
			func(updated string) {
				st.BtcClaimTxid = updated
				writeSessionState(dir, st.SessionID, st)
			},
			func(adopted *xchain.LegLock) {
				if adopted != nil && adopted.Funded != nil {
					leg = adopted
					st.BtcLegTxid = adopted.Funded.TxID
					st.BtcLegVout = adopted.Funded.Vout
					st.BtcLegAmount = adopted.Funded.Amount
					st.BtcLegRawHex = adopted.RawHex
					st.BtcLegHeight = adopted.LockHeight
					st.BtcClaimTxid = ""
					writeSessionState(dir, st.SessionID, st)
				}
			},
			func(ev xchain.BTCLockReplacement) {
				fmt.Printf("%s: BTC lock %s replaced by %s (confirmed=%v, confs=%d)\n", name, ev.LockTxID, ev.ReplacingTxID, ev.Confirmed, ev.Confirmations)
			},
			client.XcTiming{},
			func(f string, a ...interface{}) { fmt.Printf("%s: "+f+"\n", append([]interface{}{name}, a...)...) },
		)
		if berr != nil {
			fmt.Printf("%s: BTC claim %s not settled: %v\n", name, finalTxid, berr)
			return
		}
		st.BtcClaimTxid = finalTxid
		st.Settled = true
		writeSessionState(dir, st.SessionID, st)
		fmt.Printf("%s: ON-CHAIN LEG CLAIM %s BURIED (%d confs); marked settled\n", name, finalTxid, minBurial)
		return
	} else if !isBTC && seqChain != nil && st.BtcClaimTxid != "" {
		if buried, confs := seqTxActiveBuried(seqChain, st.BtcClaimTxid, minBurial); buried {
			st.Settled = true
			writeSessionState(dir, st.SessionID, st)
			fmt.Printf("%s: ON-CHAIN LEG CLAIM %s BURIED (%d confs); marked settled\n", name, st.BtcClaimTxid, confs)
			return
		} else if confs > 0 {
			fmt.Printf("%s: claim %s has %d/%d confs; waiting for burial\n", name, st.BtcClaimTxid, confs, minBurial)
			return
		}
		if mp, merr := seqChain.InMempool(st.BtcClaimTxid); merr == nil && mp {
			fmt.Printf("%s: claim %s still in mempool; waiting for %d confs\n", name, st.BtcClaimTxid, minBurial)
			return
		}
	}
	if tip, err := tipFn(); err == nil && int64(st.BtcLocktime) <= tip {
		fmt.Printf("%s: WARNING: T_btc=%d already reachable at tip %d; claiming anyway (first spend wins against the taker's refund)\n", name, st.BtcLocktime, tip)
	}
	txid, err := swap.ClaimBTCLeg(leg, claimKey, claimFee)
	if err != nil {
		fmt.Printf("%s: claim on-chain leg with P: %v\n", name, err)
		return
	}
	st.BtcClaimTxid = txid
	if isBTC && btcChain != nil {
		if insp, ierr := btcChain.InspectBTCSpend(leg, txid); ierr == nil && insp.SpendConfs >= minBurial {
			st.Settled = true
		}
	} else if !isBTC && seqChain != nil {
		if buried, _ := seqTxActiveBuried(seqChain, txid, minBurial); buried {
			st.Settled = true
		}
	}
	writeSessionState(dir, st.SessionID, st)
	if st.Settled {
		fmt.Printf("%s: ON-CHAIN LEG CLAIMED and buried in %s with the persisted preimage\n", name, txid)
	} else {
		fmt.Printf("%s: ON-CHAIN LEG CLAIM broadcast in %s; waiting for %d confirmations before settling\n", name, txid, minBurial)
	}
}

// xcSafeFeeAtoms clamps a flat fee target to half the leg so the spend output stays
// positive (the engine's per-asset sizing applies on top where a chain is wired).
func xcSafeFeeAtoms(target, amount uint64) uint64 {
	if target == 0 {
		target = 1000
	}
	if max := amount / 2; target > max {
		return max
	}
	return target
}
