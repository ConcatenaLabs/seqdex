package client

// Resuming a restricted asset-for-asset (DvP) trade from its saved state
// (RestrictedDvPState): what a maker still owes after its process stopped or
// returned ErrDvPPending while awaiting finality. Nothing here needs the
// counterparty or the relay; every pass reads the chain and returns promptly
// without blocking so one pending lift never starves others.
//
// Paying maker (role == "buyer"):
//   - trade confirmed and final (certified + MinAnchorDepth): unlocks any
//     remaining paying coins and marks Settled.
//   - trade confirmed but not final, or in the mempool: persists Seen=true and
//     stays pending with unspent paying coins persistently locked.
//   - trade absent from chain and mempool, respend already recorded: checks
//     respend finality (including on txindex=0 nodes via wallet/input scan).
//     Abandons the trade, unlocks remaining paying coins, and marks Ended only
//     once the respend is final; if the respend was evicted, abandons it in
//     the wallet before clearing and retrying.
//   - trade absent and a conflicting spend of ANY input is final: abandons the
//     trade, unlocks remaining paying coins, and marks Ended.
//   - trade absent and at least one paying coin is still unspent past
//     WaitDeadline (even if a counterparty input has a non-final conflict):
//     abandons the trade, restores persistent locks on unspent paying coins,
//     persists RespendTxid + RespendInputs BEFORE broadcasting the respend, and
//     stays pending until the respend reaches finality.
//
// Selling maker (role == "seller"):
//   - trade confirmed and final: marks Settled.
//   - trade absent with a final conflicting spend of an input: marks Ended.
//   - otherwise: stays pending (a signature expiry stops the policy server
//     from co-signing a new request, but does not invalidate a trade already
//     broadcast before the process restarted).

import (
	"errors"
	"fmt"
	"strings"

	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

type dvpInputScan struct {
	finalConflict    *xchain.SpendInfo
	nonFinalConflict *xchain.SpendInfo
	payingConflict   *xchain.SpendInfo
	anyUnspent       bool
	anyPayingUnspent bool
	scanMissErr      error
}

func coinKeySet(cs []restricted.Coin) map[string]bool {
	m := make(map[string]bool, len(cs))
	for _, c := range cs {
		if c.Txid != "" {
			m[restricted.OutpointKey(c.Txid, c.Vout)] = true
		}
	}
	return m
}

// relockUnspentCoins re-applies persistent wallet locks to any still-unspent
// coins in cs. Sequentia Core erases a coin's persistent lock when a wallet
// transaction spends it, so re-locking after eviction/abandonment ensures no
// unspent paying coin becomes selectable before finality.
func relockUnspentCoins(node *restricted.Node, cs []restricted.Coin) error {
	if node == nil || node.Chain == nil || len(cs) == 0 {
		return nil
	}
	var unspent []restricted.Coin
	for _, c := range cs {
		if c.Txid == "" {
			continue
		}
		live, err := node.CoinAt(c.Txid, c.Vout)
		if err != nil {
			return err
		}
		if live != nil {
			unspent = append(unspent, *live)
		}
	}
	if len(unspent) == 0 {
		return nil
	}
	return node.Lock(unspent)
}

// ResumeRestrictedDvP runs one non-blocking reconciliation pass on a persisted
// restricted DvP lift. It returns the updated state and nil error once the
// trade is terminally settled or ended; otherwise it returns a pending error
// (wrapping ErrDvPPending where appropriate) so the caller retries on the next
// resume invocation.
func ResumeRestrictedDvP(d *RestrictedDvP, st *RestrictedDvPState) (*RestrictedDvPState, error) {
	if st == nil {
		return nil, errors.New("resume dvp: state is nil")
	}
	if !st.Pending() {
		return st, nil
	}
	if d == nil || d.Party == nil || d.Party.Node == nil || d.Party.Node.Chain == nil {
		return st, errors.New("resume dvp: incomplete node params")
	}
	if st.Txid == "" {
		return st, errors.New("resume dvp: state missing txid")
	}
	node := d.Party.Node
	activeWallet, activeKnown, werr := node.EffectiveWalletName()
	if werr != nil {
		return st, fmt.Errorf("%w: verifying active RPC wallet for trade %s: %v", ErrDvPPending, st.Txid, werr)
	}
	if !activeKnown && d.WalletName != "" {
		activeWallet, activeKnown = d.WalletName, true
	}
	if st.WalletKnown || st.WalletName != "" {
		if !activeKnown {
			if st.WalletName != "" {
				return st, fmt.Errorf("resume dvp: state belongs to wallet %q, but active wallet identity is unknown", st.WalletName)
			}
		} else if st.WalletName != activeWallet {
			return st, fmt.Errorf("resume dvp: state belongs to wallet %q, not %q", st.WalletName, activeWallet)
		}
	}
	if st.Role == "buyer" && len(st.Inputs) > 0 && len(st.PayingCoins) > 0 {
		inSet := make(map[string]bool, len(st.Inputs))
		for _, in := range st.Inputs {
			inSet[restricted.OutpointKey(in.Txid, in.Vout)] = true
		}
		for _, c := range st.PayingCoins {
			if !inSet[restricted.OutpointKey(c.Txid, c.Vout)] {
				return st, fmt.Errorf("resume dvp: paying coin %s:%d is not listed in trade inputs", c.Txid, c.Vout)
			}
		}
	}
	depth := d.MinAnchorDepth
	if st.MinAnchorDepth > depth {
		depth = st.MinAnchorDepth
	}
	if depth < DefaultDvPAnchorDepth {
		depth = DefaultDvPAnchorDepth
	}
	rfa := d.RfaPerVb
	if rfa == 0 {
		rfa = st.RfaPerVb
	}
	if rfa == 0 {
		rfa = restricted.DefaultRefundRfaPerVb
	}
	feeAsset := d.FeeAsset
	if feeAsset == "" {
		feeAsset = st.FeeAsset
	}

	markSeen := func() {
		if !st.Seen {
			st.Seen = true
			if perr := d.persist(st); perr != nil {
				d.logf("resume dvp %s: warning: persisting seen flag: %v", st.Txid, perr)
			}
		}
	}
	markSettled := func() (*RestrictedDvPState, error) {
		if len(st.PayingCoins) > 0 {
			if uerr := node.UnlockEach(st.PayingCoins); uerr != nil {
				return st, fmt.Errorf("%w: unlock paying coins after settlement of %s: %v", ErrDvPPending, st.Txid, uerr)
			}
		}
		st.Settled = true
		if err := d.persist(st); err != nil {
			st.Settled = false
			return st, fmt.Errorf("persist settled DvP state for %s: %w", st.Txid, err)
		}
		return st, nil
	}
	markEnded := func(why string) (*RestrictedDvPState, error) {
		prevEnded := st.Ended
		st.Ended = why
		if err := d.persist(st); err != nil {
			st.Ended = prevEnded
			return st, fmt.Errorf("persist ended DvP state for %s (%s): %w", st.Txid, why, err)
		}
		return st, nil
	}
	finishConflict := func(why string) (*RestrictedDvPState, error) {
		if aerr := node.AbandonTransaction(st.Txid); aerr != nil {
			return st, fmt.Errorf("%w: abandon trade %s (%s): %v", ErrDvPPending, st.Txid, why, aerr)
		}
		if len(st.PayingCoins) > 0 {
			if uerr := node.UnlockEach(st.PayingCoins); uerr != nil {
				return st, fmt.Errorf("%w: unlock paying coins (%s): %v", ErrDvPPending, why, uerr)
			}
		}
		return markEnded(why)
	}

	allInputs := dvpAllInputs(st)
	payingSet := coinKeySet(st.PayingCoins)

	switch st.Role {
	case "buyer":
		// 1. Check the signed DvP trade directly via TxStatus (works via
		// txindex and via wallet gettransaction on txindex=0 nodes).
		directTs, directErr := node.TxStatus(st.Txid)
		directTxIndexErr := directErr != nil && strings.Contains(directErr.Error(), "txindex")
		if directErr != nil && !directTxIndexErr {
			return st, fmt.Errorf("%w: checking trade %s: %v", ErrDvPPending, st.Txid, directErr)
		}
		if directErr == nil {
			if directTs.InChain {
				markSeen()
				if directTs.Final(depth) {
					return markSettled()
				}
				return st, fmt.Errorf("%w: trade %s confirmed in %s (certified=%v, anchor depth %d of %d) and is not yet final",
					ErrDvPPending, st.Txid, directTs.BlockHash, !directTs.CertPresent || directTs.Certified, directTs.AnchorDepth, depth)
			}
			if directTs.InMempool {
				markSeen()
				return st, fmt.Errorf("%w: trade %s is in the mempool and may still be mined", ErrDvPPending, st.Txid)
			}
		}

		// 2. If we already recorded a respend and the trade is not known to
		// be active, check the respend's status directly before scanning inputs
		// so an old (>50 blocks) buried respend always reconciles cleanly.
		if st.RespendTxid != "" {
			if strings.EqualFold(st.RespendTxid, st.Txid) {
				return st, fmt.Errorf("resume dvp: corrupted state has respend_txid equal to trade txid %s", st.Txid)
			}
			respendIns := st.RespendInputs
			if len(respendIns) == 0 {
				respendIns = outpoints(st.PayingCoins)
			}
			rts, rscan, rerr := resolveDvPTxStatus(node, st.RespendTxid, respendIns, payingSet, st.SignedBlockHash, st.SignedBlockHeight, depth)
			if rerr != nil {
				return st, fmt.Errorf("%w: checking respend %s for trade %s: %v", ErrDvPPending, st.RespendTxid, st.Txid, rerr)
			}
			if rts.InChain {
				if rts.Final(depth) {
					// Verify RespendTxid actually spends at least one paying coin
					// of st.Txid before accepting it as final conflict proof.
					spendsPaying, verr := txSpendsAny(node, st.RespendTxid, rts.BlockHash, payingSet)
					if verr != nil {
						return st, fmt.Errorf("%w: verifying final respend %s inputs for trade %s: %v", ErrDvPPending, st.RespendTxid, st.Txid, verr)
					}
					if !spendsPaying {
						return st, fmt.Errorf("resume dvp: recorded respend %s does not spend any paying coin of trade %s", st.RespendTxid, st.Txid)
					}
					return finishConflict(fmt.Sprintf("the trade %s was not mined; its coin was respent home in %s, so it never can be", st.Txid, st.RespendTxid))
				}
				// Ensure the absent trade is abandoned before re-locking any
				// remaining unspent paying coins while waiting for respend finality.
				if aerr := node.AbandonTransaction(st.Txid); aerr != nil {
					return st, fmt.Errorf("%w: abandon trade %s while awaiting respend %s finality: %v", ErrDvPPending, st.Txid, st.RespendTxid, aerr)
				}
				if lerr := relockUnspentCoins(node, st.PayingCoins); lerr != nil {
					return st, fmt.Errorf("%w: restoring paying coin locks while awaiting respend %s finality: %v", ErrDvPPending, st.RespendTxid, lerr)
				}
				return st, fmt.Errorf("%w: respend %s for trade %s confirmed in %s (certified=%v, anchor depth %d of %d) and is not yet final",
					ErrDvPPending, st.RespendTxid, st.Txid, rts.BlockHash, !rts.CertPresent || rts.Certified, rts.AnchorDepth, depth)
			}
			if rts.InMempool {
				if aerr := node.AbandonTransaction(st.Txid); aerr != nil {
					return st, fmt.Errorf("%w: abandon trade %s while respend %s is in mempool: %v", ErrDvPPending, st.Txid, st.RespendTxid, aerr)
				}
				if lerr := relockUnspentCoins(node, st.PayingCoins); lerr != nil {
					return st, fmt.Errorf("%w: restoring paying coin locks while respend %s is in mempool: %v", ErrDvPPending, st.RespendTxid, lerr)
				}
				return st, fmt.Errorf("%w: respend %s for trade %s is in the mempool, waiting for finality", ErrDvPPending, st.RespendTxid, st.Txid)
			}
			// Do not mistake an inconclusive spender scan for respend eviction.
			if rscan != nil && rscan.scanMissErr != nil && !rscan.anyPayingUnspent && rscan.finalConflict == nil {
				return st, fmt.Errorf("%w: inconclusive status for respend %s of trade %s: %v", ErrDvPPending, st.RespendTxid, st.Txid, rscan.scanMissErr)
			}
			// Previously broadcast respend was evicted/dropped: abandon it in
			// the wallet, then clear it so we can check conflicts or retry
			// respend below. Temporary fee locks are cleared by the wallet when
			// a transaction enters it or restarts, so do not blindly unlock
			// historical non-paying inputs across restarts.
			oldRt := st.RespendTxid
			if aerr := node.AbandonTransaction(oldRt); aerr != nil {
				return st, fmt.Errorf("%w: abandon evicted respend %s for trade %s: %v", ErrDvPPending, oldRt, st.Txid, aerr)
			}
			d.logf("resume dvp %s: previous respend %s is absent from chain and mempool; abandoned and reconciling", st.Txid, oldRt)
			st.RespendTxid = ""
			st.RespendInputs = nil
			if perr := d.persist(st); perr != nil {
				return st, fmt.Errorf("%w: clearing evicted respend for %s: %v", ErrDvPPending, st.Txid, perr)
			}
		}

		// 3. Scan the trade's inputs (paying coins first, bracketed by chain
		// tip) to detect the trade itself on txindex=0 nodes, any final
		// conflicting spend, or unspent paying coins ready to respend.
		ts, scan, err := resolveDvPTxStatus(node, st.Txid, allInputs, payingSet, st.SignedBlockHash, st.SignedBlockHeight, depth)
		if err != nil {
			return st, fmt.Errorf("%w: checking trade %s: %v", ErrDvPPending, st.Txid, err)
		}
		if ts.InChain {
			markSeen()
			if ts.Final(depth) {
				return markSettled()
			}
			return st, fmt.Errorf("%w: trade %s confirmed in %s (certified=%v, anchor depth %d of %d) and is not yet final",
				ErrDvPPending, st.Txid, ts.BlockHash, !ts.CertPresent || ts.Certified, ts.AnchorDepth, depth)
		}
		if ts.InMempool {
			markSeen()
			return st, fmt.Errorf("%w: trade %s is in the mempool and may still be mined", ErrDvPPending, st.Txid)
		}

		// 4. A final conflicting spend of ANY input proves st.Txid can never be mined.
		if scan != nil && scan.finalConflict != nil {
			return finishConflict(fmt.Sprintf("the trade %s was invalidated by final conflicting spend %s", st.Txid, scan.finalConflict.TxID))
		}

		// The trade is absent from both active chain and mempool. Abandon any
		// local wallet copy BEFORE re-locking paying coins: Sequentia Core's
		// lockunspent rejects outputs that CWallet::IsSpent considers spent by
		// an unconfirmed non-abandoned wallet transaction.
		if aerr := node.AbandonTransaction(st.Txid); aerr != nil {
			return st, fmt.Errorf("%w: abandon absent trade %s before re-locking paying coins: %v", ErrDvPPending, st.Txid, aerr)
		}

		// Restore persistent locks on any still-unspent paying coins before
		// returning pending or respending (guards against wallet lock erasure
		// when a trade or respend is evicted/abandoned).
		if lerr := relockUnspentCoins(node, st.PayingCoins); lerr != nil {
			return st, fmt.Errorf("%w: restoring paying coin locks for trade %s: %v", ErrDvPPending, st.Txid, lerr)
		}

		// 5. If no paying coin is still unspent, either a non-final conflict
		// already spent our paying coin(s) (wait for its finality) or we failed
		// to locate the spender (fail closed).
		if scan == nil || !scan.anyPayingUnspent {
			if scan != nil && scan.payingConflict != nil {
				if scan.payingConflict.BlockHash != "" {
					return st, fmt.Errorf("%w: conflicting spend %s of paying coin for trade %s confirmed in %s and is not yet final",
						ErrDvPPending, scan.payingConflict.TxID, st.Txid, scan.payingConflict.BlockHash)
				}
				return st, fmt.Errorf("%w: conflicting spend %s of paying coin for trade %s is in the mempool, waiting for finality",
					ErrDvPPending, scan.payingConflict.TxID, st.Txid)
			}
			if scan != nil && scan.nonFinalConflict != nil {
				return st, fmt.Errorf("%w: conflicting spend %s for trade %s is not yet final", ErrDvPPending, scan.nonFinalConflict.TxID, st.Txid)
			}
			if scan != nil && scan.scanMissErr != nil {
				return st, fmt.Errorf("%w: checking trade %s: %v", ErrDvPPending, st.Txid, scan.scanMissErr)
			}
			return st, fmt.Errorf("%w: trade %s is absent and no paying coin status could be proved", ErrDvPPending, st.Txid)
		}

		// 6. At least one paying coin is still unspent: wait until WaitDeadline
		// unless the trade was already observed and subsequently evicted
		// (st.Seen == true), in which case respend immediately as live awaitTrade
		// does. Once eligible, do NOT let a non-final conflict on a counterparty
		// input block our respend (prevents free-option griefing).
		now := node.Now().Unix()
		if !st.Seen && st.WaitDeadline > 0 && now < st.WaitDeadline {
			return st, fmt.Errorf("%w: trade %s not mined yet; waiting until %d before respending (now %d)", ErrDvPPending, st.Txid, st.WaitDeadline, now)
		}
		if len(st.PayingCoins) == 0 {
			return st, fmt.Errorf("%w: trade %s has no persisted paying coins to respend", ErrDvPPending, st.Txid)
		}

		// Abandon the unmined trade in the wallet so hidden inputs become
		// visible and the wallet stops rebroadcasting it, then re-lock any
		// unspent paying coins persistently.
		if aerr := node.AbandonTransaction(st.Txid); aerr != nil {
			return st, fmt.Errorf("%w: abandon trade %s before respend: %v", ErrDvPPending, st.Txid, aerr)
		}
		if lerr := relockUnspentCoins(node, st.PayingCoins); lerr != nil {
			return st, fmt.Errorf("%w: re-locking paying coins of trade %s after abandon: %v", ErrDvPPending, st.Txid, lerr)
		}
		var target *restricted.Coin
		for _, c := range st.PayingCoins {
			live, cerr := node.CoinAt(c.Txid, c.Vout)
			if cerr != nil {
				return st, fmt.Errorf("%w: checking paying coin %s:%d for trade %s: %v", ErrDvPPending, c.Txid, c.Vout, st.Txid, cerr)
			}
			if live != nil {
				target = live
				break
			}
		}
		if target == nil {
			return st, fmt.Errorf("%w: no unspent paying coin found to respend trade %s; retry to classify spender", ErrDvPPending, st.Txid)
		}
		// Persist RespendTxid + all respend inputs BEFORE sendrawtransaction
		// so a crash right after broadcast never loses the respend record.
		rt, rerr := node.RespendWithHook(*target, feeAsset, rfa, dvpFeeVBytes, func(rtxid string, ins []restricted.Outpoint) error {
			prevRt, prevIns := st.RespendTxid, st.RespendInputs
			st.RespendTxid = rtxid
			st.RespendInputs = append([]restricted.Outpoint(nil), ins...)
			if err := d.persist(st); err != nil {
				st.RespendTxid, st.RespendInputs = prevRt, prevIns
				return err
			}
			return nil
		})
		if rerr != nil {
			var defRej *xchain.DefiniteBroadcastRejectionError
			if st.RespendTxid != "" && errors.As(rerr, &defRej) {
				st.RespendTxid = ""
				st.RespendInputs = nil
				_ = d.persist(st)
			}
			return st, fmt.Errorf("%w: respending coin %s:%d of trade %s failed: %v", ErrDvPPending, target.Txid, target.Vout, st.Txid, rerr)
		}
		d.logf("resume dvp %s: respent paying coin %s:%d in %s; waiting for finality", st.Txid, target.Txid, target.Vout, rt)
		return st, fmt.Errorf("%w: respent paying coin of trade %s home in %s; waiting for finality", ErrDvPPending, st.Txid, rt)

	case "seller":
		ts, scan, err := resolveDvPTxStatus(node, st.Txid, allInputs, payingSet, st.SignedBlockHash, st.SignedBlockHeight, depth)
		if err != nil {
			return st, fmt.Errorf("%w: checking trade %s: %v", ErrDvPPending, st.Txid, err)
		}
		if ts.InChain {
			markSeen()
			if ts.Final(depth) {
				return markSettled()
			}
			return st, fmt.Errorf("%w: trade %s confirmed in %s (certified=%v, anchor depth %d of %d) and is not yet final",
				ErrDvPPending, st.Txid, ts.BlockHash, !ts.CertPresent || ts.Certified, ts.AnchorDepth, depth)
		}
		if ts.InMempool {
			markSeen()
			return st, fmt.Errorf("%w: trade %s is in the mempool and may still be mined", ErrDvPPending, st.Txid)
		}
		if scan != nil && scan.finalConflict != nil {
			return markEnded(fmt.Sprintf("the trade %s was not mined; an input was spent in %s", st.Txid, scan.finalConflict.TxID))
		}
		if scan != nil && scan.nonFinalConflict != nil {
			return st, fmt.Errorf("%w: conflicting spend %s for trade %s is not yet final", ErrDvPPending, scan.nonFinalConflict.TxID, st.Txid)
		}
		if scan != nil && scan.scanMissErr != nil {
			return st, fmt.Errorf("%w: checking trade %s: %v", ErrDvPPending, st.Txid, scan.scanMissErr)
		}
		// A seller signature expiry only stops the policy server from co-signing
		// a new request; after a restart/eviction we cannot prove the server
		// never broadcast before expiry without a final conflicting spend.
		now := node.Now().Unix()
		if st.SellerExpiresAt > 0 && now < st.SellerExpiresAt {
			return st, fmt.Errorf("%w: trade %s not mined yet; seller signatures expire at %d (now %d)", ErrDvPPending, st.Txid, st.SellerExpiresAt, now)
		}
		return st, fmt.Errorf("%w: trade %s is absent after seller expiry %d without a final conflicting spend; waiting for confirmation or a conflicting spend of an input", ErrDvPPending, st.Txid, st.SellerExpiresAt)
	}
	return st, fmt.Errorf("resume dvp: unknown role %q", st.Role)
}

func dvpAllInputs(st *RestrictedDvPState) []restricted.Outpoint {
	seen := map[string]bool{}
	var out []restricted.Outpoint
	add := func(txid string, vout uint32) {
		if txid == "" {
			return
		}
		k := restricted.OutpointKey(txid, vout)
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, restricted.Outpoint{Txid: strings.ToLower(txid), Vout: vout})
	}
	for _, c := range st.PayingCoins {
		add(c.Txid, c.Vout)
	}
	for _, op := range st.Inputs {
		add(op.Txid, op.Vout)
	}
	return out
}

// dvpReorgLookback is how many blocks before SignedBlockHeight recovery steps
// back when the persisted SignedBlockHash was disconnected by a reorg.
const dvpReorgLookback = 240

// resolveDvPTxStatus determines whether txid is in the active chain, in the
// mempool, or absent — and when absent (or when -txindex is disabled), inspects
// inputs under a stable chain tip (starting from fromBlock, or
// fromHeight-dvpReorgLookback on the active chain if fromBlock was disconnected
// by a reorg) to detect txid itself, final or non-final conflicts, and unspent
// inputs. A scan miss on one input does not abort scanning other inputs so
// definitive evidence (txid itself, a final conflict, or unspent paying coins)
// is still found.
func resolveDvPTxStatus(node *restricted.Node, txid string, inputs []restricted.Outpoint, payingSet map[string]bool, fromBlock string, fromHeight int64, depth int64) (restricted.TxStatus, *dvpInputScan, error) {
	ts, err := node.TxStatus(txid)
	txIndexErr := err != nil && strings.Contains(err.Error(), "txindex")
	if err != nil && !txIndexErr {
		return ts, nil, err
	}
	if err == nil && (ts.InChain || ts.InMempool) {
		return ts, nil, nil
	}
	if len(inputs) == 0 {
		if txIndexErr {
			return ts, nil, err
		}
		return ts, &dvpInputScan{}, nil
	}
	// Resolve an active-chain scan starting block hash: if the persisted
	// fromBlock was disconnected by a reorg (or empty) and fromHeight is known,
	// fall back to an active-chain block dvpReorgLookback blocks before
	// fromHeight so SpenderInfoSince does not drop to its 50-block fallback.
	scanStart := fromBlock
	if fromHeight > 0 {
		useHeight := scanStart == ""
		if !useHeight {
			if active, aerr := node.Chain.BlockOnActiveChain(scanStart); aerr != nil || !active {
				useHeight = true
			}
		}
		if useHeight {
			h := fromHeight - dvpReorgLookback
			if h < 0 {
				h = 0
			}
			if tipH, herr := node.Chain.BlockCount(); herr == nil && tipH >= 0 {
				if h > tipH {
					h = tipH
				}
				var bh string
				if gerr := node.Chain.RPC().Call(&bh, "getblockhash", h); gerr == nil && bh != "" {
					scanStart = bh
				}
			}
		}
	}
	// Bracket input inspection by active-chain tip so a mid-scan reorg fails
	// closed instead of returning an inconsistent view.
	tipBefore, terr := node.Chain.BestBlockHash()
	if terr != nil {
		return ts, nil, fmt.Errorf("getbestblockhash before DvP input check for %s: %w", txid, terr)
	}
	scan := &dvpInputScan{}
	var rpcErr error
	for _, in := range inputs {
		k := restricted.OutpointKey(in.Txid, in.Vout)
		isPaying := payingSet[k]
		c, cerr := node.CoinAt(in.Txid, in.Vout)
		if cerr != nil {
			if rpcErr == nil {
				rpcErr = fmt.Errorf("check input %s:%d for %s: %w", in.Txid, in.Vout, txid, cerr)
			}
			continue
		}
		if c != nil {
			scan.anyUnspent = true
			if isPaying {
				scan.anyPayingUnspent = true
			}
			continue
		}
		info, serr := node.Chain.SpenderInfoSince(in.Txid, in.Vout, scanStart)
		if serr != nil && strings.Contains(serr.Error(), "is spent but spender not found") {
			// On a deep reorg (>dvpReorgLookback) or missing/stale fromBlock,
			// widen the scan back to height 0 once so recovery never wedges.
			var genHash string
			if gerr := node.Chain.RPC().Call(&genHash, "getblockhash", int64(0)); gerr == nil && genHash != "" && genHash != scanStart {
				if info2, serr2 := node.Chain.SpenderInfoSince(in.Txid, in.Vout, genHash); serr2 == nil {
					info, serr = info2, nil
				} else {
					serr = serr2
				}
			}
		}
		if serr != nil {
			if strings.Contains(serr.Error(), "is spent but spender not found") {
				if scan.scanMissErr == nil {
					scan.scanMissErr = fmt.Errorf("find spender of input %s:%d for %s: %w", in.Txid, in.Vout, txid, serr)
				}
			} else if rpcErr == nil {
				rpcErr = fmt.Errorf("find spender of input %s:%d for %s: %w", in.Txid, in.Vout, txid, serr)
			}
			continue
		}
		if info == nil || info.TxID == "" {
			if scan.scanMissErr == nil {
				scan.scanMissErr = fmt.Errorf("input %s:%d for %s is spent by an unknown tx", in.Txid, in.Vout, txid)
			}
			continue
		}
		if strings.EqualFold(info.TxID, txid) {
			if info.BlockHash != "" {
				bts, berr := node.BlockTxStatus(info.BlockHash)
				if berr != nil {
					return ts, nil, berr
				}
				tipAfter, terr2 := node.Chain.BestBlockHash()
				if terr2 != nil {
					return ts, nil, terr2
				}
				if tipBefore != tipAfter {
					return ts, nil, fmt.Errorf("chain tip changed during DvP check for %s (%s -> %s)", txid, tipBefore, tipAfter)
				}
				return bts, scan, nil
			}
			ts.InMempool = true
			return ts, scan, nil
		}
		if info.BlockHash != "" {
			cts, cerr := node.BlockTxStatus(info.BlockHash)
			if cerr != nil {
				if rpcErr == nil {
					rpcErr = fmt.Errorf("checking conflicting spend %s (%s): %w", info.TxID, info.BlockHash, cerr)
				}
				continue
			}
			if cts.Final(depth) {
				if scan.finalConflict == nil {
					scan.finalConflict = info
				}
				continue
			}
		}
		if scan.nonFinalConflict == nil || (scan.nonFinalConflict.BlockHash == "" && info.BlockHash != "") {
			scan.nonFinalConflict = info
		}
		if isPaying && (scan.payingConflict == nil || (scan.payingConflict.BlockHash == "" && info.BlockHash != "")) {
			scan.payingConflict = info
		}
	}
	tipAfter, terr := node.Chain.BestBlockHash()
	if terr != nil {
		return ts, nil, fmt.Errorf("getbestblockhash after DvP input check for %s: %w", txid, terr)
	}
	if tipBefore != tipAfter {
		return ts, nil, fmt.Errorf("chain tip changed during DvP input check for %s (%s -> %s)", txid, tipBefore, tipAfter)
	}
	if rpcErr != nil {
		return ts, nil, rpcErr
	}
	return ts, scan, nil
}

// txSpendsAny verifies that txid (confirmed in blockHash) spends at least one
// outpoint in targets, using getrawtransaction(..., blockHash) which works
// even without -txindex, with wallet gettransaction hex fallback.
func txSpendsAny(node *restricted.Node, txid, blockHash string, targets map[string]bool) (bool, error) {
	if len(targets) == 0 {
		return false, nil
	}
	var raw struct {
		Vin []struct {
			Txid string `json:"txid"`
			Vout uint32 `json:"vout"`
		} `json:"vin"`
	}
	var err error
	if blockHash != "" {
		err = node.Chain.RPC().Call(&raw, "getrawtransaction", txid, true, blockHash)
	} else {
		err = node.Chain.RPC().Call(&raw, "getrawtransaction", txid, true)
	}
	if err == nil && len(raw.Vin) > 0 {
		for _, in := range raw.Vin {
			if targets[restricted.OutpointKey(in.Txid, in.Vout)] {
				return true, nil
			}
		}
		return false, nil
	}
	// Fallback: inspect wallet copy of txid if available.
	var wtx struct {
		Hex string `json:"hex"`
	}
	if werr := node.Chain.RPC().Call(&wtx, "gettransaction", txid); werr == nil && wtx.Hex != "" {
		u, perr := restricted.ParseTx(wtx.Hex)
		if perr != nil {
			return false, perr
		}
		for _, in := range u.Tx.Inputs {
			op := restricted.InputOutpoint(in)
			if targets[restricted.OutpointKey(op.Txid, op.Vout)] {
				return true, nil
			}
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return false, fmt.Errorf("could not read inputs of %s", txid)
}
