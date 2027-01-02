package xchain

import (
	"fmt"
	"math/bits"
	"time"
)

// Direction documents which way value flows. We implement and document ONE
// direction: the secret-holder (Alice) holds BTC and wants the SEQ asset; the
// counterparty (Bob) holds the SEQ asset and wants BTC. A single preimage,
// chosen by Alice, locks both legs (Design A).
//
// Swap flow:
//
//  1. Alice (secret holder) LOCKS the BTC leg first. claim=Bob, refund=Alice,
//     CLTV = btcLocktime (the LONGER timeout — Alice refunds last).
//  2. Once the BTC leg is confirmed at parent height Hp, Bob LOCKS the SEQ leg.
//     claim=Alice, refund=Bob, CLTV = seqLocktime (the SHORTER timeout).
//  3. VerifySeqLegSafe checks that the SEQ block is on the active chain,
//     its anchor height is at least Hp, getanchorstatus reports "ok",
//     and any reported certification passes. Alice can proceed with one
//     SEQ confirmation and one Bitcoin confirmation of the anchor. The
//     gate adds no depth buffer.
//  4. Alice REDEEMS the SEQ leg with the preimage (revealing it on-chain).
//  5. Bob reads the preimage off Alice's SEQ redeem and REDEEMS the BTC leg.
//
// If Bitcoin replaces the anchor, the Sequentia block leaves the chain.
// Its transactions remain valid, return to the mempool, and can be mined
// again even if the BTC leg disappears (ConcatenaLabs/seqdex#156).
// More Bitcoin confirmations reduce reorg risk without eliminating it.
//
// If a counterparty stalls, the locker REFUNDS via the CLTV branch after its
// timeout (RefundPath).
type Direction struct{}

// Party holds the per-party keys for a swap. claim keys sign the IF branch on
// the leg that party receives; refund keys sign the ELSE branch on the leg that
// party funded.
type Party struct {
	// Alice = secret holder, funds BTC, receives SEQ.
	AliceClaimSEQ  *Key // Alice claims the SEQ leg
	AliceRefundBTC *Key // Alice refunds the BTC leg she funded
	// Bob = counterparty, funds SEQ, receives BTC.
	BobClaimBTC  *Key // Bob claims the BTC leg
	BobRefundSEQ *Key // Bob refunds the SEQ leg he funded
}

// Swap orchestrates a single Design-A cross-chain HTLC swap. It is written
// purely against LockPrimitive and the leg builders, so swapping in a PTLC
// primitive later requires no orchestration change.
//
// The BTC (parent / anchor-source) leg is pluggable via btcBackend: it runs
// either against an Elements-mode parent (NewSwap) or a REAL bitcoind regtest/
// testnet4 (NewSwapBitcoin). The SEQ (anchored Sequentia) leg is always
// Elements-format.
type Swap struct {
	btcBackend btcBackend // the BTC (parent / anchor-source) leg, Elements or Bitcoin
	seq        *Chain     // the Sequentia (anchored) leg

	seqLeg *ElementsLeg

	hash *HashLock // the shared hashlock (hash known to both; secret to Alice)

	// verifyNotSeenWait bounds how long VerifyBTCLeg polls out a funding tx this
	// node cannot see AT ALL yet (ErrBTCLegNotSeen, propagation lag on a fresh
	// 0-conf leg) before declaring the leg invalid. 0 = DefaultVerifyNotSeenWait.
	// Settable via SetVerifyNotSeenWait.
	verifyNotSeenWait time.Duration

	// spends remembers the raw spend built per (outpoint, kind), so a retry after a
	// broadcast whose reply was lost re-sends the SAME transaction instead of a new
	// one to a fresh address that the node would reject as a conflict.
	spends spendCache
}

// NewSwap wires an orchestrator to an ELEMENTS-mode parent (BTC leg) and the
// anchored Sequentia node (SEQ leg). This is the original constructor and the
// default for back-compat.
func NewSwap(btc, seq *Chain, prim *HashLock) *Swap {
	return &Swap{
		btcBackend: newElementsBTCBackend(btc, prim),
		seq:        seq,
		seqLeg:     NewElementsLeg(LegSEQ, prim),
		hash:       prim,
	}
}

// NewSwapBitcoin wires an orchestrator to a REAL bitcoind parent (BTC leg, in
// Bitcoin transaction format) and the anchored Sequentia node (SEQ leg, still
// Elements-format). This is the "real-bitcoind-leg": use it when the parent is a
// genuine bitcoind (regtest or testnet4), where the taker funds/refunds the BTC
// HTLC with a real Bitcoin signer and the maker must verify/claim it in Bitcoin
// format.
func NewSwapBitcoin(btc *BitcoinChain, seq *Chain, prim *HashLock) *Swap {
	return &Swap{
		btcBackend: newBitcoinBTCBackend(btc, prim),
		seq:        seq,
		seqLeg:     NewElementsLeg(LegSEQ, prim),
		hash:       prim,
	}
}

// NewSwapAsset wires an orchestrator whose "BTC-position" leg is a Sequentia
// ISSUED asset on the SAME Sequentia chain — the mixed same-chain shape
// (rails 7/8): one leg over Lightning, the other an on-chain HTLC on `assetID`,
// standing exactly where BTC stands in the submarine/sub-asset constructions
// (Principle 3: no structurally privileged unit). Both "sides" run against the
// one Sequentia node; verify/claim/refund are Elements-format and check the
// leg's output pays `assetID`.
func NewSwapAsset(seq *Chain, assetID string, prim *HashLock) *Swap {
	return &Swap{
		btcBackend: newElementsBTCBackendAsset(seq, prim, assetID),
		seq:        seq,
		seqLeg:     NewElementsLeg(LegSEQ, prim),
		hash:       prim,
	}
}

// SEQHTLCScript rebuilds the SEQ-leg HTLC redeem script for (claimPub, refundPub,
// locktime) under this swap's hashlock. The resume path uses it to DISCOVER a
// counterparty's funded leg on-chain when the courier announce never arrived: the
// script is fully determined by material both sides already hold at terms time,
// so a maker that gave up on a detached taker can still find - and claim - the
// leg the taker actually funded.
func (s *Swap) SEQHTLCScript(claimPub, refundPub []byte, locktime uint32) ([]byte, error) {
	return s.seqLeg.HTLCScript(claimPub, refundPub, locktime)
}

// SEQHTLCScriptVariants lists every accepted SEQ-leg script form (current first).
func (s *Swap) SEQHTLCScriptVariants(claimPub, refundPub []byte, locktime uint32) ([][]byte, error) {
	return s.seqLeg.HTLCScriptVariants(claimPub, refundPub, locktime)
}

// LegLock records a funded HTLC leg.
type LegLock struct {
	Script   []byte
	Funded   *FundedHTLC
	Locktime uint32
	// Inputs holds the funding transaction's input outpoints so crash recovery
	// and the keeper can verify whether a lock is absent or replaced on-chain.
	Inputs []Outpoint `json:",omitempty"`
	// RawHex holds the raw serialized funding transaction hex (Bitcoin-format
	// for BTC legs), captured at funding or verification time so the keeper can
	// watch the lock's inputs and re-submit [lock, spend] via submitpackage
	// after a reorganization.
	RawHex string `json:",omitempty"`
	// LockHeight is the active-chain height at which the lock was funded or
	// first verified (0 if unknown / unconfirmed), used to bound mined
	// replacement scans after a reorganization.
	LockHeight int64 `json:",omitempty"`
}

// LockBTCLeg performs step 1: Alice locks the BTC leg first. Returns the funded
// leg and the parent height at which it confirmed (Hp), which the SEQ-leg
// ordering check is measured against.
func (s *Swap) LockBTCLeg(claimPub, refundPub []byte, amountCoins string, locktime uint32) (*LegLock, int64, error) {
	return s.LockBTCLegWithHook(claimPub, refundPub, amountCoins, locktime, nil)
}

// LockBTCLegWithHook is LockBTCLeg with an optional beforeBroadcast hook
// invoked after the BTC lock transaction is built and signed, immediately
// before sendrawtransaction. If beforeBroadcast returns an error, the
// transaction is not broadcast and the error is returned.
func (s *Swap) LockBTCLegWithHook(claimPub, refundPub []byte, amountCoins string, locktime uint32, beforeBroadcast func(*LegLock) error) (*LegLock, int64, error) {
	script, err := s.btcBackend.HTLCScript(claimPub, refundPub, locktime)
	if err != nil {
		return nil, 0, err
	}
	if hb, ok := s.btcBackend.(btcHookBackend); ok {
		return hb.LockBTCLegWithHook(script, amountCoins, locktime, beforeBroadcast)
	}
	if beforeBroadcast != nil {
		return nil, 0, fmt.Errorf("BTC backend does not support pre-broadcast persistence hook; refusing to broadcast")
	}
	return s.btcBackend.LockBTCLeg(script, amountCoins, locktime)
}

// IsDefiniteBTCBroadcastRejection reports whether err is a definite JSON-RPC
// rejection from broadcasting txid on the BTC backend.
func (s *Swap) IsDefiniteBTCBroadcastRejection(txid string, err error) bool {
	if hb, ok := s.btcBackend.(btcHookBackend); ok {
		return hb.IsDefiniteBroadcastRejection(txid, err)
	}
	return false
}

// LockSEQLeg performs step 2: Bob locks the SEQ leg only after the BTC leg is
// on-chain (paper principle 7). It mines one Sequentia block and returns the
// funded leg plus the hash of the block that confirmed it (for the ordering
// check). The caller must then call VerifySeqLegSafe before treating it as safe.
// lockSEQLegBroadcast builds the SEQ HTLC on H and funds (broadcasts) it, returning the funded leg WITHOUT
// waiting for confirmation. Shared by LockSEQLeg (which then waits for the anchored block) and
// LockSEQLegNoWait (which returns immediately so the caller can relay the leg at 0-conf).
func (s *Swap) lockSEQLegBroadcast(claimPub, refundPub []byte, amountCoins, assetLabel string, locktime uint32) (*LegLock, error) {
	script, err := s.seqLeg.HTLCScript(claimPub, refundPub, locktime)
	if err != nil {
		return nil, err
	}
	funded, err := s.seq.LockHTLC(script, amountCoins, assetLabel)
	if err != nil {
		return nil, err
	}
	return &LegLock{Script: script, Funded: funded, Locktime: locktime}, nil
}

// LockSEQLegNoWait funds the SEQ HTLC and returns as soon as it is broadcast (no confirmation wait, empty
// block hash). Used by the bridged-SELL taker so it can relay the funded asset leg to the maker IMMEDIATELY
// — the maker polls VerifySEQLeg until the leg confirms — instead of holding the LSP's courier session idle
// through a whole SEQ block, which is what intermittently dropped the relay (the maker then never learned
// the leg and could not claim).
func (s *Swap) LockSEQLegNoWait(claimPub, refundPub []byte, amountCoins, assetLabel string, locktime uint32) (*LegLock, error) {
	return s.lockSEQLegBroadcast(claimPub, refundPub, amountCoins, assetLabel, locktime)
}

func (s *Swap) LockSEQLeg(claimPub, refundPub []byte, amountCoins, assetLabel string, locktime uint32) (*LegLock, string, error) {
	leg, err := s.lockSEQLegBroadcast(claimPub, refundPub, amountCoins, assetLabel, locktime)
	if err != nil {
		return nil, "", err
	}
	// Best-effort local confirmation for the regtest harness; on a live network
	// blocks are staker-produced (generatetoaddress is unavailable) and the SEQ leg
	// confirms naturally, so a Mine failure must NOT fail the lock.
	_ = s.seq.Mine(1) // best-effort local confirmation (regtest harness only)
	// Wait for the SEQ funding tx to confirm so we can report its anchored block.
	// On a live network this is the next staker block (seconds to a couple minutes);
	// under the regtest harness the Mine above already confirmed it. Without this the
	// caller fails with "not confirmed (no blockhash)" the instant the leg is funded.
	var blockHash string
	for i := 0; i < 90; i++ { // up to ~3 min at 2s
		if blockHash, err = s.seq.BlockHashOfTx(leg.Funded.TxID); err == nil && blockHash != "" {
			break
		}
		time.Sleep(2 * time.Second)
	}
	if blockHash == "" {
		// The leg IS funded on-chain at this point: return it WITH the error so
		// the caller can persist the outpoint/script/locktime and refund after
		// the CLTV instead of orphaning coins behind an unknowable redeem script.
		return leg, "", fmt.Errorf("SEQ leg %s funded but not confirmed in time: %w", leg.Funded.TxID, err)
	}
	return leg, blockHash, nil
}

// AnchorEvidence captures what VerifySeqLegSafe checked, for proof/printing.
type AnchorEvidence struct {
	BTCLegHeight     int64
	SeqBlockHash     string
	SeqBlockAnchor   int64
	AnchorStatus     string
	NodeAnchorHeight int64
	Certified        bool // the SEQ block passes its PoS rule
	CertPresent      bool // the node reported certification (false = pre-upgrade node)
	OK               bool
}

// VerifySeqLegSafe checks anchor ordering before the claimant reveals the
// preimage (step 3). An inactive block, a non-OK anchor status, or a
// reported certification failure wraps ErrAnchorOrdering. For an active
// block anchored below the BTC funding height, the error instead wraps
// ErrAnchorOrderingTerminal, which wraps ErrAnchorOrdering. RPC errors
// pass through unchanged.
func (s *Swap) VerifySeqLegSafe(seqBlockHash string, btcLegHeight int64) (*AnchorEvidence, error) {
	// getblockheader answers for a disconnected block as well, and a stale header's
	// anchorheight commits nothing. The gate establishes the block is on the active
	// chain first (retryable: the caller re-derives the block from the leg's txid).
	if active, err := s.seq.BlockOnActiveChain(seqBlockHash); err != nil {
		return nil, err
	} else if !active {
		return nil, fmt.Errorf("%w (seq block %s is not on the active chain)", ErrAnchorOrdering, seqBlockHash)
	}
	anchor, err := s.seq.BlockAnchorHeight(seqBlockHash)
	if err != nil {
		return nil, err
	}
	status, err := s.seq.GetAnchorStatus()
	if err != nil {
		return nil, err
	}
	// Enforce the block's PoS verdict alongside ordering and node health.
	// No extra anchor burial is required for this leg.
	certified, certPresent, cerr := s.seq.BlockCertification(seqBlockHash)
	if cerr != nil {
		return nil, cerr
	}
	ev := &AnchorEvidence{
		BTCLegHeight:     btcLegHeight,
		SeqBlockHash:     seqBlockHash,
		SeqBlockAnchor:   anchor,
		AnchorStatus:     status.AnchorStatus,
		NodeAnchorHeight: status.AnchorHeight,
		Certified:        certified,
		CertPresent:      certPresent,
		OK:               anchor >= btcLegHeight && status.AnchorStatus == "ok" && (!certPresent || certified),
	}
	if !ev.OK {
		// Which conjunct failed decides whether waiting can ever help. The ordering
		// term reads the leg block's COMMITTED anchorheight, so it is immutable for
		// this block hash: report it as TERMINAL so the caller refunds now instead
		// of re-reading the same number until its timelock window is gone. The
		// status/certification terms genuinely flap, so they stay retryable.
		// Same verdict either way — this only distinguishes futile from transient.
		sentinel := ErrAnchorOrdering
		if anchor < btcLegHeight {
			sentinel = ErrAnchorOrderingTerminal
		}
		return ev, fmt.Errorf("%w (seq block %s anchorheight=%d, btc-leg height=%d, node anchorheight=%d, anchorstatus=%q, quorum-certified=%v)",
			sentinel, seqBlockHash, anchor, btcLegHeight, status.AnchorHeight, status.AnchorStatus, certified)
	}
	return ev, nil
}

// ClaimSEQLeg performs step 4: Alice redeems the SEQ leg with the preimage,
// revealing it on-chain. Returns the redeem txid.
func (s *Swap) ClaimSEQLeg(leg *LegLock, aliceClaim *Key, fee uint64) (string, error) {
	addr, err := s.spends.address(s.seq.rpc, leg.Funded, "claim")
	if err != nil {
		return "", err
	}
	txid, err := s.spends.once(s.seq, leg.Funded.TxID, leg.Funded.Vout, "claim", func() (string, error) {
		dest, err := s.seq.addressScript(addr)
		if err != nil {
			return "", err
		}
		return s.seqLeg.Redeem(leg.Script, ElementsSpendInput{
			TxID:    leg.Funded.TxID,
			Vout:    leg.Funded.Vout,
			Amount:  leg.Funded.Amount,
			AssetID: leg.Funded.AssetID,
			DestSPK: dest,
			Fee:     fee,
		}, aliceClaim)
	})
	if err != nil {
		return "", err
	}
	// Confirmation is best effort. The spend has already been broadcast.
	_ = s.seq.mineTo(1, addr)
	return txid, nil
}

// sizeSeqSpendFee converts a native-sats TARGET fee into the leg asset's own atoms
// via the open-fee-market exchange rate (asset_atoms = ceil(target*1e8/rate)),
// exactly like the RFQ watcher / order-book driver / wallet, then clamps it to half
// the leg so the spend output stays positive. Emitting the flat native target as a
// raw atom count of a VALUABLE asset (e.g. GOLD, rate ~5e12) yields an absurd
// native-equivalent fee that sendrawtransaction rejects (maxfeerate); sizing keeps the
// fee's native value inside the node's relay bounds — a valuable asset correctly pays
// FEWER atoms.
//
// No asset is 1:1 by assumption, the native one included: when the node cannot be
// asked, or lists no rate for the asset, the fee cannot be sized and the spend must
// not be built. The flat target as raw atoms was the previous fallback for both
// cases; for a valuable asset it burned up to half the leg, for a cheap one it
// left the spend under the relay floor until the counterparty's CLTV. Only a swap
// with no Sequentia chain at all (unit tests) takes the target verbatim.
func (s *Swap) sizeSeqSpendFee(assetHex string, legAmount, targetNativeFee uint64) (uint64, error) {
	fee := targetNativeFee
	if s.seq != nil {
		rate, listed, err := s.seq.FeeExchangeRateErr(assetHex)
		if err != nil {
			return 0, fmt.Errorf("fee exchange rate for %s: %w", assetHex, err)
		}
		if !listed {
			return 0, fmt.Errorf("asset %s has no published fee exchange rate; refusing to size its spend fee", assetHex)
		}
		const scale = 100_000_000 // 1e8; matches price_server.py / exchangerates.cpp
		hi, lo := bits.Mul64(targetNativeFee, scale)
		if hi != 0 {
			return 0, fmt.Errorf("fee target %d native sats overflows the sizing arithmetic", targetNativeFee)
		}
		fee = (lo + rate - 1) / rate // ceil
		if fee == 0 {
			fee = 1
		}
	}
	if maxFee := legAmount / 2; fee > maxFee {
		fee = maxFee
	}
	return fee, nil
}

// ClaimBTCLeg performs step 5: Bob redeems the BTC leg with the now-revealed
// preimage. Returns the redeem txid. The spend is built in the BTC backend's
// transaction format (Elements or Bitcoin).
func (s *Swap) ClaimBTCLeg(leg *LegLock, bobClaim *Key, fee uint64) (string, error) {
	return s.btcBackend.ClaimBTCLeg(leg, bobClaim, fee)
}

// WatchBTCClaim registers a BTC claim (already broadcast or not yet broadcast)
// with the Bitcoin keeper so it watches the lock's inputs/output until burial
// at burialDepth (at least SpendBurialDepth when 0) and can re-submit
// [lock, claim] via submitpackage after a reorganization. No-op on non-Bitcoin
// backends.
func (s *Swap) WatchBTCClaim(leg *LegLock, claimKey *Key, fee uint64, existingTxid string, burialDepth int) error {
	if kb, ok := s.btcBackend.(btcKeeperBackend); ok {
		return kb.WatchBTCClaim(leg, claimKey, fee, existingTxid, burialDepth)
	}
	return nil
}

// WatchBTCRefund registers an already-broadcast BTC refund (for example after a
// process restart) with the Bitcoin keeper so it RBF-bumps and watches the
// refund until burial at burialDepth confirmations. No-op on non-Bitcoin backends.
func (s *Swap) WatchBTCRefund(leg *LegLock, refundKey *Key, nLockTime uint32, fee uint64, existingTxid string, burialDepth int) error {
	if kb, ok := s.btcBackend.(btcKeeperBackend); ok {
		return kb.WatchBTCRefund(leg, refundKey, nLockTime, fee, existingTxid, burialDepth)
	}
	return nil
}

// SeqChain returns the Sequentia chain client bound to this swap (may be nil).
func (s *Swap) SeqChain() *Chain { return s.seq }

// DriveBTCKeeper runs one immediate pass of the Bitcoin keeper (if any) so
// settle loops do not wait for the background 60s ticker after detecting an
// eviction or mempool replacement.
func (s *Swap) DriveBTCKeeper() {
	if kb, ok := s.btcBackend.(btcKeeperBackend); ok {
		kb.DriveBTCKeeper()
	}
}

// CurrentBTCSpendTxID returns the keeper's latest tracked txid for
// (fundTxid, vout, kind), or "" if not tracked. Callers use it to persist the
// newest txid after an RBF or package counter-bid replacement.
func (s *Swap) CurrentBTCSpendTxID(fundTxid string, vout uint32, kind string) string {
	if kb, ok := s.btcBackend.(btcKeeperBackend); ok {
		return kb.CurrentBTCSpendTxID(fundTxid, vout, kind)
	}
	return ""
}

// RefundSEQLeg builds (but does not broadcast) the SEQ-leg CLTV refund for Bob,
// at the given nLockTime. Returns the raw tx hex so callers can demonstrate the
// pre-timeout rejection and the post-timeout acceptance.
func (s *Swap) RefundSEQLeg(leg *LegLock, bobRefund *Key, nLockTime uint32, fee uint64) (string, error) {
	addr, err := s.spends.address(s.seq.rpc, leg.Funded, "refund")
	if err != nil {
		return "", err
	}
	dest, err := s.seq.addressScript(addr)
	if err != nil {
		return "", err
	}
	return s.seqLeg.Refund(leg.Script, ElementsSpendInput{
		TxID:    leg.Funded.TxID,
		Vout:    leg.Funded.Vout,
		Amount:  leg.Funded.Amount,
		AssetID: leg.Funded.AssetID,
		DestSPK: dest,
		Fee:     fee,
	}, nLockTime, bobRefund)
}

// RefundBTCLeg builds, broadcasts, and returns the txid of the BTC-leg CLTV
// refund (ELSE branch) at the given nLockTime. It is the reverse-direction
// (asset->BTC) mirror of RefundSEQLeg: the maker funds the BTC leg, so it must
// be able to reclaim that BTC after btcLocktime if the taker never funds/claims
// the SEQ leg. Delegates to the BTC backend (Elements or Bitcoin tx format).
func (s *Swap) RefundBTCLeg(leg *LegLock, makerRefund *Key, nLockTime uint32, fee uint64) (string, error) {
	return s.btcBackend.RefundBTCLeg(leg, makerRefund, nLockTime, fee)
}

// SecretHex returns the swap preimage as hex (Alice side only).
func (s *Swap) SecretHex() string { return toHex(s.hash.SecretCopy()) }
