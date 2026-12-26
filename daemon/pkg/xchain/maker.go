package xchain

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"
)

// ⚠ THIS FILE IS LIVE. Its previous header said these helpers served "the
// daemon's XchainService", the retired RFQ rail — that was already false when it
// was written, and the rail itself is now deleted. The real consumers are the
// order-book COURIER drivers: daemon/internal/seqob/client/xdriver*.go and the
// seqob-cli/seqob-maker/seqob-settler commands, every one of which reaches
// Swap.InjectSecret through here. Do not sweep this file as dead code, and judge
// it by reachability from those entry points rather than by its name.
//
// This file adds the MAKER-role helpers. The orchestrator (orchestrator.go)
// drives BOTH swap roles in one process for the mechanism proof; a maker
// process, by contrast, plays only the counterparty/maker side. The maker:
//
//   - VERIFIES the taker's already-funded BTC leg (it does NOT fund it — the
//     taker, as initiator, locks the BTC leg first).
//   - LOCKS the SEQ leg with its own reserves (reusing Swap.LockSEQLeg).
//   - watches the SEQ chain for the taker's claim, EXTRACTS the preimage
//     (Chain.ExtractPreimage), and CLAIMS the BTC leg with it
//     (InjectSecret + Swap.ClaimBTCLeg).
//   - REFUNDS its SEQ leg after T_seq if the taker stalls (Swap.RefundSEQLeg).
//
// All of this is built on the existing primitives; nothing here re-implements
// the HTLC.

// InjectSecret fills in the preimage on a Swap's shared hashlock after the maker
// has read it off the taker's SEQ-leg claim. It verifies sha256(secret) == H
// before accepting it, so a malformed extraction can never produce a wrong-key
// claim. After this, Swap.ClaimBTCLeg can build the BTC redeem.
func (s *Swap) InjectSecret(secret []byte) error {
	if len(secret) != PreimageLen {
		return fmt.Errorf("%w: %d bytes", ErrBadPreimageLen, len(secret))
	}
	h := sha256.Sum256(secret)
	if !bytes.Equal(h[:], s.hash.Hash) {
		return fmt.Errorf("xchain: injected secret hashes to %x, want H=%x", h[:], s.hash.Hash)
	}
	s.hash.SetSecret(secret)
	return nil
}

// HashHex returns the swap hashlock H as hex (known to both parties).
func (s *Swap) HashHex() string { return toHex(s.hash.Hash) }

// VerifiedBTCLeg is the maker's view of the taker's BTC-leg HTLC, reconstructed
// and checked so the maker can later claim it.
type VerifiedBTCLeg struct {
	Leg            *LegLock
	Height         int64
	Confirmations  int
	ExpectedScript []byte
}

// VerifyBTCLeg checks that the taker's claimed BTC leg really is a Design-A HTLC
// that pays the agreed amount, embeds the agreed hashlock H, is claimable by the
// MAKER's claim key and refundable by the TAKER's refund key after btcLocktime,
// is funded to the matching P2SH, and is confirmed. It returns a *LegLock the
// maker can feed to ClaimBTCLeg once it has the secret.
//
// makerClaimPub is the maker's BTC-leg claim pubkey (from the quote);
// takerRefundPub is the taker's BTC-leg refund pubkey (from ProposeXchainSwap).
// providedScript is the redeemScript the taker sent; it must equal the script we
// recompute from (H, makerClaimPub, takerRefundPub, btcLocktime) byte-for-byte.
func (s *Swap) VerifyBTCLeg(
	hashH, makerClaimPub, takerRefundPub, providedScript []byte,
	btcLocktime uint32,
	txid string, vout uint32, amount uint64, assetID string,
	minConf int,
) (*VerifiedBTCLeg, error) {
	if !bytes.Equal(hashH, s.hash.Hash) {
		return nil, fmt.Errorf("%w: btc-leg H=%x != quote H=%x", ErrBTCLegInvalid, hashH, s.hash.Hash)
	}
	// Delegate the format-specific verification (Elements vs Bitcoin) to the BTC
	// backend: it recomputes the canonical Design-A script, locates the funded
	// HTLC P2SH output, and checks value/asset/confirmations in its own tx
	// format. The hashlock-vs-quote check above is format-agnostic.
	//
	// PROPAGATION-LAG POLL: a taker funds its leg and announces within seconds,
	// so a fresh 0-conf leg can reach us BEFORE the funding tx has propagated to
	// our own node — the backend's lookup then answers the not-found class
	// (ErrBTCLegNotSeen, rpc -5 "No such mempool or blockchain transaction").
	// That is not evidence the leg is invalid, so ONLY that class is polled out,
	// with a short backoff, bounded by verifyNotSeenWait. A tx that IS found but
	// mismatches the quote (wrong script/amount/asset) still fails immediately —
	// that is the fund-safety check and it must never be retried into passing.
	wait := s.verifyNotSeenWait
	if wait <= 0 {
		wait = DefaultVerifyNotSeenWait
	}
	deadline := time.Now().Add(wait)
	backoff := verifyNotSeenBackoffStart
	for {
		leg, err := s.btcBackend.VerifyBTCLeg(
			hashH, makerClaimPub, takerRefundPub, providedScript,
			btcLocktime, txid, vout, amount, assetID, minConf,
		)
		if err == nil || !errors.Is(err, ErrBTCLegNotSeen) {
			return leg, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			// The poll exhausted without the node ever seeing the tx. Wrap
			// ErrBTCLegInvalid so every caller treats it as terminal, with an
			// honest message: the tx was never SEEN here, not proven mismatched.
			return nil, fmt.Errorf("%w: funding tx %s not seen on this node within %s: %v",
				ErrBTCLegInvalid, txid, wait, err)
		}
		if backoff > remaining {
			backoff = remaining
		}
		time.Sleep(backoff)
		backoff *= 2
		if backoff > verifyNotSeenBackoffCap {
			backoff = verifyNotSeenBackoffCap
		}
	}
}

// DefaultVerifyNotSeenWait is how long VerifyBTCLeg tolerates the not-found
// class (the node has not seen the funding tx at all) before declaring the leg
// invalid. Long enough to absorb normal p2p propagation of a just-broadcast
// 0-conf funding; short enough that a tx that was never relayed still fails the
// session promptly.
const DefaultVerifyNotSeenWait = 30 * time.Second

// The not-seen poll's backoff: start short (the common case is a tx arriving
// within a few seconds), double up to a cap.
const (
	verifyNotSeenBackoffStart = 500 * time.Millisecond
	verifyNotSeenBackoffCap   = 4 * time.Second
)

// SetVerifyNotSeenWait overrides DefaultVerifyNotSeenWait for this swap
// (d <= 0 restores the default).
func (s *Swap) SetVerifyNotSeenWait(d time.Duration) { s.verifyNotSeenWait = d }

// WatchSEQClaim polls the SEQ chain for a spend of the SEQ-leg outpoint and,
// when found, extracts the preimage from its scriptSig. It returns the claim
// txid and the secret. It does NOT block forever; callers run it on a ticker.
//
// We detect the claim by asking the node for spends of the funding outpoint via
// gettxout (nil => spent) and then scanning recent blocks/mempool for the
// spender; to keep the MVP self-contained we instead accept the claim txid the
// taker can be observed to have broadcast, so the daemon scans by re-deriving it
// from the funding tx's spend. See SpenderOf.
// VerifiedSEQLeg is the maker's view of the taker's SEQ asset-leg HTLC in the
// REVERSE (asset->BTC) direction, reconstructed and checked so the maker can
// later claim it (revealing the secret). BlockHash is the Sequentia block that
// confirmed the leg, fed to VerifySeqLegSafe for the anchor-ordering gate.
type VerifiedSEQLeg struct {
	Leg            *LegLock
	Height         int64
	Confirmations  int
	BlockHash      string
	ExpectedScript []byte
}

// VerifySEQLeg is the reverse-direction mirror of VerifyBTCLeg: it checks that
// the taker's funded SEQ asset leg really is a Design-A HTLC paying the agreed
// asset+amount, embedding the agreed hashlock H, claimable by the MAKER's
// seq-claim key and refundable by the TAKER's seq-refund key after seqLocktime,
// funded to the matching P2SH, and confirmed. It returns a *LegLock (inside
// VerifiedSEQLeg) the maker feeds to ClaimSEQLeg once VerifySeqLegSafe passes.
//
// The SEQ leg is ALWAYS Elements-format (the anchored Sequentia node), so unlike
// VerifyBTCLeg this is not backend-pluggable; it runs directly against s.seqLeg
// + s.seq. makerSeqClaimPub is the maker's SEQ-leg claim pubkey (it generated H
// and will reveal the secret); takerSeqRefundPub is the taker's SEQ-leg refund
// pubkey; providedScript must equal the script we recompute byte-for-byte.
func (s *Swap) VerifySEQLeg(
	hashH, makerSeqClaimPub, takerSeqRefundPub, providedScript []byte,
	seqLocktime uint32,
	txid string, vout uint32, amount uint64, assetID string,
	minConf int,
) (*VerifiedSEQLeg, error) {
	if !bytes.Equal(hashH, s.hash.Hash) {
		return nil, fmt.Errorf("%w: seq-leg H=%x != quote H=%x", ErrSEQLegInvalid, hashH, s.hash.Hash)
	}
	want, err := s.seqLeg.MatchHTLCScript(providedScript, makerSeqClaimPub, takerSeqRefundPub, seqLocktime)
	if err != nil {
		return nil, err
	}
	if want == nil {
		cur, _ := s.seqLeg.HTLCScript(makerSeqClaimPub, takerSeqRefundPub, seqLocktime)
		return nil, fmt.Errorf("%w: redeemScript mismatch (want %x, got %x)", ErrSEQLegInvalid, cur, providedScript)
	}
	wantP2SH, err := s.seq.P2SHAddress(want)
	if err != nil {
		return nil, err
	}
	out, err := s.seq.OutputAt(txid, vout)
	if err != nil {
		// A txid the node has not seen yet is propagation lag, not a mismatch: the
		// counterparty announces at 0-conf. Only a tx that IS found and disagrees is
		// invalid. Mirrors the BTC backends' not-seen split.
		if isTxNotFoundRPC(err) {
			return nil, fmt.Errorf("%w: funding tx %s not yet seen by this node: %v", ErrSEQLegUnconfirmed, txid, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrSEQLegInvalid, err)
	}
	wantSPK, err := s.seq.AddressScriptPubKey(wantP2SH)
	if err != nil {
		return nil, err
	}
	if out.ScriptPubKeyHex != wantSPK {
		return nil, fmt.Errorf("%w: vout %d does not pay the HTLC P2SH", ErrSEQLegInvalid, vout)
	}
	if out.ValueAtoms != amount {
		return nil, fmt.Errorf("%w: seq-leg value %d != quoted %d", ErrSEQLegInvalid, out.ValueAtoms, amount)
	}
	if assetID != "" && out.AssetID != assetID {
		return nil, fmt.Errorf("%w: seq-leg asset %s != %s", ErrSEQLegInvalid, out.AssetID, assetID)
	}
	confs, err := s.seq.TxConfirmations(txid)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSEQLegInvalid, err)
	}
	if confs < minConf {
		return nil, fmt.Errorf("%w: seq-leg has %d confirmations, need %d", ErrSEQLegUnconfirmed, confs, minConf)
	}
	blockHash, err := s.seq.BlockHashOfTx(txid)
	if err != nil {
		return nil, err
	}
	height, err := s.seq.BlockCount()
	if err != nil {
		return nil, err
	}
	legHeight := height - int64(confs) + 1
	return &VerifiedSEQLeg{
		Leg: &LegLock{
			Script:   want,
			Funded:   &FundedHTLC{TxID: txid, Vout: vout, Amount: out.ValueAtoms, AssetID: out.AssetID},
			Locktime: seqLocktime,
		},
		Height:         legHeight,
		Confirmations:  confs,
		BlockHash:      blockHash,
		ExpectedScript: want,
	}, nil
}

func (s *Swap) WatchSEQClaim(seqLeg *LegLock) (claimTxid string, secret []byte, err error) {
	info, err := s.seq.SpenderInfo(seqLeg.Funded.TxID, seqLeg.Funded.Vout)
	if err != nil {
		return "", nil, err
	}
	if info == nil || info.TxID == "" {
		return "", nil, nil // not yet claimed
	}
	secret, err = s.seq.ExtractPreimageInBlock(info.TxID, info.BlockHash, s.hash.Hash)
	if err != nil {
		return info.TxID, nil, err
	}
	return info.TxID, secret, nil
}
