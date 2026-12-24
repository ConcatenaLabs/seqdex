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
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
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
	Log    func(format string, args ...interface{})
	// BeforeBroadcast, when set, runs on the taker just before it asks the
	// policy server to broadcast (tests hold a trade there).
	BeforeBroadcast func()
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
	if d.AssetB == d.Party.Asset {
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

func outpoints(cs []restricted.Coin) []restricted.Outpoint {
	var ops []restricted.Outpoint
	for _, c := range cs {
		ops = append(ops, restricted.Outpoint{Txid: c.Txid, Vout: c.Vout})
	}
	return ops
}

// unsignedFrom reads a trade's hex with the coins its inputs spend.
func unsignedFrom(n *restricted.Node, raw string) (*restricted.Unsigned, error) {
	u, err := restricted.ParseTx(raw)
	if err != nil {
		return nil, err
	}
	var ops []restricted.Outpoint
	for _, in := range u.Tx.Inputs {
		ops = append(ops, restricted.InputOutpoint(in))
	}
	if u.Coins, err = coinsAt(n, ops); err != nil {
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
	takerEnclave, err := p.Policy.EnclaveScript(req.TakerAID, p.Asset)
	if err != nil {
		sendXcFail(d.Crypter, send, "not_eligible", "your account is not known to the asset's policy server")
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
	if e, err := p.Policy.Eligible(p.Asset, buyer, seller, d.Value); err != nil || !e.Eligible {
		sendXcFail(d.Crypter, send, "not_eligible", "the asset's policy server does not admit this trade now")
		return "", fmt.Errorf("not eligible: %v %+v", err, e)
	}
	var mine []restricted.Coin
	var change []byte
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
			mine = append(mine, c)
			sum += c.Value
		}
		if sum < d.Value {
			sendXcFail(d.Crypter, send, "unavailable", "the maker no longer holds this amount")
			return "", fmt.Errorf("the enclave holds %d of %d", sum, d.Value)
		}
	} else {
		if mine, err = p.Node.WalletCoins(d.AssetB, d.Price); err != nil {
			sendXcFail(d.Crypter, send, "unavailable", "the maker cannot pay now")
			return "", err
		}
		defer func() { _ = p.Node.Unlock(mine) }()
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
	owns, err := p.Node.WalletOutpoints()
	if err != nil {
		return "", err
	}
	a, _ := restricted.ReverseHex(p.Asset)
	b, _ := restricted.ReverseHex(d.AssetB)
	side := restricted.TradeSide{Offered: mine, WalletOwns: owns, FeeFloor: d.feeFloor}
	if sell {
		side.Ours, side.Gives = [][]byte{myEnclave, recv}, map[[32]byte]uint64{a: d.Value}
		side.Gets = []restricted.Out{{Asset: b, Value: d.Price, Script: recv}}
	} else {
		side.Ours, side.Gives = [][]byte{myEnclave, change}, map[[32]byte]uint64{b: d.Price}
		side.Gets = []restricted.Out{{Asset: a, Value: d.Value, Script: myEnclave}}
	}
	if err = restricted.CheckTrade(u, side); err != nil {
		sendXcFail(d.Crypter, send, "bad_tx", err.Error())
		return "", err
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
	var sellerExp int64
	if sell {
		sellerExp = p.Node.Now().Add(d.Expiry).Unix()
		sigs, es, err := p.SellerSigs(u, sellerIns, sellerExp)
		if err != nil {
			return "", err
		}
		if err := sendXc(&XcMsg{Type: XcDvpSigned, UserSigs: sigs, ExpiresAt: sellerExp, ExpirySig: es}, d.Crypter, send); err != nil {
			return "", err
		}
	} else {
		if err := p.Node.SignOffered(u, mine); err != nil {
			sendXcFail(d.Crypter, send, "bad_tx", err.Error())
			return "", err
		}
		raw, _ := u.Hex()
		if err := sendXc(&XcMsg{Type: XcDvpSigned, DvpTx: raw}, d.Crypter, send); err != nil {
			return "", err
		}
	}
	d.logf("signed the trade %s; waiting for it to be mined", txid)
	return d.awaitTrade(u, txid, sell, sellerExp, mine)
}

// awaitTrade waits for a signed trade to become final (its confirming block
// certified and its Bitcoin anchor buried to MinAnchorDepth). If a paying
// maker's trade disappears from both chain and mempool before finality (e.g.
// un-mined by a reorg and evicted from mempool), or is not mined in time, the
// payer abandons it in the wallet and spends its coin home, reporting whichever
// of the trade or respend becomes final; any trade that may still be mined or
// is confirmed but not yet final is reported pending (ErrDvPPending), never
// done and never failed.
func (d *RestrictedDvP) awaitTrade(u *restricted.Unsigned, txid string, sell bool, sellerExp int64, mine []restricted.Coin) (string, error) {
	p := d.Party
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

	seen := false
	confirmedBlock := ""
	start := time.Now()
	initialDeadline := start.Add(d.Wait)
	maxDeadline := start.Add(d.Wait + 3*d.FinalityWait)
	var finalityDeadline time.Time
	var lastStatus restricted.TxStatus
	var lastErr error

	for {
		ts, err := p.Node.TxStatus(txid)
		lastStatus, lastErr = ts, err
		if err == nil {
			if ts.InChain {
				seen = true
				if ts.BlockHash != confirmedBlock {
					confirmedBlock = ts.BlockHash
					finalityDeadline = time.Now().Add(d.FinalityWait)
					if finalityDeadline.After(maxDeadline) {
						finalityDeadline = maxDeadline
					}
					d.logf("trade %s confirmed in %s; waiting for certification and anchor depth %d", txid, ts.BlockHash, d.MinAnchorDepth)
				}
				if ts.Final(d.MinAnchorDepth) {
					return txid, nil
				}
			} else if ts.InMempool {
				seen = true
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
	if ts, err := p.Node.TxStatus(txid); err == nil {
		lastStatus, lastErr = ts, nil
		if ts.Final(d.MinAnchorDepth) {
			return txid, nil
		}
		if ts.InChain {
			return "", fmt.Errorf("%w: the trade %s is confirmed in %s (certified=%v, anchor depth %d of %d) and is not yet final",
				ErrDvPPending, txid, ts.BlockHash, !ts.CertPresent || ts.Certified, ts.AnchorDepth, d.MinAnchorDepth)
		}
		if ts.InMempool {
			seen = true
		}
	} else {
		lastErr = err
		return "", fmt.Errorf("%w: could not confirm final status of trade %s: %v", ErrDvPPending, txid, err)
	}

	if !sell && len(mine) > 0 {
		// When the trade is definitively absent from both chain and mempool,
		// mark it abandoned in the wallet so the wallet stops hiding its inputs
		// and stops rebroadcasting it while we respend our coin home.
		if lastErr == nil && !lastStatus.InChain && !lastStatus.InMempool {
			if aerr := p.Node.AbandonTransaction(txid); aerr != nil {
				d.logf("abandoning trade %s in wallet failed: %v", txid, aerr)
			}
		}
		// The payer's signatures do not expire: spend its coin home, so the
		// trade can never be mined. The trade signals no replacement, so the
		// spend is refused while this node's mempool holds the trade, and the
		// trade stays pending. Another node may still hold the trade and mine
		// it first: report only what a certified, anchor-buried block shows.
		rt, rerr := p.Node.Respend(mine[0], d.FeeAsset, d.RfaPerVb, dvpFeeVBytes)
		if rerr == nil {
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
				tsTx, errTx := p.Node.TxStatus(txid)
				lastTxErr = errTx
				if errTx == nil {
					if tsTx.Final(d.MinAnchorDepth) {
						return txid, nil
					}
					if tsTx.InChain && tsTx.BlockHash != txBlock {
						txBlock = tsTx.BlockHash
						extendFinality()
					}
				}
				tsRt, errRt := p.Node.TxStatus(rt)
				lastRtErr = errRt
				if errRt == nil {
					if tsRt.Final(d.MinAnchorDepth) {
						if errTx == nil && !tsTx.InChain && !tsTx.InMempool {
							if aerr := p.Node.AbandonTransaction(txid); aerr != nil {
								d.logf("abandoning trade %s after respend %s finalized failed: %v", txid, rt, aerr)
							}
						}
						return "", fmt.Errorf("the trade %s was not mined; its coin was respent home in %s, so it never can be", txid, rt)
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
				return "", fmt.Errorf("%w: could not confirm finality of trade %s (err=%v) or respend %s (err=%v)", ErrDvPPending, txid, lastTxErr, rt, lastRtErr)
			}
			return "", fmt.Errorf("%w: the trade %s is not final, nor yet the respend %s of its coin; either may be", ErrDvPPending, txid, rt)
		}
		d.logf("respending the coin of trade %s failed: %v", txid, rerr)
	}

	ts, err := p.Node.TxStatus(txid)
	if err != nil {
		return "", fmt.Errorf("%w: could not confirm final status of trade %s: %v", ErrDvPPending, txid, err)
	}
	if ts.Final(d.MinAnchorDepth) {
		return txid, nil
	}
	if ts.InChain {
		return "", fmt.Errorf("%w: the trade %s is confirmed in %s (certified=%v, anchor depth %d of %d) and is not yet final",
			ErrDvPPending, txid, ts.BlockHash, !ts.CertPresent || ts.Certified, ts.AnchorDepth, d.MinAnchorDepth)
	}
	if ts.InMempool || seen {
		if spent, serr := p.Node.AnySpent(u); serr != nil || !spent {
			return "", fmt.Errorf("%w: the trade %s was broadcast and may still be mined; it is not failed", ErrDvPPending, txid)
		}
	}
	if sell {
		if seen {
			return "", fmt.Errorf("the trade %s was not mined; an input was spent elsewhere", txid)
		}
		if sellerExp > 0 && p.Node.Now().Unix() < sellerExp {
			return "", fmt.Errorf("%w: the trade %s was not mined yet; its signatures do not expire until %d", ErrDvPPending, txid, sellerExp)
		}
		// The server refuses the trade from the expiry on, and it never
		// broadcast it.
		return "", fmt.Errorf("the trade %s was not mined; its signatures expired", txid)
	}
	return "", fmt.Errorf("%w: the trade %s was not finalized, and its coin could not be respent", ErrDvPPending, txid)
}

// RunTakerRestrictedDvP lifts a maker's asset quote. makerSells: the taker
// buys the restricted asset, paying to makerRecv; otherwise it sells it. It
// returns the txid the policy server broadcast.
func RunTakerRestrictedDvP(d *RestrictedDvP, makerAID string, makerSells bool, makerRecv []byte, send XcSend, recv XcRecv) (string, error) {
	if err := d.defaults(); err != nil {
		return "", err
	}
	p := d.Party
	if d.FeeAsset == "" || d.FeeAsset == p.Asset {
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
	theirs, err := coinsAt(p.Node, m.DvpCoins)
	if err != nil {
		return "", err
	}
	owns, err := p.Node.WalletOutpoints()
	if err != nil {
		return "", err
	}
	for _, c := range theirs {
		if owns[c.Txid+":"+fmt.Sprint(c.Vout)] || bytes.Equal(c.Script, myEnclave) {
			sendXcFail(d.Crypter, send, "bad_terms", "the maker's coins include ours")
			return "", fmt.Errorf("%w: the maker names %s:%d, a coin of ours", ErrXcBadTerms, c.Txid, c.Vout)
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
	defer func() { _ = p.Node.Unlock(locked) }()
	feeCoins, err := p.Node.WalletCoins(d.FeeAsset, fee)
	if err != nil {
		return "", err
	}
	locked = append(locked, feeCoins...)
	feeChange, err := p.Node.NewScript()
	if err != nil {
		return "", err
	}
	side := restricted.TradeSide{WalletOwns: owns, FeeFloor: d.feeFloor}
	plan := restricted.DvP{Asset: a, Value: d.Value, AssetB: b, Price: d.Price, FeeCoins: feeCoins, FeeAsset: fa, Fee: fee, FeeChange: feeChange}
	if makerSells {
		for _, c := range theirs {
			if c.Asset != a || !bytes.Equal(c.Script, makerEnclave) {
				return "", fmt.Errorf("%w: the maker's coins are not its enclave's", ErrXcBadTerms)
			}
		}
		pay, err := p.Node.WalletCoins(d.AssetB, d.Price)
		if err != nil {
			return "", err
		}
		locked = append(locked, pay...)
		ch, err := p.Node.NewScript()
		if err != nil {
			return "", err
		}
		plan.SellerCoins, plan.SellerEnclave, plan.SellerRecv = theirs, makerEnclave, makerRecv
		plan.BuyerCoins, plan.BuyerEnclave, plan.BuyerChange = pay, myEnclave, ch
		side.Offered = append(append([]restricted.Coin{}, pay...), feeCoins...)
		side.Ours = [][]byte{myEnclave, ch, feeChange}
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
			sell = append(sell, c)
			sum += c.Value
		}
		recvB, err := p.Node.NewScript()
		if err != nil {
			return "", err
		}
		plan.SellerCoins, plan.SellerEnclave, plan.SellerRecv = sell, myEnclave, recvB
		plan.BuyerCoins, plan.BuyerEnclave, plan.BuyerChange = theirs, makerEnclave, mc
		side.Offered = append(append([]restricted.Coin{}, sell...), feeCoins...)
		side.Ours = [][]byte{myEnclave, recvB, feeChange}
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
	raw, _ := u.Hex()
	if err := sendXc(&XcMsg{Type: XcDvpTx, DvpTx: raw}, d.Crypter, send); err != nil {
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
		if perr != nil || signed.Txid() != u.Txid() {
			return "", fmt.Errorf("%w: the maker signed another transaction", ErrXcBadTerms)
		}
		// The maker's witnesses are taken on the maker's inputs only.
		for _, i := range restricted.OfferedInputs(u, theirs) {
			u.Tx.Inputs[i].Witness = signed.Tx.Inputs[i].Witness
		}
		if err := p.Node.SignOffered(u, side.Offered); err != nil {
			sendXcFail(d.Crypter, send, "bad_terms", err.Error())
			return "", fmt.Errorf("%w: %v", ErrXcBadTerms, err)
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
