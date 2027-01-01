package main

import (
	"fmt"

	"github.com/aejkcs50/seqdex/daemon/pkg/subgates"
)

// FinalityProvider reads a fresh snapshot at preflight and again at execution.
// Implementations must be safe for concurrent calls because crossings for
// different pairs run concurrently.
type FinalityProvider func() (subgates.FinalitySnapshot, error)

func resolveSubmarineParams(p subgates.Params) subgates.Params {
	if p == (subgates.Params{}) {
		return subgates.DefaultParams()
	}
	return p
}

// SubmarineClockGate checks finality before starting the driver. The swap's
// lock, expiry and route are only known during the driver's handshake.
func (c *Caps) SubmarineClockGate(family Family) error {
	if c.Finality == nil || (family != FamSubmarine && family != FamSubAsset) {
		return nil
	}
	s, err := c.Finality()
	if err != nil {
		return fmt.Errorf("submarine finality snapshot: %w", err)
	}
	p := resolveSubmarineParams(c.SubmarineParams)
	if p.DAnchor == 0 {
		return subgates.ErrZeroAnchorDepth
	}
	return subgates.VerifySeqLegSafe(s, p.DAnchor)
}

// SubmarineLegInput uses Bitcoin heights for FamSubmarine and Sequentia
// heights for FamSubAsset with an on-chain asset quote.
type SubmarineLegInput struct {
	Family           Family
	Side             Side
	Snapshot         subgates.FinalitySnapshot
	MinAnchorDepth   uint32
	Params           subgates.Params
	IncomingExpiry   uint32
	AnchorLockHeight uint32
	RefundHeight     uint32
	RouteCLTVDelta   uint32
}

// A reverse taker pays over Lightning. BTC-LN buys the base asset on an
// ask, while asset-LN sells the base asset into a bid.
func reverseSubmarine(family Family, side Side) bool {
	return family == FamSubmarine && side == SideAsk ||
		family == FamSubAsset && side == SideBid
}

// CheckSubmarineEntryGate checks finality before the direction's deadline.
func CheckSubmarineEntryGate(in SubmarineLegInput) error {
	p := resolveSubmarineParams(in.Params)
	depth := in.MinAnchorDepth
	if depth == 0 {
		depth = p.DAnchor
	}
	if depth == 0 {
		return subgates.ErrZeroAnchorDepth
	}
	if err := subgates.VerifySeqLegSafe(in.Snapshot, depth); err != nil {
		return err
	}
	switch {
	case reverseSubmarine(in.Family, in.Side):
		if in.Family == FamSubmarine {
			return subgates.CheckReverseBTCIncoming(in.AnchorLockHeight, in.IncomingExpiry, p)
		}
		return subgates.CheckReverseSeqIncoming(in.AnchorLockHeight, in.IncomingExpiry, p)
	case in.Family == FamSubmarine && in.Side == SideBid:
		floor, err := subgates.NormalBTCRefundFloor(in.AnchorLockHeight, p)
		if err != nil {
			return err
		}
		if in.RefundHeight < floor {
			return subgates.ErrRefundTooEarly
		}
		return subgates.CheckOutgoingBTCPay(in.Snapshot.BTCTip, in.RouteCLTVDelta, in.RefundHeight, p.BTCClaim)
	case in.Family == FamSubAsset && in.Side == SideAsk:
		return subgates.CheckNormalSeqRefund(in.Snapshot.SeqTip, in.RefundHeight, p)
	default:
		return fmt.Errorf("unsupported submarine family %d or side %d", in.Family, in.Side)
	}
}

// SettlementDecision distinguishes full burial from a late reverse settlement.
type SettlementDecision int

const (
	SettlementDefer SettlementDecision = iota
	SettlementFull
	SettlementLate
)

// DecideReverseSettlement permits shallow settlement only in the late window.
func DecideReverseSettlement(family Family, side Side, s subgates.FinalitySnapshot, expiry uint32, p subgates.Params) SettlementDecision {
	p = resolveSubmarineParams(p)
	if !reverseSubmarine(family, side) || p.DAnchor == 0 {
		return SettlementDefer
	}
	switch subgates.VerifySeqLegSafe(s, p.DAnchor) {
	case nil:
		return SettlementFull
	case subgates.ErrAnchorTooShallow:
		if family == FamSubmarine && subgates.ShouldSettleReverseBTCLate(s, expiry, p) ||
			family == FamSubAsset && subgates.ShouldSettleReverseSeqLate(s, expiry, p) {
			return SettlementLate
		}
	}
	return SettlementDefer
}

// CanClaimReverse applies the taker's broadcast cutoff on the selected clock.
func CanClaimReverse(isBTC bool, tip, refund uint32) bool {
	if isBTC {
		return subgates.CanTakerClaimReverseBTC(tip, refund)
	}
	return subgates.CanTakerClaimReverseSeq(tip, refund)
}
