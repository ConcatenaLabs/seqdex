// Package subgates checks submarine swap timing and outpoint-bound payment policy.
package subgates

const (
	DefaultAnchorDepth = 3

	// Bitcoin blocks, including the liveness budget for the 0xe7 lookback.
	DefaultRevLockBTC   = 24
	FloorDepthBTC       = 18
	DefaultBTCSettle    = 12
	MinRevIncomingBTC   = DefaultRevLockBTC + FloorDepthBTC + (DefaultAnchorDepth - 1) + DefaultBTCSettle
	TakerClaimCutoffBTC = 3

	DefaultPayWindowBTC   = 2
	DefaultRouteMaxBTC    = 144
	DefaultBTCClaim       = 12
	NormalRefundOffsetBTC = (DefaultAnchorDepth - 1) + DefaultPayWindowBTC + DefaultRouteMaxBTC + DefaultBTCClaim

	// Sequentia blocks for OP_CLTV.
	DefaultSeqRev       = 240
	DefaultSeqFinal     = 60
	DefaultSeqSettle    = 60
	DefaultSeqClaim     = DefaultSeqFinal + DefaultSeqSettle
	MinRevIncomingSeq   = DefaultSeqRev + DefaultSeqFinal + DefaultSeqSettle
	TakerClaimCutoffSeq = 30

	DefaultSeqRouteMax     = 1440
	MinNormalSeqLockOffset = DefaultSeqRouteMax + DefaultSeqClaim
)

// Rejection identifies the first failed policy check.
type Rejection string

func (r Rejection) Error() string { return string(r) }

const (
	ErrNotPoSFinal        Rejection = "transaction lacks proof-of-stake finality"
	ErrAnchorNotStanding  Rejection = "anchor is not standing"
	ErrUnresolvedConflict Rejection = "unresolved conflict"
	ErrChainInoperative   Rejection = "chain is not operational"
	ErrRawHeaderBehind    Rejection = "raw header anchor precedes transaction anchor"
	ErrBTCTipBehind       Rejection = "Bitcoin tip precedes transaction anchor"
	ErrAnchorTooShallow   Rejection = "insufficient anchor depth"
	ErrZeroAnchorDepth    Rejection = "anchor depth budget must be positive"
	ErrHeightOverflow     Rejection = "block height exceeds uint32"
	ErrIncomingTooShort   Rejection = "incoming expiry too early"
	ErrRefundTooEarly     Rejection = "insufficient time before refund"
	ErrRefundLockDomain   Rejection = "refund locktime is not a block height"
)

// FinalitySnapshot describes a single view of the transaction and both tips.
type FinalitySnapshot struct {
	PoSFinal              bool   `json:"pos_final"`
	AnchorStatus          string `json:"anchor_status"`
	UnresolvedConflict    bool   `json:"unresolved_conflict"`
	ChainOperational      bool   `json:"chain_operational"`
	RawHeaderAnchorHeight uint32 `json:"raw_header_anchor_height"`
	TxAnchorHeight        uint32 `json:"tx_anchor_height"`
	BTCTip                uint32 `json:"btc_tip"`
	SeqTip                uint32 `json:"seq_tip"`
}

// anchorDepth includes the anchor block itself. Check tip ordering first.
// An anchor at height zero can have 2^32 confirmations.
func (s FinalitySnapshot) anchorDepth() uint64 {
	return uint64(s.BTCTip-s.TxAnchorHeight) + 1
}

// VerifySeqLegSafe checks finality before an irreversible Lightning action.
func VerifySeqLegSafe(s FinalitySnapshot, minAnchorDepth uint32) error {
	switch {
	case !s.PoSFinal:
		return ErrNotPoSFinal
	case s.AnchorStatus != "standing":
		return ErrAnchorNotStanding
	case s.UnresolvedConflict:
		return ErrUnresolvedConflict
	case !s.ChainOperational:
		return ErrChainInoperative
	case s.RawHeaderAnchorHeight < s.TxAnchorHeight:
		return ErrRawHeaderBehind
	case s.BTCTip < s.TxAnchorHeight:
		return ErrBTCTipBehind
	case s.anchorDepth() < uint64(minAnchorDepth):
		return ErrAnchorTooShallow
	}
	return nil
}

// Params holds explicit block budgets. Start with DefaultParams when tuning
// individual margins. DAnchor counts Bitcoin confirmations in both modes.
type Params struct {
	DAnchor uint32

	RevLockBTC, FloorBTC, BTCSettle     uint32
	PayWindowBTC, RouteMaxBTC, BTCClaim uint32

	SeqRev, SeqFinal, SeqSettle uint32
	SeqRouteMax, SeqClaim       uint32
}

// DefaultParams returns the baseline budgets from section 4.4.
func DefaultParams() Params {
	return Params{
		DAnchor:    DefaultAnchorDepth,
		RevLockBTC: DefaultRevLockBTC, FloorBTC: FloorDepthBTC, BTCSettle: DefaultBTCSettle,
		PayWindowBTC: DefaultPayWindowBTC, RouteMaxBTC: DefaultRouteMaxBTC, BTCClaim: DefaultBTCClaim,
		SeqRev: DefaultSeqRev, SeqFinal: DefaultSeqFinal, SeqSettle: DefaultSeqSettle,
		SeqRouteMax: DefaultSeqRouteMax, SeqClaim: DefaultSeqClaim,
	}
}

// addBlocks rejects deadlines that cannot be represented on the block clock.
func addBlocks(height uint32, margins ...uint32) (uint32, error) {
	for _, margin := range margins {
		if margin > ^uint32(0)-height {
			return 0, ErrHeightOverflow
		}
		height += margin
	}
	return height, nil
}

// CheckReverseBTCIncoming checks the held BTC-LN expiry before locking assets.
func CheckReverseBTCIncoming(aLock, eIn uint32, p Params) error {
	if p.DAnchor == 0 {
		return ErrZeroAnchorDepth
	}
	min, err := addBlocks(aLock, p.RevLockBTC, p.FloorBTC, p.DAnchor-1, p.BTCSettle)
	if err != nil {
		return err
	}
	if eIn < min {
		return ErrIncomingTooShort
	}
	return nil
}

// CanTakerClaimReverseBTC applies the operational claim broadcast cutoff.
func CanTakerClaimReverseBTC(btcTip, fRefund uint32) bool {
	return uint64(btcTip)+TakerClaimCutoffBTC <= uint64(fRefund)
}

// ShouldSettleReverseBTCLate permits shallow burial only when waiting for
// the remaining confirmations would consume the settlement margin.
func ShouldSettleReverseBTCLate(s FinalitySnapshot, eIn uint32, p Params) bool {
	if p.DAnchor == 0 || VerifySeqLegSafe(s, 1) != nil {
		return false
	}
	depth := s.anchorDepth()
	if depth >= uint64(p.DAnchor) {
		return true
	}
	return inSettlementWindow(s.BTCTip, eIn, p.BTCSettle, uint64(p.DAnchor)-depth)
}

// inSettlementWindow checks 0 <= expiry - tip < settle + wait so shallow
// settlement stays enabled even if remaining margin drops below settle.
// The callers bound wait by a uint32 block count.
func inSettlementWindow(tip, expiry, settle uint32, wait uint64) bool {
	if expiry < tip {
		return false
	}
	return uint64(expiry-tip) < uint64(settle)+wait
}

// NormalBTCRefundFloor computes the earliest acceptable 0xe7 refund floor.
func NormalBTCRefundFloor(aLock uint32, p Params) (uint32, error) {
	if p.DAnchor == 0 {
		return 0, ErrZeroAnchorDepth
	}
	return addBlocks(aLock, p.DAnchor-1, p.PayWindowBTC, p.RouteMaxBTC, p.BTCClaim)
}

// CheckOutgoingBTCPay reserves the claim margin after the entire route.
func CheckOutgoingBTCPay(btcPayTip, routeCLTVDelta, fRefund, btcClaim uint32) error {
	if uint64(btcPayTip)+uint64(routeCLTVDelta)+uint64(btcClaim) > uint64(fRefund) {
		return ErrRefundTooEarly
	}
	return nil
}

// CheckReverseSeqIncoming checks the held SeqLN expiry on the Sequentia clock.
func CheckReverseSeqIncoming(hSeqLock, eSeqIn uint32, p Params) error {
	min, err := addBlocks(hSeqLock, p.SeqRev, p.SeqFinal, p.SeqSettle)
	if err != nil {
		return err
	}
	if eSeqIn < min {
		return ErrIncomingTooShort
	}
	return nil
}

// ShouldSettleReverseSeqLate uses a fixed 30 Sequentia blocks of warning
// for shallow claims, independent of the number of Bitcoin blocks missing.
func ShouldSettleReverseSeqLate(s FinalitySnapshot, eSeqIn uint32, p Params) bool {
	if p.DAnchor == 0 || VerifySeqLegSafe(s, 1) != nil {
		return false
	}
	return s.anchorDepth() >= uint64(p.DAnchor) ||
		inSettlementWindow(s.SeqTip, eSeqIn, p.SeqSettle, 30)
}

// CanTakerClaimReverseSeq applies the operational cutoff before OP_CLTV.
func CanTakerClaimReverseSeq(seqTip, lSeqRefund uint32) bool {
	return lSeqRefund < lockTimeThreshold &&
		uint64(seqTip)+TakerClaimCutoffSeq <= uint64(lSeqRefund)
}

// CheckNormalSeqRefund reserves the full SeqLN route and claim budgets.
func CheckNormalSeqRefund(hSeqPayTip, lSeqRefund uint32, p Params) error {
	if lSeqRefund >= lockTimeThreshold {
		return ErrRefundLockDomain
	}
	min, err := addBlocks(hSeqPayTip, p.SeqRouteMax, p.SeqClaim)
	if err != nil {
		return err
	}
	if lSeqRefund < min {
		return ErrRefundTooEarly
	}
	return nil
}
