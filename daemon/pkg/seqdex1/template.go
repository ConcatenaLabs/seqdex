package seqdex1

import (
	"encoding/binary"
	"fmt"
)

// TemplateID is the payload's template_id_u8. It names one version of one
// covenant template, and so fixes the length of raw_tapdata_bytes.
//
// A template whose data leaf changes takes a new id; an id is never reused.
// seqdex/guarded-order and PayLockCovenantTerms have no id yet: no published
// template of either commits FEE_BPS and FEE_SCRIPT in its data leaf, so there
// is no layout to pin and the codec refuses them as unknown.
type TemplateID uint8

const (
	TemplateOrder      TemplateID = 0x01 // seqdex/order version 4
	TemplatePool       TemplateID = 0x02 // seqdex/pool version 3
	TemplateRoundOrder TemplateID = 0x03 // seqdex/round-order version 2
)

// Data leaf sizes. Every integer in a data leaf is big-endian.
//
//	order:       ASSET_A:32 ASSET_B:32 RATE_NUM:8 RATE_DEN:8 MIN_LOT:8 MAKER:32
//	             EXPIRY:4 REFUND_KEY:32 FEE_BPS:8 FEE_SCRIPT:32
//	pool:        BASE:32 QUOTE:32 BID_NUM:8 BID_DEN:8 ASK_NUM:8 ASK_DEN:8 MIN_LOT:8
//	             RESERVE_BASE:8 RESERVE_QUOTE:8 MAKER_KEY:32 FEE_BPS:8 FEE_SCRIPT:32
//	round-order: ASSET_A:32 ASSET_B:32 LIMIT_NUM:8 LIMIT_DEN:8 MIN_LOT:8 MAKER:32
//	             EXPIRY:4 REFUND_KEY:32 CLEARER:32 FEE_BPS:8 FEE_SCRIPT:32
const (
	OrderTapDataLen      = 196
	PoolTapDataLen       = 192
	RoundOrderTapDataLen = 228
)

// TapDataLen is the exact length of the template's raw_tapdata_bytes.
func (id TemplateID) TapDataLen() (int, error) {
	switch id {
	case TemplateOrder:
		return OrderTapDataLen, nil
	case TemplatePool:
		return PoolTapDataLen, nil
	case TemplateRoundOrder:
		return RoundOrderTapDataLen, nil
	}
	return 0, fmt.Errorf("%w 0x%02x", ErrTemplate, uint8(id))
}

// TapData is what relay policy reads of a data leaf.
type TapData struct {
	Template TemplateID
	// AssetA is what the coin sells and AssetB what a fill pays in, in internal
	// byte order. On a pool they are BASE and QUOTE.
	AssetA, AssetB [32]byte
	// RateNum atoms of AssetB are asked for every RateDen atoms of AssetA: an
	// order's rate, a round order's limit, a pool's ask.
	RateNum, RateDen uint64
	// BidNum and BidDen are a pool's bid, in the same units; zero elsewhere.
	BidNum, BidDen uint64
	MinLot         uint64   // in atoms of AssetA
	MakerHash      [32]byte // SHA256(maker_payout_spk); zero on a pool, which has none
	FeeBPS         uint64
	FeeScript      [32]byte // SHA256 of the fee destination scriptPubKey
}

// DecodeTapData reads the data leaf of a template. It checks only the length;
// Policy judges the terms.
func DecodeTapData(id TemplateID, raw []byte) (*TapData, error) {
	n, err := id.TapDataLen()
	if err != nil {
		return nil, err
	}
	if len(raw) != n {
		return nil, fmt.Errorf("%w: %d bytes for template 0x%02x, not %d", ErrTapDataLen, len(raw), uint8(id), n)
	}
	u64 := func(at int) uint64 { return binary.BigEndian.Uint64(raw[at:]) }
	t := &TapData{Template: id, FeeBPS: u64(n - 40)}
	copy(t.AssetA[:], raw[0:32])
	copy(t.AssetB[:], raw[32:64])
	copy(t.FeeScript[:], raw[n-32:])
	if id == TemplatePool {
		t.BidNum, t.BidDen, t.RateNum, t.RateDen, t.MinLot = u64(64), u64(72), u64(80), u64(88), u64(96)
		return t, nil
	}
	t.RateNum, t.RateDen, t.MinLot = u64(64), u64(72), u64(80)
	copy(t.MakerHash[:], raw[88:120])
	return t, nil
}
