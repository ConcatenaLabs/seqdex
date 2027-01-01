package subgates

import (
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"testing"
)

const (
	max32 = ^uint32(0)
	max64 = ^uint64(0)
)

func checkErr(t *testing.T, got, want error) {
	t.Helper()
	if got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func snapshot(depth uint32) FinalitySnapshot {
	return FinalitySnapshot{
		PoSFinal: true, AnchorStatus: "standing", ChainOperational: true,
		RawHeaderAnchorHeight: 100, TxAnchorHeight: 100,
		BTCTip: 99 + depth, SeqTip: 5000,
	}
}

func TestFinalityRejections(t *testing.T) {
	for _, tc := range []struct {
		want   Rejection
		change func(*FinalitySnapshot)
	}{
		{ErrNotPoSFinal, func(s *FinalitySnapshot) { s.PoSFinal = false }},
		{ErrAnchorNotStanding, func(s *FinalitySnapshot) { s.AnchorStatus = "Standing" }},
		{ErrUnresolvedConflict, func(s *FinalitySnapshot) { s.UnresolvedConflict = true }},
		{ErrChainInoperative, func(s *FinalitySnapshot) { s.ChainOperational = false }},
		{ErrRawHeaderBehind, func(s *FinalitySnapshot) { s.RawHeaderAnchorHeight-- }},
		{ErrBTCTipBehind, func(s *FinalitySnapshot) { s.BTCTip = 99 }},
	} {
		t.Run(tc.want.Error(), func(t *testing.T) {
			for _, depth := range []uint32{1, 2, 3} {
				s := snapshot(depth)
				tc.change(&s)
				checkErr(t, VerifySeqLegSafe(s, 3), tc.want)
				if ShouldSettleReverseBTCLate(s, s.BTCTip+12, DefaultParams()) ||
					ShouldSettleReverseSeqLate(s, s.SeqTip+60, DefaultParams()) {
					t.Fatalf("settled despite %v at depth %d", tc.want, depth)
				}
			}
		})
	}
}

func TestFinalityDepth(t *testing.T) {
	checkErr(t, VerifySeqLegSafe(snapshot(1), 1), nil)
	checkErr(t, VerifySeqLegSafe(snapshot(2), DefaultAnchorDepth), ErrAnchorTooShallow)
	checkErr(t, VerifySeqLegSafe(snapshot(3), DefaultAnchorDepth), nil)
	checkErr(t, VerifySeqLegSafe(snapshot(4), DefaultAnchorDepth), nil)
	s := snapshot(1)
	s.TxAnchorHeight, s.BTCTip = 0, max32
	checkErr(t, VerifySeqLegSafe(s, max32), nil)
	s.TxAnchorHeight, s.RawHeaderAnchorHeight = max32, max32
	checkErr(t, VerifySeqLegSafe(s, 1), nil)
	checkErr(t, VerifySeqLegSafe(s, 2), ErrAnchorTooShallow)
	s.BTCTip = 0
	checkErr(t, VerifySeqLegSafe(s, 1), ErrBTCTipBehind)
}

func TestSubmarineBaselines(t *testing.T) {
	want := Params{
		DAnchor: 3, RevLockBTC: 24, FloorBTC: 18, BTCSettle: 12,
		PayWindowBTC: 2, RouteMaxBTC: 144, BTCClaim: 12,
		SeqRev: 240, SeqFinal: 60, SeqSettle: 60, SeqRouteMax: 1440, SeqClaim: 120,
	}
	if DefaultParams() != want || MinRevIncomingBTC != 56 || NormalRefundOffsetBTC != 160 ||
		MinRevIncomingSeq != 360 || MinNormalSeqLockOffset != 1560 {
		t.Fatalf("wrong baseline %+v", DefaultParams())
	}
}

func TestSubmarineDeadlines(t *testing.T) {
	custom := Params{
		DAnchor: 5, RevLockBTC: 25, FloorBTC: 19, BTCSettle: 15,
		PayWindowBTC: 3, RouteMaxBTC: 147, BTCClaim: 14,
		SeqRev: 245, SeqFinal: 61, SeqSettle: 63, SeqRouteMax: 1500, SeqClaim: 121,
	}
	for _, tc := range []struct {
		name            string
		check           func(uint32, uint32, Params) error
		baseline, tuned uint32
		early           error
	}{
		{"reverse BTC", CheckReverseBTCIncoming, 56, 63, ErrIncomingTooShort},
		{"reverse Seq", CheckReverseSeqIncoming, 360, 369, ErrIncomingTooShort},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, c := range []struct {
				p      Params
				offset uint32
			}{{DefaultParams(), tc.baseline}, {custom, tc.tuned}} {
				checkErr(t, tc.check(500, 500+c.offset-1, c.p), tc.early)
				checkErr(t, tc.check(500, 500+c.offset, c.p), nil)
				checkErr(t, tc.check(500, 500+c.offset+1, c.p), nil)
				checkErr(t, tc.check(max32-c.offset, max32, c.p), nil)
				checkErr(t, tc.check(max32-c.offset+1, max32, c.p), ErrHeightOverflow)
			}
		})
	}
	t.Run("normal Seq", func(t *testing.T) {
		for _, c := range []struct {
			p      Params
			offset uint32
		}{{DefaultParams(), 1560}, {custom, 1621}} {
			checkErr(t, CheckNormalSeqRefund(500, 500+c.offset-1, c.p), ErrRefundTooEarly)
			checkErr(t, CheckNormalSeqRefund(500, 500+c.offset, c.p), nil)
			checkErr(t, CheckNormalSeqRefund(500, 500+c.offset+1, c.p), nil)
			checkErr(t, CheckNormalSeqRefund(499_999_999-c.offset, 499_999_999, c.p), nil)
			checkErr(t, CheckNormalSeqRefund(500, 500_000_000, c.p), ErrRefundLockDomain)
			checkErr(t, CheckNormalSeqRefund(500, 500_000_001, c.p), ErrRefundLockDomain)
			checkErr(t, CheckNormalSeqRefund(max32-c.offset+1, 499_999_999, c.p), ErrHeightOverflow)
		}
	})
	for _, c := range []struct {
		p      Params
		offset uint32
	}{{DefaultParams(), 160}, {custom, 168}} {
		for _, start := range []uint32{0, 500, max32 - c.offset} {
			got, err := NormalBTCRefundFloor(start, c.p)
			checkErr(t, err, nil)
			if got != start+c.offset {
				t.Fatalf("floor %d, want %d", got, start+c.offset)
			}
		}
		_, err := NormalBTCRefundFloor(max32-c.offset+1, c.p)
		checkErr(t, err, ErrHeightOverflow)
	}
}

func TestOutgoingBTCPay(t *testing.T) {
	// Lock at 100, wait for depth three and use the two-block pay window.
	checkErr(t, CheckOutgoingBTCPay(103, 144, 260, 12), nil)
	checkErr(t, CheckOutgoingBTCPay(104, 144, 260, 12), nil)
	checkErr(t, CheckOutgoingBTCPay(105, 144, 260, 12), ErrRefundTooEarly)
	checkErr(t, CheckOutgoingBTCPay(104, 145, 260, 12), ErrRefundTooEarly)
	checkErr(t, CheckOutgoingBTCPay(104, 144, 260, 13), ErrRefundTooEarly)
	checkErr(t, CheckOutgoingBTCPay(0, 0, 11, 12), ErrRefundTooEarly)
	checkErr(t, CheckOutgoingBTCPay(max32-156, 144, max32, 12), nil)
	checkErr(t, CheckOutgoingBTCPay(max32, 1, max32, 0), ErrRefundTooEarly)
	checkErr(t, CheckOutgoingBTCPay(1, max32, max32, max32), ErrRefundTooEarly)
}

func TestTakerClaimCutoffs(t *testing.T) {
	t.Run("BTC", func(t *testing.T) {
		for _, tip := range []uint32{0, 100, max32 - 3} {
			refund := tip + 3
			if !CanTakerClaimReverseBTC(tip, refund) || CanTakerClaimReverseBTC(tip+1, refund) || CanTakerClaimReverseBTC(tip, refund-1) {
				t.Fatalf("cutoff failed at tip %d, refund %d", tip, refund)
			}
		}
		if !CanTakerClaimReverseBTC(99, 103) || CanTakerClaimReverseBTC(max32, max32) {
			t.Fatal("incorrect claim boundary")
		}
	})
	t.Run("Seq", func(t *testing.T) {
		for _, tip := range []uint32{0, 100, 499_999_999 - 30} {
			refund := tip + 30
			if !CanTakerClaimReverseSeq(tip, refund) || CanTakerClaimReverseSeq(tip+1, refund) || CanTakerClaimReverseSeq(tip, refund-1) {
				t.Fatalf("cutoff failed at tip %d, refund %d", tip, refund)
			}
		}
		if !CanTakerClaimReverseSeq(99, 130) || !CanTakerClaimReverseSeq(100, 499_999_999) {
			t.Fatal("incorrect valid Seq claim boundary")
		}
		if CanTakerClaimReverseSeq(499_999_999-29, 499_999_999) ||
			CanTakerClaimReverseSeq(100, 500_000_000) ||
			CanTakerClaimReverseSeq(100, 500_000_001) {
			t.Fatal("accepted invalid Seq refund locktime")
		}
	})
}

func TestLateSettlement(t *testing.T) {
	for _, depth := range []uint32{1, 2, 3} {
		t.Run(fmt.Sprintf("depth_%d", depth), func(t *testing.T) {
			p := DefaultParams()
			s := snapshot(depth)
			// Sweep both sides of each open and closed bound. Shallow
			// settlement stays monotonic even below the settle margin.
			for remaining := uint32(0); remaining <= 100; remaining++ {
				wantBTC := depth == 3 || remaining < 12+(3-depth)
				wantSeq := depth == 3 || remaining < 60+30
				gotBTC := ShouldSettleReverseBTCLate(s, s.BTCTip+remaining, p)
				gotSeq := ShouldSettleReverseSeqLate(s, s.SeqTip+remaining, p)
				if gotBTC != wantBTC || gotSeq != wantSeq {
					t.Fatalf("remaining %d, BTC %t want %t, Seq %t want %t", remaining, gotBTC, wantBTC, gotSeq, wantSeq)
				}
			}
			if ShouldSettleReverseBTCLate(s, s.BTCTip-1, p) != (depth == 3) ||
				ShouldSettleReverseSeqLate(s, s.SeqTip-1, p) != (depth == 3) {
				t.Fatal("unexpected expired result")
			}
		})
	}
}

func TestCustomSettlementWindows(t *testing.T) {
	s, p := snapshot(2), DefaultParams()
	p.DAnchor, p.BTCSettle, p.SeqSettle = 5, 15, 70
	if !ShouldSettleReverseBTCLate(s, s.BTCTip+17, p) || ShouldSettleReverseBTCLate(s, s.BTCTip+18, p) ||
		!ShouldSettleReverseSeqLate(s, s.SeqTip+99, p) || ShouldSettleReverseSeqLate(s, s.SeqTip+100, p) {
		t.Fatal("custom settlement windows")
	}
	p.DAnchor, p.BTCSettle, p.SeqSettle = max32, max32-s.BTCTip, max32-s.SeqTip
	if !ShouldSettleReverseBTCLate(s, max32, p) || !ShouldSettleReverseSeqLate(s, max32, p) {
		t.Fatal("settlement window overflow")
	}
	checkErr(t, CheckReverseBTCIncoming(0, max32, p), ErrHeightOverflow)
	checkErr(t, CheckReverseSeqIncoming(s.SeqTip, max32, p), ErrHeightOverflow)
	p.DAnchor = 0
	checkErr(t, CheckReverseBTCIncoming(100, 156, p), ErrZeroAnchorDepth)
	_, err := NormalBTCRefundFloor(100, p)
	checkErr(t, err, ErrZeroAnchorDepth)
	if ShouldSettleReverseBTCLate(s, max32, p) || ShouldSettleReverseSeqLate(s, max32, p) {
		t.Fatal("accepted zero depth budget")
	}
}

func TestSingleConfirmationBudget(t *testing.T) {
	p := DefaultParams()
	p.DAnchor = 1
	checkErr(t, CheckReverseBTCIncoming(100, 153, p), ErrIncomingTooShort)
	checkErr(t, CheckReverseBTCIncoming(100, 154, p), nil)
	floor, err := NormalBTCRefundFloor(100, p)
	checkErr(t, err, nil)
	if floor != 258 || !ShouldSettleReverseBTCLate(snapshot(1), 200, p) ||
		!ShouldSettleReverseSeqLate(snapshot(1), 5200, p) {
		t.Fatal("single confirmation should require no additional burial")
	}
}

func payment(t *testing.T) PaymentTx {
	t.Helper()
	key, err := hex.DecodeString("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	checkErr(t, err, nil)
	// Version zero and the hash of 21 <key> ad 51 b2.
	script, err := hex.DecodeString("004d607581118150c597e33ea1746ba0392d03036347f7c36b786384ca62ad2ca4")
	checkErr(t, err, nil)
	outpoint := OutPoint{TxID: [32]byte{1, 2, 3}, Vout: 7}
	terms := PayLockTerms{OutPoint: outpoint, PSat: 1000, F: 100}
	copy(terms.SellerLockKey[:], key)
	return PaymentTx{
		Terms:    terms,
		Inputs:   []PaymentInput{{Previous: outpoint, Sequence: 0xfffffffd}},
		Outputs:  []PaymentOutput{{Script: script, ValueSat: 1000}},
		LockTime: 100, StrippedLen: 400,
	}
}

func TestPaymentTxPolicy(t *testing.T) {
	tx := payment(t)
	checkErr(t, VerifyPaymentTxPolicy(tx), nil)
	tx.Outputs[0].ValueSat = max64
	tx.Inputs = append([]PaymentInput{{Sequence: LockSequence}}, tx.Inputs...)
	checkErr(t, VerifyPaymentTxPolicy(tx), nil)
	tx.Terms.PSat = max64
	checkErr(t, VerifyPaymentTxPolicy(tx), nil)
	tx.Outputs[0].ValueSat--
	checkErr(t, VerifyPaymentTxPolicy(tx), ErrPaymentAmount)
}

func TestPaymentWireScript(t *testing.T) {
	tx := payment(t)
	wire := append([]byte{0, 0x20}, tx.Outputs[0].Script[1:]...)
	tx.Outputs[0] = PaymentOutputFromWire(wire, 1000)
	checkErr(t, VerifyPaymentTxPolicy(tx), nil)
	for _, invalid := range [][]byte{
		nil, wire[:33], append(wire, 0),
		append([]byte{0x51, 0x20}, wire[2:]...),
		append([]byte{0, 0x1f}, wire[2:]...),
	} {
		tx.Outputs[0] = PaymentOutputFromWire(invalid, 1000)
		checkErr(t, VerifyPaymentTxPolicy(tx), ErrPaymentScript)
	}
}

func TestPaymentRejections(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*PaymentTx)
		want   error
	}{
		{"missing input", func(x *PaymentTx) { x.Inputs = nil }, ErrWrongOutpoint},
		{"wrong txid", func(x *PaymentTx) { x.Inputs[0].Previous.TxID[31]++ }, ErrWrongOutpoint},
		{"wrong index", func(x *PaymentTx) { x.Inputs[0].Previous.Vout++ }, ErrWrongOutpoint},
		{"duplicate outpoint", func(x *PaymentTx) { x.Inputs = append(x.Inputs, x.Inputs[0]) }, ErrWrongOutpoint},
		{"missing payment", func(x *PaymentTx) { x.Outputs = nil }, ErrPaymentOutputs},
		{"third party", func(x *PaymentTx) { x.Outputs = append(x.Outputs, PaymentOutput{ValueSat: 1}) }, ErrPaymentOutputs},
		{"zero price", func(x *PaymentTx) { x.Terms.PSat = 0 }, ErrZeroPrice},
		{"underpaid", func(x *PaymentTx) { x.Outputs[0].ValueSat-- }, ErrPaymentAmount},
		{"key encoding", func(x *PaymentTx) { x.Terms.SellerLockKey[0] = 4 }, ErrSellerKey},
		{"other seller", func(x *PaymentTx) { x.Terms.SellerLockKey[0] = 3 }, ErrPaymentScript},
		{"version", func(x *PaymentTx) { x.Outputs[0].Script[0]++ }, ErrPaymentScript},
		{"program", func(x *PaymentTx) { x.Outputs[0].Script[32]++ }, ErrPaymentScript},
		{"empty script", func(x *PaymentTx) { x.Outputs[0].Script = nil }, ErrPaymentScript},
		{"short script", func(x *PaymentTx) { x.Outputs[0].Script = x.Outputs[0].Script[:32] }, ErrPaymentScript},
		{"long script", func(x *PaymentTx) { x.Outputs[0].Script = append(x.Outputs[0].Script, 0) }, ErrPaymentScript},
		{"early", func(x *PaymentTx) { x.LockTime-- }, ErrPaymentLock},
		{"late", func(x *PaymentTx) { x.LockTime++ }, ErrPaymentLock},
		{"timestamp", func(x *PaymentTx) { x.Terms.F, x.LockTime = 500_000_000, 500_000_000 }, ErrPaymentLock},
		{"sequence low", func(x *PaymentTx) { x.Inputs[0].Sequence-- }, ErrSequence},
		{"sequence high", func(x *PaymentTx) { x.Inputs[0].Sequence++ }, ErrSequence},
		{"second sequence", func(x *PaymentTx) { x.Inputs = append(x.Inputs, PaymentInput{}) }, ErrSequence},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := payment(t)
			tc.mutate(&tx)
			checkErr(t, VerifyPaymentTxPolicy(tx), tc.want)
		})
	}
}

func TestStrippedLength(t *testing.T) {
	for _, size := range []uint32{0, 1, 63, 64, 65, 399, 400, 401, max32} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			tx := payment(t)
			tx.StrippedLen = size
			var want error
			if size == 0 || size == 64 || size > 400 {
				want = ErrStrippedSize
			}
			checkErr(t, VerifyPaymentTxPolicy(tx), want)
		})
	}
}

func spend(t *testing.T) SpendOutcome {
	t.Helper()
	tx := payment(t)
	return SpendOutcome{
		Terms: tx.Terms, Spent: tx.Inputs[0].Previous, Outputs: tx.Outputs,
		Height: tx.Terms.F + 1, Provable: true, ActiveChain: true,
	}
}

func checkLeaf(t *testing.T, outcome SpendOutcome, want PayLockLeaf, reason error) {
	t.Helper()
	got, err := VerifyPayLockComplement(outcome)
	checkErr(t, err, reason)
	if got != want {
		t.Fatalf("height %d selected leaf %d, want %d", outcome.Height, got, want)
	}
}

func TestPayLockComplement(t *testing.T) {
	o := spend(t)
	f := o.Terms.F
	d := f + 12
	longstop, err := EmergencyLongstopHeight(d)
	checkErr(t, err, nil)
	// A second output violates wallet policy but cannot negate P_pay.
	o.Outputs = append(o.Outputs, PaymentOutput{ValueSat: 20})
	for _, h := range []uint32{f - 1, f, f + 1, d - 1, d, d + 1, longstop - 1} {
		o.Height = h
		o.Outputs[0].ValueSat = o.Terms.PSat
		checkLeaf(t, o, ClaimLeaf, nil)
		o.Outputs[0].ValueSat++
		checkLeaf(t, o, ClaimLeaf, nil)
		o.Outputs[0].ValueSat = o.Terms.PSat - 1
		checkLeaf(t, o, RefundLeaf, nil)
	}
	o = spend(t)
	o.Outputs = append([]PaymentOutput{{ValueSat: o.Terms.PSat}}, o.Outputs...)
	checkLeaf(t, o, RefundLeaf, nil)
	o.Outputs = nil
	checkLeaf(t, o, RefundLeaf, nil)
	o = spend(t)
	o.Outputs[0].Script[32]++
	checkLeaf(t, o, RefundLeaf, nil)
}

func TestPayLockProofDomain(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*SpendOutcome)
		want   error
	}{
		{"inactive", func(o *SpendOutcome) { o.ActiveChain = false }, ErrUnprovable},
		{"unprovable", func(o *SpendOutcome) { o.Provable = false }, ErrUnprovable},
		{"txid", func(o *SpendOutcome) { o.Spent.TxID[0]++ }, ErrWrongOutpoint},
		{"index", func(o *SpendOutcome) { o.Spent.Vout-- }, ErrWrongOutpoint},
		{"key", func(o *SpendOutcome) { o.Terms.SellerLockKey[0] = 0 }, ErrSellerKey},
		{"price", func(o *SpendOutcome) { o.Terms.PSat = 0 }, ErrZeroPrice},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := spend(t)
			tc.change(&o)
			checkLeaf(t, o, NoLeaf, tc.want)
			o.Outputs[0].ValueSat = 0
			checkLeaf(t, o, NoLeaf, tc.want)
		})
	}
}

func TestAutoResume(t *testing.T) {
	for _, tc := range []struct {
		tip, target, deadline uint32
		want                  bool
	}{
		{99, 3, 105, true}, {100, 3, 105, true}, {101, 3, 105, false},
		{0, 0, 1, false}, {0, 0, 2, true}, {max32 - 5, 3, max32, true},
		{max32 - 4, 3, max32, false}, {max32, 0, max32, false}, {1, max32, max32, false},
	} {
		if ShouldAutoResumePayment(tc.tip, tc.target, tc.deadline) != tc.want {
			t.Errorf("resume %+v", tc)
		}
	}
}

func TestNewLockLag(t *testing.T) {
	for _, tc := range []struct {
		tip, anchor uint32
		want        bool
	}{
		{0, 0, false}, {0, max32, false}, {99, 100, false},
		{243, 100, false}, {244, 100, false}, {245, 100, true},
		{max32, max32 - 144, false}, {max32, max32 - 145, true}, {max32, 0, true},
	} {
		if ShouldHaltNewLocks(tc.tip, tc.anchor) != tc.want {
			t.Errorf("halt %+v", tc)
		}
	}
}

func TestEmergencyLongstop(t *testing.T) {
	for _, d := range []uint32{0, 112, 499_999_999 - 288} {
		got, err := EmergencyLongstopHeight(d)
		checkErr(t, err, nil)
		if got != d+288 {
			t.Errorf("deadline %d longstop %d", d, got)
		}
	}
	for _, d := range []uint32{500_000_000 - 288, 500_000_000, max32 - 288} {
		_, err := EmergencyLongstopHeight(d)
		checkErr(t, err, ErrRefundLockDomain)
	}
	for _, d := range []uint32{max32 - 287, max32} {
		_, err := EmergencyLongstopHeight(d)
		checkErr(t, err, ErrHeightOverflow)
	}
}

func TestCancelFeeFloor(t *testing.T) {
	for _, tc := range []struct {
		min, estimate, size, fee uint64
		want                     error
	}{
		{0, 0, 125, 250, nil}, {1, 1, 125, 250, nil}, {2, 2, 125, 250, nil},
		{5, 2, 125, 625, nil}, {2, 6, 125, 750, nil}, {2, 6, 0, 0, ErrCancelSize},
		{max64, 1, 1, max64, nil}, {1, max64, 2, 0, ErrFeeOverflow},
		{2, 0, max64 / 2, max64 - 1, nil}, {2, 0, max64/2 + 1, 0, ErrFeeOverflow},
		{max64, max64, max64, 0, ErrFeeOverflow},
	} {
		got, err := CancelLadderFeeFloor(tc.min, tc.estimate, tc.size)
		checkErr(t, err, tc.want)
		if got != tc.fee {
			t.Errorf("floor %+v got %d", tc, got)
		}
	}
}

func TestCancelLadder(t *testing.T) {
	first := CancelEntry{FeeSat: 250, VSize: 100, LockTime: 110, HasP2A: true}
	next := CancelEntry{FeeSat: 251, VSize: 100, LockTime: 110, HasP2A: true}
	checkErr(t, ValidateCancelLadder([]CancelEntry{first, next}, 250, 112), nil)
	checkErr(t, ValidateCancelLadder([]CancelEntry{first}, 250, 112), nil)
	checkErr(t, ValidateCancelLadder(nil, 250, 112), ErrEmptyLadder)
	checkErr(t, ValidateCancelLadder([]CancelEntry{first}, 251, 112), ErrFeeFloor)
	checkErr(t, ValidateCancelLadder([]CancelEntry{first}, 250, 1), ErrCancelLock)
	checkErr(t, ValidateCancelLadder([]CancelEntry{first}, 250, max32), ErrCancelLock)
	for _, tc := range []struct {
		name   string
		change func(*CancelEntry)
		want   error
	}{
		{"equal", func(e *CancelEntry) { e.FeeSat = 250 }, ErrFeeOrder},
		{"equal ratio", func(e *CancelEntry) { e.FeeSat, e.VSize = 500, 200 }, ErrFeeOrder},
		{"lower ratio", func(e *CancelEntry) { e.FeeSat, e.VSize = 499, 200 }, ErrFeeOrder},
		{"below minimum", func(e *CancelEntry) { e.VSize = 126 }, ErrFeeFloor},
		{"zero size", func(e *CancelEntry) { e.VSize = 0 }, ErrCancelSize},
		{"low fee", func(e *CancelEntry) { e.FeeSat = 249 }, ErrFeeFloor},
		{"no anchor", func(e *CancelEntry) { e.HasP2A = false }, ErrMissingP2A},
		{"late", func(e *CancelEntry) { e.LockTime++ }, ErrCancelLock},
		{"early", func(e *CancelEntry) { e.LockTime-- }, ErrCancelLock},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := next
			tc.change(&entry)
			checkErr(t, ValidateCancelLadder([]CancelEntry{first, entry}, 250, 112), tc.want)
		})
	}
	t.Run("higher rate lower absolute fee", func(t *testing.T) {
		a := CancelEntry{FeeSat: 500, VSize: 200, LockTime: 110, HasP2A: true}
		b := CancelEntry{FeeSat: 300, VSize: 100, LockTime: 110, HasP2A: true}
		checkErr(t, ValidateCancelLadder([]CancelEntry{a, b}, 250, 112), ErrFeeOrder)
	})
}

func TestLadderWideProducts(t *testing.T) {
	a := CancelEntry{FeeSat: max64 - 1, VSize: max64 / 2, HasP2A: true}
	b := CancelEntry{FeeSat: max64, VSize: max64 / 2, HasP2A: true}
	checkErr(t, ValidateCancelLadder([]CancelEntry{a, b}, 1, 2), nil)
	checkErr(t, ValidateCancelLadder([]CancelEntry{b, a}, 1, 2), ErrFeeOrder)
	b.VSize = 1
	checkErr(t, ValidateCancelLadder([]CancelEntry{a, b}, 1, 2), nil)
	checkErr(t, ValidateCancelLadder([]CancelEntry{b, a}, 1, 2), ErrFeeOrder)
}

func TestCompletionFanout(t *testing.T) {
	checkErr(t, ValidateCompletionFanout(nil), ErrFanout)
	checkErr(t, ValidateCompletionFanout([]string{"a", "b"}), ErrFanout)
	checkErr(t, ValidateCompletionFanout([]string{"a", "b", " a ", "", "  ", "b"}), ErrFanout)
	checkErr(t, ValidateCompletionFanout([]string{"a", "b", "c"}), nil)
	checkErr(t, ValidateCompletionFanout([]string{"", "a", "a", "b", "c", "d"}), nil)
}

func TestNoFloatingPoint(t *testing.T) {
	files, err := filepath.Glob("*.go")
	checkErr(t, err, nil)
	if len(files) == 0 {
		t.Fatal("no package files")
	}
	fs := token.NewFileSet()
	for _, name := range files {
		file, err := parser.ParseFile(fs, name, nil, 0)
		checkErr(t, err, nil)
		ast.Inspect(file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.BasicLit:
				if n.Kind == token.FLOAT || n.Kind == token.IMAG {
					t.Errorf("%s unexpected literal %s", fs.Position(n.Pos()), n.Value)
				}
			case *ast.Ident:
				switch n.Name {
				case "float32", "float64", "complex64", "complex128", "Float", "NewFloat", "Float32", "Float64", "SetFloat64":
					t.Errorf("%s unexpected identifier %s", fs.Position(n.Pos()), n.Name)
				}
			}
			return true
		})
	}
}
