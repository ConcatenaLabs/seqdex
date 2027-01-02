package confbook

import (
	"fmt"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

func payLock(t *testing.T) PayLockTerms {
	t.Helper()
	buyer, _ := btcec.PrivKeyFromBytes([]byte{27})
	seller, _ := btcec.PrivKeyFromBytes([]byte{41})
	a := Amount{Asset: AssetID{3}, Value: 20}
	lockOpening := Opening{scalar(5), scalar(9)}
	terms := PayLockTerms{
		FeeMode: PrepaidCredit, PSat: 500, BtcFeeCredit: AssetID{4}, LockTxID: scalar(7),
		Lock: committed(t, a, lockOpening), LockOpening: &lockOpening,
		BuyerSPK: []byte{0x51}, MakerRefundSPK: []byte{0x52},
	}
	copy(terms.BuyerKey[:], schnorr.SerializePubKey(buyer.PubKey()))
	copy(terms.SellerKey[:], schnorr.SerializePubKey(seller.PubKey()))
	credit := Coin{Amount: Amount{Asset: terms.BtcFeeCredit, Value: terms.PSat}}
	funding := Coin{Amount: Amount{Asset: AssetID{5}, Value: 40}}
	receiptOpening := Opening{scalar(2), scalar(4)}
	receipt := committed(t, a, receiptOpening)
	// 20*(5-2)+(9-4) = 65.
	carrierOpening := Opening{scalar(8), scalar(65)}
	carrier := committed(t, Amount{Asset: a.Asset}, carrierOpening)
	for i, ladder := range []*[]LadderEntry{&terms.Claim, &terms.Refund, &terms.EmergencyRefund} {
		key, recipient, escrow := seller, terms.MakerRefundSPK, terms.MakerRefundSPK
		if i == 0 {
			key, recipient, escrow = buyer, terms.BuyerSPK, []byte{0x6a}
		}
		for j, fee := range []uint64{20, 40} {
			e := LadderEntry{Leaf: Leaf(i + 1), VSize: 200, Digest: scalar(byte(2*i + j + 1)),
				ReceiptOpening: &receiptOpening, CarrierOpening: &carrierOpening,
				Inputs: []Input{
					{OutPoint{terms.LockTxID, 0}, terms.Lock},
					{OutPoint{terms.LockTxID, 1}, credit},
					{OutPoint{scalar(8), 3}, funding},
				},
				Outputs: []Output{
					{receipt, recipient, nonce(12)},
					{credit, escrow, []byte{0}},
					{carrier, []byte{0x6a}, []byte{0}},
				}}
			if fee < funding.Value {
				change := funding
				change.Value -= fee
				e.Outputs = append(e.Outputs, Output{change, []byte{0x53}, []byte{0}})
			}
			feeCoin := funding
			feeCoin.Value = fee
			e.Outputs = append(e.Outputs, Output{feeCoin, nil, []byte{0}})
			sig, err := schnorr.Sign(key, e.Digest[:])
			check(t, err, nil)
			e.Signature = sig.Serialize()
			*ladder = append(*ladder, e)
		}
	}
	return terms
}

func TestPayLockTerms(t *testing.T) {
	check(t, VerifyPayLockTerms(payLock(t)), nil)
	for name, tc := range map[string]struct {
		want   error
		change func(*PayLockTerms)
	}{
		"drip":                 {ErrTerms, func(p *PayLockTerms) { p.FeeMode = SeqDrip }},
		"unset mode":           {ErrTerms, func(p *PayLockTerms) { p.FeeMode = "" }},
		"zero price":           {ErrTerms, func(p *PayLockTerms) { p.PSat = 0 }},
		"supervised":           {ErrTerms, func(p *PayLockTerms) { p.Lock.Supervised = true }},
		"explicit lock":        {ErrTerms, func(p *PayLockTerms) { p.Lock.AssetGenerator = Point{} }},
		"missing lock opening": {ErrOpening, func(p *PayLockTerms) { p.LockOpening = nil }},
		"wrong lock opening":   {ErrOpening, func(p *PayLockTerms) { p.LockOpening.R = scalar(10) }},
		"bad key":              {ErrTerms, func(p *PayLockTerms) { p.SellerKey = [32]byte{} }},
		"wrong signer":         {ErrSignature, func(p *PayLockTerms) { p.BuyerKey = p.SellerKey }},
		"missing claim":        {ErrLadder, func(p *PayLockTerms) { p.Claim = nil }},
		"missing refund":       {ErrLadder, func(p *PayLockTerms) { p.Refund = nil }},
		"missing emergency":    {ErrLadder, func(p *PayLockTerms) { p.EmergencyRefund = nil }},
		"substituted leaf":     {ErrLadder, func(p *PayLockTerms) { p.EmergencyRefund = p.Refund }},
		"refund burn":          {ErrCredit, func(p *PayLockTerms) { p.Refund[1].Outputs[1].Script = []byte{0x6a} }},
		"emergency burn":       {ErrCredit, func(p *PayLockTerms) { p.EmergencyRefund[1].Outputs[1].Script = []byte{0x6a} }},
		"claim refund":         {ErrCredit, func(p *PayLockTerms) { p.Claim[0].Outputs[1].Script = p.MakerRefundSPK }},
		"equal rate":           {ErrFeeOrder, func(p *PayLockTerms) { p.Claim[1].VSize = 400 }},
		"decreasing rate":      {ErrFeeOrder, func(p *PayLockTerms) { p.Refund[1].VSize = 401 }},
		"same fee higher rate": {ErrFeeOrder, func(p *PayLockTerms) { p.Claim[1].Outputs = p.Claim[0].Outputs; p.Claim[1].VSize = 100 }},
		"lower fee":            {ErrFeeOrder, func(p *PayLockTerms) { p.Refund[0], p.Refund[1] = p.Refund[1], p.Refund[0] }},
	} {
		t.Run(name, func(t *testing.T) {
			p := payLock(t)
			tc.change(&p)
			check(t, VerifyPayLockTerms(p), tc.want)
		})
	}
}

func TestPayLockEntries(t *testing.T) {
	for name, tc := range map[string]struct {
		want   error
		change func(*LadderEntry)
	}{
		"sighash":          {ErrSignature, func(e *LadderEntry) { e.Sighash = 0x83 }},
		"no signature":     {ErrSignature, func(e *LadderEntry) { e.Signature = nil }},
		"changed digest":   {ErrSignature, func(e *LadderEntry) { e.Digest[0]++ }},
		"wrong lock":       {ErrInputs, func(e *LadderEntry) { e.Inputs[0].Previous.TxID[0]++ }},
		"wrong escrow":     {ErrInputs, func(e *LadderEntry) { e.Inputs[1].Previous.TxID[0]++ }},
		"wrong index":      {ErrInputs, func(e *LadderEntry) { e.Inputs[1].Previous.Vout = 2 }},
		"swapped":          {ErrInputs, func(e *LadderEntry) { e.Inputs[0], e.Inputs[1] = e.Inputs[1], e.Inputs[0] }},
		"blinded escrow":   {ErrInputs, func(e *LadderEntry) { e.Inputs[1].AssetGenerator = point(8) }},
		"no funding":       {ErrInputs, func(e *LadderEntry) { e.Inputs = e.Inputs[:2] }},
		"extra input":      {ErrInputs, func(e *LadderEntry) { e.Inputs = append(e.Inputs, Input{}) }},
		"duplicate input":  {ErrInputs, func(e *LadderEntry) { e.Inputs[2].Previous = e.Inputs[1].Previous }},
		"short outputs":    {ErrOutputs, func(e *LadderEntry) { e.Outputs = e.Outputs[:2] }},
		"same generator":   {ErrReblind, func(e *LadderEntry) { e.Outputs[0].AssetGenerator = e.Inputs[0].AssetGenerator }},
		"receipt script":   {ErrReblind, func(e *LadderEntry) { e.Outputs[0].Script = []byte{0x53} }},
		"receipt amount":   {ErrReblind, func(e *LadderEntry) { e.Outputs[0].Value++ }},
		"credit amount":    {ErrCredit, func(e *LadderEntry) { e.Outputs[1].Value++ }},
		"credit asset":     {ErrCredit, func(e *LadderEntry) { e.Outputs[1].Asset[0]++ }},
		"credit nonce":     {ErrCredit, func(e *LadderEntry) { e.Outputs[1].Nonce = nil }},
		"blinded credit":   {ErrCredit, func(e *LadderEntry) { e.Outputs[1].ValueCommitment = point(4) }},
		"carrier amount":   {ErrCarrier, func(e *LadderEntry) { e.Outputs[2].Value = 1 }},
		"carrier nonce":    {ErrCarrier, func(e *LadderEntry) { e.Outputs[2].Nonce = []byte{1} }},
		"carrier payload":  {ErrCarrier, func(e *LadderEntry) { e.Outputs[2].Script = []byte{0x6a, 0} }},
		"explicit carrier": {ErrCarrier, func(e *LadderEntry) { e.Outputs[2].ValueCommitment = Point{} }},
		"fee generator":    {ErrFee, func(e *LadderEntry) { e.Inputs[2].AssetGenerator = point(3) }},
		"fee commitment":   {ErrFee, func(e *LadderEntry) { e.Inputs[2].ValueCommitment = point(4) }},
		"zero vsize":       {ErrFee, func(e *LadderEntry) { e.VSize = 0 }},
		"wrong fee asset":  {ErrFee, func(e *LadderEntry) { e.Outputs[4].Asset[0]++ }},
		"missing fee":      {ErrFee, func(e *LadderEntry) { e.Outputs = e.Outputs[:4] }},
		"bad change":       {ErrFee, func(e *LadderEntry) { e.Outputs[3].Value++ }},
		"missing change":   {ErrFee, func(e *LadderEntry) { e.Outputs = append(e.Outputs[:3], e.Outputs[4]) }},

		"missing receipt opening": {ErrOpening, func(e *LadderEntry) { e.ReceiptOpening = nil }},
		"missing carrier opening": {ErrOpening, func(e *LadderEntry) { e.CarrierOpening = nil }},
		"wrong receipt opening":   {ErrOpening, func(e *LadderEntry) { e.ReceiptOpening.R = scalar(7) }},
		"wrong carrier opening":   {ErrOpening, func(e *LadderEntry) { e.CarrierOpening.S = scalar(7) }},
		"unbalanced": {ErrBalance, func(e *LadderEntry) {
			e.CarrierOpening.R = scalar(2)
			e.Outputs[2].ValueCommitment = point(2)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			p := payLock(t)
			tc.change(&p.Claim[0])
			check(t, VerifyPayLockTerms(p), tc.want)
		})
	}
}

func TestPayLockFalseSplit(t *testing.T) {
	p := payLock(t)
	e := &p.Claim[0]
	receipt, carrier := &e.Outputs[0], &e.Outputs[2]
	// The commitments balance because 1*2 + 4 + 19*3 + 46 = 20*5 + 9.
	e.CarrierOpening = &Opening{scalar(3), scalar(46)}
	receipt.Coin = committed(t, Amount{Asset: p.Lock.Asset, Value: 1}, *e.ReceiptOpening)
	carrier.Coin = committed(t, Amount{Asset: p.Lock.Asset, Value: 19}, *e.CarrierOpening)
	receipt.Value, carrier.Value = 20, 0
	check(t, VerifyPayLockTerms(p), ErrOpening)
}

// eachEntry changes one ladder entry at a time. Step 0 has a change output and
// step 1 spends all of the funding on the fee.
func eachEntry(t *testing.T, want error, change func(p *PayLockTerms, ladder []LadderEntry, step int)) {
	t.Helper()
	for i, leaf := range []string{"claim", "refund", "emergency"} {
		for step, outputs := range []int{5, 4} {
			t.Run(fmt.Sprintf("%s step %d", leaf, step), func(t *testing.T) {
				p := payLock(t)
				ladder := [][]LadderEntry{p.Claim, p.Refund, p.EmergencyRefund}[i]
				if len(ladder[step].Outputs) != outputs {
					t.Fatal("wrong output count")
				}
				change(&p, ladder, step)
				check(t, VerifyPayLockTerms(p), want)
			})
		}
	}
}

func TestPayLockReusedCarrierGenerator(t *testing.T) {
	eachEntry(t, ErrCarrier, func(p *PayLockTerms, ladder []LadderEntry, step int) {
		e := &ladder[step]
		e.CarrierOpening = &Opening{S: p.LockOpening.S, R: e.CarrierOpening.R}
		e.Outputs[2].Coin = committed(t, e.Outputs[2].Amount, *e.CarrierOpening)
	})
}

func TestPayLockReusedInputGenerator(t *testing.T) {
	lock, credit, other := AssetID{3}, AssetID{4}, AssetID{5}
	// The receipt and carrier always add up to the lock: 20*5 + 9 = 109.
	receipt, carrier := Opening{scalar(2), scalar(4)}, Opening{scalar(8), scalar(65)}
	bareReceipt, bareCarrier := Opening{R: scalar(44)}, Opening{R: scalar(65)}
	blinded := func(in *Input) { in.AssetGenerator, in.ValueCommitment = point(3), point(4) }
	for name, tc := range map[string]struct {
		funding, carrier AssetID
		receiptOpening   Opening
		carrierOpening   Opening
		malform          func(*Input)
		want             error
	}{
		"carrier matches credit":       {other, credit, receipt, bareCarrier, nil, ErrCarrier},
		"carrier matches funding":      {other, other, receipt, bareCarrier, nil, ErrCarrier},
		"carrier matches lock funding": {lock, lock, receipt, bareCarrier, nil, ErrCarrier},
		"receipt matches lock funding": {lock, lock, bareReceipt, carrier, nil, ErrReblind},
		"fresh credit carrier":         {other, credit, receipt, carrier, nil, nil},
		"fresh funding carrier":        {other, other, receipt, carrier, nil, nil},
		"fresh lock carrier":           {lock, lock, receipt, carrier, nil, nil},
		// Funding that is not explicit has no H_0 to collide with.
		"blinded funding, bare carrier": {other, other, receipt, bareCarrier, blinded, ErrFee},
		"blinded funding, bare receipt": {lock, lock, bareReceipt, carrier, blinded, ErrFee},
		"partial funding, bare carrier": {other, other, receipt, bareCarrier,
			func(in *Input) { in.ValueCommitment = point(4) }, ErrFee},
	} {
		t.Run(name, func(t *testing.T) {
			eachEntry(t, tc.want, func(p *PayLockTerms, ladder []LadderEntry, step int) {
				// All entries of a ladder pay fees in the same asset.
				for i := range ladder {
					ladder[i].Inputs[2].Asset = tc.funding
					for j := range ladder[i].Outputs[3:] {
						ladder[i].Outputs[3+j].Asset = tc.funding
					}
				}
				e := &ladder[step]
				e.ReceiptOpening, e.CarrierOpening = &tc.receiptOpening, &tc.carrierOpening
				e.Outputs[0].Coin = committed(t, p.Lock.Amount, tc.receiptOpening)
				e.Outputs[2].Coin = committed(t, Amount{Asset: tc.carrier}, tc.carrierOpening)
				if tc.malform != nil {
					tc.malform(&e.Inputs[2])
				}
			})
		})
	}
}

func TestPayLockCarrierAsset(t *testing.T) {
	for name, tc := range map[string]struct {
		asset AssetID
		want  error
	}{
		"lock":    {AssetID{3}, nil},
		"credit":  {AssetID{4}, nil},
		"funding": {AssetID{5}, nil},
		"phantom": {AssetID{9}, ErrCarrier},
	} {
		t.Run(name, func(t *testing.T) {
			eachEntry(t, tc.want, func(_ *PayLockTerms, ladder []LadderEntry, step int) {
				e := &ladder[step]
				e.Outputs[2].Coin = committed(t, Amount{Asset: tc.asset}, *e.CarrierOpening)
			})
		})
	}
}

func TestFullWidthRate(t *testing.T) {
	const max = ^uint64(0)
	if !higherRate(max, max-1, max-1, max) || higherRate(max-1, max, max, max-1) || higherRate(max, max, max-1, max-1) {
		t.Fatal("inexact fee comparison")
	}
}
