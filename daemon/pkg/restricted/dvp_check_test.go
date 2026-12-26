package restricted

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/vulpemventures/go-elements/transaction"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
)

// A trade laid out as BuildDvP lays it, and each lie PV8 mined against the
// check it replaced: every one is refused here, with its reason.

func tid(n byte) string { return fmt.Sprintf("%064x", n) }

var (
	tA, tB, tF   = [32]byte{0xaa}, [32]byte{0xbb}, [32]byte{0xff}
	sellerEnc    = []byte{0x51, 0x20, 1}
	buyerEnc     = []byte{0x51, 0x20, 2}
	sellerRecv   = []byte{0x00, 0x14, 3}
	buyerChange  = []byte{0x00, 0x14, 4}
	feeChange    = []byte{0x00, 0x14, 5}
	gatedRefund  = []byte{0x51, 0x20, 6}
	sellerCoin   = Coin{Txid: tid(1), Vout: 0, Asset: tA, Value: 400, Script: sellerEnc}
	sellerOther  = Coin{Txid: tid(2), Vout: 0, Asset: tA, Value: 800, Script: sellerEnc}
	buyerCoin    = Coin{Txid: tid(3), Vout: 0, Asset: tB, Value: 1000, Script: buyerChange}
	buyerFeeCoin = Coin{Txid: tid(4), Vout: 0, Asset: tF, Value: 5000, Script: feeChange}
)

func plan() DvP {
	return DvP{Asset: tA, Value: 100, AssetB: tB, Price: 10, SellerEnclave: sellerEnc, BuyerEnclave: buyerEnc,
		SellerRecv: sellerRecv, SellerCoins: []Coin{sellerCoin}, BuyerCoins: []Coin{buyerCoin}, BuyerChange: buyerChange,
		FeeCoins: []Coin{buyerFeeCoin}, FeeAsset: tF, Fee: 300, FeeChange: feeChange}
}

func sellerSide(walletOwns ...Coin) TradeSide {
	owns := map[string]bool{}
	for _, c := range walletOwns {
		owns[outpointKey(c.Txid, c.Vout)] = true
	}
	return TradeSide{Offered: []Coin{sellerCoin}, WalletOwns: owns, Ours: [][]byte{sellerEnc, sellerRecv},
		Gives: map[[32]byte]uint64{tA: 100}, Gets: []Out{{Asset: tB, Value: 10, Script: sellerRecv}}}
}

func buyerSide() TradeSide {
	return TradeSide{Offered: []Coin{buyerCoin, buyerFeeCoin}, WalletOwns: map[string]bool{
		outpointKey(buyerCoin.Txid, 0): true, outpointKey(buyerFeeCoin.Txid, 0): true},
		Ours: [][]byte{buyerEnc, buyerChange, feeChange}, Gives: map[[32]byte]uint64{tB: 10, tF: 300},
		Gets: []Out{{Asset: tA, Value: 100, Script: buyerEnc}}}
}

func build(t *testing.T, coins []Coin, outs []Out) *Unsigned {
	u, err := Build(coins, outs, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range u.Tx.Inputs {
		in.Sequence = Sequence
	}
	return u
}

func wantRefused(t *testing.T, err error, why string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), why) {
		t.Fatalf("want a refusal naming %q, got %v", why, err)
	}
}

func TestCheckTradeHonest(t *testing.T) {
	u, err := BuildDvP(plan())
	if err != nil {
		t.Fatal(err)
	}
	for i, in := range u.Tx.Inputs {
		if in.Sequence != Sequence || u.Tx.Locktime != 0 {
			t.Fatalf("input %d: sequence %#x, lock time %d", i, in.Sequence, u.Tx.Locktime)
		}
	}
	if err := CheckTrade(u, sellerSide()); err != nil {
		t.Fatalf("seller: %v", err)
	}
	if err := CheckTrade(u, buyerSide()); err != nil {
		t.Fatalf("buyer: %v", err)
	}
	if got := OfferedInputs(u, []Coin{sellerCoin}); len(got) != 1 || got[0] != 0 {
		t.Fatalf("offered inputs %v", got)
	}
}

// A1: the taker adds the seller's unoffered enclave coin and takes it.
func TestCheckTradeRefusesAnUnofferedCoinAtOurScript(t *testing.T) {
	u := build(t, []Coin{sellerCoin, sellerOther, buyerCoin, buyerFeeCoin}, []Out{
		{tA, 900, buyerEnc}, {tB, 10, sellerRecv}, {tA, 300, sellerEnc}, {tB, 990, buyerChange}, {tF, 4700, feeChange}, {tF, 300, nil}})
	wantRefused(t, CheckTrade(u, sellerSide()), "at a script of ours, not offered")
	if got := OfferedInputs(u, []Coin{sellerCoin}); len(got) != 1 || got[0] != 0 {
		t.Fatalf("the seller would sign inputs %v, not only its offer", got)
	}
}

// A2: the maker names a coin of the taker's own wallet as its payment.
func TestCheckTradeRefusesOurWalletCoinNamedAsTheirs(t *testing.T) {
	takerCoin := Coin{Txid: tid(9), Vout: 1, Asset: tB, Value: 950, Script: []byte{0x00, 0x14, 9}}
	side := TradeSide{Offered: []Coin{sellerCoin, buyerFeeCoin}, WalletOwns: map[string]bool{
		outpointKey(takerCoin.Txid, 1): true, outpointKey(buyerFeeCoin.Txid, 0): true},
		Ours: [][]byte{sellerEnc, sellerRecv, feeChange}, Gives: map[[32]byte]uint64{tA: 100, tF: 300},
		Gets: []Out{{Asset: tB, Value: 20, Script: sellerRecv}}}
	u := build(t, []Coin{sellerCoin, takerCoin, buyerFeeCoin}, []Out{
		{tA, 100, buyerEnc}, {tB, 20, sellerRecv}, {tA, 300, sellerEnc}, {tB, 930, buyerChange}, {tF, 4700, feeChange}, {tF, 300, nil}})
	wantRefused(t, CheckTrade(u, side), "a coin of ours not offered")
}

// A3: an expired gated order's keyless refund (CLTV) pays the seller's
// enclave inside the trade, and would count as the seller's change.
func TestCheckTradeRefusesALockTime(t *testing.T) {
	refund := Coin{Txid: tid(7), Vout: 0, Asset: tA, Value: 300, Script: gatedRefund}
	u := build(t, []Coin{refund, sellerCoin, buyerCoin, buyerFeeCoin}, []Out{
		{tA, 300, sellerEnc}, {tA, 400, buyerEnc}, {tB, 10, sellerRecv}, {tB, 990, buyerChange}, {tF, 4700, feeChange}, {tF, 300, nil}})
	u.Tx.Locktime = 1794440523
	wantRefused(t, CheckTrade(u, sellerSide()), "lock time 1794440523")
}

// A trade that signals replacement (BIP125) or uses a non-final sequence
// (enabling CLTV) on any input, its own or the other side's, is refused.
func TestCheckTradeRefusesReplaceability(t *testing.T) {
	for _, i := range []int{0, 1} {
		u, _ := BuildDvP(plan())
		u.Tx.Inputs[i].Sequence = 0xfffffffd
		wantRefused(t, CheckTrade(u, sellerSide()), "signals replacement")
		wantRefused(t, CheckTrade(u, buyerSide()), "signals replacement")
	}
	for _, i := range []int{0, 1} {
		u, _ := BuildDvP(plan())
		u.Tx.Inputs[i].Sequence = 0xfffffffe
		wantRefused(t, CheckTrade(u, sellerSide()), "not final")
		wantRefused(t, CheckTrade(u, buyerSide()), "not final")
	}
	for _, i := range []int{0, 1} {
		u, _ := BuildDvP(plan())
		u.Tx.Inputs[i].Sequence = 0x00000000
		wantRefused(t, CheckTrade(u, sellerSide()), "relative lock")
		wantRefused(t, CheckTrade(u, buyerSide()), "relative lock")
	}
}

// A CSV path: an input whose sequence can meet a relative lock.
func TestCheckTradeRefusesARelativeLock(t *testing.T) {
	u, _ := BuildDvP(plan())
	u.Tx.Inputs[1].Sequence = 144
	wantRefused(t, CheckTrade(u, sellerSide()), "relative lock")
}

// A4: the buyer's "delivery" is the refund of its own order, back home.
func TestCheckTradeRefusesTheirRefundAsOurDelivery(t *testing.T) {
	refund := Coin{Txid: tid(7), Vout: 0, Asset: tA, Value: 300, Script: gatedRefund}
	u := build(t, []Coin{refund, buyerCoin, buyerFeeCoin}, []Out{
		{tA, 300, buyerEnc}, {tB, 10, sellerRecv}, {tB, 990, buyerChange}, {tF, 4700, feeChange}, {tF, 300, nil}})
	u.Tx.Locktime = 1794440523
	wantRefused(t, CheckTrade(u, buyerSide()), "lock time")
}

// An output counts once: a seller paying the fee in the price's asset cannot
// have its price output also stand for its fee change.
func TestCheckTradeCountsAnOutputOnce(t *testing.T) {
	feeB := Coin{Txid: tid(5), Vout: 0, Asset: tB, Value: 50, Script: feeChange}
	side := TradeSide{Offered: []Coin{sellerCoin, feeB}, Ours: [][]byte{sellerEnc, sellerRecv, feeChange},
		Gives: map[[32]byte]uint64{tA: 100, tB: 30}, Gets: []Out{{Asset: tB, Value: 10, Script: sellerRecv}}}
	// The fee change (20) is missing: the price (10) is all that comes back.
	u := build(t, []Coin{sellerCoin, feeB, buyerCoin}, []Out{
		{tA, 100, buyerEnc}, {tB, 10, sellerRecv}, {tA, 300, sellerEnc}, {tB, 990, buyerChange}, {tB, 50, nil}})
	wantRefused(t, CheckTrade(u, side), "takes 50 of")
}

func TestCheckTradeFee(t *testing.T) {
	u, _ := BuildDvP(plan())
	s := sellerSide()
	s.FeeFloor = func([32]byte) (uint64, error) { return 301, nil }
	wantRefused(t, CheckTrade(u, s), "below our floor of 301")
	s.FeeFloor = func([32]byte) (uint64, error) { return 0, fmt.Errorf("the node accepts no fees in it") }
	wantRefused(t, CheckTrade(u, s), "accepts no fees")
	u2 := build(t, []Coin{sellerCoin, buyerCoin, buyerFeeCoin}, []Out{
		{tA, 100, buyerEnc}, {tB, 10, sellerRecv}, {tA, 300, sellerEnc}, {tB, 980, buyerChange}, {tF, 4700, feeChange}, {tF, 300, nil}, {tB, 10, nil}})
	wantRefused(t, CheckTrade(u2, sellerSide()), "in 2 assets")
}

// Every keyless or time-gated covenant pairing in pkg/covenant must be refused
// on both maker and taker sides:
//   - GatedOrder keyless refund (CLTV -> maker enclave at output 0)
//   - SwapHTLC keyless refund (CLTV -> seller enclave at output 0)
//   - FeePot keyless refund (CLTV -> seller v1 payout at output 0)
//   - Resting Order / SimOrder / RoundOrder / SimPool with pre-populated witness,
//     non-zero locktime, or non-final sequence
func TestCheckTradeRefusesAllCovenantPairings(t *testing.T) {
	const expiry uint32 = 1_800_000_000
	var sellerEncProg, buyerEncProg, sellerV1Prog [32]byte
	sellerEncProg[0] = 0x11
	buyerEncProg[0] = 0x22
	sellerV1Prog[0] = 0x33
	sEnc := append([]byte{0x51, 0x20}, sellerEncProg[:]...)
	bEnc := append([]byte{0x51, 0x20}, buyerEncProg[:]...)
	sRecvV1 := append([]byte{0x51, 0x20}, sellerV1Prog[:]...)

	sCoin := Coin{Txid: tid(10), Vout: 0, Asset: tA, Value: 400, Script: sEnc}
	bCoin := Coin{Txid: tid(11), Vout: 0, Asset: tB, Value: 1000, Script: buyerChange}
	fCoin := Coin{Txid: tid(12), Vout: 0, Asset: tF, Value: 5000, Script: feeChange}

	sSide := TradeSide{
		Offered:    []Coin{sCoin},
		WalletOwns: map[string]bool{},
		Ours:       [][]byte{sEnc, sRecvV1},
		Gives:      map[[32]byte]uint64{tA: 100},
		Gets:       []Out{{Asset: tB, Value: 10, Script: sRecvV1}},
	}
	bSide := TradeSide{
		Offered:    []Coin{bCoin, fCoin},
		WalletOwns: map[string]bool{outpointKey(bCoin.Txid, 0): true, outpointKey(fCoin.Txid, 0): true},
		Ours:       [][]byte{bEnc, buyerChange, feeChange},
		Gives:      map[[32]byte]uint64{tB: 10, tF: 300},
		Gets:       []Out{{Asset: tA, Value: 100, Script: bEnc}},
	}

	// Build real covenant trees for GatedOrder, SwapHTLC, and FeePot.
	gated, err := (covenant.GatedOrder{
		AssetA: tA, AssetB: tB, RateNum: 1, RateDen: 1, MinLot: 100,
		MakerProg: sellerV1Prog[:], PolicyX: covenant.NUMS, Expiry: expiry, MakerEnclave: sellerEncProg,
	}).Tree()
	if err != nil {
		t.Fatal(err)
	}
	htlc, err := (covenant.SwapHTLC{
		Hash: [32]byte{0x55}, BuyerX: covenant.NUMS, PolicyX: covenant.NUMS,
		TSeq: expiry, SellerProgram: sellerEncProg, Asset: tA, Value: 300,
	}).Tree()
	if err != nil {
		t.Fatal(err)
	}
	pot, err := (covenant.FeePot{
		Hash: [32]byte{0x55}, BuyerX: covenant.NUMS,
		TSeq: expiry, SellerProgram: sellerV1Prog, FeeAsset: tB, Value: 10,
	}).Tree()
	if err != nil {
		t.Fatal(err)
	}
	buyerHTLC, err := (covenant.SwapHTLC{
		Hash: [32]byte{0x56}, BuyerX: covenant.NUMS, PolicyX: covenant.NUMS,
		TSeq: expiry, SellerProgram: buyerEncProg, Asset: tA, Value: 300,
	}).Tree()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("gated refund as seller change refused by locktime, sequence, and witness", func(t *testing.T) {
		gc := Coin{Txid: tid(20), Vout: 0, Asset: tA, Value: 300, Script: gated.ScriptPubKey}
		makeTx := func(lt uint32, seq uint32, withWit bool) *Unsigned {
			u := build(t, []Coin{gc, sCoin, bCoin, fCoin}, []Out{
				{tA, 300, sEnc}, {tA, 400, bEnc}, {tB, 10, sRecvV1}, {tB, 990, buyerChange}, {tF, 4700, feeChange}, {tF, 300, nil},
			})
			u.Tx.Locktime = lt
			u.Tx.Inputs[0].Sequence = seq
			if withWit {
				u.Tx.Inputs[0].Witness = [][]byte{gated.RefundLeaf, gated.RefundControl}
			}
			return u
		}
		wantRefused(t, CheckTrade(makeTx(expiry, 0xfffffffe, true), sSide), "lock time")
		wantRefused(t, CheckTrade(makeTx(expiry, 0xfffffffe, true), bSide), "lock time")
		wantRefused(t, CheckTrade(makeTx(0, 0xfffffffe, true), sSide), "not final")
		wantRefused(t, CheckTrade(makeTx(0, 0xfffffffe, true), bSide), "not final")
		wantRefused(t, CheckTrade(makeTx(0, Sequence, true), sSide), "pre-populated witness")
		wantRefused(t, CheckTrade(makeTx(0, Sequence, true), bSide), "pre-populated witness")
	})

	t.Run("swap HTLC refund as seller change refused on both sides", func(t *testing.T) {
		hc := Coin{Txid: tid(21), Vout: 0, Asset: tA, Value: 300, Script: htlc.ScriptPubKey}
		rl := htlc.Leaves["refund"]
		makeTx := func(lt uint32, seq uint32, withWit bool) *Unsigned {
			u := build(t, []Coin{hc, sCoin, bCoin, fCoin}, []Out{
				{tA, 300, sEnc}, {tA, 400, bEnc}, {tB, 10, sRecvV1}, {tB, 990, buyerChange}, {tF, 4700, feeChange}, {tF, 300, nil},
			})
			u.Tx.Locktime = lt
			u.Tx.Inputs[0].Sequence = seq
			if withWit {
				u.Tx.Inputs[0].Witness = [][]byte{rl.Script, rl.Control}
			}
			return u
		}
		wantRefused(t, CheckTrade(makeTx(expiry, 0xfffffffe, true), sSide), "lock time")
		wantRefused(t, CheckTrade(makeTx(expiry, 0xfffffffe, true), bSide), "lock time")
		wantRefused(t, CheckTrade(makeTx(0, 0xfffffffe, false), sSide), "not final")
		wantRefused(t, CheckTrade(makeTx(0, Sequence, true), sSide), "pre-populated witness")
	})

	t.Run("swap HTLC refund as buyer delivery refused on buyer side", func(t *testing.T) {
		hc := Coin{Txid: tid(22), Vout: 0, Asset: tA, Value: 300, Script: buyerHTLC.ScriptPubKey}
		rl := buyerHTLC.Leaves["refund"]
		makeTx := func(lt uint32, seq uint32, withWit bool) *Unsigned {
			u := build(t, []Coin{hc, bCoin, fCoin}, []Out{
				{tA, 300, bEnc}, {tB, 10, sRecvV1}, {tB, 990, buyerChange}, {tF, 4700, feeChange}, {tF, 300, nil},
			})
			u.Tx.Locktime = lt
			u.Tx.Inputs[0].Sequence = seq
			if withWit {
				u.Tx.Inputs[0].Witness = [][]byte{rl.Script, rl.Control}
			}
			return u
		}
		wantRefused(t, CheckTrade(makeTx(expiry, 0xfffffffe, true), bSide), "lock time")
		wantRefused(t, CheckTrade(makeTx(0, 0xfffffffe, true), bSide), "not final")
		wantRefused(t, CheckTrade(makeTx(0, Sequence, true), bSide), "pre-populated witness")
	})

	t.Run("fee pot refund counted as payment refused on both sides", func(t *testing.T) {
		pc := Coin{Txid: tid(23), Vout: 0, Asset: tB, Value: 10, Script: pot.ScriptPubKey}
		rl := pot.Leaves["refund"]
		makeTx := func(lt uint32, seq uint32, withWit bool) *Unsigned {
			u := build(t, []Coin{pc, sCoin, bCoin, fCoin}, []Out{
				{tB, 10, sRecvV1}, {tA, 100, bEnc}, {tA, 300, sEnc}, {tB, 1000, buyerChange}, {tF, 4700, feeChange}, {tF, 300, nil},
			})
			u.Tx.Locktime = lt
			u.Tx.Inputs[0].Sequence = seq
			if withWit {
				u.Tx.Inputs[0].Witness = [][]byte{rl.Script, rl.Control}
			}
			return u
		}
		wantRefused(t, CheckTrade(makeTx(expiry, 0xfffffffe, true), sSide), "lock time")
		wantRefused(t, CheckTrade(makeTx(expiry, 0xfffffffe, true), bSide), "lock time")
		wantRefused(t, CheckTrade(makeTx(0, 0xfffffffe, false), sSide), "not final")
		wantRefused(t, CheckTrade(makeTx(0, Sequence, true), sSide), "pre-populated witness")
	})

	t.Run("non-CLTV resting order fill witness smuggled in unsigned trade refused", func(t *testing.T) {
		ord := covenant.DefaultOrder(tB, tA, 1, 1, 10, sellerV1Prog[:], int64(expiry), covenant.NUMS)
		ot, err := ord.Derive()
		if err != nil {
			t.Fatal(err)
		}
		oc := Coin{Txid: tid(24), Vout: 0, Asset: tB, Value: 10, Script: ot.ScriptPubKey}
		u := build(t, []Coin{oc, sCoin, bCoin, fCoin}, []Out{
			{tB, 10, sRecvV1}, {tA, 100, bEnc}, {tA, 300, sEnc}, {tB, 1000, buyerChange}, {tF, 4700, feeChange}, {tF, 300, nil},
		})
		u.Tx.Inputs[0].Witness = ot.FillWitness(covenant.NUMS)
		wantRefused(t, CheckTrade(u, sSide), "pre-populated witness")
		wantRefused(t, CheckTrade(u, bSide), "pre-populated witness")
	})

	t.Run("non-CLTV covenant holding restricted asset refused even with empty witness", func(t *testing.T) {
		// Even with Locktime=0, Sequence=0xffffffff, and empty witness, any
		// input of restricted asset tA whose script is not the seller's enclave
		// is refused via AssetInputScript on both seller and buyer sides.
		ord := covenant.DefaultOrder(tA, tB, 1, 1, 100, sellerV1Prog[:], int64(expiry), covenant.NUMS)
		ot, err := ord.Derive()
		if err != nil {
			t.Fatal(err)
		}
		oc := Coin{Txid: tid(25), Vout: 0, Asset: tA, Value: 300, Script: ot.ScriptPubKey}
		u := build(t, []Coin{oc, bCoin, fCoin}, []Out{
			{tA, 300, bEnc}, {tB, 10, sRecvV1}, {tB, 990, buyerChange}, {tF, 4700, feeChange}, {tF, 300, nil},
		})
		bs := bSide
		bs.AssetInputScript = map[[32]byte][]byte{tA: sEnc}
		wantRefused(t, CheckTrade(u, bs), "expected enclave script")

		// CheckStandardWalletWitness also refuses script-path covenant witnesses
		// on P2TR payment inputs while allowing P2WPKH and P2TR key-path.
		p2trSPK := append([]byte{0x51, 0x20}, make([]byte, 32)...)
		if err := CheckStandardWalletWitness(p2trSPK, ot.FillWitness(covenant.NUMS)); err == nil {
			t.Fatal("CheckStandardWalletWitness must refuse Taproot script-path covenant witness")
		}
		if err := CheckStandardWalletWitness(p2trSPK, [][]byte{make([]byte, 64)}); err != nil {
			t.Fatalf("CheckStandardWalletWitness refused valid P2TR key-path witness: %v", err)
		}
		p2wpkhSPK := append([]byte{0x00, 0x14}, make([]byte, 20)...)
		if err := CheckStandardWalletWitness(p2wpkhSPK, [][]byte{make([]byte, 71), make([]byte, 33)}); err != nil {
			t.Fatalf("CheckStandardWalletWitness refused valid P2WPKH witness: %v", err)
		}
	})
}

func TestCheckTradeRefusesMalformedElementsFieldsAndDuplicates(t *testing.T) {
	t.Run("version not 2", func(t *testing.T) {
		u, _ := BuildDvP(plan())
		u.Tx.Version = 1
		wantRefused(t, CheckTrade(u, sellerSide()), "version 1")
		wantRefused(t, CheckTrade(u, buyerSide()), "version 1")
	})

	t.Run("issuance on input", func(t *testing.T) {
		u, _ := BuildDvP(plan())
		u.Tx.Inputs[1].Issuance = &transaction.TxIssuance{}
		wantRefused(t, CheckTrade(u, sellerSide()), "issuance")
		wantRefused(t, CheckTrade(u, buyerSide()), "issuance")
	})

	t.Run("pegin on input", func(t *testing.T) {
		u, _ := BuildDvP(plan())
		u.Tx.Inputs[1].IsPegin = true
		wantRefused(t, CheckTrade(u, sellerSide()), "peg-in")
		wantRefused(t, CheckTrade(u, buyerSide()), "peg-in")
	})

	t.Run("non-empty scriptSig on input", func(t *testing.T) {
		u, _ := BuildDvP(plan())
		u.Tx.Inputs[1].Script = []byte{0x16, 0x00, 0x14}
		wantRefused(t, CheckTrade(u, sellerSide()), "scriptSig")
		wantRefused(t, CheckTrade(u, buyerSide()), "scriptSig")
	})

	t.Run("blinding nonce on output", func(t *testing.T) {
		u, _ := BuildDvP(plan())
		u.Tx.Outputs[0].Nonce = append([]byte{0x02}, make([]byte, 32)...)
		wantRefused(t, CheckTrade(u, sellerSide()), "blinding nonce")
		wantRefused(t, CheckTrade(u, buyerSide()), "blinding nonce")
	})

	t.Run("rangeproof or surjectionproof on output", func(t *testing.T) {
		u, _ := BuildDvP(plan())
		u.Tx.Outputs[0].RangeProof = []byte{0x01, 0x02}
		wantRefused(t, CheckTrade(u, sellerSide()), "confidential proofs")
		u2, _ := BuildDvP(plan())
		u2.Tx.Outputs[1].SurjectionProof = []byte{0x03, 0x04}
		wantRefused(t, CheckTrade(u2, buyerSide()), "confidential proofs")
	})

	t.Run("duplicate inputs refused", func(t *testing.T) {
		u := build(t, []Coin{sellerCoin, buyerCoin, buyerCoin, buyerFeeCoin}, []Out{
			{tA, 100, buyerEnc}, {tB, 10, sellerRecv}, {tA, 300, sellerEnc}, {tB, 1990, buyerChange}, {tF, 4700, feeChange}, {tF, 300, nil},
		})
		wantRefused(t, CheckTrade(u, sellerSide()), "more than once")
		wantRefused(t, CheckTrade(u, buyerSide()), "more than once")
	})

	t.Run("offered coin metadata mismatch refused", func(t *testing.T) {
		u, _ := BuildDvP(plan())
		u.Coins[0].Value = 999 // mismatched from sellerSide().Offered
		wantRefused(t, CheckTrade(u, sellerSide()), "does not match offered coin")
	})

	t.Run("uint64 overflow in accounting cannot bypass check", func(t *testing.T) {
		huge := Coin{Txid: tid(30), Vout: 0, Asset: tA, Value: math.MaxUint64 - 5, Script: sellerEnc}
		u := build(t, []Coin{huge, buyerCoin, buyerFeeCoin}, []Out{
			{tA, math.MaxUint64 - 5, buyerEnc}, {tB, 10, sellerRecv}, {tB, 990, buyerChange}, {tF, 4700, feeChange}, {tF, 300, nil},
		})
		side := TradeSide{
			Offered: []Coin{huge},
			Ours:    [][]byte{sellerEnc, sellerRecv},
			Gives:   map[[32]byte]uint64{tA: 100},
			Gets:    []Out{{Asset: tB, Value: 10, Script: sellerRecv}},
		}
		wantRefused(t, CheckTrade(u, side), "takes")
	})

	t.Run("BuildDvP refuses duplicate coins and missing scripts", func(t *testing.T) {
		p := plan()
		p.BuyerCoins = []Coin{buyerCoin, buyerCoin}
		if _, err := BuildDvP(p); err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Fatalf("expected duplicate input error from BuildDvP, got %v", err)
		}
		p2 := plan()
		p2.BuyerChange = nil
		if _, err := BuildDvP(p2); err == nil || !strings.Contains(err.Error(), "buyer change") {
			t.Fatalf("expected buyer change script error from BuildDvP, got %v", err)
		}
	})

	t.Run("unsigned non-restricted P2WSH covenant input refused", func(t *testing.T) {
		p2wsh := append([]byte{0x00, 0x20}, make([]byte, 32)...)
		covCoin := Coin{Txid: tid(31), Vout: 0, Asset: tB, Value: 1000, Script: p2wsh}
		stdFee := append([]byte{0x00, 0x14}, make([]byte, 20)...)
		stdFeeCoin := Coin{Txid: tid(32), Vout: 0, Asset: tF, Value: 5000, Script: stdFee}
		u := build(t, []Coin{sellerCoin, covCoin, stdFeeCoin}, []Out{
			{tA, 100, buyerEnc}, {tB, 10, sellerRecv}, {tA, 300, sellerEnc}, {tB, 990, buyerChange}, {tF, 4700, stdFee}, {tF, 300, nil},
		})
		side := sellerSide()
		side.AssetInputScript = map[[32]byte][]byte{tA: sellerEnc}
		side.RequireStandardCounterpartyScripts = true
		wantRefused(t, CheckTrade(u, side), "not a standard wallet script")
	})

	t.Run("unsigned unrelated-asset covenant order input refused", func(t *testing.T) {
		var tC [32]byte
		tC[0] = 0xcc
		p2trCov := append([]byte{0x51, 0x20}, make([]byte, 32)...)
		p2trCov[2] = 0x77
		orderCoin := Coin{Txid: tid(33), Vout: 0, Asset: tC, Value: 500, Script: p2trCov}
		u := build(t, []Coin{sellerCoin, buyerCoin, buyerFeeCoin, orderCoin}, []Out{
			{tA, 100, buyerEnc}, {tB, 10, sellerRecv}, {tA, 300, sellerEnc}, {tB, 990, buyerChange}, {tF, 4700, feeChange}, {tC, 500, buyerChange}, {tF, 300, nil},
		})
		wantRefused(t, CheckTrade(u, sellerSide()), "unexpected asset")
		wantRefused(t, CheckTrade(u, buyerSide()), "unexpected asset")
	})
}
