package restricted

import (
	"bytes"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/txscript"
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
		validSig := append(make([]byte, 70), byte(txscript.SigHashAll))
		validPub := append([]byte{0x02}, make([]byte, 32)...)
		if err := CheckStandardWalletWitness(p2wpkhSPK, [][]byte{validSig, validPub}); err != nil {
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

	t.Run("ReturnScripts blocks routing unrestricted change into enclave", func(t *testing.T) {
		// Hostile taker routes buying maker's 990 AssetB wallet change into
		// buyerEnc instead of buyerChange!
		u := build(t, []Coin{sellerCoin, buyerCoin, buyerFeeCoin}, []Out{
			{tA, 100, buyerEnc}, {tB, 10, sellerRecv}, {tA, 300, sellerEnc},
			{tB, 990, buyerEnc}, // redirected into enclave!
			{tF, 4700, feeChange}, {tF, 300, nil},
		})
		side := TradeSide{
			Offered: []Coin{buyerCoin},
			WalletOwns: map[string]bool{
				outpointKey(buyerCoin.Txid, 0): true,
			},
			Ours:          [][]byte{buyerEnc, buyerChange},
			ReturnScripts: map[[32]byte][][]byte{tA: {buyerEnc}, tB: {buyerChange}},
			Gives:         map[[32]byte]uint64{tB: 10},
			Gets:          []Out{{Asset: tA, Value: 100, Script: buyerEnc}},
		}
		wantRefused(t, CheckTrade(u, side), "takes")

		// Hostile taker routes selling maker's restricted AssetA change into
		// sellerRecv (wallet) instead of sellerEnc!
		u2 := build(t, []Coin{sellerCoin, buyerCoin, buyerFeeCoin}, []Out{
			{tA, 100, buyerEnc}, {tB, 10, sellerRecv},
			{tA, 300, sellerRecv}, // redirected out of enclave!
			{tB, 990, buyerChange}, {tF, 4700, feeChange}, {tF, 300, nil},
		})
		sSide := sellerSide()
		sSide.ReturnScripts = map[[32]byte][][]byte{tA: {sellerEnc}, tB: {sellerRecv}}
		wantRefused(t, CheckTrade(u2, sSide), "takes")
	})

	t.Run("DisallowCounterpartyAssetUnlessFee rejects unoffered AssetB when fee is separate but allows fee in AssetB", func(t *testing.T) {
		extraB := Coin{Txid: tid(34), Vout: 0, Asset: tB, Value: 500, Script: sellerRecv}
		u := build(t, []Coin{sellerCoin, buyerCoin, extraB, buyerFeeCoin}, []Out{
			{tA, 100, buyerEnc}, {tB, 510, sellerRecv}, {tA, 300, sellerEnc}, {tB, 990, buyerChange}, {tF, 4700, feeChange}, {tF, 300, nil},
		})
		side := TradeSide{
			Offered:                            []Coin{buyerCoin},
			Ours:                               [][]byte{buyerEnc, buyerChange},
			ReturnScripts:                      map[[32]byte][][]byte{tA: {buyerEnc}, tB: {buyerChange}},
			DisallowCounterpartyAssetUnlessFee: map[[32]byte]bool{tB: true},
			Gives:                              map[[32]byte]uint64{tB: 10},
			Gets:                               []Out{{Asset: tA, Value: 100, Script: buyerEnc}},
		}
		wantRefused(t, CheckTrade(u, side), "disallowed counterparty asset")

		// Honest trade where taker pays the trade fee in AssetB (tB) MUST pass
		// even when DisallowCounterpartyAssetUnlessFee[tB] is true!
		uFeeB := build(t, []Coin{sellerCoin, buyerCoin, extraB}, []Out{
			{tA, 100, buyerEnc}, {tB, 10, sellerRecv}, {tA, 300, sellerEnc}, {tB, 990, buyerChange}, {tB, 200, sellerRecv}, {tB, 300, nil},
		})
		if err := CheckTrade(uFeeB, side); err != nil {
			t.Fatalf("honest trade paying fee in AssetB was wrongly refused: %v", err)
		}
	})
}

func TestBuildDvPPopTx(t *testing.T) {
	var genesis [32]byte
	genesis[0] = 0x55
	p2wpkhKey, _ := btcec.NewPrivateKey()
	p2trKey, _ := btcec.NewPrivateKey()
	p2wpkhSPK := append([]byte{0x00, 0x14}, btcutil.Hash160(p2wpkhKey.PubKey().SerializeCompressed())...)
	p2trSPK := append([]byte{0x51, 0x20}, schnorr.SerializePubKey(p2trKey.PubKey())...)
	coins := []Coin{
		{Txid: tid(51), Vout: 0, Asset: tB, Value: 1000, Script: p2wpkhSPK},
		{Txid: tid(52), Vout: 1, Asset: tF, Value: 5000, Script: p2trSPK},
	}
	dvpTxid := tid(99)
	uPop, err := BuildDvPPopTx(coins, dvpTxid)
	if err != nil {
		t.Fatalf("BuildDvPPopTx: %v", err)
	}
	if uPop.Tx.Version != 2 || uPop.Tx.Locktime != DvPPopLocktime {
		t.Fatalf("want v2 locktime=%#x, got v%d locktime=%#x", DvPPopLocktime, uPop.Tx.Version, uPop.Tx.Locktime)
	}
	for i, in := range uPop.Tx.Inputs {
		if in.Sequence != 0xfffffffe {
			t.Fatalf("input %d sequence = %#x, want 0xfffffffe", i, in.Sequence)
		}
	}
	if len(uPop.Tx.Outputs) != 1 || len(uPop.Tx.Outputs[0].Script) == 0 || uPop.Tx.Outputs[0].Script[0] != 0x6a {
		t.Fatalf("expected single OP_RETURN output with zero fee, got %d outputs", len(uPop.Tx.Outputs))
	}
	w0, err := SignStandardWalletInput(uPop, 0, p2wpkhKey, genesis, txscript.SigHashAll)
	if err != nil {
		t.Fatal(err)
	}
	w1, err := SignStandardWalletInput(uPop, 1, p2trKey, genesis, txscript.SigHashDefault)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyStandardWalletWitness(uPop, 0, w0, genesis); err != nil {
		t.Fatalf("verify u_pop P2WPKH: %v", err)
	}
	if err := VerifyStandardWalletWitness(uPop, 1, w1, genesis); err != nil {
		t.Fatalf("verify u_pop P2TR: %v", err)
	}
	// Witness signed for one dvpTxid must NOT verify against a different dvpTxid!
	uPopOther, err := BuildDvPPopTx(coins, tid(98))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyStandardWalletWitness(uPopOther, 0, w0, genesis); err == nil {
		t.Fatal("u_pop signature must bind to dvpTxid")
	}
	if err := VerifyStandardWalletWitness(uPopOther, 1, w1, genesis); err == nil {
		t.Fatal("u_pop P2TR signature must bind to dvpTxid")
	}
}

func TestVerifyStandardWalletWitnessCrypto(t *testing.T) {
	var genesis [32]byte
	genesis[0] = 0x42
	p2wpkhKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	p2trKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	p2wpkhSPK := append([]byte{0x00, 0x14}, btcutil.Hash160(p2wpkhKey.PubKey().SerializeCompressed())...)
	p2trSPK := append([]byte{0x51, 0x20}, schnorr.SerializePubKey(p2trKey.PubKey())...)

	// A permissionless covenant.Order locked under NUMS internal key.
	orderTree, err := covenant.DefaultOrder(tB, tA, 1, 10, 10, make([]byte, 32), 1_800_000_000, [32]byte{7}).Derive()
	if err != nil {
		t.Fatal(err)
	}

	cP2WPKH := Coin{Txid: tid(41), Vout: 0, Asset: tB, Value: 1000, Script: p2wpkhSPK}
	cP2TR := Coin{Txid: tid(42), Vout: 0, Asset: tF, Value: 5000, Script: p2trSPK}
	cCov := Coin{Txid: tid(43), Vout: 0, Asset: tB, Value: 1000, Script: orderTree.ScriptPubKey}

	u := build(t, []Coin{sellerCoin, cP2WPKH, cP2TR, cCov}, []Out{
		{tA, 100, buyerEnc}, {tB, 2000, sellerRecv}, {tA, 300, sellerEnc}, {tF, 4700, p2trSPK}, {tF, 300, nil},
	})

	// 1. Genuine P2WPKH SIGHASH_ALL passes.
	w0, err := SignStandardWalletInput(u, 1, p2wpkhKey, genesis, txscript.SigHashAll)
	if err != nil {
		t.Fatalf("sign P2WPKH: %v", err)
	}
	if err := VerifyStandardWalletWitness(u, 1, w0, genesis); err != nil {
		t.Fatalf("valid P2WPKH rejected: %v", err)
	}

	// 2. Genuine P2TR SIGHASH_DEFAULT (64-byte) and SIGHASH_ALL (65-byte 0x01) pass.
	w1Def, err := SignStandardWalletInput(u, 2, p2trKey, genesis, txscript.SigHashDefault)
	if err != nil {
		t.Fatalf("sign P2TR default: %v", err)
	}
	if err := VerifyStandardWalletWitness(u, 2, w1Def, genesis); err != nil {
		t.Fatalf("valid P2TR SIGHASH_DEFAULT rejected: %v", err)
	}
	w1All, err := SignStandardWalletInput(u, 2, p2trKey, genesis, txscript.SigHashAll)
	if err != nil {
		t.Fatalf("sign P2TR all: %v", err)
	}
	if err := VerifyStandardWalletWitness(u, 2, w1All, genesis); err != nil {
		t.Fatalf("valid P2TR SIGHASH_ALL rejected: %v", err)
	}

	// 3. Forged 64-byte Schnorr signature on NUMS covenant.Order is REJECTED.
	forged := [][]byte{bytes.Repeat([]byte{0x11}, 64)}
	if err := VerifyStandardWalletWitness(u, 3, forged, genesis); err == nil {
		t.Fatal("forged 64-byte dummy signature on covenant.Order must be rejected")
	}
	// Real Schnorr signature from another key on covenant.Order is REJECTED.
	wrongCov, err := SignStandardWalletInput(u, 3, otherKey, genesis, txscript.SigHashDefault)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyStandardWalletWitness(u, 3, wrongCov, genesis); err == nil {
		t.Fatal("wrong-key Schnorr signature on covenant.Order must be rejected")
	}
	// Script-path [FillLeaf, ControlBlock] witness on covenant.Order is REJECTED.
	if err := VerifyStandardWalletWitness(u, 3, [][]byte{orderTree.FillLeaf, orderTree.ControlBlock(covenant.NUMS)}, genesis); err == nil {
		t.Fatal("script-path witness on covenant.Order must be rejected")
	}

	// 4. Non-SIGHASH_ALL / non-SIGHASH_DEFAULT sighash types are REJECTED.
	for _, ht := range []txscript.SigHashType{txscript.SigHashNone, txscript.SigHashSingle, txscript.SigHashAll | txscript.SigHashAnyOneCanPay} {
		wBadV0, err := SignStandardWalletInput(u, 1, p2wpkhKey, genesis, ht)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyStandardWalletWitness(u, 1, wBadV0, genesis); err == nil {
			t.Fatalf("P2WPKH with sighash %#x must be rejected", ht)
		}
		wBadV1, err := SignStandardWalletInput(u, 2, p2trKey, genesis, ht)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyStandardWalletWitness(u, 2, wBadV1, genesis); err == nil {
			t.Fatalf("P2TR with sighash %#x must be rejected", ht)
		}
	}
	// 65-byte P2TR signature with trailing 0x00 (invalid per BIP341) is REJECTED.
	bad65 := append(append([]byte(nil), w1Def[0]...), 0x00)
	if err := VerifyStandardWalletWitness(u, 2, [][]byte{bad65}, genesis); err == nil {
		t.Fatal("65-byte P2TR witness with trailing 0x00 must be rejected")
	}

	// 5. Wrong genesis hash causes P2TR verification to fail.
	var wrongGenesis [32]byte
	wrongGenesis[0] = 0x99
	if err := VerifyStandardWalletWitness(u, 2, w1Def, wrongGenesis); err == nil {
		t.Fatal("P2TR verification must commit to genesis hash")
	}
	// 6. Wrong pubkey for P2WPKH is REJECTED.
	wWrongV0, err := SignStandardWalletInput(u, 1, otherKey, genesis, txscript.SigHashAll)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyStandardWalletWitness(u, 1, wWrongV0, genesis); err == nil {
		t.Fatal("P2WPKH signed by wrong pubkey must be rejected")
	}
}
