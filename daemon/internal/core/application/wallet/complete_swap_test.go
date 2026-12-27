package wallet

import (
	"context"
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/core/domain"
	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/txscript"
	"github.com/vulpemventures/go-elements/confidential"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/psetv2"
)

// ---------------------------------------------------------------------------
// Happy paths: the maker signs its own coins and only them, and its outputs
// pay it exactly.
// ---------------------------------------------------------------------------

type wantOut struct {
	asset  string
	value  uint64
	maker  bool // paid to a script the maker's account derived
	fee    bool
	blind  bool
	takers string
}

func checkSwap(
	t *testing.T, w *swapWallet, signed string, coins []ports.Utxo,
	wantCoins []fakeCoin, wantMakerOuts []wantOut, numTakerIns, numTakerOuts int,
) {
	t.Helper()
	if w.signCalls != 1 {
		t.Fatalf("the wallet was asked to sign %d times, want once", w.signCalls)
	}
	if len(coins) != len(wantCoins) {
		t.Fatalf("CompleteSwap answered %d coins, want %d", len(coins), len(wantCoins))
	}
	named := map[outpoint]bool{}
	for _, k := range w.inputsToSign {
		named[coinOutpoint(k)] = true
	}
	if len(named) != len(wantCoins) || len(w.inputsToSign) != len(wantCoins) {
		t.Fatalf("the wallet was asked to sign %v, want exactly %d coin(s)", w.inputsToSign, len(wantCoins))
	}
	for i, c := range wantCoins {
		if coinOutpoint(coins[i]) != c.op() {
			t.Fatalf("coin %d is %s, want %s", i, coinOutpoint(coins[i]), c.op())
		}
		if !named[c.op()] {
			t.Fatalf("coin %s was not named to the signer", c.op())
		}
	}
	p := signedPsetOf(t, signed)
	if len(p.Inputs) != numTakerIns+len(wantCoins) {
		t.Fatalf("signed pset has %d inputs", len(p.Inputs))
	}
	for i, in := range p.Inputs {
		mine := named[psetInputOutpoint(in)]
		if mine != (len(in.PartialSigs) > 0) {
			t.Fatalf("input %d: maker coin=%v but signatures=%d", i, mine, len(in.PartialSigs))
		}
		if i < numTakerIns && mine {
			t.Fatalf("taker input %d was signed by the maker", i)
		}
		if mine && in.SigHashType != txscript.SigHashAll {
			t.Fatalf("maker input %d signed with sighash %v", i, in.SigHashType)
		}
		if len(in.FinalScriptSig) > 0 || len(in.FinalScriptWitness) > 0 {
			t.Fatalf("input %d came back finalized", i)
		}
	}
	if len(p.Outputs) != numTakerOuts+len(wantMakerOuts) {
		t.Fatalf("signed pset has %d outputs, want %d", len(p.Outputs), numTakerOuts+len(wantMakerOuts))
	}
	for j, want := range wantMakerOuts {
		o := p.Outputs[numTakerOuts+j]
		asset := elementsutil.TxIDFromBytes(o.Asset)
		if asset != want.asset || o.Value != want.value {
			t.Fatalf("maker output %d pays %d of %s, want %d of %s", j, o.Value, asset, want.value, want.asset)
		}
		if o.Value == 0 {
			t.Fatalf("maker output %d pays nothing", j)
		}
		script := hex.EncodeToString(o.Script)
		switch {
		case want.fee:
			if len(o.Script) != 0 || len(o.BlindingPubkey) != 0 || len(o.ValueCommitment) != 0 {
				t.Fatalf("maker output %d is not an explicit fee output", j)
			}
		case want.maker:
			if !w.makerScripts[script] {
				t.Fatalf("maker output %d pays %s, not a script the maker derived", j, script)
			}
		}
		if want.blind != (len(o.ValueCommitment) > 0) {
			t.Fatalf("maker output %d blinded=%v, want %v", j, len(o.ValueCommitment) > 0, want.blind)
		}
	}
}

// Explicit swap, separate fee asset: the maker gives USD from its market
// account and pays the network fee in the native asset from the fee account.
func TestCompleteSwapExplicitSeparateFeeAsset(t *testing.T) {
	give := newCoin("give", tMarket, tUSD, 1_500_000)
	fee := newCoin("fee", domain.FeeAccount, tNative, 10_000)
	w := newSwapWallet(give, fee)
	w.queue([]fakeCoin{give}, 500_000)
	w.queue([]fakeCoin{fee}, 10_000-650)
	s := newSwapService(w, nil)

	signed, coins, unlock, err := s.CompleteSwap(tMarket, plainRequest(t), 100, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if unlock != 1234 {
		t.Fatalf("unlock time %d", unlock)
	}
	if w.blindCalls != 0 {
		t.Fatal("an explicit swap was blinded")
	}
	if got := w.selectCalls; len(got) != 2 || got[1].account != domain.FeeAccount || got[1].asset != tNative || got[1].amount != 650 {
		t.Fatalf("selections %+v", got)
	}
	checkSwap(t, w, signed, coins, []fakeCoin{give, fee}, []wantOut{
		{asset: tNative, value: 3_000_000, maker: true},
		{asset: tUSD, value: 500_000, maker: true},
		{asset: tNative, value: 9_500, maker: true},
		{asset: tNative, value: 500, fee: true},
	}, 1, 2)
}

// Shared fee asset: USD is fee-eligible, so the fee is paid in USD out of the
// give leg's change, with no second selection.
func TestCompleteSwapSharedFeeAssetFromGiveChange(t *testing.T) {
	give := newCoin("give", tMarket, tUSD, 1_500_000)
	w := newSwapWallet(give)
	w.queue([]fakeCoin{give}, 500_000)
	s := newSwapService(w, fakeRates{m: map[string]uint64{tUSD: 200_000_000}})

	signed, coins, _, err := s.CompleteSwap(tMarket, plainRequest(t), 100, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.selectCalls) != 1 {
		t.Fatalf("selections %+v", w.selectCalls)
	}
	// Fee 650 native reserved = 325 USD at 2e8; final 500 native = 250 USD.
	checkSwap(t, w, signed, coins, []fakeCoin{give}, []wantOut{
		{asset: tNative, value: 3_000_000, maker: true},
		{asset: tUSD, value: 500_000 - 250, maker: true},
		{asset: tUSD, value: 250, fee: true},
	}, 1, 2)
}

// Shared fee asset with no room in the give change: a second USD selection
// from the same account funds the fee.
func TestCompleteSwapSharedFeeAssetSecondSelection(t *testing.T) {
	give := newCoin("give", tMarket, tUSD, 1_000_000)
	fee := newCoin("fee-usd", tMarket, tUSD, 2_000)
	w := newSwapWallet(give, fee)
	w.queue([]fakeCoin{give}, 0)
	w.queue([]fakeCoin{fee}, 2_000-325)
	s := newSwapService(w, fakeRates{m: map[string]uint64{tUSD: 200_000_000}})

	signed, coins, _, err := s.CompleteSwap(tMarket, plainRequest(t), 100, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := w.selectCalls; len(got) != 2 || got[1].account != tMarket || got[1].asset != tUSD || got[1].amount != 325 {
		t.Fatalf("selections %+v", got)
	}
	checkSwap(t, w, signed, coins, []fakeCoin{give, fee}, []wantOut{
		{asset: tNative, value: 3_000_000, maker: true},
		{asset: tUSD, value: 2_000 - 250, maker: true},
		{asset: tUSD, value: 250, fee: true},
	}, 1, 2)
}

// Confidential: a blinded give coin turns the maker's own outputs blinded
// (keys derived from the account's master blinding key), the PSET is blinded,
// and only the maker's coins are signed. The fee output stays explicit.
func TestCompleteSwapConfidential(t *testing.T) {
	for _, conf := range []bool{false, true} {
		give := newCoin("give", tMarket, tUSD, 1_500_000)
		give.assetBlinder, give.valueBlinder = strings.Repeat("1a", 32), strings.Repeat("2b", 32)
		fee := newCoin("fee", domain.FeeAccount, tNative, 10_000)
		w := newSwapWallet(give, fee)
		w.confAddrs = conf
		w.queue([]fakeCoin{give}, 500_000)
		w.queue([]fakeCoin{fee}, 10_000-650)
		s := newSwapService(w, nil)

		req := plainRequest(t)
		req.reveal = []ports.UnblindedInput{revealed{0, tNative, 5_000_000}}
		signed, coins, _, err := s.CompleteSwap(tMarket, req, 100, true, conf)
		if err != nil {
			t.Fatalf("confidential addresses=%v: %v", conf, err)
		}
		if w.blindCalls != 1 {
			t.Fatalf("blinded %d times", w.blindCalls)
		}
		checkSwap(t, w, signed, coins, []fakeCoin{give, fee}, []wantOut{
			{asset: tNative, value: 3_000_000, maker: true, blind: true},
			{asset: tUSD, value: 500_000, maker: true, blind: true},
			{asset: tNative, value: 9_500, maker: true, blind: true},
			{asset: tNative, value: 500, fee: true},
		}, 1, 2)
		// The blinding is real: each maker output's commitments are to its
		// clear asset and amount. Its blinding key is the account's SLIP-77
		// key unless the address carried its own, and the maker then
		// unblinds what it is paid with it.
		masters := s.masterBlindingKeys(context.Background())
		p := signedPsetOf(t, signed)
		for i := 2; i <= 4; i++ {
			o := p.Outputs[i]
			key := unblindingKey(masters, o.Script, o.BlindingPubkey)
			if (key != nil) == conf {
				t.Fatalf("confidential addresses=%v: maker output %d unblinding key held=%v", conf, i, key != nil)
			}
			if err := checkMakerCommitments(o, key); err != nil {
				t.Fatalf("confidential addresses=%v: maker output %d: %v", conf, i, err)
			}
		}
	}
}

// The taker's coin is confidential, its range proof in the request, and the
// request reveals it with its blinders: the maker blinds over it and signs.
// Reading a prevout through psetv2's GetUtxo writes that range proof into the
// prevout in place, and the checks that the request's inputs come through
// building and blinding unchanged read what the PSET says, not that.
func TestCompleteSwapConfidentialTakerCoin(t *testing.T) {
	give := newCoin("give", tMarket, tUSD, 1_500_000)
	fee := newCoin("fee", domain.FeeAccount, tNative, 10_000)
	w := newSwapWallet(give, fee)
	w.queue([]fakeCoin{give}, 500_000)
	w.queue([]fakeCoin{fee}, 10_000-650)
	s := newSwapService(w, nil)

	script, _ := hex.DecodeString(takerCoin.script)
	prevout, rangeProof, abf, vbf := confidentialCoin(t, tNative, takerCoin.value, script)
	p, err := psetv2.New(
		[]psetv2.InputArgs{{Txid: takerCoin.txid, TxIndex: takerCoin.vout}},
		[]psetv2.OutputArgs{
			{Asset: takerRecv.asset, Amount: takerRecv.value, Script: mustHex(t, takerRecv.script)},
			{Asset: takerChange.asset, Amount: takerChange.value, Script: mustHex(t, takerChange.script)},
		}, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	u, err := psetv2.NewUpdater(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := u.AddInWitnessUtxo(0, prevout); err != nil {
		t.Fatal(err)
	}
	if err := u.AddInUtxoRangeProof(0, rangeProof); err != nil {
		t.Fatal(err)
	}
	tx, err := p.ToBase64()
	if err != nil {
		t.Fatal(err)
	}
	req := swapReq{
		assetP: tNative, amountP: 3_000_000, assetR: tUSD, amountR: 1_000_000, tx: tx,
		reveal: []ports.UnblindedInput{revealedBlinded{
			revealed{0, tNative, takerCoin.value}, abf, vbf,
		}},
	}
	signed, coins, _, err := s.CompleteSwap(tMarket, req, 100, true, true)
	if err != nil {
		t.Fatal(err)
	}
	checkSwap(t, w, signed, coins, []fakeCoin{give, fee}, []wantOut{
		{asset: tNative, value: 3_000_000, maker: true, blind: true},
		{asset: tUSD, value: 500_000, maker: true, blind: true},
		{asset: tNative, value: 9_500, maker: true, blind: true},
		{asset: tNative, value: 500, fee: true},
	}, 1, 2)
}

type revealedCustom struct {
	revealed
	assetBlinder  string
	amountBlinder string
}

func (r revealedCustom) GetAssetBlinder() string  { return r.assetBlinder }
func (r revealedCustom) GetAmountBlinder() string { return r.amountBlinder }

// Explicit taker input with empty blinders in a blinded swap: normalizeExplicitBlinders
// fills the canonical 64-zero blinder so ocean-wallet's BlindPset accepts it, while
// leaving confidential, partially-blinded, malformed, nil, or out-of-range inputs untouched.
func TestNormalizeExplicitBlinders(t *testing.T) {
	wantZero := strings.Repeat("0", 64)
	if zeroBlinderHex != wantZero {
		t.Fatalf("zeroBlinderHex=%q, want 64 zeros", zeroBlinderHex)
	}
	if raw, err := hex.DecodeString(zeroBlinderHex); err != nil || len(raw) != 32 {
		t.Fatalf("zeroBlinderHex must decode to 32 bytes: len=%d err=%v", len(raw), err)
	}

	explicitPtx, err := psetv2.NewPsetFromBase64(takerPset(t, []takerIn{takerCoin}, []takerOut{takerRecv, takerChange}))
	if err != nil {
		t.Fatal(err)
	}
	orig := revealedCustom{revealed{0, tNative, takerCoin.value}, "", ""}
	origSlice := []ports.UnblindedInput{orig}
	got := normalizeExplicitBlinders(explicitPtx, origSlice)
	if len(got) != 1 || got[0].GetAssetBlinder() != wantZero || got[0].GetAmountBlinder() != wantZero {
		t.Fatalf("explicit prevout with empty blinders must normalize to 64 zeros, got asset=%q amount=%q",
			got[0].GetAssetBlinder(), got[0].GetAmountBlinder())
	}
	if origSlice[0].GetAssetBlinder() != "" || origSlice[0].GetAmountBlinder() != "" {
		t.Fatal("normalizeExplicitBlinders must not mutate the input slice")
	}

	// Half-empty blinders on explicit prevout: fill only the missing half; preserve invalid non-empty hex.
	halfAsset := normalizeExplicitBlinders(explicitPtx, []ports.UnblindedInput{
		revealedCustom{revealed{0, tNative, takerCoin.value}, "", "not-hex"},
	})
	if halfAsset[0].GetAssetBlinder() != wantZero || halfAsset[0].GetAmountBlinder() != "not-hex" {
		t.Fatalf("half-empty asset: got (%q, %q)", halfAsset[0].GetAssetBlinder(), halfAsset[0].GetAmountBlinder())
	}
	halfAmount := normalizeExplicitBlinders(explicitPtx, []ports.UnblindedInput{
		revealedCustom{revealed{0, tNative, takerCoin.value}, "bad-hex", ""},
	})
	if halfAmount[0].GetAssetBlinder() != "bad-hex" || halfAmount[0].GetAmountBlinder() != wantZero {
		t.Fatalf("half-empty amount: got (%q, %q)", halfAmount[0].GetAssetBlinder(), halfAmount[0].GetAmountBlinder())
	}

	// Nil ptx, nil element, out-of-range index, max uint32 index: must not panic or rewrite.
	if gotNilPtx := normalizeExplicitBlinders(nil, origSlice); gotNilPtx[0].GetAmountBlinder() != "" {
		t.Fatal("nil ptx must return reveals unchanged")
	}
	edge := normalizeExplicitBlinders(explicitPtx, []ports.UnblindedInput{
		nil,
		revealedCustom{revealed{1, tNative, takerCoin.value}, "", ""},
		revealedCustom{revealed{math.MaxUint32, tNative, takerCoin.value}, "", ""},
	})
	if edge[0] != nil || edge[1].GetAmountBlinder() != "" || edge[2].GetAmountBlinder() != "" {
		t.Fatalf("edge cases must pass through untouched: %+v", edge)
	}

	// Missing prevout must not be rewritten.
	noPrevPtx, err := psetv2.New(
		[]psetv2.InputArgs{{Txid: takerCoin.txid, TxIndex: takerCoin.vout}},
		[]psetv2.OutputArgs{{Asset: takerRecv.asset, Amount: takerRecv.value, Script: mustHex(t, takerRecv.script)}},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if gotNoPrev := normalizeExplicitBlinders(noPrevPtx, origSlice); gotNoPrev[0].GetAssetBlinder() != "" || gotNoPrev[0].GetAmountBlinder() != "" {
		t.Fatal("missing prevout must not be normalized")
	}

	// Confidential prevout with empty blinders must NOT be rewritten to zero.
	prevout, rangeProof, _, _ := confidentialCoin(t, tNative, takerCoin.value, mustHex(t, takerCoin.script))
	confPtx, err := psetv2.New(
		[]psetv2.InputArgs{{Txid: takerCoin.txid, TxIndex: takerCoin.vout}},
		[]psetv2.OutputArgs{{Asset: takerRecv.asset, Amount: takerRecv.value, Script: mustHex(t, takerRecv.script)}},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	u, err := psetv2.NewUpdater(confPtx)
	if err != nil {
		t.Fatal(err)
	}
	if err := u.AddInWitnessUtxo(0, prevout); err != nil {
		t.Fatal(err)
	}
	if err := u.AddInUtxoRangeProof(0, rangeProof); err != nil {
		t.Fatal(err)
	}
	gotConf := normalizeExplicitBlinders(confPtx, origSlice)
	if gotConf[0].GetAssetBlinder() != "" || gotConf[0].GetAmountBlinder() != "" {
		t.Fatalf("confidential prevout with empty blinders must not be rewritten, got asset=%q amount=%q",
			gotConf[0].GetAssetBlinder(), gotConf[0].GetAmountBlinder())
	}

	// Partially-blinded prevout with empty Nonce (so TxOutput.IsConfidential() is false,
	// but Value is a 33-byte commitment 0x08..): asset is explicit, value is NOT explicit.
	partialPrev := *explicitPtx.Inputs[0].GetUtxo()
	partialPrev.Nonce = []byte{0x00}
	partialPrev.Value = append([]byte{0x08}, make([]byte, 32)...)
	partialPtx, err := psetv2.New(
		[]psetv2.InputArgs{{Txid: takerCoin.txid, TxIndex: takerCoin.vout}},
		[]psetv2.OutputArgs{{Asset: takerRecv.asset, Amount: takerRecv.value, Script: mustHex(t, takerRecv.script)}},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	pu, err := psetv2.NewUpdater(partialPtx)
	if err != nil {
		t.Fatal(err)
	}
	if err := pu.AddInWitnessUtxo(0, &partialPrev); err != nil {
		t.Fatal(err)
	}
	// Explicit taker input with empty blinders in a blinded swap: normalizeExplicitBlinders
	// fills canonical 64-zero blinders per explicit field so ocean-wallet's BlindPset accepts
	// explicit inputs, while leaving confidential or non-explicit fields untouched.
	gotPartial := normalizeExplicitBlinders(partialPtx, origSlice)
	if gotPartial[0].GetAssetBlinder() != wantZero || gotPartial[0].GetAmountBlinder() != "" {
		t.Fatalf("partially-blinded prevout must not zero confidential value blinder, got asset=%q amount=%q",
			gotPartial[0].GetAssetBlinder(), gotPartial[0].GetAmountBlinder())
	}

	// Mirror partial case: committed asset (0x0a..) with explicit value and null nonce.
	partialAssetPrev := *explicitPtx.Inputs[0].GetUtxo()
	partialAssetPrev.Nonce = []byte{0x00}
	partialAssetPrev.Asset = append([]byte{0x0a}, make([]byte, 32)...)
	partialAssetPtx, err := psetv2.New(
		[]psetv2.InputArgs{{Txid: takerCoin.txid, TxIndex: takerCoin.vout}},
		[]psetv2.OutputArgs{{Asset: takerRecv.asset, Amount: takerRecv.value, Script: mustHex(t, takerRecv.script)}},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	pau, err := psetv2.NewUpdater(partialAssetPtx)
	if err != nil {
		t.Fatal(err)
	}
	if err := pau.AddInWitnessUtxo(0, &partialAssetPrev); err != nil {
		t.Fatal(err)
	}
	gotPartialAsset := normalizeExplicitBlinders(partialAssetPtx, origSlice)
	if gotPartialAsset[0].GetAssetBlinder() != "" || gotPartialAsset[0].GetAmountBlinder() != wantZero {
		t.Fatalf("committed-asset prevout must not zero confidential asset blinder, got asset=%q amount=%q",
			gotPartialAsset[0].GetAssetBlinder(), gotPartialAsset[0].GetAmountBlinder())
	}
	if gotPartialAsset[0].GetIndex() != 0 || gotPartialAsset[0].GetAsset() != tNative || gotPartialAsset[0].GetAmount() != takerCoin.value {
		t.Fatalf("wrapped input must preserve index/asset/amount")
	}
}

func TestCompleteSwapBlindedAcceptsExplicitTakerInputWithEmptyBlinders(t *testing.T) {
	give := newCoin("give", tMarket, tUSD, 1_500_000)
	fee := newCoin("fee", domain.FeeAccount, tNative, 10_000)
	w := newSwapWallet(give, fee)
	w.queue([]fakeCoin{give}, 500_000)
	w.queue([]fakeCoin{fee}, 10_000-650)
	s := newSwapService(w, nil)

	req := plainRequest(t)
	req.reveal = []ports.UnblindedInput{revealedCustom{revealed{0, tNative, takerCoin.value}, "", ""}}
	signed, coins, _, err := s.CompleteSwap(tMarket, req, 100, true, true)
	if err != nil {
		t.Fatal(err)
	}
	checkSwap(t, w, signed, coins, []fakeCoin{give, fee}, []wantOut{
		{asset: tNative, value: 3_000_000, maker: true, blind: true},
		{asset: tUSD, value: 500_000, maker: true, blind: true},
		{asset: tNative, value: 9_500, maker: true, blind: true},
		{asset: tNative, value: 500, fee: true},
	}, 1, 2)
}

func TestCompleteSwapBlindedRejectsConfidentialTakerInputWithEmptyBlinders(t *testing.T) {
	give := newCoin("give", tMarket, tUSD, 1_500_000)
	fee := newCoin("fee", domain.FeeAccount, tNative, 10_000)
	w := newSwapWallet(give, fee)
	w.queue([]fakeCoin{give}, 500_000)
	w.queue([]fakeCoin{fee}, 10_000-650)
	s := newSwapService(w, nil)

	prevout, rangeProof, _, _ := confidentialCoin(t, tNative, takerCoin.value, mustHex(t, takerCoin.script))
	p, err := psetv2.New(
		[]psetv2.InputArgs{{Txid: takerCoin.txid, TxIndex: takerCoin.vout}},
		[]psetv2.OutputArgs{
			{Asset: takerRecv.asset, Amount: takerRecv.value, Script: mustHex(t, takerRecv.script)},
			{Asset: takerChange.asset, Amount: takerChange.value, Script: mustHex(t, takerChange.script)},
		}, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	u, err := psetv2.NewUpdater(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := u.AddInWitnessUtxo(0, prevout); err != nil {
		t.Fatal(err)
	}
	if err := u.AddInUtxoRangeProof(0, rangeProof); err != nil {
		t.Fatal(err)
	}
	tx, err := p.ToBase64()
	if err != nil {
		t.Fatal(err)
	}
	req := swapReq{
		assetP: tNative, amountP: 3_000_000, assetR: tUSD, amountR: 1_000_000, tx: tx,
		reveal: []ports.UnblindedInput{revealedCustom{revealed{0, tNative, takerCoin.value}, "", ""}},
	}
	signed, _, _, err := s.CompleteSwap(tMarket, req, 100, true, true)
	mustRefuseUnsigned(t, w, signed, err, "missing unblinded input amount blinder")
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Taker-funded fee: the taker's explicit fee output covers the fee; the maker
// adds no fee input or output and signs only its give coin.
func TestCompleteSwapTakerFundedFee(t *testing.T) {
	give := newCoin("give", tMarket, tUSD, 1_200_000)
	w := newSwapWallet(give)
	w.queue([]fakeCoin{give}, 200_000)
	s := newSwapService(w, nil)

	req := swapReq{
		assetP: tNative, amountP: 3_000_000, assetR: tUSD, amountR: 1_000_000,
		tx: takerPset(t, []takerIn{takerCoin}, []takerOut{
			takerRecv, {asset: tNative, value: 1_999_000, script: scriptFor("taker-change")},
			{asset: tNative, value: 1_000},
		}),
		reveal: []ports.UnblindedInput{revealed{0, tNative, 5_000_000}},
	}
	signed, coins, _, err := s.CompleteSwap(tMarket, req, 100, true, false)
	if err != nil {
		t.Fatal(err)
	}
	checkSwap(t, w, signed, coins, []fakeCoin{give}, []wantOut{
		{asset: tNative, value: 3_000_000, maker: true},
		{asset: tUSD, value: 200_000, maker: true},
	}, 1, 3)
}

// ---------------------------------------------------------------------------
// #191: a taker's request that names a coin of the maker's own wallet is
// refused before any selection or signature, from any account.
// ---------------------------------------------------------------------------

func TestCompleteSwapRefusesARequestSpendingAMakerCoin(t *testing.T) {
	cases := []struct {
		name string
		coin fakeCoin
	}{
		// The coin an earlier lift selected: still locked, same account.
		{"same account, locked by an earlier swap", newCoin("earlier-lift", tMarket, tUSD, 700_000)},
		{"another market account", newCoin("gold", tOtherMarket, tGold, 4_000)},
		{"the fee account", newCoin("fee-acct", domain.FeeAccount, tNative, 90_000)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			give := newCoin("give", tMarket, tUSD, 1_500_000)
			w := newSwapWallet(give, tc.coin)
			w.queue([]fakeCoin{give}, 500_000)
			s := newSwapService(w, nil)

			stolen := takerIn{txid: tc.coin.txid, vout: tc.coin.vout, asset: tc.coin.asset, value: tc.coin.value, script: tc.coin.script}
			signed, _, _, err := s.CompleteSwap(tMarket, plainRequest(t, stolen), 100, true, false)
			mustRefuseUnsigned(t, w, signed, err, "a coin of this wallet")
			if !strings.Contains(err.Error(), tc.coin.op().String()) {
				t.Fatalf("the refusal does not name the coin: %v", err)
			}
			if len(w.selectCalls) != 0 {
				t.Fatal("coins were selected for a request that spends a coin of ours")
			}
		})
	}
}

// The wallet's lookup has not seen the coin, and the selection hands back that
// very coin, which is an input of the request: refused, never signed.
func TestCompleteSwapRefusesASelectionThatCollidesWithTheRequest(t *testing.T) {
	shared := newCoin("shared", tMarket, tUSD, 1_500_000)
	w := newSwapWallet(shared)
	w.hidden[shared.op()] = true
	w.queue([]fakeCoin{shared}, 500_000)
	s := newSwapService(w, nil)

	stolen := takerIn{txid: shared.txid, vout: shared.vout, asset: tUSD, value: shared.value, script: shared.script}
	signed, _, _, err := s.CompleteSwap(tMarket, plainRequest(t, stolen), 100, true, false)
	mustRefuseUnsigned(t, w, signed, err, "already an input of the swap request")
}

// Defense in depth: the lookup missed the coin and the wallet signs every
// coin of its own it finds (a wallet that ignores inputs_to_sign). The signed
// PSET is refused and never handed back.
func TestCompleteSwapRefusesASignatureOnAnInputNotSelected(t *testing.T) {
	give := newCoin("give", tMarket, tUSD, 1_500_000)
	fee := newCoin("fee", domain.FeeAccount, tNative, 10_000)
	earlier := newCoin("earlier-lift", tOtherMarket, tUSD, 700_000)
	w := newSwapWallet(give, fee, earlier)
	w.hidden[earlier.op()] = true
	w.signMode = "blanket"
	w.queue([]fakeCoin{give}, 500_000)
	w.queue([]fakeCoin{fee}, 10_000-650)
	s := newSwapService(w, nil)

	stolen := takerIn{txid: earlier.txid, vout: earlier.vout, asset: tUSD, value: earlier.value, script: earlier.script}
	signed, _, _, err := s.CompleteSwap(tMarket, plainRequest(t, stolen), 100, true, false)
	if err == nil || !strings.Contains(err.Error(), "the wallet signed input 1") {
		t.Fatalf("want the stray signature on input 1 refused, got %v", err)
	}
	if signed != "" {
		t.Fatal("a pset signing a coin not selected was handed back")
	}
	// The wallet was still asked to sign the selected coins only.
	if len(w.inputsToSign) != 2 {
		t.Fatalf("the wallet was asked to sign %v", w.inputsToSign)
	}
}

func TestCompleteSwapRefusesWhenOwnershipCannotBeChecked(t *testing.T) {
	give := newCoin("give", tMarket, tUSD, 1_500_000)

	w := newSwapWallet(give)
	w.queue([]fakeCoin{give}, 500_000)
	s := newSwapService(noLookupWallet{w: w}, nil)
	signed, _, _, err := s.CompleteSwap(tMarket, plainRequest(t), 100, true, false)
	mustRefuseUnsigned(t, w, signed, err, "cannot tell whether the swap request spends a coin of this wallet")

	w = newSwapWallet(give)
	w.queue([]fakeCoin{give}, 500_000)
	w.lookupErr = errors.New("wallet unavailable")
	s = newSwapService(w, nil)
	signed, _, _, err = s.CompleteSwap(tMarket, plainRequest(t), 100, true, false)
	mustRefuseUnsigned(t, w, signed, err, "wallet unavailable")
}

// A lookup that never answers (the wallet waiting on a scanner) refuses the
// swap once its time is up, instead of stalling the maker.
func TestCompleteSwapRefusesWhenTheOwnershipLookupStalls(t *testing.T) {
	saved := ownCoinLookupTimeout
	ownCoinLookupTimeout = 50 * time.Millisecond
	defer func() { ownCoinLookupTimeout = saved }()

	give := newCoin("give", tMarket, tUSD, 1_500_000)
	w := newSwapWallet(give)
	w.stall = true
	w.queue([]fakeCoin{give}, 500_000)
	s := newSwapService(w, nil)
	start := time.Now()
	signed, _, _, err := s.CompleteSwap(tMarket, plainRequest(t), 100, true, false)
	mustRefuseUnsigned(t, w, signed, err, context.DeadlineExceeded.Error())
	if time.Since(start) > 5*time.Second {
		t.Fatalf("the refusal took %s", time.Since(start))
	}
}

func TestCompleteSwapRefusesMalformedRequests(t *testing.T) {
	give := newCoin("give", tMarket, tUSD, 1_500_000)
	cases := []struct {
		name string
		req  func(t *testing.T) swapReq
		want string
	}{
		{"one coin spent twice", func(t *testing.T) swapReq {
			r := plainRequest(t)
			other := takerIn{txid: txidFor("other"), vout: 7, asset: tNative, value: 1, script: scriptFor("o")}
			r.tx = spendTwice(t, takerPset(t, []takerIn{takerCoin, other}, []takerOut{takerRecv, takerChange}), 1)
			return r
		}, "spends " + takerCoin.txid + ":0 twice"},
		{"an input without prevout", func(t *testing.T) swapReq {
			r := plainRequest(t)
			bare := takerIn{txid: txidFor("bare"), vout: 3, noPrevout: true}
			r.tx = takerPset(t, []takerIn{takerCoin, bare}, []takerOut{takerRecv, takerChange})
			return r
		}, "declares no prevout"},
		{"a revealed input past the request's", func(t *testing.T) swapReq {
			r := plainRequest(t)
			r.reveal = []ports.UnblindedInput{revealed{1, tUSD, 1}}
			return r
		}, "reveals input 1"},
		{"a revealed input twice", func(t *testing.T) swapReq {
			r := plainRequest(t)
			r.reveal = []ports.UnblindedInput{revealed{0, tNative, 5_000_000}, revealed{0, tNative, 5_000_000}}
			return r
		}, "reveals input 0 twice"},
		{"a swap fee that eats amount_r", func(t *testing.T) swapReq {
			r := plainRequest(t)
			r.feeAsset, r.feeAmount = tUSD, 1_000_000
			return r
		}, "leaves nothing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newSwapWallet(give)
			w.queue([]fakeCoin{give}, 500_000)
			s := newSwapService(w, nil)
			signed, _, _, err := s.CompleteSwap(tMarket, tc.req(t), 100, false, false)
			mustRefuseUnsigned(t, w, signed, err, tc.want)
		})
	}
}

// A signer that misbehaves after being named the right inputs is refused too.
func TestCompleteSwapRefusesABadSignature(t *testing.T) {
	cases := []struct {
		name  string
		setup func(w *swapWallet)
		want  string
	}{
		{"SIGHASH_NONE", func(w *swapWallet) { w.sighash = txscript.SigHashNone }, "not SIGHASH_ALL"},
		{"SIGHASH_SINGLE|ANYONECANPAY", func(w *swapWallet) {
			w.sighash = txscript.SigHashSingle | txscript.SigHashAnyOneCanPay
		}, "not SIGHASH_ALL"},
		{"a maker coin left unsigned", func(w *swapWallet) {
			w.tamperSigned = func(p *psetv2.Pset) { p.Inputs[2].PartialSigs = nil }
		}, "did not sign maker input 2"},
		{"the transaction changed", func(w *swapWallet) {
			w.tamperSigned = func(p *psetv2.Pset) { p.Outputs[0].Value++ }
		}, "signing changed the transaction"},
		{"a maker input's prevout changed", func(w *swapWallet) {
			w.tamperSigned = func(p *psetv2.Pset) { p.Inputs[1].WitnessUtxo.Script = []byte{0x51} }
		}, "signing changed input 1 (prevout)"},
		// #191: SignPset never finalizes, and the taker finalizes the swap. A
		// final witness or scriptSig on a maker input is what would be
		// broadcast, and is refused whatever its signatures' sighash, beside
		// SIGHASH_ALL partial signatures or in their place.
		{"a maker input finalized with a SIGHASH_NONE witness", func(w *swapWallet) {
			w.tamperSigned = func(p *psetv2.Pset) {
				p.Inputs[2].FinalScriptWitness = finalWitness(2, txscript.SigHashNone)
			}
		}, "finalized maker input 2"},
		{"a maker input finalized with a SIGHASH_SINGLE|ANYONECANPAY witness, no partial signature", func(w *swapWallet) {
			w.tamperSigned = func(p *psetv2.Pset) {
				p.Inputs[1].PartialSigs = nil
				p.Inputs[1].FinalScriptWitness = finalWitness(1, txscript.SigHashSingle|txscript.SigHashAnyOneCanPay)
			}
		}, "finalized maker input 1"},
		{"a maker input finalized with a SIGHASH_ALL witness", func(w *swapWallet) {
			w.tamperSigned = func(p *psetv2.Pset) {
				p.Inputs[1].FinalScriptWitness = finalWitness(1, txscript.SigHashAll)
			}
		}, "finalized maker input 1"},
		{"a maker input with a final scriptSig", func(w *swapWallet) {
			w.tamperSigned = func(p *psetv2.Pset) {
				sig := signatureFor(2, txscript.SigHashNone)
				p.Inputs[2].FinalScriptSig = append([]byte{byte(len(sig))}, sig...)
			}
		}, "finalized maker input 2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			give := newCoin("give", tMarket, tUSD, 1_500_000)
			fee := newCoin("fee", domain.FeeAccount, tNative, 10_000)
			w := newSwapWallet(give, fee)
			w.queue([]fakeCoin{give}, 500_000)
			w.queue([]fakeCoin{fee}, 10_000-650)
			tc.setup(w)
			s := newSwapService(w, nil)
			signed, _, _, err := s.CompleteSwap(tMarket, plainRequest(t), 100, true, false)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
			if signed != "" {
				t.Fatal("a badly signed pset was handed back")
			}
		})
	}
}

// ---------------------------------------------------------------------------
// #190: a selection the wallet got wrong is refused before SignPset is ever
// called.
// ---------------------------------------------------------------------------

func TestCompleteSwapRefusesABadGiveSelection(t *testing.T) {
	half := uint64(math.MaxUint64/2 + 1)
	cases := []struct {
		name   string
		coins  []ports.Utxo
		change uint64
		want   string
	}{
		{"short of the amount", []ports.Utxo{newCoin("g", tMarket, tUSD, 900_000)}, 0, "total 900000"},
		{"short of amount plus change", []ports.Utxo{newCoin("g", tMarket, tUSD, 1_500_000)}, 600_000, "not the 1000000 asked plus 600000 change"},
		{"change overstated past the coins", []ports.Utxo{newCoin("g", tMarket, tUSD, 1_000_000)}, 1, "not the 1000000 asked plus 1 change"},
		{"surplus the change does not report", []ports.Utxo{newCoin("g", tMarket, tUSD, 1_500_000)}, 0, "total 1500000"},
		{"wrong asset", []ports.Utxo{newCoin("g", tMarket, tGold, 1_500_000)}, 500_000, "of asset"},
		{"one wrong-asset coin among right ones", []ports.Utxo{
			newCoin("g1", tMarket, tUSD, 1_000_000), newCoin("g2", tMarket, tNative, 500_000),
		}, 500_000, "of asset"},
		{"no coin", nil, 0, "selected no coin"},
		{"the same coin twice", []ports.Utxo{
			newCoin("g", tMarket, tUSD, 750_000), newCoin("g", tMarket, tUSD, 750_000),
		}, 500_000, "already selected for the give leg"},
		{"coin values overflow", []ports.Utxo{
			newCoin("g1", tMarket, tUSD, half), newCoin("g2", tMarket, tUSD, half),
		}, 0, "overflows"},
		{"change overflows", []ports.Utxo{newCoin("g", tMarket, tUSD, 1_000_000)}, math.MaxUint64, "overflows"},
		{"a malformed txid", []ports.Utxo{fakeCoin{txid: "zz", asset: tUSD, value: 1_000_000}}, 0, "txid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newSwapWallet()
			for _, c := range tc.coins {
				w.coins[coinOutpoint(c)] = c.(fakeCoin)
			}
			w.queueRaw(tc.coins, tc.change)
			s := newSwapService(w, nil)
			signed, _, _, err := s.CompleteSwap(tMarket, plainRequest(t), 100, true, false)
			mustRefuseUnsigned(t, w, signed, err, tc.want)
			if !strings.Contains(err.Error(), "give leg") {
				t.Fatalf("refusal does not name the leg: %v", err)
			}
		})
	}
}

func TestCompleteSwapRefusesABadFeeSelection(t *testing.T) {
	give := newCoin("give", tMarket, tUSD, 1_500_000)
	cases := []struct {
		name   string
		coins  []ports.Utxo
		change uint64
		want   string
	}{
		{"short", []ports.Utxo{newCoin("f", domain.FeeAccount, tNative, 600)}, 0, "total 600"},
		{"mismatched change", []ports.Utxo{newCoin("f", domain.FeeAccount, tNative, 10_000)}, 10_000, "not the 650 asked plus 10000 change"},
		{"wrong asset", []ports.Utxo{newCoin("f", domain.FeeAccount, tUSD, 10_000)}, 10_000 - 650, "of asset"},
		{"the give coin again", []ports.Utxo{give}, 0, "already selected for the give leg"},
		{"no coin", nil, 0, "selected no coin"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newSwapWallet(give)
			for _, c := range tc.coins {
				w.coins[coinOutpoint(c)] = c.(fakeCoin)
			}
			w.queue([]fakeCoin{give}, 500_000)
			w.queueRaw(tc.coins, tc.change)
			s := newSwapService(w, nil)
			signed, _, _, err := s.CompleteSwap(tMarket, plainRequest(t), 100, true, false)
			mustRefuseUnsigned(t, w, signed, err, tc.want)
			if !strings.Contains(err.Error(), "fee leg") {
				t.Fatalf("refusal does not name the leg: %v", err)
			}
		})
	}
}

// What the wallet builds must be what the maker accounted for; anything else
// is refused before signing.
func TestCompleteSwapRefusesAPsetThatIsNotWhatWasBuilt(t *testing.T) {
	cases := []struct {
		name  string
		setup func(w *swapWallet, give, other fakeCoin)
		want  string
	}{
		{"the maker's receive output dropped", func(w *swapWallet, _, _ fakeCoin) {
			w.tamperUpdated = func(p *psetv2.Pset) {
				p.Outputs = append(p.Outputs[:2], p.Outputs[3:]...)
				p.Global.OutputCount--
			}
		}, "outputs, not the request's 2 plus the maker's 4"},
		{"the maker's change redirected", func(w *swapWallet, _, _ fakeCoin) {
			w.tamperUpdated = func(p *psetv2.Pset) {
				p.Outputs[3].Script, _ = hex.DecodeString(scriptFor("thief"))
			}
		}, "the wallet wrote maker output 3"},
		{"the maker's receive output shrunk", func(w *swapWallet, _, _ fakeCoin) {
			w.tamperUpdated = func(p *psetv2.Pset) { p.Outputs[2].Value = 1 }
		}, "the wallet wrote maker output 2"},
		{"a request output changed", func(w *swapWallet, _, _ fakeCoin) {
			w.tamperUpdated = func(p *psetv2.Pset) { p.Outputs[0].Value++ }
		}, "the wallet changed output 0 of the request"},
		{"another coin of ours added", func(w *swapWallet, _, other fakeCoin) {
			w.tamperUpdated = func(p *psetv2.Pset) {
				u, _ := psetv2.NewUpdater(p)
				_ = u.AddInputs([]psetv2.InputArgs{{Txid: other.txid, TxIndex: other.vout}})
				_ = u.AddInWitnessUtxo(int(p.Global.InputCount)-1, explicitPrevout(other))
			}
		}, "inputs, not the request's 1 plus 2 coin(s) selected"},
		{"a coin declared at another value", func(w *swapWallet, give, _ fakeCoin) {
			d := give
			d.value = 2_000_000
			w.declared[give.op()] = d
		}, "declares 2000000, the coin holds 1500000"},
		{"a coin declared at another script", func(w *swapWallet, give, _ fakeCoin) {
			d := give
			d.script = scriptFor("elsewhere")
			w.declared[give.op()] = d
		}, "declares script"},
		{"blinding rewrites an output", func(w *swapWallet, give, _ fakeCoin) {
			w.tamperBlinded = func(p *psetv2.Pset) { p.Outputs[3].Value-- }
		}, "blinding changed output 3"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			give := newCoin("give", tMarket, tUSD, 1_500_000)
			fee := newCoin("fee", domain.FeeAccount, tNative, 10_000)
			other := newCoin("other", tMarket, tUSD, 9_999)
			w := newSwapWallet(give, fee, other)
			w.queue([]fakeCoin{give}, 500_000)
			w.queue([]fakeCoin{fee}, 10_000-650)
			tc.setup(w, give, other)
			s := newSwapService(w, nil)
			signed, _, _, err := s.CompleteSwap(tMarket, plainRequest(t), 100, true, true)
			mustRefuseUnsigned(t, w, signed, err, tc.want)
		})
	}
}

// ---------------------------------------------------------------------------
// Building and blinding the PSET add the maker's inputs and outputs and write
// commitments, and change nothing else of the transaction; the commitments
// on the maker's outputs commit to what they show in the clear. Anything else
// is refused before SignPset is ever called.
// ---------------------------------------------------------------------------

// tamperedSwap runs a confidential swap (blind) through a wallet set up to
// misbehave, the maker's outputs blinded by go-elements' blinder to the keys
// its account derives (SLIP-77, which it holds), or, with confAddrs, to keys
// its addresses carry, which it does not. Inputs: 0 the taker's, 1 the give
// coin, 2 the fee coin. Outputs: 0 and 1 the taker's; 2 the maker's receive,
// 3_000_000 native; 3 its change, 500_000 USD; 4 its fee change, 9_500
// native; 5 the explicit network fee, 500 native.
func tamperedSwap(
	t *testing.T, blind, confAddrs bool, setup func(t *testing.T, w *swapWallet),
) (*swapWallet, string, error) {
	t.Helper()
	give := newCoin("give", tMarket, tUSD, 1_500_000)
	fee := newCoin("fee", domain.FeeAccount, tNative, 10_000)
	w := newSwapWallet(give, fee)
	w.confAddrs = confAddrs
	w.queue([]fakeCoin{give}, 500_000)
	w.queue([]fakeCoin{fee}, 10_000-650)
	setup(t, w)
	req := plainRequest(t)
	req.reveal = []ports.UnblindedInput{revealed{0, tNative, 5_000_000}}
	signed, _, _, err := newSwapService(w, nil).CompleteSwap(tMarket, req, 100, true, blind)
	return w, signed, err
}

func TestCompleteSwapRefusesATransactionChangedBeforeSigning(t *testing.T) {
	const lt = 800_000
	entropy := sha256Bytes("issuance entropy")
	cases := []struct {
		name  string
		setup func(t *testing.T, w *swapWallet)
		want  string
	}{
		// Building the PSET.
		{"the version", func(t *testing.T, w *swapWallet) {
			w.tamperUpdated = func(p *psetv2.Pset) { p.Global.TxVersion = 3 }
		}, "the wallet changed the transaction version from 2 to 3"},
		{"a fallback locktime", func(t *testing.T, w *swapWallet) {
			w.tamperUpdated = func(p *psetv2.Pset) {
				v := uint32(lt)
				p.Global.FallbackLocktime = &v
			}
		}, "the wallet changed the transaction's fallback locktime"},
		{"a locktime a maker input requires", func(t *testing.T, w *swapWallet) {
			w.tamperUpdated = func(p *psetv2.Pset) { p.Inputs[1].RequiredHeightLocktime = lt }
		}, "the wallet changed the transaction locktime from 0 to 800000"},
		{"the inputs made unmodifiable", func(t *testing.T, w *swapWallet) {
			w.tamperUpdated = func(p *psetv2.Pset) { p.Global.TxModifiable.Reset(0) }
		}, "the wallet changed which inputs and outputs the transaction lets be added"},
		{"a request input's sequence", func(t *testing.T, w *swapWallet) {
			w.tamperUpdated = func(p *psetv2.Pset) { p.Inputs[0].Sequence = 0xfffffffd }
		}, "the wallet changed input 0 of the request (sequence)"},
		{"a request input's prevout", func(t *testing.T, w *swapWallet) {
			w.tamperUpdated = func(p *psetv2.Pset) {
				p.Inputs[0].WitnessUtxo.Value, _ = elementsutil.ValueToBytes(50_000_000)
			}
		}, "the wallet changed input 0 of the request (prevout)"},
		{"an issuance on a request input", func(t *testing.T, w *swapWallet) {
			w.tamperUpdated = func(p *psetv2.Pset) {
				p.Inputs[0].IssuanceValue = 1_000
				p.Inputs[0].IssuanceAssetEntropy = entropy
			}
		}, "the wallet changed input 0 of the request (issuance)"},
		{"a peg-in on a request input", func(t *testing.T, w *swapWallet) {
			w.tamperUpdated = func(p *psetv2.Pset) {
				// (go-elements v0.4.5 cannot serialize a peg-in value.)
				p.Inputs[0].PeginGenesisHash = sha256Bytes("parent chain genesis")
				p.Inputs[0].PeginClaimScript = []byte{0x51}
			}
		}, "the wallet changed input 0 of the request (peg-in)"},
		{"a signature on a request input", func(t *testing.T, w *swapWallet) {
			w.tamperUpdated = func(p *psetv2.Pset) { addSig(p, 0, txscript.SigHashAll) }
		}, "the wallet changed input 0 of the request (signatures)"},
		{"a maker input built signed", func(t *testing.T, w *swapWallet) {
			w.tamperUpdated = func(p *psetv2.Pset) { addSig(p, 1, txscript.SigHashNone) }
		}, "the wallet built maker input 1 already signed"},
		{"a maker input built finalized", func(t *testing.T, w *swapWallet) {
			w.tamperUpdated = func(p *psetv2.Pset) {
				p.Inputs[2].FinalScriptWitness = finalWitness(2, txscript.SigHashNone)
			}
		}, "the wallet built maker input 2 already signed"},
		{"an issuance on a maker input", func(t *testing.T, w *swapWallet) {
			w.tamperUpdated = func(p *psetv2.Pset) {
				p.Inputs[2].IssuanceValue = 1_000
				p.Inputs[2].IssuanceAssetEntropy = entropy
			}
		}, "the wallet built maker input 2 with an issuance or a peg-in"},
		// Blinding it.
		{"the version, by blinding", func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) { p.Global.TxVersion = 4 }
		}, "blinding changed the transaction version from 2 to 4"},
		{"a fallback locktime, by blinding", func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) {
				v := uint32(lt)
				p.Global.FallbackLocktime = &v
			}
		}, "blinding changed the transaction's fallback locktime"},
		{"a locktime an input requires, by blinding", func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) { p.Inputs[0].RequiredTimeLocktime = 1_700_000_000 }
		}, "blinding changed the transaction locktime from 0 to 1700000000"},
		{"the outputs made unmodifiable, by blinding", func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) { p.Global.TxModifiable.Reset(1) }
		}, "blinding changed which inputs and outputs the transaction lets be added"},
		{"a request input's sequence, by blinding", func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) { p.Inputs[0].Sequence = 0xfffffffd }
		}, "blinding changed input 0 (sequence)"},
		{"a maker input's sequence, by blinding", func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) { p.Inputs[1].Sequence = 0xfffffffe }
		}, "blinding changed input 1 (sequence)"},
		{"a maker coin's declared value, by blinding", func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) {
				p.Inputs[1].WitnessUtxo.Value, _ = elementsutil.ValueToBytes(2_000_000)
			}
		}, "blinding changed input 1 (prevout)"},
		{"an issuance, by blinding", func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) {
				p.Inputs[2].IssuanceValue = 1_000
				p.Inputs[2].IssuanceAssetEntropy = entropy
			}
		}, "blinding changed input 2 (issuance)"},
		{"a maker input signed by blinding", func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) { addSig(p, 1, txscript.SigHashSingle) }
		}, "blinding changed input 1 (signatures)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, signed, err := tamperedSwap(t, true, false, tc.setup)
			mustRefuseUnsigned(t, w, signed, err, tc.want)
		})
	}
}

func TestCompleteSwapRefusesCommitmentsNotToTheClearAmounts(t *testing.T) {
	native, usd := assetBytes(t, tNative), assetBytes(t, tUSD)
	_, foreignPub := btcec.PrivKeyFromBytes(sha256Bytes("a key the maker does not hold"))
	foreign := foreignPub.SerializeCompressed()
	cases := []struct {
		name string
		// blind: a confidential swap; else an explicit one, never blinded.
		blind bool
		// confAddrs: the maker's outputs are blinded to keys it does not
		// hold, so only the blind proofs can show what they commit to.
		confAddrs bool
		setup     func(t *testing.T, w *swapWallet)
		want      string
	}{
		{"the receive output committed to less", true, false, func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) {
				reblind(t, &p.Outputs[2], 2_000_000, native, p.Outputs[2].BlindingPubkey)
			}
		}, "blinded maker output 2: its value commitment is not to 3000000 of " + tNative},
		{"the receive output committed to less, the maker not holding its key", true, true, func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) {
				reblind(t, &p.Outputs[2], 2_000_000, native, p.Outputs[2].BlindingPubkey)
			}
		}, "blinded maker output 2: its value commitment is not to 3000000 of " + tNative},
		{"the change committed to another asset", true, true, func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) {
				reblind(t, &p.Outputs[3], 500_000, native, p.Outputs[3].BlindingPubkey)
			}
		}, "blinded maker output 3: its asset commitment is not to " + tUSD},
		{"two maker outputs' blindings swapped", true, false, func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) {
				a, b := p.Outputs[2], p.Outputs[4]
				copyBlinding(&p.Outputs[2], b)
				copyBlinding(&p.Outputs[4], a)
			}
		}, "blinded maker output 2: its value commitment is not to 3000000 of " + tNative},
		{"a value commitment replaced, its proofs kept", true, false, func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) {
				other := p.Outputs[2]
				reblind(t, &other, 2_000_000, native, other.BlindingPubkey)
				p.Outputs[2].ValueCommitment = other.ValueCommitment
			}
		}, "blinded maker output 2: its value commitment is not to 3000000 of " + tNative},
		// go-elements' own check of a blind value proof reads only the lower
		// end of the range it proves.
		{"a value proof of a range, not of the amount", true, true, func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) {
				o := &p.Outputs[3]
				vbf := reblind(t, o, 1_500_000, usd, o.BlindingPubkey)
				o.BlindValueProof = lowerBoundValueProof(t, 500_000, 1_500_000, o.ValueCommitment, o.AssetCommitment, vbf)
				if !confidential.VerifyBlindValueProof(500_000, o.ValueCommitment, o.AssetCommitment, o.BlindValueProof) {
					t.Fatal("go-elements refuses the lower-bound proof: the case tests nothing")
				}
			}
		}, "blinded maker output 3: its value commitment is not to 500000 of " + tUSD},
		{"a range proof that does not verify", true, false, func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) { p.Outputs[2].ValueRangeproof = p.Outputs[3].ValueRangeproof }
		}, "blinded maker output 2: its range proof does not verify"},
		// Commitments and proofs all to the right amount, but for a key that is
		// not the maker's: it could not read, so spend, its own change.
		{"blinded to a key the maker does not hold", true, false, func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) { reblind(t, &p.Outputs[3], 500_000, usd, foreign) }
		}, "blinded maker output 3: the maker's blinding key does not unblind it"},
		{"the maker's outputs left unblinded", true, false, func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) {
				for i := range p.Outputs {
					copyBlinding(&p.Outputs[i], psetv2.Output{})
				}
			}
		}, "blinded maker output 2: not blinded"},
		{"the network fee output blinded", true, false, func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) { copyBlinding(&p.Outputs[5], p.Outputs[2]) }
		}, "blinding blinded output 5, which has no blinding key"},
		{"a taker output blinded", true, false, func(t *testing.T, w *swapWallet) {
			w.tamperBlinded = func(p *psetv2.Pset) { copyBlinding(&p.Outputs[0], p.Outputs[2]) }
		}, "blinding blinded output 0, which has no blinding key"},
		// An explicit swap is never blinded: commitments the wallet writes
		// while building it would be signed unchecked.
		{"an explicit swap's output written with commitments", false, false, func(t *testing.T, w *swapWallet) {
			w.tamperUpdated = func(p *psetv2.Pset) { reblind(t, &p.Outputs[2], 1, native, foreign) }
		}, "the wallet wrote maker output 2 with commitments before blinding"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, signed, err := tamperedSwap(t, tc.blind, tc.confAddrs, tc.setup)
			mustRefuseUnsigned(t, w, signed, err, tc.want)
		})
	}
}

// The commitments are checked, not merely present: the untampered swap of
// the cases above is signed, both with keys the maker holds and without.
func TestCompleteSwapSignsHonestCommitments(t *testing.T) {
	for _, conf := range []bool{false, true} {
		w, signed, err := tamperedSwap(t, true, conf, func(*testing.T, *swapWallet) {})
		if err != nil || signed == "" || w.signCalls != 1 {
			t.Fatalf("confidential addresses=%v: an honest blinding refused: %v", conf, err)
		}
	}
}

func TestExactValueProof(t *testing.T) {
	asset := assetBytes(t, tUSD)
	abf, vbf := randomBytes(t), randomBytes(t)
	ac, err := confidential.AssetCommitment(asset, abf)
	if err != nil {
		t.Fatal(err)
	}
	vc, err := confidential.ValueCommitment(1_500_000, ac, vbf)
	if err != nil {
		t.Fatal(err)
	}
	exact, err := confidential.CreateBlindValueProof(nil, vbf, 1_500_000, vc, ac)
	if err != nil {
		t.Fatal(err)
	}
	if !exactValueProof(1_500_000, vc, ac, exact) {
		t.Fatal("an exact proof of the committed amount refused")
	}
	if exactValueProof(1_499_999, vc, ac, exact) || exactValueProof(1_500_001, vc, ac, exact) {
		t.Fatal("an exact proof accepted for another amount")
	}
	// A proof that 1_500_000 is at least 500_000: go-elements accepts it for
	// 500_000, and it is not a proof of that amount.
	lower := lowerBoundValueProof(t, 500_000, 1_500_000, vc, ac, vbf)
	if !confidential.VerifyBlindValueProof(500_000, vc, ac, lower) {
		t.Fatal("go-elements refuses the lower-bound proof")
	}
	if exactValueProof(500_000, vc, ac, lower) {
		t.Fatal("a lower bound accepted as the amount")
	}
	if exactValueProof(1_500_000, vc, ac, nil) || exactValueProof(1_500_000, vc, ac, []byte{1, 2, 3}) {
		t.Fatal("a missing or malformed proof accepted")
	}
}

// #190: adding the fee coin's input and change output raises the final fee
// estimate by exactly the change. The coins then pay the fee to the atom, and
// no change output is written for nothing.
func TestCompleteSwapFeeTakesTheWholeChange(t *testing.T) {
	t.Run("the fee account's change", func(t *testing.T) {
		for _, blind := range []bool{false, true} {
			give := newCoin("give", tMarket, tUSD, 1_500_000)
			fee := newCoin("fee", domain.FeeAccount, tNative, 700)
			w := newSwapWallet(give, fee)
			w.queue([]fakeCoin{give}, 500_000)
			// 500 estimated, 650 reserved of the 700 coin; with the coin and
			// its change output, the estimate is 700.
			w.queue([]fakeCoin{fee}, 50)
			w.fees = []uint64{500, 700}
			s := newSwapService(w, nil)
			req := plainRequest(t)
			req.reveal = []ports.UnblindedInput{revealed{0, tNative, 5_000_000}}
			signed, coins, _, err := s.CompleteSwap(tMarket, req, 100, true, blind)
			if err != nil {
				t.Fatalf("blind=%v: %v", blind, err)
			}
			checkSwap(t, w, signed, coins, []fakeCoin{give, fee}, []wantOut{
				{asset: tNative, value: 3_000_000, maker: true, blind: blind},
				{asset: tUSD, value: 500_000, maker: true, blind: blind},
				{asset: tNative, value: 700, fee: true},
			}, 1, 2)
		}
	})
	t.Run("the give leg's change, the fee paid in the asset given", func(t *testing.T) {
		give := newCoin("give", tMarket, tUSD, 1_002_000)
		w := newSwapWallet(give)
		w.queue([]fakeCoin{give}, 2_000)
		// At 2e8, the 650 native reserved is 325 USD, out of the 2_000
		// change; the final 4_000 native is 2_000 USD, the whole of it.
		w.fees = []uint64{500, 4_000}
		s := newSwapService(w, fakeRates{m: map[string]uint64{tUSD: 200_000_000}})
		signed, coins, _, err := s.CompleteSwap(tMarket, plainRequest(t), 100, true, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(w.selectCalls) != 1 {
			t.Fatalf("selections %+v", w.selectCalls)
		}
		checkSwap(t, w, signed, coins, []fakeCoin{give}, []wantOut{
			{asset: tNative, value: 3_000_000, maker: true},
			{asset: tUSD, value: 2_000, fee: true},
		}, 1, 2)
	})
	t.Run("one atom more than the change", func(t *testing.T) {
		give := newCoin("give", tMarket, tUSD, 1_500_000)
		fee := newCoin("fee", domain.FeeAccount, tNative, 700)
		w := newSwapWallet(give, fee)
		w.queue([]fakeCoin{give}, 500_000)
		w.queue([]fakeCoin{fee}, 50)
		w.fees = []uint64{500, 701}
		signed, _, _, err := newSwapService(w, nil).CompleteSwap(tMarket, plainRequest(t), 100, true, false)
		mustRefuseUnsigned(t, w, signed, err, "by more than the change")
	})
}

func TestCompleteSwapRefusesAFeeThatOverflows(t *testing.T) {
	give := newCoin("give", tMarket, tUSD, 1_500_000)
	w := newSwapWallet(give)
	w.queue([]fakeCoin{give}, 500_000)
	w.fee = 1 << 40 // native atoms; at rate 1 that is 1e8 times more USD atoms
	s := newSwapService(w, fakeRates{m: map[string]uint64{tUSD: 1}})
	signed, _, _, err := s.CompleteSwap(tMarket, plainRequest(t), 100, true, false)
	mustRefuseUnsigned(t, w, signed, err, "overflows")
}

func TestCompleteSwapWithPreferredFeeAsset(t *testing.T) {
	const tOther = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

	t.Run("prefers AssetP from market account even when AssetR is also listed", func(t *testing.T) {
		give := newCoin("give", tMarket, tUSD, 1_500_000)
		fee := newCoin("fee", tMarket, tNative, 10_000)
		w := newSwapWallet(give, fee)
		w.queue([]fakeCoin{give}, 500_000)
		w.queue([]fakeCoin{fee}, 9_350)
		w.fees = []uint64{500, 500}
		s := newSwapService(w, fakeRates{m: map[string]uint64{tUSD: 200_000_000, tNative: 100_000_000}})
		signed, coins, _, err := s.CompleteSwapWithFeeAsset(tMarket, plainRequest(t), 100, true, false, strings.ToUpper(tNative))
		if err != nil {
			t.Fatal(err)
		}
		if len(w.selectCalls) != 2 || w.selectCalls[1].account != tMarket || w.selectCalls[1].asset != tNative {
			t.Fatalf("unexpected fee selection: %+v", w.selectCalls)
		}
		checkSwap(t, w, signed, coins, []fakeCoin{give, fee}, []wantOut{
			{asset: tNative, value: 3_000_000, maker: true},
			{asset: tUSD, value: 500_000, maker: true},
			{asset: tNative, value: 9_500, maker: true},
			{asset: tNative, value: 500, fee: true},
		}, 1, 2)
	})

	t.Run("prefers native asset from fee account on non-native pair", func(t *testing.T) {
		give := newCoin("give", tMarket, tUSD, 1_500_000)
		fee := newCoin("fee", domain.FeeAccount, tNative, 10_000)
		w := newSwapWallet(give, fee)
		w.queue([]fakeCoin{give}, 500_000)
		w.queue([]fakeCoin{fee}, 9_350)
		w.fees = []uint64{500, 500}
		req := plainRequest(t)
		req.assetP = tOther
		s := newSwapService(w, fakeRates{m: map[string]uint64{tUSD: 200_000_000, tNative: 100_000_000}})
		signed, coins, _, err := s.CompleteSwapWithFeeAsset(tMarket, req, 100, true, false, tNative)
		if err != nil {
			t.Fatal(err)
		}
		if len(w.selectCalls) != 2 || w.selectCalls[1].account != domain.FeeAccount || w.selectCalls[1].asset != tNative {
			t.Fatalf("unexpected fee selection: %+v", w.selectCalls)
		}
		checkSwap(t, w, signed, coins, []fakeCoin{give, fee}, []wantOut{
			{asset: tOther, value: 3_000_000, maker: true},
			{asset: tUSD, value: 500_000, maker: true},
			{asset: tNative, value: 9_500, maker: true},
			{asset: tNative, value: 500, fee: true},
		}, 1, 2)
	})

	t.Run("falls back to AssetR when preferred asset is unlisted", func(t *testing.T) {
		give := newCoin("give", tMarket, tUSD, 1_500_000)
		w := newSwapWallet(give)
		w.queue([]fakeCoin{give}, 500_000)
		w.fees = []uint64{500, 500}
		s := newSwapService(w, fakeRates{m: map[string]uint64{tUSD: 200_000_000}})
		signed, coins, _, err := s.CompleteSwapWithFeeAsset(tMarket, plainRequest(t), 100, true, false, tOther)
		if err != nil {
			t.Fatal(err)
		}
		checkSwap(t, w, signed, coins, []fakeCoin{give}, []wantOut{
			{asset: tNative, value: 3_000_000, maker: true},
			{asset: tUSD, value: 499_750, maker: true},
			{asset: tUSD, value: 250, fee: true},
		}, 1, 2)
	})

	t.Run("refuses unsigned when preferred asset rate lookup errors", func(t *testing.T) {
		give := newCoin("give", tMarket, tUSD, 1_500_000)
		w := newSwapWallet(give)
		w.queue([]fakeCoin{give}, 500_000)
		s := newSwapService(w, downRates{})
		signed, _, _, err := s.CompleteSwapWithFeeAsset(tMarket, plainRequest(t), 100, true, false, tNative)
		mustRefuseUnsigned(t, w, signed, err, "connection refused")
	})
}

// ---------------------------------------------------------------------------
// The checks themselves.
// ---------------------------------------------------------------------------

func TestCheckMakerBalance(t *testing.T) {
	recv := scriptFor("recv")
	coins := []ports.Utxo{newCoin("g", tMarket, tUSD, 1_500_000), newCoin("f", domain.FeeAccount, tNative, 10_000)}
	good := func() ([]ports.TxOutput, []string) {
		return []ports.TxOutput{
				output{tNative, 3_000_000, recv, ""},
				output{tUSD, 500_000, scriptFor("c1"), ""},
				output{tNative, 9_500, scriptFor("c2"), ""},
				output{tNative, 500, "", ""},
			}, []string{
				roleReceive, roleChange, roleChange, roleFee,
			}
	}
	outs, roles := good()
	if err := checkMakerBalance(coins, outs, roles, tUSD, 1_000_000, tNative, 3_000_000, recv); err != nil {
		t.Fatalf("a balanced swap refused: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(outs []ports.TxOutput, roles []string) ([]ports.TxOutput, []string)
		give   uint64
		want   string
	}{
		{"missing receive output", func(o []ports.TxOutput, r []string) ([]ports.TxOutput, []string) {
			return o[1:], r[1:]
		}, 1_000_000, "paid by 0 outputs"},
		{"receive at another script", func(o []ports.TxOutput, r []string) ([]ports.TxOutput, []string) {
			o[0] = output{tNative, 3_000_000, scriptFor("thief"), ""}
			return o, r
		}, 1_000_000, "maker receive output pays"},
		{"receive short", func(o []ports.TxOutput, r []string) ([]ports.TxOutput, []string) {
			o[0] = output{tNative, 2_999_999, recv, ""}
			return o, r
		}, 1_000_000, "maker receive output pays"},
		{"two receive outputs", func(o []ports.TxOutput, r []string) ([]ports.TxOutput, []string) {
			return append(o, o[0]), append(r, roleReceive)
		}, 1_000_000, "paid by 2 outputs"},
		{"change short (leaks to the taker)", func(o []ports.TxOutput, r []string) ([]ports.TxOutput, []string) {
			o[1] = output{tUSD, 400_000, scriptFor("c1"), ""}
			return o, r
		}, 1_000_000, "hold 1500000"},
		{"give more than agreed", func(o []ports.TxOutput, r []string) ([]ports.TxOutput, []string) {
			return o, r
		}, 1_000_001, "hold 1500000"},
		{"fee change short", func(o []ports.TxOutput, r []string) ([]ports.TxOutput, []string) {
			o[2] = output{tNative, 9_000, scriptFor("c2"), ""}
			return o, r
		}, 1_000_000, "hold 10000"},
		{"a fee output with a script", func(o []ports.TxOutput, r []string) ([]ports.TxOutput, []string) {
			o[3] = output{tNative, 500, scriptFor("thief"), ""}
			return o, r
		}, 1_000_000, "fee output 3 has script"},
		{"a change output with no script", func(o []ports.TxOutput, r []string) ([]ports.TxOutput, []string) {
			o[1] = output{tUSD, 500_000, "", ""}
			return o, r
		}, 1_000_000, "change output 1 has script"},
		{"an empty change output", func(o []ports.TxOutput, r []string) ([]ports.TxOutput, []string) {
			return append(o, output{tGold, 0, scriptFor("c3"), ""}), append(r, roleChange)
		}, 1_000_000, "pays nothing"},
		{"an output of an asset the maker put none of", func(o []ports.TxOutput, r []string) ([]ports.TxOutput, []string) {
			return append(o, output{tGold, 5, scriptFor("c3"), ""}), append(r, roleChange)
		}, 1_000_000, "hold 0 of " + tGold},
		{"an output with no role", func(o []ports.TxOutput, r []string) ([]ports.TxOutput, []string) {
			r[3] = "gift"
			return o, r
		}, 1_000_000, "no role"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outs, roles := good()
			outs, roles = tc.mutate(outs, roles)
			err := checkMakerBalance(coins, outs, roles, tUSD, tc.give, tNative, 3_000_000, recv)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}

	half := uint64(math.MaxUint64/2 + 1)
	big := []ports.Utxo{newCoin("a", tMarket, tUSD, half), newCoin("b", tMarket, tUSD, half)}
	if err := checkMakerBalance(big, outs, roles, tUSD, 1, tNative, 3_000_000, recv); err == nil || !strings.Contains(err.Error(), "overflows") {
		t.Fatalf("want an overflow refused, got %v", err)
	}
}

func TestFeeRefund(t *testing.T) {
	for _, tc := range []struct {
		change, reserved, fee, want uint64
		err                         string
	}{
		{9_350, 650, 500, 9_500, ""},
		{9_350, 650, 650, 9_350, ""},
		{9_350, 650, 700, 9_300, ""},
		// The final fee takes the change to the last atom: 0, no change output.
		{50, 650, 700, 0, ""},
		{1, 0, 1, 0, ""},
		{49, 650, 700, 0, "exceeds"},
		{0, 650, 651, 0, "exceeds"},
		{math.MaxUint64, 650, 500, 0, "overflows"},
	} {
		got, err := feeRefund(tc.change, tc.reserved, tc.fee)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("feeRefund(%d,%d,%d): want %q, got %d %v", tc.change, tc.reserved, tc.fee, tc.err, got, err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("feeRefund(%d,%d,%d) = %d %v, want %d", tc.change, tc.reserved, tc.fee, got, err, tc.want)
		}
	}
}

func TestFeeInAssetIsExactAndOverflowSafe(t *testing.T) {
	for _, tc := range []struct{ fee, rate, want uint64 }{
		{650, exchangeRateScale, 650},
		{650, 200_000_000, 325},
		{651, 200_000_000, 326}, // rounds up
		{500, 37_600_000, 1330},
		{7, 0, 7},
		{math.MaxUint64, math.MaxUint64, exchangeRateScale},
	} {
		got, err := feeInAsset(tc.fee, tc.rate)
		if err != nil || got != tc.want {
			t.Fatalf("feeInAsset(%d, %d) = %d %v, want %d", tc.fee, tc.rate, got, err, tc.want)
		}
	}
	if _, err := feeInAsset(math.MaxUint64, 1); err == nil {
		t.Fatal("an overflowing fee was not refused")
	}
	if _, err := feeInAsset(1<<40, 1); err == nil {
		t.Fatal("an overflowing fee was not refused")
	}
}
