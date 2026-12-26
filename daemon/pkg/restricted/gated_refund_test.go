package restricted

import (
	"bytes"
	"encoding/hex"
	"strings"
	"sync"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
)

type gatedRefundFixture struct {
	party       *Party
	node        *fakeSeqNode
	placed      *Placed
	tree        *covenant.GatedTree
	assetHex    string
	feeAssetHex string
	altAssetHex string
	cleanup     func()
}

func newGatedRefundFixture(t *testing.T) *gatedRefundFixture {
	t.Helper()

	assetHex := strings.Repeat("1a", 32)
	feeAssetHex := strings.Repeat("2b", 32)
	altAssetHex := strings.Repeat("3c", 32)
	assetInt, err := ReverseHex(assetHex)
	if err != nil {
		t.Fatal(err)
	}
	feeAssetInt, err := ReverseHex(feeAssetHex)
	if err != nil {
		t.Fatal(err)
	}

	policyKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	issuerX := XOnly(issuerKey)

	var makerProg [32]byte
	for i := range makerProg {
		makerProg[i] = byte(0x20 + i)
	}
	var makerEnclave [32]byte
	for i := range makerEnclave {
		makerEnclave[i] = byte(0x40 + i)
	}

	expiry := uint32(1_700_000_000)
	order := covenant.GatedOrder{
		AssetA:       assetInt,
		AssetB:       feeAssetInt,
		RateNum:      2,
		RateDen:      1,
		MinLot:       100,
		MakerProg:    makerProg[:],
		PolicyX:      XOnly(policyKey),
		IssuerX:      &issuerX,
		Expiry:       expiry,
		MakerEnclave: makerEnclave,
	}
	tree, err := order.Tree()
	if err != nil {
		t.Fatal(err)
	}

	placeTxid := strings.Repeat("ab", 32)
	orderCoin := Coin{
		Txid:   placeTxid,
		Vout:   0,
		Asset:  assetInt,
		Value:  600,
		Script: tree.ScriptPubKey,
	}
	reserveCoin := Coin{
		Txid:   placeTxid,
		Vout:   1,
		Asset:  feeAssetInt,
		Value:  800, // 400 vB * 2 rfa/vB at 1:1
		Script: p2wpkhSPK(0x71),
	}

	fakeNode := newFakeSeqNode(int64(expiry) + 600)
	fakeNode.addChainUTXO(orderCoin)
	fakeNode.addWalletUTXO(fakeUTXO{
		Txid:          reserveCoin.Txid,
		Vout:          reserveCoin.Vout,
		Asset:         feeAssetHex,
		Value:         reserveCoin.Value,
		ScriptPubKey:  hex.EncodeToString(reserveCoin.Script),
		Spendable:     true,
		Confirmations: 6,
	})
	fakeNode.lockCoin(reserveCoin, true)

	chain, cleanup := fakeNode.start(t)
	party := &Party{
		Node:  &Node{Chain: chain},
		Asset: assetHex,
	}
	placed := &Placed{
		Terms: GatedTerms{
			AssetB:   feeAssetHex,
			Value:    600,
			RateNum:  2,
			RateDen:  1,
			MinLot:   100,
			Expiry:   expiry,
			FeeAsset: feeAssetHex,
		},
		Order:     order,
		Txid:      placeTxid,
		Vout:      0,
		MakerProg: makerProg[:],
		Reserve:   reserveCoin,
	}

	return &gatedRefundFixture{
		party:       party,
		node:        fakeNode,
		placed:      placed,
		tree:        tree,
		assetHex:    assetHex,
		feeAssetHex: feeAssetHex,
		altAssetHex: altAssetHex,
		cleanup:     cleanup,
	}
}

func fillWitnessHex(tree *covenant.GatedTree) []string {
	return []string{
		hex.EncodeToString(bytes.Repeat([]byte{0x5a}, 64)),
		hex.EncodeToString(tree.FillLeaf),
		hex.EncodeToString(tree.FillControl),
	}
}

func TestRefundGatedUsesReserveWhenFeeAssetAccepted(t *testing.T) {
	fx := newGatedRefundFixture(t)
	defer fx.cleanup()

	fx.node.labels["fee"] = fx.feeAssetHex
	fx.node.rates["fee"] = 100_000_000
	fx.node.rates[fx.altAssetHex] = 100_000_000
	fx.node.addWalletUTXO(fakeUTXO{
		Txid:          strings.Repeat("b1", 32),
		Vout:          0,
		Asset:         fx.altAssetHex,
		Value:         100_000,
		ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x11)),
		Spendable:     true,
		Confirmations: 5,
	})

	txid, err := fx.party.RefundGated(fx.placed)
	if err != nil {
		t.Fatalf("RefundGated failed: %v", err)
	}
	if txid == "" || len(fx.node.broadcastTxs) != 1 {
		t.Fatalf("expected 1 broadcast tx, got txid=%q broadcasts=%d", txid, len(fx.node.broadcastTxs))
	}
	if fx.node.rpcCalls["listunspent"] != 0 {
		t.Fatalf("expected no listunspent calls when reserve is accepted, got %d", fx.node.rpcCalls["listunspent"])
	}
	if fx.node.rpcCalls["getnewaddress"] != 0 {
		t.Fatalf("expected no getnewaddress calls when reserve is accepted, got %d", fx.node.rpcCalls["getnewaddress"])
	}

	tx := fx.node.broadcastTxs[0]
	if tx.Locktime != fx.placed.Order.Expiry {
		t.Fatalf("locktime = %d, want %d", tx.Locktime, fx.placed.Order.Expiry)
	}
	if len(tx.Inputs) != 2 || len(tx.Outputs) != 2 {
		t.Fatalf("layout = %d inputs / %d outputs, want 2 / 2", len(tx.Inputs), len(tx.Outputs))
	}
	for i, in := range tx.Inputs {
		if in.Sequence != 0xfffffffe {
			t.Fatalf("input %d sequence = %#x, want 0xfffffffe", i, in.Sequence)
		}
	}
	if op0 := InputOutpoint(tx.Inputs[0]); op0.Txid != fx.placed.Txid || op0.Vout != fx.placed.Vout {
		t.Fatalf("input 0 = %+v, want %s:%d", op0, fx.placed.Txid, fx.placed.Vout)
	}
	if op1 := InputOutpoint(tx.Inputs[1]); op1.Txid != fx.placed.Reserve.Txid || op1.Vout != fx.placed.Reserve.Vout {
		t.Fatalf("input 1 = %+v, want reserve %s:%d", op1, fx.placed.Reserve.Txid, fx.placed.Reserve.Vout)
	}
	if len(tx.Inputs[0].Witness) != 2 ||
		!bytes.Equal(tx.Inputs[0].Witness[0], fx.tree.RefundLeaf) ||
		!bytes.Equal(tx.Inputs[0].Witness[1], fx.tree.RefundControl) {
		t.Fatalf("input 0 keyless refund witness mismatch")
	}
	wantHome := append([]byte{0x51, 0x20}, fx.placed.Order.MakerEnclave[:]...)
	a0, v0 := outputAssetAndValue(t, tx.Outputs[0])
	if a0 != fx.assetHex || v0 != 600 || !bytes.Equal(tx.Outputs[0].Script, wantHome) {
		t.Fatalf("output 0 = (%s, %d, %x), want (%s, 600, %x)", a0, v0, tx.Outputs[0].Script, fx.assetHex, wantHome)
	}
	a1, v1 := outputAssetAndValue(t, tx.Outputs[1])
	if a1 != fx.feeAssetHex || v1 != 800 || len(tx.Outputs[1].Script) != 0 {
		t.Fatalf("output 1 = (%s, %d, %x), want (%s, 800, empty)", a1, v1, tx.Outputs[1].Script, fx.feeAssetHex)
	}
}

func TestRefundGatedLegacyFillLeaf(t *testing.T) {
	fx := newGatedRefundFixture(t)
	defer fx.cleanup()

	legacyTree, err := fx.placed.Order.LegacyTree()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(legacyTree.ScriptPubKey, fx.tree.ScriptPubKey) {
		t.Fatal("legacy gated tree must have a distinct scriptPubKey")
	}
	// Replace the chain coin with one funded under the pre-upgrade legacy tree.
	fx.node.addChainUTXO(Coin{
		Txid:   fx.placed.Txid,
		Vout:   fx.placed.Vout,
		Asset:  fx.placed.Order.AssetA,
		Value:  600,
		Script: legacyTree.ScriptPubKey,
	})
	fx.node.labels["fee"] = fx.feeAssetHex
	fx.node.rates["fee"] = 100_000_000

	txid, err := fx.party.RefundGated(fx.placed)
	if err != nil {
		t.Fatalf("RefundGated on legacy gated order failed: %v", err)
	}
	if txid == "" || len(fx.node.broadcastTxs) != 1 {
		t.Fatalf("expected 1 broadcast tx, got txid=%q broadcasts=%d", txid, len(fx.node.broadcastTxs))
	}
	tx := fx.node.broadcastTxs[0]
	if len(tx.Inputs[0].Witness) != 2 ||
		!bytes.Equal(tx.Inputs[0].Witness[0], legacyTree.RefundLeaf) ||
		!bytes.Equal(tx.Inputs[0].Witness[1], legacyTree.RefundControl) {
		t.Fatalf("input 0 did not use legacy refund leaf and control block")
	}

	t.Run("follows-chained-legacy-partial-fills-at-k0-and-k1", func(t *testing.T) {
		fx2 := newGatedRefundFixture(t)
		defer fx2.cleanup()

		lt, err := fx2.placed.Order.LegacyTree()
		if err != nil {
			t.Fatal(err)
		}
		// Hop 1: original legacy placement spent at input k=0 -> remainder at vout 1 (400 atoms).
		fill1 := strings.Repeat("e1", 32)
		// Hop 2: hop-1 remainder spent at input k=1 -> remainder at vout 3 (250 atoms),
		// with a decoy matching script at vout 1.
		fill2 := strings.Repeat("e2", 32)
		delete(fx2.node.chainUTXOs, outpointKey(fx2.placed.Txid, fx2.placed.Vout))
		fx2.node.mempool = []string{fill1, fill2}
		fx2.node.rawTxs[fill1] = map[string]interface{}{
			"vin": []map[string]interface{}{
				{"txid": fx2.placed.Txid, "vout": fx2.placed.Vout, "txinwitness": fillWitnessHex(lt)},
			},
			"vout": []map[string]interface{}{
				{"n": 0, "asset": fx2.feeAssetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(p2trSPK(0x99))}},
				{"n": 1, "asset": fx2.assetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(lt.ScriptPubKey)}},
			},
		}
		fx2.node.rawTxs[fill2] = map[string]interface{}{
			"vin": []map[string]interface{}{
				{"txid": strings.Repeat("09", 32), "vout": 0, "txinwitness": []string{}},
				{"txid": fill1, "vout": 1, "txinwitness": fillWitnessHex(lt)},
			},
			"vout": []map[string]interface{}{
				{"n": 0, "asset": fx2.feeAssetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(p2trSPK(0x90))}},
				{"n": 1, "asset": fx2.assetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(lt.ScriptPubKey)}},
				{"n": 2, "asset": fx2.feeAssetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(p2trSPK(0x91))}},
				{"n": 3, "asset": fx2.assetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(lt.ScriptPubKey)}},
			},
		}
		fx2.node.addChainUTXO(Coin{
			Txid:   fill2,
			Vout:   3,
			Asset:  fx2.placed.Order.AssetA,
			Value:  250,
			Script: lt.ScriptPubKey,
		})
		fx2.node.labels["fee"] = fx2.feeAssetHex
		fx2.node.rates["fee"] = 100_000_000

		rtxid, err := fx2.party.RefundGated(fx2.placed)
		if err != nil {
			t.Fatalf("RefundGated after chained legacy partial fills failed: %v", err)
		}
		if rtxid == "" || len(fx2.node.broadcastTxs) != 1 {
			t.Fatalf("expected 1 broadcast tx, got txid=%q broadcasts=%d", rtxid, len(fx2.node.broadcastTxs))
		}
		rtx := fx2.node.broadcastTxs[0]
		if op0 := InputOutpoint(rtx.Inputs[0]); op0.Txid != fill2 || op0.Vout != 3 {
			t.Fatalf("input 0 = %+v, want chained remainder %s:3", op0, fill2)
		}
		if len(rtx.Inputs[0].Witness) != 2 ||
			!bytes.Equal(rtx.Inputs[0].Witness[0], lt.RefundLeaf) ||
			!bytes.Equal(rtx.Inputs[0].Witness[1], lt.RefundControl) {
			t.Fatalf("input 0 did not use legacy refund leaf and control block")
		}
		wantHome := append([]byte{0x51, 0x20}, fx2.placed.Order.MakerEnclave[:]...)
		a0, v0 := outputAssetAndValue(t, rtx.Outputs[0])
		if a0 != fx2.assetHex || v0 != 250 || !bytes.Equal(rtx.Outputs[0].Script, wantHome) {
			t.Fatalf("output 0 = (%s, %d), want (%s, 250)", a0, v0, fx2.assetHex)
		}
	})
}

func TestRefundGatedFallbackWhenFeeAssetDropped(t *testing.T) {
	fx := newGatedRefundFixture(t)
	defer fx.cleanup()

	// Original placement fee asset is dropped; only altAssetHex is accepted.
	const altRate = uint64(50_000_000) // 0.5:1 -> 2 atoms per rfa
	const inputVal = uint64(50_000)
	fx.node.labels["alt"] = fx.altAssetHex
	fx.node.rates["alt"] = int64(altRate)
	feeCoinTxid := strings.Repeat("c1", 32)
	fx.node.addWalletUTXO(fakeUTXO{
		Txid:          feeCoinTxid,
		Vout:          0,
		Asset:         fx.altAssetHex,
		Value:         inputVal,
		ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x31)),
		Spendable:     true,
		Confirmations: 3,
	})

	txid, err := fx.party.RefundGated(fx.placed)
	if err != nil {
		t.Fatalf("RefundGated fallback failed: %v", err)
	}
	if txid == "" || len(fx.node.broadcastTxs) != 1 {
		t.Fatalf("expected 1 fallback tx, got txid=%q broadcasts=%d", txid, len(fx.node.broadcastTxs))
	}
	if fx.node.persistLockCalls != 0 || fx.node.tempLockCalls != 1 {
		t.Fatalf("locks: persist=%d temp=%d, want 0 / 1", fx.node.persistLockCalls, fx.node.tempLockCalls)
	}
	if fx.node.isLocked(fx.placed.Reserve.Txid, fx.placed.Reserve.Vout) {
		t.Fatal("unused persistent reserve coin was not unlocked after fallback broadcast")
	}

	tx := fx.node.broadcastTxs[0]
	if tx.Locktime != fx.placed.Order.Expiry {
		t.Fatalf("locktime = %d, want %d", tx.Locktime, fx.placed.Order.Expiry)
	}
	for i, in := range tx.Inputs {
		if in.Sequence != 0xfffffffe {
			t.Fatalf("input %d sequence = %#x, want 0xfffffffe", i, in.Sequence)
		}
	}
	if len(tx.Inputs) != 2 || len(tx.Outputs) != 3 {
		t.Fatalf("layout = %d inputs / %d outputs, want 2 / 3 (home + change + fee)", len(tx.Inputs), len(tx.Outputs))
	}
	if op0 := InputOutpoint(tx.Inputs[0]); op0.Txid != fx.placed.Txid || op0.Vout != fx.placed.Vout {
		t.Fatalf("input 0 = %+v, want order %s:%d", op0, fx.placed.Txid, fx.placed.Vout)
	}
	if op1 := InputOutpoint(tx.Inputs[1]); op1.Txid != feeCoinTxid || op1.Vout != 0 {
		t.Fatalf("input 1 = %+v, want fallback coin %s:0", op1, feeCoinTxid)
	}
	if len(tx.Inputs[0].Witness) != 2 ||
		!bytes.Equal(tx.Inputs[0].Witness[0], fx.tree.RefundLeaf) ||
		!bytes.Equal(tx.Inputs[0].Witness[1], fx.tree.RefundControl) {
		t.Fatalf("input 0 keyless refund witness mismatch")
	}
	wantHome := append([]byte{0x51, 0x20}, fx.placed.Order.MakerEnclave[:]...)
	a0, v0 := outputAssetAndValue(t, tx.Outputs[0])
	if a0 != fx.assetHex || v0 != 600 || !bytes.Equal(tx.Outputs[0].Script, wantHome) {
		t.Fatalf("output 0 = (%s, %d), want (%s, 600)", a0, v0, fx.assetHex)
	}
	a1, chgVal := outputAssetAndValue(t, tx.Outputs[1])
	a2, feeVal := outputAssetAndValue(t, tx.Outputs[2])
	if a1 != fx.altAssetHex || len(tx.Outputs[1].Script) == 0 {
		t.Fatalf("change output = (%s, %d, len=%d), want non-empty script in %s", a1, chgVal, len(tx.Outputs[1].Script), fx.altAssetHex)
	}
	if a2 != fx.altAssetHex || len(tx.Outputs[2].Script) != 0 {
		t.Fatalf("fee output = (%s, %d, len=%d), want empty script in %s", a2, feeVal, len(tx.Outputs[2].Script), fx.altAssetHex)
	}
	if chgVal+feeVal != inputVal {
		t.Fatalf("fee asset not conserved: change=%d + fee=%d != input=%d", chgVal, feeVal, inputVal)
	}
	minFee, err := feeAtomsForRate(altRate, uint64(tx.VirtualSize()), DefaultRefundRfaPerVb)
	if err != nil {
		t.Fatal(err)
	}
	if feeVal < minFee {
		t.Fatalf("fee %d < minFee %d for signed vsize %d", feeVal, minFee, tx.VirtualSize())
	}
	dust, err := feeAtomsForRate(altRate, 30, 1)
	if err != nil {
		t.Fatal(err)
	}
	if chgVal < dust {
		t.Fatalf("change %d below dust floor %d", chgVal, dust)
	}
}

func TestRefundGatedFallbackFollowsPartialFill(t *testing.T) {
	t.Run("follows-2k+1-for-input-0", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		// Spend original placement coin at input 0 in a partial fill leaving 400 at vout 1.
		fillTxid := strings.Repeat("d1", 32)
		delete(fx.node.chainUTXOs, outpointKey(fx.placed.Txid, fx.placed.Vout))
		fx.node.mempool = []string{fillTxid}
		fx.node.rawTxs[fillTxid] = map[string]interface{}{
			"vin": []map[string]interface{}{
				{"txid": fx.placed.Txid, "vout": fx.placed.Vout, "txinwitness": fillWitnessHex(fx.tree)},
			},
			"vout": []map[string]interface{}{
				{"n": 0, "asset": fx.feeAssetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(p2trSPK(0x99))}},
				{"n": 1, "asset": fx.assetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(fx.tree.ScriptPubKey)}},
			},
		}
		fx.node.addChainUTXO(Coin{
			Txid:   fillTxid,
			Vout:   1,
			Asset:  fx.placed.Order.AssetA,
			Value:  400,
			Script: fx.tree.ScriptPubKey,
		})

		// Drop placement fee asset; accept altAssetHex.
		fx.node.rates[fx.altAssetHex] = 100_000_000
		feeTxid := strings.Repeat("d2", 32)
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          feeTxid,
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         50_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x32)),
			Spendable:     true,
			Confirmations: 4,
		})

		txid, err := fx.party.RefundGated(fx.placed)
		if err != nil {
			t.Fatalf("RefundGated after partial fill failed: %v", err)
		}
		if txid == "" || len(fx.node.broadcastTxs) != 1 {
			t.Fatalf("expected 1 broadcast tx, got txid=%q broadcasts=%d", txid, len(fx.node.broadcastTxs))
		}
		tx := fx.node.broadcastTxs[0]
		if op0 := InputOutpoint(tx.Inputs[0]); op0.Txid != fillTxid || op0.Vout != 1 {
			t.Fatalf("input 0 = %+v, want remainder %s:1", op0, fillTxid)
		}
		wantHome := append([]byte{0x51, 0x20}, fx.placed.Order.MakerEnclave[:]...)
		a0, v0 := outputAssetAndValue(t, tx.Outputs[0])
		if a0 != fx.assetHex || v0 != 400 || !bytes.Equal(tx.Outputs[0].Script, wantHome) {
			t.Fatalf("output 0 = (%s, %d), want (%s, 400)", a0, v0, fx.assetHex)
		}
		if fx.node.isLocked(fx.placed.Reserve.Txid, fx.placed.Reserve.Vout) {
			t.Fatal("unused reserve coin should be unlocked after partial-fill fallback refund")
		}
	})

	t.Run("follows-2k+1-for-nonzero-input-ignoring-decoy-vout-1", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		// Order is spent at input k=1; covenant remainder is at 2*1+1 = 3.
		// Output 1 has a decoy matching script and asset (e.g. another order in the same tx).
		fillTxid := strings.Repeat("d3", 32)
		delete(fx.node.chainUTXOs, outpointKey(fx.placed.Txid, fx.placed.Vout))
		fx.node.mempool = []string{fillTxid}
		fx.node.rawTxs[fillTxid] = map[string]interface{}{
			"vin": []map[string]interface{}{
				{"txid": strings.Repeat("01", 32), "vout": 0, "txinwitness": []string{}},
				{"txid": fx.placed.Txid, "vout": fx.placed.Vout, "txinwitness": fillWitnessHex(fx.tree)},
			},
			"vout": []map[string]interface{}{
				{"n": 0, "asset": fx.feeAssetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(p2trSPK(0x90))}},
				{"n": 1, "asset": fx.assetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(fx.tree.ScriptPubKey)}},
				{"n": 2, "asset": fx.feeAssetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(p2trSPK(0x91))}},
				{"n": 3, "asset": fx.assetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(fx.tree.ScriptPubKey)}},
			},
		}
		fx.node.addChainUTXO(Coin{
			Txid:   fillTxid,
			Vout:   1,
			Asset:  fx.placed.Order.AssetA,
			Value:  999,
			Script: fx.tree.ScriptPubKey,
		})
		fx.node.addChainUTXO(Coin{
			Txid:   fillTxid,
			Vout:   3,
			Asset:  fx.placed.Order.AssetA,
			Value:  350,
			Script: fx.tree.ScriptPubKey,
		})

		fx.node.rates[fx.altAssetHex] = 100_000_000
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("d4", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         50_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x34)),
			Spendable:     true,
			Confirmations: 4,
		})

		txid, err := fx.party.RefundGated(fx.placed)
		if err != nil {
			t.Fatalf("RefundGated for input k=1 failed: %v", err)
		}
		if txid == "" || len(fx.node.broadcastTxs) != 1 {
			t.Fatalf("expected 1 broadcast tx, got txid=%q broadcasts=%d", txid, len(fx.node.broadcastTxs))
		}
		tx := fx.node.broadcastTxs[0]
		if op0 := InputOutpoint(tx.Inputs[0]); op0.Txid != fillTxid || op0.Vout != 3 {
			t.Fatalf("input 0 = %+v, want covenant remainder %s:3 (not decoy vout 1)", op0, fillTxid)
		}
		_, v0 := outputAssetAndValue(t, tx.Outputs[0])
		if v0 != 350 {
			t.Fatalf("output 0 value = %d, want 350", v0)
		}
	})

	t.Run("non-fill-spend-with-decoy-output-stops", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		// A refund/clawback witness (not GatedFillPath) must never follow a decoy output.
		spendTxid := strings.Repeat("d5", 32)
		delete(fx.node.chainUTXOs, outpointKey(fx.placed.Txid, fx.placed.Vout))
		fx.node.mempool = []string{spendTxid}
		fx.node.rawTxs[spendTxid] = map[string]interface{}{
			"vin": []map[string]interface{}{
				{
					"txid": fx.placed.Txid,
					"vout": fx.placed.Vout,
					"txinwitness": []string{
						hex.EncodeToString(fx.tree.RefundLeaf),
						hex.EncodeToString(fx.tree.RefundControl),
					},
				},
			},
			"vout": []map[string]interface{}{
				{"n": 0, "asset": fx.assetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(p2trSPK(0x92))}},
				{"n": 1, "asset": fx.assetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(fx.tree.ScriptPubKey)}},
			},
		}
		fx.node.addChainUTXO(Coin{
			Txid:   spendTxid,
			Vout:   1,
			Asset:  fx.placed.Order.AssetA,
			Value:  400,
			Script: fx.tree.ScriptPubKey,
		})

		txid, err := fx.party.RefundGated(fx.placed)
		if err != nil || txid != "" {
			t.Fatalf("expected (\"\", nil) for non-fill spend, got (%q, %v)", txid, err)
		}
		if fx.node.isLocked(fx.placed.Reserve.Txid, fx.placed.Reserve.Vout) {
			t.Fatal("reserve coin should be unlocked when order was spent on a non-fill path")
		}
	})

	t.Run("full-fill-with-wrong-asset-at-2k+1-stops", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		// Fill witness at input 0, but output 1 has the wrong asset -> full fill, no remainder.
		fillTxid := strings.Repeat("d6", 32)
		delete(fx.node.chainUTXOs, outpointKey(fx.placed.Txid, fx.placed.Vout))
		fx.node.mempool = []string{fillTxid}
		fx.node.rawTxs[fillTxid] = map[string]interface{}{
			"vin": []map[string]interface{}{
				{"txid": fx.placed.Txid, "vout": fx.placed.Vout, "txinwitness": fillWitnessHex(fx.tree)},
			},
			"vout": []map[string]interface{}{
				{"n": 0, "asset": fx.feeAssetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(p2trSPK(0x93))}},
				{"n": 1, "asset": fx.altAssetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(fx.tree.ScriptPubKey)}},
			},
		}

		txid, err := fx.party.RefundGated(fx.placed)
		if err != nil || txid != "" {
			t.Fatalf("expected (\"\", nil) when vout 1 has wrong asset, got (%q, %v)", txid, err)
		}
		if fx.node.isLocked(fx.placed.Reserve.Txid, fx.placed.Reserve.Vout) {
			t.Fatal("reserve coin should be unlocked after full fill")
		}
	})
}

func TestRefundGatedFallbackUnlocksCoinsOnFailure(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*fakeSeqNode)
	}{
		{name: "broadcast-fails", setup: func(n *fakeSeqNode) { n.broadcastErr = "mempool-min-fee-not-met" }},
		{name: "sign-fails", setup: func(n *fakeSeqNode) { n.signErr = "wallet locked" }},
		{name: "partial-sign-fails", setup: func(n *fakeSeqNode) { n.partialSign = true }},
		{name: "partial-populated-sign-error-fails", setup: func(n *fakeSeqNode) { n.partialPopulatedErr = true }},
		{name: "new-change-script-fails", setup: func(n *fakeSeqNode) { n.newAddrErr = "keypool ran out" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newGatedRefundFixture(t)
			defer fx.cleanup()

			fx.node.rates[fx.altAssetHex] = 100_000_000
			feeTxid := strings.Repeat("e1", 32)
			fx.node.addWalletUTXO(fakeUTXO{
				Txid:          feeTxid,
				Vout:          0,
				Asset:         fx.altAssetHex,
				Value:         50_000,
				ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x55)),
				Spendable:     true,
				Confirmations: 2,
			})
			tc.setup(fx.node)

			txid, err := fx.party.RefundGated(fx.placed)
			if err == nil {
				t.Fatalf("expected error on %s, got txid=%q", tc.name, txid)
			}
			if fx.node.isLocked(feeTxid, 0) {
				t.Fatalf("fallback fee coin %s:0 leaked a lock after %s", feeTxid, tc.name)
			}
			if !fx.node.isLocked(fx.placed.Reserve.Txid, fx.placed.Reserve.Vout) {
				t.Fatalf("reserve coin should remain locked after failed fallback (%s)", tc.name)
			}

			// Clear fault and retry: must succeed using the unlocked fallback coin.
			fx.node.broadcastErr = ""
			fx.node.signErr = ""
			fx.node.partialSign = false
			fx.node.partialPopulatedErr = false
			fx.node.newAddrErr = ""
			txid, err = fx.party.RefundGated(fx.placed)
			if err != nil {
				t.Fatalf("retry after clearing %s failed: %v", tc.name, err)
			}
			if txid == "" || len(fx.node.broadcastTxs) != 1 {
				t.Fatalf("expected 1 broadcast tx on retry, got txid=%q broadcasts=%d", txid, len(fx.node.broadcastTxs))
			}
			if fx.node.isLocked(fx.placed.Reserve.Txid, fx.placed.Reserve.Vout) {
				t.Fatal("unused reserve coin should be unlocked after successful retry")
			}
		})
	}

	t.Run("unlock-failure-surfaced", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		fx.node.rates[fx.altAssetHex] = 100_000_000
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("e9", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         50_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x59)),
			Spendable:     true,
			Confirmations: 2,
		})
		fx.node.broadcastErr = "tx rejected"
		fx.node.unlockErr = "wallet rpc down"

		_, err := fx.party.RefundGated(fx.placed)
		if err == nil || !strings.Contains(err.Error(), "tx rejected") || !strings.Contains(err.Error(), "unlock fallback coins failed") {
			t.Fatalf("expected combined broadcast + unlock error, got: %v", err)
		}
	})
}

func TestRefundGatedErrorsWithoutLeakingLocks(t *testing.T) {
	t.Run("no-accepted-fee-asset", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("f1", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         50_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x61)),
			Spendable:     true,
			Confirmations: 2,
		})

		_, err := fx.party.RefundGated(fx.placed)
		if err == nil || !strings.Contains(err.Error(), "no usable fee assets") {
			t.Fatalf("expected no-usable-fee-assets error, got: %v", err)
		}
		if fx.node.lockCalls != 0 {
			t.Fatalf("expected 0 lock calls, got %d", fx.node.lockCalls)
		}
		if fx.node.lockedCount() != 1 {
			t.Fatalf("expected only initial reserve lock, got %d", fx.node.lockedCount())
		}
	})

	t.Run("insufficient-wallet-coins", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		fx.node.rates[fx.altAssetHex] = 100_000_000
		for vout := uint32(0); vout < 2; vout++ {
			fx.node.addWalletUTXO(fakeUTXO{
				Txid:          strings.Repeat("f2", 32),
				Vout:          vout,
				Asset:         fx.altAssetHex,
				Value:         100,
				ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x62)),
				Spendable:     true,
				Confirmations: 2,
			})
		}

		_, err := fx.party.RefundGated(fx.placed)
		if err == nil || !strings.Contains(err.Error(), "no explicit spendable coins covering the refund fee") {
			t.Fatalf("expected insufficient-coins error, got: %v", err)
		}
		if fx.node.lockCalls != 0 {
			t.Fatalf("expected 0 lock calls, got %d", fx.node.lockCalls)
		}
		if fx.node.lockedCount() != 1 {
			t.Fatalf("expected only initial reserve lock, got %d", fx.node.lockedCount())
		}
	})

	t.Run("only-confidential-coins-available", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		fx.node.rates[fx.altAssetHex] = 100_000_000
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("f3", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         100_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x63)),
			Spendable:     true,
			Confirmations: 2,
			AmountBlind:   strings.Repeat("ab", 32),
		})

		_, err := fx.party.RefundGated(fx.placed)
		if err == nil || !strings.Contains(err.Error(), "no explicit spendable coins") {
			t.Fatalf("expected explicit-coins error, got: %v", err)
		}
		if fx.node.lockCalls != 0 {
			t.Fatalf("expected 0 lock calls, got %d", fx.node.lockCalls)
		}
	})

	t.Run("fee-rates-rpc-failure", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		fx.node.ratesErr = "connection refused"
		_, err := fx.party.RefundGated(fx.placed)
		if err == nil || !strings.Contains(err.Error(), "connection refused") {
			t.Fatalf("expected RPC error propagation, got: %v", err)
		}
		if fx.node.lockCalls != 0 {
			t.Fatalf("expected 0 lock calls, got %d", fx.node.lockCalls)
		}
	})

	t.Run("before-expiry-mtp-below-while-wall-passed", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		// Even though wall-clock time is past expiry, MTP is still below expiry (BIP 113).
		fx.node.medianTime = int64(fx.placed.Order.Expiry) - 10
		_, err := fx.party.RefundGated(fx.placed)
		if err == nil || !strings.Contains(err.Error(), "opens at the expiry") {
			t.Fatalf("expected expiry error, got: %v", err)
		}
		if fx.node.rpcCalls["getfeeexchangerates"] != 0 || fx.node.lockCalls != 0 {
			t.Fatalf("unexpected RPC/lock activity before expiry: rates=%d locks=%d", fx.node.rpcCalls["getfeeexchangerates"], fx.node.lockCalls)
		}
	})

	t.Run("before-expiry-mtp-equals-expiry", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		// BIP 113 finality requires MTP strictly greater than nLockTime.
		fx.node.medianTime = int64(fx.placed.Order.Expiry)
		_, err := fx.party.RefundGated(fx.placed)
		if err == nil || !strings.Contains(err.Error(), "opens at the expiry") {
			t.Fatalf("expected expiry error when MTP == Expiry, got: %v", err)
		}
		if fx.node.rpcCalls["getfeeexchangerates"] != 0 || fx.node.lockCalls != 0 {
			t.Fatalf("unexpected RPC/lock activity at MTP == Expiry: rates=%d locks=%d", fx.node.rpcCalls["getfeeexchangerates"], fx.node.lockCalls)
		}
	})

	t.Run("mtp-rpc-failure", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		fx.node.medianTimeErr = "node warming up"
		_, err := fx.party.RefundGated(fx.placed)
		if err == nil || !strings.Contains(err.Error(), "node warming up") {
			t.Fatalf("expected getblockchaininfo error propagation, got: %v", err)
		}
		if fx.node.rpcCalls["getfeeexchangerates"] != 0 || fx.node.lockCalls != 0 {
			t.Fatalf("unexpected RPC/lock activity after MTP RPC failure: rates=%d locks=%d", fx.node.rpcCalls["getfeeexchangerates"], fx.node.lockCalls)
		}
	})

	t.Run("restricted-asset-excluded-even-when-party-asset-empty", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		fx.party.Asset = ""
		// Even if the restricted asset appeared in fee rates, it must be excluded.
		fx.node.rates[fx.assetHex] = 100_000_000
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("f4", 32),
			Vout:          0,
			Asset:         fx.assetHex,
			Value:         100_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x64)),
			Spendable:     true,
			Confirmations: 2,
		})

		_, err := fx.party.RefundGated(fx.placed)
		if err == nil || !strings.Contains(err.Error(), "no usable fee assets") {
			t.Fatalf("expected restricted asset to be excluded, got: %v", err)
		}
		if fx.node.lockCalls != 0 {
			t.Fatalf("expected 0 lock calls, got %d", fx.node.lockCalls)
		}
	})

	t.Run("zero-rfa-per-vb-rejected-even-when-reserve-accepted", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		fx.node.rates[fx.feeAssetHex] = 100_000_000
		_, err := fx.party.RefundGatedAt(fx.placed, 0)
		if err == nil || !strings.Contains(err.Error(), "fee rate must be positive") {
			t.Fatalf("expected positive fee rate error, got: %v", err)
		}
		if fx.node.rpcCalls["getblockchaininfo"] != 0 || fx.node.lockCalls != 0 {
			t.Fatalf("expected immediate rejection for rfaPerVb=0; calls=%v", fx.node.rpcCalls)
		}
	})

	t.Run("zero-rfa-per-vb-fallback-error", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		fx.node.rates[fx.altAssetHex] = 100_000_000
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          strings.Repeat("f5", 32),
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         50_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x65)),
			Spendable:     true,
			Confirmations: 2,
		})

		_, err := fx.party.RefundGatedAt(fx.placed, 0)
		if err == nil || !strings.Contains(err.Error(), "fee rate must be positive") {
			t.Fatalf("expected positive fee rate error, got: %v", err)
		}
		if fx.node.lockCalls != 0 {
			t.Fatalf("expected 0 lock calls, got %d", fx.node.lockCalls)
		}
	})
}

func TestRefundGatedReserveEdgeCases(t *testing.T) {
	t.Run("mtp-one-second-past-expiry-succeeds", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		fx.node.medianTime = int64(fx.placed.Order.Expiry) + 1
		fx.node.rates[fx.feeAssetHex] = 100_000_000
		txid, err := fx.party.RefundGated(fx.placed)
		if err != nil || txid == "" {
			t.Fatalf("expected success at MTP == Expiry+1, got (%q, %v)", txid, err)
		}
	})

	t.Run("undersized-reserve-topped-up-with-same-asset", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		// At rfaPerVb=10 and 1:1 rate, even the ~294-vB actual solo tx needs ~2940 atoms.
		// Neither reserve (2200) nor topup (2800) can cover even the actual signed tx alone,
		// while together (5000 >= 490 vB * 10 = 4900) they cover the combined refund.
		fx.placed.Reserve.Value = 2_200
		resKey := outpointKey(fx.placed.Reserve.Txid, fx.placed.Reserve.Vout)
		fx.node.chainUTXOs[resKey].Value = 2_200
		fx.node.walletUTXOs[resKey].Value = 2_200

		fx.node.rates[fx.feeAssetHex] = 100_000_000
		fx.node.minRelayRfaPerVb = 10
		topupTxid := strings.Repeat("a1", 32)
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          topupTxid,
			Vout:          0,
			Asset:         fx.feeAssetHex,
			Value:         2_800,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x41)),
			Spendable:     true,
			Confirmations: 4,
		})

		txid, err := fx.party.RefundGatedAt(fx.placed, 10)
		if err != nil {
			t.Fatalf("RefundGatedAt with undersized reserve failed: %v", err)
		}
		if txid == "" || len(fx.node.broadcastTxs) != 1 {
			t.Fatalf("expected 1 broadcast tx, got txid=%q broadcasts=%d", txid, len(fx.node.broadcastTxs))
		}
		tx := fx.node.broadcastTxs[0]
		if len(tx.Inputs) != 3 {
			t.Fatalf("expected 3 inputs (order + topup + reserve), got %d", len(tx.Inputs))
		}
		if fx.node.unlockCalls != 0 {
			t.Fatalf("reserve was spent in combined tx and must not be unlocked; unlockCalls=%d", fx.node.unlockCalls)
		}
	})

	t.Run("undersized-reserve-switches-to-other-accepted-asset", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		fx.node.rates[fx.feeAssetHex] = 100_000_000
		fx.node.rates[fx.altAssetHex] = 100_000_000
		fx.node.minRelayRfaPerVb = 10
		altTxid := strings.Repeat("a2", 32)
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          altTxid,
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         50_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x42)),
			Spendable:     true,
			Confirmations: 4,
		})

		txid, err := fx.party.RefundGatedAt(fx.placed, 10)
		if err != nil {
			t.Fatalf("RefundGatedAt switching away from undersized reserve failed: %v", err)
		}
		if txid == "" || len(fx.node.broadcastTxs) != 1 {
			t.Fatalf("expected 1 broadcast tx, got txid=%q broadcasts=%d", txid, len(fx.node.broadcastTxs))
		}
		tx := fx.node.broadcastTxs[0]
		if op1 := InputOutpoint(tx.Inputs[1]); op1.Txid != altTxid || op1.Vout != 0 {
			t.Fatalf("input 1 = %+v, want alt coin %s:0", op1, altTxid)
		}
		if fx.node.isLocked(fx.placed.Reserve.Txid, fx.placed.Reserve.Vout) {
			t.Fatal("unused undersized reserve coin was not unlocked after switching to alt asset")
		}
	})

	t.Run("unsignable-reserve-falls-back-to-wallet-coin", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		// Reserve is unspent and its asset IS accepted, but this wallet cannot sign it
		// (e.g. a third party running a keyless refund with the original Placed state).
		fx.node.rates[fx.feeAssetHex] = 100_000_000
		fx.node.rates[fx.altAssetHex] = 100_000_000
		fx.node.unsignable = map[string]bool{
			outpointKey(fx.placed.Reserve.Txid, fx.placed.Reserve.Vout): true,
		}
		altTxid := strings.Repeat("a7", 32)
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          altTxid,
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         20_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x47)),
			Spendable:     true,
			Confirmations: 3,
		})

		txid, err := fx.party.RefundGated(fx.placed)
		if err != nil {
			t.Fatalf("RefundGated with unsignable reserve failed: %v", err)
		}
		if txid == "" || len(fx.node.broadcastTxs) != 1 {
			t.Fatalf("expected 1 broadcast tx, got txid=%q broadcasts=%d", txid, len(fx.node.broadcastTxs))
		}
		if op1 := InputOutpoint(fx.node.broadcastTxs[0].Inputs[1]); op1.Txid != altTxid || op1.Vout != 0 {
			t.Fatalf("input 1 = %+v, want fallback coin %s:0", op1, altTxid)
		}
	})

	t.Run("unsignable-reserve-without-fallback-reports-both-errors", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		fx.node.rates[fx.feeAssetHex] = 100_000_000
		fx.node.unsignable = map[string]bool{
			outpointKey(fx.placed.Reserve.Txid, fx.placed.Reserve.Vout): true,
		}
		_, err := fx.party.RefundGated(fx.placed)
		if err == nil || !strings.Contains(err.Error(), "no explicit spendable coins") || !strings.Contains(err.Error(), "reserve signing failed") {
			t.Fatalf("expected combined fallback + reserve-signing error, got: %v", err)
		}
	})

	t.Run("spent-reserve-falls-back", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		fx.node.rates[fx.feeAssetHex] = 100_000_000
		delete(fx.node.chainUTXOs, outpointKey(fx.placed.Reserve.Txid, fx.placed.Reserve.Vout))
		delete(fx.node.walletUTXOs, outpointKey(fx.placed.Reserve.Txid, fx.placed.Reserve.Vout))
		freshTxid := strings.Repeat("a3", 32)
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          freshTxid,
			Vout:          0,
			Asset:         fx.feeAssetHex,
			Value:         20_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x43)),
			Spendable:     true,
			Confirmations: 3,
		})

		txid, err := fx.party.RefundGated(fx.placed)
		if err != nil {
			t.Fatalf("RefundGated with spent reserve failed: %v", err)
		}
		if txid == "" || len(fx.node.broadcastTxs) != 1 {
			t.Fatalf("expected 1 broadcast tx, got txid=%q broadcasts=%d", txid, len(fx.node.broadcastTxs))
		}
		if op1 := InputOutpoint(fx.node.broadcastTxs[0].Inputs[1]); op1.Txid != freshTxid {
			t.Fatalf("input 1 = %+v, want fresh wallet coin %s:0", op1, freshTxid)
		}
	})

	t.Run("empty-reserve-keyless-third-party", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		// Simulate a third party refunding with no Policy, Key, AID, Asset, or Reserve.
		fx.party = &Party{Node: fx.party.Node}
		fx.placed.Reserve = Coin{}
		fx.node.rates[fx.altAssetHex] = 100_000_000
		altTxid := strings.Repeat("a4", 32)
		fx.node.addWalletUTXO(fakeUTXO{
			Txid:          altTxid,
			Vout:          0,
			Asset:         fx.altAssetHex,
			Value:         20_000,
			ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x44)),
			Spendable:     true,
			Confirmations: 3,
		})

		txid, err := fx.party.RefundGated(fx.placed)
		if err != nil {
			t.Fatalf("keyless third-party RefundGated failed: %v", err)
		}
		if txid == "" || len(fx.node.broadcastTxs) != 1 {
			t.Fatalf("expected 1 broadcast tx, got txid=%q broadcasts=%d", txid, len(fx.node.broadcastTxs))
		}
		if fx.node.unlockCalls != 0 {
			t.Fatalf("expected 0 unlock calls when reserve is empty, got %d", fx.node.unlockCalls)
		}
	})

	t.Run("already-filled-whole-unlocks-unreserved-reserve", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		spendTxid := strings.Repeat("a5", 32)
		delete(fx.node.chainUTXOs, outpointKey(fx.placed.Txid, fx.placed.Vout))
		fx.node.mempool = []string{spendTxid}
		fx.node.rawTxs[spendTxid] = map[string]interface{}{
			"vin": []map[string]interface{}{
				{"txid": fx.placed.Txid, "vout": fx.placed.Vout, "txinwitness": fillWitnessHex(fx.tree)},
			},
			"vout": []map[string]interface{}{
				{"n": 0, "asset": fx.feeAssetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(p2trSPK(0x88))}},
			},
		}

		txid, err := fx.party.RefundGated(fx.placed)
		if err != nil || txid != "" {
			t.Fatalf("RefundGated on filled order = (%q, %v), want (\"\", nil)", txid, err)
		}
		if fx.node.isLocked(fx.placed.Reserve.Txid, fx.placed.Reserve.Vout) {
			t.Fatal("reserve coin was not unlocked when order was already gone")
		}
		if fx.node.rpcCalls["getfeeexchangerates"] != 0 || fx.node.rpcCalls["listunspent"] != 0 {
			t.Fatalf("unexpected fee RPCs for gone order: rates=%d listunspent=%d",
				fx.node.rpcCalls["getfeeexchangerates"], fx.node.rpcCalls["listunspent"])
		}
	})

	t.Run("already-filled-whole-keeps-in-memory-reserved-coin-locked", func(t *testing.T) {
		fx := newGatedRefundFixture(t)
		defer fx.cleanup()

		spendTxid := strings.Repeat("a6", 32)
		delete(fx.node.chainUTXOs, outpointKey(fx.placed.Txid, fx.placed.Vout))
		fx.node.mempool = []string{spendTxid}
		fx.node.rawTxs[spendTxid] = map[string]interface{}{
			"vin": []map[string]interface{}{
				{"txid": fx.placed.Txid, "vout": fx.placed.Vout, "txinwitness": fillWitnessHex(fx.tree)},
			},
			"vout": []map[string]interface{}{
				{"n": 0, "asset": fx.feeAssetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(p2trSPK(0x89))}},
			},
		}
		fx.party.Node.reserve([]Coin{fx.placed.Reserve})
		defer fx.party.Node.unreserve([]Coin{fx.placed.Reserve})

		txid, err := fx.party.RefundGated(fx.placed)
		if err != nil || txid != "" {
			t.Fatalf("RefundGated on filled order = (%q, %v), want (\"\", nil)", txid, err)
		}
		if !fx.node.isLocked(fx.placed.Reserve.Txid, fx.placed.Reserve.Vout) {
			t.Fatal("RefundGated unlocked reserve coin while held by an active in-memory reservation")
		}
	})
}

func TestRefundGatedRespectsInMemoryReservations(t *testing.T) {
	fx := newGatedRefundFixture(t)
	defer fx.cleanup()

	// Both feeAssetHex and altAssetHex are accepted, but pl.Reserve AND altCoin1
	// are held by active in-memory reservations. RefundGated must skip both,
	// pick altCoin2, and leave pl.Reserve locked.
	fx.node.rates[fx.feeAssetHex] = 100_000_000
	fx.node.rates[fx.altAssetHex] = 100_000_000
	altCoin1 := fakeUTXO{
		Txid:          strings.Repeat("b1", 32),
		Vout:          0,
		Asset:         fx.altAssetHex,
		Value:         100_000,
		ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x61)),
		Spendable:     true,
		Confirmations: 6,
	}
	altCoin2 := fakeUTXO{
		Txid:          strings.Repeat("b2", 32),
		Vout:          0,
		Asset:         fx.altAssetHex,
		Value:         10_000,
		ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x62)),
		Spendable:     true,
		Confirmations: 6,
	}
	fx.node.addWalletUTXO(altCoin1)
	fx.node.addWalletUTXO(altCoin2)

	altInt, err := ReverseHex(fx.altAssetHex)
	if err != nil {
		t.Fatal(err)
	}
	reservedAlt := Coin{Txid: altCoin1.Txid, Vout: altCoin1.Vout, Asset: altInt, Value: altCoin1.Value, Script: p2wpkhSPK(0x61)}
	fx.party.Node.reserve([]Coin{fx.placed.Reserve, reservedAlt})
	defer fx.party.Node.unreserve([]Coin{fx.placed.Reserve, reservedAlt})

	txid, err := fx.party.RefundGated(fx.placed)
	if err != nil {
		t.Fatalf("RefundGated with concurrent reservations failed: %v", err)
	}
	if txid == "" || len(fx.node.broadcastTxs) != 1 {
		t.Fatalf("expected 1 broadcast tx, got txid=%q broadcasts=%d", txid, len(fx.node.broadcastTxs))
	}
	if op1 := InputOutpoint(fx.node.broadcastTxs[0].Inputs[1]); op1.Txid != altCoin2.Txid || op1.Vout != altCoin2.Vout {
		t.Fatalf("input 1 = %+v, want unreserved %s:%d", op1, altCoin2.Txid, altCoin2.Vout)
	}
	if fx.node.isLocked(altCoin1.Txid, altCoin1.Vout) {
		t.Fatal("SelectFeeCoins locked in-memory reserved altCoin1")
	}
	if !fx.node.isLocked(fx.placed.Reserve.Txid, fx.placed.Reserve.Vout) {
		t.Fatal("RefundGated unlocked pl.Reserve while held by an active in-memory reservation")
	}
}

func TestRefundGatedConcurrentReservationInterleaving(t *testing.T) {
	fx := newGatedRefundFixture(t)
	defer fx.cleanup()

	fx.node.rates[fx.feeAssetHex] = 100_000_000
	fx.node.rates[fx.altAssetHex] = 100_000_000
	altTxid := strings.Repeat("b9", 32)
	fx.node.addWalletUTXO(fakeUTXO{
		Txid:          altTxid,
		Vout:          0,
		Asset:         fx.altAssetHex,
		Value:         20_000,
		ScriptPubKey:  hex.EncodeToString(p2wpkhSPK(0x69)),
		Spendable:     true,
		Confirmations: 6,
	})

	// While RefundGated is signing the solo-reserve tx, another goroutine
	// reserves pl.Reserve under selectMu. RefundGated must detect the concurrent
	// reservation before broadcast, fall back to altTxid, and leave pl.Reserve locked.
	var once sync.Once
	var wg sync.WaitGroup
	fx.node.onSign = func() {
		once.Do(func() {
			done := make(chan struct{})
			wg.Add(1)
			go func() {
				defer wg.Done()
				fx.party.Node.selectMu.Lock()
				fx.party.Node.reserve([]Coin{fx.placed.Reserve})
				fx.party.Node.selectMu.Unlock()
				close(done)
			}()
			<-done
		})
	}
	defer func() {
		wg.Wait()
		fx.party.Node.unreserve([]Coin{fx.placed.Reserve})
	}()

	txid, err := fx.party.RefundGated(fx.placed)
	if err != nil {
		t.Fatalf("RefundGated during concurrent reservation failed: %v", err)
	}
	if txid == "" || len(fx.node.broadcastTxs) != 1 {
		t.Fatalf("expected 1 broadcast tx, got txid=%q broadcasts=%d", txid, len(fx.node.broadcastTxs))
	}
	if op1 := InputOutpoint(fx.node.broadcastTxs[0].Inputs[1]); op1.Txid != altTxid || op1.Vout != 0 {
		t.Fatalf("input 1 = %+v, want fallback %s:0 after concurrent reserve race", op1, altTxid)
	}
	if !fx.node.isLocked(fx.placed.Reserve.Txid, fx.placed.Reserve.Vout) {
		t.Fatal("RefundGated unlocked pl.Reserve while held by a concurrent reservation")
	}
}

func TestRefundGatedInvalidInputs(t *testing.T) {
	var nilParty *Party
	if _, err := nilParty.RefundGated(nil); err == nil {
		t.Fatal("expected error for nil party")
	}
	fx := newGatedRefundFixture(t)
	defer fx.cleanup()
	if _, err := fx.party.RefundGated(nil); err == nil {
		t.Fatal("expected error for nil placed order")
	}

	// Wrong asset at order outpoint is rejected.
	fx.node.chainUTXOs[outpointKey(fx.placed.Txid, fx.placed.Vout)].Asset = fx.altAssetHex
	if _, err := fx.party.RefundGated(fx.placed); err == nil || !strings.Contains(err.Error(), "is not the order") {
		t.Fatalf("expected wrong-asset order error, got: %v", err)
	}
}

func TestRefundGatedRecoversAllHistoricalGenerations(t *testing.T) {
	for gi := 0; gi < 4; gi++ {
		// 1) Unspent historical gated order at the original outpoint.
		fx := newGatedRefundFixture(t)
		fx.node.labels["fee"] = fx.feeAssetHex
		fx.node.rates["fee"] = 100_000_000
		trees, err := fx.placed.Order.RecoveryTrees()
		if err != nil {
			fx.cleanup()
			t.Fatal(err)
		}
		if len(trees) != 4 {
			fx.cleanup()
			t.Fatalf("expected 4 historical generations, got %d", len(trees))
		}
		cand := trees[gi]
		key := outpointKey(fx.placed.Txid, fx.placed.Vout)
		fx.node.chainUTXOs[key].ScriptPubKey = hex.EncodeToString(cand.ScriptPubKey)
		txid, err := fx.party.RefundGated(fx.placed)
		if err != nil {
			fx.cleanup()
			t.Fatalf("gen %d unspent RefundGated failed: %v", gi, err)
		}
		if txid == "" || len(fx.node.broadcastTxs) != 1 {
			fx.cleanup()
			t.Fatalf("gen %d expected 1 broadcast tx, got txid=%q broadcasts=%d", gi, txid, len(fx.node.broadcastTxs))
		}
		wit := fx.node.broadcastTxs[0].Inputs[0].Witness
		if len(wit) != 2 || !bytes.Equal(wit[0], cand.RefundLeaf) || !bytes.Equal(wit[1], cand.RefundControl) {
			fx.cleanup()
			t.Fatalf("gen %d unspent refund witness did not match candidate tree", gi)
		}
		fx.cleanup()

		// 2) Partially filled historical gated order: original outpoint spent,
		// remainder at 2k+1 carries the same historical SPK.
		fx2 := newGatedRefundFixture(t)
		fx2.node.labels["fee"] = fx2.feeAssetHex
		fx2.node.rates["fee"] = 100_000_000
		trees2, err := fx2.placed.Order.RecoveryTrees()
		if err != nil {
			fx2.cleanup()
			t.Fatal(err)
		}
		cand2 := trees2[gi]
		fillTxid := strings.Repeat("cd", 32)
		delete(fx2.node.chainUTXOs, outpointKey(fx2.placed.Txid, fx2.placed.Vout))
		fx2.node.mempool = []string{fillTxid}
		fx2.node.rawTxs[fillTxid] = map[string]interface{}{
			"vin": []map[string]interface{}{
				{"txid": fx2.placed.Txid, "vout": fx2.placed.Vout, "txinwitness": fillWitnessHex(cand2)},
			},
			"vout": []map[string]interface{}{
				{"n": 0, "asset": fx2.feeAssetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(p2trSPK(0x99))}},
				{"n": 1, "asset": fx2.assetHex, "scriptPubKey": map[string]interface{}{"hex": hex.EncodeToString(cand2.ScriptPubKey)}},
			},
		}
		fx2.node.addChainUTXO(Coin{
			Txid:   fillTxid,
			Vout:   1,
			Asset:  fx2.placed.Order.AssetA,
			Value:  400,
			Script: cand2.ScriptPubKey,
		})
		txid2, err := fx2.party.RefundGated(fx2.placed)
		if err != nil {
			fx2.cleanup()
			t.Fatalf("gen %d partial-fill RefundGated failed: %v", gi, err)
		}
		if txid2 == "" || len(fx2.node.broadcastTxs) != 1 {
			fx2.cleanup()
			t.Fatalf("gen %d partial-fill expected 1 broadcast tx, got txid=%q broadcasts=%d", gi, txid2, len(fx2.node.broadcastTxs))
		}
		wit2 := fx2.node.broadcastTxs[0].Inputs[0].Witness
		if len(wit2) != 2 || !bytes.Equal(wit2[0], cand2.RefundLeaf) || !bytes.Equal(wit2[1], cand2.RefundControl) {
			fx2.cleanup()
			t.Fatalf("gen %d partial-fill refund witness did not match candidate tree", gi)
		}
		fx2.cleanup()
	}
}
