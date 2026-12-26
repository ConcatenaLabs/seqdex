package covenant

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// The gated order matches openampd's (openamp, tools/gen_htlc_vectors.py,
// built with the node's test framework) byte for byte, with and without
// clawback. testdata/gated_vectors.json is copied from openamp's
// openampd/internal/elements/testdata/htlc_vectors.json.
func TestGatedOrderMatchesOpenampd(t *testing.T) {
	raw, err := os.ReadFile("testdata/gated_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs map[string]map[string]interface{}
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"gated_claw", "gated_noclaw"} {
		v := vs[name]
		s := func(k string) string { return v[k].(string) }
		b32 := func(k string) [32]byte { return mustHex32(s(k)) }
		fill, _ := hex.DecodeString(s("fill"))
		var issuer *[32]byte
		if s("issuer_x") != "" {
			x := b32("issuer_x")
			issuer = &x
		}
		tree, err := GatedTreeFromFill(b32("policy_x"), fill, issuer, uint32(v["expiry"].(float64)), b32("maker_program"), b32("asset"))
		if err != nil {
			t.Fatal(err)
		}
		for what, got := range map[string][]byte{"spk": tree.ScriptPubKey, "fill_script": tree.FillLeaf,
			"refund_script": tree.RefundLeaf, "fill_control": tree.FillControl} {
			if hex.EncodeToString(got) != s(what) {
				t.Errorf("%s %s = %x want %s", name, what, got, s(what))
			}
		}
		if issuer != nil && hex.EncodeToString(tree.ClawLeaf) != s("claw_script") {
			t.Errorf("%s claw_script = %x", name, tree.ClawLeaf)
		}
		if !GatedFillPath([][]byte{{1}, tree.FillLeaf, tree.FillControl}, b32("policy_x")) ||
			GatedFillPath([][]byte{tree.RefundLeaf, tree.FillControl}, b32("policy_x")) {
			t.Errorf("%s: GatedFillPath misreads the fill or the refund", name)
		}
	}
}

// A gated order from its terms wraps exactly BuildFillLeaf's covenant.
func TestGatedOrderTree(t *testing.T) {
	g := GatedOrder{AssetA: mustHex32(hex.EncodeToString(make([]byte, 31)) + "01"), AssetB: NUMS, RateNum: 1000, RateDen: 1,
		MinLot: 10, MakerProg: NUMS[:], PolicyX: NUMS, Expiry: 1_800_000_000, MakerEnclave: NUMS}
	tree, err := g.Tree()
	if err != nil {
		t.Fatal(err)
	}
	fill, _ := BuildFillLeaf(g.AssetA, g.AssetB, 1000, 1, 10, NUMS[:], 1)
	if hex.EncodeToString(tree.FillLeaf) != hex.EncodeToString(append(GatedFillPrefix(NUMS), fill...)) {
		t.Fatal("the gated fill is not the policy gate over BuildFillLeaf")
	}
	if tree.ClawLeaf != nil {
		t.Fatal("a claw leaf without an issuer key")
	}
	g.Expiry = 499_999_999
	if _, err := g.Tree(); err == nil {
		t.Fatal("a height expiry was accepted")
	}
}

func TestGatedOrderIssuanceGuardAndLegacy(t *testing.T) {
	guard := []byte{opPushCurrentInputIndex, opRefundInspectInputIssuance, op0, opEqualVerify}
	g := GatedOrder{AssetA: mustHex32(hex.EncodeToString(make([]byte, 31)) + "01"), AssetB: NUMS, RateNum: 1000, RateDen: 1,
		MinLot: 10, MakerProg: NUMS[:], PolicyX: NUMS, Expiry: 1_800_000_000, MakerEnclave: NUMS}
	cur, err := g.Tree()
	if err != nil {
		t.Fatal(err)
	}
	leg, err := g.LegacyRefundTree()
	if err != nil {
		t.Fatal(err)
	}
	// Guard sits immediately after `<expiry> CLTV DROP PUSHCURRENTINPUTINDEX OP_0 EQUALVERIFY`.
	anchor := []byte{opPushCurrentInputIndex, op0, opEqualVerify}
	idx := bytes.Index(leg.RefundLeaf, anchor)
	if idx < 0 {
		t.Fatal("legacy gated refund missing input-0 anchor")
	}
	split := idx + len(anchor)
	wantCurRefund := append(append(append([]byte(nil), leg.RefundLeaf[:split]...), guard...), leg.RefundLeaf[split:]...)
	if !bytes.Equal(cur.RefundLeaf, wantCurRefund) {
		t.Fatalf("guarded refund = %x, want exact splice %x", cur.RefundLeaf, wantCurRefund)
	}
	if bytes.Equal(cur.ScriptPubKey, leg.ScriptPubKey) {
		t.Fatal("guarded and legacy gated order SPKs must differ")
	}
	if !bytes.Equal(cur.FillLeaf, leg.FillLeaf) {
		t.Fatal("gated fill leaf changed between guarded and legacy")
	}
	// RecoveryTrees must produce all 4 distinct (fill, refund) generations with Tree() first.
	trees, err := g.RecoveryTrees()
	if err != nil {
		t.Fatal(err)
	}
	if len(trees) != 4 {
		t.Fatalf("RecoveryTrees returned %d candidates, want 4", len(trees))
	}
	if !bytes.Equal(trees[0].ScriptPubKey, cur.ScriptPubKey) {
		t.Fatal("RecoveryTrees[0] must be current Tree()")
	}
	if !bytes.Equal(trees[1].ScriptPubKey, leg.ScriptPubKey) {
		t.Fatal("RecoveryTrees[1] must be LegacyRefundTree()")
	}
	// Independently build all 4 historical (fill, refund) generations using
	// explicit pre-#244 (unguarded) and post-#244 (`cd cc 00 88`-prefixed) fill
	// bytes and verify RecoveryTrees reproduces every SPK, script, and control.
	rawFill, err := BuildFillLeaf(g.AssetA, g.AssetB, g.RateNum, g.RateDen, g.MinLot, g.MakerProg, 1)
	if err != nil {
		t.Fatal(err)
	}
	var unguardedFill, guardedFill []byte
	if bytes.HasPrefix(rawFill, guard) {
		guardedFill = rawFill
		unguardedFill = rawFill[len(guard):]
	} else {
		unguardedFill = rawFill
		guardedFill = append(append([]byte(nil), guard...), rawFill...)
	}
	wantTrees := make([]*GatedTree, 0, 4)
	for _, tc := range []struct {
		fill  []byte
		guard bool
	}{
		{guardedFill, true},
		{guardedFill, false},
		{unguardedFill, true},
		{unguardedFill, false},
	} {
		var wt *GatedTree
		if tc.guard {
			wt, err = GatedTreeFromFill(g.PolicyX, tc.fill, g.IssuerX, g.Expiry, g.MakerEnclave, g.AssetA)
		} else {
			wt, err = GatedTreeFromFillLegacy(g.PolicyX, tc.fill, g.IssuerX, g.Expiry, g.MakerEnclave, g.AssetA)
		}
		if err != nil {
			t.Fatal(err)
		}
		wantTrees = append(wantTrees, wt)
	}
	for i, wt := range wantTrees {
		found := false
		for _, got := range trees {
			if bytes.Equal(got.ScriptPubKey, wt.ScriptPubKey) &&
				bytes.Equal(got.FillLeaf, wt.FillLeaf) &&
				bytes.Equal(got.FillControl, wt.FillControl) &&
				bytes.Equal(got.RefundLeaf, wt.RefundLeaf) &&
				bytes.Equal(got.RefundControl, wt.RefundControl) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("RecoveryTrees missing explicit generation %d (spk=%x)", i, wt.ScriptPubKey)
		}
	}
	// Pin frozen pre-upgrade gated vectors byte-for-byte against GatedTreeFromFillLegacy.
	frozenLegacy := map[string]struct {
		spk, refundScript, refundControl string
	}{
		"gated_claw": {
			spk:           "51206cf63b643cb0f9cf5501ec4fe045721e718c2a3a08d85fffae75766aec0bdb49",
			refundScript:  "04e9b9f46ab175cd008800d151882062c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f78800ce518820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f8800cf518800c9518887",
			refundControl: "c550929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07c6f03515d27cc7b1d13740c343648ce451ed4de790b9b677b7e1691fb44348d75378a33aeb8bb8eeb3d0ffeb2eb34dd51c160dcb696d7c931c203dff18137dc",
		},
		"gated_noclaw": {
			spk:           "5120a1c74f07ae190c0bbc291531ee96e68e3b1fb829043bf92d0037f170039c0ff5",
			refundScript:  "0400943577b175cd008800d151882062c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f78800ce518820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f8800cf518800c9518887",
			refundControl: "c450929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac075378a33aeb8bb8eeb3d0ffeb2eb34dd51c160dcb696d7c931c203dff18137dc",
		},
	}
	raw, err := os.ReadFile("testdata/gated_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs map[string]map[string]interface{}
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatal(err)
	}
	for name, want := range frozenLegacy {
		v := vs[name]
		s := func(k string) string { return v[k].(string) }
		b32 := func(k string) [32]byte { return mustHex32(s(k)) }
		fill, _ := hex.DecodeString(s("fill"))
		var issuer *[32]byte
		if s("issuer_x") != "" {
			x := b32("issuer_x")
			issuer = &x
		}
		lt, err := GatedTreeFromFillLegacy(b32("policy_x"), fill, issuer, uint32(v["expiry"].(float64)), b32("maker_program"), b32("asset"))
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(lt.ScriptPubKey); got != want.spk {
			t.Errorf("%s legacy spk = %s want %s", name, got, want.spk)
		}
		if got := hex.EncodeToString(lt.RefundLeaf); got != want.refundScript {
			t.Errorf("%s legacy refund_script = %s want %s", name, got, want.refundScript)
		}
		if got := hex.EncodeToString(lt.RefundControl); got != want.refundControl {
			t.Errorf("%s legacy refund_control = %s want %s", name, got, want.refundControl)
		}
	}
}
