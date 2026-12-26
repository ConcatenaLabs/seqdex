package covenant

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// The swap HTLC and fee pot match openampd's byte for byte (openamp,
// tools/gen_htlc_vectors.py, built with the node's test framework).
// testdata/htlc_vectors.json is a copy of openamp's
// openampd/internal/elements/testdata/htlc_vectors.json.
func TestSwapHTLCMatchesOpenampd(t *testing.T) {
	raw, err := os.ReadFile("testdata/htlc_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs map[string]map[string]interface{}
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatal(err)
	}
	check := func(name string, tree *TapTree, v map[string]interface{}, leaves ...string) {
		t.Helper()
		if got := hex.EncodeToString(tree.ScriptPubKey); got != v["spk"].(string) {
			t.Errorf("%s spk = %s want %s", name, got, v["spk"])
		}
		for _, l := range leaves {
			if got := hex.EncodeToString(tree.Leaves[l].Script); got != v[l+"_script"].(string) {
				t.Errorf("%s %s script = %s want %s", name, l, got, v[l+"_script"])
			}
			if got := hex.EncodeToString(tree.Leaves[l].Control); got != v[l+"_control"].(string) {
				t.Errorf("%s %s control = %s want %s", name, l, got, v[l+"_control"])
			}
		}
	}
	for _, name := range []string{"htlc_claw", "htlc_noclaw"} {
		v := vs[name]
		s := func(k string) string { return v[k].(string) }
		h := SwapHTLC{
			Hash: mustHex32(s("hash")), BuyerX: mustHex32(s("buyer_x")), PolicyX: mustHex32(s("policy_x")),
			TSeq: uint32(v["t_seq"].(float64)), SellerProgram: mustHex32(s("seller_program")),
			Asset: mustHex32(s("asset")), Value: uint64(v["value"].(float64)),
		}
		leaves := []string{"claim", "refund"}
		if s("issuer_x") != "" {
			x := mustHex32(s("issuer_x"))
			h.IssuerX = &x
			leaves = append(leaves, "claw")
		}
		tree, err := h.Tree()
		if err != nil {
			t.Fatal(err)
		}
		check(name, tree, v, leaves...)
	}
	for _, name := range []string{"pot_v1", "pot_v1_b"} {
		v := vs[name]
		s := func(k string) string { return v[k].(string) }
		if v["seller_version"].(float64) != 1 {
			t.Fatalf("%s: a pot pays home to a v1 program only", name)
		}
		p := FeePot{
			Hash: mustHex32(s("hash")), BuyerX: mustHex32(s("buyer_x")), TSeq: uint32(v["t_seq"].(float64)),
			SellerProgram: mustHex32(s("seller_program")), FeeAsset: mustHex32(s("fee_asset")),
			Value: uint64(v["value"].(float64)),
		}
		tree, err := p.Tree()
		if err != nil {
			t.Fatal(err)
		}
		check(name, tree, v, "claim", "refund")
	}
}

func TestSwapLocksAreTimes(t *testing.T) {
	if _, err := (SwapHTLC{TSeq: 499_999_999, Value: 1}).Tree(); err == nil {
		t.Fatal("an HTLC with a height lock was built")
	}
	if _, err := (FeePot{TSeq: 499_999_999, Value: 1}).Tree(); err == nil {
		t.Fatal("a pot with a height lock was built")
	}
}

func TestPotSecretReadsOnlyThePreimage(t *testing.T) {
	s := sha256.Sum256([]byte("secret"))
	h := sha256.Sum256(s[:])
	other := sha256.Sum256([]byte("other"))
	sig := make([]byte, 64)
	if got, ok := PotSecret([][]byte{sig, s[:], {0x82}, {0xc4}}, h); !ok || hex.EncodeToString(got) != hex.EncodeToString(s[:]) {
		t.Fatal("the secret in a claim witness was not read")
	}
	if _, ok := PotSecret([][]byte{sig, other[:], {0x82}, {0xc4}}, h); ok {
		t.Fatal("a 32-byte item that is not the preimage was read as the secret")
	}
	if _, ok := PotSecret([][]byte{{0x01}, {0xc4}}, h); ok {
		t.Fatal("a refund witness gave a secret")
	}
}

func TestSwapHTLCAndPotIssuanceGuardAndFrozenLegacy(t *testing.T) {
	guard := []byte{opPushCurrentInputIndex, opRefundInspectInputIssuance, op0, opEqualVerify}
	anchor := []byte{opPushCurrentInputIndex, op0, opEqualVerify}
	frozenLegacy := map[string]struct {
		spk, refundScript, refundControl string
	}{
		"htlc_claw": {
			spk:           "5120edfc96e38a3525dd3295847bc7e4532220dd4f9a7b39b369a55291ef059b1659",
			refundScript:  "04e9b9f46ab175cd0088cd7676d151882062c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f788ce518820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f88cf51880840420f000000000087",
			refundControl: "c450929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07c6f03515d27cc7b1d13740c343648ce451ed4de790b9b677b7e1691fb44348db71940abf3c55e78963d0f4964fcbd059f15778144617f5609357b75c64cd093",
		},
		"htlc_noclaw": {
			spk:           "51204729f29a7aae335f6a243b1995b9c02b7cd30eb20087ca2aa1b8f169b073763f",
			refundScript:  "0400943577b175cd0088cd7676d151882062c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f788ce518820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f88cf518808800000000000000087",
			refundControl: "c450929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0b71940abf3c55e78963d0f4964fcbd059f15778144617f5609357b75c64cd093",
		},
		"pot_v1": {
			spk:           "51209247baca133266543462f63cc58b6bca5a6fa0077089386d422cd102acae50ac",
			refundScript:  "04e9b9f46ab175cd0088cd7676d1518820070707070707070707070707070707070707070707070707070707070707070788ce518820202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f88cf518808881300000000000087",
			refundControl: "c550929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0c5066a76be1e8dc3cc083491f1eac60dd5fa415ac2991b445e9d83a105340558",
		},
		"pot_v1_b": {
			spk:           "51206787a77a3d011dfc2d4b1513a37b294402ded43a53fb746fd36336156ff9dc24",
			refundScript:  "04e9b9f46ab175cd0088cd7676d1518820060606060606060606060606060606060606060606060606060606060606060688ce518820202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f88cf518808881300000000000087",
			refundControl: "c450929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0c5066a76be1e8dc3cc083491f1eac60dd5fa415ac2991b445e9d83a105340558",
		},
	}
	raw, err := os.ReadFile("testdata/htlc_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs map[string]map[string]interface{}
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatal(err)
	}
	assertPair := func(name string, cur, leg *TapTree) {
		t.Helper()
		want := frozenLegacy[name]
		if got := hex.EncodeToString(leg.ScriptPubKey); got != want.spk {
			t.Fatalf("%s legacy spk = %s want %s", name, got, want.spk)
		}
		if got := hex.EncodeToString(leg.Leaves["refund"].Script); got != want.refundScript {
			t.Fatalf("%s legacy refund = %s want %s", name, got, want.refundScript)
		}
		if got := hex.EncodeToString(leg.Leaves["refund"].Control); got != want.refundControl {
			t.Fatalf("%s legacy control = %s want %s", name, got, want.refundControl)
		}
		legRefund := leg.Leaves["refund"].Script
		idx := bytes.Index(legRefund, anchor)
		if idx < 0 {
			t.Fatalf("%s legacy refund missing anchor", name)
		}
		split := idx + len(anchor)
		wantCur := append(append(append([]byte(nil), legRefund[:split]...), guard...), legRefund[split:]...)
		if !bytes.Equal(cur.Leaves["refund"].Script, wantCur) {
			t.Fatalf("%s guarded refund = %x want exact splice %x", name, cur.Leaves["refund"].Script, wantCur)
		}
		if bytes.Equal(cur.ScriptPubKey, leg.ScriptPubKey) {
			t.Fatalf("%s guarded and legacy SPKs must differ", name)
		}
		if !bytes.Equal(cur.Leaves["claim"].Script, leg.Leaves["claim"].Script) {
			t.Fatalf("%s claim leaf changed between guarded and legacy", name)
		}
	}
	for _, name := range []string{"htlc_claw", "htlc_noclaw"} {
		v := vs[name]
		s := func(k string) string { return v[k].(string) }
		h := SwapHTLC{
			Hash: mustHex32(s("hash")), BuyerX: mustHex32(s("buyer_x")), PolicyX: mustHex32(s("policy_x")),
			TSeq: uint32(v["t_seq"].(float64)), SellerProgram: mustHex32(s("seller_program")),
			Asset: mustHex32(s("asset")), Value: uint64(v["value"].(float64)),
		}
		if s("issuer_x") != "" {
			x := mustHex32(s("issuer_x"))
			h.IssuerX = &x
		}
		cur, err := h.Tree()
		if err != nil {
			t.Fatal(err)
		}
		leg, err := h.LegacyTree()
		if err != nil {
			t.Fatal(err)
		}
		assertPair(name, cur, leg)
	}
	for _, name := range []string{"pot_v1", "pot_v1_b"} {
		v := vs[name]
		s := func(k string) string { return v[k].(string) }
		p := FeePot{
			Hash: mustHex32(s("hash")), BuyerX: mustHex32(s("buyer_x")), TSeq: uint32(v["t_seq"].(float64)),
			SellerProgram: mustHex32(s("seller_program")), FeeAsset: mustHex32(s("fee_asset")),
			Value: uint64(v["value"].(float64)),
		}
		cur, err := p.Tree()
		if err != nil {
			t.Fatal(err)
		}
		leg, err := p.LegacyTree()
		if err != nil {
			t.Fatal(err)
		}
		assertPair(name, cur, leg)
	}
}
