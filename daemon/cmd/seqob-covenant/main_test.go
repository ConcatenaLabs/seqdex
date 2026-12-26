package main

import (
	"encoding/hex"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
)

func buildCLI(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "seqob-covenant")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build seqob-covenant: %v\n%s", err, out)
	}
	return bin
}

func TestDeriveAndLegacyDeriveRefundControlBlock(t *testing.T) {
	bin := buildCLI(t)
	var a, b, mx [32]byte
	for i := 0; i < 32; i++ {
		a[i] = byte(i)
		b[i] = byte(32 + i)
		mx[i] = 0x22
	}
	prog := make([]byte, 32)
	for i := range prog {
		prog[i] = 0x11
	}
	ord := covenant.DefaultOrder(a, b, 3, 7, 500_000_000, prog, 400, mx)
	wantCur, err := ord.Derive()
	if err != nil {
		t.Fatal(err)
	}
	wantLeg, err := ord.DeriveLegacy()
	if err != nil {
		t.Fatal(err)
	}

	runDerive := func(extra ...string) map[string]interface{} {
		args := append([]string{
			"derive",
			"-a", hex.EncodeToString(a[:]),
			"-b", hex.EncodeToString(b[:]),
			"-num", "3", "-den", "7", "-minlot", "500000000",
			"-prog", hex.EncodeToString(prog),
			"-expiry", "400",
			"-makerx", hex.EncodeToString(mx[:]),
		}, extra...)
		out, err := exec.Command(bin, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("derive %v: %v\n%s", extra, err, out)
		}
		var m map[string]interface{}
		if err := json.Unmarshal(out, &m); err != nil {
			t.Fatalf("unmarshal %s: %v", out, err)
		}
		return m
	}

	cur := runDerive()
	if cur["scriptpubkey"] != hex.EncodeToString(wantCur.ScriptPubKey) ||
		cur["fill_leaf"] != hex.EncodeToString(wantCur.FillLeaf) ||
		cur["refund_control_block"] != hex.EncodeToString(wantCur.RefundControlBlock(covenant.NUMS)) {
		t.Fatalf("standard derive mismatch: %+v", cur)
	}

	leg := runDerive("-legacy")
	if leg["scriptpubkey"] != hex.EncodeToString(wantLeg.ScriptPubKey) ||
		leg["fill_leaf"] != hex.EncodeToString(wantLeg.FillLeaf) ||
		leg["refund_control_block"] != hex.EncodeToString(wantLeg.RefundControlBlock(covenant.NUMS)) {
		t.Fatalf("legacy derive mismatch: %+v", leg)
	}
	if leg["scriptpubkey"] == cur["scriptpubkey"] || leg["refund_control_block"] == cur["refund_control_block"] {
		t.Fatal("legacy derivation must differ from guarded derivation")
	}

	// Verify simcheck rejects an out-of-range input index k via ReadTx.
	// Minimal valid non-witness tx with 1 input and 1 explicit output.
	rawTx := "02000000" + "00" + "01" +
		strings.Repeat("00", 32) + "00000000" + "00" + "ffffffff" +
		"01" + "01" + strings.Repeat("00", 32) + "0100000000000001f4" + "00" + "00" +
		"00000000"
	simOut, err := exec.Command(bin, "simcheck",
		"-a", hex.EncodeToString(a[:]),
		"-b", hex.EncodeToString(b[:]),
		"-num", "3", "-den", "7", "-minlot", "10",
		"-maker", "5120"+hex.EncodeToString(prog),
		"-expiry", "400",
		"-refund", hex.EncodeToString(covenant.NUMS[:]),
		"-tx", rawTx, "-k", "1", "-locked", "100",
	).CombinedOutput()
	if err != nil {
		t.Fatalf("simcheck: %v\n%s", err, simOut)
	}
	var sr map[string]interface{}
	if err := json.Unmarshal(simOut, &sr); err != nil {
		t.Fatalf("simcheck unmarshal %s: %v", simOut, err)
	}
	if ok, _ := sr["ok"].(bool); ok {
		t.Fatalf("simcheck unexpectedly accepted out-of-range k=1: %+v", sr)
	}
	if errStr, _ := sr["error"].(string); !strings.Contains(errStr, "no input 1") {
		t.Fatalf("simcheck error = %q, want 'no input 1'", errStr)
	}
}
