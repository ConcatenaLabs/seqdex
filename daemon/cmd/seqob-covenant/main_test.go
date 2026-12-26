package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"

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

func TestSimCheckIssuanceGuardAndPoolVersionMismatch(t *testing.T) {
	bin := buildCLI(t)
	var a, b [32]byte
	a[0], b[0] = 0x11, 0x22
	makerScript := append([]byte{0x51, 0x20}, bytes.Repeat([]byte{0x33}, 32)...)

	// Build a valid whole-fill raw tx (locked=100, rate=1/1 -> credit=100) with
	// an asset issuance attached to input 0.
	var raw []byte
	raw = binary.LittleEndian.AppendUint32(raw, 2)
	raw = append(raw, 0x00, 0x01)
	raw = append(raw, make([]byte, 32)...)
	raw = binary.LittleEndian.AppendUint32(raw, 0x80000000)
	raw = append(raw, 0x00)
	raw = binary.LittleEndian.AppendUint32(raw, 0xffffffff)
	raw = append(raw, make([]byte, 64)...)
	raw = append(raw, 0x01)
	raw = binary.BigEndian.AppendUint64(raw, 1000)
	raw = append(raw, 0x00, 8)
	raw = append(raw, 0x01, 0x01)
	raw = append(raw, b[:]...)
	raw = append(raw, 0x01)
	raw = binary.BigEndian.AppendUint64(raw, 100)
	raw = append(raw, 0x00, byte(len(makerScript)))
	raw = append(raw, makerScript...)
	raw = binary.LittleEndian.AppendUint32(raw, 0)

	runSimCheck := func(ver string) map[string]interface{} {
		args := []string{
			"simcheck",
			"-a", hex.EncodeToString(a[:]),
			"-b", hex.EncodeToString(b[:]),
			"-num", "1", "-den", "1", "-minlot", "10",
			"-maker", hex.EncodeToString(makerScript),
			"-expiry", "400",
			"-refund", hex.EncodeToString(covenant.NUMS[:]),
			"-tx", hex.EncodeToString(raw), "-k", "0", "-locked", "100",
		}
		if ver != "" {
			args = append(args, "-template-version", ver)
		}
		out, err := exec.Command(bin, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("simcheck %s: %v\n%s", ver, err, out)
		}
		var m map[string]interface{}
		if err := json.Unmarshal(out, &m); err != nil {
			t.Fatalf("unmarshal %s: %v", out, err)
		}
		return m
	}
	if r := runSimCheck(""); r["ok"] != false || !strings.Contains(r["error"].(string), "carries an asset issuance") {
		t.Fatalf("default v3 simcheck accepted issuance input: %+v", r)
	}
	if r := runSimCheck("2"); r["ok"] != true {
		t.Fatalf("legacy v2 simcheck refused issuance input: %+v", r)
	}

	// Pool v1 coins with omitted template_version must fail closed in both
	// poolwithdraw (with template_version 1 hint) and poolfill.
	priv, _ := btcec.NewPrivateKey()
	var mk [32]byte
	copy(mk[:], schnorr.SerializePubKey(priv.PubKey()))
	p1 := covenant.SimPool{
		Base: a, Quote: b, BidNum: 9, BidDen: 10, AskNum: 11, AskDen: 10,
		MinLot: 1000, ReserveBase: 5000, ReserveQuote: 5000, MakerKey: mk, Template: covenant.SimPoolV1,
	}
	spk1, err := p1.Script()
	if err != nil {
		t.Fatal(err)
	}
	poolMap := func(ver int) map[string]interface{} {
		m := map[string]interface{}{
			"base": hex.EncodeToString(a[:]), "quote": hex.EncodeToString(b[:]),
			"bid": []uint64{9, 10}, "ask": []uint64{11, 10},
			"min_lot": 1000, "reserve_base": 5000, "reserve_quote": 5000,
			"maker_key": hex.EncodeToString(mk[:]),
		}
		if ver != 0 {
			m["template_version"] = ver
		}
		return m
	}
	baseCoin := map[string]interface{}{
		"txid": strings.Repeat("aa", 32), "vout": 0,
		"asset": hex.EncodeToString(a[:]), "value": 100000, "script": hex.EncodeToString(spk1),
	}
	quoteCoin := map[string]interface{}{
		"txid": strings.Repeat("bb", 32), "vout": 0,
		"asset": hex.EncodeToString(b[:]), "value": 100000, "script": hex.EncodeToString(spk1),
	}

	runJSON := func(subcmd string, body map[string]interface{}) ([]byte, error) {
		in, _ := json.Marshal(body)
		cmd := exec.Command(bin, subcmd)
		cmd.Stdin = bytes.NewReader(in)
		return cmd.CombinedOutput()
	}

	// poolwithdraw without template_version must refuse v1 script with hint.
	wSpec := map[string]interface{}{
		"pool":       poolMap(0),
		"genesis":    strings.Repeat("01", 32),
		"coins":      []interface{}{baseCoin},
		"outputs":    []interface{}{map[string]interface{}{"asset": hex.EncodeToString(a[:]), "value": 99000, "script": hex.EncodeToString(makerScript)}},
		"maker_priv": hex.EncodeToString(priv.Serialize()),
	}
	if out, err := runJSON("poolwithdraw", wSpec); err == nil || !strings.Contains(string(out), `"template_version": 1`) {
		t.Fatalf("poolwithdraw v1 mismatch: err=%v out=%s", err, out)
	}
	// poolwithdraw WITH template_version: 1 succeeds.
	wSpec["pool"] = poolMap(1)
	if out, err := runJSON("poolwithdraw", wSpec); err != nil {
		t.Fatalf("poolwithdraw v1 explicit: err=%v out=%s", err, out)
	}

	// poolfill without template_version must refuse v1 coin scripts.
	fSpec := map[string]interface{}{
		"pool":       poolMap(0),
		"base_coin":  baseCoin,
		"quote_coin": quoteCoin,
		"sell":       true,
		"base":       10000,
	}
	if out, err := runJSON("poolfill", fSpec); err == nil || !strings.Contains(string(out), "pool's script") {
		t.Fatalf("poolfill v1 mismatch: err=%v out=%s", err, out)
	}
}
