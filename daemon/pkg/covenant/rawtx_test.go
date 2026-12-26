package covenant

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
)

// A multi-order covenant fill round as the Sequentia node serialized it: two
// orders at k = 0 (whole) and k = 1 (in part), and an input issuing a batch
// token with Sequentia's 1-byte uint8 denomination.
func TestReadOutputsReadsAnArcaFillRound(t *testing.T) {
	raw, err := os.ReadFile("testdata/arca_fill_round.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Hex    string `json:"hex"`
		Orders []struct {
			K      uint32    `json:"k"`
			Terms  SpecTerms `json:"terms"`
			Locked uint64    `json:"locked"`
			Filled uint64    `json:"filled"`
		} `json:"orders"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(v.Hex)
	if err != nil {
		t.Fatalf("decode fixture hex: %v", err)
	}
	if len(v.Orders) != 2 {
		t.Fatalf("fixture has %d orders, want 2", len(v.Orders))
	}
	inIssuance, outs, err := ReadTx(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(inIssuance) != 5 || inIssuance[0] || inIssuance[1] || !inIssuance[2] || inIssuance[3] || inIssuance[4] {
		t.Fatalf("input issuances = %v, want [false false true false false]", inIssuance)
	}
	if len(outs) != 11 {
		t.Fatalf("%d outputs, want 11", len(outs))
	}
	if outs[10].Value != 2640 || len(outs[10].Script) != 0 {
		t.Fatalf("the fee output: %+v", outs[10])
	}
	want := []struct{ filled, remainder, credited uint64 }{{400000, 0, 1000000}, {499500, 100500, 999000}}
	for i, o := range v.Orders {
		order, err := o.Terms.Order()
		if err != nil {
			t.Fatal(err)
		}
		c, err := order.CheckFillTx(b, o.K, o.Locked)
		if err != nil {
			t.Fatalf("order at k=%d: %v", o.K, err)
		}
		if c.Filled != o.Filled || c.Filled != want[i].filled || c.Remainder != want[i].remainder || c.Credited != want[i].credited ||
			c.CreditIndex != 2*o.K || c.RemainderIndex != 2*o.K+1 {
			t.Fatalf("order at k=%d: %+v", o.K, c)
		}
	}
	// CheckFillTx must refuse an input that carries an issuance (here input 2)
	// and an out-of-range input index.
	ord0, err := v.Orders[0].Terms.Order()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ord0.CheckFillTx(b, 2, 400000); err == nil || !strings.Contains(err.Error(), "carries an asset issuance") {
		t.Fatalf("CheckFillTx on issuance input 2: got %v, want asset issuance refusal", err)
	}
	if _, err := ord0.CheckFillTx(b, 5, 400000); err == nil || !strings.Contains(err.Error(), "no input 5") {
		t.Fatalf("CheckFillTx on out-of-range input 5: got %v, want out-of-range refusal", err)
	}
	// Signed 64-bit bounds and input index overflow checks.
	if _, err := ord0.CheckFill(outs, MaxInputIndex+1, 400000); err == nil || !strings.Contains(err.Error(), "overflows output slot") {
		t.Fatalf("CheckFill with overflowing k: got %v", err)
	}
	if _, err := ord0.PlanFill(400000, 400000, MaxInputIndex+1); err == nil || !strings.Contains(err.Error(), "overflows output slot") {
		t.Fatalf("PlanFill with overflowing k: got %v", err)
	}
	if _, err := ord0.CheckFill(outs, 0, uint64(math.MaxInt64)+1); err == nil || !strings.Contains(err.Error(), "signed 64-bit") {
		t.Fatalf("CheckFill with locked > MaxInt64: got %v", err)
	}
	// A round cut short before its lock time is refused, not misread.
	for _, cut := range []int{3, 90, 200, 600} {
		if _, err := ReadOutputs(b[:cut]); err == nil || !strings.Contains(err.Error(), "truncated") && !strings.Contains(err.Error(), "exceeds") && !strings.Contains(err.Error(), "prefix") {
			t.Fatalf("cut at %d: %v", cut, err)
		}
	}
}

// Sequentia serializes CAssetIssuance::nDenomination as a fixed 1-byte uint8
// (not a CompactSize varint). Values 0xfd..0xff must consume exactly one byte.
func TestReadTxDenominationFixedUint8(t *testing.T) {
	buildRaw := func(flag byte, amtNull, tokNull bool, denom byte) []byte {
		var b []byte
		b = binary.LittleEndian.AppendUint32(b, 2) // version
		b = append(b, flag)                        // Elements witness flag
		b = append(b, 1)                           // 1 input
		b = append(b, make([]byte, 32)...)         // prevout hash
		b = binary.LittleEndian.AppendUint32(b, 0x80000000)
		b = append(b, 0) // scriptSig len 0
		b = binary.LittleEndian.AppendUint32(b, 0xffffffff)
		b = append(b, make([]byte, 64)...) // blinding nonce + entropy
		if amtNull {
			b = append(b, 0x00)
		} else {
			b = append(b, 0x01)
			b = binary.BigEndian.AppendUint64(b, 1000)
		}
		if tokNull {
			b = append(b, 0x00)
		} else {
			b = append(b, 0x01)
			b = binary.BigEndian.AppendUint64(b, 1)
		}
		b = append(b, denom) // fixed 1-byte uint8 denomination
		// 1 explicit output
		b = append(b, 1)
		b = append(b, 0x01)
		b = append(b, make([]byte, 32)...) // asset
		b = append(b, 0x01)
		b = binary.BigEndian.AppendUint64(b, 777) // value
		b = append(b, 0x00)                       // null nonce
		b = append(b, 0x00)                       // empty script (fee)
		b = binary.LittleEndian.AppendUint32(b, 0)
		return b
	}
	for _, denom := range []byte{0x00, 0x08, 0xfc, 0xfd, 0xfe, 0xff} {
		inIss, outs, err := ReadTx(buildRaw(0, false, true, denom))
		if err != nil {
			t.Fatalf("denom 0x%02x: ReadTx failed: %v", denom, err)
		}
		if len(inIss) != 1 || !inIss[0] {
			t.Fatalf("denom 0x%02x: inIss = %v, want [true]", denom, inIss)
		}
		if len(outs) != 1 || !outs[0].ValueExplicit || outs[0].Value != 777 {
			t.Fatalf("denom 0x%02x: outs = %+v, want single explicit 777", denom, outs)
		}
	}
	if _, _, err := ReadTx(buildRaw(0x02, false, true, 8)); err == nil || !strings.Contains(err.Error(), "witness flag") {
		t.Fatalf("invalid witness flag: got %v", err)
	}
	if _, _, err := ReadTx(buildRaw(0x00, true, true, 8)); err == nil || !strings.Contains(err.Error(), "superfluous null issuance") {
		t.Fatalf("superfluous null issuance: got %v", err)
	}
	// Output with a null value prefix (0x00) must be rejected, matching CTxOut::Unserialize.
	nullOut := buildRaw(0x00, false, true, 8)
	// Replace the output's explicit value (0x01 + 8 bytes) with 0x00 (null).
	valPos := len(nullOut) - 4 - 1 - 1 - 9 // before locktime(4), script(1), nonce(1), value(9)
	nullOut = append(append(append([]byte(nil), nullOut[:valPos]...), 0x00), nullOut[valPos+9:]...)
	if _, _, err := ReadTx(nullOut); err == nil || !strings.Contains(err.Error(), "null value") {
		t.Fatalf("null output value: got %v", err)
	}
}

func TestReadTxFlagsConfidentialIssuanceAndStrictWire(t *testing.T) {
	makeTx := func(flag byte, voutIndex uint32, issAmt, issTok []byte, denom byte, witnessTail []byte) []byte {
		var b []byte
		b = binary.LittleEndian.AppendUint32(b, 2)
		b = append(b, flag)
		b = append(b, 1) // 1 input
		b = append(b, make([]byte, 32)...)
		b = binary.LittleEndian.AppendUint32(b, voutIndex)
		b = append(b, 0) // scriptSig len 0
		b = binary.LittleEndian.AppendUint32(b, 0xffffffff)
		if voutIndex != 0xffffffff && voutIndex&(1<<31) != 0 {
			b = append(b, make([]byte, 64)...) // blinding nonce + entropy
			b = append(b, issAmt...)
			b = append(b, issTok...)
			b = append(b, denom)
		}
		b = append(b, 1) // 1 output
		b = append(b, 0x01)
		b = append(b, make([]byte, 32)...)
		b = append(b, 0x01)
		b = binary.BigEndian.AppendUint64(b, 500)
		b = append(b, 0x00) // null nonce
		b = append(b, 0x00) // empty script
		b = binary.LittleEndian.AppendUint32(b, 0)
		b = append(b, witnessTail...)
		return b
	}
	explicitVal := func(v uint64) []byte {
		out := []byte{0x01}
		return binary.BigEndian.AppendUint64(out, v)
	}
	confVal := func(prefix byte) []byte {
		out := make([]byte, 33)
		out[0] = prefix
		out[32] = 0x42
		return out
	}

	// OUTPOINT_PEGIN_FLAG (0x40000000) alone has no issuance record.
	if inIss, outs, err := ReadTx(makeTx(0, 0x40000000, nil, nil, 0, nil)); err != nil || len(inIss) != 1 || inIss[0] || len(outs) != 1 || outs[0].Value != 500 {
		t.Fatalf("pegin flag only: inIss=%v outs=%+v err=%v", inIss, outs, err)
	}
	// Combined OUTPOINT_PEGIN_FLAG | OUTPOINT_ISSUANCE_FLAG (0xc0000000) has issuance.
	if inIss, outs, err := ReadTx(makeTx(0, 0xc0000000, explicitVal(100), []byte{0x00}, 8, nil)); err != nil || len(inIss) != 1 || !inIss[0] || len(outs) != 1 || outs[0].Value != 500 {
		t.Fatalf("pegin+issuance flags: inIss=%v outs=%+v err=%v", inIss, outs, err)
	}
	// Coinbase sentinel (0xffffffff) has bit 31 set but carries no issuance record.
	if inIss, outs, err := ReadTx(makeTx(0, 0xffffffff, nil, nil, 0, nil)); err != nil || len(inIss) != 1 || inIss[0] || len(outs) != 1 || outs[0].Value != 500 {
		t.Fatalf("coinbase 0xffffffff: inIss=%v outs=%+v err=%v", inIss, outs, err)
	}
	// Confidential (0x08 / 0x09 33-byte) issuance nAmount and nInflationKeys.
	if inIss, outs, err := ReadTx(makeTx(0, 0x80000000, confVal(0x08), confVal(0x09), 0xff, nil)); err != nil || len(inIss) != 1 || !inIss[0] || len(outs) != 1 || outs[0].Value != 500 {
		t.Fatalf("confidential issuance 0x08/0x09: inIss=%v outs=%+v err=%v", inIss, outs, err)
	}

	// Witness section strictness.
	// flag=0 with trailing bytes rejected.
	if _, _, err := ReadTx(makeTx(0, 0, nil, nil, 0, []byte{0x00})); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Fatalf("flag=0 trailing bytes: got %v", err)
	}
	// flag=1 with valid non-empty scriptWitness (in: 0, 0, stack=[1 byte], 0; out: 0, 0) accepted.
	validWit := []byte{0x00, 0x00, 0x01, 0x01, 0xaa, 0x00, 0x00, 0x00}
	if _, outs, err := ReadTx(makeTx(1, 0, nil, nil, 0, validWit)); err != nil || len(outs) != 1 || outs[0].Value != 500 {
		t.Fatalf("valid witness tx: outs=%+v err=%v", outs, err)
	}
	// flag=1 with all-empty witness (superfluous witness record) rejected.
	emptyWit := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	if _, _, err := ReadTx(makeTx(1, 0, nil, nil, 0, emptyWit)); err == nil || !strings.Contains(err.Error(), "superfluous witness") {
		t.Fatalf("superfluous empty witness: got %v", err)
	}
	// flag=1 with truncated witness rejected.
	if _, _, err := ReadTx(makeTx(1, 0, nil, nil, 0, validWit[:len(validWit)-1])); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("truncated witness: got %v", err)
	}
	// flag=1 with trailing bytes after witness rejected.
	if _, _, err := ReadTx(makeTx(1, 0, nil, nil, 0, append(append([]byte(nil), validWit...), 0x00))); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Fatalf("trailing witness bytes: got %v", err)
	}

	// Non-canonical CompactSize encodings and > MAX_SIZE rejected.
	for _, tc := range []struct {
		name string
		raw  []byte
		want string
	}{
		{"0xfd for 1", []byte{2, 0, 0, 0, 0, 0xfd, 0x01, 0x00}, "non-canonical CompactSize"},
		{"0xfe for 0xffff", []byte{2, 0, 0, 0, 0, 0xfe, 0xff, 0xff, 0x00, 0x00}, "non-canonical CompactSize"},
		{"0xff for 0xffffffff", []byte{2, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00}, "non-canonical CompactSize"},
		{"exceeds MAX_SIZE", []byte{2, 0, 0, 0, 0, 0xfe, 0x01, 0x00, 0x00, 0x02}, "exceeds max size"},
	} {
		if _, _, err := ReadTx(tc.raw); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: got %v, want %q", tc.name, err, tc.want)
		}
	}
}

// ReadOutputs reads what OutputsOf reads for a transaction go-elements builds.
func TestReadOutputsAgreesWithGoElements(t *testing.T) {
	tx, _, err := BuildFillTx(twoTakes(t))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := tx.Serialize()
	got, err := ReadOutputs(b)
	if err != nil {
		t.Fatal(err)
	}
	want := OutputsOf(tx)
	if len(got) != len(want) {
		t.Fatalf("%d outputs, want %d", len(got), len(want))
	}
	for i := range got {
		if got[i].Asset != want[i].Asset || got[i].Value != want[i].Value || hex.EncodeToString(got[i].Script) != hex.EncodeToString(want[i].Script) ||
			got[i].AssetExplicit != want[i].AssetExplicit || got[i].ValueExplicit != want[i].ValueExplicit {
			t.Fatalf("output %d: %+v, want %+v", i, got[i], want[i])
		}
	}
}
