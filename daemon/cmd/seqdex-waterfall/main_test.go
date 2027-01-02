package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/ioutil"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/pkg/btcfee"
	"github.com/aejkcs50/seqdex/daemon/pkg/btcwaterfall"
)

func exec(input string, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, strings.NewReader(input), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// pass runs a command that must succeed and decodes its output strictly.
func pass(t *testing.T, dst interface{}, input string, args ...string) string {
	t.Helper()
	code, stdout, stderr := exec(input, args...)
	if code != 0 || stderr != "" {
		t.Fatalf("%v: exit %d, %s", args, code, stderr)
	}
	dec := json.NewDecoder(strings.NewReader(stdout))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		t.Fatalf("%v: %v in %s", args, err, stdout)
	}
	return stdout
}

// refuse runs a command that must exit 2 without output and name the cause.
func refuse(t *testing.T, cause, input string, args ...string) {
	t.Helper()
	code, stdout, stderr := exec(input, args...)
	if code != 2 || stdout != "" || !strings.Contains(stderr, cause) {
		t.Fatalf("%v: exit %d, stdout %q, stderr %q, want cause %q", args, code, stdout, stderr, cause)
	}
}

func swap(t *testing.T, s, old, new string) string {
	t.Helper()
	if !strings.Contains(s, old) {
		t.Fatalf("%q not in %s", old, s)
	}
	return strings.Replace(s, old, new, 1)
}

func encode(t *testing.T, v interface{}) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// malformed applies the input rules shared by every JSON command to a valid
// document that starts with the given field.
func malformed(t *testing.T, valid, first string, args ...string) {
	t.Helper()
	key := `{"` + first + `":`
	if !strings.HasPrefix(valid, key) {
		t.Fatalf("%s does not start with %s", valid, key)
	}
	rest := strings.TrimPrefix(valid, "{")
	for _, c := range []struct{ cause, input string }{
		{"unexpected end", ""},
		{"unexpected end", valid[:len(valid)-1]},
		{"after top-level value", valid + "{}"},
		{"after top-level value", valid + " x"},
		{"cannot unmarshal", "[]"},
		{"null", "null"},
		{`unknown field "extra"`, `{"extra":1,` + rest},
		{"unknown field", `{"` + strings.ToUpper(first) + `":` + strings.TrimPrefix(valid, key)},
		{"duplicate field", valid[:len(valid)-1] + "," + rest},
		{"missing field", "{}"},
	} {
		refuse(t, c.cause, c.input, args...)
	}
}

func TestCommands(t *testing.T) {
	for _, c := range []struct {
		code int
		args []string
	}{
		{2, nil}, {2, []string{"mint"}}, {0, []string{"help"}}, {0, []string{"allowance", "-h"}},
		{2, []string{"build-batch", "-bogus"}}, {2, []string{"verify-batch", "extra"}},
		{2, []string{"verify-nullifier", "-in", filepath.Join("testdata", "absent.json")}},
	} {
		if code, stdout, stderr := exec("", c.args...); code != c.code || stdout != "" || stderr == "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", c.args, code, stdout, stderr)
		}
	}
}

func TestAllowance(t *testing.T) {
	for _, c := range []struct {
		paid, bMin string
		want       amount
	}{
		{"5000", "1", 50_000_000}, {"5000", "9999", 5000}, {"10001", "30", 3_333_666},
		{"100000000000", "1", 1_000_000_000_000_000},
	} {
		var got allowanceOutput
		pass(t, &got, "", "allowance", "-paid-sat", c.paid, "-b-min", c.bMin)
		if got.MaxBatchPaid != btcfee.MaxBatchCapSats || got.AllowanceSat != c.want {
			t.Errorf("%+v got %+v", c, got)
		}
	}
	for _, c := range []struct{ paid, bMin, cause string }{
		{"4999", "30", "below minimum"}, {"100000000001", "30", "exceeds payout ceiling"},
		{"5000", "0", "b_min outside"}, {"5000", "10000", "b_min outside"},
		{"5000", "65536", "out of range"}, {"18446744073709551616", "30", "out of range"},
		{"-5000", "30", "unsigned decimal"}, {"5e3", "30", "unsigned decimal"},
		{"5000.0", "30", "unsigned decimal"}, {"05000", "30", "unsigned decimal"},
	} {
		refuse(t, c.cause, "", "allowance", "-paid-sat", c.paid, "-b-min", c.bMin)
	}
	refuse(t, "required", "", "allowance", "-paid-sat", "5000")
	refuse(t, "required", "", "allowance", "-b-min", "30")
	refuse(t, "unexpected argument", "", "allowance", "-paid-sat", "5000", "-b-min", "30", "{}")
}

func spk(id uint32) (s script) {
	s[1] = 0x14
	binary.BigEndian.PutUint32(s[18:], id)
	return s
}

func q64(t *testing.T, s string) (q signedQ64) {
	t.Helper()
	if err := json.Unmarshal([]byte(`"`+s+`"`), &q); err != nil {
		t.Fatal(err)
	}
	return q
}

const minStake = btcfee.MinStakeWeightBTC

func snapshot(t *testing.T) buildInput {
	maker := spk(9)
	return buildInput{
		Height: 700, BMin: 30, PaidSat: 50_000, PrevoutSPK: maker[:],
		// Script 4 is below the stake floor and script 2 is owed one subunit.
		Weights:  []weight{{spk(2), minStake}, {spk(3), 3 * minStake}, {spk(4), minStake - 1}, {spk(1), minStake}},
		Balances: []balance{{spk(2), q64(t, "1")}, {spk(4), q64(t, "-18446744073709551616")}},
	}
}

func TestBuildBatch(t *testing.T) {
	var got buildOutput
	input := encode(t, snapshot(t))
	stdout := pass(t, &got, input, "build-batch")
	want := []payout{{spk(3), 30_000}, {spk(2), 10_000}, {spk(1), 10_000}}
	maker := spk(9)
	recipient, err := btcfee.RecipientSPKHash(maker[:])
	if err != nil {
		t.Fatal(err)
	}
	if got.ReferenceHeight != 700 || got.PaidSat != 50_000 || !reflect.DeepEqual(got.Outputs, want) ||
		got.RecipientSPKHash != recipient || !bytes.Equal(got.OpReturn, append([]byte{0x6a, 0x20}, recipient[:]...)) {
		t.Fatalf("got %s", stdout)
	}
	shuffled := snapshot(t)
	w, b := shuffled.Weights, shuffled.Balances
	w[0], w[3], b[0], b[1] = w[3], w[0], b[1], b[0]
	path := filepath.Join(t.TempDir(), "snapshot.json")
	if err := ioutil.WriteFile(path, []byte(encode(t, shuffled)), 0o600); err != nil {
		t.Fatal(err)
	}
	if again := pass(t, &got, "", "build-batch", "-in", path); again != stdout {
		t.Fatalf("order changed the batch: %s", again)
	}

	malformed(t, input, "height", "build-batch")
	for _, c := range []struct{ old, new, cause string }{
		{`"b_min":30`, `"b_min":0`, "b_min outside"},
		{`"b_min":30`, `"b_min":10000`, "b_min outside"},
		{`"b_min":30`, `"b_min":65536`, "b_min"},
		{`"b_min":30`, `"b_min":30,"fee":1`, `unknown field "fee"`},
		{`"paid_sat":"50000"`, `"paid_sat":4999`, "below minimum"},
		{`"paid_sat":"50000"`, `"paid_sat":"100000000001"`, "exceeds payout ceiling"},
		{`"paid_sat":"50000"`, `"paid_sat":-50000`, "unsigned decimal"},
		{`"height":700`, `"height":-1`, "height"},
		{`"prevout_spk":"0014`, `"prevout_spk":"0015`, "must be P2WPKH"},
		{`"prevout_spk":"0014`, `"prevout_spk":"14`, "must be P2WPKH"},
		{`"prevout_spk":"0014`, `"prevout_spk":"014`, "odd length"},
		{`"weights":[{"spk":"0014`, `"weights":[{"spk":"14`, "got 21 bytes"},
		{`"balance_q64":"1"`, `"balance_q64":"1.5"`, "not a decimal integer"},
		{`"balance_q64":"1"`, `"balance_q64":"-0"`, "not a decimal integer"},
		{`"balance_q64":"1"`, `"balance_q64":"--1"`, "not a decimal integer"},
		{`"balance_q64":"1"`, `"balance_q64":1`, "cannot unmarshal"},
	} {
		refuse(t, c.cause, swap(t, input, c.old, c.new), "build-batch")
	}
	for cause, mutate := range map[string]func(*buildInput){
		"duplicate weight":   func(s *buildInput) { s.Weights[0].SPK = s.Weights[1].SPK },
		"duplicate balance":  func(s *buildInput) { s.Balances[0].SPK = s.Balances[1].SPK },
		"empty eligible set": func(s *buildInput) { s.Weights = s.Weights[2:3] },
	} {
		bad := snapshot(t)
		mutate(&bad)
		refuse(t, cause, encode(t, bad), "build-batch")
	}
	// Among 512 equal stakes the 256 paid scripts get 12,000 sats in excess.
	crowded := snapshot(t)
	crowded.PaidSat, crowded.Balances, crowded.Weights = 512*12_000, []balance{}, nil
	for i := uint32(0); i < 512; i++ {
		crowded.Weights = append(crowded.Weights, weight{spk(i), minStake})
	}
	refuse(t, "reference carry", encode(t, crowded), "build-batch")
}

func positions(ids ...uint32) []stake {
	active := []stake{}
	for _, id := range ids {
		s := spk(id)
		active = append(active, stake{s[:], minStake})
	}
	return active
}

// confirmed wraps payouts from the given maker in confirmation metadata.
func confirmed(height, index, maker uint32, outs ...payout) batch {
	prevout := spk(maker)
	recipient, err := btcfee.RecipientSPKHash(prevout[:])
	if err != nil {
		panic(err)
	}
	b := batch{
		Height: height, TxIndex: index, MerkleDepth: 12, StrippedLen: 250,
		PrevoutSPK: prevout[:], RecipientSPKHash: recipient, MPay: uint32(len(outs)),
	}
	for _, o := range outs {
		s := o.SPK
		b.Vout = append(b.Vout, txOut{s[:], o.Amount})
	}
	b.Vout = append(b.Vout, txOut{btcfee.OpReturnPayload(recipient), 0}, txOut{prevout[:], 1000})
	return b
}

func accept(t *testing.T, input verifyInput, branch string, reference uint32, paid amount) {
	t.Helper()
	var got accepted
	pass(t, &got, encode(t, input), "verify-batch")
	want := accepted{true, branch, reference, input.Batch.RecipientSPKHash, paid}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func reject(t *testing.T, input verifyInput, stage, reason string) {
	t.Helper()
	code, stdout, stderr := exec(encode(t, input), "verify-batch")
	var got rejected
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("%v: exit %d, %s", err, code, stderr)
	}
	if code != 1 || got.Accepted || got.Stage != stage || !strings.Contains(got.Reason, reason) || !strings.Contains(stderr, got.Reason) {
		t.Fatalf("exit %d, got %+v, stderr %q, want %s: %s", code, got, stderr, stage, reason)
	}
}

// The batch printed by build-batch must be the one verify-batch admits.
func TestBuiltBatchVerifies(t *testing.T) {
	s := snapshot(t)
	s.Balances = []balance{}
	var built buildOutput
	pass(t, &built, encode(t, s), "build-batch")
	input := verifyInput{ledger{700, s.BMin, []stakesAt{{700, nil}}, []batch{}}, confirmed(700, 3, 9, built.Outputs...)}
	for _, w := range s.Weights {
		key := w.SPK
		input.Ledger.Stakes[0].Active = append(input.Ledger.Stakes[0].Active, stake{key[:], w.Weight})
	}
	if !bytes.Equal(input.Batch.Vout[input.Batch.MPay].SPK, built.OpReturn) {
		t.Fatal("recipient commitments differ")
	}
	accept(t, input, "a", 700, 50_000)
}

func TestVerifyBatch(t *testing.T) {
	valid := func() verifyInput {
		return verifyInput{
			ledger{10, 30, []stakesAt{{10, positions(1, 2)}}, []batch{}},
			confirmed(10, 1, 8, payout{spk(1), 5000}, payout{spk(2), 5000}),
		}
	}
	accept(t, valid(), "a", 10, 10_000)

	for _, mutate := range []func(*batch){
		func(b *batch) { b.TxIndex = 0 },
		func(b *batch) { b.TxIndex = 1 << 12 },
		func(b *batch) { b.MerkleDepth = 25 },
		func(b *batch) { b.IsCoinbase = true },
		func(b *batch) { b.StrippedLen = 64 },
		func(b *batch) { b.PrevoutSPK[21] ^= 1 },
		func(b *batch) { b.PrevoutSPK = b.PrevoutSPK[:21] },
		func(b *batch) { b.RecipientSPKHash[0] ^= 1 },
		func(b *batch) { b.MPay = 0 },
		func(b *batch) { b.MPay-- },
		func(b *batch) { b.MPay = 4 },
		func(b *batch) { b.Vout[2].SPK[33] ^= 1 },
	} {
		bad := valid()
		mutate(&bad.Batch)
		reject(t, bad, "binding", "")
	}
	for _, c := range []struct {
		reason string
		mutate func(*verifyInput)
	}{
		{"before genesis", func(v *verifyInput) { v.Batch.Height-- }},
		{"payout script", func(v *verifyInput) { v.Batch.Vout[0].SPK[1]++ }},
		{"duplicate payout", func(v *verifyInput) { v.Batch.Vout[1].SPK = v.Batch.Vout[0].SPK }},
		{"outside batch bounds", func(v *verifyInput) { v.Batch.Vout[1].Sats = 4999 }},
		{"outside batch bounds", func(v *verifyInput) { v.Batch.Vout[1].Sats = ^amount(0) }},
		{"do not match", func(v *verifyInput) { v.Batch.Vout[0].Sats += 2 }},
		{"do not match", func(v *verifyInput) { v.Ledger.Stakes[0].Active = positions() }},
		{"out of order", func(v *verifyInput) { v.Ledger.Applied = []batch{v.Batch} }},
	} {
		bad := valid()
		c.mutate(&bad)
		reject(t, bad, "admission", c.reason)
	}

	input := encode(t, valid())
	malformed(t, input, "ledger", "verify-batch")
	for _, c := range []struct{ old, new, cause string }{
		{`"b_min":30`, `"b_min":0`, "b_min outside"},
		{`"b_min":30`, `"b_min":10000`, "b_min outside"},
		{`"b_min":30`, `"b_min":-30`, "b_min"},
		{`"sats":"5000"`, `"sats":-5000`, "unsigned decimal"},
		{`"sats":"5000"`, `"sats":5000,"asset":""`, `vout: [0]: unknown field "asset"`},
		{`"recipient_spk_hash":"`, `"recipient_spk_hash":"00`, "got 33 bytes"},
		{`"m_pay":2,"vout":[{"spk":"00140000000000000000000000000000000000000001"`, `"m_pay":2,"vout":[{"spk":null`, "spk: null"},
		{`"is_coinbase":false,`, ``, `missing field "is_coinbase"`},
		{`"stakes":[{"height":10`, `"stakes":[{"height":10,"active":[]},{"height":10`, "duplicate stakes"},
		{`"stakes":[{"height":10`, `"stakes":[{"height":11`, "no stakes given for height 10"},
		{`"active":[`, `"active":[{"spk":"00140000000000000000000000000000000000000001","weight":"18446744073709551615"},`, "overflows"},
	} {
		refuse(t, c.cause, swap(t, input, c.old, c.new), "verify-batch")
	}
	bad := valid()
	bad.Ledger.Applied = []batch{confirmed(10, 1, 8, payout{spk(2), 5000})}
	refuse(t, "applied batch 0", encode(t, bad), "verify-batch")
}

// A script that left the stake set can be overpaid by at most 10,000 sats,
// counting the deficit from batches already applied.
func TestVerifyBatchDeficit(t *testing.T) {
	input := verifyInput{
		ledger{1, 30, []stakesAt{{1, positions(1)}, {2, positions(2)}}, []batch{}},
		confirmed(2, 1, 20, payout{spk(1), 10_001}),
	}
	reject(t, input, "admission", "sequential carry")
	input.Batch = confirmed(2, 1, 20, payout{spk(1), 10_000})
	accept(t, input, "b", 1, 10_000)
	input.Ledger.Applied = append(input.Ledger.Applied, input.Batch)
	input.Batch = confirmed(2, 2, 20, payout{spk(1), 5000})
	reject(t, input, "admission", "stale snapshot")
	input.Batch = confirmed(2, 2, 21, payout{spk(1), 5000})
	reject(t, input, "admission", "sequential carry")
	input.Batch = confirmed(2, 2, 20, payout{spk(2), 5000})
	accept(t, input, "a", 2, 5000)
}

func siblings(p btcwaterfall.Proof) (list []hash) {
	for _, h := range p {
		list = append(list, h)
	}
	return list
}

func TestVerifyNullifier(t *testing.T) {
	tree := btcwaterfall.NewNullifierTree()
	var input nullifierInput
	// The second insertion splits the upper half left by the first.
	for slot, txid := range []hash{{128}, {192}} {
		old, next := tree.Root(), tree.NextSlot()
		p, err := tree.Insert(uint32(slot), txid)
		if err != nil {
			t.Fatal(err)
		}
		root := hash(tree.Root())
		input = nullifierInput{old, next, p.SlotIdx, p.Lo, p.Hi, txid, siblings(p.ProofSlot), siblings(p.ProofNext), nil}
		for _, claimed := range []*hash{nil, &root} {
			input.NewRoot = claimed
			var got nullifierOutput
			pass(t, &got, encode(t, input), "verify-nullifier")
			if !got.Valid || got.Reason != "" || *got.NewRoot != root || *got.MidRoot == root || got.NextSlot != next+1 {
				t.Fatalf("slot %d got %+v", slot, got)
			}
		}
	}
	text := encode(t, input)
	for _, c := range []struct {
		reason string
		mutate func(*nullifierInput)
	}{
		{"invalid interval proof", func(n *nullifierInput) { n.OldRoot[0] ^= 1 }},
		{"invalid interval proof", func(n *nullifierInput) { n.OldRoot = *n.NewRoot }},
		{"invalid interval proof", func(n *nullifierInput) { n.Lo[1] ^= 1 }},
		{"invalid interval proof", func(n *nullifierInput) { n.SlotIdx = 0 }},
		{"invalid interval proof", func(n *nullifierInput) { n.ProofSlot[0][0] ^= 1 }},
		{"invalid interval proof", func(n *nullifierInput) { n.ProofSlot[23][31] ^= 1 }},
		{"invalid empty slot proof", func(n *nullifierInput) { n.ProofNext[0][0] ^= 1 }},
		{"invalid empty slot proof", func(n *nullifierInput) { n.ProofNext[23][31] ^= 1 }},
		{"invalid empty slot proof", func(n *nullifierInput) { n.NextSlot++ }},
		{"invalid interval slot", func(n *nullifierInput) { n.NextSlot = 0 }},
		{"invalid interval slot", func(n *nullifierInput) { n.NextSlot = btcwaterfall.TreeSize }},
		{"invalid interval slot", func(n *nullifierInput) { n.SlotIdx = n.NextSlot }},
		{"outside open interval", func(n *nullifierInput) { n.TxID = n.Lo }},
		{"outside open interval", func(n *nullifierInput) { n.TxID = n.Hi }},
		{"outside open interval", func(n *nullifierInput) { n.TxID = hash{1} }},
		{"new_root does not match", func(n *nullifierInput) { n.NewRoot[0] ^= 1 }},
	} {
		var bad nullifierInput
		if err := json.Unmarshal([]byte(text), &bad); err != nil {
			t.Fatal(err)
		}
		c.mutate(&bad)
		code, stdout, stderr := exec(encode(t, bad), "verify-nullifier")
		var got nullifierOutput
		if err := json.Unmarshal([]byte(stdout), &got); err != nil {
			t.Fatal(err, stderr)
		}
		if code != 1 || got.Valid || !strings.Contains(got.Reason, c.reason) || got.NewRoot != nil || got.MidRoot != nil || !strings.Contains(stderr, got.Reason) {
			t.Fatalf("exit %d, got %s, want %s", code, stdout, c.reason)
		}
	}

	malformed(t, text, "old_root", "verify-nullifier")
	for _, c := range []struct{ old, new, cause string }{
		{`"old_root":"`, `"old_root":"00`, "got 33 bytes"},
		{`"txid":"c000`, `"txid":"c0`, "got 31 bytes"},
		{`"slot_idx":1`, `"slot_idx":-1`, "slot_idx"},
		{`"slot_idx":1`, `"slot_idx":4294967296`, "slot_idx"},
		{`"proof_slot":[`, `"proof_slot":["` + strings.Repeat("00", 32) + `",`, "proof_slot: got 25 siblings"},
		{`"proof_next":[`, `"proof_next":[null,`, "got 0 bytes"},
	} {
		refuse(t, c.cause, swap(t, text, c.old, c.new), "verify-nullifier")
	}
	input.ProofNext = input.ProofNext[:23]
	refuse(t, "proof_next: got 23 siblings", encode(t, input), "verify-nullifier")
}

func TestNoFloatingPoint(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind == token.FLOAT || x.Kind == token.IMAG {
				t.Errorf("noninteger literal %s", x.Value)
			}
		case *ast.Ident:
			if strings.Contains(strings.ToLower(x.Name), "float") {
				t.Errorf("noninteger identifier %s", x.Name)
			}
		}
		return true
	})
}
