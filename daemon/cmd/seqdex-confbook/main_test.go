package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/ioutil"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"

	"github.com/aejkcs50/seqdex/daemon/pkg/confbook"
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
	if err := decode([]byte(stdout), dst); err != nil {
		t.Fatalf("%v: %v in %s", args, err, stdout)
	}
	return stdout
}

// deny runs a check that must exit 1 and report the reason as its verdict.
func deny(t *testing.T, reason error, input string, args ...string) {
	t.Helper()
	code, stdout, stderr := exec(input, args...)
	var got rejection
	if err := decode([]byte(stdout), &got); err != nil {
		t.Fatalf("%v: exit %d, %v in %q, %s", args, code, err, stdout, stderr)
	}
	if code != 1 || got != (rejection{Reason: reason.Error()}) || !strings.Contains(stderr, reason.Error()) {
		t.Fatalf("%v: exit %d, %+v, stderr %q, want %v", args, code, got, stderr, reason)
	}
}

// refuse runs a command that must exit 2 without output and name the cause.
func refuse(t *testing.T, cause, input string, args ...string) {
	t.Helper()
	code, stdout, stderr := exec(input, args...)
	if code != 2 || stdout != "" || !strings.Contains(stderr, cause) {
		t.Fatalf("%v: exit %d, stdout %q, stderr %q, want cause %q", args, code, stdout, stderr, cause)
	}
}

func replace(t *testing.T, s, old, new string) string {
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

// malformed applies the input rules shared by every command to a valid
// document that starts with the given field.
func malformed(t *testing.T, valid, first string, args ...string) {
	t.Helper()
	key := `{"` + first + `":`
	if !strings.HasPrefix(valid, key) {
		t.Fatalf("%s does not start with %s", valid, key)
	}
	rest := strings.TrimPrefix(valid, "{")
	for _, c := range []struct{ cause, input string }{
		{"invalid JSON", ""},
		{"invalid JSON", valid[:len(valid)-1]},
		{"invalid JSON", valid + "{}"},
		{"invalid JSON", valid + " x"},
		{"got array, want object", "[]"},
		{"null", "null"},
		{"input: unknown field\n", `{"extra":1,` + rest},
		{"unknown field", `{"` + strings.ToUpper(first) + `":` + strings.TrimPrefix(valid, key)},
		{"duplicate field", valid[:len(valid)-1] + "," + rest},
		{"missing field", "{}"},
	} {
		refuse(t, c.cause, c.input, args...)
	}
}

// badAmounts replaces one 64-bit field, given by its valid JSON.
func badAmounts(t *testing.T, valid, name, value string, args ...string) {
	t.Helper()
	old := `"` + name + `":"` + value + `"`
	for _, c := range []struct{ cause, value string }{
		{"decimal strings", value}, {"decimal strings", "1.0"}, {"decimal strings", "1e3"},
		{"null", "null"}, {"decimal strings", "true"},
		{"unsigned decimal", `""`}, {"unsigned decimal", `"0` + value + `"`}, {"unsigned decimal", `"-1"`},
		{"unsigned decimal", `"+1"`}, {"unsigned decimal", `" 1"`}, {"unsigned decimal", `"1.0"`},
		{"unsigned decimal", `"0x10"`}, {"unsigned decimal", `"1_0"`}, {"out of range", `"18446744073709551616"`},
	} {
		refuse(t, c.cause, replace(t, valid, old, `"`+name+`":`+c.value), args...)
	}
}

func scalar(x byte) hash { return hash{31: x} }

// secret fills a scalar so that it cannot occur in output by chance.
func secret(x byte) (h hash) {
	for i := range h {
		h[i] = x + byte(i)
	}
	return h
}

func blinded(t *testing.T, asset hash, value amount, o opening) coin {
	t.Helper()
	c, err := confbook.Commit(confbook.Amount{Asset: confbook.AssetID(asset), Value: uint64(value)}, *o.lib())
	if err != nil {
		t.Fatal(err)
	}
	g, v := point(c.AssetGenerator), point(c.ValueCommitment)
	return coin{Asset: asset, Value: value, AssetGenerator: &g, ValueCommitment: &v}
}

func explicit(asset hash, value amount) coin { return coin{Asset: asset, Value: value} }

func TestCommands(t *testing.T) {
	for _, c := range []struct {
		code int
		args []string
	}{
		{2, nil}, {2, []string{"mint"}}, {0, []string{"help"}}, {0, []string{"--help"}}, {0, []string{"burn-prove", "-h"}},
		{2, []string{"burn-prove", "-bogus"}}, {2, []string{"burn-verify", "extra"}}, {2, []string{"verify-swap", "-in"}},
		{2, []string{"verify-paylock", "-in", filepath.Join(t.TempDir(), "absent.json")}},
	} {
		if code, stdout, stderr := exec("", c.args...); code != c.code || stdout != "" || stderr == "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", c.args, code, stdout, stderr)
		}
	}
}

// endless never ends, so only a bounded read of it returns.
type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}

func TestInputLimit(t *testing.T) {
	const cause = "larger than 16777216 bytes"
	path := filepath.Join(t.TempDir(), "large.json")
	if err := ioutil.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 1<<30); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"burn-prove", "burn-verify", "verify-swap", "verify-paylock"} {
		var stdout, stderr bytes.Buffer
		code := run([]string{command}, endless{}, &stdout, &stderr)
		if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), cause) {
			t.Fatalf("%s: exit %d, stdout %q, stderr %q", command, code, stdout.String(), stderr.String())
		}
		refuse(t, cause, "", command, "-in", path)
	}
	// The limit itself is accepted, and one more byte is not.
	input := encode(t, burn(t, 900, opening{secret(3), secret(60)}))
	input += strings.Repeat(" ", maxInputBytes-len(input))
	pass(t, new(provenBurn), input, "burn-prove")
	refuse(t, cause, input+" ", "burn-prove")
}

// burn-prove and burn-verify

func burn(t *testing.T, v amount, secrets opening) proveInput {
	t.Helper()
	credit := hash{31: 1}
	h0, err := confbook.Generator(confbook.AssetID(credit))
	if err != nil {
		t.Fatal(err)
	}
	c := blinded(t, credit, v, secrets)
	return proveInput{statement{
		Genesis: secret(150), BurnVout: 2, V: v, FeeCredit: credit,
		H0: point(h0), HTilde: *c.AssetGenerator, CVal: *c.ValueCommitment,
	}, secrets}
}

// silent checks that no stream repeats either blinding factor.
func silent(t *testing.T, secrets opening, input string) {
	t.Helper()
	_, stdout, stderr := exec(input, "burn-prove")
	for _, k := range []hash{secrets.S, secrets.R} {
		if strings.Contains(strings.ToLower(stdout+stderr), hex.EncodeToString(k[:])) {
			t.Fatal("blinding factor in output")
		}
	}
}

func TestBurnRoundTrip(t *testing.T) {
	for _, c := range []struct {
		v    amount
		s, r hash
	}{
		{1<<64 - 1, secret(3), secret(60)}, {100, secret(3), secret(3)}, {0, secret(3), secret(60)},
		{100, hash{}, secret(60)}, {100, secret(3), hash{}}, {100, hash{}, hash{}},
	} {
		in := burn(t, c.v, opening{c.s, c.r})
		input := encode(t, in)
		var proved provenBurn
		stdout := pass(t, &proved, input, "burn-prove")
		if proved.Statement != in.Statement || strings.Contains(stdout, "secrets") {
			t.Fatalf("got %s", stdout)
		}
		if c.s != (hash{}) && c.r != (hash{}) {
			silent(t, in.Secrets, input)
		}
		// The output of burn-prove is accepted by burn-verify as it stands.
		var got burnOutput
		if pass(t, &got, stdout, "burn-verify"); got != (burnOutput{true, in.Statement}) {
			t.Fatalf("got %+v", got)
		}
	}
}

// The proof vector of the confbook package, with v above 2^53.
func TestBurnVector(t *testing.T) {
	in := burn(t, 0x0102030405060708, opening{scalar(5), scalar(7)})
	in.Statement.BurnVout = 0x01020304
	for i := range in.Statement.Genesis {
		in.Statement.Genesis[i] = byte(i)
	}
	const raw = "03774ae7f858a9411e5ef4246b70c65aac5649980be5c17891bbec17895da008cb" +
		"efbb38b85be53f4e175888d6c59facb90b4845b38de0f9a8b4cd861aa65a966f" +
		"03f28773c2d975288bc7d1d205c3748651b075fbc6610e58cddeeddf8f19405aa8" +
		"760e2138921192f0213b5776cb811288697dcf68b13c72452d470d9087597f9d"
	input := `{"statement":` + encode(t, in.Statement) + `,"proof":"` + raw + `"}`
	path := filepath.Join(t.TempDir(), "burn.json")
	if err := ioutil.WriteFile(path, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}
	var got burnOutput
	stdout := pass(t, &got, input, "burn-verify")
	if !strings.Contains(stdout, `"v": "72623859790382856"`) {
		t.Fatalf("value is not a decimal string in %s", stdout)
	}
	if fromFile := pass(t, &got, "", "burn-verify", "-in", path); fromFile != stdout {
		t.Fatalf("file gave %s", fromFile)
	}
}

func TestBurnRejections(t *testing.T) {
	in := burn(t, 900, opening{secret(3), secret(60)})
	var valid provenBurn
	pass(t, &valid, encode(t, in), "burn-prove")
	other := burn(t, 900, opening{secret(4), secret(61)}).Statement
	otherCredit, err := confbook.Generator(confbook.AssetID{9})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		want   error
		change func(*provenBurn)
	}{
		"asset response": {confbook.ErrProof, func(b *provenBurn) { b.Proof[64] ^= 1 }},
		"value response": {confbook.ErrProof, func(b *provenBurn) { b.Proof[129] ^= 1 }},
		"asset nonce":    {confbook.ErrProof, func(b *provenBurn) { b.Proof[0] ^= 1 }},
		"value nonce":    {confbook.ErrProof, func(b *provenBurn) { b.Proof[65] ^= 1 }},
		"nonce encoding": {confbook.ErrPoint, func(b *provenBurn) { b.Proof[0] = 4 }},
		"scalar range":   {confbook.ErrScalar, func(b *provenBurn) { copy(b.Proof[33:], bytes.Repeat([]byte{255}, 32)) }},
		"empty proof":    {confbook.ErrProof, func(b *provenBurn) { b.Proof = proof{} }},
		"value":          {confbook.ErrProof, func(b *provenBurn) { b.Statement.V++ }},
		"replay":         {confbook.ErrProof, func(b *provenBurn) { b.Statement.BurnVout++ }},
		"genesis":        {confbook.ErrProof, func(b *provenBurn) { b.Statement.Genesis[0] ^= 1 }},
		"generator":      {confbook.ErrProof, func(b *provenBurn) { b.Statement.HTilde = other.HTilde }},
		"commitment":     {confbook.ErrProof, func(b *provenBurn) { b.Statement.CVal = other.CVal }},
		"no commitment":  {confbook.ErrPoint, func(b *provenBurn) { b.Statement.CVal = point{} }},
		"credit":         {confbook.ErrPoint, func(b *provenBurn) { b.Statement.FeeCredit = hash{9} }},
		"other credit": {confbook.ErrProof, func(b *provenBurn) {
			b.Statement.FeeCredit, b.Statement.H0 = hash{9}, point(otherCredit)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			bad := valid
			c.change(&bad)
			deny(t, c.want, encode(t, bad), "burn-verify")
		})
	}

	// A prover with the wrong witness has bad parameters, not a verdict.
	var overflow hash
	copy(overflow[:], bytes.Repeat([]byte{255}, len(overflow)))
	for _, c := range []struct {
		want    error
		secrets opening
	}{
		{confbook.ErrOpening, opening{secret(4), secret(60)}},
		{confbook.ErrOpening, opening{secret(3), secret(61)}},
		{confbook.ErrScalar, opening{secret(3), overflow}},
	} {
		bad := encode(t, proveInput{in.Statement, c.secrets})
		refuse(t, c.want.Error(), bad, "burn-prove")
		silent(t, c.secrets, bad)
	}
}

func TestBurnInput(t *testing.T) {
	in := burn(t, 900, opening{secret(3), secret(60)})
	prove := encode(t, in)
	var proved provenBurn
	pass(t, &proved, prove, "burn-prove")
	verify := encode(t, proved)
	proofHex := hex.EncodeToString(proved.Proof[:])
	for command, input := range map[string]string{"burn-prove": prove, "burn-verify": verify} {
		malformed(t, input, "statement", command)
		badAmounts(t, input, "v", "900", command)
		credit := `"fee_credit":"` + hex.EncodeToString(in.Statement.FeeCredit[:])
		for _, c := range []struct{ old, new, cause string }{
			{`"burn_vout":2`, `"burn_vout":"2"`, "burn_vout"},
			{`"burn_vout":2`, `"burn_vout":2.0`, "burn_vout"},
			{`"burn_vout":2`, `"burn_vout":-2`, "burn_vout"},
			{`"burn_vout":2`, `"burn_vout":4294967296`, "burn_vout"},
			{`"burn_vout":2`, `"burn_vout":null`, "statement: burn_vout: null"},
			{`"burn_vout":2,`, ``, `statement: missing field "burn_vout"`},
			{`"burn_vout":2`, `"Burn_Vout":2`, "statement: unknown field\n"},
			{`"burn_vout":2`, `"burn_vout":2,"burn_vout":2`, `statement: duplicate field "burn_vout"`},
			{credit, credit + "00", "got 33 bytes"},
			{credit, credit[:len(credit)-2], "got 31 bytes"},
			{credit, credit[:len(credit)-1], "odd length"},
			{credit, credit[:len(credit)-2] + "zz", "invalid byte"},
			{`"h_tilde":"`, `"h_tilde":"00`, "got 34 bytes"},
		} {
			refuse(t, c.cause, replace(t, input, c.old, c.new), command)
		}
	}
	for _, c := range []struct{ new, cause string }{
		{proofHex[2:], "got 129 bytes"}, {proofHex + "00", "got 131 bytes"}, {"", "got 0 bytes"}, {proofHex[1:], "odd length"},
	} {
		refuse(t, c.cause, replace(t, verify, proofHex, c.new), "burn-verify")
	}
	refuse(t, `missing field "secrets"`, `{"statement":`+encode(t, in.Statement)+`}`, "burn-prove")
	refuse(t, `missing field "proof"`, `{"statement":`+encode(t, in.Statement)+`}`, "burn-verify")
	refuse(t, `secrets: missing field "r"`, replace(t, prove, `,"r":"`+hex.EncodeToString(in.Secrets.R[:])+`"`, ""), "burn-prove")
}

// A blinding factor can be misplaced anywhere in the arguments or the input.
// No diagnostic may repeat it, whole or in part.
func TestSecretsNotEchoed(t *testing.T) {
	in := burn(t, 900, opening{secret(3), secret(60)})
	input := encode(t, in)
	key := hex.EncodeToString(in.Secrets.S[:])
	digits := strings.Repeat("7", 64)
	hide := func(cause, token, input string, args ...string) {
		t.Helper()
		refuse(t, cause, input, args...)
		if _, _, stderr := exec(input, args...); strings.Contains(stderr, token[:8]) {
			t.Errorf("%q repeats a secret", stderr)
		}
	}
	hide("unknown command", key, "", key)
	hide("unknown command", key, "", input)
	for _, command := range []string{"burn-prove", "burn-verify", "verify-swap", "verify-paylock"} {
		hide("unexpected argument", key, "", command, input)
		hide("unexpected argument", key, "", command, key)
		hide("invalid flags", key, "", command, "-"+key)
		hide("invalid flags", key, "", command, "--="+key)
		hide("cannot open file", key, "", command, "-in", key)
		hide("cannot open file", key, "", command, "-in", input)
		hide("unknown field", key, `{"`+key+`":1}`, command)
		hide("want object", key, `"`+key+`"`, command)
		hide("invalid JSON", key, key, command)
	}
	s := `"s":"` + key + `"`
	for _, c := range []struct{ cause, token, old, new string }{
		{"secrets: unknown field", key, `"s":`, `"` + key + `":`},
		{"statement: unknown field", key, `"v":`, `"` + key + `":`},
		{"invalid JSON", key, s, `"s":` + key},
		{"cannot unmarshal", digits, s, `"s":` + digits},
		{"got 33 bytes", key, s, `"s":"` + key + `00"`},
		{"odd length", key, s, `"s":"` + key + `0"`},
		{"invalid byte", key, s, `"s":"` + key + `zz"`},
		{"unsigned decimal", key, `"v":"900"`, `"v":"` + key + `"`},
		{"out of range", digits, `"v":"900"`, `"v":"` + digits + `"`},
		{"burn_vout: cannot unmarshal", digits, `"burn_vout":2`, `"burn_vout":` + digits},
	} {
		hide(c.cause, c.token, replace(t, input, c.old, c.new), "burn-prove")
	}
	terms := encode(t, payLockFixture(t))
	hide("unknown leaf", key, replace(t, terms, `"leaf":"claim"`, `"leaf":"`+key+`"`), "verify-paylock")
}

// verify-swap

const swapPrice = 1<<53 + 1

func swapFixture(t *testing.T) swapDocument {
	t.Helper()
	a, b, credit := hash{1}, hash{2}, hash{3}
	maker := payment{Asset: a, Value: swapPrice, Script: script{0x51}}
	taker := payment{Asset: b, Value: 50, Script: script{0x52}, Taker: true}
	d := swapDocument{
		Quote: quote{Genesis: secret(150), FeeCredit: credit, QuoteAsset: a, Maker: maker, Taker: taker},
		Request: swapRequest{V: swapPrice, MakerReceive: 0, TakerReceive: 1, BurnVout: 2, Outputs: []payment{
			maker, taker,
			{Asset: credit, Value: swapPrice, Script: script{0x6a}},
			{Asset: credit, Value: 10, Script: script{0x53}},
			{Asset: a, Value: 0, Script: script{0x6a}, Taker: true},
			{Asset: b, Value: 2},
		}},
	}
	openings := []opening{{secret(1), secret(40)}, {secret(2), secret(41)}, {secret(3), secret(42)}}
	// The maker credit input is confidential and its opening undisclosed.
	d.Request.Inputs = []swapInput{
		{TxID: secret(200), Vout: 0, Coin: blinded(t, a, swapPrice-30, openings[0]), Taker: true, Opening: &openings[0]},
		{TxID: secret(200), Vout: 1, Coin: blinded(t, credit, swapPrice+10, openings[1])},
		{TxID: secret(200), Vout: 2, Coin: blinded(t, a, 30, openings[2]), Taker: true, Opening: &openings[2]},
		{TxID: secret(200), Vout: 3, Coin: explicit(b, 52)},
	}
	return d
}

func TestVerifySwap(t *testing.T) {
	d := swapFixture(t)
	input := encode(t, d)
	var got swapOutput
	stdout := pass(t, &got, input, "verify-swap")
	want := swapOutput{
		Valid: true, Genesis: d.Quote.Genesis,
		MakerReceive: receipt{0, hash{1}, swapPrice}, TakerReceive: receipt{1, hash{2}, 50}, Burn: receipt{2, hash{3}, swapPrice},
		NetworkFees: []receipt{{5, hash{2}, 2}}, TakerInputs: []uint32{0, 2}, UnopenedInputs: []uint32{1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %s", stdout)
	}
	if strings.Count(stdout, `"value": "9007199254740993"`) != 2 || strings.Count(stdout, `"value": "`) != 4 {
		t.Fatalf("values are not decimal strings in %s", stdout)
	}
	for _, in := range d.Request.Inputs {
		if in.Opening != nil && (strings.Contains(stdout, hex.EncodeToString(in.Opening.S[:])) ||
			strings.Contains(stdout, hex.EncodeToString(in.Opening.R[:]))) {
			t.Fatal("blinding factor in output")
		}
	}

	// A taker input can be explicit, and then needs no opening.
	d.Request.Inputs[0].Coin, d.Request.Inputs[0].Opening = explicit(hash{1}, swapPrice-30), nil
	if pass(t, &got, encode(t, d), "verify-swap"); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestSwapRejections(t *testing.T) {
	for name, c := range map[string]struct {
		want   error
		change func(*swapDocument)
	}{
		"overspend":      {confbook.ErrBalance, func(d *swapDocument) { d.Request.Outputs[3].Value++ }},
		"underpay":       {confbook.ErrBalance, func(d *swapDocument) { d.Request.Outputs[3].Value-- }},
		"substitution":   {confbook.ErrBalance, func(d *swapDocument) { d.Request.Outputs[3].Asset = hash{1} }},
		"receive index":  {confbook.ErrOutputs, func(d *swapDocument) { d.Request.MakerReceive = 6 }},
		"burn index":     {confbook.ErrOutputs, func(d *swapDocument) { d.Request.BurnVout = 1<<32 - 1 }},
		"no outputs":     {confbook.ErrOutputs, func(d *swapDocument) { d.Request.Outputs = []payment{} }},
		"second burn":    {confbook.ErrOutputs, func(d *swapDocument) { d.Request.Outputs[4].Value = 1 }},
		"credit as fee":  {confbook.ErrOutputs, func(d *swapDocument) { d.Request.Outputs[5].Asset = hash{3} }},
		"notional":       {confbook.ErrQuote, func(d *swapDocument) { d.Request.V++ }},
		"quote value":    {confbook.ErrQuote, func(d *swapDocument) { d.Quote.Taker.Value++ }},
		"quote script":   {confbook.ErrQuote, func(d *swapDocument) { d.Quote.Maker.Script = script{0x54} }},
		"roles":          {confbook.ErrQuote, func(d *swapDocument) { d.Request.Outputs[1].Taker = false }},
		"quote asset":    {confbook.ErrQuote, func(d *swapDocument) { d.Quote.QuoteAsset = hash{4} }},
		"fee credit":     {confbook.ErrQuote, func(d *swapDocument) { d.Quote.FeeCredit = hash{4} }},
		"no inputs":      {confbook.ErrInputs, func(d *swapDocument) { d.Request.Inputs = []swapInput{} }},
		"reused prevout": {confbook.ErrInputs, func(d *swapDocument) { d.Request.Inputs[2].Vout = 0 }},
		"input policy":   {confbook.ErrSupervised, func(d *swapDocument) { d.Request.Inputs[3].Coin.Supervised = true }},
		"output policy":  {confbook.ErrSupervised, func(d *swapDocument) { d.Request.Outputs[3].Supervised = true }},
		"undisclosed":    {confbook.ErrOpening, func(d *swapDocument) { d.Request.Inputs[0].Opening = nil }},
		"false opening":  {confbook.ErrOpening, func(d *swapDocument) { d.Request.Inputs[0].Opening.R[0] ^= 1 }},
		"false value":    {confbook.ErrOpening, func(d *swapDocument) { d.Request.Inputs[0].Coin.Value++ }},
		"half explicit":  {confbook.ErrPoint, func(d *swapDocument) { d.Request.Inputs[1].Coin.AssetGenerator = nil }},
		"half blinded":   {confbook.ErrPoint, func(d *swapDocument) { d.Request.Inputs[1].Coin.ValueCommitment = nil }},
	} {
		t.Run(name, func(t *testing.T) {
			d := swapFixture(t)
			c.change(&d)
			deny(t, c.want, encode(t, d), "verify-swap")
		})
	}
}

func TestSwapInput(t *testing.T) {
	input := encode(t, swapFixture(t))
	malformed(t, input, "quote", "verify-swap")
	badAmounts(t, input, "value", "9007199254740993", "verify-swap")
	badAmounts(t, input, "v", "9007199254740993", "verify-swap")
	for _, c := range []struct{ old, new, cause string }{
		{`"supervised":false,`, ``, `quote: maker: missing field "supervised"`},
		{`"supervised":false`, `"supervised":null`, "quote: maker: supervised: null"},
		{`"supervised":false`, `"supervised":"false"`, "supervised"},
		{`"script":"51",`, ``, `quote: maker: missing field "script"`},
		{`"script":"51"`, `"script":null`, "quote: maker: script: null"},
		{`"script":"51"`, `"script":"5"`, "odd length"},
		{`"vout":1,`, ``, `request: inputs: [1]: missing field "vout"`},
		{`"taker":true,"opening":{`, `"taker":true,"opening":{"k":1,`, "request: inputs: [0]: opening: unknown field\n"},
		{`"opening":{"s"`, `"opening":{"S"`, "request: inputs: [0]: opening: unknown field\n"},
		{`"burn_vout":2,`, `"burn_vout":2,"burn_vout":2,`, `request: duplicate field "burn_vout"`},
		{`"burn_vout":2,`, ``, `request: missing field "burn_vout"`},
		{`"asset_generator":"`, `"asset_generator":"00`, "got 34 bytes"},
	} {
		refuse(t, c.cause, replace(t, input, c.old, c.new), "verify-swap")
	}
	// Absence is the only way to leave out an opening or a commitment.
	d := swapFixture(t)
	d.Request.Inputs[1].Coin.AssetGenerator = nil
	bad := replace(t, encode(t, d), `"vout":1,"coin":{`, `"vout":1,"coin":{"asset_generator":null,`)
	refuse(t, "request: inputs: [1]: coin: asset_generator: null", bad, "verify-swap")
	bad = replace(t, input, `"taker":false},{"txid"`, `"taker":false,"opening":null},{"txid"`)
	refuse(t, "request: inputs: [1]: opening: null", bad, "verify-swap")
}

// verify-paylock

// MarshalJSON inverts the input mapping, so that fixtures can be encoded.
func (l leaf) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[leaf]string{1: "claim", 2: "refund", 3: "emergency_refund"}[l])
}

func payLockFixture(t *testing.T) payLock {
	t.Helper()
	buyer, _ := btcec.PrivKeyFromBytes([]byte{27})
	seller, _ := btcec.PrivKeyFromBytes([]byte{41})
	asset, credit, feeAsset := hash{3}, hash{4}, hash{5}
	p := payLock{
		FeeMode: string(confbook.PrepaidCredit), LockTxID: secret(200), BtcFeeCredit: credit, PSat: 500,
		LockOpening: opening{scalar(5), scalar(9)}, BuyerSPK: script{0x51}, MakerRefundSPK: script{0x52},
	}
	p.Lock = blinded(t, asset, 20, p.LockOpening)
	copy(p.BuyerKey[:], schnorr.SerializePubKey(buyer.PubKey()))
	copy(p.SellerKey[:], schnorr.SerializePubKey(seller.PubKey()))
	// The blinders balance because 20*(5-2) + (9-4) = 65.
	receiptOpening, carrierOpening := opening{scalar(2), scalar(4)}, opening{scalar(8), scalar(65)}
	for i, ladder := range []*[]ladderEntry{&p.Claim, &p.Refund, &p.EmergencyRefund} {
		key, recipient, escrow := seller, p.MakerRefundSPK, p.MakerRefundSPK
		if i == 0 {
			key, recipient, escrow = buyer, p.BuyerSPK, script{0x6a}
		}
		for j, fee := range []amount{20, swapPrice} {
			e := ladderEntry{
				Leaf: leaf(i + 1), VSize: 200, Digest: scalar(byte(2*i + j + 1)),
				ReceiptOpening: receiptOpening, CarrierOpening: carrierOpening,
				Inputs: []txInput{
					{p.LockTxID, 0, p.Lock}, {p.LockTxID, 1, explicit(credit, 500)}, {secret(90), 3, explicit(feeAsset, swapPrice)},
				},
				Outputs: []txOutput{
					{blinded(t, asset, 20, receiptOpening), recipient, buyer.PubKey().SerializeCompressed()},
					{explicit(credit, 500), escrow, script{0}},
					{blinded(t, asset, 0, carrierOpening), script{0x6a}, script{0}},
				},
			}
			if fee < swapPrice {
				e.Outputs = append(e.Outputs, txOutput{explicit(feeAsset, swapPrice-fee), script{0x53}, script{0}})
			}
			e.Outputs = append(e.Outputs, txOutput{explicit(feeAsset, fee), script{}, script{0}})
			sig, err := schnorr.Sign(key, e.Digest[:])
			if err != nil {
				t.Fatal(err)
			}
			copy(e.Signature[:], sig.Serialize())
			*ladder = append(*ladder, e)
		}
	}
	return p
}

func TestVerifyPayLock(t *testing.T) {
	p := payLockFixture(t)
	var got payLockOutput
	stdout := pass(t, &got, encode(t, p), "verify-paylock")
	steps := []feeStep{{hash{5}, 20, swapPrice - 20, 200}, {hash{5}, swapPrice, 0, 200}}
	want := payLockOutput{
		Valid: true, FeeMode: "PREPAID_CREDIT", LockTxID: p.LockTxID, LockAsset: hash{3}, LockValue: 20,
		BtcFeeCredit: hash{4}, PSat: 500, Claim: steps, Refund: steps, EmergencyRefund: steps,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %s", stdout)
	}
	if strings.Count(stdout, `"fee": "9007199254740993"`) != 3 || strings.Count(stdout, `"vsize": "200"`) != 6 ||
		strings.Count(stdout, `"change": "0"`) != 3 || !strings.Contains(stdout, `"p_sat": "500"`) {
		t.Fatalf("amounts are not decimal strings in %s", stdout)
	}
	if strings.Contains(stdout, "opening") {
		t.Fatal("blinding factor in output")
	}
}

func TestPayLockRejections(t *testing.T) {
	for name, c := range map[string]struct {
		want   error
		change func(*payLock)
	}{
		"fee mode":          {confbook.ErrTerms, func(p *payLock) { p.FeeMode = string(confbook.SeqDrip) }},
		"mode case":         {confbook.ErrTerms, func(p *payLock) { p.FeeMode = "prepaid_credit" }},
		"zero price":        {confbook.ErrTerms, func(p *payLock) { p.PSat = 0 }},
		"explicit lock":     {confbook.ErrTerms, func(p *payLock) { p.Lock = explicit(hash{3}, 20) }},
		"lock opening":      {confbook.ErrOpening, func(p *payLock) { p.LockOpening.R = scalar(10) }},
		"receipt opening":   {confbook.ErrOpening, func(p *payLock) { p.Claim[0].ReceiptOpening.R = scalar(10) }},
		"carrier opening":   {confbook.ErrOpening, func(p *payLock) { p.Refund[1].CarrierOpening.S = scalar(10) }},
		"empty ladder":      {confbook.ErrLadder, func(p *payLock) { p.Refund = []ladderEntry{} }},
		"misplaced ladder":  {confbook.ErrLadder, func(p *payLock) { p.EmergencyRefund = p.Refund }},
		"reordered ladder":  {confbook.ErrFeeOrder, func(p *payLock) { p.Claim[0], p.Claim[1] = p.Claim[1], p.Claim[0] }},
		"repeated step":     {confbook.ErrFeeOrder, func(p *payLock) { p.EmergencyRefund[1] = p.EmergencyRefund[0] }},
		"falling rate":      {confbook.ErrFeeOrder, func(p *payLock) { p.Refund[1].VSize = 1<<64 - 1 }},
		"lock txid":         {confbook.ErrInputs, func(p *payLock) { p.LockTxID[0] ^= 1 }},
		"escrow price":      {confbook.ErrInputs, func(p *payLock) { p.PSat++ }},
		"missing input":     {confbook.ErrInputs, func(p *payLock) { p.Claim[1].Inputs = p.Claim[1].Inputs[:2] }},
		"missing output":    {confbook.ErrOutputs, func(p *payLock) { p.Claim[1].Outputs = p.Claim[1].Outputs[:3] }},
		"receipt script":    {confbook.ErrReblind, func(p *payLock) { p.Claim[0].Outputs[0].Script = script{0x54} }},
		"credit diverted":   {confbook.ErrCredit, func(p *payLock) { p.Claim[0].Outputs[1].Script = script{0x52} }},
		"credit burned":     {confbook.ErrCredit, func(p *payLock) { p.Refund[0].Outputs[1].Script = script{0x6a} }},
		"carrier nonce":     {confbook.ErrCarrier, func(p *payLock) { p.Claim[0].Outputs[2].Nonce = script{} }},
		"change":            {confbook.ErrFee, func(p *payLock) { p.Claim[0].Outputs[3].Coin.Value-- }},
		"zero vsize":        {confbook.ErrFee, func(p *payLock) { p.EmergencyRefund[0].VSize = 0 }},
		"signature":         {confbook.ErrSignature, func(p *payLock) { p.EmergencyRefund[1].Signature[63] ^= 1 }},
		"digest":            {confbook.ErrSignature, func(p *payLock) { p.Claim[0].Digest[0] ^= 1 }},
		"sighash":           {confbook.ErrSignature, func(p *payLock) { p.Claim[0].Sighash = 1 }},
		"exchanged signers": {confbook.ErrSignature, func(p *payLock) { p.BuyerKey, p.SellerKey = p.SellerKey, p.BuyerKey }},
	} {
		t.Run(name, func(t *testing.T) {
			p := payLockFixture(t)
			c.change(&p)
			deny(t, c.want, encode(t, p), "verify-paylock")
		})
	}
}

func TestPayLockInput(t *testing.T) {
	p := payLockFixture(t)
	input := encode(t, p)
	malformed(t, input, "fee_mode", "verify-paylock")
	badAmounts(t, input, "p_sat", "500", "verify-paylock")
	badAmounts(t, input, "vsize", "200", "verify-paylock")
	sig := `"signature":"` + hex.EncodeToString(p.Claim[0].Signature[:])
	for _, c := range []struct{ old, new, cause string }{
		{`"leaf":"claim"`, `"leaf":"Claim"`, "unknown leaf"},
		{`"leaf":"claim"`, `"leaf":1`, "cannot unmarshal"},
		{`"leaf":"claim",`, ``, `claim: [0]: missing field "leaf"`},
		{`"sighash":0`, `"sighash":256`, "sighash"},
		{`"sighash":0`, `"sighash":null`, "claim: [0]: sighash: null"},
		{`"sighash":0,`, ``, `claim: [0]: missing field "sighash"`},
		{`"sighash":0`, `"SigHash":0`, "claim: [0]: unknown field\n"},
		{`"receipt_opening":{`, `"receipt_opening":null,"x":{`, "claim: [0]: receipt_opening: null"},
		{`"nonce":"00"`, `"nonce":"00","nonce":"00"`, `claim: [0]: outputs: [1]: duplicate field "nonce"`},
		{sig, sig + "00", "got 65 bytes"},
		{sig, sig[:len(sig)-2], "got 63 bytes"},
		{`"lock_txid":"`, `"lock_txid":"00`, "got 33 bytes"},
	} {
		refuse(t, c.cause, replace(t, input, c.old, c.new), "verify-paylock")
	}
	for _, name := range []string{"claim", "refund", "emergency_refund"} {
		refuse(t, name+": null", replace(t, input, `"`+name+`":[`, `"`+name+`":null,"x":[`), "verify-paylock")
	}
}

// The shape is checked before any typed decoding. A million empty entries would
// otherwise take hundreds of megabytes of structs from 3 MB of input.
func TestPayLockEntryLimit(t *testing.T) {
	p := payLockFixture(t)
	p.Claim = []ladderEntry{}
	input := encode(t, p)
	many := strings.TrimSuffix(strings.Repeat("{},", 1000000), ",")
	var before, after runtime.MemStats
	for _, c := range []struct{ cause, input string }{
		{`claim: [0]: missing field "leaf"`, `{"claim":[` + many + `]}`},
		{`claim: [0]: missing field "leaf"`, replace(t, input, `"claim":[]`, `"claim":[`+many+`]`)},
	} {
		runtime.ReadMemStats(&before)
		refuse(t, c.cause, c.input, "verify-paylock")
		runtime.ReadMemStats(&after)
		if used := after.TotalAlloc - before.TotalAlloc; used > 64<<20 {
			t.Errorf("allocated %d bytes for %d bytes of input", used, len(c.input))
		}
	}

	// Entries with the right shape are counted. The limit itself is accepted.
	const cause = "claim: [0]: inputs: more than 4096 entries"
	p = payLockFixture(t)
	for len(p.Claim[0].Inputs) < maxEntries {
		p.Claim[0].Inputs = append(p.Claim[0].Inputs, p.Claim[0].Inputs[2])
	}
	deny(t, confbook.ErrInputs, encode(t, p), "verify-paylock")
	p.Claim[0].Inputs = append(p.Claim[0].Inputs, p.Claim[0].Inputs[2])
	refuse(t, cause, encode(t, p), "verify-paylock")
}

func TestNoFloatingPoint(t *testing.T) {
	banned := regexp.MustCompile(`Float(\d|$)|^(float|complex)\d`)
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) != 2 {
		t.Fatalf("files %v, %v", files, err)
	}
	for _, name := range files {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BasicLit:
				if x.Kind == token.FLOAT || x.Kind == token.IMAG {
					t.Errorf("%s: noninteger literal %s", name, x.Value)
				}
			case *ast.Ident:
				if banned.MatchString(x.Name) {
					t.Errorf("%s: noninteger identifier %s", name, x.Name)
				}
			}
			return true
		})
	}
}
