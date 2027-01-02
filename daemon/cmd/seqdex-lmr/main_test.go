package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/ioutil"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/pkg/lmrv2"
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

func parseHash(t *testing.T, s string) (h hash) {
	t.Helper()
	if err := json.Unmarshal([]byte(`"`+s+`"`), &h); err != nil {
		t.Fatal(err)
	}
	return h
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
		{2, nil}, {2, []string{"mint"}}, {0, []string{"help"}}, {0, []string{"cap", "-h"}},
		{2, []string{"cap", "-bogus"}}, {2, []string{"merkle", "extra"}},
		{2, []string{"score", "-in", filepath.Join("testdata", "absent.json")}},
	} {
		if code, stdout, stderr := exec("", c.args...); code != c.code || stdout != "" || stderr == "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", c.args, code, stdout, stderr)
		}
	}
}

func TestCap(t *testing.T) {
	const input = `{"genesis":100,"cliff":43200,"total":"10000000000000001","epoch":3,"cum_released":0,"remaining":"10000000000000001"}`
	want := capOutput{
		// floor(3T/1800) - floor(2T/1800) with T = 10^16 + 1.
		Baseline: "5555555555555", RateCap: "11111111111110", Cap: "16666666666666", AwardLimit: "11111111111110",
		ClaimStart: "47620", Stage2End: "566020", EMax: "346832",
	}
	var got capOutput
	fromJSON := pass(t, &got, input, "cap")
	if got != want {
		t.Fatalf("got %+v", got)
	}
	flags := []string{"cap", "-genesis", "100", "-cliff", "43200", "-total", "10000000000000001",
		"-epoch", "3", "-cum-released", "0", "-remaining", "10000000000000001"}
	if fromFlags := pass(t, &got, "", flags...); fromFlags != fromJSON {
		t.Fatalf("flags gave %s", fromFlags)
	}
	path := filepath.Join(t.TempDir(), "cap.json")
	if err := ioutil.WriteFile(path, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}
	if fromFile := pass(t, &got, "", "cap", "-in", path); fromFile != fromJSON {
		t.Fatalf("file gave %s", fromFile)
	}
	refuse(t, "cannot be combined", "", append(flags, "-in", path)...)
	refuse(t, "all six", "", flags[:11]...)
	for _, bad := range []string{"-1", "+1", "01", "1.5", "0x10", "1_0", "", "18446744073709551616"} {
		refuse(t, "total", "", "cap", "-total", bad)
	}
	refuse(t, "epoch", "", "cap", "-epoch", "4294967296")

	malformed(t, input, "genesis", "cap")
	for _, c := range []struct{ old, new, cause string }{
		{`"epoch":3`, `"epoch":0`, "outside"},
		{`"epoch":3`, `"epoch":346833`, "outside"},
		{`"epoch":3`, `"epoch":-3`, "epoch"},
		{`"epoch":3`, `"epoch":3.0`, "epoch"},
		{`"epoch":3`, `"epoch":4294967296`, "epoch"},
		{`"cum_released":0`, `"cum_released":1`, "must equal total"},
		{`"cum_released":0`, `"cum_released":-1`, "unsigned decimal"},
		{`"cum_released":0`, `"cum_released":1e3`, "unsigned decimal"},
		{`"cum_released":0`, `"cum_released":null`, "unsigned decimal"},
		{`"cum_released":0`, `"cum_released":18446744073709551616`, "out of range"},
		{`"cliff":43200,`, ``, `missing field "cliff"`},
		{`"cliff":43200`, `"cliff":null`, "cliff: null"},
	} {
		refuse(t, c.cause, swap(t, input, c.old, c.new), "cap")
	}
	// 2 + (2^64 - 1) wraps around to the total.
	refuse(t, "must equal total", `{"genesis":0,"cliff":0,"total":1,"epoch":1,"cum_released":2,"remaining":"18446744073709551615"}`, "cap")
}

const (
	makerA = "07c81dc2cd0ff38cc15e688ccca3d8b8766f4d2fb01cf5747ddd3b9a6ebd8b69"
	makerB = "53fd1af2ef9cd4fe2b96ed6bd67a97d8830984bd0769be74209387bf7c9cf5d2"
	// Given out of maker order, with the two amount encodings.
	merkleJSON = `{"epoch":3,"awards":[{"maker":"` + makerB + `","amount":7},{"maker":"` + makerA + `","amount":"5000"}]}`
)

func TestMerkle(t *testing.T) {
	var plain merkleOutput
	pass(t, &plain, merkleJSON, "merkle")
	// Leaf hashes from the lmrv2 vault vectors.
	want := []leaf{
		{0, award{parseHash(t, makerA), 5000}, parseHash(t, "9cf1f3a9df88f5320152ef6e4f4e4b239d80f48649f1ddc5eb26d255454326e2")},
		{1, award{parseHash(t, makerB), 7}, parseHash(t, "e6dd816953fcb40ddd68a062904012894258fbc8b7a63024b9301ee8dc6b2ffb")},
	}
	if plain.Epoch != 3 || plain.Depth != 16 || !reflect.DeepEqual(plain.Leaves, want) || plain.Proof != nil || plain.Verified {
		t.Fatalf("got %+v", plain)
	}
	// Fold by hand, with empty subtrees to the right of the first pair.
	root := lmrv2.NodeHash(lmrv2.Hash(want[0].Hash), lmrv2.Hash(want[1].Hash))
	empty := lmrv2.NodeHash(lmrv2.Hash{}, lmrv2.Hash{})
	for i := 1; i < 16; i++ {
		root, empty = lmrv2.NodeHash(root, empty), lmrv2.NodeHash(empty, empty)
	}
	if plain.Root != hash(root) {
		t.Fatalf("root %x, want %x", plain.Root, root)
	}

	malformed(t, merkleJSON, "epoch", "merkle")
	refuse(t, "proof index 2", merkleJSON, "merkle", "-proof-index", "2")
	for _, bad := range []string{"-1", "+1", "01", "010", "0x1", "0b1", "1_0", "1.0", "", "18446744073709551616"} {
		refuse(t, "proof-index", merkleJSON, "merkle", "-proof-index", bad)
	}
	for _, c := range []struct{ old, new, cause string }{
		{`"epoch":3`, `"epoch":0`, "invalid vault"},
		{makerA, makerB, "duplicate maker"},
		{makerA, makerA[2:], "got 31 bytes"},
		{makerA, makerA + "00", "got 33 bytes"},
		{makerA, makerA[1:], "odd length"},
		{makerA, "zz" + makerA[2:], "invalid byte"},
		{`"amount":7`, `"amount":0`, "invalid award"},
		{`"amount":7`, `"amount":-7`, "unsigned decimal"},
		{`"amount":7`, `"amount":"18446744073709551616"`, "out of range"},
		{`"amount":7`, `"amount":7,"index":1`, `awards: [0]: unknown field "index"`},
		{`,"amount":7`, ``, `awards: [0]: missing field "amount"`},
	} {
		refuse(t, c.cause, swap(t, merkleJSON, c.old, c.new), "merkle")
	}
}

// Eleven leaves tell decimal 10 from octal 8, and indices are strings in every
// output while verify-proof takes both integer encodings.
func TestIndexEncoding(t *testing.T) {
	input := merkleInput{Epoch: 3}
	for i := 1; i <= 11; i++ {
		input.Awards = append(input.Awards, award{parseHash(t, key(i)), amount(i)})
	}
	var m merkleOutput
	stdout := pass(t, &m, encode(t, input), "merkle", "-proof-index", "10")
	if m.Proof.Index != 10 || *m.Award != input.Awards[10] {
		t.Fatalf("got %s", stdout)
	}
	// Once in the last leaf and once in the proof.
	if strings.Count(stdout, `"index": "10"`) != 2 || strings.Count(stdout, `"index": "`) != 12 {
		t.Fatalf("indices are not decimal strings in %s", stdout)
	}
	refuse(t, "proof-index", encode(t, input), "merkle", "-proof-index", "010")

	quoted := encode(t, verifyInput{m.Root, m.Epoch, *m.Award, *m.Proof})
	for _, in := range []string{quoted, swap(t, quoted, `"index":"10"`, `"index":10`)} {
		var v verifyOutput
		if stdout := pass(t, &v, in, "verify-proof"); !v.Valid || !strings.Contains(stdout, `"index": "10"`) {
			t.Fatalf("got %s", stdout)
		}
	}
	refuse(t, "unsigned decimal", swap(t, quoted, `"index":"10"`, `"index":"010"`), "verify-proof")
}

func verdict(t *testing.T, input string) bool {
	t.Helper()
	code, stdout, stderr := exec(input, "verify-proof")
	var v verifyOutput
	if err := json.Unmarshal([]byte(stdout), &v); err != nil {
		t.Fatalf("%v: exit %d, %s", err, code, stderr)
	}
	if v.Valid != (code == 0) || !v.Valid && (code != 1 || stderr == "") {
		t.Fatalf("verdict %+v with exit %d, %q", v, code, stderr)
	}
	return v.Valid
}

func TestVerifyProof(t *testing.T) {
	for index := 0; index < 2; index++ {
		var m merkleOutput
		pass(t, &m, merkleJSON, "merkle", "-proof-index", fmt.Sprint(index))
		if !m.Verified || *m.Award != m.Leaves[index].award || m.Proof.Index != amount(index) || len(m.Proof.Siblings) != 16 {
			t.Fatalf("got %+v", m)
		}
		valid := func() verifyInput {
			p := *m.Proof
			p.Siblings = append([]hash(nil), p.Siblings...)
			return verifyInput{m.Root, m.Epoch, *m.Award, p}
		}
		input := encode(t, valid())
		if !verdict(t, input) {
			t.Fatal("rejected valid proof")
		}
		for i, tamper := range []func(*verifyInput){
			func(v *verifyInput) { v.Root[0] ^= 1 },
			func(v *verifyInput) { v.Epoch++ },
			func(v *verifyInput) { v.Epoch = 0 },
			func(v *verifyInput) { v.Award.Amount++ },
			func(v *verifyInput) { v.Award.Amount = 0 },
			func(v *verifyInput) { v.Award.Maker[31] ^= 1 },
			func(v *verifyInput) { v.Proof.Index ^= 1 },
			func(v *verifyInput) { v.Proof.Index += 1 << 16 },
			func(v *verifyInput) { v.Proof.Siblings[0][0] ^= 1 },
			func(v *verifyInput) { v.Proof.Siblings[15][31] ^= 1 },
			func(v *verifyInput) { v.Proof.Depth, v.Proof.Siblings = 17, append(v.Proof.Siblings, hash{}) },
		} {
			bad := valid()
			tamper(&bad)
			if verdict(t, encode(t, bad)) {
				t.Fatalf("accepted tampering %d", i)
			}
		}
		malformed(t, input, "root", "verify-proof")
		for _, c := range []struct {
			cause  string
			mutate func(*verifyInput)
		}{
			{"got 15 siblings", func(v *verifyInput) { v.Proof.Siblings = v.Proof.Siblings[1:] }},
			{"got 17 siblings", func(v *verifyInput) { v.Proof.Siblings = append(v.Proof.Siblings, hash{}) }},
			{"depth 15", func(v *verifyInput) { v.Proof.Depth = 15 }},
			{"depth 49", func(v *verifyInput) { v.Proof.Depth = 49 }},
		} {
			bad := valid()
			c.mutate(&bad)
			refuse(t, c.cause, encode(t, bad), "verify-proof")
		}
	}

	// The documented claim has index 5 in an otherwise empty tree.
	v := verifyInput{
		Root: parseHash(t, "0cac11398873eab0b99b61741d090041438ac7ecee90b8f06a7f4c6d6d3962cb"), Epoch: 3,
		Award: award{parseHash(t, "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"), 5000},
		Proof: proof{Depth: 16, Index: 5},
	}
	var empty lmrv2.Hash
	for i := 0; i < 16; i++ {
		v.Proof.Siblings = append(v.Proof.Siblings, hash(empty))
		empty = lmrv2.NodeHash(empty, empty)
	}
	if !verdict(t, encode(t, v)) {
		t.Fatal("rejected documented claim")
	}
}

const configJSON = `{"genesis":0,"cliff":0,"total":1800000,"min_fee_bps":100,"drip_threshold":0,` +
	`"usdt_decimals":0,"usdc_decimals":0,"btc_seed_q64":"18446744073709551616","seq_seed_q64":"18446744073709551616",` +
	`"alpha_num":4,"alpha_den":5}`

func key(n int) string { return fmt.Sprintf("%064x", n) }

func marketJSON(pair string) string {
	assets := strings.Split(pair, "/")
	return fmt.Sprintf(`{"base":%q,"quote":%q}`, assets[0], assets[1])
}

func order(pair string, maker int, bid bool, balance int) string {
	return fmt.Sprintf(`{"market":%s,"maker":%q,"venue":"order","created":0,"expiry":100000,"balance":%d,`+
		`"min_lot":1,"fee_bps":100,"bid":%t,"rate":{"num":1,"den":1}}`, marketJSON(pair), key(maker), balance, bid)
}

func trade(pair string, maker int) string {
	return fmt.Sprintf(`{"market":%s,"maker":%q,"venue":"order","base_atoms":100000,"quote_atoms":"100000",`+
		`"bid":false,"fee_bps":100,"drip":1000,"non_self":false,"created":0}`, marketJSON(pair), key(maker))
}

func blockJSON(height int, fills, resting []string) string {
	return fmt.Sprintf(`{"height":%d,"mtp":0,"fills":[%s],"resting":[%s]}`, height, strings.Join(fills, ","), strings.Join(resting, ","))
}

func epochJSON(epoch int, boot string, blocks ...string) string {
	return fmt.Sprintf(`{"epoch":%d,"cum_released":0,"remaining":1800000,"bootstrap":[%s],"blocks":[%s]}`, epoch, boot, strings.Join(blocks, ","))
}

func scoreJSON(epochs ...string) string {
	return fmt.Sprintf(`{"config":%s,"warmup":[],"epochs":[%s]}`, configJSON, strings.Join(epochs, ","))
}

// bootstrapJSON scores two makers by depth alone, in the ratio 2:1.
func bootstrapJSON(pair string) string {
	book := []string{order(pair, 8, true, 1), order(pair, 8, false, 1), order(pair, 4, true, 2), order(pair, 4, false, 2)}
	return scoreJSON(epochJSON(1, `{"market":{"base":"SEQ","quote":"USDT"},"amount":1000}`, blockJSON(1, nil, book)))
}

func TestScoreBootstrap(t *testing.T) {
	var got scoreOutput
	input := bootstrapJSON("SEQ/USDT")
	stdout := pass(t, &got, input, "score")
	want := []award{{parseHash(t, key(4)), 666}, {parseHash(t, key(8)), 333}}
	if got.Epoch != 1 || got.Limit != 1000 || got.Total != 999 || got.Ineligible != 0 || !reflect.DeepEqual(got.Awards, want) {
		t.Fatalf("got %s", stdout)
	}
	if got.Benchmarks.Award.n.String() != "18446744073709551616" || len(got.Benchmarks.Fee) != 4 {
		t.Fatalf("benchmarks %+v", got.Benchmarks)
	}
	// The reported commitment is the one merkle derives from the awards.
	var m merkleOutput
	pass(t, &m, encode(t, merkleInput{got.Epoch, got.Awards}), "merkle")
	if m.Depth != got.Depth || m.Root != got.Root {
		t.Fatalf("score root %x, merkle root %x", got.Root, m.Root)
	}

	malformed(t, input, "config", "score")
	for _, c := range []struct{ old, new, cause string }{
		{`"venue":"order"`, `"venue":"auction"`, "unknown venue"},
		{`"bid":true`, `"bid":true,"note":""`, `resting: [0]: unknown field "note"`},
		{`"bid":true,`, ``, `missing field "bid"`},
		{`"den":1`, `"den":-1`, "unsigned decimal"},
		{`"alpha_num":4`, `"alpha_num":5`, "invalid scoring configuration"},
		{`"btc_seed_q64":"18446744073709551616"`, `"btc_seed_q64":"1.5"`, "unsigned decimal"},
		{`"btc_seed_q64":"18446744073709551616"`, `"btc_seed_q64":0`, "invalid seed"},
		{`"usdt_decimals":0`, `"usdt_decimals":256`, "usdt_decimals"},
		{`"epoch":1`, `"epoch":2`, "invalid emitter state"},
		{`"remaining":1800000`, `"remaining":1799999`, "invalid emitter state"},
		{`"height":1,`, `"height":1441,`, "outside interval"},
		{`"amount":1000}`, `"amount":1000},{"market":{"base":"SEQ","quote":"USDT"},"amount":0}`, "duplicate bootstrap"},
		{`"amount":1000}`, `"amount":1000},{"market":{"base":"USDT","quote":"SEQ"},"amount":0}`, "invalid bootstrap market"},
	} {
		refuse(t, c.cause, swap(t, input, c.old, c.new), "score")
	}
	refuse(t, "no epoch", scoreJSON(), "score")
}

// Two epochs reproduce the lagged budgets of the lmrv2 package test, and the
// order of fills and resting entries must not change a byte of output.
func TestScoreHistory(t *testing.T) {
	const a, b = "SEQ/USDT", "USDC/USDT"
	build := func(reverse bool) string {
		fills := []string{trade(a, 17), trade(b, 3)}
		book := []string{order(a, 17, true, 100), order(a, 17, false, 100), order(b, 3, true, 400), order(b, 3, false, 400)}
		if reverse {
			fills[0], fills[1] = fills[1], fills[0]
			book[0], book[1], book[2], book[3] = book[3], book[2], book[1], book[0]
		}
		blocks := []string{blockJSON(1, fills, book)}
		for h := 2; h <= 721; h++ {
			blocks = append(blocks, blockJSON(h, nil, book))
		}
		return scoreJSON(epochJSON(1, "", blocks...), epochJSON(2, "", blockJSON(1441, fills, book)))
	}
	var got scoreOutput
	stdout := pass(t, &got, build(false), "score")
	want := []award{{parseHash(t, key(3)), 799}, {parseHash(t, key(17)), 665}}
	if got.Epoch != 2 || got.Limit != 2000 || got.Total != 1464 || !reflect.DeepEqual(got.Awards, want) {
		t.Fatalf("got %s", stdout)
	}
	for _, reverse := range []bool{false, true} {
		if again := pass(t, &got, build(reverse), "score"); again != stdout {
			t.Fatalf("reverse %t gave %s", reverse, again)
		}
	}
}

// Rewards cover only the canonical pairs among BTC, SEQ, USDT and USDC.
func TestScoreEligibility(t *testing.T) {
	for _, pair := range []string{"USDT/BTC", "USDC/BTC", "SEQ/BTC", "SEQ/USDT", "SEQ/USDC", "USDC/USDT"} {
		input := swap(t, bootstrapJSON(pair), marketJSON("SEQ/USDT")+`,"amount"`, marketJSON(pair)+`,"amount"`)
		var got scoreOutput
		pass(t, &got, input, "score")
		// Bitcoin pairs need a passive claim, so plain orders earn nothing there.
		want := amount(999)
		if strings.HasSuffix(pair, "/BTC") {
			want = 0
		}
		if got.Ineligible != 0 || got.Total != want {
			t.Errorf("%s: total %d, ineligible %d", pair, got.Total, got.Ineligible)
		}
	}
	confidential := strings.Replace(bootstrapJSON("SEQ/USDT"), `"quote":"USDT"},"maker"`, `"quote":"USDT","confidential":true},"maker"`, -1)
	for name, input := range map[string]string{
		"other asset": bootstrapJSON("GOLD/USDT"), "reversed": bootstrapJSON("USDT/SEQ"),
		"symbol case": bootstrapJSON("seq/USDT"), "confidential": confidential,
	} {
		var got scoreOutput
		stdout := pass(t, &got, input, "score")
		if got.Ineligible != 4 || got.Total != 0 || len(got.Awards) != 0 ||
			!strings.Contains(stdout, `"awards": []`) || !strings.Contains(stdout, `"ineligible": "4"`) {
			t.Errorf("%s: got %s", name, stdout)
		}
	}
	// Ineligible entries next to eligible ones do not dilute them.
	input := swap(t, bootstrapJSON("SEQ/USDT"), `"resting":[`, `"resting":[`+order("GOLD/USDT", 1, true, 9)+`,`)
	var got scoreOutput
	pass(t, &got, input, "score")
	if got.Ineligible != 1 || got.Total != 999 || len(got.Awards) != 2 {
		t.Errorf("mixed book: %+v", got)
	}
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
