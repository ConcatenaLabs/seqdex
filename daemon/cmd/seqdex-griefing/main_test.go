package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func invoke(t *testing.T, status int, input string, args ...string) string {
	t.Helper()
	var out, diag bytes.Buffer
	got := run(args, strings.NewReader(input), &out, &diag)
	if got != status || status == 2 && (out.Len() != 0 || diag.Len() == 0) ||
		status != 2 && (diag.Len() != 0 || !json.Valid(out.Bytes())) {
		t.Fatalf("%v: want exit %d, got %d, stdout %q, stderr %q", args, status, got, out.String(), diag.String())
	}
	return out.String()
}

// Compare the wire representation so numeric strings cannot silently
// become numbers and extra fields cannot pass unnoticed.
func expect(t *testing.T, got, want string) {
	t.Helper()
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(got)); err != nil {
		t.Fatal(err)
	}
	if compact.String() != want {
		t.Fatalf("got %s, want %s", compact.String(), want)
	}
}

const baseline = `{"base":"10","premium":"90","inventory":"10000","unpaid":"0","size":"500"}`

func TestQuoteSpread(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		code        int
		want        string
	}{
		{"baseline", baseline, 0, `{"spread_bps":"10","surge":false,"token_required":false}`},
		{"rounded", strings.Replace(baseline, `"0"`, `"1"`, 1), 0,
			`{"spread_bps":"11","surge":false,"token_required":false}`},
		{"elevated", strings.Replace(baseline, `"0"`, `"2000"`, 1), 0,
			`{"spread_bps":"50","surge":true,"token_required":true}`},
		{"curve", `{"base":"10","premium":"90","inventory":"10000","unpaid":"2000","size":"600",
			"curve":{"aggregate_bps":"4000","per_swap_bps":"600","surge_bps":"1900","reserve_bps":"500"}}`, 0,
			`{"spread_bps":"33","surge":true,"token_required":false}`},
		{"maximum", `{"base":"0","premium":"18446744073709551615","inventory":"18446744073709551610","unpaid":"5534023222112865483","size":"0"}`, 0,
			`{"spread_bps":"18446744073709551615","surge":true,"token_required":false}`},
		{"capacity", strings.Replace(baseline, "500", "501", 1), 1,
			`{"accepted":false,"reason":"unpaid inventory limit exceeded"}`},
		{"sum overflow", strings.Replace(baseline, "90", "18446744073709551615", 1), 2, ""},
		{"input overflow", strings.Replace(baseline, "90", "18446744073709551616", 1), 2, ""},
		{"zero inventory", strings.Replace(baseline, "10000", "0", 1), 2, ""},
		{"bad limit", strings.Replace(baseline, "}", `,"curve":{"aggregate_bps":"0"}}`, 1), 2, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := invoke(t, tc.code, tc.input, "quote-spread")
			if tc.code != 2 {
				expect(t, got, tc.want)
			}
		})
	}
}

func TestArguments(t *testing.T) {
	want := invoke(t, 0, baseline, "quote-spread", "-in", "-")
	path := filepath.Join(t.TempDir(), "quote.json")
	if err := os.WriteFile(path, []byte(baseline), 0600); err != nil {
		t.Fatal(err)
	}
	flags := []string{"quote-spread", "-base", "10", "-premium", "90", "-inventory", "10000", "-unpaid", "0", "-size", "500"}
	if invoke(t, 0, "", flags...) != want || invoke(t, 0, "", "quote-spread", "-in", path) != want {
		t.Fatal("quote differs between flags, stdin and file")
	}
	for _, args := range [][]string{
		nil, {"unknown"}, {"trace", "-bad"}, {"simulate-pnl", "extra"},
		{"quote-spread", "-in", path + ".absent"}, flags[:len(flags)-2], append(flags, "-in", "-"),
	} {
		invoke(t, 2, baseline, args...)
	}
	for _, bad := range []string{"-1", "+1", "010", "0x10", "1_0", "1e2", "18446744073709551616"} {
		flags[2] = bad
		invoke(t, 2, "", flags...)
	}
	for _, args := range [][]string{{"help"}, {"trace", "-h"}} {
		var out, diag bytes.Buffer
		if run(args, strings.NewReader(""), &out, &diag) != 0 || out.Len() != 0 || diag.String() != usage {
			t.Fatalf("missing help for %v", args)
		}
	}
}

func coin(n int) string {
	return fmt.Sprintf(`{"txid":"%064x","vout":0}`, n)
}

func chain(n, last int, surge bool) string {
	var graph []string
	for i := 1; i <= n; i++ {
		input := ""
		if i < n {
			input = coin(i + 1)
		} else if last != 0 {
			input = coin(last)
		}
		graph = append(graph, fmt.Sprintf(`"%064x":{"height":100,"inputs":[%s]}`, i, input))
	}
	return fmt.Sprintf(`{"now":"101","restrictions":[{"outpoint":%s,"height":100,"cancel_time":"100"}],"candidate":%s,"height":100,"graph":{%s},"surge":%t}`,
		coin(90), coin(1), strings.Join(graph, ","), surge)
}

func TestTrace(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		code        int
		want        string
	}{
		{"clean", chain(2, 0, false), 0, `{"accepted":true,"reason":"no restricted ancestry","visited":2}`},
		{"at limit", chain(25, 90, false), 1, `{"accepted":false,"reason":"unpaid cancel or conflict","visited":25}`},
		{"open", strings.Replace(chain(25, 90, true), `"100"`, `"0"`, 1), 1,
			`{"accepted":false,"reason":"open lock","visited":25}`},
		{"normal", chain(26, 90, false), 0, `{"accepted":true,"reason":"trace incomplete, normal utilization","visited":25}`},
		{"surge", chain(26, 90, true), 1, `{"accepted":false,"reason":"trace incomplete during surge","visited":25}`},
		{"expired", strings.Replace(chain(1, 90, true), `"101"`, `"86500"`, 1), 0,
			`{"accepted":true,"reason":"predates active restrictions","visited":0}`},
		{"cycle", chain(3, 1, false), 2, ""},
		{"expired cycle", strings.Replace(chain(1, 1, true), `"101"`, `"86500"`, 1), 2, ""},
		{"missing parent", chain(1, 2, true), 2, ""},
		{"missing candidate", chain(0, 0, false), 2, ""},
		{"height inversion", strings.Replace(chain(2, 0, false), `100,"inputs":[]`, `101,"inputs":[]`, 1), 2, ""},
		{"future cancel", strings.Replace(chain(1, 0, true), `"101"`, `"99"`, 1), 2, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := invoke(t, tc.code, tc.input, "trace")
			if tc.code != 2 {
				expect(t, got, tc.want)
			}
		})
	}
}

const burst = `{"honest_takers":"4","griefers":"20","inventory":"10000","base":"10","premium":"90","cancel_cost":"2","max_steps":"44"}`

func TestSimulatePnL(t *testing.T) {
	// Four unpaid locks use 2000 units. At 50 bps, each paid fill
	// earns ceil(500 * 50 / 10000) = 3. Four cancels cost 8 in total.
	for _, tc := range []struct {
		name, input string
		code        int
		want        string
	}{
		{"defended", burst, 0,
			`{"honest_pnl":"32","griefer_pnl":"-8","maker_pnl":"4","fills_completed":"4","cancels":"4","cancels_throttled":"20","maker_protected":true}`},
		{"undefended", strings.Replace(burst, "}", `,"defenses":false}`, 1), 1,
			`{"honest_pnl":"0","griefer_pnl":"-80","maker_pnl":"-80","fills_completed":"0","cancels":"40","cancels_throttled":"0","maker_protected":false}`},
		{"no premium", strings.Replace(burst, `"90"`, `"0"`, 1), 1,
			`{"honest_pnl":"40","griefer_pnl":"-8","maker_pnl":"-4","fills_completed":"4","cancels":"4","cancels_throttled":"20","maker_protected":false}`},
		{"no retry budget", strings.Replace(burst, `"44"`, `"24"`, 1), 0,
			`{"honest_pnl":"32","griefer_pnl":"-8","maker_pnl":"4","fills_completed":"4","cancels":"4","cancels_throttled":"16","maker_protected":true}`},
		{"break even", strings.Replace(burst, `"2"`, `"3"`, 1), 0,
			`{"honest_pnl":"32","griefer_pnl":"-8","maker_pnl":"0","fills_completed":"4","cancels":"4","cancels_throttled":"20","maker_protected":true}`},
		{"wide loss", strings.Replace(burst, `"2"`, `"18446744073709551615"`, 1), 1,
			`{"honest_pnl":"32","griefer_pnl":"-8","maker_pnl":"-73786976294838206448","fills_completed":"4","cancels":"4","cancels_throttled":"20","maker_protected":false}`},
		{"wide spread", `{"honest_takers":"2","griefers":"0","inventory":"200000","size":"10000","base":"18446744073709551615","premium":"0","cancel_cost":"0","max_steps":"2"}`, 0,
			`{"honest_pnl":"-36893488147419103208","griefer_pnl":"0","maker_pnl":"36893488147419103230","fills_completed":"2","cancels":"0","cancels_throttled":"0","maker_protected":true}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := invoke(t, tc.code, tc.input, "simulate-pnl")
			expect(t, got, tc.want)
			if invoke(t, tc.code, tc.input, "simulate-pnl") != got {
				t.Fatal("simulation changed between runs")
			}
		})
	}
}

func TestStrictJSON(t *testing.T) {
	for command, valid := range map[string]string{
		"quote-spread": baseline, "trace": chain(1, 0, true), "simulate-pnl": burst,
	} {
		for _, bad := range []string{
			"", "{}", "null", "[]", valid + " x", valid + "{}", `{"extra":1,` + valid[1:],
			valid[:len(valid)-1] + "," + valid[1:], strings.ToUpper(valid[:3]) + valid[3:],
		} {
			invoke(t, 2, bad, command)
		}
	}
	for _, bad := range []string{"10", "-10", "null", "true", `""`, `"-1"`, `"+1"`, `"01"`, `"0xA"`, `"1e2"`, `"1.0"`} {
		invoke(t, 2, strings.Replace(baseline, `"10"`, bad, 1), "quote-spread")
	}
	for _, bad := range []string{`"base":"1"`, `"b\u0061se":"1"`, `"curve":null`, `"curve":{"Surge_bps":"0"}`, `"curve":{"reserve_bps":null}`} {
		invoke(t, 2, strings.Replace(baseline, "}", ","+bad+"}", 1), "quote-spread")
	}
	valid := chain(1, 90, false)
	id := fmt.Sprintf("%064x", 1)
	for _, tc := range []struct{ old, bad string }{
		{`"vout":0`, `"vout":null`}, {`,"vout":0`, ""}, {`"vout":0`, `"vout":4294967296`},
		{`"txid"`, `"Txid"`}, {id, "ff"}, {id, id + "ff"}, {id, strings.Repeat("x", 64)},
		{id, strings.Repeat("0", 64)}, {id + `":`, `ab":`}, {`"inputs":[`, `"inputs":[],"inputs":[`},
		{`"graph":{`, `"graph":{"` + id + `":{"height":100,"inputs":[]},`},
		{`"inputs":[`, `"inputs":[null,`}, {`"inputs"`, `"Inputs"`}, {`"surge":false`, `"surge":null`},
		{`"101"`, `"9223372036854775808"`}, {`"100"`, `"-1"`},
	} {
		invoke(t, 2, strings.Replace(valid, tc.old, tc.bad, 1), "trace")
	}
	for _, bad := range []string{
		`"size":"0"`, `"size":"501"`, `"size":null`, `"defenses":null`, `"defenses":"false"`,
	} {
		invoke(t, 2, strings.Replace(burst, "}", ","+bad+"}", 1), "simulate-pnl")
	}
	for _, bad := range []string{"0", "23", "1000001", "18446744073709551616"} {
		invoke(t, 2, strings.Replace(burst, "44", bad, 1), "simulate-pnl")
	}
	invoke(t, 2, strings.Replace(burst, `"20"`, `"18446744073709551615"`, 1), "simulate-pnl")
}

func TestNoFloatingPoint(t *testing.T) {
	for _, name := range []string{"main.go", "main_test.go"} {
		files := token.NewFileSet()
		file, err := parser.ParseFile(files, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.BasicLit:
				if n.Kind == token.FLOAT || n.Kind == token.IMAG {
					t.Errorf("%s: %s", files.Position(n.Pos()), n.Value)
				}
			case *ast.Ident:
				switch n.Name {
				case "float32", "float64", "complex64", "complex128", "Float", "Float32", "Float64", "NewFloat", "SetFloat64", "ParseFloat", "FormatFloat":
					t.Errorf("%s: %s", files.Position(n.Pos()), n.Name)
				}
			}
			return true
		})
	}
}
