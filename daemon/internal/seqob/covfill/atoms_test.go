package covfill

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseAtomsIsExact(t *testing.T) {
	for in, want := range map[string]int64{
		"0":                    0,
		"0.00000000":           0,
		"0.00000001":           1,
		"1":                    100_000_000,
		"1.5":                  150_000_000,
		"12.34567891":          1_234_567_891,
		"90071992.54740991":    1<<53 - 1,
		"90071992.54740993":    9007199254740993,
		"90071992.54740995":    9007199254740995,
		"92233720368.54775807": 1<<63 - 1,
	} {
		if got, err := parseAtoms(json.RawMessage(in)); err != nil || got != want {
			t.Errorf("parseAtoms(%s) = %d, %v, want %d", in, got, err, want)
		}
	}
}

func TestParseAtomsRefusesMalformed(t *testing.T) {
	for _, in := range []string{
		"", "null", "NaN", "Inf", "Infinity", "true", "{}",
		`"1.00000000"`, `"1"`, // the node prints numbers, never strings
		"1e8", "1E8", "1e-8", "1.5e0",
		"-1", "-0.00000001", "-0", "+1",
		"0.000000001", "1.000000000", "1.123456789",
		".5", "1.", ".", "01", "1.2.3", "1,5", "0x10", "1_000",
		" 1", "1 ", "1.0x", "1.-5", "1.+5",
		"92233720368.54775808", "92233720369", "99999999999999999999999999",
	} {
		if got, err := parseAtoms(json.RawMessage(in)); err == nil || got != 0 {
			t.Errorf("parseAtoms(%q) = %d, %v, want an error", in, got, err)
		}
	}
}

// Coins above 2^53 atoms: both of these are odd, so a float64 cannot hold them.
func TestSelectFundingReadsLargeCoinsExactly(t *testing.T) {
	for _, atoms := range []uint64{9007199254740993, 9007199254740995} {
		n := &scriptedNode{t: t, unspent: []utxoRow{fundRow(usd, atoms, 1)}}
		sel, err := selectFunding(n, map[string]uint64{usd: atoms}, nil, nil)
		if err != nil {
			t.Fatalf("%d atoms: %v", atoms, err)
		}
		if len(sel.inputs) != 1 || sel.inputs[0].atoms != atoms || sel.total[usd] != atoms {
			t.Errorf("%d atoms: selected %+v", atoms, sel)
		}
		// One atom more than the coin holds must not be covered by it.
		if _, err := selectFunding(n, map[string]uint64{usd: atoms + 1}, nil, nil); err == nil {
			t.Errorf("%d atoms covered a need of %d", atoms, atoms+1)
		}
	}
}

func TestVerifyCovenantUTXOReadsLargeValuesExactly(t *testing.T) {
	o := mkOrder(5)
	for _, atoms := range []uint64{9007199254740993, 9007199254740995} {
		n := &scriptedNode{t: t, txout: covTxout(t, o, atoms)}
		if got, _, err := verifyCovenantUTXO(n, covTxid, 0, displayA()); err != nil || got != atoms {
			t.Errorf("locked = %d, %v, want %d", got, err, atoms)
		}
	}
}

// The whole fill: change from a coin above 2^53 atoms is exact to the atom.
func TestFillFromLargeCoinHasExactChange(t *testing.T) {
	o := mkOrder(5)
	const coin = 9007199254740993
	res, err := FillCovenant(params(o, okNode(t, o, 100,
		fundRow(displayB(), coin, 1),
		fundRow(feeDisplay, 500, 2),
	), 0, 500))
	if err != nil {
		t.Fatalf("FillCovenant: %v", err)
	}
	tx := parseTx(t, res.RawHex)
	assertOutput(t, tx.Outputs[0], displayB(), 300, creditSPK, "credit")
	assertOutput(t, tx.Outputs[1], displayB(), coin-300, nil, "change")
}

func TestFeeAssetForComparesLargeCoinsExactly(t *testing.T) {
	// At equal rates the larger coin wins; rounded to a float64 the two would tie
	// and the lower asset id would win instead.
	n := &scriptedNode{t: t, unspent: []utxoRow{fundRow(usd, 9007199254740992, 1), fundRow(eur, 9007199254740993, 2)},
		rates: map[string]interface{}{usd: 1, eur: 1}}
	if got, err := FeeAssetFor(n, gld, nil); err != nil || got != eur {
		t.Fatalf("fee asset = %s, %v, want %s", got, err, eur)
	}
}

// A malformed amount stops the fill before any coin is locked or spent.
func TestMalformedNodeAmountsAreRefused(t *testing.T) {
	for _, bad := range []string{`"1.00000000"`, "1e8", "-1.00000000", "0.000000001", "92233720368.54775808", "null"} {
		row := fundRow(usd, 0, 1)
		row.Amount = json.RawMessage(bad)
		n := &scriptedNode{t: t, unspent: []utxoRow{row}, rates: map[string]interface{}{usd: 1}}
		if _, err := selectFunding(n, map[string]uint64{usd: 1}, nil, nil); err == nil || !strings.Contains(err.Error(), row.Txid) {
			t.Errorf("selectFunding with amount %s: %v", bad, err)
		}
		if n.locked != 0 {
			t.Errorf("amount %s: coins were locked", bad)
		}
		if _, err := FeeAssetFor(n, gld, nil); err == nil || !strings.Contains(err.Error(), row.Txid) {
			t.Errorf("FeeAssetFor with amount %s: %v", bad, err)
		}
		txout := covTxout(t, mkOrder(5), 100)
		txout["value"] = json.RawMessage(bad)
		if _, _, err := verifyCovenantUTXO(&scriptedNode{t: t, txout: txout}, covTxid, 0, displayA()); err == nil {
			t.Errorf("verifyCovenantUTXO accepted value %s", bad)
		}
	}
}
