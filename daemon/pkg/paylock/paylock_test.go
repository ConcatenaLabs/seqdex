package paylock

import (
	"encoding/json"
	"testing"
)

func TestAmounts(t *testing.T) {
	for s, want := range map[string]uint64{"0.00000001": 1, "1": 100_000_000, "20999999.99999999": 2_099_999_999_999_999, "0.5": 50_000_000} {
		if got, err := btcAmount(json.Number(s)); err != nil || got != want {
			t.Errorf("%s: %d %v", s, got, err)
		}
	}
	for _, s := range []string{"", "-1", "1e8", "0.000000001", "x"} {
		if got, err := btcAmount(json.Number(s)); err == nil {
			t.Errorf("%q read as %d", s, got)
		}
	}
	if got := coins(123_456_789); got != "1.23456789" {
		t.Error(got)
	}
}

func TestLockInRefusesWhatABuyerRefuses(t *testing.T) {
	terms := &Terms{Asset: "aa", Atoms: 1000}
	tx := func(edit func(*seqTx)) *seqTx {
		var x seqTx
		if err := json.Unmarshal([]byte(`{"txid":"t","vin":[{"txid":"p","sequence":4294967294}],
			"vout":[{"n":0,"value":5,"asset":"aa","scriptPubKey":{"hex":"c0"}},
			        {"n":1,"value":0.00001000,"asset":"aa","scriptPubKey":{"hex":"1b"}}]}`), &x); err != nil {
			t.Fatal(err)
		}
		edit(&x)
		return &x
	}
	if l, err := lockIn(tx(func(*seqTx) {}), "raw", "1b", terms); err != nil || l.Vout != 1 {
		t.Fatalf("%+v %v", l, err)
	}
	for name, edit := range map[string]func(*seqTx){
		"replaceable": func(x *seqTx) { x.Vin[0].Sequence = 0xfffffffd },
		"time-locked": func(x *seqTx) { x.Locktime = 5 },
		"amount":      func(x *seqTx) { x.Vout[1].Value = "0.00000999" },
		"blinded":     func(x *seqTx) { x.Vout[1].Value, x.Vout[1].Asset = "", "" },
		"asset":       func(x *seqTx) { x.Vout[1].Asset = "bb" },
	} {
		if _, err := lockIn(tx(edit), "raw", "1b", terms); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
