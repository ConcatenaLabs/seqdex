package main

import "testing"

func TestResolveCLIBtcChain(t *testing.T) {
	for _, bad := range []string{"", "   ", "unknown"} {
		if _, err := resolveCLIBtcChain(bad); err == nil {
			t.Fatalf("resolveCLIBtcChain(%q) unexpectedly succeeded", bad)
		}
	}
	for _, tc := range []struct {
		flagVal string
		want    string
	}{
		{"testnet4", "testnet4"},
		{"testnet5", "testnet5"},
		{"regtest", "regtest"},
		{"testnet3", "testnet3"},
		{"mainnet", "mainnet"},
	} {
		fs := newFlagSet("btc-chain-test")
		btcChainName := fs.String("btc-chain", "testnet4", "parent chain params: testnet4 | testnet5 | regtest | testnet3 | mainnet")
		if tc.flagVal != "testnet4" {
			if err := fs.Parse([]string{"-btc-chain", tc.flagVal}); err != nil {
				t.Fatalf("Parse(-btc-chain %s): %v", tc.flagVal, err)
			}
		} else {
			if err := fs.Parse(nil); err != nil {
				t.Fatalf("Parse(default): %v", err)
			}
		}
		p, err := resolveCLIBtcChain(*btcChainName)
		if err != nil {
			t.Fatalf("resolveCLIBtcChain(%q): %v", *btcChainName, err)
		}
		if p.Name != tc.want {
			t.Fatalf("resolveCLIBtcChain(%q).Name = %q, want %q", *btcChainName, p.Name, tc.want)
		}
	}

	// Explicit -btc-chain="" on the CLI must be rejected rather than falling back to regtest.
	fsEmpty := newFlagSet("btc-chain-empty")
	btcChainEmpty := fsEmpty.String("btc-chain", "testnet4", "parent chain params")
	if err := fsEmpty.Parse([]string{"-btc-chain="}); err != nil {
		t.Fatalf("Parse(-btc-chain=): %v", err)
	}
	if _, err := resolveCLIBtcChain(*btcChainEmpty); err == nil {
		t.Fatal("expected explicit -btc-chain= to fail at CLI boundary")
	}
}
