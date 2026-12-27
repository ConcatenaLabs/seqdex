package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/pkg/explorer"
	"github.com/aejkcs50/seqdex/daemon/pkg/explorer/esplora"
	"github.com/vulpemventures/go-elements/elementsutil"
)

func TestTakerUnblindedIns(t *testing.T) {
	asset := strings.Repeat("aa", 32)
	script := []byte{0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}
	wantZero := strings.Repeat("0", 64)

	exp := esplora.NewUnconfidentialWitnessUtxo(strings.Repeat("11", 32), 0, 500, asset, script)
	if len(exp.AssetBlinder()) != 0 || len(exp.ValueBlinder()) != 0 {
		t.Fatalf("precondition failed: explicit fixture must have empty blinders")
	}
	conf := esplora.NewWitnessUtxo(
		strings.Repeat("22", 32), 1, 700, asset,
		"08"+strings.Repeat("ab", 32), "0a"+strings.Repeat("cd", 32),
		bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32),
		script, bytes.Repeat([]byte{5}, 33), []byte{6, 6}, []byte{7, 7}, true,
	)
	confMissing := esplora.NewWitnessUtxo(
		strings.Repeat("33", 32), 2, 900, asset,
		"08"+strings.Repeat("ef", 32), "0a"+strings.Repeat("12", 32),
		nil, nil,
		script, bytes.Repeat([]byte{8}, 33), []byte{9, 9}, []byte{10, 10}, true,
	)

	got := takerUnblindedIns([]explorer.Utxo{exp, conf, confMissing})
	if len(got) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(got))
	}
	if got[0].Index != 0 || got[0].Asset != asset || got[0].Amount != 500 ||
		got[0].AssetBlinder != wantZero || got[0].AmountBlinder != wantZero {
		t.Fatalf("explicit coin: got %+v, want index=0 canonical zero blinders", got[0])
	}
	wantConfAsset := elementsutil.TxIDFromBytes(conf.AssetBlinder())
	wantConfAmount := elementsutil.TxIDFromBytes(conf.ValueBlinder())
	if got[1].Index != 1 || got[1].Asset != asset || got[1].Amount != 700 ||
		got[1].AssetBlinder != wantConfAsset || got[1].AmountBlinder != wantConfAmount {
		t.Fatalf("confidential coin: got %+v, want index=1 (%q, %q)",
			got[1], wantConfAsset, wantConfAmount)
	}
	if got[2].Index != 2 || got[2].Asset != asset || got[2].Amount != 900 ||
		got[2].AssetBlinder != "" || got[2].AmountBlinder != "" {
		t.Fatalf("confidential coin with missing blinders must stay empty, got %+v", got[2])
	}
}
