package client

// realbackend_conf_test.go — the taker's confidentiality posture follows its
// coins. A confidential input can only balance against a blinded output, so a
// proposal that spends one must blind the taker's receive and change outputs
// even when the wallet was started explicit; an explicit coin stays explicit.

import (
	"bytes"
	"strings"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/pkg/explorer"
	"github.com/aejkcs50/seqdex/daemon/pkg/explorer/esplora"
	"github.com/aejkcs50/seqdex/daemon/pkg/seqnet"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/psetv2"
)

const (
	confPayAsset  = "c8eccacf0953e1931cd31e434d8319101cc36e6c38b0e2104d8687552fae3e40"
	confRecvAsset = "2a515539da5e6a60caa7766ecd65bac0c10d15717ddd2088844ba58f4d04b9de"
)

func confTestBackend(t *testing.T, utxos []explorer.Utxo) *RealBackend {
	t.Helper()
	net := seqnet.SequentiaTestnet
	b := NewRealBackend(&net, bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{9}, 32))
	b.FetchUtxos = func(addr string, _ [][]byte) ([]explorer.Utxo, error) { return utxos, nil }
	return b
}

func takerScript(b *RealBackend) []byte {
	s, _ := b.taker.Script()
	return s
}

// A revealed confidential coin (commitments + the blinders the taker unblinded).
func confidentialCoin(script []byte, value uint64) explorer.Utxo {
	commit := "08" + strings.Repeat("ab", 32)
	return esplora.NewWitnessUtxo(strings.Repeat("11", 32), 0, value, confPayAsset,
		commit, "0a"+strings.Repeat("cd", 32),
		bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32),
		script, bytes.Repeat([]byte{3}, 33), []byte{4, 4}, []byte{5, 5}, true)
}

func TestProposalBlindsOutputsWhenSpendingConfidentialCoins(t *testing.T) {
	b := confTestBackend(t, nil)
	b.FetchUtxos = func(string, [][]byte) ([]explorer.Utxo, error) {
		return []explorer.Utxo{confidentialCoin(takerScript(b), 1_000_000)}, nil
	}
	req := ProposalReq{PayAsset: confPayAsset, PayAmount: 400_000, RecvAsset: confRecvAsset, RecvAmount: 10}
	out, err := b.ProposerBuildRequest(req, LegConfidentiality{}) // wallet started explicit
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if !psetHasConfidentialOutput(out.GetTransaction()) {
		t.Fatal("spending a confidential coin must blind the taker's outputs, or the tx can never balance")
	}
	if !requestIsConfidential(out) {
		t.Fatal("the request must carry the input blinders so the maker blinds its half")
	}
}

func TestProposalStaysExplicitOnExplicitCoins(t *testing.T) {
	b := confTestBackend(t, nil)
	expUtxo := esplora.NewUnconfidentialWitnessUtxo(strings.Repeat("22", 32), 1, 1_000_000, confPayAsset, takerScript(b))
	if len(expUtxo.AssetBlinder()) != 0 || len(expUtxo.ValueBlinder()) != 0 {
		t.Fatalf("precondition failed: explicit fixture must have empty blinders")
	}
	b.FetchUtxos = func(string, [][]byte) ([]explorer.Utxo, error) {
		return []explorer.Utxo{expUtxo}, nil
	}
	req := ProposalReq{PayAsset: confPayAsset, PayAmount: 400_000, RecvAsset: confRecvAsset, RecvAmount: 10}
	out, err := b.ProposerBuildRequest(req, LegConfidentiality{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if psetHasConfidentialOutput(out.GetTransaction()) {
		t.Fatal("an explicit wallet spending explicit coins must not blind (transparent by default)")
	}
	if len(out.GetUnblindedInputs()) != 1 {
		t.Fatalf("expected 1 unblinded input, got %d", len(out.GetUnblindedInputs()))
	}
	in := out.GetUnblindedInputs()[0]
	wantZero := strings.Repeat("0", 64)
	if in.GetAssetBlinder() != wantZero || in.GetAmountBlinder() != wantZero {
		t.Fatalf("explicit input must carry canonical zero blinders, got asset=%q amount=%q",
			in.GetAssetBlinder(), in.GetAmountBlinder())
	}
	if requestIsConfidential(out) {
		t.Fatal("zero blinders on explicit input must not mark request confidential")
	}
}

func TestProposalMixedConfidentialAndExplicitCarriesZeroBlinderForExplicit(t *testing.T) {
	b := confTestBackend(t, nil)
	confUtxo := confidentialCoin(takerScript(b), 500_000)
	expTxid := strings.Repeat("33", 32)
	expUtxo := esplora.NewUnconfidentialWitnessUtxo(expTxid, 0, 500_000, confPayAsset, takerScript(b))
	if len(expUtxo.AssetBlinder()) != 0 || len(expUtxo.ValueBlinder()) != 0 {
		t.Fatalf("precondition failed: explicit fixture must have empty blinders")
	}
	b.FetchUtxos = func(string, [][]byte) ([]explorer.Utxo, error) {
		return []explorer.Utxo{confUtxo, expUtxo}, nil
	}
	req := ProposalReq{PayAsset: confPayAsset, PayAmount: 800_000, RecvAsset: confRecvAsset, RecvAmount: 10}
	out, err := b.ProposerBuildRequest(req, LegConfidentiality{})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if !psetHasConfidentialOutput(out.GetTransaction()) {
		t.Fatal("mixed confidential+explicit inputs must blind taker outputs")
	}
	if !requestIsConfidential(out) {
		t.Fatal("mixed confidential+explicit request must be marked confidential")
	}
	ptx, err := psetv2.NewPsetFromBase64(out.GetTransaction())
	if err != nil {
		t.Fatalf("parse pset: %v", err)
	}
	if len(out.GetUnblindedInputs()) != 2 || len(ptx.Inputs) != 2 {
		t.Fatalf("expected 2 unblinded inputs and 2 pset inputs, got %d / %d",
			len(out.GetUnblindedInputs()), len(ptx.Inputs))
	}
	wantConfAsset := elementsutil.TxIDFromBytes(confUtxo.AssetBlinder())
	wantConfAmount := elementsutil.TxIDFromBytes(confUtxo.ValueBlinder())
	wantZero := strings.Repeat("0", 64)
	seenIdx := map[uint32]bool{}
	var matchedConf, matchedExp bool
	for _, in := range out.GetUnblindedInputs() {
		idx := in.GetIndex()
		if seenIdx[idx] || int(idx) >= len(ptx.Inputs) {
			t.Fatalf("invalid or duplicate index %d", idx)
		}
		seenIdx[idx] = true
		txid := elementsutil.TxIDFromBytes(ptx.Inputs[idx].PreviousTxid)
		switch txid {
		case confUtxo.Hash():
			if in.GetAssetBlinder() != wantConfAsset || in.GetAmountBlinder() != wantConfAmount {
				t.Fatalf("confidential input %d blinders mismatch: got (%q, %q), want (%q, %q)",
					idx, in.GetAssetBlinder(), in.GetAmountBlinder(), wantConfAsset, wantConfAmount)
			}
			matchedConf = true
		case expTxid:
			if in.GetAssetBlinder() != wantZero || in.GetAmountBlinder() != wantZero {
				t.Fatalf("explicit input %d must carry canonical zero blinders, got (%q, %q)",
					idx, in.GetAssetBlinder(), in.GetAmountBlinder())
			}
			matchedExp = true
		default:
			t.Fatalf("unexpected input txid %s at index %d", txid, idx)
		}
	}
	if !matchedConf || !matchedExp {
		t.Fatalf("expected both confidential and explicit inputs matched, conf=%v exp=%v", matchedConf, matchedExp)
	}
}
