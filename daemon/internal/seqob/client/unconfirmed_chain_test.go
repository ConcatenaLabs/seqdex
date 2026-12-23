package client

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"

	"github.com/aejkcs50/seqdex/daemon/pkg/explorer"
	"github.com/aejkcs50/seqdex/daemon/pkg/seqnet"
)

type stubExplorerUtxo struct {
	hash      string
	index     uint32
	value     uint64
	asset     string
	script    []byte
	confirmed bool
}

func (u stubExplorerUtxo) Hash() string            { return u.hash }
func (u stubExplorerUtxo) Index() uint32           { return u.index }
func (u stubExplorerUtxo) Value() uint64           { return u.value }
func (u stubExplorerUtxo) Asset() string           { return u.asset }
func (u stubExplorerUtxo) ValueCommitment() string { return "" }
func (u stubExplorerUtxo) AssetCommitment() string { return "" }
func (u stubExplorerUtxo) ValueBlinder() []byte    { return make([]byte, 32) }
func (u stubExplorerUtxo) AssetBlinder() []byte    { return make([]byte, 32) }
func (u stubExplorerUtxo) Script() []byte          { return u.script }
func (u stubExplorerUtxo) Nonce() []byte           { return nil }
func (u stubExplorerUtxo) RangeProof() []byte      { return nil }
func (u stubExplorerUtxo) SurjectionProof() []byte { return nil }
func (u stubExplorerUtxo) IsConfidential() bool    { return false }
func (u stubExplorerUtxo) IsConfirmed() bool       { return u.confirmed }
func (u stubExplorerUtxo) IsRevealed() bool        { return true }
func (u stubExplorerUtxo) Parse() (*transaction.TxInput, *transaction.TxOutput, error) {
	h, err := elementsutil.TxIDToBytes(u.hash)
	if err != nil {
		return nil, nil, err
	}
	a, err := elementsutil.AssetHashToBytes(u.asset)
	if err != nil {
		return nil, nil, err
	}
	v, err := elementsutil.ValueToBytes(u.value)
	if err != nil {
		return nil, nil, err
	}
	return transaction.NewTxInput(h, u.index), transaction.NewTxOutput(a, v, u.script), nil
}

type stubChainTx struct {
	hash      string
	inputs    []*transaction.TxInput
	confirmed bool
}

func (s stubChainTx) Hash() string                     { return s.hash }
func (s stubChainTx) Version() int                     { return 2 }
func (s stubChainTx) Locktime() int                    { return 0 }
func (s stubChainTx) Inputs() []*transaction.TxInput   { return s.inputs }
func (s stubChainTx) Outputs() []*transaction.TxOutput { return nil }
func (s stubChainTx) Size() int                        { return 0 }
func (s stubChainTx) Weight() int                      { return 0 }
func (s stubChainTx) Confirmed() bool                  { return s.confirmed }

type stubExplorerSvc struct {
	explorer.Service
	txs map[string]explorer.Transaction
}

func (s *stubExplorerSvc) GetTransaction(txid string) (explorer.Transaction, error) {
	tx, ok := s.txs[txid]
	if !ok {
		return nil, errors.New("Transaction not found")
	}
	return tx, nil
}

func TestRealBackendCapsUnconfirmedChainAt20(t *testing.T) {
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	blind, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	rb := NewRealBackend(&seqnet.SequentiaTestnet, priv.Serialize(), blind.Serialize())
	script, err := seqnet.ToOutputScript(rb.TakerAddress(), &seqnet.SequentiaTestnet)
	if err != nil {
		t.Fatal(err)
	}
	payAsset := strings.Repeat("11", 32)
	recvAsset := strings.Repeat("22", 32)

	// Build a 20-deep unconfirmed chain in stubExplorerSvc.
	svc := &stubExplorerSvc{txs: make(map[string]explorer.Transaction)}
	var prevHash string
	var tx19, tx20 string
	for i := 1; i <= MaxUnconfirmedChain; i++ {
		txid := hex.EncodeToString(append(make([]byte, 31), byte(i)))
		var ins []*transaction.TxInput
		if prevHash != "" {
			pb, _ := elementsutil.TxIDToBytes(prevHash)
			ins = []*transaction.TxInput{transaction.NewTxInput(pb, 0)}
		}
		svc.txs[txid] = stubChainTx{hash: txid, inputs: ins, confirmed: false}
		prevHash = txid
		if i == MaxUnconfirmedChain-1 {
			tx19 = txid
		}
		if i == MaxUnconfirmedChain {
			tx20 = txid
		}
	}
	rb.UnconfirmedAncestors = EsploraUnconfirmedAncestors(svc)

	// 1. Only a depth-20 unconfirmed UTXO available -> refused by cap.
	rb.FetchUtxos = func(string, [][]byte) ([]explorer.Utxo, error) {
		return []explorer.Utxo{stubExplorerUtxo{
			hash: tx20, index: 0, value: 100_000, asset: payAsset, script: script, confirmed: false,
		}}, nil
	}
	_, err = rb.ProposerBuildRequest(ProposalReq{
		PayAsset: payAsset, PayAmount: 50_000, RecvAsset: recvAsset, RecvAmount: 10_000,
	}, LegConfidentiality{})
	if err == nil || !strings.Contains(err.Error(), "unconfirmed ancestor chain cap") {
		t.Fatalf("depth-20 UTXO: err = %v, want unconfirmed ancestor chain cap error", err)
	}

	// 2. Depth-19 unconfirmed UTXO -> allowed (spending it produces depth 20).
	rb.FetchUtxos = func(string, [][]byte) ([]explorer.Utxo, error) {
		return []explorer.Utxo{stubExplorerUtxo{
			hash: tx19, index: 0, value: 100_000, asset: payAsset, script: script, confirmed: false,
		}}, nil
	}
	if _, err := rb.ProposerBuildRequest(ProposalReq{
		PayAsset: payAsset, PayAmount: 50_000, RecvAsset: recvAsset, RecvAmount: 10_000,
	}, LegConfidentiality{}); err != nil {
		t.Fatalf("depth-19 UTXO rejected: %v", err)
	}

	// 3. Confirmed UTXO -> always allowed without even needing unconfirmed walk.
	rb.FetchUtxos = func(string, [][]byte) ([]explorer.Utxo, error) {
		return []explorer.Utxo{stubExplorerUtxo{
			hash: tx20, index: 1, value: 100_000, asset: payAsset, script: script, confirmed: true,
		}}, nil
	}
	if _, err := rb.ProposerBuildRequest(ProposalReq{
		PayAsset: payAsset, PayAmount: 50_000, RecvAsset: recvAsset, RecvAmount: 10_000,
	}, LegConfidentiality{}); err != nil {
		t.Fatalf("confirmed UTXO rejected: %v", err)
	}
}

// Combining two separate 12-deep unconfirmed coins would yield 25 unconfirmed
// ancestors (> MaxUnconfirmedChain=20): ProposerBuildRequest must refuse to
// combine them, while allowing one 12-deep coin paired with a confirmed coin.
// An explorer lookup 404 for one stale unconfirmed UTXO must skip only that
// coin rather than aborting the whole lift.
func TestRealBackendCombinedUnconfirmedCapAnd404Resilience(t *testing.T) {
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	blind, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	rb := NewRealBackend(&seqnet.SequentiaTestnet, priv.Serialize(), blind.Serialize())
	script, err := seqnet.ToOutputScript(rb.TakerAddress(), &seqnet.SequentiaTestnet)
	if err != nil {
		t.Fatal(err)
	}
	payAsset := strings.Repeat("11", 32)
	recvAsset := strings.Repeat("22", 32)

	svc := &stubExplorerSvc{txs: make(map[string]explorer.Transaction)}
	buildChain := func(tag byte) string {
		var prevHash string
		for i := byte(1); i <= 12; i++ {
			b := make([]byte, 32)
			b[30] = tag
			b[31] = i
			txid := hex.EncodeToString(b)
			var ins []*transaction.TxInput
			if prevHash != "" {
				pb, _ := elementsutil.TxIDToBytes(prevHash)
				ins = []*transaction.TxInput{transaction.NewTxInput(pb, 0)}
			}
			svc.txs[txid] = stubChainTx{hash: txid, inputs: ins, confirmed: false}
			prevHash = txid
		}
		return prevHash
	}
	tipA := buildChain(0xa0)
	tipB := buildChain(0xb0)
	rb.UnconfirmedAncestorSet = EsploraUnconfirmedAncestorSet(svc)

	// 1. Two separate 12-deep coins cannot be combined to fund 70_000 (24 >= 20).
	rb.FetchUtxos = func(string, [][]byte) ([]explorer.Utxo, error) {
		return []explorer.Utxo{
			stubExplorerUtxo{hash: tipA, index: 0, value: 40_000, asset: payAsset, script: script, confirmed: false},
			stubExplorerUtxo{hash: tipB, index: 0, value: 40_000, asset: payAsset, script: script, confirmed: false},
		}, nil
	}
	if _, err := rb.ProposerBuildRequest(ProposalReq{
		PayAsset: payAsset, PayAmount: 70_000, RecvAsset: recvAsset, RecvAmount: 10_000,
	}, LegConfidentiality{}); err == nil || !strings.Contains(err.Error(), "unconfirmed ancestor chain cap") {
		t.Fatalf("combining two 12-deep chains: err = %v, want unconfirmed ancestor chain cap error", err)
	}

	// 2. Adding a confirmed coin + a 404/missing unconfirmed coin: the 404 coin
	// is skipped gracefully and the lift succeeds using confirmed + one 12-deep coin.
	missingTx := strings.Repeat("ee", 32)
	confTx := strings.Repeat("cc", 32)
	rb.FetchUtxos = func(string, [][]byte) ([]explorer.Utxo, error) {
		return []explorer.Utxo{
			stubExplorerUtxo{hash: missingTx, index: 0, value: 90_000, asset: payAsset, script: script, confirmed: false},
			stubExplorerUtxo{hash: tipA, index: 0, value: 40_000, asset: payAsset, script: script, confirmed: false},
			stubExplorerUtxo{hash: tipB, index: 0, value: 40_000, asset: payAsset, script: script, confirmed: false},
			stubExplorerUtxo{hash: confTx, index: 0, value: 50_000, asset: payAsset, script: script, confirmed: true},
		}, nil
	}
	if _, err := rb.ProposerBuildRequest(ProposalReq{
		PayAsset: payAsset, PayAmount: 70_000, RecvAsset: recvAsset, RecvAmount: 10_000,
	}, LegConfidentiality{}); err != nil {
		t.Fatalf("lift with 404 coin + confirmed + 12-deep failed: %v", err)
	}
}
