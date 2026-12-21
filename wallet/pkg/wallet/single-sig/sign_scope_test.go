package singlesig_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	wallet "github.com/aejkcs50/seqdex/wallet/pkg/wallet/single-sig"
	"github.com/stretchr/testify/require"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/network"
	"github.com/vulpemventures/go-elements/payment"
	"github.com/vulpemventures/go-elements/psetv2"
	"github.com/vulpemventures/go-elements/transaction"
)

const scopeAsset = "5ac9f65c0efcc4775e0baec4ec03abdde22473cd3cf33c0419ca290e0751b225"

// threeInputPset spends, in order: a coin at the wallet's script, another coin
// the pset declares at that same script, and a coin at a foreign script.
func threeInputPset(t *testing.T, walletScript []byte) string {
	t.Helper()
	foreign := append([]byte{0x00, 0x14}, make([]byte, 20)...)
	scripts := [][]byte{walletScript, walletScript, foreign}
	ins := make([]psetv2.InputArgs, 0, 3)
	for i := range scripts {
		h := sha256.Sum256([]byte{byte(i)})
		ins = append(ins, psetv2.InputArgs{Txid: hex.EncodeToString(h[:]), TxIndex: uint32(i)})
	}
	p, err := psetv2.New(ins, []psetv2.OutputArgs{{Asset: scopeAsset, Amount: 2_500, Script: foreign}}, nil)
	require.NoError(t, err)
	u, err := psetv2.NewUpdater(p)
	require.NoError(t, err)
	asset, _ := elementsutil.AssetHashToBytes(scopeAsset)
	for i, script := range scripts {
		value, _ := elementsutil.ValueToBytes(uint64(1_000 * (i + 1)))
		require.NoError(t, u.AddInWitnessUtxo(i, transaction.NewTxOutput(asset, value, script)))
	}
	b64, err := p.ToBase64()
	require.NoError(t, err)
	return b64
}

func signedInputs(t *testing.T, b64 string) []bool {
	t.Helper()
	p, err := psetv2.NewPsetFromBase64(b64)
	require.NoError(t, err)
	out := make([]bool, len(p.Inputs))
	for i, in := range p.Inputs {
		out[i] = len(in.PartialSigs) > 0
	}
	return out
}

// InputsToSign signs the named input and nothing else, even an input the
// pset declares at the very same script of the wallet (a counterparty can
// point any input it adds at a script of ours).
func TestSignPsetSignsOnlyTheNamedInputs(t *testing.T) {
	w, err := wallet.NewWallet(wallet.NewWalletArgs{RootPath: testRootPath})
	require.NoError(t, err)
	const path = "0'/0/0"
	_, pub, err := w.DeriveSigningKeyPair(wallet.DeriveSigningKeyPairArgs{DerivationPath: path})
	require.NoError(t, err)
	script := payment.FromPublicKey(pub, &network.Regtest, nil).WitnessScript
	ptx := threeInputPset(t, script)

	signed, err := w.SignPset(wallet.SignPsetArgs{
		PsetBase64:   ptx,
		InputsToSign: map[uint32]string{0: path},
	})
	require.NoError(t, err)
	require.Equal(t, []bool{true, false, false}, signedInputs(t, signed))

	// The script map signs every input declared at the script: the reason the
	// wallet's swap signing names its inputs instead.
	legacy, err := w.SignPset(wallet.SignPsetArgs{
		PsetBase64:        ptx,
		DerivationPathMap: map[string]string{hex.EncodeToString(script): path},
	})
	require.NoError(t, err)
	require.Equal(t, []bool{true, true, false}, signedInputs(t, legacy))

	// InputsToSign wins over a script map passed alongside it.
	both, err := w.SignPset(wallet.SignPsetArgs{
		PsetBase64:        ptx,
		InputsToSign:      map[uint32]string{1: path},
		DerivationPathMap: map[string]string{hex.EncodeToString(script): path},
	})
	require.NoError(t, err)
	require.Equal(t, []bool{false, true, false}, signedInputs(t, both))
}

func TestSignPsetRefusesBadInputsToSign(t *testing.T) {
	w, err := wallet.NewWallet(wallet.NewWalletArgs{RootPath: testRootPath})
	require.NoError(t, err)
	_, pub, err := w.DeriveSigningKeyPair(wallet.DeriveSigningKeyPairArgs{DerivationPath: "0'/0/0"})
	require.NoError(t, err)
	ptx := threeInputPset(t, payment.FromPublicKey(pub, &network.Regtest, nil).WitnessScript)

	for name, inputs := range map[string]map[uint32]string{
		"index out of range": {3: "0'/0/0"},
		"invalid path":       {0: "not-a-path"},
		"unhardened account": {0: "0/0/0"},
	} {
		_, err := w.SignPset(wallet.SignPsetArgs{PsetBase64: ptx, InputsToSign: inputs})
		require.Error(t, err, name)
	}

	// An input without a prevout cannot be signed.
	p, err := psetv2.NewPsetFromBase64(ptx)
	require.NoError(t, err)
	p.Inputs[0].WitnessUtxo = nil
	bare, err := p.ToBase64()
	require.NoError(t, err)
	_, err = w.SignPset(wallet.SignPsetArgs{PsetBase64: bare, InputsToSign: map[uint32]string{0: "0'/0/0"}})
	require.ErrorContains(t, err, "missing prevout of input 0")
}
