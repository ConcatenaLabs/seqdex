package application_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/aejkcs50/seqdex/wallet/internal/core/application"
	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	wallet "github.com/aejkcs50/seqdex/wallet/pkg/wallet"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/vulpemventures/go-elements/confidential"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"
)

type fundingUtxo struct {
	asset string
	value uint64
}

// transferRepo is a wallet whose account holds exactly the given utxos.
func transferRepo(t *testing.T, funding []fundingUtxo) (*application.TransactionService, ports.RepoManager, []*domain.Utxo) {
	t.Helper()
	domain.MnemonicStore = newInMemoryMnemonicStore()
	rm, err := newRepoManagerForTxService()
	require.NoError(t, err)
	// drop the utxos the helper funds the account with
	existing, err := rm.UtxoRepository().GetAllUtxosForAccount(ctx, accountNamespace)
	require.NoError(t, err)
	_, err = rm.UtxoRepository().SpendUtxos(ctx, utxoKeys(existing), "gone")
	require.NoError(t, err)

	addrInfo, err := rm.WalletRepository().DeriveNextExternalAddressesForAccount(ctx, accountName, uint64(len(funding)))
	require.NoError(t, err)
	addrs := application.AddressesInfo(addrInfo).Addresses()
	utxos := make([]*domain.Utxo, 0, len(funding))
	for i, f := range funding {
		u := randomUtxo(accountNamespace, addrs[i])
		u.Asset, u.Value = f.asset, f.value
		utxos = append(utxos, u)
	}
	_, err = rm.UtxoRepository().AddUtxos(ctx, utxos)
	require.NoError(t, err)

	bc := newMockedBcScanner()
	bc.On("BroadcastTransaction", mock.Anything).Return(randomHex(32), nil)
	return application.NewTransactionService(rm, bc, regtest, utxoExpiryDuration, dustAmount), rm, utxos
}

func utxoKeys(us []*domain.Utxo) []domain.UtxoKey {
	keys := make([]domain.UtxoKey, 0, len(us))
	for _, u := range us {
		keys = append(keys, u.Key())
	}
	return keys
}

func lockedKeys(t *testing.T, rm ports.RepoManager) map[domain.UtxoKey]bool {
	t.Helper()
	locked, err := rm.UtxoRepository().GetLockedUtxosForAccount(ctx, accountNamespace, nil)
	require.NoError(t, err)
	got := make(map[domain.UtxoKey]bool)
	for _, u := range locked {
		got[u.Key()] = true
	}
	return got
}

func receiverOutput(asset string, amount uint64) application.Output {
	return application.Output{
		Asset: asset, Amount: amount,
		Script: receiverAddrInfo.Script, BlindingKey: receiverAddrInfo.BlindingKey,
	}
}

// The fee asset's change is positive but short of the fee: the missing part, fee - change, is
// funded with another input rather than wrapping around to a huge target.
func TestTransferFeeShortfallSelectsFeeMinusChange(t *testing.T) {
	// 1 000 000 sent from a utxo with 500 left over: the change is above dust, below the fee
	svc, rm, utxos := transferRepo(t, []fundingUtxo{
		{regtest.AssetID, 1_000_500},
		{regtest.AssetID, 100_000},
	})
	txHex, err := svc.Transfer(ctx, accountName,
		application.Outputs{receiverOutput(regtest.AssetID, 1_000_000)}, 1000)
	require.NoError(t, err)
	require.NotEmpty(t, txHex)

	locked := lockedKeys(t, rm)
	require.True(t, locked[utxos[0].Key()])
	require.True(t, locked[utxos[1].Key()], "the second utxo was selected for the fee and locked")
}

// An output of another asset is not debited when the fee asset has no output: the fee is
// paid by inputs of the fee asset.
func TestTransferFeeNeverDebitsAnotherAssetsOutput(t *testing.T) {
	other := randomHex(32)
	svc, rm, utxos := transferRepo(t, []fundingUtxo{
		{other, 5_000},
		{regtest.AssetID, 100_000},
	})
	txHex, err := svc.Transfer(ctx, accountName,
		application.Outputs{receiverOutput(other, 5_000)}, 1000)
	require.NoError(t, err)
	require.NotEmpty(t, txHex)

	locked := lockedKeys(t, rm)
	require.True(t, locked[utxos[0].Key()])
	require.True(t, locked[utxos[1].Key()], "a native utxo pays the fee")
}

// With no fee-asset utxo to pay the fee, the transfer fails cleanly.
func TestTransferFeeWithoutFeeFundsFails(t *testing.T) {
	other := randomHex(32)
	svc, _, _ := transferRepo(t, []fundingUtxo{{other, 5_000}})
	_, err := svc.Transfer(ctx, accountName, application.Outputs{receiverOutput(other, 5_000)}, 1000)
	require.Error(t, err)
}

// paidFee checks a transaction that sends another asset to the receiver against the utxos it
// was made from, and returns its fee and its native change (0 if it has none): it
// balances in the native asset, has no dust output, and its fee, at 1 sat/vbyte, covers both
// its estimated and its actual size, change included.
func paidFee(
	t *testing.T, rm ports.RepoManager, utxos []*domain.Utxo, txHex string,
) (fee, change uint64) {
	t.Helper()
	tx, err := transaction.NewTxFromHex(txHex)
	require.NoError(t, err)

	w, err := rm.WalletRepository().GetWallet(ctx)
	require.NoError(t, err)
	owned, err := w.AllDerivedAddressesForAccount(accountName)
	require.NoError(t, err)
	blindingKeys := make(map[string][]byte)
	for _, info := range owned {
		blindingKeys[info.Script] = info.BlindingKey
	}

	inputs, nativeIn := make([]wallet.Input, 0), uint64(0)
	for _, in := range tx.Inputs {
		txid := elementsutil.TxIDFromBytes(in.Hash)
		for _, u := range utxos {
			if u.TxID == txid && u.VOut == in.Index {
				inputs = append(inputs, wallet.Input{Script: u.Script})
				if u.Asset == regtest.AssetID {
					nativeIn += u.Value
				}
			}
		}
	}
	require.Len(t, inputs, len(tx.Inputs))

	outs := make([]wallet.Output, 0)
	for _, out := range tx.Outputs {
		if len(out.Script) == 0 {
			require.Zero(t, fee, "a single fee output")
			fee, err = elementsutil.ValueFromBytes(out.Value)
			require.NoError(t, err)
			continue
		}
		outs = append(outs, wallet.Output{Script: out.Script, BlindingKey: receiverAddrInfo.BlindingKey})
		if bytes.Equal(out.Script, receiverAddrInfo.Script) {
			continue
		}
		revealed, err := confidential.UnblindOutputWithKey(out, blindingKeys[hex.EncodeToString(out.Script)])
		require.NoError(t, err)
		require.Equal(t, regtest.AssetID, elementsutil.TxIDFromBytes(revealed.Asset))
		require.Zero(t, change, "a single change output")
		change = revealed.Value
		require.GreaterOrEqual(t, change, dustAmount)
	}
	require.Equal(t, nativeIn, fee+change, "inputs == outputs + fee")
	require.GreaterOrEqual(t, fee, wallet.EstimateFees(inputs, outs, 1000))
	require.GreaterOrEqual(t, fee, uint64(tx.VirtualSize()))
	return fee, change
}

// Inputs added for the fee may leave change of the fee asset, that had none so far. The fee
// covers the size of that output too, and when what is left after paying for it is dust, there
// is no such output and the fee takes it all.
func TestTransferFeeCoversNewFeeChange(t *testing.T) {
	// every input and output of these transactions has the same type of script
	in := wallet.Input{Script: append([]byte{0, 20}, make([]byte, 20)...)}
	out := wallet.Output{Script: in.Script, BlindingKey: receiverAddrInfo.BlindingKey}
	estimate := func(nIns, nOuts int) uint64 {
		ins, outs := make([]wallet.Input, nIns), make([]wallet.Output, nOuts)
		for i := range ins {
			ins[i] = in
		}
		for i := range outs {
			outs[i] = out
		}
		return wallet.EstimateFees(ins, outs, 1000)
	}
	// the input of the asset sent, one or two for the fee, the receiver and the change
	noChange, withChange := estimate(2, 1), estimate(2, 2)
	require.Greater(t, withChange, noChange+dustAmount)

	tests := []struct {
		name        string
		native      []uint64
		fee, change uint64
	}{
		{"change", []uint64{100_000}, withChange, 100_000 - withChange},
		{"smallest change", []uint64{withChange + dustAmount}, withChange, dustAmount},
		{"dust once its size is paid", []uint64{withChange + dustAmount - 1}, withChange + dustAmount - 1, 0},
		{"nothing left once its size is paid", []uint64{withChange}, withChange, 0},
		{"not enough for its size", []uint64{withChange - 1}, withChange - 1, 0},
		{"exact fee without change", []uint64{noChange}, noChange, 0},
		// the first coin covers the fee before it is added, not after
		{"one more input", []uint64{estimate(1, 1), 50_000}, estimate(3, 2), estimate(1, 1) + 50_000 - estimate(3, 2)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			other := randomHex(32)
			funding := []fundingUtxo{{other, 5_000}}
			for _, v := range tt.native {
				funding = append(funding, fundingUtxo{regtest.AssetID, v})
			}
			svc, rm, utxos := transferRepo(t, funding)
			txHex, err := svc.Transfer(ctx, accountName,
				application.Outputs{receiverOutput(other, 5_000)}, 1000)
			require.NoError(t, err)

			fee, change := paidFee(t, rm, utxos, txHex)
			require.Equal(t, tt.fee, fee)
			require.Equal(t, tt.change, change)
			require.Len(t, lockedKeys(t, rm), len(funding), "every input is locked")
		})
	}
}
