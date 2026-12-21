package application_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/application"
	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	dbbadger "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/badger"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/psetv2"
	"github.com/vulpemventures/go-elements/transaction"
)

// #191 at the wallet: a swap's maker names the coins it selected, and the
// wallet signs exactly those, refusing a pset that also spends any other coin
// of its own, in any account.

const (
	scopeOtherAccount   = "test2"
	scopeOtherNamespace = "bip84-account1"
)

type scopeCoins struct {
	selected, earlier, other, free *domain.Utxo
}

func scopeCoin(t *testing.T, rm ports.RepoManager, account, namespace string, value uint64) *domain.Utxo {
	t.Helper()
	addrs, err := rm.WalletRepository().DeriveNextExternalAddressesForAccount(ctx, account, 1)
	require.NoError(t, err)
	script, err := hex.DecodeString(addrs[0].Script)
	require.NoError(t, err)
	h := sha256.Sum256([]byte(addrs[0].Address))
	return &domain.Utxo{
		UtxoKey:         domain.UtxoKey{TxID: hex.EncodeToString(h[:]), VOut: 1},
		Value:           value,
		Asset:           regtest.AssetID,
		Script:          script,
		AccountName:     namespace,
		ConfirmedStatus: domain.UtxoStatus{BlockHeight: 10},
	}
}

// newScopeService is a wallet with two accounts: in the first, the coin this
// swap selected and one an earlier swap selected (both locked) and one free
// coin; in the second, one locked coin.
func newScopeService(t *testing.T) (*application.TransactionService, scopeCoins) {
	t.Helper()
	domain.MnemonicStore = newInMemoryMnemonicStore()
	rm, err := dbbadger.NewRepoManager("", nil)
	require.NoError(t, err)
	w, err := domain.NewWallet(mnemonic, password, rootPath, regtest.Name, birthdayBlockHeight, nil)
	require.NoError(t, err)
	require.NoError(t, rm.WalletRepository().CreateWallet(ctx, w))
	require.NoError(t, rm.WalletRepository().UpdateWallet(ctx, func(w *domain.Wallet) (*domain.Wallet, error) {
		w.Unlock(password)
		if _, err := w.CreateAccount(accountName, 0, false); err != nil {
			return nil, err
		}
		if _, err := w.CreateAccount(scopeOtherAccount, 0, false); err != nil {
			return nil, err
		}
		return w, nil
	}))

	coins := scopeCoins{
		selected: scopeCoin(t, rm, accountName, accountNamespace, 1_500_000),
		earlier:  scopeCoin(t, rm, accountName, accountNamespace, 700_000),
		free:     scopeCoin(t, rm, accountName, accountNamespace, 300_000),
		other:    scopeCoin(t, rm, scopeOtherAccount, scopeOtherNamespace, 900_000),
	}
	_, err = rm.UtxoRepository().AddUtxos(ctx, []*domain.Utxo{
		coins.selected, coins.earlier, coins.free, coins.other,
	})
	require.NoError(t, err)
	now := time.Now()
	_, err = rm.UtxoRepository().LockUtxos(ctx, []domain.UtxoKey{
		coins.selected.Key(), coins.earlier.Key(), coins.other.Key(),
	}, now.Unix(), now.Add(time.Hour).Unix())
	require.NoError(t, err)

	scanner := newMockedBcScanner()
	scanner.On("GetUtxos", mock.Anything).Return(nil, nil)
	svc := application.NewTransactionService(rm, scanner, regtest, time.Hour, dustAmount)
	return svc, coins
}

type psetIn struct {
	txid   string
	vout   uint32
	value  uint64
	script []byte
}

func inOf(u *domain.Utxo) psetIn { return psetIn{u.TxID, u.VOut, u.Value, u.Script} }

func takerInput(label string) psetIn {
	h := sha256.Sum256([]byte("taker:" + label))
	return psetIn{hex.EncodeToString(h[:]), 0, 5_000_000, append([]byte{0x00, 0x14}, h[:20]...)}
}

func scopePset(t *testing.T, ins ...psetIn) string {
	t.Helper()
	args := make([]psetv2.InputArgs, 0, len(ins))
	for _, in := range ins {
		args = append(args, psetv2.InputArgs{Txid: in.txid, TxIndex: in.vout})
	}
	out := psetv2.OutputArgs{Asset: regtest.AssetID, Amount: 1_000, Script: takerInput("out").script}
	p, err := psetv2.New(args, []psetv2.OutputArgs{out}, nil)
	require.NoError(t, err)
	u, err := psetv2.NewUpdater(p)
	require.NoError(t, err)
	asset, _ := elementsutil.AssetHashToBytes(regtest.AssetID)
	for i, in := range ins {
		value, _ := elementsutil.ValueToBytes(in.value)
		require.NoError(t, u.AddInWitnessUtxo(i, transaction.NewTxOutput(asset, value, in.script)))
	}
	b64, err := p.ToBase64()
	require.NoError(t, err)
	return b64
}

func scopeSigned(t *testing.T, b64 string) []bool {
	t.Helper()
	p, err := psetv2.NewPsetFromBase64(b64)
	require.NoError(t, err)
	out := make([]bool, len(p.Inputs))
	for i, in := range p.Inputs {
		out[i] = len(in.PartialSigs) > 0
	}
	return out
}

func TestSignPsetInputsSignsOnlyTheNamedCoins(t *testing.T) {
	svc, coins := newScopeService(t)
	// The taker's own input, the maker's selected coin, and an input the taker
	// declares at the selected coin's script (an outpoint the wallet does not
	// know): only the selected coin is signed.
	posing := takerInput("posing")
	posing.script = coins.selected.Script
	ptx := scopePset(t, takerInput("a"), inOf(coins.selected), posing)

	signed, err := svc.SignPsetInputs(ctx, ptx, 0, []domain.UtxoKey{coins.selected.Key()})
	require.NoError(t, err)
	require.Equal(t, []bool{false, true, false}, scopeSigned(t, signed))
}

// The theft of #191: the taker's request names a coin of the maker's wallet,
// and the maker asks to sign only the coin it selected. The wallet refuses the
// whole request, from either account, locked or not.
func TestSignPsetInputsRefusesAnUnnamedCoinOfTheWallet(t *testing.T) {
	svc, coins := newScopeService(t)
	for name, tc := range map[string]struct {
		coin    *domain.Utxo
		account string
	}{
		"same account, locked by an earlier swap": {coins.earlier, accountNamespace},
		"another account":                         {coins.other, scopeOtherNamespace},
		"same account, not locked":                {coins.free, accountNamespace},
	} {
		t.Run(name, func(t *testing.T) {
			ptx := scopePset(t, takerInput("a"), inOf(tc.coin), inOf(coins.selected))
			signed, err := svc.SignPsetInputs(ctx, ptx, 0, []domain.UtxoKey{coins.selected.Key()})
			require.ErrorContains(t, err, "pset input 1 spends")
			require.ErrorContains(t, err, "a coin of this wallet (account "+tc.account+")")
			require.ErrorContains(t, err, "did not name to sign")
			require.Empty(t, signed)
		})
	}
}

func TestSignPsetInputsRefusesBadRequests(t *testing.T) {
	svc, coins := newScopeService(t)
	taker := takerInput("a")
	takerKey := domain.UtxoKey{TxID: taker.txid, VOut: taker.vout}
	missing := domain.UtxoKey{TxID: takerInput("missing").txid, VOut: 0}
	wrongScript := inOf(coins.selected)
	wrongScript.script = takerInput("elsewhere").script
	dup := scopePset(t, taker, inOf(coins.selected), takerInput("b"))
	p, err := psetv2.NewPsetFromBase64(dup)
	require.NoError(t, err)
	p.Inputs[2].PreviousTxid = append([]byte(nil), p.Inputs[0].PreviousTxid...)
	p.Inputs[2].PreviousTxIndex = p.Inputs[0].PreviousTxIndex
	dup, err = p.ToBase64()
	require.NoError(t, err)

	cases := []struct {
		name  string
		ptx   string
		named []domain.UtxoKey
		want  string
	}{
		{"nothing named", scopePset(t, taker, inOf(coins.selected)), nil, "no inputs to sign"},
		{"a coin named twice", scopePset(t, taker, inOf(coins.selected)),
			[]domain.UtxoKey{coins.selected.Key(), coins.selected.Key()}, "named twice"},
		{"a coin not in the pset", scopePset(t, taker, inOf(coins.selected)),
			[]domain.UtxoKey{coins.selected.Key(), missing}, "not an input of the pset"},
		{"a coin not of the wallet", scopePset(t, taker, inOf(coins.selected)),
			[]domain.UtxoKey{coins.selected.Key(), takerKey}, "not a coin of this wallet"},
		{"an unlocked coin", scopePset(t, taker, inOf(coins.free)),
			[]domain.UtxoKey{coins.free.Key()}, application.ErrForbiddenUnlockedInputs.Error()},
		{"a coin declared at another script", scopePset(t, taker, wrongScript),
			[]domain.UtxoKey{coins.selected.Key()}, "declares script"},
		{"one outpoint spent twice", dup,
			[]domain.UtxoKey{coins.selected.Key()}, "twice"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signed, err := svc.SignPsetInputs(ctx, tc.ptx, 0, tc.named)
			require.ErrorContains(t, err, tc.want)
			require.Empty(t, signed)
		})
	}
}

// Without named inputs the wallet keeps signing every locked coin of its own
// in the pset, but by outpoint: an input merely declared at a script of the
// wallet is no longer signed, and a pset spending one outpoint twice is
// refused.
func TestSignPsetWithoutNamedInputsSignsLockedCoinsByOutpoint(t *testing.T) {
	svc, coins := newScopeService(t)
	posing := takerInput("posing")
	posing.script = coins.selected.Script
	ptx := scopePset(t, inOf(coins.selected), posing, inOf(coins.other))

	signed, err := svc.SignPset(ctx, ptx, 0)
	require.NoError(t, err)
	require.Equal(t, []bool{true, false, true}, scopeSigned(t, signed))

	p, err := psetv2.NewPsetFromBase64(ptx)
	require.NoError(t, err)
	p.Inputs[1].PreviousTxid = append([]byte(nil), p.Inputs[0].PreviousTxid...)
	p.Inputs[1].PreviousTxIndex = p.Inputs[0].PreviousTxIndex
	dup, err := p.ToBase64()
	require.NoError(t, err)
	_, err = svc.SignPset(ctx, dup, 0)
	require.ErrorContains(t, err, "twice")
}

// The counterparty's revealed inputs may not stand in for a coin of the
// wallet, and each names one input of the pset, once.
func TestBlindPsetRefusesRevealedInputsThatAreNotTheCounterpartys(t *testing.T) {
	svc, coins := newScopeService(t)
	ptx := scopePset(t, takerInput("a"), inOf(coins.selected))
	reveal := func(i uint32) application.UnblindedInput {
		return application.UnblindedInput{Index: i, Amount: 5_000_000, Asset: regtest.AssetID}
	}
	for name, tc := range map[string]struct {
		extra []application.UnblindedInput
		want  string
	}{
		"a coin of the wallet": {[]application.UnblindedInput{reveal(1)}, "spends a coin of this wallet"},
		"out of range":         {[]application.UnblindedInput{reveal(2)}, "out of range"},
		"revealed twice":       {[]application.UnblindedInput{reveal(0), reveal(0)}, "revealed twice"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := svc.BlindPset(ctx, ptx, tc.extra, true)
			require.ErrorContains(t, err, tc.want)
		})
	}
}
