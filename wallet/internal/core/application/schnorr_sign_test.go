package application_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/application"
	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	dbbadger "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/badger"
	singlesig "github.com/aejkcs50/seqdex/wallet/pkg/wallet/single-sig"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/txscript"
	"github.com/stretchr/testify/require"
	"github.com/vulpemventures/go-bip32"
	"github.com/vulpemventures/go-elements/psetv2"
)

// Regtest has no genesis hash of its own. Any 32-byte hash lets the taproot
// sighash run; the signature is checked against the wallet key, not a chain.
const schnorrGenesis = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"

type schnorrFixture struct {
	svc             *application.TransactionService
	coin            *domain.Utxo
	fingerprint     uint32
	walletKey       []byte
	otherKey        []byte
	otherCompressed []byte
}

func newSchnorrFixture(t *testing.T, lock bool) schnorrFixture {
	return newSchnorrFixtureWithExpiry(t, lock, time.Now().Add(time.Hour).Unix())
}

func newSchnorrFixtureWithExpiry(t *testing.T, lock bool, lockExpiry int64) schnorrFixture {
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
		return w, nil
	}))
	addrs, err := rm.WalletRepository().DeriveNextExternalAddressesForAccount(ctx, accountName, 1)
	require.NoError(t, err)
	require.Len(t, addrs, 1)
	require.Equal(t, "0'/0/0", addrs[0].DerivationPath)
	script, err := hex.DecodeString(addrs[0].Script)
	require.NoError(t, err)

	ss, err := singlesig.NewWalletFromMnemonic(singlesig.NewWalletFromMnemonicArgs{
		RootPath: rootPath,
		Mnemonic: mnemonic,
	})
	require.NoError(t, err)
	_, walletPub, err := ss.DeriveSigningKeyPair(singlesig.DeriveSigningKeyPairArgs{DerivationPath: "0'/0/0"})
	require.NoError(t, err)
	_, otherPub, err := ss.DeriveSigningKeyPair(singlesig.DeriveSigningKeyPairArgs{DerivationPath: "0'/0/99"})
	require.NoError(t, err)
	walletKey := schnorr.SerializePubKey(walletPub)
	otherKey := schnorr.SerializePubKey(otherPub)
	require.NotEqual(t, walletKey, otherKey)

	stored, err := rm.WalletRepository().GetWallet(ctx)
	require.NoError(t, err)
	account, err := stored.GetAccount(accountNamespace)
	require.NoError(t, err)
	node, err := bip32.B58Deserialize(account.Xpub)
	require.NoError(t, err)
	require.Len(t, node.FingerPrint, 4)

	coin := &domain.Utxo{
		UtxoKey:         domain.UtxoKey{TxID: hex.EncodeToString(walletKey), VOut: 0},
		Value:           1_500_000,
		Asset:           regtest.AssetID,
		Script:          script,
		AccountName:     accountNamespace,
		ConfirmedStatus: domain.UtxoStatus{BlockHeight: 10},
	}
	_, err = rm.UtxoRepository().AddUtxos(ctx, []*domain.Utxo{coin})
	require.NoError(t, err)
	if lock {
		now := time.Now()
		_, err = rm.UtxoRepository().LockUtxos(
			ctx, []domain.UtxoKey{coin.Key()}, now.Unix(), lockExpiry,
		)
		require.NoError(t, err)
	}

	net := *regtest
	net.GenesisBlockHash = schnorrGenesis
	return schnorrFixture{
		svc:             application.NewTransactionService(rm, newMockedBcScanner(), &net, time.Hour, dustAmount),
		coin:            coin,
		fingerprint:     binary.LittleEndian.Uint32(node.FingerPrint),
		walletKey:       walletKey,
		otherKey:        otherKey,
		otherCompressed: otherPub.SerializeCompressed(),
	}
}

// withTapClaim names path under the account fingerprint on input index. The
// path is not the coin's path: a caller can write any child it wants.
func withTapClaim(t *testing.T, b64 string, index int, fp uint32, pub []byte, path []uint32) string {
	t.Helper()
	p, err := psetv2.NewPsetFromBase64(b64)
	require.NoError(t, err)
	u, err := psetv2.NewUpdater(p)
	require.NoError(t, err)
	require.NoError(t, u.AddInTapBip32Derivation(index, psetv2.TapDerivationPathWithPubKey{
		DerivationPathWithPubKey: psetv2.DerivationPathWithPubKey{
			PubKey:               pub,
			MasterKeyFingerprint: fp,
			Bip32Path:            path,
		},
		LeafHashes: [][]byte{bytes.Repeat([]byte{0x11}, 32)},
	}))
	out, err := p.ToBase64()
	require.NoError(t, err)
	return out
}

func schnorrSigs(t *testing.T, b64 string) [][]byte {
	t.Helper()
	p, err := psetv2.NewPsetFromBase64(b64)
	require.NoError(t, err)
	out := make([][]byte, len(p.Inputs))
	for i, in := range p.Inputs {
		if len(in.TapScriptSig) == 0 {
			continue
		}
		require.Len(t, in.TapScriptSig, 1)
		out[i] = append([]byte(nil), in.TapScriptSig[0].PubKey...)
		out[i] = append(out[i], in.TapScriptSig[0].Signature...)
	}
	return out
}

// The partial transaction names child 0/99 of the account. The signature is
// the coin's own key, 0'/0/0, and the counterparty input is not signed.
func TestSignPsetWithSchnorrKeySignsTheLockedCoin(t *testing.T) {
	f := newSchnorrFixture(t, true)
	ptx := withTapClaim(t,
		scopePset(t, takerInput("a"), inOf(f.coin)),
		1, f.fingerprint, f.otherCompressed, []uint32{0, 99},
	)

	signed, err := f.svc.SignPsetWithSchnorrKey(ctx, ptx, uint32(txscript.SigHashDefault))
	require.NoError(t, err)
	sigs := schnorrSigs(t, signed)
	require.Nil(t, sigs[0])
	require.Equal(t, f.walletKey, sigs[1][:32])
	require.NotEqual(t, f.otherKey, sigs[1][:32])
	require.Len(t, sigs[1][32:], 64)

	signed, err = f.svc.SignPsetWithSchnorrKey(ctx, ptx, uint32(txscript.SigHashAll))
	require.NoError(t, err)
	sigs = schnorrSigs(t, signed)
	require.Nil(t, sigs[0])
	require.Equal(t, f.walletKey, sigs[1][:32])
	require.Len(t, sigs[1][32:], 65)
	require.Equal(t, byte(txscript.SigHashAll), sigs[1][len(sigs[1])-1])
}

func TestSignPsetWithSchnorrKeyRejectsSighash(t *testing.T) {
	f := newSchnorrFixture(t, true)
	ptx := withTapClaim(t,
		scopePset(t, takerInput("a"), inOf(f.coin)),
		1, f.fingerprint, f.otherCompressed, []uint32{0, 99},
	)
	for _, sighash := range []txscript.SigHashType{
		txscript.SigHashNone,
		txscript.SigHashSingle,
		txscript.SigHashAnyOneCanPay,
		txscript.SigHashAll | txscript.SigHashAnyOneCanPay,
		txscript.SigHashNone | txscript.SigHashAnyOneCanPay,
		txscript.SigHashSingle | txscript.SigHashAnyOneCanPay,
	} {
		signed, err := f.svc.SignPsetWithSchnorrKey(ctx, ptx, uint32(sighash))
		require.ErrorContains(t, err, "not allowed", sighash)
		require.Empty(t, signed)
	}

	p, err := psetv2.NewPsetFromBase64(ptx)
	require.NoError(t, err)
	p.Inputs[1].SigHashType = txscript.SigHashNone
	baked, err := p.ToBase64()
	require.NoError(t, err)
	signed, err := f.svc.SignPsetWithSchnorrKey(ctx, baked, uint32(txscript.SigHashAll))
	require.ErrorContains(t, err, "not allowed")
	require.Empty(t, signed)
}

func TestSignPsetWithSchnorrKeyRejectsUnauthorizedInputs(t *testing.T) {
	locked := newSchnorrFixture(t, true)
	open := newSchnorrFixture(t, false)
	expired := newSchnorrFixtureWithExpiry(t, true, time.Now().Add(-time.Minute).Unix())
	wrongScript := inOf(locked.coin)
	wrongScript.script = takerInput("elsewhere").script
	claiming := withTapClaim(t, scopePset(t, takerInput("stranger")), 0, locked.fingerprint, locked.otherCompressed, []uint32{0, 5})

	cases := []struct {
		name string
		svc  *application.TransactionService
		ptx  string
		want string
	}{
		{
			"unlocked coin",
			open.svc,
			withTapClaim(t, scopePset(t, inOf(open.coin)), 0, open.fingerprint, open.otherCompressed, []uint32{0, 99}),
			application.ErrForbiddenUnlockedInputs.Error(),
		},
		{
			"expired lock",
			expired.svc,
			withTapClaim(t, scopePset(t, inOf(expired.coin)), 0, expired.fingerprint, expired.otherCompressed, []uint32{0, 99}),
			application.ErrForbiddenUnlockedInputs.Error(),
		},
		{
			"not a coin of the wallet",
			locked.svc,
			claiming,
			"not a coin of this wallet",
		},
		{
			"a wallet coin and an input that names the account",
			locked.svc,
			withTapClaim(t,
				withTapClaim(t, scopePset(t, takerInput("a"), inOf(locked.coin)), 1, locked.fingerprint, locked.otherCompressed, []uint32{0, 99}),
				0, locked.fingerprint, locked.otherCompressed, []uint32{0, 5},
			),
			"not a coin of this wallet",
		},
		{
			"declared at another script",
			locked.svc,
			withTapClaim(t, scopePset(t, wrongScript), 0, locked.fingerprint, locked.otherCompressed, []uint32{0, 99}),
			"declares script",
		},
		{
			"no coin of the wallet",
			locked.svc,
			scopePset(t, takerInput("only")),
			"no wallet utxos found",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signed, err := tc.svc.SignPsetWithSchnorrKey(ctx, tc.ptx, uint32(txscript.SigHashDefault))
			require.ErrorContains(t, err, tc.want)
			require.Empty(t, signed)
		})
	}
}
