package grpc_handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	pb "github.com/aejkcs50/seqdex/wallet/api-spec/protobuf/gen/go/ocean/v1"
	"github.com/aejkcs50/seqdex/wallet/internal/core/application"
	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	store "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/mnemonic-store/in-memory"
	dbbadger "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/badger"
	"github.com/aejkcs50/seqdex/wallet/pkg/seqnet"
	"github.com/stretchr/testify/require"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/psetv2"
	elementstx "github.com/vulpemventures/go-elements/transaction"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const signTestAsset = "5ac9f65c0efcc4775e0baec4ec03abdde22473cd3cf33c0419ca290e0751b225"

var signTestMnemonic = []string{
	"leave", "dice", "fine", "decrease", "dune", "ribbon", "ocean", "earn",
	"lunar", "account", "silver", "admit", "cheap", "fringe", "disorder", "trade",
	"because", "trade", "steak", "clock", "grace", "video", "jacket", "equal",
}

// plainCypher keeps the mnemonic as is: the real one's key stretching only
// slows these tests down.
type plainCypher struct{}

func (plainCypher) Encrypt(mnemonic, _ []byte) ([]byte, error)  { return mnemonic, nil }
func (plainCypher) Decrypt(encrypted, _ []byte) ([]byte, error) { return encrypted, nil }

// A wallet with one account holding two locked coins: the one a swap selected
// (mine) and one an earlier swap selected.
func newSignHandler(t *testing.T) (pb.TransactionServiceServer, *domain.Utxo, *domain.Utxo) {
	t.Helper()
	return newHandlerWithScanner(t, nil)
}

func newHandlerWithScanner(
	t *testing.T, scanner ports.BlockchainScanner,
) (pb.TransactionServiceServer, *domain.Utxo, *domain.Utxo) {
	t.Helper()
	ctx := context.Background()
	domain.MnemonicCypher = plainCypher{}
	domain.MnemonicStore = store.NewInMemoryMnemonicStore()
	net, _ := seqnet.ByName(seqnet.Regtest)
	net.AssetID = signTestAsset

	rm, err := dbbadger.NewRepoManager("", nil)
	require.NoError(t, err)
	w, err := domain.NewWallet(signTestMnemonic, "password", "m/84'/1'", net.Name, 1, nil)
	require.NoError(t, err)
	require.NoError(t, rm.WalletRepository().CreateWallet(ctx, w))
	require.NoError(t, rm.WalletRepository().UpdateWallet(ctx, func(w *domain.Wallet) (*domain.Wallet, error) {
		w.Unlock("password")
		_, err := w.CreateAccount("market", 0, false)
		return w, err
	}))
	addrs, err := rm.WalletRepository().DeriveNextExternalAddressesForAccount(ctx, "market", 2)
	require.NoError(t, err)
	coins := make([]*domain.Utxo, 0, 2)
	for _, a := range addrs {
		script, _ := hex.DecodeString(a.Script)
		h := sha256.Sum256([]byte(a.Address))
		coins = append(coins, &domain.Utxo{
			UtxoKey: domain.UtxoKey{TxID: hex.EncodeToString(h[:]), VOut: 0},
			Value:   1_000_000, Asset: signTestAsset, Script: script,
			AccountName: a.Account, ConfirmedStatus: domain.UtxoStatus{BlockHeight: 1},
		})
	}
	_, err = rm.UtxoRepository().AddUtxos(ctx, coins)
	require.NoError(t, err)
	now := time.Now()
	_, err = rm.UtxoRepository().LockUtxos(
		ctx, []domain.UtxoKey{coins[0].Key(), coins[1].Key()}, now.Unix(), now.Add(time.Hour).Unix(),
	)
	require.NoError(t, err)

	svc := application.NewTransactionService(rm, scanner, &net, time.Hour, 450)
	return NewTransactionHandler(svc), coins[0], coins[1]
}

func signTestPset(t *testing.T, coins ...*domain.Utxo) string {
	t.Helper()
	taker := sha256.Sum256([]byte("taker"))
	takerScript := append([]byte{0x00, 0x14}, taker[:20]...)
	ins := []psetv2.InputArgs{{Txid: hex.EncodeToString(taker[:]), TxIndex: 0}}
	for _, c := range coins {
		ins = append(ins, psetv2.InputArgs{Txid: c.TxID, TxIndex: c.VOut})
	}
	p, err := psetv2.New(ins, []psetv2.OutputArgs{{Asset: signTestAsset, Amount: 1_000, Script: takerScript}}, nil)
	require.NoError(t, err)
	u, _ := psetv2.NewUpdater(p)
	asset, _ := elementsutil.AssetHashToBytes(signTestAsset)
	value, _ := elementsutil.ValueToBytes(1_000_000)
	require.NoError(t, u.AddInWitnessUtxo(0, elementstx.NewTxOutput(asset, value, takerScript)))
	for i, c := range coins {
		require.NoError(t, u.AddInWitnessUtxo(i+1, elementstx.NewTxOutput(asset, value, c.Script)))
	}
	b64, err := p.ToBase64()
	require.NoError(t, err)
	return b64
}

func signedFlags(t *testing.T, b64 string) []bool {
	t.Helper()
	p, err := psetv2.NewPsetFromBase64(b64)
	require.NoError(t, err)
	out := make([]bool, len(p.Inputs))
	for i, in := range p.Inputs {
		out[i] = len(in.PartialSigs) > 0
	}
	return out
}

// SignPsetRequest.inputs_to_sign reaches the wallet: with it, the wallet signs
// the named coin only and refuses a pset also spending another coin of its
// own; without it, the original behavior (every locked coin) stands.
func TestSignPsetHonorsInputsToSign(t *testing.T) {
	ctx := context.Background()
	h, mine, earlier := newSignHandler(t)
	named := []*pb.Input{{Txid: strings.ToUpper(mine.TxID), Index: mine.VOut}}

	res, err := h.SignPset(ctx, &pb.SignPsetRequest{Pset: signTestPset(t, mine), InputsToSign: named})
	require.NoError(t, err)
	require.Equal(t, []bool{false, true}, signedFlags(t, res.GetPset()))

	_, err = h.SignPset(ctx, &pb.SignPsetRequest{Pset: signTestPset(t, mine, earlier), InputsToSign: named})
	require.ErrorContains(t, err, "a coin of this wallet")

	res, err = h.SignPset(ctx, &pb.SignPsetRequest{Pset: signTestPset(t, mine, earlier)})
	require.NoError(t, err)
	require.Equal(t, []bool{false, true, true}, signedFlags(t, res.GetPset()))
}

func TestSignPsetRefusesMalformedInputsToSign(t *testing.T) {
	h, mine, _ := newSignHandler(t)
	for name, in := range map[string]*pb.Input{
		"empty txid": {Txid: "", Index: 0},
		"short txid": {Txid: "abcd", Index: 0},
		"not hex":    {Txid: strings.Repeat("zz", 32), Index: 0},
	} {
		_, err := h.SignPset(context.Background(), &pb.SignPsetRequest{
			Pset: signTestPset(t, mine), InputsToSign: []*pb.Input{in},
		})
		require.Equal(t, codes.InvalidArgument, status.Code(err), name)
	}
}
