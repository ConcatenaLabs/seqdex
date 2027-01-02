package grpc_handler

import (
	"context"
	"strings"
	"testing"

	pb "github.com/aejkcs50/seqdex/wallet/api-spec/protobuf/gen/go/ocean/v1"
	"github.com/aejkcs50/seqdex/wallet/internal/core/application"
	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/inmemory"
	"github.com/stretchr/testify/require"
)

// The same txid as the wallet stores it and as a client may write it.
var (
	storedTxid = strings.Repeat("abcdef01", 8)
	txidCases  = map[string]string{
		"lowercase":  storedTxid,
		"uppercase":  strings.ToUpper(storedTxid),
		"mixed case": strings.Repeat("aBcDEf01", 8),
	}
)

// keyRecorder records the keys the coins are asked for. UtxoKey.Hash ignores
// the case of the txid, so finding the coin does not show that the key was built
// with the lowercase one.
type keyRecorder struct {
	domain.UtxoRepository
	asked []domain.UtxoKey
}

func (r *keyRecorder) GetUtxosByKey(
	ctx context.Context, keys []domain.UtxoKey,
) ([]*domain.Utxo, error) {
	r.asked = append(r.asked, keys...)
	return r.UtxoRepository.GetUtxosByKey(ctx, keys)
}

type keyRecordingRepoManager struct {
	ports.RepoManager
	utxos *keyRecorder
}

func (m keyRecordingRepoManager) UtxoRepository() domain.UtxoRepository { return m.utxos }

func TestGetUtxosLowercasesTxid(t *testing.T) {
	ctx := context.Background()
	key := domain.UtxoKey{TxID: storedTxid, VOut: 256}
	rm := inmemory.NewRepoManager()
	require.NoError(t, rm.WalletRepository().CreateWallet(ctx, &domain.Wallet{}))
	_, err := rm.UtxoRepository().AddUtxos(ctx, []*domain.Utxo{{UtxoKey: key, Value: 1_000}})
	require.NoError(t, err)

	for name, txid := range txidCases {
		t.Run(name, func(t *testing.T) {
			recorder := &keyRecorder{UtxoRepository: rm.UtxoRepository()}
			h := NewRecoveryHandler(application.NewTransactionService(
				keyRecordingRepoManager{rm, recorder}, nil, nil, 0, 0,
			))
			res, err := h.GetUtxos(ctx, &pb.GetUtxosRequest{
				Inputs: []*pb.Input{{Txid: txid, Index: key.VOut}},
			})
			require.NoError(t, err)
			require.Equal(t, []domain.UtxoKey{key}, recorder.asked)
			require.Len(t, res.GetUtxos(), 1)
			require.Equal(t, storedTxid, res.GetUtxos()[0].GetTxid())
			require.Equal(t, key.VOut, res.GetUtxos()[0].GetIndex())
		})
	}
}

// txScanner answers for any transaction and records the txids it is asked for.
type txScanner struct {
	ports.BlockchainScanner
	asked []string
}

func (s *txScanner) GetTransactions(txids []string) ([]domain.Transaction, error) {
	s.asked = append(s.asked, txids...)
	return []domain.Transaction{{TxID: txids[0], TxHex: "from node"}}, nil
}

// A transaction of the wallet is found however its txid is written, and one the
// wallet does not hold is looked up on the node under its lowercase txid.
func TestGetTransactionLowercasesTxid(t *testing.T) {
	ctx := context.Background()
	withTx := inmemory.NewRepoManager()
	_, err := withTx.TransactionRepository().AddTransaction(ctx, &domain.Transaction{
		TxID: storedTxid, TxHex: "from wallet",
	})
	require.NoError(t, err)

	for name, txid := range txidCases {
		t.Run(name, func(t *testing.T) {
			req := &pb.GetTransactionRequest{Txid: txid}

			scanner := &txScanner{}
			h := NewTransactionHandler(application.NewTransactionService(withTx, scanner, nil, 0, 0))
			res, err := h.GetTransaction(ctx, req)
			require.NoError(t, err)
			require.Equal(t, "from wallet", res.GetTxHex())
			require.Empty(t, scanner.asked)

			h = NewTransactionHandler(
				application.NewTransactionService(inmemory.NewRepoManager(), scanner, nil, 0, 0),
			)
			res, err = h.GetTransaction(ctx, req)
			require.NoError(t, err)
			require.Equal(t, "from node", res.GetTxHex())
			require.Equal(t, []string{storedTxid}, scanner.asked)
		})
	}
}
