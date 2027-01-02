package grpc_handler

import (
	"context"
	"strings"
	"testing"

	pb "github.com/aejkcs50/seqdex/wallet/api-spec/protobuf/gen/go/ocean/v1"
	"github.com/aejkcs50/seqdex/wallet/internal/core/application"
	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	"github.com/stretchr/testify/require"
)

// utxoScanner records the coins it is asked for and, like a node, answers only for those it
// knows, with their txid in lowercase.
type utxoScanner struct {
	ports.BlockchainScanner
	known map[domain.UtxoKey]domain.Utxo
	asked []domain.UtxoKey
}

func (s *utxoScanner) GetUtxos(utxos []domain.Utxo) ([]domain.Utxo, error) {
	found := make([]domain.Utxo, 0, len(utxos))
	for _, u := range utxos {
		s.asked = append(s.asked, u.Key())
		if k, ok := s.known[u.Key()]; ok {
			found = append(found, k)
		}
	}
	return found, nil
}

// mixedCase returns the hex string with every other character in uppercase.
func mixedCase(s string) string {
	b := []byte(s)
	for i := 0; i < len(b); i += 2 {
		b[i] = strings.ToUpper(s[i : i+1])[0]
	}
	return string(b)
}

func TestParseInputsLowercasesTxid(t *testing.T) {
	txid := strings.Repeat("abcdef01", 8)
	for name, in := range map[string]string{
		"lowercase":  txid,
		"uppercase":  strings.ToUpper(txid),
		"mixed case": mixedCase(txid),
	} {
		got, err := parseInputs([]*pb.Input{
			{Txid: in, Index: 256, Script: "0014AB", ScriptsigSize: 1, WitnessSize: 2},
		})
		require.NoError(t, err, name)
		require.Equal(t, []application.Input{
			{TxID: txid, VOut: 256, Script: "0014AB", ScriptSigSize: 1, WitnessSize: 2},
		}, got, name)
	}
}

// The case of a txid does not change the estimate: a coin of the wallet is counted once and is
// not looked up as an external one, and an external coin is looked up under its lowercase txid.
func TestEstimateFeesIgnoresTxidCase(t *testing.T) {
	ctx := context.Background()
	external := domain.UtxoKey{TxID: strings.Repeat("abcdef01", 8), VOut: 1}
	scanner := &utxoScanner{}
	h, mine, other := newHandlerWithScanner(t, scanner)
	scanner.known = map[domain.UtxoKey]domain.Utxo{
		external:   {UtxoKey: external, Value: 1_000_000, Asset: signTestAsset, Script: other.Script},
		mine.Key(): *mine,
	}

	estimate := func(txidCase func(string) string) uint64 {
		t.Helper()
		scanner.asked = nil
		res, err := h.EstimateFees(ctx, &pb.EstimateFeesRequest{Inputs: []*pb.Input{
			{Txid: txidCase(mine.TxID), Index: mine.VOut},
			{Txid: txidCase(external.TxID), Index: external.VOut},
		}})
		require.NoError(t, err)
		require.Equal(t, []domain.UtxoKey{external}, scanner.asked)
		return res.GetFeeAmount()
	}

	want := estimate(strings.ToLower)
	require.NotZero(t, want)
	require.Equal(t, want, estimate(strings.ToUpper))
	require.Equal(t, want, estimate(mixedCase))
}
