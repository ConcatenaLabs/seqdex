package oceanwallet

import (
	"context"
	"net"
	"strings"
	"testing"

	pb "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/ocean/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type largeUtxoServer struct {
	pb.UnimplementedAccountServiceServer
	utxos []*pb.Utxo
}

func (s *largeUtxoServer) ListUtxos(context.Context, *pb.ListUtxosRequest) (*pb.ListUtxosResponse, error) {
	return &pb.ListUtxosResponse{
		SpendableUtxos: &pb.Utxos{Utxos: s.utxos},
	}, nil
}

func TestWalletDialOptionsReceivesLargeListUtxosResponse(t *testing.T) {
	// Exceed the 4 MiB default gRPC client receive ceiling (matches the ~7 MiB
	// responses observed on busy maker accounts).
	const count = 7500
	script := strings.Repeat("a", 800)
	utxos := make([]*pb.Utxo, count)
	for i := range utxos {
		utxos[i] = &pb.Utxo{
			Txid:   "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			Index:  uint32(i),
			Asset:  "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
			Value:  1000,
			Script: script,
		}
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	pb.RegisterAccountServiceServer(srv, &largeUtxoServer{utxos: utxos})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	// Confirm the default client receive limit rejects the payload.
	defaultConn, err := grpc.Dial(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = defaultConn.Close() })
	_, _, err = newAccount(defaultConn).ListUtxos(context.Background(), "large")
	require.Error(t, err)
	require.Equal(t, codes.ResourceExhausted, status.Code(err))

	// Confirm walletDialOptions accepts it cleanly.
	conn, err := grpc.Dial(lis.Addr().String(), walletDialOptions()...)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	spendable, locked, err := newAccount(conn).ListUtxos(context.Background(), "large")
	require.NoError(t, err)
	require.Len(t, spendable, count)
	require.Empty(t, locked)
}
