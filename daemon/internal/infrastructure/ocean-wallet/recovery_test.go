package oceanwallet

import (
	"context"
	"net"
	"testing"
	"time"

	pb "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/ocean/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

type recoveryServer struct {
	pb.UnimplementedRecoveryServiceServer
}

func (recoveryServer) GetUtxos(_ context.Context, r *pb.GetUtxosRequest) (*pb.GetUtxosResponse, error) {
	in := r.GetInputs()[0]
	return &pb.GetUtxosResponse{Utxos: []*pb.Utxo{{Txid: in.Txid, Index: in.Index, SpentStatus: &pb.UtxoStatus{Txid: "spending", BlockInfo: &pb.BlockDetails{Hash: "block", Height: 12, Timestamp: 123}}}}}, nil
}
func (recoveryServer) ListTransactions(_ *pb.ListTransactionsRequest, s pb.RecoveryService_ListTransactionsServer) error {
	return s.Send(&pb.TransactionNotificationsResponse{Txid: "spending", Txhex: "transaction", AccountNames: []string{"account"}, EventType: pb.TxEventType_TX_EVENT_TYPE_CONFIRMED, BlockDetails: &pb.BlockDetails{Hash: "block", Height: 12, Timestamp: 123}})
}
func TestRecoveryAdapterPreservesSpendAndConfirmation(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	pb.RegisterRecoveryServiceServer(srv, recoveryServer{})
	go srv.Serve(lis)
	defer srv.Stop()
	conn, err := grpc.Dial(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer conn.Close()
	s := &service{conn: conn}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	coins, err := s.GetUtxos(ctx, []ports.Utxo{utxoInfo{&pb.Utxo{Txid: "input", Index: 2}}})
	require.NoError(t, err)
	require.Len(t, coins, 1)
	require.Equal(t, "spending", coins[0].GetSpentStatus().GetTxid())
	require.Equal(t, int64(123), coins[0].GetSpentStatus().GetBlockInfo().GetTimestamp())
	var history []ports.WalletTxNotification
	require.NoError(t, s.ListTransactions(ctx, func(n ports.WalletTxNotification) { history = append(history, n) }))
	require.Len(t, history, 1)
	require.True(t, history[0].GetEventType().IsConfirmed())
	require.Equal(t, []string{"account"}, history[0].GetAccountNames())
	cancel()
	require.Error(t, s.ListTransactions(ctx, func(ports.WalletTxNotification) { t.Fatal("called after cancellation") }))
}

type legacyNotifications struct {
	pb.UnimplementedNotificationServiceServer
	send chan struct{}
}

func (l legacyNotifications) TransactionNotifications(_ *pb.TransactionNotificationsRequest, s pb.NotificationService_TransactionNotificationsServer) error {
	select {
	case <-l.send:
		return s.Send(&pb.TransactionNotificationsResponse{Txid: "late"})
	case <-s.Context().Done():
		return s.Context().Err()
	}
}
func TestLegacySubscriptionTimeoutKeepsStreamAlive(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	defer server.Stop()
	send := make(chan struct{})
	pb.RegisterNotificationServiceServer(server, legacyNotifications{send: send})
	go server.Serve(lis)
	conn, err := grpc.Dial(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	stream, err := pb.NewNotificationServiceClient(conn).TransactionNotifications(ctx, &pb.TransactionNotificationsRequest{})
	require.NoError(t, err)
	require.NoError(t, waitSubscriptionHeader(ctx, stream.Header, time.Millisecond))
	require.NoError(t, ctx.Err())
	close(send)
	got, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, "late", got.GetTxid())
}

type pagedRecoveryServer struct {
	pb.UnimplementedRecoveryServiceServer
	requests chan *pb.ListTransactionsRequest
}

func (s pagedRecoveryServer) ListTransactions(req *pb.ListTransactionsRequest, stream pb.RecoveryService_ListTransactionsServer) error {
	s.requests <- req
	if err := stream.SendHeader(metadata.Pairs("ocean-recovery-pagination", "1", "ocean-recovery-height", "40")); err != nil {
		return err
	}
	count := 1
	if req.GetMinBlockHeight() == 0 && req.GetPageNumber() == 0 {
		count = 500
	}
	height, account := uint64(100), "fast"
	if req.GetMinBlockHeight() > 0 {
		height, account = 40, "slow"
		if req.GetMinBlockHeight() > height {
			return nil
		}
	}
	for i := 0; i < count; i++ {
		if err := stream.Send(&pb.TransactionNotificationsResponse{AccountNames: []string{account}, BlockDetails: &pb.BlockDetails{Height: height}}); err != nil {
			return err
		}
	}
	return nil
}
func TestRecoveryPagesAndUsesReorgLookback(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	defer srv.Stop()
	requests := make(chan *pb.ListTransactionsRequest, 3)
	pb.RegisterRecoveryServiceServer(srv, pagedRecoveryServer{requests: requests})
	go srv.Serve(lis)
	conn, err := grpc.Dial(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer conn.Close()
	s := &service{conn: conn}
	count := 0
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	require.NoError(t, s.ListTransactions(ctx, func(ports.WalletTxNotification) { count++ }))
	require.Equal(t, 501, count)
	first, second := <-requests, <-requests
	require.Equal(t, uint32(500), first.GetPageSize())
	require.Equal(t, uint32(1), second.GetPageNumber())
	count = 0
	require.NoError(t, s.ListTransactions(ctx, func(n ports.WalletTxNotification) {
		count++
		require.Equal(t, []string{"slow"}, n.GetAccountNames())
		require.Equal(t, uint64(40), n.GetBlockDetails().GetHeight())
	}))
	require.Equal(t, 1, count)
	require.Equal(t, uint64(34), (<-requests).GetMinBlockHeight())
}
