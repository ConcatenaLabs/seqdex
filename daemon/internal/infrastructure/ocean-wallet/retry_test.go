package oceanwallet

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/ocean/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/resolver"
	"google.golang.org/grpc/resolver/manual"
	"google.golang.org/grpc/status"
)

type retryTestServer struct {
	fakeWallet
	pb.UnimplementedAccountServiceServer
	pb.UnimplementedTransactionServiceServer
	pb.UnimplementedRecoveryServiceServer

	mu         sync.Mutex
	failures   map[string][]codes.Code
	attempts   map[string]*atomic.Int32
	pushbackMs map[string]string
}

func newRetryTestServer() *retryTestServer {
	return &retryTestServer{
		fakeWallet: fakeWallet{txs: make(chan string, 1)},
		failures:   make(map[string][]codes.Code),
		attempts:   make(map[string]*atomic.Int32),
		pushbackMs: make(map[string]string),
	}
}

func (s *retryTestServer) setFailures(method string, errs ...codes.Code) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures[method] = append([]codes.Code(nil), errs...)
	s.attempts[method] = &atomic.Int32{}
	delete(s.pushbackMs, method)
}

func (s *retryTestServer) setPushback(method, ms string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pushbackMs[method] = ms
}

func (s *retryTestServer) recordAndMaybeFail(method string) error {
	s.mu.Lock()
	counter, ok := s.attempts[method]
	if !ok {
		counter = &atomic.Int32{}
		s.attempts[method] = counter
	}
	idx := int(counter.Add(1)) - 1
	errs := s.failures[method]
	s.mu.Unlock()
	if idx < len(errs) {
		return status.Errorf(errs[idx], "injected %s on attempt %d", errs[idx], idx+1)
	}
	return nil
}

func (s *retryTestServer) attemptCount(method string) int {
	s.mu.Lock()
	counter := s.attempts[method]
	s.mu.Unlock()
	if counter == nil {
		return 0
	}
	return int(counter.Load())
}

func (s *retryTestServer) Status(context.Context, *pb.StatusRequest) (*pb.StatusResponse, error) {
	if err := s.recordAndMaybeFail("Status"); err != nil {
		return nil, err
	}
	return &pb.StatusResponse{Initialized: true, Unlocked: true}, nil
}

func (s *retryTestServer) Balance(ctx context.Context, _ *pb.BalanceRequest) (*pb.BalanceResponse, error) {
	s.mu.Lock()
	pbMs := s.pushbackMs["Balance"]
	s.mu.Unlock()
	if pbMs != "" {
		_ = grpc.SetTrailer(ctx, metadata.Pairs("grpc-retry-pushback-ms", pbMs))
	}
	if err := s.recordAndMaybeFail("Balance"); err != nil {
		return nil, err
	}
	return &pb.BalanceResponse{
		Balance: map[string]*pb.BalanceInfo{
			"asset": {ConfirmedBalance: 42, TotalBalance: 42},
		},
	}, nil
}

func (s *retryTestServer) ListUtxos(context.Context, *pb.ListUtxosRequest) (*pb.ListUtxosResponse, error) {
	if err := s.recordAndMaybeFail("ListUtxos"); err != nil {
		return nil, err
	}
	return &pb.ListUtxosResponse{
		SpendableUtxos: &pb.Utxos{
			Utxos: []*pb.Utxo{{Txid: "tx1", Index: 0, Value: 100}},
		},
	}, nil
}

func (s *retryTestServer) ListAddresses(context.Context, *pb.ListAddressesRequest) (*pb.ListAddressesResponse, error) {
	if err := s.recordAndMaybeFail("ListAddresses"); err != nil {
		return nil, err
	}
	return &pb.ListAddressesResponse{Addresses: []string{"addr1"}}, nil
}

func (s *retryTestServer) DeriveAddresses(context.Context, *pb.DeriveAddressesRequest) (*pb.DeriveAddressesResponse, error) {
	if err := s.recordAndMaybeFail("DeriveAddresses"); err != nil {
		return nil, err
	}
	return &pb.DeriveAddressesResponse{Addresses: []string{"derived1"}}, nil
}

func (s *retryTestServer) GetInfo(context.Context, *pb.GetInfoRequest) (*pb.GetInfoResponse, error) {
	if err := s.recordAndMaybeFail("GetInfo"); err != nil {
		return nil, err
	}
	return &pb.GetInfoResponse{Network: pb.GetInfoResponse_NETWORK_REGTEST}, nil
}

func (s *retryTestServer) GetTransaction(context.Context, *pb.GetTransactionRequest) (*pb.GetTransactionResponse, error) {
	if err := s.recordAndMaybeFail("GetTransaction"); err != nil {
		return nil, err
	}
	return &pb.GetTransactionResponse{TxHex: "deadbeef"}, nil
}

func (s *retryTestServer) EstimateFees(context.Context, *pb.EstimateFeesRequest) (*pb.EstimateFeesResponse, error) {
	if err := s.recordAndMaybeFail("EstimateFees"); err != nil {
		return nil, err
	}
	return &pb.EstimateFeesResponse{FeeAmount: 500}, nil
}

func (s *retryTestServer) GetUtxos(context.Context, *pb.GetUtxosRequest) (*pb.GetUtxosResponse, error) {
	if err := s.recordAndMaybeFail("GetUtxos"); err != nil {
		return nil, err
	}
	return &pb.GetUtxosResponse{
		WalletUnlocked:  true,
		SyncedBlockTime: 100,
		Utxos:           []*pb.Utxo{{Txid: "tx1", Index: 1}},
	}, nil
}

func (s *retryTestServer) SelectUtxos(context.Context, *pb.SelectUtxosRequest) (*pb.SelectUtxosResponse, error) {
	if err := s.recordAndMaybeFail("SelectUtxos"); err != nil {
		return nil, err
	}
	return &pb.SelectUtxosResponse{}, nil
}

func (s *retryTestServer) LockUtxos(context.Context, *pb.LockUtxosRequest) (*pb.LockUtxosResponse, error) {
	if err := s.recordAndMaybeFail("LockUtxos"); err != nil {
		return nil, err
	}
	return &pb.LockUtxosResponse{}, nil
}

func (s *retryTestServer) SignPset(context.Context, *pb.SignPsetRequest) (*pb.SignPsetResponse, error) {
	if err := s.recordAndMaybeFail("SignPset"); err != nil {
		return nil, err
	}
	return &pb.SignPsetResponse{Pset: "signed"}, nil
}

func (s *retryTestServer) Transfer(context.Context, *pb.TransferRequest) (*pb.TransferResponse, error) {
	if err := s.recordAndMaybeFail("Transfer"); err != nil {
		return nil, err
	}
	return &pb.TransferResponse{TxHex: "txhex"}, nil
}

func (s *retryTestServer) BroadcastTransaction(context.Context, *pb.BroadcastTransactionRequest) (*pb.BroadcastTransactionResponse, error) {
	if err := s.recordAndMaybeFail("BroadcastTransaction"); err != nil {
		return nil, err
	}
	return &pb.BroadcastTransactionResponse{Txid: "txid"}, nil
}

func startRetryTestService(t *testing.T, srvImpl *retryTestServer) (ports.WalletService, *service) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	pb.RegisterWalletServiceServer(srv, srvImpl)
	pb.RegisterNotificationServiceServer(srv, srvImpl)
	pb.RegisterAccountServiceServer(srv, srvImpl)
	pb.RegisterTransactionServiceServer(srv, srvImpl)
	pb.RegisterRecoveryServiceServer(srv, srvImpl)
	go srv.Serve(lis)
	t.Cleanup(srv.Stop)

	w, err := NewService(lis.Addr().String())
	require.NoError(t, err)
	t.Cleanup(w.Close)
	return w, w.(*service)
}

func TestReadRPCsRetryTransientResourceExhaustedAndUnavailable(t *testing.T) {
	srvImpl := newRetryTestServer()
	w, svc := startRetryTestService(t, srvImpl)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Balance recovers from two transient RESOURCE_EXHAUSTED responses.
	srvImpl.setFailures("Balance", codes.ResourceExhausted, codes.ResourceExhausted)
	bal, err := w.Account().GetBalance(ctx, "acct")
	require.NoError(t, err)
	require.Equal(t, uint64(42), bal["asset"].GetConfirmedBalance())
	require.Equal(t, 3, srvImpl.attemptCount("Balance"))

	// ListUtxos recovers from two transient UNAVAILABLE responses.
	srvImpl.setFailures("ListUtxos", codes.Unavailable, codes.Unavailable)
	spendable, _, err := w.Account().ListUtxos(ctx, "acct")
	require.NoError(t, err)
	require.Len(t, spendable, 1)
	require.Equal(t, 3, srvImpl.attemptCount("ListUtxos"))

	// ListAddresses recovers from mixed RESOURCE_EXHAUSTED and UNAVAILABLE.
	srvImpl.setFailures("ListAddresses", codes.ResourceExhausted, codes.Unavailable)
	addrs, err := w.Account().ListAddresses(ctx, "acct")
	require.NoError(t, err)
	require.Equal(t, []string{"addr1"}, addrs)
	require.Equal(t, 3, srvImpl.attemptCount("ListAddresses"))

	// Other safe read RPCs also retry once on transient errors.
	srvImpl.setFailures("Status", codes.Unavailable, codes.ResourceExhausted)
	st, err := w.Wallet().Status(ctx)
	require.NoError(t, err)
	require.True(t, st.IsUnlocked())
	require.Equal(t, 3, srvImpl.attemptCount("Status"))

	srvImpl.setFailures("GetInfo", codes.Unavailable)
	info, err := w.Wallet().Info(ctx)
	require.NoError(t, err)
	require.Equal(t, "regtest", info.GetNetwork())
	require.Equal(t, 2, srvImpl.attemptCount("GetInfo"))

	srvImpl.setFailures("GetTransaction", codes.ResourceExhausted)
	txHex, err := w.Transaction().GetTransaction(ctx, "tx1")
	require.NoError(t, err)
	require.Equal(t, "deadbeef", txHex)
	require.Equal(t, 2, srvImpl.attemptCount("GetTransaction"))

	srvImpl.setFailures("EstimateFees", codes.ResourceExhausted)
	fee, err := w.Transaction().EstimateFees(ctx, nil, nil, 100)
	require.NoError(t, err)
	require.Equal(t, uint64(500), fee)
	require.Equal(t, 2, srvImpl.attemptCount("EstimateFees"))

	srvImpl.setFailures("GetUtxos", codes.Unavailable)
	utxos, err := svc.GetUtxos(ctx, []ports.Utxo{utxoInfo{&pb.Utxo{Txid: "tx1", Index: 1}}})
	require.NoError(t, err)
	require.Len(t, utxos, 1)
	require.Equal(t, 2, srvImpl.attemptCount("GetUtxos"))

	// Retries are strictly bounded to maxAttempts (4).
	srvImpl.setFailures(
		"Balance",
		codes.ResourceExhausted,
		codes.ResourceExhausted,
		codes.ResourceExhausted,
		codes.ResourceExhausted,
		codes.ResourceExhausted,
	)
	_, err = w.Account().GetBalance(ctx, "acct")
	require.Equal(t, codes.ResourceExhausted, status.Code(err))
	require.Equal(t, 4, srvImpl.attemptCount("Balance"))

	// Non-retryable status codes fail on the first attempt without retry.
	srvImpl.setFailures("Balance", codes.InvalidArgument)
	_, err = w.Account().GetBalance(ctx, "acct")
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Equal(t, 1, srvImpl.attemptCount("Balance"))

	// Caller deadline stops retries during backoff rather than exhausting all attempts.
	// Use deterministic server retry pushback so randomized jitter cannot race the deadline.
	srvImpl.setFailures(
		"Balance",
		codes.ResourceExhausted,
		codes.ResourceExhausted,
		codes.ResourceExhausted,
		codes.ResourceExhausted,
	)
	srvImpl.setPushback("Balance", "5000")
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer shortCancel()
	_, err = w.Account().GetBalance(shortCtx, "acct")
	require.Equal(t, codes.DeadlineExceeded, status.Code(err))
	require.Equal(t, 1, srvImpl.attemptCount("Balance"))
}

func TestResolverServiceConfigCannotOverrideReadOnlyRetryPolicy(t *testing.T) {
	srvImpl := newRetryTestServer()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer()
	pb.RegisterWalletServiceServer(srv, srvImpl)
	pb.RegisterNotificationServiceServer(srv, srvImpl)
	pb.RegisterAccountServiceServer(srv, srvImpl)
	pb.RegisterTransactionServiceServer(srv, srvImpl)
	go srv.Serve(lis)
	t.Cleanup(srv.Stop)

	r := manual.NewBuilderWithScheme("oceanretrytest")
	defer r.Close()

	// Inject a resolver service config that attempts to enable retries on Transfer.
	opts := append(walletDialOptions(), grpc.WithResolvers(r))
	conn, err := grpc.Dial(r.Scheme()+":///wallet", opts...)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	parsed := r.CC.ParseServiceConfig(`{
		"methodConfig": [{
			"name": [{"service": "ocean.v1.TransactionService", "method": "Transfer"}],
			"retryPolicy": {
				"maxAttempts": 4,
				"initialBackoff": "0.05s",
				"maxBackoff": "0.2s",
				"backoffMultiplier": 2,
				"retryableStatusCodes": ["RESOURCE_EXHAUSTED", "UNAVAILABLE"]
			}
		}]
	}`)
	require.Nil(t, parsed.Err)
	r.UpdateState(resolver.State{
		Addresses:     []resolver.Address{{Addr: lis.Addr().String()}},
		ServiceConfig: parsed,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Embedded allowlist remains active: Balance retries, Transfer does NOT.
	srvImpl.setFailures("Balance", codes.ResourceExhausted)
	bal, err := newAccount(conn).GetBalance(ctx, "acct")
	require.NoError(t, err)
	require.Equal(t, uint64(42), bal["asset"].GetConfirmedBalance())
	require.Equal(t, 2, srvImpl.attemptCount("Balance"))

	srvImpl.setFailures("Transfer", codes.ResourceExhausted, codes.ResourceExhausted)
	_, err = newTx(conn).Transfer(ctx, "acct", nil, 100)
	require.Equal(t, codes.ResourceExhausted, status.Code(err))
	require.Equal(t, 1, srvImpl.attemptCount("Transfer"))
}

func TestMutatingRPCsNeverAutoRetry(t *testing.T) {
	srvImpl := newRetryTestServer()
	w, _ := startRetryTestService(t, srvImpl)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for _, code := range []codes.Code{codes.ResourceExhausted, codes.Unavailable} {
		srvImpl.setFailures("Transfer", code, code)
		_, err := w.Transaction().Transfer(ctx, "acct", nil, 100)
		require.Equal(t, code, status.Code(err), "Transfer %v", code)
		require.Equal(t, 1, srvImpl.attemptCount("Transfer"), "Transfer must never auto-retry on %v", code)

		srvImpl.setFailures("BroadcastTransaction", code, code)
		_, err = w.Transaction().BroadcastTransaction(ctx, "deadbeef")
		require.Equal(t, code, status.Code(err), "BroadcastTransaction %v", code)
		require.Equal(t, 1, srvImpl.attemptCount("BroadcastTransaction"), "BroadcastTransaction must never auto-retry on %v", code)

		srvImpl.setFailures("SelectUtxos", code, code)
		_, _, _, err = w.Transaction().SelectUtxos(ctx, "acct", "asset", 100)
		require.Equal(t, code, status.Code(err), "SelectUtxos %v", code)
		require.Equal(t, 1, srvImpl.attemptCount("SelectUtxos"), "SelectUtxos must never auto-retry on %v", code)

		srvImpl.setFailures("LockUtxos", code, code)
		err = w.Transaction().LockUtxos(ctx, "acct", []ports.Utxo{utxoInfo{&pb.Utxo{Txid: "tx1", Index: 0}}})
		require.Equal(t, code, status.Code(err), "LockUtxos %v", code)
		require.Equal(t, 1, srvImpl.attemptCount("LockUtxos"), "LockUtxos must never auto-retry on %v", code)

		srvImpl.setFailures("DeriveAddresses", code, code)
		_, err = w.Account().DeriveAddresses(ctx, "acct", 1)
		require.Equal(t, code, status.Code(err), "DeriveAddresses %v", code)
		require.Equal(t, 1, srvImpl.attemptCount("DeriveAddresses"), "DeriveAddresses must never auto-retry on %v", code)

		srvImpl.setFailures("SignPset", code, code)
		_, err = w.Transaction().SignPset(ctx, "pset", false, []ports.UtxoKey{utxoInfo{&pb.Utxo{Txid: "tx1", Index: 0}}})
		require.Equal(t, code, status.Code(err), "SignPset %v", code)
		require.Equal(t, 1, srvImpl.attemptCount("SignPset"), "SignPset must never auto-retry on %v", code)
	}
}
