package grpc_interface

import (
	"context"
	"net"
	"sync"
	"testing"

	pb "github.com/aejkcs50/seqdex/wallet/api-spec/protobuf/gen/go/ocean/v1"
	"github.com/aejkcs50/seqdex/wallet/internal/core/application"
	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	cypher_aes128 "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/mnemonic-cypher/aes128"
	mnemonicstore "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/mnemonic-store/in-memory"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/storage/db/inmemory"
	grpc_handler "github.com/aejkcs50/seqdex/wallet/internal/interfaces/grpc/handler"
	"github.com/aejkcs50/seqdex/wallet/pkg/seqnet"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

type stubHealthScanner struct {
	ports.BlockchainScanner
	mu      sync.Mutex
	healthy bool
	reason  string
}

func (s *stubHealthScanner) ScannerHealth() (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.healthy, s.reason
}

func (s *stubHealthScanner) set(healthy bool, reason string) {
	s.mu.Lock()
	s.healthy = healthy
	s.reason = reason
	s.mu.Unlock()
}

func (s *stubHealthScanner) GetLatestBlock() ([]byte, uint32, error) {
	return make([]byte, 32), 10, nil
}
func (s *stubHealthScanner) WatchForAccount(string, uint32, []domain.AddressInfo) {}

// Both grpc.health.v1.Health and ocean.v1.WalletService/Status reflect scanner
// stalls: when scanners stop advancing behind the tip, Health answers
// NOT_SERVING and Status answers synced=false; once scanning resumes they flip
// back to SERVING and synced=true.
func TestHealthAndStatusReflectScannerStall(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lis.Close()

	domain.MnemonicCypher = cypher_aes128.NewAES128Cypher()
	domain.MnemonicStore = mnemonicstore.NewInMemoryMnemonicStore()
	repoMgr := inmemory.NewRepoManager()
	sc := &stubHealthScanner{healthy: true}
	ws := application.NewWalletService(repoMgr, sc, "m/84'/1'", &seqnet.SequentiaRegtest, application.BuildInfo{})
	mnemonic, err := ws.GenSeed(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.CreateWallet(context.Background(), mnemonic, "pass"); err != nil {
		t.Fatal(err)
	}

	chClose := make(chan struct{})
	defer close(chClose)
	srv := grpc.NewServer()
	pb.RegisterWalletServiceServer(srv, grpc_handler.NewWalletHandler(ws))
	healthpb.RegisterHealthServer(srv, newHealthServer(sc, chClose))
	go srv.Serve(lis)
	defer srv.Stop()

	conn, err := grpc.Dial(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	hc := healthpb.NewHealthClient(conn)
	wc := pb.NewWalletServiceClient(conn)
	ctx := context.Background()

	// Initially healthy -> SERVING and synced=true.
	hr, err := hc.Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil || hr.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("healthy check: got (%v, %v), want SERVING", hr, err)
	}
	st, err := wc.Status(ctx, &pb.StatusRequest{})
	if err != nil || !st.GetSynced() {
		t.Fatalf("healthy status: got (%v, %v), want synced=true", st, err)
	}

	// Scanner stalls -> NOT_SERVING and synced=false.
	sc.set(false, "scanner acct0 stalled at height 208621 (tip 208948) for 5m0s")
	hr, err = hc.Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil || hr.GetStatus() != healthpb.HealthCheckResponse_NOT_SERVING {
		t.Fatalf("stalled check: got (%v, %v), want NOT_SERVING", hr, err)
	}
	st, err = wc.Status(ctx, &pb.StatusRequest{})
	if err != nil || st.GetSynced() {
		t.Fatalf("stalled status: got (%v, %v), want synced=false", st, err)
	}

	// Scanner recovers -> SERVING and synced=true again.
	sc.set(true, "")
	hr, err = hc.Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil || hr.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("recovered check: got (%v, %v), want SERVING", hr, err)
	}
	st, err = wc.Status(ctx, &pb.StatusRequest{})
	if err != nil || !st.GetSynced() {
		t.Fatalf("recovered status: got (%v, %v), want synced=true", st, err)
	}
}
