package grpc_interface

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	appconfig "github.com/aejkcs50/seqdex/wallet/internal/app-config"
	elements_scanner "github.com/aejkcs50/seqdex/wallet/internal/infrastructure/blockchain-scanner/elements"
	"github.com/aejkcs50/seqdex/wallet/pkg/seqnet"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/peer"
)

func TestServiceTLSHealthCheck(t *testing.T) {
	node := httptest.NewServer(http.HandlerFunc(newStopTestNode(2).handler))
	defer node.Close()

	// NewService generates a self-signed ECDSA certificate for loopback.
	cfg := ServiceConfig{Host: "127.0.0.1", NoTLS: false, TLSLocation: t.TempDir()}
	// An OS-assigned ephemeral port can exceed maxPort.
	for cfg.Port = 28900; cfg.Port < 29300; cfg.Port++ {
		lis, err := net.Listen("tcp", cfg.address())
		if err == nil {
			require.NoError(t, lis.Close())
			break
		}
	}
	require.Less(t, cfg.Port, 29300, "no free test port")

	svc, err := NewService(cfg, &appconfig.AppConfig{
		RootPath:              "m/84'/1'",
		Network:               &seqnet.SequentiaRegtest,
		UtxoExpiryDuration:    time.Minute,
		DustAmount:            450,
		RepoManagerType:       "inmemory",
		BlockchainScannerType: "elements",
		BlockchainScannerConfig: elements_scanner.ServiceArgs{
			RpcAddr: node.URL,
			Network: "regtest",
		},
	})
	require.NoError(t, err)
	defer svc.Stop()
	require.NoError(t, svc.Start())

	// Use the same single TLS transport as the ocean CLI.
	creds, err := credentials.NewClientTLSFromFile(cfg.tlsCertPath(), "")
	require.NoError(t, err)
	conn, err := grpc.Dial(cfg.address(), grpc.WithTransportCredentials(creds))
	require.NoError(t, err)
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var remote peer.Peer
	resp, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{}, grpc.Peer(&remote))
	require.NoError(t, err)
	require.Equal(t, healthpb.HealthCheckResponse_SERVING, resp.GetStatus())
	info, ok := remote.AuthInfo.(credentials.TLSInfo)
	require.True(t, ok, "expected TLS transport")
	require.GreaterOrEqual(t, info.State.Version, uint16(tls.VersionTLS12))
	require.Equal(t, "h2", info.State.NegotiatedProtocol)
}

func TestServiceTLSStartupErrors(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer occupied.Close()

	addr := occupied.Addr().(*net.TCPAddr)
	cfg := ServiceConfig{Host: addr.IP.String(), Port: addr.Port, NoTLS: false, TLSLocation: t.TempDir()}
	require.NoError(t, generateTLSKeyPair(cfg.TLSLocation, nil, nil))
	svc := &service{config: cfg, rpcCtx: context.Background()}

	srv, err := svc.start()
	require.Nil(t, srv)
	var listenErr *net.OpError
	require.ErrorAs(t, err, &listenErr)
	require.Equal(t, "listen", listenErr.Op)

	// A malformed certificate must fail before the server tries to bind.
	require.NoError(t, os.WriteFile(cfg.tlsCertPath(), []byte("invalid certificate"), 0600))
	srv, err = svc.start()
	require.Nil(t, srv)
	require.ErrorContains(t, err, "PEM")
}
