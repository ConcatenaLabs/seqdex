package grpc_interface

import (
	"context"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestServiceStartPortInUse(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer occupied.Close()

	addr := occupied.Addr().(*net.TCPAddr)
	svc := &service{
		config: ServiceConfig{Host: addr.IP.String(), Port: addr.Port, NoTLS: true},
		rpcCtx: context.Background(),
	}

	srv, err := svc.start()
	require.Nil(t, srv)
	var listenErr *net.OpError
	require.ErrorAs(t, err, &listenErr)
	require.Equal(t, "listen", listenErr.Op)
}

func TestServiceConfigLoopbackOnly(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"127.0.0.1", true},
		{"localhost", true},
		{"::1", true},
		{"", false},
		{"0.0.0.0", false},
		{"::", false},
		{"10.0.0.8", false},
	}
	for _, tc := range cases {
		got := (ServiceConfig{Host: tc.host}).loopbackOnly()
		require.Equal(t, tc.want, got, tc.host)
	}
}
