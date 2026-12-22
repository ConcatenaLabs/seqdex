package grpc_interface

import (
	"testing"

	"github.com/stretchr/testify/require"
)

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
