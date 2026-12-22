package config_test

import (
	"testing"

	"github.com/aejkcs50/seqdex/wallet/internal/config"
	"github.com/stretchr/testify/require"
)

func TestListenHostDefaultsToLoopbackAndOverride(t *testing.T) {
	t.Setenv("OCEAN_LISTEN_HOST", "")
	require.Equal(t, "127.0.0.1", config.GetString(config.ListenHostKey))

	t.Setenv("OCEAN_LISTEN_HOST", "0.0.0.0")
	require.Equal(t, "0.0.0.0", config.GetString(config.ListenHostKey))

	t.Setenv("OCEAN_LISTEN_HOST", "192.0.2.10")
	require.Equal(t, "192.0.2.10", config.GetString(config.ListenHostKey))
}
