package grpc_interface

import (
	"fmt"
	"net"
	"path/filepath"
	"strings"
)

const (
	minPort = 1024
	maxPort = 49151
)

type ServiceConfig struct {
	// Host is the address the API listens on. Empty listens on every
	// interface. The daemon default is 127.0.0.1.
	Host         string
	Port         int
	NoTLS        bool
	TLSLocation  string
	ExtraIPs     []string
	ExtraDomains []string
}

func (c ServiceConfig) validate() error {
	if c.Port < minPort || c.Port > maxPort {
		return fmt.Errorf("port must be in range [%d, %d]", minPort, maxPort)
	}
	return nil
}

func (c ServiceConfig) insecure() bool {
	return c.NoTLS
}

// loopbackOnly reports whether Host can be reached only from this machine.
// An empty host, 0.0.0.0 and :: listen on every interface.
func (c ServiceConfig) loopbackOnly() bool {
	host := strings.TrimSpace(c.Host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c ServiceConfig) address() string {
	return net.JoinHostPort(c.Host, fmt.Sprint(c.Port))
}

func (c ServiceConfig) listener() (net.Listener, error) {
	// gRPC transport credentials handle TLS on the accepted TCP connections.
	return net.Listen("tcp", c.address())
}

func (c ServiceConfig) tlsKeyPath() string {
	return filepath.Join(c.TLSLocation, tlsKeyFile)
}

func (c ServiceConfig) tlsCertPath() string {
	return filepath.Join(c.TLSLocation, tlsCertFile)
}
