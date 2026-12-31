package grpc_interface

import (
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"net"
	"path/filepath"
	"strings"

	"golang.org/x/net/http2"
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
	lis, err := net.Listen("tcp", c.address())
	if err != nil {
		return nil, err
	}

	if c.insecure() {
		return lis, nil
	}
	return tls.NewListener(lis, c.tlsConfig()), nil
}

func (c ServiceConfig) tlsConfig() *tls.Config {
	if c.insecure() {
		return nil
	}
	cert, _ := tls.LoadX509KeyPair(c.tlsCertPath(), c.tlsKeyPath())
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1", http2.NextProtoTLS, "h2-14"}, // h2-14 is just for compatibility. will be eventually removed.
		Certificates: []tls.Certificate{cert},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		},
		Rand: rand.Reader,
	}
}

func (c ServiceConfig) tlsKeyPath() string {
	return filepath.Join(c.TLSLocation, tlsKeyFile)
}

func (c ServiceConfig) tlsCertPath() string {
	return filepath.Join(c.TLSLocation, tlsCertFile)
}
