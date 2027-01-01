package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
	"github.com/aejkcs50/seqdex/daemon/pkg/relayp2p"
	"github.com/gorilla/websocket"
	"github.com/libp2p/go-libp2p/core/peer"
)

var chain = strings.Repeat("ab", 32)

func TestOptions(t *testing.T) {
	opts, err := parseOptions([]string{"-genesis", chain})
	if err != nil {
		t.Fatal(err)
	}
	if opts.mesh.SyncInterval != 30*time.Second || len(opts.mesh.Topics) != 2 || opts.mesh.Topics[0].Kind() != relaymesh.TopicLocks || opts.mesh.Topics[1].Kind() != relaymesh.TopicPerpMakers {
		t.Fatalf("unexpected defaults: %+v", opts.mesh)
	}
	for _, args := range [][]string{
		{"-genesis", "abc"},
		{"-genesis", chain, "-topic", "/locks"},
		{"-genesis", chain, "-peer", "/ip4/127.0.0.1/tcp/1234"},
		{"-genesis", chain, "-seqob-upstream", "file:///tmp"},
		{"-genesis", chain, "-seqob-mount", "/seqob/../api=http://localhost"},
		{"-genesis", chain, "-seqob-mount", "/seqob=http://localhost", "-seqob-upstream", "http://localhost"},
		{"-genesis", chain, "-seqob-mount", "/seqob=http://localhost?x=1"},
		{"-genesis", chain, "-seqob-mount", "seqob=http://localhost"},
		{"-genesis", chain, "-seqob-upstream", "http://localhost/other"},
	} {
		if _, err := parseOptions(args); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestStatusAndShutdown(t *testing.T) {
	other, err := relayp2p.New(context.Background(), relayp2p.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	addr := fmt.Sprintf("%s/p2p/%s", other.Addrs()[0], other.ID())
	topics := []string{"/seqdex/" + chain + "/perp/1/quotes", "/seqdex/" + chain + "/explicit/SEQ-BTC"}
	opts, err := parseOptions([]string{
		"-genesis", chain, "-topic", topics[0], "-topic", topics[1],
		"-listen", "/ip4/127.0.0.1/tcp/0", "-listen", "/ip4/127.0.0.1/tcp/0/ws",
		"-peer", addr, "-sync-interval", "50ms",
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, opts, ln) }()
	base := "http://" + ln.Addr().String()
	client := http.Client{Timeout: 3 * time.Second}
	deadline := time.Now().Add(5 * time.Second)
	for {
		res, err := client.Get(base + "/v1/p2p/status")
		if err != nil {
			t.Fatal(err)
		}
		var got status
		err = json.NewDecoder(res.Body).Decode(&got)
		res.Body.Close()
		if err != nil || res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("status %d: %v", res.StatusCode, err)
		}
		if _, err := peer.Decode(got.PeerID); err != nil || len(got.ListenAddrs) != 2 || !reflect.DeepEqual(got.Topics, topics) {
			t.Fatalf("unexpected status %+v", got)
		}
		if reflect.DeepEqual(got.Peers, []string{other.ID().String()}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("peers %v", got.Peers)
		}
		time.Sleep(10 * time.Millisecond)
	}
	res, err := client.Get(base + "/seqob")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatal(res.Status)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("shutdown timed out")
	}
	if conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second); err == nil {
		conn.Close()
		t.Fatal("HTTP listener still active")
	}
}

func TestProxy(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if websocket.IsWebSocketUpgrade(r) {
			u := websocket.Upgrader{}
			c, err := u.Upgrade(w, r, nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			kind, data, err := c.ReadMessage()
			if err != nil {
				t.Error(err)
				return
			}
			if err := c.WriteMessage(kind, append([]byte(r.RequestURI+" "), data...)); err != nil {
				t.Error(err)
			}
			return
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, "%s %s ", r.Method, r.RequestURI)
		io.Copy(w, r.Body)
	}))
	defer up.Close()
	opts, err := parseOptions([]string{"-genesis", chain, "-seqob-upstream", up.URL})
	if err != nil {
		t.Fatal(err)
	}
	m, err := relayp2p.New(context.Background(), opts.mesh)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := httptest.NewServer(handler(m, opts))
	defer s.Close()
	for path, want := range map[string]string{"/seqob": "/", "/seqob/offers/one%2Ftwo?side=sell": "/offers/one%2Ftwo?side=sell"} {
		res, err := s.Client().Post(s.URL+path, "text/plain", strings.NewReader("payload"))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != http.StatusCreated || string(body) != "POST "+want+" payload" {
			t.Fatalf("%s %q %v", res.Status, body, err)
		}
	}
	res, err := s.Client().Get(s.URL + "/seqob-v2/locks")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatal(res.Status)
	}
	path := "/seqob/ws?market=1"
	c, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(s.URL, "http")+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if err := c.WriteMessage(websocket.TextMessage, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	kind, data, err := c.ReadMessage()
	if err != nil || kind != websocket.TextMessage || string(data) != "/ws?market=1 hello" {
		t.Fatalf("WS %q %v", data, err)
	}
}

func TestSeqobMounts(t *testing.T) {
	args := []string{"-genesis", chain}
	for _, mount := range []string{"/seqob", "/seqob-v2"} {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /v1/markets", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "%s %s", mount, r.Host)
		})
		up := httptest.NewServer(mux)
		defer up.Close()
		args = append(args, "-seqob-mount", mount+"="+up.URL)
	}
	opts, err := parseOptions(args)
	if err != nil {
		t.Fatal(err)
	}
	h := handler(nil, opts)
	for mount, target := range opts.mounts {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://outside.example"+mount+"/v1/markets", nil))
		if w.Code != 200 || w.Body.String() != mount+" "+target.Host {
			t.Fatalf("%s: %d %q", mount, w.Code, w.Body.String())
		}
	}
	for _, path := range []string{"/seqob/../x", "/seqob/%2e%2E/v1/markets", "/seqob/a%2f..%2fx"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
}

func TestIdentityFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "peer.key")
	args := []string{"-genesis", chain, "-identity-file", path}
	first, err := parseOptions(args)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode() != 0600 {
		t.Fatal(info.Mode())
	}
	next, err := parseOptions(args)
	if err != nil {
		t.Fatal(err)
	}
	if !first.mesh.Identity.Equals(next.mesh.Identity) {
		t.Fatal("identity changed")
	}
	for _, mode := range []os.FileMode{0644, 0000} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := parseOptions(args); err == nil {
			t.Fatalf("accepted mode %o", mode)
		}
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 1
	for _, bad := range [][]byte{data, []byte("corrupt")} {
		if err := os.WriteFile(path, bad, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := parseOptions(args); err == nil {
			t.Fatal("accepted corrupt identity")
		}
		got, err := os.ReadFile(path)
		if err != nil || !reflect.DeepEqual(got, bad) {
			t.Fatal("overwrote corrupt file")
		}
	}
}

func TestShutdownDrainsProxy(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-release:
			w.WriteHeader(http.StatusNoContent)
		case <-r.Context().Done():
			t.Error("proxy canceled before shutdown drained")
		}
	}))
	defer up.Close()
	opts, err := parseOptions([]string{"-genesis", chain, "-seqob-upstream", up.URL})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, opts, ln) }()
	go func() {
		select {
		case <-started:
			cancel()
			// Wait until Shutdown has closed the listener before replying.
			for {
				conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
				if err != nil {
					break
				}
				conn.Close()
				time.Sleep(time.Millisecond)
			}
		case <-ctx.Done():
		}
		close(release)
	}()
	client := http.Client{Timeout: 6 * time.Second}
	res, err := client.Get("http://" + ln.Addr().String() + "/seqob/v1/markets")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatal(res.Status)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
