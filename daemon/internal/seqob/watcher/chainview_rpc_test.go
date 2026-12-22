package watcher

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestFinalityLookback(t *testing.T) {
	const final = `"posfinal":true,"anchorstatus":"standing","chain_operational":true,"unresolvedconflict":false`
	for _, tc := range []struct {
		name, fields, above string
		want                bool
	}{
		{"legacy", `"poscertified":true`, "", true},
		{"legacy descendant", `"poscertified":false`, `"poscertified":true`, true},
		{"activation boundary", `"poscertified":false`, final, true},
		{"boundary pending", `"poscertified":false`, `"posfinal":false,"poscertified":true`, false},
		{"pending", `"poscertified":false,"posfinal":false`, "", false},
		{"final", final + `,"poscertified":false`, "", true},
		{"stalled", `"posfinal":true,"anchorstatus":"standing","chain_operational":false,"unresolvedconflict":false`, "", false},
		{"conflict", `"posfinal":true,"anchorstatus":"standing","chain_operational":true,"unresolvedconflict":true`, "", false},
		{"undecided", `"posfinal":true,"anchorstatus":"undecided","chain_operational":true,"unresolvedconflict":false`, "", false},
		{"missing safeguards", `"posfinal":true,"poscertified":true`, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					Method string
					Params []interface{}
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Error(err)
					return
				}
				var result string
				switch req.Method {
				case "getrawtransaction":
					result = `{"blockhash":"leg"}`
				case "getblockheader":
					fields := tc.fields
					if req.Params[0] == "above" {
						fields = tc.above
					}
					result = `{"height":8,"confirmations":150,"anchorheight":10,"anchordepth":1,` + fields + `}`
				case "getblockhash":
					if atomic.AddInt32(&calls, 1) > 1 || tc.above == "" {
						http.Error(w, "unexpected scan", 500)
						return
					}
					result = `"above"`
				default:
					t.Errorf("unexpected %s", req.Method)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"result": json.RawMessage(result)})
			}))
			defer srv.Close()
			c := rpcChain{url: srv.URL, http: srv.Client()}
			ts, err := c.TxStatus("tx")
			var scans int32
			if tc.above != "" {
				scans = 1
			}
			if err != nil || !ts.CertPresent || ts.Certified != tc.want || atomic.LoadInt32(&calls) != scans {
				t.Fatalf("status %+v err %v scans %d", ts, err, atomic.LoadInt32(&calls))
			}
			if _, _, ok := finality(ts, AnchorTip{Anchored: true, Height: 15, Status: "ok"}, true, 2); ok {
				t.Error("reported depth is insufficient")
			}
		})
	}
}

func TestPeggedAssetDisplay(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	hostPort := func(t *testing.T, h http.Handler) (string, int) {
		t.Helper()
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		u, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		host, portStr, err := net.SplitHostPort(u.Host)
		if err != nil {
			t.Fatal(err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			t.Fatal(err)
		}
		return host, port
	}

	t.Run("lowercase 32-byte id", func(t *testing.T) {
		host, port := hostPort(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, pass, ok := r.BasicAuth()
			if !ok || user != "u" || pass != "p" {
				http.Error(w, "auth", http.StatusUnauthorized)
				return
			}
			var req struct{ Method string }
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
				return
			}
			if req.Method != "getsidechaininfo" {
				t.Errorf("method %s", req.Method)
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"result": map[string]string{"pegged_asset": "  " + strings.ToUpper(id) + "  "},
				"error":  nil,
			})
		}))
		got, err := PeggedAssetDisplay(host, port, "u", "p")
		if err != nil || got != id {
			t.Fatalf("got %q err %v", got, err)
		}
	})

	t.Run("not an asset id", func(t *testing.T) {
		host, port := hostPort(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"result": map[string]string{"pegged_asset": "BTC"},
			})
		}))
		if _, err := PeggedAssetDisplay(host, port, "", ""); err == nil || !strings.Contains(err.Error(), "not 32-byte hex") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("rpc error", func(t *testing.T) {
		host, port := hostPort(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"result": nil,
				"error":  map[string]interface{}{"code": -1, "message": "down"},
			})
		}))
		if _, err := PeggedAssetDisplay(host, port, "", ""); err == nil || !strings.Contains(err.Error(), "down") {
			t.Fatalf("err = %v", err)
		}
	})
}
