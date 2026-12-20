package watcher

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
