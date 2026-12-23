package reorg

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeRebroadcastChain struct {
	mu          sync.Mutex
	tipHash     string
	tipHeight   int64
	confirmed   map[string]int64
	mempool     map[string]bool
	broadcastFn func(txHex string) (string, error)
	sent        []string
}

func newFakeRebroadcastChain() *fakeRebroadcastChain {
	return &fakeRebroadcastChain{
		tipHash:   "aaaa0000",
		tipHeight: 100,
		confirmed: make(map[string]int64),
		mempool:   make(map[string]bool),
	}
}

func (f *fakeRebroadcastChain) Tip() (string, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tipHash, f.tipHeight, nil
}

func (f *fakeRebroadcastChain) TxStatus(txid string) (bool, int64, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if confs, ok := f.confirmed[txid]; ok {
		return true, confs, false, nil
	}
	if f.mempool[txid] {
		return false, 0, true, nil
	}
	return false, 0, false, nil
}

func (f *fakeRebroadcastChain) Broadcast(txHex string) (string, error) {
	f.mu.Lock()
	fn := f.broadcastFn
	f.mu.Unlock()
	if fn != nil {
		return fn(txHex)
	}
	f.mu.Lock()
	f.sent = append(f.sent, txHex)
	f.mempool[txHex] = true
	f.mu.Unlock()
	return txHex, nil
}

// Reorg-evicted lift transactions are rebroadcast in dependency order on the
// new tip, transient errors (too-long-mempool-chain, non-final) are retried,
// finalized transactions are pruned at FinalDepth, and conflicting transactions
// are retried through ConflictGrace before being reported via OnUndone.
func TestRebroadcasterReorgEvictionOrderConflictAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "broadcasts.json")

	// Simulate seqob-cli lift appending records from a subprocess.
	if err := AppendBroadcastFile(path, "tx-parent", "hex-parent", "lift:o1"); err != nil {
		t.Fatal(err)
	}
	if err := AppendBroadcastFile(path, "tx-child", "hex-child", "lift:o2"); err != nil {
		t.Fatal(err)
	}
	if err := AppendBroadcastFile(path, "tx-conflict", "hex-conflict", "lift:o3"); err != nil {
		t.Fatal(err)
	}

	chain := newFakeRebroadcastChain()
	// Initially all three were confirmed at depth 1 on the old tip.
	chain.confirmed["tx-parent"] = 1
	chain.confirmed["tx-child"] = 1
	chain.confirmed["tx-conflict"] = 1

	rb := NewRebroadcaster(chain, path, nil)
	rb.FinalDepth = 6
	rb.ConflictGrace = 2

	var undone []BroadcastRecord
	rb.OnUndone = func(rec BroadcastRecord, _ error) {
		undone = append(undone, rec)
	}

	// Pass 1: all confirmed below FinalDepth -> kept, nothing rebroadcast.
	st := rb.ReconcileOnce()
	if st.Checked != 3 || st.Rebroadcast != 0 || st.Finalized != 0 || st.Undone != 0 {
		t.Fatalf("initial pass = %+v, want checked=3 only", st)
	}

	// Reorg rolls the tip back and evicts all three from the mempool.
	// Child hits transient too-long-mempool-chain once; conflict hits
	// txn-mempool-conflict (retried through ConflictGrace=2, not dropped immediately).
	childTransient := true
	chain.mu.Lock()
	chain.tipHash = "bbbb0000"
	chain.tipHeight = 99
	chain.confirmed = make(map[string]int64)
	chain.mempool = make(map[string]bool)
	chain.broadcastFn = func(txHex string) (string, error) {
		switch txHex {
		case "hex-parent":
			chain.mu.Lock()
			chain.sent = append(chain.sent, "tx-parent")
			chain.mempool["tx-parent"] = true
			chain.mu.Unlock()
			return "tx-parent", nil
		case "hex-child":
			if childTransient {
				childTransient = false
				return "", errors.New("too-long-mempool-chain")
			}
			chain.mu.Lock()
			chain.sent = append(chain.sent, "tx-child")
			chain.mempool["tx-child"] = true
			chain.mu.Unlock()
			return "tx-child", nil
		case "hex-conflict":
			return "", errors.New("txn-mempool-conflict")
		default:
			return "", errors.New("unexpected tx")
		}
	}
	chain.mu.Unlock()

	// Pass 1: parent resent; child and conflict both wait for next pass.
	st = rb.ReconcileOnce()
	if !st.ReorgSeen || st.Rebroadcast != 1 || st.Undone != 0 || st.Errors != 2 {
		t.Fatalf("reorg pass 1 = %+v, want reorg=true rebroadcast=1 undone=0 errors=2", st)
	}

	// Pass 2: child succeeds after parent; conflict reaches ConflictGrace=2 -> undone.
	st = rb.ReconcileOnce()
	if st.Rebroadcast != 1 || st.Undone != 1 || st.Errors != 0 {
		t.Fatalf("reorg pass 2 = %+v, want rebroadcast=1 undone=1 errors=0", st)
	}
	if len(undone) != 1 || undone[0].TxID != "tx-conflict" || undone[0].Label != "lift:o3" {
		t.Fatalf("undone = %+v, want tx-conflict (lift:o3)", undone)
	}
	chain.mu.Lock()
	gotSent := append([]string(nil), chain.sent...)
	chain.mu.Unlock()
	if len(gotSent) != 2 || gotSent[0] != "tx-parent" || gotSent[1] != "tx-child" {
		t.Fatalf("sent order = %v, want [tx-parent tx-child]", gotSent)
	}

	// Another lift appended externally while rebroadcaster is running is picked up.
	if err := AppendBroadcastFile(path, "tx-missing", "hex-missing", "lift:o4"); err != nil {
		t.Fatal(err)
	}
	chain.mu.Lock()
	chain.confirmed["tx-parent"] = 6
	chain.confirmed["tx-child"] = 6
	chain.broadcastFn = func(txHex string) (string, error) {
		return "", errors.New("bad-txns-inputs-missingorspent")
	}
	chain.mu.Unlock()

	// Pass 1 of missing-inputs grace: parent+child finalized, tx-missing kept for grace.
	st = rb.ReconcileOnce()
	if st.Finalized != 2 || st.Undone != 0 || rb.Count() != 1 {
		t.Fatalf("grace pass 1: stats=%+v count=%d, want finalized=2 undone=0 count=1", st, rb.Count())
	}
	// Pass 2 reaches ConflictGrace=2 -> tx-missing reported undone and removed.
	st = rb.ReconcileOnce()
	if st.Undone != 1 || rb.Count() != 0 {
		t.Fatalf("grace pass 2: stats=%+v count=%d, want undone=1 count=0", st, rb.Count())
	}
	if len(undone) != 2 || undone[1].TxID != "tx-missing" {
		t.Fatalf("undone = %+v, want second undone tx-missing", undone)
	}
}

// On a node running -txindex, getrawtransaction for a transaction whose block
// was disconnected returns {blockhash: <orphan>, confirmations: 0} even when it
// was not re-admitted to the mempool. rpcRebroadcastChain.TxStatus must confirm
// mempool membership via getmempoolentry so the tx is resent (or reaches OnUndone
// on conflict).
func TestRPCRebroadcastChainOrphanedTxindexRebroadcastAndConflict(t *testing.T) {
	var mu sync.Mutex
	inMempool := map[string]bool{}
	sent := []string{}
	rejectConflict := map[string]string{
		"hex-conflict": "bad-txns-inputs-missingorspent",
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string        `json:"method"`
			Params []interface{} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		defer mu.Unlock()
		writeOK := func(res interface{}) {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"result": res, "error": nil})
		}
		writeErr := func(code int, msg string) {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"result": nil,
				"error":  map[string]interface{}{"code": code, "message": msg},
			})
		}
		switch req.Method {
		case "getbestblockhash":
			writeOK("newtiphash")
		case "getblockheader":
			writeOK(map[string]interface{}{"height": 99})
		case "getrawtransaction":
			txid := req.Params[0].(string)
			// -txindex returns the orphaned blockhash with confirmations=0!
			writeOK(map[string]interface{}{
				"txid":          txid,
				"blockhash":     "orphanedblockhash",
				"confirmations": 0,
			})
		case "getmempoolentry":
			txid := req.Params[0].(string)
			if inMempool[txid] {
				writeOK(map[string]interface{}{"ancestorcount": 1})
				return
			}
			writeErr(-5, "Transaction not in mempool")
		case "sendrawtransaction":
			txHex := req.Params[0].(string)
			if rej, ok := rejectConflict[txHex]; ok {
				writeErr(-26, rej)
				return
			}
			sent = append(sent, txHex)
			if txHex == "hex-evicted" {
				inMempool["tx-evicted"] = true
			}
			writeOK("tx-evicted")
		default:
			writeErr(-32601, "unknown method")
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())
	chain := NewRPCRebroadcastChain(u.Hostname(), port, "", "")
	rb := NewRebroadcaster(chain, "", nil)
	rb.ConflictGrace = 2

	var undone []string
	rb.OnUndone = func(rec BroadcastRecord, _ error) {
		undone = append(undone, rec.TxID)
	}

	_ = rb.Record("tx-evicted", "hex-evicted", "lift:evicted")
	_ = rb.Record("tx-conflict", "hex-conflict", "lift:conflict")

	// Pass 1: tx-evicted is resent despite getrawtransaction returning blockhash+confs=0;
	// tx-conflict waits through ConflictGrace.
	st1 := rb.ReconcileOnce()
	if st1.Rebroadcast != 1 || st1.Undone != 0 || st1.Errors != 1 {
		t.Fatalf("orphan pass 1 = %+v, want rebroadcast=1 undone=0 errors=1", st1)
	}
	// Pass 2: tx-evicted is now in mempool; tx-conflict hits ConflictGrace -> OnUndone.
	st2 := rb.ReconcileOnce()
	if st2.Rebroadcast != 0 || st2.Undone != 1 {
		t.Fatalf("orphan pass 2 = %+v, want rebroadcast=0 undone=1", st2)
	}
	if len(undone) != 1 || undone[0] != "tx-conflict" {
		t.Fatalf("undone = %v, want [tx-conflict]", undone)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 1 || sent[0] != "hex-evicted" {
		t.Fatalf("sent = %v, want [hex-evicted]", sent)
	}
}

// non-final rejections are retried (not dropped immediately), persistent errors
// respect bounded retention/attempt limits, and a corrupt broadcasts.json file
// is preserved without silent clobbering.
func TestRebroadcasterNonFinalRetryBoundedRetentionAndCorruptFile(t *testing.T) {
	now := time.Unix(1750000000, 0)
	chain := newFakeRebroadcastChain()

	nonFinalOnce := true
	chain.broadcastFn = func(txHex string) (string, error) {
		if txHex == "hex-locktime" {
			if nonFinalOnce {
				nonFinalOnce = false
				return "", errors.New("non-final")
			}
			chain.mu.Lock()
			chain.mempool["tx-locktime"] = true
			chain.mu.Unlock()
			return "tx-locktime", nil
		}
		return "", errors.New("unrecognized-policy-rejection")
	}

	rb := NewRebroadcaster(chain, "", nil)
	rb.nowFn = func() time.Time { return now }
	rb.MaxRetryAttempts = 3
	rb.MaxRetention = time.Hour

	var undone []string
	rb.OnUndone = func(rec BroadcastRecord, _ error) { undone = append(undone, rec.TxID) }

	_ = rb.Record("tx-locktime", "hex-locktime", "lift:lt")
	_ = rb.Record("tx-stuck", "hex-stuck", "lift:stuck")

	// Pass 1: non-final is retried; tx-stuck increments attempts (1/3).
	st1 := rb.ReconcileOnce()
	if st1.Undone != 0 || st1.Errors != 2 || rb.Count() != 2 {
		t.Fatalf("pass 1 = %+v count=%d, want undone=0 errors=2 count=2", st1, rb.Count())
	}
	// Pass 2: tx-locktime becomes final and succeeds; tx-stuck attempts (2/3).
	st2 := rb.ReconcileOnce()
	if st2.Rebroadcast != 1 || st2.Undone != 0 {
		t.Fatalf("pass 2 = %+v, want rebroadcast=1 undone=0", st2)
	}
	// Pass 3: tx-stuck hits MaxRetryAttempts=3 -> dropped and reported undone.
	st3 := rb.ReconcileOnce()
	if st3.Undone != 1 || len(undone) != 1 || undone[0] != "tx-stuck" {
		t.Fatalf("pass 3 = %+v undone=%v, want tx-stuck undone", st3, undone)
	}

	// Retention age cap drops stale unconfirmed txs once MaxRetention elapses.
	_ = rb.Record("tx-aged", "hex-aged", "lift:aged")
	now = now.Add(2 * time.Hour)
	st4 := rb.ReconcileOnce()
	if st4.Undone != 1 || len(undone) != 2 || undone[1] != "tx-aged" {
		t.Fatalf("retention expiry = %+v undone=%v, want tx-aged undone", st4, undone)
	}

	// Corrupt broadcasts.json is never silently overwritten.
	corruptPath := filepath.Join(t.TempDir(), "broadcasts.json")
	if err := os.WriteFile(corruptPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AppendBroadcastFile(corruptPath, "tx-x", "hex-x", "lift:x"); err == nil {
		t.Fatal("expected error appending to corrupt broadcasts.json")
	}
	raw, _ := os.ReadFile(corruptPath)
	if string(raw) != "{corrupt" {
		t.Fatalf("corrupt file was overwritten: %q", string(raw))
	}
}

// electrs GET /tx/:txid/status returns 200 {"confirmed": false} even for an
// orphaned transaction that was evicted from the mempool. esploraRebroadcastChain
// must verify mempool presence via GET /mempool/txids so evicted lifts are
// resent via POST /tx and permanent conflicts reach OnUndone.
func TestEsploraRebroadcastChainOrphanedTxRebroadcastAndConflict(t *testing.T) {
	var mu sync.Mutex
	mempoolTxIDs := []string{}
	posted := []string{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/blocks/tip/hash":
			_, _ = w.Write([]byte("newesploratip"))
		case r.Method == http.MethodGet && r.URL.Path == "/blocks/tip/height":
			_, _ = w.Write([]byte("99"))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/tx/") && strings.HasSuffix(r.URL.Path, "/status"):
			// electrs returns 200 {"confirmed":false} for any tx not on the best chain.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"confirmed":false}`))
		case r.Method == http.MethodGet && r.URL.Path == "/mempool/txids":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(mempoolTxIDs)
		case r.Method == http.MethodPost && r.URL.Path == "/tx":
			b, _ := io.ReadAll(r.Body)
			txHex := strings.TrimSpace(string(b))
			if txHex == "hex-conflict" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte("sendrawtransaction RPC error: {\"code\":-25,\"message\":\"bad-txns-inputs-missingorspent\"}"))
				return
			}
			posted = append(posted, txHex)
			if txHex == "hex-evicted" {
				mempoolTxIDs = append(mempoolTxIDs, "tx-evicted")
			}
			_, _ = w.Write([]byte("tx-evicted"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	chain := NewEsploraRebroadcastChain(srv.URL)
	rb := NewRebroadcaster(chain, "", nil)
	rb.ConflictGrace = 2

	var undone []string
	rb.OnUndone = func(rec BroadcastRecord, _ error) {
		undone = append(undone, rec.TxID)
	}

	_ = rb.Record("tx-evicted", "hex-evicted", "lift:evicted")
	_ = rb.Record("tx-conflict", "hex-conflict", "lift:conflict")

	// Pass 1: /tx/:id/status says {"confirmed":false} and /mempool/txids is [].
	// tx-evicted must be resent via POST /tx; tx-conflict waits through ConflictGrace.
	st1 := rb.ReconcileOnce()
	if st1.Rebroadcast != 1 || st1.Undone != 0 || st1.Errors != 1 {
		t.Fatalf("esplora pass 1 = %+v, want rebroadcast=1 undone=0 errors=1", st1)
	}

	// Pass 2: tx-evicted is now in /mempool/txids (not resent again);
	// tx-conflict hits ConflictGrace=2 -> reported via OnUndone.
	st2 := rb.ReconcileOnce()
	if st2.Rebroadcast != 0 || st2.Undone != 1 {
		t.Fatalf("esplora pass 2 = %+v, want rebroadcast=0 undone=1", st2)
	}
	if len(undone) != 1 || undone[0] != "tx-conflict" {
		t.Fatalf("undone = %v, want [tx-conflict]", undone)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(posted) != 1 || posted[0] != "hex-evicted" {
		t.Fatalf("posted = %v, want [hex-evicted]", posted)
	}
}
