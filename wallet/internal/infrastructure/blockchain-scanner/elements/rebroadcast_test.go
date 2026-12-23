package elements_scanner

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/vulpemventures/go-elements/transaction"
)

type txRecord struct {
	confs     int64
	blockHash string
	inMempool bool
}

type reorgFakeNode struct {
	mu         sync.Mutex
	tipHash    string
	tipHeight  uint32
	txs        map[string]txRecord
	rejectNext map[string]string
	rejectPerm map[string]string
	sentOrder  []string
	mempoolAnc map[string]int
	noTxindex  bool
}

func newReorgFakeNode() *reorgFakeNode {
	return &reorgFakeNode{
		tipHash:    chainhash.DoubleHashH([]byte("tip-10")).String(),
		tipHeight:  10,
		txs:        make(map[string]txRecord),
		rejectNext: make(map[string]string),
		rejectPerm: make(map[string]string),
		mempoolAnc: make(map[string]int),
	}
}

func (n *reorgFakeNode) handler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Method string        `json:"method"`
		Params []interface{} `json:"params"`
		ID     interface{}   `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	n.mu.Lock()
	defer n.mu.Unlock()

	writeErr := func(code int, msg string) {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"result": nil,
			"error":  map[string]interface{}{"code": code, "message": msg},
			"id":     req.ID,
		})
	}
	writeOK := func(res interface{}) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"result": res,
			"error":  nil,
			"id":     req.ID,
		})
	}

	switch req.Method {
	case "getblockchaininfo":
		writeOK(map[string]interface{}{"blocks": n.tipHeight})
	case "getbestblockhash":
		writeOK(n.tipHash)
	case "getblockheader":
		writeOK(map[string]interface{}{
			"hash":              n.tipHash,
			"height":            n.tipHeight,
			"version":           1,
			"merkleroot":        n.tipHash,
			"time":              1750000000,
			"previousblockhash": "",
			"confirmations":     1,
		})
	case "getrawtransaction":
		txid := req.Params[0].(string)
		if n.noTxindex {
			writeErr(-5, "No such mempool transaction. Use -txindex to enable blockchain transaction queries.")
			return
		}
		if rec, ok := n.txs[txid]; ok {
			res := map[string]interface{}{"txid": txid, "confirmations": rec.confs}
			if rec.blockHash != "" {
				res["blockhash"] = rec.blockHash
			}
			writeOK(res)
			return
		}
		writeErr(-5, "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.")
	case "sendrawtransaction":
		txHex := req.Params[0].(string)
		tx, err := transaction.NewTxFromHex(txHex)
		if err != nil {
			writeErr(-22, "TX decode failed")
			return
		}
		txid := tx.TxHash().String()
		if rej, ok := n.rejectPerm[txid]; ok && rej != "" {
			writeErr(-26, rej)
			return
		}
		if rej, ok := n.rejectNext[txid]; ok && rej != "" {
			delete(n.rejectNext, txid)
			writeErr(-26, rej)
			return
		}
		n.sentOrder = append(n.sentOrder, txid)
		n.txs[txid] = txRecord{confs: 0, inMempool: true}
		writeOK(txid)
	case "getmempoolentry":
		txid := req.Params[0].(string)
		if anc, ok := n.mempoolAnc[txid]; ok {
			writeOK(map[string]interface{}{"ancestorcount": anc})
			return
		}
		if rec, ok := n.txs[txid]; ok && rec.inMempool {
			writeOK(map[string]interface{}{"ancestorcount": 1})
			return
		}
		writeErr(-5, "Transaction not in mempool")
	default:
		writeErr(-32601, fmt.Sprintf("unknown method %s", req.Method))
	}
}

func minimalTxHex(t *testing.T, locktime uint32) (string, string) {
	t.Helper()
	tx := transaction.NewTx(2)
	tx.Locktime = locktime
	tx.AddInput(transaction.NewTxInput(make([]byte, 32), 0))
	asset := append([]byte{0x01}, make([]byte, 32)...)
	value := append([]byte{0x01}, make([]byte, 8)...)
	tx.AddOutput(transaction.NewTxOutput(asset, value, []byte{0x51}))
	h, err := tx.ToHex()
	if err != nil {
		t.Fatal(err)
	}
	return tx.TxHash().String(), h
}

func TestWalletRebroadcastsReorgEvictedChainInOrderAndHandlesConflicts(t *testing.T) {
	node := newReorgFakeNode()
	srv := httptest.NewServer(http.HandlerFunc(node.handler))
	defer srv.Close()

	client, err := newRpcClient(srv.URL, 5)
	if err != nil {
		t.Fatal(err)
	}
	storePath := filepath.Join(t.TempDir(), "broadcasts.json")
	rb := newRebroadcaster(storePath)
	rb.finalDepth = 6
	rb.conflictGrace = 2

	var undone []string
	rb.setOnUndone(func(txid string, _ error) {
		undone = append(undone, txid)
	})

	svc := &service{
		rpcClient:   client,
		headersRepo: newHeadersRepo(client),
		rebroadcast: rb,
	}

	parentID, parentHex := minimalTxHex(t, 1)
	childID, childHex := minimalTxHex(t, 2)
	conflictID, conflictHex := minimalTxHex(t, 3)

	// Initial broadcasts succeed and are persisted in broadcast order.
	for _, h := range []string{parentHex, childHex, conflictHex} {
		if _, err := svc.BroadcastTransaction(h); err != nil {
			t.Fatalf("BroadcastTransaction: %v", err)
		}
	}
	if svc.rebroadcast.count() != 3 {
		t.Fatalf("kept count = %d, want 3", svc.rebroadcast.count())
	}

	// Simulate a restart reloading broadcasts.json from disk.
	rbReloaded := newRebroadcaster(storePath)
	rbReloaded.finalDepth = 6
	rbReloaded.conflictGrace = 2
	rbReloaded.setOnUndone(func(txid string, _ error) {
		undone = append(undone, txid)
	})
	svc.rebroadcast = rbReloaded
	if svc.rebroadcast.count() != 3 {
		t.Fatalf("reloaded count = %d, want 3", svc.rebroadcast.count())
	}

	// Simulate a Bitcoin-anchor reorg: tip rolls back and all three txs are
	// evicted from the mempool; child first hits too-long-mempool-chain (transient),
	// conflict hits txn-mempool-conflict (retried for conflictGrace=2 passes, not immediately dropped).
	node.mu.Lock()
	node.tipHash = chainhash.DoubleHashH([]byte("reorg-tip-8")).String()
	node.tipHeight = 8
	node.txs = make(map[string]txRecord)
	node.sentOrder = nil
	node.rejectNext[childID] = "too-long-mempool-chain"
	node.rejectPerm[conflictID] = "txn-mempool-conflict"
	node.mu.Unlock()

	// Pass 1: parent resent; child + conflict both kept for retry.
	st := svc.ReconcileBroadcasts()
	if st.Rebroadcast != 1 || st.Undone != 0 || st.Errors != 2 {
		t.Fatalf("reorg pass 1 stats = %+v, want rebroadcast=1 undone=0 errors=2", st)
	}

	// Pass 2: parent is in mempool, child succeeds after parent, conflict hits
	// conflictGrace=2 and is now dropped as undone.
	st2 := svc.ReconcileBroadcasts()
	if st2.Rebroadcast != 1 || st2.Undone != 1 || st2.Errors != 0 {
		t.Fatalf("reorg pass 2 stats = %+v, want rebroadcast=1 undone=1 errors=0", st2)
	}
	if len(undone) != 1 || undone[0] != conflictID {
		t.Fatalf("undone = %v, want [%s]", undone, conflictID)
	}
	node.mu.Lock()
	gotSent := append([]string(nil), node.sentOrder...)
	node.mu.Unlock()
	if len(gotSent) != 2 || gotSent[0] != parentID || gotSent[1] != childID {
		t.Fatalf("rebroadcast order = %v, want [%s %s]", gotSent, parentID, childID)
	}

	// Once both confirm in an active block at finalDepth=6, they are pruned.
	node.mu.Lock()
	node.txs[parentID] = txRecord{confs: 6, blockHash: "activeblock"}
	node.txs[childID] = txRecord{confs: 6, blockHash: "activeblock"}
	node.mu.Unlock()

	st3 := svc.ReconcileBroadcasts()
	if st3.Finalized != 2 || svc.rebroadcast.count() != 0 {
		t.Fatalf("finalized pass stats=%+v remaining=%d, want finalized=2 remaining=0", st3, svc.rebroadcast.count())
	}

	// UnconfirmedAncestorCount reads ancestorcount from getmempoolentry.
	node.mu.Lock()
	node.mempoolAnc[childID] = 19
	node.mu.Unlock()
	if anc, ok := svc.UnconfirmedAncestorCount(childID); !ok || anc != 19 {
		t.Fatalf("UnconfirmedAncestorCount = (%d, %v), want (19, true)", anc, ok)
	}
}

// On a node running -txindex, getrawtransaction for a tx whose block was
// disconnected returns {blockhash: <orphan>, confirmations: 0} even when the
// tx was evicted from the mempool. txStanding must verify mempool presence via
// getmempoolentry so evicted txs are resent and permanent conflicts reach onUndone.
func TestWalletRebroadcastsTxindexOrphanedTxNotInMempool(t *testing.T) {
	node := newReorgFakeNode()
	srv := httptest.NewServer(http.HandlerFunc(node.handler))
	defer srv.Close()

	client, err := newRpcClient(srv.URL, 5)
	if err != nil {
		t.Fatal(err)
	}
	rb := newRebroadcaster("")
	rb.finalDepth = 6
	rb.conflictGrace = 2

	var undone []string
	rb.setOnUndone(func(txid string, _ error) {
		undone = append(undone, txid)
	})

	svc := &service{
		rpcClient:   client,
		headersRepo: newHeadersRepo(client),
		rebroadcast: rb,
	}

	validID, validHex := minimalTxHex(t, 10)
	conflictID, conflictHex := minimalTxHex(t, 11)
	rb.record(validID, validHex)
	rb.record(conflictID, conflictHex)

	// Simulate -txindex after a reorg: both txs have blockhash set to the
	// orphaned block and confirmations=0, and NEITHER is in the mempool.
	orphanBlock := chainhash.DoubleHashH([]byte("orphaned-block")).String()
	node.mu.Lock()
	node.txs[validID] = txRecord{confs: 0, blockHash: orphanBlock, inMempool: false}
	node.txs[conflictID] = txRecord{confs: 0, blockHash: orphanBlock, inMempool: false}
	node.rejectPerm[conflictID] = "bad-txns-inputs-missingorspent"
	node.mu.Unlock()

	// Pass 1: validID is resent (not misclassified as in-mempool); conflictID retries.
	st1 := svc.ReconcileBroadcasts()
	if st1.Rebroadcast != 1 || st1.Undone != 0 || st1.Errors != 1 {
		t.Fatalf("orphan pass 1 = %+v, want rebroadcast=1 undone=0 errors=1", st1)
	}
	// Pass 2: validID is now in mempool; conflictID hits grace and reports undone.
	st2 := svc.ReconcileBroadcasts()
	if st2.Rebroadcast != 0 || st2.Undone != 1 {
		t.Fatalf("orphan pass 2 = %+v, want rebroadcast=0 undone=1", st2)
	}
	if len(undone) != 1 || undone[0] != conflictID {
		t.Fatalf("undone = %v, want [%s]", undone, conflictID)
	}
}

// A non-final tx after a chain-shortening reorg is retried rather than dropped
// immediately, and bounded retention drops persistently failing txs once max
// retention or retry cap expires. Corrupt broadcasts.json is never silently
// overwritten.
func TestWalletRebroadcasterNonFinalRetryBoundedRetentionAndCorruptSafety(t *testing.T) {
	node := newReorgFakeNode()
	srv := httptest.NewServer(http.HandlerFunc(node.handler))
	defer srv.Close()

	client, err := newRpcClient(srv.URL, 5)
	if err != nil {
		t.Fatal(err)
	}

	// Corrupt broadcasts.json must be preserved on disk without being clobbered.
	corruptPath := filepath.Join(t.TempDir(), "broadcasts.json")
	if err := os.WriteFile(corruptPath, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	rbCorrupt := newRebroadcaster(corruptPath)
	if !rbCorrupt.corruptDisk {
		t.Fatal("expected corruptDisk=true for unreadable broadcasts.json")
	}
	id0, hex0 := minimalTxHex(t, 20)
	rbCorrupt.record(id0, hex0)
	rawAfter, _ := os.ReadFile(corruptPath)
	if string(rawAfter) != "{corrupt-json" {
		t.Fatalf("corrupt broadcasts.json was overwritten: %q", string(rawAfter))
	}

	// Non-final retry + bounded retention cap.
	now := time.Unix(1750000000, 0)
	rb := newRebroadcaster("")
	rb.nowFn = func() time.Time { return now }
	rb.maxRetryAttempts = 5
	rb.maxRetention = time.Hour

	var undone []string
	rb.setOnUndone(func(txid string, _ error) { undone = append(undone, txid) })

	svc := &service{
		rpcClient:   client,
		headersRepo: newHeadersRepo(client),
		rebroadcast: rb,
	}

	nfID, nfHex := minimalTxHex(t, 21)
	rb.record(nfID, nfHex)
	node.mu.Lock()
	node.rejectNext[nfID] = "non-final"
	node.mu.Unlock()

	// Pass 1: non-final is retried (not immediately dropped).
	st1 := svc.ReconcileBroadcasts()
	if st1.Undone != 0 || st1.Errors != 1 || rb.count() != 1 {
		t.Fatalf("non-final pass 1 = %+v count=%d, want undone=0 errors=1 count=1", st1, rb.count())
	}
	// Pass 2: chain catches up so tx becomes final -> rebroadcast succeeds!
	st2 := svc.ReconcileBroadcasts()
	if st2.Rebroadcast != 1 || st2.Undone != 0 {
		t.Fatalf("non-final recovery pass = %+v, want rebroadcast=1 undone=0", st2)
	}

	// Persistently failing tx is dropped once maxRetention passes.
	staleID, staleHex := minimalTxHex(t, 22)
	rb.record(staleID, staleHex)
	node.mu.Lock()
	node.rejectPerm[staleID] = "some-unrecognized-policy-error"
	node.mu.Unlock()
	now = now.Add(2 * time.Hour)
	st3 := svc.ReconcileBroadcasts()
	if st3.Undone != 1 || len(undone) != 1 || undone[0] != staleID {
		t.Fatalf("retention expiry: stats=%+v undone=%v, want staleID undone", st3, undone)
	}
}
