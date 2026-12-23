package reorg

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Defaults governing rebroadcast retention and conflict handling.
const (
	DefaultConflictGracePasses = 12
	DefaultMaxRetryAttempts    = 100
	DefaultMaxRetention        = 24 * time.Hour
)

// RebroadcastChain is the minimal chain surface needed to verify and
// rebroadcast transactions after a reorganization.
type RebroadcastChain interface {
	// Tip returns the current active chain tip hash and height.
	Tip() (hash string, height int64, err error)
	// TxStatus reports whether txid is confirmed on the active chain (and its
	// confirmation depth) or currently present in the mempool. A transient error
	// returns err != nil and is never treated as absence.
	TxStatus(txid string) (confirmed bool, confs int64, inMempool bool, err error)
	// Broadcast submits a raw hex transaction to the node/explorer.
	Broadcast(txHex string) (txid string, err error)
}

// BroadcastRecord is one broadcast transaction kept until confirmed at final
// depth or proven permanently invalid.
type BroadcastRecord struct {
	TxID           string `json:"txid"`
	TxHex          string `json:"tx_hex"`
	Label          string `json:"label,omitempty"`
	RecordedAt     int64  `json:"recorded_at"`
	Rebroadcasts   int    `json:"rebroadcasts,omitempty"`
	ConflictPasses int    `json:"conflict_passes,omitempty"`
	FailedAttempts int    `json:"failed_attempts,omitempty"`
}

// ReconcileStats summarizes a single Rebroadcaster reconciliation pass.
type ReconcileStats struct {
	Checked     int
	Rebroadcast int
	Finalized   int
	Undone      int
	Errors      int
	ReorgSeen   bool
}

// Rebroadcaster keeps broadcast transactions until they confirm at FinalDepth,
// rebroadcasting any transaction that leaves the mempool unconfirmed after a
// reorganization and invoking OnUndone when a transaction can no longer be
// valid or exceeds its bounded retention/retry window. When Path is set, state
// is persisted atomically (with fsync) and merged across processes under an
// advisory file lock so short-lived CLIs (seqob-cli lift) can hand off
// transactions to a long-lived watcher (seqob-crosser).
type Rebroadcaster struct {
	chain            RebroadcastChain
	path             string
	log              Logger
	FinalDepth       int64
	ConflictGrace    int
	MaxRetryAttempts int
	MaxRetention     time.Duration
	OnUndone         func(rec BroadcastRecord, err error)
	nowFn            func() time.Time

	mu            sync.Mutex
	items         []*BroadcastRecord
	lastTipHash   string
	lastTipHeight int64
}

// NewRebroadcaster constructs a Rebroadcaster backed by chain and optional
// JSON state file path.
func NewRebroadcaster(chain RebroadcastChain, path string, log Logger) *Rebroadcaster {
	if log == nil {
		log = nopLogger{}
	}
	r := &Rebroadcaster{
		chain:            chain,
		path:             path,
		log:              log,
		FinalDepth:       ReorgForgetDepth,
		ConflictGrace:    DefaultConflictGracePasses,
		MaxRetryAttempts: DefaultMaxRetryAttempts,
		MaxRetention:     DefaultMaxRetention,
	}
	if path != "" {
		if err := r.syncFromDiskLocked(); err != nil {
			r.log.Printf("rebroadcast: load %s failed (preserving file): %v", path, err)
		}
	}
	return r
}

func (r *Rebroadcaster) now() time.Time {
	if r.nowFn != nil {
		return r.nowFn()
	}
	return time.Now()
}

// AppendBroadcastFile atomically appends a broadcast transaction to path under
// a file lock so another process running a Rebroadcaster on the same path
// picks it up cleanly on its next reconciliation pass.
func AppendBroadcastFile(path, txid, txHex, label string) error {
	if path == "" || txid == "" || txHex == "" {
		return nil
	}
	return withFileLock(path, func() error {
		items, err := readBroadcastFile(path)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		for _, it := range items {
			if it.TxID == txid {
				return nil
			}
		}
		items = append(items, &BroadcastRecord{
			TxID:       txid,
			TxHex:      txHex,
			Label:      label,
			RecordedAt: time.Now().Unix(),
		})
		return writeBroadcastFile(path, items)
	})
}

// Record keeps txid/txHex in broadcast order until finalized or undone.
func (r *Rebroadcaster) Record(txid, txHex, label string) error {
	if txid == "" || txHex == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.path != "" {
		return withFileLock(r.path, func() error {
			if err := r.mergeDiskLocked(); err != nil {
				return err
			}
			for _, it := range r.items {
				if it.TxID == txid {
					return nil
				}
			}
			r.items = append(r.items, &BroadcastRecord{
				TxID:       txid,
				TxHex:      txHex,
				Label:      label,
				RecordedAt: r.now().Unix(),
			})
			return writeBroadcastFile(r.path, r.items)
		})
	}
	for _, it := range r.items {
		if it.TxID == txid {
			return nil
		}
	}
	r.items = append(r.items, &BroadcastRecord{
		TxID:       txid,
		TxHex:      txHex,
		Label:      label,
		RecordedAt: r.now().Unix(),
	})
	return nil
}

// Count returns the number of currently tracked broadcast transactions.
func (r *Rebroadcaster) Count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.items)
}

// Run reconciles kept transactions on interval until stop is closed.
func (r *Rebroadcaster) Run(interval time.Duration, stop <-chan struct{}) {
	r.ReconcileOnce()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			r.ReconcileOnce()
		}
	}
}

// ReconcileOnce checks the active tip and reconciles every kept transaction in
// broadcast order (parents before children).
func (r *Rebroadcaster) ReconcileOnce() ReconcileStats {
	var st ReconcileStats
	if r.chain == nil {
		return st
	}

	r.mu.Lock()
	if r.path != "" {
		if err := withFileLock(r.path, func() error {
			return r.mergeDiskLocked()
		}); err != nil {
			r.log.Printf("rebroadcast: merge %s failed (preserving file): %v", r.path, err)
		}
	}
	snapshot := make([]BroadcastRecord, len(r.items))
	for i, it := range r.items {
		snapshot[i] = *it
	}
	finalDepth := r.FinalDepth
	if finalDepth <= 0 {
		finalDepth = ReorgForgetDepth
	}
	conflictGrace := r.ConflictGrace
	if conflictGrace <= 0 {
		conflictGrace = DefaultConflictGracePasses
	}
	maxAttempts := r.MaxRetryAttempts
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxRetryAttempts
	}
	maxRetention := r.MaxRetention
	if maxRetention <= 0 {
		maxRetention = DefaultMaxRetention
	}
	now := r.now()
	onUndone := r.OnUndone
	r.mu.Unlock()

	if len(snapshot) == 0 {
		return st
	}

	if tipHash, tipHeight, err := r.chain.Tip(); err == nil {
		r.mu.Lock()
		if r.lastTipHash != "" && r.lastTipHash != tipHash && tipHeight <= r.lastTipHeight {
			st.ReorgSeen = true
			r.log.Printf("rebroadcast: reorg detected (%s@%d -> %s@%d); checking %d kept tx(s)",
				short(r.lastTipHash), r.lastTipHeight, short(tipHash), tipHeight, len(snapshot))
		}
		r.lastTipHash = tipHash
		r.lastTipHeight = tipHeight
		r.mu.Unlock()
	}

	type undoneEvent struct {
		rec BroadcastRecord
		err error
	}
	var undoneEvents []undoneEvent
	dropped := make(map[string]bool)
	rebroadcastSet := make(map[string]bool)
	conflictInc := make(map[string]bool)
	attemptInc := make(map[string]bool)
	resetCounters := make(map[string]bool)

	for _, rec := range snapshot {
		st.Checked++
		confirmed, confs, inMempool, err := r.chain.TxStatus(rec.TxID)
		if err != nil {
			st.Errors++
			r.log.Printf("rebroadcast: status %s: %v; skipping this pass", short(rec.TxID), err)
			continue
		}
		if confirmed {
			if confs >= finalDepth {
				dropped[rec.TxID] = true
				st.Finalized++
				continue
			}
			resetCounters[rec.TxID] = true
			continue
		}
		if inMempool {
			resetCounters[rec.TxID] = true
			continue
		}

		// Neither confirmed on the active chain nor in the mempool: send it again.
		_, berr := r.chain.Broadcast(rec.TxHex)
		if berr == nil || isAlreadyKnownErr(berr) {
			rebroadcastSet[rec.TxID] = true
			resetCounters[rec.TxID] = true
			st.Rebroadcast++
			r.log.Printf("rebroadcast: resent evicted tx %s (%s)", short(rec.TxID), rec.Label)
			continue
		}
		if isPermanentInvalidErr(berr) {
			dropped[rec.TxID] = true
			st.Undone++
			r.log.Printf("rebroadcast: tx %s (%s) permanently invalid (undone): %v", short(rec.TxID), rec.Label, berr)
			undoneEvents = append(undoneEvents, undoneEvent{rec: rec, err: berr})
			continue
		}
		nextAttempts := rec.FailedAttempts + 1
		expired := isExpiredRetention(rec.RecordedAt, now, maxRetention)
		if isRetriableConflictOrMissingErr(berr) {
			nextConflict := rec.ConflictPasses + 1
			if nextConflict >= conflictGrace || nextAttempts >= maxAttempts || expired {
				dropped[rec.TxID] = true
				st.Undone++
				r.log.Printf("rebroadcast: tx %s (%s) missing/conflicting inputs after %d passes (undone): %v",
					short(rec.TxID), rec.Label, nextConflict, berr)
				undoneEvents = append(undoneEvents, undoneEvent{rec: rec, err: berr})
				continue
			}
			conflictInc[rec.TxID] = true
			attemptInc[rec.TxID] = true
			st.Errors++
			r.log.Printf("rebroadcast: tx %s (%s) missing/conflicting inputs (pass %d/%d): %v",
				short(rec.TxID), rec.Label, nextConflict, conflictGrace, berr)
			continue
		}
		// Transient or temporarily non-final / policy rejection (too-long-mempool-chain,
		// non-final after a chain-shortening reorg, RPC timeout): retry within bounds.
		if nextAttempts >= maxAttempts || expired {
			dropped[rec.TxID] = true
			st.Undone++
			r.log.Printf("rebroadcast: tx %s (%s) exceeded retry/retention bound (undone): %v",
				short(rec.TxID), rec.Label, berr)
			undoneEvents = append(undoneEvents, undoneEvent{rec: rec, err: berr})
			continue
		}
		attemptInc[rec.TxID] = true
		st.Errors++
		r.log.Printf("rebroadcast: transient error resending %s (%s) (attempt %d/%d): %v",
			short(rec.TxID), rec.Label, nextAttempts, maxAttempts, berr)
	}

	r.applyUpdates(dropped, rebroadcastSet, conflictInc, attemptInc, resetCounters)

	if onUndone != nil {
		for _, ev := range undoneEvents {
			onUndone(ev.rec, ev.err)
		}
	}
	return st
}

func isExpiredRetention(recordedAt int64, now time.Time, maxRetention time.Duration) bool {
	if recordedAt <= 0 || maxRetention <= 0 {
		return false
	}
	return now.Sub(time.Unix(recordedAt, 0)) >= maxRetention
}

func (r *Rebroadcaster) applyUpdates(dropped, rebroadcastSet, conflictInc, attemptInc, resetCounters map[string]bool) {
	if len(dropped) == 0 && len(rebroadcastSet) == 0 && len(conflictInc) == 0 && len(attemptInc) == 0 && len(resetCounters) == 0 {
		return
	}
	update := func() error {
		if r.path != "" {
			if err := r.mergeDiskLocked(); err != nil {
				// Preserve the unreadable/corrupt file on disk instead of clobbering it.
				r.log.Printf("rebroadcast: skipping persist of %s after merge error: %v", r.path, err)
				r.applyInMemoryLocked(dropped, rebroadcastSet, conflictInc, attemptInc, resetCounters)
				return nil
			}
		}
		r.applyInMemoryLocked(dropped, rebroadcastSet, conflictInc, attemptInc, resetCounters)
		if r.path != "" {
			return writeBroadcastFile(r.path, r.items)
		}
		return nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.path != "" {
		if err := withFileLock(r.path, update); err != nil {
			r.log.Printf("rebroadcast: persist %s failed: %v", r.path, err)
		}
	} else {
		_ = update()
	}
}

func (r *Rebroadcaster) applyInMemoryLocked(dropped, rebroadcastSet, conflictInc, attemptInc, resetCounters map[string]bool) {
	kept := r.items[:0]
	for _, it := range r.items {
		if dropped[it.TxID] {
			continue
		}
		if rebroadcastSet[it.TxID] {
			it.Rebroadcasts++
		}
		if resetCounters[it.TxID] {
			it.ConflictPasses = 0
			it.FailedAttempts = 0
		} else {
			if conflictInc[it.TxID] {
				it.ConflictPasses++
			}
			if attemptInc[it.TxID] {
				it.FailedAttempts++
			}
		}
		kept = append(kept, it)
	}
	r.items = kept
}

func (r *Rebroadcaster) syncFromDiskLocked() error {
	return withFileLock(r.path, func() error {
		return r.mergeDiskLocked()
	})
}

func (r *Rebroadcaster) mergeDiskLocked() error {
	diskItems, err := readBroadcastFile(r.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	seen := make(map[string]bool, len(r.items))
	for _, it := range r.items {
		seen[it.TxID] = true
	}
	for _, it := range diskItems {
		if !seen[it.TxID] {
			r.items = append(r.items, it)
			seen[it.TxID] = true
		}
	}
	return nil
}

func readBroadcastFile(path string) ([]*BroadcastRecord, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, nil
	}
	var items []*BroadcastRecord
	if err := json.Unmarshal(b, &items); err != nil {
		return nil, err
	}
	return items, nil
}

func writeBroadcastFile(path string, items []*BroadcastRecord) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func withFileLock(path string, fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	lf, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	return fn()
}

func isNotInMempoolErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not in mempool") ||
		strings.Contains(msg, "no such mempool")
}

func isAlreadyKnownErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "already in block chain") ||
		strings.Contains(msg, "txn-already-known") ||
		strings.Contains(msg, "txn-already-in-mempool") ||
		strings.Contains(msg, "already in mempool") ||
		strings.Contains(msg, "already have transaction") ||
		strings.Contains(msg, "transaction already in block chain")
}

// isPermanentInvalidErr matches consensus invalidity that cannot recover across
// reorganizations. Reorg-recoverable rejections such as non-final (nLockTime
// after a chain-shortening reorg) and txn-mempool-conflict are retried instead.
func isPermanentInvalidErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "bad-txns-duplicate") ||
		strings.Contains(msg, "mandatory-script-verify-flag-failed")
}

func isRetriableConflictOrMissingErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "bad-txns-inputs-missingorspent") ||
		strings.Contains(msg, "missing-inputs") ||
		strings.Contains(msg, "inputs missing or spent") ||
		strings.Contains(msg, "txn-mempool-conflict") ||
		strings.Contains(msg, "bad-txns-inputs-spent")
}

// --- RPC implementation ---

type rpcRebroadcastChain struct {
	probe *rpcProbe
}

// NewRPCRebroadcastChain builds a RebroadcastChain over a Sequentia/Elements
// node's JSON-RPC interface.
func NewRPCRebroadcastChain(host string, port int, user, pass string) RebroadcastChain {
	return &rpcRebroadcastChain{
		probe: &rpcProbe{
			url:  fmt.Sprintf("http://%s:%d", host, port),
			user: user,
			pass: pass,
			http: &http.Client{Timeout: 30 * time.Second},
		},
	}
}

func (c *rpcRebroadcastChain) Tip() (string, int64, error) {
	var hash string
	if err := c.probe.call(&hash, "getbestblockhash"); err != nil {
		return "", 0, err
	}
	var hdr struct {
		Height int64 `json:"height"`
	}
	if err := c.probe.call(&hdr, "getblockheader", hash, true); err != nil {
		return "", 0, err
	}
	return hash, hdr.Height, nil
}

// TxStatus verifies whether txid is confirmed on the active chain or present
// in the mempool. On a node running -txindex, getrawtransaction for a tx whose
// block was disconnected returns blockhash != "" with confirmations <= 0 even
// when it was not re-admitted to the mempool, so any non-confirmed result is
// explicitly checked via getmempoolentry.
func (c *rpcRebroadcastChain) TxStatus(txid string) (bool, int64, bool, error) {
	var res struct {
		Confirmations int64  `json:"confirmations"`
		BlockHash     string `json:"blockhash"`
	}
	err := c.probe.call(&res, "getrawtransaction", txid, true)
	if err != nil {
		if isUnknownTx(err) {
			return false, 0, false, nil
		}
		return false, 0, false, err
	}
	if res.BlockHash != "" && res.Confirmations > 0 {
		return true, res.Confirmations, false, nil
	}
	var entry json.RawMessage
	if merr := c.probe.call(&entry, "getmempoolentry", txid); merr == nil {
		return false, 0, true, nil
	} else if isNotInMempoolErr(merr) {
		return false, 0, false, nil
	} else {
		return false, 0, false, merr
	}
}

func (c *rpcRebroadcastChain) Broadcast(txHex string) (string, error) {
	var txid string
	if err := c.probe.call(&txid, "sendrawtransaction", txHex); err != nil {
		return "", err
	}
	return txid, nil
}

// --- Esplora implementation ---

type esploraRebroadcastChain struct {
	baseURL string
	http    *http.Client
}

// NewEsploraRebroadcastChain builds a RebroadcastChain backed by an Esplora
// REST API (the same explorer seqob-cli lift broadcasts through).
func NewEsploraRebroadcastChain(baseURL string) RebroadcastChain {
	return &esploraRebroadcastChain{
		baseURL: strings.TrimRight(baseURL, "/"),
		http:    &http.Client{Timeout: 30 * time.Second},
	}
}

func (e *esploraRebroadcastChain) Tip() (string, int64, error) {
	hash, code, err := e.getText("/blocks/tip/hash")
	if err != nil {
		return "", 0, err
	}
	if code != http.StatusOK {
		return "", 0, fmt.Errorf("esplora tip hash http %d: %s", code, hash)
	}
	hStr, code, err := e.getText("/blocks/tip/height")
	if err != nil {
		return "", 0, err
	}
	if code != http.StatusOK {
		return "", 0, fmt.Errorf("esplora tip height http %d: %s", code, hStr)
	}
	h, err := strconv.ParseInt(strings.TrimSpace(hStr), 10, 64)
	if err != nil {
		return "", 0, err
	}
	return strings.TrimSpace(hash), h, nil
}

// TxStatus checks whether txid is confirmed on the active chain or currently
// present in the Esplora mempool. electrs GET /tx/:txid/status only checks the
// active chain and returns 200 {"confirmed": false} even for evicted or
// nonexistent transactions, so unconfirmed responses are verified against
// GET /mempool/txids before treating a transaction as present in the mempool.
func (e *esploraRebroadcastChain) TxStatus(txid string) (bool, int64, bool, error) {
	body, code, err := e.getText("/tx/" + txid + "/status")
	if err != nil {
		return false, 0, false, err
	}
	if code == http.StatusNotFound || strings.Contains(strings.ToLower(body), "transaction not found") {
		return false, 0, false, nil
	}
	if code != http.StatusOK {
		return false, 0, false, fmt.Errorf("esplora tx status http %d: %s", code, body)
	}
	var st struct {
		Confirmed   bool  `json:"confirmed"`
		BlockHeight int64 `json:"block_height"`
	}
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		return false, 0, false, err
	}
	if !st.Confirmed {
		inMempool, merr := e.inMempool(txid)
		if merr != nil {
			return false, 0, false, merr
		}
		return false, 0, inMempool, nil
	}
	_, tipH, err := e.Tip()
	if err != nil {
		return true, 1, false, nil
	}
	confs := tipH - st.BlockHeight + 1
	if confs < 1 {
		confs = 1
	}
	return true, confs, false, nil
}

func (e *esploraRebroadcastChain) inMempool(txid string) (bool, error) {
	body, code, err := e.getText("/mempool/txids")
	if err != nil {
		return false, err
	}
	if code != http.StatusOK {
		return false, fmt.Errorf("esplora mempool txids http %d: %s", code, body)
	}
	var txids []string
	if err := json.Unmarshal([]byte(body), &txids); err != nil {
		return false, fmt.Errorf("esplora mempool txids decode: %w", err)
	}
	for _, id := range txids {
		if id == txid {
			return true, nil
		}
	}
	return false, nil
}

func (e *esploraRebroadcastChain) Broadcast(txHex string) (string, error) {
	resp, err := e.http.Post(e.baseURL+"/tx", "text/plain", strings.NewReader(txHex))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s", strings.TrimSpace(string(b)))
	}
	return strings.TrimSpace(string(b)), nil
}

func (e *esploraRebroadcastChain) getText(path string) (string, int, error) {
	resp, err := e.http.Get(e.baseURL + path)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", resp.StatusCode, err
	}
	return string(b), resp.StatusCode, nil
}
