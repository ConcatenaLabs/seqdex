package elements_scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

// Defaults governing rebroadcast retention and conflict handling.
const (
	defaultRebroadcastFinalDepth = 144
	defaultConflictGracePasses   = 12
	defaultMaxRetryAttempts      = 100
	defaultMaxRetention          = 24 * time.Hour
	defaultRebroadcastInterval   = 5 * time.Second
)

type keptBroadcast struct {
	TxID           string `json:"txid"`
	TxHex          string `json:"tx_hex"`
	BroadcastAt    int64  `json:"broadcast_at"`
	Rebroadcasts   int    `json:"rebroadcasts,omitempty"`
	ConflictPasses int    `json:"conflict_passes,omitempty"`
	FailedAttempts int    `json:"failed_attempts,omitempty"`
}

// RebroadcastStats summarizes one reconciliation pass over kept broadcast txs.
type RebroadcastStats struct {
	Checked     int
	Rebroadcast int
	Finalized   int
	Undone      int
	Errors      int
	ReorgSeen   bool
}

type rebroadcaster struct {
	mu               sync.Mutex
	path             string
	finalDepth       int64
	conflictGrace    int
	maxRetryAttempts int
	maxRetention     time.Duration
	nowFn            func() time.Time
	corruptDisk      bool
	items            []*keptBroadcast
	lastTipHash      string
	lastTipH         uint32
	onUndone         func(txid string, err error)
}

func newRebroadcaster(path string) *rebroadcaster {
	r := &rebroadcaster{
		path:             path,
		finalDepth:       defaultRebroadcastFinalDepth,
		conflictGrace:    defaultConflictGracePasses,
		maxRetryAttempts: defaultMaxRetryAttempts,
		maxRetention:     defaultMaxRetention,
	}
	if path != "" {
		r.load()
	}
	return r
}

func (r *rebroadcaster) now() time.Time {
	if r.nowFn != nil {
		return r.nowFn()
	}
	return time.Now()
}

func broadcastPathFor(checkpointFile string) string {
	if checkpointFile == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(checkpointFile), "broadcasts.json")
}

func (r *rebroadcaster) load() {
	b, err := os.ReadFile(r.path)
	if err != nil {
		if !os.IsNotExist(err) {
			log.WithError(err).Errorf("rebroadcast: failed to read %s; preserving existing file without overwriting", r.path)
			r.corruptDisk = true
		}
		return
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return
	}
	var items []*keptBroadcast
	if err := json.Unmarshal(b, &items); err != nil {
		log.WithError(err).Errorf("rebroadcast: failed to parse %s; preserving file without overwriting", r.path)
		r.corruptDisk = true
		return
	}
	r.items = items
}

func (r *rebroadcaster) saveLocked() {
	if r.path == "" || r.corruptDisk {
		return
	}
	b, err := json.Marshal(r.items)
	if err != nil {
		log.WithError(err).Warnf("rebroadcast: marshal %s failed", r.path)
		return
	}
	if err := atomicWriteFile(r.path, b); err != nil {
		log.WithError(err).Warnf("rebroadcast: persist %s failed", r.path)
	}
}

func atomicWriteFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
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

func (r *rebroadcaster) record(txid, txHex string) {
	if txid == "" || txHex == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, it := range r.items {
		if it.TxID == txid {
			return
		}
	}
	r.items = append(r.items, &keptBroadcast{
		TxID:        txid,
		TxHex:       txHex,
		BroadcastAt: r.now().Unix(),
	})
	r.saveLocked()
}

func (r *rebroadcaster) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.items)
}

func (r *rebroadcaster) drop(txid string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, it := range r.items {
		if it.TxID == txid {
			r.items = append(r.items[:i], r.items[i+1:]...)
			r.saveLocked()
			return
		}
	}
}

func (r *rebroadcaster) setOnUndone(fn func(txid string, err error)) {
	r.mu.Lock()
	r.onUndone = fn
	r.mu.Unlock()
}

// ReconcileBroadcasts checks every kept broadcast transaction against the
// node's live chain and mempool. Transactions evicted by a reorg are sent again
// in broadcast order (so parents precede children); transactions buried at or
// past finalDepth are dropped; permanently invalid transactions or transactions
// exceeding their conflict grace / max retry / retention bounds are removed and
// reported as undone.
func (s *service) ReconcileBroadcasts() RebroadcastStats {
	var st RebroadcastStats
	if s.rebroadcast == nil || s.rpcClient == nil {
		return st
	}
	if s.rebroadcast.count() == 0 {
		return st
	}

	if tipHashBytes, tipH, err := s.GetLatestBlock(); err == nil {
		tipHex := fmt.Sprintf("%x", tipHashBytes)
		s.rebroadcast.mu.Lock()
		if s.rebroadcast.lastTipHash != "" && s.rebroadcast.lastTipHash != tipHex && tipH <= s.rebroadcast.lastTipH {
			st.ReorgSeen = true
			log.Warnf("rebroadcast: reorg detected (tip %d -> %d); checking %d kept transaction(s)",
				s.rebroadcast.lastTipH, tipH, len(s.rebroadcast.items))
		}
		s.rebroadcast.lastTipHash = tipHex
		s.rebroadcast.lastTipH = tipH
		s.rebroadcast.mu.Unlock()
	}

	s.rebroadcast.mu.Lock()
	snapshot := make([]keptBroadcast, len(s.rebroadcast.items))
	for i, it := range s.rebroadcast.items {
		snapshot[i] = *it
	}
	finalDepth := s.rebroadcast.finalDepth
	if finalDepth <= 0 {
		finalDepth = defaultRebroadcastFinalDepth
	}
	conflictGrace := s.rebroadcast.conflictGrace
	if conflictGrace <= 0 {
		conflictGrace = defaultConflictGracePasses
	}
	maxAttempts := s.rebroadcast.maxRetryAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultMaxRetryAttempts
	}
	maxRetention := s.rebroadcast.maxRetention
	if maxRetention <= 0 {
		maxRetention = defaultMaxRetention
	}
	now := s.rebroadcast.now()
	onUndone := s.rebroadcast.onUndone
	s.rebroadcast.mu.Unlock()

	markUndone := func(txid string, reason error) {
		s.rebroadcast.drop(txid)
		st.Undone++
		log.WithError(reason).Warnf("rebroadcast: transaction %s dropped as undone", txid)
		if onUndone != nil {
			onUndone(txid, reason)
		}
	}

	for _, rec := range snapshot {
		st.Checked++
		present, confs, err := s.txStanding(rec.TxID)
		if err != nil {
			st.Errors++
			log.WithError(err).Debugf("rebroadcast: standing check for %s failed; retrying next pass", rec.TxID)
			continue
		}
		if present {
			if confs >= finalDepth {
				s.rebroadcast.drop(rec.TxID)
				st.Finalized++
				continue
			}
			s.rebroadcast.resetCounters(rec.TxID, false)
			continue
		}

		// Neither confirmed on the active chain nor in the mempool: send it again.
		_, berr := s.rpcClient.call("sendrawtransaction", []interface{}{rec.TxHex})
		if berr == nil || isAlreadyKnownTxErr(berr) {
			s.rebroadcast.resetCounters(rec.TxID, true)
			st.Rebroadcast++
			log.Infof("rebroadcast: resent reorg-evicted transaction %s", rec.TxID)
			continue
		}
		if isPermanentInvalidErr(berr) {
			markUndone(rec.TxID, berr)
			continue
		}
		if isRetriableConflictOrMissingErr(berr) {
			passes, attempts := s.rebroadcast.recordFailure(rec.TxID, true)
			if passes >= conflictGrace || attempts >= maxAttempts || isExpiredRetention(rec.BroadcastAt, now, maxRetention) {
				markUndone(rec.TxID, berr)
				continue
			}
			st.Errors++
			log.WithError(berr).Warnf("rebroadcast: transaction %s missing/conflicting inputs (pass %d/%d); will retry", rec.TxID, passes, conflictGrace)
			continue
		}
		// Transient or temporarily non-final / policy rejection (e.g. too-long-mempool-chain,
		// non-final after a chain-shortening reorg, RPC timeout): retry up to bounded limits.
		_, attempts := s.rebroadcast.recordFailure(rec.TxID, false)
		if attempts >= maxAttempts || isExpiredRetention(rec.BroadcastAt, now, maxRetention) {
			markUndone(rec.TxID, berr)
			continue
		}
		st.Errors++
		log.WithError(berr).Warnf("rebroadcast: transient error resending %s (attempt %d/%d); will retry", rec.TxID, attempts, maxAttempts)
	}
	return st
}

func isExpiredRetention(broadcastAt int64, now time.Time, maxRetention time.Duration) bool {
	if broadcastAt <= 0 || maxRetention <= 0 {
		return false
	}
	return now.Sub(time.Unix(broadcastAt, 0)) >= maxRetention
}

func (r *rebroadcaster) resetCounters(txid string, incRebroadcast bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, it := range r.items {
		if it.TxID == txid {
			changed := it.ConflictPasses != 0 || it.FailedAttempts != 0 || incRebroadcast
			it.ConflictPasses = 0
			it.FailedAttempts = 0
			if incRebroadcast {
				it.Rebroadcasts++
			}
			if changed {
				r.saveLocked()
			}
			return
		}
	}
}

func (r *rebroadcaster) recordFailure(txid string, conflict bool) (conflictPasses, failedAttempts int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, it := range r.items {
		if it.TxID == txid {
			it.FailedAttempts++
			if conflict {
				it.ConflictPasses++
			}
			r.saveLocked()
			return it.ConflictPasses, it.FailedAttempts
		}
	}
	return 1, 1
}

// txStanding reports whether txid is confirmed on the active chain (confs > 0)
// or currently present in the mempool (confs == 0). On a node with -txindex,
// getrawtransaction for a transaction whose block was disconnected returns
// blockhash != "" with confirmations <= 0 even when it was not re-admitted to
// the mempool, so any non-confirmed result is verified via getmempoolentry.
func (s *service) txStanding(txid string) (present bool, confs int64, err error) {
	resp, err := s.rpcClient.call("getrawtransaction", []interface{}{txid, true})
	if err != nil {
		if isUnknownNodeTxErr(err) {
			return false, 0, nil
		}
		return false, 0, err
	}
	m, ok := resp.(map[string]interface{})
	if !ok {
		return false, 0, fmt.Errorf("getrawtransaction %s gave %T", txid, resp)
	}
	var c int64
	if v, ok := m["confirmations"].(float64); ok {
		c = int64(v)
	}
	blockHash, _ := m["blockhash"].(string)
	if blockHash != "" && c > 0 {
		return true, c, nil
	}
	// Unconfirmed or disconnected block: verify active mempool membership.
	_, merr := s.rpcClient.call("getmempoolentry", []interface{}{txid})
	if merr == nil {
		return true, 0, nil
	}
	if isNotInMempoolErr(merr) {
		return false, 0, nil
	}
	return false, 0, merr
}

// UnconfirmedAncestorCount queries getmempoolentry for txid and returns its
// ancestorcount (which includes txid itself) if txid is currently in the node's
// mempool.
func (s *service) UnconfirmedAncestorCount(txid string) (int, bool) {
	return s.UnconfirmedAncestorCountContext(context.Background(), txid)
}

func (s *service) UnconfirmedAncestorCountContext(ctx context.Context, txid string) (int, bool) {
	if s.rpcClient == nil || txid == "" || (ctx != nil && ctx.Err() != nil) {
		return 0, false
	}
	resp, err := s.rpcClient.callContext(ctx, "getmempoolentry", []interface{}{txid})
	if err != nil {
		return 0, false
	}
	m, ok := resp.(map[string]interface{})
	if !ok {
		return 0, false
	}
	if v, ok := m["ancestorcount"].(float64); ok && v > 0 {
		return int(v), true
	}
	return 0, false
}

func isUnknownNodeTxErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "txindex") {
		return false
	}
	return strings.Contains(msg, "no such mempool or blockchain transaction")
}

func isNotInMempoolErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not in mempool") ||
		strings.Contains(msg, "no such mempool")
}

func isAlreadyKnownTxErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "already in block chain") ||
		strings.Contains(msg, "txn-already-known") ||
		strings.Contains(msg, "already have transaction") ||
		strings.Contains(msg, "transaction already in block chain")
}

// isPermanentInvalidErr matches consensus invalidity that cannot recover across
// reorganizations. Transient/reorg-recoverable rejections such as non-final
// (locktime after chain rollback) or txn-mempool-conflict are NOT included.
func isPermanentInvalidErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "bad-txns-duplicate") ||
		strings.Contains(msg, "mandatory-script-verify-flag-failed")
}

// isRetriableConflictOrMissingErr matches missing-input or mempool-conflict
// rejections that are given a grace window before declaring the tx undone.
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
