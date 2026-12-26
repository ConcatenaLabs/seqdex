package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/client"
	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

type resumeFakeOps struct {
	client.XcOps
	btcClaimCalls  int
	btcRefundCalls int
}

func (o *resumeFakeOps) ClaimBTCLeg(*xchain.LegLock, *xchain.Key, uint64) (string, error) {
	o.btcClaimCalls++
	return "resumed-btc-claim", nil
}
func (o *resumeFakeOps) RefundBTCLeg(*xchain.LegLock, *xchain.Key, uint32, uint64) (string, error) {
	o.btcRefundCalls++
	return "resumed-btc-refund", nil
}
func (o *resumeFakeOps) InjectSecret([]byte) error       { return nil }
func (o *resumeFakeOps) BtcConfirmations(string) (int, error) { return client.MinBTCLegDepth, nil }

func TestResumeRestrictedDirectory(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, 32)
	hash := sha256.Sum256(secret)
	lockTxid := strings.Repeat("aa", 32)
	claimTxid := strings.Repeat("cc", 32)
	btcKey, err := xchain.NewKey()
	if err != nil {
		t.Fatal(err)
	}

	// Fake Sequentia RPC serving a >50-block-old buyer claim for lockTxid.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     interface{}       `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		reply := func(res interface{}, errMsg string) {
			w.Header().Set("Content-Type", "application/json")
			if errMsg != "" {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "error": map[string]interface{}{"code": -5, "message": errMsg}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "result": res})
		}
		switch req.Method {
		case "getblockchaininfo":
			reply(map[string]interface{}{"mediantime": int64(1_650_000_000)}, "")
		case "gettxout":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if txid == strings.Repeat("bb", 32) {
				reply(map[string]interface{}{"confirmations": 1}, "")
				return
			}
			reply(nil, "")
		case "getrawmempool":
			reply([]string{}, "")
		case "getrawtransaction":
			reply(nil, "No such mempool or blockchain transaction")
		case "gettransaction":
			var txid string
			_ = json.Unmarshal(req.Params[0], &txid)
			if txid == lockTxid {
				reply(map[string]interface{}{"blockhash": "blk-10", "confirmations": 76}, "")
				return
			}
			reply(nil, "Invalid or non-wallet transaction id")
		case "getblockcount":
			reply(int64(85), "")
		case "getblockhash":
			var h int64
			_ = json.Unmarshal(req.Params[0], &h)
			reply(fmt.Sprintf("blk-%d", h), "")
		case "getblockheader":
			var bh string
			_ = json.Unmarshal(req.Params[0], &bh)
			if bh == "blk-10" {
				reply(map[string]interface{}{"height": 10, "confirmations": 76}, "")
				return
			}
			reply(nil, "Block not found")
		case "getblock":
			var bh string
			_ = json.Unmarshal(req.Params[0], &bh)
			if bh == "blk-12" {
				reply(map[string]interface{}{
					"hash": bh,
					"tx": []map[string]interface{}{
						{
							"txid": claimTxid,
							"vin": []map[string]interface{}{
								{"txid": lockTxid, "vout": 0, "txinwitness": []string{"aabb", hex.EncodeToString(secret)}},
							},
						},
					},
				}, "")
				return
			}
			reply(map[string]interface{}{"hash": bh, "tx": []map[string]interface{}{}}, "")
		case "lockunspent":
			reply(true, "")
		default:
			reply(nil, "unsupported: "+req.Method)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	party := &restricted.Party{
		Node:  &restricted.Node{Chain: xchain.NewChain(xchain.NewRPC(u.Hostname(), port, "u", "p"), "w")},
		Asset: strings.Repeat("11", 32),
	}

	dir := t.TempDir()
	// 1. Already settled -> skipped.
	writeRestrictedState(dir, "s1-done", &client.RestrictedResult{Role: "seller", Settled: true})
	// 2. Unfunded seller -> ended cleanly.
	writeRestrictedState(dir, "s2-unfunded", &client.RestrictedResult{Role: "seller", BtcKeyHex: hex.EncodeToString(btcKey.Bytes())})
	// 2b. Unsettled seller still active before T_seq -> must NOT block s3-claim!
	activeLockTxid := strings.Repeat("bb", 32)
	writeRestrictedState(dir, "s2b-active-seller", &client.RestrictedResult{
		Role:      "seller",
		Asset:     party.Asset,
		HashH:     hex.EncodeToString(hash[:]),
		TBtc:      2_000_000_000,
		TSeq:      1_900_000_000,
		BtcKeyHex: hex.EncodeToString(btcKey.Bytes()),
		BtcLeg:    &xchain.LegLock{Script: []byte{0x51}, Funded: &xchain.FundedHTLC{TxID: strings.Repeat("fc", 32), Vout: 0, Amount: 50_000}},
		Locked:    &restricted.Locked{Terms: restricted.SwapTerms{Hash: hash, TSeq: 1_900_000_000}, Txid: activeLockTxid, HTLCVout: 0, PotVout: 1},
	})
	// 3. Seller with >50-block-old claim -> claims BTC and settles even after s2b.
	writeRestrictedState(dir, "s3-claim", &client.RestrictedResult{
		Role:      "seller",
		Asset:     party.Asset,
		HashH:     hex.EncodeToString(hash[:]),
		TBtc:      1_800_000_000,
		TSeq:      1_700_000_000,
		BtcKeyHex: hex.EncodeToString(btcKey.Bytes()),
		BtcLeg:    &xchain.LegLock{Script: []byte{0x51}, Funded: &xchain.FundedHTLC{TxID: strings.Repeat("fe", 32), Vout: 0, Amount: 50_000}},
		Locked:    &restricted.Locked{Terms: restricted.SwapTerms{Hash: hash, TSeq: 1_700_000_000}, Txid: lockTxid, HTLCVout: 0, PotVout: 1},
	})
	// 4. Buyer whose BTC refund is not due yet -> remains owed.
	writeRestrictedState(dir, "s4-early-buyer", &client.RestrictedResult{
		Role:      "buyer",
		Asset:     party.Asset,
		HashH:     hex.EncodeToString(hash[:]),
		Secret:    hex.EncodeToString(secret),
		TBtc:      1_800_000_000,
		BtcKeyHex: hex.EncodeToString(btcKey.Bytes()),
		BtcLeg:    &xchain.LegLock{Script: []byte{0x51}, Funded: &xchain.FundedHTLC{TxID: strings.Repeat("fd", 32), Vout: 0, Amount: 50_000}, Locktime: 1_800_000_000},
	})

	ops := &resumeFakeOps{}
	cfg := restrictedMakerConfig{
		cross:    crossMakerConfig{stateDir: dir, spendFee: 1000},
		rfaPerVb: 2,
		resume:   true,
	}
	owed := resumeRestricted(cfg, party, func() (int64, error) { return 1_750_000_000, nil }, func([]byte) (client.XcOps, error) { return ops, nil })
	if owed != 2 {
		t.Fatalf("resumeRestricted owed = %d, want 2 (s2b-active-seller + s4-early-buyer)", owed)
	}
	if ops.btcClaimCalls != 1 {
		t.Fatalf("btcClaimCalls = %d, want 1", ops.btcClaimCalls)
	}

	// Verify s2-unfunded and s3-claim were persisted cleanly.
	var s2, s3 client.RestrictedResult
	b2, _ := os.ReadFile(filepath.Join(dir, "restricted-s2-unfunded.json"))
	_ = json.Unmarshal(b2, &s2)
	if s2.Pending() || s2.Ended == "" {
		t.Fatalf("s2-unfunded not ended on disk: %+v", s2)
	}
	b3, _ := os.ReadFile(filepath.Join(dir, "restricted-s3-claim.json"))
	_ = json.Unmarshal(b3, &s3)
	if !s3.Settled || s3.BtcClaimTxid != "resumed-btc-claim" {
		t.Fatalf("s3-claim not settled on disk: %+v", s3)
	}

	// Once Bitcoin MTP passes T_btc, a second run finishes s4-early-buyer (leaving only s2b-active-seller).
	owed = resumeRestricted(cfg, party, func() (int64, error) { return 1_800_000_600, nil }, func([]byte) (client.XcOps, error) { return ops, nil })
	if owed != 1 {
		t.Fatalf("second resumeRestricted owed = %d, want 1 (only s2b-active-seller)", owed)
	}
	if ops.btcRefundCalls != 1 {
		t.Fatalf("btcRefundCalls = %d, want 1", ops.btcRefundCalls)
	}
}

func TestResumeRestrictedRejectsZeroFeeRateDirErrorAndWriteFailure(t *testing.T) {
	dir := t.TempDir()
	btcKey, _ := xchain.NewKey()
	writeRestrictedState(dir, "s1", &client.RestrictedResult{Role: "seller", BtcKeyHex: hex.EncodeToString(btcKey.Bytes())})

	party := &restricted.Party{Node: &restricted.Node{}}
	if owed := resumeRestricted(restrictedMakerConfig{cross: crossMakerConfig{stateDir: dir}, rfaPerVb: 0, resume: true},
		party, func() (int64, error) { return 0, nil }, nil); owed == 0 {
		t.Fatal("expected non-zero owed when rfaPerVb=0")
	}

	// Missing / unreadable state directory must return non-zero owed instead of silent 0.
	if owed := resumeRestricted(restrictedMakerConfig{cross: crossMakerConfig{stateDir: filepath.Join(dir, "missing")}, rfaPerVb: 2, resume: true},
		party, func() (int64, error) { return 0, nil }, nil); owed == 0 {
		t.Fatal("expected non-zero owed when stateDir cannot be read")
	}

	// Deterministic write failure (even under root): delete dir inside the
	// callback so os.CreateTemp inside writeRestrictedStateErr fails with ENOENT.
	subDir := filepath.Join(dir, "vanishing")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := bytes.Repeat([]byte{0x42}, 32)
	hash := sha256.Sum256(secret)
	writeRestrictedState(subDir, "s1", &client.RestrictedResult{
		Role:      "buyer",
		Asset:     strings.Repeat("11", 32),
		HashH:     hex.EncodeToString(hash[:]),
		Secret:    hex.EncodeToString(secret),
		TBtc:      1_700_000_000,
		BtcKeyHex: hex.EncodeToString(btcKey.Bytes()),
		BtcLeg:    &xchain.LegLock{Script: []byte{0x51}, Funded: &xchain.FundedHTLC{TxID: strings.Repeat("fd", 32), Vout: 0, Amount: 50_000}, Locktime: 1_700_000_000},
	})
	ops := &resumeFakeOps{}
	if owed := resumeRestricted(restrictedMakerConfig{cross: crossMakerConfig{stateDir: subDir, spendFee: 1000}, rfaPerVb: 2, resume: true},
		party, func() (int64, error) {
			_ = os.RemoveAll(subDir)
			return 1_700_000_600, nil
		}, func([]byte) (client.XcOps, error) { return ops, nil }); owed != 1 {
		t.Fatalf("expected owed = 1 when state write fails, got %d", owed)
	}
}

func TestRunLockedRestrictedLiftFailsClosedOnBadSessionIDOrLockError(t *testing.T) {
	dir := t.TempDir()
	called := 0
	fn := func() (string, bool, error) {
		called++
		return "tx", true, nil
	}

	for _, bad := range []string{"", ".", "..", "a/b", "a\\b", "../escape", "foo..bar"} {
		if _, ok, err := runLockedRestrictedLift(dir, bad, fn); err == nil || ok {
			t.Fatalf("expected invalid sid %q to fail closed, got ok=%v err=%v", bad, ok, err)
		}
		if err := writeRestrictedStateErr(dir, bad, &client.RestrictedResult{}); err == nil {
			t.Fatalf("expected writeRestrictedStateErr to reject invalid sid %q", bad)
		}
	}

	// Missing/unwritable stateDir must fail closed.
	if _, ok, err := runLockedRestrictedLift(filepath.Join(dir, "nonexistent"), "good-sid", fn); err == nil || ok {
		t.Fatalf("expected missing stateDir to fail closed, got ok=%v err=%v", ok, err)
	}

	// Held session lock must fail closed without invoking fn.
	unlock, err := lockRestrictedSession(dir, "busy-sid")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, ok, err := runLockedRestrictedLift(dir, "busy-sid", fn); err == nil || ok {
		t.Fatalf("expected locked session to fail closed, got ok=%v err=%v", ok, err)
	}
	if called != 0 {
		t.Fatalf("lift callback must never run when lock fails, called=%d", called)
	}

	// Unlocked valid sid succeeds.
	txid, ok, err := runLockedRestrictedLift(dir, "free-sid", fn)
	if err != nil || !ok || txid != "tx" || called != 1 {
		t.Fatalf("expected free valid session to succeed, got (%q, %v, %v, called=%d)", txid, ok, err, called)
	}
}
