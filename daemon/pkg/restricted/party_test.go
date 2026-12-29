package restricted

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
)

func TestPickTSeqKeepsADayBeforeTBtc(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tBtc := uint32(now.Add(TBtcAhead).Unix())
	ts, err := PickTSeq(now, tBtc)
	if err != nil || int64(ts) != now.Add(TSeqAhead).Unix() {
		t.Fatalf("a lock at once: T_seq %d, %v", ts, err)
	}
	// Two and a half hours later T_seq is pulled in to T_btc - 24 h.
	later := now.Add(150 * time.Minute)
	if ts, err = PickTSeq(later, tBtc); err != nil || int64(tBtc)-int64(ts) != int64(BtcAfterSeq/time.Second) {
		t.Fatalf("a late lock: T_seq %d, %v", ts, err)
	}
	// Past T_btc - 24 h - MinTSeqAhead nothing can be locked.
	if _, err = PickTSeq(now.Add(4*time.Hour), tBtc); err == nil {
		t.Fatal("a lock with no room for T_seq was allowed")
	}
}

func TestCheckLocks(t *testing.T) {
	if err := CheckLocks(1_800_000_000, 1_800_000_000+86_400); err != nil {
		t.Fatal(err)
	}
	if CheckLocks(1_800_000_000, 1_800_000_000+86_399) == nil {
		t.Fatal("T_btc less than a day after T_seq was accepted")
	}
	if CheckLocks(400_000, 1_800_000_000) == nil {
		t.Fatal("a height T_seq was accepted")
	}
}

func TestNoClaimAfterTheCutoffOrNearTBtc(t *testing.T) {
	tSeq := uint32(1_800_000_000)
	tBtc := tSeq + 86_400
	btcNow := int64(tSeq) - 3600
	if err := ClaimAllowed(time.Unix(int64(tSeq)-3601, 0), btcNow, tSeq, tBtc); err != nil {
		t.Fatalf("a claim a second before the cut-off: %v", err)
	}
	if err := ClaimAllowed(time.Unix(int64(tSeq)-3600, 0), btcNow, tSeq, tBtc); !errors.Is(err, ErrNoClaim) {
		t.Fatalf("a claim at the cut-off: %v", err)
	}
	// Bitcoin's clock running ahead: within 12 h of T_btc, no claim.
	if err := ClaimAllowed(time.Unix(int64(tSeq)-7200, 0), int64(tBtc)-12*3600, tSeq, tBtc); !errors.Is(err, ErrNoClaim) {
		t.Fatalf("a claim 12 h before T_btc by Bitcoin's clock: %v", err)
	}
}

// serverHTLCOutput mirrors openampd's strict server-side JSON wire schema
// (where FeePot.Output is *int and dec.DisallowUnknownFields() is active).
type serverHTLCOutput struct {
	Output   int    `json:"output"`
	BuyerAID string `json:"buyer_aid"`
	Hash     string `json:"hash"`
	TSeq     uint32 `json:"t_seq"`
	FeePot   *struct {
		Output        *int   `json:"output"`
		SellerProgram string `json:"seller_program"`
	} `json:"fee_pot"`
}

func TestHTLCOutputFeePotJSONWireSchema(t *testing.T) {
	hashHex := strings.Repeat("ab", 32)
	progHex := strings.Repeat("cd", 32)

	t.Run("vout_1_standard_lock", func(t *testing.T) {
		in := HTLCOutput{
			Output:   0,
			BuyerAID: "buyer-1",
			Hash:     hashHex,
			TSeq:     1_800_000_000,
			FeePot:   &FeePotOutput{Output: 1, SellerProgram: progHex},
		}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		var wire map[string]interface{}
		if err := json.Unmarshal(raw, &wire); err != nil {
			t.Fatalf("Unmarshal map: %v", err)
		}
		fp, ok := wire["fee_pot"].(map[string]interface{})
		if !ok {
			t.Fatalf("fee_pot missing or wrong type in %s", raw)
		}
		if len(fp) != 2 || fp["output"] != float64(1) || fp["seller_program"] != progHex {
			t.Fatalf("fee_pot wire map = %#v, want output=1 seller_program=%s", fp, progHex)
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var srv serverHTLCOutput
		if err := dec.Decode(&srv); err != nil {
			t.Fatalf("server strict decode: %v", err)
		}
		if srv.FeePot == nil || srv.FeePot.Output == nil || *srv.FeePot.Output != 1 || srv.FeePot.SellerProgram != progHex {
			t.Fatalf("server decoded %+v", srv)
		}
	})

	t.Run("vout_0_never_omitted", func(t *testing.T) {
		// When a custom transaction places the fee pot at output 0 and the HTLC
		// at output 1, FeePot.Output == 0 must still serialize "output":0 so
		// openampd's *int field never decodes as nil.
		in := HTLCOutput{
			Output:   1,
			BuyerAID: "buyer-1",
			Hash:     hashHex,
			TSeq:     1_800_000_000,
			FeePot:   &FeePotOutput{Output: 0, SellerProgram: progHex},
		}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		if !strings.Contains(string(raw), `"fee_pot":{"output":0,"seller_program":"`+progHex+`"}`) {
			t.Fatalf("Output: 0 missing or altered in raw JSON: %s", raw)
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var srv serverHTLCOutput
		if err := dec.Decode(&srv); err != nil {
			t.Fatalf("server strict decode: %v", err)
		}
		if srv.FeePot == nil || srv.FeePot.Output == nil || *srv.FeePot.Output != 0 {
			t.Fatalf("Output: 0 decoded as nil or nonzero on server: %+v", srv.FeePot)
		}
	})

	t.Run("non_1_fee_pot_vout", func(t *testing.T) {
		in := HTLCOutput{
			Output:   2,
			BuyerAID: "buyer-1",
			Hash:     hashHex,
			TSeq:     1_800_000_000,
			FeePot:   &FeePotOutput{Output: 5, SellerProgram: progHex},
		}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		var roundTrip HTLCOutput
		if err := json.Unmarshal(raw, &roundTrip); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if roundTrip.Output != 2 || roundTrip.FeePot == nil || roundTrip.FeePot.Output != 5 || roundTrip.FeePot.SellerProgram != progHex {
			t.Fatalf("roundTrip = %+v (fee_pot=%+v)", roundTrip, roundTrip.FeePot)
		}
	})

	t.Run("nil_fee_pot_omitted", func(t *testing.T) {
		in := HTLCOutput{
			Output:   0,
			BuyerAID: "buyer-1",
			Hash:     hashHex,
			TSeq:     1_800_000_000,
		}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		if strings.Contains(string(raw), "fee_pot") {
			t.Fatalf("nil FeePot was not omitted: %s", raw)
		}
	})
}

func TestPartyLockCosignPayloadCarriesFeePotMatchingBuildLock(t *testing.T) {
	var explicitProg [32]byte
	for i := range explicitProg {
		explicitProg[i] = byte(0xa0 + i)
	}
	explicitPayout := append([]byte{0x51, 0x20}, explicitProg[:]...)

	for _, tc := range []struct {
		name   string
		payout []byte
	}{
		{name: "explicit_v1_payout", payout: explicitPayout},
		{name: "wallet_generated_v1_payout", payout: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, party := newFakeLockEnv(t)
			e.addEnclaveCoin(strings.Repeat("61", 32), 0, 250)
			e.addWalletCoin(strings.Repeat("62", 32), 0, 40_000)

			hash := sha256.Sum256([]byte("fee-pot-wire-check-" + tc.name))
			tSeq := uint32(time.Now().Add(4 * time.Hour).Unix())
			locked, err := party.Lock(SwapTerms{
				Hash:      hash,
				SellerAID: e.sellerAID,
				BuyerAID:  e.buyerAID,
				TSeq:      tSeq,
				Value:     100,
				PotAsset:  e.potAssetHex,
				PotValue:  20_000,
				Payout:    tc.payout,
			}, 2)
			if err != nil {
				t.Fatalf("Lock: %v", err)
			}
			if locked.HTLCVout != 0 || locked.PotVout != 1 {
				t.Fatalf("Locked vouts = (%d, %d), want (0, 1)", locked.HTLCVout, locked.PotVout)
			}
			wantProg, err := ProgramOf(locked.Terms.Payout)
			if err != nil {
				t.Fatalf("ProgramOf(locked.Terms.Payout): %v", err)
			}
			if tc.payout != nil && wantProg != explicitProg {
				t.Fatalf("payout program = %x, want %x", wantProg, explicitProg)
			}
			wantProgHex := hex.EncodeToString(wantProg[:])
			if len(wantProgHex) != 64 || wantProgHex != strings.ToLower(wantProgHex) {
				t.Fatalf("wantProgHex = %q, want 64 lowercase hex chars", wantProgHex)
			}

			e.mu.Lock()
			bodies := append([][]byte(nil), e.cosignBodies...)
			bcast := append([]string(nil), e.broadcasted...)
			e.mu.Unlock()
			if len(bodies) != 1 || len(bcast) != 1 {
				t.Fatalf("got %d cosign bodies and %d broadcasts, want 1 and 1", len(bodies), len(bcast))
			}

			// Inspect exact wire JSON map sent to POST /v1/cosign.
			var wire map[string]interface{}
			if err := json.Unmarshal(bodies[0], &wire); err != nil {
				t.Fatalf("Unmarshal cosign body: %v", err)
			}
			rawOuts, ok := wire["htlc_outputs"].([]interface{})
			if !ok || len(rawOuts) != 1 {
				t.Fatalf("htlc_outputs = %#v, want 1 entry", wire["htlc_outputs"])
			}
			entry, ok := rawOuts[0].(map[string]interface{})
			if !ok {
				t.Fatalf("htlc_outputs[0] = %#v", rawOuts[0])
			}
			if entry["output"] != float64(0) ||
				entry["buyer_aid"] != e.buyerAID ||
				entry["hash"] != hex.EncodeToString(hash[:]) ||
				entry["t_seq"] != float64(tSeq) {
				t.Fatalf("unexpected htlc_outputs[0] fields: %#v", entry)
			}
			fp, ok := entry["fee_pot"].(map[string]interface{})
			if !ok || len(fp) != 2 {
				t.Fatalf("htlc_outputs[0].fee_pot = %#v, want 2-field object", entry["fee_pot"])
			}
			if fp["output"] != float64(1) || fp["seller_program"] != wantProgHex {
				t.Fatalf("fee_pot = %#v, want output=1 seller_program=%s", fp, wantProgHex)
			}

			// Verify output 1 of the lock transaction matches the guarded
			// FeePot tree committed by fee_pot.seller_program.
			rawTxHex, ok := wire["tx"].(string)
			if !ok || rawTxHex == "" {
				t.Fatalf("cosign tx field = %#v", wire["tx"])
			}
			u, err := ParseTx(rawTxHex)
			if err != nil {
				t.Fatalf("ParseTx(cosign tx): %v", err)
			}
			if u.Txid() != locked.Txid || bcast[0] != locked.Txid {
				t.Fatalf("txid mismatch: cosign=%s locked=%s broadcast=%s", u.Txid(), locked.Txid, bcast[0])
			}
			potInternal, _ := ReverseHex(e.potAssetHex)
			potTree, err := (covenant.FeePot{
				Hash:          hash,
				BuyerX:        XOnly(e.buyerKey),
				TSeq:          tSeq,
				SellerProgram: wantProg,
				FeeAsset:      potInternal,
				Value:         20_000,
			}).Tree()
			if err != nil {
				t.Fatalf("FeePot.Tree: %v", err)
			}
			if int(locked.PotVout) >= len(u.Tx.Outputs) || !bytes.Equal(u.Tx.Outputs[locked.PotVout].Script, potTree.ScriptPubKey) {
				t.Fatalf("tx output %d script %x != guarded FeePot script %x", locked.PotVout, u.Tx.Outputs[locked.PotVout].Script, potTree.ScriptPubKey)
			}
		})
	}
}

func TestPolicyCosignAndCheckLegacyDisallowUnknownFieldsAndRefusals(t *testing.T) {
	t.Run("legacy_pre_openamp60_server_retries_without_fee_pot", func(t *testing.T) {
		e, party := newFakeLockEnv(t)
		e.mu.Lock()
		e.legacyNoFeePot = true
		e.mu.Unlock()
		e.addEnclaveCoin(strings.Repeat("71", 32), 0, 100)
		e.addWalletCoin(strings.Repeat("72", 32), 0, 35_000)

		hash := sha256.Sum256([]byte("legacy-openampd-compat"))
		tSeq := uint32(time.Now().Add(4 * time.Hour).Unix())
		locked, err := party.Lock(SwapTerms{
			Hash:      hash,
			SellerAID: e.sellerAID,
			BuyerAID:  e.buyerAID,
			TSeq:      tSeq,
			Value:     100,
			PotAsset:  e.potAssetHex,
			PotValue:  20_000,
		}, 2)
		if err != nil {
			t.Fatalf("Lock against pre-openamp#60 server failed: %v", err)
		}
		if locked == nil || locked.Txid == "" {
			t.Fatalf("expected valid Locked result, got %+v", locked)
		}

		e.mu.Lock()
		bodies := append([][]byte(nil), e.cosignBodies...)
		e.mu.Unlock()
		if len(bodies) != 2 {
			t.Fatalf("expected 2 cosign requests (with fee_pot, then legacy retry), got %d", len(bodies))
		}
		if !strings.Contains(string(bodies[0]), `"fee_pot":{`) {
			t.Fatalf("first request did not carry fee_pot: %s", bodies[0])
		}
		if strings.Contains(string(bodies[1]), `"fee_pot"`) {
			t.Fatalf("retry request still carried fee_pot: %s", bodies[1])
		}

		// Direct Policy.Check also preserves the caller's slice and succeeds against legacy servers.
		callerOuts := []HTLCOutput{{
			Output:   0,
			BuyerAID: e.buyerAID,
			Hash:     hex.EncodeToString(hash[:]),
			TSeq:     tSeq,
			FeePot:   &FeePotOutput{Output: 1, SellerProgram: strings.Repeat("aa", 32)},
		}}
		var firstReq CosignRequest
		if err := json.Unmarshal(bodies[0], &firstReq); err != nil {
			t.Fatalf("Unmarshal first cosign body: %v", err)
		}
		if err := party.Policy.Check(CosignRequest{
			Tx:          firstReq.Tx,
			Asset:       e.assetHex,
			SenderAID:   e.sellerAID,
			Inputs:      []int{0},
			HTLCOutputs: callerOuts,
		}); err != nil {
			t.Fatalf("Policy.Check against pre-openamp#60 server failed: %v", err)
		}
		if callerOuts[0].FeePot == nil || callerOuts[0].FeePot.Output != 1 {
			t.Fatalf("caller's HTLCOutputs slice was mutated: %+v", callerOuts[0])
		}
	})

	t.Run("openamp60_refusals_and_other_400_do_not_retry", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			status int
			body   string
		}{
			{
				name:   "policy_403_invalid_fee_pot",
				status: http.StatusForbidden,
				body:   `{"code":"htlc","error":"HTLC output 0: output 1 is not the fee pot its terms describe"}`,
			},
			{
				name:   "bad_request_other_unknown_field",
				status: http.StatusBadRequest,
				body:   `{"error":"json: unknown field \"other\""}`,
			},
			{
				name:   "bad_request_malformed_tx",
				status: http.StatusBadRequest,
				body:   `{"error":"tx: encoding/hex: invalid byte"}`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var hits int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					atomic.AddInt32(&hits, 1)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body))
				}))
				defer srv.Close()

				pol := NewPolicy(srv.URL)
				req := CosignRequest{
					Tx:        "0200000000000000000000",
					Asset:     strings.Repeat("aa", 32),
					SenderAID: "seller-aid",
					Inputs:    []int{0},
					HTLCOutputs: []HTLCOutput{{
						Output:   0,
						BuyerAID: "buyer-aid",
						Hash:     strings.Repeat("11", 32),
						TSeq:     1_800_000_000,
						FeePot:   &FeePotOutput{Output: 1, SellerProgram: strings.Repeat("22", 32)},
					}},
				}
				if _, err := pol.Cosign(req); err == nil {
					t.Fatal("Cosign succeeded on refused request")
				}
				if got := atomic.LoadInt32(&hits); got != 1 {
					t.Fatalf("Cosign made %d requests, want 1 (no retry)", got)
				}
				atomic.StoreInt32(&hits, 0)
				if err := pol.Check(req); err == nil {
					t.Fatal("Check succeeded on refused request")
				}
				if got := atomic.LoadInt32(&hits); got != 1 {
					t.Fatalf("Check made %d requests, want 1 (no retry)", got)
				}
			})
		}
	})
}
