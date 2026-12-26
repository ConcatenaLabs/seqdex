package client

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

func TestFormatDvpEligibilityRefusal(t *testing.T) {
	cases := []struct {
		name string
		sell bool
		elig *restricted.Eligibility
		want string
	}{
		{
			name: "nil_eligibility",
			sell: true,
			elig: nil,
			want: dvpGenericEligibilityRefusal,
		},
		{
			name: "blank_reason",
			sell: true,
			elig: &restricted.Eligibility{Code: "frozen", Reason: "   \n\t  "},
			want: dvpGenericEligibilityRefusal,
		},
		{
			name: "empty_code_fails_closed",
			sell: true,
			elig: &restricted.Eligibility{Code: "", Reason: "the seller's account is frozen by the issuer"},
			want: dvpGenericEligibilityRefusal,
		},
		{
			name: "unknown_future_code_fails_closed",
			sell: true,
			elig: &restricted.Eligibility{Code: "sender_jurisdiction", Reason: "maker jurisdiction blocked"},
			want: dvpGenericEligibilityRefusal,
		},
		{
			name: "unregistered_on_main_path_fails_closed",
			sell: true,
			elig: &restricted.Eligibility{Code: "unregistered", Reason: "maker account unregistered"},
			want: dvpGenericEligibilityRefusal,
		},
		{
			name: "sell_hides_all_maker_sender_codes",
			sell: true,
			elig: &restricted.Eligibility{Code: "pledged", Reason: "50 atoms pledged as collateral"},
			want: dvpGenericEligibilityRefusal,
		},
		{
			name: "buy_hides_all_maker_buyer_codes",
			sell: false,
			elig: &restricted.Eligibility{Code: "holder_cap", Reason: "holder cap 2 exceeded"},
			want: dvpGenericEligibilityRefusal,
		},
		{
			name: "sanitizes_control_and_bidi_chars_and_truncates",
			sell: true,
			elig: &restricted.Eligibility{
				Code:   "CATEGORY",
				Reason: "line1\n\r\tline2\x1b[31m\u202espoof " + strings.Repeat("a", 350),
				Onboarding: &restricted.Onboarding{
					Name: "Issuer\nPortal\u202e",
					URL:  "https://issuer.example/apply",
				},
			},
			want: "line1 line2[31mspoof " + strings.Repeat("a", dvpMaxPolicyReasonRunes-len("line1 line2[31mspoof ")) + " — see Issuer Portal: https://issuer.example/apply",
		},
		{
			name: "truncates_multibyte_reason_and_long_onboarding_name",
			sell: true,
			elig: &restricted.Eligibility{
				Code:   "frozen",
				Reason: strings.Repeat("é", dvpMaxPolicyReasonRunes+10),
				Onboarding: &restricted.Onboarding{
					Name: strings.Repeat("ñ", dvpMaxOnboardingNameRunes+10),
					URL:  "https://issuer.example/apply",
				},
			},
			want: strings.Repeat("é", dvpMaxPolicyReasonRunes) + " — see " + strings.Repeat("ñ", dvpMaxOnboardingNameRunes) + ": https://issuer.example/apply",
		},
		{
			name: "invalid_primary_url_falls_back_to_operator_url",
			sell: true,
			elig: &restricted.Eligibility{
				Code:   "category",
				Reason: "recipient lacks category",
				Onboarding: &restricted.Onboarding{
					Name: "Bad",
					URL:  "https://user:pass@evil.example/kyc",
				},
				OperatorOnboarding: &restricted.Onboarding{
					Name: "Operator",
					URL:  "https://operator.example/kyc",
				},
			},
			want: "recipient lacks category — see Operator: https://operator.example/kyc",
		},
		{
			name: "empty_hostname_with_port_falls_back_to_operator_url",
			sell: true,
			elig: &restricted.Eligibility{
				Code:   "category",
				Reason: "recipient lacks category",
				Onboarding: &restricted.Onboarding{
					Name: "NoHost",
					URL:  "https://:443/apply",
				},
				OperatorOnboarding: &restricted.Onboarding{
					Name: "Operator",
					URL:  "https://operator.example/kyc",
				},
			},
			want: "recipient lacks category — see Operator: https://operator.example/kyc",
		},
		{
			name: "oversized_url_rejected",
			sell: true,
			elig: &restricted.Eligibility{
				Code:   "category",
				Reason: "recipient lacks category",
				Onboarding: &restricted.Onboarding{
					Name: "Huge",
					URL:  "https://issuer.example/" + strings.Repeat("x", dvpMaxOnboardingURLBytes),
				},
			},
			want: "recipient lacks category",
		},
		{
			name: "non_loopback_http_url_rejected",
			sell: true,
			elig: &restricted.Eligibility{
				Code:   "category",
				Reason: "recipient lacks category",
				Onboarding: &restricted.Onboarding{
					Name: "Plaintext",
					URL:  "http://issuer.example/kyc",
				},
			},
			want: "recipient lacks category",
		},
		{
			name: "loopback_http_url_allowed",
			sell: true,
			elig: &restricted.Eligibility{
				Code:   "category",
				Reason: "recipient lacks category",
				Onboarding: &restricted.Onboarding{
					URL: "http://127.0.0.1:8080/kyc",
				},
			},
			want: "recipient lacks category — see http://127.0.0.1:8080/kyc",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatDvpEligibilityRefusal(tc.sell, tc.elig); got != tc.want {
				t.Fatalf("got %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestFormatDvpEligibilityRefusalCodeMatrix(t *testing.T) {
	matrix := []struct {
		code       string
		showOnSell bool // maker sells, taker buys
		showOnBuy  bool // maker buys, taker sells
	}{
		{code: "frozen", showOnSell: true, showOnBuy: false},
		{code: "category", showOnSell: true, showOnBuy: false},
		{code: "category_denied", showOnSell: true, showOnBuy: false},
		{code: "holder_cap", showOnSell: true, showOnBuy: false},
		{code: "lockin", showOnSell: true, showOnBuy: true},
		{code: "sender_frozen", showOnSell: false, showOnBuy: true},
		{code: "velocity", showOnSell: false, showOnBuy: true},
		{code: "vesting", showOnSell: false, showOnBuy: true},
		{code: "pledged", showOnSell: false, showOnBuy: true},
		{code: "unregistered", showOnSell: false, showOnBuy: false},
		{code: "", showOnSell: false, showOnBuy: false},
		{code: "unknown_future_code", showOnSell: false, showOnBuy: false},
	}

	for _, row := range matrix {
		reason := "policy refusal for " + row.code
		elig := &restricted.Eligibility{Code: row.code, Reason: reason}
		wantSell := dvpGenericEligibilityRefusal
		if row.showOnSell {
			wantSell = reason
		}
		if got := formatDvpEligibilityRefusal(true, elig); got != wantSell {
			t.Errorf("sell=true code=%q: got %q, want %q", row.code, got, wantSell)
		}
		wantBuy := dvpGenericEligibilityRefusal
		if row.showOnBuy {
			wantBuy = reason
		}
		if got := formatDvpEligibilityRefusal(false, elig); got != wantBuy {
			t.Errorf("sell=false code=%q: got %q, want %q", row.code, got, wantBuy)
		}
	}
}

func TestRunMakerRestrictedDvPPassesPolicyReasonToTaker(t *testing.T) {
	makerKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	policyKey, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	encTree, err := covenant.EnclaveTree(restricted.XOnly(makerKey), restricted.XOnly(policyKey), nil)
	if err != nil {
		t.Fatal(err)
	}
	assetHex := strings.Repeat("aa", 32)
	assetBHex := strings.Repeat("bb", 32)
	makerAID := "maker-aid"
	takerAID := "taker-aid"

	cases := []struct {
		name          string
		sell          bool
		reqTakerAID   string
		enclaveStatus int // 0 -> 200 OK
		elig          restricted.Eligibility
		eligStatus    int // 0 -> 200 OK
		wantFailCode  string
		wantExactMsg  string
		wantZeroHTTP  bool
		wantEligCalls int32
		wantEligAid   string
		wantEligFrom  string
	}{
		{
			name:          "empty_taker_aid_refused_without_policy_calls",
			sell:          true,
			reqTakerAID:   "",
			wantFailCode:  "not_eligible",
			wantExactMsg:  "invalid taker account",
			wantZeroHTTP:  true,
			wantEligCalls: 0,
		},
		{
			name:          "maker_own_aid_as_taker_refused_without_policy_calls",
			sell:          true,
			reqTakerAID:   makerAID,
			wantFailCode:  "not_eligible",
			wantExactMsg:  "invalid taker account",
			wantZeroHTTP:  true,
			wantEligCalls: 0,
		},
		{
			name:          "unregistered_buying_taker_404_gets_reason_and_onboarding",
			sell:          true,
			reqTakerAID:   takerAID,
			enclaveStatus: http.StatusNotFound,
			elig: restricted.Eligibility{
				Eligible: false,
				Code:     "unregistered",
				Reason:   "this account is not registered with the asset's policy server: register its key first (POST /v1/users)",
				Onboarding: &restricted.Onboarding{
					Name: "Acme Issuer",
					URL:  "https://issuer.example/apply",
				},
			},
			wantFailCode:  "not_eligible",
			wantExactMsg:  "this account is not registered with the asset's policy server: register its key first (POST /v1/users) — see Acme Issuer: https://issuer.example/apply",
			wantEligCalls: 1,
			wantEligAid:   takerAID,
			wantEligFrom:  "",
		},
		{
			name:          "unregistered_selling_taker_404_gets_reason_and_onboarding",
			sell:          false,
			reqTakerAID:   takerAID,
			enclaveStatus: http.StatusNotFound,
			elig: restricted.Eligibility{
				Eligible: false,
				Code:     "unregistered",
				Reason:   "this account is not registered with the asset's policy server: register its key first (POST /v1/users)",
			},
			wantFailCode:  "not_eligible",
			wantExactMsg:  "this account is not registered with the asset's policy server: register its key first (POST /v1/users)",
			wantEligCalls: 1,
			wantEligAid:   takerAID,
			wantEligFrom:  "",
		},
		{
			name:          "enclave_404_with_non_unregistered_code_uses_unknown_fallback",
			sell:          false,
			reqTakerAID:   takerAID,
			enclaveStatus: http.StatusNotFound,
			elig: restricted.Eligibility{
				Eligible: false,
				Code:     "category",
				Reason:   "recipient lacks category",
			},
			wantFailCode:  "not_eligible",
			wantExactMsg:  "your account is not known to the asset's policy server",
			wantEligCalls: 1,
			wantEligAid:   takerAID,
			wantEligFrom:  "",
		},
		{
			name:          "enclave_404_with_eligible_true_uses_unknown_fallback",
			sell:          true,
			reqTakerAID:   takerAID,
			enclaveStatus: http.StatusNotFound,
			elig: restricted.Eligibility{
				Eligible: true,
				Code:     "unregistered",
				Reason:   "unexpected reason when eligible",
			},
			wantFailCode:  "not_eligible",
			wantExactMsg:  "your account is not known to the asset's policy server",
			wantEligCalls: 1,
			wantEligAid:   takerAID,
			wantEligFrom:  "",
		},
		{
			name:          "enclave_404_followed_by_eligibility_500_uses_unknown_fallback",
			sell:          true,
			reqTakerAID:   takerAID,
			enclaveStatus: http.StatusNotFound,
			eligStatus:    http.StatusInternalServerError,
			wantFailCode:  "not_eligible",
			wantExactMsg:  "your account is not known to the asset's policy server",
			wantEligCalls: 1,
			wantEligAid:   takerAID,
			wantEligFrom:  "",
		},
		{
			name:          "main_path_eligibility_500_reports_unavailable",
			sell:          true,
			reqTakerAID:   takerAID,
			eligStatus:    http.StatusInternalServerError,
			wantFailCode:  "unavailable",
			wantExactMsg:  "the asset's policy server could not verify eligibility right now",
			wantEligCalls: 1,
			wantEligAid:   takerAID,
			wantEligFrom:  makerAID,
		},
		{
			name:          "enclave_500_reports_unavailable_without_second_rpc",
			sell:          true,
			reqTakerAID:   takerAID,
			enclaveStatus: http.StatusInternalServerError,
			wantFailCode:  "unavailable",
			wantExactMsg:  "the asset's policy server could not verify your account right now",
			wantEligCalls: 0,
		},
		{
			name:        "frozen_buying_taker_gets_policy_reason_and_operator_onboarding",
			sell:        true,
			reqTakerAID: takerAID,
			elig: restricted.Eligibility{
				Eligible: false,
				Code:     "frozen",
				Reason:   "this account is frozen by the issuer",
				OperatorOnboarding: &restricted.Onboarding{
					URL: "https://operator.example/support",
				},
			},
			wantFailCode:  "not_eligible",
			wantExactMsg:  "this account is frozen by the issuer — see https://operator.example/support",
			wantEligCalls: 1,
			wantEligAid:   takerAID,
			wantEligFrom:  makerAID,
		},
		{
			name:        "missing_category_buying_taker_gets_reason_and_onboarding",
			sell:        true,
			reqTakerAID: takerAID,
			elig: restricted.Eligibility{
				Eligible: false,
				Code:     "category",
				Reason:   "recipient taker-aid lacks a permitted category",
				Onboarding: &restricted.Onboarding{
					Name: "KYC Portal",
					URL:  "https://kyc.example/start",
				},
			},
			wantFailCode:  "not_eligible",
			wantExactMsg:  "recipient taker-aid lacks a permitted category — see KYC Portal: https://kyc.example/start",
			wantEligCalls: 1,
			wantEligAid:   takerAID,
			wantEligFrom:  makerAID,
		},
		{
			name:        "maker_sell_sender_frozen_fails_closed_to_generic",
			sell:        true,
			reqTakerAID: takerAID,
			elig: restricted.Eligibility{
				Eligible: false,
				Code:     "sender_frozen",
				Reason:   "the seller's account is frozen by the issuer",
			},
			wantFailCode:  "not_eligible",
			wantExactMsg:  dvpGenericEligibilityRefusal,
			wantEligCalls: 1,
			wantEligAid:   takerAID,
			wantEligFrom:  makerAID,
		},
		{
			name:        "maker_buy_selling_taker_frozen_gets_reason",
			sell:        false,
			reqTakerAID: takerAID,
			elig: restricted.Eligibility{
				Eligible: false,
				Code:     "sender_frozen",
				Reason:   "the seller's account is frozen by the issuer",
			},
			wantFailCode:  "not_eligible",
			wantExactMsg:  "the seller's account is frozen by the issuer",
			wantEligCalls: 1,
			wantEligAid:   makerAID,
			wantEligFrom:  takerAID,
		},
		{
			name:        "maker_buy_maker_category_fails_closed_to_generic",
			sell:        false,
			reqTakerAID: takerAID,
			elig: restricted.Eligibility{
				Eligible: false,
				Code:     "category",
				Reason:   "recipient maker-aid lacks a permitted category",
			},
			wantFailCode:  "not_eligible",
			wantExactMsg:  dvpGenericEligibilityRefusal,
			wantEligCalls: 1,
			wantEligAid:   makerAID,
			wantEligFrom:  takerAID,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var totalCalls atomic.Int32
			var eligCalls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				totalCalls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.URL.Path == "/v1/assets/"+assetHex:
					px := restricted.XOnly(policyKey)
					_ = json.NewEncoder(w).Encode(restricted.Asset{
						ID:        assetHex,
						Ticker:    "RST",
						Precision: 8,
						PolicyPub: hex.EncodeToString(px[:]),
					})
				case r.URL.Path == "/v1/users/"+makerAID+"/address":
					_ = json.NewEncoder(w).Encode(map[string]string{
						"script_pubkey": hex.EncodeToString(encTree.ScriptPubKey),
					})
				case r.URL.Path == "/v1/users/"+takerAID+"/address":
					if tc.enclaveStatus != 0 {
						w.WriteHeader(tc.enclaveStatus)
						_, _ = w.Write([]byte(`{"error":"enclave lookup failed"}`))
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]string{
						"script_pubkey": hex.EncodeToString(encTree.ScriptPubKey),
					})
				case r.URL.Path == "/v1/eligibility":
					eligCalls.Add(1)
					q := r.URL.Query()
					if got := q.Get("asset"); got != assetHex {
						t.Errorf("eligibility asset = %q, want %q", got, assetHex)
					}
					if got := q.Get("atoms"); got != "100" {
						t.Errorf("eligibility atoms = %q, want 100", got)
					}
					if got := q.Get("aid"); got != tc.wantEligAid {
						t.Errorf("eligibility aid = %q, want %q", got, tc.wantEligAid)
					}
					if got := q.Get("from"); got != tc.wantEligFrom {
						t.Errorf("eligibility from = %q, want %q", got, tc.wantEligFrom)
					}
					if tc.eligStatus != 0 {
						w.WriteHeader(tc.eligStatus)
						_, _ = w.Write([]byte(`{"error":"boom"}`))
						return
					}
					_ = json.NewEncoder(w).Encode(tc.elig)
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)

			mc, takerC := restrictedTestCrypters(t)
			party := &restricted.Party{
				Node:   &restricted.Node{Chain: xchain.NewChain(xchain.NewRPC("127.0.0.1", 1, "u", "p"), "w")},
				Policy: restricted.NewPolicy(srv.URL),
				AID:    makerAID,
				Key:    makerKey,
				Asset:  assetHex,
			}
			d := &RestrictedDvP{
				Party:    party,
				Crypter:  mc,
				Value:    100,
				AssetB:   assetBHex,
				Price:    500,
				RfaPerVb: 2,
				Timing:   XcTiming{TermsReqWait: time.Second},
			}
			in := make(chan []byte, 1)
			reqBytes, err := (&XcMsg{Type: XcDvpRequest, TakerAID: tc.reqTakerAID, SeqAmount: 100}).Seal(takerC)
			if err != nil {
				t.Fatal(err)
			}
			in <- reqBytes

			var failMsg *XcMsg
			_, runErr := RunMakerRestrictedDvP(d, tc.sell, encTree.ScriptPubKey, in, func(b []byte) error {
				m, oerr := OpenXcMsg(b, takerC)
				if oerr != nil {
					return oerr
				}
				failMsg = m
				return nil
			})
			if runErr == nil {
				t.Fatal("expected refusal error")
			}
			if failMsg == nil || failMsg.Type != XcFail || failMsg.Code != tc.wantFailCode {
				t.Fatalf("maker reply = %+v, want XcFail(%s)", failMsg, tc.wantFailCode)
			}
			if failMsg.Message != tc.wantExactMsg {
				t.Fatalf("fail message = %q, want %q", failMsg.Message, tc.wantExactMsg)
			}
			if tc.wantZeroHTTP && totalCalls.Load() != 0 {
				t.Fatalf("total policy HTTP calls = %d, want 0", totalCalls.Load())
			}
			if got := eligCalls.Load(); got != tc.wantEligCalls {
				t.Fatalf("eligibility calls = %d, want %d", got, tc.wantEligCalls)
			}
		})
	}
}
