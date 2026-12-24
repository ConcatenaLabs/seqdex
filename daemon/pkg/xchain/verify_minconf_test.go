package xchain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/wire"
)

func TestVerifyFundedHTLCScriptMinConfBoundaries(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, 32)
	hashH := sha256.Sum256(secret)
	claimKey, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	refundKey, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}

	leg := NewBitcoinLeg(NewHashLockFromHash(hashH[:]), &chaincfg.RegressionNetParams)
	script, err := leg.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 500)
	if err != nil {
		t.Fatal(err)
	}
	spk, err := leg.P2SHScriptPubKey(script)
	if err != nil {
		t.Fatal(err)
	}

	const amount = uint64(250_000)
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{}, nil, nil))
	tx.AddTxOut(wire.NewTxOut(int64(amount), spk))
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	rawHex := hex.EncodeToString(buf.Bytes())

	cases := []struct {
		name       string
		confs      int
		minConf    int
		wantErr    error
		wantErrSub string
	}{
		{name: "negative minConf rejected as invalid", confs: 0, minConf: -1, wantErr: ErrBTCLegInvalid, wantErrSub: "negative"},
		{name: "negative minConf with conflicted tx rejected as invalid", confs: -1, minConf: -1, wantErr: ErrBTCLegInvalid, wantErrSub: "negative"},
		{name: "conflicted tx rejected at minConf 0", confs: -1, minConf: 0, wantErr: ErrBTCLegUnconfirmed},
		{name: "0 confs rejected at minConf 2", confs: 0, minConf: 2, wantErr: ErrBTCLegUnconfirmed},
		{name: "1 conf rejected at minConf 2", confs: 1, minConf: 2, wantErr: ErrBTCLegUnconfirmed},
		{name: "2 confs accepted at minConf 2", confs: 2, minConf: 2},
		{name: "3 confs accepted at minConf 2", confs: 3, minConf: 2},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			funded, err := leg.VerifyFundedHTLCScript(rawHex, script, hashH[:], amount, tc.confs, tc.minConf)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				if tc.wantErrSub != "" && !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("err = %v, want substring %q", err, tc.wantErrSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if funded.Confirmations != tc.confs || funded.Amount != amount {
				t.Fatalf("funded = %+v, want confs=%d amount=%d", funded, tc.confs, amount)
			}
		})
	}
}

func TestElementsBackendVerifyMinConfBoundaries(t *testing.T) {
	hashH := sha256.Sum256(bytes.Repeat([]byte{0x43}, 32))
	claimKey, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	refundKey, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	prim := NewHashLockFromHash(hashH[:])

	const (
		amountAtoms = uint64(250_000)
		wantSPK     = "a91400112233445566778899aabbccddeeff0011223387"
	)

	cases := []struct {
		name       string
		confs      int
		minConf    int
		wantErr    error
		wantErrSub string
	}{
		{name: "negative minConf rejected as invalid", confs: 0, minConf: -1, wantErr: ErrBTCLegInvalid, wantErrSub: "negative"},
		{name: "negative minConf with conflicted tx rejected as invalid", confs: -1, minConf: -1, wantErr: ErrBTCLegInvalid, wantErrSub: "negative"},
		{name: "conflicted tx rejected at minConf 0", confs: -1, minConf: 0, wantErr: ErrBTCLegUnconfirmed},
		{name: "0 confs rejected at minConf 2", confs: 0, minConf: 2, wantErr: ErrBTCLegUnconfirmed},
		{name: "1 conf rejected at minConf 2", confs: 1, minConf: 2, wantErr: ErrBTCLegUnconfirmed},
		{name: "2 confs accepted at minConf 2", confs: 2, minConf: 2},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					Method string `json:"method"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				var res interface{}
				switch req.Method {
				case "decodescript":
					res = map[string]interface{}{"p2sh": "2N6ZbXfg1RQ4nGyBv1K1nHCrhLbLbRcMkPn"}
				case "validateaddress":
					res = map[string]interface{}{"scriptPubKey": wantSPK}
				case "getrawtransaction":
					res = map[string]interface{}{
						"confirmations": tc.confs,
						"vout": []map[string]interface{}{
							{
								"n":            0,
								"value":        0.0025,
								"asset":        "aa",
								"scriptPubKey": map[string]interface{}{"hex": wantSPK},
							},
						},
					}
				case "getblockcount":
					res = 100
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"result": res})
			}))
			defer srv.Close()

			u, _ := url.Parse(srv.URL)
			host, portStr, _ := strings.Cut(u.Host, ":")
			port, _ := strconv.Atoi(portStr)
			b := newElementsBTCBackend(NewChain(NewRPC(host, port, "u", "p"), "w"), prim)
			script, err := b.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 500)
			if err != nil {
				t.Fatal(err)
			}

			verified, err := b.VerifyBTCLeg(hashH[:], claimKey.PubKey(), refundKey.PubKey(), script, 500, "txid", 0, amountAtoms, "", tc.minConf)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				if tc.wantErrSub != "" && !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("err = %v, want substring %q", err, tc.wantErrSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if verified.Confirmations != tc.confs || verified.Leg.Funded.Amount != amountAtoms {
				t.Fatalf("verified = %+v, want confs=%d amount=%d", verified, tc.confs, amountAtoms)
			}
		})
	}
}
