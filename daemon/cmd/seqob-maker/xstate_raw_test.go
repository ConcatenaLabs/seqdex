package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/client"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

func sampleBTCLockRawHex(t *testing.T, prevTxid string, prevVout uint32) string {
	t.Helper()
	h, err := chainhash.NewHashFromStr(prevTxid)
	if err != nil {
		t.Fatal(err)
	}
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(h, prevVout), []byte{0x00}, nil))
	tx.AddTxOut(wire.NewTxOut(50_000, []byte{0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0x87}))
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf.Bytes())
}

func TestPersistAndResumeBtcLegRawHexAndLegacyCompatibility(t *testing.T) {
	dir := t.TempDir()
	prevTxid := strings.Repeat("aa", 32)
	rawHex := sampleBTCLockRawHex(t, prevTxid, 3)

	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	h := sha256.Sum256(secret)
	btcKey, _ := xchain.NewKey()
	seqKey, _ := xchain.NewKey()
	btcChain := xchain.NewBitcoinChain(xchain.NewRPC("127.0.0.1", 1, "u", "p"), "w", &chaincfg.RegressionNetParams)
	seqChain := xchain.NewChain(xchain.NewRPC("127.0.0.1", 2, "u", "p"), "w")

	// Forward persist -> resume restores RawHex, Inputs, Secret, and BtcClaimTxid.
	fwd := &client.MakerForwardResult{
		HashH:        h[:],
		BtcClaimKey:  btcKey,
		SeqRefundKey: seqKey,
		BtcLocktime:  300,
		SeqLocktime:  250,
		BtcLeg: &xchain.LegLock{
			Script:     []byte{0x51},
			Funded:     &xchain.FundedHTLC{TxID: strings.Repeat("bb", 32), Vout: 0, Amount: 50_000},
			Locktime:   300,
			RawHex:     rawHex,
			LockHeight: 190,
		},
		SeqLeg: &xchain.LegLock{
			Script:   []byte{0x52},
			Funded:   &xchain.FundedHTLC{TxID: strings.Repeat("cc", 32), Vout: 1, Amount: 100_000, AssetID: "asset"},
			Locktime: 250,
		},
		Secret:       secret,
		BtcClaimTxid: strings.Repeat("dd", 32),
		MinBTCConf:   6,
		Settled:      false,
	}
	persistXSession(dir, "s-fwd", "o-1", fwd)

	b, err := os.ReadFile(filepath.Join(dir, "s-fwd.json"))
	if err != nil {
		t.Fatal(err)
	}
	var st xmakerSessionState
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	if st.BtcLegRawHex != rawHex {
		t.Fatalf("expected BtcLegRawHex persisted, got %q", st.BtcLegRawHex)
	}
	if st.Settled {
		t.Fatal("expected Settled=false while claim unburied")
	}
	params, err := resumeParamsFromState(&st, btcChain, seqChain, 1000, dir)
	if err != nil {
		t.Fatalf("resumeParamsFromState: %v", err)
	}
	if params.BtcLeg.RawHex != rawHex {
		t.Fatalf("expected BtcLeg.RawHex restored")
	}
	if len(params.BtcLeg.Inputs) != 1 || params.BtcLeg.Inputs[0].TxID != prevTxid || params.BtcLeg.Inputs[0].Vout != 3 {
		t.Fatalf("expected BtcLeg.Inputs parsed from RawHex, got %+v", params.BtcLeg.Inputs)
	}
	if !bytes.Equal(params.Secret, secret) || params.BtcClaimTxid != fwd.BtcClaimTxid {
		t.Fatalf("expected Secret and BtcClaimTxid restored")
	}
	if params.MinBTCConf != 6 || params.BtcLeg.LockHeight != 190 {
		t.Fatalf("expected MinBTCConf=6 and LockHeight=190 restored, got minConf=%d height=%d", params.MinBTCConf, params.BtcLeg.LockHeight)
	}

	// Legacy state file without btc_leg_raw_hex must still load cleanly.
	st.BtcLegRawHex = ""
	legacyParams, err := resumeParamsFromState(&st, btcChain, seqChain, 1000, dir)
	if err != nil {
		t.Fatalf("legacy resumeParamsFromState failed: %v", err)
	}
	if legacyParams.BtcLeg.RawHex != "" || len(legacyParams.BtcLeg.Inputs) != 0 {
		t.Fatalf("expected empty RawHex/Inputs on legacy state, got %+v", legacyParams.BtcLeg)
	}

	// legFromState (sub-asset resume) restores RawHex, LockHeight, and parses Inputs.
	leg, err := legFromState(strings.Repeat("bb", 32), 0, 50_000, "", "51", 300, rawHex, 190)
	if err != nil {
		t.Fatalf("legFromState: %v", err)
	}
	if leg.RawHex != rawHex || leg.LockHeight != 190 || len(leg.Inputs) != 1 || leg.Inputs[0].TxID != prevTxid {
		t.Fatalf("legFromState did not populate RawHex/Inputs/LockHeight: %+v", leg)
	}
}
