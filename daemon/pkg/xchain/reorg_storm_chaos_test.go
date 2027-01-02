package xchain

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

func TestBitcoinChainParamsTestnet5AndTestnet4Unchanged(t *testing.T) {
	if _, err := BitcoinChainParams("invalid-chain"); err == nil {
		t.Fatal("expected error for unknown chain selector")
	}

	// 1. Live Testnet 4 defaults must remain completely untouched.
	t4, err := BitcoinChainParams("testnet4")
	if err != nil {
		t.Fatalf("BitcoinChainParams(testnet4): %v", err)
	}
	if t4.Name != "testnet4" || t4.Net != 0x283f161c || !t4.ReduceMinDifficulty || t4.Bech32HRPSegwit != "tb" {
		t.Fatalf("unexpected testnet4 params change: %+v", t4)
	}
	if fp4 := DefaultFeePolicy(t4); fp4.Floor != 30 || fp4.Cap != 500 || fp4.API != "https://mempool.space/testnet4/api/v1/fees" {
		t.Fatalf("unexpected testnet4 fee policy change: %+v", fp4)
	}

	// 2. Opt-in BIP 95 Testnet 5 parameters.
	t5, err := BitcoinChainParams("testnet5")
	if err != nil {
		t.Fatalf("BitcoinChainParams(testnet5): %v", err)
	}
	if t5.Name != "testnet5" {
		t.Fatalf("Name = %q, want testnet5", t5.Name)
	}
	if t5.DefaultPort != "18353" {
		t.Fatalf("DefaultPort = %q, want 18353", t5.DefaultPort)
	}
	if t5.Net != TestNet5WireNet {
		t.Fatalf("Net = %#x, want %#x", uint32(t5.Net), uint32(TestNet5WireNet))
	}

	// Verify btcd wire serialization emits exact BIP 95 message-start bytes 0x46495645 ("FIVE").
	var wireBuf bytes.Buffer
	if err := wire.WriteMessage(&wireBuf, wire.NewMsgPing(12345), wire.ProtocolVersion, t5.Net); err != nil {
		t.Fatalf("wire.WriteMessage: %v", err)
	}
	if wireBuf.Len() < 4 || binary.BigEndian.Uint32(wireBuf.Bytes()[:4]) != TestNet5Magic || string(wireBuf.Bytes()[:4]) != "FIVE" {
		t.Fatalf("wire magic bytes = %x, want 46495645 (FIVE)", wireBuf.Bytes()[:4])
	}

	// Verify BIP 95 powLimit: compact 0x1a0fffff -> 0000000000000fffff0000000000000000000000000000000000000000000000.
	if t5.PowLimitBits != 0x1a0fffff {
		t.Fatalf("PowLimitBits = %#x, want 0x1a0fffff", t5.PowLimitBits)
	}
	var powBytes [32]byte
	t5.PowLimit.FillBytes(powBytes[:])
	const wantPowHex = "0000000000000fffff0000000000000000000000000000000000000000000000"
	if got := hex.EncodeToString(powBytes[:]); got != wantPowHex {
		t.Fatalf("PowLimit = %s, want %s", got, wantPowHex)
	}

	// Verify BIP 95 genesis hash, no 20-minute min-difficulty exception, softforks at height 1, and nil testnet3 checkpoints.
	if t5.GenesisHash == nil || t5.GenesisHash.String() != TestNet5GenesisHashHex {
		t.Fatalf("GenesisHash = %v, want %s", t5.GenesisHash, TestNet5GenesisHashHex)
	}
	if t5.ReduceMinDifficulty || t5.MinDiffReductionTime != 0 {
		t.Fatalf("testnet5 must disable 20-minute min-difficulty exception: ReduceMinDifficulty=%v MinDiffReductionTime=%v",
			t5.ReduceMinDifficulty, t5.MinDiffReductionTime)
	}
	if t5.BIP0034Height != 1 || t5.BIP0065Height != 1 || t5.BIP0066Height != 1 || TestNet5BIP54Height != 1 {
		t.Fatalf("unexpected activation heights: BIP34=%d BIP65=%d BIP66=%d BIP54=%d",
			t5.BIP0034Height, t5.BIP0065Height, t5.BIP0066Height, TestNet5BIP54Height)
	}
	if len(t5.Checkpoints) != 0 {
		t.Fatalf("testnet5 must not inherit testnet3 checkpoints, got %d", len(t5.Checkpoints))
	}

	// Verify DefaultFeePolicy does not call /testnet4/api on testnet5.
	if fp5 := DefaultFeePolicy(t5); fp5.Floor != 1 || fp5.Cap != 500 || fp5.API != "" {
		t.Fatalf("unexpected testnet5 fee policy: %+v", fp5)
	}

	// Verify Design-A HTLC address derivation, claim, and refund round-trip cleanly on testnet5.
	secret := bytes.Repeat([]byte{0x5a}, 32)
	hl := NewHashLock(secret)
	leg := NewBitcoinLeg(hl, t5)
	claimKey, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	refundKey, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	redeemScript, err := leg.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 850_180)
	if err != nil {
		t.Fatal(err)
	}
	p2shAddr, err := leg.P2SHAddress(redeemScript)
	if err != nil {
		t.Fatal(err)
	}
	decodedP2SH, err := btcutil.DecodeAddress(p2shAddr, t5)
	if err != nil || !decodedP2SH.IsForNet(t5) {
		t.Fatalf("DecodeAddress(%q, testnet5) = %v, err = %v", p2shAddr, decodedP2SH, err)
	}
	wpkhAddr, err := btcutil.NewAddressWitnessPubKeyHash(btcutil.Hash160(claimKey.PubKey()), t5)
	if err != nil || !strings.HasPrefix(wpkhAddr.EncodeAddress(), "tb1q") {
		t.Fatalf("testnet5 segwit address = %v, err = %v", wpkhAddr, err)
	}
	destSPK, err := txscript.PayToAddrScript(wpkhAddr)
	if err != nil {
		t.Fatal(err)
	}
	fundTxid := strings.Repeat("77", 32)
	claimRaw, err := leg.BuildClaimTx(redeemScript, BitcoinSpendInput{
		TxID: fundTxid, Vout: 0, Amount: 500_000, DestPK: destSPK, Fee: 1_500,
	}, claimKey)
	if err != nil {
		t.Fatalf("BuildClaimTx on testnet5: %v", err)
	}
	sigScript, err := htlcSpendSigScript(claimRaw, fundTxid, 0)
	if err != nil {
		t.Fatal(err)
	}
	status, gotPre, err := ClassifyBTCHTLCSpendScriptSig(sigScript, redeemScript)
	if err != nil || status != BTCHTLCSpendClaim || !bytes.Equal(gotPre, secret) {
		t.Fatalf("ClassifyBTCHTLCSpendScriptSig(claim) = (%v, %x, %v)", status, gotPre, err)
	}
	refundRaw, err := leg.BuildRefundTx(redeemScript, BitcoinSpendInput{
		TxID: fundTxid, Vout: 0, Amount: 500_000, DestPK: destSPK, Fee: 1_500,
	}, 850_180, refundKey)
	if err != nil {
		t.Fatalf("BuildRefundTx on testnet5: %v", err)
	}
	refSigScript, err := htlcSpendSigScript(refundRaw, fundTxid, 0)
	if err != nil {
		t.Fatal(err)
	}
	status, _, err = ClassifyBTCHTLCSpendScriptSig(refSigScript, redeemScript)
	if err != nil || status != BTCHTLCSpendRefund {
		t.Fatalf("ClassifyBTCHTLCSpendScriptSig(refund) = (%v, %v)", status, err)
	}
}

type chaosSeqBlock struct {
	anchor        int64
	certified     bool
	confirmations int64
	mediantime    int64
}

type chaosSeqNode struct {
	mu          sync.Mutex
	tipHeight   int64
	tipAnchor   int64
	tipStatus   string
	tipMTP      int64
	blocks      map[string]chaosSeqBlock
	txBlockByID map[string]string
}

func startChaosSeqNode(t *testing.T, st *chaosSeqNode) *Chain {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     interface{}   `json:"id"`
			Method string        `json:"method"`
			Params []interface{} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		reply := func(res interface{}, code int, msg string) {
			if msg != "" {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"id": req.ID, "result": nil,
					"error": map[string]interface{}{"code": code, "message": msg},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": req.ID, "result": res, "error": nil})
		}

		st.mu.Lock()
		defer st.mu.Unlock()

		switch req.Method {
		case "getblockcount":
			reply(st.tipHeight, 0, "")
		case "getblockchaininfo":
			reply(map[string]interface{}{"blocks": st.tipHeight, "mediantime": st.tipMTP}, 0, "")
		case "getanchorstatus":
			reply(map[string]interface{}{
				"validateanchor": true,
				"tipheight":      st.tipHeight,
				"anchorheight":   st.tipAnchor,
				"anchorstatus":   st.tipStatus,
			}, 0, "")
		case "getblockheader":
			hash, _ := req.Params[0].(string)
			b, ok := st.blocks[hash]
			if !ok {
				reply(nil, -5, "Block not found")
				return
			}
			reply(map[string]interface{}{
				"hash":           hash,
				"anchorheight":   b.anchor,
				"poscertified":   b.certified,
				"poscountersigs": 15,
				"posquorum":      14,
				"confirmations":  b.confirmations,
				"mediantime":     b.mediantime,
			}, 0, "")
		case "getrawtransaction":
			txid, _ := req.Params[0].(string)
			bh, ok := st.txBlockByID[txid]
			if !ok {
				reply(nil, -5, "No such mempool or blockchain transaction")
				return
			}
			b, ok := st.blocks[bh]
			confs := int64(0)
			if ok {
				confs = b.confirmations
			}
			reply(map[string]interface{}{
				"txid":          txid,
				"blockhash":     bh,
				"confirmations": confs,
			}, 0, "")
		default:
			reply(nil, -32601, "Method not found: "+req.Method)
		}
	}))
	t.Cleanup(srv.Close)
	host, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	return NewChain(NewRPC(host, port, "u", "p"), "w")
}

func makeReplacementSpendTx(t *testing.T, prevTxid string, prevVout uint32, amount uint64) (string, string) {
	t.Helper()
	pHash, err := chainhash.NewHashFromStr(prevTxid)
	if err != nil {
		t.Fatal(err)
	}
	msg := wire.NewMsgTx(2)
	msg.AddTxIn(wire.NewTxIn(wire.NewOutPoint(pHash, prevVout), []byte{0x00}, nil))
	msg.AddTxOut(wire.NewTxOut(int64(amount), []byte{0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}))
	var buf bytes.Buffer
	if err := msg.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	return msg.TxHash().String(), hex.EncodeToString(buf.Bytes())
}

func TestReorgStorm_RapidParentHeightBurstWithoutMTPAdvance(t *testing.T) {
	oldKeep := KeepEvery
	KeepEvery = time.Hour
	t.Cleanup(func() { KeepEvery = oldKeep })

	btcState, btcChain := newFakeBTCRPCState(t)
	btcChain.SetSpendBurialDepth(6) // 6-block burial depth

	const stalledMTP = int64(1_795_000_000)
	seqNode := &chaosSeqNode{
		tipHeight:   50_000,
		tipAnchor:   200,
		tipStatus:   "ok",
		tipMTP:      stalledMTP,
		blocks:      map[string]chaosSeqBlock{},
		txBlockByID: map[string]string{},
	}
	seqChain := startChaosSeqNode(t, seqNode)

	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	hl := NewHashLock(secret)
	sw := NewSwapBitcoin(btcChain, seqChain, hl)
	backend := sw.btcBackend.(*bitcoinBTCBackend)

	claimKey, _ := NewKey()
	refundKey, _ := NewKey()
	script, err := backend.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 400)
	if err != nil {
		t.Fatal(err)
	}
	prevTxid := strings.Repeat("12", 32)
	lockTxid, lockRaw, vout := makeFakeLockTx(t, script, prevTxid, 0, 1_500_000)

	// Parent height starts at 200 and bursts +25 blocks in rapid minimum-difficulty
	// style while MTP remains pinned at stalledMTP.
	btcState.mu.Lock()
	btcState.tipHeight = 200
	btcState.utxos[prevTxid+":0"] = map[string]interface{}{"value": json.Number("0.01510000"), "confirmations": 20}
	btcState.rawTxs[lockTxid] = map[string]interface{}{"hex": lockRaw, "confirmations": 1}
	btcState.rawHexes[lockTxid] = lockRaw
	btcState.mu.Unlock()

	verified, err := sw.VerifyBTCLeg(hl.Hash, claimKey.PubKey(), refundKey.PubKey(), script, 400, lockTxid, vout, 1_500_000, "", 1)
	if err != nil {
		t.Fatalf("VerifyBTCLeg: %v", err)
	}

	// Suppose BTC bursts to height 220 while Sequentia's MTP gap blocks escaping-stall
	// certification:
	// 1) A SEQ block anchored at 200 (< BTC leg height if leg confirmed at 210) is
	//    refused TERMINALLY (ErrAnchorOrderingTerminal).
	// 2) A SEQ block anchored at 220 (>= 210) whose PoS certification has not yet
	//    formed (certified=false) or whose node anchorstatus is "contested" during
	//    the burst is refused RETRYABLY (ErrAnchorOrdering, NOT terminal).
	const underAnchoredBlk = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const burstUncertifiedBlk = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	seqNode.mu.Lock()
	seqNode.blocks[underAnchoredBlk] = chaosSeqBlock{anchor: 200, certified: true, confirmations: 1, mediantime: stalledMTP}
	seqNode.blocks[burstUncertifiedBlk] = chaosSeqBlock{anchor: 220, certified: false, confirmations: 1, mediantime: stalledMTP}
	seqNode.tipAnchor = 220
	seqNode.tipStatus = "contested"
	seqNode.mu.Unlock()

	if _, err := sw.VerifySeqLegSafe(underAnchoredBlk, 210); !errors.Is(err, ErrAnchorOrderingTerminal) {
		t.Fatalf("expected ErrAnchorOrderingTerminal for under-anchored block during burst, got %v", err)
	}
	if _, err := sw.VerifySeqLegSafe(burstUncertifiedBlk, 210); !errors.Is(err, ErrAnchorOrdering) || errors.Is(err, ErrAnchorOrderingTerminal) {
		t.Fatalf("expected retryable ErrAnchorOrdering while burst block awaits PoS certification, got %v", err)
	}

	// Once committee certification completes and anchorstatus returns to "ok" (even
	// with MTP still at stalledMTP), VerifySeqLegSafe clears.
	seqNode.mu.Lock()
	seqNode.blocks[burstUncertifiedBlk] = chaosSeqBlock{anchor: 220, certified: true, confirmations: 1, mediantime: stalledMTP}
	seqNode.tipStatus = "ok"
	seqNode.mu.Unlock()
	if ev, err := sw.VerifySeqLegSafe(burstUncertifiedBlk, 210); err != nil || !ev.OK {
		t.Fatalf("expected VerifySeqLegSafe to pass after certification, ev=%+v err=%v", ev, err)
	}

	// Broadcast BTC claim and burst parent height 1..6 confirmations without advancing
	// wall clock: keeper must hold through confirmations 1..5 and finish at 6.
	claimTxid, err := sw.ClaimBTCLeg(verified.Leg, claimKey, 1_500)
	if err != nil {
		t.Fatalf("ClaimBTCLeg: %v", err)
	}
	claimRaw := btcState.rawHexes[claimTxid]

	btcState.mu.Lock()
	delete(btcState.mempool, claimTxid)
	delete(btcState.utxos, prevTxid+":0")
	btcState.mu.Unlock()

	for confs := 1; confs <= 6; confs++ {
		btcState.mu.Lock()
		btcState.tipHeight = int64(220 + confs)
		btcState.rawTxs[lockTxid] = map[string]interface{}{"hex": lockRaw, "confirmations": confs + 1}
		btcState.rawTxs[claimTxid] = map[string]interface{}{"hex": claimRaw, "confirmations": confs}
		btcState.mu.Unlock()

		left := backend.keeper().pass()
		if confs < 6 && left != 1 {
			t.Fatalf("confs=%d: keeper stopped before burialDepth=6 (left=%d)", confs, left)
		}
		if confs == 6 && left != 0 {
			t.Fatalf("confs=6: keeper failed to retire buried claim (left=%d)", left)
		}
	}
}

func TestReorgStorm_EqualHeightRivalParentTips(t *testing.T) {
	oldKeep := KeepEvery
	KeepEvery = time.Hour
	t.Cleanup(func() { KeepEvery = oldKeep })

	btcState, btcChain := newFakeBTCRPCState(t)
	btcChain.SetSpendBurialDepth(6)

	var evMu sync.Mutex
	var replacements []BTCLockReplacement
	btcChain.SetOnLockReplaced(func(ev BTCLockReplacement) {
		evMu.Lock()
		replacements = append(replacements, ev)
		evMu.Unlock()
	})

	seqNode := &chaosSeqNode{
		tipHeight:   60_000,
		tipAnchor:   500,
		tipStatus:   "ok",
		tipMTP:      1_795_100_000,
		blocks:      map[string]chaosSeqBlock{},
		txBlockByID: map[string]string{},
	}
	seqChain := startChaosSeqNode(t, seqNode)

	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	hl := NewHashLock(secret)
	sw := NewSwapBitcoin(btcChain, seqChain, hl)
	backend := sw.btcBackend.(*bitcoinBTCBackend)

	claimKey, _ := NewKey()
	refundKey, _ := NewKey()
	script, _ := backend.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 700)
	prevTxid := strings.Repeat("23", 32)
	lockTxid, lockRaw, vout := makeFakeLockTx(t, script, prevTxid, 0, 2_000_000)

	const rivalHeight = int64(500)
	btcState.mu.Lock()
	btcState.tipHeight = rivalHeight
	btcState.bestBlockHash = strings.Repeat("a1", 32)
	btcState.utxos[prevTxid+":0"] = map[string]interface{}{"value": json.Number("0.02010000"), "confirmations": 20}
	btcState.utxos[lockTxid+":0"] = map[string]interface{}{"value": json.Number("0.02000000"), "confirmations": 1}
	btcState.rawTxs[lockTxid] = map[string]interface{}{"hex": lockRaw, "confirmations": 1}
	btcState.rawHexes[lockTxid] = lockRaw
	btcState.mu.Unlock()

	verified, err := sw.VerifyBTCLeg(hl.Hash, claimKey.PubKey(), refundKey.PubKey(), script, 700, lockTxid, vout, 2_000_000, "", 1)
	if err != nil {
		t.Fatal(err)
	}
	claimTxid, err := sw.ClaimBTCLeg(verified.Leg, claimKey, 1_500)
	if err != nil {
		t.Fatal(err)
	}
	claimRaw := btcState.rawHexes[claimTxid]

	// 1. Rival Tip A at height 500: both lock and claim are confirmed at 1 conf (< 6).
	btcState.mu.Lock()
	delete(btcState.mempool, claimTxid)
	delete(btcState.utxos, prevTxid+":0")
	delete(btcState.utxos, lockTxid+":0")
	btcState.rawTxs[claimTxid] = map[string]interface{}{"hex": claimRaw, "confirmations": 1}
	btcState.blocks[rivalHeight] = struct {
		hash string
		txs  []map[string]interface{}
	}{
		hash: strings.Repeat("a1", 32),
		txs: []map[string]interface{}{
			{"txid": claimTxid, "vin": []map[string]interface{}{{"txid": lockTxid, "vout": 0}}},
		},
	}
	btcState.mu.Unlock()

	if left := backend.keeper().pass(); left != 1 {
		t.Fatalf("Tip A (1 conf < 6): keeper must keep watching, left=%d", left)
	}
	status, gotPre, confs, definitive, err := btcChain.ClassifyBTCHTLCSpend(lockTxid, vout, script)
	if err != nil || !definitive || status != BTCHTLCSpendClaim || confs != 1 || !bytes.Equal(gotPre, secret) {
		t.Fatalf("Tip A classify = (%v, %x, confs=%d, def=%v, err=%v)", status, gotPre, confs, definitive, err)
	}

	// 2. Equal-height switch to Rival Tip B at height 500: lock and claim were NOT
	// mined in Tip B, lock returned to mempool unspent, claim evicted!
	btcState.mu.Lock()
	btcState.bestBlockHash = strings.Repeat("b2", 32)
	delete(btcState.blocks, rivalHeight)
	delete(btcState.rawTxs, claimTxid)
	btcState.rawTxs[lockTxid] = map[string]interface{}{"hex": lockRaw, "confirmations": 0}
	btcState.mempool[lockTxid] = mempoolEntry{VSize: 120, AncestorSize: 120, DescendantSize: 120}
	btcState.mempoolUtxos[lockTxid+":0"] = map[string]interface{}{"value": json.Number("0.02000000"), "confirmations": 0}
	btcState.mu.Unlock()

	statusB, _, _, defB, err := btcChain.ClassifyBTCHTLCSpend(lockTxid, vout, script)
	if err != nil || !defB || statusB != BTCHTLCSpendUnspent {
		t.Fatalf("Tip B classify = (%v, def=%v, err=%v), want UNSPENT", statusB, defB, err)
	}
	if left := backend.keeper().pass(); left != 1 {
		t.Fatalf("Tip B: keeper must stay active and recover evicted claim, left=%d", left)
	}
	btcState.mu.Lock()
	pkgCountB := len(btcState.submittedPackages)
	btcState.mu.Unlock()
	if pkgCountB == 0 {
		t.Fatal("Tip B: expected keeper to resubmit [lock, claim] package when lock returned to mempool")
	}

	// 3. Equal-height switch to Rival Tip C at height 500: payer's conflicting
	// replacement spend mined at 1 confirmation! Keeper emits replacement event and
	// keeps watching (1 < burialDepth=6).
	replTxid, replHex := makeReplacementSpendTx(t, prevTxid, 0, 1_990_000)
	btcState.mu.Lock()
	btcState.bestBlockHash = strings.Repeat("c3", 32)
	delete(btcState.mempool, lockTxid)
	delete(btcState.mempoolUtxos, lockTxid+":0")
	delete(btcState.rawTxs, lockTxid)
	// Clear any resubmitted claim from mempool on Tip C.
	for id := range btcState.mempool {
		delete(btcState.mempool, id)
	}
	btcState.rawHexes[replTxid] = replHex
	btcState.rawTxs[replTxid] = map[string]interface{}{"hex": replHex, "confirmations": 1}
	btcState.blocks[rivalHeight] = struct {
		hash string
		txs  []map[string]interface{}
	}{
		hash: strings.Repeat("c3", 32),
		txs: []map[string]interface{}{
			{"txid": replTxid, "vin": []map[string]interface{}{{"txid": prevTxid, "vout": 0}}},
		},
	}
	btcState.mu.Unlock()

	if left := backend.keeper().pass(); left != 1 {
		t.Fatalf("Tip C (1-conf replacement < 6): keeper must keep watching, left=%d", left)
	}
	evMu.Lock()
	gotRepl := len(replacements) == 1 && replacements[0].Confirmed && replacements[0].Confirmations == 1 && replacements[0].ReplacingTxID == replTxid
	evMu.Unlock()
	if !gotRepl {
		t.Fatalf("Tip C: expected 1-conf replacement notification for %s, got %+v", replTxid, replacements)
	}

	// 4. Sequentia leg blockhash & anchor ordering across equal-height parent rival tips:
	// seqBlockA anchored to Tip A disconnects (confirmations = -1), seqBlockB anchored
	// to Tip C becomes active (confirmations = 1).
	const seqTxid = "dededededededededededededededededededededededededededededededede"
	const seqBlkA = "1111111111111111111111111111111111111111111111111111111111111111"
	const seqBlkB = "2222222222222222222222222222222222222222222222222222222222222222"
	seqNode.mu.Lock()
	seqNode.blocks[seqBlkA] = chaosSeqBlock{anchor: rivalHeight, certified: true, confirmations: -1, mediantime: 1_795_100_000}
	seqNode.blocks[seqBlkB] = chaosSeqBlock{anchor: rivalHeight, certified: true, confirmations: 1, mediantime: 1_795_100_000}
	seqNode.txBlockByID[seqTxid] = seqBlkA
	seqNode.mu.Unlock()

	if _, err := seqChain.BlockHashOfTx(seqTxid); err == nil {
		t.Fatal("BlockHashOfTx returned disconnected blockhash on orphaned equal-height tip")
	}
	if _, err := sw.VerifySeqLegSafe(seqBlkA, rivalHeight); !errors.Is(err, ErrAnchorOrdering) || errors.Is(err, ErrAnchorOrderingTerminal) {
		t.Fatalf("VerifySeqLegSafe on disconnected equal-height block = %v", err)
	}

	seqNode.mu.Lock()
	seqNode.txBlockByID[seqTxid] = seqBlkB
	seqNode.mu.Unlock()
	gotBH, err := seqChain.BlockHashOfTx(seqTxid)
	if err != nil || gotBH != seqBlkB {
		t.Fatalf("BlockHashOfTx on active rival tip = (%q, %v)", gotBH, err)
	}
	if ev, err := sw.VerifySeqLegSafe(gotBH, rivalHeight); err != nil || !ev.OK {
		t.Fatalf("VerifySeqLegSafe on active rival block = (%+v, %v)", ev, err)
	}
}

func TestReorgStorm_Deep6To20BlockReorgMidFlight(t *testing.T) {
	oldKeep := KeepEvery
	KeepEvery = time.Hour
	t.Cleanup(func() { KeepEvery = oldKeep })

	const burialDepth = 6

	for _, reorgDepth := range []int64{6, 12, 20} {
		t.Run("reorg_depth_"+strconv.FormatInt(reorgDepth, 10)+"_claim_evicted_and_reburied", func(t *testing.T) {
			btcState, btcChain := newFakeBTCRPCState(t)
			btcChain.SetSpendBurialDepth(burialDepth)

			seqNode := &chaosSeqNode{
				tipHeight:   80_000,
				tipAnchor:   1_000,
				tipStatus:   "ok",
				tipMTP:      1_795_200_000,
				blocks:      map[string]chaosSeqBlock{},
				txBlockByID: map[string]string{},
			}
			seqChain := startChaosSeqNode(t, seqNode)

			secret := make([]byte, 32)
			_, _ = rand.Read(secret)
			hl := NewHashLock(secret)
			sw := NewSwapBitcoin(btcChain, seqChain, hl)
			backend := sw.btcBackend.(*bitcoinBTCBackend)

			claimKey, _ := NewKey()
			refundKey, _ := NewKey()
			script, _ := backend.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 1_500)
			prevTxid := strings.Repeat("34", 32)
			lockTxid, lockRaw, vout := makeFakeLockTx(t, script, prevTxid, 0, 2_500_000)

			// Lock confirmed at height 1000; claim reaches 5 confirmations at height 1004
			// (just shy of burialDepth = 6), while SEQ leg confirmed in seqBlkOld anchored at 1000.
			const lockH = int64(1_000)
			btcState.mu.Lock()
			btcState.tipHeight = lockH + 4
			btcState.utxos[prevTxid+":0"] = map[string]interface{}{"value": json.Number("0.02510000"), "confirmations": 50}
			btcState.rawTxs[lockTxid] = map[string]interface{}{"hex": lockRaw, "confirmations": 5}
			btcState.rawHexes[lockTxid] = lockRaw
			btcState.mu.Unlock()

			v, err := sw.VerifyBTCLeg(hl.Hash, claimKey.PubKey(), refundKey.PubKey(), script, 1_500, lockTxid, vout, 2_500_000, "", 1)
			if err != nil {
				t.Fatal(err)
			}
			claimTxid, err := sw.ClaimBTCLeg(v.Leg, claimKey, 1_500)
			if err != nil {
				t.Fatal(err)
			}
			claimRaw := btcState.rawHexes[claimTxid]

			btcState.mu.Lock()
			delete(btcState.mempool, claimTxid)
			delete(btcState.utxos, prevTxid+":0")
			btcState.rawTxs[claimTxid] = map[string]interface{}{"hex": claimRaw, "confirmations": 5}
			btcState.mu.Unlock()

			if left := backend.keeper().pass(); left != 1 {
				t.Fatalf("at 5/6 confs keeper must remain active, left=%d", left)
			}

			const seqBlkOld = "3333333333333333333333333333333333333333333333333333333333333333"
			const seqBlkNew = "4444444444444444444444444444444444444444444444444444444444444444"
			seqNode.mu.Lock()
			seqNode.blocks[seqBlkOld] = chaosSeqBlock{anchor: lockH, certified: true, confirmations: 4, mediantime: 1_795_200_000}
			seqNode.mu.Unlock()
			if _, err := sw.VerifySeqLegSafe(seqBlkOld, lockH); err != nil {
				t.Fatalf("pre-reorg VerifySeqLegSafe: %v", err)
			}

			// Now a deep parent-chain reorg of reorgDepth (6, 12, or 20) blocks rolls
			// back past height 1000 to forkPoint = 1004 - reorgDepth (< 1000):
			// - Both lock and claim are evicted from blocks and mempool,
			// - Funding input prevTxid:0 is unspent again on the winning chain,
			// - seqBlkOld anchored at 1000 is disconnected (confirmations = -1).
			forkPoint := (lockH + 4) - reorgDepth
			winningTip := lockH + 4 + 2 // winning branch overtakes by 2 blocks
			btcState.mu.Lock()
			btcState.tipHeight = winningTip
			btcState.bestBlockHash = strings.Repeat("d4", 32)
			delete(btcState.rawTxs, lockTxid)
			delete(btcState.rawTxs, claimTxid)
			delete(btcState.mempool, lockTxid)
			delete(btcState.mempool, claimTxid)
			btcState.utxos[prevTxid+":0"] = map[string]interface{}{
				"value":         json.Number("0.02510000"),
				"confirmations": int(winningTip - forkPoint + 30),
			}
			btcState.mu.Unlock()

			seqNode.mu.Lock()
			seqNode.blocks[seqBlkOld] = chaosSeqBlock{anchor: lockH, certified: true, confirmations: -1, mediantime: 1_795_200_000}
			seqNode.tipAnchor = winningTip
			seqNode.mu.Unlock()

			// Orphaned SEQ block is immediately rejected.
			if _, err := sw.VerifySeqLegSafe(seqBlkOld, lockH); !errors.Is(err, ErrAnchorOrdering) {
				t.Fatalf("post-reorg orphaned SEQ block accepted: %v", err)
			}

			// Keeper detects evicted [lock, claim] with unspent lock input and resubmits package!
			if left := backend.keeper().pass(); left != 1 {
				t.Fatalf("post-reorg keeper pass should resubmit and keep watching, left=%d", left)
			}
			btcState.mu.Lock()
			if len(btcState.submittedPackages) != 1 || btcState.submittedPackages[0][0] != lockRaw {
				t.Fatalf("expected 1 [lock, claim] package resubmit after %d-block reorg, got %+v",
					reorgDepth, btcState.submittedPackages)
			}
			resubClaimRaw := btcState.submittedPackages[0][1]
			btcState.mu.Unlock()
			resubClaimTxid, err := txIDFromRawHex(resubClaimRaw)
			if err != nil {
				t.Fatal(err)
			}

			// Winning branch mines the resubmitted [lock, claim] at winningTip+1 and
			// buries it across 6 blocks; non-RBF locktime-0 SEQ leg re-confirms in seqBlkNew.
			newLockH := winningTip + 1
			seqNode.mu.Lock()
			seqNode.blocks[seqBlkNew] = chaosSeqBlock{anchor: newLockH, certified: true, confirmations: 1, mediantime: 1_795_200_600}
			seqNode.tipAnchor = newLockH
			seqNode.mu.Unlock()
			if ev, err := sw.VerifySeqLegSafe(seqBlkNew, newLockH); err != nil || !ev.OK {
				t.Fatalf("re-mined SEQ leg failed VerifySeqLegSafe: ev=%+v err=%v", ev, err)
			}

			for confs := 1; confs <= burialDepth; confs++ {
				btcState.mu.Lock()
				btcState.tipHeight = newLockH + int64(confs-1)
				delete(btcState.utxos, prevTxid+":0")
				delete(btcState.mempool, resubClaimTxid)
				btcState.rawTxs[lockTxid] = map[string]interface{}{"hex": lockRaw, "confirmations": confs}
				btcState.rawHexes[resubClaimTxid] = resubClaimRaw
				btcState.rawTxs[resubClaimTxid] = map[string]interface{}{"hex": resubClaimRaw, "confirmations": confs}
				btcState.mu.Unlock()

				left := backend.keeper().pass()
				if confs < burialDepth && left != 1 {
					t.Fatalf("re-bury confs=%d: keeper exited early (left=%d)", confs, left)
				}
				if confs == burialDepth && left != 0 {
					t.Fatalf("re-bury confs=%d: keeper did not finish at burial depth (left=%d)", confs, left)
				}
			}
		})

		t.Run("reorg_depth_"+strconv.FormatInt(reorgDepth, 10)+"_double_spend_replacement_burial", func(t *testing.T) {
			btcState, btcChain := newFakeBTCRPCState(t)
			btcChain.SetSpendBurialDepth(burialDepth)

			var evMu sync.Mutex
			var events []BTCLockReplacement
			btcChain.SetOnLockReplaced(func(ev BTCLockReplacement) {
				evMu.Lock()
				events = append(events, ev)
				evMu.Unlock()
			})

			secret := make([]byte, 32)
			_, _ = rand.Read(secret)
			hl := NewHashLock(secret)
			sw := NewSwapBitcoin(btcChain, nil, hl)
			backend := sw.btcBackend.(*bitcoinBTCBackend)

			claimKey, _ := NewKey()
			refundKey, _ := NewKey()
			script, _ := backend.HTLCScript(claimKey.PubKey(), refundKey.PubKey(), 1_600)
			prevTxid := strings.Repeat("56", 32)
			lockTxid, lockRaw, vout := makeFakeLockTx(t, script, prevTxid, 0, 2_000_000)

			btcState.mu.Lock()
			btcState.tipHeight = 1_200
			btcState.utxos[prevTxid+":0"] = map[string]interface{}{"value": json.Number("0.02010000"), "confirmations": 40}
			btcState.rawTxs[lockTxid] = map[string]interface{}{"hex": lockRaw, "confirmations": 4}
			btcState.rawHexes[lockTxid] = lockRaw
			btcState.mu.Unlock()

			v, err := sw.VerifyBTCLeg(hl.Hash, claimKey.PubKey(), refundKey.PubKey(), script, 1_600, lockTxid, vout, 2_000_000, "", 1)
			if err != nil {
				t.Fatal(err)
			}
			claimTxid, err := sw.ClaimBTCLeg(v.Leg, claimKey, 1_500)
			if err != nil {
				t.Fatal(err)
			}

			// Deep reorgDepth-block reorg unwinds lock & claim and mines a conflicting
			// payer spend replTxid on the winning branch. Keeper must watch replTxid
			// across confirmations 1..(burialDepth-1) and stop only at burialDepth=6!
			replTxid, replHex := makeReplacementSpendTx(t, prevTxid, 0, 1_990_000)
			replBlockHeight := 1_200 - reorgDepth + 5
			btcState.mu.Lock()
			delete(btcState.mempool, claimTxid)
			delete(btcState.rawTxs, claimTxid)
			delete(btcState.rawTxs, lockTxid)
			delete(btcState.utxos, prevTxid+":0")
			btcState.rawHexes[replTxid] = replHex
			btcState.blocks[replBlockHeight] = struct {
				hash string
				txs  []map[string]interface{}
			}{
				hash: "win-repl-blk",
				txs: []map[string]interface{}{
					{"txid": replTxid, "vin": []map[string]interface{}{{"txid": prevTxid, "vout": 0}}},
				},
			}
			btcState.mu.Unlock()

			for confs := 1; confs <= burialDepth; confs++ {
				btcState.mu.Lock()
				btcState.tipHeight = replBlockHeight + int64(confs-1)
				btcState.rawTxs[replTxid] = map[string]interface{}{"hex": replHex, "confirmations": confs}
				btcState.mu.Unlock()

				left := backend.keeper().pass()
				if confs < burialDepth && left != 1 {
					t.Fatalf("replacement confs=%d: keeper stopped before burialDepth=6 (left=%d)", confs, left)
				}
				if confs == burialDepth && left != 0 {
					t.Fatalf("replacement confs=6: keeper failed to exit once replacement buried (left=%d)", left)
				}
			}
			evMu.Lock()
			nEv := len(events)
			var lastEv BTCLockReplacement
			if nEv > 0 {
				lastEv = events[nEv-1]
			}
			evMu.Unlock()
			if nEv == 0 || !lastEv.Confirmed || lastEv.Confirmations != burialDepth || lastEv.ReplacingTxID != replTxid {
				t.Fatalf("unexpected final replacement event: count=%d last=%+v", nEv, lastEv)
			}
		})
	}
}
