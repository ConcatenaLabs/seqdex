package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/ocean/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
	"github.com/aejkcs50/seqdex/daemon/pkg/seqnet"
	"github.com/vulpemventures/go-elements/address"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/network"
	"github.com/vulpemventures/go-elements/transaction"
)

const (
	testNativeAsset = "5ac9f65c0efcc4775e0baec4ec03abdde22473cd3cf33c0419ca290e0751b225"
	testGoldAsset   = "9d1a4e2a5b7c3f8e6d0b1c2a3f4e5d6c7b8a9f0e1d2c3b4a5f6e7d8c9b0a1f2e"
	testUSDAsset    = "f3d1ec678811398cd2ae277cbe3849c6f6dbd72c74bc542f7c4b11ff0e820958"
	testTokenAsset  = "1111111111111111111111111111111111111111111111111111111111111111"
)

type mockBlockInfo struct {
	hash   string
	height uint64
	ts     int64
}

func (b mockBlockInfo) GetHash() string     { return b.hash }
func (b mockBlockInfo) GetHeight() uint64   { return b.height }
func (b mockBlockInfo) GetTimestamp() int64 { return b.ts }

type mockUtxoStatus struct {
	txid      string
	blockInfo ports.BlockInfo
}

func (s mockUtxoStatus) GetTxid() string               { return s.txid }
func (s mockUtxoStatus) GetBlockInfo() ports.BlockInfo { return s.blockInfo }

type testUtxo struct {
	txid, asset, script string
	vout                uint32
	value               uint64
	assetBlinder        string
	valueBlinder        string
	confirmed           bool
	spent               bool
	redeemScript        string
}

func (u testUtxo) GetTxid() string         { return u.txid }
func (u testUtxo) GetIndex() uint32        { return u.vout }
func (u testUtxo) GetAsset() string        { return u.asset }
func (u testUtxo) GetValue() uint64        { return u.value }
func (u testUtxo) GetScript() string       { return u.script }
func (u testUtxo) GetAssetBlinder() string { return u.assetBlinder }
func (u testUtxo) GetValueBlinder() string { return u.valueBlinder }
func (u testUtxo) GetRedeemScript() string { return u.redeemScript }
func (u testUtxo) GetConfirmedStatus() ports.UtxoStatus {
	if !u.confirmed {
		return nil
	}
	return mockUtxoStatus{blockInfo: mockBlockInfo{hash: "abcd", height: 100, ts: 1700000000}}
}
func (u testUtxo) GetSpentStatus() ports.UtxoStatus {
	if !u.spent {
		return nil
	}
	return mockUtxoStatus{txid: "spenttx", blockInfo: mockBlockInfo{hash: "beef", height: 101}}
}

func makeConfirmedUtxo(label, asset string, value uint64) testUtxo {
	h := sha256.Sum256([]byte(label))
	return testUtxo{
		txid:      hex.EncodeToString(h[:]),
		vout:      0,
		asset:     asset,
		value:     value,
		script:    "0014" + hex.EncodeToString(h[:20]),
		confirmed: true,
	}
}

type broadcastRecord struct {
	inputs       []ports.TxInput
	outputs      []ports.TxOutput
	inputsToSign []ports.UtxoKey
	blinded      bool
	txid         string
}

type fakeConsolidateWallet struct {
	mu sync.Mutex

	net         network.Network
	nativeAsset string
	rates       map[string]uint64 // asset -> rate; missing means not listed
	rateErr     error

	spendable []ports.Utxo
	locked    []ports.Utxo
	lockedMap map[string]bool

	listErr      error
	deriveErr    error
	estimateErr  error
	estimateFee  uint64 // if > 0 overrides per-input formula
	feePerInput  uint64
	feeBase      uint64
	lockErr      error
	createErr    error
	blindErr     error
	signErr      error
	broadcastErr error

	onSign      func() // called, unlocked, as SignPset starts
	onBroadcast func() // called, unlocked, as BroadcastTransaction starts

	ownBlindKey []byte // returned by OwnBlindingKey when non-empty
	confAddrs   bool   // derive confidential addresses when true

	addrSeq       int
	listCalls     int
	lockCalls     int
	createCalls   int
	blindCalls    int
	signCalls     int
	broadcasts    []broadcastRecord
	sent          []string // every raw tx given to BroadcastTransaction, accepted or not
	pendingInputs []ports.TxInput
	pendingOuts   []ports.TxOutput
	pendingBlind  bool
	pendingSign   []ports.UtxoKey
}

func newFakeConsolidateWallet() *fakeConsolidateWallet {
	net := seqnet.SequentiaRegtest
	net.AssetID = testNativeAsset
	return &fakeConsolidateWallet{
		net:         net,
		nativeAsset: testNativeAsset,
		rates:       map[string]uint64{testNativeAsset: 100_000_000},
		lockedMap:   make(map[string]bool),
		feePerInput: 20,
		feeBase:     100,
		ownBlindKey: makeDummyPubKey(),
	}
}

func makeDummyPubKey() []byte {
	// Valid 33-byte compressed pubkey prefix 0x02 + 32 bytes (used as blinding pubkey in tests).
	b := make([]byte, 33)
	b[0] = 0x02
	for i := 1; i < 33; i++ {
		b[i] = byte(i)
	}
	return b
}

func (f *fakeConsolidateWallet) Network() network.Network { return f.net }
func (f *fakeConsolidateWallet) NativeAsset() string      { return f.nativeAsset }
func (f *fakeConsolidateWallet) Account() ports.Account   { return &fakeAccount{w: f} }
func (f *fakeConsolidateWallet) Transaction() ports.Transaction {
	return &fakeTx{w: f}
}

func (f *fakeConsolidateWallet) FeeExchangeRate(asset string) (uint64, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rateErr != nil {
		return 0, false, f.rateErr
	}
	if r, ok := f.rates[normalizeAsset(asset)]; ok && r > 0 {
		return r, true, nil
	}
	return 0, false, nil
}

func (f *fakeConsolidateWallet) OwnBlindingKey(_ context.Context, _ string, _, given []byte) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(given) > 0 {
		return given
	}
	return f.ownBlindKey
}

type fakeAccount struct {
	ports.Account
	w *fakeConsolidateWallet
}

func (a *fakeAccount) ListUtxos(_ context.Context, _ string) ([]ports.Utxo, []ports.Utxo, error) {
	a.w.mu.Lock()
	defer a.w.mu.Unlock()
	a.w.listCalls++
	if a.w.listErr != nil {
		return nil, nil, a.w.listErr
	}
	spend := make([]ports.Utxo, 0, len(a.w.spendable))
	locked := append([]ports.Utxo{}, a.w.locked...)
	for _, u := range a.w.spendable {
		if a.w.lockedMap[coinKey(u)] {
			locked = append(locked, u)
			continue
		}
		spend = append(spend, u)
	}
	return spend, locked, nil
}

func (a *fakeAccount) DeriveChangeAddresses(_ context.Context, _ string, num int) ([]string, error) {
	a.w.mu.Lock()
	defer a.w.mu.Unlock()
	if a.w.deriveErr != nil {
		return nil, a.w.deriveErr
	}
	out := make([]string, 0, num)
	for i := 0; i < num; i++ {
		a.w.addrSeq++
		h := sha256.Sum256([]byte(fmt.Sprintf("chg-%d", a.w.addrSeq)))
		if a.w.confAddrs {
			addr, err := address.ToBlech32(&address.Blech32{
				Prefix:    a.w.net.Blech32,
				Version:   0,
				Program:   h[:20],
				PublicKey: a.w.ownBlindKey,
			})
			if err != nil {
				return nil, err
			}
			out = append(out, addr)
		} else {
			addr, err := address.ToBech32(&address.Bech32{
				Prefix:  a.w.net.Bech32,
				Version: 0,
				Program: h[:20],
			})
			if err != nil {
				return nil, err
			}
			out = append(out, addr)
		}
	}
	return out, nil
}

type fakeTx struct {
	ports.Transaction
	w *fakeConsolidateWallet
}

func (t *fakeTx) EstimateFees(_ context.Context, ins []ports.TxInput, outs []ports.TxOutput, _ uint64) (uint64, error) {
	t.w.mu.Lock()
	defer t.w.mu.Unlock()
	if t.w.estimateErr != nil {
		return 0, t.w.estimateErr
	}
	if t.w.estimateFee > 0 {
		return t.w.estimateFee, nil
	}
	extra := uint64(0)
	for _, o := range outs {
		if o.GetBlindingKey() != "" {
			extra += 200
		} else {
			extra += 10
		}
	}
	return t.w.feeBase + uint64(len(ins))*t.w.feePerInput + extra, nil
}

func (t *fakeTx) LockUtxos(_ context.Context, _ string, us []ports.Utxo) error {
	t.w.mu.Lock()
	defer t.w.mu.Unlock()
	t.w.lockCalls++
	if t.w.lockErr != nil {
		return t.w.lockErr
	}
	for _, u := range us {
		t.w.lockedMap[coinKey(u)] = true
	}
	return nil
}

func (t *fakeTx) CreatePset(_ context.Context, ins []ports.TxInput, outs []ports.TxOutput) (string, error) {
	t.w.mu.Lock()
	defer t.w.mu.Unlock()
	t.w.createCalls++
	if t.w.createErr != nil {
		return "", t.w.createErr
	}
	for _, in := range ins {
		k := fmt.Sprintf("%s:%d", in.GetTxid(), in.GetIndex())
		if !t.w.lockedMap[k] {
			return "", fmt.Errorf("input %s is not locked", k)
		}
	}
	t.w.pendingInputs = append([]ports.TxInput{}, ins...)
	t.w.pendingOuts = append([]ports.TxOutput{}, outs...)
	t.w.pendingBlind = false
	return "pset-base64", nil
}

func (t *fakeTx) BlindPset(_ context.Context, pset string, _ []ports.UnblindedInput) (string, error) {
	t.w.mu.Lock()
	defer t.w.mu.Unlock()
	t.w.blindCalls++
	if t.w.blindErr != nil {
		return "", t.w.blindErr
	}
	t.w.pendingBlind = true
	return pset + "-blinded", nil
}

func (t *fakeTx) SignPset(_ context.Context, _ string, extractRawTx bool, inputsToSign []ports.UtxoKey) (string, error) {
	if t.w.onSign != nil {
		t.w.onSign()
	}
	t.w.mu.Lock()
	defer t.w.mu.Unlock()
	t.w.signCalls++
	if t.w.signErr != nil {
		return "", t.w.signErr
	}
	if !extractRawTx {
		return "", errors.New("expected extractRawTx=true")
	}
	if len(inputsToSign) == 0 {
		return "", errors.New("inputsToSign must not be empty")
	}
	t.w.pendingSign = append([]ports.UtxoKey{}, inputsToSign...)
	return fakeRawTx(t.w.pendingInputs, t.w.pendingOuts)
}

// fakeRawTx is a parseable transaction with these inputs and outputs, and no signatures.
func fakeRawTx(ins []ports.TxInput, outs []ports.TxOutput) (string, error) {
	tx := transaction.NewTx(2)
	for _, in := range ins {
		hash, err := elementsutil.TxIDToBytes(in.GetTxid())
		if err != nil {
			return "", err
		}
		tx.AddInput(transaction.NewTxInput(hash, in.GetIndex()))
	}
	for _, out := range outs {
		asset, err := elementsutil.AssetHashToBytes(out.GetAsset())
		if err != nil {
			return "", err
		}
		value, err := elementsutil.ValueToBytes(out.GetAmount())
		if err != nil {
			return "", err
		}
		script, err := hex.DecodeString(out.GetScript())
		if err != nil {
			return "", err
		}
		tx.AddOutput(transaction.NewTxOutput(asset, value, script))
	}
	return tx.ToHex()
}

func (t *fakeTx) BroadcastTransaction(_ context.Context, rawTxHex string) (string, error) {
	if t.w.onBroadcast != nil {
		t.w.onBroadcast()
	}
	t.w.mu.Lock()
	defer t.w.mu.Unlock()
	t.w.sent = append(t.w.sent, rawTxHex)
	if t.w.broadcastErr != nil {
		return "", t.w.broadcastErr
	}
	txid := fmt.Sprintf("mergetx-%d", len(t.w.broadcasts)+1)
	t.w.broadcasts = append(t.w.broadcasts, broadcastRecord{
		inputs:       t.w.pendingInputs,
		outputs:      t.w.pendingOuts,
		inputsToSign: t.w.pendingSign,
		blinded:      t.w.pendingBlind,
		txid:         txid,
	})
	return txid, nil
}

func TestConsolidateBelowAndAtThresholdDoesNothing(t *testing.T) {
	w := newFakeConsolidateWallet()
	for i := 0; i < 10; i++ {
		w.spendable = append(w.spendable, makeConfirmedUtxo(fmt.Sprintf("n-%d", i), testNativeAsset, 50_000))
	}
	c := newCoinConsolidator(consolidateConfig{
		Account: "acct", Threshold: 10, BatchSize: 5, Interval: time.Second, MsatsPerByte: 150,
	}, w, newSpentGuard(), &sync.Mutex{}, nil, nil)
	c.logf = func(string, ...interface{}) {}

	res, err := c.consolidateOnce(context.Background())
	if err != nil {
		t.Fatalf("consolidateOnce err: %v", err)
	}
	if len(res) != 0 {
		t.Fatalf("expected 0 merges at threshold, got %d", len(res))
	}
	if w.lockCalls != 0 || len(w.broadcasts) != 0 {
		t.Fatalf("expected no lock/broadcast at threshold, got locks=%d broadcasts=%d", w.lockCalls, len(w.broadcasts))
	}

	// Disabled (threshold == 0) must not even list UTXOs.
	w.listCalls = 0
	c.cfg.Threshold = 0
	res, err = c.consolidateOnce(context.Background())
	if err != nil || len(res) != 0 || w.listCalls != 0 {
		t.Fatalf("disabled consolidator should no-op: res=%v err=%v listCalls=%d", res, err, w.listCalls)
	}
}

func TestConsolidateAboveThresholdBoundedBatchLeavesUnsafeCoinsUntouched(t *testing.T) {
	w := newFakeConsolidateWallet()
	guard := newSpentGuard()

	// 12 confirmed unlocked coins with increasing values (10_000 .. 120_000).
	for i := 1; i <= 12; i++ {
		w.spendable = append(w.spendable, makeConfirmedUtxo(fmt.Sprintf("conf-%02d", i), testNativeAsset, uint64(i)*10_000))
	}
	// Add 10 unconfirmed coins, 5 locked coins, 3 spent-guard held coins, 2 spent coins.
	unconfKeys := map[string]bool{}
	for i := 0; i < 10; i++ {
		u := makeConfirmedUtxo(fmt.Sprintf("unconf-%d", i), testNativeAsset, 5_000)
		u.confirmed = false
		w.spendable = append(w.spendable, u)
		unconfKeys[coinKey(u)] = true
	}
	lockedKeys := map[string]bool{}
	for i := 0; i < 5; i++ {
		u := makeConfirmedUtxo(fmt.Sprintf("locked-%d", i), testNativeAsset, 5_000)
		w.locked = append(w.locked, u)
		lockedKeys[coinKey(u)] = true
	}
	heldKeys := map[string]bool{}
	for i := 0; i < 3; i++ {
		u := makeConfirmedUtxo(fmt.Sprintf("held-%d", i), testNativeAsset, 5_000)
		w.spendable = append(w.spendable, u)
		guard.hold([]ports.Utxo{u}, inFlightHold)
		heldKeys[coinKey(u)] = true
	}
	spentKeys := map[string]bool{}
	for i := 0; i < 2; i++ {
		u := makeConfirmedUtxo(fmt.Sprintf("spent-%d", i), testNativeAsset, 5_000)
		u.spent = true
		w.spendable = append(w.spendable, u)
		spentKeys[coinKey(u)] = true
	}

	c := newCoinConsolidator(consolidateConfig{
		Account: "acct", Threshold: 10, BatchSize: 4, Interval: time.Second, MsatsPerByte: 150,
	}, w, guard, &sync.Mutex{}, nil, nil)
	c.logf = func(string, ...interface{}) {}

	res, err := c.consolidateOnce(context.Background())
	if err != nil {
		t.Fatalf("consolidateOnce err: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("expected 1 merge, got %d", len(res))
	}
	if res[0].MergedCoins != 4 {
		t.Fatalf("expected bounded batch of 4 coins, got %d", res[0].MergedCoins)
	}
	if len(w.broadcasts) != 1 {
		t.Fatalf("expected 1 broadcast, got %d", len(w.broadcasts))
	}
	b := w.broadcasts[0]
	if len(b.inputs) != 4 {
		t.Fatalf("expected 4 tx inputs, got %d", len(b.inputs))
	}
	if b.blinded {
		t.Fatal("expected explicit merge tx when maker and inputs are explicit")
	}
	// Verify none of the unconfirmed, locked, held, or spent coins were touched.
	for _, in := range b.inputs {
		k := fmt.Sprintf("%s:%d", in.GetTxid(), in.GetIndex())
		if unconfKeys[k] || lockedKeys[k] || heldKeys[k] || spentKeys[k] {
			t.Fatalf("merge selected forbidden coin %s", k)
		}
	}
	// Verify smallest 4 confirmed coins were selected: 10k + 20k + 30k + 40k = 100k.
	expectedIn := uint64(10_000 + 20_000 + 30_000 + 40_000)
	if res[0].OutputAmount+res[0].FeeAmount != expectedIn {
		t.Fatalf("expected input sum %d, got out=%d + fee=%d", expectedIn, res[0].OutputAmount, res[0].FeeAmount)
	}
	// Merged inputs must now be held in spentGuard so neither swaps nor the next
	// pass re-select them before Ocean's scanner marks them spent.
	for _, in := range b.inputs {
		u := testUtxo{txid: in.GetTxid(), vout: in.GetIndex()}
		if !guard.anyHeld([]ports.Utxo{u}) {
			t.Fatalf("merged input %s not held in spentGuard after broadcast", coinKey(u))
		}
	}
}

func TestConsolidateMultiAssetPaysFeeInNativeWithoutDrainingReserve(t *testing.T) {
	w := newFakeConsolidateWallet()
	// Token is NOT fee-eligible; only native is eligible.
	// Token has 7 confirmed coins (> threshold 5).
	// Gold has 4 confirmed coins (<= threshold 5, must NOT merge).
	// Native has 2 confirmed coins (100k, 100k) -> 1 pays fee, 1 stays untouched reserve.
	for i := 1; i <= 7; i++ {
		w.spendable = append(w.spendable, makeConfirmedUtxo(fmt.Sprintf("tok-%d", i), testTokenAsset, uint64(i)*1_000))
	}
	for i := 1; i <= 4; i++ {
		w.spendable = append(w.spendable, makeConfirmedUtxo(fmt.Sprintf("gold-%d", i), testGoldAsset, uint64(i)*1_000))
	}
	nat1 := makeConfirmedUtxo("nat-1", testNativeAsset, 100_000)
	nat2 := makeConfirmedUtxo("nat-2", testNativeAsset, 100_000)
	w.spendable = append(w.spendable, nat1, nat2)

	c := newCoinConsolidator(consolidateConfig{
		Account: "acct", Threshold: 5, BatchSize: 4, Interval: time.Second, MsatsPerByte: 150,
	}, w, newSpentGuard(), &sync.Mutex{}, nil, nil)
	c.logf = func(string, ...interface{}) {}

	res, err := c.consolidateOnce(context.Background())
	if err != nil {
		t.Fatalf("consolidateOnce err: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("expected 1 merged asset (token only), got %+v", res)
	}
	if res[0].Asset != testTokenAsset || res[0].FeeAsset != testNativeAsset {
		t.Fatalf("unexpected assets: %+v", res[0])
	}
	if res[0].MergedCoins != 4 || res[0].OutputAmount != 10_000 {
		t.Fatalf("expected 4 token coins totaling 10000, got %+v", res[0])
	}
	// Exactly one native coin locked/spent for fee; the other stays untouched reserve.
	lockedNative := 0
	if w.lockedMap[coinKey(nat1)] {
		lockedNative++
	}
	if w.lockedMap[coinKey(nat2)] {
		lockedNative++
	}
	if lockedNative != 1 {
		t.Fatalf("expected exactly 1 native coin spent and 1 kept as reserve, got lockedNative=%d", lockedNative)
	}
	// Outputs: merged token + native fee change + native fee.
	if len(w.broadcasts[0].outputs) != 3 {
		t.Fatalf("expected 3 outputs (merged token, fee change, fee), got %d", len(w.broadcasts[0].outputs))
	}
}

func TestConsolidateRefusesToDrainLastFeeAssetCoin(t *testing.T) {
	w := newFakeConsolidateWallet()
	for i := 1; i <= 7; i++ {
		w.spendable = append(w.spendable, makeConfirmedUtxo(fmt.Sprintf("tok-%d", i), testTokenAsset, 10_000))
	}
	// Only 1 native coin -> must NOT drain the last fee-asset UTXO.
	w.spendable = append(w.spendable, makeConfirmedUtxo("only-nat", testNativeAsset, 100_000))

	c := newCoinConsolidator(consolidateConfig{
		Account: "acct", Threshold: 5, BatchSize: 4, Interval: time.Second, MsatsPerByte: 150,
	}, w, newSpentGuard(), &sync.Mutex{}, nil, nil)
	c.logf = func(string, ...interface{}) {}

	res, err := c.consolidateOnce(context.Background())
	if err == nil || !errors.Is(err, errFeeReserveTooLow) {
		t.Fatalf("expected errFeeReserveTooLow, got res=%v err=%v", res, err)
	}
	if len(res) != 0 || w.lockCalls != 0 || len(w.broadcasts) != 0 || w.addrSeq != 0 {
		t.Fatalf("must not derive/lock/broadcast when fee reserve has only 1 coin: addrs=%d locks=%d broadcasts=%d", w.addrSeq, w.lockCalls, len(w.broadcasts))
	}
}

func TestConsolidateConfiguredFeeAssetAndMultiExceedingReserveProtection(t *testing.T) {
	w := newFakeConsolidateWallet()
	// Configured fee asset is USDX at rate 2e8 (2 USDX atoms per native atom).
	w.rates[testUSDAsset] = 200_000_000
	// Two non-eligible assets both exceed threshold 4: tokenA (6 coins), gold (6 coins).
	// Account has ONLY 2 USDX coins: first asset merges using 1 USDX coin (leaving 1 reserve);
	// second asset must NOT drain the last USDX coin!
	for i := 1; i <= 6; i++ {
		w.spendable = append(w.spendable, makeConfirmedUtxo(fmt.Sprintf("tok-%d", i), testTokenAsset, 5_000))
		w.spendable = append(w.spendable, makeConfirmedUtxo(fmt.Sprintf("gold-%d", i), testGoldAsset, 5_000))
	}
	w.spendable = append(w.spendable,
		makeConfirmedUtxo("usd-1", testUSDAsset, 50_000),
		makeConfirmedUtxo("usd-2", testUSDAsset, 50_000),
	)

	c := newCoinConsolidator(consolidateConfig{
		Account: "acct", FeeAsset: testUSDAsset, Threshold: 4, BatchSize: 3, Interval: time.Second, MsatsPerByte: 150,
	}, w, newSpentGuard(), &sync.Mutex{}, nil, nil)
	c.logf = func(string, ...interface{}) {}

	res, err := c.consolidateOnce(context.Background())
	if len(res) != 1 {
		t.Fatalf("expected exactly 1 asset merged before fee reserve floor hit, got %d (%+v)", len(res), res)
	}
	if res[0].FeeAsset != testUSDAsset {
		t.Fatalf("expected fee paid in configured asset %s, got %s", testUSDAsset, res[0].FeeAsset)
	}
	if !errors.Is(err, errFeeReserveTooLow) {
		t.Fatalf("expected second asset to stop with errFeeReserveTooLow, got %v", err)
	}
	if len(w.broadcasts) != 1 {
		t.Fatalf("expected exactly 1 broadcast, got %d", len(w.broadcasts))
	}
}

func TestConsolidateSelfPayingNonNativeFeeEligibleAsset(t *testing.T) {
	w := newFakeConsolidateWallet()
	// GOLD is fee-eligible at 50_000_000 (1 GOLD atom = 0.5 native atom -> fee in GOLD = 2x native fee).
	w.rates[testGoldAsset] = 50_000_000
	w.estimateFee = 200 // native fee = 200 -> GOLD fee = ceil(200 * 1e8 / 5e7) = 400
	for i := 1; i <= 6; i++ {
		w.spendable = append(w.spendable, makeConfirmedUtxo(fmt.Sprintf("g-%d", i), testGoldAsset, 10_000))
	}

	c := newCoinConsolidator(consolidateConfig{
		Account: "acct", Threshold: 4, BatchSize: 4, Interval: time.Second, MsatsPerByte: 150,
	}, w, newSpentGuard(), &sync.Mutex{}, nil, nil)
	c.logf = func(string, ...interface{}) {}

	res, err := c.consolidateOnce(context.Background())
	if err != nil {
		t.Fatalf("consolidateOnce err: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("expected 1 merge, got %d", len(res))
	}
	if res[0].FeeAsset != testGoldAsset || res[0].FeeAmount != 400 || res[0].OutputAmount != 39_600 {
		t.Fatalf("unexpected self-paying GOLD merge result: %+v", res[0])
	}
	if len(w.broadcasts[0].outputs) != 2 {
		t.Fatalf("self-paying N->1 merge should have 2 outputs (merged + fee), got %d", len(w.broadcasts[0].outputs))
	}
}

func TestConsolidateConfidentialBlindingAndFailClosed(t *testing.T) {
	w := newFakeConsolidateWallet()
	for i := 1; i <= 6; i++ {
		u := makeConfirmedUtxo(fmt.Sprintf("n-%d", i), testNativeAsset, 20_000)
		if i == 1 {
			// Single confidential coin must force blinding even when maker is explicit.
			u.valueBlinder = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
		}
		w.spendable = append(w.spendable, u)
	}

	c := newCoinConsolidator(consolidateConfig{
		Account: "acct", Confidential: false, Threshold: 4, BatchSize: 3, Interval: time.Second, MsatsPerByte: 150,
	}, w, newSpentGuard(), &sync.Mutex{}, nil, nil)
	c.logf = func(string, ...interface{}) {}

	res, err := c.consolidateOnce(context.Background())
	if err != nil || len(res) != 1 {
		t.Fatalf("expected confidential-input merge to succeed, res=%v err=%v", res, err)
	}
	if w.blindCalls != 1 || !w.broadcasts[0].blinded {
		t.Fatalf("expected BlindPset called once, got blindCalls=%d", w.blindCalls)
	}
	// Non-fee output must carry blinding key; fee output must NOT.
	for _, o := range w.broadcasts[0].outputs {
		if o.GetScript() == "" && o.GetBlindingKey() != "" {
			t.Fatal("fee output must never carry a blinding key")
		}
		if o.GetScript() != "" && o.GetBlindingKey() == "" {
			t.Fatal("non-fee output must carry blinding key when spending confidential coin")
		}
	}

	// Missing blinding key must fail closed without locking or broadcasting.
	w2 := newFakeConsolidateWallet()
	w2.ownBlindKey = nil
	for i := 1; i <= 6; i++ {
		w2.spendable = append(w2.spendable, makeConfirmedUtxo(fmt.Sprintf("c-%d", i), testNativeAsset, 20_000))
	}
	c2 := newCoinConsolidator(consolidateConfig{
		Account: "acct", Confidential: true, Threshold: 4, BatchSize: 3, Interval: time.Second, MsatsPerByte: 150,
	}, w2, newSpentGuard(), &sync.Mutex{}, nil, nil)
	c2.logf = func(string, ...interface{}) {}

	if _, err := c2.consolidateOnce(context.Background()); err == nil {
		t.Fatal("expected error when blinding key is unavailable")
	}
	if w2.lockCalls != 0 || len(w2.broadcasts) != 0 {
		t.Fatalf("must fail closed before locking/broadcasting: locks=%d broadcasts=%d", w2.lockCalls, len(w2.broadcasts))
	}
}

func TestConsolidateDustAndInsufficientFeeFailsSafely(t *testing.T) {
	// Total input (400) <= fee (500) -> refuse before locking/broadcasting.
	w := newFakeConsolidateWallet()
	w.estimateFee = 500
	for i := 1; i <= 6; i++ {
		w.spendable = append(w.spendable, makeConfirmedUtxo(fmt.Sprintf("tiny-%d", i), testNativeAsset, 100))
	}
	c := newCoinConsolidator(consolidateConfig{
		Account: "acct", Threshold: 4, BatchSize: 4, Interval: time.Second, MsatsPerByte: 150,
	}, w, newSpentGuard(), &sync.Mutex{}, nil, nil)
	c.logf = func(string, ...interface{}) {}

	res, err := c.consolidateOnce(context.Background())
	if !errors.Is(err, errDustOrLowValue) || len(res) != 0 {
		t.Fatalf("expected errDustOrLowValue, got res=%v err=%v", res, err)
	}
	if w.lockCalls != 0 || len(w.broadcasts) != 0 || w.addrSeq != 0 {
		t.Fatalf("must not derive/lock/broadcast when total_in <= fee: addrs=%d locks=%d broadcasts=%d", w.addrSeq, w.lockCalls, len(w.broadcasts))
	}

	// Total input (800) > fee (500), but net (300) < dustFloor (546) -> refuse!
	w2 := newFakeConsolidateWallet()
	w2.estimateFee = 500
	for i := 1; i <= 6; i++ {
		w2.spendable = append(w2.spendable, makeConfirmedUtxo(fmt.Sprintf("dust-%d", i), testNativeAsset, 200))
	}
	c2 := newCoinConsolidator(consolidateConfig{
		Account: "acct", Threshold: 4, BatchSize: 4, Interval: time.Second, MsatsPerByte: 150,
	}, w2, newSpentGuard(), &sync.Mutex{}, nil, nil)
	c2.logf = func(string, ...interface{}) {}

	if _, err := c2.consolidateOnce(context.Background()); !errors.Is(err, errDustOrLowValue) {
		t.Fatalf("expected errDustOrLowValue for sub-dust output, got %v", err)
	}
	if w2.lockCalls != 0 || len(w2.broadcasts) != 0 || w2.addrSeq != 0 {
		t.Fatalf("must not derive/lock/broadcast sub-dust merge: addrs=%d locks=%d broadcasts=%d", w2.addrSeq, w2.lockCalls, len(w2.broadcasts))
	}
}

func TestConsolidateRPCErrorsAndPreBroadcastGuardRelease(t *testing.T) {
	// SignPset failure must NOT broadcast and must release the temporary spentGuard hold.
	w := newFakeConsolidateWallet()
	w.signErr = errors.New("ocean sign timeout")
	for i := 1; i <= 6; i++ {
		w.spendable = append(w.spendable, makeConfirmedUtxo(fmt.Sprintf("s-%d", i), testNativeAsset, 20_000))
	}
	guard := newSpentGuard()
	c := newCoinConsolidator(consolidateConfig{
		Account: "acct", Threshold: 4, BatchSize: 3, Interval: time.Second, MsatsPerByte: 150,
	}, w, guard, &sync.Mutex{}, nil, nil)
	c.logf = func(string, ...interface{}) {}

	if _, err := c.consolidateOnce(context.Background()); err == nil {
		t.Fatal("expected SignPset error")
	}
	if len(w.broadcasts) != 0 {
		t.Fatal("must not broadcast on SignPset error")
	}
	if held := guard.held(); len(held) != 0 {
		t.Fatalf("pre-broadcast failure should release temporary spentGuard hold, still held=%d", len(held))
	}

	// Broadcast error must keep inFlightHold so swaps cannot double-spend an uncertain broadcast.
	w2 := newFakeConsolidateWallet()
	w2.broadcastErr = errors.New("mempool timeout")
	for i := 1; i <= 6; i++ {
		w2.spendable = append(w2.spendable, makeConfirmedUtxo(fmt.Sprintf("b-%d", i), testNativeAsset, 20_000))
	}
	guard2 := newSpentGuard()
	c2 := newCoinConsolidator(consolidateConfig{
		Account: "acct", Threshold: 4, BatchSize: 3, Interval: time.Second, MsatsPerByte: 150,
	}, w2, guard2, &sync.Mutex{}, nil, nil)
	c2.logf = func(string, ...interface{}) {}

	if _, err := c2.consolidateOnce(context.Background()); err == nil {
		t.Fatal("expected BroadcastTransaction error")
	}
	if held := guard2.held(); len(held) != 3 {
		t.Fatalf("uncertain broadcast failure must keep 3 coins held, got %d", len(held))
	}

	// FeeExchangeRate RPC failure must abort before locking.
	w3 := newFakeConsolidateWallet()
	w3.rateErr = errors.New("node rpc down")
	for i := 1; i <= 6; i++ {
		w3.spendable = append(w3.spendable, makeConfirmedUtxo(fmt.Sprintf("r-%d", i), testNativeAsset, 20_000))
	}
	c3 := newCoinConsolidator(consolidateConfig{
		Account: "acct", Threshold: 4, BatchSize: 3, Interval: time.Second, MsatsPerByte: 150,
	}, w3, newSpentGuard(), &sync.Mutex{}, nil, nil)
	c3.logf = func(string, ...interface{}) {}

	if _, err := c3.consolidateOnce(context.Background()); err == nil {
		t.Fatal("expected rate RPC error")
	}
	if w3.lockCalls != 0 {
		t.Fatalf("must not lock coins when fee rate RPC fails, lockCalls=%d", w3.lockCalls)
	}
}

func TestConsolidateNodeCoinSpentSkipsStaleCoins(t *testing.T) {
	w := newFakeConsolidateWallet()
	var coins []testUtxo
	for i := 1; i <= 6; i++ {
		u := makeConfirmedUtxo(fmt.Sprintf("n-%d", i), testNativeAsset, uint64(i)*10_000)
		coins = append(coins, u)
		w.spendable = append(w.spendable, u)
	}
	// Mark the two smallest coins spent on-chain: live count drops from 6 to 4 (<= threshold 4).
	onChainSpent := map[string]bool{
		coinKey(coins[0]): true,
		coinKey(coins[1]): true,
	}
	guard := newSpentGuard()
	c := newCoinConsolidator(consolidateConfig{
		Account: "acct", Threshold: 4, BatchSize: 3, Interval: time.Second, MsatsPerByte: 150,
	}, w, guard, &sync.Mutex{}, nil, func(u ports.Utxo) (bool, error) {
		return onChainSpent[coinKey(u)], nil
	})
	c.logf = func(string, ...interface{}) {}

	res, err := c.consolidateOnce(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res) != 0 || w.lockCalls != 0 || len(w.broadcasts) != 0 {
		t.Fatalf("expected no merge once stale spent coins drop count to threshold: res=%v locks=%d", res, w.lockCalls)
	}
	if !guard.anyHeld([]ports.Utxo{coins[0]}) || !guard.anyHeld([]ports.Utxo{coins[1]}) {
		t.Fatal("stale spent coins should be recorded in spentGuard")
	}
}

func TestConsolidateDefersWhenSwapActiveAndSerializesWithConcurrentSwaps(t *testing.T) {
	w := newFakeConsolidateWallet()
	for i := 1; i <= 20; i++ {
		w.spendable = append(w.spendable, makeConfirmedUtxo(fmt.Sprintf("c-%02d", i), testNativeAsset, 20_000))
	}

	var busy atomic.Bool
	busy.Store(true)
	guard := newSpentGuard()
	var walletMu sync.Mutex

	c := newCoinConsolidator(consolidateConfig{
		Account: "acct", Threshold: 5, BatchSize: 4, Interval: time.Second, MsatsPerByte: 150,
	}, w, guard, &walletMu, busy.Load, nil)
	c.logf = func(string, ...interface{}) {}

	res, err := c.consolidateOnce(context.Background())
	if err != nil || len(res) != 0 || w.listCalls != 0 {
		t.Fatalf("expected consolidation deferred while swap active: res=%v err=%v listCalls=%d", res, err, w.listCalls)
	}

	// Run concurrent simulated swaps and consolidation passes under -race; no coin
	// may ever be spent by both a swap and a consolidation tx.
	busy.Store(false)
	swapUsed := make(map[string]bool)
	var swapUsedMu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		for i := 0; i < 6; i++ {
			walletMu.Lock()
			_, us, err := guardedCompleteSwap(guard,
				func(ctx context.Context, us []ports.Utxo) error {
					return w.Transaction().LockUtxos(ctx, "acct", us)
				},
				func() (string, []ports.Utxo, error) {
					sp, _, err := w.Account().ListUtxos(context.Background(), "acct")
					if err != nil || len(sp) == 0 {
						return "", nil, errors.New("no coins")
					}
					picked := sp[len(sp)-1]
					if err := w.Transaction().LockUtxos(context.Background(), "acct", []ports.Utxo{picked}); err != nil {
						return "", nil, err
					}
					return "signed", []ports.Utxo{picked}, nil
				}, nil)
			walletMu.Unlock()
			if err == nil && len(us) > 0 {
				swapUsedMu.Lock()
				swapUsed[coinKey(us[0])] = true
				swapUsedMu.Unlock()
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			_, _ = c.consolidateOnce(context.Background())
			time.Sleep(2 * time.Millisecond)
		}
	}()
	wg.Wait()

	for _, b := range w.broadcasts {
		for _, in := range b.inputs {
			k := fmt.Sprintf("%s:%d", in.GetTxid(), in.GetIndex())
			if swapUsed[k] {
				t.Fatalf("double-spend overlap: coin %s used by both swap and consolidation", k)
			}
		}
	}
}

func TestConsolidateRunThrottlesBacksOffAndShutsDownOnCtxDone(t *testing.T) {
	w := newFakeConsolidateWallet()
	for i := 1; i <= 10; i++ {
		w.spendable = append(w.spendable, makeConfirmedUtxo(fmt.Sprintf("r-%d", i), testNativeAsset, 20_000))
	}
	w.listErr = errors.New("transient ocean rpc error")

	c := newCoinConsolidator(consolidateConfig{
		Account:      "acct",
		Threshold:    4,
		BatchSize:    3,
		Interval:     20 * time.Millisecond,
		MaxBackoff:   80 * time.Millisecond,
		MsatsPerByte: 150,
	}, w, newSpentGuard(), &sync.Mutex{}, nil, nil)
	c.logf = func(string, ...interface{}) {}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(ctx)
	}()

	// Wait for ~90ms: with initial 20ms then backoff 40ms -> at most 3 calls (not a tight spin loop!).
	time.Sleep(90 * time.Millisecond)
	w.mu.Lock()
	callsDuringErr := w.listCalls
	w.listErr = nil // recover
	w.mu.Unlock()
	if callsDuringErr < 1 || callsDuringErr > 4 {
		t.Fatalf("expected bounded backoff calls during transient errors, got %d", callsDuringErr)
	}

	// Allow one recovered pass to run and merge.
	deadline := time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(deadline) {
		w.mu.Lock()
		n := len(w.broadcasts)
		w.mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	w.mu.Lock()
	merged := len(w.broadcasts)
	w.mu.Unlock()
	if merged < 1 {
		t.Fatal("expected consolidator to recover and merge after transient RPC error cleared")
	}

	// Cancel context and verify clean, prompt shutdown.
	cancel()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("consolidator.Run did not shut down promptly on ctx.Done()")
	}
}

// typedNilUtxo reproduces oceanwallet.utxoInfo wrapping a pb.Utxo whose
// ConfirmedStatus and SpentStatus pointers are nil (typed-nil interface values).
type typedNilUtxo struct {
	*pb.Utxo
}

type typedNilStatus struct {
	*pb.UtxoStatus
}

func (s typedNilStatus) GetBlockInfo() ports.BlockInfo {
	return s.UtxoStatus.GetBlockInfo()
}

func (u typedNilUtxo) GetConfirmedStatus() ports.UtxoStatus {
	return typedNilStatus{u.Utxo.GetConfirmedStatus()}
}

func (u typedNilUtxo) GetSpentStatus() ports.UtxoStatus {
	return typedNilStatus{u.Utxo.GetSpentStatus()}
}

func TestUtxoStatusHelpersHandleTypedNilProtoSafe(t *testing.T) {
	unconf := typedNilUtxo{&pb.Utxo{Txid: "aa", Index: 0, Asset: testNativeAsset, Value: 1000}}
	if isConfirmedUtxo(unconf) {
		t.Fatal("typed-nil ConfirmedStatus must read as unconfirmed")
	}
	if isSpentUtxo(unconf) {
		t.Fatal("typed-nil SpentStatus must read as unspent")
	}

	conf := typedNilUtxo{&pb.Utxo{
		Txid: "bb", Index: 1, Asset: testNativeAsset, Value: 1000,
		ConfirmedStatus: &pb.UtxoStatus{BlockInfo: &pb.BlockDetails{Height: 42, Hash: "00"}},
	}}
	if !isConfirmedUtxo(conf) {
		t.Fatal("confirmed proto Utxo must read as confirmed")
	}
	if isSpentUtxo(conf) {
		t.Fatal("unspent proto Utxo must read as unspent")
	}
}

func TestConsolidateNoAddressLeakOnFailedFeeProbeAndExactNoChangeFee(t *testing.T) {
	// Two native coins both below fee (1000): must fail without deriving any HD address.
	w := newFakeConsolidateWallet()
	w.estimateFee = 1_000
	for i := 1; i <= 6; i++ {
		w.spendable = append(w.spendable, makeConfirmedUtxo(fmt.Sprintf("tok-%d", i), testTokenAsset, 5_000))
	}
	w.spendable = append(w.spendable,
		makeConfirmedUtxo("nat-small-1", testNativeAsset, 700),
		makeConfirmedUtxo("nat-small-2", testNativeAsset, 800),
	)
	c := newCoinConsolidator(consolidateConfig{
		Account: "acct", Threshold: 4, BatchSize: 3, Interval: time.Second, MsatsPerByte: 150,
	}, w, newSpentGuard(), &sync.Mutex{}, nil, nil)
	c.logf = func(string, ...interface{}) {}

	if _, err := c.consolidateOnce(context.Background()); !errors.Is(err, errFeeReserveTooLow) {
		t.Fatalf("expected errFeeReserveTooLow, got %v", err)
	}
	if w.addrSeq != 0 || w.lockCalls != 0 || len(w.broadcasts) != 0 {
		t.Fatalf("failed fee probe must not derive addresses or lock: addrs=%d locks=%d broadcasts=%d",
			w.addrSeq, w.lockCalls, len(w.broadcasts))
	}

	// Exact-match fee coin (1000 == fee 1000) + reserve coin (10_000): no fee change output,
	// so only 1 change address should be derived.
	w2 := newFakeConsolidateWallet()
	w2.estimateFee = 1_000
	for i := 1; i <= 6; i++ {
		w2.spendable = append(w2.spendable, makeConfirmedUtxo(fmt.Sprintf("tok2-%d", i), testTokenAsset, 5_000))
	}
	w2.spendable = append(w2.spendable,
		makeConfirmedUtxo("nat-exact", testNativeAsset, 1_000),
		makeConfirmedUtxo("nat-reserve", testNativeAsset, 10_000),
	)
	c2 := newCoinConsolidator(consolidateConfig{
		Account: "acct", Threshold: 4, BatchSize: 3, Interval: time.Second, MsatsPerByte: 150,
	}, w2, newSpentGuard(), &sync.Mutex{}, nil, nil)
	c2.logf = func(string, ...interface{}) {}

	res, err := c2.consolidateOnce(context.Background())
	if err != nil || len(res) != 1 {
		t.Fatalf("expected exact-fee merge to succeed: res=%v err=%v", res, err)
	}
	if w2.addrSeq != 1 {
		t.Fatalf("no-change merge should derive exactly 1 address, got %d", w2.addrSeq)
	}
	if len(w2.broadcasts[0].outputs) != 2 {
		t.Fatalf("no-change merge should have 2 outputs (merged + fee), got %d", len(w2.broadcasts[0].outputs))
	}
}
