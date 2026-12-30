package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/core/application/wallet"
	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
	"github.com/aejkcs50/seqdex/daemon/pkg/seqnet"
	"github.com/vulpemventures/go-elements/network"
)

const (
	defaultMergeThreshold = 64
	defaultMergeBatch     = 32
	defaultMergeInterval  = 5 * time.Minute
	maxMergeBatch         = 100
	defaultMergeDustFloor = 546
	perMergeTimeout       = 45 * time.Second
)

var (
	errFeeReserveTooLow = errors.New("fee-asset reserve too low to pay consolidation fee safely")
	errDustOrLowValue   = errors.New("consolidated inputs do not cover fee above dust floor")
)

// consolidateWallet is the narrow wallet surface needed by coinConsolidator.
// application.WalletService satisfies it directly.
type consolidateWallet interface {
	Network() network.Network
	NativeAsset() string
	FeeExchangeRate(asset string) (uint64, bool, error)
	OwnBlindingKey(ctx context.Context, account string, script, given []byte) []byte
	Account() ports.Account
	Transaction() ports.Transaction
}

type consolidateConfig struct {
	Account      string
	FeeAsset     string        // optional configured fee asset (-fee-asset)
	Confidential bool          // maker confidentiality posture (-confidential)
	MsatsPerByte uint64        // fee rate (-msats-per-byte)
	Threshold    int           // merge when confirmed unlocked count > Threshold (0 disables)
	BatchSize    int           // max coins per merge tx (2..maxMergeBatch)
	Interval     time.Duration // cooldown between merge passes
	MaxBackoff   time.Duration // upper bound on transient-error backoff
	DustFloor    uint64        // dust floor for native/fee outputs (default 546)
}

type mergeResult struct {
	Asset        string
	MergedCoins  int
	OutputAmount uint64
	FeeAsset     string
	FeeAmount    uint64
	TxID         string
}

type coinConsolidator struct {
	cfg       consolidateConfig
	wallet    consolidateWallet
	guard     *spentGuard
	walletMu  *sync.Mutex
	isBusy    func() bool // true while swaps are in flight or maker is draining
	coinSpent func(ports.Utxo) (bool, error)
	logf      func(string, ...interface{})
	now       func() time.Time
	active    atomic.Int32
}

func newCoinConsolidator(
	cfg consolidateConfig,
	w consolidateWallet,
	guard *spentGuard,
	walletMu *sync.Mutex,
	isBusy func() bool,
	coinSpent func(ports.Utxo) (bool, error),
) *coinConsolidator {
	if cfg.DustFloor == 0 {
		cfg.DustFloor = defaultMergeDustFloor
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = cfg.Interval * 8
		if cfg.MaxBackoff < 30*time.Minute {
			cfg.MaxBackoff = 30 * time.Minute
		}
	}
	if cfg.MaxBackoff < cfg.Interval {
		cfg.MaxBackoff = cfg.Interval
	}
	if guard == nil {
		guard = newSpentGuard()
	}
	if walletMu == nil {
		walletMu = &sync.Mutex{}
	}
	return &coinConsolidator{
		cfg:       cfg,
		wallet:    w,
		guard:     guard,
		walletMu:  walletMu,
		isBusy:    isBusy,
		coinSpent: coinSpent,
		logf:      func(format string, args ...interface{}) { fmt.Printf(format+"\n", args...) },
		now:       time.Now,
	}
}

func (c *coinConsolidator) inFlight() int {
	// A cancellation counts from its admission on, under the guard's own lock.
	return int(c.active.Load()) + c.guard.activeCancels()
}

func (c *coinConsolidator) busy() bool {
	return c.isBusy != nil && c.isBusy()
}

// Run periodically checks the maker's account and consolidates change coins for
// any asset exceeding Threshold, backing off on transient errors and stopping
// promptly on ctx cancellation.
func (c *coinConsolidator) Run(ctx context.Context) {
	if c.cfg.Threshold <= 0 || c.cfg.BatchSize < 2 || c.cfg.Interval <= 0 {
		return
	}
	wait := c.cfg.Interval
	timer := time.NewTimer(wait)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		passCtx, cancel := context.WithTimeout(ctx, perMergeTimeout)
		_, err := c.consolidateOnce(passCtx)
		cancel()

		if ctx.Err() != nil {
			return
		}
		if err != nil {
			wait *= 2
			if wait > c.cfg.MaxBackoff {
				wait = c.cfg.MaxBackoff
			}
			c.logf("consolidate: pass error (backing off %s): %v", wait, err)
		} else {
			wait = c.cfg.Interval
		}
		timer.Reset(wait)
	}
}

// consolidateOnce inspects spendable UTXOs for the configured account and merges
// at most one bounded batch per asset whose confirmed, unlocked, unheld count
// exceeds Threshold.
func (c *coinConsolidator) consolidateOnce(ctx context.Context) ([]mergeResult, error) {
	if c.cfg.Threshold <= 0 || c.cfg.BatchSize < 2 {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.busy() {
		return nil, nil
	}

	spendable, locked, err := c.wallet.Account().ListUtxos(ctx, c.cfg.Account)
	if err != nil {
		return nil, fmt.Errorf("list utxos: %w", err)
	}

	lockedKeys := make(map[string]bool, len(locked))
	for _, u := range locked {
		if u != nil {
			lockedKeys[coinKey(u)] = true
		}
	}
	heldKeys := make(map[string]bool)
	for _, u := range c.guard.held() {
		if u != nil {
			heldKeys[coinKey(u)] = true
		}
	}

	seen := make(map[string]bool, len(spendable))
	byAsset := make(map[string][]ports.Utxo)
	for _, u := range spendable {
		if u == nil || u.GetValue() == 0 {
			continue
		}
		asset := normalizeAsset(u.GetAsset())
		if asset == "" {
			continue
		}
		k := coinKey(u)
		if seen[k] || lockedKeys[k] || heldKeys[k] {
			continue
		}
		seen[k] = true
		if isSpentUtxo(u) || !isConfirmedUtxo(u) {
			continue
		}
		byAsset[asset] = append(byAsset[asset], u)
	}

	assets := make([]string, 0, len(byAsset))
	for asset, coins := range byAsset {
		sortCoinsSmallestFirst(coins)
		byAsset[asset] = coins
		assets = append(assets, asset)
	}
	sort.Strings(assets)

	var results []mergeResult
	var firstErr error
	for _, asset := range assets {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		if c.busy() {
			break
		}
		if len(byAsset[asset]) <= c.cfg.Threshold {
			continue
		}
		res, usedByAsset, err := c.consolidateAsset(ctx, asset, byAsset)
		for usedAsset, usedKeys := range usedByAsset {
			byAsset[usedAsset] = removeCoinKeys(byAsset[usedAsset], usedKeys)
		}
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("asset %s: %w", asset, err)
			}
			c.logf("consolidate: skipped asset %s: %v", asset, err)
			continue
		}
		if res != nil {
			results = append(results, *res)
			c.logf("consolidate: merged %d coins -> 1 coin (asset=%s, amount=%d, fee=%d %s, txid=%s)",
				res.MergedCoins, res.Asset, res.OutputAmount, res.FeeAmount, res.FeeAsset, res.TxID)
		}
	}
	return results, firstErr
}

func (c *coinConsolidator) consolidateAsset(
	ctx context.Context,
	asset string,
	byAsset map[string][]ports.Utxo,
) (*mergeResult, map[string]map[string]bool, error) {
	coins := byAsset[asset]
	if len(coins) <= c.cfg.Threshold {
		return nil, nil, nil
	}

	usedByAsset := make(map[string]map[string]bool)
	markUsed := func(a string, u ports.Utxo) {
		if usedByAsset[a] == nil {
			usedByAsset[a] = make(map[string]bool)
		}
		usedByAsset[a][coinKey(u)] = true
	}

	// Verify candidate coins against the node when configured, dropping any stale
	// coins already spent on-chain or in the mempool.
	effectiveCount := len(coins)
	batch := make([]ports.Utxo, 0, minInt(c.cfg.BatchSize, len(coins)))
	for _, u := range coins {
		if effectiveCount <= c.cfg.Threshold {
			break
		}
		if err := ctx.Err(); err != nil {
			return nil, usedByAsset, err
		}
		if c.coinSpent != nil {
			spent, err := c.coinSpent(u)
			if err != nil {
				return nil, usedByAsset, fmt.Errorf("check coin %s: %w", coinKey(u), err)
			}
			if spent {
				c.guard.hold([]ports.Utxo{u}, settledHold)
				markUsed(asset, u)
				effectiveCount--
				continue
			}
		}
		batch = append(batch, u)
		maxTake := c.cfg.BatchSize
		// Preserve at least one untouched confirmed coin for live swaps when possible.
		if effectiveCount-1 >= 2 && maxTake > effectiveCount-1 {
			maxTake = effectiveCount - 1
		}
		if len(batch) >= maxTake {
			break
		}
	}
	if effectiveCount <= c.cfg.Threshold || len(batch) < 2 {
		return nil, usedByAsset, nil
	}
	if effectiveCount-1 >= 2 && len(batch) > effectiveCount-1 {
		batch = batch[:effectiveCount-1]
	}

	var batchTotal uint64
	for _, u := range batch {
		sum, carry := bits.Add64(batchTotal, u.GetValue(), 0)
		if carry != 0 {
			return nil, usedByAsset, fmt.Errorf("batch input values overflow uint64")
		}
		batchTotal = sum
	}
	if batchTotal == 0 {
		return nil, usedByAsset, errDustOrLowValue
	}

	feeAsset, feeRate, err := c.resolveFeeAsset(asset)
	if err != nil {
		return nil, usedByAsset, err
	}

	// Build transaction plan (inputs, outputs, fee, blinding posture) before
	// locking any coins in the wallet.
	var (
		allInputCoins []ports.Utxo
		outputs       []ports.TxOutput
		outputAmount  uint64
		feeAmount     uint64
		blind         bool
	)

	if feeAsset == asset {
		allInputCoins = append([]ports.Utxo{}, batch...)
		blind = c.cfg.Confidential || spendsConfidentialUtxos(allInputCoins)

		outputs, feeAmount, err = c.planOwnFee(ctx, allInputCoins, asset, batchTotal, feeRate, blind)
		if err != nil {
			return nil, usedByAsset, err
		}
		outputAmount = batchTotal - feeAmount
	} else {
		if batchTotal < c.minOut(asset) {
			return nil, usedByAsset, fmt.Errorf("%w: total_in=%d min_out=%d",
				errDustOrLowValue, batchTotal, c.minOut(asset))
		}
		feeCoin, feeSpent, feeErr := c.pickFeeCoin(ctx, asset, batch, batchTotal, feeAsset, feeRate, c.minOut, byAsset[feeAsset])
		for _, sc := range feeSpent {
			markUsed(feeAsset, sc)
		}
		if feeErr != nil {
			return nil, usedByAsset, feeErr
		}
		allInputCoins = make([]ports.Utxo, 0, len(batch)+1)
		allInputCoins = append(allInputCoins, batch...)
		allInputCoins = append(allInputCoins, feeCoin.coin)
		blind = feeCoin.blind
		outputAmount = batchTotal
		feeAmount = feeCoin.feeAmount
		outputs = feeCoin.outputs
	}

	if err := verifyMergeBalance(allInputCoins, outputs, normalizeAsset(c.wallet.NativeAsset()), c.cfg.DustFloor); err != nil {
		return nil, usedByAsset, err
	}

	// Critical section: serialize coin locking with CompleteSwap so a swap and a
	// consolidation never select or lock overlapping coins.
	c.active.Add(1)
	defer c.active.Add(-1)

	c.walletMu.Lock()
	if err := ctx.Err(); err != nil {
		c.walletMu.Unlock()
		return nil, usedByAsset, err
	}
	if c.busy() {
		c.walletMu.Unlock()
		return nil, usedByAsset, nil
	}
	if c.guard.anyHeld(allInputCoins) {
		c.walletMu.Unlock()
		return nil, usedByAsset, nil
	}
	if err := c.wallet.Transaction().LockUtxos(ctx, c.cfg.Account, allInputCoins); err != nil {
		c.walletMu.Unlock()
		return nil, usedByAsset, fmt.Errorf("lock utxos: %w", err)
	}
	addedKeys := c.guard.holdNew(allInputCoins, inFlightHold)
	c.walletMu.Unlock()

	broadcastAttempted := false
	defer func() {
		if !broadcastAttempted {
			c.guard.releaseKeys(addedKeys)
		}
	}()

	rawTxHex, err := c.signSelfSpend(ctx, allInputCoins, outputs, blind)
	if err != nil {
		return nil, usedByAsset, err
	}

	broadcastAttempted = true
	txid, err := c.wallet.Transaction().BroadcastTransaction(ctx, rawTxHex)
	if err != nil {
		// Keep inFlightHold on uncertain broadcast errors so no swap double-spends
		// a tx the node may still have accepted.
		for _, u := range allInputCoins {
			markUsed(normalizeAsset(u.GetAsset()), u)
		}
		return nil, usedByAsset, fmt.Errorf("broadcast merge tx: %w", err)
	}

	c.guard.hold(allInputCoins, settledHold)
	for _, u := range allInputCoins {
		markUsed(normalizeAsset(u.GetAsset()), u)
	}

	return &mergeResult{
		Asset:        asset,
		MergedCoins:  len(batch),
		OutputAmount: outputAmount,
		FeeAsset:     feeAsset,
		FeeAmount:    feeAmount,
		TxID:         txid,
	}, usedByAsset, nil
}

// minOut is the smallest output of asset a worth creating.
func (c *coinConsolidator) minOut(a string) uint64 {
	if a == normalizeAsset(c.wallet.NativeAsset()) {
		return c.cfg.DustFloor
	}
	return 1
}

// planOwnFee plans spending coins of one asset (total atoms in all) to one output of
// the account's own, with the fee paid in that same asset.
func (c *coinConsolidator) planOwnFee(
	ctx context.Context, coins []ports.Utxo, asset string, total, feeRate uint64, blind bool,
) ([]ports.TxOutput, uint64, error) {
	// Pre-check fee coverage with a placeholder output before deriving an HD
	// change address so failed dust/low-value passes never advance the index.
	txInputs := utxosToTxInputs(coins)
	floor := c.minOut(asset)
	fee, err := c.estimateAssetFee(ctx, txInputs, []ports.TxOutput{
		placeholderMergeOutput(asset, total, blind),
	}, feeRate)
	if err != nil {
		return nil, 0, err
	}
	if total <= fee || total-fee < floor {
		return nil, 0, fmt.Errorf("%w: total_in=%d fee=%d min_out=%d", errDustOrLowValue, total, fee, floor)
	}

	destScript, destBlindKey, err := c.deriveOwnOutput(ctx, blind)
	if err != nil {
		return nil, 0, err
	}
	fee, err = c.estimateAssetFee(ctx, txInputs, []ports.TxOutput{
		mergeTxOutput{asset: asset, amount: total, script: destScript, blindKey: destBlindKey},
	}, feeRate)
	if err != nil {
		return nil, 0, err
	}
	if total <= fee || total-fee < floor {
		return nil, 0, fmt.Errorf("%w: total_in=%d fee=%d min_out=%d", errDustOrLowValue, total, fee, floor)
	}
	return []ports.TxOutput{
		mergeTxOutput{asset: asset, amount: total - fee, script: destScript, blindKey: destBlindKey},
		mergeTxOutput{asset: asset, amount: fee},
	}, fee, nil
}

// signSelfSpend builds and signs, without broadcasting it, the transaction spending
// coins (already locked in the wallet) to outputs.
func (c *coinConsolidator) signSelfSpend(
	ctx context.Context, coins []ports.Utxo, outputs []ports.TxOutput, blind bool,
) (string, error) {
	pset, err := c.wallet.Transaction().CreatePset(ctx, utxosToTxInputs(coins), outputs)
	if err != nil {
		return "", fmt.Errorf("create pset: %w", err)
	}
	if blind {
		pset, err = c.wallet.Transaction().BlindPset(ctx, pset, nil)
		if err != nil {
			return "", fmt.Errorf("blind pset: %w", err)
		}
	}
	inputsToSign := make([]ports.UtxoKey, 0, len(coins))
	for _, u := range coins {
		inputsToSign = append(inputsToSign, u)
	}
	rawTxHex, err := c.wallet.Transaction().SignPset(ctx, pset, true, inputsToSign)
	if err != nil {
		return "", fmt.Errorf("sign pset: %w", err)
	}
	return rawTxHex, nil
}

type pickedFeePlan struct {
	coin      ports.Utxo
	feeAmount uint64
	outputs   []ports.TxOutput
	blind     bool
}

// pickFeeCoin selects one confirmed unlocked fee-asset coin that pays the merge
// transaction's fee while preserving at least one other confirmed unlocked
// non-dust fee-asset coin untouched as reserve for live swaps.
func (c *coinConsolidator) pickFeeCoin(
	ctx context.Context,
	asset string,
	batch []ports.Utxo,
	batchTotal uint64,
	feeAsset string,
	feeRate uint64,
	minOut func(string) uint64,
	feeCandidates []ports.Utxo,
) (*pickedFeePlan, []ports.Utxo, error) {
	if len(feeCandidates) < 2 {
		return nil, nil, fmt.Errorf("%w: only %d confirmed %s coin(s)", errFeeReserveTooLow, len(feeCandidates), feeAsset)
	}

	feeMinOut := minOut(feeAsset)
	var spentFound []ports.Utxo
	checkedLive := make(map[string]bool)

	checkLive := func(u ports.Utxo) (bool, error) {
		k := coinKey(u)
		if live, ok := checkedLive[k]; ok {
			return live, nil
		}
		if c.coinSpent == nil {
			checkedLive[k] = true
			return true, nil
		}
		spent, err := c.coinSpent(u)
		if err != nil {
			return false, fmt.Errorf("check fee coin %s: %w", k, err)
		}
		if spent {
			c.guard.hold([]ports.Utxo{u}, settledHold)
			spentFound = append(spentFound, u)
			checkedLive[k] = false
			return false, nil
		}
		checkedLive[k] = true
		return true, nil
	}

	// Find up to two largest live coins with Value >= feeMinOut so we know whether
	// a valid reserve exists regardless of which coin pays the fee.
	var reserveA, reserveB ports.Utxo
	for i := len(feeCandidates) - 1; i >= 0; i-- {
		u := feeCandidates[i]
		if u.GetValue() < feeMinOut {
			break // sorted ascending
		}
		live, err := checkLive(u)
		if err != nil {
			return nil, spentFound, err
		}
		if !live {
			continue
		}
		if reserveA == nil {
			reserveA = u
		} else {
			reserveB = u
			break
		}
	}
	if reserveA == nil {
		return nil, spentFound, fmt.Errorf("%w: no confirmed non-dust %s coin available", errFeeReserveTooLow, feeAsset)
	}

	batchConfidential := c.cfg.Confidential || spendsConfidentialUtxos(batch)

	// Probe each candidate using placeholder outputs first so failed passes never
	// advance the account's HD change-address index, and derive only as many
	// addresses as the winning plan actually needs (1 without fee change, 2 with).
	probeCandidate := func(fc ports.Utxo) (viable bool, withChange bool, blind bool, err error) {
		blind = batchConfidential || isConfidentialUtxo(fc)
		allIns := make([]ports.Utxo, 0, len(batch)+1)
		allIns = append(allIns, batch...)
		allIns = append(allIns, fc)
		txInputs := utxosToTxInputs(allIns)

		mergedProbe := placeholderMergeOutput(asset, batchTotal, blind)
		feeChangeProbe := placeholderMergeOutput(feeAsset, fc.GetValue(), blind)

		feeWithChange, err := c.estimateAssetFee(ctx, txInputs, []ports.TxOutput{mergedProbe, feeChangeProbe}, feeRate)
		if err != nil {
			return false, false, false, err
		}
		if fc.GetValue() >= feeWithChange && fc.GetValue()-feeWithChange >= feeMinOut {
			return true, true, blind, nil
		}

		feeNoChange, err := c.estimateAssetFee(ctx, txInputs, []ports.TxOutput{mergedProbe}, feeRate)
		if err != nil {
			return false, false, false, err
		}
		if fc.GetValue() >= feeNoChange && fc.GetValue()-feeNoChange < c.cfg.DustFloor {
			return true, false, blind, nil
		}
		return false, false, false, nil
	}

	materializePlan := func(fc ports.Utxo, wantChange bool, blind bool) (*pickedFeePlan, error) {
		numAddrs := 1
		if wantChange {
			numAddrs = 2
		}
		net := c.wallet.Network()
		addrs, err := c.wallet.Account().DeriveChangeAddresses(ctx, c.cfg.Account, numAddrs)
		if err != nil || len(addrs) < numAddrs {
			if err == nil {
				err = fmt.Errorf("expected %d change address(es), got %d", numAddrs, len(addrs))
			}
			return nil, fmt.Errorf("derive merge addresses: %w", err)
		}
		destInfo, err := seqnet.FromAny(addrs[0], &net)
		if err != nil {
			return nil, fmt.Errorf("parse merge destination address %q: %w", addrs[0], err)
		}
		destScript := hex.EncodeToString(destInfo.Script)
		var destBlind string
		if blind {
			dk := c.wallet.OwnBlindingKey(ctx, c.cfg.Account, destInfo.Script, destInfo.BlindingKey)
			if len(dk) == 0 {
				return nil, fmt.Errorf("account %s requires blinding for merge but derives no blinding key", c.cfg.Account)
			}
			destBlind = hex.EncodeToString(dk)
		}

		allIns := make([]ports.Utxo, 0, len(batch)+1)
		allIns = append(allIns, batch...)
		allIns = append(allIns, fc)
		txInputs := utxosToTxInputs(allIns)
		mergedOut := mergeTxOutput{asset: asset, amount: batchTotal, script: destScript, blindKey: destBlind}

		if wantChange {
			feeChangeInfo, err := seqnet.FromAny(addrs[1], &net)
			if err != nil {
				return nil, fmt.Errorf("parse fee change address %q: %w", addrs[1], err)
			}
			feeChangeScript := hex.EncodeToString(feeChangeInfo.Script)
			var feeBlind string
			if blind {
				fk := c.wallet.OwnBlindingKey(ctx, c.cfg.Account, feeChangeInfo.Script, feeChangeInfo.BlindingKey)
				if len(fk) == 0 {
					return nil, fmt.Errorf("account %s requires blinding for merge but derives no blinding key", c.cfg.Account)
				}
				feeBlind = hex.EncodeToString(fk)
			}
			probeFeeChange := mergeTxOutput{asset: feeAsset, amount: fc.GetValue(), script: feeChangeScript, blindKey: feeBlind}
			feeWithChange, err := c.estimateAssetFee(ctx, txInputs, []ports.TxOutput{mergedOut, probeFeeChange}, feeRate)
			if err != nil {
				return nil, err
			}
			if fc.GetValue() >= feeWithChange && fc.GetValue()-feeWithChange >= feeMinOut {
				feeChangeAmt := fc.GetValue() - feeWithChange
				return &pickedFeePlan{
					coin:      fc,
					feeAmount: feeWithChange,
					blind:     blind,
					outputs: []ports.TxOutput{
						mergedOut,
						mergeTxOutput{asset: feeAsset, amount: feeChangeAmt, script: feeChangeScript, blindKey: feeBlind},
						mergeTxOutput{asset: feeAsset, amount: feeWithChange},
					},
				}, nil
			}
		}

		// No-change path (or fallback if the real script made change fall below feeMinOut).
		feeNoChange, err := c.estimateAssetFee(ctx, txInputs, []ports.TxOutput{mergedOut}, feeRate)
		if err != nil {
			return nil, err
		}
		if fc.GetValue() >= feeNoChange && fc.GetValue()-feeNoChange < c.cfg.DustFloor {
			return &pickedFeePlan{
				coin:      fc,
				feeAmount: fc.GetValue(),
				blind:     blind,
				outputs: []ports.TxOutput{
					mergedOut,
					mergeTxOutput{asset: feeAsset, amount: fc.GetValue()},
				},
			}, nil
		}
		return nil, nil
	}

	// First try spending a coin while keeping reserveA (the largest coin) untouched.
	reserveAKey := coinKey(reserveA)
	for _, fc := range feeCandidates {
		if coinKey(fc) == reserveAKey {
			continue
		}
		live, err := checkLive(fc)
		if err != nil {
			return nil, spentFound, err
		}
		if !live {
			continue
		}
		viable, wantChange, blind, err := probeCandidate(fc)
		if err != nil {
			return nil, spentFound, err
		}
		if !viable {
			continue
		}
		plan, err := materializePlan(fc, wantChange, blind)
		if err != nil {
			return nil, spentFound, err
		}
		if plan != nil {
			return plan, spentFound, nil
		}
	}

	// If no smaller coin covered the fee, allow spending reserveA only if reserveB
	// remains untouched as a confirmed non-dust fee reserve.
	if reserveB != nil {
		viable, wantChange, blind, err := probeCandidate(reserveA)
		if err != nil {
			return nil, spentFound, err
		}
		if viable {
			plan, err := materializePlan(reserveA, wantChange, blind)
			if err != nil {
				return nil, spentFound, err
			}
			if plan != nil {
				return plan, spentFound, nil
			}
		}
	}

	return nil, spentFound, fmt.Errorf("%w: no %s coin can cover fee while keeping a confirmed reserve", errFeeReserveTooLow, feeAsset)
}

func (c *coinConsolidator) resolveFeeAsset(asset string) (string, uint64, error) {
	preferred := normalizeAsset(c.cfg.FeeAsset)
	if preferred != "" && preferred != asset {
		rate, eligible, err := c.wallet.FeeExchangeRate(preferred)
		if err != nil {
			return "", 0, err
		}
		if eligible && rate > 0 {
			return preferred, rate, nil
		}
	}

	rate, eligible, err := c.wallet.FeeExchangeRate(asset)
	if err != nil {
		return "", 0, err
	}
	if eligible && rate > 0 {
		return asset, rate, nil
	}

	native := normalizeAsset(c.wallet.NativeAsset())
	if native == "" {
		return "", 0, fmt.Errorf("wallet reports empty native asset")
	}
	rate, eligible, err = c.wallet.FeeExchangeRate(native)
	if err != nil {
		return "", 0, err
	}
	if !eligible || rate == 0 {
		return "", 0, fmt.Errorf("neither %s nor native asset %s is fee-eligible", asset, native)
	}
	return native, rate, nil
}

func (c *coinConsolidator) deriveOwnOutput(ctx context.Context, blind bool) (string, string, error) {
	addrs, err := c.wallet.Account().DeriveChangeAddresses(ctx, c.cfg.Account, 1)
	if err != nil || len(addrs) == 0 {
		if err == nil {
			err = fmt.Errorf("wallet returned no change address")
		}
		return "", "", fmt.Errorf("derive merge address: %w", err)
	}
	net := c.wallet.Network()
	info, err := seqnet.FromAny(addrs[0], &net)
	if err != nil {
		return "", "", fmt.Errorf("parse merge address %q: %w", addrs[0], err)
	}
	scriptHex := hex.EncodeToString(info.Script)
	if !blind {
		return scriptHex, "", nil
	}
	bk := c.wallet.OwnBlindingKey(ctx, c.cfg.Account, info.Script, info.BlindingKey)
	if len(bk) == 0 {
		return "", "", fmt.Errorf("account %s spends confidential coin or requires blinding but derives no blinding key", c.cfg.Account)
	}
	return scriptHex, hex.EncodeToString(bk), nil
}

// estimateAssetFee estimates the fee in feeAsset atoms. Ocean's EstimateFees
// adds the explicit fee output's own size automatically, so nonFeeOutputs must
// contain only the non-fee outputs.
func (c *coinConsolidator) estimateAssetFee(
	ctx context.Context,
	inputs []ports.TxInput,
	nonFeeOutputs []ports.TxOutput,
	feeRate uint64,
) (uint64, error) {
	nativeFee, err := c.wallet.Transaction().EstimateFees(ctx, inputs, nonFeeOutputs, c.cfg.MsatsPerByte)
	if err != nil {
		return 0, fmt.Errorf("estimate fees: %w", err)
	}
	if nativeFee == 0 {
		return 0, fmt.Errorf("fee estimator returned 0 native fee")
	}
	fee, err := wallet.FeeInAsset(nativeFee, feeRate)
	if err != nil {
		return 0, err
	}
	if fee == 0 {
		return 0, fmt.Errorf("converted fee is 0")
	}
	return fee, nil
}

func verifyMergeBalance(inputs []ports.Utxo, outputs []ports.TxOutput, nativeAsset string, dustFloor uint64) error {
	if len(inputs) < 2 {
		return fmt.Errorf("merge requires at least 2 inputs, got %d", len(inputs))
	}
	return verifySelfSpendBalance(inputs, outputs, nativeAsset, dustFloor)
}

// verifySelfSpendBalance checks that outputs return exactly what inputs hold, asset by
// asset, with one fee output and no native dust. A cancellation may have a single input.
func verifySelfSpendBalance(inputs []ports.Utxo, outputs []ports.TxOutput, nativeAsset string, dustFloor uint64) error {
	seenIn := make(map[string]bool, len(inputs))
	inTotals := make(map[string]uint64)
	for _, u := range inputs {
		k := coinKey(u)
		if seenIn[k] {
			return fmt.Errorf("duplicate input %s in merge tx", k)
		}
		seenIn[k] = true
		a := normalizeAsset(u.GetAsset())
		sum, carry := bits.Add64(inTotals[a], u.GetValue(), 0)
		if carry != 0 {
			return fmt.Errorf("input total overflow for asset %s", a)
		}
		inTotals[a] = sum
	}

	outTotals := make(map[string]uint64)
	feeOuts := 0
	nonFeeOuts := 0
	for _, o := range outputs {
		if o.GetAmount() == 0 {
			return fmt.Errorf("zero-amount output in merge tx")
		}
		a := normalizeAsset(o.GetAsset())
		if o.GetScript() == "" {
			if o.GetBlindingKey() != "" {
				return fmt.Errorf("fee output must not carry a blinding key")
			}
			feeOuts++
		} else {
			nonFeeOuts++
			if a == nativeAsset && o.GetAmount() < dustFloor {
				return fmt.Errorf("%w: native output %d below dust floor %d", errDustOrLowValue, o.GetAmount(), dustFloor)
			}
		}
		sum, carry := bits.Add64(outTotals[a], o.GetAmount(), 0)
		if carry != 0 {
			return fmt.Errorf("output total overflow for asset %s", a)
		}
		outTotals[a] = sum
	}
	if feeOuts != 1 {
		return fmt.Errorf("merge tx must have exactly 1 fee output, got %d", feeOuts)
	}
	if nonFeeOuts == 0 {
		return fmt.Errorf("merge tx has no spendable output")
	}
	if len(inTotals) != len(outTotals) {
		return fmt.Errorf("asset mismatch between merge inputs and outputs")
	}
	for a, inSum := range inTotals {
		if outTotals[a] != inSum {
			return fmt.Errorf("unbalanced merge tx for asset %s: in=%d out=%d", a, inSum, outTotals[a])
		}
	}
	return nil
}

func isConfirmedUtxo(u ports.Utxo) bool {
	st := u.GetConfirmedStatus()
	if st == nil {
		return false
	}
	bi := st.GetBlockInfo()
	if bi == nil {
		return false
	}
	return bi.GetHeight() > 0 || bi.GetHash() != ""
}

func isSpentUtxo(u ports.Utxo) bool {
	st := u.GetSpentStatus()
	if st == nil {
		return false
	}
	if st.GetTxid() != "" {
		return true
	}
	if bi := st.GetBlockInfo(); bi != nil {
		return bi.GetHeight() > 0 || bi.GetHash() != ""
	}
	return false
}

func isConfidentialBlinderHex(hexBlinder string) bool {
	if hexBlinder == "" {
		return false
	}
	for _, c := range hexBlinder {
		if c != '0' {
			return true
		}
	}
	return false
}

func isConfidentialUtxo(u ports.Utxo) bool {
	return isConfidentialBlinderHex(u.GetAssetBlinder()) || isConfidentialBlinderHex(u.GetValueBlinder())
}

func spendsConfidentialUtxos(us []ports.Utxo) bool {
	for _, u := range us {
		if isConfidentialUtxo(u) {
			return true
		}
	}
	return false
}

func normalizeAsset(asset string) string {
	return strings.ToLower(strings.TrimSpace(asset))
}

func sortCoinsSmallestFirst(coins []ports.Utxo) {
	sort.Slice(coins, func(i, j int) bool {
		if coins[i].GetValue() != coins[j].GetValue() {
			return coins[i].GetValue() < coins[j].GetValue()
		}
		if coins[i].GetTxid() != coins[j].GetTxid() {
			return coins[i].GetTxid() < coins[j].GetTxid()
		}
		return coins[i].GetIndex() < coins[j].GetIndex()
	})
}

func removeCoinKeys(coins []ports.Utxo, remove map[string]bool) []ports.Utxo {
	if len(remove) == 0 || len(coins) == 0 {
		return coins
	}
	out := make([]ports.Utxo, 0, len(coins))
	for _, u := range coins {
		if !remove[coinKey(u)] {
			out = append(out, u)
		}
	}
	return out
}

func utxosToTxInputs(us []ports.Utxo) []ports.TxInput {
	ins := make([]ports.TxInput, 0, len(us))
	for _, u := range us {
		var scriptSigSize, witnessSize int
		if len(u.GetRedeemScript()) > 0 {
			scriptSigSize = 35
			witnessSize = 223
		}
		ins = append(ins, mergeTxInput{
			txid:          u.GetTxid(),
			index:         u.GetIndex(),
			script:        u.GetScript(),
			scriptSigSize: scriptSigSize,
			witnessSize:   witnessSize,
		})
	}
	return ins
}

// placeholderMergeOutput builds a dummy P2WPKH output for pre-derivation fee
// probing so failed dust or fee-reserve checks never advance the HD address index.
func placeholderMergeOutput(asset string, amount uint64, blind bool) mergeTxOutput {
	const (
		dummyP2WPKHScript = "00140000000000000000000000000000000000000000"
		dummyBlindPubKey  = "020000000000000000000000000000000000000000000000000000000000000001"
	)
	bk := ""
	if blind {
		bk = dummyBlindPubKey
	}
	return mergeTxOutput{asset: asset, amount: amount, script: dummyP2WPKHScript, blindKey: bk}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

type mergeTxInput struct {
	txid          string
	index         uint32
	script        string
	scriptSigSize int
	witnessSize   int
}

func (i mergeTxInput) GetTxid() string       { return i.txid }
func (i mergeTxInput) GetIndex() uint32      { return i.index }
func (i mergeTxInput) GetScript() string     { return i.script }
func (i mergeTxInput) GetScriptSigSize() int { return i.scriptSigSize }
func (i mergeTxInput) GetWitnessSize() int   { return i.witnessSize }

type mergeTxOutput struct {
	asset    string
	amount   uint64
	script   string
	blindKey string
}

func (o mergeTxOutput) GetAsset() string       { return o.asset }
func (o mergeTxOutput) GetAmount() uint64      { return o.amount }
func (o mergeTxOutput) GetScript() string      { return o.script }
func (o mergeTxOutput) GetBlindingKey() string { return o.blindKey }
