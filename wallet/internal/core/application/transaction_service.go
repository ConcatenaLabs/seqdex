package application

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"math/bits"
	"os"
	"strings"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	"github.com/aejkcs50/seqdex/wallet/pkg/seqnet"
	wallet "github.com/aejkcs50/seqdex/wallet/pkg/wallet"
	singlesig "github.com/aejkcs50/seqdex/wallet/pkg/wallet/single-sig"
	"github.com/btcsuite/btcd/txscript"
	log "github.com/sirupsen/logrus"
	"github.com/vulpemventures/go-bip32"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/network"
	"github.com/vulpemventures/go-elements/psetv2"
	"github.com/vulpemventures/go-elements/transaction"
)

var (
	ErrForbiddenUnlockedInputs = fmt.Errorf(
		"the utxos used within 'external' transactions must be coming from a " +
			"wallet's coin selection so that they can be temporary locked and " +
			"prevent to accidentally double spending them",
	)
)

// MaxUnconfirmedChain caps the unconfirmed ancestor chain length a wallet
// transaction may build (the node's mempool ancestor limit is 25; keeping a
// safety margin at 20 leaves room for reorg-disconnected ancestors).
const MaxUnconfirmedChain = 20

type unconfirmedAncestorCounter interface {
	UnconfirmedAncestorCount(txid string) (int, bool)
}

type unconfirmedAncestorCounterContext interface {
	UnconfirmedAncestorCountContext(ctx context.Context, txid string) (int, bool)
}

// TransactionService is responsible for operations related to one or more
// accounts:
//   - Get info about a wallet-related transaction.
//   - Select a subset of the utxos of an existing account to cover a target amount. The selected utxos will be temporary locked to prevent double spending them.
//   - Estimate the fee amount for a transation composed by X inputs and Y outputs. It is required that the inputs owned by the wallet are locked utxos.
//   - Sign a raw transaction (in hex format). It is required that the inputs of the tx owned by the wallet are locked utxos.
//   - Broadcast a raw transaction (in hex format). It is required that the inputs of the tx owned by the wallet are locked utxos.
//   - Create a partial transaction (v2) given a list of inputs and outputs. It is required that the inputs of the tx owned by the wallet are locked utxos.
//   - Add inputs or outputs to partial transaction (v2). It is required that the inputs of the tx owned by the wallet are locked utxos.
//   - Blind a partial transaction (v2) either as non-last or last blinder. It is required that the inputs of the tx owned by the wallet are locked utxos.
//   - Sign a partial transaction (v2). It is required that the inputs of the tx owned by the wallet are locked utxos.
//   - Craft a finalized transaction to transfer some funds from an existing account to somewhere else, given a list of outputs.
//
// The service registers 1 handler for the following utxo event:
//   - domain.UtxoLocked - whenever one or more utxos are locked, the service spawns a so-called unlocker, a goroutine wating for X seconds before unlocking them if necessary. The operation is just skipped if the utxos have been spent meanwhile.
//
// The service guarantees that any locked utxo is eventually unlocked ASAP
// after the waiting time expires.
// Therefore, at startup, it makes sure to unlock any still-locked utxo that
// can be unlocked, and to spawn the required numnber of unlockers for those
// whose waiting time didn't expire yet.
type TransactionService struct {
	repoManager        ports.RepoManager
	bcScanner          ports.BlockchainScanner
	network            *network.Network
	utxoExpiryDuration time.Duration
	dustAmount         uint64

	log func(format string, a ...interface{})
}

func NewTransactionService(
	repoManager ports.RepoManager, bcScanner ports.BlockchainScanner,
	net *network.Network, utxoExpiryDuration time.Duration, dustAmount uint64,
) *TransactionService {
	logFn := func(format string, a ...interface{}) {
		format = fmt.Sprintf("transaction service: %s", format)
		log.Debugf(format, a...)
	}

	svc := &TransactionService{
		repoManager, bcScanner, net, utxoExpiryDuration, dustAmount, logFn,
	}
	svc.registerHandlerForUtxoEvents()
	svc.registerHandlerForWalletEvents()

	return svc
}

func (ts *TransactionService) GetTransactionInfo(
	ctx context.Context, txid string,
) (*TransactionInfo, error) {
	tx, err := ts.repoManager.TransactionRepository().GetTransaction(ctx, txid)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err.Error() != "transaction not found" {
			return nil, err
		}
		res, err := ts.bcScanner.GetTransactions([]string{txid})
		if err != nil {
			return nil, err
		}
		tx = &res[0]
	}
	return (*TransactionInfo)(tx), nil
}

func (ts *TransactionService) SelectUtxos(
	ctx context.Context, accountName, targetAsset string, targetAmount uint64,
	coinSelectionStrategy int,
) (Utxos, uint64, int64, error) {
	account, err := ts.getAccount(ctx, accountName)
	if err != nil {
		return nil, 0, -1, err
	}

	utxos, err := ts.repoManager.UtxoRepository().GetSpendableUtxosForAccount(
		ctx, account.Namespace, nil,
	)
	if err != nil {
		return nil, 0, -1, err
	}

	coinSelector := DefaultCoinSelector
	if factory, ok := coinSelectorByType[coinSelectionStrategy]; ok {
		coinSelector = factory()
	}

	utxos, change, err := ts.selectUtxosWithinChainCap(
		ctx, coinSelector, utxos, nil, targetAmount, targetAsset, MaxUnconfirmedChain,
	)
	if err != nil {
		return nil, 0, -1, err
	}
	now := time.Now()
	lockExpiration := now.Add(ts.utxoExpiryDuration).Unix()
	keys := Utxos(utxos).Keys()
	count, err := ts.repoManager.UtxoRepository().LockUtxos(
		ctx, keys, now.Unix(), lockExpiration,
	)
	if err != nil {
		return nil, 0, -1, err
	}
	if count > 0 {
		ts.log(
			"locked %d utxo(s) for account %s (%s)",
			count, account.Namespace, UtxoKeys(keys),
		)
	}

	return utxos, change, lockExpiration, nil
}

func (ts *TransactionService) LockUtxos(
	ctx context.Context, accountName string, ins Inputs,
) (int64, error) {
	account, err := ts.getAccount(ctx, accountName)
	if err != nil {
		return -1, err
	}

	now := time.Now()
	lockExpiration := now.Add(ts.utxoExpiryDuration).Unix()
	keys := ins.Keys()
	count, err := ts.repoManager.UtxoRepository().LockUtxos(
		ctx, keys, now.Unix(), lockExpiration,
	)
	if err != nil {
		return -1, err
	}
	if count > 0 {
		ts.log(
			"locked %d utxo(s) for account %s (%s)",
			count, account.Namespace, UtxoKeys(keys),
		)
	}
	return lockExpiration, nil
}

func (ts *TransactionService) EstimateFees(
	ctx context.Context, ins Inputs, outs Outputs, millisatsPerByte uint64,
) (uint64, error) {
	if _, err := ts.getWallet(ctx); err != nil {
		return 0, err
	}

	lockedUtxosOnly := true
	walletInputs, err := ts.getWalletInputs(ctx, ins, !lockedUtxosOnly)
	if err != nil {
		return 0, err
	}
	externalInputs, err := ts.getExternalInputs(ctx, walletInputs, ins)
	if err != nil {
		return 0, err
	}

	if millisatsPerByte == 0 {
		millisatsPerByte = MinMillisatsPerByte
	}

	inputs := append(walletInputs, externalInputs...)
	return wallet.EstimateFees(
		inputs, outs.toWalletOutputs(), millisatsPerByte,
	), nil
}

func (ts *TransactionService) SignTransaction(
	ctx context.Context, txHex string, sighashType uint32,
) (string, error) {
	w, err := ts.getWallet(ctx)
	if err != nil {
		return "", err
	}

	inputs, err := ts.findLockedInputs(ctx, txHex)
	if err != nil {
		return "", err
	}

	return w.SignTransaction(singlesig.SignTransactionArgs{
		TxHex:        txHex,
		InputsToSign: inputs,
		SigHashType:  txscript.SigHashType(sighashType),
	})
}

func (ts *TransactionService) BroadcastTransaction(
	ctx context.Context, txHex string,
) (string, error) {
	keys, err := utxoKeysFromRawTx(txHex)
	if err != nil {
		return "", fmt.Errorf("invalid tx: %s", err)
	}
	utxos, err := ts.repoManager.UtxoRepository().GetUtxosByKey(ctx, keys)
	if err != nil {
		return "", err
	}
	if len(utxos) > 0 {
		for _, u := range utxos {
			if !u.IsLocked() {
				return "", fmt.Errorf(
					"cannot broadcast transaction containing unlocked utxos",
				)
			}
		}
	}

	if sc, ok := ts.bcScanner.(interface {
		BroadcastTransactionContext(context.Context, string) (string, error)
	}); ok {
		return sc.BroadcastTransactionContext(ctx, txHex)
	}
	return ts.bcScanner.BroadcastTransaction(txHex)
}

func (ts *TransactionService) CreatePset(
	ctx context.Context, inputs Inputs, outputs Outputs,
) (string, error) {
	if _, err := ts.getWallet(ctx); err != nil {
		return "", err
	}

	lockedUtxosOnly := true
	walletInputs, err := ts.getWalletInputs(ctx, inputs, lockedUtxosOnly)
	if err != nil {
		return "", err
	}
	if len(walletInputs) == 0 {
		return "", fmt.Errorf("no utxos found with given keys")
	}

	return wallet.CreatePset(wallet.CreatePsetArgs{
		Inputs:  walletInputs,
		Outputs: outputs.toWalletOutputs(),
	})
}

func (ts *TransactionService) UpdatePset(
	ctx context.Context, ptx string, inputs Inputs, outputs Outputs,
) (string, error) {
	if _, err := ts.getWallet(ctx); err != nil {
		return "", err
	}

	lockedInputsOnly := true
	walletInputs, err := ts.getWalletInputs(ctx, inputs, lockedInputsOnly)
	if err != nil {
		return "", err
	}
	if len(walletInputs) == 0 {
		return "", fmt.Errorf("no utxos found with given keys")
	}

	return wallet.UpdatePset(wallet.UpdatePsetArgs{
		PsetBase64: ptx,
		Inputs:     walletInputs,
		Outputs:    outputs.toWalletOutputs(),
	})
}

// SEQUENTIA: supervised assets are always explicit.
//
// A supervised asset is one whose issuer can freeze holders by consensus rule.
// Consensus cannot read a blinded output's asset, so it refuses any transaction
// that moves a supervised asset and blinds ANY of its outputs -- not just the
// supervised ones, because which asset a blinded output carries is exactly what
// cannot be determined. See Sequentia src/supervision.h.
//
// Without this the wallet builds a perfectly ordinary confidential transaction,
// the node rejects it, and the failure reads as an unrelated wallet bug rather
// than as the rule it is. The set is configured rather than discovered because
// this daemon has no node RPC of its own; it is a small, slow-moving list, and
// an asset can never gain or lose supervision, so a stale entry is wrong only
// for assets issued after it was written.
//
// SEQDEX_SUPERVISED_ASSETS: comma-separated asset ids in hex.
var supervisedAssets = loadSupervisedAssets()

func loadSupervisedAssets() map[string]bool {
	out := make(map[string]bool)
	for _, id := range strings.Split(os.Getenv("SEQDEX_SUPERVISED_ASSETS"), ",") {
		id = strings.ToLower(strings.TrimSpace(id))
		if len(id) == 64 {
			out[id] = true
		}
	}
	return out
}

// Whether any asset this transaction moves is supervised, in which case every
// output of it must stay explicit.
func touchesSupervisedAsset(outs []wallet.Output) bool {
	if len(supervisedAssets) == 0 {
		return false
	}
	for _, o := range outs {
		if supervisedAssets[strings.ToLower(o.Asset)] {
			return true
		}
	}
	return false
}

func (ts *TransactionService) BlindPset(
	ctx context.Context,
	ptx string, extraUnblindedInputs []UnblindedInput, lastBlinder bool,
) (string, error) {
	if _, err := ts.getWallet(ctx); err != nil {
		return "", err
	}

	walletInputs, err := ts.findLockedInputs(ctx, ptx)
	if err != nil {
		return "", err
	}

	pset, _ := psetv2.NewPsetFromBase64(ptx)
	revealed := make(map[uint32]bool, len(extraUnblindedInputs))
	for _, in := range extraUnblindedInputs {
		// The caller reveals inputs that are not the wallet's (a swap
		// counterparty's), each by its own index in the pset. One that names a
		// coin of the wallet, or is named twice, would replace what the wallet
		// knows of its own coin with what the counterparty says of it.
		if int(in.Index) >= len(pset.Inputs) {
			return "", fmt.Errorf(
				"extra unblinded input index %d out of range", in.Index,
			)
		}
		if revealed[in.Index] {
			return "", fmt.Errorf(
				"extra unblinded input %d is revealed twice", in.Index,
			)
		}
		revealed[in.Index] = true
		if _, owned := walletInputs[in.Index]; owned {
			return "", fmt.Errorf(
				"extra unblinded input %d spends a coin of this wallet", in.Index,
			)
		}
		psetIn := pset.Inputs[in.Index]
		prevout := psetIn.GetUtxo()
		if prevout == nil {
			return "", fmt.Errorf(
				"extra unblinded input %d has no prevout", in.Index,
			)
		}
		// Blinders are serialized as transaction ids.
		assetBlinder, _ := elementsutil.TxIDToBytes(in.AssetBlinder)
		valueBlinder, _ := elementsutil.TxIDToBytes(in.AmountBlinder)
		var valueCommitment, assetCommitment, nonce []byte
		if prevout.IsConfidential() {
			valueCommitment, assetCommitment, nonce =
				prevout.Value, prevout.Asset, prevout.Nonce
		}
		walletInputs[in.Index] = wallet.Input{
			TxID:            elementsutil.TxIDFromBytes(psetIn.PreviousTxid),
			TxIndex:         psetIn.PreviousTxIndex,
			Value:           in.Amount,
			Asset:           in.Asset,
			Script:          prevout.Script,
			ValueBlinder:    valueBlinder,
			AssetBlinder:    assetBlinder,
			ValueCommitment: valueCommitment,
			AssetCommitment: assetCommitment,
			Nonce:           nonce,
			RangeProof:      psetIn.UtxoRangeProof,
		}
	}

	return wallet.BlindPsetWithOwnedInputs(
		wallet.BlindPsetWithOwnedInputsArgs{
			PsetBase64:         ptx,
			OwnedInputsByIndex: walletInputs,
			LastBlinder:        lastBlinder,
		},
	)
}

func (ts *TransactionService) SignPset(
	ctx context.Context, ptx string, sighashType uint32,
) (string, error) {
	w, err := ts.getWallet(ctx)
	if err != nil {
		return "", err
	}

	walletInputs, err := ts.findLockedInputs(ctx, ptx)
	if err != nil {
		return "", err
	}
	// Sign the inputs found by their outpoint, at their index. Matching the
	// prevout script the pset declares would also sign any other input whose
	// author points it at a script of the wallet.
	inputsToSign := make(map[uint32]string, len(walletInputs))
	for index, in := range walletInputs {
		inputsToSign[index] = in.DerivationPath
	}

	return w.SignPset(singlesig.SignPsetArgs{
		PsetBase64:   ptx,
		InputsToSign: inputsToSign,
		SigHashType:  txscript.SigHashType(sighashType),
	})
}

// SignPsetInputs signs exactly the inputs of the pset that spend the given
// coins, and nothing else. It refuses the whole request, signing nothing, when
// one of those coins is not an input of the pset, is named twice, is not a
// locked coin of the wallet, or is declared at another script than the
// wallet's; and when the pset spends any other coin of the wallet, in any
// account, locked or not: a counterparty who adds a coin of ours to a swap is
// asking us to give it away.
func (ts *TransactionService) SignPsetInputs(
	ctx context.Context, ptx string, sighashType uint32,
	inputsToSign []domain.UtxoKey,
) (string, error) {
	w, err := ts.getWallet(ctx)
	if err != nil {
		return "", err
	}
	if len(inputsToSign) == 0 {
		return "", fmt.Errorf("no inputs to sign")
	}

	pset, err := psetv2.NewPsetFromBase64(ptx)
	if err != nil {
		return "", fmt.Errorf("invalid partial transaction: %s", err)
	}
	keys, err := utxoKeysFromPartialTx(ptx)
	if err != nil {
		return "", fmt.Errorf("invalid partial transaction: %s", err)
	}
	indexByKey := make(map[domain.UtxoKey]uint32, len(keys))
	for i, key := range keys {
		if _, ok := indexByKey[key]; ok {
			return "", fmt.Errorf("pset spends %s twice", key)
		}
		indexByKey[key] = uint32(i)
	}

	authorized := make(map[domain.UtxoKey]bool, len(inputsToSign))
	for _, key := range inputsToSign {
		key = domain.UtxoKey{TxID: strings.ToLower(key.TxID), VOut: key.VOut}
		if authorized[key] {
			return "", fmt.Errorf("input to sign %s is named twice", key)
		}
		if _, ok := indexByKey[key]; !ok {
			return "", fmt.Errorf("input to sign %s is not an input of the pset", key)
		}
		authorized[key] = true
	}

	utxos, err := ts.repoManager.UtxoRepository().GetUtxosByKey(ctx, keys)
	if err != nil {
		return "", err
	}
	owned := make(map[domain.UtxoKey]*domain.Utxo, len(utxos))
	for _, u := range utxos {
		if !authorized[u.Key()] {
			return "", fmt.Errorf(
				"pset input %d spends %s, a coin of this wallet (account %s) "+
					"the caller did not name to sign",
				indexByKey[u.Key()], u.Key(), u.AccountName,
			)
		}
		owned[u.Key()] = u
	}

	wal, err := ts.repoManager.WalletRepository().GetWallet(ctx)
	if err != nil {
		return "", err
	}
	toSign := make(map[uint32]string, len(authorized))
	for key := range authorized {
		u, ok := owned[key]
		if !ok {
			return "", fmt.Errorf("input to sign %s is not a coin of this wallet", key)
		}
		if !u.IsLocked() {
			return "", ErrForbiddenUnlockedInputs
		}
		if u.IsSpent() {
			return "", fmt.Errorf("input to sign %s is already spent", key)
		}
		index := indexByKey[key]
		prevout := pset.Inputs[index].GetUtxo()
		if prevout == nil {
			return "", fmt.Errorf("pset input %d (%s) has no prevout", index, key)
		}
		if !bytes.Equal(prevout.Script, u.Script) {
			return "", fmt.Errorf(
				"pset input %d (%s) declares script %x, the coin's is %x",
				index, key, prevout.Script, u.Script,
			)
		}
		account, err := wal.GetAccount(u.AccountName)
		if err != nil {
			return "", err
		}
		derivationPath := account.DerivationPathByScript[hex.EncodeToString(u.Script)]
		if derivationPath == "" {
			return "", fmt.Errorf("no derivation path for the script of %s", key)
		}
		toSign[index] = derivationPath
	}

	return w.SignPset(singlesig.SignPsetArgs{
		PsetBase64:   ptx,
		InputsToSign: toSign,
		SigHashType:  txscript.SigHashType(sighashType),
	})
}

// exchangeRateScale mirrors the node's exchange_rate_scale (= COIN, 1e8): a fee
// asset's open-fee-market rate is atoms-of-asset per exchange_rate_scale native
// atoms. The native (policy) asset is valued 1:1 at exactly this scale.
const exchangeRateScale = 100_000_000

// feeExchangeRate returns the open-fee-market rate for asset (atoms-of-asset per
// exchange_rate_scale native atoms) and whether the asset is fee-eligible. The
// native asset is always eligible at 1:1; every other asset is eligible only
// when the node reports a positive rate for it. A nil/unsupporting scanner
// yields (0, false) so callers fall back to the native fee asset.
func (ts *TransactionService) feeExchangeRate(ctx context.Context, asset string) (uint64, bool) {
	if asset == ts.network.AssetID {
		return exchangeRateScale, true
	}
	if ts.bcScanner == nil {
		return 0, false
	}
	if sc, ok := ts.bcScanner.(interface {
		FeeExchangeRateContext(context.Context, string) (uint64, bool)
	}); ok {
		return sc.FeeExchangeRateContext(ctx, asset)
	}
	return ts.bcScanner.FeeExchangeRate(asset)
}

// feeInAsset converts a native-denominated network fee (atoms) into feeAsset
// atoms, rounding UP so the native-equivalent the node computes
// (native_equivalent = amount * rate / exchange_rate_scale) never underpays the
// required fee. rate is atoms-of-asset per exchange_rate_scale native atoms; a
// rate equal to exchange_rate_scale (native, 1:1) returns nativeFee unchanged,
// and a zero rate is treated as native.
func feeInAsset(nativeFee, rate uint64) uint64 {
	if rate == 0 {
		return nativeFee
	}
	return (nativeFee*exchangeRateScale + rate - 1) / rate
}

func (ts *TransactionService) Transfer(
	ctx context.Context, accountName string, outputs Outputs,
	millisatsPerByte uint64,
) (string, error) {
	if err := outputs.checkTotals(); err != nil {
		return "", err
	}
	// Ensure lbtc outs are not dust.
	for _, out := range outputs {
		if out.Asset == ts.network.AssetID {
			if out.Amount < ts.dustAmount {
				return "", fmt.Errorf("lbtc output amount must not be dust")
			}
		}
	}

	w, err := ts.getWallet(ctx)
	if err != nil {
		return "", err
	}
	account, err := ts.getAccount(ctx, accountName)
	if err != nil {
		return "", err
	}

	utxoRepo := ts.repoManager.UtxoRepository()
	walletRepo := ts.repoManager.WalletRepository()

	balance, err := utxoRepo.GetBalanceForAccount(ctx, account.Namespace)
	if err != nil {
		return "", err
	}
	if len(balance) <= 0 {
		return "", fmt.Errorf("account %s has 0 balance", accountName)
	}
	for asset, amount := range outputs.totalAmountByAsset() {
		// the total is capped at the largest uint64, which covers any amount
		if b, ok := balance[asset]; !ok || b.Total() < amount {
			return "", fmt.Errorf(
				"not enough funds to cover amount %d of asset %s", amount, asset,
			)
		}
	}

	utxos, err := utxoRepo.GetSpendableUtxosForAccount(
		ctx, account.Namespace, nil,
	)
	if err != nil {
		return "", err
	}
	if len(utxos) == 0 {
		return "", fmt.Errorf("no utxos found for account %s", accountName)
	}

	// Open fee market: by default the network fee is paid in the asset being
	// transacted, valued native-equivalent, rather than always in the native
	// asset. No asset is privileged. The native asset is always fee-eligible at
	// 1:1, so feeRate == exchangeRateScale and feeInAsset is the identity, which
	// reduces every code path below to today's native-only behavior. We only
	// switch the fee asset away from native when the transfer moves EXACTLY ONE
	// distinct, non-native asset that the node deems fee-eligible (rate > 0);
	// otherwise (native-only, multi-asset, or non-eligible) we keep native.
	feeAsset := ts.network.AssetID
	feeRate := uint64(exchangeRateScale)
	if assets := outputs.totalAmountByAsset(); len(assets) == 1 {
		for asset := range assets {
			if asset != ts.network.AssetID {
				if rate, eligible := ts.feeExchangeRate(ctx, asset); eligible {
					feeAsset = asset
					feeRate = rate
				}
				if err := ctx.Err(); err != nil {
					return "", err
				}
			}
		}
	}

	changeByAsset := make(map[string]uint64)
	selectedUtxos := make([]*domain.Utxo, 0)
	dust := uint64(0)
	for targetAsset, targetAmount := range outputs.totalAmountByAsset() {
		picked, change, err := ts.selectUtxosWithinChainCap(
			ctx, DefaultCoinSelector, utxos, selectedUtxos, targetAmount, targetAsset, MaxUnconfirmedChain,
		)
		if err != nil {
			return "", err
		}
		selectedUtxos = append(selectedUtxos, picked...)
		if change > 0 {
			// If the feeAsset change is dust, it is added as fee amount.
			if targetAsset == feeAsset && change < ts.dustAmount {
				dust = change
			} else {
				changeByAsset[targetAsset] = change
			}
		}
	}

	inputs := make([]wallet.Input, 0, len(utxos))
	inputsByIndex := make(map[uint32]wallet.Input)
	for i, u := range selectedUtxos {
		input := wallet.Input{
			TxID:            u.TxID,
			TxIndex:         u.VOut,
			Value:           u.Value,
			Asset:           u.Asset,
			Script:          u.Script,
			ValueBlinder:    u.ValueBlinder,
			AssetBlinder:    u.AssetBlinder,
			ValueCommitment: u.ValueCommitment,
			AssetCommitment: u.AssetCommitment,
			Nonce:           u.Nonce,
		}
		inputs = append(inputs, input)
		inputsByIndex[uint32(i)] = input
	}

	// A supervised asset anywhere in this transaction makes all of it
	// explicit, change included.
	supervised := touchesSupervisedAsset(outputs.toWalletOutputs()) ||
		supervisedAssets[strings.ToLower(feeAsset)]
	for asset := range changeByAsset {
		if supervisedAssets[strings.ToLower(asset)] {
			supervised = true
		}
	}
	// newChange makes a change output on a fresh internal address.
	newChange := func(asset string, amount uint64) (wallet.Output, error) {
		addressesInfo, err := walletRepo.DeriveNextInternalAddressesForAccount(
			ctx, account.Namespace, 1,
		)
		if err != nil {
			return wallet.Output{}, err
		}
		script, _ := hex.DecodeString(addressesInfo[0].Script)
		var blindingKey []byte
		if !account.Unconf && !supervised {
			addr, _ := seqnet.FromConfidential(addressesInfo[0].Address, ts.network)
			blindingKey = addr.BlindingKey
		}
		return wallet.Output{Asset: asset, Amount: amount, Script: script, BlindingKey: blindingKey}, nil
	}

	changeOutputs := make([]wallet.Output, 0)
	if len(changeByAsset) > 0 {
		addressesInfo, err := walletRepo.DeriveNextInternalAddressesForAccount(
			ctx, account.Namespace, uint64(len(changeByAsset)),
		)
		if err != nil {
			return "", err
		}

		i := 0
		for asset, amount := range changeByAsset {
			script, _ := hex.DecodeString(addressesInfo[i].Script)
			var blindingKey []byte
			if !account.Unconf && !supervised {
				addr, _ := seqnet.FromConfidential(
					addressesInfo[i].Address, ts.network,
				)
				blindingKey = addr.BlindingKey
			}
			changeOutputs = append(changeOutputs, wallet.Output{
				Asset:       asset,
				Amount:      amount,
				Script:      script,
				BlindingKey: blindingKey,
			})
			i++
		}
	}

	outs := outputs.toWalletOutputs()
	// EstimateFees returns the fee in NATIVE atoms; convert it to feeAsset atoms
	// (round UP). For the native fee asset feeRate == exchangeRateScale so this
	// is the identity and the whole section behaves exactly as before.
	feeAmount := feeInAsset(wallet.EstimateFees(
		inputs, append(outs, changeOutputs...), millisatsPerByte,
	), feeRate)
	if dust >= feeAmount {
		// If the dust amount covers the fee amount we are done as the dust
		// just pays for the tx fees.
		feeAmount = dust
	} else {
		// If feeAsset change covers the fee amount, we subtract the latter from
		// the former. The remaining feeAsset change can become fees if it ends up
		// being dust.
		if feeAmount <= changeByAsset[feeAsset] {
			var outIndex int
			for i, out := range changeOutputs {
				if out.Asset == feeAsset {
					outIndex = i
					changeOutputs[i].Amount -= feeAmount
					break
				}
			}
			changeAmount := changeOutputs[outIndex].Amount
			if changeAmount < ts.dustAmount {
				changeOutputs = append(
					changeOutputs[:outIndex], changeOutputs[outIndex+1:]...,
				)
				feeAmount += changeAmount
			}
		}

		// If feeAmount is greater than the feeAsset change, the fee is taken from an
		// output of the fee asset that can afford it, or paid by more inputs.
		if feeAmount > changeByAsset[feeAsset] {
			// the feeAsset change or its dust, whichever there is, already funds part of it
			have := changeByAsset[feeAsset] + dust
			covered := false
			if have == 0 {
				// No change was produced during the first coin selection: the fee amount
				// is subtracted from the output of the fee asset with the biggest amount,
				// if there is one that can pay it in full.
				outIndex := -1
				for i, out := range outs {
					if out.Asset != feeAsset || out.Amount <= feeAmount {
						continue
					}
					if outIndex < 0 || out.Amount >= outs[outIndex].Amount {
						outIndex = i
					}
				}
				if outIndex >= 0 {
					covered = true
					if outs[outIndex].Amount-feeAmount >= ts.dustAmount {
						outs[outIndex].Amount -= feeAmount
					} else {
						// Otherwise the target output becomes fees.
						feeAmount = outs[outIndex].Amount
						outs = append(outs[:outIndex], outs[outIndex+1:]...)
					}
				}
			}
			if !covered {
				// The fee is paid with more inputs of the fee asset. Its change output, if
				// there is one already, is set aside: whether the transaction has one, and
				// of what amount, is decided here along with the fee, for its size counts
				// towards the fee.
				var feeChange *wallet.Output
				otherOuts := append([]wallet.Output{}, outs...)
				otherChange := make([]wallet.Output, 0, len(changeOutputs))
				for i, out := range changeOutputs {
					if out.Asset == feeAsset {
						feeChange = &changeOutputs[i]
						continue
					}
					otherChange = append(otherChange, out)
				}
				otherOuts = append(otherOuts, otherChange...)
				estimateFee := func(outputs []wallet.Output) uint64 {
					return feeInAsset(
						wallet.EstimateFees(inputs, outputs, millisatsPerByte), feeRate,
					)
				}

				// available is what the inputs of the fee asset leave after its outputs, to
				// split between the fee and the change.
				available := have
				for {
					feeAmount = estimateFee(otherOuts)
					if available >= feeAmount {
						break
					}

					// Every input added raises the fee, so this goes on until they pay for
					// themselves too, or the account has no more of them.
					feeUtxos, _, err := ts.selectUtxosWithinChainCap(
						ctx, DefaultCoinSelector, getRemainingUtxos(utxos, selectedUtxos), selectedUtxos,
						feeAmount-available, feeAsset, MaxUnconfirmedChain,
					)
					if err != nil {
						return "", fmt.Errorf("not enough funds to pay the fee: %w", err)
					}
					for _, u := range feeUtxos {
						input := wallet.Input{
							TxID:            u.TxID,
							TxIndex:         u.VOut,
							Value:           u.Value,
							Asset:           u.Asset,
							Script:          u.Script,
							ValueBlinder:    u.ValueBlinder,
							AssetBlinder:    u.AssetBlinder,
							ValueCommitment: u.ValueCommitment,
							AssetCommitment: u.AssetCommitment,
							Nonce:           u.Nonce,
						}
						inputs = append(inputs, input)
						inputsByIndex[uint32(len(inputs)-1)] = input

						sum, carry := bits.Add64(available, u.Value, 0)
						if carry != 0 {
							return "", fmt.Errorf("the inputs paying the fee total more than can be counted")
						}
						available = sum
					}
					// they are locked along with the others
					selectedUtxos = append(selectedUtxos, feeUtxos...)
				}

				// The inputs pay for the transaction without a change output of the fee
				// asset. It gets one only if what is left, once the output's own size is
				// paid for too, is not dust. Otherwise all of it is fee.
				changeOutputs = otherChange
				if available-feeAmount >= ts.dustAmount {
					if feeChange == nil {
						out, err := newChange(feeAsset, 0)
						if err != nil {
							return "", err
						}
						feeChange = &out
					}
					feeWithChange := estimateFee(append(otherOuts, *feeChange))
					if available >= feeWithChange && available-feeWithChange >= ts.dustAmount {
						feeChange.Amount = available - feeWithChange
						changeOutputs = append(changeOutputs, *feeChange)
						available = feeWithChange
					}
				}
				feeAmount = available
			}
		}
	}

	outs = append(outs, changeOutputs...)
	outs = append(outs, wallet.Output{
		Asset:  feeAsset,
		Amount: feeAmount,
	})

	ptx, err := wallet.CreatePset(wallet.CreatePsetArgs{
		Inputs:  inputs,
		Outputs: outs,
	})
	if err != nil {
		return "", err
	}

	// SEQUENTIA: a transaction moving a supervised asset is not blinded at all.
	// Every output already carries no blinding key, so there is nothing for the
	// blinder to do, and asking it to run on a transaction with nothing to blind
	// is how it fails rather than how it no-ops.
	blindedPtx := ptx
	if !touchesSupervisedAsset(outs) {
		blindedPtx, err = wallet.BlindPsetWithOwnedInputs(
			wallet.BlindPsetWithOwnedInputsArgs{
				PsetBase64:         ptx,
				OwnedInputsByIndex: inputsByIndex,
				LastBlinder:        true,
			},
		)
		if err != nil {
			return "", err
		}
	}

	signedPtx, err := w.SignPset(singlesig.SignPsetArgs{
		PsetBase64:        blindedPtx,
		DerivationPathMap: account.DerivationPathByScript,
	})
	if err != nil {
		return "", err
	}

	txHex, _, err := wallet.FinalizeAndExtractTransaction(wallet.FinalizeAndExtractTransactionArgs{
		PsetBase64: signedPtx,
	})
	if err != nil {
		return "", err
	}

	keys := Utxos(selectedUtxos).Keys()
	now := time.Now()
	lockExpiration := now.Add(ts.utxoExpiryDuration)
	count, err := ts.repoManager.UtxoRepository().LockUtxos(
		ctx, keys, now.Unix(), lockExpiration.Unix(),
	)
	if err != nil {
		return "", err
	}
	if count > 0 {
		ts.log(
			"locked %d utxo(s) for account %s (%s) ",
			count, account.Namespace, UtxoKeys(keys),
		)
	}

	return txHex, nil
}

// schnorrSighashAllowed is the sighash types SignPsetWithSchnorrKey will
// produce. DEFAULT and ALL commit to every input and output. NONE, SINGLE
// and ANYONECANPAY do not, and no caller in this repo needs them.
func schnorrSighashAllowed(sighashType uint32) bool {
	switch txscript.SigHashType(sighashType) {
	case txscript.SigHashDefault, txscript.SigHashAll:
		return true
	default:
		return false
	}
}

func accountXpubFingerprints(w *domain.Wallet) (map[uint32]struct{}, error) {
	fps := make(map[uint32]struct{}, len(w.Accounts))
	for name, account := range w.Accounts {
		if account == nil || account.Xpub == "" {
			continue
		}
		node, err := bip32.B58Deserialize(account.Xpub)
		if err != nil {
			return nil, fmt.Errorf("account %s: %s", name, err)
		}
		if len(node.FingerPrint) != 4 {
			return nil, fmt.Errorf("account %s extended key has no fingerprint", name)
		}
		fps[binary.LittleEndian.Uint32(node.FingerPrint)] = struct{}{}
	}
	return fps, nil
}

func tapDerivationClaimsAccount(in *psetv2.Input, fps map[uint32]struct{}) bool {
	for _, derivation := range in.TapBip32Derivation {
		if _, ok := fps[derivation.MasterKeyFingerprint]; ok {
			return true
		}
	}
	return false
}

// SignPsetWithSchnorrKey signs the taproot inputs of tx that spend locked
// coins of this wallet. The key is the one stored for that coin. The path
// named on the partial transaction is ignored: its author can point any
// input at any child of an account. Only SIGHASH_DEFAULT and SIGHASH_ALL
// are signed. An input that names an account of this wallet and is not one
// of its locked coins is refused, and so is a coin that is unlocked, spent
// or declared at another script. A counterparty input that does not name an
// account of this wallet is left unsigned.
func (ts *TransactionService) SignPsetWithSchnorrKey(
	ctx context.Context, tx string, sighashType uint32,
) (string, error) {
	if !schnorrSighashAllowed(sighashType) {
		return "", fmt.Errorf(
			"sighash type %#x is not allowed; only SIGHASH_DEFAULT and SIGHASH_ALL are accepted",
			sighashType,
		)
	}

	wallet, err := ts.repoManager.WalletRepository().GetWallet(ctx)
	if err != nil {
		return "", err
	}
	mnemonic, err := wallet.GetMnemonic()
	if err != nil {
		return "", err
	}
	ssWallet, err := singlesig.NewWalletFromMnemonic(singlesig.NewWalletFromMnemonicArgs{
		RootPath: wallet.RootPath,
		Mnemonic: mnemonic,
	})
	if err != nil {
		return "", err
	}

	ptx, err := psetv2.NewPsetFromBase64(tx)
	if err != nil {
		return "", fmt.Errorf("invalid partial transaction: %s", err)
	}
	keys, err := utxoKeysFromPartialTx(tx)
	if err != nil {
		return "", fmt.Errorf("invalid partial transaction: %s", err)
	}
	seen := make(map[domain.UtxoKey]bool, len(keys))
	for _, key := range keys {
		if seen[key] {
			return "", fmt.Errorf("transaction spends %s twice", key)
		}
		seen[key] = true
	}

	utxos, err := ts.repoManager.UtxoRepository().GetUtxosByKey(ctx, keys)
	if err != nil {
		return "", err
	}
	owned := make(map[domain.UtxoKey]*domain.Utxo, len(utxos))
	for _, u := range utxos {
		owned[u.Key()] = u
	}
	fingerprints, err := accountXpubFingerprints(wallet)
	if err != nil {
		return "", err
	}

	toSign := make(map[uint32]string)
	for i := range ptx.Inputs {
		in := &ptx.Inputs[i]
		key := keys[i]
		if u := owned[key]; u != nil {
			if !u.IsLocked() || u.LockExpiryTimestamp <= time.Now().Unix() {
				return "", ErrForbiddenUnlockedInputs
			}
			if u.IsSpent() {
				return "", fmt.Errorf("input to sign %s is already spent", key)
			}
			prevout := in.GetUtxo()
			if prevout == nil {
				return "", fmt.Errorf("pset input %d (%s) has no prevout", i, key)
			}
			if !bytes.Equal(prevout.Script, u.Script) {
				return "", fmt.Errorf(
					"pset input %d (%s) declares script %x, the coin's is %x",
					i, key, prevout.Script, u.Script,
				)
			}
			account, err := wallet.GetAccount(u.AccountName)
			if err != nil {
				return "", err
			}
			derivationPath := account.DerivationPathByScript[hex.EncodeToString(u.Script)]
			if derivationPath == "" {
				return "", fmt.Errorf("no derivation path for the script of %s", key)
			}
			if len(in.TapBip32Derivation) == 0 {
				continue
			}
			if in.SigHashType != 0 && !schnorrSighashAllowed(uint32(in.SigHashType)) {
				return "", fmt.Errorf(
					"pset input %d sighash type %#x is not allowed; only SIGHASH_DEFAULT and SIGHASH_ALL are accepted",
					i, uint32(in.SigHashType),
				)
			}
			toSign[uint32(i)] = derivationPath
			continue
		}
		if tapDerivationClaimsAccount(in, fingerprints) {
			return "", fmt.Errorf("pset input %d (%s) is not a coin of this wallet", i, key)
		}
	}
	if len(toSign) == 0 {
		if len(owned) == 0 {
			return "", fmt.Errorf("no wallet utxos found in given transaction")
		}
		return "", fmt.Errorf("no taproot input of this wallet to sign")
	}

	return ssWallet.SignTaproot(singlesig.SignTaprootArgs{
		PsetBase64:       tx,
		InputsToSign:     toSign,
		GenesisBlockHash: ts.network.GenesisBlockHash,
		SighashType:      txscript.SigHashType(sighashType),
	})
}

func (ts *TransactionService) registerHandlerForWalletEvents() {
	ts.repoManager.RegisterHandlerForWalletEvent(
		domain.WalletUnlocked, func(_ domain.WalletEvent) {
			ts.scheduleUtxoUnlocker()
		},
	)
}

func (ts *TransactionService) registerHandlerForUtxoEvents() {
	ts.repoManager.RegisterHandlerForUtxoEvent(
		domain.UtxoLocked, func(event domain.UtxoEvent) {
			keys := UtxosInfo(event.Utxos).Keys()
			ts.spawnUtxoUnlocker(keys)
		},
	)
}

// scheduleUtxoUnlocker waits 5 seconds before whether unlocking or spawning an
// unlocker for all the locked utxos of each account.
// Since this method is called when the service is istantiated, the idea is to
// to give the account service enough time to receive notification from the
// blockchain scanner and spend the locked utxos.
func (ts *TransactionService) scheduleUtxoUnlocker() {
	time.Sleep(5 * time.Second)

	ctx := context.Background()
	utxoRepo := ts.repoManager.UtxoRepository()
	w, _ := ts.repoManager.WalletRepository().GetWallet(ctx)

	for accountName := range w.Accounts {
		utxos, _ := utxoRepo.GetLockedUtxosForAccount(
			ctx, accountName, nil,
		)
		if len(utxos) > 0 {
			utxosToUnlock := make([]domain.UtxoKey, 0, len(utxos))
			utxosToSpawnUnlocker := make([]domain.UtxoKey, 0, len(utxos))
			for _, u := range utxos {
				if u.CanUnlock() {
					utxosToUnlock = append(utxosToUnlock, u.Key())
				} else {
					utxosToSpawnUnlocker = append(utxosToSpawnUnlocker, u.Key())
				}
			}

			if len(utxosToUnlock) > 0 {
				count, err := utxoRepo.UnlockUtxos(ctx, utxosToUnlock)
				if err != nil {
					utxosToSpawnUnlocker = append(utxosToSpawnUnlocker, utxosToUnlock...)
				}
				if count > 0 {
					ts.log(
						"unlocked %d utxo(s) for account %s (%s)",
						count, accountName, UtxoKeys(utxosToUnlock),
					)
				}
			}
			if len(utxosToSpawnUnlocker) > 0 {
				ts.spawnUtxoUnlocker(utxosToSpawnUnlocker)
			}
		}
	}
}

const maxUnlockerConsecutiveErrors = 12

func (ts *TransactionService) unlockerRetryDuration() time.Duration {
	retryDuration := 5 * time.Second
	if ts.utxoExpiryDuration > 0 && ts.utxoExpiryDuration < retryDuration {
		retryDuration = ts.utxoExpiryDuration
	}
	if retryDuration < 10*time.Millisecond {
		retryDuration = 10 * time.Millisecond
	}
	return retryDuration
}

// spawnUtxoUnlocker groups the locked utxos identified by the given keys by their
// locking timestamps, and then creates a goroutine for each group in order to unlock
// the utxos if they are still locked when their expiration time comes.
func (ts *TransactionService) spawnUtxoUnlocker(utxoKeys []domain.UtxoKey) {
	if len(utxoKeys) == 0 {
		return
	}
	ctx := context.Background()
	retryDuration := ts.unlockerRetryDuration()
	utxos, err := ts.repoManager.UtxoRepository().GetUtxosByKey(ctx, utxoKeys)
	if err != nil {
		keysCopy := append([]domain.UtxoKey(nil), utxoKeys...)
		ts.log("failed to fetch utxo(s) %s for unlocker, retrying: %s", UtxoKeys(keysCopy), err)
		go func() {
			t := time.NewTicker(retryDuration)
			defer t.Stop()
			for attempt := 1; attempt <= maxUnlockerConsecutiveErrors; attempt++ {
				<-t.C
				utxos, err := ts.repoManager.UtxoRepository().GetUtxosByKey(ctx, keysCopy)
				if err != nil {
					ts.log("retry %d/%d fetching utxo(s) %s for unlocker failed: %s",
						attempt, maxUnlockerConsecutiveErrors, UtxoKeys(keysCopy), err)
					continue
				}
				ts.spawnUnlockersForUtxos(utxos, retryDuration)
				return
			}
			ts.log("giving up spawning unlocker for utxo(s) %s after %d errors",
				UtxoKeys(keysCopy), maxUnlockerConsecutiveErrors)
		}()
		return
	}
	ts.spawnUnlockersForUtxos(utxos, retryDuration)
}

func (ts *TransactionService) spawnUnlockersForUtxos(utxos []*domain.Utxo, retryDuration time.Duration) {
	ctx := context.Background()

	type lockGroupKey struct {
		lockTimestamp   int64
		expiryTimestamp int64
	}
	utxosByLock := make(map[lockGroupKey][]domain.UtxoKey)
	for _, u := range utxos {
		if !u.IsLocked() {
			continue
		}
		gk := lockGroupKey{
			lockTimestamp:   u.LockTimestamp,
			expiryTimestamp: u.LockExpiryTimestamp,
		}
		utxosByLock[gk] = append(utxosByLock[gk], u.Key())
	}

	for gk, keys := range utxosByLock {
		var unlockTime time.Duration
		if gk.expiryTimestamp > 0 {
			unlockTime = time.Until(time.Unix(gk.expiryTimestamp, 0)) + time.Millisecond
		} else {
			unlockTime = ts.utxoExpiryDuration - time.Since(time.Unix(gk.lockTimestamp, 0))
		}
		if unlockTime <= 0 {
			unlockTime = time.Millisecond
		}
		t := time.NewTicker(unlockTime)
		go func(lockTimestamp int64, keys []domain.UtxoKey, t *time.Ticker, unlockTime, retryDuration time.Duration) {
			defer t.Stop()
			ts.log("spawning unlocker for utxo(s) %s", UtxoKeys(keys))
			ts.log(fmt.Sprintf(
				"utxo(s) will be eventually unlocked in ~%.0f seconds",
				math.Round(unlockTime.Seconds()/10)*10,
			))

			consecutiveErrors := 0
			partialRetries := 0
			for range t.C {
				utxos, err := ts.repoManager.UtxoRepository().GetUtxosByKey(ctx, keys)
				if err != nil {
					consecutiveErrors++
					ts.log("unlocker failed to fetch utxo(s) %s (%d/%d): %s",
						UtxoKeys(keys), consecutiveErrors, maxUnlockerConsecutiveErrors, err)
					if consecutiveErrors >= maxUnlockerConsecutiveErrors {
						return
					}
					t.Reset(retryDuration)
					continue
				}
				utxosToUnlock := make([]domain.UtxoKey, 0, len(utxos))
				spentUtxos := make([]domain.UtxoKey, 0, len(utxos))
				var nextWait time.Duration
				for _, u := range utxos {
					if u.IsSpent() {
						spentUtxos = append(spentUtxos, u.Key())
					} else if u.IsLocked() && u.LockTimestamp == lockTimestamp {
						if u.CanUnlock() {
							utxosToUnlock = append(utxosToUnlock, u.Key())
						} else {
							wait := time.Until(time.Unix(u.LockExpiryTimestamp, 0)) + time.Millisecond
							if wait < 10*time.Millisecond {
								wait = 10 * time.Millisecond
							}
							if nextWait == 0 || wait < nextWait {
								nextWait = wait
							}
						}
					}
				}

				if len(utxosToUnlock) > 0 {
					// In case of errors here, the ticker is reset to retry
					// unlocking the locked utxos as soon as possible.
					count, err := ts.repoManager.UtxoRepository().UnlockUtxos(
						ctx, utxosToUnlock,
					)
					if err != nil {
						consecutiveErrors++
						ts.log("unlocker failed to unlock utxo(s) %s (%d/%d): %s",
							UtxoKeys(utxosToUnlock), consecutiveErrors, maxUnlockerConsecutiveErrors, err)
						if consecutiveErrors >= maxUnlockerConsecutiveErrors {
							return
						}
						t.Reset(retryDuration)
						continue
					}
					consecutiveErrors = 0

					if count > 0 {
						ts.log("unlocked %d utxo(s) %s", count, UtxoKeys(utxosToUnlock))
					}
					if count < len(utxosToUnlock) {
						partialRetries++
						if partialRetries < maxUnlockerConsecutiveErrors {
							t.Reset(retryDuration)
							continue
						}
						ts.log("unlocker giving up on partial unlock for utxo(s) %s after %d attempts",
							UtxoKeys(utxosToUnlock), partialRetries)
					} else {
						partialRetries = 0
					}
				} else {
					consecutiveErrors = 0
				}
				if len(spentUtxos) > 0 {
					ts.log(
						"utxo(s) %s have been spent, skipping unlocking",
						UtxoKeys(spentUtxos),
					)
				}
				if nextWait > 0 {
					t.Reset(nextWait)
					continue
				}
				return
			}
		}(gk.lockTimestamp, keys, t, unlockTime, retryDuration)
	}
}

func (ts *TransactionService) getWallet(
	ctx context.Context,
) (*singlesig.Wallet, error) {
	w, err := ts.repoManager.WalletRepository().GetWallet(ctx)
	if err != nil {
		return nil, err
	}
	mnemonic, err := w.GetMnemonic()
	if err != nil {
		return nil, err
	}

	return singlesig.NewWalletFromMnemonic(singlesig.NewWalletFromMnemonicArgs{
		RootPath: w.RootPath,
		Mnemonic: mnemonic,
	})
}

func (ts *TransactionService) getAccount(
	ctx context.Context, accountName string,
) (*domain.Account, error) {
	w, err := ts.repoManager.WalletRepository().GetWallet(ctx)
	if err != nil {
		return nil, err
	}
	return w.GetAccount(accountName)
}

func (ts *TransactionService) getWalletInputs(
	ctx context.Context, ins Inputs, wantsLocked bool,
) ([]wallet.Input, error) {
	keys := make([]domain.UtxoKey, 0, len(ins))
	for _, in := range ins {
		keys = append(keys, in.toUtxoKey())
	}
	utxos, err := ts.repoManager.UtxoRepository().GetUtxosByKey(ctx, keys)
	if err != nil {
		return nil, err
	}

	w, _ := ts.repoManager.WalletRepository().GetWallet(ctx)
	inputs := make([]wallet.Input, 0, len(utxos))
	for _, u := range utxos {
		if wantsLocked && !u.IsLocked() {
			return nil, ErrForbiddenUnlockedInputs
		}

		account, _ := w.GetAccount(u.AccountName)
		script := hex.EncodeToString(u.Script)
		derivationPath := account.DerivationPathByScript[script]

		inputs = append(inputs, wallet.Input{
			TxID:            u.TxID,
			TxIndex:         u.VOut,
			Value:           u.Value,
			Asset:           u.Asset,
			Script:          u.Script,
			ValueBlinder:    u.ValueBlinder,
			AssetBlinder:    u.AssetBlinder,
			ValueCommitment: u.ValueCommitment,
			AssetCommitment: u.AssetCommitment,
			Nonce:           u.Nonce,
			RangeProof:      u.RangeProof,
			SurjectionProof: u.SurjectionProof,
			DerivationPath:  derivationPath,
		})
	}

	return inputs, nil
}

func (ts *TransactionService) findLockedInputs(
	ctx context.Context, tx string,
) (map[uint32]wallet.Input, error) {
	rawTx, _ := transaction.NewTxFromHex(tx)
	var keys = make([]domain.UtxoKey, 0)
	if rawTx != nil {
		keys, _ = utxoKeysFromRawTx(tx)
	} else {
		var err error
		keys, err = utxoKeysFromPartialTx(tx)
		if err != nil {
			return nil, fmt.Errorf("invalid partial transaction: %s", err)
		}
	}
	// An outpoint spent twice makes the transaction invalid, and the index
	// lookup below would find only its first input.
	seen := make(map[domain.UtxoKey]bool, len(keys))
	for _, key := range keys {
		if seen[key] {
			return nil, fmt.Errorf("transaction spends %s twice", key)
		}
		seen[key] = true
	}

	utxos, err := ts.repoManager.UtxoRepository().GetUtxosByKey(ctx, keys)
	if err != nil {
		return nil, err
	}
	if len(utxos) == 0 {
		return nil, fmt.Errorf("no wallet utxos found in given transaction")
	}

	w, _ := ts.repoManager.WalletRepository().GetWallet(ctx)

	inputs := make(map[uint32]wallet.Input)
	for _, u := range utxos {
		if !u.IsLocked() {
			return nil, fmt.Errorf(
				"cannot use unlocked utxos. The utxos used within 'external' " +
					"transactions must be coming from a coin selection so that they " +
					"can be locked to prevent double spending them",
			)

		}
		account, _ := w.GetAccount(u.AccountName)
		script := hex.EncodeToString(u.Script)
		inIndex := findUtxoIndexInTx(tx, u)
		inputs[inIndex] = wallet.Input{
			TxID:            u.TxID,
			TxIndex:         u.VOut,
			Value:           u.Value,
			Asset:           u.Asset,
			Script:          u.Script,
			ValueBlinder:    u.ValueBlinder,
			AssetBlinder:    u.AssetBlinder,
			ValueCommitment: u.ValueCommitment,
			AssetCommitment: u.AssetCommitment,
			Nonce:           u.Nonce,
			DerivationPath:  account.DerivationPathByScript[script],
		}
	}
	return inputs, nil
}

func (ts *TransactionService) getExternalInputs(
	ctx context.Context, walletIns []wallet.Input, txIns Inputs,
) ([]wallet.Input, error) {
	isExternalInput := func(in Input) bool {
		for _, walletIn := range walletIns {
			if walletIn.TxID == in.TxID && walletIn.TxIndex == in.VOut {
				return false
			}
		}
		return true
	}
	externalUtxos := make([]domain.Utxo, 0)
	for _, in := range txIns {
		if isExternalInput(in) {
			externalUtxos = append(externalUtxos, in.toUtxo())
		}
	}

	if len(externalUtxos) == 0 {
		return nil, nil
	}

	var (
		utxos []domain.Utxo
		err   error
	)
	if sc, ok := ts.bcScanner.(interface {
		GetUtxosContext(context.Context, []domain.Utxo) ([]domain.Utxo, error)
	}); ok {
		utxos, err = sc.GetUtxosContext(ctx, externalUtxos)
	} else {
		utxos, err = ts.bcScanner.GetUtxos(externalUtxos)
	}
	if err != nil {
		return nil, err
	}

	externalInputs := make([]wallet.Input, 0, len(utxos))
	for _, u := range utxos {
		externalInputs = append(externalInputs, wallet.Input{
			TxID:            u.TxID,
			TxIndex:         u.VOut,
			Value:           u.Value,
			Asset:           u.Asset,
			ValueCommitment: u.ValueCommitment,
			AssetCommitment: u.AssetCommitment,
			Script:          u.Script,
		})
	}
	return externalInputs, nil
}

func utxoKeysFromRawTx(txHex string) ([]domain.UtxoKey, error) {
	tx, err := transaction.NewTxFromHex(txHex)
	if err != nil {
		return nil, err
	}

	keys := make([]domain.UtxoKey, 0, len(tx.Inputs))
	for _, in := range tx.Inputs {
		keys = append(keys, domain.UtxoKey{
			TxID: elementsutil.TxIDFromBytes(in.Hash),
			VOut: in.Index,
		})
	}
	return keys, nil
}

func utxoKeysFromPartialTx(psetBase64 string) ([]domain.UtxoKey, error) {
	tx, err := psetv2.NewPsetFromBase64(psetBase64)
	if err != nil {
		return nil, err
	}

	keys := make([]domain.UtxoKey, 0, len(tx.Inputs))
	for _, in := range tx.Inputs {
		keys = append(keys, domain.UtxoKey{
			TxID: elementsutil.TxIDFromBytes(in.PreviousTxid),
			VOut: in.PreviousTxIndex,
		})
	}
	return keys, nil
}

func findUtxoIndexInTx(tx string, utxo *domain.Utxo) uint32 {
	rawTx, _ := transaction.NewTxFromHex(tx)
	if rawTx != nil {
		return findUtxoIndexInRawTx(tx, utxo)
	}

	return findUtxoIndexInPartialTx(tx, utxo)
}

func findUtxoIndexInRawTx(txHex string, utxo *domain.Utxo) uint32 {
	tx, _ := transaction.NewTxFromHex(txHex)

	for i, in := range tx.Inputs {
		key := domain.UtxoKey{
			TxID: elementsutil.TxIDFromBytes(in.Hash),
			VOut: in.Index,
		}
		if utxo.Key() == key {
			return uint32(i)
		}
	}
	return uint32(len(tx.Inputs) - 1)
}

func findUtxoIndexInPartialTx(psetBase64 string, utxo *domain.Utxo) uint32 {
	tx, _ := psetv2.NewPsetFromBase64(psetBase64)

	for i, in := range tx.Inputs {
		key := domain.UtxoKey{
			TxID: elementsutil.TxIDFromBytes(in.PreviousTxid),
			VOut: in.PreviousTxIndex,
		}
		if utxo.Key() == key {
			return uint32(i)
		}
	}
	return uint32(len(tx.Inputs) - 1)
}

func roundUpAmount(amount uint64) uint64 {
	roundedAmount := float64(amount)
	orderOfMagnitude := 0
	for roundedAmount > 10 {
		roundedAmount /= 10
		orderOfMagnitude++
	}
	roundedAmount = math.Ceil(roundedAmount)
	roundedAmount *= math.Pow10(orderOfMagnitude)
	return uint64(roundedAmount)
}

func getRemainingUtxos(utxos, selectedUtxos []*domain.Utxo) []*domain.Utxo {
	remainingUtxos := make([]*domain.Utxo, 0)
	for _, u := range utxos {
		isSelected := false
		for _, su := range selectedUtxos {
			if u.Key() == su.Key() {
				isSelected = true
				break
			}
		}
		if isSelected {
			continue
		}
		remainingUtxos = append(remainingUtxos, u)
	}
	return remainingUtxos
}
