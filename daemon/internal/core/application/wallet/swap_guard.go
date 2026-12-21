package wallet

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"math/bits"
	"sort"
	"strings"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/vulpemventures/go-elements/confidential"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/psetv2"
	"github.com/vulpemventures/go-elements/slip77"
	"github.com/vulpemventures/go-elements/transaction"
	secp256k1 "github.com/vulpemventures/go-secp256k1-zkp"
)

// What CompleteSwap checks before the wallet signs anything for the maker.
//
// The taker writes the swap request's transaction, and the wallet signs inputs
// it finds there. So before signing (#191):
//   - no input of the request is a coin of this wallet, in any account, and no
//     outpoint is spent twice;
//   - the wallet is told exactly which inputs to sign: the coins this swap
//     selected, and no other;
//   - once signed, every other input is as it was, and each maker input
//     carries SIGHASH_ALL partial signatures over an unchanged transaction,
//     and no final scriptSig or witness: the taker finalizes the swap.
//
// And the coins the wallet selected are not taken on trust (#190): each leg's
// coins are of the leg's asset and total exactly the amount asked plus the
// change the wallet reported; per asset, the maker's coins hold exactly what
// its own change outputs, the network fee it pays, and the amount it gives
// take; the maker is paid amount_p at its own receive script; and the PSET the
// wallet builds, blinds and signs holds exactly those inputs and outputs.
//
// Building and blinding the PSET change nothing else of the transaction: its
// version and locktime, and each input's outpoint, sequence, prevout, issuance
// and peg-in, stay as they were. Blinding leaves explicit outputs explicit
// (the network fee among them), and the commitments it writes on the maker's
// own outputs are checked to commit to the asset and amount those outputs
// show in the clear, which is all the checks above read.

// ownCoinLookupTimeout bounds the wallet's answer to "are any of these coins
// ours?". When one is, the wallet first waits for that account's scanner to
// reach a consistent point; a taker naming our coin must not stall a maker
// that serves lifts one at a time. No answer in time refuses the swap.
var ownCoinLookupTimeout = 30 * time.Second

const (
	roleReceive = "receive"
	roleChange  = "change"
	roleFee     = "fee"
)

// outpoint is a coin's txid (display hex, lower case) and output index.
type outpoint struct {
	txid string
	vout uint32
}

func (o outpoint) GetTxid() string  { return o.txid }
func (o outpoint) GetIndex() uint32 { return o.vout }
func (o outpoint) String() string   { return fmt.Sprintf("%s:%d", o.txid, o.vout) }

// The ports.Utxo the recovery lookup takes: it reads the outpoint only.
func (o outpoint) GetAsset() string                     { return "" }
func (o outpoint) GetValue() uint64                     { return 0 }
func (o outpoint) GetScript() string                    { return "" }
func (o outpoint) GetAssetBlinder() string              { return "" }
func (o outpoint) GetValueBlinder() string              { return "" }
func (o outpoint) GetConfirmedStatus() ports.UtxoStatus { return nil }
func (o outpoint) GetSpentStatus() ports.UtxoStatus     { return nil }
func (o outpoint) GetRedeemScript() string              { return "" }

// prevoutOf is the coin an input declares it spends, or nil when it declares
// none. psetv2's GetUtxo dereferences a missing non-witness utxo and indexes
// it unchecked, so a request input without a prevout would panic the maker.
func prevoutOf(in psetv2.Input) *transaction.TxOutput {
	if in.WitnessUtxo != nil {
		return in.GetUtxo()
	}
	if in.NonWitnessUtxo == nil ||
		int64(in.PreviousTxIndex) >= int64(len(in.NonWitnessUtxo.Outputs)) ||
		in.NonWitnessUtxo.Outputs[in.PreviousTxIndex] == nil {
		return nil
	}
	return in.GetUtxo()
}

func psetInputOutpoint(in psetv2.Input) outpoint {
	return outpoint{elementsutil.TxIDFromBytes(in.PreviousTxid), in.PreviousTxIndex}
}

func coinOutpoint(u ports.UtxoKey) outpoint {
	return outpoint{strings.ToLower(u.GetTxid()), u.GetIndex()}
}

func isTxid(txid string) bool {
	if len(txid) != 64 {
		return false
	}
	_, err := hex.DecodeString(txid)
	return err == nil
}

// requestInputs lists the coins the swap request spends, in order. A request
// spending no coin, or one coin twice, is refused.
func requestInputs(ptx *psetv2.Pset) ([]outpoint, error) {
	if len(ptx.Inputs) == 0 {
		return nil, fmt.Errorf("swap request spends no coin")
	}
	seen := make(map[outpoint]int, len(ptx.Inputs))
	ops := make([]outpoint, 0, len(ptx.Inputs))
	for i, in := range ptx.Inputs {
		if len(in.PreviousTxid) != 32 {
			return nil, fmt.Errorf("swap request input %d has a malformed txid", i)
		}
		if prevoutOf(in) == nil {
			return nil, fmt.Errorf("swap request input %d declares no prevout", i)
		}
		op := psetInputOutpoint(in)
		if j, ok := seen[op]; ok {
			return nil, fmt.Errorf(
				"swap request spends %s twice (inputs %d and %d)", op, j, i,
			)
		}
		seen[op] = i
		ops = append(ops, op)
	}
	return ops, nil
}

// checkRevealedInputs refuses revealed (unblinded) inputs that do not name an
// input of the request, or name one twice: the wallet's blinder would take
// them for the maker's own coins, or read one coin twice.
func checkRevealedInputs(revealed []ports.UnblindedInput, numRequestInputs int) error {
	seen := make(map[uint32]bool, len(revealed))
	for _, in := range revealed {
		if in == nil {
			return fmt.Errorf("swap request reveals an empty input")
		}
		i := in.GetIndex()
		if int64(i) >= int64(numRequestInputs) {
			return fmt.Errorf(
				"swap request reveals input %d, but spends only %d coin(s)",
				i, numRequestInputs,
			)
		}
		if seen[i] {
			return fmt.Errorf("swap request reveals input %d twice", i)
		}
		seen[i] = true
	}
	return nil
}

// refuseOwnCoins refuses a swap request that spends a coin of this wallet, in
// any account. A coin the maker selected for an earlier swap stays locked, and
// the wallet signs locked coins of its own: a taker naming one in its request
// would be paid it for nothing. An answer the wallet cannot give refuses the
// swap too.
func (s *Service) refuseOwnCoins(ctx context.Context, coins []outpoint) error {
	r, ok := s.wallet.(ports.WalletRecovery)
	if !ok {
		return fmt.Errorf(
			"cannot tell whether the swap request spends a coin of this wallet: " +
				"the wallet does not look coins up",
		)
	}
	keys := make([]ports.Utxo, 0, len(coins))
	for _, c := range coins {
		keys = append(keys, c)
	}
	ctx, cancel := context.WithTimeout(ctx, ownCoinLookupTimeout)
	defer cancel()
	owned, err := r.GetUtxos(ctx, keys)
	if err != nil {
		return fmt.Errorf(
			"cannot tell whether the swap request spends a coin of this wallet: %w", err,
		)
	}
	for _, u := range owned {
		if u == nil {
			continue
		}
		return fmt.Errorf(
			"swap request spends %s, a coin of this wallet: refusing to sign",
			coinOutpoint(u),
		)
	}
	return nil
}

// checkLeg checks one coin selection of the wallet before anything is built
// from it: at least one coin, each a well-formed coin of the leg's asset,
// none already taken (by the request or the other leg), and together exactly
// the target plus the change the wallet reported, without overflow.
func checkLeg(
	leg string, coins []ports.Utxo, asset string, target, change uint64,
	taken map[outpoint]string,
) error {
	if target == 0 {
		return fmt.Errorf("%s leg: nothing to select", leg)
	}
	if len(coins) == 0 {
		return fmt.Errorf(
			"%s leg: the wallet selected no coin for %d of %s", leg, target, asset,
		)
	}
	var sum uint64
	for _, u := range coins {
		if u == nil {
			return fmt.Errorf("%s leg: the wallet selected an empty coin", leg)
		}
		op := coinOutpoint(u)
		if !isTxid(op.txid) {
			return fmt.Errorf("%s leg: the wallet selected a coin with txid %q", leg, u.GetTxid())
		}
		if who, ok := taken[op]; ok {
			return fmt.Errorf("%s leg: the wallet selected %s, already %s", leg, op, who)
		}
		taken[op] = "selected for the " + leg + " leg"
		if !strings.EqualFold(u.GetAsset(), asset) {
			return fmt.Errorf(
				"%s leg: the wallet selected %s of asset %q, not %s",
				leg, op, u.GetAsset(), asset,
			)
		}
		var carry uint64
		sum, carry = bits.Add64(sum, u.GetValue(), 0)
		if carry != 0 {
			return fmt.Errorf("%s leg: the selected coins' total overflows", leg)
		}
	}
	want, carry := bits.Add64(target, change, 0)
	if carry != 0 {
		return fmt.Errorf(
			"%s leg: target %d plus change %d overflows", leg, target, change,
		)
	}
	if sum != want {
		return fmt.Errorf(
			"%s leg: the selected coins total %d of %s, not the %d asked plus %d change",
			leg, sum, asset, target, change,
		)
	}
	return nil
}

// checkMakerBalance is the maker's own account of the swap, from what it built:
// exactly one output pays it receive of receiveAsset at receiveScript (the
// taker funds it); and per asset, its coins hold exactly what its change
// outputs and the network fee it pays take, plus give of giveAsset for the
// taker. Nothing of the maker's coins is left for any other output.
func checkMakerBalance(
	coins []ports.Utxo, outs []ports.TxOutput, roles []string,
	giveAsset string, give uint64,
	receiveAsset string, receive uint64, receiveScript string,
) error {
	if len(outs) != len(roles) {
		return fmt.Errorf("maker outputs: %d outputs for %d roles", len(outs), len(roles))
	}
	add := func(m map[string]uint64, asset string, v uint64) error {
		asset = strings.ToLower(asset)
		sum, carry := bits.Add64(m[asset], v, 0)
		if carry != 0 {
			return fmt.Errorf("maker outputs: the total of %s overflows", asset)
		}
		m[asset] = sum
		return nil
	}
	in := make(map[string]uint64)
	for _, u := range coins {
		if err := add(in, u.GetAsset(), u.GetValue()); err != nil {
			return err
		}
	}
	out := make(map[string]uint64)
	receives := 0
	for i, o := range outs {
		switch roles[i] {
		case roleReceive:
			receives++
			if !strings.EqualFold(o.GetAsset(), receiveAsset) ||
				o.GetAmount() != receive || receive == 0 ||
				!strings.EqualFold(o.GetScript(), receiveScript) || receiveScript == "" {
				return fmt.Errorf(
					"maker receive output pays %d of %s to %s, not %d of %s to %s",
					o.GetAmount(), o.GetAsset(), o.GetScript(),
					receive, receiveAsset, receiveScript,
				)
			}
		case roleChange, roleFee:
			if o.GetAmount() == 0 {
				return fmt.Errorf("maker %s output %d pays nothing", roles[i], i)
			}
			if (roles[i] == roleFee) != (o.GetScript() == "") {
				return fmt.Errorf("maker %s output %d has script %q", roles[i], i, o.GetScript())
			}
			if err := add(out, o.GetAsset(), o.GetAmount()); err != nil {
				return err
			}
		default:
			return fmt.Errorf("maker output %d has no role", i)
		}
	}
	if receives != 1 {
		return fmt.Errorf("the maker is paid by %d outputs, not one", receives)
	}
	if err := add(out, giveAsset, give); err != nil {
		return err
	}
	assets := make([]string, 0, len(in)+len(out))
	for a := range in {
		assets = append(assets, a)
	}
	for a := range out {
		if _, ok := in[a]; !ok {
			assets = append(assets, a)
		}
	}
	sort.Strings(assets)
	for _, a := range assets {
		if in[a] != out[a] {
			return fmt.Errorf(
				"maker coins hold %d of %s, but its change, the fee it pays and the "+
					"amount it gives take %d",
				in[a], a, out[a],
			)
		}
	}
	return nil
}

// checkUpdatedPset checks the PSET the wallet built on the request: the
// transaction's version and locktime as the request has them; the request's
// inputs and outputs first and unchanged, field for field; then exactly the
// maker's coins (each declared as the wallet selected it, unsigned, with no
// issuance or peg-in) and exactly the maker's outputs, in order and not yet
// blinded. It answers the parsed PSET and its maker inputs' indexes.
func checkUpdatedPset(
	updated string, request *psetv2.Pset, coins []ports.Utxo, outs []ports.TxOutput,
) (*psetv2.Pset, map[int]bool, error) {
	p, err := psetv2.NewPsetFromBase64(updated)
	if err != nil {
		return nil, nil, fmt.Errorf("parse the pset the wallet built: %w", err)
	}
	if err := checkTxGlobals("the wallet", request, p); err != nil {
		return nil, nil, err
	}
	nIn, nOut := len(request.Inputs), len(request.Outputs)
	if len(p.Inputs) != nIn+len(coins) {
		return nil, nil, fmt.Errorf(
			"the wallet built %d inputs, not the request's %d plus %d coin(s) selected",
			len(p.Inputs), nIn, len(coins),
		)
	}
	for i := 0; i < nIn; i++ {
		what := inputChange(request.Inputs[i], p.Inputs[i])
		if what == "" && !sameSignatures(request.Inputs[i], p.Inputs[i]) {
			what = "signatures"
		}
		if what != "" {
			return nil, nil, fmt.Errorf("the wallet changed input %d of the request (%s)", i, what)
		}
	}
	selected := make(map[outpoint]ports.Utxo, len(coins))
	for _, u := range coins {
		selected[coinOutpoint(u)] = u
	}
	makerInputs := make(map[int]bool, len(coins))
	for i := nIn; i < len(p.Inputs); i++ {
		in := p.Inputs[i]
		op := psetInputOutpoint(in)
		u, ok := selected[op]
		if !ok {
			return nil, nil, fmt.Errorf("the wallet added input %d (%s), not a coin it selected", i, op)
		}
		delete(selected, op)
		if err := checkDeclaredCoin(in, u); err != nil {
			return nil, nil, fmt.Errorf("input %d (%s): %w", i, op, err)
		}
		if !sameSignatures(in, psetv2.Input{}) {
			return nil, nil, fmt.Errorf("the wallet built maker input %d already signed", i)
		}
		if !sameIssuance(in, psetv2.Input{}) || !samePegin(in, psetv2.Input{}) {
			return nil, nil, fmt.Errorf(
				"the wallet built maker input %d with an issuance or a peg-in", i,
			)
		}
		makerInputs[i] = true
	}
	if len(p.Outputs) != nOut+len(outs) {
		return nil, nil, fmt.Errorf(
			"the wallet built %d outputs, not the request's %d plus the maker's %d",
			len(p.Outputs), nOut, len(outs),
		)
	}
	for i := 0; i < nOut; i++ {
		if !sameClearOutput(p.Outputs[i], request.Outputs[i]) ||
			!sameBlinding(p.Outputs[i], request.Outputs[i]) {
			return nil, nil, fmt.Errorf("the wallet changed output %d of the request", i)
		}
	}
	for j, o := range outs {
		po := p.Outputs[nOut+j]
		if !strings.EqualFold(hex.EncodeToString(po.Script), o.GetScript()) ||
			po.Value != o.GetAmount() ||
			!strings.EqualFold(elementsutil.TxIDFromBytes(po.Asset), o.GetAsset()) ||
			!strings.EqualFold(hex.EncodeToString(po.BlindingPubkey), o.GetBlindingKey()) {
			return nil, nil, fmt.Errorf(
				"the wallet wrote maker output %d as %d of %s to %x, not %d of %s to %s",
				nOut+j, po.Value, elementsutil.TxIDFromBytes(po.Asset), po.Script,
				o.GetAmount(), o.GetAsset(), o.GetScript(),
			)
		}
		// Commitments are blinding's to write, and are checked there. An
		// explicit swap is never blinded: what the wallet wrote here would be
		// signed unread.
		if isBlinded(po) {
			return nil, nil, fmt.Errorf(
				"the wallet wrote maker output %d with commitments before blinding", nOut+j,
			)
		}
	}
	return p, makerInputs, nil
}

// checkTxGlobals refuses a step (building or blinding the PSET) that changed
// the transaction beyond adding the maker's inputs and outputs: its version,
// its locktime (the fallback the PSET gives, and the one the transaction
// takes, which the inputs' required locktimes can raise), and which of its
// inputs and outputs may still be added.
func checkTxGlobals(step string, before, after *psetv2.Pset) error {
	a, b := before.Global, after.Global
	if a.TxVersion != b.TxVersion {
		return fmt.Errorf(
			"%s changed the transaction version from %d to %d", step, a.TxVersion, b.TxVersion,
		)
	}
	if (a.FallbackLocktime == nil) != (b.FallbackLocktime == nil) ||
		(a.FallbackLocktime != nil && *a.FallbackLocktime != *b.FallbackLocktime) {
		return fmt.Errorf("%s changed the transaction's fallback locktime", step)
	}
	if before.Locktime() != after.Locktime() {
		return fmt.Errorf(
			"%s changed the transaction locktime from %d to %d",
			step, before.Locktime(), after.Locktime(),
		)
	}
	if (a.TxModifiable == nil) != (b.TxModifiable == nil) ||
		a.TxModifiable.Uint8() != b.TxModifiable.Uint8() {
		return fmt.Errorf(
			"%s changed which inputs and outputs the transaction lets be added", step,
		)
	}
	return nil
}

// inputChange names the first part of a PSET input, besides its signatures,
// that differs between a and b, or answers "" when none does: the coin it
// spends and the prevout it declares for it, its sequence and required
// locktimes, the explicit value and asset it reveals, its issuance and peg-in,
// and the scripts it is to be signed with.
func inputChange(a, b psetv2.Input) string {
	switch {
	case !bytes.Equal(a.PreviousTxid, b.PreviousTxid) || a.PreviousTxIndex != b.PreviousTxIndex:
		return "outpoint"
	case a.Sequence != b.Sequence:
		return "sequence"
	case a.RequiredTimeLocktime != b.RequiredTimeLocktime ||
		a.RequiredHeightLocktime != b.RequiredHeightLocktime:
		return "required locktime"
	case !sameTxOutput(a.WitnessUtxo, b.WitnessUtxo) ||
		!sameElementsTx(a.NonWitnessUtxo, b.NonWitnessUtxo) ||
		!bytes.Equal(a.UtxoRangeProof, b.UtxoRangeProof):
		return "prevout"
	case a.ExplicitValue != b.ExplicitValue || !bytes.Equal(a.ValueProof, b.ValueProof) ||
		!bytes.Equal(a.ExplicitAsset, b.ExplicitAsset) || !bytes.Equal(a.AssetProof, b.AssetProof):
		return "explicit value or asset"
	case !sameIssuance(a, b):
		return "issuance"
	case !samePegin(a, b):
		return "peg-in"
	case !bytes.Equal(a.RedeemScript, b.RedeemScript) ||
		!bytes.Equal(a.WitnessScript, b.WitnessScript):
		return "redeem or witness script"
	}
	return ""
}

func sameIssuance(a, b psetv2.Input) bool {
	return a.IssuanceValue == b.IssuanceValue &&
		bytes.Equal(a.IssuanceValueCommitment, b.IssuanceValueCommitment) &&
		bytes.Equal(a.IssuanceValueRangeproof, b.IssuanceValueRangeproof) &&
		bytes.Equal(a.IssuanceBlindValueProof, b.IssuanceBlindValueProof) &&
		a.IssuanceInflationKeys == b.IssuanceInflationKeys &&
		bytes.Equal(a.IssuanceInflationKeysCommitment, b.IssuanceInflationKeysCommitment) &&
		bytes.Equal(a.IssuanceInflationKeysRangeproof, b.IssuanceInflationKeysRangeproof) &&
		bytes.Equal(a.IssuanceBlindInflationKeysProof, b.IssuanceBlindInflationKeysProof) &&
		bytes.Equal(a.IssuanceBlindingNonce, b.IssuanceBlindingNonce) &&
		bytes.Equal(a.IssuanceAssetEntropy, b.IssuanceAssetEntropy) &&
		(a.BlindedIssuance == nil) == (b.BlindedIssuance == nil) &&
		(a.BlindedIssuance == nil || *a.BlindedIssuance == *b.BlindedIssuance)
}

func samePegin(a, b psetv2.Input) bool {
	if a.PeginValue != b.PeginValue ||
		!bytes.Equal(a.PeginTxoutProof, b.PeginTxoutProof) ||
		!bytes.Equal(a.PeginGenesisHash, b.PeginGenesisHash) ||
		!bytes.Equal(a.PeginClaimScript, b.PeginClaimScript) ||
		!sameMsgTx(a.PeginTx, b.PeginTx) ||
		len(a.PeginWitness) != len(b.PeginWitness) {
		return false
	}
	for i := range a.PeginWitness {
		if !bytes.Equal(a.PeginWitness[i], b.PeginWitness[i]) {
			return false
		}
	}
	return true
}

// sameTxOutput: the same witness utxo, as the PSET holds it (asset, value,
// nonce and script). Its range proof is the input's UtxoRangeProof, compared
// on its own: psetv2's GetUtxo writes that proof into the prevout it answers,
// in place, so a PSET read by GetUtxo and the same PSET parsed afresh differ
// there and nowhere the PSET says.
func sameTxOutput(a, b *transaction.TxOutput) bool {
	if a == nil || b == nil {
		return a == b
	}
	return bytes.Equal(a.Asset, b.Asset) && bytes.Equal(a.Value, b.Value) &&
		bytes.Equal(a.Nonce, b.Nonce) && bytes.Equal(a.Script, b.Script)
}

// sameElementsTx: the same non-witness utxo, by txid, which commits to all of
// it but the witnesses (GetUtxo rewrites the spent output's range proof).
func sameElementsTx(a, b *transaction.Transaction) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.TxHash() == b.TxHash()
}

func sameMsgTx(a, b *wire.MsgTx) bool {
	if a == nil || b == nil {
		return a == b
	}
	var x, y bytes.Buffer
	return a.Serialize(&x) == nil && b.Serialize(&y) == nil && bytes.Equal(x.Bytes(), y.Bytes())
}

// sameClearOutput: the same script, blinding key, and asset and amount as
// the PSET carries them in the clear.
func sameClearOutput(a, b psetv2.Output) bool {
	return bytes.Equal(a.Script, b.Script) && a.Value == b.Value &&
		bytes.Equal(a.Asset, b.Asset) && bytes.Equal(a.BlindingPubkey, b.BlindingPubkey)
}

// sameBlinding: the same commitments, the same proofs that go with them, and
// the same nonce for the owner to unblind the output with.
func sameBlinding(a, b psetv2.Output) bool {
	return bytes.Equal(a.ValueCommitment, b.ValueCommitment) &&
		bytes.Equal(a.AssetCommitment, b.AssetCommitment) &&
		bytes.Equal(a.ValueRangeproof, b.ValueRangeproof) &&
		bytes.Equal(a.AssetSurjectionProof, b.AssetSurjectionProof) &&
		bytes.Equal(a.EcdhPubkey, b.EcdhPubkey) &&
		bytes.Equal(a.BlindValueProof, b.BlindValueProof) &&
		bytes.Equal(a.BlindAssetProof, b.BlindAssetProof)
}

// isBlinded: the output carries any commitment, proof or nonce of blinding.
func isBlinded(o psetv2.Output) bool {
	return !sameBlinding(o, psetv2.Output{})
}

// checkDeclaredCoin checks a maker input declares the coin the wallet selected:
// its script, and its asset and value when the PSET carries them in the clear.
func checkDeclaredCoin(in psetv2.Input, u ports.Utxo) error {
	prevout := prevoutOf(in)
	if prevout == nil {
		return fmt.Errorf("no prevout")
	}
	if !strings.EqualFold(hex.EncodeToString(prevout.Script), u.GetScript()) {
		return fmt.Errorf("declares script %x, the coin's is %s", prevout.Script, u.GetScript())
	}
	// Both forms hold the asset id's bytes in internal (reversed) order: the
	// explicit prevout behind its 0x01 prefix, ExplicitAsset as is.
	value, asset := in.ExplicitValue, in.ExplicitAsset
	hasValue := value != 0 || len(in.ValueProof) > 0
	if !prevout.IsConfidential() {
		v, err := elementsutil.ValueFromBytes(prevout.Value)
		if err != nil || len(prevout.Asset) != 33 {
			return fmt.Errorf("malformed explicit prevout")
		}
		value, asset, hasValue = v, prevout.Asset[1:], true
	}
	if hasValue && value != u.GetValue() {
		return fmt.Errorf("declares %d, the coin holds %d", value, u.GetValue())
	}
	if len(asset) > 0 && !strings.EqualFold(elementsutil.TxIDFromBytes(asset), u.GetAsset()) {
		return fmt.Errorf(
			"declares asset %s, the coin's is %s", elementsutil.TxIDFromBytes(asset), u.GetAsset(),
		)
	}
	return nil
}

// checkBlindedPset checks blinding only added commitments and proofs: the same
// transaction version and locktime; the same inputs, field for field; the
// same outputs (script, value, asset, blinding key) in order; an output
// blinded before left as it was, and one without a blinding key (the network
// fee) left explicit. Each of the last makerOuts outputs, the maker's, that
// has a blinding key must now be blinded, and its commitments must commit to
// the asset and amount it shows in the clear: by the blind proofs the PSET
// carries for them, which need no key; and, when unblindingKey finds the
// maker's private key for it, by unblinding it and recomputing both.
func checkBlindedPset(
	before *psetv2.Pset, blinded string, makerOuts int,
	unblindingKey func(script, blindingPubkey []byte) []byte,
) (*psetv2.Pset, error) {
	p, err := psetv2.NewPsetFromBase64(blinded)
	if err != nil {
		return nil, fmt.Errorf("parse the pset the wallet blinded: %w", err)
	}
	if len(p.Inputs) != len(before.Inputs) || len(p.Outputs) != len(before.Outputs) {
		return nil, fmt.Errorf("blinding changed the number of inputs or outputs")
	}
	if err := checkTxGlobals("blinding", before, p); err != nil {
		return nil, err
	}
	for i := range p.Inputs {
		what := inputChange(before.Inputs[i], p.Inputs[i])
		if what == "" && !sameSignatures(before.Inputs[i], p.Inputs[i]) {
			what = "signatures"
		}
		if what != "" {
			return nil, fmt.Errorf("blinding changed input %d (%s)", i, what)
		}
	}
	firstMaker := len(p.Outputs) - makerOuts
	for i := range p.Outputs {
		a, b := p.Outputs[i], before.Outputs[i]
		if !sameClearOutput(a, b) {
			return nil, fmt.Errorf("blinding changed output %d", i)
		}
		switch {
		case isBlinded(b):
			// Blinded already (by the taker): not blinding's to rewrite.
			if !sameBlinding(a, b) {
				return nil, fmt.Errorf("blinding changed the commitments of output %d", i)
			}
		case len(b.BlindingPubkey) == 0:
			// Explicit, as the network fee is: it stays as it is.
			if isBlinded(a) {
				return nil, fmt.Errorf("blinding blinded output %d, which has no blinding key", i)
			}
		case i >= firstMaker:
			err := checkMakerCommitments(a, unblindingKey(a.Script, a.BlindingPubkey))
			if err != nil {
				return nil, fmt.Errorf("blinded maker output %d: %w", i, err)
			}
		}
	}
	return p, nil
}

// checkMakerCommitments checks a maker output blinding wrote commits to the
// asset and amount it shows in the clear. The clear fields are what the
// maker's checks read, the commitments are what the transaction carries:
//   - the blind asset proof shows the asset commitment blinds the asset;
//   - the blind value proof shows the value commitment holds exactly the
//     amount, of that asset;
//   - the range proof verifies;
//   - and with the maker's blinding key, the output unblinds to that asset
//     and amount, with blinders that remake both commitments: the maker can
//     read, and so spend, what it is paid.
func checkMakerCommitments(o psetv2.Output, blindingKey []byte) error {
	if !o.IsFullyBlinded() {
		return fmt.Errorf("not blinded")
	}
	if len(o.Asset) != 32 || len(o.AssetCommitment) != 33 || len(o.ValueCommitment) != 33 {
		return fmt.Errorf("malformed asset or commitments")
	}
	asset := elementsutil.TxIDFromBytes(o.Asset)
	if !confidential.VerifyBlindAssetProof(o.Asset, o.AssetCommitment, o.BlindAssetProof) {
		return fmt.Errorf("its asset commitment is not to %s", asset)
	}
	if !exactValueProof(o.Value, o.ValueCommitment, o.AssetCommitment, o.BlindValueProof) {
		return fmt.Errorf("its value commitment is not to %d of %s", o.Value, asset)
	}
	if !confidential.VerifyRangeProof(
		o.ValueCommitment, o.AssetCommitment, o.Script, o.ValueRangeproof,
	) {
		return fmt.Errorf("its range proof does not verify")
	}
	if blindingKey == nil {
		return nil
	}
	r, err := confidential.UnblindOutputWithKey(&transaction.TxOutput{
		Asset: o.AssetCommitment, Value: o.ValueCommitment, Nonce: o.EcdhPubkey,
		Script: o.Script, RangeProof: o.ValueRangeproof,
	}, blindingKey)
	if err != nil {
		return fmt.Errorf("the maker's blinding key does not unblind it: %w", err)
	}
	if r.Value != o.Value || !bytes.Equal(r.Asset, o.Asset) {
		return fmt.Errorf(
			"it unblinds to %d of %s, not %d of %s",
			r.Value, elementsutil.TxIDFromBytes(r.Asset), o.Value, asset,
		)
	}
	ac, err := confidential.AssetCommitment(r.Asset, r.AssetBlindingFactor)
	if err != nil || !bytes.Equal(ac, o.AssetCommitment) {
		return fmt.Errorf("its asset commitment is not the one its blinders make")
	}
	vc, err := confidential.ValueCommitment(r.Value, ac, r.ValueBlindingFactor)
	if err != nil || !bytes.Equal(vc, o.ValueCommitment) {
		return fmt.Errorf("its value commitment is not the one its blinders make")
	}
	return nil
}

// exactValueProof reports whether proof, a blind value proof, shows that
// valueCommitment holds exactly value of the asset assetCommitment blinds.
// go-elements verifies the proof and its lower bound only; an exact proof's
// range is that one value, as Elements requires of it.
func exactValueProof(value uint64, valueCommitment, assetCommitment, proof []byte) bool {
	if !confidential.VerifyBlindValueProof(value, valueCommitment, assetCommitment, proof) {
		return false
	}
	ctx, err := secp256k1.ContextCreate(secp256k1.ContextBoth)
	if err != nil {
		return false
	}
	defer secp256k1.ContextDestroy(ctx)
	_, _, minValue, maxValue, err := secp256k1.RangeProofInfo(ctx, proof)
	return err == nil && minValue == value && maxValue == value
}

// masterBlindingKeys are the SLIP-77 master blinding keys of the wallet's
// accounts, from which it derives the blinding keys of its own outputs. None
// when the wallet does not say: the maker's outputs are then checked by their
// blind proofs alone.
func (s *Service) masterBlindingKeys(ctx context.Context) []*slip77.Slip77 {
	info, err := s.wallet.Wallet().Info(ctx)
	if err != nil || info == nil {
		return nil
	}
	seen := make(map[string]bool)
	keys := make([]*slip77.Slip77, 0)
	for _, a := range info.GetAccounts() {
		if a == nil || seen[a.GetMasterBlindingKey()] {
			continue
		}
		seen[a.GetMasterBlindingKey()] = true
		buf, err := hex.DecodeString(a.GetMasterBlindingKey())
		if err != nil || len(buf) == 0 {
			continue
		}
		if k, err := slip77.FromMasterKey(buf); err == nil {
			keys = append(keys, k)
		}
	}
	return keys
}

// unblindingKey is the private blinding key of an output of the maker's: the
// key an account of the wallet derives for its script, when that is the key
// the output is blinded to. Nil when no account's is.
func unblindingKey(masters []*slip77.Slip77, script, blindingPubkey []byte) []byte {
	for _, m := range masters {
		priv, pub, err := m.DeriveKey(script)
		if err == nil && priv != nil && pub != nil &&
			bytes.Equal(pub.SerializeCompressed(), blindingPubkey) {
			return priv.Serialize()
		}
	}
	return nil
}

// checkSignedPset checks the wallet signed what it was asked to and nothing
// else: the transaction and its inputs are unchanged; each maker input carries
// partial signatures, all SIGHASH_ALL (committing to every input and output),
// and is not finalized; and every other input carries exactly the signatures
// it had before.
//
// SignPset only adds partial signatures, and CompleteSwap hands the PSET back
// unfinalized: the taker finalizes it. A final scriptSig or witness on a maker
// input is what would be broadcast in place of the partial signatures checked
// here, with whatever sighash its signatures carry, so a maker input that
// comes back with one is refused, whatever it holds.
func checkSignedPset(before *psetv2.Pset, signed string, makerInputs map[int]bool) error {
	p, err := psetv2.NewPsetFromBase64(signed)
	if err != nil {
		return fmt.Errorf("parse the pset the wallet signed: %w", err)
	}
	beforeTx, err := before.UnsignedTx()
	if err != nil {
		return fmt.Errorf("read the pset to sign: %w", err)
	}
	afterTx, err := p.UnsignedTx()
	if err != nil {
		return fmt.Errorf("read the pset the wallet signed: %w", err)
	}
	if len(p.Inputs) != len(before.Inputs) || len(p.Outputs) != len(before.Outputs) ||
		beforeTx.TxHash() != afterTx.TxHash() {
		return fmt.Errorf("signing changed the transaction")
	}
	for i, in := range p.Inputs {
		if what := inputChange(before.Inputs[i], in); what != "" {
			return fmt.Errorf("signing changed input %d (%s)", i, what)
		}
		if makerInputs[i] {
			if len(in.FinalScriptSig) > 0 || len(in.FinalScriptWitness) > 0 {
				return fmt.Errorf(
					"the wallet finalized maker input %d: the swap goes back unfinalized, "+
						"for the taker to finalize", i,
				)
			}
			if len(in.PartialSigs) == 0 {
				return fmt.Errorf("the wallet did not sign maker input %d", i)
			}
			if in.SigHashType != txscript.SigHashAll {
				return fmt.Errorf(
					"the wallet signed maker input %d with sighash %#x, not SIGHASH_ALL",
					i, uint32(in.SigHashType),
				)
			}
			for _, sig := range in.PartialSigs {
				n := len(sig.Signature)
				if n == 0 || txscript.SigHashType(sig.Signature[n-1]) != txscript.SigHashAll {
					return fmt.Errorf("maker input %d carries a signature not SIGHASH_ALL", i)
				}
			}
			continue
		}
		b := before.Inputs[i]
		if !sameSignatures(b, in) {
			return fmt.Errorf(
				"the wallet signed input %d (%s), not a coin this swap selected",
				i, psetInputOutpoint(in),
			)
		}
	}
	return nil
}

func sameSignatures(a, b psetv2.Input) bool {
	if a.SigHashType != b.SigHashType || len(a.PartialSigs) != len(b.PartialSigs) ||
		!bytes.Equal(a.FinalScriptSig, b.FinalScriptSig) ||
		!bytes.Equal(a.FinalScriptWitness, b.FinalScriptWitness) {
		return false
	}
	for i := range a.PartialSigs {
		if !bytes.Equal(a.PartialSigs[i].PubKey, b.PartialSigs[i].PubKey) ||
			!bytes.Equal(a.PartialSigs[i].Signature, b.PartialSigs[i].Signature) {
			return false
		}
	}
	return true
}

// feeRefund is the change output's amount once the fee estimated for the final
// transaction replaces the over-estimate reserved for it: the difference goes
// back to the change, or, if the fee came out higher, comes out of it. A fee
// that takes the whole change leaves 0, and the caller drops the change
// output; one that would take more than the change is refused.
func feeRefund(changeAmount, reserved, fee uint64) (uint64, error) {
	if fee <= reserved {
		sum, carry := bits.Add64(changeAmount, reserved-fee, 0)
		if carry != 0 {
			return 0, fmt.Errorf("fee change overflows")
		}
		return sum, nil
	}
	short := fee - reserved
	if short > changeAmount {
		return 0, fmt.Errorf(
			"the fee estimated for the final transaction (%d) exceeds the %d reserved "+
				"by more than the change (%d)",
			fee, reserved, changeAmount,
		)
	}
	return changeAmount - short, nil
}

func coinKeys(coins []ports.Utxo) []ports.UtxoKey {
	keys := make([]ports.UtxoKey, 0, len(coins))
	for _, u := range coins {
		keys = append(keys, coinOutpoint(u))
	}
	return keys
}
