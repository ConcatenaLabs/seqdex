package restricted

// Delivery against payment: a restricted asset A for another asset B in one
// transaction, judged by A's policy server before anyone signs (POST
// /v1/check) and broadcast by it once both have (POST /v1/cosign with
// "broadcast": true), so its co-sign never exists apart from a broadcast
// (openamp README, "Trades"). The seller of A signs its enclave inputs and an
// expiry after which the server refuses the trade; the buyer signs its own
// coins, SIGHASH_ALL. Nothing is valid until the last signature exists.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/bits"
	"strconv"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/vulpemventures/go-elements/elementsutil"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
)

// DvP lays out a trade. Outputs, in order: 0 the asset to the buyer's
// enclave; 1 the payment to the seller; the seller's change of A home to its
// enclave; the buyer's change of B; the fee payer's change; the fee.
type DvP struct {
	Asset         [32]byte // A, internal order
	Value         uint64
	AssetB        [32]byte // B, internal order
	Price         uint64   // B paid for Value
	SellerEnclave []byte   // A's change goes home here
	BuyerEnclave  []byte   // A is delivered here
	SellerRecv    []byte   // where B is paid
	SellerCoins   []Coin   // A, at the seller's enclave
	BuyerCoins    []Coin   // B
	BuyerChange   []byte
	FeeCoins      []Coin // the fee payer's, in FeeAsset
	FeeAsset      [32]byte
	Fee           uint64
	FeeChange     []byte
}

// SellerInputs are the indices of the seller's enclave inputs: the first.
func (d DvP) SellerInputs() []int {
	ins := make([]int, len(d.SellerCoins))
	for i := range ins {
		ins[i] = i
	}
	return ins
}

func sumOf(cs []Coin, asset [32]byte) (uint64, error) {
	var s uint64
	for _, c := range cs {
		if c.Asset != asset {
			return 0, fmt.Errorf("coin %s:%d is not the expected asset", c.Txid, c.Vout)
		}
		if c.Value == 0 {
			return 0, fmt.Errorf("coin %s:%d has zero value", c.Txid, c.Vout)
		}
		var err error
		if s, err = addUint64(s, c.Value); err != nil {
			return 0, fmt.Errorf("coin %s:%d sum: %w", c.Txid, c.Vout, err)
		}
	}
	return s, nil
}

// BuildDvP lays the trade out.
func BuildDvP(d DvP) (*Unsigned, error) {
	if d.FeeAsset == d.Asset {
		return nil, fmt.Errorf("the fee may not be paid in the restricted asset")
	}
	if d.AssetB == d.Asset {
		return nil, fmt.Errorf("the price may not be paid in the restricted asset")
	}
	if d.Value == 0 || d.Price == 0 || d.Fee == 0 {
		return nil, fmt.Errorf("trade value, price and fee must be positive")
	}
	if len(d.BuyerEnclave) == 0 || len(d.SellerRecv) == 0 {
		return nil, fmt.Errorf("buyer enclave and seller receive scripts are required")
	}
	a, err := sumOf(d.SellerCoins, d.Asset)
	if err != nil {
		return nil, err
	}
	b, err := sumOf(d.BuyerCoins, d.AssetB)
	if err != nil {
		return nil, err
	}
	f, err := sumOf(d.FeeCoins, d.FeeAsset)
	if err != nil {
		return nil, err
	}
	if a < d.Value || b < d.Price || f < d.Fee {
		return nil, fmt.Errorf("the coins hold %d A of %d, %d B of %d, %d of the fee %d", a, d.Value, b, d.Price, f, d.Fee)
	}
	coins := append(append(append([]Coin{}, d.SellerCoins...), d.BuyerCoins...), d.FeeCoins...)
	seen := make(map[string]bool, len(coins))
	for _, c := range coins {
		k := outpointKey(c.Txid, c.Vout)
		if seen[k] {
			return nil, fmt.Errorf("duplicate input coin %s", k)
		}
		seen[k] = true
	}
	outs := []Out{{d.Asset, d.Value, d.BuyerEnclave}, {d.AssetB, d.Price, d.SellerRecv}}
	if a > d.Value {
		if len(d.SellerEnclave) == 0 {
			return nil, fmt.Errorf("seller change requires seller enclave script")
		}
		outs = append(outs, Out{d.Asset, a - d.Value, d.SellerEnclave})
	}
	if b > d.Price {
		if len(d.BuyerChange) == 0 {
			return nil, fmt.Errorf("buyer change requires buyer change script")
		}
		outs = append(outs, Out{d.AssetB, b - d.Price, d.BuyerChange})
	}
	if f > d.Fee {
		if len(d.FeeChange) == 0 {
			return nil, fmt.Errorf("fee change requires fee change script")
		}
		outs = append(outs, Out{d.FeeAsset, f - d.Fee, d.FeeChange})
	}
	outs = append(outs, Out{d.FeeAsset, d.Fee, nil})
	u, err := Build(coins, outs, 0)
	if err != nil {
		return nil, err
	}
	for _, in := range u.Tx.Inputs {
		in.Sequence = Sequence
	}
	return u, nil
}

// Sequence is every input's sequence in a trade: final, so the trade signals
// no replacement (BIP125) and meets no relative lock (BIP68's disable flag is
// set). A trade moves both legs at once and depends on nothing outside
// itself, so a reorg that un-mines it returns it whole to the mempool and the
// next block mines it again. Were it replaceable, either side could cancel a
// trade the other already counted as done, by spending one of its own inputs
// elsewhere, and the other side's wallet would still count its coin as spent
// by the cancelled trade.
const Sequence uint32 = 0xffffffff

// TradeSide is what one side of a trade agreed to and holds: the whole of
// what it checks of the transaction before it signs anything of it.
type TradeSide struct {
	// Offered are the coins it puts in, wallet or enclave.
	Offered []Coin
	// WalletOwns are every outpoint its wallet would sign (a wallet signs
	// every input it owns).
	WalletOwns map[string]bool
	// Ours are the scripts it controls: its enclave and the scripts it named
	// for this trade. What the trade pays to them comes back to it.
	Ours [][]byte
	// Gives is the most it gives of each asset, its share of the fee
	// included.
	Gives map[[32]byte]uint64
	// Gets is what it is paid, each by an output of its own.
	Gets []Out
	// FeeFloor, when set, is the least fee it accepts in a fee asset; an
	// error refuses the asset.
	FeeFloor func(asset [32]byte) (uint64, error)
	// AssetInputScript, when set for an asset (e.g. the restricted asset),
	// requires EVERY input spending that asset to sit at that exact script
	// (the seller's enclave), excluding any covenant input (CLTV or non-CLTV)
	// holding that asset even when its witness is not yet populated.
	AssetInputScript map[[32]byte][]byte
	// ReturnScripts, when non-nil, binds which scripts of ours may credit
	// back[asset] (delivery or change) for each asset. When populated, an
	// output of asset A credits back[A] only if its script is listed under
	// ReturnScripts[A], preventing unrestricted wallet change from being
	// routed into an enclave script (or restricted outputs into a wallet
	// script). Ours still governs unoffered-input rejection across all scripts.
	ReturnScripts map[[32]byte][][]byte
	// DisallowCounterpartyAssetUnlessFee, when an asset key is true, rejects
	// any non-offered input carrying that asset UNLESS that asset is the
	// transaction's actual fee output asset (for example, a buying maker's
	// quote asset when the counterparty pays the trade fee in another asset).
	DisallowCounterpartyAssetUnlessFee map[[32]byte]bool
	// RequireStandardCounterpartyScripts, when true, requires every non-offered
	// input not governed by AssetInputScript to use a standard native-segwit
	// wallet script (P2WPKH or P2TR), rejecting P2WSH, P2SH, bare scripts, and
	// unknown witness versions even before counterparty witnesses exist.
	RequireStandardCounterpartyScripts bool
}

// CheckTrade is what each side checks of a trade before it signs, from the
// transaction itself:
//
//   - version is 2, the lock time is 0, and every input's sequence is final
//     (Sequence == 0xffffffff), which independently disables CLTV (BIP65),
//     BIP68 relative locks, and BIP125 replacement: no time-gated keyless
//     refund (gated order, swap HTLC, fee pot) or replaceable input can share
//     the trade;
//   - no input carries an issuance, peg-in, scriptSig, or pre-populated
//     witness, and no outpoint is spent twice;
//   - every input that is ours, by the wallet or by a script of ours, is one
//     we offered, and every coin we offered is spent with matching asset,
//     value, and script;
//   - every output is explicit, positive, and carries no blinding nonce or
//     confidential proofs; each of Gets is paid by its own output, at a
//     script of ours;
//   - per asset, what comes back to us plus what we agreed to give covers
//     what we put in plus what we are owed: an output counts once;
//   - one asset pays the fee, at least FeeFloor of it.
func CheckTrade(u *Unsigned, s TradeSide) error {
	if u == nil || u.Tx == nil {
		return fmt.Errorf("the trade is empty")
	}
	if u.Tx.Version != 2 {
		return fmt.Errorf("the trade has version %d, not 2", u.Tx.Version)
	}
	if u.Tx.Locktime != 0 {
		return fmt.Errorf("the trade has lock time %d, not 0", u.Tx.Locktime)
	}
	if len(u.Tx.Inputs) == 0 || len(u.Tx.Outputs) == 0 {
		return fmt.Errorf("the trade has %d inputs and %d outputs", len(u.Tx.Inputs), len(u.Tx.Outputs))
	}
	if len(u.Coins) != len(u.Tx.Inputs) {
		return fmt.Errorf("the trade names %d coins for %d inputs", len(u.Coins), len(u.Tx.Inputs))
	}
	isOurs := func(spk []byte) bool {
		for _, o := range s.Ours {
			if len(o) > 0 && bytes.Equal(o, spk) {
				return true
			}
		}
		for _, list := range s.ReturnScripts {
			for _, o := range list {
				if len(o) > 0 && bytes.Equal(o, spk) {
					return true
				}
			}
		}
		return false
	}
	isReturnFor := func(asset [32]byte, spk []byte) bool {
		if s.ReturnScripts == nil {
			return isOurs(spk)
		}
		for _, o := range s.ReturnScripts[asset] {
			if len(o) > 0 && bytes.Equal(o, spk) {
				return true
			}
		}
		return false
	}
	offered := map[string]Coin{}
	offeredSet := map[string]bool{}
	in := map[[32]byte]uint64{}
	for _, c := range s.Offered {
		k := outpointKey(c.Txid, c.Vout)
		if _, dup := offered[k]; dup {
			return fmt.Errorf("duplicate offered coin %s", k)
		}
		if c.Value == 0 {
			return fmt.Errorf("offered coin %s has zero value", k)
		}
		offered[k] = c
		offeredSet[k] = true
		var err error
		if in[c.Asset], err = addUint64(in[c.Asset], c.Value); err != nil {
			return fmt.Errorf("offered input sum for %s: %w", Display(c.Asset), err)
		}
	}
	seenInputs := make(map[string]bool, len(u.Tx.Inputs))
	for i, ti := range u.Tx.Inputs {
		if ti.Sequence != Sequence {
			if ti.Sequence&(1<<31) == 0 {
				return fmt.Errorf("input %d has sequence %#x, which can meet a relative lock", i, ti.Sequence)
			}
			if ti.Sequence < 0xfffffffe {
				return fmt.Errorf("input %d has sequence %#x, which signals replacement", i, ti.Sequence)
			}
			return fmt.Errorf("input %d has sequence %#x, which is not final", i, ti.Sequence)
		}
		if ti.Issuance != nil || len(ti.IssuanceRangeProof) > 0 || len(ti.InflationRangeProof) > 0 {
			return fmt.Errorf("input %d carries an issuance", i)
		}
		if ti.IsPegin || len(ti.PeginWitness) > 0 {
			return fmt.Errorf("input %d is a peg-in", i)
		}
		if len(ti.Script) > 0 {
			return fmt.Errorf("input %d carries a non-empty scriptSig", i)
		}
		if len(ti.Witness) > 0 {
			return fmt.Errorf("input %d carries a pre-populated witness", i)
		}
		h, err := chainhash.NewHash(ti.Hash)
		if err != nil {
			return err
		}
		k := outpointKey(h.String(), ti.Index)
		if seenInputs[k] {
			return fmt.Errorf("the trade spends %s more than once", k)
		}
		seenInputs[k] = true
		if outpointKey(u.Coins[i].Txid, u.Coins[i].Vout) != k {
			return fmt.Errorf("input %d spends %s, and its coin is named %s:%d", i, k, u.Coins[i].Txid, u.Coins[i].Vout)
		}
		if u.Coins[i].Value == 0 {
			return fmt.Errorf("input %d (%s) has zero value", i, k)
		}
		if wantSPK, restricted := s.AssetInputScript[u.Coins[i].Asset]; restricted {
			if !bytes.Equal(u.Coins[i].Script, wantSPK) {
				return fmt.Errorf("input %d (%s) of %s is not at the expected enclave script", i, k, Display(u.Coins[i].Asset))
			}
		} else if _, isOff := offered[k]; !isOff && s.RequireStandardCounterpartyScripts && !isStandardWalletScript(u.Coins[i].Script) {
			return fmt.Errorf("input %d (%s) script %x is not a standard wallet script", i, k, u.Coins[i].Script)
		}
		if oc, ok := offered[k]; ok {
			if u.Coins[i].Asset != oc.Asset || u.Coins[i].Value != oc.Value || !bytes.Equal(u.Coins[i].Script, oc.Script) {
				return fmt.Errorf("input %d (%s) does not match offered coin", i, k)
			}
			delete(offered, k)
			continue
		}
		if s.WalletOwns[k] {
			return fmt.Errorf("the trade spends %s, a coin of ours not offered", k)
		}
		if isOurs(u.Coins[i].Script) {
			return fmt.Errorf("the trade spends %s at a script of ours, not offered", k)
		}
	}
	if len(offered) != 0 {
		return fmt.Errorf("the trade leaves out coins we offered")
	}
	back := map[[32]byte]uint64{}
	fee := map[[32]byte]uint64{}
	used := make([]bool, len(u.Tx.Outputs))
	values := make([]uint64, len(u.Tx.Outputs))
	assets := make([][32]byte, len(u.Tx.Outputs))
	for i, o := range u.Tx.Outputs {
		v, ok := explicitValue(o.Value)
		if !ok || len(o.Asset) != 33 || o.Asset[0] != 1 {
			return fmt.Errorf("the trade carries a confidential output")
		}
		if len(o.Nonce) > 1 || (len(o.Nonce) == 1 && o.Nonce[0] != 0x00) {
			return fmt.Errorf("output %d carries a blinding nonce", i)
		}
		if len(o.RangeProof) > 0 || len(o.SurjectionProof) > 0 {
			return fmt.Errorf("output %d carries confidential proofs", i)
		}
		if v == 0 {
			return fmt.Errorf("output %d has zero value", i)
		}
		copy(assets[i][:], o.Asset[1:])
		values[i] = v
		switch {
		case len(o.Script) == 0:
			var err error
			if fee[assets[i]], err = addUint64(fee[assets[i]], v); err != nil {
				return fmt.Errorf("fee output sum for %s: %w", Display(assets[i]), err)
			}
		case isReturnFor(assets[i], o.Script):
			var err error
			if back[assets[i]], err = addUint64(back[assets[i]], v); err != nil {
				return fmt.Errorf("output sum for %s: %w", Display(assets[i]), err)
			}
		}
	}
	owed := map[[32]byte]uint64{}
	for _, g := range s.Gets {
		if !isReturnFor(g.Asset, g.Script) {
			return fmt.Errorf("we are to be paid %s at %x, a script not allowed for that asset", Display(g.Asset), g.Script)
		}
		found := false
		for i, o := range u.Tx.Outputs {
			if !used[i] && bytes.Equal(o.Script, g.Script) && assets[i] == g.Asset && values[i] >= g.Value {
				used[i], found = true, true
				break
			}
		}
		if !found {
			return fmt.Errorf("the trade does not pay %d of %s to %x", g.Value, Display(g.Asset), g.Script)
		}
		var err error
		if owed[g.Asset], err = addUint64(owed[g.Asset], g.Value); err != nil {
			return fmt.Errorf("owed sum for %s: %w", Display(g.Asset), err)
		}
	}
	seen := map[[32]byte]bool{}
	for a := range in {
		seen[a] = true
	}
	for a := range owed {
		seen[a] = true
	}
	for a := range seen {
		lhsLo, lhsHi := bits.Add64(back[a], s.Gives[a], 0)
		rhsLo, rhsHi := bits.Add64(in[a], owed[a], 0)
		if lhsHi < rhsHi || (lhsHi == rhsHi && lhsLo < rhsLo) {
			if in[a] > back[a] {
				return fmt.Errorf("the trade takes %d of %s from us, more than the %d agreed", in[a]+owed[a]-back[a], Display(a), s.Gives[a])
			}
			return fmt.Errorf("the trade pays us %d of %s, less than the %d owed", back[a]-in[a], Display(a), owed[a])
		}
	}
	if len(fee) != 1 {
		return fmt.Errorf("the trade pays its fee in %d assets, not one", len(fee))
	}
	// Restrict the transaction strictly to the trade's own assets (offered,
	// given, owed, and the single fee asset) so no unrelated-asset covenant
	// input or output can piggyback on the trade.
	allowedAssets := make(map[[32]byte]bool, len(in)+len(s.Gives)+len(owed)+len(fee))
	for a := range in {
		allowedAssets[a] = true
	}
	for a := range s.Gives {
		allowedAssets[a] = true
	}
	for a := range owed {
		allowedAssets[a] = true
	}
	for a := range fee {
		allowedAssets[a] = true
	}
	for i, c := range u.Coins {
		if !allowedAssets[c.Asset] {
			return fmt.Errorf("input %d carries unexpected asset %s outside the trade", i, Display(c.Asset))
		}
		if s.DisallowCounterpartyAssetUnlessFee[c.Asset] && fee[c.Asset] == 0 {
			k := outpointKey(c.Txid, c.Vout)
			if !offeredSet[k] {
				return fmt.Errorf("input %d (%s) carries disallowed counterparty asset %s", i, k, Display(c.Asset))
			}
		}
	}
	for i, a := range assets {
		if !allowedAssets[a] {
			return fmt.Errorf("output %d carries unexpected asset %s outside the trade", i, Display(a))
		}
	}
	if s.FeeFloor != nil {
		for a, v := range fee {
			min, err := s.FeeFloor(a)
			if err != nil {
				return fmt.Errorf("the fee in %s: %v", Display(a), err)
			}
			if v < min {
				return fmt.Errorf("the trade pays a fee of %d %s, below our floor of %d", v, Display(a), min)
			}
		}
	}
	return nil
}

// OfferedInputs are the indices of the inputs spending the coins offered.
func OfferedInputs(u *Unsigned, offered []Coin) []int {
	set := map[string]bool{}
	for _, c := range offered {
		set[outpointKey(c.Txid, c.Vout)] = true
	}
	var ins []int
	for i, c := range u.Coins {
		if set[outpointKey(c.Txid, c.Vout)] {
			ins = append(ins, i)
		}
	}
	return ins
}

func isStandardWalletScript(spk []byte) bool {
	return (len(spk) == 22 && spk[0] == 0x00 && spk[1] == 0x14) ||
		(len(spk) == 34 && spk[0] == 0x51 && spk[1] == 0x20)
}

// CheckStandardWalletWitness verifies the structure and sighash flags of a
// counterparty payment input's witness: P2WPKH [DER sig + SIGHASH_ALL, 33-byte
// compressed pubkey] or P2TR single-item key-path Schnorr signature
// (64-byte SIGHASH_DEFAULT or 65-byte SIGHASH_ALL). Every Taproot/Simplicity
// covenant spends via a script-path witness (>= 2 items) under a NUMS internal
// key, so refusing script-path witnesses excludes all covenant spends.
func CheckStandardWalletWitness(spk []byte, witness [][]byte) error {
	switch {
	case len(spk) == 22 && spk[0] == 0x00 && spk[1] == 0x14:
		// P2WPKH: <DER sig + SIGHASH_ALL (0x01)> <33-byte compressed pubkey>
		if len(witness) != 2 || len(witness[0]) < 9 || len(witness[0]) > 73 || len(witness[1]) != 33 {
			return fmt.Errorf("P2WPKH payment input has non-standard witness (%d items)", len(witness))
		}
		if witness[0][len(witness[0])-1] != byte(txscript.SigHashAll) {
			return fmt.Errorf("P2WPKH payment input must use SIGHASH_ALL (0x01), got %#x", witness[0][len(witness[0])-1])
		}
		if witness[1][0] != 0x02 && witness[1][0] != 0x03 {
			return fmt.Errorf("P2WPKH payment input pubkey is not compressed")
		}
		return nil
	case len(spk) == 34 && spk[0] == 0x51 && spk[1] == 0x20:
		// P2TR key-path only: 64-byte SIGHASH_DEFAULT or 65-byte SIGHASH_ALL (0x01).
		if len(witness) != 1 {
			return fmt.Errorf("P2TR payment input must use a key-path witness, got %d items", len(witness))
		}
		sig := witness[0]
		if len(sig) == 64 {
			return nil
		}
		if len(sig) == 65 && sig[64] == byte(txscript.SigHashAll) {
			return nil
		}
		return fmt.Errorf("P2TR payment input must use 64-byte SIGHASH_DEFAULT or 65-byte SIGHASH_ALL signature")
	default:
		return fmt.Errorf("payment input script %x is not a standard P2WPKH or P2TR wallet script", spk)
	}
}

// VerifyStandardWalletWitness cryptographically verifies that witness is a
// valid standard wallet signature (P2WPKH ECDSA SIGHASH_ALL or P2TR key-path
// BIP340 Schnorr SIGHASH_DEFAULT/SIGHASH_ALL) committing to u's Elements
// sighash for inputIdx. Because permissionless covenants (covenant.Order,
// SimOrder, SimPool, gated orders, HTLCs, fee pots) lock funds under an
// unspendable NUMS internal key, no attacker can forge a valid key-path
// Schnorr signature for a covenant UTXO.
func VerifyStandardWalletWitness(u *Unsigned, inputIdx int, witness [][]byte, genesis [32]byte) error {
	if u == nil || u.Tx == nil {
		return fmt.Errorf("empty transaction")
	}
	if inputIdx < 0 || inputIdx >= len(u.Tx.Inputs) || inputIdx >= len(u.Coins) {
		return fmt.Errorf("input index %d out of range", inputIdx)
	}
	spk := u.Coins[inputIdx].Script
	if err := CheckStandardWalletWitness(spk, witness); err != nil {
		return err
	}
	switch {
	case len(spk) == 22 && spk[0] == 0x00 && spk[1] == 0x14:
		sigRaw, pubRaw := witness[0], witness[1]
		pub, err := btcec.ParsePubKey(pubRaw)
		if err != nil {
			return fmt.Errorf("P2WPKH input %d invalid pubkey: %w", inputIdx, err)
		}
		if !bytes.Equal(btcutil.Hash160(pubRaw), spk[2:22]) {
			return fmt.Errorf("P2WPKH input %d pubkey hash does not match scriptPubKey", inputIdx)
		}
		sig, err := ecdsa.ParseDERSignature(sigRaw[:len(sigRaw)-1])
		if err != nil {
			return fmt.Errorf("P2WPKH input %d invalid DER signature: %w", inputIdx, err)
		}
		scriptCode := make([]byte, 25)
		scriptCode[0], scriptCode[1], scriptCode[2] = 0x76, 0xa9, 0x14
		copy(scriptCode[3:23], spk[2:22])
		scriptCode[23], scriptCode[24] = 0x88, 0xac
		valBytes, err := elementsutil.ValueToBytes(u.Coins[inputIdx].Value)
		if err != nil {
			return fmt.Errorf("P2WPKH input %d value encoding: %w", inputIdx, err)
		}
		digest := u.Tx.HashForWitnessV0(inputIdx, scriptCode, valBytes, txscript.SigHashAll)
		if !sig.Verify(digest[:], pub) {
			return fmt.Errorf("P2WPKH input %d ECDSA signature verification failed", inputIdx)
		}
		return nil
	case len(spk) == 34 && spk[0] == 0x51 && spk[1] == 0x20:
		sigRaw := witness[0]
		hashType := txscript.SigHashDefault
		sigBytes := sigRaw
		if len(sigRaw) == 65 {
			hashType = txscript.SigHashAll
			sigBytes = sigRaw[:64]
		}
		pub, err := schnorr.ParsePubKey(spk[2:34])
		if err != nil {
			return fmt.Errorf("P2TR input %d invalid x-only pubkey: %w", inputIdx, err)
		}
		sig, err := schnorr.ParseSignature(sigBytes)
		if err != nil {
			return fmt.Errorf("P2TR input %d invalid Schnorr signature: %w", inputIdx, err)
		}
		scripts := make([][]byte, len(u.Coins))
		assets := make([][]byte, len(u.Coins))
		values := make([][]byte, len(u.Coins))
		for k, c := range u.Coins {
			sc := c.spent()
			scripts[k], assets[k], values[k] = sc.Script, sc.Asset, sc.Value
		}
		g := chainhash.Hash(genesis)
		digest := u.Tx.HashForWitnessV1(inputIdx, scripts, assets, values, hashType, &g, nil, nil)
		if !sig.Verify(digest[:], pub) {
			return fmt.Errorf("P2TR input %d key-path Schnorr signature verification failed", inputIdx)
		}
		return nil
	default:
		return fmt.Errorf("input %d script %x is not a standard P2WPKH or P2TR wallet script", inputIdx, spk)
	}
}

// DvPPopLocktime is a consensus non-final UNIX timestamp (year 2038) used on
// DvP proof-of-ownership transactions so they can never be mined.
const DvPPopLocktime uint32 = 0x7fffffff

// BuildDvPPopTx deterministically constructs an unmineable proof-of-ownership
// transaction binding coins (in exact input order) to dvpTxid (display hex).
// It uses Version=2, Locktime=0x7fffffff, Sequence=0xfffffffe on every input
// (consensus non-final), and a single unspendable OP_RETURN output carrying
// "seqdex-dvp-pop-v1" and the 32-byte dvpTxid with zero fee.
func BuildDvPPopTx(coins []Coin, dvpTxid string) (*Unsigned, error) {
	if len(coins) == 0 {
		return nil, fmt.Errorf("dvp pop tx requires at least one coin")
	}
	txidBytes, err := hex.DecodeString(dvpTxid)
	if err != nil || len(txidBytes) != 32 {
		return nil, fmt.Errorf("dvp pop tx: invalid dvp txid %q", dvpTxid)
	}
	const tag = "seqdex-dvp-pop-v1"
	script := make([]byte, 0, 1+1+len(tag)+1+32)
	script = append(script, 0x6a, byte(len(tag)))
	script = append(script, tag...)
	script = append(script, 32)
	script = append(script, txidBytes...)
	outs := []Out{{Asset: coins[0].Asset, Value: coins[0].Value, Script: script}}
	return Build(coins, outs, DvPPopLocktime)
}

// SignStandardWalletInput creates a valid Elements P2WPKH ECDSA (SIGHASH_ALL)
// or P2TR key-path BIP340 Schnorr witness for inputIdx using key. For P2TR, key
// is the tweaked output private key whose x-only pubkey sits in spk[2:34].
func SignStandardWalletInput(u *Unsigned, inputIdx int, key *btcec.PrivateKey, genesis [32]byte, hashType txscript.SigHashType) ([][]byte, error) {
	if u == nil || u.Tx == nil || inputIdx < 0 || inputIdx >= len(u.Coins) {
		return nil, fmt.Errorf("invalid input index %d", inputIdx)
	}
	spk := u.Coins[inputIdx].Script
	switch {
	case len(spk) == 22 && spk[0] == 0x00 && spk[1] == 0x14:
		if hashType == txscript.SigHashDefault {
			hashType = txscript.SigHashAll
		}
		scriptCode := make([]byte, 25)
		scriptCode[0], scriptCode[1], scriptCode[2] = 0x76, 0xa9, 0x14
		copy(scriptCode[3:23], spk[2:22])
		scriptCode[23], scriptCode[24] = 0x88, 0xac
		valBytes, err := elementsutil.ValueToBytes(u.Coins[inputIdx].Value)
		if err != nil {
			return nil, err
		}
		digest := u.Tx.HashForWitnessV0(inputIdx, scriptCode, valBytes, hashType)
		sig := ecdsa.Sign(clonePrivKey(key), digest[:])
		sigBytes := append(sig.Serialize(), byte(hashType))
		return [][]byte{sigBytes, key.PubKey().SerializeCompressed()}, nil
	case len(spk) == 34 && spk[0] == 0x51 && spk[1] == 0x20:
		scripts := make([][]byte, len(u.Coins))
		assets := make([][]byte, len(u.Coins))
		values := make([][]byte, len(u.Coins))
		for k, c := range u.Coins {
			sc := c.spent()
			scripts[k], assets[k], values[k] = sc.Script, sc.Asset, sc.Value
		}
		g := chainhash.Hash(genesis)
		digest := u.Tx.HashForWitnessV1(inputIdx, scripts, assets, values, hashType, &g, nil, nil)
		sig, err := schnorr.Sign(clonePrivKey(key), digest[:])
		if err != nil {
			return nil, err
		}
		sigBytes := sig.Serialize()
		if hashType != txscript.SigHashDefault {
			sigBytes = append(sigBytes, byte(hashType))
		}
		return [][]byte{sigBytes}, nil
	default:
		return nil, fmt.Errorf("script %x is not P2WPKH or P2TR", spk)
	}
}

// OutpointKey returns the canonical lowercase "txid:vout" key for an outpoint.
func OutpointKey(txid string, vout uint32) string {
	return outpointKey(txid, vout)
}

func outpointKey(txid string, vout uint32) string {
	return strings.ToLower(txid) + ":" + strconv.Itoa(int(vout))
}

func explicitValue(v []byte) (uint64, bool) {
	if len(v) != 9 || v[0] != 1 {
		return 0, false
	}
	return binary.BigEndian.Uint64(v[1:]), true
}

// ExpirySig is the seller's BIP340 signature over
// tagged_hash("openamp-dvp-v1", txid || expires_at), txid the 32 bytes of the
// display id and expires_at 8 bytes big-endian: the server refuses the trade
// from expires_at on.
func ExpirySig(p *Party, txid string, expiresAt int64) (string, error) {
	b, err := hex.DecodeString(txid)
	if err != nil || len(b) != 32 {
		return "", fmt.Errorf("txid %q", txid)
	}
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], uint64(expiresAt))
	msg := chainhash.TaggedHash([]byte("openamp-dvp-v1"), b, t[:])
	sig, err := schnorr.Sign(clonePrivKey(p.Key), msg[:])
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sig.Serialize()), nil
}

// SellerSigs signs the seller's enclave inputs (the transfer leaf, SIGHASH_DEFAULT)
// and the trade's expiry.
func (p *Party) SellerSigs(u *Unsigned, ins []int, expiresAt int64) (map[string]string, string, error) {
	_, policyX, issuerX, err := p.Enclave()
	if err != nil {
		return nil, "", err
	}
	genesis, err := p.gen()
	if err != nil {
		return nil, "", err
	}
	enc, err := covenant.EnclaveTree(XOnly(p.Key), policyX, issuerX)
	if err != nil {
		return nil, "", err
	}
	tl := enc.Leaves["transfer"]
	sigs := map[string]string{}
	for _, i := range ins {
		s, err := Sign(p.Key, u.Sighash(i, tl.Script, genesis))
		if err != nil {
			return nil, "", err
		}
		sigs[strconv.Itoa(i)] = hex.EncodeToString(s)
	}
	es, err := ExpirySig(p, u.Txid(), expiresAt)
	return sigs, es, err
}

// BroadcastDvP asks A's policy server to complete the seller's inputs and
// broadcast the trade; every other input must already be signed.
func (p *Policy) BroadcastDvP(u *Unsigned, asset, sellerAID string, ins []int, userSigs map[string]string, expiresAt int64, expirySig string) (string, error) {
	raw, err := u.Hex()
	if err != nil {
		return "", err
	}
	r, err := p.Cosign(CosignRequest{Tx: raw, Asset: asset, SenderAID: sellerAID, Inputs: ins, Broadcast: true,
		UserSigs: userSigs, ExpiresAt: expiresAt, ExpirySig: expirySig})
	if err != nil {
		return "", err
	}
	if r.Txid == "" {
		return "", fmt.Errorf("the policy server broadcast nothing")
	}
	return r.Txid, nil
}

// CheckDvPWithServer runs every rule on the trade, signing nothing.
func (p *Policy) CheckDvPWithServer(u *Unsigned, asset, sellerAID string, ins []int) error {
	raw, err := u.Hex()
	if err != nil {
		return err
	}
	return p.Check(CosignRequest{Tx: raw, Asset: asset, SenderAID: sellerAID, Inputs: ins})
}
