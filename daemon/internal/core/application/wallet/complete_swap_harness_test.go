package wallet

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/internal/core/domain"
	"github.com/aejkcs50/seqdex/daemon/internal/core/ports"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/txscript"
	"github.com/vulpemventures/go-elements/address"
	"github.com/vulpemventures/go-elements/confidential"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/psetv2"
	"github.com/vulpemventures/go-elements/transaction"
	secp256k1 "github.com/vulpemventures/go-secp256k1-zkp"
)

// A wallet daemon for CompleteSwap, scripted per test: coin selections are
// queued, the PSET is really built and blinded (go-elements psetv2 and its
// blinder, as the wallet does) from the wallet's coin table, and the signer
// can be honest, sign every coin of the wallet it finds (as a wallet that
// ignores inputs_to_sign would), or misbehave.

const (
	tNative = "5ac9f65c0efcc4775e0baec4ec03abdde22473cd3cf33c0419ca290e0751b225"
	tUSD    = "f3d1ec678811398cd2ae277cbe3849c6f6dbd72c74bc542f7c4b11ff0e820958"
	tGold   = "9d1a4e2a5b7c3f8e6d0b1c2a3f4e5d6c7b8a9f0e1d2c3b4a5f6e7d8c9b0a1f2e"

	tMarket      = "market-usd"
	tOtherMarket = "market-gold"
	tMBK         = "4cc1f2bba4a1bc1f2e1ab6a9b9e7c2d1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5"
)

type fakeCoin struct {
	txid, asset, script, account string
	vout                         uint32
	value                        uint64
	assetBlinder, valueBlinder   string
}

func (c fakeCoin) GetTxid() string                      { return c.txid }
func (c fakeCoin) GetIndex() uint32                     { return c.vout }
func (c fakeCoin) GetAsset() string                     { return c.asset }
func (c fakeCoin) GetValue() uint64                     { return c.value }
func (c fakeCoin) GetScript() string                    { return c.script }
func (c fakeCoin) GetAssetBlinder() string              { return c.assetBlinder }
func (c fakeCoin) GetValueBlinder() string              { return c.valueBlinder }
func (c fakeCoin) GetConfirmedStatus() ports.UtxoStatus { return nil }
func (c fakeCoin) GetSpentStatus() ports.UtxoStatus     { return nil }
func (c fakeCoin) GetRedeemScript() string              { return "" }

func (c fakeCoin) op() outpoint { return outpoint{c.txid, c.vout} }

// scriptFor is a P2WPKH-shaped script unique to the label.
func scriptFor(label string) string {
	h := sha256.Sum256([]byte(label))
	return "0014" + hex.EncodeToString(h[:20])
}

func txidFor(label string) string {
	h := sha256.Sum256([]byte("txid:" + label))
	return hex.EncodeToString(h[:])
}

func newCoin(label, account, asset string, value uint64) fakeCoin {
	return fakeCoin{
		txid: txidFor(label), vout: 1, asset: asset, value: value,
		script: scriptFor(label), account: account,
	}
}

type selected struct {
	coins  []ports.Utxo
	change uint64
}

type selectCall struct {
	account, asset string
	amount         uint64
}

type swapWallet struct {
	ports.WalletService

	mu sync.Mutex
	// Every coin of the wallet, in any account: the recovery lookup answers
	// from it, and the blanket signer signs any of them it finds.
	coins map[outpoint]fakeCoin
	// Coins the lookup does not report (a wallet that has not seen them yet).
	hidden map[outpoint]bool
	// Override for UpdatePset's prevout of a coin (what the wallet's DB says).
	declared  map[outpoint]fakeCoin
	lookupErr error
	// stall makes the lookup wait for its context to end.
	stall bool

	selections  []selected
	selectCalls []selectCall
	fee         uint64
	// fees, when set, are the successive fee estimates, w.fee once spent.
	fees      []uint64
	addrN     int
	confAddrs bool

	tamperUpdated func(p *psetv2.Pset)
	blindCalls    int
	tamperBlinded func(p *psetv2.Pset)

	// "honest" signs the named inputs; "blanket" every coin of the wallet.
	signMode      string
	sighash       txscript.SigHashType
	tamperSigned  func(p *psetv2.Pset)
	signCalls     int
	inputsToSign  []ports.UtxoKey
	makerScripts  map[string]bool
	makerAccounts map[string]bool
}

func newSwapWallet(coins ...fakeCoin) *swapWallet {
	w := &swapWallet{
		coins: map[outpoint]fakeCoin{}, hidden: map[outpoint]bool{},
		declared: map[outpoint]fakeCoin{}, fee: 500, signMode: "honest",
		sighash: txscript.SigHashAll, makerScripts: map[string]bool{},
		makerAccounts: map[string]bool{},
	}
	for _, c := range coins {
		w.coins[c.op()] = c
	}
	return w
}

func (w *swapWallet) queue(coins []fakeCoin, change uint64) {
	us := make([]ports.Utxo, 0, len(coins))
	for _, c := range coins {
		us = append(us, c)
	}
	w.selections = append(w.selections, selected{us, change})
}

func (w *swapWallet) queueRaw(coins []ports.Utxo, change uint64) {
	w.selections = append(w.selections, selected{coins, change})
}

func (w *swapWallet) Wallet() ports.Wallet           { return swapWalletAPI{} }
func (w *swapWallet) Account() ports.Account         { return swapAccountAPI{w: w} }
func (w *swapWallet) Transaction() ports.Transaction { return swapTxAPI{w: w} }

func (w *swapWallet) GetUtxos(ctx context.Context, coins []ports.Utxo) ([]ports.Utxo, error) {
	if w.stall {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.lookupErr != nil {
		return nil, w.lookupErr
	}
	out := make([]ports.Utxo, 0)
	for _, c := range coins {
		op := coinOutpoint(c)
		if own, ok := w.coins[op]; ok && !w.hidden[op] {
			out = append(out, own)
		}
	}
	return out, nil
}

func (w *swapWallet) ListTransactions(context.Context, func(ports.WalletTxNotification)) error {
	return nil
}

// A wallet whose daemon cannot look coins up (no RecoveryService): it does not
// embed *swapWallet, whose GetUtxos would otherwise be promoted.
type noLookupWallet struct {
	ports.WalletService
	w *swapWallet
}

func (n noLookupWallet) Wallet() ports.Wallet           { return swapWalletAPI{} }
func (n noLookupWallet) Account() ports.Account         { return swapAccountAPI{w: n.w} }
func (n noLookupWallet) Transaction() ports.Transaction { return swapTxAPI{w: n.w} }

type swapWalletAPI struct{ ports.Wallet }

func (swapWalletAPI) Info(context.Context) (ports.WalletInfo, error) {
	return walletInfo{accounts: []ports.WalletAccount{
		walletAccount{label: tMarket, namespace: "bip84-account1", mbk: tMBK},
		walletAccount{label: tOtherMarket, namespace: "bip84-account2", mbk: tMBK},
		walletAccount{label: domain.FeeAccount, namespace: "bip84-account0", mbk: tMBK},
	}}, nil
}

type swapAccountAPI struct {
	ports.Account
	w *swapWallet
}

func (a swapAccountAPI) derive(account, kind string, num int) ([]string, error) {
	a.w.mu.Lock()
	defer a.w.mu.Unlock()
	out := make([]string, 0, num)
	for i := 0; i < num; i++ {
		a.w.addrN++
		script, _ := hex.DecodeString(scriptFor(fmt.Sprintf("%s/%s/%d", account, kind, a.w.addrN)))
		var addr string
		var err error
		if a.w.confAddrs {
			_, pub := btcec.PrivKeyFromBytes(sha256Bytes(fmt.Sprintf("blind/%d", a.w.addrN)))
			addr, err = address.ToBlech32(&address.Blech32{
				Prefix: "bcrt", Version: 0, PublicKey: pub.SerializeCompressed(), Program: script[2:],
			})
		} else {
			addr, err = address.ToBech32(&address.Bech32{Prefix: "bcrt", Version: 0, Program: script[2:]})
		}
		if err != nil {
			return nil, err
		}
		a.w.makerScripts[hex.EncodeToString(script)] = true
		a.w.makerAccounts[account] = true
		out = append(out, addr)
	}
	return out, nil
}

func (a swapAccountAPI) DeriveAddresses(_ context.Context, account string, num int) ([]string, error) {
	return a.derive(account, "recv", num)
}

func (a swapAccountAPI) DeriveChangeAddresses(_ context.Context, account string, num int) ([]string, error) {
	return a.derive(account, "change", num)
}

type swapTxAPI struct {
	ports.Transaction
	w *swapWallet
}

func (t swapTxAPI) EstimateFees(context.Context, []ports.TxInput, []ports.TxOutput, uint64) (uint64, error) {
	t.w.mu.Lock()
	defer t.w.mu.Unlock()
	if len(t.w.fees) > 0 {
		fee := t.w.fees[0]
		t.w.fees = t.w.fees[1:]
		return fee, nil
	}
	return t.w.fee, nil
}

func (t swapTxAPI) SelectUtxos(
	_ context.Context, account, asset string, amount uint64,
) ([]ports.Utxo, uint64, int64, error) {
	t.w.mu.Lock()
	defer t.w.mu.Unlock()
	t.w.selectCalls = append(t.w.selectCalls, selectCall{account, asset, amount})
	if len(t.w.selections) == 0 {
		return nil, 0, -1, fmt.Errorf("insufficient funds")
	}
	s := t.w.selections[0]
	t.w.selections = t.w.selections[1:]
	return s.coins, s.change, 1234, nil
}

func explicitPrevout(c fakeCoin) *transaction.TxOutput {
	asset, _ := elementsutil.AssetHashToBytes(c.asset)
	value, _ := elementsutil.ValueToBytes(c.value)
	script, _ := hex.DecodeString(c.script)
	return transaction.NewTxOutput(asset, value, script)
}

// UpdatePset adds the inputs it knows (as the wallet does: from its own
// records, skipping unknown keys) and the outputs, after the request's.
func (t swapTxAPI) UpdatePset(
	_ context.Context, pset string, ins []ports.TxInput, outs []ports.TxOutput,
) (string, error) {
	t.w.mu.Lock()
	defer t.w.mu.Unlock()
	p, err := psetv2.NewPsetFromBase64(pset)
	if err != nil {
		return "", err
	}
	u, err := psetv2.NewUpdater(p)
	if err != nil {
		return "", err
	}
	next := int(p.Global.InputCount)
	for _, in := range ins {
		op := coinOutpoint(in)
		c, ok := t.w.coins[op]
		if !ok {
			continue
		}
		if d, ok := t.w.declared[op]; ok {
			c = d
		}
		if err := u.AddInputs([]psetv2.InputArgs{{Txid: c.txid, TxIndex: c.vout}}); err != nil {
			return "", err
		}
		if err := u.AddInWitnessUtxo(next, explicitPrevout(c)); err != nil {
			return "", err
		}
		next++
	}
	args := make([]psetv2.OutputArgs, 0, len(outs))
	for _, o := range outs {
		script, _ := hex.DecodeString(o.GetScript())
		key, _ := hex.DecodeString(o.GetBlindingKey())
		args = append(args, psetv2.OutputArgs{
			Asset: o.GetAsset(), Amount: o.GetAmount(), Script: script,
			BlindingKey: key, BlinderIndex: uint32(next - 1),
		})
	}
	if err := u.AddOutputs(args); err != nil {
		return "", err
	}
	if t.w.tamperUpdated != nil {
		t.w.tamperUpdated(p)
	}
	return p.ToBase64()
}

// BlindPset blinds as the wallet does (wallet.BlindPsetWithOwnedInputs), as
// the last blinder: every output with a blinding key and no commitments yet
// gets real commitments, range and surjection proofs, blind proofs and a
// nonce for its key, by go-elements' own blinder. An input with an explicit
// prevout is revealed with zero blinders; a confidential one, by what the
// request reveals of it (its blinders in txid form, as the wallet reads them).
func (t swapTxAPI) BlindPset(
	_ context.Context, pset string, reveal []ports.UnblindedInput,
) (string, error) {
	t.w.mu.Lock()
	defer t.w.mu.Unlock()
	t.w.blindCalls++
	for _, r := range reveal {
		if r.GetAmountBlinder() == "" {
			return "", fmt.Errorf("missing unblinded input amount blinder")
		}
		if b, err := hex.DecodeString(r.GetAmountBlinder()); err != nil || len(b) != 32 {
			return "", fmt.Errorf("invalid unblinded input amount blinder")
		}
		if r.GetAssetBlinder() == "" {
			return "", fmt.Errorf("missing unblinded input asset blinder")
		}
		if b, err := hex.DecodeString(r.GetAssetBlinder()); err != nil || len(b) != 32 {
			return "", fmt.Errorf("invalid unblinded input asset blinder")
		}
	}
	p, err := psetv2.NewPsetFromBase64(pset)
	if err != nil {
		return "", err
	}
	owned := make(map[uint32]psetv2.OwnedInput, len(p.Inputs))
	for i, in := range p.Inputs {
		prevout := prevoutOf(in)
		if prevout == nil {
			return "", fmt.Errorf("harness blinder: input %d has no prevout", i)
		}
		if prevout.IsConfidential() {
			for _, r := range reveal {
				if r.GetIndex() == uint32(i) {
					abf, _ := elementsutil.TxIDToBytes(r.GetAssetBlinder())
					vbf, _ := elementsutil.TxIDToBytes(r.GetAmountBlinder())
					owned[uint32(i)] = psetv2.OwnedInput{
						Index: uint32(i), Value: r.GetAmount(), Asset: r.GetAsset(),
						ValueBlinder: vbf, AssetBlinder: abf,
					}
				}
			}
			if _, ok := owned[uint32(i)]; !ok {
				return "", fmt.Errorf("harness blinder: confidential input %d not revealed", i)
			}
			continue
		}
		value, err := elementsutil.ValueFromBytes(prevout.Value)
		if err != nil {
			return "", err
		}
		owned[uint32(i)] = psetv2.OwnedInput{
			Index: uint32(i), Value: value, Asset: elementsutil.AssetHashFromBytes(prevout.Asset),
			ValueBlinder: make([]byte, 32), AssetBlinder: make([]byte, 32),
		}
	}
	var toBlind []uint32
	for i, o := range p.Outputs {
		if o.NeedsBlinding() && !o.IsPartiallyBlinded() {
			toBlind = append(toBlind, uint32(i))
		}
	}
	if len(toBlind) > 0 {
		gen, err := confidential.NewZKPGeneratorFromOwnedInputs(owned, nil)
		if err != nil {
			return "", err
		}
		ins, err := gen.UnblindInputs(p, nil)
		if err != nil {
			return "", err
		}
		args, err := gen.BlindOutputs(p, toBlind)
		if err != nil {
			return "", err
		}
		blinder, err := psetv2.NewBlinder(p, ins, confidential.NewZKPValidator(), gen)
		if err != nil {
			return "", err
		}
		if err := blinder.BlindLast(nil, args); err != nil {
			return "", err
		}
	}
	if t.w.tamperBlinded != nil {
		t.w.tamperBlinded(p)
	}
	return p.ToBase64()
}

// reblind writes over an output's blinding a blinding of value of asset (both
// in the clear fields' form) to blindingPubkey, valid in itself: commitments,
// range proof, blind proofs and nonce all agree with each other. The clear
// fields are left as they were. It is what a blinder that lies about an
// output would write. It answers the value blinder.
func reblind(t *testing.T, o *psetv2.Output, value uint64, asset, blindingPubkey []byte) []byte {
	t.Helper()
	return reblindWith(t, o, value, asset, blindingPubkey, randomBytes(t))
}

// reblindWith is reblind with the asset blinder given.
func reblindWith(
	t *testing.T, o *psetv2.Output, value uint64, asset, blindingPubkey, abf []byte,
) []byte {
	t.Helper()
	vbf := randomBytes(t)
	ac, err := confidential.AssetCommitment(asset, abf)
	if err != nil {
		t.Fatal(err)
	}
	vc, err := confidential.ValueCommitment(value, ac, vbf)
	if err != nil {
		t.Fatal(err)
	}
	eph, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := confidential.NonceHash(blindingPubkey, eph.Serialize())
	if err != nil {
		t.Fatal(err)
	}
	var vbf32 [32]byte
	copy(vbf32[:], vbf)
	rp, err := confidential.RangeProof(confidential.RangeProofArgs{
		Value: value, Nonce: nonce, Asset: asset, AssetBlindingFactor: abf,
		ValueBlindFactor: vbf32, ValueCommit: vc, ScriptPubkey: o.Script, MinBits: 52,
	})
	if err != nil {
		t.Fatal(err)
	}
	bvp, err := confidential.CreateBlindValueProof(nil, vbf, value, vc, ac)
	if err != nil {
		t.Fatal(err)
	}
	bap, err := confidential.CreateBlindAssetProof(asset, ac, abf)
	if err != nil {
		t.Fatal(err)
	}
	o.AssetCommitment, o.ValueCommitment, o.ValueRangeproof = ac, vc, rp
	o.BlindValueProof, o.BlindAssetProof = bvp, bap
	o.EcdhPubkey = eph.PubKey().SerializeCompressed()
	if len(o.AssetSurjectionProof) == 0 {
		// Not one the maker reads, but a blinded output carries one.
		o.AssetSurjectionProof = sha256Bytes("surjection proof")
	}
	o.BlinderIndex = 0
	return vbf
}

// lowerBoundValueProof is a valid range proof, in a blind value proof's
// place, that valueCommitment (to committed, blinded by vbf) holds at least
// lower: a proof of a range, where a blind value proof must prove one amount.
func lowerBoundValueProof(
	t *testing.T, lower, committed uint64, valueCommitment, assetCommitment, vbf []byte,
) []byte {
	t.Helper()
	ctx, err := secp256k1.ContextCreate(secp256k1.ContextBoth)
	if err != nil {
		t.Fatal(err)
	}
	defer secp256k1.ContextDestroy(ctx)
	commit, err := secp256k1.CommitmentParse(ctx, valueCommitment)
	if err != nil {
		t.Fatal(err)
	}
	gen, err := secp256k1.GeneratorParse(ctx, assetCommitment)
	if err != nil {
		t.Fatal(err)
	}
	var vbf32, nonce [32]byte
	copy(vbf32[:], vbf)
	copy(nonce[:], randomBytes(t))
	proof, err := secp256k1.RangeProofSign(
		ctx, lower, commit, vbf32, nonce, 0, 32, committed, nil, nil, gen,
	)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

// copyBlinding sets dst's commitments, proofs and nonce to src's (and its
// blinder index, which a blinded output leaves unset).
func copyBlinding(dst *psetv2.Output, src psetv2.Output) {
	dst.ValueCommitment, dst.AssetCommitment = src.ValueCommitment, src.AssetCommitment
	dst.ValueRangeproof, dst.AssetSurjectionProof = src.ValueRangeproof, src.AssetSurjectionProof
	dst.BlindValueProof, dst.BlindAssetProof = src.BlindValueProof, src.BlindAssetProof
	dst.EcdhPubkey, dst.BlinderIndex = src.EcdhPubkey, src.BlinderIndex
}

// assetBytes is an asset id as a PSET output's clear asset holds it.
func assetBytes(t *testing.T, asset string) []byte {
	t.Helper()
	b, err := elementsutil.AssetHashToBytes(asset)
	if err != nil {
		t.Fatal(err)
	}
	return b[1:]
}

func randomBytes(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func sha256Bytes(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func makerKey(i int) (*btcec.PrivateKey, *btcec.PublicKey) {
	return btcec.PrivKeyFromBytes(sha256Bytes(fmt.Sprintf("maker-key-%d", i)))
}

// signatureFor is a DER signature of input i's (stand-in) sighash, with the
// sighash type byte appended.
func signatureFor(i int, sighash txscript.SigHashType) []byte {
	priv, _ := makerKey(i)
	var msg [32]byte
	binary.BigEndian.PutUint32(msg[:], uint32(i))
	return append(ecdsa.Sign(priv, msg[:]).Serialize(), byte(sighash))
}

func addSig(p *psetv2.Pset, i int, sighash txscript.SigHashType) {
	_, pub := makerKey(i)
	p.Inputs[i].SigHashType = sighash
	p.Inputs[i].PartialSigs = append(p.Inputs[i].PartialSigs, psetv2.PartialSig{
		PubKey: pub.SerializeCompressed(), Signature: signatureFor(i, sighash),
	})
}

// finalWitness is a P2WPKH input's final witness, serialized as a PSET holds
// it: the stack's size, then each item behind its length.
func finalWitness(i int, sighash txscript.SigHashType) []byte {
	_, pub := makerKey(i)
	sig, key := signatureFor(i, sighash), pub.SerializeCompressed()
	w := []byte{2, byte(len(sig))}
	w = append(w, sig...)
	w = append(w, byte(len(key)))
	return append(w, key...)
}

func (t swapTxAPI) SignPset(
	_ context.Context, pset string, _ bool, inputsToSign []ports.UtxoKey,
) (string, error) {
	t.w.mu.Lock()
	defer t.w.mu.Unlock()
	t.w.signCalls++
	t.w.inputsToSign = append([]ports.UtxoKey(nil), inputsToSign...)
	p, err := psetv2.NewPsetFromBase64(pset)
	if err != nil {
		return "", err
	}
	named := map[outpoint]bool{}
	for _, k := range inputsToSign {
		named[coinOutpoint(k)] = true
	}
	for i, in := range p.Inputs {
		op := psetInputOutpoint(in)
		_, own := t.w.coins[op]
		if (t.w.signMode == "honest" && named[op]) || (t.w.signMode == "blanket" && own) {
			addSig(p, i, t.w.sighash)
		}
	}
	if t.w.tamperSigned != nil {
		t.w.tamperSigned(p)
	}
	return p.ToBase64()
}

// The taker's request: its inputs (explicit prevouts) and outputs.
type takerIn struct {
	txid   string
	vout   uint32
	asset  string
	value  uint64
	script string
	// noPrevout leaves the input without a declared prevout.
	noPrevout bool
}

type takerOut struct {
	asset  string
	value  uint64
	script string // empty: a fee output
}

func takerPset(t *testing.T, ins []takerIn, outs []takerOut) string {
	t.Helper()
	args := make([]psetv2.InputArgs, 0, len(ins))
	for _, in := range ins {
		args = append(args, psetv2.InputArgs{Txid: in.txid, TxIndex: in.vout})
	}
	oargs := make([]psetv2.OutputArgs, 0, len(outs))
	for _, o := range outs {
		script, _ := hex.DecodeString(o.script)
		oargs = append(oargs, psetv2.OutputArgs{Asset: o.asset, Amount: o.value, Script: script})
	}
	p, err := psetv2.New(args, oargs, nil)
	if err != nil {
		t.Fatal(err)
	}
	u, err := psetv2.NewUpdater(p)
	if err != nil {
		t.Fatal(err)
	}
	for i, in := range ins {
		if in.noPrevout {
			continue
		}
		c := fakeCoin{txid: in.txid, vout: in.vout, asset: in.asset, value: in.value, script: in.script}
		if err := u.AddInWitnessUtxo(i, explicitPrevout(c)); err != nil {
			t.Fatal(err)
		}
	}
	b64, err := p.ToBase64()
	if err != nil {
		t.Fatal(err)
	}
	return b64
}

// spendTwice rewrites input `dup` of a PSET to spend the same outpoint as
// input 0. psetv2's creator refuses that, but its parser and serializer do
// not: a taker can send it.
func spendTwice(t *testing.T, b64 string, dup int) string {
	t.Helper()
	p, err := psetv2.NewPsetFromBase64(b64)
	if err != nil {
		t.Fatal(err)
	}
	p.Inputs[dup].PreviousTxid = append([]byte(nil), p.Inputs[0].PreviousTxid...)
	p.Inputs[dup].PreviousTxIndex = p.Inputs[0].PreviousTxIndex
	out, err := p.ToBase64()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type revealed struct {
	index  uint32
	asset  string
	amount uint64
}

func (r revealed) GetIndex() uint32         { return r.index }
func (r revealed) GetAsset() string         { return r.asset }
func (r revealed) GetAmount() uint64        { return r.amount }
func (r revealed) GetAssetBlinder() string  { return strings.Repeat("0", 64) }
func (r revealed) GetAmountBlinder() string { return strings.Repeat("0", 64) }

// revealedBlinded reveals a confidential input: its asset and amount, and the
// blinders that open its commitments, in txid form.
type revealedBlinded struct {
	revealed
	assetBlinder, amountBlinder []byte
}

func (r revealedBlinded) GetAssetBlinder() string {
	return elementsutil.TxIDFromBytes(r.assetBlinder)
}

func (r revealedBlinded) GetAmountBlinder() string {
	return elementsutil.TxIDFromBytes(r.amountBlinder)
}

// confidentialCoin is a confidential prevout holding value of asset at
// script, blinded to a key of no one in the test: its commitments and nonce,
// its range proof, and the asset and value blinders that open them.
func confidentialCoin(
	t *testing.T, asset string, value uint64, script []byte,
) (*transaction.TxOutput, []byte, []byte, []byte) {
	t.Helper()
	o := &psetv2.Output{Script: script}
	_, someone := btcec.PrivKeyFromBytes(sha256Bytes("a counterparty's blinding key"))
	abf := randomBytes(t)
	vbf := reblindWith(t, o, value, assetBytes(t, asset), someone.SerializeCompressed(), abf)
	return &transaction.TxOutput{
		Asset: o.AssetCommitment, Value: o.ValueCommitment, Nonce: o.EcdhPubkey, Script: script,
	}, o.ValueRangeproof, abf, vbf
}

type swapReq struct {
	assetP, assetR   string
	amountP, amountR uint64
	feeAsset         string
	feeAmount        uint64
	tx               string
	reveal           []ports.UnblindedInput
}

func (r swapReq) GetId() string                              { return "req" }
func (r swapReq) GetAssetP() string                          { return r.assetP }
func (r swapReq) GetAmountP() uint64                         { return r.amountP }
func (r swapReq) GetAssetR() string                          { return r.assetR }
func (r swapReq) GetAmountR() uint64                         { return r.amountR }
func (r swapReq) GetTransaction() string                     { return r.tx }
func (r swapReq) GetFeeAsset() string                        { return r.feeAsset }
func (r swapReq) GetFeeAmount() uint64                       { return r.feeAmount }
func (r swapReq) GetUnblindedInputs() []ports.UnblindedInput { return r.reveal }

// The taker of most tests: pays 3_000_000 of the native asset from its own
// coin and asks for 1_000_000 USD, with its change back to itself.
var (
	takerCoin   = takerIn{txid: txidFor("taker"), vout: 0, asset: tNative, value: 5_000_000, script: scriptFor("taker")}
	takerRecv   = takerOut{asset: tUSD, value: 1_000_000, script: scriptFor("taker-recv")}
	takerChange = takerOut{asset: tNative, value: 2_000_000, script: scriptFor("taker-change")}
)

func plainRequest(t *testing.T, extra ...takerIn) swapReq {
	ins := append([]takerIn{takerCoin}, extra...)
	outs := []takerOut{takerRecv, takerChange}
	for _, e := range extra {
		// The taker pays itself the extra coin's value: the theft of #191.
		outs = append(outs, takerOut{asset: e.asset, value: e.value, script: scriptFor("taker-loot")})
	}
	return swapReq{
		assetP: tNative, amountP: 3_000_000, assetR: tUSD, amountR: 1_000_000,
		tx: takerPset(t, ins, outs),
	}
}

func newSwapService(w ports.WalletService, rates feeRateProvider) *Service {
	return &Service{wallet: w, staticInfo: staticInfoStub(tNative), rates: rates}
}

func signedPsetOf(t *testing.T, b64 string) *psetv2.Pset {
	t.Helper()
	p, err := psetv2.NewPsetFromBase64(b64)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// mustRefuseUnsigned asserts CompleteSwap refused with a reason naming want,
// and never asked the wallet to sign.
func mustRefuseUnsigned(t *testing.T, w *swapWallet, signed string, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("CompleteSwap signed (%d sign calls); want refusal %q", w.signCalls, want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("refused for %q; want a reason containing %q", err, want)
	}
	if signed != "" {
		t.Fatalf("a refused swap returned a signed pset")
	}
	if w.signCalls != 0 {
		t.Fatalf("the wallet was asked to sign %d time(s) before the refusal", w.signCalls)
	}
}
