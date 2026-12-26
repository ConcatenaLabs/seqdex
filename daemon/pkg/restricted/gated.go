package restricted

// A gated order: a holder's resting offer to sell a restricted asset while
// offline (openamp README, "Gated orders"). The maker moves the asset from its
// enclave into the order in one transaction its policy server co-signs as the
// maker's own move; buyers fill it through that server; after the expiry
// anyone sends what is left home to the maker's enclave, with no key.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

// ErrGatedNeverLanded is returned by RefundGatedAt when a pre-broadcast
// persisted placement transaction is proven absent from the active chain and
// mempool (either its inputs were spent elsewhere and buried, or expiry has
// passed with its inputs still unspent).
var ErrGatedNeverLanded = errors.New("gated placement never landed on chain")

// The policy server admits an order whose expiry is between 1 hour and 30 days
// ahead; the maker keeps a margin on both sides of that window.
const (
	MinGatedAhead = time.Hour + 10*time.Minute
	MaxGatedAhead = 30*24*time.Hour - 10*time.Minute
)

// GatedTerms are what a maker chooses for a gated order.
type GatedTerms struct {
	AssetB           string // display hex: the asset paid for it
	Value            uint64 // the restricted asset's atoms placed
	RateNum, RateDen uint64 // required_B = ceil(filled * RateNum / RateDen)
	MinLot           uint64
	Expiry           uint32 // Unix time: fills end and the refund opens
	FeeAsset         string // display hex: pays the placement's fee and the refund's
}

// Placed is a funded gated order, as the maker persists it.
type Placed struct {
	Terms     GatedTerms
	Order     covenant.GatedOrder
	Txid      string
	Vout      uint32
	MakerProg []byte // the v1 program the fills pay
	// Reserve is the wallet coin set aside to pay the refund's fee.
	Reserve Coin
	// Inputs holds all funding input outpoints of the placement transaction so
	// resume can verify whether a pre-broadcast persisted placement never landed.
	Inputs []Outpoint `json:",omitempty"`
	// FeeInputs holds the wallet fee input outpoints locked for the placement
	// transaction so resume can unlock them if the placement never landed.
	FeeInputs []Outpoint `json:",omitempty"`
}

// GatedOrder builds the order's terms from the policy server's records: the
// policy key, the clawback key and this maker's enclave.
func (p *Party) GatedOrder(t GatedTerms, makerProg []byte, expiry uint32) (covenant.GatedOrder, error) {
	var g covenant.GatedOrder
	enclaveSPK, policyX, issuerX, err := p.Enclave()
	if err != nil {
		return g, err
	}
	enc, err := ProgramOf(enclaveSPK)
	if err != nil {
		return g, err
	}
	a, err := ReverseHex(p.Asset)
	if err != nil {
		return g, err
	}
	b, err := ReverseHex(t.AssetB)
	if err != nil {
		return g, err
	}
	return covenant.GatedOrder{AssetA: a, AssetB: b, RateNum: t.RateNum, RateDen: t.RateDen, MinLot: t.MinLot,
		MakerProg: makerProg, PolicyX: policyX, IssuerX: issuerX, Expiry: expiry, MakerEnclave: enc}, nil
}

// PlaceGated moves t.Value of the asset from the maker's enclave into a gated
// order: output 0 the order, then the asset's change home to the enclave, the
// reserve coin for the refund's fee, the fee asset's change, and the fee.
func (p *Party) PlaceGated(t GatedTerms, rfaPerVb uint64) (*Placed, error) {
	return p.PlaceGatedWithHook(t, rfaPerVb, nil)
}

// PlaceGatedWithHook is PlaceGated with an optional beforeBroadcast hook
// invoked after the placement transaction is built, policy-cosigned, and
// wallet-signed, immediately before sendrawtransaction. If beforeBroadcast
// returns an error, the transaction is not broadcast and fee coins are unlocked.
func (p *Party) PlaceGatedWithHook(t GatedTerms, rfaPerVb uint64, beforeBroadcast func(*Placed) error) (*Placed, error) {
	if rfaPerVb == 0 {
		return nil, fmt.Errorf("fee rate must be positive")
	}
	now := p.Node.Now()
	if e := int64(t.Expiry); e < now.Add(MinGatedAhead).Unix() || e > now.Add(MaxGatedAhead).Unix() {
		return nil, fmt.Errorf("the expiry %d must be between %s and %s ahead", t.Expiry, MinGatedAhead, MaxGatedAhead)
	}
	if t.FeeAsset == p.Asset || t.AssetB == p.Asset {
		return nil, fmt.Errorf("neither the fee nor the price may be in the restricted asset itself")
	}
	payout, err := p.Node.NewV1Script()
	if err != nil {
		return nil, err
	}
	makerProg, err := ProgramOf(payout)
	if err != nil {
		return nil, err
	}
	g, err := p.GatedOrder(t, makerProg[:], t.Expiry)
	if err != nil {
		return nil, err
	}
	if err := (covenant.Order{RateNum: g.RateNum, RateDen: g.RateDen, MinLot: g.MinLot}).CheckTerms(); err != nil {
		return nil, err
	}
	if err := (covenant.Order{RateNum: g.RateNum, RateDen: g.RateDen}).CheckArithmetic(t.Value); err != nil {
		return nil, err
	}
	tree, err := g.Tree()
	if err != nil {
		return nil, err
	}
	fill, err := covenant.BuildFillLeaf(g.AssetA, g.AssetB, g.RateNum, g.RateDen, g.MinLot, g.MakerProg, 1)
	if err != nil {
		return nil, err
	}
	enclaveSPK, policyX, issuerX, err := p.Enclave()
	if err != nil {
		return nil, err
	}
	genesis, err := p.gen()
	if err != nil {
		return nil, err
	}
	refundFee, err := p.Node.FeeAtoms(t.FeeAsset, 400, rfaPerVb)
	if err != nil {
		return nil, err
	}
	placeFee, err := p.Node.FeeAtoms(t.FeeAsset, 900, rfaPerVb)
	if err != nil {
		return nil, err
	}
	coins, err := p.Node.EnclaveCoins(enclaveSPK, p.Asset)
	if err != nil {
		return nil, err
	}
	var pick []Coin
	var sum uint64
	for _, c := range coins {
		if sum >= t.Value {
			break
		}
		pick = append(pick, c)
		sum += c.Value
	}
	if sum < t.Value {
		return nil, fmt.Errorf("the enclave holds %d of the %d to place", sum, t.Value)
	}
	feeCoins, err := p.Node.WalletCoins(t.FeeAsset, placeFee+refundFee)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Placed, error) {
		_ = p.Node.UnlockEach(feeCoins)
		return nil, err
	}
	var haveF uint64
	for _, c := range feeCoins {
		haveF += c.Value
	}
	change, err := p.Node.NewScript()
	if err != nil {
		return fail(err)
	}
	reserveSPK, err := p.Node.NewScript()
	if err != nil {
		return fail(err)
	}
	asset, _ := ReverseHex(p.Asset)
	feeAsset, err := ReverseHex(t.FeeAsset)
	if err != nil {
		return fail(err)
	}
	outs := []Out{{asset, t.Value, tree.ScriptPubKey}}
	if sum > t.Value {
		outs = append(outs, Out{asset, sum - t.Value, enclaveSPK})
	}
	reserveVout := uint32(len(outs))
	outs = append(outs, Out{feeAsset, refundFee, reserveSPK})
	if ch := haveF - placeFee - refundFee; ch > 0 {
		outs = append(outs, Out{feeAsset, ch, change})
	}
	outs = append(outs, Out{feeAsset, placeFee, nil})
	u, err := Build(append(append([]Coin{}, pick...), feeCoins...), outs, 0)
	if err != nil {
		return fail(err)
	}
	txid := u.Txid()
	ssig, err := SenderSig(p.Key, txid)
	if err != nil {
		return fail(err)
	}
	ins := make([]int, len(pick))
	for i := range pick {
		ins[i] = i
	}
	raw, _ := u.Hex()
	resp, err := p.Policy.Cosign(CosignRequest{Tx: raw, Asset: p.Asset, SenderAID: p.AID, Inputs: ins, SenderSig: ssig,
		OrderOutputs: []OrderOutput{{Output: 0, Fill: hex.EncodeToString(fill), Expiry: t.Expiry}}})
	if err != nil {
		return fail(err)
	}
	enc, err := covenant.EnclaveTree(XOnly(p.Key), policyX, issuerX)
	if err != nil {
		return fail(err)
	}
	tl := enc.Leaves["transfer"]
	for _, i := range ins {
		psig, h, err := u.CheckedPolicySig(resp, i, tl.Script, tl.Control, policyX, genesis)
		if err != nil {
			return fail(err)
		}
		usig, err := Sign(p.Key, h)
		if err != nil {
			return fail(err)
		}
		u.Tx.Inputs[i].Witness = EnclaveWitness(psig, usig, tl.Script, tl.Control)
	}
	if err := p.Node.SignWallet(u); err != nil {
		return fail(err)
	}
	pl := &Placed{Terms: t, Order: g, Txid: txid, Vout: 0, MakerProg: makerProg[:],
		Reserve: Coin{Txid: txid, Vout: reserveVout, Asset: feeAsset, Value: refundFee, Script: reserveSPK}}
	for _, in := range u.Tx.Inputs {
		pl.Inputs = append(pl.Inputs, InputOutpoint(in))
	}
	for _, fc := range feeCoins {
		pl.FeeInputs = append(pl.FeeInputs, Outpoint{Txid: fc.Txid, Vout: fc.Vout})
	}
	if beforeBroadcast != nil {
		if err := beforeBroadcast(pl); err != nil {
			return fail(err)
		}
	}
	xInputs := make([]xchain.Outpoint, 0, len(pl.Inputs))
	for _, in := range pl.Inputs {
		xInputs = append(xInputs, xchain.Outpoint{TxID: in.Txid, Vout: in.Vout})
	}
	reserveErr, broadcastErr := func() (error, error) {
		p.Node.selectMu.Lock()
		defer p.Node.selectMu.Unlock()
		if _, err := p.Node.Broadcast(u); err != nil {
			onChain := p.Node.InMempool(txid)
			if !onChain {
				if bh, berr := p.Node.Chain.BlockHashOfTx(txid); berr == nil && bh != "" {
					onChain = true
				}
			}
			if !onChain {
				return nil, err
			}
		}
		return p.Node.Lock([]Coin{pl.Reserve}), nil
	}()
	if broadcastErr != nil {
		if p.Node.Chain.IsDefiniteBroadcastRejectionWithInputs(txid, xInputs, broadcastErr) {
			if uerr := p.Node.UnlockEach(feeCoins); uerr != nil {
				// Keep the error non-definite if unlocking failed so callers
				// retain state to reconcile the still-locked coins.
				return nil, fmt.Errorf("%w (unlock fee coins failed: %v)", broadcastErr, uerr)
			}
			return nil, &xchain.DefiniteBroadcastRejectionError{TxID: txid, Err: broadcastErr}
		}
		// Ambiguous broadcast error: keep feeCoins locked so another operation
		// does not double-spend them while exposure cannot be ruled out.
		return nil, broadcastErr
	}
	if reserveErr != nil {
		return pl, &ReserveLockError{Err: reserveErr}
	}
	return pl, nil
}

// DefaultRefundRfaPerVb is the fee rate (reference atoms per vbyte) used by
// RefundGated when no explicit fee rate is supplied.
const DefaultRefundRfaPerVb uint64 = 2

// RefundGated sends what is left of a gated order home to the maker's enclave
// once the chain's median time has passed its expiry, pricing fees at
// DefaultRefundRfaPerVb. It returns "" when the order is gone (filled whole,
// or already sent home).
func (p *Party) RefundGated(pl *Placed) (string, error) {
	return p.RefundGatedAt(pl, DefaultRefundRfaPerVb)
}

// RefundGatedAt sends what is left of a gated order home to the maker's
// enclave once the chain's median time has strictly passed its expiry: the
// order at input 0, its whole value at output 0, paid from the reserved coin
// when that coin is unspent, signable by this wallet, its asset is accepted
// for fees by the node, and its value covers the fee at rfaPerVb (> 0);
// otherwise it falls back to explicit spendable wallet coins in any accepted
// non-restricted fee asset. It returns "" when the order is gone (filled
// whole, or already sent home).
func (p *Party) RefundGatedAt(pl *Placed, rfaPerVb uint64) (string, error) {
	if p == nil || p.Node == nil || p.Node.Chain == nil {
		return "", fmt.Errorf("restricted party is incomplete")
	}
	if pl == nil {
		return "", fmt.Errorf("placed gated order is nil")
	}
	if rfaPerVb == 0 {
		return "", fmt.Errorf("fee rate must be positive")
	}
	mtp, err := p.Node.MedianTime()
	if err != nil {
		return "", err
	}
	reconcileNeverLanded := func(allowCancel bool) (bool, error) {
		if len(pl.Inputs) == 0 {
			return false, nil
		}
		abs, aerr := p.Node.CheckTxAbsence(pl.Txid, []uint32{pl.Vout}, pl.Inputs)
		if aerr != nil {
			return false, aerr
		}
		switch abs {
		case TxAbsenceConflictingSpend:
			if abErr := p.Node.AbandonTransaction(pl.Txid); abErr != nil {
				return false, fmt.Errorf("abandon unmined placement %s: %w", pl.Txid, abErr)
			}
			if uerr := p.Node.UnlockOutpoints(pl.FeeInputs); uerr != nil {
				return false, fmt.Errorf("unlocking unused placement fee inputs: %w", uerr)
			}
			if pl.Reserve.Txid != "" {
				if uerr := p.Node.UnlockOutpoints([]Outpoint{{Txid: pl.Reserve.Txid, Vout: pl.Reserve.Vout}}); uerr != nil {
					return false, fmt.Errorf("unlocking unused placement reserve: %w", uerr)
				}
			}
			return true, nil
		case TxAbsenceConflictingUnconfirmed:
			return false, fmt.Errorf("placement %s invalidated by unconfirmed conflicting spend; waiting for %d confirmations", pl.Txid, RefundDepth)
		case TxAbsenceInputsUnspent:
			if !allowCancel {
				return false, nil
			}
			if abErr := p.Node.AbandonTransaction(pl.Txid); abErr != nil {
				return false, fmt.Errorf("abandon unmined placement %s: %w", pl.Txid, abErr)
			}
			rtxid, cerr := p.Node.CancelAbsentTx(pl.Txid, pl.FeeInputs, pl.Terms.FeeAsset, rfaPerVb)
			if cerr != nil {
				return false, cerr
			}
			return false, fmt.Errorf("placement %s never landed; broadcast conflicting self-spend %s and waiting for %d confirmations", pl.Txid, rtxid, RefundDepth)
		}
		return false, nil
	}
	if mtp <= int64(pl.Order.Expiry) {
		if neverLanded, nerr := reconcileNeverLanded(false); nerr != nil {
			return "", nerr
		} else if neverLanded {
			return "", ErrGatedNeverLanded
		}
		return "", fmt.Errorf("the refund opens at the expiry %d (median time %d)", pl.Order.Expiry, mtp)
	}
	candidates, err := pl.Order.RecoveryTrees()
	if err != nil {
		return "", err
	}
	var matchedTree *covenant.GatedTree
	matchTree := func(spk []byte) *covenant.GatedTree {
		if matchedTree != nil {
			if bytes.Equal(spk, matchedTree.ScriptPubKey) {
				return matchedTree
			}
			return nil
		}
		for _, cand := range candidates {
			if bytes.Equal(spk, cand.ScriptPubKey) {
				matchedTree = cand
				return cand
			}
		}
		return nil
	}
	// A partial fill leaves the remainder at the same script at 2k+1 of the
	// fill (where k is the order's input index): follow the order's coin down
	// the chain of fills.
	txid, vout := pl.Txid, pl.Vout
	fromBlock := ""
	for i := 0; i < 1000; i++ {
		c, err := p.Node.CoinAt(txid, vout)
		if err != nil {
			return "", err
		}
		if c != nil {
			tree := matchTree(c.Script)
			if tree == nil || c.Asset != pl.Order.AssetA {
				return "", fmt.Errorf("%s:%d is not the order", txid, vout)
			}
			rates, err := p.Node.FeeRates()
			if err != nil {
				return "", err
			}
			excludeAssets := map[string]bool{
				strings.ToLower(Display(pl.Order.AssetA)): true,
			}
			if p.Asset != "" {
				excludeAssets[strings.ToLower(p.Asset)] = true
			}
			skipOutpoints := map[string]bool{
				outpointKey(c.Txid, c.Vout): true,
			}
			var reserve *Coin
			if pl.Reserve.Txid != "" {
				rc := pl.Reserve
				reserve = &rc
			}
			home := append([]byte{0x51, 0x20}, pl.Order.MakerEnclave[:]...)
			leaf := covenant.TapLeaf{Script: tree.RefundLeaf, Control: tree.RefundControl}
			rtxid, _, err := p.refundLeg(*c, home, leaf, pl.Order.Expiry, reserve, nil, rates, excludeAssets, skipOutpoints, rfaPerVb)
			return rtxid, err
		}
		if i == 0 {
			if neverLanded, nerr := reconcileNeverLanded(true); nerr != nil {
				return "", nerr
			} else if neverLanded {
				return "", ErrGatedNeverLanded
			}
		}
		info, witness, err := p.Node.SpendWitnessInfoSince(txid, vout, fromBlock)
		if err != nil {
			return "", err
		}
		if info == nil || info.TxID == "" {
			return "", fmt.Errorf("%s:%d is neither unspent nor spent on the chain", txid, vout)
		}
		if len(witness) == 0 {
			return "", fmt.Errorf("spend %s of %s:%d has empty witness", info.TxID, txid, vout)
		}
		spender := info.TxID
		confirmActiveBlock := func() error {
			if info.BlockHash == "" {
				return nil
			}
			active, aerr := p.Node.Chain.BlockOnActiveChain(info.BlockHash)
			if aerr != nil {
				return aerr
			}
			if !active {
				return fmt.Errorf("spend %s block %s is no longer on the active chain", spender, info.BlockHash)
			}
			return nil
		}
		if !covenant.GatedFillPath(witness, pl.Order.PolicyX) {
			if err := confirmActiveBlock(); err != nil {
				return "", err
			}
			if pl.Reserve.Txid != "" {
				_ = p.Node.UnlockUnreserved([]Coin{pl.Reserve})
			}
			return "", nil
		}
		// Identify the exact candidate generation from the fill witness's leaf
		// and control block (or fall back to matching FillLeaf alone if an annex
		// sits at the top of the stack), avoiding repeated getrawtransaction RPCs
		// and refusing fills belonging to an unrelated order of the same asset.
		var hopTree *covenant.GatedTree
		if matchedTree != nil {
			hopTree = matchedTree
		} else {
			witLeaf := witness[len(witness)-2]
			witCtrl := witness[len(witness)-1]
			for _, cand := range candidates {
				if bytes.Equal(witLeaf, cand.FillLeaf) && bytes.Equal(witCtrl, cand.FillControl) {
					hopTree = cand
					break
				}
			}
			if hopTree == nil && len(witness) >= 4 && len(witness[len(witness)-1]) > 0 && witness[len(witness)-1][0] == 0x50 {
				witLeaf = witness[len(witness)-3]
				witCtrl = witness[len(witness)-2]
				for _, cand := range candidates {
					if bytes.Equal(witLeaf, cand.FillLeaf) && bytes.Equal(witCtrl, cand.FillControl) {
						hopTree = cand
						break
					}
				}
			}
			if hopTree == nil {
				return "", fmt.Errorf("spend %s of %s:%d ran an unknown gated fill leaf", spender, txid, vout)
			}
			matchedTree = hopTree
		}
		next, ok, err := p.remainderOf(spender, info.BlockHash, txid, vout, hopTree.ScriptPubKey, pl.Order.AssetA)
		if err != nil {
			return "", err
		}
		if !ok {
			if err := confirmActiveBlock(); err != nil {
				return "", err
			}
			if pl.Reserve.Txid != "" {
				_ = p.Node.UnlockUnreserved([]Coin{pl.Reserve})
			}
			return "", nil
		}
		txid, vout = spender, next
		if info.BlockHash != "" {
			fromBlock = info.BlockHash
		}
	}
	return "", fmt.Errorf("the order's chain of fills is longer than followed")
}

// remainderOf finds the covenant-defined partial-fill remainder output at
// 2k+1 (where k is the input index spending prevTxid:prevVout) matching both
// the order's scriptPubKey and explicit asset. When blockHash is known, it is
// passed to getrawtransaction so confirmed fills can be read even without -txindex.
func (p *Party) remainderOf(txid, blockHash, prevTxid string, prevVout uint32, spk []byte, assetA [32]byte) (uint32, bool, error) {
	var raw struct {
		Vin []struct {
			Txid string `json:"txid"`
			Vout uint32 `json:"vout"`
		} `json:"vin"`
		Vout []struct {
			N            uint32 `json:"n"`
			Asset        string `json:"asset"`
			ScriptPubKey struct {
				Hex string `json:"hex"`
			} `json:"scriptPubKey"`
		} `json:"vout"`
	}
	var err error
	if blockHash != "" {
		err = p.Node.rpc().Call(&raw, "getrawtransaction", txid, true, blockHash)
	} else {
		err = p.Node.rpc().Call(&raw, "getrawtransaction", txid, true)
	}
	if err != nil {
		return 0, false, err
	}
	inIdx := -1
	for k, in := range raw.Vin {
		if in.Txid == prevTxid && in.Vout == prevVout {
			inIdx = k
			break
		}
	}
	if inIdx < 0 {
		return 0, false, fmt.Errorf("%s does not spend %s:%d", txid, prevTxid, prevVout)
	}
	remVout := uint32(2*inIdx + 1)
	wantSPK := hex.EncodeToString(spk)
	wantAsset := strings.ToLower(Display(assetA))
	for _, o := range raw.Vout {
		if o.N != remVout {
			continue
		}
		if o.ScriptPubKey.Hex == wantSPK && strings.EqualFold(o.Asset, wantAsset) {
			return o.N, true, nil
		}
		return 0, false, nil
	}
	return 0, false, nil
}
