package client

import (
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/network"
	"github.com/vulpemventures/go-elements/psetv2"
	"google.golang.org/protobuf/proto"

	seqdexv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqdex/v1"
	"github.com/aejkcs50/seqdex/daemon/pkg/explorer"
	"github.com/aejkcs50/seqdex/daemon/pkg/seqnet"
	"github.com/aejkcs50/seqdex/daemon/pkg/swap"
	"github.com/aejkcs50/seqdex/daemon/pkg/trade"
)

// RealBackend wires the LiveWallet to the PROVEN seqdex same-chain settlement.
// It reimplements nothing:
//
//   - taker proposer  = pkg/trade.NewSwapTx (build PSETv2) + pkg/swap.Request
//   - taker finalize  = pkg/trade.Wallet.Sign + pkg/swap.Complete + broadcast
//   - maker responder = CompleteSwapFn (wallet.Service.CompleteSwap building
//     blocks: SelectUtxos, UpdatePset, the any-asset fee vout per Principle 4,
//     BlindPset IFF blind, SignPset) + pkg/swap.Accept
//
// The three func-field seams (FetchUtxos, BroadcastFn, CompleteSwapFn) are wired
// to a live Ocean/LWK wallet + node at deploy time; until then they are nil and
// the relevant method returns errNotWired. Unit tests use a mock Backend, so a
// live node is needed only for the step-3 acceptance test.
//
// CONFIDENTIAL IS OPT-IN: the taker side honors conf (a confidential output gets
// the taker's blinding key; an explicit output gets none, and explicit UTXOs
// reveal all-zero blinders). The maker side passes `blind` through to
// CompleteSwapFn, which MUST skip BlindPset when blind is false.
// MaxUnconfirmedChain caps the length of the unconfirmed ancestor chain a
// taker lift builds (the node's mempool ancestor limit is 25; capping at 20
// leaves headroom for reorg-disconnected ancestors).
const MaxUnconfirmedChain = 20

type RealBackend struct {
	net   *network.Network
	taker *trade.Wallet

	// FetchUtxos returns the taker's spendable UTXOs (unblinded with blindKeys).
	FetchUtxos func(addr string, blindKeys [][]byte) ([]explorer.Utxo, error)
	// BroadcastFn publishes a raw tx hex and returns its txid.
	BroadcastFn func(txHex string) (string, error)
	// CompleteSwapFn runs the maker responder and MUST honor blind (skip BlindPset
	// for an explicit swap). Wired to wallet.Service.CompleteSwap building blocks.
	CompleteSwapFn func(req *seqdexv1.SwapRequest, blind bool) (signedPSET string, combined []swap.UnblindedInput, err error)

	// MaxUnconfirmedAncestors overrides MaxUnconfirmedChain when > 0 (< 0 disables the cap).
	MaxUnconfirmedAncestors int
	// UnconfirmedAncestors, when set, returns the unconfirmed ancestor count
	// (including txid itself) for an unconfirmed transaction. UTXOs whose
	// individual or combined ancestor counts reach the cap are skipped during
	// coin selection so lifts never build chains past MaxUnconfirmedChain.
	UnconfirmedAncestors func(txid string) (int, error)
	// UnconfirmedAncestorSet, when set, returns the deduplicated set of
	// unconfirmed ancestor txids (including txid itself) so multi-input coin
	// selection deduplicates shared ancestors across inputs.
	UnconfirmedAncestorSet func(txid string) ([]string, error)
	// OnBroadcast, when set, is invoked right after BroadcastFn succeeds with
	// the txid and raw tx hex so callers can retain and rebroadcast the tx if a
	// reorganization evicts it from the mempool.
	OnBroadcast func(txid, txHex string)

	// lastReq is the taker's own most recent proposer SwapRequest. ProposerFinalize
	// validates the maker-returned SwapAccept against it before signing, so it is
	// authentic taker-side state (never relay-supplied).
	lastReq *seqdexv1.SwapRequest
	// RejectedTxSink, when set, receives the fully co-signed tx hex the node
	// refused, so an operator can decode what was actually rejected instead of
	// reasoning from the node's one-line reason.
	RejectedTxSink func(txHex string)

	// lastConfidential records whether the last proposal was a BLINDED-book lift, so
	// ProposerFinalize can fail closed (reject a maker-returned tx that is not fully
	// blinded) before the taker signs its inputs.
	lastConfidential bool
}

// NewRealBackend builds a RealBackend with the taker's signing + blinding keys.
// The maker-side and node seams are set as fields by the deployment.
func NewRealBackend(net *network.Network, takerPriv, takerBlinding []byte) *RealBackend {
	return &RealBackend{net: net, taker: trade.NewWalletFromKey(takerPriv, takerBlinding, net)}
}

// TakerAddress returns the taker wallet's confidential address (the script to
// fund; its explicit form shares the same scriptPubKey).
func (b *RealBackend) TakerAddress() string {
	if b.taker == nil {
		return ""
	}
	return b.taker.Address()
}

// ProposerBuildRequest selects the taker's UTXOs, builds the proposer PSETv2
// (confidential or explicit per conf), and wraps it in a SwapRequest.
func (b *RealBackend) ProposerBuildRequest(req ProposalReq, conf LegConfidentiality) (*seqdexv1.SwapRequest, error) {
	if b.taker == nil || b.FetchUtxos == nil {
		return nil, errNotWired
	}
	addr := b.taker.Address()
	utxos, err := b.FetchUtxos(addr, [][]byte{b.taker.BlindingKey()})
	if err != nil {
		return nil, err
	}
	if len(utxos) == 0 {
		return nil, fmt.Errorf("taker address %s is not funded", addr)
	}
	outScript, err := seqnet.ToOutputScript(addr, b.net)
	if err != nil {
		return nil, err
	}
	// Mirror NewSwapTx's internal coin selection while capping the combined
	// unconfirmed ancestor count across all selected inputs: only the SELECTED
	// utxos become PSET inputs, so the UnblindedInputs must cover exactly those,
	// in the same order. Passing eligible (from which capped/failing coins have
	// been excluded) to NewSwapTx reproduces SelectUnspents deterministically.
	eligible, selected, err := b.selectEligibleUtxos(utxos, req.PayAmount, req.PayAsset)
	if err != nil {
		return nil, err
	}
	// The taker's posture is what its coins ARE, not what a flag says. A
	// confidential input carries blinding factors that only a blinded output can
	// absorb, so a swap spending one with every output explicit can never balance
	// (the node rejects it value in != value out). Whenever a selected coin is
	// confidential the taker's receive and change outputs are blinded with its own
	// key, whatever the flag said; the maker then sees real blinders and blinds.
	if anyConfidential(selected) {
		conf.TakerInputsConfidential = true
		conf.TakerRecvConfidential = true
	}
	// Confidential receive output gets the taker's blinding key; explicit gets nil
	// so NewSwapTx leaves the output unblinded.
	var outBlindingKey []byte
	if conf.TakerRecvConfidential {
		_, pk := btcec.PrivKeyFromBytes(b.taker.BlindingKey())
		outBlindingKey = pk.SerializeCompressed()
	}
	psetB64, err := trade.NewSwapTx(
		eligible, req.PayAsset, req.RecvAsset, req.PayAmount, req.RecvAmount,
		outScript, outBlindingKey,
	)
	if err != nil {
		return nil, err
	}
	reqBytes, err := swap.Request(swap.RequestOpts{
		AssetToSend:     req.PayAsset,
		AmountToSend:    req.PayAmount,
		AssetToReceive:  req.RecvAsset,
		AmountToReceive: req.RecvAmount,
		Transaction:     psetB64,
		UnblindedInputs: utxosToUnblinded(selected),
		FeeAsset:        req.TakerFeeAsset,
	})
	if err != nil {
		return nil, fmt.Errorf("swap.Request: %w", err)
	}
	var out seqdexv1.SwapRequest
	if err := proto.Unmarshal(reqBytes, &out); err != nil {
		return nil, err
	}
	// Remember the request so ProposerFinalize can assert the maker-returned tx
	// still pays this exact receive leg to this taker before signing.
	b.lastReq = &out
	b.lastConfidential = req.Confidential
	return &out, nil
}

// ResponderComplete runs the maker CompleteSwap (blinded or explicit per blind),
// then wraps the maker-signed PSET in a SwapAccept.
func (b *RealBackend) ResponderComplete(req *seqdexv1.SwapRequest, blind bool) (*seqdexv1.SwapAccept, error) {
	if b.CompleteSwapFn == nil {
		return nil, errNotWired
	}
	signedPSET, combined, err := b.CompleteSwapFn(req, blind)
	if err != nil {
		return nil, err
	}
	reqBytes, err := proto.Marshal(req)
	if err != nil {
		return nil, err
	}
	_, accBytes, err := swap.Accept(swap.AcceptOpts{
		Message:         reqBytes,
		Transaction:     signedPSET,
		UnblindedInputs: combined,
	})
	if err != nil {
		return nil, fmt.Errorf("swap.Accept: %w", err)
	}
	var acc seqdexv1.SwapAccept
	if err := proto.Unmarshal(accBytes, &acc); err != nil {
		return nil, err
	}
	return &acc, nil
}

// ProposerFinalize signs the taker's inputs, validates via pkg/swap.Complete,
// extracts the raw tx, and broadcasts.
func (b *RealBackend) ProposerFinalize(acc *seqdexv1.SwapAccept) (*seqdexv1.SwapComplete, string, error) {
	if b.taker == nil || b.BroadcastFn == nil {
		return nil, "", errNotWired
	}
	// SECURITY (taker theft): before signing the taker's inputs, validate the
	// maker-returned tx actually pays the taker's receive leg to the taker's own
	// script and leaves the taker's funding inputs intact. A malicious maker could
	// otherwise return a tx that drops/redirects the taker's receive output (or
	// swaps out its inputs) and steal the taker's pay leg the instant it signs.
	if b.lastReq == nil {
		return nil, "", fmt.Errorf("no prior swap request to validate the accept against")
	}
	if rid := acc.GetRequestId(); rid != "" && rid != b.lastReq.GetId() {
		return nil, "", fmt.Errorf("accept request_id %q does not match our request %q", rid, b.lastReq.GetId())
	}
	recvScript, err := seqnet.ToOutputScript(b.taker.Address(), b.net)
	if err != nil {
		return nil, "", fmt.Errorf("taker receive script: %w", err)
	}
	if err := swap.ValidateProposerReceiveV2(swap.ValidateProposerReceiveV2Opts{
		ProposerPsetBase64: b.lastReq.GetTransaction(),
		FinalPsetBase64:    acc.GetTransaction(),
		RecvScript:         recvScript,
		RecvBlindingKey:    b.taker.BlindingKey(),
		AssetR:             b.lastReq.GetAssetR(),
		AmountR:            b.lastReq.GetAmountR(),
	}); err != nil {
		return nil, "", fmt.Errorf("refusing to sign maker-returned swap: %w", err)
	}
	// Blinded-book fail-closed: for a confidential-book lift, refuse to sign unless
	// EVERY non-fee output of the maker-returned tx is blinded (both legs CT). A tx
	// with any explicit recipient output would leak the confidential leg's amount via
	// the public swap ratio.
	if b.lastConfidential && !allOutputsBlinded(acc.GetTransaction()) {
		return nil, "", fmt.Errorf("confidential book: refusing to sign a swap that is not fully blinded")
	}
	signed, err := b.taker.Sign(acc.GetTransaction())
	if err != nil {
		return nil, "", err
	}
	accBytes, err := proto.Marshal(acc)
	if err != nil {
		return nil, "", err
	}
	_, completeBytes, err := swap.Complete(swap.CompleteOpts{Message: accBytes, Transaction: signed})
	if err != nil {
		return nil, "", fmt.Errorf("swap.Complete: %w", err)
	}
	var complete seqdexv1.SwapComplete
	if err := proto.Unmarshal(completeBytes, &complete); err != nil {
		return nil, "", err
	}
	txHex, err := rawTxHex(signed)
	if err != nil {
		return nil, "", err
	}
	txid, err := b.BroadcastFn(txHex)
	if err != nil {
		if b.RejectedTxSink != nil {
			b.RejectedTxSink(txHex)
		}
		return nil, "", err
	}
	if b.OnBroadcast != nil {
		b.OnBroadcast(txid, txHex)
	}
	return &complete, txid, nil
}

// rawTxHex finalizes a fully co-signed PSETv2 and extracts the network tx hex.
func rawTxHex(signedPSET string) (string, error) {
	ptx, err := psetv2.NewPsetFromBase64(signedPSET)
	if err != nil {
		return "", err
	}
	if err := psetv2.FinalizeAll(ptx); err != nil {
		return "", err
	}
	rawTx, err := psetv2.Extract(ptx)
	if err != nil {
		return "", err
	}
	return rawTx.ToHex()
}

// utxosToUnblinded mirrors pkg/trade's proposer unblinded-input list. Confidential
// UTXOs reveal real asset/amount blinders; explicit UTXOs carry all-zero blinders
// (which the maker reads as "no blinding needed for this input").
// anyConfidential reports whether any selected coin is a confidential output.
func anyConfidential(utxos []explorer.Utxo) bool {
	for _, u := range utxos {
		if u.IsConfidential() {
			return true
		}
	}
	return false
}

func utxosToUnblinded(utxos []explorer.Utxo) []swap.UnblindedInput {
	ins := make([]swap.UnblindedInput, 0, len(utxos))
	for i, u := range utxos {
		assetBlinder := elementsutil.TxIDFromBytes(u.AssetBlinder())
		amountBlinder := elementsutil.TxIDFromBytes(u.ValueBlinder())
		if !u.IsConfidential() {
			if assetBlinder == "" && u.AssetCommitment() == "" {
				assetBlinder = zeroBlinder
			}
			if amountBlinder == "" && u.ValueCommitment() == "" {
				amountBlinder = zeroBlinder
			}
		}
		ins = append(ins, swap.UnblindedInput{
			Index:         uint32(i),
			Asset:         u.Asset(),
			Amount:        u.Value(),
			AssetBlinder:  assetBlinder,
			AmountBlinder: amountBlinder,
		})
	}
	return ins
}

func (b *RealBackend) maxUnconfirmedChain() int {
	if b.MaxUnconfirmedAncestors < 0 {
		return 0
	}
	if b.MaxUnconfirmedAncestors > 0 {
		return b.MaxUnconfirmedAncestors
	}
	return MaxUnconfirmedChain
}

func (b *RealBackend) selectEligibleUtxos(utxos []explorer.Utxo, targetAmount uint64, targetAsset string) (eligible, selected []explorer.Utxo, err error) {
	limit := b.maxUnconfirmedChain()
	if limit <= 0 || (b.UnconfirmedAncestors == nil && b.UnconfirmedAncestorSet == nil) {
		selected, _, err = explorer.SelectUnspents(utxos, targetAmount, targetAsset)
		return utxos, selected, err
	}

	depthCache := make(map[string]int)
	setCache := make(map[string][]string)
	lookup := func(txid string) (depth int, ancSet []string, ok bool) {
		if d, cached := depthCache[txid]; cached {
			return d, setCache[txid], true
		}
		if b.UnconfirmedAncestorSet != nil {
			s, lerr := b.UnconfirmedAncestorSet(txid)
			if lerr != nil {
				return 0, nil, false
			}
			setCache[txid] = s
			depthCache[txid] = len(s)
			return len(s), s, true
		}
		d, lerr := b.UnconfirmedAncestors(txid)
		if lerr != nil {
			return 0, nil, false
		}
		depthCache[txid] = d
		return d, nil, true
	}

	// Pre-filter coins that alone reach the cap or whose ancestor lookup failed
	// (e.g. an explorer 404 for a stale/evicted coin skips only that coin rather
	// than aborting the whole lift).
	eligible = make([]explorer.Utxo, 0, len(utxos))
	skipped := 0
	for _, u := range utxos {
		if u.IsConfirmed() {
			eligible = append(eligible, u)
			continue
		}
		depth, _, ok := lookup(u.Hash())
		if !ok || depth >= limit {
			skipped++
			continue
		}
		eligible = append(eligible, u)
	}

	combinedCount := func(picked []explorer.Utxo) int {
		if b.UnconfirmedAncestorSet != nil {
			union := make(map[string]struct{})
			for _, u := range picked {
				if u.IsConfirmed() {
					continue
				}
				for _, id := range setCache[u.Hash()] {
					union[id] = struct{}{}
				}
			}
			return len(union)
		}
		seen := make(map[string]struct{})
		sum := 0
		for _, u := range picked {
			if u.IsConfirmed() {
				continue
			}
			txid := u.Hash()
			if _, ok := seen[txid]; ok {
				continue
			}
			seen[txid] = struct{}{}
			sum += depthCache[txid]
		}
		return sum
	}

	// Iteratively verify the combined unconfirmed ancestor count across all
	// selected inputs; if combining multiple unconfirmed chains reaches the cap,
	// drop the deepest unconfirmed coin from eligible and retry.
	for {
		selected, _, err = explorer.SelectUnspents(eligible, targetAmount, targetAsset)
		if err != nil {
			if skipped > 0 {
				return nil, nil, fmt.Errorf("%w (%d unconfirmed UTXO(s) excluded by unconfirmed ancestor chain cap %d; wait for confirmation)",
					err, skipped, limit)
			}
			return nil, nil, err
		}
		if combinedCount(selected) < limit {
			return eligible, selected, nil
		}

		dropIdx := -1
		dropDepth := -1
		for i, u := range selected {
			if u.IsConfirmed() {
				continue
			}
			d := depthCache[u.Hash()]
			if d > dropDepth || (d == dropDepth && dropIdx >= 0 && u.Value() < selected[dropIdx].Value()) {
				dropDepth = d
				dropIdx = i
			}
		}
		if dropIdx < 0 {
			return nil, nil, fmt.Errorf("combined unconfirmed ancestor count reaches cap %d; wait for confirmation", limit)
		}
		dropHash, dropVout := selected[dropIdx].Hash(), selected[dropIdx].Index()
		nextEligible := make([]explorer.Utxo, 0, len(eligible)-1)
		removed := false
		for _, u := range eligible {
			if !removed && u.Hash() == dropHash && u.Index() == dropVout {
				removed = true
				continue
			}
			nextEligible = append(nextEligible, u)
		}
		if !removed {
			return nil, nil, fmt.Errorf("combined unconfirmed ancestor count reaches cap %d; wait for confirmation", limit)
		}
		eligible = nextEligible
		skipped++
	}
}

// EsploraUnconfirmedAncestorSet returns a lookup function that collects
// distinct unconfirmed ancestors of txid (including txid itself), bounded at
// MaxUnconfirmedChain+1 entries, using the explorer's GetTransaction endpoint.
func EsploraUnconfirmedAncestorSet(svc explorer.Service) func(txid string) ([]string, error) {
	return func(rootTxID string) ([]string, error) {
		if svc == nil || rootTxID == "" {
			return nil, nil
		}
		const walkLimit = MaxUnconfirmedChain + 1
		visited := make(map[string]struct{})
		queue := []string{rootTxID}
		out := make([]string, 0)
		for len(queue) > 0 && len(out) < walkLimit {
			cur := queue[0]
			queue = queue[1:]
			if _, seen := visited[cur]; seen {
				continue
			}
			visited[cur] = struct{}{}
			tx, err := svc.GetTransaction(cur)
			if err != nil {
				return nil, err
			}
			if tx == nil {
				return nil, fmt.Errorf("transaction %s not found", cur)
			}
			if tx.Confirmed() {
				continue
			}
			out = append(out, cur)
			for _, in := range tx.Inputs() {
				parentID := elementsutil.TxIDFromBytes(in.Hash)
				if parentID == "" {
					continue
				}
				if _, seen := visited[parentID]; !seen {
					queue = append(queue, parentID)
				}
			}
		}
		return out, nil
	}
}

// EsploraUnconfirmedAncestors returns a lookup function that counts distinct
// unconfirmed ancestors of txid (including txid itself), bounded at
// MaxUnconfirmedChain+1 steps, using the explorer's GetTransaction endpoint.
func EsploraUnconfirmedAncestors(svc explorer.Service) func(txid string) (int, error) {
	setFn := EsploraUnconfirmedAncestorSet(svc)
	return func(rootTxID string) (int, error) {
		s, err := setFn(rootTxID)
		if err != nil {
			return 0, err
		}
		return len(s), nil
	}
}
