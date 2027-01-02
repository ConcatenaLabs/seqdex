package xchain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"

	"github.com/aejkcs50/seqdex/daemon/internal/posfinality"
	"github.com/btcsuite/btcd/txscript"
)

// Chain wraps an RPC client with the higher-level operations a swap leg needs
// on one Elements-mode node: funding an HTLC P2SH output, locating the funded
// vout, fetching destination scripts, mining, broadcasting, and (for the
// Sequentia leg) reading anchor metadata.
type Chain struct {
	rpc          *RPC
	wallet       string
	lockMu       sync.Mutex
	pendingLocks map[string]string // p2sh -> verified signed tx hex (rebroadcast on retry after sendrawtransaction timeout)
}

// NewChain binds a Chain to a node and its wallet name.
func NewChain(rpc *RPC, wallet string) *Chain {
	return &Chain{rpc: rpc.WithWallet(wallet), wallet: wallet}
}

// RPC exposes the underlying wallet-scoped client (for ad-hoc calls in tests).
func (c *Chain) RPC() *RPC { return c.rpc }

// FeeExchangeRate returns the node's any-asset fee exchange rate for assetHex (the
// integer getfeeexchangerates publishes: the asset's value in native-sats x 1e8),
// and whether a positive rate is published. The rate map may be keyed by human
// label (asset registry) rather than hex, so resolve labels via dumpassetlabels.
// Returns (0,false) on any RPC error / missing asset / non-positive rate so callers
// fall back to the native fee. Used to size an asset-denominated fee so its
// native-equivalent value stays within the node's relay fee bounds (maxfeerate).
func (c *Chain) FeeExchangeRate(assetHex string) (uint64, bool) {
	rate, ok, _ := c.FeeExchangeRateErr(assetHex)
	return rate, ok
}

// FeeExchangeRateErr is FeeExchangeRate that tells "the node could not be asked"
// apart from "the node lists no positive rate for this asset". A fee sized on a
// transient RPC failure as if the asset were unlisted would fall through to some
// flat or 1:1 assumption, which for any asset, the native one included, is not its
// value; callers that size fees must retry or refuse on err rather than guess.
func (c *Chain) FeeExchangeRateErr(assetHex string) (rate uint64, listed bool, err error) {
	var rates map[string]int64
	if err := c.rpc.Call(&rates, "getfeeexchangerates"); err != nil {
		return 0, false, err
	}
	want := strings.ToLower(assetHex)
	var labels map[string]string // label -> hex; nil if the node has no registry
	_ = c.rpc.Call(&labels, "dumpassetlabels")
	for key, rate := range rates {
		if rate <= 0 {
			continue
		}
		if strings.ToLower(key) == want {
			return uint64(rate), true, nil
		}
		if hexForLabel, ok := labels[key]; ok && strings.ToLower(hexForLabel) == want {
			return uint64(rate), true, nil
		}
	}
	return 0, false, nil
}

// BlockCount returns the current chain height.
func (c *Chain) BlockCount() (int64, error) {
	var n int64
	return n, c.rpc.Call(&n, "getblockcount")
}

// P2SHAddress asks the node to derive the P2SH address for a redeemScript.
// Using the node's own decodescript avoids any address-prefix mismatch between
// btcd/go-elements encodings and the node's network parameters.
func (c *Chain) P2SHAddress(redeemScript []byte) (string, error) {
	var res struct {
		P2SH string `json:"p2sh"`
	}
	if err := c.rpc.Call(&res, "decodescript", toHex(redeemScript)); err != nil {
		return "", err
	}
	if res.P2SH == "" {
		return "", fmt.Errorf("decodescript returned no p2sh address")
	}
	return res.P2SH, nil
}

// Outpoint identifies a transaction input or output.
type Outpoint struct {
	TxID string `json:"txid"`
	Vout uint32 `json:"vout"`
}

// FundedHTLC is the outpoint + value + asset of a funded HTLC output.
type FundedHTLC struct {
	TxID    string
	Vout    uint32
	Amount  uint64 // atoms
	AssetID string
}

// FindHTLCUTXO scans the confirmed UTXO set for an unspent output paying the
// P2SH of `redeemScript` (scantxoutset: no wallet import, no address watching).
// The resume uses it to DISCOVER a counterparty leg that was funded on-chain but
// never announced over the courier (taker detached; maker already gave up).
// Returns (nil, nil) when the scan completes and finds nothing.
func (c *Chain) FindHTLCUTXO(redeemScript []byte) (*FundedHTLC, error) {
	p2sh, err := c.P2SHAddress(redeemScript)
	if err != nil {
		return nil, err
	}
	return c.findHTLCUTXOAt(p2sh)
}

// findHTLCUTXOAt is FindHTLCUTXO for an already-derived P2SH address.
func (c *Chain) findHTLCUTXOAt(p2sh string) (*FundedHTLC, error) {
	var scan struct {
		Success  bool `json:"success"`
		Unspents []struct {
			TxID   string      `json:"txid"`
			Vout   uint32      `json:"vout"`
			Amount json.Number `json:"amount"`
			Asset  string      `json:"asset"`
		} `json:"unspents"`
	}
	if err := c.rpc.Call(&scan, "scantxoutset", "start", []interface{}{"addr(" + p2sh + ")"}); err != nil {
		return nil, err
	}
	if !scan.Success {
		return nil, fmt.Errorf("scantxoutset did not complete")
	}
	if len(scan.Unspents) == 0 {
		return nil, nil
	}
	u := scan.Unspents[0]
	return &FundedHTLC{TxID: u.TxID, Vout: u.Vout,
		Amount: coinsToAtoms(u.Amount), AssetID: u.Asset}, nil
}

// locateFundedHTLC is the dry-locate that makes LockHTLC idempotent: a funding
// this wallet already sent to the HTLC's P2SH (still unspent), whether it is in
// the mempool or confirmed. A funding broadcast can succeed on the node while
// the HTTP reply times out, and a retry would otherwise fund the same
// deterministic P2SH a second time — two outputs the counterparty could claim
// with one preimage. Any lookup error fails closed: better to not fund than to
// fund twice.
func (c *Chain) locateFundedHTLC(p2sh, spkHex string) (*FundedHTLC, error) {
	var txns []struct {
		TxID     string `json:"txid"`
		Address  string `json:"address"`
		Category string `json:"category"`
	}
	for skip := 0; skip < 10000; skip += 1000 {
		var page []struct {
			TxID     string `json:"txid"`
			Address  string `json:"address"`
			Category string `json:"category"`
		}
		if err := c.rpc.Call(&page, "listtransactions", "*", 1000, skip, true); err != nil {
			return nil, fmt.Errorf("listtransactions: %w", err)
		}
		txns = append(txns, page...)
		if len(page) < 1000 {
			break
		}
	}
	seen := map[string]bool{}
	for _, tx := range txns {
		if tx.Address != p2sh || (tx.Category != "send" && tx.Category != "") || seen[tx.TxID] {
			continue
		}
		seen[tx.TxID] = true
		var raw struct {
			Vout []struct {
				Value        json.Number `json:"value"`
				Asset        string      `json:"asset"`
				N            uint32      `json:"n"`
				ScriptPubKey struct {
					Hex string `json:"hex"`
				} `json:"scriptPubKey"`
			} `json:"vout"`
		}
		if err := c.rpc.Call(&raw, "getrawtransaction", tx.TxID, true); err != nil {
			return nil, fmt.Errorf("getrawtransaction %s: %w", tx.TxID, err)
		}
		for _, v := range raw.Vout {
			if v.ScriptPubKey.Hex != spkHex {
				continue
			}
			var utxo *struct {
				Confirmations int `json:"confirmations"`
			}
			if err := c.rpc.Call(&utxo, "gettxout", tx.TxID, v.N, true); err != nil {
				return nil, fmt.Errorf("gettxout %s:%d: %w", tx.TxID, v.N, err)
			}
			if utxo != nil {
				return &FundedHTLC{TxID: tx.TxID, Vout: v.N, Amount: coinsToAtoms(v.Value), AssetID: v.Asset}, nil
			}
			// This wallet already funded this deterministic P2SH and the output
			// is now spent (e.g. claimed by the counterparty). Never fund the
			// same redeem script a second time.
			return nil, fmt.Errorf("HTLC %s was already funded in %s:%d and spent; refusing to fund again", p2sh, tx.TxID, v.N)
		}
	}
	return c.findHTLCUTXOAt(p2sh)
}

// htlcLockRPCArgs holds the RPC parameters for constructing and funding a final
// Sequentia HTLC lock transaction: locktime 0, non-RBF (replaceable false), and
// an explicit fee asset.
type htlcLockRPCArgs struct {
	Outputs     []map[string]interface{}
	Locktime    uint32
	Replaceable bool
	FundOptions map[string]interface{}
}

// isHex64 reports whether s is a 64-character hexadecimal asset identifier.
func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// htlcLockArgs builds the createrawtransaction outputs and fundrawtransaction
// options for funding an HTLC. Sequentia has an open fee market, so a funding
// transaction whose fee asset nothing determines must name it; the locked asset
// pays its own fee ("bitcoin" when assetHex is "" or "bitcoin", where the
// output omits "asset" so ConstructTransaction uses the chain's policy asset).
//
// The lock is built with locktime 0 and replaceable false (nSequence 0xfffffffe)
// so it stays final and non-replaceable across a Sequentia reorganization driven
// by a Bitcoin reorganization: sendtoaddress applies anti-fee-sniping locktimes
// that can exceed a post-reorg tip and prevent immediate mempool re-entry, while
// Sequentia's send RPC does not blind confidential wallet change outputs.
func htlcLockArgs(p2sh, amountCoins, assetHex string) htlcLockRPCArgs {
	out := map[string]interface{}{p2sh: amountCoins}
	feeAsset := "bitcoin"
	if assetHex != "" && assetHex != "bitcoin" {
		out["asset"] = assetHex
		feeAsset = assetHex
	}
	return htlcLockRPCArgs{
		Outputs:     []map[string]interface{}{out},
		Locktime:    0,
		Replaceable: false,
		FundOptions: map[string]interface{}{
			"replaceable":  false,
			"lockUnspents": false,
			"fee_asset":    feeAsset,
		},
	}
}

// resolveLockAssetHex normalizes assetLabel into either "" (pegged bitcoin, so
// ConstructTransaction uses the chain's policy asset) or a 64-char lowercase
// hex asset ID. Non-hex labels are resolved via dumpassetlabels.
func (c *Chain) resolveLockAssetHex(assetLabel string) (string, error) {
	if assetLabel == "" || strings.EqualFold(assetLabel, "bitcoin") {
		return "", nil
	}
	if isHex64(assetLabel) {
		return strings.ToLower(assetLabel), nil
	}
	var labels map[string]string
	if err := c.rpc.Call(&labels, "dumpassetlabels"); err != nil {
		return "", fmt.Errorf("resolve asset label %q via dumpassetlabels: %w", assetLabel, err)
	}
	hexID, ok := labels[assetLabel]
	if !ok || !isHex64(hexID) {
		return "", fmt.Errorf("unknown asset label %q", assetLabel)
	}
	return strings.ToLower(hexID), nil
}

// LockHTLC pays `amountCoins` (a decimal string, e.g. "10") of the given asset
// to the HTLC's P2SH address and returns the funded outpoint. assetLabel may be
// "" or "bitcoin" to pay the chain's default (pegged "bitcoin") asset, a
// 64-char hex asset ID, or a registered asset label.
//
// Funding uses createrawtransaction (locktime 0, replaceable false) ->
// fundrawtransaction (replaceable false, lockUnspents false, explicit fee_asset) ->
// blindrawtransaction (ignoreblindfail true) -> signrawtransactionwithwallet ->
// decoderawtransaction finality & explicit-output verification ->
// sendrawtransaction so the emitted lock is verified final (locktime 0,
// non-RBF, explicit P2SH output) before broadcast.
func (c *Chain) LockHTLC(redeemScript []byte, amountCoins, assetLabel string) (*FundedHTLC, error) {
	return c.LockHTLCWithHook(redeemScript, amountCoins, assetLabel, nil)
}

// LockHTLCWithHook is LockHTLC with an optional beforeBroadcast hook invoked
// after the funding transaction is built, signed, and verified, immediately
// before sendrawtransaction. If beforeBroadcast returns an error, the
// transaction is not broadcast and the error is returned.
func (c *Chain) LockHTLCWithHook(redeemScript []byte, amountCoins, assetLabel string, beforeBroadcast func(*FundedHTLC, []Outpoint) error) (*FundedHTLC, error) {
	c.lockMu.Lock()
	defer c.lockMu.Unlock()

	wantAtoms := coinsToAtoms(json.Number(amountCoins))
	if wantAtoms == 0 {
		return nil, fmt.Errorf("lock HTLC: invalid non-positive amount %q", amountCoins)
	}
	assetHex, err := c.resolveLockAssetHex(assetLabel)
	if err != nil {
		return nil, err
	}
	wantAsset := assetHex
	if wantAsset == "" {
		wantAsset, err = c.PeggedAsset()
		if err != nil {
			return nil, fmt.Errorf("lock HTLC: resolve pegged asset: %w", err)
		}
	}

	p2sh, err := c.P2SHAddress(redeemScript)
	if err != nil {
		return nil, err
	}
	// The funding scriptPubKey we must match in the tx outputs.
	var va struct {
		ScriptPubKey string `json:"scriptPubKey"`
	}
	if err := c.rpc.Call(&va, "validateaddress", p2sh); err != nil {
		return nil, err
	}
	if va.ScriptPubKey == "" {
		return nil, fmt.Errorf("lock HTLC: validateaddress returned empty scriptPubKey for %s", p2sh)
	}

	// Idempotency: a funding of this exact script already sent by this wallet and
	// still unspent is adopted instead of funding the P2SH a second time,
	// provided it is final, explicit, and matches the requested amount and asset.
	if prior, err := c.locateFundedHTLC(p2sh, va.ScriptPubKey); err != nil {
		return nil, fmt.Errorf("lock HTLC: cannot establish whether it is already funded: %w", err)
	} else if prior != nil {
		if prior.Amount == 0 || prior.AssetID == "" {
			return nil, fmt.Errorf("lock HTLC: prior output %s:%d is missing explicit amount or asset", prior.TxID, prior.Vout)
		}
		if prior.Amount != wantAtoms {
			return nil, fmt.Errorf("lock HTLC: prior output %s:%d amount %d != requested %d", prior.TxID, prior.Vout, prior.Amount, wantAtoms)
		}
		if !strings.EqualFold(prior.AssetID, wantAsset) {
			return nil, fmt.Errorf("lock HTLC: prior output %s:%d asset %s != requested %s", prior.TxID, prior.Vout, prior.AssetID, wantAsset)
		}
		var priorTx struct {
			Locktime uint32 `json:"locktime"`
			Vin      []struct {
				Sequence uint32 `json:"sequence"`
			} `json:"vin"`
		}
		if err := c.rpc.Call(&priorTx, "getrawtransaction", prior.TxID, true); err != nil {
			return nil, fmt.Errorf("lock HTLC: verify prior lock finality %s: %w", prior.TxID, err)
		}
		if priorTx.Locktime != 0 {
			return nil, fmt.Errorf("lock HTLC: prior lock %s has non-zero locktime %d", prior.TxID, priorTx.Locktime)
		}
		if len(priorTx.Vin) == 0 {
			return nil, fmt.Errorf("lock HTLC: prior lock %s has no inputs", prior.TxID)
		}
		for i, in := range priorTx.Vin {
			if in.Sequence < 0xfffffffe {
				return nil, fmt.Errorf("lock HTLC: prior lock %s vin[%d] sequence 0x%08x signals RBF", prior.TxID, i, in.Sequence)
			}
		}
		if beforeBroadcast != nil {
			if err := beforeBroadcast(prior, nil); err != nil {
				return nil, err
			}
		}
		delete(c.pendingLocks, p2sh)
		return prior, nil
	}

	// If a previous attempt signed a verified tx for this P2SH and timed out
	// during sendrawtransaction before the wallet noticed it, rebroadcast that
	// exact tx instead of building a second funding transaction.
	signedHex := c.pendingLocks[p2sh]
	if signedHex == "" {
		args := htlcLockArgs(p2sh, amountCoins, assetHex)

		var rawHex string
		if err := c.rpc.Call(&rawHex, "createrawtransaction", []interface{}{}, args.Outputs, args.Locktime, args.Replaceable); err != nil {
			return nil, err
		}
		var funded struct {
			Hex string `json:"hex"`
		}
		if err := c.rpc.Call(&funded, "fundrawtransaction", rawHex, args.FundOptions); err != nil {
			return nil, err
		}
		if funded.Hex == "" {
			return nil, fmt.Errorf("fundrawtransaction returned empty hex")
		}
		var blindedHex string
		if err := c.rpc.Call(&blindedHex, "blindrawtransaction", funded.Hex, true); err != nil {
			return nil, err
		}
		if blindedHex == "" {
			return nil, fmt.Errorf("blindrawtransaction returned empty hex")
		}
		var signed struct {
			Hex      string `json:"hex"`
			Complete bool   `json:"complete"`
			Errors   []struct {
				Error string `json:"error"`
			} `json:"errors"`
		}
		if err := c.rpc.Call(&signed, "signrawtransactionwithwallet", blindedHex); err != nil {
			return nil, err
		}
		if !signed.Complete || signed.Hex == "" {
			if len(signed.Errors) > 0 && signed.Errors[0].Error != "" {
				return nil, fmt.Errorf("signrawtransactionwithwallet incomplete (complete=%v): %s", signed.Complete, signed.Errors[0].Error)
			}
			return nil, fmt.Errorf("signrawtransactionwithwallet incomplete (complete=%v, empty_hex=%v)", signed.Complete, signed.Hex == "")
		}
		signedHex = signed.Hex
	}

	// Verify finality (including non-replaceable unconfirmed ancestors) and
	// explicit HTLC output on the signed transaction before broadcasting so a
	// node cannot silently emit a timelocked, replaceable, or blinded lock.
	var decoded struct {
		Txid     string `json:"txid"`
		Locktime uint32 `json:"locktime"`
		Vin      []struct {
			Txid     string `json:"txid"`
			Vout     uint32 `json:"vout"`
			Sequence uint32 `json:"sequence"`
		} `json:"vin"`
		Vout []struct {
			Value        json.Number `json:"value"`
			Asset        string      `json:"asset"`
			N            uint32      `json:"n"`
			ScriptPubKey struct {
				Hex string `json:"hex"`
			} `json:"scriptPubKey"`
		} `json:"vout"`
	}
	if err := c.rpc.Call(&decoded, "decoderawtransaction", signedHex); err != nil {
		return nil, fmt.Errorf("decoderawtransaction before broadcast: %w", err)
	}
	if decoded.Txid == "" {
		return nil, fmt.Errorf("decoderawtransaction returned empty txid; refusing to broadcast")
	}
	if decoded.Locktime != 0 {
		return nil, fmt.Errorf("signed HTLC lock has non-zero locktime %d; refusing to broadcast", decoded.Locktime)
	}
	if len(decoded.Vin) == 0 {
		return nil, fmt.Errorf("signed HTLC lock has no inputs; refusing to broadcast")
	}
	checkedParents := make(map[string]bool, len(decoded.Vin))
	for i, in := range decoded.Vin {
		if in.Sequence < 0xfffffffe {
			return nil, fmt.Errorf("signed HTLC lock vin[%d] sequence 0x%08x signals RBF; refusing to broadcast", i, in.Sequence)
		}
		if in.Txid == "" || checkedParents[in.Txid] {
			continue
		}
		checkedParents[in.Txid] = true
		var parentConfs int64
		var parentUtxo *struct {
			Confirmations int64 `json:"confirmations"`
		}
		if err := c.rpc.Call(&parentUtxo, "gettxout", in.Txid, in.Vout, true); err != nil {
			return nil, fmt.Errorf("verify parent %s:%d finality before broadcast: %w", in.Txid, in.Vout, err)
		}
		if parentUtxo != nil {
			parentConfs = parentUtxo.Confirmations
		} else {
			var parentRaw struct {
				Confirmations int64 `json:"confirmations"`
			}
			if err := c.rpc.Call(&parentRaw, "getrawtransaction", in.Txid, true); err != nil {
				return nil, fmt.Errorf("verify parent %s finality before broadcast: %w", in.Txid, err)
			}
			parentConfs = parentRaw.Confirmations
		}
		if parentConfs <= 0 {
			var mp struct {
				BIP125Replaceable bool `json:"bip125-replaceable"`
			}
			if err := c.rpc.Call(&mp, "getmempoolentry", in.Txid); err != nil {
				return nil, fmt.Errorf("verify unconfirmed parent %s mempool replaceability: %w", in.Txid, err)
			}
			if mp.BIP125Replaceable {
				return nil, fmt.Errorf("signed HTLC lock spends unconfirmed replaceable ancestor %s; refusing to broadcast", in.Txid)
			}
		}
	}
	var matchedOut *FundedHTLC
	for _, v := range decoded.Vout {
		if v.ScriptPubKey.Hex != va.ScriptPubKey {
			continue
		}
		if matchedOut != nil {
			return nil, fmt.Errorf("signed HTLC lock has multiple outputs for %s; refusing to broadcast", p2sh)
		}
		gotAtoms := coinsToAtoms(v.Value)
		if v.Value == "" || gotAtoms != wantAtoms || v.Asset == "" {
			return nil, fmt.Errorf("signed HTLC output vout %d is blinded or has unexpected amount/asset (value=%q asset=%q); refusing to broadcast", v.N, v.Value, v.Asset)
		}
		if !strings.EqualFold(v.Asset, wantAsset) {
			return nil, fmt.Errorf("signed HTLC output vout %d asset %s != requested %s; refusing to broadcast", v.N, v.Asset, wantAsset)
		}
		matchedOut = &FundedHTLC{
			TxID:    decoded.Txid,
			Vout:    v.N,
			Amount:  gotAtoms,
			AssetID: v.Asset,
		}
	}
	if matchedOut == nil {
		return nil, fmt.Errorf("signed HTLC lock missing output for %s; refusing to broadcast", p2sh)
	}

	if beforeBroadcast != nil {
		inputs := make([]Outpoint, 0, len(decoded.Vin))
		for _, in := range decoded.Vin {
			inputs = append(inputs, Outpoint{TxID: in.Txid, Vout: in.Vout})
		}
		if err := beforeBroadcast(matchedOut, inputs); err != nil {
			return nil, err
		}
	}

	if c.pendingLocks == nil {
		c.pendingLocks = make(map[string]string)
	}
	c.pendingLocks[p2sh] = signedHex

	var txid string
	if err := c.rpc.Call(&txid, "sendrawtransaction", signedHex); err != nil {
		// If the node already accepted this exact transaction (e.g. a previous
		// sendrawtransaction timed out after mempool acceptance), recover its
		// txid instead of leaving the caller stuck or double-funding.
		var utxo *struct {
			Confirmations int `json:"confirmations"`
		}
		if gerr := c.rpc.Call(&utxo, "gettxout", decoded.Txid, matchedOut.Vout, true); gerr == nil && utxo != nil {
			delete(c.pendingLocks, p2sh)
			return matchedOut, nil
		}
		// Only drop the cached tx when the node returned a definite JSON-RPC
		// rejection AND confirms decoded.Txid is absent from chain/mempool
		// (-5). If it exists (already mined/spent), fail closed without
		// dropping safety; on transport errors keep the cached tx so a retry
		// rebroadcasts the same tx rather than double-funding.
		var re *rpcErr
		if errors.As(err, &re) {
			var probe json.RawMessage
			perr := c.rpc.Call(&probe, "getrawtransaction", decoded.Txid, false)
			var pre *rpcErr
			if errors.As(perr, &pre) && pre.Code == -5 {
				delete(c.pendingLocks, p2sh)
			}
		}
		return nil, err
	}
	if txid == "" {
		return nil, fmt.Errorf("sendrawtransaction returned empty txid")
	}
	if !strings.EqualFold(txid, decoded.Txid) {
		return nil, fmt.Errorf("sendrawtransaction txid %s != decoded txid %s", txid, decoded.Txid)
	}
	delete(c.pendingLocks, p2sh)
	return matchedOut, nil
}

// NewDestScript returns a fresh address' scriptPubKey to receive a redeem/refund.
func (c *Chain) NewDestScript() ([]byte, error) {
	var addr string
	if err := c.rpc.Call(&addr, "getnewaddress"); err != nil {
		return nil, err
	}
	return c.addressScript(addr)
}

func (c *Chain) addressScript(addr string) ([]byte, error) {
	spk, err := c.AddressScriptPubKey(addr)
	if err != nil {
		return nil, err
	}
	if spk == "" {
		return nil, fmt.Errorf("validateaddress returned an empty destination script")
	}
	return fromHex(spk)
}

// Broadcast submits a raw tx hex and returns its txid.
func (c *Chain) Broadcast(rawHex string) (string, error) {
	var txid string
	return txid, c.rpc.Call(&txid, "sendrawtransaction", rawHex)
}

// DefiniteBroadcastRejectionError wraps a sendrawtransaction error that was
// verified once to be a definite local rejection (tx absent from mempool,
// chain, and wallet, with its funding inputs consistent with non-confirmation)
// after any local coin locks were released.
type DefiniteBroadcastRejectionError struct {
	TxID string
	Err  error
}

func (e *DefiniteBroadcastRejectionError) Error() string { return e.Err.Error() }
func (e *DefiniteBroadcastRejectionError) Unwrap() error { return e.Err }

// isDefiniteRejectionCode reports whether code is a genuine Bitcoin/Elements
// sendrawtransaction rejection code (TX decode error, verification error, or
// policy/mempool rejection), excluding internal/warmup/already-in-chain codes.
func isDefiniteRejectionCode(code int) bool {
	return code == -22 || code == -25 || code == -26
}

// IsDefiniteBroadcastRejection reports whether err is a definite JSON-RPC
// rejection from sendrawtransaction AND probing the node confirms txid is
// absent from the mempool, txindex/chain (-5), and wallet active chain.
// Returns false on transport/timeout errors or if txid may already be present,
// so callers retain recovery material whenever exposure cannot be ruled out.
func (c *Chain) IsDefiniteBroadcastRejection(txid string, err error) bool {
	return c.IsDefiniteBroadcastRejectionWithInputs(txid, nil, err)
}

// IsDefiniteBroadcastRejectionWithInputs is IsDefiniteBroadcastRejection that,
// when inputs are provided, also requires consensus evidence via gettxout on
// the funding inputs (at least one input still unspent in the UTXO set) so a
// txindex=0 node cannot misclassify an already-mined transaction as rejected.
func (c *Chain) IsDefiniteBroadcastRejectionWithInputs(txid string, inputs []Outpoint, err error) bool {
	if txid == "" || err == nil {
		return false
	}
	var re *rpcErr
	if !errors.As(err, &re) || !isDefiniteRejectionCode(re.Code) {
		return false
	}
	var mpEntry json.RawMessage
	mpErr := c.rpc.Call(&mpEntry, "getmempoolentry", txid)
	var mpRE *rpcErr
	if !errors.As(mpErr, &mpRE) || mpRE.Code != -5 {
		return false
	}
	var probe json.RawMessage
	perr := c.rpc.Call(&probe, "getrawtransaction", txid, false)
	var pre *rpcErr
	if !errors.As(perr, &pre) || pre.Code != -5 {
		return false
	}
	var wtx struct {
		Confirmations int64 `json:"confirmations"`
	}
	werr := c.rpc.Call(&wtx, "gettransaction", txid)
	if werr == nil {
		if wtx.Confirmations >= 0 {
			return false
		}
	} else {
		var wre *rpcErr
		if !errors.As(werr, &wre) || wre.Code != -5 {
			return false
		}
	}
	if len(inputs) > 0 {
		anyUnspent := false
		for _, in := range inputs {
			if in.TxID == "" {
				continue
			}
			var utxo *struct {
				Confirmations int `json:"confirmations"`
			}
			if gerr := c.rpc.Call(&utxo, "gettxout", in.TxID, in.Vout, true); gerr != nil {
				return false
			}
			if utxo != nil {
				anyUnspent = true
				break
			}
		}
		if !anyUnspent {
			// All inputs are spent; verify at least one was spent by a different tx.
			anyOtherSpender := false
			for _, in := range inputs {
				if in.TxID == "" {
					continue
				}
				info, serr := c.SpenderInfo(in.TxID, in.Vout)
				if serr != nil || info == nil || info.TxID == "" {
					continue
				}
				if strings.EqualFold(info.TxID, txid) {
					return false
				}
				anyOtherSpender = true
				break
			}
			if !anyOtherSpender {
				return false
			}
		}
	}
	return true
}

// TryBroadcast is like Broadcast but returns the node's rejection error (used by
// the negative refund-before-timeout test).
func (c *Chain) TryBroadcast(rawHex string) (string, error) {
	return c.Broadcast(rawHex)
}

// Mine generates n regtest blocks to a fresh address in this wallet.
func (c *Chain) Mine(n int) error {
	return c.mineTo(n, "")
}

// Check the network before touching the keypool. Claims and refunds already
// have a wallet address that can receive the regtest block reward.
func (c *Chain) mineTo(n int, addr string) error {
	var info struct {
		Chain string `json:"chain"`
	}
	if err := c.rpc.Call(&info, "getblockchaininfo"); err != nil {
		return err
	}
	if info.Chain != "elementsregtest" && info.Chain != "regtest" {
		return fmt.Errorf("mining disabled on chain %q", info.Chain)
	}
	if addr == "" {
		if err := c.rpc.Call(&addr, "getnewaddress"); err != nil {
			return err
		}
	}
	var hashes []string
	return c.rpc.Call(&hashes, "generatetoaddress", n, addr)
}

// BestBlockHash returns the current tip hash.
func (c *Chain) BestBlockHash() (string, error) {
	var h string
	return h, c.rpc.Call(&h, "getbestblockhash")
}

// InMempool reports whether txid is currently in the node's mempool.
func (c *Chain) InMempool(txid string) (bool, error) {
	if txid == "" {
		return false, nil
	}
	var entry json.RawMessage
	err := c.rpc.Call(&entry, "getmempoolentry", txid)
	if err == nil {
		return true, nil
	}
	if IsRPCErrorCode(err, -5) {
		return false, nil
	}
	return false, err
}

// Confirmations returns a wallet tx's confirmation count.
func (c *Chain) Confirmations(txid string) (int, error) {
	var tx struct {
		Confirmations int `json:"confirmations"`
	}
	if err := c.rpc.Call(&tx, "gettransaction", txid); err != nil {
		return 0, err
	}
	return tx.Confirmations, nil
}

// TxConfirmations returns a tx's confirmation count, working on both
// -txindex=1 and -txindex=0 nodes (falling back from getrawtransaction to
// wallet gettransaction and blockhash header lookup when -txindex is off).
// Returns 0 if unconfirmed.
func (c *Chain) TxConfirmations(txid string) (int, error) {
	var raw struct {
		Confirmations int `json:"confirmations"`
	}
	errRaw := c.rpc.Call(&raw, "getrawtransaction", txid, true)
	if errRaw == nil {
		return raw.Confirmations, nil
	}
	if IsRPCErrorCode(errRaw, -5) {
		var gt struct {
			Confirmations int    `json:"confirmations"`
			BlockHash     string `json:"blockhash"`
		}
		if errW := c.rpc.Call(&gt, "gettransaction", txid); errW == nil {
			if gt.Confirmations > 0 && gt.BlockHash != "" {
				if active, aerr := c.BlockOnActiveChain(gt.BlockHash); aerr == nil && !active {
					return 0, nil
				}
			}
			return gt.Confirmations, nil
		}
		if bh, berr := c.BlockHashOfTx(txid); berr == nil && bh != "" {
			if confs, cerr := c.blockHeaderActiveConfs(bh); cerr == nil {
				return confs, nil
			}
		}
	}
	return 0, errRaw
}

func (c *Chain) blockHeaderActiveConfs(blockHash string) (int, error) {
	if blockHash == "" {
		return 0, nil
	}
	var hdr struct {
		Confirmations int `json:"confirmations"`
	}
	if err := c.rpc.Call(&hdr, "getblockheader", blockHash); err != nil {
		return 0, err
	}
	if hdr.Confirmations <= 0 {
		return 0, nil
	}
	return hdr.Confirmations, nil
}

// TxActiveConfirmations returns active-chain confirmations of txid (0 if
// unconfirmed, orphaned, or absent), working on both -txindex=1 and -txindex=0
// Sequentia nodes.
func (c *Chain) TxActiveConfirmations(txid string) (int, error) {
	return c.TxActiveConfirmationsInBlock(txid, "")
}

// TxActiveConfirmationsInBlock is TxActiveConfirmations with an optional
// confirming blockHash hint (used when the caller already located txid in a
// block scan on a -txindex=0 node).
func (c *Chain) TxActiveConfirmationsInBlock(txid, blockHash string) (int, error) {
	if txid == "" {
		return 0, nil
	}
	if blockHash != "" {
		return c.blockHeaderActiveConfs(blockHash)
	}
	var raw struct {
		Confirmations int    `json:"confirmations"`
		BlockHash     string `json:"blockhash"`
	}
	errRaw := c.rpc.Call(&raw, "getrawtransaction", txid, true)
	if errRaw == nil {
		if raw.Confirmations <= 0 || raw.BlockHash == "" {
			return 0, nil
		}
		active, aerr := c.BlockOnActiveChain(raw.BlockHash)
		if aerr != nil {
			return 0, aerr
		}
		if !active {
			return 0, nil
		}
		return raw.Confirmations, nil
	}
	var gt struct {
		Confirmations int    `json:"confirmations"`
		BlockHash     string `json:"blockhash"`
	}
	errW := c.rpc.Call(&gt, "gettransaction", txid)
	if errW == nil {
		if gt.Confirmations <= 0 || gt.BlockHash == "" {
			return 0, nil
		}
		active, aerr := c.BlockOnActiveChain(gt.BlockHash)
		if aerr != nil {
			return 0, aerr
		}
		if !active {
			return 0, nil
		}
		return gt.Confirmations, nil
	}
	if bh, berr := c.BlockHashOfTx(txid); berr == nil && bh != "" {
		return c.blockHeaderActiveConfs(bh)
	}
	if IsRPCErrorCode(errRaw, -5) && IsRPCErrorCode(errW, -5) {
		return 0, nil
	}
	if !IsRPCErrorCode(errRaw, -5) {
		return 0, errRaw
	}
	return 0, errW
}

// ChainOutput is a tx output's value/asset/scriptPubKey, as the maker needs it
// to verify the taker's BTC-leg funding.
type ChainOutput struct {
	ValueAtoms      uint64
	AssetID         string
	ScriptPubKeyHex string
}

// OutputUnspent reports whether (txid, vout) is in the UTXO set (mempool-aware).
func (c *Chain) OutputUnspent(txid string, vout uint32) (bool, error) {
	var utxo *struct {
		Confirmations int `json:"confirmations"`
	}
	if err := c.rpc.Call(&utxo, "gettxout", txid, vout, true); err != nil {
		return false, err
	}
	return utxo != nil, nil
}

// OutputAt returns the (txid, vout) output of any on-chain tx.
func (c *Chain) OutputAt(txid string, vout uint32) (*ChainOutput, error) {
	var raw struct {
		Vout []struct {
			Value        json.Number `json:"value"`
			Asset        string      `json:"asset"`
			N            uint32      `json:"n"`
			ScriptPubKey struct {
				Hex string `json:"hex"`
			} `json:"scriptPubKey"`
		} `json:"vout"`
	}
	if err := c.rpc.Call(&raw, "getrawtransaction", txid, true); err != nil {
		return nil, err
	}
	for _, v := range raw.Vout {
		if v.N == vout {
			return &ChainOutput{
				ValueAtoms:      coinsToAtoms(v.Value),
				AssetID:         v.Asset,
				ScriptPubKeyHex: v.ScriptPubKey.Hex,
			}, nil
		}
	}
	return nil, fmt.Errorf("tx %s has no vout %d", txid, vout)
}

// AddressScriptPubKey returns the hex scriptPubKey the node derives for an
// address (used to match the HTLC P2SH against the funded output).
func (c *Chain) AddressScriptPubKey(addr string) (string, error) {
	var va struct {
		ScriptPubKey string `json:"scriptPubKey"`
	}
	if err := c.rpc.Call(&va, "validateaddress", addr); err != nil {
		return "", err
	}
	return va.ScriptPubKey, nil
}

// SpendInfo describes the transaction that spent an outpoint.
type SpendInfo struct {
	TxID        string
	BlockHash   string   // "" when the spender is currently in the mempool
	Witness     [][]byte // decoded txinwitness of the spending input, when present
	WitnessSeen bool     // true when the RPC response included the txinwitness field
}

// SpenderOf reports the txid that spent the given outpoint, or "" if it is still
// unspent. The maker uses this to detect the taker's SEQ-leg claim: when the
// SEQ-leg output is spent, the spender's scriptSig carries the preimage.
//
// It uses gettxout (which returns null once an outpoint is spent) to learn that
// a spend happened, then scans the mempool and every block from the one that
// made the outpoint to the tip for the spender.
func (c *Chain) SpenderOf(txid string, vout uint32) (string, error) {
	info, err := c.SpenderInfo(txid, vout)
	if err != nil || info == nil {
		return "", err
	}
	return info.TxID, nil
}

// SpenderInfo locates the transaction that spent (txid, vout) and returns its
// txid, confirming block hash (empty when in the mempool), and spending-input
// witness when reported by the node. Returns (nil, nil) while the outpoint is
// still unspent.
func (c *Chain) SpenderInfo(txid string, vout uint32) (*SpendInfo, error) {
	return c.SpenderInfoSince(txid, vout, "")
}

// SpenderInfoSince is SpenderInfo with an optional fallback block hash hint
// used when BlockHashOfTx cannot locate the coin's creating block (for example
// a non-wallet transaction on a node without -txindex). The hint block is used
// only when getblockheader confirms it is on the active chain.
func (c *Chain) SpenderInfoSince(txid string, vout uint32, fromBlockHash string) (*SpendInfo, error) {
	// gettxout returns null for spent (and unknown) outputs; a non-null result
	// means the outpoint is still in the UTXO set, i.e. NOT yet claimed.
	var utxo *struct {
		Confirmations int `json:"confirmations"`
	}
	if err := c.rpc.Call(&utxo, "gettxout", txid, vout, true); err != nil {
		return nil, err
	}
	if utxo != nil {
		return nil, nil // still unspent: not claimed yet
	}

	decodeWitness := func(hexItems []string) ([][]byte, error) {
		if len(hexItems) == 0 {
			return nil, nil
		}
		w := make([][]byte, 0, len(hexItems))
		for _, h := range hexItems {
			b, err := hex.DecodeString(h)
			if err != nil {
				return nil, err
			}
			w = append(w, b)
		}
		return w, nil
	}

	// 1) mempool.
	var mempool []string
	if err := c.rpc.Call(&mempool, "getrawmempool"); err == nil {
		for _, mt := range mempool {
			var raw struct {
				Vin []struct {
					TxID    string   `json:"txid"`
					Vout    uint32   `json:"vout"`
					Witness []string `json:"txinwitness"`
				} `json:"vin"`
			}
			if err := c.rpc.Call(&raw, "getrawtransaction", mt, true); err != nil {
				continue // tx may have been mined or evicted since getrawmempool
			}
			for _, in := range raw.Vin {
				if in.TxID == txid && in.Vout == vout {
					w, err := decodeWitness(in.Witness)
					if err != nil {
						return nil, fmt.Errorf("decoding witness of mempool spender %s for %s:%d: %w", mt, txid, vout, err)
					}
					return &SpendInfo{
						TxID:        mt,
						Witness:     w,
						WitnessSeen: in.Witness != nil,
					}, nil
				}
			}
		}
	}

	// 2) the blocks from the one that made the outpoint to the tip: a spend
	// comes after its coin, however long ago. Only when the coin's own block
	// cannot be read is the search a window back from the tip.
	height, err := c.BlockCount()
	if err != nil {
		return nil, err
	}
	blockHeightIfActive := func(bh string) (int64, bool) {
		if bh == "" {
			return 0, false
		}
		var hdr struct {
			Height        int64  `json:"height"`
			Confirmations *int64 `json:"confirmations"`
		}
		if err := c.rpc.Call(&hdr, "getblockheader", bh); err != nil {
			return 0, false
		}
		if hdr.Confirmations == nil || *hdr.Confirmations <= 0 {
			return 0, false
		}
		return hdr.Height, true
	}
	from, window := height-scanWindow+1, true
	if bh, err := c.BlockHashOfTx(txid); err == nil {
		if h, ok := blockHeightIfActive(bh); ok {
			from, window = h, false
		}
	}
	if window && fromBlockHash != "" {
		if h, ok := blockHeightIfActive(fromBlockHash); ok {
			from, window = h, false
		}
	}
	if from < 0 {
		from = 0
	}
	for h := from; h <= height; h++ {
		var bh string
		if err := c.rpc.Call(&bh, "getblockhash", h); err != nil {
			return nil, fmt.Errorf("getting block hash at height %d for the spender of %s:%d: %w", h, txid, vout, err)
		}
		var blk struct {
			Tx []struct {
				TxID string `json:"txid"`
				Vin  []struct {
					TxID    string   `json:"txid"`
					Vout    uint32   `json:"vout"`
					Witness []string `json:"txinwitness"`
				} `json:"vin"`
			} `json:"tx"`
		}
		if err := c.rpc.Call(&blk, "getblock", bh, 2); err != nil {
			return nil, fmt.Errorf("reading block %d for the spender of %s:%d: %w", h, txid, vout, err)
		}
		for _, bt := range blk.Tx {
			for _, in := range bt.Vin {
				if in.TxID == txid && in.Vout == vout {
					w, err := decodeWitness(in.Witness)
					if err != nil {
						return nil, fmt.Errorf("decoding witness of spender %s in block %d for %s:%d: %w", bt.TxID, h, txid, vout, err)
					}
					return &SpendInfo{
						TxID:        bt.TxID,
						BlockHash:   bh,
						Witness:     w,
						WitnessSeen: in.Witness != nil,
					}, nil
				}
			}
		}
	}
	if window {
		return nil, fmt.Errorf("outpoint %s:%d is spent but spender not found in mempool or last %d blocks", txid, vout, scanWindow)
	}
	return nil, fmt.Errorf("outpoint %s:%d is spent but spender not found in mempool or the blocks since its own (%d to %d)", txid, vout, from, height)
}

// scanWindow is how far back from the tip a spender is searched when the
// spent coin's own block cannot be read.
const scanWindow = 50

// RedeemScriptSigContains reports whether the given on-chain spend's input 0
// scriptSig asm contains the hex needle (used to prove the preimage was
// revealed on-chain, so the counterparty can read it).
func (c *Chain) RedeemScriptSigContains(txid, needleHex string) (bool, string, error) {
	var raw struct {
		Vin []struct {
			ScriptSig struct {
				Asm string `json:"asm"`
				Hex string `json:"hex"`
			} `json:"scriptSig"`
		} `json:"vin"`
	}
	if err := c.rpc.Call(&raw, "getrawtransaction", txid, true); err != nil {
		return false, "", err
	}
	if len(raw.Vin) == 0 {
		return false, "", fmt.Errorf("tx %s has no inputs", txid)
	}
	asm := raw.Vin[0].ScriptSig.Asm
	hexv := raw.Vin[0].ScriptSig.Hex
	return strings.Contains(asm, needleHex) || strings.Contains(hexv, needleHex), asm, nil
}

// ExtractPreimage reads the preimage off a redeem spend's input-0 scriptSig.
// This is the maker's secret-extraction step: the daemon watches the SEQ chain
// for the taker's claim, then recovers the preimage `s` (the data push whose
// sha256 equals the swap's hashlock H) so it can claim the BTC leg with it.
//
// It tokenizes every input's scriptSig and returns the first pushed data item
// whose SHA256 equals wantHash. Returning the raw bytes (rather than a
// contains-check) is what lets the maker actually USE the secret.
func (c *Chain) ExtractPreimage(txid string, wantHash []byte) ([]byte, error) {
	return c.ExtractPreimageInBlock(txid, "", wantHash)
}

// ExtractPreimageInBlock is ExtractPreimage with an optional blockHash hint so
// confirmed non-wallet transactions can be decoded via getrawtransaction(txid,
// true, blockhash) on -txindex=0 Sequentia nodes.
func (c *Chain) ExtractPreimageInBlock(txid, blockHash string, wantHash []byte) ([]byte, error) {
	var raw struct {
		Vin []struct {
			ScriptSig struct {
				Hex string `json:"hex"`
			} `json:"scriptSig"`
		} `json:"vin"`
	}
	var err error
	if blockHash != "" {
		err = c.rpc.Call(&raw, "getrawtransaction", txid, true, blockHash)
	} else {
		err = c.rpc.Call(&raw, "getrawtransaction", txid, true)
	}
	if err != nil && IsRPCErrorCode(err, -5) {
		if blockHash == "" {
			if bh, berr := c.BlockHashOfTx(txid); berr == nil && bh != "" {
				if rerr := c.rpc.Call(&raw, "getrawtransaction", txid, true, bh); rerr == nil {
					err = nil
				}
			}
		}
		if err != nil {
			var gt struct {
				Hex string `json:"hex"`
			}
			if gerr := c.rpc.Call(&gt, "gettransaction", txid); gerr == nil && gt.Hex != "" {
				if derr := c.rpc.Call(&raw, "decoderawtransaction", gt.Hex); derr == nil {
					err = nil
				}
			}
		}
	}
	if err != nil {
		return nil, err
	}
	for _, vin := range raw.Vin {
		if vin.ScriptSig.Hex == "" {
			continue
		}
		sig, err := fromHex(vin.ScriptSig.Hex)
		if err != nil {
			continue
		}
		items, err := pushedData(sig)
		if err != nil {
			continue
		}
		for _, it := range items {
			h := sha256.Sum256(it)
			if bytes.Equal(h[:], wantHash) {
				// Lightning settles only 32-byte preimages. The on-chain script accepts
				// any length, so a counterparty could reveal a 33-byte P that claims the
				// chain leg yet can never settle a hold; refuse to carry such a P forward.
				if len(it) != PreimageLen {
					return nil, fmt.Errorf("%w: revealed preimage is %d bytes, not %d", ErrBadPreimageLen, len(it), PreimageLen)
				}
				return it, nil
			}
		}
	}
	return nil, fmt.Errorf("%w: hash %s not in tx %s scriptSig", ErrNoPreimage, toHex(wantHash), txid)
}

// pushedData tokenizes a scriptSig and returns its data pushes (in order),
// skipping opcodes. Used by ExtractPreimage to scan for the preimage.
func pushedData(script []byte) ([][]byte, error) {
	tok := txscript.MakeScriptTokenizer(0, script)
	var out [][]byte
	for tok.Next() {
		if d := tok.Data(); d != nil {
			out = append(out, d)
		}
	}
	return out, tok.Err()
}

// --- anchor metadata (Sequentia leg only) ---

// AnchorStatus is the subset of getanchorstatus we care about.
type AnchorStatus struct {
	ValidateAnchor bool   `json:"validateanchor"`
	TipHeight      int64  `json:"tipheight"`
	AnchorHeight   int64  `json:"anchorheight"`
	AnchorHash     string `json:"anchorhash"`
	AnchorStatus   string `json:"anchorstatus"`
}

// GetAnchorStatus reads the node's current anchor view.
func (c *Chain) GetAnchorStatus() (*AnchorStatus, error) {
	var s AnchorStatus
	return &s, c.rpc.Call(&s, "getanchorstatus")
}

// BlockAnchorHeight returns the anchorheight recorded in a Sequentia block
// header (getblockheader <hash> true). This is the per-block anchor commitment
// the SEQ-side claimant checks against the BTC-leg height.
func (c *Chain) BlockAnchorHeight(blockHash string) (int64, error) {
	var hdr struct {
		AnchorHeight int64 `json:"anchorheight"`
	}
	if err := c.rpc.Call(&hdr, "getblockheader", blockHash, true); err != nil {
		return 0, err
	}
	return hdr.AnchorHeight, nil
}

// BlockOnActiveChain reports whether a block is part of the node's ACTIVE chain.
// getblockheader answers for ORPHANED blocks too — it reads the header index, not
// the chain — and returns confirmations = -1 for a block that is known but no
// longer connected. A claimant that reads a stale block's anchorheight is reading
// a header that no longer commits anything, so every anchor gate must establish
// this FIRST, on the block it re-derived from the leg's txid.
func (c *Chain) BlockOnActiveChain(blockHash string) (bool, error) {
	var hdr struct {
		Confirmations int64 `json:"confirmations"`
	}
	if err := c.rpc.Call(&hdr, "getblockheader", blockHash, true); err != nil {
		return false, err
	}
	return hdr.Confirmations > 0, nil
}

// BlockCertification reports the PoS verdict for this block. Only headers
// with neither finality field retain the anchor-only fallback.
func (c *Chain) BlockCertification(blockHash string) (certified, present bool, err error) {
	var hdr posfinality.Header
	if err := c.rpc.Call(&hdr, "getblockheader", blockHash, true); err != nil {
		return false, false, err
	}
	certified, present = hdr.Verdict()
	return certified, present, nil
}

// BlockHashOfTx returns the block hash that confirmed a tx (the SEQ-leg block
// whose anchorheight the orchestrator verifies). Uses getrawtransaction first so
// it works for txs the local wallet did NOT create — e.g. the taker-funded SEQ
// leg the reverse maker must verify. When getrawtransaction fails (for example
// on a node running without -txindex), it falls back to wallet gettransaction
// so locks, refunds, and gated placements created by our own wallet still know
// their confirming block.
//
// The txindex keeps a transaction's block after a reorg disconnects that
// block, so a block hash alone does not say the transaction is mined: one the
// reorg returned and a conflicting spend then replaced would still name its
// old block. Only a block of the active chain counts, which both RPCs report
// as "confirmations" above 0 (0 or negative for a block off the active chain).
func (c *Chain) BlockHashOfTx(txid string) (string, error) {
	var tx struct {
		BlockHash     string `json:"blockhash"`
		Confirmations *int64 `json:"confirmations"`
	}
	rawErr := c.rpc.Call(&tx, "getrawtransaction", txid, true)
	if rawErr != nil {
		var wtx struct {
			BlockHash     string `json:"blockhash"`
			Confirmations *int64 `json:"confirmations"`
		}
		if werr := c.rpc.Call(&wtx, "gettransaction", txid); werr != nil {
			return "", rawErr
		}
		tx.BlockHash = wtx.BlockHash
		tx.Confirmations = wtx.Confirmations
	}
	if tx.BlockHash == "" {
		return "", fmt.Errorf("tx %s is not confirmed (no blockhash)", txid)
	}
	if tx.Confirmations == nil || *tx.Confirmations <= 0 {
		return "", fmt.Errorf("tx %s is not confirmed (its block %s is not in the active chain)", txid, tx.BlockHash)
	}
	return tx.BlockHash, nil
}

// AssetBalance returns the wallet's confirmed balance of an asset, in atoms.
// assetID may be "" to query the default pegged "bitcoin" asset (the BTC leg's
// reserve). For an issued SEQ asset, pass its hex id. Uses getbalance with an
// explicit asset to avoid pulling in confidential-balance machinery.
func (c *Chain) AssetBalance(assetID string) (uint64, error) {
	// getbalance "*" minconf include_watchonly avoid_reuse assetlabel
	// The Elements RPC accepts the asset id directly as the assetlabel arg.
	asset := assetID
	if asset == "" {
		asset = "bitcoin"
	}
	var bal json.Number
	if err := c.rpc.Call(&bal, "getbalance", "*", 1, false, false, asset); err != nil {
		return 0, err
	}
	return coinsToAtoms(bal), nil
}

// PeggedAsset returns the chain's pegged "bitcoin" asset id (used as the BTC
// leg's asset when building spends).
func (c *Chain) PeggedAsset() (string, error) {
	var info struct {
		PeggedAsset string `json:"pegged_asset"`
	}
	if err := c.rpc.Call(&info, "getsidechaininfo"); err != nil {
		return "", err
	}
	return info.PeggedAsset, nil
}

const coin = 100_000_000

// coinsToAtoms converts the node's decimal-coins text to atoms exactly. A float64
// is exact only below 2^53 atoms; a leg above that compared with "!=" against the
// quoted amount would spuriously mismatch (or, worse, match a different value).
func coinsToAtoms(v json.Number) uint64 {
	s := strings.TrimSpace(v.String())
	if s == "" || strings.HasPrefix(s, "-") || strings.ContainsAny(s, "eE") {
		return 0
	}
	whole, frac, _ := strings.Cut(s, ".")
	if len(frac) > 8 {
		frac = frac[:8]
	}
	frac += strings.Repeat("0", 8-len(frac))
	if whole == "" {
		whole = "0"
	}
	w, err := strconv.ParseUint(whole, 10, 64)
	if err != nil || w > math.MaxUint64/coin {
		return 0
	}
	f, err := strconv.ParseUint(frac, 10, 64)
	if err != nil {
		return 0
	}
	return w*coin + f
}
