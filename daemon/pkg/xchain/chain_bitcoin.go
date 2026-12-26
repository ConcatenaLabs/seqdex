package xchain

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// DefaultBTCBurialDepth is the default number of Bitcoin confirmations required
// before an HTLC spend (claim or refund) is treated as buried and final. At 1
// confirmation a single-block orphan reorg returns both the lock and its claim
// to the mempool, where the lock's payer can replace the lock by fee.
const DefaultBTCBurialDepth = 2

// BitcoinChain is the maker's view of the REAL Bitcoin parent (bitcoind regtest
// or testnet4). It is the Bitcoin-format analog of Chain (chain.go, which is
// Elements-format): it talks to a genuine bitcoind over the same JSON-RPC
// plumbing (RPC) but parses Bitcoin transactions — 8-byte satoshi values, no
// asset commitments — and derives the HTLC P2SH address itself via btcd rather
// than via Elements decodescript.
//
// Only the calls the maker's BTC leg needs are implemented: read the raw
// funding tx + its confirmations (to VERIFY the taker's HTLC), broadcast the
// claim, learn the destination scriptPubKey, the height, and detect the
// taker's SEQ-side claim is NOT here — that stays on the SEQ (Elements) Chain.
type BitcoinChain struct {
	rpc    *RPC
	params *chaincfg.Params
	// feeRateSatVb, when > 0, is the least sat/vB any of its payments pays: an
	// HTLC funding, claim or refund pays the going rate (GoingRate), never below
	// it. 0 sets no minimum beyond the fee policy's floor.
	feeRateSatVb float64
	// fees is what the going rate is read from (DefaultFeePolicy for the chain).
	fees FeePolicy

	mu               sync.RWMutex
	spendBurialDepth int
	onLockReplaced   func(BTCLockReplacement)
}

// SetFeeRate sets the least sat/vB an HTLC funding, claim or refund pays.
func (c *BitcoinChain) SetFeeRate(satVb float64) {
	c.mu.Lock()
	c.feeRateSatVb = satVb
	c.mu.Unlock()
}

// FeeRate returns the configured minimum fee rate (sat/vB), 0 if unset.
func (c *BitcoinChain) FeeRate() float64 {
	c.mu.RLock()
	r := c.feeRateSatVb
	c.mu.RUnlock()
	return r
}

// SetSpendBurialDepth configures how many Bitcoin confirmations the keeper
// requires before stopping its watch on a claim or refund. Values <= 0 restore
// DefaultBTCBurialDepth.
func (c *BitcoinChain) SetSpendBurialDepth(depth int) {
	c.mu.Lock()
	c.spendBurialDepth = depth
	c.mu.Unlock()
}

// SpendBurialDepth returns the confirmation depth required before a Bitcoin
// HTLC spend is considered buried.
func (c *BitcoinChain) SpendBurialDepth() int {
	c.mu.RLock()
	d := c.spendBurialDepth
	c.mu.RUnlock()
	if d < 1 {
		return DefaultBTCBurialDepth
	}
	return d
}

// SetOnLockReplaced registers an optional callback invoked when the keeper
// observes a conflicting transaction spending an input of a watched BTC lock.
func (c *BitcoinChain) SetOnLockReplaced(fn func(BTCLockReplacement)) {
	c.mu.Lock()
	c.onLockReplaced = fn
	c.mu.Unlock()
}

func (c *BitcoinChain) notifyLockReplaced(ev BTCLockReplacement) {
	c.mu.RLock()
	fn := c.onLockReplaced
	c.mu.RUnlock()
	if fn != nil {
		fn(ev)
	}
}

// incRelayRateSatVb reads the node's incrementalrelayfee (in sat/vB) via
// getmempoolinfo, falling back to 1.0 sat/vB if unavailable.
func (c *BitcoinChain) incRelayRateSatVb() float64 {
	var info struct {
		IncrementalRelayFee float64 `json:"incrementalrelayfee"`
	}
	if err := c.rpc.Call(&info, "getmempoolinfo"); err == nil && info.IncrementalRelayFee > 0 {
		rate := info.IncrementalRelayFee * 1e5 // BTC/kvB -> sat/vB
		if rate >= 1.0 {
			return rate
		}
	}
	return 1.0
}

// NewBitcoinChain binds a BitcoinChain to a bitcoind RPC + wallet and chain
// params (regtest/testnet4). The wallet is used for getnewaddress
// (claim destination) and, on regtest, generatetoaddress/sendtoaddress in the
// verification harness; HTLC verification/claim themselves are wallet-agnostic.
func NewBitcoinChain(rpc *RPC, wallet string, params *chaincfg.Params) *BitcoinChain {
	return &BitcoinChain{rpc: rpc.WithWallet(wallet), params: params, fees: DefaultFeePolicy(params)}
}

// RPC exposes the underlying wallet-scoped client (for the harness / ad-hoc).
func (c *BitcoinChain) RPC() *RPC { return c.rpc }

// Params returns the chain params this BTC leg uses.
func (c *BitcoinChain) Params() *chaincfg.Params { return c.params }

// BlockCount returns the current Bitcoin chain height.
func (c *BitcoinChain) BlockCount() (int64, error) {
	var n int64
	return n, c.rpc.Call(&n, "getblockcount")
}

// BestBlockHash returns the current Bitcoin active-chain tip hash.
func (c *BitcoinChain) BestBlockHash() (string, error) {
	var h string
	return h, c.rpc.Call(&h, "getbestblockhash")
}

// RawTx fetches a transaction's raw (Bitcoin-serialized) hex via
// getrawtransaction <txid> false. Works for any tx the node has indexed
// (txindex) or that is in a wallet/mempool — including the taker-funded HTLC the
// maker did not create.
func (c *BitcoinChain) RawTx(txid string) (string, error) {
	var raw string
	if err := c.rpc.Call(&raw, "getrawtransaction", txid, false); err != nil {
		return "", err
	}
	return raw, nil
}

// TxConfirmations returns a tx's confirmation count via the verbose
// getrawtransaction (Bitcoin returns "confirmations" only when the tx is in a
// block or watched; 0/absent => unconfirmed).
func (c *BitcoinChain) TxConfirmations(txid string) (int, error) {
	var raw struct {
		Confirmations int `json:"confirmations"`
	}
	if err := c.rpc.Call(&raw, "getrawtransaction", txid, true); err != nil {
		return 0, err
	}
	return raw.Confirmations, nil
}

// RawTxAndConfirmations returns both the raw hex and the confirmation count,
// working on both -txindex=1 and -txindex=0 bitcoind nodes (falling back to
// wallet gettransaction and a bounded reverse block scan with blockhash-scoped
// getrawtransaction when -txindex is disabled).
func (c *BitcoinChain) RawTxAndConfirmations(txid string) (string, int, error) {
	var raw struct {
		Hex           string `json:"hex"`
		Confirmations int    `json:"confirmations"`
	}
	errRaw := c.rpc.Call(&raw, "getrawtransaction", txid, true)
	if errRaw == nil {
		return raw.Hex, raw.Confirmations, nil
	}
	if !IsRPCErrorCode(errRaw, -5) {
		return "", 0, errRaw
	}
	// Fallback 1: wallet tx (works on -txindex=0 for our own locks).
	var gt struct {
		Hex           string `json:"hex"`
		Confirmations int    `json:"confirmations"`
	}
	if errW := c.rpc.Call(&gt, "gettransaction", txid, true); errW == nil && gt.Hex != "" {
		return gt.Hex, gt.Confirmations, nil
	}
	// Fallback 2: confirmed counterparty tx on a -txindex=0 node — scan recent
	// blocks backwards (verbosity=1 returns txids only) and fetch raw hex with
	// blockhash (which Bitcoin Core 28 serves without -txindex).
	tip, terr := c.BlockCount()
	if terr != nil {
		return "", 0, errRaw
	}
	minH := tip - 144
	if minH < 0 {
		minH = 0
	}
	for h := tip; h >= minH; h-- {
		var bh string
		if herr := c.rpc.Call(&bh, "getblockhash", h); herr != nil {
			break
		}
		var blk struct {
			Tx []string `json:"tx"`
		}
		if berr := c.rpc.Call(&blk, "getblock", bh, 1); berr != nil {
			continue
		}
		for _, id := range blk.Tx {
			if strings.EqualFold(id, txid) {
				var hexStr string
				if rerr := c.rpc.Call(&hexStr, "getrawtransaction", txid, false, bh); rerr == nil && hexStr != "" {
					return hexStr, int(tip-h) + 1, nil
				}
				break
			}
		}
	}
	return "", 0, errRaw
}

// Broadcast submits a raw Bitcoin tx hex and returns its txid.
func (c *BitcoinChain) Broadcast(rawHex string) (string, error) {
	var txid string
	return txid, c.rpc.Call(&txid, "sendrawtransaction", rawHex)
}

// BroadcastMaxFee submits a raw Bitcoin tx hex with an explicit maxfeerate
// (BTC/kvB; 0 disables the max-fee-rate cap). If rawHex contains positive-value
// unspendable outputs (for example a legacy counterparty lock with a funded
// OP_RETURN), an explicit maxburnamount is passed so Bitcoin Core 28 does not
// reject it with its default 0.00 maxburnamount limit.
func (c *BitcoinChain) BroadcastMaxFee(rawHex string, maxFeeRate float64) (string, error) {
	var txid string
	if burnSats := txBurnAmountSatsFromRawHex(rawHex); burnSats > 0 {
		return txid, c.rpc.Call(&txid, "sendrawtransaction", rawHex, maxFeeRate, float64(burnSats)/1e8)
	}
	return txid, c.rpc.Call(&txid, "sendrawtransaction", rawHex, maxFeeRate)
}

// PrevoutSpend is one entry returned by Bitcoin Core's gettxspendingprevout RPC.
type PrevoutSpend struct {
	TxID         string `json:"txid"`
	Vout         uint32 `json:"vout"`
	SpendingTxID string `json:"spendingtxid,omitempty"`
}

// SpendingPrevouts queries Bitcoin Core's mempool via gettxspendingprevout for
// transactions spending any of the given outpoints.
func (c *BitcoinChain) SpendingPrevouts(inputs []Outpoint) ([]PrevoutSpend, error) {
	args := make([]map[string]interface{}, 0, len(inputs))
	for _, in := range inputs {
		if in.TxID == "" {
			continue
		}
		args = append(args, map[string]interface{}{"txid": in.TxID, "vout": in.Vout})
	}
	if len(args) == 0 {
		return nil, nil
	}
	var out []PrevoutSpend
	if err := c.rpc.Call(&out, "gettxspendingprevout", args); err != nil {
		return nil, err
	}
	return out, nil
}

// PackageTxResult is one per-transaction entry in Bitcoin Core's submitpackage
// response.
type PackageTxResult struct {
	TxID       string `json:"txid"`
	OtherWtxid string `json:"other-wtxid,omitempty"`
	VSize      int64  `json:"vsize,omitempty"`
	Error      string `json:"error,omitempty"`
}

// PackageSubmitResult is the structured result returned by Bitcoin Core's
// submitpackage RPC.
type PackageSubmitResult struct {
	PackageMsg           string                     `json:"package_msg"`
	TxResults            map[string]PackageTxResult `json:"tx-results"`
	ReplacedTransactions []string                   `json:"replaced-transactions,omitempty"`
}

// SubmitPackage submits a topologically sorted package of raw transactions
// (parents before child) via Bitcoin Core's submitpackage RPC. Pass
// maxFeeRate=0 to disable the max-fee-rate rejection for large legs or
// counter-bids. Returns a non-nil error if the RPC fails, if package_msg is not
// "success", or if any transaction in tx-results carries an error.
func (c *BitcoinChain) SubmitPackage(rawTxs []string, maxFeeRate float64) (*PackageSubmitResult, error) {
	var res PackageSubmitResult
	var burnSats uint64
	for _, r := range rawTxs {
		burnSats += txBurnAmountSatsFromRawHex(r)
	}
	var err error
	if burnSats > 0 {
		err = c.rpc.Call(&res, "submitpackage", rawTxs, maxFeeRate, float64(burnSats)/1e8)
	} else {
		err = c.rpc.Call(&res, "submitpackage", rawTxs, maxFeeRate)
	}
	if err != nil {
		return nil, err
	}
	var txErrs []string
	if len(res.TxResults) > 0 {
		keys := make([]string, 0, len(res.TxResults))
		for k := range res.TxResults {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			tr := res.TxResults[k]
			if tr.Error != "" {
				id := tr.TxID
				if id == "" {
					id = k
				}
				txErrs = append(txErrs, fmt.Sprintf("%s: %s", id, tr.Error))
			}
		}
	}
	if res.PackageMsg != "success" {
		if len(txErrs) > 0 {
			return &res, fmt.Errorf("submitpackage: %s (%s)", res.PackageMsg, strings.Join(txErrs, "; "))
		}
		return &res, fmt.Errorf("submitpackage: %s", res.PackageMsg)
	}
	if len(txErrs) > 0 {
		return &res, fmt.Errorf("submitpackage: tx errors (%s)", strings.Join(txErrs, "; "))
	}
	return &res, nil
}

// BTCLockReplacement reports that a watched Bitcoin HTLC lock transaction was
// displaced by a conflicting spend of one of its funding inputs.
type BTCLockReplacement struct {
	LockTxID      string
	LockVout      uint32
	SpendKind     string // "claim" or "refund"
	ReplacingTxID string
	Confirmed     bool
	Confirmations int
}

// BTCSpendState summarizes the active-chain and mempool disposition of a
// Bitcoin HTLC spend (claim or refund) and its parent lock transaction.
type BTCSpendState struct {
	SpendTxID           string
	SpendInMempool      bool
	SpendConfs          int
	LockInMempool       bool
	LockConfs           int
	LockOutputUnspent   bool
	OutputSpenderTxID   string
	OutputSpenderConfs  int
	OutputSpenderStatus BTCHTLCSpendStatus
	LockReplaced        bool
	ReplacingTxID       string
	ReplacingTxIDs      []string
	ReplacingConfs      int
	ReplacementHTLC     *FundedHTLC
	ReplacementRawHex   string
	ReplacementInputs   []Outpoint
	ReplacementHeight   int64
	LockInputsUnspent   bool
	LockParentAbsent    bool
	LegacyLockMissing   bool
}

var errOutputSpenderNotFound = errors.New("output spender not located")

// rawTxByBlockHash fetches raw hex for txid using blockHash when available
// (which Bitcoin Core 28 serves even without -txindex), falling back to
// wallet-aware lookup.
func (c *BitcoinChain) rawTxByBlockHash(txid, blockHash string) (string, error) {
	if blockHash != "" {
		var hexStr string
		if err := c.rpc.Call(&hexStr, "getrawtransaction", txid, false, blockHash); err == nil && hexStr != "" {
			return hexStr, nil
		}
	}
	return c.rawTxWalletAware(txid)
}

// findConfirmedSpenderInBlocks scans ONLY confirmed active-chain blocks in
// [fromHeight, tipHeight] for a transaction spending fundingTxid:vout. It
// never consults the mempool or wallet, so a 0-conf spend can never be
// misclassified as mined, and it returns the block hash and height so callers
// can compute exact confirmations and fetch raw tx hex even without -txindex.
func (c *BitcoinChain) findConfirmedSpenderInBlocks(fundingTxid string, vout uint32, fromHeight, tipHeight int64) (txid, blockHash string, blockHeight int64, found bool, err error) {
	if fromHeight < 0 {
		fromHeight = 0
	}
	for h := fromHeight; h <= tipHeight; h++ {
		var bh string
		if gerr := c.rpc.Call(&bh, "getblockhash", h); gerr != nil {
			return "", "", 0, false, fmt.Errorf("getblockhash %d: %w", h, gerr)
		}
		sp, hit, berr := c.spenderInBlock(bh, fundingTxid, vout)
		if berr != nil {
			return "", "", 0, false, fmt.Errorf("getblock %s: %w", bh, berr)
		}
		if hit {
			return sp, bh, h, true, nil
		}
	}
	return "", "", 0, false, nil
}

func (c *BitcoinChain) getMempoolEntry(txid string) (*mempoolEntry, bool, error) {
	if txid == "" {
		return nil, false, nil
	}
	var e mempoolEntry
	err := c.rpc.Call(&e, "getmempoolentry", txid)
	if err == nil {
		return &e, true, nil
	}
	if IsRPCErrorCode(err, -5) {
		return nil, false, nil
	}
	return nil, false, err
}

func (c *BitcoinChain) txActiveConfirmations(txid string) (int, error) {
	if txid == "" {
		return 0, nil
	}
	var grt struct {
		Confirmations int `json:"confirmations"`
	}
	errRaw := c.rpc.Call(&grt, "getrawtransaction", txid, true)
	if errRaw == nil {
		if grt.Confirmations > 0 {
			return grt.Confirmations, nil
		}
		return 0, nil
	}
	if !IsRPCErrorCode(errRaw, -5) {
		// Fall through to gettransaction in case of wallet-only lookup, but
		// preserve transport errors if both fail.
	}
	var gt struct {
		Confirmations int `json:"confirmations"`
	}
	errWallet := c.rpc.Call(&gt, "gettransaction", txid, true)
	if errWallet == nil {
		if gt.Confirmations > 0 {
			return gt.Confirmations, nil
		}
		return 0, nil
	}
	if IsRPCErrorCode(errRaw, -5) && IsRPCErrorCode(errWallet, -5) {
		return 0, nil
	}
	if !IsRPCErrorCode(errRaw, -5) {
		return 0, errRaw
	}
	return 0, errWallet
}

func (c *BitcoinChain) inspectLockOutputSpender(leg *LegLock, st *BTCSpendState) error {
	var spender string
	var spenderBlkHash string
	var spenderConfs int
	spends, serr := c.SpendingPrevouts([]Outpoint{{TxID: leg.Funded.TxID, Vout: leg.Funded.Vout}})
	if serr == nil {
		for _, sp := range spends {
			if sp.SpendingTxID != "" {
				spender = sp.SpendingTxID
				break
			}
		}
	} else if !IsRPCErrorCode(serr, -32601) {
		return serr
	}
	// If the lock is confirmed or no mempool spender was found, scan confirmed
	// blocks directly so we capture blockHash + height and work on -txindex=0
	// bitcoind nodes for counterparty spends.
	if st.LockConfs > 0 || spender == "" {
		tipHeight, terr := c.BlockCount()
		if terr == nil {
			scanFrom := tipHeight - spenderScanBlocks
			if leg.LockHeight > 0 {
				scanFrom = leg.LockHeight - 12
			} else if fh, ok := c.txBlockHeight(leg.Funded.TxID); ok {
				scanFrom = fh
			}
			if scanFrom < 0 {
				scanFrom = 0
			}
			if foundTx, bh, blkH, hit, ferr := c.findConfirmedSpenderInBlocks(leg.Funded.TxID, leg.Funded.Vout, scanFrom, tipHeight); ferr == nil && hit {
				spender = foundTx
				spenderBlkHash = bh
				spenderConfs = int(tipHeight-blkH) + 1
				if spenderConfs < 1 {
					spenderConfs = 1
				}
			} else if spender == "" {
				// Fall back to findSpender (mempool/wallet scan) when not found in confirmed blocks.
				found, fserr := c.findSpender(leg.Funded.TxID, leg.Funded.Vout)
				if fserr != nil {
					return fserr
				}
				spender = found
			}
		} else if spender == "" {
			found, fserr := c.findSpender(leg.Funded.TxID, leg.Funded.Vout)
			if fserr != nil {
				return fserr
			}
			spender = found
		}
	}
	if spender == "" {
		return fmt.Errorf("%w: output %s:%d", errOutputSpenderNotFound, leg.Funded.TxID, leg.Funded.Vout)
	}
	st.OutputSpenderTxID = spender
	if spenderConfs > 0 {
		st.OutputSpenderConfs = spenderConfs
	} else {
		st.OutputSpenderConfs = c.spenderConfirmations(spender)
	}
	if len(leg.Script) > 0 {
		if raw, rerr := c.rawTxByBlockHash(spender, spenderBlkHash); rerr == nil {
			if sigScript, herr := htlcSpendSigScript(raw, leg.Funded.TxID, leg.Funded.Vout); herr == nil {
				if status, _, cerr := ClassifyBTCHTLCSpendScriptSig(sigScript, leg.Script); cerr == nil {
					st.OutputSpenderStatus = status
				}
			}
		}
	}
	return nil
}

// InspectBTCSpend inspects the live active-chain and mempool state of a BTC
// HTLC spend (spendTxid) and its parent lock transaction (leg), watching both
// the lock's output and the lock's funding inputs (via gettxspendingprevout for
// mempool replacements and gettxout + block scan for mined replacements).
// Fails closed by returning a non-nil error on transient RPC or tip-change faults.
func (c *BitcoinChain) InspectBTCSpend(leg *LegLock, spendTxid string) (*BTCSpendState, error) {
	if leg == nil || leg.Funded == nil || leg.Funded.TxID == "" {
		return nil, fmt.Errorf("inspect BTC spend: missing lock leg")
	}
	st := &BTCSpendState{SpendTxID: spendTxid}

	// 1) Check our spend tx first (fast path when live in mempool or confirmed).
	if spendTxid != "" {
		_, inPool, merr := c.getMempoolEntry(spendTxid)
		if merr != nil {
			return nil, fmt.Errorf("getmempoolentry %s: %w", spendTxid, merr)
		}
		confs, cerr := c.txActiveConfirmations(spendTxid)
		if cerr != nil {
			return nil, fmt.Errorf("confirmations %s: %w", spendTxid, cerr)
		}
		st.SpendInMempool = inPool
		st.SpendConfs = confs
		if confs > 0 {
			return st, nil
		}
		if inPool {
			_, lockInPool, lerr := c.getMempoolEntry(leg.Funded.TxID)
			if lerr == nil {
				st.LockInMempool = lockInPool
			}
			return st, nil
		}
	}

	// 2) Our spend is neither confirmed nor in mempool. Is the lock output still unspent?
	var utxo *struct {
		Confirmations int `json:"confirmations"`
	}
	if err := c.rpc.Call(&utxo, "gettxout", leg.Funded.TxID, leg.Funded.Vout, true); err != nil {
		return nil, fmt.Errorf("gettxout %s:%d: %w", leg.Funded.TxID, leg.Funded.Vout, err)
	}
	if utxo != nil {
		st.LockOutputUnspent = true
		st.LockConfs = utxo.Confirmations
		if utxo.Confirmations == 0 {
			st.LockInMempool = true
		} else if _, lockInPool, lerr := c.getMempoolEntry(leg.Funded.TxID); lerr == nil {
			st.LockInMempool = lockInPool
		}
		return st, nil
	}

	// 3) Lock output is absent from the UTXO set. Distinguish between:
	//    (a) lock still exists (confirmed or in mempool) and its output was spent by another tx;
	//    (b) lock was removed/evicted (e.g. reorg) and its inputs are either unspent or replaced.
	_, lockInPool, lerr := c.getMempoolEntry(leg.Funded.TxID)
	if lerr != nil {
		return nil, fmt.Errorf("getmempoolentry lock %s: %w", leg.Funded.TxID, lerr)
	}
	lockConfs, cerr := c.txActiveConfirmations(leg.Funded.TxID)
	if cerr != nil {
		return nil, fmt.Errorf("confirmations lock %s: %w", leg.Funded.TxID, cerr)
	}
	if lockInPool || lockConfs > 0 {
		st.LockInMempool = lockInPool
		st.LockConfs = lockConfs
		if err := c.inspectLockOutputSpender(leg, st); err != nil {
			return nil, err
		}
		return st, nil
	}

	// Lock is not in mempool and not known confirmed via txindex/wallet.
	// Inspect the lock's funding inputs to tell eviction, mempool replacement,
	// mined replacement, and txindex=0 confirmed-and-spent apart.
	inputs := leg.Inputs
	rawHex := leg.RawHex
	if len(inputs) == 0 && rawHex == "" {
		if fetched, ferr := c.rawTxWalletAware(leg.Funded.TxID); ferr == nil && fetched != "" {
			rawHex = fetched
		}
	}
	if len(inputs) == 0 && rawHex != "" {
		if parsed, perr := TxInputsFromRawHex(rawHex); perr == nil {
			inputs = parsed
		}
	}
	if len(inputs) == 0 {
		// Legacy swap without stored inputs or raw tx: propagate RPC errors so
		// transient faults are never mistaken for a replaced lock.
		if err := c.inspectLockOutputSpender(leg, st); err != nil {
			if errors.Is(err, errOutputSpenderNotFound) {
				st.LegacyLockMissing = true
				return st, nil
			}
			return nil, err
		}
		return st, nil
	}

	// 3a) Fast mempool replacement check via gettxspendingprevout across all inputs.
	// Do not return early on a mempool conflict before checking every input for
	// mined/buried replacements (a mempool conflict on one input must not mask
	// a buried replacement on another).
	spends, serr := c.SpendingPrevouts(inputs)
	if serr != nil && !IsRPCErrorCode(serr, -32601) {
		return nil, fmt.Errorf("gettxspendingprevout lock %s: %w", leg.Funded.TxID, serr)
	}
	var mempoolRepls []string
	seenRepl := map[string]struct{}{}
	for _, sp := range spends {
		if sp.SpendingTxID == "" {
			continue
		}
		if strings.EqualFold(sp.SpendingTxID, leg.Funded.TxID) {
			st.LockInMempool = true
			if err := c.inspectLockOutputSpender(leg, st); err != nil {
				return nil, err
			}
			return st, nil
		}
		if _, dup := seenRepl[sp.SpendingTxID]; !dup {
			seenRepl[sp.SpendingTxID] = struct{}{}
			mempoolRepls = append(mempoolRepls, sp.SpendingTxID)
		}
	}

	// 3b) Confirmed UTXO / block-scan check on every funding input, bracketed by
	// tip stability. include_mempool=false isolates confirmed spends from mempool
	// conflicts already captured in mempoolRepls.
	tipBefore, err := c.BestBlockHash()
	if err != nil {
		return nil, fmt.Errorf("getbestblockhash before inspect %s: %w", leg.Funded.TxID, err)
	}
	tipHeight, err := c.BlockCount()
	if err != nil {
		return nil, fmt.Errorf("getblockcount during inspect %s: %w", leg.Funded.TxID, err)
	}
	const reorgScanMargin = 12
	defaultScanFrom := tipHeight - 144
	if leg.LockHeight > 0 {
		defaultScanFrom = leg.LockHeight - reorgScanMargin
	}
	if defaultScanFrom < 0 {
		defaultScanFrom = 0
	}

	allUnspent := true
	lockConfirmed := false
	parentAbsent := false
	bestReplaceTxid := ""
	bestReplaceConfs := -1
	var bestReplacementHTLC *FundedHTLC
	var bestReplacementRawHex string
	var bestReplacementInputs []Outpoint
	var bestReplacementHeight int64
	var scanErr error
	for _, in := range inputs {
		if in.TxID == "" {
			continue
		}
		var inUtxo *struct {
			Confirmations int `json:"confirmations"`
		}
		if err := c.rpc.Call(&inUtxo, "gettxout", in.TxID, in.Vout, false); err != nil {
			return nil, fmt.Errorf("gettxout confirmed input %s:%d: %w", in.TxID, in.Vout, err)
		}
		if inUtxo != nil {
			continue
		}
		// Not in the confirmed UTXO set. Check if the parent tx itself is
		// unconfirmed in the mempool and whether its output is still unspent
		// (fail closed on RPC errors).
		_, parentInPool, perr := c.getMempoolEntry(in.TxID)
		if perr != nil {
			return nil, fmt.Errorf("getmempoolentry parent %s: %w", in.TxID, perr)
		}
		if parentInPool {
			var mpUtxo *struct {
				Confirmations int `json:"confirmations"`
			}
			if gerr := c.rpc.Call(&mpUtxo, "gettxout", in.TxID, in.Vout, true); gerr != nil {
				return nil, fmt.Errorf("gettxout mempool parent %s:%d: %w", in.TxID, in.Vout, gerr)
			}
			if mpUtxo != nil {
				continue
			}
			// Parent is in mempool and its output is spent in mempool (already
			// captured in mempoolRepls via gettxspendingprevout above). Do not
			// fall through to confirmed block scanning for a mempool-only parent.
			allUnspent = false
			continue
		}
		allUnspent = false
		scanFrom := defaultScanFrom
		if leg.LockHeight == 0 {
			if fh, ok := c.txBlockHeight(in.TxID); ok && fh > scanFrom {
				scanFrom = fh
			}
		}
		spender, blkHash, blkHeight, found, ferr := c.findConfirmedSpenderInBlocks(in.TxID, in.Vout, scanFrom, tipHeight)
		if ferr != nil {
			if scanErr == nil {
				scanErr = fmt.Errorf("scan confirmed spender of lock input %s:%d: %w", in.TxID, in.Vout, ferr)
			}
			continue
		}
		if !found {
			// Input is absent from the confirmed UTXO set, its parent tx is not
			// in mempool, and no confirmed block in the reorg window spends it.
			// Without an identified confirmed conflicting tx, keep this
			// unresolved (parentAbsent) rather than synthesizing buried
			// confirmations.
			parentAbsent = true
			continue
		}
		if strings.EqualFold(spender, leg.Funded.TxID) {
			lockConfirmed = true
			continue
		}
		rConfs := int(tipHeight-blkHeight) + 1
		if rConfs < 1 {
			rConfs = 1
		}
		var replHTLC *FundedHTLC
		var replRawHex string
		var replInputs []Outpoint
		if len(leg.Script) > 0 {
			rRaw, rErr := c.rawTxByBlockHash(spender, blkHash)
			if rErr != nil {
				if scanErr == nil {
					scanErr = fmt.Errorf("fetch conflicting spender %s (block %s) of input %s:%d: %w", spender, blkHash, in.TxID, in.Vout, rErr)
				}
				continue
			}
			if voutIdx, amt, lerr := LocateSafeReplacementHTLC(c.params, rRaw, leg.Script, leg.Funded.Amount); lerr == nil {
				// Confirmed replacement tx still pays >= the expected amount to
				// the exact same HTLC P2SH script: capture full recovery
				// material so callers can adopt and claim it cleanly.
				replHTLC = &FundedHTLC{TxID: spender, Vout: voutIdx, Amount: amt}
				replRawHex = rRaw
				replInputs, _ = TxInputsFromRawHex(rRaw)
			}
		}
		if replHTLC != nil && (bestReplacementHTLC == nil || rConfs > bestReplaceConfs) {
			bestReplacementHTLC = replHTLC
			bestReplacementRawHex = replRawHex
			bestReplacementInputs = replInputs
			bestReplacementHeight = blkHeight
		}
		if rConfs > bestReplaceConfs {
			bestReplaceTxid = spender
			bestReplaceConfs = rConfs
		}
	}
	tipAfter, err := c.BestBlockHash()
	if err != nil {
		return nil, fmt.Errorf("getbestblockhash after inspect %s: %w", leg.Funded.TxID, err)
	}
	if tipBefore != tipAfter {
		return nil, fmt.Errorf("chain tip changed during BTC spend inspect for %s (%s -> %s)", leg.Funded.TxID, tipBefore, tipAfter)
	}
	if bestReplaceTxid != "" {
		st.LockReplaced = true
		st.ReplacingTxID = bestReplaceTxid
		st.ReplacingConfs = bestReplaceConfs
		if bestReplacementHTLC != nil {
			st.ReplacementHTLC = bestReplacementHTLC
			st.ReplacementRawHex = bestReplacementRawHex
			st.ReplacementInputs = bestReplacementInputs
			st.ReplacementHeight = bestReplacementHeight
		}
		return st, nil
	}
	if len(mempoolRepls) > 0 {
		st.LockReplaced = true
		st.ReplacingTxID = mempoolRepls[0]
		st.ReplacingTxIDs = mempoolRepls
		st.ReplacingConfs = 0
		return st, nil
	}
	if lockConfirmed {
		st.LockConfs = c.spenderConfirmations(leg.Funded.TxID)
		if st.LockConfs == 0 {
			st.LockConfs = 1
		}
		if err := c.inspectLockOutputSpender(leg, st); err != nil {
			return nil, err
		}
		return st, nil
	}
	if allUnspent {
		st.LockInputsUnspent = true
		return st, nil
	}
	if scanErr != nil {
		return nil, scanErr
	}
	if parentAbsent {
		st.LockParentAbsent = true
		return st, nil
	}
	return nil, fmt.Errorf("cannot verify disposition of BTC lock %s", leg.Funded.TxID)
}

// IsDefiniteBroadcastRejection reports whether err is a definite JSON-RPC
// rejection from sendrawtransaction AND probing bitcoind confirms txid is
// absent from the mempool, txindex/chain (-5), and wallet active chain.
// Returns false on transport/timeout errors or if txid may already be present.
func (c *BitcoinChain) IsDefiniteBroadcastRejection(txid string, err error) bool {
	return c.IsDefiniteBroadcastRejectionWithInputs(txid, nil, err)
}

// IsDefiniteBroadcastRejectionWithInputs is IsDefiniteBroadcastRejection that,
// when inputs are provided, also requires consensus evidence via gettxout on
// the funding inputs so a txindex=0 node cannot misclassify a mined tx.
func (c *BitcoinChain) IsDefiniteBroadcastRejectionWithInputs(txid string, inputs []Outpoint, err error) bool {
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
	werr := c.rpc.Call(&wtx, "gettransaction", txid, true)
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
			anyOtherSpender := false
			for _, in := range inputs {
				if in.TxID == "" {
					continue
				}
				spender, serr := c.findSpender(in.TxID, in.Vout)
				if serr != nil || spender == "" {
					continue
				}
				if strings.EqualFold(spender, txid) {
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

// isBenignUnlockErr reports whether a lockunspent(true, ...) RPC error means
// the outpoint is already unlocked, already spent, or unknown to the wallet
// (all three are -8 checks in bitcoind/sequentiad coins.cpp before unlock).
func isBenignUnlockErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "expected locked output") ||
		strings.Contains(msg, "expected unspent output") ||
		strings.Contains(msg, "unknown transaction")
}

// UnlockOutpoints unlocks wallet outpoints individually, treating already-
// unlocked, already-spent, and unknown-transaction errors as benign no-ops
// while returning any unexpected RPC error.
func (c *BitcoinChain) UnlockOutpoints(ops []Outpoint) error {
	var firstErr error
	for _, op := range ops {
		if op.TxID == "" {
			continue
		}
		var ok bool
		if err := c.rpc.Call(&ok, "lockunspent", true, []map[string]interface{}{{"txid": op.TxID, "vout": op.Vout}}); err != nil {
			if isBenignUnlockErr(err) {
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// AbandonTransaction marks an unconfirmed, non-mempool wallet transaction as
// abandoned. Returns nil if the wallet does not hold txid or if the tx is
// already marked conflicted by a mined conflicting spend (confirmations < 0).
func (c *BitcoinChain) AbandonTransaction(txid string) error {
	var nothing interface{}
	err := c.rpc.Call(&nothing, "abandontransaction", txid)
	if err == nil {
		return nil
	}
	if strings.Contains(err.Error(), "Invalid or non-wallet transaction id") {
		return nil
	}
	if strings.Contains(err.Error(), "Transaction not eligible for abandonment") {
		var wtx struct {
			Confirmations int64 `json:"confirmations"`
		}
		if gerr := c.rpc.Call(&wtx, "gettransaction", txid, true); gerr == nil && wtx.Confirmations < 0 {
			return nil
		}
	}
	return err
}

// RespendBestInput selects the largest still-unspent wallet funding input from
// inputs and sweeps it back to a fresh address of this wallet so any
// unconfirmed/evicted transaction referencing it can never confirm once this
// spend is buried. Broadcasts at most one transaction and reconciles ambiguous
// transport errors against the mempool/UTXO set so retries never double-spend
// multiple wallet inputs.
func (c *BitcoinChain) RespendBestInput(inputs []Outpoint) (string, error) {
	if len(inputs) == 0 {
		return "", fmt.Errorf("respend input: no inputs recorded")
	}
	var best Outpoint
	var bestVal uint64
	for _, in := range inputs {
		if in.TxID == "" {
			continue
		}
		var utxo *struct {
			Value json.Number `json:"value"`
		}
		if err := c.rpc.Call(&utxo, "gettxout", in.TxID, in.Vout, true); err != nil {
			return "", fmt.Errorf("respend input %s:%d gettxout: %w", in.TxID, in.Vout, err)
		}
		if utxo == nil {
			continue
		}
		valSats := coinsToAtoms(utxo.Value)
		if valSats > bestVal {
			bestVal = valSats
			best = in
		}
	}
	if bestVal == 0 {
		return "", fmt.Errorf("respend input: no unspent positive-value input available")
	}
	return c.respendInputWithValue(best, bestVal)
}

// RespendInput spends a single unspent wallet funding input back to a fresh
// address of this wallet.
func (c *BitcoinChain) RespendInput(in Outpoint) (string, error) {
	return c.RespendBestInput([]Outpoint{in})
}

func (c *BitcoinChain) respendInputWithValue(in Outpoint, valSats uint64) (string, error) {
	var addr string
	if err := c.rpc.Call(&addr, "getnewaddress"); err != nil {
		return "", fmt.Errorf("respend input getnewaddress: %w", err)
	}
	rate, _ := c.GoingRate()
	if rate <= 0 {
		rate = 1
	}
	fee := uint64(math.Ceil(rate * 150))
	if fee < 300 {
		fee = 300
	}
	const dustSats = 546
	var rawHex string
	ins := []map[string]interface{}{{"txid": in.TxID, "vout": in.Vout}}
	if valSats > fee+dustSats {
		outSats := valSats - fee
		outCoins := fmt.Sprintf("%d.%08d", outSats/coin, outSats%coin)
		outs := []map[string]interface{}{{addr: outCoins}}
		if err := c.rpc.Call(&rawHex, "createrawtransaction", ins, outs, uint32(0), true); err != nil {
			return "", fmt.Errorf("respend createrawtransaction: %w", err)
		}
	} else {
		outs := []map[string]interface{}{{addr: fmt.Sprintf("%d.%08d", valSats/coin, valSats%coin)}}
		if err := c.rpc.Call(&rawHex, "createrawtransaction", ins, outs, uint32(0), true); err != nil {
			return "", fmt.Errorf("respend createrawtransaction: %w", err)
		}
		var funded struct {
			Hex string `json:"hex"`
		}
		if err := c.rpc.Call(&funded, "fundrawtransaction", rawHex, map[string]interface{}{
			"fee_rate":    rate,
			"replaceable": true,
		}); err != nil {
			return "", fmt.Errorf("respend fundrawtransaction: %w", err)
		}
		if funded.Hex == "" {
			return "", fmt.Errorf("respend fundrawtransaction returned empty hex")
		}
		rawHex = funded.Hex
	}
	var signed struct {
		Hex      string `json:"hex"`
		Complete bool   `json:"complete"`
		Errors   []struct {
			Error string `json:"error"`
		} `json:"errors"`
	}
	if err := c.rpc.Call(&signed, "signrawtransactionwithwallet", rawHex); err != nil {
		return "", fmt.Errorf("respend signrawtransactionwithwallet: %w", err)
	}
	if !signed.Complete || signed.Hex == "" {
		if len(signed.Errors) > 0 && signed.Errors[0].Error != "" {
			return "", fmt.Errorf("respend sign incomplete: %s", signed.Errors[0].Error)
		}
		return "", fmt.Errorf("respend sign incomplete")
	}
	rawBytes, err := hex.DecodeString(signed.Hex)
	if err != nil {
		return "", fmt.Errorf("decode signed respend hex: %w", err)
	}
	var msg wire.MsgTx
	if err := msg.Deserialize(bytes.NewReader(rawBytes)); err != nil {
		return "", fmt.Errorf("parse signed respend tx: %w", err)
	}
	wantTxid := msg.TxHash().String()
	txid, err := c.Broadcast(signed.Hex)
	if err != nil {
		var mp json.RawMessage
		if merr := c.rpc.Call(&mp, "getmempoolentry", wantTxid); merr == nil {
			return wantTxid, nil
		}
		return "", fmt.Errorf("respend sendrawtransaction: %w", err)
	}
	if txid == "" {
		return wantTxid, nil
	}
	return txid, nil
}

// BTCTxAbsence classifies whether a persisted pre-broadcast Bitcoin lock
// transaction is present on-chain/mempool or proven absent via its inputs.
type BTCTxAbsence int

const (
	// BTCTxAbsenceUnknown means absence could not be proved (RPC error,
	// missing funding inputs metadata, or inputs spent by an unknown tx).
	BTCTxAbsenceUnknown BTCTxAbsence = iota
	// BTCTxAbsencePresent means the transaction is in the mempool, confirmed
	// on the active chain, has an unspent output, or spent one of its inputs.
	BTCTxAbsencePresent
	// BTCTxAbsenceConflictingSpend means the transaction is absent from
	// mempool/chain/wallet AND at least one of its funding inputs was spent by
	// a different transaction buried at least minConf confirmations deep.
	BTCTxAbsenceConflictingSpend
	// BTCTxAbsenceConflictingUnconfirmed means the transaction is absent from
	// mempool/chain/wallet AND at least one of its funding inputs was spent by
	// a different transaction in the mempool or with fewer than minConf confs.
	BTCTxAbsenceConflictingUnconfirmed
	// BTCTxAbsenceInputsUnspent means the transaction is absent from
	// mempool/chain/wallet AND at least one of its funding inputs is still
	// unspent in the UTXO set (mempool-aware).
	BTCTxAbsenceInputsUnspent
)

// CheckTxAbsence checks whether txid (expected to create vout paying
// redeemScript using inputs) exists on Bitcoin or is provably absent from the
// active chain and mempool. When redeemScript is provided, any conflicting
// spender of a funding input is checked via locateInTx so a malleated funding
// transaction that confirmed under a different txid is never misclassified as
// absent. Works even without -txindex by consulting gettxout on funding inputs.
// Fails closed (BTCTxAbsenceUnknown + err) on any transient/transport error.
func (c *BitcoinChain) CheckTxAbsence(txid string, vout uint32, redeemScript []byte, inputs []Outpoint, minConf int) (BTCTxAbsence, error) {
	if txid == "" || len(inputs) == 0 {
		return BTCTxAbsenceUnknown, nil
	}
	if minConf < 1 {
		minConf = 1
	}

	// 1) Output unspent (mempool-aware)?
	var utxo *struct {
		Confirmations int `json:"confirmations"`
	}
	if err := c.rpc.Call(&utxo, "gettxout", txid, vout, true); err != nil {
		return BTCTxAbsenceUnknown, fmt.Errorf("gettxout %s:%d: %w", txid, vout, err)
	}
	if utxo != nil {
		return BTCTxAbsencePresent, nil
	}

	// 2) In mempool?
	var mp json.RawMessage
	if err := c.rpc.Call(&mp, "getmempoolentry", txid); err == nil {
		return BTCTxAbsencePresent, nil
	} else if !IsRPCErrorCode(err, -5) {
		return BTCTxAbsenceUnknown, fmt.Errorf("getmempoolentry %s: %w", txid, err)
	}

	// 3) Confirmed or in mempool via getrawtransaction?
	var raw struct {
		BlockHash     string `json:"blockhash"`
		Confirmations *int64 `json:"confirmations"`
	}
	if err := c.rpc.Call(&raw, "getrawtransaction", txid, true); err == nil {
		if raw.BlockHash == "" || raw.Confirmations == nil || *raw.Confirmations > 0 {
			return BTCTxAbsencePresent, nil
		}
	} else if !IsRPCErrorCode(err, -5) {
		return BTCTxAbsenceUnknown, fmt.Errorf("getrawtransaction %s: %w", txid, err)
	}

	// 4) Known confirmed in wallet?
	var wtx struct {
		Confirmations int64 `json:"confirmations"`
	}
	if err := c.rpc.Call(&wtx, "gettransaction", txid, true); err == nil {
		if wtx.Confirmations > 0 {
			return BTCTxAbsencePresent, nil
		}
	} else if !IsRPCErrorCode(err, -5) {
		return BTCTxAbsenceUnknown, fmt.Errorf("gettransaction %s: %w", txid, err)
	}

	// 5) Consensus proof via funding inputs (txindex-independent), bracketed
	// by active-chain tip stability so a mid-scan block/reorg fails closed.
	tipBefore, err := c.BestBlockHash()
	if err != nil {
		return BTCTxAbsenceUnknown, fmt.Errorf("getbestblockhash before absence check for %s: %w", txid, err)
	}
	anyInputUnspent := false
	anyConflictingBuried := false
	anyConflictingUnconfirmed := false
	var gettxoutErr error
	var rpcErr error
	var scanMissErr error
	for _, in := range inputs {
		if in.TxID == "" {
			continue
		}
		var inUtxo *struct {
			Confirmations int `json:"confirmations"`
		}
		if err := c.rpc.Call(&inUtxo, "gettxout", in.TxID, in.Vout, true); err != nil {
			if gettxoutErr == nil {
				gettxoutErr = fmt.Errorf("gettxout input %s:%d: %w", in.TxID, in.Vout, err)
			}
			continue
		}
		if inUtxo != nil {
			anyInputUnspent = true
			continue
		}
		// Input is spent: locate spender and distinguish clean scan-window
		// misses from real RPC failures.
		spender, serr := c.findSpender(in.TxID, in.Vout)
		if serr != nil {
			if strings.Contains(serr.Error(), "is spent but its spender was not found") {
				if scanMissErr == nil {
					scanMissErr = fmt.Errorf("find spender of input %s:%d: %w", in.TxID, in.Vout, serr)
				}
			} else if rpcErr == nil {
				rpcErr = fmt.Errorf("find spender of input %s:%d: %w", in.TxID, in.Vout, serr)
			}
			continue
		}
		if spender == "" {
			if scanMissErr == nil {
				scanMissErr = fmt.Errorf("input %s:%d is spent by an unknown tx", in.TxID, in.Vout)
			}
			continue
		}
		if strings.EqualFold(spender, txid) {
			return BTCTxAbsencePresent, nil
		}
		if len(redeemScript) > 0 {
			loc, lerr := c.locateInTx(spender, redeemScript)
			if lerr != nil {
				if rpcErr == nil {
					rpcErr = fmt.Errorf("inspect conflicting spender %s of input %s:%d: %w", spender, in.TxID, in.Vout, lerr)
				}
				continue
			}
			if loc != nil {
				// Malleated funding tx confirmed under a different txid while
				// still funding our HTLC P2SH: fail closed (never mark Ended).
				return BTCTxAbsenceUnknown, fmt.Errorf("funding input %s:%d was spent by %s which still funds the HTLC P2SH at vout %d; inspect before ending", in.TxID, in.Vout, spender, loc.Vout)
			}
		}
		if c.spenderConfirmations(spender) >= minConf {
			anyConflictingBuried = true
		} else {
			anyConflictingUnconfirmed = true
		}
	}
	tipAfter, err := c.BestBlockHash()
	if err != nil {
		return BTCTxAbsenceUnknown, fmt.Errorf("getbestblockhash after absence check for %s: %w", txid, err)
	}
	if tipBefore != tipAfter {
		return BTCTxAbsenceUnknown, fmt.Errorf("chain tip changed during absence check for %s (%s -> %s)", txid, tipBefore, tipAfter)
	}
	if gettxoutErr != nil {
		return BTCTxAbsenceUnknown, gettxoutErr
	}
	if rpcErr != nil {
		return BTCTxAbsenceUnknown, rpcErr
	}
	if anyConflictingBuried {
		return BTCTxAbsenceConflictingSpend, nil
	}
	if anyConflictingUnconfirmed {
		return BTCTxAbsenceConflictingUnconfirmed, nil
	}
	if anyInputUnspent {
		return BTCTxAbsenceInputsUnspent, nil
	}
	if scanMissErr != nil {
		return BTCTxAbsenceUnknown, scanMissErr
	}
	return BTCTxAbsenceUnknown, fmt.Errorf("cannot verify disposition of BTC lock %s", txid)
}

// NewDestScript returns a fresh wallet address' scriptPubKey for the maker to
// receive its claimed BTC, derived locally from the address (no Elements
// validateaddress dependency). It accepts any standard Bitcoin address type the
// wallet hands out (P2PKH, P2SH, bech32 v0/v1).
func (c *BitcoinChain) NewDestScript() ([]byte, error) {
	var addr string
	if err := c.rpc.Call(&addr, "getnewaddress"); err != nil {
		return nil, err
	}
	return c.AddressScript(addr)
}

// AddressScript decodes a Bitcoin address (under this chain's params) and
// returns its scriptPubKey.
func (c *BitcoinChain) AddressScript(addr string) ([]byte, error) {
	a, err := btcutil.DecodeAddress(addr, c.params)
	if err != nil {
		return nil, fmt.Errorf("decode address %q: %w", addr, err)
	}
	if !a.IsForNet(c.params) {
		return nil, fmt.Errorf("address %q not valid for %s", addr, c.params.Name)
	}
	return txscript.PayToAddrScript(a)
}

// Confirmations returns the number of confirmations of a Bitcoin tx via the
// wallet's gettransaction (works for wallet txs only); used by the harness.
func (c *BitcoinChain) Confirmations(txid string) (int, error) {
	var tx struct {
		Confirmations int `json:"confirmations"`
	}
	if err := c.rpc.Call(&tx, "gettransaction", txid); err != nil {
		return 0, err
	}
	return tx.Confirmations, nil
}

// LocatedHTLC is a funded HTLC output found on-chain (or in the wallet's
// mempool) by its EXACT redeemScript, WITHOUT broadcasting anything.
type LocatedHTLC struct {
	TxID   string
	Vout   uint32
	Amount uint64 // satoshis
}

// LocateFundedHTLC searches for an output already paying the P2SH of
// redeemScript — the dry-locate (broadcast-nothing) primitive that makes funding
// the HTLC crash-IDEMPOTENT. The caller (e.g. the LSP payer leg-bridge) computes
// the deterministic redeemScript, persists its refund key, and then — BEFORE
// broadcasting — asks this whether the HTLC is ALREADY funded. If a crash/reorg
// struck between a prior broadcast and the caller persisting the funding facts,
// the funded output is found here and ADOPTED, so the caller never double-funds
// (a second sendtoaddress to the SAME deterministic P2SH would strand the first
// output).
//
// # Return contract — (loc, definitive, err)
//
// The dry-locate feeds an IRREVERSIBLE decision (broadcast the funding), so it
// must never let "I couldn't tell" masquerade as "not funded". The result carries
// a `definitive` flag the caller keys its fail-closed rule on:
//
//   - (loc, true, nil)  — a funded output was DEFINITIVELY found + script-bound.
//     Adopt it; do not broadcast.
//   - (nil, true, nil)  — DEFINITIVELY not funded: EVERY lookup that could reveal
//     an existing funding ran cleanly and none did. Safe to broadcast.
//   - (nil, false, err) — UNCERTAIN: at least one lookup errored (or a candidate
//     that a lookup tied to the P2SH could not be fetched/bound), so a prior
//     self-broadcast funding cannot be ruled out. The caller MUST fail closed —
//     never broadcast; re-drive later. err names the failed lookup(s).
//
// # Wallet-aware lookups
//
// It consults three complementary sources, each reusing LocateHTLCOutputByScript
// for the final script-exact vout/value binding, so the LSP's OWN funding is
// found even on a pruned / non-txindex node or across a mempool eviction:
//
//  1. listunspent minconf=0 filtered to the HTLC P2SH — the wallet's own unspent
//     outputs at that address, INCLUDING a still-unconfirmed (0-conf) one. When
//     the P2SH is watched this surfaces the funded output directly.
//  2. listtransactions — per-output "send" rows carrying the destination address;
//     the LSP's funding send targets exactly the HTLC P2SH. This is where a
//     just-broadcast, still-UNCONFIRMED self-funding shows up because the LSP's
//     own wallet originated it, closing the tight crash window right after the
//     broadcast, before any confirmation.
//  3. scantxoutset over the confirmed UTXO set — a belt-and-suspenders path that
//     finds a CONFIRMED HTLC output even if the wallet's tx history was pruned.
//
// A candidate txid from (1)/(2) is bound to its raw tx wallet-aware: plain
// getrawtransaction first, then gettransaction (the wallet's own tx hex) — so a
// self-broadcast that getrawtransaction misses on a non-txindex node, or after
// the mempool evicted/restart-dropped it, is STILL found and bound.
//
// A located output is verified to pay EXACTLY P2SH(redeemScript) and to be
// unspent; only its own refund/claim key can move it, so adopting it is safe.
func (c *BitcoinChain) LocateFundedHTLC(redeemScript []byte) (*LocatedHTLC, bool, error) {
	addr, err := btcutil.NewAddressScriptHash(redeemScript, c.params)
	if err != nil {
		// Cannot even derive the target address -> cannot certify anything.
		return nil, false, fmt.Errorf("derive HTLC P2SH: %w", err)
	}
	p2sh := addr.EncodeAddress()

	// definitive stays true only while every lookup that could surface an existing
	// funding runs cleanly. The first failed lookup (RPC error, or a P2SH-tied
	// candidate whose tx cannot be fetched/bound) flips it false: a hidden prior
	// funding can no longer be ruled out, so the caller must fail closed.
	definitive := true
	var lookupErrs []string
	note := func(what string, e error) {
		definitive = false
		lookupErrs = append(lookupErrs, fmt.Sprintf("%s: %v", what, e))
	}

	// bindCandidate resolves a txid a lookup already tied to the HTLC P2SH into a
	// script-exact LocatedHTLC. A fetch/bind failure here is NOT benign: the lookup
	// asserted this tx pays the P2SH, so failing to confirm it means a funding may
	// exist that we cannot see -> uncertain (fail closed), never "not funded".
	bindCandidate := func(source, txid string) *LocatedHTLC {
		loc, err := c.locateInTx(txid, redeemScript)
		if err != nil {
			note(source+" candidate "+txid, err)
			return nil
		}
		return loc // may be nil if the tx genuinely does not fund this P2SH (benign)
	}

	seen := map[string]struct{}{}
	once := func(txid string) bool {
		if txid == "" {
			return false
		}
		if _, dup := seen[txid]; dup {
			return false
		}
		seen[txid] = struct{}{}
		return true
	}

	// (1) Wallet-aware: the wallet's OWN unspent outputs at the HTLC P2SH, minconf 0
	// so a still-unconfirmed (mempool) self-funding is included. Surfaces the funded
	// output without needing txindex or the mempool. Yields rows only when the P2SH
	// is watched/owned; otherwise empty (fall through to (2)/(3)).
	var unspents []struct {
		TxID    string `json:"txid"`
		Address string `json:"address"`
	}
	if err := c.rpc.Call(&unspents, "listunspent", 0, 9999999, []interface{}{p2sh}); err != nil {
		note("listunspent", err)
	} else {
		for _, u := range unspents {
			if u.Address != "" && u.Address != p2sh {
				continue
			}
			if !once(u.TxID) {
				continue
			}
			if loc := bindCandidate("listunspent", u.TxID); loc != nil {
				return loc, true, nil
			}
		}
	}

	// (2) Wallet-originated funding (mempool + confirmed). listtransactions "*" count
	// skip include_watchonly — a large count so an older pending funding is not paged
	// out.
	var txns []struct {
		TxID     string `json:"txid"`
		Address  string `json:"address"`
		Category string `json:"category"`
	}
	var lterr error
	for skip := 0; skip < 20000; skip += 1000 {
		var page []struct {
			TxID     string `json:"txid"`
			Address  string `json:"address"`
			Category string `json:"category"`
		}
		if lterr = c.rpc.Call(&page, "listtransactions", "*", 1000, skip, true); lterr != nil {
			break
		}
		txns = append(txns, page...)
		if len(page) < 1000 {
			break
		}
	}
	if lterr != nil {
		note("listtransactions", lterr)
	} else {
		for _, tx := range txns {
			if tx.Address != p2sh {
				continue
			}
			if tx.Category != "send" && tx.Category != "" {
				continue
			}
			if !once(tx.TxID) {
				continue
			}
			if loc := bindCandidate("listtransactions", tx.TxID); loc != nil {
				return loc, true, nil
			}
		}
	}

	// (3) Confirmed UTXO set by address descriptor (no wallet ownership needed).
	var scan struct {
		Success  bool `json:"success"`
		Unspents []struct {
			TxID string `json:"txid"`
		} `json:"unspents"`
	}
	if err := c.rpc.Call(&scan, "scantxoutset", "start", []interface{}{"addr(" + p2sh + ")"}); err != nil {
		note("scantxoutset", err)
	} else if !scan.Success {
		note("scantxoutset", fmt.Errorf("scan did not complete (success=false)"))
	} else {
		for _, u := range scan.Unspents {
			if !once(u.TxID) {
				continue
			}
			if loc := bindCandidate("scantxoutset", u.TxID); loc != nil {
				return loc, true, nil
			}
		}
	}

	if !definitive {
		// UNCERTAIN: nothing bound, but a lookup failed — do NOT certify not-funded.
		return nil, false, fmt.Errorf("locate is UNCERTAIN, a lookup failed (fail closed, do not broadcast): %s", strings.Join(lookupErrs, "; "))
	}
	return nil, true, nil
}

// ClassifyBTCHTLCSpend learns the AUTHORITATIVE on-chain fate of a funded Design-A
// BTC HTLC output — the structural replacement for the LSP payer bridge's persisted
// recoup-vs-refund intent flag. Given the funded outpoint (fundingTxid, vout) + the
// EXACT redeemScript, it reports whether that output is UNSPENT, SPENT_VIA_CLAIM
// (returning the revealed preimage P, sha256(P)==H), or SPENT_VIA_REFUND — by
// reading the chain, not a flag that can go stale across a persist/broadcast crash.
//
// # Return contract — (status, preimage, spenderConfs, definitive, err)
//
// The classification feeds an IRREVERSIBLE decision (settle the taker's hold vs
// release it), so — exactly like LocateFundedHTLC — it must never let "I couldn't
// tell" masquerade as a fate. It fails CLOSED via a `definitive` flag. `spenderConfs`
// is the SECONDARY burial-depth datum (0 when unspent/uncertain, or the spender's
// confirmation count when spent) — best-effort + fail-safe, it NEVER downgrades the
// definitive branch verdict (see spenderConfirmations):
//
//   - (BTCHTLCSpendUnspent, nil, 0, true, nil)   — DEFINITIVELY unspent: gettxout (which
//     accounts for a mempool spend) still shows the output in the UTXO set.
//   - (BTCHTLCSpendClaim, P, confs, true, nil)   — DEFINITIVELY spent via the claim/IF
//     branch; P is the revealed preimage. The maker was paid => the LSP must recoup
//     (at ANY depth — a claim reveals P immutably, so confs are immaterial here).
//   - (BTCHTLCSpendRefund, nil, confs, true, nil)— DEFINITIVELY spent via the refund/ELSE
//     branch; no P. The LSP reclaimed its BTC => release the hold to the taker ONLY once
//     `confs` buries the refund beyond a reorg margin (a 0-conf refund can be replaced
//     by a conflicting maker claim — the LSP keeps watching until it buries).
//   - (BTCHTLCSpendUnknown, nil, 0, false, err)  — UNCERTAIN: a lookup errored, or a
//     spend was seen but the spender/branch could not be resolved. NEVER report
//     UNSPENT here (a stale "unspent" would let the LSP release a hold the maker
//     already claimed against). The caller fails closed and re-drives; err says why.
//
// Wallet-aware + fail-closed: gettxout tests unspent; the spender is found CONFIRMED-first
// via a funding-height-anchored block scan, then the mempool, then the LSP wallet's own
// transactions; the branch is read off the spender's scriptSig by ClassifyBTCHTLCSpendScriptSig.
// The pruned / non-txindex tolerance holds ONLY for the LSP's OWN txs (its refund/funding are
// wallet txs, readable via gettransaction on any node). Reading a NON-wallet maker CLAIM
// confirmed in an older block — the sole on-chain source of P when the maker wins the T_btc
// race — REQUIRES txindex + an unpruned node (assert it once at startup with
// CheckClassifierNodeCapabilities); lacking them, that read fails CLOSED (UNCERTAIN), never a
// wrong verdict, but the front stays stranded until the node is fixed.
func (c *BitcoinChain) ClassifyBTCHTLCSpend(fundingTxid string, vout uint32, redeemScript []byte) (BTCHTLCSpendStatus, []byte, int, bool, error) {
	// Reject a malformed redeemScript up front — claim-detection keys on its H, and a
	// script we cannot read H from can never yield a DEFINITIVE claim/refund verdict.
	if _, err := HashFromHTLCRedeemScript(redeemScript); err != nil {
		return BTCHTLCSpendUnknown, nil, 0, false, fmt.Errorf("classify: %w", err)
	}

	// 1) Still unspent? gettxout include_mempool=true accounts for a mempool spend, so
	//    a non-null result is a DEFINITIVE unspent. An RPC error is UNCERTAIN (fail
	//    closed): never report unspent when the lookup itself failed.
	var utxo *struct {
		Confirmations int `json:"confirmations"`
	}
	if err := c.rpc.Call(&utxo, "gettxout", fundingTxid, vout, true); err != nil {
		return BTCHTLCSpendUnknown, nil, 0, false, fmt.Errorf("classify UNCERTAIN: gettxout %s:%d failed (fail closed, do not act): %w", fundingTxid, vout, err)
	}
	if utxo != nil {
		return BTCHTLCSpendUnspent, nil, 0, true, nil
	}

	// 2) Spent (or the funding vanished in a reorg). Find the spender wallet-aware. A
	//    miss returns "" and an UNCERTAIN error — inherently fail-closed (we never
	//    guess a branch we did not observe).
	spenderTxid, err := c.findSpender(fundingTxid, vout)
	if err != nil {
		return BTCHTLCSpendUnknown, nil, 0, false, err
	}

	// 3) Read the branch off the authoritative on-chain witness of the spender's input
	//    that spends (fundingTxid, vout).
	raw, err := c.rawTxWalletAware(spenderTxid)
	if err != nil {
		return BTCHTLCSpendUnknown, nil, 0, false, fmt.Errorf("classify UNCERTAIN: fetch spender %s (fail closed): %w", spenderTxid, err)
	}
	sigScript, err := htlcSpendSigScript(raw, fundingTxid, vout)
	if err != nil {
		return BTCHTLCSpendUnknown, nil, 0, false, fmt.Errorf("classify UNCERTAIN: %w", err)
	}
	status, preimage, err := ClassifyBTCHTLCSpendScriptSig(sigScript, redeemScript)
	if err != nil {
		return BTCHTLCSpendUnknown, nil, 0, false, fmt.Errorf("classify UNCERTAIN: %w", err)
	}
	// 4) BURIAL DEPTH of the spender (secondary datum; NEVER downgrades the DEFINITIVE
	//    branch verdict above). The LSP payer bridge treats a REFUND as a TERMINAL fate
	//    only once its own refund is BURIED beyond a reorg margin: an UNCONFIRMED (0-conf)
	//    refund can be replaced by a conflicting maker CLAIM (RBF/reorg), so the LSP must
	//    know the depth before releasing the taker's hold. Best-effort + fail-SAFE — a
	//    mempool / unreadable / reorg-conflicted spender reports 0 (SHALLOW), the safe
	//    direction (keep watching, never prematurely release). A CLAIM is acted on at any
	//    depth, so its depth is immaterial (a 0 here on a claim is harmless).
	spenderConfs := c.spenderConfirmations(spenderTxid)
	return status, preimage, spenderConfs, true, nil
}

// spenderConfirmations returns the confirmation DEPTH of an HTLC-spend tx, wallet-aware
// and BEST-EFFORT. It underpins the payer bridge's "a refund is terminal only once BURIED"
// rule: a maker CLAIM can replace an UNCONFIRMED (0-conf) LSP refund via RBF/reorg, so the
// LSP must know how deep its own refund is before releasing the taker's hold.
//
// Sources, in order: verbose getrawtransaction (a confirmed spender on a txindex node, or
// mempool => 0) then the wallet's gettransaction (the LSP's OWN refund on a pruned /
// non-txindex node — the case that MATTERS, since the refund is always a wallet tx). A
// mempool/unconfirmed spender, a conflicted/reorged-out spender (Bitcoin reports a NEGATIVE
// count), or an unreadable count ALL collapse to 0 — the SAFE direction for the burial test
// (read as SHALLOW => keep watching, never prematurely treat a refund as terminal).
func (c *BitcoinChain) spenderConfirmations(txid string) int {
	var grt struct {
		Confirmations int `json:"confirmations"`
	}
	if err := c.rpc.Call(&grt, "getrawtransaction", txid, true); err == nil && grt.Confirmations > 0 {
		return grt.Confirmations
	}
	var gt struct {
		Confirmations int `json:"confirmations"`
	}
	if err := c.rpc.Call(&gt, "gettransaction", txid, true); err == nil && gt.Confirmations > 0 {
		return gt.Confirmations
	}
	return 0
}

// ClassifierNodeCapabilities is the result of CheckClassifierNodeCapabilities — whether the
// bitcoind backing the LSP payer leg-bridge's HTLC-spend classifier can read a NON-wallet
// maker CLAIM confirmed in an older block (the sole on-chain source of P when the maker wins
// the T_btc race).
type ClassifierNodeCapabilities struct {
	Pruned        bool // getblockchaininfo.pruned — an old block body is unreadable when true
	TxindexKnown  bool // getindexinfo reported a "txindex" entry at all
	TxindexSynced bool // ...and that entry is fully synced
}

// OK reports whether the node has BOTH required capabilities: an unpruned chain and a synced
// txindex. Only then can ClassifyBTCHTLCSpend locate + read a non-wallet maker claim.
func (n ClassifierNodeCapabilities) OK() bool {
	return !n.Pruned && n.TxindexKnown && n.TxindexSynced
}

// CheckClassifierNodeCapabilities verifies, ONCE at startup, that the bitcoind backing the LSP
// payer leg-bridge's HTLC-spend classifier can locate + read a NON-wallet maker CLAIM that
// confirmed in an older block. That claim is the ONLY on-chain source of the preimage P when
// the maker wins the T_btc race, so a node that cannot read it can never recoup the front.
//
// Two node properties are REQUIRED — and ONLY for the non-wallet-claim case; the LSP's OWN
// refund/funding are wallet txs, readable via gettransaction on ANY node:
//
//   - txindex present + synced: getrawtransaction on the maker's claim (never a wallet tx, so
//     no gettransaction fallback exists) needs the transaction index. Without it the classifier
//     fetches the claim's raw bytes, fails, and fails CLOSED (UNCERTAIN) forever — P is never
//     extracted, the front is stranded.
//   - unpruned: the funding-height-anchored block scan reads OLD block bodies (getblock) to find
//     the claim. A pruned node cannot serve an old block body, so the scan cannot find it.
//
// Fail-closed classification already prevents a WRONG verdict on such a node (UNCERTAIN, never a
// fabricated fate), so funds are never lost to a mis-settle. This check makes the operational
// requirement EXPLICIT + loud at startup instead of silently stranding a front at classify time.
// It returns caps plus a non-nil error naming what is missing (nil error when both hold); the
// caller logs it, and the payer bridge should refuse to originate a front on a node that lacks
// the capability. RPC errors on the two info calls also fail closed (returned as the error).
func (c *BitcoinChain) CheckClassifierNodeCapabilities() (ClassifierNodeCapabilities, error) {
	var caps ClassifierNodeCapabilities

	var bci struct {
		Pruned bool `json:"pruned"`
	}
	if err := c.rpc.Call(&bci, "getblockchaininfo"); err != nil {
		return caps, fmt.Errorf("classifier node check: getblockchaininfo failed (cannot confirm the node is unpruned): %w", err)
	}
	caps.Pruned = bci.Pruned

	// getindexinfo returns a map keyed by index name; "txindex" present => enabled, with a
	// "synced" flag. Absence of the key means txindex is disabled.
	var idx map[string]struct {
		Synced bool `json:"synced"`
	}
	if err := c.rpc.Call(&idx, "getindexinfo"); err != nil {
		return caps, fmt.Errorf("classifier node check: getindexinfo failed (cannot confirm txindex is present + synced): %w", err)
	}
	ti, ok := idx["txindex"]
	caps.TxindexKnown = ok
	caps.TxindexSynced = ok && ti.Synced

	var missing []string
	if caps.Pruned {
		missing = append(missing, "node is PRUNED (cannot read an old block body to locate a non-wallet maker claim)")
	}
	if !caps.TxindexKnown {
		missing = append(missing, "txindex is DISABLED (cannot getrawtransaction a non-wallet maker claim)")
	} else if !caps.TxindexSynced {
		missing = append(missing, "txindex is present but NOT yet synced")
	}
	if len(missing) > 0 {
		return caps, fmt.Errorf("BTC node backing the payer leg-bridge classifier lacks a required capability: %s; a confirmed NON-wallet maker CLAIM would be unreadable, so P could not be extracted to recoup the front (classification fails closed => the front is stranded, never mis-settled)", strings.Join(missing, "; "))
	}
	return caps, nil
}

// Spender-scan bounds. NOT magic numbers: they are SIZED FROM the LSP payer bridge's
// coupled locktime deltas so the block scan for a spent output's spender covers the
// full realistic offline horizon, never a fixed recent window a longer outage silently
// outruns.
const (
	// bridgeBtcLocktimeDelta mirrors the LSP payer bridge's BTC-HTLC locktime delta
	// (seqdex client xdriver.go BtcLocktimeDelta default: T_btc = btcTip + 100 blocks,
	// ~16h). A spend of the funded output — the maker CLAIM (reveals P, at latest ~T_btc)
	// or the LSP REFUND (at/after T_btc) — therefore lands within roughly this many blocks
	// of the funding.
	bridgeBtcLocktimeDelta = 100
	// spenderScanBlocks bounds the FALLBACK recent-block spender scan, used ONLY when the
	// funding height cannot be read (see findSpender step 3). It is several times the BTC
	// locktime delta so it also absorbs a deep reorg AND an LSP that was offline across the
	// whole HTLC lifetime — a maker CLAIM that confirmed while the LSP slept must stay
	// inside the window, or the LSP could never extract P to recoup (fund-loss). The
	// PRIMARY scan is funding-height-anchored (window-INDEPENDENT) and never relies on
	// this bound.
	spenderScanBlocks = 6 * bridgeBtcLocktimeDelta // 600 blocks (~4 days on BTC)
)

// findSpender locates the tx that spent (fundingTxid, vout), wallet-aware and
// fail-closed. On success it returns the spender txid (nil error). On failure it
// returns "" with an error describing why the fate is UNCERTAIN — either a top-level
// lookup errored (so a source that could hold the spender was skipped) or the spend
// was not found in the scanned range. "" ALWAYS maps to UNCERTAIN in the caller, so a
// miss can only ever fail closed, never produce a wrong definitive verdict.
//
// # Ordering — a CONFIRMED spend WINS over a 0-conf / conflicted one
//
// The lookups run CONFIRMED-FIRST, and that order is LOAD-BEARING (fund-safety), not just
// a perf choice. During the T_btc race the funded output can have TWO would-be spenders in
// flight: the maker's CLAIM (reveals P) and the LSP's own REFUND. If the maker's claim
// CONFIRMED, it is the authoritative fate (the maker was paid) even while the LSP's evicted
// 0-conf refund still lingers in this wallet's history. So:
//
//  1. The funding-height-anchored BLOCK scan runs FIRST. Any CONFIRMED spender — the maker
//     CLAIM that won the race, or a buried refund — is found here and returned, taking
//     precedence over a 0-conf mempool/wallet spend. It also finds a confirmed NON-wallet
//     claim CHEAPLY (near the funding/T_btc height) instead of after the O(mempool)+O(1000
//     wallet-tx) lookups. NB reading such a non-wallet claim's block + branch REQUIRES
//     txindex + an unpruned node (see CheckClassifierNodeCapabilities); the wallet-aware
//     fallbacks below cover only the LSP's OWN txs, never the maker's claim.
//  2. The MEMPOOL — an unconfirmed maker claim or LSP refund, reached only when NO confirmed
//     spender exists yet.
//  3. The LSP wallet's OWN transactions — its 0-conf refund, bound wallet-aware even on a
//     pruned / non-txindex node (it is a wallet tx). A candidate the wallet reports as
//     CONFLICTED (gettransaction confirmations < 0: replaced/evicted, e.g. by a maker claim
//     that beat it) is REJECTED, never returned — returning a dead refund would misclassify
//     a CLAIMED HTLC as refunded and release the taker's hold while the maker already took
//     the BTC (fund-loss). Rejecting it yields "" => UNCERTAIN => the LSP keeps watching
//     until the winning spender confirms (then found by the block scan).
//
// The block scan is ANCHORED at the FUNDING height whenever it can be read: the spender can
// only exist at a height >= the funding height, so walking forward from there is
// window-INDEPENDENT — an old maker CLAIM confirmed while the LSP was offline for the WHOLE
// HTLC lifetime is still found (closing the round-7 hole where a fixed 50-block window
// silently missed such a claim, so the LSP could never extract P and lost its front). When
// the funding height is unreadable the scan falls back to the last spenderScanBlocks blocks
// (a bound sized from the bridge locktime horizon). Each block is matched via getblock
// verbosity 2 — the outpoint is found in the block's input list directly, so a whole block
// costs ONE RPC (no per-tx fetch), keeping a hundreds-of-blocks scan affordable; a hit is
// bound structurally (an input referencing fundingTxid:vout), so it is never ambiguous.
func (c *BitcoinChain) findSpender(fundingTxid string, vout uint32) (string, error) {
	return c.findSpenderSince(fundingTxid, vout, -1)
}

func (c *BitcoinChain) findSpenderSince(fundingTxid string, vout uint32, minHeight int64) (string, error) {
	var lookupErrs []string
	note := func(what string, e error) {
		lookupErrs = append(lookupErrs, fmt.Sprintf("%s: %v", what, e))
	}
	seen := map[string]struct{}{}
	// spends fetches a candidate wallet-aware and reports whether it spends the
	// outpoint. A fetch/parse failure returns false (skip); a genuine miss only ever
	// yields UNCERTAIN, so skipping is safe.
	spends := func(candTxid string) bool {
		if candTxid == "" {
			return false
		}
		if _, dup := seen[candTxid]; dup {
			return false
		}
		seen[candTxid] = struct{}{}
		raw, err := c.rawTxWalletAware(candTxid)
		if err != nil {
			return false
		}
		return spenderSpendsOutpoint(raw, fundingTxid, vout)
	}

	// (1) CONFIRMED spend — block scan FIRST, so a confirmed spender (a maker CLAIM that
	// won the T_btc race, or a buried refund) BEATS a 0-conf mempool/wallet spend and is
	// found cheaply near the funding/T_btc height. Anchor at the funding height when
	// readable (window-INDEPENDENT: never misses an old claim regardless of outage length),
	// else fall back to the last spenderScanBlocks blocks from the tip. Walk FORWARD and
	// stop at the first block spending the outpoint (that spend is unique).
	if tip, err := c.BlockCount(); err != nil {
		// Without the tip the block scan can neither run nor be bounded; note it (it makes
		// the final result UNCERTAIN if the 0-conf sources below also miss) and fall through
		// rather than returning early — a 0-conf mempool/wallet spender may still resolve.
		note("getblockcount", err)
	} else {
		from := tip - spenderScanBlocks
		if minHeight >= 0 {
			from = minHeight
		} else if fh, ok := c.txBlockHeight(fundingTxid); ok {
			// The spender is at height >= the funding height; start exactly there so no
			// in-range block is skipped no matter how long the LSP was offline.
			from = fh
		}
		if from < 0 {
			from = 0
		}
		for h := from; h <= tip; h++ {
			var bh string
			if err := c.rpc.Call(&bh, "getblockhash", h); err != nil {
				// A missing hash for a height <= tip is a real RPC fault, not a benign gap;
				// stop and note it (the caller re-drives).
				note("getblockhash", err)
				break
			}
			spenderTxid, found, err := c.spenderInBlock(bh, fundingTxid, vout)
			if err != nil {
				// This block could hold the spender but we could not read it (a PRUNED node
				// cannot serve an old block body): note it (=> UNCERTAIN at the end) and keep
				// scanning — a later block may still resolve it.
				note("getblock "+bh, err)
				continue
			}
			if found {
				return spenderTxid, nil
			}
		}
	}

	// (2) Mempool — an unconfirmed maker claim or LSP refund (reached only when NO confirmed
	// spender exists yet; a confirmed spend would have been returned by the block scan).
	var mempool []string
	if err := c.rpc.Call(&mempool, "getrawmempool"); err != nil {
		note("getrawmempool", err)
	} else {
		for _, mt := range mempool {
			if spends(mt) {
				return mt, nil
			}
		}
	}

	// (3) The LSP wallet's OWN transactions — its 0-conf refund spend shows here (as a
	// receive back to itself) and binds wallet-aware even on a pruned / non-txindex node (it
	// is a wallet tx). A CONFLICTED candidate is REJECTED, never returned as the spender:
	// gettransaction confirmations < 0 means a conflicting tx confirmed (the LSP's own refund
	// evicted by a maker claim that won the race), so the dead refund is NOT the authoritative
	// spend — returning it would misclassify a claimed HTLC as refunded and release the taker's
	// hold after the maker took the BTC (fund-loss). Rejecting it leaves the fate UNCERTAIN so
	// the LSP keeps watching until the winning (confirmed) spender is found by the block scan.
	var txns []struct {
		TxID string `json:"txid"`
	}
	if err := c.rpc.Call(&txns, "listtransactions", "*", 1000, 0, true); err != nil {
		note("listtransactions", err)
	} else {
		for _, tx := range txns {
			if !spends(tx.TxID) {
				continue
			}
			if c.walletTxConflicted(tx.TxID) {
				note("wallet spender "+tx.TxID, fmt.Errorf("CONFLICTED (gettransaction confirmations < 0): replaced/evicted, likely by a maker claim that won the race — not the authoritative spend, refusing to classify a refund off it"))
				continue
			}
			return tx.TxID, nil
		}
	}

	return "", spenderMissErr(fundingTxid, vout, lookupErrs)
}

// walletTxConflicted reports whether the wallet considers txid CONFLICTED — gettransaction
// confirmations < 0, which Bitcoin sets when a CONFLICTING tx confirmed (e.g. the LSP's own
// 0-conf refund evicted by a maker claim that won the T_btc race). A conflicted tx is DEAD:
// findSpender must never return it as the authoritative spender, or the classifier would read
// a REFUND off a tx the chain already replaced with a CLAIM and release the taker's hold after
// the maker took the BTC (fund-loss). Best-effort + fail-SAFE: an unreadable count returns
// false (never INVENT a conflict) — the block-scan precedence already routes a confirmed claim
// ahead of any 0-conf wallet tx, and a LIVE 0-conf refund must still be classifiable.
func (c *BitcoinChain) walletTxConflicted(txid string) bool {
	var gt struct {
		Confirmations int `json:"confirmations"`
	}
	if err := c.rpc.Call(&gt, "gettransaction", txid, true); err != nil {
		return false
	}
	return gt.Confirmations < 0
}

// spenderMissErr builds the UNCERTAIN error findSpender returns when no spender was
// located. A noted lookup failure means a source that could have held the spender was
// skipped (so a hidden spender cannot be ruled out); with no failures the output is
// spent yet its spender is absent from every scanned source — either way the caller
// fails closed and re-drives, never guessing a fate.
func spenderMissErr(fundingTxid string, vout uint32, lookupErrs []string) error {
	if len(lookupErrs) > 0 {
		return fmt.Errorf("classify UNCERTAIN: spender of %s:%d not found and a lookup failed (fail closed, re-drive): %s", fundingTxid, vout, strings.Join(lookupErrs, "; "))
	}
	return fmt.Errorf("%w: classify UNCERTAIN: output %s:%d is spent but its spender was not found in the mempool, this wallet, or the scanned blocks (funding height..tip, else the last %d blocks) (fail closed, re-drive)", errOutputSpenderNotFound, fundingTxid, vout, spenderScanBlocks)
}

// spenderInBlock reads block <hash> at verbosity 2 (each tx WITH its inputs' prevouts)
// and returns the txid of the first tx that spends (fundingTxid, vout). Verbosity 2
// lets a whole block be matched from the block JSON alone — no per-tx getrawtransaction
// — so a wide (funding-height-anchored) scan costs one RPC per block. Returns
// ("", false, nil) when no tx in the block spends the outpoint, and ("", false, err)
// only when the block itself could not be read (the caller treats that as UNCERTAIN).
func (c *BitcoinChain) spenderInBlock(blockHash, fundingTxid string, vout uint32) (string, bool, error) {
	var blk struct {
		Tx []struct {
			TxID string `json:"txid"`
			Vin  []struct {
				TxID string `json:"txid"`
				Vout uint32 `json:"vout"`
			} `json:"vin"`
		} `json:"tx"`
	}
	if err := c.rpc.Call(&blk, "getblock", blockHash, 2); err != nil {
		return "", false, err
	}
	for _, tx := range blk.Tx {
		for _, vin := range tx.Vin {
			// A coinbase input carries no prevout txid (""), so it never matches a real
			// outpoint; only a genuine spend of (fundingTxid, vout) hits here.
			if vin.TxID == fundingTxid && vin.Vout == vout {
				return tx.TxID, true, nil
			}
		}
	}
	return "", false, nil
}

// txBlockHeight returns the height of the block that confirms txid and whether it could
// be established — the ANCHOR for a window-independent spender scan. Wallet-aware:
// gettransaction carries "blockheight" for a confirmed wallet tx even on a pruned /
// non-txindex node, and the LSP OWNS the funding tx it passes here, so this is the
// reliable path; getrawtransaction verbose (txindex) is the fallback via the confirming
// block header. An unconfirmed / unknown / unreadable tx returns ok=false, and the
// caller widens to the tip-anchored fallback window rather than trusting a bogus height.
func (c *BitcoinChain) txBlockHeight(txid string) (int64, bool) {
	var gt struct {
		BlockHeight *int64 `json:"blockheight"`
		BlockHash   string `json:"blockhash"`
	}
	if err := c.rpc.Call(&gt, "gettransaction", txid, true); err == nil {
		if gt.BlockHeight != nil && *gt.BlockHeight >= 0 {
			return *gt.BlockHeight, true
		}
		if gt.BlockHash != "" {
			if h, ok := c.blockHeaderHeight(gt.BlockHash); ok {
				return h, true
			}
		}
	}
	var rt struct {
		BlockHash string `json:"blockhash"`
	}
	if err := c.rpc.Call(&rt, "getrawtransaction", txid, true); err == nil && rt.BlockHash != "" {
		if h, ok := c.blockHeaderHeight(rt.BlockHash); ok {
			return h, true
		}
	}
	return 0, false
}

// blockHeaderHeight resolves a block hash to its height via getblockheader; ok=false on
// any read failure so the caller falls back rather than anchoring on a bogus height.
func (c *BitcoinChain) blockHeaderHeight(blockHash string) (int64, bool) {
	var hdr struct {
		Height int64 `json:"height"`
	}
	if err := c.rpc.Call(&hdr, "getblockheader", blockHash); err != nil {
		return 0, false
	}
	return hdr.Height, true
}

// locateInTx resolves txid to the HTLC output paying P2SH(redeemScript):
//
//   - (loc, nil) — txid funds this exact P2SH; loc is the bound outpoint/value.
//   - (nil, nil) — txid fetched + parsed cleanly but does NOT fund this P2SH
//     (a false candidate; a certain, benign negative).
//   - (nil, err) — txid could NOT be fetched (unavailable via getrawtransaction
//     AND gettransaction); the caller must treat this as UNCERTAIN.
//
// The fetch is wallet-aware: getrawtransaction (mempool / txindex) first, then
// gettransaction (the wallet's own tx hex) so a self-broadcast that
// getrawtransaction misses — pruned / non-txindex node, or evicted/restart-dropped
// mempool — is still bound.
func (c *BitcoinChain) locateInTx(txid string, redeemScript []byte) (*LocatedHTLC, error) {
	rawHex, err := c.rawTxWalletAware(txid)
	if err != nil {
		return nil, err
	}
	vout, value, err := LocateHTLCOutputByScript(c.params, rawHex, redeemScript)
	if err != nil {
		// Fetched + parsed, but this tx does not pay our P2SH: a certain negative.
		return nil, nil
	}
	return &LocatedHTLC{TxID: txid, Vout: vout, Amount: value}, nil
}

// rawTxWalletAware returns txid's raw (Bitcoin-serialized) hex, consulting the
// WALLET when the mempool/txindex view misses it. getrawtransaction covers a
// mempool tx (always) and any confirmed tx on a txindex node; gettransaction is
// the wallet-aware fallback that returns the LSP's OWN funding hex even on a
// non-txindex/pruned node or after the mempool dropped the still-unconfirmed
// self-broadcast (a node restart or eviction) — because the wallet persists its
// own transactions. Returns an error only when BOTH paths fail to produce hex.
//
// The wallet fallback ONLY covers the LSP's own txs. A NON-wallet tx — the maker's
// CLAIM, the sole on-chain source of P — has NO gettransaction hex, so it is readable
// here solely via getrawtransaction: i.e. it REQUIRES txindex (or the claim still in the
// mempool). On a non-txindex node a confirmed non-wallet claim returns an error here and
// the caller fails CLOSED (UNCERTAIN); CheckClassifierNodeCapabilities asserts that
// requirement up front so the front is not silently stranded at classify time.
func (c *BitcoinChain) rawTxWalletAware(txid string) (string, error) {
	// Primary: getrawtransaction (non-verbose). Returns "" with nil err when the
	// node has no such tx in mempool/index, so treat empty as a miss and fall back.
	if raw, err := c.RawTx(txid); err == nil && raw != "" {
		return raw, nil
	}
	// Wallet-aware fallback: gettransaction include_watchonly verbose. Its "hex" is
	// the raw tx (present whenever the wallet knows the tx); "decoded"/walletconflicts
	// are surfaced by verbose but we bind off hex.
	var gt struct {
		Hex string `json:"hex"`
	}
	if err := c.rpc.Call(&gt, "gettransaction", txid, true, true); err != nil {
		return "", fmt.Errorf("gettransaction %s: %w", txid, err)
	}
	if gt.Hex == "" {
		return "", fmt.Errorf("tx %s not available via getrawtransaction or gettransaction", txid)
	}
	return gt.Hex, nil
}

// EnsureWalletLoaded makes sure the node has this chain's wallet loaded, loading it from the
// node's disk when it is not (a node restarted without it in its startup list drops it). A cross
// maker that posted with its wallet unloaded made offers it could never fill: every BTC lock
// failed with "Requested wallet does not exist or is not loaded". It returns an error when the
// wallet cannot be loaded.
func (c *BitcoinChain) EnsureWalletLoaded() error {
	var info struct {
		WalletName string `json:"walletname"`
	}
	err := c.rpc.Call(&info, "getwalletinfo")
	if err == nil {
		return nil
	}
	if !strings.Contains(err.Error(), "-18") && !strings.Contains(err.Error(), "not loaded") {
		return fmt.Errorf("getwalletinfo: %w", err)
	}
	var res struct {
		Name string `json:"name"`
	}
	if lerr := c.rpc.Call(&res, "loadwallet", c.rpc.wallet); lerr != nil && !strings.Contains(lerr.Error(), "already loaded") {
		return fmt.Errorf("the node's wallet %q is not loaded and does not load: %w", c.rpc.wallet, lerr)
	}
	return nil
}

// SpendableSats is what the wallet can spend now (its trusted balance), in satoshis.
func (c *BitcoinChain) SpendableSats() (uint64, error) {
	var b struct {
		Mine struct {
			Trusted float64 `json:"trusted"`
		} `json:"mine"`
	}
	if err := c.rpc.Call(&b, "getbalances"); err != nil {
		return 0, err
	}
	return uint64(b.Mine.Trusted*1e8 + 0.5), nil
}
