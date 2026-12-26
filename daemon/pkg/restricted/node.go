package restricted

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/posfinality"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

// errNoFeeCoins marks that SelectFeeCoins found no explicit spendable wallet
// coins covering the required fee in any candidate asset (distinct from RPC or
// lockunspent operational errors).
var errNoFeeCoins = errors.New("no explicit spendable fee coins")

const (
	lockFeeVBytes    = 900
	refundFeeVBytes  = 400
	respendBaseVsize = 250
	certLookback     = 144
)

// Node is the Sequentia node and the wallet a party pays fees and pots from.
// The wallet never holds a restricted coin: those sit at enclaves, found by
// scanning the chain, and are signed by the holder's enclave key.
type Node struct {
	Chain *xchain.Chain

	selectMu sync.Mutex
	resvMu   sync.Mutex
	reserved map[string]struct{}
}

func (n *Node) rpc() *xchain.RPC { return n.Chain.RPC() }

// Genesis is the chain's genesis hash in internal byte order (the sighash's).
func (n *Node) Genesis() ([32]byte, error) {
	var h string
	if err := n.rpc().Call(&h, "getblockhash", 0); err != nil {
		return [32]byte{}, err
	}
	return ReverseHex(h)
}

// MedianTime is the tip's median time past.
func (n *Node) MedianTime() (int64, error) {
	var info struct {
		MedianTime int64 `json:"mediantime"`
	}
	if err := n.rpc().Call(&info, "getblockchaininfo"); err != nil {
		return 0, err
	}
	return info.MedianTime, nil
}

// Now is the later of this machine's clock and the chain's median time past:
// the time every deadline here is judged by, as the policy server judges it.
func (n *Node) Now() time.Time {
	t := time.Now()
	if m, err := n.MedianTime(); err == nil && m > t.Unix() {
		t = time.Unix(m, 0)
	}
	return t
}

func atoms(v json.Number) (uint64, error) {
	f, err := v.Float64()
	if err != nil {
		return 0, err
	}
	return uint64(math.Round(f * 1e8)), nil
}

// EnclaveCoins lists the unspent explicit coins of an asset (display hex) at an
// enclave script, by scanning the UTXO set.
func (n *Node) EnclaveCoins(spk []byte, asset string) ([]Coin, error) {
	var res struct {
		Unspents []struct {
			Txid   string      `json:"txid"`
			Vout   uint32      `json:"vout"`
			Asset  string      `json:"asset"`
			Amount json.Number `json:"amount"`
		} `json:"unspents"`
	}
	var err error
	for try := 0; try < 20; try++ {
		if err = n.rpc().Call(&res, "scantxoutset", "start", []string{"raw(" + hex.EncodeToString(spk) + ")"}); err == nil {
			break
		}
		if !strings.Contains(err.Error(), "in progress") {
			return nil, err
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		return nil, err
	}
	a, err := ReverseHex(asset)
	if err != nil {
		return nil, err
	}
	var out []Coin
	for _, u := range res.Unspents {
		if !strings.EqualFold(u.Asset, asset) {
			continue // a blinded coin, or another asset
		}
		v, err := atomsExact(u.Amount)
		if err != nil {
			return nil, err
		}
		if v == 0 {
			continue
		}
		// Filter out coins already spent in the mempool (scantxoutset reads
		// only the confirmed UTXO set) and confirm exact explicit asset/value.
		live, cerr := n.CoinAt(u.Txid, u.Vout)
		if cerr != nil {
			return nil, cerr
		}
		if live == nil {
			continue
		}
		if live.Asset != a || live.Value != v || !bytes.Equal(live.Script, spk) {
			continue
		}
		out = append(out, Coin{Txid: strings.ToLower(u.Txid), Vout: u.Vout, Asset: a, Value: v, Script: spk})
	}
	return out, nil
}

// SumCoins sums the values of coins with uint64 overflow protection.
func SumCoins(cs []Coin) (uint64, error) {
	var total uint64
	for _, c := range cs {
		var err error
		if total, err = addUint64(total, c.Value); err != nil {
			return 0, err
		}
	}
	return total, nil
}

func (n *Node) isReserved(txid string, vout uint32) bool {
	n.resvMu.Lock()
	defer n.resvMu.Unlock()
	_, ok := n.reserved[outpointKey(txid, vout)]
	return ok
}

func (n *Node) reserve(sets ...[]Coin) {
	n.resvMu.Lock()
	defer n.resvMu.Unlock()
	if n.reserved == nil {
		n.reserved = map[string]struct{}{}
	}
	for _, cs := range sets {
		for _, c := range cs {
			n.reserved[outpointKey(c.Txid, c.Vout)] = struct{}{}
		}
	}
}

func (n *Node) unreserve(sets ...[]Coin) {
	n.resvMu.Lock()
	defer n.resvMu.Unlock()
	for _, cs := range sets {
		for _, c := range cs {
			delete(n.reserved, outpointKey(c.Txid, c.Vout))
		}
	}
}

func addUint64(a, b uint64) (uint64, error) {
	if a > math.MaxUint64-b {
		return 0, fmt.Errorf("amount overflows uint64")
	}
	return a + b, nil
}

func sortCoinsLargestFirst(cs []Coin) {
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].Value != cs[j].Value {
			return cs[i].Value > cs[j].Value
		}
		if cs[i].Txid != cs[j].Txid {
			return cs[i].Txid < cs[j].Txid
		}
		return cs[i].Vout < cs[j].Vout
	})
}

// LockFeeNeed prices a seller lock's fees from a single exchange-rate snapshot
// and returns lockFee, refundFee, and the total pot-asset atoms the wallet must
// supply (pot + lock fee + two refund fee reserves).
func (n *Node) LockFeeNeed(potAsset string, potValue, rfaPerVb uint64) (lockFee, refundFee, total uint64, err error) {
	if potAsset == "" || potValue == 0 || rfaPerVb == 0 {
		return 0, 0, 0, fmt.Errorf("pot asset, pot value and fee rate are required")
	}
	rate, listed, err := n.Chain.FeeExchangeRateErr(potAsset)
	if err != nil {
		return 0, 0, 0, err
	}
	if !listed || rate == 0 {
		return 0, 0, 0, fmt.Errorf("the node accepts no fees in %s", potAsset)
	}
	refundFee, err = feeAtomsForRate(rate, refundFeeVBytes, rfaPerVb)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("fee in %s: %w", potAsset, err)
	}
	reserve, err := addUint64(refundFee, refundFee)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("refund fee reserve: %w", err)
	}
	lockFee, err = feeAtomsForRate(rate, lockFeeVBytes, rfaPerVb)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("fee in %s: %w", potAsset, err)
	}
	sub, err := addUint64(potValue, lockFee)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("pot and fee total: %w", err)
	}
	total, err = addUint64(sub, reserve)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("pot and fee total: %w", err)
	}
	return lockFee, refundFee, total, nil
}

// selectWalletCoins selects confirmed explicit spendable wallet coins of an
// asset worth at least need, excluding coins currently reserved in memory.
// When nativeSegwitOnly is true, only standard P2WPKH and P2TR coins are
// selected (required for DvP inputs, which must sign via witness without
// scriptSig or non-standard witness stacks). Caller must hold n.selectMu.
func (n *Node) selectWalletCoins(asset string, need uint64) ([]Coin, error) {
	return n.selectWalletCoinsFiltered(asset, need, false)
}

func isStandardWalletSPK(spk []byte) bool {
	return (len(spk) == 22 && spk[0] == 0x00 && spk[1] == 0x14) ||
		(len(spk) == 34 && spk[0] == 0x51 && spk[1] == 0x20)
}

func (n *Node) selectWalletCoinsFiltered(asset string, need uint64, nativeSegwitOnly bool) ([]Coin, error) {
	var us []struct {
		Txid         string      `json:"txid"`
		Vout         uint32      `json:"vout"`
		Asset        string      `json:"asset"`
		Amount       json.Number `json:"amount"`
		ScriptPubKey string      `json:"scriptPubKey"`
		Spendable    bool        `json:"spendable"`
		AmountBlind  string      `json:"amountblinder"`
		AssetBlind   string      `json:"assetblinder"`
	}
	if err := n.rpc().Call(&us, "listunspent", 1, 9999999, []string{}, false, map[string]interface{}{"asset": asset}); err != nil {
		return nil, err
	}
	a, err := ReverseHex(asset)
	if err != nil {
		return nil, err
	}
	isBlinded := func(h string) bool {
		return h != "" && strings.Trim(h, "0") != ""
	}
	var cands []Coin
	for _, u := range us {
		if !strings.EqualFold(u.Asset, asset) || !u.Spendable || isBlinded(u.AmountBlind) || isBlinded(u.AssetBlind) {
			continue
		}
		if n.isReserved(u.Txid, u.Vout) {
			continue
		}
		v, err := atomsExact(u.Amount)
		if err != nil {
			return nil, err
		}
		if v == 0 {
			continue
		}
		spk, err := hex.DecodeString(u.ScriptPubKey)
		if err != nil {
			return nil, err
		}
		if nativeSegwitOnly && !isStandardWalletSPK(spk) {
			continue
		}
		cands = append(cands, Coin{Txid: strings.ToLower(u.Txid), Vout: u.Vout, Asset: a, Value: v, Script: spk})
	}
	sortCoinsLargestFirst(cands)
	var got []Coin
	var sum uint64
	for _, c := range cands {
		if sum >= need {
			break
		}
		nextSum, err := addUint64(sum, c.Value)
		if err != nil {
			return nil, fmt.Errorf("wallet coin sum in %s: %w", asset, err)
		}
		got = append(got, c)
		sum = nextSum
	}
	if sum < need {
		return nil, fmt.Errorf("the wallet holds %d of %s in explicit confirmed coins, short of %d", sum, asset, need)
	}
	return got, nil
}

// WalletCoins selects confirmed explicit wallet coins of an asset worth at
// least need, largest first, and locks them persistently so no other spend takes them.
func (n *Node) WalletCoins(asset string, need uint64) ([]Coin, error) {
	n.selectMu.Lock()
	defer n.selectMu.Unlock()
	got, err := n.selectWalletCoins(asset, need)
	if err != nil {
		return nil, err
	}
	if err := n.Lock(got); err != nil {
		return nil, err
	}
	return got, nil
}

// WalletCoinsTemp selects confirmed explicit standard-wallet (P2WPKH/P2TR)
// coins of an asset worth at least need, largest first, and locks them
// non-persistently so a crash before persisting recovery state never strands
// persistent wallet locks and selected coins are always DvP-signable.
func (n *Node) WalletCoinsTemp(asset string, need uint64) ([]Coin, error) {
	n.selectMu.Lock()
	defer n.selectMu.Unlock()
	got, err := n.selectWalletCoinsFiltered(asset, need, true)
	if err != nil {
		return nil, err
	}
	if err := n.LockTemp(got); err != nil {
		return nil, err
	}
	return got, nil
}

// Lock keeps coins from the wallet's own spends persistently across restarts
// (used for reserved refund coins); LockTemp locks coins non-persistently for
// an in-flight transaction; Unlock gives them back.
func (n *Node) Lock(cs []Coin) error     { return n.lockunspent(false, true, cs) }
func (n *Node) LockTemp(cs []Coin) error { return n.lockunspent(false, false, cs) }
func (n *Node) Unlock(cs []Coin) error   { return n.lockunspent(true, false, cs) }

// UnlockUnreserved unlocks only those coins not currently held by an active
// in-memory LockReservation, serialized under selectMu so a concurrent
// ReserveLock cannot claim a coin between the check and the unlock.
func (n *Node) UnlockUnreserved(cs []Coin) error {
	if len(cs) == 0 {
		return nil
	}
	n.selectMu.Lock()
	defer n.selectMu.Unlock()
	var free []Coin
	for _, c := range cs {
		if !n.isReserved(c.Txid, c.Vout) {
			free = append(free, c)
		}
	}
	return n.Unlock(free)
}

func (n *Node) lockunspent(unlock, persistent bool, cs []Coin) error {
	if len(cs) == 0 {
		return nil
	}
	var ops []map[string]interface{}
	for _, c := range cs {
		ops = append(ops, map[string]interface{}{"txid": c.Txid, "vout": c.Vout})
	}
	var ok bool
	var err error
	switch {
	case unlock:
		err = n.rpc().Call(&ok, "lockunspent", true, ops)
	case persistent:
		// Persistent, so a restart keeps a refund's reserved fee coin set aside.
		err = n.rpc().Call(&ok, "lockunspent", false, ops, true)
	default:
		err = n.rpc().Call(&ok, "lockunspent", false, ops)
	}
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("lockunspent returned false")
	}
	return nil
}

// NewV1Script is a fresh v1 (taproot) script of the wallet: where a pot's
// refund pays home. Never a v0 key's script, which may be a staking key's.
func (n *Node) NewV1Script() ([]byte, error) {
	var addr string
	if err := n.rpc().Call(&addr, "getnewaddress", "", "bech32m"); err != nil {
		return nil, err
	}
	spk, err := n.Chain.AddressScriptPubKey(addr)
	if err != nil {
		return nil, err
	}
	b, err := hex.DecodeString(spk)
	if err != nil {
		return nil, err
	}
	if _, err := ProgramOf(b); err != nil {
		return nil, err
	}
	return b, nil
}

// NewScript is a fresh wallet script for change.
func (n *Node) NewScript() ([]byte, error) { return n.Chain.NewDestScript() }

// SignWallet signs the transaction's native-segwit wallet inputs (SIGHASH_ALL),
// leaving the others (and all scriptSigs, preserving pre-signing txid) as they are.
func (n *Node) SignWallet(u *Unsigned) error {
	raw, err := u.Hex()
	if err != nil {
		return err
	}
	var res struct {
		Hex string `json:"hex"`
	}
	if err := n.rpc().Call(&res, "signrawtransactionwithwallet", raw); err != nil {
		return err
	}
	signed, err := txFromHex(res.Hex)
	if err != nil {
		return err
	}
	if len(signed.Inputs) != len(u.Tx.Inputs) {
		return fmt.Errorf("the wallet returned %d inputs for %d", len(signed.Inputs), len(u.Tx.Inputs))
	}
	for i, in := range signed.Inputs {
		if len(u.Tx.Inputs[i].Witness) == 0 && len(in.Witness) > 0 {
			u.Tx.Inputs[i].Witness = in.Witness
		}
	}
	return nil
}

// SignRefundWallet signs every fee input (indices >= 1) of a refund
// transaction, preserving input 0's covenant witness. Unlike SignWallet it
// accepts wrapped-segwit and legacy wallet inputs (copying scriptSig as well as
// witness) and verifies that every fee input was signed.
func (n *Node) SignRefundWallet(u *Unsigned) error {
	return n.signWalletInputs(u, 1, "fee input")
}

// SignAllWallet signs every input of a wallet transaction (copying scriptSig
// as well as witness) and verifies that every input was signed without error.
func (n *Node) SignAllWallet(u *Unsigned) error {
	return n.signWalletInputs(u, 0, "input")
}

func (n *Node) signWalletInputs(u *Unsigned, start int, label string) error {
	raw, err := u.Hex()
	if err != nil {
		return err
	}
	var res struct {
		Hex      string `json:"hex"`
		Complete bool   `json:"complete"`
		Errors   []struct {
			Txid  string `json:"txid"`
			Vout  uint32 `json:"vout"`
			Error string `json:"error"`
		} `json:"errors"`
	}
	if err := n.rpc().Call(&res, "signrawtransactionwithwallet", raw); err != nil {
		return err
	}
	signed, err := txFromHex(res.Hex)
	if err != nil {
		return err
	}
	if len(signed.Inputs) != len(u.Tx.Inputs) {
		return fmt.Errorf("the wallet returned %d inputs for %d", len(signed.Inputs), len(u.Tx.Inputs))
	}
	errByOutpoint := make(map[string]string, len(res.Errors))
	for _, e := range res.Errors {
		if e.Error != "" {
			errByOutpoint[outpointKey(e.Txid, e.Vout)] = e.Error
		}
	}
	for i := start; i < len(signed.Inputs); i++ {
		op := InputOutpoint(u.Tx.Inputs[i])
		if msg, bad := errByOutpoint[outpointKey(op.Txid, op.Vout)]; bad {
			return fmt.Errorf("wallet signing failed for %s %d (%s:%d): %s", label, i, op.Txid, op.Vout, msg)
		}
		in := signed.Inputs[i]
		if len(in.Witness) == 0 && len(in.Script) == 0 {
			return fmt.Errorf("wallet did not sign %s %d (%s:%d)", label, i, op.Txid, op.Vout)
		}
		u.Tx.Inputs[i].Witness = in.Witness
		u.Tx.Inputs[i].Script = in.Script
	}
	return nil
}

// SignOffered signs, with the wallet, the native-segwit/taproot inputs of a
// trade that spend the coins offered, and no other. A wallet signs every input
// it can, and its own list of its coins is never complete: a coin whose trade
// a reorg un-mined, and a conflicting spend then cancelled, is unspent on the
// chain while the wallet, still counting the cancelled trade as its spend,
// lists it nowhere. So the inputs to sign are named by the coins offered, never
// by what the wallet lists, and a wallet that would sign any other input
// (witness or scriptSig) refuses the trade: that input is a coin of ours that
// we never offered. Every offered input must gain a non-empty witness without
// mutating scriptSig (preserving u.Txid()).
func (n *Node) SignOffered(u *Unsigned, offered []Coin) error {
	if u == nil || u.Tx == nil {
		return fmt.Errorf("cannot sign nil transaction")
	}
	if len(offered) == 0 {
		return fmt.Errorf("no offered wallet coins to sign")
	}
	origTxid := u.Txid()
	raw, err := u.Hex()
	if err != nil {
		return err
	}
	var res struct {
		Hex    string `json:"hex"`
		Errors []struct {
			Txid  string `json:"txid"`
			Vout  uint32 `json:"vout"`
			Error string `json:"error"`
		} `json:"errors"`
	}
	if err := n.rpc().Call(&res, "signrawtransactionwithwallet", raw); err != nil {
		return err
	}
	signed, err := txFromHex(res.Hex)
	if err != nil {
		return err
	}
	if len(signed.Inputs) != len(u.Tx.Inputs) {
		return fmt.Errorf("the wallet returned %d inputs for %d", len(signed.Inputs), len(u.Tx.Inputs))
	}
	for i := range signed.Inputs {
		gotOp := InputOutpoint(signed.Inputs[i])
		wantOp := InputOutpoint(u.Tx.Inputs[i])
		if outpointKey(gotOp.Txid, gotOp.Vout) != outpointKey(wantOp.Txid, wantOp.Vout) {
			return fmt.Errorf("the wallet reordered input %d (%s:%d != %s:%d)", i, gotOp.Txid, gotOp.Vout, wantOp.Txid, wantOp.Vout)
		}
	}
	mine := map[int]bool{}
	for _, i := range OfferedInputs(u, offered) {
		mine[i] = true
	}
	if len(mine) != len(offered) {
		return fmt.Errorf("transaction matched %d of %d offered wallet inputs", len(mine), len(offered))
	}
	errByOutpoint := make(map[string]string, len(res.Errors))
	for _, e := range res.Errors {
		if e.Error != "" {
			errByOutpoint[outpointKey(e.Txid, e.Vout)] = e.Error
		}
	}
	for i, in := range signed.Inputs {
		if !mine[i] && (!sameWitness(in.Witness, u.Tx.Inputs[i].Witness) || !bytes.Equal(in.Script, u.Tx.Inputs[i].Script)) {
			op := InputOutpoint(u.Tx.Inputs[i])
			return fmt.Errorf("the wallet would sign input %d, %s:%d, a coin of ours not offered", i, op.Txid, op.Vout)
		}
	}
	for i := range mine {
		op := InputOutpoint(u.Tx.Inputs[i])
		if msg, bad := errByOutpoint[outpointKey(op.Txid, op.Vout)]; bad {
			return fmt.Errorf("wallet signing failed for offered input %d (%s:%d): %s", i, op.Txid, op.Vout, msg)
		}
		if !bytes.Equal(signed.Inputs[i].Script, u.Tx.Inputs[i].Script) {
			return fmt.Errorf("offered input %d (%s:%d) requires a scriptSig, which changes txid", i, op.Txid, op.Vout)
		}
		if len(signed.Inputs[i].Witness) == 0 {
			return fmt.Errorf("wallet did not sign offered input %d (%s:%d)", i, op.Txid, op.Vout)
		}
	}
	if signed.TxHash().String() != origTxid {
		return fmt.Errorf("the wallet returned a different transaction (%s != %s)", signed.TxHash().String(), origTxid)
	}
	for i := range mine {
		u.Tx.Inputs[i].Witness = signed.Inputs[i].Witness
	}
	if u.Txid() != origTxid {
		return fmt.Errorf("signing offered inputs changed txid (%s -> %s)", origTxid, u.Txid())
	}
	return nil
}

func sameWitness(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

// Broadcast sends a transaction.
func (n *Node) Broadcast(u *Unsigned) (string, error) {
	raw, err := u.Hex()
	if err != nil {
		return "", err
	}
	return n.Chain.Broadcast(raw)
}

func (n *Node) coinAtWithConf(txid string, vout uint32) (*Coin, int64, error) {
	var o *struct {
		Confirmations int64       `json:"confirmations"`
		Value         json.Number `json:"value"`
		Asset         string      `json:"asset"`
		AssetCommit   string      `json:"assetcommitment"`
		ValueCommit   string      `json:"valuecommitment"`
		ScriptPubKey  struct {
			Hex string `json:"hex"`
		} `json:"scriptPubKey"`
	}
	if err := n.rpc().Call(&o, "gettxout", txid, vout, true); err != nil {
		return nil, 0, err
	}
	if o == nil {
		return nil, 0, nil
	}
	if o.Asset == "" || o.AssetCommit != "" || o.ValueCommit != "" || o.Value.String() == "" {
		return nil, 0, fmt.Errorf("%s:%d is not explicit", txid, vout)
	}
	a, err := ReverseHex(o.Asset)
	if err != nil {
		return nil, 0, err
	}
	v, err := atomsExact(o.Value)
	if err != nil {
		return nil, 0, err
	}
	if v == 0 {
		return nil, 0, fmt.Errorf("%s:%d has zero value", txid, vout)
	}
	spk, err := hex.DecodeString(o.ScriptPubKey.Hex)
	if err != nil {
		return nil, 0, err
	}
	return &Coin{Txid: strings.ToLower(txid), Vout: vout, Asset: a, Value: v, Script: spk}, o.Confirmations, nil
}

// CoinAt reads an unspent explicit output.
func (n *Node) CoinAt(txid string, vout uint32) (*Coin, error) {
	c, _, err := n.coinAtWithConf(txid, vout)
	return c, err
}

// ConfirmedCoinAt reads an unspent explicit output and refuses unconfirmed
// (0-conf mempool) coins so counterparty inputs cannot depend on unconfirmed
// parent transactions.
func (n *Node) ConfirmedCoinAt(txid string, vout uint32) (*Coin, error) {
	c, confs, err := n.coinAtWithConf(txid, vout)
	if err != nil || c == nil {
		return c, err
	}
	if confs < 1 {
		return nil, fmt.Errorf("%s:%d is unconfirmed (confirmations=%d)", c.Txid, c.Vout, confs)
	}
	return c, nil
}

// IsOwnScript reports whether spk decodes to any address recognized as owned
// (ismine or iswatchonly) by the wallet. This catches wallet-controlled coins
// even when they are hidden from listunspent (e.g. behind an evicted tx).
func (n *Node) IsOwnScript(spk []byte) (bool, error) {
	own, _, err := n.inspectScriptOwnership(spk)
	return own, err
}

// InspectScriptOwnership decodes spk and reports both whether any decoded
// address belongs to the wallet (ismine or iswatchonly) and whether spk had at
// least one standard address representation.
func (n *Node) InspectScriptOwnership(spk []byte) (owned bool, addressable bool, err error) {
	return n.inspectScriptOwnership(spk)
}

func (n *Node) inspectScriptOwnership(spk []byte) (bool, bool, error) {
	if len(spk) == 0 {
		return false, false, nil
	}
	var dec struct {
		Address   string   `json:"address"`
		Addresses []string `json:"addresses"`
		P2SH      string   `json:"p2sh"`
		Segwit    *struct {
			Address   string   `json:"address"`
			Addresses []string `json:"addresses"`
		} `json:"segwit"`
	}
	if err := n.rpc().Call(&dec, "decodescript", hex.EncodeToString(spk)); err != nil {
		return false, false, err
	}
	seen := map[string]bool{}
	var addrs []string
	add := func(a string) {
		if a != "" && !seen[a] {
			seen[a] = true
			addrs = append(addrs, a)
		}
	}
	add(dec.Address)
	for _, a := range dec.Addresses {
		add(a)
	}
	// Only direct addresses establish whether spk itself has a standard
	// address representation; also query segwit/p2sh wrappers for ownership.
	addressable := len(addrs) > 0
	if dec.Segwit != nil {
		add(dec.Segwit.Address)
		for _, a := range dec.Segwit.Addresses {
			add(a)
		}
	}
	add(dec.P2SH)
	for _, addr := range addrs {
		var info struct {
			IsMine      bool `json:"ismine"`
			IsWatchOnly bool `json:"iswatchonly"`
		}
		if err := n.rpc().Call(&info, "getaddressinfo", addr); err != nil {
			return false, addressable, err
		}
		if info.IsMine || info.IsWatchOnly {
			return true, addressable, nil
		}
	}
	return false, addressable, nil
}

// InMempool says whether the node's mempool holds txid.
func (n *Node) InMempool(txid string) bool {
	var e json.RawMessage
	return n.rpc().Call(&e, "getmempoolentry", txid) == nil
}

// TxStatus describes where a transaction currently stands on the node: in a
// block of the active chain (with its PoS certification and Bitcoin anchor
// burial), in the mempool, or absent from both.
type TxStatus struct {
	InChain            bool
	InMempool          bool
	BlockHash          string
	Height             int64
	Confirmations      int64
	Certified          bool
	CertPresent        bool
	Anchored           bool
	AnchorStatus       string
	AnchorDepth        int64
	HeaderDepth        *int64
	BlockAnchorMissing bool
}

// Final reports whether the transaction is in a certified block of the active
// chain whose Bitcoin anchor is buried by at least requiredDepth blocks (or, on
// an unanchored chain, buried by at least requiredDepth blocks above it).
func (ts TxStatus) Final(requiredDepth int64) bool {
	if !ts.InChain {
		return false
	}
	if requiredDepth < 1 {
		requiredDepth = 1
	}
	if ts.CertPresent && !ts.Certified {
		return false
	}
	if ts.Anchored {
		if ts.BlockAnchorMissing || ts.AnchorStatus != "ok" {
			return false
		}
		if ts.HeaderDepth != nil && *ts.HeaderDepth < requiredDepth {
			return false
		}
		return ts.AnchorDepth >= requiredDepth
	}
	return ts.AnchorDepth >= requiredDepth
}

// EffectiveWalletName returns the wallet name currently served by the node's
// RPC endpoint via getwalletinfo. If the RPC endpoint does not implement
// getwalletinfo (e.g. a lightweight test stub returning -32601), it returns
// ("", false, nil) so callers can fall back to the configured flag name.
func (n *Node) EffectiveWalletName() (string, bool, error) {
	var info struct {
		WalletName string `json:"walletname"`
	}
	if err := n.rpc().Call(&info, "getwalletinfo"); err != nil {
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "method not found") || strings.Contains(low, "-32601") {
			return "", false, nil
		}
		return "", false, err
	}
	return info.WalletName, true, nil
}

// BlockTxStatus evaluates active-chain confirmation, PoS certification, and
// Bitcoin anchor burial status for a transaction confirmed in blockHash.
// If blockHash is no longer on the active chain (confirmations <= 0), it
// returns a zero TxStatus (InChain == false) and nil error.
func (n *Node) BlockTxStatus(blockHash string) (TxStatus, error) {
	var ts TxStatus
	if blockHash == "" {
		return ts, nil
	}
	var hdr struct {
		Confirmations int64  `json:"confirmations"`
		Height        int64  `json:"height"`
		AnchorHeight  *int64 `json:"anchorheight"`
		posfinality.Header
	}
	if err := n.rpc().Call(&hdr, "getblockheader", blockHash, true); err != nil {
		return ts, err
	}
	if hdr.Confirmations <= 0 {
		return ts, nil
	}
	ts.InChain = true
	ts.BlockHash = blockHash
	ts.Height = hdr.Height
	ts.Confirmations = hdr.Confirmations
	ts.HeaderDepth = hdr.AnchorDepth
	ts.Certified, ts.CertPresent = hdr.Verdict()
	var certHash string
	if hdr.PosFinal == nil && ts.CertPresent && !ts.Certified {
		cert, ch, cerr := n.certifiedAbove(hdr.Height, hdr.Confirmations)
		if cerr != nil {
			return ts, cerr
		}
		ts.Certified = cert
		if cert {
			certHash = ch
		}
	}
	st, aerr := n.Chain.GetAnchorStatus()
	if aerr != nil {
		if strings.Contains(aerr.Error(), "not enabled") {
			ts.Anchored = false
			ts.AnchorDepth = hdr.Confirmations - 1
		} else {
			return ts, aerr
		}
	} else {
		ts.Anchored = true
		ts.AnchorStatus = st.AnchorStatus
		if hdr.AnchorHeight == nil {
			ts.BlockAnchorMissing = true
		} else {
			depth := st.AnchorHeight - *hdr.AnchorHeight
			if depth < 0 {
				depth = 0
			}
			if hdr.AnchorDepth != nil && *hdr.AnchorDepth < depth {
				depth = *hdr.AnchorDepth
			}
			ts.AnchorDepth = depth
		}
	}
	// Re-verify blockHash is still on the active chain and re-evaluate its
	// finality verdict after descendant/anchor queries so a mid-call reorg or
	// conflict state change cannot splice inconsistent finality observations.
	var recheck struct {
		Confirmations int64  `json:"confirmations"`
		Height        int64  `json:"height"`
		AnchorDepth   *int64 `json:"anchordepth"`
		posfinality.Header
	}
	if err := n.rpc().Call(&recheck, "getblockheader", blockHash, true); err != nil {
		return TxStatus{}, err
	}
	if recheck.Confirmations <= 0 || recheck.Height != hdr.Height {
		return TxStatus{}, nil
	}
	if reCert, rePresent := recheck.Verdict(); rePresent {
		ts.CertPresent = true
		if recheck.PosFinal != nil || (!reCert && hdr.PosFinal != nil) {
			ts.Certified = reCert
		} else if !reCert && !ts.Certified {
			ts.Certified = false
		}
	}
	// If certification came from a legacy descendant block, re-verify that
	// certifying descendant is still on the active chain and still certifies so
	// a reorg that keeps blockHash active while disconnecting the certified
	// descendant cannot produce a stale Certified=true verdict.
	if ts.Certified && certHash != "" {
		var certRecheck struct {
			Confirmations int64 `json:"confirmations"`
			posfinality.Header
		}
		if cerr := n.rpc().Call(&certRecheck, "getblockheader", certHash, true); cerr != nil {
			return TxStatus{}, cerr
		}
		cCert, cPresent := certRecheck.Verdict()
		if certRecheck.Confirmations <= 0 || !cPresent || !cCert {
			ts.Certified = false
		}
	}
	if !ts.Anchored && recheck.Confirmations-1 < ts.AnchorDepth {
		ts.AnchorDepth = recheck.Confirmations - 1
	}
	if ts.Anchored && recheck.AnchorDepth != nil && (ts.HeaderDepth == nil || *recheck.AnchorDepth < *ts.HeaderDepth) {
		ts.HeaderDepth = recheck.AnchorDepth
		if *recheck.AnchorDepth < ts.AnchorDepth {
			ts.AnchorDepth = *recheck.AnchorDepth
		}
	}
	return ts, nil
}

// TxStatus reports whether txid is in a block of the active chain (with its
// PoS certification and Bitcoin anchor burial), in the mempool, or absent from
// both. On a node without -txindex, it falls back to wallet gettransaction
// when the wallet holds a confirmed copy of txid; transport or unresolved
// txindex errors are returned as errors, never reported as absence.
func (n *Node) TxStatus(txid string) (TxStatus, error) {
	var ts TxStatus
	var tx struct {
		BlockHash     string `json:"blockhash"`
		Confirmations *int64 `json:"confirmations"`
	}
	if err := n.rpc().Call(&tx, "getrawtransaction", txid, true); err != nil {
		if strings.Contains(err.Error(), "txindex") {
			var wtx struct {
				BlockHash     string `json:"blockhash"`
				Confirmations int64  `json:"confirmations"`
			}
			if werr := n.rpc().Call(&wtx, "gettransaction", txid); werr == nil && wtx.BlockHash != "" && wtx.Confirmations > 0 {
				bts, berr := n.BlockTxStatus(wtx.BlockHash)
				if berr != nil {
					return ts, berr
				}
				if bts.InChain {
					return bts, nil
				}
			}
			return ts, err
		}
		if strings.Contains(err.Error(), "No such mempool or blockchain transaction") {
			return ts, nil
		}
		return ts, err
	}
	if tx.BlockHash != "" && (tx.Confirmations == nil || *tx.Confirmations > 0) {
		bts, berr := n.BlockTxStatus(tx.BlockHash)
		if berr != nil {
			return ts, berr
		}
		if bts.InChain {
			return bts, nil
		}
	}
	var entry json.RawMessage
	if err := n.rpc().Call(&entry, "getmempoolentry", txid); err != nil {
		if strings.Contains(err.Error(), "Transaction not in mempool") {
			return ts, nil
		}
		return ts, err
	}
	ts.InMempool = true
	return ts, nil
}

// certifiedAbove looks for a legacy descendant certificate and returns the
// certifying block hash when one is found. At the activation boundary the first
// explicit verdict already accounts for later proofs.
func (n *Node) certifiedAbove(height, confirmations int64) (bool, string, error) {
	top := height + confirmations - 1
	if top > height+certLookback {
		top = height + certLookback
	}
	for h := height + 1; h <= top; h++ {
		var bh string
		if err := n.rpc().Call(&bh, "getblockhash", h); err != nil {
			return false, "", err
		}
		var hdr posfinality.Header
		if err := n.rpc().Call(&hdr, "getblockheader", bh, true); err != nil {
			return false, "", err
		}
		if final, _ := hdr.Verdict(); hdr.PosFinal != nil || final {
			if final {
				return true, bh, nil
			}
			return false, "", nil
		}
	}
	return false, "", nil
}

// AbandonTransaction marks an unconfirmed, non-mempool wallet transaction as
// abandoned so the wallet stops hiding its inputs and stops rebroadcasting it.
// Returns nil if the wallet does not hold txid or if the tx is already marked
// conflicted by a mined conflicting spend (confirmations < 0).
func (n *Node) AbandonTransaction(txid string) error {
	var nothing interface{}
	err := n.rpc().Call(&nothing, "abandontransaction", txid)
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
		if gerr := n.rpc().Call(&wtx, "gettransaction", txid); gerr == nil && wtx.Confirmations < 0 {
			return nil
		}
	}
	return err
}

// TxAbsence classifies whether a persisted pre-broadcast Sequentia transaction
// is present on-chain/mempool or provably absent via its funding inputs.
type TxAbsence int

const (
	// TxAbsenceUnknown means absence could not be proved (RPC error, missing
	// funding input metadata, or inputs spent by an unknown tx).
	TxAbsenceUnknown TxAbsence = iota
	// TxAbsencePresent means the transaction is in the mempool, confirmed on
	// the active chain, has an unspent output, or spent one of its inputs.
	TxAbsencePresent
	// TxAbsenceConflictingSpend means the transaction is absent from
	// mempool/chain/wallet AND at least one of its funding inputs was spent by
	// a different transaction buried at least RefundDepth confirmations deep.
	TxAbsenceConflictingSpend
	// TxAbsenceConflictingUnconfirmed means the transaction is absent from
	// mempool/chain/wallet AND at least one of its funding inputs was spent by
	// a different transaction in the mempool or with fewer than RefundDepth confs.
	TxAbsenceConflictingUnconfirmed
	// TxAbsenceInputsUnspent means the transaction is absent from
	// mempool/chain/wallet AND at least one of its funding inputs is still
	// unspent in the UTXO set (mempool-aware).
	TxAbsenceInputsUnspent
)

// CheckTxAbsence checks whether txid (expected to create outputs using inputs)
// exists on Sequentia or is provably absent from the active chain and mempool.
// Works even without -txindex by checking gettxout on the funding inputs.
// Fails closed (TxAbsenceUnknown + err) on any transient/transport error.
func (n *Node) CheckTxAbsence(txid string, outputs []uint32, inputs []Outpoint) (TxAbsence, error) {
	if n == nil || n.Chain == nil || txid == "" || len(inputs) == 0 {
		return TxAbsenceUnknown, nil
	}

	// 1) Any expected output still unspent (mempool-aware)?
	for _, vout := range outputs {
		c, err := n.CoinAt(txid, vout)
		if err != nil {
			return TxAbsenceUnknown, fmt.Errorf("check output %s:%d: %w", txid, vout, err)
		}
		if c != nil {
			return TxAbsencePresent, nil
		}
	}

	// 2) In mempool?
	var mp json.RawMessage
	if err := n.rpc().Call(&mp, "getmempoolentry", txid); err == nil {
		return TxAbsencePresent, nil
	} else if !xchain.IsRPCErrorCode(err, -5) {
		return TxAbsenceUnknown, fmt.Errorf("getmempoolentry %s: %w", txid, err)
	}

	// 3) Confirmed or in mempool via getrawtransaction?
	var raw struct {
		BlockHash     string `json:"blockhash"`
		Confirmations *int64 `json:"confirmations"`
	}
	if err := n.rpc().Call(&raw, "getrawtransaction", txid, true); err == nil {
		if raw.BlockHash == "" || raw.Confirmations == nil || *raw.Confirmations > 0 {
			return TxAbsencePresent, nil
		}
	} else if !xchain.IsRPCErrorCode(err, -5) {
		return TxAbsenceUnknown, fmt.Errorf("getrawtransaction %s: %w", txid, err)
	}

	// 4) Known confirmed in wallet?
	var wtx struct {
		Confirmations int64 `json:"confirmations"`
	}
	if err := n.rpc().Call(&wtx, "gettransaction", txid); err == nil {
		if wtx.Confirmations > 0 {
			return TxAbsencePresent, nil
		}
	} else if !xchain.IsRPCErrorCode(err, -5) {
		return TxAbsenceUnknown, fmt.Errorf("gettransaction %s: %w", txid, err)
	}

	// 5) Consensus proof via funding inputs (txindex-independent), bracketed
	// by active-chain tip stability so a mid-scan block/reorg fails closed.
	tipBefore, err := n.Chain.BestBlockHash()
	if err != nil {
		return TxAbsenceUnknown, fmt.Errorf("getbestblockhash before absence check for %s: %w", txid, err)
	}
	anyInputUnspent := false
	anyConflictingBuried := false
	anyConflictingUnconfirmed := false
	var gettxoutErr error
	var rpcErr error
	var scanMissErr error
	for _, in := range inputs {
		if in.Txid == "" {
			continue
		}
		var inUtxo *struct {
			Confirmations int `json:"confirmations"`
		}
		if err := n.rpc().Call(&inUtxo, "gettxout", in.Txid, in.Vout, true); err != nil {
			if gettxoutErr == nil {
				gettxoutErr = fmt.Errorf("gettxout input %s:%d: %w", in.Txid, in.Vout, err)
			}
			continue
		}
		if inUtxo != nil {
			anyInputUnspent = true
			continue
		}
		info, serr := n.Chain.SpenderInfo(in.Txid, in.Vout)
		if serr != nil {
			if strings.Contains(serr.Error(), "is spent but spender not found in mempool or") {
				if scanMissErr == nil {
					scanMissErr = fmt.Errorf("find spender of input %s:%d: %w", in.Txid, in.Vout, serr)
				}
			} else if rpcErr == nil {
				rpcErr = fmt.Errorf("find spender of input %s:%d: %w", in.Txid, in.Vout, serr)
			}
			continue
		}
		if info == nil || info.TxID == "" {
			if scanMissErr == nil {
				scanMissErr = fmt.Errorf("input %s:%d is spent by an unknown tx", in.Txid, in.Vout)
			}
			continue
		}
		if strings.EqualFold(info.TxID, txid) {
			return TxAbsencePresent, nil
		}
		if info.BlockHash == "" {
			anyConflictingUnconfirmed = true
			continue
		}
		buried, berr := n.BlockBuried(info.BlockHash, RefundDepth)
		if berr != nil {
			if rpcErr == nil {
				rpcErr = fmt.Errorf("check burial of conflicting spend %s (%s): %w", info.TxID, info.BlockHash, berr)
			}
			continue
		}
		if buried {
			anyConflictingBuried = true
		} else {
			anyConflictingUnconfirmed = true
		}
	}
	tipAfter, err := n.Chain.BestBlockHash()
	if err != nil {
		return TxAbsenceUnknown, fmt.Errorf("getbestblockhash after absence check for %s: %w", txid, err)
	}
	if tipBefore != tipAfter {
		return TxAbsenceUnknown, fmt.Errorf("chain tip changed during absence check for %s (%s -> %s)", txid, tipBefore, tipAfter)
	}
	if gettxoutErr != nil {
		return TxAbsenceUnknown, gettxoutErr
	}
	if rpcErr != nil {
		return TxAbsenceUnknown, rpcErr
	}
	if anyConflictingBuried {
		return TxAbsenceConflictingSpend, nil
	}
	if anyConflictingUnconfirmed {
		return TxAbsenceConflictingUnconfirmed, nil
	}
	if anyInputUnspent {
		return TxAbsenceInputsUnspent, nil
	}
	if scanMissErr != nil {
		return TxAbsenceUnknown, scanMissErr
	}
	return TxAbsenceUnknown, fmt.Errorf("cannot verify disposition of %s", txid)
}

// CancelAbsentTx invalidates an unmined transaction by respend-sweeping its
// largest still-unspent wallet fee input back to the wallet, keeping wallet
// locks intact throughout (signrawtransactionwithwallet signs locked inputs,
// so a failed cancellation never releases coin protection). Once that spend
// is buried RefundDepth deep, the absent transaction can never confirm.
func (n *Node) CancelAbsentTx(txid string, feeInputs []Outpoint, feeAsset string, rfaPerVb uint64) (string, error) {
	if n == nil || n.Chain == nil {
		return "", fmt.Errorf("cancel absent tx %s: node is nil", txid)
	}
	if len(feeInputs) == 0 {
		return "", fmt.Errorf("cancel absent tx %s: no wallet fee inputs recorded", txid)
	}
	var unspent []Coin
	for _, op := range feeInputs {
		if op.Txid == "" {
			continue
		}
		c, err := n.CoinAt(op.Txid, op.Vout)
		if err != nil {
			return "", fmt.Errorf("check fee input %s:%d for %s: %w", op.Txid, op.Vout, txid, err)
		}
		if c != nil {
			unspent = append(unspent, *c)
		}
	}
	if len(unspent) == 0 {
		return "", fmt.Errorf("no unspent wallet fee input available to invalidate %s", txid)
	}
	sortCoinsLargestFirst(unspent)
	best := unspent[0]
	rtxid, rerr := n.Respend(best, feeAsset, rfaPerVb, respendBaseVsize)
	if rerr != nil {
		return "", fmt.Errorf("respend fee input %s:%d to invalidate %s: %w", best.Txid, best.Vout, txid, rerr)
	}
	return rtxid, nil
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

// UnlockEach unlocks wallet coins, using a single batch RPC in the common
// case and falling back to per-outpoint unlocking whenever any coin in the
// batch returns a benign error (already unlocked, already spent, or unknown
// transaction) so one spent input never leaks locks on the remaining coins.
func (n *Node) UnlockEach(cs []Coin) error {
	if n == nil || n.Chain == nil || len(cs) == 0 {
		return nil
	}
	err := n.Unlock(cs)
	if err == nil {
		return nil
	}
	if !isBenignUnlockErr(err) {
		return err
	}
	if len(cs) == 1 {
		return nil
	}
	var firstErr error
	for _, c := range cs {
		if c.Txid == "" {
			continue
		}
		if uerr := n.Unlock([]Coin{c}); uerr != nil {
			if isBenignUnlockErr(uerr) {
				continue
			}
			if firstErr == nil {
				firstErr = uerr
			}
		}
	}
	return firstErr
}

// UnlockOutpoints unlocks any non-reserved wallet outpoints individually,
// ignoring already-unlocked, already-spent, and unknown-transaction errors
// and returning any unexpected RPC error.
func (n *Node) UnlockOutpoints(ops []Outpoint) error {
	if n == nil || n.Chain == nil || len(ops) == 0 {
		return nil
	}
	var firstErr error
	for _, op := range ops {
		if op.Txid == "" {
			continue
		}
		if uerr := n.UnlockUnreserved([]Coin{{Txid: op.Txid, Vout: op.Vout}}); uerr != nil {
			if isBenignUnlockErr(uerr) {
				continue
			}
			if firstErr == nil {
				firstErr = uerr
			}
		}
	}
	return firstErr
}

// AnySpent says whether a block has spent an input of u, which then can no
// longer be mined (short of a reorg).
func (n *Node) AnySpent(u *Unsigned) (bool, error) {
	for _, in := range u.Tx.Inputs {
		op := InputOutpoint(in)
		var o *json.RawMessage
		if err := n.rpc().Call(&o, "gettxout", op.Txid, op.Vout, false); err != nil {
			return false, err
		}
		if o == nil || string(*o) == "null" {
			return true, nil
		}
	}
	return false, nil
}

// Confirmations is how many active-chain blocks bury txid; 0 while it is
// unmined or off the active chain. Falls back to wallet gettransaction when
// getrawtransaction fails (e.g. without -txindex).
func (n *Node) Confirmations(txid string) (int64, error) {
	var tx struct {
		Confirmations int64 `json:"confirmations"`
	}
	rawErr := n.rpc().Call(&tx, "getrawtransaction", txid, true)
	if rawErr != nil {
		var wtx struct {
			Confirmations int64 `json:"confirmations"`
		}
		if werr := n.rpc().Call(&wtx, "gettransaction", txid); werr != nil {
			return 0, rawErr
		}
		tx.Confirmations = wtx.Confirmations
	}
	if tx.Confirmations < 0 {
		return 0, nil
	}
	return tx.Confirmations, nil
}

// BlockBuried reports whether blockHash is on the active chain with at least
// depth confirmations and, when the node publishes PoS finality fields on its
// block headers, is PoS-final. On chains without PoS header fields (such as
// regtest without staking), active-chain confirmation depth alone governs
// burial so RefundDepth stays enforceable everywhere.
func (n *Node) BlockBuried(blockHash string, depth int64) (bool, error) {
	if blockHash == "" {
		return false, nil
	}
	if depth < 1 {
		depth = 1
	}
	var hdr struct {
		Confirmations int64 `json:"confirmations"`
		Height        int64 `json:"height"`
		posfinality.Header
	}
	if err := n.rpc().Call(&hdr, "getblockheader", blockHash, true); err != nil {
		return false, err
	}
	if hdr.Confirmations < depth {
		return false, nil
	}
	certified, present := hdr.Verdict()
	if present && !certified {
		if hdr.PosFinal == nil {
			cert, certHash, err := n.certifiedAbove(hdr.Height, hdr.Confirmations)
			if err != nil {
				return false, err
			}
			if !cert {
				return false, nil
			}
			// Re-verify blockHash and its certifying descendant are still on
			// the active chain after scanning descendants so a mid-scan reorg
			// cannot pair a fork's certificate with a disconnected block.
			active, aerr := n.Chain.BlockOnActiveChain(blockHash)
			if aerr != nil || !active {
				return false, aerr
			}
			if certHash != "" {
				var certRecheck struct {
					Confirmations int64 `json:"confirmations"`
					posfinality.Header
				}
				if cerr := n.rpc().Call(&certRecheck, "getblockheader", certHash, true); cerr != nil {
					return false, cerr
				}
				cCert, cPresent := certRecheck.Verdict()
				if certRecheck.Confirmations <= 0 || !cPresent || !cCert {
					return false, nil
				}
			}
			return true, nil
		}
		return false, nil
	}
	return true, nil
}

// SpendWitness finds the transaction that spent an outpoint and returns its
// id and that input's witness; "" while the outpoint is unspent.
func (n *Node) SpendWitness(txid string, vout uint32) (string, [][]byte, error) {
	return n.SpendWitnessSince(txid, vout, "")
}

// SpendWitnessSince is SpendWitness with an optional starting block hash hint
// used when the spent coin's creating block cannot be resolved via txindex or
// wallet records.
func (n *Node) SpendWitnessSince(txid string, vout uint32, fromBlockHash string) (string, [][]byte, error) {
	info, w, err := n.SpendWitnessInfoSince(txid, vout, fromBlockHash)
	if info == nil {
		return "", nil, err
	}
	return info.TxID, w, err
}

func (n *Node) spendWitnessInfo(txid string, vout uint32) (*xchain.SpendInfo, [][]byte, error) {
	return n.SpendWitnessInfoSince(txid, vout, "")
}

// SpendWitnessInfoSince returns the full SpendInfo (including confirming
// BlockHash when mined) and witness of the transaction that spent (txid, vout),
// or (nil, nil, nil) while the outpoint is unspent.
func (n *Node) SpendWitnessInfoSince(txid string, vout uint32, fromBlockHash string) (*xchain.SpendInfo, [][]byte, error) {
	info, err := n.Chain.SpenderInfoSince(txid, vout, fromBlockHash)
	if err != nil || info == nil || info.TxID == "" {
		return info, nil, err
	}
	if len(info.Witness) > 0 {
		return info, info.Witness, nil
	}
	var raw struct {
		Vin []struct {
			Txid    string   `json:"txid"`
			Vout    uint32   `json:"vout"`
			Witness []string `json:"txinwitness"`
		} `json:"vin"`
	}
	var callErr error
	if info.BlockHash != "" {
		callErr = n.rpc().Call(&raw, "getrawtransaction", info.TxID, true, info.BlockHash)
	} else {
		callErr = n.rpc().Call(&raw, "getrawtransaction", info.TxID, true)
	}
	if callErr != nil {
		return info, nil, callErr
	}
	for _, in := range raw.Vin {
		if in.Txid == txid && in.Vout == vout {
			var w [][]byte
			for _, h := range in.Witness {
				b, err := hex.DecodeString(h)
				if err != nil {
					return info, nil, err
				}
				w = append(w, b)
			}
			return info, w, nil
		}
	}
	return info, nil, fmt.Errorf("%s does not spend %s:%d", info.TxID, txid, vout)
}

// FeeAtoms sizes a fee of vsize virtual bytes at rfaPerVb reference atoms per
// byte in an asset's own atoms, through the node's published exchange rate
// (atoms = ceil(rfa * 1e8 / rate)). An asset the node publishes no rate for
// pays nothing here: it is refused, never valued 1:1.
func (n *Node) FeeAtoms(asset string, vsize, rfaPerVb uint64) (uint64, error) {
	rate, listed, err := n.Chain.FeeExchangeRateErr(asset)
	if err != nil {
		return 0, err
	}
	if !listed || rate == 0 {
		return 0, fmt.Errorf("the node accepts no fees in %s", asset)
	}
	fee, err := feeAtomsForRate(rate, vsize, rfaPerVb)
	if err != nil {
		return 0, fmt.Errorf("fee in %s: %w", asset, err)
	}
	return fee, nil
}

// FeeRates returns the node's accepted fee assets and their positive exchange
// rates (lowercase display hex asset id -> rate, where 1e8 is 1:1 with the
// reference asset). Asset labels are resolved via dumpassetlabels using the
// same exact-label semantics as xchain.Chain.FeeExchangeRateErr.
func (n *Node) FeeRates() (map[string]uint64, error) {
	var raw map[string]json.Number
	if err := n.rpc().Call(&raw, "getfeeexchangerates"); err != nil {
		return nil, err
	}
	var labels map[string]string
	labelsErr := n.rpc().Call(&labels, "dumpassetlabels")

	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	rates := make(map[string]uint64, len(raw))
	for _, k := range keys {
		rate, ok := parsePositiveUint64(raw[k])
		if !ok {
			continue
		}
		var id string
		if mapped, ok := labels[k]; ok {
			id = strings.ToLower(mapped)
		} else {
			id = strings.ToLower(k)
		}
		if _, err := hex32(id); err != nil {
			if labelsErr != nil {
				return nil, fmt.Errorf("dumpassetlabels failed while resolving fee asset label %q: %w", k, labelsErr)
			}
			continue
		}
		if prev, exists := rates[id]; exists && prev != rate {
			return nil, fmt.Errorf("conflicting fee exchange rates for asset %s (%d vs %d)", id, prev, rate)
		}
		rates[id] = rate
	}
	return rates, nil
}

// FallbackFee is a wallet fee-coin selection in an accepted fee asset.
type FallbackFee struct {
	Asset       string // lowercase display hex
	Coins       []Coin // all fee coins for the transaction (may include an existing reserve)
	LockedCoins []Coin // newly temporary-locked wallet coins; caller must Unlock on failure
	UsedExtra   bool   // true when the caller's extraCoin (e.g. undersized reserve) is in Coins
	Fee         uint64 // fee atoms sized for the selected inputs
	Dust        uint64 // change below Dust in Asset is folded into Fee
}

// SelectFeeCoins chooses explicit, spendable wallet coins in an asset the node
// accepts for fees (excluding assets in excludeAssets and outpoints in
// skipOutpoints) that cover the fee at rfaPerVb for
// baseVsize + sum(inputVsize(c)), and locks the newly selected wallet coins
// non-persistently.
//
// extraLocked (if non-nil, e.g. an already-locked undersized reserve in an
// accepted asset) may be combined with wallet coins of the same asset without
// re-locking it. localChange (if non-nil, e.g. the unconfirmed change output
// created by a preceding refund leg in the same call, which the wallet marks
// untrusted because input 0 is a covenant) is considered only when confirmed
// wallet coins cannot cover the fee.
//
// Within each asset, candidates are ordered by effective net value
// (value - marginal input fee) descending so low-cost inputs are preferred over
// uneconomical ones; among covering assets, the one whose largest coin has the
// greatest fee-equivalent value wins (ties broken by lower asset id).
func (n *Node) SelectFeeCoins(rates map[string]uint64, excludeAssets, skipOutpoints map[string]bool, extraLocked, localChange *Coin, rfaPerVb, baseVsize uint64, inputVsize func(Coin) uint64) (*FallbackFee, error) {
	if rfaPerVb == 0 {
		return nil, fmt.Errorf("fee rate must be positive")
	}
	var accepted []string
	for a, r := range rates {
		if r > 0 && !excludeAssets[a] {
			accepted = append(accepted, a)
		}
	}
	sort.Strings(accepted)
	if len(accepted) == 0 {
		return nil, fmt.Errorf("%w: the node accepts no usable fee assets", errNoFeeCoins)
	}
	n.selectMu.Lock()
	defer n.selectMu.Unlock()
	var us []struct {
		Txid          string      `json:"txid"`
		Vout          uint32      `json:"vout"`
		Asset         string      `json:"asset"`
		Amount        json.Number `json:"amount"`
		ScriptPubKey  string      `json:"scriptPubKey"`
		Spendable     bool        `json:"spendable"`
		Confirmations int64       `json:"confirmations"`
		AmountBlind   string      `json:"amountblinder"`
		AssetBlind    string      `json:"assetblinder"`
	}
	if err := n.rpc().Call(&us, "listunspent", 0, 9999999, []string{}, false); err != nil {
		return nil, err
	}
	isBlinded := func(h string) bool {
		return h != "" && strings.Trim(h, "0") != ""
	}
	extraKey := ""
	localChangeKey := ""
	confirmed := map[string][]Coin{}
	allSafe := map[string][]Coin{}
	if extraLocked != nil && extraLocked.Value > 0 && len(extraLocked.Script) > 0 {
		ea := strings.ToLower(Display(extraLocked.Asset))
		ek := outpointKey(extraLocked.Txid, extraLocked.Vout)
		if rates[ea] > 0 && !excludeAssets[ea] && !skipOutpoints[ek] && !n.isReserved(extraLocked.Txid, extraLocked.Vout) {
			extraKey = ek
			confirmed[ea] = append(confirmed[ea], *extraLocked)
			allSafe[ea] = append(allSafe[ea], *extraLocked)
		}
	}
	if localChange != nil && localChange.Value > 0 && len(localChange.Script) > 0 {
		la := strings.ToLower(Display(localChange.Asset))
		lk := outpointKey(localChange.Txid, localChange.Vout)
		if rates[la] > 0 && !excludeAssets[la] && !skipOutpoints[lk] && lk != extraKey && !n.isReserved(localChange.Txid, localChange.Vout) {
			localChangeKey = lk
			allSafe[la] = append(allSafe[la], *localChange)
		}
	}
	for _, u := range us {
		if !u.Spendable || u.Confirmations < 0 || isBlinded(u.AmountBlind) || isBlinded(u.AssetBlind) {
			continue
		}
		uk := outpointKey(u.Txid, u.Vout)
		if skipOutpoints[uk] || n.isReserved(u.Txid, u.Vout) || (extraKey != "" && uk == extraKey) || (localChangeKey != "" && uk == localChangeKey) {
			continue
		}
		assetHex := strings.ToLower(u.Asset)
		if rates[assetHex] == 0 || excludeAssets[assetHex] {
			continue
		}
		a, err := ReverseHex(assetHex)
		if err != nil {
			continue
		}
		v, err := atomsExact(u.Amount)
		if err != nil || v == 0 {
			continue
		}
		spk, err := hex.DecodeString(u.ScriptPubKey)
		if err != nil || len(spk) == 0 {
			continue
		}
		c := Coin{Txid: u.Txid, Vout: u.Vout, Asset: a, Value: v, Script: spk}
		allSafe[assetHex] = append(allSafe[assetHex], c)
		if u.Confirmations >= 1 {
			confirmed[assetHex] = append(confirmed[assetHex], c)
		}
	}
	pick := func(byAsset map[string][]Coin) (bestAsset string, bestCoins []Coin, bestFee uint64, ok bool) {
		var bestWorth *big.Int
		for _, a := range accepted {
			cands := byAsset[a]
			if len(cands) == 0 {
				continue
			}
			rate := rates[a]
			rateBig := new(big.Int).SetUint64(rate)
			// Sort by exact unrounded effective net value scaled by rate:
			//   coin.Value * rate - inputVsize(coin) * rfaPerVb * 1e8
			// so compact inputs are preferred and no coin is discarded due to
			// per-input upward rounding when the aggregate fee is rounded once.
			type scored struct {
				coin Coin
				net  *big.Int
			}
			sc := make([]scored, 0, len(cands))
			var maxVal uint64
			scale := new(big.Int).Mul(new(big.Int).SetUint64(rfaPerVb), big.NewInt(100_000_000))
			for _, c := range cands {
				if c.Value > maxVal {
					maxVal = c.Value
				}
				valScaled := new(big.Int).Mul(new(big.Int).SetUint64(c.Value), rateBig)
				costScaled := new(big.Int).Mul(new(big.Int).SetUint64(inputVsize(c)), scale)
				sc = append(sc, scored{coin: c, net: new(big.Int).Sub(valScaled, costScaled)})
			}
			if len(sc) == 0 {
				continue
			}
			sort.Slice(sc, func(i, j int) bool {
				if cmp := sc[i].net.Cmp(sc[j].net); cmp != 0 {
					return cmp > 0
				}
				if sc[i].coin.Value != sc[j].coin.Value {
					return sc[i].coin.Value > sc[j].coin.Value
				}
				if sc[i].coin.Txid != sc[j].coin.Txid {
					return sc[i].coin.Txid < sc[j].coin.Txid
				}
				return sc[i].coin.Vout < sc[j].coin.Vout
			})
			var sel []Coin
			var sum, fee, totalVsize uint64
			totalVsize = baseVsize
			covered := false
			for _, item := range sc {
				if item.net.Sign() <= 0 {
					// Adding an input whose marginal fee is >= its value can never
					// improve coverage.
					break
				}
				if item.coin.Value > math.MaxUint64-sum {
					break
				}
				iv := inputVsize(item.coin)
				if iv > math.MaxUint64-totalVsize {
					break
				}
				sel = append(sel, item.coin)
				sum += item.coin.Value
				totalVsize += iv
				f, err := feeAtomsForRate(rate, totalVsize, rfaPerVb)
				if err != nil {
					break
				}
				fee = f
				if sum >= fee {
					covered = true
					break
				}
			}
			if !covered {
				continue
			}
			worth := new(big.Int).Mul(new(big.Int).SetUint64(maxVal), new(big.Int).SetUint64(rate))
			if !ok || worth.Cmp(bestWorth) > 0 {
				bestAsset, bestCoins, bestFee, bestWorth, ok = a, sel, fee, worth, true
			}
		}
		return bestAsset, bestCoins, bestFee, ok
	}
	asset, coins, fee, ok := pick(confirmed)
	if !ok {
		asset, coins, fee, ok = pick(allSafe)
	}
	if !ok {
		return nil, fmt.Errorf("%w: the wallet holds no explicit spendable coins covering the refund fee in any accepted fee asset (accepted: %s)", errNoFeeCoins, strings.Join(accepted, ", "))
	}
	var toLock []Coin
	usedExtra := false
	for _, c := range coins {
		ck := outpointKey(c.Txid, c.Vout)
		if extraKey != "" && ck == extraKey {
			usedExtra = true
			continue
		}
		if localChangeKey != "" && ck == localChangeKey {
			continue
		}
		toLock = append(toLock, c)
	}
	if err := n.LockTemp(toLock); err != nil {
		return nil, err
	}
	// 30 rfa clears Sequentia's default dust floor (DUST_RELAY_TX_FEE = 100
	// sat/kvB -> ~14-22 rfa for standard change scripts) without burning usable
	// change that a second refund leg may need.
	dust, err := feeAtomsForRate(rates[asset], 30, 1)
	if err != nil {
		if uerr := n.Unlock(toLock); uerr != nil {
			return nil, fmt.Errorf("dust threshold for %s: %w (unlock failed: %v)", asset, err, uerr)
		}
		return nil, fmt.Errorf("dust threshold for %s: %w", asset, err)
	}
	n.reserve(coins)
	return &FallbackFee{Asset: asset, Coins: coins, LockedCoins: toLock, UsedExtra: usedExtra, Fee: fee, Dust: dust}, nil
}

func feeAtomsForRate(rate, vsize, rfaPerVb uint64) (uint64, error) {
	if rate == 0 {
		return 0, fmt.Errorf("fee exchange rate is zero")
	}
	ref := new(big.Int).Mul(new(big.Int).SetUint64(vsize), new(big.Int).SetUint64(rfaPerVb))
	num := new(big.Int).Mul(ref, big.NewInt(100_000_000))
	r := new(big.Int).SetUint64(rate)
	num.Add(num, new(big.Int).Sub(r, big.NewInt(1)))
	num.Div(num, r)
	if num.Sign() <= 0 {
		return 1, nil
	}
	if !num.IsUint64() {
		return 0, fmt.Errorf("fee overflows uint64 (vsize=%d rfaPerVb=%d rate=%d)", vsize, rfaPerVb, rate)
	}
	return num.Uint64(), nil
}

func parsePositiveUint64(v json.Number) (uint64, bool) {
	n, ok := new(big.Int).SetString(strings.TrimSpace(v.String()), 10)
	if !ok || n.Sign() <= 0 || !n.IsUint64() {
		return 0, false
	}
	return n.Uint64(), true
}

func atomsExact(v json.Number) (uint64, error) {
	r, ok := new(big.Rat).SetString(strings.TrimSpace(v.String()))
	if !ok || r.Sign() < 0 {
		return 0, fmt.Errorf("invalid amount %q", v.String())
	}
	r.Mul(r, big.NewRat(100_000_000, 1))
	if !r.IsInt() || !r.Num().IsUint64() {
		return 0, fmt.Errorf("amount %q is not an exact atom count", v.String())
	}
	return r.Num().Uint64(), nil
}

// WalletOutpoints lists every outpoint the wallet would sign: its unspent
// coins, confirmed or not, and the ones it has locked.
func (n *Node) WalletOutpoints() (map[string]bool, error) {
	var us []struct {
		Txid string `json:"txid"`
		Vout uint32 `json:"vout"`
	}
	if err := n.rpc().Call(&us, "listunspent", 0); err != nil {
		return nil, err
	}
	var locked []struct {
		Txid string `json:"txid"`
		Vout uint32 `json:"vout"`
	}
	if err := n.rpc().Call(&locked, "listlockunspent"); err != nil {
		return nil, err
	}
	m := map[string]bool{}
	for _, u := range append(us, locked...) {
		m[outpointKey(u.Txid, u.Vout)] = true
	}
	return m, nil
}

// Respend spends a wallet coin back to the wallet, paying at least vsize
// virtual bytes at rfaPerVb reference atoms per vbyte, so a transaction signed
// over it can never be mined. It prefers feeAsset when accepted and funded, and
// falls back to any accepted fee asset held by the wallet (or to c itself if
// c's asset is accepted and covers the fee). Any temporary fee-coin locks are
// released on every error path.
func (n *Node) Respend(c Coin, feeAsset string, rfaPerVb, vsize uint64) (string, error) {
	return n.RespendWithHook(c, feeAsset, rfaPerVb, vsize, nil)
}

// RespendWithHook is Respend with an optional beforeBroadcast callback invoked
// after the respend transaction is built and signed, immediately before
// sendrawtransaction. It receives the respend txid and all input outpoints so
// callers can durably persist recovery state before broadcast. If
// beforeBroadcast fails, the transaction is not broadcast and temporary fee
// locks are released. On a definite JSON-RPC broadcast rejection, the returned
// error wraps *xchain.DefiniteBroadcastRejectionError.
func (n *Node) RespendWithHook(c Coin, feeAsset string, rfaPerVb, vsize uint64, beforeBroadcast func(txid string, inputs []Outpoint) error) (string, error) {
	if rfaPerVb == 0 {
		return "", fmt.Errorf("fee rate must be positive")
	}
	rates, err := n.FeeRates()
	if err != nil {
		return "", err
	}
	cAsset := strings.ToLower(Display(c.Asset))
	pref := strings.ToLower(strings.TrimSpace(feeAsset))
	skipOutpoints := map[string]bool{outpointKey(c.Txid, c.Vout): true}

	broadcastReconciled := func(u *Unsigned) (string, error) {
		txid := u.Txid()
		inOps := make([]Outpoint, 0, len(u.Tx.Inputs))
		xIns := make([]xchain.Outpoint, 0, len(u.Tx.Inputs))
		for _, in := range u.Tx.Inputs {
			op := InputOutpoint(in)
			inOps = append(inOps, op)
			xIns = append(xIns, xchain.Outpoint{TxID: op.Txid, Vout: op.Vout})
		}
		if beforeBroadcast != nil {
			if herr := beforeBroadcast(txid, inOps); herr != nil {
				return "", herr
			}
		}
		if _, berr := n.Broadcast(u); berr != nil {
			onChain := n.InMempool(txid)
			if !onChain {
				if bh, cerr := n.Chain.BlockHashOfTx(txid); cerr == nil && bh != "" {
					onChain = true
				}
			}
			if !onChain {
				if n.Chain.IsDefiniteBroadcastRejectionWithInputs(txid, xIns, berr) {
					return "", &xchain.DefiniteBroadcastRejectionError{TxID: txid, Err: berr}
				}
				return "", berr
			}
		}
		return txid, nil
	}

	trySelfFunded := func(assetHex string, rate uint64) (string, bool, error) {
		selfVsize := uint64(200) + estimatedInputVsize(c)
		if vsize > selfVsize {
			selfVsize = vsize
		}
		fee, ferr := feeAtomsForRate(rate, selfVsize, rfaPerVb)
		if ferr != nil {
			return "", false, nil
		}
		dust, derr := feeAtomsForRate(rate, 30, 1)
		if derr != nil {
			return "", false, nil
		}
		if c.Value <= fee || c.Value-fee < dust {
			return "", false, nil
		}
		dest, serr := n.NewScript()
		if serr != nil {
			return "", true, serr
		}
		buildAndSign := func(targetFee uint64) (*Unsigned, error) {
			u, berr := Build([]Coin{c}, []Out{{c.Asset, c.Value - targetFee, dest}, {c.Asset, targetFee, nil}}, 0)
			if berr != nil {
				return nil, berr
			}
			if werr := n.SignAllWallet(u); werr != nil {
				return nil, werr
			}
			return u, nil
		}
		u, uerr := buildAndSign(fee)
		if uerr != nil {
			return "", true, uerr
		}
		if actualVsize := uint64(u.Tx.VirtualSize()); actualVsize > 0 {
			minActualFee, aerr := feeAtomsForRate(rate, actualVsize, rfaPerVb)
			if aerr != nil {
				return "", true, aerr
			}
			if fee < minActualFee {
				if c.Value <= minActualFee || c.Value-minActualFee < dust {
					return "", false, nil
				}
				fee = minActualFee
				u, uerr = buildAndSign(fee)
				if uerr != nil {
					return "", true, uerr
				}
				if v2 := uint64(u.Tx.VirtualSize()); v2 > 0 {
					minActualFee2, aerr2 := feeAtomsForRate(rate, v2, rfaPerVb)
					if aerr2 != nil {
						return "", true, aerr2
					}
					if fee < minActualFee2 {
						return "", true, fmt.Errorf("signed respend vsize %d requires fee %d of %s, built with %d", v2, minActualFee2, assetHex, fee)
					}
				}
			}
		}
		txid, berr := broadcastReconciled(u)
		return txid, true, berr
	}

	respendWithFeeCoins := func(fb *FallbackFee, rate uint64) (txid string, retErr error) {
		broadcastOK := false
		defer func() {
			if !broadcastOK && len(fb.LockedCoins) > 0 {
				if uerr := n.Unlock(fb.LockedCoins); uerr != nil {
					retErr = fmt.Errorf("%w (unlock respend fee coins failed: %v)", retErr, uerr)
				}
			}
			n.unreserve(fb.Coins)
		}()
		fa, ferr := ReverseHex(fb.Asset)
		if ferr != nil {
			return "", ferr
		}
		dest, derr := n.NewScript()
		if derr != nil {
			return "", derr
		}
		var haveF uint64
		for _, fc := range fb.Coins {
			nextHave, aerr := addUint64(haveF, fc.Value)
			if aerr != nil {
				return "", fmt.Errorf("respend fee coins: %w", aerr)
			}
			haveF = nextHave
		}
		var changeDest []byte
		buildAndSign := func(targetFee uint64) (*Unsigned, uint64, error) {
			coins := append([]Coin{c}, fb.Coins...)
			f := targetFee
			var outs []Out
			if c.Asset == fa {
				total, aerr := addUint64(c.Value, haveF)
				if aerr != nil {
					return nil, 0, fmt.Errorf("respend total: %w", aerr)
				}
				if total <= f || total-f < fb.Dust {
					return nil, 0, fmt.Errorf("respend inputs hold %d of %s, short of fee %d", total, fb.Asset, f)
				}
				outs = []Out{{c.Asset, total - f, dest}, {fa, f, nil}}
			} else {
				if haveF < f {
					return nil, 0, fmt.Errorf("respend fee coins hold %d of %s, short of fee %d", haveF, fb.Asset, f)
				}
				outs = []Out{{c.Asset, c.Value, dest}}
				if rem := haveF - f; rem > 0 {
					if rem < fb.Dust {
						f = haveF
					} else {
						if changeDest == nil {
							s, serr := n.NewScript()
							if serr != nil {
								return nil, 0, serr
							}
							changeDest = s
						}
						outs = append(outs, Out{fa, rem, changeDest})
					}
				}
				outs = append(outs, Out{fa, f, nil})
			}
			u, berr := Build(coins, outs, 0)
			if berr != nil {
				return nil, 0, berr
			}
			if werr := n.SignAllWallet(u); werr != nil {
				return nil, 0, werr
			}
			return u, f, nil
		}
		u, fee, uerr := buildAndSign(fb.Fee)
		if uerr != nil {
			return "", uerr
		}
		if actualVsize := uint64(u.Tx.VirtualSize()); actualVsize > 0 {
			minActualFee, aerr := feeAtomsForRate(rate, actualVsize, rfaPerVb)
			if aerr != nil {
				return "", aerr
			}
			if fee < minActualFee {
				u, fee, uerr = buildAndSign(minActualFee)
				if uerr != nil {
					return "", uerr
				}
				if v2 := uint64(u.Tx.VirtualSize()); v2 > 0 {
					minActualFee2, aerr2 := feeAtomsForRate(rate, v2, rfaPerVb)
					if aerr2 != nil {
						return "", aerr2
					}
					if fee < minActualFee2 {
						return "", fmt.Errorf("signed respend vsize %d requires fee %d of %s, built with %d", v2, minActualFee2, fb.Asset, fee)
					}
				}
			}
		}
		id, berr := broadcastReconciled(u)
		if berr != nil {
			return "", berr
		}
		broadcastOK = true
		return id, nil
	}

	baseVsize := respendBaseVsize + estimatedInputVsize(c)
	if vsize > baseVsize {
		baseVsize = vsize
	}
	if pref != "" {
		if rate := rates[pref]; rate > 0 {
			if cAsset == pref {
				if txid, tried, serr := trySelfFunded(pref, rate); tried {
					return txid, serr
				}
			}
			fb, selErr := n.SelectFeeCoins(map[string]uint64{pref: rate}, nil, skipOutpoints, nil, nil, rfaPerVb, baseVsize, estimatedInputVsize)
			if selErr == nil {
				return respendWithFeeCoins(fb, rate)
			}
			if !errors.Is(selErr, errNoFeeCoins) {
				return "", selErr
			}
		}
	}
	fb, selErr := n.SelectFeeCoins(rates, nil, skipOutpoints, nil, nil, rfaPerVb, baseVsize, estimatedInputVsize)
	if selErr == nil {
		return respendWithFeeCoins(fb, rates[fb.Asset])
	}
	if !errors.Is(selErr, errNoFeeCoins) {
		return "", selErr
	}
	if cAsset != pref {
		if rate := rates[cAsset]; rate > 0 {
			if txid, tried, serr := trySelfFunded(cAsset, rate); tried {
				return txid, serr
			}
		}
	}
	return "", selErr
}

// NewAddress is a fresh wallet address and its script: where a quote is paid.
func (n *Node) NewAddress() (string, []byte, error) {
	var addr string
	if err := n.rpc().Call(&addr, "getnewaddress"); err != nil {
		return "", nil, err
	}
	spk, err := n.ScriptOf(addr)
	return addr, spk, err
}

// ScriptOf is an address's scriptPubKey, as the node reads it.
func (n *Node) ScriptOf(addr string) ([]byte, error) {
	var v struct {
		IsValid      bool   `json:"isvalid"`
		ScriptPubKey string `json:"scriptPubKey"`
	}
	if err := n.rpc().Call(&v, "validateaddress", addr); err != nil {
		return nil, err
	}
	if !v.IsValid {
		return nil, fmt.Errorf("%q is not an address of this chain", addr)
	}
	return hex.DecodeString(v.ScriptPubKey)
}
