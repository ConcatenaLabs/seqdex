// Package paylock runs the wallet's half of the payment lock: a Sequentia asset
// sold for an ordinary on-chain bitcoin payment, with no hash lock. The seller's
// lock opens for the buyer on a proof that the buyer's payment is in Bitcoin's
// chain, so a Bitcoin reorganization that removes the payment removes the claim
// for good (Sequentia's doc/sequentia/bitcoin-payment-proof.md, section 8).
//
// The scripts, the checks and the signatures are SWK's, through its `paylock`
// command: this package never builds a leaf or a proof itself. It adds what needs
// the two node wallets (the lock, the payment, its cancel, the receiving key) and
// the client of the completion service, which finishes a paid swap with nobody
// online.
package paylock

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"

	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

// ErrUnavailable says this node pair cannot make a payment lock for the trade: the
// rule is not active, or block producers take no fee in the asset. The trade keeps
// the hash-locked swap.
var ErrUnavailable = errors.New("payment lock unavailable")

// ErrPaid says the seller must not refund: a payment to its receiving address is
// mined in the lock's heights, and the buyer's claim can still be mined.
var ErrPaid = errors.New("a payment for this lock is in Bitcoin's chain")

// ErrRefundNotDue says the refund's 60 blocks have not passed.
var ErrRefundNotDue = errors.New("the refund is not valid yet")

// claimVsize is a claim's virtual size with the heaviest proof the fee tiers are
// priced for (SWK's PRICED_PROOF_BYTES, 1,584 bytes), rounded up.
const claimVsize = 750

// Terms are the terms both sides agree, in SWK's PayLockTerms form. Heights are
// Bitcoin's.
type Terms struct {
	Asset      string `json:"asset"`
	Atoms      uint64 `json:"atoms"`
	PriceSat   uint64 `json:"price_sat"`
	Buyer      string `json:"buyer"`       // x-only: signs the claim
	Seller     string `json:"seller"`      // x-only: signs the refund
	ReceiveKey string `json:"receive_key"` // compressed: the seller's Bitcoin key, fresh for every lock
	Floor      uint32 `json:"floor"`       // F: the payment is mined above it
	Deadline   uint32 `json:"deadline"`    // D: and at or below it
	RefundAt   uint32 `json:"refund_at"`   // R = D
}

func (t *Terms) json() string {
	b, _ := json.Marshal(t)
	return string(b)
}

// Lock is a seller's signed lock transaction.
type Lock struct {
	Txid string `json:"txid"`
	Vout uint32 `json:"vout"`
	Raw  string `json:"raw,omitempty"`
}

func (l *Lock) outpoint() string { return fmt.Sprintf("%s:%d", l.Txid, l.Vout) }

// Payment is the buyer's signed payment and the signed cancel that takes it back.
type Payment struct {
	Txid   string `json:"txid"`
	Raw    string `json:"raw"`
	Cancel string `json:"cancel"`
}

// Claims are the buyer's signed claims, cheapest first.
type Claims struct {
	Raw   []string `json:"claims"`
	Txids []string `json:"txids"`
}

// Job is where the completion service says a swap stands: waiting, pooled, mined,
// final, cancelled, never or refunded.
type Job struct {
	ID    string `json:"id"`
	State string `json:"state"`
	Note  string `json:"note"`
	Error string `json:"error"`
}

// Paid is a confirmed payment to a lock's receiving address.
type Paid struct {
	Txid   string
	Vout   uint32
	Sats   uint64
	Height int64
	Confs  int64
}

// Node is one JSON-RPC endpoint, as the paylock command needs it.
type Node struct{ URL, User, Pass string }

// Wallet runs the payment lock for one pair of node wallets.
type Wallet struct {
	Bin          string // SWK's paylock command
	Seq, Btc     Node
	SeqChain     *xchain.Chain // the wallet that holds, or receives, the asset
	BtcChain     *xchain.BitcoinChain
	Service      string // the completion service's base URL
	ServiceToken string
	Margin       uint32 // Bitcoin blocks from the tip to the deadline (0: SWK's default)
	FeeTarget    uint64 // the least fee of a claim or refund, in the fee market's reference sats
	HTTP         *http.Client

	importing sync.Mutex
	known     sync.Map // Terms.json() -> [2]string, what scripts answered
}

// PublicKeys returns a key's x-only form, which the leaves name, and its compressed
// form, which the receiving script names.
func PublicKeys(k *xchain.Key) (xonly, compressed string) {
	pk, err := btcec.ParsePubKey(k.PubKey())
	if err != nil {
		return "", ""
	}
	return hex.EncodeToString(schnorr.SerializePubKey(pk)), hex.EncodeToString(k.PubKey())
}

func (w *Wallet) env() []string {
	return append(os.Environ(),
		"PAYLOCK_SEQ_URL="+w.Seq.URL, "PAYLOCK_SEQ_USER="+w.Seq.User, "PAYLOCK_SEQ_PASS="+w.Seq.Pass,
		"PAYLOCK_BTC_URL="+w.Btc.URL, "PAYLOCK_BTC_USER="+w.Btc.User, "PAYLOCK_BTC_PASS="+w.Btc.Pass)
}

// run calls the paylock command and reads its one JSON answer into out.
func (w *Wallet) run(out interface{}, args ...string) error {
	cmd := exec.Command(w.Bin, args...)
	cmd.Env = w.env()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, runErr := cmd.Output()
	lines := strings.Split(strings.TrimSpace(string(stdout)), "\n")
	last := []byte(lines[len(lines)-1])
	var e struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(last, &e); err != nil {
		return fmt.Errorf("paylock %s: %v %s", args[0], runErr, strings.TrimSpace(stderr.String()))
	}
	if e.Error != "" {
		return fmt.Errorf("paylock %s: %s", args[0], e.Error)
	}
	if runErr != nil {
		return fmt.Errorf("paylock %s: %v", args[0], runErr)
	}
	return json.Unmarshal(last, out)
}

// withKey hands the command a secret key in a file only this user reads.
func withKey(k *xchain.Key, f func(path string) error) error {
	file, err := os.CreateTemp("", "paylock-key-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.WriteString(hex.EncodeToString(k.Bytes()))
	if cerr := file.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return f(file.Name())
}

// NewTerms writes the terms of a trade now: the floor from Sequentia's tip and the
// deadline from Bitcoin's. It answers ErrUnavailable when no lock can be made.
func (w *Wallet) NewTerms(asset string, atoms, sats uint64, buyer, seller, receiveKey string) (*Terms, error) {
	args := []string{"terms", "--asset", asset, "--atoms", fmt.Sprint(atoms), "--price", fmt.Sprint(sats),
		"--buyer", buyer, "--seller", seller, "--receive-key", receiveKey}
	if w.Margin > 0 {
		args = append(args, "--margin", fmt.Sprint(w.Margin))
	}
	var out struct {
		PaymentLock bool   `json:"payment_lock"`
		Reason      string `json:"reason"`
		Terms       *Terms `json:"terms"`
		Fee         struct {
			LockedAccepted bool `json:"locked_asset_accepted"`
		} `json:"fee"`
	}
	if err := w.run(&out, args...); err != nil {
		return nil, err
	}
	if !out.PaymentLock || out.Terms == nil {
		return nil, fmt.Errorf("%w: %s", ErrUnavailable, out.Reason)
	}
	if !out.Fee.LockedAccepted {
		return nil, fmt.Errorf("%w: block producers take no fee in asset %s", ErrUnavailable, asset)
	}
	return out.Terms, nil
}

// scripts returns the lock's scriptPubKey and the payment's address, rebuilt from the
// terms by the paylock command (never taken from the counterparty).
func (w *Wallet) scripts(t *Terms) (lockSPK, receiveAddr string, err error) {
	if v, ok := w.known.Load(t.json()); ok {
		s := v.([2]string)
		return s[0], s[1], nil
	}
	var out struct {
		PaymentLock bool   `json:"payment_lock"`
		SPK         string `json:"lock_script_pubkey"`
		Addr        string `json:"receive_address"`
		Reason      string `json:"reason"`
	}
	err = w.run(&out, "terms", "--asset", t.Asset, "--atoms", fmt.Sprint(t.Atoms), "--price", fmt.Sprint(t.PriceSat),
		"--buyer", t.Buyer, "--seller", t.Seller, "--receive-key", t.ReceiveKey,
		"--floor", fmt.Sprint(t.Floor), "--deadline", fmt.Sprint(t.Deadline))
	if err != nil {
		return "", "", err
	}
	if !out.PaymentLock || out.SPK == "" || out.Addr == "" {
		return "", "", fmt.Errorf("%w: %s", ErrUnavailable, out.Reason)
	}
	w.known.Store(t.json(), [2]string{out.SPK, out.Addr})
	return out.SPK, out.Addr, nil
}

// ------------------------------------------------------------------- the seller

// ImportReceiveKey makes the Bitcoin wallet hold the lock's receiving key, so it sees
// the payment and can spend it. It runs before the lock is sent.
func (w *Wallet) ImportReceiveKey(k *xchain.Key) error {
	priv, _ := btcec.PrivKeyFromBytes(k.Bytes())
	wif, err := btcutil.NewWIF(priv, w.BtcChain.Params(), true)
	if err != nil {
		return err
	}
	desc := fmt.Sprintf("wsh(and_v(v:pk(%s),older(1)))", wif.String())
	var info struct {
		Checksum string `json:"checksum"`
	}
	if err := w.BtcChain.RPC().Call(&info, "getdescriptorinfo", desc); err != nil {
		return fmt.Errorf("receiving key: %w", err)
	}
	var res []struct {
		Success bool `json:"success"`
		Error   struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	req := []map[string]interface{}{{"desc": desc + "#" + info.Checksum, "timestamp": "now", "label": "paylock"}}
	// The wallet takes one import at a time, and refuses another meanwhile: this process
	// waits for its own, and for another process's for a while.
	w.importing.Lock()
	defer w.importing.Unlock()
	for end := time.Now().Add(time.Minute); ; time.Sleep(500 * time.Millisecond) {
		err := w.BtcChain.RPC().Call(&res, "importdescriptors", req)
		if err == nil {
			break
		}
		if !strings.Contains(err.Error(), "rescanning") || time.Now().After(end) {
			return fmt.Errorf("receiving key: %w", err)
		}
	}
	if len(res) != 1 || !res[0].Success {
		return fmt.Errorf("receiving key: the Bitcoin wallet did not import it: %+v", res)
	}
	return nil
}

// lockCoinsWait is how long SignLock waits for coins: the wallet's last lock leaves its
// change unusable until it is mined, about a minute.
const lockCoinsWait = 4 * time.Minute

// SignLock signs the seller's lock and sends nothing. It is funded only from coins a buyer
// would accept (check-funding), and stays final: no locktime, no replaceable input. Its
// coins stay reserved in the node's wallet, so locks made at the same time, by any process,
// never share one; ReleaseLock frees them.
func (w *Wallet) SignLock(t *Terms) (*Lock, error) {
	spk, _, err := w.scripts(t)
	if err != nil {
		return nil, err
	}
	to, err := w.addressOf(spk)
	if err != nil {
		return nil, err
	}
	out := []interface{}{map[string]interface{}{to: coins(t.Atoms), "asset": t.Asset}}
	for end := time.Now().Add(lockCoinsWait); ; time.Sleep(5 * time.Second) {
		dec, raw, err := w.fundSeq(out, t.Asset)
		if err == nil {
			l, err := lockIn(dec, raw, spk, t)
			if err != nil {
				w.ReleaseLock(&Lock{Raw: raw})
			}
			return l, err
		}
		if !errors.Is(err, errNoCoins) || time.Now().After(end) || !w.holds(t.Asset, t.Atoms) {
			return nil, err
		}
	}
}

// errNoCoins says the wallet has no coins to lock now. It may have them in a block or two.
var errNoCoins = errors.New("no coins a buyer would accept")

// holds says the wallet has the atoms in some coin, usable now or not.
func (w *Wallet) holds(asset string, atoms uint64) bool {
	var b struct {
		Mine map[string]map[string]json.Number `json:"mine"`
	}
	if err := w.SeqChain.RPC().Call(&b, "getbalances"); err != nil {
		return true
	}
	var sum uint64
	found := false
	for _, kind := range b.Mine {
		if v, err := btcAmount(kind[asset]); err == nil {
			sum, found = sum+v, true
		}
	}
	return !found || sum > atoms // a node that lists the asset by a label of its own cannot say
}

// addressOf is a script's address with no blinding key: a lock is in the clear.
func (w *Wallet) addressOf(spk string) (string, error) {
	var script struct {
		Address string `json:"address"`
	}
	if err := w.SeqChain.RPC().Call(&script, "decodescript", spk); err != nil {
		return "", err
	}
	if script.Address == "" {
		return "", errors.New("the node gives no address for the script")
	}
	return script.Address, nil
}

// fundSeq signs a transaction with these outputs, funded from coins a lock can be made of
// and paying its fee in `asset`. The coins it spends stay reserved in the wallet.
func (w *Wallet) fundSeq(outs []interface{}, asset string) (*seqTx, string, error) {
	rpc := w.SeqChain.RPC()
	unlock := func(ins []map[string]interface{}) {
		if len(ins) > 0 {
			_ = rpc.Call(nil, "lockunspent", true, ins)
		}
	}
	var held []map[string]interface{}
	defer func() { unlock(held) }()
	for try := 0; try < 10; try++ {
		var raw, blinded string
		if err := rpc.Call(&raw, "createrawtransaction", []interface{}{}, outs, 0, false); err != nil {
			return nil, "", err
		}
		var funded struct {
			Hex string `json:"hex"`
		}
		if err := rpc.Call(&funded, "fundrawtransaction", raw, map[string]interface{}{
			"replaceable": false, "lockUnspents": true, "fee_asset": asset, "change_type": "bech32",
		}); err != nil {
			if len(held) > 0 || strings.Contains(err.Error(), "nsufficient") {
				return nil, "", fmt.Errorf("%w: %d were received too recently (%v)", errNoCoins, len(held), err)
			}
			return nil, "", err
		}
		dec, err := w.decodeSeq(funded.Hex)
		if err != nil {
			return nil, "", err
		}
		refused, err := w.refusedFunding(dec, asset)
		var spent, aside []map[string]interface{}
		for _, in := range dec.Vin {
			coin := map[string]interface{}{"txid": in.Txid, "vout": in.Vout}
			if refused[in.Txid] {
				aside = append(aside, coin)
			} else {
				spent = append(spent, coin)
			}
		}
		if err != nil {
			unlock(spent)
			return nil, "", err
		}
		if len(aside) > 0 {
			unlock(spent)
			held = append(held, aside...)
			continue
		}
		var signed struct {
			Hex      string `json:"hex"`
			Complete bool   `json:"complete"`
		}
		err = rpc.Call(&blinded, "blindrawtransaction", funded.Hex, true)
		if err == nil {
			err = rpc.Call(&signed, "signrawtransactionwithwallet", blinded)
		}
		if err == nil && !signed.Complete {
			err = errors.New("the wallet did not sign the whole transaction")
		}
		if err == nil {
			dec, err = w.decodeSeq(signed.Hex)
		}
		if err != nil {
			unlock(spent)
			return nil, "", err
		}
		return dec, signed.Hex, nil
	}
	return nil, "", fmt.Errorf("%w after ten selections", errNoCoins)
}

// ReleaseLock frees the coins of a lock that will not be sent.
func (w *Wallet) ReleaseLock(l *Lock) {
	dec, err := w.decodeSeq(l.Raw)
	if err != nil {
		return
	}
	var ins []map[string]interface{}
	for _, in := range dec.Vin {
		ins = append(ins, map[string]interface{}{"txid": in.Txid, "vout": in.Vout})
	}
	_ = w.SeqChain.RPC().Call(nil, "lockunspent", true, ins)
}

// split says how to have n coins for an offer of `total`: how large, and whether there are
// fewer than half of them now, so a split serves many trades. A coin counts from half a
// share up.
func split(have []uint64, total uint64, n int) (share uint64, need bool) {
	var sum uint64
	for _, v := range have {
		sum += v
	}
	if spare := sum / 50; total > sum-spare {
		total = sum - spare // the fee, and a little more
	}
	share = total / uint64(n)
	good := 0
	for _, v := range have {
		if v >= share/2 {
			good++
		}
	}
	return share, share > 0 && 2*good < n
}

// SplitAsset makes the wallet hold what an offer of `total` atoms gives in at least n
// coins, and returns the transaction, if one was needed. A lock spends whole coins and its
// change waits for a block, so with one coin only one taker could be served a minute.
func (w *Wallet) SplitAsset(asset string, total uint64, n int) (string, error) {
	have, err := unspent(w.SeqChain.RPC(), 0, asset)
	if err != nil {
		return "", err
	}
	share, need := split(have, total, n)
	if !need {
		return "", nil
	}
	var outs []interface{}
	for i := 0; i < n; i++ {
		spk, err := w.SeqChain.NewDestScript()
		if err != nil {
			return "", err
		}
		to, err := w.addressOf(hex.EncodeToString(spk))
		if err != nil {
			return "", err
		}
		outs = append(outs, map[string]interface{}{to: coins(share), "asset": asset})
	}
	dec, raw, err := w.fundSeq(outs, asset)
	if errors.Is(err, errNoCoins) {
		return "", nil // in a while
	} else if err != nil {
		return "", err
	}
	if err := w.SendLock(&Lock{Raw: raw}); err != nil {
		w.ReleaseLock(&Lock{Raw: raw})
		return "", err
	}
	return dec.Txid, nil
}

// minBitcoinShare is the least coin SplitBitcoin makes: below it the fees weigh too much.
const minBitcoinShare = 50_000

// SplitBitcoin is SplitAsset for the bitcoin a maker pays with.
func (w *Wallet) SplitBitcoin(total uint64, n int) (string, error) {
	rpc := w.BtcChain.RPC()
	have, err := unspent(rpc, 0, "")
	if err != nil {
		return "", err
	}
	if most := int(total / minBitcoinShare); most < n {
		n = most
	}
	if n < 2 {
		return "", nil
	}
	share, need := split(have, total, n)
	if !need || share < minBitcoinShare/2 {
		return "", nil
	}
	var outs []interface{}
	for i := 0; i < n; i++ {
		var to string
		if err := rpc.Call(&to, "getnewaddress"); err != nil {
			return "", err
		}
		outs = append(outs, map[string]interface{}{to: coins(share)})
	}
	var raw, txid string
	if err := rpc.Call(&raw, "createrawtransaction", []interface{}{}, outs); err != nil {
		return "", err
	}
	rate, _ := w.BtcChain.GoingRate()
	var funded, signed struct {
		Hex string `json:"hex"`
	}
	if err := rpc.Call(&funded, "fundrawtransaction", raw, map[string]interface{}{
		"replaceable": true, "minconf": 1, "fee_rate": fmt.Sprintf("%.3f", rate)}); err != nil {
		return "", nil // no confirmed coins for it yet
	}
	if err := rpc.Call(&signed, "signrawtransactionwithwallet", funded.Hex); err != nil {
		return "", err
	}
	err = rpc.Call(&txid, "sendrawtransaction", signed.Hex)
	return txid, err
}

// unspent lists the wallet's coins of an asset (of bitcoin, with none), in atoms.
func unspent(rpc *xchain.RPC, minConf int, asset string) ([]uint64, error) {
	var list []struct {
		Amount    json.Number `json:"amount"`
		Asset     string      `json:"asset"`
		Spendable bool        `json:"spendable"`
	}
	if err := rpc.Call(&list, "listunspent", minConf); err != nil {
		return nil, err
	}
	var out []uint64
	for _, c := range list {
		if !c.Spendable || c.Asset != asset {
			continue
		}
		v, err := btcAmount(c.Amount)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

type seqTx struct {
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

func (w *Wallet) decodeSeq(raw string) (*seqTx, error) {
	var t seqTx
	if err := w.SeqChain.RPC().Call(&t, "decoderawtransaction", raw); err != nil {
		return nil, err
	}
	return &t, nil
}

// refusedFunding names the transactions a buyer of `asset` would not take a lock funded from.
func (w *Wallet) refusedFunding(tx *seqTx, asset string) (map[string]bool, error) {
	seen, ids := map[string]bool{}, []string{}
	for _, in := range tx.Vin {
		if !seen[in.Txid] {
			seen[in.Txid] = true
			ids = append(ids, in.Txid)
		}
	}
	var out struct {
		Refused map[string]string `json:"refused"`
	}
	if err := w.run(&out, "check-funding", "--txid", strings.Join(ids, ","), "--asset", asset); err != nil {
		return nil, err
	}
	refused := map[string]bool{}
	for id := range out.Refused {
		refused[id] = true
	}
	return refused, nil
}

// lockIn finds the lock in a signed transaction and refuses one a buyer would refuse:
// replaceable, time-locked, or not the agreed asset and amount in the clear.
func lockIn(tx *seqTx, raw, spk string, t *Terms) (*Lock, error) {
	if tx.Locktime != 0 || len(tx.Vin) == 0 {
		return nil, errors.New("the signed lock is time-locked or empty")
	}
	for _, in := range tx.Vin {
		if in.Sequence < 0xfffffffe {
			return nil, errors.New("the signed lock signals replacement")
		}
	}
	for _, o := range tx.Vout {
		if o.ScriptPubKey.Hex == spk && strings.EqualFold(o.Asset, t.Asset) && string(o.Value) == coins(t.Atoms) {
			return &Lock{Txid: tx.Txid, Vout: o.N, Raw: raw}, nil
		}
	}
	return nil, errors.New("the signed transaction does not hold the agreed lock in the clear")
}

// SendLock broadcasts the seller's lock. A lock the node already has counts as sent.
func (w *Wallet) SendLock(l *Lock) error { return known(w.SeqChain.Broadcast(l.Raw)) }

func known(_ string, err error) error {
	if err == nil || xchain.IsRPCErrorCode(err, -27) || strings.Contains(err.Error(), "already-in-mempool") ||
		strings.Contains(err.Error(), "already in block chain") || strings.Contains(err.Error(), "txn-already-known") {
		return nil
	}
	return err
}

// PaymentTo returns the first confirmed payment of at least the price to the lock's
// receiving address, as the seller's own Bitcoin wallet sees it; nil when none is.
func (w *Wallet) PaymentTo(t *Terms) (*Paid, error) {
	_, addr, err := w.scripts(t)
	if err != nil {
		return nil, err
	}
	rpc := w.BtcChain.RPC()
	var got []struct {
		Txids []string `json:"txids"`
	}
	if err := rpc.Call(&got, "listreceivedbyaddress", 1, false, true, addr); err != nil {
		return nil, err
	}
	tip, err := w.BtcChain.BlockCount()
	if err != nil {
		return nil, err
	}
	var best *Paid
	for _, g := range got {
		for _, id := range g.Txids {
			var tx struct {
				Confs   int64 `json:"confirmations"`
				Decoded struct {
					Vout []struct {
						N     uint32      `json:"n"`
						Value json.Number `json:"value"`
						SPK   struct {
							Address string `json:"address"`
						} `json:"scriptPubKey"`
					} `json:"vout"`
				} `json:"decoded"`
			}
			if err := rpc.Call(&tx, "gettransaction", id, true, true); err != nil {
				return nil, err
			}
			if tx.Confs < 1 {
				continue
			}
			for _, o := range tx.Decoded.Vout {
				sats, err := btcAmount(o.Value)
				if err != nil {
					return nil, err
				}
				if o.SPK.Address == addr && sats >= t.PriceSat {
					p := &Paid{Txid: id, Vout: o.N, Sats: sats, Height: tip - tx.Confs + 1, Confs: tx.Confs}
					if best == nil || p.Height < best.Height {
						best = p
					}
				}
			}
		}
	}
	return best, nil
}

// collectVsize is the virtual size of Collect's transaction, rounded up.
const collectVsize = 125

// Collect moves a confirmed payment from the lock's receiving script to an ordinary address
// of the same wallet. The script lets the seller spend only a confirmed payment, through a
// relative time lock of one block, and a wallet's own sends do not set the sequence it
// needs: left there, the coin would make them fail. It answers "" when the coin is already
// spent.
func (w *Wallet) Collect(p *Paid) (string, error) {
	rpc := w.BtcChain.RPC()
	var coin *struct{}
	if err := rpc.Call(&coin, "gettxout", p.Txid, p.Vout, true); err != nil {
		return "", err
	}
	if coin == nil {
		return "", nil
	}
	rate, _ := w.BtcChain.GoingRate()
	fee := uint64(rate*collectVsize) + 1
	if fee > p.Sats/2 {
		fee = p.Sats / 2
	}
	var addr, raw, txid string
	if err := rpc.Call(&addr, "getrawchangeaddress"); err != nil {
		return "", err
	}
	in := []interface{}{map[string]interface{}{"txid": p.Txid, "vout": p.Vout, "sequence": 1}}
	out := []interface{}{map[string]interface{}{addr: coins(p.Sats - fee)}}
	if err := rpc.Call(&raw, "createrawtransaction", in, out); err != nil {
		return "", err
	}
	var signed struct {
		Hex      string `json:"hex"`
		Complete bool   `json:"complete"`
	}
	if err := rpc.Call(&signed, "signrawtransactionwithwallet", raw); err != nil {
		return "", err
	}
	if !signed.Complete {
		return "", errors.New("the Bitcoin wallet did not sign for the payment")
	}
	err := rpc.Call(&txid, "sendrawtransaction", signed.Hex)
	return txid, err
}

// Refund signs and sends the seller's refund to its own wallet. It answers ErrPaid
// while a buyer's payment holds it back and ErrRefundNotDue before its time.
func (w *Wallet) Refund(t *Terms, l *Lock, seller *xchain.Key) (string, error) {
	to, err := w.SeqChain.NewDestScript()
	if err != nil {
		return "", err
	}
	var out struct {
		Sent  string `json:"sent"`
		Error string `json:"send_error"`
	}
	err = withKey(seller, func(path string) error {
		return w.run(&out, "sign-refund", "--terms", t.json(), "--lock", l.outpoint(), "--key-file", path,
			"--to", hex.EncodeToString(to), "--fee", fmt.Sprint(w.fee(t)), "--send")
	})
	switch {
	case err != nil && strings.Contains(err.Error(), "a payment to the receiving address"):
		return "", ErrPaid
	case err != nil:
		return "", err
	case out.Sent != "":
		return out.Sent, nil
	case strings.Contains(out.Error, "anchorlock-not-reached"):
		return "", ErrRefundNotDue
	}
	return "", fmt.Errorf("the refund was refused: %s", out.Error)
}

// LockSpent says whether a mined transaction spends the lock, and which.
func (w *Wallet) LockSpent(l *Lock) (string, error) {
	info, err := w.SeqChain.SpenderInfo(l.Txid, l.Vout)
	if err != nil || info == nil || info.BlockHash == "" {
		return "", err
	}
	return info.TxID, nil
}

// -------------------------------------------------------------------- the buyer

// CheckLock runs every check of a buyer before it pays and returns why the lock is not
// payable; no reason means it is.
func (w *Wallet) CheckLock(t *Terms, l *Lock) ([]string, error) {
	var out struct {
		Payable bool     `json:"payable"`
		Reasons []string `json:"reasons"`
	}
	if err := w.run(&out, "check-lock", "--terms", t.json(), "--lock", l.outpoint()); err != nil {
		return nil, err
	}
	if !out.Payable && len(out.Reasons) == 0 {
		return []string{"the lock is not payable"}, nil
	}
	return out.Reasons, nil
}

// SignClaims signs the buyer's claim at the going fee and at the top tier, paying the
// asset to its own wallet. It runs before the buyer pays.
func (w *Wallet) SignClaims(t *Terms, l *Lock, buyer *xchain.Key) (*Claims, error) {
	to, err := w.SeqChain.NewDestScript()
	if err != nil {
		return nil, err
	}
	var c Claims
	err = withKey(buyer, func(path string) error {
		return w.run(&c, "sign-claim", "--terms", t.json(), "--lock", l.outpoint(), "--key-file", path,
			"--to", hex.EncodeToString(to), "--fee", fmt.Sprint(w.fee(t)))
	})
	if err != nil {
		return nil, err
	}
	if len(c.Raw) == 0 || len(c.Raw) != len(c.Txids) {
		return nil, errors.New("paylock signed no claim")
	}
	return &c, nil
}

// fee is what a claim or a refund pays, in atoms of the locked asset: twice the node's
// floor for a claim with its proof, never under FeeTarget, through the fee market's rate.
func (w *Wallet) fee(t *Terms) uint64 {
	ref := w.FeeTarget
	var info struct {
		Min   float64 `json:"mempoolminfee"`
		Relay float64 `json:"minrelaytxfee"`
	}
	if err := w.SeqChain.RPC().Call(&info, "getmempoolinfo"); err == nil {
		floor := info.Min
		if info.Relay > floor {
			floor = info.Relay
		}
		if f := uint64(floor*1e8*claimVsize/1000*2) + 1; f > ref {
			ref = f
		}
	}
	atoms := ref
	if rate, ok := w.SeqChain.FeeExchangeRate(t.Asset); ok && rate > 0 {
		atoms = (ref*100_000_000 + rate - 1) / rate
	}
	if atoms == 0 {
		atoms = 1
	}
	if max := t.Atoms / 2; atoms > max {
		atoms = max
	}
	return atoms
}

// SignPayment builds and signs the buyer's payment, checked against the terms, and the
// cancel that takes it back. Neither is sent. The payment's coins stay reserved in the
// wallet; ReleasePayment frees them.
func (w *Wallet) SignPayment(t *Terms, aside []Coin) (*Payment, error) {
	_, addr, err := w.scripts(t)
	if err != nil {
		return nil, err
	}
	rpc := w.BtcChain.RPC()
	rate, _ := w.BtcChain.GoingRate()
	var raw string
	ins := []interface{}{}
	for _, c := range aside {
		ins = append(ins, map[string]interface{}{"txid": c.Txid, "vout": c.Vout})
	}
	// nLockTime at the floor: no reorganization can mine the payment where it opens nothing.
	if err := rpc.Call(&raw, "createrawtransaction", ins,
		[]interface{}{map[string]interface{}{addr: coins(t.PriceSat)}}, t.Floor, true); err != nil {
		return nil, err
	}
	var funded struct {
		Hex string      `json:"hex"`
		Fee json.Number `json:"fee"`
	}
	if err := rpc.Call(&funded, "fundrawtransaction", raw, map[string]interface{}{
		"replaceable": true, "lockUnspents": true, "fee_rate": fmt.Sprintf("%.3f", rate), "add_inputs": len(aside) == 0,
	}); err != nil {
		if len(aside) > 0 {
			// Spent meanwhile, or short of a fee that rose: the seller has locked, so any coin pays.
			w.ReleaseCoins(aside)
			return w.SignPayment(t, nil)
		}
		return nil, err
	}
	p := &Payment{Raw: funded.Hex}
	if err := w.finishPayment(t, p, funded.Fee); err != nil {
		w.ReleasePayment(p)
		return nil, err
	}
	return p, nil
}

func (w *Wallet) finishPayment(t *Terms, p *Payment, feeCoins json.Number) error {
	rpc := w.BtcChain.RPC()
	sign := func(raw string) (string, error) {
		var s struct {
			Hex      string `json:"hex"`
			Complete bool   `json:"complete"`
		}
		if err := rpc.Call(&s, "signrawtransactionwithwallet", raw); err != nil {
			return "", err
		}
		if !s.Complete {
			return "", errors.New("the Bitcoin wallet did not sign the whole transaction")
		}
		return s.Hex, nil
	}
	hexTx, err := sign(p.Raw)
	if err != nil {
		return err
	}
	p.Raw = hexTx
	var check struct {
		OK     bool   `json:"ok"`
		Reason string `json:"reason"`
	}
	if err := w.run(&check, "check-payment", "--terms", t.json(), "--payment-hex", p.Raw); err != nil {
		return err
	}
	if !check.OK {
		return fmt.Errorf("the payment does not meet the terms: %s", check.Reason)
	}
	ins, txid, err := w.inputs(p.Raw)
	if err != nil {
		return err
	}
	p.Txid = txid
	values := make([]string, len(ins))
	for i, in := range ins {
		var o struct {
			Value json.Number `json:"value"`
		}
		if err := rpc.Call(&o, "gettxout", in["txid"], in["vout"], true); err != nil {
			return err
		}
		v, err := btcAmount(o.Value)
		if err != nil {
			return fmt.Errorf("the payment's input %v is not in the wallet's view: %w", in, err)
		}
		values[i] = fmt.Sprint(v)
	}
	var addr string
	if err := rpc.Call(&addr, "getrawchangeaddress"); err != nil {
		return err
	}
	var info struct {
		SPK string `json:"scriptPubKey"`
	}
	if err := rpc.Call(&info, "getaddressinfo", addr); err != nil {
		return err
	}
	args := []string{"cancel", "--payment-hex", p.Raw, "--values", strings.Join(values, ","), "--to", info.SPK,
		"--deadline", fmt.Sprint(t.Deadline)}
	var cancel struct {
		Hex   string `json:"hex"`
		Floor uint64 `json:"fee_floor"`
	}
	if err := w.run(&cancel, args...); err != nil {
		return err
	}
	// Three times the payment's fee, so the cancel is mined in the two blocks left to it.
	if fee, err := btcAmount(feeCoins); err == nil && fee*3 > cancel.Floor && fee*3 < t.PriceSat/2 {
		if err := w.run(&cancel, append(args, "--fee", fmt.Sprint(fee*3))...); err != nil {
			return err
		}
	}
	p.Cancel, err = sign(cancel.Hex)
	return err
}

func (w *Wallet) inputs(raw string) ([]map[string]interface{}, string, error) {
	var d struct {
		Txid string `json:"txid"`
		Vin  []struct {
			Txid string `json:"txid"`
			Vout uint32 `json:"vout"`
		} `json:"vin"`
	}
	if err := w.BtcChain.RPC().Call(&d, "decoderawtransaction", raw); err != nil {
		return nil, "", err
	}
	ins := make([]map[string]interface{}, len(d.Vin))
	for i, v := range d.Vin {
		ins[i] = map[string]interface{}{"txid": v.Txid, "vout": v.Vout}
	}
	return ins, d.Txid, nil
}

// ReleasePayment frees the coins of a payment that was never handed over.
func (w *Wallet) ReleasePayment(p *Payment) {
	if ins, _, err := w.inputs(p.Raw); err == nil {
		_ = w.BtcChain.RPC().Call(nil, "lockunspent", true, ins)
	}
}

// HandOver gives the completion service the claims, the payment and its cancel. THE
// SERVICE BROADCASTS THE PAYMENT when it takes it, so this is the moment the buyer pays.
func (w *Wallet) HandOver(t *Terms, l *Lock, c *Claims, p *Payment) (string, error) {
	body, err := json.Marshal(map[string]interface{}{
		"terms": t, "lock": l.outpoint(), "claims": c.Raw, "payment_hex": p.Raw, "cancel": p.Cancel})
	if err != nil {
		return "", err
	}
	j, err := w.service(http.MethodPost, "/jobs", body)
	if err != nil {
		return "", err
	}
	return j.ID, nil
}

// SendPayment broadcasts the buyer's payment too; one Bitcoin already has counts as sent.
func (w *Wallet) SendPayment(p *Payment) error {
	var txid string
	return known(txid, w.BtcChain.RPC().Call(&txid, "sendrawtransaction", p.Raw, 0))
}

// PaymentKnown says whether Bitcoin has the payment, in its mempool or in a block.
func (w *Wallet) PaymentKnown(p *Payment) (bool, error) {
	var tx struct {
		Confs int64 `json:"confirmations"`
	}
	rpc := w.BtcChain.RPC()
	err := rpc.Call(&tx, "gettransaction", p.Txid)
	if err == nil && tx.Confs > 0 {
		return true, nil
	}
	if err != nil && !xchain.IsRPCErrorCode(err, -5) {
		return false, err
	}
	var e struct{}
	err = rpc.Call(&e, "getmempoolentry", p.Txid)
	if xchain.IsRPCErrorCode(err, -5) {
		return false, nil
	}
	return err == nil, err
}

// JobState reads where a swap stands at the completion service.
func (w *Wallet) JobState(id string) (*Job, error) {
	return w.service(http.MethodGet, "/jobs/"+id, nil)
}

func (w *Wallet) service(method, path string, body []byte) (*Job, error) {
	if w.Service == "" {
		return nil, errors.New("no completion service is configured")
	}
	req, err := http.NewRequest(method, strings.TrimRight(w.Service, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if w.ServiceToken != "" {
		req.Header.Set("Authorization", "Bearer "+w.ServiceToken)
	}
	client := w.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var j Job
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, fmt.Errorf("completion service: http %d: %v", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK || j.ID == "" {
		return nil, fmt.Errorf("completion service: http %d: %s", resp.StatusCode, j.Error)
	}
	return &j, nil
}

// coins renders base units with eight decimals, the form both nodes read and print.
func coins(n uint64) string { return fmt.Sprintf("%d.%08d", n/100_000_000, n%100_000_000) }

func btcAmount(n json.Number) (uint64, error) {
	whole, frac, _ := strings.Cut(string(n), ".")
	if whole == "" || len(frac) > 8 {
		return 0, fmt.Errorf("bad amount %q", n)
	}
	var v uint64
	for _, c := range whole + frac + strings.Repeat("0", 8-len(frac)) {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("bad amount %q", n)
		}
		v = v*10 + uint64(c-'0')
	}
	return v, nil
}
