package paylock

// notice.go: the buyer's notice, which says before the seller locks what bitcoin the payment
// will spend, signed by its owner (SWK's lwk_wollet::btc::notice). One bitcoin output then
// holds one lock at a time, whichever maker sells. The rules are SWK's (`paylock
// check-notice`); this file asks them, and signs with the node's wallet.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// Coin is a bitcoin output a buyer sets aside for one lock, with its owner's signature.
type Coin struct {
	Txid string `json:"txid"`
	Vout uint32 `json:"vout"`
	Sig  string `json:"sig"`
}

// MaxCoins is the most outputs a notice names (SWK's notice::MAX_COINS).
const MaxCoins = 7

// Notice is a notice a maker took, as makers show it to each other.
type Notice struct {
	Maker    string `json:"maker"` // the key the maker signs its offers with, hex
	Terms    *Terms `json:"terms"`
	Lock     string `json:"lock,omitempty"` // txid:vout, once it is sent
	Coins    []Coin `json:"coins"`
	Received int64  `json:"received,omitempty"` // when this maker heard of it: each sets its own
}

// NoticeRules is how strict a maker is. A zero is SWK's own number.
type NoticeRules struct {
	Trace    int           // transactions followed back (25)
	Window   int           // Bitcoin blocks followed back at most (24)
	Cooldown time.Duration // how long bitcoin is refused after a swap nobody paid (24h)
	Surge    bool          // too many unpaid swaps now: refuse what cannot be followed
}

// Refusal is why a maker does not lock for a buyer.
type Refusal struct {
	Code  string `json:"code"` // see SWK's notice::Refusal
	Coin  string `json:"coin"`
	Until int64  `json:"until"`
	Why   string `json:"why"`
}

func (r *Refusal) Error() string { return r.Code + ": " + r.Why }

// CheckNotice says why a maker should not lock for a buyer who sets these coins aside; nil
// when it may. An error is a chain that did not answer.
func (w *Wallet) CheckNotice(t *Terms, maker string, coins []Coin, book []Notice, r NoticeRules) (*Refusal, error) {
	given, err := json.Marshal(append([]Coin{}, coins...))
	if err != nil {
		return nil, err
	}
	f, err := os.CreateTemp("", "paylock-notices-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(append([]Notice{}, book...))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	args := []string{"check-notice", "--terms", t.json(), "--maker", maker, "--coins", string(given), "--book", f.Name()}
	if r.Trace > 0 {
		args = append(args, "--trace", fmt.Sprint(r.Trace))
	}
	if r.Window > 0 {
		args = append(args, "--window", fmt.Sprint(r.Window))
	}
	if r.Cooldown > 0 {
		args = append(args, "--cooldown", fmt.Sprint(int64(r.Cooldown/time.Second)))
	}
	if r.Surge {
		args = append(args, "--surge")
	}
	var out struct {
		OK      bool     `json:"ok"`
		Refusal *Refusal `json:"refusal"`
	}
	if err := w.run(&out, args...); err != nil {
		return nil, err
	}
	if !out.OK && out.Refusal == nil {
		return nil, errors.New("paylock check-notice: refused without a reason")
	}
	return out.Refusal, nil
}

// SetAside picks the wallet's confirmed coins that will pay for t, reserves them in the
// wallet and signs that they are this lock's. SignPayment spends them; ReleaseCoins frees
// them if the swap ends before.
func (w *Wallet) SetAside(t *Terms, maker string) ([]Coin, error) {
	rpc := w.BtcChain.RPC()
	type utxo struct {
		Txid      string      `json:"txid"`
		Vout      uint32      `json:"vout"`
		SPK       string      `json:"scriptPubKey"`
		Amount    json.Number `json:"amount"`
		Spendable bool        `json:"spendable"`
		sats      uint64
	}
	var all, picked []utxo
	if err := rpc.Call(&all, "listunspent", 1); err != nil {
		return nil, err
	}
	rate, _ := w.BtcChain.GoingRate()
	var have []utxo
	for _, u := range all {
		var err error
		if u.sats, err = btcAmount(u.Amount); err != nil {
			return nil, err
		}
		// The two kinds of address whose owner signs with one key.
		if u.Spendable && (strings.HasPrefix(u.SPK, "0014") || strings.HasPrefix(u.SPK, "5120")) {
			have = append(have, u)
		}
	}
	sort.Slice(have, func(i, j int) bool { return have[i].sats > have[j].sats })
	var sum uint64
	enough := func() bool { return sum >= t.PriceSat+uint64(rate*float64(11+43+31+68*len(picked)))+1 }
	for _, u := range have {
		if len(picked) == MaxCoins || enough() {
			break
		}
		picked, sum = append(picked, u), sum+u.sats
	}
	if !enough() {
		return nil, fmt.Errorf("the wallet's %d largest confirmed coins do not cover %d sats and the fee", len(picked), t.PriceSat)
	}
	var coins []Coin
	for _, u := range picked {
		coins = append(coins, Coin{Txid: u.Txid, Vout: u.Vout})
	}
	if err := w.lockCoins(coins, false); err != nil {
		return nil, err
	}
	for i, u := range picked {
		sig, err := w.signNotice(t, maker, u.Txid, u.Vout, u.SPK)
		if err != nil {
			w.ReleaseCoins(coins)
			return nil, err
		}
		coins[i].Sig = sig
	}
	return coins, nil
}

func (w *Wallet) signNotice(t *Terms, maker, txid string, vout uint32, spk string) (string, error) {
	args := []string{"notice", "--terms", t.json(), "--maker", maker, "--coin", fmt.Sprintf("%s:%d", txid, vout), "--script", spk}
	var ask struct {
		Tx      string                 `json:"tx"`
		Prevout map[string]interface{} `json:"prevout"`
	}
	if err := w.run(&ask, args...); err != nil {
		return "", err
	}
	var signed struct {
		Hex string `json:"hex"`
	}
	if err := w.BtcChain.RPC().Call(&signed, "signrawtransactionwithwallet", ask.Tx, []interface{}{ask.Prevout}); err != nil {
		return "", err
	}
	var out struct {
		Sig string `json:"sig"`
	}
	err := w.run(&out, append(args, "--signed", signed.Hex)...)
	return out.Sig, err
}

func (w *Wallet) lockCoins(coins []Coin, free bool) error {
	if len(coins) == 0 {
		return nil
	}
	var ins []map[string]interface{}
	for _, c := range coins {
		ins = append(ins, map[string]interface{}{"txid": c.Txid, "vout": c.Vout})
	}
	return w.BtcChain.RPC().Call(nil, "lockunspent", free, ins)
}

// ReleaseCoins frees coins set aside for a payment that was never signed.
func (w *Wallet) ReleaseCoins(coins []Coin) { _ = w.lockCoins(coins, true) }
