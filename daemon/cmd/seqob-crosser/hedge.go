// hedge.go — a crossing's second leg, checked before the first, and completed by
// other offers when it fails anyway.
//
// A crossing is two takes on two rails, and only each take is atomic: a second
// leg that fails after the first settled leaves the crosser holding what the
// first leg bought (INVENTORY DRIFT). Two things keep that rare and small:
//
//   - Preflight: before leg 1 runs, leg 2 is checked as far as the crosser can
//     check it without the maker. A covenant leg's coin must still be unspent at
//     the node (a coin someone else just took or the maker reclaimed fails its
//     fill), and a pure-Lightning leg needs the taker node to hold a usable
//     channel balance in the asset it pays, at least what it pays (a route that
//     cannot carry the payment fails at getroute). A leg that fails its preflight
//     cancels the crossing with nothing executed.
//   - Completion: when leg 2 fails after leg 1 settled, the crosser reads the
//     book again and takes the best other offers on leg 2's side, on any rail it
//     can execute, until the position is flat, as long as each is priced within
//     -hedge-max-bps of the failed leg's price (a worse price would turn a small
//     arbitrage into a large loss; what is left then is booked as drift, as
//     before, and reported).
package main

import (
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

// Preflight is the check of leg `n` for a take of `take` base atoms; "" when it
// can run, else why not.
func (e *Executor) Preflight(n *NormOrder, take uint64) string {
	// Check leg 2 before committing leg 1. RunLeg checks again with a fresh snapshot.
	if err := e.Caps.SubmarineClockGate(n.Family); err != nil {
		return err.Error()
	}
	// A leg that spends from the crosser's node wallet needs that wallet loaded: a node
	// restart drops a wallet that is not loaded on startup, and the leg then fails with
	// "Requested wallet does not exist or is not loaded" after the other leg settled.
	switch n.Family {
	case FamCovenant, FamCross, FamSubmarine, FamSubAsset:
		if e.Caps.SeqRPC != "" && e.Caps.SeqWallet != "" {
			if loaded, err := e.walletLoaded(e.Caps.SeqWallet); err == nil && !loaded {
				return fmt.Sprintf("the node wallet %s is not loaded", e.Caps.SeqWallet)
			}
		}
	}
	switch n.Family {
	case FamCovenant:
		cov := n.Offer.GetCovenant()
		if cov == nil || e.Caps.SeqRPC == "" {
			return ""
		}
		unspent, err := e.txOutUnspent(cov.GetCovenantTxid(), cov.GetCovenantVout())
		if err != nil {
			return "" // the node cannot say: the leg runs and reports for itself
		}
		if !unspent {
			return fmt.Sprintf("its covenant coin %s:%d is spent", short(cov.GetCovenantTxid()), cov.GetCovenantVout())
		}
	case FamPureLN:
		// The crosser pays the quote to buy from an ask and the base to sell into a
		// bid; BTC rides the bitcoin node, an asset the asset node.
		asset, amount := n.Quote, n.CostFor(take)
		if n.Side == SideBid {
			asset, amount = n.Base, take
		}
		sock, assetID := e.Caps.AssetLNSocket, asset
		if asset == "BTC" {
			sock, assetID = e.Caps.BtcLNSocket, ""
		}
		room, err := e.spendable(sock, assetID)
		if err != nil {
			return ""
		}
		if room < amount {
			return fmt.Sprintf("the taker node can send %d of %s over its channels, the leg pays %d", room, short(asset), amount)
		}
	}
	return ""
}

// walletLoaded asks the node whether `wallet` is loaded.
func (e *Executor) walletLoaded(wallet string) (bool, error) {
	res, err := e.nodeCall("listwallets", "[]")
	if err != nil {
		return false, err
	}
	var names []string
	if err := json.Unmarshal(res, &names); err != nil {
		return false, err
	}
	for _, w := range names {
		if w == wallet {
			return true, nil
		}
	}
	return false, nil
}

// nodeCall is one JSON-RPC call to the crosser's node (no wallet), its result raw.
func (e *Executor) nodeCall(method, params string) (json.RawMessage, error) {
	body := fmt.Sprintf(`{"jsonrpc":"1.0","id":"pre","method":%q,"params":%s}`, method, params)
	req, err := http.NewRequest("POST", e.Caps.SeqRPC, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var r struct {
		Result json.RawMessage        `json:"result"`
		Error  map[string]interface{} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, err
	}
	if r.Error != nil {
		return nil, fmt.Errorf("%s: %v", method, r.Error["message"])
	}
	return r.Result, nil
}

// txOutUnspent asks the node whether txid:vout is unspent, mempool included.
func (e *Executor) txOutUnspent(txid string, vout uint32) (bool, error) {
	res, err := e.nodeCall("gettxout", fmt.Sprintf(`[%q,%d,true]`, txid, vout))
	if err != nil {
		return false, err
	}
	return string(res) != "null" && len(res) > 0, nil
}

// spendable sums what the node at `sock` can send now over its usable channels
// in `asset` ("" for bitcoin), in atoms.
func (e *Executor) spendable(sock, asset string) (uint64, error) {
	if sock == "" {
		return 0, fmt.Errorf("no socket")
	}
	cli := e.Caps.LNCli
	if cli == "" {
		cli = "lightning-cli"
	}
	out, err := exec.Command(cli, "--rpc-file="+sock, "listpeerchannels").Output()
	if err != nil {
		return 0, err
	}
	return spendableIn(out, asset)
}

// spendableIn is spendable's parse of listpeerchannels, apart for its tests.
func spendableIn(listpeerchannels []byte, asset string) (uint64, error) {
	var r struct {
		Channels []struct {
			State     string      `json:"state"`
			Asset     string      `json:"channel_asset"`
			Spendable interface{} `json:"spendable_msat"`
		} `json:"channels"`
	}
	if err := json.Unmarshal(listpeerchannels, &r); err != nil {
		return 0, err
	}
	var sum uint64
	for _, c := range r.Channels {
		if c.State != "CHANNELD_NORMAL" || !strings.EqualFold(c.Asset, asset) {
			continue
		}
		var msat uint64
		switch v := c.Spendable.(type) {
		case float64:
			msat = uint64(v)
		case string:
			fmt.Sscan(strings.TrimSuffix(v, "msat"), &msat)
		}
		sum += msat / 1000
	}
	return sum, nil
}

// rateWithin checks whether realized rate (quoteNum/baseDen) is no worse for
// the crosser than `failed`'s rate by more than maxBps.
func rateWithin(side Side, quoteNum, baseDen uint64, failed *NormOrder, maxBps uint64) bool {
	if baseDen == 0 {
		return false
	}
	lhs := new(big.Int).Mul(new(big.Int).SetUint64(quoteNum), new(big.Int).SetUint64(failed.BaseDen))
	lhs.Mul(lhs, big.NewInt(10000))
	rhs := new(big.Int).Mul(new(big.Int).SetUint64(failed.QuoteNum), new(big.Int).SetUint64(baseDen))
	if side == SideAsk {
		scale := new(big.Int).Add(big.NewInt(10000), new(big.Int).SetUint64(maxBps))
		rhs.Mul(rhs, scale)
		return lhs.Cmp(rhs) <= 0
	}
	if maxBps >= 10000 {
		return true
	}
	rhs.Mul(rhs, new(big.Int).SetUint64(10000-maxBps))
	return lhs.Cmp(rhs) >= 0
}

// priceWithin says whether `n`'s price is no worse for the crosser than
// `failed`'s by more than maxBps: a buy pays at most that much more, a sell
// gets at most that much less.
func priceWithin(n, failed *NormOrder, maxBps uint64) bool {
	return rateWithin(failed.Side, n.QuoteNum, n.BaseDen, failed, maxBps)
}

// CompleteLeg takes, from `orders` (the pair's book read again), the best other
// offers on the failed leg's side until `take` base atoms are done, each priced
// within maxBps of the failed leg and passing its preflight. It returns what it
// filled and a line a leg.
func (e *Executor) CompleteLeg(orders []*NormOrder, failed *NormOrder, take uint64, maxBps uint64, canExec Executability) (uint64, []string) {
	return completeLegWith(orders, failed, take, maxBps, canExec, e.Preflight, e.RunLeg)
}

// completeLegWith is CompleteLeg with its preflight and its leg runner given, for its tests.
func completeLegWith(orders []*NormOrder, failed *NormOrder, take uint64, maxBps uint64, canExec Executability,
	preflight func(*NormOrder, uint64) string, runLeg func(*NormOrder, uint64) LegResult) (uint64, []string) {
	var side []*NormOrder
	for _, n := range orders {
		if n.Side != failed.Side || n.ID() == failed.ID() {
			continue
		}
		if ok, _ := canExec(n); !ok || !priceWithin(n, failed, maxBps) {
			continue
		}
		side = append(side, n)
	}
	SortBook(side)
	var done uint64
	var lines []string
	for _, n := range side {
		if done >= take {
			break
		}
		left := take - done
		t, why := SizeOne(n, left)
		if t == 0 || t > left {
			// a take larger than what is left would overshoot into a new position
			var bounded uint64
			if t > left && n.Sliceable && n.AllowPartial {
				if n.Family == FamCovenant {
					bounded = boundedCovenantPartial(n, left)
				} else if left >= n.MinFill {
					bounded = left
				}
			}
			if bounded > 0 {
				t = bounded
			} else {
				if why == "" {
					why = fmt.Sprintf("its legal size %d is over the %d left", t, left)
				}
				lines = append(lines, fmt.Sprintf("skipped %s %s: %s", n.Family, short(n.ID()), why))
				continue
			}
		}
		if n.Family == FamCovenant {
			realizedQuote := func(tk uint64) uint64 {
				if failed.Side == SideAsk {
					return n.CostFor(tk)
				}
				return n.RevenueFor(tk)
			}
			if !rateWithin(failed.Side, realizedQuote(t), t, failed, maxBps) {
				origT := t
				found := false
				if n.Sliceable && n.AllowPartial && origT > 1 && n.BaseDen > 0 && n.QuoteNum > 0 {
					maxT := origT - 1
					if n.Flipped && n.CovenantMinLot > 0 {
						mp := n.maxFlippedCovenantPartialTake()
						if mp == 0 {
							maxT = 0
						} else {
							// mp = ceil((avail-min_lot)*B/Q) is the unique legal partial that
							// can be dust-clamped by ShrinkTake; test it directly before the
							// unclamped floor(t*Q/B) continued-fraction solver below.
							if mp < origT {
								if cand := boundedCovenantPartial(n, mp); cand > 0 && rateWithin(failed.Side, realizedQuote(cand), cand, failed, maxBps) {
									t = cand
									found = true
								}
							}
							if !found {
								avail := n.ActiveOwn
								if avail == 0 {
									avail = n.QuoteNum
								}
								unclampedMax := floorMulDiv(avail-n.CovenantMinLot, n.BaseDen, n.QuoteNum)
								if mp-1 < maxT {
									maxT = mp - 1
								}
								if unclampedMax < maxT {
									maxT = unclampedMax
								}
							}
						}
					} else if n.MinLot > 0 {
						if n.BaseSize < 2*n.MinLot {
							maxT = 0
						} else if mp := n.BaseSize - n.MinLot; mp < maxT {
							maxT = mp
						}
					}
					if !found && maxT > 0 {
						if candT, ok := maxCovenantPartialWithinBps(n, failed, maxT, maxBps); ok {
							if cand := boundedCovenantPartial(n, candT); cand > 0 && rateWithin(failed.Side, realizedQuote(cand), cand, failed, maxBps) {
								t = cand
								found = true
							}
						}
					}
				}
				if !found {
					lines = append(lines, fmt.Sprintf("skipped %s %s: realized fill rate %d/%d exceeds %d bps bound", n.Family, short(n.ID()), realizedQuote(origT), origT, maxBps))
					continue
				}
			}
		}
		if p := preflight(n, t); p != "" {
			lines = append(lines, fmt.Sprintf("skipped %s %s: %s", n.Family, short(n.ID()), p))
			continue
		}
		r := runLeg(n, t)
		if !r.Settled {
			lines = append(lines, fmt.Sprintf("failed %s %s for %d: %s", n.Family, short(n.ID()), t, r.Err))
			continue
		}
		done += t
		lines = append(lines, fmt.Sprintf("completed %d with %s %s", t, n.Family, short(n.ID())))
	}
	return done, lines
}

// boundedCovenantPartial finds the largest legal partial take <= left for a
// covenant when SizeOne promoted a take above left (to MinLot or BaseSize).
// Returns 0 when no legal partial fits inside left.
func boundedCovenantPartial(n *NormOrder, left uint64) uint64 {
	if left == 0 || left >= n.BaseSize {
		return 0
	}
	cand := left
	if n.Flipped && n.CovenantMinLot > 0 {
		maxPartial := n.maxFlippedCovenantPartialTake()
		if maxPartial == 0 {
			return 0
		}
		if cand > maxPartial {
			cand = maxPartial
		}
		cand = n.snapFlippedCovenantPay(cand)
	} else if n.MinLot > 0 {
		if n.BaseSize < 2*n.MinLot {
			return 0
		}
		if maxPartial := n.BaseSize - n.MinLot; cand > maxPartial {
			cand = maxPartial
		}
	}
	if cand == 0 || cand > left || cand < n.MinLot || (n.MinFill > 0 && cand < n.MinFill) || n.belowNativeMinFill(cand) {
		return 0
	}
	return cand
}

// maxCovenantPartialWithinBps finds the largest integer t in [1, maxT] whose
// realized covenant rate (ceil(t*Q/B)/t for an ask, floor(t*Q/B)/t for a bid)
// lies within maxBps of failed's nominal rate.
func maxCovenantPartialWithinBps(n, failed *NormOrder, maxT, maxBps uint64) (uint64, bool) {
	if maxT == 0 || n.BaseDen == 0 || n.QuoteNum == 0 || failed.BaseDen == 0 || failed.QuoteNum == 0 {
		return 0, false
	}
	var ln, ld, hn, hd *big.Int
	if failed.Side == SideAsk {
		ln = new(big.Int).SetUint64(n.QuoteNum)
		ld = new(big.Int).SetUint64(n.BaseDen)
		scale := new(big.Int).Add(big.NewInt(10000), new(big.Int).SetUint64(maxBps))
		hn = new(big.Int).Mul(new(big.Int).SetUint64(failed.QuoteNum), scale)
		hd = new(big.Int).Mul(new(big.Int).SetUint64(failed.BaseDen), big.NewInt(10000))
	} else {
		if maxBps >= 10000 {
			return maxT, true
		}
		ln = new(big.Int).Mul(new(big.Int).SetUint64(failed.QuoteNum), new(big.Int).SetUint64(10000-maxBps))
		ld = new(big.Int).Mul(new(big.Int).SetUint64(failed.BaseDen), big.NewInt(10000))
		hn = new(big.Int).SetUint64(n.QuoteNum)
		hd = new(big.Int).SetUint64(n.BaseDen)
	}
	t, ok := maxDenomInInterval(new(big.Int).SetUint64(maxT), ln, ld, hn, hd)
	if !ok || !t.IsUint64() || t.Sign() <= 0 {
		return 0, false
	}
	return t.Uint64(), true
}

// maxDenomInInterval returns the largest integer t in [1, maxT] for which there
// exists an integer q with ln/ld <= q/t <= hn/hd, in O(log(max(ld, hd))) steps
// via continued-fraction reduction.
func maxDenomInInterval(maxT, ln, ld, hn, hd *big.Int) (*big.Int, bool) {
	if maxT.Sign() <= 0 || ld.Sign() <= 0 || hd.Sign() <= 0 {
		return nil, false
	}
	if new(big.Int).Mul(ln, hd).Cmp(new(big.Int).Mul(hn, ld)) > 0 {
		return nil, false
	}
	m, rem := new(big.Int).QuoRem(ln, ld, new(big.Int))
	if rem.Sign() == 0 {
		return new(big.Int).Set(maxT), true
	}
	m1 := new(big.Int).Add(m, big.NewInt(1))
	if hn.Cmp(new(big.Int).Mul(m1, hd)) >= 0 {
		return new(big.Int).Set(maxT), true
	}
	// Now m < ln/ld <= hn/hd < m+1. Subtracting m gives 0 < rem/ld <= hn'/hd < 1,
	// so q/t in [L, H] <=> r = q - m*t >= 1 satisfies hd/hn' <= t/r <= ld/rem
	// with r <= floor(maxT * hn' / hd).
	hnPrime := new(big.Int).Sub(hn, new(big.Int).Mul(m, hd))
	rMax := new(big.Int).Quo(new(big.Int).Mul(maxT, hnPrime), hd)
	if rMax.Sign() <= 0 {
		return nil, false
	}
	r, ok := maxDenomInInterval(rMax, hd, hnPrime, ld, rem)
	if !ok {
		return nil, false
	}
	tMax := new(big.Int).Quo(new(big.Int).Mul(r, ld), rem)
	if tMax.Cmp(maxT) < 0 {
		return tMax, true
	}
	return new(big.Int).Set(maxT), true
}
