package xchain

import (
	"encoding/json"
	"fmt"
	"log"
	"math"
	"strings"
	"sync"
	"time"
)

// KeepEvery is how often a keeper looks at the Bitcoin payments it keeps.
var KeepEvery = 60 * time.Second

// pendingSpend is an HTLC claim or refund the keeper holds until it is buried
// (or its lock is provably replaced by a buried conflicting spend / its output
// is taken by a buried spend).
type pendingSpend struct {
	kind              string // "claim" or "refund"
	fundTxid          string
	vout              uint32
	amount            uint64
	redeemScript      []byte
	lockRaw           string
	lockInputs        []Outpoint
	lockHeight        int64
	lockVSize         int
	lockFeeKnown      bool
	lockFee           uint64
	txid              string
	raw               string
	fee               uint64
	vsize             int
	burialDepth       int
	rebuild           func(fee uint64) (string, error)
	cache             *spendCache
	onLockReplaced    func(BTCLockReplacement)
	lastReplacedKey   string
	lastCounterBidFee uint64
	lastInfeasibleKey string
	lastFailedBidKey     string
	lastFailedBidFee     uint64
	lastNotifiedTxid     string
	lastNotifiedConfs    int
	parentAbsentSeen     bool
	parentAbsentSinceTip int64
}

// btcKeeper keeps a backend's Bitcoin payments moving until they are buried:
//   - an HTLC claim or refund still in the mempool when the going rate has
//     risen past what it pays is replaced (RBF) by the same spend at the going
//     rate, its fee raised by at least what BIP125 asks and never past half the
//     output: a claim must confirm before the other side's timelock lets it
//     refund, and a refund before the other side, holding the preimage, could
//     still claim;
//   - a claim or refund is watched until buried (SpendBurialDepth confirmations,
//     default DefaultBTCBurialDepth), watching both the lock's output and the
//     lock's funding inputs (gettxspendingprevout and UTXO/block inspection):
//     if a reorganization returns the lock to the mempool or evicts both lock
//     and spend, [lock, spend] is re-submitted via submitpackage (maxfeerate 0);
//     if a conflicting spend replaces the lock's input in the mempool, the
//     replacement signal is emitted and a package RBF counter-bid is attempted
//     within the fee cap;
//   - an HTLC funding is lifted by CPFP (its txid, which the other side was
//     told, stays): the wallet spends the funding's own change to itself at the
//     going rate, and Bitcoin Core (v26+) prices the child so the pair pays it.
//
// It runs while it holds something and stops when nothing is left;
// SettleBTCSpends drives every keeper from a process that is about to exit.
type btcKeeper struct {
	chain    *BitcoinChain
	passMu   sync.Mutex
	mu       sync.Mutex
	spends   map[string]*pendingSpend // fundTxid:vout:kind
	fundings map[string]string        // funding txid -> its newest CPFP child ("" none)
	running  bool
	noCPFP   map[string]bool // fundings with no change of ours to lift them by
}

var (
	keepersMu sync.Mutex
	keepers   = map[*btcKeeper]struct{}{}
)

func newBTCKeeper(c *BitcoinChain) *btcKeeper {
	return &btcKeeper{chain: c, spends: map[string]*pendingSpend{}, fundings: map[string]string{}, noCPFP: map[string]bool{}}
}

func activeKeeperCount() int {
	keepersMu.Lock()
	defer keepersMu.Unlock()
	return len(keepers)
}

func spendKey(fundTxid string, vout uint32, kind string) string {
	return fmt.Sprintf("%s:%d:%s", fundTxid, vout, kind)
}

func (k *btcKeeper) watchSpend(p *pendingSpend) {
	k.mu.Lock()
	k.spends[spendKey(p.fundTxid, p.vout, p.kind)] = p
	k.mu.Unlock()
	k.start()
}

// watchOrUpdateSpend registers a pending spend or upgrades an existing
// placeholder/pre-broadcast entry with the newly broadcast spend's txid, raw
// hex, fee, vsize, and lock metadata while preserving the highest burialDepth.
func (k *btcKeeper) watchOrUpdateSpend(p *pendingSpend) {
	k.passMu.Lock()
	k.mu.Lock()
	key := spendKey(p.fundTxid, p.vout, p.kind)
	if existing, ok := k.spends[key]; ok {
		if (existing.txid == "" || existing.raw == "") && p.txid != "" {
			existing.txid = p.txid
		}
		if existing.raw == "" && p.raw != "" {
			existing.raw = p.raw
			if p.fee > 0 {
				existing.fee = p.fee
			}
			if p.vsize > 0 {
				existing.vsize = p.vsize
			}
		}
		if existing.lockRaw == "" && p.lockRaw != "" {
			existing.lockRaw = p.lockRaw
		}
		if len(existing.lockInputs) == 0 && len(p.lockInputs) > 0 {
			existing.lockInputs = append([]Outpoint(nil), p.lockInputs...)
		}
		if existing.lockHeight == 0 && p.lockHeight > 0 {
			existing.lockHeight = p.lockHeight
		}
		if existing.lockVSize == 0 && p.lockVSize > 0 {
			existing.lockVSize = p.lockVSize
		}
		if existing.rebuild == nil && p.rebuild != nil {
			existing.rebuild = p.rebuild
		}
		if existing.cache == nil && p.cache != nil {
			existing.cache = p.cache
		}
		if p.burialDepth > existing.burialDepth {
			existing.burialDepth = p.burialDepth
		}
	} else {
		k.spends[key] = p
	}
	k.mu.Unlock()
	k.passMu.Unlock()
	k.start()
}

func (k *btcKeeper) upgradeBurialDepth(fundTxid string, vout uint32, kind string, depth int) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	p, ok := k.spends[spendKey(fundTxid, vout, kind)]
	if !ok {
		return false
	}
	if depth > p.burialDepth {
		p.burialDepth = depth
	}
	return true
}

func (k *btcKeeper) isWatching(fundTxid string, vout uint32, kind string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	_, ok := k.spends[spendKey(fundTxid, vout, kind)]
	return ok
}

func (k *btcKeeper) currentSpendTxID(fundTxid string, vout uint32, kind string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if p, ok := k.spends[spendKey(fundTxid, vout, kind)]; ok {
		return p.txid
	}
	return ""
}

func (k *btcKeeper) watchFunding(txid string) {
	k.mu.Lock()
	if _, ok := k.fundings[txid]; !ok {
		k.fundings[txid] = ""
	}
	k.mu.Unlock()
	k.start()
}

func (k *btcKeeper) start() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.running {
		return
	}
	k.running = true
	keepersMu.Lock()
	keepers[k] = struct{}{}
	keepersMu.Unlock()
	interval := KeepEvery
	go func() {
		for {
			time.Sleep(interval)
			if k.pass() == 0 {
				k.mu.Lock()
				if len(k.spends)+len(k.fundings) == 0 {
					k.running = false
					keepersMu.Lock()
					delete(keepers, k)
					keepersMu.Unlock()
					k.mu.Unlock()
					return
				}
				k.mu.Unlock()
			}
		}
	}()
}

// pending is how many spends and fundings the keeper still holds.
func (k *btcKeeper) pending() (spends, fundings int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.spends), len(k.fundings)
}

// pass looks at each payment once: drops the buried, bumps or package-recovers
// the stalled/evicted. It returns how many are left.
func (k *btcKeeper) pass() int {
	k.passMu.Lock()
	defer k.passMu.Unlock()

	going, why := k.chain.GoingRate()
	k.mu.Lock()
	spends := make([]*pendingSpend, 0, len(k.spends))
	keys := make([]string, 0, len(k.spends))
	for key, p := range k.spends {
		spends = append(spends, p)
		keys = append(keys, key)
	}
	fundings := make(map[string]string, len(k.fundings))
	for t, c := range k.fundings {
		fundings[t] = c
	}
	k.mu.Unlock()
	for i, p := range spends {
		if done := k.keepSpend(p, going, why); done {
			k.mu.Lock()
			delete(k.spends, keys[i])
			k.mu.Unlock()
		}
	}
	for t, child := range fundings {
		done, newChild := k.keepFunding(t, child, going, why)
		k.mu.Lock()
		if done {
			delete(k.fundings, t)
			delete(k.noCPFP, t)
		} else if newChild != "" {
			k.fundings[t] = newChild
		}
		k.mu.Unlock()
	}
	s, f := k.pending()
	return s + f
}

type mempoolEntry struct {
	VSize           int64 `json:"vsize"`
	AncestorSize    int64 `json:"ancestorsize"`
	DescendantCount int64 `json:"descendantcount"`
	DescendantSize  int64 `json:"descendantsize"`
	Fees            struct {
		Base       float64 `json:"base"`
		Ancestor   float64 `json:"ancestor"`
		Descendant float64 `json:"descendant"`
	} `json:"fees"`
}

func (k *btcKeeper) inMempool(txid string) (*mempoolEntry, bool) {
	var e mempoolEntry
	if err := k.chain.RPC().Call(&e, "getmempoolentry", txid); err != nil {
		return nil, false
	}
	return &e, true
}

func (k *btcKeeper) confirmed(txid string) bool {
	return k.chain.spenderConfirmations(txid) > 0
}

func (k *btcKeeper) maxSpendFee(amount uint64) uint64 {
	const btcDustLimit = 546
	maxFee := amount / 2
	if amount > btcDustLimit && amount-maxFee < btcDustLimit {
		maxFee = amount - btcDustLimit
	}
	return maxFee
}

func (k *btcKeeper) ensureLockMeta(p *pendingSpend) {
	if p.lockRaw == "" && p.fundTxid != "" {
		if raw, err := k.chain.rawTxWalletAware(p.fundTxid); err == nil && raw != "" {
			p.lockRaw = raw
		}
	}
	if len(p.lockInputs) == 0 && p.lockRaw != "" {
		if ins, err := TxInputsFromRawHex(p.lockRaw); err == nil {
			p.lockInputs = ins
		}
	}
	if p.lockVSize == 0 && p.lockRaw != "" {
		if lv, err := txVSizeFromRawHex(p.lockRaw); err == nil {
			p.lockVSize = lv
		}
	}
	if !p.lockFeeKnown && p.lockRaw != "" {
		if e, in := k.inMempool(p.fundTxid); in {
			p.lockFee = uint64(math.Round(e.Fees.Base * 1e8))
			if e.VSize > 0 {
				p.lockVSize = int(e.VSize)
			}
			p.lockFeeKnown = true
		} else if len(p.lockInputs) > 0 {
			if outSum, err := txOutputSumFromRawHex(p.lockRaw); err == nil {
				var inSum uint64
				allFound := true
				for _, in := range p.lockInputs {
					var utxo *struct {
						Value json.Number `json:"value"`
					}
					// include_mempool=false reads the confirmed UTXO value even
					// when a mempool replacement currently spends the input.
					if gerr := k.chain.RPC().Call(&utxo, "gettxout", in.TxID, in.Vout, false); gerr != nil || utxo == nil {
						allFound = false
						break
					}
					inSum += coinsToAtoms(utxo.Value)
				}
				if allFound && inSum >= outSum {
					p.lockFee = inSum - outSum
					p.lockFeeKnown = true
				}
			}
		}
	}
}

func (k *btcKeeper) updateSpend(p *pendingSpend, txid, raw string, fee uint64) {
	if p.cache != nil && raw != "" {
		p.cache.replace(p.fundTxid, p.vout, p.kind, raw)
	}
	k.mu.Lock()
	p.txid = txid
	p.raw = raw
	p.fee = fee
	k.mu.Unlock()
}

func (k *btcKeeper) notifyReplacement(p *pendingSpend, replacingTxid string, confs int) {
	confirmed := confs > 0
	if p.lastNotifiedTxid == replacingTxid && (p.lastNotifiedConfs > 0) == confirmed && confs <= p.lastNotifiedConfs {
		return
	}
	p.lastNotifiedTxid = replacingTxid
	p.lastNotifiedConfs = confs
	ev := BTCLockReplacement{
		LockTxID:      p.fundTxid,
		LockVout:      p.vout,
		SpendKind:     p.kind,
		ReplacingTxID: replacingTxid,
		Confirmed:     confirmed,
		Confirmations: confs,
	}
	if p.onLockReplaced != nil {
		p.onLockReplaced(ev)
	}
	k.chain.notifyLockReplaced(ev)
}

func (k *btcKeeper) targetFeeForGoing(p *pendingSpend, going float64, withLock bool) uint64 {
	maxFee := k.maxSpendFee(p.amount)
	fee := uint64(math.Ceil(going * float64(p.vsize)))
	if withLock && p.lockVSize > 0 {
		pkgSize := p.lockVSize + p.vsize
		wantPkg := uint64(math.Ceil(going * float64(pkgSize)))
		lockFee := uint64(0)
		if p.lockFeeKnown {
			lockFee = p.lockFee
		}
		if wantPkg > lockFee && wantPkg-lockFee > fee {
			fee = wantPkg - lockFee
		}
	}
	if fee < p.fee {
		fee = p.fee
	}
	if fee > maxFee {
		fee = maxFee
	}
	return fee
}

// counterBidFee computes the claim fee needed for [lock, spend] to displace
// all conflicting mempool transactions in rTxids under Bitcoin Core 28 package
// RBF rules (respecting the node's configured incrementalrelayfee).
func (k *btcKeeper) counterBidFee(p *pendingSpend, rTxids []string, going, incRelay float64) (uint64, bool) {
	if incRelay < 1.0 {
		incRelay = 1.0
	}
	var totalDescFee uint64
	var maxRate float64
	foundAny := false
	for _, rTxid := range rTxids {
		re, in := k.inMempool(rTxid)
		if !in || re.VSize <= 0 {
			continue
		}
		foundAny = true
		rBaseFee := uint64(math.Round(re.Fees.Base * 1e8))
		rDescFee := uint64(math.Round(re.Fees.Descendant * 1e8))
		if rDescFee < rBaseFee {
			rDescFee = rBaseFee
		}
		rDescSize := re.DescendantSize
		if rDescSize <= 0 {
			rDescSize = re.VSize
		}
		totalDescFee += rDescFee
		rate := math.Max(float64(rBaseFee)/float64(re.VSize), float64(rDescFee)/float64(rDescSize))
		if rate > maxRate {
			maxRate = rate
		}
	}
	if !foundAny {
		return k.targetFeeForGoing(p, going, true), true
	}

	pkgVSize := p.lockVSize + p.vsize
	if pkgVSize <= 0 {
		pkgVSize = p.vsize
	}
	lockFee := uint64(0)
	if p.lockFeeKnown {
		lockFee = p.lockFee
	}

	// BIP125 rule 3+4 (total conflicting descendant fees + incremental relay
	// fee over our package vsize) and strict feerate-diagram improvement over
	// the highest-feerate conflicting transaction.
	incFee := uint64(math.Ceil(incRelay * float64(pkgVSize)))
	absMin := totalDescFee + incFee + 2
	rateMin := uint64(math.Ceil((maxRate + incRelay) * float64(pkgVSize)))
	goingMin := uint64(math.Ceil(going * float64(pkgVSize)))
	wantPkg := absMin
	if rateMin > wantPkg {
		wantPkg = rateMin
	}
	if goingMin > wantPkg {
		wantPkg = goingMin
	}
	var wantClaim uint64
	if wantPkg > lockFee {
		wantClaim = wantPkg - lockFee
	}
	if wantClaim < p.fee {
		wantClaim = p.fee
	}
	maxFee := k.maxSpendFee(p.amount)
	if wantClaim > maxFee {
		// Even if +incRelay margin exceeds maxFee, check whether maxFee still
		// strictly beats totalDescFee + incFee and maxRate; if not, a
		// counter-bid cannot succeed under Bitcoin Core 28 policy.
		if lockFee+maxFee <= totalDescFee+incFee || float64(lockFee+maxFee)/float64(pkgVSize) <= maxRate {
			return maxFee, false
		}
		wantClaim = maxFee
	}
	return wantClaim, true
}

func (k *btcKeeper) submitLockAndSpend(p *pendingSpend, fee uint64, reason string) (bool, error) {
	if p.lockRaw == "" || p.rebuild == nil {
		return false, fmt.Errorf("missing lock raw hex or rebuild callback")
	}
	raw, err := p.rebuild(fee)
	if err != nil {
		log.Printf("xchain/btc: rebuild %s for package (%s) at %d sats: %v", p.kind, reason, fee, err)
		return false, err
	}
	if _, err := k.chain.SubmitPackage([]string{p.lockRaw, raw}, 0); err != nil {
		log.Printf("xchain/btc: submitpackage [%s, %s] (%s) at %d sats refused: %v", p.fundTxid, p.kind, reason, fee, err)
		return false, err
	}
	txid, err := txIDFromRawHex(raw)
	if err != nil {
		txid = p.txid
	}
	log.Printf("xchain/btc: submitpackage [%s, %s %s] accepted (%s) at %d sats", p.fundTxid, p.kind, txid, reason, fee)
	k.updateSpend(p, txid, raw, fee)
	return true, nil
}

// keepSpend returns true once the spend is buried to the required depth, or
// once its lock is provably replaced by a buried conflicting spend, or once its
// output is taken by a buried spend.
func (k *btcKeeper) keepSpend(p *pendingSpend, going float64, why string) bool {
	k.ensureLockMeta(p)
	k.mu.Lock()
	depth := p.burialDepth
	k.mu.Unlock()
	if depth < 1 {
		depth = k.chain.SpendBurialDepth()
	}

	leg := &LegLock{
		Script:     p.redeemScript,
		Funded:     &FundedHTLC{TxID: p.fundTxid, Vout: p.vout, Amount: p.amount},
		Inputs:     p.lockInputs,
		RawHex:     p.lockRaw,
		LockHeight: p.lockHeight,
	}
	st, err := k.chain.InspectBTCSpend(leg, p.txid)
	if err != nil {
		log.Printf("xchain/btc: inspect %s %s (lock %s:%d): %v", p.kind, p.txid, p.fundTxid, p.vout, err)
		return false
	}
	if !st.LockParentAbsent {
		p.parentAbsentSeen = false
		p.parentAbsentSinceTip = 0
	}

	// 1) Confirmed on the active chain: keep watching until buried >= depth.
	if st.SpendConfs > 0 {
		p.lastReplacedKey = ""
		p.lastCounterBidFee = 0
		p.lastInfeasibleKey = ""
		p.lastFailedBidKey = ""
		p.lastFailedBidFee = 0
		return st.SpendConfs >= depth
	}

	incRelay := k.chain.incRelayRateSatVb()

	// 2) Alive in the mempool: bump fee if the going rate has risen above our
	//    own rate (or our unconfirmed [lock, spend] package rate).
	if st.SpendInMempool {
		p.lastReplacedKey = ""
		p.lastCounterBidFee = 0
		p.lastInfeasibleKey = ""
		p.lastFailedBidKey = ""
		p.lastFailedBidFee = 0
		e, in := k.inMempool(p.txid)
		if !in {
			return false
		}
		rate := float64(p.fee) / float64(p.vsize)
		effectiveRate := rate
		withUnconfirmedLock := e.AncestorSize > e.VSize && e.VSize > 0
		if withUnconfirmedLock {
			pkgRate := e.Fees.Ancestor * 1e8 / float64(e.AncestorSize)
			if pkgRate < effectiveRate {
				effectiveRate = pkgRate
			}
		}
		if going <= effectiveRate+0.5 {
			return false
		}
		// BIP125: the replacement pays at least the old fee plus the node's
		// incremental relay rate on its own size.
		fee := uint64(math.Ceil(going * float64(p.vsize)))
		if withUnconfirmedLock {
			parentFee := uint64(math.Round((e.Fees.Ancestor - e.Fees.Base) * 1e8))
			wantPkg := uint64(math.Ceil(going * float64(e.AncestorSize)))
			if wantPkg > parentFee && wantPkg-parentFee > fee {
				fee = wantPkg - parentFee
			}
		}
		incSats := uint64(math.Ceil(incRelay * float64(p.vsize)))
		if min := p.fee + incSats + 1; fee < min {
			fee = min
		}
		if max := k.maxSpendFee(p.amount); fee > max {
			fee = max
		}
		if fee <= p.fee {
			log.Printf("xchain/btc: %s %s pays %.1f sat/vB, the going rate is %.1f (%s), and half its output is the most it may pay", p.kind, p.txid, effectiveRate, going, why)
			return false
		}
		raw, err := p.rebuild(fee)
		if err != nil {
			log.Printf("xchain/btc: rebuild %s %s at %d sats: %v", p.kind, p.txid, fee, err)
			return false
		}
		txid, err := k.chain.BroadcastMaxFee(raw, 0)
		if err != nil {
			if withUnconfirmedLock && p.lockRaw != "" {
				if ok, _ := k.submitLockAndSpend(p, fee, "package bump with unconfirmed lock"); ok {
					return false
				}
			}
			log.Printf("xchain/btc: bump %s %s to %d sats refused: %v", p.kind, p.txid, fee, err)
			return false
		}
		log.Printf("xchain/btc: %s %s bumped from %.1f to %.1f sat/vB (%s): now %s", p.kind, p.txid, effectiveRate, float64(fee)/float64(p.vsize), why, txid)
		k.updateSpend(p, txid, raw, fee)
		return false
	}

	// 3) Spend dropped from mempool while lock output still exists (confirmed
	//    or back in the mempool after a reorg).
	if st.LockOutputUnspent {
		p.lastReplacedKey = ""
		p.lastCounterBidFee = 0
		p.lastInfeasibleKey = ""
		p.lastFailedBidKey = ""
		p.lastFailedBidFee = 0
		fee := k.targetFeeForGoing(p, going, st.LockInMempool)
		if st.LockInMempool && p.lockRaw != "" {
			_, _ = k.submitLockAndSpend(p, fee, "lock back in mempool")
			return false
		}
		raw := p.raw
		if raw == "" || fee != p.fee {
			if rebuilt, rerr := p.rebuild(fee); rerr == nil {
				raw = rebuilt
			}
		}
		if raw != "" {
			if txid, berr := k.chain.BroadcastMaxFee(raw, 0); berr != nil {
				if p.lockRaw != "" {
					_, _ = k.submitLockAndSpend(p, fee, "resend fallback after broadcast refusal")
				} else {
					log.Printf("xchain/btc: %s %s re-sent and refused: %v", p.kind, p.txid, berr)
				}
			} else {
				k.updateSpend(p, txid, raw, fee)
			}
		}
		return false
	}

	// 4) Both lock and spend were evicted from mempool after a reorg, and all
	//    lock inputs remain unspent: re-submit [lock, spend] as a package.
	if st.LockInputsUnspent {
		p.lastReplacedKey = ""
		p.lastCounterBidFee = 0
		p.lastInfeasibleKey = ""
		p.lastFailedBidKey = ""
		p.lastFailedBidFee = 0
		if p.lockRaw != "" {
			fee := k.targetFeeForGoing(p, going, true)
			_, _ = k.submitLockAndSpend(p, fee, "lock evicted after reorg")
		} else {
			log.Printf("xchain/btc: lock %s evicted with unspent inputs, but no raw lock tx was stored to re-submit package", p.fundTxid)
		}
		return false
	}

	// 5) Lock was removed and one of its funding inputs was spent by a
	//    conflicting transaction (mempool replacement or mined double-spend).
	if st.LockReplaced {
		k.notifyReplacement(p, st.ReplacingTxID, st.ReplacingConfs)
		if st.ReplacingConfs >= depth {
			log.Printf("xchain/btc: lock %s replaced by buried conflicting tx %s (%d confs); stopping watch on %s",
				p.fundTxid, st.ReplacingTxID, st.ReplacingConfs, p.kind)
			return true
		}
		if st.ReplacingConfs > 0 {
			log.Printf("xchain/btc: lock %s replaced by unburied tx %s (%d/%d confs); watching",
				p.fundTxid, st.ReplacingTxID, st.ReplacingConfs, depth)
			return false
		}
		// Mempool replacement: attempt package RBF counter-bid if lockRaw is stored.
		replTxids := st.ReplacingTxIDs
		if len(replTxids) == 0 && st.ReplacingTxID != "" {
			replTxids = []string{st.ReplacingTxID}
		}
		replKey := strings.Join(replTxids, ",")
		if p.lockRaw != "" {
			fee, feasible := k.counterBidFee(p, replTxids, going, incRelay)
			if !feasible {
				if p.lastInfeasibleKey != replKey {
					log.Printf("xchain/btc: lock %s replaced in mempool by %s; cannot beat its fee/feerate within cap (%d sats)",
						p.fundTxid, replKey, fee)
					p.lastInfeasibleKey = replKey
				}
				return false
			}
			p.lastInfeasibleKey = ""
			// If a previous bid against this exact replacement set failed due
			// to insufficient fee, step up toward maxSpendFee on retry.
			maxFee := k.maxSpendFee(p.amount)
			if p.lastFailedBidKey == replKey && p.lastFailedBidFee >= fee && fee < maxFee {
				step := uint64(math.Ceil(incRelay * float64(p.lockVSize+p.vsize)))
				if step < p.lastFailedBidFee/4 {
					step = p.lastFailedBidFee / 4
				}
				if step < 100 {
					step = 100
				}
				bumped := p.lastFailedBidFee + step
				if bumped > maxFee {
					bumped = maxFee
				}
				fee = bumped
			}
			if p.lastReplacedKey != replKey || fee > p.lastCounterBidFee {
				ok, serr := k.submitLockAndSpend(p, fee, "package RBF counter-bid against "+replKey)
				if ok {
					p.lastReplacedKey = replKey
					p.lastCounterBidFee = fee
					p.lastFailedBidKey = ""
					p.lastFailedBidFee = 0
				} else if serr != nil && isFeePolicyRejection(serr) {
					p.lastFailedBidKey = replKey
					p.lastFailedBidFee = fee
				}
			}
		} else if p.lastReplacedKey != replKey {
			log.Printf("xchain/btc: lock %s replaced in mempool by %s (no raw lock tx stored to counter-bid)", p.fundTxid, replKey)
			p.lastReplacedKey = replKey
		}
		return false
	}

	// 6) Lock still exists and its output was spent by another transaction S.
	if st.OutputSpenderTxID != "" {
		if st.OutputSpenderStatus == BTCHTLCSpendClaim && p.kind == "claim" {
			// Another claim tx (for example a prior process's claim or an RBF
			// replacement) spent the HTLC: adopt and wait for burial.
			if st.OutputSpenderTxID != p.txid {
				k.mu.Lock()
				p.txid = st.OutputSpenderTxID
				k.mu.Unlock()
			}
			return st.OutputSpenderConfs >= depth
		}
		if st.OutputSpenderConfs >= depth {
			log.Printf("xchain/btc: the HTLC %s:%d our %s %s spent is spent by buried transaction %s (%d confs)",
				p.fundTxid, p.vout, p.kind, p.txid, st.OutputSpenderTxID, st.OutputSpenderConfs)
			return true
		}
		// Unburied conflicting spend (e.g. payer refund in mempool): try to
		// outbid if in mempool and we are claiming.
		if st.OutputSpenderConfs == 0 && p.kind == "claim" && p.rebuild != nil {
			if re, in := k.inMempool(st.OutputSpenderTxID); in && re.VSize > 0 {
				rFee := uint64(math.Round(re.Fees.Descendant * 1e8))
				if base := uint64(math.Round(re.Fees.Base * 1e8)); base > rFee {
					rFee = base
				}
				incSats := uint64(math.Ceil(incRelay * float64(p.vsize)))
				fee := rFee + incSats + 2
				if min := p.fee + incSats + 1; fee < min {
					fee = min
				}
				if max := k.maxSpendFee(p.amount); fee > max {
					fee = max
				}
				if fee > rFee+incSats && (p.lastReplacedKey != st.OutputSpenderTxID || fee > p.lastCounterBidFee) {
					if raw, rerr := p.rebuild(fee); rerr == nil {
						if txid, berr := k.chain.BroadcastMaxFee(raw, 0); berr == nil {
							p.lastReplacedKey = st.OutputSpenderTxID
							p.lastCounterBidFee = fee
							log.Printf("xchain/btc: %s %s outbid conflicting mempool spend %s at %d sats", p.kind, txid, st.OutputSpenderTxID, fee)
							k.updateSpend(p, txid, raw, fee)
						}
					}
				}
			}
		}
		return false
	}

	// Lock input's parent tx is absent from UTXO set, mempool, and scanned
	// blocks without an identified confirmed conflict: keep watching for
	// depth blocks in case the parent returns, then stop cleanly so the watch
	// never leaks forever if an ancestor was double-spent.
	if st.LockParentAbsent {
		if tip, terr := k.chain.BlockCount(); terr == nil {
			if !p.parentAbsentSeen {
				p.parentAbsentSeen = true
				p.parentAbsentSinceTip = tip
			} else if tip-p.parentAbsentSinceTip >= int64(depth) {
				log.Printf("xchain/btc: lock %s funding parent absent for %d blocks; stopping watch on %s", p.fundTxid, tip-p.parentAbsentSinceTip, p.kind)
				return true
			}
		}
		log.Printf("xchain/btc: lock %s funding parent currently absent (no confirmed conflict yet); watching %s", p.fundTxid, p.kind)
		return false
	}

	// Legacy swap with neither raw lock tx nor lock inputs saved, and lock is gone.
	log.Printf("xchain/btc: the HTLC %s:%d our %s %s spent is no longer present (no raw lock tx or inputs stored to recover)", p.fundTxid, p.vout, p.kind, p.txid)
	return true
}

func isFeePolicyRejection(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "truc-violation") || strings.Contains(msg, "version=3") {
		return false
	}
	return strings.Contains(msg, "insufficient fee") ||
		strings.Contains(msg, "insufficient feerate") ||
		strings.Contains(msg, "anti-dos") ||
		strings.Contains(msg, "feerate diagram") ||
		strings.Contains(msg, "too low fee") ||
		strings.Contains(msg, "min relay fee")
}

// keepFunding: done once the funding is confirmed; else, when it and our
// children of it pay under the going rate, a new child at the going rate.
func (k *btcKeeper) keepFunding(txid, child string, going float64, why string) (bool, string) {
	e, in := k.inMempool(txid)
	if !in {
		return k.confirmed(txid), ""
	}
	pkg := e.Fees.Descendant * 1e8 / float64(e.DescendantSize)
	own := e.Fees.Base * 1e8 / float64(e.VSize)
	if math.Max(pkg, own) >= going-0.5 || k.noCPFP[txid] {
		return false, ""
	}
	// Our unspent output of the newest transaction in the chain: the child's, or
	// the funding's change.
	var utxos []struct {
		TxID      string  `json:"txid"`
		Vout      uint32  `json:"vout"`
		Amount    float64 `json:"amount"`
		Spendable bool    `json:"spendable"`
	}
	if err := k.chain.RPC().Call(&utxos, "listunspent", 0, 0); err != nil {
		return false, ""
	}
	pick := -1
	for i, u := range utxos {
		if !u.Spendable {
			continue
		}
		if child != "" && u.TxID == child {
			pick = i
			break
		}
		if u.TxID == txid && pick < 0 {
			pick = i
		}
	}
	if pick < 0 {
		k.noCPFP[txid] = true
		log.Printf("xchain/btc: funding %s pays %.1f sat/vB under the going rate %.1f and holds no change of ours to lift it by (CPFP)", txid, math.Max(pkg, own), going)
		return false, ""
	}
	var to string
	if err := k.chain.RPC().Call(&to, "getrawchangeaddress"); err != nil {
		return false, ""
	}
	var res struct {
		TxID string `json:"txid"`
	}
	opts := map[string]interface{}{
		"inputs":   []map[string]interface{}{{"txid": utxos[pick].TxID, "vout": utxos[pick].Vout}},
		"fee_rate": going,
	}
	if err := k.chain.RPC().CallNamed(&res, "sendall", map[string]interface{}{"recipients": []string{to}, "options": opts}); err != nil {
		if !strings.Contains(err.Error(), "Insufficient") {
			log.Printf("xchain/btc: CPFP of funding %s: %v", txid, err)
		}
		return false, ""
	}
	log.Printf("xchain/btc: funding %s paid %.1f sat/vB with our children; lifted to %.1f (%s) by CPFP %s", txid, math.Max(pkg, own), going, why, res.TxID)
	return false, res.TxID
}

// SettleBTCSpends drives every keeper of this process until its HTLC claims
// and refunds are buried, or until timeout: what a command that broadcast
// one runs before it exits, since no keeper outlives its process. It returns
// an error naming what is still unburied. Fundings are not waited for: a
// command that funds waits for its funding itself.
func SettleBTCSpends(timeout time.Duration, logf func(string, ...interface{})) error {
	deadline := time.Now().Add(timeout)
	for {
		keepersMu.Lock()
		ks := make([]*btcKeeper, 0, len(keepers))
		for k := range keepers {
			ks = append(ks, k)
		}
		keepersMu.Unlock()
		left := 0
		for _, k := range ks {
			if s, _ := k.pending(); s > 0 {
				k.pass()
			}
			s, _ := k.pending()
			left += s
		}
		if left == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%d Bitcoin HTLC spend(s) still unburied after %s", left, timeout)
		}
		if logf != nil {
			logf("waiting for %d Bitcoin HTLC spend(s) to bury (bumped to the going rate while they wait)", left)
		}
		time.Sleep(KeepEvery)
	}
}
