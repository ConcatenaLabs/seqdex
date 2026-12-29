package restricted

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

// The clock of a restricted swap. Every lock is a Unix time on both chains.
const (
	// TSeqAhead is how far after its lock the HTLC's refund opens.
	TSeqAhead = 4 * time.Hour
	// MinTSeqAhead is the least a seller locks with: the policy server admits
	// an HTLC whose T_seq is at least 2 h ahead; ten minutes more cover the
	// time between this check and the server's.
	MinTSeqAhead = 2*time.Hour + 10*time.Minute
	// BtcAfterSeq is the least T_btc - T_seq: the BTC refund opens a day after
	// the asset's, so the seller always has a day to claim the BTC with s.
	BtcAfterSeq = 24 * time.Hour
	// TBtcAhead is T_btc's distance from the terms.
	TBtcAhead = 30 * time.Hour
	// ClaimCutoff is how long before T_seq the buyer stops claiming: the
	// policy server co-signs no claim after T_seq - 1 h, and a buyer never
	// reveals s after it.
	ClaimCutoff = time.Hour
	// BtcClaimGuard: no claim once Bitcoin's median time is within 12 h of
	// T_btc, whatever the Sequentia clock says.
	BtcClaimGuard = 12 * time.Hour
)

// PickTSeq is the seller's T_seq at its lock: 4 h ahead, earlier when T_btc
// requires it, and never less than MinTSeqAhead ahead.
func PickTSeq(now time.Time, tBtc uint32) (uint32, error) {
	t := now.Add(TSeqAhead).Unix()
	if lim := int64(tBtc) - int64(BtcAfterSeq/time.Second); t > lim {
		t = lim
	}
	if t < now.Add(MinTSeqAhead).Unix() {
		return 0, fmt.Errorf("too late to lock: T_btc %d leaves no T_seq %s ahead and %s before it", tBtc, MinTSeqAhead, BtcAfterSeq)
	}
	return uint32(t), nil
}

// CheckLocks is what both sides check of a swap's two locks.
func CheckLocks(tSeq, tBtc uint32) error {
	if tSeq < covenant.MinTimeLock || tBtc < covenant.MinTimeLock {
		return fmt.Errorf("a lock is a height (T_seq %d, T_btc %d): a restricted swap's locks are times", tSeq, tBtc)
	}
	if int64(tBtc)-int64(tSeq) < int64(BtcAfterSeq/time.Second) {
		return fmt.Errorf("T_btc %d is less than %s after T_seq %d", tBtc, BtcAfterSeq, tSeq)
	}
	return nil
}

// ErrNoClaim is a claim the buyer must not make: it keeps s, and both refund.
var ErrNoClaim = errors.New("no claim")

// ClaimAllowed says whether the buyer may still reveal s. now is the later of
// its clock and Sequentia's median time; btcMTP is Bitcoin's median time.
func ClaimAllowed(now time.Time, btcMTP int64, tSeq, tBtc uint32) error {
	if cut := int64(tSeq) - int64(ClaimCutoff/time.Second); now.Unix() >= cut {
		return fmt.Errorf("%w: the cut-off %s has passed; the HTLC goes home at T_seq", ErrNoClaim, time.Unix(cut, 0).UTC().Format(time.RFC3339))
	}
	if btcMTP >= int64(tBtc)-int64(BtcClaimGuard/time.Second) {
		return fmt.Errorf("%w: Bitcoin's median time %d is within %s of T_btc %d", ErrNoClaim, btcMTP, BtcClaimGuard, tBtc)
	}
	return nil
}

// Party is one side of a restricted trade: its account at the asset's policy
// server, its enclave key, and the node and wallet it pays fees from.
type Party struct {
	Node      *Node
	Policy    *Policy
	AID       string
	Key       *btcec.PrivateKey // the account's enclave key
	Asset     string            // display hex
	genesisMu sync.Mutex
	genesis   *[32]byte
}

func (p *Party) gen() ([32]byte, error) {
	p.genesisMu.Lock()
	if p.genesis != nil {
		g := *p.genesis
		p.genesisMu.Unlock()
		return g, nil
	}
	p.genesisMu.Unlock()
	g, err := p.Node.Genesis()
	if err != nil {
		return g, err
	}
	p.genesisMu.Lock()
	if p.genesis == nil {
		cp := g
		p.genesis = &cp
	} else {
		g = *p.genesis
	}
	p.genesisMu.Unlock()
	return g, nil
}

// Enclave returns this party's enclave script for the asset, checked to be the
// one its own key, the asset's policy key and its clawback key build.
func (p *Party) Enclave() ([]byte, [32]byte, *[32]byte, error) {
	a, err := p.Policy.Asset(p.Asset)
	if err != nil {
		return nil, [32]byte{}, nil, err
	}
	policyX, issuerX, err := a.Keys()
	if err != nil {
		return nil, policyX, nil, err
	}
	spk, err := p.Policy.EnclaveScript(p.AID, p.Asset)
	if err != nil {
		return nil, policyX, nil, err
	}
	tree, err := covenant.EnclaveTree(XOnly(p.Key), policyX, issuerX)
	if err != nil {
		return nil, policyX, nil, err
	}
	if !bytes.Equal(tree.ScriptPubKey, spk) {
		return nil, policyX, nil, fmt.Errorf("the policy server's enclave for %s is not the one this key builds", p.AID)
	}
	return spk, policyX, issuerX, nil
}

// SwapTerms are the terms the two sides agree, from which each rebuilds the
// HTLC and the pot.
type SwapTerms struct {
	Hash      [32]byte
	SellerAID string
	BuyerAID  string
	TSeq      uint32
	Value     uint64
	PotAsset  string // display hex
	PotValue  uint64
	Payout    []byte // the seller's v1 script the pot goes home to
}

// Rebuild derives the swap from the terms and the policy server's records.
func (p *Party) Rebuild(t SwapTerms) (Swap, error) {
	var s Swap
	a, err := p.Policy.Asset(p.Asset)
	if err != nil {
		return s, err
	}
	policyX, issuerX, err := a.Keys()
	if err != nil {
		return s, err
	}
	buyerX, err := p.Policy.UserKey(t.BuyerAID)
	if err != nil {
		return s, err
	}
	sellerSPK, err := p.Policy.EnclaveScript(t.SellerAID, p.Asset)
	if err != nil {
		return s, err
	}
	enc, _ := ProgramOf(sellerSPK)
	payout, err := ProgramOf(t.Payout)
	if err != nil {
		return s, fmt.Errorf("the pot's way home: %w", err)
	}
	asset, err := ReverseHex(p.Asset)
	if err != nil {
		return s, err
	}
	pot, err := ReverseHex(t.PotAsset)
	if err != nil {
		return s, err
	}
	return Swap{Hash: t.Hash, BuyerX: buyerX, PolicyX: policyX, IssuerX: issuerX, TSeq: t.TSeq,
		SellerEnclave: enc, Asset: asset, Value: t.Value, PotAsset: pot, PotValue: t.PotValue, SellerPayout: payout}, nil
}

// Locked is a funded swap, as the seller persists it.
type Locked struct {
	Terms    SwapTerms
	Txid     string
	HTLCVout uint32
	PotVout  uint32
	// Reserve holds the wallet coins the lock set aside to pay the two refunds'
	// fees, so a refund never waits on a coin the wallet spent meanwhile.
	Reserve []Coin
	// Inputs holds all funding input outpoints of the lock transaction so
	// resume can verify whether a pre-broadcast persisted lock never landed.
	Inputs []Outpoint `json:",omitempty"`
	// FeeInputs holds the wallet fee input outpoints locked for the lock
	// transaction so resume can unlock them if the lock never landed.
	FeeInputs []Outpoint `json:",omitempty"`
}

// ReserveLockError reports that a lock transaction was broadcast on the chain
// (so the returned Locked state must still be persisted and settled), but the
// wallet failed to persistently lock the newly created refund reserve outputs.
type ReserveLockError struct {
	Err error
}

func (e *ReserveLockError) Error() string {
	return fmt.Sprintf("lock broadcast, but locking refund reserve outputs failed: %v", e.Err)
}

func (e *ReserveLockError) Unwrap() error { return e.Err }

// LockReservation holds the enclave coins and locked wallet coins reserved
// for one seller lock until it is broadcast or released.
type LockReservation struct {
	party        *Party
	enclaveSPK   []byte
	enclaveCoins []Coin
	feeCoins     []Coin
	potAsset     string
	potValue     uint64
	value        uint64
	rfaPerVb     uint64

	mu                sync.Mutex
	inUse             bool
	spent             bool
	released          bool
	cleaning          bool
	enclaveUnreserved bool
	cleaned           bool
}

func cloneCoins(cs []Coin) []Coin {
	if len(cs) == 0 {
		return nil
	}
	out := make([]Coin, len(cs))
	for i, c := range cs {
		out[i] = c
		out[i].Script = bytes.Clone(c.Script)
	}
	return out
}

// EnclaveCoins returns a deep copy of the enclave coins held by this reservation.
func (r *LockReservation) EnclaveCoins() []Coin {
	if r == nil {
		return nil
	}
	return cloneCoins(r.enclaveCoins)
}

// FeeCoins returns a deep copy of the wallet fee coins held by this reservation.
func (r *LockReservation) FeeCoins() []Coin {
	if r == nil {
		return nil
	}
	return cloneCoins(r.feeCoins)
}

// Release frees the reservation's coins. Wallet locks are unlocked unless the
// lock transaction has already been broadcast; if unlocking wallet coins fails,
// fee coins remain reserved in memory and subsequent Release calls retry the
// unlock. Release is safe to call multiple times or on a nil receiver.
func (r *LockReservation) Release() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	r.released = true
	if r.inUse || r.cleaning || r.cleaned {
		r.mu.Unlock()
		return nil
	}
	r.cleaning = true
	spent := r.spent
	enclaveDone := r.enclaveUnreserved
	feeCoins := r.feeCoins
	enclaveCoins := r.enclaveCoins
	node := r.party.Node
	r.mu.Unlock()

	return r.finishCleanup(node, spent, enclaveDone, enclaveCoins, feeCoins)
}

func (r *LockReservation) finishCleanup(node *Node, spent, enclaveDone bool, enclaveCoins, feeCoins []Coin) error {
	if !enclaveDone {
		node.unreserve(enclaveCoins)
	}
	var err error
	if !spent && len(feeCoins) > 0 {
		err = node.UnlockEach(feeCoins)
	}
	if err == nil {
		node.unreserve(feeCoins)
	}
	r.mu.Lock()
	r.enclaveUnreserved = true
	r.cleaning = false
	if err == nil {
		r.cleaned = true
	}
	r.mu.Unlock()
	return err
}

func (p *Party) validateLockRequest(value uint64, potAsset string, potValue, rfaPerVb uint64) error {
	if p == nil || p.Node == nil || p.Node.Chain == nil || p.Policy == nil || p.Key == nil || p.AID == "" || p.Asset == "" {
		return fmt.Errorf("restricted party is incomplete")
	}
	if value == 0 || potAsset == "" || potValue == 0 || rfaPerVb == 0 {
		return fmt.Errorf("lock requires value, pot asset, pot value and fee rate")
	}
	if potAsset == p.Asset {
		return fmt.Errorf("the pot asset may not be the restricted asset")
	}
	return nil
}

// selectEnclaveCoins chooses unreserved, mempool-unspent explicit enclave coins
// covering value, largest first. Caller must hold p.Node.selectMu.
func (p *Party) selectEnclaveCoins(enclaveSPK []byte, value uint64) ([]Coin, error) {
	coins, err := p.Node.EnclaveCoins(enclaveSPK, p.Asset)
	if err != nil {
		return nil, fmt.Errorf("the enclave does not read: %w", err)
	}
	var cands []Coin
	for _, c := range coins {
		if c.Value == 0 || p.Node.isReserved(c.Txid, c.Vout) {
			continue
		}
		cands = append(cands, c)
	}
	sortCoinsLargestFirst(cands)
	var pick []Coin
	var sum uint64
	for _, c := range cands {
		if sum >= value {
			break
		}
		live, err := p.Node.CoinAt(c.Txid, c.Vout)
		if err != nil {
			return nil, fmt.Errorf("check enclave coin %s:%d: %w", c.Txid, c.Vout, err)
		}
		if live == nil {
			continue
		}
		nextSum, err := addUint64(sum, c.Value)
		if err != nil {
			return nil, fmt.Errorf("enclave coin sum in %s: %w", p.Asset, err)
		}
		pick = append(pick, c)
		sum = nextSum
	}
	if sum < value {
		return nil, fmt.Errorf("the enclave holds %d of the %d this lock needs", sum, value)
	}
	return pick, nil
}

// CheckLockFunds verifies that this party's enclave and wallet currently hold
// available coins covering value plus the pot, lock fee, and both refund fee
// reserves, without locking any wallet coins.
func (p *Party) CheckLockFunds(value uint64, potAsset string, potValue, rfaPerVb uint64) error {
	if err := p.validateLockRequest(value, potAsset, potValue, rfaPerVb); err != nil {
		return err
	}
	enclaveSPK, _, _, err := p.Enclave()
	if err != nil {
		return err
	}
	_, _, feeNeed, err := p.Node.LockFeeNeed(potAsset, potValue, rfaPerVb)
	if err != nil {
		return err
	}
	p.Node.selectMu.Lock()
	defer p.Node.selectMu.Unlock()
	if _, err := p.selectEnclaveCoins(enclaveSPK, value); err != nil {
		return err
	}
	if _, err := p.Node.selectWalletCoins(potAsset, feeNeed); err != nil {
		return err
	}
	return nil
}

// ReserveLock selects and reserves the enclave coins and locked wallet coins
// that a seller lock needs, before the seller commits to swap terms. Callers
// must call Release on the returned reservation on every exit path.
func (p *Party) ReserveLock(value uint64, potAsset string, potValue, rfaPerVb uint64) (*LockReservation, error) {
	if err := p.validateLockRequest(value, potAsset, potValue, rfaPerVb); err != nil {
		return nil, err
	}
	enclaveSPK, _, _, err := p.Enclave()
	if err != nil {
		return nil, err
	}
	_, _, feeNeed, err := p.Node.LockFeeNeed(potAsset, potValue, rfaPerVb)
	if err != nil {
		return nil, err
	}
	p.Node.selectMu.Lock()
	defer p.Node.selectMu.Unlock()
	enclaveCoins, err := p.selectEnclaveCoins(enclaveSPK, value)
	if err != nil {
		return nil, err
	}
	feeCoins, err := p.Node.selectWalletCoins(potAsset, feeNeed)
	if err != nil {
		return nil, err
	}
	if err := p.Node.LockTemp(feeCoins); err != nil {
		return nil, err
	}
	p.Node.reserve(enclaveCoins, feeCoins)
	return &LockReservation{
		party:        p,
		enclaveSPK:   append([]byte(nil), enclaveSPK...),
		enclaveCoins: enclaveCoins,
		feeCoins:     feeCoins,
		potAsset:     potAsset,
		potValue:     potValue,
		value:        value,
		rfaPerVb:     rfaPerVb,
	}, nil
}

// LockReserved moves value of the asset from the seller's enclave into the HTLC,
// with the pot beside it, spending the coins held by resv.
func (p *Party) LockReserved(t SwapTerms, resv *LockReservation) (locked *Locked, retErr error) {
	return p.LockReservedWithHook(t, resv, nil)
}

// LockReservedWithHook is LockReserved with an optional beforeBroadcast hook
// invoked after the lock transaction is built, policy-cosigned, and
// wallet-signed, immediately before sendrawtransaction. If beforeBroadcast
// returns an error, the transaction is not broadcast and the error is returned.
func (p *Party) LockReservedWithHook(t SwapTerms, resv *LockReservation, beforeBroadcast func(*Locked) error) (locked *Locked, retErr error) {
	if p == nil || p.Node == nil || p.Node.Chain == nil || p.Policy == nil || p.Key == nil {
		return nil, fmt.Errorf("restricted party is incomplete")
	}
	if t.SellerAID != p.AID {
		return nil, fmt.Errorf("the lock is the seller's")
	}
	if resv == nil {
		return nil, fmt.Errorf("lock reservation is required")
	}
	if resv.party != p {
		return nil, fmt.Errorf("lock reservation belongs to another party")
	}
	if t.Value != resv.value || t.PotAsset != resv.potAsset || t.PotValue != resv.potValue {
		return nil, fmt.Errorf("swap terms do not match lock reservation")
	}

	resv.mu.Lock()
	if resv.released {
		resv.mu.Unlock()
		return nil, fmt.Errorf("lock reservation has been released")
	}
	if resv.spent {
		resv.mu.Unlock()
		return nil, fmt.Errorf("lock reservation has already been used")
	}
	if resv.inUse {
		resv.mu.Unlock()
		return nil, fmt.Errorf("lock reservation is already in use")
	}
	resv.inUse = true
	pick := cloneCoins(resv.enclaveCoins)
	feeCoins := cloneCoins(resv.feeCoins)
	rfaPerVb := resv.rfaPerVb
	enclaveSPK := bytes.Clone(resv.enclaveSPK)
	resv.mu.Unlock()

	broadcastOK := false
	keepLocked := false
	defer func() {
		var doClean, enclaveDone bool
		var cleanFee, cleanEnclave []Coin
		var node *Node
		resv.mu.Lock()
		resv.inUse = false
		if broadcastOK || keepLocked {
			resv.spent = true
		}
		if resv.released && !resv.cleaning && !resv.cleaned {
			resv.cleaning = true
			doClean = true
			enclaveDone = resv.enclaveUnreserved
			cleanFee = resv.feeCoins
			cleanEnclave = resv.enclaveCoins
			node = resv.party.Node
		}
		resv.mu.Unlock()
		if doClean {
			if cerr := resv.finishCleanup(node, broadcastOK || keepLocked, enclaveDone, cleanEnclave, cleanFee); cerr != nil {
				retErr = errors.Join(retErr, fmt.Errorf("release lock reservation: %w", cerr))
			}
		}
	}()

	// Re-price fees against the current published exchange rate before building;
	// if rates moved, use the fresh fees so long as the reserved inputs cover them.
	lockFee, refundFee, freshTotal, ferr := p.Node.LockFeeNeed(t.PotAsset, t.PotValue, rfaPerVb)
	if ferr != nil {
		return nil, ferr
	}
	var haveF uint64
	for _, c := range feeCoins {
		nextHave, aerr := addUint64(haveF, c.Value)
		if aerr != nil {
			return nil, fmt.Errorf("reserved fee coins: %w", aerr)
		}
		haveF = nextHave
	}
	if haveF < freshTotal {
		return nil, fmt.Errorf("the reserved fee coins hold %d of %s, short of current requirement %d", haveF, t.PotAsset, freshTotal)
	}

	if t.Payout == nil {
		v1, err := p.Node.NewV1Script()
		if err != nil {
			return nil, err
		}
		t.Payout = v1
	}
	s, err := p.Rebuild(t)
	if err != nil {
		return nil, err
	}
	enc, err := covenant.EnclaveTree(XOnly(p.Key), s.PolicyX, s.IssuerX)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(enc.ScriptPubKey, enclaveSPK) {
		return nil, fmt.Errorf("the policy server's enclave for %s is not the one this key builds", p.AID)
	}
	genesis, err := p.gen()
	if err != nil {
		return nil, err
	}
	change, err := p.Node.NewScript()
	if err != nil {
		return nil, err
	}
	r1, err := p.Node.NewScript()
	if err != nil {
		return nil, err
	}
	// Two reserve coins, each paying one refund's fee.
	rs := []Out{{s.PotAsset, refundFee, r1}, {s.PotAsset, refundFee, r1}}
	u, err := BuildLock(LockPlan{Swap: s, EnclaveCoins: pick, FeeCoins: feeCoins, FeeChange: change, Fee: lockFee, Reserve: rs})
	if err != nil {
		return nil, err
	}
	txid := u.Txid()
	ssig, err := SenderSig(p.Key, txid)
	if err != nil {
		return nil, err
	}
	ins := make([]int, len(pick))
	for i := range pick {
		ins[i] = i
	}
	raw, err := u.Hex()
	if err != nil {
		return nil, err
	}
	const (
		htlcVout = 0
		potVout  = 1
	)
	resp, err := p.Policy.Cosign(CosignRequest{
		Tx:        raw,
		Asset:     p.Asset,
		SenderAID: p.AID,
		Inputs:    ins,
		SenderSig: ssig,
		HTLCOutputs: []HTLCOutput{{
			Output:   htlcVout,
			BuyerAID: t.BuyerAID,
			Hash:     hex.EncodeToString(t.Hash[:]),
			TSeq:     t.TSeq,
			FeePot: &FeePotOutput{
				Output:        potVout,
				SellerProgram: hex.EncodeToString(s.SellerPayout[:]),
			},
		}},
	})
	if err != nil {
		return nil, err
	}
	tl := enc.Leaves["transfer"]
	for _, i := range ins {
		psig, h, err := u.CheckedPolicySig(resp, i, tl.Script, tl.Control, s.PolicyX, genesis)
		if err != nil {
			return nil, err
		}
		usig, err := Sign(p.Key, h)
		if err != nil {
			return nil, err
		}
		u.Tx.Inputs[i].Witness = EnclaveWitness(psig, usig, tl.Script, tl.Control)
	}
	if err := p.Node.SignWallet(u); err != nil {
		return nil, err
	}
	l := &Locked{Terms: t, Txid: txid, HTLCVout: htlcVout, PotVout: potVout}
	for _, in := range u.Tx.Inputs {
		l.Inputs = append(l.Inputs, InputOutpoint(in))
	}
	for _, fc := range feeCoins {
		l.FeeInputs = append(l.FeeInputs, Outpoint{Txid: fc.Txid, Vout: fc.Vout})
	}
	for i, o := range u.Tx.Outputs {
		if bytes.Equal(o.Script, r1) {
			c := Coin{Txid: txid, Vout: uint32(i), Asset: s.PotAsset, Value: refundFee, Script: r1}
			l.Reserve = append(l.Reserve, c)
		}
	}
	if beforeBroadcast != nil {
		if err := beforeBroadcast(l); err != nil {
			return nil, err
		}
	}
	xInputs := make([]xchain.Outpoint, 0, len(l.Inputs))
	for _, in := range l.Inputs {
		xInputs = append(xInputs, xchain.Outpoint{TxID: in.Txid, Vout: in.Vout})
	}
	// Serialize broadcast and persistent locking of the newly created refund
	// reserve outputs with coin selection (including SelectFeeCoins, which scans
	// unconfirmed wallet outputs) so a concurrent refund cannot claim them in
	// between.
	reserveErr, broadcastErr := func() (error, error) {
		p.Node.selectMu.Lock()
		defer p.Node.selectMu.Unlock()
		if _, err := p.Node.Broadcast(u); err != nil {
			// Reconcile ambiguous transport errors: if the node already holds txid in
			// mempool or a block, the lock is live on the chain.
			onChain := p.Node.InMempool(txid)
			if !onChain {
				if bh, berr := p.Node.Chain.BlockHashOfTx(txid); berr == nil && bh != "" {
					onChain = true
				}
			}
			if !onChain {
				if p.Node.Chain.IsDefiniteBroadcastRejectionWithInputs(txid, xInputs, err) {
					return nil, &xchain.DefiniteBroadcastRejectionError{TxID: txid, Err: err}
				}
				keepLocked = true
				return nil, err
			}
		}
		broadcastOK = true
		return p.Node.Lock(l.Reserve), nil
	}()
	if broadcastErr != nil {
		return nil, broadcastErr
	}
	if reserveErr != nil {
		return l, &ReserveLockError{Err: reserveErr}
	}
	return l, nil
}

// Lock moves value of the asset from the seller's enclave into the HTLC, with
// the pot beside it, as one transaction its policy server co-signs. The lock
// also sets aside two coins of the pot's asset for the refunds' fees.
func (p *Party) Lock(t SwapTerms, rfaPerVb uint64) (locked *Locked, retErr error) {
	return p.LockWithHook(t, rfaPerVb, nil)
}

// LockWithHook is Lock with an optional beforeBroadcast hook invoked after the
// lock transaction is built and signed, immediately before sendrawtransaction.
func (p *Party) LockWithHook(t SwapTerms, rfaPerVb uint64, beforeBroadcast func(*Locked) error) (locked *Locked, retErr error) {
	if p == nil {
		return nil, fmt.Errorf("restricted party is incomplete")
	}
	if t.SellerAID != p.AID {
		return nil, fmt.Errorf("the lock is the seller's")
	}
	resv, err := p.ReserveLock(t.Value, t.PotAsset, t.PotValue, rfaPerVb)
	if err != nil {
		return nil, err
	}
	defer func() {
		if rerr := resv.Release(); rerr != nil {
			var defRej *xchain.DefiniteBroadcastRejectionError
			if errors.As(retErr, &defRej) {
				// Release failed: strip DefiniteBroadcastRejectionError so callers
				// retain state to reconcile still-locked wallet coins.
				retErr = defRej.Err
			}
			retErr = errors.Join(retErr, fmt.Errorf("release lock reservation: %w", rerr))
		}
	}()
	return p.LockReservedWithHook(t, resv, beforeBroadcast)
}

const (
	// refundFallbackBaseVsize covers tx overhead, the taproot refund input,
	// the explicit home output, the explicit change output, and the fee output.
	refundFallbackBaseVsize = 350
)

func estimatedInputVsize(c Coin) uint64 {
	spk := c.Script
	switch {
	case len(spk) == 34 && spk[0] == 0x51 && spk[1] == 0x20: // P2TR
		return 60
	case len(spk) == 22 && spk[0] == 0x00 && spk[1] == 0x14: // P2WPKH
		return 70
	case len(spk) == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87: // P2SH-P2WPKH
		return 100
	case len(spk) == 25 && spk[0] == 0x76 && spk[1] == 0xa9 && spk[2] == 0x14 && spk[23] == 0x88 && spk[24] == 0xac: // P2PKH
		return 150
	default:
		return 150
	}
}

// Refund sends the HTLC and the pot home once T_seq has passed, each in its
// own transaction (a refund is input 0). Each leg pays its fee from its
// reserved coin when that coin is unspent, its asset is still accepted for
// fees by the node, and its value covers the fee; otherwise it falls back to
// explicit wallet coins of any accepted fee asset. A coin already spent
// (claimed, or refunded by someone else) is skipped.
func (p *Party) Refund(l *Locked, rfaPerVb uint64) ([]string, error) {
	s, err := p.Rebuild(l.Terms)
	if err != nil {
		return nil, err
	}
	htlc, pot, err := s.Trees()
	if err != nil {
		return nil, err
	}
	htlcLegacy, potLegacy, err := s.LegacyTrees()
	if err != nil {
		return nil, err
	}
	if now := p.Node.Now(); now.Unix() < int64(s.TSeq) {
		return nil, fmt.Errorf("the refund opens at T_seq %d (now %d)", s.TSeq, now.Unix())
	}
	type leg struct {
		vout   uint32
		cur    *covenant.TapTree
		legacy *covenant.TapTree
		asset  [32]byte
		value  uint64
		home   []byte
	}
	legs := []leg{
		{l.HTLCVout, htlc, htlcLegacy, s.Asset, s.Value, append([]byte{0x51, 0x20}, s.SellerEnclave[:]...)},
		{l.PotVout, pot, potLegacy, s.PotAsset, s.PotValue, append([]byte{0x51, 0x20}, s.SellerPayout[:]...)},
	}
	excludeAssets := map[string]bool{strings.ToLower(p.Asset): true}
	skipOutpoints := map[string]bool{
		outpointKey(l.Txid, l.HTLCVout): true,
		outpointKey(l.Txid, l.PotVout):  true,
	}
	var rates map[string]uint64
	var txids []string
	var prevChange *Coin
	var legErrs []error
	for i, lg := range legs {
		c, err := p.Node.CoinAt(l.Txid, lg.vout)
		if err != nil {
			legErrs = append(legErrs, err)
			continue
		}
		if c == nil {
			// Do not unlock l.Reserve[i] here: CoinAt is mempool-aware, so a
			// refund still unconfirmed or shallowly buried makes c == nil while
			// a reorg or eviction could still require rebroadcasting it. Unused
			// reserve coins are unlocked once the swap is settled or buried.
			continue
		}
		if len(c.Script) == 0 {
			legErrs = append(legErrs, fmt.Errorf("%s:%d has empty scriptPubKey", l.Txid, lg.vout))
			continue
		}
		var leaf covenant.TapLeaf
		switch {
		case bytes.Equal(c.Script, lg.cur.ScriptPubKey):
			leaf = lg.cur.Leaves["refund"]
		case bytes.Equal(c.Script, lg.legacy.ScriptPubKey):
			leaf = lg.legacy.Leaves["refund"]
		default:
			legErrs = append(legErrs, fmt.Errorf("%s:%d does not match the swap's scriptPubKey", l.Txid, lg.vout))
			continue
		}
		if c.Asset != lg.asset || c.Value != lg.value {
			legErrs = append(legErrs, fmt.Errorf("%s:%d asset/value does not match the swap's terms", l.Txid, lg.vout))
			continue
		}
		if rates == nil {
			rates, err = p.Node.FeeRates()
			if err != nil {
				legErrs = append(legErrs, err)
				continue
			}
		}
		var reserve *Coin
		if i < len(l.Reserve) {
			rc := l.Reserve[i]
			reserve = &rc
		}
		txid, chg, err := p.refundLeg(*c, lg.home, leaf, s.TSeq, reserve, prevChange, rates, excludeAssets, skipOutpoints, rfaPerVb)
		if err != nil {
			legErrs = append(legErrs, err)
			continue
		}
		prevChange = chg
		txids = append(txids, txid)
	}
	return txids, errors.Join(legErrs...)
}

func (p *Party) refundLeg(coin Coin, home []byte, leaf covenant.TapLeaf, tSeq uint32, reserve, prevChange *Coin, rates map[string]uint64, excludeAssets, skipOutpoints map[string]bool, rfaPerVb uint64) (txid string, changeCoin *Coin, err error) {
	var usableReserve *Coin
	var reserveSignErr error
	if reserve != nil && reserve.Txid != "" && !skipOutpoints[outpointKey(reserve.Txid, reserve.Vout)] && !p.Node.isReserved(reserve.Txid, reserve.Vout) {
		resAsset := strings.ToLower(Display(reserve.Asset))
		if rate := rates[resAsset]; rate > 0 && !excludeAssets[resAsset] {
			unspent, cerr := p.Node.CoinAt(reserve.Txid, reserve.Vout)
			if cerr != nil {
				return "", nil, cerr
			}
			if unspent != nil && unspent.Asset == reserve.Asset && unspent.Value == reserve.Value {
				u, berr := BuildRefund(RefundPlan{Coin: coin, Home: home, Leaf: leaf, FeeCoin: *unspent, TSeq: tSeq})
				if berr != nil {
					return "", nil, berr
				}
				if serr := p.Node.SignRefundWallet(u); serr != nil {
					// Reserve coin may belong to another wallet (keyless refund)
					// or be watch-only; exclude it and try accepted wallet coins.
					reserveSignErr = serr
					nextSkip := make(map[string]bool, len(skipOutpoints)+1)
					for k, v := range skipOutpoints {
						nextSkip[k] = v
					}
					nextSkip[outpointKey(unspent.Txid, unspent.Vout)] = true
					skipOutpoints = nextSkip
				} else {
					canSolo := rfaPerVb == 0
					if !canSolo {
						actualVsize := uint64(u.Tx.VirtualSize())
						if minFee, ferr := feeAtomsForRate(rate, actualVsize, rfaPerVb); ferr == nil && unspent.Value >= minFee {
							canSolo = true
						}
					}
					if canSolo {
						p.Node.selectMu.Lock()
						reserved := p.Node.isReserved(unspent.Txid, unspent.Vout)
						if !reserved {
							txid, err = p.Node.Broadcast(u)
						}
						p.Node.selectMu.Unlock()
						if !reserved {
							return txid, nil, err
						}
					} else {
						usableReserve = unspent
					}
				}
			}
		}
	}
	fb, err := p.Node.SelectFeeCoins(rates, excludeAssets, skipOutpoints, usableReserve, prevChange, rfaPerVb, refundFallbackBaseVsize, estimatedInputVsize)
	if err != nil {
		if reserveSignErr != nil {
			return "", nil, fmt.Errorf("%w (reserve signing failed: %v)", err, reserveSignErr)
		}
		return "", nil, err
	}
	broadcastOK := false
	defer func() {
		if !broadcastOK && len(fb.LockedCoins) > 0 {
			if uerr := p.Node.Unlock(fb.LockedCoins); uerr != nil {
				err = fmt.Errorf("%w (unlock fallback coins failed: %v)", err, uerr)
			}
		}
		p.Node.unreserve(fb.Coins)
	}()
	var haveF uint64
	for _, fc := range fb.Coins {
		haveF += fc.Value
	}
	fee := fb.Fee
	var changeSPK []byte
	var changeVal uint64
	buildAndSign := func(targetFee uint64) (*Unsigned, uint64, uint64, error) {
		f := targetFee
		var ch uint64
		var spk []byte
		if rem := haveF - f; rem > 0 {
			if rem < fb.Dust {
				f = haveF
			} else {
				if changeSPK == nil {
					s, serr := p.Node.NewScript()
					if serr != nil {
						return nil, 0, 0, serr
					}
					changeSPK = s
				}
				spk = changeSPK
				ch = rem
			}
		}
		u, berr := BuildRefund(RefundPlan{
			Coin:      coin,
			Home:      home,
			Leaf:      leaf,
			FeeCoins:  fb.Coins,
			Fee:       f,
			FeeChange: spk,
			TSeq:      tSeq,
		})
		if berr != nil {
			return nil, 0, 0, berr
		}
		if serr := p.Node.SignRefundWallet(u); serr != nil {
			return nil, 0, 0, serr
		}
		return u, f, ch, nil
	}
	u, fee, changeVal, err := buildAndSign(fee)
	if err != nil {
		return "", nil, err
	}
	if actualVsize := uint64(u.Tx.VirtualSize()); actualVsize > 0 {
		minActualFee, ferr := feeAtomsForRate(rates[fb.Asset], actualVsize, rfaPerVb)
		if ferr != nil {
			return "", nil, ferr
		}
		if fee < minActualFee {
			if haveF < minActualFee {
				return "", nil, fmt.Errorf("signed refund vsize %d requires fee %d of %s, built with %d (inputs hold %d)", actualVsize, minActualFee, fb.Asset, fee, haveF)
			}
			// Re-size fee from surplus change when a wallet input's signed
			// script/witness exceeded the initial estimate.
			u, fee, changeVal, err = buildAndSign(minActualFee)
			if err != nil {
				return "", nil, err
			}
			if v2 := uint64(u.Tx.VirtualSize()); v2 > 0 {
				minActualFee2, ferr := feeAtomsForRate(rates[fb.Asset], v2, rfaPerVb)
				if ferr != nil {
					return "", nil, ferr
				}
				if fee < minActualFee2 {
					return "", nil, fmt.Errorf("signed refund vsize %d requires fee %d of %s, built with %d", v2, minActualFee2, fb.Asset, fee)
				}
			}
		}
	}
	txid, err = p.Node.Broadcast(u)
	if err != nil {
		return "", nil, err
	}
	broadcastOK = true
	if reserve != nil && reserve.Txid != "" && !fb.UsedExtra {
		_ = p.Node.UnlockUnreserved([]Coin{*reserve})
	}
	if changeVal > 0 {
		changeCoin = &Coin{
			Txid:   txid,
			Vout:   1,
			Asset:  fb.Coins[0].Asset,
			Value:  changeVal,
			Script: changeSPK,
		}
	}
	return txid, changeCoin, nil
}

// RefundDepth is how deep both spends of a lock must be buried before the
// seller writes the swap ended: until then a claim co-signed before the
// cut-off and held back can still be mined in place of a refund, and its
// secret claims the bitcoin.
const RefundDepth = 6

// ErrClaimDetected is wrapped by ClaimDetectedError when a spend of a lock
// carries the swap's preimage.
var ErrClaimDetected = errors.New("lock coin spent with swap secret")

// ClaimDetectedError reports that a spend of a lock coin revealed the swap's
// preimage, so the lock did not go home and the seller must claim the BTC.
type ClaimDetectedError struct {
	Secret []byte
	Txid   string
}

func (e *ClaimDetectedError) Error() string {
	return fmt.Sprintf("%s (%s)", ErrClaimDetected, e.Txid)
}

func (e *ClaimDetectedError) Unwrap() error { return ErrClaimDetected }

// LockHome reports whether both coins of the lock (HTLC and pot) are spent by
// non-claim spends in active-chain blocks buried at least depth deep (and
// PoS-final when the node publishes PoS finality header fields).
//
// If either coin's spender carries a preimage hashing to l.Terms.Hash,
// LockHome refuses to report home and returns a *ClaimDetectedError carrying
// the secret so the caller can immediately claim the BTC. If either coin's
// spender cannot be determined (RPC error or unknown spender), LockHome
// returns (false, err).
func (p *Party) LockHome(l *Locked, depth int64) (bool, error) {
	return p.LockHomeSince(l, depth, "")
}

// LockHomeSince is LockHome with an optional starting block hash hint for the
// lock transaction when neither -txindex nor wallet records resolve it.
func (p *Party) LockHomeSince(l *Locked, depth int64, fromBlockHash string) (bool, error) {
	if p == nil || p.Node == nil || p.Node.Chain == nil || l == nil {
		return false, fmt.Errorf("lock home check requires party, node and lock")
	}
	if depth < 1 {
		depth = 1
	}
	spends := make([]*xchain.SpendInfo, 0, 2)
	var firstErr error
	allSpent := true
	for _, v := range []uint32{l.HTLCVout, l.PotVout} {
		info, w, err := p.Node.SpendWitnessInfoSince(l.Txid, v, fromBlockHash)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			allSpent = false
			continue
		}
		if info == nil || info.TxID == "" {
			allSpent = false
			continue
		}
		if len(w) == 0 {
			if firstErr == nil {
				firstErr = fmt.Errorf("spend %s of %s:%d has empty witness", info.TxID, l.Txid, v)
			}
			allSpent = false
			continue
		}
		if s, ok := covenant.PotSecret(w, l.Terms.Hash); ok {
			return false, &ClaimDetectedError{Secret: s, Txid: info.TxID}
		}
		spends = append(spends, info)
	}
	if firstErr != nil {
		return false, firstErr
	}
	if !allSpent || len(spends) != 2 {
		return false, nil
	}
	tipBefore, err := p.Node.Chain.BestBlockHash()
	if err != nil {
		return false, fmt.Errorf("reading chain tip before burial check: %w", err)
	}
	for _, info := range spends {
		if info.BlockHash == "" {
			return false, nil
		}
		buried, err := p.Node.BlockBuried(info.BlockHash, depth)
		if err != nil || !buried {
			return false, err
		}
	}
	tipAfter, err := p.Node.Chain.BestBlockHash()
	if err != nil {
		return false, fmt.Errorf("reading chain tip after burial check: %w", err)
	}
	if tipBefore != tipAfter {
		return false, nil
	}
	return true, nil
}

// ErrWentHome is a swap whose HTLC went home without the secret: refunded
// (or clawed) after T_seq, never claimed.
var ErrWentHome = errors.New("the HTLC went home without the secret")

// WatchSecret reads s from whatever spent the HTLC or the pot: the buyer may
// claim the HTLC alone and leave the pot, so the HTLC's own spend is read
// first. It returns nil while neither spend carries s, and ErrWentHome once
// the HTLC was spent without it.
func (p *Party) WatchSecret(l *Locked) (secret []byte, claimTxid string, err error) {
	return p.WatchSecretSince(l, "")
}

// WatchSecretSince is WatchSecret with an optional starting block hash hint
// for the lock transaction.
func (p *Party) WatchSecretSince(l *Locked, fromBlockHash string) (secret []byte, claimTxid string, err error) {
	htlcSpender, w, htlcErr := p.Node.SpendWitnessSince(l.Txid, l.HTLCVout, fromBlockHash)
	if htlcErr == nil && htlcSpender != "" {
		if s, ok := covenant.PotSecret(w, l.Terms.Hash); ok {
			return s, htlcSpender, nil
		}
	}
	potSpender, pw, potErr := p.Node.SpendWitnessSince(l.Txid, l.PotVout, fromBlockHash)
	if potErr == nil && potSpender != "" {
		if s, ok := covenant.PotSecret(pw, l.Terms.Hash); ok {
			return s, potSpender, nil
		}
	}
	if htlcErr != nil {
		return nil, "", htlcErr
	}
	if potErr != nil {
		return nil, "", potErr
	}
	if htlcSpender != "" {
		return nil, htlcSpender, fmt.Errorf("%w (%s)", ErrWentHome, htlcSpender)
	}
	return nil, "", nil
}

// BuildSignedClaim builds, co-signs with the policy server, and finishes the
// buyer's claim transaction without broadcasting it yet, returning its txid
// and signed raw hex so the caller can persist the signed claim for
// post-cut-off rebroadcast before exposing s on the network.
func (p *Party) BuildSignedClaim(t SwapTerms, htlcAt, potAt Outpoint, secret []byte, rfaPerVb uint64) (txid, rawHex string, err error) {
	if t.BuyerAID != p.AID {
		return "", "", fmt.Errorf("the claim is the buyer's")
	}
	s, err := p.Rebuild(t)
	if err != nil {
		return "", "", err
	}
	hc, err := p.Node.CoinAt(htlcAt.Txid, htlcAt.Vout)
	if err != nil || hc == nil {
		return "", "", fmt.Errorf("the HTLC %s:%d is not unspent: %v", htlcAt.Txid, htlcAt.Vout, err)
	}
	pc, err := p.Node.CoinAt(potAt.Txid, potAt.Vout)
	if err != nil || pc == nil {
		return "", "", fmt.Errorf("the pot %s:%d is not unspent: %v", potAt.Txid, potAt.Vout, err)
	}
	htlc, err := s.TreeForHTLC(hc.Script)
	if err != nil {
		return "", "", fmt.Errorf("%s:%d is not the HTLC the terms build: %w", htlcAt.Txid, htlcAt.Vout, err)
	}
	if hc.Asset != s.Asset || hc.Value != s.Value {
		return "", "", fmt.Errorf("%s:%d is not the HTLC the terms build", htlcAt.Txid, htlcAt.Vout)
	}
	if _, err := s.TreeForPot(pc.Script); err != nil {
		return "", "", fmt.Errorf("%s:%d is not the pot the terms build: %w", potAt.Txid, potAt.Vout, err)
	}
	if pc.Asset != s.PotAsset || pc.Value != s.PotValue {
		return "", "", fmt.Errorf("%s:%d is not the pot the terms build", potAt.Txid, potAt.Vout)
	}
	enclaveSPK, _, _, err := p.Enclave()
	if err != nil {
		return "", "", err
	}
	change, err := p.Node.NewScript()
	if err != nil {
		return "", "", err
	}
	fee, err := p.Node.FeeAtoms(t.PotAsset, 500, rfaPerVb)
	if err != nil {
		return "", "", err
	}
	u, err := BuildClaim(ClaimPlan{Swap: s, HTLC: *hc, Pot: *pc, BuyerEnclave: enclaveSPK, PotChange: change, Fee: fee})
	if err != nil {
		return "", "", err
	}
	genesis, err := p.gen()
	if err != nil {
		return "", "", err
	}
	raw, _ := u.Hex()
	resp, err := p.Policy.Cosign(CosignRequest{Tx: raw, Asset: p.Asset, SenderAID: t.SellerAID, HTLCInputs: []HTLCInput{{Input: 0}}})
	if err != nil {
		return "", "", err
	}
	cl := htlc.Leaves["claim"]
	psig, _, err := u.CheckedPolicySig(resp, 0, cl.Script, cl.Control, s.PolicyX, genesis)
	if err != nil {
		return "", "", err
	}
	if err := FinishClaim(u, s, secret, psig, p.Key, genesis); err != nil {
		return "", "", err
	}
	signedHex, err := u.Hex()
	if err != nil {
		return "", "", err
	}
	return u.Txid(), signedHex, nil
}

// Claim takes the HTLC and the pot with s: the policy server co-signs the
// HTLC's input, judged by every rule with the seller as sender; the buyer
// signs both and adds s. The pot pays the fee.
func (p *Party) Claim(t SwapTerms, htlcAt, potAt Outpoint, secret []byte, rfaPerVb uint64) (string, error) {
	_, signedHex, err := p.BuildSignedClaim(t, htlcAt, potAt, secret, rfaPerVb)
	if err != nil {
		return "", err
	}
	return p.Node.Chain.Broadcast(signedHex)
}

// Outpoint names a coin.
type Outpoint struct {
	Txid string
	Vout uint32
}
