package client

// xdriver_paylock.go: an asset traded for on-chain bitcoin with the payment lock
// (pkg/paylock) over the courier. It replaces the hash-locked legs of xdriver.go and
// xdriver_reverse.go where both sides support it; there is no secret, and Bitcoin
// carries an ordinary payment.
//
//	taker -> terms_request{pay_lock: the taker's keys}
//	maker -> pay_lock_terms{terms}        a maker without it answers its hash-lock terms
//
//	the taker buys                        the taker sells
//	taker -> pay_lock_accept{coins}      the bitcoin it sets aside for this lock, if asked
//	maker -> pay_lock_locked{lock}        taker -> pay_lock_locked{lock}
//	taker  : checks the lock, pays        maker  : checks the lock, pays
//	taker -> pay_lock_claims{claims}      maker -> pay_lock_claims{claims}
//
// The seller always locks first, and pays nothing but the lock's fee if the buyer walks
// away: its refund opens 60 Sequentia blocks after the first one anchored at the
// deadline. After pay_lock_locked no message is needed for either side to be safe: the
// seller watches its own Bitcoin wallet, and the buyer's completion service holds its
// claims.
//
// Nothing the peer sends is trusted. Each side compares the terms with the SIGNED offer,
// and the buyer's checks rebuild the lock's script from them.

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/paylock"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

const (
	XcPayLockTerms  XcMsgType = "pay_lock_terms"
	XcPayLockAccept XcMsgType = "pay_lock_accept"
	XcPayLockLocked XcMsgType = "pay_lock_locked"
	XcPayLockClaims XcMsgType = "pay_lock_claims"
)

// XcPayLock is what the payment-lock messages carry.
type XcPayLock struct {
	Buyer      string         `json:"buyer,omitempty"`       // terms_request: a buying taker's x-only key
	Seller     string         `json:"seller,omitempty"`      // terms_request: a selling taker's x-only key
	ReceiveKey string         `json:"receive_key,omitempty"` // and its fresh Bitcoin receiving key
	Terms      *paylock.Terms `json:"terms,omitempty"`       // pay_lock_terms
	Txid       string         `json:"txid,omitempty"`        // pay_lock_locked
	Vout       uint32         `json:"vout,omitempty"`        // pay_lock_locked
	Claims     []string       `json:"claims,omitempty"`      // pay_lock_claims: anyone may complete them
	Notice     bool           `json:"notice,omitempty"`      // pay_lock_terms: the maker asks what bitcoin will pay
	Coins      []paylock.Coin `json:"coins,omitempty"`       // pay_lock_accept: that bitcoin, set aside and signed for
}

// ErrPayLockUnsupported says the maker answered with its hash-lock terms, or refused the
// request for want of the hash lock's keys. Nothing is committed: lift again without it.
var ErrPayLockUnsupported = errors.New("the maker does not support the payment lock")

// PayLockOps is what a driver needs of a wallet. *paylock.Wallet implements it.
type PayLockOps interface {
	NewTerms(asset string, atoms, sats uint64, buyer, seller, receiveKey string) (*paylock.Terms, error)
	ImportReceiveKey(k *xchain.Key) error
	SignLock(t *paylock.Terms) (*paylock.Lock, error)
	SendLock(l *paylock.Lock) error
	ReleaseLock(l *paylock.Lock)
	PaymentTo(t *paylock.Terms) (*paylock.Paid, error)
	Collect(p *paylock.Paid) (string, error)
	Refund(t *paylock.Terms, l *paylock.Lock, seller *xchain.Key) (string, error)
	LockSpent(l *paylock.Lock) (string, error)
	CheckLock(t *paylock.Terms, l *paylock.Lock) ([]string, error)
	SignClaims(t *paylock.Terms, l *paylock.Lock, buyer *xchain.Key) (*paylock.Claims, error)
	SetAside(t *paylock.Terms, maker string) ([]paylock.Coin, error)
	ReleaseCoins(coins []paylock.Coin)
	SignPayment(t *paylock.Terms, aside []paylock.Coin) (*paylock.Payment, error)
	ReleasePayment(p *paylock.Payment)
	HandOver(t *paylock.Terms, l *paylock.Lock, c *paylock.Claims, p *paylock.Payment) (string, error)
	SendPayment(p *paylock.Payment) error
	PaymentKnown(p *paylock.Payment) (bool, error)
	JobState(id string) (*paylock.Job, error)
}

// Where a payment-lock swap stands. Each is written before the step it names.
const (
	PayLockAgreed    = "agreed"    // keys and terms, nothing committed
	PayLockLocking   = "locking"   // seller: the lock is signed and about to be sent
	PayLockPaying    = "paying"    // buyer: about to hand the payment over
	PayLockPaid      = "paid"      // the payment is confirmed (seller) or handed over (buyer)
	PayLockDone      = "done"      // buyer: the claim is final; seller: the payment is buried
	PayLockRefunded  = "refunded"  // seller: the asset is home
	PayLockCancelled = "cancelled" // buyer: the payment was taken back, or never sent
	PayLockLost      = "lost"      // buyer: the payment confirmed after the deadline
)

// PayLockState is one swap's whole record: with it alone a restarted process finishes
// the swap (ResumePayLock). It holds secret keys.
type PayLockState struct {
	Role       string           `json:"role"` // "seller" or "buyer"
	Status     string           `json:"status"`
	Key        string           `json:"key"`                   // the seller's refund key, or the buyer's claim key
	ReceiveKey string           `json:"receive_key,omitempty"` // the seller's Bitcoin key
	Terms      *paylock.Terms   `json:"terms,omitempty"`
	Lock       *paylock.Lock    `json:"lock,omitempty"`
	Coins      []paylock.Coin   `json:"coins,omitempty"` // buyer: the bitcoin set aside for the payment
	Claims     *paylock.Claims  `json:"claims,omitempty"`
	Payment    *paylock.Payment `json:"payment,omitempty"`
	Job        string           `json:"job,omitempty"`
	PaidBy     string           `json:"paid_by,omitempty"`     // seller: the confirmed payment
	Collected  bool             `json:"collected,omitempty"`   // seller: the payment is at an ordinary address of its wallet
	ClaimTxid  string           `json:"claim_txid,omitempty"`  // the mined claim
	RefundTxid string           `json:"refund_txid,omitempty"` // seller
	Reported   bool             `json:"reported,omitempty"`    // maker: the relay was told of the trade
}

// Finished says nothing is left to do.
func (s *PayLockState) Finished() bool {
	switch s.Status {
	case PayLockDone, PayLockRefunded, PayLockCancelled, PayLockLost:
		return true
	}
	return false
}

func (s *PayLockState) key() (*xchain.Key, error) {
	b, err := hex.DecodeString(s.Key)
	if err != nil || len(b) != 32 {
		return nil, errors.New("the record holds no key")
	}
	return xchain.KeyFromBytes(b), nil
}

// PayLockParams configures one side of one swap. Amounts are THIS lift's, already cut to
// the slice taken.
type PayLockParams struct {
	Ops     PayLockOps
	Crypter *Crypter
	Ctx     context.Context
	Asset   string
	Atoms   uint64
	Sats    uint64
	BtcTip  func() (int64, error)
	// MaxDeadline is how many Bitcoin blocks above the tip a peer's deadline may be
	// (default 24): it bounds how long an unpaid lock holds the seller's asset.
	MaxDeadline uint32
	// PayableWait bounds how long a buyer waits for a lock to pass its checks (default 45m).
	PayableWait time.Duration
	// PaidConfs is how deep the payment is when a seller stops watching (default 6).
	PaidConfs int64
	Poll      time.Duration // default 10s
	Timing    XcTiming
	Log       func(format string, args ...interface{})
	// MakerKey is the key the offer is signed with, hex: a buying taker's notice names it.
	MakerKey string
	// CheckBuyer decides, before a maker that sells locks, whether it does for a buyer who sets
	// these coins aside. Nil asks the buyer for none.
	CheckBuyer func(t *paylock.Terms, coins []paylock.Coin) (*paylock.Refusal, error)
	// AcceptWait bounds how long a maker keeps a slice for a buyer that has its terms and is
	// deciding (default 3m). Nothing is locked meanwhile.
	AcceptWait time.Duration
	// OnCommitted is called once this side needs nothing more from the peer: from there the
	// chains, the record and the completion service finish the swap.
	OnCommitted func()
	// OnUpdate must make the record durable before it returns; an error stops the swap
	// before the step it precedes.
	OnUpdate func(*PayLockState) error
}

func (p *PayLockParams) defaults() error {
	p.Timing.setDefaults()
	if p.Ops == nil || p.BtcTip == nil || p.OnUpdate == nil {
		return errors.New("payment lock: incomplete params")
	}
	if p.Ctx == nil {
		p.Ctx = context.Background()
	}
	if p.MaxDeadline == 0 {
		p.MaxDeadline = 24
	}
	if p.PayableWait == 0 {
		p.PayableWait = 45 * time.Minute
	}
	if p.AcceptWait == 0 {
		p.AcceptWait = 3 * time.Minute
	}
	if p.OnCommitted == nil {
		p.OnCommitted = func() {}
	}
	if p.PaidConfs == 0 {
		p.PaidConfs = 6
	}
	if p.Poll == 0 {
		p.Poll = 10 * time.Second
	}
	if p.Log == nil {
		p.Log = func(string, ...interface{}) {}
	}
	return nil
}

func (p *PayLockParams) save(s *PayLockState, status string) error {
	s.Status = status
	if err := p.OnUpdate(s); err != nil {
		return fmt.Errorf("the swap's record was not written, so it stops here: %w", err)
	}
	return nil
}

func (p *PayLockParams) sleep() error {
	select {
	case <-p.Ctx.Done():
		return p.Ctx.Err()
	case <-time.After(p.Poll):
		return nil
	}
}

func newPayLockState(role string) (s *PayLockState, xonly, receive string, err error) {
	k, err := xchain.NewKey()
	if err != nil {
		return nil, "", "", err
	}
	s = &PayLockState{Role: role, Key: hex.EncodeToString(k.Bytes())}
	xonly, _ = paylock.PublicKeys(k)
	if role == "seller" {
		r, err := xchain.NewKey()
		if err != nil {
			return nil, "", "", err
		}
		s.ReceiveKey = hex.EncodeToString(r.Bytes())
		_, receive = paylock.PublicKeys(r)
	}
	return s, xonly, receive, nil
}

// checkPayLockTerms compares the maker's terms with the lift and with this side's own
// keys. The script itself is rebuilt from the terms by whoever uses them.
func (p *PayLockParams) checkPayLockTerms(t *paylock.Terms, buyer, seller, receive string) error {
	tip, err := p.BtcTip()
	if err != nil {
		return err
	}
	switch {
	case t == nil:
		return errors.New("no terms")
	case !strings.EqualFold(t.Asset, p.Asset) || t.Atoms != p.Atoms || t.PriceSat != p.Sats:
		return fmt.Errorf("terms of %d atoms of %s for %d sats, not the %d atoms of %s for %d sats of the offer",
			t.Atoms, t.Asset, t.PriceSat, p.Atoms, p.Asset, p.Sats)
	case buyer != "" && t.Buyer != buyer, seller != "" && t.Seller != seller, receive != "" && t.ReceiveKey != receive:
		return errors.New("the terms do not name this side's keys")
	case t.Buyer == t.Seller:
		return errors.New("the terms name one key for both sides")
	case t.RefundAt != t.Deadline:
		return errors.New("the refund must open at the deadline")
	case int64(t.Floor) >= tip:
		return fmt.Errorf("the floor %d is not below Bitcoin's tip %d", t.Floor, tip)
	case int64(t.Deadline) <= tip+3:
		return fmt.Errorf("the deadline %d leaves no time to pay from Bitcoin's tip %d", t.Deadline, tip)
	case int64(t.Deadline) > tip+int64(p.MaxDeadline):
		return fmt.Errorf("the deadline %d is more than %d blocks above Bitcoin's tip %d", t.Deadline, p.MaxDeadline, tip)
	}
	return nil
}

// recvPayLock waits for one payment-lock message. A hash-lock answer to a taker's request
// means the maker does not speak it.
func recvPayLock(recv XcRecv, c *Crypter, want XcMsgType, wait time.Duration) (*XcPayLock, error) {
	deadline := time.Now().Add(wait)
	for {
		remain := time.Until(deadline)
		if remain <= 0 {
			return nil, fmt.Errorf("%w: %q", errXcRecvWindowElapsed, want)
		}
		sealed, err := recv(remain)
		if err != nil {
			return nil, fmt.Errorf("courier recv while waiting for %q: %w", want, err)
		}
		m, err := OpenXcMsg(sealed, c)
		if err != nil {
			continue
		}
		switch {
		case m.Type == want && m.PayLock != nil:
			return m.PayLock, nil
		case m.Type == XcFail:
			// A reverse maker of the hash lock refuses a request without its keys.
			if want == XcPayLockTerms && m.Code == "bad_pubkey" {
				return nil, ErrPayLockUnsupported
			}
			return nil, fmt.Errorf("%w: %s: %s", ErrXcPeerFailed, m.Code, m.Message)
		case want == XcPayLockTerms && (m.Type == XcTerms || m.Type == XcBtcLegLocked):
			return nil, ErrPayLockUnsupported
		}
	}
}

func sendPayLock(p *PayLockParams, send XcSend, t XcMsgType, pl *XcPayLock) error {
	m := &XcMsg{Type: t, PayLock: pl}
	if t == XcTermsRequest {
		// The price this taker computed from the offer it read, which may have been signed
		// again since at what other takers left of it.
		m.SeqAmount, m.BtcAmount = p.Atoms, p.Sats
	}
	return sendXc(m, p.Crypter, send)
}

// ReadTermsRequest reads a lift's first message, so a maker serves it with the payment
// lock when it asks for one and hands it to the hash-lock driver otherwise (Replay).
func ReadTermsRequest(c *Crypter, in <-chan []byte, wait time.Duration) (sealed []byte, req *XcMsg, err error) {
	deadline := time.After(wait)
	for {
		select {
		case b, ok := <-in:
			if !ok {
				return nil, nil, errors.New("session closed")
			}
			m, err := OpenXcMsg(b, c)
			if err != nil {
				continue
			}
			if m.Type == XcTermsRequest {
				return b, m, nil
			}
		case <-deadline:
			return nil, nil, errors.New("courier timeout")
		}
	}
}

// Replay gives a driver an inbox that starts with a message already read.
func Replay(first []byte, in <-chan []byte) <-chan []byte {
	out := make(chan []byte, 8)
	out <- first
	go func() {
		defer close(out)
		for b := range in {
			out <- b
		}
	}()
	return out
}

func inbox(in <-chan []byte) XcRecv {
	return func(timeout time.Duration) ([]byte, error) {
		select {
		case b, ok := <-in:
			if !ok {
				return nil, errors.New("session closed")
			}
			return b, nil
		case <-time.After(timeout):
			return nil, errors.New("courier timeout")
		}
	}
}

// ------------------------------------------------------------------ the four sides

// RunPayLockMakerSell serves a buying taker: the maker locks the asset. paylock.ErrUnavailable
// comes back before any message is sent, so the caller can still serve the hash lock.
func RunPayLockMakerSell(p PayLockParams, req *XcMsg, in <-chan []byte, send XcSend) (*PayLockState, error) {
	if err := p.defaults(); err != nil {
		return nil, err
	}
	s, seller, receive, err := newPayLockState("seller")
	if err != nil {
		return nil, err
	}
	if s.Terms, err = p.Ops.NewTerms(p.Asset, p.Atoms, p.Sats, req.PayLock.Buyer, seller, receive); err != nil {
		return nil, err
	}
	if err := p.save(s, PayLockAgreed); err != nil {
		return s, err
	}
	if err := sendPayLock(&p, send, XcPayLockTerms, &XcPayLock{Terms: s.Terms, Notice: p.CheckBuyer != nil}); err != nil {
		return s, err
	}
	pl, err := recvPayLock(inbox(in), p.Crypter, XcPayLockAccept, p.AcceptWait)
	if err != nil {
		sendXcFail(p.Crypter, send, "expired", "the terms were not accepted in time")
		return s, err
	}
	if p.CheckBuyer != nil {
		no, err := p.CheckBuyer(s.Terms, pl.Coins)
		if err != nil {
			sendXcFail(p.Crypter, send, "failed", "this maker cannot check the bitcoin now")
			return s, err
		}
		if no != nil {
			sendXcFail(p.Crypter, send, no.Code, no.Why)
			return s, no
		}
	}
	return s, p.sell(s, send)
}

// RunPayLockTakerSell sells the asset to a maker that buys it: the taker locks.
func RunPayLockTakerSell(p PayLockParams, send XcSend, recv XcRecv) (*PayLockState, error) {
	if err := p.defaults(); err != nil {
		return nil, err
	}
	s, seller, receive, err := newPayLockState("seller")
	if err != nil {
		return nil, err
	}
	if err := sendPayLock(&p, send, XcTermsRequest, &XcPayLock{Seller: seller, ReceiveKey: receive}); err != nil {
		return nil, err
	}
	pl, err := recvPayLock(recv, p.Crypter, XcPayLockTerms, p.Timing.TermsWait)
	if err != nil {
		return nil, err
	}
	if err := p.checkPayLockTerms(pl.Terms, "", seller, receive); err != nil {
		sendXcFail(p.Crypter, send, "bad_terms", err.Error())
		return nil, err
	}
	s.Terms = pl.Terms
	return s, p.sell(s, send)
}

// RunPayLockTakerBuy buys the asset from a maker that sells it: the taker pays.
func RunPayLockTakerBuy(p PayLockParams, send XcSend, recv XcRecv) (*PayLockState, error) {
	if err := p.defaults(); err != nil {
		return nil, err
	}
	s, buyer, _, err := newPayLockState("buyer")
	if err != nil {
		return nil, err
	}
	if err := sendPayLock(&p, send, XcTermsRequest, &XcPayLock{Buyer: buyer}); err != nil {
		return nil, err
	}
	pl, err := recvPayLock(recv, p.Crypter, XcPayLockTerms, p.Timing.TermsWait)
	if err != nil {
		return nil, err
	}
	if err := p.checkPayLockTerms(pl.Terms, buyer, "", ""); err != nil {
		sendXcFail(p.Crypter, send, "bad_terms", err.Error())
		return nil, err
	}
	s.Terms = pl.Terms
	if pl.Notice {
		if s.Coins, err = p.Ops.SetAside(s.Terms, p.MakerKey); err != nil {
			sendXcFail(p.Crypter, send, "cancelled", "the buyer has no bitcoin to pay with")
			return nil, err
		}
	}
	if err := sendPayLock(&p, send, XcPayLockAccept, &XcPayLock{Coins: s.Coins}); err != nil {
		p.Ops.ReleaseCoins(s.Coins)
		return nil, err
	}
	err = p.buy(s, send, recv)
	if s.Payment == nil {
		p.Ops.ReleaseCoins(s.Coins)
	}
	return s, err
}

// RunPayLockMakerBuy serves a selling taker: the maker pays once the taker's lock passes
// its checks. paylock.ErrUnavailable comes back before any message is sent.
func RunPayLockMakerBuy(p PayLockParams, req *XcMsg, in <-chan []byte, send XcSend) (*PayLockState, error) {
	if err := p.defaults(); err != nil {
		return nil, err
	}
	s, buyer, _, err := newPayLockState("buyer")
	if err != nil {
		return nil, err
	}
	s.Terms, err = p.Ops.NewTerms(p.Asset, p.Atoms, p.Sats, buyer, req.PayLock.Seller, req.PayLock.ReceiveKey)
	if err != nil {
		return nil, err
	}
	if err := sendPayLock(&p, send, XcPayLockTerms, &XcPayLock{Terms: s.Terms}); err != nil {
		return s, err
	}
	return s, p.buy(s, send, inbox(in))
}

// ---------------------------------------------------------------------- the seller

func (p *PayLockParams) sell(s *PayLockState, send XcSend) error {
	r, err := hex.DecodeString(s.ReceiveKey)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		sendXcFail(p.Crypter, send, "lock_failed", "the seller could not lock the asset")
		return err
	}
	// The wallet holds the receiving key, and the record the signed lock, before it is sent.
	if err := p.Ops.ImportReceiveKey(xchain.KeyFromBytes(r)); err != nil {
		return fail(err)
	}
	if s.Lock, err = p.Ops.SignLock(s.Terms); err != nil {
		return fail(err)
	}
	if err := p.save(s, PayLockLocking); err != nil {
		p.Ops.ReleaseLock(s.Lock)
		s.Lock = nil // never sent, and it must not be
		return fail(err)
	}
	if err := p.Ops.SendLock(s.Lock); err != nil {
		// Not proof the lock is unsent: the record stays, and the watch below settles it.
		p.Log("sending the lock %s: %v", s.Lock.Txid, err)
	} else {
		p.Log("locked %d atoms of %s in %s, paid by Bitcoin block %d", s.Terms.Atoms, s.Terms.Asset, s.Lock.Txid, s.Terms.Deadline)
	}
	if err := sendPayLock(p, send, XcPayLockLocked, &XcPayLock{Txid: s.Lock.Txid, Vout: s.Lock.Vout}); err != nil {
		p.Log("telling the buyer of the lock: %v", err)
	}
	p.OnCommitted()
	return p.watchSale(s, 1)
}

// watchSale follows a sent lock until the payment has `confs` confirmations, or the asset
// is home. A reading that fails is read again: only the chains end the watch.
func (p *PayLockParams) watchSale(s *PayLockState, confs int64) error {
	key, err := s.key()
	if err != nil {
		return err
	}
	for {
		if done, err := p.watchSaleOnce(s, key, confs); err != nil {
			p.Log("the lock %s: %v", s.Lock.Txid, err)
		} else if done {
			return nil
		}
		if err := p.sleep(); err != nil {
			return err
		}
	}
}

func (p *PayLockParams) watchSaleOnce(s *PayLockState, key *xchain.Key, confs int64) (bool, error) {
	paid, err := p.Ops.PaymentTo(s.Terms)
	if err != nil {
		return false, err
	}
	inTime := paid != nil && paid.Height > int64(s.Terms.Floor) && paid.Height <= int64(s.Terms.Deadline)
	if inTime {
		if s.PaidBy != paid.Txid {
			s.PaidBy = paid.Txid
			p.Log("paid in %s, Bitcoin block %d", paid.Txid, paid.Height)
		}
		if s.ClaimTxid == "" {
			if s.ClaimTxid, err = p.Ops.LockSpent(s.Lock); err != nil {
				return false, err
			}
		}
		if !s.Collected {
			id, err := p.Ops.Collect(paid)
			if err != nil {
				p.Log("moving the payment to an ordinary address: %v", err) // tried again on the next pass
			} else {
				s.Collected = true
				if id != "" {
					p.Log("the payment moves to an ordinary address in %s", id)
				}
			}
		}
		status := PayLockPaid
		if paid.Confs >= p.PaidConfs && s.Collected {
			status = PayLockDone
		}
		if s.Status != status {
			if err := p.save(s, status); err != nil {
				return false, err
			}
		}
		return s.Status == PayLockDone || (paid.Confs >= confs && confs < p.PaidConfs), nil
	}
	if s.PaidBy != "" {
		p.Log("the payment %s left Bitcoin's chain", s.PaidBy)
		s.PaidBy, s.ClaimTxid, s.Collected = "", "", false
		if err := p.save(s, PayLockLocking); err != nil {
			return false, err
		}
	}
	tip, err := p.BtcTip()
	if err != nil {
		return false, err
	}
	if tip < int64(s.Terms.Deadline) {
		return false, p.Ops.SendLock(s.Lock) // again, should a reorganization have dropped it
	}
	if s.RefundTxid != "" {
		spent, err := p.Ops.LockSpent(s.Lock)
		if err != nil {
			return false, err
		}
		if spent == s.RefundTxid {
			p.Log("refunded in %s", s.RefundTxid)
			return true, p.save(s, PayLockRefunded)
		}
	}
	id, err := p.Ops.Refund(s.Terms, s.Lock, key)
	switch {
	case errors.Is(err, paylock.ErrRefundNotDue), errors.Is(err, paylock.ErrPaid):
		return false, nil
	case err != nil && s.RefundTxid != "":
		return false, nil // the refund sent before is still waiting for its block
	case err != nil:
		return false, err
	}
	s.RefundTxid = id
	p.Log("nobody paid by Bitcoin block %d; refund %s sent", s.Terms.Deadline, id)
	return false, p.save(s, PayLockLocking)
}

// ----------------------------------------------------------------------- the buyer

func (p *PayLockParams) buy(s *PayLockState, send XcSend, recv XcRecv) error {
	pl, err := recvPayLock(recv, p.Crypter, XcPayLockLocked, p.Timing.SeqLockWait)
	if err != nil {
		return err
	}
	s.Lock = &paylock.Lock{Txid: pl.Txid, Vout: pl.Vout}
	if err := p.waitPayable(s); err != nil {
		sendXcFail(p.Crypter, send, "lock_refused", err.Error())
		return err
	}
	key, err := s.key()
	if err != nil {
		return err
	}
	if s.Claims, err = p.Ops.SignClaims(s.Terms, s.Lock, key); err != nil {
		return err
	}
	if s.Payment, err = p.Ops.SignPayment(s.Terms, s.Coins); err != nil {
		return err
	}
	// Signing took time, and the payment cannot be taken back once it is sent: look again.
	why, err := p.Ops.CheckLock(s.Terms, s.Lock)
	if err == nil && len(why) > 0 {
		err = fmt.Errorf("the lock stopped being payable: %s", strings.Join(why, "; "))
	}
	if err == nil {
		err = p.save(s, PayLockPaying)
	}
	if err != nil {
		p.Ops.ReleasePayment(s.Payment)
		return err
	}
	// From here on the payment may be out, whatever an error says.
	if err := p.handOver(s); err != nil {
		return err
	}
	if err := sendPayLock(p, send, XcPayLockClaims, &XcPayLock{Claims: s.Claims.Raw}); err != nil {
		p.Log("giving the seller the claims: %v", err)
	}
	p.OnCommitted()
	return p.watchPurchase(s)
}

var errTooLateToPay = errors.New("too close to the deadline to pay")

func (p *PayLockParams) tryHandOver(s *PayLockState) (string, error) {
	tip, err := p.BtcTip()
	if err != nil {
		return "", err
	}
	if tip+3 >= int64(s.Terms.Deadline) {
		out, err := p.Ops.PaymentKnown(s.Payment)
		if err != nil {
			return "", err
		}
		if !out {
			return "", errTooLateToPay
		}
	}
	return p.Ops.HandOver(s.Terms, s.Lock, s.Claims, s.Payment)
}

func (p *PayLockParams) waitPayable(s *PayLockState) error {
	end := time.Now().Add(p.PayableWait)
	last := ""
	for {
		why, err := p.Ops.CheckLock(s.Terms, s.Lock)
		switch {
		case err != nil:
			why = []string{err.Error()}
		case len(why) == 0:
			return nil
		}
		if now := strings.Join(why, "; "); now != last {
			last = now
			p.Log("not paying yet: %s", now)
		}
		tip, err := p.BtcTip()
		if (err == nil && tip+3 >= int64(s.Terms.Deadline)) || time.Now().After(end) {
			return fmt.Errorf("the lock never became payable: %s", last)
		}
		if err := p.sleep(); err != nil {
			return err
		}
	}
}

// handOver gives the service everything and sends the payment. Without the service the buyer
// does not pay. Within three blocks of the deadline it pays only if the payment is already
// out (an earlier try, or a run before a restart): a payment sent that late could confirm
// after the deadline and buy nothing.
func (p *PayLockParams) handOver(s *PayLockState) error {
	for {
		id, err := p.tryHandOver(s)
		if err == nil {
			s.Job = id
			break
		}
		if errors.Is(err, errTooLateToPay) {
			p.Ops.ReleasePayment(s.Payment)
			_ = p.save(s, PayLockCancelled)
			return err
		}
		p.Log("not paid yet: %v", err)
		if err := p.sleep(); err != nil {
			return err
		}
	}
	if err := p.save(s, PayLockPaid); err != nil {
		p.Log("%v", err)
	}
	if err := p.Ops.SendPayment(s.Payment); err != nil {
		p.Log("sending the payment %s (the service sends it too): %v", s.Payment.Txid, err)
	}
	p.Log("paid %d sats in %s; the service completes the claim", s.Terms.PriceSat, s.Payment.Txid)
	return nil
}

// watchPurchase follows the service until the swap ends. The service, not this loop, is
// what completes it.
func (p *PayLockParams) watchPurchase(s *PayLockState) error {
	last := ""
	for {
		j, err := p.Ops.JobState(s.Job)
		switch {
		case err != nil:
			p.Log("reading the swap at the service: %v", err)
		case j.State != last:
			last = j.State
			p.Log("the swap is %s %s", j.State, j.Note)
		}
		if err == nil {
			switch j.State {
			case "final":
				if s.ClaimTxid, err = p.Ops.LockSpent(s.Lock); err == nil && s.ClaimTxid != "" {
					return p.save(s, PayLockDone)
				}
			case "cancelled":
				_ = p.save(s, PayLockCancelled)
				return errors.New("the payment did not confirm in time and was taken back")
			case "never", "refunded":
				_ = p.save(s, PayLockLost)
				return fmt.Errorf("the swap ended %q: the payment %s confirmed too late to claim the asset; only the seller can return it", j.State, s.Payment.Txid)
			}
		}
		if err := p.sleep(); err != nil {
			return err
		}
	}
}

// ResumePayLock finishes a swap from its record, after a restart or once a maker has
// counted the sale: a seller watches until the payment is buried or the asset is home, a
// buyer hands its signed payment over again and follows it.
func ResumePayLock(p PayLockParams, s *PayLockState) error {
	if err := p.defaults(); err != nil {
		return err
	}
	switch {
	case s.Finished():
		return nil
	case s.Lock == nil || (s.Role == "buyer" && s.Payment == nil):
		return p.save(s, PayLockCancelled) // nothing was committed
	case s.Role == "seller":
		return p.watchSale(s, p.PaidConfs)
	}
	if s.Job == "" {
		if err := p.handOver(s); err != nil {
			return err
		}
	}
	return p.watchPurchase(s)
}
