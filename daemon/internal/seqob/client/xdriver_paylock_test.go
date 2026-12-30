package client

// The payment-lock drivers over an in-memory courier and a fake pair of chains: who
// commits what, when, and what a restart or a lying peer can cost. The scripts and the
// node's rules are not modelled: daemon/test/paylock runs them on real nodes.

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/aejkcs50/seqdex/daemon/pkg/paylock"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

const plAsset = "5ac9f65c0efcc4775e0baec4ec03abdde22473cd3cf33c0419ca290e0751b225"

// plChain is the world both wallets see.
type plChain struct {
	mu        sync.Mutex
	tip       int64
	locked    bool
	paid      *paylock.Paid
	inMempool bool
	spent     string
	job       string // forced service state
	refundDue bool
	why       []string // why the lock is not payable
	handOvers int
	released  int
	freed     int
	paidWith  []paylock.Coin
	refunds   int
	noService bool
	collects  int
	noCollect int // how many attempts to collect fail first
	inactive  bool
	tamper    func(*paylock.Terms)
}

type plOps struct{ c *plChain }

func (o plOps) with(f func(c *plChain)) { o.c.mu.Lock(); defer o.c.mu.Unlock(); f(o.c) }

func (o plOps) NewTerms(asset string, atoms, sats uint64, buyer, seller, receive string) (t *paylock.Terms, err error) {
	o.with(func(c *plChain) {
		if c.inactive {
			err = paylock.ErrUnavailable
			return
		}
		t = &paylock.Terms{Asset: asset, Atoms: atoms, PriceSat: sats, Buyer: buyer, Seller: seller, ReceiveKey: receive,
			Floor: uint32(c.tip - 1), Deadline: uint32(c.tip + 6), RefundAt: uint32(c.tip + 6)}
		if c.tamper != nil {
			c.tamper(t)
		}
	})
	return
}
func (o plOps) ImportReceiveKey(*xchain.Key) error { return nil }
func (o plOps) SignLock(*paylock.Terms) (*paylock.Lock, error) {
	return &paylock.Lock{Txid: "lock", Vout: 1, Raw: "00"}, nil
}
func (o plOps) SendLock(*paylock.Lock) error {
	o.with(func(c *plChain) { c.locked = true })
	return nil
}
func (o plOps) ReleaseLock(*paylock.Lock) {}
func (o plOps) PaymentTo(*paylock.Terms) (p *paylock.Paid, err error) {
	o.with(func(c *plChain) {
		if c.paid != nil {
			v := *c.paid
			v.Confs = c.tip - v.Height + 1
			p = &v
		}
	})
	return
}
func (o plOps) Collect(*paylock.Paid) (id string, err error) {
	o.with(func(c *plChain) {
		if c.noCollect > 0 {
			c.noCollect--
			err = errors.New("fee too low")
			return
		}
		c.collects++
		id = "collect"
	})
	return
}
func (o plOps) Refund(*paylock.Terms, *paylock.Lock, *xchain.Key) (id string, err error) {
	o.with(func(c *plChain) {
		if !c.refundDue {
			err = paylock.ErrRefundNotDue
			return
		}
		c.refunds++
		c.spent, id = "refund", "refund"
	})
	return
}
func (o plOps) LockSpent(*paylock.Lock) (id string, err error) {
	o.with(func(c *plChain) { id = c.spent })
	return
}
func (o plOps) CheckLock(*paylock.Terms, *paylock.Lock) (why []string, err error) {
	o.with(func(c *plChain) {
		if !c.locked {
			why = []string{"not mined"}
			return
		}
		why = c.why
	})
	return
}
func (o plOps) SignClaims(*paylock.Terms, *paylock.Lock, *xchain.Key) (*paylock.Claims, error) {
	return &paylock.Claims{Raw: []string{"c1", "c2"}, Txids: []string{"t1", "t2"}}, nil
}
func (o plOps) SetAside(_ *paylock.Terms, maker string) ([]paylock.Coin, error) {
	return []paylock.Coin{{Txid: "u", Sig: "by " + maker}}, nil
}
func (o plOps) ReleaseCoins(c []paylock.Coin) { o.with(func(w *plChain) { w.freed += len(c) }) }
func (o plOps) SignPayment(_ *paylock.Terms, aside []paylock.Coin) (*paylock.Payment, error) {
	o.with(func(c *plChain) { c.paidWith = aside })
	return &paylock.Payment{Txid: "pay", Raw: "01", Cancel: "02"}, nil
}
func (o plOps) ReleasePayment(*paylock.Payment) { o.with(func(c *plChain) { c.released++ }) }
func (o plOps) HandOver(*paylock.Terms, *paylock.Lock, *paylock.Claims, *paylock.Payment) (id string, err error) {
	o.with(func(c *plChain) {
		if c.noService {
			err = errors.New("no answer")
			return
		}
		c.handOvers++
		c.inMempool = true
		if c.job == "" {
			// The service sends it, Bitcoin mines it, and the claim follows.
			c.tip++
			c.paid = &paylock.Paid{Txid: "pay", Height: c.tip}
			c.spent = "t1"
		}
		id = "job"
	})
	return
}
func (o plOps) SendPayment(*paylock.Payment) error { return nil }
func (o plOps) PaymentKnown(*paylock.Payment) (known bool, err error) {
	o.with(func(c *plChain) { known = c.inMempool || c.paid != nil })
	return
}
func (o plOps) JobState(id string) (j *paylock.Job, err error) {
	o.with(func(c *plChain) {
		j = &paylock.Job{ID: id, State: "final"}
		if c.job != "" {
			j.State = c.job
		}
	})
	return
}

type plSaves struct {
	mu   sync.Mutex
	seen []string
	fail string
	last []byte
}

func (s *plSaves) save(st *PayLockState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.Status == s.fail {
		return errors.New("disk full")
	}
	s.seen = append(s.seen, st.Status)
	s.last, _ = json.Marshal(st)
	return nil
}

func (s *plSaves) list() string { s.mu.Lock(); defer s.mu.Unlock(); return strings.Join(s.seen, ",") }

type plSide struct {
	st    *PayLockState
	err   error
	saves *plSaves
}

func plParams(t *testing.T, c *plChain, cr *Crypter, s *plSaves) PayLockParams {
	return PayLockParams{Ops: plOps{c}, Crypter: cr, Asset: plAsset, Atoms: 1000, Sats: 50_000, Poll: time.Millisecond,
		PayableWait: 200 * time.Millisecond, OnUpdate: s.save,
		BtcTip: func() (int64, error) { c.mu.Lock(); defer c.mu.Unlock(); return c.tip, nil },
		Timing: XcTiming{TermsWait: time.Second, TermsReqWait: time.Second, SeqLockWait: time.Second}}
}

func plCrypters(t *testing.T) (maker, taker *Crypter) {
	a, _ := btcec.NewPrivateKey()
	b, _ := btcec.NewPrivateKey()
	maker, err := NewCrypter(a, b.PubKey())
	if err != nil {
		t.Fatal(err)
	}
	taker, _ = NewCrypter(b, a.PubKey())
	return maker, taker
}

// plTrade runs both sides of one lift; edit changes each side's params first.
func plTrade(t *testing.T, c *plChain, takerBuys bool, edit func(maker, taker *PayLockParams)) (maker, taker plSide) {
	t.Helper()
	mc, tc := plCrypters(t)
	net := newFakeXcNet()
	maker.saves, taker.saves = &plSaves{}, &plSaves{}
	mp, tp := plParams(t, c, mc, maker.saves), plParams(t, c, tc, taker.saves)
	if edit != nil {
		edit(&mp, &tp)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, req, err := ReadTermsRequest(mc, net.toMaker, time.Second)
		if err != nil {
			maker.err = err
			return
		}
		run := RunPayLockMakerSell
		if !takerBuys {
			run = RunPayLockMakerBuy
		}
		maker.st, maker.err = run(mp, req, net.toMaker, net.makerSend)
	}()
	go func() {
		defer wg.Done()
		run := RunPayLockTakerBuy
		if !takerBuys {
			run = RunPayLockTakerSell
		}
		taker.st, taker.err = run(tp, net.takerSend, net.takerRecv)
	}()
	wg.Wait()
	return
}

func TestPayLockTradesBothWays(t *testing.T) {
	for _, takerBuys := range []bool{true, false} {
		c := &plChain{tip: 100}
		maker, taker := plTrade(t, c, takerBuys, nil)
		if maker.err != nil || taker.err != nil {
			t.Fatalf("takerBuys=%v: maker %v, taker %v", takerBuys, maker.err, taker.err)
		}
		seller, buyer := maker, taker
		if !takerBuys {
			seller, buyer = taker, maker
		}
		if buyer.st.Status != PayLockDone || buyer.st.ClaimTxid != "t1" {
			t.Fatalf("buyer: %+v", buyer.st)
		}
		if seller.st.Status != PayLockPaid || seller.st.PaidBy != "pay" {
			t.Fatalf("seller: %+v", seller.st)
		}
		// The record precedes each commitment: the signed lock, then the signed payment.
		if got := seller.saves.list(); !strings.Contains(got, PayLockLocking+","+PayLockPaid) {
			t.Fatalf("seller's records: %s", got)
		}
		if got := buyer.saves.list(); !strings.Contains(got, PayLockPaying+","+PayLockPaid+","+PayLockDone) {
			t.Fatalf("buyer's records: %s", got)
		}
		if c.released != 0 {
			t.Fatal("a payment handed over was released")
		}
	}
}

// Terms that differ from the signed offer or do not name the taker's keys are refused
// before the taker commits anything.
func TestPayLockTakerRefusesFalseTerms(t *testing.T) {
	other := strings.Repeat("ab", 32)
	for name, tamper := range map[string]func(*paylock.Terms){
		"price":        func(x *paylock.Terms) { x.PriceSat++ },
		"amount":       func(x *paylock.Terms) { x.Atoms-- },
		"asset":        func(x *paylock.Terms) { x.Asset = other },
		"early refund": func(x *paylock.Terms) { x.RefundAt-- },
		"far deadline": func(x *paylock.Terms) { x.Deadline, x.RefundAt = 1000, 1000 },
		"no time":      func(x *paylock.Terms) { x.Deadline, x.RefundAt = 103, 103 },
		"high floor":   func(x *paylock.Terms) { x.Floor = 100 },
		"one key":      func(x *paylock.Terms) { x.Buyer, x.Seller = other, other },
	} {
		for _, takerBuys := range []bool{true, false} {
			c := &plChain{tip: 100, tamper: tamper}
			maker, taker := plTrade(t, c, takerBuys, nil)
			if taker.err == nil || maker.err == nil || c.locked || c.handOvers != 0 {
				t.Fatalf("%s takerBuys=%v: taker %v, maker %v, locked %v, paid %d", name, takerBuys, taker.err, maker.err, c.locked, c.handOvers)
			}
		}
	}
	for name, tamper := range map[string]func(*paylock.Terms){
		"receiving key": func(x *paylock.Terms) { x.ReceiveKey = "02" + other },
		"refund key":    func(x *paylock.Terms) { x.Seller = other },
	} {
		c := &plChain{tip: 100, tamper: tamper}
		if _, taker := plTrade(t, c, false, nil); taker.err == nil || c.locked {
			t.Fatalf("%s: a selling taker locked under another's key", name)
		}
	}
}

func TestPayLockBuyerNeverPaysAgainstABadLock(t *testing.T) {
	c := &plChain{tip: 100, why: []string{"the lock is funded from a peg-in"}, refundDue: true}
	_, taker := plTrade(t, c, true, func(maker, taker *PayLockParams) {
		// The seller waits for D before it refunds; move Bitcoin on once the buyer gave up.
		time.AfterFunc(400*time.Millisecond, func() { c.mu.Lock(); c.tip = 106; c.mu.Unlock() })
	})
	if taker.err == nil || !strings.Contains(taker.err.Error(), "peg-in") || c.handOvers != 0 {
		t.Fatalf("taker %v, paid %d", taker.err, c.handOvers)
	}
	if c.refunds == 0 {
		t.Fatal("the seller did not take its asset home")
	}
}

func TestPayLockNothingMovesWithoutARecord(t *testing.T) {
	c := &plChain{tip: 100}
	maker, _ := plTrade(t, c, true, func(m, _ *PayLockParams) {
		m.OnUpdate = (&plSaves{fail: PayLockLocking}).save
	})
	if maker.err == nil || c.locked {
		t.Fatalf("the lock was sent with no record: %v", maker.err)
	}
	c = &plChain{tip: 100}
	_, taker := plTrade(t, c, true, func(m, tk *PayLockParams) {
		tk.OnUpdate = (&plSaves{fail: PayLockPaying}).save
		c.refundDue = true
		time.AfterFunc(300*time.Millisecond, func() { c.mu.Lock(); c.tip = 106; c.mu.Unlock() })
	})
	if taker.err == nil || c.handOvers != 0 || c.released != 1 {
		t.Fatalf("paid with no record: %v, %d, released %d", taker.err, c.handOvers, c.released)
	}
}

func plRecord(role string, tip int64) *PayLockState {
	k, _ := xchain.NewKey()
	return &PayLockState{Role: role, Status: PayLockPaying, Key: fmt.Sprintf("%x", k.Bytes()),
		Terms:  &paylock.Terms{Asset: plAsset, Atoms: 1000, PriceSat: 50_000, Floor: uint32(tip - 1), Deadline: uint32(tip + 6), RefundAt: uint32(tip + 6)},
		Lock:   &paylock.Lock{Txid: "lock", Raw: "00"},
		Claims: &paylock.Claims{Raw: []string{"c"}, Txids: []string{"t1"}}, Payment: &paylock.Payment{Txid: "pay", Raw: "01"}}
}

// A buyer restarted near the deadline pays only if its payment is already out.
func TestPayLockLateRestartDoesNotPay(t *testing.T) {
	c := &plChain{tip: 103}
	s := plRecord("buyer", 100)
	if err := ResumePayLock(plParams(t, c, nil, &plSaves{}), s); !errors.Is(err, errTooLateToPay) || c.handOvers != 0 ||
		s.Status != PayLockCancelled || c.released != 1 {
		t.Fatalf("%v, paid %d, %s", err, c.handOvers, s.Status)
	}
	c = &plChain{tip: 103, inMempool: true}
	s = plRecord("buyer", 100)
	if err := ResumePayLock(plParams(t, c, nil, &plSaves{}), s); err != nil || s.Status != PayLockDone {
		t.Fatalf("a payment already out was not followed: %v %s", err, s.Status)
	}
}

func TestPayLockBuyerDoesNotPayWithoutTheService(t *testing.T) {
	c := &plChain{tip: 100, noService: true}
	s := plRecord("buyer", 100)
	time.AfterFunc(50*time.Millisecond, func() { c.mu.Lock(); c.tip = 103; c.mu.Unlock() })
	if err := ResumePayLock(plParams(t, c, nil, &plSaves{}), s); !errors.Is(err, errTooLateToPay) || s.Status != PayLockCancelled {
		t.Fatalf("%v %s", err, s.Status)
	}
}

func TestPayLockBuyerEndings(t *testing.T) {
	for state, want := range map[string]string{"cancelled": PayLockCancelled, "never": PayLockLost, "refunded": PayLockLost} {
		s := plRecord("buyer", 100)
		if err := ResumePayLock(plParams(t, &plChain{tip: 100, job: state}, nil, &plSaves{}), s); err == nil || s.Status != want {
			t.Fatalf("%s: %v %s", state, err, s.Status)
		}
	}
}

// A payment Bitcoin drops after the sale was counted: the seller refunds. One mined after
// the deadline opens nothing for the buyer, and one in time holds the refund back.
func TestPayLockSellerFollowsThePayment(t *testing.T) {
	run := func(c *plChain, s *PayLockState) error {
		return ResumePayLock(plParams(t, c, nil, &plSaves{}), s)
	}
	s := plRecord("seller", 100)
	s.Status, s.PaidBy = PayLockPaid, "pay"
	c := &plChain{tip: 106, refundDue: true}
	if err := run(c, s); err != nil || s.Status != PayLockRefunded || s.PaidBy != "" {
		t.Fatalf("dropped payment: %v %+v", err, s)
	}
	s = plRecord("seller", 100)
	c = &plChain{tip: 112, refundDue: true, paid: &paylock.Paid{Txid: "late", Height: 107}}
	if err := run(c, s); err != nil || s.Status != PayLockRefunded {
		t.Fatalf("late payment: %v %s", err, s.Status)
	}
	s = plRecord("seller", 100)
	c = &plChain{tip: 111, refundDue: true, spent: "t1", paid: &paylock.Paid{Txid: "pay", Height: 106}}
	c.noCollect = 2
	if err := run(c, s); err != nil || s.Status != PayLockDone || c.refunds != 0 || c.collects != 1 {
		t.Fatalf("payment in time: %v %s, refunds %d", err, s.Status, c.refunds)
	}
}

// An older maker answers with hash-lock terms, or refuses for want of the hash lock's keys.
func TestPayLockOlderMaker(t *testing.T) {
	for _, answer := range []*XcMsg{{Type: XcTerms}, {Type: XcBtcLegLocked}, failMsg("bad_pubkey", "taker_seq_refund_pub invalid")} {
		mc, tc := plCrypters(t)
		net := newFakeXcNet()
		b, _ := answer.Seal(mc)
		net.toTaker <- b
		c := &plChain{tip: 100}
		_, err := RunPayLockTakerBuy(plParams(t, c, tc, &plSaves{}), net.takerSend, net.takerRecv)
		if !errors.Is(err, ErrPayLockUnsupported) {
			t.Fatalf("%s: %v", answer.Type, err)
		}
	}
}

// A maker that cannot make the lock says so before it sends anything, and the hash-lock
// driver then reads the same request.
func TestPayLockUnavailableFallsBack(t *testing.T) {
	mc, tc := plCrypters(t)
	in := make(chan []byte, 2)
	b, _ := (&XcMsg{Type: XcTermsRequest, PayLock: &XcPayLock{Buyer: "x"}}).Seal(tc)
	in <- b
	first, req, err := ReadTermsRequest(mc, in, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	sent := 0
	_, err = RunPayLockMakerSell(plParams(t, &plChain{tip: 100, inactive: true}, mc, &plSaves{}), req, in,
		func([]byte) error { sent++; return nil })
	if !errors.Is(err, paylock.ErrUnavailable) || sent != 0 {
		t.Fatalf("%v, sent %d", err, sent)
	}
	m, err := recvXcType(inbox(Replay(first, in)), mc, XcTermsRequest, time.Second)
	if err != nil || m.PayLock == nil {
		t.Fatalf("the request was lost: %v", err)
	}
}

// A maker that asks what bitcoin will pay locks only when it is satisfied, and the buyer then
// pays with that bitcoin. Refused, the buyer is told why and its bitcoin is free again.
func TestPayLockMakerAsksBeforeItLocks(t *testing.T) {
	var asked []paylock.Coin
	answer := func(no *paylock.Refusal, err error) func(maker, taker *PayLockParams) {
		return func(maker, taker *PayLockParams) {
			taker.MakerKey = "02ab"
			maker.CheckBuyer = func(_ *paylock.Terms, coins []paylock.Coin) (*paylock.Refusal, error) {
				asked = coins
				return no, err
			}
		}
	}
	c := &plChain{tip: 100}
	maker, taker := plTrade(t, c, true, answer(nil, nil))
	if maker.err != nil || taker.err != nil || len(asked) != 1 || asked[0].Sig != "by 02ab" {
		t.Fatalf("maker %v, taker %v, asked %v", maker.err, taker.err, asked)
	}
	if len(c.paidWith) != 1 || c.paidWith[0] != asked[0] || c.freed != 0 {
		t.Fatalf("paid with %v, freed %d", c.paidWith, c.freed)
	}
	for want, edit := range map[string]func(maker, taker *PayLockParams){
		"utxo_busy": answer(&paylock.Refusal{Code: "utxo_busy", Why: "set aside for another"}, nil),
		"failed":    answer(nil, errors.New("no node")),
	} {
		c := &plChain{tip: 100}
		maker, taker := plTrade(t, c, true, edit)
		if maker.err == nil || taker.err == nil || !strings.Contains(taker.err.Error(), want) || c.locked || c.freed != 1 {
			t.Fatalf("%s: maker %v, taker %v, locked %v, freed %d", want, maker.err, taker.err, c.locked, c.freed)
		}
	}
	// A maker that sells for bitcoin asks; one that buys has nobody to ask.
	if maker, taker := plTrade(t, &plChain{tip: 100}, false, answer(nil, errors.New("no"))); maker.err != nil || taker.err != nil {
		t.Fatalf("maker %v, taker %v", maker.err, taker.err)
	}
}
