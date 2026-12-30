package main

// paylock.go serves the payment lock (internal/seqob/client/xdriver_paylock.go) from
// -mode cross. A maker with -pay-lock-bin and -pay-lock-service answers a taker that asks
// for it, any number of them at once (crossbook.go); every other taker, and any trade the
// lock cannot be made for, keeps the hash lock. Each swap's record is one file under
// <xstate-dir>/paylock, held under a file lock for as long as a process works on it. A maker
// that starts takes up the swaps an earlier one left, so it can end whenever no taker needs
// it; -resume does the same with no maker running.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/client"
	"github.com/aejkcs50/seqdex/daemon/pkg/paylock"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

type payLockConfig struct {
	bin, service, tokenFile string
	margin                  uint32
	coins                   int // how many coins to keep the wallet in
	notice                  noticeConfig
}

func (c payLockConfig) enabled() bool { return c.bin != "" && c.service != "" }

func payLockNode(raw string) (paylock.Node, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User == nil {
		return paylock.Node{}, errors.New("expected http://user:pass@host:port")
	}
	pass, _ := u.User.Password()
	return paylock.Node{URL: "http://" + u.Host, User: u.User.Username(), Pass: pass}, nil
}

func (c payLockConfig) wallet(btcURL, seqURL string, btc *xchain.BitcoinChain, seq *xchain.Chain, fee uint64) (*paylock.Wallet, error) {
	b, err := payLockNode(btcURL)
	if err != nil {
		return nil, fmt.Errorf("-btc-rpc: %w", err)
	}
	s, err := payLockNode(seqURL)
	if err != nil {
		return nil, fmt.Errorf("-xseq-rpc: %w", err)
	}
	token := ""
	if c.tokenFile != "" {
		t, err := os.ReadFile(c.tokenFile)
		if err != nil {
			return nil, err
		}
		token = strings.TrimSpace(string(t))
	}
	return &paylock.Wallet{Bin: c.bin, Seq: s, Btc: b, SeqChain: seq, BtcChain: btc,
		Service: c.service, ServiceToken: token, Margin: c.margin, FeeTarget: fee}, nil
}

// payLockRecord is one swap's file, held under an exclusive lock until close.
type payLockRecord struct {
	path string
	lock *os.File
}

var errPayLockHeld = errors.New("another process works on this swap")

func openPayLockRecord(dir, sid string) (*payLockRecord, error) {
	if err := validateSessionID(sid); err != nil {
		return nil, err
	}
	dir = filepath.Join(dir, "paylock")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, sid+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errPayLockHeld
	}
	return &payLockRecord{path: filepath.Join(dir, sid+".json"), lock: f}, nil
}

func (r *payLockRecord) close() { r.lock.Close() }

// save replaces the record durably: written aside, synced, renamed, and the rename synced.
func (r *payLockRecord) save(s *client.PayLockState) error {
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(r.path), "tmp-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), r.path)
	}
	if err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(r.path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// payLockServer serves payment locks to any number of takers at once against one offer.
type payLockServer struct {
	w    *paylock.Wallet
	dir  string
	book *crossBook
	// changed is called whenever a slice was sold or came back.
	changed func()
	// notices is what this maker asks of a buyer before it locks; nil asks nothing.
	notices *noticeDesk
}

// follow is what every save of a maker's swap also does: it reports a trade once, when it
// counts. That is when the payment is in Bitcoin's chain for a maker that sold, and when
// the claim is final for a maker that bought.
func (ps *payLockServer) follow(sid string, rec *payLockRecord, report func(atoms, sats uint64, txid string)) func(*client.PayLockState) error {
	return func(s *client.PayLockState) error {
		counts := s.Status == client.PayLockDone || (s.Role == "seller" && s.Status == client.PayLockPaid)
		first := counts && !s.Reported
		if first {
			s.Reported = true
		}
		if err := rec.save(s); err != nil {
			if first {
				s.Reported = false
			}
			return err
		}
		if ps.notices != nil && s.Lock != nil {
			ps.notices.follow(sid, s)
		}
		if first {
			txid := s.ClaimTxid
			if txid == "" {
				txid = s.Lock.Txid
			}
			report(s.Terms.Atoms, s.Terms.PriceSat, txid)
		}
		return nil
	}
}

// serve runs one lift, from the taker's request to the end of the swap. committed is called
// once the swap needs nothing more from the taker. handled is false when the trade must go
// to the hash lock instead, with nothing sent, reserved or committed.
func (ps *payLockServer) serve(sid string, atoms uint64, p client.PayLockParams, req *client.XcMsg,
	in <-chan []byte, send client.XcSend, refuse func(code, msg string), committed func()) (handled bool, err error) {
	reverse := ps.book.reverse
	if (reverse && (req.PayLock.Seller == "" || req.PayLock.ReceiveKey == "")) || (!reverse && req.PayLock.Buyer == "") {
		refuse("bad_pubkey", "the request does not carry the taker's keys")
		return true, errors.New("the taker's request does not carry its keys")
	}
	if err := ps.book.take(atoms); err != nil {
		refuse(refusal(err))
		ps.book.rest() // the relay holds the offer for this taker until it is signed again
		return true, err
	}
	ps.book.rest()
	sold := false // under this goroutine alone, like the state
	rec, err := openPayLockRecord(ps.dir, sid)
	if err != nil {
		ps.book.giveBack(atoms)
		refuse("failed", "this maker cannot record the swap")
		return true, err
	}
	defer rec.close()
	p.Ops, p.Atoms, p.Sats = ps.w, atoms, ps.book.priceFor(atoms, req.BtcAmount)
	if !reverse && ps.notices != nil {
		p.CheckBuyer = func(t *paylock.Terms, coins []paylock.Coin) (*paylock.Refusal, error) {
			return ps.notices.check(sid, t, coins)
		}
	}
	p.OnUpdate = ps.follow(sid, rec, func(atoms, sats uint64, txid string) {
		sold = true
		ps.book.sell(atoms, atoms, sats, txid)
		p.Log("PAYMENT-LOCK SWAP SETTLED: %d atoms for %d sats, %s; offer: %s", atoms, sats, txid, ps.book)
		ps.changed()
	})
	p.OnCommitted = committed
	run := client.RunPayLockMakerSell
	if reverse {
		run = client.RunPayLockMakerBuy
	}
	st, err := run(p, req, in, send)
	if st != nil && !st.Finished() && st.Lock != nil && (st.Role == "seller" || st.Payment != nil) {
		// The sale is paid. Bitcoin can still drop the payment, and the asset then comes
		// home: this process follows it until the payment is buried.
		committed()
		err = client.ResumePayLock(p, st)
	}
	switch {
	case st != nil && st.Status == client.PayLockLost:
		ps.book.lose(atoms) // the bitcoin is spent and the asset did not come
	case sold && st.Status == client.PayLockRefunded:
		ps.book.unsell(atoms)
	case !sold && (st == nil || st.Finished() || st.Lock == nil || (st.Role == "buyer" && st.Payment == nil)):
		ps.book.giveBack(atoms)
	}
	if ps.notices != nil && (st == nil || st.Lock == nil) {
		ps.notices.follow(sid, nil) // no lock was made: the buyer's bitcoin is free
	}
	if st != nil && !st.Finished() && st.Lock == nil && st.Terms != nil {
		st.Status = client.PayLockCancelled // nothing was committed, so no later process takes it up
		_ = rec.save(st)
	}
	ps.changed()
	if errors.Is(err, paylock.ErrUnavailable) {
		return false, err
	}
	return true, err
}

// adopt finishes the swaps an earlier process of this maker left open, now and whenever
// another maker of the same state directory ends. They are not part of this offer. It also
// keeps the wallet's funds in enough coins to serve several takers at once.
func (ps *payLockServer) adopt(coins int) {
	for {
		if err := ps.keepCoins(coins); err != nil {
			fmt.Printf("payment lock: splitting the wallet's coins: %v\n", err)
		}
		resumePayLocks(ps.w, ps.dir, func(sid string, rec *payLockRecord, s *client.PayLockState) func(*client.PayLockState) error {
			if s.Terms == nil || s.Terms.Asset != ps.book.o.GetPair().GetBaseAsset() || (s.Role == "buyer") != ps.book.reverse {
				return nil
			}
			return ps.follow(sid, rec, ps.book.recordTrade)
		}, false)
		time.Sleep(time.Minute)
	}
}

func (ps *payLockServer) keepCoins(n int) error {
	lock, err := openPayLockRecord(ps.dir, "coins") // one process of the shared wallet at a time
	if errors.Is(err, errPayLockHeld) || n < 2 {
		return nil
	} else if err != nil {
		return err
	}
	defer lock.close()
	b := ps.book
	var txid string
	if b.reverse {
		txid, err = ps.w.SplitBitcoin(b.sats, n)
	} else {
		txid, err = ps.w.SplitAsset(b.o.GetPair().GetBaseAsset(), b.base, n)
	}
	if txid != "" {
		fmt.Printf("payment lock: split the wallet's funds into %d coins in %s, to serve several takers at once\n", n, txid)
	}
	return err
}

// resumePayLocks takes up every unfinished payment-lock swap no live process holds and that
// `save` wants (a nil save leaves it), each in its own goroutine. wait returns when all end.
func resumePayLocks(w *paylock.Wallet, dir string,
	save func(string, *payLockRecord, *client.PayLockState) func(*client.PayLockState) error, wait bool) {
	files, _ := filepath.Glob(filepath.Join(dir, "paylock", "*.json"))
	var wg sync.WaitGroup
	for _, path := range files {
		sid := strings.TrimSuffix(filepath.Base(path), ".json")
		var s client.PayLockState
		if b, err := os.ReadFile(path); err != nil || json.Unmarshal(b, &s) != nil {
			fmt.Printf("%s: unreadable payment-lock record: %v\n", sid, err)
			continue
		}
		if s.Finished() {
			continue
		}
		rec, err := openPayLockRecord(dir, sid)
		if err != nil {
			if !errors.Is(err, errPayLockHeld) {
				fmt.Printf("%s: %v\n", sid, err)
			}
			continue
		}
		// Read again under the lock: its last holder may have written since.
		b, err := os.ReadFile(path)
		if err == nil {
			s = client.PayLockState{}
			err = json.Unmarshal(b, &s)
		}
		onUpdate := save(sid, rec, &s)
		if err != nil || s.Finished() || onUpdate == nil {
			rec.close()
			continue
		}
		fmt.Printf("resuming payment-lock %s %s (%s)\n", s.Role, sid, s.Status)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer rec.close()
			err := client.ResumePayLock(client.PayLockParams{Ops: w, BtcTip: w.BtcChain.BlockCount, OnUpdate: onUpdate,
				Log: func(f string, a ...interface{}) { fmt.Printf("session "+sid+": "+f+"\n", a...) }}, &s)
			fmt.Printf("session %s: %s (%v)\n", sid, s.Status, err)
		}()
	}
	if wait {
		wg.Wait()
	}
}

func resumePayLocksFromFlags(c payLockConfig, dir, btcURL, btcWallet, btcChainName, seqURL, seqWallet string, fee uint64, feeRate float64) {
	btcRPC, err := rpcFromURL(btcURL)
	if err != nil {
		fmt.Printf("payment lock: -btc-rpc: %v\n", err)
		return
	}
	seqRPC, err := rpcFromURL(seqURL)
	if err != nil {
		fmt.Printf("payment lock: -xseq-rpc: %v\n", err)
		return
	}
	params, err := xchain.BitcoinChainParams(btcChainName)
	if err != nil {
		fmt.Printf("payment lock: -btc-chain: %v\n", err)
		return
	}
	btc := xchain.NewBitcoinChain(btcRPC, btcWallet, params)
	btc.SetFeeRate(feeRate)
	w, err := c.wallet(btcURL, seqURL, btc, xchain.NewChain(seqRPC, seqWallet), fee)
	if err != nil {
		fmt.Printf("payment lock: %v\n", err)
		return
	}
	resumePayLocks(w, dir, func(_ string, rec *payLockRecord, _ *client.PayLockState) func(*client.PayLockState) error {
		return rec.save
	}, true)
}
