package main

// paylock.go serves the payment lock (internal/seqob/client/xdriver_paylock.go) from
// -mode cross. A maker with -pay-lock-bin and -pay-lock-service answers a taker that asks
// for it; every other taker, and any trade the lock cannot be made for, keeps the hash
// lock. Each swap's record is one file under <xstate-dir>/paylock, held under a file lock
// for as long as a process works on it, so -resume never doubles a live maker.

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

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/client"
	"github.com/aejkcs50/seqdex/daemon/pkg/paylock"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

type payLockConfig struct {
	bin, service, tokenFile string
	margin                  uint32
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

// servePayLock serves one lift with the payment lock. handled is false when the trade must
// go to the hash lock instead, with nothing sent and nothing committed.
func servePayLock(w *paylock.Wallet, dir, sid string, reverse bool, p client.PayLockParams,
	req *client.XcMsg, in <-chan []byte, send client.XcSend) (st *client.PayLockState, handled bool, err error) {
	if (reverse && (req.PayLock.Seller == "" || req.PayLock.ReceiveKey == "")) || (!reverse && req.PayLock.Buyer == "") {
		return nil, true, errors.New("the taker's request does not carry its keys")
	}
	rec, err := openPayLockRecord(dir, sid)
	if err != nil {
		return nil, true, err
	}
	p.Ops, p.OnUpdate = w, rec.save
	run := client.RunPayLockMakerSell
	if reverse {
		run = client.RunPayLockMakerBuy
	}
	st, err = run(p, req, in, send)
	if errors.Is(err, paylock.ErrUnavailable) {
		rec.close()
		return nil, false, err
	}
	if st == nil || st.Finished() || st.Lock == nil {
		rec.close()
		return st, true, err
	}
	// A sale counts once its payment is confirmed. The record stays open while this process
	// lives, so a payment that Bitcoin drops is refunded; -resume takes over after it.
	go func() {
		defer rec.close()
		if err := client.ResumePayLock(p, st); err != nil {
			p.Log("payment lock: %v", err)
		}
	}()
	return st, true, err
}

// resumePayLocks finishes every unfinished payment-lock swap no live maker holds.
func resumePayLocks(w *paylock.Wallet, dir string) {
	files, _ := filepath.Glob(filepath.Join(dir, "paylock", "*.json"))
	var wg sync.WaitGroup
	for _, path := range files {
		sid := strings.TrimSuffix(filepath.Base(path), ".json")
		rec, err := openPayLockRecord(dir, sid)
		if err != nil {
			if !errors.Is(err, errPayLockHeld) {
				fmt.Printf("%s: %v\n", sid, err)
			}
			continue
		}
		var s client.PayLockState
		b, err := os.ReadFile(path)
		if err == nil {
			err = json.Unmarshal(b, &s)
		}
		if err != nil || s.Finished() {
			if err != nil {
				fmt.Printf("%s: unreadable record: %v\n", sid, err)
			}
			rec.close()
			continue
		}
		fmt.Printf("resuming payment-lock %s %s (%s)\n", s.Role, sid, s.Status)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer rec.close()
			err := client.ResumePayLock(client.PayLockParams{Ops: w, BtcTip: w.BtcChain.BlockCount, OnUpdate: rec.save,
				Log: func(f string, a ...interface{}) { fmt.Printf("session "+sid+": "+f+"\n", a...) }}, &s)
			fmt.Printf("session %s: %s (%v)\n", sid, s.Status, err)
		}()
	}
	wg.Wait()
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
	resumePayLocks(w, dir)
}
