package main

// notices.go: before it locks its asset for a buyer who has not paid yet, a maker asks that
// buyer to set aside, signed, the bitcoin it will pay with, and refuses bitcoin set aside for
// another lock that is open or was never paid (pkg/paylock/notice.go). Makers show each other
// the notices they took through the relay. Every notice read there is checked against this
// maker's own nodes, and only when it names bitcoin a buyer offers.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/client"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
	"github.com/aejkcs50/seqdex/daemon/pkg/paylock"
)

// noticeConfig is a maker's own choice of how strict to be.
type noticeConfig struct {
	off     bool
	rules   paylock.NoticeRules
	surgeAt int // unpaid swaps in a day from which bitcoin that cannot be followed is refused
}

// ownNotice is one swap's notice as this maker keeps it, a file under <state>/paylock/notices.
type ownNotice struct {
	paylock.Notice
	Unpaid int64 `json:"unpaid,omitempty"` // when the asset came home, unix seconds
}

type heardNotice struct {
	offer.LockNotice
	Received int64 `json:"received"`
}

type noticeDesk struct {
	cfg   noticeConfig
	w     *paylock.Wallet
	dir   string // <state>/paylock/notices, shared by the makers of one wallet
	relay string // http(s)://host
	key   *btcec.PrivateKey
	maker string

	mu      sync.Mutex
	pending map[string]bool // swaps of this process between the notice and the lock
	heard   map[string]heardNotice
	next    uint64
	http    http.Client
}

// noticeLife is how long a notice can matter: a lock's hours and the day after them.
const noticeLife = 48 * time.Hour

func newNoticeDesk(cfg noticeConfig, w *paylock.Wallet, stateDir, wsURL string, key *btcec.PrivateKey) (*noticeDesk, error) {
	d := &noticeDesk{cfg: cfg, w: w, dir: filepath.Join(stateDir, "paylock", "notices"), relay: relayBase(wsURL), key: key,
		maker: fmt.Sprintf("%x", key.PubKey().SerializeCompressed()), pending: map[string]bool{}, heard: map[string]heardNotice{},
		http: http.Client{Timeout: 5 * time.Second}}
	return d, os.MkdirAll(d.dir, 0o700)
}

// relayBase is the relay's HTTP address, from its WebSocket's.
func relayBase(ws string) string {
	base := strings.Replace(ws, "ws", "http", 1)
	if i := strings.Index(base, "/v1/"); i >= 0 {
		base = base[:i]
	}
	return strings.TrimRight(base, "/")
}

func (d *noticeDesk) path(sid string) string { return filepath.Join(d.dir, sid+".json") }

// check decides whether to lock for this buyer. When it may, the notice is written down and
// shown to the others before the lock exists, so the same bitcoin opens no second one.
func (d *noticeDesk) check(sid string, t *paylock.Terms, coins []paylock.Coin) (*paylock.Refusal, error) {
	if err := validateSessionID(sid); err != nil {
		return nil, err
	}
	if err := d.sync(); err != nil {
		fmt.Printf("payment lock: reading other makers' notices: %v\n", err) // this maker's own still count
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	// The makers that share this wallet's directory look and write in turn.
	var turn *payLockRecord
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		var err error
		if turn, err = openPayLockRecord(filepath.Dir(filepath.Dir(d.dir)), "notices"); err == nil {
			break
		} else if !errors.Is(err, errPayLockHeld) || time.Now().After(end) {
			return nil, err
		}
	}
	defer turn.close()
	now := time.Now()
	rules, book := d.cfg.rules, []paylock.Notice{}
	unpaid := 0
	for id, n := range d.own(now) {
		if d.pending[id] {
			n.Received = now.Unix() // its lock is still being made here
		}
		if n.Unpaid > 0 && now.Unix()-n.Unpaid < 86400 {
			unpaid++
		}
		book = append(book, n.Notice)
	}
	rules.Surge = d.cfg.surgeAt > 0 && unpaid >= d.cfg.surgeAt
	for _, h := range d.heard {
		var n paylock.Notice
		if json.Unmarshal([]byte(h.Body), &n) == nil && n.Terms != nil {
			n.Received = h.Received
			book = append(book, n)
		}
	}
	refusal, err := d.w.CheckNotice(t, d.maker, coins, book, rules)
	if refusal != nil || err != nil {
		return refusal, err
	}
	n := &ownNotice{Notice: paylock.Notice{Maker: d.maker, Terms: t, Coins: coins, Received: now.Unix()}}
	if err := d.save(sid, n); err != nil {
		return nil, err
	}
	d.pending[sid] = true
	d.show(n)
	return nil, nil
}

// follow keeps a swap's notice in step with the swap: its lock once it is sent, whether it
// ended unpaid, and nothing at all when no lock was made.
func (d *noticeDesk) follow(sid string, s *client.PayLockState) {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := d.read(sid)
	if n == nil {
		return
	}
	switch {
	case s == nil || s.Lock == nil:
		delete(d.pending, sid)
		_ = os.Remove(d.path(sid))
	case n.Lock == "":
		delete(d.pending, sid)
		n.Lock = fmt.Sprintf("%s:%d", s.Lock.Txid, s.Lock.Vout)
		d.keep(sid, n)
		go d.show(n)
	case s.Status == client.PayLockRefunded && n.Unpaid == 0:
		n.Unpaid = time.Now().Unix()
		d.keep(sid, n)
	case s.Status != client.PayLockRefunded && n.Unpaid != 0:
		n.Unpaid = 0
		d.keep(sid, n)
	}
}

func (d *noticeDesk) keep(sid string, n *ownNotice) {
	if err := d.save(sid, n); err != nil {
		fmt.Printf("payment lock: writing the notice of %s: %v\n", sid, err)
	}
}

func (d *noticeDesk) read(sid string) *ownNotice {
	b, err := os.ReadFile(d.path(sid))
	var n ownNotice
	if err != nil || json.Unmarshal(b, &n) != nil || n.Terms == nil {
		return nil
	}
	return &n
}

func (d *noticeDesk) save(sid string, n *ownNotice) error {
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(d.dir, "tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), d.path(sid))
}

// own reads the notices of the makers that share this directory, and drops the old ones.
func (d *noticeDesk) own(now time.Time) map[string]*ownNotice {
	out := map[string]*ownNotice{}
	files, _ := filepath.Glob(filepath.Join(d.dir, "*.json"))
	for _, f := range files {
		sid := strings.TrimSuffix(filepath.Base(f), ".json")
		n := d.read(sid)
		if n == nil {
			continue
		}
		if now.Unix()-n.Received > int64(noticeLife/time.Second) {
			_ = os.Remove(f)
			continue
		}
		out[sid] = n
	}
	return out
}

// show posts a notice to the relay. It is tried again by refresh.
func (d *noticeDesk) show(n *ownNotice) {
	said := n.Notice
	said.Received = 0
	body, err := json.Marshal(said)
	if err != nil {
		return
	}
	ln := offer.LockNotice{Body: string(body)}
	offer.SignLockNotice(&ln, d.key)
	b, _ := json.Marshal(ln)
	resp, err := d.http.Post(d.relay+"/v1/paylock/notices", "application/json", bytes.NewReader(b))
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			m, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
			err = fmt.Errorf("%s %s", resp.Status, bytes.TrimSpace(m))
		}
	}
	if err != nil {
		fmt.Printf("payment lock: showing a notice to the other makers: %v\n", err)
	}
}

// sync reads what other makers posted since the last time.
func (d *noticeDesk) sync() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now().Unix()
	for id, h := range d.heard {
		if now-h.Received > int64(noticeLife/time.Second) {
			delete(d.heard, id)
		}
	}
	for range [50]struct{}{} {
		resp, err := d.http.Get(fmt.Sprintf("%s/v1/paylock/notices?since=%d", d.relay, d.next))
		if err != nil {
			return err
		}
		var page struct {
			Notices []heardNotice `json:"notices"`
			Next    uint64        `json:"next"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&page)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			return fmt.Errorf("the relay answered %s (%v)", resp.Status, err)
		}
		for _, h := range page.Notices {
			id, err := offer.ParseLockNotice(&h.LockNotice)
			if err != nil || h.Maker == d.maker {
				continue // this maker's own are in its files
			}
			if h.Received > now {
				h.Received = now
			}
			d.heard[id] = h
		}
		if page.Next == d.next || len(page.Notices) == 0 {
			d.next = page.Next
			return nil
		}
		d.next = page.Next
	}
	return nil
}

// refresh reads the relay every half minute, so what this maker heard survives the relay, and
// posts its own live notices again every ten, for a relay that restarted.
func (d *noticeDesk) refresh() {
	for i := 0; ; i++ {
		if err := d.sync(); err != nil && i%20 == 0 {
			fmt.Printf("payment lock: reading other makers' notices: %v\n", err)
		}
		if i%20 == 19 {
			d.mu.Lock()
			for _, n := range d.own(time.Now()) {
				if n.Maker == d.maker {
					go d.show(n)
				}
			}
			d.mu.Unlock()
		}
		time.Sleep(30 * time.Second)
	}
}
