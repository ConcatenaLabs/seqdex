package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/client"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
	"github.com/aejkcs50/seqdex/daemon/pkg/paylock"
)

// noticeRelay keeps what makers post, as the relay does.
func noticeRelay(t *testing.T) (*httptest.Server, *relayed) {
	r := &relayed{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if q.Method == http.MethodPost {
			var n heardNotice
			_ = json.NewDecoder(q.Body).Decode(&n)
			n.Received = time.Now().Unix()
			r.held = append(r.held, n)
			return
		}
		var since int
		_, _ = fmt.Sscan(q.URL.Query().Get("since"), &since)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"notices": r.held[since:], "next": len(r.held)})
	}))
	t.Cleanup(s.Close)
	return s, r
}

type relayed struct {
	mu   sync.Mutex
	held []heardNotice
}

func (r *relayed) all() []heardNotice { r.mu.Lock(); defer r.mu.Unlock(); return r.held }

// desk is a maker's, with a paylock command that writes down the notices it was given and its
// arguments, and refuses bitcoin named in one of them.
func desk(t *testing.T, relay, state string, surge int) (*noticeDesk, func() (book []paylock.Notice, args string)) {
	bin := filepath.Join(t.TempDir(), "paylock")
	script := `#!/bin/sh
echo "$@" > "$0.args"
while [ $# -gt 0 ]; do [ "$1" = --book ] && cp "$2" "$0.book"; [ "$1" = --coins ] && coin=$(echo "$2" | sed 's/.*"txid":"\([^"]*\)".*/\1/'); shift; done
if grep -q "$coin" "$0.book"; then echo '{"ok":false,"refusal":{"code":"utxo_busy","coin":"x","until":null,"why":"set aside"}}'; else echo '{"ok":true,"refusal":null}'; fi
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	k, _ := btcec.NewPrivateKey()
	d, err := newNoticeDesk(noticeConfig{surgeAt: surge}, &paylock.Wallet{Bin: bin}, state, strings.Replace(relay, "http", "ws", 1)+"/v1/ws", k)
	if err != nil {
		t.Fatal(err)
	}
	return d, func() (book []paylock.Notice, args string) {
		b, _ := os.ReadFile(bin + ".book")
		a, _ := os.ReadFile(bin + ".args")
		if err := json.Unmarshal(b, &book); err != nil {
			t.Fatal(err)
		}
		return book, string(a)
	}
}

func deskTerms(n string) *paylock.Terms {
	return &paylock.Terms{Seller: strings.Repeat(n, 64), Buyer: strings.Repeat("b", 64), Deadline: 7}
}

func ask(t *testing.T, d *noticeDesk, sid, coin string) string {
	t.Helper()
	r, err := d.check(sid, deskTerms(sid[:1]), []paylock.Coin{{Txid: coin}})
	if err != nil {
		t.Fatal(err)
	}
	if r != nil {
		return r.Code
	}
	return "ok"
}

func TestMakersShareTheNoticesTheyTook(t *testing.T) {
	relay, held := noticeRelay(t)
	a, _ := desk(t, relay.URL, t.TempDir(), 0)
	b, sees := desk(t, relay.URL, t.TempDir(), 0)
	if got := ask(t, a, "1aaaaaaaaaaaaaaa", "u1"); got != "ok" {
		t.Fatal(got)
	}
	// Before the lock exists, the same bitcoin opens a second one with neither maker.
	if got := ask(t, a, "2aaaaaaaaaaaaaaa", "u1"); got != "utxo_busy" {
		t.Fatal("the same maker:", got)
	}
	if got := ask(t, b, "3aaaaaaaaaaaaaaa", "u1"); got != "utxo_busy" {
		t.Fatal("another maker:", got)
	}
	if got := ask(t, b, "4aaaaaaaaaaaaaaa", "u2"); got != "ok" {
		t.Fatal("other bitcoin:", got)
	}
	// The lock is sent, and the others hear which.
	a.follow("1aaaaaaaaaaaaaaa", &client.PayLockState{Lock: &paylock.Lock{Txid: "lk", Vout: 1}, Status: client.PayLockLocking})
	for end := time.Now().Add(5 * time.Second); len(held.all()) < 3 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
	}
	ask(t, b, "5aaaaaaaaaaaaaaa", "u3")
	book, _ := sees()
	found := false
	for _, n := range book {
		found = found || n.Lock == "lk:1"
	}
	if !found || len(book) != 2 {
		t.Fatalf("the book: %+v", book)
	}
	// What another key signed about this maker's sale is not read.
	forged := held.all()[0]
	forged.Sig = append([]byte{}, forged.Sig...)
	forged.Sig[10] ^= 1
	forged.Body = strings.Replace(forged.Body, "u1", "u9", 1)
	held.mu.Lock()
	held.held = append(held.held, forged)
	held.mu.Unlock()
	if got := ask(t, b, "6aaaaaaaaaaaaaaa", "u9"); got != "ok" {
		t.Fatal("a forged notice counted:", got)
	}
	if _, err := offer.ParseLockNotice(&forged.LockNotice); err == nil {
		t.Fatal("the forged notice verifies")
	}
}

func TestANoticeEndsWithItsSwap(t *testing.T) {
	relay, _ := noticeRelay(t)
	state := t.TempDir()
	d, sees := desk(t, relay.URL, state, 2)
	ask(t, d, "1aaaaaaaaaaaaaaa", "u1")
	d.follow("1aaaaaaaaaaaaaaa", nil) // the lock could not be made
	if got := ask(t, d, "2aaaaaaaaaaaaaaa", "u1"); got != "ok" {
		t.Fatal("bitcoin of a lock never made:", got)
	}
	ask(t, d, "3aaaaaaaaaaaaaaa", "u3")
	end := func(sid, status string) {
		d.follow(sid, &client.PayLockState{Lock: &paylock.Lock{Txid: "l" + sid}, Status: client.PayLockLocking})
		d.follow(sid, &client.PayLockState{Lock: &paylock.Lock{Txid: "l" + sid}, Status: status})
	}
	end("2aaaaaaaaaaaaaaa", client.PayLockRefunded)
	ask(t, d, "4aaaaaaaaaaaaaaa", "u4")
	if _, args := sees(); strings.Contains(args, "--surge") {
		t.Fatal("one unpaid swap is a surge")
	}
	end("3aaaaaaaaaaaaaaa", client.PayLockRefunded)
	// Another process of the same wallet, with nobody to ask: what is on disk still counts.
	relay.Close()
	e, sees := desk(t, relay.URL, state, 2)
	if got := ask(t, e, "5aaaaaaaaaaaaaaa", "u4"); got != "utxo_busy" {
		t.Fatal(got)
	}
	if _, args := sees(); !strings.Contains(args, "--surge") {
		t.Fatal("two unpaid swaps in a day are no surge:", args)
	}
	// Bitcoin brought the payment back after all.
	end("3aaaaaaaaaaaaaaa", client.PayLockPaid)
	ask(t, e, "6aaaaaaaaaaaaaaa", "u6")
	if _, args := sees(); strings.Contains(args, "--surge") {
		t.Fatal("a paid swap counts as unpaid")
	}
}
