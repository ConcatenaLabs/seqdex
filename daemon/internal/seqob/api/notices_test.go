package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
)

func lockNotice(k *btcec.PrivateKey, seller, lock string) offer.LockNotice {
	maker := fmt.Sprintf("%x", k.PubKey().SerializeCompressed())
	n := offer.LockNotice{Body: fmt.Sprintf(`{"maker":"%s","terms":{"seller":"%s","buyer":"%s"},"lock":"%s","coins":[{"txid":"aa","vout":0,"sig":"00"}]}`,
		maker, strings.Repeat(seller, 64), strings.Repeat("b", 64), lock)}
	offer.SignLockNotice(&n, k)
	return n
}

// A maker with an offer in the book shows its notices; a later one of the same lock takes the
// first one's place, and a reader is given only what it has not read.
func TestNoticesPassFromMakerToMaker(t *testing.T) {
	ts, _ := newServer(t)
	defer ts.Close()
	url := ts.URL + "/v1/paylock/notices"
	k, stranger := key(t), key(t)
	n := lockNotice(k, "1", "")
	if code, _ := post(t, url, n); code != 403 {
		t.Fatalf("a maker with no offer: %d", code)
	}
	postProto(t, ts.URL+"/v1/offers", mkSignedOffer(t, k, "o1")).Body.Close()
	if code, out := post(t, url, n); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	bad := n
	bad.Body = strings.Replace(bad.Body, `"lock":""`, `"lock":"x"`, 1)
	if code, _ := post(t, url, bad); code != 400 {
		t.Fatalf("a body changed after signing: %d", code)
	}
	// Signed by one key, about another maker's sale.
	forged := offer.LockNotice{Body: n.Body}
	offer.SignLockNotice(&forged, stranger)
	if code, _ := post(t, url, forged); code != 400 {
		t.Fatalf("another maker's notice: %d", code)
	}
	read := func(since interface{}) ([]interface{}, interface{}) {
		got := getJSON(t, fmt.Sprintf("%s?since=%v", url, since))
		return got["notices"].([]interface{}), got["next"]
	}
	list, next := read(0)
	if len(list) != 1 || list[0].(map[string]interface{})["body"] != n.Body || list[0].(map[string]interface{})["received"].(float64) == 0 {
		t.Fatalf("read %v", list)
	}
	if again, _ := read(next); len(again) != 0 {
		t.Fatalf("read twice: %v", again)
	}
	post(t, url, n) // the same again is nothing new
	if again, _ := read(next); len(again) != 0 {
		t.Fatalf("a repeat is news: %v", again)
	}
	post(t, url, lockNotice(k, "1", "cc:0"))
	post(t, url, lockNotice(k, "2", ""))
	if news, _ := read(next); len(news) != 2 {
		t.Fatalf("news: %v", news)
	}
	if all, _ := read(0); len(all) != 2 {
		t.Fatalf("the first notice of a lock was not replaced: %v", all)
	}
	// A cursor from before the relay started again reads everything.
	if all, _ := read(1 << 40); len(all) != 2 {
		t.Fatalf("after a restart: %v", all)
	}
}

func TestNoticeBoardIsBounded(t *testing.T) {
	var b noticeBoard
	now := time.Now()
	put := func(maker, id string, at time.Time) int {
		body, _ := json.Marshal(id)
		s, _ := b.put(offer.LockNotice{Maker: maker, Body: string(body)}, maker, id, at)
		return s
	}
	for i := 0; i < noticesOfMaker; i++ {
		if s := put("a", fmt.Sprint(i), now); s != 200 {
			t.Fatal(i, s)
		}
	}
	if put("a", "more", now) != 429 || put("b", "other", now) != 200 {
		t.Fatal("one maker's share holds another's out, or has no end")
	}
	if put("a", "more", now.Add(noticeKeep+time.Minute)) != 200 || len(b.list) != 1 {
		t.Fatalf("old notices stay: %d", len(b.list))
	}
}
