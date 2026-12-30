package api

// notices.go: makers show each other the notices their buyers signed (pkg/paylock), so one
// bitcoin output holds one payment lock at a time, whichever maker sells. The relay only
// passes them on: it takes a notice from a maker with an offer in the book, signed with the
// offer's key, and every maker checks what it reads against its own nodes. Nothing here
// decides who may trade.

import (
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
)

const (
	noticeKeep     = 48 * time.Hour // a lock's few hours, and the day bitcoin is refused after
	noticesPerPost = 1 << 14        // bytes
	noticesOfMaker = 256
	noticesInAll   = 20_000
	noticesPerRead = 1_000
)

type heldNotice struct {
	offer.LockNotice
	Received int64  `json:"received"` // when this relay first heard of the lock, unix seconds
	id       string // the maker and the lock
	seq      uint64
}

// noticeBoard keeps the notices in memory: makers keep their own and post them again.
type noticeBoard struct {
	mu   sync.Mutex
	list []*heldNotice // by seq
	next uint64
}

func (b *noticeBoard) put(n offer.LockNotice, maker, id string, now time.Time) (status int, msg string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	keep := b.list[:0]
	own := 0
	var old *heldNotice
	for _, h := range b.list {
		if now.Unix()-h.Received > int64(noticeKeep/time.Second) {
			continue
		}
		if h.id == id {
			old = h
		} else if h.Maker == maker {
			own++
		}
		keep = append(keep, h)
	}
	b.list = keep
	if old != nil && old.Body == n.Body {
		return http.StatusOK, ""
	}
	if own >= noticesOfMaker {
		return http.StatusTooManyRequests, "this maker has too many notices here"
	}
	if old == nil && len(b.list) >= noticesInAll {
		return http.StatusTooManyRequests, "this relay keeps no more notices now"
	}
	b.next++
	h := &heldNotice{LockNotice: n, Received: now.Unix(), id: id, seq: b.next}
	if old != nil {
		h.Received = old.Received
		for i := range b.list {
			if b.list[i] == old {
				b.list = append(b.list[:i], b.list[i+1:]...)
				break
			}
		}
	}
	b.list = append(b.list, h)
	return http.StatusOK, ""
}

// after returns the notices posted or changed since `seq`, and where to go on from. A reader
// from before this relay started is given everything.
func (b *noticeBoard) after(seq uint64, now time.Time) ([]*heldNotice, uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if seq > b.next {
		seq = 0
	}
	out := []*heldNotice{}
	for _, h := range b.list {
		if h.seq > seq && now.Unix()-h.Received <= int64(noticeKeep/time.Second) {
			if len(out) == noticesPerRead {
				return out, out[len(out)-1].seq
			}
			out = append(out, h)
		}
	}
	return out, b.next
}

// handleNotices serves POST and GET /v1/paylock/notices.
func (s *Server) handleNotices(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var n offer.LockNotice
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, noticesPerPost)).Decode(&n); err != nil {
			httpErr(w, http.StatusBadRequest, "decode notice: "+err.Error())
			return
		}
		id, err := offer.ParseLockNotice(&n)
		if err != nil {
			httpErr(w, http.StatusBadRequest, "invalid notice: "+err.Error())
			return
		}
		if len(s.store.SnapshotMaker(n.Maker)) == 0 {
			httpErr(w, http.StatusForbidden, "this maker has no offer here")
			return
		}
		if status, msg := s.notices.put(n, n.Maker, id, s.now()); status != http.StatusOK {
			httpErr(w, status, msg)
			return
		}
		writeJSON(w, map[string]interface{}{"ok": true})
	case http.MethodGet:
		since, _ := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64)
		list, next := s.notices.after(since, s.now())
		writeJSON(w, map[string]interface{}{"notices": list, "next": next})
	default:
		httpErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}
