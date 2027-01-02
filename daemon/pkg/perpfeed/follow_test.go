package perpfeed

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// A log replaced by a shorter one between two parts of a short range read is read
// anew, and no line is made of both.
func TestFollowShortRangeShrinkResets(t *testing.T) {
	const chunk = 50
	logOf := func(name string, lines int) []byte {
		var b bytes.Buffer
		for k := 0; k < lines; k++ {
			line := name + "-" + strconv.Itoa(k) + "-"
			b.WriteString(line + strings.Repeat("x", 39-len(line)) + "\n")
		}
		return b.Bytes()
	}
	old, replacement := logOf("old", 4), logOf("new", 3)
	if !(chunk < len(replacement) && len(replacement) < len(old)) {
		t.Fatalf("logs of %d and %d bytes", len(old), len(replacement))
	}
	var mu sync.Mutex
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		// The size and the first part are of the old log, the rest of the new one.
		data := old
		if requests > 2 {
			data = replacement
		}
		mu.Unlock()
		from, to, _ := strings.Cut(strings.TrimPrefix(r.Header.Get("Range"), "bytes="), "-")
		first, err1 := strconv.Atoi(from)
		last, err2 := strconv.Atoi(to)
		if err1 != nil || err2 != nil || first > last {
			t.Errorf("range %q", r.Header.Get("Range"))
		}
		if first >= len(data) {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		end := min(last+1, first+chunk, len(data))
		w.Header().Set("Content-Range", "bytes "+strconv.Itoa(first)+"-"+strconv.Itoa(end-1)+"/"+strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(data[first:end])
	}))
	defer srv.Close()
	tl := &tail{src: srv.URL, client: srv.Client()}
	ctx := context.Background()

	lines, more, err := tl.next(ctx)
	if !errors.Is(err, errLogReplaced) || err.Error() != "the log was replaced, reading it anew" {
		t.Fatalf("err %v", err)
	}
	if len(lines) != 0 || more || tl.started {
		t.Fatalf("lines %q, more %v, started %v", lines, more, tl.started)
	}

	lines, more, err = tl.next(ctx)
	if err != nil || more {
		t.Fatalf("err %v, more %v", err, more)
	}
	var got []byte
	for _, line := range lines {
		got = append(append(got, line...), '\n')
	}
	if !bytes.Equal(got, replacement) || tl.offset != int64(len(replacement)) {
		t.Fatalf("read %q to %d", got, tl.offset)
	}
}
