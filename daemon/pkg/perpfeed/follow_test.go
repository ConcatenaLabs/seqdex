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
	// The size and the first part are of the old log, the rest of the new one.
	old := logOf("old", 4)
	testShortRangeReset(t, logOf("new", 3), old, old)
}

func TestFollowShortRangeGrowThenShrinkResets(t *testing.T) {
	// The log grows from 160 to 240 bytes after the first part, then a log of 200
	// replaces it: smaller than the last size seen, but not than the first.
	old, grown := logOf("old", 4), logOf("old", 6)
	testShortRangeReset(t, logOf("new", 5), old, old, grown)
}

// logOf returns a log of lines of 40 bytes each.
func logOf(name string, lines int) []byte {
	var b bytes.Buffer
	for k := 0; k < lines; k++ {
		line := name + "-" + strconv.Itoa(k) + "-"
		b.WriteString(line + strings.Repeat("x", 39-len(line)) + "\n")
	}
	return b.Bytes()
}

// testShortRangeReset answers one request from each log of before, the first being
// for the size, and all later ones from the replacement, in parts of 50 bytes.
func testShortRangeReset(t *testing.T, replacement []byte, before ...[]byte) {
	t.Helper()
	const chunk = 50
	var mu sync.Mutex
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		data := replacement
		if requests < len(before) {
			data = before[requests]
		}
		requests++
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
	mu.Lock()
	if requests != len(before)+1 {
		t.Errorf("reset after %d requests, not %d", requests, len(before)+1)
	}
	mu.Unlock()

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
