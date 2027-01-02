package perpfeed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config names the quorum as the oracle's own daemons do. Sources are paths or
// http(s) URLs of the signers' perp-rounds.log and the watcher's perp-certs.log.
type Config struct {
	Committee []string `json:"committee"` // seven x-only keys, in committee order
	ChainID   string   `json:"chain_id"`
	Epoch     uint64   `json:"epoch"`
	SeqAsset  string   `json:"seq_asset"` // as a node prints it
	Sources   []string `json:"sources"`
	// TradeSigners are the x-only keys whose crossings are put on the tape.
	TradeSigners []string `json:"trade_signers"`
}

// Load reads a JSON Config and checks it.
func Load(path string) (*Store, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !json.Valid(data) {
		return nil, errors.New("invalid perp feed JSON")
	}
	var c Config
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return nil, err
	}
	return New(c)
}

const (
	pollInterval = 5 * time.Second
	readTimeout  = 10 * time.Second
	// maxRead is one read of a log, and so the longest line taken from it. A round
	// of 25 markets is about 25 kB.
	maxRead = 1 << 20
	// backfill is how much of each log is read at the start: a day and more.
	backfill = 48 << 20
)

func isURL(src string) bool {
	return strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://")
}

func checkSource(src string) error {
	if src == "" {
		return errors.New("empty perp feed source")
	}
	if isURL(src) {
		if u, err := url.Parse(src); err != nil || u.Host == "" {
			return errors.New("invalid perp feed source URL")
		}
	}
	return nil
}

// Follow reads the sources until stop closes. Each is read from where it was left,
// fails alone and is tried again. Closing stop also ends a request under way. A nil
// logger is the standard one.
func (s *Store) Follow(stop <-chan struct{}, logger *log.Logger) {
	if len(s.sources) == 0 {
		return
	}
	if logger == nil {
		logger = log.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-stop
		cancel()
	}()
	client := &http.Client{Timeout: readTimeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	for n, src := range s.sources {
		t := &tail{src: src, client: client}
		go func() {
			said := ""
			for {
				trouble := ""
				for more := true; more; {
					select {
					case <-stop:
						return
					default:
					}
					lines, again, err := t.next(ctx)
					if ctx.Err() != nil {
						return
					}
					if err != nil {
						trouble = err.Error()
					}
					more = again
					for _, line := range lines {
						if err := s.Ingest(line, time.Now().Unix()); err != nil {
							trouble = "record refused: " + err.Error()
						}
					}
				}
				// By number: a URL may hold a credential.
				if trouble != said && trouble != "" {
					logger.Printf("perp feed source %d: %s", n+1, trouble)
				}
				said = trouble
				select {
				case <-stop:
					return
				case <-time.After(pollInterval):
				}
			}
		}()
	}
}

var errLogReplaced = errors.New("the log was replaced, reading it anew")

// tail reads the new lines of an append-only log.
type tail struct {
	src     string
	client  *http.Client
	started bool
	offset  int64
	inside  bool // the offset is inside a line, whose rest is skipped
}

// next returns the next complete lines, and whether there may be more at once.
func (t *tail) next(ctx context.Context) (lines [][]byte, more bool, err error) {
	if !t.started {
		size, err := t.size(ctx)
		if err != nil {
			return nil, false, err
		}
		t.offset = max(0, size-backfill)
		t.inside, t.started = t.offset > 0, true
	}
	var data []byte
	if t.offset == 0 {
		if data, err = t.read(ctx, 0, maxRead); err != nil {
			if errors.Is(err, errLogReplaced) {
				t.started = false
			}
			return nil, false, err
		}
	} else {
		// The byte before the offset ended a line. If it does not any more, the
		// log is another one. Steps already taken are not counted twice.
		if data, err = t.read(ctx, t.offset-1, maxRead+1); err != nil {
			if errors.Is(err, errLogReplaced) {
				t.started = false
			}
			return nil, false, err
		}
		if len(data) == 0 || !t.inside && data[0] != '\n' {
			t.started = false
			return nil, false, errLogReplaced
		}
		data = data[1:]
	}
	more = len(data) >= maxRead
	end := bytes.LastIndexByte(data, '\n') + 1
	if end == 0 {
		if more {
			t.offset += int64(len(data))
			t.inside = true
			return nil, true, fmt.Errorf("skipped a line of over %d bytes", maxRead)
		}
		return nil, false, nil
	}
	t.offset += int64(end)
	data = data[:end]
	if t.inside {
		data = data[bytes.IndexByte(data, '\n')+1:]
		t.inside = false
	}
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		if line = bytes.TrimSpace(line); len(line) > 0 {
			lines = append(lines, line)
		}
	}
	return lines, more, nil
}

func (t *tail) open() (*os.File, int64, error) {
	// Opening a pipe would block.
	info, err := os.Stat(t.src)
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		return nil, 0, errors.New("not a regular file")
	}
	f, err := os.Open(t.src)
	return f, info.Size(), err
}

func (t *tail) size(ctx context.Context) (int64, error) {
	if !isURL(t.src) {
		f, size, err := t.open()
		if err != nil {
			return 0, err
		}
		return size, f.Close()
	}
	_, size, err := t.get(ctx, 0, 1)
	return size, err
}

// read returns n bytes from an offset, or fewer at the end of the log. A server may
// answer a range with its first part only, so the rest is asked for until then.
// A log that shrinks between the parts is another one, and none of it is kept.
func (t *tail) read(ctx context.Context, offset, n int64) ([]byte, error) {
	if isURL(t.src) {
		var data []byte
		first := true
		var firstSize int64
		for {
			have := int64(len(data))
			part, size, err := t.get(ctx, offset+have, n-have)
			if err != nil {
				return nil, err
			}
			if first {
				first, firstSize = false, size
			} else if size < firstSize {
				return nil, errLogReplaced
			}
			data = append(data, part...)
			have = int64(len(data))
			if len(part) == 0 || have >= n || offset+have >= size {
				return data, nil
			}
		}
	}
	f, _, err := t.open()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.NewSectionReader(f, offset, n))
}

// get reads a byte range and the size of the whole log. The server must honour
// Range, or each poll would fetch a growing log from its start.
func (t *tail) get(ctx context.Context, offset, n int64) ([]byte, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.src, nil)
	if err != nil {
		return nil, 0, errors.New("invalid source URL")
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", offset, offset+n-1))
	resp, err := t.client.Do(req)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err // without the URL
		}
		return nil, 0, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusRequestedRangeNotSatisfiable, resp.StatusCode == http.StatusOK && resp.ContentLength == 0:
		return nil, 0, nil
	case resp.StatusCode != http.StatusPartialContent:
		return nil, 0, fmt.Errorf("answered HTTP %d, not 206, to a byte range", resp.StatusCode)
	}
	span, total, ok := strings.Cut(strings.TrimPrefix(resp.Header.Get("Content-Range"), "bytes "), "/")
	size, err := strconv.ParseInt(total, 10, 64)
	if !ok || err != nil || size < 0 || !strings.HasPrefix(span, strconv.FormatInt(offset, 10)+"-") {
		return nil, 0, errors.New("answered another byte range than the one asked for")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, n))
	return data, size, err
}
