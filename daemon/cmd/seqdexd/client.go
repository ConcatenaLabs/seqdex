package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

const (
	relayTimeout  = 10 * time.Second
	maxRelayReply = 32 << 20 // a full market of quotes takes under 16 MiB
)

var errResponse = errors.New("invalid seqobd response")

type statusError struct {
	code    int
	message string
}

func (e *statusError) Error() string {
	return fmt.Sprintf("seqobd HTTP %d: %s", e.code, e.message)
}

// statusCode is zero for errors other than an HTTP status.
func statusCode(err error) int {
	var s *statusError
	if errors.As(err, &s) {
		return s.code
	}
	return 0
}

// unreachable tells a failed exchange from an answer seqobd gave.
func unreachable(err error) bool {
	var u *url.Error
	return errors.As(err, &u)
}

// relayClient speaks the relay endpoints of one seqobd.
type relayClient struct {
	base string
	http *http.Client
}

func newRelayClient(origin *url.URL) *relayClient {
	return &relayClient{base: strings.TrimSuffix(origin.String(), "/"), http: &http.Client{
		Timeout: relayTimeout,
		// Only the configured origin may receive records.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// do sends a GET, or a POST if there is a message.
func (c *relayClient) do(ctx context.Context, path string, message interface{}) ([]byte, error) {
	method, body := http.MethodGet, []byte(nil)
	if message != nil {
		var err error
		if body, err = json.Marshal(message); err != nil {
			return nil, err
		}
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if message != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		text, _ := io.ReadAll(io.LimitReader(res.Body, 256))
		return nil, &statusError{res.StatusCode, fmt.Sprintf("%q", text)}
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxRelayReply+1))
	if err == nil && len(data) > maxRelayReply {
		err = errResponse
	}
	return data, err
}

// missing reconciles our records of a topic with those of seqobd. have lists
// what only we hold, and more reports that seqobd holds records we do not.
func (c *relayClient) missing(ctx context.Context, t relaymesh.Topic, ours map[[32]byte]*record) (have [][32]byte, more bool, err error) {
	// seqobd indexes records at time zero, as they carry no creation time.
	keys := make([]relaymesh.RecordKey, 0, len(ours))
	for id := range ours {
		keys = append(keys, relaymesh.RecordKey{ID: id})
	}
	index, err := relaymesh.NewIndex(keys)
	if err != nil {
		return nil, false, err
	}
	session, err := relaymesh.NewReconciler(index, relaymesh.ReconcilerConfig{})
	if err != nil {
		return nil, false, err
	}
	message, err := session.Init()
	for err == nil {
		var data []byte
		data, err = c.do(ctx, "/v1/relay/sync", struct {
			Topic   string `json:"topic"`
			Message []byte `json:"message"`
		}{t.String(), message})
		if err != nil {
			break
		}
		var answer struct {
			Reply []byte `json:"reply"`
		}
		if err = json.Unmarshal(data, &answer); err != nil {
			break
		}
		next, mine, theirs, done, stepErr := session.Step(answer.Reply)
		if stepErr != nil {
			return nil, false, stepErr
		}
		have, more = append(have, mine...), more || len(theirs) > 0
		if done {
			return have, more, nil
		}
		message = next
	}
	return nil, false, err
}
