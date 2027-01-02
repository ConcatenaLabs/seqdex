package perpmakerd

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/griefing"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
)

const maxResponse = 1 << 20

var ErrResponse = errors.New("invalid relay response")
var ErrTooLarge = errors.New("relay response too large")

type StatusError struct{ Code int }

func (e *StatusError) Error() string {
	return fmt.Sprintf("relay HTTP %d %s", e.Code, http.StatusText(e.Code))
}

type Client struct {
	base    string
	timeout time.Duration
	http    *http.Client
}

func NewClient(base string, timeout time.Duration) (*Client, error) {
	if !validURL(base) || timeout <= 0 {
		return nil, perprelay.ErrConfig
	}
	// Never replay signed messages at redirect targets.
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Client{base: strings.TrimSuffix(base, "/"), timeout: timeout, http: client}, nil
}

func (c *Client) request(ctx context.Context, path string, in, out interface{}) error {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	method := http.MethodGet
	var body []byte
	var err error
	if in != nil {
		method = http.MethodPost
		body, err = json.Marshal(in)
		if err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &StatusError{resp.StatusCode}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return err
	}
	if len(data) > maxResponse {
		return ErrTooLarge
	}
	if out == nil {
		// Accepted publications echo the signed message.
		var compact bytes.Buffer
		if json.Compact(&compact, data) != nil || !bytes.Equal(compact.Bytes(), body) {
			return ErrResponse
		}
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return ErrResponse
	}
	return nil
}

func (c *Client) PostOffer(ctx context.Context, o perprelay.ClearingVaultOffer) error {
	return c.request(ctx, "/v1/perp/makers", o, nil)
}

// GetMakers returns advertisements for independent signature and policy checks.
func (c *Client) GetMakers(ctx context.Context) ([]perprelay.ClearingVaultOffer, error) {
	var reply struct {
		Makers []perprelay.ClearingVaultOffer `json:"makers"`
	}
	if err := c.request(ctx, "/v1/perp/makers", nil, &reply); err != nil {
		return nil, err
	}
	if reply.Makers == nil {
		return nil, ErrResponse
	}
	return reply.Makers, nil
}

func quotesPath(id uint8) string { return fmt.Sprintf("/v1/perp/markets/%d/quotes", id) }

func (c *Client) PostQuote(ctx context.Context, q perprelay.PerpQuote) error {
	if q.MarketID >= uint8(perpmath.MarketCount) {
		return perprelay.ErrMarket
	}
	return c.request(ctx, quotesPath(q.MarketID), q, nil)
}

// GetQuotes and GetLocks return untrusted relay data. Callers must verify
// quotes against current medians and notices against independent evidence.
func (c *Client) GetQuotes(ctx context.Context, id uint8) ([]perprelay.PerpQuote, error) {
	if id >= uint8(perpmath.MarketCount) {
		return nil, perprelay.ErrMarket
	}
	var reply struct {
		MarketID *uint8                `json:"market_id"`
		Quotes   []perprelay.PerpQuote `json:"quotes"`
	}
	if err := c.request(ctx, quotesPath(id), nil, &reply); err != nil {
		return nil, err
	}
	if reply.MarketID == nil || *reply.MarketID != id || reply.Quotes == nil {
		return nil, ErrResponse
	}
	for _, q := range reply.Quotes {
		if q.MarketID != id {
			return nil, ErrResponse
		}
	}
	return reply.Quotes, nil
}

func (c *Client) PostLock(ctx context.Context, n griefing.LockNotice) error {
	return c.request(ctx, "/v1/locks", n, nil)
}

func (c *Client) GetLocks(ctx context.Context) ([]griefing.LockNotice, error) {
	var reply struct {
		Locks []griefing.LockNotice `json:"locks"`
	}
	if err := c.request(ctx, "/v1/locks", nil, &reply); err != nil {
		return nil, err
	}
	if reply.Locks == nil {
		return nil, ErrResponse
	}
	return reply.Locks, nil
}

type CrossRequest struct {
	Terms      perprelay.CrossTerms  `json:"terms"`
	AdaptorA   *perprelay.AdaptorSig `json:"adaptor_a,omitempty"`
	AdaptorB   *perprelay.AdaptorSig `json:"adaptor_b,omitempty"`
	CompletedA *[64]byte             `json:"completed_a,omitempty"`
}

type CrossResult struct {
	DigestA    string    `json:"digest_a"`
	DigestB    string    `json:"digest_b"`
	State      string    `json:"state"`
	CompletedB *[64]byte `json:"completed_b,omitempty"`
}

func (c *Client) SubmitCross(ctx context.Context, r CrossRequest) (CrossResult, error) {
	if (r.AdaptorA == nil) != (r.AdaptorB == nil) || (r.CompletedA != nil && r.AdaptorA == nil) {
		return CrossResult{}, perprelay.ErrLegOrder
	}
	t := r.Terms
	a, err := t.A.Next.Commitment(t.A.Vault.Domain)
	if err != nil {
		return CrossResult{}, err
	}
	b, err := t.B.Next.Commitment(t.B.Vault.Domain)
	if err != nil {
		return CrossResult{}, err
	}
	state := perprelay.CrossPending
	if r.AdaptorA != nil {
		state = perprelay.CrossLocked
	}
	if r.CompletedA != nil {
		if !verify(t.A.Signer, a, *r.CompletedA) {
			return CrossResult{}, perprelay.ErrSignature
		}
		state = perprelay.CrossSettled
	}
	var reply CrossResult
	if err := c.request(ctx, "/v1/perp/cross", r, &reply); err != nil {
		return CrossResult{}, err
	}
	if reply.DigestA != hex.EncodeToString(a[:]) || reply.DigestB != hex.EncodeToString(b[:]) ||
		reply.State != state.String() || (reply.CompletedB == nil) != (r.CompletedA == nil) {
		return CrossResult{}, ErrResponse
	}
	if reply.CompletedB != nil && !verify(t.B.Signer, b, *reply.CompletedB) {
		return CrossResult{}, perprelay.ErrSignature
	}
	return reply, nil
}
