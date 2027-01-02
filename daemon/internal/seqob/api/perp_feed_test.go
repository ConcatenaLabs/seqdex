package api

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpfeed"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpfeed/feedtest"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
)

const (
	pricesURL  = "/v1/perp/markets"
	candlesURL = "/v1/perp/market/1/candles"
	tradesURL  = "/v1/perp/market/1/trades"
)

// feedServer has three signed minutes, a certificate and, at the last minute, a
// crossing of each kind sent to /v1/perp/cross by a listed signer.
func feedServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	v := relayView()
	s := relayServer(t, &v)
	h := s.Handler()
	c := feedtest.New()
	cfg := c.Config()
	var reqs []crossRequest
	for _, btc := range []bool{true, false} {
		req, _ := relayCross(t, btc)
		reqs = append(reqs, req)
		cfg.TradeSigners = append(cfg.TradeSigners, hex.EncodeToString(req.Terms.B.Signer[:]))
	}
	feed, err := perpfeed.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.SetPerpFeed(feed)
	for k, p := range []struct{ eth, btc int64 }{{2990, 60000}, {3010, 59000}, {3000, 60000}} {
		step := uint32(relayTime - 120 + 60*k)
		f := feedtest.Flat(100 * perpmath.USD)
		f[0].Mark, f[0].TWAP = p.btc*perpmath.USD, p.btc*perpmath.USD
		f[1].Mark, f[1].TWAP = p.eth*perpmath.USD, p.eth*perpmath.USD
		f[1].Funding = new(big.Int).Lsh(big.NewInt(-12345678901), 32)
		f[9].Open, f[22].Halted = false, true
		for j := 0; j < 5; j++ {
			if err := feed.Ingest(feedtest.Line(c.Round(j, step, f)), relayTime); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := feed.Ingest(feedtest.Line(c.Cert(relayTime-60, [perpmath.MarketCount]int64{1: -80_000}, 2, 3, 4, 5, 6)), relayTime); err != nil {
		t.Fatal(err)
	}
	for _, req := range reqs {
		for _, q := range []crossRequest{{Terms: req.Terms}, {Terms: req.Terms, AdaptorA: req.AdaptorA, AdaptorB: req.AdaptorB}, req, req} {
			relayHTTP(t, h, "POST", crossURL, q, 200, nil)
		}
	}
	return s, h
}

// The answers, byte for byte. testdata/perp-feed.json is what shared/perp-feed.js of
// seqdex-web was checked to read, so a change here is a change of that contract.
func TestPerpFeedVector(t *testing.T) {
	_, h := feedServer(t)
	got := make(map[string]json.RawMessage)
	for _, path := range []string{
		pricesURL, pricesURL + "?priced_in=BTC",
		candlesURL + "?interval=60&limit=1000", candlesURL + "?interval=3600&limit=218", candlesURL + "?interval=60&limit=2&priced_in=BTC",
		"/v1/perp/market/0/candles?interval=3600&limit=218", "/v1/perp/market/9/candles",
		tradesURL + "?limit=60", tradesURL + "?limit=1", tradesURL + "?priced_in=BTC",
		"/v1/perp/market/0/trades?limit=60", "/v1/perp/market/2/trades",
	} {
		var raw json.RawMessage
		relayHTTP(t, h, "GET", path, nil, 200, &raw)
		got[path] = raw
	}
	data, err := json.MarshalIndent(got, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	const file = "testdata/perp-feed.json"
	if os.Getenv("UPDATE_PERP_FEED_VECTOR") != "" {
		if err := os.WriteFile(file, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, want) {
		t.Fatalf("answers differ from %s:\n%s", file, data)
	}
}

// The rules of parseFeeds, parseCandles and parseTrades: a figure is a string of
// digits, a price or a size from 1 to 10^16, a time a bare number. What breaks one
// is dropped by the page without a word.
func TestPerpFeedReadsAsThePageDoes(t *testing.T) {
	_, h := feedServer(t)
	digits := regexp.MustCompile(`^-?\d{1,40}$`)
	most := big.NewInt(perpmath.MaxPrice)
	whole := func(v interface{}, signed bool) *big.Int {
		t.Helper()
		x, ok := v.(string)
		if !ok || !digits.MatchString(x) || !signed && x[0] == '-' {
			t.Fatalf("%v is not a whole number in a string", v)
		}
		n, _ := new(big.Int).SetString(x, 10)
		return n
	}
	price := func(v interface{}) {
		t.Helper()
		if n := whole(v, false); n.Sign() == 0 || n.Cmp(most) > 0 {
			t.Fatalf("%v is outside the domain", v)
		}
	}
	moment := func(v interface{}) {
		t.Helper()
		if n, ok := v.(float64); !ok || n <= 0 || n != float64(int64(n)) {
			t.Fatalf("%v is not a time", v)
		}
	}
	list := func(path, key string, n int, read func(map[string]interface{})) {
		t.Helper()
		var j map[string]interface{}
		relayHTTP(t, h, "GET", path, nil, 200, &j)
		entries, ok := j[key].([]interface{})
		if !ok || len(entries) != n {
			t.Fatalf("%s: %d entries, want %d", path, len(entries), n)
		}
		for _, e := range entries {
			read(e.(map[string]interface{}))
		}
	}
	for unit, n := range map[string]int{"": perpmath.MarketCount, "?priced_in=USD": perpmath.MarketCount, "?priced_in=BTC": perpmath.MarketCount - 1} {
		list(pricesURL+unit, "markets", n, func(m map[string]interface{}) {
			id := int(m["market_id"].(float64))
			price(m["mark"])
			price(m["twap60"])
			for _, k := range []string{"open_24h", "high_24h", "low_24h"} {
				if v, ok := m[k]; ok {
					price(v)
				} else if id != 9 && id != 22 {
					t.Errorf("market %d has no %s", id, k)
				}
			}
			for _, k := range []string{"funding", "funding_rate_e8"} {
				if v, ok := m[k]; ok {
					whole(v, true)
				} else if n == perpmath.MarketCount {
					t.Errorf("market %d has no %s", id, k)
				}
			}
			whole(m["volume_usd_24h"], false)
			if m["session_open"] != (id != 9) || m["halted"] != (id == 22) {
				t.Errorf("session of market %d: %v", id, m)
			}
		})
	}
	// The intervals of the page's chart, and the limits it asks for.
	for _, q := range []string{"interval=900&limit=242", "interval=3600&limit=218", "interval=14400&limit=230", "interval=86400&limit=230", "interval=604800&limit=1000"} {
		for _, unit := range []string{"", "&priced_in=BTC"} {
			list(candlesURL+"?"+q+unit, "candles", map[bool]int{true: 2, false: 1}[strings.HasPrefix(q, "interval=900") || strings.HasPrefix(q, "interval=3600") || strings.HasPrefix(q, "interval=14400")], func(c map[string]interface{}) {
				moment(c["t"])
				for _, k := range []string{"o", "h", "l", "c"} {
					price(c[k])
				}
				whole(c["v"], false)
			})
		}
	}
	trade := func(x map[string]interface{}) {
		price(x["price"])
		price(x["size"])
		moment(x["ts"])
		if x["side"] != "buy" && x["side"] != "sell" {
			t.Errorf("side %v", x["side"])
		}
	}
	// Each crossing was sent twice and is on the tape once. The one priced in BTC
	// has its other leg in market 0, at the same time.
	list(tradesURL+"?limit=60", "trades", 2, trade)
	list(tradesURL+"?priced_in=BTC", "trades", 1, trade)
	list("/v1/perp/market/0/trades?limit=60", "trades", 1, trade)
}

func TestPerpFeedRefusals(t *testing.T) {
	s, h := feedServer(t)
	paths := []string{pricesURL, candlesURL, tradesURL}
	for _, path := range paths {
		for _, method := range []string{"POST", "PUT", "DELETE"} {
			relayHTTP(t, h, method, path, nil, 405, nil)
		}
		for _, q := range []string{"?priced_in=", "?priced_in=btc", "?priced_in=EUR",
			"?priced_in=%ZZ", "?priced_in=USD&priced_in=BTC", "?priced_in=USD&priced_in=USD", "?priced_in=USD;limit=1", "?limit=%ZZ"} {
			relayHTTP(t, h, "GET", path+q, nil, 400, nil)
		}
	}
	for _, path := range []string{
		candlesURL + "?interval=61", candlesURL + "?interval=0", candlesURL + "?interval=-60", candlesURL + "?interval=1h", candlesURL + "?interval=",
		candlesURL + "?interval=604801", candlesURL + "?interval=99999999999999999999", candlesURL + "?limit=0", candlesURL + "?limit=1001", candlesURL + "?limit=x",
		candlesURL + "?interval=60&interval=bad", candlesURL + "?interval=060", candlesURL + "?limit=+10", candlesURL + "?limit=%2B10",
		tradesURL + "?limit=+10", tradesURL + "?limit=%2B10", tradesURL + "?limit=010", tradesURL + "?limit=10&limit=10",
		tradesURL + "?limit=0", tradesURL + "?limit=1001", tradesURL + "?limit=1.5", tradesURL + "?limit=",
		"/v1/perp/market/0/candles?priced_in=BTC", "/v1/perp/market/0/trades?priced_in=BTC",
	} {
		relayHTTP(t, h, "GET", path, nil, 400, nil)
	}
	for _, id := range []string{"x", "01", "-1", "25", "256", "1e1"} {
		relayHTTP(t, h, "GET", "/v1/perp/market/"+id+"/candles", nil, 400, nil)
	}
	// The page reads a book here only from a relay that has no quotes.
	for _, path := range []string{"/v1/perp/market/1/orderbook", "/v1/perp/market/1", "/v1/perp/market/1/trades/2", "/v1/perp/market/"} {
		relayHTTP(t, h, "GET", path, nil, 404, nil)
	}
	s.nowFn = func() time.Time { return time.Unix(relayTime+181, 0) }
	relayHTTP(t, h, "GET", pricesURL, nil, 503, nil)
	relayHTTP(t, h, "GET", candlesURL, nil, 200, nil)
	relayHTTP(t, h, "GET", tradesURL, nil, 200, nil)
}

func TestPerpFeedUnconfigured(t *testing.T) {
	v := relayView()
	h := relayServer(t, &v).Handler()
	for _, path := range []string{pricesURL, candlesURL, tradesURL} {
		relayHTTP(t, h, "GET", path, nil, 503, nil)
		relayHTTP(t, h, "POST", path, nil, 405, nil)
	}
	relayHTTP(t, h, "GET", quotesURL, nil, 200, nil)
	req, _ := relayCross(t, true)
	relayHTTP(t, h, "POST", crossURL, req, 200, nil)
}

// A crossing of two vaults nobody listed still settles, and is on no tape.
func TestPerpFeedIgnoresStrangers(t *testing.T) {
	v := relayView()
	s := relayServer(t, &v)
	feed, err := perpfeed.New(feedtest.New().Config())
	if err != nil {
		t.Fatal(err)
	}
	s.SetPerpFeed(feed)
	h := s.Handler()
	relayHTTP(t, h, "GET", pricesURL, nil, 503, nil) // no minute has a quorum yet
	req, _ := relayCross(t, true)
	relayHTTP(t, h, "POST", crossURL, req, 200, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", tradesURL, nil))
	if want := `{"market_id":1,"price_decimals":8,"priced_in":"USD","trades":[]}`; w.Body.String() != want {
		t.Fatalf("got %s, want %s", w.Body, want)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", candlesURL, nil))
	if want := `{"candles":[],"interval":3600,"market_id":1,"price_decimals":8,"priced_in":"USD"}`; w.Body.String() != want {
		t.Fatalf("got %s, want %s", w.Body, want)
	}
}

func TestPerpFeedConcurrent(t *testing.T) {
	_, h := feedServer(t)
	var wg sync.WaitGroup
	for _, path := range []string{pricesURL, candlesURL, tradesURL, pricesURL + "?priced_in=BTC"} {
		for j := 0; j < 4; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for k := 0; k < 10; k++ {
					relayHTTP(t, h, "GET", path, nil, 200, nil)
				}
			}()
		}
	}
	wg.Wait()
}
