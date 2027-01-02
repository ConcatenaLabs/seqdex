package api

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpfeed"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
)

// SetPerpFeed gives the server the prices, candles and trades of the perpetuals.
// Without it their endpoints answer 503, so a reader asks its next relay.
func (s *Server) SetPerpFeed(f *perpfeed.Store) { s.perpFeed.Store(f) }

func perpMarketID(raw string) (uint8, error) {
	id, err := strconv.ParseUint(raw, 10, 8)
	if err != nil || id >= uint64(perpmath.MarketCount) || strconv.FormatUint(id, 10) != raw {
		return 0, perprelay.ErrMarket
	}
	return uint8(id), nil
}

// perpQuery reads a query strictly: a part that does not parse, or a name given
// twice, is an error and not a default.
func perpQuery(r *http.Request) (url.Values, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, errors.New("malformed query")
	}
	for name := range q {
		if len(q[name]) > 1 {
			return nil, errors.New("repeated query parameter")
		}
	}
	return q, nil
}

// perpUnit reads priced_in. Absent, a price is in USD.
func perpUnit(q url.Values) (perpfeed.Unit, error) {
	switch v := q.Get("priced_in"); {
	case !q.Has("priced_in"), v == "USD":
		return perpfeed.USD, nil
	case v == "BTC":
		return perpfeed.BTC, nil
	}
	return 0, errors.New("priced_in is USD or BTC")
}

// perpNumber reads a positive whole number in plain decimal digits, or def when it
// is absent.
func perpNumber(q url.Values, name string, def, most int64) (int64, error) {
	if !q.Has(name) {
		return def, nil
	}
	raw := q.Get(name)
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 1 || n > most || strconv.FormatInt(n, 10) != raw {
		return 0, errors.New(name + " is a whole number from 1 to " + strconv.FormatInt(most, 10))
	}
	return n, nil
}

// perpFeedFor answers for itself when there is nothing to read from.
func (s *Server) perpFeedFor(w http.ResponseWriter, r *http.Request) *perpfeed.Store {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		httpErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return nil
	}
	f := s.perpFeed.Load()
	if f == nil {
		httpErr(w, http.StatusServiceUnavailable, "this relay has no perpetuals price feed")
	}
	return f
}

// handlePerpMarkets serves every market's price: GET /v1/perp/markets[?priced_in=BTC].
// Prices and funding are whole numbers in strings. It answers 503 unless an oracle
// quorum signed the prices within the last minutes.
func (s *Server) handlePerpMarkets(w http.ResponseWriter, r *http.Request) {
	f := s.perpFeedFor(w, r)
	if f == nil {
		return
	}
	q, err := perpQuery(r)
	if err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	unit, err := perpUnit(q)
	if err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	markets, err := f.Markets(unit, s.now().Unix())
	if err != nil {
		httpErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, map[string]interface{}{"priced_in": unit.String(), "price_decimals": unit.Decimals(), "markets": markets})
}

// handlePerpMarket serves GET /v1/perp/market/{market_id}/candles?interval=<s>&limit=<n>,
// oldest first, and /v1/perp/market/{market_id}/trades?limit=<n>, newest first. Both
// take priced_in=BTC for the synthetic pair of the market and BTC. There is no
// orderbook here: the book is the quotes.
func (s *Server) handlePerpMarket(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/perp/market/"), "/")
	if len(parts) != 2 || parts[1] != "candles" && parts[1] != "trades" {
		httpErr(w, http.StatusNotFound, "expected /v1/perp/market/{market_id}/{candles|trades}")
		return
	}
	id, err := perpMarketID(parts[0])
	if err != nil {
		relayError(w, err)
		return
	}
	f := s.perpFeedFor(w, r)
	if f == nil {
		return
	}
	q, err := perpQuery(r)
	if err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	unit, err := perpUnit(q)
	if err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out := map[string]interface{}{"market_id": id, "priced_in": unit.String(), "price_decimals": unit.Decimals()}
	if parts[1] == "trades" {
		var limit int64
		if limit, err = perpNumber(q, "limit", 60, perpfeed.MaxLimit); err == nil {
			out["trades"], err = f.Trades(int(id), unit, int(limit))
		}
	} else {
		var interval, limit int64
		if interval, err = perpNumber(q, "interval", 3600, perpfeed.Intervals[len(perpfeed.Intervals)-1]); err == nil {
			limit, err = perpNumber(q, "limit", 168, perpfeed.MaxLimit)
		}
		if err == nil {
			out["interval"] = interval
			out["candles"], err = f.Candles(int(id), unit, interval, int(limit))
		}
	}
	if err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, out)
}
