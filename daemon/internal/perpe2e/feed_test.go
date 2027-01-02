package perpe2e

import (
	"math/big"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/perpmakerd"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpfeed"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
)

type marketsAnswer struct {
	PricedIn string            `json:"priced_in"`
	Decimals int               `json:"price_decimals"`
	Markets  []perpfeed.Market `json:"markets"`
}

type candlesAnswer struct {
	MarketID int               `json:"market_id"`
	PricedIn string            `json:"priced_in"`
	Interval int64             `json:"interval"`
	Candles  []perpfeed.Candle `json:"candles"`
}

type tradesAnswer struct {
	MarketID int              `json:"market_id"`
	PricedIn string           `json:"priced_in"`
	Decimals int              `json:"price_decimals"`
	Trades   []perpfeed.Trade `json:"trades"`
}

func ratio(t testing.TB, num, den int64) string {
	t.Helper()
	r, err := perpmath.Ratio(num, den, 1_000_000_000_000)
	must(t, err)
	return r.String()
}

func notional(t testing.TB, id int, qty, price int64) *big.Int {
	t.Helper()
	n, err := perpmath.Notional(id, qty, price)
	must(t, err)
	return n
}

// seqobd follows a Format 3 quorum over HTTP and serves its prices and candles in
// USD and in BTC, and puts on its tape the crossings it settles for a listed
// trade signer: a USD single-leg fill and an atomic two-leg *-BTC fill.
func TestFeedAndCrossTape(t *testing.T) {
	q := newQuorum(t)
	maker := key("clearing maker")
	step := minute()
	marks := []struct{ btc, eth int64 }{{59_000, 2_990}, {60_500, 3_010}, {60_000, 3_000}}
	for k, m := range marks {
		q.round(step-120+uint32(60*k), feeds(m.btc*perpmath.USD, m.eth*perpmath.USD))
	}
	var premiums [perpmath.MarketCount]int64
	premiums[1] = -80_000
	q.cert(step, premiums)
	cfg := q.config(xonly(maker))
	relay := startRelay(t, writeView(t, t.TempDir(), relayView(feeds(btcMark, ethMark))), &cfg)
	pricesURL := relay.URL + "/v1/perp/markets"

	var usd marketsAnswer
	// Each log is read on its own, so wait for the last minute and the funding.
	eventually(t, "the quorum's prices and funding", func() bool {
		code, _ := call(t, http.MethodGet, pricesURL, nil)
		if code != http.StatusOK {
			return false
		}
		get(t, pricesURL, http.StatusOK, &usd)
		return len(usd.Markets) == perpmath.MarketCount && usd.Markets[1].FundingRateE8 != "" &&
			usd.Markets[1].High24h == "301000000000" && usd.Markets[1].Mark == strconv.FormatInt(ethMark, 10)
	})
	if usd.PricedIn != "USD" || usd.Decimals != 8 {
		t.Fatalf("unit %q with %d decimals", usd.PricedIn, usd.Decimals)
	}
	eth := usd.Markets[1]
	if usd.Markets[0].Mark != strconv.FormatInt(btcMark, 10) || eth.Mark != strconv.FormatInt(ethMark, 10) ||
		eth.Open24h != "299000000000" || eth.High24h != "301000000000" || eth.Low24h != "299000000000" ||
		eth.FundingRateE8 != strconv.FormatInt(perpmath.FundingRate(-80_000), 10) || eth.VolumeUSD24h != "0" {
		t.Fatalf("ETH in USD: %+v", eth)
	}
	if m := usd.Markets[closedMarket]; m.SessionOpen || m.FundingRateE8 != "0" || m.MarketID != closedMarket {
		t.Fatalf("closed market: %+v", m)
	}
	var btc marketsAnswer
	get(t, pricesURL+"?priced_in=BTC", http.StatusOK, &btc)
	if btc.PricedIn != "BTC" || btc.Decimals != 12 || len(btc.Markets) != perpmath.MarketCount-1 || btc.Markets[0].MarketID != 1 {
		t.Fatalf("markets in BTC: %+v", btc)
	}
	// The pair has its own extremes: ETH is dearest in BTC when BTC is cheapest.
	if got := btc.Markets[0]; got.Mark != ratio(t, ethMark, btcMark) || got.Funding != "" ||
		got.High24h != ratio(t, 2_990, 59_000) || got.Low24h != ratio(t, 3_010, 60_500) {
		t.Fatalf("ETH-BTC: %+v", got)
	}
	for _, unit := range []string{"", "&priced_in=BTC"} {
		var c candlesAnswer
		get(t, relay.URL+"/v1/perp/market/1/candles?interval=60&limit=10"+unit, http.StatusOK, &c)
		if len(c.Candles) != len(marks) || c.Interval != 60 || c.MarketID != 1 {
			t.Fatalf("candles %s: %+v", unit, c)
		}
		for k, m := range marks {
			want := strconv.FormatInt(m.eth*perpmath.USD, 10)
			if unit != "" {
				want = ratio(t, m.eth, m.btc)
			}
			if got := c.Candles[k]; got.T != int64(step)-120+int64(60*k) || got.C != want || got.V != "0" {
				t.Fatalf("candle %d %s: %+v, want close %s", k, unit, got, want)
			}
		}
	}

	o := perpmath.Oracle{Feeds: oracleOf(feeds(btcMark, ethMark))}
	client, err := perpmakerd.NewClient(relay.URL, 5*time.Second)
	must(t, err)
	tape := func(path string) []perpfeed.Trade {
		t.Helper()
		var a tradesAnswer
		get(t, relay.URL+path, http.StatusOK, &a)
		return a.Trades
	}

	// A crossing between vaults nobody listed settles and stays off the tape.
	strangerA, strangerB := key("stranger A"), key("stranger B")
	va, sa := openVault("stranger A", 10_000_000_000, 50_000_000_000)
	vb, sb := openVault("stranger B", 10_000_000_000, 50_000_000_000)
	fills := []perpmath.Fill{{MarketID: 1, Delta: 500_000, Price: 3_002 * perpmath.USD, Role: perpmath.Taker}}
	newCrossing(t, stepLeg(t, xonly(strangerA), va, sa, o, fills), stepLeg(t, xonly(strangerB), vb, sb, o, mirror(fills)), strangerA, strangerB, false).settle(t, client)
	if got := tape("/v1/perp/market/1/trades"); len(got) != 0 {
		t.Fatalf("unlisted crossing on the tape: %+v", got)
	}

	// USD single leg: trader A takes 0.01 ETH from a vault the listed maker signs.
	traderA := key("feed trader A")
	va, sa = openVault("feed A", 10_000_000_000, 50_000_000_000)
	vb, sb = openVault("feed B", 10_000_000_000, 50_000_000_000)
	usdFills := []perpmath.Fill{{MarketID: 1, Delta: 1_000_000, Price: 300_050_000_000, Role: perpmath.Taker}}
	usdCross := newCrossing(t, stepLeg(t, xonly(traderA), va, sa, o, usdFills), stepLeg(t, xonly(maker), vb, sb, o, mirror(usdFills)), traderA, maker, false)
	usdCross.settle(t, client)

	// The *-BTC pair: one step fills ETH and hedges it in BTC at the BTC mark.
	traderD := key("feed trader D")
	vc, sc := openVault("feed C", 10_000_000_000, 50_000_000_000)
	vd, sd := openVault("feed D", 10_000_000_000, 50_000_000_000)
	btcFills, err := perpmath.CrossEntry(perpmath.Fill{MarketID: 1, Delta: 2_000_000, Price: 3_001 * perpmath.USD, Role: perpmath.Taker}, btcMark, perpmath.Taker)
	must(t, err)
	btcCross := newCrossing(t, stepLeg(t, xonly(maker), vc, sc, o, btcFills), stepLeg(t, xonly(traderD), vd, sd, o, mirror(btcFills)), maker, traderD, true)
	btcCross.settle(t, client)
	// A settled crossing sent again settles again, and is on the tape once.
	usdCross.settle(t, client)

	// What the relay refuses.
	crossURL := relay.URL + "/v1/perp/cross"
	bad := usdCross.request(2)
	forged := *bad.CompletedA
	forged[40] ^= 1
	bad.CompletedA = &forged
	post(t, crossURL, bad, http.StatusBadRequest, nil)
	bad = usdCross.request(1)
	other := btcCross.adaptorB
	bad.AdaptorB = &other
	post(t, crossURL, bad, http.StatusBadRequest, nil)
	bad = usdCross.request(0)
	bad.Terms.B.Vault.Domain.Genesis[0] ^= 1
	post(t, crossURL, bad, http.StatusBadRequest, nil)
	bad = btcCross.request(0)
	bad.Terms.PricedInBTC = false
	post(t, crossURL, bad, http.StatusBadRequest, nil)
	bad = btcCross.request(0)
	bad.Terms.A.Step.Fills = bad.Terms.A.Step.Fills[:1]
	post(t, crossURL, bad, http.StatusBadRequest, nil)

	hedge := -btcFills[1].Delta
	if hedge <= 0 {
		t.Fatalf("BTC leg of a buy sells BTC: %+v", btcFills)
	}
	wantUSD := []perpfeed.Trade{
		{Price: "300100000000", Size: "2000000", Side: "buy"},
		{Price: "300050000000", Size: "1000000", Side: "buy"},
	}
	wantBTC := []perpfeed.Trade{{Price: ratio(t, 3_001*perpmath.USD, btcMark), Size: "2000000", Side: "buy"}}
	wantLeg := []perpfeed.Trade{{Price: strconv.FormatInt(btcMark, 10), Size: strconv.FormatInt(hedge, 10), Side: "sell"}}
	for path, want := range map[string][]perpfeed.Trade{
		"/v1/perp/market/1/trades":               wantUSD,
		"/v1/perp/market/1/trades?priced_in=BTC": wantBTC,
		"/v1/perp/market/0/trades":               wantLeg,
	} {
		got := tape(path)
		if len(got) != len(want) {
			t.Fatalf("%s: %+v, want %+v", path, got, want)
		}
		for k := range want {
			ts := got[k].TS
			got[k].TS = 0
			if got[k] != want[k] || ts < int64(step) || ts > time.Now().Unix() {
				t.Fatalf("%s trade %d: %+v at %d, want %+v", path, k, got[k], ts, want[k])
			}
		}
	}
	get(t, relay.URL+"/v1/perp/market/0/trades?priced_in=BTC", http.StatusBadRequest, nil)

	volume := new(big.Int).Add(notional(t, 1, 1_000_000, 300_050_000_000), notional(t, 1, 2_000_000, 3_001*perpmath.USD))
	get(t, pricesURL, http.StatusOK, &usd)
	if usd.Markets[1].VolumeUSD24h != volume.String() || usd.Markets[0].VolumeUSD24h != notional(t, 0, hedge, btcMark).String() {
		t.Fatalf("24h volume: ETH %s, BTC %s", usd.Markets[1].VolumeUSD24h, usd.Markets[0].VolumeUSD24h)
	}
	get(t, pricesURL+"?priced_in=BTC", http.StatusOK, &btc)
	if btc.Markets[0].VolumeUSD24h != notional(t, 1, 2_000_000, 3_001*perpmath.USD).String() {
		t.Fatalf("24h volume of ETH-BTC: %s", btc.Markets[0].VolumeUSD24h)
	}
	// The daily candle of the trades carries their base atoms, once a step of the
	// same day priced it.
	if day := int64(86_400); time.Now().Unix()/day == int64(step)/day {
		var c candlesAnswer
		get(t, relay.URL+"/v1/perp/market/1/candles?interval=86400&limit=1", http.StatusOK, &c)
		if len(c.Candles) != 1 || c.Candles[0].V != "3000000" {
			t.Fatalf("daily candle: %+v", c.Candles)
		}
	}
}
