package perpe2e

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmaker"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
)

// The quote engine prices a market against BTC from its own USD quotes, seqobd
// and the engine admit exactly the same synthetic quotes, inside the closed
// session collar too, and taking one fills the market and its BTC hedge in one
// atomic step at the quoted ratio.
func TestSyntheticQuoteFills(t *testing.T) {
	maker, trader := key("synthetic maker"), key("synthetic trader")
	view := writeView(t, t.TempDir(), relayView(feeds(btcMark, ethMark)))
	relay := startRelay(t, view, nil)
	o := perpmath.Oracle{Feeds: oracleOf(feeds(btcMark, ethMark))}
	vault, state := openVault("synthetic", 10_000_000_000, makerReserve)
	engine, err := perpmaker.NewEngine(perpmaker.Config{Genesis: genesis, Maker: xonly(maker), BudgetUSD: makerReserve * settleScale, MaxQuoteTTL: 120, Hedge: hedgeParams()})
	must(t, err)
	must(t, engine.OpenVault(vault, state))
	inv := engine.Inventory()
	btcUSD, err := inv.Quote(0, btcMark, halfSpread)
	must(t, err)

	publish := func(market uint8, side perprelay.Side, price int64) (perprelay.PerpQuote, error, int) {
		t.Helper()
		m, err := perpmath.Lookup(int(market))
		must(t, err)
		open := o.Feeds[int(market)].Open
		imr := m.IMRBPS
		if !open {
			imr *= 2
		}
		q := perprelay.PerpQuote{
			Maker: xonly(maker), MarketID: market, PricedInBTC: true, Side: side, PriceE8: price,
			SizeAtoms: 1_000_000, MaxIMRBPS: uint16(imr), SessionOpen: open, ExpiresAt: unix() + 60,
		}
		_, err = rand.Read(q.QuoteID[:])
		must(t, err)
		engineErr := engine.PublishQuote(vault.Domain.VaultID, q, o, unix())
		q.Signature = sign(t, maker, q.Digest(genesis))
		code, _ := call(t, http.MethodPost, fmt.Sprintf("%s/v1/perp/markets/%d/quotes", relay.URL, market), q)
		return q, engineErr, code
	}
	// Both sides of ETH-BTC, and both sides of a closed session market at the
	// edges of its collar in satoshis.
	ethUSD, err := inv.Quote(1, ethMark, halfSpread)
	must(t, err)
	eth, err := perpmaker.CrossPrices(1, ethUSD, btcUSD)
	must(t, err)
	closedUSD, err := inv.Quote(closedMarket, 100*perpmath.USD, halfSpread)
	must(t, err)
	closed, err := perpmaker.CrossPrices(closedMarket, closedUSD, btcUSD)
	must(t, err)
	lo, hi, err := perprelay.ClosedCollar(closedMarket, true, o)
	must(t, err)
	if closed.Bid < lo.Int64() || closed.Ask > hi.Int64() {
		t.Fatalf("closed session quote %+v outside [%s, %s]", closed, lo, hi)
	}
	var taken []perprelay.PerpQuote
	for _, c := range []struct {
		market uint8
		side   perprelay.Side
		price  int64
	}{
		{1, perprelay.Ask, eth.Ask},
		{1, perprelay.Bid, eth.Bid},
		{closedMarket, perprelay.Bid, lo.Int64()},
		{closedMarket, perprelay.Ask, hi.Int64()},
	} {
		q, engineErr, code := publish(c.market, c.side, c.price)
		if engineErr != nil || code != http.StatusOK {
			t.Fatalf("market %d side %d at %d sat: engine %v, seqobd %d", c.market, c.side, c.price, engineErr, code)
		}
		taken = append(taken, q)
	}
	// Outside the collar, or BTC against itself, neither admits the quote.
	for _, c := range []struct {
		market uint8
		price  int64
		want   error
	}{
		{closedMarket, lo.Int64() - 1, perprelay.ErrCollar},
		{closedMarket, hi.Int64() + 1, perprelay.ErrCollar},
		{0, 100_000_000, perprelay.ErrMarket},
	} {
		if _, engineErr, code := publish(c.market, perprelay.Bid, c.price); !errors.Is(engineErr, c.want) || code != http.StatusBadRequest {
			t.Fatalf("market %d at %d sat: engine %v, seqobd %d", c.market, c.price, engineErr, code)
		}
	}
	var listed struct{ Quotes []perprelay.PerpQuote }
	get(t, relay.URL+"/v1/perp/markets/1/quotes", http.StatusOK, &listed)
	if len(listed.Quotes) != 2 || listed.Quotes[0] != taken[1] || listed.Quotes[1] != taken[0] {
		t.Fatalf("ETH-BTC book %+v", listed.Quotes)
	}

	// Take each quote in turn. The BTC leg trades at the BTC mark, in exactly the
	// quantity that hedges the market leg, and the USD leg rounds for the maker.
	prev := state
	for _, q := range taken {
		p, err := engine.BeginFill(perpmaker.FillRequest{VaultID: vault.Domain.VaultID, QuoteID: q.QuoteID, Size: q.SizeAtoms, Step: perpmath.Step{Time: uint32(unix())}}, o, unix())
		must(t, err)
		if len(p.Step.Fills) != 2 {
			t.Fatalf("one leg for %+v", q)
		}
		base, hedge := p.Step.Fills[0], p.Step.Fills[1]
		implied := new(big.Int).Mul(big.NewInt(q.PriceE8), big.NewInt(btcMark))
		rem := new(big.Int)
		implied.QuoRem(implied, big.NewInt(perpmath.USD), rem)
		if q.Side == perprelay.Ask && rem.Sign() != 0 {
			implied.Add(implied, big.NewInt(1))
		}
		want, err := perpmath.Hedge(int(q.MarketID), base.Delta, base.Price, btcMark)
		must(t, err)
		if base.MarketID != int(q.MarketID) || base.Price != implied.Int64() || hedge.MarketID != 0 || hedge.Price != btcMark ||
			hedge.Delta != want || (base.Delta > 0) != (q.Side == perprelay.Ask) {
			t.Fatalf("fills of %+v: %+v", q, p.Step.Fills)
		}
		fee, err := perpmath.Fee(p.Step.Fills, settleScale, feeBPS)
		must(t, err)
		if p.Fee != fee.Uint64() {
			t.Fatalf("fee %d, want the single composite fee %s", p.Fee, fee)
		}
		sig, err := engine.CommitFill(vault.Domain.VaultID, p.Digest,
			func(d [32]byte) bool { return verify(xonly(trader), d, sign(t, trader, d)) },
			func(d [32]byte) ([64]byte, error) { return sign(t, maker, d), nil }, unix())
		must(t, err)
		if !verify(xonly(maker), p.Digest, sig) || p.Next.Seq != prev.Seq+1 {
			t.Fatal("maker signature or sequence")
		}
		must(t, vault.Validate(p.Next))
		prev = p.Next
	}
	// Each market's bid and ask were taken in equal size, so the maker is flat in
	// them and holds only the rounding of the BTC hedges.
	for _, id := range []int{1, closedMarket} {
		if net, err := inv.Net(id); err != nil || net.Sign() != 0 {
			t.Fatalf("market %d net %v %v", id, net, err)
		}
	}
	net, err := inv.Net(0)
	must(t, err)
	if net.CmpAbs(big.NewInt(hedgeConfig.Threshold)) > 0 || len(inv.Rebalances()) != 0 {
		t.Fatalf("BTC net %s, rebalances %+v", net, inv.Rebalances())
	}
	reserved, free, err := engine.Reserved(vault.Domain.VaultID, o, unix())
	must(t, err)
	if reserved != 0 || free.Sign() <= 0 {
		t.Fatalf("reserve after every quote was taken: %d held, %s free", reserved, free)
	}
}
