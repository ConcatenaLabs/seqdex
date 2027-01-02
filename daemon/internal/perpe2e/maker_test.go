package perpe2e

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/aejkcs50/seqdex/daemon/internal/perpmakerd"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpfeed"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmaker"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

const (
	makerReserve = 50_000_000_000 // $50,000 in 6 decimal atoms
	makerSize    = 2_000_000      // 0.02 ETH, the most one fill may take
	halfSpread   = 10
)

var hedgeConfig = perpmakerd.HedgeConfig{FullSkewQty: makerSize, MaxSkewBPS: 5, Threshold: 100_000, MaxRebalanceStep: 1_000_000}

func hedgeParams() (out [perpmath.MarketCount]perpmaker.HedgeParams) {
	for id := range out {
		out[id] = perpmaker.HedgeParams{
			FullSkewQty: hedgeConfig.FullSkewQty, MaxSkewBps: hedgeConfig.MaxSkewBPS,
			Threshold: hedgeConfig.Threshold, MaxRebalanceStep: hedgeConfig.MaxRebalanceStep,
		}
	}
	return out
}

// keyFile writes a signing key as the clearing maker reads it.
func keyFile(t testing.TB, dir string, k *btcec.PrivateKey) string {
	t.Helper()
	path := filepath.Join(dir, "maker.key")
	secret := k.Key.Bytes()
	must(t, os.WriteFile(path, []byte(hex.EncodeToString(secret[:])+"\n"), 0o600))
	return path
}

func writeChain(t testing.TB, path string, v perpmakerd.ChainView) {
	t.Helper()
	data, err := json.Marshal(v)
	must(t, err)
	must(t, os.WriteFile(path+".tmp", data, 0o600))
	must(t, os.Rename(path+".tmp", path))
}

// broadcasts records the challenges the daemon hands to its broadcaster.
type broadcasts struct {
	mu      sync.Mutex
	actions []perprelay.ChallengeAction
}

func (b *broadcasts) Broadcast(_ context.Context, a perprelay.ChallengeAction) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.actions = append(b.actions, a)
	return nil
}

func (b *broadcasts) take() []perprelay.ChallengeAction {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.actions
	b.actions = nil
	return out
}

type vaultAt struct {
	vault perpmath.Vault
	state perpmath.VaultState
}

// replica rebuilds a maker's inventory from co-signed states alone.
func replica(t testing.TB, maker [32]byte, vaults ...vaultAt) *perpmaker.Inventory {
	t.Helper()
	e, err := perpmaker.NewEngine(perpmaker.Config{Genesis: genesis, Maker: maker, BudgetUSD: perpmath.MaxMoney, Hedge: hedgeParams()})
	must(t, err)
	for _, v := range vaults {
		must(t, e.OpenVault(v.vault, v.state))
	}
	return e.Inventory()
}

// makerQuotes returns the maker's bid and ask of a market made against a state.
func makerQuotes(t testing.TB, relay string, maker [32]byte, market uint8, seq uint64) (bid, ask perprelay.PerpQuote) {
	t.Helper()
	var list struct {
		MarketID uint8                 `json:"market_id"`
		Quotes   []perprelay.PerpQuote `json:"quotes"`
	}
	get(t, fmt.Sprintf("%s/v1/perp/markets/%d/quotes", relay, market), http.StatusOK, &list)
	found := 0
	for _, q := range list.Quotes {
		if q.Maker != maker || q.StateSeqHint != seq || q.PricedInBTC {
			continue
		}
		found++
		if q.Side == perprelay.Bid {
			bid = q
		} else {
			ask = q
		}
	}
	if found != 2 || bid.Side != perprelay.Bid || ask.Side != perprelay.Ask {
		t.Fatalf("market %d: %d quotes of the maker at state %d", market, found, seq)
	}
	return bid, ask
}

// roundTrip sends a value through JSON, as between two parties.
func roundTrip[T any](t testing.TB, v T) T {
	t.Helper()
	data, err := json.Marshal(v)
	must(t, err)
	var out T
	must(t, json.Unmarshal(data, &out))
	return out
}

// clientJSON sends terms through JSON as a client that writes every empty list
// as [] does, a browser among them. Go writes a nil slice as null.
func clientJSON(t testing.TB, terms perprelay.CrossTerms) perprelay.CrossTerms {
	t.Helper()
	for _, leg := range []*perprelay.Leg{&terms.A, &terms.B} {
		if leg.Vault.Aux == nil {
			leg.Vault.Aux = []perpmath.Collateral{}
		}
		for _, s := range []*perpmath.VaultState{&leg.Prev, &leg.Next} {
			if s.Aux == nil {
				s.Aux = []perpmath.Auxiliary{}
			}
			if s.Positions == nil {
				s.Positions = []perpmath.Position{}
			}
		}
	}
	return roundTrip(t, terms)
}

// makerRig is one clearing maker: its daemon for vault A, publishing to a seqobd
// that follows an oracle quorum and tapes the maker's crossings, and its quote
// engine for vault B. The daemon reads the same relay view file as seqobd.
type makerRig struct {
	maker, traderA, traderB *btcec.PrivateKey
	view, chain             string
	relay                   *relayNode
	oracle                  perpmath.Oracle
	cfg                     perpmakerd.Config
	daemon                  *perpmakerd.Daemon
	tower                   *broadcasts
	vaultA, vaultB          perpmath.Vault
	stateA, stateB          perpmath.VaultState
	engine                  *perpmaker.Engine
	client                  *perpmakerd.Client
}

func newMakerRig(t testing.TB, dir string) *makerRig {
	t.Helper()
	r := &makerRig{maker: key("maker"), traderA: key("maker trader A"), traderB: key("maker trader B"), tower: &broadcasts{}}
	q := newQuorum(t)
	q.round(minute(), feeds(btcMark, ethMark))
	feedCfg := q.config(xonly(r.maker))
	r.view = writeView(t, dir, relayView(feeds(btcMark, ethMark)))
	r.relay = startRelay(t, r.view, &feedCfg)
	r.oracle = perpmath.Oracle{Feeds: oracleOf(feeds(btcMark, ethMark))}

	r.vaultA, r.stateA = openVault("maker A", 10_000_000_000, makerReserve)
	traderKey := xonly(r.traderA)
	r.chain = filepath.Join(dir, "chain.json")
	writeChain(t, r.chain, perpmakerd.ChainView{Genesis: genesisHex})
	r.cfg = perpmakerd.Config{
		RelayURL: r.relay.URL, Genesis: genesisHex, SignerKeyPath: keyFile(t, dir, r.maker), OracleFile: r.view,
		ChainFile: r.chain, SettleAsset: hex.EncodeToString([]byte("a 6 decimal USD settlement asset")),
		SettleScale: settleScale, ReserveAtoms: makerReserve, LiqBondAtoms: liqBond, Collateral: perprelay.CollateralUSDC,
		FeeBPS: feeBPS, SizeAtoms: makerSize, HalfSpreadBPS: halfSpread, Hedge: hedgeConfig,
		TickMS: 60_000, TimeoutMS: 5_000, TTLSeconds: 120,
		Vault: &perpmakerd.VaultConfig{
			ID: hex.EncodeToString(r.vaultA.Domain.VaultID[:]), Epoch: r.vaultA.Domain.Epoch,
			TraderKey: hex.EncodeToString(traderKey[:]), State: r.stateA,
		},
	}
	must(t, r.cfg.Validate())
	var err error
	r.daemon, err = perpmakerd.New(r.cfg, perpmakerd.Options{Observer: perpmakerd.FileObserver(r.chain), Broadcaster: r.tower})
	must(t, err)

	r.vaultB, r.stateB = openVault("maker B", 10_000_000_000, makerReserve)
	r.engine, err = perpmaker.NewEngine(perpmaker.Config{
		Genesis: genesis, Maker: xonly(r.maker), BudgetUSD: makerReserve * settleScale, FillTTL: 120, Hedge: hedgeParams(),
	})
	must(t, err)
	must(t, r.engine.OpenVault(r.vaultB, r.stateB))
	r.client, err = perpmakerd.NewClient(r.relay.URL, 5*time.Second)
	must(t, err)
	return r
}

// takeAsk has trader A take the maker's whole ETH ask, as listed by a relay, from
// the daemon's vault.
func (r *makerRig) takeAsk(t testing.TB, ctx context.Context, relay string, seq uint64) (perprelay.Checkpoint, perpmaker.Proposal) {
	t.Helper()
	_, ask := makerQuotes(t, relay, xonly(r.maker), 1, seq)
	fill := perpmaker.FillRequest{VaultID: r.vaultA.Domain.VaultID, QuoteID: ask.QuoteID, Size: ask.SizeAtoms, Step: perpmath.Step{Time: uint32(unix())}}
	proposal, err := r.daemon.EvaluateFill(ctx, fill)
	must(t, err)
	cp, err := r.daemon.Fill(ctx, fill, sign(t, r.traderA, proposal.Digest))
	must(t, err)
	return cp, proposal
}

// makerCross settles one exchange between the daemon's vault (leg A, whose trader
// takes and holds the adaptor secret) and a vault the same maker clears through
// its quote engine (leg B). Both parties and the relay verify every step.
func makerCross(t testing.TB, d *perpmakerd.Daemon, engine *perpmaker.Engine, client *perpmakerd.Client,
	a, b perprelay.Leg, traderA, traderB, maker *btcec.PrivateKey, pricedInBTC bool) (cpA, cpB perprelay.Checkpoint) {
	t.Helper()
	ctx := withTimeout(t, 20*time.Second)
	o := perpmath.Oracle{Feeds: oracleOf(feeds(btcMark, ethMark))}
	terms := perprelay.CrossTerms{MarketID: 1, PricedInBTC: pricedInBTC, A: a, B: b, ExpiresAt: unix() + 60}
	secret, point := adaptorSecret(t)
	terms.Point = point
	terms = clientJSON(t, terms)

	session, err := d.EvaluateCross(ctx, terms, testOps{})
	must(t, err)
	hold, err := engine.BeginCross(b.Vault.Domain.VaultID, xonly(traderB), terms, o, testOps{}, unix())
	must(t, err)
	da, db := session.Digests()
	pending, err := client.SubmitCross(ctx, perpmakerd.CrossRequest{Terms: terms})
	must(t, err)
	if pending.State != "pending" || pending.DigestA != hex.EncodeToString(da[:]) || pending.DigestB != hex.EncodeToString(db[:]) {
		t.Fatalf("relay digests %+v", pending)
	}

	adaptorA := adaptorSign(t, traderA, da, point)
	var adaptorB perprelay.AdaptorSig
	must(t, engine.LockCross(hold, adaptorA, func(digest [32]byte, p perprelay.AdaptorPoint) (perprelay.AdaptorSig, error) {
		if digest != db || p != point {
			return perprelay.AdaptorSig{}, errors.New("asked to sign another step")
		}
		adaptorB = adaptorSign(t, maker, digest, p)
		return adaptorB, nil
	}, unix()))
	must(t, session.LockLegA(adaptorA, unix()))
	must(t, session.LockLegB(func([32]byte, perprelay.AdaptorPoint) (perprelay.AdaptorSig, error) { return adaptorB, nil }, unix()))
	locked, err := client.SubmitCross(ctx, perpmakerd.CrossRequest{Terms: terms, AdaptorA: &adaptorA, AdaptorB: &adaptorB})
	must(t, err)
	if locked.State != "locked" {
		t.Fatalf("relay state %q", locked.State)
	}

	completedA, err := testOps{}.Adapt(adaptorA, secret)
	must(t, err)
	settled, err := client.SubmitCross(ctx, perpmakerd.CrossRequest{Terms: terms, AdaptorA: &adaptorA, AdaptorB: &adaptorB, CompletedA: &completedA})
	must(t, err)
	completedB, err := session.Settle(completedA, unix())
	must(t, err)
	if settled.State != "settled" || *settled.CompletedB != completedB {
		t.Fatalf("relay settled %+v", settled)
	}
	cpA, err = d.CommitCross(session, sign(t, maker, da))
	must(t, err)
	cpB, engineB, err := engine.CommitCross(hold, completedA, sign(t, traderB, db), unix())
	must(t, err)
	if engineB != completedB || cpA.SigT != completedA || cpB.SigL != completedB || cpA.StateDigest != da || cpB.StateDigest != db {
		t.Fatal("checkpoints do not carry the completed signatures")
	}
	for _, cp := range []struct {
		c             perprelay.Checkpoint
		trader, maker [32]byte
		vault         perpmath.Vault
	}{{cpA, xonly(traderA), xonly(maker), a.Vault}, {cpB, xonly(traderB), xonly(maker), b.Vault}} {
		digest, err := cp.c.State.Commitment(cp.vault.Domain)
		must(t, err)
		if digest != cp.c.StateDigest || !verify(cp.trader, digest, cp.c.SigT) || !verify(cp.maker, digest, cp.c.SigL) {
			t.Fatal("checkpoint is not co-signed")
		}
		must(t, cp.vault.Validate(cp.c.State))
	}
	return cpA, cpB
}

// The clearing maker daemon quotes every market into seqobd; the quotes reach a
// second relay over the mesh, where a trader takes one; the inventory skews the
// next quotes; the same maker clears a USD crossing and a synthetic ETH-BTC
// crossing between two of its vaults through seqobd, which tapes them; and the
// co-signed states alone account for the maker's net exposure and hedge.
func TestMakerQuotesCrossesAndHedges(t *testing.T) {
	dir := t.TempDir()
	r := newMakerRig(t, dir)
	maker, traderA, traderB := r.maker, r.traderA, r.traderB
	relayA, relayB, o, d, tower, cfg, chain := r.relay, startRelay(t, r.view, nil), r.oracle, r.daemon, r.tower, r.cfg, r.chain
	vaultA, stateA, vaultB, stateB, engine, client := r.vaultA, r.stateA, r.vaultB, r.stateB, r.engine, r.client
	ctx := withTimeout(t, 60*time.Second)
	must(t, d.Tick(ctx))

	// One clearing offer and a two-sided quote in every market, each valid on its
	// own signature against the medians, at the flat inventory's prices.
	var makers struct {
		Makers []perprelay.ClearingVaultOffer
	}
	get(t, relayA.URL+"/v1/perp/makers", http.StatusOK, &makers)
	if len(makers.Makers) != 1 || makers.Makers[0].Maker != xonly(maker) || makers.Makers[0].ReserveAtoms != makerReserve {
		t.Fatalf("makers %+v", makers.Makers)
	}
	policy := perprelay.Policy{Genesis: genesis, Verifier: relaymesh.VerifierFunc(verify)}
	must(t, policy.ValidateOffer(&makers.Makers[0], unix()))
	flat := replica(t, xonly(maker), vaultAt{vaultA, stateA})
	for id := 0; id < perpmath.MarketCount; id++ {
		bid, ask := makerQuotes(t, relayA.URL, xonly(maker), uint8(id), 0)
		want, err := flat.Quote(id, o.Feeds[id].Mark, halfSpread)
		must(t, err)
		if bid.PriceE8 != want.Bid || ask.PriceE8 != want.Ask || bid.SessionOpen != (id != closedMarket) {
			t.Fatalf("market %d quoted %d/%d, want %d/%d", id, bid.PriceE8, ask.PriceE8, want.Bid, want.Ask)
		}
		for _, q := range []perprelay.PerpQuote{bid, ask} {
			must(t, policy.ValidateQuote(&q, o, unix()))
		}
	}

	// The quotes reach relay B over the mesh, and a trader takes the ETH ask there.
	topics := []relaymesh.Topic{perprelay.MakersTopic(genesis), relaymesh.PerpQuotesTopic(genesis, 1)}
	a := startPeer(t, "maker A", relayA.URL, topics)
	startPeer(t, "maker B", relayB.URL, topics, a)
	until := time.Now().Add(20 * time.Second)
	for !sameBook(t, relayA, relayB, topics) {
		if time.Now().After(until) {
			t.Fatal("quotes did not reach relay B")
		}
		for _, topic := range topics {
			a.announce(t, topic)
		}
		time.Sleep(500 * time.Millisecond)
	}
	_, ask := makerQuotes(t, relayB.URL, xonly(maker), 1, 0)
	cp1, proposal := r.takeAsk(t, ctx, relayB.URL, 0)
	if cp1.StateSeq != 1 || cp1.StateDigest != proposal.Digest || !verify(xonly(maker), cp1.StateDigest, cp1.SigL) ||
		!reflect.DeepEqual(cp1.State.Positions, []perpmath.Position{{MarketID: 1, Quantity: makerSize, EntryPrice: ask.PriceE8, EntryFunding: cp1.State.Positions[0].EntryFunding}}) {
		t.Fatalf("quote fill checkpoint %+v", cp1)
	}
	fee, err := perpmath.Fee(proposal.Step.Fills, settleScale, feeBPS)
	must(t, err)
	if cp1.State.Fees-stateA.Fees != fee.Uint64() || stateA.Trader-cp1.State.Trader != fee.Uint64() {
		t.Fatalf("fee of %s not charged to the trader: %+v", fee, cp1.State)
	}
	must(t, vaultA.Validate(cp1.State))

	// Short the fill, the maker raises both prices by its full skew.
	must(t, d.Tick(ctx))
	short := replica(t, xonly(maker), vaultAt{vaultA, cp1.State})
	want, err := short.Quote(1, ethMark, halfSpread)
	must(t, err)
	bid1, ask1 := makerQuotes(t, relayA.URL, xonly(maker), 1, 1)
	if bid1.PriceE8 != want.Bid || ask1.PriceE8 != want.Ask || ask1.PriceE8 <= ask.PriceE8 {
		t.Fatalf("skewed ETH %d/%d, want %d/%d above %d", bid1.PriceE8, ask1.PriceE8, want.Bid, want.Ask, ask.PriceE8)
	}
	if skew, err := short.Skew(1); err != nil || skew.AskBps != hedgeConfig.MaxSkewBPS {
		t.Fatalf("skew %+v %v", skew, err)
	}

	// USD crossing: trader A takes 0.01 ETH at the maker's ask from trader B,
	// whose vault the maker clears through its engine.
	usdFills := []perpmath.Fill{{MarketID: 1, Delta: 1_000_000, Price: ask1.PriceE8, Role: perpmath.Taker}}
	cpA2, cpB2 := makerCross(t, d, engine, client,
		stepLeg(t, xonly(traderA), vaultA, cp1.State, o, usdFills), stepLeg(t, xonly(maker), vaultB, stateB, o, mirror(usdFills)),
		traderA, traderB, maker, false)

	// ETH-BTC: the daemon prices each leg at its own skewed quote.
	prices := replica(t, xonly(maker), vaultAt{vaultA, cpA2.State})
	ethQuote, err := prices.Quote(1, ethMark, halfSpread)
	must(t, err)
	btcQuote, err := prices.Quote(0, btcMark, halfSpread)
	must(t, err)
	btcFills, err := perpmath.CrossEntry(perpmath.Fill{MarketID: 1, Delta: 1_000_000, Price: ethQuote.Ask, Role: perpmath.Taker}, btcQuote.Bid, perpmath.Taker)
	must(t, err)
	must(t, perpmaker.CheckQuotedCross(btcFills))
	cpA3, cpB3 := makerCross(t, d, engine, client,
		stepLeg(t, xonly(traderA), vaultA, cpA2.State, o, btcFills), stepLeg(t, xonly(maker), vaultB, cpB2.State, o, mirror(btcFills)),
		traderA, traderB, maker, true)
	if cpA3.StateSeq != 3 || cpB3.StateSeq != 2 {
		t.Fatalf("sequences %d and %d", cpA3.StateSeq, cpB3.StateSeq)
	}

	// The tape of relay A: each crossing once, the pair in BTC beside its legs.
	hedge := -btcFills[1].Delta
	tape := func(path string) []perpfeed.Trade {
		var a tradesAnswer
		get(t, relayA.URL+path, http.StatusOK, &a)
		for j := range a.Trades {
			a.Trades[j].TS = 0
		}
		return a.Trades
	}
	for path, want := range map[string][]perpfeed.Trade{
		"/v1/perp/market/1/trades": {
			{Price: fmt.Sprint(ethQuote.Ask), Size: "1000000", Side: "buy"},
			{Price: fmt.Sprint(ask1.PriceE8), Size: "1000000", Side: "buy"},
		},
		"/v1/perp/market/1/trades?priced_in=BTC": {{Price: ratio(t, ethQuote.Ask, btcQuote.Bid), Size: "1000000", Side: "buy"}},
		"/v1/perp/market/0/trades":               {{Price: fmt.Sprint(btcQuote.Bid), Size: fmt.Sprint(hedge), Side: "sell"}},
	} {
		if got := tape(path); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: %+v, want %+v", path, got, want)
		}
	}

	// Accounting from the co-signed states: the crossings leave the maker flat, so
	// its net exposure is the quote fill alone and its hedge buys that back.
	both := replica(t, xonly(maker), vaultAt{vaultA, cpA3.State}, vaultAt{vaultB, cpB3.State})
	for id, wantNet := range map[int]int64{0: 0, 1: -makerSize} {
		net, err := both.Net(id)
		must(t, err)
		if net.Int64() != wantNet {
			t.Fatalf("market %d: net %s, want %d", id, net, wantNet)
		}
	}
	if got := both.Rebalances(); !reflect.DeepEqual(got, []perpmaker.Rebalance{{MarketID: 1, Direction: perpmaker.Buy, TargetQty: hedgeConfig.MaxRebalanceStep}}) {
		t.Fatalf("rebalances %+v", got)
	}
	// The daemon knows vault A only, and quotes from it: long the BTC hedge its
	// trader sold, short all the ETH its trader bought.
	must(t, d.Tick(ctx))
	alone := replica(t, xonly(maker), vaultAt{vaultA, cpA3.State})
	for _, id := range []int{0, 1} {
		want, err := alone.Quote(id, o.Feeds[id].Mark, halfSpread)
		must(t, err)
		bid, ask := makerQuotes(t, relayA.URL, xonly(maker), uint8(id), cpA3.StateSeq)
		if bid.PriceE8 != want.Bid || ask.PriceE8 != want.Ask {
			t.Fatalf("market %d after crossings: %d/%d, want %d/%d", id, bid.PriceE8, ask.PriceE8, want.Bid, want.Ask)
		}
	}
	if net, _ := alone.Net(0); net.Int64() != hedge {
		t.Fatalf("BTC net of vault A %s, want %d", net, hedge)
	}

	// Restarting from the latest co-signed state takes up where it left off.
	cfg.Vault.State, cfg.Vault.SigT, cfg.Vault.SigL = cpA3.State, cpA3.SigT, cpA3.SigL
	must(t, cfg.Validate())
	restarted, err := perpmakerd.New(cfg, perpmakerd.Options{Observer: perpmakerd.FileObserver(chain)})
	must(t, err)
	must(t, restarted.Tick(ctx))
	if len(tower.take()) != 0 {
		t.Fatal("challenge without a contest")
	}
}
