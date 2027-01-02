package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"math/big"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"

	"github.com/aejkcs50/seqdex/daemon/internal/perpmakerd"
	"github.com/aejkcs50/seqdex/daemon/pkg/griefing"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmaker"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

// Each action runs once, without starting a competing publication loop.
// Reads are untrusted observations, never a source of admission decisions.
type relayAction struct {
	makers, locks      bool
	market             string
	lock, cross, other string
}

func (a *relayAction) flags(f *flag.FlagSet) {
	f.BoolVar(&a.makers, "makers", false, "list relay makers as JSON")
	f.StringVar(&a.market, "quotes", "", "list relay quotes for one market ID")
	f.BoolVar(&a.locks, "locks", false, "list open relay locks as JSON")
	f.StringVar(&a.lock, "lock", "", "post a signed lock notice JSON file")
	f.StringVar(&a.cross, "cross", "", "submit a cross request JSON file for the configured vault")
	f.StringVar(&a.other, "cosignature", "", "other local signature in hex for a completed cross")
}

func (a relayAction) requested() bool {
	return a.makers || a.market != "" || a.locks || a.lock != "" || a.cross != "" || a.other != ""
}

func readRequest(path string, dst any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return decodeRequest(f, dst)
}

func decodeRequest(f io.Reader, dst any) error {
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return err
	}
	if len(data) > limit {
		return perprelay.ErrEncoding
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' || !utf8.Valid(data) || !json.Valid(data) {
		return perprelay.ErrEncoding
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	shape := json.NewDecoder(bytes.NewReader(data))
	shape.UseNumber()
	if !requestShape(shape, reflect.TypeOf(dst).Elem()) {
		return perprelay.ErrEncoding
	}
	return nil
}

// After typed decoding, reject ambiguities encoding/json otherwise accepts.
// In particular, fixed byte arrays must never be silently padded or truncated.
func requestShape(d *json.Decoder, typ reflect.Type) bool {
	token, err := d.Token()
	if err != nil {
		return false
	}
	if token == nil {
		return typ.Kind() == reflect.Slice && typ.Elem().Kind() != reflect.Uint8
	}
	if typ.Kind() == reflect.Ptr {
		typ = typ.Elem()
	}
	switch token {
	case json.Delim('{'):
		// The saved admission view also contains a map keyed by market ID.
		if typ.Kind() == reflect.Map {
			seen := make(map[string]bool)
			for d.More() {
				key, err := d.Token()
				if err != nil {
					return false
				}
				name := key.(string)
				id, err := strconv.Atoi(name)
				if err != nil || strconv.Itoa(id) != name || seen[name] || !requestShape(d, typ.Elem()) {
					return false
				}
				seen[name] = true
			}
			break
		}
		if typ.Kind() != reflect.Struct {
			return false
		}
		fields := make(map[string]reflect.Type)
		for _, field := range reflect.VisibleFields(typ) {
			name := strings.Split(field.Tag.Get("json"), ",")[0]
			if name == "" {
				name = field.Name
			}
			fields[strings.ToLower(name)] = field.Type
		}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return false
			}
			name := strings.ToLower(key.(string))
			field := fields[name]
			if field == nil || !requestShape(d, field) {
				return false
			}
			delete(fields, name)
		}
	case json.Delim('['):
		if typ.Kind() != reflect.Array && typ.Kind() != reflect.Slice {
			return false
		}
		n := 0
		for d.More() {
			if !requestShape(d, typ.Elem()) {
				return false
			}
			n++
		}
		if typ.Kind() == reflect.Array && n != typ.Len() {
			return false
		}
	default:
		return true
	}
	_, err = d.Token()
	return err == nil
}

func (a relayAction) run(ctx context.Context, c perpmakerd.Config, g *chainGuard, out io.Writer) error {
	count := 0
	for _, on := range []bool{a.makers, a.market != "", a.locks, a.lock != "", a.cross != ""} {
		if on {
			count++
		}
	}
	if count != 1 || (a.other != "" && a.cross == "") {
		return errors.New("select one relay action")
	}
	if c.TimeoutMS <= 0 || c.TimeoutMS > 300000 {
		return perprelay.ErrConfig
	}
	client, err := perpmakerd.NewClient(c.RelayURL, time.Duration(c.TimeoutMS)*time.Millisecond)
	if err != nil {
		return err
	}
	var data any
	switch {
	case a.makers:
		data, err = client.GetMakers(ctx)
	case a.market != "":
		market, errParse := strconv.ParseUint(a.market, 10, 8)
		if errParse != nil || market >= uint64(perpmath.MarketCount) {
			return perprelay.ErrMarket
		}
		data, err = client.GetQuotes(ctx, uint8(market))
	case a.locks:
		data, err = client.GetLocks(ctx)
	case a.lock != "":
		var n griefing.LockNotice
		if err := readRequest(a.lock, &n); err != nil {
			return err
		}
		err = client.PostLock(ctx, n)
		data = n
	case a.cross != "":
		return a.submit(ctx, c, g, client, out)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(data)
}

func unixNow() uint64 { return uint64(time.Now().Unix()) }

// Use the same signed starting state, budget and hedge limits as publication.
func crossEngine(c perpmakerd.Config, keys perprelay.VaultEpoch) (*perpmaker.Engine, error) {
	genesis, err := relaymesh.ParseGenesis(c.Genesis)
	if err != nil {
		return nil, err
	}
	cfg := perpmaker.Config{Genesis: genesis, Maker: keys.ClearKey, BudgetUSD: int64(c.ReserveAtoms) * c.SettleScale, FillTTL: c.TTLSeconds}
	h := c.Hedge
	for i := range cfg.Hedge {
		cfg.Hedge[i] = perpmaker.HedgeParams{FullSkewQty: h.FullSkewQty, MaxSkewBps: h.MaxSkewBPS, Threshold: h.Threshold, MaxRebalanceStep: h.MaxRebalanceStep}
	}
	e, err := perpmaker.NewEngine(cfg)
	if err != nil {
		return nil, err
	}
	s := c.Vault.State
	v := perpmath.Vault{
		Domain:      perpmath.Domain{Genesis: genesis, VaultID: keys.VaultID, Epoch: keys.Epoch},
		SettleScale: c.SettleScale, FeeBPS: int64(c.FeeBPS), LiquidationBond: c.LiqBondAtoms, Total: s.Trader + s.Reserve + s.Fees,
	}
	return e, e.OpenVault(v, s)
}

// The operator supplies signatures. No HTTP reply authorizes a state update.
// Keep the checkpoint in the result even if the relay loses its response.
func (a relayAction) submit(ctx context.Context, c perpmakerd.Config, g *chainGuard, client *perpmakerd.Client, out io.Writer) error {
	if c.Vault == nil || g == nil {
		return perpmaker.ErrVault
	}
	var req perpmakerd.CrossRequest
	if err := readRequest(a.cross, &req); err != nil {
		return err
	}
	localA := req.Terms.A.Vault.Domain.VaultID == g.local.VaultID
	if (req.AdaptorB != nil && req.AdaptorA == nil) || (req.AdaptorA != nil && req.AdaptorB == nil && !localA) {
		return perprelay.ErrLegOrder
	}
	hold, err := heldPair(g.hold, req, localA)
	if err != nil {
		return err
	}
	if hold.At != 0 {
		hold.Policy.apply(&c)
	}
	if err := c.Validate(); err != nil {
		return err
	}
	at, view := hold.At, hold.View
	id := g.local.VaultID
	// Recheck chain state even on a retry. Recovery can still return a
	// valid checkpoint if a contest or outage prevents transmission.
	relayErr := g.checkVault(ctx)
	if at == 0 {
		if relayErr != nil {
			return relayErr
		}
		view, err = g.Snapshot(ctx)
		if err != nil {
			return err
		}
		at = unixNow()
	}
	e, err := crossEngine(c, g.local)
	if err != nil {
		return err
	}
	if err := checkTerms(c, id, req.Terms, e.Inventory(), view, at); err != nil {
		return err
	}
	x, err := e.BeginCross(g.local.VaultID, g.local.TraderKey, req.Terms, perpmath.Oracle{Feeds: view.Feeds}, adaptorOps{}, at)
	if err != nil {
		return err
	}
	defer e.AbortCross(x)
	var result struct {
		perpmakerd.CrossResult
		Checkpoint *perprelay.Checkpoint `json:"checkpoint,omitempty"`
	}
	if req.AdaptorA != nil {
		local := req.Terms.B
		if localA {
			local = req.Terms.A
		}
		digest, err := local.Next.Commitment(local.Vault.Domain)
		if err != nil {
			return err
		}
		if hold.At != 0 && hold.Successor != digest {
			return perprelay.ErrCheckpoint
		}
		// Persist a verified local A before any operation involving B. A
		// remote A alone cannot reserve the local vault across restarts.
		if localA && !(adaptorOps{}).VerifyAdaptor(local.Signer, digest, req.Terms.Point, *req.AdaptorA) {
			return perprelay.ErrAdaptor
		}
		if !localA {
			if err := lockPair(e, x, req, at); err != nil {
				return err
			}
		}
		if hold.At == 0 {
			hold.View, hold.At, hold.Successor, hold.Policy = view, at, digest, policyFor(c)
			hold.View.Evidence = nil
			if err := hold.save(g.hold); err != nil {
				return err
			}
		}
		if req.AdaptorB == nil {
			if req.CompletedA != nil || a.other != "" {
				return perprelay.ErrLegOrder
			}
			if relayErr != nil {
				return relayErr
			}
			result.State = "held"
			result.DigestA = hex.EncodeToString(digest[:])
			return json.NewEncoder(out).Encode(result)
		}
		if localA {
			if err := lockPair(e, x, req, at); err != nil {
				return err
			}
		}
	}
	if (req.CompletedA != nil && req.AdaptorB == nil) || (req.CompletedA != nil) != (a.other != "") {
		return perprelay.ErrLegOrder
	}
	var completedB [64]byte
	if req.CompletedA != nil {
		var other [64]byte
		if len(a.other) != 128 {
			return perprelay.ErrSignature
		}
		if _, err := hex.Decode(other[:], []byte(a.other)); err != nil {
			return perprelay.ErrSignature
		}
		cp, b, err := e.CommitCross(x, *req.CompletedA, other, unixNow())
		if err != nil {
			return err
		}
		result.Checkpoint = &cp
		completedB = b
	}
	if relayErr != nil {
		err = relayErr
	} else if unixNow() >= req.Terms.ExpiresAt {
		err = perprelay.ErrExpired
	} else {
		result.CrossResult, err = client.SubmitCross(ctx, req)
	}
	if err == nil && req.CompletedA != nil && *result.CompletedB != completedB {
		err = perpmakerd.ErrResponse
		result.CrossResult = perpmakerd.CrossResult{}
	}
	if err != nil && result.Checkpoint == nil {
		return err
	}
	return errors.Join(err, json.NewEncoder(out).Encode(result))
}

func lockPair(e *perpmaker.Engine, x *perpmaker.CrossHold, req perpmakerd.CrossRequest, at uint64) error {
	return e.LockCross(x, *req.AdaptorA, func([32]byte, perprelay.AdaptorPoint) (perprelay.AdaptorSig, error) {
		return *req.AdaptorB, nil
	}, at)
}

// For a synthetic quote the BTC leg executes at the mark and the spread
// applies to the ratio. Both USD prices are fixed by QuoteFills.
func checkTerms(c perpmakerd.Config, id [32]byte, t perprelay.CrossTerms, inv *perpmaker.Inventory, view perpmakerd.View, now uint64) error {
	if view.Genesis != c.Genesis {
		return relaymesh.ErrWrongGenesis
	}
	if len(view.Feeds) != perpmath.MarketCount {
		return perprelay.ErrFeed
	}
	// Match the daemon's signed Q32 funding domain for every market.
	limit := new(big.Int).Lsh(new(big.Int).Mul(big.NewInt(10_000_000_000), big.NewInt(10_000_000_000)), 32)
	for m := 0; m < perpmath.MarketCount; m++ {
		f := view.Feeds[m]
		if f.Mark <= 0 || f.Mark > perpmath.MaxPrice || f.TWAP <= 0 || f.TWAP > perpmath.MaxPrice || f.Funding == nil || f.Funding.CmpAbs(limit) > 0 {
			return perprelay.ErrFeed
		}
	}
	if view.ExpiresAt <= now || t.ExpiresAt <= now {
		return perprelay.ErrExpired
	}
	if view.ExpiresAt-now > 600 || t.ExpiresAt > view.ExpiresAt {
		return perprelay.ErrTTL
	}
	if _, err := btcec.ParsePubKey(t.Point[:]); err != nil {
		return perprelay.ErrAdaptor
	}
	for _, k := range [][32]byte{t.A.Signer, t.B.Signer} {
		if _, err := schnorr.ParsePubKey(k[:]); err != nil {
			return perprelay.ErrSignature
		}
	}
	step := t.A.Step
	if t.A.Vault.Domain.VaultID != id {
		step = t.B.Step
	}
	if uint64(step.Time) > now || now-uint64(step.Time) >= c.TTLSeconds || step.MinHeight != c.Vault.State.MinHeight {
		return perpmaker.ErrRefused
	}
	quote := func(m int) (perpmaker.Prices, error) {
		f, ok := view.Feeds[m]
		if !ok || f.Halted {
			return perpmaker.Prices{}, perprelay.ErrFeed
		}
		return inv.Quote(m, f.Mark, c.HalfSpreadBPS)
	}
	prices, err := quote(int(t.MarketID))
	if err != nil {
		return err
	}
	if t.PricedInBTC {
		btc, err := quote(0)
		if err != nil {
			return err
		}
		prices, err = perpmaker.CrossPrices(int(t.MarketID), prices, btc)
		if err != nil {
			return err
		}
	}
	for _, f := range step.Fills {
		if f.Role != perpmath.Taker || f.Delta == 0 {
			return perpmaker.ErrRefused
		}
		if f.Delta > c.SizeAtoms || f.Delta < -c.SizeAtoms {
			return perprelay.ErrSize
		}
		if t.PricedInBTC && f.MarketID == 0 {
			if f.Price != view.Feeds[0].Mark {
				return perprelay.ErrPrice
			}
			continue
		}
		q := perprelay.PerpQuote{MarketID: t.MarketID, PricedInBTC: t.PricedInBTC, Side: perprelay.Ask, PriceE8: prices.Ask}
		size := f.Delta
		if size < 0 {
			q.Side, q.PriceE8, size = perprelay.Bid, prices.Bid, -size
		}
		limit, err := perpmaker.QuoteFills(q, size, perpmath.Oracle{Feeds: view.Feeds})
		if err != nil {
			return err
		}
		if (f.Delta > 0 && f.Price < limit[0].Price) || (f.Delta < 0 && f.Price > limit[0].Price) {
			return perprelay.ErrPrice
		}
	}
	if t.PricedInBTC {
		return perpmaker.CheckQuotedCross(step.Fills)
	}
	return nil
}
