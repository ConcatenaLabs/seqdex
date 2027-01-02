package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"

	"github.com/aejkcs50/seqdex/daemon/internal/perpmakerd"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/api"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offerstore"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/session"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/validator"
	"github.com/aejkcs50/seqdex/daemon/pkg/griefing"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmaker"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func writeJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	must(t, err)
	path := filepath.Join(t.TempDir(), "request.json")
	must(t, os.WriteFile(path, data, 0600))
	return path
}

func testKey(t *testing.T) *btcec.PrivateKey {
	t.Helper()
	k, err := btcec.NewPrivateKey()
	must(t, err)
	return k
}

func pub(k *btcec.PrivateKey) [32]byte {
	return [32]byte(schnorr.SerializePubKey(k.PubKey()))
}

func sign(t *testing.T, k *btcec.PrivateKey, digest [32]byte) [64]byte {
	t.Helper()
	sig, err := schnorr.Sign(k, digest[:])
	must(t, err)
	return [64]byte(sig.Serialize())
}

func lockNotice(t *testing.T, maker [32]byte) (griefing.LockNotice, griefing.LockEvidence) {
	t.Helper()
	k := testKey(t)
	script := append([]byte{txscript.OP_1, txscript.OP_DATA_32}, schnorr.SerializePubKey(k.PubKey())...)
	n := griefing.LockNotice{LockTerms: griefing.LockTerms{Bitcoin: griefing.Outpoint{TxID: [32]byte{1}, Vout: 2}, Deadline: 112, Maker: maker}}
	copy(n.LockScript[:], script)
	ev := griefing.LockEvidence{Terms: n.LockTerms, OwnerScript: script, Anchor: 100, Created: 95, StrippedBytes: 100, Unspent: true, LadderVerified: true, PriceSat: 1000, ValueSat: 1100, FeeSat: 100}
	digest := n.Digest()
	h := chainhash.TaggedHash([]byte("BIP0322-signed-message"), digest[:])
	spend := wire.NewMsgTx(0)
	spend.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: ^uint32(0)}, SignatureScript: append([]byte{txscript.OP_0, txscript.OP_DATA_32}, h[:]...)})
	spend.AddTxOut(wire.NewTxOut(0, script))
	tx := wire.NewMsgTx(0)
	tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: spend.TxHash()}})
	tx.AddTxOut(wire.NewTxOut(0, []byte{txscript.OP_RETURN}))
	prev := txscript.NewCannedPrevOutputFetcher(script, 0)
	hash, err := txscript.CalcTaprootSignatureHash(txscript.NewTxSigHashes(tx, prev), txscript.SigHashDefault, tx, 0, prev)
	must(t, err)
	sig := sign(t, k, [32]byte(hash))
	n.Signature = append([]byte{1, 64}, sig[:]...)
	return n, ev
}

func funded(t *testing.T) (perpmakerd.Config, *btcec.PrivateKey, *btcec.PrivateKey) {
	t.Helper()
	c, err := perpmakerd.ReadConfig(testConfig(t))
	must(t, err)
	maker, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{0x45}, 32))
	trader := testKey(t)
	c.SizeAtoms = 2 * perpmath.USD
	c.ChainFile = writeJSON(t, perpmakerd.ChainView{Genesis: c.Genesis})
	c.Vault = &perpmakerd.VaultConfig{ID: fmt.Sprintf("%x", [32]byte{1}), Epoch: 1, TraderKey: fmt.Sprintf("%x", pub(trader)), State: perpmath.VaultState{Reserve: c.ReserveAtoms, Trader: 100_000_000, Time: uint32(unixNow() - 1)}}
	return c, maker, trader
}

func signedCross(t *testing.T, c perpmakerd.Config, oracle perpmath.Oracle, maker, trader *btcec.PrivateKey) (perpmakerd.CrossRequest, [64]byte, [64]byte) {
	t.Helper()
	genesis, err := relaymesh.ParseGenesis(c.Genesis)
	must(t, err)
	fills, err := perpmath.CrossEntry(perpmath.Fill{MarketID: 1, Delta: perpmath.USD, Price: 100_300_000, Role: perpmath.Taker}, perpmath.USD, perpmath.Taker)
	must(t, err)
	secret := testKey(t)
	terms := perprelay.CrossTerms{MarketID: 1, PricedInBTC: true, ExpiresAt: unixNow() + 60}
	copy(terms.Point[:], secret.PubKey().SerializeCompressed())
	leg := func(id byte, k *btcec.PrivateKey) (perprelay.Leg, *perprelay.AdaptorSig, [64]byte) {
		s := c.Vault.State
		v := perpmath.Vault{Domain: perpmath.Domain{Genesis: genesis, VaultID: [32]byte{id}, Epoch: 1}, Total: s.Reserve + s.Trader, SettleScale: c.SettleScale, FeeBPS: int64(c.FeeBPS), LiquidationBond: c.LiqBondAtoms}
		step := perpmath.Step{Time: uint32(unixNow()), Fills: append([]perpmath.Fill(nil), fills...)}
		if id == 2 {
			for i := range step.Fills {
				step.Fills[i].Role = perpmath.Maker
				step.Fills[i].Delta *= -1
			}
		}
		next, err := v.ApplyFills(s, oracle, step)
		must(t, err)
		digest, err := next.Commitment(v.Domain)
		must(t, err)
		full := sign(t, k, digest)
		// Encode both nonce parities using a known test completion.
		a := &perprelay.AdaptorSig{id + 1}
		copy(a[1:33], full[:32])
		x := secret.Key
		if id == 1 {
			x.Negate()
		}
		var scalar btcec.ModNScalar
		scalar.SetByteSlice(full[32:])
		scalar.Add(&x).PutBytesUnchecked(a[33:])
		return perprelay.Leg{Signer: pub(k), Vault: v, Prev: s, Next: next, Step: step}, a, full
	}
	var req perpmakerd.CrossRequest
	var a, b [64]byte
	terms.A, req.AdaptorA, a = leg(1, maker)
	terms.B, req.AdaptorB, b = leg(2, testKey(t))
	req.Terms, req.CompletedA = terms, &a
	digest, err := terms.A.Next.Commitment(terms.A.Vault.Domain)
	must(t, err)
	return req, b, sign(t, trader, digest)
}

func TestLiveRelay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, maker, trader := funded(t)
	view, err := perpmakerd.FileFeed(c.OracleFile).Snapshot(ctx)
	must(t, err)
	n, ev := lockNotice(t, pub(maker))
	s := api.New(offerstore.New(nil), validator.New(validator.DefaultConfig(), nil), session.NewRouter(session.Options{}), nil)
	must(t, s.SetRelayView(api.RelayView{Genesis: c.Genesis, ExpiresAt: view.ExpiresAt, Feeds: view.Feeds, Height: 100, Evidence: []griefing.LockEvidence{ev}}))
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	c.RelayURL = srv.URL
	invoke := func(dst any, args ...string) {
		t.Helper()
		var logs, output bytes.Buffer
		err := execute(ctx, append([]string{"--config", writeJSON(t, c)}, args...), &logs, &output)
		if err != nil {
			t.Fatalf("%v: %v %s", args, err, logs.String())
		}
		if dst != nil {
			must(t, json.Unmarshal(output.Bytes(), dst))
		}
	}
	// Publish a small batch so the reserve covers all catalog decimals.
	size := c.SizeAtoms
	c.SizeAtoms = 10
	invoke(nil, "--once")
	c.SizeAtoms = size
	var makers []perprelay.ClearingVaultOffer
	invoke(&makers, "--makers")
	if len(makers) != 1 || makers[0].Maker != pub(maker) {
		t.Fatalf("makers %v", makers)
	}
	var quotes []perprelay.PerpQuote
	invoke(&quotes, "--quotes", "1")
	if len(quotes) != 2 || quotes[0].Side != perprelay.Bid || quotes[1].Side != perprelay.Ask || quotes[0].Maker != pub(maker) {
		t.Fatal("missing two-sided quotes")
	}
	invoke(nil, "--lock", writeJSON(t, n))
	var locks []griefing.LockNotice
	invoke(&locks, "--locks")
	if !reflect.DeepEqual(locks, []griefing.LockNotice{n}) {
		t.Fatal("lock changed in transit")
	}
	req, b, other := signedCross(t, c, perpmath.Oracle{Feeds: view.Feeds}, maker, trader)
	var result struct {
		perpmakerd.CrossResult
		Checkpoint *perprelay.Checkpoint
	}
	invoke(&result, "--cross", writeJSON(t, perpmakerd.CrossRequest{Terms: req.Terms}))
	if result.State != "pending" || result.Checkpoint != nil {
		t.Fatal("unexpected pending result")
	}
	bad := req
	bad.Terms.B.Step.Fills = bad.Terms.B.Step.Fills[:1]
	var output bytes.Buffer
	err = run(ctx, []string{"--config", writeJSON(t, c), "--cross", writeJSON(t, bad), "--cosignature", hex.EncodeToString(other[:])}, &output)
	if !errors.Is(err, perprelay.ErrCross) || output.Len() != 0 {
		t.Fatalf("partial pair: %v %s", err, output.String())
	}
	early := req
	early.AdaptorB, early.CompletedA = nil, nil
	early.Terms.A.Prev.Positions = []perpmath.Position{}
	early.Terms.A.Prev.Aux = []perpmath.Auxiliary{}
	early.Terms.A.Vault.Aux = []perpmath.Collateral{}
	for i := 0; i < 2; i++ {
		result.State = ""
		invoke(&result, "--cross", writeJSON(t, early))
		if result.State != "held" || result.Checkpoint != nil {
			t.Fatalf("local A was not held on attempt %d", i+1)
		}
	}
	locked := req
	locked.CompletedA = nil
	invoke(&result, "--cross", writeJSON(t, locked))
	invoke(&result, "--cross", writeJSON(t, locked))
	if result.State != "locked" || result.Checkpoint != nil {
		t.Fatal("unexpected locked result")
	}
	conflict := locked
	conflict.Terms.ExpiresAt++
	err = run(ctx, []string{"--config", writeJSON(t, c), "--cross", writeJSON(t, conflict)}, &output)
	if !errors.Is(err, perpmaker.ErrBusy) {
		t.Fatalf("replaced a signed pair: %v", err)
	}
	invoke(&result, "--cross", writeJSON(t, req), "--cosignature", hex.EncodeToString(other[:]))
	cp := result.Checkpoint
	if result.State != "settled" || result.CompletedB == nil || *result.CompletedB != b || cp == nil || cp.StateSeq != 1 || cp.SigT != other || cp.SigL != *req.CompletedA || !reflect.DeepEqual(cp.State, req.Terms.A.Next) {
		t.Fatal("incomplete settlement")
	}

	// Recovery uses the signed pair's original admission policy even
	// when live terms have changed and the relay is unavailable.
	srv.Close()
	c.SizeAtoms, c.HalfSpreadBPS, c.TTLSeconds = 1, 200, 1
	c.FeeBPS++
	output.Reset()
	err = run(ctx, []string{"--config", writeJSON(t, c), "--cross", writeJSON(t, req), "--cosignature", hex.EncodeToString(other[:])}, &output)
	if err == nil {
		t.Fatal("relay outage ignored")
	}
	result.Checkpoint = nil
	must(t, json.Unmarshal(output.Bytes(), &result))
	if !reflect.DeepEqual(cp, result.Checkpoint) {
		t.Fatal("checkpoint lost during outage")
	}
	output.Reset()
	err = run(ctx, []string{"--config", writeJSON(t, c), "--once"}, &output)
	if !errors.Is(err, perpmaker.ErrBusy) {
		t.Fatalf("advertised over signed hold: %v", err)
	}
}

func TestLocalB(t *testing.T) {
	ctx := context.Background()
	c, maker, trader := funded(t)
	view, err := perpmakerd.FileFeed(c.OracleFile).Snapshot(ctx)
	must(t, err)
	s := api.New(offerstore.New(nil), validator.New(validator.DefaultConfig(), nil), session.NewRouter(session.Options{}), nil)
	must(t, s.SetRelayView(api.RelayView{Genesis: c.Genesis, ExpiresAt: view.ExpiresAt, Feeds: view.Feeds}))
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	c.RelayURL = srv.URL
	req, remote, other := signedCross(t, c, perpmath.Oracle{Feeds: view.Feeds}, maker, trader)
	local := *req.CompletedA
	req.Terms.A, req.Terms.B = req.Terms.B, req.Terms.A
	req.AdaptorA, req.AdaptorB, req.CompletedA = req.AdaptorB, req.AdaptorA, &remote
	var out bytes.Buffer
	must(t, run(ctx, []string{"--config", writeJSON(t, c), "--cross", writeJSON(t, req), "--cosignature", hex.EncodeToString(other[:])}, &out))
	var result struct {
		perpmakerd.CrossResult
		Checkpoint *perprelay.Checkpoint
	}
	must(t, json.Unmarshal(out.Bytes(), &result))
	cp := result.Checkpoint
	if cp == nil || result.CompletedB == nil || *result.CompletedB != local || cp.SigL != local || cp.SigT != other || cp.VaultID != req.Terms.B.Vault.Domain.VaultID {
		t.Fatal("missing local B checkpoint")
	}

	// Only the pinned successor or a strictly later signed state can
	// publish again. Never remove the old hold to resume publication.
	restore := func(state perpmath.VaultState) error {
		digest, err := state.Commitment(req.Terms.B.Vault.Domain)
		must(t, err)
		c.Vault.State, c.Vault.SigT, c.Vault.SigL = state, sign(t, trader, digest), sign(t, maker, digest)
		g, err := newGuard(c)
		must(t, err)
		_, err = g.Observe(ctx)
		must(t, err)
		_, err = g.Snapshot(ctx)
		return err
	}
	must(t, restore(cp.State))
	conflict := cp.State
	conflict.MinHeight++
	if err := restore(conflict); !errors.Is(err, perprelay.ErrCheckpoint) {
		t.Fatalf("restored a conflicting successor: %v", err)
	}
	conflict.Seq++
	must(t, restore(conflict))
}

func TestFailedLegBRetainsHold(t *testing.T) {
	ctx := context.Background()
	c, maker, trader := funded(t)
	c.RelayURL = "http://127.0.0.1:1"
	view, err := perpmakerd.FileFeed(c.OracleFile).Snapshot(ctx)
	must(t, err)
	req, _, _ := signedCross(t, c, perpmath.Oracle{Feeds: view.Feeds}, maker, trader)
	req.CompletedA = nil
	bad := req
	bad.AdaptorB = &perprelay.AdaptorSig{}
	var out bytes.Buffer
	submit := func(r perpmakerd.CrossRequest) error {
		return run(ctx, []string{"--config", writeJSON(t, c), "--cross", writeJSON(t, r)}, &out)
	}
	if err := submit(bad); !errors.Is(err, perprelay.ErrAdaptor) {
		t.Fatalf("invalid B: %v", err)
	}
	path := holdPath(c)
	var h signedHold
	must(t, readRequest(path, &h))
	digest, err := req.Terms.A.Next.Commitment(req.Terms.A.Vault.Domain)
	must(t, err)
	if h.At == 0 || h.Successor != digest || h.Policy != policyFor(c) {
		t.Fatal("lost signed A")
	}
	bad.Terms.ExpiresAt++
	if err := submit(bad); !errors.Is(err, perpmaker.ErrBusy) {
		t.Fatalf("replaced hold: %v", err)
	}
	must(t, os.Truncate(path, 12))
	if err := submit(req); !errors.Is(err, perprelay.ErrEncoding) {
		t.Fatalf("retried with truncated hold: %v", err)
	}
	if err := run(ctx, []string{"--config", writeJSON(t, c), "--once"}, &out); !errors.Is(err, perpmaker.ErrBusy) {
		t.Fatalf("published with truncated hold: %v", err)
	}
}

func TestRequestEncoding(t *testing.T) {
	for _, raw := range []string{
		`{"terms":{"A":{"Prev":{"Seq":1,"seq":1}}}}`,
		`{"terms":{"B":{"Signer":[1]}}}`,
		`{"adaptor_a":[` + strings.Repeat("0,", 65) + `0]}`,
		`{"completed_a":null}`,
	} {
		var req perpmakerd.CrossRequest
		if err := readRequest(writeJSON(t, json.RawMessage(raw)), &req); !errors.Is(err, perprelay.ErrEncoding) {
			t.Fatalf("accepted ambiguous request %s: %v", raw, err)
		}
	}
}

func TestCrossLimits(t *testing.T) {
	c, maker, trader := funded(t)
	view, err := perpmakerd.FileFeed(c.OracleFile).Snapshot(context.Background())
	must(t, err)
	req, _, _ := signedCross(t, c, perpmath.Oracle{Feeds: view.Feeds}, maker, trader)
	g, err := newGuard(c)
	must(t, err)
	engine, err := crossEngine(c, g.local)
	must(t, err)
	check := func(want error) {
		t.Helper()
		err := checkTerms(c, g.local.VaultID, req.Terms, engine.Inventory(), view, unixNow())
		if !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	check(nil)
	last := perpmath.MarketCount - 1
	feed := view.Feeds[last]
	view.Feeds[last] = perpmath.Feed{Mark: feed.Mark, TWAP: feed.TWAP}
	check(perprelay.ErrFeed)
	view.Feeds[last] = feed
	// Both deltas reduce existing positions, but the BTC leg trades
	// much more than the synthetic quote covers at the raw mark.
	fills := req.Terms.A.Step.Fills
	fills[0].Delta = 1_000
	fills[1].Delta = -c.SizeAtoms - 1
	open := perpmath.VaultState{Positions: []perpmath.Position{{MarketID: 0, Quantity: -fills[1].Delta}, {MarketID: 1, Quantity: -fills[0].Delta}}}
	must(t, perpmaker.CheckCross(open, fills))
	check(perprelay.ErrSize)
	fills[1].Delta++
	must(t, perpmaker.CheckCross(open, fills))
	check(perpmaker.ErrHedge)
}
