package main

// gated.go is `-mode gated`: a holder's resting offer to sell a restricted
// (OpenAMP) asset while offline (offer member 30, GatedOrderTerms). The maker
// moves the asset from its enclave into a gated order through the asset's
// policy server, waits for the placement to confirm, and posts the signed
// offer to the relay, which lists it until a minute before its expiry. Buyers
// fill it through the policy server, with the maker away. The placement is
// written to -xstate-dir/gated-<txid>.json; with -resume, every saved order
// whose expiry has passed is sent home to the maker's enclave.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/thanhpk/randstr"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

type gatedMakerConfig struct {
	relay        string
	makerKey     *btcec.PrivateKey
	offerID      string
	seqRPCURL    string
	seqWallet    string
	stateDir     string
	policyServer string
	aid          string
	enclaveKey   *btcec.PrivateKey
	asset        string // display hex: the restricted asset sold
	assetB       string // display hex: the asset paid for it
	value        uint64 // atoms of asset placed
	want         uint64 // atoms of assetB for the whole
	minLot       uint64
	expiry       time.Duration // from now to the order's expiry
	feeAsset     string
	rfaPerVb     uint64
	resume       bool
}

// gatedState is what -xstate-dir keeps of a placed order.
type gatedState struct {
	Placed             *restricted.Placed
	OfferID            string
	Refund             string `json:",omitempty"` // the refund's txid once sent home
	Ended              string `json:",omitempty"`
	ReserveLockPending bool   `json:",omitempty"`
}

// gatedRate reduces want/value to the order's rate, so that
// rate_num * value == rate_den * want, as the relay requires.
func gatedRate(value, want uint64) (num, den uint64) {
	g := new(big.Int).GCD(nil, nil, new(big.Int).SetUint64(want), new(big.Int).SetUint64(value)).Uint64()
	return want / g, value / g
}

// buildGatedOffer is the signed-to-be offer for a placed order: TRADE_DIR_SELL
// of the restricted asset (the base) for assetB, resting until a minute before
// the expiry, when the policy server stops filling it.
func buildGatedOffer(pl *restricted.Placed, offerID, policyServer, aid string) *seqobv1.Offer {
	g := pl.Order
	t := pl.Terms
	want := t.Value * g.RateNum / g.RateDen
	gt := &seqobv1.GatedOrderTerms{
		CovenantTxid: pl.Txid, CovenantVout: pl.Vout,
		AssetA: hex.EncodeToString(g.AssetA[:]), AssetB: hex.EncodeToString(g.AssetB[:]),
		RateNum: g.RateNum, RateDen: g.RateDen, MakerProg: append([]byte{}, g.MakerProg...), MakerProgVer: 1,
		MinLot: g.MinLot, Expiry: g.Expiry, PolicyX: append([]byte{}, g.PolicyX[:]...),
		MakerEnclaveProg: append([]byte{}, g.MakerEnclave[:]...), PolicyServer: policyServer, MakerAid: aid,
	}
	if g.IssuerX != nil {
		gt.IssuerX = append([]byte{}, g.IssuerX[:]...)
	}
	asset := restricted.Display(g.AssetA)
	b := restricted.Display(g.AssetB)
	return &seqobv1.Offer{
		OfferId:       offerID,
		SchemaVersion: 1,
		Pair:          &seqobv1.AssetPair{BaseAsset: asset, QuoteAsset: b},
		TradeDir:      seqobv1.TradeDir_TRADE_DIR_SELL,
		OfferAsset:    asset, OfferAmount: t.Value,
		WantAsset: b, WantAmount: want,
		BaseAmount:    t.Value,
		MinFill:       g.MinLot,
		CreatedAtUnix: uint64(time.Now().Unix()),
		ExpiresAtUnix: uint64(offer.GatedDelistAt(gt)),
		FeeAssetHint:  t.FeeAsset,
		Settlement:    &seqobv1.Offer_GatedOrder{GatedOrder: gt},
	}
}

func writeGatedState(dir string, st *gatedState) error {
	if st == nil || st.Placed == nil || st.Placed.Txid == "" {
		return fmt.Errorf("gated state missing placed txid")
	}
	b, err := json.MarshalIndent(st, "", " ")
	if err != nil {
		return err
	}
	p := filepath.Join(dir, "gated-"+st.Placed.Txid+".json")
	f, err := os.CreateTemp(dir, "gated-"+st.Placed.Txid+".tmp.*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	cleanup = false
	if df, err := os.Open(dir); err == nil {
		serr := df.Sync()
		cerr := df.Close()
		if serr != nil {
			return serr
		}
		if cerr != nil {
			return cerr
		}
	} else {
		return err
	}
	return nil
}

// placeGatedOrder builds, persists gated-<txid>.json atomically BEFORE
// broadcasting, and broadcasts the placement. If writing state fails, the
// placement is never broadcast and fee coins are unlocked. If broadcast fails
// with a definite JSON-RPC rejection, the pre-broadcast state file is removed.
// On ambiguous transport errors the state file is kept so -resume reconciles.
func placeGatedOrder(cfg gatedMakerConfig, party *restricted.Party, terms restricted.GatedTerms, offerID string) (*restricted.Placed, *gatedState, error) {
	var saved *gatedState
	pl, err := party.PlaceGatedWithHook(terms, cfg.rfaPerVb, func(pl *restricted.Placed) error {
		// Persist ReserveLockPending=true BEFORE broadcast so a crash between
		// sendrawtransaction and persistent locking of pl.Reserve causes
		// -resume to lock the reserve output on restart.
		st := &gatedState{Placed: pl, OfferID: offerID, ReserveLockPending: true}
		if err := writeGatedState(cfg.stateDir, st); err != nil {
			// If rename succeeded but directory sync failed, durably remove
			// the unbroadcast file so -resume never acts on released inputs.
			p := filepath.Join(cfg.stateDir, "gated-"+pl.Txid+".json")
			if rerr := os.Remove(p); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				return fmt.Errorf("persist gated state before broadcast: %w (cleanup %s failed: %v)", err, p, rerr)
			}
			if df, derr := os.Open(cfg.stateDir); derr == nil {
				_ = df.Sync()
				_ = df.Close()
			}
			return fmt.Errorf("persist gated state before broadcast: %w", err)
		}
		saved = st
		return nil
	})
	if err != nil {
		var rle *restricted.ReserveLockError
		if pl != nil && errors.As(err, &rle) {
			fmt.Printf("warning: %v (placement %s is broadcast; ReserveLockPending retained)\n", rle, pl.Txid)
			return pl, saved, nil
		}
		var defRej *xchain.DefiniteBroadcastRejectionError
		if saved != nil && errors.As(err, &defRej) {
			p := filepath.Join(cfg.stateDir, "gated-"+saved.Placed.Txid+".json")
			if rerr := os.Remove(p); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				return nil, nil, fmt.Errorf("%w (remove pre-broadcast state %s: %v)", err, p, rerr)
			}
			if df, derr := os.Open(cfg.stateDir); derr == nil {
				serr := df.Sync()
				cerr := df.Close()
				if serr != nil {
					return nil, nil, fmt.Errorf("%w (sync state dir after removing %s: %v)", err, p, serr)
				}
				if cerr != nil {
					return nil, nil, fmt.Errorf("%w (close state dir after removing %s: %v)", err, p, cerr)
				}
			} else {
				return nil, nil, fmt.Errorf("%w (open state dir after removing %s: %v)", err, p, derr)
			}
		}
		return nil, nil, err
	}
	if saved != nil && saved.ReserveLockPending {
		saved.ReserveLockPending = false
		if werr := writeGatedState(cfg.stateDir, saved); werr != nil {
			fmt.Printf("warning: clearing ReserveLockPending for %s: %v\n", pl.Txid, werr)
		}
	}
	return pl, saved, nil
}

func postOffer(relay string, o *seqobv1.Offer) error {
	b, err := jsonMarshal.Marshal(o)
	if err != nil {
		return err
	}
	resp, err := http.Post(relay+"/v1/offers", "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var msg bytes.Buffer
	_, _ = msg.ReadFrom(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("relay %d: %s", resp.StatusCode, strings.TrimSpace(msg.String()))
	}
	return nil
}

func runGatedMaker(cfg gatedMakerConfig) {
	if cfg.rfaPerVb == 0 {
		fatal("-rfa-per-vb must be > 0")
	}
	if cfg.resume {
		if cfg.seqRPCURL == "" {
			fatal("-mode gated -resume requires -xseq-rpc")
		}
	} else if cfg.seqRPCURL == "" || cfg.policyServer == "" || cfg.aid == "" || cfg.enclaveKey == nil || cfg.feeAsset == "" {
		fatal("-mode gated requires -xseq-rpc, -policy-server, -openamp-aid, -openamp-key and -pot-asset (the fee asset)")
	}
	seqRPC, err := rpcFromURL(cfg.seqRPCURL)
	if err != nil {
		fatal("-xseq-rpc: %v", err)
	}
	var policy *restricted.Policy
	if cfg.policyServer != "" {
		policy = restricted.NewPolicy(cfg.policyServer)
	}
	party := &restricted.Party{Node: &restricted.Node{Chain: xchain.NewChain(seqRPC, cfg.seqWallet)},
		Policy: policy, AID: cfg.aid, Key: cfg.enclaveKey, Asset: cfg.asset}
	if err := os.MkdirAll(cfg.stateDir, 0o700); err != nil {
		fatal("create -xstate-dir %s: %v", cfg.stateDir, err)
	}
	if cfg.resume {
		if resumeGated(cfg, party) > 0 {
			os.Exit(1)
		}
		return
	}
	if cfg.assetB == "" || offer.IsBTCSentinel(cfg.assetB) {
		fatal("-mode gated sells for an asset: -quote-asset names it (for bitcoin, use -mode restricted)")
	}
	if cfg.value == 0 || cfg.want == 0 {
		fatal("-base-amount and -quote-amount must be > 0")
	}
	minLot := cfg.minLot
	if minLot == 0 {
		minLot = cfg.value
	}
	num, den := gatedRate(cfg.value, cfg.want)
	expiry := uint32(party.Node.Now().Add(cfg.expiry).Unix())
	offerID := orDefault(cfg.offerID, randstr.Hex(16))
	pl, st, err := placeGatedOrder(cfg, party, restricted.GatedTerms{AssetB: cfg.assetB, Value: cfg.value, RateNum: num, RateDen: den,
		MinLot: minLot, Expiry: expiry, FeeAsset: cfg.feeAsset}, offerID)
	if err != nil {
		fatal("not placed: %v", err)
	}
	fmt.Printf("placed %d %s in the gated order %s:%d, expiry %d\n", cfg.value, cfg.asset, pl.Txid, pl.Vout, expiry)
	// The relay lists a covenant order only once its coin is on the chain.
	for {
		if bh, err := party.Node.Chain.BlockHashOfTx(pl.Txid); err == nil && bh != "" {
			break
		}
		if party.Node.Now().Unix() >= offer.GatedDelistAt(&seqobv1.GatedOrderTerms{Expiry: expiry}) {
			fatal("the placement %s was not mined before the order stops filling; -resume sends it home after %d", pl.Txid, expiry)
		}
		time.Sleep(5 * time.Second)
	}
	o := buildGatedOffer(pl, st.OfferID, cfg.policyServer, cfg.aid)
	if err := offer.SignOffer(o, cfg.makerKey); err != nil {
		fatal("sign offer: %v", err)
	}
	if err := postOffer(cfg.relay, o); err != nil {
		fatal("post: %v (the order rests on the chain; -resume sends it home after %d)", err, expiry)
	}
	fmt.Printf("posted gated offer %s: %d %s for %d %s, listed until %d\n", o.GetOfferId(), cfg.value, cfg.asset,
		o.GetWantAmount(), cfg.assetB, o.GetExpiresAtUnix())
}

// resumeGated sends home every saved order whose expiry has passed, and
// returns how many orders remain outstanding (unexpired, failed, or unpersisted).
func resumeGated(cfg gatedMakerConfig, party *restricted.Party) int {
	paths, err := filepath.Glob(filepath.Join(cfg.stateDir, "gated-*.json"))
	if err != nil {
		fatal("-xstate-dir %s: %v", cfg.stateDir, err)
	}
	owed := 0
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			fmt.Printf("resume %s: %v\n", p, err)
			owed++
			continue
		}
		var st gatedState
		if err := json.Unmarshal(b, &st); err != nil || st.Placed == nil {
			fmt.Printf("resume %s: the state does not read: %v\n", p, err)
			owed++
			continue
		}
		if st.Ended != "" {
			continue
		}
		if st.ReserveLockPending && st.Placed.Reserve.Txid != "" {
			rc, cerr := party.Node.CoinAt(st.Placed.Reserve.Txid, st.Placed.Reserve.Vout)
			if cerr != nil {
				fmt.Printf("resume %s: warning: checking pending reserve lock: %v (continuing)\n", st.Placed.Txid, cerr)
			} else if rc != nil {
				if lerr := party.Node.Lock([]restricted.Coin{st.Placed.Reserve}); lerr != nil {
					fmt.Printf("resume %s: warning: locking pending refund reserve: %v (continuing)\n", st.Placed.Txid, lerr)
				} else {
					st.ReserveLockPending = false
					if werr := writeGatedState(cfg.stateDir, &st); werr != nil {
						fmt.Printf("resume %s: warning: clearing ReserveLockPending: %v\n", st.Placed.Txid, werr)
					}
				}
			} else {
				st.ReserveLockPending = false
				if werr := writeGatedState(cfg.stateDir, &st); werr != nil {
					fmt.Printf("resume %s: warning: clearing ReserveLockPending: %v\n", st.Placed.Txid, werr)
				}
			}
		}
		pp := &restricted.Party{
			Node:   party.Node,
			Policy: party.Policy,
			AID:    party.AID,
			Key:    party.Key,
			Asset:  restricted.Display(st.Placed.Order.AssetA),
		}
		txid, err := pp.RefundGatedAt(st.Placed, cfg.rfaPerVb)
		switch {
		case errors.Is(err, restricted.ErrGatedNeverLanded):
			st.Ended = "placement never landed on chain"
		case err != nil:
			fmt.Printf("resume %s: still owed: %v\n", st.Placed.Txid, err)
			owed++
			continue
		case txid == "":
			st.Ended = "filled whole, or already home"
		default:
			st.Refund, st.Ended = txid, "sent home after the expiry"
		}
		if err := writeGatedState(cfg.stateDir, &st); err != nil {
			fmt.Printf("resume %s: %s %s (state write failed: %v)\n", st.Placed.Txid, st.Ended, st.Refund, err)
			owed++
			continue
		}
		fmt.Printf("resume %s: %s %s\n", st.Placed.Txid, st.Ended, st.Refund)
	}
	fmt.Printf("resume: %d gated order(s) still outstanding\n", owed)
	return owed
}
