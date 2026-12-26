package main

// restricted_dvp.go is `-mode restricted` with an asset as the quote
// (-quote-asset): an online maker's quote for a restricted (OpenAMP) asset
// against another asset (offer member 29 with maker_recv_address). Each lift
// is one transaction moving both legs, checked by the asset's policy server
// before anyone signs and broadcast by it once both have
// (client.RunMakerRestrictedDvP). Whole fills, one lift at a time; after a
// fill the maker retires the offer and posts its next quote (restricted_serve.go).

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/thanhpk/randstr"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/client"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

func lockRestrictedDvPSession(dir, sid string) (func(), error) {
	if err := validateSessionID(sid); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, ".dvp-"+sid+".lock")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func runLockedRestrictedDvPLift(stateDir, sid string, fn func() (string, bool, error)) (string, bool, error) {
	unlock, lerr := lockRestrictedDvPSession(stateDir, sid)
	if lerr != nil {
		return "", false, fmt.Errorf("lock dvp session %s: %w", sid, lerr)
	}
	defer unlock()
	p := filepath.Join(stateDir, "dvp-"+sid+".json")
	if _, err := os.Stat(p); err == nil {
		return "", false, fmt.Errorf("dvp session %s already has a state file %s; refusing to overwrite", sid, p)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", false, fmt.Errorf("check dvp state %s: %w", p, err)
	}
	return fn()
}

// writeRestrictedDvPStateErr persists one DvP lift's state atomically under
// dir/dvp-<sid>.json. If creating a brand-new state file fails during directory
// fsync after rename, the unbroadcast/unsent file is removed so -resume never
// acts on coins that were unlocked.
func writeRestrictedDvPStateErr(dir, sid string, st *client.RestrictedDvPState) error {
	if err := validateSessionID(sid); err != nil {
		return err
	}
	if st == nil {
		return fmt.Errorf("dvp state is nil")
	}
	b, err := json.MarshalIndent(st, "", " ")
	if err != nil {
		return err
	}
	p := filepath.Join(dir, "dvp-"+sid+".json")
	_, statErr := os.Stat(p)
	existed := statErr == nil
	f, err := os.CreateTemp(dir, "dvp-"+sid+".tmp.*")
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
	df, err := os.Open(dir)
	if err != nil {
		if !existed {
			if rerr := os.Remove(p); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				return fmt.Errorf("%w (rollback remove %s failed: %v)", err, p, rerr)
			}
		}
		return err
	}
	serr := df.Sync()
	cerr := df.Close()
	if serr != nil || cerr != nil {
		var retErr error
		if serr != nil {
			retErr = serr
		} else {
			retErr = cerr
		}
		if !existed {
			if rerr := os.Remove(p); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				return fmt.Errorf("%w (rollback remove %s failed: %v)", retErr, p, rerr)
			}
			if df2, derr := os.Open(dir); derr == nil {
				_ = df2.Sync()
				_ = df2.Close()
			}
		}
		return retErr
	}
	return nil
}

func restrictedDvPMinAnchorDepth(configured uint32) uint32 {
	if configured < client.DefaultDvPAnchorDepth {
		return client.DefaultDvPAnchorDepth
	}
	return configured
}

func buildRestrictedDvPOffer(cfg restrictedMakerConfig, assetB, recvAddr string, policyX [32]byte) *seqobv1.Offer {
	c := cfg.cross
	o := &seqobv1.Offer{
		OfferId:        orDefault(c.offerID, randstr.Hex(16)),
		SchemaVersion:  1,
		Pair:           &seqobv1.AssetPair{BaseAsset: c.asset, QuoteAsset: assetB},
		BaseAmount:     c.assetAmt,
		MinFill:        c.assetAmt,
		MinAnchorDepth: restrictedDvPMinAnchorDepth(c.minAnchor),
		CreatedAtUnix:  uint64(time.Now().Unix()),
		ExpiresAtUnix:  uint64(time.Now().Add(c.expiry).Unix()),
		Settlement: &seqobv1.Offer_Restricted{Restricted: &seqobv1.RestrictedTerms{
			PolicyServer: cfg.policyServer, PolicyX: policyX[:], MakerAid: cfg.aid, MakerRecvAddress: recvAddr,
		}},
	}
	if strings.ToLower(c.side) == "sell" {
		o.TradeDir = seqobv1.TradeDir_TRADE_DIR_SELL
		o.OfferAsset, o.OfferAmount = c.asset, c.assetAmt
		o.WantAsset, o.WantAmount = assetB, c.btcAmt
	} else {
		o.TradeDir = seqobv1.TradeDir_TRADE_DIR_BUY
		o.OfferAsset, o.OfferAmount = assetB, c.btcAmt
		o.WantAsset, o.WantAmount = c.asset, c.assetAmt
	}
	return o
}

func runRestrictedDvPMaker(cfg restrictedMakerConfig, assetB string) {
	c := cfg.cross
	if cfg.rfaPerVb == 0 {
		fatal("-rfa-per-vb must be > 0")
	}
	if cfg.resume {
		if c.seqRPCURL == "" {
			fatal("-mode restricted -quote-asset -resume requires -xseq-rpc")
		}
		seqRPC, err := rpcFromURL(c.seqRPCURL)
		if err != nil {
			fatal("-xseq-rpc: %v", err)
		}
		party := &restricted.Party{Node: &restricted.Node{Chain: xchain.NewChain(seqRPC, c.seqWallet)}, Asset: c.asset}
		if resumeRestrictedDvP(cfg, party) > 0 {
			os.Exit(1)
		}
		return
	}
	side := strings.ToLower(c.side)
	if side != "sell" && side != "buy" {
		fatal("-mode restricted -side must be sell or buy")
	}
	if c.seqRPCURL == "" || cfg.policyServer == "" || cfg.aid == "" || cfg.enclaveKey == nil || cfg.potAsset == "" {
		fatal("-mode restricted with -quote-asset requires -xseq-rpc, -policy-server, -openamp-aid, -openamp-key and -pot-asset (the fee asset a held trade's respend pays in)")
	}
	if strings.EqualFold(assetB, c.asset) {
		fatal("-quote-asset is the restricted asset itself")
	}
	seqRPC, err := rpcFromURL(c.seqRPCURL)
	if err != nil {
		fatal("-xseq-rpc: %v", err)
	}
	if err := os.MkdirAll(c.stateDir, 0o700); err != nil {
		fatal("create -xstate-dir %s: %v", c.stateDir, err)
	}
	party := &restricted.Party{Node: &restricted.Node{Chain: xchain.NewChain(seqRPC, c.seqWallet)},
		Policy: restricted.NewPolicy(cfg.policyServer), AID: cfg.aid, Key: cfg.enclaveKey, Asset: c.asset}
	notPosted := func(f string, a ...interface{}) {
		time.Sleep(time.Minute)
		fatal("not posted: "+f, a...)
	}
	// Reconcile any pending dvp-*.json recovery files before posting a new
	// quote so a restart never double-commits locked or enclave coins.
	hasPending, perr := hasPendingDvPState(c.stateDir)
	if perr != nil {
		notPosted("reading DvP recovery state in %s: %v", c.stateDir, perr)
	}
	if hasPending {
		if owed := resumeRestrictedDvP(cfg, party); owed > 0 {
			notPosted("%d pending DvP trade(s) in %s still owe reconciliation (run -resume)", owed, c.stateDir)
		}
	}
	// quote checks the maker can fill a new offer now (the enclave holds what a sell quote
	// sells; the wallet holds what a buy quote pays) and returns it signed, with the address
	// its proceeds are paid to.
	var qmu sync.Mutex
	recvOf := map[string][]byte{}
	first := true
	quote := func() (*seqobv1.Offer, error) {
		asset, err := party.Policy.Asset(c.asset)
		if err != nil {
			return nil, fmt.Errorf("the policy server does not list %s: %v", c.asset, err)
		}
		policyX, _, err := asset.Keys()
		if err != nil {
			return nil, err
		}
		enclave, _, _, err := party.Enclave()
		if err != nil {
			return nil, err
		}
		if side == "sell" {
			coins, err := party.Node.EnclaveCoins(enclave, c.asset)
			if err != nil {
				return nil, fmt.Errorf("the enclave does not read: %v", err)
			}
			have, err := restricted.SumCoins(coins)
			if err != nil {
				return nil, fmt.Errorf("the enclave balance overflows: %v", err)
			}
			if have < c.assetAmt {
				return nil, fmt.Errorf("the enclave holds %d of the %d this offer sells", have, c.assetAmt)
			}
		} else {
			cs, err := party.Node.WalletCoinsTemp(assetB, c.btcAmt)
			if err != nil {
				return nil, err
			}
			_ = party.Node.UnlockEach(cs)
		}
		recvAddr, recv, err := party.Node.NewAddress()
		if err != nil {
			return nil, err
		}
		qc := cfg
		qmu.Lock()
		if !first {
			qc.cross.offerID = "" // -offer-id names the first quote only
		}
		first = false
		qmu.Unlock()
		o := buildRestrictedDvPOffer(qc, assetB, recvAddr, policyX)
		if err := offer.SignOffer(o, c.makerKey); err != nil {
			return nil, fmt.Errorf("sign offer: %v", err)
		}
		qmu.Lock()
		recvOf[o.GetOfferId()] = recv
		qmu.Unlock()
		return o, nil
	}
	o, err := quote()
	if err != nil {
		notPosted("%v", err)
	}
	wsURL := "ws" + strings.TrimPrefix(c.relay, "http") + "/v1/ws"
	ws := &crossWS{}
	if err := ws.redial(wsURL, o); err != nil {
		fatal("dial ws %s: %v", wsURL, err)
	}
	fmt.Printf("seqob-maker up (RESTRICTED, asset quote): posted %s offer %s: %d %s for %d %s, account %s at %s\n",
		side, o.GetOfferId(), c.assetAmt, c.asset, c.btcAmt, assetB, cfg.aid, cfg.policyServer)
	srv := &restrictedServer{relay: c.relay, wsURL: wsURL, key: c.makerKey, expiry: c.expiry, whole: c.assetAmt, ws: ws,
		quote: quote, exit: os.Exit, retryPause: time.Minute,
		lift: func(sid string, o *seqobv1.Offer, cr *client.Crypter, in chan []byte, send func([]byte) error) (string, bool, error) {
			return runLockedRestrictedDvPLift(c.stateDir, sid, func() (string, bool, error) {
				qmu.Lock()
				recv := recvOf[o.GetOfferId()]
				qmu.Unlock()
				d := &client.RestrictedDvP{Party: party, Crypter: cr, Value: c.assetAmt, Price: c.btcAmt, AssetB: assetB,
					FeeAsset: cfg.potAsset, RfaPerVb: cfg.rfaPerVb, MinAnchorDepth: int64(restrictedDvPMinAnchorDepth(c.minAnchor)),
					SessionID:   sid,
					WalletName:  c.seqWallet,
					Log:         func(f string, a ...interface{}) { fmt.Printf("lift "+sid+": "+f+"\n", a...) },
					OnUpdateErr: func(st *client.RestrictedDvPState) error { return writeRestrictedDvPStateErr(c.stateDir, sid, st) }}
				txid, err := client.RunMakerRestrictedDvP(d, side == "sell", recv, in, send)
				return txid, err == nil, err
			})
		}}
	srv.serve(o)
}

// hasPendingDvPState reports whether dir contains any unreadable or pending
// dvp-*.json recovery files. Directory read errors other than os.ErrNotExist
// are returned so startup fails closed instead of skipping reconciliation.
func hasPendingDvPState(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "dvp-") || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return true, nil
		}
		var st client.RestrictedDvPState
		if err := json.Unmarshal(b, &st); err != nil || st.Pending() {
			return true, nil
		}
	}
	return false, nil
}

// resumeRestrictedDvP reconciles every pending restricted DvP lift saved under
// -xstate-dir (dvp-*.json) and returns how many still owe something (run it
// again later while waiting for finality or the wait deadline).
func resumeRestrictedDvP(cfg restrictedMakerConfig, party *restricted.Party) int {
	if cfg.rfaPerVb == 0 {
		fmt.Printf("resume dvp: -rfa-per-vb must be > 0\n")
		return 1
	}
	c := cfg.cross
	entries, err := os.ReadDir(c.stateDir)
	if err != nil {
		fmt.Printf("resume dvp: reading -xstate-dir %s: %v\n", c.stateDir, err)
		return 1
	}
	owed := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "dvp-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		p := filepath.Join(c.stateDir, name)
		sid := strings.TrimSuffix(strings.TrimPrefix(name, "dvp-"), ".json")
		unlock, lerr := lockRestrictedDvPSession(c.stateDir, sid)
		if lerr != nil {
			fmt.Printf("resume dvp %s: session busy (%v); skipping\n", sid, lerr)
			owed++
			continue
		}
		func() {
			defer unlock()
			b, err := os.ReadFile(p)
			if err != nil {
				fmt.Printf("resume dvp %s: %v\n", sid, err)
				owed++
				return
			}
			var st client.RestrictedDvPState
			if err := json.Unmarshal(b, &st); err != nil {
				fmt.Printf("resume dvp %s: the state does not read: %v\n", sid, err)
				owed++
				return
			}
			if !st.Pending() {
				return
			}
			if st.SessionID != "" && st.SessionID != sid {
				fmt.Printf("resume dvp %s: state session_id %q does not match filename\n", sid, st.SessionID)
				owed++
				return
			}
			rfa := cfg.rfaPerVb
			if !cfg.rfaPerVbSet && st.RfaPerVb > 0 {
				rfa = st.RfaPerVb
			}
			d := &client.RestrictedDvP{
				Party:          party,
				FeeAsset:       cfg.potAsset,
				RfaPerVb:       rfa,
				MinAnchorDepth: int64(restrictedDvPMinAnchorDepth(c.minAnchor)),
				SessionID:      sid,
				WalletName:     c.seqWallet,
				Log:            func(f string, a ...interface{}) { fmt.Printf("resume dvp "+sid+": "+f+"\n", a...) },
				OnUpdateErr:    func(x *client.RestrictedDvPState) error { return writeRestrictedDvPStateErr(c.stateDir, sid, x) },
			}
			out, err := client.ResumeRestrictedDvP(d, &st)
			var writeErr error
			if out != nil {
				writeErr = writeRestrictedDvPStateErr(c.stateDir, sid, out)
			}
			switch {
			case err != nil:
				if writeErr != nil {
					fmt.Printf("resume dvp %s: still owed: %v (state write failed: %v)\n", sid, err, writeErr)
				} else {
					fmt.Printf("resume dvp %s: still owed: %v\n", sid, err)
				}
				owed++
			case writeErr != nil:
				fmt.Printf("resume dvp %s: state write failed: %v\n", sid, writeErr)
				owed++
			case out != nil && out.Settled:
				fmt.Printf("resume dvp %s: settled (%s)\n", sid, out.Txid)
			case out != nil:
				fmt.Printf("resume dvp %s: ended: %s\n", sid, out.Ended)
			default:
				fmt.Printf("resume dvp %s: still owed: empty state\n", sid)
				owed++
			}
		}()
	}
	fmt.Printf("resume dvp: %d trade(s) still owe something\n", owed)
	return owed
}
