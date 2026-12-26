package main

// restricted.go is `-mode restricted`: an online maker's quote for a
// restricted (OpenAMP) asset against on-chain bitcoin (offer member 29,
// RestrictedTerms). The maker holds the asset at its own enclave at the
// asset's policy server, and bitcoin in a bitcoind wallet; the Sequentia node
// wallet pays the fee pot and the fees in -pot-asset. Each lift runs
// client.RunMakerRestrictedSell (side sell: the taker pays BTC) or
// RunMakerRestrictedBuy (side buy: the maker pays BTC), one at a time, whole
// fills only; the state of every lift is written under -xstate-dir before each
// step it depends on. After a fill the maker posts its next quote itself
// (restricted_serve.go).

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/thanhpk/randstr"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/client"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
	"github.com/aejkcs50/seqdex/daemon/pkg/restricted"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

type restrictedMakerConfig struct {
	cross        crossMakerConfig
	policyServer string
	aid          string
	enclaveKey   *btcec.PrivateKey
	potAsset     string
	potAmount    uint64
	rfaPerVb     uint64
	rfaPerVbSet  bool
	resume       bool
}

func buildRestrictedOffer(cfg restrictedMakerConfig, policyX [32]byte) *seqobv1.Offer {
	c := cfg.cross
	o := &seqobv1.Offer{
		OfferId:       orDefault(c.offerID, randstr.Hex(16)),
		SchemaVersion: 1,
		Pair:          &seqobv1.AssetPair{BaseAsset: c.asset, QuoteAsset: offer.BTCSentinel},
		BaseAmount:    c.assetAmt,
		MinFill:       c.assetAmt, // whole fills only
		CreatedAtUnix: uint64(time.Now().Unix()),
		ExpiresAtUnix: uint64(time.Now().Add(c.expiry).Unix()),
		FeeAssetHint:  cfg.potAsset,
		Settlement: &seqobv1.Offer_Restricted{Restricted: &seqobv1.RestrictedTerms{
			PolicyServer: cfg.policyServer, PolicyX: policyX[:], MakerAid: cfg.aid,
			PotAsset: cfg.potAsset, PotAmount: cfg.potAmount,
		}},
	}
	if strings.ToLower(c.side) == "sell" {
		o.TradeDir = seqobv1.TradeDir_TRADE_DIR_SELL
		o.OfferAsset, o.OfferAmount = c.asset, c.assetAmt
		o.WantAsset, o.WantAmount = offer.BTCSentinel, c.btcAmt
	} else {
		o.TradeDir = seqobv1.TradeDir_TRADE_DIR_BUY
		o.OfferAsset, o.OfferAmount = offer.BTCSentinel, c.btcAmt
		o.WantAsset, o.WantAmount = c.asset, c.assetAmt
	}
	return o
}

// validateSessionID ensures a session identifier is a safe single filename
// component with no path separators or traversal elements.
func validateSessionID(sid string) error {
	if sid == "" || sid == "." || sid == ".." ||
		strings.Contains(sid, "..") ||
		strings.ContainsAny(sid, "/\\\x00") ||
		filepath.Base(sid) != sid {
		return fmt.Errorf("invalid session id %q", sid)
	}
	return nil
}

// lockRestrictedSession acquires a non-blocking exclusive flock for a single
// restricted swap session so a live maker and concurrent -resume invocations
// never read-modify-overwrite each other's state files.
func lockRestrictedSession(dir, sid string) (func(), error) {
	if err := validateSessionID(sid); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, ".restricted-"+sid+".lock")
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

// writeRestrictedStateErr persists a lift's state atomically using a unique
// temp file so concurrent writers never corrupt each other's temp inode.
func writeRestrictedStateErr(dir, sid string, r *client.RestrictedResult) error {
	if err := validateSessionID(sid); err != nil {
		return err
	}
	b, err := json.MarshalIndent(r, "", " ")
	if err != nil {
		return err
	}
	p := filepath.Join(dir, "restricted-"+sid+".json")
	f, err := os.CreateTemp(dir, "restricted-"+sid+".tmp.*")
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
		return err
	}
	serr := df.Sync()
	cerr := df.Close()
	if serr != nil {
		return serr
	}
	return cerr
}

// writeRestrictedState persists a lift's state; the BTC key and the secret in
// it are the recovery material.
func writeRestrictedState(dir, sid string, r *client.RestrictedResult) {
	if err := writeRestrictedStateErr(dir, sid, r); err != nil {
		fmt.Printf("lift %s: state: %v\n", sid, err)
	}
}

// quoteRestrictedOffer verifies that the maker can fill a new restricted offer
// right now (enclave and pot/fee coins on sell; BTC wallet and fee rate on buy)
// and returns the signed offer.
func quoteRestrictedOffer(cfg restrictedMakerConfig, party *restricted.Party, spendableBTC func() (uint64, error)) (*seqobv1.Offer, error) {
	c := cfg.cross
	side := strings.ToLower(c.side)
	asset, err := party.Policy.Asset(c.asset)
	if err != nil {
		return nil, fmt.Errorf("the policy server does not list %s: %v", c.asset, err)
	}
	policyX, _, err := asset.Keys()
	if err != nil {
		return nil, err
	}
	claimFee, err := party.Node.FeeAtoms(cfg.potAsset, 500, cfg.rfaPerVb)
	if err != nil {
		return nil, err
	}
	if claimFee >= cfg.potAmount {
		return nil, fmt.Errorf("the claim fee %d in %s does not fit in the pot %d", claimFee, cfg.potAsset, cfg.potAmount)
	}
	if side == "sell" {
		if err := party.CheckLockFunds(c.assetAmt, cfg.potAsset, cfg.potAmount, cfg.rfaPerVb); err != nil {
			return nil, err
		}
	} else {
		if _, _, _, err := party.Enclave(); err != nil {
			return nil, err
		}
		if have, err := spendableBTC(); err != nil || have < c.btcAmt || have-c.btcAmt < 20000 {
			return nil, fmt.Errorf("the bitcoin wallet %s can spend %d sats (%v), and this offer gives %d and its lock's fee", c.btcWallet, have, err, c.btcAmt)
		}
	}
	o := buildRestrictedOffer(cfg, policyX)
	if err := offer.SignOffer(o, c.makerKey); err != nil {
		return nil, fmt.Errorf("sign offer: %v", err)
	}
	return o, nil
}

func runRestrictedMaker(cfg restrictedMakerConfig) {
	c := cfg.cross
	side := strings.ToLower(c.side)
	if !cfg.resume && side != "sell" && side != "buy" {
		fatal("-mode restricted -side must be sell (taker pays BTC) or buy (the maker pays BTC)")
	}
	if cfg.rfaPerVb == 0 {
		fatal("-rfa-per-vb must be > 0")
	}
	if cfg.resume {
		if c.seqRPCURL == "" {
			fatal("-mode restricted -resume requires -xseq-rpc")
		}
		seqRPC, err := rpcFromURL(c.seqRPCURL)
		if err != nil {
			fatal("-xseq-rpc: %v", err)
		}
		seqChain := xchain.NewChain(seqRPC, c.seqWallet)
		dvpParty := &restricted.Party{Node: &restricted.Node{Chain: seqChain}, Asset: c.asset}

		// Always check whether any pending BTC-quoted restricted-*.json swaps
		// exist; DvP recovery needs only -xseq-rpc and must never be blocked by
		// unrelated BTC/policy configuration or an inherited SEQOB_BTC_RPC.
		entries, rerr := os.ReadDir(c.stateDir)
		if rerr != nil {
			fatal("resume: reading -xstate-dir %s: %v", c.stateDir, rerr)
		}
		hasPendingBTCSwap := false
		hasDvP := false
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			if strings.HasPrefix(e.Name(), "dvp-") {
				hasDvP = true
				continue
			}
			if strings.HasPrefix(e.Name(), "restricted-") {
				b, berr := os.ReadFile(filepath.Join(c.stateDir, e.Name()))
				if berr != nil {
					hasPendingBTCSwap = true
					continue
				}
				var res client.RestrictedResult
				if jerr := json.Unmarshal(b, &res); jerr != nil || res.Pending() {
					hasPendingBTCSwap = true
				}
			}
		}
		dvpOwed := 0
		if hasDvP {
			dvpOwed = resumeRestrictedDvP(cfg, dvpParty)
		}
		if !hasPendingBTCSwap {
			if dvpOwed > 0 {
				os.Exit(1)
			}
			return
		}
		if c.btcRPCURL == "" || cfg.policyServer == "" || cfg.aid == "" || cfg.enclaveKey == nil {
			fatal("-mode restricted -resume with pending BTC swaps requires -btc-rpc, -xseq-rpc, -policy-server, -openamp-aid and -openamp-key")
		}
		btcRPC, err := rpcFromURL(c.btcRPCURL)
		if err != nil {
			fatal("-btc-rpc: %v", err)
		}
		params, err := xchain.BitcoinChainParams(c.btcChainName)
		if err != nil {
			fatal("-btc-chain: %v", err)
		}
		btcChain := xchain.NewBitcoinChain(btcRPC, c.btcWallet, params)
		btcChain.SetFeeRate(c.btcFeeRate)
		if err := btcChain.EnsureWalletLoaded(); err != nil {
			fatal("%v", err)
		}
		party := &restricted.Party{Node: &restricted.Node{Chain: seqChain}, Policy: restricted.NewPolicy(cfg.policyServer),
			AID: cfg.aid, Key: cfg.enclaveKey, Asset: c.asset}
		btcMTP := func() (int64, error) {
			var i struct {
				MedianTime int64 `json:"mediantime"`
			}
			if err := btcRPC.Call(&i, "getblockchaininfo"); err != nil {
				return 0, err
			}
			return i.MedianTime, nil
		}
		newOps := func(h []byte) (client.XcOps, error) {
			return &client.LiveXcOps{Swap: xchain.NewSwapBitcoin(btcChain, seqChain, xchain.NewHashLockFromHash(h)), BTC: btcChain, SEQ: seqChain}, nil
		}
		if resumeRestrictedOnly(cfg, party, btcMTP, newOps)+dvpOwed > 0 {
			os.Exit(1)
		}
		return
	}
	if c.btcRPCURL == "" || c.seqRPCURL == "" || cfg.policyServer == "" || cfg.aid == "" || cfg.enclaveKey == nil ||
		cfg.potAsset == "" || cfg.potAmount == 0 {
		fatal("-mode restricted requires -btc-rpc, -xseq-rpc, -policy-server, -openamp-aid, -openamp-key, -pot-asset and -pot-amount")
	}
	btcRPC, err := rpcFromURL(c.btcRPCURL)
	if err != nil {
		fatal("-btc-rpc: %v", err)
	}
	seqRPC, err := rpcFromURL(c.seqRPCURL)
	if err != nil {
		fatal("-xseq-rpc: %v", err)
	}
	params, err := xchain.BitcoinChainParams(c.btcChainName)
	if err != nil {
		fatal("-btc-chain: %v", err)
	}
	btcChain := xchain.NewBitcoinChain(btcRPC, c.btcWallet, params)
	btcChain.SetFeeRate(c.btcFeeRate)
	seqChain := xchain.NewChain(seqRPC, c.seqWallet)
	party := &restricted.Party{Node: &restricted.Node{Chain: seqChain}, Policy: restricted.NewPolicy(cfg.policyServer),
		AID: cfg.aid, Key: cfg.enclaveKey, Asset: c.asset}

	btcMTP := func() (int64, error) {
		var i struct {
			MedianTime int64 `json:"mediantime"`
		}
		if err := btcRPC.Call(&i, "getblockchaininfo"); err != nil {
			return 0, err
		}
		return i.MedianTime, nil
	}
	newOps := func(h []byte) (client.XcOps, error) {
		return &client.LiveXcOps{Swap: xchain.NewSwapBitcoin(btcChain, seqChain, xchain.NewHashLockFromHash(h)), BTC: btcChain, SEQ: seqChain}, nil
	}
	if cfg.resume {
		if err := btcChain.EnsureWalletLoaded(); err != nil {
			fatal("%v", err)
		}
		if resumeRestricted(cfg, party, btcMTP, newOps) > 0 {
			os.Exit(1)
		}
		return
	}

	// Posted only when it can be filled: the enclave is this key's, and holds
	// the asset (sell); the wallets hold the pot and its fees, and the BTC (buy).
	notPosted := func(f string, a ...interface{}) {
		time.Sleep(time.Minute) // a supervisor's retry loop must not spin
		fatal("not posted: "+f, a...)
	}
	if err := btcChain.EnsureWalletLoaded(); err != nil {
		notPosted("%v", err)
	}
	if err := os.MkdirAll(c.stateDir, 0o700); err != nil {
		fatal("create -xstate-dir %s: %v", c.stateDir, err)
	}
	var qmu sync.Mutex
	first := true
	quote := func() (*seqobv1.Offer, error) {
		qc := cfg
		qmu.Lock()
		if !first {
			qc.cross.offerID = "" // -offer-id names the first quote only
		}
		qmu.Unlock()
		o, err := quoteRestrictedOffer(qc, party, btcChain.SpendableSats)
		if err != nil {
			return nil, err
		}
		qmu.Lock()
		first = false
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
	fmt.Printf("seqob-maker up (RESTRICTED): posted %s offer %s: %d %s for %d BTC sats, account %s at %s\n",
		side, o.GetOfferId(), c.assetAmt, c.asset, c.btcAmt, cfg.aid, cfg.policyServer)

	srv := &restrictedServer{relay: c.relay, wsURL: wsURL, key: c.makerKey, expiry: c.expiry, whole: c.assetAmt, ws: ws,
		quote: quote, exit: os.Exit, retryPause: time.Minute,
		lift: func(sid string, o *seqobv1.Offer, cr *client.Crypter, in chan []byte, send func([]byte) error) (string, bool, error) {
			return runLockedRestrictedLift(c.stateDir, sid, func() (string, bool, error) {
				r := &client.RestrictedSwap{Party: party, Crypter: cr, BtcMedianTime: btcMTP,
					Value: c.assetAmt, BtcAmount: c.btcAmt, PotAsset: cfg.potAsset, PotAmount: cfg.potAmount,
					RfaPerVb: cfg.rfaPerVb, BtcFee: c.spendFee, MinBTCConf: c.minBTCConf,
					Log:         func(f string, a ...interface{}) { fmt.Printf("lift "+sid+": "+f+"\n", a...) },
					OnUpdate:    func(res *client.RestrictedResult) { writeRestrictedState(c.stateDir, sid, res) },
					OnUpdateErr: func(res *client.RestrictedResult) error { return writeRestrictedStateErr(c.stateDir, sid, res) }}
				var res *client.RestrictedResult
				var err error
				if side == "sell" {
					res, err = client.RunMakerRestrictedSell(r, newOps, in, send)
				} else {
					res, err = client.RunMakerRestrictedBuy(r, newOps, in, send)
				}
				if res != nil {
					writeRestrictedState(c.stateDir, sid, res)
				}
				if err != nil || res == nil || !res.Settled {
					return "", false, err
				}
				txid := res.BtcClaimTxid
				if txid == "" {
					txid = res.SeqClaimTxid
				}
				return txid, true, nil
			})
		}}
	srv.serve(o)
}

// runLockedRestrictedLift acquires the per-session exclusive flock before
// running fn and fails closed if sid is invalid or the session lock cannot be
// acquired.
func runLockedRestrictedLift(stateDir, sid string, fn func() (string, bool, error)) (string, bool, error) {
	unlock, lerr := lockRestrictedSession(stateDir, sid)
	if lerr != nil {
		return "", false, fmt.Errorf("lock session %s: %w", sid, lerr)
	}
	defer unlock()
	return fn()
}

// resumeRestricted finishes every unsettled swap (and any DvP trades) saved
// under -xstate-dir, in turn, and returns how many still owe something.
func resumeRestricted(cfg restrictedMakerConfig, party *restricted.Party, btcMTP func() (int64, error),
	newOps func([]byte) (client.XcOps, error)) int {
	owed := resumeRestrictedOnly(cfg, party, btcMTP, newOps)
	if entries, err := os.ReadDir(cfg.cross.stateDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasPrefix(e.Name(), "dvp-") && strings.HasSuffix(e.Name(), ".json") {
				owed += resumeRestrictedDvP(cfg, party)
				break
			}
		}
	}
	return owed
}

func resumeRestrictedOnly(cfg restrictedMakerConfig, party *restricted.Party, btcMTP func() (int64, error),
	newOps func([]byte) (client.XcOps, error)) int {
	if cfg.rfaPerVb == 0 {
		fmt.Printf("resume: -rfa-per-vb must be > 0\n")
		return 1
	}
	c := cfg.cross
	entries, err := os.ReadDir(c.stateDir)
	if err != nil {
		fmt.Printf("resume: reading -xstate-dir %s: %v\n", c.stateDir, err)
		return 1
	}
	owed := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "restricted-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		p := filepath.Join(c.stateDir, name)
		sid := strings.TrimSuffix(strings.TrimPrefix(name, "restricted-"), ".json")
		unlock, lerr := lockRestrictedSession(c.stateDir, sid)
		if lerr != nil {
			fmt.Printf("resume %s: session busy (%v); skipping\n", sid, lerr)
			owed++
			continue
		}
		func() {
			defer unlock()
			b, err := os.ReadFile(p)
			if err != nil {
				fmt.Printf("resume %s: %v\n", sid, err)
				owed++
				return
			}
			var res client.RestrictedResult
			if err := json.Unmarshal(b, &res); err != nil {
				fmt.Printf("resume %s: the state does not read: %v\n", sid, err)
				owed++
				return
			}
			if !res.Pending() {
				return
			}
			r := &client.RestrictedSwap{Party: party, BtcMedianTime: btcMTP, RfaPerVb: cfg.rfaPerVb, BtcFee: c.spendFee,
				MinBTCConf:  c.minBTCConf,
				Log:         func(f string, a ...interface{}) { fmt.Printf("resume "+sid+": "+f+"\n", a...) },
				OnUpdate:    func(x *client.RestrictedResult) { writeRestrictedState(c.stateDir, sid, x) },
				OnUpdateErr: func(x *client.RestrictedResult) error { return writeRestrictedStateErr(c.stateDir, sid, x) }}
			out, err := client.ResumeRestricted(r, &res, newOps)
			var writeErr error
			if out != nil {
				writeErr = writeRestrictedStateErr(c.stateDir, sid, out)
			}
			switch {
			case err != nil:
				if writeErr != nil {
					fmt.Printf("resume %s: still owed: %v (state write failed: %v)\n", sid, err, writeErr)
				} else {
					fmt.Printf("resume %s: still owed: %v\n", sid, err)
				}
				owed++
			case writeErr != nil:
				fmt.Printf("resume %s: state write failed: %v\n", sid, writeErr)
				owed++
			case out != nil && out.Settled:
				fmt.Printf("resume %s: settled\n", sid)
			case out != nil:
				fmt.Printf("resume %s: ended: %s\n", sid, out.Ended)
			default:
				fmt.Printf("resume %s: still owed: empty state\n", sid)
				owed++
			}
		}()
	}
	fmt.Printf("resume: %d swap(s) still owe something\n", owed)
	return owed
}

func hexKey(h string) *btcec.PrivateKey {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 32 {
		fatal("-openamp-key must be 32 bytes of hex")
	}
	k, _ := btcec.PrivKeyFromBytes(b)
	return k
}
