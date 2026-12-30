package main

// xpay.go takes a cross-chain offer with the payment lock (client/xdriver_paylock.go):
// buy an asset with an ordinary bitcoin payment, or sell one for it, with no hash lock.
// The swap's record is written to -state-file before each step it depends on;
// `xpay -resume` finishes the swap from it.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/gorilla/websocket"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/client"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
	"github.com/aejkcs50/seqdex/daemon/pkg/paylock"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

func cmdXPay(args []string) {
	fs := newFlagSet("xpay")
	relay := fs.String("relay", "http://127.0.0.1:9955", "relay base URL")
	side := fs.String("side", "buy", "buy (pay BTC, receive the asset) or sell (the reverse)")
	asset := fs.String("asset", "", "Sequentia asset id (hex) (required)")
	offerID := fs.String("offer-id", "", "offer id to take (empty: the first verified one of -side)")
	makerPub := fs.String("maker-pubkey", "", "take only this maker's offers")
	amount := fs.Uint64("amount", 0, "asset atoms to trade (0: the whole offer)")
	btcURL := envString(fs, "btc-rpc", "SEQOB_BTC_RPC", "bitcoind RPC URL http://user:pass@host:port (required)")
	btcWallet := fs.String("btc-wallet", "", "bitcoind wallet paying or receiving the BTC")
	btcChainName := fs.String("btc-chain", "testnet4", "parent chain params: testnet4 | regtest")
	seqURL := envString(fs, "seq-rpc", "SEQOB_SEQ_RPC", "Sequentia node RPC URL http://user:pass@host:port (required); it needs -txindex and -validateanchor")
	seqWallet := fs.String("seq-wallet", "", "Sequentia node wallet receiving or holding the asset")
	bin := fs.String("pay-lock-bin", "paylock", "SWK's paylock command")
	service := fs.String("pay-lock-service", "", "completion service URL (required to buy)")
	tokenFile := fs.String("pay-lock-service-token-file", "", "file with the completion service's token")
	fee := fs.Uint64("spend-fee", 1000, "the least fee of a claim or refund, in native sats (converted per-asset)")
	stateFile := fs.String("state-file", "xpay-session.json", "the swap's record; it holds secret keys")
	resume := fs.Bool("resume", false, "finish the swap recorded in -state-file")
	_ = fs.Parse(args)

	if *btcURL == "" || *seqURL == "" {
		fatal("xpay requires -btc-rpc and -seq-rpc")
	}
	btcRPC, err := xliftRPCFromURL(*btcURL)
	if err != nil {
		fatal("-btc-rpc: %v", err)
	}
	seqRPC, err := xliftRPCFromURL(*seqURL)
	if err != nil {
		fatal("-seq-rpc: %v", err)
	}
	params, err := xchain.BitcoinChainParams(*btcChainName)
	if err != nil {
		fatal("-btc-chain: %v", err)
	}
	token := ""
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			fatal("%v", err)
		}
		token = strings.TrimSpace(string(b))
	}
	btcChain := xchain.NewBitcoinChain(btcRPC, *btcWallet, params)
	w := &paylock.Wallet{Bin: *bin, Seq: xpayNode(*seqURL), Btc: xpayNode(*btcURL), BtcChain: btcChain,
		SeqChain: xchain.NewChain(seqRPC, *seqWallet), Service: *service, ServiceToken: token, FeeTarget: *fee}
	p := client.PayLockParams{Ops: w, BtcTip: btcChain.BlockCount,
		Log:      func(f string, a ...interface{}) { fmt.Printf(f+"\n", a...) },
		OnUpdate: func(s *client.PayLockState) error { return saveXPay(*stateFile, s) }}

	old, err := loadXPay(*stateFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		fatal("%s: %v", *stateFile, err)
	}
	if *resume {
		if old == nil {
			fatal("%s holds no swap", *stateFile)
		}
		if err := client.ResumePayLock(p, old); err != nil {
			fatal("xpay: %v", err)
		}
		fmt.Printf("PAYMENT-LOCK SWAP %s\n", strings.ToUpper(old.Status))
		return
	}
	if old != nil && !old.Finished() {
		fatal("%s holds a swap that is %q: finish it with -resume, or name another -state-file", *stateFile, old.Status)
	}
	buy := *side == "buy"
	if !buy && *side != "sell" {
		fatal("-side is buy or sell")
	}
	if *asset == "" || (buy && *service == "") {
		fatal("xpay requires -asset, and -pay-lock-service to buy")
	}

	// The offer, verified: its signed amounts are what the terms must match.
	var book seqobv1.PublicBook
	if err := getJSON(fmt.Sprintf("%s/v1/market/%s/%s/orderbook", *relay, *asset, offer.BTCSentinel), &book); err != nil {
		fatal("get book: %v", err)
	}
	want := offer.DirBTCToAsset
	if !buy {
		want = offer.DirAssetToBTC
	}
	var target *seqobv1.Offer
	for _, o := range book.GetOffers() {
		if (*makerPub != "" && o.GetMakerPubkey() != *makerPub) || (*offerID != "" && o.GetOfferId() != *offerID) ||
			o.GetCrossChain() == nil || uint32(want) != o.GetCrossChain().GetDirection() || offer.VerifyOffer(o) != nil {
			continue
		}
		target = o
		break
	}
	if target == nil {
		fatal("no verified offer to %s %s", *side, *asset)
	}
	whole := target.GetBaseAmount()
	take := *amount
	if take == 0 {
		take = whole
	}
	if take > whole {
		fatal("-amount %d exceeds the offer's %d", take, whole)
	}
	p.Asset, p.Atoms, p.MakerKey = target.GetPair().GetBaseAsset(), take, target.GetMakerPubkey()
	if buy {
		p.Sats = client.ProportionalBtc(target.GetWantAmount(), take, whole)
	} else {
		p.Sats = client.ProportionalBtcFloor(target.GetOfferAmount(), take, whole)
	}
	if err := guardPartialBtcLeg(take, whole, p.Sats, target.GetMinFill(), *fee); err != nil {
		fatal("%v", err)
	}
	fmt.Printf("%s %d %s for %d sats with offer %s\n", *side, take, p.Asset, p.Sats, target.GetOfferId())

	takerKey := loadOrGenKey("")
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(*relay, "http")+"/v1/ws", nil)
	if err != nil {
		fatal("dial ws: %v", err)
	}
	defer conn.Close()
	writeWS(conn, &seqobv1.To{Msg: &seqobv1.To_StartLift{StartLift: &seqobv1.StartLift{
		OfferId: target.GetOfferId(), MakerPubkey: target.GetMakerPubkey(), TakeAmount: take,
		TakerSessionPubkey: takerKey.PubKey().SerializeCompressed()}}})
	answer := readWS(conn)
	la := answer.GetLiftAccepted()
	if la == nil {
		fatal("the relay did not open the session: %s", answer.GetError().GetMessage())
	}
	raw, err := hex.DecodeString(target.GetMakerPubkey())
	if err != nil {
		fatal("maker pubkey: %v", err)
	}
	pk, err := btcec.ParsePubKey(raw)
	if err != nil {
		fatal("maker pubkey: %v", err)
	}
	if echo := la.GetMakerSessionPubkey(); len(echo) > 0 && !bytes.Equal(echo, raw) {
		fatal("the relay's maker key does not match the signed offer; aborting")
	}
	if p.Crypter, err = client.NewCrypter(takerKey, pk); err != nil {
		fatal("crypter: %v", err)
	}
	send := func(sealed []byte) error {
		b, err := jsonMarshal.Marshal(&seqobv1.To{Msg: &seqobv1.To_SwapMsg{SwapMsg: &seqobv1.SwapMsg{
			SessionId: la.GetSessionId(), Ciphertext: sealed}}})
		if err != nil {
			return err
		}
		return conn.WriteMessage(websocket.TextMessage, b)
	}
	run := client.RunPayLockTakerBuy
	if !buy {
		run = client.RunPayLockTakerSell
	}
	s, err := run(p, send, startCourierReader(conn))
	if err != nil {
		if s != nil && s.Lock != nil && !s.Finished() {
			fmt.Printf("the swap is recorded in %s; finish it with: seqob-cli xpay -resume -state-file %s ...\n", *stateFile, *stateFile)
		}
		fatal("xpay: %v", err)
	}
	fmt.Printf("PAYMENT-LOCK SWAP %s: lock %s, claim %s\n", strings.ToUpper(s.Status), s.Lock.Txid, s.ClaimTxid)
	if !s.Finished() {
		fmt.Printf("the payment is in Bitcoin's chain; xpay -resume -state-file %s watches it until it is buried\n", *stateFile)
	}
}

func xpayNode(raw string) paylock.Node {
	u, err := url.Parse(raw)
	if err != nil {
		return paylock.Node{}
	}
	pass, _ := u.User.Password()
	return paylock.Node{URL: "http://" + u.Host, User: u.User.Username(), Pass: pass}
}

func loadXPay(path string) (*client.PayLockState, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s client.PayLockState
	return &s, json.Unmarshal(b, &s)
}

func saveXPay(path string, s *client.PayLockState) error {
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
