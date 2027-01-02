package main

// The submarine and sub-asset makers take a node-wallet address only to spend an HTLC,
// never to quote (seqdex #114): every address asked of the node is a key its wallet keeps
// for good, and a supervisor starts a maker again at every reprice. These tests run the
// makers against a relay, a node and a Lightning node that record what is asked of them.
// Nothing inside a maker's process ends its serve loop or joins its lifts, so each maker
// runs in a process of its own, and a test ends it as a supervisor does.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/gorilla/websocket"
	"github.com/thanhpk/randstr"
	"github.com/vulpemventures/go-elements/transaction"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/client"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offer"
	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

const (
	addrTestTip   = 1000
	addrTestBlock = "00000000000000000000000000000000000000000000000000000000000000b1"
)

var (
	addrTestAsset = strings.Repeat("aa", 32)
	addrTestQuote = strings.Repeat("bb", 32)
)

// liveConns holds the connections a fake server serves and counts the goroutines serving
// them, so that a test can end them all.
type liveConns struct {
	mu    sync.Mutex
	shut  bool
	conns []io.Closer
	wg    sync.WaitGroup
}

// enter counts the calling server's goroutine in, unless the server has shut. Each enter
// that returns true needs one wg.Done.
func (s *liveConns) enter() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.shut {
		s.wg.Add(1)
	}
	return !s.shut
}

// hold keeps c to be closed when the server shuts, or closes it now if it has.
func (s *liveConns) hold(c io.Closer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shut {
		_ = c.Close()
		return
	}
	s.conns = append(s.conns, c)
}

// drain returns once every goroutine counted in has ended, which for a server whose clients
// are gone is when it has read all they sent. The server takes no more connections.
func (s *liveConns) drain() {
	s.mu.Lock()
	s.shut = true
	s.mu.Unlock()
	s.wg.Wait()
}

// close closes every connection and returns once every goroutine counted in has ended.
func (s *liveConns) close() {
	s.mu.Lock()
	s.shut = true
	for _, c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// rpcCall is one call on the node: its method, and its first parameter if that is a string.
type rpcCall struct{ method, arg string }

func countCalls(calls []rpcCall, method string) int {
	c := 0
	for _, call := range calls {
		if call.method == method {
			c++
		}
	}
	return c
}

// indexCall is the position of the first call of method on arg, or -1.
func indexCall(calls []rpcCall, method, arg string) int {
	for i, call := range calls {
		if call == (rpcCall{method, arg}) {
			return i
		}
	}
	return -1
}

// countingNode is a node's JSON-RPC: it records every call made on it, gives a new
// address per getnewaddress, and holds the HTLC outputs a test funds and the spends a
// maker broadcasts, each six blocks deep.
type countingNode struct {
	srv *httptest.Server

	mu      sync.Mutex
	calls   []rpcCall
	spks    map[string]string                 // address -> scriptPubKey hex
	issued  map[string]bool                   // scriptPubKey hex of each address given out
	labels  map[string]string                 // label -> the address given out under it
	funded  map[string]map[string]interface{} // txid -> its one output
	spends  []string                          // raw hex of each broadcast
	spendTx map[string]bool                   // txid of each broadcast
}

func newCountingNode(t *testing.T) *countingNode {
	t.Helper()
	n := &countingNode{spks: map[string]string{}, issued: map[string]bool{}, labels: map[string]string{},
		funded: map[string]map[string]interface{}{}, spendTx: map[string]bool{}}
	n.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeRPCError(w, -32700, err.Error())
			return
		}
		res, code := n.answer(req.Method, req.Params)
		if code != 0 {
			writeRPCError(w, code, req.Method+" refused by the test node")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"result": res})
	}))
	t.Cleanup(n.srv.Close)
	return n
}

func (n *countingNode) answer(method string, params []json.RawMessage) (interface{}, int) {
	arg := ""
	if len(params) > 0 {
		_ = json.Unmarshal(params[0], &arg)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls = append(n.calls, rpcCall{method, arg})
	switch method {
	case "getblockcount":
		return addrTestTip, 0
	case "getnewaddress":
		i := len(n.issued) + 1
		addr, spk := fmt.Sprintf("tsq1qdestination%04d", i), fmt.Sprintf("0014%040x", i)
		n.spks[addr], n.issued[spk] = spk, true
		if arg != "" {
			n.labels[arg] = addr
		}
		return addr, 0
	case "getaddressesbylabel":
		addr, ok := n.labels[arg]
		if !ok {
			return nil, -11
		}
		return map[string]interface{}{addr: map[string]string{"purpose": "receive"}}, 0
	case "getaddressinfo":
		return map[string]bool{"ismine": true}, 0
	case "decodescript":
		return map[string]string{"p2sh": n.p2shLocked(arg)}, 0
	case "validateaddress":
		return map[string]interface{}{"isvalid": true, "scriptPubKey": n.spks[arg]}, 0
	case "getfeeexchangerates":
		return map[string]int64{addrTestAsset: 100_000_000, addrTestQuote: 100_000_000}, 0
	case "dumpassetlabels":
		return map[string]string{}, 0
	case "getrawtransaction":
		tx := map[string]interface{}{"confirmations": client.MinSeqClaimDepth, "blockhash": addrTestBlock}
		if out, ok := n.funded[arg]; ok {
			tx["vout"] = []interface{}{out}
		} else if !n.spendTx[arg] {
			return nil, -5
		}
		return tx, 0
	case "getblockheader":
		return map[string]interface{}{"hash": addrTestBlock, "confirmations": client.MinSeqClaimDepth}, 0
	case "sendrawtransaction":
		tx, err := transaction.NewTxFromHex(arg)
		if err != nil {
			return nil, -22
		}
		txid := tx.TxHash().String()
		n.spends = append(n.spends, arg)
		n.spendTx[txid] = true
		return txid, 0
	}
	return nil, -32601
}

// p2shLocked is the address of a redeem script, known to validateaddress from then on.
func (n *countingNode) p2shLocked(scriptHex string) string {
	sum := sha256.Sum256([]byte(scriptHex))
	addr := "2" + hex.EncodeToString(sum[:20])
	n.spks[addr] = "a914" + hex.EncodeToString(sum[:20]) + "87"
	return addr
}

// fund puts an HTLC output of amount atoms of asset on the chain.
func (n *countingNode) fund(script []byte, asset string, amount uint64) *xchain.FundedHTLC {
	n.mu.Lock()
	defer n.mu.Unlock()
	txid := randstr.Hex(32)
	spk := n.spks[n.p2shLocked(hex.EncodeToString(script))]
	n.funded[txid] = map[string]interface{}{"n": 0, "asset": asset,
		"value":        json.Number(fmt.Sprintf("%d.%08d", amount/1e8, amount%1e8)),
		"scriptPubKey": map[string]string{"hex": spk}}
	return &xchain.FundedHTLC{TxID: txid, Amount: amount, AssetID: asset}
}

// takeCalls returns the calls made since it was last called.
func (n *countingNode) takeCalls() []rpcCall {
	n.mu.Lock()
	defer n.mu.Unlock()
	calls := n.calls
	n.calls = nil
	return calls
}

func (n *countingNode) broadcasts() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.spends...)
}

func (n *countingNode) url() string {
	return strings.Replace(n.srv.URL, "http://", "http://u:p@", 1)
}

func (n *countingNode) chain(t *testing.T) *xchain.Chain {
	t.Helper()
	rpc, err := rpcFromURL(n.url())
	if err != nil {
		t.Fatal(err)
	}
	return xchain.NewChain(rpc, "xmm")
}

// destination returns the txid of a raw spend and the script it pays, after checking that
// the node gave that out, so the wallet that owns the node's keys receives the coins.
func (n *countingNode) destination(t *testing.T, raw string) (txid, spk string) {
	t.Helper()
	tx, err := transaction.NewTxFromHex(raw)
	if err != nil {
		t.Fatalf("spend does not decode: %v", err)
	}
	spk = hex.EncodeToString(tx.Outputs[0].Script)
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.issued[spk] {
		t.Fatalf("spend pays script %q, which is no address of the node's wallet", spk)
	}
	return tx.TxHash().String(), spk
}

// fakeLN is a Lightning node's rpc socket. It pays any invoice minted on it.
type fakeLN struct {
	path     string
	live     liveConns
	mu       sync.Mutex
	invoices map[string]*fakeInvoice // bolt11 ->
}

type fakeInvoice struct {
	preimage []byte
	msat     uint64
	paid     chan struct{}
}

func newFakeLN(t *testing.T) *fakeLN {
	t.Helper()
	l := &fakeLN{path: filepath.Join(t.TempDir(), "ln"), invoices: map[string]*fakeInvoice{}}
	ln, err := net.Listen("unix", l.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
		l.live.close()
	})
	l.live.enter()
	go func() {
		defer l.live.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if !l.live.enter() {
				_ = c.Close()
				return
			}
			l.live.hold(c)
			go func() {
				defer l.live.wg.Done()
				l.handle(c)
			}()
		}
	}()
	return l
}

func (l *fakeLN) handle(c net.Conn) {
	defer c.Close()
	var req struct {
		ID     json.RawMessage        `json:"id"`
		Method string                 `json:"method"`
		Params map[string]interface{} `json:"params"`
	}
	if json.NewDecoder(c).Decode(&req) != nil {
		return
	}
	resp := map[string]interface{}{"jsonrpc": "2.0", "id": req.ID}
	l.mu.Lock()
	switch req.Method {
	case "getinfo":
		resp["result"] = map[string]interface{}{"id": "02" + strings.Repeat("cc", 32)}
	case "listpeers":
		resp["result"] = map[string]interface{}{"peers": []interface{}{}}
	case "decode":
		inv := l.invoices[fmt.Sprint(req.Params["string"])]
		if inv == nil {
			resp["result"] = map[string]interface{}{"valid": false}
			break
		}
		h := sha256.Sum256(inv.preimage)
		resp["result"] = map[string]interface{}{"type": "bolt11 invoice", "valid": true,
			"payment_hash": hex.EncodeToString(h[:]), "amount_msat": inv.msat, "min_final_cltv_expiry": 18}
	case "pay":
		inv := l.invoices[fmt.Sprint(req.Params["invstring"])]
		if inv == nil {
			resp["error"] = map[string]interface{}{"code": 210, "message": "no such invoice"}
			break
		}
		close(inv.paid)
		resp["result"] = map[string]interface{}{"status": "complete", "payment_preimage": hex.EncodeToString(inv.preimage)}
	default:
		resp["error"] = map[string]interface{}{"code": -32601, "message": "unknown command " + req.Method}
	}
	l.mu.Unlock()
	_ = json.NewEncoder(c).Encode(resp)
}

// sessionRelay carries one maker's offers and the sealed frames of its lifts.
type sessionRelay struct {
	srv    *httptest.Server
	live   liveConns
	done   chan struct{} // closed when the relay ends
	offers chan *seqobv1.Offer

	mu    sync.Mutex
	conn  *websocket.Conn
	inbox map[string]chan []byte
}

func newSessionRelay(t *testing.T) *sessionRelay {
	t.Helper()
	r := &sessionRelay{done: make(chan struct{}), offers: make(chan *seqobv1.Offer, 64), inbox: map[string]chan []byte{}}
	up := websocket.Upgrader{}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/ws", func(w http.ResponseWriter, req *http.Request) {
		if !r.live.enter() {
			return
		}
		defer r.live.wg.Done()
		c, err := up.Upgrade(w, req, nil)
		if err != nil {
			return
		}
		defer c.Close()
		r.live.hold(c) // hijacked: the server no longer closes it
		r.mu.Lock()
		r.conn = c
		r.mu.Unlock()
		for {
			_, data, err := c.ReadMessage()
			if err != nil {
				return
			}
			var to seqobv1.To
			if jsonUnmarshal.Unmarshal(data, &to) != nil {
				continue
			}
			if o := to.GetOfferSubmit(); o != nil {
				select {
				case r.offers <- o:
				case <-r.done:
					return
				}
			}
			if m := to.GetSwapMsg(); m != nil {
				r.mu.Lock()
				in := r.inbox[m.GetSessionId()]
				r.mu.Unlock()
				if in != nil {
					select {
					case in <- m.GetCiphertext():
					case <-r.done:
						return
					}
				}
			}
		}
	})
	mux.HandleFunc("/v1/offers/cancel", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "{}") })
	r.srv = httptest.NewServer(mux)
	t.Cleanup(func() {
		close(r.done)
		r.live.close()
		r.srv.Close()
	})
	return r
}

func (r *sessionRelay) nextOffer(t *testing.T) *seqobv1.Offer {
	t.Helper()
	select {
	case o := <-r.offers:
		if err := offer.VerifyOffer(o); err != nil {
			t.Fatalf("the maker posted an offer that does not verify: %v", err)
		}
		return o
	case <-time.After(30 * time.Second):
		t.Fatal("no offer posted within 30 s")
		return nil
	}
}

func (r *sessionRelay) toMaker(from *seqobv1.From) error {
	b, err := jsonMarshal.Marshal(from)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.conn.WriteMessage(websocket.TextMessage, b)
}

// lift opens a session on offer o and returns the taker's end of it.
func (r *sessionRelay) lift(t *testing.T, o *seqobv1.Offer, maker *btcec.PublicKey) (*client.Crypter, client.XcSend, client.XcRecv) {
	t.Helper()
	key, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	cr, err := client.NewCrypter(key, maker)
	if err != nil {
		t.Fatal(err)
	}
	sid, in := randstr.Hex(8), make(chan []byte, 8)
	r.mu.Lock()
	r.inbox[sid] = in
	r.mu.Unlock()
	if err := r.toMaker(&seqobv1.From{Msg: &seqobv1.From_LiftRequested{LiftRequested: &seqobv1.LiftRequested{
		SessionId: sid, OfferId: o.GetOfferId(), TakerSessionPubkey: key.PubKey().SerializeCompressed()}}}); err != nil {
		t.Fatal(err)
	}
	send := func(sealed []byte) error {
		return r.toMaker(&seqobv1.From{Msg: &seqobv1.From_SwapMsg{SwapMsg: &seqobv1.SwapMsg{SessionId: sid, Ciphertext: sealed}}})
	}
	recv := func(wait time.Duration) ([]byte, error) {
		select {
		case b := <-in:
			return b, nil
		case <-time.After(wait):
			return nil, fmt.Errorf("no frame from the maker in %s", wait)
		}
	}
	return cr, send, recv
}

// awaitServing returns once the maker refuses a lift of an offer that is not its own. It
// does that from its serve loop, so whatever it asks of the node to quote it has asked.
func (r *sessionRelay) awaitServing(t *testing.T, maker *btcec.PublicKey) {
	t.Helper()
	_, _, recv := r.lift(t, &seqobv1.Offer{OfferId: "another-offer"}, maker)
	if _, err := recv(10 * time.Second); err != nil {
		t.Fatalf("the maker posted its offer but does not serve: %v", err)
	}
}

// addrTestMaker is a maker to run and the servers it runs against.
type addrTestMaker struct {
	Mode    string // as the -mode flag
	Reverse bool   // lightning: sell the asset
	Quote   string // subasset, subasset-sell: the quote asset, or none for bitcoin
	Fills   bool   // lightning: settle 0-conf lifts and quote again after each

	Key, Relay, Node, LNSocket, StateDir string
}

func (m addrTestMaker) run() error {
	mk := loadOrGenKey(m.Key)
	pub := mk.PubKey().SerializeCompressed()
	switch m.Mode {
	case "lightning":
		cfg := submarineMakerConfig{relay: m.Relay, makerKey: mk, makerPubHex: hex.EncodeToString(pub), makerPubKey: pub,
			asset: addrTestAsset, assetAmt: 1_000_000, btcSats: 50_000, expiry: time.Hour, seqRPCURL: m.Node, seqWallet: "xmm",
			lnSocket: m.LNSocket, seqDelta: 1000, subAnchor: 3, onchainCltv: 144, reverse: m.Reverse, stateDir: m.StateDir}
		if m.Fills {
			cfg.spendFee, cfg.max0conf, cfg.requote = 1000, 1_000_000, true
		}
		runSubmarineMaker(cfg)
	case "subasset":
		runSubAssetMaker(subAssetMakerConfig{relay: m.Relay, makerKey: mk, makerPubHex: hex.EncodeToString(pub), makerPubKey: pub,
			asset: addrTestAsset, assetAmt: 1_000_000, btcSats: 50_000, expiry: time.Hour, btcRPCURL: m.Node, btcWallet: "mm-btc",
			btcChainName: "testnet4", quoteAsset: m.Quote, seqRPCURL: m.Node, seqWallet: "xmm", assetLnSock: m.LNSocket,
			btcDelta: 144, minBTCConf: client.MinBTCLegDepth, stateDir: m.StateDir})
	case "subasset-sell":
		runSubAssetSellMaker(subAssetSellMakerConfig{relay: m.Relay, makerKey: mk, makerPubHex: hex.EncodeToString(pub), makerPubKey: pub,
			asset: addrTestAsset, assetAmt: 1_000_000, btcSats: 50_000, expiry: time.Hour, btcRPCURL: m.Node, btcWallet: "mm-btc",
			btcChainName: "testnet4", quoteAsset: m.Quote, seqRPCURL: m.Node, seqWallet: "xmm", assetLnSock: m.LNSocket,
			btcDelta: 144, stateDir: m.StateDir})
	default:
		return fmt.Errorf("no maker of mode %q", m.Mode)
	}
	return fmt.Errorf("the maker returned")
}

const addrTestMakerEnv = "SEQOB_ADDR_TEST_MAKER"

// TestWalletAddressMakerChild is the maker process startMaker starts. It ends on SIGTERM as
// seqob-maker does: at once with no lift in flight, otherwise once the lift has ended.
func TestWalletAddressMakerChild(t *testing.T) {
	spec := os.Getenv(addrTestMakerEnv)
	if spec == "" {
		t.Skip("run by startMaker")
	}
	var m addrTestMaker
	if err := json.Unmarshal([]byte(spec), &m); err != nil {
		t.Fatal(err)
	}
	go func() { // the parent holds stdin open, so no maker outlives it
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(1)
	}()
	armGracefulShutdown(time.Hour) // the parent's limit is the one that counts
	t.Fatal(m.run())
}

// startMaker runs m in a process of its own. stop ends it with SIGTERM and returns once the
// process is gone, with every lift ended. The test's cleanup kills a maker not stopped,
// before the cleanup of any server or directory made earlier.
func startMaker(t *testing.T, m addrTestMaker) (stop func()) {
	t.Helper()
	spec, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer // read only once the process is gone
	cmd := exec.Command(os.Args[0], "-test.run=^TestWalletAddressMakerChild$")
	// Under -race a process sleeps 1 s as it exits, unless told not to. It still exits 66 if
	// it raced, which stop reports.
	cmd.Env = append(os.Environ(), addrTestMakerEnv+"="+string(spec), "GORACE=atexit_sleep_ms=0 "+os.Getenv("GORACE"))
	cmd.Stdout, cmd.Stderr = &out, &out
	if _, err := cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		if t.Failed() {
			t.Logf("maker process %d (%v):\n%s", cmd.Process.Pid, cmd.ProcessState, out.String())
		}
	})
	return func() {
		t.Helper()
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatalf("the maker ended before it was told to: %v", err)
		}
		limit := time.AfterFunc(30*time.Second, func() { _ = cmd.Process.Kill() })
		defer limit.Stop()
		if err := cmd.Wait(); err != nil {
			t.Fatalf("the maker did not exit 0 on SIGTERM, with 30 s to do it: %v", err)
		}
	}
}

// submarineTaker funds its asset leg on the counting node and is paid on the fake
// Lightning node.
type submarineTaker struct {
	node *countingNode
	ln   *fakeLN
	hash []byte
	inv  *fakeInvoice
}

func (k *submarineTaker) SeqTip() (int64, error) { return addrTestTip, nil }
func (k *submarineTaker) LockSEQLeg(claimPub, refundPub []byte, coins, asset string, locktime uint32) (*xchain.LegLock, string, error) {
	script, err := xchain.NewSubmarineSwap(nil, nil, xchain.NewHashLockFromHash(k.hash)).SEQHTLCScript(claimPub, refundPub, locktime)
	if err != nil {
		return nil, "", err
	}
	atoms, err := strconv.ParseUint(strings.Replace(coins, ".", "", 1), 10, 64) // eight decimals
	if err != nil {
		return nil, "", err
	}
	return &xchain.LegLock{Script: script, Locktime: locktime, Funded: k.node.fund(script, asset, atoms)}, addrTestBlock, nil
}
func (k *submarineTaker) MintInvoice(preimage []byte, msat uint64, _ uint32, label, _ string) (string, error) {
	k.inv = &fakeInvoice{preimage: preimage, msat: msat, paid: make(chan struct{})}
	k.ln.mu.Lock()
	defer k.ln.mu.Unlock()
	k.ln.invoices["lnbc-"+label] = k.inv
	return "lnbc-" + label, nil
}
func (k *submarineTaker) AwaitInvoicePaid(string, time.Duration) (uint64, error) {
	select {
	case <-k.inv.paid:
		return k.inv.msat, nil
	case <-time.After(10 * time.Second):
		return 0, fmt.Errorf("invoice not paid")
	}
}
func (k *submarineTaker) RefundSEQLeg(*xchain.LegLock, *xchain.Key, uint32, uint64) (string, error) {
	return "", fmt.Errorf("not expected")
}
func (k *submarineTaker) SeqBlockAnchorHeightOf(string) (int64, error) { return addrTestTip, nil }

func addrTestKey(t *testing.T) *xchain.Key {
	t.Helper()
	k, err := xchain.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func addrTestSecret(t *testing.T) ([]byte, []byte) {
	t.Helper()
	p := make([]byte, 32)
	if _, err := rand.Read(p); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(p)
	return p, h[:]
}

// A supervisor runs a maker again at every reprice. Each run posts a quote, and none may
// ask the node for anything but the height.
func TestSubmarineAndSubAssetQuotesTakeNoWalletAddress(t *testing.T) {
	mk, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		maker addrTestMaker
	}{
		{"submarine buy", addrTestMaker{Mode: "lightning"}},
		{"submarine sell", addrTestMaker{Mode: "lightning", Reverse: true}},
		{"subasset for bitcoin", addrTestMaker{Mode: "subasset"}},
		{"subasset for a quote asset", addrTestMaker{Mode: "subasset", Quote: addrTestQuote}},
		{"subasset-sell for bitcoin", addrTestMaker{Mode: "subasset-sell"}},
		{"subasset-sell for a quote asset", addrTestMaker{Mode: "subasset-sell", Quote: addrTestQuote}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, l := newCountingNode(t), newFakeLN(t)
			posted := map[string]bool{}
			for i := 0; i < 10; i++ {
				r, m := newSessionRelay(t), tc.maker
				m.Key, m.Relay, m.Node, m.LNSocket, m.StateDir = hex.EncodeToString(mk.Serialize()), r.srv.URL, n.url(), l.path, t.TempDir()
				stop := startMaker(t, m)
				o := r.nextOffer(t)
				r.awaitServing(t, mk.PubKey())
				stop() // one maker at a time, so the calls below are this start's alone
				r.live.drain()

				if posted[o.GetOfferId()] {
					t.Fatalf("start %d: posted offer %s, which an earlier start posted", i, o.GetOfferId())
				}
				posted[o.GetOfferId()] = true
				if extra := len(r.offers); extra != 0 {
					t.Fatalf("start %d: posted %d offers, want 1", i, extra+1)
				}
				calls := n.takeCalls()
				if got := countCalls(calls, "getnewaddress"); got != 0 {
					t.Fatalf("start %d: the quote took %d wallet addresses, want none", i, got)
				}
				if got := countCalls(calls, "getblockcount"); got == 0 || got != len(calls) {
					t.Fatalf("start %d: quoting called %v on the node, want getblockcount and nothing else", i, calls)
				}
			}
		})
	}
}

// A submarine maker run with -requote fills three lifts, the first of them a slice. Each
// claim pays an address of the maker's wallet that no other claim pays, and posting the
// offer again after each fill takes none.
func TestSubmarineFillClaimsToAWalletAddressAndRequotesWithout(t *testing.T) {
	mk, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	r, n, l := newSessionRelay(t), newCountingNode(t), newFakeLN(t)
	stop := startMaker(t, addrTestMaker{Mode: "lightning", Fills: true, Key: hex.EncodeToString(mk.Serialize()),
		Relay: r.srv.URL, Node: n.url(), LNSocket: l.path, StateDir: t.TempDir()})
	o := r.nextOffer(t)
	r.awaitServing(t, mk.PubKey())
	if got := countCalls(n.takeCalls(), "getnewaddress"); got != 0 {
		t.Fatalf("the first quote took %d wallet addresses, want none", got)
	}

	paid := map[string]bool{}
	for i, take := range []uint64{400_000, 600_000, 600_000} {
		if o.GetBaseAmount() < take {
			t.Fatalf("fill %d: the offer rests %d, want at least %d", i, o.GetBaseAmount(), take)
		}
		secret, hash := addrTestSecret(t)
		// The offer is live again a moment before the maker frees its one slot.
		deadline := time.Now().Add(10 * time.Second)
		for {
			cr, send, recv := r.lift(t, o, mk.PubKey())
			res, err := client.RunTakerSubmarineNormal(client.TakerSubmarineParams{Ops: &submarineTaker{node: n, ln: l, hash: hash},
				Crypter: cr, Secret: secret, SeqRefundKey: addrTestKey(t), ExpectAsset: addrTestAsset, ExpectSeqAmount: o.GetBaseAmount(),
				ExpectInvoiceMsat: o.GetOfferAmount() * 1000, TakeSeqAmount: take}, send, recv)
			if err == nil {
				if !res.Settled {
					t.Fatalf("fill %d: not settled", i)
				}
				break
			}
			if !strings.Contains(err.Error(), "busy") || time.Now().After(deadline) {
				t.Fatalf("fill %d: %v", i, err)
			}
			time.Sleep(10 * time.Millisecond)
		}
		o = r.nextOffer(t) // the quote after the fill

		raws := n.broadcasts()
		if len(raws) != i+1 {
			t.Fatalf("fill %d: %d claims broadcast, want %d", i, len(raws), i+1)
		}
		claim, dest := n.destination(t, raws[i])
		if paid[dest] {
			t.Fatalf("fill %d: claim pays %s, which an earlier claim paid", i, dest)
		}
		paid[dest] = true

		// From the lift to the quote after it: the claim's destination before its broadcast,
		// then the burial check of that very claim, and no address from the broadcast on.
		calls := n.takeCalls()
		sent, buried := indexCall(calls, "sendrawtransaction", raws[i]), indexCall(calls, "getrawtransaction", claim)
		if sent < 0 || buried < sent {
			t.Fatalf("fill %d: no burial check of claim %s after its broadcast: %v", i, claim, calls)
		}
		for _, part := range []struct {
			name  string
			calls []rpcCall
			want  int
		}{
			{"up to the broadcast of the claim", calls[:sent], 1},
			{"from the broadcast to the burial check", calls[sent:buried], 0},
			{"from the burial check to the requote", calls[buried:], 0},
		} {
			if got := countCalls(part.calls, "getnewaddress"); got != part.want {
				t.Fatalf("fill %d: %d wallet addresses taken %s, want %d: %v", i, got, part.name, part.want, calls)
			}
		}
	}
	stop() // the last lift has ended, so nothing it did after its requote is missed
	if got := countCalls(n.takeCalls(), "getnewaddress"); got != 0 {
		t.Fatalf("the maker took %d wallet addresses after its last requote, want none", got)
	}
}

// The other three spends these makers make: the claim of a sub-asset buyer's on-chain leg,
// and the refunds of a sub-asset seller's and a submarine seller's own locks. No two spends
// pay the same address, and each takes one address: its destination.
func TestSubAssetAndReverseSubmarineSpendsPayAWalletAddress(t *testing.T) {
	const locktime, amount, fee = 900, 1_000_000, 1000
	for _, tc := range []struct {
		name  string
		asset string
		spend func(chain *xchain.Chain, leg *xchain.LegLock, key *xchain.Key, secret, hash []byte) error
		claim bool // key is the claim key, not the refund key
		addrs int  // wallet addresses one spend takes
	}{
		{"subasset claim", addrTestQuote, func(c *xchain.Chain, leg *xchain.LegLock, key *xchain.Key, secret, hash []byte) error {
			ops := client.NewLiveSubAssetMakerOpsSeq(c, addrTestQuote, nil, hash)
			if err := ops.InjectSecret(secret); err != nil {
				return err
			}
			_, err := ops.ClaimBTCLeg(leg, key, fee)
			return err
		}, true, 1},
		{"subasset-sell refund", addrTestQuote, func(c *xchain.Chain, leg *xchain.LegLock, key *xchain.Key, secret, _ []byte) error {
			_, err := client.NewLiveSubAssetSellMakerOpsSeq(c, addrTestQuote, nil, secret).RefundBTCLeg(leg, key, locktime, fee)
			return err
		}, false, 1},
		{"submarine sell refund", addrTestAsset, func(c *xchain.Chain, leg *xchain.LegLock, key *xchain.Key, secret, _ []byte) error {
			ops := &client.LiveSubReverseMakerOps{Sub: xchain.NewSubmarineSwap(c, nil, xchain.NewHashLock(secret))}
			raw, err := ops.RefundReverseSEQ(leg, key, locktime, fee)
			if err != nil {
				return err
			}
			_, err = c.Broadcast(raw)
			return err
		}, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newCountingNode(t)
			c := n.chain(t)
			paid := map[string]bool{}
			for i := 0; i < 2; i++ {
				secret, hash := addrTestSecret(t)
				claimKey, refundKey := addrTestKey(t), addrTestKey(t)
				script, err := xchain.NewSwapAsset(c, tc.asset, xchain.NewHashLockFromHash(hash)).SEQHTLCScript(claimKey.PubKey(), refundKey.PubKey(), locktime)
				if err != nil {
					t.Fatal(err)
				}
				key := refundKey
				if tc.claim {
					key = claimKey
				}
				leg := &xchain.LegLock{Script: script, Locktime: locktime, Funded: n.fund(script, tc.asset, amount)}
				if got := countCalls(n.takeCalls(), "getnewaddress"); got != 0 {
					t.Fatalf("spend %d: %d wallet addresses taken before it, want none", i, got)
				}
				if err := tc.spend(c, leg, key, secret, hash); err != nil {
					t.Fatalf("spend %d: %v", i, err)
				}
				if got := countCalls(n.takeCalls(), "getnewaddress"); got != tc.addrs {
					t.Fatalf("spend %d took %d wallet addresses, want %d", i, got, tc.addrs)
				}
				raws := n.broadcasts()
				if len(raws) != i+1 {
					t.Fatalf("spend %d: %d spends broadcast, want %d", i, len(raws), i+1)
				}
				_, dest := n.destination(t, raws[i])
				if paid[dest] {
					t.Fatalf("spend %d pays %s, which the spend before it paid", i, dest)
				}
				paid[dest] = true
			}
		})
	}
}
