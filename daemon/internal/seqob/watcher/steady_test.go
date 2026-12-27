package watcher

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	seqobv1 "github.com/aejkcs50/seqdex/daemon/api-spec/protobuf/gen/seqob/v1"
	"github.com/aejkcs50/seqdex/daemon/internal/seqob/offerstore"
)

type steadyFakeChain struct {
	*fakeChain
	blocks          map[string]TxStatus
	blockErrs       map[string]error
	txErrs          map[string]error
	hashByHeight    map[int64]string
	ancestors       map[string]bool // "tipHash->ancHash" overrides when set
	steadyFloor     SteadyFloor
	steadyOK        bool
	steadyErr       error
	onTip           func(call int) (string, int64, error, bool)
	tipCalls        int
	txStatusCalls   int
	blockCalls      int
	hashAtCalls     int
	isAncestorCalls int
	steadyRefCalls  int
}

func newSteadyFakeChain(tipHash string, tipHeight, anchorHeight int64) *steadyFakeChain {
	fc := newFakeChain()
	fc.hash = tipHash
	fc.height = tipHeight
	fc.anchor = AnchorTip{Anchored: true, Height: anchorHeight, Status: "ok"}
	return &steadyFakeChain{
		fakeChain:    fc,
		blocks:       map[string]TxStatus{},
		blockErrs:    map[string]error{},
		txErrs:       map[string]error{},
		hashByHeight: map[int64]string{tipHeight: tipHash},
	}
}

func (c *steadyFakeChain) Tip() (string, int64, error) {
	c.tipCalls++
	if c.onTip != nil {
		if h, ht, err, ok := c.onTip(c.tipCalls); ok {
			return h, ht, err
		}
	}
	return c.fakeChain.Tip()
}

func (c *steadyFakeChain) TxStatus(txid string) (TxStatus, error) {
	c.txStatusCalls++
	if err := c.txErrs[txid]; err != nil {
		return TxStatus{}, err
	}
	return c.fakeChain.TxStatus(txid)
}

func (c *steadyFakeChain) BlockStatus(blockHash string) (TxStatus, error) {
	c.blockCalls++
	if err := c.blockErrs[blockHash]; err != nil {
		return TxStatus{}, err
	}
	if bs, ok := c.blocks[blockHash]; ok {
		return bs, nil
	}
	return TxStatus{}, nil
}

func (c *steadyFakeChain) BlockHashAt(height int64) (string, error) {
	c.hashAtCalls++
	return c.hashByHeight[height], nil
}

func (c *steadyFakeChain) IsAncestor(tipHash string, tipHeight int64, ancHash string, ancHeight int64) (bool, error) {
	c.isAncestorCalls++
	if tipHeight == ancHeight {
		return tipHash == ancHash, nil
	}
	if tipHeight < ancHeight || ancHeight <= 0 {
		return false, nil
	}
	if c.ancestors != nil {
		if ok, found := c.ancestors[tipHash+"->"+ancHash]; found {
			return ok, nil
		}
	}
	return c.hashByHeight[ancHeight] == ancHash, nil
}

func (c *steadyFakeChain) ExplicitSteadyRef(tipHash string, tipHeight int64, anchor AnchorTip, minDepth int64) (SteadyFloor, bool, error) {
	c.steadyRefCalls++
	if c.steadyErr != nil {
		return SteadyFloor{}, false, c.steadyErr
	}
	if !c.steadyOK {
		return SteadyFloor{}, false, nil
	}
	return c.steadyFloor, true, nil
}

func (c *steadyFakeChain) resetCounts() {
	c.tipCalls = 0
	c.txStatusCalls = 0
	c.blockCalls = 0
	c.hashAtCalls = 0
	c.isAncestorCalls = 0
	c.steadyRefCalls = 0
}

func TestSteadyFloorSkipsFinalInteractiveFillsAndFailsClosedOnReorgOrStall(t *testing.T) {
	ch := newSteadyFakeChain("b105", 105, 505)
	b100 := TxStatus{InChain: true, Block: "b100", Height: 100, Confirmations: 6, BlockAnchor: 500, CertPresent: true, Certified: true}
	b104 := TxStatus{InChain: true, Block: "b104", Height: 104, Confirmations: 2, BlockAnchor: 504, CertPresent: true, Certified: true}
	ch.blocks["b100"] = b100
	ch.blocks["b104"] = b104
	ch.hashByHeight[100] = "b100"
	ch.hashByHeight[104] = "b104"
	ch.txs["tx1"] = b100
	ch.txs["tx2"] = b100
	ch.txs["tx3"] = b104
	ch.steadyOK = true
	ch.steadyFloor = SteadyFloor{RefHeight: 102, RefHash: "b102", RefAnchorHeight: 502, RefDepth: 3}

	store := offerstore.New(nil)
	pair := &seqobv1.AssetPair{BaseAsset: strings.Repeat("aa", 32), QuoteAsset: strings.Repeat("bb", 32)}
	for _, id := range []struct{ oid, tx string }{{"o1", "tx1"}, {"o2", "tx2"}, {"o3", "tx3"}} {
		o := &seqobv1.Offer{OfferId: id.oid, MakerPubkey: "mk", Pair: pair, MinAnchorDepth: 2}
		store.WatchInteractiveFill(offerstore.Key{MakerPubkey: "mk", OfferID: id.oid}, o, 100, id.tx)
	}

	w := New(ch, NewStoreBook(store), nil)
	w.SetFinalAnchorDepth(2)

	// Pass 1 (cold start): must verify all 3 fills once.
	ch.resetCounts()
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatalf("pass 1: %v", err)
	}
	if ch.txStatusCalls != 3 {
		t.Fatalf("pass 1 txStatusCalls = %d, want 3", ch.txStatusCalls)
	}
	fills := store.CovenantFills(pair, 10)
	byTx := map[string]offerstore.CovenantFill{}
	for _, f := range fills {
		byTx[f.Txid] = f
	}
	if byTx["tx1"].State != offerstore.FillFinal || byTx["tx2"].State != offerstore.FillFinal || byTx["tx3"].State != offerstore.FillConfirmed {
		t.Fatalf("pass 1 states = tx1:%s tx2:%s tx3:%s", byTx["tx1"].State, byTx["tx2"].State, byTx["tx3"].State)
	}

	// Pass 2 (same tip, steady healthy): tx1 and tx2 are skipped with ZERO RPCs;
	// tx3 (above RefHeight, still confirmed) uses BlockStatus("b104") with 0 getrawtransaction calls.
	ch.resetCounts()
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatalf("pass 2: %v", err)
	}
	if ch.steadyRefCalls != 1 {
		t.Fatalf("pass 2 steadyRefCalls = %d, want 1", ch.steadyRefCalls)
	}
	if ch.txStatusCalls != 0 {
		t.Fatalf("pass 2 txStatusCalls = %d, want 0", ch.txStatusCalls)
	}
	if ch.blockCalls != 1 {
		t.Fatalf("pass 2 blockCalls = %d, want 1 (only non-final tx3's block b104)", ch.blockCalls)
	}

	// Pass 3 (linear tip advance 105 -> 106 with unbroken ancestry): tx1 & tx2 still skipped.
	ch.hash = "b106"
	ch.height = 106
	ch.hashByHeight[105] = "b105"
	ch.hashByHeight[106] = "b106"
	ch.resetCounts()
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatalf("pass 3: %v", err)
	}
	if ch.isAncestorCalls != 2 || ch.txStatusCalls != 0 || ch.blockCalls != 1 {
		t.Fatalf("pass 3 calls: isAncestor=%d txStatus=%d block=%d, want 2/0/1", ch.isAncestorCalls, ch.txStatusCalls, ch.blockCalls)
	}

	// Pass 4 (steady probe fails / node enters stall): fails closed, bumps epoch,
	// and rechecks via deduplicated BlockStatus (1 call for b100 shared by tx1 & tx2, 1 for b104).
	ch.steadyOK = false
	ch.resetCounts()
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatalf("pass 4: %v", err)
	}
	if ch.txStatusCalls != 0 || ch.blockCalls != 2 {
		t.Fatalf("pass 4 calls: txStatus=%d block=%d, want 0/2 (b100 deduplicated + b104)", ch.txStatusCalls, ch.blockCalls)
	}

	// Pass 5 (reorg breaks ancestry at height 106 and orphans b100 / tx1 & tx2):
	// fails closed, BlockStatus("b100") reports !InChain, falls back to TxStatus, undoes tx1 & tx2.
	ch.steadyOK = true
	ch.hash = "b107_fork"
	ch.height = 107
	ch.hashByHeight[106] = "b106_fork" // mismatch against lastTipHash b106
	ch.blocks["b100"] = TxStatus{InChain: false}
	ch.txs["tx1"] = TxStatus{InChain: false}
	ch.txs["tx2"] = TxStatus{InChain: false, InMempool: true}
	ch.resetCounts()
	st, err := w.ReconcileOnce()
	if err != nil {
		t.Fatalf("pass 5: %v", err)
	}
	if st.Undone != 2 {
		t.Fatalf("pass 5 undone = %d, want 2", st.Undone)
	}
	if ch.txStatusCalls != 2 {
		t.Fatalf("pass 5 should fall back to TxStatus for orphaned tx1 & tx2, got %d", ch.txStatusCalls)
	}
}

func TestSteadyTrackerFailedForkPassABAReorgCannotSkipOrphanedForkFill(t *testing.T) {
	ch := newSteadyFakeChain("A105", 105, 505)
	a100 := TxStatus{InChain: true, Block: "A100", Height: 100, Confirmations: 6, BlockAnchor: 500, CertPresent: true, Certified: true}
	b100 := TxStatus{InChain: true, Block: "B100", Height: 100, Confirmations: 6, BlockAnchor: 500, CertPresent: true, Certified: true}
	ch.blocks["A100"] = a100
	ch.hashByHeight[100] = "A100"
	ch.txs["txA"] = a100
	ch.steadyOK = true
	ch.steadyFloor = SteadyFloor{RefHeight: 102, RefHash: "A102", RefAnchorHeight: 502, RefDepth: 3}

	store := offerstore.New(nil)
	pair := &seqobv1.AssetPair{BaseAsset: strings.Repeat("aa", 32), QuoteAsset: strings.Repeat("bb", 32)}
	oA := &seqobv1.Offer{OfferId: "oA", MakerPubkey: "mk", Pair: pair, MinAnchorDepth: 2}
	store.WatchInteractiveFill(offerstore.Key{MakerPubkey: "mk", OfferID: "oA"}, oA, 100, "txA")

	w := New(ch, NewStoreBook(store), nil)
	w.SetFinalAnchorDepth(2)

	// Pass 1 on Chain A: binds txA to epoch 1, lastTipHash="A105".
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatalf("pass 1: %v", err)
	}

	// Pass 2: node temporarily reorgs to Fork B (tip B105), sees Fork-B fill txB,
	// AND encounters an RPC error on txErr so endPass receives ok=false.
	oB := &seqobv1.Offer{OfferId: "oB", MakerPubkey: "mk", Pair: pair, MinAnchorDepth: 2}
	oErr := &seqobv1.Offer{OfferId: "oErr", MakerPubkey: "mk", Pair: pair, MinAnchorDepth: 2}
	store.WatchInteractiveFill(offerstore.Key{MakerPubkey: "mk", OfferID: "oB"}, oB, 100, "txB")
	store.WatchInteractiveFill(offerstore.Key{MakerPubkey: "mk", OfferID: "oErr"}, oErr, 100, "txErr")
	ch.hash = "B105"
	ch.height = 105
	ch.hashByHeight[100] = "B100"
	ch.blocks["B100"] = b100
	ch.txs["txB"] = b100
	ch.txErrs["txErr"] = errors.New("transient rpc timeout")
	st2, err := w.ReconcileOnce()
	if err != nil {
		t.Fatalf("pass 2: %v", err)
	}
	if st2.Errors == 0 {
		t.Fatalf("pass 2 expected error on txErr")
	}

	// Pass 3: node reorgs BACK to Chain A (tip A105), where B100/txB do NOT exist.
	// Without continuity-epoch + reset-on-error, lastTipHash would still be "A105"
	// and txB (stamped verifiedTip=105 on Fork B) would be skipped forever!
	delete(ch.txErrs, "txErr")
	ch.hash = "A105"
	ch.height = 105
	ch.hashByHeight[100] = "A100"
	ch.blocks["B100"] = TxStatus{InChain: false}
	ch.txs["txB"] = TxStatus{InChain: false}
	ch.txs["txErr"] = a100
	ch.resetCounts()
	st3, err := w.ReconcileOnce()
	if err != nil {
		t.Fatalf("pass 3: %v", err)
	}
	if st3.Undone != 1 {
		t.Fatalf("pass 3 undone = %d, want 1 (Fork-B fill txB must be undone on return to Chain A)", st3.Undone)
	}
}

func TestSteadyTrackerMidPassTipChangeResetsAndForcesRecheck(t *testing.T) {
	ch := newSteadyFakeChain("A105", 105, 505)
	a100 := TxStatus{InChain: true, Block: "A100", Height: 100, Confirmations: 6, BlockAnchor: 500, CertPresent: true, Certified: true}
	ch.blocks["A100"] = a100
	ch.hashByHeight[100] = "A100"
	ch.txs["txA"] = a100
	ch.steadyOK = true
	ch.steadyFloor = SteadyFloor{RefHeight: 102, RefHash: "A102", RefAnchorHeight: 502, RefDepth: 3}

	store := offerstore.New(nil)
	pair := &seqobv1.AssetPair{BaseAsset: strings.Repeat("aa", 32), QuoteAsset: strings.Repeat("bb", 32)}
	oA := &seqobv1.Offer{OfferId: "oA", MakerPubkey: "mk", Pair: pair, MinAnchorDepth: 2}
	store.WatchInteractiveFill(offerstore.Key{MakerPubkey: "mk", OfferID: "oA"}, oA, 100, "txA")

	w := New(ch, NewStoreBook(store), nil)
	w.SetFinalAnchorDepth(2)

	// Pass 1: tip changes mid-pass before endPass reads chain.Tip().
	ch.onTip = func(call int) (string, int64, error, bool) {
		if call == 1 {
			return "A105", 105, nil, true
		}
		return "A106", 106, nil, true
	}
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatalf("pass 1: %v", err)
	}

	// Pass 2 on A105: must NOT skip because Pass 1 reset due to mid-pass tip change.
	ch.onTip = nil
	ch.resetCounts()
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatalf("pass 2: %v", err)
	}
	if ch.blockCalls != 1 {
		t.Fatalf("pass 2 should re-verify txA via BlockStatus, got blockCalls=%d", ch.blockCalls)
	}
}

func TestPassStatusCacheFallsBackToTxStatusOnBlockStatusError(t *testing.T) {
	ch := newSteadyFakeChain("b105", 105, 505)
	ch.blockErrs["pruned_blk"] = errors.New("getblockheader: rpc -5: Block not found")
	ch.txs["tx1"] = TxStatus{InChain: true, Block: "b102", Height: 102, Confirmations: 4, BlockAnchor: 502, CertPresent: true, Certified: true}

	c := newPassStatusCache(ch, nil, "b105", 105)
	ts, err := c.txStatus("tx1", "pruned_blk")
	if err != nil {
		t.Fatalf("txStatus should fall back on BlockStatus error, got err: %v", err)
	}
	if !ts.InChain || ts.Block != "b102" {
		t.Fatalf("unexpected fallback status: %+v", ts)
	}
	if ch.blockCalls != 1 || ch.txStatusCalls != 1 {
		t.Fatalf("calls: block=%d tx=%d, want 1/1", ch.blockCalls, ch.txStatusCalls)
	}
}

type fakePoolBook struct {
	removeErr error
	removed   int
	moves     []offerstore.PoolMove
}

func (f *fakePoolBook) SnapshotPools() []offerstore.PoolEntry { return nil }
func (f *fakePoolBook) RepointPool(offerstore.Key, string, uint32, string, uint32, uint64) {
}
func (f *fakePoolBook) ReconcilePool(offerstore.Key, uint64) {}
func (f *fakePoolBook) RemovePool(offerstore.Key, seqobv1.OfferStatus) error {
	f.removed++
	return f.removeErr
}
func (f *fakePoolBook) RecordPoolMove(m offerstore.PoolMove) { f.moves = append(f.moves, m) }

func TestRecheckPoolDowngradesFinalAndRetriesRemovePoolOnError(t *testing.T) {
	ch := newSteadyFakeChain("b105", 105, 505)
	b100Final := TxStatus{InChain: true, Block: "b100", Height: 100, Confirmations: 6, BlockAnchor: 500, CertPresent: true, Certified: true}
	b100NotFinal := TxStatus{InChain: true, Block: "b100", Height: 100, Confirmations: 6, BlockAnchor: 500, CertPresent: true, Certified: false}
	ch.blocks["b100"] = b100Final
	ch.txs["wdtx"] = b100Final

	pb := &fakePoolBook{removeErr: errors.New("temporary db error")}
	w := New(ch, nil, nil)
	k := offerstore.Key{MakerPubkey: "mk", OfferID: "p1"}
	w.poolTracks = map[offerstore.Key][]*poolStep{
		k: {{
			spender:  "wdtx",
			withdraw: true,
			required: 2,
		}},
	}
	e := offerstore.PoolEntry{Key: k}

	// Pass 1: becomes final, RemovePool fails -> step.removed must stay false.
	var st Stats
	if keep := w.recheckPool(pb, e, poolSide{}, 105, 1, ch.anchor, true, newPassStatusCache(ch, nil, "b105", 105), SteadyFloor{}, false, &st); keep {
		t.Fatalf("pass 1 expected keep=false on final withdrawal")
	}
	if !w.poolTracks[k][0].final || w.poolTracks[k][0].removed {
		t.Fatalf("after failed RemovePool: final=%v removed=%v, want true/false", w.poolTracks[k][0].final, w.poolTracks[k][0].removed)
	}

	// Pass 2: finality lost while anchorKnown -> step.final must downgrade to false.
	ch.blocks["b100"] = b100NotFinal
	ch.txs["wdtx"] = b100NotFinal
	if keep := w.recheckPool(pb, e, poolSide{}, 105, 1, ch.anchor, true, newPassStatusCache(ch, nil, "b105", 105), SteadyFloor{}, false, &st); !keep {
		t.Fatalf("pass 2 expected keep=true when no longer final")
	}
	if w.poolTracks[k][0].final {
		t.Fatalf("pass 2 expected step.final downgraded to false")
	}

	// Pass 3: finality returns and RemovePool succeeds -> step.removed becomes true.
	ch.blocks["b100"] = b100Final
	ch.txs["wdtx"] = b100Final
	pb.removeErr = nil
	if keep := w.recheckPool(pb, e, poolSide{}, 105, 1, ch.anchor, true, newPassStatusCache(ch, nil, "b105", 105), SteadyFloor{}, false, &st); keep {
		t.Fatalf("pass 3 expected keep=false on final withdrawal")
	}
	if !w.poolTracks[k][0].removed || pb.removed != 2 {
		t.Fatalf("pass 3 expected removed=true and 2 RemovePool calls, got removed=%v calls=%d", w.poolTracks[k][0].removed, pb.removed)
	}
}

func TestRPCChainAtomicExplicitSteadyRefAndResumableIsAncestor(t *testing.T) {
	const tipHeight = 2000 // supports interleaved 800-block and 1,800-block deep walks
	var conflict atomic.Bool
	var tipPosFinal atomic.Bool
	tipPosFinal.Store(true)
	var tipConfs atomic.Int64
	tipConfs.Store(1)
	var headerCalls atomic.Int32

	headers := map[string]map[string]interface{}{}
	for h := int64(0); h <= tipHeight; h++ {
		bh := "blk" + strconv.FormatInt(h, 10)
		prevHash := ""
		if h > 0 {
			prevHash = "blk" + strconv.FormatInt(h-1, 10)
		}
		headers[bh] = map[string]interface{}{
			"confirmations":      tipHeight - h + 1,
			"height":             h,
			"previousblockhash":  prevHash,
			"anchorheight":       int64(505),
			"posfinal":           true,
			"anchorstatus":       "standing",
			"unresolvedconflict": false,
			"chain_operational":  true,
			"anchordepth":        int64(2),
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		reply := func(v interface{}) {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"result": v})
		}
		switch req.Method {
		case "getbestblockhash":
			reply("blk2000")
		case "getblockcount":
			reply(tipHeight)
		case "getblockheader":
			headerCalls.Add(1)
			var bh string
			_ = json.Unmarshal(req.Params[0], &bh)
			if bh == "missing_blk" {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"error": map[string]interface{}{"code": -5, "message": "Block not found"},
				})
				return
			}
			m := map[string]interface{}{}
			for k, v := range headers[bh] {
				m[k] = v
			}
			if bh == "blk2000" {
				m["confirmations"] = tipConfs.Load()
				m["posfinal"] = tipPosFinal.Load()
			}
			if conflict.Load() {
				m["unresolvedconflict"] = true
			}
			reply(m)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	rc := NewRPCChain(u.Hostname(), port, "u", "p").(*rpcChain)
	anchor := AnchorTip{Anchored: true, Height: 505, Status: "ok"}

	// 1. Atomic single-RPC ExplicitSteadyRef succeeds in exactly 1 getblockheader call.
	headerCalls.Store(0)
	sf, ok, err := rc.ExplicitSteadyRef("blk2000", tipHeight, anchor, 2)
	if err != nil || !ok {
		t.Fatalf("ExplicitSteadyRef: ok=%v err=%v", ok, err)
	}
	if sf.RefHash != "blk2000" || sf.RefHeight != tipHeight || sf.RefAnchorHeight != 505 || sf.RefDepth != 2 {
		t.Fatalf("unexpected steady floor: %+v", sf)
	}
	if got := headerCalls.Load(); got != 1 {
		t.Fatalf("ExplicitSteadyRef headerCalls = %d, want 1", got)
	}

	// 2. Unfinalized freshly mined tip (posfinal=false) fails closed.
	tipPosFinal.Store(false)
	if _, ok, err := rc.ExplicitSteadyRef("blk2000", tipHeight, anchor, 2); err != nil || ok {
		t.Fatalf("unfinalized tip must fail closed: ok=%v err=%v", ok, err)
	}
	tipPosFinal.Store(true)

	// 3. Non-leaf tip (confirmations != 1) fails closed.
	tipConfs.Store(2)
	if _, ok, err := rc.ExplicitSteadyRef("blk2000", tipHeight, anchor, 2); err != nil || ok {
		t.Fatalf("non-leaf tip must fail closed: ok=%v err=%v", ok, err)
	}
	tipConfs.Store(1)

	// 4. Stale Anchor() mismatch against tipHdr.AnchorHeight fails closed.
	if _, ok, err := rc.ExplicitSteadyRef("blk2000", tipHeight, AnchorTip{Anchored: true, Height: 506, Status: "ok"}, 2); err != nil || ok {
		t.Fatalf("anchor/tip mismatch must fail closed: ok=%v err=%v", ok, err)
	}

	// 5. Unresolved conflict fails closed.
	conflict.Store(true)
	if _, ok, err := rc.ExplicitSteadyRef("blk2000", tipHeight, anchor, 2); err != nil || ok {
		t.Fatalf("conflict must fail closed: ok=%v err=%v", ok, err)
	}
	conflict.Store(false)

	// 6. BlockStatus maps RPC -5 "Block not found" cleanly to !InChain, nil.
	bs, err := rc.BlockStatus("missing_blk")
	if err != nil || bs.InChain {
		t.Fatalf("BlockStatus(missing_blk) = %+v, err=%v; want !InChain, nil", bs, err)
	}

	// 7. Saturated interleaved competing deep walks via owner-scoped steadyTracker
	// cursors with header cache = 32, stride cache = 2, cursor limit = 2 across
	// 6 deep targets, WITH heavy interleaved Tip() polling from a second consumer
	// sharing the same rpcChain (30 extra Tip() calls per pass): owner-scoped
	// cursors are completely unaffected by shared rpcChain activity and all 6 finish.
	rc.maxHeaderCache = 32
	rc.maxStrideCache = 2
	owner := &steadyTracker{maxCursors: 2}
	targets := []int64{1200, 1100, 900, 700, 400, 200}
	done := make([]bool, len(targets))
	remaining := len(targets)
	for pass := int64(0); pass < 20 && remaining > 0; pass++ {
		// Simulate an independent consumer hammering Tip() on the shared rpcChain.
		for k := 0; k < 30; k++ {
			if _, _, err := rc.Tip(); err != nil {
				t.Fatalf("shared Tip %d: %v", k, err)
			}
		}
		hTip := int64(1990) + pass
		if hTip > tipHeight {
			hTip = tipHeight
		}
		tipBh := "blk" + strconv.FormatInt(hTip, 10)
		owner.beginPass(rc, tipBh, hTip, anchor, true, 2)
		pc := newPassStatusCache(rc, owner, tipBh, hTip)
		for i, th := range targets {
			if done[i] {
				continue
			}
			tBh := "blk" + strconv.FormatInt(th, 10)
			if pc.isAncestorOfTip(tBh, th) {
				done[i] = true
				remaining--
			}
		}
	}
	if remaining != 0 {
		t.Fatalf("saturated deep walks with shared Tip() left %d/%d incomplete (done=%v)", remaining, len(targets), done)
	}
	if ok, err := rc.IsAncestor("blk2000", tipHeight, "fork_blk200", 200); err != nil || ok {
		t.Fatalf("IsAncestor(fork_blk200) = %v, %v; want false, nil", ok, err)
	}

	// 8. Owner-scoped abandoned cursor reclamation: fill all cursor slots with
	// 2 abandoned targets (blk150, blk160), then advance the owner's own passes
	// polling new targets (blk170, blk180) until abandoned cursors expire and
	// the new targets reclaim their slots and complete.
	rc.headerMu.Lock()
	rc.headerLinks = nil
	rc.strideLinks = nil
	rc.headerMu.Unlock()
	owner2 := &steadyTracker{maxCursors: 2}
	owner2.beginPass(rc, "blk2000", tipHeight, anchor, true, 2)
	pc0 := newPassStatusCache(rc, owner2, "blk2000", tipHeight)
	if pc0.isAncestorOfTip("blk150", 150) || pc0.isAncestorOfTip("blk160", 160) {
		t.Fatalf("expected initial walks to pause and seed abandoned cursors")
	}
	got170, got180 := false, false
	for pass := 0; pass < ownerCursorStalePasses+10 && (!got170 || !got180); pass++ {
		owner2.beginPass(rc, "blk2000", tipHeight, anchor, true, 2)
		pc := newPassStatusCache(rc, owner2, "blk2000", tipHeight)
		if !got170 {
			got170 = pc.isAncestorOfTip("blk170", 170)
		}
		if !got180 {
			got180 = pc.isAncestorOfTip("blk180", 180)
		}
	}
	if !got170 || !got180 {
		t.Fatalf("abandoned cursors blocked new targets: got170=%v got180=%v", got170, got180)
	}
}

func TestSteadyTrackerIntraPassABAReorgCaughtByEndPassBlockCheck(t *testing.T) {
	ch := newSteadyFakeChain("A105", 105, 505)
	b100 := TxStatus{InChain: true, Block: "B100", Height: 100, Confirmations: 6, BlockAnchor: 500, CertPresent: true, Certified: true}
	ch.hashByHeight[100] = "A100"
	ch.blocks["B100"] = b100
	ch.txs["txB"] = b100 // observed mid-pass while node was transiently on B
	ch.steadyOK = true
	ch.steadyFloor = SteadyFloor{RefHeight: 102, RefHash: "A102", RefAnchorHeight: 502, RefDepth: 3}

	store := offerstore.New(nil)
	pair := &seqobv1.AssetPair{BaseAsset: strings.Repeat("aa", 32), QuoteAsset: strings.Repeat("bb", 32)}
	oB := &seqobv1.Offer{OfferId: "oB", MakerPubkey: "mk", Pair: pair, MinAnchorDepth: 2}
	store.WatchInteractiveFill(offerstore.Key{MakerPubkey: "mk", OfferID: "oB"}, oB, 100, "txB")

	w := New(ch, NewStoreBook(store), nil)
	w.SetFinalAnchorDepth(2)

	// Pass 1 starts and ends on A105, but txB was read from transient Fork B100.
	// isAncestorOfTip("B100", 100) is false against A105, so txB is never stamped
	// with verifiedEpoch and cannot be skipped on Pass 2 even when steady is active.
	if _, err := w.ReconcileOnce(); err != nil {
		t.Fatalf("pass 1: %v", err)
	}

	// Pass 2 on A105 where B100/txB do not exist must re-check and undo txB.
	ch.blocks["B100"] = TxStatus{InChain: false}
	ch.txs["txB"] = TxStatus{InChain: false}
	ch.resetCounts()
	st2, err := w.ReconcileOnce()
	if err != nil {
		t.Fatalf("pass 2: %v", err)
	}
	if st2.Undone != 1 {
		t.Fatalf("pass 2 undone = %d, want 1 (intra-pass ABA fill txB must be undone)", st2.Undone)
	}
}

type fakeRestingBook struct {
	recorded []offerstore.CovenantFill
	updated  []offerstore.CovenantFill
}

func (f *fakeRestingBook) SnapshotResting() []offerstore.RestingEntry    { return nil }
func (f *fakeRestingBook) RepointResting(offerstore.Key, string, uint64) {}
func (f *fakeRestingBook) HoldResting(offerstore.Key)                    {}
func (f *fakeRestingBook) RemoveResting(offerstore.Key, seqobv1.OfferStatus) error {
	return nil
}
func (f *fakeRestingBook) RecordCovenantFill(c offerstore.CovenantFill, _ *seqobv1.Offer) {
	f.recorded = append(f.recorded, c)
}
func (f *fakeRestingBook) UpdateCovenantFill(c offerstore.CovenantFill) bool {
	f.updated = append(f.updated, c)
	return true
}

func TestRestingMeasureVerifiesBeforeKeepFinalExpiry(t *testing.T) {
	ch := newSteadyFakeChain("b105", 105, 505)
	b100 := TxStatus{InChain: true, Block: "b100", Height: 100, Confirmations: 6, BlockAnchor: 500, CertPresent: true, Certified: true}
	ch.blocks["b100"] = b100
	ch.hashByHeight[100] = "b100"
	ch.txs["roundtx"] = b100
	ch.steadyOK = true
	ch.steadyFloor = SteadyFloor{RefHeight: 102, RefHash: "b102", RefAnchorHeight: 502, RefDepth: 3}

	now := time.Unix(1_700_000_000, 0)
	rb := &fakeRestingBook{}
	r := NewResting(nil, ch, rb, nil)
	r.SetFinalAnchorDepth(2)
	r.SetNow(func() time.Time { return now })
	r.roundOf["ord1"] = leafPos{Txid: "roundtx", Vout: 0}
	r.fills["xfer1"] = &treeFill{
		rec:     offerstore.CovenantFill{Txid: "xfer1", RequiredDepth: 2},
		orderID: "ord1",
		seen:    now,
	}

	// Pass 1 (cold): verifies roundtx once and marks final.
	r.measure()
	if ch.txStatusCalls != 1 || len(rb.recorded) != 1 || rb.recorded[0].State != offerstore.FillFinal {
		t.Fatalf("pass 1: txCalls=%d recorded=%d", ch.txStatusCalls, len(rb.recorded))
	}

	// Pass 2 (within keepFinal): skipped via steady floor with 0 RPCs.
	ch.resetCounts()
	r.measure()
	if ch.txStatusCalls != 0 || ch.blockCalls != 0 {
		t.Fatalf("pass 2 should skip via steady floor: tx=%d block=%d", ch.txStatusCalls, ch.blockCalls)
	}

	// Pass 3 (shared-ancestor ABA guard on explicit-finality chain: active tip
	// is NOT final [steadyOK=false], even though shared ancestor b100 reports
	// final with explicit HeaderDepth): xfer1 MUST be retained because tipFinal is false.
	d10 := int64(10)
	b100.HeaderDepth = &d10
	ch.blocks["b100"] = b100
	ch.txs["roundtx"] = b100
	now = now.Add(keepFinal + time.Minute)
	ch.steadyOK = false
	ch.resetCounts()
	r.measure()
	if _, exists := r.fills["xfer1"]; !exists {
		t.Fatalf("pass 3 must retain expiring explicit-finality fill when leaf tip itself is not atomically final")
	}
	ch.steadyOK = true

	// Pass 3b (deep fill with RequiredDepth=6 > tip's RefDepth=2 on standing final tip):
	// must retire because ts itself is buried >= 6 and leaf tip is atomically standing/conflict-free.
	r.fills["xfer_deep"] = &treeFill{
		rec:     offerstore.CovenantFill{Txid: "xfer_deep", RequiredDepth: 6},
		orderID: "ord1",
		seen:    now.Add(-(keepFinal + time.Minute)),
	}
	ch.anchor.Height = 510
	ch.steadyFloor = SteadyFloor{RefHeight: 105, RefHash: "b105", RefAnchorHeight: 510, RefDepth: 2}
	r.measure()
	if _, exists := r.fills["xfer_deep"]; exists {
		t.Fatalf("pass 3b expected deep fill (RequiredDepth=6 > tip RefDepth=2) to retire on standing final tip")
	}
	if _, exists := r.fills["xfer1"]; exists {
		t.Fatalf("pass 3b expected xfer1 retired on standing final tip")
	}
	// Re-seed xfer1 for mid-pass reorg test below.
	r.fills["xfer1"] = &treeFill{
		rec:     offerstore.CovenantFill{Txid: "xfer1", RequiredDepth: 2},
		orderID: "ord1",
		seen:    now.Add(-(keepFinal + time.Minute)),
	}

	// Pass 4 (past keepFinal with mid-pass reorg): endPass fails and resets epoch,
	// so xfer1 MUST be retained.
	ch.resetCounts()
	ch.onTip = func(call int) (string, int64, error, bool) {
		if call == 1 {
			return "b105", 105, nil, true
		}
		return "b105_fork", 105, nil, true
	}
	r.measure()
	if _, exists := r.fills["xfer1"]; !exists {
		t.Fatalf("pass 4 must retain expiring fill when mid-pass reorg fails endPass")
	}

	// Pass 5 (re-establish unbroken epoch on b105 after Pass 4's reorg reset):
	ch.onTip = nil
	r.fills["xfer2"] = &treeFill{
		rec:     offerstore.CovenantFill{Txid: "xfer2", RequiredDepth: 2},
		orderID: "ord1",
		seen:    now, // not yet past keepFinal
	}
	ch.resetCounts()
	r.measure()
	if _, exists := r.fills["xfer1"]; exists {
		t.Fatalf("pass 5 expected xfer1 evicted on stable final tip b105")
	}

	// Pass 6 (xfer2 now past keepFinal, tip advances > 5,000 blocks on same verified epoch,
	// while an unrelated fill errors): retained fOnEpoch proves ancestry without re-walking
	// and cleanly retires xfer2.
	now = now.Add(keepFinal + time.Minute)
	ch.hash = "b6000"
	ch.height = 6000
	ch.hashByHeight[105] = "b105"
	ch.steadyFloor = SteadyFloor{RefHeight: 6000, RefHash: "b6000", RefAnchorHeight: 510, RefDepth: 2}
	ch.ancestors = map[string]bool{
		"b6000->b105": true,  // unbroken continuity from previous tip
		"b6000->b100": false, // simulate walk budget not yet reaching 5,900 blocks back
	}
	r.roundOf["ord_err"] = leafPos{Txid: "roundtx_err", Vout: 0}
	r.fills["xfer_err"] = &treeFill{
		rec:     offerstore.CovenantFill{Txid: "xfer_err", RequiredDepth: 2},
		orderID: "ord_err",
		seen:    now,
	}
	ch.txErrs["roundtx_err"] = errors.New("temporary rpc error")
	ch.resetCounts()
	r.measure()
	if ch.blockCalls != 1 {
		t.Fatalf("pass 6 past keepFinal should live-verify via BlockStatus before eviction, got blockCalls=%d", ch.blockCalls)
	}
	if _, exists := r.fills["xfer2"]; exists {
		t.Fatalf("pass 6 expected xfer2 evicted via retained epoch ancestry + atomic tip finality")
	}
	if _, exists := r.fills["xfer_err"]; !exists {
		t.Fatalf("pass 6 expected failing xfer_err retained")
	}

	// Pass 7 (unanchored / legacy chain where tipFinal is always false):
	// expired fill still retires once final + tip-anchored + endPass tip stability hold.
	chLegacy := newSteadyFakeChain("l105", 105, 0)
	chLegacy.anchor = AnchorTip{Anchored: false}
	chLegacy.steadyOK = false
	l100 := TxStatus{InChain: true, Block: "l100", Height: 100, Confirmations: 6}
	chLegacy.blocks["l100"] = l100
	chLegacy.hashByHeight[100] = "l100"
	chLegacy.txs["round_leg"] = l100
	rLeg := NewResting(nil, chLegacy, &fakeRestingBook{}, nil)
	rLeg.SetFinalAnchorDepth(2)
	rLeg.SetNow(func() time.Time { return now })
	rLeg.roundOf["ord_leg"] = leafPos{Txid: "round_leg", Vout: 0}
	rLeg.fills["xfer_leg"] = &treeFill{
		rec:     offerstore.CovenantFill{Txid: "xfer_leg", RequiredDepth: 2},
		orderID: "ord_leg",
		seen:    now.Add(-(keepFinal + time.Minute)),
	}
	rLeg.measure()
	if _, exists := rLeg.fills["xfer_leg"]; exists {
		t.Fatalf("pass 7 expected legacy/unanchored expired fill to retire cleanly")
	}
}
