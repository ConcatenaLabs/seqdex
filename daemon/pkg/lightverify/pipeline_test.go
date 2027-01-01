package lightverify

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
	"github.com/aejkcs50/seqdex/daemon/pkg/seqdex1"
	"github.com/vulpemventures/go-elements/transaction"
)

func branch(left, right Hash) Hash {
	return doubleSHA256(append(left[:], right[:]...))
}

func TestMerkleProof(t *testing.T) {
	var a, b, c, ab, root Hash
	for i := range a {
		a[i], b[i], c[i] = 1, 2, 3
	}
	copy(ab[:], decode(t, "39ce20bede82c96b8908bec4a157b09c549b3db90b9b474bda9ae9b9030310b4"))
	copy(root[:], decode(t, "223e023fadf1f053df26988871f893c821c28edf77d64a955e6c2a02d547bdac"))
	cc := branch(c, c)
	for _, tc := range []struct {
		name       string
		leaf, root Hash
		proof      MerkleProof
		ok         bool
	}{
		{"single", a, a, MerkleProof{0, 1, nil}, true},
		{"left", a, root, MerkleProof{0, 3, []Hash{b, cc}}, true},
		{"right", b, root, MerkleProof{1, 3, []Hash{a, cc}}, true},
		{"odd tail", c, root, MerkleProof{2, 3, []Hash{ab}}, true},
		{"explicit tail", c, root, MerkleProof{2, 3, []Hash{c, ab}}, false},
		{"mutated tail", c, root, MerkleProof{2, 4, []Hash{c, ab}}, false},
		{"duplicate subtree", a, branch(ab, ab), MerkleProof{0, 4, []Hash{b, ab}}, false},
		{"wrong leaf", b, ab, MerkleProof{0, 2, []Hash{a}}, false},
		{"unused bits", a, ab, MerkleProof{2, 2, []Hash{b}}, false},
		{"no transactions", a, a, MerkleProof{}, false},
		{"short", a, root, MerkleProof{0, 3, []Hash{b}}, false},
		{"long", a, a, MerkleProof{0, 1, []Hash{b}}, false},
		{"too deep", a, a, MerkleProof{0, 1, make([]Hash, 25)}, false},
		{"too wide", a, a, MerkleProof{0, 1<<24 + 1, nil}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifyMerkleProof(tc.leaf, tc.root, tc.proof); (err == nil) != tc.ok {
				t.Errorf("verification error %v", err)
			}
		})
	}
	path := make([]Hash, 24)
	top := a
	for i := range path {
		path[i][0] = byte(i + 1)
		top = branch(top, path[i])
	}
	if err := VerifyMerkleProof(a, top, MerkleProof{0, 1 << 24, path}); err != nil {
		t.Fatal(err)
	}
}

func TestTemplatePins(t *testing.T) {
	raw, err := os.ReadFile("../seqdex1/testdata/template_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Templates []struct {
			ID  seqdex1.TemplateID `json:"template_id"`
			CMR string
		}
	}
	if err = json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors.Templates {
		if canonicalCMR(v.ID) != v.CMR {
			t.Errorf("CMR for template %d", v.ID)
		}
	}
}

func setup(t *testing.T) (Config, SwapSnapshot) {
	t.Helper()
	headers, refs := chain(t)
	cfg := Config{
		Genesis: Hash{8}, Checkpoint: refs[0], MinAnchorDepth: 3,
		PoWLimit:   targetFor(t, 0x207fffff),
		Committees: make(map[Hash]Committee),
		Policy:     seqdex1.Policy{DripScript: decode(t, "5120583c3a46f329e53f91c25e80802b3c5a6a6754599c24e52ba1c989039c9c8c4c")},
		BLS: aggregateCheck(func(keys [][48]byte, digest Hash, sig [96]byte) error {
			if len(keys) != 1 || keys[0][0] != 1 || !bytes.Equal(sig[:32], digest[:]) {
				return errors.New("bad signature")
			}
			return nil
		}),
	}
	return cfg, SwapSnapshot{BitcoinHeaders: headers, ReadyPeers: []string{"x", "y", "z"}}
}

func makeTerms(t *testing.T, cfg Config, id seqdex1.TemplateID, num uint64) seqdex1.Disclosure {
	t.Helper()
	n, err := id.TapDataLen()
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, n)
	raw[0], raw[32] = 1, 2
	d := seqdex1.Disclosure{Template: id, TapData: raw, PairVout: seqdex1.NoPair}
	put := func(at int, v uint64) { binary.BigEndian.PutUint64(raw[at:], v) }
	key := covenant.NUMS
	if id == seqdex1.TemplatePool {
		d.PairVout = 1
		put(64, 2)
		put(72, 3)
		put(80, num)
		put(88, 1)
		put(96, 2000)
		put(104, 1)
		put(112, 1)
		copy(raw[120:], key[:])
	} else {
		put(64, num)
		put(72, 1)
		put(80, 2000)
		d.MakerPayoutSPK = append([]byte{0, 20}, bytes.Repeat([]byte{3}, 20)...)
		if id == seqdex1.TemplateRoundOrder {
			out, _, err := covenant.KeyOnlyOutputKey(key)
			if err != nil {
				t.Fatal(err)
			}
			d.MakerPayoutSPK = append([]byte{0x51, 32}, out[:]...)
			d.OptionalKey = key
			copy(raw[156:], key[:])
		}
		maker := sha256.Sum256(d.MakerPayoutSPK)
		copy(raw[88:], maker[:])
		binary.BigEndian.PutUint32(raw[120:], 10000)
		copy(raw[124:], key[:])
	}
	put(n-40, 5)
	fee := sha256.Sum256(cfg.Policy.DripScript)
	copy(raw[n-32:], fee[:])
	return d
}

func funded(t *testing.T, cfg Config, s SwapSnapshot, d seqdex1.Disclosure, height uint32) OrderOffer {
	t.Helper()
	var cmr Hash
	copy(cmr[:], decode(t, canonicalCMR(d.Template)))
	tree, err := covenant.DeriveDataTreeFromHash(cmr, covenant.TapDataHash(d.TapData))
	if err != nil {
		t.Fatal(err)
	}
	tx := transaction.NewTx(2)
	prev := Hash{9}
	tx.AddInput(transaction.NewTxInput(prev[:], height))
	for _, asset := range []Hash{{1}, {2}} {
		coin := covenant.ExplicitCoin(asset, 10000, tree.ScriptPubKey)
		tx.AddOutput(transaction.NewTxOutput(coin.Asset, coin.Value, coin.Script))
		if d.Template != seqdex1.TemplatePool {
			break
		}
	}
	raw, err := tx.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	txid := Hash(tx.TxHash())
	sibling := Hash{0xab}
	root := branch(sibling, txid)
	hdr := make([]byte, 113)
	parent := Hash{byte(height), 1}
	cfg.Committees[parent] = committee()
	copy(hdr[4:], parent[:])
	copy(hdr[36:], root[:])
	binary.LittleEndian.PutUint32(hdr[72:], height)
	anchor, err := cfg.Checkpoint.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	copy(hdr[76:], anchor)
	block := BlockRef{height, doubleSHA256(hdr)}
	cert := FinalityProof{Block: block, Parent: parent, Epoch: 8, Signers: []uint32{1}}
	digest := FinalityDigest(cfg.Genesis, height, 8, block.Hash)
	copy(cert.Signature[:], digest[:])
	leaf, err := d.Tapscript(covenant.NUMS)
	if err != nil {
		t.Fatal(err)
	}
	btcTip := BlockRef{102, doubleSHA256(s.BitcoinHeaders[2])}
	o := OrderOffer{
		Header: hdr, Finality: cert, TxID: txid, StrippedTx: raw, Proof: MerkleProof{1, 2, []Hash{sibling}},
		Terms: d, CMR: cmr, BitcoinPeers: []BitcoinPeer{{"a", cfg.Checkpoint, btcTip}, {"b", cfg.Checkpoint, btcTip}},
	}
	for _, id := range []string{"c", "d", "e"} {
		o.SequentiaPeers = append(o.SequentiaPeers, SequentiaPeer{
			PeerID: id, Block: block, Tip: BlockRef{200, Hash{77}}, Anchor: cfg.Checkpoint, AnchorDepth: 3,
			PosFinal: true, ChainOperational: true, AnchorStatus: "standing",
			TxID: txid, TxIndex: 1, TxCount: 2, Vout: d.Vout, PairVout: d.PairVout, Unspent: true,
			Witness: [][]byte{make([]byte, 64), append([]byte(nil), leaf...), append([]byte{0xc4}, covenant.NUMS[:]...)},
		})
	}
	return o
}

func wantStep(t *testing.T, err error, n int, code string) {
	t.Helper()
	var step *StepError
	if !errors.As(err, &step) || step.Step != n || step.Code != code || step.Message == "" || step.Error() == "" {
		t.Fatalf("got %v, want step %d (%s)", err, n, code)
	}
}

func TestSnapshotWalk(t *testing.T) {
	cfg, s := setup(t)
	order := funded(t, cfg, s, makeTerms(t, cfg, seqdex1.TemplateOrder, 2), 20)
	round := funded(t, cfg, s, makeTerms(t, cfg, seqdex1.TemplateRoundOrder, 1), 30)
	pool := funded(t, cfg, s, makeTerms(t, cfg, seqdex1.TemplatePool, 2), 10)
	s.Offers = []OrderOffer{order, round, pool}
	for _, o := range s.Offers {
		if err := VerifyOrderOffer(cfg, s.BitcoinHeaders, o, s.ReadyPeers); err != nil {
			t.Fatal(err)
		}
	}
	got, err := VerifySwapSnapshot(cfg, s)
	if err != nil || len(got.Walk) != 2 || got.Walk[0].Template != seqdex1.TemplatePool || got.Walk[0].BlockHeight != 10 ||
		got.Walk[1].Template != seqdex1.TemplateOrder || got.Walk[1].BlockHeight != 20 ||
		len(got.RoundOffers) != 1 || got.RoundOffers[0].Template != seqdex1.TemplateRoundOrder || got.RoundOffers[0].BlockHeight != 30 {
		t.Fatalf("walk %+v %v", got, err)
	}
	if s.Offers[0].TxID != order.TxID {
		t.Fatal("input reordered")
	}
	s.Offers = []OrderOffer{pool, order, round}
	again, err := VerifySwapSnapshot(cfg, s)
	if err != nil || !reflect.DeepEqual(got, again) {
		t.Fatalf("walk changed %+v %v", again, err)
	}
	s.Offers = []OrderOffer{round}
	onlyRound, err := VerifySwapSnapshot(cfg, s)
	if err != nil || len(onlyRound.Walk) != 0 || !reflect.DeepEqual(onlyRound.RoundOffers, got.RoundOffers) {
		t.Fatalf("round-only snapshot %+v %v", onlyRound, err)
	}
	pool.PoolBuy = true
	s.Offers = []OrderOffer{pool}
	bid, err := VerifySwapSnapshot(cfg, s)
	if err != nil || len(bid.Walk) != 1 || bid.Walk[0].Price != (seqdex1.Price{Want: 3, Offer: 2}) || len(bid.RoundOffers) != 0 {
		t.Fatalf("pool bid %+v %v", bid, err)
	}
	s.Offers = append(s.Offers, round)
	_, err = VerifySwapSnapshot(cfg, s)
	wantStep(t, err, 6, "market")
}

func TestAnchorDepthSkew(t *testing.T) {
	cfg, s := setup(t)
	o := funded(t, cfg, s, makeTerms(t, cfg, seqdex1.TemplateOrder, 1), 10)
	o.SequentiaPeers[2].AnchorDepth++
	if err := VerifyOrderOffer(cfg, s.BitcoinHeaders, o, s.ReadyPeers); err != nil {
		t.Fatal(err)
	}
}

func TestCoinbaseFunding(t *testing.T) {
	cfg, s := setup(t)
	o := funded(t, cfg, s, makeTerms(t, cfg, seqdex1.TemplateOrder, 1), 10)
	o.Proof.Index = 0
	for i := range o.SequentiaPeers {
		o.SequentiaPeers[i].TxIndex = 0
	}
	root := branch(o.TxID, o.Proof.Siblings[0])
	if err := VerifyMerkleProof(o.TxID, root, o.Proof); err != nil {
		t.Fatal(err)
	}
	if _, err := checkInclusion(o, root); err == nil {
		t.Fatal("accepted funding at the coinbase index")
	}
}

func TestPoolDepth(t *testing.T) {
	cfg, s := setup(t)
	// Each output holds 10000 and the minimum lot is 2000.
	for _, tc := range []struct {
		name        string
		buy         bool
		base, quote uint64
		ok          bool
	}{
		{"sell below reserve", false, 10001, 1, false},
		{"sell at reserve", false, 10000, 1, false},
		{"sell short lot", false, 8001, 1, false},
		{"sell exact lot", false, 8000, 10000, true},
		{"buy below reserve", true, 1, 10001, false},
		{"buy at reserve", true, 1, 10000, false},
		{"buy one atom", true, 10000, 9999, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := makeTerms(t, cfg, seqdex1.TemplatePool, 2)
			binary.BigEndian.PutUint64(d.TapData[104:], tc.base)
			binary.BigEndian.PutUint64(d.TapData[112:], tc.quote)
			o := funded(t, cfg, s, d, 10)
			o.PoolBuy = tc.buy
			s.Offers = []OrderOffer{o}
			got, err := VerifySwapSnapshot(cfg, s)
			if tc.ok {
				if err != nil || len(got.Walk) != 1 {
					t.Fatalf("missing pool %+v %v", got, err)
				}
			} else {
				wantStep(t, err, 4, "covenant")
				if got != nil {
					t.Fatal("returned a snapshot with insufficient pool depth")
				}
			}
		})
	}
}

func TestPipelineRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		step int
		code string
		edit func(*OrderOffer)
	}{
		{"truncated header", 1, "header", func(o *OrderOffer) { o.Header = o.Header[:100] }},
		{"substituted Merkle root", 1, "seq_quorum", func(o *OrderOffer) { o.Header[36]++ }},
		{"substituted anchor", 1, "seq_quorum", func(o *OrderOffer) { o.Header[80]++ }},
		{"two Sequentia peers", 1, "seq_quorum", func(o *OrderOffer) { o.SequentiaPeers = o.SequentiaPeers[:2] }},
		{"duplicate Bitcoin peer", 1, "btc_quorum", func(o *OrderOffer) { o.BitcoinPeers[0].PeerID = "b" }},
		{"wrong tip", 1, "btc_quorum", func(o *OrderOffer) { o.BitcoinPeers[1].Tip.Height++ }},
		{"offer depth", 2, "anchor_depth", func(o *OrderOffer) { o.MinAnchorDepth = 4 }},
		{"not final", 2, "anchor_status", func(o *OrderOffer) { o.SequentiaPeers[2].PosFinal = false }},
		{"conflict", 2, "anchor_status", func(o *OrderOffer) { o.SequentiaPeers[1].UnresolvedConflict = true }},
		{"stalled", 2, "anchor_status", func(o *OrderOffer) { o.SequentiaPeers[0].ChainOperational = false }},
		{"orphan", 2, "anchor_status", func(o *OrderOffer) { o.SequentiaPeers[1].AnchorStatus = "orphaned" }},
		{"insufficient depth", 2, "anchor_status", func(o *OrderOffer) { o.SequentiaPeers[2].AnchorDepth-- }},
		{"signature", 2, "posfinproof", func(o *OrderOffer) { o.Finality.Signature[0]++ }},
		{"proof for different block", 2, "posfinproof", func(o *OrderOffer) { o.Finality.Block.Hash[1]++ }},
		{"spent", 3, "inclusion", func(o *OrderOffer) { o.SequentiaPeers[2].Unspent = false }},
		{"wrong count", 3, "inclusion", func(o *OrderOffer) { o.SequentiaPeers[0].TxCount++ }},
		{"wrong output", 3, "inclusion", func(o *OrderOffer) { o.SequentiaPeers[0].Vout++ }},
		{"absent output", 3, "inclusion", func(o *OrderOffer) {
			o.Terms.Vout = 1
			for i := range o.SequentiaPeers {
				o.SequentiaPeers[i].Vout = 1
			}
		}},
		{"wrong branch", 3, "inclusion", func(o *OrderOffer) { o.Proof.Siblings[0][0]++ }},
		{"txid mismatch", 3, "inclusion", func(o *OrderOffer) { o.StrippedTx[0]++ }},
		{"witness flag", 3, "inclusion", func(o *OrderOffer) { o.StrippedTx[4] = 1 }},
		{"unknown template", 4, "covenant", func(o *OrderOffer) { o.Terms.Template = 255 }},
		{"wrong root", 4, "covenant", func(o *OrderOffer) { o.CMR[1]++ }},
		{"below fee", 4, "covenant", func(o *OrderOffer) { o.Terms.TapData[163] = 4 }},
		{"wrong drip", 4, "covenant", func(o *OrderOffer) { o.Terms.TapData[164]++ }},
		{"wrong maker", 4, "covenant", func(o *OrderOffer) { o.Terms.MakerPayoutSPK[2]++ }},
		{"wrong program", 4, "covenant", func(o *OrderOffer) { o.Terms.TapData[121]++ }},
		{"spurious bid", 4, "covenant", func(o *OrderOffer) { o.PoolBuy = true }},
		{"wrong leaf version", 5, "disclosure", func(o *OrderOffer) { o.SequentiaPeers[0].Witness[2][0] = 0xc0 }},
		{"bad magic", 5, "disclosure", func(o *OrderOffer) { o.SequentiaPeers[0].Witness[1][2]++ }},
		{"wrong signature size", 5, "disclosure", func(o *OrderOffer) { o.SequentiaPeers[0].Witness[0] = make([]byte, 65) }},
		{"annex", 5, "disclosure", func(o *OrderOffer) { o.SequentiaPeers[2].Witness = append(o.SequentiaPeers[2].Witness, []byte{0x50}) }},
		{"disagreeing witnesses", 5, "disclosure", func(o *OrderOffer) { o.SequentiaPeers[1].Witness[0][1]++ }},
		{"different disclosure", 5, "disclosure", func(o *OrderOffer) {
			for _, p := range o.SequentiaPeers {
				p.Witness[1][2+len(seqdex1.Magic)]++
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, s := setup(t)
			o := funded(t, cfg, s, makeTerms(t, cfg, seqdex1.TemplateOrder, 1), 10)
			tc.edit(&o)
			err := VerifyOrderOffer(cfg, s.BitcoinHeaders, o, s.ReadyPeers)
			wantStep(t, err, tc.step, tc.code)
		})
	}
}

func TestSnapshotRefusals(t *testing.T) {
	cfg, s := setup(t)
	check := func(step int, code string) {
		t.Helper()
		walk, err := VerifySwapSnapshot(cfg, s)
		wantStep(t, err, step, code)
		if walk != nil {
			t.Error("partial walk on failure")
		}
	}
	check(1, "empty_snapshot")
	a := funded(t, cfg, s, makeTerms(t, cfg, seqdex1.TemplateOrder, 1), 10)
	b := funded(t, cfg, s, makeTerms(t, cfg, seqdex1.TemplateOrder, 2), 10)
	s.Offers = []OrderOffer{a, b}
	check(1, "snapshot_block")
	for i := range b.SequentiaPeers {
		b.SequentiaPeers[i].Tip.Height++
	}
	check(1, "snapshot_tip")
	s.Offers = []OrderOffer{a, a}
	check(6, "duplicate_output")
	s.Offers = s.Offers[:1]
	s.ReadyPeers = []string{"1", "1", "2"}
	check(6, "completion")
	s.ReadyPeers = []string{"1", "2"}
	check(6, "completion")
	cfg.MinAnchorDepth = 0
	check(2, "anchor_depth")
	cfg.MinAnchorDepth = 4
	check(2, "anchor_depth")
	s.BitcoinHeaders[1][4]++
	check(2, "bitcoin_chain")
}

func TestCovenantPolicy(t *testing.T) {
	cfg, s := setup(t)
	for _, tc := range []struct {
		name string
		id   seqdex1.TemplateID
		edit func(*seqdex1.Disclosure)
		want error
	}{
		{"pool buy", seqdex1.TemplatePool, func(d *seqdex1.Disclosure) {
			binary.BigEndian.PutUint64(d.TapData[96:], 1999)
		}, seqdex1.ErrMinLot},
		{"pool sell", seqdex1.TemplatePool, func(d *seqdex1.Disclosure) {
			binary.BigEndian.PutUint64(d.TapData[88:], 3)
		}, seqdex1.ErrMinLot},
		{"ask only", seqdex1.TemplatePool, func(d *seqdex1.Disclosure) {
			binary.BigEndian.PutUint64(d.TapData[64:], 0)
			binary.BigEndian.PutUint64(d.TapData[96:], 1000)
		}, nil},
		{"floor at minimum bps", seqdex1.TemplateOrder, func(d *seqdex1.Disclosure) {
			binary.BigEndian.PutUint64(d.TapData[80:], 999)
			binary.BigEndian.PutUint64(d.TapData[156:], 10)
		}, seqdex1.ErrMinLot},
		{"round limit", seqdex1.TemplateRoundOrder, func(d *seqdex1.Disclosure) {
			binary.BigEndian.PutUint64(d.TapData[72:], 3)
		}, seqdex1.ErrMinLot},
		{"key only", seqdex1.TemplateRoundOrder, func(d *seqdex1.Disclosure) {
			copy(d.MakerPayoutSPK[2:], d.OptionalKey[:])
			hash := sha256.Sum256(d.MakerPayoutSPK)
			copy(d.TapData[88:], hash[:])
		}, seqdex1.ErrNotKeyOnly},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := makeTerms(t, cfg, tc.id, 2)
			tc.edit(&d)
			o := funded(t, cfg, s, d, 10)
			err := VerifyOrderOffer(cfg, s.BitcoinHeaders, o, s.ReadyPeers)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
			if tc.want != nil {
				wantStep(t, err, 4, "covenant")
			}
		})
	}
}

func TestFundingBindings(t *testing.T) {
	cfg, s := setup(t)
	o := funded(t, cfg, s, makeTerms(t, cfg, seqdex1.TemplatePool, 2), 10)
	outs, err := covenant.ReadOutputs(o.StrippedTx)
	if err != nil {
		t.Fatal(err)
	}
	for _, idx := range []int{0, 1} {
		for _, change := range []func(*covenant.Output){
			func(out *covenant.Output) { out.Value = 0 }, func(out *covenant.Output) { out.HasNonce = true },
			func(out *covenant.Output) { out.Script = nil }, func(out *covenant.Output) { out.Asset[0]++ },
			func(out *covenant.Output) { out.ValueExplicit = false }, func(out *covenant.Output) { out.AssetExplicit = false },
		} {
			bad := append([]covenant.Output(nil), outs...)
			change(&bad[idx])
			if _, err := checkTerms(cfg.Policy, o, bad); err == nil {
				t.Errorf("accepted changed output %d", idx)
			}
		}
	}
	o.StrippedTx = o.StrippedTx[:8]
	o.TxID = doubleSHA256(o.StrippedTx)
	for i := range o.SequentiaPeers {
		o.SequentiaPeers[i].TxID = o.TxID
	}
	if _, err := checkInclusion(o, branch(o.Proof.Siblings[0], o.TxID)); err == nil {
		t.Error("truncated transaction")
	}
}

func TestSnapshotSequence(t *testing.T) {
	cfg, s := setup(t)
	a := funded(t, cfg, s, makeTerms(t, cfg, seqdex1.TemplateOrder, 1), 10)
	b := funded(t, cfg, s, makeTerms(t, cfg, seqdex1.TemplateRoundOrder, 2), 11)
	s.Offers = []OrderOffer{b, a}
	_, err := VerifySwapSnapshot(cfg, s)
	wantStep(t, err, 1, "snapshot_block")

	earlier, err := ParseSequentiaHeader(a.Header)
	if err != nil {
		t.Fatal(err)
	}
	later, err := ParseSequentiaHeader(b.Header)
	if err != nil {
		t.Fatal(err)
	}
	later.Parent = earlier.Block.Hash
	if err := checkBlockSequence(map[uint32]SequentiaHeader{11: later, 10: earlier}); err != nil {
		t.Fatal(err)
	}
	earlier.Anchor.Height++
	if err := checkBlockSequence(map[uint32]SequentiaHeader{11: later, 10: earlier}); err == nil {
		t.Error("accepted a backwards anchor")
	}
}
