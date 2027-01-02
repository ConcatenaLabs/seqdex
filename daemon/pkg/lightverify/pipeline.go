package lightverify

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sort"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
	"github.com/aejkcs50/seqdex/daemon/pkg/seqdex1"
)

const (
	MaxMerkleDepth     = 24
	MinCompletionPeers = 3
)

// StepError identifies the first failed check. Code is stable across changes
// to the diagnostic message.
type StepError struct {
	Step    int
	Code    string
	Message string
	Cause   error
}

func (e *StepError) Error() string {
	return fmt.Sprintf("step %d (%s): %s", e.Step, e.Code, e.Message)
}

func (e *StepError) Unwrap() error { return e.Cause }

func failure(step int, code string, err error) error {
	return &StepError{Step: step, Code: code, Message: err.Error(), Cause: err}
}

// MerkleProof lists real siblings from leaf to root. Omit the synthetic
// sibling of an odd last node. TxCount must be independently corroborated
// because Bitcoin's Merkle root alone does not commit to the tree width.
type MerkleProof struct {
	Index, TxCount uint32
	Siblings       []Hash
}

// VerifyMerkleProof folds a Bitcoin SHA256d branch. Equal real siblings
// are ambiguous (CVE-2012-2459), even above the leaf level.
func VerifyMerkleProof(txid, root Hash, proof MerkleProof) error {
	i, width, path := proof.Index, proof.TxCount, proof.Siblings
	if width > 1<<MaxMerkleDepth || i >= width || len(path) > MaxMerkleDepth {
		return errors.New("invalid Merkle tree size, index or depth")
	}
	node := txid
	for width > 1 {
		left, right := node, node
		if (i ^ 1) < width {
			if len(path) == 0 || path[0] == node {
				return errors.New("missing or duplicate Merkle sibling")
			}
			if i&1 == 0 {
				right = path[0]
			} else {
				left = path[0]
			}
			path = path[1:]
		}
		var pair [64]byte
		copy(pair[:32], left[:])
		copy(pair[32:], right[:])
		node = doubleSHA256(pair[:])
		i, width = i/2, (width+1)/2
	}
	if len(path) != 0 || node != root {
		return errors.New("excess Merkle siblings or wrong root")
	}
	return nil
}

// Config holds local trust inputs. Committees are indexed by Sequentia
// parent hash. MinAnchorDepth must be positive. Policy supplies S_drip and
// the fee floor for fee-bearing assets.
type Config struct {
	Genesis        Hash
	Checkpoint     BlockRef
	PoWLimit       *big.Int // required maximum Bitcoin target
	MinWork        *big.Int // checkpoint through tip, nil or zero disables the floor
	MinAnchorDepth uint32
	Committees     map[Hash]Committee
	BLS            BLSVerifier
	Policy         seqdex1.Policy

	AllowMinDifficulty bool   // enable the testnet4 exception for blocks over 20 minutes apart
	BIP54Height        uint32 // enforce BIP 54 header timestamp bounds from this height when non-zero (checkpoints crossing height%2016==2015 must include the period-start ancestor)
}

// OrderOffer supplies a signed offer's funding evidence. Header must be the
// Sequentia SER_GETHASH preimage. StrippedTx includes the zero witness flag.
// Peer IDs and observations must come from authenticated local connections.
type OrderOffer struct {
	Header         []byte
	SequentiaPeers []SequentiaPeer
	BitcoinPeers   []BitcoinPeer
	Finality       FinalityProof
	MinAnchorDepth uint32
	TxID           Hash
	StrippedTx     []byte
	Proof          MerkleProof
	CMR            Hash
	Terms          seqdex1.Disclosure
	PoolBuy        bool // pool buys BASE and offers QUOTE
}

// SwapSnapshot covers one side of a market at one pair of chain tips.
// BitcoinHeaders includes the checkpoint and tip. ReadyPeers are the IDs
// of completion peers that confirmed readiness for this snapshot.
type SwapSnapshot struct {
	BitcoinHeaders [][]byte
	Offers         []OrderOffer
	ReadyPeers     []string
}

// VerifyOrderOffer runs the same six checks as a single-entry snapshot.
func VerifyOrderOffer(cfg Config, headers [][]byte, offer OrderOffer, readyPeers []string) error {
	_, err := VerifySwapSnapshot(cfg, SwapSnapshot{
		BitcoinHeaders: headers, Offers: []OrderOffer{offer}, ReadyPeers: readyPeers,
	})
	return err
}

type checkedOffer struct {
	header  SequentiaHeader
	outputs []covenant.Output
	terms   *seqdex1.TapData
}

// FundedOffer records which verified template controls the funding output.
type FundedOffer struct {
	seqdex1.FundedOffer
	Template seqdex1.TemplateID
}

// VerifiedSnapshot separates the taker-fillable walk from round orders.
type VerifiedSnapshot struct {
	Walk        []FundedOffer
	RoundOffers []FundedOffer
}

// VerifySwapSnapshot returns the verified snapshot only after every offer
// passes each check. No partial book is returned on disagreement.
// Each entry uses the covenant's rate, maker key and chain position.
// OfferID is the funding txid (internal hex) and decimal vout joined by ":".
func VerifySwapSnapshot(cfg Config, s SwapSnapshot) (*VerifiedSnapshot, error) {
	if len(s.Offers) == 0 {
		return nil, failure(1, "empty_snapshot", errors.New("no offers"))
	}
	checked := make([]checkedOffer, len(s.Offers))
	anchors := make([]Anchor, len(s.Offers))
	blocks := make(map[uint32]SequentiaHeader)
	var btcTip, seqTip BlockRef
	for i, o := range s.Offers {
		h, err := ParseSequentiaHeader(o.Header)
		if err != nil {
			return nil, failure(1, "header", err)
		}
		seq, err := VerifySequentiaQuorum(o.SequentiaPeers, h)
		if err != nil {
			return nil, failure(1, "seq_quorum", err)
		}
		btc, err := VerifyBitcoinQuorum(o.BitcoinPeers, h.Anchor)
		if err != nil {
			return nil, failure(1, "btc_quorum", err)
		}
		if i > 0 && (seq != seqTip || btc != btcTip) {
			return nil, failure(1, "snapshot_tip", errors.New("different chain tips"))
		}
		if prior, ok := blocks[h.Block.Height]; ok && prior.Block != h.Block {
			return nil, failure(1, "snapshot_block", errors.New("conflicting blocks at one height"))
		}
		blocks[h.Block.Height] = h
		seqTip, btcTip = seq, btc
		checked[i].header, anchors[i] = h, h.Anchor
	}

	if err := checkBlockSequence(blocks); err != nil {
		return nil, failure(1, "snapshot_block", err)
	}
	if err := VerifyBitcoinChain(cfg, btcTip, s.BitcoinHeaders, anchors...); err != nil {
		return nil, failure(2, "bitcoin_chain", err)
	}
	for i, o := range s.Offers {
		if err := checkFinality(cfg, o, checked[i].header, btcTip); err != nil {
			return nil, err
		}
	}

	for i, o := range s.Offers {
		outputs, err := checkInclusion(o, checked[i].header.MerkleRoot)
		if err != nil {
			return nil, failure(3, "inclusion", err)
		}
		checked[i].outputs = outputs
	}
	for i, o := range s.Offers {
		terms, err := checkTerms(cfg.Policy, o, checked[i].outputs)
		if err != nil {
			return nil, failure(4, "covenant", err)
		}
		checked[i].terms = terms
	}
	for _, o := range s.Offers {
		if err := checkDisclosure(o); err != nil {
			return nil, failure(5, "disclosure", err)
		}
	}
	return walk(s, checked)
}

// Even when some heights are absent, anchors cannot move backwards.
// VerifyBitcoinChain also binds each anchor height to a unique hash.
func checkBlockSequence(blocks map[uint32]SequentiaHeader) error {
	heights := make([]uint32, 0, len(blocks))
	for height := range blocks {
		heights = append(heights, height)
	}
	sort.Slice(heights, func(i, j int) bool { return heights[i] < heights[j] })
	for i := 1; i < len(heights); i++ {
		prev, next := blocks[heights[i-1]], blocks[heights[i]]
		if prev.Anchor.Height > next.Anchor.Height {
			return errors.New("Sequentia anchor height decreased")
		}
		if next.Block.Height-prev.Block.Height == 1 && next.Parent != prev.Block.Hash {
			return errors.New("adjacent Sequentia blocks do not link")
		}
	}
	return nil
}

func checkFinality(cfg Config, o OrderOffer, h SequentiaHeader, tip BlockRef) error {
	min := cfg.MinAnchorDepth
	if min == 0 {
		return failure(2, "anchor_depth", errors.New("missing local depth requirement"))
	}
	if o.MinAnchorDepth > min {
		min = o.MinAnchorDepth
	}
	if err := CheckAnchorDepth(h.Anchor.Height, tip.Height, min); err != nil {
		return failure(2, "anchor_depth", err)
	}
	depth := uint64(tip.Height) - uint64(h.Anchor.Height) + 1
	for _, p := range o.SequentiaPeers {
		if !p.PosFinal || !p.ChainOperational || p.UnresolvedConflict || p.AnchorStatus != "standing" || p.AnchorDepth < depth {
			return failure(2, "anchor_status", errors.New("unsafe finality status or insufficient depth"))
		}
	}
	if err := VerifyFinality(cfg.Genesis, h, cfg.Committees[h.Parent], o.Finality, cfg.BLS); err != nil {
		return failure(2, "posfinproof", err)
	}
	return nil
}

func checkInclusion(o OrderOffer, root Hash) ([]covenant.Output, error) {
	if o.Proof.Index == 0 {
		return nil, errors.New("coinbase cannot co-spend a disclosure input")
	}
	for _, p := range o.SequentiaPeers {
		if !p.Unspent || p.TxID != o.TxID || p.TxCount != o.Proof.TxCount || p.TxIndex != o.Proof.Index ||
			p.Vout != o.Terms.Vout || p.PairVout != o.Terms.PairVout {
			return nil, errors.New("unconfirmed or spent funding outpoint")
		}
	}
	if len(o.StrippedTx) < 5 || o.StrippedTx[4] != 0 || len(o.StrippedTx) == 64 || doubleSHA256(o.StrippedTx) != o.TxID {
		return nil, errors.New("invalid stripped funding transaction or txid")
	}
	if err := VerifyMerkleProof(o.TxID, root, o.Proof); err != nil {
		return nil, err
	}
	inputs, outputs, err := covenant.ReadTx(o.StrippedTx)
	if err != nil {
		return nil, err
	}
	if len(inputs) == 0 || int(o.Terms.Vout) >= len(outputs) ||
		(o.Terms.Template == seqdex1.TemplatePool && int(o.Terms.PairVout) >= len(outputs)) {
		return nil, errors.New("missing funding input or output")
	}
	return outputs, nil
}

// Pins match seqdex1/testdata/template_vectors.json (sequentia-contracts
// a9f7a36). Earlier covenant versions have different programs and layouts.
func canonicalCMR(id seqdex1.TemplateID) string {
	switch id {
	case seqdex1.TemplateOrder:
		return "1bf47c88e48638d779cd99cfc6b4f269c983830e24ae6b964ed7ff7a3e02c28e"
	case seqdex1.TemplatePool:
		return "a77b101a3b0be6b9acfa9c954a21462ba09b76f67326b19066b4afd688893ace"
	case seqdex1.TemplateRoundOrder:
		return "e3658075e537d10ae63e82bb00fb5f5160818e4da3795afc40c75dd2f5d8694e"
	}
	return ""
}

func checkTerms(policy seqdex1.Policy, o OrderOffer, outputs []covenant.Output) (*seqdex1.TapData, error) {
	d := &o.Terms
	if canonicalCMR(d.Template) != hex.EncodeToString(o.CMR[:]) {
		return nil, errors.New("unrecognized template CMR")
	}
	t, err := policy.ValidateDisclosure(d, true, true)
	if err != nil {
		return nil, err
	}
	// Section 7 also requires a fee atom at b_min even if the maker
	// committed to a higher rate. Check both enabled directions.
	floor := policy.MinFeeBPS
	if floor == 0 {
		floor = seqdex1.DefaultMinFeeBPS
	}
	minPayment := (10000 + floor - 1) / floor
	if covenant.CeilPrice(t.MinLot, t.RateNum, t.RateDen) < minPayment ||
		(t.BidNum > 0 && t.MinLot < minPayment) {
		return nil, seqdex1.ErrMinLot
	}
	if o.PoolBuy && t.BidNum == 0 {
		return nil, errors.New("no pool bid")
	}
	tree, err := covenant.DeriveDataTreeFromHash(o.CMR, covenant.TapDataHash(d.TapData))
	if err != nil {
		return nil, err
	}
	matches := func(out covenant.Output, asset Hash) bool {
		return out.AssetExplicit && out.Asset == asset && out.ValueExplicit && out.Value > 0 &&
			!out.HasNonce && bytes.Equal(out.Script, tree.ScriptPubKey)
	}
	base := outputs[d.Vout]
	if !matches(base, t.AssetA) || (!o.PoolBuy && base.Value < t.MinLot) {
		return nil, errors.New("funding output does not match covenant or minimum lot")
	}
	if d.Template == seqdex1.TemplatePool {
		quote := outputs[d.PairVout]
		if !matches(quote, t.AssetB) {
			return nil, errors.New("invalid paired pool output")
		}
		// The pool terms precede the fee fields in the validated data leaf.
		pool, err := covenant.PoolFromTerms(d.TapData[:covenant.PoolTermsLen])
		if err != nil {
			return nil, err
		}
		askBase, bidQuote := pool.Depth(base.Value, quote.Value)
		if (!o.PoolBuy && askBase < t.MinLot) || (o.PoolBuy && bidQuote == 0) {
			return nil, errors.New("insufficient pool depth above reserves")
		}
	}
	return t, nil
}

func checkDisclosure(o OrderOffer) error {
	// The txid excludes witnesses. Disclosure bytes are peer-attested under
	// the 1-of-M assumption that at least one of the agreeing peers is honest.
	w := o.SequentiaPeers[0].Witness
	d, _, err := seqdex1.ParseWitness(w)
	if err != nil {
		return err
	}
	for _, p := range o.SequentiaPeers[1:] {
		if len(p.Witness) != len(w) {
			return errors.New("different witness lengths")
		}
		for i := range w {
			if !bytes.Equal(w[i], p.Witness[i]) {
				return errors.New("different disclosure witnesses")
			}
		}
	}
	want := o.Terms
	if d.Template != want.Template || d.Vout != want.Vout || d.PairVout != want.PairVout ||
		!bytes.Equal(d.TapData, want.TapData) || !bytes.Equal(d.MakerPayoutSPK, want.MakerPayoutSPK) || d.OptionalKey != want.OptionalKey {
		return errors.New("disclosed terms differ from offer")
	}
	return nil
}

func walk(s SwapSnapshot, checked []checkedOffer) (*VerifiedSnapshot, error) {
	seen := peerSet{}
	for _, id := range s.ReadyPeers {
		if err := seen.add(id); err != nil {
			return nil, failure(6, "completion", err)
		}
	}
	if len(seen) < MinCompletionPeers {
		return nil, failure(6, "completion", errors.New("too few ready completion peers"))
	}
	book := make([]seqdex1.FundedOffer, len(s.Offers))
	templates := make(map[string]seqdex1.TemplateID, len(book))
	type outpoint struct {
		txid Hash
		vout uint8
	}
	claimed := make(map[outpoint]bool)
	var sell, buy Hash
	for i, o := range s.Offers {
		d, t := o.Terms, checked[i].terms
		main, pair := outpoint{o.TxID, d.Vout}, outpoint{o.TxID, d.PairVout}
		if claimed[main] || (d.Template == seqdex1.TemplatePool && claimed[pair]) {
			return nil, failure(6, "duplicate_output", errors.New("funding output claimed twice"))
		}
		claimed[main] = true
		if d.Template == seqdex1.TemplatePool {
			claimed[pair] = true
		}
		a, b := t.AssetA, t.AssetB
		price := seqdex1.Price{Want: t.RateNum, Offer: t.RateDen}
		if o.PoolBuy {
			a, b = b, a
			price = seqdex1.Price{Want: t.BidDen, Offer: t.BidNum}
		}
		if i > 0 && (a != sell || b != buy) {
			return nil, failure(6, "market", errors.New("mixed market or direction"))
		}
		sell, buy = a, b
		// Orders put EXPIRY before REFUND_KEY. Pools put MAKER_KEY
		// immediately after the two reserves.
		keyOffset := 124
		if d.Template == seqdex1.TemplatePool {
			keyOffset = 120
		}
		book[i] = seqdex1.FundedOffer{
			Price: price, BlockHeight: checked[i].header.Block.Height,
			TxIndex: o.Proof.Index, Vout: uint32(d.Vout),
			MakerPubkey: hex.EncodeToString(d.TapData[keyOffset : keyOffset+32]),
			OfferID:     fmt.Sprintf("%x:%d", o.TxID, d.Vout),
		}
		templates[book[i].OfferID] = d.Template
	}
	sorted, err := seqdex1.SortFundedOffers(book)
	if err != nil {
		return nil, failure(6, "walk", err)
	}
	result := &VerifiedSnapshot{}
	for _, entry := range sorted {
		offer := FundedOffer{FundedOffer: entry, Template: templates[entry.OfferID]}
		if offer.Template == seqdex1.TemplateRoundOrder {
			result.RoundOffers = append(result.RoundOffers, offer)
		} else {
			result.Walk = append(result.Walk, offer)
		}
	}
	return result, nil
}
