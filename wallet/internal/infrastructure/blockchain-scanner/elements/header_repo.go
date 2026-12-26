package elements_scanner

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/vulpemventures/go-elements/block"
	"github.com/vulpemventures/neutrino-elements/pkg/repository"
)

// SEQUENTIA: Sequentia block headers are NOT parseable by go-elements'
// block.DeserializeHeader. On anchored chains (g_con_bitcoin_anchor, the
// default on real testnet/mainnet) the dynafed header inserts 36 extra bytes
// (m_anchor_height uint32 + m_anchor_hash uint256) between block_height and the
// dynafed params; go-elements knows nothing about them, so it misparses the
// header (typically failing with "bad serialize type for dynafed parameters")
// and, even when it does not error, recomputes a wrong block hash because its
// SerializeForHash omits those fields. See src/primitives/block.h
// (CBlockHeader::Unserialize) for the real wire format.
//
// We therefore never deserialize raw header bytes here. Instead we ask the node
// to parse its own header via `getblockheader <hash> true` (verbosity 1, JSON)
// and read the structural fields we need from the JSON. go-elements is used
// only for transactions, which are standard Elements and parse fine.

type headersRepo struct {
	rpcClient *rpcClient
	// shared by every account's scanner (see boundedCache): the tip for a second,
	// a header by its hash for good, a height's hash for a few seconds (a reorg
	// changes it)
	tip      *boundedCache[string, tipEntry]
	headers  *boundedCache[string, *block.Header]
	byHeight *boundedCache[uint32, *chainhash.Hash]
}

type tipEntry struct {
	hash   string
	header *block.Header
}

func NewHeadersRepo(
	rpcClient *rpcClient,
) repository.BlockHeaderRepository {
	return newHeadersRepo(rpcClient)
}

func newHeadersRepo(
	rpcClient *rpcClient,
) *headersRepo {
	return &headersRepo{
		rpcClient: rpcClient,
		tip:       newBoundedCache[string, tipEntry](1, time.Second),
		headers:   newBoundedCache[string, *block.Header](8192, 0),
		byHeight:  newBoundedCache[uint32, *chainhash.Hash](4096, 5*time.Second),
	}
}

func (r *headersRepo) ChainTip(
	ctx context.Context,
) (*block.Header, error) {
	t, err := r.bestTipContext(ctx)
	if err != nil {
		return nil, err
	}
	return t.header, nil
}

// bestTip is the node's best block, read at most once a second for every
// scanner together.
func (r *headersRepo) bestTip() (tipEntry, error) {
	return r.bestTipContext(context.Background())
}

func (r *headersRepo) bestTipContext(ctx context.Context) (tipEntry, error) {
	return r.tip.getOrLoadContext(ctx, "", func() (tipEntry, error) {
		resp, err := r.rpcClient.call("getbestblockhash", nil)
		if err != nil {
			return tipEntry{}, err
		}
		hash, ok := resp.(string)
		if !ok {
			return tipEntry{}, fmt.Errorf("getbestblockhash gave %v", resp)
		}
		header, err := r.getHeader(hash)
		if err != nil {
			return tipEntry{}, err
		}
		if header == nil {
			return tipEntry{}, repository.ErrNoBlocksHeaders
		}
		return tipEntry{hash: hash, header: header}, nil
	}, nil)
}

func (r *headersRepo) GetBlockHeader(
	ctx context.Context, hash chainhash.Hash,
) (*block.Header, error) {
	header, err := r.getHeaderContext(ctx, hash.String())
	if err != nil {
		return nil, err
	}
	if header == nil {
		return nil, repository.ErrBlockNotFound
	}
	return header, nil
}

func (r *headersRepo) GetBlockHashByHeight(
	ctx context.Context, height uint32,
) (*chainhash.Hash, error) {
	return r.getHeaderByHeightContext(ctx, height)
}

func (r *headersRepo) WriteHeaders(
	context.Context, ...block.Header,
) error {
	return nil
}

func (r *headersRepo) LatestBlockLocator(
	ctx context.Context,
) (blockchain.BlockLocator, error) {
	resp, err := r.rpcClient.callContext(ctx, "getbestblockhash", nil)
	if err != nil {
		return nil, err
	}
	hashStr, ok := resp.(string)
	if !ok {
		return nil, fmt.Errorf("getbestblockhash gave %T", resp)
	}
	tipHash, err := chainhash.NewHashFromStr(hashStr)
	if err != nil {
		return nil, err
	}
	tip, err := r.getHeaderContext(ctx, tipHash.String())
	if err != nil {
		return nil, err
	}
	if tip == nil {
		return nil, repository.ErrNoBlocksHeaders
	}
	return r.blockLocatorFromHeader(ctx, tipHash, tip)
}

func (r *headersRepo) HasAllAncestors(
	ctx context.Context, hash chainhash.Hash,
) (bool, error) {
	header, err := r.getHeaderContext(ctx, hash.String())
	if err != nil {
		return false, err
	}
	if header == nil {
		return false, nil
	}

	for header.Height > 1 {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		prevHash, err := chainhash.NewHash(header.PrevBlockHash)
		if err != nil {
			return false, err
		}
		header, err = r.getHeaderContext(ctx, prevHash.String())
		if err != nil {
			return false, err
		}
		if header == nil {
			return false, nil
		}
	}
	return true, nil
}

// jsonHeader mirrors the fields of `getblockheader <hash> true` that the scanner
// consumes. The node parses its own (anchored, dynafed) header format, so we
// never have to deserialize raw header bytes ourselves.
type jsonHeader struct {
	Hash              string `json:"hash"`
	Height            uint32 `json:"height"`
	Version           int32  `json:"version"`
	MerkleRoot        string `json:"merkleroot"`
	Time              uint32 `json:"time"`
	PreviousBlockHash string `json:"previousblockhash"`
}

// getHeader fetches a header via JSON-RPC (`getblockheader <hash> true`) and
// builds a *block.Header populated with the structural fields the scanner reads
// (Height, Timestamp, PrevBlockHash, MerkleRoot, Version). It deliberately does
// not attempt to fill ExtData/anchor data: the scanner never re-serializes or
// re-hashes these headers (block hashes everywhere come straight from the node
// via getblockhash/getbestblockhash), so the omitted fields are unused.
func (r *headersRepo) getHeader(hash string) (*block.Header, error) {
	return r.getHeaderContext(context.Background(), hash)
}

func (r *headersRepo) getHeaderContext(ctx context.Context, hash string) (*block.Header, error) {
	// a header never changes for its hash; one not found yet is asked again
	return r.headers.getOrLoadContext(ctx, hash, func() (*block.Header, error) { return r.loadHeader(hash) },
		func(h *block.Header) bool { return h != nil })
}

func isBlockNotFoundRPCError(err error) bool {
	var rerr *rpcError
	return errors.As(err, &rerr) && rerr.HasCode && rerr.Code == -5 &&
		strings.Contains(strings.ToLower(rerr.Message), "not found")
}

func isBlockHeightOutOfRangeRPCError(err error) bool {
	var rerr *rpcError
	return errors.As(err, &rerr) && rerr.HasCode && rerr.Code == -8 &&
		strings.Contains(strings.ToLower(rerr.Message), "out of range")
}

func (r *headersRepo) loadHeader(hash string) (*block.Header, error) {
	resp, err := r.rpcClient.call("getblockheader", []interface{}{hash, true})
	if err != nil {
		if isBlockNotFoundRPCError(err) {
			return nil, nil
		}
		return nil, err
	}

	jh, err := decodeJSONHeader(resp)
	if err != nil {
		return nil, err
	}

	prevBytes, err := reversedHashBytes(jh.PreviousBlockHash)
	if err != nil {
		return nil, err
	}
	merkleBytes, err := reversedHashBytes(jh.MerkleRoot)
	if err != nil {
		return nil, err
	}

	return &block.Header{
		Version:       uint32(jh.Version),
		PrevBlockHash: prevBytes,
		MerkleRoot:    merkleBytes,
		Timestamp:     jh.Time,
		Height:        jh.Height,
	}, nil
}

func (r *headersRepo) getHeaderByHeight(
	height uint32,
) (*chainhash.Hash, error) {
	return r.getHeaderByHeightContext(context.Background(), height)
}

func (r *headersRepo) getHeaderByHeightContext(
	ctx context.Context, height uint32,
) (*chainhash.Hash, error) {
	return r.byHeight.getOrLoadContext(ctx, height, func() (*chainhash.Hash, error) { return r.loadHashByHeight(height) }, nil)
}

func (r *headersRepo) loadHashByHeight(
	height uint32,
) (*chainhash.Hash, error) {
	resp, err := r.rpcClient.call("getblockhash", []interface{}{height})
	if err != nil {
		if isBlockHeightOutOfRangeRPCError(err) {
			return nil, repository.ErrBlockNotFound
		}
		return nil, err
	}

	hash, ok := resp.(string)
	if !ok {
		return nil, fmt.Errorf("getblockhash %d gave %T", height, resp)
	}
	return chainhash.NewHashFromStr(hash)
}

// blockLocatorFromHeader builds a block locator rooted at the given tip. The tip
// hash is supplied explicitly (sourced from the node) rather than derived from
// header.Hash(), which go-elements computes incorrectly for anchored headers.
func (r *headersRepo) blockLocatorFromHeader(
	ctx context.Context, tipHash *chainhash.Hash, header *block.Header,
) (blockchain.BlockLocator, error) {
	var locator blockchain.BlockLocator

	// Append the initial hash
	locator = append(locator, tipHash)

	if header.Height == 0 {
		return locator, nil
	}

	height := header.Height
	decrement := uint32(1)
	for height > 0 && len(locator) < wire.MaxBlockLocatorsPerMsg {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		headerHash, err := r.getHeaderByHeightContext(ctx, height)
		if err != nil {
			return nil, err
		}

		locator = append(locator, headerHash)

		if decrement > height {
			height = 0
		} else {
			height -= decrement
		}

		// Decrement by 1 for the first 10 blocks, then double the jump
		// until we get to the genesis hash
		if len(locator) > 10 {
			decrement *= 2
		}
	}

	return locator, nil
}

// BlockOnActiveChain asks the node, never a cache, for a block's height and parent, and whether it
// is on the node's active chain (getblockheader reports -1 confirmations for a block off it). The
// scanners' height cache can answer with a block a reorg has just orphaned, for as long as it
// keeps an entry, so a reorg's fork point is found with this instead.
func (r *headersRepo) BlockOnActiveChain(
	ctx context.Context, hash chainhash.Hash,
) (uint32, *chainhash.Hash, bool, error) {
	resp, err := r.rpcClient.callContext(ctx, "getblockheader", []interface{}{hash.String(), true})
	if err != nil {
		if isBlockNotFoundRPCError(err) {
			return 0, nil, false, repository.ErrBlockNotFound
		}
		return 0, nil, false, err
	}
	m, ok := resp.(map[string]interface{})
	if !ok {
		return 0, nil, false, fmt.Errorf("unexpected getblockheader response type %T", resp)
	}
	conf, ok := m["confirmations"].(float64)
	if !ok {
		return 0, nil, false, fmt.Errorf("getblockheader %s: no confirmations", hash)
	}
	jh, err := decodeJSONHeader(resp)
	if err != nil {
		return 0, nil, false, err
	}
	var prev *chainhash.Hash
	if jh.PreviousBlockHash != "" {
		if prev, err = chainhash.NewHashFromStr(jh.PreviousBlockHash); err != nil {
			return 0, nil, false, err
		}
	}
	return jh.Height, prev, conf >= 0, nil
}

// ForgetHeights drops every cached height-to-hash answer: a reorg changed them, and every
// account's scanner reads them.
func (r *headersRepo) ForgetHeights() {
	r.byHeight.clear()
}

// decodeJSONHeader coerces the decoded `getblockheader ... true` response (a
// generic map[string]interface{} produced by rpcClient.call) into jsonHeader.
func decodeJSONHeader(resp interface{}) (*jsonHeader, error) {
	m, ok := resp.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("unexpected getblockheader response type %T", resp)
	}

	jh := &jsonHeader{}
	if v, ok := m["hash"].(string); ok {
		jh.Hash = v
	}
	if v, ok := m["height"].(float64); ok {
		jh.Height = uint32(v)
	}
	if v, ok := m["version"].(float64); ok {
		jh.Version = int32(v)
	}
	if v, ok := m["merkleroot"].(string); ok {
		jh.MerkleRoot = v
	}
	if v, ok := m["time"].(float64); ok {
		jh.Time = uint32(v)
	}
	if v, ok := m["previousblockhash"].(string); ok {
		jh.PreviousBlockHash = v
	}
	return jh, nil
}

// reversedHashBytes decodes a big-endian display hash (as returned by the RPC in
// hex) into the little-endian internal byte order used by go-elements' Header
// fields (PrevBlockHash, MerkleRoot). Returns a 32-byte zero slice for an empty
// string (e.g. the genesis block has no previousblockhash).
func reversedHashBytes(h string) ([]byte, error) {
	if h == "" {
		return make([]byte, chainhash.HashSize), nil
	}
	ch, err := chainhash.NewHashFromStr(h)
	if err != nil {
		return nil, err
	}
	return ch.CloneBytes(), nil
}

// chainTipHash returns the node's current best block hash without recomputing it
// from header bytes. Used by GetLatestBlock, which must report the real hash.
func (r *headersRepo) chainTipHash() (*chainhash.Hash, uint32, error) {
	return r.chainTipHashContext(context.Background())
}

func (r *headersRepo) chainTipHashContext(ctx context.Context) (*chainhash.Hash, uint32, error) {
	resp, err := r.rpcClient.callContext(ctx, "getbestblockhash", nil)
	if err != nil {
		return nil, 0, err
	}
	hashStr, ok := resp.(string)
	if !ok {
		return nil, 0, fmt.Errorf("getbestblockhash gave %T", resp)
	}
	ch, err := chainhash.NewHashFromStr(hashStr)
	if err != nil {
		return nil, 0, err
	}
	header, err := r.getHeaderContext(ctx, hashStr)
	if err != nil {
		return nil, 0, err
	}
	if header == nil {
		return nil, 0, repository.ErrNoBlocksHeaders
	}
	return ch, header.Height, nil
}
