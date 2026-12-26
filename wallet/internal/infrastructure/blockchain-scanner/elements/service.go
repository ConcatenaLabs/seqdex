package elements_scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	"github.com/aejkcs50/seqdex/wallet/internal/infrastructure/blockchain-scanner/scanner"
	"github.com/aejkcs50/seqdex/wallet/pkg/seqnet"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/vulpemventures/go-elements/address"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/network"
	"github.com/vulpemventures/go-elements/transaction"
	"github.com/vulpemventures/neutrino-elements/pkg/blockservice"
	"github.com/vulpemventures/neutrino-elements/pkg/repository"
)

type service struct {
	args        ServiceArgs
	rpcClient   *rpcClient
	blockSvc    blockservice.BlockService
	scanners    map[string]*scannerService
	genesisHash *chainhash.Hash

	filtersRepo repository.FilterRepository
	headersRepo repository.BlockHeaderRepository
	lock        *sync.RWMutex

	quit     chan struct{}
	stopOnce sync.Once
	stopped  bool
	bgWG     sync.WaitGroup
	saveMu   sync.Mutex
	// tip, when set, gives the node's tip height in place of the headers repository (tests)
	tip func() (uint32, error)
	// checkpoints: each account's scanned height and block hash as the last run saved it (CheckpointFile)
	checkpoints         map[string]checkpoint
	accountGen          map[string]uint64
	onReorg             func(ctx context.Context, accountName string, forkHeight uint64) error
	onStartupReconcile  func(ctx context.Context, accountName string, fromHeight uint64) error
	rebroadcast         *rebroadcaster
	rebroadcastInterval time.Duration
	startedAt           time.Time
	healthStallAfter    time.Duration
	clock               func() time.Time
}

type ServiceArgs struct {
	RpcAddr string
	Network string
	// CheckpointFile is optional: where each account's scanned height is kept, so a restart
	// resumes there instead of scanning again from the account's birth.
	CheckpointFile string
	// EsploraUrl is optional. When empty the scanner fetches blocks directly
	// from the node via JSON-RPC (node-RPC-only mode); when set it uses an
	// external Esplora HTTP endpoint instead. The filters and headers repos are
	// always node-RPC-backed, so no on-disk datadirs are needed here.
	EsploraUrl string
}

func (a ServiceArgs) validate() error {
	if a.RpcAddr == "" {
		return fmt.Errorf("missing elements node rpc address to connect to")
	}
	if a.Network == "" {
		return fmt.Errorf("missing network")
	}
	// EsploraUrl is optional: when empty the scanner uses the node-RPC block
	// service instead of Esplora. No datadir requirements: the filters/headers
	// repos are node-RPC-backed.
	return nil
}

func (a ServiceArgs) network() network.Network {
	if n, ok := seqnet.ByName(a.Network); ok {
		return n
	}
	return seqnet.SequentiaTestnet
}

func NewElementsScanner(args ServiceArgs) (ports.BlockchainScanner, error) {
	if err := args.validate(); err != nil {
		return nil, err
	}

	// SEQUENTIA: the previous 5s HTTP timeout was too low — large blocks (and
	// the initial getblockchaininfo handshake while the node is busy) could
	// exceed it, making CreateWallet/GetLatestBlock fail at ~5s. Use a generous
	// fixed default instead.
	rpcClient, err := newRpcClient(args.RpcAddr, rpcTimeoutSeconds)
	if err != nil {
		return nil, err
	}
	filtersDb := newFiltersRepo(rpcClient)
	headersDb := newHeadersRepo(rpcClient)

	// Node-RPC-only by default: fetch blocks via JSON-RPC. Fall back to Esplora
	// only when an EsploraUrl is explicitly configured.
	var blockSvc blockservice.BlockService
	if args.EsploraUrl != "" {
		blockSvc = blockservice.NewEsploraBlockService(args.EsploraUrl)
	} else {
		blockSvc = NewRpcBlockService(rpcClient)
	}
	// Fetch the real genesis hash from the node rather than relying on the
	// hardcoded neutrino-elements checkpoints (which only know Liquid networks
	// and would otherwise yield a wrong genesis for Sequentia).
	genesisHash, err := fetchGenesisHash(headersDb)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch genesis block hash: %s", err)
	}

	scanners := make(map[string]*scannerService)
	lock := &sync.RWMutex{}
	return &service{
		args:        args,
		rpcClient:   rpcClient,
		blockSvc:    blockSvc,
		scanners:    scanners,
		genesisHash: genesisHash,
		filtersRepo: filtersDb,
		checkpoints: loadCheckpoints(args.CheckpointFile),
		rebroadcast: newRebroadcaster(broadcastPathFor(args.CheckpointFile)),
		headersRepo: headersDb,
		lock:        lock,
		quit:        make(chan struct{}),
		startedAt:   time.Now(),
	}, nil
}

// Start starts nothing of its own: each account's scanner follows the node's
// tip by itself, its watches waiting at the first block not yet scanned and
// scanned as soon as the node has it.
// Start saves each account's scanned height every minute (CheckpointFile), and once more at
// Stop. Each account's scanner follows the node's tip by itself.
func (s *service) Start() {
	s.lock.Lock()
	if s.stopped {
		s.lock.Unlock()
		return
	}
	if s.quit == nil {
		s.quit = make(chan struct{})
	}
	quit := s.quit
	startCheckpoints := s.args.CheckpointFile != ""
	startRebroadcast := s.rebroadcast != nil && s.rpcClient != nil
	if startCheckpoints {
		s.bgWG.Add(1)
	}
	if startRebroadcast {
		s.bgWG.Add(1)
	}
	s.lock.Unlock()

	if startCheckpoints {
		go func() {
			defer s.bgWG.Done()
			t := time.NewTicker(time.Minute)
			defer t.Stop()
			for {
				select {
				case <-quit:
					return
				case <-t.C:
					s.saveCheckpoints()
				}
			}
		}()
	}
	if startRebroadcast {
		interval := s.rebroadcastInterval
		if interval <= 0 {
			interval = defaultRebroadcastInterval
		}
		go func() {
			defer s.bgWG.Done()
			t := time.NewTicker(interval)
			defer t.Stop()
			for {
				select {
				case <-quit:
					return
				case <-t.C:
					s.ReconcileBroadcasts()
				}
			}
		}()
	}
}

func (s *service) Stop() {
	s.stopOnce.Do(func() {
		s.lock.Lock()
		s.stopped = true
		quit := s.quit
		scanners := make([]*scannerService, 0, len(s.scanners))
		for _, sc := range s.scanners {
			if sc != nil {
				scanners = append(scanners, sc)
			}
		}
		s.lock.Unlock()

		if quit != nil {
			close(quit)
		}
		s.rpcClient.close()

		var wg sync.WaitGroup
		for _, sc := range scanners {
			wg.Add(1)
			go func(sc *scannerService) {
				defer wg.Done()
				sc.stop()
			}(sc)
		}
		wg.Wait()
		s.bgWG.Wait()
		s.saveCheckpoints()
	})
}

// SaveCheckpoints persists every account's safe checkpoint height to disk.
// Calling it after account listeners have finished draining advances saved
// checkpoints past reports persisted during shutdown while still capping at
// any unacknowledged or failed coin report height.
func (s *service) SaveCheckpoints() {
	s.saveCheckpoints()
}

// checkpointMargin is how far below its saved height an account resumes when its
// saved block hash is still on the active chain (or for legacy height-only checkpoints).
const checkpointMargin = 12

// checkpointAnchor records an observed (height, block hash) pair kept along the
// scanned chain so an offline reorg whose orphaned branch is no longer known to
// the node can still locate the highest still-active anchor.
type checkpointAnchor struct {
	Height uint32 `json:"height"`
	Hash   string `json:"hash"`
}

// checkpoint records an account's lowest unscanned height along with the block
// hash of height-1 observed by the scanner and a sparse list of older anchors.
// BelowBirthday is set while a post-reorg rescan is progressing below the
// account's birthday so a restart resumes that rescan instead of jumping ahead
// to the birthday. Legacy checkpoints.json files that store plain uint32 heights
// unmarshal with empty Hash, nil Anchors, and BelowBirthday=false.
type checkpoint struct {
	Height        uint32             `json:"height"`
	Hash          string             `json:"hash,omitempty"`
	Anchors       []checkpointAnchor `json:"anchors,omitempty"`
	BelowBirthday bool               `json:"below_birthday,omitempty"`
}

func (c *checkpoint) UnmarshalJSON(data []byte) error {
	var h uint32
	if err := json.Unmarshal(data, &h); err == nil {
		c.Height = h
		c.Hash = ""
		c.Anchors = nil
		c.BelowBirthday = false
		return nil
	}
	type alias checkpoint
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	*c = checkpoint(a)
	return nil
}

type activeChainReader interface {
	BlockOnActiveChain(ctx context.Context, hash chainhash.Hash) (height uint32, prev *chainhash.Hash, onChain bool, err error)
}

type heightForgetter interface {
	ForgetHeights()
}

type resumePlan struct {
	resumeHeight          uint32
	lastBlockHash         *chainhash.Hash
	hasStartupReorg       bool
	deferred              bool
	belowBirthday         bool
	forkHeight            uint32
	orphanedHeight        uint32
	orphanedHash          string
	orphanedAnchors       []checkpointAnchor
	orphanedBelowBirthday bool
	seedAnchors           []scanner.BlockAnchor
	reorgChecked          bool
}

func loadCheckpoints(path string) map[string]checkpoint {
	out := map[string]checkpoint{}
	if path == "" {
		return out
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	_ = json.Unmarshal(b, &out)
	return out
}

// saveCheckpoints writes every account's lowest unscanned height and block hash (written whole, then renamed).
// An account the wallet holds no scanner for at the moment keeps the checkpoint saved for it: the
// wallet holds none while it is locked, and before it holds them all as it unlocks, so a save
// then would otherwise erase the checkpoints of every account it has not opened yet, and each of
// them would scan again from its birth at the next start.
func (s *service) saveCheckpoints() {
	if s.args.CheckpointFile == "" {
		return
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()

	s.lock.Lock()
	if s.checkpoints == nil {
		s.checkpoints = map[string]checkpoint{}
	}
	for name, sc := range s.scanners {
		if sc == nil {
			continue
		}
		if cp, ok := sc.checkpoint(); ok {
			s.checkpoints[name] = cp
		}
	}
	out := make(map[string]checkpoint, len(s.checkpoints))
	for name, cp := range s.checkpoints {
		out[name] = cp
	}
	s.lock.Unlock()
	b, _ := json.Marshal(out)
	tmp := s.args.CheckpointFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		_ = os.Rename(tmp, s.args.CheckpointFile)
	}
}

// resumeHeight is where an account's watches start after a restart when its
// saved checkpoint is still on the active chain (or has no block hash): its
// saved height less the margin, never below its birth.
func resumeHeight(saved map[string]checkpoint, account string, birth uint32) uint32 {
	cp, ok := saved[account]
	if !ok {
		return birth
	}
	return resumeHeightFor(cp.Height, birth)
}

func resumeHeightFor(savedHeight, birth uint32) uint32 {
	if savedHeight <= checkpointMargin {
		return birth
	}
	if savedHeight-checkpointMargin > birth {
		return savedHeight - checkpointMargin
	}
	return birth
}

// SetReorgHandler registers a callback invoked before rescanning the new branch
// whenever a live or offline reorg is detected for an account.
func (s *service) SetReorgHandler(fn func(ctx context.Context, accountName string, forkHeight uint64) error) {
	s.lock.Lock()
	s.onReorg = fn
	s.lock.Unlock()
}

func (s *service) reorgHandler() func(ctx context.Context, accountName string, forkHeight uint64) error {
	s.lock.RLock()
	fn := s.onReorg
	s.lock.RUnlock()
	return fn
}

// SetStartupReconcileHandler registers a callback invoked once on scanner startup
// (when no offline checkpoint fork was already triggered) to check persisted
// records above the resume height against the node's active chain.
func (s *service) SetStartupReconcileHandler(fn func(ctx context.Context, accountName string, fromHeight uint64) error) {
	s.lock.Lock()
	s.onStartupReconcile = fn
	s.lock.Unlock()
}

func (s *service) reconcileHandler() func(ctx context.Context, accountName string, fromHeight uint64) error {
	s.lock.RLock()
	fn := s.onStartupReconcile
	s.lock.RUnlock()
	return fn
}

// IsBlockOnActiveChain asks the node directly (uncached when supported) whether
// blockHash is currently on the active chain. Returns (false, nil) for orphaned
// or unknown blocks, and (false, err) on transient RPC failures.
func (s *service) IsBlockOnActiveChain(ctx context.Context, blockHash string) (bool, error) {
	if s.headersRepo == nil || blockHash == "" {
		return false, fmt.Errorf("missing headers repo or block hash")
	}
	h, err := chainhash.NewHashFromStr(blockHash)
	if err != nil {
		return false, err
	}
	if ac, ok := s.headersRepo.(activeChainReader); ok {
		_, _, onChain, aerr := ac.BlockOnActiveChain(ctx, *h)
		if aerr != nil {
			if errors.Is(aerr, repository.ErrBlockNotFound) {
				return false, nil
			}
			return false, aerr
		}
		return onChain, nil
	}
	hdr, herr := s.headersRepo.GetBlockHeader(ctx, *h)
	if herr != nil {
		if errors.Is(herr, repository.ErrBlockNotFound) {
			return false, nil
		}
		return false, herr
	}
	if hdr == nil {
		return false, nil
	}
	active, cerr := s.headersRepo.GetBlockHashByHeight(ctx, hdr.Height)
	if cerr != nil {
		if errors.Is(cerr, repository.ErrBlockNotFound) {
			return false, nil
		}
		return false, cerr
	}
	return active.IsEqual(h), nil
}

// CheckTxReorgStatus queries the node to determine whether txid has been evicted
// (not in the mempool and not on the active chain). Returns (true, nil) only on
// definitive eviction evidence; transient, disabled-txindex, indexing, or
// malformed responses return (false, err) so callers never falsely drop coins.
func (s *service) CheckTxReorgStatus(ctx context.Context, txid string) (bool, error) {
	if s.rpcClient == nil {
		return false, fmt.Errorf("no rpc client")
	}
	resp, err := s.rpcClient.callContext(ctx, "getrawtransaction", []interface{}{txid, true})
	if err != nil {
		lower := strings.ToLower(err.Error())
		var rerr *rpcError
		if errors.As(err, &rerr) && rerr.HasCode && rerr.Code == -5 &&
			strings.Contains(lower, "no such mempool or blockchain transaction") {
			return true, nil
		}
		return false, err
	}
	m, ok := resp.(map[string]interface{})
	if !ok {
		return false, fmt.Errorf("getrawtransaction %s: unexpected response %T", txid, resp)
	}
	blockHash, _ := m["blockhash"].(string)
	if blockHash == "" {
		// Present in mempool (GetTransaction checks mempool before txindex).
		return false, nil
	}
	conf, ok := m["confirmations"].(float64)
	if !ok {
		return false, fmt.Errorf("getrawtransaction %s: blockhash %s present without numeric confirmations", txid, blockHash)
	}
	if conf > 0 {
		// Confirmed on the active chain.
		return false, nil
	}
	// Found only in an orphaned block via txindex, absent from mempool and active chain.
	return true, nil
}

func (s *service) startupContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	s.lock.RLock()
	quit := s.quit
	stopped := s.stopped
	s.lock.RUnlock()
	if stopped {
		cancel()
		return ctx, cancel
	}
	if quit != nil {
		go func() {
			select {
			case <-quit:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	return ctx, cancel
}

func decodeAnchorsBelow(anchors []checkpointAnchor, upperBound uint32) []scanner.BlockAnchor {
	if len(anchors) == 0 || upperBound == 0 {
		return nil
	}
	out := make([]scanner.BlockAnchor, 0, len(anchors))
	for _, a := range anchors {
		if a.Height >= upperBound || a.Hash == "" {
			continue
		}
		h, err := chainhash.NewHashFromStr(a.Hash)
		if err != nil {
			continue
		}
		out = append(out, scanner.BlockAnchor{Height: a.Height, Hash: *h})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Height < out[j].Height })
	return out
}

func (s *service) isAnchorOnActiveChain(ctx context.Context, anchor scanner.BlockAnchor) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if ac, ok := s.headersRepo.(activeChainReader); ok {
		height, _, onChain, err := ac.BlockOnActiveChain(ctx, anchor.Hash)
		if err != nil {
			if errors.Is(err, repository.ErrBlockNotFound) {
				return false, nil
			}
			return false, err
		}
		return onChain && height == anchor.Height, nil
	}
	activeHash, err := s.headersRepo.GetBlockHashByHeight(ctx, anchor.Height)
	if err != nil {
		if errors.Is(err, repository.ErrBlockNotFound) {
			return false, nil
		}
		return false, err
	}
	return activeHash != nil && activeHash.IsEqual(&anchor.Hash), nil
}

func resumeFloorFor(birth uint32, belowBirthday bool) uint32 {
	if belowBirthday {
		return 0
	}
	return birth
}

func (s *service) resolveResume(birth uint32, saved checkpoint, hasSaved bool) resumePlan {
	if !hasSaved {
		return resumePlan{resumeHeight: birth}
	}
	if saved.Height == 0 {
		if saved.BelowBirthday {
			return resumePlan{resumeHeight: 0, belowBirthday: true, reorgChecked: true}
		}
		return resumePlan{resumeHeight: birth}
	}
	floor := resumeFloorFor(birth, saved.BelowBirthday)
	if s.headersRepo == nil {
		resume := resumeHeightFor(saved.Height, floor)
		return resumePlan{
			resumeHeight:  resume,
			belowBirthday: saved.BelowBirthday && (birth == 0 || resume < birth),
		}
	}
	if saved.Hash == "" {
		if len(saved.Anchors) == 0 {
			resume := resumeHeightFor(saved.Height, floor)
			return resumePlan{
				resumeHeight:  resume,
				belowBirthday: saved.BelowBirthday && (birth == 0 || resume < birth),
			}
		}
		return s.resolveResumeFromAnchorsOnly(birth, saved)
	}
	savedHash, err := chainhash.NewHashFromStr(saved.Hash)
	if err != nil {
		if len(saved.Anchors) > 0 {
			return s.resolveResumeFromAnchorsOnly(birth, saved)
		}
		resume := resumeHeightFor(saved.Height, floor)
		return resumePlan{
			resumeHeight:  resume,
			belowBirthday: saved.BelowBirthday && (birth == 0 || resume < birth),
		}
	}
	return s.resolveResumeFromHash(birth, saved.Height, savedHash, saved.Hash, saved.Anchors, saved.BelowBirthday, true)
}

// resolveResumeFromAnchorsOnly validates persisted anchors when a checkpoint has
// no tip Hash (e.g. a legacy/clamped checkpoint that still carries anchors). It
// verifies the highest anchor below saved.Height: if orphaned, it walks back or
// binary-searches older anchors (falling back to birthday); if active, it resumes
// no higher than top.Height+1 so no unverified gap above top is ever skipped.
func (s *service) resolveResumeFromAnchorsOnly(birth uint32, saved checkpoint) resumePlan {
	floor := resumeFloorFor(birth, saved.BelowBirthday)
	all := decodeAnchorsBelow(saved.Anchors, saved.Height)
	if len(all) == 0 {
		resume := resumeHeightFor(saved.Height, floor)
		return resumePlan{
			resumeHeight:  resume,
			belowBirthday: saved.BelowBirthday && (birth == 0 || resume < birth),
		}
	}
	top := all[len(all)-1]
	topHash := top.Hash
	plan := s.resolveResumeFromHash(birth, top.Height+1, &topHash, topHash.String(), saved.Anchors, saved.BelowBirthday, false)
	if plan.hasStartupReorg || plan.deferred {
		return plan
	}
	// Top anchor is confirmed active: never jump past top.Height+1 (the gap
	// between top.Height+1 and saved.Height-1 has no saved hash), while still
	// preserving the normal 12-block margin when top is close to saved.Height.
	normalResume := resumeHeightFor(saved.Height, floor)
	if plan.resumeHeight > normalResume {
		if normalResume > 0 {
			ctx, cancel := s.startupContext()
			defer cancel()
			h, herr := s.headersRepo.GetBlockHashByHeight(ctx, normalResume-1)
			if herr != nil {
				cp := topHash
				return resumePlan{
					resumeHeight:  top.Height + 1,
					lastBlockHash: &cp,
					deferred:      true,
					belowBirthday: saved.BelowBirthday && (birth == 0 || top.Height+1 < birth),
					seedAnchors:   decodeAnchorsBelow(saved.Anchors, top.Height+1),
					reorgChecked:  true,
				}
			}
			stillActive, verr := s.isAnchorOnActiveChain(ctx, top)
			if verr != nil || !stillActive {
				cp := topHash
				return resumePlan{
					resumeHeight:  top.Height + 1,
					lastBlockHash: &cp,
					deferred:      true,
					belowBirthday: saved.BelowBirthday && (birth == 0 || top.Height+1 < birth),
					seedAnchors:   decodeAnchorsBelow(saved.Anchors, top.Height+1),
					reorgChecked:  true,
				}
			}
			plan.lastBlockHash = h
		} else {
			plan.lastBlockHash = nil
		}
		plan.resumeHeight = normalResume
		plan.seedAnchors = decodeAnchorsBelow(saved.Anchors, plan.resumeHeight)
	}
	if plan.resumeHeight < floor {
		plan.resumeHeight = floor
		plan.lastBlockHash = nil
		plan.seedAnchors = decodeAnchorsBelow(saved.Anchors, floor)
	}
	plan.belowBirthday = saved.BelowBirthday && (birth == 0 || plan.resumeHeight < birth)
	return plan
}

func (s *service) resolveResumeFromHash(
	birth uint32, savedHeight uint32, savedHash *chainhash.Hash, savedHashStr string,
	savedAnchors []checkpointAnchor, savedBelowBirthday bool, applyMarginOnActive bool,
) resumePlan {
	ctx, cancel := s.startupContext()
	defer cancel()

	floor := resumeFloorFor(birth, savedBelowBirthday)
	birthdayFloor := floor
	if birthdayFloor > savedHeight {
		birthdayFloor = savedHeight
	}
	genesisPlan := func() resumePlan {
		return resumePlan{
			resumeHeight:    0,
			hasStartupReorg: true,
			belowBirthday:   true,
			forkHeight:      0,
			orphanedHeight:        savedHeight,
			orphanedHash:          savedHashStr,
			orphanedAnchors:       savedAnchors,
			orphanedBelowBirthday: savedBelowBirthday,
			reorgChecked:    true,
		}
	}
	birthdayFallbackPlan := func() resumePlan {
		fb := birthdayFloor
		fbFork := uint32(0)
		if fb > 0 {
			fbFork = fb - 1
		}
		return resumePlan{
			resumeHeight:    fb,
			hasStartupReorg: true,
			belowBirthday:   birth == 0 || fb < birth,
			forkHeight:      fbFork,
			orphanedHeight:        savedHeight,
			orphanedHash:          savedHashStr,
			orphanedAnchors:       savedAnchors,
			orphanedBelowBirthday: savedBelowBirthday,
			seedAnchors:     decodeAnchorsBelow(savedAnchors, fb),
			reorgChecked:    true,
		}
	}
	deferredPlan := func() resumePlan {
		cp := *savedHash
		return resumePlan{
			resumeHeight:  savedHeight,
			lastBlockHash: &cp,
			deferred:      true,
			belowBirthday: savedBelowBirthday && (birth == 0 || savedHeight < birth),
			seedAnchors:   decodeAnchorsBelow(savedAnchors, savedHeight),
			reorgChecked:  true,
		}
	}
	onChainPlan := func() resumePlan {
		resume := savedHeight
		var parentHash *chainhash.Hash
		if applyMarginOnActive {
			resume = resumeHeightFor(savedHeight, floor)
		} else if resume < floor {
			resume = floor
		}
		if resume == savedHeight && savedHeight > 0 {
			cp := *savedHash
			parentHash = &cp
		} else if resume > 0 {
			h, herr := s.headersRepo.GetBlockHashByHeight(ctx, resume-1)
			if herr != nil {
				return deferredPlan()
			}
			// Revalidate that savedHash is still on the active chain after
			// fetching resume-1 so a reorg between the two RPC calls cannot
			// silently replace savedHash with a new-branch hash.
			stillActive, verr := s.isAnchorOnActiveChain(ctx, scanner.BlockAnchor{
				Height: savedHeight - 1,
				Hash:   *savedHash,
			})
			if verr != nil || !stillActive {
				return deferredPlan()
			}
			parentHash = h
		}
		return resumePlan{
			resumeHeight:  resume,
			lastBlockHash: parentHash,
			belowBirthday: savedBelowBirthday && (birth == 0 || resume < birth),
			seedAnchors:   decodeAnchorsBelow(savedAnchors, resume),
			reorgChecked:  true,
		}
	}
	fallbackPlan := func(upperBound uint32) resumePlan {
		if f, ok := s.headersRepo.(heightForgetter); ok {
			f.ForgetHeights()
		}
		candidates := decodeAnchorsBelow(savedAnchors, upperBound)
		lo, hi := 0, len(candidates)-1
		best := -1
		for lo <= hi {
			mid := lo + (hi-lo)/2
			onChain, cerr := s.isAnchorOnActiveChain(ctx, candidates[mid])
			if cerr != nil {
				return deferredPlan()
			}
			if onChain {
				best = mid
				lo = mid + 1
			} else {
				hi = mid - 1
			}
		}
		if best >= 0 {
			a := candidates[best]
			forkHash := a.Hash
			resume := a.Height + 1
			return resumePlan{
				resumeHeight:    resume,
				lastBlockHash:   &forkHash,
				hasStartupReorg: true,
				belowBirthday:   birth == 0 || resume < birth,
				forkHeight:      a.Height,
				orphanedHeight:        savedHeight,
				orphanedHash:          savedHashStr,
				orphanedAnchors:       savedAnchors,
				orphanedBelowBirthday: savedBelowBirthday,
				seedAnchors:     decodeAnchorsBelow(savedAnchors, resume),
				reorgChecked:    true,
			}
		}
		if birthdayFloor > 0 && upperBound > birthdayFloor &&
			(len(candidates) == 0 || candidates[0].Height > birthdayFloor) {
			return birthdayFallbackPlan()
		}
		return genesisPlan()
	}

	var zeroHash chainhash.Hash
	if ac, ok := s.headersRepo.(activeChainReader); ok {
		h, prev, onChain, aerr := ac.BlockOnActiveChain(ctx, *savedHash)
		if aerr != nil {
			if errors.Is(aerr, repository.ErrBlockNotFound) {
				return fallbackPlan(savedHeight - 1)
			}
			return deferredPlan()
		}
		if onChain {
			return onChainPlan()
		}
		if f, ok := s.headersRepo.(heightForgetter); ok {
			f.ForgetHeights()
		}
		if h >= savedHeight {
			return fallbackPlan(savedHeight - 1)
		}
		if h == 0 {
			return genesisPlan()
		}
		cur := prev
		curHash := *savedHash
		prevHeight := h
		lowestOrphan := h
		for {
			if cerr := ctx.Err(); cerr != nil {
				return deferredPlan()
			}
			if cur == nil || cur.IsEqual(&zeroHash) || cur.IsEqual(&curHash) {
				return fallbackPlan(lowestOrphan)
			}
			ch, nextPrev, chOnChain, cerr := ac.BlockOnActiveChain(ctx, *cur)
			if cerr != nil {
				if errors.Is(cerr, repository.ErrBlockNotFound) {
					return fallbackPlan(lowestOrphan)
				}
				return deferredPlan()
			}
			if ch >= prevHeight {
				return fallbackPlan(lowestOrphan)
			}
			if chOnChain {
				forkHash := *cur
				resume := ch + 1
				return resumePlan{
					resumeHeight:    resume,
					lastBlockHash:   &forkHash,
					hasStartupReorg: true,
					belowBirthday:   birth == 0 || resume < birth,
					forkHeight:      ch,
					orphanedHeight:        savedHeight,
					orphanedHash:          savedHashStr,
					orphanedAnchors:       savedAnchors,
					orphanedBelowBirthday: savedBelowBirthday,
					seedAnchors:     decodeAnchorsBelow(savedAnchors, resume),
					reorgChecked:    true,
				}
			}
			prevHeight = ch
			if ch < lowestOrphan {
				lowestOrphan = ch
			}
			if ch == 0 {
				return genesisPlan()
			}
			curHash = *cur
			cur = nextPrev
		}
	}

	// Fallback when headersRepo does not implement activeChainReader.
	cur := *savedHash
	var prevHeight uint32
	hasPrevHeight := false
	lowestOrphan := savedHeight
	for steps := uint32(0); ; steps++ {
		if cerr := ctx.Err(); cerr != nil {
			return deferredPlan()
		}
		hdr, herr := s.headersRepo.GetBlockHeader(ctx, cur)
		if herr != nil {
			if errors.Is(herr, repository.ErrBlockNotFound) {
				if steps == 0 {
					return fallbackPlan(savedHeight - 1)
				}
				return fallbackPlan(lowestOrphan)
			}
			return deferredPlan()
		}
		if hdr == nil {
			if steps == 0 {
				return fallbackPlan(savedHeight - 1)
			}
			return fallbackPlan(lowestOrphan)
		}
		if hasPrevHeight && hdr.Height >= prevHeight {
			return fallbackPlan(lowestOrphan)
		}
		activeHash, cerr := s.headersRepo.GetBlockHashByHeight(ctx, hdr.Height)
		if cerr != nil && !errors.Is(cerr, repository.ErrBlockNotFound) {
			return deferredPlan()
		}
		if cerr == nil && activeHash != nil && activeHash.IsEqual(&cur) {
			if steps == 0 {
				return onChainPlan()
			}
			forkHash := cur
			resume := hdr.Height + 1
			return resumePlan{
				resumeHeight:    resume,
				lastBlockHash:   &forkHash,
				hasStartupReorg: true,
				belowBirthday:   birth == 0 || resume < birth,
				forkHeight:      hdr.Height,
				orphanedHeight:        savedHeight,
				orphanedHash:          savedHashStr,
				orphanedAnchors:       savedAnchors,
				orphanedBelowBirthday: savedBelowBirthday,
				seedAnchors:     decodeAnchorsBelow(savedAnchors, resume),
				reorgChecked:    true,
			}
		}
		if steps == 0 {
			if f, ok := s.headersRepo.(heightForgetter); ok {
				f.ForgetHeights()
			}
			if hdr.Height >= savedHeight {
				return fallbackPlan(savedHeight - 1)
			}
		}
		prevHeight, hasPrevHeight = hdr.Height, true
		if hdr.Height < lowestOrphan {
			lowestOrphan = hdr.Height
		}
		if hdr.Height == 0 {
			return genesisPlan()
		}
		prev, perr := chainhash.NewHash(hdr.PrevBlockHash)
		if perr != nil || prev.IsEqual(&zeroHash) || prev.IsEqual(&cur) {
			return fallbackPlan(lowestOrphan)
		}
		cur = *prev
	}
}

func (s *service) GetUtxoChannel(accountName string) chan []*domain.Utxo {
	scannerSvc := s.getOrCreateScanner(accountName, 0)
	return scannerSvc.chUtxos
}

func (s *service) GetTxChannel(accountName string) chan *domain.Transaction {
	scannerSvc := s.getOrCreateScanner(accountName, 0)
	return scannerSvc.chTxs
}

func (s *service) WatchForAccount(
	accountName string, startingBlock uint32, addressesInfo []domain.AddressInfo,
) {
	scannerSvc := s.getOrCreateScanner(accountName, startingBlock)
	scannerSvc.watchAddresses(addressesInfo)
}

// WatchNewAddresses watches addresses the account has just derived, from the lower of the tip
// less the margin (a reorg of the last blocks, and a payment mined between the derive and this
// call, are still seen) and the height the account has been scanned to (an address paid before
// this wallet derived it, by the same seed elsewhere, is seen as far back as the account's own
// scan reaches). Never from the height the wallet started from: a watch set there made the account
// scan every block since its start again for each address it derived, and held its saved height
// back there, so a wallet up for days spent its cores on those passes and resumed days back after
// a restart.
func (s *service) WatchNewAddresses(
	accountName string, birthday uint32, addressesInfo []domain.AddressInfo,
) {
	scannerSvc := s.getOrCreateScanner(accountName, birthday)
	opening := scannerSvc.startFor()
	start := opening
	if tip, err := s.tipHeight(); err == nil && tip > checkpointMargin && tip-checkpointMargin > start {
		start = tip - checkpointMargin
	}
	if p, ok := scannerSvc.svc.(interface{ LowestUnscanned() (uint32, bool) }); ok {
		if scanned, ok := p.LowestUnscanned(); ok && scanned < start {
			start = scanned
		}
	}
	if start < opening {
		start = opening
	}
	scannerSvc.watchAddressesFrom(addressesInfo, start)
}

// tipHeight is the node's tip, as the scanners read it (cached for a second).
func (s *service) tipHeight() (uint32, error) {
	return s.tipHeightContext(context.Background())
}

func (s *service) tipHeightContext(ctx context.Context) (uint32, error) {
	if s.tip != nil {
		return s.tip()
	}
	if s.headersRepo == nil {
		return 0, fmt.Errorf("no headers repository")
	}
	hdr, err := s.headersRepo.ChainTip(ctx)
	if err != nil {
		return 0, err
	}
	return hdr.Height, nil
}

func (s *service) WatchForUtxos(
	accountName string, utxos []domain.UtxoInfo,
) {
	scannerSvc := s.getOrCreateScanner(accountName, 0)
	scannerSvc.watchUtxos(utxos)
}

// WatchUtxosFrom installs persistent spend watches for utxos starting from
// startHeight, used after a reorg restores coins whose prior spend was evicted
// so a replacement spend with no wallet change output is still detected.
func (s *service) WatchUtxosFrom(
	accountName string, startHeight uint32, utxos []domain.UtxoInfo,
) {
	if len(utxos) == 0 {
		return
	}
	s.lock.RLock()
	sc := s.scanners[accountName]
	s.lock.RUnlock()
	if sc == nil {
		return
	}
	sc.watchUtxosFrom(utxos, startHeight, true)
}

func (s *service) RestoreAccount(
	accountIndex uint32, accountName, xpub string, masterBlindingKey []byte,
	startingBlockHeight, _ uint32,
) ([]domain.AddressInfo, []domain.AddressInfo, error) {
	return nil, nil, fmt.Errorf("not implemented")
}

func (s *service) StopWatchForAccount(accountName string) {
	// a deleted account's saved height goes with it: an account made later under the same name
	// starts at its own birthday
	s.lock.Lock()
	sc := s.scanners[accountName]
	delete(s.scanners, accountName)
	delete(s.checkpoints, accountName)
	if s.accountGen == nil {
		s.accountGen = make(map[string]uint64)
	}
	s.accountGen[accountName]++
	s.lock.Unlock()
	if sc != nil {
		sc.stop()
	}
}

func (s *service) GetUtxos(utxoList []domain.Utxo) ([]domain.Utxo, error) {
	return s.GetUtxosContext(context.Background(), utxoList)
}

func (s *service) GetUtxosContext(ctx context.Context, utxoList []domain.Utxo) ([]domain.Utxo, error) {
	utxos := make([]domain.Utxo, 0, len(utxoList))
	for _, u := range utxoList {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		key := u.UtxoKey
		// Fetch the prevout tx via the node-level getrawtransaction (the node runs
		// txindex), NOT importaddress+gettransaction. Those are wallet-level RPCs that
		// (a) fail with -19 "Wallet file not specified" once the node has more than one
		// wallet loaded, and (b) cannot resolve a tx the node wallet never tracked
		// (the scanner uses block filters, not node-wallet imports, so the address was
		// never imported with history). getrawtransaction needs no wallet context and
		// resolves any txid (mempool or txindexed).
		resp, err := s.rpcClient.callContext(ctx, "getrawtransaction", []interface{}{key.TxID, true})
		if err != nil {
			return nil, fmt.Errorf("getrawtransaction %s: %w", key.TxID, err)
		}
		m, ok := resp.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("getrawtransaction %s: unexpected response", key.TxID)
		}

		txHex, _ := m["hex"].(string)
		tx, err := decodeSequentiaTx(txHex)
		if err != nil {
			return nil, fmt.Errorf("parse prevout tx %s: %w", key.TxID, err)
		}

		out := tx.Outputs[key.VOut]
		utxo := domain.Utxo{
			UtxoKey: key,
			Script:  out.Script,
		}
		if out.IsConfidential() {
			utxo.AssetCommitment = out.Asset
			utxo.ValueCommitment = out.Value
			utxo.Nonce = out.Nonce
			utxo.RangeProof = out.RangeProof
			utxo.SurjectionProof = out.SurjectionProof
		} else {
			utxo.Asset = elementsutil.AssetHashFromBytes(out.Asset)
			utxo.Value, _ = elementsutil.ValueFromBytes(out.Value)
		}
		// getrawtransaction reports confirmations + blockhash/blocktime but not the
		// height; derive it from the (node-level) block header when confirmed.
		if conf, _ := m["confirmations"].(float64); conf > 0 {
			blockHash, _ := m["blockhash"].(string)
			blockTimestamp, _ := m["blocktime"].(float64)
			var blockHeight uint64
			if blockHash != "" {
				if hdr, herr := s.rpcClient.callContext(ctx, "getblockheader", []interface{}{blockHash}); herr == nil {
					if hm, ok := hdr.(map[string]interface{}); ok {
						if h, ok := hm["height"].(float64); ok {
							blockHeight = uint64(h)
						}
					}
				} else if ctx != nil && ctx.Err() != nil {
					return nil, ctx.Err()
				}
			}
			utxo.ConfirmedStatus = domain.UtxoStatus{
				BlockHeight: blockHeight,
				BlockTime:   int64(blockTimestamp),
				BlockHash:   blockHash,
			}
		}
		utxos = append(utxos, utxo)
	}

	return utxos, nil
}

func (s *service) GetUtxosForAddresses(
	_ []domain.AddressInfo,
) ([]*domain.Utxo, error) {
	return nil, fmt.Errorf("not implemented")
}

func (s *service) BroadcastTransaction(txHex string) (string, error) {
	return s.BroadcastTransactionContext(context.Background(), txHex)
}

func (s *service) BroadcastTransactionContext(ctx context.Context, txHex string) (string, error) {
	if ctx != nil && ctx.Err() != nil {
		return "", ctx.Err()
	}
	if _, err := transaction.NewTxFromHex(txHex); err != nil {
		return "", fmt.Errorf("invalid tx: %s", err)
	}
	resp, err := s.rpcClient.callContext(ctx, "sendrawtransaction", []interface{}{txHex})
	if err != nil {
		return "", err
	}
	txid, ok := resp.(string)
	if !ok {
		return "", fmt.Errorf("sendrawtransaction gave %T", resp)
	}
	if s.rebroadcast != nil {
		s.rebroadcast.record(txid, txHex)
	}
	return txid, nil
}

func (s *service) GetTransactions(txids []string) ([]domain.Transaction, error) {
	return nil, fmt.Errorf("not implemented")
}

// FeeExchangeRate resolves the open-fee-market exchange rate for assetHex from
// the node (getfeeexchangerates: atoms-of-asset per exchange_rate_scale native
// atoms). A node with an asset registry keys the rate map by human LABEL (e.g.
// "GOLD") rather than the asset hex, so we also pull dumpassetlabels
// (label -> hex) and resolve label-keyed entries back to their hex before
// matching. Any RPC error, a missing asset, or a non-positive rate yields
// (0, false) so callers fall back to the native fee asset.
func (s *service) FeeExchangeRate(assetHex string) (uint64, bool) {
	return s.FeeExchangeRateContext(context.Background(), assetHex)
}

func (s *service) FeeExchangeRateContext(ctx context.Context, assetHex string) (uint64, bool) {
	resp, err := s.rpcClient.callContext(ctx, "getfeeexchangerates", nil)
	if err != nil {
		return 0, false
	}
	rates, ok := resp.(map[string]interface{})
	if !ok {
		return 0, false
	}
	want := strings.ToLower(assetHex)

	// Best-effort label -> hex map; nil/empty if the node has no asset registry
	// (the rate keys are then already hex) or doesn't support the call.
	labels := make(map[string]string)
	if lr, lerr := s.rpcClient.callContext(ctx, "dumpassetlabels", nil); lerr == nil {
		if lm, ok := lr.(map[string]interface{}); ok {
			for label, hexVal := range lm {
				if h, ok := hexVal.(string); ok {
					labels[label] = h
				}
			}
		}
	}

	for key, raw := range rates {
		rate, ok := raw.(float64)
		if !ok || rate <= 0 {
			continue
		}
		if strings.ToLower(key) == want {
			return uint64(rate), true
		}
		if h, ok := labels[key]; ok && strings.ToLower(h) == want {
			return uint64(rate), true
		}
	}
	return 0, false
}

func (s *service) GetLatestBlock() ([]byte, uint32, error) {
	return s.GetLatestBlockContext(context.Background())
}

func (s *service) GetLatestBlockContext(ctx context.Context) ([]byte, uint32, error) {
	// SEQUENTIA: take the tip hash straight from the node rather than computing
	// it via go-elements' block.Header.Hash(), which mis-serializes anchored
	// Sequentia headers (it omits m_anchor_height/m_anchor_hash) and so would
	// return a hash that does not exist on-chain.
	concrete, ok := s.headersRepo.(*headersRepo)
	if !ok {
		// Fallback for any non-node-RPC headers repo: derive from ChainTip.
		// (The default Sequentia path always uses *headersRepo.)
		block, err := s.headersRepo.ChainTip(ctx)
		if err != nil {
			return nil, 0, err
		}
		hash, _ := block.Hash()
		return hash.CloneBytes(), block.Height, nil
	}
	hash, height, err := concrete.chainTipHashContext(ctx)
	if err != nil {
		return nil, 0, err
	}
	return hash.CloneBytes(), height, nil
}

func (s *service) GetBlockHash(height uint32) ([]byte, error) {
	return s.GetBlockHashContext(context.Background(), height)
}

func (s *service) GetBlockHashContext(ctx context.Context, height uint32) ([]byte, error) {
	hash, err := s.headersRepo.GetBlockHashByHeight(ctx, height)
	if err != nil {
		return nil, err
	}
	return hash.CloneBytes(), nil
}

func (s *service) getOrCreateScanner(
	accountName string, startingBlock uint32,
) *scannerService {
	for {
		s.lock.RLock()
		if scannerSvc, ok := s.scanners[accountName]; ok {
			stopped := s.stopped
			saved := s.checkpoints[accountName]
			s.lock.RUnlock()
			// made before the account's birthday was known (by a caller that knows none): it
			// takes the birthday now, so its watches start there and not at genesis
			if !stopped && startingBlock > 0 {
				scannerSvc.adoptBirthday(startingBlock, resumeHeightFor(saved.Height, startingBlock))
			}
			return scannerSvc
		}
		if s.stopped {
			s.lock.RUnlock()
			return newStoppedScannerSvc(accountName)
		}
		saved, hasSaved := s.checkpoints[accountName]
		gen := s.accountGen[accountName]
		s.lock.RUnlock()

		plan := s.resolveResume(startingBlock, saved, hasSaved)

		s.lock.Lock()
		if scannerSvc, ok := s.scanners[accountName]; ok {
			stopped := s.stopped
			curSaved := s.checkpoints[accountName]
			s.lock.Unlock()
			if !stopped && startingBlock > 0 {
				scannerSvc.adoptBirthday(startingBlock, resumeHeightFor(curSaved.Height, startingBlock))
			}
			return scannerSvc
		}
		if s.stopped {
			s.lock.Unlock()
			return newStoppedScannerSvc(accountName)
		}
		if s.accountGen[accountName] != gen {
			// Account was deleted (and possibly recreated) while resolveResume ran;
			// discard the stale checkpoint plan and re-evaluate cleanly.
			s.lock.Unlock()
			continue
		}

		scannerSvc := newScannerSvc(
			accountName, startingBlock, plan, s.reorgHandler, s.reconcileHandler,
			s.onStartupReconcile != nil,
			s.filtersRepo, s.headersRepo, s.blockSvc, s.genesisHash,
		)
		s.scanners[accountName] = scannerSvc
		s.lock.Unlock()
		return scannerSvc
	}
}

func (s *service) removeScanner(accountName string) {
	s.lock.Lock()
	defer s.lock.Unlock()

	delete(s.scanners, accountName)
}

// fetchGenesisHash returns the height-0 block hash as reported by the node.
func fetchGenesisHash(
	headersRepo repository.BlockHeaderRepository,
) (*chainhash.Hash, error) {
	return headersRepo.GetBlockHashByHeight(context.Background(), 0)
}

func addressFromScript(script []byte, net network.Network) string {
	switch scriptType := address.GetScriptType(script); scriptType {
	case address.P2PkhScript, address.P2ShScript:
		prefix := net.PubKeyHash
		scriptHash := script[3 : len(script)-2]
		if scriptType == address.P2ShScript {
			prefix = net.ScriptHash
			scriptHash = script[2 : len(script)-1]
		}
		return address.ToBase58(&address.Base58{
			Version: prefix,
			Data:    scriptHash,
		})
	default:
		addr, _ := address.ToBech32(&address.Bech32{
			Prefix:  net.Bech32,
			Version: script[0],
			Program: script[2:],
		})
		return addr
	}
}

type accountRecoverySample struct {
	account string
	sc      *scannerService
	gen     uint64
	height  uint32
}

// recoverySnapshot captures every account's durable scanned height atomically
// against reorg generations, passing each account's UTXO persistence barrier
// and revalidating every account's scanner identity and reorg generation before
// returning. Both RecoveryTime and RecoveryHeight derive from this snapshot so
// neither can report a pre-reorg height or advance past unacknowledged reports.
func (s *service) recoverySnapshot(ctx context.Context, accounts []string) (uint32, int64, bool, error) {
	if len(accounts) == 0 {
		return 0, 0, false, nil
	}
	samples := make([]accountRecoverySample, 0, len(accounts))
	for _, account := range accounts {
		if err := ctx.Err(); err != nil {
			return 0, 0, false, err
		}
		s.lock.RLock()
		sc := s.scanners[account]
		s.lock.RUnlock()
		if sc == nil || sc.isPendingReorg() {
			return 0, 0, false, nil
		}
		genBefore := sc.reorgGeneration()
		progress, ok := sc.svc.(interface{ LowestUnscanned() (uint32, bool) })
		if !ok {
			return 0, 0, false, nil
		}
		height, ok := progress.LowestUnscanned()
		if !ok || height == 0 {
			return 0, 0, false, nil
		}
		result := make(chan bool, 1)
		select {
		case sc.recoveryBarrier <- result:
		case <-ctx.Done():
			return 0, 0, false, ctx.Err()
		case <-sc.done:
			return 0, 0, false, nil
		}
		select {
		case persisted := <-result:
			if !persisted {
				return 0, 0, false, nil
			}
		case <-ctx.Done():
			return 0, 0, false, ctx.Err()
		case <-sc.done:
			return 0, 0, false, nil
		}
		if sc.isPendingReorg() || sc.reorgGeneration() != genBefore {
			return 0, 0, false, nil
		}
		samples = append(samples, accountRecoverySample{
			account: account,
			sc:      sc,
			gen:     genBefore,
			height:  height,
		})
	}

	var oldest int64
	var minHeight uint32
	for _, sample := range samples {
		if err := ctx.Err(); err != nil {
			return 0, 0, false, err
		}
		hash, err := s.headersRepo.GetBlockHashByHeight(ctx, sample.height-1)
		if err != nil {
			return 0, 0, false, err
		}
		header, err := s.headersRepo.GetBlockHeader(ctx, *hash)
		if err != nil {
			return 0, 0, false, err
		}
		timestamp := int64(header.Timestamp)
		if timestamp <= 0 {
			return 0, 0, false, nil
		}
		if oldest == 0 || timestamp < oldest {
			oldest = timestamp
		}
		if minHeight == 0 || sample.height < minHeight {
			minHeight = sample.height
		}
	}

	// Revalidate every account's scanner identity, pending-reorg state, and reorg
	// generation after all barriers and header lookups complete.
	for _, sample := range samples {
		s.lock.RLock()
		cur := s.scanners[sample.account]
		s.lock.RUnlock()
		if cur != sample.sc || cur.isPendingReorg() || cur.reorgGeneration() != sample.gen {
			return 0, 0, false, nil
		}
	}
	if minHeight == 0 || oldest == 0 {
		return 0, 0, false, nil
	}
	return minHeight, oldest, true, nil
}

// RecoveryTime returns a watermark only after all earlier UTXO reports have
// been persisted. Header synchronization alone is not a wallet scan watermark.
func (s *service) RecoveryTime(ctx context.Context, accounts []string) (int64, error) {
	_, oldest, ok, err := s.recoverySnapshot(ctx, accounts)
	if err != nil || !ok {
		return 0, err
	}
	return oldest, nil
}
func (s *service) AcknowledgeRecovery(account string, persisted bool) {
	s.AcknowledgeRecoveryForChannel(account, nil, persisted)
}

// AcknowledgeRecoveryForChannel releases the scanner's recovery barrier only
// when ch matches the currently registered scanner for account.
func (s *service) AcknowledgeRecoveryForChannel(account string, ch chan []*domain.Utxo, persisted bool) {
	s.lock.RLock()
	sc := s.scanners[account]
	s.lock.RUnlock()
	if sc == nil || (ch != nil && sc.chUtxos != ch) {
		return
	}
	select {
	case sc.recoveryAck <- persisted:
	case <-sc.done:
	}
}

func (s *service) AcknowledgeTransaction(account string, err error) {
	s.AcknowledgeTransactionForChannel(account, nil, err)
}

// AcknowledgeTransactionForChannel releases the scanner's transaction delivery
// barrier only when ch matches the currently registered scanner for account,
// preventing a stale listener from acknowledging a replacement scanner.
func (s *service) AcknowledgeTransactionForChannel(account string, ch chan *domain.Transaction, err error) {
	s.lock.RLock()
	sc := s.scanners[account]
	s.lock.RUnlock()
	if sc == nil || (ch != nil && sc.chTxs != ch) {
		return
	}
	select {
	case sc.transactionAck <- err:
	case <-sc.done:
	}
}

// AcknowledgeUtxos records that the listener for account has finished handling
// the oldest in-flight UTXO batch delivered on ch. Matching ch against the
// current scanner prevents a late acknowledgment from a replaced watch from
// releasing pending reports on a newer scanner with the same name. A non-nil
// err pins checkpoints at or below that batch's block height.
func (s *service) AcknowledgeUtxos(account string, ch chan []*domain.Utxo, err error) {
	s.lock.RLock()
	sc := s.scanners[account]
	s.lock.RUnlock()
	if sc == nil || (ch != nil && sc.chUtxos != ch) {
		return
	}
	sc.acknowledgeUtxos(err)
}

// RecoveryHeight is the minimum completed height across every watched account.
func (s *service) RecoveryHeight(ctx context.Context, accounts []string) (uint64, error) {
	minHeight, _, ok, err := s.recoverySnapshot(ctx, accounts)
	if err != nil || !ok {
		return 0, err
	}
	return uint64(minHeight - 1), nil
}
