package application

import (
	"context"
	"fmt"

	"github.com/aejkcs50/seqdex/wallet/internal/core/domain"
	"github.com/aejkcs50/seqdex/wallet/internal/core/ports"
	"github.com/vulpemventures/go-elements/elementsutil"
	"github.com/vulpemventures/go-elements/transaction"
)

// selectUtxosWithinChainCap runs coinSelector while guaranteeing that the
// combined unconfirmed ancestor count across alreadySelected + newly selected
// inputs stays strictly below maxChain (so the resulting transaction has at
// most maxChain unconfirmed ancestors including itself).
func (ts *TransactionService) selectUtxosWithinChainCap(
	ctx context.Context,
	coinSelector ports.CoinSelector,
	pool []*domain.Utxo,
	alreadySelected []*domain.Utxo,
	targetAmount uint64,
	targetAsset string,
	maxChain int,
) ([]*domain.Utxo, uint64, error) {
	if maxChain <= 0 {
		return coinSelector.SelectUtxos(pool, targetAmount, targetAsset)
	}
	counter, _ := ts.bcScanner.(unconfirmedAncestorCounter)
	ctxCounter, _ := ts.bcScanner.(unconfirmedAncestorCounterContext)
	memo := newAncestorMemo(ctx, ts.repoManager, counter, ctxCounter, maxChain)

	// Pre-filter coins that alone exceed the cap.
	eligible := make([]*domain.Utxo, 0, len(pool))
	skipped := 0
	for _, u := range pool {
		if ctx != nil && ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		if u.IsConfirmed() {
			eligible = append(eligible, u)
			continue
		}
		if memo.depthOf(u.TxID) >= maxChain {
			skipped++
			continue
		}
		eligible = append(eligible, u)
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, 0, ctx.Err()
	}

	// Iteratively select and verify the combined unconfirmed ancestor count.
	// If the selector combines multiple unconfirmed chains whose combined
	// ancestor count reaches or exceeds maxChain, drop the deepest unconfirmed
	// coin from the selection and retry with the remaining eligible pool.
	for {
		if ctx != nil && ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		selected, change, err := coinSelector.SelectUtxos(eligible, targetAmount, targetAsset)
		if err != nil {
			if skipped > 0 {
				return nil, 0, fmt.Errorf(
					"%w (%d unconfirmed coin(s) excluded by unconfirmed ancestor chain cap %d; wait for confirmation)",
					err, skipped, maxChain,
				)
			}
			return nil, 0, err
		}

		combined := make([]*domain.Utxo, 0, len(alreadySelected)+len(selected))
		combined = append(combined, alreadySelected...)
		combined = append(combined, selected...)
		if memo.combinedAncestors(combined) < maxChain {
			return selected, change, nil
		}

		// Pick the unconfirmed coin in selected with the highest ancestor depth
		// (breaking ties by smallest value so higher-value coins stay available).
		dropIdx := -1
		dropDepth := -1
		for i, u := range selected {
			if u.IsConfirmed() {
				continue
			}
			d := memo.depthOf(u.TxID)
			if d > dropDepth || (d == dropDepth && dropIdx >= 0 && u.Value < selected[dropIdx].Value) {
				dropDepth = d
				dropIdx = i
			}
		}
		if dropIdx < 0 {
			// Every newly selected coin is confirmed, meaning alreadySelected
			// itself already exceeded the cap.
			return nil, 0, fmt.Errorf(
				"combined unconfirmed ancestor count across selected inputs reaches cap %d; wait for confirmation",
				maxChain,
			)
		}

		dropKey := selected[dropIdx].Key()
		nextEligible := make([]*domain.Utxo, 0, len(eligible)-1)
		removed := false
		for _, u := range eligible {
			if !removed && u.Key() == dropKey {
				removed = true
				continue
			}
			nextEligible = append(nextEligible, u)
		}
		if !removed {
			return nil, 0, fmt.Errorf(
				"combined unconfirmed ancestor count across selected inputs reaches cap %d; wait for confirmation",
				maxChain,
			)
		}
		eligible = nextEligible
		skipped++
	}
}

type ancestorMemo struct {
	ctx        context.Context
	repo       ports.RepoManager
	counter    unconfirmedAncestorCounter
	ctxCounter unconfirmedAncestorCounterContext
	limit      int
	localSets  map[string]map[string]struct{}
	nodeDepth  map[string]int
}

func newAncestorMemo(
	ctx context.Context,
	repo ports.RepoManager,
	counter unconfirmedAncestorCounter,
	ctxCounter unconfirmedAncestorCounterContext,
	limit int,
) *ancestorMemo {
	return &ancestorMemo{
		ctx:        ctx,
		repo:       repo,
		counter:    counter,
		ctxCounter: ctxCounter,
		limit:      limit,
		localSets:  make(map[string]map[string]struct{}),
		nodeDepth:  make(map[string]int),
	}
}

func (m *ancestorMemo) localSetOf(txid string) map[string]struct{} {
	if s, ok := m.localSets[txid]; ok {
		return s
	}
	s := make(map[string]struct{})
	if m.repo == nil || m.repo.TransactionRepository() == nil {
		s[txid] = struct{}{}
		m.localSets[txid] = s
		return s
	}
	repo := m.repo.TransactionRepository()
	queue := []string{txid}
	visited := make(map[string]struct{})
	for len(queue) > 0 && len(s) < m.limit+1 {
		cur := queue[0]
		queue = queue[1:]
		if _, seen := visited[cur]; seen {
			continue
		}
		visited[cur] = struct{}{}

		txRec, err := repo.GetTransaction(m.ctx, cur)
		if err != nil || txRec == nil {
			if cur == txid {
				s[cur] = struct{}{}
			}
			continue
		}
		if txRec.IsConfirmed() {
			continue
		}
		s[cur] = struct{}{}
		if txRec.TxHex == "" {
			continue
		}
		parsed, err := transaction.NewTxFromHex(txRec.TxHex)
		if err != nil {
			continue
		}
		for _, in := range parsed.Inputs {
			parentID := elementsutil.TxIDFromBytes(in.Hash)
			if parentID == "" {
				continue
			}
			if _, seen := visited[parentID]; !seen {
				queue = append(queue, parentID)
			}
		}
	}
	if len(s) == 0 {
		s[txid] = struct{}{}
	}
	m.localSets[txid] = s
	return s
}

func (m *ancestorMemo) nodeCountOf(txid string) int {
	if n, ok := m.nodeDepth[txid]; ok {
		return n
	}
	n := 0
	if m.ctx != nil && m.ctx.Err() != nil {
		return 0
	}
	if m.ctxCounter != nil {
		if c, ok := m.ctxCounter.UnconfirmedAncestorCountContext(m.ctx, txid); ok && c > 0 {
			n = c
		}
	} else if m.counter != nil {
		if c, ok := m.counter.UnconfirmedAncestorCount(txid); ok && c > 0 {
			n = c
		}
	}
	m.nodeDepth[txid] = n
	return n
}

func (m *ancestorMemo) depthOf(txid string) int {
	best := len(m.localSetOf(txid))
	if n := m.nodeCountOf(txid); n > best {
		best = n
	}
	if best < 1 {
		best = 1
	}
	return best
}

// combinedAncestors returns the combined unconfirmed ancestor count across all
// selected inputs: exact deduplicated union for locally known graphs, and
// conservative sum of maximal inputs' node-reported counts when getmempoolentry
// knows deeper ancestors beyond the local tx repository.
func (m *ancestorMemo) combinedAncestors(utxos []*domain.Utxo) int {
	uniqueTxIDs := make([]string, 0)
	seenTx := make(map[string]struct{})
	for _, u := range utxos {
		if u.IsConfirmed() {
			continue
		}
		if _, ok := seenTx[u.TxID]; !ok {
			seenTx[u.TxID] = struct{}{}
			uniqueTxIDs = append(uniqueTxIDs, u.TxID)
		}
	}
	if len(uniqueTxIDs) == 0 {
		return 0
	}

	// Build exact deduplicated local union across all unconfirmed inputs.
	union := make(map[string]struct{})
	for _, txid := range uniqueTxIDs {
		for anc := range m.localSetOf(txid) {
			union[anc] = struct{}{}
		}
	}

	// Filter to maximal unconfirmed txids (not a local ancestor of another
	// selected input) before summing node-reported ancestor counts so two inputs
	// from the same local chain are not double-counted.
	nodeSum := 0
	for _, txid := range uniqueTxIDs {
		subsumed := false
		for _, other := range uniqueTxIDs {
			if other == txid {
				continue
			}
			if _, isAnc := m.localSetOf(other)[txid]; isAnc {
				subsumed = true
				break
			}
		}
		if subsumed {
			continue
		}
		nodeSum += m.depthOf(txid)
	}

	if nodeSum > len(union) {
		return nodeSum
	}
	return len(union)
}
