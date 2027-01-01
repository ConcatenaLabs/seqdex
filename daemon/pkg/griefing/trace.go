package griefing

import "errors"

const (
	TraceLimit      = 25
	CooldownSeconds = 24 * 60 * 60
	// Also bound work on repeated inputs and wide graphs with few unique IDs.
	TraceInputLimit = TraceLimit * TraceLimit
)

type TraceReason string

const (
	BeforeCutoff TraceReason = "predates active restrictions"
	Clear        TraceReason = "no restricted ancestry"
	OpenLock     TraceReason = "open lock"
	UnpaidCancel TraceReason = "unpaid cancel or conflict"
	LimitNormal  TraceReason = "trace incomplete, normal utilization"
	LimitSurge   TraceReason = "trace incomplete during surge"
	InvalidGraph TraceReason = "invalid or incomplete confirmed graph"
	Cycle        TraceReason = "cyclic ancestry"
)

type Decision struct {
	Accepted bool
	Reason   TraceReason
	Visited  int
}

// Transaction represents a locally confirmed transaction. Inputs are its
// complete list of spent outpoints, empty for an issuance transaction.
type Transaction struct {
	Height uint32
	Inputs []Outpoint
}

type Graph map[[32]byte]Transaction

// Restriction identifies an exact output, never all coins of a buyer.
// For an open lock use U_btc, the Bitcoin height at lock activation and
// zero CancelTime. Its funding transaction can be much older. Remove it only
// on confirmed payment or refund. For an unpaid closure supply each output
// of that cancel/conflict spend with its confirmation height and local Unix time.
type Restriction struct {
	Outpoint   Outpoint
	Height     uint32
	CancelTime int64
}

// TraceSet is an immutable index for one snapshot of local restrictions.
// Rebuild on lock changes or cooldown expiration. Queries never scan the set.
type TraceSet struct {
	roots  map[Outpoint]Restriction
	oldest uint32
}

func NewTraceSet(entries []Restriction, now int64) (*TraceSet, error) {
	if now < 0 {
		return nil, errors.New("invalid snapshot time")
	}
	s := &TraceSet{roots: make(map[Outpoint]Restriction)}
	for _, r := range entries {
		if !r.Outpoint.valid() || r.Height == 0 || r.CancelTime < 0 || r.CancelTime > now {
			return nil, errors.New("invalid restriction")
		}
		if r.CancelTime != 0 && now-r.CancelTime >= CooldownSeconds {
			continue
		}
		if prev, exists := s.roots[r.Outpoint]; exists {
			// An outpoint can be both a cooling unpaid-cancel output and a
			// new open lock. Keep the unexpired cancel entry so the snapshot
			// stays valid regardless of input order; once it expires, the
			// open lock takes over on the next snapshot build.
			if prev.CancelTime != 0 && r.CancelTime == 0 {
				if r.Height < s.oldest {
					s.oldest = r.Height
				}
				continue
			}
			if prev.CancelTime == 0 && r.CancelTime != 0 {
				s.roots[r.Outpoint] = r
				if r.Height < s.oldest {
					s.oldest = r.Height
				}
				continue
			}
			return nil, errors.New("duplicate restriction")
		}
		s.roots[r.Outpoint] = r
		if s.oldest == 0 || r.Height < s.oldest {
			s.oldest = r.Height
		}
	}
	return s, nil
}

// Check counts the candidate as transaction one. A known restricted input
// settles the question even at transaction 25. Older branches stop at their
// confirmation height. Missing data and cycles are invalid in either mode.
func (s *TraceSet) Check(candidate Outpoint, height uint32, graph Graph, surge bool) Decision {
	if !candidate.valid() || height == 0 {
		return Decision{Reason: InvalidGraph}
	}
	if root, ok := s.roots[candidate]; ok {
		// Direct reuse is already known, even for an old funding coin.
		if root.CancelTime == 0 && height <= root.Height {
			return Decision{Reason: OpenLock}
		}
		if root.CancelTime != 0 && height == root.Height {
			return Decision{Reason: UnpaidCancel}
		}
		return Decision{Reason: InvalidGraph}
	}
	if s.oldest == 0 || height < s.oldest {
		return Decision{Accepted: true, Reason: BeforeCutoff}
	}
	reason, visited := s.walkBFS(candidate, height, graph, surge)
	return Decision{Accepted: reason == Clear || reason == LimitNormal, Reason: reason, Visited: visited}
}

type visit uint8

const (
	visiting visit = iota + 1
	done
)

func (s *TraceSet) walkBFS(candidate Outpoint, height uint32, graph Graph, surge bool) (TraceReason, int) {
	tx, ok := graph[candidate.TxID]
	if !ok || tx.Height == 0 || tx.Height != height {
		return InvalidGraph, 0
	}
	visited := map[[32]byte]uint32{candidate.TxID: tx.Height}
	queue := [][32]byte{candidate.TxID}
	sameHeightAdj := make(map[[32]byte][][32]byte)
	sameHeightSeen := make(map[[32]byte]map[[32]byte]bool)
	inputs := 0
	incomplete := false

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		curHeight := visited[cur]
		if curHeight < s.oldest {
			continue
		}
		for _, input := range graph[cur].Inputs {
			if inputs == TraceInputLimit {
				incomplete = true
				break
			}
			inputs++
			if !input.valid() {
				return InvalidGraph, len(visited)
			}
			// Check the specific output before deduplicating transaction ancestry.
			if r, ok := s.roots[input]; ok {
				if r.Height > curHeight {
					return InvalidGraph, len(visited)
				}
				if r.CancelTime != 0 {
					return UnpaidCancel, len(visited)
				}
				return OpenLock, len(visited)
			}
			parentHeight, seen := visited[input.TxID]
			if !seen {
				if len(visited) >= TraceLimit {
					incomplete = true
					continue
				}
				ptx, ok := graph[input.TxID]
				if !ok || ptx.Height == 0 || ptx.Height > curHeight {
					return InvalidGraph, len(visited)
				}
				parentHeight = ptx.Height
				visited[input.TxID] = parentHeight
				queue = append(queue, input.TxID)
			} else if parentHeight > curHeight {
				return InvalidGraph, len(visited)
			}
			if parentHeight == curHeight {
				if sameHeightSeen[cur] == nil {
					sameHeightSeen[cur] = make(map[[32]byte]bool)
				}
				if !sameHeightSeen[cur][input.TxID] {
					sameHeightSeen[cur][input.TxID] = true
					sameHeightAdj[cur] = append(sameHeightAdj[cur], input.TxID)
				}
			}
		}
	}

	if hasCycle(sameHeightAdj) {
		return Cycle, len(visited)
	}
	if incomplete {
		if surge {
			return LimitSurge, len(visited)
		}
		return LimitNormal, len(visited)
	}
	return Clear, len(visited)
}

func hasCycle(adj map[[32]byte][][32]byte) bool {
	state := make(map[[32]byte]visit, len(adj))
	var dfs func([32]byte) bool
	dfs = func(id [32]byte) bool {
		state[id] = visiting
		for _, next := range adj[id] {
			switch state[next] {
			case visiting:
				return true
			case 0:
				if dfs(next) {
					return true
				}
			}
		}
		state[id] = done
		return false
	}
	for id := range adj {
		if state[id] == 0 && dfs(id) {
			return true
		}
	}
	return false
}
