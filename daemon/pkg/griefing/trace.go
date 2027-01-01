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
		if _, exists := s.roots[r.Outpoint]; exists {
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
	w := walk{set: s, graph: graph, state: make(map[[32]byte]visit)}
	reason := w.follow(candidate, height, true)
	if reason == Clear && w.incomplete {
		reason = LimitNormal
		if surge {
			reason = LimitSurge
		}
	}
	return Decision{Accepted: reason == Clear || reason == LimitNormal, Reason: reason, Visited: len(w.state)}
}

type visit uint8

const (
	visiting visit = iota + 1
	done
)

type walk struct {
	set        *TraceSet
	graph      Graph
	state      map[[32]byte]visit
	inputs     int
	incomplete bool
}

func (w *walk) follow(point Outpoint, childHeight uint32, candidate bool) TraceReason {
	if !point.valid() {
		return InvalidGraph
	}
	// Check the specific output before deduplicating transaction ancestry.
	if r, ok := w.set.roots[point]; ok {
		if r.Height > childHeight {
			return InvalidGraph
		}
		if r.CancelTime != 0 {
			return UnpaidCancel
		}
		return OpenLock
	}
	if w.state[point.TxID] == visiting {
		return Cycle
	}
	if w.state[point.TxID] == 0 && len(w.state) >= TraceLimit {
		// Still check the remaining inputs of visited transactions for
		// known roots, even if an earlier branch used the entire budget.
		w.incomplete = true
		return Clear
	}
	tx, ok := w.graph[point.TxID]
	if !ok || tx.Height == 0 || tx.Height > childHeight || (candidate && tx.Height != childHeight) {
		return InvalidGraph
	}
	if w.state[point.TxID] == done {
		return Clear
	}
	w.state[point.TxID] = visiting
	if tx.Height >= w.set.oldest {
		for _, input := range tx.Inputs {
			if w.inputs == TraceInputLimit {
				w.incomplete = true
				break
			}
			w.inputs++
			if reason := w.follow(input, tx.Height, false); reason != Clear {
				return reason
			}
		}
	}
	w.state[point.TxID] = done
	return Clear
}
