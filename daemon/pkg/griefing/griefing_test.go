package griefing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"sync"
	"testing"
)

func point(i byte) Outpoint { return Outpoint{TxID: [32]byte{i}} }

func checkErr(t *testing.T, got, want error) {
	t.Helper()
	if got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestInventory(t *testing.T) {
	p := InventoryProof{
		Outpoint: point(1), Asset: [32]byte{2}, Maker: [32]byte{3}, BlockHash: [32]byte{4},
		Amount: 100, Height: 90, Proof: []byte{1},
	}
	want := p.Digest()
	verify := func(got InventoryProof, d [32]byte) bool {
		return d == want && bytes.Equal(got.Proof, []byte{1})
	}
	checkErr(t, p.Verify(100, 10, 100, verify), nil)
	checkErr(t, p.Verify(90, 0, 1, verify), nil)
	checkErr(t, p.Verify(101, 10, 1, verify), ErrInventory)
	checkErr(t, p.Verify(89, 10, 1, verify), ErrInventory)
	checkErr(t, p.Verify(100, 10, 101, verify), ErrInventory)
	checkErr(t, p.Verify(100, 10, 1, nil), ErrInventory)
	for i, change := range []func(*InventoryProof){
		func(q *InventoryProof) { q.Height++ },
		func(q *InventoryProof) { q.BlockHash[1]++ },
		func(q *InventoryProof) { q.Outpoint.Vout++ },
		func(q *InventoryProof) { q.Outpoint.TxID[1]++ },
		func(q *InventoryProof) { q.Maker[1]++ },
		func(q *InventoryProof) { q.Asset[1]++ },
		func(q *InventoryProof) { q.Amount++ },
		func(q *InventoryProof) { q.Proof = []byte{2} },
		func(q *InventoryProof) { q.Proof = nil },
	} {
		q := p
		change(&q)
		if q.Verify(100, 10, 1, verify) != ErrInventory {
			t.Fatalf("accepted modified proof %d", i)
		}
	}
}

func notice(anchor uint32) (LockNotice, LockEvidence) {
	terms := LockTerms{
		Bitcoin: Outpoint{[32]byte{1}, 0x01020304}, LockScript: [34]byte{0x51, 32, 2},
		Deadline: anchor + 12, Maker: [32]byte{3},
	}
	digest := terms.Digest()
	return LockNotice{terms, digest[:]}, LockEvidence{
		Terms: terms, Anchor: anchor, Created: anchor - 5, StrippedBytes: 100000,
		Unspent: true, LadderVerified: true, ValueSat: 1050, PriceSat: 1000, FeeSat: 50,
		OwnerScript: []byte{4}, Surge: true,
	}
}

func owner(script []byte, d [32]byte, sig []byte) bool {
	return bytes.Equal(script, []byte{4}) && bytes.Equal(d[:], sig)
}

func newBook(t *testing.T) *LockBook {
	t.Helper()
	b, err := NewLockBook(12, owner)
	checkErr(t, err, nil)
	return b
}

func TestNoticeDigestAndValidation(t *testing.T) {
	_, err := NewLockBook(12, nil)
	checkErr(t, err, ErrNotice)
	_, err = NewLockBook(0, owner)
	checkErr(t, err, ErrNotice)
	n, e := notice(100)
	d := n.Digest()
	if hex.EncodeToString(d[:]) != "6ac0a581cd2f76395cbea208adbfb6ab0fdb448e1feffaf9ee4b5c4639add996" {
		t.Fatal("wire digest changed")
	}
	b := newBook(t)
	checkErr(t, b.Register(n, e, 99), ErrStale)
	checkErr(t, b.Register(n, e, 400), ErrStale)
	checkErr(t, b.Register(n, e, 399), ErrStale)
	b = newBook(t)
	unrelated := e
	unrelated.Terms.Maker[0]++
	checkErr(t, b.Register(n, unrelated, 100), ErrNotice)
	for _, tc := range []struct {
		change func(*LockNotice)
		want   error
	}{
		{func(n *LockNotice) { n.Signature = nil }, ErrNotice},
		{func(n *LockNotice) { n.Signature = []byte{1} }, ErrSignature},
		{func(n *LockNotice) { n.Maker = [32]byte{} }, ErrNotice},
		{func(n *LockNotice) { n.Bitcoin = Outpoint{} }, ErrNotice},
		{func(n *LockNotice) { n.LockScript[1] = 0 }, ErrNotice},
		{func(n *LockNotice) { n.Maker[1]++ }, ErrSignature},
		{func(n *LockNotice) { n.LockScript[3]++ }, ErrSignature},
		{func(n *LockNotice) { n.Bitcoin.Vout++ }, ErrSignature},
		{func(n *LockNotice) { n.Bitcoin.TxID[1]++ }, ErrSignature},
		{func(n *LockNotice) { n.Deadline-- }, ErrSignature},
		{func(n *LockNotice) { n.Deadline++ }, ErrStale},
		{func(n *LockNotice) { n.Deadline = 100 }, ErrStale},
	} {
		bad, facts := notice(100)
		tc.change(&bad)
		facts.Terms = bad.LockTerms
		checkErr(t, b.Register(bad, facts, 100), tc.want)
	}
	for _, change := range []func(*LockEvidence){
		func(e *LockEvidence) { e.Created++ },
		func(e *LockEvidence) { e.Created = 101 },
		func(e *LockEvidence) { e.Unspent = false },
		func(e *LockEvidence) { e.LadderVerified = false },
		func(e *LockEvidence) { e.Coinbase = true },
		func(e *LockEvidence) { e.StrippedBytes = 64 },
		func(e *LockEvidence) { e.StrippedBytes++ },
		func(e *LockEvidence) { e.ValueSat-- },
		func(e *LockEvidence) { e.FeeSat = ^uint64(0) },
		func(e *LockEvidence) { e.OwnerScript = nil },
	} {
		bad := e
		change(&bad)
		checkErr(t, b.Register(n, bad, 100), ErrFunding)
	}
	e.OwnerScript = []byte{5}
	checkErr(t, b.Register(n, e, 100), ErrSignature)
	e.OwnerScript = []byte{4}
	e.Surge = false
	e.Created = 100
	checkErr(t, b.Register(n, e, 100), nil)
	n, e = notice(heightLimit - LongstopBlocks - 12)
	checkErr(t, b.Register(n, e, e.Anchor), ErrStale)
}

func TestLockLifecycle(t *testing.T) {
	b := newBook(t)
	n, e := notice(100)
	checkErr(t, b.Register(n, e, 100), nil)
	checkErr(t, b.Register(n, e, 100), ErrLocked)
	other, facts := notice(101)
	other.Maker[0]++
	facts.Terms = other.LockTerms
	d := other.Digest()
	other.Signature = d[:]
	checkErr(t, b.Register(other, facts, 101), ErrLocked)
	checkErr(t, b.Release(other.LockTerms, 102, 102), ErrRelease)
	checkErr(t, b.Release(n.LockTerms, 0, 102), ErrRelease)
	checkErr(t, b.Release(n.LockTerms, 103, 102), ErrRelease)
	checkErr(t, b.Release(n.LockTerms, 101, 101), ErrStale)
	if !b.Open(n.Bitcoin) {
		t.Fatal("premature release")
	}
	checkErr(t, b.Release(n.LockTerms, 102, 102), nil)
	if b.Open(n.Bitcoin) {
		t.Fatal("still open after confirmation")
	}
	checkErr(t, b.Register(n, e, 102), ErrStale)
	checkErr(t, b.Register(other, facts, 102), ErrStale)
	// A later anchor cannot revive a signature for the closed terms.
	e.Anchor = 103
	checkErr(t, b.Register(n, e, 103), ErrStale)
	fresh, funding := notice(103)
	checkErr(t, b.Register(fresh, funding, 103), nil)
	checkErr(t, b.Release(n.LockTerms, 102, 103), ErrRelease)
	checkErr(t, b.Prune(402), nil)
	if !b.Open(n.Bitcoin) {
		t.Fatal("lock ended before longstop")
	}
	checkErr(t, b.Prune(403), nil)
	if b.Open(n.Bitcoin) {
		t.Fatal("expired lock")
	}
	checkErr(t, b.Prune(402), ErrStale)
	checkErr(t, b.Register(fresh, funding, 402), ErrStale)
	next, proof := notice(403)
	checkErr(t, b.Register(next, proof, 403), nil)
	checkErr(t, b.Prune(1003), nil)
	if len(b.live)+len(b.closed)+len(b.retired) != 0 {
		t.Fatal("unbounded stale history")
	}

	b = newBook(t)
	checkErr(t, b.Register(n, e, 399), nil)
	overlap, facts := notice(399)
	checkErr(t, b.Register(overlap, facts, 400), ErrStale)
	next, proof = notice(400)
	checkErr(t, b.Register(next, proof, 400), nil)
}

func snapshot(t *testing.T, now int64, rs ...Restriction) *TraceSet {
	t.Helper()
	s, err := NewTraceSet(rs, now)
	checkErr(t, err, nil)
	return s
}

func chain(n int, last ...Outpoint) Graph {
	g := Graph{}
	for i := 1; i <= n; i++ {
		inputs := last
		if i < n {
			inputs = []Outpoint{point(byte(i + 1))}
		}
		g[point(byte(i)).TxID] = Transaction{100, inputs}
	}
	return g
}

func expectTrace(t *testing.T, d Decision, accepted bool, reason TraceReason, visits int) {
	t.Helper()
	if d != (Decision{accepted, reason, visits}) {
		t.Fatalf("got %+v, want accepted=%v reason=%q visits=%d", d, accepted, reason, visits)
	}
}

func TestTraceLimits(t *testing.T) {
	root := point(90)
	s := snapshot(t, 100, Restriction{root, 100, 0})
	for _, surge := range []bool{false, true} {
		expectTrace(t, s.Check(point(1), 99, nil, surge), true, BeforeCutoff, 0)
		expectTrace(t, s.Check(root, 100, nil, surge), false, OpenLock, 0)
		for _, n := range []int{24, 25} {
			expectTrace(t, s.Check(point(1), 100, chain(n), surge), true, Clear, n)
			expectTrace(t, s.Check(point(1), 100, chain(n, root), surge), false, OpenLock, n)
		}
		g := chain(26, root)
		if surge {
			expectTrace(t, s.Check(point(1), 100, g, true), false, LimitSurge, 25)
		} else {
			expectTrace(t, s.Check(point(1), 100, g, false), true, LimitNormal, 25)
		}
		g[point(1).TxID] = Transaction{100, []Outpoint{point(2), root}}
		expectTrace(t, s.Check(point(1), 100, g, surge), false, OpenLock, 2)
		// Breadth-first order reaches a shallow restricted ancestor even behind a deep decoy branch.
		decoy := chain(30)
		decoy[point(1).TxID] = Transaction{100, []Outpoint{point(2), point(40)}}
		decoy[point(40).TxID] = Transaction{100, []Outpoint{root}}
		expectTrace(t, s.Check(point(1), 100, decoy, surge), false, OpenLock, 4)
	}
	g := chain(3, root)
	g[point(2).TxID] = Transaction{99, []Outpoint{point(3)}}
	expectTrace(t, s.Check(point(1), 100, g, true), true, Clear, 2)
	// Same-height diamond DAG is valid, not a cycle.
	diamond := Graph{
		point(1).TxID: {100, []Outpoint{point(2), point(3)}},
		point(2).TxID: {100, []Outpoint{point(4)}},
		point(3).TxID: {100, []Outpoint{point(4)}},
		point(4).TxID: {100, nil},
	}
	expectTrace(t, s.Check(point(1), 100, diamond, true), true, Clear, 4)
	// Mixed-height cycle and height inversion through a visited parent must fail closed.
	mixedCycle := Graph{
		point(1).TxID: {100, []Outpoint{point(2)}},
		point(2).TxID: {99, []Outpoint{point(1)}},
	}
	inversion := Graph{
		point(1).TxID: {100, []Outpoint{point(2), point(3)}},
		point(2).TxID: {100, nil},
		point(3).TxID: {99, []Outpoint{point(2)}},
	}
	lowCutoff := snapshot(t, 10, Restriction{root, 99, 0})
	expectTrace(t, lowCutoff.Check(point(1), 100, mixedCycle, true), false, InvalidGraph, 2)
	expectTrace(t, lowCutoff.Check(point(1), 100, inversion, true), false, InvalidGraph, 3)
}

func TestCooldownScopeAndDecay(t *testing.T) {
	const start int64 = 100
	root := point(90)
	restriction := Restriction{root, 100, start}
	s := snapshot(t, start+CooldownSeconds-1, restriction)
	expectTrace(t, s.Check(root, 100, nil, true), false, UnpaidCancel, 0)
	expectTrace(t, s.Check(point(1), 100, chain(2, root), false), false, UnpaidCancel, 2)
	sibling := root
	sibling.Vout++
	g := chain(2, sibling)
	g[root.TxID] = Transaction{100, nil}
	expectTrace(t, s.Check(point(1), 100, g, true), true, Clear, 3)
	g[point(2).TxID] = Transaction{100, []Outpoint{sibling, root}}
	expectTrace(t, s.Check(point(1), 100, g, true), false, UnpaidCancel, 3)
	s = snapshot(t, start+CooldownSeconds, restriction)
	expectTrace(t, s.Check(point(1), 100, nil, true), true, BeforeCutoff, 0)
	s = snapshot(t, start+CooldownSeconds, restriction, Restriction{point(3), 110, 0})
	expectTrace(t, s.Check(point(1), 105, nil, true), true, BeforeCutoff, 0)
	// Unpaid cancel and open lock on the same outpoint merge cleanly in either input order.
	open := Restriction{root, 100, 0}
	for _, entries := range [][]Restriction{{restriction, open}, {open, restriction}} {
		merged := snapshot(t, start+CooldownSeconds-1, entries...)
		expectTrace(t, merged.Check(point(1), 100, chain(2, root), false), false, UnpaidCancel, 2)
		after := snapshot(t, start+CooldownSeconds, entries...)
		expectTrace(t, after.Check(point(1), 100, chain(2, root), false), false, OpenLock, 2)
	}
	// Earlier open lock height keeps the snapshot cutoff conservative when paired with a later cancel.
	lowerOpen := Restriction{root, 95, 0}
	for _, entries := range [][]Restriction{{restriction, lowerOpen}, {lowerOpen, restriction}} {
		merged := snapshot(t, start+CooldownSeconds-1, entries...)
		expectTrace(t, merged.Check(point(1), 94, nil, true), true, BeforeCutoff, 0)
		expectTrace(t, merged.Check(point(1), 95, Graph{point(1).TxID: {95, []Outpoint{point(50)}}}, true), false, InvalidGraph, 1)
	}
	for _, entries := range [][]Restriction{{{}}, {restriction, restriction}, {open, open}, {{root, 100, start + 1}}} {
		if _, err := NewTraceSet(entries, start); err == nil {
			t.Fatal("invalid restriction")
		}
	}
	if _, err := NewTraceSet(nil, -1); err == nil {
		t.Fatal("negative clock")
	}
}

func TestGraphBounds(t *testing.T) {
	root := point(90)
	s := snapshot(t, 10, Restriction{root, 100, 0})
	expectTrace(t, s.Check(point(1), 100, chain(25, point(1)), false), false, Cycle, 25)
	expectTrace(t, s.Check(point(1), 100, chain(1, point(1)), true), false, Cycle, 1)
	expectTrace(t, s.Check(Outpoint{}, 100, nil, true), false, InvalidGraph, 0)
	expectTrace(t, s.Check(root, 99, nil, false), false, OpenLock, 0)
	expectTrace(t, s.Check(root, 101, nil, false), false, InvalidGraph, 0)
	expectTrace(t, s.Check(point(1), 100, nil, false), false, InvalidGraph, 0)
	expectTrace(t, s.Check(point(1), 100, chain(1, Outpoint{}), false), false, InvalidGraph, 1)
	expectTrace(t, s.Check(point(1), 101, chain(1), true), false, InvalidGraph, 0)
	later := snapshot(t, 10, Restriction{point(3), 99, 0}, Restriction{root, 101, 0})
	expectTrace(t, later.Check(point(1), 100, chain(1, root), false), false, InvalidGraph, 1)
	g := chain(2)
	g[point(2).TxID] = Transaction{101, nil}
	expectTrace(t, s.Check(point(1), 100, g, false), false, InvalidGraph, 1)
	// Many outputs from a single parent consume only two transaction visits.
	inputs := make([]Outpoint, 100000)
	for i := range inputs {
		inputs[i] = Outpoint{point(2).TxID, uint32(i)}
	}
	g = chain(1, inputs...)
	g[point(2).TxID] = Transaction{100, nil}
	expectTrace(t, s.Check(point(1), 100, g, true), false, LimitSurge, 2)
	expectTrace(t, s.Check(point(1), 100, g, false), true, LimitNormal, 2)
	g[point(1).TxID] = Transaction{100, inputs[:TraceInputLimit]}
	expectTrace(t, s.Check(point(1), 100, g, true), true, Clear, 2)
	// Deep same-block transactions never require recursion beyond the budget.
	g = chain(200)
	expectTrace(t, s.Check(point(1), 100, g, true), false, LimitSurge, 25)
}

func TestIntegerPricing(t *testing.T) {
	curve := DefaultCurve(10, 101)
	var last uint64
	for i := uint64(0); i <= 3000; i++ {
		q, err := curve.Price(10000, i, 0)
		checkErr(t, err, nil)
		want := 10 + (101*i*i+8999999)/9000000
		if q.SpreadBPS < last || q.SpreadBPS != want || q.Surge != (i > 1500) || q.TokenRequired {
			t.Fatalf("unpaid=%d quote=%+v want=%d", i, q, want)
		}
		last = q.SpreadBPS
	}
	for _, tc := range []struct {
		unpaid, size uint64
		reserved     bool
		want         error
	}{
		{1500, 500, false, nil}, {1501, 499, false, nil}, {1501, 500, true, nil},
		{2500, 500, true, nil}, {2501, 500, false, ErrCapacity}, {0, 501, false, ErrCapacity},
	} {
		q, err := curve.Price(10000, tc.unpaid, tc.size)
		checkErr(t, err, tc.want)
		if q.TokenRequired != tc.reserved {
			t.Fatalf("reserve at %+v", tc)
		}
	}
	max := ^uint64(0)
	q, err := DefaultCurve(0, max).Price(max-5, (max-5)/10*3, 0)
	checkErr(t, err, nil)
	if q.SpreadBPS != max {
		t.Fatalf("overflow: %v", q)
	}
	_, err = curve.Price(max, 1, max)
	checkErr(t, err, ErrCapacity)
	_, err = DefaultCurve(1, max).Price(max, 1, 1)
	checkErr(t, err, ErrPricing)
	_, err = curve.Price(0, 0, 0)
	checkErr(t, err, ErrPricing)
	_, err = curve.Price(99, 0, 5)
	checkErr(t, err, ErrCapacity)
}

func TestNoFloatingPoint(t *testing.T) {
	for _, name := range []string{"inventory.go", "trace.go", "pricing.go"} {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		checkErr(t, err, nil)
		ast.Inspect(f, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.BasicLit:
				if n.Kind == token.FLOAT || n.Kind == token.IMAG {
					t.Errorf("%s: %s", name, n.Value)
				}
			case *ast.Ident:
				switch n.Name {
				case "float32", "float64", "Float", "Float32", "Float64", "NewFloat", "SetFloat64":
					t.Errorf("%s: %s", name, n.Name)
				}
			}
			return true
		})
	}
}

func policy() TokenPolicy {
	return TokenPolicy{
		Scheme: BlindRSA, EpochSeconds: 100, WindowSeconds: 10, TTLSeconds: 25,
		IssuePerEpoch: 3, IssuePerWindow: 2, RedeemPerEpoch: 3, RedeemPerWindow: 2,
	}
}

func ledger(t *testing.T, p TokenPolicy, verify BlindVerifier) *TokenLedger {
	t.Helper()
	l, err := NewTokenLedger(p, verify)
	checkErr(t, err, nil)
	return l
}

// The test verifier compares the exact public context and serial digest.
func testToken(c TokenClass, i byte) Token {
	serial := [32]byte{i}
	d := sha256.Sum256(serial[:])
	sig := append([]byte{byte(c.Epoch), byte(c.Window), byte(c.Tier)}, d[:]...)
	return Token{c, serial, sig}
}

func verifyToken(s BlindScheme, c TokenClass, d [32]byte, sig []byte) bool {
	return s == BlindRSA && c.Tier < 256 && len(sig) == 35 && sig[0] == byte(c.Epoch) &&
		sig[1] == byte(c.Window) && sig[2] == byte(c.Tier) && bytes.Equal(sig[3:], d[:])
}

func TestTokenValidation(t *testing.T) {
	p := policy()
	_, err := NewTokenLedger(p, nil)
	checkErr(t, err, ErrPolicy)
	for _, change := range []func(*TokenPolicy){
		func(p *TokenPolicy) { p.Scheme = "unsupported" },
		func(p *TokenPolicy) { p.TTLSeconds = 9 },
		func(p *TokenPolicy) { p.WindowSeconds = 0 },
		func(p *TokenPolicy) { p.WindowSeconds = 3 },
		func(p *TokenPolicy) { p.RedeemPerEpoch = 0 },
		func(p *TokenPolicy) { p.IssuePerWindow = 0 },
	} {
		bad := p
		change(&bad)
		_, err := NewTokenLedger(bad, verifyToken)
		checkErr(t, err, ErrPolicy)
	}
	l := ledger(t, p, verifyToken)
	id := [32]byte{1}
	_, err = l.Issue(id, 101, 2, 100)
	checkErr(t, err, ErrCompletion)
	_, err = l.Issue(id, 99, 2, 100)
	checkErr(t, err, ErrCompletion)
	c, err := l.Issue(id, 100, 2, 100)
	checkErr(t, err, nil)
	if c != (TokenClass{1, 10, 2}) {
		t.Fatal(c)
	}
	_, err = l.Issue(id, 100, 2, 100)
	checkErr(t, err, ErrCompletion)
	for _, change := range []func(*Token){
		func(tok *Token) { tok.Class.Tier++ },
		func(tok *Token) { tok.Class.Window++ },
		func(tok *Token) { tok.Class.Epoch-- },
		func(tok *Token) { tok.Serial = [32]byte{} },
		func(tok *Token) { tok.Signature = nil },
		func(tok *Token) { tok.Signature[10]++ },
	} {
		tok := testToken(c, 1)
		change(&tok)
		checkErr(t, l.Redeem(tok, 1, 100), ErrToken)
	}
	tok := testToken(c, 1)
	checkErr(t, l.Redeem(tok, 3, 100), ErrToken)
	checkErr(t, l.Redeem(tok, 1, 100), nil)
	checkErr(t, l.Redeem(tok, 2, 100), ErrReplay)
	checkErr(t, l.Redeem(testToken(TokenClass{1, 11, 1}, 1), 1, 110), ErrReplay)
	// Re-labeling a valid signature with a later, otherwise valid window fails.
	tok.Class.Window++
	checkErr(t, l.Redeem(tok, 1, 110), ErrToken)
}

func TestTokenQuotas(t *testing.T) {
	l := ledger(t, policy(), verifyToken)
	var spare Token
	for _, tc := range []struct {
		now  int64
		id   byte
		want error
	}{
		{0, 1, nil}, {9, 2, nil}, {9, 3, ErrQuota}, {10, 3, nil},
		{20, 4, ErrQuota}, {99, 4, ErrQuota}, {100, 4, nil},
	} {
		c, err := l.Issue([32]byte{tc.id}, tc.now, 2, tc.now)
		checkErr(t, err, tc.want)
		if tc.want != nil {
			c = TokenClass{tc.now / 100, tc.now / 10, 2}
		}
		tok := testToken(c, tc.id)
		checkErr(t, l.Redeem(tok, 2, tc.now), tc.want)
		spare = tok
	}
	checkErr(t, l.Redeem(spare, 2, 101), ErrReplay)
}

func TestTTLAndClock(t *testing.T) {
	l := ledger(t, policy(), verifyToken)
	c, err := l.Issue([32]byte{1}, 9, 2, 9)
	checkErr(t, err, nil)
	tok := testToken(c, 1)
	checkErr(t, l.Redeem(tok, 2, 24), nil)
	checkErr(t, l.Prune(24), nil)
	if len(l.spent) != 1 {
		t.Fatal("pruned live serial")
	}
	checkErr(t, l.Prune(25), nil)
	if len(l.spent) != 0 {
		t.Fatal("retained expired serial")
	}
	checkErr(t, l.Redeem(tok, 2, 25), ErrToken)
	checkErr(t, l.Redeem(tok, 2, 24), ErrClock)
	checkErr(t, l.Prune(24), ErrClock)
	_, err = l.Issue([32]byte{1}, 9, 2, 25)
	checkErr(t, err, ErrCompletion)
	c, err = l.Issue([32]byte{2}, 91, 2, 91)
	checkErr(t, err, nil)
	tok = testToken(c, 2)
	checkErr(t, l.Redeem(tok, 2, 99), nil)
	// A rejected request in a new epoch must still advance the floor.
	checkErr(t, l.Redeem(Token{}, 1, 100), ErrToken)
	checkErr(t, l.Redeem(tok, 2, 99), ErrClock)
	checkErr(t, l.Redeem(tok, 2, 100), ErrToken)
	_, err = l.Issue([32]byte{}, 101, 1, 105)
	checkErr(t, err, ErrCompletion)
	_, err = l.Issue([32]byte{1}, 101, 1, 104)
	checkErr(t, err, ErrClock)
	checkErr(t, l.Redeem(Token{TokenClass{1, 12, 1}, [32]byte{1}, []byte{1}}, 1, 120), ErrToken)
	checkErr(t, l.Prune(119), ErrClock)
	const max = 1<<63 - 1
	c, err = l.Issue([32]byte{1}, max, 1, max)
	checkErr(t, err, nil)
	checkErr(t, l.Redeem(testToken(c, 2), 1, max), nil)
}

func TestInFlightRedemption(t *testing.T) {
	start, finish := make(chan struct{}), make(chan struct{})
	p := policy()
	p.Scheme = BlindBLS
	l := ledger(t, p, func(s BlindScheme, c TokenClass, d [32]byte, sig []byte) bool {
		close(start)
		<-finish
		return s == BlindBLS
	})
	result := make(chan error, 1)
	go func() { result <- l.Redeem(testToken(TokenClass{0, 0, 1}, 1), 1, 0) }()
	<-start
	checkErr(t, l.Redeem(Token{}, 1, 100), ErrToken)
	close(finish)
	checkErr(t, <-result, ErrClock)
	if len(l.spent) != 0 {
		t.Fatal("late verifier spent an expired token")
	}
}

func swapNotice(anchor uint32, coin Outpoint, surge bool) (LockNotice, LockEvidence) {
	n, e := notice(anchor)
	n.Bitcoin = coin
	e.Terms = n.LockTerms
	e.Surge = surge
	digest := n.Digest()
	n.Signature = digest[:]
	return n, e
}

// Simulate a maker with 10,000 units. Honest buyers earn a fixed 12-unit
// gross benefit per fill and pay spread plus one unit of network fees.
// An unpaid cancel earns no fill and the buyer funds a two-unit cancel fee.
// These are scenario inputs, not a bound on the market value of an option.
func TestTakerPnL(t *testing.T) {
	curve := DefaultCurve(10, 90)
	l := ledger(t, policy(), verifyToken)
	const size = 500
	var honestPnL, unpaidPnL int64
	var pass Token
	book := newBook(t)
	for i, unpaid := range []uint64{0, 2000} {
		q, err := curve.Price(10000, unpaid, size)
		checkErr(t, err, nil)
		coin := Outpoint{TxID: point(1).TxID, Vout: uint32(i)}
		n, e := swapNotice(105+uint32(i)*5, coin, q.Surge)
		e.Created = 100
		s := snapshot(t, 10, Restriction{point(90), 100, 0})
		d := s.Check(n.Bitcoin, e.Created, chain(2), q.Surge)
		if !d.Accepted || q.TokenRequired != (i == 1) {
			t.Fatalf("honest admission: %+v %+v", q, d)
		}
		if q.TokenRequired {
			checkErr(t, l.Redeem(pass, 1, 10), nil)
			checkErr(t, l.Redeem(pass, 1, 10), ErrReplay)
		}
		checkErr(t, book.Register(n, e, e.Anchor), nil)
		checkErr(t, book.Release(n.LockTerms, e.Anchor+1, e.Anchor+1), nil)
		honestPnL += 12 - 1 - int64((size*q.SpreadBPS+9999)/10000)
		c, err := l.Issue([32]byte{byte(i + 1)}, 10, 1, 10)
		checkErr(t, err, nil)
		pass = testToken(c, byte(i+1))
	}
	var outstanding uint64
	var pending []LockTerms
	blocked := 0
	for i := 0; i < 10; i++ {
		q, err := curve.Price(10000, outstanding, size)
		checkErr(t, err, nil)
		if q.TokenRequired {
			checkErr(t, l.Redeem(Token{}, 1, 10), ErrToken)
			blocked++
			continue
		}
		n, e := swapNotice(120, point(byte(i+10)), q.Surge)
		checkErr(t, book.Register(n, e, 120), nil)
		pending = append(pending, n.LockTerms)
		outstanding += size
	}
	for i, terms := range pending {
		confirmed := terms.Deadline - 1
		checkErr(t, book.Release(terms, confirmed, confirmed), nil)
		unpaidPnL -= 2
		cancel := point(byte(90 + i))
		s := snapshot(t, 11, Restriction{cancel, confirmed, 10})
		retry := point(byte(150 + i))
		g := Graph{retry.TxID: {confirmed, []Outpoint{cancel}}}
		expectTrace(t, s.Check(retry, confirmed, g, false), false, UnpaidCancel, 1)
	}
	if honestPnL <= 0 || unpaidPnL >= 0 || outstanding != 2000 || blocked != 6 {
		t.Fatalf("honest=%d unpaid=%d outstanding=%d blocked=%d", honestPnL, unpaidPnL, outstanding, blocked)
	}
	t.Logf("honest=%d unpaid=%d blocked=%d/10", honestPnL, unpaidPnL, blocked)
}

func raceCalls(t *testing.T, want int, rejection error, call func(byte) error) {
	t.Helper()
	const workers = 64
	start := make(chan struct{})
	results := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 1; i <= workers; i++ {
		wg.Add(1)
		go func(id byte) {
			defer wg.Done()
			<-start
			results <- call(id)
		}(byte(i))
	}
	close(start)
	wg.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		} else {
			checkErr(t, err, rejection)
		}
	}
	if success != want {
		t.Fatalf("accepted %d concurrent calls, want %d", success, want)
	}
}

func TestConcurrentAdmission(t *testing.T) {
	for round := 0; round < 10; round++ {
		b := newBook(t)
		raceCalls(t, 1, ErrLocked, func(i byte) error {
			n, e := notice(100)
			n.Maker[0] = i
			e.Terms = n.LockTerms
			d := n.Digest()
			n.Signature = d[:]
			b.Open(n.Bitcoin)
			return b.Register(n, e, 100)
		})
		l := ledger(t, policy(), verifyToken)
		raceCalls(t, 1, ErrCompletion, func(byte) error {
			_, err := l.Issue([32]byte{1}, 0, 1, 0)
			return err
		})
		tok := testToken(TokenClass{0, 0, 1}, 1)
		raceCalls(t, 1, ErrReplay, func(byte) error {
			if err := l.Prune(0); err != nil {
				return err
			}
			return l.Redeem(tok, 1, 0)
		})
		l = ledger(t, policy(), verifyToken)
		raceCalls(t, 2, ErrQuota, func(i byte) error {
			_, err := l.Issue([32]byte{i}, 0, 1, 0)
			return err
		})
		raceCalls(t, 2, ErrQuota, func(i byte) error {
			return l.Redeem(testToken(TokenClass{0, 0, 1}, i), 1, 0)
		})
	}
}

func TestTokenLedgerSnapshot(t *testing.T) {
	policy := TokenPolicy{
		Scheme: BlindRSA, EpochSeconds: 1000, WindowSeconds: 100, TTLSeconds: 200,
		IssuePerEpoch: 3, IssuePerWindow: 2, RedeemPerEpoch: 3, RedeemPerWindow: 1,
	}
	newLedger := func() *TokenLedger {
		l, err := NewTokenLedger(policy, func(BlindScheme, TokenClass, [32]byte, []byte) bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	token := func(serial byte) Token {
		return Token{Class: TokenClass{Epoch: 1, Window: 10, Tier: 1}, Serial: [32]byte{serial}, Signature: []byte{1}}
	}
	old := newLedger()
	for i := byte(1); i <= 2; i++ {
		if _, err := old.Issue([32]byte{i}, 1000, 1, 1010); err != nil {
			t.Fatal(err)
		}
	}
	if err := old.Redeem(token(1), 1, 1020); err != nil {
		t.Fatal(err)
	}
	state := old.Snapshot()
	l := newLedger()
	if err := l.Restore(state); err != nil {
		t.Fatal(err)
	}
	if got := l.Snapshot(); !reflect.DeepEqual(got, state) {
		t.Fatalf("restored %+v, want %+v", got, state)
	}
	if err := l.Redeem(token(2), 1, 1019); err != ErrClock {
		t.Errorf("clock: %v", err)
	}
	if _, err := l.Issue([32]byte{3}, 1000, 1, 1030); err != ErrQuota {
		t.Errorf("issue quota: %v", err)
	}
	if err := l.Redeem(token(2), 1, 1030); err != ErrQuota {
		t.Errorf("redeem quota: %v", err)
	}
	if _, err := l.Issue([32]byte{1}, 1000, 1, 1100); err != ErrCompletion {
		t.Errorf("credited twice: %v", err)
	}
	if err := l.Redeem(token(1), 1, 1100); err != ErrReplay {
		t.Errorf("replay: %v", err)
	}
	if err := l.Redeem(token(2), 1, 1100); err != nil {
		t.Errorf("fresh serial: %v", err)
	}
	for name, change := range map[string]func(*LedgerState){
		"time":       func(s *LedgerState) { s.Now = -1 },
		"completion": func(s *LedgerState) { s.Completed = append(s.Completed, s.Completed[0]) },
		"serial":     func(s *LedgerState) { s.Spent = append(s.Spent, s.Spent[0]) },
		"issued":     func(s *LedgerState) { s.EpochIssued = 1 },
		"redeemed":   func(s *LedgerState) { s.EpochRedeemed = 0 },
	} {
		bad := old.Snapshot()
		change(&bad)
		if err := l.Restore(bad); err != ErrLedger {
			t.Errorf("%s: %v", name, err)
		}
	}
}
