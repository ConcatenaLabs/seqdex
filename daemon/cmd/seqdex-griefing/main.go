// Command seqdex-griefing quotes unpaid exposure, checks funding ancestry
// and simulates a burst of unpaid locks against a fixed inventory.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"reflect"
	"strconv"
	"strings"

	"github.com/aejkcs50/seqdex/daemon/pkg/griefing"
)

const usage = `usage: seqdex-griefing <command> [-in file]

Read one JSON object from stdin (-in -) or a file. Use unsigned decimal
strings for amounts, counts, basis points and Unix times. Heights and
vout are JSON numbers. Transaction IDs are 32 bytes of wire-order hex.

  quote-spread  {base, premium, inventory, unpaid, size}
    Optional curve object with aggregate_bps, per_swap_bps, surge_bps
    and reserve_bps overrides.
    Or supply -base -premium -inventory -unpaid -size in base 10.
  trace         {now, restrictions, candidate, height, graph, surge}
    Candidate and inputs are {txid, vout}. Restrictions are an array of
    {outpoint, height, cancel_time}. Graph maps txids to {height, inputs}.
  simulate-pnl  {honest_takers, griefers, inventory, base, premium,
                 cancel_cost, max_steps}
    Optional size defaults to inventory / 20. Set defenses to false for
    flat pricing with only physical inventory limits and no tracing.
    Allow one step per initial request and up to 1000000 steps total.
    Griefers lock first. Returning buyers each have a completion credit
    and replenish inventory immediately on payment. Canceled orders retry
    once with the remaining steps. Each fill earns the taker 12 less a
    fee of 1 and the spread. Each cancel costs the maker cancel_cost and
    the non-paying taker 2. Maker protection requires nonnegative net P&L.

Exit status: 0 success, 1 refused or maker loss, 2 bad usage or input.
`

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	accepted, err := execute(args, stdin, stdout)
	switch {
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(stderr, usage)
		return 0
	case err != nil:
		fmt.Fprintf(stderr, "seqdex-griefing: %v\n", err)
		return 2
	case !accepted:
		return 1
	default:
		return 0
	}
}

func execute(args []string, stdin io.Reader, stdout io.Writer) (bool, error) {
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("in", "-", "")
	var input interface{}
	var evaluate func() (interface{}, bool, error)
	switch args[0] {
	case "quote-spread":
		q := new(quoteInput)
		q.flags(fs)
		input, evaluate = q, q.quote
	case "trace":
		t := new(traceInput)
		input, evaluate = t, t.check
	case "simulate-pnl":
		s := &scenario{Defenses: true}
		input, evaluate = s, s.simulate
	case "help", "-h", "-help", "--help":
		return false, flag.ErrHelp
	default:
		return false, fmt.Errorf("unknown command %q", args[0])
	}
	if err := fs.Parse(args[1:]); err != nil {
		return false, err
	}
	if fs.NArg() != 0 {
		return false, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	var file bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "in" {
			file = true
		}
	})
	switch {
	case fs.NFlag() == 0 || fs.NFlag() == 1 && file:
		if err := read(*path, stdin, input); err != nil {
			return false, err
		}
	case file:
		return false, errors.New("-in cannot be combined with parameter flags")
	case fs.NFlag() != 5:
		return false, errors.New("all five quote flags are required")
	}
	result, accepted, err := evaluate()
	if err != nil {
		return false, err
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return accepted, enc.Encode(result)
}

func read(path string, stdin io.Reader, dst interface{}) error {
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		stdin = f
	}
	data, err := io.ReadAll(stdin)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return checkShape(dec, reflect.TypeOf(dst).Elem())
}

// Unmarshal checks types and consumes the entire document. Walk its tokens
// to enforce case, uniqueness and presence, including inside graph entries.
func checkShape(dec *json.Decoder, typ reflect.Type) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	switch token {
	case nil:
		return errors.New("null is not allowed")
	case json.Delim('['):
		for i := 0; dec.More(); i++ {
			if err := checkShape(dec, typ.Elem()); err != nil {
				return fmt.Errorf("[%d]: %w", i, err)
			}
		}
	case json.Delim('{'):
		fields := make(map[string]reflect.Type)
		var required []string
		if typ.Kind() == reflect.Struct {
			for i := 0; i < typ.NumField(); i++ {
				f := typ.Field(i)
				tag := strings.Split(f.Tag.Get("json"), ",")
				fields[tag[0]] = f.Type
				if len(tag) == 1 {
					required = append(required, tag[0])
				}
			}
		}
		seen := make(map[string]bool)
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			name := key.(string)
			if seen[name] {
				return fmt.Errorf("duplicate field %q", name)
			}
			seen[name] = true
			field := fields[name]
			if typ.Kind() == reflect.Map {
				field = typ.Elem()
			} else if field == nil {
				return fmt.Errorf("unknown field %q", name)
			}
			if err := checkShape(dec, field); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		for _, name := range required {
			if !seen[name] {
				return fmt.Errorf("missing field %q", name)
			}
		}
	default:
		return nil
	}
	_, err = dec.Token()
	return err
}

type amount uint64

func (a *amount) UnmarshalText(data []byte) error {
	if len(data) > 1 && data[0] == '0' {
		return errors.New("unexpected leading zero")
	}
	n, err := strconv.ParseUint(string(data), 10, 64)
	*a = amount(n)
	return err
}

type timestamp int64

func (t *timestamp) UnmarshalText(data []byte) error {
	var a amount
	if err := a.UnmarshalText(data); err != nil {
		return err
	}
	if a > 1<<63-1 {
		return errors.New("time out of range")
	}
	*t = timestamp(a)
	return nil
}

type quoteInput struct {
	Base      amount `json:"base"`
	Premium   amount `json:"premium"`
	Inventory amount `json:"inventory"`
	Unpaid    amount `json:"unpaid"`
	Size      amount `json:"size"`
	Curve     struct {
		Aggregate amount `json:"aggregate_bps,omitempty"`
		PerSwap   amount `json:"per_swap_bps,omitempty"`
		Surge     amount `json:"surge_bps,omitempty"`
		Reserve   amount `json:"reserve_bps,omitempty"`
	} `json:"curve,omitempty"`
}

func (q *quoteInput) flags(fs *flag.FlagSet) {
	c := griefing.DefaultCurve(0, 0)
	q.Curve.Aggregate, q.Curve.PerSwap = amount(c.AggregateBPS), amount(c.PerSwapBPS)
	q.Curve.Surge, q.Curve.Reserve = amount(c.SurgeBPS), amount(c.ReserveBPS)
	add := func(name string, dst *amount) {
		fs.Func(name, "", func(s string) error { return dst.UnmarshalText([]byte(s)) })
	}
	add("base", &q.Base)
	add("premium", &q.Premium)
	add("inventory", &q.Inventory)
	add("unpaid", &q.Unpaid)
	add("size", &q.Size)
}

func (q *quoteInput) quote() (interface{}, bool, error) {
	c := griefing.Curve{
		BaseBPS: uint64(q.Base), PremiumBPS: uint64(q.Premium),
		AggregateBPS: uint64(q.Curve.Aggregate), PerSwapBPS: uint64(q.Curve.PerSwap),
		SurgeBPS: uint64(q.Curve.Surge), ReserveBPS: uint64(q.Curve.Reserve),
	}
	price, err := c.Price(uint64(q.Inventory), uint64(q.Unpaid), uint64(q.Size))
	if errors.Is(err, griefing.ErrCapacity) {
		return map[string]interface{}{"accepted": false, "reason": err.Error()}, false, nil
	}
	return struct {
		SpreadBPS     uint64 `json:"spread_bps,string"`
		Surge         bool   `json:"surge"`
		TokenRequired bool   `json:"token_required"`
	}{price.SpreadBPS, price.Surge, price.TokenRequired}, true, err
}

type txid [32]byte

func (id *txid) UnmarshalText(data []byte) error {
	if len(data) != 64 {
		return errors.New("txid must contain 64 hex digits")
	}
	if _, err := hex.Decode(id[:], data); err != nil {
		return err
	}
	if *id == (txid{}) {
		return errors.New("zero txid")
	}
	return nil
}

type point struct {
	TxID txid   `json:"txid"`
	Vout uint32 `json:"vout"`
}

func (p point) outpoint() griefing.Outpoint {
	return griefing.Outpoint{TxID: p.TxID, Vout: p.Vout}
}

type traceInput struct {
	Now          timestamp `json:"now"`
	Restrictions []struct {
		Outpoint   point     `json:"outpoint"`
		Height     uint32    `json:"height"`
		CancelTime timestamp `json:"cancel_time"`
	} `json:"restrictions"`
	Candidate point  `json:"candidate"`
	Height    uint32 `json:"height"`
	Graph     map[string]struct {
		Height uint32  `json:"height"`
		Inputs []point `json:"inputs"`
	} `json:"graph"`
	Surge bool `json:"surge"`
}

func (t *traceInput) check() (interface{}, bool, error) {
	entries := make([]griefing.Restriction, len(t.Restrictions))
	for i, r := range t.Restrictions {
		entries[i] = griefing.Restriction{
			Outpoint: r.Outpoint.outpoint(), Height: r.Height, CancelTime: int64(r.CancelTime),
		}
	}
	set, err := griefing.NewTraceSet(entries, int64(t.Now))
	if err != nil {
		return nil, false, err
	}
	graph := make(griefing.Graph, len(t.Graph))
	for key, tx := range t.Graph {
		var id txid
		if err := id.UnmarshalText([]byte(key)); err != nil {
			return nil, false, fmt.Errorf("graph: %w", err)
		}
		if _, ok := graph[id]; ok {
			return nil, false, errors.New("duplicate graph txid")
		}
		if tx.Height == 0 || id == t.Candidate.TxID && tx.Height != t.Height {
			return nil, false, errors.New("invalid transaction height")
		}
		inputs := make([]griefing.Outpoint, len(tx.Inputs))
		for i, p := range tx.Inputs {
			if p.Vout == ^uint32(0) {
				return nil, false, errors.New("invalid input vout")
			}
			inputs[i] = p.outpoint()
		}
		graph[id] = griefing.Transaction{Height: tx.Height, Inputs: inputs}
	}
	if err := validateGraph(graph); err != nil {
		return nil, false, err
	}
	d := set.Check(t.Candidate.outpoint(), t.Height, graph, t.Surge)
	if d.Reason == griefing.InvalidGraph || d.Reason == griefing.Cycle {
		return nil, false, errors.New(string(d.Reason))
	}
	return struct {
		Accepted bool                 `json:"accepted"`
		Reason   griefing.TraceReason `json:"reason"`
		Visited  uint32               `json:"visited"`
	}{d.Accepted, d.Reason, uint32(d.Visited)}, d.Accepted, nil
}

// Validate even supplied branches that Check can skip at the cutoff.
// Missing parents are allowed at trace boundaries, as decided by Check.
func validateGraph(graph griefing.Graph) error {
	pending := make(map[[32]byte]int)
	var leaves [][32]byte
	for _, tx := range graph {
		for _, p := range tx.Inputs {
			if parent, ok := graph[p.TxID]; ok {
				if parent.Height > tx.Height {
					return errors.New("parent confirmed after child")
				}
				pending[p.TxID]++
			}
		}
	}
	for id := range graph {
		if pending[id] == 0 {
			leaves = append(leaves, id)
		}
	}
	for i := 0; i < len(leaves); i++ {
		for _, p := range graph[leaves[i]].Inputs {
			if _, ok := graph[p.TxID]; ok {
				pending[p.TxID]--
				if pending[p.TxID] == 0 {
					leaves = append(leaves, p.TxID)
				}
			}
		}
	}
	if len(leaves) != len(graph) {
		return errors.New(string(griefing.Cycle))
	}
	return nil
}

type scenario struct {
	Honest     amount  `json:"honest_takers"`
	Griefers   amount  `json:"griefers"`
	Inventory  amount  `json:"inventory"`
	Base       amount  `json:"base"`
	Premium    amount  `json:"premium"`
	CancelCost amount  `json:"cancel_cost"`
	MaxSteps   amount  `json:"max_steps"`
	Size       *amount `json:"size,omitempty"`
	Defenses   bool    `json:"defenses,omitempty"`
}

type pnl struct {
	Honest    string `json:"honest_pnl"`
	Griefer   string `json:"griefer_pnl"`
	Maker     string `json:"maker_pnl"`
	Fills     uint64 `json:"fills_completed,string"`
	Cancels   uint64 `json:"cancels,string"`
	Throttled uint64 `json:"cancels_throttled,string"`
	Protected bool   `json:"maker_protected"`
}

func (s *scenario) simulate() (interface{}, bool, error) {
	if s.MaxSteps == 0 || s.MaxSteps > 1000000 || s.Griefers > s.MaxSteps || s.Honest > s.MaxSteps-s.Griefers {
		return nil, false, errors.New("max_steps must cover the initial requests and be in [1, 1000000]")
	}
	inventory := uint64(s.Inventory)
	size := inventory / 20
	if s.Size != nil {
		size = uint64(*s.Size)
	}
	if size == 0 {
		return nil, false, errors.New("size must be positive")
	}
	curve := griefing.DefaultCurve(uint64(s.Base), uint64(s.Premium))
	if !s.Defenses {
		curve.PremiumBPS = 0
		curve.AggregateBPS, curve.PerSwapBPS = 10000, 10000
		curve.SurgeBPS, curve.ReserveBPS = 10000, 0
	}
	if _, err := curve.Price(inventory, 0, size); err != nil {
		return nil, false, err
	}

	// All requests have equal size. After the first refusal the remaining
	// non-paying requests see the same unpaid balance and have no tokens.
	var locked, admitted uint64
	for admitted < uint64(s.Griefers) {
		q, err := curve.Price(inventory, locked, size)
		if errors.Is(err, griefing.ErrCapacity) || q.TokenRequired {
			break
		}
		if err != nil {
			return nil, false, err
		}
		locked += size
		admitted++
	}

	// Each returning buyer has one prior completion credit. Paid fills
	// settle and replenish immediately, so every buyer sees the same quote.
	q, err := curve.Price(inventory, locked, size)
	fills := uint64(s.Honest)
	if errors.Is(err, griefing.ErrCapacity) {
		fills = 0
	} else if err != nil {
		return nil, false, err
	}
	retries := uint64(s.MaxSteps - s.Honest - s.Griefers)
	if retries > admitted {
		retries = admitted
	}
	blocked := uint64(s.Griefers) - admitted
	cancels := admitted
	if s.Defenses {
		denied, err := traceRetries(retries)
		if err != nil {
			return nil, false, err
		}
		blocked += denied
		cancels += retries - denied
	} else {
		cancels += retries
	}

	// Round each fill up to whole units before summing. The maker pays
	// the scenario's lock cost. Taker fees go to the network.
	fee := new(big.Int).Mul(new(big.Int).SetUint64(size), new(big.Int).SetUint64(q.SpreadBPS))
	fee.Add(fee, big.NewInt(9999)).Quo(fee, big.NewInt(10000))
	revenue := new(big.Int).Mul(fee, new(big.Int).SetUint64(fills))
	cost := new(big.Int).Mul(new(big.Int).SetUint64(cancels), new(big.Int).SetUint64(uint64(s.CancelCost)))
	maker := new(big.Int).Sub(revenue, cost)
	const benefit, fillFee, cancelFee = 12, 1, 2
	honest := new(big.Int).Sub(new(big.Int).SetUint64((benefit-fillFee)*fills), revenue)
	griefer := -cancelFee * int64(cancels)
	result := pnl{
		Honest: honest.String(), Griefer: strconv.FormatInt(griefer, 10), Maker: maker.String(),
		Fills: fills, Cancels: cancels, Throttled: blocked, Protected: maker.Sign() >= 0,
	}
	return result, result.Protected, nil
}

// Each retry spends a descendant of its own confirmed cancel output
// during cooldown. All first-wave locks have closed before this step.
func traceRetries(count uint64) (uint64, error) {
	entries := make([]griefing.Restriction, count)
	for i := range entries {
		var id [32]byte
		binary.LittleEndian.PutUint64(id[:], uint64(i+1))
		entries[i] = griefing.Restriction{Outpoint: griefing.Outpoint{TxID: id}, Height: 1, CancelTime: 1}
	}
	set, err := griefing.NewTraceSet(entries, 2)
	if err != nil {
		return 0, err
	}
	var denied uint64
	for _, r := range entries {
		child := r.Outpoint
		child.TxID[31] = 1
		graph := griefing.Graph{child.TxID: {Height: 2, Inputs: []griefing.Outpoint{r.Outpoint}}}
		d := set.Check(child, 2, graph, false)
		if d.Reason == griefing.UnpaidCancel {
			denied++
		} else if !d.Accepted {
			return 0, errors.New(string(d.Reason))
		}
	}
	return denied, nil
}
