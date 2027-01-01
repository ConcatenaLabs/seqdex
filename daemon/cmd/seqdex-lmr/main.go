// Command seqdex-lmr exposes the lmrv2 emission schedule, scorer and claim
// proofs. It performs no network access and holds no keys. Results are written
// to stdout as JSON, with 64-bit and wider integers as decimal strings.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/ioutil"
	"math/big"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/aejkcs50/seqdex/daemon/pkg/lmrv2"
)

const usage = `usage: seqdex-lmr <command> [flags]

commands:
  cap           emission limits for one epoch, from JSON or from all of
                -genesis -cliff -total -epoch -cum-released -remaining
  merkle        award tree for {epoch, awards}; -proof-index n adds a proof
  verify-proof  check {root, epoch, award, proof}
  score         replay {config, warmup, epochs} and score the last epoch

JSON is read from stdin, or from the file named by -in.
exit status: 0 success, 1 proof invalid, 2 bad usage, input or parameters
`

// errInvalid marks a completed check with a negative verdict.
var errInvalid = errors.New("verification failed")

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	commands := map[string]func([]string, io.Reader, io.Writer) error{
		"cap": runCap, "merkle": runMerkle, "verify-proof": runVerifyProof, "score": runScore,
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	command, ok := commands[args[0]]
	err := flag.ErrHelp
	if ok {
		err = command(args[1:], stdin, stdout)
	} else if args[0] != "-h" && args[0] != "-help" && args[0] != "--help" && args[0] != "help" {
		err = fmt.Errorf("unknown command %q", args[0])
	}
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(stderr, usage)
		return 0
	}
	fmt.Fprintf(stderr, "seqdex-lmr: %v\n", err)
	if errors.Is(err, errInvalid) {
		return 1
	}
	return 2
}

// Flags and input.

func newFlags(name string) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(ioutil.Discard)
	return fs, fs.String("in", "-", "input file, or - for stdin")
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return nil
}

func read(path string, stdin io.Reader, dst interface{}) error {
	var data []byte
	var err error
	if path == "-" {
		data, err = ioutil.ReadAll(stdin)
	} else {
		data, err = ioutil.ReadFile(path)
	}
	if err != nil {
		return err
	}
	if err := decode(data, dst); err != nil {
		return fmt.Errorf("input: %w", err)
	}
	return nil
}

// decode accepts exactly one JSON value. encoding/json alone would fold the
// case of names, keep the last of two duplicates and skip null or absent
// fields, so the shape is checked again against the destination type.
func decode(data []byte, dst interface{}) error {
	if err := json.Unmarshal(data, dst); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return checkShape(dec, reflect.TypeOf(dst).Elem())
}

// checkShape runs after Unmarshal, so brackets already agree with t. A field
// is required unless its tag says omitempty.
func checkShape(dec *json.Decoder, t reflect.Type) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	switch token {
	case nil:
		return errors.New("null is not allowed")
	case json.Delim('['):
		for i := 0; dec.More(); i++ {
			if err := checkShape(dec, t.Elem()); err != nil {
				return fmt.Errorf("[%d]: %w", i, err)
			}
		}
	case json.Delim('{'):
		fields, required := make(map[string]reflect.Type), []string(nil)
		for i := 0; i < t.NumField(); i++ {
			tag := strings.Split(t.Field(i).Tag.Get("json"), ",")
			fields[tag[0]] = t.Field(i).Type
			if len(tag) == 1 {
				required = append(required, tag[0])
			}
		}
		seen := make(map[string]bool)
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			name, _ := key.(string)
			field, ok := fields[name]
			if !ok {
				return fmt.Errorf("unknown field %q", name)
			}
			if seen[name] {
				return fmt.Errorf("duplicate field %q", name)
			}
			seen[name] = true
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

func write(w io.Writer, v interface{}) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// Scalars. Integers may be given as JSON integers or as decimal strings.

func decimal(data []byte) (string, error) {
	s := string(data)
	if len(data) > 0 && data[0] == '"' {
		if err := json.Unmarshal(data, &s); err != nil {
			return "", err
		}
	}
	return s, checkDecimal(s)
}

// checkDecimal refuses signs, leading zeros, fractions and exponents.
func checkDecimal(s string) error {
	if s == "" || len(s) > 1 && s[0] == '0' || strings.Trim(s, "0123456789") != "" {
		return fmt.Errorf("%q is not an unsigned decimal integer", s)
	}
	return nil
}

type amount uint64

func (a amount) String() string               { return strconv.FormatUint(uint64(a), 10) }
func (a amount) MarshalJSON() ([]byte, error) { return json.Marshal(a.String()) }

func (a *amount) UnmarshalJSON(data []byte) error {
	s, err := decimal(data)
	if err != nil {
		return err
	}
	n, err := strconv.ParseUint(s, 10, 64)
	*a = amount(n)
	return err
}

// wide holds a UQ192.64 integer, already scaled by 2^64.
type wide struct{ n *big.Int }

func (w wide) MarshalJSON() ([]byte, error) { return json.Marshal(w.n.String()) }

func (w *wide) UnmarshalJSON(data []byte) error {
	s, err := decimal(data)
	if err != nil {
		return err
	}
	w.n, _ = new(big.Int).SetString(s, 10)
	return nil
}

// hash is a 32-byte digest or x-only key in hex, in raw byte order.
type hash [32]byte

func (h hash) MarshalJSON() ([]byte, error) { return json.Marshal(hex.EncodeToString(h[:])) }

func (h *hash) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return err
	}
	if len(b) != len(h) {
		return fmt.Errorf("got %d bytes of hex, want %d", len(b), len(h))
	}
	copy(h[:], b)
	return nil
}

// cap

type capInput struct {
	Genesis     uint32 `json:"genesis"`
	Cliff       uint32 `json:"cliff"`
	Total       amount `json:"total"`
	Epoch       uint32 `json:"epoch"`
	CumReleased amount `json:"cum_released"`
	Remaining   amount `json:"remaining"`
}

type capOutput struct {
	Baseline   string `json:"baseline"`
	RateCap    string `json:"rate_cap"`
	Cap        string `json:"cap"`
	AwardLimit string `json:"award_limit"`
	ClaimStart string `json:"claim_start"`
	Stage2End  string `json:"stage2_end"`
	EMax       string `json:"e_max"`
}

func runCap(args []string, stdin io.Reader, stdout io.Writer) error {
	var p capInput
	fs, in := newFlags("cap")
	given := make(map[string]bool)
	number := func(name string, bits int, set func(uint64)) {
		fs.Func(name, "", func(s string) error {
			if err := checkDecimal(s); err != nil {
				return err
			}
			n, err := strconv.ParseUint(s, 10, bits)
			set(n)
			return err
		})
	}
	number("genesis", 32, func(n uint64) { p.Genesis = uint32(n) })
	number("cliff", 32, func(n uint64) { p.Cliff = uint32(n) })
	number("total", 64, func(n uint64) { p.Total = amount(n) })
	number("epoch", 32, func(n uint64) { p.Epoch = uint32(n) })
	number("cum-released", 64, func(n uint64) { p.CumReleased = amount(n) })
	number("remaining", 64, func(n uint64) { p.Remaining = amount(n) })
	if err := parse(fs, args); err != nil {
		return err
	}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	switch {
	case len(given) == 0 || len(given) == 1 && given["in"]:
		if err := read(*in, stdin, &p); err != nil {
			return err
		}
	case given["in"]:
		return errors.New("-in cannot be combined with parameter flags")
	case len(given) != 6:
		return errors.New("all six parameter flags are required")
	}

	// AwardLimit leaves the horizon and reserve conservation to its caller.
	start, end, ok := lmrv2.Heights(p.Genesis, p.Cliff, p.Epoch)
	if !ok {
		return fmt.Errorf("epoch %d outside [1, %d]", p.Epoch, lmrv2.EMax(p.Genesis, p.Cliff))
	}
	if p.Remaining > p.Total || p.Total-p.Remaining != p.CumReleased {
		return errors.New("cum_released + remaining must equal total")
	}
	total, cum := uint64(p.Total), uint64(p.CumReleased)
	return write(stdout, capOutput{
		Baseline:   amount(lmrv2.Baseline(total, p.Epoch)).String(),
		RateCap:    amount(lmrv2.RateCap(total, p.Epoch)).String(),
		Cap:        amount(lmrv2.Cap(total, p.Epoch, cum)).String(),
		AwardLimit: amount(lmrv2.AwardLimit(total, p.Epoch, cum, uint64(p.Remaining))).String(),
		ClaimStart: amount(start).String(),
		Stage2End:  amount(end).String(),
		EMax:       amount(lmrv2.EMax(p.Genesis, p.Cliff)).String(),
	})
}

// merkle and verify-proof

type award struct {
	Maker  hash   `json:"maker"`
	Amount amount `json:"amount"`
}

func (a award) lib() lmrv2.Award {
	return lmrv2.Award{Maker: lmrv2.PubKey(a.Maker), Amount: uint64(a.Amount)}
}

// proof lists exactly depth siblings, from the leaf up.
type proof struct {
	Depth    uint8  `json:"depth"`
	Index    amount `json:"index"`
	Siblings []hash `json:"siblings"`
}

type merkleInput struct {
	Epoch  uint32  `json:"epoch"`
	Awards []award `json:"awards"`
}

type leaf struct {
	Index amount `json:"index"`
	award
	Hash hash `json:"hash"`
}

type merkleOutput struct {
	Epoch    uint32 `json:"epoch"`
	Depth    uint8  `json:"depth"`
	Root     hash   `json:"root"`
	Leaves   []leaf `json:"leaves"`
	Award    *award `json:"award,omitempty"`
	Proof    *proof `json:"proof,omitempty"`
	Verified bool   `json:"verified,omitempty"`
}

func runMerkle(args []string, stdin io.Reader, stdout io.Writer) error {
	fs, in := newFlags("merkle")
	var index uint64
	prove := false
	fs.Func("proof-index", "", func(s string) error {
		if err := checkDecimal(s); err != nil {
			return err
		}
		n, err := strconv.ParseUint(s, 10, 64)
		index, prove = n, true
		return err
	})
	if err := parse(fs, args); err != nil {
		return err
	}
	var input merkleInput
	if err := read(*in, stdin, &input); err != nil {
		return err
	}
	// NewTree assigns contiguous indices in maker order.
	awards := input.Awards
	sort.Slice(awards, func(i, j int) bool { return bytes.Compare(awards[i].Maker[:], awards[j].Maker[:]) < 0 })
	list := make([]lmrv2.Award, len(awards))
	out := merkleOutput{Epoch: input.Epoch, Leaves: make([]leaf, len(awards))}
	for i, a := range awards {
		list[i] = a.lib()
		out.Leaves[i] = leaf{amount(i), a, hash(lmrv2.LeafHash(input.Epoch, list[i]))}
	}
	tree, err := lmrv2.NewTree(input.Epoch, list)
	if err != nil {
		return err
	}
	out.Depth, out.Root = tree.Depth(), hash(tree.Root())
	if prove {
		p, err := tree.Proof(index)
		if err != nil {
			return fmt.Errorf("proof index %d: %w", index, err)
		}
		if !p.Verify(tree.Root(), input.Epoch, list[index]) {
			return fmt.Errorf("proof index %d does not open the root", index)
		}
		out.Award, out.Verified = &awards[index], true
		out.Proof = &proof{Depth: p.Depth, Index: amount(p.Index)}
		for _, s := range p.Siblings[:p.Depth] {
			out.Proof.Siblings = append(out.Proof.Siblings, hash(s))
		}
	}
	return write(stdout, out)
}

type verifyInput struct {
	Root  hash   `json:"root"`
	Epoch uint32 `json:"epoch"`
	Award award  `json:"award"`
	Proof proof  `json:"proof"`
}

// The vault commits the depth and the claim names the index, so both are
// echoed for comparison by the caller.
type verifyOutput struct {
	Valid bool   `json:"valid"`
	Depth uint8  `json:"depth"`
	Index amount `json:"index"`
}

func runVerifyProof(args []string, stdin io.Reader, stdout io.Writer) error {
	fs, in := newFlags("verify-proof")
	if err := parse(fs, args); err != nil {
		return err
	}
	var input verifyInput
	if err := read(*in, stdin, &input); err != nil {
		return err
	}
	p := lmrv2.Proof{Depth: input.Proof.Depth, Index: uint64(input.Proof.Index)}
	if p.Depth < lmrv2.MinDepth || p.Depth > lmrv2.MaxDepth {
		return fmt.Errorf("proof depth %d outside [%d, %d]", p.Depth, lmrv2.MinDepth, lmrv2.MaxDepth)
	}
	if len(input.Proof.Siblings) != int(p.Depth) {
		return fmt.Errorf("got %d siblings, want %d", len(input.Proof.Siblings), p.Depth)
	}
	for i, s := range input.Proof.Siblings {
		p.Siblings[i] = lmrv2.Hash(s)
	}
	valid := p.Verify(lmrv2.Hash(input.Root), input.Epoch, input.Award.lib())
	if err := write(stdout, verifyOutput{valid, p.Depth, amount(p.Index)}); err != nil {
		return err
	}
	if !valid {
		return errInvalid
	}
	return nil
}

// score
//
// The input mirrors the lmrv2 types of the same names. Only fields that do not
// apply to every venue are optional, and they default to zero.

type market struct {
	Base         lmrv2.Asset `json:"base"`
	Quote        lmrv2.Asset `json:"quote"`
	Confidential bool        `json:"confidential,omitempty"`
}

func (m market) lib() lmrv2.Market { return lmrv2.Market(m) }

type venue lmrv2.Venue

var venues = map[string]lmrv2.Venue{
	"order": lmrv2.Order, "round_order": lmrv2.RoundOrder, "pool": lmrv2.Pool,
	"passive_credit": lmrv2.PassiveCredit, "interactive_credit": lmrv2.InteractiveCredit,
	"passive_drip": lmrv2.PassiveDrip, "interactive_drip": lmrv2.InteractiveDrip,
}

func (v *venue) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	known, ok := venues[s]
	if !ok {
		return fmt.Errorf("unknown venue %q", s)
	}
	*v = venue(known)
	return nil
}

type rate struct {
	Num amount `json:"num"`
	Den amount `json:"den"`
}

func (r rate) lib() lmrv2.Rate { return lmrv2.Rate{Num: uint64(r.Num), Den: uint64(r.Den)} }

type config struct {
	Genesis       uint32 `json:"genesis"`
	Cliff         uint32 `json:"cliff"`
	Total         amount `json:"total"`
	MinFeeBPS     amount `json:"min_fee_bps"`
	DripThreshold amount `json:"drip_threshold"`
	USDTDecimals  uint8  `json:"usdt_decimals"`
	USDCDecimals  uint8  `json:"usdc_decimals"`
	BTCSeed       wide   `json:"btc_seed_q64"`
	SEQSeed       wide   `json:"seq_seed_q64"`
	AlphaNum      amount `json:"alpha_num"`
	AlphaDen      amount `json:"alpha_den"`
}

func (c config) lib() lmrv2.Config {
	return lmrv2.Config{
		Genesis: c.Genesis, Cliff: c.Cliff, Total: uint64(c.Total),
		MinFeeBPS: uint64(c.MinFeeBPS), DripThreshold: uint64(c.DripThreshold),
		USDTDecimals: c.USDTDecimals, USDCDecimals: c.USDCDecimals,
		BTCSeed: c.BTCSeed.n, SEQSeed: c.SEQSeed.n,
		AlphaNum: uint64(c.AlphaNum), AlphaDen: uint64(c.AlphaDen),
	}
}

type fill struct {
	Market     market `json:"market"`
	Maker      hash   `json:"maker"`
	Venue      venue  `json:"venue"`
	BaseAtoms  amount `json:"base_atoms"`
	QuoteAtoms amount `json:"quote_atoms"`
	Bid        bool   `json:"bid"`
	FeeBPS     amount `json:"fee_bps,omitempty"`
	Drip       amount `json:"drip,omitempty"`
	Locked     amount `json:"locked,omitempty"`
	NonSelf    bool   `json:"non_self"`
	Created    uint32 `json:"created"`
	Reserved   uint32 `json:"reserved,omitempty"`
}

func (f fill) lib() lmrv2.Fill {
	return lmrv2.Fill{
		Market: f.Market.lib(), Maker: lmrv2.PubKey(f.Maker), Venue: lmrv2.Venue(f.Venue),
		BaseAtoms: uint64(f.BaseAtoms), QuoteAtoms: uint64(f.QuoteAtoms), Bid: f.Bid,
		FeeBPS: uint64(f.FeeBPS), Drip: uint64(f.Drip), Locked: uint64(f.Locked),
		NonSelf: f.NonSelf, Created: f.Created, Reserved: f.Reserved,
	}
}

type resting struct {
	Market       market      `json:"market"`
	Maker        hash        `json:"maker"`
	Venue        venue       `json:"venue"`
	Created      uint32      `json:"created"`
	Expiry       uint32      `json:"expiry,omitempty"`
	Balance      amount      `json:"balance"`
	MinLot       amount      `json:"min_lot"`
	FeeBPS       amount      `json:"fee_bps"`
	Bid          bool        `json:"bid"`
	Rate         rate        `json:"rate"`
	PoolQuote    amount      `json:"pool_quote,omitempty"`
	ReserveBase  amount      `json:"reserve_base,omitempty"`
	ReserveQuote amount      `json:"reserve_quote,omitempty"`
	PoolBid      rate        `json:"pool_bid,omitempty"`
	Credit       amount      `json:"credit,omitempty"`
	Bond         amount      `json:"bond,omitempty"`
	BondAsset    lmrv2.Asset `json:"bond_asset,omitempty"`
}

func (o resting) lib() lmrv2.Resting {
	return lmrv2.Resting{
		Market: o.Market.lib(), Maker: lmrv2.PubKey(o.Maker), Venue: lmrv2.Venue(o.Venue),
		Created: o.Created, Expiry: o.Expiry, Balance: uint64(o.Balance), MinLot: uint64(o.MinLot),
		FeeBPS: uint64(o.FeeBPS), Bid: o.Bid, Rate: o.Rate.lib(), PoolQuote: uint64(o.PoolQuote),
		ReserveBase: uint64(o.ReserveBase), ReserveQuote: uint64(o.ReserveQuote), PoolBid: o.PoolBid.lib(),
		Credit: uint64(o.Credit), Bond: uint64(o.Bond), BondAsset: o.BondAsset,
	}
}

type block struct {
	Height  uint32    `json:"height"`
	MTP     uint32    `json:"mtp"`
	Fills   []fill    `json:"fills,omitempty"`
	Resting []resting `json:"resting,omitempty"`
}

type bootstrap struct {
	Market market `json:"market"`
	Amount amount `json:"amount"`
}

type epochInput struct {
	Epoch       uint32      `json:"epoch"`
	CumReleased amount      `json:"cum_released"`
	Remaining   amount      `json:"remaining"`
	Bootstrap   []bootstrap `json:"bootstrap,omitempty"`
	Blocks      []block     `json:"blocks"`
}

// scoreInput carries the whole history because the scorer derives benchmarks
// and lagged budgets itself. Epochs must run from 1 without gaps.
type scoreInput struct {
	Config config       `json:"config"`
	Warmup []block      `json:"warmup"`
	Epochs []epochInput `json:"epochs"`
}

type benchmarks struct {
	Spot  map[lmrv2.Asset]wide `json:"spot"`
	Day   map[lmrv2.Asset]wide `json:"day"`
	Week  map[lmrv2.Asset]wide `json:"week"`
	Fee   map[lmrv2.Asset]wide `json:"fee"`
	Award wide                 `json:"award"`
}

// scoreOutput describes the last epoch. Ineligible counts the fills and
// resting entries of the whole input outside the scored markets, which earn
// nothing. A zero total needs no vault, and its root is that of an empty tree.
type scoreOutput struct {
	Epoch      uint32     `json:"epoch"`
	Limit      amount     `json:"limit"`
	Total      amount     `json:"total"`
	Awards     []award    `json:"awards"`
	Depth      uint8      `json:"depth"`
	Root       hash       `json:"root"`
	Benchmarks benchmarks `json:"benchmarks_q64"`
	Ineligible amount     `json:"ineligible"`
}

func runScore(args []string, stdin io.Reader, stdout io.Writer) error {
	fs, in := newFlags("score")
	if err := parse(fs, args); err != nil {
		return err
	}
	var input scoreInput
	if err := read(*in, stdin, &input); err != nil {
		return err
	}
	if len(input.Epochs) == 0 {
		return errors.New("no epoch to score")
	}
	var out scoreOutput
	convert := func(blocks []block) []lmrv2.Block {
		list := make([]lmrv2.Block, len(blocks))
		count := func(m lmrv2.Market) {
			if !m.Eligible() {
				out.Ineligible++
			}
		}
		for i, b := range blocks {
			list[i] = lmrv2.Block{Height: b.Height, MTP: b.MTP}
			for _, f := range b.Fills {
				count(f.Market.lib())
				list[i].Fills = append(list[i].Fills, f.lib())
			}
			for _, o := range b.Resting {
				count(o.Market.lib())
				list[i].Resting = append(list[i].Resting, o.lib())
			}
		}
		return list
	}
	scorer, err := lmrv2.NewScorer(input.Config.lib(), convert(input.Warmup))
	if err != nil {
		return err
	}
	var result lmrv2.Result
	for _, e := range input.Epochs {
		boot := make(map[lmrv2.Market]uint64, len(e.Bootstrap))
		for _, b := range e.Bootstrap {
			if _, ok := boot[b.Market.lib()]; ok {
				return fmt.Errorf("epoch %d: duplicate bootstrap market %s/%s", e.Epoch, b.Market.Base, b.Market.Quote)
			}
			boot[b.Market.lib()] = uint64(b.Amount)
		}
		result, err = scorer.ScoreEpoch(e.Epoch, uint64(e.CumReleased), uint64(e.Remaining), boot, convert(e.Blocks))
		if err != nil {
			return fmt.Errorf("epoch %d: %w", e.Epoch, err)
		}
	}
	tree, err := lmrv2.NewTree(result.Epoch, result.Awards)
	if err != nil {
		return err
	}
	out.Epoch, out.Limit, out.Total = result.Epoch, amount(result.Limit), amount(result.Total)
	out.Depth, out.Root = tree.Depth(), hash(tree.Root())
	out.Awards = make([]award, len(result.Awards))
	for i, a := range result.Awards {
		out.Awards[i] = award{hash(a.Maker), amount(a.Amount)}
	}
	prices := func(p lmrv2.Prices) map[lmrv2.Asset]wide {
		m := make(map[lmrv2.Asset]wide, len(p))
		for asset, n := range p {
			m[asset] = wide{n}
		}
		return m
	}
	b := result.Prices
	out.Benchmarks = benchmarks{prices(b.Spot), prices(b.Day), prices(b.Week), prices(b.Fee), wide{b.Award}}
	return write(stdout, out)
}
