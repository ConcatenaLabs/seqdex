// Command seqdex-waterfall exposes the Bitcoin staker payout waterfall and the
// mint interval tree of btcfee and btcwaterfall. It performs no network access
// and holds no keys. Results are written to stdout as JSON, with 64-bit and
// wider integers as decimal strings. Scripts and hashes are hex in raw byte
// order, so a txid is not reversed as it is in block explorers.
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
	"strconv"
	"strings"

	"github.com/aejkcs50/seqdex/daemon/pkg/btcfee"
	"github.com/aejkcs50/seqdex/daemon/pkg/btcwaterfall"
)

const usage = `usage: seqdex-waterfall <command> [flags]

commands:
  allowance         credit allowance for -paid-sat n -b-min n
  build-batch       payouts for {height, b_min, paid_sat, prevout_spk,
                    weights, balances}
  verify-batch      replay {ledger, batch} and decide on the batch
  verify-nullifier  check one {old_root, next_slot, slot_idx, lo, hi, txid,
                    proof_slot, proof_next} insertion, and new_root if given

JSON is read from stdin, or from the file named by -in.
exit status: 0 success, 1 batch or proof invalid, 2 bad usage, input or
parameters
`

// errInvalid marks a completed check with a negative verdict.
var errInvalid = errors.New("verification failed")

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	commands := map[string]func([]string, io.Reader, io.Writer) error{
		"allowance": runAllowance, "build-batch": runBuildBatch,
		"verify-batch": runVerifyBatch, "verify-nullifier": runVerifyNullifier,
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
	fmt.Fprintf(stderr, "seqdex-waterfall: %v\n", err)
	if errors.Is(err, errInvalid) {
		return 1
	}
	return 2
}

// Flags and input.

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(ioutil.Discard)
	return fs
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

// readCommand handles the commands whose only flag is -in.
func readCommand(name string, args []string, stdin io.Reader, dst interface{}) error {
	fs := newFlags(name)
	in := fs.String("in", "-", "")
	if err := parse(fs, args); err != nil {
		return err
	}
	return read(*in, stdin, dst)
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

func (a amount) MarshalJSON() ([]byte, error) {
	return json.Marshal(strconv.FormatUint(uint64(a), 10))
}

func (a *amount) UnmarshalJSON(data []byte) error {
	s, err := decimal(data)
	if err != nil {
		return err
	}
	n, err := strconv.ParseUint(s, 10, 64)
	*a = amount(n)
	return err
}

// signedQ64 is a balance in units of 2^-64 satoshis, always a string in JSON.
type signedQ64 struct{ n *big.Int }

func (q signedQ64) MarshalJSON() ([]byte, error) { return json.Marshal(q.n.String()) }

func (q *signedQ64) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	if err := checkDecimal(strings.TrimPrefix(s, "-")); err != nil || s == "-0" {
		return fmt.Errorf("%q is not a decimal integer", s)
	}
	q.n, _ = new(big.Int).SetString(s, 10)
	return nil
}

func fromHex(data, dst []byte) error {
	var b hexBytes
	if err := b.UnmarshalJSON(data); err != nil {
		return err
	}
	if len(b) != len(dst) {
		return fmt.Errorf("got %d bytes of hex, want %d", len(b), len(dst))
	}
	copy(dst, b)
	return nil
}

// hexBytes is a script of any length. The packages decide which are valid.
type hexBytes []byte

func (b hexBytes) MarshalJSON() ([]byte, error) { return json.Marshal(hex.EncodeToString(b)) }

func (b *hexBytes) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	decoded, err := hex.DecodeString(s)
	*b = decoded
	return err
}

type hash [32]byte

func (h hash) MarshalJSON() ([]byte, error)     { return hexBytes(h[:]).MarshalJSON() }
func (h *hash) UnmarshalJSON(data []byte) error { return fromHex(data, h[:]) }

type script btcfee.Script22

func (s script) MarshalJSON() ([]byte, error)     { return hexBytes(s[:]).MarshalJSON() }
func (s *script) UnmarshalJSON(data []byte) error { return fromHex(data, s[:]) }

// allowance

type allowanceOutput struct {
	MaxBatchPaid amount `json:"max_batch_paid"`
	AllowanceSat amount `json:"allowance_sat"`
}

func runAllowance(args []string, _ io.Reader, stdout io.Writer) error {
	fs := newFlags("allowance")
	values := make(map[string]uint64)
	for name, bits := range map[string]int{"paid-sat": 64, "b-min": 16} {
		name, bits := name, bits
		fs.Func(name, "", func(s string) error {
			if err := checkDecimal(s); err != nil {
				return err
			}
			n, err := strconv.ParseUint(s, 10, bits)
			values[name] = n
			return err
		})
	}
	if err := parse(fs, args); err != nil {
		return err
	}
	if len(values) != 2 {
		return errors.New("-paid-sat and -b-min are required")
	}
	bMin := uint16(values["b-min"])
	limit, err := btcwaterfall.MaxBatchPayoutForFeeBPS(bMin)
	if err != nil {
		return err
	}
	allowance, err := btcwaterfall.AllowanceSat(values["paid-sat"], bMin)
	if err != nil {
		return err
	}
	return write(stdout, allowanceOutput{amount(limit), amount(allowance)})
}

// build-batch

type weight struct {
	SPK    script `json:"spk"`
	Weight amount `json:"weight"`
}

type balance struct {
	SPK     script    `json:"spk"`
	Balance signedQ64 `json:"balance_q64"`
}

// buildInput is the state after all confirmations at Height. Weights are
// already summed by script, and a script without a balance has none.
type buildInput struct {
	Height     uint32    `json:"height"`
	BMin       uint16    `json:"b_min"`
	PaidSat    amount    `json:"paid_sat"`
	PrevoutSPK hexBytes  `json:"prevout_spk"`
	Weights    []weight  `json:"weights"`
	Balances   []balance `json:"balances"`
}

type payout struct {
	SPK    script `json:"spk"`
	Amount amount `json:"amount"`
}

type buildOutput struct {
	ReferenceHeight  uint32   `json:"reference_height"`
	PaidSat          amount   `json:"paid_sat"`
	Outputs          []payout `json:"outputs"`
	RecipientSPKHash hash     `json:"recipient_spk_hash"`
	OpReturn         hexBytes `json:"op_return_hex"`
}

func runBuildBatch(args []string, stdin io.Reader, stdout io.Writer) error {
	var input buildInput
	if err := readCommand("build-batch", args, stdin, &input); err != nil {
		return err
	}
	ref := btcfee.Snapshot{Weights: make(map[btcfee.Script22]uint64), Balances: make(btcfee.Balances)}
	for _, w := range input.Weights {
		key := btcfee.Script22(w.SPK)
		if _, ok := ref.Weights[key]; ok {
			return fmt.Errorf("duplicate weight for %x", key)
		}
		ref.Weights[key] = uint64(w.Weight)
	}
	for _, b := range input.Balances {
		key := btcfee.Script22(b.SPK)
		if _, ok := ref.Balances[key]; ok {
			return fmt.Errorf("duplicate balance for %x", key)
		}
		ref.Balances[key] = b.Balance.n
	}
	tx, err := btcfee.BuildBatch(ref, uint64(input.PaidSat), input.BMin, input.PrevoutSPK)
	if err != nil {
		return err
	}
	recipient, err := btcfee.RecipientSPKHash(tx.PrevoutSPK)
	if err != nil {
		return err
	}
	out := buildOutput{
		ReferenceHeight: input.Height, PaidSat: input.PaidSat,
		RecipientSPKHash: recipient, OpReturn: tx.OpReturn,
	}
	for _, o := range tx.Outputs {
		out.Outputs = append(out.Outputs, payout{script(o.SPK), amount(o.Amount)})
	}
	return write(stdout, out)
}

// verify-batch

type stake struct {
	SPK    hexBytes `json:"spk"`
	Weight amount   `json:"weight"`
}

type stakesAt struct {
	Height uint32  `json:"height"`
	Active []stake `json:"active"`
}

type txOut struct {
	SPK  hexBytes `json:"spk"`
	Sats amount   `json:"sats"`
}

type batch struct {
	Height           uint32   `json:"height"`
	TxIndex          uint32   `json:"tx_index"`
	MerkleDepth      uint8    `json:"merkle_depth"`
	IsCoinbase       bool     `json:"is_coinbase"`
	StrippedLen      uint32   `json:"stripped_len"`
	PrevoutSPK       hexBytes `json:"prevout_spk"`
	RecipientSPKHash hash     `json:"recipient_spk_hash"`
	MPay             uint32   `json:"m_pay"`
	Vout             []txOut  `json:"vout"`
}

func (b batch) lib() btcwaterfall.Batch {
	tx := btcwaterfall.Batch{
		Height: b.Height, TxIndex: b.TxIndex, MerkleDepth: b.MerkleDepth,
		IsCoinbase: b.IsCoinbase, StrippedLen: b.StrippedLen, PrevoutSPK: b.PrevoutSPK,
		RecipientSPKHash: b.RecipientSPKHash, MPay: b.MPay,
	}
	for _, o := range b.Vout {
		tx.Vout = append(tx.Vout, btcwaterfall.TxOut{SPK: o.SPK, Sats: uint64(o.Sats)})
	}
	return tx
}

// ledger rebuilds balances and quotas from genesis by replaying the applied
// batches in order. Stakes lists the finalized positions at every height the
// checks consult. An empty list is valid, an absent height is an error.
type ledger struct {
	GenesisHeight uint32     `json:"genesis_height"`
	BMin          uint16     `json:"b_min"`
	Stakes        []stakesAt `json:"stakes"`
	Applied       []batch    `json:"applied"`
}

type verifyInput struct {
	Ledger ledger `json:"ledger"`
	Batch  batch  `json:"batch"`
}

type accepted struct {
	Accepted         bool   `json:"accepted"`
	Branch           string `json:"branch"`
	ReferenceHeight  uint32 `json:"reference_height"`
	RecipientSPKHash hash   `json:"recipient_spk_hash"`
	PaidSat          amount `json:"paid_sat"`
}

type rejected struct {
	Accepted bool   `json:"accepted"`
	Stage    string `json:"stage"`
	Reason   string `json:"reason"`
}

var errNoStakes = errors.New("no stakes given")

func (l ledger) replay() (*btcwaterfall.Ledger, error) {
	active := make(map[uint32][]btcwaterfall.Stake)
	for _, s := range l.Stakes {
		if _, ok := active[s.Height]; ok {
			return nil, fmt.Errorf("duplicate stakes for height %d", s.Height)
		}
		list := make([]btcwaterfall.Stake, len(s.Active))
		for i, p := range s.Active {
			list[i] = btcwaterfall.Stake{SPK: p.SPK, Weight: uint64(p.Weight)}
		}
		// Pool every height now. An overflow is bad input, not a verdict.
		if _, err := btcwaterfall.EligibleSet(list); err != nil {
			return nil, fmt.Errorf("stakes at height %d: %w", s.Height, err)
		}
		active[s.Height] = list
	}
	state, err := btcwaterfall.NewLedger(l.GenesisHeight, l.BMin, func(h uint32) ([]btcwaterfall.Stake, error) {
		list, ok := active[h]
		if !ok {
			return nil, fmt.Errorf("%w for height %d", errNoStakes, h)
		}
		return list, nil
	})
	if err != nil {
		return nil, err
	}
	for i, b := range l.Applied {
		if _, err := btcwaterfall.ApplyBatch(state, b.lib()); err != nil {
			return nil, fmt.Errorf("applied batch %d: %w", i, err)
		}
	}
	return state, nil
}

func runVerifyBatch(args []string, stdin io.Reader, stdout io.Writer) error {
	var input verifyInput
	if err := readCommand("verify-batch", args, stdin, &input); err != nil {
		return err
	}
	state, err := input.Ledger.replay()
	if err != nil {
		return fmt.Errorf("ledger: %w", err)
	}
	tx, stage := input.Batch.lib(), "binding"
	var d btcwaterfall.Decision
	if err = btcwaterfall.VerifyBatchBinding(tx); err == nil {
		stage = "admission"
		d, err = btcwaterfall.VerifyBatch(state, tx)
	}
	if errors.Is(err, errNoStakes) {
		return fmt.Errorf("ledger: %w", err)
	}
	if err != nil {
		if err := write(stdout, rejected{false, stage, err.Error()}); err != nil {
			return err
		}
		return fmt.Errorf("%w: %v", errInvalid, err)
	}
	return write(stdout, accepted{true, string(rune(d.Branch)), d.ReferenceHeight, d.RecipientHash, amount(d.PaidSat)})
}

// verify-nullifier

// nullifierInput proves that txid lies inside the open interval (lo, hi) of
// slot_idx, so it is absent under old_root, and that next_slot is empty once
// that interval is split. Proofs list siblings from the leaf up.
type nullifierInput struct {
	OldRoot   hash   `json:"old_root"`
	NextSlot  uint32 `json:"next_slot"`
	SlotIdx   uint32 `json:"slot_idx"`
	Lo        hash   `json:"lo"`
	Hi        hash   `json:"hi"`
	TxID      hash   `json:"txid"`
	ProofSlot []hash `json:"proof_slot"`
	ProofNext []hash `json:"proof_next"`
	NewRoot   *hash  `json:"new_root,omitempty"`
}

type nullifierOutput struct {
	Valid    bool   `json:"valid"`
	Reason   string `json:"reason,omitempty"`
	MidRoot  *hash  `json:"mid_root,omitempty"`
	NewRoot  *hash  `json:"new_root,omitempty"`
	NextSlot uint32 `json:"next_slot,omitempty"`
}

func treeProof(name string, siblings []hash) (p btcwaterfall.Proof, err error) {
	if len(siblings) != len(p) {
		return p, fmt.Errorf("%s: got %d siblings, want %d", name, len(siblings), len(p))
	}
	for i, s := range siblings {
		p[i] = s
	}
	return p, nil
}

func runVerifyNullifier(args []string, stdin io.Reader, stdout io.Writer) error {
	var input nullifierInput
	if err := readCommand("verify-nullifier", args, stdin, &input); err != nil {
		return err
	}
	slot, err := treeProof("proof_slot", input.ProofSlot)
	if err != nil {
		return err
	}
	next, err := treeProof("proof_next", input.ProofNext)
	if err != nil {
		return err
	}
	mid, root, n, err := btcwaterfall.VerifyAndComputeMintRoots(input.OldRoot, input.NextSlot, input.SlotIdx,
		input.Lo, input.Hi, input.TxID, slot, next)
	if err == nil && input.NewRoot != nil && *input.NewRoot != root {
		err = errors.New("new_root does not match the insertion")
	}
	if err != nil {
		if err := write(stdout, nullifierOutput{Reason: err.Error()}); err != nil {
			return err
		}
		return fmt.Errorf("%w: %v", errInvalid, err)
	}
	return write(stdout, nullifierOutput{Valid: true, MidRoot: (*hash)(&mid), NewRoot: (*hash)(&root), NextSlot: n})
}
