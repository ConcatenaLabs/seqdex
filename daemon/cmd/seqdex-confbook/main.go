// Command seqdex-confbook exposes the confbook burn proofs and the policy
// checks for confidential swaps and locks. It performs no network access and
// never writes blinding factors. Results are written to stdout as JSON, with
// 64-bit integers as decimal strings.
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
	"os"
	"reflect"
	"strconv"
	"strings"

	"github.com/aejkcs50/seqdex/daemon/pkg/confbook"
)

const usage = `usage: seqdex-confbook <command> [-in file]

commands:
  burn-prove      prove {statement, secrets}; the output feeds burn-verify
  burn-verify     check {statement, proof}
  verify-swap     check {quote, request} before any blinding or signing
  verify-paylock  check confidential lock terms and their three ladders

JSON is read from stdin, or from the file named by -in. Hashes, txids and
asset ids are hex in raw byte order, the reverse of their usual display.
64-bit integers are decimal strings. An explicit coin omits asset_generator
and value_commitment.

Prevouts and ladder digests are taken as given: resolve and compute them
locally, never from a counterparty.

Input is limited to 16 MiB, and each list in it to 4096 entries. Diagnostics
never repeat arguments or input, which may hold blinding factors.

exit status: 0 success, 1 verification failed, 2 bad usage, input or parameters
`

const (
	maxInputBytes = 16 << 20
	// maxEntries exceeds the inputs or outputs that fit in a standard
	// transaction of 100,000 virtual bytes, at 41 bytes or more each.
	maxEntries = 4096
)

// errInvalid marks a completed check with a negative verdict.
var errInvalid = errors.New("verification failed")

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	commands := map[string]func([]string, io.Reader, io.Writer) error{
		"burn-prove": runBurnProve, "burn-verify": runBurnVerify,
		"verify-swap": runVerifySwap, "verify-paylock": runVerifyPayLock,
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
		err = errors.New("unknown command")
	}
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(stderr, usage)
		return 0
	}
	fmt.Fprintf(stderr, "seqdex-confbook: %v\n", err)
	if errors.Is(err, errInvalid) {
		return 1
	}
	return 2
}

// Input and output. Errors here never quote arguments, field names outside the
// schema or values, since any of them can be a misplaced blinding factor.

// load parses the flags shared by every command and decodes its input.
func load(name string, args []string, stdin io.Reader, dst interface{}) error {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(ioutil.Discard)
	path := fs.String("in", "-", "input file, or - for stdin")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return err
	} else if err != nil {
		return errors.New("invalid flags, only -in with a file is accepted")
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected argument")
	}
	data, err := read(*path, stdin)
	if err == nil {
		err = decode(data, dst)
	}
	if err != nil {
		return fmt.Errorf("input: %w", err)
	}
	return nil
}

// read returns the whole input and holds no more than maxInputBytes+1 of it.
func read(path string, stdin io.Reader) ([]byte, error) {
	in := stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, withoutPath(err)
		}
		defer f.Close()
		in = f
	}
	data, err := ioutil.ReadAll(io.LimitReader(in, maxInputBytes+1))
	if err != nil {
		return nil, withoutPath(err)
	}
	if len(data) > maxInputBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxInputBytes)
	}
	return data, nil
}

// withoutPath drops the file name, which is an argument, from a file error.
func withoutPath(err error) error {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return fmt.Errorf("cannot %s file: %w", pathErr.Op, pathErr.Err)
	}
	return err
}

// decode accepts exactly one JSON value. encoding/json alone would fold the
// case of names, keep the last of two duplicates and skip null or absent
// fields, so the shape is checked against the destination type as well. That
// comes first, so that short entries cannot expand into large structs.
func decode(data []byte, dst interface{}) error {
	var raw json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return withoutValue(err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := checkShape(dec, reflect.TypeOf(dst).Elem()); err != nil {
		return err
	}
	return withoutValue(json.Unmarshal(data, dst))
}

// withoutValue drops the input that encoding/json quotes in its errors. The
// field of a type error comes from the destination type, not from the input.
func withoutValue(err error) error {
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syntaxErr):
		return fmt.Errorf("invalid JSON at byte %d", syntaxErr.Offset)
	case errors.As(err, &typeErr):
		return fmt.Errorf("%s: cannot unmarshal into %v", typeErr.Field, typeErr.Type)
	}
	return err
}

// checkShape reads one value of valid JSON and allocates nothing of type t. A
// field is required unless its tag says omitempty.
func checkShape(dec *json.Decoder, t reflect.Type) error {
	if t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	token, err := dec.Token()
	if err != nil {
		return withoutValue(err)
	}
	got, want := "scalar", "scalar"
	switch token {
	case nil:
		return errors.New("null is not allowed")
	case json.Delim('['):
		got = "array"
	case json.Delim('{'):
		got = "object"
	}
	if t.Kind() == reflect.Struct {
		want = "object"
	} else if t.Kind() == reflect.Slice && t != reflect.TypeOf(script(nil)) {
		want = "array"
	}
	if got != want {
		return fmt.Errorf("got %s, want %s", got, want)
	}
	switch got {
	case "array":
		for i := 0; dec.More(); i++ {
			if i == maxEntries {
				return fmt.Errorf("more than %d entries", maxEntries)
			}
			if err := checkShape(dec, t.Elem()); err != nil {
				return fmt.Errorf("[%d]: %w", i, err)
			}
		}
	case "object":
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
				return withoutValue(err)
			}
			name, _ := key.(string)
			field, ok := fields[name]
			if !ok {
				return errors.New("unknown field")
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
	return withoutValue(err)
}

func write(w io.Writer, v interface{}) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

type rejection struct {
	Valid  bool   `json:"valid"`
	Reason string `json:"reason"`
}

// reject reports a negative verdict without echoing unverified input.
func reject(w io.Writer, reason error) error {
	if err := write(w, rejection{Reason: reason.Error()}); err != nil {
		return err
	}
	return fmt.Errorf("%w: %v", errInvalid, reason)
}

// Scalars.

// amount is a 64-bit integer, always a decimal string in JSON.
type amount uint64

func (a amount) MarshalJSON() ([]byte, error) {
	return json.Marshal(strconv.FormatUint(uint64(a), 10))
}

// UnmarshalJSON refuses signs, leading zeros, fractions and exponents.
func (a *amount) UnmarshalJSON(data []byte) error {
	var s string
	if len(data) == 0 || data[0] != '"' {
		return errors.New("64-bit integers must be decimal strings")
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	if s == "" || len(s) > 1 && s[0] == '0' || strings.Trim(s, "0123456789") != "" {
		return errors.New("not an unsigned decimal integer")
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return errors.New("decimal integer is out of range")
	}
	*a = amount(n)
	return nil
}

// Byte strings are hex in raw byte order. The fixed sizes are exact.
type (
	script    []byte
	hash      [32]byte
	point     [33]byte
	signature [64]byte
	proof     [confbook.ProofSize]byte
)

func toHex(b []byte) ([]byte, error) { return json.Marshal(hex.EncodeToString(b)) }

func fromHex(data []byte) ([]byte, error) {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	if len(s)%2 != 0 {
		return nil, errors.New("odd length hex string")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, errors.New("invalid byte in hex string")
	}
	return b, nil
}

func fill(dst, data []byte) error {
	b, err := fromHex(data)
	if err != nil {
		return err
	}
	if len(b) != len(dst) {
		return fmt.Errorf("got %d bytes of hex, want %d", len(b), len(dst))
	}
	copy(dst, b)
	return nil
}

func (s script) MarshalJSON() ([]byte, error)    { return toHex(s) }
func (h hash) MarshalJSON() ([]byte, error)      { return toHex(h[:]) }
func (p point) MarshalJSON() ([]byte, error)     { return toHex(p[:]) }
func (s signature) MarshalJSON() ([]byte, error) { return toHex(s[:]) }
func (p proof) MarshalJSON() ([]byte, error)     { return toHex(p[:]) }

func (s *script) UnmarshalJSON(data []byte) (err error) {
	*s, err = fromHex(data)
	return err
}
func (h *hash) UnmarshalJSON(data []byte) error      { return fill(h[:], data) }
func (p *point) UnmarshalJSON(data []byte) error     { return fill(p[:], data) }
func (s *signature) UnmarshalJSON(data []byte) error { return fill(s[:], data) }
func (p *proof) UnmarshalJSON(data []byte) error     { return fill(p[:], data) }

// burn-prove and burn-verify

type statement struct {
	Genesis   hash   `json:"genesis"`
	BurnVout  uint32 `json:"burn_vout"`
	V         amount `json:"v"`
	FeeCredit hash   `json:"fee_credit"`
	H0        point  `json:"h0"`
	HTilde    point  `json:"h_tilde"`
	CVal      point  `json:"c_val"`
}

func (s statement) lib() confbook.BurnStatement {
	return confbook.BurnStatement{
		Genesis: s.Genesis, BurnVout: s.BurnVout, V: uint64(s.V), FeeCredit: confbook.AssetID(s.FeeCredit),
		H0: confbook.Point(s.H0), HTilde: confbook.Point(s.HTilde), CVal: confbook.Point(s.CVal),
	}
}

// opening holds the asset and value blinding factors. It is input only.
type opening struct {
	S hash `json:"s"`
	R hash `json:"r"`
}

func (o *opening) lib() *confbook.Opening {
	if o == nil {
		return nil
	}
	return &confbook.Opening{S: o.S, R: o.R}
}

type proveInput struct {
	Statement statement `json:"statement"`
	Secrets   opening   `json:"secrets"`
}

// provenBurn is the output of burn-prove and the input of burn-verify.
type provenBurn struct {
	Statement statement `json:"statement"`
	Proof     proof     `json:"proof"`
}

func runBurnProve(args []string, stdin io.Reader, stdout io.Writer) error {
	var input proveInput
	if err := load("burn-prove", args, stdin, &input); err != nil {
		return err
	}
	p, err := confbook.ProveBurn(input.Statement.lib(), input.Secrets.S, input.Secrets.R)
	if err != nil {
		return err
	}
	raw, err := confbook.MarshalProof(p)
	if err != nil {
		return err
	}
	out := provenBurn{Statement: input.Statement}
	copy(out.Proof[:], raw)
	return write(stdout, out)
}

// burnOutput echoes the statement, which the caller must compare with the
// transaction and genesis it knows.
type burnOutput struct {
	Valid     bool      `json:"valid"`
	Statement statement `json:"statement"`
}

func runBurnVerify(args []string, stdin io.Reader, stdout io.Writer) error {
	var input provenBurn
	if err := load("burn-verify", args, stdin, &input); err != nil {
		return err
	}
	p, err := confbook.UnmarshalProof(input.Proof[:])
	if err == nil {
		err = confbook.VerifyBurn(input.Statement.lib(), p)
	}
	if err != nil {
		return reject(stdout, err)
	}
	return write(stdout, burnOutput{true, input.Statement})
}

// verify-swap

type coin struct {
	Asset           hash   `json:"asset"`
	Value           amount `json:"value"`
	Supervised      bool   `json:"supervised"`
	AssetGenerator  *point `json:"asset_generator,omitempty"`
	ValueCommitment *point `json:"value_commitment,omitempty"`
}

func (c coin) lib() confbook.Coin {
	out := confbook.Coin{Amount: confbook.Amount{
		Asset: confbook.AssetID(c.Asset), Value: uint64(c.Value), Supervised: c.Supervised,
	}}
	if c.AssetGenerator != nil {
		out.AssetGenerator = confbook.Point(*c.AssetGenerator)
	}
	if c.ValueCommitment != nil {
		out.ValueCommitment = confbook.Point(*c.ValueCommitment)
	}
	return out
}

// payment has an empty script for an explicit network fee.
type payment struct {
	Asset      hash   `json:"asset"`
	Value      amount `json:"value"`
	Supervised bool   `json:"supervised"`
	Script     script `json:"script"`
	Taker      bool   `json:"taker"`
}

func (p payment) lib() confbook.Payment {
	return confbook.Payment{
		Amount: confbook.Amount{Asset: confbook.AssetID(p.Asset), Value: uint64(p.Value), Supervised: p.Supervised},
		Script: p.Script, Taker: p.Taker,
	}
}

type quote struct {
	Genesis    hash    `json:"genesis"`
	FeeCredit  hash    `json:"fee_credit"`
	QuoteAsset hash    `json:"quote_asset"`
	Maker      payment `json:"maker"`
	Taker      payment `json:"taker"`
}

type swapInput struct {
	TxID    hash     `json:"txid"`
	Vout    uint32   `json:"vout"`
	Coin    coin     `json:"coin"`
	Taker   bool     `json:"taker"`
	Opening *opening `json:"opening,omitempty"`
}

type swapRequest struct {
	Inputs       []swapInput `json:"inputs"`
	Outputs      []payment   `json:"outputs"`
	MakerReceive uint32      `json:"maker_receive"`
	TakerReceive uint32      `json:"taker_receive"`
	BurnVout     uint32      `json:"burn_vout"`
	V            amount      `json:"v"`
}

type swapDocument struct {
	Quote   quote       `json:"quote"`
	Request swapRequest `json:"request"`
}

func (d swapDocument) lib() (confbook.Quote, confbook.SwapRequest) {
	q := confbook.Quote{
		Genesis: d.Quote.Genesis, FeeCredit: confbook.AssetID(d.Quote.FeeCredit),
		QuoteAsset: confbook.AssetID(d.Quote.QuoteAsset),
		Maker:      d.Quote.Maker.lib(), Taker: d.Quote.Taker.lib(),
	}
	r := confbook.SwapRequest{
		MakerReceive: d.Request.MakerReceive, TakerReceive: d.Request.TakerReceive,
		BurnVout: d.Request.BurnVout, V: uint64(d.Request.V),
	}
	for _, in := range d.Request.Inputs {
		r.Inputs = append(r.Inputs, confbook.SwapInput{
			Input: confbook.Input{Previous: confbook.OutPoint{TxID: in.TxID, Vout: in.Vout}, Coin: in.Coin.lib()},
			Taker: in.Taker, Opening: in.Opening.lib(),
		})
	}
	for _, out := range d.Request.Outputs {
		r.Outputs = append(r.Outputs, out.lib())
	}
	return q, r
}

type receipt struct {
	Vout  uint32 `json:"vout"`
	Asset hash   `json:"asset"`
	Value amount `json:"value"`
}

// swapOutput summarizes an accepted plan. The values of unopened inputs are
// the caller's claims, since no opening ties them to their commitments.
type swapOutput struct {
	Valid          bool      `json:"valid"`
	Genesis        hash      `json:"genesis"`
	MakerReceive   receipt   `json:"maker_receive"`
	TakerReceive   receipt   `json:"taker_receive"`
	Burn           receipt   `json:"burn"`
	NetworkFees    []receipt `json:"network_fees"`
	TakerInputs    []uint32  `json:"taker_inputs"`
	UnopenedInputs []uint32  `json:"unopened_inputs"`
}

func runVerifySwap(args []string, stdin io.Reader, stdout io.Writer) error {
	var input swapDocument
	if err := load("verify-swap", args, stdin, &input); err != nil {
		return err
	}
	if _, err := confbook.NewSession(input.lib()); err != nil {
		return reject(stdout, err)
	}
	r := input.Request
	at := func(i uint32) receipt { return receipt{i, r.Outputs[i].Asset, r.Outputs[i].Value} }
	out := swapOutput{
		Valid: true, Genesis: input.Quote.Genesis,
		MakerReceive: at(r.MakerReceive), TakerReceive: at(r.TakerReceive), Burn: at(r.BurnVout),
		NetworkFees: []receipt{}, TakerInputs: []uint32{}, UnopenedInputs: []uint32{},
	}
	for i, p := range r.Outputs {
		if len(p.Script) == 0 {
			out.NetworkFees = append(out.NetworkFees, at(uint32(i)))
		}
	}
	for i, in := range r.Inputs {
		if in.Taker {
			out.TakerInputs = append(out.TakerInputs, uint32(i))
		}
		if c := in.Coin.lib(); in.Opening == nil && c.AssetGenerator != (confbook.Point{}) {
			out.UnopenedInputs = append(out.UnopenedInputs, uint32(i))
		}
	}
	return write(stdout, out)
}

// verify-paylock

type leaf confbook.Leaf

var leaves = map[string]confbook.Leaf{
	"claim": confbook.ClaimLeaf, "refund": confbook.RefundLeaf, "emergency_refund": confbook.EmergencyRefundLeaf,
}

func (l *leaf) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	known, ok := leaves[s]
	if !ok {
		return errors.New("unknown leaf")
	}
	*l = leaf(known)
	return nil
}

type txInput struct {
	TxID hash   `json:"txid"`
	Vout uint32 `json:"vout"`
	Coin coin   `json:"coin"`
}

// txOutput has the nonce 00 when the output carries none.
type txOutput struct {
	Coin   coin   `json:"coin"`
	Script script `json:"script"`
	Nonce  script `json:"nonce"`
}

type ladderEntry struct {
	Leaf           leaf       `json:"leaf"`
	Inputs         []txInput  `json:"inputs"`
	Outputs        []txOutput `json:"outputs"`
	VSize          amount     `json:"vsize"`
	Sighash        uint8      `json:"sighash"`
	Digest         hash       `json:"digest"`
	Signature      signature  `json:"signature"`
	ReceiptOpening opening    `json:"receipt_opening"`
	CarrierOpening opening    `json:"carrier_opening"`
}

func (e ladderEntry) lib() confbook.LadderEntry {
	out := confbook.LadderEntry{
		Leaf: confbook.Leaf(e.Leaf), VSize: uint64(e.VSize), Sighash: e.Sighash,
		Digest: e.Digest, Signature: e.Signature[:],
		ReceiptOpening: e.ReceiptOpening.lib(), CarrierOpening: e.CarrierOpening.lib(),
	}
	for _, in := range e.Inputs {
		out.Inputs = append(out.Inputs, confbook.Input{
			Previous: confbook.OutPoint{TxID: in.TxID, Vout: in.Vout}, Coin: in.Coin.lib(),
		})
	}
	for _, o := range e.Outputs {
		out.Outputs = append(out.Outputs, confbook.Output{Coin: o.Coin.lib(), Script: o.Script, Nonce: o.Nonce})
	}
	return out
}

type payLock struct {
	FeeMode         string        `json:"fee_mode"`
	LockTxID        hash          `json:"lock_txid"`
	Lock            coin          `json:"lock"`
	LockOpening     opening       `json:"lock_opening"`
	BtcFeeCredit    hash          `json:"btc_fee_credit"`
	PSat            amount        `json:"p_sat"`
	BuyerKey        hash          `json:"buyer_key"`
	SellerKey       hash          `json:"seller_key"`
	BuyerSPK        script        `json:"buyer_spk"`
	MakerRefundSPK  script        `json:"maker_refund_spk"`
	Claim           []ladderEntry `json:"claim"`
	Refund          []ladderEntry `json:"refund"`
	EmergencyRefund []ladderEntry `json:"emergency_refund"`
}

func (p payLock) lib() confbook.PayLockTerms {
	ladder := func(entries []ladderEntry) (out []confbook.LadderEntry) {
		for _, e := range entries {
			out = append(out, e.lib())
		}
		return out
	}
	return confbook.PayLockTerms{
		FeeMode: confbook.FeeMode(p.FeeMode), LockTxID: p.LockTxID,
		Lock: p.Lock.lib(), LockOpening: p.LockOpening.lib(),
		BtcFeeCredit: confbook.AssetID(p.BtcFeeCredit), PSat: uint64(p.PSat),
		BuyerKey: p.BuyerKey, SellerKey: p.SellerKey, BuyerSPK: p.BuyerSPK, MakerRefundSPK: p.MakerRefundSPK,
		Claim: ladder(p.Claim), Refund: ladder(p.Refund), EmergencyRefund: ladder(p.EmergencyRefund),
	}
}

// feeStep is the explicit network fee of one ladder entry.
type feeStep struct {
	FeeAsset hash   `json:"fee_asset"`
	Fee      amount `json:"fee"`
	Change   amount `json:"change"`
	VSize    amount `json:"vsize"`
}

type payLockOutput struct {
	Valid           bool      `json:"valid"`
	FeeMode         string    `json:"fee_mode"`
	LockTxID        hash      `json:"lock_txid"`
	LockAsset       hash      `json:"lock_asset"`
	LockValue       amount    `json:"lock_value"`
	BtcFeeCredit    hash      `json:"btc_fee_credit"`
	PSat            amount    `json:"p_sat"`
	Claim           []feeStep `json:"claim"`
	Refund          []feeStep `json:"refund"`
	EmergencyRefund []feeStep `json:"emergency_refund"`
}

func runVerifyPayLock(args []string, stdin io.Reader, stdout io.Writer) error {
	var p payLock
	if err := load("verify-paylock", args, stdin, &p); err != nil {
		return err
	}
	if err := confbook.VerifyPayLockTerms(p.lib()); err != nil {
		return reject(stdout, err)
	}
	// A verified entry is funded by input 2 and pays the fee in its last output.
	steps := func(entries []ladderEntry) (out []feeStep) {
		for _, e := range entries {
			fee := e.Outputs[len(e.Outputs)-1].Coin
			out = append(out, feeStep{fee.Asset, fee.Value, e.Inputs[2].Coin.Value - fee.Value, e.VSize})
		}
		return out
	}
	return write(stdout, payLockOutput{
		Valid: true, FeeMode: p.FeeMode, LockTxID: p.LockTxID, LockAsset: p.Lock.Asset, LockValue: p.Lock.Value,
		BtcFeeCredit: p.BtcFeeCredit, PSat: p.PSat,
		Claim: steps(p.Claim), Refund: steps(p.Refund), EmergencyRefund: steps(p.EmergencyRefund),
	})
}
