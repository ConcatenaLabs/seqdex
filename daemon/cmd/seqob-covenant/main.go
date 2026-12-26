// Command seqob-covenant exposes the production Go covenant builder
// (daemon/pkg/covenant) as a small JSON CLI so an external driver (the regtest
// functional test, a wallet, or a settler) can derive a resting covenant order's
// scriptPubKey and build the permissionless FILL spend WITHOUT re-implementing
// the tapscript. Everything it emits is the exact byte artifact
// pkg/covenant/leaf_test.go pins against the proven Python.
//
// Asset ids, programs and keys are INTERNAL byte order (32-byte hex), matching
// on-chain introspection (i.e. display-hex asset ids reversed).
//
// Subcommands:
//
//	derive  -a A -b B -num N -den D -minlot M -prog P -expiry E -makerx X [-legacy]
//	    (-internal, which fill and check take to read an existing order, must
//	    be the NUMS point here: a maker places only NUMS-keyed orders; -legacy
//	    derives the pre-issuance-guard tree for refunding existing orders)
//	    -> {fill_leaf, refund_leaf, fill_leaf_hash, refund_leaf_hash,
//	        merkle_root, merkle_branch, output_key, negflag, scriptpubkey,
//	        control_block, refund_control_block}
//
//	fill    (derive flags) -locked L -filled F -k K
//	    -> {input_index, credit_index, remainder_index, filled, remainder,
//	        required_b, partial, fill_leaf, control_block, order_spk}
//
//	filltx  < spec.json
//	    Lays out a transaction filling several orders, order k at input k
//	    (pkg/covenant BuildFillTx; the spec format is covenant.Spec, as
//	    pkg/covenant/testdata/fill_vectors.json carries it), runs every order's
//	    leaf over it, and prints {hex, txid, plans}. The orders' inputs carry
//	    their FILL witnesses; the other inputs are left unsigned.
//
//	check   (derive flags) -tx HEX -k K -locked L
//	    Judges a transaction as the order's FILL leaf at input k would
//	    (pkg/covenant CheckFillTx, checking input k carries no issuance as well
//	    as the output layout): {ok, filled, remainder, partial, required,
//	    credited, credit_index, remainder_index} or {ok:false, error}.
//
// The Simplicity order (pkg/covenant SimOrder, the template seqdex/order):
//
//	simderive  -a A -b B -num N -den D -minlot M -maker SPK -expiry E -refund X
//	    -> {template_hash, cmr, terms, program_leaf_hash, terms_leaf_hash,
//	        merkle_root, output_key, parity, scriptpubkey, control_block,
//	        address: {sequentia-testnet, elementsregtest}}
//
//	simwitness (simderive flags) -path fill|whole|refund [-sig HEX]
//	    The order input's witness stack, [witness, program, cmr, control
//	    block], from the template's pinned programs: no compiler. A refund
//	    takes the refund key's signature over the transaction's sig_all_hash.
//
//	simcheck   (simderive flags) -tx HEX -k K -locked L -partial
//	    Judges a transaction as the order's program at input k would, the
//	    order's coin holding L atoms of A explicitly (pkg/covenant
//	    SimOrder.CheckFill), in the same reply as check.
//
// The pool and the clearing round (templates seqdex/pool and
// seqdex/round-order): poolderive, roundderive, round, roundsign, poolfill,
// poolwithdraw and roundrefund, each reading a JSON spec on stdin; see
// pool_round.go.
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
)

func die(format string, a ...interface{}) {
	fmt.Fprintf(os.Stderr, "seqob-covenant: "+format+"\n", a...)
	os.Exit(1)
}

func inputIndex(k uint) uint32 {
	if uint64(k) > uint64(covenant.MaxInputIndex) {
		die("-k %d exceeds maximum covenant input index %d", k, covenant.MaxInputIndex)
	}
	return uint32(k)
}

func hex32(s, name string) [32]byte {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		die("%s must be 32-byte hex (got %q)", name, s)
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func orderFlags(fs *flag.FlagSet) func() covenant.Order {
	a := fs.String("a", "", "asset A (32-byte internal-order hex)")
	b := fs.String("b", "", "asset B (32-byte internal-order hex)")
	num := fs.Uint64("num", 0, "rate numerator, below 2^63")
	den := fs.Uint64("den", 0, "rate denominator, below 2^63")
	minlot := fs.Uint64("minlot", 0, "min_lot (atoms), below 2^63")
	prog := fs.String("prog", "", "maker credit witness program (32-byte hex, v1): a plain key, never an Arca leaf or board script")
	makerver := fs.Int("makerver", 1, "maker credit witness version")
	expiry := fs.Int64("expiry", 0, "REFUND absolute locktime: a height below 500000000, a median time (unix seconds) from it")
	makerx := fs.String("makerx", "", "maker x-only key for REFUND (32-byte hex)")
	internal := fs.String("internal", "", "taproot internal key (32-byte hex; default NUMS)")
	return func() covenant.Order {
		progB, err := hex.DecodeString(*prog)
		if err != nil || len(progB) != 32 {
			die("-prog must be 32-byte hex")
		}
		o := covenant.Order{
			AssetA:         hex32(*a, "-a"),
			AssetB:         hex32(*b, "-b"),
			RateNum:        *num,
			RateDen:        *den,
			MakerProg:      progB,
			MakerVer:       *makerver,
			MinLot:         *minlot,
			ExpiryLocktime: *expiry,
			MakerX:         hex32(*makerx, "-makerx"),
			InternalKey:    covenant.NUMS,
		}
		if *internal != "" {
			o.InternalKey = hex32(*internal, "-internal")
		}
		return o
	}
}

func emit(v interface{}) {
	b, err := json.Marshal(v)
	if err != nil {
		die("marshal: %v", err)
	}
	fmt.Println(string(b))
}

func simFlags(fs *flag.FlagSet) func() covenant.SimOrder {
	a := fs.String("a", "", "asset A, which the order sells (32-byte internal-order hex)")
	b := fs.String("b", "", "asset B, which a fill pays in (32-byte internal-order hex)")
	num := fs.Uint64("num", 0, "rate numerator")
	den := fs.Uint64("den", 0, "rate denominator")
	minlot := fs.Uint64("minlot", 0, "min_lot (atoms)")
	maker := fs.String("maker", "", "the maker's payout scriptPubKey (hex): a plain key's script, never an Arca leaf or board script")
	expiry := fs.Uint("expiry", 0, "refund lock time: a height below 500000000, a median time (unix seconds) from it")
	refund := fs.String("refund", "", "the refund key (32-byte x-only hex)")
	version := fs.Int("template-version", 2, "seqdex/order version: 2, which every new order uses, or 1 for an order resting under "+
		"version 1 (its fills take an annex no one signs)")
	return func() covenant.SimOrder {
		m, err := hex.DecodeString(*maker)
		if err != nil || len(m) == 0 {
			die("-maker must be a scriptPubKey in hex")
		}
		if *expiry > 0xffffffff {
			die("-expiry must fit 32 bits")
		}
		var tmpl *covenant.SimTemplate
		switch *version {
		case 2:
			tmpl = covenant.SimOrderV2
		case 1:
			tmpl = covenant.SimOrderV1
		default:
			die("-template-version must be 2 or 1")
		}
		o := covenant.SimOrder{
			AssetA: hex32(*a, "-a"), AssetB: hex32(*b, "-b"), RateNum: *num, RateDen: *den, MinLot: *minlot,
			MakerScript: m, Expiry: uint32(*expiry), RefundKey: hex32(*refund, "-refund"), Template: tmpl,
		}
		if err := o.Validate(); err != nil {
			die("terms: %v", err)
		}
		return o
	}
}

func hexes(stack [][]byte) []string {
	out := make([]string, len(stack))
	for i, b := range stack {
		out[i] = hex.EncodeToString(b)
	}
	return out
}

func main() {
	if len(os.Args) < 2 {
		die("usage: seqob-covenant <derive|fill|filltx|check|simderive|simwitness|simcheck|poolderive|roundderive|round|roundsign|poolfill|poolwithdraw|roundrefund> [flags]")
	}
	if poolRound(os.Args[1]) {
		return
	}
	switch os.Args[1] {
	case "simderive":
		fs := flag.NewFlagSet("simderive", flag.ExitOnError)
		get := simFlags(fs)
		fs.Parse(os.Args[2:])
		o := get()
		t, err := o.Derive()
		if err != nil {
			die("derive: %v", err)
		}
		tb, _ := t.Address("tb")
		ert, _ := t.Address("ert")
		emit(map[string]interface{}{
			"template_hash": o.Template.TemplateHash, "cmr": hex.EncodeToString(o.Template.CMR[:]), "template": o.Template.Name(),
			"terms": hex.EncodeToString(t.Terms), "program_leaf_hash": hex.EncodeToString(t.ProgramLeafHash[:]),
			"terms_leaf_hash": hex.EncodeToString(t.TermsLeafHash[:]), "merkle_root": hex.EncodeToString(t.MerkleRoot[:]),
			"output_key": hex.EncodeToString(t.OutputKey[:]), "parity": t.Parity,
			"scriptpubkey": hex.EncodeToString(t.ScriptPubKey), "control_block": hex.EncodeToString(t.ControlBlock),
			"address": map[string]string{"sequentia-testnet": tb, "elementsregtest": ert},
		})
	case "simwitness":
		fs := flag.NewFlagSet("simwitness", flag.ExitOnError)
		get := simFlags(fs)
		path := fs.String("path", "fill", "fill (partial), whole, or refund")
		sigHex := fs.String("sig", "", "refund: the refund key's BIP340 signature over sig_all_hash (64-byte hex)")
		fs.Parse(os.Args[2:])
		o := get()
		var stack [][]byte
		var err error
		switch *path {
		case "fill", "whole":
			stack, err = o.FillWitness(*path == "fill")
		case "refund":
			sb, e := hex.DecodeString(*sigHex)
			if e != nil || len(sb) != 64 {
				die("-sig must be a 64-byte signature in hex")
			}
			var sig [64]byte
			copy(sig[:], sb)
			stack, err = o.RefundWitness(sig)
		default:
			die("-path must be fill, whole or refund")
		}
		if err != nil {
			die("witness: %v", err)
		}
		emit(map[string]interface{}{"stack": hexes(stack)})
	case "simcheck":
		fs := flag.NewFlagSet("simcheck", flag.ExitOnError)
		get := simFlags(fs)
		txHex := fs.String("tx", "", "the transaction (hex)")
		locked := fs.Uint64("locked", 0, "atoms of A the order's coin holds, explicitly")
		k := fs.Uint("k", 0, "the order's input index")
		partial := fs.Bool("partial", false, "the spend's PATH is a partial fill")
		fs.Parse(os.Args[2:])
		o := get()
		raw, err := hex.DecodeString(*txHex)
		if err != nil {
			die("-tx: %v", err)
		}
		inIssuance, outs, err := covenant.ReadTx(raw)
		if err != nil {
			die("-tx: %v", err)
		}
		kIdx := inputIndex(*k)
		if uint64(kIdx) >= uint64(len(inIssuance)) {
			emit(map[string]interface{}{"ok": false, "error": fmt.Sprintf("no input %d in transaction (%d inputs)", kIdx, len(inIssuance))})
			return
		}
		t, err := o.Derive()
		if err != nil {
			die("derive: %v", err)
		}
		c, err := o.CheckFill(covenant.Explicit(o.AssetA, *locked, t.ScriptPubKey), outs, kIdx, *partial)
		if err != nil {
			emit(map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		emit(map[string]interface{}{"ok": true, "filled": c.Filled, "remainder": c.Remainder, "partial": c.Partial,
			"required": c.Required, "credited": c.Credited, "credit_index": c.CreditIndex, "remainder_index": c.RemainderIndex})
	case "derive":
		fs := flag.NewFlagSet("derive", flag.ExitOnError)
		get := orderFlags(fs)
		legacy := fs.Bool("legacy", false, "derive the pre-issuance-guard FILL leaf for refunding or recovering an existing order")
		fs.Parse(os.Args[2:])
		o := get()
		if o.InternalKey != covenant.NUMS {
			die("derive: -internal %x is not the NUMS point: it is a key path that takes the order back from under any taker; takers and the relay refuse such an order, so a maker places only NUMS-keyed ones", o.InternalKey)
		}
		var (
			t   *covenant.Taptree
			err error
		)
		if *legacy {
			t, err = o.DeriveLegacy()
		} else {
			t, err = o.Derive()
		}
		if err != nil {
			die("derive: %v", err)
		}
		emit(map[string]interface{}{
			"fill_leaf":            hex.EncodeToString(t.FillLeaf),
			"refund_leaf":          hex.EncodeToString(t.RefundLeaf),
			"fill_leaf_hash":       hex.EncodeToString(t.FillLeafHash[:]),
			"refund_leaf_hash":     hex.EncodeToString(t.RefundLeafHash[:]),
			"merkle_root":          hex.EncodeToString(t.MerkleRoot[:]),
			"merkle_branch":        hex.EncodeToString(t.FillMerkleBranch),
			"output_key":           hex.EncodeToString(t.OutputKey[:]),
			"negflag":              t.Negflag,
			"scriptpubkey":         hex.EncodeToString(t.ScriptPubKey),
			"control_block":        hex.EncodeToString(t.ControlBlock(o.InternalKey)),
			"refund_control_block": hex.EncodeToString(t.RefundControlBlock(o.InternalKey)),
		})
	case "fill":
		fs := flag.NewFlagSet("fill", flag.ExitOnError)
		get := orderFlags(fs)
		locked := fs.Uint64("locked", 0, "atoms of A currently locked in the covenant UTXO")
		filled := fs.Uint64("filled", 0, "atoms of A to take")
		k := fs.Uint("k", 0, "covenant input consensus index")
		fs.Parse(os.Args[2:])
		o := get()
		p, err := o.PlanFill(*locked, *filled, inputIndex(*k))
		if err != nil {
			die("plan: %v", err)
		}
		emit(map[string]interface{}{
			"input_index":     p.InputIndex,
			"credit_index":    p.CreditIndex,
			"remainder_index": p.RemainderIndex,
			"filled":          p.Filled,
			"remainder":       p.Remainder,
			"required_b":      p.RequiredB,
			"partial":         p.Partial,
			"fill_leaf":       hex.EncodeToString(p.FillLeaf),
			"control_block":   hex.EncodeToString(p.ControlBlock),
			"order_spk":       hex.EncodeToString(p.OrderSPK),
		})
	case "filltx":
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			die("read stdin: %v", err)
		}
		var spec covenant.Spec
		if err := json.Unmarshal(raw, &spec); err != nil {
			die("parse spec: %v", err)
		}
		f, err := spec.FillTx()
		if err != nil {
			die("spec: %v", err)
		}
		tx, plans, err := covenant.BuildFillTx(f)
		if err != nil {
			die("filltx: %v", err)
		}
		txHex, err := tx.ToHex()
		if err != nil {
			die("serialize: %v", err)
		}
		var ps []map[string]interface{}
		for _, p := range plans {
			ps = append(ps, map[string]interface{}{
				"input_index": p.InputIndex, "credit_index": p.CreditIndex, "remainder_index": p.RemainderIndex,
				"filled": p.Filled, "remainder": p.Remainder, "required_b": p.RequiredB, "partial": p.Partial,
			})
		}
		emit(map[string]interface{}{"hex": txHex, "txid": tx.TxHash().String(), "plans": ps})
	case "check":
		fs := flag.NewFlagSet("check", flag.ExitOnError)
		get := orderFlags(fs)
		txHex := fs.String("tx", "", "the transaction (hex)")
		locked := fs.Uint64("locked", 0, "atoms of A the order's output holds")
		k := fs.Uint("k", 0, "the order's input index")
		fs.Parse(os.Args[2:])
		o := get()
		raw, err := hex.DecodeString(*txHex)
		if err != nil {
			die("-tx: %v", err)
		}
		// Read with covenant.CheckFillTx (using ReadTx, not go-elements, which
		// cannot read a Sequentia issuance) so input k's no-issuance rule is
		// judged alongside the outputs.
		c, err := o.CheckFillTx(raw, inputIndex(*k), *locked)
		if err != nil {
			emit(map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		emit(map[string]interface{}{"ok": true, "filled": c.Filled, "remainder": c.Remainder, "partial": c.Partial,
			"required": c.Required, "credited": c.Credited, "credit_index": c.CreditIndex, "remainder_index": c.RemainderIndex})
	default:
		die("unknown subcommand %q (want derive|fill|filltx|check|simderive|simwitness|simcheck)", os.Args[1])
	}
}
