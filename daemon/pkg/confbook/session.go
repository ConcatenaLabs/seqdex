package confbook

import (
	"bytes"
	"fmt"
	"math/bits"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
)

const (
	CountersignTimeout           = 30 * time.Second
	ErrQuote           Rejection = "fee notional or receipt differs from quote"
	ErrInputs          Rejection = "invalid or undisclosed swap input"
	ErrBalance         Rejection = "asset balance mismatch or overflow"
	ErrOutputs         Rejection = "unexpected swap outputs"
	ErrBlinder         Rejection = "zero or repeated blinder"
	ErrUnsigned        Rejection = "expected unsigned PSETv2"
	ErrState           Rejection = "invalid swap transition"
	ErrTimeout         Rejection = "maker countersign deadline reached"
)

// ErrRecoveredNow tells the wallet to self-spend its inputs once.
var ErrRecoveredNow = fmt.Errorf("%w, self-spend taker inputs now", ErrTimeout)

type OutPoint struct {
	TxID [32]byte
	Vout uint32
}

type Input struct {
	Previous OutPoint
	Coin
}

type Output struct {
	Coin
	Script, Nonce []byte
}

func null(n []byte) bool { return len(n) == 1 && n[0] == 0 }

func burnScript(script []byte) bool { return len(script) == 1 && script[0] == 0x6a }

func IsDataFreeBurn(script, nonce []byte) bool {
	return burnScript(script) && null(nonce)
}

func spendable(script []byte) bool { return len(script) > 0 && script[0] != 0x6a }

// Payment describes an agreed output before blinding. Empty script denotes
// an explicit network fee. Taker also marks change requiring unblinding.
type Payment struct {
	Amount
	Script []byte
	Taker  bool
}

// Quote comes from the authenticated offer and the local genesis config.
// QuoteAsset can be on either side of the swap.
type Quote struct {
	Genesis               [32]byte
	FeeCredit, QuoteAsset AssetID
	Maker, Taker          Payment
}

// SwapInput describes a wallet-resolved prevout. Taker ownership is determined
// locally. Confidential taker inputs require openings. Maker openings are local
// to BlindLast and can be omitted from the taker's view of the prevouts.
type SwapInput struct {
	Input
	Taker   bool
	Opening *Opening
}

type SwapRequest struct {
	Inputs                               []SwapInput
	Outputs                              []Payment
	MakerReceive, TakerReceive, BurnVout uint32
	V                                    uint64
}

// SwapAccept contains decoded PSETv2 metadata. SignedInputs includes any
// input with partial signatures or final witnesses.
type SwapAccept struct {
	Version      uint32
	SignedInputs []uint32
	Inputs       []OutPoint
	Outputs      []Output
	Proof        []byte
}

type State uint8

const (
	Requested State = iota + 1
	Accepted
	TakerSigned
	Broadcast
	Recovered
)

// Session belongs to one swap event loop. It retains no input openings.
// Serialize events, including timers, and use the same clock for all of them.
type Session struct {
	state       State
	genesis     [32]byte
	maker, burn uint32
	inputs      []OutPoint
	taker       []uint32
	plans       []Payment
	inputSum    btcec.JacobianPoint
	generators  map[Point]bool
	accepted    SwapAccept
	signedAt    time.Time
}

func (s *Session) State() State { return s.state }

func matches(p, want Payment) bool {
	return p.Amount == want.Amount && bytes.Equal(p.Script, want.Script)
}

func (r SwapRequest) checkQuote(q Quote) error {
	valid := func(i uint32) bool { return uint64(i) < uint64(len(r.Outputs)) }
	if !valid(r.MakerReceive) || !valid(r.TakerReceive) || !valid(r.BurnVout) {
		return ErrOutputs
	}
	maker, taker, burn := r.Outputs[r.MakerReceive], r.Outputs[r.TakerReceive], r.Outputs[r.BurnVout]
	if maker.Taker || !taker.Taker || burn.Taker ||
		!matches(maker, q.Maker) || !matches(taker, q.Taker) ||
		!spendable(maker.Script) || !spendable(taker.Script) ||
		maker.Asset == taker.Asset || maker.Asset == q.FeeCredit || taker.Asset == q.FeeCredit ||
		r.V == 0 || burn.Asset != q.FeeCredit || burn.Value != r.V || !burnScript(burn.Script) {
		return ErrQuote
	}
	if !(maker.Asset == q.QuoteAsset && maker.Value == r.V || taker.Asset == q.QuoteAsset && taker.Value == r.V) {
		return ErrQuote
	}
	return nil
}

// NewSession authenticates the negotiated output plan against the quote,
// verifies prevout disclosures and accounts for each asset separately.
func NewSession(q Quote, r SwapRequest) (*Session, error) {
	if err := r.checkQuote(q); err != nil {
		return nil, err
	}
	s := &Session{state: Requested, genesis: q.Genesis, maker: r.MakerReceive, burn: r.BurnVout,
		generators: make(map[Point]bool)}
	balances := make(map[AssetID]uint64)
	seen := make(map[OutPoint]bool)
	for i, in := range r.Inputs {
		if in.Supervised {
			return nil, ErrSupervised
		}
		if seen[in.Previous] || in.Value == 0 || in.Taker && in.Asset == q.FeeCredit {
			return nil, ErrInputs
		}
		seen[in.Previous] = true
		if in.Opening != nil {
			if err := in.Coin.verify(*in.Opening); err != nil {
				return nil, err
			}
		} else if in.Taker && !in.explicit() || in.Asset == q.FeeCredit && in.explicit() {
			return nil, ErrOpening
		}
		value, err := in.Coin.valuePoint()
		if err != nil {
			return nil, err
		}
		btcec.AddNonConst(&s.inputSum, &value, &s.inputSum)
		g, err := in.Coin.generator()
		if err != nil {
			return nil, err
		}
		s.generators[g] = true
		s.inputs = append(s.inputs, in.Previous)
		if in.Taker {
			s.taker = append(s.taker, uint32(i))
		}
		sum, carry := bits.Add64(balances[in.Asset], in.Value, 0)
		if carry != 0 {
			return nil, ErrBalance
		}
		balances[in.Asset] = sum
	}
	if len(s.taker) == 0 {
		return nil, ErrInputs
	}
	for i, p := range r.Outputs {
		if p.Supervised {
			return nil, ErrSupervised
		}
		if len(p.Script) == 0 {
			if p.Taker || p.Asset == q.FeeCredit || p.Value == 0 {
				return nil, ErrOutputs
			}
		} else if !spendable(p.Script) {
			if !burnScript(p.Script) || uint32(i) != s.burn && p.Value != 0 {
				return nil, ErrOutputs
			}
		} else if p.Value == 0 || p.Taker && p.Asset == q.FeeCredit {
			return nil, ErrOutputs
		}
		// Even an empty output needs an input of its asset for a surjection proof.
		avail, ok := balances[p.Asset]
		if !ok || avail < p.Value {
			return nil, ErrBalance
		}
		balances[p.Asset] -= p.Value
		p.Script = append([]byte(nil), p.Script...)
		s.plans = append(s.plans, p)
	}
	for _, v := range balances {
		if v != 0 {
			return nil, ErrBalance
		}
	}
	return s, nil
}

func (s *Session) statement(c Coin) (BurnStatement, error) {
	h, err := Generator(c.Asset)
	return BurnStatement{Genesis: s.genesis, BurnVout: s.burn, V: c.Value, FeeCredit: c.Asset,
		H0: h, HTilde: c.AssetGenerator, CVal: c.ValueCommitment}, err
}

// Accept checks transaction structure and the full commitment sum. Save a
// private snapshot so later edits to the message cannot change what is signed.
func (s *Session) Accept(a SwapAccept) error {
	if s.state != Requested {
		return ErrState
	}
	if a.Version != 2 || len(a.SignedInputs) != 0 {
		return ErrUnsigned
	}
	if len(a.Inputs) != len(s.inputs) {
		return ErrInputs
	}
	for i, in := range a.Inputs {
		if s.inputs[i] != in {
			return ErrInputs
		}
	}
	if len(a.Outputs) != len(s.plans) {
		return ErrOutputs
	}
	if _, err := UnmarshalProof(a.Proof); err != nil {
		return err
	}
	sum := s.inputSum
	for i, out := range a.Outputs {
		p := s.plans[i]
		if p.Amount != out.Amount || !bytes.Equal(p.Script, out.Script) {
			return ErrOutputs
		}
		if len(out.Script) == 0 {
			if !out.explicit() || !null(out.Nonce) {
				return ErrOutputs
			}
		} else {
			if out.explicit() {
				return ErrPoint
			}
			if !spendable(out.Script) {
				if !IsDataFreeBurn(out.Script, out.Nonce) {
					return ErrOutputs
				}
			} else if !validNonce(out.Nonce) {
				return ErrOutputs
			}
		}
		value, err := out.Coin.valuePoint()
		if err != nil {
			return err
		}
		sum = subtract(sum, value)
	}
	if err := independent(a.Outputs[s.maker].Coin, a.Outputs[s.burn].Coin); err != nil {
		return err
	}
	// A surjection proof needs a generator other than those of the inputs.
	for _, out := range a.Outputs {
		if !out.explicit() && s.generators[out.AssetGenerator] {
			return ErrBlinder
		}
	}
	if !sum.Z.IsZero() {
		return ErrBalance
	}
	s.accepted = a.clone()
	s.state = Accepted
	return nil
}

func validNonce(n []byte) bool {
	if !btcec.IsCompressedPubKey(n) {
		return false
	}
	_, err := btcec.ParsePubKey(n)
	return err == nil
}

func (a SwapAccept) clone() SwapAccept {
	a.Inputs = append([]OutPoint(nil), a.Inputs...)
	a.Proof = append([]byte(nil), a.Proof...)
	a.Outputs = append([]Output(nil), a.Outputs...)
	for i, o := range a.Outputs {
		a.Outputs[i].Script = append([]byte(nil), o.Script...)
		a.Outputs[i].Nonce = append([]byte(nil), o.Nonce...)
	}
	return a
}

// TakerSign checks wallet unblindings against the accepted commitments and
// verifies the burn before calling sign with exactly the taker's input indices.
// The wallet signs the matching PSET and returns an error on any failure.
func (s *Session) TakerSign(now time.Time, openings map[uint32]Opening, sign func(SwapAccept, []uint32) error) error {
	if s.state != Accepted || sign == nil {
		return ErrState
	}
	a := s.accepted
	for i, p := range s.plans {
		if p.Taker {
			o, ok := openings[uint32(i)]
			if !ok || a.Outputs[i].Coin.verify(o) != nil {
				return ErrOpening
			}
		}
	}
	b, err := s.statement(a.Outputs[s.burn].Coin)
	if err != nil {
		return err
	}
	proof, err := UnmarshalProof(a.Proof)
	if err != nil {
		return err
	}
	if err = VerifyBurn(b, proof); err != nil {
		return err
	}
	if err = sign(a.clone(), append([]uint32(nil), s.taker...)); err != nil {
		return err
	}
	s.state, s.signedAt = TakerSigned, now
	return nil
}

// Recover tells the wallet to self-spend its inputs once. Confirmation of
// the competing spend is tracked by the wallet.
func (s *Session) Recover(now time.Time) bool {
	if s.state != TakerSigned || now.Sub(s.signedAt) < CountersignTimeout {
		return false
	}
	s.state = Recovered
	return true
}

// CountersignAndBroadcast records successful completion of both maker
// actions. If the countersign triggers recovery, it returns ErrRecoveredNow.
// Later attempts return plain ErrTimeout.
func (s *Session) CountersignAndBroadcast(now time.Time) error {
	if s.Recover(now) {
		return ErrRecoveredNow
	}
	if s.state == Recovered {
		return ErrTimeout
	}
	if s.state != TakerSigned || now.Before(s.signedAt) {
		return ErrState
	}
	s.state = Broadcast
	return nil
}
