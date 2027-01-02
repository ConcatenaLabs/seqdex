package confbook

import (
	"crypto/rand"
	"encoding/binary"

	"github.com/btcsuite/btcd/btcec/v2"
)

// Amount contains the unblinded amount and the wallet's asset policy.
type Amount struct {
	Asset      AssetID
	Value      uint64
	Supervised bool
}

// Coin is decoded wallet metadata. Explicit fields have zero point slots.
// Confidential fields must be converted to compressed SEC1 by the decoder.
type Coin struct {
	Amount
	AssetGenerator, ValueCommitment Point
}

func (c Coin) explicit() bool {
	return c.AssetGenerator == (Point{}) && c.ValueCommitment == (Point{})
}

func (c Coin) confidential() bool {
	_, a := parse(c.AssetGenerator)
	_, v := parse(c.ValueCommitment)
	return a == nil && v == nil
}

// Opening is private wallet material. Never put burn openings in SwapAccept.
type Opening struct {
	S, R [32]byte
}

// Commit recomputes both commitments from a disclosed opening.
func Commit(a Amount, o Opening) (Coin, error) {
	var s, r btcec.ModNScalar
	defer s.Zero()
	defer r.Zero()
	if s.SetBytes(&o.S) != 0 || r.SetBytes(&o.R) != 0 {
		return Coin{}, ErrScalar
	}
	g, err := Generator(a.Asset)
	if err != nil {
		return Coin{}, err
	}
	h, _ := parse(g)
	sg, rg := base(&s), base(&r)
	btcec.AddNonConst(&h, &sg, &h)
	c := scale(h, a.Value)
	btcec.AddNonConst(&c, &rg, &c)
	if h.Z.IsZero() || c.Z.IsZero() {
		return Coin{}, ErrPoint
	}
	return Coin{a, compress(h), compress(c)}, nil
}

func (c Coin) verify(o Opening) error {
	expected, err := Commit(c.Amount, o)
	if err != nil || c != expected {
		return ErrOpening
	}
	return nil
}

// generator returns the asset generator of a wallet-resolved coin, which is
// H_0 for a fully explicit coin.
func (c Coin) generator() (Point, error) {
	if c.explicit() {
		return Generator(c.Asset)
	}
	if _, err := parse(c.AssetGenerator); err != nil {
		return Point{}, err
	}
	return c.AssetGenerator, nil
}

// valuePoint returns the value commitment of a wallet-resolved coin,
// including the implicit v*H_0 for a fully explicit coin.
func (c Coin) valuePoint() (btcec.JacobianPoint, error) {
	if !c.explicit() {
		if _, err := parse(c.AssetGenerator); err != nil {
			return btcec.JacobianPoint{}, err
		}
		return parse(c.ValueCommitment)
	}
	g, err := Generator(c.Asset)
	if err != nil {
		return btcec.JacobianPoint{}, err
	}
	h, _ := parse(g)
	return scale(h, c.Value), nil
}

// contribution is v*s+r modulo the group order.
func (o Opening) contribution(v uint64) btcec.ModNScalar {
	var s, r, k btcec.ModNScalar
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	k.SetByteSlice(buf[:])
	s.SetBytes(&o.S)
	r.SetBytes(&o.R)
	s.Mul(&k).Add(&r)
	return s
}

// BlindLast fills a maker-private opening buffer. The taker receive output
// absorbs the residual value blinder, leaving both maker receive and burn
// independently sampled. Explicit fee outputs contribute zero. Only send
// commitments and proofs to the peer.
func BlindLast(q Quote, req SwapRequest, out []Opening) error {
	if _, err := NewSession(q, req); err != nil {
		return err
	}
	if len(out) != len(req.Outputs) {
		return ErrOutputs
	}
	var balance, k btcec.ModNScalar
	defer balance.Zero()
	defer k.Zero()
	for _, in := range req.Inputs {
		if in.Opening != nil {
			x := in.Opening.contribution(in.Value)
			balance.Add(&x)
		} else if !in.explicit() {
			// Only the maker needs the private openings of maker inputs.
			return ErrOpening
		}
	}
	for i, plan := range req.Outputs {
		out[i] = Opening{}
		if len(plan.Script) == 0 {
			continue
		}
		if err := sample(rand.Reader, &k); err != nil {
			return err
		}
		k.PutBytes(&out[i].S)
		if uint32(i) != req.TakerReceive {
			if err := sample(rand.Reader, &k); err != nil {
				return err
			}
			k.PutBytes(&out[i].R)
		}
		x := out[i].contribution(plan.Value)
		balance.Add(x.Negate())
	}
	balance.PutBytes(&out[req.TakerReceive].R)
	return nil
}

// Check the public residual points sG and rG, without asking the maker to
// reveal either opening. Randomness itself cannot be inferred from points.
func independent(receive, burn Coin) error {
	seen := make(map[Point]bool)
	for _, c := range []Coin{receive, burn} {
		h0, err := Generator(c.Asset)
		if err != nil {
			return err
		}
		targets, err := residuals(h0, c.AssetGenerator, c.ValueCommitment, c.Value)
		if err != nil {
			return err
		}
		for _, p := range targets {
			key := compress(p)
			if key == (Point{}) || seen[key] {
				return ErrBlinder
			}
			seen[key] = true
		}
	}
	return nil
}
