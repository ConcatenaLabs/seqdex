package confbook

import (
	"crypto/sha256"

	"github.com/btcsuite/btcd/btcec/v2"
)

// AssetID is in the byte order passed to secp256k1_generator_generate.
type AssetID [32]byte

// Generator derives H_0 for an Elements asset, in compressed SEC1 form.
// The two independent maps follow secp256k1-zkp's generator construction.
func Generator(asset AssetID) (Point, error) {
	var sum btcec.JacobianPoint
	for _, prefix := range []string{"1st generation: ", "2nd generation: "} {
		hash := sha256.Sum256(append([]byte(prefix), asset[:]...))
		var t btcec.FieldVal
		if t.SetBytes(&hash) != 0 {
			return Point{}, ErrPoint
		}
		p := mapToCurve(&t)
		btcec.AddNonConst(&sum, &p, &sum)
	}
	if sum.Z.IsZero() {
		return Point{}, ErrPoint
	}
	return compress(sum), nil
}

// Shallue-van de Woestijne map for the public asset tag. For c = sqrt(-3)
// and w = c*t/(8+t^2), try x, -1-x, then 1+1/w^2. The sign of t picks
// between the two square roots of x^3+7.
func mapToCurve(t *btcec.FieldVal) btcec.JacobianPoint {
	var c, d, w, x, x2, x3, n btcec.FieldVal
	n.SetInt(3).Negate(1).Normalize()
	c.SquareRootVal(&n)
	n.SetInt(2).Inverse()
	d.SetInt(1).Negate(1).Add(&c).Mul(&n)
	w.SquareVal(t).AddInt(8).Inverse().Mul(t).Mul(&c)
	x.Mul2(t, &w).Negate(1).Add(&d).Normalize()
	x2.Set(&x).AddInt(1).Negate(2).Normalize()
	x3.SquareVal(&w).Inverse().AddInt(1).Normalize()

	var p btcec.JacobianPoint
	for _, candidate := range []*btcec.FieldVal{&x, &x2, &x3} {
		n.SquareVal(candidate).Mul(candidate).AddInt(7).Normalize()
		if p.Y.SquareRootVal(&n) {
			p.X.Set(candidate)
			p.Y.Normalize()
			if t.IsOdd() {
				p.Y.Negate(1).Normalize()
			}
			p.Z.SetInt(1)
			break
		}
	}
	return p
}
