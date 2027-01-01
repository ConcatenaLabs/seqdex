// Package confbook implements confidential swap proof and transaction policy.
package confbook

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"

	"github.com/btcsuite/btcd/btcec/v2"
)

// Rejection identifies a failed policy check.
type Rejection string

func (r Rejection) Error() string { return string(r) }

const (
	ProofSize = 130
	assetTag  = "SeqDEX/ecdh-fc-asset"
	valueTag  = "SeqDEX/ecdh-fc-val"

	ErrPoint   Rejection = "invalid compressed point or asset generator"
	ErrScalar  Rejection = "scalar outside secp256k1 order"
	ErrProof   Rejection = "invalid burn proof"
	ErrOpening Rejection = "commitments do not match opening"
)

// Point holds compressed SEC1 bytes. Only a proof component for the
// identity can have a zero R, and then its response must also be zero.
type Point [33]byte

type SchnorrProof struct {
	R Point
	Z [32]byte
}

type BurnProof struct {
	Asset, Value SchnorrProof
}

// BurnStatement uses the canonical fee credit ID from genesis configuration.
// H0 is checked against that ID, which is not an extra transcript field.
type BurnStatement struct {
	Genesis          [32]byte
	BurnVout         uint32
	V                uint64
	FeeCredit        AssetID
	H0, HTilde, CVal Point
}

func parse(p Point) (btcec.JacobianPoint, error) {
	var j btcec.JacobianPoint
	key, err := btcec.ParsePubKey(p[:])
	if err != nil {
		return j, ErrPoint
	}
	key.AsJacobian(&j)
	return j, nil
}

// compress uses a private infinity sentinel for group arithmetic.
func compress(p btcec.JacobianPoint) (out Point) {
	if !p.Z.IsZero() {
		p.ToAffine()
		copy(out[:], btcec.NewPublicKey(&p.X, &p.Y).SerializeCompressed())
	}
	return out
}

// Normalize zero here. The underlying base multiplication can represent
// infinity with X=Y=0 and Z=1, while we use Z=0 throughout.
func base(k *btcec.ModNScalar) (p btcec.JacobianPoint) {
	if k.IsZero() {
		return p
	}
	btcec.ScalarBaseMultNonConst(k, &p)
	return p
}

func scale(p btcec.JacobianPoint, v uint64) (result btcec.JacobianPoint) {
	if v == 0 {
		return result
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	var k btcec.ModNScalar
	k.SetByteSlice(b[:])
	btcec.ScalarMultNonConst(&k, &p, &result)
	return result
}

func subtract(p, q btcec.JacobianPoint) btcec.JacobianPoint {
	if !q.Z.IsZero() {
		q.Y.Normalize().Negate(1).Normalize()
		btcec.AddNonConst(&p, &q, &p)
	}
	return p
}

func (b BurnStatement) targets() ([2]btcec.JacobianPoint, error) {
	expected, err := Generator(b.FeeCredit)
	if err != nil || b.H0 != expected {
		return [2]btcec.JacobianPoint{}, ErrPoint
	}
	return residuals(expected, b.HTilde, b.CVal, b.V)
}

// residuals computes sG and rG using a locally derived generator.
func residuals(generator, asset, value Point, v uint64) ([2]btcec.JacobianPoint, error) {
	var targets [2]btcec.JacobianPoint
	h0, _ := parse(generator)
	h, err := parse(asset)
	if err != nil {
		return targets, err
	}
	c, err := parse(value)
	if err != nil {
		return targets, err
	}
	targets[0] = subtract(h, h0)
	targets[1] = subtract(c, scale(h, v))
	return targets, nil
}

func (b BurnStatement) challenge(i int, p, r Point) btcec.ModNScalar {
	tag := assetTag
	if i == 1 {
		tag = valueTag
	}
	digest := sha256.Sum256([]byte(tag))
	h := sha256.New()
	h.Write(digest[:])
	h.Write(digest[:])
	h.Write(b.Genesis[:])
	var buf [8]byte
	binary.BigEndian.PutUint32(buf[:4], b.BurnVout)
	h.Write(buf[:4])
	if i == 1 {
		binary.BigEndian.PutUint64(buf[:], b.V)
		h.Write(buf[:])
	}
	h.Write(b.HTilde[:])
	h.Write(b.CVal[:])
	h.Write(p[:])
	h.Write(r[:])
	var e btcec.ModNScalar
	e.SetByteSlice(h.Sum(nil))
	return e
}

// decode checks the wire rules independent of the statement.
func (s SchnorrProof) decode() (r btcec.JacobianPoint, z btcec.ModNScalar, err error) {
	if s == (SchnorrProof{}) {
		return
	}
	if z.SetBytes(&s.Z) != 0 {
		return r, z, ErrScalar
	}
	r, err = parse(s.R)
	return
}

// MarshalProof returns the canonical asset and value proofs in that order.
func MarshalProof(p BurnProof) ([]byte, error) {
	out := make([]byte, 0, ProofSize)
	for _, s := range []SchnorrProof{p.Asset, p.Value} {
		if _, _, err := s.decode(); err != nil {
			return nil, err
		}
		out = append(out, s.R[:]...)
		out = append(out, s.Z[:]...)
	}
	return out, nil
}

// UnmarshalProof requires an exact length. VerifyBurn additionally checks
// whether each identity encoding is required by the statement.
func UnmarshalProof(raw []byte) (BurnProof, error) {
	if len(raw) != ProofSize {
		return BurnProof{}, ErrProof
	}
	var p BurnProof
	for _, s := range []*SchnorrProof{&p.Asset, &p.Value} {
		copy(s.R[:], raw[:33])
		copy(s.Z[:], raw[33:65])
		if _, _, err := s.decode(); err != nil {
			return BurnProof{}, err
		}
		raw = raw[65:]
	}
	return p, nil
}

// VerifyBurn checks both Schnorr equations against the authenticated context.
func VerifyBurn(b BurnStatement, proof BurnProof) error {
	targets, err := b.targets()
	if err != nil {
		return err
	}
	for i, s := range []SchnorrProof{proof.Asset, proof.Value} {
		p := targets[i]
		identity := p.Z.IsZero()
		if identity != (s == (SchnorrProof{})) {
			return ErrProof
		}
		if identity {
			continue
		}
		r, z, err := s.decode()
		if err != nil {
			return err
		}
		e := b.challenge(i, compress(p), s.R)
		var rhs btcec.JacobianPoint
		btcec.ScalarMultNonConst(&e, &p, &rhs)
		btcec.AddNonConst(&r, &rhs, &rhs)
		if compress(base(&z)) != compress(rhs) {
			return ErrProof
		}
	}
	return nil
}

// sample rejects out-of-range values instead of introducing reduction bias.
func sample(source io.Reader, k *btcec.ModNScalar) error {
	var buf [32]byte
	defer func() { buf = [32]byte{} }()
	for {
		if _, err := io.ReadFull(source, buf[:]); err != nil {
			return err
		}
		if k.SetBytes(&buf) == 0 && !k.IsZero() {
			return nil
		}
	}
}

// ProveBurn uses independent random nonces. The blinding factors s and r
// are big-endian and never included in the returned proof.
func ProveBurn(b BurnStatement, s, r [32]byte) (BurnProof, error) {
	return proveBurn(b, s, r, rand.Reader)
}

// ProveBurnDeterministic derives each nonce with RFC 6979. The tagged
// transcript with an all-zero R slot separates the two proof roles, even
// when both witnesses are identical. Extra data separates this use from
// other signing protocols.
func ProveBurnDeterministic(b BurnStatement, s, r [32]byte) (BurnProof, error) {
	return proveBurn(b, s, r, nil)
}

// The nonce source is injectable only inside this package for test vectors.
func proveBurn(b BurnStatement, s, r [32]byte, source io.Reader) (BurnProof, error) {
	targets, err := b.targets()
	if err != nil {
		return BurnProof{}, err
	}
	var proof BurnProof
	var x, k btcec.ModNScalar
	defer x.Zero()
	defer k.Zero()
	for i, part := range []*SchnorrProof{&proof.Asset, &proof.Value} {
		secret := &s
		if i == 1 {
			secret = &r
		}
		if x.SetBytes(secret) != 0 {
			return BurnProof{}, ErrScalar
		}
		p := compress(targets[i])
		if compress(base(&x)) != p {
			return BurnProof{}, ErrOpening
		}
		if x.IsZero() {
			continue
		}
		if source == nil {
			pre := b.challenge(i, p, Point{})
			msg := pre.Bytes()
			domain := sha256.Sum256([]byte("SeqDEX/ecdh-fc-nonce"))
			nonce := btcec.NonceRFC6979(secret[:], msg[:], domain[:], nil, 0)
			k.Set(nonce)
			nonce.Zero()
		} else if err := sample(source, &k); err != nil {
			return BurnProof{}, err
		}
		part.R = compress(base(&k))
		e := b.challenge(i, p, part.R)
		x.Mul(&e).Add(&k).PutBytes(&part.Z)
	}
	return proof, nil
}
