package main

import (
	"bytes"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chaincfg/chainhash"

	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
)

func verifySchnorr(pub, msg [32]byte, sig [64]byte) bool {
	key, err := schnorr.ParsePubKey(pub[:])
	if err != nil {
		return false
	}
	s, err := schnorr.ParseSignature(sig[:])
	return err == nil && s.Verify(msg[:], key)
}

// adaptorOps supplies the public btcec operations required by CrossSession.
type adaptorOps struct{}

func (adaptorOps) VerifySig(pub, msg [32]byte, sig [64]byte) bool {
	return verifySchnorr(pub, msg, sig)
}

func (adaptorOps) VerifyAdaptor(pub, msg [32]byte, point perprelay.AdaptorPoint, sig perprelay.AdaptorSig) bool {
	key, err := schnorr.ParsePubKey(pub[:])
	if err != nil {
		return false
	}
	r, err := btcec.ParsePubKey(sig[:33])
	if err != nil {
		return false
	}
	t, err := btcec.ParsePubKey(point[:])
	var s, challenge btcec.ModNScalar
	if err != nil || s.SetByteSlice(sig[33:]) {
		return false
	}
	// Check sG = +/- (R - T) + eP with the completed nonce's parity.
	h := chainhash.TaggedHash(chainhash.TagBIP0340Challenge, sig[1:33], pub[:], msg[:])
	challenge.SetByteSlice(h[:])
	var R, T, P, nonce, eP, sum, left btcec.JacobianPoint
	r.AsJacobian(&R)
	t.AsJacobian(&T)
	key.AsJacobian(&P)
	T.Y.Negate(1).Normalize()
	btcec.AddNonConst(&R, &T, &nonce)
	if nonce.Z.IsZero() {
		return false
	}
	nonce.ToAffine()
	if sig[0] == 3 {
		nonce.Y.Negate(1).Normalize()
	}
	btcec.ScalarMultNonConst(&challenge, &P, &eP)
	btcec.AddNonConst(&nonce, &eP, &sum)
	btcec.ScalarBaseMultNonConst(&s, &left)
	sum.ToAffine()
	left.ToAffine()
	return left.X.Equals(&sum.X) && left.Y.Equals(&sum.Y)
}

func (adaptorOps) Adapt(sig perprelay.AdaptorSig, secret [32]byte) (out [64]byte, err error) {
	var s, x btcec.ModNScalar
	if s.SetByteSlice(sig[33:]) || x.SetByteSlice(secret[:]) || x.IsZero() {
		return out, perprelay.ErrAdaptor
	}
	if sig[0] == 3 {
		x.Negate()
	}
	s.Add(&x)
	copy(out[:32], sig[1:33])
	s.PutBytesUnchecked(out[32:])
	return out, nil
}

func (adaptorOps) Extract(sig perprelay.AdaptorSig, completed [64]byte, point perprelay.AdaptorPoint) ([32]byte, error) {
	var x, s btcec.ModNScalar
	if !bytes.Equal(sig[1:33], completed[:32]) || x.SetByteSlice(sig[33:]) || s.SetByteSlice(completed[32:]) {
		return [32]byte{}, perprelay.ErrAdaptor
	}
	x.Negate().Add(&s)
	if sig[0] == 3 {
		x.Negate()
	}
	var got btcec.JacobianPoint
	btcec.ScalarBaseMultNonConst(&x, &got)
	got.ToAffine()
	if x.IsZero() || !bytes.Equal(btcec.NewPublicKey(&got.X, &got.Y).SerializeCompressed(), point[:]) {
		return [32]byte{}, perprelay.ErrAdaptor
	}
	return x.Bytes(), nil
}
