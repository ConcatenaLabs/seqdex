package confbook

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

func check(t *testing.T, got, want error) {
	t.Helper()
	if got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func reject(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("accepted invalid data")
	}
}

func scalar(x byte) [32]byte { return [32]byte{31: x} }

func point(x byte) Point {
	var k btcec.ModNScalar
	k.SetInt(uint32(x))
	return compress(base(&k))
}

func vector(t *testing.T, v uint64, s, r byte) BurnStatement {
	t.Helper()
	b := BurnStatement{FeeCredit: AssetID{31: 1}, V: v, BurnVout: 0x01020304}
	for i := range b.Genesis {
		b.Genesis[i] = byte(i)
	}
	var err error
	b.H0, err = Generator(b.FeeCredit)
	check(t, err, nil)
	h, _ := parse(b.H0)
	var k btcec.ModNScalar
	a := base(k.SetInt(uint32(s)))
	btcec.AddNonConst(&h, &a, &h)
	b.HTilde = compress(h)
	c := scale(h, v)
	d := base(k.SetInt(uint32(r)))
	btcec.AddNonConst(&c, &d, &c)
	b.CVal = compress(c)
	return b
}

func TestGenerator(t *testing.T) {
	// secp256k1-zkp generator vectors converted to compressed SEC1.
	for i, want := range []string{
		"02806cd8edd6c153e34aa9b9a08755c4be4718b1efb26cb93ffdd99e1b21f2af8e",
		"02d91b15ec47a811f4aa189561d13f5c4d4e81f10dc7dc551f4fea9b84610314c4",
		"0311c00de6f885035e76051430a3c38b2a5f86ab8cf66dae5804ea7307348b19bf",
		"03986b99eb3130e7f0e779f674b85cb51446a676bfb1dfb6034c4bb6397c406210",
	} {
		got, err := Generator(AssetID{31: byte(i + 1)})
		check(t, err, nil)
		if hex.EncodeToString(got[:]) != want {
			t.Fatalf("generator %d: %x", i+1, got)
		}
	}
}

func TestBurnVector(t *testing.T) {
	b := vector(t, 0x0102030405060708, 5, 7)
	// Independent affine-coordinate calculation with nonces 11 and 13.
	const want = "03774ae7f858a9411e5ef4246b70c65aac5649980be5c17891bbec17895da008cb" +
		"efbb38b85be53f4e175888d6c59facb90b4845b38de0f9a8b4cd861aa65a966f" +
		"03f28773c2d975288bc7d1d205c3748651b075fbc6610e58cddeeddf8f19405aa8" +
		"760e2138921192f0213b5776cb811288697dcf68b13c72452d470d9087597f9d"
	var stream bytes.Buffer
	for _, k := range [][32]byte{{}, order(), scalar(11), scalar(13)} {
		stream.Write(k[:])
	}
	p, err := proveBurn(b, scalar(5), scalar(7), &stream)
	check(t, err, nil)
	raw, err := MarshalProof(p)
	check(t, err, nil)
	if hex.EncodeToString(raw) != want {
		t.Fatalf("proof %x", raw)
	}
	check(t, VerifyBurn(b, p), nil)
	_, err = proveBurn(b, scalar(5), scalar(7), &stream)
	check(t, err, io.EOF)
}

func order() (n [32]byte) {
	btcec.S256().N.FillBytes(n[:])
	return n
}

func TestBurnRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		v    uint64
		s, r byte
	}{
		{100, 5, 7}, {0, 5, 7}, {0, 0, 7}, {^uint64(0), 0, 7}, {100, 5, 0}, {100, 0, 0},
	} {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			b := vector(t, tc.v, tc.s, tc.r)
			p, err := ProveBurn(b, scalar(tc.s), scalar(tc.r))
			check(t, err, nil)
			raw, err := MarshalProof(p)
			check(t, err, nil)
			if len(raw) != 130 || bytes.Equal(raw[:65], make([]byte, 65)) != (tc.s == 0) ||
				bytes.Equal(raw[65:], make([]byte, 65)) != (tc.r == 0) {
				t.Fatalf("encoding %x", raw)
			}
			got, err := UnmarshalProof(raw)
			check(t, err, nil)
			if got != p {
				t.Fatal("round trip changed proof")
			}
			check(t, VerifyBurn(b, got), nil)
			for i := 0; i < 2; i++ {
				q := p
				part := []*SchnorrProof{&q.Asset, &q.Value}[i]
				if *part == (SchnorrProof{}) {
					part.R = point(3)
				} else {
					*part = SchnorrProof{}
				}
				check(t, VerifyBurn(b, q), ErrProof)
			}
		})
	}
}

func TestDeterministicProof(t *testing.T) {
	b := vector(t, 25, 5, 5)
	makeProof := func() BurnProof {
		p, err := ProveBurnDeterministic(b, scalar(5), scalar(5))
		check(t, err, nil)
		check(t, VerifyBurn(b, p), nil)
		return p
	}
	p := makeProof()
	if makeProof() != p || p.Asset.R == p.Value.R {
		t.Fatal("nonce derivation")
	}
	b.BurnVout++
	q := makeProof()
	if p.Asset.R == q.Asset.R || p.Value.R == q.Value.R {
		t.Fatal("nonce repeated across outputs")
	}
}

func TestBurnBinding(t *testing.T) {
	b := vector(t, 3, 5, 7)
	p, err := ProveBurn(b, scalar(5), scalar(7))
	check(t, err, nil)
	for name, mutate := range map[string]func(*BurnStatement){
		"value":                  func(b *BurnStatement) { b.V++ },
		"replay":                 func(b *BurnStatement) { b.BurnVout++ },
		"genesis":                func(b *BurnStatement) { b.Genesis[1] ^= 1 },
		"generator":              func(b *BurnStatement) { b.H0[0] ^= 1 },
		"asset":                  func(b *BurnStatement) { b.HTilde[0] ^= 1 },
		"commitment":             func(b *BurnStatement) { b.CVal[0] ^= 1 },
		"credit":                 func(b *BurnStatement) { b.FeeCredit[3]++ },
		"other credit generator": func(b *BurnStatement) { b.FeeCredit[3]++; b.H0, _ = Generator(b.FeeCredit) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := b
			mutate(&bad)
			reject(t, VerifyBurn(bad, p))
		})
	}
	for _, pair := range [][2][32]byte{{scalar(4), scalar(7)}, {scalar(5), scalar(8)}, {order(), scalar(7)}, {scalar(5), order()}} {
		bad, err := ProveBurn(b, pair[0], pair[1])
		reject(t, err)
		if bad != (BurnProof{}) {
			t.Fatal("partial proof returned")
		}
	}
	b.HTilde = Point{}
	_, err = ProveBurn(b, scalar(5), scalar(7))
	check(t, err, ErrPoint)
}

func TestBurnWireRejections(t *testing.T) {
	b := vector(t, 9, 2, 3)
	p, err := ProveBurn(b, scalar(2), scalar(3))
	check(t, err, nil)
	raw, err := MarshalProof(p)
	check(t, err, nil)
	for _, bad := range [][]byte{nil, raw[:129], append(raw, 0)} {
		_, err := UnmarshalProof(bad)
		check(t, err, ErrProof)
	}
	for _, i := range []int{0, 15, 34, 64, 65, 84, 98, 129} {
		raw[i] ^= 1
		q, err := UnmarshalProof(raw)
		if err == nil {
			reject(t, VerifyBurn(b, q))
		}
		raw[i] ^= 1
	}
	prime := Point{2}
	btcec.S256().P.FillBytes(prime[1:])
	large := prime
	large[0] = 3
	large[32]++
	for _, invalid := range []Point{{}, {4}, {2}, {3}, prime, large} {
		for i := 0; i < 3; i++ {
			bad := b
			*[]*Point{&bad.H0, &bad.HTilde, &bad.CVal}[i] = invalid
			check(t, VerifyBurn(bad, p), ErrPoint)
		}
		for _, i := range []int{0, 65} {
			buf := append([]byte(nil), raw...)
			copy(buf[i:], invalid[:])
			_, err := UnmarshalProof(buf)
			check(t, err, ErrPoint)
		}
	}
	for _, i := range []int{0, 1} {
		q := p
		part := []*SchnorrProof{&q.Asset, &q.Value}[i]
		part.Z = order()
		for j := 0; j < 2; j++ {
			check(t, VerifyBurn(b, q), ErrScalar)
			_, err := MarshalProof(q)
			check(t, err, ErrScalar)
			buf := append([]byte(nil), raw...)
			copy(buf[65*i+33:], part.Z[:])
			_, err = UnmarshalProof(buf)
			check(t, err, ErrScalar)
			part.Z[31]++
		}
		part.Z = [32]byte{}
		_, err := MarshalProof(q)
		check(t, err, nil)
		check(t, VerifyBurn(b, q), ErrProof)
	}
}
