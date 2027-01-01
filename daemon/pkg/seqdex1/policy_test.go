package seqdex1

import (
	"bytes"
	"errors"
	"math"
	"math/big"
	"math/rand"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/vulpemventures/go-elements/taproot"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
)

// keyOnly is the key-only P2TR of an internal key as go-elements computes it, a
// second implementation of the tweak.
func keyOnly(t testing.TB, internal [32]byte) []byte {
	t.Helper()
	pub, err := schnorr.ParsePubKey(internal[:])
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte{0x51, 32}, schnorr.SerializePubKey(taproot.ComputeTaprootKeyNoScript(pub))...)
}

func TestKeyOnlyP2TR(t *testing.T) {
	seen := map[[2]bool]bool{}
	for n := byte(1); n <= 24; n++ {
		internal, oddIn := xonly(n)
		spk := keyOnly(t, internal)
		_, parity, err := covenant.KeyOnlyOutputKey(internal)
		if err != nil {
			t.Fatal(err)
		}
		seen[[2]bool{oddIn, parity == 1}] = true
		if err := VerifyMakerPayout(spk, internal, nil); err != nil {
			t.Errorf("key %d: %v", n, err)
		}
	}
	if len(seen) != 4 {
		t.Errorf("covered %d of the 4 combinations of internal and output y parity", len(seen))
	}
}

func TestVerifyMakerPayoutRefusals(t *testing.T) {
	internal, _ := xonly(3)
	other, _ := xonly(4)
	spk := keyOnly(t, internal)
	flipped := append([]byte{}, spk...)
	flipped[33] ^= 1
	untweaked := append([]byte{0x51, 32}, internal[:]...)
	offCurve := [32]byte{31: 5}
	tree, err := covenant.DeriveDataTreeFromHash(fill(1), fill(2))
	if err != nil {
		t.Fatal(err)
	}
	var none [32]byte
	p2wsh := append([]byte{0x00, 32}, make([]byte, 32)...)
	p2pkh := append(append([]byte{0x76, 0xa9, 20}, make([]byte, 20)...), 0x88, 0xac)
	p2sh := append(append([]byte{0xa9, 20}, make([]byte, 20)...), 0x87)

	// None of the scripts that are not P2TR passes, even under a hook that
	// accepts everything.
	all := func([]byte, [32]byte) error { return nil }
	for _, c := range []struct {
		name string
		spk  []byte
		key  [32]byte
		hook RestrictedHook
		want error
	}{
		{"P2WPKH", p2wpkh, none, nil, nil},
		{"P2WPKH with a key", p2wpkh, internal, nil, ErrUnexpectedKey},
		{"P2TR without its key", spk, none, nil, ErrMissingKey},
		{"P2TR without its key, hook", spk, none, all, ErrMissingKey},
		{"P2TR with another key", spk, other, nil, ErrNotKeyOnly},
		{"P2TR of another output", flipped, internal, nil, ErrNotKeyOnly},
		{"P2TR without the tweak", untweaked, internal, nil, ErrNotKeyOnly},
		{"key off the curve", spk, offCurve, nil, ErrInvalidKey},
		{"key off the curve, hook", spk, offCurve, all, ErrInvalidKey},
		{"key of 0xff", spk, fill(0xff), nil, ErrInvalidKey},
		{"covenant with its internal key", tree.ScriptPubKey, covenant.NUMS, nil, ErrNotKeyOnly},
		{"P2WSH", p2wsh, none, all, ErrPayoutScript},
		{"OP_RETURN", []byte{0x6a}, none, all, ErrPayoutScript},
		{"OP_RETURN with data", append([]byte{0x6a, 32}, make([]byte, 32)...), internal, all, ErrPayoutScript},
		{"empty", nil, none, all, ErrPayoutScript},
		{"P2PKH", p2pkh, none, all, ErrPayoutScript},
		{"P2SH", p2sh, none, all, ErrPayoutScript},
		{"short P2WPKH", p2wpkh[:21], none, all, ErrPayoutScript},
		{"long P2WPKH", append(append([]byte{}, p2wpkh...), 0), none, all, ErrPayoutScript},
		{"long P2TR", append(append([]byte{}, spk...), 0), internal, all, ErrPayoutScript},
		{"version 2 program", append([]byte{0x52}, spk[1:]...), internal, all, ErrPayoutScript},
	} {
		wantErr(t, c.name, VerifyMakerPayout(c.spk, c.key, c.hook), c.want)
	}
}

func TestRestrictedHook(t *testing.T) {
	maker, _ := xonly(6)
	spk := append([]byte{0x51, 32}, bytes.Repeat([]byte{8}, 32)...)
	hook := func(s []byte, k [32]byte) error {
		if bytes.Equal(s, spk) && k == maker {
			return nil
		}
		return errors.New("not the holder script")
	}
	wantErr(t, "the holder script", VerifyMakerPayout(spk, maker, hook), nil)
	wantErr(t, "no hook", VerifyMakerPayout(spk, maker, nil), ErrNotKeyOnly)
	other, _ := xonly(7)
	wantErr(t, "another maker", VerifyMakerPayout(spk, other, hook), ErrRestrictedPayout)
}

func policy() Policy { return Policy{DripScript: dripScript} }

func TestValidateTapData(t *testing.T) {
	for _, c := range []struct {
		name string
		id   TemplateID
		fee  bool
		edit func(*terms)
		want error
	}{
		{"order", TemplateOrder, true, func(m *terms) {}, nil},
		{"pool", TemplatePool, true, func(m *terms) {}, nil},
		{"round order", TemplateRoundOrder, true, func(m *terms) {}, nil},
		{"4 bps", TemplateOrder, true, func(m *terms) { m.feeBPS = 4; m.minLot = 1e6 }, ErrFeeBPS},
		{"0 bps", TemplateOrder, true, func(m *terms) { m.feeBPS = 0 }, ErrFeeBPS},
		{"9999 bps", TemplateOrder, true, func(m *terms) { m.feeBPS = 9999 }, nil},
		{"10000 bps", TemplateOrder, true, func(m *terms) { m.feeBPS = 10000 }, ErrFeeBPS},
		{"max bps", TemplateOrder, true, func(m *terms) { m.feeBPS = math.MaxUint64 }, ErrFeeBPS},
		{"another drip script", TemplateOrder, true, func(m *terms) { m.drip = p2wpkh }, ErrFeeScript},
		{"fee to the network", TemplateOrder, true, func(m *terms) { m.drip = nil }, ErrFeeScript},
		{"one asset", TemplateOrder, true, func(m *terms) { m.b = m.a }, ErrTerms},
		{"zero numerator", TemplateOrder, true, func(m *terms) { m.num = 0 }, ErrTerms},
		{"zero denominator", TemplateOrder, true, func(m *terms) { m.den = 0 }, ErrTerms},
		{"zero MIN_LOT", TemplateOrder, true, func(m *terms) { m.minLot = 0 }, ErrTerms},
		{"zero bid denominator", TemplatePool, true, func(m *terms) { m.bidDen = 0 }, ErrTerms},
		{"ask-only pool", TemplatePool, true, func(m *terms) { m.bidNum = 0 }, nil},
		{"ask-only pool buy below floor allowed", TemplatePool, true, func(m *terms) { m.bidNum, m.num, m.den, m.minLot = 0, 2, 1, 1000 }, nil},

		// The floor is on the payment: 2000 atoms at 5 bps.
		{"order pays 2000", TemplateOrder, true, func(m *terms) { m.num, m.den, m.minLot = 1, 1, 2000 }, nil},
		{"order pays 1999", TemplateOrder, true, func(m *terms) { m.num, m.den, m.minLot = 1, 1, 1999 }, ErrMinLot},
		{"small lot, large payment", TemplateOrder, true, func(m *terms) { m.num, m.den, m.minLot = 2000, 1, 1 }, nil},
		{"large lot, small payment", TemplateOrder, true, func(m *terms) { m.num, m.den, m.minLot = 1, 1000, 1999000 }, ErrMinLot},
		{"payment rounds up to 2000", TemplateOrder, true, func(m *terms) { m.num, m.den, m.minLot = 1, 1000, 1999001 }, nil},
		{"round order at its limit", TemplateRoundOrder, true, func(m *terms) { m.num, m.den, m.minLot = 1, 2, 3998 }, ErrMinLot},
		{"10 bps pays 1000", TemplateOrder, true, func(m *terms) { m.num, m.den, m.minLot, m.feeBPS = 1, 1, 1000, 10 }, nil},
		{"10 bps pays 999", TemplateOrder, true, func(m *terms) { m.num, m.den, m.minLot, m.feeBPS = 1, 1, 999, 10 }, ErrMinLot},
		{"pool sell below the floor", TemplatePool, true, func(m *terms) { m.num, m.den, m.minLot = 1, 2, 2000 }, ErrMinLot},
		{"pool buy below the floor", TemplatePool, true, func(m *terms) { m.num, m.den, m.minLot = 2, 1, 1999 }, ErrMinLot},
		{"largest terms", TemplateOrder, true, func(m *terms) { m.num, m.den, m.minLot, m.feeBPS = math.MaxUint64, 1, math.MaxUint64, 9999 }, nil},
		{"largest denominator", TemplateOrder, true, func(m *terms) { m.num, m.den, m.minLot = 1, math.MaxUint64, math.MaxUint64 }, ErrMinLot},

		{"restricted asset", TemplateOrder, false, func(m *terms) { m.feeBPS, m.minLot, m.drip = 0, 1, nil }, nil},
		{"restricted asset with a fee", TemplateOrder, false, func(m *terms) {}, ErrFeeBPS},
		{"restricted asset, bad terms", TemplateOrder, false, func(m *terms) { m.feeBPS, m.den = 0, 0 }, ErrTerms},
		{"restricted pool", TemplatePool, false, func(m *terms) { m.feeBPS = 0 }, ErrRestrictPool},
	} {
		m := goodTerms()
		c.edit(&m)
		_, err := policy().ValidateTapData(c.id, m.leaf(c.id), true, c.fee)
		wantErr(t, c.name, err, c.want)
	}
	restrictedBasePool := goodTerms()
	_, err := policy().ValidateTapData(TemplatePool, restrictedBasePool.leaf(TemplatePool), false, true)
	wantErr(t, "restricted BASE pool", err, ErrRestrictPool)

	leaf := goodTerms().leaf(TemplateOrder)
	_, err = policy().ValidateTapData(TemplateOrder, leaf[1:], true, true)
	wantErr(t, "short leaf", err, ErrTapDataLen)
	_, err = policy().ValidateTapData(9, leaf, true, true)
	wantErr(t, "unknown template", err, ErrTemplate)
	_, err = Policy{DripScript: dripScript, MinFeeBPS: 6}.ValidateTapData(TemplateOrder, leaf, true, true)
	wantErr(t, "a higher minimum", err, ErrFeeBPS)
	_, err = Policy{DripScript: dripScript, MinFeeBPS: 10000}.ValidateTapData(TemplateOrder, leaf, true, true)
	wantErr(t, "a minimum of the whole", err, ErrPolicy)
	_, err = Policy{}.ValidateTapData(TemplateOrder, leaf, true, true)
	wantErr(t, "no drip script", err, ErrPolicy)
}

func TestFeeAtomsMatchesBigInt(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	for i := 0; i < 20000; i++ {
		v, bps := r.Uint64()>>uint(r.Intn(64)), uint64(r.Intn(bpsDenominator))
		if i == 0 {
			v, bps = math.MaxUint64, 9999
		}
		want := new(big.Int).Mul(new(big.Int).SetUint64(v), new(big.Int).SetUint64(bps))
		want.Div(want, big.NewInt(bpsDenominator))
		if got := feeAtoms(v, bps); !want.IsUint64() || got != want.Uint64() {
			t.Fatalf("feeAtoms(%d, %d) = %d, want %s", v, bps, got, want)
		}
	}
}

func TestValidateDisclosure(t *testing.T) {
	internal, _ := xonly(3)
	maker, _ := xonly(6)
	p2tr := keyOnly(t, internal)
	holder := append([]byte{0x51, 32}, bytes.Repeat([]byte{8}, 32)...)
	hooked := policy()
	hooked.Restricted = func(s []byte, k [32]byte) error {
		if bytes.Equal(s, holder) && k == maker {
			return nil
		}
		return errors.New("not the holder script")
	}
	build := func(spk []byte, key [32]byte, bps uint64) *Disclosure {
		m := goodTerms()
		m.payout, m.feeBPS = spk, bps
		return &Disclosure{PairVout: NoPair, Template: TemplateOrder, TapData: m.leaf(TemplateOrder), MakerPayoutSPK: spk, OptionalKey: key}
	}
	wrongMaker := build(p2wpkh, [32]byte{}, 5)
	wrongMaker.MakerPayoutSPK = append([]byte{}, p2wpkh...)
	wrongMaker.MakerPayoutSPK[5] ^= 1
	badPair := disclosure(TemplatePool)
	badPair.PairVout = badPair.Vout

	for _, c := range []struct {
		name string
		p    Policy
		d    *Disclosure
		fee  bool
		want error
	}{
		{"P2WPKH order", policy(), disclosure(TemplateOrder), true, nil},
		{"P2WPKH round order", policy(), disclosure(TemplateRoundOrder), true, nil},
		{"P2TR order", policy(), build(p2tr, internal, 5), true, nil},
		{"pool", policy(), disclosure(TemplatePool), true, nil},
		{"pool pairs with itself", policy(), badPair, true, ErrPairVout},
		{"not MAKER's preimage", policy(), wrongMaker, true, ErrMakerHash},
		{"P2TR without its key", policy(), build(p2tr, [32]byte{}, 5), true, ErrMissingKey},
		{"terms", policy(), build(p2wpkh, [32]byte{}, 4), true, ErrFeeBPS},
		{"holder script on an ordinary asset", hooked, build(holder, maker, 5), true, ErrNotKeyOnly},
		{"holder script", hooked, build(holder, maker, 0), false, nil},
		{"holder script without a hook", policy(), build(holder, maker, 0), false, ErrRestrictedPayout},
		{"holder script without its key", hooked, build(holder, [32]byte{}, 0), false, ErrMissingKey},
		{"wallet script on a restricted asset", hooked, build(p2wpkh, [32]byte{}, 0), false, ErrPayoutScript},
		{"key-only P2TR on a restricted asset", hooked, build(p2tr, internal, 0), false, ErrRestrictedPayout},
	} {
		got, err := c.p.ValidateDisclosure(c.d, true, c.fee)
		wantErr(t, c.name, err, c.want)
		if (got == nil) != (err != nil) {
			t.Errorf("%s: terms %v with error %v", c.name, got, err)
		}
	}
	poolNoPair := disclosure(TemplatePool)
	poolNoPair.PairVout = NoPair
	_, err := policy().ValidateDisclosure(poolNoPair, true, true)
	wantErr(t, "pool with sentinel pair vout", err, ErrPairVout)
}
