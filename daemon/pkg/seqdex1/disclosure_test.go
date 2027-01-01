package seqdex1

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/rand"
	"os"
	"reflect"
	"strconv"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"

	"github.com/aejkcs50/seqdex/daemon/pkg/covenant"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wantErr(t *testing.T, name string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Errorf("%s: got error %v, want %v", name, got, want)
	}
}

func be8(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}

// xonly is the x-only public key of the private key n.
func xonly(n byte) (x [32]byte, oddY bool) {
	var k [32]byte
	k[31] = n
	_, pub := btcec.PrivKeyFromBytes(k[:])
	copy(x[:], schnorr.SerializePubKey(pub))
	return x, pub.SerializeCompressed()[0] == 0x03
}

func fill(b byte) (out [32]byte) {
	for i := range out {
		out[i] = b
	}
	return out
}

var (
	p2wpkh     = append([]byte{0x00, 20}, bytes.Repeat([]byte{0xab}, 20)...)
	dripScript = append([]byte{0x51, 32}, bytes.Repeat([]byte{0xdd}, 32)...)
)

// terms are the fields of a data leaf a test varies.
type terms struct {
	a, b           [32]byte
	num, den       uint64
	bidNum, bidDen uint64
	minLot         uint64
	payout         []byte
	feeBPS         uint64
	drip           []byte
}

func goodTerms() terms {
	return terms{a: fill(1), b: fill(2), num: 3, den: 2, bidNum: 1, bidDen: 1, minLot: 2000, payout: p2wpkh, feeBPS: 5, drip: dripScript}
}

func (m terms) leaf(id TemplateID) []byte {
	maker, drip := sha256.Sum256(m.payout), sha256.Sum256(m.drip)
	key := fill(7)
	b := append(append([]byte{}, m.a[:]...), m.b[:]...)
	if id == TemplatePool {
		for _, v := range []uint64{m.bidNum, m.bidDen, m.num, m.den, m.minLot, 1, 1} {
			b = append(b, be8(v)...)
		}
		b = append(b, key[:]...)
	} else {
		for _, v := range []uint64{m.num, m.den, m.minLot} {
			b = append(b, be8(v)...)
		}
		b = append(b, maker[:]...)
		b = append(b, 0, 0, 4, 0xb0)
		b = append(b, key[:]...)
		if id == TemplateRoundOrder {
			b = append(b, key[:]...)
		}
	}
	b = append(b, be8(m.feeBPS)...)
	return append(b, drip[:]...)
}

func disclosure(id TemplateID) *Disclosure {
	d := &Disclosure{Vout: 1, PairVout: NoPair, Template: id, TapData: goodTerms().leaf(id), MakerPayoutSPK: append([]byte{}, p2wpkh...)}
	if id == TemplatePool {
		d.PairVout, d.MakerPayoutSPK = 2, nil
	}
	return d
}

func payload(t testing.TB, d *Disclosure) []byte {
	t.Helper()
	b, err := d.MarshalPayload()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var allTemplates = []TemplateID{TemplateOrder, TemplatePool, TemplateRoundOrder}

// The data leaves the templates publish: decoding them pins every offset, and
// hashing them to their published scripts shows they are the real leaves.
func TestTemplateVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/template_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		DripScript string `json:"drip_script"`
		Templates  []struct {
			ID      uint8 `json:"template_id"`
			Name    string
			CMR     string
			Vectors []struct {
				TapData      string
				ScriptPubKey string `json:"script_pubkey"`
				Params       map[string]string
			}
		}
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Templates) != len(allTemplates) {
		t.Fatalf("%d templates", len(f.Templates))
	}
	drip := sha256.Sum256(unhex(t, f.DripScript))
	defaultDrip := 0
	for _, tm := range f.Templates {
		var cmr [32]byte
		copy(cmr[:], unhex(t, tm.CMR))
		for i, v := range tm.Vectors {
			id, leaf := TemplateID(tm.ID), unhex(t, v.TapData)
			tree, err := covenant.DeriveDataTreeFromHash(cmr, covenant.TapDataHash(leaf))
			if err != nil || hex.EncodeToString(tree.ScriptPubKey) != v.ScriptPubKey {
				t.Errorf("%s %d: leaf does not derive its script (%v)", tm.Name, i, err)
			}
			d, err := DecodeTapData(id, leaf)
			if err != nil {
				t.Errorf("%s %d: %v", tm.Name, i, err)
				continue
			}
			num := func(k string) uint64 {
				n, err := strconv.ParseUint(v.Params[k], 16, 64)
				if err != nil {
					t.Fatalf("%s %d: %s: %v", tm.Name, i, k, err)
				}
				return n
			}
			b32 := func(k string) (out [32]byte) { copy(out[:], unhex(t, v.Params[k])); return }
			want := &TapData{Template: id, MinLot: num("MIN_LOT"), FeeBPS: num("FEE_BPS"), FeeScript: b32("FEE_SCRIPT")}
			switch id {
			case TemplatePool:
				want.AssetA, want.AssetB = b32("BASE"), b32("QUOTE")
				want.RateNum, want.RateDen = num("ASK_NUM"), num("ASK_DEN")
				want.BidNum, want.BidDen = num("BID_NUM"), num("BID_DEN")
			case TemplateRoundOrder:
				want.AssetA, want.AssetB, want.MakerHash = b32("ASSET_A"), b32("ASSET_B"), b32("MAKER")
				want.RateNum, want.RateDen = num("LIMIT_NUM"), num("LIMIT_DEN")
			default:
				want.AssetA, want.AssetB, want.MakerHash = b32("ASSET_A"), b32("ASSET_B"), b32("MAKER")
				want.RateNum, want.RateDen = num("RATE_NUM"), num("RATE_DEN")
			}
			if !reflect.DeepEqual(d, want) {
				t.Errorf("%s %d: decoded %+v, want %+v", tm.Name, i, d, want)
			}
			if d.FeeScript == drip {
				defaultDrip++
			}
		}
	}
	if defaultDrip == 0 {
		t.Error("no vector pays the published drip script")
	}
}

func TestPayloadRoundTrip(t *testing.T) {
	key, _ := xonly(3)
	p2tr := append([]byte{0x51, 32}, bytes.Repeat([]byte{9}, 32)...)
	for _, id := range allTemplates {
		ds := []*Disclosure{disclosure(id)}
		if id != TemplatePool {
			d := disclosure(id)
			d.MakerPayoutSPK, d.OptionalKey, d.Vout = p2tr, key, 0
			ds = append(ds, d)
		}
		for _, d := range ds {
			b := payload(t, d)
			got, err := ParsePayload(b)
			if err != nil {
				t.Fatalf("template %d: %v", id, err)
			}
			if got.Vout != d.Vout || got.PairVout != d.PairVout || got.Template != d.Template || got.OptionalKey != d.OptionalKey ||
				!bytes.Equal(got.TapData, d.TapData) || !bytes.Equal(got.MakerPayoutSPK, d.MakerPayoutSPK) {
				t.Errorf("template %d: got %+v, want %+v", id, got, d)
			}
			if !bytes.Equal(payload(t, got), b) {
				t.Errorf("template %d: encoding changed", id)
			}
			// A decoded disclosure does not alias its input.
			for i := range b {
				b[i] ^= 0xff
			}
			if !bytes.Equal(got.TapData, d.TapData) {
				t.Errorf("template %d: TapData aliases the payload", id)
			}
		}
	}
}

func TestPayloadLayout(t *testing.T) {
	d := disclosure(TemplateOrder)
	d.OptionalKey, _ = xonly(3)
	want := append([]byte("SEQDEX1"), 1, 0xff, 1)
	want = append(want, d.TapData...)
	want = append(want, 22)
	want = append(want, p2wpkh...)
	want = append(want, d.OptionalKey[:]...)
	if got := payload(t, d); !bytes.Equal(got, want) {
		t.Errorf("got %x, want %x", got, want)
	}
}

func TestPayloadRefusals(t *testing.T) {
	good := payload(t, disclosure(TemplateOrder))
	spkAt := headerLen + OrderTapDataLen
	with := func(at int, v byte) []byte {
		b := append([]byte{}, good...)
		b[at] = v
		return b
	}
	add := func(n int, v byte) []byte { return append(append([]byte{}, good...), bytes.Repeat([]byte{v}, n)...) }
	pool := payload(t, disclosure(TemplatePool))
	poolWith := func(tail ...byte) []byte { return append(append([]byte{}, pool[:len(pool)-1]...), tail...) }

	for _, c := range []struct {
		name string
		b    []byte
		want error
	}{
		{"empty", nil, ErrTruncated},
		{"magic only", good[:7], ErrTruncated},
		{"wrong magic", with(6, '2'), ErrMagic},
		{"lower case magic", with(0, 's'), ErrMagic},
		{"template 0", with(9, 0), ErrTemplate},
		{"template 4", with(9, 4), ErrTemplate},
		{"another template's length", with(9, byte(TemplateRoundOrder)), ErrTruncated},
		{"no spk_len", good[:spkAt], ErrTruncated},
		{"short TapData", good[:spkAt-1], ErrTruncated},
		{"short script", good[:len(good)-1], ErrTruncated},
		{"spk_len one over", with(spkAt, 23), ErrTruncated},
		{"spk_len 255", with(spkAt, 255), ErrTruncated},
		{"spk_len one under", with(spkAt, 21), ErrPayoutLen},
		{"spk_len 0 on an order", with(spkAt, 0), ErrPayoutLen},
		{"no script on an order", with(spkAt, 0)[:spkAt+1], ErrPayoutPresence},
		{"one trailing byte", add(1, 1), ErrPayoutLen},
		{"31-byte key", add(31, 1), ErrPayoutLen},
		{"33-byte key", add(33, 1), ErrPayoutLen},
		{"zero key", add(32, 0), ErrZeroKey},
		{"oversized", add(MaxPayloadLen-len(good)+1, 1), ErrOversized},
		{"pair on an order", with(8, 2), ErrPairVout},
		{"pool pairs with itself", func() []byte { b := append([]byte{}, pool...); b[8] = b[7]; return b }(), ErrPairVout},
		{"pool with a script", poolWith(append([]byte{22}, p2wpkh...)...), ErrPayoutPresence},
		{"pool with a key", poolWith(append([]byte{0}, bytes.Repeat([]byte{1}, 32)...)...), ErrPayoutPresence},
	} {
		_, err := ParsePayload(c.b)
		wantErr(t, c.name, err, c.want)
	}

	for _, id := range allTemplates {
		b := payload(t, disclosure(id))
		for n := range b {
			if _, err := ParsePayload(b[:n]); err == nil {
				t.Errorf("template %d: accepted a prefix of %d of %d bytes", id, n, len(b))
			}
		}
	}
}

func TestMarshalRefusals(t *testing.T) {
	for _, c := range []struct {
		name string
		id   TemplateID
		edit func(*Disclosure)
		want error
	}{
		{"template", TemplateOrder, func(d *Disclosure) { d.Template = 9 }, ErrTemplate},
		{"TapData", TemplateOrder, func(d *Disclosure) { d.TapData = d.TapData[1:] }, ErrTapDataLen},
		{"pair", TemplateOrder, func(d *Disclosure) { d.PairVout = 0 }, ErrPairVout},
		{"no script", TemplateOrder, func(d *Disclosure) { d.MakerPayoutSPK = nil }, ErrPayoutPresence},
		{"pool pair", TemplatePool, func(d *Disclosure) { d.PairVout = d.Vout }, ErrPairVout},
		{"pool script", TemplatePool, func(d *Disclosure) { d.MakerPayoutSPK = p2wpkh }, ErrPayoutPresence},
		{"pool key", TemplatePool, func(d *Disclosure) { d.OptionalKey[0] = 1 }, ErrPayoutPresence},
	} {
		d := disclosure(c.id)
		c.edit(d)
		_, err := d.MarshalPayload()
		wantErr(t, c.name, err, c.want)
	}
}

// The largest payload is 450 bytes exactly, on both sides of the codec.
func TestPayloadSizeLimit(t *testing.T) {
	d := disclosure(TemplateRoundOrder)
	d.OptionalKey[0] = 1
	d.MakerPayoutSPK = make([]byte, MaxPayloadLen-headerLen-RoundOrderTapDataLen-1-32)
	b := payload(t, d)
	if len(b) != 450 {
		t.Fatalf("payload of %d bytes", len(b))
	}
	if _, err := ParsePayload(b); err != nil {
		t.Errorf("450 bytes: %v", err)
	}
	d.MakerPayoutSPK = append(d.MakerPayoutSPK, 0)
	_, err := d.MarshalPayload()
	wantErr(t, "451 bytes", err, ErrOversized)
	d.MakerPayoutSPK = make([]byte, 300)
	_, err = d.MarshalPayload()
	wantErr(t, "a script longer than its length byte", err, ErrOversized)
}

// Whatever the parser accepts, the encoder writes back byte for byte.
func TestPayloadCanonicalUnderMutation(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	accepted := 0
	for i := 0; i < 60000; i++ {
		b := payload(t, disclosure(allTemplates[i%3]))
		for n := r.Intn(3) + 1; n > 0; n-- {
			switch r.Intn(4) {
			case 0:
				b = b[:r.Intn(len(b)+1)]
			case 1:
				b = append(b, make([]byte, r.Intn(40))...)
			default:
				if len(b) > 0 {
					b[r.Intn(len(b))] = byte(r.Intn(256))
				}
			}
		}
		d, err := ParsePayload(b)
		if err != nil {
			continue
		}
		accepted++
		if again := payload(t, d); !bytes.Equal(again, b) {
			t.Fatalf("accepted %x but encodes %x", b, again)
		}
	}
	if accepted < 1000 {
		t.Errorf("only %d mutations accepted, too few to mean anything", accepted)
	}
}
