package seqnet

import (
	"encoding/hex"
	"testing"

	"github.com/vulpemventures/go-elements/address"
	"github.com/vulpemventures/go-elements/blech32"
)

// Sequentia is transparent by default: a maker account hands the swap a bech32
// address, and the swap must decode it as readily as a blinded one.
func TestFromAnyDecodesBothForms(t *testing.T) {
	net := SequentiaTestnet
	prog := make([]byte, 20)
	for i := range prog {
		prog[i] = byte(i + 1)
	}
	transparent, err := address.ToBech32(&address.Bech32{Prefix: net.Bech32, Version: 0, Program: prog})
	if err != nil {
		t.Fatal(err)
	}
	info, err := FromAny(transparent, &net)
	if err != nil {
		t.Fatalf("transparent: %v", err)
	}
	if hex.EncodeToString(info.Script) != "0014"+hex.EncodeToString(prog) {
		t.Fatalf("transparent script = %x", info.Script)
	}
	if len(info.BlindingKey) != 0 {
		t.Fatal("a transparent address carries no blinding key")
	}
	if _, err := FromConfidential(transparent, &net); err == nil {
		t.Fatal("FromConfidential must refuse a transparent address (the old decoder returned nil and the swap dereferenced it)")
	}

	blindKey := make([]byte, 33)
	blindKey[0] = 0x02
	blindKey[32] = 0x01
	conf, err := address.ToBlech32(&address.Blech32{Prefix: net.Blech32, Version: 0, Program: prog, PublicKey: blindKey})
	if err != nil {
		t.Fatal(err)
	}
	info, err = FromAny(conf, &net)
	if err != nil {
		t.Fatalf("confidential: %v", err)
	}
	if hex.EncodeToString(info.Script) != "0014"+hex.EncodeToString(prog) || hex.EncodeToString(info.BlindingKey) != hex.EncodeToString(blindKey) {
		t.Fatalf("confidential decode wrong: script=%x key=%x", info.Script, info.BlindingKey)
	}
	if info.Address != transparent {
		t.Fatalf("FromAny confidential Address = %q, want %q", info.Address, transparent)
	}

	unconf, err := ToUnconfidential(conf, &net)
	if err != nil {
		t.Fatalf("ToUnconfidential(conf): %v", err)
	}
	if unconf != transparent {
		t.Fatalf("ToUnconfidential(conf) = %q, want %q", unconf, transparent)
	}
	same, err := ToUnconfidential(transparent, &net)
	if err != nil {
		t.Fatalf("ToUnconfidential(transparent): %v", err)
	}
	if same != transparent {
		t.Fatalf("ToUnconfidential(transparent) = %q, want %q", same, transparent)
	}

	// Regtest shares the "bcrt" HRP for both bech32 and blech32.
	reg := SequentiaRegtest
	regTrans, err := address.ToBech32(&address.Bech32{Prefix: reg.Bech32, Version: 0, Program: prog})
	if err != nil {
		t.Fatal(err)
	}
	regConf, err := address.ToBlech32(&address.Blech32{Prefix: reg.Blech32, Version: 0, Program: prog, PublicKey: blindKey})
	if err != nil {
		t.Fatal(err)
	}
	regUnconf, err := ToUnconfidential(regConf, &reg)
	if err != nil || regUnconf != regTrans {
		t.Fatalf("regtest ToUnconfidential(conf) = (%q, %v), want %q", regUnconf, err, regTrans)
	}
	regSame, err := ToUnconfidential(regTrans, &reg)
	if err != nil || regSame != regTrans {
		t.Fatalf("regtest ToUnconfidential(transparent) = (%q, %v), want %q", regSame, err, regTrans)
	}

	// Legacy base58 confidential -> unconfidential base58.
	b58Trans := address.ToBase58(&address.Base58{Version: net.PubKeyHash, Data: prog})
	b58Conf, err := ToConfidential(&AddressInfo{Address: b58Trans, BlindingKey: blindKey}, &net)
	if err != nil {
		t.Fatalf("ToConfidential(base58): %v", err)
	}
	b58Unconf, err := ToUnconfidential(b58Conf, &net)
	if err != nil || b58Unconf != b58Trans {
		t.Fatalf("base58 ToUnconfidential = (%q, %v), want %q", b58Unconf, err, b58Trans)
	}

	// DecodeBlech32 must reject malformed/short inputs (including empty-data checksum
	// and short witness v1+ payloads that panic go-elements v0.4.5) without panicking.
	shortV1, err := blech32.Encode("bcrt", []byte{1, 0, 1, 2, 3, 4}, blech32.BLECH32M)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "1", "bcrt1", "bcrt1qqqqqqqqqqqq", "tsqb1", shortV1} {
		if _, err := DecodeBlech32(bad); err == nil {
			t.Fatalf("DecodeBlech32(%q) succeeded, want error", bad)
		}
	}
}
