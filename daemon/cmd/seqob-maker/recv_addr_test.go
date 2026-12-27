package main

import (
	"encoding/hex"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/pkg/seqnet"
	"github.com/vulpemventures/go-elements/address"
)

func TestResolveSameChainRecvAddress(t *testing.T) {
	net := seqnet.SequentiaTestnet
	prog := make([]byte, 20)
	for i := range prog {
		prog[i] = byte(i + 1)
	}
	blindKey := make([]byte, 33)
	blindKey[0] = 0x02
	blindKey[32] = 0x07

	transparent, err := address.ToBech32(&address.Bech32{Prefix: net.Bech32, Version: 0, Program: prog})
	if err != nil {
		t.Fatal(err)
	}
	conf, err := address.ToBlech32(&address.Blech32{Prefix: net.Blech32, Version: 0, Program: prog, PublicKey: blindKey})
	if err != nil {
		t.Fatal(err)
	}

	// Transparent offer strips blech32 blinding down to unconfidential bech32.
	gotAddr, gotBlind, err := resolveSameChainRecvAddress(conf, &net, false)
	if err != nil {
		t.Fatalf("transparent from blech32: %v", err)
	}
	if gotAddr != transparent || gotBlind != "" {
		t.Fatalf("transparent from blech32 = (%q, %q), want (%q, %q)", gotAddr, gotBlind, transparent, "")
	}

	// Transparent offer passes an already-unconfidential address through unchanged.
	gotAddr, gotBlind, err = resolveSameChainRecvAddress(transparent, &net, false)
	if err != nil {
		t.Fatalf("transparent from bech32: %v", err)
	}
	if gotAddr != transparent || gotBlind != "" {
		t.Fatalf("transparent from bech32 = (%q, %q), want (%q, %q)", gotAddr, gotBlind, transparent, "")
	}

	// Confidential offer preserves blech32 address and extracts blinding pubkey.
	gotAddr, gotBlind, err = resolveSameChainRecvAddress(conf, &net, true)
	if err != nil {
		t.Fatalf("confidential from blech32: %v", err)
	}
	wantBlind := hex.EncodeToString(blindKey)
	if gotAddr != conf || gotBlind != wantBlind {
		t.Fatalf("confidential from blech32 = (%q, %q), want (%q, %q)", gotAddr, gotBlind, conf, wantBlind)
	}

	// Confidential offer refuses an unconfidential bech32 address and base58 confidential.
	if _, _, err := resolveSameChainRecvAddress(transparent, &net, true); err == nil {
		t.Fatal("confidential offer must reject an unconfidential bech32 address")
	}
	b58Plain := address.ToBase58(&address.Base58{Version: net.PubKeyHash, Data: prog})
	b58Conf, err := seqnet.ToConfidential(&seqnet.AddressInfo{Address: b58Plain, BlindingKey: blindKey}, &net)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveSameChainRecvAddress(b58Conf, &net, true); err == nil {
		t.Fatal("confidential offer must reject base58 confidential address (relay requires blech32)")
	}
	if gotAddr, gotBlind, err := resolveSameChainRecvAddress(b58Conf, &net, false); err != nil || gotAddr != b58Plain || gotBlind != "" {
		t.Fatalf("transparent from base58 conf = (%q, %q, %v), want (%q, %q, nil)", gotAddr, gotBlind, err, b58Plain, "")
	}

	// Regtest blech32 confidential and unconfidential round-trip.
	reg := seqnet.SequentiaRegtest
	regTrans, err := address.ToBech32(&address.Bech32{Prefix: reg.Bech32, Version: 0, Program: prog})
	if err != nil {
		t.Fatal(err)
	}
	regConf, err := address.ToBlech32(&address.Blech32{Prefix: reg.Blech32, Version: 0, Program: prog, PublicKey: blindKey})
	if err != nil {
		t.Fatal(err)
	}
	if gotAddr, gotBlind, err := resolveSameChainRecvAddress(regConf, &reg, true); err != nil || gotAddr != regConf || gotBlind != wantBlind {
		t.Fatalf("regtest confidential = (%q, %q, %v), want (%q, %q, nil)", gotAddr, gotBlind, err, regConf, wantBlind)
	}
	if gotAddr, gotBlind, err := resolveSameChainRecvAddress(regConf, &reg, false); err != nil || gotAddr != regTrans || gotBlind != "" {
		t.Fatalf("regtest transparent from conf = (%q, %q, %v), want (%q, %q, nil)", gotAddr, gotBlind, err, regTrans, "")
	}
}
