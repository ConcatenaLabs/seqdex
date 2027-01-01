package lightverify

import (
	"encoding/hex"
	"errors"
	"testing"
)

func TestSequentiaHeader(t *testing.T) {
	raw := make([]byte, 113)
	raw[4], raw[36], raw[72], raw[76], raw[80] = 1, 2, 3, 4, 5
	h, err := ParseSequentiaHeader(raw)
	if err != nil || h.Block.Height != 3 || h.Anchor != (Anchor{4, Hash{5}}) ||
		h.Parent != (Hash{1}) || h.MerkleRoot != (Hash{2}) {
		t.Fatalf("header %+v, %v", h, err)
	}
	for _, i := range []int{36, 76, 80, 112} {
		raw[i]++
		other, err := ParseSequentiaHeader(raw)
		raw[i]--
		if err != nil || other.Block.Hash == h.Block.Hash {
			t.Errorf("byte %d outside commitment", i)
		}
	}
	if _, err := ParseSequentiaHeader(raw[:112]); err == nil {
		t.Error("missing challenge")
	}
	raw[80] = 0
	if _, err := ParseSequentiaHeader(raw); err == nil {
		t.Error("null anchor")
	}
}

func TestFinalityDigest(t *testing.T) {
	var genesis, block Hash
	for i := range genesis {
		genesis[i], block[i] = byte(i), byte(i+32)
	}
	digest := FinalityDigest(genesis, 0x12345678, 0x90abcdef, block)
	if hex.EncodeToString(digest[:]) != "7c49b540a8d10b3c2f6f3980746a1bf94487b71201b0df2247afcbfa04f0752a" {
		t.Fatalf("wrong FINAL digest %x", digest)
	}
}

type aggregateCheck func([][48]byte, Hash, [96]byte) error

func (check aggregateCheck) VerifyAggregate(keys [][48]byte, digest Hash, sig [96]byte) error {
	return check(keys, digest, sig)
}

func committee() Committee {
	return Committee{Epoch: 8, Validators: []Validator{
		{1, [48]byte{1}, 4}, {2, [48]byte{2}, 1}, {3, [48]byte{3}, 1},
	}}
}

func TestFinalitySeats(t *testing.T) {
	genesis := Hash{1}
	h := SequentiaHeader{Block: BlockRef{10, Hash{2}}, Parent: Hash{3}}
	proof := FinalityProof{Block: h.Block, Parent: h.Parent, Epoch: 8, Signature: [96]byte{1}}
	const max = ^uint64(0)
	for _, c := range []struct {
		name    string
		seats   []uint64
		signers []uint32
		ok      bool
	}{
		{"125 of 250", []uint64{125, 1, 124}, []uint32{1}, false},
		{"126 of 250", []uint64{125, 1, 124}, []uint32{2, 1}, true},
		{"20 of 40", []uint64{20, 1, 19}, []uint32{1}, false},
		{"21 of 40", []uint64{20, 1, 19}, []uint32{1, 2}, true},
		{"2 of 3", []uint64{1, 1, 1}, []uint32{1, 2}, false},
		{"3 of 3", []uint64{1, 1, 1}, []uint32{1, 2, 3}, true},
		{"1 of 1", []uint64{1}, []uint32{1}, true},
		{"overflow quorum", []uint64{max, max, 1}, []uint32{1, 3}, false},
		{"overflow signed", []uint64{max, max, 2}, []uint32{1, 3}, true},
		{"no votes", []uint64{1, 1, 1}, nil, false},
		{"duplicate vote", []uint64{1, 1, 1}, []uint32{1, 1, 2}, false},
		{"unknown voter", []uint64{1, 1, 1}, []uint32{1, 2, 9}, false},
		{"zero seat signer", []uint64{0, 1, 1}, []uint32{1, 2, 3}, false},
		{"zero seat non-signer", []uint64{1, 1, 0}, []uint32{1, 2}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			set := committee()
			set.Validators = set.Validators[:len(c.seats)]
			for i, seats := range c.seats {
				set.Validators[i].Seats = seats
			}
			proof.Signers = c.signers
			calls := 0
			check := aggregateCheck(func(keys [][48]byte, d Hash, sig [96]byte) error {
				calls++
				if d != FinalityDigest(genesis, 10, 8, h.Block.Hash) || sig != proof.Signature || len(keys) != len(c.signers) {
					t.Fatal("wrong aggregate arguments")
				}
				for i, key := range keys {
					if key != ([48]byte{byte(c.signers[i])}) {
						t.Error("wrong signer key")
					}
				}
				return nil
			})
			err := VerifyFinality(genesis, h, set, proof, check)
			if (err == nil) != c.ok || calls > 1 || (calls == 1) != c.ok {
				t.Errorf("error %v, %d aggregate checks", err, calls)
			}
		})
	}
}

func TestFinalityRefusals(t *testing.T) {
	h := SequentiaHeader{Block: BlockRef{10, Hash{2}}, Parent: Hash{3}}
	g := Hash{1}
	p := FinalityProof{Block: h.Block, Parent: h.Parent, Epoch: 8, Signature: [96]byte{1}, Signers: []uint32{1}}
	refused := errors.New("bad signature")
	check := aggregateCheck(func([][48]byte, Hash, [96]byte) error { return refused })
	if err := VerifyFinality(g, h, committee(), p, check); !errors.Is(err, refused) {
		t.Fatalf("signature failure %v", err)
	}
	if VerifyFinality(g, h, committee(), p, nil) == nil {
		t.Error("nil verifier")
	}
	for name, edit := range map[string]func(*Committee, *FinalityProof){
		"empty":     func(c *Committee, _ *FinalityProof) { c.Validators = nil },
		"id":        func(c *Committee, _ *FinalityProof) { c.Validators[1].ID = 1 },
		"key":       func(c *Committee, _ *FinalityProof) { c.Validators[1].PublicKey = c.Validators[0].PublicKey },
		"null key":  func(c *Committee, _ *FinalityProof) { c.Validators[1].PublicKey = [48]byte{} },
		"signature": func(_ *Committee, p *FinalityProof) { p.Signature = [96]byte{} },
		"epoch":     func(_ *Committee, p *FinalityProof) { p.Epoch++ },
		"parent":    func(_ *Committee, p *FinalityProof) { p.Parent[0]++ },
		"hash":      func(_ *Committee, p *FinalityProof) { p.Block.Hash[0]++ },
		"height":    func(_ *Committee, p *FinalityProof) { p.Block.Height++ },
	} {
		t.Run(name, func(t *testing.T) {
			set, proof := committee(), p
			edit(&set, &proof)
			if err := VerifyFinality(g, h, set, proof, check); err == nil || errors.Is(err, refused) {
				t.Errorf("got %v", err)
			}
		})
	}
}

func TestSequentiaQuorum(t *testing.T) {
	h := SequentiaHeader{Block: BlockRef{10, Hash{2}}, Anchor: Anchor{100, Hash{3}}}
	p := SequentiaPeer{Block: h.Block, Tip: h.Block, Anchor: h.Anchor}
	peers := []SequentiaPeer{p, p, p, p}
	for i := range peers {
		peers[i].PeerID = string(rune('a' + i))
	}
	if _, err := VerifySequentiaQuorum(peers, h); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySequentiaQuorum(peers[:2], h); err == nil {
		t.Error("two peers")
	}
	for _, edit := range []func(*SequentiaPeer){
		func(p *SequentiaPeer) { p.Block.Height++ }, func(p *SequentiaPeer) { p.Block.Hash[0]++ },
		func(p *SequentiaPeer) { p.Anchor.Height++ }, func(p *SequentiaPeer) { p.Anchor.Hash[0]++ },
		func(p *SequentiaPeer) { p.PeerID = "a" }, func(p *SequentiaPeer) { p.Tip.Height++ },
	} {
		bad := append([]SequentiaPeer(nil), peers...)
		edit(&bad[3])
		if _, err := VerifySequentiaQuorum(bad, h); err == nil {
			t.Error("ignored dissenting peer")
		}
	}
	peers[0].Tip.Height--
	if _, err := VerifySequentiaQuorum(peers, h); err == nil {
		t.Error("tip below block")
	}
}
