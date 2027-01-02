package lightverify

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

func displayHex(h Hash) string {
	var rev [32]byte
	for i := range h {
		rev[i] = h[31-i]
	}
	return hex.EncodeToString(rev[:])
}

func testnet4GenesisHeader(t *testing.T) []byte {
	t.Helper()
	return decode(t,
		"01000000"+
			"0000000000000000000000000000000000000000000000000000000000000000"+
			"4e7b2b9128fe0291db0693af2ae418b767e657cd407e80cb1434221eaea7a07a"+
			"046f3566ffff001dbb0c7817")
}

func testnet5GenesisHeader(t *testing.T) []byte {
	t.Helper()
	return decode(t,
		"00c03022"+
			"0000000000000000000000000000000000000000000000000000000000000000"+
			"8de2a6b556ecb56779c34481ede767f09b2ae214f37ab1ad34085b5cb699588c"+
			"91ebf76affff0f1a31913d65")
}

func mineHeaderWithSalt(t *testing.T, parent Hash, bits, timestamp, salt uint32) []byte {
	t.Helper()
	raw := make([]byte, BitcoinHeaderSize)
	binary.LittleEndian.PutUint32(raw[:4], 0x20000000)
	copy(raw[4:36], parent[:])
	binary.LittleEndian.PutUint32(raw[36:40], salt)
	binary.LittleEndian.PutUint32(raw[68:72], timestamp)
	binary.LittleEndian.PutUint32(raw[72:76], bits)
	limit := targetFor(t, bits)
	for n := uint32(0); n < 100_000; n++ {
		binary.LittleEndian.PutUint32(raw[76:80], n)
		if _, err := VerifyPoW(doubleSHA256(raw), bits, limit); err == nil {
			return raw
		}
	}
	t.Fatalf("no test header found for salt=%d bits=%08x", salt, bits)
	return nil
}

func TestBitcoinParentNetworkTestnet5AndTestnet4Unchanged(t *testing.T) {
	if _, err := BitcoinParentNetwork("unknown-net"); err == nil {
		t.Fatal("expected error for unknown Bitcoin parent network")
	}

	// Verify Testnet 4 (BIP 94) parameters remain untouched.
	t4, err := BitcoinParentNetwork("testnet4")
	if err != nil {
		t.Fatalf("BitcoinParentNetwork(testnet4): %v", err)
	}
	if t4.Name != "testnet4" || t4.Magic != 0x1c163f28 || t4.DefaultPort != 48333 ||
		t4.PoWLimitBits != 0x1d00ffff || !t4.AllowMinDifficulty || t4.BIP54Height != 0 {
		t.Fatalf("unexpected testnet4 params: %+v", t4)
	}
	raw4 := testnet4GenesisHeader(t)
	h4, err := ParseBitcoinHeader(raw4)
	if err != nil {
		t.Fatalf("ParseBitcoinHeader(testnet4): %v", err)
	}
	if got := displayHex(h4.Hash()); got != "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043" || h4.Hash() != t4.Genesis.Hash {
		t.Fatalf("testnet4 genesis hash mismatch: got %s", got)
	}
	var cfg4 Config
	t4.Apply(&cfg4)
	if err := VerifyBitcoinChain(cfg4, t4.Genesis, [][]byte{raw4}, t4.Genesis); err != nil {
		t.Fatalf("VerifyBitcoinChain(testnet4 genesis): %v", err)
	}

	// Verify Testnet 5 (BIP 95) opt-in parameters.
	t5, err := BitcoinParentNetwork("testnet5")
	if err != nil {
		t.Fatalf("BitcoinParentNetwork(testnet5): %v", err)
	}
	if t5.Name != "testnet5" || t5.Magic != 0x46495645 || t5.DefaultPort != 18353 ||
		t5.PoWLimitBits != 0x1a0fffff || t5.AllowMinDifficulty || t5.BIP54Height != 1 {
		t.Fatalf("unexpected testnet5 params: %+v", t5)
	}
	wantLimitHex := "0000000000000fffff0000000000000000000000000000000000000000000000"
	var limitBytes [32]byte
	t5.PoWLimit.FillBytes(limitBytes[:])
	if got := hex.EncodeToString(limitBytes[:]); got != wantLimitHex {
		t.Fatalf("testnet5 PoWLimit = %s, want %s", got, wantLimitHex)
	}

	raw5 := testnet5GenesisHeader(t)
	h5, err := ParseBitcoinHeader(raw5)
	if err != nil {
		t.Fatalf("ParseBitcoinHeader(testnet5): %v", err)
	}
	if h5.Version != 0x2230c000 || h5.Timestamp != 1794632593 || h5.Bits != 0x1a0fffff || h5.Nonce != 0x653d9131 {
		t.Fatalf("unexpected testnet5 genesis header fields: %+v", h5)
	}
	if got := displayHex(h5.Hash()); got != "00000000000008c1637e7d3252dc1c333d4546fd6fff6a474b200d674a91d497" || h5.Hash() != t5.Genesis.Hash {
		t.Fatalf("testnet5 genesis hash mismatch: got %s", got)
	}

	var cfg5 Config
	t5.Apply(&cfg5)
	if err := VerifyBitcoinChain(cfg5, t5.Genesis, [][]byte{raw5}, t5.Genesis); err != nil {
		t.Fatalf("VerifyBitcoinChain(testnet5 genesis): %v", err)
	}

	// Difficulty-1 (0x1d00ffff) headers must be rejected under Testnet 5 PoWLimit.
	if _, err := VerifyPoW(h4.Hash(), 0x1d00ffff, cfg5.PoWLimit); err == nil {
		t.Fatal("testnet5 accepted a 0x1d00ffff difficulty-1 target exceeding 0x1a0fffff")
	}

	// The >20-minute minimum-difficulty drop allowed on Testnet 4 must fail on Testnet 5.
	const realBits, easyLimitBits = 0x20100000, 0x207fffff
	base := mineHeaderWithSalt(t, Hash{}, realBits, 10_000, 1)
	start := BlockRef{Height: 100, Hash: doubleSHA256(base)}
	delayedMinDiff := mineHeaderWithSalt(t, start.Hash, easyLimitBits, 10_000+1201, 2)
	tip := BlockRef{Height: 101, Hash: doubleSHA256(delayedMinDiff)}

	t4Sim := Config{Checkpoint: start, PoWLimit: targetFor(t, easyLimitBits), AllowMinDifficulty: t4.AllowMinDifficulty, BIP54Height: t4.BIP54Height}
	if err := VerifyBitcoinChain(t4Sim, tip, [][]byte{base, delayedMinDiff}); err != nil {
		t.Fatalf("testnet4 rule rejected valid >20m min-diff header: %v", err)
	}
	t5Sim := Config{Checkpoint: start, PoWLimit: targetFor(t, easyLimitBits), AllowMinDifficulty: t5.AllowMinDifficulty, BIP54Height: t5.BIP54Height}
	if err := VerifyBitcoinChain(t5Sim, tip, [][]byte{base, delayedMinDiff}); err == nil {
		t.Fatal("testnet5 rule accepted a 20-minute min-difficulty exception block")
	}
}

func TestBIP54HeaderRulesFromHeightOne(t *testing.T) {
	const bits = 0x207fffff
	limit := targetFor(t, bits)

	// 1. Retarget boundary height % 2016 == 0: T_2016 >= T_2015 - 7200.
	h2015 := mineHeaderWithSalt(t, Hash{}, bits, 50_000, 1)
	start2015 := BlockRef{Height: 2015, Hash: doubleSHA256(h2015)}

	okBoundary := mineHeaderWithSalt(t, start2015.Hash, bits, 50_000-7200, 2)
	badBoundary := mineHeaderWithSalt(t, start2015.Hash, bits, 50_000-7201, 3)

	cfgBIP54 := Config{Checkpoint: start2015, PoWLimit: limit, BIP54Height: 1}
	if err := VerifyBitcoinChain(cfgBIP54, BlockRef{Height: 2016, Hash: doubleSHA256(okBoundary)}, [][]byte{h2015, okBoundary}); err != nil {
		t.Fatalf("BIP 54 rejected exact -7200s boundary: %v", err)
	}
	if err := VerifyBitcoinChain(cfgBIP54, BlockRef{Height: 2016, Hash: doubleSHA256(badBoundary)}, [][]byte{h2015, badBoundary}); err == nil || !strings.Contains(err.Error(), "BIP 54") {
		t.Fatalf("BIP 54 failed to reject -7201s timewarp regression at retarget: %v", err)
	}
	// Exact activation height boundary at height 2016: active at BIP54Height=2016, inactive at 2017.
	cfgAt2016 := Config{Checkpoint: start2015, PoWLimit: limit, BIP54Height: 2016}
	if err := VerifyBitcoinChain(cfgAt2016, BlockRef{Height: 2016, Hash: doubleSHA256(badBoundary)}, [][]byte{h2015, badBoundary}); err == nil || !strings.Contains(err.Error(), "BIP 54") {
		t.Fatalf("BIP54Height=2016 failed to enforce retarget rule at height 2016: %v", err)
	}
	cfgAt2017 := Config{Checkpoint: start2015, PoWLimit: limit, BIP54Height: 2017}
	if err := VerifyBitcoinChain(cfgAt2017, BlockRef{Height: 2016, Hash: doubleSHA256(badBoundary)}, [][]byte{h2015, badBoundary}); err != nil {
		t.Fatalf("BIP54Height=2017 unexpectedly enforced retarget rule at height 2016: %v", err)
	}
	// With BIP54Height == 0 (Testnet 4 / Mainnet default), the same header is not rejected by BIP 54.
	cfgPreBIP54 := Config{Checkpoint: start2015, PoWLimit: limit, BIP54Height: 0}
	if err := VerifyBitcoinChain(cfgPreBIP54, BlockRef{Height: 2016, Hash: doubleSHA256(badBoundary)}, [][]byte{h2015, badBoundary}); err != nil {
		t.Fatalf("BIP54Height=0 unexpectedly enforced BIP 54: %v", err)
	}

	// 2. Full 2016-block period from genesis (height 0..2015): T_2015 >= T_0.
	const periodStartTS = uint32(100_000)
	headers := make([][]byte, 2016)
	var parent Hash
	for h := uint32(0); h < 2015; h++ {
		raw := mineHeaderWithSalt(t, parent, bits, periodStartTS+h, h)
		headers[h] = raw
		parent = doubleSHA256(raw)
	}
	genesisRef := BlockRef{Height: 0, Hash: doubleSHA256(headers[0])}
	cfgPeriod := Config{Checkpoint: genesisRef, PoWLimit: limit, BIP54Height: 1}

	// T_2015 < T_0 violates BIP 54.
	badEnd := mineHeaderWithSalt(t, parent, bits, periodStartTS-1, 9999)
	headers[2015] = badEnd
	if err := VerifyBitcoinChain(cfgPeriod, BlockRef{Height: 2015, Hash: doubleSHA256(badEnd)}, headers); err == nil || !strings.Contains(err.Error(), "BIP 54") {
		t.Fatalf("BIP 54 failed to reject T_2015 < T_0: %v", err)
	}
	// Exact activation height boundary at height 2015: active at BIP54Height=2015, inactive at 2016.
	cfgEndAt2015 := Config{Checkpoint: genesisRef, PoWLimit: limit, BIP54Height: 2015}
	if err := VerifyBitcoinChain(cfgEndAt2015, BlockRef{Height: 2015, Hash: doubleSHA256(badEnd)}, headers); err == nil || !strings.Contains(err.Error(), "BIP 54") {
		t.Fatalf("BIP54Height=2015 failed to enforce period-end rule at height 2015: %v", err)
	}
	cfgEndAt2016 := Config{Checkpoint: genesisRef, PoWLimit: limit, BIP54Height: 2016}
	if err := VerifyBitcoinChain(cfgEndAt2016, BlockRef{Height: 2015, Hash: doubleSHA256(badEnd)}, headers); err != nil {
		t.Fatalf("BIP54Height=2016 unexpectedly enforced period-end rule at height 2015: %v", err)
	}

	// T_2015 == T_0 satisfies BIP 54.
	okEnd := mineHeaderWithSalt(t, parent, bits, periodStartTS, 10000)
	headers[2015] = okEnd
	if err := VerifyBitcoinChain(cfgPeriod, BlockRef{Height: 2015, Hash: doubleSHA256(okEnd)}, headers); err != nil {
		t.Fatalf("BIP 54 rejected T_2015 == T_0: %v", err)
	}

	// 3. Mid-period checkpoint crossing height 2015 without period-start ancestor fails closed.
	midStart := BlockRef{Height: 2014, Hash: doubleSHA256(headers[2014])}
	cfgMidFailClosed := Config{Checkpoint: midStart, PoWLimit: limit, BIP54Height: 1}
	if err := VerifyBitcoinChain(cfgMidFailClosed, BlockRef{Height: 2015, Hash: doubleSHA256(okEnd)}, headers[2014:2016]); err == nil || !strings.Contains(err.Error(), "requires period-start ancestor") {
		t.Fatalf("expected mid-period checkpoint crossing height 2015 to fail closed, got: %v", err)
	}
	// If BIP 54 activates after 2015 (BIP54Height=2016), crossing 2015 from mid-period is permitted.
	cfgMidBeforeActivation := Config{Checkpoint: midStart, PoWLimit: limit, BIP54Height: 2016}
	if err := VerifyBitcoinChain(cfgMidBeforeActivation, BlockRef{Height: 2015, Hash: doubleSHA256(okEnd)}, headers[2014:2016]); err != nil {
		t.Fatalf("mid-period checkpoint before BIP54Height=2016 unexpectedly failed: %v", err)
	}
}

func TestBitcoinChainReorgStormChaos(t *testing.T) {
	const bits = 0x207fffff
	limit := targetFor(t, bits)

	// 1. Rapid 25-block parent height burst without MTP advance (constant timestamp).
	t.Run("rapid_height_burst_without_mtp_advance", func(t *testing.T) {
		const stalledTS = uint32(1_795_000_000)
		const burstLen = 25
		headers := make([][]byte, burstLen)
		refs := make([]BlockRef, burstLen)
		var parent Hash
		for i := 0; i < burstLen; i++ {
			raw := mineHeaderWithSalt(t, parent, bits, stalledTS, uint32(100+i))
			parent = doubleSHA256(raw)
			headers[i] = raw
			refs[i] = BlockRef{Height: 500 + uint32(i), Hash: parent}
		}
		cfg := Config{Checkpoint: refs[0], PoWLimit: limit, BIP54Height: 1}
		if err := VerifyBitcoinChain(cfg, refs[burstLen-1], headers, refs[0], refs[12], refs[burstLen-1]); err != nil {
			t.Fatalf("VerifyBitcoinChain failed across flat-timestamp height burst: %v", err)
		}
	})

	// 2. Equal-height rival parent-chain tips.
	t.Run("equal_height_rival_tips", func(t *testing.T) {
		rootRaw := mineHeaderWithSalt(t, Hash{}, bits, 1_795_010_000, 1)
		rootRef := BlockRef{Height: 1000, Hash: doubleSHA256(rootRaw)}

		branchA := make([][]byte, 7)
		branchB := make([][]byte, 7)
		refsA := make([]BlockRef, 7)
		refsB := make([]BlockRef, 7)
		branchA[0], branchB[0] = rootRaw, rootRaw
		refsA[0], refsB[0] = rootRef, rootRef
		for i := 1; i < 7; i++ {
			rawA := mineHeaderWithSalt(t, refsA[i-1].Hash, bits, 1_795_010_000+uint32(i*600), uint32(1000+i))
			rawB := mineHeaderWithSalt(t, refsB[i-1].Hash, bits, 1_795_010_000+uint32(i*600), uint32(2000+i))
			branchA[i], refsA[i] = rawA, BlockRef{Height: 1000 + uint32(i), Hash: doubleSHA256(rawA)}
			branchB[i], refsB[i] = rawB, BlockRef{Height: 1000 + uint32(i), Hash: doubleSHA256(rawB)}
		}
		tipA, tipB := refsA[6], refsB[6]
		if tipA.Height != tipB.Height || tipA.Hash == tipB.Hash {
			t.Fatal("rival tips must have equal height and distinct hashes")
		}

		// Split peer observations across equal-height rival tips must fail quorum.
		splitPeers := []BitcoinPeer{
			{PeerID: "btc-1", Anchor: refsA[2], Tip: tipA},
			{PeerID: "btc-2", Anchor: refsA[2], Tip: tipB},
		}
		if _, err := VerifyBitcoinQuorum(splitPeers, refsA[2]); err == nil {
			t.Fatal("VerifyBitcoinQuorum accepted split peers on equal-height rival tips")
		}

		// Anchor committed on branch A fails verification against equal-height branch B.
		cfg := Config{Checkpoint: rootRef, PoWLimit: limit, BIP54Height: 1}
		if err := VerifyBitcoinChain(cfg, tipA, branchA, refsA[2]); err != nil {
			t.Fatalf("branch A verification failed: %v", err)
		}
		if err := VerifyBitcoinChain(cfg, tipB, branchB, refsA[2]); err == nil {
			t.Fatal("branch B accepted an anchor committed on rival branch A")
		}
	})

	// 3. Deep 6..20-block parent-chain reorgs mid-flight.
	for _, reorgDepth := range []uint32{6, 12, 20} {
		t.Run("deep_reorg_"+string(rune('0'+reorgDepth/10))+string(rune('0'+reorgDepth%10)), func(t *testing.T) {
			total := int(reorgDepth) + 3 // checkpoint..forkPoint (index 2), then reorgDepth blocks
			branchA := make([][]byte, total)
			branchB := make([][]byte, total+2) // winning branch extends 2 blocks past branch A
			refsA := make([]BlockRef, total)
			refsB := make([]BlockRef, total+2)

			var parent Hash
			for i := 0; i <= 2; i++ {
				raw := mineHeaderWithSalt(t, parent, bits, 1_795_020_000+uint32(i*600), uint32(10+i))
				parent = doubleSHA256(raw)
				branchA[i], branchB[i] = raw, raw
				ref := BlockRef{Height: 2016 + uint32(i), Hash: parent}
				refsA[i], refsB[i] = ref, ref
			}
			// Diverge after fork point refsA[2] (height 2018).
			for i := 3; i < total; i++ {
				rawA := mineHeaderWithSalt(t, refsA[i-1].Hash, bits, 1_795_020_000+uint32(i*600), uint32(3000+i))
				refsA[i] = BlockRef{Height: 2016 + uint32(i), Hash: doubleSHA256(rawA)}
				branchA[i] = rawA
			}
			for i := 3; i < total+2; i++ {
				rawB := mineHeaderWithSalt(t, refsB[i-1].Hash, bits, 1_795_020_000+uint32(i*600), uint32(4000+i))
				refsB[i] = BlockRef{Height: 2016 + uint32(i), Hash: doubleSHA256(rawB)}
				branchB[i] = rawB
			}

			cfg := Config{Checkpoint: refsA[0], PoWLimit: limit, BIP54Height: 1}
			// Anchor at refsA[3] (first block after fork) is buried reorgDepth blocks on branch A.
			orphanedAnchor := refsA[3]
			tipA := refsA[total-1]
			if err := CheckAnchorDepth(orphanedAnchor.Height, tipA.Height, reorgDepth); err != nil {
				t.Fatalf("pre-reorg depth check failed: %v", err)
			}
			if err := VerifyBitcoinChain(cfg, tipA, branchA, orphanedAnchor); err != nil {
				t.Fatalf("pre-reorg branch A failed: %v", err)
			}

			// After the reorg to branch B, orphanedAnchor is absent while pre-fork anchor refsA[2] stands.
			tipB := refsB[total+1]
			if err := VerifyBitcoinChain(cfg, tipB, branchB, orphanedAnchor); err == nil {
				t.Fatalf("post-reorg branch B accepted %d-deep orphaned anchor", reorgDepth)
			}
			preForkAnchor := refsA[2]
			if err := VerifyBitcoinChain(cfg, tipB, branchB, preForkAnchor); err != nil {
				t.Fatalf("post-reorg branch B rejected pre-fork anchor: %v", err)
			}
			if err := CheckAnchorDepth(preForkAnchor.Height, tipB.Height, reorgDepth+3); err != nil {
				t.Fatalf("post-reorg pre-fork anchor depth failed: %v", err)
			}
		})
	}
}
