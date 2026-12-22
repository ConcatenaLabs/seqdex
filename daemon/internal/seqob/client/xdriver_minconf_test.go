package client

import (
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

func TestNormalizeMinBTCConf(t *testing.T) {
	cases := []struct {
		name      string
		min       int
		allowZero bool
		want      int
		wantErr   string
		zeroConf  bool
	}{
		{name: "negative", min: -1, wantErr: "negative"},
		{name: "zero refused", min: 0, zeroConf: true},
		{name: "zero opted in", min: 0, allowZero: true, want: 0},
		{name: "one", min: 1, want: 1},
		{name: "one with opt-in stays one", min: 1, allowZero: true, want: 1},
		{name: "deeper", min: 6, want: 6},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeMinBTCConf(tc.min, tc.allowZero)
			if tc.wantErr != "" || tc.zeroConf {
				if err == nil || (tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr)) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				if tc.zeroConf && !errors.Is(err, ErrZeroConfBTC) {
					t.Fatalf("err = %v, want ErrZeroConfBTC", err)
				}
				if tc.wantErr != "" && errors.Is(err, ErrZeroConfBTC) {
					t.Fatalf("negative count must not be ErrZeroConfBTC: %v", err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("normalize(%d, %v) = %d, %v; want %d", tc.min, tc.allowZero, got, err, tc.want)
			}
		})
	}
}

func TestCrossDriversRefuseZeroConf(t *testing.T) {
	_, _, tp, mp := forwardFixture(t)
	tp.MinBTCConf, tp.AllowZeroConf = 0, false
	if _, err := RunTakerForward(tp, nil, nil); !errors.Is(err, ErrZeroConfBTC) {
		t.Fatalf("taker forward: %v", err)
	}
	mp.MinBTCConf, mp.AllowZeroConf = 0, false
	if _, err := RunMakerForward(mp, nil, nil); !errors.Is(err, ErrZeroConfBTC) {
		t.Fatalf("maker forward: %v", err)
	}

	_, _, rtp, rmp := reverseFixture(t)
	rtp.MinBTCConf, rtp.AllowZeroConf = 0, false
	if _, err := RunTakerReverse(rtp, nil, nil); !errors.Is(err, ErrZeroConfBTC) {
		t.Fatalf("taker reverse: %v", err)
	}
	rmp.MinBTCConf, rmp.AllowZeroConf = 0, false
	if _, err := RunMakerReverse(rmp, nil, nil); !errors.Is(err, ErrZeroConfBTC) {
		t.Fatalf("maker reverse: %v", err)
	}
}

func TestCrossDriversRejectNegativeConf(t *testing.T) {
	_, _, tp, _ := forwardFixture(t)
	tp.MinBTCConf = -4
	_, err := RunTakerForward(tp, nil, nil)
	if err == nil || errors.Is(err, ErrZeroConfBTC) || !strings.Contains(err.Error(), "negative") {
		t.Fatalf("taker forward: %v", err)
	}
	_, _, _, rmp := reverseFixture(t)
	rmp.MinBTCConf = -2
	_, err = RunMakerReverse(rmp, nil, nil)
	if err == nil || errors.Is(err, ErrZeroConfBTC) || !strings.Contains(err.Error(), "negative") {
		t.Fatalf("maker reverse: %v", err)
	}
}

func TestForwardZeroConfOptInVerifiesAtZero(t *testing.T) {
	st, net, tp, mp := forwardFixture(t)
	tp.MinBTCConf, tp.AllowZeroConf = 0, true
	mp.MinBTCConf, mp.AllowZeroConf = 0, true

	var (
		wg   sync.WaitGroup
		mres *MakerForwardResult
		merr error
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		mres, merr = RunMakerForward(mp, net.toMaker, net.makerSend)
	}()
	tres, terr := RunTakerForward(tp, net.takerSend, net.takerRecv)
	if terr != nil {
		t.Fatalf("taker: %v", terr)
	}
	wg.Wait()
	if merr != nil {
		t.Fatalf("maker: %v", merr)
	}
	if tres.SeqClaimTxid == "" || mres.BtcClaimTxid == "" {
		t.Fatalf("opt-in swap did not settle: taker %+v maker %+v", tres, mres)
	}
	st.mu.Lock()
	seen := append([]int(nil), st.seenMinConf...)
	st.mu.Unlock()
	if len(seen) < 2 {
		t.Fatalf("VerifyBTCLeg calls = %v, want the initial check and the re-verify", seen)
	}
	for _, c := range seen {
		if c != 0 {
			t.Fatalf("VerifyBTCLeg minConf = %v, want every call at 0", seen)
		}
	}
}

func TestReverseZeroConfOptInVerifiesAtZero(t *testing.T) {
	st, net, tp, mp := reverseFixture(t)
	tp.MinBTCConf, tp.AllowZeroConf = 0, true
	mp.MinBTCConf, mp.AllowZeroConf = 0, true

	var (
		wg   sync.WaitGroup
		merr error
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, merr = RunMakerReverse(mp, net.toMaker, net.makerSend)
	}()
	tres, terr := RunTakerReverse(tp, net.takerSend, net.takerRecv)
	if terr != nil {
		t.Fatalf("taker: %v", terr)
	}
	wg.Wait()
	if merr != nil {
		t.Fatalf("maker: %v", merr)
	}
	if tres.BtcClaimTxid == "" {
		t.Fatalf("opt-in reverse did not claim BTC: %+v", tres)
	}
	st.mu.Lock()
	seen := append([]int(nil), st.seenMinConf...)
	st.mu.Unlock()
	if len(seen) == 0 {
		t.Fatal("taker never verified the maker BTC leg")
	}
	for _, c := range seen {
		if c != 0 {
			t.Fatalf("VerifyBTCLeg minConf = %v, want 0", seen)
		}
	}
}

// An in-flight reverse resume with an unset confirmation count must not treat
// that as permission to claim against a mempool funding. It waits for one
// confirmation, gives up, and refunds.
func TestResumeMakerReverseZeroConfDoesNotClaim(t *testing.T) {
	secret := make([]byte, 32)
	secret[0] = 8
	h := sha256.Sum256(secret)
	st := &fakeChainState{btcTip: 2100, seqTip: 8000, btcConfs: map[string]int{"btc-htlc": 0}}
	ops := (&fakeOps{st: st, hashH: h[:]}).withSecret(secret)
	res, err := ResumeMakerReverse(MakerReverseResumeParams{
		Ops:          ops,
		BtcLeg:       &xchain.LegLock{Script: []byte("btc"), Funded: &xchain.FundedHTLC{TxID: "btc-htlc", Vout: 0, Amount: 25000}, Locktime: 2100},
		SeqLeg:       &xchain.LegLock{Script: []byte("seq"), Funded: &xchain.FundedHTLC{TxID: "seq-htlc", Vout: 1, Amount: 5000000, AssetID: testAsset}, Locktime: 8240},
		SeqBlockHash: "seq-block-hash",
		Secret:       secret,
		HashH:        h[:],
		SeqClaimKey:  mustKey(t),
		BtcRefundKey: mustKey(t),
		BtcLocktime:  2100,
		SeqLocktime:  8240,
		AssetHex:     testAsset,
		BtcAmount:    25000,
		SeqAmount:    5000000,
		MinBTCConf:   0,
		Timing:       XcTiming{Poll: time.Millisecond, BtcConfWait: 20 * time.Millisecond},
	})
	if res == nil {
		t.Fatalf("resume returned no result: %v", err)
	}
	if res.SeqClaimTxid != "" || res.Settled {
		t.Fatalf("resume claimed an unconfirmed leg: %+v", res)
	}
	if res.BtcRefundTx != "btc-refund" || !errors.Is(err, ErrXcRefunded) {
		t.Fatalf("resume did not refund: %v %+v", err, res)
	}
}
