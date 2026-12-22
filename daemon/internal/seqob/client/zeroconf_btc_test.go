package client

import "testing"

// btcLegConfirmedHeight is the confirmation gate. minConf 0 accepts a mempool
// leg and reports a height of tip+1. Cross-chain drivers refuse that count
// unless the caller set AllowZeroConf; this helper still honors the count it
// is given, including zero.
type confOps struct {
	confs int
	tip   int64
}

func (o confOps) BtcConfirmations(string) (int, error) { return o.confs, nil }
func (o confOps) BtcTip() (int64, error)               { return o.tip, nil }

func TestZeroConfAcceptsAMempoolLeg(t *testing.T) {
	ops := confOps{confs: 0, tip: 146_400}
	h, confs, err := btcLegConfirmedHeight(ops, "tx", 0)
	if err != nil {
		t.Fatalf("0-conf must accept an unconfirmed leg, got %v", err)
	}
	if confs != 0 {
		t.Fatalf("confs = %d, want 0", confs)
	}
	// An unconfirmed leg will confirm no earlier than the next block.
	if h != ops.tip+1 {
		t.Fatalf("height = %d, want tip+1 = %d", h, ops.tip+1)
	}
}

func TestOneConfStillWaitsForAConfirmation(t *testing.T) {
	ops := confOps{confs: 0, tip: 146_400}
	if _, _, err := btcLegConfirmedHeight(ops, "tx", 1); err == nil {
		t.Fatal("minConf 1 must still refuse an unconfirmed leg")
	}
	confirmed := confOps{confs: 1, tip: 146_400}
	if _, _, err := btcLegConfirmedHeight(confirmed, "tx", 1); err != nil {
		t.Fatalf("a 1-conf leg must satisfy minConf 1: %v", err)
	}
}
