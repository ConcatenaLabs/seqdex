package main

import (
	"testing"
	"time"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/client"
)

func TestBuildRestrictedDvPOfferMinAnchorDepth(t *testing.T) {
	var policyX [32]byte
	policyX[0] = 0x42
	assetB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	assetA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	for _, tc := range []struct {
		name       string
		configured uint32
		want       uint32
	}{
		{"zero floors at default", 0, client.DefaultDvPAnchorDepth},
		{"one floors at default", 1, client.DefaultDvPAnchorDepth},
		{"default kept", client.DefaultDvPAnchorDepth, client.DefaultDvPAnchorDepth},
		{"higher depth preserved", 6, 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := restrictedMakerConfig{
				cross: crossMakerConfig{
					asset:     assetA,
					side:      "buy",
					assetAmt:  100,
					btcAmt:    20_000_000,
					expiry:    time.Hour,
					minAnchor: tc.configured,
				},
				policyServer: "http://127.0.0.1:8080",
				aid:          "maker-aid",
			}
			o := buildRestrictedDvPOffer(cfg, assetB, "ert1qtest", policyX)
			if got := o.GetMinAnchorDepth(); got != tc.want {
				t.Fatalf("offer MinAnchorDepth = %d, want %d", got, tc.want)
			}
			if got := restrictedDvPMinAnchorDepth(cfg.cross.minAnchor); got != tc.want {
				t.Fatalf("restrictedDvPMinAnchorDepth(%d) = %d, want %d", tc.configured, got, tc.want)
			}
		})
	}
}
