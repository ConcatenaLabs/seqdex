package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/aejkcs50/seqdex/daemon/internal/seqob/client"
)

func TestResolveSubAssetMinBTCConf(t *testing.T) {
	cases := []struct {
		name          string
		flagVal       int
		flagSet       bool
		allowZeroConf bool
		want          int
		wantFloorErr  bool
		wantErrSub    string
	}{
		{name: "omitted defaults to 2", flagVal: 1, flagSet: false, want: client.MinBTCLegDepth},
		{name: "explicit 0 rejected", flagVal: 0, flagSet: true, wantFloorErr: true},
		{name: "explicit 1 rejected", flagVal: 1, flagSet: true, wantFloorErr: true},
		{name: "explicit negative rejected", flagVal: -1, flagSet: true, wantErrSub: "negative"},
		{name: "explicit 2 accepted", flagVal: 2, flagSet: true, want: 2},
		{name: "explicit 6 accepted", flagVal: 6, flagSet: true, want: 6},
		{name: "allow-zero-conf rejected even with default", flagVal: 1, flagSet: false, allowZeroConf: true, wantErrSub: "-allow-zero-conf"},
		{name: "allow-zero-conf rejected even with min 2", flagVal: 2, flagSet: true, allowZeroConf: true, wantErrSub: "-allow-zero-conf"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveSubAssetMinBTCConf(tc.flagVal, tc.flagSet, tc.allowZeroConf)
			if tc.wantFloorErr || tc.wantErrSub != "" {
				if err == nil {
					t.Fatalf("resolveSubAssetMinBTCConf(%d, %v, %v) = %d, nil; want error",
						tc.flagVal, tc.flagSet, tc.allowZeroConf, got)
				}
				if tc.wantFloorErr && !errors.Is(err, client.ErrSubAssetMinBTCConf) {
					t.Fatalf("err = %v, want ErrSubAssetMinBTCConf", err)
				}
				if tc.wantErrSub != "" && !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("err = %v, want substring %q", err, tc.wantErrSub)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("resolveSubAssetMinBTCConf(%d, %v, %v) = %d, %v; want %d",
					tc.flagVal, tc.flagSet, tc.allowZeroConf, got, err, tc.want)
			}
		})
	}
}

func TestValidateSubAssetMakerConfig(t *testing.T) {
	for _, bad := range []int{-2, 0, 1} {
		if err := validateSubAssetMakerConfig(subAssetMakerConfig{minBTCConf: bad}); err == nil {
			t.Fatalf("validateSubAssetMakerConfig accepted minBTCConf=%d", bad)
		}
	}
	for _, ok := range []int{2, 3, 6} {
		if err := validateSubAssetMakerConfig(subAssetMakerConfig{minBTCConf: ok}); err != nil {
			t.Fatalf("validateSubAssetMakerConfig rejected minBTCConf=%d: %v", ok, err)
		}
	}
}
