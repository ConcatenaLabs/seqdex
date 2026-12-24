package wallet

import (
	"fmt"
	"math/bits"
	"net/url"
	"strconv"
	"strings"

	"github.com/aejkcs50/seqdex/daemon/pkg/xchain"
)

// exchangeRateScale mirrors the node's exchange_rate_scale (= COIN, 1e8): a fee
// asset's rate is "atoms of the asset equal to one reference unit", i.e. atoms
// of the asset per exchange_rate_scale native atoms. The native (policy) asset
// is valued 1:1 at exactly this scale.
const exchangeRateScale = 100_000_000

// feeRateProvider resolves an asset's open-fee-market exchange rate from the
// node: the integer getfeeexchangerates reports for the asset (atoms-of-asset
// per exchange_rate_scale native atoms). It returns (rate, true) only when the
// asset is fee-eligible (rate > 0); otherwise (0, false).
type feeRateProvider interface {
	FeeExchangeRate(assetHex string) (uint64, bool)
}

// nodeFeeRates reads the open fee-market whitelist from a Sequentia node over
// JSON-RPC (getfeeexchangerates). It reuses pkg/xchain's minimal RPC client so
// the wallet service gains no new RPC dependency.
type nodeFeeRates struct {
	rpc *xchain.RPC
}

// newNodeFeeRates builds a fee-rate provider from a node RPC url of the form
// http://user:pass@host:port. An empty url yields (nil, nil): the open fee
// market is disabled and swaps fall back to the native fee asset.
func newNodeFeeRates(rawURL string) (*nodeFeeRates, error) {
	if rawURL == "" {
		return nil, nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse node rpc url: %w", err)
	}
	port, _ := strconv.Atoi(u.Port())
	pass, _ := u.User.Password()
	return &nodeFeeRates{
		rpc: xchain.NewRPC(u.Hostname(), port, u.User.Username(), pass),
	}, nil
}

// FeeExchangeRate queries getfeeexchangerates and returns the rate for assetHex.
// A node with an asset registry keys the rate map by human LABEL (e.g. "GOLD")
// rather than the asset hex, so we also pull dumpassetlabels (label -> hex) and
// resolve label-keyed entries back to their hex before matching. Any RPC error,
// a missing asset, or a non-positive rate yields (0, false) so callers fall back
// to the native fee asset.
func (n *nodeFeeRates) FeeExchangeRate(assetHex string) (uint64, bool) {
	rate, ok, _ := n.FeeExchangeRateErr(assetHex)
	return rate, ok
}

// feeRateErrProvider is the optional richer form of feeRateProvider: it tells an
// RPC failure ("the node could not be asked") apart from "not listed". The swap
// path refuses to size a fee on the former rather than silently switching assets.
type feeRateErrProvider interface {
	FeeExchangeRateErr(assetHex string) (rate uint64, listed bool, err error)
}

// FeeExchangeRateErr queries the node and reports (rate, listed, err).
func (n *nodeFeeRates) FeeExchangeRateErr(assetHex string) (uint64, bool, error) {
	if n == nil || n.rpc == nil {
		return 0, false, nil
	}
	var rates map[string]int64
	if err := n.rpc.Call(&rates, "getfeeexchangerates"); err != nil {
		return 0, false, err
	}
	want := strings.ToLower(assetHex)
	// Best-effort label -> hex map; nil if the node has no labels (the rate keys
	// are then already hex) or doesn't support the call.
	var labels map[string]string
	_ = n.rpc.Call(&labels, "dumpassetlabels")
	for key, rate := range rates {
		if rate <= 0 {
			continue
		}
		if strings.ToLower(key) == want {
			return uint64(rate), true, nil
		}
		if hexForLabel, ok := labels[key]; ok && strings.ToLower(hexForLabel) == want {
			return uint64(rate), true, nil
		}
	}
	return 0, false, nil
}

// feeExchangeRate returns the open-fee-market rate for asset (atoms-of-asset per
// exchange_rate_scale native atoms) and whether the asset is fee-eligible.
//
// ⚠ THE NATIVE ASSET IS NOT 1:1, and asserting that it is UNDER-PAYS FEES.
//
// This used to return exchange_rate_scale for the native asset unconditionally,
// on the reasoning that the protocol accepted it natively. Two things make that
// wrong now. The node no longer falls back to 1:1 for an UNLISTED policy asset —
// no asset is the reference unit, so an unlisted one is simply not accepted. And
// even when it IS listed, its published rate is its real value in the operator's
// reference unit, which is not 1e8: on the live testnet it is about 3.76e7,
// because one policy-asset unit is worth about 0.376 of a reference unit.
//
// So a caller sizing a fee through a hardcoded 1:1 believed each atom was worth
// 2.66x what the node would credit it. The node's relay test is
// fee_atoms * rate / 1e8 >= minRelayTxFee, so the fee it built cleared the floor
// by only a hair — measured at 1.1x on the live fleet — and any further drift in
// the policy asset's price would have pushed fixed-rate payers under it, giving
// a fleet-wide "min relay fee not met" that looks like network slowness.
//
// The published rate is now the authority for every asset, the native one
// included. The 1:1 assumption survives ONLY as the no-node-RPC fallback, where
// there is no table to consult and the native asset is the sole option.
//
// The third result is set when the node could not be asked at all. That is not
// "unlisted": a transient RPC failure used to make every non-native swap silently
// re-route its fee through the native asset at par from the fee account, the very
// path that under-pays by ~2.66x on the live testnet and that references a
// fee-account UTXO index known to go stale. A caller sizing a fee must refuse on
// err rather than guess.
func (s *Service) feeExchangeRate(asset string) (uint64, bool, error) {
	native := asset == s.staticInfo.GetNativeAsset()
	if s.rates == nil {
		// No fee-market view: the native asset at par is the only thing we can
		// size against, and every other asset is ineligible.
		if native {
			return exchangeRateScale, true, nil
		}
		return 0, false, nil
	}
	var rate uint64
	var ok bool
	if p, has := s.rates.(feeRateErrProvider); has {
		var err error
		if rate, ok, err = p.FeeExchangeRateErr(asset); err != nil {
			return 0, false, fmt.Errorf("fee exchange rates unavailable from the node: %w", err)
		}
	} else {
		rate, ok = s.rates.FeeExchangeRate(asset)
	}
	if ok && rate > 0 {
		return rate, true, nil
	}
	// Unlisted. For the native asset this is a real state the node now enforces
	// (an unlisted policy asset is refused like any other), but refusing to size
	// a fee at all would strand a node whose sidecar is briefly down, so par is
	// the last resort — and only for the native asset, never as a privilege
	// extended to anything else.
	if native {
		return exchangeRateScale, true, nil
	}
	return 0, false, nil
}

// FeeExchangeRate returns the open-fee-market exchange rate for asset (atoms of
// asset per 1e8 native atoms) and whether the asset is fee-eligible.
func (s *Service) FeeExchangeRate(asset string) (uint64, bool, error) {
	return s.feeExchangeRate(asset)
}

// FeeInAsset converts a native-denominated network fee into feeAsset atoms,
// rounding up so the node's native-equivalent check never underpays.
func FeeInAsset(nativeFee, rate uint64) (uint64, error) {
	return feeInAsset(nativeFee, rate)
}

// feeInAsset converts a native-denominated network fee (atoms) into feeAssetNet,
// rounding UP so the native-equivalent the node computes
// (native_equivalent = amount * rate / exchange_rate_scale) never underpays the
// required fee. rate is atoms-of-asset per exchange_rate_scale native atoms; a
// rate equal to exchange_rate_scale (native / 1:1) returns nativeFee unchanged.
// The product is taken in 128 bits; a fee that does not fit 64 bits is an error.
func feeInAsset(nativeFee, rate uint64) (uint64, error) {
	if rate == 0 {
		return nativeFee, nil
	}
	hi, lo := bits.Mul64(nativeFee, exchangeRateScale)
	lo, carry := bits.Add64(lo, rate-1, 0)
	hi += carry
	if hi >= rate {
		return 0, fmt.Errorf(
			"a fee of %d native atoms at rate %d overflows the fee asset", nativeFee, rate,
		)
	}
	q, _ := bits.Div64(hi, lo, rate)
	return q, nil
}
