// Package posfinality interprets the PoS fields of a Sequentia block header.
package posfinality

// Header preserves absent and null fields, including an unknown legacy verdict.
type Header struct {
	PosCertified       *bool   `json:"poscertified"`
	PosFinal           *bool   `json:"posfinal"`
	AnchorStatus       *string `json:"anchorstatus"`
	UnresolvedConflict *bool   `json:"unresolvedconflict"`
	ChainOperational   *bool   `json:"chain_operational"`
	AnchorDepth        *int64  `json:"anchordepth"`
	ProofHeight        *int64  `json:"proofheight"`
}

// Verdict reports whether the block is final and whether a verdict is available.
// Explicit proofs already cover descendants' votes. Header anchorstatus is
// independent of the live "ok" status returned by getanchorstatus.
func (h Header) Verdict() (final, present bool) {
	if h.PosFinal != nil {
		return *h.PosFinal &&
			h.AnchorStatus != nil && *h.AnchorStatus == "standing" &&
			h.UnresolvedConflict != nil && !*h.UnresolvedConflict &&
			h.ChainOperational != nil && *h.ChainOperational &&
			(h.AnchorDepth == nil || *h.AnchorDepth >= 0), true
	}
	if h.PosCertified != nil {
		return *h.PosCertified, true
	}
	return false, false
}
