package covfill

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// coinDecimals is the fixed point of every amount the node prints.
const coinDecimals = 8

// parseAtoms converts an amount exactly as the node prints it, a bare JSON
// number of coins with at most 8 decimals, to integer atoms. It works on the
// digits alone: a float64 is exact only up to 2^53 atoms. Anything else (a quoted
// string, null, a sign, an exponent, a ninth decimal, more than an int64 of
// atoms) is an error, never a rounded or zero amount.
func parseAtoms(raw json.RawMessage) (int64, error) {
	s := string(raw)
	whole, frac, point := strings.Cut(s, ".")
	if !isDigits(whole) || (len(whole) > 1 && whole[0] == '0') || (point && !isDigits(frac)) {
		return 0, fmt.Errorf("amount %q is not a plain non-negative decimal number", s)
	}
	if len(frac) > coinDecimals {
		return 0, fmt.Errorf("amount %q has more than %d decimals", s, coinDecimals)
	}
	atoms, err := strconv.ParseInt(whole+frac+strings.Repeat("0", coinDecimals-len(frac)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("amount %q overflows int64 atoms", s)
	}
	return atoms, nil
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}
