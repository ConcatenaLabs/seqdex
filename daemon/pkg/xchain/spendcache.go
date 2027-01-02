package xchain

import (
	"fmt"
	"strings"
	"sync"

	"golang.org/x/sync/singleflight"
)

// broadcaster is the subset of a chain client a spend needs to reach the network.
type broadcaster interface {
	Broadcast(rawHex string) (string, error)
}

// spendCache makes a claim or refund of one outpoint IDEMPOTENT. Every call used
// to build a fresh transaction to a fresh address and broadcast it; a broadcast
// whose reply was lost (node accepted, HTTP timed out) was then retried with a
// CONFLICTING spend of the same outpoint, which the node rejects, and the caller
// kept believing the claim had failed. The first raw transaction built for an
// (outpoint, kind) is remembered and re-sent on every retry; a node that already
// has it answers with its txid.
type spendCache struct {
	mu        sync.Mutex
	raws      map[string]string // "txid:vout:kind" -> raw hex
	addresses map[string]string
}

// Coalesce concurrent first attempts even when separate Swap instances are
// handling the same wallet and outpoint. Only in-flight lookups are shared.
var spendAddresses singleflight.Group

// address persists the destination in the wallet itself. Passing the label to
// getnewaddress lets a new process recover it even if the reply was lost or
// the spend failed before we had a raw transaction to cache.
func (c *spendCache) address(rpc *RPC, f *FundedHTLC, kind string) (string, error) {
	label := "seqdex-xchain-" + spendKey(strings.ToLower(f.TxID), f.Vout, kind)
	c.mu.Lock()
	addr := c.addresses[label]
	c.mu.Unlock()
	if addr != "" {
		return addr, nil
	}
	key := rpc.url + "\x00" + rpc.wallet + "\x00" + label
	result, err, _ := spendAddresses.Do(key, func() (any, error) {
		return rpc.spendAddress(label)
	})
	if err != nil {
		return "", err
	}
	addr = result.(string)
	c.mu.Lock()
	if c.addresses == nil {
		c.addresses = make(map[string]string)
	}
	c.addresses[label] = addr
	c.mu.Unlock()
	return addr, nil
}

func (rpc *RPC) spendAddress(label string) (string, error) {
	var entries map[string]struct{}
	err := rpc.Call(&entries, "getaddressesbylabel", label)
	// Only a missing label (-11) or an empty result permits allocation.
	// In particular, a transient lookup error must not rotate a destination.
	if err != nil && !IsRPCErrorCode(err, -11) {
		return "", err
	}
	if err == nil && entries == nil {
		return "", fmt.Errorf("invalid getaddressesbylabel response for %s", label)
	}
	// Concurrent allocations can share a label. Pick the smallest owned
	// address so every process seeing the same entries agrees.
	var addr string
	for candidate := range entries {
		// Wallet labels can also refer to external address-book entries.
		var info struct {
			IsMine bool `json:"ismine"`
		}
		if err := rpc.Call(&info, "getaddressinfo", candidate); err != nil {
			return "", err
		}
		if info.IsMine && candidate != "" && (addr == "" || candidate < addr) {
			addr = candidate
		}
	}
	if len(entries) > 0 {
		if addr == "" {
			return "", fmt.Errorf("wallet does not own destination for %s", label)
		}
		return addr, nil
	}
	if err := rpc.Call(&addr, "getnewaddress", label); err != nil {
		return "", err
	}
	if addr == "" {
		return "", fmt.Errorf("empty destination for %s", label)
	}
	return addr, nil
}

// getOrBuild returns the cached raw spend for (outpoint, kind), building and
// caching it at most once.
func (c *spendCache) getOrBuild(txid string, vout uint32, kind string, build func() (string, error)) (string, error) {
	key := spendKey(txid, vout, kind)
	c.mu.Lock()
	if c.raws == nil {
		c.raws = make(map[string]string)
	}
	raw, ok := c.raws[key]
	c.mu.Unlock()
	if !ok {
		var err error
		if raw, err = build(); err != nil {
			return "", err
		}
		c.mu.Lock()
		if prior, race := c.raws[key]; race {
			raw = prior
		} else {
			c.raws[key] = raw
		}
		c.mu.Unlock()
	}
	return raw, nil
}

// once builds the spend at most once and broadcasts whatever was built.
func (c *spendCache) once(b broadcaster, txid string, vout uint32, kind string, build func() (string, error)) (string, error) {
	raw, err := c.getOrBuild(txid, vout, kind, build)
	if err != nil {
		return "", err
	}
	return b.Broadcast(raw)
}

// replace makes raw the spend re-sent for (outpoint, kind) from now on: the
// keeper's fee-bumped replacement, so that a retry re-sends the transaction the
// node holds rather than the one it replaced.
func (c *spendCache) replace(txid string, vout uint32, kind, raw string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.raws == nil {
		c.raws = make(map[string]string)
	}
	c.raws[spendKey(txid, vout, kind)] = raw
}
