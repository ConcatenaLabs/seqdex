package confbook

import (
	"strings"
	"sync"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/seqnet"
)

const (
	DisconnectTimeout           = 90 * time.Second
	ErrOffer          Rejection = "invalid maker offer or blinding address"
	ErrSupervised     Rejection = "supervised asset in confidential market"
)

// Offer is supplied after authentication of the maker's signed envelope.
type Offer struct {
	ID              string
	BlindingAddress string
	Supervised      bool
}

// BlindingKey extracts the compressed key from a Sequentia Blech32 v0
// or Blech32m v1 address.
func BlindingKey(address string) (Point, error) {
	var key Point
	// The longest encoding has "tsqb1" or "bcrt1", version, 104 data symbols (a
	// 33-byte key and 32-byte program) and a 12-symbol checksum.
	if len(address) > 5+1+104+12 {
		return key, ErrOffer
	}
	bl, err := seqnet.DecodeBlech32(address)
	if err != nil || bl.Version > 1 || !(len(bl.Program) == 32 || bl.Version == 0 && len(bl.Program) == 20) {
		return key, ErrOffer
	}
	switch bl.Prefix {
	case seqnet.SequentiaMainnet.Blech32, seqnet.SequentiaTestnet.Blech32, seqnet.SequentiaRegtest.Blech32:
	default:
		return key, ErrOffer
	}
	copy(key[:], bl.PublicKey)
	if _, err := parse(key); err != nil {
		return Point{}, ErrOffer
	}
	return key, nil
}

type listing struct {
	Offer
	offline bool
	since   time.Time
}

// Registry's zero value is ready for use. A disconnected offer is hidden
// immediately but retained for reconnection until the eviction deadline.
type Registry struct {
	mu     sync.Mutex
	offers map[string]listing
}

// Register also handles reconnection with a newly authenticated envelope.
func (r *Registry) Register(o Offer) error {
	if o.Supervised {
		return ErrSupervised
	}
	if _, err := BlindingKey(o.BlindingAddress); err != nil || strings.TrimSpace(o.ID) == "" {
		return ErrOffer
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.offers == nil {
		r.offers = make(map[string]listing)
	}
	r.offers[o.ID] = listing{Offer: o}
	return nil
}

func (r *Registry) Active(id string) (Offer, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	o, ok := r.offers[id]
	if !ok || o.offline {
		return Offer{}, false
	}
	return o.Offer, true
}

func (r *Registry) Disconnect(id string, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if o, ok := r.offers[id]; ok && !o.offline {
		o.offline, o.since = true, now
		r.offers[id] = o
	}
}

func (r *Registry) EvictStale(now time.Time) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	count := 0
	for id, o := range r.offers {
		if o.offline && now.Sub(o.since) >= DisconnectTimeout {
			delete(r.offers, id)
			count++
		}
	}
	return count
}
