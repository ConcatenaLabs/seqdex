package relayp2p

import (
	"container/list"
	"crypto/sha256"
	"math"
	"sync"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
)

const (
	// duplicateFactor is how many duplicates a peer may send for each record of
	// its budget. In a healthy mesh every neighbor delivers every record once.
	duplicateFactor = 4
	maxSeen         = 16384
)

// seenTTL is as long as GossipSub remembers a message ID, in seconds.
var seenTTL = uint64(pubsub.TimeCacheDuration / time.Second)

// seenCache remembers the gossip encodings of envelopes that were stored lately.
// Only stored envelopes enter it: they have a valid signature and are charged to
// their maker, so neither forgeries nor replays can push others out. It is bounded
// in size and age, and forgetting an entry only means that the next copy is
// charged like a new record.
type seenCache struct {
	mu    sync.Mutex
	max   int
	ttl   uint64
	byKey map[[32]byte]struct{}
	order *list.List // of seenEntry, oldest first
}

type seenEntry struct {
	key     [32]byte
	expires uint64
}

func newSeenCache(max int, ttl uint64) *seenCache {
	return &seenCache{max: max, ttl: ttl, byKey: make(map[[32]byte]struct{}), order: list.New()}
}

func (c *seenCache) prune(now uint64) {
	for el := c.order.Front(); el != nil; el = c.order.Front() {
		e := el.Value.(seenEntry)
		if e.expires > now && len(c.byKey) <= c.max {
			return
		}
		c.order.Remove(el)
		delete(c.byKey, e.key)
	}
}

func (c *seenCache) add(key [32]byte, now uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(now) // an expired entry must not stand in for a new one
	if _, ok := c.byKey[key]; !ok {
		c.byKey[key] = struct{}{}
		c.order.PushBack(seenEntry{key, now + c.ttl})
	}
	c.prune(now)
}

func (c *seenCache) has(key [32]byte, now uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(now)
	_, ok := c.byKey[key]
	return ok
}

// gossipBudget is how many publishes, duplicates included, a peer may send for a
// budget of new records.
func gossipBudget(records int) int {
	return min(records, math.MaxInt/(1+duplicateFactor)) * (1 + duplicateFactor)
}

// put stores an envelope and remembers its gossip encoding, given in parts.
func (m *Mesh) put(e *relaymesh.Envelope, encoding ...[]byte) error {
	if _, err := m.store.Put(e, now()); err != nil {
		return err
	}
	h := sha256.New()
	for _, part := range encoding {
		h.Write(part)
	}
	m.seen.add([32]byte(h.Sum(nil)), now())
	return nil
}
