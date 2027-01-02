package perpmakerd

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

// FeedSource supplies immutable snapshots of operator-verified medians.
// Implementations must support simultaneous ticks and fill requests.
type FeedSource interface {
	Snapshot(context.Context) (View, error)
}

// View accepts the same snapshot used by the relay. Bitcoin lock evidence
// is unrelated to perpetual vault contests and is never used for admission.
type View struct {
	Genesis   string                `json:"genesis"`
	ExpiresAt uint64                `json:"expires_at"`
	Feeds     map[int]perpmath.Feed `json:"feeds"`
	Height    uint32                `json:"bitcoin_height,omitempty"`
	Evidence  json.RawMessage       `json:"evidence,omitempty"`
}

type StaticFeed View

func (s StaticFeed) Snapshot(ctx context.Context) (View, error) { return View(s), ctx.Err() }

type FileFeed string

func (path FileFeed) Snapshot(ctx context.Context) (View, error) {
	if err := ctx.Err(); err != nil {
		return View{}, err
	}
	var v View
	err := readJSON(string(path), &v)
	return v, err
}

func (d *Daemon) oracle(ctx context.Context) (perpmath.Oracle, uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	v, err := d.feed.Snapshot(ctx)
	if err != nil {
		return perpmath.Oracle{}, 0, err
	}
	if err = ctx.Err(); err != nil {
		return perpmath.Oracle{}, 0, err
	}
	genesis, err := parseID(v.Genesis)
	if err != nil || genesis != d.policy.Genesis {
		return perpmath.Oracle{}, 0, relaymesh.ErrWrongGenesis
	}
	at := now()
	if v.ExpiresAt <= at {
		return perpmath.Oracle{}, 0, perprelay.ErrExpired
	}
	const maxHorizonSeconds = 10 * 60
	if v.ExpiresAt-at > maxHorizonSeconds {
		return perpmath.Oracle{}, 0, perprelay.ErrTTL
	}
	if len(v.Feeds) != perpmath.MarketCount {
		return perpmath.Oracle{}, 0, perprelay.ErrFeed
	}
	// Funding uses the signed Q32 domain of perpmath.
	limit := new(big.Int).Lsh(new(big.Int).Mul(big.NewInt(10_000_000_000), big.NewInt(10_000_000_000)), 32)
	for id := 0; id < perpmath.MarketCount; id++ {
		f := v.Feeds[id]
		if f.Mark <= 0 || f.Mark > perpmath.MaxPrice || f.TWAP <= 0 || f.TWAP > perpmath.MaxPrice || f.Funding == nil || f.Funding.CmpAbs(limit) > 0 {
			return perpmath.Oracle{}, 0, fmt.Errorf("market %d: %w", id, perprelay.ErrFeed)
		}
	}
	return perpmath.Oracle{Feeds: v.Feeds}, v.ExpiresAt, nil
}
