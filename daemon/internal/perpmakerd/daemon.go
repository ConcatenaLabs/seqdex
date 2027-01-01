package perpmakerd

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/aejkcs50/seqdex/daemon/pkg/perpmaker"
	"github.com/aejkcs50/seqdex/daemon/pkg/perpmath"
	"github.com/aejkcs50/seqdex/daemon/pkg/perprelay"
	"github.com/aejkcs50/seqdex/daemon/pkg/relaymesh"
)

type Options struct {
	Feed        FeedSource
	Observer    ChainObserver
	Broadcaster Broadcaster
	Logger      *slog.Logger
}

type Daemon struct {
	cfg             Config
	signer          signer
	policy          perprelay.Policy
	client          *Client
	feed            FeedSource
	timeout         time.Duration
	log             *slog.Logger
	watch           challenger
	engine          *perpmaker.Engine
	vaultID, trader [32]byte

	publishMu sync.Mutex
	offer     perprelay.ClearingVaultOffer
	// Admission can run during HTTP calls. Only acknowledged quotes may fill.
	mu   sync.Mutex
	live map[[32]byte]uint64
}

func now() uint64 { return uint64(time.Now().Unix()) }

func New(c Config, opts Options) (*Daemon, error) {
	if err := c.validateParams(); err != nil {
		return nil, err
	}
	s, err := loadSigner(c.SignerKeyPath)
	if err != nil {
		return nil, err
	}
	genesis, _ := parseID(c.Genesis)
	asset, _ := parseID(c.SettleAsset)
	if opts.Feed == nil {
		if c.OracleFile == "" {
			return nil, errors.New("oracle_file or feed source required")
		}
		opts.Feed = FileFeed(c.OracleFile)
	}
	if opts.Observer == nil && c.ChainFile != "" {
		opts.Observer = FileObserver(c.ChainFile)
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	policy := perprelay.Policy{Genesis: genesis, Verifier: relaymesh.VerifierFunc(verify), MaxTTL: c.TTLSeconds}
	tower, err := perprelay.NewWatchtower(genesis, perprelay.SchnorrCosig{Verifier: policy.Verifier})
	if err != nil {
		return nil, err
	}
	engine, err := perpmaker.NewEngine(c.engineConfig(genesis, s.public))
	if err != nil {
		return nil, err
	}
	client, err := NewClient(c.RelayURL, c.timeout())
	if err != nil {
		return nil, err
	}
	v, state, trader, err := c.vault(s.public)
	if err != nil {
		return nil, err
	}
	if err = engine.OpenVault(v, state); err != nil {
		return nil, err
	}
	d := &Daemon{
		vaultID: v.Domain.VaultID, trader: trader,
		cfg: c, signer: s, policy: policy, client: client, feed: opts.Feed, timeout: c.timeout(), log: opts.Logger, engine: engine,
		watch: challenger{tower: tower, observer: opts.Observer, broadcaster: opts.Broadcaster, pending: make(map[epoch]*perprelay.ChallengeAction)},
		live:  make(map[[32]byte]uint64),
		offer: perprelay.ClearingVaultOffer{
			Maker: s.public, SettleAsset: asset, ReserveAtoms: c.ReserveAtoms,
			Collateral: c.Collateral, LiqBondAtoms: c.LiqBondAtoms, FeeBPS: c.FeeBPS,
		},
	}
	if cfg := c.Vault; cfg != nil {
		keys := perprelay.VaultEpoch{VaultID: d.vaultID, Epoch: cfg.Epoch, TraderKey: trader, ClearKey: s.public}
		if err = tower.Watch(keys); err != nil {
			return nil, err
		}
		if cfg.signed() {
			digest, err := state.Commitment(v.Domain)
			if err != nil {
				return nil, err
			}
			if err = d.watch.checkpoint(checkpoint(v.Domain, state, digest, cfg.SigT, cfg.SigL)); err != nil {
				return nil, err
			}
		}
	}
	return d, nil
}

func (d *Daemon) quotes(ctx context.Context, o perpmath.Oracle, at, expires uint64) ([]perprelay.PerpQuote, error) {
	_, state, err := d.currentVault()
	if err != nil {
		return nil, err
	}
	out := make([]perprelay.PerpQuote, 0, 2*perpmath.MarketCount)
	for id := 0; id < perpmath.MarketCount; id++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f := o.Feeds[id]
		if f.Halted {
			continue
		}
		prices, err := d.engine.Inventory().Quote(id, f.Mark, d.cfg.HalfSpreadBPS)
		if err != nil {
			return nil, err
		}
		m, _ := perpmath.Lookup(id)
		imr := m.IMRBPS
		if !f.Open {
			imr *= 2
		}
		for _, side := range []perprelay.Side{perprelay.Bid, perprelay.Ask} {
			q := perprelay.PerpQuote{
				Maker: d.signer.public, MarketID: uint8(id), Side: side, PriceE8: prices.Bid,
				SizeAtoms: d.cfg.SizeAtoms, MaxIMRBPS: uint16(imr), StateSeqHint: state.Seq,
				SessionOpen: f.Open, ExpiresAt: expires,
			}
			if side == perprelay.Ask {
				q.PriceE8 = prices.Ask
			}
			if _, err := rand.Read(q.QuoteID[:]); err != nil {
				return nil, err
			}
			q.Signature, err = d.signer.sign(q.Digest(d.policy.Genesis))
			if err != nil {
				return nil, err
			}
			if err = d.policy.ValidateQuote(&q, o, at); err != nil {
				return nil, fmt.Errorf("market %d: %w", id, err)
			}
			out = append(out, q)
		}
	}
	if len(out) == 0 {
		return nil, perpmath.ErrHalted
	}
	return out, nil
}

func (d *Daemon) publish(ctx context.Context) error {
	d.publishMu.Lock()
	defer d.publishMu.Unlock()
	o, until, err := d.oracle(ctx)
	if err != nil {
		return err
	}
	at := now()
	expires := at + d.cfg.TTLSeconds
	if until < expires {
		expires = until
	}
	offer := d.offer
	offer.ExpiresAt = expires
	// Seed from wall time for restarts. Never reuse a sequence after an
	// ambiguous network failure.
	offer.SeqNo = uint64(time.Now().UnixNano())
	if offer.SeqNo <= d.offer.SeqNo {
		offer.SeqNo = d.offer.SeqNo + 1
	}
	offer.Signature, err = d.signer.sign(offer.Digest(d.policy.Genesis))
	if err != nil {
		return err
	}
	if err = d.policy.ValidateOffer(&offer, at); err != nil {
		return err
	}

	// Reserve the entire batch before advertising. Keep exactly the portion
	// acknowledged, releasing every unsent or failed reservation on return.
	batch, err := d.reserve(ctx, o, at, expires)
	if err != nil {
		return err
	}
	defer func() {
		for _, q := range batch {
			_ = d.engine.CancelQuote(q.QuoteID)
		}
	}()
	if now() >= expires {
		return perprelay.ErrExpired
	}
	d.offer.SeqNo = offer.SeqNo
	if err = d.client.PostOffer(ctx, offer); err != nil {
		return fmt.Errorf("post offer: %w", err)
	}
	for len(batch) > 0 {
		q := batch[0]
		if now() >= expires {
			return perprelay.ErrExpired
		}
		if err = d.client.PostQuote(ctx, q); err != nil {
			return fmt.Errorf("post market %d: %w", q.MarketID, err)
		}
		d.mu.Lock()
		d.live[q.QuoteID] = expires
		d.mu.Unlock()
		batch = batch[1:]
	}
	d.log.Info("published clearing offer and quotes", "sequence", offer.SeqNo, "expires", expires)
	return nil
}

func (d *Daemon) reserve(ctx context.Context, o perpmath.Oracle, at, expires uint64) ([]perprelay.PerpQuote, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.engine.Expire(at)
	for id, expiry := range d.live {
		if expiry <= at {
			delete(d.live, id)
		}
	}
	batch, err := d.quotes(ctx, o, at, expires)
	if err != nil {
		return nil, err
	}
	for i, q := range batch {
		err = ctx.Err()
		if err == nil {
			err = d.engine.PublishQuote(d.vaultID, q, o, now())
		}
		if err != nil {
			for _, prev := range batch[:i] {
				_ = d.engine.CancelQuote(prev.QuoteID)
			}
			return nil, err
		}
	}
	return batch, nil
}

// Tick performs one challenge poll and one publication, even if either fails.
func (d *Daemon) Tick(ctx context.Context) error {
	return errors.Join(d.PollChallenges(ctx), d.publish(ctx))
}

func (d *Daemon) loop(ctx context.Context, name string, step func(context.Context) error) {
	ticker := time.NewTicker(d.cfg.interval())
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := step(ctx); err != nil && ctx.Err() == nil {
			d.log.Error(name, "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (d *Daemon) Run(ctx context.Context) error {
	if d.cfg.Once {
		return d.Tick(ctx)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.loop(ctx, "challenge poll", d.PollChallenges)
	}()
	d.loop(ctx, "publication", d.publish)
	<-done
	return ctx.Err()
}
