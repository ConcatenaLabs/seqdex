// Command seqob-perpmaker publishes testnet clearing offers and quotes.
//
// Example configuration for a one minute tick, with IDs in relay byte order.
// Replace both IDs with the operator's testnet values.
//
//	{
//	  "relay_url":"http://127.0.0.1:9955", "genesis":"<64 lowercase hex digits>",
//	  "signer_key_path":"maker.key", "oracle_file":"view.json",
//	  "settle_asset":"<64 lowercase hex digits>", "settle_scale":100,
//	  "reserve_atoms":50000000000, "liq_bond_atoms":5000000000,
//	  "collateral":1, "fee_bps":2, "size_atoms":10000, "half_spread_bps":10,
//	  "hedge":{"full_skew_qty":10000,"max_skew_bps":5,
//	           "threshold":1000,"max_rebalance_step":1000},
//	  "tick_ms":60000, "timeout_ms":2000, "ttl_seconds":90
//	}
//
// The key file contains 64 hex digits and requires mode 0400 or 0600.
// Supply an atomically replaced relay view with genesis, expires_at (Unix
// seconds, at most ten minutes ahead) and feeds keyed by market ID.
// A funded vault requires a chain_file containing a perpmakerd.ChainView.
// The command reports challenges for operator action at least every five
// seconds when polls complete promptly. Pending challenges fail --once.
// Without a vault the maker only publishes quotes and offers.
//
// --makers, --quotes ID and --locks print untrusted relay lists. --lock FILE
// posts a signed LockNotice. --cross FILE accepts the relay JSON object with
// terms, optional adaptor_a and adaptor_b, and optional completed_a. Supply
// --cosignature HEX with completed_a for the other local vault signature.
// The command verifies operator-supplied signatures and writes the result
// to stdout. Keep the returned checkpoint even on relay errors.
//
// Use a stable chain_file path in a private writable directory. Before
// releasing local leg A, run --cross with terms and adaptor_a only. Wait
// for "held". This saves chain_file.VAULT.EPOCH.SEQ.cross without a POST.
// Keep the request and hold across restarts, including after any error.
// Submit both adaptors to lock or retry the same pair. Add completed_a
// and --cosignature to recover the checkpoint, even after expiry (no POST).
// Restore the matching co-signed successor or a later co-signed state in
// the vault configuration before publishing again. Keep the hold in place.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/aejkcs50/seqdex/daemon/internal/perpmakerd"
)

func run(ctx context.Context, args []string, output io.Writer) error {
	return execute(ctx, args, output, output)
}

func execute(ctx context.Context, args []string, output, result io.Writer) error {
	flags := flag.NewFlagSet("seqob-perpmaker", flag.ContinueOnError)
	flags.SetOutput(output)
	path := flags.String("config", "", "path to the maker JSON configuration")
	once := flags.Bool("once", false, "run one challenge poll and publication")
	relay := flags.String("relay-url", "", "override the HTTP relay base URL")
	var action relayAction
	action.flags(flags)
	level := flags.String("log-level", "info", "debug, info, warn or error")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *path == "" {
		return errors.New("--config is required and positional arguments are unsupported")
	}
	levels := map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}
	threshold, ok := levels[*level]
	if !ok {
		return errors.New("invalid --log-level")
	}
	logger := slog.New(slog.NewTextHandler(output, &slog.HandlerOptions{Level: threshold}))
	cfg, err := perpmakerd.ReadConfig(*path)
	if err != nil {
		return err
	}
	var missing string
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "quotes", "lock", "cross", "cosignature":
			if f.Value.String() == "" {
				missing = f.Name
			}
		case "relay-url":
			cfg.RelayURL = *relay
		case "once":
			cfg.Once = *once
		}
	})
	if missing != "" {
		return fmt.Errorf("--%s needs a value", missing)
	}
	if action.requested() && action.cross == "" {
		return action.run(ctx, cfg, nil, result)
	}
	if cfg.Vault != nil && cfg.ChainFile == "" {
		return errors.New("funded vault requires chain_file for watchtower monitoring")
	}
	opts := perpmakerd.Options{Logger: logger}
	var guard *chainGuard
	if cfg.OracleFile == "" {
		return errors.New("oracle_file required")
	}
	if cfg.ChainFile != "" {
		guard, err = newGuard(cfg)
		if err != nil {
			return err
		}
		opts.Observer, opts.Feed = guard, guard
	}
	if action.requested() {
		return action.run(ctx, cfg, guard, result)
	}
	d, err := perpmakerd.New(cfg, opts)
	if err != nil {
		return err
	}
	logger.Debug("starting clearing maker", "once", cfg.Once, "chain_observer", cfg.ChainFile != "")
	err = d.Run(ctx)
	if !cfg.Once && ctx.Err() == context.Canceled && errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := execute(ctx, os.Args[1:], os.Stderr, os.Stdout)
	stop()
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "seqob-perpmaker:", err)
		os.Exit(1)
	}
}
