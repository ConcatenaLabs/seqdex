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
	flags := flag.NewFlagSet("seqob-perpmaker", flag.ContinueOnError)
	flags.SetOutput(output)
	path := flags.String("config", "", "path to the maker JSON configuration")
	once := flags.Bool("once", false, "run one challenge poll and publication")
	relay := flags.String("relay-url", "", "override the HTTP relay base URL")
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
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "relay-url":
			cfg.RelayURL = *relay
		case "once":
			cfg.Once = *once
		}
	})
	if cfg.Vault != nil && cfg.ChainFile == "" {
		return errors.New("funded vault requires chain_file for watchtower monitoring")
	}
	d, err := perpmakerd.New(cfg, perpmakerd.Options{Logger: logger})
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
	err := run(ctx, os.Args[1:], os.Stderr)
	stop()
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "seqob-perpmaker:", err)
		os.Exit(1)
	}
}
