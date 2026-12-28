package main

import (
	"bytes"
	"context"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEnvStringDoesNotLeakInUsage(t *testing.T) {
	const secretPass = "settler-env-secret-pass-98765"
	const secretUser = "settler-env-secret-user-54321"
	t.Setenv("SEQOB_NODE_RPC_PASS", secretPass)
	t.Setenv("SEQOB_NODE_RPC_USER", secretUser)

	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	var buf bytes.Buffer
	fs.SetOutput(&buf)
	u := envString(fs, "node-rpc-user", "SEQOB_NODE_RPC_USER", "node JSON-RPC user")
	p := envString(fs, "node-rpc-pass", "SEQOB_NODE_RPC_PASS", "node JSON-RPC pass")

	fs.PrintDefaults()
	usage := buf.String()
	if strings.Contains(usage, secretPass) {
		t.Fatalf("usage leaked SEQOB_NODE_RPC_PASS: %s", usage)
	}
	if strings.Contains(usage, secretUser) {
		t.Fatalf("usage leaked SEQOB_NODE_RPC_USER: %s", usage)
	}
	if err := fs.Parse(nil); err != nil {
		t.Fatalf("parse empty: %v", err)
	}
	if *p != secretPass || *u != secretUser {
		t.Fatalf("got user=%q pass=%q, want env values", *u, *p)
	}
	if err := fs.Parse([]string{"-node-rpc-pass", "cli-override", "-node-rpc-user", ""}); err != nil {
		t.Fatalf("parse override: %v", err)
	}
	if *p != "cli-override" || *u != "" {
		t.Fatalf("override failed: got user=%q pass=%q", *u, *p)
	}
	buf.Reset()
	fs.PrintDefaults()
	if strings.Contains(buf.String(), secretPass) || strings.Contains(buf.String(), "cli-override") {
		t.Fatalf("usage after override leaked secret: %s", buf.String())
	}
}

func TestSettlerRunHelpDoesNotPrintRPCPass(t *testing.T) {
	const secretPass = "settler-usage-secret-pass-42"
	const secretUser = "settler-usage-secret-user-42"
	bin := filepath.Join(t.TempDir(), "seqob-settler")
	build := exec.Command("go", "build", "-buildvcs=false", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build seqob-settler: %v\n%s", err, out)
	}

	for _, args := range [][]string{{"run", "-h"}, {"run", "-unknown-flag-for-test"}} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = append(os.Environ(),
			"SEQOB_NODE_RPC_PASS="+secretPass,
			"SEQOB_NODE_RPC_USER="+secretUser,
		)
		out, err := cmd.CombinedOutput()
		cancel()
		text := string(out)
		if args[1] == "-h" && err != nil {
			t.Fatalf("seqob-settler run -h failed: %v\n%s", err, text)
		}
		if args[1] != "-h" && err == nil {
			t.Fatalf("expected non-zero exit for unknown flag, got nil\n%s", text)
		}
		if !strings.Contains(text, "-node-rpc-pass") || !strings.Contains(text, "-node-rpc-user") {
			t.Fatalf("expected usage output with -node-rpc-pass and -node-rpc-user for %v, got:\n%s", args, text)
		}
		if strings.Contains(text, secretPass) {
			t.Fatalf("seqob-settler %v leaked SEQOB_NODE_RPC_PASS:\n%s", args, text)
		}
		if strings.Contains(text, secretUser) {
			t.Fatalf("seqob-settler %v leaked SEQOB_NODE_RPC_USER:\n%s", args, text)
		}
	}
}
