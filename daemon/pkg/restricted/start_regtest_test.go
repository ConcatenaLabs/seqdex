//go:build unix
// +build unix

package restricted

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRegtestStopWithoutBinaries(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	run := func(action string) (string, error) {
		cmd := exec.CommandContext(ctx, "bash", "testdata/start-regtest.sh", action)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "RESTRICTED_E2E_DIR=" + dir}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	startSleep := func() *exec.Cmd {
		t.Helper()
		cmd := exec.CommandContext(ctx, "sleep", "60")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				cmd.Process.Kill()
				cmd.Wait()
			}
		})
		return cmd
	}
	checkExit := func(cmd *exec.Cmd, want syscall.Signal) {
		t.Helper()
		err := cmd.Wait()
		if cmd.ProcessState == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != want {
			t.Fatalf("expected %v for pid %d, got %v", want, cmd.Process.Pid, err)
		}
	}

	unlisted := startSleep()
	nodes := []*exec.Cmd{startSleep(), startSleep(), startSleep()}
	var pids strings.Builder
	for _, node := range nodes {
		fmt.Fprintln(&pids, node.Process.Pid)
	}
	if err := os.WriteFile(filepath.Join(dir, "pids"), []byte(pids.String()), 0600); err != nil {
		t.Fatal(err)
	}

	if out, err := run("stop"); err != nil || out != "" {
		t.Fatalf("stop: %v, output %q", err, out)
	}
	for _, node := range nodes {
		checkExit(node, syscall.SIGTERM)
	}
	// The unlisted process should still be running until we kill it ourselves.
	if err := unlisted.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	checkExit(unlisted, syscall.SIGKILL)

	if out, err := run("up"); err == nil || !strings.Contains(out, "SEQUENTIAD: sequentiad") {
		t.Fatalf("expected missing SEQUENTIAD error, got %v, output %q", err, out)
	}
	if out, err := run("unknown"); err == nil || !strings.Contains(out, "usage:") {
		t.Fatalf("expected usage error, got %v, output %q", err, out)
	}
}
