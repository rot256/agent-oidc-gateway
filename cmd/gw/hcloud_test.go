package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestHCloudNativeEntry(t *testing.T) {
	root := t.TempDir()
	gw := buildAWSFixtureGW(t, root)
	bin := filepath.Join(root, "relative bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	recorder, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	hcloud := filepath.Join(bin, "hcloud")
	if err := os.Symlink(recorder, hcloud); err != nil {
		t.Fatal(err)
	}
	env := []string{
		"PATH=relative bin", "GW_TEST_HCLOUD_EXEC=1",
		"HOME=" + root, "XDG_CONFIG_HOME=" + root,
		"GW_CLIENT_TOKEN=ambient", "GW_CLIENT_TOKEN_FILE=ambient", "GATEWAY_MCP_TOKEN=ambient",
		"HCLOUD_CONFIG=ambient.toml", "HCLOUD_CONTEXT=ambient", "HCLOUD_TOKEN=ambient", "HCLOUD_ENDPOINT=ambient",
		"HETZNER_ENDPOINT=ambient", "HETZNER_FUTURE_TOKEN=ambient", "HCLOUD_HTTP_TIMEOUT=2s",
		"SSL_CERT_FILE=ambient.pem", "SSL_CERT_DIR=ambient-dir",
	}
	args := []string{"hcloud", "", "two words", "a'b", "\t", "release", "sign", "--", "--help", "--context", "--reason", "--wait"}
	input := "binary\x00stdin\xff"
	cmd := exec.CommandContext(t.Context(), gw, args...)
	var stdout, stderr bytes.Buffer
	cmd.Dir, cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = root, env, strings.NewReader(input), &stdout, &stderr
	var exit *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &exit) || exit.ExitCode() != 42 || exit.Sys().(syscall.WaitStatus).Signaled() {
		t.Fatalf("expected native exit 42: %v", err)
	}
	if want := strconv.Itoa(cmd.Process.Pid) + "\x00" + strings.Join(args, "\x00") + "\x00" + input; stdout.String() != want || stderr.String() != "native stderr" {
		t.Fatalf("stdout = %q, want %q; stderr = %q", &stdout, want, &stderr)
	}
	if status, stderr := runAWSClosedStdout(t, gw, root, env, args); status.Signal() != syscall.SIGPIPE || stderr != "" {
		t.Fatalf("native SIGPIPE: status=%v stderr=%q", status, stderr)
	}

	if err := os.Remove(hcloud); err != nil {
		t.Fatal(err)
	}
	if got := runAWSFixture(t, gw, root, env, args, ""); got.code != 127 || got.stdout != "" {
		t.Fatalf("missing hcloud binary: %+v", got)
	}
	writeAWSFixture(t, hcloud, "non-executable")
	if got := runAWSFixture(t, gw, root, env, args, ""); got.code != 126 || got.stdout != "" {
		t.Fatalf("nonexecutable hcloud binary: %+v", got)
	}

	export := filepath.Join(root, "hcloud.env")
	verifyAWSTTYRefusal(t, gw, root, env, []string{"env", "hcloud", "--out", export})
	if _, err := os.Stat(export); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("TTY invocation created an export")
	}
}

func TestHCloudHelpUsesCheckedOutput(t *testing.T) {
	unsafe := "probe failed \x1b[31m" + "gwh_" + strings.Repeat("a", 60)
	var stderr bytes.Buffer
	code := run(t.Context(), []string{"env", "hcloud", "--help"}, "", func(string) string { return "" },
		failingWriter{err: errors.New(unsafe)}, &stderr, time.Now)
	if code != exitError || stderr.String() != "gw env hcloud: write output: probe failed [REDACTED]\n" {
		t.Fatalf("output error: exit=%d, stderr=%q", code, &stderr)
	}
}
