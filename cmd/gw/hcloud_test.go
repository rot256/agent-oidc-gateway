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

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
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

func TestHCloudUsageAndInvalidSettings(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "hcloud")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho unexpected-exec\nexit 88\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	unsafe := "private-invalid-argument"
	badWorkspace := filepath.Join(dir, "wrong-mode")
	if err := os.Mkdir(badWorkspace, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		env  map[string]string
		code int
		want []string
	}{
		{[]string{"help", "hcloud"}, nil, 0, []string{"Usage: gw hcloud"}},
		{[]string{"help", "env"}, nil, 0, []string{"gw env aws", "gw env hcloud"}},
		{[]string{"help", "use"}, nil, 2, []string{"unknown help topic"}},
		{[]string{"--help"}, nil, 0, []string{"hcloud [", "GW_HCLOUD_PROJECT", "GW_CA_FILE"}},
		{[]string{"env", unsafe}, nil, 2, []string{"gw env aws", "gw env hcloud"}},
		{[]string{"use", "none"}, nil, 2, []string{"unknown command"}},
		{[]string{"env", "hcloud", "--out", unsafe}, nil, 2, []string{"clean absolute file path"}},
		{[]string{"env", "hcloud", "--out", filepath.Join(badWorkspace, "output")}, nil, 1, []string{"output directory:", "0700"}},
		{[]string{"hcloud", "server", "list"}, map[string]string{"GW_HCLOUD_PROJECT": "!" + unsafe}, 2, []string{"invalid Hetzner selection"}},
		{[]string{"hcloud", "server", "ssh", "--help"}, map[string]string{"GW_HCLOUD_PROJECT": "!" + unsafe}, 2, []string{"invalid Hetzner selection", "for help, run plain `hcloud <args>` (no gateway needed)"}},
		{[]string{"run", "hcloud", "server", "ssh", "-h"}, map[string]string{"GW_HCLOUD_PROJECT": "!" + unsafe}, 2, []string{"invalid Hetzner selection", "for help, run plain `hcloud <args>` (no gateway needed)"}},
		{[]string{"hcloud", "server", "list"}, map[string]string{"GW_DIR": badWorkspace}, 1, []string{"workspace path rejected"}},
	} {
		getenv := func(name string) string {
			if name == "PATH" {
				return dir
			}
			return tc.env[name]
		}
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), tc.args, dir, getenv, &stdout, &stderr, time.Now)
		output := stdout.String() + stderr.String()
		if code != tc.code || strings.Contains(output, unsafe) || (code != 0 && stdout.Len() != 0) {
			t.Fatalf("unexpected status or output: %d %q", code, output)
		}
		for _, want := range tc.want {
			if !strings.Contains(output, want) {
				t.Errorf("missing %q in %q", want, output)
			}
		}
	}
}

func TestHCloudClientLeafStatesAndCacheRefresh(t *testing.T) {
	gateway := startCLIRealGateway(t, time.Now(), 30*24*time.Hour)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := gateway.execCLI(t, t.Context(), dir, true, "", "init", "--name", "fixture"); code != 0 {
		t.Fatalf("enrollment failed: %s", stderr)
	}
	if code, _, stderr := gateway.execCLI(t, t.Context(), dir, false, "", "request", "hcloud:write=staging", "--lifetime", "72h"); code != 0 {
		t.Fatalf("grant request failed: %s", stderr)
	}
	if err := os.WriteFile(filepath.Join(dir, "hcloud"), []byte("#!/bin/sh\nexit 88\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	getenv := func(key string) string {
		return map[string]string{
			"PATH": dir, gwclient.EnvOrigin: gateway.origin, gwclient.EnvServerCert: gateway.pinFile,
			gwclient.EnvHCloudProject: "staging", gwclient.EnvServiceCAFile: "system",
		}[key]
	}
	export := func(file string) []byte {
		t.Helper()
		var stdout, stderr bytes.Buffer
		path := filepath.Join(dir, file)
		code := run(t.Context(), []string{"env", "hcloud", "--out", path}, dir, getenv, &stdout, &stderr, gateway.Now)
		if code != 0 || stderr.Len() != 0 {
			t.Fatalf("export failed: exit=%d, stderr=%q", code, &stderr)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	gateway.Advance(25 * time.Hour)
	gateway.renewalOffline.Store(true)
	first := export("stale-valid.env")
	if cached := export("cached-bearer.env"); !bytes.Equal(first, cached) {
		t.Fatal("export did not reuse the cached bearer")
	}
	if gateway.offlineRenewals.Load() == 0 {
		t.Fatal("expected a stale but valid leaf to attempt renewal")
	}
	// This is within the ten-minute renewal margin for a two-hour bearer.
	gateway.Advance(115 * time.Minute)
	if fresh := export("renewed-bearer.env"); bytes.Equal(first, fresh) {
		t.Fatal("export reused a bearer close to expiry")
	}
	gateway.Advance(7 * 24 * time.Hour)
	env := func(key string) string {
		if key == gwclient.EnvHCloudProject {
			return ""
		}
		return getenv(key)
	}
	child, cleanup, err := gwclient.PrepareRun(t.Context(), gwclient.SessionOptions{Cwd: dir, Getenv: env, Now: gateway.Now},
		"/bin/true", []string{"/bin/true"}, []string{"KEEP=value"})
	if err != nil || cleanup != nil || len(child) != 1 || child[0] != "KEEP=value" {
		t.Fatalf("plain run with expired leaf: %v, cleanup registered %t", err, cleanup != nil)
	}
	for _, args := range [][]string{{"hcloud", "server", "list"}, {"env", "hcloud", "--out", filepath.Join(dir, "expired.env")}} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), args, dir, getenv, &stdout, &stderr, gateway.Now); code != 1 || stdout.Len() != 0 ||
			!strings.Contains(stderr.String(), "client certificate expired") {
			t.Fatalf("expired leaf should stop before handoff: exit=%d, out=%q, err=%q", code, &stdout, &stderr)
		}
	}
}
