package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
	env := appendTestExecEnv([]string{
		"PATH=relative bin", "GW_TEST_HCLOUD_EXEC=1",
		"HOME=" + root, "XDG_CONFIG_HOME=" + root,
		"GW_CLIENT_TOKEN=ambient", "GW_CLIENT_TOKEN_FILE=ambient", "GATEWAY_MCP_TOKEN=ambient",
		"HCLOUD_CONFIG=ambient.toml", "HCLOUD_CONTEXT=ambient", "HCLOUD_TOKEN=ambient", "HCLOUD_ENDPOINT=ambient",
		"HETZNER_ENDPOINT=ambient", "HETZNER_FUTURE_TOKEN=ambient", "HCLOUD_HTTP_TIMEOUT=2s",
		"SSL_CERT_FILE=ambient.pem", "SSL_CERT_DIR=ambient-dir",
	})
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
		{[]string{"help", "env"}, nil, 2, []string{"unknown help topic"}},
		{[]string{"help", "use"}, nil, 2, []string{"unknown help topic"}},
		{[]string{"--help"}, nil, 0, []string{"hcloud [", "GW_HCLOUD_PROJECT", "GW_CA_FILE"}},
		{[]string{"env", unsafe}, nil, 2, []string{"unknown command"}},
		{[]string{"use", "none"}, nil, 2, []string{"unknown command"}},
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
	if code, _, stderr := gateway.execCLI(t, t.Context(), dir, false, "", "add", "hcloud:write=staging", "--lifetime", "72h"); code != 0 {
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
	prepareToken := func() string {
		t.Helper()
		wiring, err := gwclient.PrepareHCloud(t.Context(), gwclient.SessionOptions{Cwd: dir, Getenv: getenv, Now: gateway.Now})
		if err != nil {
			t.Fatalf("PrepareHCloud failed: %v", err)
		}
		for _, kv := range wiring.Environ(nil) {
			if tok, ok := strings.CutPrefix(kv, "HCLOUD_TOKEN="); ok {
				return tok
			}
		}
		t.Fatal("PrepareHCloud environment missing HCLOUD_TOKEN")
		return ""
	}
	gateway.Advance(25 * time.Hour)
	gateway.renewalOffline.Store(true)
	first := prepareToken()
	if second := prepareToken(); first != second {
		t.Fatal("PrepareHCloud did not reuse the live gateway bearer")
	}
	if gateway.offlineRenewals.Load() == 0 {
		t.Fatal("expected a stale but valid leaf to attempt renewal")
	}
	// Verify no fixed-bearers.json cache file was written, and a legacy
	// corrupt fixed-bearers.json is ignored without error.
	genBytes, err := os.ReadFile(filepath.Join(dir, ".gw", "current"))
	if err != nil {
		t.Fatal(err)
	}
	genID := strings.TrimSpace(string(genBytes))
	legacyBearerCache := filepath.Join(dir, ".gw", "gens", genID, "fixed-bearers.json")
	if _, err := os.Stat(legacyBearerCache); !os.IsNotExist(err) {
		t.Fatalf("unexpected fixed-bearers.json created: err=%v", err)
	}
	if err := os.WriteFile(legacyBearerCache, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if third := prepareToken(); third != first {
		t.Fatalf("PrepareHCloud with legacy fixed-bearers.json returned %q, want reused bearer", third)
	}
	// Verify service CA is written to a content-addressed path per generation (0700 dir, 0600 file),
	// removes legacy fixed-bearers.json on upgrade, preserves legacy hcloud-ca.pem
	// for any running child of an older gw, and keeps distinct CA bundles separate.
	wantCADir := filepath.Join(dir, ".gw", "gens", genID, "cfg")
	if err := os.MkdirAll(wantCADir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyHCloudCA := filepath.Join(wantCADir, "hcloud-ca.pem")
	if err := os.WriteFile(legacyHCloudCA, []byte("legacy-ca\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	caGetenv := func(key string) string {
		if key == gwclient.EnvServiceCAFile {
			return gateway.pinFile
		}
		return getenv(key)
	}
	caWiring, err := gwclient.PrepareHCloud(t.Context(), gwclient.SessionOptions{Cwd: dir, Getenv: caGetenv, Now: gateway.Now})
	if err != nil {
		t.Fatalf("PrepareHCloud with service CA: %v", err)
	}
	var caPath string
	for _, kv := range caWiring.Environ(nil) {
		if v, ok := strings.CutPrefix(kv, "SSL_CERT_FILE="); ok {
			caPath = v
		}
	}
	if filepath.Dir(caPath) != wantCADir || !strings.HasPrefix(filepath.Base(caPath), "ca-bundle-") || !strings.HasSuffix(caPath, ".pem") {
		t.Fatalf("SSL_CERT_FILE = %q, want %s/ca-bundle-<hash>.pem", caPath, wantCADir)
	}
	if info, err := os.Lstat(caPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("CA bundle stat = %v (err=%v), want 0600", info, err)
	}
	if _, err := os.Stat(legacyBearerCache); !os.IsNotExist(err) {
		t.Fatalf("legacy fixed-bearers.json was not removed on upgrade: err=%v", err)
	}
	if got, err := os.ReadFile(legacyHCloudCA); err != nil || string(got) != "legacy-ca\n" {
		t.Fatalf("legacy hcloud-ca.pem = %q (err=%v), want preserved", got, err)
	}
	// A different SSL_CERT_FILE input writes a distinct bundle without clobbering the first.
	caDevNullGetenv := func(key string) string {
		if key == "SSL_CERT_FILE" {
			return "/dev/null"
		}
		return caGetenv(key)
	}
	caWiring2, err := gwclient.PrepareHCloud(t.Context(), gwclient.SessionOptions{Cwd: dir, Getenv: caDevNullGetenv, Now: gateway.Now})
	if err != nil {
		t.Fatalf("PrepareHCloud with SSL_CERT_FILE=/dev/null: %v", err)
	}
	var caPath2 string
	for _, kv := range caWiring2.Environ(nil) {
		if v, ok := strings.CutPrefix(kv, "SSL_CERT_FILE="); ok {
			caPath2 = v
		}
	}
	if filepath.Dir(caPath2) != wantCADir || !strings.HasPrefix(filepath.Base(caPath2), "ca-bundle-") || !strings.HasSuffix(caPath2, ".pem") {
		t.Fatalf("second SSL_CERT_FILE = %q, want %s/ca-bundle-<hash>.pem", caPath2, wantCADir)
	}
	if _, err := os.Stat(caPath); err != nil {
		t.Fatalf("first CA bundle disappeared after second run: %v", err)
	}

	gateway.Advance(7 * 24 * time.Hour)
	env := func(key string) string {
		if key == gwclient.EnvHCloudProject {
			return ""
		}
		return getenv(key)
	}
	child, err := gwclient.PrepareRun(t.Context(), gwclient.SessionOptions{Cwd: dir, Getenv: env, Now: gateway.Now},
		"/bin/true", []string{"/bin/true"}, []string{"KEEP=value", "HOME=/caller/home", "AWS_ACCESS_KEY_ID=ambient"})
	if err != nil || !slices.Contains(child, "KEEP=value") ||
		!slices.Contains(child, "HOME=/caller/home") || !slices.Contains(child, "AWS_SHARED_CREDENTIALS_FILE=/dev/null") ||
		slices.Contains(child, "AWS_ACCESS_KEY_ID=ambient") {
		t.Fatalf("plain run with expired leaf: err=%v child=%v", err, child)
	}
	var awsCfg string
	for _, kv := range child {
		if v, ok := strings.CutPrefix(kv, "AWS_CONFIG_FILE="); ok {
			awsCfg = v
		}
	}
	wantAWS := filepath.Join(dir, ".gw", "gens", genID, "cfg", "aws-config")
	if awsCfg != wantAWS {
		t.Fatalf("AWS_CONFIG_FILE = %q, want %q", awsCfg, wantAWS)
	}
	if info, err := os.Lstat(awsCfg); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("aws-config stat = %v (err=%v), want 0600", info, err)
	}
	for _, args := range [][]string{{"hcloud", "server", "list"}, {"run", "/bin/true"}} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), args, dir, getenv, &stdout, &stderr, gateway.Now); code != 1 || stdout.Len() != 0 ||
			!strings.Contains(stderr.String(), "client certificate expired") {
			t.Fatalf("expired leaf should stop before handoff: exit=%d, out=%q, err=%q", code, &stdout, &stderr)
		}
	}
}

func TestExecPreservesSignalDeath(t *testing.T) {
	gateway := startCLIRealGateway(t, time.Now(), 30*24*time.Hour)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := gateway.execCLI(t, t.Context(), dir, true, "", "init", "--name", "execsig"); code != 0 {
		t.Fatalf("enrollment failed: %s", stderr)
	}
	if code, _, stderr := gateway.execCLI(t, t.Context(), dir, false, "", "request", "hcloud:write=staging"); code != 0 {
		t.Fatalf("grant request failed: %s", stderr)
	}
	gwBin := buildAWSFixtureGW(t, t.TempDir())
	binDir := t.TempDir()
	// Script prints its PID and sleeps so we can verify both exec (same PID)
	// and signal death (SIGINT kills the process directly instead of exit 130).
	const probeScript = "#!/bin/sh\necho $$\nexec sleep 30\n"
	for _, name := range []string{"aws", "hcloud", "probe"} {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte(probeScript), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	baseEnv := []string{
		"PATH=" + binDir + ":/usr/bin:/bin",
		gwclient.EnvOrigin + "=" + gateway.origin,
		gwclient.EnvServerCert + "=" + gateway.pinFile,
		gwclient.EnvServiceCAFile + "=" + gateway.pinFile,
		gwclient.EnvHCloudProject + "=staging",
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"gw run", []string{"run", "probe"}},
		{"gw aws", []string{"aws", "sts", "get-caller-identity"}},
		{"gw hcloud", []string{"hcloud", "server", "list"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(gwBin, tc.args...)
			cmd.Dir = dir
			cmd.Env = baseEnv
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			pidLine := make([]byte, 32)
			n, err := stdout.Read(pidLine)
			if err != nil || n == 0 {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatalf("failed reading child PID: err=%v stderr=%q", err, stderr.String())
			}
			childPID, err := strconv.Atoi(strings.TrimSpace(string(pidLine[:n])))
			if err != nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatalf("parse child PID %q: %v", string(pidLine[:n]), err)
			}
			if childPID != cmd.Process.Pid {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatalf("expected syscall.Exec (PID %d), got child PID %d", cmd.Process.Pid, childPID)
			}
			if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
				t.Fatal(err)
			}
			err = cmd.Wait()
			var exitErr *exec.ExitError
			if err == nil || !errors.As(err, &exitErr) {
				t.Fatalf("expected ExitError after SIGINT, got %v (stderr=%q)", err, stderr.String())
			}
			ws, ok := exitErr.Sys().(syscall.WaitStatus)
			if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGINT {
				t.Fatalf("expected death by SIGINT, got wait status %v (exit=%d, stderr=%q)", ws, exitErr.ExitCode(), stderr.String())
			}
		})
	}
}
