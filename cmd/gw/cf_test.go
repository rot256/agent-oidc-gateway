package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCFUsageAndInvalidSettings(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cf"), []byte("#!/bin/sh\necho unexpected-exec\nexit 88\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	empty := t.TempDir()
	unsafe := "private-invalid-argument"
	for _, tc := range []struct {
		args []string
		env  map[string]string
		code int
		want []string
	}{
		{[]string{"help", "cf"}, nil, 0, []string{"Usage: gw cf", "GW_CLOUDFLARE_GRANT"}},
		{[]string{"--help"}, nil, 0, []string{"cf [<cf args>]", "GW_CLOUDFLARE_GRANT"}},
		{[]string{"cf", "zones", "list"}, map[string]string{"GW_CLOUDFLARE_GRANT": "dns" + unsafe}, 2, []string{"gw cf: invalid Cloudflare selection"}},
		{[]string{"cf", "zones", "list"}, map[string]string{"GW_CLOUDFLARE_GRANT": "dns@" + unsafe + "/x"}, 2, []string{"gw cf: invalid Cloudflare selection"}},
		{[]string{"cf", "zones", "list"}, map[string]string{"PATH": empty}, 127, []string{"gw cf: cf not found in PATH"}},
		{[]string{"cf", "zones", "list"}, map[string]string{"GW_DIR": filepath.Join(empty, "state")}, 1, []string{"gw cf: gateway settings for Cloudflare are unavailable"}},
	} {
		getenv := func(name string) string {
			if v, ok := tc.env[name]; ok {
				return v
			}
			if name == "PATH" {
				return dir
			}
			return ""
		}
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), tc.args, dir, getenv, &stdout, &stderr, time.Now)
		output := stdout.String() + stderr.String()
		if code != tc.code || strings.Contains(output, unsafe) || strings.Contains(output, "unexpected-exec") || (code != 0 && stdout.Len() != 0) {
			t.Fatalf("%q: unexpected status or output: %d %q", tc.args, code, output)
		}
		for _, want := range tc.want {
			if !strings.Contains(output, want) {
				t.Errorf("%q: missing %q in %q", tc.args, want, output)
			}
		}
	}
}

// TestCFLocalCommandsRunNative runs gw cf without an enrollment: only cf's
// API commands need the gateway, so local development, dry runs and cf's
// own commands reach the native cf unchanged, while an API command fails.
func TestCFLocalCommandsRunNative(t *testing.T) {
	root := t.TempDir()
	gw := buildAWSFixtureGW(t, root)
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "cf"), []byte("#!/bin/sh\necho \"native $*\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	env := []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + root, "GW_DIR=" + filepath.Join(root, "state")}
	for _, args := range [][]string{
		{"-v"}, {"build"}, {"dev"}, {"init", "app"}, {"migrate"}, {"self-update"},
		{"schema", "dns", "records", "create"}, {"auth", "list"},
		{"dns", "records", "create", "--zone", "z", "--dry-run"},
		{"kv", "namespaces", "list", "--local"},
	} {
		cmd := exec.Command(gw, append([]string{"cf"}, args...)...)
		cmd.Env, cmd.Dir = env, root
		out, err := cmd.CombinedOutput()
		if err != nil || string(out) != "native "+strings.Join(args, " ")+"\n" {
			t.Errorf("gw cf %q: %v %q", args, err, out)
		}
	}
	cmd := exec.Command(gw, "cf", "zones", "list")
	cmd.Env, cmd.Dir = env, root
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 || !strings.Contains(string(out), "gateway settings for Cloudflare are unavailable") {
		t.Fatalf("gw cf zones list without enrollment: %v %q", err, out)
	}
}
