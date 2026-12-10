package main

import (
	"bytes"
	"os"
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
