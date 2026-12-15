package main

import (
	"bytes"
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
		code exitCode
		want []string
	}{
		{[]string{"help", "cf"}, nil, exitOK, []string{"Usage: bx cf", "BX_CLOUDFLARE_GRANT"}},
		{[]string{"--help"}, nil, exitOK, []string{"cf [<cf args>]", "BX_CLOUDFLARE_GRANT"}},
		{[]string{"cf", "zones", "list"}, map[string]string{"BX_CLOUDFLARE_GRANT": "dns" + unsafe}, exitUsage, []string{"bx cf: invalid Cloudflare selection"}},
		{[]string{"cf", "zones", "list"}, map[string]string{"BX_CLOUDFLARE_GRANT": "dns@" + unsafe + "/x"}, exitUsage, []string{"bx cf: invalid Cloudflare selection"}},
		{[]string{"cf", "zones", "list"}, map[string]string{"PATH": empty}, exitNotFound, []string{"bx cf: cf not found in PATH"}},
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

// TestCFRunsWithoutGateway runs bx cf without an enrollment: cf still runs,
// with the placeholder token and an API base that reaches nothing, after a
// note on stderr, so commands that do not call the API work.
func TestCFRunsWithoutGateway(t *testing.T) {
	root := t.TempDir()
	gw := buildAWSFixtureGW(t, root)
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho \"native $* $CLOUDFLARE_API_TOKEN $CLOUDFLARE_API_BASE_URL\"\n"
	if err := os.WriteFile(filepath.Join(bin, "cf"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(gw, "cf", "--version")
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + root, "BX_DIR=" + filepath.Join(root, "state"),
		"CLOUDFLARE_API_TOKEN=ambient", "CLOUDFLARE_API_BASE_URL=https://api.cloudflare.com/client/v4"}
	cmd.Dir = root
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("bx cf --version: %v %q", err, stderr.String())
	}
	if got, want := stdout.String(), "native --version bx-no-cloudflare-grant https://no-gateway.invalid/client/v4\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	if got, want := stderr.String(), "bx cf: could not load Cloudflare settings from Bxtion; enroll with \"bx init\" and set BX_CA_FILE; cf commands that call the Cloudflare API will fail\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
}

// TestCFOnGatewayWithoutCloudflare runs bx cf against a Bxtion instance without
// Cloudflare: it reports the same ErrCloudflareNotConfigured message as
// bx run's Cloudflare selector, and cf still runs without a Bxtion route.
func TestCFOnGatewayWithoutCloudflare(t *testing.T) {
	gateway := startCLIRealGateway(t, time.Now(), 30*24*time.Hour)
	dir := t.TempDir()
	if code, _, stderr := gateway.execCLI(t, t.Context(), dir, true, "", "init"); code != 0 {
		t.Fatalf("enrollment failed: %s", stderr)
	}
	gw := buildAWSFixtureGW(t, dir)
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho \"native $* $CLOUDFLARE_API_TOKEN $CLOUDFLARE_API_BASE_URL\"\n"
	if err := os.WriteFile(filepath.Join(bin, "cf"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	env := append(awsFixtureEnv(dir, bin+":/usr/bin:/bin"),
		"BX_ORIGIN="+gateway.origin, "BX_SERVER_CERT="+gateway.pinFile, "BX_CA_FILE=system")
	got := runAWSFixture(t, gw, dir, env, []string{"cf", "--version"}, "")
	if want := "native --version bx-no-cloudflare-grant https://no-gateway.invalid/client/v4\n"; exitCode(got.code) != exitOK || got.stdout != want {
		t.Fatalf("got %+v, want exit 0 and stdout %q", got, want)
	}
	if want := "bx cf: no Cloudflare scopes available to this client; cf commands that call the Cloudflare API will fail\n"; got.stderr != want {
		t.Fatalf("stderr = %q, want %q", got.stderr, want)
	}
}
