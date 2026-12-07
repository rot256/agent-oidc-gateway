//go:build e2e

package e2e_test

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func buildRunGW(t *testing.T, root string) string {
	t.Helper()
	gw := filepath.Join(root, "gw")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", gw, "../cmd/gw")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build gw: %v\n%s", err, out)
	}
	return gw
}

func runTestEnv(home string, gateway lifecycle) []string {
	return []string{
		"PATH=/usr/bin:/bin", "LC_ALL=C", "TZ=UTC", "TERM=dumb", "COLUMNS=80", "HOME=" + home,
		"CHECKPOINT_DISABLE=1", "GW_ORIGIN=" + gateway.agentOrigin,
		"GW_SERVER_CERT=" + gateway.pki.leafCertFn, "GW_CA_FILE=" + gateway.pki.caFile,
	}
}

func TestIntegrationRunForwarding(t *testing.T) {
	root := t.TempDir()
	gw := buildRunGW(t, root)
	work := filepath.Join(root, "work")
	private := filepath.Join(root, "private dir")
	for _, dir := range []string{work, private} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	var mints, deletes atomic.Int32
	f := newBearerFixture(t, time.Hour, func(s *http.Server) {
		next := s.Handler
		s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == bearerRoute {
				mints.Add(1)
			}
			if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, bearerRoute+"/") {
				deletes.Add(1)
			}
			next.ServeHTTP(w, r)
		})
	})
	env := append(runTestEnv(root, f.gateway), "SSL_CERT_FILE=/dev/null", "SSL_CERT_DIR="+private)
	run := func(extra []string, args ...string) hcloudOracleResult {
		t.Helper()
		return runHCloudOracle(t, work, append(slices.Clone(env), extra...), gw, args...)
	}
	must := func(extra []string, args ...string) {
		t.Helper()
		got := run(extra, args...)
		if got.code != 0 || got.err != "" {
			t.Fatalf("gw command returned %d, stdout %q, stderr %q", got.code, scrubSecrets(got.out), scrubSecrets(got.err))
		}
	}
	must([]string{"GW_CLIENT_TOKEN=" + enrolled.Token}, "init", "--name", "run")
	current, err := os.ReadFile(filepath.Join(work, ".gw", "current"))
	if err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(work, ".gw", "gens", strings.TrimSpace(string(current)), "hcloud-bearers.json")
	writeHCloudOracleFile(t, legacy, "gwh_"+strings.Repeat("x", 60), 0o600)
	must(nil, "caps")
	if _, err := os.Stat(legacy); !os.IsNotExist(err) || mints.Load() != 0 {
		t.Fatal("caps did not purge the legacy bearer file without minting")
	}

	offline := run([]string{"GW_SERVER_CERT=/no-pin"}, "run", "/bin/sh", "-c", "exit 42")
	if offline != (hcloudOracleResult{code: 42}) {
		t.Fatalf("run without selections consulted enrollment settings: %+v", offline)
	}
	// Former selection files cannot influence launches.
	for _, name := range []string{"aws-selection.json", "hcloud-project"} {
		writeHCloudOracleFile(t, filepath.Join(work, ".gw", name), "old and malformed", 0o600)
	}
	if offline := run(nil, "run", "/bin/sh", "-c", "exit 42"); offline != (hcloudOracleResult{code: 42}) {
		t.Fatalf("plain run consulted obsolete selection files: %+v", offline)
	}
	selector := "fixture@" + f.upstream.URL
	ref := "gwref:token/" + selector
	envRef := "V=" + ref
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const childTest = "-test.run=^TestRunForwardConsumer$"

	for _, tc := range []struct {
		extra []string
		code  int
		text  string
	}{
		{[]string{"V=gwref:token/SECRET_SENTINEL"}, 2, "malformed reference in \"V\""},
		{[]string{envRef, "V_GW_URL="}, 2, "companion variable already set"},
		{[]string{envRef, "V_GW_CA_FILE=hostile.pem"}, 2, "companion variable already set"},
		{[]string{"V=gwref:cloudflare/dns"}, 2, "malformed reference"},
		{[]string{envRef}, 4, "no matching forwarding grant"},
	} {
		got := run(tc.extra, "run", "/bin/sh", "-c", "echo launched")
		if got.code != tc.code || got.out != "" || !strings.Contains(got.err, tc.text) || strings.Contains(got.err, "SECRET_SENTINEL") {
			t.Fatalf("reference error: got %d %q %q", got.code, scrubSecrets(got.out), scrubSecrets(got.err))
		}
	}
	export := filepath.Join(private, "forward 'token'.env")
	badTTY := runHCloudOracleTTY(t, work, env, gw, "env", "token", "bad-selector", "--out", "relative")
	if badTTY.code != 2 || badTTY.out != "" || !strings.Contains(badTTY.err, "invalid forwarding selector") {
		t.Fatal("invalid selector should win over the TTY check")
	}
	badPath := runHCloudOracleTTY(t, work, env, gw, "env", "token", selector, "--out", "relative")
	if badPath.code != 2 || badPath.out != "" || !strings.Contains(badPath.err, "absolute file path") {
		t.Fatal("invalid export path should win over the TTY check")
	}
	if h := run(nil, "env", "token", "--help", "--out", export); h.code != 0 || !strings.HasPrefix(h.out, "Usage:") || h.err != "" {
		t.Fatal("token export help did not take precedence")
	}
	if missing := run(nil, "env", "token", selector, "--out", export); missing.code != 4 || missing.out != "" {
		t.Fatalf("missing export grant: exit %d", missing.code)
	}
	if _, err := os.Stat(export); !os.IsNotExist(err) || mints.Load() != 2 {
		t.Fatal("invalid usage or a denied grant created an export or minted a bearer")
	}
	for _, delimiter := range []string{"?", "#", ":"} {
		fromEnv := run([]string{envRef + delimiter}, "run", "/bin/true")
		fromArgs := run(nil, "env", "token", selector+delimiter, "--out", export)
		if fromEnv.code != 2 || fromArgs.code != 2 || mints.Load() != 2 {
			t.Fatalf("empty delimiter %q was accepted", delimiter)
		}
	}

	must(nil, "request", "token:use="+selector, "cloudflare:dns=example.com", "hcloud:read=fixture")
	for _, name := range []string{"aws-selection.json", "hcloud-project"} {
		if _, err := os.Stat(filepath.Join(work, ".gw", name)); !os.IsNotExist(err) {
			t.Fatal("obsolete selection file survived gateway use")
		}
	}

	// An uncached bearer acquired before a later denial or exec failure is
	// deleted. Reused bearers are exercised after successful handoff below.
	got := run([]string{envRef, "Z=gwref:token/fixture@https://other.example"}, "run", "/bin/sh", "-c", "echo launched")
	if got.code != 4 || got.out != "" || mints.Load() != 4 || deletes.Load() != 1 {
		t.Fatalf("later denial must delete the first bearer, got exit %d, %d mints, %d deletes", got.code, mints.Load(), deletes.Load())
	}
	badExec := filepath.Join(work, "without shebang")
	writeHCloudOracleFile(t, badExec, "not a binary\n", 0o700)
	got = run([]string{envRef}, "run", badExec)
	if got.code != 126 || got.out != "" || mints.Load() != 5 || deletes.Load() != 2 {
		t.Fatalf("exec failure must delete the unused bearer, got exit %d, %d mints, %d deletes", got.code, mints.Load(), deletes.Load())
	}
	longName := strings.Repeat("X", 32*os.Getpagesize()-len(ref)-2)
	oversize := run([]string{longName + "=" + ref}, "run", "/bin/sh", "-c", "echo launched")
	if oversize.code != 2 || oversize.out != "" || !strings.Contains(oversize.err, "exec limits") || mints.Load() != 5 {
		t.Fatalf("expanded environment must be checked before mint, got exit %d and %d mints", oversize.code, mints.Load())
	}
	must([]string{
		envRef, "ALIAS=" + ref + "/", "CF=gwref:cloudflare/dns@example.com",
		"GW_RUN_TEST_CHILD=reference", "GW_CF_PATH=/zones/" + f.cf.ZoneID("example.com") + "/dns_records",
	}, "run", executable, childTest)
	if mints.Load() != 7 || deletes.Load() != 2 || f.calls.Load() != 1 {
		t.Fatalf("expected two exact audiences and one forwarded request, got %d mints, %d deletions, %d upstream calls",
			mints.Load(), deletes.Load(), f.calls.Load())
	}

	must([]string{envRef, "GW_CA_FILE=system"}, "run", "/bin/sh", "-c", `
test -n "$V_GW_URL" && test "${V_GW_CA_FILE-unset}" = unset &&
    test "$SSL_CERT_FILE" = /dev/null
`)

	const cloudRef = "CF=gwref:cloudflare/dns@example.com"
	getTokens := func() []string {
		t.Helper()
		result := run([]string{envRef, cloudRef}, "run", "/bin/sh", "-c", `printf '%s\n' "$V" "$CF"`)
		values := strings.Fields(result.out)
		if result.code != 0 || len(values) != 2 || !bearer.Contains([]byte(values[0])) || !bearer.Contains([]byte(values[1])) {
			t.Fatal("expected two forwarding bearers")
		}
		return values
	}
	initial := getTokens()
	bin := filepath.Join(work, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	writeHCloudOracleFile(t, filepath.Join(bin, "hcloud"), "#!/bin/sh\nprintf '%s' \"$HCLOUD_TOKEN\"\n", 0o700)
	project := run([]string{"PATH=" + bin + ":/usr/bin:/bin"}, "hcloud", "server", "list")
	if project.code != 0 || !strings.HasPrefix(project.out, bearer.HetznerPrefix) || len(project.out) != bearer.HetznerLength {
		t.Fatal("gw hcloud did not hand off a project bearer")
	}
	start := mints.Load()
	for range 65 {
		must([]string{envRef, cloudRef}, "run", "/bin/true")
	}
	t.Run("parallel cache hits", func(t *testing.T) {
		for i := range 8 {
			t.Run(fmt.Sprintf("parallel reuse %d", i), func(t *testing.T) {
				t.Parallel()
				result := runHCloudOracle(t, work, append(slices.Clone(env), envRef, cloudRef), gw, "run", "/bin/true")
				if result.code != 0 || result.err != "" || mints.Load() != start {
					t.Fatalf("parallel cache reuse failed: exit %d, unexpected count %d", result.code, mints.Load())
				}
			})
		}
	})
	if mints.Load() != start {
		t.Fatalf("repeated references minted %d extra bearers", mints.Load()-start)
	}
	f.request(t, f.plain, http.MethodGet, "/hcloud/fixture/v1/servers", project.out, http.StatusOK)
	assertNoRunCredentialsOnDisk(t, work, append(slices.Clone(initial), project.out)...)

	got = run([]string{envRef}, "run", badExec)
	if got.code != 126 || deletes.Load() != 2 {
		t.Fatal("failed handoff deleted a reused bearer")
	}
	tty := runHCloudOracleTTY(t, work, env, gw, "env", "token", selector, "--out", export)
	if tty.code != 1 || tty.out != "" || !strings.Contains(tty.err, "redirect stdout") || mints.Load() != start {
		t.Fatalf("TTY export did not fail before mint: %d %q %q", tty.code, scrubSecrets(tty.out), scrubSecrets(tty.err))
	}
	got = run(nil, "env", "token", selector, "--out", export)
	lines := strings.Split(got.out, "\n")
	if got.code != 0 || got.err != "" || len(lines) != 3 || lines[0] != "path: "+export || !strings.HasPrefix(lines[1], "expires_at: ") ||
		bearer.Contains([]byte(got.out)) {
		t.Fatalf("unexpected export status: %d %q %q", got.code, scrubSecrets(got.out), scrubSecrets(got.err))
	}
	if expiry, err := time.Parse(time.RFC3339, strings.TrimPrefix(lines[1], "expires_at: ")); err != nil || !expiry.After(time.Now()) {
		t.Fatal("invalid export expiry")
	}
	if info, err := os.Stat(export); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("export must be a new private file")
	}
	for _, mode := range []string{"-x", "-v"} {
		bad := runHCloudOracle(t, work, env, "/bin/sh", "-c", `set "$1"; . "$2"`, "sh", mode, export)
		if bad.code == 0 || bearer.Contains([]byte(bad.out+bad.err)) {
			t.Fatalf("shell mode %s must refuse the export without showing credentials, code %d", mode, bad.code)
		}
	}
	consumer := runHCloudOracle(t, work, append(slices.Clone(env), "GW_RUN_TEST_CHILD=export"),
		"/bin/sh", "-c", `. "$1" || exit; shift; exec "$@"`, "sh", export, executable, childTest)
	if consumer.code != 0 || f.calls.Load() != 3 {
		t.Fatalf("export did not reach the forwarding recorder: %d %q %q", consumer.code, scrubSecrets(consumer.out), scrubSecrets(consumer.err))
	}
	got = run(nil, "env", "token", selector, "--out", export)
	if got.code != 1 || !strings.Contains(got.err, "already exists") || mints.Load() != start {
		t.Fatalf("replacement must fail before mint, got exit %d, %d mints", got.code, mints.Load())
	}
	must(nil, "release", "token:use="+selector)
	denied := run([]string{envRef}, "run", "/bin/true")
	if denied.code != 4 {
		t.Fatalf("released audience was reused: exit %d", denied.code)
	}
	must(nil, "request", "token:use="+selector)
	t.Run("parallel cache miss", func(t *testing.T) {
		for i := range 8 {
			t.Run(fmt.Sprint(i), func(t *testing.T) {
				t.Parallel()
				result := runHCloudOracle(t, work, append(slices.Clone(env), envRef), gw, "run", "/bin/true")
				if result.code != 0 || result.err != "" {
					t.Fatalf("parallel cache miss: exit %d, stderr %q", result.code, scrubSecrets(result.err))
				}
			})
		}
	})
	replacement := getTokens()
	if replacement[0] == initial[0] || replacement[1] != initial[1] || mints.Load() != start+2 {
		t.Fatal("release and regrant did not replace only the dead audience")
	}
	assertNoRunCredentialsOnDisk(t, work, append(initial, replacement...)...)

}

func TestRunForwardConsumer(t *testing.T) {
	mode := os.Getenv("GW_RUN_TEST_CHILD")
	if mode == "" {
		t.Skip("subprocess fixture")
	}
	name := "V"
	if mode == "export" {
		name = "GW_TOKEN"
	}
	if os.Getenv("SSL_CERT_FILE") != "/dev/null" || os.Getenv("SSL_CERT_DIR") == "" {
		t.Fatal("launcher changed process-wide CA settings for a forwarding reference")
	}
	if mode == "reference" {
		if os.Getenv("ALIAS") != os.Getenv(name) || os.Getenv("ALIAS_GW_URL") != os.Getenv(name+"_GW_URL") ||
			os.Getenv("ALIAS_GW_CA_FILE") != os.Getenv(name+"_GW_CA_FILE") {
			t.Fatal("duplicate audience was given different wiring")
		}
		checkRunForwardRequest(t, "CF", os.Getenv("GW_CF_PATH"), "")
	}
	checkRunForwardRequest(t, name, "/echo", "[REDACTED]")
}

func checkRunForwardRequest(t *testing.T, name, path, body string) {
	t.Helper()
	token, base, ca := os.Getenv(name), os.Getenv(name+"_GW_URL"), os.Getenv(name+"_GW_CA_FILE")
	if !strings.HasPrefix(token, bearer.ForwardPrefix) || len(token) != bearer.ForwardLength || !filepath.IsAbs(ca) ||
		!strings.HasPrefix(base, os.Getenv("GW_ORIGIN")+"/fwd/https/") {
		t.Fatalf("missing or invalid forwarding wiring for %s", name)
	}
	// The consuming client opts in to the supplied CA file.
	pem, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal("cannot read forwarding CA file")
	}
	pki := &e2ePKI{caPEM: pem}
	client := pki.httpClient(t, "")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+path, nil)
	if err != nil {
		t.Fatal(scrubSecrets(err.Error()))
	}
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", token))
	resp, err := openBearerRequest(client, req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || body != "" && string(got) != body {
		t.Fatalf("forwarding %s returned status %d and read error %v", name, resp.StatusCode, err)
	}
}

func assertNoRunCredentialsOnDisk(t *testing.T, work string, secrets ...string) {
	t.Helper()
	err := filepath.WalkDir(filepath.Join(work, ".gw"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, secret := range secrets {
			if secret == "" || bytes.Contains(raw, []byte(secret)) {
				return fmt.Errorf("credential found under .gw in %s", filepath.Base(path))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
