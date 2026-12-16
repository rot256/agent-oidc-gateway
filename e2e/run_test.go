//go:build e2e

package e2e_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func buildRunGW(t *testing.T, root string) string {
	t.Helper()
	gw := filepath.Join(root, "bx")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", gw, "../cmd/bx")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build gw: %v\n%s", err, out)
	}
	return gw
}

// runTestEnv is gw's environment for a test Baxter. home is in the
// test's temporary directory; gw's upward search for a workspace stops at
// home's parent, so a bx run against the test Baxter never finds the .gw
// of a directory enclosing the test's temporary directory (such as the
// caller's own workspace when TMPDIR lies inside it).
func runTestEnv(home string, gateway lifecycle) []string {
	return []string{
		"PATH=/usr/bin:/bin", "LC_ALL=C", "TZ=UTC", "TERM=dumb", "COLUMNS=80", "HOME=" + home,
		"CHECKPOINT_DISABLE=1", "BX_ORIGIN=" + gateway.agentOrigin,
		"BX_SERVER_CERT=" + gateway.pki.leafCertFn, "BX_CA_FILE=" + gateway.pki.caFile,
		"BX_CEILING_DIRECTORIES=" + filepath.Dir(home),
	}
}

// Count distinct response IDs so reuse is observable without inspecting logs.
type bearerIssues struct {
	issued sync.Map
	unique atomic.Int32
}

func (b *bearerIssues) count() int { return int(b.unique.Load()) }

func (b *bearerIssues) record(t *testing.T, w http.ResponseWriter, r *http.Request, next http.Handler) {
	t.Helper()
	rec := httptest.NewRecorder()
	next.ServeHTTP(rec, r)
	if rec.Code == http.StatusOK || rec.Code == http.StatusCreated {
		var result struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil || result.ID == "" {
			t.Error("successful bearer response without ID")
		} else if _, seen := b.issued.LoadOrStore(result.ID, true); !seen {
			b.unique.Add(1)
		}
	}
	maps.Copy(w.Header(), rec.Header())
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes())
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
	var issues bearerIssues
	issuedBearers := issues.count
	f := newBearerFixture(t, time.Hour, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == bearerRoute {
				mints.Add(1)
				issues.record(t, w, r, next)
				return
			}
			if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, bearerRoute+"/") {
				deletes.Add(1)
			}
			next.ServeHTTP(w, r)
		})
	})
	env := append(runTestEnv(root, f.gateway), "SSL_CERT_FILE=/dev/null", "SSL_CERT_DIR="+private)
	run := func(extra []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, work, append(slices.Clone(env), extra...), gw, args...)
	}
	must := func(extra []string, args ...string) {
		t.Helper()
		got := run(extra, args...)
		if got.code != 0 || got.err != "" {
			t.Fatalf("gw command returned %d, stdout %q, stderr %q", got.code, got.out, got.err)
		}
	}
	must([]string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init")
	grant := func(args ...string) {
		t.Helper()
		got := run(nil, append([]string{"add"}, args...)...)
		_, rest, _ := strings.Cut(got.out, "request_id: ")
		id, _, _ := strings.Cut(rest, "\n")
		if got.code != 10 || id == "" {
			t.Fatalf("bx add returned %d, stdout %q, stderr %q", got.code, got.out, got.err)
		}
		view, err := f.service.ApprovePageView(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		ctx := credservice.WithApprovalTerms(credservice.WithRequestNonce(t.Context(), view.RequestNonce), view.Terms)
		if _, err := f.service.ApproveRequest(ctx, id, "approver", nil); err != nil {
			t.Fatalf("approve %s: %v", id, err)
		}
	}

	offline := run([]string{"BX_SERVER_CERT=/no-pin"}, "run", "/bin/sh", "-c", "exit 42")
	if offline != (commandResult{code: 42}) {
		t.Fatalf("run without selections consulted enrollment settings: %+v", offline)
	}
	selector := "fixture@" + f.upstream.URL
	ref := "bxref:token/" + selector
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
		{[]string{"V=bxref:token/SECRET_SENTINEL"}, 2, "malformed reference in \"V\""},
		{[]string{envRef, "V_BX_URL="}, 2, "companion variable already set"},
		{[]string{envRef, "V_BX_CA_FILE=hostile.pem"}, 2, "companion variable already set"},
		{[]string{"V=bxref:cloudflare/dns"}, 2, "malformed reference"},
		{[]string{envRef}, 4, "no matching forwarding grant"},
	} {
		got := run(tc.extra, "run", "/bin/sh", "-c", "echo launched")
		if got.code != tc.code || got.out != "" || !strings.Contains(got.err, tc.text) || strings.Contains(got.err, "SECRET_SENTINEL") {
			t.Fatalf("reference error: got %d %q %q", got.code, got.out, got.err)
		}
	}
	if mints.Load() != 1 {
		t.Fatalf("expected one denied mint attempt, got %d", mints.Load())
	}
	for _, delimiter := range []string{"?", "#", ":"} {
		fromEnv := run([]string{envRef + delimiter}, "run", "/bin/true")
		if fromEnv.code != 2 || mints.Load() != 1 {
			t.Fatalf("empty delimiter %q was accepted", delimiter)
		}
	}

	grant("token:use="+selector, "cloudflare:dns=example.com", "hcloud:read=fixture")

	got := run([]string{envRef, "Z=bxref:token/fixture@https://other.example"}, "run", "/bin/sh", "-c", "echo launched")
	if got.code != 4 || got.out != "" || issuedBearers() != 1 || deletes.Load() != 0 {
		t.Fatalf("later denial: got exit %d, %d issued, %d deletes", got.code, issuedBearers(), deletes.Load())
	}
	badExec := filepath.Join(work, "without shebang")
	writeHCloudOracleFile(t, badExec, "not a binary\n", 0o700)
	got = run([]string{envRef}, "run", badExec)
	if got.code != 126 || got.out != "" || issuedBearers() != 1 || deletes.Load() != 0 {
		t.Fatalf("exec failure should reuse live bearer without deleting: exit %d, %d issued, %d deletes", got.code, issuedBearers(), deletes.Load())
	}
	longName := strings.Repeat("X", 32*os.Getpagesize()-len(ref)-2)
	oversize := run([]string{longName + "=" + ref}, "run", "/bin/sh", "-c", "echo launched")
	if oversize.code != 2 || oversize.out != "" || !strings.Contains(oversize.err, "exec limits") || issuedBearers() != 1 {
		t.Fatalf("expanded environment must be checked before mint, got exit %d and %d issued", oversize.code, issuedBearers())
	}
	must([]string{
		envRef, "ALIAS=" + ref + "/", "CF=bxref:cloudflare/dns@example.com",
		"GW_RUN_TEST_CHILD=reference", "GW_RUN_TEST_ORIGIN=" + f.gateway.agentOrigin, "GW_CF_PATH=/zones/" + f.cf.ZoneID("example.com") + "/dns_records",
	}, "run", executable, childTest)
	if issuedBearers() != 2 || deletes.Load() != 0 || f.calls.Load() != 1 {
		t.Fatalf("expected two exact audiences issued and one forwarded request, got %d issued, %d deletions, %d upstream calls",
			issuedBearers(), deletes.Load(), f.calls.Load())
	}

	must([]string{envRef, "BX_CA_FILE=system"}, "run", "/bin/sh", "-c", `
test -n "$V_BX_URL" && test -r "$V_BX_CA_FILE" &&
    test "$SSL_CERT_FILE" = /dev/null
`)

	const cloudRef = "CF=bxref:cloudflare/dns@example.com"
	getTokens := func() []string {
		t.Helper()
		result := run([]string{envRef, cloudRef}, "run", "/bin/sh", "-c", `printf '%s\n' "$V" "$CF"`)
		values := strings.Fields(result.out)
		if result.code != 0 || len(values) != 2 ||
			!strings.HasPrefix(values[0], bearer.ForwardPrefix) || len(values[0]) != bearer.ForwardLength ||
			!strings.HasPrefix(values[1], bearer.ForwardPrefix) || len(values[1]) != bearer.ForwardLength {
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
		t.Fatal("bx hcloud did not hand off a project bearer")
	}
	// The value given to the child only works on its invocation's relay.
	f.request(t, f.owner, http.MethodGet, "/hcloud/fixture/v1/servers", project.out, http.StatusUnauthorized)
	must([]string{"BX_HCLOUD_PROJECT=fixture", "GW_RUN_TEST_CHILD=hcloud"}, "run", executable, childTest)

	startIssued := issuedBearers()
	for range 65 {
		must([]string{envRef, cloudRef}, "run", "/bin/true")
	}
	if issuedBearers() != startIssued || deletes.Load() != 0 {
		t.Fatalf("65 runs minted %d extra bearers and deleted %d", issuedBearers()-startIssued, deletes.Load())
	}
	t.Run("parallel runs reuse without exhausting cap", func(t *testing.T) {
		const workers = 70
		errs := make(chan error, workers)
		start := make(chan struct{})
		for i := range workers {
			go func(idx int) {
				<-start
				result := runCommand(t, work, append(slices.Clone(env), envRef, cloudRef), gw, "run", "/bin/true")
				if result.code != 0 || result.err != "" {
					errs <- fmt.Errorf("parallel run %d failed: exit %d, stderr present: %t", idx, result.code, result.err != "")
					return
				}
				errs <- nil
			}(i)
		}
		close(start)
		for range workers {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
	})
	if issuedBearers() != startIssued || deletes.Load() != 0 {
		t.Fatalf("parallel runs minted %d extra bearers and deleted %d", issuedBearers()-startIssued, deletes.Load())
	}
	assertNoRunCredentialsOnDisk(t, work, append(slices.Clone(initial), project.out)...)
	if cacheFiles, err := filepath.Glob(filepath.Join(work, ".bx", "gens", "*", "fixed-bearers.json")); err != nil || len(cacheFiles) != 0 {
		t.Fatalf("unexpected fixed-bearers.json files: %v (err=%v)", cacheFiles, err)
	}

	got = run([]string{envRef}, "run", badExec)
	if got.code != 126 || issuedBearers() != startIssued || deletes.Load() != 0 {
		t.Fatalf("failed handoff must not mint or delete a reused bearer: exit %d, issued=%d, deletes=%d",
			got.code, issuedBearers()-startIssued, deletes.Load())
	}
	// Forwarding via GW_TOKEN (e.g. for a separate program or shell pipeline)
	// uses bx run directly with zero credentials written to disk.
	consumer := run([]string{"GW_TOKEN=" + ref, "GW_RUN_TEST_CHILD=gw_token", "GW_RUN_TEST_ORIGIN=" + f.gateway.agentOrigin},
		"run", "/bin/sh", "-c", `exec "$@"`, "sh", executable, childTest)
	if consumer.code != 0 || f.calls.Load() != 3 || issuedBearers() != startIssued || deletes.Load() != 0 {
		t.Fatalf("GW_TOKEN forwarding via bx run failed: exit %d (calls=%d, issued=%d, deletes=%d)",
			consumer.code, f.calls.Load(),
			issuedBearers()-startIssued, deletes.Load())
	}
	must(nil, "rm", "token:use="+selector)
	denied := run([]string{envRef}, "run", "/bin/true")
	if denied.code != 4 {
		t.Fatalf("released audience was reused: exit %d", denied.code)
	}
	grant("token:use=" + selector)
	t.Run("parallel regrant runs", func(t *testing.T) {
		for i := range 24 {
			t.Run(fmt.Sprint(i), func(t *testing.T) {
				t.Parallel()
				result := runCommand(t, work, append(slices.Clone(env), envRef), gw, "run", "/bin/true")
				if result.code != 0 || result.err != "" {
					t.Fatalf("parallel regrant run: exit %d, stderr present: %t", result.code, result.err != "")
				}
			})
		}
	})
	replacement := getTokens()
	if replacement[0] == initial[0] || replacement[1] == initial[1] || issuedBearers() != startIssued+1 {
		t.Fatalf("release and regrant did not replace only the dead audience: issued=%d", issuedBearers()-startIssued)
	}
	assertNoRunCredentialsOnDisk(t, work, append(initial, replacement...)...)

}

// TestRunForwardConsumer is the process bx run starts in
// TestIntegrationRunForwarding. It runs under the package's isolation guard
// like any test, so it learns Baxter origin from GW_RUN_TEST_ORIGIN,
// which the guard leaves alone, rather than from BX_ORIGIN.
func TestRunForwardConsumer(t *testing.T) {
	mode := os.Getenv("GW_RUN_TEST_CHILD")
	if mode == "" {
		t.Skip("subprocess fixture")
	}
	if mode == "hcloud" {
		checkLocalRequest(t, "hcloud", os.Getenv("HCLOUD_TOKEN"), os.Getenv("HCLOUD_ENDPOINT"), os.Getenv("SSL_CERT_FILE"), "/servers", "")
		return
	}
	name := "V"
	if mode == "gw_token" {
		name = "GW_TOKEN"
	}
	if os.Getenv("SSL_CERT_FILE") != "/dev/null" || os.Getenv("SSL_CERT_DIR") == "" {
		t.Fatal("launcher changed process-wide CA settings for a forwarding reference")
	}
	if mode == "reference" {
		if os.Getenv("ALIAS") != os.Getenv(name) || os.Getenv("ALIAS_BX_URL") != os.Getenv(name+"_BX_URL") ||
			os.Getenv("ALIAS_BX_CA_FILE") != os.Getenv(name+"_BX_CA_FILE") {
			t.Fatal("duplicate audience was given different wiring")
		}
		checkRunForwardRequest(t, "CF", os.Getenv("GW_CF_PATH"), "")
	}
	checkRunForwardRequest(t, name, "/echo", "upstream-ok")
}

func checkRunForwardRequest(t *testing.T, name, path, body string) {
	t.Helper()
	token, base, ca := os.Getenv(name), os.Getenv(name+"_BX_URL"), os.Getenv(name+"_BX_CA_FILE")
	if !strings.HasPrefix(token, bearer.ForwardPrefix) || len(token) != bearer.ForwardLength || !filepath.IsAbs(ca) ||
		!strings.HasPrefix(base, "https://127.0.0.1:") || !strings.Contains(base, "/fwd/https/") || strings.HasPrefix(base, os.Getenv("GW_RUN_TEST_ORIGIN")+"/") {
		t.Fatalf("missing or invalid forwarding wiring for %s", name)
	}
	checkLocalRequest(t, name, token, base, ca, path, body)
}

func checkLocalRequest(t *testing.T, name, token, base, ca, path, body string) {
	t.Helper()
	// The consuming client opts in to the supplied CA file.
	pem, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal("cannot read forwarding CA file")
	}
	pki := &e2ePKI{caPEM: pem}
	client := pki.httpClient(t, "")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+path, nil)
	if err != nil {
		t.Fatal(err)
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
	err := filepath.WalkDir(filepath.Join(work, ".bx"), func(path string, entry fs.DirEntry, err error) error {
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

// TestRunTestEnvKeepsGWInsideTheTest: with runTestEnv, bx run below a
// directory that holds an enrolled .gw (the caller's workspace, when
// TMPDIR lies inside it) does not find it: the upward search stops at the
// test's directory.
func TestRunTestEnvKeepsGWInsideTheTest(t *testing.T) {
	outer := t.TempDir()
	callerState := filepath.Join(outer, ".bx")
	if err := os.Mkdir(callerState, 0o700); err != nil {
		t.Fatal(err)
	}
	enrolled.WritePrivateFile(t, filepath.Join(callerState, "current"), []byte("caller-generation\n"))
	root := filepath.Join(outer, "test")
	home, work := filepath.Join(root, "home"), filepath.Join(root, "work")
	for _, dir := range []string{home, work} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	gw := buildRunGW(t, root)
	pki := newE2EPKI(t, t.TempDir())
	got := runCommand(t, work, runTestEnv(home, newLifecycle(t, pki)), gw, "status")
	if got.code == 0 || !strings.Contains(got.err, "workspace not found") {
		t.Fatalf("bx status below an enrolled .gw: %+v", got)
	}
	if raw, err := os.ReadFile(filepath.Join(callerState, "current")); err != nil || string(raw) != "caller-generation\n" {
		t.Fatalf("caller's .gw changed: %q, %v", raw, err)
	}
}
