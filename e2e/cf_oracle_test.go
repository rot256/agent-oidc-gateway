//go:build e2e

package e2e_test

import (
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/decider"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// TestCFOracle runs the pinned Cloudflare cf CLI through `bx cf` and the
// plain `cf` argv0 link against a real Baxter and the Cloudflare fake.
// Every invocation runs with Baxter as cf's API base; without a
// selectable grant, commands that call the API print Baxter's answer.
func TestCFOracle(t *testing.T) {
	cf := cfOracle(t)
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	gw := buildRunGW(t, root)
	work, links, native, home := filepath.Join(root, "work"), filepath.Join(root, "links"), filepath.Join(root, "native"), filepath.Join(root, "home")
	for _, dir := range []string{work, links, native, home} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// The argv0 link comes first in PATH, as the global install arranges.
	if err := os.Symlink(gw, filepath.Join(links, "cf")); err != nil {
		t.Fatal(err)
	}
	// The native cf records the environment gw hands it, then runs the oracle.
	envDump := filepath.Join(root, "cf-env")
	writeHCloudOracleFile(t, filepath.Join(native, "cf"),
		"#!/bin/sh\nenv > '"+envDump+"'\ncat \"$NODE_EXTRA_CA_CERTS\" > '"+envDump+".ca'\nexec '"+cf+"' \"$@\"\n", 0o700)

	f := newBearerFixture(t, time.Hour, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == bearerRoute {
				t.Error("native cf requested a forwarding bearer")
			}
			if strings.HasPrefix(r.URL.Path, "/fwd/") {
				if r.ProtoMajor != 3 || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
					t.Error("cf request lacks enrolled HTTP/3 transport")
				}
				if len(r.Header.Values("Authorization")) != 0 {
					t.Error("cf authorization reached Baxter from the client")
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	// The agent's own extra CA file stays trusted next to Baxter CA.
	agentCA := newE2EPKI(t, t.TempDir()).caPEM
	agentCAFile := filepath.Join(root, "agent-ca.pem")
	writeHCloudOracleFile(t, agentCAFile, string(agentCA), 0o600)
	env := append(runTestEnv(home, f.gateway), "PATH="+links+":"+native+":/usr/bin:/bin", "NODE_EXTRA_CA_CERTS="+agentCAFile,
		"CLOUDFLARE_API_TOKEN=ambient-agent-token", "CLOUDFLARE_API_BASE_URL=https://127.0.0.1:1/client/v4",
		// Extra API headers with an authorization key would replace the bearer.
		`CLOUDFLARE_API_HEADERS={"Authorization":"Bearer ambient-header-token"}`)
	// A project .env must not redirect cf or replace the bearer.
	writeHCloudOracleFile(t, filepath.Join(work, ".env"),
		"CLOUDFLARE_API_TOKEN=dotenv-token\nCLOUDFLARE_API_BASE_URL=https://127.0.0.1:1/client/v4\n", 0o600)
	run := func(extra []string, name string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, work, append(slices.Clone(env), extra...), name, args...)
	}
	if got := run([]string{"BX_CLIENT_TOKEN=" + enrolled.Token}, gw, "init"); got.code != 0 {
		t.Fatalf("init: %+v", got)
	}

	link := filepath.Join(links, "cf")
	zone := f.cf.ZoneID("example.com")
	list := []string{"dns", "records", "list", "--zone", zone}

	// cfEnv reads the environment gw handed the native cf last.
	cfEnv := func() (string, map[string]string) {
		t.Helper()
		dump, err := os.ReadFile(envDump)
		if err != nil {
			t.Fatal(err)
		}
		vars := map[string]string{}
		for _, line := range strings.Split(string(dump), "\n") {
			name, value, _ := strings.Cut(line, "=")
			vars[name] = value
		}
		return string(dump), vars
	}
	// noGrant checks that an API command without a selectable grant prints
	// Baxter's answer and fails, without reaching Cloudflare.
	noGrant := func(extra []string, name string, args ...string) {
		t.Helper()
		got := run(extra, name, args...)
		if got.code == 0 || got.out != "" || !strings.Contains(got.err, cfNoGrantMessage) {
			t.Fatalf("%s %q without a grant: %+v", name, args, got)
		}
		if _, vars := cfEnv(); !strings.HasPrefix(vars["CLOUDFLARE_API_TOKEN"], bearer.ForwardPrefix) {
			t.Fatal("cf did not receive a local authorization value")
		}
		if len(f.cf.SeenProtectedAuth()) != 0 {
			t.Fatal("cf reached Cloudflare without a grant")
		}
	}

	// Without a grant, commands that do not call the API work unchanged.
	{
		if got := run(nil, link, "--version"); got.code != 0 || got.out != "1.1.0\n" {
			t.Fatalf("cf --version: %+v", got)
		}
		if got := run(nil, link, "--help"); got.code != 0 || !strings.Contains(got.out, "dns") {
			t.Fatalf("cf --help: %+v", got)
		}
		if got := run(nil, gw, "cf", "dns", "records", "list", "--help"); got.code != 0 || !strings.Contains(got.out, "--zone") {
			t.Fatalf("bx cf help: %+v", got)
		}
		if got := run(nil, link, append(slices.Clone(list), "--dry-run")...); got.code != 0 || !strings.Contains(got.out, `"method": "GET"`) {
			t.Fatalf("cf dry run: %+v", got)
		}
		if got := run(nil, link, "schema", "dns", "records", "list"); got.code != 0 {
			t.Fatalf("cf schema: %+v", got)
		}
		if got := run(nil, link, "d1", "migrations", "create", "init"); got.code != 0 {
			t.Fatalf("cf d1 migrations create: %+v", got)
		}
		if _, vars := cfEnv(); !strings.HasPrefix(vars["CLOUDFLARE_API_TOKEN"], bearer.ForwardPrefix) {
			t.Fatal("cf did not receive a local authorization value")
		}
		if len(f.cf.SeenProtectedAuth()) != 0 {
			t.Fatal("a local cf command reached Cloudflare")
		}
	}

	// An API command without a grant prints Baxter's answer.
	noGrant(nil, link, list...)
	noGrant(nil, gw, append([]string{"cf"}, list...)...)

	f.approveAdd(t, run(nil, gw, "add", "cloudflare:dns=example.com"))

	// A selection that names no live grant gets the same answer; a malformed
	// one is refused before cf starts.
	{
		noGrant([]string{"BX_CLOUDFLARE_GRANT=workers@account"}, link, list...)
		got := run([]string{"BX_CLOUDFLARE_GRANT=dns"}, link, list...)
		if got.code != 2 || !strings.Contains(got.err, "invalid Cloudflare selection") {
			t.Fatalf("malformed selection: %+v", got)
		}
	}

	// Read through Baxter.
	{
		for _, argv := range [][]string{append([]string{link}, list...), append([]string{gw, "cf"}, list...)} {
			got := run([]string{"BX_CLOUDFLARE_GRANT=dns@example.com"}, argv[0], argv[1:]...)
			if got.code != 0 || !strings.Contains(got.out, `"rec1"`) {
				t.Fatalf("%v: %+v", argv, got)
			}
		}
		// The only live grant is picked without a selection.
		if got := run(nil, link, list...); got.code != 0 || !strings.Contains(got.out, `"rec1"`) {
			t.Fatalf("inferred grant: %+v", got)
		}
		minted := map[string]bool{}
		for _, tok := range f.cf.Snapshot() {
			minted[tok.Value] = true
		}
		seen := f.cf.SeenProtectedAuth()
		if len(seen) != 3 {
			t.Fatalf("expected three Cloudflare calls, got %d", len(seen))
		}
		for _, auth := range seen {
			if !minted[auth] || strings.HasPrefix(auth, bearer.ForwardPrefix) {
				t.Fatal("Cloudflare saw something other than the minted token")
			}
		}
		dump, vars := cfEnv()
		if tok := vars["CLOUDFLARE_API_TOKEN"]; !strings.HasPrefix(tok, bearer.ForwardPrefix) || len(tok) != bearer.ForwardLength {
			t.Fatal("cf did not get a local authorization value")
		}
		if got, want := vars["CLOUDFLARE_API_BASE_URL"], "/fwd/https/"+strings.TrimPrefix(f.cf.BaseURL(), "https://"); !strings.HasPrefix(got, "https://127.0.0.1:") || strings.HasPrefix(got, f.gateway.agentOrigin+"/") || !strings.HasSuffix(got, want) {
			t.Fatalf("API base URL = %q, want %q", got, want)
		}
		if got := vars["CF_SEND_TELEMETRY"]; got != "false" {
			t.Fatalf("CF_SEND_TELEMETRY = %q, want false", got)
		}
		ca := vars["NODE_EXTRA_CA_CERTS"]
		if !filepath.IsAbs(ca) || ca == agentCAFile {
			t.Fatalf("NODE_EXTRA_CA_CERTS = %q", ca)
		}
		if bundle, err := os.ReadFile(envDump + ".ca"); err != nil || !strings.Contains(string(bundle), string(agentCA)) {
			t.Fatalf("NODE_EXTRA_CA_CERTS bundle lacks the agent's CA: %v", err)
		}
		// The minted token never reaches the agent: not in cf's environment
		// and not in any file under the agent's home or workspace.
		for value := range minted {
			if strings.Contains(dump, value) {
				t.Fatal("cf's environment holds a minted Cloudflare token")
			}
		}
		for _, dir := range []string{home, work} {
			err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil || !d.Type().IsRegular() {
					return err
				}
				body, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				for value := range minted {
					if strings.Contains(string(body), value) {
						t.Errorf("%s holds a minted Cloudflare token", path)
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
	}

	// Zone outside the grant is refused.
	{
		before := len(f.cf.SeenProtectedAuth())
		got := run(nil, link, "dns", "records", "list", "--zone", f.cf.ZoneID("example.org"))
		if got.code == 0 || strings.Contains(got.out, `"rec1"`) || len(f.cf.SeenProtectedAuth()) != before+1 {
			t.Fatalf("other zone: %+v", got)
		}
	}

	// Several live grants without a selection get Baxter's answer.
	f.approveAdd(t, run(nil, gw, "add", "cloudflare:workers=account"))
	before := len(f.cf.SeenProtectedAuth())
	got := run(nil, link, list...)
	if got.code == 0 || !strings.Contains(got.err, cfNoGrantMessage) || len(f.cf.SeenProtectedAuth()) != before {
		t.Fatalf("several grants without a selection: %+v", got)
	}

	// A named scope can be requested under an intent before any live grant
	// exists. A local command must not request access.
	t.Run("intent", func(t *testing.T) {
		const intent = "Manage DNS in example.com only."
		var decisions atomic.Int32
		jev := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var payload struct{ State decider.Input }
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Error(err)
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			decisions.Add(1)
			req := payload.State.Request
			if payload.State.Intent != intent || req.Permission != "cloudflare:dns" || req.CloudflareResource == "" {
				t.Errorf("unexpected Cloudflare decision: %+v", req)
			}
			w.Header().Set("Content-Type", "application/json")
			if req.Target == "example.com" {
				io.WriteString(w, `{"answers":{"decision":{"choice":"approve","probabilities":{"approve":0.95,"deny":0.05},"confidence":0.95}},"model":"jev-1.14.0"}`)
			} else {
				io.WriteString(w, `{"answers":{"decision":{"choice":"deny","probabilities":{"approve":0.05,"deny":0.95},"confidence":0.95}},"model":"jev-1.14.0"}`)
			}
		}))
		defer jev.Close()
		f := newBearerFixtureWithOptions(t, time.Hour, func(cfg *config.Config) {
			cfg.Deciders = map[string]config.DeciderConfig{
				"fixture": {Kind: config.DeciderKindJev, Endpoint: jev.URL + "/v1/systemone", Model: "jev-latest", APIKey: secret.New("fixture")},
			}
			cfg.Access["cloudflare"] = &config.AccessEntry{Auto: true, Decider: "fixture"}
		}, []credservice.ManagerOption{credservice.WithDeciderHTTPClient(jev.Client())})
		work := t.TempDir()
		env := append(runTestEnv(t.TempDir(), f.gateway), "PATH="+links+":"+native+":/usr/bin:/bin")
		run := func(extra string, args ...string) commandResult {
			t.Helper()
			if extra == "" {
				return runCommand(t, work, env, gw, args...)
			}
			return runCommand(t, work, append(slices.Clone(env), extra), gw, args...)
		}
		if got := run("BX_CLIENT_TOKEN="+enrolled.Token, "init"); got.code != 0 {
			t.Fatalf("enrollment: %+v", got)
		}
		f.approveAdd(t, run("", "intent", intent))
		if got := run("", "wait"); got.code != 0 {
			t.Fatalf("wait for intent: %+v", got)
		}
		const selected = "BX_CLOUDFLARE_GRANT=dns@example.com"
		if got := run(selected, "cf", "--version"); got.code != 0 || decisions.Load() != 0 || len(f.cf.Snapshot()) != 0 {
			t.Fatalf("local command requested access: %+v", got)
		}
		for range 2 {
			got := run(selected, "cf", "dns", "records", "list", "--zone", f.cf.ZoneID("example.com"))
			if got.code != 0 || !strings.Contains(got.out, `"rec1"`) {
				t.Fatalf("intent-selected read: %+v", got)
			}
		}
		if decisions.Load() != 1 {
			t.Fatalf("decisions for repeated read = %d, want 1", decisions.Load())
		}
		got := run("BX_CLOUDFLARE_GRANT=dns@example.org", "cf", "dns", "records", "list", "--zone", f.cf.ZoneID("example.org"))
		if got.code == 0 || decisions.Load() != 2 || len(f.cf.SeenProtectedAuth()) != 2 {
			t.Fatalf("another zone under the same intent: %+v, decisions=%d, calls=%d", got, decisions.Load(), len(f.cf.SeenProtectedAuth()))
		}
	})

	// A single exact standing grant is inferred with no explicit selection.
	t.Run("standing", func(t *testing.T) {
		f := newConfiguredBearerFixture(t, time.Hour, func(cfg *config.Config) {
			cfg.CredentialGroups["cloudflare-standing"] = []string{"cloudflare:dns example.com"}
			cfg.Access["cloudflare-standing"] = &config.AccessEntry{None: true}
		})
		work, home := filepath.Join(t.TempDir(), "work"), t.TempDir()
		if err := os.Mkdir(work, 0o700); err != nil {
			t.Fatal(err)
		}
		env := append(runTestEnv(home, f.gateway), "PATH="+links+":"+native+":/usr/bin:/bin")
		run := func(extra []string, name string, args ...string) commandResult {
			t.Helper()
			return runCommand(t, work, append(slices.Clone(env), extra...), name, args...)
		}
		if got := run([]string{"BX_CLIENT_TOKEN=" + enrolled.Token}, gw, "init"); got.code != 0 {
			t.Fatalf("init: %+v", got)
		}
		if got := run(nil, gw, "caps"); got.code != 0 || !strings.Contains(got.out, "cloudflare:dns example.com") {
			t.Fatalf("bx caps does not list the standing rule: %+v", got)
		}
		list := []string{"dns", "records", "list", "--zone", f.cf.ZoneID("example.com")}
		for _, extra := range [][]string{nil, {"BX_CLOUDFLARE_GRANT=dns@example.com"}} {
			if got := run(extra, link, list...); got.code != 0 || !strings.Contains(got.out, `"rec1"`) {
				t.Fatalf("cf with standing access %q: %+v", extra, got)
			}
			if _, vars := cfEnv(); !strings.HasPrefix(vars["CLOUDFLARE_API_TOKEN"], bearer.ForwardPrefix) {
				t.Fatal("cf did not get local authorization for standing access")
			}
		}
		if got := run(nil, gw, "status", "--full"); got.code != 0 || !strings.Contains(got.out, "live_grants: 0\n") {
			t.Fatalf("standing access shows as a grant: %+v", got)
		}
		if seen := f.cf.SeenProtectedAuth(); len(seen) != 2 {
			t.Fatalf("expected two Cloudflare calls, got %d", len(seen))
		}
		// A selection standing access does not cover gets Baxter's answer.
		got := run([]string{"BX_CLOUDFLARE_GRANT=dns@example.org"}, link, "dns", "records", "list", "--zone", f.cf.ZoneID("example.org"))
		if got.code == 0 || !strings.Contains(got.err, cfNoGrantMessage) || len(f.cf.SeenProtectedAuth()) != 2 {
			t.Fatalf("selection outside standing access: %+v", got)
		}
	})
}

// cfOracle returns the pinned cf binary, or skips the test without one.
func cfOracle(t *testing.T) string {
	t.Helper()
	cf := os.Getenv("GW_CF_ORACLE")
	if cf == "" && os.Getenv("GW_REQUIRE_CF_ORACLE") == "" {
		t.Skip("set GW_CF_ORACLE")
	}
	if !filepath.IsAbs(cf) {
		t.Fatal("the cf oracle must be provisioned at an absolute path")
	}
	return cf
}

// TestCFOracleUnusableGateway runs the pinned cf CLI for an enrolled agent
// with Cloudflare grants whose Baxter cannot be used: at the live bearer
// limit, locked, and stopped. cf still runs, pointed at an API base that
// reaches nothing, after one note on stderr; a malformed selection is still
// refused before cf starts.
func TestCFOracleUnusableGateway(t *testing.T) {
	cf := cfOracle(t)
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	gw := buildRunGW(t, root)
	work, links, native, home := filepath.Join(root, "work"), filepath.Join(root, "links"), filepath.Join(root, "native"), filepath.Join(root, "home")
	for _, dir := range []string{work, links, native, home} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(gw, filepath.Join(links, "cf")); err != nil {
		t.Fatal(err)
	}
	envDump := filepath.Join(root, "cf-env")
	writeHCloudOracleFile(t, filepath.Join(native, "cf"),
		"#!/bin/sh\nenv > '"+envDump+"'\nexec '"+cf+"' \"$@\"\n", 0o700)

	var locked atomic.Bool
	f := newBearerFixture(t, time.Hour, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// a locked Baxter instance still authenticates agents and answers
			// "locked" on its control API.
			if locked.Load() && strings.HasPrefix(r.URL.Path, "/gw/v1/") {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":{"code":"locked","message":"Baxter is locked."}}`+"\n")
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	env := append(runTestEnv(home, f.gateway), "PATH="+links+":"+native+":/usr/bin:/bin", "BX_CLOUDFLARE_GRANT=dns@example.com")
	run := func(t *testing.T, extra []string, name string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, work, append(slices.Clone(env), extra...), name, args...)
	}
	if got := run(t, []string{"BX_CLIENT_TOKEN=" + enrolled.Token}, gw, "init"); got.code != 0 {
		t.Fatalf("init: %+v", got)
	}
	for _, pair := range []string{"cloudflare:dns=example.com", "cloudflare:workers=account"} {
		f.approveAdd(t, run(t, nil, gw, "add", pair))
	}
	link := filepath.Join(links, "cf")

	// local checks that cf commands that do not call the API work, after the
	// note naming reason, with the placeholder token and an API base that
	// reaches nothing.
	local := func(t *testing.T, reason string) {
		t.Helper()
		note := "bx cf: " + reason
		if got := run(t, nil, link, "--version"); got.code != 0 || got.out != "1.1.0\n" || !strings.HasPrefix(got.err, note) ||
			!strings.HasSuffix(got.err, "; cf commands that call the Cloudflare API will fail\n") || strings.Count(got.err, "\n") != 1 {
			t.Fatalf("cf --version: %+v", got)
		}
		if got := run(t, nil, gw, "cf", "--help"); got.code != 0 || !strings.Contains(got.out, "dns") || !strings.HasPrefix(got.err, note) {
			t.Fatalf("bx cf --help: %+v", got)
		}
		if got := run(t, nil, link, "dns", "records", "list", "--zone", f.cf.ZoneID("example.com"), "--dry-run"); got.code != 0 ||
			!strings.Contains(got.out, `"method": "GET"`) || !strings.HasPrefix(got.err, note) {
			t.Fatalf("cf dry run: %+v", got)
		}
		dump, err := os.ReadFile(envDump)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"CLOUDFLARE_API_TOKEN=" + gwclient.CloudflareNoGrantToken + "\n", "CLOUDFLARE_API_BASE_URL=https://no-gateway.invalid/client/v4\n"} {
			if !strings.Contains(string(dump), want) {
				t.Fatalf("cf environment lacks %q", want)
			}
		}
		// A malformed selection is a local error and still stops bx cf.
		if got := run(t, []string{"BX_CLOUDFLARE_GRANT=dns"}, link, "--version"); got.code != 2 || got.out != "" ||
			!strings.Contains(got.err, "invalid Cloudflare selection") {
			t.Fatalf("malformed selection: %+v", got)
		}
	}

	// Each case runs as its own subtest so that each one shows its own
	// failure; the state they leave behind does not affect the next.
	t.Run("bearer limit", func(t *testing.T) {
		// Every slot holds a bearer for another grant, none for the selected one.
		session, err := gwclient.OpenGatewaySession(t.Context(), gwclient.SessionOptions{Cwd: work, Getenv: func(key string) string {
			for i := len(env) - 1; i >= 0; i-- {
				if name, value, _ := strings.Cut(env[i], "="); name == key {
					return value
				}
			}
			return ""
		}})
		if err != nil {
			t.Fatal(err)
		}
		for range 64 {
			f.gateway.expect(t, session.HTTPClient, bearerRoute, "", map[string]string{"audience": "cloudflare/workers@account"}, http.StatusOK, nil)
		}
		_ = session.Close()
		if got := run(t, nil, link, "--version"); got.code != 0 || got.err != "" {
			t.Fatalf("local version with all forwarding slots in use: %+v", got)
		}
		got := run(t, nil, link, "dns", "records", "list", "--zone", f.cf.ZoneID("example.com"))
		if got.code == 0 || len(f.cf.SeenProtectedAuth()) != 0 {
			t.Fatalf("API request with no forwarding slots: %+v", got)
		}
	})
	t.Run("locked", func(t *testing.T) {
		locked.Store(true)
		defer locked.Store(false)
		local(t, "the Baxter server is locked; an operator must unlock it before agents can use it")
	})
	t.Run("stopped", func(t *testing.T) {
		if err := f.server.Close(); err != nil {
			t.Fatal(err)
		}
		local(t, "could not reach Baxter")
	})
	if len(f.cf.SeenProtectedAuth()) != 0 {
		t.Fatal("cf reached Cloudflare without a usable Baxter")
	}
}

// approveAdd approves the request a bx add sent for approval (the
// fixture's rules need an approver, so they give grants, not standing
// access).
func (f *bearerFixture) approveAdd(t *testing.T, add commandResult) {
	t.Helper()
	_, rest, ok := strings.Cut(add.out, "request_id: ")
	id, _, _ := strings.Cut(rest, "\n")
	if add.code != 10 || !ok || id == "" {
		t.Fatalf("bx add did not send a request for approval: %+v", add)
	}
	f.approve(t, id)
}

const cfNoGrantMessage = "[10000] No Cloudflare grant for this request."
