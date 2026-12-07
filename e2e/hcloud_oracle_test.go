//go:build e2e

package e2e_test

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"io"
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

	"github.com/rot256/agent-oidc-gateway/internal/agenthttp"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

type hcloudOracleResult struct {
	out, err string
	code     int
}

func runHCloudOracle(t *testing.T, dir string, env []string, name string, args ...string) hcloudOracleResult {
	t.Helper()
	var out, stderr bytes.Buffer
	cmd := exec.CommandContext(t.Context(), name, args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, &out, &stderr
	if err := cmd.Run(); err != nil && (cmd.ProcessState == nil || cmd.ProcessState.ExitCode() < 0) {
		t.Fatalf("run tool: %v", err)
	}
	return hcloudOracleResult{out.String(), stderr.String(), cmd.ProcessState.ExitCode()}
}

func requireHCloudOracleResult(t *testing.T, got, want hcloudOracleResult) {
	t.Helper()
	if got != want {
		t.Fatalf("wrapped code %d, stdout %q, stderr %q\nnative code %d, stdout %q, stderr %q",
			got.code, scrubSecrets(got.out), scrubSecrets(got.err), want.code, scrubSecrets(want.out), scrubSecrets(want.err))
	}
}

func writeHCloudOracleFile(t *testing.T, path, value string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), mode); err != nil {
		t.Fatal(err)
	}
}

type hcloudOracleTrace struct {
	mu    sync.Mutex
	calls []string
}

func (s *hcloudOracleTrace) add(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, r.Method+" "+r.URL.RequestURI())
}

func (s *hcloudOracleTrace) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	calls := s.calls
	s.calls = nil
	slices.Sort(calls)
	return calls
}

const hcloudOracleServer = `{"id":10,"name":"fixture-server","status":"running","location":{"name":"fsn1"},"server_type":{"name":"cx23"},"public_net":{"ipv4":{"ip":"192.0.2.4"}}}`

func newHCloudOracleGateway(t *testing.T) (*bearerFixture, *hcloudOracleTrace, *hcloudOracleTrace, *hcloudOracleTrace, *atomic.Int32, func()) {
	t.Helper()
	var cloudTrace, storageTrace, gatewayTrace hcloudOracleTrace
	upstream := func(trace *hcloudOracleTrace, responses map[string]string) *httptest.Server {
		t.Helper()
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+testProjectSecret || r.Method != http.MethodGet {
				t.Error("provider recorder received unexpected authorization or method")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			trace.add(r)
			body, ok := responses[r.URL.Path]
			if !ok {
				t.Errorf("unexpected provider path %q", scrubSecrets(r.URL.Path))
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(s.Close)
		return s
	}
	cloud := upstream(&cloudTrace, map[string]string{
		"/v1/servers":    `{"servers":[` + hcloudOracleServer + `]}`,
		"/v1/servers/10": `{"server":` + hcloudOracleServer + `}`,
	})
	storage := upstream(&storageTrace, map[string]string{
		"/v1/storage_boxes": `{"storage_boxes":[]}`,
	})
	upstreamCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cloud.Certificate().Raw}))
	now := time.Now()
	var serverOffset atomic.Int64
	ttl := config.Duration(10 * time.Minute)
	cfg := enrolled.Config(t, &config.Config{
		Instance:  "hcloud-oracle",
		Lifetimes: config.LifetimesConfig{Access: config.Duration(time.Hour), DerivedTTL: &ttl},
		Hetzner: hetznerpolicy.HetznerConfig{Projects: map[string]hetznerpolicy.HetznerProjectConfig{
			"fixture": {Token: testProjectSecret}, "other": {Token: "unused-project-token"},
		}},
		CredentialGroups: map[string][]string{"hetzner": {"hcloud:read *", "hetzner:storage:read *"}},
		Access:           map[string]*config.AccessEntry{"hetzner": {None: true}},
	}, now)
	log := auditlog.New(io.Discard, 50)
	svc, err := credservice.NewUnlocked(cfg, log, credservice.WithClock(func() time.Time {
		return time.Now().Add(time.Duration(serverOffset.Load()))
	}))
	if err != nil {
		t.Fatal(err)
	}
	h := agenthttp.New(svc, log, hcloudproxy.WithCloudBaseURL(cloud.URL+"/v1"),
		hcloudproxy.WithHetznerBaseURL(storage.URL+"/v1"), hcloudproxy.WithUpstreamCA(upstreamCA))
	t.Cleanup(func() {
		_ = svc.Close()
		h.CloseIdleConnections()
	})
	pki := newE2EPKI(t, t.TempDir())
	ln, err := tlsutil.ListenAgent("127.0.0.1:0", pki.leafCert, svc.AgentTLSOptions())
	if err != nil {
		t.Fatal(err)
	}
	var mints atomic.Int32
	server := agenthttp.NewServer(h)
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == bearerRoute && r.Method == http.MethodPost {
			mints.Add(1)
		}
		if strings.HasPrefix(r.URL.Path, "/hcloud/") || strings.HasPrefix(r.URL.Path, "/hetzner/") {
			token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if len(token) != bearer.HetznerLength || !strings.HasPrefix(token, bearer.HetznerPrefix) ||
				r.TLS == nil || len(r.TLS.PeerCertificates) != 0 || r.Host != ln.Addr().String() {
				t.Error("expected a 64-character gateway bearer, gateway origin and TLS without a client certificate")
			}
			gatewayTrace.add(r)
		}
		h.ServeHTTP(w, r)
	})
	t.Cleanup(func() { _ = server.Close() })
	go func() { _ = server.Serve(ln) }()
	f := &bearerFixture{gateway: lifecycle{pki: pki, agentOrigin: "https://" + ln.Addr().String()}}
	f.plain = f.gateway.agent(t, nil)
	_, leaf := f.gateway.enroll(t, f.plain, enrolled.Token)
	f.owner = f.gateway.agent(t, leaf)
	return f, &gatewayTrace, &cloudTrace, &storageTrace, &mints, func() {
		serverOffset.Add(int64(11 * time.Minute))
	}
}

func testHCloudTerraform(t *testing.T, work, terraform, provider, export string, native, wrapped []string, gateway, cloud, storage *hcloudOracleTrace, expire func()) {
	t.Helper()
	const providerAddr = "registry.terraform.io/hetznercloud/hcloud"
	mirror := filepath.Join(work, "provider-mirror")
	platform := filepath.Join(mirror, providerAddr, "1.71.0", "linux_amd64")
	project := filepath.Join(work, "terraform project")
	for _, dir := range []string{platform, project} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(provider, filepath.Join(platform, "terraform-provider-hcloud_v1.71.0")); err != nil {
		t.Fatal(err)
	}
	terraformRC := filepath.Join(work, "terraform.rc")
	writeHCloudOracleFile(t, terraformRC, fmt.Sprintf(`provider_installation {
  filesystem_mirror {
    path = %q
    include = [%q]
  }
}
`, mirror, providerAddr), 0o600)
	writeHCloudOracleFile(t, filepath.Join(project, ".terraform.lock.hcl"), `provider "registry.terraform.io/hetznercloud/hcloud" {
  version = "1.71.0"
  constraints = "1.71.0"
  hashes = ["h1:ccAIPssRmFfdrXDTaMNc3zOAkuYaytbST+0iyY0IVJg="]
}
`, 0o600)
	writeHCloudOracleFile(t, filepath.Join(project, "main.tf"), `terraform {
  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "1.71.0"
    }
  }
}

provider "hcloud" {}
data "hcloud_servers" "all" {}
data "hcloud_storage_boxes" "all" {
  depends_on = [data.hcloud_servers.all]
}

output "resources" {
  value = [length(data.hcloud_servers.all.servers), length(data.hcloud_storage_boxes.all.storage_boxes)]
}
`, 0o600)
	tfEnv := []string{"TF_CLI_CONFIG_FILE=" + terraformRC, "TF_INPUT=0", "TF_CLI_ARGS_plan=-no-color"}
	native = append(slices.Clone(native), tfEnv...)
	wrapped = append(slices.Clone(wrapped), tfEnv...)
	chdir := "-chdir=" + project
	init := runHCloudOracle(t, work, native, terraform, chdir, "init", "-no-color", "-lockfile=readonly")
	if init.code != 0 || !strings.Contains(init.out, "Installed hetznercloud/hcloud v1.71.0") {
		t.Fatalf("pinned provider init failed (%d): %s\n%s", init.code, scrubSecrets(init.out), scrubSecrets(init.err))
	}
	for _, tc := range []struct {
		name string
		args []string
		code int
	}{
		{"changed plan", []string{"plan", "-detailed-exitcode"}, 2},
		{"empty destroy plan", []string{"plan", "-destroy", "-detailed-exitcode"}, 0},
		{"invalid option", []string{"plan", "-not-a-terraform-option"}, 1},
		{"expired export", []string{"plan", "-detailed-exitcode"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "expired export" {
				expire()
			}
			args := append([]string{chdir}, tc.args...)
			want := runHCloudOracle(t, work, native, terraform, args...)
			directGateway, directCloud, directStorage := gateway.take(), cloud.take(), storage.take()
			source := []string{"-c", ". \"$1\" || exit; shift; exec \"$@\"", "sh", export, terraform}
			got := runHCloudOracle(t, work, wrapped, "/bin/sh", append(source, args...)...)
			requireHCloudOracleResult(t, got, want)
			if want.code != tc.code {
				t.Fatalf("expected status %d, got %d: %s\n%s", tc.code, want.code, scrubSecrets(want.out), scrubSecrets(want.err))
			}
			if tc.code == 2 && (len(directGateway) != 2 || len(directCloud) != 1 || len(directStorage) != 1 ||
				!strings.HasPrefix(directGateway[0], "GET /hcloud/fixture/v1/servers") ||
				!strings.HasPrefix(directGateway[1], "GET /hetzner/fixture/v1/storage_boxes")) {
				t.Fatalf("Terraform failed to use both gateway routes: gateway=%v cloud=%v storage=%v", directGateway, directCloud, directStorage)
			}
			if tc.name == "expired export" && (len(directGateway) == 0 || len(directCloud) != 0 || len(directStorage) != 0) {
				t.Fatal("an expired bearer should reach the gateway and be refused before upstream dispatch")
			}
			if !slices.Equal(directGateway, gateway.take()) || !slices.Equal(directCloud, cloud.take()) || !slices.Equal(directStorage, storage.take()) {
				t.Fatal("native and sourced Terraform made different gateway or upstream requests")
			}
		})
	}
}

func TestHCloudOracle(t *testing.T) {
	hcloud := os.Getenv("GW_HCLOUD_ORACLE")
	terraform := os.Getenv("GW_TERRAFORM_ORACLE")
	provider := os.Getenv("GW_TERRAFORM_HCLOUD_PROVIDER")
	if hcloud == "" && terraform == "" && provider == "" && os.Getenv("GW_REQUIRE_HCLOUD_ORACLE") == "" {
		t.Skip("set GW_HCLOUD_ORACLE, GW_TERRAFORM_ORACLE and GW_TERRAFORM_HCLOUD_PROVIDER")
	}
	for _, path := range []string{hcloud, terraform, provider} {
		if !filepath.IsAbs(path) {
			t.Fatal("all hcloud and Terraform oracles must be provisioned at absolute paths")
		}
	}
	root := t.TempDir()
	gw := filepath.Join(root, "gw")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", gw, "../cmd/gw")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build gw: %v\n%s", err, out)
	}
	work := filepath.Join(root, "work")
	bin := filepath.Join(root, "bin")
	for _, dir := range []string{work, bin} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(hcloud, filepath.Join(bin, "hcloud")); err != nil {
		t.Fatal(err)
	}
	writeHCloudOracleFile(t, filepath.Join(bin, "ssh"), "#!/bin/sh\nprintf '%s\\000' \"$@\"\nprintf '%s' 'native ssh stderr' >&2\nexit 42\n", 0o700)
	base := []string{"PATH=" + bin + ":/usr/bin:/bin", "LC_ALL=C", "TZ=UTC", "TERM=dumb", "COLUMNS=80", "HOME=" + root, "CHECKPOINT_DISABLE=1"}
	gwRun := func(env []string, args ...string) hcloudOracleResult {
		return runHCloudOracle(t, work, env, gw, args...)
	}
	checkOK := func(result hcloudOracleResult) {
		t.Helper()
		if result.code != 0 || result.err != "" {
			t.Fatalf("code %d, stdout %q, stderr %q", result.code, scrubSecrets(result.out), scrubSecrets(result.err))
		}
	}
	if native := runHCloudOracle(t, work, base, hcloud, "version"); native != (hcloudOracleResult{out: "hcloud 1.72.1\n"}) {
		t.Fatalf("unexpected hcloud version: %+v", native)
	}
	if native := runHCloudOracle(t, work, base, terraform, "version"); native.code != 0 || !strings.HasPrefix(native.out, "Terraform v1.12.2\n") {
		t.Fatalf("unexpected Terraform version: %+v", native)
	}

	f, gateway, cloud, storage, mints, expire := newHCloudOracleGateway(t)
	origin, pki := f.gateway.agentOrigin, f.gateway.pki
	cloudEndpoint, storageEndpoint := origin+"/hcloud/fixture/v1", origin+"/hetzner/fixture/v1"
	controlEnv := append(slices.Clone(base), "GW_ORIGIN="+origin, "GW_SERVER_CERT="+pki.leafCertFn, "GW_CA_FILE="+pki.caFile)
	ambientCA := newE2EPKI(t, t.TempDir())
	poisoned := filepath.Join(root, "hostile.toml")
	hostileConfig := `active_context = "poisoned"
[[contexts]]
name = "poisoned"
token = "ambient-token-from-config"
[contexts.preferences]
endpoint = "https://127.0.0.1:1/v1"
hetzner_endpoint = "https://127.0.0.1:1/v1"
`
	writeHCloudOracleFile(t, poisoned, hostileConfig, 0o600)
	defaultConfigDir := filepath.Join(root, ".config", "hcloud")
	if err := os.MkdirAll(defaultConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	defaultConfig := filepath.Join(defaultConfigDir, "cli.toml")
	writeHCloudOracleFile(t, defaultConfig, hostileConfig, 0o600)
	wrapped := append(slices.Clone(controlEnv),
		"HCLOUD_CONFIG="+poisoned, "HCLOUD_CONTEXT=poisoned", "HCLOUD_TOKEN="+strings.Repeat("x", 64),
		"HCLOUD_ENDPOINT=https://127.0.0.1:1/v1", "HETZNER_ENDPOINT=https://127.0.0.1:1/v1",
		"HETZNER_TOKEN=hostile\nvalue", "SSL_CERT_FILE="+ambientCA.caFile,
	)
	offline := append(slices.Clone(base), "HOME=/proc/self/fd", "XDG_CONFIG_HOME=/proc/self/fd", "HCLOUD_CONFIG=/dev/null")
	for _, args := range [][]string{
		{"version"}, {"--help"}, {"server", "list", "--help"}, {"completion", "bash"},
		{"--unknown"}, {"server", "list", "--output"}, {"server", "definitely-not-a-command"},
		{"config", "get", "quiet"}, {"config", "set", "quiet", "true"}, {"context", "list"},
		{"server", "list"},
	} {
		t.Run("without enrollment "+strings.Join(args, " "), func(t *testing.T) {
			requireHCloudOracleResult(t, gwRun(wrapped, append([]string{"hcloud"}, args...)...), runHCloudOracle(t, work, offline, hcloud, args...))
		})
	}
	if mints.Load() != 0 || len(gateway.take()) != 0 {
		t.Fatal("hcloud without enrollment contacted the gateway")
	}
	checkOK(gwRun(append(slices.Clone(controlEnv), "GW_CLIENT_TOKEN="+enrolled.Token), "init", "--name", "hcloud-oracle"))
	checkOK(gwRun(controlEnv, "request", "hcloud:read=fixture", "hetzner:storage:read=fixture"))
	f.grant(t, "hcloud:read", "fixture")
	f.grant(t, "hetzner:storage:read", "fixture")
	directToken := f.issue(t, "hetzner/fixture", "").Token
	native := append(slices.Clone(offline), "HCLOUD_TOKEN="+directToken, "HCLOUD_ENDPOINT="+cloudEndpoint,
		"HETZNER_ENDPOINT="+storageEndpoint, "SSL_CERT_FILE="+pki.caFile)
	checkOK(gwRun(controlEnv, "use", "hcloud", "other"))
	for _, tc := range []struct {
		name string
		args []string
		path string
		code int
	}{
		{"cloud table", []string{"server", "list", "--output=columns=id,name,status"}, "/hcloud/fixture/v1/servers", 0},
		{"cloud JSON", []string{"--endpoint", cloudEndpoint, "server", "list", "-o", "json"}, "/hcloud/fixture/v1/servers", 0},
		{"storage JSON", []string{"storage-box", "list", "--hetzner-endpoint=" + storageEndpoint, "--output=json"}, "/hetzner/fixture/v1/storage_boxes", 0},
		{"storage quiet", []string{"--quiet", "storage-box", "list"}, "/hetzner/fixture/v1/storage_boxes", 0},
		{"SSH literal flags", []string{"server", "ssh", "10", "--", "--context", "--reason", "a b", ""}, "/hcloud/fixture/v1/servers/10", 42},
		{"enrolled version", []string{"version"}, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := runHCloudOracle(t, work, native, hcloud, tc.args...)
			directGateway, directCloud, directStorage := gateway.take(), cloud.take(), storage.take()
			got := gwRun(append(slices.Clone(wrapped), "GW_HCLOUD_PROJECT=fixture"), append([]string{"hcloud"}, tc.args...)...)
			requireHCloudOracleResult(t, got, want)
			if want.code != tc.code {
				t.Fatalf("expected status %d, got %d: %s", tc.code, want.code, scrubSecrets(want.err))
			}
			if tc.path != "" {
				if len(directGateway) != 1 || strings.SplitN(directGateway[0], "?", 2)[0] != "GET "+tc.path {
					t.Fatalf("native did not reach expected gateway route: %v", directGateway)
				}
			} else if len(directGateway) != 0 {
				t.Fatalf("local command touched the data routes: %v", directGateway)
			}
			if !slices.Equal(directGateway, gateway.take()) || !slices.Equal(directCloud, cloud.take()) || !slices.Equal(directStorage, storage.take()) {
				t.Fatal("native and wrapped hcloud made different gateway or upstream requests")
			}
		})
	}
	for _, path := range []string{poisoned, defaultConfig} {
		if raw, err := os.ReadFile(path); err != nil || string(raw) != hostileConfig {
			t.Fatal("caller hcloud config changed")
		}
	}
	checkOK(gwRun(controlEnv, "use", "none", "hcloud"))
	checkOK(gwRun(wrapped, "hcloud", "server", "list", "-o", "json"))
	if got := gateway.take(); len(got) != 1 || !strings.HasPrefix(got[0], "GET /hcloud/fixture/v1/servers") {
		t.Fatalf("sole project inference selected the wrong route: %v", got)
	}
	cloud.take()

	checkOK(gwRun(controlEnv, "request", "hcloud:read=other"))
	private := filepath.Join(root, "private 'exports'")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	export := filepath.Join(private, "hcloud.env")
	if got := gwRun(wrapped, "env", "hcloud", "--out", export); got.code != 2 || got.out != "" || !strings.Contains(got.err, "fixture, other") {
		t.Fatalf("expected an ambiguous project: code %d, stderr %q", got.code, scrubSecrets(got.err))
	}
	checkOK(gwRun(controlEnv, "use", "hcloud", "fixture"))
	result := gwRun(wrapped, "env", "hcloud", "--out="+export)
	checkOK(result)
	if !strings.HasPrefix(result.out, "path: "+export+"\nexpires_at: ") || !strings.HasSuffix(result.out, "Z\n") || bearer.Contains([]byte(result.out)) {
		t.Fatal("export stdout did not contain just the path and expiry")
	}
	if stat, err := os.Stat(export); err != nil || stat.Mode().Perm() != 0o600 {
		t.Fatal("export is not a private file")
	}
	if got := gwRun(wrapped, "env", "hcloud", "--out", export); got.code != 1 || got.out != "" || !strings.Contains(got.err, "already exists") {
		t.Fatal("gw overwrote a fixed export")
	}
	link := filepath.Join(private, "linked.env")
	if err := os.Symlink(poisoned, link); err != nil {
		t.Fatal(err)
	}
	if got := gwRun(wrapped, "env", "hcloud", "--out", link); got.code != 1 || got.out != "" {
		t.Fatal("gw accepted a symlink as the destination")
	}
	if got := gwRun(append(slices.Clone(wrapped), "GW_HCLOUD_PROJECT=ungranted"), "env", "hcloud", "--out", filepath.Join(private, "denied")); got.code != 4 || got.out != "" {
		t.Fatal("gw did not report a missing project grant")
	}

	// An existing export must still work when later invocations fill the
	// bearer quota. The direct oracle uses a separate identity.
	for range 64 {
		checkOK(gwRun(wrapped, "hcloud", "version"))
	}
	if got := gwRun(wrapped, "env", "hcloud", "--out", filepath.Join(private, "over-quota")); got.code != 1 ||
		got.out != "" || !strings.Contains(got.err, "live bearer limit reached; retry in ") {
		t.Fatalf("expected bearer limit and retry hint: %d %q", got.code, scrubSecrets(got.err))
	}

	t.Run("Terraform", func(t *testing.T) {
		issued := mints.Load()
		testHCloudTerraform(t, work, terraform, provider, export, native, wrapped, gateway, cloud, storage, expire)
		if mints.Load() != issued {
			t.Fatal("sourcing the export minted another bearer")
		}
	})
}
