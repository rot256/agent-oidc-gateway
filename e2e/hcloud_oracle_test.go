//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/quictest"

	"github.com/rot256/agent-oidc-gateway/internal/agenthttp"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/oracletools"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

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

const (
	hcloudOracleServer      = `{"id":10,"name":"fixture-server","status":"running","location":{"name":"fsn1"},"server_type":{"name":"cx23"},"public_net":{"ipv4":{"ip":"192.0.2.4"}}}`
	hcloudOracleServerPage2 = `{"id":11,"name":"fixture-server-2","status":"running","location":{"name":"fsn1"},"server_type":{"name":"cx23"},"public_net":{"ipv4":{"ip":"192.0.2.5"}}}`
	hcloudOracleStorageBox1 = `{"id":20,"name":"fixture-box-1","status":"active","location":{"name":"fsn1"},"storage_box_type":{"name":"bx11"}}`
	hcloudOracleStorageBox2 = `{"id":21,"name":"fixture-box-2","status":"active","location":{"name":"fsn1"},"storage_box_type":{"name":"bx11"}}`
)

type hcloudOracleGateway struct {
	issues bearerIssues
	*bearerFixture
	data, cloud, storage hcloudOracleTrace
	mints, deletes       atomic.Int32
	interruptReady       atomic.Pointer[chan struct{}]
	serverOffset         atomic.Int64
	paged                atomic.Bool
}

func newHCloudOracleGateway(t *testing.T, settings ...func(*config.Config)) *hcloudOracleGateway {
	t.Helper()
	f := &hcloudOracleGateway{bearerFixture: &bearerFixture{log: &syncBuffer{}}}
	upstream := func(trace *hcloudOracleTrace, responses map[string]string, pagedPages map[string][2]string) *httptest.Server {
		t.Helper()
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+testProjectSecret || r.Method != http.MethodGet {
				t.Error("provider recorder received unexpected authorization or method")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			trace.add(r)
			if r.URL.Query().Get("label_selector") == "interrupt=yes" {
				if pending := f.interruptReady.Swap(nil); pending != nil {
					close(*pending)
					<-r.Context().Done()
					return
				}
			}
			if f.paged.Load() {
				if pages, ok := pagedPages[r.URL.Path]; ok {
					w.Header().Set("Content-Type", "application/json")
					if r.URL.Query().Get("page") == "2" {
						_, _ = io.WriteString(w, pages[1])
						return
					}
					_, _ = io.WriteString(w, pages[0])
					return
				}
			}
			body, ok := responses[r.URL.Path]
			if !ok {
				t.Errorf("unexpected provider path %q", r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(s.Close)
		return s
	}
	cloud := upstream(&f.cloud, map[string]string{
		"/v1/servers":      `{"servers":[` + hcloudOracleServer + `],"meta":{"pagination":{"page":1,"per_page":25,"previous_page":null,"next_page":null,"last_page":1,"total_entries":1}}}`,
		"/v1/servers/10":   `{"server":` + hcloudOracleServer + `}`,
		"/v1/server_types": `{"server_types":[],"meta":{"pagination":{"page":1,"per_page":25,"previous_page":null,"next_page":null,"last_page":1,"total_entries":0}}}`,
	}, map[string][2]string{
		"/v1/servers": {
			`{"servers":[` + hcloudOracleServer + `],"meta":{"pagination":{"page":1,"per_page":1,"previous_page":null,"next_page":2,"last_page":2,"total_entries":2}}}`,
			`{"servers":[` + hcloudOracleServerPage2 + `],"meta":{"pagination":{"page":2,"per_page":1,"previous_page":1,"next_page":null,"last_page":2,"total_entries":2}}}`,
		},
	})
	storage := upstream(&f.storage, map[string]string{
		"/v1/storage_boxes": `{"storage_boxes":[],"meta":{"pagination":{"page":1,"per_page":25,"previous_page":null,"next_page":null,"last_page":1,"total_entries":0}}}`,
	}, map[string][2]string{
		"/v1/storage_boxes": {
			`{"storage_boxes":[` + hcloudOracleStorageBox1 + `],"meta":{"pagination":{"page":1,"per_page":1,"previous_page":null,"next_page":2,"last_page":2,"total_entries":2}}}`,
			`{"storage_boxes":[` + hcloudOracleStorageBox2 + `],"meta":{"pagination":{"page":2,"per_page":1,"previous_page":1,"next_page":null,"last_page":2,"total_entries":2}}}`,
		},
	})
	upstreamCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cloud.Certificate().Raw}))
	now := time.Now()
	ttl := config.Duration(10 * time.Minute)
	cfg := enrolled.Config(t, &config.Config{
		Instance:  "hcloud-oracle",
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}, DerivedTTL: &ttl},
		Hetzner: hetznerpolicy.HetznerConfig{Projects: map[string]hetznerpolicy.HetznerProjectConfig{
			"fixture":   {Token: secret.New(testProjectSecret)},
			"other":     {Token: secret.New("unused-project-token")},
			"ungranted": {Token: secret.New("ungranted-project-token")},
		}},
		CredentialGroups: map[string][]string{"hetzner": {"hcloud:read *", "hetzner:storage:read *"}},
		Access: map[string]*config.AccessEntry{
			// An approver, not standing access: the tests cover hcloud
			// before and after a grant.
			"hetzner":                {Principals: []string{"user:approver"}},
			config.BuiltinPermRevoke: {Principals: []string{"user:approver"}},
		},
	}, now)
	for _, apply := range settings {
		apply(cfg)
	}
	log := auditlog.New(f.log, 50)
	svc, err := credservice.NewUnlocked(cfg, log, credservice.WithClock(func() time.Time {
		return time.Now().Add(time.Duration(f.serverOffset.Load()))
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
	ln := quictest.Listen(t)
	tlsCfg, err := tlsutil.AgentServerConfig(pki.leafCert, svc.AgentTLSOptions())
	if err != nil {
		t.Fatal(err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == bearerRoute && r.Method == http.MethodPost {
			f.mints.Add(1)
			f.issues.record(t, w, r, h)
			return
		}
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, bearerRoute+"/") {
			f.deletes.Add(1)
		}
		providerPath := r.URL.Path
		if strings.HasPrefix(providerPath, "/hcloud/") || strings.HasPrefix(providerPath, "/hetzner/") {
			token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if len(token) != bearer.HetznerLength || !strings.HasPrefix(token, bearer.HetznerPrefix) ||
				r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.ProtoMajor != 3 || r.Host != ln.LocalAddr().String() {
				t.Error("expected scoped authorization over authenticated HTTP/3 to Baxter")
			}
			f.data.add(r)
		}
		h.ServeHTTP(w, r)
	})
	quictest.Serve(t, ln, tlsCfg, handler, nil)
	f.service = svc
	f.gateway = lifecycle{pki: pki, agentOrigin: "https://" + ln.LocalAddr().String()}
	f.plain = f.gateway.agent(t, nil)
	_, leaf := f.gateway.enroll(t, f.plain, enrolled.Token)
	f.owner = f.gateway.agent(t, leaf)
	return f
}

// The unwrapped CLI needs a regular HTTPS origin. Give it a test-only
// adapter to the fixture owner's HTTP/3 client, independent of bx.
func (f *hcloudOracleGateway) nativeOrigin(t *testing.T) string {
	t.Helper()
	host := strings.TrimPrefix(f.gateway.agentOrigin, "https://")
	s := httptest.NewUnstartedServer(&httputil.ReverseProxy{
		Transport: f.owner.Transport,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme, p.Out.URL.Host, p.Out.Host = "https", host, host
		},
	})
	s.TLS = &tls.Config{Certificates: []tls.Certificate{f.gateway.pki.leafCert}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.URL
}

func testHCloudTerraform(t *testing.T, work, gw, terraform, provider string, native, wrapped []string, f *hcloudOracleGateway) {
	t.Helper()
	const providerAddr = "registry.terraform.io/hetznercloud/hcloud"
	pin := oracletools.MustProvider(t, providerAddr)
	h1, err := oracletools.TerraformH1(pin.BinaryPath, provider)
	if err != nil {
		t.Fatal(err)
	}
	mirror := filepath.Join(work, "provider-mirror")
	platform := filepath.Join(mirror, providerAddr, pin.Version, "linux_amd64")
	project := filepath.Join(work, "terraform project")
	for _, dir := range []string{platform, project} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(provider, filepath.Join(platform, pin.BinaryPath)); err != nil {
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
	writeHCloudOracleFile(t, filepath.Join(project, ".terraform.lock.hcl"), fmt.Sprintf(`provider "registry.terraform.io/hetznercloud/hcloud" {
  version = %[1]q
  constraints = %[1]q
  hashes = [%[2]q]
}
`, pin.Version, h1), 0o600)
	configPath := filepath.Join(project, "main.tf")
	planConfig := fmt.Sprintf(`terraform {
  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = %q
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
`, pin.Version)
	writeHCloudOracleFile(t, configPath, planConfig, 0o600)
	const cloudPath = "GET /hcloud/fixture/v1/servers"
	const storagePath = "GET /hetzner/fixture/v1/storage_boxes"
	const cloudOverridePath = "GET /oracle-override/hcloud/fixture/v1/servers"
	// An explicit provider override bypasses the selected API base. Serve it
	// independently and keep the request trace for the comparison below.
	override := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oracle-override/hcloud/fixture/v1/servers" {
			t.Errorf("unexpected provider override %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		f.data.add(r)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"servers":[`+hcloudOracleServer+`],"meta":{"pagination":{"page":1,"per_page":25,"previous_page":null,"next_page":null,"last_page":1,"total_entries":1}}}`)
	}))
	t.Cleanup(override.Close)
	overrideOrigin := override.URL + "/oracle-override"
	var external atomic.Int32
	deny := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		external.Add(1)
		if r.Method != http.MethodConnect || r.Host != "api.hetzner.com:443" {
			t.Errorf("unexpected Terraform egress attempt: %s %s", r.Method, r.Host)
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(deny.Close)
	tfEnv := []string{
		"TF_CLI_CONFIG_FILE=" + terraformRC, "TF_INPUT=0",
		"TF_CLI_ARGS=-no-color", "TF_CLI_ARGS_plan=-parallelism=1",
		"TF_VAR_cloud_override=" + overrideOrigin + "/hcloud/fixture/v1",
		"HTTPS_PROXY=" + deny.URL,
	}
	native = append(slices.Clone(native), tfEnv...)
	wrapped = append(slices.Clone(wrapped), tfEnv...)
	chdir := "-chdir=" + project
	init := runCommand(t, work, native, terraform, chdir, "init", "-no-color", "-lockfile=readonly")
	if init.code != 0 || !strings.Contains(init.out, "Installed hetznercloud/hcloud v"+pin.Version) {
		t.Fatalf("oracle provider init failed (%d): %s\n%s", init.code, init.out, init.err)
	}
	gwTerraform := []string{"run", terraform}
	for _, tc := range []struct {
		name       string
		args       []string
		code       int
		cloudRoute string
		storeRoute string
		provider   string
		jsonPlan   bool
	}{
		{name: "changed plan", args: []string{"plan", "-detailed-exitcode"}, code: 2, cloudRoute: cloudPath, storeRoute: storagePath},
		{name: "JSON plan", args: []string{"plan", "-json", "-detailed-exitcode"}, code: 2, cloudRoute: cloudPath, storeRoute: storagePath, jsonPlan: true},
		{name: "cloud endpoint from TF_VAR", args: []string{"plan", "-detailed-exitcode"}, code: 2, cloudRoute: cloudOverridePath, storeRoute: storagePath,
			provider: "variable \"cloud_override\" { type = string }\nprovider \"hcloud\" { endpoint = var.cloud_override }"},
		// Provider v1.71.0 reads the endpoint attribute when endpoint_hetzner
		// is supplied. With endpoint unset it tries the default storage host.
		{name: "storage endpoint override", args: []string{"plan", "-detailed-exitcode"}, code: 1,
			provider: fmt.Sprintf("provider \"hcloud\" { endpoint_hetzner = %q }", overrideOrigin+"/hetzner/fixture/v1")},
		{name: "empty destroy plan", args: []string{"plan", "-destroy", "-detailed-exitcode"}},
		{name: "invalid option", args: []string{"plan", "-not-a-terraform-option"}, code: 1},
		{name: "interrupted plan", args: []string{"plan"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			providerConfig := planConfig
			if tc.provider != "" {
				providerConfig = strings.Replace(planConfig, `provider "hcloud" {}`, tc.provider, 1)
			}
			if tc.name == "interrupted plan" {
				providerConfig = strings.Replace(planConfig, `data "hcloud_servers" "all" {}`, `data "hcloud_servers" "all" { with_selector = "interrupt=yes" }`, 1)
			}
			writeHCloudOracleFile(t, configPath, providerConfig, 0o600)
			args := append([]string{chdir}, tc.args...)
			run := runCommand
			if tc.name == "interrupted plan" {
				run = f.runInterruptedTerraform
			}
			externalBefore := external.Load()
			want := run(t, work, native, terraform, args...)
			directGateway, directCloud, directStorage := f.data.take(), f.cloud.take(), f.storage.take()
			directExternal := external.Load() - externalBefore
			got := run(t, work, wrapped, gw, append(slices.Clone(gwTerraform), args...)...)
			wrappedGateway, wrappedCloud, wrappedStorage := f.data.take(), f.cloud.take(), f.storage.take()
			wrappedExternal := external.Load() - externalBefore - directExternal
			if tc.jsonPlan {
				want.out = normalizeTerraformJSON(t, want.out)
				got.out = normalizeTerraformJSON(t, got.out)
			} else {
				want.out = normalizeTerraformTiming(want.out)
				got.out = normalizeTerraformTiming(got.out)
			}
			if tc.name == "interrupted plan" {
				want.out = normalizeTerraformInterrupt(t, want.out)
				got.out = normalizeTerraformInterrupt(t, got.out)
				// Terraform includes the loopback origin in its cancellation error.
				port := regexp.MustCompile(`https://127\.0\.0\.1:[0-9]+/hcloud/fixture/`)
				want.err = port.ReplaceAllString(want.err, "https://127.0.0.1:<port>/hcloud/fixture/")
				got.err = port.ReplaceAllString(got.err, "https://127.0.0.1:<port>/hcloud/fixture/")
			}
			requireCommandResult(t, got, want)
			if tc.name == "interrupted plan" {
				if want.code == 0 || !strings.Contains(want.out+want.err, "Interrupt received") {
					t.Fatal("Terraform did not report the interrupt")
				}
			} else if want.code != tc.code {
				t.Fatalf("expected status %d, got %d: %s\n%s", tc.code, want.code, want.out, want.err)
			}
			if tc.code == 2 {
				pathOnly := make([]string, len(directGateway))
				for i, call := range directGateway {
					pathOnly[i], _, _ = strings.Cut(call, "?")
				}
				expected := []string{tc.cloudRoute, tc.storeRoute}
				slices.Sort(expected)
				wantCloud := 1
				if tc.cloudRoute == cloudOverridePath {
					wantCloud = 0
				}
				if !slices.Equal(pathOnly, expected) || len(directCloud) != wantCloud || len(directStorage) != 1 {
					t.Fatalf("Terraform failed to use both Baxter routes: Baxter=%v cloud=%v storage=%v", directGateway, directCloud, directStorage)
				}
			}
			if tc.name == "storage endpoint override" {
				if directExternal == 0 || len(directStorage) != 0 || len(directCloud) != 1 {
					t.Fatal("expected pinned provider to try the default storage endpoint")
				}
			} else if directExternal != 0 {
				t.Fatal("Terraform tried to reach an external endpoint")
			}
			if !slices.Equal(directGateway, wrappedGateway) || !slices.Equal(directCloud, wrappedCloud) ||
				!slices.Equal(directStorage, wrappedStorage) || directExternal != wrappedExternal {
				t.Fatal("native and bx run Terraform made different Baxter or upstream requests")
			}
		})
	}
	t.Run("expired bearer refreshes on bx run", func(t *testing.T) {
		writeHCloudOracleFile(t, configPath, planConfig, 0o600)
		issued := f.issues.count()
		f.serverOffset.Add(int64(11 * time.Minute))
		args := []string{chdir, "plan", "-detailed-exitcode"}
		expiredNative := runCommand(t, work, native, terraform, args...)
		if expiredNative.code != 1 || len(f.data.take()) == 0 || len(f.cloud.take()) != 0 || len(f.storage.take()) != 0 {
			t.Fatalf("an expired static bearer should reach Baxter and be refused before upstream dispatch: code=%d", expiredNative.code)
		}
		mintsBefore := f.mints.Load()
		got := runCommand(t, work, wrapped, gw, append(slices.Clone(gwTerraform), args...)...)
		if extra := f.issues.count() - issued; extra != 1 || f.deletes.Load() != 0 {
			t.Fatalf("expected one replacement bearer and no deletes, got %d extra issues and %d deletes", extra, f.deletes.Load())
		}
		if got.code != 2 || f.mints.Load() != mintsBefore+1 || len(f.data.take()) != 2 || len(f.cloud.take()) != 1 || len(f.storage.take()) != 1 {
			t.Fatalf("bx run did not refresh expired bearer for Terraform: code=%d mints=%d stderr=%q", got.code, f.mints.Load()-mintsBefore, got.err)
		}
	})
}

func normalizeTerraformInterrupt(t *testing.T, output string) string {
	t.Helper()
	const interrupt = "\nInterrupt received.\nPlease wait for Terraform to exit or data loss may occur.\nGracefully shutting down...\n\n"
	const stopping = "Stopping operation...\n"
	output = strings.Replace(output, stopping+interrupt, interrupt+stopping, 1)
	before, after, ok := strings.Cut(output, interrupt+stopping)
	if !ok {
		t.Fatal("expected Terraform's interrupt and stop messages")
	}
	return before + interrupt + stopping + "\n" + strings.TrimLeft(after, "\n")
}

var terraformReadTiming = regexp.MustCompile(`(?m)^((?:data\.hcloud_(?:servers|storage_boxes)\.all|data\.aws_caller_identity\.who): (?:Read|Refresh) complete after )[0-9]+s`)

func normalizeTerraformTiming(output string) string {
	return terraformReadTiming.ReplaceAllString(output, "${1}<elapsed>")
}

func normalizeTerraformJSON(t *testing.T, output string) string {
	t.Helper()
	var normalized bytes.Buffer
	changes := false
	for line := range strings.SplitSeq(strings.TrimSpace(output), "\n") {
		var event map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("invalid Terraform JSON event: %v", err)
		}
		changes = changes || string(event["type"]) == `"change_summary"`
		delete(event, "@timestamp")
		if string(event["type"]) == `"apply_complete"` {
			var hook map[string]json.RawMessage
			var message string
			if err := json.Unmarshal(event["hook"], &hook); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(event["@message"], &message); err != nil {
				t.Fatal(err)
			}
			delete(hook, "elapsed_seconds")
			event["hook"], _ = json.Marshal(hook)
			event["@message"], _ = json.Marshal(normalizeTerraformTiming(message))
		}
		if err := json.NewEncoder(&normalized).Encode(event); err != nil {
			t.Fatal(err)
		}
	}
	if !changes {
		t.Fatal("JSON plan did not report its change summary")
	}
	return normalized.String()
}

func (f *hcloudOracleGateway) runInterruptedTerraform(t *testing.T, work string, env []string, binary string, args ...string) commandResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	ready := make(chan struct{})
	f.interruptReady.Store(&ready)
	defer f.interruptReady.Store(nil)
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = work, env, &stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("Terraform exited before contacting the interrupt fixture: %v %q", err, stderr.String())
	case <-ctx.Done():
		<-done
		t.Fatal("Terraform did not reach the interrupt fixture")
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		cancel()
		<-done
		t.Fatal(err)
	}
	if err := <-done; ctx.Err() != nil || cmd.ProcessState.ExitCode() < 0 {
		t.Fatalf("Terraform did not handle SIGINT: %v %q", err, stderr.String())
	}
	return commandResult{stdout.String(), stderr.String(), cmd.ProcessState.ExitCode()}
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
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	gw := buildRunGW(t, root)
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
	gwRun := func(env []string, args ...string) commandResult {
		return runCommand(t, work, env, gw, args...)
	}
	checkOK := func(result commandResult) {
		t.Helper()
		if result.code != 0 || result.err != "" {
			t.Fatalf("code %d, stdout %q, stderr %q", result.code, result.out, result.err)
		}
	}
	requireOracleVersion(t, "hcloud", runCommand(t, work, base, hcloud, "version"))
	requireOracleVersion(t, "terraform", runCommand(t, work, base, terraform, "version"))

	f := newHCloudOracleGateway(t)
	gateway, cloud, storage, mints := &f.data, &f.cloud, &f.storage, &f.mints
	origin, pki := f.gateway.agentOrigin, f.gateway.pki
	reference := f.nativeOrigin(t)
	cloudEndpoint, storageEndpoint := reference+"/hcloud/fixture/v1", reference+"/hetzner/fixture/v1"
	// The workspace is named explicitly: without BX_DIR, gw searched upward
	// from work and, with TMPDIR inside a workspace, enrolled this test's
	// Baxter into that workspace's .gw.
	controlEnv := append(slices.Clone(base), "BX_ORIGIN="+origin, "BX_SERVER_CERT="+pki.leafCertFn, "BX_CA_FILE="+pki.caFile,
		"BX_DIR="+filepath.Join(work, ".bx"))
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
		"HETZNER_TOKEN=hostile\nvalue", "HCLOUD_HTTP_TIMEOUT=invalid", "SSL_CERT_FILE="+ambientCA.caFile,
	)
	offline := append(slices.Clone(base), "HOME="+gwclient.IsolatedOfflineHome(), "XDG_CONFIG_HOME="+gwclient.IsolatedOfflineHome(), "HCLOUD_CONFIG=/dev/null")
	for _, args := range [][]string{
		{"version"}, {"--help"}, {"server", "list", "--help"}, {"completion", "bash"},
		{"--unknown"}, {"server", "list", "--output"}, {"server", "definitely-not-a-command"},
		{"config", "get", "quiet"}, {"config", "set", "quiet", "true"}, {"context", "list"},
		{"server", "list"},
	} {
		t.Run("without enrollment "+strings.Join(args, " "), func(t *testing.T) {
			requireCommandResult(t, gwRun(wrapped, append([]string{"hcloud"}, args...)...), runCommand(t, work, offline, hcloud, args...))
		})
	}
	if mints.Load() != 0 || len(gateway.take()) != 0 {
		t.Fatal("hcloud without enrollment contacted Baxter")
	}
	checkOK(gwRun(append(slices.Clone(controlEnv), "BX_CLIENT_TOKEN="+enrolled.Token), "init"))
	ungranted := append(slices.Clone(wrapped), "BX_HCLOUD_PROJECT=fixture")
	wantNoGrant := runCommand(t, work, offline, hcloud, "server", "list")
	const wantHelpHint = "for help, run plain `hcloud <args>` (no Baxter needed)"
	for _, prefix := range [][]string{{"hcloud"}, {"run", "hcloud"}} {
		got := gwRun(wrapped, append(prefix, "server", "list")...)
		requireCommandResult(t, got, wantNoGrant)
		got = gwRun(ungranted, append(prefix, "server", "list")...)
		if got.code != 4 || got.out != "" || !strings.Contains(got.err, "bx add 'hcloud:read=fixture'") || strings.Contains(got.err, wantHelpHint) {
			t.Fatalf("explicit missing project grant: %d %q", got.code, got.err)
		}
		for _, helpArgs := range [][]string{
			{"server", "ssh", "--help"},
			{"server", "ssh", "--help=1"},
			{"server", "ssh", "-huops"},
		} {
			got = gwRun(ungranted, append(slices.Clone(prefix), helpArgs...)...)
			if got.code != 4 || got.out != "" || !strings.Contains(got.err, "bx add 'hcloud:read=fixture'") || !strings.Contains(got.err, wantHelpHint) {
				t.Fatalf("explicit missing project grant with help arg %v: %d %q", helpArgs, got.code, got.err)
			}
		}
	}
	f.approveAdd(t, gwRun(controlEnv, "add", "hcloud:read=fixture", "hetzner:storage:read=fixture"))
	options := gwclient.SessionOptions{Cwd: work, Getenv: func(key string) string {
		for i := len(wrapped) - 1; i >= 0; i-- {
			name, value, _ := strings.Cut(wrapped[i], "=")
			if name == key {
				return value
			}
		}
		return ""
	}}
	issuedBearers := f.issues.count
	t.Run("failed handoffs", func(t *testing.T) {
		brokenBin := filepath.Join(root, "broken-bin")
		if err := os.Mkdir(brokenBin, 0o700); err != nil {
			t.Fatal(err)
		}
		writeHCloudOracleFile(t, filepath.Join(brokenBin, "hcloud"), "invalid executable format", 0o700)
		if got := gwRun(append(slices.Clone(wrapped), "PATH="+brokenBin+":/usr/bin:/bin"), "hcloud", "server", "list"); got.code != 126 || got.out != "" {
			t.Fatalf("expected exec failure: %d %q", got.code, got.err)
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var relay gwclient.ToolRelay
		defer relay.Close()
		if _, err := relay.PrepareHCloud(ctx, options); err != nil {
			t.Fatal(err)
		}
		cancel()
		if issuedBearers() != 1 || f.deletes.Load() != 0 {
			t.Fatalf("failed handoffs issued %d bearers and deleted %d", issuedBearers(), f.deletes.Load())
		}
		if files, err := filepath.Glob(filepath.Join(work, ".bx", "gens", "*", "fixed-bearers.json")); err != nil || len(files) != 0 {
			t.Fatal("an unused bearer remained cached")
		}
	})
	t.Run("parallel bx run shares one bearer", func(t *testing.T) {
		issuedBefore := issuedBearers()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		var commands [2]*exec.Cmd
		var stdout, stderr [2]bytes.Buffer
		for i := range commands {
			cmd := exec.CommandContext(ctx, gw, "run", "hcloud", "server", "list", "-o", "json")
			cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = work, wrapped, &stdout[i], &stderr[i]
			if err := cmd.Start(); err != nil {
				for _, started := range commands[:i] {
					cancel()
					_ = started.Wait()
				}
				t.Fatal(err)
			}
			commands[i] = cmd
		}
		for i, cmd := range commands {
			if err := cmd.Wait(); err != nil {
				t.Errorf("parallel run %d failed: %v %q", i, err, stderr[i].String())
			}
		}
		if issuedBearers() != issuedBefore || f.deletes.Load() != 0 {
			t.Fatalf("parallel runs issued %d extra bearers and deleted %d", issuedBearers()-issuedBefore, f.deletes.Load())
		}
		if len(gateway.take()) != 2 || len(cloud.take()) != 2 {
			t.Fatal("parallel runs did not both reach the Cloud recorder")
		}
	})
	f.grant(t, "hcloud:read", "fixture")
	f.grant(t, "hetzner:storage:read", "fixture")
	directToken := f.issue(t, "hetzner/fixture", "").Token
	native := append(slices.Clone(offline), "HCLOUD_TOKEN="+directToken, "HCLOUD_ENDPOINT="+cloudEndpoint,
		"HETZNER_ENDPOINT="+storageEndpoint, "SSL_CERT_FILE="+pki.caFile)
	for _, tc := range []struct {
		name string
		args []string
		path string
		code int
	}{
		{"cloud table", []string{"server", "list", "--output=columns=id,name,status"}, "/hcloud/fixture/v1/servers", 0},
		{"cloud JSON", []string{"server", "list", "-o", "json"}, "/hcloud/fixture/v1/servers", 0},
		{"storage JSON", []string{"storage-box", "list", "--output=json"}, "/hetzner/fixture/v1/storage_boxes", 0},
		{"storage quiet", []string{"--quiet", "storage-box", "list"}, "/hetzner/fixture/v1/storage_boxes", 0},
		{"SSH literal flags", []string{"server", "ssh", "10", "--", "--context", "--reason", "a b", ""}, "/hcloud/fixture/v1/servers/10", 42},
		{"SSH help overridden to false", []string{"server", "ssh", "--help", "--help=false", "10"}, "/hcloud/fixture/v1/servers/10", 42},
		{"SSH remote -h without separator", []string{"server", "ssh", "10", "-h"}, "/hcloud/fixture/v1/servers/10", 42},
		{"detached flag value -h", []string{"server", "create", "--name", "-h", "--image", "debian-12", "--type", "cx23"}, "/hcloud/fixture/v1/server_types", 1},
		{"enrolled version", []string{"version"}, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := runCommand(t, work, native, hcloud, tc.args...)
			directGateway, directCloud, directStorage := gateway.take(), cloud.take(), storage.take()
			got := gwRun(append(slices.Clone(wrapped), "BX_HCLOUD_PROJECT=fixture"), append([]string{"hcloud"}, tc.args...)...)
			requireCommandResult(t, got, want)
			if want.code != tc.code {
				t.Fatalf("expected status %d, got %d: %s", tc.code, want.code, want.err)
			}
			if tc.path != "" {
				if len(directGateway) != 1 || strings.SplitN(directGateway[0], "?", 2)[0] != "GET "+tc.path {
					t.Fatalf("native did not reach expected Baxter route: %v", directGateway)
				}
			} else if len(directGateway) != 0 {
				t.Fatalf("local command touched the data routes: %v", directGateway)
			}
			if !slices.Equal(directGateway, gateway.take()) || !slices.Equal(directCloud, cloud.take()) || !slices.Equal(directStorage, storage.take()) {
				t.Fatal("native and wrapped hcloud made different Baxter or upstream requests")
			}
		})
	}
	for _, path := range []string{poisoned, defaultConfig} {
		if raw, err := os.ReadFile(path); err != nil || string(raw) != hostileConfig {
			t.Fatal("caller hcloud config changed")
		}
	}
	t.Run("paginated list across two pages", func(t *testing.T) {
		f.paged.Store(true)
		t.Cleanup(func() { f.paged.Store(false) })
		for _, tc := range []struct {
			name    string
			args    []string
			wantIDs []string
			trace   *hcloudOracleTrace
		}{
			{"servers", []string{"server", "list", "-o", "json"}, []string{"fixture-server", "fixture-server-2"}, cloud},
			{"storage boxes", []string{"storage-box", "list", "-o", "json"}, []string{"fixture-box-1", "fixture-box-2"}, storage},
		} {
			t.Run(tc.name, func(t *testing.T) {
				gateway.take()
				cloud.take()
				storage.take()
				want := runCommand(t, work, native, hcloud, tc.args...)
				directGateway, directUpstream := gateway.take(), tc.trace.take()
				got := gwRun(append(slices.Clone(wrapped), "BX_HCLOUD_PROJECT=fixture"), append([]string{"hcloud"}, tc.args...)...)
				requireCommandResult(t, got, want)
				if want.code != 0 || len(directUpstream) != 2 {
					t.Fatalf("expected 2 paginated upstream calls and exit 0, got code=%d calls=%v", want.code, directUpstream)
				}
				for _, name := range tc.wantIDs {
					if !strings.Contains(got.out, name) {
						t.Fatalf("paginated output missing %q: %s", name, got.out)
					}
				}
				if !slices.Equal(directGateway, gateway.take()) || !slices.Equal(directUpstream, tc.trace.take()) {
					t.Fatal("native and wrapped hcloud paginated differently")
				}
			})
		}
	})
	t.Run("table on a controlling PTY", func(t *testing.T) {
		args := []string{"server", "list", "--output=columns=id,name,status"}
		want := runCommandTTY(t, work, native, hcloud, args...)
		directGateway, directCloud := gateway.take(), cloud.take()
		got := runCommandTTY(t, work, append(slices.Clone(wrapped), "BX_HCLOUD_PROJECT=fixture"), gw, append([]string{"hcloud"}, args...)...)
		requireCommandResult(t, got, want)
		if got.code != 0 || !strings.Contains(got.out, "\r\n") || !slices.Equal(directGateway, gateway.take()) || !slices.Equal(directCloud, cloud.take()) {
			t.Fatal("wrapped hcloud changed terminal behavior or requests")
		}
	})
	checkOK(gwRun(wrapped, "hcloud", "server", "list", "-o", "json"))
	if got := gateway.take(); len(got) != 1 || !strings.HasPrefix(got[0], "GET /hcloud/fixture/v1/servers") {
		t.Fatalf("sole project inference selected the wrong route: %v", got)
	}
	cloud.take()
	for _, serviceArgs := range [][]string{
		{"server", "create", "--name", "-h", "--image", "debian-12", "--type", "cx23"},
		{"server", "ssh", "--help", "--help=false", "10"},
		{"server", "ssh", "10", "-h"},
	} {
		wantService := runCommand(t, work, native, hcloud, serviceArgs...)
		directServiceGateway, directServiceCloud := gateway.take(), cloud.take()
		if len(directServiceGateway) == 0 {
			t.Fatalf("native baseline %v did not reach Baxter", serviceArgs)
		}
		for _, prefix := range [][]string{{"hcloud"}, {"run", "hcloud"}} {
			got := gwRun(wrapped, append(slices.Clone(prefix), serviceArgs...)...)
			requireCommandResult(t, got, wantService)
			if !slices.Equal(directServiceGateway, gateway.take()) || !slices.Equal(directServiceCloud, cloud.take()) {
				t.Fatalf("%v %v skipped Baxter routing", prefix, serviceArgs)
			}
		}
	}
	brokenPin := append(slices.Clone(wrapped), "BX_SERVER_CERT=/no-pin")
	mintsBeforeLocal := mints.Load()
	for _, localArgs := range [][]string{
		nil, {"-h"}, {"--help"}, {"version"}, {"help", "server"}, {"completion", "bash"}, {"context", "list"}, {"config", "get", "quiet"},
	} {
		wantLocal := runCommand(t, work, offline, hcloud, localArgs...)
		for _, prefix := range [][]string{{"hcloud"}, {"run", "hcloud"}} {
			requireCommandResult(t, gwRun(brokenPin, append(slices.Clone(prefix), localArgs...)...), wantLocal)
		}
	}
	if mints.Load() != mintsBeforeLocal || len(gateway.take()) != 0 {
		t.Fatal("exact local hcloud commands contacted Baxter")
	}

	f.approveAdd(t, gwRun(controlEnv, "add", "hcloud:read=other"))
	if got := gwRun(wrapped, "hcloud", "server", "list"); got.code != 2 || got.out != "" || !strings.Contains(got.err, "fixture, other") {
		t.Fatalf("direct wrapper did not report ambiguous project: %d %q", got.code, got.err)
	}
	if got := gwRun(wrapped, "run", "hcloud", "server", "list"); got.code != 2 || got.out != "" ||
		!strings.Contains(got.err, "BX_HCLOUD_PROJECT") || !strings.Contains(got.err, "fixture, other") {
		t.Fatalf("generic launch did not report ambiguous project: %d %q", got.code, got.err)
	}
	var foreignHits atomic.Int32
	foreignAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		foreignHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"servers":[]}`)
	}))
	t.Cleanup(foreignAPI.Close)
	foreignConfig := filepath.Join(root, "foreign-live.toml")
	writeHCloudOracleFile(t, foreignConfig, fmt.Sprintf("active_context = \"foreign\"\n[[contexts]]\nname = \"foreign\"\ntoken = %q\n[contexts.preferences]\nendpoint = %q\n",
		strings.Repeat("f", 64), foreignAPI.URL+"/v1"), 0o600)
	for _, prefix := range [][]string{{"hcloud"}, {"run", "hcloud"}} {
		got := gwRun(wrapped, append(slices.Clone(prefix), "server", "ssh", "--help")...)
		if got.code != 2 || got.out != "" || !strings.Contains(got.err, "fixture, other") || !strings.Contains(got.err, wantHelpHint) {
			t.Fatalf("ambiguous project with help arg: %d %q", got.code, got.err)
		}
		got = gwRun(wrapped, append(slices.Clone(prefix), "--config", foreignConfig, "server", "list", "--help=false")...)
		if got.code != 2 || got.out != "" || !strings.Contains(got.err, "fixture, other") || !strings.Contains(got.err, wantHelpHint) {
			t.Fatalf("ambiguous project with --config and --help=false: %d %q", got.code, got.err)
		}
		got = gwRun(append(slices.Clone(wrapped), "BX_HCLOUD_PROJECT=ungranted"),
			append(slices.Clone(prefix), "--config", foreignConfig, "server", "list", "--help=false")...)
		if got.code != 4 || got.out != "" || !strings.Contains(got.err, "bx add 'hcloud:read=ungranted'") || !strings.Contains(got.err, wantHelpHint) {
			t.Fatalf("ungranted project with --config and --help=false: %d %q", got.code, got.err)
		}
	}
	if foreignHits.Load() != 0 || len(gateway.take()) != 0 {
		t.Fatalf("failed preparation executed native hcloud against foreign config (%d calls)", foreignHits.Load())
	}
	wrapped = append(wrapped, "BX_HCLOUD_PROJECT=fixture")
	hcloudOnly := gwRun(wrapped, "run", "/bin/sh", "-c", `test "$HOME" = "$1" && exec hcloud server list --output json`, "sh", root)
	wantHCloud := runCommand(t, work, native, hcloud, "server", "list", "--output", "json")
	requireCommandResult(t, hcloudOnly, wantHCloud)
	if got := gwRun(append(slices.Clone(wrapped), "BX_HCLOUD_PROJECT=ungranted"), "run", "/bin/true"); got.code != 4 || got.out != "" {
		t.Fatal("bx run did not report a missing project grant")
	}

	// 65 consecutive invocations succeed without hitting the 64-bearer cap
	// because Baxter reuses the caller's live bearer with no client cache.
	issuedBefore := issuedBearers()
	for range 65 {
		checkOK(gwRun(wrapped, "hcloud", "server", "list"))
	}
	if issuedBearers() != issuedBefore || f.deletes.Load() != 0 {
		t.Fatalf("65 invocations minted %d extra bearers and deleted %d", issuedBearers()-issuedBefore, f.deletes.Load())
	}
	if cacheFiles, err := filepath.Glob(filepath.Join(work, ".bx", "gens", "*", "fixed-bearers.json")); err != nil || len(cacheFiles) != 0 {
		t.Fatalf("unexpected fixed-bearers.json files: %v (err=%v)", cacheFiles, err)
	}
	session, err := gwclient.OpenGatewaySession(t.Context(), options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	// Consume the remaining 63 slots over the control API. The existing live
	// bearer for fixture stays reusable via bx hcloud and bx run, while a new
	// project without a live bearer reports the live bearer limit.
	for range 63 {
		f.gateway.expect(t, session.HTTPClient, bearerRoute, "", map[string]string{"audience": "hetzner/fixture"}, http.StatusOK, nil)
	}
	checkOK(gwRun(wrapped, "hcloud", "server", "list"))
	checkOK(gwRun(wrapped, "run", "/bin/true"))
	for _, verb := range [][]string{{"hcloud", "server", "list"}, {"run", "/bin/true"}} {
		got := gwRun(append(slices.Clone(wrapped), "BX_HCLOUD_PROJECT=other"), verb...)
		if got.code != 1 || got.out != "" || !strings.Contains(got.err, "live bearer limit reached; retry in ") {
			t.Fatalf("expected bearer limit and retry hint: %d %q", got.code, got.err)
		}
	}

	gateway.take()
	cloud.take()
	t.Run("Terraform", func(t *testing.T) {
		testHCloudTerraform(t, work, gw, terraform, provider, native, wrapped, f)

	})
	t.Run("revoked grants stop handoff", func(t *testing.T) {
		cloudCommand := []string{"hcloud", "server", "list", "-o", "json"}
		checkOK(gwRun(wrapped, cloudCommand...))
		gateway.take()
		cloud.take()

		before := mints.Load()
		caps, err := session.GetCapabilities(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		snapshot, err := f.service.StatusSnapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var sessionID string
		for _, active := range snapshot.Sessions {
			if active.Identity.Name == caps.Name {
				sessionID = active.ID
				break
			}
		}
		if sessionID == "" {
			t.Fatal("active hcloud workspace session not found")
		}
		for _, grant := range caps.LiveGrants {
			if grant.Target == "fixture" {
				if err := f.service.RevokeGrant(t.Context(), sessionID, grant.GrantID, "approver", nil); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, args := range [][]string{cloudCommand, append([]string{"run"}, cloudCommand...)} {
			got := gwRun(wrapped, args...)
			if got.code != 4 || got.out != "" || !strings.Contains(got.err, "bx add 'hcloud:read=fixture'") {
				t.Fatalf("revoked grants did not stop the handoff: %d %q", got.code, got.err)
			}
		}
		if mints.Load() != before || len(gateway.take()) != 0 {
			t.Fatal("a denied handoff minted a bearer or reached a data route")
		}
	})
}
