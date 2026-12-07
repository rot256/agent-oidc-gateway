//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agenthttp"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"golang.org/x/sys/unix"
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

func runHCloudOracleTTY(t *testing.T, dir string, env []string, name string, args ...string) hcloudOracleResult {
	t.Helper()
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	master := os.NewFile(uintptr(fd), "ptmx")
	defer master.Close()
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 80}); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd := exec.CommandContext(t.Context(), name, args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, slave, &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 1}
	if err := cmd.Run(); err != nil && (cmd.ProcessState == nil || cmd.ProcessState.ExitCode() < 0) {
		t.Fatalf("run tool on PTY: %v", err)
	}
	_ = slave.Close()
	out, err := io.ReadAll(master)
	if err != nil && !errors.Is(err, syscall.EIO) {
		t.Fatal(err)
	}
	return hcloudOracleResult{string(out), stderr.String(), cmd.ProcessState.ExitCode()}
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

type hcloudOracleGateway struct {
	*bearerFixture
	data, cloud, storage hcloudOracleTrace
	mints, deletes       atomic.Int32
	beforeMint           atomic.Pointer[func()]
	failStatus           atomic.Bool
	interruptReady       atomic.Pointer[chan struct{}]
	serverOffset         atomic.Int64
}

func newHCloudOracleGateway(t *testing.T, settings ...func(*config.Config)) *hcloudOracleGateway {
	t.Helper()
	f := &hcloudOracleGateway{}
	upstream := func(trace *hcloudOracleTrace, responses map[string]string) *httptest.Server {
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
	cloud := upstream(&f.cloud, map[string]string{
		"/v1/servers":      `{"servers":[` + hcloudOracleServer + `]}`,
		"/v1/servers/10":   `{"server":` + hcloudOracleServer + `}`,
		"/v1/server_types": `{"server_types":[]}`,
	})
	storage := upstream(&f.storage, map[string]string{
		"/v1/storage_boxes": `{"storage_boxes":[]}`,
	})
	upstreamCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cloud.Certificate().Raw}))
	now := time.Now()
	ttl := config.Duration(10 * time.Minute)
	cfg := enrolled.Config(t, &config.Config{
		Instance:  "hcloud-oracle",
		Lifetimes: config.LifetimesConfig{Access: config.Duration(time.Hour), DerivedTTL: &ttl},
		Hetzner: hetznerpolicy.HetznerConfig{Projects: map[string]hetznerpolicy.HetznerProjectConfig{
			"fixture": {Token: testProjectSecret}, "other": {Token: "unused-project-token"},
		}},
		CredentialGroups: map[string][]string{"hetzner": {"hcloud:read *", "hetzner:storage:read *"}},
		Access: map[string]*config.AccessEntry{
			"hetzner":                {None: true},
			config.BuiltinPermRevoke: {Principals: []string{"user:approver"}},
		},
	}, now)
	for _, apply := range settings {
		apply(cfg)
	}
	log := auditlog.New(io.Discard, 50)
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
	ln, err := tlsutil.ListenAgent("127.0.0.1:0", pki.leafCert, svc.AgentTLSOptions())
	if err != nil {
		t.Fatal(err)
	}
	server := agenthttp.NewServer(h)
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == bearerRoute && r.Method == http.MethodPost {
			f.mints.Add(1)
			if hook := f.beforeMint.Swap(nil); hook != nil {
				(*hook)()
			}
		}
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, bearerRoute+"/") {
			f.deletes.Add(1)
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, bearerRoute+"/") && f.failStatus.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		providerPath := strings.TrimPrefix(r.URL.Path, "/oracle-override")
		if strings.HasPrefix(providerPath, "/hcloud/") || strings.HasPrefix(providerPath, "/hetzner/") {
			token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if len(token) != bearer.HetznerLength || !strings.HasPrefix(token, bearer.HetznerPrefix) ||
				r.TLS == nil || len(r.TLS.PeerCertificates) != 0 || r.Host != ln.Addr().String() {
				t.Error("expected a 64-character gateway bearer, gateway origin and TLS without a client certificate")
			}
			f.data.add(r)
			r.URL.Path = providerPath
		}
		h.ServeHTTP(w, r)
	})
	t.Cleanup(func() { _ = server.Close() })
	go func() { _ = server.Serve(ln) }()
	f.bearerFixture = &bearerFixture{service: svc, gateway: lifecycle{pki: pki, agentOrigin: "https://" + ln.Addr().String()}}
	f.plain = f.gateway.agent(t, nil)
	_, leaf := f.gateway.enroll(t, f.plain, enrolled.Token)
	f.owner = f.gateway.agent(t, leaf)
	return f
}

func testHCloudTerraform(t *testing.T, work, terraform, provider, export string, native, wrapped []string, f *hcloudOracleGateway) {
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
	configPath := filepath.Join(project, "main.tf")
	const planConfig = `terraform {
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
`
	writeHCloudOracleFile(t, configPath, planConfig, 0o600)
	const cloudPath = "GET /hcloud/fixture/v1/servers"
	const storagePath = "GET /hetzner/fixture/v1/storage_boxes"
	const cloudOverridePath = "GET /oracle-override/hcloud/fixture/v1/servers"
	overrideOrigin := f.gateway.agentOrigin + "/oracle-override"
	var external atomic.Int32
	deny := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		external.Add(1)
		if r.Method != http.MethodConnect || r.Host != "api.hetzner.com:443" {
			t.Errorf("unexpected Terraform egress attempt: %s %s", scrubSecrets(r.Method), scrubSecrets(r.Host))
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
	init := runHCloudOracle(t, work, native, terraform, chdir, "init", "-no-color", "-lockfile=readonly")
	if init.code != 0 || !strings.Contains(init.out, "Installed hetznercloud/hcloud v1.71.0") {
		t.Fatalf("pinned provider init failed (%d): %s\n%s", init.code, scrubSecrets(init.out), scrubSecrets(init.err))
	}
	source := []string{"-c", ". \"$1\" || exit; shift; exec \"$@\"", "sh", export, terraform}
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
		{name: "expired export", args: []string{"plan", "-detailed-exitcode"}, code: 1},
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
			if tc.name == "expired export" {
				f.serverOffset.Add(int64(11 * time.Minute))
			}
			args := append([]string{chdir}, tc.args...)
			run := runHCloudOracle
			if tc.name == "interrupted plan" {
				run = f.runInterruptedTerraform
			}
			externalBefore := external.Load()
			want := run(t, work, native, terraform, args...)
			directGateway, directCloud, directStorage := f.data.take(), f.cloud.take(), f.storage.take()
			directExternal := external.Load() - externalBefore
			got := run(t, work, wrapped, "/bin/sh", append(slices.Clone(source), args...)...)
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
			}
			requireHCloudOracleResult(t, got, want)
			if tc.name == "interrupted plan" {
				if want.code == 0 || !strings.Contains(want.out+want.err, "Interrupt received") {
					t.Fatal("Terraform did not report the interrupt")
				}
			} else if want.code != tc.code {
				t.Fatalf("expected status %d, got %d: %s\n%s", tc.code, want.code, scrubSecrets(want.out), scrubSecrets(want.err))
			}
			if tc.code == 2 {
				pathOnly := make([]string, len(directGateway))
				for i, call := range directGateway {
					pathOnly[i], _, _ = strings.Cut(call, "?")
				}
				expected := []string{tc.cloudRoute, tc.storeRoute}
				slices.Sort(expected)
				if !slices.Equal(pathOnly, expected) || len(directCloud) != 1 || len(directStorage) != 1 {
					t.Fatalf("Terraform failed to use both gateway routes: gateway=%v cloud=%v storage=%v", directGateway, directCloud, directStorage)
				}
			}
			if tc.name == "expired export" && (len(directGateway) == 0 || len(directCloud) != 0 || len(directStorage) != 0) {
				t.Fatal("an expired bearer should reach the gateway and be refused before upstream dispatch")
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
				t.Fatal("native and sourced Terraform made different gateway or upstream requests")
			}
		})
	}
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

func (f *hcloudOracleGateway) runInterruptedTerraform(t *testing.T, work string, env []string, binary string, args ...string) hcloudOracleResult {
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
		t.Fatalf("Terraform exited before contacting the interrupt fixture: %v %q", err, scrubSecrets(stderr.String()))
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
		t.Fatalf("Terraform did not handle SIGINT: %v %q", err, scrubSecrets(stderr.String()))
	}
	return hcloudOracleResult{stdout.String(), stderr.String(), cmd.ProcessState.ExitCode()}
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

	f := newHCloudOracleGateway(t)
	gateway, cloud, storage, mints := &f.data, &f.cloud, &f.storage, &f.mints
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
		"HETZNER_TOKEN=hostile\nvalue", "HCLOUD_HTTP_TIMEOUT=invalid", "SSL_CERT_FILE="+ambientCA.caFile,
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
	ungranted := append(slices.Clone(wrapped), "GW_HCLOUD_PROJECT=fixture")
	wantNoGrant := runHCloudOracle(t, work, offline, hcloud, "server", "list")
	const wantHelpHint = "for help, run plain `hcloud <args>` (no gateway needed)"
	for _, prefix := range [][]string{{"hcloud"}, {"run", "hcloud"}} {
		got := gwRun(wrapped, append(prefix, "server", "list")...)
		requireHCloudOracleResult(t, got, wantNoGrant)
		got = gwRun(ungranted, append(prefix, "server", "list")...)
		if got.code != 4 || got.out != "" || !strings.Contains(got.err, "gw request hcloud:read=fixture") || strings.Contains(got.err, wantHelpHint) {
			t.Fatalf("explicit missing project grant: %d %q", got.code, scrubSecrets(got.err))
		}
		for _, helpArgs := range [][]string{
			{"server", "ssh", "--help"},
			{"server", "ssh", "--help=1"},
			{"server", "ssh", "-huops"},
		} {
			got = gwRun(ungranted, append(slices.Clone(prefix), helpArgs...)...)
			if got.code != 4 || got.out != "" || !strings.Contains(got.err, "gw request hcloud:read=fixture") || !strings.Contains(got.err, wantHelpHint) {
				t.Fatalf("explicit missing project grant with help arg %v: %d %q", helpArgs, got.code, scrubSecrets(got.err))
			}
		}
	}
	if got := gwRun(ungranted, "env", "hcloud", "--out", filepath.Join(root, "no-grant.env")); got.code != 4 ||
		got.out != "" || !strings.Contains(got.err, "gw request hcloud:read=fixture") {
		t.Fatalf("missing export grant: %d %q", got.code, scrubSecrets(got.err))
	}
	checkOK(gwRun(controlEnv, "request", "hcloud:read=fixture", "hetzner:storage:read=fixture"))
	options := gwclient.SessionOptions{Cwd: work, Getenv: func(key string) string {
		for i := len(wrapped) - 1; i >= 0; i-- {
			name, value, _ := strings.Cut(wrapped[i], "=")
			if name == key {
				return value
			}
		}
		return ""
	}}
	t.Run("failed handoffs", func(t *testing.T) {
		brokenBin := filepath.Join(root, "broken-bin")
		if err := os.Mkdir(brokenBin, 0o700); err != nil {
			t.Fatal(err)
		}
		writeHCloudOracleFile(t, filepath.Join(brokenBin, "hcloud"), "invalid executable format", 0o700)
		if got := gwRun(append(slices.Clone(wrapped), "PATH="+brokenBin+":/usr/bin:/bin"), "hcloud", "server", "list"); got.code != 126 || got.out != "" {
			t.Fatalf("expected exec failure: %d %q", got.code, scrubSecrets(got.err))
		}

		dst := filepath.Join(root, "contended.env")
		hook := func() {
			if err := os.WriteFile(dst, []byte("competing export"), 0o600); err != nil {
				t.Error(err)
			}
		}
		f.beforeMint.Store(&hook)
		if got := gwRun(wrapped, "env", "hcloud", "--out", dst); got.code != 1 || got.out != "" || !strings.Contains(got.err, "publish output file") {
			t.Fatalf("expected no-replace publication failure: %d %q", got.code, scrubSecrets(got.err))
		}
		if contents, err := os.ReadFile(dst); err != nil || string(contents) != "competing export" {
			t.Fatal("destination installed concurrently changed")
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		wiring, err := gwclient.PrepareHCloud(ctx, options)
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		wiring.FinishHandoff(ctx, false)
		if mints.Load() != 3 || f.deletes.Load() != 3 {
			t.Fatalf("failed handoffs issued %d bearers and deleted %d", mints.Load(), f.deletes.Load())
		}
		if files, err := filepath.Glob(filepath.Join(work, ".gw", "gens", "*", "fixed-bearers.json")); err != nil || len(files) != 0 {
			t.Fatal("an unused bearer remained cached")
		}
	})
	t.Run("parallel export to one destination", func(t *testing.T) {
		dst := filepath.Join(root, "parallel.env")
		mintsBefore := mints.Load()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		var commands [2]*exec.Cmd
		var stdout, stderr [2]bytes.Buffer
		for i := range commands {
			cmd := exec.CommandContext(ctx, gw, "env", "hcloud", "--out", dst)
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
		var codes []int
		for i, cmd := range commands {
			if err := cmd.Wait(); err != nil && (cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1) {
				t.Errorf("export %d failed unexpectedly: %v %q", i, err, scrubSecrets(stderr[i].String()))
				continue
			}
			codes = append(codes, cmd.ProcessState.ExitCode())
		}
		slices.Sort(codes)
		if !slices.Equal(codes, []int{0, 1}) || mints.Load() != mintsBefore+1 || f.deletes.Load() != 3 {
			t.Fatal("parallel exports did not leave exactly one live bearer and one destination")
		}
		checkOK(runHCloudOracle(t, work, wrapped, "/bin/sh", "-c", `. "$1" || exit; shift; exec "$@"`, "sh",
			dst, hcloud, "server", "list", "-o", "json"))
		if len(gateway.take()) != 1 || len(cloud.take()) != 1 {
			t.Fatal("published export did not reach the Cloud recorder")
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
		{"cloud JSON", []string{"--endpoint", cloudEndpoint, "server", "list", "-o", "json"}, "/hcloud/fixture/v1/servers", 0},
		{"storage JSON", []string{"storage-box", "list", "--hetzner-endpoint=" + storageEndpoint, "--output=json"}, "/hetzner/fixture/v1/storage_boxes", 0},
		{"storage quiet", []string{"--quiet", "storage-box", "list"}, "/hetzner/fixture/v1/storage_boxes", 0},
		{"SSH literal flags", []string{"server", "ssh", "10", "--", "--context", "--reason", "a b", ""}, "/hcloud/fixture/v1/servers/10", 42},
		{"SSH help overridden to false", []string{"server", "ssh", "--help", "--help=false", "10"}, "/hcloud/fixture/v1/servers/10", 42},
		{"SSH remote -h without separator", []string{"server", "ssh", "10", "-h"}, "/hcloud/fixture/v1/servers/10", 42},
		{"detached flag value -h", []string{"server", "create", "--name", "-h", "--image", "debian-12", "--type", "cx23"}, "/hcloud/fixture/v1/server_types", 1},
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
	t.Run("table on a controlling PTY", func(t *testing.T) {
		args := []string{"server", "list", "--output=columns=id,name,status"}
		want := runHCloudOracleTTY(t, work, native, hcloud, args...)
		directGateway, directCloud := gateway.take(), cloud.take()
		got := runHCloudOracleTTY(t, work, append(slices.Clone(wrapped), "GW_HCLOUD_PROJECT=fixture"), gw, append([]string{"hcloud"}, args...)...)
		requireHCloudOracleResult(t, got, want)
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
		wantService := runHCloudOracle(t, work, native, hcloud, serviceArgs...)
		directServiceGateway, directServiceCloud := gateway.take(), cloud.take()
		if len(directServiceGateway) == 0 {
			t.Fatalf("native baseline %v did not reach the gateway", serviceArgs)
		}
		for _, prefix := range [][]string{{"hcloud"}, {"run", "hcloud"}} {
			got := gwRun(wrapped, append(slices.Clone(prefix), serviceArgs...)...)
			requireHCloudOracleResult(t, got, wantService)
			if !slices.Equal(directServiceGateway, gateway.take()) || !slices.Equal(directServiceCloud, cloud.take()) {
				t.Fatalf("%v %v skipped gateway routing", prefix, serviceArgs)
			}
		}
	}
	brokenPin := append(slices.Clone(wrapped), "GW_SERVER_CERT=/no-pin")
	mintsBeforeLocal := mints.Load()
	for _, localArgs := range [][]string{
		nil, {"-h"}, {"--help"}, {"version"}, {"help", "server"}, {"completion", "bash"}, {"context", "list"}, {"config", "get", "quiet"},
	} {
		wantLocal := runHCloudOracle(t, work, offline, hcloud, localArgs...)
		for _, prefix := range [][]string{{"hcloud"}, {"run", "hcloud"}} {
			requireHCloudOracleResult(t, gwRun(brokenPin, append(slices.Clone(prefix), localArgs...)...), wantLocal)
		}
	}
	if mints.Load() != mintsBeforeLocal || len(gateway.take()) != 0 {
		t.Fatal("exact local hcloud commands contacted the gateway")
	}

	checkOK(gwRun(controlEnv, "request", "hcloud:read=other"))
	private := filepath.Join(root, "private 'exports'")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	export := filepath.Join(private, "hcloud.env")
	if got := gwRun(wrapped, "env", "hcloud", "--out", export); got.code != 2 || got.out != "" || !strings.Contains(got.err, "fixture, other") {
		t.Fatalf("expected an ambiguous project: code %d, stderr %q", got.code, scrubSecrets(got.err))
	}
	if got := gwRun(wrapped, "hcloud", "server", "list"); got.code != 2 || got.out != "" || !strings.Contains(got.err, "fixture, other") {
		t.Fatalf("direct wrapper did not report ambiguous project: %d %q", got.code, scrubSecrets(got.err))
	}
	if got := gwRun(wrapped, "run", "hcloud", "server", "list"); got.code != 2 || got.out != "" ||
		!strings.Contains(got.err, "GW_HCLOUD_PROJECT") || !strings.Contains(got.err, "fixture, other") {
		t.Fatalf("generic launch did not report ambiguous project: %d %q", got.code, scrubSecrets(got.err))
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
			t.Fatalf("ambiguous project with help arg: %d %q", got.code, scrubSecrets(got.err))
		}
		got = gwRun(wrapped, append(slices.Clone(prefix), "--config", foreignConfig, "server", "list", "--help=false")...)
		if got.code != 2 || got.out != "" || !strings.Contains(got.err, "fixture, other") || !strings.Contains(got.err, wantHelpHint) {
			t.Fatalf("ambiguous project with --config and --help=false: %d %q", got.code, scrubSecrets(got.err))
		}
		got = gwRun(append(slices.Clone(wrapped), "GW_HCLOUD_PROJECT=ungranted"),
			append(slices.Clone(prefix), "--config", foreignConfig, "server", "list", "--help=false")...)
		if got.code != 4 || got.out != "" || !strings.Contains(got.err, "gw request hcloud:read=ungranted") || !strings.Contains(got.err, wantHelpHint) {
			t.Fatalf("ungranted project with --config and --help=false: %d %q", got.code, scrubSecrets(got.err))
		}
	}
	if foreignHits.Load() != 0 || len(gateway.take()) != 0 {
		t.Fatalf("failed preparation executed native hcloud against foreign config (%d calls)", foreignHits.Load())
	}
	wrapped = append(wrapped, "GW_HCLOUD_PROJECT=fixture")
	result := gwRun(wrapped, "env", "hcloud", "--out="+export)
	checkOK(result)
	if !strings.HasPrefix(result.out, "path: "+export+"\nexpires_at: ") || !strings.HasSuffix(result.out, "Z\n") || bearer.Contains([]byte(result.out)) {
		t.Fatal("export stdout did not contain just the path and expiry")
	}
	if stat, err := os.Stat(export); err != nil || stat.Mode().Perm() != 0o600 {
		t.Fatal("export is not a private file")
	}
	again := filepath.Join(private, "refreshed.env")
	checkOK(runHCloudOracle(t, work, wrapped, "/bin/sh", "-c", `. "$1" || exit; shift; exec "$@"`, "sh",
		export, gw, "env", "hcloud", "--out", again))
	firstBytes, err := os.ReadFile(export)
	if err != nil {
		t.Fatal(err)
	}
	if next, err := os.ReadFile(again); err != nil || !bytes.Equal(firstBytes, next) {
		t.Fatal("a second export changed the CA path or replaced a reusable bearer")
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

	issued := mints.Load()
	for range 65 {
		checkOK(gwRun(wrapped, "hcloud", "server", "list"))
	}
	if mints.Load() != issued || issued != 5 {
		t.Fatalf("expected one reused bearer after the three failed handoffs and native oracle mint, got %d then %d mints", issued, mints.Load())
	}
	cacheFiles, err := filepath.Glob(filepath.Join(work, ".gw", "gens", "*", "fixed-bearers.json"))
	if err != nil || len(cacheFiles) != 1 {
		t.Fatal("expected one generation-scoped bearer cache")
	}
	if stat, err := os.Stat(cacheFiles[0]); err != nil || stat.Mode().Perm() != 0o600 {
		t.Fatal("bearer cache is not a private file")
	}
	session, err := gwclient.OpenGatewaySession(t.Context(), options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	// Consume the other 63 slots over the control API. The cached bearer and
	// the sourced export should keep working, while an uncached project fails.
	for range 63 {
		f.gateway.expect(t, session.HTTPClient, bearerRoute, "", map[string]string{"audience": "hetzner/other"}, http.StatusOK, nil)
	}
	checkOK(gwRun(wrapped, "hcloud", "server", "list"))
	for _, verb := range [][]string{{"hcloud", "server", "list"}, {"env", "hcloud", "--out", filepath.Join(private, "over-quota")}} {
		got := gwRun(append(slices.Clone(wrapped), "GW_HCLOUD_PROJECT=other"), verb...)
		if got.code != 1 || got.out != "" || !strings.Contains(got.err, "live bearer limit reached; retry in ") {
			t.Fatalf("expected bearer limit and retry hint: %d %q", got.code, scrubSecrets(got.err))
		}
	}

	gateway.take()
	cloud.take()
	t.Run("Terraform", func(t *testing.T) {
		issued := mints.Load()
		testHCloudTerraform(t, work, terraform, provider, export, native, wrapped, f)
		if mints.Load() != issued {
			t.Fatal("sourcing the export minted another bearer")
		}
	})
	t.Run("cached bearer revalidation", func(t *testing.T) {
		cachedID := func() string {
			t.Helper()
			raw, err := os.ReadFile(cacheFiles[0])
			if err != nil {
				t.Fatal(err)
			}
			var cache map[string]struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(raw, &cache); err != nil || cache["hetzner/fixture"].ID == "" {
				t.Fatal("missing cached ID for fixture project")
			}
			return cache["hetzner/fixture"].ID
		}
		cloudCommand := []string{"hcloud", "server", "list", "-o", "json"}
		checkOK(gwRun(wrapped, cloudCommand...))
		gateway.take()
		cloud.take()

		id := cachedID()
		statusPath := bearerRoute + "/" + id + "?audience=hetzner%2Ffixture"
		f.request(t, f.owner, http.MethodGet, statusPath, "", http.StatusNotFound)
		f.request(t, f.plain, http.MethodGet, statusPath, "", http.StatusUnauthorized)
		f.request(t, session.HTTPClient, http.MethodDelete, bearerRoute+"/"+id, "", http.StatusNoContent)
		before := mints.Load()
		checkOK(gwRun(wrapped, cloudCommand...))
		if mints.Load() != before+1 || cachedID() == id || len(gateway.take()) != 1 || len(cloud.take()) != 1 {
			t.Fatal("wrapper did not replace the deleted bearer and reach the Cloud recorder")
		}

		id = cachedID()
		f.request(t, session.HTTPClient, http.MethodDelete, bearerRoute+"/"+id, "", http.StatusNoContent)
		before = mints.Load()
		replacement := filepath.Join(private, "after-delete.env")
		checkOK(gwRun(wrapped, "env", "hcloud", "--out", replacement))
		if mints.Load() != before+1 || cachedID() == id {
			t.Fatal("export did not replace the deleted bearer")
		}
		checkOK(runHCloudOracle(t, work, wrapped, "/bin/sh", "-c", `. "$1" || exit; shift; exec "$@"`, "sh",
			replacement, hcloud, "storage-box", "list", "-o", "json"))
		if len(gateway.take()) != 1 || len(storage.take()) != 1 {
			t.Fatal("replacement export did not reach the Storage recorder")
		}

		before = mints.Load()
		denied := filepath.Join(private, "after-denial.env")
		f.failStatus.Store(true)
		for _, args := range [][]string{cloudCommand, {"env", "hcloud", "--out", denied}} {
			got := gwRun(wrapped, args...)
			if got.code != 1 || got.out != "" || !strings.Contains(got.err, "check cached bearer") {
				t.Fatalf("a failed liveness check did not stop the handoff: %d %q", got.code, scrubSecrets(got.err))
			}
		}
		f.failStatus.Store(false)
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
		for _, args := range [][]string{cloudCommand, append([]string{"run"}, cloudCommand...), {"env", "hcloud", "--out", denied}} {
			got := gwRun(wrapped, args...)
			if got.code != 4 || got.out != "" || !strings.Contains(got.err, "gw request hcloud:read=fixture") {
				t.Fatalf("revoked grants did not stop the handoff: %d %q", got.code, scrubSecrets(got.err))
			}
		}
		if _, err := os.Stat(denied); !errors.Is(err, os.ErrNotExist) || mints.Load() != before || len(gateway.take()) != 0 {
			t.Fatal("a denied handoff left an export, minted a bearer, or reached a data route")
		}
	})
}
