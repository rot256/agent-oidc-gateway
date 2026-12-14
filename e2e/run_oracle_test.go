//go:build e2e

package e2e_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/oracletools"
	stsfake "github.com/rot256/agent-oidc-gateway/internal/testfixture/sts"
)

const runOracleAccount = "123456789012"

func TestRunProviderOracle(t *testing.T) {
	awsCLI := os.Getenv("GW_AWS_ORACLE")
	hcloud := os.Getenv("GW_HCLOUD_ORACLE")
	terraform := os.Getenv("GW_TERRAFORM_ORACLE")
	awsProvider := os.Getenv("GW_TERRAFORM_AWS_PROVIDER")
	hcloudProvider := os.Getenv("GW_TERRAFORM_HCLOUD_PROVIDER")
	if awsProvider == "" && os.Getenv("GW_REQUIRE_RUN_ORACLE") == "" {
		t.Skip("set the pinned AWS, hcloud, and Terraform oracle paths")
	}
	for _, path := range []string{awsCLI, hcloud, terraform, awsProvider, hcloudProvider} {
		if !filepath.IsAbs(path) {
			t.Fatal("all oracle paths must be provisioned at absolute paths")
		}
	}
	root := t.TempDir()
	gwDir := filepath.Join(root, "gw bin")
	work := filepath.Join(root, "work space")
	bin := filepath.Join(root, "bin")
	for _, dir := range []string{gwDir, work, bin} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	gw := buildRunGW(t, gwDir)
	for _, tool := range []struct{ path, link string }{{awsCLI, "aws"}, {hcloud, "hcloud"}} {
		if err := os.Symlink(tool.path, filepath.Join(bin, tool.link)); err != nil {
			t.Fatal(err)
		}
	}

	var vends, awsCalls atomic.Int32
	var s3Trace hcloudOracleTrace
	vendor := stsfake.NewServer(t, time.Now, func(_ *http.Request, call stsfake.Call) bool {
		vends.Add(1)
		if call.Form.Get("Action") == "AssumeRole" && !call.SignedBy("gateway-issuer", "") {
			t.Error("AWS vending did not use the gateway signer")
		}
		return true
	})
	f := newHCloudOracleGateway(t, func(cfg *config.Config) {
		cfg.CredentialGroups["aws"] = []string{"aws:assume fixture"}
		cfg.Access["aws"] = &config.AccessEntry{Principals: []string{"user:approver"}}
		cfg.AWS = aws.Config{
			Region: "us-east-1", STSEndpointURL: vendor.URL, AccessKeyID: "gateway-issuer", SecretAccessKey: secret.New("gateway-issuer-secret"),
			Templates: map[string]aws.Template{"fixture": {
				RoleARN:           "arn:aws:iam::" + runOracleAccount + ":role/fixture",
				SourceIPFromAgent: new(false),
				SessionPolicy:     `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["sts:GetCallerIdentity","sts:GetScopedCredentials","s3:GetObject","s3:ListBucket"],"Resource":"*"}]}`,
			}},
		}
	})
	expected := stsfake.VendCredentials(1, "scoped")
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error("invalid AWS query")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		call := stsfake.Call{Form: r.Form, Authorization: r.Header.Get("Authorization"), SecurityToken: r.Header.Get("X-Amz-Security-Token")}
		if !call.SignedBy(expected.AccessKeyID, expected.SessionToken) {
			t.Error("AWS operation did not use the scoped credentials")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path != "/" {
			s3Trace.add(r)
			w.Header().Set("Content-Type", "application/xml")
			switch r.URL.Path {
			case "/fixture-state":
				_, _ = io.WriteString(w, `<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>false</IsTruncated><KeyCount>0</KeyCount></ListBucketResult>`)
			case "/fixture-state/terraform.tfstate":
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `<Error><Code>NoSuchKey</Code><Message>No state exists</Message></Error>`)
			default:
				t.Errorf("unexpected S3 backend path %q", r.URL.Path)
				w.WriteHeader(http.StatusBadRequest)
			}
			return
		}
		if call.Form.Get("Action") != "GetCallerIdentity" {
			t.Error("unexpected STS operation")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		awsCalls.Add(1)
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprintf(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:sts::%s:assumed-role/fixture/work</Arn><UserId>fixture-user</UserId><Account>%s</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`,
			runOracleAccount, runOracleAccount)
	}))
	t.Cleanup(sts.Close)

	project, rc := writeRunTerraformFixture(t, work, awsProvider, hcloudProvider, sts.URL)
	base := append(runTestEnv(root, f.gateway),
		"PATH="+bin+":/usr/bin:/bin", "AWS_REGION=us-east-1", "AWS_DEFAULT_REGION=us-east-1",
		"AWS_ENDPOINT_URL_STS="+sts.URL, "AWS_EC2_METADATA_DISABLED=true", "AWS_PAGER=",
		"TF_CLI_CONFIG_FILE="+rc, "TF_CLI_ARGS=-no-color", "TF_CLI_ARGS_plan=-parallelism=1 -lock=false", "TF_INPUT=0",
	)
	control := func(env []string, args ...string) {
		t.Helper()
		got := runCommand(t, work, env, gw, args...)
		if got.code != 0 || got.err != "" {
			t.Fatalf("control command %v failed: %d %q %q", args, got.code, got.out, got.err)
		}
	}
	hostileLocal := append(slices.Clone(base), "AWS_ACCESS_KEY_ID=ambient-key", "AWS_SECRET_ACCESS_KEY=ambient-secret",
		"HCLOUD_TOKEN="+strings.Repeat("x", 64), "HCLOUD_ENDPOINT=https://127.0.0.1:1", "GW_SERVER_CERT=/no-pin")
	for _, test := range []struct {
		tool, executable string
		args             []string
	}{
		{"aws", awsCLI, []string{"--version"}},
		{"hcloud", hcloud, []string{"version"}},
		{"hcloud", hcloud, []string{"--quiet", "version"}},
		{"hcloud", hcloud, []string{"server", "list", "--help"}},
	} {
		want := runCommand(t, work, base, test.executable, test.args...)
		for _, prefix := range [][]string{{test.tool}, {"run", test.tool}} {
			args := append(slices.Clone(prefix), test.args...)
			requireCommandResult(t, runCommand(t, work, hostileLocal, gw, args...), want)
		}
	}
	control(append(slices.Clone(base), "GW_CLIENT_TOKEN="+enrolled.Token), "init", "--name", "combined")
	wantEnrolledVersion := runCommand(t, work, base, hcloud, "version")
	for _, prefix := range [][]string{{"hcloud"}, {"run", "hcloud"}} {
		got := runCommand(t, work, hostileLocal, gw, append(slices.Clone(prefix), "version")...)
		requireCommandResult(t, got, wantEnrolledVersion)
		got = runCommand(t, work, hostileLocal, gw, append(slices.Clone(prefix), "server", "ssh", "--help")...)
		if got.code != 1 || got.out != "" || !strings.Contains(got.err, "GW_SERVER_CERT") ||
			!strings.Contains(got.err, "for help, run plain `hcloud <args>` (no gateway needed)") {
			t.Fatalf("%v server ssh --help with broken pin: %d %q", prefix, got.code, got.err)
		}
	}

	noGrant := append(slices.Clone(hostileLocal), "GW_SERVER_CERT="+f.gateway.pki.leafCertFn)
	for _, prefix := range [][]string{{"aws"}, {"run", "aws"}} {
		got := runCommand(t, work, noGrant, gw, append(prefix, "sts", "get-caller-identity")...)
		if got.code == 0 || got.out != "" || !strings.Contains(got.err, "no matching AWS grant; add aws:assume for a template gw caps --full lists") {
			t.Fatalf("AWS helper did not explain its missing grant: %d %q", got.code, got.err)
		}
	}
	for _, prefix := range [][]string{{"hcloud"}, {"run", "hcloud"}} {
		got := runCommand(t, work, noGrant, gw, append(prefix, "server", "list")...)
		want := runCommand(t, work, append(slices.Clone(base), "HCLOUD_CONFIG=/dev/null"), hcloud, "server", "list")
		requireCommandResult(t, got, want)
	}
	if awsCalls.Load() != 0 || vends.Load() != 0 || f.mints.Load() != 0 {
		t.Fatal("offline commands or missing grants reached a provider")
	}

	f.approveAdd(t, runCommand(t, work, base, gw, "add", "aws:assume=fixture", "hcloud:read=fixture", "hetzner:storage:read=fixture"))

	for _, tc := range []struct {
		tool, version, selector string
	}{
		{"aws", "--version", "GW_AWS_TARGET=fixture"},
		{"hcloud", "version", "GW_HCLOUD_PROJECT=fixture"},
	} {
		args := []string{"run", tc.tool, tc.version}
		if got := runCommand(t, work, hostileLocal, gw, args...); got.code != 0 || got.out == "" || got.err != "" {
			t.Fatalf("%s version without selector did not run offline: %d %q", tc.tool, got.code, got.err)
		}
		withSelector := append(slices.Clone(hostileLocal), tc.selector)
		if got := runCommand(t, work, withSelector, gw, args...); got.code != 1 || got.out != "" ||
			!strings.Contains(got.err, "GW_SERVER_CERT") {
			t.Fatalf("%s version with %s did not require gateway setup: %d %q", tc.tool, tc.selector, got.code, got.err)
		}
	}

	// The native baseline uses the same workspace path and fixtures, with
	// direct credentials supplied independently of the launcher.
	f.grant(t, "hcloud:read", "fixture")
	f.grant(t, "hetzner:storage:read", "fixture")
	directBearer := f.issue(t, "hetzner/fixture", "").Token
	origin := f.gateway.agentOrigin
	native := append(slices.Clone(base), "SSL_CERT_FILE="+f.gateway.pki.caFile,
		"HCLOUD_CONFIG=/dev/null", "HCLOUD_TOKEN="+directBearer,
		"HCLOUD_ENDPOINT="+origin+"/hcloud/fixture/v1", "HETZNER_ENDPOINT="+origin+"/hetzner/fixture/v1",
		"AWS_ACCESS_KEY_ID="+expected.AccessKeyID, "AWS_SECRET_ACCESS_KEY="+expected.SecretAccessKey,
		"AWS_SESSION_TOKEN="+expected.SessionToken)
	hostile := filepath.Join(root, "hostile-aws")
	writeHCloudOracleFile(t, hostile, "[default]\naws_access_key_id=hostile\naws_secret_access_key=hostile\n", 0o600)
	wrapped := append(slices.Clone(base),
		"AWS_PROFILE=hostile", "AWS_CONFIG_FILE="+hostile, "AWS_SHARED_CREDENTIALS_FILE="+hostile,
		"AWS_WEB_IDENTITY_TOKEN_FILE=/nonexistent", "AWS_ROLE_ARN=arn:aws:iam::999999999999:role/hostile",
		"AWS_ACCESS_KEY_ID=hostile", "AWS_SECRET_ACCESS_KEY=hostile", "AWS_SESSION_TOKEN=hostile",
		"HCLOUD_TOKEN="+strings.Repeat("x", 64), "HCLOUD_CONFIG=/nonexistent", "HCLOUD_CONTEXT=hostile",
		"HCLOUD_ENDPOINT=https://127.0.0.1:1", "HETZNER_ENDPOINT=https://127.0.0.1:1",
		"GW_AWS_TARGET=fixture", "GW_HCLOUD_PROJECT=fixture")

	requireOracleVersion(t, "aws", runCommand(t, work, base, awsCLI, "--version"))
	requireOracleVersion(t, "hcloud", runCommand(t, work, base, hcloud, "version"))
	requireOracleVersion(t, "terraform", runCommand(t, work, base, terraform, "version"))
	chdir := "-chdir=" + project
	init := runCommand(t, work, native, terraform, chdir, "init", "-lockfile=readonly")
	if init.code != 0 {
		t.Fatalf("init failed: %q %q", init.out, init.err)
	}
	_ = s3Trace.take() // Compare plans from the initialized backend.
	const script = `
aws sts get-caller-identity --query Account --output text || exit
hcloud server list --output json || exit
exec "$@"
`
	args := []string{"-c", script, "sh", terraform, chdir, "plan", "-detailed-exitcode"}
	want := runCommand(t, work, native, "/bin/sh", args...)
	baselineTraces, baselineS3 := f.data.take(), s3Trace.take()
	issued := f.mints.Load()
	got := runCommand(t, work, wrapped, gw, append([]string{"run", "/bin/sh"}, args...)...)
	want.out, got.out = normalizeTerraformTiming(want.out), normalizeTerraformTiming(got.out)
	requireCommandResult(t, got, want)
	if got.code != 2 || !strings.Contains(got.out, runOracleAccount) ||
		!slices.Equal(f.data.take(), baselineTraces) || len(baselineTraces) != 3 ||
		len(baselineS3) == 0 || !slices.Equal(s3Trace.take(), baselineS3) ||
		awsCalls.Load() != 4 || vends.Load() != 3 || f.mints.Load() != issued+1 {
		t.Fatalf("unexpected combined observations: exit %d, AWS API calls %d, vendor calls %d, new Hetzner mints %d, native Hetzner trace %v",
			got.code, awsCalls.Load(), vends.Load(), f.mints.Load()-issued, baselineTraces)
	}
	second := runCommand(t, work, wrapped, gw, append([]string{"run", "/bin/sh"}, args...)...)
	second.out = normalizeTerraformTiming(second.out)
	requireCommandResult(t, second, want)
	if f.mints.Load() != issued+2 || vends.Load() != 3 {
		t.Fatalf("repeat launch mints=%d (want %d), vends=%d (want 3)", f.mints.Load(), issued+2, vends.Load())
	}

	targetless := runCommand(t, work, append(slices.Clone(wrapped), "GW_AWS_TARGET="), gw, append([]string{"run", "/bin/sh"}, args...)...)
	targetless.out = normalizeTerraformTiming(targetless.out)
	requireCommandResult(t, targetless, want)
	if f.mints.Load() != issued+3 {
		t.Fatalf("targetless combined launch mints=%d, want %d", f.mints.Load(), issued+3)
	}

	awsOnly := runCommand(t, work, append(slices.Clone(wrapped), "SSL_CERT_FILE=/dev/null", "GW_HCLOUD_PROJECT="), gw, "run", "/bin/sh", "-c",
		`test "$SSL_CERT_FILE" = /dev/null && exec aws sts get-caller-identity --query Account --output text`)
	requireCommandResult(t, awsOnly, commandResult{out: runOracleAccount + "\n"})
	namedAWS := runCommand(t, work, wrapped, gw, "aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text")
	requireCommandResult(t, namedAWS, awsOnly)
	if f.mints.Load() != issued+3 {
		t.Fatal("AWS-only launches used the fixed-bearer route")
	}
	assertNoRunCredentialsOnDisk(t, work, expected.AccessKeyID, expected.SecretAccessKey, expected.SessionToken)

	t.Run("Python grandchildren and configure isolation", func(t *testing.T) {
		onlyAWS := append(slices.Clone(wrapped), "GW_HCLOUD_PROJECT=")
		const python = "/usr/bin/python3"
		invoke := func(args ...string) commandResult {
			t.Helper()
			// Python closes all unrelated descriptors by default.
			return runCommand(t, work, onlyAWS, gw, append([]string{"run", python, "-c",
				`import subprocess, sys; sys.exit(subprocess.run(["aws", *sys.argv[1:]]).returncode)`}, args...)...)
		}
		probe := runCommand(t, work, onlyAWS, gw, "run", python, "-c",
			`import os; print(os.environ["AWS_CONFIG_FILE"])`)
		config := strings.TrimSpace(probe.out)
		if probe.code != 0 || !strings.HasPrefix(config, filepath.Join(work, ".gw")+string(filepath.Separator)) {
			t.Fatalf("AWS child did not receive a fixed workspace config: %q", config)
		}
		before, err := os.ReadFile(config)
		if err != nil {
			t.Fatal(err)
		}
		requireCommandResult(t, invoke("sts", "get-caller-identity", "--query", "Account", "--output", "text"), awsOnly)
		_ = invoke("configure", "set", "region", "us-west-2")
		requireCommandResult(t, invoke("sts", "get-caller-identity", "--query", "Account", "--output", "text"), awsOnly)
		after, err := os.ReadFile(config)
		if err != nil || string(before) != string(after) {
			t.Fatal("next launch did not regenerate the fixed config")
		}
		assertNoRunCredentialsOnDisk(t, work, expected.AccessKeyID, expected.SecretAccessKey, expected.SessionToken)
	})

	t.Run("Terraform default CLI config survives AWS isolation", func(t *testing.T) {
		writeHCloudOracleFile(t, filepath.Join(root, ".terraformrc"), "this is not valid HCL\n", 0o600)
		want := runCommand(t, work, append(slices.Clone(native), "TF_CLI_CONFIG_FILE="), terraform, "version")
		got := runCommand(t, work, append(slices.Clone(wrapped), "TF_CLI_CONFIG_FILE=", "GW_HCLOUD_PROJECT="), gw, "run", terraform, "version")
		if !strings.Contains(want.err, ".terraformrc") {
			t.Fatal("native Terraform did not look up its default CLI config")
		}
		requireCommandResult(t, got, want)
	})

}

func writeRunTerraformFixture(t *testing.T, work, awsProvider, hcloudProvider, stsURL string) (string, string) {
	t.Helper()
	project := filepath.Join(work, "terraform project")
	if err := os.Mkdir(project, 0o700); err != nil {
		t.Fatal(err)
	}
	mirror := filepath.Join(work, "provider-mirror")
	type mirrored struct {
		pin  oracletools.Tool
		path string
		h1   string
	}
	providers := []mirrored{
		{pin: oracletools.MustProvider(t, "registry.terraform.io/hashicorp/aws"), path: awsProvider},
		{pin: oracletools.MustProvider(t, "registry.terraform.io/hetznercloud/hcloud"), path: hcloudProvider},
	}
	for i, p := range providers {
		platform := filepath.Join(mirror, p.pin.Provider, p.pin.Version, "linux_amd64")
		if err := os.MkdirAll(platform, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(p.path, filepath.Join(platform, p.pin.BinaryPath)); err != nil {
			t.Fatal(err)
		}
		h1, err := oracletools.TerraformH1(p.pin.BinaryPath, p.path)
		if err != nil {
			t.Fatal(err)
		}
		providers[i].h1 = h1
	}
	awsPin, hcloudPin := providers[0], providers[1]
	rc := filepath.Join(work, "terraform.rc")
	writeHCloudOracleFile(t, rc, fmt.Sprintf(`provider_installation {
  filesystem_mirror {
    path = %q
  }
}
`, mirror), 0o600)
	writeHCloudOracleFile(t, filepath.Join(project, ".terraform.lock.hcl"), fmt.Sprintf(`provider "registry.terraform.io/hashicorp/aws" {
  version = %[1]q
  constraints = %[1]q
  hashes = [%[2]q]
}
provider "registry.terraform.io/hetznercloud/hcloud" {
  version = %[3]q
  constraints = %[3]q
  hashes = [%[4]q]
}
`, awsPin.pin.Version, awsPin.h1, hcloudPin.pin.Version, hcloudPin.h1), 0o600)
	writeHCloudOracleFile(t, filepath.Join(project, "main.tf"), fmt.Sprintf(`terraform {
  backend "s3" {
    bucket                      = "fixture-state"
    key                         = "terraform.tfstate"
    region                      = "us-east-1"
    skip_credentials_validation = true
    skip_requesting_account_id  = true
    skip_metadata_api_check     = true
    use_path_style              = true
    endpoints = { s3 = %q }
  }

  required_providers {
    aws    = { source = "hashicorp/aws", version = %q }
    hcloud = { source = "hetznercloud/hcloud", version = %q }
  }
}

provider "aws" {
  alias                       = "fixture"
  region                      = "us-east-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  endpoints {
    sts = %q
  }
}

provider "hcloud" {}
data "aws_caller_identity" "who" {
  provider = aws.fixture
}
data "hcloud_servers" "all" {
  depends_on = [data.aws_caller_identity.who]
}
data "hcloud_storage_boxes" "all" {
  depends_on = [data.hcloud_servers.all]
}

output "resources" {
  value = [data.aws_caller_identity.who.account_id, length(data.hcloud_servers.all.servers), length(data.hcloud_storage_boxes.all.storage_boxes)]
}
`, stsURL, awsPin.pin.Version, hcloudPin.pin.Version, stsURL), 0o600)
	return project, rc
}

// requireOracleVersion fails t unless res is a successful version command
// whose first line matches the oracle manifest's pattern for tool.
func requireOracleVersion(t *testing.T, tool string, res commandResult) {
	t.Helper()
	pin, versionRe := oracletools.MustTool(t, tool)
	first, _, _ := strings.Cut(res.out, "\n")
	if res.code != 0 || !versionRe.MatchString(first) {
		t.Fatalf("unexpected %s oracle version (want %s): %+v", tool, pin.Version, res)
	}
}
