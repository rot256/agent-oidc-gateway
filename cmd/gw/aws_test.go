package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/gitgw"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"golang.org/x/sys/unix"
)

const (
	awsFixtureTarget = "qa@arn:aws:s3:::fixture/object=one"
	awsFixtureIP     = "8.8.8.8"
	awsFixtureKey    = "ASIAGATEWAYFIXTURE"
	awsFixtureSecret = "gateway-secret-fixture"
	awsFixtureToken  = "gateway-session-fixture"
)

func TestMain(m *testing.M) {
	if code, handled := gitgw.MaybeRunHelper(os.Args); handled {
		os.Exit(code)
	}
	if os.Getenv("GW_TEST_RUN_EXEC") == "1" {
		recordRunChild()
	}
	if os.Getenv("GW_TEST_SSH_EXEC") == "1" {
		fmt.Fprintf(os.Stdout, "%d\x00", os.Getpid())
		for _, arg := range os.Args {
			fmt.Fprintf(os.Stdout, "%s\x00", arg)
		}
		if os.Getenv("GW_CLIENT_TOKEN") != "" || os.Getenv("GW_CLIENT_TOKEN_FILE") != "" || os.Getenv("GATEWAY_MCP_TOKEN") != "" {
			os.Exit(89)
		}
		_, _ = io.Copy(os.Stdout, os.Stdin)
		_, _ = io.WriteString(os.Stderr, "native ssh stderr")
		os.Exit(37)
	}
	awsRecorder := os.Getenv("GW_TEST_AWS_EXEC") == "1"
	hcloudRecorder := os.Getenv("GW_TEST_HCLOUD_EXEC") == "1"
	if awsRecorder || hcloudRecorder {
		fmt.Fprintf(os.Stdout, "%d\x00", os.Getpid())
		for _, arg := range os.Args {
			fmt.Fprintf(os.Stdout, "%s\x00", arg)
		}
		if os.Getenv("GW_CLIENT_TOKEN") != "" || os.Getenv("GW_CLIENT_TOKEN_FILE") != "" || os.Getenv("GATEWAY_MCP_TOKEN") != "" {
			os.Exit(89)
		}
		if awsRecorder && (os.Getenv("AWS_BEARER_TOKEN_BEDROCK") != "" || os.Getenv("AWS_API_KEY_FUTURE") != "" ||
			os.Getenv("AWS_PROFILE") != "" || os.Getenv("AWS_DEFAULT_PROFILE") != "" ||
			os.Getenv("AWS_SSO_CACHE_DIR") != "" || os.Getenv("AWS_LOGIN_CACHE_DIRECTORY") != "") {
			os.Exit(89)
		}
		if hcloudRecorder && (os.Getenv("HOME") != "/proc/self/fd" || os.Getenv("XDG_CONFIG_HOME") != "/proc/self/fd" ||
			os.Getenv("HCLOUD_CONFIG") != "/dev/null" || os.Getenv("HCLOUD_CONTEXT") != "" || os.Getenv("HCLOUD_TOKEN") != "" ||
			os.Getenv("HCLOUD_ENDPOINT") != "" || os.Getenv("HETZNER_ENDPOINT") != "" || os.Getenv("HETZNER_FUTURE_TOKEN") != "" ||
			os.Getenv("HCLOUD_HTTP_TIMEOUT") != "" || os.Getenv("SSL_CERT_FILE") != "ambient.pem" ||
			os.Getenv("SSL_CERT_DIR") != "ambient-dir") {
			os.Exit(89)
		}
		_, _ = io.Copy(os.Stdout, os.Stdin)
		_, _ = io.WriteString(os.Stderr, "native stderr")
		os.Exit(42)
	}
	os.Exit(m.Run())
}

func TestAWSExecFidelity(t *testing.T) {
	root := t.TempDir()
	gw := buildAWSFixtureGW(t, root)
	bin := filepath.Join(root, "relative bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	recorder, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(recorder, filepath.Join(bin, "aws")); err != nil {
		t.Fatal(err)
	}
	env := append(awsFixtureEnv(root, "relative bin:/usr/bin:/bin"), "GW_TEST_AWS_EXEC=1",
		"GW_CLIENT_TOKEN=not-for-child", "GW_CLIENT_TOKEN_FILE=not-for-child", "GATEWAY_MCP_TOKEN=not-for-child",
		"GW_DIR=/no-such-workspace", "AWS_BEARER_TOKEN_BEDROCK=not-for-child", "AWS_API_KEY_FUTURE=not-for-child",
		"AWS_PROFILE=ambient", "AWS_DEFAULT_PROFILE=ambient",
		"AWS_SSO_CACHE_DIR=ambient", "AWS_LOGIN_CACHE_DIRECTORY=ambient")
	args := []string{"--version", "doctor", "release", "", "two words", "a'b", "\t", "--", "--wait"}
	input := "binary\x00input\xff"
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, gw, append([]string{"aws"}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Dir, cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = root, env, strings.NewReader(input), &stdout, &stderr
	err = cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 42 || exit.Sys().(syscall.WaitStatus).Signaled() {
		t.Fatalf("native exit status was not preserved: %v", err)
	}
	want := strconv.Itoa(cmd.Process.Pid) + "\x00aws\x00" + strings.Join(args, "\x00") + "\x00" + input
	if stdout.String() != want || stderr.String() != "native stderr" {
		t.Fatalf("stdout = %q, want %q; stderr = %q", &stdout, want, &stderr)
	}
	// gw's checked-output policy must not carry over to the native AWS
	// process when it execs.
	for _, c := range []struct {
		path string
		args []string
	}{
		{filepath.Join(bin, "aws"), args},
		{gw, append([]string{"aws"}, args...)},
	} {
		status, stderr := runAWSClosedStdout(t, c.path, root, env, c.args)
		if status.Signal() != syscall.SIGPIPE || stderr != "" {
			t.Fatalf("native closed stdout: status=%v stderr=%q", status, stderr)
		}
	}

	for _, c := range []struct {
		path string
		code int
	}{
		{root, 127},
		{bin, 126},
	} {
		if c.code == 126 {
			blocked := filepath.Join(bin, "aws")
			if err := os.Remove(blocked); err != nil {
				t.Fatal(err)
			}
			writeAWSFixture(t, blocked, "non-executable")
		}
		if got := runAWSFixture(t, gw, root, awsFixtureEnv(root, c.path), []string{"aws", "sts", "get-caller-identity"}, ""); got.code != c.code {
			t.Fatalf("PATH error: %+v, want %d", got, c.code)
		}
	}
}

func runAWSClosedStdout(t *testing.T, path, dir string, env, args []string) (syscall.WaitStatus, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	defer w.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	var stderr bytes.Buffer
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, w, &stderr
	var exit *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &exit) || ctx.Err() != nil {
		t.Fatalf("%s with closed stdout: %v (stderr=%q)", path, err, &stderr)
	}
	return exit.Sys().(syscall.WaitStatus), stderr.String()
}

type awsCLIResult struct {
	code   int
	stdout string
	stderr string
}

func runAWSFixture(t *testing.T, path, dir string, env, args []string, stdin string) awsCLIResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir, cmd.Env, cmd.Stdin = dir, env, strings.NewReader(stdin)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var code int
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatalf("run %s %v: %v", path, args, err)
	}
	if ctx.Err() != nil {
		t.Fatalf("run %s %v: %v", path, args, ctx.Err())
	}
	return awsCLIResult{code, out.String(), errOut.String()}
}

type awsGatewayFixture struct {
	mu      sync.Mutex
	grants  []gwclient.AWSSelection
	vended  []gwclient.AWSSelection
	lookups int
	deny    bool
	short   bool
	union   bool
}

func (f *awsGatewayFixture) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.vended = nil
	f.lookups = 0
}

func (f *awsGatewayFixture) trace() (int, []gwclient.AWSSelection) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lookups, slices.Clone(f.vended)
}

func newAWSTestGateway(t *testing.T, dir string) (*awsGatewayFixture, string, string, string) {
	t.Helper()
	now := time.Now()
	f := &awsGatewayFixture{grants: []gwclient.AWSSelection{{Target: awsFixtureTarget, SourceIP: awsFixtureIP}}}
	token := "gwc_" + strings.Repeat("a", 42) + "A"
	state := filepath.Join(dir, "server-state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	report, err := namestore.Init(state)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := agentpki.GenerateCA("AWS fixture client CA", now, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	svc := enroll.NewService()
	t.Cleanup(func() { _ = svc.Close() })
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gw/v1/enroll" {
			svc.Handler().ServeHTTP(w, r)
			return
		}
		if r.TLS == nil || len(r.TLS.VerifiedChains) != 1 {
			http.Error(w, "mTLS required", http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /gw/v1/capabilities":
			f.lookups++
			grants := make([]map[string]any, 0, len(f.grants))
			for _, sel := range f.grants {
				grants = append(grants, map[string]any{
					"permission": "aws:assume", "target": sel.Target, "source_ip": sel.SourceIP,
					"expires_at": time.Now().Add(time.Hour), "lifetime": "default", "refresh": false,
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"live_grants": grants,
				"aws_templates": []aws.TemplateDescription{{
					Name: "qa", AllowedRegions: []string{"us-east-1"}, SourceIPFromAgent: true,
				}},
			})
		case "POST /gw/v1/aws/credentials":
			var sel gwclient.AWSSelection
			if r.URL.RawQuery != "" || json.NewDecoder(r.Body).Decode(&sel) != nil {
				http.Error(w, "invalid request", http.StatusBadRequest)
				return
			}
			f.vended = append(f.vended, sel)
			if sel == (gwclient.AWSSelection{}) && !f.union && len(f.grants) > 1 {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
					"code": "aws_target_required", "candidates": f.grants, "message": "private response marker",
				}})
				return
			}
			if f.deny || !(f.union && sel == (gwclient.AWSSelection{})) && !slices.Contains(f.grants, sel) {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"error":{"code":"grant_missing","message":"private response marker"}}`)
				return
			}
			exp := time.Now().Add(time.Hour)
			key := awsFixtureKey
			if f.short {
				if len(f.vended) == 1 {
					exp = time.Now().Add(2 * time.Second)
				} else {
					key += "REFRESH"
				}
			}
			_ = json.NewEncoder(w).Encode(aws.Credentials{
				AccessKeyID: key, SecretAccessKey: awsFixtureSecret, Token: awsFixtureToken, Expiration: exp,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	origin := "https://" + server.Listener.Addr().String()
	if err := svc.Unlock(enroll.RuntimeConfig{
		AdvertisedOrigin: origin,
		Clients: map[string]config.ClientConfig{
			"fixture": {TokenHash: config.HashClientToken(token)},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			NameStateDir: state, NamespaceID: report.NamespaceID, CACert: string(ca.CertPEM), CAKey: string(ca.KeyPEM),
		},
	}); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: svc.ClientCAPool(), Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: key}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	pin := filepath.Join(dir, "gateway.pem")
	writeAWSFixture(t, pin, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})))
	return f, origin, pin, token
}

func writeAWSFixture(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func buildAWSFixtureGW(t *testing.T, root string) string {
	t.Helper()
	path := filepath.Join(root, "gw")
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", path, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build gw: %v\n%s", err, out)
	}
	return path
}

func awsFixtureEnv(home, path string) []string {
	return []string{
		"PATH=" + path, "HOME=" + home, "XDG_CONFIG_HOME=" + home, "LC_ALL=C", "TZ=UTC",
		"COLUMNS=80", "TERM=dumb", "PAGER=cat", "AWS_PAGER=", "AWS_CLI_AUTO_PROMPT=off",
		"AWS_EC2_METADATA_DISABLED=true", "AWS_MAX_ATTEMPTS=1",
	}
}

type awsServiceRequest struct {
	method, path, body, accessScope, securityToken string
}
type awsServiceFixture struct {
	mu       sync.Mutex
	requests []awsServiceRequest
}

func (f *awsServiceFixture) take() []awsServiceRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.requests
	f.requests = nil
	return r
}

func (f *awsServiceFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	_, auth, _ := strings.Cut(r.Header.Get("Authorization"), "Credential=")
	scope, _, _ := strings.Cut(auth, ",")
	if parts := strings.Split(scope, "/"); len(parts) == 5 {
		parts[1] = "[date]"
		scope = strings.Join(parts, "/")
	}
	f.mu.Lock()
	f.requests = append(f.requests, awsServiceRequest{r.Method, r.URL.RequestURI(), string(raw), scope, r.Header.Get("X-Amz-Security-Token")})
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/xml")
	switch {
	case strings.HasPrefix(r.URL.Path, "/denied"):
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>fixture denied</Message></Error><RequestId>fake-request</RequestId></ErrorResponse>`)
	case r.URL.Path == "/sso/logout":
		w.WriteHeader(http.StatusOK)
	case r.Method == "GET" && r.URL.Path == "/fixture/download":
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("ETag", `"fixture"`)
		fmt.Fprint(w, "file\x00content\n")
	case strings.HasPrefix(r.URL.Path, "/2015-03-31/functions/"):
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"fixture":true}`)
	case strings.HasPrefix(r.URL.Path, "/model/"):
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"fixture":true}`)
	case strings.Contains(string(raw), "Action=UpdateTerminationProtection"):
		fmt.Fprint(w, `<UpdateTerminationProtectionResponse xmlns="http://cloudformation.amazonaws.com/doc/2010-05-15/"><UpdateTerminationProtectionResult><StackId>fixture</StackId></UpdateTerminationProtectionResult></UpdateTerminationProtectionResponse>`)
	case r.Method == "POST":
		fmt.Fprint(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:sts::123456789012:assumed-role/test/fixture</Arn><UserId>FAKE:fixture</UserId><Account>123456789012</Account></GetCallerIdentityResult><ResponseMetadata><RequestId>fake-request</RequestId></ResponseMetadata></GetCallerIdentityResponse>`)
	case r.Method == "PUT":
		if strings.Contains(r.URL.Path, "/refuse") {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `<Error><Code>AccessDenied</Code><Message>fixture denied</Message></Error>`)
			return
		}
		w.Header().Set("ETag", `"fixture"`)
		w.WriteHeader(http.StatusOK)
	default:
		fmt.Fprint(w, `<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Buckets><Bucket><Name>fixture</Name><CreationDate>2026-01-02T03:04:05.000Z</CreationDate></Bucket></Buckets></ListAllMyBucketsResult>`)
	}
}

func TestAWSOfflineHelp(t *testing.T) {
	env := func(string) string { return "" }
	for _, verb := range []string{"aws", "env"} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), []string{"help", verb}, "", env, &stdout, &stderr, time.Now); code != exitOK ||
			!strings.Contains(stdout.String(), "Usage: gw "+verb) || stderr.Len() != 0 {
			t.Fatalf("help %s: exit=%d, stdout=%q, stderr=%q", verb, code, &stdout, &stderr)
		}
	}
	for _, removed := range [][]string{{"aws-ip"}, {"help", "aws-ip"}} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), removed, "", env, &stdout, &stderr, time.Now); code != exitUsage || stdout.Len() != 0 {
			t.Fatalf("gw %v: exit=%d stdout=%q stderr=%q, want exit 2", removed, code, &stdout, &stderr)
		}
	}
	var stdout bytes.Buffer
	if code := run(t.Context(), []string{"--help"}, "", env, &stdout, io.Discard, time.Now); code != exitOK {
		t.Fatalf("--help: exit=%d", code)
	}
	for _, entry := range []string{"request ", "status ", "release ", "caps ", "docs ", "aws ", "env aws ", "GW_AWS_TARGET "} {
		if !strings.Contains(stdout.String(), "  "+entry) {
			t.Errorf("--help is missing %q", entry)
		}
	}
	if strings.Contains(stdout.String(), "aws-ip") {
		t.Errorf("--help still mentions removed aws-ip command:\n%s", stdout.String())
	}
}

func TestRequestAutoSourceIPHonorsProxyEnvAndCA(t *testing.T) {
	var connects atomic.Int32
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect && r.Host == "checkip.amazonaws.com:443" {
			connects.Add(1)
		}
		http.Error(w, "blocked", http.StatusBadGateway)
	}))
	proxy.Config.ErrorLog = log.New(io.Discard, "", 0)
	proxy.StartTLS()
	defer proxy.Close()

	caFile := filepath.Join(t.TempDir(), "proxy-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxy.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	baseNow := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)
	workDir := filepath.Join(t.TempDir(), "req-auto-proxy")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := cg.execCLI(t, t.Context(), workDir, true, "", "init", "--name", "autoip"); code != exitOK || errOut != "" {
		t.Fatalf("gw init: code=%d err=%q", code, errOut)
	}

	makeReqEnv := func(proxyURL, caPath string) gwclient.GetenvFunc {
		return func(k string) string {
			switch k {
			case gwclient.EnvOrigin:
				return cg.origin
			case gwclient.EnvServerCert:
				return cg.pinFile
			case "HTTPS_PROXY":
				return proxyURL
			case gwclient.EnvProxyCAFile:
				return caPath
			default:
				return ""
			}
		}
	}

	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"request", "aws:assume=deploy-role", "--source-ip", "auto"}, workDir, makeReqEnv(proxy.URL, ""), &stdout, &stderr, cg.Now); code != exitError || connects.Load() != 0 {
		t.Fatalf("without GW_PROXY_CA_FILE: exit=%d connects=%d stderr=%q", code, connects.Load(), &stderr)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run(t.Context(), []string{"request", "aws:assume=deploy-role", "--source-ip", "auto"}, workDir, makeReqEnv(proxy.URL, caFile), &stdout, &stderr, cg.Now); code != exitError ||
		connects.Load() != 1 || !strings.Contains(stderr.String(), "status 502") {
		t.Fatalf("with GW_PROXY_CA_FILE: exit=%d connects=%d stderr=%q", code, connects.Load(), &stderr)
	}

	// Unsupported proxy forms fail lazily when checkip dials through the proxy,
	// naming supported http:// and https:// forms.
	for _, badProxy := range []string{"proxy.example:3128", "socks5://127.0.0.1:1080"} {
		stdout.Reset()
		stderr.Reset()
		if code := run(t.Context(), []string{"request", "aws:assume=deploy-role", "--source-ip", "auto"}, workDir, makeReqEnv(badProxy, ""), &stdout, &stderr, cg.Now); code != exitError ||
			!strings.Contains(stderr.String(), "http://host[:port]") || !strings.Contains(stderr.String(), "https://host[:port]") {
			t.Fatalf("request --source-ip auto HTTPS_PROXY=%q: exit=%d stderr=%q", badProxy, code, &stderr)
		}
	}
}

func TestAWSOracle(t *testing.T) {
	oracle := os.Getenv("GW_AWS_ORACLE")
	if oracle == "" {
		if os.Getenv("GW_REQUIRE_AWS_ORACLE") != "" {
			t.Fatal("GW_AWS_ORACLE is required")
		}
		t.Skip("set GW_AWS_ORACLE to the provisioned AWS CLI")
	}
	if !filepath.IsAbs(oracle) {
		t.Fatal("GW_AWS_ORACLE must be absolute")
	}
	root := t.TempDir()
	path := filepath.Dir(oracle) + ":/usr/bin:/bin"
	env := awsFixtureEnv(root, path)
	ver := runAWSFixture(t, oracle, root, env, []string{"--version"}, "")
	if ver.code != 0 || !strings.HasPrefix(ver.stdout+ver.stderr, "aws-cli/2.27.41 ") {
		t.Fatalf("unexpected AWS oracle: %+v", ver)
	}
	gw := buildAWSFixtureGW(t, root)
	gateway, origin, pin, token := newAWSTestGateway(t, root)
	awsDir := filepath.Join(root, ".aws")
	if err := os.Mkdir(awsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(awsDir, "config")
	credentialsFile := filepath.Join(awsDir, "credentials")
	competitor := filepath.Join(root, "competing-process")
	marker := filepath.Join(root, "competing-process-called")
	writeAWSFixture(t, competitor, "#!/bin/sh\ntouch '"+marker+"'\nexit 1\n")
	if err := os.Chmod(competitor, 0o700); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(root, "workspace with spaces")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	homeCreds := func(key string) string {
		pair := fmt.Sprintf("aws_access_key_id = %s\naws_secret_access_key = %s\naws_session_token = %s\n", key, awsFixtureSecret, awsFixtureToken)
		return "[default]\n" + pair + "[office]\n" + pair + "[alternate]\n" + pair
	}
	srv := &awsServiceFixture{}
	service := httptest.NewTLSServer(srv)
	t.Cleanup(service.Close)
	serviceCA := filepath.Join(root, "service.pem")
	writeAWSFixture(t, serviceCA, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: service.Certificate().Raw})))
	// The oracle and wrapper get regions and endpoints from the same
	// flags/env. Nothing in the wrapped caller's home is configuration.
	const baseConfig = ""
	env = append(env, "AWS_DEFAULT_REGION=us-east-1", "AWS_ENDPOINT_URL="+service.URL,
		"AWS_CA_BUNDLE="+serviceCA, "AWS_REQUEST_CHECKSUM_CALCULATION=when_required",
		"AWS_RESPONSE_CHECKSUM_VALIDATION=when_required")
	gwEnv := append(slices.Clone(env), "GW_ORIGIN="+origin, "GW_SERVER_CERT="+pin, "GW_CLIENT_TOKEN="+token)
	if got := runAWSFixture(t, gw, work, gwEnv, []string{"init", "--name", "aws-fixture"}, ""); got.code != 0 {
		t.Fatalf("enroll: %+v", got)
	}
	gwEnv = append(gwEnv, "GW_AWS_TARGET="+awsFixtureTarget, "GW_AWS_SOURCE_IP="+awsFixtureIP)
	writeAWSFixture(t, filepath.Join(work, "upload"), "file\x00content\n")
	writeAWSFixture(t, filepath.Join(work, "help"), "a file named help\n")
	tree := filepath.Join(work, "tree")
	if err := os.Mkdir(tree, 0o700); err != nil {
		t.Fatal(err)
	}
	writeAWSFixture(t, filepath.Join(tree, "regular"), "regular file\n")
	if err := unix.Mkfifo(filepath.Join(tree, "skip"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		args     []string
		addEnv   []string
		stdin    string
		outfile  string
		signed   bool
		wantCode int
	}{
		{name: "version", args: []string{"--version"}},
		{name: "completion", args: []string{"--cli-auto-prompt"}, wantCode: -1},
		{name: "malformed root", args: []string{"invalid-service", "operation"}, wantCode: 252},
		{name: "malformed operation", args: []string{"sts", "unknown"}, wantCode: 252},
		{name: "unknown option", args: []string{"sts", "get-caller-identity", "--bogus"}, wantCode: 252},
		{name: "missing required", args: []string{"sts", "assume-role", "--role-arn", "arn:aws:iam::123456789012:role/test"}, wantCode: 252},
		{name: "bad global placement", args: []string{"sts", "get-caller-identity", "--region"}, wantCode: 252},
		{name: "nested help", args: []string{"sts", "get-caller-identity", "help"}, wantCode: -1},
		{name: "generated skeleton", args: []string{"sts", "assume-role", "--generate-cli-skeleton"}},
		{name: "local config", args: []string{"configure", "get", "region"}, wantCode: 1},
		{name: "s3 help option error", args: []string{"s3", "ls", "--help"}, wantCode: 252},
		{name: "invalid query", args: []string{"sts", "get-caller-identity", "--query", "["}, wantCode: 252},
		{name: "invalid JSON", args: []string{"sts", "get-caller-identity", "--cli-input-json", "{bad"}, wantCode: 252},
		{name: "invalid S3 ACL", args: []string{"s3", "cp", "upload", "s3://fixture/data", "--acl", "invalid-acl"}, wantCode: 252},
		{name: "unsigned", args: []string{"sts", "--no-sign-request", "get-caller-identity", "--region", "us-east-1"}},
		{name: "explicit default profile", args: []string{"sts", "get-caller-identity", "--profile=default"}, signed: true},
		{name: "missing profile", args: []string{"sts", "get-caller-identity", "--profile", "missing"}, wantCode: 255},
		{name: "default region", args: []string{"sts", "get-caller-identity"}, signed: true},
		{name: "end of options", args: []string{"sts", "get-caller-identity", "--"}, signed: true},
		{name: "flag overrides region env", args: []string{"sts", "get-caller-identity", "--region", "us-west-1", "--query", "Account", "--output", "text", "--no-cli-pager"}, addEnv: []string{"AWS_DEFAULT_REGION=eu-central-1"}, signed: true},
		{name: "required boolean negation", args: []string{"cloudformation", "update-termination-protection", "--no-enable-termination-protection", "--stack-name", "fixture"}, signed: true},
		{name: "S3 streaming outfile", args: []string{"s3api", "get-object", "--bucket", "fixture", "--key", "download", "s3.out"}, outfile: "s3.out", signed: true},
		{name: "Lambda streaming outfile", args: []string{"lambda", "invoke", "--function-name", "fixture", "lambda.out"}, outfile: "lambda.out", signed: true},
		{name: "Bedrock bearer isolation", args: []string{"bedrock-runtime", "invoke-model", "--model-id", "fixture", "--body", "e30=", "--content-type", "application/json", "bedrock.out"}, outfile: "bedrock.out", signed: true},
		{name: "service rejection", args: []string{"sts", "get-caller-identity", "--endpoint-url", service.URL + "/denied"}, signed: true, wantCode: 254},
		{name: "file transfer", args: []string{"s3", "cp", "upload", "s3://fixture/data", "--no-progress"}, signed: true},
		{name: "literal help file", args: []string{"s3", "cp", "help", "s3://fixture/help", "--no-progress"}, signed: true},
		{name: "stdin transfer", args: []string{"s3", "cp", "-", "s3://fixture/stdin"}, stdin: "stdin\x00data\n", signed: true},
		{name: "transfer skips a FIFO", args: []string{"s3", "cp", "tree", "s3://fixture/tree/", "--recursive", "--no-progress"}, signed: true, wantCode: 2},
		{name: "transfer rejection", args: []string{"s3", "cp", "upload", "s3://fixture/refuse", "--no-progress"}, signed: true, wantCode: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			native := append(slices.Clone(env), tc.addEnv...)
			wrapped := append(slices.Clone(gwEnv), tc.addEnv...)
			writeAWSFixture(t, configFile, baseConfig)
			writeAWSFixture(t, credentialsFile, homeCreds(awsFixtureKey))
			want := runAWSFixture(t, oracle, work, native, tc.args, tc.stdin)
			wantRequests := srv.take()
			if tc.wantCode >= 0 && want.code != tc.wantCode {
				t.Fatalf("oracle exit = %d, want %d (%+v)", want.code, tc.wantCode, want)
			}
			var wantFile []byte
			if tc.outfile != "" {
				var err error
				wantFile, err = os.ReadFile(filepath.Join(work, tc.outfile))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(work, tc.outfile)); err != nil {
					t.Fatal(err)
				}
			}
			cfg := "[default]\ncredential_process = " + competitor + "\n[profile office]\ncredential_process = " + competitor + "\n"
			writeAWSFixture(t, configFile, cfg)
			writeAWSFixture(t, credentialsFile, homeCreds("AMBIENT_FIXTURE_ACCESS_KEY"))
			wrapped = append(wrapped, "AWS_ACCESS_KEY_ID=ENV_FIXTURE_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY=env-fixture-secret",
				"AWS_SESSION_TOKEN=env-fixture-token", "AWS_CONTAINER_CREDENTIALS_FULL_URI="+service.URL+"/container-credentials",
				"AWS_ROLE_ARN=arn:aws:iam::123456789012:role/competing", "AWS_WEB_IDENTITY_TOKEN_FILE="+marker,
				"AWS_CREDENTIAL_FILE="+credentialsFile, "BOTO_CONFIG="+credentialsFile,
				"AWS_PROFILE=office", "AWS_DEFAULT_PROFILE=alternate", "AWS_BEARER_TOKEN_BEDROCK=ambient-bedrock-key")
			if !tc.signed {
				// No identity/pin is present on any offline or unsigned path.
				wrapped = append(wrapped, "GW_DIR="+filepath.Join(root, "no-workspace"), "GW_ORIGIN=", "GW_SERVER_CERT=")
			}
			gateway.reset()
			got := runAWSFixture(t, gw, work, wrapped, append([]string{"aws"}, tc.args...), tc.stdin)
			requests := srv.take()
			if tc.outfile != "" {
				gotFile, err := os.ReadFile(filepath.Join(work, tc.outfile))
				if err != nil || !bytes.Equal(gotFile, wantFile) {
					t.Fatalf("outfile differed: read=%v, aws=%+v", err, got)
				}
			}
			if got != want {
				t.Fatalf("wrapped = %+v\nnative = %+v", got, want)
			}
			if !reflect.DeepEqual(requests, wantRequests) {
				t.Fatalf("wrapped requests = %+v\nnative = %+v", requests, wantRequests)
			}
			lookups, vends := gateway.trace()
			if tc.signed {
				if lookups != 0 || !reflect.DeepEqual(vends, []gwclient.AWSSelection{{Target: awsFixtureTarget, SourceIP: awsFixtureIP}}) || len(wantRequests) == 0 {
					t.Fatalf("lookups=%d vends=%+v requests=%+v", lookups, vends, wantRequests)
				}
				if !strings.HasPrefix(wantRequests[0].accessScope, awsFixtureKey+"/") {
					t.Fatalf("wrong signing key: %+v", wantRequests[0])
				}
			} else if lookups != 0 || len(vends) != 0 {
				t.Fatalf("native path reached gateway: lookups=%d vends=%+v", lookups, vends)
			}
			if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("competing process ran: %v", err)
			}
		})
	}

	t.Run("endpoint flags and env ignore caller config", func(t *testing.T) {
		const rawConfig = "[default]\nendpoint_url=%s\nservices=local endpoints\n[services local endpoints]\nsts=\n  endpoint_url=%s\n"
		configPaths := []string{configFile, filepath.Join(root, "override.ini")}
		args := []string{"sts", "get-caller-identity", "--no-sign-request"}
		for _, c := range []struct {
			name, global, sts, wantPath, callerConfig string
			flags                                     []string
		}{
			{name: "global env", global: service.URL + "/env", wantPath: "/env", callerConfig: fmt.Sprintf(rawConfig, service.URL+"/ignore", service.URL+"/ignore-services")},
			{name: "service env", sts: service.URL + "/query?mode=test", wantPath: "/query?mode=test", callerConfig: fmt.Sprintf(rawConfig, service.URL+"/ignore", service.URL+"/ignore-services")},
			{name: "explicit flag", sts: service.URL + "/ignore-env", flags: []string{"--endpoint-url", service.URL + "/flag"}, wantPath: "/flag", callerConfig: fmt.Sprintf(rawConfig, service.URL+"/ignore", service.URL+"/ignore-services")},
			{name: "malformed caller config", sts: service.URL + "/malformed", wantPath: "/malformed", callerConfig: "[default]\nregion=us-east-1\nmissing delimiter\nendpoint_url=" + service.URL + "/ignore\n"},
		} {
			t.Run(c.name, func(t *testing.T) {
				cleanEnv := slices.Clone(env)
				if c.global != "" {
					cleanEnv = append(cleanEnv, "AWS_ENDPOINT_URL="+c.global)
				}
				if c.sts != "" {
					cleanEnv = append(cleanEnv, "AWS_ENDPOINT_URL_STS="+c.sts)
				}
				// Fail closed if a regression tries to use a real AWS endpoint.
				cleanEnv = append(cleanEnv, "HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY=127.0.0.1")
				givenArgs := append(slices.Clone(args), c.flags...)
				writeAWSFixture(t, configFile, baseConfig)
				want := runAWSFixture(t, oracle, work, cleanEnv, givenArgs, "")
				requests := srv.take()
				gateway.reset()
				for _, path := range configPaths {
					writeAWSFixture(t, path, c.callerConfig)
					hostile := cleanEnv
					if path != configFile {
						hostile = append(slices.Clone(cleanEnv), "AWS_CONFIG_FILE="+path)
					}
					got := runAWSFixture(t, gw, work, hostile, append([]string{"aws"}, givenArgs...), "")
					if actual := srv.take(); got != want || got.code != 0 || !reflect.DeepEqual(actual, requests) || len(actual) != 1 ||
						actual[0].path != c.wantPath {
						t.Fatalf("config %s: wrapped=%+v requests=%+v, oracle=%+v requests=%+v", path, got, actual, want, requests)
					}
				}
				if lookups, vends := gateway.trace(); lookups != 0 || len(vends) != 0 {
					t.Fatalf("unsigned request contacted gateway: lookups=%d vends=%+v", lookups, vends)
				}
			})
		}
	})

	t.Run("caller config cannot choose an endpoint", func(t *testing.T) {
		connects := make(chan string, 8)
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			connects <- r.Method + " " + r.Host
			http.Error(w, "outside AWS traffic disabled in this test", http.StatusBadGateway)
		}))
		defer proxy.Close()
		takeConnect := func() string {
			select {
			case destination := <-connects:
				return destination
			default:
				return ""
			}
		}
		cleanEnv := slices.DeleteFunc(slices.Clone(env), func(kv string) bool { return strings.HasPrefix(kv, "AWS_ENDPOINT_URL") })
		cleanEnv = append(cleanEnv, "HTTPS_PROXY="+proxy.URL, "NO_PROXY=127.0.0.1")
		args := []string{"sts", "get-caller-identity", "--no-sign-request"}
		writeAWSFixture(t, configFile, baseConfig)
		want := runAWSFixture(t, oracle, work, cleanEnv, args, "")
		wantConnect := takeConnect()
		if want.code == 0 || !strings.HasPrefix(wantConnect, "CONNECT sts") {
			t.Fatalf("native AWS endpoint not recorded: result=%+v, proxy=%q", want, wantConnect)
		}
		for _, raw := range []string{
			"[default]\nendpoint_url=" + service.URL + "/ignore\n",
			"[default]\nservices=local endpoints\n[services local endpoints]\nsts=\n  endpoint_url=" + service.URL + "/ignore\n",
			"[default]\nregion=us-east-1\nregion=us-west-2\n",
		} {
			writeAWSFixture(t, configFile, raw)
			got := runAWSFixture(t, gw, work, cleanEnv, append([]string{"aws"}, args...), "")
			if actual := takeConnect(); got != want || actual != wantConnect || len(srv.take()) != 0 {
				t.Fatalf("caller settings changed routing: wrapped=%+v proxy=%q, oracle=%+v proxy=%q", got, actual, want, wantConnect)
			}
		}
	})

	t.Run("sso logout leaves caller caches untouched", func(t *testing.T) {
		ssoCache := filepath.Join(awsDir, "sso", "cache")
		cliCache := filepath.Join(awsDir, "cli", "cache")
		for _, path := range []string{ssoCache, cliCache} {
			if err := os.MkdirAll(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		files := map[string]string{
			filepath.Join(ssoCache, strings.Repeat("a", 40)+".json"): `{"accessToken":"fixture-not-a-real-token","region":"us-east-1","startUrl":"https://example.invalid/start","expiresAt":"2099-01-01T00:00:00Z"}`,
			filepath.Join(cliCache, strings.Repeat("b", 40)+".json"): `{"ProviderType":"sso","Credentials":{"AccessKeyId":"fixture-not-a-real-key","SecretAccessKey":"fixture","SessionToken":"fixture","Expiration":"2099-01-01T00:00:00Z"}}`,
		}
		for path, content := range files {
			writeAWSFixture(t, path, content)
		}
		safeEnv := append(slices.Clone(gwEnv), "AWS_ENDPOINT_URL_SSO="+service.URL+"/sso",
			"HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY=127.0.0.1")
		controlHome := filepath.Join(root, "native logout control")
		var controlFiles []string
		for path, content := range files {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				t.Fatal(err)
			}
			copy := filepath.Join(controlHome, rel)
			if err := os.MkdirAll(filepath.Dir(copy), 0o700); err != nil {
				t.Fatal(err)
			}
			writeAWSFixture(t, copy, content)
			controlFiles = append(controlFiles, copy)
		}
		if got := runAWSFixture(t, oracle, work, append(slices.Clone(safeEnv), "HOME="+controlHome), []string{"sso", "logout"}, ""); got != (awsCLIResult{}) {
			t.Fatalf("native logout control: %+v", got)
		}
		for _, path := range controlFiles {
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("native logout did not remove the fixture cache %s: %v", path, err)
			}
		}
		if requests := srv.take(); len(requests) != 1 || requests[0].path != "/sso/logout" {
			t.Fatalf("native logout did not reach the fixture: %+v", requests)
		}

		export := runAWSFixture(t, gw, work, safeEnv, []string{"env", "aws"}, "")
		if export.code != 0 {
			t.Fatalf("env: %+v", export)
		}
		script := filepath.Join(root, "logout.aws-env")
		writeAWSFixture(t, script, export.stdout)
		for _, c := range []struct {
			name, program string
			env, args     []string
		}{
			{name: "enrolled", program: gw, env: safeEnv, args: []string{"aws", "sso", "logout"}},
			{name: "unenrolled", program: gw, env: append(slices.Clone(safeEnv), "GW_DIR="+filepath.Join(root, "no-workspace")), args: []string{"aws", "sso", "logout"}},
			{name: "sourced export", program: "/bin/sh", env: safeEnv, args: []string{"-c", ". \"$1\" && exec \"$2\" sso logout", "sh", script, oracle}},
		} {
			t.Run(c.name, func(t *testing.T) {
				if got := runAWSFixture(t, c.program, work, c.env, c.args, ""); got != (awsCLIResult{}) {
					t.Fatalf("logout: %+v", got)
				}
				for path, content := range files {
					if got, err := os.ReadFile(path); err != nil || string(got) != content {
						t.Fatalf("caller cache %s changed: read error=%v", path, err)
					}
				}
				if requests := srv.take(); len(requests) != 0 {
					t.Fatalf("sent logout request for caller's cached token: %+v", requests)
				}
			})
		}
	})

	t.Run("helper failure retains native status", func(t *testing.T) {
		writeAWSFixture(t, configFile, "[default]\nregion=us-east-1\nendpoint_url="+service.URL+"\ncredential_process="+competitor+"\n")
		writeAWSFixture(t, credentialsFile, "")
		args := []string{"sts", "get-caller-identity"}
		want := runAWSFixture(t, oracle, work, env, args, "")
		if err := os.Remove(marker); err != nil {
			t.Fatal("native comparison did not call its failing credential process:", err)
		}
		gateway.reset()
		gateway.mu.Lock()
		gateway.deny = true
		gateway.mu.Unlock()
		t.Cleanup(func() {
			gateway.mu.Lock()
			gateway.deny = false
			gateway.mu.Unlock()
		})
		got := runAWSFixture(t, gw, work, gwEnv, append([]string{"aws"}, args...), "")
		if got.code == 0 || got.code != want.code || got.stdout != "" || !strings.Contains(got.stderr, "no matching AWS grant") {
			t.Fatalf("helper failure: wrapped=%+v, native=%+v", got, want)
		}
		if lookups, vends := gateway.trace(); lookups != 0 || len(vends) != 1 || len(srv.take()) != 0 {
			t.Fatalf("helper failure: lookups=%d vends=%+v", lookups, vends)
		}
	})

	t.Run("credential management and codecommit use only the gateway", func(t *testing.T) {
		writeAWSFixture(t, configFile, "[default]\nregion=us-east-1\ncredential_process="+competitor+"\n[profile office]\nregion=us-east-1\ncredential_process="+competitor+"\n")
		writeAWSFixture(t, credentialsFile, homeCreds("AMBIENT_FIXTURE_ACCESS_KEY"))
		hostile := append(slices.Clone(gwEnv), "AWS_PROFILE=office", "AWS_BEARER_TOKEN_BEDROCK=ambient-bedrock-key")
		gateway.reset()
		got := runAWSFixture(t, gw, work, hostile, []string{"aws", "configure", "export-credentials"}, "")
		var creds gwclient.AWSCredentialProcess
		if got.code != 0 || json.Unmarshal([]byte(got.stdout), &creds) != nil || creds.AccessKeyID != awsFixtureKey || creds.SessionToken != awsFixtureToken {
			t.Fatalf("export-credentials: exit=%d, stderr=%q", got.code, got.stderr)
		}
		got = runAWSFixture(t, gw, work, hostile, []string{"aws", "configure", "list"}, "")
		if got.code != 0 || !strings.Contains(got.stdout, "custom-process") || strings.Contains(got.stdout, "shared-credentials-file") {
			t.Fatalf("configure list: %+v", got)
		}
		input := "protocol=https\nhost=git-codecommit.us-east-1.amazonaws.com\npath=/v1/repos/fixture\n\n"
		got = runAWSFixture(t, gw, work, hostile, []string{"aws", "codecommit", "credential-helper", "get", "--profile", "office", "--no-sign-request"}, input)
		if got.code != 255 || got.stdout != "" || !strings.Contains(got.stderr, "profile (office)") {
			t.Fatalf("ambient profile was not isolated: %+v", got)
		}
		got = runAWSFixture(t, gw, work, hostile, []string{"aws", "codecommit", "credential-helper", "get", "--no-sign-request"}, input)
		if got.code != 0 || !strings.Contains(got.stdout, "username="+awsFixtureKey) {
			t.Fatalf("codecommit: exit=%d, stderr=%q", got.code, got.stderr)
		}
		if lookups, vends := gateway.trace(); lookups != 0 || len(vends) != 3 {
			t.Fatalf("lookups=%d vends=%+v", lookups, vends)
		}
		if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("competing process ran: %v", err)
		}
	})

	t.Run("configure cannot mutate a sourced config", func(t *testing.T) {
		writeAWSFixture(t, configFile, baseConfig)
		out := runAWSFixture(t, gw, work, gwEnv, []string{"env", "aws"}, "")
		if out.code != 0 {
			t.Fatalf("env: %+v", out)
		}
		_, after, _ := strings.Cut(out.stdout, "export AWS_CONFIG_FILE='")
		cfg, _, _ := strings.Cut(after, "' || return 1\n")
		want, err := os.ReadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		sourced := append(slices.Clone(gwEnv), "AWS_CONFIG_FILE="+cfg)
		got := runAWSFixture(t, gw, work, sourced, []string{"aws", "configure", "set", "region", "us-west-1"}, "")
		if got.code == 0 {
			t.Fatalf("configure set unexpectedly wrote config: %+v", got)
		}
		if got, err := os.ReadFile(cfg); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("shared config changed: read error=%v", err)
		}
		if got, err := os.ReadFile(configFile); err != nil || string(got) != baseConfig {
			t.Fatalf("native config changed: read error=%v", err)
		}
	})

	t.Run("no selection fetches one combined credential", func(t *testing.T) {
		gateway.reset()
		gateway.mu.Lock()
		gateway.union = true
		gateway.grants = append(gateway.grants, gwclient.AWSSelection{Target: "qa", SourceIP: awsFixtureIP})
		gateway.mu.Unlock()
		args := []string{"sts", "get-caller-identity"}
		writeAWSFixture(t, credentialsFile, homeCreds(awsFixtureKey))
		writeAWSFixture(t, configFile, baseConfig)
		want := runAWSFixture(t, oracle, work, env, args, "")
		wantRequests := srv.take()
		if want.code != 0 || len(wantRequests) != 1 {
			t.Fatalf("native with credentials: %+v, requests=%+v", want, wantRequests)
		}
		writeAWSFixture(t, credentialsFile, homeCreds("AMBIENT_FIXTURE_ACCESS_KEY"))
		unselected := append(slices.Clone(gwEnv), "GW_AWS_TARGET=", "GW_AWS_SOURCE_IP=")
		if got := runAWSFixture(t, gw, work, unselected, append([]string{"aws"}, args...), ""); got != want {
			t.Fatalf("combined credential: %+v, want %+v", got, want)
		}
		if requests := srv.take(); !reflect.DeepEqual(requests, wantRequests) {
			t.Fatalf("combined credential requests = %+v, want %+v", requests, wantRequests)
		}
		if lookups, vends := gateway.trace(); lookups != 0 || !slices.Equal(vends, []gwclient.AWSSelection{{}}) {
			t.Fatalf("combined credential: lookups=%d vends=%+v", lookups, vends)
		}
	})

	assertNoWorkspaceBinOrSymlinks(t, filepath.Join(work, ".gw"))
}

func TestAWSHelperSDKAndExport(t *testing.T) {
	root := t.TempDir()
	gw := buildAWSFixtureGW(t, root)
	gateway, origin, pin, token := newAWSTestGateway(t, root)
	work := filepath.Join(root, "work space")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	offline := awsFixtureEnv(root, "/usr/bin:/bin")
	env := append(slices.Clone(offline), "GW_ORIGIN="+origin, "GW_SERVER_CERT="+pin, "GW_CLIENT_TOKEN="+token)
	if got := runAWSFixture(t, gw, work, env, []string{"init", "--name", "aws-sdk"}, ""); got.code != 0 {
		t.Fatalf("enroll: %+v", got)
	}
	gateway.mu.Lock()
	gateway.grants = append(gateway.grants, gwclient.AWSSelection{Target: "qa", SourceIP: "1.1.1.1"})
	gateway.mu.Unlock()
	t.Run("concurrent IP bindings", func(t *testing.T) {
		for _, c := range []struct{ profile, target, ip string }{
			{"office", awsFixtureTarget, awsFixtureIP},
			{"second", "qa", "1.1.1.1"},
		} {
			t.Run(c.profile, func(t *testing.T) {
				t.Parallel()
				selected := append(slices.Clone(env), "AWS_PROFILE="+c.profile, "GW_AWS_TARGET="+c.target, "GW_AWS_SOURCE_IP="+c.ip)
				out := runAWSFixture(t, gw, work, selected, []string{"env", "aws"}, "")
				if out.code != 0 || strings.Contains(out.stdout, "export AWS_PROFILE=") {
					t.Fatalf("export: %+v", out)
				}
				start := "export AWS_CONFIG_FILE='"
				_, after, _ := strings.Cut(out.stdout, start)
				cfg, _, _ := strings.Cut(after, "' || return 1\n")
				raw, err := os.ReadFile(cfg)
				if err != nil || !strings.Contains(string(raw), "[default]") ||
					!strings.Contains(string(raw), "'"+c.target+"' '"+c.ip+"'") {
					t.Fatalf("config %q: %v, %s", cfg, err, raw)
				}
			})
		}
	})
	t.Run("lazy run and sourced export use the same helper", func(t *testing.T) {
		probe := filepath.Join(root, "aws")
		writeAWSFixture(t, probe, `#!/bin/sh
if [ "$1" = "--version" ]; then
	printf 'native version\n'
	exit 0
fi
exec /bin/sh -c "$(sed -n 's/^credential_process = //p' "$AWS_CONFIG_FILE")"
`)
		if err := os.Chmod(probe, 0o700); err != nil {
			t.Fatal(err)
		}
		gateway.reset()
		if got := runAWSFixture(t, gw, work, env, []string{"run", probe, "--version"}, ""); got != (awsCLIResult{stdout: "native version\n"}) {
			t.Fatalf("lazy AWS launch: %+v", got)
		}
		out := runAWSFixture(t, gw, work, env, []string{"env", "aws"}, "")
		if out.code != 0 || out.stderr != "" {
			t.Fatalf("targetless export: %+v", out)
		}
		export := filepath.Join(root, "aws-unselected-env")
		writeAWSFixture(t, export, out.stdout)
		if lookups, vends := gateway.trace(); lookups != 0 || len(vends) != 0 {
			t.Fatalf("setup reached credential selection: lookups=%d vends=%+v", lookups, vends)
		}
		run := func() awsCLIResult {
			return runAWSFixture(t, gw, work, env, []string{"run", probe, "service"}, "")
		}
		source := func(invocationEnv []string) awsCLIResult {
			return runAWSFixture(t, "/bin/sh", root, invocationEnv,
				[]string{"-c", `. "$1" && exec "$2" service`, "sh", export, probe}, "")
		}
		for _, got := range []awsCLIResult{run(), source(env)} {
			if got.code != 1 || got.stdout != "" || !strings.Contains(got.stderr, "GW_AWS_TARGET") ||
				!strings.Contains(got.stderr, awsFixtureTarget) || !strings.Contains(got.stderr, "qa (GW_AWS_SOURCE_IP=1.1.1.1)") ||
				strings.Contains(got.stderr, "private response marker") {
				t.Fatalf("credential helper conflict: %+v", got)
			}
		}
		selected := append(slices.Clone(env), "GW_AWS_TARGET="+awsFixtureTarget, "GW_AWS_SOURCE_IP="+awsFixtureIP)
		if got := source(selected); got.code != 0 || got.stderr != "" || !strings.Contains(got.stdout, awsFixtureKey) {
			t.Fatalf("sourced AWS selector: %+v", got)
		}
		byTarget := append(slices.Clone(env), "GW_AWS_TARGET="+awsFixtureTarget)
		if got := runAWSFixture(t, gw, work, byTarget, []string{"run", "/bin/sh", "-c", `exec "$1" service`, "sh", probe}, ""); got.code != 0 ||
			got.stderr != "" || !strings.Contains(got.stdout, awsFixtureKey) {
			t.Fatalf("gw run with target selector: %+v", got)
		}
		gateway.mu.Lock()
		gateway.union = true
		gateway.mu.Unlock()
		defer func() {
			gateway.mu.Lock()
			gateway.union = false
			gateway.mu.Unlock()
		}()
		for _, got := range []awsCLIResult{run(), source(env)} {
			if got.code != 0 || got.stderr != "" || !strings.Contains(got.stdout, awsFixtureKey) {
				t.Fatalf("combined credentials: %+v", got)
			}
		}
		selection := gwclient.AWSSelection{Target: awsFixtureTarget, SourceIP: awsFixtureIP}
		// The target selector is checked before exec, and the helper
		// resolves its source IP when the child asks for credentials.
		if lookups, vends := gateway.trace(); lookups != 2 || !slices.Equal(vends, []gwclient.AWSSelection{
			{}, {}, selection, selection, {}, {},
		}) {
			t.Fatalf("lazy credential helper: lookups=%d vends=%+v", lookups, vends)
		}
	})

	env = append(env, "GW_AWS_TARGET="+awsFixtureTarget, "GW_AWS_SOURCE_IP="+awsFixtureIP)
	out := runAWSFixture(t, gw, work, env, []string{"env", "aws"}, "")
	if out.code != 0 || out.stderr != "" || strings.Contains(out.stdout, "export AWS_DEFAULT_REGION=") ||
		strings.Contains(out.stdout, awsFixtureSecret) || strings.Contains(out.stdout, token) {
		t.Fatalf("export: %+v", out)
	}
	export := filepath.Join(root, "aws-env")
	writeAWSFixture(t, export, out.stdout)
	sourced := runAWSFixture(t, "/bin/sh", root, append(slices.Clone(env), "AWS_ACCESS_KEY_ID=hostile", "AWS_CA_BUNDLE=service-ca", "AWS_BEARER_TOKEN_BEDROCK=ambient-bedrock-key",
		"AWS_BEARER_TOKEN_FUTURE=ambient-bearer", "AWS_API_KEY_FUTURE=ambient-key", "AWS_PROFILE=ambient",
		"UNRELATED=keep\nAWS_API_KEY_FUTURE=fake-variable", "AWS_DEFAULT_REGION=us-east-2", "AWS_ENDPOINT_URL_STS=https://example.invalid"),
		[]string{"-c", ". \"$1\" && /usr/bin/env -0", "sh", export}, "")
	if sourced.code != 0 || strings.Contains(sourced.stdout, "AWS_ACCESS_KEY_ID=") ||
		strings.Contains(sourced.stdout, "GW_CLIENT_TOKEN=") || strings.Contains(sourced.stdout, "ambient-") ||
		strings.Contains(sourced.stdout, "AWS_PROFILE=") || !strings.Contains(sourced.stdout, "AWS_CA_BUNDLE=service-ca\x00") ||
		!strings.Contains(sourced.stdout, "AWS_DEFAULT_REGION=us-east-2\x00") || !strings.Contains(sourced.stdout, "AWS_ENDPOINT_URL_STS=https://example.invalid\x00") {
		t.Fatalf("source export: %+v", sourced)
	}
	readonly := runAWSFixture(t, "/bin/sh", root, env,
		[]string{"-c", "readonly AWS_ACCESS_KEY_ID=fixed; export AWS_ACCESS_KEY_ID; . \"$1\" && printf continued", "sh", export}, "")
	if readonly.code == 0 || readonly.stdout != "" {
		t.Fatalf("export did not refuse a readonly ambient AWS credential: %+v", readonly)
	}

	cfg, home := "", ""
	for kv := range strings.SplitSeq(sourced.stdout, "\x00") {
		k, v, ok := strings.Cut(kv, "=")
		switch k {
		case "HOME":
			home = v
			if ok {
				t.Setenv(k, v)
			}
		case "AWS_CONFIG_FILE":
			cfg = v
			fallthrough
		case "AWS_PROFILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_DEFAULT_REGION", "AWS_REGION",
			"AWS_EC2_METADATA_DISABLED", "BOTO_CONFIG", "GW_ORIGIN", "GW_SERVER_CERT":
			if ok {
				t.Setenv(k, v)
			}
		}
	}
	for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_DEFAULT_PROFILE",
		"AWS_CA_BUNDLE", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN"} {
		t.Setenv(k, "")
	}
	if cfg == "" || !strings.Contains(cfg, "work space") {
		t.Fatalf("missing config in workspace with spaces: %q", cfg)
	}
	wantHome := filepath.Join(filepath.Dir(filepath.Dir(cfg)), "aws-home")
	isolated, err := os.Stat(home)
	if err != nil || home != wantHome || !isolated.IsDir() || isolated.Mode().Perm() != 0o700 {
		t.Fatalf("isolated home: path=%q, want %q; info=%v; err=%v", home, wantHome, isolated, err)
	}
	st, err := os.Stat(cfg)
	if err != nil || st.Mode().Perm() != 0o400 {
		t.Fatalf("config permissions: %v %v", st, err)
	}
	reuse := runAWSFixture(t, gw, work, env, []string{"env", "aws"}, "")
	if reuse != out {
		t.Fatalf("identical export changed: %+v != %+v", reuse, out)
	}
	st2, err := os.Stat(cfg)
	if err != nil || !os.SameFile(st, st2) {
		t.Fatalf("identical export did not reuse inode: %v", err)
	}
	wsDir := filepath.Join(work, ".gw")
	assertNoWorkspaceBinOrSymlinks(t, wsDir)
	genID := filepath.Base(filepath.Dir(filepath.Dir(cfg)))
	cfgText, err := os.ReadFile(cfg)
	if err != nil || !strings.Contains(string(cfgText), gwclient.AWSCredentialProcessInternalFlag) ||
		strings.Contains(string(cfgText), "/usr/bin/env") {
		t.Fatalf("unexpected generated config %q: err=%v\n%s", cfg, err, cfgText)
	}

	// Verify helper binds strictly to its explicit workspace+generation and
	// ignores both inherited cwd (containing a different enrolled workspace)
	// and ambient GW_DIR.
	decoyWork := filepath.Join(root, "decoy-work")
	if err := os.Mkdir(decoyWork, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := runAWSFixture(t, gw, decoyWork, env, []string{"init", "--name", "decoy"}, ""); got.code != 0 {
		t.Fatalf("enroll decoy: %+v", got)
	}
	decoyEnv := append(slices.Clone(env), "GW_DIR="+filepath.Join(decoyWork, ".gw"))
	helperArgs := []string{gwclient.AWSCredentialProcessInternalFlag, wsDir, awsFixtureTarget, awsFixtureIP, genID}
	raw := runAWSFixture(t, gw, decoyWork, decoyEnv, helperArgs, "")
	var response map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw.stdout), &response); raw.code != 0 || raw.stderr != "" || err != nil || len(response) != 5 ||
		string(response["Version"]) != "1" || string(response["AccessKeyId"]) != `"`+awsFixtureKey+`"` ||
		string(response["SecretAccessKey"]) != `"`+awsFixtureSecret+`"` ||
		string(response["SessionToken"]) != `"`+awsFixtureToken+`"` || !json.Valid(response["Expiration"]) {
		t.Fatalf("helper protocol: code=%d stderr=%q parse=%v", raw.code, raw.stderr, err)
	}
	for _, args := range [][]string{
		{gwclient.AWSCredentialProcessInternalFlag, wsDir, awsFixtureTarget, "1.1.1.1", genID},
		{gwclient.AWSCredentialProcessInternalFlag, wsDir, awsFixtureTarget, awsFixtureIP, genID, "extra"},
		{gwclient.AWSCredentialProcessInternalFlag, wsDir},
		{gwclient.AWSCredentialProcessInternalFlag, "relative/.gw", genID},
		{gwclient.AWSCredentialProcessInternalFlag, wsDir, "not-a-generation"},
	} {
		got := runAWSFixture(t, gw, decoyWork, decoyEnv, args, "")
		if got.code != 1 || got.stdout != "" || got.stderr == "" || strings.Contains(got.stderr, "private response marker") {
			t.Fatalf("helper failure (%v): %+v", args, got)
		}
	}
	verifyAWSTTYRefusal(t, gw, work, env, []string{"env", "aws"})
	verifyAWSTTYRefusal(t, gw, work, env, helperArgs)

	for _, c := range []struct {
		program, prefix string
		args            []string
	}{
		{gw, "gw env aws", []string{"env", "aws"}},
		{gw, "gw AWS credentials", helperArgs},
	} {
		status, stderr := runAWSClosedStdout(t, c.program, work, env, c.args)
		if !status.Exited() || status.ExitStatus() != exitError || !strings.Contains(stderr, c.prefix+": write output:") {
			t.Fatalf("%s closed stdout: status=%v, stderr=%q", c.prefix, status, stderr)
		}
	}

	gateway.reset()
	gateway.mu.Lock()
	gateway.short = true
	gateway.mu.Unlock()
	config, err := awsconfig.LoadDefaultConfig(t.Context())
	if err != nil {
		t.Fatalf("Go SDK loads generated config: %v", err)
	}
	first, err := config.Credentials.Retrieve(t.Context())
	if err != nil || first.AccessKeyID != awsFixtureKey || !first.CanExpire || first.Expires.IsZero() {
		t.Fatalf("Go SDK first retrieve: key=%q exp=%v err=%v", first.AccessKeyID, first.Expires, err)
	}
	timer := time.NewTimer(time.Until(first.Expires) + 10*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	second, err := config.Credentials.Retrieve(t.Context())
	if err != nil || second.AccessKeyID != awsFixtureKey+"REFRESH" || !second.Expires.After(first.Expires) {
		t.Fatalf("Go SDK refresh: key=%q exp=%v err=%v", second.AccessKeyID, second.Expires, err)
	}
	_, vends := gateway.trace()
	if len(vends) != 2 || vends[0] != vends[1] || vends[0].Target != awsFixtureTarget || vends[0].SourceIP != awsFixtureIP {
		t.Fatalf("refresh changed selector: %+v", vends)
	}

	t.Run("boto3 refresh", func(t *testing.T) {
		python := os.Getenv("GW_AWS_PYTHON_ORACLE")
		if python == "" {
			if os.Getenv("GW_REQUIRE_AWS_ORACLE") != "" {
				t.Fatal("GW_AWS_PYTHON_ORACLE is required")
			}
			t.Skip("set GW_AWS_PYTHON_ORACLE to the Python SDK oracle")
		}
		if !filepath.IsAbs(python) {
			t.Fatal("GW_AWS_PYTHON_ORACLE must be absolute")
		}
		gateway.reset()
		botoEnv := slices.DeleteFunc(strings.Split(sourced.stdout, "\x00"), func(kv string) bool { return kv == "" })
		result := runAWSFixture(t, python, root, botoEnv, []string{"-c", `
from datetime import datetime
import time
import boto3
import botocore

assert boto3.__version__ == "1.38.46"
assert botocore.__version__ == "1.38.46"
creds = boto3.Session().get_credentials()
assert creds.method == "custom-process"
# Read the initial value directly: normal access refreshes immediately
# within botocore's mandatory refresh window, even before actual expiry.
first = creds._frozen_credentials
expiry = creds._expiry_time
time.sleep(max(0, (expiry - datetime.now(expiry.tzinfo)).total_seconds()) + 0.02)
second = creds.get_frozen_credentials()
assert first.access_key.endswith("FIXTURE")
assert second.access_key == first.access_key + "REFRESH"
`}, "")
		if result != (awsCLIResult{}) {
			t.Fatalf("boto3 credentials: %+v", result)
		}
		if _, got := gateway.trace(); !reflect.DeepEqual(got, vends) {
			t.Fatalf("boto3 changed selector: %+v", got)
		}
	})

	current := filepath.Join(work, ".gw", "current")
	writeAWSFixture(t, current, strings.Repeat("a", 32)+"\n")
	if got := runAWSFixture(t, gw, root, env, helperArgs, ""); got.code != 1 ||
		got.stdout != "" || !strings.Contains(got.stderr, "rewire") {
		t.Fatalf("retired generation: %+v", got)
	}
	if _, got := gateway.trace(); !reflect.DeepEqual(got, vends) {
		t.Fatal("retired helper reached AWS credential vending")
	}

	t.Run("conservative path alphabet and dollar expansion refusal", func(t *testing.T) {
		specialRoot := filepath.Join(root, "dir with spaces_1.2-3+4@host,a:b")
		if err := os.MkdirAll(specialRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		gwBytes, err := os.ReadFile(gw)
		if err != nil {
			t.Fatal(err)
		}
		specialGW := filepath.Join(specialRoot, "gw")
		if err := os.WriteFile(specialGW, gwBytes, 0o755); err != nil {
			t.Fatal(err)
		}
		specialWork := filepath.Join(specialRoot, "work space + @ , : _ - 1.0")
		if err := os.Mkdir(specialWork, 0o700); err != nil {
			t.Fatal(err)
		}
		gateway.mu.Lock()
		gateway.short = false
		gateway.mu.Unlock()
		if got := runAWSFixture(t, specialGW, specialWork, env, []string{"init", "--name", "aws-quote"}, ""); got.code != 0 {
			t.Fatalf("enroll special workspace: %+v", got)
		}
		expOut := runAWSFixture(t, specialGW, specialWork, env, []string{"env", "aws"}, "")
		if expOut.code != 0 {
			t.Fatalf("export special workspace: %+v", expOut)
		}
		assertNoWorkspaceBinOrSymlinks(t, filepath.Join(specialWork, ".gw"))

		specialScript := filepath.Join(root, "special-aws-env")
		writeAWSFixture(t, specialScript, expOut.stdout)
		specialSourced := runAWSFixture(t, "/bin/sh", root, env,
			[]string{"-c", `. "$1" && /usr/bin/env -0`, "sh", specialScript}, "")
		if specialSourced.code != 0 {
			t.Fatalf("source special export: %+v", specialSourced)
		}
		for kv := range strings.SplitSeq(specialSourced.stdout, "\x00") {
			if k, v, ok := strings.Cut(kv, "="); ok {
				switch k {
				case "HOME", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_EC2_METADATA_DISABLED", "BOTO_CONFIG", "GW_ORIGIN", "GW_SERVER_CERT":
					t.Setenv(k, v)
				}
			}
		}
		specialCfg, err := awsconfig.LoadDefaultConfig(t.Context())
		if err != nil {
			t.Fatalf("Go SDK LoadDefaultConfig on conservative path: %v", err)
		}
		gotCreds, err := specialCfg.Credentials.Retrieve(t.Context())
		if err != nil || gotCreds.AccessKeyID != awsFixtureKey {
			t.Fatalf("Go SDK Retrieve on conservative path: creds=%+v err=%v", gotCreds, err)
		}
		specialEnv := slices.DeleteFunc(strings.Split(specialSourced.stdout, "\x00"), func(kv string) bool { return kv == "" })
		if oracle := os.Getenv("GW_AWS_ORACLE"); oracle != "" {
			res := runAWSFixture(t, oracle, root, specialEnv, []string{"configure", "export-credentials"}, "")
			var exported gwclient.AWSCredentialProcess
			if res.code != 0 || json.Unmarshal([]byte(res.stdout), &exported) != nil || exported.AccessKeyID != awsFixtureKey {
				t.Fatalf("AWS CLI export-credentials on conservative path: %+v", res)
			}
		}
		if python := os.Getenv("GW_AWS_PYTHON_ORACLE"); python != "" {
			res := runAWSFixture(t, python, root, specialEnv, []string{"-c", `
import boto3
c = boto3.Session().get_credentials().get_frozen_credentials()
assert c.access_key == "` + awsFixtureKey + `"
`}, "")
			if res != (awsCLIResult{}) {
				t.Fatalf("boto3 on conservative path: %+v", res)
			}
		}

		// Workspace under a literal "$HOME" or "~" directory is refused before
		// publishing any AWS config (preventing botocore/CLI expandvars/expanduser
		// from opening a different path).
		for _, tc := range []struct {
			dirName string
			badChar string
		}{
			{"$HOME", `'$'`},
			{"~tilde", `'~'`},
		} {
			badWork := filepath.Join(root, tc.dirName, "project")
			if err := os.MkdirAll(badWork, 0o700); err != nil {
				t.Fatal(err)
			}
			if got := runAWSFixture(t, gw, badWork, env, []string{"init", "--name", "bad-path"}, ""); got.code != 0 {
				t.Fatalf("enroll %s workspace: %+v", tc.dirName, got)
			}
			badWS := filepath.Join(badWork, ".gw")
			badEnv := append(slices.Clone(env), "PATH="+root+":/usr/bin:/bin")
			for _, cmdArgs := range [][]string{
				{"env", "aws"},
				{"aws", "--version"},
				{"run", "/bin/true"},
			} {
				got := runAWSFixture(t, gw, badWork, badEnv, cmdArgs, "")
				trimmed := strings.TrimSuffix(got.stderr, "\n")
				if got.code != 1 || got.stdout != "" || strings.Contains(trimmed, "\n") ||
					!strings.Contains(trimmed, tc.badChar) || !strings.Contains(trimmed, badWS) {
					t.Fatalf("%s (%v): expected single-line refusal naming %s and %s, got %+v",
						tc.dirName, cmdArgs, tc.badChar, badWS, got)
				}
			}
			assertNoWorkspaceBinOrSymlinks(t, badWS)
		}

		// Installed gw binary under a literal "$HOME" directory is also refused.
		badBinDir := filepath.Join(root, "$HOME", "bin")
		if err := os.MkdirAll(badBinDir, 0o700); err != nil {
			t.Fatal(err)
		}
		badGW := filepath.Join(badBinDir, "gw")
		if err := os.WriteFile(badGW, gwBytes, 0o755); err != nil {
			t.Fatal(err)
		}
		got := runAWSFixture(t, badGW, specialWork, env, []string{"env", "aws"}, "")
		trimmed := strings.TrimSuffix(got.stderr, "\n")
		if got.code != 1 || got.stdout != "" || strings.Contains(trimmed, "\n") ||
			!strings.Contains(trimmed, `'$'`) || !strings.Contains(trimmed, badGW) {
			t.Fatalf("bad gw path: expected single-line refusal naming '$' and %s, got %+v", badGW, got)
		}
	})
}

func assertNoWorkspaceBinOrSymlinks(t *testing.T, wsDir string) {
	t.Helper()
	err := filepath.WalkDir(wsDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("unexpected symlink in workspace state: %s", path)
		}
		if filepath.Base(path) == "bin" {
			t.Fatalf("unexpected bin entry in workspace state: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk workspace state %s: %v", wsDir, err)
	}
}

func verifyAWSTTYRefusal(t *testing.T, prog, dir string, env, args []string) {
	t.Helper()
	master, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(master)
	if err := unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(master, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	cmd := exec.CommandContext(t.Context(), prog, args...)
	var stderr bytes.Buffer
	cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, dir, slave, &stderr
	err = cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || stderr.Len() == 0 {
		t.Fatalf("TTY refused: err=%v stderr=%q", err, &stderr)
	}
	buf := make([]byte, 256)
	if count, err := unix.Read(master, buf); count > 0 || !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("TTY stdout was not empty: bytes=%d error=%v", count, err)
	}
}
