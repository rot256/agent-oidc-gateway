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
	"io/fs"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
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
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/oracletools"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/wsguard"
	"golang.org/x/sys/unix"
)

const (
	awsFixtureTarget = "qa@arn:aws:s3:::fixture/object=one"
	awsFixtureIP     = "8.8.8.8"
	awsFixtureKey    = "ASIAGATEWAYFIXTURE"
	awsFixtureSecret = "gateway-secret-fixture"
	awsFixtureToken  = "gateway-session-fixture"
)

func testExePath(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	return exe
}

func testTrueBin(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("true")
	if err != nil {
		t.Fatalf("look up true binary: %v", err)
	}
	return p
}

func parseSignalName(name string) (syscall.Signal, bool) {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "HUP", "SIGHUP":
		return syscall.SIGHUP, true
	case "INT", "SIGINT":
		return syscall.SIGINT, true
	case "QUIT", "SIGQUIT":
		return syscall.SIGQUIT, true
	case "TERM", "SIGTERM":
		return syscall.SIGTERM, true
	case "PIPE", "SIGPIPE":
		return syscall.SIGPIPE, true
	case "USR1", "SIGUSR1":
		return syscall.SIGUSR1, true
	case "USR2", "SIGUSR2":
		return syscall.SIGUSR2, true
	case "TSTP", "SIGTSTP":
		return syscall.SIGTSTP, true
	case "CONT", "SIGCONT":
		return syscall.SIGCONT, true
	default:
		return 0, false
	}
}

func runSignalExecHelper(args []string) {
	var ignoreSigs, defaultSigs []os.Signal
	idx := 0
	for idx < len(args) {
		arg := args[idx]
		if arg == "--" {
			idx++
			break
		}
		if raw, ok := strings.CutPrefix(arg, "--ignore="); ok {
			for name := range strings.SplitSeq(raw, ",") {
				sig, ok := parseSignalName(name)
				if !ok {
					fmt.Fprintf(os.Stderr, "signal-exec: unknown signal %q\n", name)
					os.Exit(125)
				}
				ignoreSigs = append(ignoreSigs, sig)
			}
			idx++
			continue
		}
		if raw, ok := strings.CutPrefix(arg, "--default="); ok {
			for name := range strings.SplitSeq(raw, ",") {
				sig, ok := parseSignalName(name)
				if !ok {
					fmt.Fprintf(os.Stderr, "signal-exec: unknown signal %q\n", name)
					os.Exit(125)
				}
				defaultSigs = append(defaultSigs, sig)
			}
			idx++
			continue
		}
		break
	}
	if idx >= len(args) {
		fmt.Fprintln(os.Stderr, "signal-exec: missing command")
		os.Exit(125)
	}
	cmdArgs := args[idx:]
	if len(defaultSigs) > 0 {
		// Install caught Go signal handlers so execve(2) resets every listed
		// signal to SIG_DFL even when inherited as SIG_IGN.
		ch := make(chan os.Signal, len(defaultSigs))
		signal.Notify(ch, defaultSigs...)
	}
	if len(ignoreSigs) > 0 {
		// Set SIG_IGN at the kernel level, which execve(2) preserves.
		signal.Ignore(ignoreSigs...)
	}
	target := cmdArgs[0]
	if !strings.ContainsRune(target, '/') {
		resolved, err := exec.LookPath(target)
		if err != nil {
			fmt.Fprintf(os.Stderr, "signal-exec: %v\n", err)
			os.Exit(127)
		}
		target = resolved
	}
	if err := syscall.Exec(target, cmdArgs, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "signal-exec: exec %s: %v\n", target, err)
		os.Exit(126)
	}
}

func TestMain(m *testing.M) {
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "--gw-test-dump-env":
			for _, kv := range os.Environ() {
				fmt.Fprintf(os.Stdout, "%s\x00", kv)
			}
			os.Exit(0)
		case "--gw-test-stat-mode":
			target := os.Getenv("AWS_CONFIG_FILE")
			if len(os.Args) >= 3 && os.Args[2] != "" {
				target = os.Args[2]
			}
			info, err := os.Stat(target)
			if err != nil {
				fmt.Fprintf(os.Stderr, "stat %s: %v\n", target, err)
				os.Exit(1)
			}
			data, err := os.ReadFile(target)
			if err != nil {
				fmt.Fprintf(os.Stderr, "read %s: %v\n", target, err)
				os.Exit(1)
			}
			fmt.Fprintf(os.Stdout, "%s\n%o\n", target, info.Mode().Perm())
			_, _ = os.Stdout.Write(data)
			os.Exit(0)
		case "--gw-test-signal-exec":
			runSignalExecHelper(os.Args[2:])
		}
	}
	if os.Getenv("GW_TEST_RUN_EXEC") == "1" {
		recordRunChild()
	}
	if raw := os.Getenv("GW_TEST_EXEC_KILL_SIGNAL"); raw != "" {
		sigNum, err := strconv.Atoi(raw)
		if err != nil || sigNum <= 0 {
			os.Exit(91)
		}
		execKillSignal(syscall.Signal(sigNum))
	}
	if os.Getenv("GW_TEST_SSH_EXEC") == "1" {
		fmt.Fprintf(os.Stdout, "%d\x00", os.Getpid())
		for _, arg := range os.Args {
			fmt.Fprintf(os.Stdout, "%s\x00", arg)
		}
		if os.Getenv("BX_CLIENT_TOKEN") != "" || os.Getenv("BX_CLIENT_TOKEN_FILE") != "" || os.Getenv("GATEWAY_MCP_TOKEN") != "" {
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
		if os.Getenv("BX_CLIENT_TOKEN") != "" || os.Getenv("BX_CLIENT_TOKEN_FILE") != "" || os.Getenv("GATEWAY_MCP_TOKEN") != "" {
			os.Exit(89)
		}
		if awsRecorder && (os.Getenv("AWS_BEARER_TOKEN_BEDROCK") != "" || os.Getenv("AWS_API_KEY_FUTURE") != "" ||
			os.Getenv("AWS_PROFILE") != "" || os.Getenv("AWS_DEFAULT_PROFILE") != "" ||
			os.Getenv("AWS_SSO_CACHE_DIR") != "" || os.Getenv("AWS_LOGIN_CACHE_DIRECTORY") != "") {
			os.Exit(89)
		}
		if hcloudRecorder && (os.Getenv("HOME") != gwclient.IsolatedOfflineHome() || os.Getenv("XDG_CONFIG_HOME") != gwclient.IsolatedOfflineHome() ||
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
	code := wsguard.Run(m)
	if cachedFixtureGW.dir != "" {
		_ = os.RemoveAll(cachedFixtureGW.dir)
	}
	if cachedOutdatedFixtureGW.dir != "" {
		_ = os.RemoveAll(cachedOutdatedFixtureGW.dir)
	}
	os.Exit(code)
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
		"BX_CLIENT_TOKEN=not-for-child", "BX_CLIENT_TOKEN_FILE=not-for-child", "GATEWAY_MCP_TOKEN=not-for-child",
		"BX_DIR=/no-such-workspace", "AWS_BEARER_TOKEN_BEDROCK=not-for-child", "AWS_API_KEY_FUTURE=not-for-child",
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
	mu         sync.Mutex
	grants     []gwclient.AWSSelection
	vended     []gwclient.AWSSelection
	lookups    int
	capsStatus int
	vendStatus int
	deny       bool
	short      bool
	union      bool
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
			if f.capsStatus != 0 {
				w.WriteHeader(f.capsStatus)
				return
			}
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
			if f.vendStatus != 0 {
				w.WriteHeader(f.vendStatus)
				return
			}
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
			body, _ := (aws.Credentials{
				AccessKeyID: key, SecretAccessKey: secret.New(awsFixtureSecret), Token: secret.New(awsFixtureToken), Expiration: exp,
			}).MarshalWireJSON()
			_, _ = w.Write(body)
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

type fixtureGWBinary struct {
	once sync.Once
	dir  string
	path string
	err  error
}

var cachedFixtureGW, cachedOutdatedFixtureGW fixtureGWBinary

func buildAWSFixtureGW(t *testing.T, root string) string {
	t.Helper()
	return cachedFixtureGW.linkTo(t, filepath.Join(root, "bx"))
}

func buildOutdatedFixtureGW(t *testing.T, path string) string {
	t.Helper()
	return cachedOutdatedFixtureGW.linkTo(t, path, "-ldflags",
		"-X github.com/rot256/agent-oidc-gateway/internal/buildinfo.releaseVersion=v0.1.0")
}

func (bin *fixtureGWBinary) linkTo(t *testing.T, dst string, buildFlags ...string) string {
	t.Helper()
	bin.once.Do(func() {
		dir, err := os.MkdirTemp("", "gw-fixture-bin-")
		if err != nil {
			bin.err = err
			return
		}
		bin.dir = dir
		path := filepath.Join(dir, "bx")
		args := append([]string{"build", "-o", path}, buildFlags...)
		cmd := exec.Command("go", append(args, ".")...)
		if out, err := cmd.CombinedOutput(); err != nil {
			bin.err = fmt.Errorf("build gw: %w\n%s", err, out)
			return
		}
		bin.path = path
	})
	if bin.err != nil {
		t.Fatal(bin.err)
	}
	// Give each fixture its own executable path without opening an executable
	// for writing while another test may be forking a subprocess.
	if err := os.Link(bin.path, dst); err != nil {
		t.Fatalf("link cached gw binary: %v", err)
	}
	return dst
}

// withGWDir returns env with BX_DIR naming dir/.bx. bx init otherwise
// reuses any .bx above the test's directory, a workspace of the caller's.
func withGWDir(env []string, dir string) []string {
	return append(slices.Clone(env), gwclient.EnvDir+"="+filepath.Join(dir, ".bx"))
}

// stateDirGetenv returns getenv with BX_DIR naming dir/.bx, for an
// in-process bx init: it otherwise reuses any .bx above the test's
// directory, a workspace of the caller's.
func stateDirGetenv(dir string, getenv gwclient.GetenvFunc) gwclient.GetenvFunc {
	state := filepath.Join(dir, ".bx")
	return func(k string) string {
		if k == gwclient.EnvDir {
			return state
		}
		return getenv(k)
	}
}

func appendTestExecEnv(env []string) []string {
	if coverDir := os.Getenv("GOCOVERDIR"); coverDir != "" {
		env = append(env, "GOCOVERDIR="+coverDir)
	}
	return env
}

func awsFixtureEnv(home, path string) []string {
	return appendTestExecEnv([]string{
		"PATH=" + path, "HOME=" + home, "XDG_CONFIG_HOME=" + home, "LC_ALL=C", "TZ=UTC",
		"COLUMNS=80", "TERM=dumb", "PAGER=cat", "AWS_PAGER=", "AWS_CLI_AUTO_PROMPT=off",
		"AWS_EC2_METADATA_DISABLED=true", "AWS_MAX_ATTEMPTS=1",
	})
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
	case r.Method == "GET" && r.URL.Path == "/clusters/demo":
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"cluster":{"name":"demo","arn":"arn:aws:eks:us-east-1:123456789012:cluster/demo","endpoint":"https://demo.eks.example.invalid","certificateAuthority":{"data":"QUFBQQ=="},"status":"ACTIVE"}}`)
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
	for _, verb := range []string{"aws"} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), []string{"help", verb}, t.TempDir(), env, &stdout, &stderr, time.Now); code != exitOK ||
			!strings.Contains(stdout.String(), "Usage: bx "+verb) || stderr.Len() != 0 {
			t.Fatalf("help %s: exit=%d, stdout=%q, stderr=%q", verb, code, &stdout, &stderr)
		}
	}
	for _, removed := range [][]string{{"aws-ip"}, {"help", "aws-ip"}, {"env"}, {"env", "aws"}, {"help", "env"}} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), removed, t.TempDir(), env, &stdout, &stderr, time.Now); code != exitUsage || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("removed command %v: exit=%d, stdout=%q, stderr=%q", removed, code, &stdout, &stderr)
		}
	}
	var stdout bytes.Buffer
	if code := run(t.Context(), []string{"--help"}, t.TempDir(), env, &stdout, io.Discard, time.Now); code != exitOK {
		t.Fatalf("--help: exit=%d", code)
	}
	for _, entry := range []string{"add ", "wait ", "clear ", "status ", "rm ", "caps ", "docs ", "run ", "aws ", "BX_AWS_TARGET "} {
		if !strings.Contains(stdout.String(), "  "+entry) {
			t.Errorf("--help is missing %q", entry)
		}
	}
	for _, forbidden := range []string{"aws-ip", "  env "} {
		if strings.Contains(stdout.String(), forbidden) {
			t.Errorf("--help still mentions removed command %q:\n%s", forbidden, stdout.String())
		}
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
	if code, _, errOut := cg.execCLI(t, t.Context(), workDir, true, "", "init"); code != exitOK || errOut != "" {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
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
	if code := run(t.Context(), []string{"add", "aws:assume=deploy-role", "--source-ip", "auto"}, workDir, makeReqEnv(proxy.URL, ""), &stdout, &stderr, cg.Now); code != exitError || connects.Load() != 0 {
		t.Fatalf("without BX_PROXY_CA_FILE: exit=%d connects=%d stderr=%q", code, connects.Load(), &stderr)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run(t.Context(), []string{"add", "aws:assume=deploy-role", "--source-ip", "auto"}, workDir, makeReqEnv(proxy.URL, caFile), &stdout, &stderr, cg.Now); code != exitError ||
		connects.Load() != 1 || !strings.Contains(stderr.String(), "the HTTPS proxy refused the connection to checkip.amazonaws.com (HTTP 502)") || !strings.Contains(stderr.String(), "--source-ip <ip>") {
		t.Fatalf("with BX_PROXY_CA_FILE: exit=%d connects=%d stderr=%q", code, connects.Load(), &stderr)
	}

	// Default (no --source-ip flag) also honors HTTPS_PROXY and BX_PROXY_CA_FILE for bound templates.
	stdout.Reset()
	stderr.Reset()
	if code := run(t.Context(), []string{"add", "aws:assume=deploy-role"}, workDir, makeReqEnv(proxy.URL, caFile), &stdout, &stderr, cg.Now); code != exitError ||
		connects.Load() != 2 || !strings.Contains(stderr.String(), "the HTTPS proxy refused the connection to checkip.amazonaws.com (HTTP 502)") || !strings.Contains(stderr.String(), "--source-ip <ip>") {
		t.Fatalf("default auto with BX_PROXY_CA_FILE: exit=%d connects=%d stderr=%q", code, connects.Load(), &stderr)
	}

	// Unsupported proxy forms fail lazily when checkip dials through the proxy,
	// naming supported http:// and https:// forms.
	for _, badProxy := range []string{"proxy.example:3128", "socks5://127.0.0.1:1080"} {
		stdout.Reset()
		stderr.Reset()
		if code := run(t.Context(), []string{"add", "aws:assume=deploy-role", "--source-ip", "auto"}, workDir, makeReqEnv(badProxy, ""), &stdout, &stderr, cg.Now); code != exitError ||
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
	_, versionRe := oracletools.MustTool(t, "aws")
	ver := runAWSFixture(t, oracle, root, env, []string{"--version"}, "")
	if verLine, _, _ := strings.Cut(ver.stdout+ver.stderr, "\n"); ver.code != 0 || !versionRe.MatchString(verLine) {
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
	gwEnv := append(slices.Clone(env), "BX_ORIGIN="+origin, "BX_SERVER_CERT="+pin, "BX_CLIENT_TOKEN="+token)
	if got := runAWSFixture(t, gw, work, withGWDir(gwEnv, work), []string{"init"}, ""); got.code != 0 {
		t.Fatalf("enroll: %+v", got)
	}
	gwEnv = append(gwEnv, "BX_AWS_TARGET="+awsFixtureTarget, "BX_AWS_SOURCE_IP="+awsFixtureIP)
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
		{name: "s3 help flag", args: []string{"s3", "ls", "--help"}, wantCode: -1},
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
				wrapped = append(wrapped, "BX_DIR="+filepath.Join(root, "no-workspace"), "BX_ORIGIN=", "BX_SERVER_CERT=")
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
				t.Fatalf("native path reached Baxter: lookups=%d vends=%+v", lookups, vends)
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
					t.Fatalf("unsigned request contacted Baxter: lookups=%d vends=%+v", lookups, vends)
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

		for _, c := range []struct {
			name, program string
			env, args     []string
		}{
			{name: "enrolled", program: gw, env: safeEnv, args: []string{"aws", "sso", "logout"}},
			// A missing workspace alone would trigger automatic enrollment.
			{name: "unenrolled", program: gw, env: append(slices.Clone(safeEnv),
				"BX_DIR="+filepath.Join(root, "no-workspace"), "BX_ORIGIN=", "BX_SERVER_CERT=", "BX_CLIENT_TOKEN="),
				args: []string{"aws", "sso", "logout"}},
			{name: "bx run", program: gw, env: safeEnv, args: []string{"run", oracle, "sso", "logout"}},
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

	t.Run("credential management and codecommit use only Baxter", func(t *testing.T) {
		writeAWSFixture(t, configFile, "[default]\nregion=us-east-1\ncredential_process="+competitor+"\n[profile office]\nregion=us-east-1\ncredential_process="+competitor+"\n")
		writeAWSFixture(t, credentialsFile, homeCreds("AMBIENT_FIXTURE_ACCESS_KEY"))
		hostile := append(slices.Clone(gwEnv), "AWS_PROFILE=office", "AWS_BEARER_TOKEN_BEDROCK=ambient-bedrock-key")
		gateway.reset()
		got := runAWSFixture(t, gw, work, hostile, []string{"aws", "configure", "export-credentials"}, "")
		var creds gwclient.AWSCredentialProcess
		if got.code != 0 || json.Unmarshal([]byte(got.stdout), &creds) != nil || creds.AccessKeyID != awsFixtureKey || creds.SessionToken.Reveal() != awsFixtureToken {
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

	t.Run("configure changes are overwritten on next run", func(t *testing.T) {
		writeAWSFixture(t, configFile, baseConfig)
		out := runAWSFixture(t, gw, work, gwEnv, []string{"run", "/bin/sh", "-c", `printf '%s' "$AWS_CONFIG_FILE"`}, "")
		if out.code != 0 || out.stderr != "" || out.stdout == "" {
			t.Fatalf("run probe: %+v", out)
		}
		cfg := out.stdout
		want, err := os.ReadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{
			{"aws", "configure", "set", "region", "us-west-1"},
			{"run", "aws", "configure", "set", "region", "us-west-1"},
		} {
			_ = runAWSFixture(t, gw, work, gwEnv, args, "")
			// The next invocation regenerates the fixed config file cleanly.
			regen := runAWSFixture(t, gw, work, gwEnv, []string{"run", testTrueBin(t)}, "")
			if regen.code != 0 {
				t.Fatalf("regen after %v failed: %+v", args, regen)
			}
			if got, err := os.ReadFile(cfg); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("regenerated config after %v did not reset: err=%v got=%q", args, err, got)
			}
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
		unselected := append(slices.Clone(gwEnv), "BX_AWS_TARGET=", "BX_AWS_SOURCE_IP=")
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

	t.Run("eks kubeconfig with explicit KUBECONFIG keeps credentials off disk", func(t *testing.T) {
		gateway.reset()
		kubePath := filepath.Join(work, "kubeconfig")
		unselected := append(slices.Clone(gwEnv), "BX_AWS_TARGET=", "BX_AWS_SOURCE_IP=",
			"KUBECONFIG="+kubePath,
			"AWS_CONFIG_FILE="+filepath.Join(root, "ambient-sentinel"))
		eks := runAWSFixture(t, gw, work, unselected, []string{"aws", "eks", "update-kubeconfig", "--name", "demo", "--region", "us-east-1"}, "")
		if eks.code != 0 || eks.stderr != "" {
			t.Fatalf("targetless eks update-kubeconfig: %+v", eks)
		}
		kubeBytes, err := os.ReadFile(kubePath)
		if err != nil {
			t.Fatal(err)
		}
		kubeText := string(kubeBytes)
		if !strings.Contains(kubeText, "eks") || !strings.Contains(kubeText, "get-token") {
			t.Fatalf("kubeconfig missing exec plugin:\n%s", kubeText)
		}
		if _, err := os.Stat(filepath.Join(root, ".kube", "config")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("eks update-kubeconfig wrote to caller home: %v", err)
		}
		assertNoSecretsUnderDirs(t, []string{root, filepath.Join(work, ".bx")},
			awsFixtureKey, awsFixtureSecret, awsFixtureToken)
	})

	assertNoWorkspaceBinOrSymlinks(t, filepath.Join(work, ".bx"))
}

func assertNoSecretsUnderDirs(t *testing.T, dirs []string, secrets ...string) {
	t.Helper()
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !entry.Type().IsRegular() {
				return nil
			}
			if filepath.Base(path) == "gw" || filepath.Base(path) == "credentials" {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, secret := range secrets {
				if secret != "" && bytes.Contains(raw, []byte(secret)) {
					return fmt.Errorf("secret persisted in %s", path)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestAWSHelperSDKAndRun(t *testing.T) {
	root := t.TempDir()
	gw := buildAWSFixtureGW(t, root)
	gateway, origin, pin, token := newAWSTestGateway(t, root)
	work := filepath.Join(root, "work space")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	offline := awsFixtureEnv(root, "/usr/bin:/bin")
	env := append(slices.Clone(offline), "BX_ORIGIN="+origin, "BX_SERVER_CERT="+pin, "BX_CLIENT_TOKEN="+token)
	if got := runAWSFixture(t, gw, work, withGWDir(env, work), []string{"init"}, ""); got.code != 0 {
		t.Fatalf("enroll: %+v", got)
	}
	gateway.mu.Lock()
	gateway.grants = append(gateway.grants, gwclient.AWSSelection{Target: "qa", SourceIP: "1.1.1.1"})
	gateway.mu.Unlock()
	const probeScript = `#!/bin/sh
if [ "$1" = "--version" ]; then
	printf 'native version\n'
	exit 0
fi
if [ "$AWS_CONFIG_FILE" = "/ambient/sentinel" ] || [ -n "${AWS_ACCESS_KEY_ID-}" ] || [ -n "${AWS_PROFILE-}" ]; then
	printf 'leaked ambient AWS settings\n' >&2
	exit 91
fi
exec /bin/sh -c "$(sed -n 's/^credential_process = //p' "$AWS_CONFIG_FILE")"
`
	awsProbe := filepath.Join(root, "aws")
	sdkProbe := filepath.Join(root, "sdk-probe")
	for _, p := range []string{awsProbe, sdkProbe} {
		writeAWSFixture(t, p, probeScript)
		if err := os.Chmod(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("concurrent IP bindings", func(t *testing.T) {
		for _, c := range []struct{ profile, target, ip string }{
			{"office", awsFixtureTarget, awsFixtureIP},
			{"second", "qa", "1.1.1.1"},
		} {
			t.Run(c.profile, func(t *testing.T) {
				t.Parallel()
				selected := append(slices.Clone(env), "AWS_PROFILE="+c.profile, "BX_AWS_TARGET="+c.target, "BX_AWS_SOURCE_IP="+c.ip)
				out := runAWSFixture(t, gw, work, selected, []string{"run", "/bin/sh", "-c",
					`test "${AWS_PROFILE-unset}" = unset && exec "$1" service`, "sh", sdkProbe}, "")
				if out.code != 0 || out.stderr != "" || !strings.Contains(out.stdout, awsFixtureKey) {
					t.Fatalf("concurrent run (%s): %+v", c.profile, out)
				}
			})
		}
	})
	t.Run("lazy run and non-aws union use Baxter helper", func(t *testing.T) {
		gateway.reset()
		if got := runAWSFixture(t, gw, work, env, []string{"run", awsProbe, "--version"}, ""); got != (awsCLIResult{stdout: "native version\n"}) {
			t.Fatalf("lazy AWS launch: %+v", got)
		}
		if lookups, vends := gateway.trace(); lookups != 0 || len(vends) != 0 {
			t.Fatalf("setup reached credential selection: lookups=%d vends=%+v", lookups, vends)
		}
		ambientEnv := append(slices.Clone(env), "AWS_CONFIG_FILE=/ambient/sentinel", "AWS_ACCESS_KEY_ID=hostile", "AWS_PROFILE=ambient")
		runNonAWS := func(invocationEnv []string) awsCLIResult {
			return runAWSFixture(t, gw, work, invocationEnv, []string{"run", sdkProbe, "service"}, "")
		}
		if got := runNonAWS(ambientEnv); got.code != 1 || got.stdout != "" || !strings.Contains(got.stderr, "BX_AWS_TARGET") ||
			!strings.Contains(got.stderr, awsFixtureTarget) || !strings.Contains(got.stderr, "qa (BX_AWS_SOURCE_IP=1.1.1.1)") ||
			strings.Contains(got.stderr, "private response marker") {
			t.Fatalf("non-aws credential helper conflict: %+v", got)
		}
		selected := append(slices.Clone(ambientEnv), "BX_AWS_TARGET="+awsFixtureTarget, "BX_AWS_SOURCE_IP="+awsFixtureIP)
		if got := runAWSFixture(t, gw, work, selected, []string{"run", "/bin/sh", "-c", `exec "$1" service`, "sh", sdkProbe}, ""); got.code != 0 ||
			got.stderr != "" || !strings.Contains(got.stdout, awsFixtureKey) {
			t.Fatalf("bx run with explicit selector: %+v", got)
		}
		byTarget := append(slices.Clone(ambientEnv), "BX_AWS_TARGET="+awsFixtureTarget)
		if got := runAWSFixture(t, gw, work, byTarget, []string{"run", "/bin/sh", "-c", `exec "$1" service`, "sh", sdkProbe}, ""); got.code != 0 ||
			got.stderr != "" || !strings.Contains(got.stdout, awsFixtureKey) {
			t.Fatalf("bx run with target selector: %+v", got)
		}
		gateway.mu.Lock()
		gateway.union = true
		gateway.mu.Unlock()
		defer func() {
			gateway.mu.Lock()
			gateway.union = false
			gateway.mu.Unlock()
		}()
		if got := runNonAWS(ambientEnv); got.code != 0 || got.stderr != "" || !strings.Contains(got.stdout, awsFixtureKey) {
			t.Fatalf("targetless non-aws union credentials: %+v", got)
		}
		selection := gwclient.AWSSelection{Target: awsFixtureTarget, SourceIP: awsFixtureIP}
		// Targetless non-aws probes wire AWS unconditionally without calling
		// capabilities; explicit selectors check capabilities before exec and
		// the target-only selector also resolves its source IP in the helper.
		if lookups, vends := gateway.trace(); lookups != 3 || !slices.Equal(vends, []gwclient.AWSSelection{
			{}, selection, selection, {},
		}) {
			t.Fatalf("lazy credential helper: lookups=%d vends=%+v", lookups, vends)
		}
	})

	t.Run("targetless bx run preserves caller HOME and git config while isolating AWS", func(t *testing.T) {
		gateway.reset()
		gateway.mu.Lock()
		gateway.union = true
		gateway.mu.Unlock()
		defer func() {
			gateway.mu.Lock()
			gateway.union = false
			gateway.mu.Unlock()
		}()
		writeAWSFixture(t, filepath.Join(root, ".gitconfig"), "[user]\n\tname = Caller Git User\n")
		if err := os.MkdirAll(filepath.Join(root, ".aws"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeAWSFixture(t, filepath.Join(root, ".aws", "credentials"),
			"[default]\naws_access_key_id = AMBIENT_HOME_KEY\naws_secret_access_key = ambient-home-secret\n")
		writeAWSFixture(t, filepath.Join(root, ".aws", "config"), "[default]\nregion = eu-west-1\n")

		ambientEnv := append(slices.Clone(env),
			"AWS_ACCESS_KEY_ID=AMBIENT_ENV_KEY",
			"AWS_SECRET_ACCESS_KEY=ambient-env-secret",
			"AMAZON_ACCESS_KEY_ID=AMBIENT_AMZN_KEY",
			"AMAZON_SECRET_ACCESS_KEY=ambient-amzn-secret",
			"AMAZON_SESSION_TOKEN=ambient-amzn-token",
			"AWS_PROFILE=ambient",
			"AWS_SDK_CONFIG_OPT_OUT=1",
			"AWS_SDK_LOAD_CONFIG=0",
			"AWS_CONFIG_FILE=/ambient/sentinel",
			"AWS_CREDENTIAL_PROFILES_FILE=/ambient/java-creds",
		)
		gitRes := runAWSFixture(t, gw, work, ambientEnv, []string{"run", "/bin/sh", "-c",
			`printf '%s\n%s\n' "$HOME" "$(git config --global --get user.name)"`}, "")
		wantGit := root + "\nCaller Git User\n"
		if gitRes.code != 0 || gitRes.stderr != "" || gitRes.stdout != wantGit {
			t.Fatalf("targetless bx run HOME/git config: got %+v, want stdout %q", gitRes, wantGit)
		}

		// Verify Go AWS SDK with the child env keeps caller HOME (with ambient
		// ~/.aws/credentials) yet retrieves only Baxter credentials.
		probeEnvRes := runAWSFixture(t, gw, work, ambientEnv, []string{"run", testExePath(t), "--gw-test-dump-env"}, "")
		if probeEnvRes.code != 0 || probeEnvRes.stderr != "" {
			t.Fatalf("targetless env probe: %+v", probeEnvRes)
		}
		for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
			"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN"} {
			t.Setenv(k, "")
		}
		gotHome := ""
		gotCredProfiles := ""
		gotLoadConfig := ""
		gotCfgPath := ""
		for kv := range strings.SplitSeq(probeEnvRes.stdout, "\x00") {
			if k, v, ok := strings.Cut(kv, "="); ok {
				switch k {
				case "HOME":
					gotHome = v
					t.Setenv(k, v)
				case "AWS_CREDENTIAL_PROFILES_FILE":
					gotCredProfiles = v
				case "AWS_SDK_LOAD_CONFIG":
					gotLoadConfig = v
				case "AMAZON_ACCESS_KEY_ID", "AMAZON_SECRET_ACCESS_KEY", "AMAZON_SESSION_TOKEN", "AWS_SDK_CONFIG_OPT_OUT":
					t.Fatalf("targetless bx run leaked %s=%q", k, v)
				case "AWS_CONFIG_FILE":
					gotCfgPath = v
				case "AWS_SHARED_CREDENTIALS_FILE", "AWS_EC2_METADATA_DISABLED", "BOTO_CONFIG",
					"BX_ORIGIN", "BX_SERVER_CERT":
					t.Setenv(k, v)
				}
			}
		}
		if gotHome != root || gotCredProfiles != "/dev/null" || gotLoadConfig != "1" {
			t.Fatalf("targetless bx run HOME=%q (want %q), AWS_CREDENTIAL_PROFILES_FILE=%q, AWS_SDK_LOAD_CONFIG=%q",
				gotHome, root, gotCredProfiles, gotLoadConfig)
		}
		if gotCfgPath == "" || gotCfgPath == "/ambient/sentinel" ||
			!strings.HasPrefix(gotCfgPath, filepath.Join(work, ".bx")+string(filepath.Separator)) {
			t.Fatalf("unexpected AWS_CONFIG_FILE=%q", gotCfgPath)
		}
		t.Setenv("AWS_CONFIG_FILE", gotCfgPath)
		sdkCfg, err := awsconfig.LoadDefaultConfig(t.Context())
		if err != nil {
			t.Fatalf("Go SDK LoadDefaultConfig under targetless bx run: %v", err)
		}
		sdkCreds, err := sdkCfg.Credentials.Retrieve(t.Context())
		if err != nil || sdkCreds.AccessKeyID != awsFixtureKey {
			t.Fatalf("Go SDK Retrieve under targetless bx run: creds=%+v err=%v", sdkCreds, err)
		}
		if lookups, vends := gateway.trace(); lookups != 0 || !slices.Equal(vends, []gwclient.AWSSelection{{}}) {
			t.Fatalf("targetless bx run SDK probe trace: lookups=%d vends=%+v", lookups, vends)
		}
		if jsModules := os.Getenv("GW_AWS_JS_V2_ORACLE"); jsModules != "" {
			jsEnv := append(slices.Clone(ambientEnv), "NODE_PATH="+jsModules)
			jsRes := runAWSFixture(t, gw, work, jsEnv, []string{"run", "node", "-e", `
const AWS = require("aws-sdk");
AWS.config.getCredentials((err, creds) => {
  if (err) { console.error(err); process.exit(1); }
  if (creds.accessKeyId !== "` + awsFixtureKey + `") { console.error("unexpected key:", creds.accessKeyId); process.exit(2); }
});
`}, "")
			if jsRes.code != 0 {
				t.Fatalf("JS SDK v2 under targetless bx run: %+v", jsRes)
			}
		}
	})

	t.Run("capabilities 503 outage still strips ambient AWS credentials without fallback", func(t *testing.T) {
		gateway.reset()
		gateway.mu.Lock()
		gateway.capsStatus = http.StatusServiceUnavailable
		gateway.vendStatus = http.StatusServiceUnavailable
		gateway.mu.Unlock()
		defer func() {
			gateway.mu.Lock()
			gateway.capsStatus = 0
			gateway.vendStatus = 0
			gateway.mu.Unlock()
		}()
		ambientEnv := append(slices.Clone(env),
			"AWS_ACCESS_KEY_ID=AMBIENT_503_KEY",
			"AWS_SECRET_ACCESS_KEY=ambient-503-secret",
			"AWS_PROFILE=ambient",
			"AWS_CONFIG_FILE=/ambient/sentinel",
		)
		// Non-AWS child still launches cleanly, keeps HOME, strips ambient AWS
		// credentials, and does not consult /gw/v1/capabilities.
		shRes := runAWSFixture(t, gw, work, ambientEnv, []string{"run", "/bin/sh", "-c",
			`printf '%s|%s|%s|%s|%s' "$HOME" "${AWS_ACCESS_KEY_ID-unset}" "${AWS_PROFILE-unset}" "$AWS_SHARED_CREDENTIALS_FILE" "$AWS_CONFIG_FILE"`}, "")
		if shRes.code != 0 || shRes.stderr != "" {
			t.Fatalf("targetless bx run during capabilities 503: %+v", shRes)
		}
		parts := strings.Split(shRes.stdout, "|")
		if len(parts) != 5 || parts[0] != root || parts[1] != "unset" || parts[2] != "unset" ||
			parts[3] != "/dev/null" || !strings.HasPrefix(parts[4], filepath.Join(work, ".bx")+string(filepath.Separator)) {
			t.Fatalf("targetless bx run env during capabilities 503: %q", shRes.stdout)
		}
		// During a Baxter 503 outage, an AWS consumer fails clearly via the
		// helper instead of falling back to ambient credentials.
		outageRes := runAWSFixture(t, gw, work, ambientEnv, []string{"run", sdkProbe, "service"}, "")
		if outageRes.code == 0 || strings.Contains(outageRes.stdout, "AMBIENT") ||
			!strings.Contains(outageRes.stderr, "503") {
			t.Fatalf("AWS consumer during 503 outage: %+v", outageRes)
		}
		// If credential vending works while capabilities returns 503, targetless
		// AWS still succeeds via the lazy helper without calling capabilities.
		gateway.mu.Lock()
		gateway.vendStatus = 0
		gateway.union = true
		gateway.mu.Unlock()
		defer func() {
			gateway.mu.Lock()
			gateway.union = false
			gateway.mu.Unlock()
		}()
		okRes := runAWSFixture(t, gw, work, ambientEnv, []string{"run", sdkProbe, "service"}, "")
		if okRes.code != 0 || okRes.stderr != "" || !strings.Contains(okRes.stdout, awsFixtureKey) {
			t.Fatalf("targetless AWS vend during capabilities 503: %+v", okRes)
		}
		if lookups, _ := gateway.trace(); lookups != 0 {
			t.Fatalf("targetless bx run consulted capabilities during 503: lookups=%d", lookups)
		}
	})

	t.Run("eks kubeconfig with explicit KUBECONFIG works across bx aws and bx run kubectl", func(t *testing.T) {
		gateway.mu.Lock()
		gateway.union = true
		gateway.mu.Unlock()
		defer func() {
			gateway.mu.Lock()
			gateway.union = false
			gateway.mu.Unlock()
		}()
		toolBin := t.TempDir()
		if err := os.Chmod(toolBin, 0o700); err != nil {
			t.Fatal(err)
		}
		writeAWSFixture(t, filepath.Join(toolBin, "aws"), `#!/bin/sh
case "$1 $2" in
"eks update-kubeconfig")
	/bin/sh -c "$(sed -n 's/^credential_process = //p' "$AWS_CONFIG_FILE")" >/dev/null || exit 1
	test -n "${KUBECONFIG-}" || exit 1
	printf 'cluster=%s\nexec=aws eks get-token\n' "$4" > "$KUBECONFIG"
	;;
"eks get-token")
	exec /bin/sh -c "$(sed -n 's/^credential_process = //p' "$AWS_CONFIG_FILE")"
	;;
*)
	exit 2
	;;
esac
`)
		writeAWSFixture(t, filepath.Join(toolBin, "kubectl"), `#!/bin/sh
test "$HOME" = "$EXPECT_HOME" || exit 1
grep -q '^cluster=demo$' "$KUBECONFIG" || exit 1
exec aws eks get-token
`)
		for _, name := range []string{"aws", "kubectl"} {
			if err := os.Chmod(filepath.Join(toolBin, name), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		kubePath := filepath.Join(work, "shared-kubeconfig")
		toolEnv := append(slices.Clone(env), "PATH="+toolBin+":/usr/bin:/bin", "KUBECONFIG="+kubePath, "EXPECT_HOME="+root)
		eksSetup := runAWSFixture(t, gw, work, toolEnv, []string{"aws", "eks", "update-kubeconfig", "--name", "demo", "--region", "us-east-1"}, "")
		if eksSetup.code != 0 || eksSetup.stderr != "" {
			t.Fatalf("bx aws eks update-kubeconfig: %+v", eksSetup)
		}
		kubectlFollowup := runAWSFixture(t, gw, work, toolEnv, []string{"run", "kubectl", "get", "pods"}, "")
		if kubectlFollowup.code != 0 || kubectlFollowup.stderr != "" || !strings.Contains(kubectlFollowup.stdout, awsFixtureKey) {
			t.Fatalf("separate targetless bx run kubectl: %+v", kubectlFollowup)
		}
		if _, err := os.Stat(filepath.Join(root, ".kube", "config")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("eks update-kubeconfig wrote into caller home: %v", err)
		}
		assertNoSecretsUnderDirs(t, []string{root, filepath.Join(work, ".bx")},
			awsFixtureKey, awsFixtureSecret, awsFixtureToken)
	})

	env = append(env, "BX_AWS_TARGET="+awsFixtureTarget, "BX_AWS_SOURCE_IP="+awsFixtureIP)
	sourced := runAWSFixture(t, gw, work, append(slices.Clone(env), "AWS_ACCESS_KEY_ID=hostile", "AWS_CA_BUNDLE=service-ca", "AWS_BEARER_TOKEN_BEDROCK=ambient-bedrock-key",
		"AWS_BEARER_TOKEN_FUTURE=ambient-bearer", "AWS_API_KEY_FUTURE=ambient-key", "AWS_PROFILE=ambient",
		"UNRELATED=keep\nAWS_API_KEY_FUTURE=fake-variable", "AWS_DEFAULT_REGION=us-east-2", "AWS_ENDPOINT_URL_STS=https://example.invalid"),
		[]string{"run", testExePath(t), "--gw-test-dump-env"}, "")
	if sourced.code != 0 || strings.Contains(sourced.stdout, "AWS_ACCESS_KEY_ID=") ||
		strings.Contains(sourced.stdout, "BX_CLIENT_TOKEN=") || strings.Contains(sourced.stdout, "ambient-") ||
		strings.Contains(sourced.stdout, "AWS_PROFILE=") || !strings.Contains(sourced.stdout, "AWS_CA_BUNDLE=service-ca\x00") ||
		!strings.Contains(sourced.stdout, "AWS_DEFAULT_REGION=us-east-2\x00") || !strings.Contains(sourced.stdout, "AWS_ENDPOINT_URL_STS=https://example.invalid\x00") {
		t.Fatalf("bx run environment isolation: %+v", sourced)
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
			"AWS_EC2_METADATA_DISABLED", "BOTO_CONFIG", "BX_ORIGIN", "BX_SERVER_CERT",
			"BX_AWS_TARGET", "BX_AWS_SOURCE_IP":
			if ok {
				t.Setenv(k, v)
			}
		}
	}
	for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_DEFAULT_PROFILE",
		"AWS_CA_BUNDLE", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN"} {
		t.Setenv(k, "")
	}
	wsDir := filepath.Join(work, ".bx")
	assertNoWorkspaceBinOrSymlinks(t, wsDir)
	currentBytes, err := os.ReadFile(filepath.Join(wsDir, "current"))
	if err != nil {
		t.Fatalf("read current generation: %v", err)
	}
	genID := strings.TrimSpace(string(currentBytes))
	wantCfg := filepath.Join(wsDir, "gens", genID, "cfg", "aws-config")
	if cfg != wantCfg {
		t.Fatalf("AWS_CONFIG_FILE = %q, want %q", cfg, wantCfg)
	}
	if info, err := os.Lstat(cfg); err != nil || info.Mode().Perm() != 0o400 {
		t.Fatalf("fixed AWS_CONFIG_FILE stat = %v (err=%v), want 0400", info, err)
	}
	if home != root {
		t.Fatalf("bx run /bin/sh did not preserve caller HOME: got %q, want %q", home, root)
	}
	// Direct AWS CLI invocations (bx aws / bx run aws) still receive an isolated aws-home.
	wantHome := filepath.Join(wsDir, "gens", genID, "aws-home")
	awsHomeProbe := filepath.Join(t.TempDir(), "aws")
	writeAWSFixture(t, awsHomeProbe, "#!/bin/sh\nprintf '%s' \"$HOME\"\n")
	if err := os.Chmod(awsHomeProbe, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"aws"}, {"run", awsHomeProbe}} {
		awsEnv := append(slices.Clone(env), "PATH="+filepath.Dir(awsHomeProbe)+":/usr/bin:/bin")
		res := runAWSFixture(t, gw, work, awsEnv, args, "")
		if res.code != 0 || res.stderr != "" || res.stdout != wantHome {
			t.Fatalf("%v isolated home: got %+v, want %q", args, res, wantHome)
		}
	}
	isolated, err := os.Stat(wantHome)
	if err != nil || !isolated.IsDir() || isolated.Mode().Perm() != 0o700 {
		t.Fatalf("isolated home: path=%q info=%v err=%v", wantHome, isolated, err)
	}
	// Inspect the fixed generated config: mode 0400 (read-only), same fixed path per run,
	// valid credential_process targeting the workspace with spaces.
	liveProbe := runAWSFixture(t, gw, work, env, []string{"run", testExePath(t), "--gw-test-stat-mode"}, "")
	if liveProbe.code != 0 || liveProbe.stderr != "" {
		t.Fatalf("live config probe: %+v", liveProbe)
	}
	livePath, liveRest, ok := strings.Cut(liveProbe.stdout, "\n")
	liveMode, cfgText, ok2 := strings.Cut(liveRest, "\n")
	if !ok || !ok2 || livePath != cfg || liveMode != "400" ||
		!strings.Contains(cfgText, "work space") ||
		!strings.Contains(cfgText, gwclient.AWSCredentialProcessInternalFlag) ||
		strings.Contains(cfgText, "/usr/bin/env") {
		t.Fatalf("unexpected generated config: path=%q (want %q) mode=%q\n%s", livePath, cfg, liveMode, cfgText)
	}
	t.Setenv("AWS_CONFIG_FILE", cfg)

	// Verify helper binds strictly to its explicit workspace+generation and
	// ignores both inherited cwd (containing a different enrolled workspace)
	// and ambient BX_DIR.
	decoyWork := filepath.Join(root, "decoy-work")
	if err := os.Mkdir(decoyWork, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := runAWSFixture(t, gw, decoyWork, withGWDir(env, decoyWork), []string{"init"}, ""); got.code != 0 {
		t.Fatalf("enroll decoy: %+v", got)
	}
	decoyEnv := append(slices.Clone(env), "BX_DIR="+filepath.Join(decoyWork, ".bx"))
	helperArgs := []string{gwclient.AWSCredentialProcessInternalFlag, wsDir, genID}
	raw := runAWSFixture(t, gw, decoyWork, decoyEnv, helperArgs, "")
	var response map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw.stdout), &response); raw.code != 0 || raw.stderr != "" || err != nil || len(response) != 5 ||
		string(response["Version"]) != "1" || string(response["AccessKeyId"]) != `"`+awsFixtureKey+`"` ||
		string(response["SecretAccessKey"]) != `"`+awsFixtureSecret+`"` ||
		string(response["SessionToken"]) != `"`+awsFixtureToken+`"` || !json.Valid(response["Expiration"]) {
		t.Fatalf("helper protocol: code=%d stderr=%q parse=%v", raw.code, raw.stderr, err)
	}
	if got := runAWSFixture(t, gw, decoyWork, append(slices.Clone(decoyEnv), "BX_AWS_SOURCE_IP=1.1.1.1"), helperArgs, ""); got.code != 1 ||
		got.stdout != "" || got.stderr == "" || strings.Contains(got.stderr, "private response marker") {
		t.Fatalf("helper mismatched source IP: %+v", got)
	}
	for _, args := range [][]string{
		{gwclient.AWSCredentialProcessInternalFlag, wsDir, awsFixtureTarget, genID},
		{gwclient.AWSCredentialProcessInternalFlag, wsDir, awsFixtureTarget, awsFixtureIP, genID},
		{gwclient.AWSCredentialProcessInternalFlag, wsDir, genID, "extra"},
		{gwclient.AWSCredentialProcessInternalFlag, wsDir},
		{gwclient.AWSCredentialProcessInternalFlag, "relative/.gw", genID},
		{gwclient.AWSCredentialProcessInternalFlag, wsDir, "not-a-generation"},
	} {
		got := runAWSFixture(t, gw, decoyWork, decoyEnv, args, "")
		if got.code != 1 || got.stdout != "" || got.stderr == "" || strings.Contains(got.stderr, "private response marker") {
			t.Fatalf("helper failure (%v): %+v", args, got)
		}
	}
	verifyAWSTTYRefusal(t, gw, work, env, helperArgs)

	for _, c := range []struct {
		program, prefix string
		args            []string
	}{
		{gw, "bx AWS credentials", helperArgs},
	} {
		status, stderr := runAWSClosedStdout(t, c.program, work, env, c.args)
		if !status.Exited() || exitCode(status.ExitStatus()) != exitError || !strings.Contains(stderr, c.prefix+": write output:") {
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
		result := runAWSFixture(t, gw, work, env, []string{"run", python, "-c", fmt.Sprintf(`
from datetime import datetime
import time
import boto3
import botocore

assert boto3.__version__ == %q
assert botocore.__version__ == %q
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
`, oracletools.MustPythonPackage(t, "boto3"), oracletools.MustPythonPackage(t, "botocore"))}, "")
		if result != (awsCLIResult{}) {
			t.Fatalf("boto3 credentials: %+v", result)
		}
		if _, got := gateway.trace(); !reflect.DeepEqual(got, vends) {
			t.Fatalf("boto3 changed selector: %+v", got)
		}
		gateway.reset()
		gateway.mu.Lock()
		gateway.short = false
		gateway.union = true
		gateway.mu.Unlock()
		defer func() {
			gateway.mu.Lock()
			gateway.union = false
			gateway.mu.Unlock()
		}()
		targetlessEnv := append(slices.Clone(offline), "BX_ORIGIN="+origin, "BX_SERVER_CERT="+pin,
			"AWS_CONFIG_FILE=/ambient/sentinel", "AWS_ACCESS_KEY_ID=hostile", "AWS_PROFILE=ambient")
		unionResult := runAWSFixture(t, gw, work, targetlessEnv, []string{"run", python, "-c", `
import os, boto3
assert os.environ["HOME"] == "` + root + `"
assert os.environ["AWS_CONFIG_FILE"] != "/ambient/sentinel"
assert os.environ["AWS_SHARED_CREDENTIALS_FILE"] == "/dev/null"
assert "AWS_ACCESS_KEY_ID" not in os.environ
creds = boto3.Session().get_credentials()
assert creds.method == "custom-process"
assert creds.get_frozen_credentials().access_key.endswith("FIXTURE")
`}, "")
		if unionResult != (awsCLIResult{}) {
			t.Fatalf("targetless boto3 union under bx run: %+v", unionResult)
		}
		if _, got := gateway.trace(); !slices.Equal(got, []gwclient.AWSSelection{{}}) {
			t.Fatalf("targetless boto3 union selector: %+v", got)
		}
	})

	gateway.reset()
	current := filepath.Join(work, ".bx", "current")
	writeAWSFixture(t, current, strings.Repeat("a", 32)+"\n")
	if got := runAWSFixture(t, gw, root, env, helperArgs, ""); got.code != 1 ||
		got.stdout != "" || !strings.Contains(got.stderr, "rewire") {
		t.Fatalf("retired generation: %+v", got)
	}
	if _, got := gateway.trace(); len(got) != 0 {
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
		specialGW := filepath.Join(specialRoot, "bx")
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
		if got := runAWSFixture(t, specialGW, specialWork, withGWDir(env, specialWork), []string{"init"}, ""); got.code != 0 {
			t.Fatalf("enroll special workspace: %+v", got)
		}
		specialSourced := runAWSFixture(t, specialGW, specialWork, env, []string{"run", testExePath(t), "--gw-test-dump-env"}, "")
		if specialSourced.code != 0 {
			t.Fatalf("bx run on special workspace: %+v", specialSourced)
		}
		assertNoWorkspaceBinOrSymlinks(t, filepath.Join(specialWork, ".bx"))
		for kv := range strings.SplitSeq(specialSourced.stdout, "\x00") {
			if k, v, ok := strings.Cut(kv, "="); ok {
				switch k {
				case "HOME", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_EC2_METADATA_DISABLED", "BOTO_CONFIG",
					"BX_ORIGIN", "BX_SERVER_CERT", "BX_AWS_TARGET", "BX_AWS_SOURCE_IP":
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
		if oracle := os.Getenv("GW_AWS_ORACLE"); oracle != "" {
			res := runAWSFixture(t, specialGW, specialWork, env, []string{"run", oracle, "configure", "export-credentials"}, "")
			var exported gwclient.AWSCredentialProcess
			if res.code != 0 || json.Unmarshal([]byte(res.stdout), &exported) != nil || exported.AccessKeyID != awsFixtureKey {
				t.Fatalf("AWS CLI export-credentials on conservative path: %+v", res)
			}
		}
		if python := os.Getenv("GW_AWS_PYTHON_ORACLE"); python != "" {
			res := runAWSFixture(t, specialGW, specialWork, env, []string{"run", python, "-c", `
import boto3
c = boto3.Session().get_credentials().get_frozen_credentials()
assert c.access_key == "` + awsFixtureKey + `"
`}, "")
			if res != (awsCLIResult{}) {
				t.Fatalf("boto3 on conservative path: %+v", res)
			}
		}

		// Workspaces under unsupported path characters are refused by direct AWS
		// CLI invocations (bx aws / bx run aws) before publishing any AWS config,
		// while generic bx run launches still succeed with no-AWS wiring
		// (AWS_CONFIG_FILE=/dev/null, ambient credentials stripped).
		for _, tc := range []struct {
			dirName string
			badChar string
		}{
			{"$HOME", `'$'`},
			{"~tilde", `'~'`},
			{"dir(paren)", `'('`},
			{"café", `'\u00e9'`},
		} {
			badWork := filepath.Join(root, tc.dirName, "project")
			if err := os.MkdirAll(badWork, 0o700); err != nil {
				t.Fatal(err)
			}
			if got := runAWSFixture(t, gw, badWork, withGWDir(env, badWork), []string{"init"}, ""); got.code != 0 {
				t.Fatalf("enroll %s workspace: %+v", tc.dirName, got)
			}
			badWS := filepath.Join(badWork, ".bx")
			badEnv := append(slices.Clone(env), "PATH="+root+":/usr/bin:/bin")
			for _, cmdArgs := range [][]string{
				{"aws", "--version"},
				{"run", "aws", "--version"},
			} {
				got := runAWSFixture(t, gw, badWork, badEnv, cmdArgs, "")
				trimmed := strings.TrimSuffix(got.stderr, "\n")
				if got.code != 1 || got.stdout != "" || strings.Contains(trimmed, "\n") ||
					!strings.Contains(trimmed, gwclient.SanitizeDisplayText(tc.badChar)) || !strings.Contains(trimmed, gwclient.SanitizeDisplayText(strconv.QuoteToASCII(badWS))) {
					t.Fatalf("%s (%v): expected single-line refusal naming %s and %s, got %+v",
						tc.dirName, cmdArgs, tc.badChar, strconv.QuoteToASCII(badWS), got)
				}
			}
			// Generic bx run succeeds with caller HOME preserved, ambient AWS
			// credentials stripped, and AWS_CONFIG_FILE set to /dev/null.
			targetlessBadEnv := append(slices.Clone(offline),
				"BX_ORIGIN="+origin, "BX_SERVER_CERT="+pin,
				"AWS_ACCESS_KEY_ID=AMBIENT_BADPATH_KEY",
				"AWS_SECRET_ACCESS_KEY=ambient-badpath-secret",
				"AMAZON_ACCESS_KEY_ID=AMBIENT_AMZN_KEY",
				"AMAZON_SECRET_ACCESS_KEY=ambient-amzn-secret",
				"AMAZON_SESSION_TOKEN=ambient-amzn-token",
				"AWS_PROFILE=ambient",
				"AWS_SDK_CONFIG_OPT_OUT=1",
				"AWS_SDK_LOAD_CONFIG=0",
				"AWS_CONFIG_FILE=/ambient/sentinel",
				"AWS_CREDENTIAL_PROFILES_FILE=/ambient/java-creds",
			)
			if got := runAWSFixture(t, gw, badWork, targetlessBadEnv, []string{"run", testTrueBin(t)}, ""); got != (awsCLIResult{}) {
				t.Fatalf("%s generic bx run true failed: %+v", tc.dirName, got)
			}
			envProbe := runAWSFixture(t, gw, badWork, targetlessBadEnv, []string{"run", testExePath(t), "--gw-test-dump-env"}, "")
			if envProbe.code != 0 || envProbe.stderr != "" {
				t.Fatalf("%s generic bx run env probe failed: %+v", tc.dirName, envProbe)
			}
			gotMap := make(map[string]string)
			for kv := range strings.SplitSeq(envProbe.stdout, "\x00") {
				if k, v, ok := strings.Cut(kv, "="); ok {
					gotMap[k] = v
				}
			}
			if gotMap["HOME"] != root || gotMap["AWS_CONFIG_FILE"] != "/dev/null" ||
				gotMap["AWS_SHARED_CREDENTIALS_FILE"] != "/dev/null" ||
				gotMap["AWS_CREDENTIAL_PROFILES_FILE"] != "/dev/null" ||
				gotMap["AWS_SDK_LOAD_CONFIG"] != "1" ||
				gotMap["BOTO_CONFIG"] != "/dev/null" ||
				gotMap["AWS_EC2_METADATA_DISABLED"] != "true" ||
				gotMap["AWS_ACCESS_KEY_ID"] != "" || gotMap["AMAZON_ACCESS_KEY_ID"] != "" ||
				gotMap["AMAZON_SECRET_ACCESS_KEY"] != "" || gotMap["AMAZON_SESSION_TOKEN"] != "" ||
				gotMap["AWS_PROFILE"] != "" || gotMap["AWS_SDK_CONFIG_OPT_OUT"] != "" {
				t.Fatalf("%s generic bx run unexpected env: %v", tc.dirName, gotMap)
			}
			// An AWS SDK call under that child env (with no AWS_REGION or
			// AMAZON_REGION set) loads cleanly, does not read caller ~/.aws/config
			// region, and fails credential resolution without ambient fallback.
			for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
				"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN",
				"AWS_REGION", "AWS_DEFAULT_REGION", "AMAZON_REGION"} {
				t.Setenv(k, "")
			}
			for _, k := range []string{"HOME", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE",
				"AWS_CREDENTIAL_PROFILES_FILE", "AWS_SDK_LOAD_CONFIG", "AWS_EC2_METADATA_DISABLED", "BOTO_CONFIG"} {
				t.Setenv(k, gotMap[k])
			}
			noAWSCfg, err := awsconfig.LoadDefaultConfig(t.Context())
			if err != nil {
				t.Fatalf("%s generic bx run Go SDK LoadDefaultConfig failed with no region: %v", tc.dirName, err)
			}
			if noAWSCfg.Region != "" {
				t.Fatalf("%s generic bx run Go SDK leaked region %q from caller ~/.aws/config", tc.dirName, noAWSCfg.Region)
			}
			if creds, credErr := noAWSCfg.Credentials.Retrieve(t.Context()); credErr == nil {
				t.Fatalf("%s generic bx run Go SDK unexpectedly resolved credentials: %+v", tc.dirName, creds)
			}
			if python := os.Getenv("GW_AWS_PYTHON_ORACLE"); python != "" {
				pyRes := runAWSFixture(t, gw, badWork, targetlessBadEnv, []string{"run", python, "-c", `
import os, boto3
assert os.environ["HOME"] == "` + root + `"
assert os.environ["AWS_CONFIG_FILE"] == "/dev/null"
assert "AWS_ACCESS_KEY_ID" not in os.environ
sess = boto3.Session()
assert sess.region_name is None
assert sess.get_credentials() is None
`}, "")
				if pyRes != (awsCLIResult{}) {
					t.Fatalf("%s generic bx run boto3 unexpectedly found credentials: %+v", tc.dirName, pyRes)
				}
			}
			if jsModules := os.Getenv("GW_AWS_JS_V2_ORACLE"); jsModules != "" {
				// Cover both no-region import+lookup and explicit-region lookup.
				for _, extra := range [][]string{
					{"NODE_PATH=" + jsModules},
					{"NODE_PATH=" + jsModules, "AWS_REGION=us-east-1"},
				} {
					jsEnv := append(slices.Clone(targetlessBadEnv), extra...)
					jsRes := runAWSFixture(t, gw, badWork, jsEnv, []string{"run", "node", "-e", `
const AWS = require("aws-sdk");
if (!process.env.AWS_REGION && AWS.config.region !== undefined) {
  console.error("leaked region:", AWS.config.region); process.exit(4);
}
if (AWS.config.credentials !== null) { console.error("leaked sync creds"); process.exit(2); }
AWS.config.getCredentials((err, creds) => {
  if (!err) { console.error("leaked async creds:", creds.accessKeyId); process.exit(3); }
});
`}, "")
					if jsRes.code != 0 {
						t.Fatalf("%s generic bx run JS SDK v2 (%v): %+v", tc.dirName, extra, jsRes)
					}
				}
			}
			assertNoWorkspaceBinOrSymlinks(t, badWS)
		}

		// Installed gw binary under a literal "$HOME" directory is refused by
		// bx aws / bx run aws, while generic bx run still launches with no-AWS wiring.
		badBinDir := filepath.Join(root, "$HOME", "bin")
		if err := os.MkdirAll(badBinDir, 0o700); err != nil {
			t.Fatal(err)
		}
		badGW := filepath.Join(badBinDir, "bx")
		if err := os.WriteFile(badGW, gwBytes, 0o755); err != nil {
			t.Fatal(err)
		}
		badBinEnv := append(slices.Clone(env), "PATH="+root+":/usr/bin:/bin")
		for _, cmdArgs := range [][]string{
			{"aws", "--version"},
			{"run", "aws", "--version"},
		} {
			got := runAWSFixture(t, badGW, specialWork, badBinEnv, cmdArgs, "")
			trimmed := strings.TrimSuffix(got.stderr, "\n")
			if got.code != 1 || got.stdout != "" || strings.Contains(trimmed, "\n") ||
				!strings.Contains(trimmed, `'$'`) || !strings.Contains(trimmed, strconv.QuoteToASCII(badGW)) {
				t.Fatalf("bad gw path (%v): expected single-line refusal naming '$' and %s, got %+v", cmdArgs, strconv.QuoteToASCII(badGW), got)
			}
		}
		badBinGeneric := runAWSFixture(t, badGW, specialWork, append(slices.Clone(offline),
			"BX_ORIGIN="+origin, "BX_SERVER_CERT="+pin, "AWS_ACCESS_KEY_ID=AMBIENT_BADGW_KEY"),
			[]string{"run", "/bin/sh", "-c", `printf '%s|%s|%s' "$HOME" "${AWS_ACCESS_KEY_ID-unset}" "$AWS_CONFIG_FILE"`}, "")
		wantBadBinGeneric := root + "|unset|/dev/null"
		if badBinGeneric.code != 0 || badBinGeneric.stderr != "" || badBinGeneric.stdout != wantBadBinGeneric {
			t.Fatalf("bad gw path generic bx run: got %+v, want %q", badBinGeneric, wantBadBinGeneric)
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
	master, slave, err := openTestPTY()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	masterFD := int(master.Fd())
	if err := unix.SetNonblock(masterFD, true); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), prog, args...)
	var stderr bytes.Buffer
	cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, dir, slave, &stderr
	err = cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || stderr.Len() == 0 {
		t.Fatalf("TTY refused: err=%v stderr=%q", err, &stderr)
	}
	buf := make([]byte, 256)
	if count, err := unix.Read(masterFD, buf); count > 0 || !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("TTY stdout was not empty: bytes=%d error=%v", count, err)
	}
}
