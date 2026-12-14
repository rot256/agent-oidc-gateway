package gwclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

func TestAWSProcessLauncher(t *testing.T) {
	const gen = "0123456789abcdef0123456789abcdef"
	exe := "/abs/bin gw_1.2-3+4@host,a:b/gw"
	ws := "/abs/work space_1.2-3+4@host,a:b/.gw"

	got, err := awsProcessLine(exe, ws, gen)
	if err != nil {
		t.Fatalf("awsProcessLine: %v", err)
	}
	want := "'/abs/bin gw_1.2-3+4@host,a:b/gw' --gw-aws-credential-process '/abs/work space_1.2-3+4@host,a:b/.gw' " + gen
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if !strings.HasPrefix(got, "'") || strings.HasSuffix(got, "'") || strings.HasSuffix(got, `"`) {
		t.Fatalf("line %q would trigger Go SDK outer-quote stripping", got)
	}

	for _, tc := range []struct {
		path string
		want string
	}{
		{"relative/bin", `"relative/bin"`},
		{"/a/../b/bin", `"/a/../b/bin"`},
		{"/tmp/$HOME/work", `'$'`},
		{"/tmp/~user/work", `'~'`},
		{"/a=b/bin", `'='`},
		{"/a'b/bin", `'\''`},
		{`/a"b/bin`, `'"'`},
		{"/a#b/bin", `'#'`},
		{"/a;b/bin", `';'`},
		{"/a\\b/bin", `'\\'`},
		{"/a`b/bin", "'`'"},
		{"/a[b]/bin", `'['`},
		{"/a\nb/bin", `'\n'`},
		{"/a\rb/bin", `'\r'`},
		{"/a\tb/bin", `'\t'`},
		{"/a\x00b/bin", `'\x00'`},
		{"/a\u00a0b/bin", `'\u00a0'`},
		{"/aé/bin", `'\u00e9'`},
		{"/a\xffb/bin", `'\xff'`},
	} {
		for _, checkExe := range []bool{true, false} {
			exeArg, wsArg := "/abs/gw", tc.path
			if checkExe {
				exeArg, wsArg = tc.path, "/abs/.gw"
			}
			got, err := awsProcessLine(exeArg, wsArg, gen)
			if err == nil || got != "" {
				t.Fatalf("path %q (exe=%v) unexpectedly succeeded: %q", tc.path, checkExe, got)
			}
			msg := err.Error()
			if strings.ContainsAny(msg, "\r\n") {
				t.Fatalf("error for %q is not single-line: %q", tc.path, msg)
			}
			if !strings.Contains(msg, tc.want) {
				t.Fatalf("error for %q missing offending token %s: %q", tc.path, tc.want, msg)
			}
		}
	}
	if got, err := awsProcessLine("/abs/gw", "/abs/.gw", "not-a-gen"); err == nil || got != "" {
		t.Errorf("invalid generation ID yielded %q, %v", got, err)
	}
}

func TestAWSCredentialProcessHoldsSharedLockAcrossVend(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw1 := startTestGateway(t, baseNow)
	gw2 := startTestGateway(t, baseNow)

	exp := baseNow.Add(time.Hour)
	gw1.mu.Lock()
	gw1.liveGrants = []RequestPairResult{{
		Permission: aws.Permission,
		Target:     "qa",
		SourceIP:   "8.8.8.8",
		ExpiresAt:  &exp,
	}}
	gw1.mu.Unlock()

	workDir := filepath.Join(t.TempDir(), "work space")
	if err := os.Mkdir(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	env1 := withStateDir(workDir, func(k string) string {
		switch k {
		case EnvOrigin:
			return gw1.origin
		case EnvServerCert:
			return gw1.pinFile
		case EnvClientToken:
			return gw1.token
		default:
			return ""
		}
	})
	env2 := withStateDir(workDir, func(k string) string {
		switch k {
		case EnvOrigin:
			return gw2.origin
		case EnvServerCert:
			return gw2.pinFile
		case EnvClientToken:
			return gw2.token
		default:
			return ""
		}
	})

	initRes1, err := Init(t.Context(), InitOptions{
		Cwd:    workDir,
		Slug:   "aws-race",
		Getenv: env1,
		Now:    gw1.Now,
	})
	if err != nil {
		t.Fatalf("initial Init: %v", err)
	}

	// 1. In-flight vend holds workspace shared lock, blocking concurrent
	// re-enrollment (exclusive lock) until the credential response returns.
	vendEntered := make(chan struct{})
	releaseVend := make(chan struct{})
	gw1.mu.Lock()
	gw1.awsHandler = func(w http.ResponseWriter, r *http.Request) {
		close(vendEntered)
		<-releaseVend
		w.Header().Set("Content-Type", "application/json")
		body, _ := (aws.Credentials{
			AccessKeyID:     "ASIAGATEWAYLOCKTEST1",
			SecretAccessKey: secret.New("secret"),
			Token:           secret.New("token"),
			Expiration:      baseNow.Add(15 * time.Minute),
		}).MarshalWireJSON()
		_, _ = w.Write(body)
	}
	gw1.mu.Unlock()

	withAWSSelection := func(base GetenvFunc, target, sourceIP string) GetenvFunc {
		return func(k string) string {
			switch k {
			case EnvAWSTarget:
				return target
			case EnvAWSSourceIP:
				return sourceIP
			default:
				return base(k)
			}
		}
	}
	env1TargetOnly := withAWSSelection(env1, "qa", "")
	env1Selected := withAWSSelection(env1, "qa", "8.8.8.8")
	env2Selected := withAWSSelection(env2, "qa", "8.8.8.8")

	type vendResult struct {
		creds AWSCredentialProcess
		err   error
	}
	vendCh := make(chan vendResult, 1)
	go func() {
		// Pass Target without SourceIP so selectAWSReadOnly also runs under
		// the workspace shared lock against a gateway returning EnrollmentExpiresAt.
		creds, vendErr := ReadAWSCredentialProcess(
			t.Context(),
			initRes1.WorkspacePath,
			initRes1.Generation,
			SessionOptions{Getenv: env1TargetOnly, Now: gw1.Now},
		)
		vendCh <- vendResult{creds, vendErr}
	}()

	select {
	case <-vendEntered:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for credential request to enter server")
	}

	initDone := make(chan error, 1)
	var initRes2 InitResult
	go func() {
		var rerr error
		initRes2, rerr = Init(t.Context(), InitOptions{
			Cwd:     workDir,
			Slug:    "aws-race",
			Getenv:  env2,
			Now:     gw2.Now,
			Replace: true,
		})
		initDone <- rerr
	}()

	// Give Init time to reach LockExclusiveContext; it must block while the
	// vend holds the shared lock, leaving current == initRes1.Generation.
	select {
	case rerr := <-initDone:
		t.Fatalf("re-enrollment completed while vend was still in flight (err=%v)", rerr)
	case <-time.After(80 * time.Millisecond):
	}
	curBytes, err := os.ReadFile(filepath.Join(initRes1.WorkspacePath, currentFilename))
	if err != nil || strings.TrimSpace(string(curBytes)) != initRes1.Generation {
		t.Fatalf("current changed during in-flight vend: got %q (err=%v), want %q", curBytes, err, initRes1.Generation)
	}
	gen1Dir := filepath.Join(initRes1.WorkspacePath, gensDirName, initRes1.Generation)
	if _, err := os.Stat(gen1Dir); err != nil {
		t.Fatalf("active generation directory was pruned during in-flight vend: %v", err)
	}

	close(releaseVend)

	vr := <-vendCh
	if vr.err != nil || vr.creds.AccessKeyID != "ASIAGATEWAYLOCKTEST1" {
		t.Fatalf("in-flight vend failed: creds=%+v err=%v", vr.creds, vr.err)
	}
	if rerr := <-initDone; rerr != nil {
		t.Fatalf("re-enrollment after vend failed: %v", rerr)
	}
	if initRes2.Generation == initRes1.Generation {
		t.Fatalf("re-enrollment did not advance generation: %s", initRes2.Generation)
	}
	if _, err := os.Stat(gen1Dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retired generation directory was not pruned after vend finished: err=%v", err)
	}

	// Subsequent vend for the retired generation fails before hitting the gateway.
	hitsBefore := gw1.awsHits.Load()
	_, err = ReadAWSCredentialProcess(
		t.Context(),
		initRes1.WorkspacePath,
		initRes1.Generation,
		SessionOptions{Getenv: env1Selected, Now: gw1.Now},
	)
	if !errors.Is(err, ErrGenerationRetired) || gw1.awsHits.Load() != hitsBefore {
		t.Fatalf("retired generation after re-enrollment: err=%v awsHits=%d (want %d)", err, gw1.awsHits.Load(), hitsBefore)
	}

	// 2. Retirement occurring right after OpenGatewaySession (before the vend
	// shared lock is acquired) is caught by the current-generation recheck
	// under the shared lock with zero credential requests sent.
	hookFn := func() {
		gw1.Advance(time.Second)
		if _, herr := Init(t.Context(), InitOptions{
			Cwd:     workDir,
			Slug:    "aws-race",
			Getenv:  env1,
			Now:     gw1.Now,
			Replace: true,
		}); herr != nil {
			t.Errorf("hook re-enrollment failed: %v", herr)
		}
	}
	testAfterAWSSessionOpen.Store(&hookFn)
	t.Cleanup(func() { testAfterAWSSessionOpen.Store(nil) })

	gw2HitsBefore := gw2.awsHits.Load()
	_, err = ReadAWSCredentialProcess(
		t.Context(),
		initRes2.WorkspacePath,
		initRes2.Generation,
		SessionOptions{Getenv: env2Selected, Now: gw2.Now},
	)
	testAfterAWSSessionOpen.Store(nil)
	if !errors.Is(err, ErrGenerationRetired) || gw2.awsHits.Load() != gw2HitsBefore {
		t.Fatalf("post-open retirement bypassed recheck: err=%v awsHits=%d (want %d)", err, gw2.awsHits.Load(), gw2HitsBefore)
	}

	// 3. Deadline-free caller (context.Background): ReadAWSCredentialProcess
	// enforces its own overall invocation deadline across initial generation
	// load, post-open lock reacquisition, and gateway fetch, while preserving
	// signal/caller cancellation.
	ws, err := DiscoverExisting(context.Background(), workDir, env1)
	if err != nil {
		t.Fatalf("DiscoverExisting: %v", err)
	}
	defer ws.Close()
	curGen, err := ws.CurrentGenerationID()
	if err != nil {
		t.Fatalf("CurrentGenerationID: %v", err)
	}

	testAWSHelperTimeout.Store(int64(150 * time.Millisecond))
	t.Cleanup(func() { testAWSHelperTimeout.Store(0) })

	// 3a. Exclusive lock already held before helper startup (initial generation load).
	exLock, err := ws.LockExclusive()
	if err != nil {
		t.Fatalf("LockExclusive: %v", err)
	}
	start := time.Now()
	_, err = ReadAWSCredentialProcess(
		context.Background(),
		ws.Path,
		curGen,
		SessionOptions{Getenv: env1Selected, Now: gw1.Now},
	)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) ||
		!strings.Contains(err.Error(), "timed out waiting for workspace lock") ||
		!strings.Contains(err.Error(), "concurrent gw command") {
		_ = exLock.Unlock()
		t.Fatalf("initial lock contention with context.Background(): err=%v", err)
	}
	if elapsed > 3*time.Second {
		_ = exLock.Unlock()
		t.Fatalf("helper took too long to time out on held lock: %s", elapsed)
	}

	// 3b. Signal/caller cancellation on a deadline-free context while waiting on lock.
	testAWSHelperTimeout.Store(0)
	sigCtx, sigCancel := context.WithCancel(context.Background())
	time.AfterFunc(30*time.Millisecond, sigCancel)
	_, err = ReadAWSCredentialProcess(
		sigCtx,
		ws.Path,
		curGen,
		SessionOptions{Getenv: env1Selected, Now: gw1.Now},
	)
	_ = exLock.Unlock()
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on signal cancellation, got %v", err)
	}

	// 3c. Gateway credential fetch stalling past the helper's overall deadline.
	testAWSHelperTimeout.Store(int64(600 * time.Millisecond))
	gw1.mu.Lock()
	gw1.awsHandler = func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}
	gw1.mu.Unlock()
	_, err = ReadAWSCredentialProcess(
		context.Background(),
		ws.Path,
		curGen,
		SessionOptions{Getenv: env1Selected, Now: gw1.Now},
	)
	testAWSHelperTimeout.Store(0)
	if !errors.Is(err, context.DeadlineExceeded) ||
		!strings.Contains(err.Error(), "timed out fetching AWS credentials") {
		t.Fatalf("stalled fetch with context.Background(): err=%v", err)
	}

	// 3d. Stalled renewal HTTP request exhausting the helper deadline reports a
	// renewal/gateway timeout (not workspace lock contention), while explicit
	// caller cancellation during renewal still surfaces context.Canceled.
	gw1.Advance(25 * time.Hour)
	gw1.mu.Lock()
	gw1.renewHandler = func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}
	gw1.mu.Unlock()
	renewBefore := gw1.renewHits.Load()
	testAWSHelperTimeout.Store(int64(600 * time.Millisecond))
	_, err = ReadAWSCredentialProcess(
		context.Background(),
		ws.Path,
		curGen,
		SessionOptions{Getenv: env1Selected, Now: gw1.Now},
	)
	testAWSHelperTimeout.Store(0)
	if gw1.renewHits.Load() <= renewBefore {
		t.Fatal("expected renewal request to reach /gw/v1/renew")
	}
	if !errors.Is(err, context.DeadlineExceeded) ||
		!strings.Contains(err.Error(), "timed out renewing client certificate") ||
		!strings.Contains(err.Error(), "check gateway connectivity and retry") ||
		strings.Contains(err.Error(), "workspace lock") {
		t.Fatalf("stalled renewal with context.Background(): err=%v", err)
	}

	renewSigCtx, renewSigCancel := context.WithCancel(context.Background())
	gw1.mu.Lock()
	gw1.renewHandler = func(w http.ResponseWriter, r *http.Request) {
		renewSigCancel()
		<-r.Context().Done()
	}
	gw1.mu.Unlock()
	_, err = ReadAWSCredentialProcess(
		renewSigCtx,
		ws.Path,
		curGen,
		SessionOptions{Getenv: env1Selected, Now: gw1.Now},
	)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on cancellation during renewal, got %v", err)
	}

	// Fast advisory renewal failure (budget still remaining) falls back to the
	// still-valid leaf certificate and vends credentials normally.
	gw1.mu.Lock()
	gw1.renewHandler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"code":"unavailable","message":"temporary"}}`))
	}
	gw1.awsHandler = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body, _ := (aws.Credentials{
			AccessKeyID:     "ASIAGATEWAYRENEWFALLBACK",
			SecretAccessKey: secret.New("secret"),
			Token:           secret.New("token"),
			Expiration:      gw1.Now().Add(15 * time.Minute),
		}).MarshalWireJSON()
		_, _ = w.Write(body)
	}
	gw1.mu.Unlock()
	fallbackCreds, err := ReadAWSCredentialProcess(
		context.Background(),
		ws.Path,
		curGen,
		SessionOptions{Getenv: env1Selected, Now: gw1.Now},
	)
	if err != nil || fallbackCreds.AccessKeyID != "ASIAGATEWAYRENEWFALLBACK" {
		t.Fatalf("advisory renewal failure with budget remaining should still vend: creds=%+v err=%v", fallbackCreds, err)
	}
}

func TestAWSConflictDecodesAtResponseLimit(t *testing.T) {
	candidates := make([]AWSSelection, 64)
	for i := range candidates {
		candidates[i] = AWSSelection{
			Target: fmt.Sprintf("objects@arn:aws:s3:::example-bucket/%s%02d", strings.Repeat("a", 470), i), SourceIP: "93.184.216.10",
		}
	}
	encode := func(message string) []byte {
		t.Helper()
		body, err := json.Marshal(map[string]any{"error": map[string]any{
			"code": "aws_target_required", "message": message,
			"candidates": candidates, "omitted_candidates": 448,
		}})
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	body := encode(strings.Repeat("x", maxControlResponseBytes-len(encode(""))))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write(body)
	}))
	defer server.Close()
	s := GatewaySession{HTTPClient: server.Client()}
	s.Endpoint.Origin.Canonical = server.URL
	_, err := s.fetchAWSCredentials(t.Context(), AWSSelection{})
	if err == nil {
		t.Fatal("expected a target conflict")
	}
	for _, want := range []string{"GW_AWS_TARGET", candidates[0].Target, candidates[63].Target, "gw caps", "448 more choices"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("decoded conflict is missing %q", want)
		}
	}
}

func TestAWSConfigOnlyContainsGatewayProcess(t *testing.T) {
	if got := awsConfigContent(""); got != "[default]\n" {
		t.Fatalf("no selection config: %q", got)
	}
	process := "/usr/bin/env '/fixture/helper' 'team'"
	if got := awsConfigContent(process); got != "[default]\ncredential_process = "+process+"\n" {
		t.Fatalf("config: %q", got)
	}
}

func TestAWSWiringHomePreservation(t *testing.T) {
	parent := []string{
		"HOME=/caller/home",
		"AWS_ACCESS_KEY_ID=ambient",
		"AMAZON_ACCESS_KEY_ID=ambient-amzn",
		"AMAZON_SECRET_ACCESS_KEY=ambient-amzn-secret",
		"AMAZON_SESSION_TOKEN=ambient-amzn-token",
		"AWS_PROFILE=ambient",
		"AWS_SDK_CONFIG_OPT_OUT=1",
		"AWS_SDK_LOAD_CONFIG=0",
		"AWS_CONFIG_FILE=/ambient/config",
		"AWS_CREDENTIAL_PROFILES_FILE=/ambient/java-creds",
		"KEEP=1",
	}
	for _, tc := range []struct {
		name       string
		wiring     AWSWiring
		wantHome   string
		wantConfig string
	}{
		{"generic-helper", AWSWiring{configPath: "/gw/aws-config"}, "/caller/home", "/gw/aws-config"},
		{"generic-offline", offlineAWSWiring(false), "/caller/home", "/dev/null"},
		{"isolated-helper", AWSWiring{configPath: "/gw/aws-config", home: "/gw/aws-home"}, "/gw/aws-home", "/gw/aws-config"},
		{"isolated-offline", offlineAWSWiring(true), "/proc/self/fd", "/dev/null"},
	} {
		got := tc.wiring.Environ(parent)
		joined := strings.Join(got, "\n")
		for _, want := range []string{
			"HOME=" + tc.wantHome,
			"AWS_CONFIG_FILE=" + tc.wantConfig,
			"AWS_SHARED_CREDENTIALS_FILE=/dev/null",
			"AWS_CREDENTIAL_PROFILES_FILE=/dev/null",
			"AWS_SDK_LOAD_CONFIG=1",
			"BOTO_CONFIG=/dev/null",
			"AWS_EC2_METADATA_DISABLED=true",
			"KEEP=1",
		} {
			if !strings.Contains(joined, want) {
				t.Fatalf("%s: missing %q in %v", tc.name, want, got)
			}
		}
		for _, forbidden := range []string{
			"AWS_ACCESS_KEY_ID=",
			"AMAZON_ACCESS_KEY_ID=",
			"AMAZON_SECRET_ACCESS_KEY=",
			"AMAZON_SESSION_TOKEN=",
			"AWS_PROFILE=",
			"AWS_SDK_CONFIG_OPT_OUT=",
			"AWS_SDK_LOAD_CONFIG=0",
			"AWS_CONFIG_FILE=/ambient/config",
			"AWS_CREDENTIAL_PROFILES_FILE=/ambient/java-creds",
		} {
			if strings.Contains(joined, forbidden) {
				t.Fatalf("%s: retained %q in %v", tc.name, forbidden, got)
			}
		}
	}
}
