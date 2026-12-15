package gwclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy"
)

func TestGitHubProxyEnvironmentPreservesGHSettings(t *testing.T) {
	proxy := &ghproxy.Invocation{
		URL: "http://gw:proxy-fixture@127.0.0.1:1234", Token: "dummy",
		Dir: "/invocation", CAPath: "/invocation/root.pem",
	}
	settings := []string{
		"GH_CONFIG_DIR=/config", "XDG_CONFIG_HOME=/xdg-config",
		"XDG_DATA_HOME=/data", "XDG_CACHE_HOME=/cache",
		"GH_PAGER=less", "GH_EDITOR=nano", "GIT_EDITOR=vi", "BROWSER=browser",
		"GH_PROMPT_DISABLED=0", "GH_NO_UPDATE_NOTIFIER=0", "GH_NO_EXTENSION_UPDATE_NOTIFIER=0",
	}
	env := append(append([]string(nil), settings...),
		"GH_TOKEN=caller-fixture", "https_proxy=http://localhost:9000", "NO_PROXY=github.com")
	got, err := GitHubProxyEnvironment(proxy, "gh", env)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range append(settings,
		"HTTPS_PROXY="+proxy.URL, "HTTP_PROXY="+proxy.URL,
		"SSL_CERT_FILE="+proxy.CAPath, "SSL_CERT_DIR="+proxy.Dir, "GH_TOKEN="+proxy.Token,
	) {
		key, want, _ := strings.Cut(entry, "=")
		if value, ok := lookupEnvSlice(got, key); !ok || value != want {
			t.Errorf("%s was lost or changed in the child environment", key)
		}
	}
	for _, key := range []string{"https_proxy", "NO_PROXY"} {
		if _, ok := lookupEnvSlice(got, key); ok {
			t.Errorf("%s can bypass the invocation proxy", key)
		}
	}
	if token, _ := lookupEnvSlice(env, "GH_TOKEN"); token != "caller-fixture" {
		t.Error("the caller's environment was changed")
	}
}

func TestGitHubProxyEnvironmentScopesGitConfig(t *testing.T) {
	proxy := &ghproxy.Invocation{URL: "http://gw:fixture@127.0.0.1:1234", CAPath: "/invocation/root.pem"}
	parent := []string{
		"GIT_HTTP_PROXY_AUTHMETHOD=digest", "GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=credential.helper", "GIT_CONFIG_VALUE_0=cache",
	}
	for _, program := range []string{"git", "gh"} {
		t.Run(program, func(t *testing.T) {
			got, err := GitHubProxyEnvironment(proxy, program, parent)
			if err != nil {
				t.Fatal(err)
			}
			for key, expected := range map[string]string{
				"GIT_HTTP_PROXY_AUTHMETHOD": "basic", "GIT_CONFIG_COUNT": "5",
				"GIT_CONFIG_KEY_0": "credential.helper", "GIT_CONFIG_VALUE_0": "cache",
				"GIT_CONFIG_KEY_1": "http.https://github.com/.proxy", "GIT_CONFIG_VALUE_1": proxy.URL,
				"GIT_CONFIG_KEY_2": "http.https://github.com/.proxyAuthMethod", "GIT_CONFIG_VALUE_2": "basic",
				"GIT_CONFIG_KEY_3": "http.https://github.com/.sslCAInfo", "GIT_CONFIG_VALUE_3": proxy.CAPath,
				"GIT_CONFIG_KEY_4": "credential.http://127.0.0.1:1234.helper", "GIT_CONFIG_VALUE_4": "",
			} {
				if value, ok := lookupEnvSlice(got, key); !ok || value != expected {
					t.Errorf("unexpected Git proxy setting %s", key)
				}
			}
		})
	}
}

func TestWrapAndCleanGitHubProxyBrowserEnv(t *testing.T) {
	proxy := &ghproxy.Invocation{
		URL:    "http://gw:secret-proxy-pass@127.0.0.1:4321",
		Token:  "standin-token",
		Dir:    "/tmp/proxy-dir",
		CAPath: "/tmp/proxy-dir/root.pem",
	}
	orig := []string{
		"PATH=/usr/bin:/bin",
		"GH_BROWSER=/opt/my browser/open --new-tab",
		"BROWSER=firefox --private",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=user.name",
		"GIT_CONFIG_VALUE_0=Tester",
	}
	proxyEnv, err := GitHubProxyEnvironment(proxy, "gh", orig)
	if err != nil {
		t.Fatal(err)
	}
	proxyEnv = append(proxyEnv, "BX_INTERNAL_NATIVE_GH_GIT=1", "BX_INTERNAL_NATIVE_GH=1")
	wrapped := WrapGitHubProxyBrowserEnv(orig, proxyEnv, "/usr/local/bin/bx", proxy.URL)

	ghB, ok := lookupEnvSlice(wrapped, "GH_BROWSER")
	if !ok || !strings.Contains(ghB, GitHubProxyBrowserInternalFlag+" gh") {
		t.Fatalf("wrapped GH_BROWSER = %q, want internal wrapper", ghB)
	}
	envB, ok := lookupEnvSlice(wrapped, "BROWSER")
	if !ok || !strings.Contains(envB, GitHubProxyBrowserInternalFlag+" env") {
		t.Fatalf("wrapped BROWSER = %q, want internal wrapper", envB)
	}

	for _, tc := range []struct {
		which    string
		wantSpec string
	}{
		{"gh", "/opt/my browser/open --new-tab"},
		{"env", "firefox --private"},
	} {
		t.Run(tc.which, func(t *testing.T) {
			spec, clean, ok := CleanGitHubProxyBrowserEnv(wrapped, tc.which)
			if !ok || spec != tc.wantSpec {
				t.Fatalf("CleanGitHubProxyBrowserEnv(%q) = (%q, %v), want (%q, true)", tc.which, spec, ok, tc.wantSpec)
			}
			for _, forbidden := range []string{
				"HTTPS_PROXY", "HTTP_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
				"GH_TOKEN", "GIT_HTTP_PROXY_AUTHMETHOD",
				"BX_INTERNAL_NATIVE_GH_GIT", "BX_INTERNAL_NATIVE_GH",
				envOrigGHBrowser, envOrigBrowser, envProxyHost,
			} {
				if val, present := lookupEnvSlice(clean, forbidden); present {
					t.Errorf("cleaned browser env still contains %s=%q", forbidden, val)
				}
			}
			for _, kv := range clean {
				if strings.Contains(kv, "secret-proxy-pass") || strings.Contains(kv, "127.0.0.1:4321") || strings.Contains(kv, "standin-token") {
					t.Errorf("cleaned browser env leaked proxy material: %q", kv)
				}
			}
			if got, _ := lookupEnvSlice(clean, "GH_BROWSER"); got != "/opt/my browser/open --new-tab" {
				t.Errorf("restored GH_BROWSER = %q", got)
			}
			if got, _ := lookupEnvSlice(clean, "BROWSER"); got != "firefox --private" {
				t.Errorf("restored BROWSER = %q", got)
			}
			// Caller's own GIT_CONFIG entry must survive; proxy entries must be stripped.
			if got, _ := lookupEnvSlice(clean, "GIT_CONFIG_COUNT"); got != "1" {
				t.Errorf("GIT_CONFIG_COUNT = %q, want 1", got)
			}
			if got, _ := lookupEnvSlice(clean, "GIT_CONFIG_KEY_0"); got != "user.name" {
				t.Errorf("GIT_CONFIG_KEY_0 = %q, want user.name", got)
			}
			if got, _ := lookupEnvSlice(clean, "GIT_CONFIG_VALUE_0"); got != "Tester" {
				t.Errorf("GIT_CONFIG_VALUE_0 = %q, want Tester", got)
			}
		})
	}
}

func TestSplitBrowserCommand(t *testing.T) {
	for _, tc := range []struct {
		spec    string
		want    []string
		wantErr bool
	}{
		{spec: `'/my dir/browser' --flag "hello world"`, want: []string{"/my dir/browser", "--flag", "hello world"}},
		{spec: `open\ tool --arg=1`, want: []string{"open tool", "--arg=1"}},
		{spec: `'a'\''b' url`, want: []string{"a'b", "url"}},
		{spec: `"unterminated`, wantErr: true},
		{spec: `   `, wantErr: true},
	} {
		got, err := SplitBrowserCommand(tc.spec)
		if tc.wantErr {
			if err == nil {
				t.Errorf("SplitBrowserCommand(%q) = %v, want error", tc.spec, got)
			}
			continue
		}
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("SplitBrowserCommand(%q) = (%v, %v), want (%v, nil)", tc.spec, got, err, tc.want)
		}
	}
}

// StartNativeGitHubProxy runs in CallModeWrapper so enrollment-expiry warnings
// never land in native gh's stderr.
func TestStartNativeGitHubProxySuppressesExpiryWarnings(t *testing.T) {
	baseNow := time.Now().UTC().Truncate(time.Second).Add(-28 * 24 * time.Hour)
	gw := startTestGateway(t, baseNow)

	workDir := filepath.Join(t.TempDir(), "repo")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	gwDir := filepath.Join(workDir, ".bx")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}

	// Advance clock into the <= 3d enrollment-expiry window while renewing the
	// 7d leaf cert along the way so the certificate remains valid.
	for i := range 4 {
		gw.Advance(6 * 24 * time.Hour)
		s, err := OpenGatewaySession(context.Background(), SessionOptions{
			Cwd:    workDir,
			Mode:   CallModeWrapper,
			Getenv: gw.envNoToken(gwDir),
			Now:    gw.Now,
		})
		if err != nil {
			t.Fatalf("step %d OpenGatewaySession: %v", i, err)
		}
		_ = s.Close()
	}
	gw.Advance(4 * 24 * time.Hour) // total +28d (2d left before 30d enrollment expiry)

	// Control check: CallModeControl emits the enrollment-expiry warning.
	var ctrlWarn bytes.Buffer
	ctrlSess, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:      workDir,
		Mode:     CallModeControl,
		Getenv:   gw.envNoToken(gwDir),
		Now:      gw.Now,
		Warnings: &ctrlWarn,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession(control): %v", err)
	}
	_ = ctrlSess.Close()
	if ctrlWarn.Len() == 0 {
		t.Fatal("expected CallModeControl to emit an enrollment-expiry warning")
	}

	// Native proxy must NOT emit the enrollment-expiry warning even when
	// Warnings is populated (as cliOptions.sessionOptions() does).
	var proxyWarn bytes.Buffer
	proxy, err := StartNativeGitHubProxy(t.Context(), SessionOptions{
		Cwd:      workDir,
		Mode:     CallModeControl, // intentionally set to verify StartNativeGitHubProxy overrides it
		Getenv:   gw.envNoToken(gwDir),
		Now:      gw.Now,
		Warnings: &proxyWarn,
	}, true)
	if err != nil {
		t.Fatalf("StartNativeGitHubProxy: %v", err)
	}
	defer func() { _ = proxy.Close() }()

	// Trigger lazy session opening through the local proxy listener.
	caPEM, err := os.ReadFile(proxy.CAPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	u, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(u),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}
	resp, err := client.Get("https://api.github.com/user")
	if err != nil {
		t.Fatalf("proxy GET: %v", err)
	}
	_ = resp.Body.Close()

	if proxyWarn.Len() != 0 {
		t.Fatalf("StartNativeGitHubProxy wrote enrollment-expiry warning to stderr: %q", proxyWarn.String())
	}
}
