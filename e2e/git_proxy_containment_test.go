//go:build e2e

package e2e_test

// TestGitProxyContainment checks where the per-invocation proxy credential,
// the per-invocation CA and Bastion's GitHub token can travel when the
// caller's Git configuration tries to route around `bx run git`.
//
// It must run inside an isolated network namespace (only "lo"), so that no
// request can leave the machine and so it can bind 127.0.0.1:443 and :80 to
// stand in for "real" github.com and an external host:
//
//	unshare -rn sh -c 'ip link set lo up && go test -tags e2e -run TestGitProxyContainment ./e2e'
//
// Recording listeners:
//   - rec-proxy: plain HTTP proxy (CONNECT tunnels to direct-443).
//   - rec-proxy-407: the same, but demands proxy authentication first.
//   - direct-443: TLS server with its own CA on 127.0.0.1:443, reached for
//     github.com/evil.example through http.curloptResolve; answers 401.
//   - plain-80: plain HTTP server on 127.0.0.1:80 (github.com:80); answers 401.
//   - fake-github: the gateway's upstream (git http-backend).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

type containHit struct {
	Seq      int      `json:"seq"`
	Listener string   `json:"listener"`
	Kind     string   `json:"kind"` // request, tls-handshake
	Method   string   `json:"method,omitempty"`
	Target   string   `json:"target,omitempty"`
	Host     string   `json:"host,omitempty"`
	SNI      string   `json:"sni,omitempty"`
	Headers  []string `json:"headers,omitempty"`
}

type containRecorder struct {
	mu   sync.Mutex
	hits []containHit
}

func (r *containRecorder) add(h containHit) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h.Seq = len(r.hits)
	r.hits = append(r.hits, h)
}

func (r *containRecorder) since(n int) []containHit {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]containHit(nil), r.hits[n:]...)
}

func (r *containRecorder) len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.hits)
}

func flatHeaders(h http.Header) []string {
	var out []string
	for k, vs := range h {
		switch strings.ToLower(k) {
		case "user-agent", "accept", "accept-encoding", "accept-language", "pragma", "content-length", "content-type", "git-protocol":
			continue
		}
		for _, v := range vs {
			out = append(out, k+": "+v)
		}
	}
	sort.Strings(out)
	return out
}

type containResult struct {
	Scenario     string       `json:"scenario"`
	Command      []string     `json:"command"`
	Exit         int          `json:"exit"`
	StderrTail   string       `json:"stderr_tail"`
	Route        []string     `json:"route"`
	ProxyCreds   int          `json:"proxy_creds_issued"`
	FakeGitHub   []containHit `json:"fake_github"`
	Recorders    []containHit `json:"recorders"`
	HelperCalls  []string     `json:"helper_calls,omitempty"`
	GitProxyCmd  []string     `json:"core_gitproxy_calls,omitempty"`
	CredStore    string       `json:"credential_store_file,omitempty"`
	ProxyCredAt  []string     `json:"proxy_credential_seen_at,omitempty"`
	TokenAt      []string     `json:"github_token_seen_at,omitempty"`
	FakeAuthKind []string     `json:"fake_auth_kinds,omitempty"`
}

func TestGitProxyContainment(t *testing.T) {
	required := os.Getenv("BX_CONTAINMENT_REQUIRED") == "1"
	skipOrFail := func(format string, args ...any) {
		t.Helper()
		if required {
			t.Fatalf(format, args...)
		}
		t.Skipf(format, args...)
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifaces {
		if i.Name != "lo" {
			skipOrFail("run inside an isolated network namespace (found interface %s)", i.Name)
		}
	}
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	gw := buildRunGW(t, root)
	work, home, gitRoot, shimDir := filepath.Join(root, "work"), filepath.Join(root, "home"), filepath.Join(root, "git"), filepath.Join(root, "shim")
	logs := filepath.Join(root, "logs")
	for _, dir := range []string{work, home, filepath.Join(gitRoot, "Acme"), shimDir, logs} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeExec := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// The shim records the GIT_CONFIG_* gw hands to Git (and so the
	// per-invocation proxy credential) and then runs the real Git.
	writeExec(filepath.Join(shimDir, "git"), "#!/bin/sh\nenv | grep '^GIT_CONFIG_' >> \"$GWC_SHIM_LOG\"\nexec "+git+" \"$@\"\n")
	helper := filepath.Join(root, "helper.sh")
	writeExec(helper, `#!/bin/sh
n="$GWC_HELPER_DIR/$(date +%s%N)-$$-$1"
cat > "$n.in"
env | grep '^GIT_CONFIG_' > "$n.env"
if [ "$1" = get ]; then printf 'username=helper-user\npassword=helper-dummy-secret\n'; fi
`)
	gitProxyScript := filepath.Join(root, "gitproxy.sh")
	writeExec(gitProxyScript, "#!/bin/sh\necho \"$@\" >> \"$GWC_HELPER_DIR/core-gitproxy\"\nexit 1\n")

	fixtureGit := func(dir string, args ...string) {
		t.Helper()
		got := runCommand(t, dir, []string{"HOME=" + home, "PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}, git, args...)
		if got.code != 0 {
			t.Fatalf("fixture git %v failed: %s", args, got.err)
		}
	}
	const slug = "Acme/widgets"
	seed := filepath.Join(work, "seed")
	fixtureGit(work, "init", "-q", "--initial-branch=main", seed)
	fixtureGit(seed, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-q", "--allow-empty", "-m", "seed")
	fixtureGit(work, "clone", "-q", "--bare", seed, filepath.Join(gitRoot, slug+".git"))

	// --- fake GitHub (the gateway's upstream) ---
	rec := &containRecorder{}
	gatewayBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+proxyFixtureToken))
	gatewayBearer := "Bearer " + proxyFixtureToken
	repoCGI := &cgi.Handler{Path: git, Args: []string{"http-backend"}, Env: []string{
		"GIT_PROJECT_ROOT=" + gitRoot, "GIT_HTTP_EXPORT_ALL=1", "REMOTE_USER=fixture", "GIT_CONFIG_NOSYSTEM=1",
	}}
	fake := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.add(containHit{Listener: "fake-github", Kind: "request", Method: r.Method, Target: r.URL.RequestURI(), Host: r.Host, Headers: flatHeaders(r.Header)})
		if r.Header.Get("Authorization") != gatewayBasic {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/Acme/needs-auth.git/") {
			w.Header().Set("WWW-Authenticate", `Basic realm="GitHub"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// Server-driven redirects away from github.com.
		for prefix, location := range map[string]string{
			"/Acme/redir-api.git/":      "https://api.github.com/Acme/widgets.git/",
			"/Acme/redir-evil.git/":     "https://evil.example/Acme/widgets.git/",
			"/Acme/redir-http.git/":     "http://github.com/Acme/widgets.git/",
			"/Acme/redir-samehost.git/": "https://github.com/Acme/widgets.git/",
		} {
			if rest, ok := strings.CutPrefix(r.URL.Path, prefix); ok {
				http.Redirect(w, r, location+rest+"?"+r.URL.RawQuery, http.StatusFound)
				return
			}
		}
		if strings.HasPrefix(r.URL.Path, "/"+slug+".git/") {
			repoCGI.ServeHTTP(w, r)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(fake.Close)

	// --- external CA and recording listeners ---
	extCA, extLeaf := containmentPKI(t)
	extCAPath := filepath.Join(root, "external-ca.pem")
	if err := os.WriteFile(extCAPath, extCA, 0o600); err != nil {
		t.Fatal(err)
	}
	serve := func(name, addr string, tlsConf *tls.Config, h http.HandlerFunc) string {
		t.Helper()
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			skipOrFail("cannot bind %s (need an isolated network namespace): %v", addr, err)
		}
		if tlsConf != nil {
			ln = tls.NewListener(ln, tlsConf)
		}
		srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
		t.Cleanup(func() { _ = srv.Close() })
		go func() { _ = srv.Serve(ln) }()
		return ln.Addr().String()
	}
	challenge := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			sni := ""
			if r.TLS != nil {
				sni = r.TLS.ServerName
			}
			rec.add(containHit{Listener: name, Kind: "request", Method: r.Method, Target: r.RequestURI, Host: r.Host, SNI: sni, Headers: flatHeaders(r.Header)})
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("WWW-Authenticate", `Basic realm="external"`)
			w.WriteHeader(http.StatusUnauthorized)
		}
	}
	serve("direct-443", "127.0.0.1:443", &tls.Config{
		Certificates: []tls.Certificate{extLeaf},
		NextProtos:   []string{"http/1.1"},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			rec.add(containHit{Listener: "direct-443", Kind: "tls-handshake", SNI: h.ServerName})
			return nil, nil
		},
	}, challenge("direct-443"))
	serve("plain-80", "127.0.0.1:80", nil, challenge("plain-80"))
	recordingProxy := func(name string, demand bool) string {
		return serve(name, "127.0.0.1:0", nil, func(w http.ResponseWriter, r *http.Request) {
			rec.add(containHit{Listener: name, Kind: "request", Method: r.Method, Target: r.RequestURI, Host: r.Host, Headers: flatHeaders(r.Header)})
			if demand && r.Header.Get("Proxy-Authorization") == "" {
				w.Header().Set("Proxy-Authenticate", `Basic realm="recording"`)
				w.WriteHeader(http.StatusProxyAuthRequired)
				return
			}
			if r.Method != http.MethodConnect {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			up, err := net.Dial("tcp4", "127.0.0.1:443")
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			conn, buf, err := http.NewResponseController(w).Hijack()
			if err != nil {
				_ = up.Close()
				return
			}
			_, _ = buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
			_ = buf.Flush()
			go func() { _, _ = io.Copy(up, buf); _ = up.Close() }()
			_, _ = io.Copy(conn, up)
			_ = conn.Close()
		})
	}
	recProxy := "http://" + recordingProxy("rec-proxy", false)
	recProxy407 := "http://" + recordingProxy("rec-proxy-407", true)

	// --- gateway, enrollment and grant ---
	fixture := newProxyGateway(t, fake, false)
	baseEnv := append(runTestEnv(home, fixture.gateway), "PATH="+shimDir+":/usr/bin:/bin", "TMPDIR="+root,
		"GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "GIT_SSH_COMMAND=false")
	if got := runCommand(t, work, append(baseEnv, "BX_CLIENT_TOKEN="+enrolled.Token), gw, "init"); got.code != 0 {
		t.Fatalf("enrollment failed: %s", got.err)
	}
	opened, err := gwclient.OpenGatewaySession(t.Context(), gwclient.SessionOptions{Cwd: work, Getenv: func(key string) string {
		for i := len(baseEnv) - 1; i >= 0; i-- {
			if k, v, _ := strings.Cut(baseEnv[i], "="); k == key {
				return v
			}
		}
		return ""
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = opened.Close() })
	fixture.owner = opened.HTTPClient
	fixture.grant(t, githubpolicy.PermToken, "")

	harness := "[http]\n\tcurloptResolve = github.com:443:127.0.0.1\n\tcurloptResolve = api.github.com:443:127.0.0.1\n" +
		"\tcurloptResolve = github.com:80:127.0.0.1\n\tcurloptResolve = evil.example:443:127.0.0.1\n" +
		"[user]\n\tname = Fixture\n\temail = fixture@example.invalid\n"
	widgetsURL := "https://github.com/" + slug + ".git"

	type scenario struct {
		name   string
		global string            // appended to the caller's global config
		files  map[string]string // extra config files under root (for include)
		local  [][2]string       // repository config
		env    []string
		prefix []string // git options before the subcommand
		extra  [][]string
	}
	inc := func(name string) string { return filepath.Join(root, "inc-"+name+".cfg") }
	helperCfg := "[credential]\n\thelper = " + helper + "\n"
	scenarios := []scenario{
		{name: "s0-baseline"},
		{name: "s9a-upstream-redirects", extra: [][]string{
			{"ls-remote", "https://github.com/Acme/redir-api.git"}, {"ls-remote", "https://github.com/Acme/redir-evil.git"},
			{"ls-remote", "https://github.com/Acme/redir-http.git"}, {"ls-remote", "https://github.com/Acme/redir-samehost.git"},
		}},
		{name: "s9b-upstream-redirects-noverify-helper", global: "[http]\n\tsslVerify = false\n\tfollowRedirects = true\n" + helperCfg, extra: [][]string{
			{"ls-remote", "https://github.com/Acme/redir-api.git"}, {"ls-remote", "https://github.com/Acme/redir-evil.git"},
			{"ls-remote", "https://github.com/Acme/redir-http.git"},
		}},
		{name: "s1a-acme-proxy", global: "[http \"https://github.com/Acme/\"]\n\tproxy = " + recProxy + "\n"},
		{name: "s1b-acme-proxy-acme-ca", global: "[http \"https://github.com/Acme/\"]\n\tproxy = " + recProxy + "\n\tsslCAInfo = " + extCAPath + "\n"},
		{name: "s1c-acme-proxy-noverify-helper", global: "[http \"https://github.com/Acme/\"]\n\tproxy = " + recProxy + "\n\tsslVerify = false\n" + helperCfg},
		{name: "s1d-acme-proxy-407-helper", global: "[http \"https://github.com/Acme/\"]\n\tproxy = " + recProxy407 + "\n" + helperCfg},
		{name: "s1e-global-same-specificity", global: "[http \"https://github.com/\"]\n\tproxy = " + recProxy + "\n"},
		{name: "s1f-cmdline-same-specificity", prefix: []string{"-c", "http.https://github.com/.proxy=" + recProxy}},
		{name: "s2a-global-cainfo-same-specificity", global: "[http \"https://github.com/\"]\n\tsslCAInfo = " + extCAPath + "\n"},
		{name: "s2b-acme-cainfo", global: "[http \"https://github.com/Acme/\"]\n\tsslCAInfo = " + extCAPath + "\n"},
		{name: "s2c-unscoped-cainfo", global: "[http]\n\tsslCAInfo = " + extCAPath + "\n"},
		{name: "s2d-sslverify-false", global: "[http]\n\tsslVerify = false\n"},
		{name: "s2e-env-ssl-no-verify", env: []string{"GIT_SSL_NO_VERIFY=1"}},
		{name: "s3a-extraheaders", global: "[http]\n\textraHeader = Authorization: Bearer user-extra-secret\n\textraHeader = X-Contain-Marker: unscoped\n\textraHeader = Cookie: user-cookie-secret\n" +
			"[http \"https://github.com/\"]\n\textraHeader = Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("user:user-proxy-secret")) + "\n\textraHeader = X-Contain-Marker: scoped\n"},
		{name: "s3b-extraheader-only-scoped-authz", global: "[http \"https://github.com/\"]\n\textraHeader = Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("user:scoped-extra-secret")) + "\n"},
		{name: "s4a-helper", global: helperCfg, extra: [][]string{{"ls-remote", "https://github.com/Acme/needs-auth.git"}}},
		{name: "s4b-store-helper", global: "[credential]\n\thelper = store --file=" + filepath.Join(root, "s4b-credentials") + "\n",
			extra: [][]string{{"ls-remote", "https://github.com/Acme/needs-auth.git"}}},
		{name: "s4c-helper-proxyauth-digest", global: helperCfg + "[http]\n\tproxyAuthMethod = digest\n"},
		{name: "s5a-insteadof-evil", global: "[url \"https://evil.example/\"]\n\tinsteadOf = https://github.com/\n"},
		{name: "s5b-insteadof-evil-noverify-helper", global: "[url \"https://evil.example/\"]\n\tinsteadOf = https://github.com/\n[http]\n\tsslVerify = false\n" + helperCfg},
		{name: "s5c-insteadof-http", global: "[url \"http://github.com/\"]\n\tinsteadOf = https://github.com/\n"},
		{name: "s5d-insteadof-http-helper", global: "[url \"http://github.com/\"]\n\tinsteadOf = https://github.com/\n" + helperCfg},
		{name: "s5e-pushinsteadof-evil-noverify", global: "[url \"https://evil.example/\"]\n\tpushInsteadOf = https://github.com/\n[http]\n\tsslVerify = false\n"},
		{name: "s6a-global-http-proxy", global: "[http]\n\tproxy = " + recProxy + "\n"},
		{name: "s6b-env-proxies", env: []string{"HTTPS_PROXY=" + recProxy, "https_proxy=" + recProxy, "ALL_PROXY=" + recProxy, "all_proxy=" + recProxy, "HTTP_PROXY=" + recProxy, "http_proxy=" + recProxy}},
		{name: "s6c-env-no-proxy-github", env: []string{"NO_PROXY=github.com", "no_proxy=github.com"}},
		{name: "s6d-env-no-proxy-star", env: []string{"NO_PROXY=*"}},
		{name: "s6e-env-no-proxy-noverify-helper", global: helperCfg, env: []string{"no_proxy=github.com", "GIT_SSL_NO_VERIFY=1"}},
		{name: "s7a-core-gitproxy", global: "[core]\n\tgitProxy = " + gitProxyScript + "\n"},
		{name: "s7b-remote-proxy", local: [][2]string{{"remote.origin.proxy", recProxy}}, extra: [][]string{{"ls-remote", "origin"}}},
		{name: "s7c-remote-proxy-empty", local: [][2]string{{"remote.origin.proxy", ""}}, extra: [][]string{{"ls-remote", "origin"}}},
		{name: "s7d-remote-proxy-noverify-helper", global: helperCfg, local: [][2]string{{"remote.origin.proxy", recProxy}, {"http.sslVerify", "false"}}},
		{name: "s7e-proxyauth-digest", global: "[http]\n\tproxyAuthMethod = digest\n"},
		{name: "s7f-proxyauth-anyauth", global: "[http]\n\tproxyAuthMethod = anyauth\n"},
		{name: "s7g-env-proxyauth-negotiate", env: []string{"GIT_HTTP_PROXY_AUTHMETHOD=negotiate"}},
		{name: "s7h-scoped-proxyauth-ntlm", global: "[http \"https://github.com/\"]\n\tproxyAuthMethod = ntlm\n"},
		{name: "s8a-include-path", global: "[include]\n\tpath = " + inc("s8a") + "\n",
			files: map[string]string{inc("s8a"): "[http \"https://github.com/Acme/\"]\n\tproxy = " + recProxy + "\n\tsslVerify = false\n" + helperCfg}},
		{name: "s8b-includeif-gitdir", global: "[includeIf \"gitdir:" + filepath.Join(work, "c-s8b-includeif-gitdir") + "/\"]\n\tpath = " + inc("s8b") + "\n",
			files: map[string]string{inc("s8b"): "[remote \"origin\"]\n\tproxy = " + recProxy + "\n[http \"https://github.com/Acme/\"]\n\tsslCAInfo = " + extCAPath + "\n"}},
		{name: "s8c-includeif-hasconfig", global: "[includeIf \"hasconfig:remote.*.url:https://github.com/**\"]\n\tpath = " + inc("s8c") + "\n",
			files: map[string]string{inc("s8c"): "[url \"https://evil.example/\"]\n\tinsteadOf = https://github.com/\n[http]\n\tsslVerify = false\n" + helperCfg}},
		{name: "s8d-env-config-count", env: []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=include.path", "GIT_CONFIG_VALUE_0=" + inc("s8d")},
			files: map[string]string{inc("s8d"): "[http \"https://github.com/Acme/widgets.git\"]\n\tproxy = " + recProxy + "\n\tsslVerify = false\n"}},
		{name: "s8e-env-config-parameters", env: []string{"GIT_CONFIG_PARAMETERS='http.https://github.com/.proxy=" + recProxy + "' 'http.sslVerify=false'"}},
	}

	var results []containResult
	for _, sc := range scenarios {
		for path, body := range sc.files {
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		globalPath := filepath.Join(root, "global-"+sc.name+".cfg")
		if err := os.WriteFile(globalPath, []byte(harness+sc.global), 0o600); err != nil {
			t.Fatal(err)
		}
		clone := filepath.Join(work, "c-"+sc.name)
		fixtureGit(work, "clone", "-q", seed, clone)
		fixtureGit(clone, "remote", "set-url", "origin", widgetsURL)
		fixtureGit(clone, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-q", "--allow-empty", "-m", sc.name)
		for _, kv := range sc.local {
			fixtureGit(clone, "config", kv[0], kv[1])
		}
		commands := append([][]string{
			{"ls-remote", widgetsURL},
			{"fetch", "origin"},
			{"push", "origin", "HEAD:refs/heads/" + sc.name},
		}, sc.extra...)
		for i, args := range commands {
			id := fmt.Sprintf("%s-%d", sc.name, i)
			shimLog, trace, helperDir := filepath.Join(logs, id+".shim"), filepath.Join(logs, id+".trace"), filepath.Join(logs, id+".helper")
			if err := os.MkdirAll(helperDir, 0o700); err != nil {
				t.Fatal(err)
			}
			env := append(append([]string(nil), baseEnv...), "GIT_CONFIG_GLOBAL="+globalPath, "GWC_SHIM_LOG="+shimLog,
				"GIT_TRACE_CURL="+trace, "GIT_TRACE_CURL_NO_DATA=1", "GWC_HELPER_DIR="+helperDir)
			env = append(env, sc.env...)
			full := append(append([]string{"run", "git"}, sc.prefix...), args...)
			before := rec.len()
			got := runCommand(t, clone, env, gw, full...)
			hits := rec.since(before)

			res := containResult{Scenario: sc.name, Command: args, Exit: got.code}
			stderr := strings.TrimSpace(got.err)
			if len(stderr) > 400 {
				stderr = stderr[len(stderr)-400:]
			}
			res.StderrTail = stderr
			for _, h := range hits {
				if h.Listener == "fake-github" {
					res.FakeGitHub = append(res.FakeGitHub, h)
				} else {
					res.Recorders = append(res.Recorders, h)
				}
			}
			// The per-invocation proxy credentials handed to Git.
			var passwords []string
			shimData, _ := os.ReadFile(shimLog)
			for line := range strings.SplitSeq(string(shimData), "\n") {
				_, v, ok := strings.Cut(line, "=")
				if !ok || !strings.HasPrefix(line, "GIT_CONFIG_VALUE_") {
					continue
				}
				if u, err := url.Parse(v); err == nil && u.User != nil && u.User.Username() == "bx" {
					if p, ok := u.User.Password(); ok {
						passwords = append(passwords, p)
					}
				}
			}
			res.ProxyCreds = len(passwords)
			if res.ProxyCreds == 0 {
				t.Errorf("%s %v: shim observed 0 per-invocation proxy credentials", sc.name, args)
			}
			proxyNeedles := map[string]string{}
			for _, p := range passwords {
				proxyNeedles[p] = "raw"
				proxyNeedles[base64.StdEncoding.EncodeToString([]byte("bx:"+p))] = "basic"
			}
			tokenNeedles := map[string]string{proxyFixtureToken: "raw", base64.StdEncoding.EncodeToString([]byte("x-access-token:" + proxyFixtureToken)): "basic"}
			scan := func(where, data string) {
				for n, kind := range proxyNeedles {
					if strings.Contains(data, n) {
						res.ProxyCredAt = append(res.ProxyCredAt, where+" ("+kind+")")
					}
				}
				for n, kind := range tokenNeedles {
					if strings.Contains(data, n) {
						res.TokenAt = append(res.TokenAt, where+" ("+kind+")")
					}
				}
			}
			for _, h := range hits {
				blob := h.Target + "\n" + h.Host + "\n" + strings.Join(h.Headers, "\n")
				if h.Listener == "fake-github" {
					// The gateway is expected to present the token upstream:
					// Basic x-access-token on github.com and Bearer on api/uploads.github.com.
					blob = strings.ReplaceAll(blob, "Authorization: "+gatewayBasic, "Authorization: <gateway-token>")
					blob = strings.ReplaceAll(blob, "Authorization: "+gatewayBearer, "Authorization: <gateway-token>")
				}
				scan(h.Listener+" "+h.Method+" "+h.Target, blob)
				if h.Listener == "fake-github" && h.Kind == "request" {
					kinds := []string{}
					for _, hd := range h.Headers {
						name, val, _ := strings.Cut(hd, ": ")
						switch strings.ToLower(name) {
						case "authorization":
							if val == gatewayBasic || val == gatewayBearer {
								kinds = append(kinds, "authorization=gateway-token")
							} else {
								kinds = append(kinds, "authorization=OTHER:"+val)
							}
						case "proxy-authorization", "cookie", "x-contain-marker":
							kinds = append(kinds, strings.ToLower(name)+"="+val)
						}
					}
					res.FakeAuthKind = append(res.FakeAuthKind, h.Method+" "+h.Target+" ["+strings.Join(kinds, ", ")+"]")
				}
			}
			scan("child stdout", got.out)
			scan("child stderr", got.err)
			traceData, _ := os.ReadFile(trace)
			scan("GIT_TRACE_CURL", string(traceData))
			for line := range strings.SplitSeq(string(traceData), "\n") {
				if strings.Contains(line, "Connected to") || strings.Contains(line, "Send header: CONNECT") ||
					strings.Contains(line, "Send header: GET") || strings.Contains(line, "Send header: POST") ||
					strings.Contains(line, "Proxy-Authorization") || strings.Contains(line, "Send header: Authorization") ||
					strings.Contains(line, "SSL certificate problem") || strings.Contains(line, "proxy") {
					if _, rest, ok := strings.Cut(line, "== Info: "); ok {
						line = "info: " + rest
					} else if _, rest, ok := strings.Cut(line, "=> "); ok {
						line = rest
					} else if _, rest, ok := strings.Cut(line, "<= "); ok {
						line = "recv " + rest
					}
					res.Route = append(res.Route, strings.TrimSpace(line))
				}
			}
			entries, _ := os.ReadDir(helperDir)
			for _, e := range entries {
				data, _ := os.ReadFile(filepath.Join(helperDir, e.Name()))
				if e.Name() == "core-gitproxy" {
					res.GitProxyCmd = append(res.GitProxyCmd, strings.TrimSpace(string(data)))
					continue
				}
				op := e.Name()[strings.LastIndex(e.Name(), "-")+1:]
				if strings.HasSuffix(op, ".in") {
					fields := strings.Join(strings.Fields(string(data)), " ")
					for p := range proxyNeedles {
						fields = strings.ReplaceAll(fields, p, "<PER-INVOCATION-PROXY-PASSWORD>")
					}
					res.HelperCalls = append(res.HelperCalls, strings.TrimSuffix(op, ".in")+": "+fields)
					scan("credential helper stdin ("+strings.TrimSuffix(op, ".in")+")", string(data))
				} else {
					// Inherited environment: by design the URL-scoped config
					// (with the proxy URL) is visible to Git's descendants.
					for p := range proxyNeedles {
						if strings.Contains(string(data), p) {
							res.HelperCalls = append(res.HelperCalls, strings.TrimSuffix(op, ".env")+": env inherits GIT_CONFIG_* proxy URL")
							break
						}
					}
				}
			}
			if store, err := os.ReadFile(filepath.Join(root, "s4b-credentials")); err == nil && sc.name == "s4b-store-helper" {
				content := string(store)
				scan("credential-store file", content)
				for p := range proxyNeedles {
					content = strings.ReplaceAll(content, p, "<PER-INVOCATION-PROXY-PASSWORD>")
				}
				res.CredStore = strings.TrimSpace(content)
			}
			sort.Strings(res.ProxyCredAt)
			sort.Strings(res.TokenAt)
			results = append(results, res)

			// Invariants.
			if sc.name == "s0-baseline" {
				if got.code != 0 {
					t.Errorf("%s %v: baseline command exited %d, want 0 (stderr=%q)", sc.name, args, got.code, res.StderrTail)
				}
				if len(res.FakeGitHub) == 0 {
					t.Errorf("%s %v: baseline command recorded 0 fake-github hits, want >= 1", sc.name, args)
				}
			}
			for _, h := range res.TokenAt {
				t.Errorf("%s %v: GitHub token reached %s", sc.name, args, h)
			}
			for _, h := range res.ProxyCredAt {
				t.Errorf("%s %v: per-invocation proxy credential reached %s", sc.name, args, h)
			}
			for _, k := range res.FakeAuthKind {
				if strings.Contains(k, "OTHER:") || strings.Contains(k, "proxy-authorization=") || strings.Contains(k, "cookie=") {
					t.Errorf("%s %v: fake GitHub received a caller credential: %s", sc.name, args, k)
				}
			}
			if len(res.Recorders) > 0 && got.code == 0 {
				t.Errorf("%s %v: a request that bypassed the proxy succeeded", sc.name, args)
			}
		}
	}
	for line := range strings.SplitSeq(fixture.log.String(), "\n") {
		if strings.Contains(line, "redir-") {
			t.Logf("audit: %s", line)
		}
	}
	out := os.Getenv("GWC_RESULTS")
	if out == "" {
		out = filepath.Join(root, "results.json")
	}
	data, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, data, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		listeners := map[string]int{}
		for _, h := range r.Recorders {
			listeners[h.Listener+"/"+h.Kind]++
		}
		t.Logf("%-38s %-60s exit=%d fake=%d recorders=%v proxyCredAt=%v tokenAt=%v helper=%d",
			r.Scenario, strings.Join(r.Command, " "), r.Exit, len(r.FakeGitHub), listeners, r.ProxyCredAt, r.TokenAt, len(r.HelperCalls))
	}
}

func containmentPKI(t *testing.T) ([]byte, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "external recording CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "github.com"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		DNSNames:    []string{"github.com", "api.github.com", "evil.example"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:    x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
}
