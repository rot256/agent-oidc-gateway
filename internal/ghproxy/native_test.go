package ghproxy

import (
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
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

const standIn = "gh-proxy-test-stand-in"

type native struct {
	t            *testing.T
	gh, git      string
	dir          string
	env          []string
	proxyURL, ca string
}

func startNative(t *testing.T, gateway http.Handler) native {
	t.Helper()
	gh := os.Getenv("GHPROXY_GH")
	if gh == "" {
		t.Skip("set GHPROXY_GH to the gh 2.107.0 binary")
	}
	ca, key, err := testCertificate(nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	leaf, leafKey, err := testCertificate(ca, key, false)
	if err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewUnstartedServer(gateway)
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: leafKey}}}
	origin.StartTLS()
	t.Cleanup(origin.Close)

	connect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || !slices.Contains([]string{"api.github.com:443", "github.com:443", "gateway.test:443"}, r.Host) {
			http.Error(w, "gateway destination refused", http.StatusForbidden)
			return
		}
		tunnel, err := net.Dial("tcp", origin.Listener.Addr().String())
		if err != nil {
			http.Error(w, "gateway listener unavailable", http.StatusBadGateway)
			return
		}
		defer tunnel.Close()
		client, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		if _, err := buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		if err := buf.Flush(); err != nil {
			return
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = io.Copy(tunnel, buf.Reader)
			_ = tunnel.Close()
		}()
		_, _ = io.Copy(client, tunnel)
		_ = client.Close()
		<-done
	}))
	t.Cleanup(connect.Close)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "root.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	askpass := filepath.Join(dir, "askpass")
	if err := os.WriteFile(askpass, []byte("#!/bin/sh\ncase \"$1\" in\n Username*) printf '%s\\n' x-access-token;;\n *) printf '%s\\n' \"$GH_TOKEN\";;\nesac\n"), 0700); err != nil {
		t.Fatal(err)
	}
	git := os.Getenv("GHPROXY_GIT")
	if git == "" {
		git = "/usr/bin/git"
	}
	n := native{
		t: t, gh: gh, git: git, dir: dir, proxyURL: connect.URL, ca: caFile,
		env: []string{
			"PATH=" + filepath.Dir(git) + ":/usr/bin:/bin",
			"HOME=" + dir, "GH_CONFIG_DIR=" + filepath.Join(dir, "gh"), "LC_ALL=C",
			"HTTPS_PROXY=" + connect.URL, "SSL_CERT_FILE=" + caFile, "GIT_SSL_CAINFO=" + caFile,
			"GH_TOKEN=" + standIn, "GH_ENTERPRISE_TOKEN=" + standIn,
			"GH_PROMPT_DISABLED=1", "GH_NO_UPDATE_NOTIFIER=1", "GIT_TERMINAL_PROMPT=0",
			"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_ASKPASS=" + askpass,
		},
	}
	if got := n.must(n.dir, n.gh, "--version"); !strings.HasPrefix(got, "gh version 2.107.0 ") {
		t.Fatalf("expected gh 2.107.0, got %q", got)
	}
	return n
}

func testCertificate(parent *x509.Certificate, signer *ecdsa.PrivateKey, ca bool) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if ca {
		template.SerialNumber = big.NewInt(1)
		template.KeyUsage |= x509.KeyUsageCertSign
		parent, signer = template, key
	} else {
		template.DNSNames = []string{"github.com", "api.github.com", "gateway.test"}
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

func (n native) run(dir, bin string, args ...string) (string, error) {
	n.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env, cmd.Dir = n.env, dir
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (n native) must(dir, bin string, args ...string) string {
	n.t.Helper()
	out, err := n.run(dir, bin, args...)
	n.t.Logf("$ %s %s\n%s", filepath.Base(bin), strings.Join(args, " "), out)
	if err != nil {
		n.t.Fatal(err)
	}
	return out
}

func (n native) denied(dir, bin, hint string, args ...string) {
	n.t.Helper()
	out, err := n.run(dir, bin, args...)
	n.t.Logf("$ %s %s\n%s", filepath.Base(bin), strings.Join(args, " "), out)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || !strings.Contains(out, hint) {
		n.t.Fatalf("expected refusal %q, got %v", hint, err)
	}
}

func mustURL(t *testing.T, value string) *url.URL {
	t.Helper()
	u, err := url.Parse(value)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func testGateway(t *testing.T, slug, node, token, api, git string, transport http.RoundTripper) *proxy {
	t.Helper()
	s, err := loadSchema()
	if err != nil {
		t.Fatal(err)
	}
	target, err := githubpolicy.ParseRepoTarget(slug)
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{
		standIn: standIn, upstreamToken: token, schema: s, repoTarget: target, repoNodeID: node,
		api: mustURL(t, api), git: mustURL(t, git), transport: transport,
		audit: func(op, decision string) { t.Logf("gateway %s %s", op, decision) },
		inspect: func(query string) {
			t.Logf("GraphQL document %s", strings.Join(strings.Fields(query), " "))
		},
	}
	p.grants.replace(nil)
	t.Cleanup(func() { p.grants.replace(nil) })
	return p
}

func testGrants(t *testing.T, slug, branch string) []grantval.Pair {
	t.Helper()
	var held []grantval.Pair
	for _, perm := range []string{contentsRead, issuesRead, actionsRead, prWrite, contentsWrite} {
		target := slug
		if perm == contentsWrite {
			target += "@" + branch + " delete"
		}
		parsed, err := githubpolicy.ParsePairTarget(perm, target)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, require(perm, parsed))
	}
	return held
}

const canary = "gw-test-user/GW-Canary"

type upstreamStatus int

func (e upstreamStatus) Error() string { return fmt.Sprintf("GitHub status %d", int(e)) }

type canaryAPI struct {
	token string
	http  *http.Client
}

func (c canaryAPI) request(ctx context.Context, method, path string, out any) error {
	return c.requestBody(ctx, method, path, nil, out)
}

func (c canaryAPI) requestBody(ctx context.Context, method, path string, body io.Reader, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, "https://api.github.com"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", "gh-policy-proxy-spike")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return upstreamStatus(resp.StatusCode)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func liveCanary(t *testing.T) (canaryAPI, string) {
	t.Helper()
	path := os.Getenv("GHPROXY_CANARY_CREDENTIAL_FILE")
	if path == "" {
		t.Skip("set GHPROXY_CANARY_CREDENTIAL_FILE for the opted-in private canary")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("read canary credential file")
	}
	pat := regexp.MustCompile(`(?m)^\s*(ghp_[A-Za-z0-9]+)[ \t]*$`).FindSubmatch(b)
	if pat == nil {
		t.Fatal("no classic canary token in credential file")
	}
	c := canaryAPI{token: string(pat[1]), http: &http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	var metadata struct {
		Name   string `json:"full_name"`
		Node   string `json:"node_id"`
		Branch string `json:"default_branch"`
	}
	if err := c.request(t.Context(), http.MethodGet, "/repos/"+canary, &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.Name != canary || metadata.Node == "" || metadata.Branch != "main" {
		t.Fatal("unexpected canary repository")
	}
	return c, metadata.Node
}

func testReads(n native, repo string, issue string, allowed bool) {
	n.t.Helper()
	for _, args := range [][]string{
		{"repo", "view", repo, "--json", "nameWithOwner"},
		{"issue", "view", issue, "-R", repo, "--json", "number,title"},
		{"run", "list", "-R", repo, "--limit", "1", "--json", "databaseId,status"},
		{"release", "list", "-R", repo, "--limit", "1", "--json", "tagName"},
		{"api", "repos/" + repo, "--jq", ".full_name"},
	} {
		if allowed {
			n.must(n.dir, n.gh, args...)
		} else {
			n.denied(n.dir, n.gh, "missing grant", args...)
		}
	}
}

func TestNativeCanaryReads(t *testing.T) {
	c, node := liveCanary(t)
	p := testGateway(t, canary, node, c.token, "https://api.github.com", "https://github.com", http.DefaultTransport)
	n := startNative(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Logf("front %s %s %s", r.Method, r.Host, r.URL.Path)
		p.ServeHTTP(w, r)
	}))
	p.grants.replace(testGrants(t, canary, "agent/gh-proxy-spike/*"))
	testReads(n, canary, "1", true)

	enterprise := n
	enterprise.env = append(slices.Clone(n.env), "GH_HOST=gateway.test")
	testReads(enterprise, canary, "1", true)

	p.grants.replace(nil)
	testReads(n, canary, "1", false)
}
