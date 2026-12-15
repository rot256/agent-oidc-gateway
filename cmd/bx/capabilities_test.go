package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func TestCLICapabilitiesAndPerClientPolicy(t *testing.T) {
	now := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	ca, err := agentpki.GenerateCA("caps-cli-ca", now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	nsDir := filepath.Join(dir, "names")
	rep, err := namestore.Init(nsDir)
	if err != nil {
		t.Fatal(err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(56),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, srvKey.Public(), srvKey)
	if err != nil {
		t.Fatal(err)
	}
	srvCertPath := filepath.Join(dir, "server.crt")
	if err := os.WriteFile(srvCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	srvTLSCert := tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rawLn.Close() })
	origin := "https://" + rawLn.Addr().String()

	const (
		hermesTok = "gwc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ"
		t3Tok     = "gwc_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBQ"
		otherTok  = "gwc_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCQ"
	)

	cfg := &config.Config{
		Instance: "caps-cli-gw",
		StatusPage: config.StatusPageConfig{
			Addr: "127.0.0.1:8444", Cert: "/tmp/status.crt", Key: "/tmp/status.key", BaseURL: "https://approve.example.internal",
		},
		Agent: config.AgentConfig{HTTPSOrigin: origin},
		IDP:   config.IDPConfig{Issuer: "https://idp.example.internal", ClientID: "gw-ui"},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{
				Idle: new(config.Lifetime(time.Hour)),
				Max:  new(config.Lifetime(4 * time.Hour)),
			},
		},
		Signing: sshpolicy.SigningConfig{Key: secret.New(cliTestEd25519PEM(t))},
		GitHub: githubpolicy.GitHubConfig{
			Token:    secret.New("ghp_test"),
			Identity: githubpolicy.GitIdentity{Name: "CLI Signer", Email: "cli@example.com"},
		},
		Capabilities: map[string]config.CapabilityConfig{
			"github-read": {
				Description: "Read code, pull requests, issues and CI runs.",
				Pairs: []string{
					"github:contents:read={repo}",
					"github:pull-requests:read={repo}",
					"github:issues:read={repo}",
					"github:actions:read={repo}",
				},
			},
			"repo-dev": {
				Description: "Work on a repository on own branches and sign commits.",
				Pairs: []string{
					"github:contents:write={repo}@agent/{agent}/*",
					"github:pull-requests:write={repo}",
					"sign:commit",
				},
			},
		},
		CredentialGroups: map[string][]string{
			"reads": {
				"github:contents:read acme/*",
				"github:pull-requests:read acme/*",
				"github:issues:read acme/*",
				"github:actions:read acme/*",
			},
			"repo-dev-acme": {"repo-dev acme/*"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:alice"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:alice"}},
			"reads":                    {Clients: []string{"hermes"}, None: true},
			"repo-dev-acme": {
				Mappings: []config.AccessEntry{
					{Clients: []string{"hermes"}, None: true},
					{Clients: []string{"t3"}, Principals: []string{"user:alice"}},
				},
			},
		},
		Clients: map[string]config.ClientConfig{
			"hermes": {TokenHash: config.HashClientToken(hermesTok)},
			"t3":     {TokenHash: config.HashClientToken(t3Tok)},
			"other":  {TokenHash: config.HashClientToken(otherTok)},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			NameStateDir: nsDir, NamespaceID: rep.NamespaceID,
			CACert: string(ca.CertPEM), CAKey: string(ca.KeyPEM),
			CertLifetime: config.Duration(7 * 24 * time.Hour), MaxIdentityAge: config.Duration(30 * 24 * time.Hour),
			EnrollRateLimit: 100,
		},
	}

	mgr, err := credservice.NewUnlocked(cfg, auditlog.New(io.Discard, 100),
		credservice.WithClock(func() time.Time { return now }),
		credservice.WithGitHubRepoResolver(func(_ context.Context, slug string) (int64, error) {
			if strings.EqualFold(slug, "acme/app") {
				return 101, nil
			}
			return 0, githubpolicy.ErrRepoNotFound
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	agentOpts := mgr.AgentTLSOptions()
	agentOpts.Time = func() time.Time { return now }
	tlsCfg, err := tlsutil.AgentServerConfig(srvTLSCert, agentOpts)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mgr.AgentHandler()}
	go func() { _ = srv.Serve(tls.NewListener(rawLn, tlsCfg)) }()
	t.Cleanup(func() { _ = srv.Close() })

	execAs := func(workDir, tok string, args ...string) (exitCode, string, string) {
		t.Helper()
		var outBuf, errBuf bytes.Buffer
		env := map[string]string{
			"BX_DIR":         filepath.Join(workDir, ".bx"),
			"BX_ORIGIN":      origin,
			"BX_SERVER_CERT": srvCertPath,
		}
		if tok != "" {
			env["BX_CLIENT_TOKEN"] = tok
		}
		code := run(t.Context(), args, workDir, func(k string) string { return env[k] }, &outBuf, &errBuf, func() time.Time { return now })
		return code, outBuf.String(), errBuf.String()
	}

	hermesDir := filepath.Join(dir, "hermes")
	t3Dir := filepath.Join(dir, "t3")
	otherDir := filepath.Join(dir, "other")
	for _, d := range []string{hermesDir, t3Dir, otherDir} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	code, initOut, errOut := execAs(hermesDir, hermesTok, "init")
	if code != exitOK {
		t.Fatalf("hermes init: code=%d err=%q", code, errOut)
	}
	hermesName := initOutputName(t, initOut)
	if code, _, errOut := execAs(t3Dir, t3Tok, "init"); code != exitOK {
		t.Fatalf("t3 init: code=%d err=%q", code, errOut)
	}
	if code, _, errOut := execAs(otherDir, otherTok, "init"); code != exitOK {
		t.Fatalf("other init: code=%d err=%q", code, errOut)
	}

	// 1. Plain `bx caps` per client.
	code, out, errOut := execAs(hermesDir, "", "caps")
	if code != exitOK || errOut != "" {
		t.Fatalf("hermes caps: code=%d err=%q", code, errOut)
	}
	for _, want := range []string{
		"capabilities:",
		"github-read=OWNER/REPO - Read code, pull requests, issues and CI runs.",
		"repo-dev=OWNER/REPO - Work on a repository on own branches and sign commits.",
		"github-read acme/* (standing)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("hermes plain bx caps missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "permissions:") || strings.Contains(out, "branch_prefix:") {
		t.Errorf("plain bx caps must not print full catalog:\n%s", out)
	}

	// `bx caps --json` (plain) vs `bx caps --full --json`.
	code, summaryJSON, errOut := execAs(hermesDir, "", "caps", "--json")
	if code != exitOK || errOut != "" {
		t.Fatalf("hermes caps --json: code=%d err=%q", code, errOut)
	}
	var summary map[string]any
	if err := json.Unmarshal([]byte(summaryJSON), &summary); err != nil {
		t.Fatal(err)
	}
	if _, hasPerms := summary["permissions"]; hasPerms {
		t.Fatalf("plain bx caps --json must not include permissions catalog:\n%s", summaryJSON)
	}
	if _, hasCaps := summary["capabilities"]; !hasCaps {
		t.Fatalf("plain bx caps --json missing capabilities:\n%s", summaryJSON)
	}

	code, fullOut, errOut := execAs(hermesDir, "", "caps", "--full")
	if code != exitOK || errOut != "" {
		t.Fatalf("hermes caps --full: code=%d err=%q", code, errOut)
	}
	for _, want := range []string{
		"github-read=OWNER/REPO - Read code, pull requests, issues and CI runs.",
		"    github:contents:read={repo}",
		"branch_prefix: agent/" + hermesName + "/",
		"permissions:",
		"standing github:contents:read acme/*",
	} {
		if !strings.Contains(fullOut, want) {
			t.Errorf("hermes bx caps --full missing %q:\n%s", want, fullOut)
		}
	}

	// t3 sees only repo-dev (not github-read).
	code, t3CapsOut, errOut := execAs(t3Dir, "", "caps")
	if code != exitOK || errOut != "" {
		t.Fatalf("t3 caps: code=%d err=%q", code, errOut)
	}
	if !strings.Contains(t3CapsOut, "repo-dev=OWNER/REPO") || strings.Contains(t3CapsOut, "github-read") {
		t.Fatalf("t3 bx caps wrong visibility:\n%s", t3CapsOut)
	}

	// other sees none defined and gets pointed to bx caps --full.
	code, otherCapsOut, errOut := execAs(otherDir, "", "caps")
	if code != exitOK || errOut != "" {
		t.Fatalf("other caps: code=%d err=%q", code, errOut)
	}
	if !strings.Contains(otherCapsOut, `capabilities: none available; run "bx caps --full"`) {
		t.Fatalf("other bx caps missing empty-capabilities guidance:\n%s", otherCapsOut)
	}

	// 2. hermes auto-approved `bx add repo-dev=acme/app`, grouped status, partial release, capability release.
	code, addOut, errOut := execAs(hermesDir, "", "add", "repo-dev=acme/app")
	if code != exitOK || errOut != "" {
		t.Fatalf("hermes bx add repo-dev: code=%d out=%q err=%q", code, addOut, errOut)
	}
	code, statusOut, errOut := execAs(hermesDir, "", "status")
	if code != exitOK || errOut != "" {
		t.Fatalf("hermes bx status: code=%d err=%q", code, errOut)
	}
	if !strings.Contains(statusOut, "repo-dev acme/app (until 2026-07-10T10:00:00Z)") {
		t.Fatalf("hermes plain bx status missing grouped capability line:\n%s", statusOut)
	}
	if strings.Contains(statusOut, "3 permissions") {
		t.Fatalf("bx status must not show permission counts:\n%s", statusOut)
	}

	// Partial release: remove sign:commit, verify `(partial, until ...)` and `--full` shows `ended sign:commit`.
	code, _, errOut = execAs(hermesDir, "", "rm", "sign:commit")
	if code != exitOK || errOut != "" {
		t.Fatalf("hermes bx rm sign:commit: code=%d err=%q", code, errOut)
	}
	code, partialStatus, errOut := execAs(hermesDir, "", "status")
	if code != exitOK || errOut != "" {
		t.Fatalf("hermes bx status partial: code=%d err=%q", code, errOut)
	}
	if !strings.Contains(partialStatus, "repo-dev acme/app (partial, until 2026-07-10T10:00:00Z)") {
		t.Fatalf("hermes partial bx status missing partial marker:\n%s", partialStatus)
	}
	code, fullStatus, errOut := execAs(hermesDir, "", "status", "--full")
	if code != exitOK || errOut != "" {
		t.Fatalf("hermes bx status --full: code=%d err=%q", code, errOut)
	}
	if !strings.Contains(fullStatus, "ended sign:commit") || !strings.Contains(fullStatus, "live github:pull-requests:write acme/app") {
		t.Fatalf("hermes bx status --full missing pair statuses:\n%s", fullStatus)
	}

	// Capability release removes remaining pairs.
	code, _, errOut = execAs(hermesDir, "", "rm", "repo-dev=acme/app")
	if code != exitOK || errOut != "" {
		t.Fatalf("hermes bx rm repo-dev: code=%d err=%q", code, errOut)
	}
	code, afterRm, _ := execAs(hermesDir, "", "status", "--full")
	if code != exitOK || !strings.Contains(afterRm, "live_grants: 0") {
		t.Fatalf("expected 0 live grants after capability rm:\n%s", afterRm)
	}

	// 3. t3 gets pending approval (exit 10), other is refused (exit 1).
	code, t3Add, errOut := execAs(t3Dir, "", "add", "repo-dev=acme/app")
	if code != exitPending || errOut != "" || !strings.Contains(t3Add, "approval_url: ") {
		t.Fatalf("t3 bx add repo-dev = code=%d out=%q err=%q, want pending", code, t3Add, errOut)
	}
	code, otherAdd, otherErr := execAs(otherDir, "", "add", "repo-dev=acme/app")
	if code != exitError || otherAdd != "" || !strings.Contains(otherErr, "bx caps") {
		t.Fatalf("other bx add repo-dev = code=%d out=%q err=%q", code, otherAdd, otherErr)
	}

	// 4. Removed github:read shorthand is refused with clear guidance pointing to bx caps.
	code, ghReadOut, ghReadErr := execAs(hermesDir, "", "add", "github:read=acme/app")
	if code != exitError || ghReadOut != "" || !strings.Contains(ghReadErr, "bx caps") {
		t.Fatalf("bx add github:read = code=%d out=%q err=%q", code, ghReadOut, ghReadErr)
	}
}
