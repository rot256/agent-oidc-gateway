package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/requestid"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func TestRawGrantBudgetRendering(t *testing.T) {
	grant := gwclient.RequestPairResult{Permission: "token:raw", Target: "fixture"}
	if out := formatLiveGrantLine(grant); strings.Contains(out, "redemptions=") {
		t.Fatal("unlimited raw grant displayed a finite budget")
	}
	grant.MaxRedemptions = 1
	grant.RemainingRedemptions = new(0)
	for _, out := range []string{formatLiveGrantLine(grant), formatPairOutcomeLine(grant, gwclient.RequestStateApproved)} {
		if !strings.Contains(out, "max_redemptions=1 remaining_redemptions=0") {
			t.Fatal("zero remaining uses were omitted")
		}
	}
}

func TestGrantLineRendering(t *testing.T) {
	exp := time.Date(2026, 5, 1, 12, 30, 0, 0, time.UTC)
	emptyScope := []string{}
	scope := []string{"s3:GetObject", "s3:Put\nObject"}

	for _, tc := range []struct {
		name      string
		grant     gwclient.RequestPairResult
		reqStatus gwclient.RequestState
		wantPair  string
		wantLive  string
	}{
		{
			name: "empty scope and pending pair",
			grant: gwclient.RequestPairResult{
				Permission: "aws:sts",
				Target:     "deploy",
				Scope:      &emptyScope,
				SourceIP:   "203.0.113.10",
				Lifetime:   "30m",
				Refresh:    true,
			},
			reqStatus: gwclient.RequestStatePending,
			wantPair:  "grant aws:sts deploy source_ip=203.0.113.10 pending lifetime=30m refresh=true",
			wantLive:  "aws:sts deploy source_ip=203.0.113.10 lifetime=30m refresh=true",
		},
		{
			name: "approved pair with grant id, scope, expiry, and redemption budget",
			grant: gwclient.RequestPairResult{
				Outcome:              "new",
				GrantID:              "gr_123",
				Permission:           "token:raw",
				Target:               "deploy-key",
				Scope:                &scope,
				Lifetime:             "1h",
				Refresh:              false,
				ExpiresAt:            &exp,
				MaxRedemptions:       5,
				RemainingRedemptions: new(3),
			},
			reqStatus: gwclient.RequestStateApproved,
			wantPair:  `new token:raw deploy-key scope=s3:GetObject,s3:Put\nObject grant_id=gr_123 lifetime=1h refresh=false expires_at=2026-05-01T12:30:00Z max_redemptions=5 remaining_redemptions=3`,
			wantLive:  `gr_123 token:raw deploy-key scope=s3:GetObject,s3:Put\nObject lifetime=1h refresh=false expires_at=2026-05-01T12:30:00Z max_redemptions=5 remaining_redemptions=3`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatPairOutcomeLine(tc.grant, tc.reqStatus); got != tc.wantPair {
				t.Fatalf("formatPairOutcomeLine = %q, want %q", got, tc.wantPair)
			}
			if got := formatLiveGrantLine(tc.grant); got != tc.wantLive {
				t.Fatalf("formatLiveGrantLine = %q, want %q", got, tc.wantLive)
			}
		})
	}
}

func TestParsePositionalPairs(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []gwclient.PairInput
	}{
		{
			name: "permission with single target",
			in:   []string{"github:contents:read=owner/repo"},
			want: []gwclient.PairInput{{Permission: "github:contents:read", Target: "owner/repo"}},
		},
		{
			name: "multiple pairs with explicit equals",
			in:   []string{"github:contents:read=owner/repo1", "github:contents:read=owner/repo2@main"},
			want: []gwclient.PairInput{
				{Permission: "github:contents:read", Target: "owner/repo1"},
				{Permission: "github:contents:read", Target: "owner/repo2@main"},
			},
		},
		{
			name: "multiple targetless permissions do not collapse",
			in:   []string{"sign:commit", "ssh:prod-box:ops"},
			want: []gwclient.PairInput{
				{Permission: "sign:commit", Target: ""},
				{Permission: "ssh:prod-box:ops", Target: ""},
			},
		},
		{
			name: "hetzner label selector with equals inside target",
			in:   []string{"hcloud:write=staging[env=dev]", "hcloud:write=staging[env=prod]"},
			want: []gwclient.PairInput{
				{Permission: "hcloud:write", Target: "staging[env=dev]"},
				{Permission: "hcloud:write", Target: "staging[env=prod]"},
			},
		},
		{
			name: "mixed targetless and equals tokens map one-to-one",
			in:   []string{"aws:assume", "bad=target", "github:contents:read="},
			want: []gwclient.PairInput{
				{Permission: "aws:assume", Target: ""},
				{Permission: "bad", Target: "target"},
				{Permission: "github:contents:read", Target: ""},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parsePositionalPairs(tc.in)
			if err != nil {
				t.Fatalf("parsePositionalPairs(%v) unexpected error: %v", tc.in, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parsePositionalPairs(%v) = %+v, want %+v", tc.in, got, tc.want)
			}
		})
	}
}

func TestControlVerbsOfflineHelpAndUsage(t *testing.T) {
	emptyEnv := func(string) string { return "" }

	helpCases := [][]string{
		{"--help"},
		{"-h"},
		{"help"},
		{"help", "add"},
		{"help", "wait"},
		{"help", "clear"},
		{"help", "status"},
		{"help", "rm"},
		{"help", "caps"},
		{"help", "docs"},
		{"add", "--help"},
		{"add", "-h"},
		{"add", "github:contents:read=owner/repo", "--help"},
		{"wait", "--help"},
		{"wait", "-h"},
		{"clear", "--help"},
		{"clear", "-h"},
		{"status", "--help"},
		{"status", "-h"},
		{"rm", "--help"},
		{"caps", "--help"},
		{"docs", "--help"},
	}
	for _, argv := range helpCases {
		var out, errOut bytes.Buffer
		code := run(context.Background(), argv, t.TempDir(), emptyEnv, &out, &errOut, time.Now)
		if code != exitOK {
			t.Fatalf("gw %v: exit=%d, want 0 (stderr=%q)", argv, code, errOut.String())
		}
		if out.Len() == 0 || errOut.Len() != 0 {
			t.Fatalf("gw %v: expected stdout help and empty stderr, got out=%q err=%q", argv, out.String(), errOut.String())
		}
	}

	// Verify required help copy details (single grammar, repeatable --grant,
	// status exit codes, and no leaked long-poll jargon).
	var topHelp bytes.Buffer
	_ = run(context.Background(), []string{"--help"}, t.TempDir(), emptyEnv, &topHelp, io.Discard, time.Now)
	for _, want := range []string{
		"add <permission>[=<target>]...",
		"wait",
		"clear",
		"rm <permission>[=<target>]... | --grant <id> [--grant <id> ...] | --all",
		"Operational, policy, or canceled-request error",
	} {
		if !strings.Contains(topHelp.String(), want) {
			t.Fatalf("bx --help missing %q:\n%s", want, topHelp.String())
		}
	}
	for _, removed := range []string{"  request ", "  release ", "[--wait]"} {
		if strings.Contains(topHelp.String(), removed) {
			t.Fatalf("bx --help still lists removed command or flag %q:\n%s", removed, topHelp.String())
		}
	}

	var statusHelp bytes.Buffer
	_ = run(context.Background(), []string{"status", "--help"}, t.TempDir(), emptyEnv, &statusHelp, io.Discard, time.Now)
	for _, want := range []string{
		"exits 0 when approved, 10 when pending, 11 when declined",
		"12 when expired, and 1 when canceled or on operational error",
		"bx wait",
	} {
		if !strings.Contains(statusHelp.String(), want) {
			t.Fatalf("bx status --help missing %q:\n%s", want, statusHelp.String())
		}
	}
	for _, unwanted := range []string{"Long-poll", "long-poll", "60s", "--wait"} {
		if strings.Contains(statusHelp.String(), unwanted) {
			t.Fatalf("bx status --help leaked internal detail %q:\n%s", unwanted, statusHelp.String())
		}
	}

	var rmHelp bytes.Buffer
	_ = run(context.Background(), []string{"rm", "--help"}, t.TempDir(), emptyEnv, &rmHelp, io.Discard, time.Now)
	if !strings.Contains(rmHelp.String(), "--grant <grant_id> [--grant <grant_id> ...]") {
		t.Fatalf("bx rm --help missing repeatable --grant form:\n%s", rmHelp.String())
	}

	usageCases := [][]string{
		{"help", "unknown-RAW_SENTINEL"},
		{"add"},
		{"add", "--unknown-RAW_SENTINEL"},
		{"add", "github:contents:read=owner/repo", "--lifetime="},
		{"add", "github:contents:read=owner/repo", "--source-ip="},
		{"add", "github:contents:read=owner/repo", "--refresh=RAW_SENTINEL"},
		{"add", "github:contents:read=owner/repo", "--max-redemptions=RAW_SENTINEL"},
		{"add", "--json="},
		{"add", "--json", "req.json", "github:contents:read=owner/repo"},
		{"wait", "extra-RAW_SENTINEL"},
		{"wait", "--unknown=RAW_SENTINEL"},
		{"clear", "extra-RAW_SENTINEL"},
		{"clear", "--unknown=RAW_SENTINEL"},
		{"status", "id1", "id2-RAW_SENTINEL"},
		{"status", "--unknown=RAW_SENTINEL"},
		{"rm"},
		{"rm", "--all", "github:contents:read=owner/repo-RAW_SENTINEL"},
		{"rm", "--all", "--grant", "gr_RAW_SENTINEL"},
		{"rm", "--grant", ""},
		{"rm", "--all", "--source-ip", "93.184.216.10"},
		{"rm", "--unknown=RAW_SENTINEL"},
		{"caps", "extra-RAW_SENTINEL"},
		{"caps", "--unknown=RAW_SENTINEL"},
		{"docs", "overview", "extra-RAW_SENTINEL"},
		{"docs", "--unknown=RAW_SENTINEL"},
	}
	for _, argv := range usageCases {
		var out, errOut bytes.Buffer
		code := run(context.Background(), argv, t.TempDir(), emptyEnv, &out, &errOut, time.Now)
		if code != exitUsage {
			t.Fatalf("gw %v: exit=%d, want 2 (stdout=%q stderr=%q)", argv, code, out.String(), errOut.String())
		}
		if out.Len() != 0 || errOut.Len() == 0 {
			t.Fatalf("gw %v: expected empty stdout and non-empty stderr, got out=%q err=%q", argv, out.String(), errOut.String())
		}
		if strings.Contains(errOut.String(), "RAW_SENTINEL") {
			t.Fatalf("gw %v: stderr echoed raw sentinel argument: %q", argv, errOut.String())
		}
	}
}

type cliRealGateway struct {
	t        *testing.T
	origin   string
	pinFile  string
	token    string
	approver string

	mu          sync.Mutex
	now         time.Time
	ca          *agentpki.CA
	nsDir       string
	nsID        string
	mgr         *credservice.Manager
	srv         *http.Server
	waitPolls   atomic.Int64
	waitGone    atomic.Bool
	capsHits    atomic.Int64
	renewHits   atomic.Int64
	onFirstWait func(reqID string)

	lastRequestBody        []byte
	overrideDocs           string
	overrideCapsRaw        []byte
	overrideRequestListRaw []byte
	overrideLogs           []byte
	overrideLogsTruncated  bool
	renewalOffline         atomic.Bool
	offlineRenewals        atomic.Int32
	locked                 atomic.Bool
}

func cliTestEd25519PEM(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func startCLIRealGateway(t *testing.T, baseNow time.Time, maxIdentityAge time.Duration) *cliRealGateway {
	t.Helper()

	dir := t.TempDir()
	nsDir := filepath.Join(dir, "ns")
	if err := os.Mkdir(nsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rep, err := namestore.Init(nsDir)
	if err != nil {
		t.Fatalf("namestore.Init: %v", err)
	}
	ca, err := agentpki.GenerateCA("cli-control-test CA", baseNow, 365*24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(55),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             baseNow.Add(-24 * time.Hour),
		NotAfter:              baseNow.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, srvKey.Public(), srvKey)
	if err != nil {
		t.Fatal(err)
	}
	pinFile := filepath.Join(dir, "pin.pem")
	if err := os.WriteFile(pinFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	srvTLSCert := tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvKey,
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + rawLn.Addr().String()
	token := "gwc_cli_control_bootstrap_secret_token________A"
	approver := "reviewer-1"

	cg := &cliRealGateway{
		t:        t,
		origin:   origin,
		pinFile:  pinFile,
		token:    token,
		approver: approver,
		now:      baseNow,
		ca:       ca,
		nsDir:    nsDir,
		nsID:     rep.NamespaceID,
	}

	cfg := &config.Config{
		Instance: "cli-gw",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://approve.example.internal",
		},
		Agent: config.AgentConfig{
			HTTPSOrigin: origin,
			SSHHost:     "ssh.example.internal",
			SSHPort:     2222,
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-cli",
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))},
		},
		GitHub: githubpolicy.GitHubConfig{
			Identity: githubpolicy.GitIdentity{
				Name:  "CLI Signer",
				Email: "cli-signer@example.com",
			},
			Repos: map[string]githubpolicy.RepoPolicy{
				"example/auto-repo": {AllowedBases: []string{"main"}},
			},
		},
		SSH: sshpolicy.SSHConfig{
			CAKey: secret.New(cliTestEd25519PEM(t)),
		},
		Signing: sshpolicy.SigningConfig{
			Key: secret.New(cliTestEd25519PEM(t)),
		},
		Boxes: map[string]sshpolicy.BoxConfig{
			"prod-box": {
				Host:     "prod.internal:22",
				HostKey:  "ssh-ed25519 AAAA",
				Accounts: map[string]sshpolicy.BoxAccountConfig{"ops": {Key: secret.New("k")}},
			},
		},
		AWS: aws.Config{
			Templates: map[string]aws.Template{
				"deploy-role": {
					SourceIPs: []string{"93.184.216.0/24"},
				},
				"unbound-role": {
					SourceIPFromAgent: new(false),
				},
			},
		},
		Secrets: map[string]secretpolicy.SecretConfig{
			"svc-api": {
				Value:        secret.New("INTERNAL_UPSTREAM_SECRET_DO_NOT_LEAK"),
				Destinations: []string{"https://svc.example.com"},
				Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			},
		},
		Hetzner: hetznerpolicy.HetznerConfig{
			Projects: map[string]hetznerpolicy.HetznerProjectConfig{
				"staging": {Token: secret.New("HETZNER_SECRET_TOKEN_DO_NOT_LEAK"), ScopeLabelKeys: []string{"env"}},
			},
		},
		CredentialGroups: map[string][]string{
			"auto-gh":     {"github:contents:read example/auto-repo", "github:contents:read example/auto-two", "github:contents:write example/auto-repo@*"},
			"auto-aws":    {"aws:assume deploy-role", "aws:assume unbound-role"},
			"auto-hcloud": {"hcloud:write staging*"},
			"auto-ssh":    {"ssh:prod-box:ops"},
			"manual-ops":  {"github:contents:write example/*@*", "sign:commit"},
			"logs":        {"gateway:logs"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:" + approver}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:" + approver}},
			"auto-gh":                  {None: true},
			"auto-aws":                 {None: true},
			"auto-hcloud":              {None: true},
			"auto-ssh":                 {None: true},
			"manual-ops":               {Principals: []string{"user:" + approver}},
			"logs":                     {Principals: []string{"user:" + approver}},
		},
		Clients: map[string]config.ClientConfig{
			"cli-client": {
				TokenHash: config.HashClientToken(token),
			},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			NameStateDir:    nsDir,
			NamespaceID:     rep.NamespaceID,
			CACert:          string(ca.CertPEM),
			CAKey:           string(ca.KeyPEM),
			CertLifetime:    config.Duration(7 * 24 * time.Hour),
			MaxIdentityAge:  config.Duration(maxIdentityAge),
			EnrollRateLimit: 100,
		},
	}

	mgr, err := credservice.NewUnlocked(
		cfg,
		auditlog.New(io.Discard, 50),
		credservice.WithClock(cg.Now),
		credservice.WithGitHubRepoResolver(func(_ context.Context, slug string) (int64, error) {
			switch strings.ToLower(slug) {
			case "example/auto-repo":
				return 10, nil
			case "example/auto-two":
				return 11, nil
			case "example/manual-repo":
				return 20, nil
			default:
				return 0, githubpolicy.ErrRepoNotFound
			}
		}),
	)
	if err != nil {
		_ = rawLn.Close()
		t.Fatalf("NewUnlocked: %v", err)
	}
	cg.mgr = mgr

	agentOpts := mgr.AgentTLSOptions()
	agentOpts.Time = cg.Now
	tlsCfg, err := tlsutil.AgentServerConfig(srvTLSCert, agentOpts)
	if err != nil {
		_ = rawLn.Close()
		_ = mgr.Close()
		t.Fatalf("AgentServerConfig: %v", err)
	}
	tlsLn := tls.NewListener(rawLn, tlsCfg)

	agentHandler := mgr.AgentHandler()
	cg.srv = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if version, ok := strings.CutPrefix(r.UserAgent(), "bx/"); !ok || version == "" {
				t.Errorf("%s %s: unexpected User-Agent %q", r.Method, r.URL.Path, r.UserAgent())
			}
			if cg.locked.Load() {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":{"code":"locked","message":"Bastion is locked."}}`+"\n")
				return
			}
			if r.URL.Path == enroll.RouteRenew {
				cg.renewHits.Add(1)
				if cg.renewalOffline.Load() {
					cg.offlineRenewals.Add(1)
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
			}
			if r.URL.Path == gwclient.RouteCapabilities && r.Method == http.MethodGet {
				cg.capsHits.Add(1)
			}
			if r.URL.Path == gwclient.RouteRequests && r.Method == http.MethodPost {
				raw, err := io.ReadAll(r.Body)
				if err == nil {
					cg.mu.Lock()
					cg.lastRequestBody = bytes.Clone(raw)
					cg.mu.Unlock()
					r.Body = io.NopCloser(bytes.NewReader(raw))
				}
			}

			cg.mu.Lock()
			docsOverride := cg.overrideDocs
			capsOverride := bytes.Clone(cg.overrideCapsRaw)
			requestListOverride := bytes.Clone(cg.overrideRequestListRaw)
			logsOverride, logsTruncated := bytes.Clone(cg.overrideLogs), cg.overrideLogsTruncated
			cg.mu.Unlock()

			if len(logsOverride) > 0 && r.URL.Path == gwclient.RouteLogs && r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "application/x-ndjson")
				if logsTruncated {
					w.Header().Set(enrollproto.LogsTruncatedHeader, "true")
				}
				_, _ = w.Write(logsOverride)
				return
			}

			if docsOverride != "" && strings.HasPrefix(r.URL.Path, gwclient.RouteDocsPrefix) && r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, docsOverride)
				return
			}
			if len(capsOverride) > 0 && r.URL.Path == gwclient.RouteCapabilities && r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(capsOverride)
				return
			}

			if len(requestListOverride) > 0 && r.URL.Path == gwclient.RouteRequests && r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(requestListOverride)
				return
			}

			if reqID, ok := strings.CutPrefix(r.URL.Path, gwclient.RoutePendingRequests+"/"); ok && r.URL.Query().Get("wait") != "" {
				cg.waitPolls.Add(1)
				if cg.waitGone.Load() {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusGone)
					_, _ = io.WriteString(w, `{"error":{"code":"pending_request_gone"}}`)
					return
				}
				cg.mu.Lock()
				hook := cg.onFirstWait
				cg.onFirstWait = nil
				cg.mu.Unlock()
				if hook != nil {
					go hook(reqID)
				}
			} else if reqID, ok := strings.CutPrefix(r.URL.Path, gwclient.RouteRequests+"/"); ok && r.URL.Query().Get("wait") != "" {
				cg.waitPolls.Add(1)
				cg.mu.Lock()
				hook := cg.onFirstWait
				cg.onFirstWait = nil
				cg.mu.Unlock()
				if hook != nil {
					go hook(reqID)
				}
			}

			agentHandler.ServeHTTP(w, r)
		}),
	}
	go func() { _ = cg.srv.Serve(tlsLn) }()

	t.Cleanup(func() {
		_ = cg.srv.Close()
		_ = mgr.Close()
	})
	return cg
}

func (cg *cliRealGateway) setOnFirstWait(fn func(reqID string)) {
	cg.mu.Lock()
	cg.onFirstWait = fn
	cg.mu.Unlock()
}

func (cg *cliRealGateway) lastRecordedRequestBody() []byte {
	cg.mu.Lock()
	defer cg.mu.Unlock()
	return bytes.Clone(cg.lastRequestBody)
}

func (cg *cliRealGateway) approvePendingRequest(reqID string) error {
	ctx := context.Background()
	view, err := cg.mgr.ReviewRequest(ctx, reqID, cg.approver, nil)
	if err != nil {
		return err
	}
	_, err = cg.mgr.ApproveRequest(credservice.WithRequestNonce(credservice.WithApprovalTerms(ctx, view.Terms), view.RequestNonce), reqID, cg.approver, nil)
	return err
}

func (cg *cliRealGateway) Now() time.Time {
	cg.mu.Lock()
	defer cg.mu.Unlock()
	return cg.now
}

func (cg *cliRealGateway) Advance(d time.Duration) {
	cg.mu.Lock()
	cg.now = cg.now.Add(d)
	cg.mu.Unlock()
}

func (cg *cliRealGateway) execCLI(t *testing.T, ctx context.Context, workDir string, withBootstrapToken bool, stdin string, argv ...string) (int, string, string) {
	t.Helper()
	return cg.execCLIWithAutoIP(t, ctx, workDir, withBootstrapToken, stdin, func(context.Context, gwclient.GetenvFunc) (string, error) {
		return "93.184.216.77", nil
	}, argv...)
}

func (cg *cliRealGateway) execCLIWithAutoIP(
	t *testing.T,
	ctx context.Context,
	workDir string,
	withBootstrapToken bool,
	stdin string,
	autoIP func(context.Context, gwclient.GetenvFunc) (string, error),
	argv ...string,
) (int, string, string) {
	t.Helper()
	env := map[string]string{
		gwclient.EnvOrigin:     cg.origin,
		gwclient.EnvServerCert: cg.pinFile,
		// The state directory is named: gw never searches above the
		// test's working directory for a workspace of the caller's.
		gwclient.EnvDir: filepath.Join(workDir, ".bx"),
	}
	if withBootstrapToken {
		env[gwclient.EnvClientToken] = cg.token
	}
	var stdout, stderr bytes.Buffer
	code := runWithOptions(ctx, argv, cliOptions{
		cwd:           workDir,
		getenv:        func(k string) string { return env[k] },
		stdin:         strings.NewReader(stdin),
		stdout:        &stdout,
		stderr:        &stderr,
		nowFn:         cg.Now,
		resolveAutoIP: autoIP,
	})
	for _, secret := range []string{
		cg.token,
		"PRIVATE KEY",
		"INTERNAL_UPSTREAM_SECRET_DO_NOT_LEAK",
		"HETZNER_SECRET_TOKEN_DO_NOT_LEAK",
	} {
		if strings.Contains(stdout.String(), secret) || strings.Contains(stderr.String(), secret) {
			t.Fatalf("gw %v leaked secret %q!\nstdout:\n%s\nstderr:\n%s", argv, secret, stdout.String(), stderr.String())
		}
	}
	return code, stdout.String(), stderr.String()
}

func TestCLIVersionCheckStopsToolLaunch(t *testing.T) {
	t.Parallel()
	gateway := startCLIRealGateway(t, time.Now(), 30*24*time.Hour)
	dir := t.TempDir()
	if code, _, stderr := gateway.execCLI(t, t.Context(), dir, true, "", "init"); code != 0 {
		t.Fatalf("enrollment failed: %s", stderr)
	}

	gw := buildOutdatedFixtureGW(t, filepath.Join(dir, "bx"))
	env := append(awsFixtureEnv(dir, "/usr/bin:/bin"),
		"BX_ORIGIN="+gateway.origin, "BX_SERVER_CERT="+gateway.pinFile, "BX_HCLOUD_PROJECT=staging")
	got := runAWSFixture(t, gw, dir, env, []string{"run", "/bin/echo", "tool started"}, "")
	want := "bx run: bx v0.1.0 is too old. Upgrade bx to " + gwcompat.Minimum + " or later.\n"
	if got.code != exitError || got.stdout != "" || got.stderr != want {
		t.Fatalf("got %+v, want exit %d, empty stdout and %q", got, exitError, want)
	}
}

// TestExecCLIStaysInTestWorkspace: the CLI tests run gw with BX_DIR unset,
// so gw searches upward from the working directory. A caller's empty
// private .gw above the test's directory is never enrolled: the search
// stops at the test's working directory.
func TestExecCLIStaysInTestWorkspace(t *testing.T) {
	gateway := startCLIRealGateway(t, time.Now(), 30*24*time.Hour)
	caller := t.TempDir()
	if err := os.Mkdir(filepath.Join(caller, ".bx"), 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(caller, "work")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := gateway.execCLI(t, t.Context(), dir, true, "", "init"); code != 0 {
		t.Fatalf("enrollment failed: %s", stderr)
	}
	if entries, err := os.ReadDir(filepath.Join(caller, ".bx")); err != nil || len(entries) != 0 {
		t.Fatalf("caller's .gw = %v, %v, want it untouched and empty", entries, err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".bx", "current")); err != nil {
		t.Fatalf("test workspace not enrolled: %v", err)
	}
}

func TestCLIJSONStrictnessAndExactForwarding(t *testing.T) {
	baseNow := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)

	workDir := filepath.Join(t.TempDir(), "json-work")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := cg.execCLI(t, context.Background(), workDir, true, "", "init")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}

	// 1. Duplicate member keys, mis-cased field names, unknown fields, and trailing
	// tokens must fail before creating any grants on the production AgentHandler.
	invalidJSONPayloads := []struct {
		name string
		body string
	}{
		{
			name: "duplicate lifetime member in defaults",
			body: `{"pairs":[{"permission":"github:contents:read","target":"example/auto-repo"}],"defaults":{"lifetime":"30m","lifetime":"1h"}}`,
		},
		{
			name: "duplicate permission member in pair",
			body: `{"pairs":[{"permission":"sign:commit","permission":"github:contents:read","target":"example/auto-repo"}]}`,
		},
		{
			name: "mis-cased top-level Pairs field",
			body: `{"Pairs":[{"permission":"github:contents:read","target":"example/auto-repo"}]}`,
		},
		{
			name: "mis-cased pair Permission field",
			body: `{"pairs":[{"Permission":"github:contents:read","target":"example/auto-repo"}]}`,
		},
		{
			name: "reason field rejected",
			body: `{"pairs":[{"permission":"github:contents:read","target":"example/auto-repo"}],"reason":"not allowed"}`,
		},
		{
			name: "unknown field",
			body: `{"pairs":[{"permission":"github:contents:read","target":"example/auto-repo"}],"extra_member":true}`,
		},
		{
			name: "trailing JSON object",
			body: `{"pairs":[{"permission":"github:contents:read","target":"example/auto-repo"}]}{}`,
		},
	}

	for _, tc := range invalidJSONPayloads {
		t.Run(tc.name, func(t *testing.T) {
			jsonPath := filepath.Join(t.TempDir(), "bad.json")
			if err := os.WriteFile(jsonPath, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			cFile, outFile, errFile := cg.execCLI(t, context.Background(), workDir, false, "", "add", "--json", jsonPath)
			if cFile == exitOK || outFile != "" || errFile == "" {
				t.Fatalf("file %s: expected non-zero exit with empty stdout, got code=%d out=%q err=%q", tc.name, cFile, outFile, errFile)
			}
			cStdin, outStdin, errStdin := cg.execCLI(t, context.Background(), workDir, false, tc.body, "add", "--json", "-")
			if cStdin == exitOK || outStdin != "" || errStdin == "" {
				t.Fatalf("stdin %s: expected non-zero exit with empty stdout, got code=%d out=%q err=%q", tc.name, cStdin, outStdin, errStdin)
			}
		})
	}

	// Verify zero grants and zero requests exist after all rejected JSON payloads.
	code, statusOut, _ := cg.execCLI(t, context.Background(), workDir, false, "", "status", "--full")
	if code != exitOK || !strings.Contains(statusOut, "live_grants: 0") || !strings.Contains(statusOut, "requests: 0") {
		t.Fatalf("expected zero grants/requests after invalid JSON rejections, got code=%d out=\n%s", code, statusOut)
	}

	// 2. "--json" rejects "source_ip": "auto" (both in defaults and per-pair, via
	// file and stdin) with exitUsage (2), empty stdout, zero grants, and a clear
	// hint pointing to an explicit IP address or "--source-ip auto".
	for _, autoBody := range []string{
		`{"defaults":{"source_ip":"auto"},"pairs":[{"permission":"aws:assume","target":"deploy-role"}]}`,
		`{"pairs":[{"permission":"aws:assume","target":"deploy-role","source_ip":"auto"}]}`,
	} {
		autoFile := filepath.Join(t.TempDir(), "auto.json")
		if err := os.WriteFile(autoFile, []byte(autoBody), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, inv := range []struct {
			stdin string
			argv  []string
		}{
			{"", []string{"add", "--json", autoFile}},
			{autoBody, []string{"add", "--json", "-"}},
		} {
			cAuto, outAuto, errAuto := cg.execCLI(t, context.Background(), workDir, false, inv.stdin, inv.argv...)
			if cAuto != exitUsage || outAuto != "" {
				t.Fatalf("%v: expected exit 2 and empty stdout, got code=%d out=%q err=%q", inv.argv, cAuto, outAuto, errAuto)
			}
			if !strings.Contains(errAuto, "explicit IP") || !strings.Contains(errAuto, "--source-ip auto") || strings.Contains(errAuto, "aws-ip") {
				t.Fatalf("%v: expected stderr hint for explicit IP / --source-ip auto without aws-ip, got %q", inv.argv, errAuto)
			}
		}
	}

	code, statusOut, _ = cg.execCLI(t, context.Background(), workDir, false, "", "status", "--full")
	if code != exitOK || !strings.Contains(statusOut, "live_grants: 0") || !strings.Contains(statusOut, "requests: 0") {
		t.Fatalf("expected zero grants/requests after --json auto rejections, got code=%d out=\n%s", code, statusOut)
	}

	// 3. Valid JSON file and stdin (including custom whitespace and explicit source_ip)
	// reach Bastion byte-for-byte unmodified.
	exactFileInput := "{\n  \"defaults\": { \"lifetime\": \"45m\", \"refresh\": false },\n  \"pairs\": [\n    { \"target\": \"example/auto-repo\", \"permission\": \"github:contents:read\" }\n  ]\n}\n"
	validPath := filepath.Join(t.TempDir(), "valid.json")
	if err := os.WriteFile(validPath, []byte(exactFileInput), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := cg.execCLI(t, context.Background(), workDir, false, "", "add", "--json", validPath)
	if code != exitOK || errOut != "" || !strings.Contains(out, "new github:contents:read example/auto-repo ") {
		t.Fatalf("valid --json file failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if gotBody := string(cg.lastRecordedRequestBody()); gotBody != exactFileInput {
		t.Fatalf("--json file modified bytes!\ngot:  %q\nwant: %q", gotBody, exactFileInput)
	}

	exactStdinInput := "{\n  \"defaults\": { \"source_ip\": \"93.184.216.77\" },\n  \"pairs\": [\n    { \"permission\": \"aws:assume\", \"target\": \"deploy-role\" }\n  ]\n}\n"
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, exactStdinInput, "add", "--json", "-")
	if code != exitOK || errOut != "" || !strings.Contains(out, "standing aws:assume deploy-role source_ip=93.184.216.77 ") {
		t.Fatalf("valid --json stdin failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if gotBody := string(cg.lastRecordedRequestBody()); gotBody != exactStdinInput {
		t.Fatalf("--json stdin modified bytes!\ngot:  %q\nwant: %q", gotBody, exactStdinInput)
	}
}

type failingWriter struct {
	err error
}

func (f failingWriter) Write([]byte) (int, error) {
	return 0, f.err
}

func TestCLIOutputSanitizationDocsCapsAndErrors(t *testing.T) {
	baseNow := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)

	workDir := filepath.Join(t.TempDir(), "sanitize-work")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := cg.execCLI(t, context.Background(), workDir, true, "", "init")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}

	// 1. bx docs receives Markdown containing 7-bit ANSI/OSC escapes, 8-bit C1
	// CSI/OSC sequences, bare CR, CRLF, U+2028, and BiDi override U+202E, while
	// preserving Markdown newlines and tab indentation.
	cg.mu.Lock()
	cg.overrideDocs = "# Docs Heading\r\n\tindented_code()\nLine with \x1b[31mRED\x1b[0m and \x1b]52;c;Z3djX3NlY3JldA==\x07 and \u009b32mC1CSI and \u009d0;title\u009c and \rcarriage and \u202eBIDI and \u2028LSEP\n"
	cg.mu.Unlock()

	code, docsOut, errOut := cg.execCLI(t, context.Background(), workDir, false, "", "docs")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx docs sanitized: code=%d err=%q", code, errOut)
	}
	if !strings.Contains(docsOut, "# Docs Heading\\r\n\tindented_code()\n") {
		t.Fatalf("bx docs did not preserve Markdown newlines, CRLF visibility, and tab indentation:\n%q", docsOut)
	}
	for _, bad := range []string{"\x1b", "\u009b", "\u009d", "\r", "\u202e", "\u2028"} {
		if strings.Contains(docsOut, bad) {
			t.Fatalf("bx docs retained unsafe sequence %q in:\n%q", bad, docsOut)
		}
	}
	for _, want := range []string{`\x1b[31mRED\x1b[0m`, `\u009b32mC1CSI`, `\u009d0;title\u009c`, `\rcarriage`, `\u202eBIDI`, `\u2028LSEP`} {
		if !strings.Contains(docsOut, want) {
			t.Fatalf("bx docs missing visibly escaped %q in:\n%q", want, docsOut)
		}
	}

	// 2. bx caps and bx caps --json receive operator-supplied descriptions with
	// ANSI/C1 escapes, BiDi overrides, and an unknown future Bastion field
	// (verifying forward-compatible JSON decoding + terminal-safe output).
	rawCaps := []byte(`{
		"name": "clean\u001b[31m",
		"client": "cli-client",
		"principal_id": "agent:clean",
		"future_pr11_field": {"nested": [1, 2, 3]},
		"lifetimes": {"idle": "1h", "max": "1h"},
		"permissions": [
			{
				"permission": "github:contents:read",
				"target_format": "owner/repo",
				"description": "Read repo \u001b[31mANSI\u001b[0m \u009b33mC1 \u202eBIDI"
			}
		],
		"secrets": [
			{
				"name": "svc-api",
				"destinations": ["https://svc.example.com"],
				"description": "Secret description",
				"raw_future_flag": true
			}
		],
		"live_grants": []
	}`)
	cg.mu.Lock()
	cg.overrideCapsRaw = rawCaps
	cg.mu.Unlock()

	code, capsText, errOut := cg.execCLI(t, context.Background(), workDir, false, "", "caps", "--full")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx caps --full text failed: code=%d err=%q", code, errOut)
	}
	for _, bad := range []string{"\x1b", "\u009b", "\u202e"} {
		if strings.Contains(capsText, bad) {
			t.Fatalf("bx caps text leaked %q:\n%q", bad, capsText)
		}
	}

	code, capsJSON, errOut := cg.execCLI(t, context.Background(), workDir, false, "", "caps", "--full", "--json")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx caps --json failed: code=%d err=%q", code, errOut)
	}
	var decodedCaps gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(capsJSON), &decodedCaps); err != nil {
		t.Fatalf("bx caps --json produced invalid JSON: %v\n%s", err, capsJSON)
	}
	if decodedCaps.Name != "clean\x1b[31m" {
		t.Fatalf("bx caps --json altered name: got %q, want %q", decodedCaps.Name, "clean\x1b[31m")
	}
	wantDesc := "Read repo \x1b[31mANSI\x1b[0m \u009b33mC1 \u202eBIDI"
	if len(decodedCaps.Permissions) != 1 || decodedCaps.Permissions[0].Description != wantDesc {
		t.Fatalf("bx caps --json altered description: got %+v, want %q", decodedCaps.Permissions, wantDesc)
	}

	// 3. Branch targets and URLs remain distinct and unmangled in bx add and bx status <id>.
	cg.mu.Lock()
	cg.overrideCapsRaw = nil
	cg.mu.Unlock()

	code, boroughSub, errOut := cg.execCLI(t, context.Background(), workDir, false, "",
		"add",
		"github:contents:write=example/manual-repo@boroughs_east",
		"github:contents:write=example/manual-repo@boroughs_west",
	)
	if code != exitPending || errOut != "" {
		t.Fatalf("boroughs add failed: code=%d err=%q out=%q", code, errOut, boroughSub)
	}
	boroughReqID := extractField(t, boroughSub, "request_id: ")
	code, boroughView, errOut := cg.execCLI(t, context.Background(), workDir, false, "", "status", boroughReqID)
	if code != exitPending || errOut != "" {
		t.Fatalf("boroughs bx status <id> failed: code=%d err=%q out=%q", code, errOut, boroughView)
	}
	for _, want := range []string{
		"example/manual-repo@boroughs_east",
		"example/manual-repo@boroughs_west",
	} {
		if !strings.Contains(boroughView, want) {
			t.Fatalf("boroughs bx status <id> missing %q:\n%s", want, boroughView)
		}
	}
	_, _, _ = cg.execCLI(t, context.Background(), workDir, false, "", "rm", "--all")

	// 4. Write failures on stdout (including /dev/full when available) return
	// exit 1 across all verbs and emit a recovery note on stderr whenever a
	// server mutation already committed.
	env := map[string]string{
		gwclient.EnvOrigin:     cg.origin,
		gwclient.EnvServerCert: cg.pinFile,
	}
	brokenOut := io.Writer(failingWriter{err: errors.New("simulated broken pipe")})
	if devFull, err := os.OpenFile("/dev/full", os.O_WRONLY, 0); err == nil {
		defer devFull.Close()
		brokenOut = devFull
	}

	runBrokenStdout := func(argv ...string) (int, string) {
		var stderr bytes.Buffer
		c := runWithOptions(context.Background(), argv, cliOptions{
			cwd:    workDir,
			getenv: func(k string) string { return env[k] },
			stdin:  strings.NewReader(""),
			stdout: brokenOut,
			stderr: &stderr,
			nowFn:  cg.Now,
		})
		return c, stderr.String()
	}

	// Read-only verbs on broken stdout -> exit 1 with write output error.
	for _, argv := range [][]string{{"caps"}, {"caps", "--json"}, {"docs"}, {"status"}} {
		wCode, wErr := runBrokenStdout(argv...)
		if wCode != exitError || !strings.Contains(wErr, "write output") {
			t.Fatalf("gw %v on broken stdout: code=%d stderr=%q", argv, wCode, wErr)
		}
	}

	// Pending manual add on broken stdout -> exits 1 (NOT 10!) and tells the caller the request committed.
	wCode, wErr := runBrokenStdout("add", "sign:commit")
	if wCode != exitError || !strings.Contains(wErr, "was committed on Bastion; run \"bx status\" to inspect") {
		t.Fatalf("bx add on broken stdout: code=%d stderr=%q", wCode, wErr)
	}

	// Confirm via normal bx status that the request committed, then test status <id>,
	// clear, and rm --all on broken stdout -> all exit 1 (NOT 10 or 0!).
	code, listAfterBroken, _ := cg.execCLI(t, context.Background(), workDir, false, "", "status")
	if code != exitOK || !strings.Contains(listAfterBroken, " pending ") {
		t.Fatalf("expected committed pending request in bx status, got:\n%s", listAfterBroken)
	}
	var committedPendingID string
	for _, line := range strings.Split(listAfterBroken, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 && requestid.Valid(fields[0]) && fields[1] == "pending" {
			committedPendingID = fields[0]
			break
		}
	}
	if committedPendingID == "" {
		t.Fatalf("missing pending request ID in:\n%s", listAfterBroken)
	}
	if sCode, sErr := runBrokenStdout("status", committedPendingID); sCode != exitError || !strings.Contains(sErr, "write output") {
		t.Fatalf("bx status <id> on broken stdout: code=%d stderr=%q", sCode, sErr)
	}
	if cCode, cErr := runBrokenStdout("clear"); cCode != exitError || !strings.Contains(cErr, "pending request was canceled on Bastion; run \"bx status\" to inspect") {
		t.Fatalf("bx clear on broken stdout: code=%d stderr=%q", cCode, cErr)
	}
	code, listAfterClear, _ := cg.execCLI(t, context.Background(), workDir, false, "", "status")
	if code != exitOK || strings.Contains(listAfterClear, " pending ") {
		t.Fatalf("expected bx clear to have canceled pending request, got:\n%s", listAfterClear)
	}
	if rCode, rErr := runBrokenStdout("rm", "--all"); rCode != exitError || !strings.Contains(rErr, "release was committed on Bastion; run \"bx status\" to inspect") {
		t.Fatalf("bx rm --all on broken stdout: code=%d stderr=%q", rCode, rErr)
	}

	// Auto-approved add on broken stdout -> exits 1 (NOT 0!) with committed note carrying its request ID.
	if aCode, aErr := runBrokenStdout("add", "github:contents:read=example/auto-repo"); aCode != exitError || !strings.Contains(aErr, "was committed on Bastion; run \"bx status\" to inspect") || !strings.Contains(aErr, "(request ") {
		t.Fatalf("auto bx add on broken stdout: code=%d stderr=%q", aCode, aErr)
	}
}

func TestCLISubprocessPromptSignalExit(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "bx")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/bx: %v\n%s", err, string(out))
	}

	// 1. Subprocess blocked reading an open stdin pipe (`bx add --json -`)
	// must exit promptly on both SIGINT and SIGTERM after installing NotifyContext.
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run("stdin_pipe_"+sig.String(), func(t *testing.T) {
			pr, pw, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer pw.Close()

			// Shrink pipe buffer best-effort so writing 192 KiB of spaces blocks
			// until the child's readWithContext actively drains stdin.
			shrinkTestPipeBuffer(pw)

			var stdout, stderr bytes.Buffer
			cmd := exec.Command(binPath, "add", "--json", "-")
			cmd.Dir = t.TempDir()
			cmd.Stdin = pr
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				_ = pr.Close()
				t.Fatalf("cmd.Start: %v", err)
			}
			_ = pr.Close()

			wroteCh := make(chan error, 1)
			go func() {
				_, wErr := pw.Write(bytes.Repeat([]byte{' '}, 192<<10))
				wroteCh <- wErr
			}()
			select {
			case wErr := <-wroteCh:
				if wErr != nil {
					t.Fatalf("write to child stdin pipe failed before signal: %v (stderr=%q)", wErr, stderr.String())
				}
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatal("timed out waiting for child to drain stdin pipe")
			}

			if err := cmd.Process.Signal(sig); err != nil {
				_ = cmd.Process.Kill()
				t.Fatalf("Signal(%v): %v", sig, err)
			}

			waitCh := make(chan error, 1)
			go func() { waitCh <- cmd.Wait() }()
			select {
			case waitErr := <-waitCh:
				if waitErr == nil {
					t.Fatalf("expected non-zero exit on %v, got 0", sig)
				}
				if !strings.Contains(stderr.String(), "bx add: interrupted") {
					t.Fatalf("expected interrupted diagnostic on %v, got stderr=%q", sig, stderr.String())
				}
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatalf("bx add --json - hung after %v with open stdin pipe", sig)
			}
		})
	}

	// 2. Subprocess blocked waiting for an exclusively-held `.gw/lock` flock
	// must exit promptly on both SIGINT and SIGTERM.
	// Use wall-clock time so certificates issued by cg are valid in child processes.
	baseNow := time.Now().UTC().Truncate(time.Second)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)
	workDir := filepath.Join(t.TempDir(), "lock-signal-work")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := cg.execCLI(t, context.Background(), workDir, true, "", "init"); code != exitOK || errOut != "" {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}

	// Open the workspace the fixture enrolled, by name: never the
	// caller's BX_DIR or a workspace above the test's directory.
	ws, err := gwclient.DiscoverExisting(context.Background(), workDir, func(k string) string {
		if k == gwclient.EnvDir {
			return filepath.Join(workDir, ".bx")
		}
		return ""
	})
	if err != nil {
		t.Fatalf("DiscoverWorkspace: %v", err)
	}
	defer ws.Close()
	heldLock, err := ws.LockExclusive()
	if err != nil {
		t.Fatalf("LockExclusive: %v", err)
	}
	unlocked := false
	defer func() {
		if !unlocked {
			_ = heldLock.Unlock()
		}
	}()

	lockTarget := filepath.Join(workDir, ".bx", "lock")
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run("workspace_lock_"+sig.String(), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			cmd := exec.Command(binPath, "status")
			cmd.Dir = workDir
			cmd.Env = []string{
				"PATH=" + os.Getenv("PATH"),
				gwclient.EnvOrigin + "=" + cg.origin,
				gwclient.EnvServerCert + "=" + cg.pinFile,
			}
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatalf("cmd.Start: %v", err)
			}

			waitForOpenTargetFD(t, cmd.Process.Pid, lockTarget, 5*time.Second)

			if err := cmd.Process.Signal(sig); err != nil {
				_ = cmd.Process.Kill()
				t.Fatalf("Signal(%v): %v", sig, err)
			}

			waitCh := make(chan error, 1)
			go func() { waitCh <- cmd.Wait() }()
			select {
			case waitErr := <-waitCh:
				if waitErr == nil {
					t.Fatalf("expected non-zero exit on %v while blocked on lock, got 0", sig)
				}
				if !strings.Contains(stderr.String(), "bx status: interrupted") {
					t.Fatalf("expected interrupted diagnostic on %v, got stderr=%q", sig, stderr.String())
				}
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatalf("bx status hung on .gw/lock after %v", sig)
			}
		})
	}

	if err := heldLock.Unlock(); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	unlocked = true

	// 3. Subprocess writing to a closed stdout pipe (fd 1 -> EPIPE / SIGPIPE)
	// must NOT die from SIGPIPE; `bx add`, `bx clear`, and `bx rm --all` must
	// exit 1 and print the committed-change note and `bx status` recovery
	// instruction on stderr.
	runClosedStdoutSubprocess := func(argv ...string) (int, string) {
		t.Helper()
		pr, pw, pErr := os.Pipe()
		if pErr != nil {
			t.Fatal(pErr)
		}
		// Close read end before starting so any write on fd 1 triggers SIGPIPE/EPIPE.
		_ = pr.Close()

		var stderr bytes.Buffer
		cmd := exec.Command(binPath, argv...)
		cmd.Dir = workDir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			gwclient.EnvOrigin + "=" + cg.origin,
			gwclient.EnvServerCert + "=" + cg.pinFile,
		}
		cmd.Stdout = pw
		cmd.Stderr = &stderr
		if sErr := cmd.Start(); sErr != nil {
			_ = pw.Close()
			t.Fatalf("cmd.Start(%v): %v", argv, sErr)
		}
		_ = pw.Close()

		wErr := cmd.Wait()
		var exitErr *exec.ExitError
		if !errors.As(wErr, &exitErr) {
			t.Fatalf("gw %v with closed stdout pipe: expected ExitError, got %v (stderr=%q)", argv, wErr, stderr.String())
		}
		return exitErr.ExitCode(), stderr.String()
	}

	reqExit, reqStderr := runClosedStdoutSubprocess("add", "--lifetime", "default", "github:contents:read=example/auto-repo", "sign:commit")
	if reqExit != exitError || !strings.Contains(reqStderr, "was committed on Bastion; run \"bx status\" to inspect") {
		t.Fatalf("closed-stdout bx add: exit=%d stderr=%q", reqExit, reqStderr)
	}
	code, stAfterReq, _ := cg.execCLI(t, context.Background(), workDir, false, "", "status", "--full")
	if code != exitOK || !strings.Contains(stAfterReq, " pending ") || !strings.Contains(stAfterReq, "live_grants: 1") {
		t.Fatalf("expected pending request and live grant after closed-stdout bx add, got:\n%s", stAfterReq)
	}

	clrExit, clrStderr := runClosedStdoutSubprocess("clear")
	if clrExit != exitError || !strings.Contains(clrStderr, "pending request was canceled on Bastion; run \"bx status\" to inspect") {
		t.Fatalf("closed-stdout bx clear: exit=%d stderr=%q", clrExit, clrStderr)
	}
	code, stAfterClr, _ := cg.execCLI(t, context.Background(), workDir, false, "", "status", "--full")
	if code != exitOK || strings.Contains(stAfterClr, " pending ") || !strings.Contains(stAfterClr, "live_grants: 1") {
		t.Fatalf("expected pending request canceled and live grant kept after closed-stdout bx clear, got:\n%s", stAfterClr)
	}

	relExit, relStderr := runClosedStdoutSubprocess("rm", "--all")
	if relExit != exitError || !strings.Contains(relStderr, "release was committed on Bastion; run \"bx status\" to inspect") {
		t.Fatalf("closed-stdout bx rm --all: exit=%d stderr=%q", relExit, relStderr)
	}
	code, stAfterRel, _ := cg.execCLI(t, context.Background(), workDir, false, "", "status", "--full")
	if code != exitOK || !strings.Contains(stAfterRel, "live_grants: 0") {
		t.Fatalf("expected grants released after closed-stdout bx rm --all, got:\n%s", stAfterRel)
	}
}

func waitForOpenTargetFD(t *testing.T, pid int, wantTarget string, timeout time.Duration) {
	t.Helper()
	fdDir := fmt.Sprintf("/proc/%d/fd", pid)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()

	for {
		entries, err := os.ReadDir(fdDir)
		if err == nil {
			for _, e := range entries {
				link, lErr := os.Readlink(filepath.Join(fdDir, e.Name()))
				if lErr == nil && link == wantTarget {
					return
				}
			}
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatalf("timed out waiting for pid %d to open %s", pid, wantTarget)
		}
	}
}

func TestCLIAutoSourceIPLookupOrderAndRejectionOutput(t *testing.T) {
	baseNow := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)

	// 1. Uninitialized workspace must fail locally before calling resolveAutoIP.
	uninitDir := filepath.Join(t.TempDir(), "uninit")
	if err := os.Mkdir(uninitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var autoCalls atomic.Int32
	code, out, errOut := cg.execCLIWithAutoIP(
		t,
		context.Background(),
		uninitDir,
		false,
		"",
		func(context.Context, gwclient.GetenvFunc) (string, error) {
			autoCalls.Add(1)
			return "93.184.216.77", nil
		},
		"add", "aws:assume=deploy-role", "--source-ip", "auto",
	)
	if code != exitError || out != "" || autoCalls.Load() != 0 {
		t.Fatalf("expected uninitialized workspace to fail before auto IP lookup, got code=%d calls=%d out=%q err=%q",
			code, autoCalls.Load(), out, errOut)
	}

	// 2. When the server rejects the resolved source IP (outside 93.184.216.0/24),
	// stdout stays empty while stderr prints the resolved source_ip and pair error.
	workDir := filepath.Join(t.TempDir(), "autoip-reject")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if initCode, _, initErr := cg.execCLI(t, context.Background(), workDir, true, "", "init"); initCode != exitOK || initErr != "" {
		t.Fatalf("bx init: code=%d err=%q", initCode, initErr)
	}

	code, out, errOut = cg.execCLIWithAutoIP(
		t,
		context.Background(),
		workDir,
		false,
		"",
		func(context.Context, gwclient.GetenvFunc) (string, error) {
			return "8.8.8.8", nil
		},
		"add", "aws:assume=deploy-role", "--source-ip", "auto",
	)
	if code != exitError || out != "" {
		t.Fatalf("expected exit 1 and empty stdout on rejected source_ip, got code=%d out=%q err=%q", code, out, errOut)
	}
	if !strings.Contains(errOut, "bx add: resolved source_ip: 8.8.8.8") || !strings.Contains(errOut, "invalid_source_ip") {
		t.Fatalf("expected stderr to show resolved source_ip and invalid_source_ip, got:\n%s", errOut)
	}
}

func TestCLIAWSSourceIPDefaultAutoOverrideAndErrors(t *testing.T) {
	baseNow := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)

	workDir := filepath.Join(t.TempDir(), "aws-default-ip")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := cg.execCLI(t, context.Background(), workDir, true, "", "init"); code != exitOK || errOut != "" {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}

	// 1. Omitting --source-ip for a bound template defaults to auto lookup via the seam.
	var autoCalls atomic.Int32
	fakeAuto := func(context.Context, gwclient.GetenvFunc) (string, error) {
		autoCalls.Add(1)
		return "93.184.216.77", nil
	}
	code, out, errOut := cg.execCLIWithAutoIP(t, context.Background(), workDir, false, "", fakeAuto,
		"add", "--lifetime", "default", "aws:assume=deploy-role",
	)
	if code != exitOK || errOut != "" || autoCalls.Load() != 1 ||
		!strings.Contains(out, "source_ip: 93.184.216.77") ||
		!strings.Contains(out, "new aws:assume deploy-role source_ip=93.184.216.77 ") {
		t.Fatalf("default auto source IP: code=%d calls=%d out=%q err=%q", code, autoCalls.Load(), out, errOut)
	}

	// 2. Resource-scoped target and mixed batch with non-AWS pair apply auto IP only to bound AWS pairs.
	autoCalls.Store(0)
	code, out, errOut = cg.execCLIWithAutoIP(t, context.Background(), workDir, false, "", fakeAuto,
		"add", "--lifetime", "default", "aws:assume=deploy-role@arn:aws:s3:::example-bucket/obj", "github:contents:read=example/auto-repo",
	)
	if code != exitOK || errOut != "" || autoCalls.Load() != 1 ||
		!strings.Contains(out, "new aws:assume deploy-role@arn:aws:s3:::example-bucket/obj source_ip=93.184.216.77 ") ||
		!strings.Contains(out, "new github:contents:read example/auto-repo ") {
		t.Fatalf("mixed batch default auto source IP: code=%d calls=%d out=%q err=%q", code, autoCalls.Load(), out, errOut)
	}

	// 3. Explicit --source-ip <ip> overrides without calling auto lookup.
	autoCalls.Store(0)
	code, out, errOut = cg.execCLIWithAutoIP(t, context.Background(), workDir, false, "", fakeAuto,
		"add", "--lifetime", "default", "aws:assume=deploy-role", "--source-ip", "93.184.216.88",
	)
	if code != exitOK || errOut != "" || autoCalls.Load() != 0 ||
		!strings.Contains(out, "new aws:assume deploy-role source_ip=93.184.216.88 ") {
		t.Fatalf("explicit --source-ip override: code=%d calls=%d out=%q err=%q", code, autoCalls.Load(), out, errOut)
	}

	// 4. Unbound template (source-ip-from-agent: false) does not trigger auto lookup.
	autoCalls.Store(0)
	code, out, errOut = cg.execCLIWithAutoIP(t, context.Background(), workDir, false, "", fakeAuto,
		"add", "--lifetime", "default", "aws:assume=unbound-role",
	)
	if code != exitOK || errOut != "" || autoCalls.Load() != 0 ||
		!strings.Contains(out, "new aws:assume unbound-role ") {
		t.Fatalf("unbound template skipped auto lookup: code=%d calls=%d out=%q err=%q", code, autoCalls.Load(), out, errOut)
	}

	// 4b. Explicit --source-ip auto behaves like an omitted flag: one lookup,
	// bound only to the bound template in a mixed batch.
	autoCalls.Store(0)
	code, out, errOut = cg.execCLIWithAutoIP(t, context.Background(), workDir, false, "", fakeAuto,
		"add", "--lifetime", "default", "aws:assume=deploy-role@arn:aws:s3:::example-bucket/explicit-auto",
		"aws:assume=unbound-role@arn:aws:s3:::example-bucket/explicit-auto",
		"github:contents:read=example/auto-repo", "--source-ip", "auto",
	)
	if code != exitOK || errOut != "" || autoCalls.Load() != 1 {
		t.Fatalf("explicit --source-ip auto mixed batch: code=%d calls=%d out=%q err=%q", code, autoCalls.Load(), out, errOut)
	}
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.Contains(line, "aws:assume deploy-role@") && !strings.Contains(line, "source_ip=93.184.216.77"):
			t.Fatalf("explicit auto: bound template line lacks source IP: %q", line)
		case strings.Contains(line, "aws:assume unbound-role@") && strings.Contains(line, "source_ip="):
			t.Fatalf("explicit auto: unbound template line has a source IP: %q", line)
		}
	}
	if !strings.Contains(out, "aws:assume deploy-role@") || !strings.Contains(out, "aws:assume unbound-role@") {
		t.Fatalf("explicit auto: missing AWS pairs in output %q", out)
	}

	// 5. Lookup failure fails with one clear line, no Go transport text,
	// and tells the agent to pass --source-ip <ip>: the real lookup,
	// through an HTTPS proxy that refuses connections.
	unreachable, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := unreachable.Addr().String()
	_ = unreachable.Close()
	failAuto := func(ctx context.Context, getenv gwclient.GetenvFunc) (string, error) {
		return gwclient.PublicIPv4(ctx, func(k string) string {
			if k == "HTTPS_PROXY" {
				return "http://" + proxyAddr
			}
			return getenv(k)
		})
	}
	code, out, errOut = cg.execCLIWithAutoIP(t, context.Background(), workDir, false, "", failAuto,
		"add", "--lifetime", "default", "aws:assume=deploy-role",
	)
	const wantLookupErr = "bx add: could not look up this machine's public IPv4 address: could not reach checkip.amazonaws.com through the HTTPS proxy; pass --source-ip <ip>\n"
	if code != exitError || out != "" || errOut != wantLookupErr {
		t.Fatalf("lookup failure: code=%d out=%q err=%q, want %q", code, out, errOut, wantLookupErr)
	}

	// 6. Raw --json request omitting source_ip for a bound template is rejected by Bastion with source_ip_required.
	rawJSON := `{"pairs":[{"permission":"aws:assume","target":"deploy-role"}]}`
	code, out, errOut = cg.execCLIWithAutoIP(t, context.Background(), workDir, false, rawJSON, fakeAuto,
		"add", "--json", "-",
	)
	if code != exitError || out != "" || !strings.Contains(errOut, "source_ip_required") {
		t.Fatalf("raw --json without source_ip: code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestCLIControlVerbsAutoRejectReleaseCapsAndDocs(t *testing.T) {
	baseNow := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)

	workDir := filepath.Join(t.TempDir(), "agent-work")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. bx init
	code, out, errOut := cg.execCLI(t, context.Background(), workDir, true, "", "init")
	if code != exitOK || errOut != "" || !strings.Contains(out, "status: enrolled\n") {
		t.Fatalf("bx init: code=%d out=%q err=%q", code, out, errOut)
	}
	name := initOutputName(t, out)

	// 2. bx caps (plain text and --json) & bx docs
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "caps", "--full")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx caps --full: code=%d err=%q", code, errOut)
	}
	for _, want := range []string{
		"name: " + name + "\n",
		"client: cli-client",
		"branch_prefix: agent/" + name + "/",
		"commit_identity: CLI Signer <cli-signer@example.com>",
		"permissions:",
		"aws_templates: 2",
		"deploy-role source_ip_from_agent=true source_ips=93.184.216.0/24",
		"unbound-role source_ip_from_agent=false",
		"boxes: 1",
		"hetzner_projects: 1",
		"live_grants: 0",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("bx caps --full missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "svc-api") {
		t.Fatalf("bx caps --full leaked unruled secret svc-api:\n%s", out)
	}

	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "caps", "--full", "--json")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx caps --json: code=%d err=%q", code, errOut)
	}
	var parsedCaps gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(out), &parsedCaps); err != nil || parsedCaps.Name != name {
		t.Fatalf("bx caps --json invalid: err=%v parsed=%+v", err, parsedCaps)
	}
	if !strings.Contains(out, `"source_ip_from_agent": true`) || !strings.Contains(out, `"source_ip_from_agent": false`) {
		t.Fatalf("bx caps --json missing explicit source_ip_from_agent booleans:\n%s", out)
	}

	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "docs")
	if code != exitOK || errOut != "" || !strings.HasPrefix(out, "# Bastion overview") {
		t.Fatalf("bx docs default: code=%d err=%q out=%q", code, errOut, out)
	}
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "docs", "requests")
	if code != exitOK || errOut != "" || !strings.HasPrefix(out, "# Request access") {
		t.Fatalf("bx docs requests: code=%d err=%q out=%q", code, errOut, out)
	}
	if !strings.Contains(out, "\nPlease approve <approval_url>\n") {
		t.Fatalf("bx docs requests missing approval message template:\n%s", out)
	}
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "docs", "no-such-topic")
	if code != exitError || out != "" || !strings.Contains(errOut, "topic_not_found") {
		t.Fatalf("bx docs unknown: code=%d out=%q err=%q", code, out, errOut)
	}

	// 3. Server-side rejection: mixed valid auto pair + invalid pairs + pasted credential.
	// pair[i] maps 1-to-1 to positional arguments; nothing is changed; stdout is empty.
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "",
		"add", "--lifetime", "default",
		"github:contents:read=example/auto-repo",
		"gwc_accidental_paste_token=bad",
		"github:contents:read=not-a-valid-slug",
	)
	if code == exitOK {
		t.Fatalf("expected non-zero exit on rejection, got 0 (out=%q err=%q)", out, errOut)
	}
	if out != "" || strings.Contains(errOut, "approval_url") {
		t.Fatalf("expected empty stdout and no approval_url on rejection, got out=%q err=%q", out, errOut)
	}
	if strings.Contains(errOut, "gwc_accidental_paste_token") {
		t.Fatalf("rejection echoed pasted secret: %q", errOut)
	}
	for _, want := range []string{
		"request rejected; nothing was changed",
		"pair[1] (invalid_pair):",
		"pair[2] (invalid_pair):",
		"suggestion:",
		"usage:",
	} {
		if !strings.Contains(errOut, want) {
			t.Fatalf("rejection stderr missing %q:\n%s", want, errOut)
		}
	}

	// Reject bad --lifetime 0s and unapprovable pair (svc-api has no access rule -> permission_denied).
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "",
		"add", "--lifetime", "default", "github:contents:read=example/auto-repo", "--lifetime", "0s",
	)
	if code == exitOK || out != "" || !strings.Contains(errOut, "invalid_lifetime") || !strings.Contains(errOut, "suggestion:") || !strings.Contains(errOut, "usage:") {
		t.Fatalf("bad lifetime rejection: code=%d out=%q err=%q", code, out, errOut)
	}

	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "",
		"add", "--lifetime", "default", "token:use=svc-api@https://svc.example.com",
	)
	if code == exitOK || out != "" || strings.Contains(errOut, "approval_url") || !strings.Contains(errOut, "permission_denied") {
		t.Fatalf("unapprovable pair rejection: code=%d out=%q err=%q", code, out, errOut)
	}

	// Confirm zero live grants and zero requests were created after all rejections.
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "status", "--full")
	if code != exitOK || !strings.Contains(out, "live_grants: 0") || !strings.Contains(out, "requests: 0") {
		t.Fatalf("expected zero state after rejections, got code=%d out=%q err=%q", code, out, errOut)
	}

	// 4. Auto-approved add flows using single perm[=target]... grammar:
	// multiple repo pairs, targetless ssh:prod-box:ops, held, extension,
	// Hetzner [env=dev], and AWS --source-ip auto.
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "",
		"add", "--lifetime", "default",
		"github:contents:write=example/auto-repo@*",
		"github:contents:read=example/auto-two",
		"ssh:prod-box:ops",
		"--lifetime", "1h", "--refresh=false",
	)
	if code != exitOK || errOut != "" {
		t.Fatalf("bx add auto multi-pair: code=%d err=%q out=%q", code, errOut, out)
	}
	if !strings.Contains(out, "status: approved") ||
		!strings.Contains(out, "new github:contents:write example/auto-repo@* ") ||
		!strings.Contains(out, "new github:contents:read example/auto-two ") ||
		!strings.Contains(out, "new ssh:prod-box:ops ") ||
		strings.Contains(out, "approval_url") {
		t.Fatalf("unexpected auto-approved output:\n%s", out)
	}

	// Add narrower target with shorter lifetime -> held.
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "",
		"add", "--lifetime", "default", "github:contents:write=example/auto-repo@feat", "--lifetime", "30m", "--refresh=false",
	)
	if code != exitOK || !strings.Contains(out, "held github:contents:write example/auto-repo@feat ") {
		t.Fatalf("expected held outcome, got code=%d out=%q err=%q", code, out, errOut)
	}

	// Add narrower target with longer lifetime -> extension.
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "",
		"add", "--lifetime", "default", "github:contents:write=example/auto-repo@feat", "--lifetime", "2h", "--refresh=false",
	)
	if code != exitOK || !strings.Contains(out, "extension github:contents:write example/auto-repo@feat ") {
		t.Fatalf("expected extension outcome, got code=%d out=%q err=%q", code, out, errOut)
	}

	// Add Hetzner target containing '=' inside label selector [env=dev].
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "",
		"add", "--lifetime", "default", "hcloud:write=staging[env=dev]",
	)
	if code != exitOK || !strings.Contains(out, "new hcloud:write staging[env=dev] ") {
		t.Fatalf("expected hcloud:write=staging[env=dev] new grant, got code=%d out=%q err=%q", code, out, errOut)
	}

	// Add AWS with --source-ip auto (prints resolved IP and binds grant).
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "",
		"add", "--lifetime", "default", "aws:assume=deploy-role", "--source-ip", "auto",
	)
	if code != exitOK || !strings.Contains(out, "source_ip: 93.184.216.77") || !strings.Contains(out, "new aws:assume deploy-role source_ip=93.184.216.77 ") {
		t.Fatalf("expected AWS auto source IP grant, got code=%d out=%q err=%q", code, out, errOut)
	}

	// Add via --json - (stdin).
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false,
		`{"pairs":[{"permission":"github:contents:write","target":"example/auto-repo@*"}],"defaults":{"lifetime":"30m","refresh":false}}`,
		"add", "--json", "-",
	)
	if code != exitOK || !strings.Contains(out, "held github:contents:write example/auto-repo@* ") {
		t.Fatalf("expected held from --json -, got code=%d out=%q err=%q", code, out, errOut)
	}

	// 5. Release via bx rm by --grant ID (unknown and repeatable valid IDs), exact branch pair,
	// AWS source-ip pair, invalid pair rejection, and --all.
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "",
		"rm", "--grant", "gr_"+strings.Repeat("0", 64),
	)
	if code != exitError || out != "" || !strings.Contains(errOut, "grant_not_found") {
		t.Fatalf("expected grant_not_found on unknown grant ID, got code=%d out=%q err=%q", code, out, errOut)
	}

	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "",
		"rm", "bad_perm=bad_target",
	)
	if code != exitError || out != "" || !strings.Contains(errOut, "invalid_pair") || !strings.Contains(errOut, "suggestion:") || !strings.Contains(errOut, "usage:") {
		t.Fatalf("expected pair rejection detail on invalid rm pair, got code=%d out=%q err=%q", code, out, errOut)
	}

	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "",
		"rm", "github:contents:write=example/auto-repo@feat",
	)
	if code != exitOK || !strings.Contains(out, "released_grants: 1") {
		t.Fatalf("expected branch rm, got code=%d out=%q err=%q", code, out, errOut)
	}

	// Extract hcloud and ssh grant IDs from bx status and release both via repeatable --grant.
	code, statusOut, _ := cg.execCLI(t, context.Background(), workDir, false, "", "status")
	if code != exitOK {
		t.Fatalf("bx status failed: %d", code)
	}
	var hcloudGrantID, sshGrantID string
	for _, line := range strings.Split(statusOut, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "gr_") && strings.Contains(trimmed, " hcloud:write staging[env=dev] ") {
			hcloudGrantID, _, _ = strings.Cut(trimmed, " ")
		}
		if strings.HasPrefix(trimmed, "gr_") && strings.Contains(trimmed, " ssh:prod-box:ops ") {
			sshGrantID, _, _ = strings.Cut(trimmed, " ")
		}
	}
	if hcloudGrantID == "" || sshGrantID == "" {
		t.Fatalf("could not find hcloud/ssh grant IDs in status:\n%s", statusOut)
	}
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "",
		"rm", "--grant", hcloudGrantID, "--grant", sshGrantID,
	)
	if code != exitOK || !strings.Contains(out, "released_grants: 2") || !strings.Contains(out, hcloudGrantID) || !strings.Contains(out, sshGrantID) {
		t.Fatalf("expected rm --grant x2, got code=%d out=%q err=%q", code, out, errOut)
	}

	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "",
		"rm", "aws:assume=deploy-role", "--source-ip", "93.184.216.77",
	)
	if code != exitOK || !strings.Contains(out, "released_grants: 1") {
		t.Fatalf("expected AWS source-ip rm, got code=%d out=%q err=%q", code, out, errOut)
	}

	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "",
		"rm", "--all",
	)
	if code != exitOK || !strings.Contains(out, "released_grants: 2") || !strings.Contains(out, "remaining_grants: 0") {
		t.Fatalf("expected rm --all to clear 2 remaining grants, got code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestCLIPendingFlowsWaitRenewalAndControlOnlyWarnings(t *testing.T) {
	// Configure 5-day max_identity_age so advancing +3d triggers daily renewal
	// and enters the <=3d control-verb enrollment expiry warning window.
	baseNow := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 5*24*time.Hour)

	workDir := filepath.Join(t.TempDir(), "pending-work")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}

	code, initOut, errOut := cg.execCLI(t, context.Background(), workDir, true, "", "init")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}
	name := initOutputName(t, initOut)

	// 0. bx wait with no pending request says so and exits 1; bx clear says no pending request and exits 0.
	code, out, errOut := cg.execCLI(t, context.Background(), workDir, false, "", "wait")
	if code != exitError || out != "" || !strings.Contains(errOut, "no pending request") {
		t.Fatalf("bx wait with no pending request: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "clear")
	if code != exitOK || errOut != "" || !strings.Contains(out, "no pending request") {
		t.Fatalf("bx clear with no pending request: code=%d out=%q err=%q", code, out, errOut)
	}

	// 1. Submit mixed batch directly to mgr.AgentHandler() (1 auto-approved + 1 pending manual pair):
	// prints new outcome per pair and approval_url, exits 10 (pending).
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "",
		"add", "--lifetime", "default",
		"github:contents:read=example/auto-repo",
		"github:contents:write=example/manual-repo",
	)
	if code != exitPending || errOut != "" {
		t.Fatalf("expected exit 10 (pending) and empty stderr, got code=%d err=%q out=%q", code, errOut, out)
	}
	reqID := extractField(t, out, "request_id: ")
	if !requestid.Valid(reqID) {
		t.Fatalf("unexpected non-base32 reqID=%q", reqID)
	}
	approvalURL := extractField(t, out, "approval_url: ")
	if approvalURL != "https://approve.example.internal/approve/"+reqID {
		t.Fatalf("unexpected approval_url=%q for reqID=%q", approvalURL, reqID)
	}
	// bx add prints when the pending request expires: the default 24h
	// approval window after creation, as bx status reports it.
	addExpires := extractField(t, out, "expires_at: ")
	code, statusOut, errOut := cg.execCLI(t, context.Background(), workDir, false, "", "status", reqID)
	if code != exitPending {
		t.Fatalf("bx status of pending request: code=%d out=%q err=%q", code, statusOut, errOut)
	}
	created, cerr := time.Parse(time.RFC3339, extractField(t, statusOut, "created_at: "))
	expires, eerr := time.Parse(time.RFC3339, addExpires)
	if cerr != nil || eerr != nil || extractField(t, statusOut, "expires_at: ") != addExpires || expires.Sub(created) != 24*time.Hour {
		t.Fatalf("bx add expires_at %q, bx status %q: want both 24h after created_at", addExpires, statusOut)
	}
	if !strings.Contains(out, "new github:contents:read example/auto-repo grant_id=gr_") ||
		!strings.Contains(out, "new github:contents:write example/manual-repo@* pending ") {
		t.Fatalf("unexpected mixed pending output:\n%s", out)
	}

	// 2. Second bx add appends to the same pending request, returns its own record ID, and prints the same approval_url.
	code, secondOut, errOut := cg.execCLI(t, context.Background(), workDir, false, "", "add", "--lifetime", "default", "sign:commit")
	if code != exitPending || errOut != "" {
		t.Fatalf("second bx add: code=%d err=%q out=%q", code, errOut, secondOut)
	}
	reqID2 := extractField(t, secondOut, "request_id: ")
	if reqID2 == "" || reqID2 == reqID {
		t.Fatalf("second bx add request_id = %q, want distinct ID != %q", reqID2, reqID)
	}
	if gotURL := extractField(t, secondOut, "approval_url: "); gotURL != approvalURL {
		t.Fatalf("second bx add approval_url = %q, want %q", gotURL, approvalURL)
	}
	if !strings.Contains(secondOut, "new sign:commit pending ") {
		t.Fatalf("second bx add missing its pair:\n%s", secondOut)
	}

	// 3. bx status --full (without ID) shows 1 live grant and 2 request records with approval_url, exits 0.
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "status", "--full")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx status list: code=%d err=%q", code, errOut)
	}
	if !strings.Contains(out, "live_grants: 1") || !strings.Contains(out, "requests: 2") || !strings.Contains(out, "approval_url="+approvalURL) {
		t.Fatalf("unexpected bx status output:\n%s", out)
	}

	// 4. bx status <id> (without --wait) while pending exits 10 and includes approval_url.
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "status", reqID)
	if code != exitPending || !strings.Contains(out, "status: pending") || !strings.Contains(out, "approval_url: "+approvalURL) {
		t.Fatalf("bx status <id> pending: code=%d out=%q err=%q", code, out, errOut)
	}

	// 5. bx clear cancels the pending request while leaving active grants untouched!
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "clear")
	if code != exitOK || errOut != "" || !strings.Contains(out, "canceled: "+reqID) {
		t.Fatalf("bx clear: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, _ = cg.execCLI(t, context.Background(), workDir, false, "", "status", reqID)
	if code != exitError || !strings.Contains(out, "status: canceled") {
		t.Fatalf("expected canceled request status to exit 1, got code=%d out=%q", code, out)
	}
	code, out, _ = cg.execCLI(t, context.Background(), workDir, false, "", "status", reqID2)
	if code != exitError || !strings.Contains(out, "status: canceled") {
		t.Fatalf("expected canceled appended record status to exit 1, got code=%d out=%q", code, out)
	}
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "status", "--full")
	if code != exitOK || errOut != "" || !strings.Contains(out, "live_grants: 1") {
		t.Fatalf("bx clear must not touch live grants:\n%s", out)
	}

	// 6. Next bx add starts a new pending request with a new ID, and bx wait approves it (exit 0).
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "add", "--lifetime", "default", "github:contents:write=example/manual-repo")
	if code != exitPending || errOut != "" {
		t.Fatalf("bx add after clear: code=%d err=%q out=%q", code, errOut, out)
	}
	nextReqID := extractField(t, out, "request_id: ")
	if nextReqID == reqID {
		t.Fatalf("bx add after clear reused ID %q", reqID)
	}
	cg.setOnFirstWait(func(polledID string) {
		_ = cg.approvePendingRequest(polledID)
	})
	pollsBefore := cg.waitPolls.Load()
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "wait")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx wait approved: code=%d err=%q out=%q", code, errOut, out)
	}
	if cg.waitPolls.Load() <= pollsBefore {
		t.Fatal("expected bx wait to issue long-poll query with ?wait=")
	}
	if !strings.Contains(out, "status: approved") || !strings.Contains(out, "new github:contents:write example/manual-repo@* grant_id=gr_") {
		t.Fatalf("unexpected approved wait output:\n%s", out)
	}

	// Fast decision: bx wait when nothing is pending reports the identity's most recent
	// request with the same exit code (here, the just-approved request -> exit 0).
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "wait")
	if code != exitOK || errOut != "" || !strings.Contains(out, "request_id: "+nextReqID) || !strings.Contains(out, "status: approved") {
		t.Fatalf("bx wait after approval: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "status", "--full")
	if code != exitOK || errOut != "" || !strings.Contains(out, "live_grants: 2") {
		t.Fatalf("bx status after approval: code=%d out=%q err=%q", code, out, errOut)
	}

	// 7. Declined request with bx wait -> exit 11 (exitDeclined), both during wait and on fast decline.
	code, out, _ = cg.execCLI(t, context.Background(), workDir, false, "", "add", "--lifetime", "default", "sign:commit")
	if code != exitPending {
		t.Fatalf("expected pending sign:commit request, got code=%d out=%q", code, out)
	}
	signReqID := extractField(t, out, "request_id: ")
	if signReqID == nextReqID {
		t.Fatalf("bx add after approve reused ID %q", nextReqID)
	}
	cg.setOnFirstWait(func(polledID string) {
		ctx := context.Background()
		if view, err := cg.mgr.ApprovePageView(ctx, polledID); err == nil {
			ctx = credservice.WithRequestNonce(ctx, view.RequestNonce)
		}
		_ = cg.mgr.DeclineRequest(ctx, polledID, cg.approver, nil)
	})
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "wait")
	if code != exitDeclined || !strings.Contains(out, "status: declined") || !strings.Contains(out, "terminal_reason: request_declined") {
		t.Fatalf("expected exit 11 declined, got code=%d out=%q err=%q", code, out, errOut)
	}

	// Fast-decline race: human declines before bx wait runs -> bx wait still reports declined (exit 11).
	code, out, _ = cg.execCLI(t, context.Background(), workDir, false, "", "add", "--lifetime", "default", "sign:commit")
	if code != exitPending {
		t.Fatalf("expected pending sign:commit for fast decline, got code=%d out=%q", code, out)
	}
	fastDeclineID := extractField(t, out, "request_id: ")
	{
		ctx := context.Background()
		view, err := cg.mgr.ApprovePageView(ctx, fastDeclineID)
		if err != nil {
			t.Fatal(err)
		}
		if err := cg.mgr.DeclineRequest(credservice.WithRequestNonce(ctx, view.RequestNonce), fastDeclineID, cg.approver, nil); err != nil {
			t.Fatal(err)
		}
	}
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "wait")
	if code != exitDeclined || errOut != "" || !strings.Contains(out, "request_id: "+fastDeclineID) || !strings.Contains(out, "status: declined") {
		t.Fatalf("fast-decline bx wait: code=%d out=%q err=%q", code, out, errOut)
	}

	// Fast-approve race: human approves before bx wait runs -> bx wait still reports approved (exit 0).
	code, out, _ = cg.execCLI(t, context.Background(), workDir, false, "", "add", "--lifetime", "default", "sign:commit")
	if code != exitPending {
		t.Fatalf("expected pending sign:commit for fast approve, got code=%d out=%q", code, out)
	}
	fastApproveID := extractField(t, out, "request_id: ")
	if err := cg.approvePendingRequest(fastApproveID); err != nil {
		t.Fatalf("approve fastApproveID: %v", err)
	}
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "wait")
	if code != exitOK || errOut != "" || !strings.Contains(out, "request_id: "+fastApproveID) ||
		!strings.Contains(out, "status: approved") || !strings.Contains(out, "new sign:commit grant_id=gr_") {
		t.Fatalf("fast-approve bx wait: code=%d out=%q err=%q", code, out, errOut)
	}
	// Release sign:commit so subsequent tests can request it again.
	code, _, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "rm", "sign:commit")
	if code != exitOK || errOut != "" {
		t.Fatalf("rm sign:commit: code=%d err=%q", code, errOut)
	}

	// 8. Interrupted bx wait -> exits 1 cleanly when context is canceled during ?wait=.
	code, _, _ = cg.execCLI(t, context.Background(), workDir, false, "", "add", "--lifetime", "default", "sign:commit")
	if code != exitPending {
		t.Fatalf("expected pending request, got code=%d", code)
	}
	cancelCtx, cancelFn := context.WithCancel(context.Background())
	defer cancelFn()
	cg.setOnFirstWait(func(string) {
		cancelFn()
	})
	code, _, errOut = cg.execCLI(t, cancelCtx, workDir, false, "", "wait")
	if code != exitError || !strings.Contains(errOut, "bx wait: interrupted") {
		t.Fatalf("expected exit 1 interrupted on canceled wait, got code=%d err=%q", code, errOut)
	}
	_, _, _ = cg.execCLI(t, context.Background(), workDir, false, "", "clear")

	// 9. Expired pending request -> bx status <id> exits 12 (exitExpired), and bx wait reports expired when expiring mid-wait.
	code, out, _ = cg.execCLI(t, context.Background(), workDir, false, "", "add", "--lifetime", "default", "sign:commit")
	if code != exitPending {
		t.Fatalf("expected pending sign:commit, got code=%d", code)
	}
	expReqID := extractField(t, out, "request_id: ")
	cg.Advance(24*time.Hour + time.Minute)
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "status", expReqID)
	if code != exitExpired || !strings.Contains(out, "status: expired") {
		t.Fatalf("expected exit 12 expired, got code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "wait")
	if code != exitExpired || !strings.Contains(out, "request_id: "+expReqID) || !strings.Contains(out, "status: expired") {
		t.Fatalf("bx wait on expired recent request: code=%d out=%q err=%q", code, out, errOut)
	}

	// 10. Advance clock +3 days (now 2 days left of 5-day max_identity_age, >24h since issuance):
	// Control verbs renew on demand AND emit <=3d enrollment expiry warning on stderr;
	// offline commands (--help, --version) never emit warnings.
	cg.Advance(3 * 24 * time.Hour)

	// Even after terminal grace, an identity's newest record remains retained so bx wait still answers it.
	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "wait")
	if code != exitExpired || !strings.Contains(out, "request_id: "+expReqID) || !strings.Contains(out, "status: expired") {
		t.Fatalf("bx wait after terminal grace: code=%d out=%q err=%q", code, out, errOut)
	}

	code, _, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "--version")
	if code != exitOK || errOut != "" {
		t.Fatalf("offline --version must not emit warnings: code=%d err=%q", code, errOut)
	}

	code, out, errOut = cg.execCLI(t, context.Background(), workDir, false, "", "caps")
	if code != exitOK || !strings.Contains(out, "name: "+name+"\n") {
		t.Fatalf("bx caps near expiry failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if got := strings.Count(errOut, "bx: warning: enrollment expires in"); got != 1 {
		t.Fatalf("expected 1 <=3d enrollment expiry warning on bx caps stderr, got %d (%q)", got, errOut)
	}
}

func TestCLIControlEnrollmentWarningFromHeader(t *testing.T) {
	baseNow := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	// 3-day max-identity-age: after 1h, enrollment has 2d23h left (within the <=3d
	// warning threshold), while the leaf is only 1h old with >24h remaining so
	// NeedsRenewal is false and no /renew request is made.
	cg := startCLIRealGateway(t, baseNow, 3*24*time.Hour)

	workDir := filepath.Join(t.TempDir(), "warn-hdr")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := cg.execCLI(t, t.Context(), workDir, true, "", "init"); code != exitOK || errOut != "" {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}

	cg.Advance(time.Hour)
	capsBefore := cg.capsHits.Load()
	renewBefore := cg.renewHits.Load()

	// Non-AWS gw request warns from the control response header with no extra calls.
	code, out, errOut := cg.execCLI(t, t.Context(), workDir, false, "", "add", "sign:commit")
	if code != exitPending {
		t.Fatalf("gw request sign:commit: code=%d out=%q err=%q", code, out, errOut)
	}
	if got := strings.Count(errOut, "bx: warning: enrollment expires in"); got != 1 {
		t.Fatalf("gw request (non-AWS) expected 1 enrollment expiry warning, got %d (%q)", got, errOut)
	}
	reqID := extractField(t, out, "request_id: ")

	// bx status <id> warns from the control response header with no extra calls.
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "status", reqID)
	if code != exitPending || !strings.Contains(out, "status: pending") {
		t.Fatalf("bx status <id>: code=%d out=%q err=%q", code, out, errOut)
	}
	if got := strings.Count(errOut, "bx: warning: enrollment expires in"); got != 1 {
		t.Fatalf("bx status <id> expected 1 enrollment expiry warning, got %d (%q)", got, errOut)
	}

	// gw release warns from the control response header with no extra calls.
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "rm", "--all")
	if code != exitOK {
		t.Fatalf("gw release --all: code=%d out=%q err=%q", code, out, errOut)
	}
	if got := strings.Count(errOut, "bx: warning: enrollment expires in"); got != 1 {
		t.Fatalf("gw release expected 1 enrollment expiry warning, got %d (%q)", got, errOut)
	}

	if gotCaps, gotRenew := cg.capsHits.Load()-capsBefore, cg.renewHits.Load()-renewBefore; gotCaps != 0 || gotRenew != 0 {
		t.Fatalf("expected 0 /capabilities and 0 /renew calls across request/status/release, got caps=%d renew=%d", gotCaps, gotRenew)
	}
}

func TestCLIWaitReportsNewestAddAcrossPendingAndAutoOrHeld(t *testing.T) {
	baseNow := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)

	workDir := filepath.Join(t.TempDir(), "wait-seq")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := cg.execCLI(t, t.Context(), workDir, true, "", "init"); code != exitOK || errOut != "" {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}

	// 1. Start a pending manual request.
	code, out, errOut := cg.execCLI(t, t.Context(), workDir, false, "", "add", "--lifetime", "default", "sign:commit")
	if code != exitPending || errOut != "" {
		t.Fatalf("manual add: code=%d out=%q err=%q", code, out, errOut)
	}
	pendID := extractField(t, out, "request_id: ")
	pendURL := extractField(t, out, "approval_url: ")

	// 2. Auto-only add while manual request is pending records its own approved entry;
	// bx wait reports the auto-only add immediately (exit 0) without blocking on the older pending request.
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "add", "--lifetime", "default", "github:contents:read=example/auto-repo")
	if code != exitOK || errOut != "" || !strings.Contains(out, "status: approved") || strings.Contains(out, "approval_url:") {
		t.Fatalf("auto-only add while pending: code=%d out=%q err=%q", code, out, errOut)
	}
	autoID := extractField(t, out, "request_id: ")
	if autoID == pendID {
		t.Fatalf("auto-only add reused pending request ID %q", pendID)
	}

	pollsBefore := cg.waitPolls.Load()
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "wait")
	if code != exitOK || errOut != "" || cg.waitPolls.Load() != pollsBefore ||
		!strings.Contains(out, "request_id: "+autoID) ||
		!strings.Contains(out, "status: approved") ||
		!strings.Contains(out, "new github:contents:read example/auto-repo grant_id=gr_") {
		t.Fatalf("bx wait after pending+auto-only: code=%d polls=%d out=%q err=%q", code, cg.waitPolls.Load()-pollsBefore, out, errOut)
	}
	// The older manual request is still pending.
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "status", pendID)
	if code != exitPending || errOut != "" || !strings.Contains(out, "status: pending") {
		t.Fatalf("older manual request should still be pending: code=%d out=%q err=%q", code, out, errOut)
	}

	// 3. Held-only add while manual request is still pending also records its own approved entry;
	// bx wait reports the held-only add immediately (exit 0).
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "add", "--lifetime", "default", "github:contents:read=example/auto-repo")
	if code != exitOK || errOut != "" || !strings.Contains(out, "status: approved") || strings.Contains(out, "approval_url:") {
		t.Fatalf("held-only add while pending: code=%d out=%q err=%q", code, out, errOut)
	}
	heldID := extractField(t, out, "request_id: ")
	if heldID == pendID || heldID == autoID {
		t.Fatalf("held-only add reused ID %q (pend=%q auto=%q)", heldID, pendID, autoID)
	}

	pollsBefore = cg.waitPolls.Load()
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "wait")
	if code != exitOK || errOut != "" || cg.waitPolls.Load() != pollsBefore ||
		!strings.Contains(out, "request_id: "+heldID) ||
		!strings.Contains(out, "status: approved") ||
		!strings.Contains(out, "held github:contents:read example/auto-repo grant_id=gr_") {
		t.Fatalf("bx wait after pending+held-only: code=%d polls=%d out=%q err=%q", code, cg.waitPolls.Load()-pollsBefore, out, errOut)
	}

	// 4. A subsequent mixed add (held/auto + manual) appends the manual pair to the
	// pending request, creates its own newest history record linked to that pending
	// request, exits 10, and bx wait blocks on that linked pending request.
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "",
		"add", "--lifetime", "default", "github:contents:read=example/auto-repo", "github:contents:write=example/manual-repo")
	if code != exitPending || errOut != "" {
		t.Fatalf("mixed add while pending: code=%d out=%q err=%q", code, out, errOut)
	}
	mixedID := extractField(t, out, "request_id: ")
	if mixedID == "" || mixedID == pendID || mixedID == autoID || mixedID == heldID {
		t.Fatalf("mixed add request_id = %q, want own ID distinct from (%q, %q, %q)", mixedID, pendID, autoID, heldID)
	}
	if gotURL := extractField(t, out, "approval_url: "); gotURL != pendURL {
		t.Fatalf("mixed add approval_url = %q, want %q", gotURL, pendURL)
	}
	if gotPending := extractField(t, out, "pending_id: "); gotPending != pendID {
		t.Fatalf("mixed add pending_id = %q, want %q", gotPending, pendID)
	}
	if !strings.Contains(out, "held github:contents:read example/auto-repo grant_id=gr_") ||
		!strings.Contains(out, "new github:contents:write example/manual-repo@* pending") {
		t.Fatalf("mixed add output missing held + pending outcomes:\n%s", out)
	}
	cg.setOnFirstWait(func(polledID string) {
		if polledID != pendID {
			t.Errorf("bx wait polled %q, want pending unit %q", polledID, pendID)
		}
		_ = cg.approvePendingRequest(pendID)
	})
	pollsBefore = cg.waitPolls.Load()
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "wait")
	if code != exitOK || errOut != "" || cg.waitPolls.Load() <= pollsBefore ||
		!strings.Contains(out, "pending_id: "+pendID) ||
		!strings.Contains(out, "status: approved") ||
		!strings.Contains(out, "new sign:commit grant_id=gr_") ||
		!strings.Contains(out, "new github:contents:write example/manual-repo@* grant_id=gr_") {
		t.Fatalf("bx wait after mixed append: code=%d polls=%d out=%q err=%q", code, cg.waitPolls.Load()-pollsBefore, out, errOut)
	}
	// Earlier pending record also reflects the pending request's approval.
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "status", pendID)
	if code != exitOK || errOut != "" ||
		!strings.Contains(out, "request_id: "+pendID) ||
		!strings.Contains(out, "status: approved") ||
		!strings.Contains(out, "new sign:commit grant_id=gr_") {
		t.Fatalf("bx status pendID after approve: code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestCLIReportsLockedGateway(t *testing.T) {
	baseNow := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)

	workDir := filepath.Join(t.TempDir(), "enrolled")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	unenrolledDir := filepath.Join(t.TempDir(), "unenrolled")
	if err := os.Mkdir(unenrolledDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Enroll a workspace and create a pending request so we can test both forms of bx status.
	if code, _, errOut := cg.execCLI(t, t.Context(), workDir, true, "", "init"); code != exitOK || errOut != "" {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}
	code, reqOut, errOut := cg.execCLI(t, t.Context(), workDir, false, "", "add", "sign:commit")
	if code != exitPending || errOut != "" {
		t.Fatalf("bx add sign:commit: code=%d out=%q err=%q", code, reqOut, errOut)
	}
	reqID := extractField(t, reqOut, "request_id: ")

	// 1. Unlocked: bx status works normally.
	code, out, errOut := cg.execCLI(t, t.Context(), workDir, false, "", "status")
	if code != exitOK || errOut != "" || !strings.HasPrefix(out, "name: ") {
		t.Fatalf("bx status unlocked: code=%d out=%q err=%q", code, out, errOut)
	}

	// 2. Lock Bastion: the client CA stays trusted so mTLS completes and
	// routes return HTTP 503 "locked", mapped directly to ErrGatewayLocked.
	cg.locked.Store(true)
	const lockedMsg = "the Bastion server is locked; an operator must unlock it before agents can use it\n"
	for _, args := range [][]string{{"status"}, {"status", reqID}} {
		code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", args...)
		if code != exitError || out != "" || errOut != "bx status: "+lockedMsg {
			t.Fatalf("gw %v locked: code=%d out=%q err=%q", args, code, out, errOut)
		}
	}

	// An unenrolled workspace never reaches Bastion, so it keeps its own error.
	code, out, errOut = cg.execCLI(t, t.Context(), unenrolledDir, false, "", "status")
	if code != exitError || out != "" || strings.Contains(errOut, "locked") {
		t.Fatalf("bx status locked+unenrolled: code=%d out=%q err=%q", code, out, errOut)
	}

	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "caps")
	wantCapsErr := "bx caps: " + lockedMsg
	if code != exitError || out != "" || errOut != wantCapsErr {
		t.Fatalf("bx caps locked: code=%d out=%q err=%q, want code=1 out=\"\" err=%q", code, out, errOut, wantCapsErr)
	}
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "rm", "--all")
	wantRmErr := "bx rm: " + lockedMsg
	if code != exitError || out != "" || errOut != wantRmErr {
		t.Fatalf("bx rm locked: code=%d out=%q err=%q, want code=1 out=\"\" err=%q", code, out, errOut, wantRmErr)
	}
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "add", "sign:commit")
	wantAddErr := "bx add: " + lockedMsg
	if code != exitError || out != "" || errOut != wantAddErr {
		t.Fatalf("bx add locked: code=%d out=%q err=%q, want code=1 out=\"\" err=%q", code, out, errOut, wantAddErr)
	}
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "wait")
	wantWaitErr := "bx wait: " + lockedMsg
	if code != exitError || out != "" || errOut != wantWaitErr {
		t.Fatalf("bx wait locked: code=%d out=%q err=%q, want code=1 out=\"\" err=%q", code, out, errOut, wantWaitErr)
	}
	code, out, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "clear")
	wantClearErr := "bx clear: " + lockedMsg
	if code != exitError || out != "" || errOut != wantClearErr {
		t.Fatalf("bx clear locked: code=%d out=%q err=%q, want code=1 out=\"\" err=%q", code, out, errOut, wantClearErr)
	}

	// 3. Wrong server pin: prints the TLS pin error, not the lock message.
	badKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	badTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             baseNow.Add(-time.Hour),
		NotAfter:              baseNow.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	badDER, err := x509.CreateCertificate(rand.Reader, badTmpl, badTmpl, badKey.Public(), badKey)
	if err != nil {
		t.Fatal(err)
	}
	badPin := filepath.Join(t.TempDir(), "wrong-pin.pem")
	if err := os.WriteFile(badPin, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: badDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	var badOut, badErr bytes.Buffer
	code = runWithOptions(t.Context(), []string{"status"}, cliOptions{
		cwd: workDir,
		getenv: func(k string) string {
			switch k {
			case gwclient.EnvOrigin:
				return cg.origin
			case gwclient.EnvServerCert:
				return badPin
			default:
				return ""
			}
		},
		stdin:  strings.NewReader(""),
		stdout: &badOut,
		stderr: &badErr,
		nowFn:  cg.Now,
	})
	if code != exitError || badOut.Len() != 0 || strings.Contains(badErr.String(), "Bastion is locked") {
		t.Fatalf("bx status wrong pin: code=%d out=%q err=%q", code, badOut.String(), badErr.String())
	}
}

func extractField(t *testing.T, text, prefix string) string {
	t.Helper()
	for _, line := range strings.Split(text, "\n") {
		if val, ok := strings.CutPrefix(line, prefix); ok {
			return strings.TrimSpace(val)
		}
	}
	t.Fatalf("prefix %q not found in:\n%s", prefix, text)
	return ""
}

func TestCLIRequestAndReleaseRejectInvalidUTF8Target(t *testing.T) {
	baseNow := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)

	workDir := t.TempDir()
	code, _, stderr := cg.execCLI(t, t.Context(), workDir, true, "", "init")
	if code != exitOK {
		t.Fatalf("bx init: code=%d stderr=%q", code, stderr)
	}

	// Grant a branch name that legitimately contains U+FFFD.
	fffdTarget := "example/auto-repo@work-\ufffd"
	badTarget := "example/auto-repo@work-\xff"
	code, _, stderr = cg.execCLI(t, t.Context(), workDir, false, "", "add", "--lifetime", "default", "github:contents:write="+fffdTarget)
	if code != exitOK {
		t.Fatalf("bx add(U+FFFD): code=%d stderr=%q", code, stderr)
	}

	// Request with raw 0xff must be rejected locally before hitting Bastion.
	code, stdout, stderr := cg.execCLI(t, t.Context(), workDir, false, "", "add", "--lifetime", "default", "github:contents:write="+badTarget)
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "invalid UTF-8") {
		t.Fatalf("bx add(0xff): code=%d stdout=%q stderr=%q, want exitUsage with invalid UTF-8", code, stdout, stderr)
	}

	// Release with raw 0xff must be rejected locally and leave the U+FFFD grant intact.
	code, stdout, stderr = cg.execCLI(t, t.Context(), workDir, false, "", "rm", "github:contents:write="+badTarget)
	if code != exitUsage || stdout != "" || !strings.Contains(stderr, "invalid UTF-8") {
		t.Fatalf("gw release(0xff): code=%d stdout=%q stderr=%q, want exitUsage with invalid UTF-8", code, stdout, stderr)
	}

	// Verify the U+FFFD grant is still live.
	code, stdout, stderr = cg.execCLI(t, t.Context(), workDir, false, "", "caps", "--json")
	if code != exitOK {
		t.Fatalf("bx caps --json: code=%d stderr=%q", code, stderr)
	}
	var caps gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(stdout), &caps); err != nil {
		t.Fatalf("unmarshal caps: %v", err)
	}
	if len(caps.LiveGrants) != 1 || caps.LiveGrants[0].Target != fffdTarget {
		t.Fatalf("expected U+FFFD grant to remain live, got %+v", caps.LiveGrants)
	}

	// Direct parsePositionalPairs returns typed gwclient.ErrInvalidUTF8.
	if _, err := parsePositionalPairs([]string{"github:contents:write=" + badTarget}); !errors.Is(err, gwclient.ErrInvalidUTF8) {
		t.Fatalf("parsePositionalPairs(0xff) = %v, want gwclient.ErrInvalidUTF8", err)
	}
}

func TestCapsPreservesZWJAndNBSPInJSONAndEscapesVisiblyInText(t *testing.T) {
	baseNow := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)

	workDir := t.TempDir()
	code, _, stderr := cg.execCLI(t, t.Context(), workDir, true, "", "init")
	if code != exitOK {
		t.Fatalf("bx init: code=%d stderr=%q", code, stderr)
	}

	zwjBase := "a\u200db"
	nbspBase := "main\u00a0"
	zwjTarget := "example/auto-repo@" + zwjBase
	nbspTarget := "example/auto-repo@" + nbspBase

	cg.mu.Lock()
	cg.overrideCapsRaw = []byte(`{
		"name": "agent",
		"client": "cli-client",
		"principal_id": "agent:zwj",
		"lifetimes": {"idle": "1h", "max": "1h"},
		"repo_policies": [
			{"repo": "example/auto-repo", "allowed_bases": ["a\u200db", "main\u00a0"]}
		],
		"live_grants": [
			{"permission": "github:contents:write", "target": "example/auto-repo@a\u200db", "grant_id": "gr_1", "lifetime": "1h"},
			{"permission": "github:contents:write", "target": "example/auto-repo@main\u00a0", "grant_id": "gr_2", "lifetime": "1h"}
		]
	}`)
	cg.mu.Unlock()

	// JSON output carries exact names when decoded, with no raw control/format runes on stdout.
	code, capsJSON, errOut := cg.execCLI(t, t.Context(), workDir, false, "", "caps", "--full", "--json")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx caps --full --json: code=%d err=%q", code, errOut)
	}
	for _, r := range capsJSON {
		if r == '\n' {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			t.Fatalf("bx caps --json emitted raw control/format rune U+%04X in:\n%q", r, capsJSON)
		}
	}
	var decoded gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(capsJSON), &decoded); err != nil {
		t.Fatalf("unmarshal caps --json: %v", err)
	}
	if len(decoded.RepoPolicies) != 1 || !reflect.DeepEqual(decoded.RepoPolicies[0].AllowedBases, []string{zwjBase, nbspBase}) {
		t.Fatalf("decoded allowed_bases = %#v, want [%q %q]", decoded.RepoPolicies, zwjBase, nbspBase)
	}
	if len(decoded.LiveGrants) != 2 || decoded.LiveGrants[0].Target != zwjTarget || decoded.LiveGrants[1].Target != nbspTarget {
		t.Fatalf("decoded live_grants = %#v, want targets [%q %q]", decoded.LiveGrants, zwjTarget, nbspTarget)
	}

	// Human-readable output visibly escapes ZWJ and NBSP instead of dropping them.
	code, capsText, errOut := cg.execCLI(t, t.Context(), workDir, false, "", "caps", "--full")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx caps text: code=%d err=%q", code, errOut)
	}
	for _, want := range []string{
		`allowed_bases=a\u200db,main\u00a0`,
		`example/auto-repo@a\u200db`,
		`example/auto-repo@main\u00a0`,
	} {
		if !strings.Contains(capsText, want) {
			t.Fatalf("bx caps text missing visibly escaped %q:\n%s", want, capsText)
		}
	}
}

func TestCLIDisplayNamesAndLabelsStayDistinct(t *testing.T) {
	names := []string{
		"alphabeta",
		"alpha\u200dbeta",
		`alpha\u200dbeta`,
		"alpha\x1b[31mbeta",
	}
	assertNoRawUnsafe := func(t *testing.T, label, s string) {
		t.Helper()
		for _, r := range s {
			if r == '\n' || r == '\t' {
				continue
			}
			if !unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) {
				t.Fatalf("%s emitted raw unsafe rune U+%04X in %q", label, r, s)
			}
		}
	}

	// Labels: distinct inputs must render distinctly and without raw control/format runes.
	seenLabels := make(map[string]string, len(names))
	for _, name := range names {
		out := formatSortedLabels([]githubapi.Label{{Name: name}})
		assertNoRawUnsafe(t, "label", out)
		if prev, dup := seenLabels[out]; dup {
			t.Fatalf("formatSortedLabels collapsed %q and %q to %q", prev, name, out)
		}
		seenLabels[out] = name
	}

	// PR view titles, authors, and labels.
	seenPRs := make(map[string]string, len(names))
	for _, name := range names {
		pr := &githubapi.PRViewResult{
			ItemView: githubapi.ItemView{
				Title:  name,
				State:  "OPEN",
				Author: &githubapi.Actor{Login: name},
				Labels: []githubapi.Label{{Name: name}},
				Number: 1,
				URL:    "https://github.com/org/repo/pull/1",
			},
		}
		out := renderPRViewText(pr)
		assertNoRawUnsafe(t, "renderPRViewText", out)
		if prev, dup := seenPRs[out]; dup {
			t.Fatalf("renderPRViewText collapsed %q and %q", prev, name)
		}
		seenPRs[out] = name
	}

	// Targets in bx add/status submission output.
	seenTargets := make(map[string]string, len(names))
	for _, name := range names {
		var buf bytes.Buffer
		printRequestSubmission(&buf, gwclient.RequestSubmission{
			Status:    gwclient.RequestStateApproved,
			RequestID: "aaaaaaaa",
			Pairs: []gwclient.RequestPairResult{{
				Permission: "token:raw",
				Target:     name,
				Outcome:    "new",
				GrantID:    "gr_1",
			}},
		})
		out := buf.String()
		assertNoRawUnsafe(t, "printRequestSubmission", out)
		if prev, dup := seenTargets[out]; dup {
			t.Fatalf("printRequestSubmission collapsed %q and %q to %q", prev, name, out)
		}
		seenTargets[out] = name
	}
}

func TestCLIMixedApprovedStatusShowsPairDisposition(t *testing.T) {
	baseNow := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)

	workDir := filepath.Join(t.TempDir(), "mixed-disp")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := cg.execCLI(t, context.Background(), workDir, true, "", "init"); code != exitOK || errOut != "" {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}

	// Mixed add: auto github:contents:read + manual sign:commit.
	code, addOut, errOut := cg.execCLI(t, context.Background(), workDir, false, "",
		"add", "--lifetime", "default", "github:contents:read=example/auto-repo", "sign:commit")
	if code != exitPending || errOut != "" {
		t.Fatalf("mixed bx add: code=%d err=%q out=%q", code, errOut, addOut)
	}
	reqID := extractField(t, addOut, "request_id: ")

	// Approve the pending request.
	if err := cg.approvePendingRequest(reqID); err != nil {
		t.Fatalf("approvePendingRequest(%s): %v", reqID, err)
	}

	// bx status <id> must expose disposition=granted_now vs disposition=sent_for_approval alongside grant_id.
	code, statusOut, errOut := cg.execCLI(t, context.Background(), workDir, false, "", "status", reqID)
	if code != exitOK || errOut != "" {
		t.Fatalf("bx status %s: code=%d err=%q out=%q", reqID, code, errOut, statusOut)
	}
	if !strings.Contains(statusOut, "new github:contents:read example/auto-repo grant_id=") || !strings.Contains(statusOut, " disposition=granted_now ") {
		t.Fatalf("bx status missing granted_now disposition:\n%s", statusOut)
	}
	if !strings.Contains(statusOut, "new sign:commit grant_id=") || !strings.Contains(statusOut, " disposition=sent_for_approval ") {
		t.Fatalf("bx status missing sent_for_approval disposition:\n%s", statusOut)
	}
}

func TestCLICapsJSONPreservesRawValues(t *testing.T) {
	baseNow := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	cg := startCLIRealGateway(t, baseNow, 30*24*time.Hour)

	workDir := filepath.Join(t.TempDir(), "caps-json")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := cg.execCLI(t, context.Background(), workDir, true, "", "init"); code != exitOK || errOut != "" {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}

	orig := gwclient.CapabilitiesResponse{
		Name:        "capsjson-00000000",
		Client:      "cli-client",
		PrincipalID: "agent:capsjson",
		Lifetimes:   gwclient.LifetimesCapability{Idle: "1h", Max: "1h"},
		Permissions: []gwclient.PermissionCapability{{
			Permission:   "github:contents:read",
			TargetFormat: "owner/repo",
			Description:  "Read repo \x1b[31mANSI\x1b[0m \u202eBIDI path\\to\\file",
		}},
		Secrets: []gwclient.SecretCapability{{
			Name:        "svc-api",
			Description: `literal \u202e and backslash \x`,
		}},
		LiveGrants: []gwclient.RequestPairResult{},
	}
	raw, err := json.Marshal(orig)
	if err != nil {
		t.Fatal(err)
	}
	cg.mu.Lock()
	cg.overrideCapsRaw = raw
	cg.mu.Unlock()

	code, capsJSON, errOut := cg.execCLI(t, context.Background(), workDir, false, "", "caps", "--full", "--json")
	if code != exitOK || errOut != "" {
		t.Fatalf("bx caps --json failed: code=%d err=%q", code, errOut)
	}
	var decoded gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(capsJSON), &decoded); err != nil {
		t.Fatalf("decode bx caps --json: %v\n%s", err, capsJSON)
	}
	if len(decoded.Permissions) != 1 || decoded.Permissions[0].Description != orig.Permissions[0].Description {
		t.Fatalf("description changed: got %q, want %q", decoded.Permissions[0].Description, orig.Permissions[0].Description)
	}
	if len(decoded.Secrets) != 1 || decoded.Secrets[0].Description != orig.Secrets[0].Description {
		t.Fatalf("secret description changed: got %q, want %q", decoded.Secrets[0].Description, orig.Secrets[0].Description)
	}
}

func TestCLIWaitReportsGone(t *testing.T) {
	cg := startCLIRealGateway(t, time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC), 30*24*time.Hour)
	workDir := t.TempDir()
	if code, _, errOut := cg.execCLI(t, t.Context(), workDir, true, "", "init"); code != exitOK {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}
	if code, _, errOut := cg.execCLI(t, t.Context(), workDir, false, "", "add", "sign:commit"); code != exitPending {
		t.Fatalf("bx add: code=%d err=%q", code, errOut)
	}

	cg.waitGone.Store(true)
	code, out, errOut := cg.execCLI(t, t.Context(), workDir, false, "", "wait")
	if code != 13 || out != "" || !strings.Contains(errOut, "this pending request is no longer available") || cg.waitPolls.Load() != 1 {
		t.Fatalf("bx wait: code=%d out=%q err=%q polls=%d", code, out, errOut, cg.waitPolls.Load())
	}
}

func TestCLIWaitRequiresPendingID(t *testing.T) {
	cg := startCLIRealGateway(t, time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC), 30*24*time.Hour)
	workDir := t.TempDir()
	if code, _, errOut := cg.execCLI(t, t.Context(), workDir, true, "", "init"); code != exitOK {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}
	cg.mu.Lock()
	cg.overrideRequestListRaw = []byte(`{"requests":[{"request_id":"aaaaaaaa","status":"pending"}]}`)
	cg.mu.Unlock()

	code, out, errOut := cg.execCLI(t, t.Context(), workDir, false, "", "wait")
	if code != exitError || out != "" || !strings.Contains(errOut, "invalid Bastion response: pending request is missing pending_id") || cg.waitPolls.Load() != 0 {
		t.Fatalf("bx wait: code=%d out=%q err=%q polls=%d", code, out, errOut, cg.waitPolls.Load())
	}
}

func TestRmInvalidUTF8NamesCurrentCommand(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"grant_id", []string{"rm", "--grant", "gr_\xff"}},
		{"source_ip", []string{"rm", "--source-ip", "192.0.2.1\xff", "aws:assume=deploy"}},
		{"pair", []string{"rm", "github:contents:write=acme/widgets@work-\xff"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := run(t.Context(), tc.args, t.TempDir(), func(string) string { return "" }, &out, &errOut, time.Now)
			want := "bx rm: " + gwclient.ErrInvalidUTF8.Error() + "\n"
			if code != exitUsage || out.Len() != 0 || errOut.String() != want {
				t.Fatalf("exit %d, stdout %q, stderr %q, want %d, empty stdout, %q", code, out.String(), errOut.String(), exitUsage, want)
			}
		})
	}
}

func TestAgentSkillResignExampleExplicitlySigns(t *testing.T) {
	contents, err := os.ReadFile(filepath.Join(skillDir, "references", "signing.md"))
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(string(contents), "\n") {
		args := strings.Fields(line)
		if len(args) >= 3 && args[0] == "bx" && args[1] == "git" && args[2] == "commit" && slices.Contains(args[3:], "--amend") {
			if !slices.Contains(args[3:], "-S") {
				t.Fatalf("re-sign example depends on commit.gpgSign: %s", line)
			}
			return
		}
	}
	t.Fatal("agent skill is missing a re-sign example")
}

func TestStatusLeftoverStageDiagnosticsOnceAndOnMissingWorkspace(t *testing.T) {
	cg := startCLIRealGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), 30*24*time.Hour)
	workDir := t.TempDir()
	abandoned := filepath.Join(workDir, ".bx.init.deadbeef01234567")
	if err := os.Mkdir(abandoned, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(abandoned, "format"), []byte("gw-state-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(abandoned, "lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(abandoned, "gens"), 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Missing workspace without bootstrap token: status fails and still
	// reports the leftover stage once.
	code, _, errOut := cg.execCLI(t, t.Context(), workDir, false, "", "status")
	if code != exitError {
		t.Fatalf("bx status without token/workspace = %d, want %d (err=%q)", code, exitError, errOut)
	}
	if count := strings.Count(errOut, abandoned); count != 1 {
		t.Fatalf("missing-workspace status leftover warnings = %d (%q), want 1", count, errOut)
	}

	// 2. First status with bootstrap token enrolls and reports the leftover stage once (not twice).
	code, _, errOut = cg.execCLI(t, t.Context(), workDir, true, "", "status")
	if code != exitOK {
		t.Fatalf("enrolling bx status = %d, want %d (err=%q)", code, exitOK, errOut)
	}
	if count := strings.Count(errOut, abandoned); count != 1 {
		t.Fatalf("enrolling status leftover warnings = %d (%q), want 1", count, errOut)
	}

	// 3. Subsequent status on enrolled workspace reports it once and keeps it intact.
	code, _, errOut = cg.execCLI(t, t.Context(), workDir, false, "", "status")
	if code != exitOK {
		t.Fatalf("enrolled bx status = %d, want %d (err=%q)", code, exitOK, errOut)
	}
	if count := strings.Count(errOut, abandoned); count != 1 {
		t.Fatalf("enrolled status leftover warnings = %d (%q), want 1", count, errOut)
	}
	if _, err := os.Stat(abandoned); err != nil {
		t.Fatalf("abandoned stage directory was unexpectedly removed: %v", err)
	}
}
