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
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func TestBXIntentCLIWorkflow(t *testing.T) {
	jevSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"answers":{"decision":{"choice":"approve","probabilities":{"approve":0.96,"deny":0.04},"confidence":0.96}},"model":"jev-1.14.0"}`)
	}))
	defer jevSrv.Close()

	baseNow := time.Now().UTC().Truncate(time.Second)
	dir := t.TempDir()
	nsDir := filepath.Join(dir, "ns")
	if err := os.Mkdir(nsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rep, err := namestore.Init(nsDir)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := agentpki.GenerateCA("intent-cli-test CA", baseNow, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(77),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    baseNow.Add(-time.Hour),
		NotAfter:     baseNow.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, srvKey.Public(), srvKey)
	if err != nil {
		t.Fatal(err)
	}
	srvCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	keyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	srvTLSCert, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pinFile := filepath.Join(dir, "server.crt")
	if err := os.WriteFile(pinFile, srvCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + rawLn.Addr().String()
	token := enrolled.Token
	minConf := 0.85
	cfg := &config.Config{
		Instance: "gw1",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-gw1",
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{
				Idle: new(config.Lifetime(1 * time.Hour)),
				Max:  new(config.Lifetime(8 * time.Hour)),
			},
		},
		Deciders: map[string]config.DeciderConfig{
			"jev": {
				Kind:     config.DeciderKindJev,
				Endpoint: jevSrv.URL + "/v1/systemone",
				Model:    "jev-latest",
				APIKey:   secret.New("jev-key"),
			},
		},
		CredentialGroups: map[string][]string{
			"auto-gh": {"github:contents:read acme/*"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:alice"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:alice"}},
			"auto-gh": {
				Principals:        []string{"user:alice"},
				Auto:              true,
				Decider:           "jev",
				AutoMinConfidence: &minConf,
			},
		},
		Clients: map[string]config.ClientConfig{
			"cli-client": {TokenHash: config.HashClientToken(token)},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			NameStateDir:    nsDir,
			NamespaceID:     rep.NamespaceID,
			CACert:          string(ca.CertPEM),
			CAKey:           string(ca.KeyPEM),
			CertLifetime:    config.Duration(7 * 24 * time.Hour),
			MaxIdentityAge:  config.Duration(30 * 24 * time.Hour),
			EnrollRateLimit: 100,
		},
	}

	mgr, err := credservice.NewUnlocked(
		cfg,
		auditlog.New(io.Discard, 50),
		credservice.WithGitHubRepoResolver(githubrepo.Resolve),
		credservice.WithDeciderHTTPClient(jevSrv.Client()),
	)
	if err != nil {
		_ = rawLn.Close()
		t.Fatal(err)
	}
	defer mgr.Close()

	tlsCfg, err := tlsutil.AgentServerConfig(srvTLSCert, mgr.AgentTLSOptions())
	if err != nil {
		_ = rawLn.Close()
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mgr.AgentHandler()}
	go func() { _ = srv.Serve(tls.NewListener(rawLn, tlsCfg)) }()
	defer srv.Close()

	work := t.TempDir()
	envMap := map[string]string{
		gwclient.EnvOrigin:      origin,
		gwclient.EnvServerCert:  pinFile,
		gwclient.EnvClientToken: token,
	}
	getenv := func(k string) string { return envMap[k] }
	execBX := func(stdin io.Reader, args ...string) (exitCode, string, string) {
		var out, errBuf bytes.Buffer
		code := runWithOptions(t.Context(), args, cliOptions{
			cwd:    work,
			getenv: getenv,
			stdin:  stdin,
			stdout: &out,
			stderr: &errBuf,
		})
		return code, out.String(), errBuf.String()
	}

	// Local validation errors before network call.
	if code, _, _ := execBX(strings.NewReader(""), "intent"); code != exitUsage {
		t.Fatalf("empty stdin intent code = %d, want %d", code, exitUsage)
	}
	if code, _, errOut := execBX(strings.NewReader(strings.Repeat("x", gwclient.MaxIntentBytes+1)), "intent"); code != exitUsage || !strings.Contains(errOut, "16 KiB") {
		t.Fatalf("oversized stdin intent code=%d err=%q, want exitUsage with 16 KiB", code, errOut)
	}
	// Oversized multibyte input split across the 16 KiB boundary must report the
	// size limit rather than invalid UTF-8.
	if code, _, errOut := execBX(strings.NewReader(strings.Repeat("é", gwclient.MaxIntentBytes)), "intent"); code != exitUsage || !strings.Contains(errOut, "16 KiB") {
		t.Fatalf("oversized multibyte stdin intent code=%d err=%q, want exitUsage with 16 KiB", code, errOut)
	}
	// Hidden Unicode TAG and bidi characters must be rejected locally.
	hiddenText := "Fix tests" + string(rune(0xE0041)) + "\u202eetirw\u202c"
	if code, _, errOut := execBX(nil, "intent", hiddenText); code != exitUsage || !strings.Contains(errOut, "invisible") {
		t.Fatalf("hidden-char intent code=%d err=%q, want exitUsage with invisible error", code, errOut)
	}
	// Whitespace/blank-line padding and U+2800 braille blank must be rejected locally (M1).
	if code, _, errOut := execBX(nil, "intent", "Fix tests"+strings.Repeat("\n", 4)+"hidden"); code != exitUsage || !strings.Contains(errOut, "blank lines") {
		t.Fatalf("blank-line-padded intent code=%d err=%q, want exitUsage", code, errOut)
	}
	if code, _, errOut := execBX(nil, "intent", "Fix tests"+strings.Repeat(" ", 65)+"hidden"); code != exitUsage || !strings.Contains(errOut, "whitespace") {
		t.Fatalf("whitespace-padded intent code=%d err=%q, want exitUsage", code, errOut)
	}
	if code, _, errOut := execBX(nil, "intent", "Fix tests\u2800hidden"); code != exitUsage || !strings.Contains(errOut, "invisible") {
		t.Fatalf("braille-blank intent code=%d err=%q, want exitUsage", code, errOut)
	}

	// Enroll workspace into .bx.
	if code, _, errOut := execBX(nil, "init"); code != exitOK {
		t.Fatalf("bx init failed (%d): %s", code, errOut)
	}

	// --scope is not a valid flag (intents have no scope).
	if code, _, errOut := execBX(nil, "intent", "--scope", "acme/app", "Read acme/app files"); code != exitUsage || !strings.Contains(errOut, "invalid flags") {
		t.Fatalf("bx intent --scope: code=%d err=%q, want exitUsage", code, errOut)
	}

	// 1. Submit intent with positional text and --lifetime.
	code, out, errOut := execBX(nil, "intent", "--lifetime", "2h", "Read acme/app files to fix bug")
	if code != exitPending || errOut != "" {
		t.Fatalf("bx intent: code=%d out=%q err=%q", code, out, errOut)
	}
	var intentID, reqID string
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(line, "intent_id: "); ok {
			intentID = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(line, "request_id: "); ok {
			reqID = strings.TrimSpace(v)
		}
	}
	if !strings.HasPrefix(intentID, "int_") || reqID == "" || !strings.Contains(out, "approval_url: https://ui.example.internal/approve/"+reqID) || !strings.Contains(out, "refresh: true") {
		t.Fatalf("unexpected bx intent output:\n%s", out)
	}

	// 2. Approve intent on manager while bx wait waits for decision.
	view, err := mgr.ReviewRequest(t.Context(), reqID, "alice", nil)
	if err != nil {
		t.Fatalf("ReviewRequest: %v", err)
	}
	waitDone := make(chan struct {
		code   exitCode
		out    string
		errOut string
	}, 1)
	go func() {
		c, o, e := execBX(nil, "wait")
		waitDone <- struct {
			code   exitCode
			out    string
			errOut string
		}{c, o, e}
	}()
	approveCtx := credservice.WithActorIdentity(
		credservice.WithApprovalTerms(credservice.WithRequestNonce(context.Background(), view.RequestNonce), view.Terms),
		"https://idp.example.com", "alice",
	)
	if _, err := mgr.ApproveRequest(approveCtx, reqID, "alice", nil); err != nil {
		t.Fatalf("ApproveRequest: %v", err)
	}
	waitRes := <-waitDone
	if waitRes.code != exitOK || !strings.Contains(waitRes.out, "intent_id: "+intentID) || !strings.Contains(waitRes.out, "status: approved") {
		t.Fatalf("bx wait after intent approve: %+v", waitRes)
	}

	// 3. bx intent list (and legacy gw argv0 alias) shows the active intent (without scope).
	code, listOut, errOut := execBX(nil, "intent", "list")
	if code != exitOK || errOut != "" || !strings.Contains(listOut, intentID) || !strings.Contains(listOut, "lifetime=2h") || !strings.Contains(listOut, "refresh=true") || strings.Contains(listOut, "scope=") {
		t.Fatalf("bx intent list: code=%d out=%q err=%q", code, listOut, errOut)
	}
	var gwAliasOut, gwAliasErr bytes.Buffer
	aliasCode := runMain(t.Context(), []string{"gw", "intent", "list"}, work, getenv, &gwAliasOut, &gwAliasErr, time.Now)
	if aliasCode != exitOK || !strings.Contains(gwAliasOut.String(), intentID) || !strings.Contains(gwAliasErr.String(), `use "bx" instead`) {
		t.Fatalf("gw intent list alias: code=%d out=%q err=%q", aliasCode, gwAliasOut.String(), gwAliasErr.String())
	}

	// 4. bx add is auto-approved immediately by fake Jev under the active intent!
	code, addOut, errOut := execBX(nil, "add", "github:contents:read=acme/app")
	if code != exitOK || errOut != "" || !strings.Contains(addOut, "status: approved") {
		t.Fatalf("bx add under active intent: code=%d out=%q err=%q", code, addOut, errOut)
	}

	// 5. Submit a second intent from stdin with --refresh=false (fixed lifetime),
	//    verify refresh: false, and then cancel it with bx intent rm.
	mdPlan := "Plan:\n\n| Step | Command                       |\n| ---- | ----------------------------- |\n| 1    | go test ./...                 |\n\n"
	code, stdinOut, errOut := execBX(strings.NewReader(mdPlan), "intent", "--lifetime", "1h", "--refresh=false")
	if code != exitPending || errOut != "" || !strings.Contains(stdinOut, "refresh: false") {
		t.Fatalf("bx intent stdin markdown: code=%d out=%q err=%q", code, stdinOut, errOut)
	}
	var intentID2 string
	for _, line := range strings.Split(stdinOut, "\n") {
		if v, ok := strings.CutPrefix(line, "intent_id: "); ok {
			intentID2 = strings.TrimSpace(v)
		}
	}
	code, rm2Out, errOut := execBX(nil, "intent", "rm", intentID2)
	if code != exitOK || errOut != "" || !strings.Contains(rm2Out, "status: canceled") {
		t.Fatalf("bx intent rm pending: code=%d out=%q err=%q", code, rm2Out, errOut)
	}

	// 6. Revoke the active intent with bx intent rm.
	code, rmOut, errOut := execBX(nil, "intent", "rm", intentID)
	if code != exitOK || errOut != "" || !strings.Contains(rmOut, "status: revoked") {
		t.Fatalf("bx intent rm active: code=%d out=%q err=%q", code, rmOut, errOut)
	}
	code, listAfter, errOut := execBX(nil, "intent", "list")
	if code != exitOK || errOut != "" || !strings.Contains(listAfter, "no active intents") {
		t.Fatalf("bx intent list after rm: code=%d out=%q err=%q", code, listAfter, errOut)
	}

	// 7. Mixed `bx add --intent ... <pair>` submits one pending request with both intent and pair,
	//    applying --lifetime / --refresh to every entry (intent and pairs), and `bx wait` returns
	//    both intent_id and approved grant_id once approved.
	code, mixedOut, errOut := execBX(nil, "add", "--intent", "Fix flaky integration test", "--lifetime", "2h", "github:contents:read=acme/app")
	if code != exitPending || errOut != "" || !strings.Contains(mixedOut, "intent_lifetime: 2h") || !strings.Contains(mixedOut, "lifetime=2h") {
		t.Fatalf("bx add --intent + pair: code=%d out=%q err=%q", code, mixedOut, errOut)
	}
	var mixedIntentID, mixedReqID string
	for _, line := range strings.Split(mixedOut, "\n") {
		if v, ok := strings.CutPrefix(line, "intent_id: "); ok {
			mixedIntentID = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(line, "request_id: "); ok {
			mixedReqID = strings.TrimSpace(v)
		}
	}
	if !strings.HasPrefix(mixedIntentID, "int_") || mixedReqID == "" || !strings.Contains(mixedOut, "github:contents:read acme/app") {
		t.Fatalf("unexpected mixed bx add output:\n%s", mixedOut)
	}
	mixedView, err := mgr.ReviewRequest(t.Context(), mixedReqID, "alice", nil)
	if err != nil {
		t.Fatalf("ReviewRequest mixed: %v", err)
	}
	mixedWaitDone := make(chan struct {
		code   exitCode
		out    string
		errOut string
	}, 1)
	go func() {
		c, o, e := execBX(nil, "wait")
		mixedWaitDone <- struct {
			code   exitCode
			out    string
			errOut string
		}{c, o, e}
	}()
	mixedApproveCtx := credservice.WithActorIdentity(
		credservice.WithApprovalTerms(credservice.WithRequestNonce(context.Background(), mixedView.RequestNonce), mixedView.Terms),
		"https://idp.example.com", "alice",
	)
	if _, err := mgr.ApproveRequest(mixedApproveCtx, mixedReqID, "alice", nil); err != nil {
		t.Fatalf("ApproveRequest mixed: %v", err)
	}
	mixedWaitRes := <-mixedWaitDone
	if mixedWaitRes.code != exitOK || !strings.Contains(mixedWaitRes.out, "intent_id: "+mixedIntentID) || !strings.Contains(mixedWaitRes.out, "grant_id=") || !strings.Contains(mixedWaitRes.out, "status: approved") {
		t.Fatalf("bx wait after mixed approval: %+v", mixedWaitRes)
	}

	// 8. `bx add --intent-file -` reads intent text from stdin alongside a pair, and `bx clear` cancels it.
	code, fileOut, errOut := execBX(strings.NewReader("Review docs from stdin\n"), "add", "--intent-file", "-", "github:contents:read=acme/other")
	if code != exitPending || errOut != "" || !strings.Contains(fileOut, "intent_id: int_") || !strings.Contains(fileOut, "acme/other") {
		t.Fatalf("bx add --intent-file -: code=%d out=%q err=%q", code, fileOut, errOut)
	}
	code, clearOut, errOut := execBX(nil, "clear")
	if code != exitOK || errOut != "" || !strings.Contains(clearOut, "canceled: ") {
		t.Fatalf("bx clear mixed pending request: code=%d out=%q err=%q", code, clearOut, errOut)
	}

	// 8b. `bx add --json -` supports per-entry lifetime/refresh differences between intent and pairs.
	jsonPayload := `{"intent":{"text":"Per-entry JSON terms","lifetime":"3h","refresh":false},"pairs":[{"permission":"github:contents:read","target":"acme/other","lifetime":"30m"}]}`
	code, jsonOut, errOut := execBX(strings.NewReader(jsonPayload), "add", "--json", "-")
	if code != exitPending || errOut != "" || !strings.Contains(jsonOut, "intent_lifetime: 3h") || !strings.Contains(jsonOut, "intent_refresh: false") || !strings.Contains(jsonOut, "lifetime=30m") {
		t.Fatalf("bx add --json mixed per-entry terms: code=%d out=%q err=%q", code, jsonOut, errOut)
	}
	if c, _, e := execBX(nil, "clear"); c != exitOK || e != "" {
		t.Fatalf("bx clear after --json: code=%d err=%q", c, e)
	}

	// 9. Usage errors on invalid flag combinations (incl. removed --intent-lifetime / --intent-refresh).
	for _, badArgs := range [][]string{
		{"add", "--intent", "a", "--intent-file", "-", "github:contents:read=acme/app"},
		{"add", "--intent", "a", "--intent-lifetime", "1h", "github:contents:read=acme/app"},
		{"add", "--intent", "a", "--intent-refresh=false", "github:contents:read=acme/app"},
		{"add", "--json", "-", "--intent", "a"},
	} {
		if c, _, _ := execBX(nil, badArgs...); c != exitUsage {
			t.Errorf("bx %v = %d, want exitUsage (%d)", badArgs, c, exitUsage)
		}
	}
}

func TestBXIntentNoAutoRulesNotice(t *testing.T) {
	baseNow := time.Now().UTC().Truncate(time.Second)
	dir := t.TempDir()
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(78),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    baseNow.Add(-time.Hour),
		NotAfter:     baseNow.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, srvKey.Public(), srvKey)
	if err != nil {
		t.Fatal(err)
	}
	srvCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	keyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	srvTLSCert, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pinFile := filepath.Join(dir, "server.crt")
	if err := os.WriteFile(pinFile, srvCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// Server with NO auto rules configured for this client:
	// Capabilities reports has_auto_rules=false, bx intent prints the clear no-auto notice
	// and still attempts submission (which the server rejects with permission_denied).
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + rawLn.Addr().String()
	cfg := &config.Config{
		Instance: "gw1",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-gw1",
		},
		CredentialGroups: map[string][]string{
			"manual-read": {"github:contents:read acme/*"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:alice"}},
			"manual-read":              {Principals: []string{"user:alice"}},
		},
		Agent: config.AgentConfig{HTTPSOrigin: origin},
	}
	cfg = enrolled.Config(t, cfg, baseNow)
	log := auditlog.New(&bytes.Buffer{}, 100)
	mgr, err := credservice.NewUnlocked(cfg, log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		_ = rawLn.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	tlsCfg, err := tlsutil.AgentServerConfig(srvTLSCert, mgr.AgentTLSOptions())
	if err != nil {
		_ = rawLn.Close()
		t.Fatal(err)
	}
	agentHandler := mgr.AgentHandler()
	var postIntentCalls int
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gw/v1/intents" && r.Method == http.MethodPost {
			postIntentCalls++
		}
		agentHandler.ServeHTTP(w, r)
	})
	server := &http.Server{Handler: mux}
	go func() { _ = server.Serve(tls.NewListener(rawLn, tlsCfg)) }()
	t.Cleanup(func() { _ = server.Close() })

	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	envMap := map[string]string{
		gwclient.EnvOrigin:      origin,
		gwclient.EnvServerCert:  pinFile,
		gwclient.EnvClientToken: enrolled.Token,
	}
	getenv := func(k string) string { return envMap[k] }
	execBX := func(args ...string) (exitCode, string, string) {
		var out, errOut bytes.Buffer
		code := runWithOptions(t.Context(), args, cliOptions{
			cwd:    work,
			getenv: getenv,
			stdout: &out,
			stderr: &errOut,
		})
		return code, out.String(), errOut.String()
	}

	if code, _, errOut := execBX("init"); code != exitOK {
		t.Fatalf("bx init: code=%d err=%q", code, errOut)
	}
	code, out, errOut := execBX("intent", "Fix unit tests in acme/app")
	if postIntentCalls != 1 {
		t.Fatalf("POST /gw/v1/intents calls = %d, want 1 (bx intent must still submit)", postIntentCalls)
	}
	if code != exitError {
		t.Fatalf("bx intent without auto rules: code=%d out=%q err=%q, want exitError", code, out, errOut)
	}
	if !strings.Contains(errOut, "no automatic access rules apply to this client") || !strings.Contains(errOut, "bx add") {
		t.Fatalf("expected clear no-auto notice mentioning bx add on stderr, got %q", errOut)
	}
	if strings.Contains(out, "Then run: bx wait") || strings.Contains(errOut, "Then run: bx wait") {
		t.Fatalf("bx intent must not print 'Then run: bx wait' (rule 163b): out=%q err=%q", out, errOut)
	}
}
