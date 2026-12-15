package sshgw_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

type signIntentRT func(*http.Request) (*http.Response, error)

func (f signIntentRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func assertSignExit(t *testing.T, err error, want sshpolicy.SignExit) {
	t.Helper()
	if want == sshpolicy.SignExitOK {
		if err != nil {
			t.Fatalf("sign exit err = %v, want %s (%d)", err, want, uint32(want))
		}
		return
	}
	var exitErr *ssh.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("sign err = %v (%T), want *ssh.ExitError with status %s (%d)", err, err, want, uint32(want))
	}
	got := sshpolicy.SignExit(uint32(exitErr.ExitStatus()))
	if got != want {
		t.Fatalf("sign exit status = %s (%d), want %s (%d)", got, uint32(got), want, uint32(want))
	}
}

func runSSHSignExec(t *testing.T, addr string, certSigner ssh.Signer, hostPub ssh.PublicKey, cmd string, payload []byte) (stdout, stderr string, exitErr error) {
	t.Helper()
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		User:            "sign",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
		HostKeyCallback: ssh.FixedHostKey(hostPub),
		Timeout:         10 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial(sign): %v", err)
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer sess.Close()
	sess.Stdin = bytes.NewReader(payload)
	var outBuf, errBuf bytes.Buffer
	sess.Stdout = &outBuf
	sess.Stderr = &errBuf
	err = sess.Run(cmd)
	return outBuf.String(), errBuf.String(), err
}

func approveIntentSSHTest(t *testing.T, svc *credservice.Manager, reqID, actor string) {
	t.Helper()
	ctx := credservice.WithActorIdentity(t.Context(), "https://idp.example.com", actor)
	view, err := svc.ReviewRequest(ctx, reqID, actor, nil)
	if err != nil {
		t.Fatalf("ReviewRequest(%s, %s): %v", reqID, actor, err)
	}
	if _, err := svc.ApproveRequest(credservice.WithApprovalTerms(credservice.WithRequestNonce(ctx, view.RequestNonce), view.Terms), reqID, actor, nil); err != nil {
		t.Fatalf("ApproveRequest(%s, %s): %v", reqID, actor, err)
	}
}

// TestSSHSignImplicitAutoDecideUnderIntent verifies the server signing path:
// sign:commit and sign:tag are implicitly auto-decided under an approved intent
// (including approvers: auto-only rules), respect the approved ceiling, intent
// scope, and per-intent rate limit, emit auto_decision and grant_auto_approved
// audit events, reuse the auto-issued grant on subsequent signs, and never
// invoke the decider on WithoutAutoDecide/WithoutGrantActivity passive checks.
func TestSSHSignImplicitAutoDecideUnderIntent(t *testing.T) {
	gwHostPrivPEM, gwHostPubAuth := sshtest.GenerateEd25519KeyPair(t)
	gwCAPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	gwHostPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(gwHostPubAuth))
	if err != nil {
		t.Fatal(err)
	}
	_, signPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signBlock, err := ssh.MarshalPrivateKey(signPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	signPrivPEM := string(pem.EncodeToMemory(signBlock))
	signPub, err := ssh.NewPublicKey(signPriv.Public())
	if err != nil {
		t.Fatal(err)
	}

	var deciderCalls atomic.Int32
	decClient := &http.Client{Transport: signIntentRT(func(r *http.Request) (*http.Response, error) {
		_, _ = io.ReadAll(r.Body)
		deciderCalls.Add(1)
		body := `{"answers":{"decision":{"choice":"approve","probabilities":{"approve":0.95,"deny":0.05},"confidence":0.95}},"model":"systemone-v1-2026-12-14"}`
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    r,
		}, nil
	})}

	var logBuf sshtest.SyncBuffer
	log := auditlog.New(&logBuf, 500)
	minConf := 0.85
	rateLimit := 2

	cfg := &config.Config{
		Instance: "gw1",
		SSH: sshpolicy.SSHConfig{
			Addr:    "127.0.0.1:0",
			HostKey: secret.New(gwHostPrivPEM),
			CAKey:   secret.New(gwCAPrivPEM),
		},
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-gw1",
		},
		Clients: map[string]config.ClientConfig{
			"test-agent": {TokenHash: config.HashClientToken("gwc_sshgw_sign_intent_token_0123456789ab")},
		},
		Deciders: map[string]config.DeciderConfig{
			"jev-main": {
				Kind:              config.DeciderKindJev,
				Endpoint:          "https://jev.invalid/v1/systemone",
				Model:             "systemone-v1",
				APIKey:            secret.New("test-secret"),
				MaxCallsPerMinute: &rateLimit,
			},
		},
		CredentialGroups: map[string][]string{
			"auto-sign-commit": {sshpolicy.PermSignCommit},
			"auto-sign-tag":    {sshpolicy.PermSignTag},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:alice", "user:bob"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:alice"}},
			"auto-sign-commit": {
				Auto:              true,
				Decider:           "jev-main",
				AutoMinConfidence: &minConf,
			},
			"auto-sign-tag": {
				Principals:        []string{"user:bob"},
				Auto:              true,
				Decider:           "jev-main",
				AutoMinConfidence: &minConf,
			},
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(12 * time.Hour))},
		},
		Signing: sshpolicy.SigningConfig{
			Key: secret.New(signPrivPEM),
		},
		GitHub: githubpolicy.GitHubConfig{
			Identity: githubpolicy.GitIdentity{Name: "Alice Example", Email: "alice@example.com"},
		},
		LoadedAt: time.Now().UTC(),
	}

	svc, err := credservice.NewUnlocked(
		enrolled.Config(t, cfg, time.Now()),
		log,
		credservice.WithGitHubRepoResolver(githubrepo.Resolve),
		credservice.WithDeciderHTTPClient(decClient),
	)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer svc.Close()

	sshSrv, err := sshgw.NewServer(sshgw.Config{
		HostKeyPEM: gwHostPrivPEM,
		CAKeyPEM:   gwCAPrivPEM,
	}, svc, log)
	if err != nil {
		t.Fatalf("sshgw.NewServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = sshSrv.Serve(ln) }()
	defer sshSrv.Close()

	// Enroll a client identity and mint an SSH session certificate.
	id := newEnrolledIdentity(t, svc)
	_, clientKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, err := ssh.NewSignerFromKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	certRes, err := svc.IssueSSHCertificate(t.Context(), id, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(clientSigner.PublicKey()))))
	if err != nil {
		t.Fatalf("IssueSSHCertificate: %v", err)
	}
	certPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certRes.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(certPub.(*ssh.Certificate), clientSigner)
	if err != nil {
		t.Fatal(err)
	}

	commitPayload := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Alice Example <alice@example.com> 1700000000 +0000\ncommitter Alice Example <alice@example.com> 1700000000 +0000\n\nauto-signed commit\n")
	tagPayload := []byte("object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v1.0.0\ntagger Alice Example <alice@example.com> 1700000000 +0000\n\nauto-signed tag\n")

	// 1. Before any intent: sign:commit fails closed with SignExitGrantMissing, 0 decider calls.
	_, errOut, err := runSSHSignExec(t, ln.Addr().String(), certSigner, gwHostPub, "sign", commitPayload)
	assertSignExit(t, err, sshpolicy.SignExitGrantMissing)
	if !strings.Contains(errOut, "missing sign:commit") || !strings.Contains(errOut, "bx intent") {
		t.Fatalf("before intent sign: err=%v stderr=%q", err, errOut)
	}
	if deciderCalls.Load() != 0 {
		t.Fatalf("deciderCalls before intent = %d, want 0", deciderCalls.Load())
	}

	// 2. Repo-scoped intent (--scope acme/app) does NOT cover targetless sign:commit.
	scopedIntent, err := svc.CreateIntent(t.Context(), id, credservice.CreateIntentInput{
		Text:     "Work on acme/app only",
		Scope:    []string{"acme/app"},
		Lifetime: "2h",
	})
	if err != nil {
		t.Fatal(err)
	}
	aliceCtx := credservice.WithActorIdentity(t.Context(), "https://idp.example.com", "alice")
	approveIntentSSHTest(t, svc, scopedIntent.RequestID, "alice")
	_, errOut, err = runSSHSignExec(t, ln.Addr().String(), certSigner, gwHostPub, "sign", commitPayload)
	assertSignExit(t, err, sshpolicy.SignExitGrantMissing)
	if !strings.Contains(errOut, "missing sign:commit") {
		t.Fatalf("scoped intent should not cover targetless sign:commit: err=%v stderr=%q", err, errOut)
	}
	if deciderCalls.Load() != 0 {
		t.Fatalf("deciderCalls for out-of-scope sign:commit = %d, want 0", deciderCalls.Load())
	}

	// 3. Unscoped intent approved by bob: bob's ceiling covers auto-sign-tag ONLY (not auto-only auto-sign-commit!).
	bobIntent, err := svc.CreateIntent(t.Context(), id, credservice.CreateIntentInput{
		Text:     "Tag release",
		Lifetime: "2h",
	})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentSSHTest(t, svc, bobIntent.RequestID, "bob")
	// sign:commit is outside bob's ceiling -> must NOT call decider.
	_, errOut, err = runSSHSignExec(t, ln.Addr().String(), certSigner, gwHostPub, "sign", commitPayload)
	assertSignExit(t, err, sshpolicy.SignExitGrantMissing)
	if !strings.Contains(errOut, "missing sign:commit") {
		t.Fatalf("sign:commit outside bob ceiling: err=%v stderr=%q", err, errOut)
	}
	if deciderCalls.Load() != 0 {
		t.Fatalf("deciderCalls outside ceiling = %d, want 0", deciderCalls.Load())
	}
	// sign:tag IS inside bob's ceiling -> auto-decides and returns valid SSHSIG!
	tagSig, errOut, err := runSSHSignExec(t, ln.Addr().String(), certSigner, gwHostPub, "sign-tag", tagPayload)
	if err != nil {
		t.Fatalf("auto sign-tag failed: err=%v stderr=%q", err, errOut)
	}
	if err := sshpolicy.VerifySSHSIG(signPub, "git", tagPayload, tagSig); err != nil {
		t.Fatalf("VerifySSHSIG(tag): %v", err)
	}
	if deciderCalls.Load() != 1 {
		t.Fatalf("deciderCalls after sign-tag = %d, want 1", deciderCalls.Load())
	}

	// 4. Unscoped intent approved by alice (gateway:revoke) activates auto-only sign:commit.
	aliceIntent, err := svc.CreateIntent(t.Context(), id, credservice.CreateIntentInput{
		Text:     "Commit release fix",
		Lifetime: "2h",
	})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentSSHTest(t, svc, aliceIntent.RequestID, "alice")

	// Passive WithoutAutoDecide / WithoutGrantActivity checks must NOT invoke decider.
	signCommitPair := grants.Pair{Permission: sshpolicy.PermSignCommit, Target: grants.Target{Kind: grants.TargetNone}}
	if _, err := svc.Authorize(credservice.WithoutAutoDecide(t.Context()), id, signCommitPair); err == nil {
		t.Fatal("WithoutAutoDecide unexpectedly authorized sign:commit")
	}
	if _, err := svc.Authorize(credservice.WithoutGrantActivity(t.Context()), id, signCommitPair); err == nil {
		t.Fatal("WithoutGrantActivity unexpectedly authorized sign:commit")
	}
	if deciderCalls.Load() != 1 {
		t.Fatalf("passive checks invoked decider: calls=%d, want 1", deciderCalls.Load())
	}

	// Implicit exec sign under alice's intent auto-decides sign:commit!
	commitSig, errOut, err := runSSHSignExec(t, ln.Addr().String(), certSigner, gwHostPub, "sign", commitPayload)
	if err != nil {
		t.Fatalf("auto sign commit failed: err=%v stderr=%q", err, errOut)
	}
	if err := sshpolicy.VerifySSHSIG(signPub, "git", commitPayload, commitSig); err != nil {
		t.Fatalf("VerifySSHSIG(commit): %v", err)
	}
	if deciderCalls.Load() != 2 {
		t.Fatalf("deciderCalls after sign:commit = %d, want 2", deciderCalls.Load())
	}

	// Subsequent sign reuses installed auto grant (0 extra decider calls).
	commitSig2, errOut, err := runSSHSignExec(t, ln.Addr().String(), certSigner, gwHostPub, "sign", commitPayload)
	if err != nil {
		t.Fatalf("second sign commit failed: err=%v stderr=%q", err, errOut)
	}
	if err := sshpolicy.VerifySSHSIG(signPub, "git", commitPayload, commitSig2); err != nil {
		t.Fatalf("VerifySSHSIG(commit 2): %v", err)
	}
	if deciderCalls.Load() != 2 {
		t.Fatalf("second sign should reuse live auto grant: calls=%d, want 2", deciderCalls.Load())
	}

	// 5. Rate limit enforcement on implicit sign: revoke grant + clear cache twice to exhaust 2/min limit.
	snap, err := svc.StatusSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	sessionID := snap.Sessions[0].ID
	for _, g := range snap.Sessions[0].Grants {
		if g.AutoIntentID == aliceIntent.IntentID {
			if err := svc.RevokeGrant(aliceCtx, sessionID, g.ID, "alice", nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Call #2 on aliceIntent (limit=2/min) succeeds.
	if _, errOut, err = runSSHSignExec(t, ln.Addr().String(), certSigner, gwHostPub, "sign", commitPayload); err != nil {
		t.Fatalf("second uncached sign under aliceIntent failed: err=%v stderr=%q", err, errOut)
	}
	snap, err = svc.StatusSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range snap.Sessions[0].Grants {
		if g.AutoIntentID == aliceIntent.IntentID {
			if err := svc.RevokeGrant(aliceCtx, sessionID, g.ID, "alice", nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Call #3 on aliceIntent exceeds max-calls-per-minute=2 -> SignExitRateLimited!
	_, errOut, err = runSSHSignExec(t, ln.Addr().String(), certSigner, gwHostPub, "sign", commitPayload)
	assertSignExit(t, err, sshpolicy.SignExitRateLimited)
	if !strings.Contains(errOut, "rate limited") {
		t.Fatalf("expected rate-limit stderr on 3rd uncached sign: err=%v stderr=%q", err, errOut)
	}

	// Verify audit trail captured auto_decision, grant_auto_approved, and limit_reached.
	auditText := logBuf.String()
	for _, want := range []string{`"msg":"auto_decision"`, `"permission":"sign:commit"`, `"permission":"sign:tag"`, `"msg":"grant_auto_approved"`, `"msg":"ssh_sign_denied"`, `"reason":"limit_reached"`} {
		if !strings.Contains(auditText, want) {
			t.Errorf("audit log missing %s", want)
		}
	}
}

type toggleSigningAuthority struct {
	*credservice.Manager
	hideKey atomic.Bool
}

func (a *toggleSigningAuthority) SigningPublicKey() string {
	if a.hideKey.Load() {
		return ""
	}
	return a.Manager.SigningPublicKey()
}

// TestSSHSignExitStatusContract verifies that Bxtion's sign@ endpoint sends
// the exact documented sshpolicy.SignExit status for every refusal class
// (grant missing, identity mismatch, invalid payload, not configured) and
// SignExitOK on success.
func TestSSHSignExitStatusContract(t *testing.T) {
	gwHostPrivPEM, gwHostPubAuth := sshtest.GenerateEd25519KeyPair(t)
	gwCAPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	gwHostPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(gwHostPubAuth))
	if err != nil {
		t.Fatal(err)
	}
	_, signPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signBlock, err := ssh.MarshalPrivateKey(signPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	signPrivPEM := string(pem.EncodeToMemory(signBlock))

	cfg := &config.Config{
		Instance: "sign-exit-test",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "bxtion-sign-exit-test",
		},
		SSH: sshpolicy.SSHConfig{
			Addr:    "127.0.0.1:0",
			HostKey: secret.New(gwHostPrivPEM),
			CAKey:   secret.New(gwCAPrivPEM),
		},
		GitHub: githubpolicy.GitHubConfig{
			Identity: githubpolicy.GitIdentity{
				Name:  "Alice Example",
				Email: "alice@example.com",
			},
		},
		Signing: sshpolicy.SigningConfig{Key: secret.New(signPrivPEM)},
		Clients: map[string]config.ClientConfig{
			"default": {TokenHash: config.HashClientToken("gwc_sshgw_sign_exit_token_0123456789abcd")},
		},
		CredentialGroups: map[string][]string{
			"signing-all": {sshpolicy.PermSignCommit, sshpolicy.PermSignTag},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:alice"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:alice"}},
			"signing-all":              {Principals: []string{"user:alice"}},
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(12 * time.Hour))},
		},
		LoadedAt: time.Now().UTC(),
	}

	var logBuf sshtest.SyncBuffer
	audit := auditlog.New(&logBuf, 256)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), audit, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer svc.Close()

	authWrap := &toggleSigningAuthority{Manager: svc}
	sshSrv, err := sshgw.NewServer(sshgw.Config{
		HostKeyPEM: gwHostPrivPEM,
		CAKeyPEM:   gwCAPrivPEM,
	}, authWrap, audit)
	if err != nil {
		t.Fatalf("sshgw.NewServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = sshSrv.Serve(ln) }()
	defer sshSrv.Close()

	id := newEnrolledIdentity(t, svc)
	_, clientKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, err := ssh.NewSignerFromKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	certRes, err := svc.IssueSSHCertificate(t.Context(), id, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(clientSigner.PublicKey()))))
	if err != nil {
		t.Fatalf("IssueSSHCertificate: %v", err)
	}
	certPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certRes.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(certPub.(*ssh.Certificate), clientSigner)
	if err != nil {
		t.Fatal(err)
	}

	validCommit := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Alice Example <alice@example.com> 1700000000 +0000\ncommitter Alice Example <alice@example.com> 1700000000 +0000\n\nok\n")
	wrongCommit := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Other Person <other@example.com> 1700000000 +0000\ncommitter Other Person <other@example.com> 1700000000 +0000\n\nwrong\n")
	validTag := []byte("object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v1.0.0\ntagger Alice Example <alice@example.com> 1700000000 +0000\n\nok\n")
	wrongTag := []byte("object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v1.0.0\ntagger Other Person <other@example.com> 1700000000 +0000\n\nwrong\n")

	// 1. Grant missing (commit and tag).
	_, _, err = runSSHSignExec(t, ln.Addr().String(), certSigner, gwHostPub, "sign", validCommit)
	assertSignExit(t, err, sshpolicy.SignExitGrantMissing)
	_, _, err = runSSHSignExec(t, ln.Addr().String(), certSigner, gwHostPub, "sign-tag", validTag)
	assertSignExit(t, err, sshpolicy.SignExitGrantMissing)

	// Approve sign:commit and sign:tag grants so payload/identity checks run.
	reqRes, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
		Identity: id,
		Pairs: []credservice.PairInput{
			{Permission: sshpolicy.PermSignCommit},
			{Permission: sshpolicy.PermSignTag},
		},
	})
	if err != nil {
		t.Fatalf("RequestAccess: %v", err)
	}
	aliceCtx := credservice.WithActorIdentity(t.Context(), "https://idp.example.com", "alice")
	view, err := svc.ReviewRequest(aliceCtx, reqRes.RequestID, "alice", nil)
	if err != nil {
		t.Fatalf("ReviewRequest: %v", err)
	}
	if _, err := svc.ApproveRequest(credservice.WithApprovalTerms(credservice.WithRequestNonce(aliceCtx, view.RequestNonce), view.Terms), reqRes.RequestID, "alice", nil); err != nil {
		t.Fatalf("ApproveRequest: %v", err)
	}

	// 2. Success -> SignExitOK.
	_, _, err = runSSHSignExec(t, ln.Addr().String(), certSigner, gwHostPub, "sign", validCommit)
	assertSignExit(t, err, sshpolicy.SignExitOK)
	_, _, err = runSSHSignExec(t, ln.Addr().String(), certSigner, gwHostPub, "sign-tag", validTag)
	assertSignExit(t, err, sshpolicy.SignExitOK)

	// 3. Identity mismatch -> SignExitIdentityMismatch (commit and tag).
	_, _, err = runSSHSignExec(t, ln.Addr().String(), certSigner, gwHostPub, "sign", wrongCommit)
	assertSignExit(t, err, sshpolicy.SignExitIdentityMismatch)
	_, _, err = runSSHSignExec(t, ln.Addr().String(), certSigner, gwHostPub, "sign-tag", wrongTag)
	assertSignExit(t, err, sshpolicy.SignExitIdentityMismatch)

	// 4. Invalid payload & oversized payload -> SignExitInvalidPayload.
	_, _, err = runSSHSignExec(t, ln.Addr().String(), certSigner, gwHostPub, "sign", []byte("not a git commit"))
	assertSignExit(t, err, sshpolicy.SignExitInvalidPayload)
	_, _, err = runSSHSignExec(t, ln.Addr().String(), certSigner, gwHostPub, "sign-tag", []byte("not a git tag"))
	assertSignExit(t, err, sshpolicy.SignExitInvalidPayload)
	_, _, err = runSSHSignExec(t, ln.Addr().String(), certSigner, gwHostPub, "sign", bytes.Repeat([]byte("x"), sshpolicy.MaxSignPayloadBytes+1))
	assertSignExit(t, err, sshpolicy.SignExitInvalidPayload)

	// 5. Signing key removed on an already-authenticated sign@ connection -> SignExitNotConfigured.
	client, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		User:            "sign",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
		HostKeyCallback: ssh.FixedHostKey(gwHostPub),
		Timeout:         10 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial(sign): %v", err)
	}
	defer client.Close()

	authWrap.hideKey.Store(true)
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	sess.Stdin = bytes.NewReader(validCommit)
	err = sess.Run("sign")
	_ = sess.Close()
	assertSignExit(t, err, sshpolicy.SignExitNotConfigured)
}
