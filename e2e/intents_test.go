//go:build e2e

package e2e_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func TestIntegrationIntentAutoDecisionWorkflow(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	gwBin := buildRunGW(t, root)
	gatewayBin := buildGatewayBinary(t)

	// Fake Jev server fronted by our e2e TLS proxy (trusted via SSL_CERT_FILE).
	var jevCalls atomic.Int32
	var gotAuth atomic.Value
	fakeJevBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if _, ok := req["state"]; !ok {
			http.Error(w, "missing state", http.StatusBadRequest)
			return
		}
		jevCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"answers":{"decision":{"choice":"approve","probabilities":{"approve":0.94,"deny":0.06},"confidence":0.94}},"model":"jev-1.14.0"}`)
	}))
	defer fakeJevBackend.Close()
	jevEndpoint := startTLSProxy(t, pki, "127.0.0.1:0", fakeJevBackend.URL) + "/v1/systemone"

	ca := enrolled.Namespace(t, time.Now())
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	plain := f.yaml(issuer, "gateway-enrollment", "groups", "idp:ops", "", ca, enrolled.Token, "")
	deciderYAML := fmt.Sprintf(`deciders:
  jev-e2e:
    kind: jev
    endpoint: %q
    model: jev-latest
    api-key: e2e-jev-secret
access:
`, jevEndpoint)
	plain = strings.Replace(plain, "access:\n", deciderYAML, 1)
	plain = strings.Replace(plain,
		`  review-access: ["idp:ops"]`,
		`  review-access: {approvers: ["idp:ops", "auto"], decider: jev-e2e, auto-min-confidence: 0.85}`,
		1,
	)
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatalf("ParseStrict e2e intent config: %v\n%s", err, plain)
	}
	cfgPath := filepath.Join(root, "bxtion.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	login := loadForm(t, ui, f.uiOrigin+"/", "/login")
	submitForm(t, ui, f.uiOrigin, login, http.StatusOK)

	env := runTestEnv(root, f)
	runGW := func(extra []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, work, append(slices.Clone(env), extra...), gwBin, args...)
	}

	if got := runGW([]string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init"); got.code != 0 || got.err != "" {
		t.Fatalf("bx init: %+v", got)
	}

	// 1. Submit an intent via bx intent.
	intentRes := runGW(nil, "intent", "--lifetime", "2h", "Review service endpoints for release check")
	if intentRes.code != 10 || intentRes.err != "" {
		t.Fatalf("bx intent: %+v", intentRes)
	}
	intentID := extractCLIField(t, intentRes.out, "intent_id: ")
	reqID := extractCLIField(t, intentRes.out, "request_id: ")
	approveURL := extractCLIField(t, intentRes.out, "approval_url: ")
	if !strings.HasPrefix(intentID, "int_") || approveURL != f.uiOrigin+"/approve/"+reqID {
		t.Fatalf("unexpected bx intent fields: %s", intentRes.out)
	}

	// 2. Owner reviews and approves the intent on the status page UI while bx wait waits.
	reqGet, _ := http.NewRequest(http.MethodGet, approveURL, nil)
	respGet, err := ui.Do(reqGet)
	if err != nil {
		t.Fatal(err)
	}
	pageBytes, _ := io.ReadAll(respGet.Body)
	respGet.Body.Close()
	pageHTML := string(pageBytes)
	for _, want := range []string{"Approve Intent", "Review service endpoints for release check", intentID} {
		if !strings.Contains(pageHTML, want) {
			t.Fatalf("intent approval page missing %q", want)
		}
	}
	for _, forbid := range []string{"<dt>Scope</dt>", "Automatic Rule Ceiling", "ceiling-list", "token:use review@https://review.example.com"} {
		if strings.Contains(pageHTML, forbid) {
			t.Fatalf("intent approval page must not render %q", forbid)
		}
	}

	waitCh := make(chan commandResult, 1)
	go func() {
		waitCh <- runGW(nil, "wait")
	}()
	approveForm := loadForm(t, ui, approveURL, "/approve/"+reqID+"/continue")
	approveBody := submitForm(t, ui, f.uiOrigin, approveForm, http.StatusOK)
	if !strings.Contains(approveBody, "Intent Approved") {
		t.Fatalf("expected Intent Approved confirmation page")
	}
	waitRes := <-waitCh
	if waitRes.code != 0 || !strings.Contains(waitRes.out, "intent_id: "+intentID) || !strings.Contains(waitRes.out, "status: approved") {
		t.Fatalf("bx wait after intent approval: %+v", waitRes)
	}

	// 3. Request access covered by the auto rule -> granted immediately via fake Jev!
	add1 := runGW(nil, "add", "token:use=review@https://review.example.com")
	if add1.code != 0 || add1.err != "" || !strings.Contains(add1.out, "status: approved") {
		t.Fatalf("bx add under approved intent: %+v", add1)
	}
	if got := jevCalls.Load(); got != 1 {
		t.Fatalf("fake Jev call count = %d, want 1", got)
	}
	if authHeader, _ := gotAuth.Load().(string); authHeader != "Bearer e2e-jev-secret" {
		t.Fatalf("fake Jev Authorization = %q, want Bearer e2e-jev-secret", authHeader)
	}

	// 4. Release grant and re-request -> cache hit (fake Jev NOT called again).
	if rmRes := runGW(nil, "rm", "token:use=review@https://review.example.com"); rmRes.code != 0 {
		t.Fatalf("bx rm: %+v", rmRes)
	}
	add2 := runGW(nil, "add", "token:use=review@https://review.example.com")
	if add2.code != 0 || add2.err != "" || !strings.Contains(add2.out, "status: approved") {
		t.Fatalf("bx add cached: %+v", add2)
	}
	if got := jevCalls.Load(); got != 1 {
		t.Fatalf("expected decision cache hit (calls=1), got %d", got)
	}

	// 5. Status page lists active intent and marks auto-issued grant.
	reqAgents, _ := http.NewRequest(http.MethodGet, f.uiOrigin+"/", nil)
	respAgents, err := ui.Do(reqAgents)
	if err != nil {
		t.Fatal(err)
	}
	agentsBytes, _ := io.ReadAll(respAgents.Body)
	respAgents.Body.Close()
	agentsHTML := string(agentsBytes)
	for _, want := range []string{"Active Intents", intentID, "auto:" + intentID, "jev-e2e", "jev-1.14.0", "confidence 0.94"} {
		if !strings.Contains(agentsHTML, want) {
			t.Fatalf("agents page missing %q", want)
		}
	}
	if strings.Contains(agentsHTML, "Scope:") {
		t.Fatalf("agents page must not render intent Scope")
	}

	// 6. Revoking intent via bx intent rm stops further automatic grants.
	if rmIntent := runGW(nil, "intent", "rm", intentID); rmIntent.code != 0 || !strings.Contains(rmIntent.out, "status: revoked") {
		t.Fatalf("bx intent rm: %+v", rmIntent)
	}
	if rmGrant := runGW(nil, "rm", "token:use=review@https://review.example.com"); rmGrant.code != 0 {
		t.Fatalf("bx rm 2: %+v", rmGrant)
	}
	addAfterRevoke := runGW(nil, "add", "token:use=review@https://review.example.com")
	if addAfterRevoke.code != 10 {
		t.Fatalf("expected human approval (exit 10) after revoking intent, got: %+v", addAfterRevoke)
	}
}

// TestIntegrationIntentAutoDecisionSigning verifies end-to-end that `bx git commit -S`
// and `bx git tag -s` with `user.signingKey = bx:bxtion` and `approvers: auto`-only
// sign:commit / sign:tag rules fail closed with an intent hint before an intent is
// approved, and automatically decide and sign without a prior `bx add` once an
// intent is approved.
func TestIntegrationIntentAutoDecisionSigning(t *testing.T) {
	root := t.TempDir()
	wsDir := filepath.Join(root, "ws")
	repoDir := filepath.Join(wsDir, "repo")
	homeDir := filepath.Join(root, "home")
	for _, d := range []string{wsDir, repoDir, homeDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	gwBin := buildRunGW(t, root)
	gatewayBin := buildGatewayBinary(t)

	var jevCalls atomic.Int32
	fakeJevBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		jevCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"answers":{"decision":{"choice":"approve","probabilities":{"approve":0.96,"deny":0.04},"confidence":0.96}},"model":"jev-1.14.0"}`)
	}))
	defer fakeJevBackend.Close()
	jevEndpoint := startTLSProxy(t, pki, "127.0.0.1:0", fakeJevBackend.URL) + "/v1/systemone"

	ca := enrolled.Namespace(t, time.Now())
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	gwHost := makeSSHKeyPair(t)
	gwCA := makeSSHKeyPair(t)
	signKey := makeSSHKeyPair(t)
	sshPort := f.sshPort(t)
	sshAddr := fmt.Sprintf("127.0.0.1:%d", sshPort)

	knownHostsPath := filepath.Join(root, "known_hosts")
	enrolled.WritePrivateFile(t, knownHostsPath, []byte(fmt.Sprintf("[127.0.0.1]:%d %s\n", sshPort, gwHost.pubAuth)))
	allowedSigners := filepath.Join(root, "allowed_signers")
	enrolled.WritePrivateFile(t, allowedSigners, []byte("owner@example.com "+signKey.pubAuth+"\n"))

	plain := fmt.Sprintf(`# bxtion-bootstrap
instance: intent-sign-e2e
# bxtion-bootstrap
listen: {addr: %q, cert: %q, key: %q}
# bxtion-bootstrap
status-page: {addr: %q, cert: %q, key: %q, base-url: %q}
agent:
  https-origin: %q
  ssh-host: 127.0.0.1
  ssh-port: %d
  known-hosts-path: %q
lifetimes: {idle: 1h}
ssh:
  addr: %q
  host-key: %q
  ca-key: %q
signing:
  key: %q
github:
  token: "ghp_intent_sign_e2e"
  api-base-url: %q
  ssh-key: %q
  ssh-upstream-addr: "127.0.0.1:1"
  identity: {name: Fixture Owner, email: owner@example.com}
# bxtion-bootstrap
idp:
  issuer: %q
  client-id: gateway-enrollment
  groups-claim: groups
  groups-scope: groups
  username-claim: preferred_username
  username-claim-unique: true
deciders:
  jev-e2e:
    kind: jev
    endpoint: %q
    model: jev-latest
    api-key: e2e-jev-secret
credential-groups:
  auto-sign:
    - "sign:commit"
    - "sign:tag"
access:
  "gateway:sessions": ["idp:ops"]
  "gateway:revoke": ["idp:ops"]
  auto-sign:
    approvers: auto
    decider: jev-e2e
    auto-min-confidence: 0.85
# bxtion-bootstrap
unlock: ["idp:ops"]
clients:
  test-agent:
    token-hash: %q
`, strings.TrimPrefix(f.agentOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn,
		strings.TrimPrefix(f.uiOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn, f.uiOrigin,
		f.agentOrigin, sshPort, knownHostsPath,
		sshAddr, gwHost.privPEM, gwCA.privPEM,
		signKey.privPEM,
		f.githubOrigin, gwHost.privPEM,
		issuer,
		jevEndpoint,
		config.HashClientToken(enrolled.Token)) + enrolled.YAML(ca)

	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatalf("ParseStrict intent sign config: %v\n%s", err, plain)
	}
	cfgPath := filepath.Join(root, "bxtion.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	login := loadForm(t, ui, f.uiOrigin+"/", "/login")
	submitForm(t, ui, f.uiOrigin, login, http.StatusOK)

	env := append(runTestEnv(root, f),
		"HOME="+homeDir,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"BX_DIR="+filepath.Join(wsDir, ".bx"),
	)
	runGW := func(dir string, extra []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, dir, append(slices.Clone(env), extra...), gwBin, args...)
	}

	if got := runGW(wsDir, []string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init"); got.code != 0 || got.err != "" {
		t.Fatalf("bx init: %+v", got)
	}

	// Initialize a git repo configured to sign via bx:bxtion.
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.name", "Fixture Owner"},
		{"config", "user.email", "owner@example.com"},
		{"config", "gpg.format", "ssh"},
		{"config", "user.signingKey", "bx:bxtion"},
		{"config", "gpg.ssh.allowedSignersFile", allowedSigners},
	} {
		if got := runCommand(t, repoDir, env, "git", args...); got.code != 0 {
			t.Fatalf("git %v: %+v", args, got)
		}
	}

	// 1. Before any intent: bx git commit -S fails closed with bx intent hint and 0 decider calls.
	preCommit := runGW(repoDir, nil, "git", "commit", "--allow-empty", "-S", "-m", "before intent")
	if preCommit.code == 0 {
		t.Fatalf("bx git commit -S unexpectedly succeeded without intent: %+v", preCommit)
	}
	if !strings.Contains(preCommit.err, "missing sign:commit grant") || !strings.Contains(preCommit.err, "bx intent") {
		t.Fatalf("pre-intent sign stderr = %q, want missing sign:commit + bx intent hint", preCommit.err)
	}
	if jevCalls.Load() != 0 {
		t.Fatalf("jevCalls before intent = %d, want 0", jevCalls.Load())
	}

	// 2. Submit and approve an intent (idp:ops holds gateway:revoke, activating approvers: auto-only).
	intentRes := runGW(wsDir, nil, "intent", "--lifetime", "2h", "Sign release commit and tag")
	if intentRes.code != 10 {
		t.Fatalf("bx intent: %+v", intentRes)
	}
	reqID := extractCLIField(t, intentRes.out, "request_id: ")
	approveURL := extractCLIField(t, intentRes.out, "approval_url: ")

	waitCh := make(chan commandResult, 1)
	go func() {
		waitCh <- runGW(wsDir, nil, "wait")
	}()
	approveForm := loadForm(t, ui, approveURL, "/approve/"+reqID+"/continue")
	submitForm(t, ui, f.uiOrigin, approveForm, http.StatusOK)
	if waitRes := <-waitCh; waitRes.code != 0 {
		t.Fatalf("bx wait after intent approval: %+v", waitRes)
	}

	// 3. Direct `bx git commit -S` (no prior `bx add sign:commit`) succeeds via implicit auto-decide!
	commitRes := runGW(repoDir, nil, "git", "commit", "--allow-empty", "-S", "-m", "signed under intent")
	if commitRes.code != 0 {
		t.Fatalf("bx git commit -S under intent failed: %+v", commitRes)
	}
	if jevCalls.Load() != 1 {
		t.Fatalf("jevCalls after first commit = %d, want 1", jevCalls.Load())
	}
	if verify := runCommand(t, repoDir, env, "git", "verify-commit", "HEAD"); verify.code != 0 {
		t.Fatalf("git verify-commit HEAD: %+v", verify)
	}

	// 4. Second `bx git commit -S` reuses installed auto grant (0 extra decider calls).
	commitRes2 := runGW(repoDir, nil, "git", "commit", "--allow-empty", "-S", "-m", "second signed commit")
	if commitRes2.code != 0 {
		t.Fatalf("second bx git commit -S failed: %+v", commitRes2)
	}
	if jevCalls.Load() != 1 {
		t.Fatalf("jevCalls after second commit = %d, want 1 (grant reused)", jevCalls.Load())
	}

	// 5. Direct `bx git tag -s` (no prior `bx add sign:tag`) also succeeds via implicit auto-decide!
	tagRes := runGW(repoDir, nil, "git", "tag", "-s", "v0.4.0-test", "-m", "signed tag under intent")
	if tagRes.code != 0 {
		t.Fatalf("bx git tag -s under intent failed: %+v", tagRes)
	}
	if jevCalls.Load() != 2 {
		t.Fatalf("jevCalls after tag = %d, want 2", jevCalls.Load())
	}
	if verify := runCommand(t, repoDir, env, "git", "verify-tag", "v0.4.0-test"); verify.code != 0 {
		t.Fatalf("git verify-tag: %+v", verify)
	}
}
