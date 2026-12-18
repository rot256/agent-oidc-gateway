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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// decisionsApproveJSON is an approval as the Decisions API answers it. The
// confidence is the probability of "approve" minus the probability of "deny".
func decisionsApproveJSON(confidence float64) string {
	number := func(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
	return `{"model":"gpt-6-luna","answers":[{"type":"choice","name":"decision","choice":"approve","confidence":` + number(confidence) +
		`,"probabilities":[{"value":"approve","probability":` + number((1+confidence)/2) +
		`},{"value":"deny","probability":` + number((1-confidence)/2) +
		`}]},{"type":"predicate","name":"injection","probability":0.01}]}`
}

// decisionRequest is a request to a fake Decisions API, taken apart: the
// lines of the request text Baxter wrote.
type decisionRequest struct {
	// Intent, Operation and Authority are the "Approved task", "Step" and
	// "Effect" lines.
	Intent, Operation, Authority string
	// Details holds the named fields of the "Details" line.
	Details map[string]any
}

// parseDecisionRequest reads the request text from the body of a Decisions
// API call. It rejects a body with anything besides the model, the two
// questions and the request text.
func parseDecisionRequest(body []byte) (decisionRequest, error) {
	var req decisionRequest
	var call map[string]json.RawMessage
	if err := json.Unmarshal(body, &call); err != nil {
		return req, err
	}
	var input string
	var questions []json.RawMessage
	if len(call) != 3 || call["model"] == nil || json.Unmarshal(call["input"], &input) != nil || json.Unmarshal(call["questions"], &questions) != nil || len(questions) != 2 {
		return req, fmt.Errorf("decision request is not a model, an input text and two questions: %s", body)
	}
	lines := strings.Split(input, "\n")
	if len(lines) != 4 && len(lines) != 5 {
		return req, fmt.Errorf("decision request text has %d lines: %q", len(lines), input)
	}
	if len(lines) == 5 && !strings.HasPrefix(lines[4], "Baxter check: ") {
		return req, fmt.Errorf("unexpected last line of the decision request text: %q", lines[4])
	}
	task, okTask := strings.CutPrefix(lines[0], "Approved task: ")
	step, okStep := strings.CutPrefix(lines[1], "Step: ")
	details, okDetails := strings.CutPrefix(lines[2], "Details: ")
	effect, okEffect := strings.CutPrefix(lines[3], "Effect: ")
	if !okTask || !okStep || !okDetails || !okEffect {
		return req, fmt.Errorf("unexpected decision request text: %q", input)
	}
	var err error
	if req.Intent, err = strconv.Unquote(task); err != nil {
		return req, err
	}
	if req.Operation, err = strconv.Unquote(step); err != nil {
		return req, err
	}
	if req.Authority, err = strconv.Unquote(effect); err != nil {
		return req, err
	}
	return req, json.Unmarshal([]byte(details), &req.Details)
}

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

	// Fake decider fronted by our e2e TLS proxy (trusted via SSL_CERT_FILE).
	var deciderCalls atomic.Int32
	var gotAuth atomic.Value
	fakeDeciderBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		body, _ := io.ReadAll(r.Body)
		req, err := parseDecisionRequest(body)
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if r.URL.Path != "/v1/decisions" || req.Intent != "Review service endpoints for release check" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		deciderCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, decisionsApproveJSON(0.94))
	}))
	defer fakeDeciderBackend.Close()
	deciderEndpoint := startTLSProxy(t, pki, "127.0.0.1:0", fakeDeciderBackend.URL) + "/v1/decisions"

	ca := enrolled.Namespace(t, time.Now())
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	plain := f.yaml(issuer, "gateway-enrollment", "groups", "idp:ops", "", ca, enrolled.Token, "")
	deciderYAML := fmt.Sprintf(`deciders:
  luna-e2e:
    fast-check:
      endpoint: %q
      model: gpt-6-luna
    api-key: e2e-luna-secret
access:
`, deciderEndpoint)
	plain = strings.Replace(plain, "access:\n", deciderYAML, 1)
	plain = strings.Replace(plain,
		`  review-access: ["idp:ops"]`,
		`  review-access: {approvers: ["idp:ops", "auto"], decider: luna-e2e, auto-min-confidence: 0.85}`,
		1,
	)
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatalf("ParseStrict e2e intent config: %v\n%s", err, plain)
	}
	cfgPath := filepath.Join(root, "baxter.yaml")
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
	for _, want := range []string{"Access Request", "Review service endpoints for release check"} {
		if !strings.Contains(pageHTML, want) {
			t.Fatalf("intent approval page missing %q", want)
		}
	}
	for _, forbid := range []string{intentID, "<dt>Scope</dt>", "Automatic Rule Ceiling", "ceiling-list", "token:use review@https://review.example.com"} {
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
	if !strings.Contains(approveBody, "Access Approved") {
		t.Fatalf("expected Access Approved confirmation page")
	}
	waitRes := <-waitCh
	if waitRes.code != 0 || !strings.Contains(waitRes.out, "intent_id: "+intentID) || !strings.Contains(waitRes.out, "status: approved") {
		t.Fatalf("bx wait after intent approval: %+v", waitRes)
	}

	// Implicit use asks the decider. No external service is contacted.
	use := func() {
		result := runGW([]string{"REVIEW=bxref:token/review@https://review.example.com"}, "run", "sh", "-c", `test -n "$REVIEW"`)
		if result.code != 0 {
			t.Fatalf("implicit use: %+v", result)
		}
	}
	use()
	if got := deciderCalls.Load(); got != 1 {
		t.Fatalf("fake decider call count = %d, want 1", got)
	}
	if authHeader, _ := gotAuth.Load().(string); authHeader != "Bearer e2e-luna-secret" {
		t.Fatalf("fake decider Authorization = %q, want Bearer e2e-luna-secret", authHeader)
	}

	// 4. Release grant and re-request -> cache hit (fake decider NOT called again).
	if rmRes := runGW(nil, "rm", "token:use=review@https://review.example.com"); rmRes.code != 0 {
		t.Fatalf("bx rm: %+v", rmRes)
	}
	use()
	if got := deciderCalls.Load(); got != 1 {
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
	for _, want := range []string{"Active Intents", "Review service endpoints for release check", `href="/approve/` + reqID + `"`, `href="#intent-`} {
		if !strings.Contains(agentsHTML, want) {
			t.Fatalf("agents page missing %q", want)
		}
	}
	if strings.Contains(agentsHTML, "Scope:") {
		t.Fatalf("agents page must not render intent Scope")
	}

	// 6. Review both intent texts and approve the replacement.
	repIntentRes := runGW(nil, "intent", "--lifetime", "2h", "Review service endpoints for release check\nAlso inspect deployment status")
	if repIntentRes.code != 10 || repIntentRes.err != "" {
		t.Fatalf("bx intent replacement: %+v", repIntentRes)
	}
	repIntentID := extractCLIField(t, repIntentRes.out, "intent_id: ")
	repReqID := extractCLIField(t, repIntentRes.out, "request_id: ")
	repApproveURL := extractCLIField(t, repIntentRes.out, "approval_url: ")
	repGetReq, _ := http.NewRequest(http.MethodGet, repApproveURL, nil)
	repGetResp, err := ui.Do(repGetReq)
	if err != nil {
		t.Fatal(err)
	}
	repPageBytes, _ := io.ReadAll(repGetResp.Body)
	repGetResp.Body.Close()
	repPageHTML := string(repPageBytes)
	for _, want := range []string{"Replace Intent", "Current Intent", "Review service endpoints for release check", "Also inspect deployment status"} {
		if !strings.Contains(repPageHTML, want) {
			t.Fatalf("replacement approval page missing %q", want)
		}
	}
	repForm := loadForm(t, ui, repApproveURL, "/approve/"+repReqID+"/continue")
	submitForm(t, ui, f.uiOrigin, repForm, http.StatusOK)
	listRep := runGW(nil, "intent", "list")
	if listRep.code != 0 || !strings.Contains(listRep.out, repIntentID) || strings.Contains(listRep.out, intentID) || !strings.Contains(listRep.out, "cached=0") {
		t.Fatalf("bx intent list after replacement = %+v (want only %s with cached=0)", listRep, repIntentID)
	}

	// 7. Revoking active replacement intent via bx intent rm stops further automatic grants.
	if rmIntent := runGW(nil, "intent", "rm", repIntentID); rmIntent.code != 0 || !strings.Contains(rmIntent.out, "status: revoked") {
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
// and `bx git tag -s` with `user.signingKey = bx:baxter` and `approvers: auto`-only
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

	var deciderCalls atomic.Int32
	fakeDeciderBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		deciderCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, decisionsApproveJSON(0.96))
	}))
	defer fakeDeciderBackend.Close()
	deciderEndpoint := startTLSProxy(t, pki, "127.0.0.1:0", fakeDeciderBackend.URL) + "/v1/decisions"

	ca := enrolled.Namespace(t, time.Now())
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	signKey := makeSSHKeyPair(t)

	allowedSigners := filepath.Join(root, "allowed_signers")
	enrolled.WritePrivateFile(t, allowedSigners, []byte("owner@example.com "+signKey.pubAuth+"\n"))

	plain := fmt.Sprintf(`# baxter-bootstrap
instance: intent-sign-e2e
# baxter-bootstrap
listen: {addr: %q, cert: %q, key: %q}
# baxter-bootstrap
status-page: {addr: %q, cert: %q, key: %q, base-url: %q}
agent:
  https-origin: %q
lifetimes: {idle: 1h}
signing:
  key: %q
github:
  token: "ghp_intent_sign_e2e"
  api-base-url: %q
  ssh-key: %q
  ssh-upstream-addr: "127.0.0.1:1"
  identity: {name: Fixture Owner, email: owner@example.com}
# baxter-bootstrap
idp:
  issuer: %q
  client-id: gateway-enrollment
  groups-claim: groups
  groups-scope: groups
  username-claim: preferred_username
  username-claim-unique: true
deciders:
  luna-e2e:
    fast-check:
      endpoint: %q
      model: gpt-6-luna
    api-key: e2e-luna-secret
credential-groups:
  auto-sign:
    - "sign:commit"
    - "sign:tag"
access:
  "gateway:sessions": ["idp:ops"]
  "gateway:revoke": ["idp:ops"]
  auto-sign:
    approvers: auto
    decider: luna-e2e
    auto-min-confidence: 0.85
# baxter-bootstrap
unlock: ["idp:ops"]
clients:
  test-agent:
    token-hash: %q
`, strings.TrimPrefix(f.agentOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn,
		strings.TrimPrefix(f.uiOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn, f.uiOrigin,
		f.agentOrigin,
		signKey.privPEM,
		f.githubOrigin, makeSSHKeyPair(t).privPEM,
		issuer,
		deciderEndpoint,
		config.HashClientToken(enrolled.Token)) + enrolled.YAML(ca)

	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatalf("ParseStrict intent sign config: %v\n%s", err, plain)
	}
	cfgPath := filepath.Join(root, "baxter.yaml")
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

	// Initialize a git repo configured to sign via bx:baxter.
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.name", "Fixture Owner"},
		{"config", "user.email", "owner@example.com"},
		{"config", "gpg.format", "ssh"},
		{"config", "user.signingKey", "bx:baxter"},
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
	if deciderCalls.Load() != 0 {
		t.Fatalf("deciderCalls before intent = %d, want 0", deciderCalls.Load())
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
	if deciderCalls.Load() != 1 {
		t.Fatalf("deciderCalls after first commit = %d, want 1", deciderCalls.Load())
	}
	if verify := runCommand(t, repoDir, env, "git", "verify-commit", "HEAD"); verify.code != 0 {
		t.Fatalf("git verify-commit HEAD: %+v", verify)
	}

	// 4. Second `bx git commit -S` reuses installed auto grant (0 extra decider calls).
	commitRes2 := runGW(repoDir, nil, "git", "commit", "--allow-empty", "-S", "-m", "second signed commit")
	if commitRes2.code != 0 {
		t.Fatalf("second bx git commit -S failed: %+v", commitRes2)
	}
	if deciderCalls.Load() != 1 {
		t.Fatalf("deciderCalls after second commit = %d, want 1 (grant reused)", deciderCalls.Load())
	}

	// 5. Direct `bx git tag -s` (no prior `bx add sign:tag`) also succeeds via implicit auto-decide!
	tagRes := runGW(repoDir, nil, "git", "tag", "-s", "v0.4.0-test", "-m", "signed tag under intent")
	if tagRes.code != 0 {
		t.Fatalf("bx git tag -s under intent failed: %+v", tagRes)
	}
	if deciderCalls.Load() != 2 {
		t.Fatalf("deciderCalls after tag = %d, want 2", deciderCalls.Load())
	}
	if verify := runCommand(t, repoDir, env, "git", "verify-tag", "v0.4.0-test"); verify.code != 0 {
		t.Fatalf("git verify-tag: %+v", verify)
	}
}

func TestIntegrationIntentAutoDecisionStoredSecret(t *testing.T) {
	root := t.TempDir()
	wsA := filepath.Join(root, "ws-a")
	wsB := filepath.Join(root, "ws-b")
	for _, d := range []string{wsA, wsB} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	gwBin := buildRunGW(t, root)
	gatewayBin := buildGatewayBinary(t)

	var (
		deciderMu     sync.Mutex
		deciderBodies [][]byte
	)
	fakeDeciderBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		deciderMu.Lock()
		deciderBodies = append(deciderBodies, append([]byte(nil), body...))
		deciderMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, decisionsApproveJSON(0.96))
	}))
	defer fakeDeciderBackend.Close()
	deciderEndpoint := startTLSProxy(t, pki, "127.0.0.1:0", fakeDeciderBackend.URL) + "/v1/decisions"

	ca := enrolled.Namespace(t, time.Now())
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()
	ghSSHKey := makeSSHKeyPair(t)

	plain := fmt.Sprintf(`# baxter-bootstrap
instance: intent-stored-e2e
# baxter-bootstrap
listen: {addr: %q, cert: %q, key: %q}
# baxter-bootstrap
status-page: {addr: %q, cert: %q, key: %q, base-url: %q}
agent:
  https-origin: %q
lifetimes: {idle: 1h}
github:
  token: "ghp_intent_stored_e2e"
  api-base-url: %q
  ssh-key: %q
  ssh-upstream-addr: "127.0.0.1:1"
  identity: {name: Fixture Owner, email: owner@example.com}
# baxter-bootstrap
idp:
  issuer: %q
  client-id: gateway-enrollment
  groups-claim: groups
  groups-scope: groups
  username-claim: preferred_username
  username-claim-unique: true
deciders:
  luna-e2e:
    fast-check:
      endpoint: %q
      model: gpt-6-luna
    api-key: e2e-luna-secret
credential-groups:
  auto-stored:
    - "token:redeem"
    - "token:delete"
access:
  "gateway:sessions": ["idp:ops"]
  "gateway:revoke": ["idp:ops"]
  auto-stored:
    approvers: ["idp:ops", "auto"]
    decider: luna-e2e
    auto-min-confidence: 0.85
# baxter-bootstrap
unlock: ["idp:ops"]
clients:
  test-agent:
    token-hash: %q
`, strings.TrimPrefix(f.agentOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn,
		strings.TrimPrefix(f.uiOrigin, "https://"), f.pki.leafCertFn, f.pki.leafKeyFn, f.uiOrigin,
		f.agentOrigin,
		f.githubOrigin,
		ghSSHKey.privPEM,
		issuer,
		deciderEndpoint,
		config.HashClientToken(enrolled.Token)) + enrolled.YAML(ca)
	plain += "\ntokenize:\n  encryption-key: " + enrolled.TokenizeKey.Reveal() + "\n"

	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatalf("ParseStrict intent stored config: %v\n%s", err, plain)
	}
	cfgPath := filepath.Join(root, "baxter.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	login := loadForm(t, ui, f.uiOrigin+"/", "/login")
	submitForm(t, ui, f.uiOrigin, login, http.StatusOK)

	baseEnv := runTestEnv(root, f)
	runA := func(stdin string, extra []string, args ...string) commandResult {
		t.Helper()
		env := append(slices.Clone(baseEnv), "BX_DIR="+filepath.Join(wsA, ".bx"))
		env = append(env, extra...)
		return runCommandInput(t, wsA, env, stdin, gwBin, args...)
	}
	runB := func(stdin string, extra []string, args ...string) commandResult {
		t.Helper()
		env := append(slices.Clone(baseEnv), "BX_DIR="+filepath.Join(wsB, ".bx"))
		env = append(env, extra...)
		return runCommandInput(t, wsB, env, stdin, gwBin, args...)
	}

	if got := runA("", []string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init"); got.code != 0 || got.err != "" {
		t.Fatalf("agent A bx init: %+v", got)
	}
	if got := runB("", []string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init"); got.code != 0 || got.err != "" {
		t.Fatalf("agent B bx init: %+v", got)
	}

	// Agent A stores two secrets; invalid hidden-character description is rejected at store time.
	if bad := runA("bad-val\n", nil, "tokenize", "--description", "staging\u2800hidden"); bad.code == 0 {
		t.Fatalf("expected tokenize to reject U+2800 description, got %+v", bad)
	}

	const (
		secret1 = "e2e-stored-canary-42"
		desc1   = "Staging API token for release check"
		secret2 = "e2e-stored-canary-99"
		desc2   = "Temporary cleanup token"
	)
	tok1 := runA(secret1+"\n", nil, "tokenize", "--description", desc1)
	if tok1.code != 0 {
		t.Fatalf("agent A tokenize 1: %+v", tok1)
	}
	ref1 := strings.TrimSpace(tok1.out)
	id1 := strings.TrimPrefix(ref1, "bxref:stored/")

	tok2 := runA(secret2+"\n", nil, "tokenize", "--description", desc2)
	if tok2.code != 0 {
		t.Fatalf("agent A tokenize 2: %+v", tok2)
	}
	ref2 := strings.TrimSpace(tok2.out)
	id2 := strings.TrimPrefix(ref2, "bxref:stored/")

	// Before any intent, agent B cannot redeem ref1 via bx run (0 decider calls).
	pre := runB("", []string{"TOKEN=" + ref1}, "run", "sh", "-c", `printf %s "$TOKEN"`)
	if pre.code != 4 {
		t.Fatalf("pre-intent bx run code = %d, want 4; %+v", pre.code, pre)
	}
	deciderMu.Lock()
	if len(deciderBodies) != 0 {
		t.Fatalf("expected 0 decider calls before intent, got %d", len(deciderBodies))
	}
	deciderMu.Unlock()

	// Agent B submits and gets an intent approved.
	intentRes := runB("", nil, "intent", "--lifetime", "2h", "Verify staging API token and clean up temporary secret")
	if intentRes.code != 10 {
		t.Fatalf("agent B bx intent: %+v", intentRes)
	}
	reqID := extractCLIField(t, intentRes.out, "request_id: ")
	approveURL := extractCLIField(t, intentRes.out, "approval_url: ")

	waitCh := make(chan commandResult, 1)
	go func() {
		waitCh <- runB("", nil, "wait")
	}()
	approveForm := loadForm(t, ui, approveURL, "/approve/"+reqID+"/continue")
	submitForm(t, ui, f.uiOrigin, approveForm, http.StatusOK)
	if waitRes := <-waitCh; waitRes.code != 0 {
		t.Fatalf("bx wait after intent approval: %+v", waitRes)
	}

	// 0. Mixed intent + concrete pair in a single `bx add --intent ... <pair>` request:
	//    intent appears at the top of the approval page above Requested Permissions,
	//    and approving grants both the intent and the concrete pair together.
	mixedRes := runB("", nil, "add", "--intent", "Check stored secret and run smoke check", "--lifetime", "1h", "token:redeem="+ref1)
	if mixedRes.code != 10 {
		t.Fatalf("agent B mixed bx add --intent: %+v", mixedRes)
	}
	mixedIntentID := extractCLIField(t, mixedRes.out, "intent_id: ")
	mixedReqID := extractCLIField(t, mixedRes.out, "request_id: ")
	mixedApproveURL := extractCLIField(t, mixedRes.out, "approval_url: ")
	// Verify auto-decidable pair in the mixed request was NOT auto-decided (0 decider calls).
	deciderMu.Lock()
	if len(deciderBodies) != 0 {
		t.Fatalf("expected 0 decider calls for mixed request with pending intent, got %d", len(deciderBodies))
	}
	deciderMu.Unlock()
	mixedGetReq, _ := http.NewRequest(http.MethodGet, mixedApproveURL, nil)
	mixedGetResp, err := ui.Do(mixedGetReq)
	if err != nil {
		t.Fatal(err)
	}
	mixedPageBytes, _ := io.ReadAll(mixedGetResp.Body)
	mixedGetResp.Body.Close()
	mixedPageHTML := string(mixedPageBytes)
	if !strings.Contains(mixedPageHTML, "Check stored secret and run smoke check") || strings.Contains(mixedPageHTML, mixedIntentID) {
		t.Fatalf("mixed approval page missing expected content:\n%s", mixedPageHTML)
	}
	if iIdx, pIdx := strings.Index(mixedPageHTML, `id="intent-heading"`), strings.Index(mixedPageHTML, `id="requested-permissions"`); iIdx < 0 || pIdx < 0 || iIdx >= pIdx {
		t.Fatalf("expected Intent before Requested Permissions on mixed approval page (iIdx=%d pIdx=%d)", iIdx, pIdx)
	}
	// Cancel the mixed pending request via bx clear so the remaining implicit-redemption checks below start clean.
	clearRes := runB("", nil, "clear")
	if clearRes.code != 0 || !strings.Contains(clearRes.out, "canceled: "+mixedReqID) {
		t.Fatalf("bx clear mixed pending request: %+v", clearRes)
	}

	// 1. Implicit redemption on bx run auto-decides token:redeem and delivers secret1.
	got1 := runB("", []string{"TOKEN=" + ref1}, "run", "sh", "-c", `printf %s "$TOKEN"`)
	if got1.code != 0 || got1.out != secret1 {
		t.Fatalf("implicit bx run stored secret = %+v, want stdout=%q", got1, secret1)
	}

	// 2. Explicit bx add waits for a human. Independent tool use can still auto-decide.
	add2 := runB("", nil, "add", "token:redeem="+ref2)
	if add2.code != 10 {
		t.Fatalf("explicit bx add token:redeem: %+v", add2)
	}
	got2 := runB("", []string{"TOKEN=" + ref2}, "run", "sh", "-c", `printf %s "$TOKEN"`)
	if got2.code != 0 || got2.out != secret2 {
		t.Fatalf("explicit-then-run stored secret = %+v, want stdout=%q", got2, secret2)
	}

	// 3. Implicit bx tokenize --delete on ref2 auto-decides token:delete.
	del2 := runB("", nil, "tokenize", "--delete", ref2)
	if del2.code != 0 {
		t.Fatalf("implicit bx tokenize --delete: %+v", del2)
	}

	// Verify all 3 decider requests had the description and omitted target and stored ref.
	deciderMu.Lock()
	bodies := append([][]byte(nil), deciderBodies...)
	deciderMu.Unlock()
	if len(bodies) != 3 {
		t.Fatalf("decider call count = %d, want 3", len(bodies))
	}
	wantPerms := []string{"token:redeem", "token:redeem", "token:delete"}
	wantDescs := []string{desc1, desc2, desc2}
	for i, b := range bodies {
		req, err := parseDecisionRequest(b)
		if err != nil {
			t.Fatalf("decider request %d: %v", i, err)
		}
		if req.Intent != "Verify staging API token and clean up temporary secret" {
			t.Errorf("call %d approved task = %q", i, req.Intent)
		}
		if req.Details["permission"] != wantPerms[i] {
			t.Errorf("call %d permission = %v, want %q", i, req.Details["permission"], wantPerms[i])
		}
		// The description is marked as written by the agent that stored the secret.
		if req.Details["agent_description"] != wantDescs[i] {
			t.Errorf("call %d agent_description = %v, want %q", i, req.Details["agent_description"], wantDescs[i])
		}
		// Exactly the permission, the description and the agent: no target,
		// ref, storing agent or credential.
		if _, hasAgent := req.Details["agent_id"]; len(req.Details) != 3 || !hasAgent {
			t.Errorf("call %d details = %+v, want only permission, agent_description and agent_id", i, req.Details)
		}
		if strings.Contains(string(b), id1) || strings.Contains(string(b), id2) {
			t.Errorf("call %d leaked stored secret id into decider payload: %s", i, string(b))
		}
	}
}
