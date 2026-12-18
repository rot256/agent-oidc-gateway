package credservice

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/decider"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/examplegateway"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func openAIApproveJSON(model string) string {
	return openAIDecisionJSON(model, "approve")
}

func openAIDecisionJSON(model, choice string) string {
	other := "deny"
	if choice == "deny" {
		other = "approve"
	}
	return fmt.Sprintf(`{"model":%q,"answers":[{"name":"decision","type":"choice","choice":%q,"confidence":0.98,"probabilities":[{"value":%q,"probability":0.99},{"value":%q,"probability":0.01}]},{"type":"predicate","name":"injection","probability":0.01}]}`, model, choice, choice, other)

}

// openAIApproveAtJSON is a Decisions API approval with the given confidence:
// the probability of "approve" minus the probability of "deny".
func openAIApproveAtJSON(model string, confidence float64) string {
	return openAIAnswerJSON(model, decider.ChoiceApprove, decider.ChoiceDeny, confidence)
}

// openAIDenyAtJSON is a Decisions API denial with the given confidence: the
// probability of "deny" minus the probability of "approve".
func openAIDenyAtJSON(model string, confidence float64) string {
	return openAIAnswerJSON(model, decider.ChoiceDeny, decider.ChoiceApprove, confidence)
}

func openAIAnswerJSON(model string, choice, other decider.Choice, confidence float64) string {
	return fmt.Sprintf(`{"model":%q,"answers":[{"name":"decision","type":"choice","choice":%q,"confidence":%s,"probabilities":[{"value":%q,"probability":%s},{"value":%q,"probability":%s}]},{"type":"predicate","name":"injection","probability":0.01}]}`,
		model, choice, jsonFloat(confidence), choice, jsonFloat((1+confidence)/2), other, jsonFloat((1-confidence)/2))
}

func TestIntentStoredSecretAutoRedeemAndDelete(t *testing.T) {
	var (
		bodyMu sync.Mutex
		bodies [][]byte
	)
	srv, st := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		bodyMu.Lock()
		bodies = append(bodies, append([]byte(nil), body...))
		bodyMu.Unlock()
		return http.StatusOK, openAIApproveJSON("gpt-6-luna-2026-12-14")
	})

	raw := string(examplegateway.Filled(t, filepath.Join("..", "..")))
	cfg, err := config.ParseStrict([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Agent.HTTPSOrigin = enrolled.Origin
	cfg.Cloudflare = nil
	cfg.Deciders = map[string]config.DeciderConfig{
		"dec-main": {FastCheck: &config.DeciderFastCheck{Endpoint: srv.URL + "/v1/decisions", Model: "gpt-6-luna"}, APIKey: secret.New("k")},
	}
	cfg.Tokenize.EncryptionKey = enrolled.TokenizeKey
	e := cfg.Access["stored-secrets"]
	e.Auto = true
	e.Decider = "dec-main"

	buf := &lockedAuditBuffer{}
	log := auditlog.New(buf, 200)
	m, err := newTestManager(t, enrolled.Config(t, cfg, time.Now()), log, WithDeciderHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })

	pA, idA := enrollTestPeer(t, m)
	pB, idB := enrollTestPeer(t, m)
	const desc1 = "Staging API token for release smoke check"
	const desc2 = "Temporary webhook secret for cleanup"
	ref1, _ := storeSecret(t, m, pA, storedCanary, desc1)
	ref2, _ := storeSecret(t, m, pA, "second-secret-value", desc2)

	created, err := m.CreateIntent(t.Context(), idB, CreateIntentInput{Text: "Run staging smoke checks and clean up temporary secrets"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, created.RequestID, "alice")

	// 1. Implicit raw/redeem on stored secret 1 auto-decides and delivers value.
	got := redeemStored(t, m, pB, ref1)
	if got != storedCanary {
		t.Fatalf("redeemStored = %q, want %q", got, storedCanary)
	}
	if st.callCount() != 1 {
		t.Fatalf("decider calls after first implicit redeem = %d, want 1", st.callCount())
	}

	// Second implicit redeem reuses the installed grant (0 new decider calls).
	if got2 := redeemStored(t, m, pB, ref1); got2 != storedCanary {
		t.Fatalf("second redeemStored = %q, want %q", got2, storedCanary)
	}
	if st.callCount() != 1 {
		t.Fatalf("decider calls after second implicit redeem = %d, want 1", st.callCount())
	}

	// 2. Explicit bx add on stored secret 2 awaits the human. Tool use still requires a decision.
	sub := rawRequest(t, m, pB, fmt.Sprintf(`{"permission":"token:redeem","target":"bxref:stored/%s"}`, ref2), http.StatusOK)
	if sub.Status != RequestPending || st.callCount() != 1 {
		t.Fatalf("explicit token:redeem sub=%+v calls=%d", sub, st.callCount())
	}

	if redeemStored(t, m, pB, ref2) != "second-secret-value" {
		t.Fatal("wrong stored value")
	}
	// 3. Implicit DELETE /gw/v1/tokenize/{id} auto-decides token:delete.
	delRec := deleteStored(m, t.Context(), pB, ref2)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("implicit delete status = %d, want 204; body=%s", delRec.Code, delRec.Body.String())
	}
	if st.callCount() != 3 {
		t.Fatalf("decider calls after implicit delete = %d, want 3", st.callCount())
	}
	redeemStoredProblem(t, m, pB, ref2, http.StatusNotFound)

	// Verify all three decider requests name no target, ref, storing agent or
	// credential, and carry the description as plain text, marked as written
	// by an agent and not by the operator (rules 148, 148a, 148b).
	bodyMu.Lock()
	gotBodies := append([][]byte(nil), bodies...)
	bodyMu.Unlock()
	if len(gotBodies) != 3 {
		t.Fatalf("captured %d bodies, want 3", len(gotBodies))
	}
	wantPerms := []string{secretpolicy.PermTokenRedeem, secretpolicy.PermTokenRedeem, secretpolicy.PermTokenDelete}
	wantDescs := []string{desc1, desc2, desc2}
	for i, b := range gotBodies {
		req := mustParseDeciderRequest(t, b)
		if !strings.Contains(req.Instructions, "unverified data written by another agent") {
			t.Errorf("call %d: decision question does not warn about descriptions written by agents: %q", i, req.Instructions)
		}
		if req.Intent != "Run staging smoke checks and clean up temporary secrets" {
			t.Errorf("call %d approved task = %q", i, req.Intent)
		}
		// Exactly these fields: no target, ref, storing agent, credential,
		// lifetime, refresh, redemption budget or source address.
		assertDetailKeys(t, req, "permission", "agent_description", "agent_id")
		if req.Details["permission"] != wantPerms[i] || req.Operation != wantPerms[i] {
			t.Errorf("call %d permission = %v, step = %q, want %q", i, req.Details["permission"], req.Operation, wantPerms[i])
		}
		if req.Details["agent_description"] != wantDescs[i] {
			t.Errorf("call %d agent_description = %v, want %q", i, req.Details["agent_description"], wantDescs[i])
		}
		if req.Details["agent_id"] != idB.principal().Name() {
			t.Errorf("call %d agent_id = %v, want %q", i, req.Details["agent_id"], idB.principal().Name())
		}
		if req.Check != "" {
			t.Errorf("call %d has a Baxter check line although the request names nothing to check: %q", i, req.Check)
		}
		rawStr := string(b)
		if strings.Contains(rawStr, ref1) || strings.Contains(rawStr, ref2) {
			t.Errorf("call %d leaked stored secret ref into decider body: %s", i, rawStr)
		}
		if strings.Contains(rawStr, idA.principal().Name()) || strings.Contains(rawStr, idA.ID()) {
			t.Errorf("call %d leaked storing agent identity into decider body: %s", i, rawStr)
		}
		if strings.Contains(rawStr, idB.principal().Client()) {
			t.Errorf("call %d leaked client name %q into decider body: %s", i, idB.principal().Client(), rawStr)
		}
		if strings.Contains(rawStr, created.IntentID) || strings.Contains(rawStr, "dec-main") || strings.Contains(rawStr, "stored-secrets") {
			t.Errorf("call %d leaked the intent ID, decider name or group name into decider body: %s", i, rawStr)
		}
	}

	// Audit checks: stored_secret_auto_shared & auto_decision contain internal ref,
	// while neither description nor secret value appears in audit logs.
	m.core.audit.wait()
	out := buf.String()
	if !strings.Contains(out, `"msg":"stored_secret_auto_shared"`) || !strings.Contains(out, `"ref":"`+ref1+`"`) {
		t.Fatalf("missing stored_secret_auto_shared audit for implicit redeem:\n%s", out)
	}
	if strings.Contains(out, desc1) || strings.Contains(out, desc2) || strings.Contains(out, storedCanary) {
		t.Fatalf("audit log leaked stored secret description or value:\n%s", out)
	}
}

func TestIntentOperatorCredentialDescriptionsInDeciderInput(t *testing.T) {
	var (
		bodyMu sync.Mutex
		bodies [][]byte
	)
	srv, _ := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		bodyMu.Lock()
		bodies = append(bodies, append([]byte(nil), body...))
		bodyMu.Unlock()
		return http.StatusOK, openAIApproveJSON("gpt-6-luna-2026-12-14")
	})

	cfFake := cffake.New(t, false)
	cfg := &config.Config{
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(5 * time.Minute))}},
		Agent:     config.AgentConfig{HTTPSOrigin: enrolled.Origin},
		Deciders: map[string]config.DeciderConfig{
			"dec": {FastCheck: &config.DeciderFastCheck{Endpoint: srv.URL + "/v1/decisions", Model: "gpt-6-luna"}, APIKey: secret.New("k")},
		},
		Secrets: map[string]secretpolicy.SecretConfig{
			"api-tok": {
				Value:        secret.New("secret-val"),
				Description:  "Operator API key for staging",
				Destinations: []string{"https://api.example.com"},
				Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {{secret}}"},
				Raw:          true,
			},
		},
		Boxes: map[string]sshpolicy.BoxConfig{
			"staging": {
				Host:        "staging.example.com:22",
				HostKey:     "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderHostKeyForTests000000000000000",
				Description: "Staging deployment bastion",
				Accounts: map[string]sshpolicy.BoxAccountConfig{
					"deploy": {Key: secret.New("test-key")},
				},
			},
		},
		AWS: aws.Config{
			Region:          "us-east-1",
			AccessKeyID:     "AKIAEXAMPLE123456789",
			SecretAccessKey: secret.New("aws-secret-key"),
			Templates: map[string]aws.Template{
				"ci-read": {
					RoleARN:       "arn:aws:iam::123456789012:role/ci-read",
					SessionPolicy: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`,
					Description:   "Read-only CI AWS role",
				},
			},
		},
		Hetzner: hetznerpolicy.HetznerConfig{
			Projects: map[string]hetznerpolicy.HetznerProjectConfig{
				"staging": {Token: secret.New("hcloud-tok"), Description: "Staging Hetzner project"},
			},
		},
		Cloudflare: &cloudflare.Config{
			AccountID: cffake.AccountID,
			APIToken:  secret.New(cffake.AdminToken),
			EgressIPs: []string{"127.0.0.1"},
			Scopes: map[string]cloudflare.Scope{
				"dns": {
					PermissionGroups: []string{cffake.DNSWriteID},
					Description:      "DNS record management scope",
				},
			},
		},
		Capabilities: map[string]config.CapabilityConfig{
			"repo-read": {
				Description: "Read repository contents for code review",
				Pairs:       []string{"github:contents:read={repo}"},
			},
			"deploy-staging": {
				Description: "Deploy release artifacts to staging",
				Pairs:       []string{"ssh:staging:deploy"},
			},
		},
		CredentialGroups: map[string][]string{
			"ops": {
				"token:raw api-tok",
				"token:use api-tok@https://api.example.com",
				"ssh:staging:deploy",
				"aws:assume ci-read",
				"hcloud:read staging",
				"cloudflare:dns *",
				"github:contents:read acme/*",
				"github:issues:read acme/*",
			},
		},
		Access: map[string]*config.AccessEntry{
			"ops": {Principals: []string{"user:alice"}, Auto: true, Decider: "dec"},
		},
	}
	cfg.Clients = map[string]config.ClientConfig{}
	m, err := newTestManager(t, enrolled.Config(t, cfg, time.Now()), nil,
		WithGitHubRepoResolver(githubrepo.Resolve),
		WithDeciderHTTPClient(srv.Client()),
		WithCloudflareOptions(cloudflare.WithBaseURL(cfFake.BaseURL()), cloudflare.WithUpstreamCA(cfFake.CAPEM)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })

	_, id := enrollTestPeer(t, m)
	created, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Run staging deployment and checks", Lifetime: "1h"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, created.RequestID, "alice")

	requests := []struct {
		name       string
		wantPerm   string
		wantTarget string
		// wantNamed are the fields that name the target by what it is.
		wantNamed map[string]string
		wantDesc  string // empty means description key must be omitted
	}{
		{
			name:       "configured secret raw",
			wantPerm:   "token:raw",
			wantTarget: "api-tok",
			wantNamed:  map[string]string{"stored_secret": "api-tok"},
			wantDesc:   "Operator API key for staging",
		},
		{
			name:       "configured secret use",
			wantPerm:   "token:use",
			wantTarget: "api-tok@https://api.example.com",
			wantNamed:  map[string]string{"stored_secret": "api-tok", "destination": "https://api.example.com"},
			wantDesc:   "Operator API key for staging",
		},
		{
			name:       "ssh box",
			wantPerm:   "ssh:staging:deploy",
			wantTarget: "staging",
			wantNamed:  map[string]string{"host": "staging", "login_account": "deploy"},
			wantDesc:   "Staging deployment bastion",
		},
		{
			name:       "aws template",
			wantPerm:   "aws:assume",
			wantTarget: "ci-read",
			wantNamed:  map[string]string{"role": "ci-read"},
			wantDesc:   "Read-only CI AWS role",
		},
		{
			name:       "hetzner project",
			wantPerm:   "hcloud:read",
			wantTarget: "staging",
			wantNamed:  map[string]string{"project": "staging"},
			wantDesc:   "Staging Hetzner project",
		},
		{
			name:       "cloudflare scope",
			wantPerm:   "cloudflare:dns",
			wantTarget: "example.com",
			wantNamed:  map[string]string{"zone": "example.com"},
			wantDesc:   "DNS record management scope",
		},
		{
			name:       "empty description omitted",
			wantPerm:   "github:issues:read",
			wantTarget: "acme/app",
			wantNamed:  map[string]string{"repository": "acme/app"},
			wantDesc:   "",
		},
	}

	for _, tc := range requests {
		pair, err := grants.ParsePair(tc.wantPerm, tc.wantTarget, m.core.catalog)
		if err != nil {
			t.Fatal(err)
		}
		ip := ""
		if tc.wantPerm == "aws:assume" {
			ip = awsTestIPv4
		}
		m.core.mu.Lock()
		g, err := m.core.tryAutoDecideImplicitLocked(t.Context(), m.core.active[id.ID()], pair, repoBinding{}, ip, "", m.core.now())
		m.core.unlock()
		if g == nil || err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
	bodyMu.Lock()
	gotBodies := append([][]byte(nil), bodies...)
	bodyMu.Unlock()
	if len(gotBodies) != len(requests) {
		t.Fatalf("captured %d bodies, want %d", len(gotBodies), len(requests))
	}
	for i, tc := range requests {
		req := mustParseDeciderRequest(t, gotBodies[i])
		// The request names its target by what it is, never as a generic
		// "target", and carries nothing else besides the permission, the
		// operator's description and the agent.
		wantKeys := []string{"permission", "agent_id"}
		for key, want := range tc.wantNamed {
			wantKeys = append(wantKeys, key)
			if req.Details[key] != want {
				t.Errorf("%s: %s = %v, want %q", tc.name, key, req.Details[key], want)
			}
		}
		if tc.wantDesc != "" {
			wantKeys = append(wantKeys, "description")
		}
		assertDetailKeys(t, req, wantKeys...)
		if req.Details["permission"] != tc.wantPerm {
			t.Errorf("%s: permission = %v, want %q", tc.name, req.Details["permission"], tc.wantPerm)
		}
		if tc.wantDesc != "" && req.Details["description"] != tc.wantDesc {
			t.Errorf("%s: description = %q, want %q", tc.name, req.Details["description"], tc.wantDesc)
		}
		if req.Details["agent_id"] != id.principal().Name() {
			t.Errorf("%s: agent_id = %v, want %q", tc.name, req.Details["agent_id"], id.principal().Name())
		}
		if req.Operation == "" || req.Authority == "" {
			t.Errorf("%s: step %q or effect %q is empty", tc.name, req.Operation, req.Authority)
		}
		if raw := string(gotBodies[i]); strings.Contains(raw, id.principal().Client()) || strings.Contains(raw, created.IntentID) || strings.Contains(raw, "secret-val") {
			t.Errorf("%s: decider body leaked the client name, the intent ID or a secret value: %s", tc.name, raw)
		}
	}
}

func TestIntentDecisionCacheKeyIncludesDescription(t *testing.T) {
	var (
		bodyMu sync.Mutex
		descs  []string
	)
	srv, st := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		req, err := parseDeciderRequest(body)
		if err != nil {
			t.Errorf("%v\n%s", err, body)
		}
		bodyMu.Lock()
		if d, ok := req.Details["description"].(string); ok {
			descs = append(descs, d)
		} else {
			descs = append(descs, "")
		}
		bodyMu.Unlock()
		return http.StatusOK, openAIApproveAtJSON("gpt-6-luna", 0.95)
	})

	baseTime := time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	curTime := baseTime
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	makeCfg := func(desc string) *config.Config {
		cfg := &config.Config{
			Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(5 * time.Minute))}},
			Agent:     config.AgentConfig{HTTPSOrigin: enrolled.Origin},
			Deciders: map[string]config.DeciderConfig{
				"dec": {FastCheck: &config.DeciderFastCheck{Endpoint: srv.URL + "/v1/decisions", Model: "gpt-6-luna"}, APIKey: secret.New("k")},
			},
			Secrets: map[string]secretpolicy.SecretConfig{
				"api-tok": {
					Value:        secret.New("secret-val"),
					Description:  desc,
					Destinations: []string{"https://api.example.com"},
					Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {{secret}}"},
					Raw:          true,
				},
			},
			CredentialGroups: map[string][]string{
				"ops": {"token:raw api-tok"},
			},
			Access: map[string]*config.AccessEntry{
				"ops": {Principals: []string{"user:alice"}, Auto: true, Decider: "dec"},
			},
			Clients: map[string]config.ClientConfig{},
		}
		return enrolled.Config(t, cfg, baseTime)
	}

	baseCfg := makeCfg("Staging API token v1")
	m, err := newTestManager(t, baseCfg, nil, WithDeciderHTTPClient(srv.Client()), WithClock(nowFn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })

	p, id := enrollTestPeer(t, m)
	created, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Run staging check", Lifetime: "1h"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, created.RequestID, "alice")

	redeem := func() {
		r := control(m, t.Context(), p, http.MethodPost, routeRawRedeem, `{"items":[{"secret":"api-tok","max_value_bytes":1024}],"available_value_bytes":1024}`)
		if r.Code != 200 {
			t.Fatalf("redeem %d: %s", r.Code, r.Body.String())
		}
		if _, err := m.core.release(t.Context(), admitTestPeer(t, m, p), releaseInput{All: true}); err != nil {
			t.Fatal(err)
		}
	}
	redeem()
	advance(6 * time.Minute)
	redeem()
	if st.callCount() != 1 {
		t.Fatalf("expected cache hit, got %d calls", st.callCount())
	}
	// Reload config with changed credential description (same access rule fingerprint and enrollment identity).
	nextCfg := *baseCfg
	nextCfg.Secrets = map[string]secretpolicy.SecretConfig{
		"api-tok": {
			Value:        secret.New("secret-val"),
			Description:  "Production billing admin key v2",
			Destinations: []string{"https://api.example.com"},
			Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {{secret}}"},
			Raw:          true,
		},
	}
	if err := m.applyConfig(m.core, &nextCfg, nil); err != nil {
		t.Fatalf("applyConfig: %v", err)
	}
	advance(6 * time.Minute)
	redeem()
	if st.callCount() != 2 {
		t.Fatalf("expected cache miss, got %d calls", st.callCount())
	}
	bodyMu.Lock()
	gotDescs := append([]string(nil), descs...)
	bodyMu.Unlock()
	if len(gotDescs) != 2 || gotDescs[0] != "Staging API token v1" || gotDescs[1] != "Production billing admin key v2" {
		t.Fatalf("decider saw descriptions %q, want v1 then v2", gotDescs)
	}
}

func TestTokenizeDescriptionValidationRejectsHiddenAndPadding(t *testing.T) {
	m, err := newTestManager(t, enrolled.Config(t, storedConfig(), time.Now()), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	p, _ := enrollTestPeer(t, m)

	cases := []struct {
		name string
		desc string
	}{
		{"braille_blank", "staging\u2800secret"},
		{"unicode_tag", "staging" + string(rune(0xE0041)) + "secret"},
		{"variation_selector", "staging\ufe0fsecret"},
		{"bidi_override", "staging\u202esecret"},
		{"leading_space", " leading space"},
		{"trailing_space", "trailing space "},
		{"padding_run", "a" + strings.Repeat(" ", 65) + "b"},
		{"over_length", strings.Repeat("a", secretpolicy.MaxStoredDescriptionBytes+1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, _ := json.Marshal(map[string]string{"value": "canary-val", "description": tc.desc})
			rec := control(m, t.Context(), p, http.MethodPost, routeTokenize, string(body))
			prob := controlProblem(t, rec, http.StatusBadRequest)
			if prob.Code != errcode.InvalidRequest {
				t.Fatalf("code = %q, want %q (msg=%q)", prob.Code, errcode.InvalidRequest, prob.Message)
			}
			if !strings.HasPrefix(prob.Message, "Invalid description: ") {
				t.Fatalf("message = %q, want Invalid description prefix", prob.Message)
			}
			if strings.Contains(rec.Body.String(), tc.desc) {
				t.Fatalf("error response echoed rejected description: %s", rec.Body.String())
			}
		})
	}
}

func TestIntentImplicitStoredRedeemConcurrentDelete(t *testing.T) {
	inDecider := make(chan struct{})
	releaseDecider := make(chan struct{})
	srv, _ := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		close(inDecider)
		<-releaseDecider
		return http.StatusOK, openAIApproveAtJSON("gpt-6-luna", 0.95)
	})

	raw := string(examplegateway.Filled(t, filepath.Join("..", "..")))
	cfg, err := config.ParseStrict([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Agent.HTTPSOrigin = enrolled.Origin
	cfg.Cloudflare = nil
	cfg.Deciders = map[string]config.DeciderConfig{
		"luna-main": {FastCheck: &config.DeciderFastCheck{Endpoint: srv.URL + "/v1/decisions", Model: "gpt-6-luna"}, APIKey: secret.New("k")},
	}
	cfg.Tokenize.EncryptionKey = enrolled.TokenizeKey
	e := cfg.Access["stored-secrets"]
	e.Auto = true
	e.Decider = "luna-main"

	m, err := newTestManager(t, enrolled.Config(t, cfg, time.Now()), nil, WithDeciderHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })

	pA, _ := enrollTestPeer(t, m)
	pB, idB := enrollTestPeer(t, m)
	ref, _ := storeSecret(t, m, pA, storedCanary, "Transient secret")

	created, err := m.CreateIntent(t.Context(), idB, CreateIntentInput{Text: "Redeem transient secret"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, created.RequestID, "alice")

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- control(m, t.Context(), pB, http.MethodPost, routeRawRedeem,
			fmt.Sprintf(`{"items":[%s],"available_value_bytes":65536}`, storedItem(ref)))
	}()

	<-inDecider
	// Delete the stored secret while agent B's implicit decider call is in flight.
	if rec := deleteStored(m, t.Context(), pA, ref); rec.Code != http.StatusNoContent {
		t.Fatalf("deleteStored status = %d", rec.Code)
	}
	close(releaseDecider)

	rec := <-done
	prob := controlProblem(t, rec, http.StatusNotFound)
	if prob.Code != errcode.StoredMissing {
		t.Fatalf("code = %q, want %q", prob.Code, errcode.StoredMissing)
	}
	if grants := storedGrantTerms(t, m, pB); len(grants) != 0 {
		t.Fatalf("expected zero grants installed for deleted secret, got %+v", grants)
	}
}

func TestIntentMinimalPayloadAndQualifierCacheKeys(t *testing.T) {
	var (
		bodyMu sync.Mutex
		bodies [][]byte
	)
	srv, st := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		bodyMu.Lock()
		bodies = append(bodies, append([]byte(nil), body...))
		bodyMu.Unlock()
		return http.StatusOK, openAIApproveJSON("gpt-6-luna-2026-12-14")
	})

	cfg := &config.Config{
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(5 * time.Minute))}},
		Agent:     config.AgentConfig{HTTPSOrigin: enrolled.Origin},
		Deciders: map[string]config.DeciderConfig{
			"dec": {FastCheck: &config.DeciderFastCheck{Endpoint: srv.URL + "/v1/decisions", Model: "gpt-6-luna"}, APIKey: secret.New("k")},
		},
		AWS: aws.Config{
			Region:          "us-east-1",
			AccessKeyID:     "AKIAEXAMPLE123456789",
			SecretAccessKey: secret.New("aws-secret-key"),
			Templates: map[string]aws.Template{
				"ci-read": {
					RoleARN:       "arn:aws:iam::123456789012:role/ci-read",
					SessionPolicy: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`,
					Description:   "Read-only CI AWS role",
				},
			},
		},
		CredentialGroups: map[string][]string{
			"aws-ci":      {"aws:assume ci-read"},
			"agent-write": {"github:contents:write acme/*@agent/{agent}/*"},
		},
		Access: map[string]*config.AccessEntry{
			"aws-ci":      {Principals: []string{"user:alice"}, Auto: true, Decider: "dec"},
			"agent-write": {Principals: []string{"user:alice"}, Auto: true, Decider: "dec"},
		},
		Clients: map[string]config.ClientConfig{},
	}
	m, err := newTestManager(t, enrolled.Config(t, cfg, time.Now()), nil, WithGitHubRepoResolver(githubrepo.Resolve), WithDeciderHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })

	_, id := enrollTestPeer(t, m)
	created, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Read CI artifacts from S3", Lifetime: "1h"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, created.RequestID, "alice")

	pair, err := grants.ParsePair("aws:assume", "ci-read", m.core.catalog)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{awsTestIPv4, awsTestIPv6} {
		m.core.mu.Lock()
		g, _, err := m.core.awsGrantLocked(t.Context(), id, pair, ip, netip.Addr{})
		m.core.unlock()
		if err != nil || g == nil || g.awsSourceIP() != ip || st.callCount() != 1 {
			t.Fatalf("implicit role: %v calls=%d", err, st.callCount())
		}
	}

	// Request own-branch GitHub write target: must arrive unchanged with real agent ID (rule 152a).
	branch := "agent/" + id.principal().Name() + "/fix"
	wantBranchTarget := "acme/widgets@" + branch
	resBranch, err := authorizeTool(t, m, id, "github:contents:write", wantBranchTarget)
	if err != nil || resBranch == nil || st.callCount() != 2 {
		t.Fatalf("branch write request (%q): res=%+v err=%#v calls=%d", wantBranchTarget, resBranch, err, st.callCount())
	}

	bodyMu.Lock()
	gotBodies := append([][]byte(nil), bodies...)
	bodyMu.Unlock()
	if len(gotBodies) != 2 {
		t.Fatalf("captured %d bodies, want 2", len(gotBodies))
	}
	req := mustParseDeciderRequest(t, gotBodies[0])
	if req.Intent != "Read CI artifacts from S3" || req.Operation != "aws:assume" || req.Authority == "" {
		t.Fatalf("decider request task/step/effect = %q/%q/%q", req.Intent, req.Operation, req.Authority)
	}
	assertDetailKeys(t, req, "permission", "role", "description", "agent_id")
	if req.Details["permission"] != "aws:assume" || req.Details["role"] != "ci-read" || req.Details["description"] != "Read-only CI AWS role" {
		t.Fatalf("decider request details = %+v", req.Details)
	}
	if req.Details["agent_id"] != id.principal().Name() {
		t.Fatalf("decider request agent_id = %v, want %q", req.Details["agent_id"], id.principal().Name())
	}
	for _, internal := range []string{awsTestIPv4, awsTestIPv6, "rule_ceiling", id.principal().Client(), created.IntentID, "arn:aws:iam", "aws-ci"} {
		if strings.Contains(string(gotBodies[0]), internal) {
			t.Fatalf("decider body leaked %q: %s", internal, string(gotBodies[0]))
		}
	}
	branchReq := mustParseDeciderRequest(t, gotBodies[1])
	assertDetailKeys(t, branchReq, "permission", "repository", "branch", "agent_id")
	if branchReq.Details["permission"] != "github:contents:write" || branchReq.Details["repository"] != "acme/widgets" || branchReq.Details["branch"] != branch {
		t.Fatalf("branch write %v to %v@%v, want github:contents:write to %q", branchReq.Details["permission"], branchReq.Details["repository"], branchReq.Details["branch"], wantBranchTarget)
	}
	if branchReq.Details["agent_id"] != id.principal().Name() {
		t.Fatalf("branch write agent_id = %v, want %q", branchReq.Details["agent_id"], id.principal().Name())
	}
	if strings.Contains(string(gotBodies[1]), "{agent}") || strings.Contains(string(gotBodies[1]), id.principal().Client()) {
		t.Fatalf("branch write body leaked placeholder or client name: %s", string(gotBodies[1]))
	}

	// Verify decisionCacheKeyLocked distinguishes Hetzner scope and Cloudflare resource qualifiers.
	keyMgr, err := newTestManager(t, enrolled.Config(t, storedConfig(), time.Now()), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = keyMgr.Close() })
	keyMgr.core.mu.Lock()
	hPair := grants.Pair{Permission: "hcloud:write", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "staging"}}
	scopeA := []grants.Pair{{Permission: "hcloud:write", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "staging", HasLabel: true, LabelKey: "env", LabelValue: "a"}}}
	scopeB := []grants.Pair{{Permission: "hcloud:write", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "staging", HasLabel: true, LabelKey: "env", LabelValue: "b"}}}
	kH1 := keyMgr.core.decisionCacheKeyLocked(pairWithSpec{pair: hPair, scope: scopeA})
	kH2 := keyMgr.core.decisionCacheKeyLocked(pairWithSpec{pair: hPair, scope: scopeB})
	if kH1 == kH2 {
		keyMgr.core.mu.Unlock()
		t.Fatalf("distinct Hetzner scopes produced identical cache key: %+v", kH1)
	}
	cfPair := grants.Pair{Permission: "cloudflare:dns", Target: grants.Target{Kind: grants.TargetCloudflare, Cloudflare: "example.com"}}
	kCF1 := keyMgr.core.decisionCacheKeyLocked(pairWithSpec{pair: cfPair, cloudflareResource: "zone:aaa"})
	kCF2 := keyMgr.core.decisionCacheKeyLocked(pairWithSpec{pair: cfPair, cloudflareResource: "zone:bbb"})
	keyMgr.core.mu.Unlock()
	if kCF1 == kCF2 {
		t.Fatalf("distinct Cloudflare resources produced identical cache key: %+v", kCF1)
	}
}
