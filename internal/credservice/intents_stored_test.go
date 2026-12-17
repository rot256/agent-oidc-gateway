package credservice

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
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

func extractDeciderRequestMap(t *testing.T, kind config.DeciderKind, body []byte) map[string]any {
	t.Helper()
	switch kind {
	case config.DeciderKindJev:
		var env struct {
			State struct {
				Request map[string]any `json:"request"`
			} `json:"state"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			t.Fatalf("unmarshal jev body: %v\n%s", err, string(body))
		}
		return env.State.Request
	case config.DeciderKindOpenAI:
		var env struct {
			Input     string `json:"input"`
			Questions []struct {
				Instructions string `json:"instructions"`
			} `json:"questions"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			t.Fatal(err)
		}
		if len(env.Questions) != 2 || !strings.Contains(env.Questions[0].Instructions, "unverified data written by another agent") {
			t.Fatal("missing description warning")
		}
		var request map[string]any
		lines := strings.Split(env.Input, "\n")
		if len(lines) != 4 {
			t.Fatal("unexpected Decisions input")
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(lines[2], "Details: ")), &request); err != nil {
			t.Fatal(err)
		}
		for key, line := range map[string]string{"operation": strings.TrimPrefix(lines[1], "Step: "), "authority": strings.TrimPrefix(lines[3], "Effect: ")} {
			value, err := strconv.Unquote(line)
			if err != nil {
				t.Fatal(err)
			}
			if value != "" {
				request[key] = value
			}
		}
		return request
	default:
		t.Fatalf("unsupported decider kind %q", kind)
		return nil
	}
}

func TestIntentStoredSecretAutoRedeemAndDelete(t *testing.T) {
	for _, kind := range []config.DeciderKind{config.DeciderKindJev, config.DeciderKindOpenAI} {
		t.Run(string(kind), func(t *testing.T) {
			var (
				bodyMu sync.Mutex
				bodies [][]byte
			)
			srv, st := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
				bodyMu.Lock()
				bodies = append(bodies, append([]byte(nil), body...))
				bodyMu.Unlock()
				if kind == config.DeciderKindJev {
					return http.StatusOK, jevApproveJSON(0.95, "m1")
				}
				return http.StatusOK, openAIApproveJSON("gpt-6-luna-2026-12-14")
			})

			raw := string(examplegateway.Filled(t, filepath.Join("..", "..")))
			cfg, err := config.ParseStrict([]byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			cfg.Agent.HTTPSOrigin = enrolled.Origin
			cfg.Cloudflare = nil
			endpoint := srv.URL + "/v1/systemone"
			model := "m1"
			if kind == config.DeciderKindOpenAI {
				endpoint = srv.URL + "/v1/decisions"
				model = "gpt-6-luna"
			}
			cfg.Deciders = map[string]config.DeciderConfig{
				"dec-main": {Kind: kind, Endpoint: endpoint, Model: model, APIKey: secret.New("k")},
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

			// Verify all three decider payloads omit target/ref/stored_by/description_source/credential
			// and include the plain description field (rules 148, 148a, 148b).
			bodyMu.Lock()
			gotBodies := append([][]byte(nil), bodies...)
			bodyMu.Unlock()
			if len(gotBodies) != 3 {
				t.Fatalf("captured %d bodies, want 3", len(gotBodies))
			}
			wantPerms := []string{secretpolicy.PermTokenRedeem, secretpolicy.PermTokenRedeem, secretpolicy.PermTokenDelete}
			wantDescs := []string{desc1, desc2, desc2}
			for i, b := range gotBodies {
				reqMap := extractDeciderRequestMap(t, kind, b)
				if reqMap["permission"] != wantPerms[i] {
					t.Errorf("call %d permission = %v, want %q", i, reqMap["permission"], wantPerms[i])
				}
				if reqMap["description"] != wantDescs[i] {
					t.Errorf("call %d description = %v, want %q", i, reqMap["description"], wantDescs[i])
				}
				if reqMap["agent_id"] != idB.principal().Name() {
					t.Errorf("call %d agent_id = %v, want %q", i, reqMap["agent_id"], idB.principal().Name())
				}
				for _, forbidden := range []string{"target", "ref", "stored_by", "description_source", "credential", "lifetime", "refresh", "max_lifetime", "max_redemptions", "source_ip"} {
					if _, exists := reqMap[forbidden]; exists {
						t.Errorf("call %d must not include %q in decider request: %+v", i, forbidden, reqMap)
					}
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
		})
	}
}

func TestIntentOperatorCredentialDescriptionsInDeciderInput(t *testing.T) {
	for _, kind := range []config.DeciderKind{config.DeciderKindJev, config.DeciderKindOpenAI} {
		t.Run(string(kind), func(t *testing.T) {
			var (
				bodyMu sync.Mutex
				bodies [][]byte
			)
			srv, _ := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
				bodyMu.Lock()
				bodies = append(bodies, append([]byte(nil), body...))
				bodyMu.Unlock()
				if kind == config.DeciderKindJev {
					return http.StatusOK, jevApproveJSON(0.95, "m1")
				}
				return http.StatusOK, openAIApproveJSON("gpt-6-luna-2026-12-14")
			})

			endpoint := srv.URL + "/v1/systemone"
			model := "m1"
			if kind == config.DeciderKindOpenAI {
				endpoint = srv.URL + "/v1/decisions"
				model = "gpt-6-luna"
			}
			cfFake := cffake.New(t, false)
			cfg := &config.Config{
				Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(5 * time.Minute))}},
				Agent:     config.AgentConfig{HTTPSOrigin: enrolled.Origin},
				Deciders: map[string]config.DeciderConfig{
					"dec": {Kind: kind, Endpoint: endpoint, Model: model, APIKey: secret.New("k")},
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
				wantDesc   string // empty means description key must be omitted
			}{
				{
					name:       "configured secret raw",
					wantPerm:   "token:raw",
					wantTarget: "api-tok",
					wantDesc:   "Operator API key for staging",
				},
				{
					name:       "configured secret use",
					wantPerm:   "token:use",
					wantTarget: "api-tok@https://api.example.com",
					wantDesc:   "Operator API key for staging",
				},
				{
					name:       "ssh box",
					wantPerm:   "ssh:staging:deploy",
					wantTarget: "staging",
					wantDesc:   "Staging deployment bastion",
				},
				{
					name:       "aws template",
					wantPerm:   "aws:assume",
					wantTarget: "ci-read",
					wantDesc:   "Read-only CI AWS role",
				},
				{
					name:       "hetzner project",
					wantPerm:   "hcloud:read",
					wantTarget: "staging",
					wantDesc:   "Staging Hetzner project",
				},
				{
					name:       "cloudflare scope",
					wantPerm:   "cloudflare:dns",
					wantTarget: "example.com",
					wantDesc:   "DNS record management scope",
				},
				{
					name:       "empty description omitted",
					wantPerm:   "github:issues:read",
					wantTarget: "acme/app",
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
				reqMap := extractDeciderRequestMap(t, kind, gotBodies[i])
				if reqMap["permission"] != tc.wantPerm {
					t.Errorf("%s: permission = %v, want %q", tc.name, reqMap["permission"], tc.wantPerm)
				}
				if tc.wantTarget == "" {
					if _, exists := reqMap["target"]; exists {
						t.Errorf("%s: target unexpectedly present: %v", tc.name, reqMap["target"])
					}
				} else if reqMap["target"] != tc.wantTarget {
					t.Errorf("%s: target = %v, want %q", tc.name, reqMap["target"], tc.wantTarget)
				}
				if tc.wantDesc == "" {
					if _, exists := reqMap["description"]; exists {
						t.Errorf("%s: empty description must be omitted, got %v", tc.name, reqMap["description"])
					}
				} else if reqMap["description"] != tc.wantDesc {
					t.Errorf("%s: description = %q, want %q", tc.name, reqMap["description"], tc.wantDesc)
				}
				if reqMap["agent_id"] != id.principal().Name() {
					t.Errorf("%s: agent_id = %v, want %q", tc.name, reqMap["agent_id"], id.principal().Name())
				}
				for _, forbidden := range []string{"description_source", "credential", "stored_by", "ref"} {
					if _, exists := reqMap[forbidden]; exists {
						t.Errorf("%s: must not include %q: %+v", tc.name, forbidden, reqMap)
					}
				}
			}
		})
	}
}

func TestIntentDecisionCacheKeyIncludesDescription(t *testing.T) {
	var (
		bodyMu sync.Mutex
		descs  []string
	)
	srv, st := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		reqMap := extractDeciderRequestMap(t, config.DeciderKindJev, body)
		bodyMu.Lock()
		if d, ok := reqMap["description"].(string); ok {
			descs = append(descs, d)
		} else {
			descs = append(descs, "")
		}
		bodyMu.Unlock()
		return http.StatusOK, jevApproveJSON(0.95, "m1")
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
				"dec": {Kind: config.DeciderKindJev, Endpoint: srv.URL + "/v1/systemone", Model: "m1", APIKey: secret.New("k")},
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
		return http.StatusOK, jevApproveJSON(0.95, "m1")
	})

	raw := string(examplegateway.Filled(t, filepath.Join("..", "..")))
	cfg, err := config.ParseStrict([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Agent.HTTPSOrigin = enrolled.Origin
	cfg.Cloudflare = nil
	cfg.Deciders = map[string]config.DeciderConfig{
		"jev-main": {Kind: config.DeciderKindJev, Endpoint: srv.URL + "/v1/systemone", Model: "m1", APIKey: secret.New("k")},
	}
	cfg.Tokenize.EncryptionKey = enrolled.TokenizeKey
	e := cfg.Access["stored-secrets"]
	e.Auto = true
	e.Decider = "jev-main"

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
	for _, kind := range []config.DeciderKind{config.DeciderKindJev, config.DeciderKindOpenAI} {
		t.Run(string(kind), func(t *testing.T) {
			var (
				bodyMu sync.Mutex
				bodies [][]byte
			)
			srv, st := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
				bodyMu.Lock()
				bodies = append(bodies, append([]byte(nil), body...))
				bodyMu.Unlock()
				if kind == config.DeciderKindJev {
					return http.StatusOK, jevApproveJSON(0.95, "m1")
				}
				return http.StatusOK, openAIApproveJSON("gpt-6-luna-2026-12-14")
			})

			endpoint := srv.URL + "/v1/systemone"
			model := "m1"
			if kind == config.DeciderKindOpenAI {
				endpoint = srv.URL + "/v1/decisions"
				model = "gpt-6-luna"
			}
			cfg := &config.Config{
				Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(5 * time.Minute))}},
				Agent:     config.AgentConfig{HTTPSOrigin: enrolled.Origin},
				Deciders: map[string]config.DeciderConfig{
					"dec": {Kind: kind, Endpoint: endpoint, Model: model, APIKey: secret.New("k")},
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
			reqMap := extractDeciderRequestMap(t, kind, gotBodies[0])
			wantKeys := map[string]bool{"operation": true, "authority": true, "permission": true, "target": true, "description": true, "agent_id": true}
			if len(reqMap) != len(wantKeys) {
				t.Fatalf("decider request keys = %+v, want exact keys %v", reqMap, wantKeys)
			}
			for k := range wantKeys {
				if _, ok := reqMap[k]; !ok {
					t.Fatalf("decider request missing %q: %+v", k, reqMap)
				}
			}
			if reqMap["agent_id"] != id.principal().Name() {
				t.Fatalf("decider request agent_id = %v, want %q", reqMap["agent_id"], id.principal().Name())
			}
			if strings.Contains(string(gotBodies[0]), awsTestIPv4) || strings.Contains(string(gotBodies[0]), "rule_ceiling") || strings.Contains(string(gotBodies[0]), id.principal().Client()) {
				t.Fatalf("decider body leaked forbidden field/value: %s", string(gotBodies[0]))
			}
			branchReqMap := extractDeciderRequestMap(t, kind, gotBodies[1])
			if branchReqMap["target"] != "acme/widgets" || branchReqMap["branch"] != branch {
				t.Fatalf("branch write target = %v@%v, want %q", branchReqMap["target"], branchReqMap["branch"], wantBranchTarget)
			}
			if branchReqMap["agent_id"] != id.principal().Name() {
				t.Fatalf("branch write agent_id = %v, want %q", branchReqMap["agent_id"], id.principal().Name())
			}
			if strings.Contains(string(gotBodies[1]), "{agent}") || strings.Contains(string(gotBodies[1]), id.principal().Client()) {
				t.Fatalf("branch write body leaked placeholder or client name: %s", string(gotBodies[1]))
			}
		})
	}

	// Verify decisionCacheKeyLocked distinguishes Hetzner scope and Cloudflare resource qualifiers.
	m, err := newTestManager(t, enrolled.Config(t, storedConfig(), time.Now()), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	m.core.mu.Lock()
	hPair := grants.Pair{Permission: "hcloud:write", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "staging"}}
	scopeA := []grants.Pair{{Permission: "hcloud:write", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "staging", HasLabel: true, LabelKey: "env", LabelValue: "a"}}}
	scopeB := []grants.Pair{{Permission: "hcloud:write", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "staging", HasLabel: true, LabelKey: "env", LabelValue: "b"}}}
	kH1 := m.core.decisionCacheKeyLocked(pairWithSpec{pair: hPair, scope: scopeA})
	kH2 := m.core.decisionCacheKeyLocked(pairWithSpec{pair: hPair, scope: scopeB})
	if kH1 == kH2 {
		m.core.mu.Unlock()
		t.Fatalf("distinct Hetzner scopes produced identical cache key: %+v", kH1)
	}
	cfPair := grants.Pair{Permission: "cloudflare:dns", Target: grants.Target{Kind: grants.TargetCloudflare, Cloudflare: "example.com"}}
	kCF1 := m.core.decisionCacheKeyLocked(pairWithSpec{pair: cfPair, cloudflareResource: "zone:aaa"})
	kCF2 := m.core.decisionCacheKeyLocked(pairWithSpec{pair: cfPair, cloudflareResource: "zone:bbb"})
	m.core.mu.Unlock()
	if kCF1 == kCF2 {
		t.Fatalf("distinct Cloudflare resources produced identical cache key: %+v", kCF1)
	}
}
