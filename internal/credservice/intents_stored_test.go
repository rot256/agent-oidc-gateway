package credservice

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/examplegateway"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func openAIApproveJSON(model string) string {
	return fmt.Sprintf(`{"model":%q,"choices":[{"message":{"content":"{\"decision\":\"approve\",\"reason\":\"within intent\"}"}}]}`, model)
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
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			t.Fatalf("unmarshal openai body: %v\n%s", err, string(body))
		}
		if len(env.Messages) != 2 || env.Messages[0].Role != "system" || env.Messages[1].Role != "user" {
			t.Fatalf("unexpected openai messages: %+v", env.Messages)
		}
		if !strings.Contains(env.Messages[0].Content, "unverified text written by another agent") {
			t.Fatalf("openai system prompt missing stored-secret description warning: %q", env.Messages[0].Content)
		}
		var userPayload struct {
			Request map[string]any `json:"request"`
		}
		if err := json.Unmarshal([]byte(env.Messages[1].Content), &userPayload); err != nil {
			t.Fatalf("unmarshal openai user payload: %v\n%s", err, env.Messages[1].Content)
		}
		return userPayload.Request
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
				return http.StatusOK, openAIApproveJSON("gpt-4o-mini-2026-12-14")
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
				endpoint = srv.URL + "/v1/chat/completions"
				model = "gpt-4o-mini"
			}
			cfg.Deciders = map[string]config.DeciderConfig{
				"dec-main": {Kind: kind, Endpoint: endpoint, Model: model, APIKey: secret.New("k")},
			}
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

			// 2. Explicit bx add on stored secret 2 also auto-decides and sends description.
			sub := rawRequest(t, m, pB, fmt.Sprintf(`{"permission":"token:redeem","target":"bxref:stored/%s"}`, ref2), http.StatusOK)
			if sub.Status != RequestApproved || st.callCount() != 2 {
				t.Fatalf("explicit token:redeem sub=%+v calls=%d", sub, st.callCount())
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
				return http.StatusOK, openAIApproveJSON("gpt-4o-mini-2026-12-14")
			})

			endpoint := srv.URL + "/v1/systemone"
			model := "m1"
			if kind == config.DeciderKindOpenAI {
				endpoint = srv.URL + "/v1/chat/completions"
				model = "gpt-4o-mini"
			}
			cfg := &config.Config{
				Agent: config.AgentConfig{HTTPSOrigin: enrolled.Origin},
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
						Host:        "staging.example.com",
						Description: "Staging deployment bastion",
					},
				},
				AWS: aws.Config{
					Templates: map[string]aws.Template{
						"ci-read": {Description: "Read-only CI AWS role"},
					},
				},
				Hetzner: hetznerpolicy.HetznerConfig{
					Projects: map[string]hetznerpolicy.HetznerProjectConfig{
						"staging": {Token: secret.New("hcloud-tok"), Description: "Staging Hetzner project"},
					},
				},
				CredentialGroups: map[string][]string{
					"ops": {"token:raw api-tok", "token:use api-tok@https://api.example.com"},
				},
				Access: map[string]*config.AccessEntry{
					"ops": {Principals: []string{"user:alice"}, Auto: true, Decider: "dec"},
				},
			}
			cfg.Clients = map[string]config.ClientConfig{}
			m, err := newTestManager(t, enrolled.Config(t, cfg, time.Now()), nil, WithDeciderHTTPClient(srv.Client()))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = m.Close() })

			// Direct check of credentialDescriptionLocked across all operator credential types.
			m.core.mu.Lock()
			m.core.cfg.Cloudflare = &cloudflare.Config{
				Scopes: map[string]cloudflare.Scope{
					"dns": {Description: "DNS record management scope"},
				},
			}
			cases := []struct {
				pair grants.Pair
				want string
			}{
				{
					pair: grants.Pair{Permission: "token:raw", Target: grants.Target{Kind: grants.TargetRawSecret, Secret: "api-tok"}},
					want: "Operator API key for staging",
				},
				{
					pair: grants.Pair{Permission: "token:use", Target: grants.Target{Kind: grants.TargetDestination, Secret: "api-tok", Destination: "https://api.example.com"}},
					want: "Operator API key for staging",
				},
				{
					pair: grants.Pair{Permission: "ssh:staging:deploy", Target: grants.Target{Kind: grants.TargetBox, Box: "staging"}},
					want: "Staging deployment bastion",
				},
				{
					pair: grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "ci-read"}}},
					want: "Read-only CI AWS role",
				},
				{
					pair: grants.Pair{Permission: "hcloud:read", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "staging"}},
					want: "Staging Hetzner project",
				},
				{
					pair: grants.Pair{Permission: "hcloud:dns", Target: grants.Target{Kind: grants.TargetHCloudDNS, Project: "staging", Zone: "example.com"}},
					want: "Staging Hetzner project",
				},
				{
					pair: grants.Pair{Permission: "cloudflare:dns", Target: grants.Target{Kind: grants.TargetCloudflare, Cloudflare: "example.com"}},
					want: "DNS record management scope",
				},
			}
			for _, tc := range cases {
				if got := m.core.credentialDescriptionLocked(tc.pair); got != tc.want {
					m.core.mu.Unlock()
					t.Fatalf("credentialDescriptionLocked(%s) = %q, want %q", tc.pair, got, tc.want)
				}
			}
			m.core.cfg.Cloudflare = nil
			m.core.mu.Unlock()

			// End-to-end explicit bx add through fake decider server checks both target and description.
			p, id := enrollTestPeer(t, m)
			created, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Query staging API"})
			if err != nil {
				t.Fatal(err)
			}
			approveIntentForTest(t, m, created.RequestID, "alice")

			sub := rawRequest(t, m, p, `{"permission":"token:raw","target":"api-tok","lifetime":"5m"}`, http.StatusOK)
			if sub.Status != RequestApproved {
				t.Fatalf("expected approved, got %+v", sub)
			}
			sub2 := rawRequest(t, m, p, `{"permission":"token:use","target":"api-tok@https://api.example.com","lifetime":"5m"}`, http.StatusOK)
			if sub2.Status != RequestApproved {
				t.Fatalf("expected approved for token:use, got %+v", sub2)
			}

			bodyMu.Lock()
			gotBodies := append([][]byte(nil), bodies...)
			bodyMu.Unlock()
			if len(gotBodies) != 2 {
				t.Fatalf("captured %d bodies, want 2", len(gotBodies))
			}
			wantTargets := []string{"api-tok", "api-tok@https://api.example.com"}
			for i, b := range gotBodies {
				reqMap := extractDeciderRequestMap(t, kind, b)
				if reqMap["target"] != wantTargets[i] {
					t.Errorf("call %d target = %v, want %q", i, reqMap["target"], wantTargets[i])
				}
				if reqMap["description"] != "Operator API key for staging" {
					t.Errorf("call %d description = %v, want operator description", i, reqMap["description"])
				}
				for _, forbidden := range []string{"description_source", "credential", "stored_by", "ref"} {
					if _, exists := reqMap[forbidden]; exists {
						t.Errorf("call %d must not include %q: %+v", i, forbidden, reqMap)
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
			Agent: config.AgentConfig{HTTPSOrigin: enrolled.Origin},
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
	created, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Run staging check"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, created.RequestID, "alice")

	// Request with short lifetime 5m -> calls decider once with v1 description.
	sub1 := rawRequest(t, m, p, `{"permission":"token:raw","target":"api-tok","lifetime":"5m"}`, http.StatusOK)
	if sub1.Status != RequestApproved || st.callCount() != 1 {
		t.Fatalf("sub1=%+v calls=%d", sub1, st.callCount())
	}

	// Expire the 5m grant (intent still live for 4h); same description hits approval cache (0 new calls).
	advance(6 * time.Minute)
	sub2 := rawRequest(t, m, p, `{"permission":"token:raw","target":"api-tok","lifetime":"5m"}`, http.StatusOK)
	if sub2.Status != RequestApproved || st.callCount() != 1 {
		t.Fatalf("expected cache hit with unchanged description; sub2=%+v calls=%d", sub2, st.callCount())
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
	sub3 := rawRequest(t, m, p, `{"permission":"token:raw","target":"api-tok","lifetime":"5m"}`, http.StatusOK)
	if sub3.Status != RequestApproved || st.callCount() != 2 {
		t.Fatalf("expected cache miss after description change; sub3=%+v calls=%d", sub3, st.callCount())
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
				return http.StatusOK, openAIApproveJSON("gpt-4o-mini-2026-12-14")
			})

			endpoint := srv.URL + "/v1/systemone"
			model := "m1"
			if kind == config.DeciderKindOpenAI {
				endpoint = srv.URL + "/v1/chat/completions"
				model = "gpt-4o-mini"
			}
			cfg := &config.Config{
				Agent: config.AgentConfig{HTTPSOrigin: enrolled.Origin},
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

			// Request AWS role with explicit source_ip and lifetime; decider must NOT see source_ip, lifetime, or rule_ceiling.
			res1, err := m.RequestAccess(t.Context(), RequestAccessInput{
				Identity: id,
				Pairs:    []PairInput{{Permission: "aws:assume", Target: "ci-read", SourceIP: awsTestIPv4}},
				Lifetime: "15m",
				public:   true,
			})
			if err != nil || !res1.GrantedImmediately || st.callCount() != 1 {
				t.Fatalf("aws request 1: res=%+v err=%v calls=%d", res1, err, st.callCount())
			}

			// Second request for a different source_ip reuses cached decision (0 new calls),
			// while Bxtion still issues a separate grant bound to the new source IP and clamped lifetime.
			res2, err := m.RequestAccess(t.Context(), RequestAccessInput{
				Identity: id,
				Pairs:    []PairInput{{Permission: "aws:assume", Target: "ci-read", SourceIP: awsTestIPv6}},
				Lifetime: "30m",
				public:   true,
			})
			if err != nil || !res2.GrantedImmediately || st.callCount() != 1 {
				t.Fatalf("aws request 2 should hit cache: res=%+v err=%v calls=%d", res2, err, st.callCount())
			}
			if res2.Lifetime != "30m" {
				t.Fatalf("cached aws grant lifetime = %q, want 30m", res2.Lifetime)
			}

			// Request own-branch GitHub write target: must arrive unchanged with real agent ID (rule 152a).
			wantBranchTarget := "acme/widgets@agent/" + id.principal().Name() + "/fix"
			resBranch, err := m.RequestAccess(t.Context(), RequestAccessInput{
				Identity: id,
				Pairs:    []PairInput{{Permission: "github:contents:write", Target: wantBranchTarget}},
				Lifetime: "15m",
				public:   true,
			})
			if err != nil || !resBranch.GrantedImmediately || st.callCount() != 2 {
				t.Fatalf("branch write request (%q): res=%+v err=%#v calls=%d", wantBranchTarget, resBranch, err, st.callCount())
			}

			bodyMu.Lock()
			gotBodies := append([][]byte(nil), bodies...)
			bodyMu.Unlock()
			if len(gotBodies) != 2 {
				t.Fatalf("captured %d bodies, want 2", len(gotBodies))
			}
			reqMap := extractDeciderRequestMap(t, kind, gotBodies[0])
			wantKeys := map[string]bool{"permission": true, "target": true, "description": true, "agent_id": true}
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
			if branchReqMap["target"] != wantBranchTarget {
				t.Fatalf("branch write target = %v, want unchanged %q", branchReqMap["target"], wantBranchTarget)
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
