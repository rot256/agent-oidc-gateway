package hcloudproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	testStagingToken = "hc-staging-secret-token-value-1234567890"
	testProdToken    = "hc-prod-secret-token-value-0987654321"
)

type testHarness struct {
	t      *testing.T
	api    *fakeHetznerAPI
	svc    *credservice.Manager
	auth   *testAuthorizer
	proxy  *Handler
	logBuf *syncBuffer
}

func newTestHarness(t *testing.T) *testHarness {
	return newTestHarnessWithAgentLabels(t, nil)
}

func newTestHarnessWithAgentLabels(t *testing.T, stagingAgentLabelKeys []string) *testHarness {
	t.Helper()
	return newTestHarnessWithConfig(t, stagingAgentLabelKeys, nil)
}

// newTestHarnessWithConfig lets a test adjust the gateway config before the
// credential service starts.
func newTestHarnessWithConfig(t *testing.T, stagingAgentLabelKeys []string, adjust func(*config.Config), opts ...credservice.ManagerOption) *testHarness {
	t.Helper()

	api := startFakeHetznerAPI(t, map[string]string{
		"staging": testStagingToken,
		"prod":    testProdToken,
	})

	// Seed staging resources: in-scope (env=dev) and out-of-scope (unlabeled or env=prod).
	api.seed("staging", "/servers", 10, "dev-srv", map[string]string{"env": "dev"}, nil)
	api.seed("staging", "/servers", 11, "unlabeled-srv", map[string]string{}, nil)
	api.seed("staging", "/servers", 12, "other-srv", map[string]string{"env": "prod"}, nil)

	api.seed("staging", "/volumes", 20, "dev-vol", map[string]string{"env": "dev"}, nil)
	api.seed("staging", "/volumes", 21, "other-vol", map[string]string{"env": "prod"}, nil)
	api.seed("staging", "/volumes", 22, "dev-vol-attached-prod", map[string]string{"env": "dev"}, map[string]any{"server": int64(12)})

	api.seed("staging", "/floating_ips", 30, "dev-fip", map[string]string{"env": "dev"}, nil)
	api.seed("staging", "/floating_ips", 31, "other-fip", map[string]string{}, nil)

	api.seed("staging", "/primary_ips", 40, "dev-pip", map[string]string{"env": "dev"}, nil)
	api.seed("staging", "/primary_ips", 41, "other-pip", map[string]string{"env": "prod"}, nil)

	api.seed("staging", "/firewalls", 50, "dev-fw", map[string]string{"env": "dev"}, map[string]any{
		"applied_to": []any{
			map[string]any{"type": "server", "server": map[string]any{"id": int64(10)}},
		},
	})
	api.seed("staging", "/firewalls", 51, "other-fw", map[string]string{}, nil)
	api.seed("staging", "/firewalls", 52, "dev-fw-on-prod", map[string]string{"env": "dev"}, map[string]any{
		"applied_to": []any{
			map[string]any{"type": "server", "server": map[string]any{"id": int64(12)}},
		},
	})

	api.seed("staging", "/networks", 60, "dev-net", map[string]string{"env": "dev"}, nil)
	api.seed("staging", "/networks", 61, "other-net", map[string]string{"env": "prod"}, nil)

	api.seed("staging", "/load_balancers", 70, "dev-lb", map[string]string{"env": "dev"}, nil)
	api.seed("staging", "/load_balancers", 71, "other-lb", map[string]string{}, nil)

	api.seed("staging", "/images", 80, "dev-img", map[string]string{"env": "dev"}, map[string]any{"type": "snapshot"})
	api.seed("staging", "/images", 81, "other-img", map[string]string{}, map[string]any{"type": "snapshot"})
	api.seed("staging", "/images", 82, "ubuntu-24.04", map[string]string{}, map[string]any{"type": "system"})
	api.seed("staging", "/images", 83, "dev-backup", map[string]string{}, map[string]any{"type": "backup", "bound_to": int64(10)})
	api.seed("staging", "/images", 84, "prod-backup", map[string]string{}, map[string]any{"type": "backup", "bound_to": int64(12)})

	api.seed("staging", "/ssh_keys", 90, "dev-key", map[string]string{"env": "dev"}, nil)
	api.seed("staging", "/ssh_keys", 91, "other-key", map[string]string{}, nil)

	api.seed("staging", "/placement_groups", 100, "dev-pg", map[string]string{"env": "dev"}, nil)
	api.seed("staging", "/placement_groups", 101, "other-pg", map[string]string{}, nil)

	api.seed("staging", "/certificates", 110, "dev-cert", map[string]string{"env": "dev"}, nil)
	api.seed("staging", "/certificates", 111, "other-cert", map[string]string{"env": "prod"}, nil)

	api.seed("staging", "/zones", 200, "example.com", map[string]string{"env": "dev"}, nil)

	api.seed("staging", "/storage_boxes", 300, "dev-box", map[string]string{"env": "dev"}, nil)
	api.seed("staging", "/storage_boxes", 301, "unlabeled-box", map[string]string{}, nil)
	api.seed("staging", "/storage_boxes", 302, "prod-box", map[string]string{"env": "prod"}, nil)
	for _, child := range []struct {
		collection string
		id         int64
	}{
		{"/storage_boxes/300/subaccounts", 1}, {"/storage_boxes/302/subaccounts", 1},
		{"/storage_boxes/300/snapshots", 5}, {"/storage_boxes/302/snapshots", 5}, {"/storage_boxes/302/snapshots", 1},
	} {
		api.seed("staging", child.collection, child.id, "child", map[string]string{}, nil)
	}

	api.seed("prod", "/servers", 500, "prod-srv", map[string]string{"env": "prod"}, nil)
	api.seed("prod", "/storage_boxes", 600, "prod-only-box", map[string]string{"env": "prod"}, nil)

	cfg := &config.Config{
		Instance: "test-gw",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			BaseURL: "https://status.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "test-ui",
		},
		CredentialGroups: map[string][]string{
			"all-hcloud":   {"hcloud:* *"},
			"all-hstorage": {"hetzner:storage:* *"},
			"all-tokens":   {"token:use *"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver"}},
			// Approved by a person, so the narrow grants these tests issue
			// are never widened by standing access to the whole family.
			"all-hcloud":   {Principals: []string{"user:approver"}},
			"all-hstorage": {Principals: []string{"user:approver"}},
			"all-tokens":   {None: true},
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(1 * time.Hour))},
		},
		Hetzner: hetznerpolicy.HetznerConfig{
			Projects: map[string]hetznerpolicy.HetznerProjectConfig{
				"staging": {Token: secret.New(testStagingToken), Description: "Staging project", AgentLabelKeys: stagingAgentLabelKeys, ScopeLabelKeys: []string{"env"}},
				"prod":    {Token: secret.New(testProdToken), Description: "Production project"},
			},
		},
		Secrets: map[string]secretpolicy.SecretConfig{
			"other-api": {
				Value:        secret.New("other-secret-value"),
				Destinations: []string{"https://api.example.com"},
				Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			},
		},
	}

	if adjust != nil {
		adjust(cfg)
	}

	var logBuf syncBuffer
	log := auditlog.New(&logBuf, 500)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, opts...)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	t.Cleanup(func() { _ = svc.Close() })

	auth := &testAuthorizer{svc: svc}
	proxy := NewHandler(auth, log,
		WithCloudBaseURL(api.cloudBaseURL()),
		WithHetznerBaseURL(api.hetznerBaseURL()),
		WithUpstreamCA(api.caPEM),
	)
	t.Cleanup(proxy.CloseIdleConnections)

	return &testHarness{
		t:      t,
		api:    api,
		svc:    svc,
		auth:   auth,
		proxy:  proxy,
		logBuf: &logBuf,
	}
}

func (h *testHarness) grantToken(pairs ...credservice.PairInput) (token, sessionID, grantID string) {
	h.t.Helper()
	identity := h.auth.admit(h.t)
	res, err := approveAccess(h.svc, context.Background(), credservice.RequestAccessInput{Lifetime: "default",
		Identity: identity,
		Pairs:    pairs,
	})
	if err != nil {
		h.t.Fatalf("RequestAccess(%+v): %v", pairs, err)
	}
	if !res.GrantedImmediately {
		h.t.Fatalf("expected immediate grant, got %+v", res)
	}
	return h.auth.bind(identity, pairs[0]), res.SessionID, res.GrantID
}

// withRouterBodyCap mirrors agenthttp.Handler's single http.MaxBytesReader
// wrapper for tests that invoke hcloudproxy.Handler directly.
func withRouterBodyCap(h *Handler, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = http.MaxBytesReader(w, r.Body, h.RequestBodyLimit())
		}
		next.ServeHTTP(w, r)
	})
}

func (h *testHarness) do(method, path, token, body string) *httptest.ResponseRecorder {
	h.t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, "https://gateway.internal"+path, bodyReader)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	withRouterBodyCap(h.proxy, enrolled.WithTLSPeer(h.proxy)).ServeHTTP(rec, req)
	return rec
}

func TestClassesAndPermissions(t *testing.T) {
	h := newTestHarness(t)

	// 1. hcloud:read staging -> allows GET (including list & zones), denies create/modify/delete/action/dangerous.
	readTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})

	for _, path := range []string{
		"/hcloud/staging/v1/servers",
		"/hcloud/staging/v1/servers/10",
		"/hcloud/staging/v1/volumes",
		"/hcloud/staging/v1/zones",
		"/hcloud/staging/v1/zones/example.com/rrsets",
		"/hcloud/staging/v1/locations",
		"/hcloud/staging/v1/actions",
	} {
		rec := h.do(http.MethodGet, path, readTok, "")
		if rec.Code != http.StatusOK {
			t.Errorf("read grant GET %s = %d (%s), want 200", path, rec.Code, rec.Body.String())
		}
	}

	h.api.resetRequests()
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/hcloud/staging/v1/servers", `{"name":"x"}`},
		{http.MethodPut, "/hcloud/staging/v1/servers/10", `{"name":"x"}`},
		{http.MethodDelete, "/hcloud/staging/v1/servers/10", ""},
		{http.MethodPost, "/hcloud/staging/v1/servers/10/actions/poweroff", ""},
		{http.MethodPost, "/hcloud/staging/v1/servers/10/actions/reset_password", ""},
	} {
		rec := h.do(tc.method, tc.path, readTok, tc.body)
		if rec.Code != http.StatusForbidden {
			t.Errorf("read grant %s %s = %d, want 403", tc.method, tc.path, rec.Code)
		}
	}
	if got := h.api.requests(); len(got) != 0 {
		t.Errorf("denied read-grant mutations reached upstream: %+v", got)
	}

	// 2. hcloud:write staging -> allows read, create, modify, delete, action:*; denies dangerous & DNS writes.
	writeTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})

	if rec := h.do(http.MethodGet, "/hcloud/staging/v1/servers", writeTok, ""); rec.Code != http.StatusOK {
		t.Errorf("write grant GET /servers = %d, want 200", rec.Code)
	}
	if rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers", writeTok, `{"name":"new-srv"}`); rec.Code != http.StatusCreated {
		t.Errorf("write grant POST /servers = %d (%s), want 201", rec.Code, rec.Body.String())
	}
	if rec := h.do(http.MethodPut, "/hcloud/staging/v1/servers/11", writeTok, `{"name":"renamed"}`); rec.Code != http.StatusOK {
		t.Errorf("write grant PUT /servers/11 = %d, want 200", rec.Code)
	}
	if rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers/11/actions/poweroff", writeTok, ""); rec.Code != http.StatusCreated {
		t.Errorf("write grant POST poweroff = %d, want 201", rec.Code)
	}
	if rec := h.do(http.MethodDelete, "/hcloud/staging/v1/ssh_keys/91", writeTok, ""); rec.Code != http.StatusOK {
		t.Errorf("write grant DELETE /ssh_keys/91 = %d, want 200", rec.Code)
	}

	// DNS writes must be refused in PR 1 even under project-wide hcloud:write.
	h.api.resetRequests()
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/hcloud/staging/v1/zones", `{"name":"example.org","mode":"primary"}`},
		{http.MethodDelete, "/hcloud/staging/v1/zones/example.com", ""},
		{http.MethodPost, "/hcloud/staging/v1/zones/example.com/rrsets", `{"name":"www","type":"A"}`},
		{http.MethodPost, "/hcloud/staging/v1/zones/example.com/actions/import_zonefile", `{"zonefile":""}`},
	} {
		rec := h.do(tc.method, tc.path, writeTok, tc.body)
		if rec.Code != http.StatusForbidden {
			t.Errorf("write grant DNS %s %s = %d, want 403", tc.method, tc.path, rec.Code)
		}
	}
	if got := h.api.requests(); len(got) != 0 {
		t.Errorf("refused DNS writes reached upstream: %+v", got)
	}
}

func TestLabelOwnership(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"})

	// 1. Create without labels -> gateway injects env=dev.
	h.api.resetRequests()
	rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers", tok, `{"name":"auto-labeled"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create without labels = %d (%s), want 201", rec.Code, rec.Body.String())
	}
	writes := h.api.nonPreflightRequests()
	if len(writes) != 1 {
		t.Fatalf("expected 1 upstream POST, got %d", len(writes))
	}
	var sent map[string]any
	if err := json.Unmarshal([]byte(writes[0].Body), &sent); err != nil {
		t.Fatalf("unmarshal upstream body: %v", err)
	}
	lbls, _ := sent["labels"].(map[string]any)
	if lbls["env"] != "dev" {
		t.Errorf("expected injected label env=dev in upstream body, got %v", lbls)
	}

	// 2. Create with matching ownership label only -> allowed; extra keys denied by default (F4).
	h.api.resetRequests()
	rec = h.do(http.MethodPost, "/hcloud/staging/v1/volumes", tok, `{"name":"v1","size":10,"labels":{"env":"dev"}}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create with matching label = %d (%s), want 201", rec.Code, rec.Body.String())
	}
	h.api.resetRequests()
	rec = h.do(http.MethodPost, "/hcloud/staging/v1/volumes", tok, `{"name":"v2","size":10,"labels":{"env":"dev","app":"api"}}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("create with unconfigured extra label = %d, want 403", rec.Code)
	}
	if len(h.api.nonPreflightRequests()) != 0 {
		t.Errorf("unconfigured extra label create reached upstream")
	}

	// 3. Create with conflicting label -> refused before reaching upstream.
	h.api.resetRequests()
	rec = h.do(http.MethodPost, "/hcloud/staging/v1/servers", tok, `{"name":"bad","labels":{"env":"prod"}}`)
	if rec.Code != http.StatusForbidden {
		t.Errorf("create with conflicting label = %d, want 403", rec.Code)
	}
	if len(h.api.nonPreflightRequests()) != 0 {
		t.Errorf("conflicting-label create reached upstream")
	}

	// 4. Modify / delete / action on unlabeled (11) or differently labeled (12) resource -> refused.
	for _, id := range []string{"11", "12"} {
		h.api.resetRequests()
		if rec := h.do(http.MethodPut, "/hcloud/staging/v1/servers/"+id, tok, `{"name":"pwn"}`); rec.Code != http.StatusForbidden {
			t.Errorf("PUT out-of-scope server %s = %d, want 403", id, rec.Code)
		}
		if rec := h.do(http.MethodDelete, "/hcloud/staging/v1/servers/"+id, tok, ""); rec.Code != http.StatusForbidden {
			t.Errorf("DELETE out-of-scope server %s = %d, want 403", id, rec.Code)
		}
		if rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers/"+id+"/actions/poweroff", tok, ""); rec.Code != http.StatusForbidden {
			t.Errorf("action on out-of-scope server %s = %d, want 403", id, rec.Code)
		}
		if len(h.api.nonPreflightRequests()) != 0 {
			t.Errorf("out-of-scope write on server %s reached upstream", id)
		}
	}

	// 5. Modify on in-scope server (10):
	//    - cannot strip env label
	//    - cannot change env=dev to env=prod
	//    - cannot set labels: null
	//    - CAN update name without labels field, or update labels while keeping env=dev
	for _, badBody := range []string{
		`{"labels":{}}`,
		`{"labels":{"env":"prod"}}`,
		`{"labels":{"role":"web"}}`,
		`{"labels":null}`,
	} {
		h.api.resetRequests()
		rec := h.do(http.MethodPut, "/hcloud/staging/v1/servers/10", tok, badBody)
		if rec.Code != http.StatusForbidden {
			t.Errorf("PUT /servers/10 with %s = %d, want 403", badBody, rec.Code)
		}
		if len(h.api.nonPreflightRequests()) != 0 {
			t.Errorf("label-stripping PUT %s reached upstream", badBody)
		}
	}

	if rec := h.do(http.MethodPut, "/hcloud/staging/v1/servers/10", tok, `{"name":"dev-srv-renamed"}`); rec.Code != http.StatusOK {
		t.Errorf("PUT /servers/10 without labels = %d, want 200", rec.Code)
	}
	if rec := h.do(http.MethodPut, "/hcloud/staging/v1/servers/10", tok, `{"labels":{"env":"dev"}}`); rec.Code != http.StatusOK {
		t.Errorf("PUT /servers/10 keeping env=dev = %d, want 200", rec.Code)
	}
	// Extra label key not in agent_label_keys must be refused on PUT too (F4).
	h.api.resetRequests()
	if rec := h.do(http.MethodPut, "/hcloud/staging/v1/servers/10", tok, `{"labels":{"env":"dev","role":"web"}}`); rec.Code != http.StatusForbidden {
		t.Errorf("PUT /servers/10 adding unconfigured key role=web = %d, want 403", rec.Code)
	}
	if len(h.api.nonPreflightRequests()) != 0 {
		t.Errorf("unconfigured label PUT reached upstream")
	}

	// 6. Server create_image requires hcloud:dangerous (F5) and still injects ownership label.
	h.api.resetRequests()
	if rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers/10/actions/create_image", tok, `{"description":"snap"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("create_image under plain write = %d, want 403", rec.Code)
	}
	if len(h.api.nonPreflightRequests()) != 0 {
		t.Errorf("refused create_image reached upstream")
	}
	dangerDevTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging[env=dev]"})
	h.api.resetRequests()
	if rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers/10/actions/create_image", dangerDevTok, `{"description":"snap"}`); rec.Code != http.StatusCreated {
		t.Fatalf("create_image with dangerous = %d (%s), want 201", rec.Code, rec.Body.String())
	}
	writes = h.api.nonPreflightRequests()
	if len(writes) != 1 {
		t.Fatalf("expected 1 create_image POST, got %d", len(writes))
	}
	var imgBody map[string]any
	_ = json.Unmarshal([]byte(writes[0].Body), &imgBody)
	if imgLbls, _ := imgBody["labels"].(map[string]any); imgLbls["env"] != "dev" {
		t.Errorf("create_image did not inject env=dev: %v", imgBody)
	}

	// 7. Configured agent_label_keys allows only listed extra keys (and rejects others).
	h2 := newTestHarnessWithAgentLabels(t, []string{"agent/role"})
	tok2, _, _ := h2.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"})
	if rec := h2.do(http.MethodPost, "/hcloud/staging/v1/servers", tok2, `{"name":"s1","labels":{"env":"dev","agent/role":"worker"}}`); rec.Code != http.StatusCreated {
		t.Errorf("create with allowed agent_label_keys = %d (%s), want 201", rec.Code, rec.Body.String())
	}
	if rec := h2.do(http.MethodPut, "/hcloud/staging/v1/servers/10", tok2, `{"labels":{"env":"dev","agent/role":"web"}}`); rec.Code != http.StatusOK {
		t.Errorf("PUT with allowed agent_label_keys = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if rec := h2.do(http.MethodPost, "/hcloud/staging/v1/servers", tok2, `{"name":"s2","labels":{"env":"dev","app":"web"}}`); rec.Code != http.StatusForbidden {
		t.Errorf("create with non-allowlisted key app=web = %d, want 403", rec.Code)
	}
}

func TestCrossResourceEnforcement(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"})

	// Volume attach: in-scope volume (20) -> out-of-scope server (12) refused (both `server` and `assignee`).
	cases := []struct {
		name     string
		method   string
		path     string
		body     string
		wantCode int
	}{
		{"attach_vol_to_dev_srv", http.MethodPost, "/hcloud/staging/v1/volumes/20/actions/attach", `{"server":10}`, http.StatusCreated},
		{"attach_vol_to_prod_srv", http.MethodPost, "/hcloud/staging/v1/volumes/20/actions/attach", `{"server":12}`, http.StatusForbidden},
		{"attach_vol_assignee_dev", http.MethodPost, "/hcloud/staging/v1/volumes/20/actions/attach", `{"assignee":{"id":10,"type":"server"}}`, http.StatusCreated},
		{"attach_vol_assignee_prod", http.MethodPost, "/hcloud/staging/v1/volumes/20/actions/attach", `{"assignee":{"id":12,"type":"server"}}`, http.StatusForbidden},
		{"attach_out_of_scope_vol", http.MethodPost, "/hcloud/staging/v1/volumes/21/actions/attach", `{"server":10}`, http.StatusForbidden},
		{"detach_vol_from_prod_srv", http.MethodPost, "/hcloud/staging/v1/volumes/22/actions/detach", "", http.StatusForbidden},
		{"delete_vol_attached_prod", http.MethodDelete, "/hcloud/staging/v1/volumes/22", "", http.StatusForbidden},

		{"assign_pip_to_dev", http.MethodPost, "/hcloud/staging/v1/primary_ips/40/actions/assign", `{"assignee_type":"server","assignee_id":10}`, http.StatusCreated},
		{"assign_pip_to_prod", http.MethodPost, "/hcloud/staging/v1/primary_ips/40/actions/assign", `{"assignee_type":"server","assignee_id":12}`, http.StatusForbidden},
		{"assign_fip_to_dev", http.MethodPost, "/hcloud/staging/v1/floating_ips/30/actions/assign", `{"server":10}`, http.StatusCreated},
		{"assign_fip_to_prod", http.MethodPost, "/hcloud/staging/v1/floating_ips/30/actions/assign", `{"server":12}`, http.StatusForbidden},

		{"fw_apply_dev_srv", http.MethodPost, "/hcloud/staging/v1/firewalls/50/actions/apply_to_resources", `{"apply_to":[{"type":"server","server":{"id":10}}]}`, http.StatusCreated},
		{"fw_apply_prod_srv", http.MethodPost, "/hcloud/staging/v1/firewalls/50/actions/apply_to_resources", `{"apply_to":[{"type":"server","server":{"id":12}}]}`, http.StatusForbidden},
		{"fw_apply_proven_selector", http.MethodPost, "/hcloud/staging/v1/firewalls/50/actions/apply_to_resources", `{"apply_to":[{"type":"label_selector","label_selector":{"selector":"env=dev,role=web"}}]}`, http.StatusCreated},
		{"fw_apply_unproven_selector", http.MethodPost, "/hcloud/staging/v1/firewalls/50/actions/apply_to_resources", `{"apply_to":[{"type":"label_selector","label_selector":{"selector":"role=web"}}]}`, http.StatusForbidden},
		{"fw_apply_negated_selector", http.MethodPost, "/hcloud/staging/v1/firewalls/50/actions/apply_to_resources", `{"apply_to":[{"type":"label_selector","label_selector":{"selector":"env!=prod"}}]}`, http.StatusForbidden},
		{"fw_set_rules_on_dev_fw", http.MethodPost, "/hcloud/staging/v1/firewalls/50/actions/set_rules", `{"rules":[]}`, http.StatusCreated},
		{"fw_set_rules_applied_to_prod", http.MethodPost, "/hcloud/staging/v1/firewalls/52/actions/set_rules", `{"rules":[]}`, http.StatusForbidden},

		{"srv_attach_dev_net", http.MethodPost, "/hcloud/staging/v1/servers/10/actions/attach_to_network", `{"network":60}`, http.StatusCreated},
		{"srv_attach_prod_net", http.MethodPost, "/hcloud/staging/v1/servers/10/actions/attach_to_network", `{"network":61}`, http.StatusForbidden},
		{"srv_add_dev_pg", http.MethodPost, "/hcloud/staging/v1/servers/10/actions/add_to_placement_group", `{"placement_group":100}`, http.StatusCreated},
		{"srv_add_prod_pg", http.MethodPost, "/hcloud/staging/v1/servers/10/actions/add_to_placement_group", `{"placement_group":101}`, http.StatusForbidden},

		{"lb_attach_dev_net", http.MethodPost, "/hcloud/staging/v1/load_balancers/70/actions/attach_to_network", `{"network":60}`, http.StatusCreated},
		{"lb_attach_prod_net", http.MethodPost, "/hcloud/staging/v1/load_balancers/70/actions/attach_to_network", `{"network":61}`, http.StatusForbidden},
		{"lb_add_dev_srv_target", http.MethodPost, "/hcloud/staging/v1/load_balancers/70/actions/add_target", `{"type":"server","server":{"id":10}}`, http.StatusCreated},
		{"lb_add_prod_srv_target", http.MethodPost, "/hcloud/staging/v1/load_balancers/70/actions/add_target", `{"type":"server","server":{"id":12}}`, http.StatusForbidden},
		{"lb_add_proven_sel_target", http.MethodPost, "/hcloud/staging/v1/load_balancers/70/actions/add_target", `{"type":"label_selector","label_selector":{"selector":"env=dev"}}`, http.StatusCreated},
		{"lb_add_unproven_sel_target", http.MethodPost, "/hcloud/staging/v1/load_balancers/70/actions/add_target", `{"type":"label_selector","label_selector":{"selector":"env in (dev,prod)"}}`, http.StatusForbidden},
		{"lb_add_service_dev_cert", http.MethodPost, "/hcloud/staging/v1/load_balancers/70/actions/add_service", `{"protocol":"https","http":{"certificates":[110]}}`, http.StatusCreated},
		{"lb_add_service_prod_cert", http.MethodPost, "/hcloud/staging/v1/load_balancers/70/actions/add_service", `{"protocol":"https","http":{"certificates":[111]}}`, http.StatusForbidden},

		{"create_srv_with_prod_vol", http.MethodPost, "/hcloud/staging/v1/servers", `{"name":"s","volumes":[21]}`, http.StatusForbidden},
		{"create_srv_with_prod_net", http.MethodPost, "/hcloud/staging/v1/servers", `{"name":"s","networks":[61]}`, http.StatusForbidden},
		{"create_srv_with_prod_fw", http.MethodPost, "/hcloud/staging/v1/servers", `{"name":"s","firewalls":[{"firewall":51}]}`, http.StatusForbidden},
		{"create_srv_with_prod_pg", http.MethodPost, "/hcloud/staging/v1/servers", `{"name":"s","placement_group":101}`, http.StatusForbidden},
		{"create_srv_with_prod_pip", http.MethodPost, "/hcloud/staging/v1/servers", `{"name":"s","public_net":{"ipv4":41}}`, http.StatusForbidden},
		{"create_srv_with_dev_refs", http.MethodPost, "/hcloud/staging/v1/servers", `{"name":"s","volumes":[20],"networks":[60],"firewalls":[{"firewall":50}],"placement_group":100,"public_net":{"ipv4":40}}`, http.StatusCreated},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.api.resetRequests()
			rec := h.do(tc.method, tc.path, tok, tc.body)
			if rec.Code != tc.wantCode {
				t.Errorf("%s %s = %d (%s), want %d", tc.method, tc.path, rec.Code, rec.Body.String(), tc.wantCode)
			}
			if tc.wantCode >= 400 && len(h.api.nonPreflightRequests()) != 0 {
				t.Errorf("refused request %s reached upstream: %+v", tc.name, h.api.nonPreflightRequests())
			}
		})
	}
}

func TestDangerousActionsRequireDangerousGrant(t *testing.T) {
	h := newTestHarness(t)

	writeTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})
	dangerLabelTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging[env=dev]"})
	dangerAllTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging"})

	dangerousCases := []struct {
		name     string
		inScope  string
		outScope string
		body     string
	}{
		{"server_reset_password", "/hcloud/staging/v1/servers/10/actions/reset_password", "/hcloud/staging/v1/servers/12/actions/reset_password", ""},
		{"server_request_console", "/hcloud/staging/v1/servers/10/actions/request_console", "/hcloud/staging/v1/servers/12/actions/request_console", ""},
		{"server_enable_rescue", "/hcloud/staging/v1/servers/10/actions/enable_rescue", "/hcloud/staging/v1/servers/12/actions/enable_rescue", `{"type":"linux64"}`},
		{"server_attach_iso", "/hcloud/staging/v1/servers/10/actions/attach_iso", "/hcloud/staging/v1/servers/12/actions/attach_iso", `{"iso":"finnix"}`},
		{"server_rebuild", "/hcloud/staging/v1/servers/10/actions/rebuild", "/hcloud/staging/v1/servers/12/actions/rebuild", `{"image":"ubuntu-24.04"}`},
		{"server_create_image", "/hcloud/staging/v1/servers/10/actions/create_image", "/hcloud/staging/v1/servers/12/actions/create_image", `{"type":"snapshot"}`},
		{"server_disable_backup", "/hcloud/staging/v1/servers/10/actions/disable_backup", "/hcloud/staging/v1/servers/12/actions/disable_backup", ""},
		{"server_change_protection", "/hcloud/staging/v1/servers/10/actions/change_protection", "/hcloud/staging/v1/servers/12/actions/change_protection", `{"delete":false,"rebuild":false}`},
		{"volume_change_protection", "/hcloud/staging/v1/volumes/20/actions/change_protection", "/hcloud/staging/v1/volumes/21/actions/change_protection", `{"delete":false}`},
		{"floating_ip_change_protection", "/hcloud/staging/v1/floating_ips/30/actions/change_protection", "/hcloud/staging/v1/floating_ips/31/actions/change_protection", `{"delete":false}`},
		{"primary_ip_change_protection", "/hcloud/staging/v1/primary_ips/40/actions/change_protection", "/hcloud/staging/v1/primary_ips/41/actions/change_protection", `{"delete":false}`},
		{"image_change_protection", "/hcloud/staging/v1/images/80/actions/change_protection", "/hcloud/staging/v1/images/81/actions/change_protection", `{"delete":false}`},
		{"network_change_protection", "/hcloud/staging/v1/networks/60/actions/change_protection", "/hcloud/staging/v1/networks/61/actions/change_protection", `{"delete":false}`},
		{"load_balancer_change_protection", "/hcloud/staging/v1/load_balancers/70/actions/change_protection", "/hcloud/staging/v1/load_balancers/71/actions/change_protection", `{"delete":false}`},
	}

	for _, tc := range dangerousCases {
		t.Run(tc.name, func(t *testing.T) {
			// 1. Project-wide hcloud:write MUST be refused.
			h.api.resetRequests()
			if rec := h.do(http.MethodPost, tc.inScope, writeTok, tc.body); rec.Code != http.StatusForbidden {
				t.Errorf("write grant allowed dangerous %s: status %d", tc.name, rec.Code)
			}
			if len(h.api.requests()) != 0 {
				t.Errorf("refused dangerous %s reached upstream", tc.name)
			}

			// 2. Labeled hcloud:dangerous allows in-scope resource, refuses out-of-scope resource.
			if rec := h.do(http.MethodPost, tc.inScope, dangerLabelTok, tc.body); rec.Code != http.StatusCreated {
				t.Errorf("labeled dangerous grant on in-scope %s = %d (%s), want 201", tc.name, rec.Code, rec.Body.String())
			}
			h.api.resetRequests()
			if rec := h.do(http.MethodPost, tc.outScope, dangerLabelTok, tc.body); rec.Code != http.StatusForbidden {
				t.Errorf("labeled dangerous grant on out-of-scope %s = %d, want 403", tc.name, rec.Code)
			}
			if len(h.api.nonPreflightRequests()) != 0 {
				t.Errorf("out-of-scope dangerous %s reached upstream", tc.name)
			}

			// 3. Project-wide hcloud:dangerous allows out-of-scope resource too.
			if rec := h.do(http.MethodPost, tc.outScope, dangerAllTok, tc.body); rec.Code != http.StatusCreated {
				t.Errorf("project-wide dangerous grant on %s = %d, want 201", tc.name, rec.Code)
			}
		})
	}

	// Verify hcloud:dangerous alone does NOT permit reads or normal writes.
	h.api.resetRequests()
	if rec := h.do(http.MethodGet, "/hcloud/staging/v1/servers", dangerAllTok, ""); rec.Code != http.StatusForbidden {
		t.Errorf("dangerous-only grant allowed GET /servers: %d", rec.Code)
	}
	if rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers/10/actions/poweroff", dangerAllTok, ""); rec.Code != http.StatusForbidden {
		t.Errorf("dangerous-only grant allowed poweroff: %d", rec.Code)
	}
	if len(h.api.requests()) != 0 {
		t.Errorf("dangerous-only disallowed requests reached upstream")
	}
}

func TestUnknownRoutesDuplicateJSONAndProjectIsolation(t *testing.T) {
	h := newTestHarness(t)
	stagingTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})
	prodTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "prod"})
	secretTok := "gwd_" + strings.Repeat("s", 43)

	// Unknown route & traversal refused.
	h.api.resetRequests()
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/hcloud/staging/v1/does_not_exist"},
		{http.MethodPost, "/hcloud/staging/v1/servers/10/actions/does_not_exist"},
		{http.MethodPatch, "/hcloud/staging/v1/servers/10"},
		{http.MethodGet, "/hcloud/staging/v1/servers/../volumes"},
		{http.MethodGet, "/hcloud/staging/v1/servers/10%2factions%2freset_password"},
		{http.MethodGet, "/hcloud/staging/v2/servers"},
	} {
		rec := h.do(tc.method, tc.path, stagingTok, "")
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusBadRequest {
			t.Errorf("%s %s = %d, want 403 or 400", tc.method, tc.path, rec.Code)
		}
	}
	if len(h.api.requests()) != 0 {
		t.Errorf("unknown/malformed routes reached upstream: %+v", h.api.requests())
	}

	// Duplicate JSON keys rejected before upstream.
	h.api.resetRequests()
	rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers", stagingTok, `{"name":"a","labels":{"env":"dev"},"labels":{"env":"prod"}}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("duplicate JSON key = %d, want 400", rec.Code)
	}
	if len(h.api.requests()) != 0 {
		t.Errorf("duplicate JSON key request reached upstream")
	}

	// Project A token is useless for project B (and vice versa).
	h.api.resetRequests()
	if rec := h.do(http.MethodGet, "/hcloud/prod/v1/servers", stagingTok, ""); rec.Code != http.StatusForbidden {
		t.Errorf("staging token on prod project = %d, want 403", rec.Code)
	}
	if rec := h.do(http.MethodGet, "/hcloud/staging/v1/servers", prodTok, ""); rec.Code != http.StatusForbidden {
		t.Errorf("prod token on staging project = %d, want 403", rec.Code)
	}
	// A token:use secret token is rejected on /hcloud/.
	if rec := h.do(http.MethodGet, "/hcloud/staging/v1/servers", secretTok, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("token:use token on /hcloud/ = %d, want 401", rec.Code)
	}
	if len(h.api.requests()) != 0 {
		t.Errorf("cross-project or wrong-kind token requests reached upstream")
	}
}

func TestRevocationMidRequest(t *testing.T) {
	h := newTestHarness(t)
	identity := h.auth.admit(t)
	ctx := t.Context()
	projectPair := credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"}
	project, err := approveAccess(h.svc, ctx, credservice.RequestAccessInput{Lifetime: "default", Identity: identity, Pairs: []credservice.PairInput{projectPair}})
	if err != nil || !project.GrantedImmediately {
		t.Fatalf("project grant: %+v, %v", project, err)
	}
	unrelated, err := approveAccess(h.svc, ctx, credservice.RequestAccessInput{Lifetime: "default", Identity: identity, Pairs: []credservice.PairInput{
		{Permission: "token:use", Target: "other-api@https://api.example.com"},
	}})
	if err != nil || !unrelated.GrantedImmediately || unrelated.SessionID != project.SessionID {
		t.Fatalf("unrelated grant: %+v, %v", unrelated, err)
	}
	tok := h.auth.bind(identity, projectPair)
	sessID, grantID := project.SessionID, project.GrantID

	// Block on the pre-flight GET /servers/10 until we revoke the grant;
	// verify the POST /servers/10/actions/poweroff NEVER reaches upstream.
	inPreflight := make(chan struct{})
	var once sync.Once
	h.api.mu.Lock()
	h.api.onRequest = func(r *http.Request, matched *MatchedRoute) {
		if r.Method == http.MethodGet && matched != nil && matched.Route.Template == "/servers/{id}" {
			once.Do(func() { close(inPreflight) })
			<-r.Context().Done()
		}
	}
	h.api.mu.Unlock()

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- h.do(http.MethodPost, "/hcloud/staging/v1/servers/10/actions/poweroff", tok, "")
	}()

	select {
	case <-inPreflight:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for pre-flight fetch")
	}

	if err := h.svc.RevokeGrant(context.Background(), sessID, grantID, "approver", nil); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}

	select {
	case rec := <-done:
		if rec.Code != http.StatusForbidden {
			t.Errorf("revoked mid-request status = %d, want 403", rec.Code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("revoked mid-request did not cancel promptly")
	}

	if _, live := h.svc.SessionLive(sessID); !live {
		t.Fatal("unrelated grant should keep the authority slot live")
	}

	if writes := h.api.nonPreflightRequests(); len(writes) != 0 {
		t.Errorf("POST reached upstream after mid-request revocation: %+v", writes)
	}

	// Subsequent call with revoked token fails immediately.
	if rec := h.do(http.MethodGet, "/hcloud/staging/v1/servers", tok, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("revoked token reuse = %d, want 401", rec.Code)
	}
}

func TestAuditLoggingNeverLeaksSecrets(t *testing.T) {
	h := newTestHarness(t)
	tok, sessID, grantID := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})
	h.api.seed("staging", "/servers", 10, "dev-server", nil, nil)
	rec := h.do(http.MethodGet, "/hcloud/staging/v1/servers/10", tok, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /servers/10 = %d, want 200", rec.Code)
	}

	// Verify audit logs include required metadata and NEVER leak any token.
	logs := h.logBuf.String()
	for _, want := range []string{sessID, grantID, `"project":"staging"`, `"route":"/servers/{id}"`, `"decision":"allow"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("audit log missing %s:\n%s", want, logs)
		}
	}
	for _, secret := range []string{tok, testStagingToken, testProdToken} {
		if strings.Contains(logs, secret) {
			t.Errorf("audit log leaked secret %q", secret)
		}
	}
}

type countingBodyReader struct {
	r     io.Reader
	readN atomic.Int64
}

func (c *countingBodyReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.readN.Add(int64(n))
	return n, err
}

func (c *countingBodyReader) Close() error { return nil }

func TestHCloudAuditOmitsUnconfirmedResourceID(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})
	const resourceID = "901234567890"
	rec := h.do(http.MethodGet, "/hcloud/staging/v1/servers/"+resourceID, tok, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing server status=%d, want 404", rec.Code)
	}
	got := h.logBuf.String()
	if strings.Contains(got, resourceID) || !strings.Contains(got, `"route":"/servers/{id}"`) {
		t.Fatalf("missing server audit = %s", got)
	}
}

func TestRequestBodyByteCap(t *testing.T) {
	if maxRequestBodyBytes != 64<<20 {
		t.Fatalf("maxRequestBodyBytes = %d, want %d", maxRequestBodyBytes, 64<<20)
	}

	h := newTestHarness(t)
	if h.proxy.maxBodyBytes != maxRequestBodyBytes {
		t.Fatalf("default Handler.maxBodyBytes = %d, want %d", h.proxy.maxBodyBytes, maxRequestBodyBytes)
	}

	tok, sessID, grantID := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})

	t.Run("exact_at_cap_forwarded", func(t *testing.T) {
		body := `{"name":"exact-cap-srv"}` + strings.Repeat(" ", 232)
		h.proxy.maxBodyBytes = int64(len(body))
		h.api.resetRequests()

		rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers", tok, body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("exact-at-cap POST = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		if writes := h.api.nonPreflightRequests(); len(writes) != 1 {
			t.Fatalf("expected 1 upstream POST, got %d", len(writes))
		}
	})

	t.Run("cap_plus_one_returns_413_and_logs_decision", func(t *testing.T) {
		const limit = 256
		h.proxy.maxBodyBytes = limit
		body := `{"name":"over-cap-srv"}` + strings.Repeat(" ", limit-len(`{"name":"over-cap-srv"}`)+1)
		if len(body) != limit+1 {
			t.Fatalf("test body len = %d, want %d", len(body), limit+1)
		}
		h.api.resetRequests()

		rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers", tok, body)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("cap+1 POST = %d (%s), want 413", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), ErrRequestBodyTooLarge.Error()) {
			t.Fatalf("413 body = %q, want %q", rec.Body.String(), ErrRequestBodyTooLarge.Error())
		}
		if got := h.api.requests(); len(got) != 0 {
			t.Fatalf("over-cap request reached upstream: %+v", got)
		}
		logs := h.logBuf.String()
		for _, want := range []string{
			`"msg":"hcloud_proxy_denied"`,
			sessID,
			grantID,
			`"project":"staging"`,
			`"route":"/servers"`,
			`"decision":"deny"`,
			`"reason":"` + DecisionReasonBodyTooLarge + `"`,
			`"status":413`,
		} {
			if !strings.Contains(logs, want) {
				t.Errorf("audit log missing %s:\n%s", want, logs)
			}
		}
	})

	t.Run("oversized_reader_not_drained_past_cap_plus_one", func(t *testing.T) {
		const limit = 512
		h.proxy.maxBodyBytes = limit
		h.api.resetRequests()

		huge := `{"name":"huge","user_data":"` + strings.Repeat("a", 4<<20) + `"}`
		cr := &countingBodyReader{r: strings.NewReader(huge)}
		req := httptest.NewRequest(http.MethodPost, "https://gateway.internal/hcloud/staging/v1/servers", cr)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		withRouterBodyCap(h.proxy, enrolled.WithTLSPeer(h.proxy)).ServeHTTP(rec, req)

		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("huge POST = %d (%s), want 413", rec.Code, rec.Body.String())
		}
		if readN := cr.readN.Load(); readN > limit+1 {
			t.Fatalf("proxy drained %d bytes from request body, exceeds cap+1 (%d)", readN, limit+1)
		}
		if got := h.api.requests(); len(got) != 0 {
			t.Fatalf("huge request reached upstream: %+v", got)
		}
	})

	t.Run("responses_larger_than_request_cap_stream_unbounded", func(t *testing.T) {
		h.proxy.maxBodyBytes = 64
		rec := h.do(http.MethodGet, "/hcloud/staging/v1/servers", tok, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /servers with tiny request cap = %d (%s), want 200", rec.Code, rec.Body.String())
		}
		if rec.Body.Len() <= 64 {
			t.Fatalf("expected response body > 64 bytes, got %d", rec.Body.Len())
		}
	})
}

func TestHandlerDoesNotDoubleWrapMaxBytesReader(t *testing.T) {
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})

	// Simulate the router owning the sole http.MaxBytesReader with a limit
	// higher than h.proxy.maxBodyBytes. If ServeHTTP wrapped r.Body a second
	// time at h.proxy.RequestBodyLimit(), this request would be rejected with 413.
	h.proxy.maxBodyBytes = 64
	body := `{"name":"single-wrap-srv"}` + strings.Repeat(" ", 54)
	if len(body) != 80 {
		t.Fatalf("body len = %d, want 80", len(body))
	}
	req := httptest.NewRequest(http.MethodPost, "https://gateway.internal/hcloud/staging/v1/servers", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	req.Body = http.MaxBytesReader(rec, req.Body, 128)
	enrolled.WithTLSPeer(h.proxy).ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("direct handler call with router-provided MaxBytesReader = %d (%q), want 201", rec.Code, rec.Body.String())
	}
}

func TestProjectedZoneResponseByteCap(t *testing.T) {
	if maxBufferedResponseBytes != 64<<20 {
		t.Fatalf("maxBufferedResponseBytes = %d, want %d", maxBufferedResponseBytes, 64<<20)
	}

	h := newTestHarness(t)
	if h.proxy.maxBufferedRespBytes != maxBufferedResponseBytes {
		t.Fatalf("default Handler.maxBufferedRespBytes = %d, want %d", h.proxy.maxBufferedRespBytes, maxBufferedResponseBytes)
	}

	matched, ok := defaultRouteMatcher.Match(APICloud, http.MethodGet, "/zones/example.com")
	if !ok {
		t.Fatal("failed to match GET /zones/example.com")
	}
	matched.Params[resolvedZoneParam] = "example.com"
	authRes := &hetznerpolicy.HetznerAuthResult{
		Client:    "agent-1",
		SessionID: "sess-zone-cap",
		GrantID:   "grant-zone-cap",
		Project:   "staging",
	}
	baseJSON := `{"zone":{"id":200,"name":"example.com","mode":"primary","status":"ok","ttl":3600,"labels":{"env":"dev"},"primary_nameservers":[]},"extra":"hidden"}`
	noopEnded := func() bool { return false }
	allowDisclosure := func() bool { return true }

	t.Run("exact_at_cap_projected", func(t *testing.T) {
		h.proxy.maxBufferedRespBytes = int64(len(baseJSON))
		rec := httptest.NewRecorder()
		resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}}
		h.proxy.serveProjectedZoneResponse(rec, resp, strings.NewReader(baseJSON), newResponseBudget(h.proxy.bufferedResponseLimit()), matched, authRes, noopEnded, allowDisclosure)
		if rec.Code != http.StatusOK {
			t.Fatalf("exact-at-cap projected zone = %d (%q), want 200", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "hidden") || !strings.Contains(rec.Body.String(), `"example.com"`) {
			t.Fatalf("unexpected projected body: %s", rec.Body.String())
		}
	})

	t.Run("cap_plus_one_returns_502_and_logs", func(t *testing.T) {
		limit := int64(len(baseJSON))
		h.proxy.maxBufferedRespBytes = limit
		over := baseJSON + " "
		if int64(len(over)) != limit+1 {
			t.Fatalf("len(over) = %d, want %d", len(over), limit+1)
		}
		rec := httptest.NewRecorder()
		resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}}
		h.proxy.serveProjectedZoneResponse(rec, resp, strings.NewReader(over), newResponseBudget(h.proxy.bufferedResponseLimit()), matched, authRes, noopEnded, allowDisclosure)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("cap+1 projected zone = %d (%q), want 502", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), ErrResponseBodyTooLarge.Error()) {
			t.Fatalf("502 body = %q, want %q", rec.Body.String(), ErrResponseBodyTooLarge.Error())
		}
		logs := h.logBuf.String()
		for _, want := range []string{
			`"msg":"hcloud_proxy_denied"`,
			authRes.SessionID,
			authRes.GrantID,
			`"reason":"` + DecisionReasonResponseTooLarge + `"`,
			`"status":502`,
		} {
			if !strings.Contains(logs, want) {
				t.Errorf("audit log missing %s:\n%s", want, logs)
			}
		}
	})

	t.Run("oversized_response_not_drained_past_cap_plus_one", func(t *testing.T) {
		const limit = 512
		h.proxy.maxBufferedRespBytes = limit
		huge := baseJSON + strings.Repeat(" ", 4<<20)
		cr := &countingBodyReader{r: strings.NewReader(huge)}
		rec := httptest.NewRecorder()
		resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}}
		h.proxy.serveProjectedZoneResponse(rec, resp, cr, newResponseBudget(h.proxy.bufferedResponseLimit()), matched, authRes, noopEnded, allowDisclosure)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("huge projected zone = %d (%q), want 502", rec.Code, rec.Body.String())
		}
		if readN := cr.readN.Load(); readN > limit+1 {
			t.Fatalf("projected zone read drained %d bytes, exceeds cap+1 (%d)", readN, limit+1)
		}
	})
}

func TestPolicyLookupResponseByteCap(t *testing.T) {
	var (
		mu             sync.Mutex
		resourceBody   string
		listPages      map[string]string
		mutationCalled atomic.Int32
	)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		resBody := resourceBody
		pageBody := listPages[r.URL.Query().Get("page")]
		mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/servers/10":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, resBody)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/images/1":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"image":{"id":1,"type":"system"}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/ssh_keys":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, pageBody)
		case r.Method == http.MethodPut && r.URL.Path == "/v1/servers/10":
			mutationCalled.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"server":{"id":10,"name":"renamed","labels":{"env":"dev"}}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/servers":
			mutationCalled.Add(1)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"server":{"id":11,"name":"created","labels":{"env":"dev"}}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":{"code":"not_found","message":"not found"}}`)
		}
	}))
	defer upstream.Close()
	upstreamCA := string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: upstream.Certificate().Raw,
	}))

	h := newTestHarness(t)
	h.proxy.CloseIdleConnections()
	h.proxy = NewHandler(
		h.auth,
		h.proxy.log,
		WithCloudBaseURL(upstream.URL+"/v1"),
		WithHetznerBaseURL(upstream.URL+"/v1"),
		WithUpstreamCA(upstreamCA),
	)
	t.Cleanup(h.proxy.CloseIdleConnections)

	tok, sessID, grantID := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"})

	t.Run("resource_lookup_cap_enforced", func(t *testing.T) {
		base := `{"server":{"id":10,"name":"dev-srv","labels":{"env":"dev"}}}`
		limit := int64(len(base))
		h.proxy.maxBufferedRespBytes = limit

		// Exact at cap succeeds.
		mu.Lock()
		resourceBody = base
		mu.Unlock()
		mutationCalled.Store(0)
		rec := h.do(http.MethodPut, "/hcloud/staging/v1/servers/10", tok, `{"name":"renamed"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("exact-at-cap resource lookup status = %d (%q), want 200", rec.Code, rec.Body.String())
		}
		if mutationCalled.Load() != 1 {
			t.Fatalf("mutationCalled = %d, want 1", mutationCalled.Load())
		}

		// Cap+1 fails with 502 ErrResponseBodyTooLarge and logs response_too_large.
		mu.Lock()
		resourceBody = base + " "
		mu.Unlock()
		mutationCalled.Store(0)
		rec = h.do(http.MethodPut, "/hcloud/staging/v1/servers/10", tok, `{"name":"renamed"}`)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("cap+1 resource lookup status = %d (%q), want 502", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), ErrResponseBodyTooLarge.Error()) {
			t.Fatalf("502 body = %q, want %q", rec.Body.String(), ErrResponseBodyTooLarge.Error())
		}
		if mutationCalled.Load() != 0 {
			t.Fatalf("over-cap resource lookup still dispatched mutation (%d)", mutationCalled.Load())
		}
		logs := h.logBuf.String()
		for _, want := range []string{
			`"msg":"hcloud_proxy_denied"`,
			sessID,
			grantID,
			`"reason":"` + DecisionReasonResponseTooLarge + `"`,
			`"status":502`,
		} {
			if !strings.Contains(logs, want) {
				t.Errorf("audit log missing %s:\n%s", want, logs)
			}
		}
	})

	t.Run("collection_lookup_single_and_multipage_cap_enforced", func(t *testing.T) {
		const imageResp = `{"image":{"id":1,"type":"system"}}`
		singlePage := `{"ssh_keys":[{"id":40,"name":"dev-key","labels":{"env":"dev"}}],"meta":{"pagination":{"page":1,"next_page":null,"last_page":1}}}`
		limit := int64(len(imageResp) + len(singlePage))
		h.proxy.maxBufferedRespBytes = limit

		createBody := `{"name":"new-srv","server_type":"cx22","image":1,"ssh_keys":["dev-key"],"labels":{"env":"dev"}}`

		// Exact at cap succeeds.
		mu.Lock()
		listPages = map[string]string{"1": singlePage}
		mu.Unlock()
		mutationCalled.Store(0)
		rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers", tok, createBody)
		if rec.Code != http.StatusCreated {
			t.Fatalf("exact-at-cap collection lookup status = %d (%q), want 201", rec.Code, rec.Body.String())
		}
		if mutationCalled.Load() != 1 {
			t.Fatalf("mutationCalled = %d, want 1", mutationCalled.Load())
		}

		// Cap+1 on page 1 fails with 502 and logs response_too_large.
		mu.Lock()
		listPages = map[string]string{"1": singlePage + " "}
		mu.Unlock()
		mutationCalled.Store(0)
		rec = h.do(http.MethodPost, "/hcloud/staging/v1/servers", tok, createBody)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("cap+1 collection lookup status = %d (%q), want 502", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), ErrResponseBodyTooLarge.Error()) {
			t.Fatalf("502 body = %q, want %q", rec.Body.String(), ErrResponseBodyTooLarge.Error())
		}
		if mutationCalled.Load() != 0 {
			t.Fatalf("over-cap collection lookup still dispatched mutation (%d)", mutationCalled.Load())
		}

		// Cumulative multi-page total exceeding cap also fails with 502.
		page1 := `{"ssh_keys":[{"id":40,"name":"dev-key","labels":{"env":"dev"}}],"meta":{"pagination":{"page":1,"next_page":2,"last_page":2}}}`
		page2 := `{"ssh_keys":[{"id":41,"name":"dev-key-2","labels":{"env":"dev"}}],"meta":{"pagination":{"page":2,"next_page":null,"last_page":2}}}`
		h.proxy.maxBufferedRespBytes = int64(len(imageResp) + len(page1) + len(page2) - 1)
		mu.Lock()
		listPages = map[string]string{"1": page1, "2": page2}
		mu.Unlock()
		mutationCalled.Store(0)
		rec = h.do(http.MethodPost, "/hcloud/staging/v1/servers", tok, createBody)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("multi-page over-cap collection lookup status = %d (%q), want 502", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), ErrResponseBodyTooLarge.Error()) {
			t.Fatalf("multi-page 502 body = %q, want %q", rec.Body.String(), ErrResponseBodyTooLarge.Error())
		}
		if mutationCalled.Load() != 0 {
			t.Fatalf("multi-page over-cap collection lookup still dispatched mutation (%d)", mutationCalled.Load())
		}
	})
}

// TestSharedRequestEvidenceBudget verifies that one per-request budget is
// shared across all pre-flight lookups and any record-scoped zone projection so
// multiple lookups that individually fit under the cap cannot together exceed it.
func TestSharedRequestEvidenceBudget(t *testing.T) {
	pad := strings.Repeat(" ", 400)
	imageBody := `{"image":{"id":1,"type":"system"}}` + pad
	sshKeysBody := `{"ssh_keys":[{"id":40,"name":"dev-key-1","labels":{"env":"dev"}}],"meta":{"pagination":{"page":1,"next_page":null,"last_page":1}}}` + pad
	zoneBody := `{"zone":{"id":200,"name":"example.com","mode":"primary","status":"ok","ttl":3600,"labels":{"env":"dev"},"primary_nameservers":[]}}` + pad

	var mutationCalled atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/images/1":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, imageBody)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/ssh_keys":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, sshKeysBody)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/servers":
			mutationCalled.Add(1)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"server":{"id":11,"name":"created","labels":{"env":"dev"}}}`)
		case r.Method == http.MethodGet && (r.URL.Path == "/v1/zones/example.com" || r.URL.Path == "/v1/zones/200"):
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, zoneBody)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":{"code":"not_found","message":"not found"}}`)
		}
	}))
	defer upstream.Close()
	upstreamCA := string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: upstream.Certificate().Raw,
	}))

	h := newTestHarness(t)
	h.proxy.CloseIdleConnections()
	h.proxy = NewHandler(
		h.auth,
		h.proxy.log,
		WithCloudBaseURL(upstream.URL+"/v1"),
		WithHetznerBaseURL(upstream.URL+"/v1"),
		WithUpstreamCA(upstreamCA),
	)
	t.Cleanup(h.proxy.CloseIdleConnections)

	tokMulti, _, _ := h.grantToken(
		credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
		credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com/www"},
	)
	tokDNS, _, _ := h.grantToken(credservice.PairInput{
		Permission: "hcloud:dns",
		Target:     "staging/example.com/www",
	})

	t.Run("multiple_preflight_lookups_share_budget", func(t *testing.T) {
		// Both GET /images/1 and GET /ssh_keys fit individually under limit,
		// but their combined retained evidence exceeds limit.
		total := int64(len(imageBody) + len(sshKeysBody))
		limit := int64(max(len(imageBody), len(sshKeysBody)) + 10)
		if limit >= total {
			t.Fatalf("bad test setup: limit %d >= total %d", limit, total)
		}
		h.proxy.maxBufferedRespBytes = limit
		mutationCalled.Store(0)

		createBody := `{"name":"new-srv","server_type":"cx22","image":1,"ssh_keys":["dev-key-1"],"labels":{"env":"dev"}}`
		rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers", tokMulti, createBody)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("combined lookups over shared budget status = %d (%q), want 502", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), ErrResponseBodyTooLarge.Error()) {
			t.Fatalf("502 body = %q, want %q", rec.Body.String(), ErrResponseBodyTooLarge.Error())
		}
		if mutationCalled.Load() != 0 {
			t.Fatalf("over-budget request dispatched mutation (%d)", mutationCalled.Load())
		}
	})

	t.Run("preflight_and_projected_zone_share_budget", func(t *testing.T) {
		// Pre-flight GET /zones/example.com and projected response GET /zones/example.com
		// each fit individually under limit, but together exceed it.
		limit := int64(len(zoneBody) + 10)
		if limit >= int64(2*len(zoneBody)) {
			t.Fatalf("bad test setup: limit %d >= 2*zoneBody %d", limit, 2*len(zoneBody))
		}
		h.proxy.maxBufferedRespBytes = limit

		rec := h.do(http.MethodGet, "/hcloud/staging/v1/zones/example.com", tokDNS, "")
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("preflight + projected zone over shared budget status = %d (%q), want 502", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), ErrResponseBodyTooLarge.Error()) {
			t.Fatalf("502 body = %q, want %q", rec.Body.String(), ErrResponseBodyTooLarge.Error())
		}
	})
}

// TestPreflightAndDeferredVerificationShareBudget verifies that pre-flight
// policy lookups and deferred post-dispatch verification share ONE per-request
// responseBudget (no fresh 64 MiB allowance for deferred verification).
func TestPreflightAndDeferredVerificationShareBudget(t *testing.T) {
	pad := strings.Repeat(" ", 400)
	serverBody := `{"server":{"id":10,"name":"web-1","labels":{"env":"dev"}}}` + pad

	var getCalls atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/servers/10":
			getCalls.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, serverBody)
		case r.Method == http.MethodPut && r.URL.Path == "/v1/servers/10":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"server":{"id":10,"name":"renamed","labels":{"env":"dev"}}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":{"code":"not_found","message":"not found"}}`)
		}
	}))
	defer upstream.Close()
	upstreamCA := string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: upstream.Certificate().Raw,
	}))

	h := newTestHarness(t)
	h.proxy.CloseIdleConnections()
	h.proxy = NewHandler(
		h.auth,
		h.proxy.log,
		WithCloudBaseURL(upstream.URL+"/v1"),
		WithHetznerBaseURL(upstream.URL+"/v1"),
		WithUpstreamCA(upstreamCA),
	)
	t.Cleanup(h.proxy.CloseIdleConnections)

	tok, _, _ := h.grantToken(credservice.PairInput{
		Permission: "hcloud:write",
		Target:     "staging[env=dev]",
	})

	t.Run("handler_preflight_plus_postcheck_exceeds_shared_budget", func(t *testing.T) {
		// Pre-flight GET /servers/10 and deferred post-dispatch GET /servers/10
		// each fit individually under limit, but together exceed it.
		limit := int64(len(serverBody) + 10)
		if limit >= int64(2*len(serverBody)) {
			t.Fatalf("bad test setup: limit %d >= 2*serverBody %d", limit, 2*len(serverBody))
		}
		h.proxy.maxBufferedRespBytes = limit
		getCalls.Store(0)

		rec := h.do(http.MethodPut, "/hcloud/staging/v1/servers/10", tok, `{"name":"renamed"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("mutation status = %d (%q), want 200", rec.Code, rec.Body.String())
		}
		if got := getCalls.Load(); got != 2 {
			t.Fatalf("expected 2 GET /servers/10 calls (preflight + postcheck), got %d", got)
		}
		logs := h.logBuf.String()
		if !strings.Contains(logs, `"msg":"hcloud_post_dispatch_scope_mismatch"`) ||
			!strings.Contains(logs, `"reason":"`+DecisionReasonResponseTooLarge+`"`) {
			t.Fatalf("expected post-dispatch scope mismatch with reason %q when shared budget is exceeded; logs:\n%s", DecisionReasonResponseTooLarge, logs)
		}
	})

	t.Run("shared_budget_returns_typed_error", func(t *testing.T) {
		// Neither response exceeds the budget on its own. The second
		// fetch must refuse the total with ErrResponseBodyTooLarge.
		const (
			limit            = 64 << 10
			preflightPayload = 40 << 10
			postcheckPayload = 30 << 10
		)
		var call atomic.Int32
		bigSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			n := call.Add(1)
			size := preflightPayload
			if n > 1 {
				size = postcheckPayload
			}
			_, _ = io.WriteString(w, `{"server":{"id":10,"labels":{"env":"dev"},"pad":"`)
			chunk := strings.Repeat("a", 64<<10)
			for rem := size; rem > 0; {
				writeN := min(rem, len(chunk))
				_, _ = io.WriteString(w, chunk[:writeN])
				rem -= writeN
			}
			_, _ = io.WriteString(w, `"}}`)
		}))
		defer bigSrv.Close()
		bigCA := string(pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: bigSrv.Certificate().Raw,
		}))
		ph := NewHandler(h.auth, nil, WithCloudBaseURL(bigSrv.URL+"/v1"), WithUpstreamCA(bigCA))
		ph.preflightContext = context.WithCancel
		defer ph.CloseIdleConnections()
		tr, err := ph.getTransport()
		if err != nil {
			t.Fatalf("getTransport: %v", err)
		}
		budget := newResponseBudget(limit)
		if _, err := ph.fetchResource(t.Context(), tr, bigSrv.URL+"/v1", "tok", "/servers", "10", "server", budget); err != nil {
			t.Fatalf("first fetch failed unexpectedly: %v", err)
		}
		_, err = ph.fetchResource(t.Context(), tr, bigSrv.URL+"/v1", "tok", "/servers", "10", "server", budget)
		if !errors.Is(err, ErrResponseBodyTooLarge) {
			t.Fatalf("second fetch on shared budget err = %v, want ErrResponseBodyTooLarge", err)
		}
	})
}

// measureProxyHeap samples the net live heap at a completed GC, rather
// than counting garbage allocated since that GC as retained memory.
func measureProxyHeap() (live, allocated uint64) {
	// The first collection moves sync.Pool entries to the victim cache.
	// The second clears that cache, including large JSON encoding buffers.
	runtime.GC()
	runtime.GC()
	samples := []metrics.Sample{{Name: "/gc/heap/live:bytes"}, {Name: "/gc/heap/allocs:bytes"}}
	metrics.Read(samples)
	return samples[0].Value.Uint64(), samples[1].Value.Uint64()
}

type gatedProxyResponse struct {
	*httptest.ResponseRecorder
	streaming chan struct{}
	release   <-chan struct{}
	first     sync.Once
}

func (w *gatedProxyResponse) Write(p []byte) (int, error) {
	n, err := w.ResponseRecorder.Write(p)
	w.first.Do(func() {
		close(w.streaming)
		<-w.release
	})
	return n, err
}

// TestRetainedMemoryNearBudgetCap verifies that streaming budget decoding
// avoids an extra ReadAll copy and that ServeHTTP drops temporary references
// (rawBody, forwardBody, evidence, preflightWatch zone names) before streaming
// the upstream response.
func TestRetainedMemoryNearBudgetCap(t *testing.T) {
	// This test runs serially in the package. Only the collections at
	// measurement points should update the live-heap sample.
	previousGC := debug.SetGCPercent(-1)
	t.Cleanup(func() { debug.SetGCPercent(previousGC) })

	t.Run("streaming_decode_avoids_readall_copy", func(t *testing.T) {
		const payloadSize = 16 << 20
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"server":{"id":10,"labels":{"env":"dev"},"pad":"`)
			chunk := strings.Repeat("x", 64<<10)
			for rem := payloadSize; rem > 0; {
				writeN := min(rem, len(chunk))
				_, _ = io.WriteString(w, chunk[:writeN])
				rem -= writeN
			}
			_, _ = io.WriteString(w, `"}}`)
		}))
		defer srv.Close()
		ca := string(pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: srv.Certificate().Raw,
		}))
		h := NewHandler(&testAuthorizer{}, nil, WithCloudBaseURL(srv.URL+"/v1"), WithUpstreamCA(ca))
		h.preflightContext = context.WithCancel
		defer h.CloseIdleConnections()
		tr, err := h.getTransport()
		if err != nil {
			t.Fatalf("getTransport: %v", err)
		}

		// Warm up transport/TLS pools before measuring.
		if _, err := h.fetchResource(t.Context(), tr, srv.URL+"/v1", "tok", "/servers", "10", "server", newResponseBudget(maxBufferedResponseBytes)); err != nil {
			t.Fatalf("warmup fetch: %v", err)
		}
		liveBefore, allocBefore := measureProxyHeap()

		obj, err := h.fetchResource(t.Context(), tr, srv.URL+"/v1", "tok", "/servers", "10", "server", newResponseBudget(maxBufferedResponseBytes))
		if err != nil {
			t.Fatalf("fetchResource: %v", err)
		}
		liveAfter, allocAfter := measureProxyHeap()
		runtime.KeepAlive(obj)

		// Without ReadAll, live retained heap for the decoded object is ~1x
		// payloadSize (16 MiB), and total allocations avoid the ~2x+ ReadAll
		// growth copy (keeping TotalAlloc well below 4.5x payloadSize, vs ~6x+
		// with ReadAll + json.Decoder.buf + decoded string).
		liveDelta := liveAfter - min(liveAfter, liveBefore)
		totalDelta := allocAfter - allocBefore
		t.Logf("16 MiB fetchResource: liveDelta=%.1f MiB totalDelta=%.1f MiB",
			float64(liveDelta)/(1<<20), float64(totalDelta)/(1<<20))
		if liveDelta > payloadSize*3/2 {
			t.Fatalf("live retained heap delta = %.1f MiB, want <= %.1f MiB",
				float64(liveDelta)/(1<<20), float64(payloadSize*3/2)/(1<<20))
		}
		if totalDelta > uint64(payloadSize)*13/2 {
			t.Fatalf("total allocations delta = %.1f MiB, want <= %.1f MiB (no ReadAll copy)",
				float64(totalDelta)/(1<<20), float64(payloadSize*13/2)/(1<<20))
		}
	})

	t.Run("drops_request_body_and_preflight_zones_before_streaming", func(t *testing.T) {
		const (
			bodyPadBytes = 12 << 20
			zoneCount    = 2000
		)
		// Build a multi-megabyte project zone list response for managed cert
		// pre-flight, plus a 12 MiB mutation request body.
		var zonePages [][]string
		for i := 0; i < zoneCount; i += 50 {
			var page []string
			for j := i; j < min(i+50, zoneCount); j++ {
				name := fmt.Sprintf("z-%04d.%s.%s.example.com", j, strings.Repeat("a", 50), strings.Repeat("b", 50))
				if j == 0 {
					name = "example.com"
				}
				page = append(page, fmt.Sprintf(`{"id":%d,"name":%q}`, j+1, name))
			}
			zonePages = append(zonePages, page)
		}

		releaseStream := make(chan struct{})
		upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/v1/zones":
				pageIdx := 1
				if p := r.URL.Query().Get("page"); p != "" {
					_, _ = fmt.Sscanf(p, "%d", &pageIdx)
				}
				if pageIdx < 1 || pageIdx > len(zonePages) {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				nextField := "null"
				if pageIdx < len(zonePages) {
					nextField = fmt.Sprintf("%d", pageIdx+1)
				}
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprintf(w, `{"zones":[%s],"meta":{"pagination":{"page":%d,"next_page":%s,"last_page":%d}}}`,
					strings.Join(zonePages[pageIdx-1], ","), pageIdx, nextField, len(zonePages))
			case r.Method == http.MethodPost && r.URL.Path == "/v1/certificates":
				_, _ = io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{"certificate":{"id":99}}`)
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
				<-releaseStream
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer upstream.Close()
		// Release the handler on every way out, before upstream.Close
		// (deferred earlier, so it runs later) waits for it.
		release := sync.OnceFunc(func() { close(releaseStream) })
		defer release()
		upstreamCA := string(pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: upstream.Certificate().Raw,
		}))

		h := newTestHarness(t)
		h.proxy.CloseIdleConnections()
		h.proxy = NewHandler(
			h.auth,
			nil,
			WithCloudBaseURL(upstream.URL+"/v1"),
			WithHetznerBaseURL(upstream.URL+"/v1"),
			WithUpstreamCA(upstreamCA),
		)
		h.proxy.preflightContext = context.WithCancel
		t.Cleanup(h.proxy.CloseIdleConnections)

		tok, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:write", Target: "staging"},
			credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com"},
		)

		// Stream a 12 MiB POST /certificates body through a pipe so req.Body
		// itself does not retain the payload after ServeHTTP reads it.
		pr, pw := io.Pipe()
		defer pr.Close()
		go func() {
			defer pw.Close()
			_, _ = io.WriteString(pw, `{"name":"`)
			chunk := strings.Repeat("c", 64<<10)
			for rem := bodyPadBytes; rem > 0; {
				n := min(rem, len(chunk))
				_, _ = io.WriteString(pw, chunk[:n])
				rem -= n
			}
			_, _ = io.WriteString(pw, `","type":"managed","domain_names":["app.example.com"]}`)
		}()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://gateway.internal/hcloud/staging/v1/certificates", pr)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")

		liveBefore, _ := measureProxyHeap()

		rec := &gatedProxyResponse{
			ResponseRecorder: httptest.NewRecorder(),
			streaming:        make(chan struct{}),
			release:          releaseStream,
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			enrolled.WithTLSPeer(h.proxy).ServeHTTP(rec, req)
		}()
		defer func() {
			release()
			_ = pr.Close()
			<-done
		}()

		select {
		case <-rec.streaming:
		case <-done:
			t.Fatalf("ServeHTTP returned early before upstream stream: status=%d body=%q", rec.Code, rec.Body.String())
		}
		// The downstream writer has received body bytes and holds the proxy
		// in the streaming loop while the upstream waits for release.
		liveDuring, _ := measureProxyHeap()
		release()
		<-done

		if rec.Code != http.StatusCreated {
			t.Fatalf("status = %d (%q), want 201", rec.Code, rec.Body.String())
		}
		retained := liveDuring - min(liveDuring, liveBefore)
		t.Logf("retained heap during response stream (12 MiB body + %d preflight zones): %.1f MiB",
			zoneCount, float64(retained)/(1<<20))
		// With rawBody, forwardBody, evidence, and preflightWatch zone names
		// dropped before streaming, live heap delta must be well below the
		// 12 MiB request body size (on pre-fix code, rawBody + forwardBody
		// remain pinned for >= 12 MiB).
		if retained > 6<<20 {
			t.Fatalf("retained heap during response stream = %.1f MiB, want <= 6.0 MiB (body/preflight references not dropped)",
				float64(retained)/(1<<20))
		}
	})
}

func TestHCloudAuditDecisionLogsOnlyKnownMethods(t *testing.T) {
	h := newTestHarness(t)
	const bearerMethod = "Bearer-ghp_SecretMethodToken1234567890"
	req := httptest.NewRequest(bearerMethod, "https://gateway.internal/hcloud/staging/v1/servers", nil)
	rec := httptest.NewRecorder()
	enrolled.WithTLSPeer(h.proxy).ServeHTTP(rec, req)
	logs := h.logBuf.String()
	if strings.Contains(logs, bearerMethod) {
		t.Fatalf("audit log leaked raw HTTP method %q:\n%s", bearerMethod, logs)
	}
	if !strings.Contains(logs, `"msg":"hcloud_proxy_denied"`) || !strings.Contains(logs, `"method":"other"`) {
		t.Fatalf("expected hcloud_proxy_denied with method=other, got:\n%s", logs)
	}
}

func TestHetznerDenialsOmitUnconfirmedProject(t *testing.T) {
	h := newTestHarness(t)
	token, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})
	const project = "unconfirmed-project"

	for _, tc := range []struct {
		name, path, token, reason string
		status                    int
	}{
		{name: "invalid path", path: "/v2/servers", reason: "invalid_path", status: http.StatusBadRequest},
		{name: "invalid query", path: "/v1/servers?a=%zz", reason: "invalid_query", status: http.StatusBadRequest},
		{name: "missing token", path: "/v1/servers", reason: "missing_token", status: http.StatusUnauthorized},
		{name: "invalid token", path: "/v1/servers", token: "gwh_" + strings.Repeat("B", 60), reason: "invalid_token", status: http.StatusUnauthorized},
		{name: "mismatch", path: "/v1/servers", token: token, reason: "project_mismatch", status: http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			log := auditlog.New(&out, 10)
			h.proxy.log = log
			rec := h.do(http.MethodGet, "/hcloud/"+project+tc.path, tc.token, "")
			got := out.String()
			if rec.Code != tc.status || strings.Contains(got, project) || !strings.Contains(got, `"reason":"`+tc.reason+`"`) {
				t.Fatalf("Hetzner denial status=%d audit=%s", rec.Code, got)
			}
			// Only a denial after a valid bearer enters the gateway log
			// window; anyone can cause the others.
			if inWindow := len(log.Window().Lines) != 0; inWindow != (tc.name == "mismatch") {
				t.Fatalf("Hetzner denial %q in the log window = %v", tc.reason, inWindow)
			}
			if tc.name == "mismatch" && !strings.Contains(got, `"approved_project":"staging"`) {
				t.Fatalf("mismatch lost the approved project: %s", got)
			}
		})
	}
}

func TestResetTransportsRebuildsTransport(t *testing.T) {
	p := NewHandler(nil, auditlog.New(io.Discard, 8))
	defer p.CloseIdleConnections()

	tr1, err := p.getTransport()
	if err != nil {
		t.Fatal(err)
	}
	p.ResetTransports()
	p.mu.Lock()
	cleared := p.transport == nil
	p.mu.Unlock()
	if !cleared {
		t.Fatal("ResetTransports did not clear cached transport")
	}
	tr2, err := p.getTransport()
	if err != nil {
		t.Fatal(err)
	}
	if tr2 == tr1 {
		t.Fatal("getTransport returned stale transport after ResetTransports")
	}
}

// approveAccess submits in and, when it needs a person, approves it as the
// fixture's approver, so the pairs end up as one grant like an instant one.
func approveAccess(svc *credservice.Manager, ctx context.Context, in credservice.RequestAccessInput) (*credservice.RequestAccessResult, error) {
	res, err := svc.RequestAccess(ctx, in)
	if err != nil || res.GrantedImmediately || res.Status != credservice.RequestPending {
		return res, err
	}
	view, err := svc.ApprovePageView(ctx, res.RequestID)
	if err != nil {
		return nil, err
	}
	approveCtx := credservice.WithApprovalTerms(credservice.WithRequestNonce(ctx, view.RequestNonce), view.Terms)
	approved, err := svc.ApproveRequest(approveCtx, res.RequestID, "approver", nil)
	if err != nil {
		return nil, err
	}
	res.GrantedImmediately = approved.Status == credservice.RequestApproved
	res.Status, res.GrantID, res.ExpiresAt = approved.Status, approved.GrantID, approved.ExpiresAt
	return res, nil
}
