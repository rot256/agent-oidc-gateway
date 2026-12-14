//go:build e2e

package e2e_test

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agenthttp"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/tcptest"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func TestHetznerProxyPaginationRateLimitAndDNSCase(t *testing.T) {
	var (
		rateLimitNext atomic.Int32
		zoneListCalls atomic.Int32
		certCreates   atomic.Int32
	)
	// Serve 60 zones (2 pages at per_page=50, 3 pages at per_page=25) with
	// target.example.com on page 2 (id=60). Enforce Hetzner's documented
	// lowercase DNS names and per_page <= 50 limit.
	cloud := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testProjectSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if rateLimitNext.Load() > 0 && rateLimitNext.Add(-1) >= 0 {
			w.Header().Set("RateLimit-Limit", "3600")
			w.Header().Set("RateLimit-Remaining", "0")
			w.Header().Set("RateLimit-Reset", "1734115200")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"code":"rate_limit_exceeded","message":"rate limit exceeded"}}`)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/zones":
			zoneListCalls.Add(1)
			page := 1
			if p, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && p > 0 {
				page = p
			}
			perPage := 25
			if raw := r.URL.Query().Get("per_page"); raw != "" {
				pp, err := strconv.Atoi(raw)
				if err != nil || pp < 1 || pp > 50 {
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = io.WriteString(w, `{"error":{"code":"invalid_input","message":"per_page must be 1..50"}}`)
					return
				}
				perPage = pp
			}
			const total = 60
			start := min((page-1)*perPage, total)
			end := min(start+perPage, total)
			zones := make([]map[string]any, 0, end-start)
			for i := start; i < end; i++ {
				name := fmt.Sprintf("zone-%02d.example.net", i+1)
				if i+1 == total {
					name = "target.example.com"
				}
				zones = append(zones, map[string]any{"id": i + 1, "name": name, "labels": map[string]any{}})
			}
			lastPage := (total + perPage - 1) / perPage
			var nextPage, prevPage any
			if page < lastPage {
				nextPage = page + 1
			}
			if page > 1 {
				prevPage = page - 1
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"zones": zones,
				"meta": map[string]any{
					"pagination": map[string]any{
						"page":          page,
						"per_page":      perPage,
						"previous_page": prevPage,
						"next_page":     nextPage,
						"last_page":     lastPage,
						"total_entries": total,
					},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/zones/target.example.com":
			_, _ = io.WriteString(w, `{"zone":{"id":60,"name":"target.example.com","labels":{}}}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/zones/"):
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":{"code":"not_found","message":"zone not found"}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/certificates":
			certCreates.Add(1)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"certificate":{"id":900,"name":"cert-1","type":"managed","domain_names":["app.target.example.com"]}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":{"code":"not_found","message":"not found"}}`)
		}
	}))
	t.Cleanup(cloud.Close)

	upstreamCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cloud.Certificate().Raw}))
	now := time.Now()
	ttl := config.Duration(10 * time.Minute)
	cfg := enrolled.Config(t, &config.Config{
		Instance:  "hetzner-e2e",
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}, DerivedTTL: &ttl},
		Hetzner: hetznerpolicy.HetznerConfig{
			Projects: map[string]hetznerpolicy.HetznerProjectConfig{
				"fixture": {Token: secret.New(testProjectSecret), ScopeLabelKeys: []string{"env"}},
			},
		},
		CredentialGroups: map[string][]string{
			"hetzner": {
				"hcloud:read fixture",
				"hcloud:write fixture[env=dev]",
				"hcloud:dns fixture/target.example.com",
			},
		},
		Access: map[string]*config.AccessEntry{
			"hetzner":                {Principals: []string{"user:approver"}},
			config.BuiltinPermRevoke: {Principals: []string{"user:approver"}},
		},
	}, now)
	logBuf := &syncBuffer{}
	log := auditlog.New(logBuf, 50)
	svc, err := credservice.NewUnlocked(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	h := agenthttp.New(svc, log,
		hcloudproxy.WithCloudBaseURL(cloud.URL+"/v1"),
		hcloudproxy.WithHetznerBaseURL(cloud.URL+"/v1"),
		hcloudproxy.WithUpstreamCA(upstreamCA),
	)
	t.Cleanup(func() {
		_ = svc.Close()
		h.CloseIdleConnections()
	})
	pki := newE2EPKI(t, t.TempDir())
	ln, err := tlsutil.WrapAgent(tcptest.Listen(t), pki.leafCert, svc.AgentTLSOptions())
	if err != nil {
		t.Fatal(err)
	}
	server := agenthttp.NewServer(h)
	go func() { _ = server.Serve(ln) }()
	t.Cleanup(func() { _ = server.Close() })

	origin := "https://" + ln.Addr().String()
	gw := lifecycle{pki: pki, agentOrigin: origin}
	plainClient := gw.agent(t, nil)
	_, leaf := gw.enroll(t, plainClient, enrolled.Token)
	agentClient := gw.agent(t, leaf)

	grantPairs := func(pairs ...credservice.PairInput) {
		t.Helper()
		var sub struct {
			RequestID string `json:"request_id"`
		}
		gw.expect(t, agentClient, "/gw/v1/requests", "", map[string]any{"pairs": pairs}, http.StatusOK, &sub)
		view, err := svc.ApprovePageView(t.Context(), sub.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		ctx := credservice.WithApprovalTerms(credservice.WithRequestNonce(t.Context(), view.RequestNonce), view.Terms)
		if _, err := svc.ApproveRequest(ctx, sub.RequestID, "approver", nil); err != nil {
			t.Fatal(err)
		}
	}
	issueBearer := func() string {
		t.Helper()
		var out struct {
			Token string `json:"token"`
		}
		gw.expect(t, agentClient, bearerRoute, "", map[string]string{"audience": "hetzner/fixture"}, http.StatusOK, &out)
		return out.Token
	}

	grantPairs(credservice.PairInput{Permission: "hcloud:dns", Target: "fixture/target.example.com"})
	tok := issueBearer()

	doHCloud := func(method, path, body string) (*http.Response, []byte) {
		t.Helper()
		var rdr io.Reader = http.NoBody
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(t.Context(), method, origin+"/hcloud/fixture/v1"+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := plainClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return resp, raw
	}

	// 1. Mixed-case DNS zone under DNS-only grant is rejected cleanly as 400
	// invalid_request rather than hitting Hetzner and turning 404 into 403.
	resp, raw := doHCloud(http.MethodGet, "/zones/Target.Example.COM", "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("mixed-case GET /zones/Target.Example.COM = %d (%s), want 400", resp.StatusCode, raw)
	}
	resp, raw = doHCloud(http.MethodPost, "/zones/target.example.com/rrsets", `{"name":"WWW","type":"A","records":[{"value":"198.51.100.1"}]}`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("mixed-case POST rrsets = %d (%s), want 400", resp.StatusCode, raw)
	}
	// Lowercase zone succeeds.
	resp, raw = doHCloud(http.MethodGet, "/zones/target.example.com", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lowercase GET /zones/target.example.com = %d (%s), want 200", resp.StatusCode, raw)
	}

	// 2. Preflight pagination across 2 pages (>50 zones): finds target.example.com on page 2.
	grantPairs(credservice.PairInput{Permission: "hcloud:write", Target: "fixture[env=dev]"})
	resp, raw = doHCloud(http.MethodPost, "/certificates", `{"name":"cert-1","type":"managed","domain_names":["app.target.example.com"]}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("paginated preflight create certificate = %d (%s), want 201", resp.StatusCode, raw)
	}
	if got := zoneListCalls.Load(); got != 2 {
		t.Fatalf("expected 2 paginated preflight /v1/zones calls, got %d", got)
	}
	if certCreates.Load() != 1 {
		t.Fatalf("expected 1 upstream certificate create, got %d", certCreates.Load())
	}

	// 3. Preflight 429 surfaces as 429 with RateLimit-* headers and rate_limit_exceeded.
	rateLimitNext.Store(1)
	resp, raw = doHCloud(http.MethodPost, "/certificates", `{"name":"cert-2","type":"managed","domain_names":["app.target.example.com"]}`)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("preflight 429 status = %d (%s), want 429", resp.StatusCode, raw)
	}
	if resp.Header.Get("RateLimit-Limit") != "3600" || resp.Header.Get("RateLimit-Remaining") != "0" || resp.Header.Get("RateLimit-Reset") != "1734115200" {
		t.Fatalf("missing RateLimit-* headers: %v", resp.Header)
	}
	if !strings.Contains(string(raw), `"rate_limit_exceeded"`) {
		t.Fatalf("unexpected 429 body: %s", raw)
	}

	// 4. Forwarded paginated list reads across 3 pages at per_page=25 under hcloud:read.
	grantPairs(credservice.PairInput{Permission: "hcloud:read", Target: "fixture"})
	var seen int
	for page := 1; page <= 3; page++ {
		resp, raw = doHCloud(http.MethodGet, fmt.Sprintf("/zones?page=%d&per_page=25", page), "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("forwarded page %d = %d (%s), want 200", page, resp.StatusCode, raw)
		}
		var out struct {
			Zones []map[string]any `json:"zones"`
			Meta  struct {
				Pagination struct {
					Page         int  `json:"page"`
					NextPage     *int `json:"next_page"`
					LastPage     int  `json:"last_page"`
					TotalEntries int  `json:"total_entries"`
				} `json:"pagination"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode page %d: %v", page, err)
		}
		if out.Meta.Pagination.Page != page || out.Meta.Pagination.LastPage != 3 || out.Meta.Pagination.TotalEntries != 60 {
			t.Fatalf("unexpected pagination meta on page %d: %+v", page, out.Meta.Pagination)
		}
		seen += len(out.Zones)
	}
	if seen != 60 {
		t.Fatalf("forwarded paginated reads returned %d zones, want 60", seen)
	}
}

// TestHetznerSkillProdExampleWithStandingStaging verifies the Hetzner skill's
// production workflow when staging has standing read access: bare gw hcloud
// refuses because prod and staging compete, whereas setting GW_HCLOUD_PROJECT
// launches hcloud targeting the selected project.
func TestHetznerSkillProdExampleWithStandingStaging(t *testing.T) {
	root := t.TempDir()
	gwBin := buildRunGW(t, root)
	now := time.Now()
	ttl := config.Duration(10 * time.Minute)
	cfg := enrolled.Config(t, &config.Config{
		Instance:  "hetzner-skill-e2e",
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}, DerivedTTL: &ttl},
		Hetzner: hetznerpolicy.HetznerConfig{
			Projects: map[string]hetznerpolicy.HetznerProjectConfig{
				"staging": {Token: secret.New("staging-token")},
				"prod":    {Token: secret.New("prod-token")},
			},
		},
		CredentialGroups: map[string][]string{
			"staging-read": {"hcloud:read staging"},
			"prod-read":    {"hcloud:read prod"},
		},
		Access: map[string]*config.AccessEntry{
			"staging-read":           {None: true},
			"prod-read":              {Principals: []string{"user:approver"}},
			config.BuiltinPermRevoke: {Principals: []string{"user:approver"}},
		},
	}, now)
	log := auditlog.New(&syncBuffer{}, 50)
	svc, err := credservice.NewUnlocked(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	h := agenthttp.New(svc, log)
	t.Cleanup(func() {
		_ = svc.Close()
		h.CloseIdleConnections()
	})
	pki := newE2EPKI(t, t.TempDir())
	ln, err := tlsutil.WrapAgent(tcptest.Listen(t), pki.leafCert, svc.AgentTLSOptions())
	if err != nil {
		t.Fatal(err)
	}
	server := agenthttp.NewServer(h)
	go func() { _ = server.Serve(ln) }()
	t.Cleanup(func() { _ = server.Close() })

	origin := "https://" + ln.Addr().String()
	work := filepath.Join(root, "work")
	gwDir := filepath.Join(root, "gwdir")
	binDir := filepath.Join(root, "bin")
	for _, dir := range []string{work, gwDir, binDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	fakeHCloud := filepath.Join(binDir, "hcloud")
	if err := os.WriteFile(fakeHCloud, []byte("#!/bin/sh\nprintf 'launched:%s\\n' \"$HCLOUD_ENDPOINT\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	baseEnv := []string{
		"PATH=" + binDir + ":/usr/bin:/bin",
		"HOME=" + root,
		"GW_DIR=" + gwDir,
		"GW_ORIGIN=" + origin,
		"GW_SERVER_CERT=" + pki.leafCertFn,
		"GW_CA_FILE=" + pki.caFile,
	}

	initRes := runCommand(t, work, append(append([]string(nil), baseEnv...), "GW_CLIENT_TOKEN="+enrolled.Token), gwBin, "init")
	if initRes.code != 0 {
		t.Fatalf("gw init failed: %d %q %q", initRes.code, initRes.out, initRes.err)
	}
	addRes := runCommand(t, work, baseEnv, gwBin, "add", "hcloud:read=prod")
	if addRes.code != 10 {
		t.Fatalf("gw add failed: %d %q %q", addRes.code, addRes.out, addRes.err)
	}
	var reqID string
	for line := range strings.SplitSeq(addRes.out, "\n") {
		if id, ok := strings.CutPrefix(strings.TrimSpace(line), "request_id: "); ok {
			reqID = id
		}
	}
	if reqID == "" {
		t.Fatalf("gw add output missing request_id: %q", addRes.out)
	}
	view, err := svc.ApprovePageView(t.Context(), reqID)
	if err != nil {
		t.Fatal(err)
	}
	ctx := credservice.WithApprovalTerms(credservice.WithRequestNonce(t.Context(), view.RequestNonce), view.Terms)
	if _, err := svc.ApproveRequest(ctx, reqID, "approver", nil); err != nil {
		t.Fatal(err)
	}
	waitRes := runCommand(t, work, baseEnv, gwBin, "wait")
	if waitRes.code != 0 {
		t.Fatalf("gw wait failed: %d %q %q", waitRes.code, waitRes.out, waitRes.err)
	}

	// Without GW_HCLOUD_PROJECT, staging (standing) and prod (approved) compete.
	bare := runCommand(t, work, baseEnv, gwBin, "hcloud", "server", "list")
	if bare.code != 2 || !strings.Contains(bare.err, "GW_HCLOUD_PROJECT") || !strings.Contains(bare.err, "prod, staging") || strings.Contains(bare.out, "launched:") {
		t.Fatalf("expected exit 2 naming GW_HCLOUD_PROJECT (prod, staging), got code=%d out=%q err=%q", bare.code, bare.out, bare.err)
	}

	// With GW_HCLOUD_PROJECT=prod (as documented in hetzner.md), hcloud runs against prod.
	selected := runCommand(t, work, append(append([]string(nil), baseEnv...), "GW_HCLOUD_PROJECT=prod"), gwBin, "hcloud", "server", "list")
	if selected.code != 0 || !strings.Contains(selected.out, "launched:"+origin+"/hcloud/prod/v1") {
		t.Fatalf("expected hcloud launch against prod, got code=%d out=%q err=%q", selected.code, selected.out, selected.err)
	}
}
