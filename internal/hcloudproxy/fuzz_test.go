package hcloudproxy

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

// FuzzPolicyProxy fuzzes HTTP methods, paths, query strings, and JSON bodies
// across read-only, label-scoped write, and dangerous-scoped grants, asserting
// that NO request ever reaches the fake Hetzner API without a matching allow
// decision (and that disallowed mutations, out-of-scope resources, unknown
// routes, and cross-project requests never reach the fake API).
func FuzzPolicyProxy(f *testing.F) {
	f.Add(uint8(0), "GET", "/hcloud/staging/v1/servers", "")
	f.Add(uint8(0), "POST", "/hcloud/staging/v1/servers", `{"name":"x"}`)
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/servers", `{"name":"x","labels":{"env":"dev"}}`)
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/servers", `{"name":"x","labels":{"env":"prod"}}`)
	f.Add(uint8(1), "PUT", "/hcloud/staging/v1/servers/10", `{"labels":{}}`)
	f.Add(uint8(1), "PUT", "/hcloud/staging/v1/servers/12", `{"name":"pwn"}`)
	f.Add(uint8(1), "DELETE", "/hcloud/staging/v1/servers/12", "")
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/servers/10/actions/reset_password", "")
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/volumes/20/actions/attach", `{"server":12}`)
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/firewalls/50/actions/apply_to_resources", `{"apply_to":[{"type":"label_selector","label_selector":{"selector":"env!=prod"}}]}`)
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/servers/../volumes/20/actions/attach", `{"server":10}`)
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/servers/10%2factions%2freset_password", "")
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/zones/example.com/rrsets", `{"name":"www","type":"A"}`)
	f.Add(uint8(1), "GET", "/hcloud/prod/v1/servers", "")
	f.Add(uint8(2), "POST", "/hcloud/staging/v1/servers/12/actions/reset_password", "")
	f.Add(uint8(2), "POST", "/hcloud/staging/v1/servers/10/actions/reset_password", "")

	api := startFakeHetznerAPI(f, map[string]string{
		"staging": testStagingToken,
		"prod":    testProdToken,
	})
	api.seed("staging", "/servers", 10, "dev-srv", map[string]string{"env": "dev"}, nil)
	api.seed("staging", "/servers", 12, "prod-srv", map[string]string{"env": "prod"}, nil)
	api.seed("staging", "/volumes", 20, "dev-vol", map[string]string{"env": "dev"}, nil)
	api.seed("staging", "/volumes", 21, "prod-vol", map[string]string{"env": "prod"}, nil)
	api.seed("staging", "/firewalls", 50, "dev-fw", map[string]string{"env": "dev"}, nil)
	api.seed("staging", "/networks", 60, "dev-net", map[string]string{"env": "dev"}, nil)
	api.seed("staging", "/networks", 61, "prod-net", map[string]string{"env": "prod"}, nil)
	api.seed("prod", "/servers", 500, "prod-only", map[string]string{"env": "prod"}, nil)

	cfg := &config.Config{
		Instance: "fuzz-gw",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			BaseURL: "https://status.example.internal",
		},
		IDP: config.IDPConfig{Issuer: "https://idp.example.com", ClientID: "fuzz-ui"},
		CredentialGroups: map[string][]string{
			"all-hcloud": {"hcloud:* *"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver"}},
			"all-hcloud":               {None: true},
		},
		Lifetimes: config.LifetimesConfig{
			Access:        config.Duration(1 * time.Hour),
			RefreshWindow: config.Duration(2 * time.Hour),
			SessionIdle:   config.Duration(30 * time.Minute),
		},
		Hetzner: config.HetznerConfig{
			Projects: map[string]config.HetznerProjectConfig{
				"staging": {Token: testStagingToken},
				"prod":    {Token: testProdToken},
			},
		},
	}

	var logBuf bytes.Buffer
	log := auditlog.New(&logBuf, 100)
	svc, err := credservice.NewUnlocked(cfg, log)
	if err != nil {
		f.Fatalf("NewUnlocked: %v", err)
	}
	f.Cleanup(func() { _ = svc.Close() })

	mint := func(perm, target string) string {
		res, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{
			Client: "fuzz-agent",
			Pairs:  []credservice.PairInput{{Permission: perm, Target: target}},
		})
		if err != nil || len(res.Tokens) != 1 {
			f.Fatalf("mint %s %s failed: err=%v res=%+v", perm, target, err, res)
		}
		return res.Tokens[0].Token
	}

	tokens := []string{
		mint("hcloud:read", "staging"),
		mint("hcloud:write", "staging[env=dev]"),
		mint("hcloud:dangerous", "staging[env=dev]"),
	}

	proxy := NewHandler(svc, log,
		WithCloudBaseURL(api.cloudBaseURL()),
		WithUpstreamCA(api.caPEM),
	)
	f.Cleanup(proxy.CloseIdleConnections)

	f.Fuzz(func(t *testing.T, grantIdx uint8, method, path, body string) {
		// Sanitize method/path only enough to build a valid net/http request;
		// keep arbitrary paths, query strings, encodings, and bodies intact.
		if method == "" || strings.ContainsAny(method, " \t\r\n") {
			method = http.MethodGet
		}
		if !strings.HasPrefix(path, "/") {
			path = "/hcloud/staging/v1/" + path
		}
		if strings.ContainsAny(path, "\r\n") {
			return
		}
		req, err := http.NewRequest(method, "https://gateway.internal"+path, strings.NewReader(body))
		if err != nil {
			return
		}
		mode := int(grantIdx) % len(tokens)
		req.Header.Set("Authorization", "Bearer "+tokens[mode])

		// Keep resource 10 seeded in case a fuzz input deletes it.
		api.seed("staging", "/servers", 10, "dev-srv", map[string]string{"env": "dev"}, nil)
		api.seed("staging", "/servers", 12, "prod-srv", map[string]string{"env": "prod"}, nil)
		api.seed("staging", "/volumes", 20, "dev-vol", map[string]string{"env": "dev"}, nil)
		api.seed("staging", "/volumes", 21, "prod-vol", map[string]string{"env": "prod"}, nil)
		api.resetRequests()

		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, req)
		_, _ = io.ReadAll(rec.Body)

		reqs := api.requests()
		for _, r := range reqs {
			// Invariant 1: Every upstream call MUST target staging (never prod).
			if r.ProjectHint != "staging" {
				t.Fatalf("mode %d reached wrong project %q via %s %q", mode, r.ProjectHint, method, path)
			}
			// Invariant 2: Every upstream call MUST match a classified route.
			if r.Route == "" {
				t.Fatalf("mode %d reached unclassified upstream route %s %q", mode, r.Method, r.Path)
			}
			// Invariant 3: Check non-preflight (non-GET) mutations against grant mode.
			if r.Method != http.MethodGet {
				switch mode {
				case 0: // hcloud:read staging
					t.Fatalf("read-only grant sent mutation %s %s to upstream", r.Method, r.Path)
				case 1: // hcloud:write staging[env=dev]
					if r.Class == ClassDangerous || r.Class == ClassRefused {
						t.Fatalf("write grant sent %s route %s %s to upstream", r.Class, r.Method, r.Path)
					}
					if strings.HasPrefix(r.Route, "/zones") {
						t.Fatalf("write grant sent DNS route %s %s to upstream", r.Method, r.Path)
					}
					if r.ResourceID == "12" || r.ResourceID == "21" || r.ResourceID == "61" {
						t.Fatalf("labeled write grant mutated out-of-scope resource %s via %s %s", r.ResourceID, r.Method, r.Path)
					}
				case 2: // hcloud:dangerous staging[env=dev]
					if r.Class != ClassDangerous {
						t.Fatalf("dangerous-only grant sent non-dangerous %s %s (%s) to upstream", r.Method, r.Path, r.Class)
					}
					if r.ResourceID == "12" || r.ResourceID == "21" || r.ResourceID == "61" {
						t.Fatalf("labeled dangerous grant acted on out-of-scope resource %s via %s %s", r.ResourceID, r.Method, r.Path)
					}
				}
			} else if mode == 2 && strings.HasPrefix(req.Method, "GET") {
				// Dangerous-only grant must never forward agent GET requests.
				t.Fatalf("dangerous-only grant forwarded GET %s to upstream", r.Path)
			}
		}
	})
}
