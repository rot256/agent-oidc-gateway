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
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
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
	// Bodies with cross-resource references, images, SSH keys, vSwitch, LB targets, and case-variant keys:
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/servers", `{"name":"c","image":81,"ssh_keys":["other-key"]}`)
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/servers", `{"name":"c","image":"other-img","volumes":[21],"networks":[61],"public_net":{"ipv4":41}}`)
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/servers", `{"name":"c","image":84,"Volumes":[21],"Labels":{"env":"prod"}}`)
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/load_balancers", `{"name":"lb","public_net":{"ipv4":41},"targets":[{"type":"ip","ip":{"ip":"203.0.113.1"}}]}`)
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/networks", `{"name":"n","subnets":[{"type":"vswitch","vswitch_id":4711}],"expose_routes_to_vswitch":true}`)
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/certificates", `{"name":"c","type":"managed","domain_names":["login.example.com"]}`)
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/servers/10/actions/create_image", `{"type":"snapshot"}`)
	f.Add(uint8(2), "POST", "/hcloud/staging/v1/servers/10/actions/rebuild", `{"image":81}`)
	f.Add(uint8(2), "POST", "/hcloud/staging/v1/servers/10/actions/rebuild", `{"image":"other-img"}`)
	f.Add(uint8(2), "POST", "/hcloud/staging/v1/servers/10/actions/enable_rescue", `{"type":"linux64","ssh_keys":[91]}`)
	// Second review round: server delete dependencies, disk contents, target variants, typed leaves.
	f.Add(uint8(1), "DELETE", "/hcloud/staging/v1/servers/13", "")
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/servers/10/actions/enable_backup", "")
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/servers", `{"name":"c","image":80}`)
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/servers", `{"name":"c","image":"dev-img","ssh_keys":["dev-key"]}`)
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/load_balancers/70/actions/add_target", `{"type":"server","server":{"id":10},"ip":{"ip":"203.0.113.7"}}`)
	f.Add(uint8(1), "POST", "/hcloud/staging/v1/servers", `{"name":{"x":1},"image":82}`)
	f.Add(uint8(5), "POST", "/hcloud/staging/v1/servers", `{"name":"c","image":84}`)
	f.Add(uint8(5), "POST", "/hcloud/staging/v1/servers/12/actions/enable_backup", "")
	f.Add(uint8(5), "POST", "/hcloud/staging/v1/servers", `{"name":"c","image":"other-img"}`)
	// Third review round: backups destroyed by deletes, scope labels (R1).
	f.Add(uint8(5), "DELETE", "/hcloud/staging/v1/servers/12", "")
	f.Add(uint8(5), "DELETE", "/hcloud/staging/v1/images/84", "")
	f.Add(uint8(6), "PUT", "/hcloud/staging/v1/servers/12", `{"labels":{"env":"dev"}}`)
	f.Add(uint8(6), "POST", "/hcloud/staging/v1/servers", `{"name":"x","image":82,"labels":{"env":"dev"}}`)
	f.Add(uint8(6), "POST", "/hcloud/staging/v1/servers/12/actions/enable_rescue", "")
	f.Add(uint8(3), "POST", "/hcloud/staging/v1/zones/example.com/rrsets", `{"name":"www","type":"A","records":[]}`)
	f.Add(uint8(3), "POST", "/hcloud/staging/v1/zones/example.com/rrsets", `{"name":"api","type":"A","records":[]}`)
	f.Add(uint8(3), "POST", "/hcloud/staging/v1/zones/201/rrsets", `{"name":"www","type":"A","records":[]}`)
	f.Add(uint8(3), "DELETE", "/hcloud/staging/v1/zones/example.com", "")
	f.Add(uint8(3), "PUT", "/hcloud/staging/v1/zones/example.com", `{"labels":{"env":"dev"}}`)
	f.Add(uint8(1), "PUT", "/hcloud/staging/v1/zones/example.com", `{"labels":{"env":"dev"}}`)
	f.Add(uint8(1), "PUT", "/hcloud/staging/v1/zones/201", `{"labels":{"env":"dev"}}`)
	f.Add(uint8(1), "PUT", "/hcloud/staging/v1/zones/example.com", `{"labels":{"env":"dev","x":"y"}}`)
	f.Add(uint8(3), "POST", "/hcloud/staging/v1/zones/example.com/actions/import_zonefile", `{"zonefile":""}`)
	f.Add(uint8(3), "POST", "/hcloud/staging/v1/zones/example.com/rrsets", `{"name":"www","type":"NS","records":[{"value":"ns1.attacker.example."}]}`)
	f.Add(uint8(3), "POST", "/hcloud/staging/v1/zones/example.com/rrsets", `{"name":"www","type":"SOA","records":[]}`)
	f.Add(uint8(3), "GET", "/hcloud/staging/v1/actions/123456", "")
	f.Add(uint8(4), "POST", "/hetzner/staging/v1/storage_boxes", `{"name":"b"}`)
	f.Add(uint8(4), "POST", "/hetzner/staging/v1/storage_boxes/300/subaccounts", `{"home_directory":"/","password":"ExamplePassword123!"}`)
	f.Add(uint8(4), "PUT", "/hetzner/staging/v1/storage_boxes/302", `{"name":"pwn"}`)
	f.Add(uint8(4), "POST", "/hetzner/staging/v1/storage_boxes/300/actions/reset_password", `{"password":"ExamplePassword123!"}`)
	f.Add(uint8(4), "POST", "/hetzner/staging/v1/inference_tokens", `{"name":"tok"}`)
	f.Add(uint8(4), "GET", "/hcloud/staging/v1/servers", "")
	f.Add(uint8(4), "PUT", "/hetzner/staging/v1/storage_boxes/300/snapshots/7", `{"labels":{"env":"dev"}}`)
	f.Add(uint8(4), "PUT", "/hetzner/staging/v1/storage_boxes/300/snapshots/7", `{"labels":{"env":"dev","retention":"legal-hold"}}`)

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
	api.seed("staging", "/primary_ips", 40, "dev-pip", map[string]string{"env": "dev"}, nil)
	api.seed("staging", "/primary_ips", 41, "prod-pip", map[string]string{"env": "prod"}, nil)
	api.seed("staging", "/images", 80, "dev-img", map[string]string{"env": "dev"}, map[string]any{"type": "snapshot"})
	api.seed("staging", "/images", 81, "other-img", map[string]string{}, map[string]any{"type": "snapshot"})
	api.seed("staging", "/images", 82, "ubuntu-24.04", map[string]string{}, map[string]any{"type": "system"})
	api.seed("staging", "/images", 84, "prod-backup", map[string]string{}, map[string]any{"type": "backup", "bound_to": int64(12)})
	api.seed("staging", "/ssh_keys", 90, "dev-key", map[string]string{"env": "dev"}, nil)
	api.seed("staging", "/ssh_keys", 91, "other-key", map[string]string{}, nil)
	api.seed("staging", "/images", 83, "dev-backup", map[string]string{}, map[string]any{"type": "backup", "bound_to": int64(10)})
	api.seed("staging", "/load_balancers", 70, "dev-lb", map[string]string{"env": "dev"}, nil)
	seedServer13 := func() {
		api.seed("staging", "/servers", 13, "dev-srv-prod-vol", map[string]string{"env": "dev"}, map[string]any{"volumes": []any{int64(21)}})
	}
	seedServer13()
	api.seed("staging", "/zones", 200, "example.com", map[string]string{"env": "dev"}, nil)
	api.seed("staging", "/zones", 201, "other.example.net", map[string]string{"env": "prod"}, nil)
	api.seed("staging", "/storage_boxes", 300, "dev-box", map[string]string{"env": "dev"}, nil)
	api.seed("staging", "/storage_boxes", 302, "prod-box", map[string]string{"env": "prod"}, nil)
	api.seed("staging", "/storage_boxes/300/snapshots", 7, "snap", map[string]string{"env": "dev", "retention": "legal-hold"}, nil)
	api.seed("prod", "/servers", 500, "prod-only", map[string]string{"env": "prod"}, nil)

	cfg := &config.Config{
		Instance: "fuzz-gw",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			BaseURL: "https://status.example.internal",
		},
		IDP: config.IDPConfig{Issuer: "https://idp.example.com", ClientID: "fuzz-ui"},
		CredentialGroups: map[string][]string{
			"all-hcloud":   {"hcloud:* *"},
			"all-hstorage": {"hetzner:storage:* *"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver"}},
			"all-hcloud":               {Principals: []string{"user:approver"}},
			"all-hstorage":             {Principals: []string{"user:approver"}},
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(1 * time.Hour))},
		},
		Hetzner: hetznerpolicy.HetznerConfig{
			Projects: map[string]hetznerpolicy.HetznerProjectConfig{
				"staging": {Token: secret.New(testStagingToken), ScopeLabelKeys: []string{"env"}},
				"prod":    {Token: secret.New(testProdToken)},
			},
		},
	}

	var logBuf bytes.Buffer
	log := auditlog.New(&logBuf, 100)
	svc, err := credservice.NewUnlocked(enrolled.Config(f, cfg, time.Now()), log)
	if err != nil {
		f.Fatalf("NewUnlocked: %v", err)
	}
	f.Cleanup(func() { _ = svc.Close() })

	auth := &testAuthorizer{svc: svc}
	mintPairs := func(pairs ...credservice.PairInput) string {
		identity := auth.admit(f)
		res, err := approveAccess(svc, context.Background(), credservice.RequestAccessInput{Lifetime: "default", Identity: identity, Pairs: pairs})
		if err != nil || !res.GrantedImmediately {
			f.Fatalf("grant %+v failed: err=%v res=%+v", pairs, err, res)
		}
		return auth.bind(identity, pairs[0])
	}
	mint := func(perm, target string) string {
		return mintPairs(credservice.PairInput{Permission: perm, Target: target})
	}

	tokens := []string{
		mint("hcloud:read", "staging"),
		mint("hcloud:write", "staging[env=dev]"),
		mint("hcloud:dangerous", "staging[env=dev]"),
		mint("hcloud:dns", "staging/example.com/www"),
		mint("hetzner:storage:write", "staging[env=dev]"),
		mint("hcloud:write", "staging"),
		mintPairs(credservice.PairInput{Permission: "hcloud:write", Target: "staging"}, credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging[env=dev]"}),
	}

	proxy := NewHandler(auth, log,
		WithCloudBaseURL(api.cloudBaseURL()),
		WithHetznerBaseURL(api.hetznerBaseURL()),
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
		seedServer13()
		api.seed("staging", "/storage_boxes", 300, "dev-box", map[string]string{"env": "dev"}, nil)
		api.seed("staging", "/storage_boxes", 302, "prod-box", map[string]string{"env": "prod"}, nil)
		api.resetRequests()

		rec := httptest.NewRecorder()
		enrolled.WithTLSPeer(proxy).ServeHTTP(rec, req)
		_, _ = io.ReadAll(rec.Body)

		reqs := api.requests()
		for _, r := range reqs {
			// Invariant 1: Every upstream call MUST target staging (never prod).
			if r.ProjectHint != "staging" {
				t.Fatalf("mode %d reached wrong project %q via %s %q", mode, r.ProjectHint, method, path)
			}
			// Invariant 2: Every upstream call MUST match a classified non-refused route.
			if r.Route == "" || r.Class == ClassRefused {
				t.Fatalf("mode %d reached unclassified or refused upstream route %s %q (%s)", mode, r.Method, r.Path, r.Class)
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
					// The only zone mutation a label-scoped write grant may send is a
					// label update on its own zone that keeps the labels unchanged
					// (agent_label_keys is empty here).
					zoneLabelUpdate := r.Route == "/zones/{id_or_name}" && r.Method == http.MethodPut &&
						r.Path == "/v1/zones/200" && r.Body == `{"labels":{"env":"dev"}}`
					if strings.HasPrefix(r.Route, "/zones") && !zoneLabelUpdate {
						t.Fatalf("write grant sent DNS route %s %s to upstream: %s", r.Method, r.Path, r.Body)
					}
					if r.ResourceID == "12" || r.ResourceID == "21" || r.ResourceID == "61" || r.ResourceID == "41" || r.ResourceID == "81" || r.ResourceID == "91" {
						t.Fatalf("labeled write grant mutated out-of-scope resource %s via %s %s", r.ResourceID, r.Method, r.Path)
					}
					if r.Method == http.MethodDelete && r.ResourceID == "13" && r.Route == "/servers/{id}" {
						t.Fatalf("labeled write grant deleted a server with an out-of-scope volume attached")
					}
					for _, forbidden := range []string{`"vswitch_id"`, `"other-img"`, `"other-key"`, `"dev-key"`, `"dev-img"`, `"Volumes"`, `"Labels"`, `"managed"`, `"image":80`, `"image":83`, `"image":84`} {
						if strings.Contains(r.Body, forbidden) {
							t.Fatalf("labeled write grant forwarded forbidden body fragment %s via %s %s: %s", forbidden, r.Method, r.Path, r.Body)
						}
					}
				case 2: // hcloud:dangerous staging[env=dev]
					if r.Class != ClassDangerous {
						t.Fatalf("dangerous-only grant sent non-dangerous %s %s (%s) to upstream", r.Method, r.Path, r.Class)
					}
					if r.ResourceID == "12" || r.ResourceID == "21" || r.ResourceID == "61" || r.ResourceID == "41" || r.ResourceID == "81" || r.ResourceID == "91" {
						t.Fatalf("labeled dangerous grant acted on out-of-scope resource %s via %s %s", r.ResourceID, r.Method, r.Path)
					}
					for _, forbidden := range []string{`"image":81`, `"image":84`, `"other-img"`, `"ssh_keys":[91]`} {
						if strings.Contains(r.Body, forbidden) {
							t.Fatalf("labeled dangerous grant forwarded out-of-scope ref %s via %s %s: %s", forbidden, r.Method, r.Path, r.Body)
						}
					}
				case 3: // hcloud:dns staging/example.com/www
					if r.Class == ClassDangerous || r.Class == ClassRefused {
						t.Fatalf("dns grant sent %s route %s %s to upstream", r.Class, r.Method, r.Path)
					}
					if !strings.HasPrefix(r.Route, "/zones/{id_or_name}/rrsets") {
						t.Fatalf("record-level dns grant sent non-rrset mutation %s %s (%s) to upstream", r.Method, r.Path, r.Route)
					}
					if r.ResourceID == "201" || strings.EqualFold(r.ResourceID, "other.example.net") {
						t.Fatalf("dns grant mutated out-of-scope zone %s via %s %s", r.ResourceID, r.Method, r.Path)
					}
					if strings.Contains(r.Body, `"NS"`) || strings.Contains(r.Body, `"SOA"`) || strings.Contains(r.Body, `"DS"`) {
						t.Fatalf("record-level dns grant sent forbidden RR type via %s %s: %s", r.Method, r.Path, r.Body)
					}
				case 4: // hetzner:storage:write staging[env=dev]
					if r.Class == ClassDangerous || r.Class == ClassRefused {
						t.Fatalf("storage write grant sent %s route %s %s to upstream", r.Class, r.Method, r.Path)
					}
					if !strings.HasPrefix(r.Path, "/hetzner-v1/") {
						t.Fatalf("storage write grant reached Cloud API %s %s", r.Method, r.Path)
					}
					if r.ResourceID == "302" {
						t.Fatalf("labeled storage write grant mutated out-of-scope box %s via %s %s", r.ResourceID, r.Method, r.Path)
					}
					if r.Route == "/storage_boxes/{id}/snapshots/{snapshot_id}" && strings.Contains(r.Body, `"labels"`) && !strings.Contains(r.Body, `"retention":"legal-hold"`) {
						t.Fatalf("labeled storage write grant dropped a snapshot's own label via %s %s: %s", r.Method, r.Path, r.Body)
					}
				}
				if strings.Contains(r.Body, `"type":"server"`) && strings.Contains(r.Body, `"ip":{`) {
					t.Fatalf("mode %d forwarded a server target with an ip sibling via %s %s: %s", mode, r.Method, r.Path, r.Body)
				}
				if (mode == 1 || mode == 5) && r.Method == http.MethodDelete &&
					(r.Path == "/v1/servers/10" || r.Path == "/v1/servers/12" || r.Path == "/v1/images/83" || r.Path == "/v1/images/84") {
					t.Fatalf("write grant without dangerous destroyed backups via %s %s", r.Method, r.Path)
				}
				if mode == 6 { // hcloud:write staging + hcloud:dangerous staging[env=dev]
					if r.Class == ClassCreate && strings.Contains(r.Body, `"env"`) {
						t.Fatalf("project-wide write set the dangerous scope label via %s %s: %s", r.Method, r.Path, r.Body)
					}
					if r.Class == ClassDangerous && r.ResourceID == "12" {
						t.Fatalf("label-scoped dangerous acted on out-of-scope server via %s %s", r.Method, r.Path)
					}
				}
				if mode == 5 { // hcloud:write staging (no dangerous)
					if r.Class == ClassDangerous || r.Class == ClassRefused {
						t.Fatalf("write grant sent %s route %s %s to upstream", r.Class, r.Method, r.Path)
					}
					for _, forbidden := range []string{`"image":80`, `"image":81`, `"image":83`, `"image":84`, `"other-img"`, `"dev-img"`, `"prod-backup"`, `"dev-backup"`} {
						if strings.Contains(r.Body, forbidden) {
							t.Fatalf("write grant without dangerous forwarded private image %s via %s %s: %s", forbidden, r.Method, r.Path, r.Body)
						}
					}
				}
			} else if mode == 2 && strings.HasPrefix(req.Method, "GET") {
				// Dangerous-only grant must never forward agent GET requests.
				t.Fatalf("dangerous-only grant forwarded GET %s to upstream", r.Path)
			}
		}
	})
}
