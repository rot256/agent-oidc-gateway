package credservice

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// requireNeed fails unless the 403 grant_missing body names exactly need.
func requireNeed(t *testing.T, body, need string) {
	t.Helper()
	if !strings.Contains(body, `"code":"grant_missing"`) || !strings.Contains(body, `"need":[`+need+`]`) {
		t.Fatalf("body %s\nwant need [%s]", body, need)
	}
}

// A missing raw secret carries a redemption budget only when the access
// entry that would grant it configures one, and then that entry's cap; a
// raw secret no rule covers is marked refused, with no budget.
func TestRawNeedCarriesBudgetAndRefusal(t *testing.T) {
	cfg := rawConfig()
	cfg.Secrets["vault"] = secretpolicy.SecretConfig{Raw: true, Value: secret.New("vault-canary")}
	cfg.Secrets["manual"] = secretpolicy.SecretConfig{Raw: true, Value: secret.New("manual-canary")}
	cfg.CredentialGroups["raw-manual"] = []string{"token:raw manual"}
	cfg.Access["raw-manual"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}
	m := newConcManager(t, cfg)
	p, _ := enrollTestPeer(t, m)
	redeem := func(name string) string {
		r := control(m, t.Context(), p, http.MethodPost, routeRawRedeem,
			`{"items":[{"secret":"`+name+`","max_value_bytes":32}],"available_value_bytes":32}`)
		if r.Code != http.StatusForbidden {
			t.Fatalf("redeem %s = %d %s, want 403", name, r.Code, r.Body)
		}
		return r.Body.String()
	}
	requireNeed(t, redeem("deploy"), `{"permission":"token:raw","target":"deploy","max_redemptions":8}`)
	requireNeed(t, redeem("manual"), `{"permission":"token:raw","target":"manual"}`)
	requireNeed(t, redeem("vault"), `{"permission":"token:raw","target":"vault","refused":true}`)
}

// A raw secret both an approval-free entry (cap 8) and an entry with
// approvers (cap 3) cover is named with the approval-free entry's cap, the
// one that grants it at once; before, gw was told the smaller cap 3, which
// the approval-free entry also admits, so the agent got fewer redemptions
// than policy gives it without asking.
func TestRawNeedUsesCapOfGrantingEntry(t *testing.T) {
	cfg := rawConfig()
	cfg.CredentialGroups["raw-manual"] = []string{"token:raw deploy"}
	cfg.Access["raw-manual"] = &config.AccessEntry{Principals: []string{"user:approver-1"}, MaxRedemptions: new(int32(3))}
	m := newConcManager(t, cfg)
	p, _ := enrollTestPeer(t, m)
	r := control(m, t.Context(), p, http.MethodPost, routeRawRedeem,
		`{"items":[{"secret":"deploy","max_value_bytes":32}],"available_value_bytes":32}`)
	if r.Code != http.StatusForbidden {
		t.Fatalf("redeem deploy = %d %s, want 403", r.Code, r.Body)
	}
	requireNeed(t, r.Body.String(), `{"permission":"token:raw","target":"deploy","max_redemptions":8}`)
}

// A raw request without a budget, which only budgeted rules could approve,
// names the same secret with the configured cap as the allowed alternative
// instead of claiming no allowed pair serves the purpose.
func TestUnbudgetedRawRequestNamesBudgetedAlternative(t *testing.T) {
	m := newConcManager(t, rawConfig())
	p, _ := enrollTestPeer(t, m)
	r := control(m, t.Context(), p, http.MethodPost, routeRequests, `{"pairs":[{"permission":"token:raw","target":"deploy"}]}`)
	body := r.Body.String()
	if r.Code != http.StatusForbidden ||
		!strings.Contains(body, `"alternative":{"permission":"token:raw","target":"deploy","max_redemptions":8}`) ||
		strings.Contains(body, "no allowed pair") {
		t.Fatalf("unbudgeted raw request = %d %s, want the budgeted pair as alternative", r.Code, body)
	}
}

// A forwarded token no rule covers is marked refused in the bearer error.
func TestBearerNeedMarksRefusedPair(t *testing.T) {
	cfg := concConfig(t)
	delete(cfg.CredentialGroups, "secrets")
	delete(cfg.Access, "secrets")
	m := newConcManager(t, cfg)
	p, _ := enrollTestPeer(t, m)
	r := control(m, t.Context(), p, http.MethodPost, routeBearers, `{"audience":"token/`+concSecret+`@`+concSecretDest+`"}`)
	if r.Code != http.StatusForbidden {
		t.Fatalf("bearer without grant = %d %s, want 403", r.Code, r.Body)
	}
	requireNeed(t, r.Body.String(), `{"permission":"token:use","target":"`+concSecret+`@`+concSecretDest+`","refused":true}`)
}

// An AWS template no rule covers is marked refused in the credentials
// error, keeping the source address it was asked for.
func TestAWSNeedMarksRefusedPair(t *testing.T) {
	cfg := concConfig(t)
	cfg.AWS = aws.Config{
		Region: "us-east-1", STSEndpointURL: "https://sts.example.invalid", AccessKeyID: "fixture-issuer-key", SecretAccessKey: secret.New("fixture-issuer-secret"),
		Templates: map[string]aws.Template{"unruled": {
			RoleARN: awsTestRoleARN, SessionPolicy: awsTestPolicy, ExternalID: "external-fixture",
			SourceIPs: []string{"93.184.216.0/24"}, AllowedRegions: []string{"us-east-1"},
		}},
	}
	m := newConcManager(t, cfg)
	p, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token)
	r := control(m, t.Context(), p, http.MethodPost, routeAWSCredentials, `{"target":"unruled","source_ip":"93.184.216.10"}`)
	if r.Code != http.StatusForbidden {
		t.Fatalf("AWS credentials without grant = %d %s, want 403", r.Code, r.Body)
	}
	requireNeed(t, r.Body.String(), `{"permission":"aws:assume","target":"unruled","source_ip":"93.184.216.10","refused":true}`)
}

// The capabilities listing marks each reachable AWS template and Hetzner
// project whose whole-target permission policy refuses, while filtering out
// completely unreachable templates and projects for this client.
func TestCapabilitiesMarkRefusedTemplatesAndProjects(t *testing.T) {
	cfg := concConfig(t)
	template := aws.Template{
		RoleARN: awsTestRoleARN, SessionPolicy: awsTestPolicy, ExternalID: "external-fixture",
		SourceIPs: []string{"93.184.216.0/24"}, AllowedRegions: []string{"us-east-1"},
	}
	cfg.AWS = aws.Config{
		Region: "us-east-1", STSEndpointURL: "https://sts.example.invalid", AccessKeyID: "fixture-issuer-key", SecretAccessKey: secret.New("fixture-issuer-secret"),
		Templates: map[string]aws.Template{"ruled": template, "scoped": template, "unruled": template},
	}
	cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{
		"cloud": {Token: secret.New("cloud-key")}, "storage": {Token: secret.New("storage-key")}, "unruled": {Token: secret.New("other-key")},
	}
	cfg.CredentialGroups["cloud-ops"] = []string{
		"aws:assume ruled",
		"aws:assume scoped@arn:aws:s3:::bucket/obj",
		"hcloud:read cloud",
		"hetzner:storage:read storage",
	}
	cfg.Access["cloud-ops"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}
	m := newConcManager(t, cfg)
	p, _ := enrollTestPeer(t, m)
	r := control(m, t.Context(), p, http.MethodGet, routeCapabilities, "")
	type entry struct {
		Name           string   `json:"name"`
		Refused        bool     `json:"refused"`
		AllowedTargets []string `json:"allowed_targets"`
	}
	type project struct {
		Name    string   `json:"name"`
		Refused []string `json:"refused_permissions"`
	}
	var caps struct {
		AWSTemplates    []entry   `json:"aws_templates"`
		HetznerProjects []project `json:"hetzner_projects"`
	}
	if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &caps) != nil {
		t.Fatalf("capabilities = %d %s", r.Code, r.Body)
	}
	refused := map[string]bool{}
	allowedTargets := map[string][]string{}
	for _, tmpl := range caps.AWSTemplates {
		refused["aws/"+tmpl.Name] = tmpl.Refused
		allowedTargets["aws/"+tmpl.Name] = tmpl.AllowedTargets
	}
	want := map[string]bool{"aws/ruled": false, "aws/scoped": true}
	if !maps.Equal(refused, want) {
		t.Fatalf("refused = %v, want %v", refused, want)
	}
	if !slices.Equal(allowedTargets["aws/scoped"], []string{"scoped@arn:aws:s3:::bucket/obj"}) {
		t.Fatalf("scoped allowed_targets = %v", allowedTargets["aws/scoped"])
	}
	all := hetznerpolicy.ProjectPermissions()
	without := func(perm string) []string {
		return slices.DeleteFunc(slices.Clone(all), func(p string) bool { return p == perm })
	}
	projects := map[string][]string{}
	for _, hp := range caps.HetznerProjects {
		projects[hp.Name] = hp.Refused
	}
	wantProjects := map[string][]string{
		"cloud": without(hetznerpolicy.PermHCloudRead), "storage": without(hetznerpolicy.PermHetznerStorageRead),
	}
	if !maps.EqualFunc(projects, wantProjects, slices.Equal) {
		t.Fatalf("refused_permissions = %v, want %v", projects, wantProjects)
	}
}

// Capabilities inventory (repo policies, boxes, secrets, AWS templates, and
// Hetzner projects) must be filtered to entries reachable by the requesting
// client's access policy so another client's resources never leak.
func TestCapabilitiesFiltersInventoryByClient(t *testing.T) {
	cfg := enrolled.Config(t, concConfig(t), time.Now())
	const (
		tokA = "gwc_inventory_filter_client_a_0123456789______A"
		tokB = "gwc_inventory_filter_client_b_0123456789______A"
		tokC = "gwc_inventory_filter_client_c_0123456789______A"
	)
	cfg.Clients = map[string]config.ClientConfig{
		"client-a": {TokenHash: config.HashClientToken(tokA)},
		"client-b": {TokenHash: config.HashClientToken(tokB)},
		"client-c": {TokenHash: config.HashClientToken(tokC)},
	}
	cfg.GitHub.Repos = map[string]githubpolicy.RepoPolicy{
		"acme/repo-a": {AllowedBases: []string{"main"}},
		"acme/repo-b": {AllowedBases: []string{"main"}},
	}
	cfg.Boxes = map[string]sshpolicy.BoxConfig{
		"box-a":  {Accounts: map[string]sshpolicy.BoxAccountConfig{"ops": {}}},
		"box-b":  {Accounts: map[string]sshpolicy.BoxAccountConfig{"dev": {}}},
		"shared": {Accounts: map[string]sshpolicy.BoxAccountConfig{"ops": {}, "dev": {}}},
	}
	cfg.Secrets = map[string]secretpolicy.SecretConfig{
		"sec-a": {Raw: true, Value: secret.New("val-a"), Destinations: []string{"https://a.example"}},
		"sec-b": {Raw: true, Value: secret.New("val-b"), Destinations: []string{"https://b.example"}},
	}
	tmpl := aws.Template{
		RoleARN: awsTestRoleARN, SessionPolicy: awsTestPolicy, ExternalID: "external-fixture",
		SourceIPs: []string{"93.184.216.0/24"}, AllowedRegions: []string{"us-east-1"},
	}
	cfg.AWS = aws.Config{
		Region: "us-east-1", STSEndpointURL: "https://sts.example.invalid",
		AccessKeyID: "fixture-issuer-key", SecretAccessKey: secret.New("fixture-issuer-secret"),
		Templates: map[string]aws.Template{"tmpl-a": tmpl, "tmpl-b": tmpl},
	}
	cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{
		"proj-a": {Token: secret.New("key-a")},
		"proj-b": {Token: secret.New("key-b")},
	}
	cfFake := cffake.New(t, false)
	cfg.Cloudflare = &cloudflare.Config{
		AccountID: cffake.AccountID, APIToken: secret.New(cffake.AdminToken), EgressIPs: []string{"127.0.0.1"},
		Scopes: map[string]cloudflare.Scope{
			"dns-a": {PermissionGroups: []string{cffake.DNSWriteID}},
			"dns-b": {PermissionGroups: []string{cffake.DNSWriteID}},
		},
	}
	cfg.CredentialGroups = map[string][]string{
		"only-a": {
			"github:contents:read acme/repo-a",
			"ssh:box-a:ops:exec box-a",
			"ssh:shared:ops:exec shared",
			"token:raw sec-a",
			"token:use sec-a@https://a.example",
			"aws:assume tmpl-a",
			"hcloud:read proj-a",
			"cloudflare:dns-a *",
		},
		"only-b": {
			"github:contents:read acme/repo-b",
			"ssh:box-b:dev:exec box-b",
			"ssh:shared:dev:exec shared",
			"token:use sec-b@https://b.example",
			"aws:assume tmpl-b",
			"hcloud:read proj-b",
			"cloudflare:dns-b *",
		},
		"only-c": {
			"github:contents:read acme/repo-a",
		},
	}
	cfg.Access = map[string]*config.AccessEntry{
		"only-a": {Clients: []string{"client-a"}, Principals: []string{"user:approver-1"}},
		"only-b": {Clients: []string{"client-b"}, Principals: []string{"user:approver-1"}},
		"only-c": {Clients: []string{"client-c"}, Principals: []string{"user:approver-1"}},
	}

	m, err := NewUnlocked(cfg, auditlog.New(io.Discard, 20),
		WithGitHubRepoResolver(githubrepo.Resolve),
		WithCloudflareOptions(cloudflare.WithBaseURL(cfFake.BaseURL()), cloudflare.WithUpstreamCA(cfFake.CAPEM)),
	)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	h := m.AgentHandler()
	peerA, _ := enrolled.Request(t, h, enrolled.Origin, tokA)
	peerB, _ := enrolled.Request(t, h, enrolled.Origin, tokB)
	peerC, _ := enrolled.Request(t, h, enrolled.Origin, tokC)

	fetch := func(peer *http.Request) CapabilitiesResult {
		t.Helper()
		r := control(m, t.Context(), peer, http.MethodGet, routeCapabilities, "")
		return controlResult[CapabilitiesResult](t, r, http.StatusOK)
	}

	capsA := fetch(peerA)
	capsB := fetch(peerB)
	capsC := fetch(peerC)

	if len(capsA.RepoPolicies) != 1 || capsA.RepoPolicies[0].Repo != "acme/repo-a" {
		t.Fatalf("client-a repo_policies = %+v, want only acme/repo-a", capsA.RepoPolicies)
	}
	if len(capsB.RepoPolicies) != 1 || capsB.RepoPolicies[0].Repo != "acme/repo-b" {
		t.Fatalf("client-b repo_policies = %+v, want only acme/repo-b", capsB.RepoPolicies)
	}

	boxAccounts := func(boxes []sshpolicy.BoxCapability) map[string][]string {
		out := make(map[string][]string, len(boxes))
		for _, b := range boxes {
			out[b.Name] = b.Accounts
		}
		return out
	}
	if got := boxAccounts(capsA.Boxes); !maps.EqualFunc(got, map[string][]string{"box-a": {"ops"}, "shared": {"ops"}}, slices.Equal) {
		t.Fatalf("client-a boxes = %v", got)
	}
	if got := boxAccounts(capsB.Boxes); !maps.EqualFunc(got, map[string][]string{"box-b": {"dev"}, "shared": {"dev"}}, slices.Equal) {
		t.Fatalf("client-b boxes = %v", got)
	}

	if len(capsA.Secrets) != 1 || capsA.Secrets[0].Name != "sec-a" || !capsA.Secrets[0].Raw || !slices.Equal(capsA.Secrets[0].Destinations, []string{"https://a.example"}) {
		t.Fatalf("client-a secrets = %+v", capsA.Secrets)
	}
	if len(capsB.Secrets) != 1 || capsB.Secrets[0].Name != "sec-b" || capsB.Secrets[0].Raw || !slices.Equal(capsB.Secrets[0].Destinations, []string{"https://b.example"}) {
		t.Fatalf("client-b secrets = %+v", capsB.Secrets)
	}

	if len(capsA.AWSTemplates) != 1 || capsA.AWSTemplates[0].Name != "tmpl-a" {
		t.Fatalf("client-a aws_templates = %+v", capsA.AWSTemplates)
	}
	if len(capsB.AWSTemplates) != 1 || capsB.AWSTemplates[0].Name != "tmpl-b" {
		t.Fatalf("client-b aws_templates = %+v", capsB.AWSTemplates)
	}

	if len(capsA.HetznerProjects) != 1 || capsA.HetznerProjects[0].Name != "proj-a" {
		t.Fatalf("client-a hetzner_projects = %+v", capsA.HetznerProjects)
	}
	if len(capsB.HetznerProjects) != 1 || capsB.HetznerProjects[0].Name != "proj-b" {
		t.Fatalf("client-b hetzner_projects = %+v", capsB.HetznerProjects)
	}

	if capsA.Cloudflare == nil || len(capsA.Cloudflare.Scopes) != 1 || capsA.Cloudflare.Scopes[0].Name != "dns-a" {
		t.Fatalf("client-a cloudflare = %+v, want only dns-a", capsA.Cloudflare)
	}
	if capsB.Cloudflare == nil || len(capsB.Cloudflare.Scopes) != 1 || capsB.Cloudflare.Scopes[0].Name != "dns-b" {
		t.Fatalf("client-b cloudflare = %+v, want only dns-b", capsB.Cloudflare)
	}
	if capsC.Cloudflare != nil {
		t.Fatalf("client-c cloudflare = %+v, want nil when no Cloudflare rule covers client", capsC.Cloudflare)
	}
	cfPerms := func(res CapabilitiesResult) []string {
		var out []string
		for _, p := range res.Permissions {
			if cloudflare.IsPermission(p.Permission) {
				out = append(out, p.Permission)
			}
		}
		return out
	}
	if got := cfPerms(capsA); !slices.Equal(got, []string{"cloudflare:dns-a"}) {
		t.Fatalf("client-a cloudflare permissions = %v", got)
	}
	if got := cfPerms(capsB); !slices.Equal(got, []string{"cloudflare:dns-b"}) {
		t.Fatalf("client-b cloudflare permissions = %v", got)
	}
	if got := cfPerms(capsC); len(got) != 0 {
		t.Fatalf("client-c cloudflare permissions = %v, want empty", got)
	}
}

// The capabilities listing says when policy refuses the agent sign:commit,
// so gw's signing helper says to ask the human instead of naming bx add.
func TestCapabilitiesMarkRefusedSignCommit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		allowed bool
	}{{"allowed", true}, {"refused", false}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := concConfig(t)
			if !tc.allowed {
				delete(cfg.CredentialGroups, "signing")
				delete(cfg.Access, "signing")
			}
			m := newConcManager(t, cfg)
			p, _ := enrollTestPeer(t, m)
			r := control(m, t.Context(), p, http.MethodGet, routeCapabilities, "")
			var caps struct {
				SignCommitRefused bool `json:"sign_commit_refused"`
			}
			if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &caps) != nil {
				t.Fatalf("capabilities = %d %s", r.Code, r.Body)
			}
			if caps.SignCommitRefused == tc.allowed {
				t.Fatalf("sign_commit_refused = %t with sign:commit allowed %t", caps.SignCommitRefused, tc.allowed)
			}
		})
	}
}

// The capabilities listing says when policy refuses the agent sign:tag,
// independently of sign:commit.
func TestCapabilitiesMarkRefusedSignTag(t *testing.T) {
	for _, tc := range []struct {
		name    string
		allowed bool
	}{{"allowed", true}, {"refused", false}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := concConfig(t)
			if tc.allowed {
				cfg.CredentialGroups["tag-signing"] = []string{"sign:tag"}
				cfg.Access["tag-signing"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}
			}
			m := newConcManager(t, cfg)
			p, _ := enrollTestPeer(t, m)
			r := control(m, t.Context(), p, http.MethodGet, routeCapabilities, "")
			var caps struct {
				SignCommitRefused bool `json:"sign_commit_refused"`
				SignTagRefused    bool `json:"sign_tag_refused"`
			}
			if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &caps) != nil {
				t.Fatalf("capabilities = %d %s", r.Code, r.Body)
			}
			if caps.SignCommitRefused {
				t.Fatalf("sign_commit_refused = true when sign:commit is allowed")
			}
			if caps.SignTagRefused == tc.allowed {
				t.Fatalf("sign_tag_refused = %t with sign:tag allowed %t", caps.SignTagRefused, tc.allowed)
			}
		})
	}
}
