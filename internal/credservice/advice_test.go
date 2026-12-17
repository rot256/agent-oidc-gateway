package credservice

import (
	"net/http"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// A pair policy refuses comes back as permission_denied telling the agent to
// ask the human. For Contents write on another branch the refusal also
// names the agent's own branches, which a rule allows, as a typed
// alternative; where no allowed pair serves the purpose it says so.
func TestRefusedPairNamesAllowedAlternative(t *testing.T) {
	cfg := concConfig(t)
	cfg.CredentialGroups = map[string][]string{"own": {"github:contents:write example/*@agent/{agent}/*"}}
	cfg.Access = map[string]*config.AccessEntry{"own": {None: true}}
	m := newConcManager(t, cfg)
	peer, id := enrollTestPeer(t, m)
	own := concRepo + "@" + id.principal().BranchPrefix().String() + "*"

	r := control(m, t.Context(), peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:contents:write","target":"`+concRepo+`@main"},`+
			`{"permission":"github:issues:write","target":"`+concRepo+`"}]}`)
	body := r.Body.String()
	p := controlProblem(t, r, http.StatusForbidden)
	if len(p.Pairs) != 2 || p.Pairs[0].Code != errcode.PermissionDenied || p.Pairs[1].Code != errcode.PermissionDenied {
		t.Fatalf("refused pairs: %+v", p)
	}
	// The own-branch rule is standing access: the alternative says so, so
	// gw prints no bx add for it.
	wantAlt := `"alternative":{"permission":"github:contents:write","target":"` + own + `","standing":true}`
	if !strings.Contains(body, wantAlt) || strings.Count(body, `"alternative"`) != 1 {
		t.Fatalf("body %s\nwant one %s", body, wantAlt)
	}
	if !strings.Contains(p.Pairs[0].Suggestion, "standing alternative") || strings.Contains(p.Pairs[0].Suggestion, "request the alternative") {
		t.Fatalf("standing alternative suggestion contradicts itself: %q", p.Pairs[0].Suggestion)
	}
	if !strings.Contains(p.Pairs[0].Suggestion, "Ask the human") || !strings.Contains(p.Pairs[1].Suggestion, "Ask the human") {
		t.Fatalf("refusals do not say to ask the human: %+v", p.Pairs)
	}
}

// Where a person approves the agent's own branches, the alternative is not
// standing access and keeps its bx add command.
func TestRefusedPairNamesRequestableAlternative(t *testing.T) {
	cfg := concConfig(t)
	cfg.CredentialGroups = map[string][]string{"own": {"github:contents:write example/*@agent/{agent}/*"}}
	cfg.Access = map[string]*config.AccessEntry{"own": {Principals: []string{"user:approver-1"}}}
	m := newConcManager(t, cfg)
	peer, id := enrollTestPeer(t, m)
	own := concRepo + "@" + id.principal().BranchPrefix().String() + "*"
	r := control(m, t.Context(), peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:contents:write","target":"`+concRepo+`@main"}]}`)
	body := r.Body.String()
	p := controlProblem(t, r, http.StatusForbidden)
	if want := `"alternative":{"permission":"github:contents:write","target":"` + own + `"}`; !strings.Contains(body, want) {
		t.Fatalf("body %s\nwant %s", body, want)
	}
	if !strings.Contains(p.Pairs[0].Suggestion, "request the alternative") {
		t.Fatalf("requestable alternative suggestion = %q, want request the alternative", p.Pairs[0].Suggestion)
	}
}

// A refusal on an SSH channel (git push, signing) names a standing
// alternative without a bx add command.
func TestMissingGrantMessageStandingAlternative(t *testing.T) {
	pair := grants.Pair{Permission: githubpolicy.PermContentsWrite, Target: grants.Target{Kind: grants.TargetRepoBranch, Owner: "o", Repo: "r", Branch: "main"}}
	alt := pair
	alt.Target.Branch = "agent/a/*"
	got := MissingGrantMessage(pair, PairAdvice{Refused: true, Alternative: alt, AlternativeStanding: true})
	want := "Baxter: access denied: missing github:contents:write o/r@main; Baxter policy does not allow it: ask the human, " +
		"or use github:contents:write o/r@agent/a/* instead (standing access: no bx add needed)"
	if got != want {
		t.Fatalf("MissingGrantMessage = %q\nwant %q", got, want)
	}
	n := NeedFor(pair, PairAdvice{Refused: true, Alternative: alt, AlternativeStanding: true})
	if text := n.AdviceText(); strings.Contains(text, "bx add '") || !strings.HasSuffix(text, "(standing access: no bx add needed)") {
		t.Fatalf("AdviceText = %q, want the standing alternative without bx add", text)
	}
}

// A raw secret that an approval-free rule without max_redemptions gives
// as standing access is not refused and needs no budget (rule 54); one
// whose approval-free rule sets a budget is named with that budget.
func TestRawAdviceStandingHasNoBudget(t *testing.T) {
	cfg := rawConfig()
	cfg.Secrets["open"] = secretpolicy.SecretConfig{Raw: true, Value: secret.New("open-canary")}
	cfg.CredentialGroups["raw-open"] = []string{"token:raw open"}
	cfg.Access["raw-open"] = &config.AccessEntry{None: true}
	terms := func(name string) config.ApprovalPair {
		return config.ApprovalPair{Pair: grants.Pair{Permission: secretpolicy.PermTokenRaw, Target: grants.Target{Kind: grants.TargetRawSecret, Secret: name}}, AgentName: "a"}
	}
	if budget, ok := rawBudget(cfg, terms("open")); !ok || budget != 0 {
		t.Fatalf("rawBudget(standing open) = %d, %t, want 0, true", budget, ok)
	}
	if advice := advisePair(cfg, terms("open")); advice.Refused || advice.HasAlternative() {
		t.Fatalf("advisePair(standing open) = %+v, want not refused", advice)
	}
	if budget, ok := rawBudget(cfg, terms("deploy")); !ok || budget != 8 {
		t.Fatalf("rawBudget(budgeted deploy) = %d, %t, want 8, true", budget, ok)
	}
}

// A pair standing access covers is never advised as refused, even where no
// rule names it for a request: Contents read under an approval-free
// Contents write rule (write implies read).
func TestAdviceStandingReadNotRefused(t *testing.T) {
	cfg := concConfig(t)
	cfg.CredentialGroups = map[string][]string{"write": {"github:contents:write example/*"}}
	cfg.Access = map[string]*config.AccessEntry{"write": {None: true}}
	pair, err := grants.ParsePair(githubpolicy.PermContentsRead, concRepo, nil)
	if err != nil {
		t.Fatal(err)
	}
	if advice := advisePair(cfg, config.ApprovalPair{Pair: pair, AgentName: "a"}); advice.Refused {
		t.Fatalf("advisePair(%s) = %+v, want not refused under standing access", pair, advice)
	}
}

func TestPairUsageUsesEqualsSyntax(t *testing.T) {
	cases := []struct {
		perm string
		want string
	}{
		{"github:contents:read", "github:contents:read=OWNER/REPO"},
		{"github:contents:write", "github:contents:write=OWNER/REPO@<branch-pattern>[ delete] or github:contents:write=OWNER/REPO@tag:<tag-pattern>[ delete][ update]"},
		{"aws:s3:GetObject", "aws:s3:GetObject=REGION@EXACT-RESOURCE-ARN"},
		{"sign:commit", "sign:commit (no target)"},
		{"gateway:logs", "gateway:logs (no target)"},
		{"ssh:box1:deploy", "ssh:BOX:ACCOUNT[:exec|:sftp][=BOX]"},
		{"token:raw", "token:raw=SECRET"},
		{"token:use", "token:use=https://HOST[:PORT] or token:use=NAME@https://HOST[:PORT]"},
		{"cloudflare:dns-edit", "cloudflare:SCOPE=ZONE or cloudflare:SCOPE=account"},
		{"hcloud:read", "hcloud:read=<project>"},
		{"hcloud:write", "hcloud:write=<project> or hcloud:write=<project>[<label>=<value>]"},
		{"hcloud:dns", "hcloud:dns=<project>/<zone> or hcloud:dns=<project>/<zone>/<record-name>"},
	}
	for _, tc := range cases {
		if got := pairUsage(tc.perm); got != tc.want {
			t.Errorf("pairUsage(%q) = %q, want %q", tc.perm, got, tc.want)
		}
	}
}
