package credservice

import (
	"net/http"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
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
	wantAlt := `"alternative":{"permission":"github:contents:write","target":"` + own + `"}`
	if !strings.Contains(body, wantAlt) || strings.Count(body, `"alternative"`) != 1 {
		t.Fatalf("body %s\nwant one %s", body, wantAlt)
	}
	if !strings.Contains(p.Pairs[0].Suggestion, "Ask the human") || !strings.Contains(p.Pairs[1].Suggestion, "Ask the human") {
		t.Fatalf("refusals do not say to ask the human: %+v", p.Pairs)
	}
}
