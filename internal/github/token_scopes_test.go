package github

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
)

// The scope check reads X-OAuth-Scopes from GET /rate_limit, which GitHub
// sends for a classic token only, and warns about the documented scopes the
// token lacks, naming what degrades.
func TestCheckTokenScopes(t *testing.T) {
	for _, tc := range []struct {
		name        string
		status      int
		scopes      *string // X-OAuth-Scopes, nil for none
		want        *TokenScopeReport
		wantErr     error
		wantWarns   []string // scopes warned about
		wantLogHas  []string
		wantLogNone []string
	}{
		{name: "repo and workflow", status: http.StatusOK, scopes: new("repo, workflow"),
			want:      &TokenScopeReport{Classic: true, Scopes: []string{"repo", "workflow"}, MissingRecommended: []string{"read:org"}, MissingOptional: []string{"read:project"}},
			wantWarns: []string{"read:org"},
			wantLogHas: []string{`"msg":"github_token_scope_missing"`, `"scope":"read:org"`, "GitHub refuses the team reviewers",
				`"scope":"read:project"`, `"optional":true`, `"scopes":"repo,workflow"`}},
		{name: "everything", status: http.StatusOK, scopes: new("admin:org, project, repo, workflow"),
			want:        &TokenScopeReport{Classic: true, Scopes: []string{"admin:org", "project", "repo", "workflow"}},
			wantLogNone: []string{"github_token_scope_missing"}},
		{name: "no scopes", status: http.StatusOK, scopes: new(""),
			want:      &TokenScopeReport{Classic: true, MissingRecommended: []string{"repo", "read:org"}, MissingOptional: []string{"read:project", "workflow"}},
			wantWarns: []string{"repo", "read:org"}},
		{name: "fine-grained", status: http.StatusOK,
			want:        &TokenScopeReport{Classic: false},
			wantLogHas:  []string{`"msg":"github_token_scopes"`, `"classic":false`},
			wantLogNone: []string{"github_token_scope_missing"}},
		{name: "refused", status: http.StatusUnauthorized, wantErr: errScopeLookup,
			wantLogHas: []string{`"msg":"github_token_scopes_unchecked"`, `"status":401`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			var paths []string
			svc := reviewProvider(newLiveManager(t), auditlog.New(&logs, 20), func(r *http.Request) (*http.Response, error) {
				paths = append(paths, r.Method+" "+r.URL.Path)
				resp := jsonResponse(r, tc.status, map[string]any{"resources": map[string]any{}})
				if tc.scopes != nil {
					resp.Header.Set("X-OAuth-Scopes", *tc.scopes)
				}
				return resp, nil
			})
			got, err := svc.CheckTokenScopes(context.Background())
			if !errors.Is(err, tc.wantErr) || (tc.want == nil) != (got == nil) ||
				got != nil && (got.Classic != tc.want.Classic || !slices.Equal(got.Scopes, tc.want.Scopes) ||
					!slices.Equal(got.MissingRecommended, tc.want.MissingRecommended) || !slices.Equal(got.MissingOptional, tc.want.MissingOptional)) {
				t.Fatalf("CheckTokenScopes = %+v, %v; want %+v, %v", got, err, tc.want, tc.wantErr)
			}
			if !slices.Equal(paths, []string{"GET /rate_limit"}) {
				t.Fatalf("requests %q, want one GET /rate_limit", paths)
			}
			out := logs.String()
			warns := 0
			for _, line := range strings.Split(out, "\n") {
				if strings.Contains(line, `"level":"WARN"`) && strings.Contains(line, "github_token_scope_missing") {
					warns++
				}
			}
			if warns != len(tc.wantWarns) {
				t.Fatalf("%d warnings, want %d for %q:\n%s", warns, len(tc.wantWarns), tc.wantWarns, out)
			}
			for _, want := range tc.wantLogHas {
				if !strings.Contains(out, want) {
					t.Fatalf("log lacks %q:\n%s", want, out)
				}
			}
			for _, unwanted := range tc.wantLogNone {
				if strings.Contains(out, unwanted) {
					t.Fatalf("log has %q:\n%s", unwanted, out)
				}
			}
			if strings.Contains(out, liveGitHubToken) {
				t.Fatal("log contains the token")
			}
		})
	}
}
