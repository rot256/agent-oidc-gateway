package githubpolicy

import (
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

func TestParseRuleRepoPatterns(t *testing.T) {
	valid := []struct {
		perm   string
		target string
		opts   []string
		want   string
	}{
		{PermRead, "", nil, ""},
		{PermRead, "*", nil, "*"},
		{PermRead, "Acme/*", nil, "acme/*"},
		{PermRead, "*/App", nil, "*/app"},
		{PermRead, "Acme/App-*", nil, "acme/app-*"},
		{PermContentsWrite, "", nil, ""},
		{PermContentsWrite, "*", nil, "*"},
		{PermContentsWrite, "Acme/*", nil, "acme/*"},
		{PermContentsWrite, "Acme/App@fix#42", nil, "acme/app@fix#42"},
		{PermContentsWrite, "Acme/App@tag:v1#rc1", []string{"update"}, "acme/app@tag:v1#rc1 update"},
		{PermContentsWrite, "Acme/App@release/a@b", nil, "acme/app@release/a@b"},
		{PermContentsWrite, "*@agent/{agent}/*", []string{"delete"}, "*@agent/{agent}/* delete"},
		{PermContentsWrite, "*@tag:v*", []string{"delete", "update"}, "*@tag:v* delete update"},
	}
	for _, tc := range valid {
		got, _, err := ParseRule(tc.perm, tc.target, tc.opts)
		if err != nil {
			t.Errorf("ParseRule(%q, %q, %v) unexpected error: %v", tc.perm, tc.target, tc.opts, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseRule(%q, %q, %v) = %q, want %q", tc.perm, tc.target, tc.opts, got, tc.want)
		}
	}

	invalid := []struct {
		perm   string
		target string
		opts   []string
	}{
		{PermRead, "acme/app#123", nil},
		{PermPullRequestsWrite, "acme/app#123", nil},
		{PermContentsWrite, "acme/app#123", nil},
		{PermContentsWrite, "acme/app#123@main", nil},
		{PermContentsWrite, "acme#1/app@main", nil},
		{PermRead, "acme", nil},
		{PermRead, "acme/a/b", nil},
		{PermRead, "acme/app.git", nil},
		{PermRead, "acme/app!bad", nil},
		{PermRead, "acme/..", nil},
		{PermContentsWrite, "@main", nil},
		{PermContentsWrite, "acme/app@", nil},
	}
	for _, tc := range invalid {
		_, _, err := ParseRule(tc.perm, tc.target, tc.opts)
		if err == nil {
			t.Errorf("ParseRule(%q, %q, %v) = nil, want error", tc.perm, tc.target, tc.opts)
			continue
		}
		if strings.Contains(err.Error(), "#PR") || strings.Contains(err.Error(), "per-item") {
			t.Errorf("ParseRule(%q, %q, %v) used retired #PR diagnostic: %v", tc.perm, tc.target, tc.opts, err)
		}
	}

	if _, err := ParseRepoTarget("acme/app#123"); err == nil {
		t.Fatal("ParseRepoTarget(acme/app#123) = nil, want error")
	} else if strings.Contains(err.Error(), "PR") || strings.Contains(err.Error(), "#PR") {
		t.Fatalf("ParseRepoTarget(acme/app#123) used retired PR diagnostic: %v", err)
	}
}

func TestRepoRuleMatchesRefWithAtAndHash(t *testing.T) {
	_, rr, err := ParseRule(PermContentsWrite, "acme/app@release/*", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, branch := range []string{"release/a@b", "release/fix#42"} {
		pair := grantval.Pair{
			Permission: PermContentsWrite,
			Target: grantval.Target{
				Kind:   grantval.TargetRepoBranch,
				Owner:  "acme",
				Repo:   "app",
				Branch: branch,
			},
		}
		if !rr.MatchesRepo(PermContentsWrite, "bot", pair) {
			t.Errorf("release/* did not match branch %q", branch)
		}
	}
}
