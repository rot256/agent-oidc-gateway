package config

import (
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

func TestGitHubTokenRequiresAnExplicitRule(t *testing.T) {
	token, err := grants.ParsePair(githubpolicy.PermToken, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := grants.ParsePair(githubpolicy.PermToken, "*", nil); err == nil {
		t.Fatal("token accepted a target")
	}
	rule, err := ParseCredentialRule(githubpolicy.PermToken)
	if err != nil || !rule.MatchesPair(token) {
		t.Fatalf("explicit token rule did not match: %v", err)
	}
	if _, err := ParseCredentialRule("github:token *"); err == nil {
		t.Fatal("token rule accepted a target")
	}
	for _, spec := range []string{"github:* */*", "github:read */*", "github:contents:write */*"} {
		rule, err := ParseCredentialRule(spec)
		if err != nil {
			t.Fatal(err)
		}
		if rule.MatchesPair(token) {
			t.Fatalf("%q implied blanket token access", spec)
		}
	}
	repo, err := grants.ParsePair(githubpolicy.PermContentsWrite, "acme/widgets", nil)
	if err != nil {
		t.Fatal(err)
	}
	if grants.Covers(repo, token) || grants.Covers(token, repo) {
		t.Fatal("token grant implied or was implied by a repository grant")
	}
}
