package github

import (
	"encoding/json"
	"slices"
	"testing"
)

// A path element GitHub sends as JSON null is neither a name nor list
// index 0: it is logged as other.
func TestGraphQLErrorPathNull(t *testing.T) {
	var raw []json.RawMessage
	if err := json.Unmarshal([]byte(`["repository", null, 0, "null", -1]`), &raw); err != nil {
		t.Fatal(err)
	}
	got := graphQLErrorPath(raw, queryNames("query { repository { id } }"))
	if want := []string{"repository", "other", "0", "other", "other"}; !slices.Equal(got, want) {
		t.Fatalf("path %q, want %q", got, want)
	}
}

func TestProjectScopeAlias(t *testing.T) {
	query := "projectPage: projectItems(first:100) { nodes { id } } title"
	if got := errorScope(query, []GraphQLLocation{{Line: 1, Column: 1}}); got != "read:project" {
		t.Fatalf("scope at alias = %q", got)
	}
	if got := errorScope(query, []GraphQLLocation{{Line: 1, Column: len(query) - 4}}); got != "" {
		t.Fatalf("scope after project selection = %q", got)
	}
}

func TestDiagnosticScopeIgnoresGrantedScopes(t *testing.T) {
	const message = "The 'name' field requires one of the following scopes: ['other'], but your token has only been granted the: ['read:project'] scopes."
	if got := diagnosticScope("projectItems { nodes { id } }", message); got != "" {
		t.Fatalf("unexpected scope %q from granted scopes", got)
	}
}
