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
