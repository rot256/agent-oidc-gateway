package githubscopes

import (
	"encoding/json"
	"strings"
	"testing"
)

type refusal struct {
	Errors []struct {
		Type      string
		Message   string
		Locations []struct{ Line, Column int }
	}
	Data any
}

func decode(t *testing.T, answer map[string]any) refusal {
	t.Helper()
	raw, err := json.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	var out refusal
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// The refusals GitHub sent the repo, workflow token on 2026-12-14, for the
// recorded queries and for the same selections in gh's compact style.
func TestRefusalMatchesRecordedAnswers(t *testing.T) {
	for _, tc := range []struct {
		name, query string
		granted     []string
		fields      []string // the fields the errors name, in order
	}{
		{"project items", "query { repository(owner:$o,name:$r) { pullRequest(number:1) { projectItems { nodes { id } } } } }", RepoWorkflow, []string{"id"}},
		{"project items, gh style", "query{repository{pullRequest(number:1){projectItems(first: 100, after: $endCursor){nodes{id,project{id,title}},totalCount}}}}", RepoWorkflow, []string{"id"}},
		{"team reviewers", "query { repository { pullRequest(number:1) { reviewRequests { nodes { requestedReviewer { ... on Team { slug name } } } } } } }", RepoWorkflow, []string{"slug", "name"}},
		{"team reviewers, gh style", "query{repository{pullRequest(number:1){reviewRequests(first: 100){nodes{requestedReviewer{__typename,...on User{login,name},...on Team{organization{login}\nname,\nslug}}}}}}}", RepoWorkflow, []string{"organization", "name", "slug"}},
		{"both", "query { a { projectItems { nodes { id } } reviewRequests { nodes { requestedReviewer { ... on Team { slug } } } } } }", RepoWorkflow, []string{"id", "slug"}},
		{"read:org granted", "query { a { projectItems { nodes { id } } reviewRequests { nodes { requestedReviewer { ... on Team { slug } } } } } }", NoProject, []string{"id"}},
		{"admin:org implies read:org", "query { a { requestedReviewer { ... on Team { slug } } } }", []string{"repo", "admin:org"}, nil},
		{"project implies read:project", "query { a { projectItems { nodes { id } } } }", []string{"repo", "project"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer, refused := Refusal(tc.query, tc.granted...)
			if refused != (tc.fields != nil) {
				t.Fatalf("refused = %v, want %v", refused, tc.fields != nil)
			}
			if !refused {
				return
			}
			got := decode(t, answer)
			if got.Data != nil || len(got.Errors) != len(tc.fields) {
				t.Fatalf("answer %+v, want no data and %d errors", got, len(tc.fields))
			}
			for i, e := range got.Errors {
				if e.Type != "INSUFFICIENT_SCOPES" || len(e.Locations) != 1 || !strings.Contains(e.Message, "The '"+tc.fields[i]+"' field requires one of the following scopes: [") {
					t.Fatalf("error %d = %+v, want INSUFFICIENT_SCOPES naming %q", i, e, tc.fields[i])
				}
				lines := strings.Split(tc.query, "\n")
				l, c := e.Locations[0].Line, e.Locations[0].Column
				if !strings.HasPrefix(lines[l-1][c-1:], tc.fields[i]) {
					t.Fatalf("error %d points at %q, want %q", i, lines[l-1][c-1:], tc.fields[i])
				}
			}
		})
	}
	// The recorded project answer's exact message.
	answer, _ := Refusal("query { a { projectItems { nodes { id } } } }", RepoWorkflow...)
	const want = "Your token has not been granted the required scopes to execute this query. The 'id' field requires one of the following scopes: ['read:project'], but your token has only been granted the: ['repo', 'workflow'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens."
	if got := decode(t, answer).Errors[0].Message; got != want {
		t.Fatalf("message %q, want %q", got, want)
	}
}
