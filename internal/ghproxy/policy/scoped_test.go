package policy

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

func TestScopedProjectionPinsRootAndFiltersRelatedIssues(t *testing.T) {
	plan := scopedQuery(t, `{repository(owner:"acme",name:"widgets"){issue(number:7){number parent{title repository{nameWithOwner}} subIssues(first:2){totalCount nodes{title repository{nameWithOwner}} pageInfo{hasNextPage endCursor}} subIssuesSummary{total} projectItems(first:1){nodes{project{title}}}}}}`)
	for _, field := range []string{repoIDField + ": fullDatabaseId", issueRepoField + ": repository", "projectItems(first: 1) @skip(if: true)", "subIssuesSummary @skip(if: true)"} {
		if !strings.Contains(plan.Request.Query, field) {
			t.Errorf("missing evidence or suppression %q in %s", field, plan.Request.Query)
		}
	}
	const raw = `{"data":{"repository":{"gwProxyRepositoryID":"123","gwProxyRepositoryName":"Acme/Widgets","issue":{"number":7,"parent":{"title":"private parent","gwProxyIssueRepository":{"gwProxyRepositoryID":"456","gwProxyRepositoryName":"other/private"}},"subIssues":{"totalCount":12,"pageInfo":{"hasNextPage":true,"endCursor":"secret cursor"},"nodes":[{"title":"visible child","repository":{"nameWithOwner":"other/visible","gwProxyRepositoryID":"789","gwProxyRepositoryName":"other/visible"},"gwProxyIssueRepository":{"gwProxyRepositoryID":"789","gwProxyRepositoryName":"other/visible"}},{"title":"private child","gwProxyIssueRepository":{"gwProxyRepositoryID":"456","gwProxyRepositoryName":"other/private"}}]},"subIssuesSummary":{"total":12},"projectItems":{"nodes":[{"project":{"title":"private project"}}]},"unselected":"private extension"}}},"extensions":{"example":"private extension"}}`
	approve := func(pair grantval.Pair, id int64) (bool, error) {
		if pair.Permission != githubpolicy.PermIssuesRead {
			t.Errorf("used wrong related permission: %s", pair.Permission)
		}
		return pair.Target.String() == "other/visible" && id == 789, nil
	}
	body, err := plan.Project([]byte(raw), 123, approve)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"number":7`, `"parent":null`, `"visible child"`, `"nameWithOwner":"other/visible"`, `"totalCount":1`, `"hasNextPage":false`, `"endCursor":null`, `"projectItems":null`, `"subIssuesSummary":null`} {
		if !strings.Contains(string(body), want) {
			t.Errorf("missing %s from %s", want, body)
		}
	}
	for _, denied := range []string{"private", "secret cursor", reservedPrefix, "extensions"} {
		if strings.Contains(string(body), denied) {
			t.Errorf("disclosed %q in %s", denied, body)
		}
	}
	if _, err := plan.Project([]byte(raw), 456, nil); !errors.Is(err, ErrRepositoryChanged) {
		t.Fatalf("accepted ID replacement: %v", err)
	}
	if _, err := plan.Project([]byte(strings.Replace(raw, "Acme/Widgets", "Acme/new-name", 1)), 123, nil); !errors.Is(err, ErrRepositoryChanged) {
		t.Fatalf("accepted name change: %v", err)
	}
}

func TestScopedProjectionAuthorizesForkAndHeadRepository(t *testing.T) {
	fork := scopedQuery(t, `{repository(owner:"acme",name:"widgets"){name parent{id name owner{login}}}}`)
	const data = `{"data":{"repository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"Acme/Widgets","name":"widgets","parent":{"gwProxyRepositoryID":456,"gwProxyRepositoryName":"acme/fork","name":"fork","id":"NODE","owner":{"login":"acme"}}}}}`
	allow := func(pair grantval.Pair, id int64) (bool, error) {
		return pair.Permission == githubpolicy.PermContentsRead && pair.Target.String() == "acme/fork" && id == 456, nil
	}
	for _, tc := range []struct {
		accept RelatedAuthorizer
		want   string
	}{{nil, `"parent":null`}, {allow, `"parent":{"id":"NODE","name":"fork","owner":{"login":"acme"}}`}} {
		body, err := fork.Project([]byte(data), 123, tc.accept)
		if err != nil || !strings.Contains(string(body), tc.want) || strings.Contains(string(body), reservedPrefix) {
			t.Fatalf("unexpected fork projection %s: %v", body, err)
		}
	}
	pr := scopedQuery(t, `{repository(owner:"acme",name:"widgets"){pullRequest(number:42){number headRepositoryOwner{login} headRepository{name}}}}`)
	if !strings.Contains(pr.Request.Query, headRepoField+": headRepository") {
		t.Fatal("head owner lacks repository evidence")
	}
	const heads = `{"data":{"repository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"acme/widgets","pullRequest":{"number":42,"gwProxyHeadRepository":{"gwProxyRepositoryID":456,"gwProxyRepositoryName":"acme/fork"},"headRepositoryOwner":{"login":"acme"},"headRepository":{"name":"fork","gwProxyRepositoryID":456,"gwProxyRepositoryName":"acme/fork"}}}}}`
	body, err := pr.Project([]byte(heads), 123, nil)
	if err != nil || !strings.Contains(string(body), `"headRepository":null,"headRepositoryOwner":null`) {
		t.Fatalf("ungranted head disclosed: %s, %v", body, err)
	}
	body, err = pr.Project([]byte(heads), 123, allow)
	if err != nil || !strings.Contains(string(body), `"headRepository":{"name":"fork"},"headRepositoryOwner":{"login":"acme"}`) {
		t.Fatalf("granted head was not projected: %s, %v", body, err)
	}
}

func TestScopedProjectionRejectsUnexpectedEvidenceAndProviderErrors(t *testing.T) {
	plan := scopedQuery(t, `{repository(owner:"acme",name:"widgets"){issue(number:7){title repository{id}}}}`)
	const mismatch = `{"data":{"repository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"acme/widgets","issue":{"title":"other issue","repository":{"id":"OTHER","gwProxyRepositoryID":789,"gwProxyRepositoryName":"acme/widgets"}}}}}`
	if _, err := plan.Project([]byte(mismatch), 123, nil); !errors.Is(err, ErrRepositoryChanged) {
		t.Fatalf("accepted mismatching issue repository: %v", err)
	}
	const providerError = `{"data":{"repository":null},"errors":[{"type":"FORBIDDEN","message":"private repository error"}]}`
	if body, err := plan.Project([]byte(providerError), 123, nil); !errors.Is(err, ErrUpstreamResponse) || len(body) != 0 {
		t.Fatalf("reflected a provider error %s: %v", body, err)
	}
	duplicate := strings.Replace(mismatch, `"gwProxyRepositoryID":123`, `"gwProxyRepositoryID":456,"gwProxyRepositoryID":123`, 1)
	if _, err := plan.Project([]byte(duplicate), 123, nil); !errors.Is(err, ErrUpstreamResponse) {
		t.Fatalf("accepted duplicate evidence: %v", err)
	}
	for _, query := range []string{
		`{repository(owner:"acme",name:"widgets"){issue(number:7){gwProxyRepositoryID:title}}}`,
		`mutation{mergePullRequest(input:{pullRequestId:"PR42"}){clientMutationId}}`,
		`{repository(owner:"acme",name:"widgets"){issue(number:7){title parent{repository{issues(first:1){nodes{title}}}}}}}`,
	} {
		if _, err := PlanGraphQL(Request{Query: query}); err == nil {
			t.Errorf("unregistered operation accepted: %s", query)
		}
	}
}

func TestScopedGraphQLBoundsExpandedSelectionDepth(t *testing.T) {
	const depth = 25
	selection := strings.Repeat("parent {", depth) + "title" + strings.Repeat("}", depth)
	query := `{repository(owner:"acme",name:"widgets"){issue(number:7){` + selection + `}}}`
	if _, err := PlanGraphQL(Request{Query: query}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("planned a deeply nested read: %v", err)
	}
}

func TestScopedGraphQLBindsOnlyGatewayRepositoryNode(t *testing.T) {
	const query = `query Read($owner: String!, $name: String!, $issue: Int!) {repository(owner:$owner,name:$name){issue(number:$issue){title}}}`
	graph, err := PlanGraphQL(Request{Query: query, Variables: map[string]any{"owner": "acme", "name": "widgets", "issue": 7, rootNodeVar: "client-node"}})
	if err != nil {
		t.Fatal(err)
	}
	scoped, err := graph.Scoped()
	if err != nil {
		t.Fatal(err)
	}
	request, err := scoped.ForRepository("R_gateway")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(request.Query, "repository: node(id: $"+rootNodeVar+")") || !strings.Contains(request.Query, "... on Repository") || strings.Contains(request.Query, "$owner") || strings.Contains(request.Query, "$name") {
		t.Fatalf("provider query is not pinned: %s", request.Query)
	}
	if len(request.Variables) != 2 || request.Variables[rootNodeVar] != "R_gateway" || request.Variables["issue"] != 7 {
		t.Fatalf("wrong provider variables: %+v", request.Variables)
	}
	if _, err := scoped.ForRepository(" "); !errors.Is(err, ErrUpstreamResponse) {
		t.Fatalf("invalid provider ID accepted: %v", err)
	}
}

func scopedQuery(t *testing.T, query string) *ScopedRead {
	t.Helper()
	plan, err := PlanGraphQL(Request{Query: query, Variables: map[string]any{"unused": json.Number("1")}})
	if err != nil {
		t.Fatal(err)
	}
	scoped, err := plan.Scoped()
	if err != nil {
		t.Fatal(err)
	}
	return scoped
}
