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
	for _, field := range []string{repoIDField + ": fullDatabaseId", itemRepoField + ": repository", "projectItems(first: 1) @skip(if: true)", "subIssuesSummary @skip(if: true)"} {
		if !strings.Contains(plan.Request.Query, field) {
			t.Errorf("missing evidence or suppression %q in %s", field, plan.Request.Query)
		}
	}
	const raw = `{"data":{"repository":{"gwProxyRepositoryID":"123","gwProxyRepositoryName":"Acme/Widgets","issue":{"number":7,"gwProxyItemRepository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"acme/widgets"},"parent":{"title":"private parent","gwProxyItemRepository":{"gwProxyRepositoryID":"456","gwProxyRepositoryName":"other/private"}},"subIssues":{"totalCount":12,"pageInfo":{"hasNextPage":true,"endCursor":"secret cursor"},"nodes":[{"title":"visible child","repository":{"nameWithOwner":"other/visible","gwProxyRepositoryID":"789","gwProxyRepositoryName":"other/visible"},"gwProxyItemRepository":{"gwProxyRepositoryID":"789","gwProxyRepositoryName":"other/visible"}},{"title":"private child","gwProxyItemRepository":{"gwProxyRepositoryID":"456","gwProxyRepositoryName":"other/private"}}]},"subIssuesSummary":{"total":12},"projectItems":{"nodes":[{"project":{"title":"private project"}}]},"unselected":"private extension"}}},"extensions":{"example":"private extension"}}`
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
	const data = `{"data":{"repository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"Acme/Widgets","name":"widgets","parent":{"gwProxyRepositoryID":456,"gwProxyRepositoryName":"acme/fork","name":"fork","id":"NODE","owner":{"login":"acme","gwProxyType":"User"}}}}}`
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
	const heads = `{"data":{"repository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"acme/widgets","pullRequest":{"number":42,"gwProxyItemRepository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"acme/widgets"},"gwProxyHeadRepository":{"gwProxyRepositoryID":456,"gwProxyRepositoryName":"acme/fork"},"headRepositoryOwner":{"login":"acme","gwProxyType":"User"},"headRepository":{"name":"fork","gwProxyRepositoryID":456,"gwProxyRepositoryName":"acme/fork"}}}}}`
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
	const mismatch = `{"data":{"repository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"acme/widgets","issue":{"title":"other issue","gwProxyItemRepository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"acme/widgets"},"repository":{"id":"OTHER","gwProxyRepositoryID":789,"gwProxyRepositoryName":"acme/widgets"}}}}}`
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
		`{repository(owner:"acme",name:"widgets"){issue(number:7){gwProxyItemRepository:title}}}`,
		`mutation{mergePullRequest(input:{pullRequestId:"PR42"}){clientMutationId}}`,
		`{repository(owner:"acme",name:"widgets"){issue(number:7){title parent{repository{issues(first:1){nodes{title}}}}}}}`,
	} {
		if _, err := PlanGraphQL(Request{Query: query}); err == nil {
			t.Errorf("unregistered operation accepted: %s", query)
		}
	}
}

func TestScopedProjectionPinsIssueAndPRItems(t *testing.T) {
	const root = `repository(owner:"acme",name:"widgets")`
	for _, tt := range []struct {
		name, selection, fragments, key string
		list                            bool
	}{
		{"issue", "issue(number:7){title}", "", "issue", false},
		{"native issue union", "issue:issueOrPullRequest(number:7){__typename ... on Issue{title} ... on PullRequest{title}}", "", "issue", false},
		{"pull request", "pullRequest(number:42){title}", "", "pullRequest", false},
		{"issues", "issues(first:2){entries:nodes{title}}", "", "issues", true},
		{"pull requests", "pullRequests(first:2){...Rows}", " fragment Rows on PullRequestConnection { entries:nodes{title} }", "pullRequests", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			plan := scopedQuery(t, "{"+root+"{"+tt.selection+"}}"+tt.fragments)
			if !strings.Contains(plan.Request.Query, itemRepoField+": repository") {
				t.Fatal("provider query has no item repository evidence")
			}
			rootBinding := map[string]any{repoIDField: 123, repoNameField: "Acme/widgets"}
			for _, evidence := range []map[string]any{
				rootBinding,
				{repoIDField: 456, repoNameField: "Acme/widgets"},
				{repoIDField: 123, repoNameField: "Other/private"},
				nil,
			} {
				item := map[string]any{"title": "fixture title"}
				if evidence != nil {
					item[itemRepoField] = evidence
				}
				repo := map[string]any{repoIDField: 123, repoNameField: "Acme/widgets", tt.key: item}
				if tt.list {
					repo[tt.key] = map[string]any{"entries": []any{
						map[string]any{"title": "valid first item", itemRepoField: rootBinding}, item,
					}}
				}
				raw, err := json.Marshal(map[string]any{"data": map[string]any{"repository": repo}})
				if err != nil {
					t.Fatal(err)
				}
				body, err := plan.Project(raw, 123, nil)
				if evidence != nil && evidence[repoIDField] == 123 && evidence[repoNameField] == "Acme/widgets" {
					if err != nil || !strings.Contains(string(body), "fixture title") || strings.Contains(string(body), reservedPrefix) {
						t.Errorf("verified item response = %s, %v", body, err)
					}
				} else if !errors.Is(err, ErrNotFound) || len(body) != 0 {
					t.Errorf("unverified item response = %s, %v", body, err)
				}
			}
		})
	}
}

func TestScopedGraphQLBoundsConnectionPageSizes(t *testing.T) {
	const root = `repository(owner:"acme",name:"widgets")`
	for _, tt := range []struct {
		query string
		vars  map[string]any
		want  error
	}{
		{"{" + root + "{issues(first:1,last:100000){nodes{title}}}}", nil, ErrInvalid},
		{"{" + root + "{issues(first:1){nodes{comments(first:100000){totalCount}}}}}", nil, ErrInvalid},
		{"{" + root + "{issue(number:7){...Comments}}} fragment Comments on Issue {comments(last:101){totalCount}}", nil, ErrInvalid},
		{"query($n: Int=101) {" + root + "{issue(number:7){comments(first:$n){totalCount}}}}", nil, ErrInvalid},
		{"query($n: Int!) {" + root + "{issue(number:7){comments(last:$n){totalCount}}}}", map[string]any{"n": json.Number("101")}, ErrInvalid},
		{"{" + root + "{issues(first:1){nodes{comments(first:100){totalCount}}}}}", nil, nil},
		{"query($n: Int=100) {" + root + "{issue(number:7){comments(last:$n){totalCount}}}}", nil, nil},
	} {
		if _, err := PlanGraphQL(Request{Query: tt.query, Variables: tt.vars}); !errors.Is(err, tt.want) {
			t.Errorf("%s returned %v, want %v", tt.query, err, tt.want)
		}
	}
}

func TestScopedGraphQLRefusesTypeWidening(t *testing.T) {
	const root = `repository(owner:"acme",name:"widgets")`
	for _, tt := range []struct{ selection, fragments string }{
		{`issue(number:1){author{... on Node{... on Issue{title body}}}}`, ""},
		{`issue(number:1){... on Node{... on PullRequest{body headRefName}}}`, ""},
		{`issue(number:1){...Resource}`, `fragment Resource on IssueOrPullRequest{... on PullRequest{title}}`},
		{`pullRequest(number:1){...Resource}`, `fragment Resource on IssueOrPullRequest{... on Issue{title}}`},
		{`pullRequest(number:1){reviewRequests(first:1){nodes{requestedReviewer{... on Node{... on Issue{title}}}}}}`, ""},
		{`issue(number:1){author{... on Node{... on Repository{nameWithOwner}}}}`, ""},
		{`owner{... on Node{... on Issue{title}}}`, ""},
	} {
		request := Request{Query: "{" + root + "{" + tt.selection + "}}" + tt.fragments}
		if _, err := PlanGraphQL(request); !errors.Is(err, ErrUnmapped) {
			t.Errorf("registered widening type condition in %s: %v", request.Query, err)
		}
		if _, err := (&GraphQL{Request: request}).Scoped(); !errors.Is(err, ErrUnmapped) {
			t.Errorf("annotated widening type condition in %s: %v", request.Query, err)
		}
	}
}

func TestScopedGraphQLChecksAbstractResponseType(t *testing.T) {
	plan := scopedQuery(t, `{repository(owner:"acme",name:"widgets"){issue(number:1){author{login ...ActorName}}}} fragment ActorName on User{name}`)
	if !strings.Contains(plan.Request.Query, typeField+": __typename") {
		t.Fatal("provider query has no abstract type evidence")
	}
	const prefix = `{"data":{"repository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"acme/widgets","issue":{"gwProxyItemRepository":{"gwProxyRepositoryID":123,"gwProxyRepositoryName":"acme/widgets"},"author":{"login":"octo","name":"user name"`
	for _, tt := range []struct {
		extra string
		want  string
		err   error
	}{
		{`,"gwProxyType":"User"`, `"author":{"login":"octo","name":"user name"}`, nil},
		{`,"gwProxyType":"Bot"`, `"author":{"login":"octo"}`, nil},
		{`,"gwProxyType":"Issue"`, "", ErrUpstreamResponse},
		{`,"gwProxyType":"PullRequest"`, "", ErrUpstreamResponse},
		{`,"gwProxyType":"Repository"`, "", ErrUpstreamResponse},
		{`,"gwProxyType":"Actor"`, "", ErrUpstreamResponse},
		{"", "", ErrUpstreamResponse},
	} {
		body, err := plan.Project([]byte(prefix+tt.extra+"}}}}}"), 123, nil)
		if !errors.Is(err, tt.err) || (tt.err != nil && len(body) != 0) ||
			(tt.err == nil && (!strings.Contains(string(body), tt.want) || strings.Contains(string(body), reservedPrefix))) {
			t.Errorf("abstract object %q returned %s, %v", tt.extra, body, err)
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
