package policy

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
)

func TestGraphQLReadRegistration(t *testing.T) {
	for _, tc := range []struct {
		name, selection string
		operation       Operation
		perm            string
		related         []RelatedScope
		wantErr         error
	}{
		{"issue union", `hasIssuesEnabled issue:issueOrPullRequest(number:7){__typename ...on Issue{number state author{login ...on User{name}}} ...on PullRequest{number state}}`, IssueView, githubpolicy.PermIssuesRead, nil, nil},
		{"issue dependencies", `issue(number:7){title parent{number repository{id}} projectItems(first:10){nodes{project{id title}}}}`, IssueView, githubpolicy.PermIssuesRead, []RelatedScope{LinkedIssues, Projects}, nil},
		{"PR dependencies", `pullRequest(number:42){title fork:headRepository{id name} commits(last:1){nodes{commit{statusCheckRollup{contexts(first:10){pageInfo{endCursor}}}}}}}`, PullRequestView, githubpolicy.PermPullRequestsRead, []RelatedScope{HeadRepository, StatusChecks}, nil},
		{"issue list", `hasIssuesEnabled issues(first:10,after:"cursor"){nodes{number title} pageInfo{hasNextPage endCursor}}`, IssueList, githubpolicy.PermIssuesRead, nil, nil},
		{"PR list", `pullRequests(first:10,baseRefName:"main"){nodes{number title} pageInfo{hasNextPage endCursor}}`, PullRequestList, githubpolicy.PermPullRequestsRead, nil, nil},
		{"repo dependencies", `name parent{id name owner{login}}`, RepositoryView, githubpolicy.PermContentsRead, []RelatedScope{ForkParent}, nil},
		{"draft release lookup", `release(tagName:"v1"){databaseId isDraft}`, ReleaseView, githubpolicy.PermContentsRead, nil, nil},
		{"unregistered release assets", `release(tagName:"v1"){releaseAssets(first:1){nodes{name}}}`, "", "", nil, ErrUnmapped},
		{"PR without limit", `pullRequests{nodes{number}}`, "", "", nil, ErrInvalid},
		{"PR beyond limit", `pullRequests(first:101){nodes{number}}`, "", "", nil, ErrInvalid},
		{"mixed permissions", `issue(number:7){number} pullRequest(number:42){number}`, "", "", nil, ErrUnmapped},
		{"unmapped selection under alias", `pullRequest(number:42){title fake:closingIssuesReferences(first:1){totalCount}}`, "", "", nil, ErrUnmapped},
		{"unmapped selection under fragment", `pullRequest(number:42){...on PullRequest{closingIssuesReferences(first:1){totalCount}}}`, "", "", nil, ErrUnmapped},
		{"other repository join", `pullRequest(number:42){headRepository{issues(first:1){nodes{title}}}}`, "", "", nil, ErrUnmapped},
		{"invalid field", `pullRequest(number:42){outOfSchema}`, "", "", nil, ErrInvalid},
		{"non-native union shape", `issue:issueOrPullRequest(number:7){__typename ...on PullRequest{number}}`, "", "", nil, ErrUnmapped},
		{"reserved alias", `pullRequest(number:42){gwProxyTeamName:title}`, "", "", nil, ErrUnmapped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := PlanGraphQL(Request{Query: `query Native { repository(owner:"Acme", name:"Widgets"){` + tc.selection + `} }`})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got %v, want %v", err, tc.wantErr)
			}
			if err != nil {
				return
			}
			if plan.Operation != tc.operation || plan.Grant.Permission != tc.perm || plan.Grant.Target.Owner != "acme" || plan.Grant.Target.Repo != "widgets" || !slices.Equal(plan.Related, tc.related) {
				t.Fatalf("unexpected registration: %+v", plan.Read)
			}
			if !strings.Contains(plan.Request.Query, "followRenames: false") {
				t.Fatal("the rewritten query may follow a repository rename")
			}
			if tc.name == "issue union" && strings.Contains(plan.Request.Query, "PullRequest") {
				t.Fatal("Issues read selected a pull request")
			}
		})
	}
}

func TestGraphQLRejectsOtherRootsAndInvalidVariables(t *testing.T) {
	for _, request := range []Request{
		{Query: `mutation { addComment(input:{subjectId:"x",body:"y"}){clientMutationId} }`},
		{Query: `query { node(id:"OtherRepo"){id} }`},
		{Query: `query { repository(owner:"Acme",name:"Widgets"){id} other:repository(owner:"Acme",name:"Other"){id} }`},
		{Query: `query { repository(owner:"Acme",name:"Widgets",followRenames:true){id} }`},
		{Query: `query Repo { repository(owner:"Acme",name:"Widgets"){id} }`, OperationName: "Different"},
		{Query: `query List($limit:Int!){repository(owner:"Acme",name:"Widgets"){issues(first:$limit){totalCount}}}`, Variables: map[string]any{"limit": json.Number("1.5")}},
	} {
		if plan, err := PlanGraphQL(request); err == nil {
			t.Errorf("unexpectedly registered %s as %+v", request.Query, plan.Read)
		}
	}
}

func TestReviewerNormalization(t *testing.T) {
	const reviewers = `requestedReviewer{__typename ...on User{login name} ...on Team{name slug}}`
	selection := `repository(owner:"Acme",name:"Widgets"){pullRequest(number:42){reviewRequests(first:5){nodes{` + reviewers + `}}}}`
	plan, err := PlanGraphQL(Request{Query: `{` + selection + `}`})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.Request.Query, teamNameAlias+": name") {
		t.Fatal("missing compatibility alias")
	}
	const response = `{"data":{"repository":{"pullRequest":{"reviewRequests":{"nodes":[{"requestedReviewer":{"__typename":"User","name":null}},{"requestedReviewer":{"__typename":"Team","gwProxyTeamName":"Maintainers"}}]}}}},"errors":[{"message":"fixture","path":["repository","pullRequest","reviewRequests","nodes",1,"requestedReviewer","gwProxyTeamName"]}]}`
	body, err := plan.RestoreResponse([]byte(response))
	if err != nil || strings.Contains(string(body), teamNameAlias) || !strings.Contains(string(body), `"name":"Maintainers"`) || !strings.Contains(string(body), `"name":null`) || !strings.Contains(string(body), `"requestedReviewer","name"]`) {
		t.Fatalf("wrong restored payload %s: %v", body, err)
	}
	if _, err := plan.RestoreResponse([]byte(strings.Replace(response, `"__typename":"Team"`, `"__typename":"User"`, 1))); err == nil {
		t.Fatal("rewrote a non-Team field")
	}
	// The same conflict outside the registered response path remains invalid.
	if _, err := PlanGraphQL(Request{Query: `{` + strings.Replace(selection, `reviewRequests(first`, `another:reviewRequests(first`, 1) + `}`}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unexpected validation result for unrelated alias: %v", err)
	}
}

func TestRESTReadRegistration(t *testing.T) {
	for _, path := range []string{"/repos/Acme/Widgets", "/repos/Acme/Widgets/readme"} {
		plan, err := PlanREST(http.MethodGet, path, "")
		if err != nil || plan.Grant.Permission != githubpolicy.PermContentsRead || plan.Grant.Target.Owner != "acme" || plan.Grant.Target.Repo != "widgets" {
			t.Fatalf("wrong REST registration %+v: %v", plan, err)
		}
	}
	for _, request := range []struct{ method, path, query string }{
		{http.MethodPost, "/repos/Acme/Widgets/readme", ""},
		{http.MethodGet, "/repos/Acme/Widgets", "ref=main"},
		{http.MethodGet, "/repos/Acme/Widgets/readme", "ref=bad..branch"},
		{http.MethodGet, "/repos/Acme/Widgets/readme", "ref=main&ref=other"},
		{http.MethodGet, "/repos/Acme/Widgets/readme/extra", ""},
		{http.MethodGet, "/repos/Acme%2fother/Widgets/readme", ""},
	} {
		if _, err := PlanREST(request.method, request.path, request.query); err == nil {
			t.Errorf("unexpected REST registration %+v", request)
		}
	}
}

func TestRESTReleaseTagPath(t *testing.T) {
	const root = "/repos/Acme/Widgets"
	for _, tt := range []struct{ escaped, tag string }{
		{"/releases/tags/v1", "v1"},
		{"/releases/tags/v1.2.3+build.4", "v1.2.3+build.4"},
		{"/releases/tags/sdk%2Fv1.2.3", "sdk/v1.2.3"},
		{"/releases/tags/sdk%2Fpr%C3%A9%25", "sdk/pré%"},
	} {
		plan, err := PlanREST(http.MethodGet, root+tt.escaped, "")
		if err != nil || plan.Operation != ReleaseView || plan.Grant.Permission != githubpolicy.PermContentsRead ||
			plan.Grant.Target.String() != "acme/widgets" || !slices.Equal(plan.Suffix, []string{"releases", "tags", tt.tag}) {
			t.Errorf("%s registered as %+v: %v", tt.escaped, plan, err)
		}
	}
	for _, path := range []string{
		root + "/releases/tags/sdk%2F..%2Fv1.2.3",
		root + "/releases/tags/sdk%2F%252e%252e%2Fv1.2.3",
		root + "/releases/tags/sdk%252Fv1.2.3",
		root + "/releases/tags/sdk%2fv1.2.3",
		root + "/releases/tags/sdk/v1.2.3",
		root + "/releases%2Flatest",
		root + "/actions/runs/43%2Fjobs",
		root + "/%72eleases/tags/sdk%2Fv1.2.3",
		"/repos/Acme%2FWidgets/release/releases/tags/sdk%2Fv1.2.3",
	} {
		if _, err := PlanREST(http.MethodGet, path, ""); err == nil {
			t.Errorf("registered ambiguous REST path %q", path)
		}
	}
}

func TestRESTActionReadRegistration(t *testing.T) {
	const root = "/repos/Acme/Widgets"
	for _, tt := range []struct {
		path, query string
		op          Operation
		id          int64
	}{
		{"/actions/runs", "exclude_pull_requests=true&per_page=2&status=completed", RunList, 0},
		{"/actions/runs/43", "exclude_pull_requests=true", RunView, 43},
		{"/actions/runs/43/jobs", "per_page=100&page=3", RunJobs, 43},
		{"/actions/jobs/46", "", RunJob, 46},
		{"/check-runs/46/annotations", "per_page=100", RunAnnotations, 46},
		{"/actions/runs/43/artifacts", "per_page=100", RunArtifacts, 43},
		{"/actions/workflows/45", "", WorkflowView, 45},
		{"/actions/workflows", "per_page=100&page=1", WorkflowList, 0},
		{"/releases/latest", "", ReleaseView, 0},
		{"/releases/tags/v1", "", ReleaseView, 0},
		{"/releases/17", "", ReleaseView, 17},
	} {
		plan, err := PlanREST(http.MethodGet, root+tt.path, tt.query)
		if err != nil || plan.Operation != tt.op || plan.ID != tt.id {
			t.Fatalf("%s registered as %+v: %v", tt.path, plan, err)
		}
		want := githubpolicy.PermActionsRead
		if tt.op == ReleaseView {
			want = githubpolicy.PermContentsRead
		}
		if plan.Grant.Permission != want {
			t.Errorf("%s requires %q, want %q", tt.path, plan.Grant.Permission, want)
		}
		if tt.op == RunList {
			got, err := plan.NextQuery()
			if err != nil || got != "exclude_pull_requests=true&page=2&per_page=2&status=completed" {
				t.Errorf("next page %q: %v", got, err)
			}
		}
	}
	for _, tt := range []struct {
		path, query string
		want        error
	}{
		{"/actions/runs/43/logs", "", ErrUnmapped},
		{"/actions/runs/43/jobs", "exclude_pull_requests=true", ErrUnmapped},
		{"/actions/runs", "exclude_pull_requests=false", ErrUnmapped},
		{"/actions/runs", "actor=@me", ErrInvalid},
		{"/actions/runs", "page=1&page=2", ErrInvalid},
		{"/actions/runs", "page=11", ErrInvalid},
		{"/actions/runs", "per_page=101", ErrInvalid},
		{"/actions/runs", "unknown=value", ErrUnmapped},
		{"/actions/runs", "branch=bad..ref", ErrInvalid},
		{"/actions/runs", "head_sha=f00", ErrInvalid},
		{"/actions/runs/043", "", ErrUnmapped},
		{"/releases/assets/17", "", ErrUnmapped},
		{"/releases/tags/v1", "page=2", ErrUnmapped},
	} {
		if _, err := PlanREST(http.MethodGet, root+tt.path, tt.query); !errors.Is(err, tt.want) {
			t.Errorf("%s?%s returned %v, want %v", tt.path, tt.query, err, tt.want)
		}
	}
}
