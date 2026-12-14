package github

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// fakeProjects answers the gateway's project queries for the organization
// acme (project 1 and 2) and the user octo (project 5).
type fakeProjects struct {
	mu    sync.Mutex
	calls []string
	last  map[string]any
	// linkedPRs: the readable issue links pull requests in acme/widgets,
	// acme/secret and other/repo.
	linkedPRs bool
	// missingNumber: GitHub resolves no project with the number.
	missingNumber int
}

func (f *fakeProjects) called(op string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == op {
			n++
		}
	}
	return n
}

func projField(typ, id, name, dataType string, options ...map[string]any) map[string]any {
	f := map[string]any{"__typename": typ, "id": id, "name": name, "dataType": dataType}
	if typ == "ProjectV2SingleSelectField" {
		f["options"] = options
	}
	return f
}

var (
	fakeStatusField = projField("ProjectV2SingleSelectField", "F_status", "Status", "SINGLE_SELECT",
		map[string]any{"id": "O_todo", "name": "Todo"}, map[string]any{"id": "O_done", "name": "Done"})
	fakeTitleField  = projField("ProjectV2Field", "F_title", "Title", "TITLE")
	fakeLabelsField = projField("ProjectV2Field", "F_labels", "Labels", "LABELS")
	fakeNotesField  = projField("ProjectV2Field", "F_notes", "Notes", "TEXT")
	fakeRepoField   = projField("ProjectV2Field", "F_repo", "Repository", "REPOSITORY")
)

func fakeContentItem(id, typ, repo, title string, number int) map[string]any {
	kind := "issues"
	if typ == "PullRequest" {
		kind = "pull"
	}
	return map[string]any{
		"id": id,
		"content": map[string]any{"__typename": typ, "title": title, "body": title + " body", "number": number,
			"url": "https://github.com/" + repo + "/" + kind + "/" + itoa(number), "repository": map[string]any{"nameWithOwner": repo}},
		"fieldValues": map[string]any{"nodes": []any{
			map[string]any{"__typename": "ProjectV2ItemFieldTextValue", "text": title, "field": fakeTitleField},
			map[string]any{"__typename": "ProjectV2ItemFieldLabelValue", "labels": map[string]any{"nodes": []any{map[string]any{"name": title + "-label"}}}, "field": fakeLabelsField},
			map[string]any{"__typename": "ProjectV2ItemFieldRepositoryValue", "repository": map[string]any{"url": "https://github.com/" + repo}, "field": fakeRepoField},
			map[string]any{"__typename": "ProjectV2ItemFieldSingleSelectValue", "name": "Done", "field": fakeStatusField},
			map[string]any{"__typename": "ProjectV2ItemFieldTextValue", "text": "note on " + id, "field": fakeNotesField},
		}},
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func fakeItems() []any {
	return []any{
		fakeContentItem("I_readable", "Issue", "acme/widgets", "Readable issue", 7),
		fakeContentItem("I_secret", "Issue", "acme/secret", "Secret issue", 3),
		fakeContentItem("I_pr", "PullRequest", "acme/widgets", "Widget PR", 9),
		map[string]any{"id": "I_draft", "content": map[string]any{"__typename": "DraftIssue", "id": "DI_1", "title": "Draft", "body": "draft body"},
			"fieldValues": map[string]any{"nodes": []any{map[string]any{"__typename": "ProjectV2ItemFieldTextValue", "text": "Draft", "field": fakeTitleField}}}},
	}
}

func fakeProject(owner string, number int, ownerType string) map[string]any {
	return map[string]any{
		"number": number, "url": "https://github.com/orgs/" + owner + "/projects/" + itoa(number), "shortDescription": "desc",
		"public": false, "closed": false, "title": "Roadmap " + itoa(number), "id": "PVT_" + owner + itoa(number), "readme": "readme",
		"owner":     map[string]any{"__typename": ownerType, "login": owner},
		"itemCount": map[string]any{"totalCount": 4}, "fieldCount": map[string]any{"totalCount": 5},
	}
}

func (f *fakeProjects) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}
	body, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(body, &req)
	op := ""
	for _, name := range []string{"GatewayProjectOwner", "GatewayProjectList", "GatewayProjectNumbers", "GatewayProjectResource", "GatewayProjectItemDelete",
		"GatewayProjectItem", "GatewayProjectNode", "GatewayProjectDraftEdit", "GatewayProjectEdit", "GatewayProject"} {
		if strings.Contains(req.Query, name+"(") {
			op = name
			break
		}
	}
	f.mu.Lock()
	f.calls = append(f.calls, op)
	f.last = req.Variables
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	write := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	notFound := func(path ...any) map[string]any {
		return map[string]any{"type": "NOT_FOUND", "path": path, "message": "not found"}
	}
	login, _ := req.Variables["login"].(string)
	switch op {
	case "GatewayProjectOwner":
		switch strings.ToLower(login) {
		case "acme":
			write(map[string]any{"data": map[string]any{"user": nil, "organization": map[string]any{"login": "acme"}}, "errors": []any{notFound("user")}})
		case "octo":
			write(map[string]any{"data": map[string]any{"user": map[string]any{"login": "octo"}, "organization": nil}, "errors": []any{notFound("organization")}})
		default:
			write(map[string]any{"data": map[string]any{"user": nil, "organization": nil}, "errors": []any{notFound("user"), notFound("organization")}})
		}
	case "GatewayProject":
		number := int(req.Variables["number"].(float64))
		ownerType := "Organization"
		if strings.EqualFold(login, "octo") {
			ownerType = "User"
		}
		p := fakeProject(strings.ToLower(login), number, ownerType)
		fields := []any{fakeStatusField, fakeTitleField, fakeLabelsField, fakeNotesField, fakeRepoField}
		if strings.Contains(req.Query, "fieldPage") {
			p["fieldPage"] = graphPage(len(fields), "", fields...)
		}
		if strings.Contains(req.Query, "itemPage") {
			items := fakeItems()
			f.mu.Lock()
			linked := f.linkedPRs
			f.mu.Unlock()
			if linked {
				linkedField := projField("ProjectV2Field", "F_linked", "Linked pull requests", "LINKED_PULL_REQUESTS")
				var prs []any
				for _, u := range []string{"acme/widgets/pull/9", "acme/secret/pull/4", "other/repo/pull/5"} {
					repo := u[:strings.Index(u, "/pull/")]
					prs = append(prs, map[string]any{"url": "https://github.com/" + u, "repository": map[string]any{"nameWithOwner": repo}})
				}
				values := items[0].(map[string]any)["fieldValues"].(map[string]any)
				values["nodes"] = append(values["nodes"].([]any),
					map[string]any{"__typename": "ProjectV2ItemFieldPullRequestValue", "pullRequests": map[string]any{"nodes": prs}, "field": linkedField})
				// An issue linking only pull requests the identity may
				// not read.
				only := fakeContentItem("I_only_secret", "Issue", "acme/widgets", "Links secret", 8)
				ov := only["fieldValues"].(map[string]any)
				ov["nodes"] = append(ov["nodes"].([]any), map[string]any{"__typename": "ProjectV2ItemFieldPullRequestValue",
					"pullRequests": map[string]any{"nodes": prs[1:]}, "field": linkedField})
				items = append(items, only)
			}
			p["itemPage"] = graphPage(len(items), "", items...)
		}
		f.mu.Lock()
		missing := f.missingNumber
		f.mu.Unlock()
		if number == missing {
			write(map[string]any{"data": map[string]any{"owner": map[string]any{"projectV2": nil}}, "errors": []any{notFound("owner", "projectV2")}})
			return
		}
		write(map[string]any{"data": map[string]any{"owner": map[string]any{"projectV2": p}}})
	case "GatewayProjectList":
		nodes := []any{fakeProject("acme", 1, "Organization"), fakeProject("acme", 2, "Organization"), fakeProject("acme", 3, "Organization")}
		if first, _ := req.Variables["first"].(float64); int(first) < len(nodes) {
			write(map[string]any{"data": map[string]any{"owner": map[string]any{"login": "acme", "projectsV2": graphPage(3, "c1", nodes[:int(first)]...)}}})
			return
		}
		write(map[string]any{"data": map[string]any{"owner": map[string]any{"login": "acme", "projectsV2": graphPage(3, "", nodes...)}}})
	case "GatewayProjectNumbers":
		// Projects 1 to 3 of acme exist.
		owner := map[string]any{"login": "acme"}
		var errs []any
		for _, m := range regexp.MustCompile(`(p[0-9]+): projectV2\(number: ([0-9]+)\)`).FindAllStringSubmatch(req.Query, -1) {
			n, _ := strconv.Atoi(m[2])
			if n >= 1 && n <= 3 {
				owner[m[1]] = fakeProject("acme", n, "Organization")
			} else {
				owner[m[1]] = nil
				errs = append(errs, notFound("owner", m[1]))
			}
		}
		resp := map[string]any{"data": map[string]any{"owner": owner}}
		if len(errs) > 0 {
			resp["errors"] = errs
		}
		write(resp)
	case "GatewayProjectResource":
		u, _ := req.Variables["url"].(string)
		typ, repo, number := "Issue", "acme/widgets", 7
		switch {
		case strings.HasSuffix(u, "/acme/widgets/issues/9"), strings.HasSuffix(u, "/acme/widgets/pull/9"):
			typ, number = "PullRequest", 9
		case strings.HasSuffix(u, "/acme/secret/issues/3"):
			repo, number = "acme/secret", 3
		case strings.HasSuffix(u, "/issues/999"):
			// GitHub resolves no resource.
			write(map[string]any{"data": map[string]any{"resource": nil}})
			return
		}
		write(map[string]any{"data": map[string]any{"resource": map[string]any{"__typename": typ, "id": "C_" + itoa(number), "number": number,
			"repository":   map[string]any{"nameWithOwner": repo},
			"projectItems": map[string]any{"nodes": []any{map[string]any{"id": "I_readable", "project": map[string]any{"id": "PVT_acme1"}}}}}}})
	case "GatewayProjectItem":
		if input, _ := req.Variables["input"].(map[string]any); input["itemId"] == "PVTI_999" {
			write(map[string]any{"data": map[string]any{"result": nil}, "errors": []any{notFound("result")}})
			return
		}
		item := fakeItems()[0]
		if strings.Contains(req.Query, "archiveProjectV2Item") {
			item = fakeItems()[1]
		}
		write(map[string]any{"data": map[string]any{"result": map[string]any{"item": item}}})
	case "GatewayProjectNode":
		id, _ := req.Variables["id"].(string)
		switch {
		case strings.HasPrefix(id, "PVT_"):
			write(map[string]any{"data": map[string]any{"node": map[string]any{"__typename": "ProjectV2", "id": id, "number": 1,
				"owner": map[string]any{"__typename": "Organization", "login": "acme"}}}})
		case strings.HasPrefix(id, "DI_") && id != "DI_999":
			write(map[string]any{"data": map[string]any{"node": map[string]any{"__typename": "DraftIssue", "id": id, "title": "Draft", "body": "draft body",
				"projectV2Items": map[string]any{"nodes": []any{map[string]any{"project": map[string]any{"id": "PVT_acme2", "number": 2,
					"owner": map[string]any{"__typename": "Organization", "login": "acme"}}}}}}}})
		default:
			write(map[string]any{"data": map[string]any{"node": nil}, "errors": []any{notFound("node")}})
		}
	case "GatewayProjectDraftEdit":
		input := req.Variables["input"].(map[string]any)
		write(map[string]any{"data": map[string]any{"updateProjectV2DraftIssue": map[string]any{"draftIssue": map[string]any{
			"id": input["draftIssueId"], "title": input["title"], "body": input["body"]}}}})
	case "GatewayProjectItemDelete":
		if input, _ := req.Variables["input"].(map[string]any); input["itemId"] == "PVTI_999" {
			write(map[string]any{"data": map[string]any{"deleteProjectV2Item": nil}, "errors": []any{notFound("deleteProjectV2Item")}})
			return
		}
		write(map[string]any{"data": map[string]any{"deleteProjectV2Item": map[string]any{"deletedItemId": "I_readable"}}})
	case "GatewayProjectEdit":
		write(map[string]any{"data": map[string]any{"updateProjectV2": map[string]any{"projectV2": fakeProject("acme", 1, "Organization")}}})
	default:
		http.Error(w, `{"message":"unexpected query"}`, http.StatusBadRequest)
	}
}

func newProjectService(t *testing.T, pairs ...[2]string) (*Service, *fakeProjects, credservice.Identity) {
	t.Helper()
	fake := &fakeProjects{}
	srv := httptest.NewTLSServer(fake)
	t.Cleanup(srv.Close)
	cfg := &config.Config{
		Instance: "gw1",
		CredentialGroups: map[string][]string{
			"github": {"github:* *", "github:projects:read *", "github:projects:write *"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermRevoke: {Principals: []string{"user:" + liveApprover}},
			"github":                 {Principals: []string{"user:" + liveApprover}},
		},
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
		GitHub:    githubpolicy.GitHubConfig{Token: secret.New(liveGitHubToken)},
	}
	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), nil, credservice.WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
		return 1001, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	var identity credservice.Identity
	if len(pairs) == 0 {
		identity = enrollGitHub(t, mgr)
	} else {
		identity = grantLive(t, mgr, credservice.Identity{}, pairs...).identity
	}
	return NewService(mgr, nil, WithBaseURL(srv.URL), WithHTTPClient(srv.Client())), fake, identity
}

func valueTypes(it api.ProjectV2Item) []string {
	var out []string
	for _, v := range it.FieldValues {
		out = append(out, v.Type+":"+v.Field.Name)
	}
	return out
}

// TestProjectItemListRedactsUnreadableRepositories: an item whose issue or
// pull request is in a repository the identity may not read loses its
// content and every field value derived from it; the project's own values
// stay. Readable items and drafts are untouched.
func TestProjectItemListRedactsUnreadableRepositories(t *testing.T) {
	svc, fake, svcID := newProjectService(t,
		[2]string{githubpolicy.PermProjectsRead, "acme/1"},
		[2]string{githubpolicy.PermIssuesRead, "acme/widgets"})
	out, err := svc.ProjectItemList(t.Context(), svcID, api.ProjectListPageInput{Owner: "acme", Number: 1, Limit: 30})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Items) != 4 || len(out.Fields) != 5 || out.ItemCount != 4 {
		t.Fatalf("items=%d fields=%d count=%d", len(out.Items), len(out.Fields), out.ItemCount)
	}
	readable, secret, pr, draft := out.Items[0], out.Items[1], out.Items[2], out.Items[3]
	if readable.ContentType != "Issue" || readable.Title != "Readable issue" || readable.Repository != "acme/widgets" || len(readable.FieldValues) != 5 {
		t.Errorf("readable item = %+v", readable)
	}
	wantRedacted := []string{"ProjectV2ItemFieldSingleSelectValue:Status", "ProjectV2ItemFieldTextValue:Notes"}
	for _, it := range []api.ProjectV2Item{secret, pr} {
		if it.ContentType != "" || it.Title != "" || it.Body != "" || it.Number != 0 || it.URL != "" || it.Repository != "" {
			t.Errorf("unreadable item %s keeps content: %+v", it.ID, it)
		}
		if got := valueTypes(it); !slices.Equal(got, wantRedacted) {
			t.Errorf("unreadable item %s values = %v, want %v", it.ID, got, wantRedacted)
		}
		raw, _ := json.Marshal(it)
		for _, leak := range []string{"Secret issue", "Widget PR", "acme/secret", "-label"} {
			if strings.Contains(string(raw), leak) {
				t.Errorf("unreadable item %s leaks %q: %s", it.ID, leak, raw)
			}
		}
	}
	if draft.ContentType != "DraftIssue" || draft.Title != "Draft" || draft.DraftID != "DI_1" || len(draft.FieldValues) != 1 {
		t.Errorf("draft item = %+v", draft)
	}
	if fake.called("GatewayProjectOwner") != 1 || fake.called("GatewayProject") != 1 {
		t.Errorf("calls = %v", fake.calls)
	}
}

// TestProjectItemLinkedPullRequestsFiltered: a readable item's linked pull
// requests in repositories the identity may not read (another repository
// of the owner, another owner) are dropped, and a value left with none is
// dropped like an unset one.
func TestProjectItemLinkedPullRequestsFiltered(t *testing.T) {
	svc, fake, svcID := newProjectService(t,
		[2]string{githubpolicy.PermProjectsRead, "acme/1"},
		[2]string{githubpolicy.PermIssuesRead, "acme/widgets"},
		[2]string{githubpolicy.PermPullRequestsRead, "acme/widgets"},
		[2]string{githubpolicy.PermIssuesRead, "acme/secret"})
	fake.linkedPRs = true
	out, err := svc.ProjectItemList(t.Context(), svcID, api.ProjectListPageInput{Owner: "acme", Number: 1, Limit: 30})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Items) != 5 {
		t.Fatalf("items = %d", len(out.Items))
	}
	var linked []string
	for _, v := range out.Items[0].FieldValues {
		if v.Type == "ProjectV2ItemFieldPullRequestValue" {
			linked = append(linked, v.PullRequests...)
		}
	}
	if want := []string{"https://github.com/acme/widgets/pull/9"}; !slices.Equal(linked, want) {
		t.Errorf("linked pull requests = %v, want %v", linked, want)
	}
	only := out.Items[4]
	if only.Title != "Links secret" {
		t.Fatalf("item = %+v", only)
	}
	for _, v := range only.FieldValues {
		if v.Type == "ProjectV2ItemFieldPullRequestValue" {
			t.Errorf("value with no readable pull request kept: %+v", v)
		}
	}
	raw, _ := json.Marshal(out)
	for _, leak := range []string{"acme/secret/pull", "other/repo"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("result leaks %q", leak)
		}
	}
}

// TestProjectNumberNotFound: a project number GitHub does not resolve is a
// typed not-found naming the owner's type, which gw gh needs for gh's
// message; an owner that is neither type stays a plain 404.
func TestProjectNumberNotFound(t *testing.T) {
	svc, fake, svcID := newProjectService(t,
		[2]string{githubpolicy.PermProjectsRead, "acme/99"},
		[2]string{githubpolicy.PermProjectsRead, "octo/99"})
	fake.missingNumber = 99
	for owner, code := range map[string]errcode.Code{"acme": errcode.OrgProjectNotFound, "octo": errcode.UserProjectNotFound} {
		_, err := svc.ProjectView(t.Context(), svcID, api.ProjectViewInput{Owner: owner, Number: 99})
		var nf *projectNumberNotFoundError
		if !errors.As(err, &nf) {
			t.Fatalf("%s: err = %v", owner, err)
		}
		if p := githubProblem(err, "", "", ""); p.Status != http.StatusNotFound || p.Code != code {
			t.Errorf("%s: problem = %+v", owner, p)
		}
	}
}

// TestProjectNotFoundOutcomes: an issue URL, an item ID, a draft issue ID
// or a project ID GitHub does not resolve is a typed not-found, which gw gh
// words as gh does; a permission refusal stays one.
func TestProjectNotFoundOutcomes(t *testing.T) {
	svc, _, svcID := newProjectService(t,
		[2]string{githubpolicy.PermProjectsWrite, "acme/1"},
		[2]string{githubpolicy.PermIssuesRead, "acme/widgets"})
	ctx := t.Context()
	title := "X"
	text := "x"
	cases := []struct {
		name string
		run  func() error
		want error
		code errcode.Code
	}{
		{"item-add url", func() error {
			_, err := svc.ProjectItemAdd(ctx, svcID, api.ProjectItemAddInput{Owner: "acme", Number: 1, URL: "https://github.com/acme/widgets/issues/999"})
			return err
		}, errProjectResourceMissing, errcode.ProjectResourceNotFound},
		{"item-find url", func() error {
			_, err := svc.ProjectItemFind(ctx, svcID, api.ProjectItemFindInput{Owner: "acme", Number: 1, URL: "https://github.com/acme/widgets/issues/999"})
			return err
		}, errProjectResourceMissing, errcode.ProjectResourceNotFound},
		{"archive id", func() error {
			_, err := svc.ProjectItemArchive(ctx, svcID, api.ProjectItemInput{Owner: "acme", Number: 1, ItemID: "PVTI_999"})
			return err
		}, errProjectItemMissing, errcode.ProjectItemNotFound},
		{"delete id", func() error {
			_, err := svc.ProjectItemDelete(ctx, svcID, api.ProjectItemInput{Owner: "acme", Number: 1, ItemID: "PVTI_999"})
			return err
		}, errProjectItemMissing, errcode.ProjectItemNotFound},
		{"draft id", func() error {
			_, err := svc.ProjectDraftEdit(ctx, svcID, api.ProjectDraftEditInput{DraftID: "DI_999", Title: &title})
			return err
		}, errProjectDraftMissing, errcode.ProjectDraftNotFound},
		{"project id", func() error {
			_, err := svc.ProjectItemEdit(ctx, svcID, api.ProjectItemEditInput{ProjectID: "X_999", ItemID: "PVTI_1", FieldID: "F_notes", Text: &text})
			return err
		}, errProjectIDMissing, errcode.ProjectIDNotFound},
	}
	for _, tc := range cases {
		err := tc.run()
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
			continue
		}
		if p := githubProblem(err, "", "", ""); p.Status != http.StatusNotFound || p.Code != tc.code {
			t.Errorf("%s: problem = %+v", tc.name, p)
		}
	}
	// Without read of the repository the URL names, the refusal is a
	// missing grant, not a not-found.
	_, err := svc.ProjectItemAdd(ctx, svcID, api.ProjectItemAddInput{Owner: "acme", Number: 1, URL: "https://github.com/acme/secret/issues/999"})
	var missing *credservice.MissingGrantError
	if !errors.As(err, &missing) {
		t.Errorf("item-add without repository read = %v", err)
	}
}

// TestProjectReadNeedsProjectGrant refuses a project read without
// github:projects:read on it, naming the pair, before any GitHub call. A
// repository grant of the same name does not cover it.
func TestProjectReadNeedsProjectGrant(t *testing.T) {
	svc, fake, svcID := newProjectService(t,
		[2]string{githubpolicy.PermProjectsRead, "acme/2"},
		[2]string{githubpolicy.PermIssuesWrite, "acme/1"})
	_, err := svc.ProjectView(t.Context(), svcID, api.ProjectViewInput{Owner: "Acme", Number: 1})
	var missing *credservice.MissingGrantError
	if !errors.As(err, &missing) || missing.Pair.String() != "github:projects:read acme/1" {
		t.Fatalf("ProjectView without grant = %v", err)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("GitHub called without a grant: %v", fake.calls)
	}
}

// TestProjectOwnerType resolves user- and organization-owned projects as gh
// does and answers the typed project_owner_unknown for a login that is neither.
func TestProjectOwnerType(t *testing.T) {
	svc, _, svcID := newProjectService(t,
		[2]string{githubpolicy.PermProjectsRead, "acme/1"},
		[2]string{githubpolicy.PermProjectsRead, "octo/5"},
		[2]string{githubpolicy.PermProjectsRead, "ghost/1"})
	org, err := svc.ProjectView(t.Context(), svcID, api.ProjectViewInput{Owner: "acme", Number: 1, IncludeFields: true})
	if err != nil || org.OwnerType != "Organization" || len(org.Fields) != 5 {
		t.Fatalf("org project = %+v, %v", org, err)
	}
	user, err := svc.ProjectView(t.Context(), svcID, api.ProjectViewInput{Owner: "octo", Number: 5})
	if err != nil || user.OwnerType != "User" || user.Fields != nil {
		t.Fatalf("user project = %+v, %v", user, err)
	}
	_, err = svc.ProjectView(t.Context(), svcID, api.ProjectViewInput{Owner: "ghost", Number: 1})
	if !errors.Is(err, errProjectOwnerMissing) {
		t.Fatalf("unknown owner = %v, want errProjectOwnerMissing", err)
	}
	if p := githubProblem(err, "", "", ""); p.Status != http.StatusNotFound || p.Code != errcode.ProjectOwnerUnknown {
		t.Fatalf("unknown owner problem = %+v", p)
	}
}

func TestProjectGraphQLRateLimitPreservesWait(t *testing.T) {
	svc, _, id := newProjectService(t, [2]string{githubpolicy.PermProjectsRead, "acme/1"})
	svc.apiClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return withHeaders(jsonResponse(r, http.StatusOK, map[string]any{
			"errors": []any{map[string]any{"type": "RATE_LIMITED"}},
		}), "Retry-After", "42"), nil
	})
	t.Run("view", func(t *testing.T) {
		_, err := svc.ProjectView(t.Context(), id, api.ProjectViewInput{Owner: "acme", Number: 1})
		p := githubProblem(err, "", "", "")
		if p.Status != http.StatusTooManyRequests || p.Code != errcode.RateLimited || p.RetryAfter != 42*time.Second {
			t.Fatalf("ProjectView problem = %+v (err %v)", p, err)
		}
	})
	t.Run("list", func(t *testing.T) {
		_, err := svc.ProjectList(t.Context(), id, api.ProjectListInput{Owner: "acme", Limit: 30})
		p := githubProblem(err, "", "", "")
		if p.Status != http.StatusTooManyRequests || p.Code != errcode.RateLimited || p.RetryAfter != 42*time.Second {
			t.Fatalf("ProjectList problem = %+v (err %v)", p, err)
		}
	})
}

// TestProjectListFiltersToReadable lists only the owner's projects the
// identity may read, counting only those; with no coverage at all it does
// not call GitHub; with coverage but none of the listed readable it
// refuses.
func TestProjectListFiltersToReadable(t *testing.T) {
	svc, _, svcID := newProjectService(t,
		[2]string{githubpolicy.PermProjectsRead, "acme/1"},
		[2]string{githubpolicy.PermProjectsWrite, "acme/3"})
	out, err := svc.ProjectList(t.Context(), svcID, api.ProjectListInput{Owner: "acme", Limit: 30})
	if err != nil {
		t.Fatal(err)
	}
	var numbers []int
	for _, p := range out.Projects {
		numbers = append(numbers, p.Number)
	}
	if !slices.Equal(numbers, []int{1, 3}) || out.TotalCount != 2 || out.OwnerLogin != "acme" {
		t.Fatalf("listed %v total %d owner %q", numbers, out.TotalCount, out.OwnerLogin)
	}
	limited, err := svc.ProjectList(t.Context(), svcID, api.ProjectListInput{Owner: "acme", Limit: 1})
	if err != nil || len(limited.Projects) != 1 || limited.TotalCount != 2 {
		t.Fatalf("limit 1 = %+v, %v", limited, err)
	}

	none, fake, noneID := newProjectService(t, [2]string{githubpolicy.PermIssuesRead, "acme/widgets"})
	if _, err := none.ProjectList(t.Context(), noneID, api.ProjectListInput{Owner: "acme", Limit: 30}); !errors.Is(err, errProjectNoCoverage) {
		t.Fatalf("list without project grants = %v", err)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("GitHub called without coverage: %v", fake.calls)
	}

	other, _, otherID := newProjectService(t, [2]string{githubpolicy.PermProjectsRead, "acme/9"})
	if _, err := other.ProjectList(t.Context(), otherID, api.ProjectListInput{Owner: "acme", Limit: 30}); !errors.Is(err, errProjectsNoneReadable) {
		t.Fatalf("list with none readable = %v", err)
	}
}

// TestProjectItemAddNeedsItemRead: adding an issue or pull request to a
// project needs read of it, by the kind GitHub resolves it to.
func TestProjectItemAddNeedsItemRead(t *testing.T) {
	cases := []struct {
		name     string
		url      string
		pairs    [][2]string
		missing  string
		mutation bool
	}{
		{"issue without read", "https://github.com/acme/secret/issues/3", nil, "github:issues:read acme/secret", false},
		{"issue with read", "https://github.com/acme/widgets/issues/7", [][2]string{{githubpolicy.PermIssuesRead, "acme/widgets"}}, "", true},
		{"issue url of a pull request", "https://github.com/acme/widgets/issues/9", [][2]string{{githubpolicy.PermIssuesRead, "acme/widgets"}}, "github:pull-requests:read acme/widgets", false},
		{"pull request with read", "https://github.com/acme/widgets/pull/9", [][2]string{{githubpolicy.PermPullRequestsRead, "acme/widgets"}}, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pairs := append([][2]string{{githubpolicy.PermProjectsWrite, "acme/1"}}, tc.pairs...)
			svc, fake, svcID := newProjectService(t, pairs...)
			_, err := svc.ProjectItemAdd(t.Context(), svcID, api.ProjectItemAddInput{Owner: "acme", Number: 1, URL: tc.url})
			var missing *credservice.MissingGrantError
			if tc.missing != "" {
				if !errors.As(err, &missing) || missing.Pair.String() != tc.missing {
					t.Fatalf("err = %v, want missing %s", err, tc.missing)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if got := fake.called("GatewayProjectItem") == 1; got != tc.mutation {
				t.Fatalf("mutation sent = %v, want %v (%v)", got, tc.mutation, fake.calls)
			}
		})
	}
	svc, fake, svcID := newProjectService(t, [2]string{githubpolicy.PermProjectsWrite, "acme/1"}, [2]string{githubpolicy.PermIssuesRead, "acme/widgets"})
	for _, bad := range []string{"https://github.com/acme/widgets", "http://github.com/acme/widgets/issues/7", "https://example.com/acme/widgets/issues/7", "https://github.com/acme/widgets/issues/7?x=1"} {
		if _, err := svc.ProjectItemAdd(t.Context(), svcID, api.ProjectItemAddInput{Owner: "acme", Number: 1, URL: bad}); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("URL %q = %v, want invalid input", bad, err)
		}
	}
	if len(fake.calls) != 0 {
		t.Fatalf("GitHub called for invalid URLs: %v", fake.calls)
	}
}

// TestProjectWriteNeedsWriteGrant: read does not cover the project
// mutations.
func TestProjectWriteNeedsWriteGrant(t *testing.T) {
	svc, fake, svcID := newProjectService(t, [2]string{githubpolicy.PermProjectsRead, "acme/1"})
	var missing *credservice.MissingGrantError
	_, err := svc.ProjectItemCreate(t.Context(), svcID, api.ProjectItemCreateInput{Owner: "acme", Number: 1, Title: "t"})
	if !errors.As(err, &missing) || missing.Pair.String() != "github:projects:write acme/1" {
		t.Fatalf("create with read only = %v", err)
	}
	if _, err := svc.ProjectEdit(t.Context(), svcID, api.ProjectEditInput{Owner: "acme", Number: 1, Closed: new(true)}); !errors.As(err, &missing) {
		t.Fatalf("close with read only = %v", err)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("GitHub called without write: %v", fake.calls)
	}
}

// TestProjectItemArchiveRedactsResult: archiving an item of a repository
// the identity may not read is a project write, but its result is redacted.
func TestProjectItemArchiveRedactsResult(t *testing.T) {
	svc, _, svcID := newProjectService(t, [2]string{githubpolicy.PermProjectsWrite, "acme/1"})
	out, err := svc.ProjectItemArchive(t.Context(), svcID, api.ProjectItemInput{Owner: "acme", Number: 1, ItemID: "I_secret"})
	if err != nil {
		t.Fatal(err)
	}
	if out.Item.ContentType != "" || out.Item.Title != "" {
		t.Fatalf("archived item leaks content: %+v", out.Item)
	}
}

// TestProjectItemEditAuthorizesNodeProject: an edit names the project only
// by node ID; the gateway resolves it to owner/number and needs write
// there. Without any project write it does not look the node up.
func TestProjectItemEditAuthorizesNodeProject(t *testing.T) {
	text := "hello"
	in := api.ProjectItemEditInput{ProjectID: "PVT_acme1", ItemID: "I_readable", FieldID: "F_notes", Text: &text}

	svc, fake, svcID := newProjectService(t, [2]string{githubpolicy.PermProjectsWrite, "acme/1"})
	if _, err := svc.ProjectItemEdit(t.Context(), svcID, in); err != nil {
		t.Fatal(err)
	}
	if fake.called("GatewayProjectItem") != 1 {
		t.Fatalf("calls = %v", fake.calls)
	}
	input := fake.last["input"].(map[string]any)
	if input["projectId"] != "PVT_acme1" || input["value"].(map[string]any)["text"] != "hello" {
		t.Fatalf("mutation input = %v", input)
	}

	other, _, otherID := newProjectService(t, [2]string{githubpolicy.PermProjectsWrite, "acme/2"})
	var missing *credservice.MissingGrantError
	if _, err := other.ProjectItemEdit(t.Context(), otherID, in); !errors.As(err, &missing) || missing.Pair.String() != "github:projects:write acme/1" {
		t.Fatalf("edit of another project = %v", err)
	}

	none, fake, noneID := newProjectService(t, [2]string{githubpolicy.PermProjectsRead, "acme/1"})
	if _, err := none.ProjectItemEdit(t.Context(), noneID, in); !errors.Is(err, errProjectNoCoverage) {
		t.Fatalf("edit without project write = %v", err)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("node looked up without project write: %v", fake.calls)
	}

	for _, bad := range []api.ProjectItemEditInput{
		{ProjectID: "PVT_acme1", ItemID: "I_readable", FieldID: "F_notes"},
		{ProjectID: "PVT_acme1", ItemID: "I_readable", FieldID: "F_notes", Text: &text, Clear: true},
		{ProjectID: "PVT_acme1", ItemID: "I_readable", FieldID: "F_notes", Date: new("2024-1-2")},
	} {
		if _, err := svc.ProjectItemEdit(t.Context(), svcID, bad); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("edit %+v = %v, want invalid input", bad, err)
		}
	}
}

// TestProjectDraftEditKeepsUnchangedFields authorizes the draft issue's
// project and keeps the body when only the title changes, as gh does.
func TestProjectDraftEditKeepsUnchangedFields(t *testing.T) {
	svc, fake, svcID := newProjectService(t, [2]string{githubpolicy.PermProjectsWrite, "acme/2"})
	title := "New title"
	out, err := svc.ProjectDraftEdit(t.Context(), svcID, api.ProjectDraftEditInput{DraftID: "DI_1", Title: &title})
	if err != nil {
		t.Fatal(err)
	}
	if out.Title != "New title" || out.Body != "draft body" {
		t.Fatalf("draft = %+v", out)
	}
	if fake.called("GatewayProjectNode") != 1 || fake.called("GatewayProjectDraftEdit") != 1 {
		t.Fatalf("calls = %v", fake.calls)
	}
	wrong, _, wrongID := newProjectService(t, [2]string{githubpolicy.PermProjectsWrite, "acme/1"})
	var missing *credservice.MissingGrantError
	if _, err := wrong.ProjectDraftEdit(t.Context(), wrongID, api.ProjectDraftEditInput{DraftID: "DI_1", Title: &title}); !errors.As(err, &missing) {
		t.Fatalf("draft of another project = %v", err)
	}
}

// TestIssueProjectItemsKeepReadableProjects: an issue's projectItems list
// only projects the identity may read.
func TestIssueProjectItemsKeepReadableProjects(t *testing.T) {
	item := func(id, owner string, number int) api.ProjectItem {
		var it api.ProjectItem
		it.ID = id
		it.Project.ID, it.Project.Title, it.Project.Number, it.Project.Owner.Login = "P"+id, "Title "+id, number, owner
		return it
	}
	svc, _, svcID := newProjectService(t, [2]string{githubpolicy.PermProjectsRead, "acme/1"})
	got, err := svc.newProjectReader(t.Context(), svcID).keepReadableProjects([]api.ProjectItem{
		item("a", "Acme", 1), item("b", "acme", 2), item("c", "other", 1), item("d", "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "a" {
		t.Fatalf("kept %+v", got)
	}
}

// fakeItemProjects answers the gateway's --project queries and the REST
// issue and pull request routes they run with, for acme/widgets.
type fakeItemProjects struct {
	mu               sync.Mutex
	calls            []string
	mutations        []map[string]any
	replacedForQuery string
}

func (f *fakeItemProjects) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	write := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path != "/graphql" {
		f.calls = append(f.calls, r.Method+" "+r.URL.Path)
		switch r.Method + " " + r.URL.Path {
		case "POST /repositories/1001/issues":
			write(map[string]any{"number": 11, "title": "T", "state": "open", "html_url": "https://github.com/acme/widgets/issues/11", "user": map[string]any{"login": "x"}})
		case "GET /repositories/1001/issues/7":
			write(map[string]any{"number": 7, "title": "Seven", "state": "open", "html_url": "https://github.com/acme/widgets/issues/7", "user": map[string]any{"login": "x"}})
		case "GET /repositories/1001/pulls/42":
			write(map[string]any{"number": 42, "title": "PR", "state": "open", "html_url": "https://github.com/acme/widgets/pull/42",
				"head": map[string]any{"ref": "feature", "sha": concHeadSHA}, "base": map[string]any{"ref": "main", "sha": concHeadSHA}})
		default:
			w.WriteHeader(http.StatusNotFound)
			write(map[string]any{"message": "Not Found"})
		}
		return
	}
	var req struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}
	body, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(body, &req)
	project := func(id, title string, number int) map[string]any {
		return map[string]any{"id": id, "title": title, "number": number, "closed": false,
			"owner": map[string]any{"__typename": "Organization", "login": "acme"}}
	}
	page := map[string]any{"hasNextPage": false}
	repoID := 1001
	if f.replacedForQuery != "" && strings.Contains(req.Query, f.replacedForQuery+"(") {
		repoID++
	}
	switch {
	case strings.Contains(req.Query, "GatewayItemProjectsLinked"):
		f.calls = append(f.calls, "candidates")
		write(map[string]any{"data": map[string]any{"repository": map[string]any{"databaseId": repoID,
			"list": map[string]any{"pageInfo": page, "nodes": []any{project("PVT_acme1", "Roadmap", 1)}}}}})
	case strings.Contains(req.Query, "GatewayItemProjectsOwned"):
		// The organization's open projects span two pages: 100 others,
		// then Roadmap and Mixed.
		f.calls = append(f.calls, "owned")
		list := map[string]any{"pageInfo": map[string]any{"hasNextPage": false, "endCursor": nil},
			"nodes": []any{project("PVT_acme1", "Roadmap", 1), project("PVT_acme3", "Mixed", 3)}}
		if req.Variables["after"] == nil {
			var nodes []any
			for i := 100; i < 200; i++ {
				nodes = append(nodes, project("PVT_other"+strconv.Itoa(i), "Other "+strconv.Itoa(i), i))
			}
			list = map[string]any{"pageInfo": map[string]any{"hasNextPage": true, "endCursor": "p2"}, "nodes": nodes}
		}
		write(map[string]any{"data": map[string]any{"repository": map[string]any{"databaseId": 1001,
			"owner": map[string]any{"__typename": "Organization", "list": list}}}})
	case strings.Contains(req.Query, "GatewayItemProjectItems"):
		f.calls = append(f.calls, "items")
		n := int(req.Variables["number"].(float64))
		write(map[string]any{"data": map[string]any{"repository": map[string]any{"databaseId": repoID, "item": map[string]any{
			"id": "C_" + strconv.Itoa(n), "number": n, "projectItems": map[string]any{"pageInfo": page,
				"nodes": []any{map[string]any{"id": "PVTI_on1", "project": map[string]any{"id": "PVT_acme1"}}}}}}}})
	case strings.Contains(req.Query, "GatewayItemProjectAdd"):
		f.mutations = append(f.mutations, map[string]any{"add": req.Variables["input"]})
		write(map[string]any{"data": map[string]any{"addProjectV2ItemById": map[string]any{"item": map[string]any{"id": "PVTI_new"}}}})
	case strings.Contains(req.Query, "GatewayItemProjectRemove"):
		f.mutations = append(f.mutations, map[string]any{"remove": req.Variables["input"]})
		write(map[string]any{"data": map[string]any{"deleteProjectV2Item": map[string]any{"deletedItemId": "PVTI_on1"}}})
	default:
		w.WriteHeader(http.StatusBadRequest)
		write(map[string]any{"message": "unexpected query"})
	}
}

func newItemProjectService(t *testing.T, pairs ...[2]string) (*Service, *fakeItemProjects, credservice.Identity) {
	t.Helper()
	fake := &fakeItemProjects{}
	srv := httptest.NewTLSServer(fake)
	t.Cleanup(srv.Close)
	svc, _, identity := newProjectService(t, pairs...)
	return NewService(svc.auth, nil, WithBaseURL(srv.URL), WithHTTPClient(srv.Client())), fake, identity
}

func TestItemProjectEditsRejectChangedRepository(t *testing.T) {
	for _, query := range []string{"GatewayItemProjectsLinked", "GatewayItemProjectItems"} {
		t.Run(query, func(t *testing.T) {
			svc, fake, id := newItemProjectService(t,
				[2]string{githubpolicy.PermIssuesWrite, "acme/widgets"}, [2]string{githubpolicy.PermProjectsWrite, "acme/1"})
			fake.mu.Lock()
			fake.replacedForQuery = query
			fake.mu.Unlock()

			_, err := svc.IssueEdit(t.Context(), id, api.IssueEditInput{Repo: "acme/widgets", Number: 7, AddProjects: []string{"Roadmap"}})
			var repoErr *credservice.RepositoryError
			if !errors.As(err, &repoErr) || repoErr.Cause != credservice.RepositoryIdentityChanged || repoErr.Repository != "acme/widgets" {
				t.Fatalf("IssueEdit = %v, want the typed repository change for acme/widgets", err)
			}
			if len(fake.mutations) != 0 {
				t.Fatalf("changed repository produced mutations: %v", fake.mutations)
			}
		})
	}
}

// TestIssueCreateProjectsResolveFirst: --project titles are resolved and
// authorized before the issue is created; the issue is then added to each.
func TestIssueCreateProjectsResolveFirst(t *testing.T) {
	svc, fake, id := newItemProjectService(t,
		[2]string{githubpolicy.PermIssuesWrite, "acme/widgets"}, [2]string{githubpolicy.PermProjectsWrite, "acme/1"},
		[2]string{githubpolicy.PermProjectsRead, "acme/3"})
	out, err := svc.IssueCreate(t.Context(), IssueCreateInput{Identity: id, Repo: "acme/widgets", Title: "T", Body: "B", Projects: []string{"roadmap"}})
	if err != nil {
		t.Fatal(err)
	}
	if out.Number != 11 || len(fake.mutations) != 1 {
		t.Fatalf("created %+v, mutations %v", out, fake.mutations)
	}
	add := fake.mutations[0]["add"].(map[string]any)
	if add["projectId"] != "PVT_acme1" || add["contentId"] != "C_11" {
		t.Fatalf("add input = %v", add)
	}

	for _, tc := range []struct {
		title   string
		missing string
	}{
		{"Nope", ""},
		{"Mixed", "github:projects:write acme/3"},
	} {
		fake.calls, fake.mutations = nil, nil
		_, err := svc.IssueCreate(t.Context(), IssueCreateInput{Identity: id, Repo: "acme/widgets", Title: "T", Body: "B", Projects: []string{tc.title}})
		var missing *credservice.MissingGrantError
		var notFound *projectTitleNotFoundError
		switch {
		case tc.missing != "":
			if !errors.As(err, &missing) || missing.Pair.String() != tc.missing {
				t.Fatalf("--project %s = %v, want missing %s", tc.title, err, tc.missing)
			}
		default:
			if !errors.As(err, &notFound) || notFound.Title != tc.title {
				t.Fatalf("--project %s = %v, want not found", tc.title, err)
			}
		}
		if slices.Contains(fake.calls, "POST /repositories/1001/issues") || len(fake.mutations) != 0 {
			t.Fatalf("--project %s created the issue or changed projects: %v %v", tc.title, fake.calls, fake.mutations)
		}
	}
}

// TestIssueEditRemovesProjectItem removes the issue's item from the named
// project, and refuses a project the issue is not on.
func TestIssueEditRemovesProjectItem(t *testing.T) {
	svc, fake, id := newItemProjectService(t,
		[2]string{githubpolicy.PermIssuesWrite, "acme/widgets"}, [2]string{githubpolicy.PermProjectsWrite, "acme/1"},
		[2]string{githubpolicy.PermProjectsWrite, "acme/3"})
	out, err := svc.IssueEdit(t.Context(), id, api.IssueEditInput{Repo: "acme/widgets", Number: 7, RemoveProjects: []string{"Roadmap"}, AddProjects: []string{"Mixed"}})
	if err != nil {
		t.Fatal(err)
	}
	if out.HTMLURL != "https://github.com/acme/widgets/issues/7" || len(fake.mutations) != 2 {
		t.Fatalf("edit = %+v, mutations %v", out, fake.mutations)
	}
	if add := fake.mutations[0]["add"].(map[string]any); add["projectId"] != "PVT_acme3" || add["contentId"] != "C_7" {
		t.Fatalf("add = %v", add)
	}
	if rm := fake.mutations[1]["remove"].(map[string]any); rm["projectId"] != "PVT_acme1" || rm["itemId"] != "PVTI_on1" {
		t.Fatalf("remove = %v", rm)
	}
	fake.mutations = nil
	if _, err := svc.IssueEdit(t.Context(), id, api.IssueEditInput{Repo: "acme/widgets", Number: 7, RemoveProjects: []string{"Mixed"}}); !isGitHubStatus(err, http.StatusUnprocessableEntity) {
		t.Fatalf("remove from a project the issue is not on = %v", err)
	}
	if len(fake.mutations) != 0 {
		t.Fatalf("mutations = %v", fake.mutations)
	}
}

// TestIssueEditUnknownProjectTitle: a title that matches no project is
// refused with project_not_found naming the title and the issue, so gw gh
// can print gh's message, and nothing changes.
func TestIssueEditUnknownProjectTitle(t *testing.T) {
	svc, fake, id := newItemProjectService(t,
		[2]string{githubpolicy.PermIssuesWrite, "acme/widgets"}, [2]string{githubpolicy.PermProjectsWrite, "acme/1"})
	_, err := svc.IssueEdit(t.Context(), id, api.IssueEditInput{Repo: "acme/widgets", Number: 7, AddProjects: []string{"Roadmap", "Nope"}})
	p := githubProblem(err, "", "", "")
	if p.Status != http.StatusBadRequest || p.Code != errcode.ProjectNotFound || p.ProjectTitle != "Nope" ||
		p.ItemURL != "https://github.com/acme/widgets/issues/7" {
		t.Fatalf("problem = %+v (err %v)", p, err)
	}
	if len(fake.mutations) != 0 {
		t.Fatalf("mutations = %v", fake.mutations)
	}
}

// TestPREditProjectsOnly changes only the pull request's projects.
func TestPREditProjectsOnly(t *testing.T) {
	svc, fake, id := newItemProjectService(t,
		[2]string{githubpolicy.PermPullRequestsWrite, "acme/widgets"}, [2]string{githubpolicy.PermProjectsWrite, "acme/3"})
	out, err := svc.PREdit(t.Context(), PREditInput{Identity: id, Repo: "acme/widgets", Number: 42, AddProjects: []string{"mixed"}})
	if err != nil {
		t.Fatal(err)
	}
	if out.HTMLURL != "https://github.com/acme/widgets/pull/42" || len(fake.mutations) != 1 || slices.ContainsFunc(fake.calls, func(c string) bool { return strings.HasPrefix(c, "PATCH") }) {
		t.Fatalf("edit = %+v, calls %v, mutations %v", out, fake.calls, fake.mutations)
	}
	var missing *credservice.MissingGrantError
	if _, err := svc.PREdit(t.Context(), PREditInput{Identity: id, Repo: "acme/widgets", Number: 42, RemoveProjects: []string{"Roadmap"}}); !errors.As(err, &missing) || missing.Pair.String() != "github:projects:write acme/1" {
		t.Fatalf("remove without write = %v", err)
	}
}

// TestItemProjectsPageAndDeduplicate: a title on the organization's second
// page of open projects resolves, and titles that name the same project
// (in any case, repeated) change it once, as gh does.
func TestItemProjectsPageAndDeduplicate(t *testing.T) {
	svc, fake, id := newItemProjectService(t,
		[2]string{githubpolicy.PermIssuesWrite, "acme/widgets"}, [2]string{githubpolicy.PermProjectsWrite, "acme/1"},
		[2]string{githubpolicy.PermProjectsWrite, "acme/3"})
	_, err := svc.IssueEdit(t.Context(), id, api.IssueEditInput{Repo: "acme/widgets", Number: 7,
		AddProjects: []string{"Mixed", "mixed", "MIXED"}, RemoveProjects: []string{"Roadmap", "roadmap"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(fake.mutations) != 2 {
		t.Fatalf("mutations = %v, want one add and one remove", fake.mutations)
	}
	if add := fake.mutations[0]["add"].(map[string]any); add["projectId"] != "PVT_acme3" {
		t.Fatalf("add = %v", add)
	}
	if rm := fake.mutations[1]["remove"].(map[string]any); rm["projectId"] != "PVT_acme1" {
		t.Fatalf("remove = %v", rm)
	}
}
