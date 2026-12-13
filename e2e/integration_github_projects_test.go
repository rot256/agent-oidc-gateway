//go:build e2e

package e2e_test

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
)

// integrationProjects answers the gateway's GitHub Projects (v2) queries
// for the organization acme: project 1 holds an issue of acme/widgets and
// one of acme/secret.
type integrationProjects struct {
	adds atomic.Int64
}

func (p *integrationProjects) graphQL(raw []byte) (map[string]any, bool) {
	var in struct {
		Query     string
		Variables map[string]any
	}
	if json.Unmarshal(raw, &in) != nil || !strings.Contains(in.Query, "GatewayProject") {
		return nil, false
	}
	notFound := func(path string) map[string]any {
		return map[string]any{"type": "NOT_FOUND", "path": []any{path}, "message": "not found"}
	}
	field := map[string]any{"__typename": "ProjectV2Field", "id": "F_title", "name": "Title", "dataType": "TITLE"}
	status := map[string]any{"__typename": "ProjectV2SingleSelectField", "id": "F_status", "name": "Status", "dataType": "SINGLE_SELECT",
		"options": []any{map[string]any{"id": "O1", "name": "Done"}}}
	item := func(id, repo, title string, number int) map[string]any {
		return map[string]any{"id": id,
			"content": map[string]any{"__typename": "Issue", "title": title, "body": "", "number": number,
				"url": "https://github.com/" + repo + "/issues/" + strconv.Itoa(number), "repository": map[string]any{"nameWithOwner": repo}},
			"fieldValues": map[string]any{"nodes": []any{
				map[string]any{"__typename": "ProjectV2ItemFieldTextValue", "text": title, "field": field},
				map[string]any{"__typename": "ProjectV2ItemFieldSingleSelectValue", "name": "Done", "field": status},
			}}}
	}
	project := map[string]any{
		"number": 1, "url": "https://github.com/orgs/acme/projects/1", "shortDescription": "", "public": false, "closed": false,
		"title": "Roadmap", "id": "PVT_1", "readme": "", "owner": map[string]any{"__typename": "Organization", "login": "acme"},
		"itemCount": map[string]any{"totalCount": 2}, "fieldCount": map[string]any{"totalCount": 2},
		"fieldPage": map[string]any{"totalCount": 2, "pageInfo": map[string]any{"hasNextPage": false, "endCursor": nil}, "nodes": []any{field, status}},
		"itemPage": map[string]any{"totalCount": 2, "pageInfo": map[string]any{"hasNextPage": false, "endCursor": nil}, "nodes": []any{
			item("PVTI_1", "Acme/widgets", "Widget bug", 7), item("PVTI_2", "acme/secret", "Secret plan", 3)}},
	}
	switch {
	case strings.Contains(in.Query, "GatewayProjectOwner"):
		return map[string]any{"data": map[string]any{"user": nil, "organization": map[string]any{"login": "acme"}},
			"errors": []any{notFound("user")}}, true
	case strings.Contains(in.Query, "GatewayProjectResource"):
		return map[string]any{"data": map[string]any{"resource": map[string]any{"__typename": "Issue", "id": "I_7", "number": 7,
			"repository": map[string]any{"nameWithOwner": "Acme/widgets"}}}}, true
	case strings.Contains(in.Query, "GatewayProjectItem("):
		p.adds.Add(1)
		return map[string]any{"data": map[string]any{"result": map[string]any{"item": item("PVTI_new", "Acme/widgets", "Widget bug", 7)}}}, true
	case strings.Contains(in.Query, "GatewayProject("):
		return map[string]any{"data": map[string]any{"owner": map[string]any{"projectV2": project}}}, true
	}
	return map[string]any{"data": nil, "errors": []any{map[string]any{"type": "UNEXPECTED", "path": []any{"query"}}}}, true
}

// runIntegrationGitHubProjects runs project operations through the gateway
// process: reads need github:projects:read, the item from a repository the
// agent may not read is redacted, and item-add needs read of the issue.
func runIntegrationGitHubProjects(t *testing.T, gh *integrationGitHub, call func(*testing.T, string, any, int, any)) {
	t.Run("project operations", func(t *testing.T) {
		var view api.Project
		call(t, api.ProjectView, api.ProjectViewInput{Owner: "acme", Number: 1, IncludeFields: true}, http.StatusOK, &view)
		if view.Title != "Roadmap" || view.OwnerType != "Organization" || len(view.Fields) != 2 {
			t.Fatalf("project view = %+v", view)
		}
		var items api.Project
		call(t, api.ProjectItemList, api.ProjectListPageInput{Owner: "acme", Number: 1, Limit: 30}, http.StatusOK, &items)
		if len(items.Items) != 2 {
			t.Fatalf("project items = %+v", items.Items)
		}
		if it := items.Items[0]; it.ContentType != "Issue" || it.Title != "Widget bug" || len(it.FieldValues) != 2 {
			t.Fatalf("readable item = %+v", it)
		}
		if it := items.Items[1]; it.ContentType != "" || it.Title != "" || it.Repository != "" ||
			len(it.FieldValues) != 1 || it.FieldValues[0].Name != "Done" {
			t.Fatalf("item of acme/secret not redacted: %+v", it)
		}
		var denial struct {
			Error struct {
				Code string
				Need []map[string]any
			}
		}
		call(t, api.ProjectView, api.ProjectViewInput{Owner: "acme", Number: 2}, http.StatusForbidden, &denial)
		if denial.Error.Code != "grant_missing" || len(denial.Error.Need) != 1 || denial.Error.Need[0]["target"] != "acme/2" {
			t.Fatalf("project 2 without grant = %+v", denial)
		}
		var added api.ProjectV2ItemResult
		call(t, api.ProjectItemAdd, api.ProjectItemAddInput{Owner: "acme", Number: 1, URL: "https://github.com/Acme/widgets/issues/7"}, http.StatusOK, &added)
		if added.Item.ID != "PVTI_new" || gh.projects.adds.Load() != 1 {
			t.Fatalf("item add = %+v (%d adds)", added, gh.projects.adds.Load())
		}
		call(t, api.ProjectItemAdd, api.ProjectItemAddInput{Owner: "acme", Number: 1, URL: "https://github.com/acme/secret/issues/3"}, http.StatusForbidden, &denial)
		if denial.Error.Code != "grant_missing" || gh.projects.adds.Load() != 1 {
			t.Fatalf("item add without repo read = %+v (%d adds)", denial, gh.projects.adds.Load())
		}
	})
}
