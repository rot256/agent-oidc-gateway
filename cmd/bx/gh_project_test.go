package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// ghProjectFixture is a GitHub Projects (v2) GraphQL model that answers
// both gh 2.107.0's project queries and Bxtion's, projecting one data
// model onto whatever each selects (projectTestGQL). The organization Acme
// owns projects 1 (with items), 2 (closed, empty) and 3 (with an item from
// the repository Acme/secret); the user octo owns project 5.
//
// GitHub leaves out the content of items its viewer may not see. The
// Bxtion's token sees everything; the oracle's token does not see
// Acme/secret, so gh shows that item as GitHub redacts it: content null and
// no field value derived from the content. Bxtion must redact the item
// the same way for an agent without read on Acme/secret.
type ghProjectFixture struct {
	mu        sync.Mutex
	owners    map[string]map[string]any
	drafts    map[string]map[string]any
	resources map[string]map[string]any
	writes    atomic.Int64
	lastInput map[string]any
	// added and removed are the projects items were added to and removed
	// from.
	added, removed []string
	// emptyItems makes project 1 have no items.
	emptyItems bool
}

func ghProjectField(typ, id, name, dataType string, options ...[2]string) map[string]any {
	f := map[string]any{"__typename": typ, "id": id, "name": name, "dataType": dataType}
	if typ == "ProjectV2SingleSelectField" {
		opts := []any{}
		for _, o := range options {
			opts = append(opts, map[string]any{"id": o[0], "name": o[1]})
		}
		f["options"] = opts
	}
	return f
}

var (
	ghPFTitle     = ghProjectField("ProjectV2Field", "PVTF_title", "Title", "TITLE")
	ghPFStatus    = ghProjectField("ProjectV2SingleSelectField", "PVTSSF_status", "Status", "SINGLE_SELECT", [2]string{"OPT_todo", "Todo"}, [2]string{"OPT_prog", "In Progress"}, [2]string{"OPT_done", "Done"})
	ghPFLabels    = ghProjectField("ProjectV2Field", "PVTF_labels", "Labels", "LABELS")
	ghPFNotes     = ghProjectField("ProjectV2Field", "PVTF_notes", "Notes", "TEXT")
	ghPFPoints    = ghProjectField("ProjectV2Field", "PVTF_points", "Story Points", "NUMBER")
	ghPFDue       = ghProjectField("ProjectV2Field", "PVTF_due", "Due", "DATE")
	ghPFSprint    = ghProjectField("ProjectV2IterationField", "PVTIF_sprint", "Sprint", "ITERATION")
	ghPFMilestone = ghProjectField("ProjectV2Field", "PVTF_ms", "Milestone", "MILESTONE")
	ghPFRepo      = ghProjectField("ProjectV2Field", "PVTF_repo", "Repository", "REPOSITORY")
	ghPFAssignees = ghProjectField("ProjectV2Field", "PVTF_assignees", "Assignees", "ASSIGNEES")
	ghPFReviewers = ghProjectField("ProjectV2Field", "PVTF_reviewers", "Reviewers", "REVIEWERS")
	ghPFLinked    = ghProjectField("ProjectV2Field", "PVTF_linked", "Linked pull requests", "LINKED_PULL_REQUESTS")
)

func ghPFValue(typ string, field map[string]any, kv ...any) map[string]any {
	v := map[string]any{"__typename": typ, "field": field}
	for i := 0; i+1 < len(kv); i += 2 {
		v[kv[i].(string)] = kv[i+1]
	}
	return v
}

func ghPFNodes(nodes ...map[string]any) map[string]any {
	out := []any{}
	for _, n := range nodes {
		out = append(out, n)
	}
	return map[string]any{"nodes": out}
}

func ghProjectContentItem(id, typ, repo string, number int, title, body string) map[string]any {
	kind := "issues"
	if typ == "PullRequest" {
		kind = "pull"
	}
	return map[string]any{
		"id": id,
		"content": map[string]any{
			"__typename": typ, "id": "C_" + id, "title": title, "body": body, "number": number,
			"url": "https://github.com/" + repo + "/" + kind + "/" + strconv.Itoa(number), "repository": map[string]any{"nameWithOwner": repo},
		},
		"fieldValues": ghPFNodes(
			ghPFValue("ProjectV2ItemFieldTextValue", ghPFTitle, "text", title),
			ghPFValue("ProjectV2ItemFieldRepositoryValue", ghPFRepo, "repository", map[string]any{"url": "https://github.com/" + repo}),
		),
	}
}

func newGHProjectFixture(largeOrg bool) *ghProjectFixture {
	f := &ghProjectFixture{drafts: map[string]map[string]any{}, resources: map[string]map[string]any{}}
	issue := ghProjectContentItem("PVTI_1", "Issue", "Acme/widgets", 7, "Fix \x1b[31mcrash\x1b[0m <html> & \"quotes\"", "Steps:\n1. run\r\n2. crash")
	issue["fieldValues"] = ghPFNodes(
		ghPFValue("ProjectV2ItemFieldTextValue", ghPFTitle, "text", "Fix \x1b[31mcrash\x1b[0m <html> & \"quotes\""),
		ghPFValue("ProjectV2ItemFieldSingleSelectValue", ghPFStatus, "name", "In Progress"),
		ghPFValue("ProjectV2ItemFieldLabelValue", ghPFLabels, "labels", map[string]any{"nodes": []any{map[string]any{"name": "bug"}, map[string]any{"name": "p1"}}}),
		ghPFValue("ProjectV2ItemFieldTextValue", ghPFNotes, "text", "line one\nline two"),
		ghPFValue("ProjectV2ItemFieldNumberValue", ghPFPoints, "number", 3.5),
		ghPFValue("ProjectV2ItemFieldDateValue", ghPFDue, "date", "2024-03-01"),
		ghPFValue("ProjectV2ItemFieldIterationValue", ghPFSprint, "title", "Sprint 1", "startDate", "2024-02-26", "duration", 14, "iterationId", "ITER_1"),
		ghPFValue("ProjectV2ItemFieldMilestoneValue", ghPFMilestone, "milestone", map[string]any{"title": "v1.0", "description": "First", "dueOn": "2024-04-01T00:00:00Z"}),
		ghPFValue("ProjectV2ItemFieldRepositoryValue", ghPFRepo, "repository", map[string]any{"url": "https://github.com/Acme/widgets"}),
		ghPFValue("ProjectV2ItemFieldUserValue", ghPFAssignees, "users", map[string]any{"nodes": []any{map[string]any{"login": "octocat"}}}),
		ghPFValue("ProjectV2ItemFieldReviewerValue", ghPFReviewers, "reviewers", map[string]any{"nodes": []any{
			map[string]any{"__typename": "User", "login": "alice"}, map[string]any{"__typename": "Team", "name": "core"}}}),
		ghPFValue("ProjectV2ItemFieldPullRequestValue", ghPFLinked, "pullRequests", map[string]any{"nodes": []any{
			map[string]any{"url": "https://github.com/Acme/widgets/pull/42", "repository": map[string]any{"nameWithOwner": "Acme/widgets"}},
			map[string]any{"url": "https://github.com/Acme/secret/pull/4", "repository": map[string]any{"nameWithOwner": "Acme/secret"}}}}),
	)
	pr := ghProjectContentItem("PVTI_2", "PullRequest", "Acme/widgets", 42, "Add feature", "")
	draft := map[string]any{"id": "PVTI_3", "content": map[string]any{"__typename": "DraftIssue", "id": "DI_3", "title": "Draft idea", "body": "details"},
		"fieldValues": ghPFNodes(ghPFValue("ProjectV2ItemFieldTextValue", ghPFTitle, "text", "Draft idea"),
			ghPFValue("ProjectV2ItemFieldSingleSelectValue", ghPFStatus, "name", "Todo"))}
	secret := ghProjectContentItem("PVTI_4", "Issue", "Acme/secret", 3, "Secret plan", "do not leak")
	secret["fieldValues"] = ghPFNodes(
		ghPFValue("ProjectV2ItemFieldTextValue", ghPFTitle, "text", "Secret plan"),
		ghPFValue("ProjectV2ItemFieldSingleSelectValue", ghPFStatus, "name", "Done"),
		ghPFValue("ProjectV2ItemFieldLabelValue", ghPFLabels, "labels", map[string]any{"nodes": []any{map[string]any{"name": "secret-label"}}}),
		ghPFValue("ProjectV2ItemFieldTextValue", ghPFNotes, "text", "visible note"),
		ghPFValue("ProjectV2ItemFieldRepositoryValue", ghPFRepo, "repository", map[string]any{"url": "https://github.com/Acme/secret"}),
	)
	allFields := []any{ghPFTitle, ghPFStatus, ghPFLabels, ghPFNotes, ghPFPoints, ghPFDue, ghPFSprint, ghPFMilestone, ghPFRepo, ghPFAssignees, ghPFReviewers, ghPFLinked}
	project := func(owner, ownerType string, number int, title, desc, readme string, public, closed bool, fields []any, items []any) map[string]any {
		kind := "orgs"
		if ownerType == "User" {
			kind = "users"
		}
		return map[string]any{
			"number": number, "url": "https://github.com/" + kind + "/" + owner + "/projects/" + strconv.Itoa(number),
			"shortDescription": desc, "public": public, "closed": closed, "title": title,
			"id": "PVT_" + strings.ToLower(owner) + strconv.Itoa(number), "readme": readme,
			"owner":   map[string]any{"__typename": ownerType, "login": owner},
			"_fields": fields, "_items": items,
		}
	}
	acme := []any{
		project("Acme", "Organization", 1, "Roadmap", "Plans for 2024", "# Roadmap\n\nWe plan **big** things.\n\n- one\n- two", false, false, allFields, []any{issue, pr, draft}),
		project("Acme", "Organization", 2, "Old board", "", "", true, true, []any{ghPFTitle}, []any{}),
		project("Acme", "Organization", 3, "Mixed", "Has a hidden item", "", false, false, []any{ghPFTitle, ghPFStatus, ghPFLabels, ghPFNotes, ghPFRepo}, []any{secret, ghProjectContentItem("PVTI_5", "Issue", "Acme/widgets", 8, "Visible", "")}),
	}
	octo := []any{project("octo", "User", 5, "Personal", "", "", false, false, []any{ghPFTitle, ghPFStatus}, []any{draftItem("PVTI_6", "DI_6", "Todo for me")})}
	f.owners = map[string]map[string]any{
		"acme": {"__typename": "Organization", "id": "O_acme", "login": "Acme", "_projects": acme},
		"octo": {"__typename": "User", "id": "U_octo", "login": "octo", "_projects": octo},
	}
	if largeOrg {
		many := make([]any, 0, 1001)
		for i := 1; i <= 1001; i++ {
			many = append(many, project("largeorg", "Organization", i, fmt.Sprintf("Project %d", i), "", "", true, false, []any{}, []any{}))
		}
		f.owners["largeorg"] = map[string]any{"__typename": "Organization", "login": "largeorg", "id": "O_largeorg", "_projects": many}
	}
	for _, o := range f.owners {
		for _, p := range o["_projects"].([]any) {
			for _, it := range p.(map[string]any)["_items"].([]any) {
				item := it.(map[string]any)
				c := item["content"].(map[string]any)
				switch c["__typename"] {
				case "DraftIssue":
					f.drafts[c["id"].(string)] = map[string]any{"__typename": "DraftIssue", "id": c["id"], "title": c["title"], "body": c["body"], "_project": p}
				default:
					f.resources[c["url"].(string)] = map[string]any{"__typename": c["__typename"], "id": c["id"], "number": c["number"],
						"repository": c["repository"], "_item": item, "_project": p}
				}
			}
		}
	}
	// An issue that is on no project.
	f.resources["https://github.com/Acme/widgets/issues/9"] = map[string]any{"__typename": "Issue", "id": "C_9", "number": 9,
		"repository": map[string]any{"nameWithOwner": "Acme/widgets"}}
	return f
}

func draftItem(id, draftID, title string) map[string]any {
	return map[string]any{"id": id, "content": map[string]any{"__typename": "DraftIssue", "id": draftID, "title": title, "body": ""},
		"fieldValues": ghPFNodes(ghPFValue("ProjectV2ItemFieldTextValue", ghPFTitle, "text", title))}
}

var reGQLArg = regexp.MustCompile(`(\w+)\s*:\s*(\$\w+|-?\d+|"[^"]*"|null)`)

// gqlArgs reads a field's arguments, resolving $variables.
func gqlArgs(args string, vars map[string]any) map[string]any {
	out := map[string]any{}
	for _, m := range reGQLArg.FindAllStringSubmatch(args, -1) {
		raw := m[2]
		switch {
		case strings.HasPrefix(raw, "$"):
			out[m[1]] = vars[raw[1:]]
		case raw == "null":
			out[m[1]] = nil
		case strings.HasPrefix(raw, `"`):
			out[m[1]] = strings.Trim(raw, `"`)
		default:
			n, _ := strconv.Atoi(raw)
			out[m[1]] = float64(n)
		}
	}
	return out
}

func gqlInt(v any, def int) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	}
	return def
}

// connection pages nodes by args (first, after).
func gqlConnection(nodes []any, args map[string]any) map[string]any {
	start := 0
	if after, ok := args["after"].(string); ok && after != "" {
		start, _ = strconv.Atoi(strings.TrimPrefix(after, "c"))
	}
	first := gqlInt(args["first"], len(nodes))
	end := min(start+first, len(nodes))
	if start > end {
		start = end
	}
	var cursor any
	if end > start {
		cursor = "c" + strconv.Itoa(end)
	}
	return map[string]any{
		"totalCount": len(nodes),
		"pageInfo":   map[string]any{"hasNextPage": end < len(nodes), "endCursor": cursor},
		"nodes":      append([]any{}, nodes[start:end]...),
	}
}

// contentDerived are the field value types GitHub derives from the item's
// content.
var contentDerived = map[string]bool{
	"ProjectV2ItemFieldLabelValue": true, "ProjectV2ItemFieldMilestoneValue": true, "ProjectV2ItemFieldPullRequestValue": true,
	"ProjectV2ItemFieldRepositoryValue": true, "ProjectV2ItemFieldUserValue": true, "ProjectV2ItemFieldReviewerValue": true,
}

// viewItem is the item as the caller sees it: the oracle's token does not
// see Acme/secret.
func viewItem(item map[string]any, gateway bool) map[string]any {
	c, _ := item["content"].(map[string]any)
	repo, _ := c["repository"].(map[string]any)
	if gateway {
		return item
	}
	if repo == nil || repo["nameWithOwner"] != "Acme/secret" {
		return withoutSecretLinkedPRs(item)
	}
	var values []any
	for _, n := range item["fieldValues"].(map[string]any)["nodes"].([]any) {
		v := n.(map[string]any)
		field := v["field"].(map[string]any)
		if contentDerived[v["__typename"].(string)] || field["dataType"] == "TITLE" {
			continue
		}
		values = append(values, v)
	}
	return map[string]any{"id": item["id"], "content": nil, "fieldValues": map[string]any{"nodes": values}}
}

// withoutSecretLinkedPRs drops the linked pull requests in Acme/secret,
// which GitHub leaves out for a viewer that may not see them.
func withoutSecretLinkedPRs(item map[string]any) map[string]any {
	fv, _ := item["fieldValues"].(map[string]any)
	if fv == nil {
		return item
	}
	var values []any
	for _, n := range fv["nodes"].([]any) {
		v := n.(map[string]any)
		if v["__typename"] == "ProjectV2ItemFieldPullRequestValue" {
			var prs []any
			for _, pr := range v["pullRequests"].(map[string]any)["nodes"].([]any) {
				if pr.(map[string]any)["repository"].(map[string]any)["nameWithOwner"] != "Acme/secret" {
					prs = append(prs, pr)
				}
			}
			copied := map[string]any{}
			for k, x := range v {
				copied[k] = x
			}
			copied["pullRequests"] = map[string]any{"nodes": prs}
			v = copied
		}
		values = append(values, v)
	}
	out := map[string]any{}
	for k, x := range item {
		out[k] = x
	}
	out["fieldValues"] = map[string]any{"nodes": values}
	return out
}

func (f *ghProjectFixture) projectObject(p map[string]any, gateway bool, vars map[string]any) map[string]any {
	obj := map[string]any{}
	for k, v := range p {
		if !strings.HasPrefix(k, "_") {
			obj[k] = v
		}
	}
	fields := p["_fields"].([]any)
	items := p["_items"].([]any)
	if f.emptyItems && p["number"] == 1 {
		items = []any{}
	}
	obj["__resolve_fields"] = func(_, args string) any { return gqlConnection(fields, gqlArgs(args, vars)) }
	obj["__resolve_items"] = func(_, args string) any {
		var seen []any
		for _, it := range items {
			seen = append(seen, viewItem(it.(map[string]any), gateway))
		}
		return gqlConnection(seen, gqlArgs(args, vars))
	}
	return obj
}

// projectFixtureQuery reports whether a query is about projects.
var reProjectQuery = regexp.MustCompile(`projectV2|projectsV2|ProjectV2|UserOrgOwner|GatewayProjectOwner|resource\(url|addProjectV2|DraftIssue`)

func (f *ghProjectFixture) serveGraphQL(w http.ResponseWriter, gateway bool, raw []byte) bool {
	var req struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}
	if json.Unmarshal(raw, &req) != nil {
		return false
	}
	q := req.Query
	mine := reProjectQuery.MatchString(q) && !strings.Contains(q, "repository(") ||
		strings.Contains(q, "projectsV2") || strings.Contains(q, "GatewayItemProject") ||
		strings.Contains(q, "IssueProjectItems") || strings.Contains(q, "PullRequestProjectItems")
	if !mine {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	vars := req.Variables
	// Substitute variables into argument text for the resolvers.
	resolveArgs := func(args string) map[string]any { return gqlArgs(args, vars) }
	var errs []any
	notFoundMsg := func(msg string, path ...any) {
		errs = append(errs, map[string]any{"type": "NOT_FOUND", "path": path, "message": msg})
	}
	notFound := func(path ...any) { notFoundMsg(fmt.Sprintf("Could not resolve to a node at %v.", path), path...) }
	// unresolvedID is GitHub's error for a node ID that resolves to nothing.
	unresolvedID := func(id any, path ...any) {
		notFoundMsg(fmt.Sprintf("Could not resolve to a node with the global id of '%v'", id), path...)
	}
	ownerResolver := func(typ string) func(alias, args string) any {
		return func(alias, args string) any {
			login, _ := resolveArgs(args)["login"].(string)
			o := f.owners[strings.ToLower(login)]
			if o == nil || o["__typename"] != typ {
				// GitHub's messages for a login that is not of the type.
				article := "a"
				if typ == "Organization" {
					article = "an"
				}
				notFoundMsg(fmt.Sprintf("Could not resolve to %s %s with the login of '%s'.", article, typ, login), alias)
				return nil
			}
			obj := map[string]any{"__typename": o["__typename"], "id": o["id"], "login": o["login"]}
			projects := o["_projects"].([]any)
			obj["__resolve_projectV2"] = func(pAlias, pArgs string) any {
				n := gqlInt(resolveArgs(pArgs)["number"], 0)
				for _, p := range projects {
					if p.(map[string]any)["number"] == n {
						return f.projectObject(p.(map[string]any), gateway, vars)
					}
				}
				// GitHub's message for a project number the owner lacks.
				notFoundMsg(fmt.Sprintf("Could not resolve to a ProjectV2 with the number %d.", n), alias, pAlias)
				return nil
			}
			obj["__resolve_projectsV2"] = func(_, pArgs string) any {
				var objs []any
				for _, p := range projects {
					objs = append(objs, f.projectObject(p.(map[string]any), gateway, vars))
				}
				return gqlConnection(objs, resolveArgs(pArgs))
			}
			return obj
		}
	}
	findProject := func(id string) map[string]any {
		for _, o := range f.owners {
			for _, p := range o["_projects"].([]any) {
				if p.(map[string]any)["id"] == id {
					return p.(map[string]any)
				}
			}
		}
		return nil
	}
	findItem := func(id string) map[string]any {
		for _, o := range f.owners {
			for _, p := range o["_projects"].([]any) {
				for _, it := range p.(map[string]any)["_items"].([]any) {
					if it.(map[string]any)["id"] == id {
						return it.(map[string]any)
					}
				}
			}
		}
		return nil
	}
	input := func(args string) map[string]any {
		in, _ := resolveArgs(args)["input"].(map[string]any)
		f.lastInput = in
		f.writes.Add(1)
		return in
	}
	itemResult := func(key string) func(alias, args string) any {
		return func(alias, args string) any {
			in := input(args)
			if pid, ok := in["projectId"]; ok && key == "projectV2Item" && findProject(fmt.Sprint(pid)) == nil {
				unresolvedID(pid, alias)
				return nil
			}
			id, _ := in["itemId"].(string)
			item := findItem(id)
			if item == nil {
				unresolvedID(id, alias)
				return nil
			}
			return map[string]any{key: viewItem(item, gateway)}
		}
	}
	// openProjects is the open projects of owner as projectsV2(query:
	// "is:open") lists them.
	openProjects := func(owner string) []any {
		var out []any
		for _, p := range f.owners[strings.ToLower(owner)]["_projects"].([]any) {
			if p.(map[string]any)["closed"] != true {
				out = append(out, f.projectObject(p.(map[string]any), gateway, vars))
			}
		}
		return out
	}
	projectsArg := func(owner string) func(alias, args string) any {
		return func(_, args string) any {
			a := resolveArgs(args)
			nodes := openProjects(owner)
			if a["query"] != "is:open" {
				nodes = nil
				for _, p := range f.owners[strings.ToLower(owner)]["_projects"].([]any) {
					nodes = append(nodes, f.projectObject(p.(map[string]any), gateway, vars))
				}
			}
			if a["first"] == nil {
				a["first"] = float64(100)
			}
			return gqlConnection(nodes, a)
		}
	}
	// itemOf is issue or pull request number of Acme/widgets with the
	// project items the fixture holds for it.
	itemOf := func(typ string, number int) map[string]any {
		obj := map[string]any{"__typename": typ, "id": fmt.Sprintf("C_%s_%d", typ, number), "number": number}
		var items []any
		for _, res := range f.resources {
			if res["__typename"] == typ && gqlInt(res["number"], 0) == number && res["_item"] != nil {
				p := res["_project"].(map[string]any)
				items = append(items, map[string]any{"id": res["_item"].(map[string]any)["id"],
					"project": map[string]any{"id": p["id"], "title": p["title"]}})
			}
		}
		obj["__resolve_projectItems"] = func(_, args string) any {
			a := resolveArgs(args)
			if a["first"] == nil {
				a["first"] = float64(100)
			}
			return gqlConnection(items, a)
		}
		return obj
	}
	root := map[string]any{
		"__resolve_repository": func(alias, args string) any {
			a := resolveArgs(args)
			name, _ := a["name"].(string)
			owner, _ := a["owner"].(string)
			if !strings.EqualFold(owner, "Acme") || !strings.EqualFold(name, "widgets") {
				notFound(alias)
				return nil
			}
			linked := []any{}
			for _, p := range openProjects("acme") {
				if p.(map[string]any)["number"] != 3 {
					linked = append(linked, p)
				}
			}
			return map[string]any{
				"databaseId": testGHRepoID, "fullDatabaseId": strconv.FormatInt(testGHRepoID, 10), "nameWithOwner": "Acme/widgets",
				"__resolve_projectsV2": func(_, pArgs string) any {
					pa := resolveArgs(pArgs)
					if pa["first"] == nil {
						pa["first"] = float64(100)
					}
					return gqlConnection(linked, pa)
				},
				"owner": map[string]any{"__typename": "Organization", "login": "Acme", "__resolve_projectsV2": projectsArg("acme")},
				"__resolve_issue": func(_, iArgs string) any {
					return itemOf("Issue", gqlInt(resolveArgs(iArgs)["number"], 0))
				},
				"__resolve_pullRequest": func(_, iArgs string) any {
					return itemOf("PullRequest", gqlInt(resolveArgs(iArgs)["number"], 0))
				},
			}
		},
		"__resolve_viewer": func(string, string) any {
			return map[string]any{"__typename": "User", "login": "oracle-user", "id": "U_oracle",
				"__resolve_projectsV2": func(_, args string) any { return gqlConnection([]any{}, resolveArgs(args)) }}
		},
		"__resolve_user":         ownerResolver("User"),
		"__resolve_organization": ownerResolver("Organization"),
		"__resolve_resource": func(alias, args string) any {
			u, _ := resolveArgs(args)["url"].(string)
			res := f.resources[u]
			if res == nil {
				return nil
			}
			obj := map[string]any{"__typename": res["__typename"], "id": res["id"], "number": res["number"], "repository": res["repository"]}
			var items []any
			if it, ok := res["_item"].(map[string]any); ok {
				items = []any{map[string]any{"id": it["id"], "project": map[string]any{"id": res["_project"].(map[string]any)["id"]}}}
			}
			obj["__resolve_projectItems"] = func(_, pArgs string) any { return gqlConnection(items, resolveArgs(pArgs)) }
			return obj
		},
		"__resolve_node": func(alias, args string) any {
			id, _ := resolveArgs(args)["id"].(string)
			if p := findProject(id); p != nil {
				return map[string]any{"__typename": "ProjectV2", "id": id, "number": p["number"], "owner": p["owner"]}
			}
			if d := f.drafts[id]; d != nil {
				return map[string]any{"__typename": "DraftIssue", "id": id, "title": d["title"], "body": d["body"],
					"projectV2Items": map[string]any{"nodes": []any{map[string]any{"project": f.projectObject(d["_project"].(map[string]any), gateway, vars)}}}}
			}
			unresolvedID(id, alias)
			return nil
		},
		"__resolve_addProjectV2ItemById": func(alias, args string) any {
			in := input(args)
			f.added = append(f.added, fmt.Sprint(in["projectId"]))
			for u, res := range f.resources {
				if res["id"] == in["contentId"] {
					item := ghProjectContentItem("PVTI_new", res["__typename"].(string), res["repository"].(map[string]any)["nameWithOwner"].(string), gqlInt(res["number"], 0), "Added "+u, "")
					return map[string]any{"item": viewItem(item, gateway)}
				}
			}
			// An issue or pull request the fixture does not model (just
			// created).
			return map[string]any{"item": map[string]any{"id": "PVTI_created", "content": nil, "fieldValues": ghPFNodes()}}
		},
		"__resolve_addProjectV2DraftIssue": func(_, args string) any {
			in := input(args)
			title, _ := in["title"].(string)
			body, _ := in["body"].(string)
			return map[string]any{"projectItem": map[string]any{"id": "PVTI_draft", "content": map[string]any{"__typename": "DraftIssue", "id": "DI_new", "title": title, "body": body},
				"fieldValues": ghPFNodes(ghPFValue("ProjectV2ItemFieldTextValue", ghPFTitle, "text", title))}}
		},
		"__resolve_archiveProjectV2Item":          itemResult("item"),
		"__resolve_unarchiveProjectV2Item":        itemResult("item"),
		"__resolve_updateProjectV2ItemFieldValue": itemResult("projectV2Item"),
		"__resolve_clearProjectV2ItemFieldValue":  itemResult("projectV2Item"),
		"__resolve_deleteProjectV2Item": func(alias, args string) any {
			in := input(args)
			if id, _ := in["itemId"].(string); findItem(id) == nil {
				unresolvedID(id, alias)
				return nil
			}
			f.removed = append(f.removed, fmt.Sprint(in["projectId"]))
			return map[string]any{"deletedItemId": in["itemId"]}
		},
		"__resolve_updateProjectV2DraftIssue": func(alias, args string) any {
			in := input(args)
			d := f.drafts[in["draftIssueId"].(string)]
			if d == nil {
				unresolvedID(in["draftIssueId"], alias)
				return nil
			}
			if t, ok := in["title"].(string); ok {
				d["title"] = t
			}
			if b, ok := in["body"].(string); ok {
				d["body"] = b
			}
			return map[string]any{"draftIssue": map[string]any{"id": d["id"], "title": d["title"], "body": d["body"]}}
		},
		"__resolve_updateProjectV2": func(alias, args string) any {
			in := input(args)
			p := findProject(fmt.Sprint(in["projectId"]))
			if p == nil {
				unresolvedID(in["projectId"], alias)
				return nil
			}
			for k, field := range map[string]string{"title": "title", "shortDescription": "shortDescription", "readme": "readme", "public": "public", "closed": "closed"} {
				if v, ok := in[k]; ok {
					p[field] = v
				}
			}
			return map[string]any{"projectV2": f.projectObject(p, gateway, vars)}
		},
	}
	frags, fields := parseTestGQLSelection(req.Query)
	data := projectTestGQL(root, fields, frags)
	resp := map[string]any{"data": data}
	if len(errs) > 0 {
		resp["errors"] = errs
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
	return true
}

// ghProjectPTY runs bin on a fresh 80x24 PTY whose terminal answers gh's
// background query as dark.
func ghProjectPTY(t *testing.T, dir string, env []string, bin string, args ...string) (int, []byte, []byte) {
	t.Helper()
	ptm, pts, err := openTestPTY()
	if err != nil {
		t.Fatalf("openTestPTY: %v", err)
	}
	defer ptm.Close()
	_ = unix.IoctlSetWinsize(int(pts.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 80})
	if termios, tErr := unix.IoctlGetTermios(int(pts.Fd()), ioctlReadTermios); tErr == nil {
		termios.Oflag &^= unix.ONLCR
		_ = unix.IoctlSetTermios(int(pts.Fd()), ioctlWriteTermios, termios)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdin = pts
	cmd.Stdout = pts
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		_ = pts.Close()
		t.Fatalf("start PTY %s %v: %v", bin, args, err)
	}
	_ = pts.Close()
	out := serveTestTerminal(ptm, testTermDarkBackground)
	wErr := cmd.Wait()
	code := 0
	if wErr != nil {
		var ee *exec.ExitError
		if !errors.As(wErr, &ee) {
			t.Fatalf("wait PTY %s %v: %v", bin, args, wErr)
		}
		code = ee.ExitCode()
	}
	return code, out, errBuf.Bytes()
}

// ghProjectEnv is the gh oracle and bx gh, each in its own environment,
// against one Bxtion harness whose fake GitHub models projects.
type ghProjectEnv struct {
	h          *ghGatewayHarness
	fixture    *ghProjectFixture
	oracle     string
	gw         string
	dir        string
	oracleEnv  func(extra ...string) []string
	gwEnv      func(extra ...string) []string
	nativeEnv  func(extra ...string) []string
	poisonMark string
}

func newGHProjectEnv(t *testing.T, pairs ...string) *ghProjectEnv {
	t.Helper()
	oracle := requireGHOracle(t)
	h := startGHGatewayHarness(t, time.Now().UTC().Truncate(time.Second), 7*24*time.Hour, 30*24*time.Hour)
	fixture := newGHProjectFixture(false)
	h.upstream.state.mu.Lock()
	h.upstream.state.projects = fixture
	h.upstream.state.mu.Unlock()

	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	stateDir := filepath.Join(root, "gw-state")
	homeOracle := filepath.Join(root, "home-oracle")
	homeGW := filepath.Join(root, "home-gw")
	poisonDir := filepath.Join(root, "poison")
	oracleBin := filepath.Join(root, "oracle-path")
	work := filepath.Join(root, "work")
	tmp := filepath.Join(root, "tmp")
	for _, d := range []string{stateDir, homeOracle, homeGW, poisonDir, oracleBin, work, tmp} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	requireNoGHTelemetry(t, homeOracle)
	if err := os.Symlink(oracle, filepath.Join(oracleBin, "gh")); err != nil {
		t.Fatal(err)
	}
	mark := installPoisonGH(t, poisonDir)
	enrollEnv := func(k string) string {
		return map[string]string{
			gwclient.EnvDir:         stateDir,
			gwclient.EnvOrigin:      h.origin,
			gwclient.EnvServerCert:  h.pinFile,
			gwclient.EnvClientToken: h.token,
		}[k]
	}
	if _, err := gwclient.Init(t.Context(), gwclient.InitOptions{Cwd: root, Getenv: enrollEnv, Now: h.Now}); err != nil {
		t.Fatalf("init: %v", err)
	}
	if len(pairs) > 0 {
		var out, errOut bytes.Buffer
		if code := run(t.Context(), append([]string{"add"}, pairs...), root, enrollEnv, &out, &errOut, h.Now); code != exitPending {
			t.Fatalf("bx add: code=%d err=%s", code, errOut.String())
		}
		_, rest, _ := strings.Cut(out.String(), "request_id: ")
		id, _, _ := strings.Cut(rest, "\n")
		approvePending(t, h.mgr, id, "admin")
	}
	common := []string{"GOMAXPROCS=2", "LC_ALL=C", "TZ=UTC", "COLUMNS=80", "TMPDIR=" + tmp, ghTelemetryOff}
	e := &ghProjectEnv{h: h, fixture: fixture, oracle: oracle, gw: gwBin, dir: work, poisonMark: mark}
	e.oracleEnv = func(extra ...string) []string {
		return append(append([]string{
			"PATH=/usr/bin:/bin", "HOME=" + homeOracle,
			"XDG_CONFIG_HOME=" + filepath.Join(homeOracle, "xdg"), "GH_CONFIG_DIR=" + filepath.Join(homeOracle, "ghcfg"),
			"GH_TOKEN=" + testGHOracleToken, "HTTPS_PROXY=" + h.upstream.proxyURL, "HTTP_PROXY=" + h.upstream.proxyURL,
			"SSL_CERT_FILE=" + h.upstream.caFile,
		}, common...), extra...)
	}
	gwBase := func(path string, extra ...string) []string {
		return append(append([]string{
			"PATH=" + path, "HOME=" + homeGW, "XDG_CONFIG_HOME=" + filepath.Join(homeGW, "xdg"),
			gwclient.EnvDir + "=" + stateDir, gwclient.EnvOrigin + "=" + h.origin, gwclient.EnvServerCert + "=" + h.pinFile,
		}, common...), extra...)
	}
	e.gwEnv = func(extra ...string) []string { return gwBase(poisonDir+":/usr/bin:/bin", extra...) }
	// nativeEnv lets bx gh hand off to the oracle as native gh, with the
	// oracle's credentials and proxy.
	e.nativeEnv = func(extra ...string) []string {
		return gwBase(oracleBin+":/usr/bin:/bin", append([]string{
			"GH_TOKEN=" + testGHOracleToken, "HTTPS_PROXY=" + h.upstream.proxyURL, "HTTP_PROXY=" + h.upstream.proxyURL,
			"SSL_CERT_FILE=" + h.upstream.caFile, "GH_CONFIG_DIR=" + filepath.Join(homeOracle, "ghcfg"),
		}, extra...)...)
	}
	return e
}

func (e *ghProjectEnv) reset(largeOrg bool) {
	fresh := newGHProjectFixture(largeOrg)
	e.fixture.mu.Lock()
	e.fixture.owners, e.fixture.drafts, e.fixture.resources = fresh.owners, fresh.drafts, fresh.resources
	e.fixture.emptyItems = false
	e.fixture.lastInput = nil
	e.fixture.added, e.fixture.removed = nil, nil
	e.fixture.mu.Unlock()
	e.fixture.writes.Store(0)
}

type ghProjectCase struct {
	name string
	args []string
	env  []string
	// emptyItems: project 1 has no items.
	emptyItems bool
	wantCode   int
	wantWrites int64
	// native: bx gh hands the command to native gh (no Bxtion call).
	native bool
	// tty runs both on a terminal.
	tty bool
}

func (e *ghProjectEnv) runCase(t *testing.T, tc ghProjectCase) {
	t.Helper()
	// Only the large-owner listing cases need 1,001 extra projects on each side.
	largeOrg := slices.Contains(tc.args, "largeorg")
	e.reset(largeOrg)
	e.fixture.mu.Lock()
	if strings.HasPrefix(tc.name, "pages") {
		boards := e.fixture.owners["acme"]["_projects"].([]any)
		board := boards[0].(map[string]any)
		for i := 1; i <= 128; i++ {
			n := strconv.Itoa(i)
			board["_items"] = append(board["_items"].([]any), draftItem("PVTI_new"+n, "DI_new"+n, "Draft 🌎 "+n))
		}
		for i := 1; i <= 25; i++ {
			n := strconv.Itoa(i)
			board["_fields"] = append(board["_fields"].([]any), ghProjectField("ProjectV2Field", "PVTF_new"+n, "New "+n, "TEXT"))
		}
		boards[0], boards[1] = boards[1], boards[0]
	}
	if strings.HasPrefix(tc.name, "missingowner") {
		delete(e.fixture.owners, "acme")
	}
	if strings.HasPrefix(tc.name, "emptyfields") {
		e.fixture.owners["acme"]["_projects"].([]any)[0].(map[string]any)["_fields"] = []any{}
	}
	if strings.HasPrefix(tc.name, "emptyowner") {
		e.fixture.owners["acme"]["_projects"] = []any{}
	}
	e.fixture.emptyItems = tc.emptyItems
	e.fixture.mu.Unlock()
	var oCode, gCode int
	var oOut, oErr, gOut, gErr []byte
	gwEnv := e.gwEnv
	if tc.native {
		gwEnv = e.nativeEnv
	}
	if tc.tty {
		oCode, oOut, oErr = ghProjectPTY(t, e.dir, e.oracleEnv(tc.env...), e.oracle, tc.args...)
	} else {
		o := runCapturedSubprocess(t, e.dir, e.oracleEnv(tc.env...), nil, e.oracle, tc.args...)
		oCode, oOut, oErr = o.code, o.stdout, o.stderr
	}
	oWrites := e.fixture.writes.Load()
	e.reset(largeOrg)
	e.fixture.mu.Lock()
	if strings.HasPrefix(tc.name, "pages") {
		boards := e.fixture.owners["acme"]["_projects"].([]any)
		board := boards[0].(map[string]any)
		for i := 1; i <= 128; i++ {
			n := strconv.Itoa(i)
			board["_items"] = append(board["_items"].([]any), draftItem("PVTI_new"+n, "DI_new"+n, "Draft 🌎 "+n))
		}
		for i := 1; i <= 25; i++ {
			n := strconv.Itoa(i)
			board["_fields"] = append(board["_fields"].([]any), ghProjectField("ProjectV2Field", "PVTF_new"+n, "New "+n, "TEXT"))
		}
		boards[0], boards[1] = boards[1], boards[0]
	}
	if strings.HasPrefix(tc.name, "missingowner") {
		delete(e.fixture.owners, "acme")
	}
	if strings.HasPrefix(tc.name, "emptyfields") {
		e.fixture.owners["acme"]["_projects"].([]any)[0].(map[string]any)["_fields"] = []any{}
	}
	if strings.HasPrefix(tc.name, "emptyowner") {
		e.fixture.owners["acme"]["_projects"] = []any{}
	}
	e.fixture.emptyItems = tc.emptyItems
	e.fixture.mu.Unlock()
	hits := e.h.gatewayHits.Load()
	if tc.tty {
		gCode, gOut, gErr = ghProjectPTY(t, e.dir, gwEnv(tc.env...), e.gw, append([]string{"gh"}, tc.args...)...)
	} else {
		g := runCapturedSubprocess(t, e.dir, gwEnv(tc.env...), nil, e.gw, append([]string{"gh"}, tc.args...)...)
		gCode, gOut, gErr = g.code, g.stdout, g.stderr
	}
	gWrites := e.fixture.writes.Load()
	contacted := e.h.gatewayHits.Load() != hits
	if tc.native && contacted {
		t.Fatalf("native case contacted Bxtion")
	}
	if (tc.wantCode >= 0 && oCode != tc.wantCode) || gCode != oCode {
		t.Fatalf("exit codes: gw=%d oracle=%d want=%d\n  gw out=%q err=%q\n  oracle out=%q err=%q", gCode, oCode, tc.wantCode, gOut, gErr, oOut, oErr)
	}
	if (tc.wantWrites >= 0 && oWrites != tc.wantWrites) || gWrites != oWrites {
		t.Fatalf("writes: gw=%d oracle=%d want=%d", gWrites, oWrites, tc.wantWrites)
	}
	if !bytes.Equal(gOut, oOut) {
		t.Fatalf("stdout differs:\n  gw    =%q\n  oracle=%q\n  gw err=%q", gOut, oOut, gErr)
	}
	if !bytes.Equal(gErr, oErr) {
		t.Fatalf("stderr differs:\n  gw    =%q\n  oracle=%q", gErr, oErr)
	}
}

// TestGHProjectOracle compares bx gh project with gh 2.107.0 for every
// routed command and output mode.
func TestGHProjectOracle(t *testing.T) {
	t.Parallel()
	e := newGHProjectEnv(t,
		"github:projects:read=Acme/99", "github:projects:write=Acme/1", "github:projects:read=Acme/2", "github:projects:read=Acme/3",
		"github:projects:write=octo/5", "github:projects:read=octo/77", "github:issues:read=Acme/widgets", "github:pull-requests:read=Acme/widgets")
	jqItems := `.items[] | [.id, .content.type // "-", .status // "-"] | @tsv`
	tmpl := `{{range .projects}}{{.number}} {{.title}} {{.owner.login}}{{"\n"}}{{end}}`
	cases := []ghProjectCase{
		{name: "review_list_positional", args: []string{"project", "list", "foo", "--owner", "Acme"}},
		{name: "review_list_positional2", args: []string{"project", "list", "1", "2", "--owner", "Acme"}},
		{name: "review_view_tty", args: []string{"project", "view", "1", "--owner", "Acme"}, tty: true, env: []string{"TERM=xterm-256color"}},
		{name: "review_json_tty", args: []string{"project", "list", "--owner", "Acme", "--format", "json"}, tty: true, env: []string{"TERM=xterm-256color"}},
		{name: "review_list_upper_format", args: []string{"project", "list", "--owner", "Acme", "--format", "JSON"}},
		{name: "review_item_zero", args: []string{"project", "item-list", "1", "--owner", "Acme", "--limit", "0", "--format", "json"}},
		{name: "review_fields_zero", args: []string{"project", "field-list", "1", "--owner", "Acme", "--limit", "0", "--format", "json"}},
		{name: "list_table", args: []string{"project", "list", "--owner", "Acme"}},
		{name: "list_ls_closed", args: []string{"project", "ls", "--owner", "acme", "--closed"}},
		{name: "list_limit", args: []string{"project", "list", "--owner", "Acme", "-L", "1", "--closed"}},
		{name: "list_json", args: []string{"project", "list", "--owner", "Acme", "--format", "json"}},
		{name: "list_json_closed", args: []string{"project", "list", "--owner", "Acme", "--format=json", "--closed"}},
		{name: "list_jq", args: []string{"project", "list", "--owner", "Acme", "--format", "json", "--jq", ".projects[].title"}},
		{name: "list_template", args: []string{"project", "list", "--owner", "Acme", "--closed", "--format", "json", "--template", tmpl}},
		{name: "list_template_tablerow", args: []string{"project", "list", "--owner", "Acme", "--closed", "--format", "json", "--template", `{{range .projects}}{{tablerow .number .title (.closed | printf "%v")}}{{end}}`}},
		{name: "list_template_tablerow_tty", args: []string{"project", "list", "--owner", "Acme", "--format", "json", "--template", `{{range .projects}}{{tablerow .number .title}}{{end}}`}, env: []string{"TERM=xterm-256color"}, tty: true},
		{name: "list_user", args: []string{"project", "list", "--owner", "octo"}},
		{name: "list_tty", args: []string{"project", "list", "--owner", "Acme", "--closed"}, env: []string{"TERM=xterm-256color"}, tty: true},
		{name: "list_jq_tty", args: []string{"project", "list", "--owner", "Acme", "--format", "json", "--jq", ".projects[0]"}, env: []string{"TERM=xterm-256color"}, tty: true},
		// view
		{name: "view_markdown", args: []string{"project", "view", "1", "--owner", "Acme"}},
		{name: "view_json", args: []string{"project", "view", "1", "--owner", "Acme", "--format", "json"}},
		{name: "view_jq", args: []string{"project", "view", "1", "--owner", "Acme", "--format", "json", "-q", ".fields"}},
		{name: "view_template", args: []string{"project", "view", "3", "--owner", "Acme", "--format", "json", "-t", "{{.title}}: {{.items.totalCount}} items\n"}},
		{name: "view_user_markdown", args: []string{"project", "view", "5", "--owner", "octo"}},
		{name: "view_empty_markdown", args: []string{"project", "view", "2", "--owner", "Acme"}},
		// field-list
		{name: "field_list_table", args: []string{"project", "field-list", "1", "--owner", "Acme"}},
		{name: "field_list_limit", args: []string{"project", "field-list", "1", "--owner", "Acme", "-L", "3"}},
		{name: "field_list_json", args: []string{"project", "field-list", "1", "--owner", "Acme", "--format", "json"}},
		{name: "field_list_jq", args: []string{"project", "field-list", "1", "--owner", "Acme", "--format", "json", "--jq", ".fields[] | select(.options) | .options"}},
		{name: "field_list_tty", args: []string{"project", "field-list", "1", "--owner", "Acme"}, env: []string{"TERM=xterm-256color"}, tty: true},
		// item-list
		{name: "item_list_table", args: []string{"project", "item-list", "1", "--owner", "Acme"}},
		{name: "item_list_json", args: []string{"project", "item-list", "1", "--owner", "Acme", "--format", "json"}},
		{name: "item_list_jq", args: []string{"project", "item-list", "1", "--owner", "Acme", "--format", "json", "--jq", jqItems}},
		{name: "item_list_template", args: []string{"project", "item-list", "1", "--owner", "Acme", "--format", "json", "--template", `{{range .items}}{{.id}}={{.content.title}}{{"\n"}}{{end}}`}},
		{name: "item_list_limit", args: []string{"project", "item-list", "1", "--owner", "Acme", "-L", "2", "--format", "json"}},
		{name: "item_list_fields", args: []string{"project", "item-list", "1", "--owner", "Acme", "--field", "Status", "--field", "story points", "--field", "Labels", "--field", "Reviewers", "--field", "Sprint", "--field", "Notes"}},
		{name: "item_list_field_ids", args: []string{"project", "item-list", "1", "--owner", "Acme", "--field-id", "PVTF_due", "--field-id", "PVTF_ms"}},
		{name: "item_list_tty", args: []string{"project", "item-list", "1", "--owner", "Acme"}, env: []string{"TERM=xterm-256color"}, tty: true},
		{name: "item_list_user", args: []string{"project", "item-list", "5", "--owner", "octo", "--format", "json"}},
		// Redaction: the item from Acme/secret, which the agent may not
		// read, shows as gh shows an item GitHub hides from its viewer.
		{name: "item_list_redacted_table", args: []string{"project", "item-list", "3", "--owner", "Acme"}},
		{name: "item_list_redacted_json", args: []string{"project", "item-list", "3", "--owner", "Acme", "--format", "json"}},
		{name: "item_list_redacted_fields", args: []string{"project", "item-list", "3", "--owner", "Acme", "--field", "Status", "--field", "Labels", "--field", "Notes"}},
		// empty results
		{name: "item_list_empty", emptyItems: true, args: []string{"project", "item-list", "1", "--owner", "Acme"}},
		{name: "item_list_empty_tty", emptyItems: true, args: []string{"project", "item-list", "1", "--owner", "Acme"}, env: []string{"TERM=xterm-256color"}, tty: true},
		{name: "item_list_empty_json", emptyItems: true, args: []string{"project", "item-list", "1", "--owner", "Acme", "--format", "json"}},
		{name: "list_only_closed", args: []string{"project", "list", "--owner", "Acme", "-L", "1"}},
		// item mutations
		{name: "item_add", args: []string{"project", "item-add", "1", "--owner", "Acme", "--url", "https://github.com/Acme/widgets/issues/9"}, wantWrites: 1},
		{name: "item_add_json", args: []string{"project", "item-add", "1", "--owner", "Acme", "--url", "https://github.com/Acme/widgets/pull/42", "--format", "json"}, wantWrites: 1},
		{name: "item_add_tty", args: []string{"project", "item-add", "1", "--owner", "Acme", "--url", "https://github.com/Acme/widgets/issues/9"}, env: []string{"TERM=xterm-256color"}, tty: true, wantWrites: 1},
		{name: "item_create", args: []string{"project", "item-create", "1", "--owner", "Acme", "--title", "New <task>", "--body", "Body & more"}, wantWrites: 1},
		{name: "item_create_json", args: []string{"project", "item-create", "1", "--owner", "Acme", "--title", "New task", "--format", "json"}, wantWrites: 1},
		{name: "item_create_tty", args: []string{"project", "item-create", "1", "--owner", "Acme", "--title", "New task"}, env: []string{"TERM=xterm-256color"}, tty: true, wantWrites: 1},
		{name: "item_archive", args: []string{"project", "item-archive", "1", "--owner", "Acme", "--id", "PVTI_1"}, wantWrites: 1},
		{name: "item_unarchive_json", args: []string{"project", "item-archive", "1", "--owner", "Acme", "--id", "PVTI_2", "--undo", "--format", "json"}, wantWrites: 1},
		{name: "item_archive_tty", args: []string{"project", "item-archive", "1", "--owner", "Acme", "--id", "PVTI_1", "--undo"}, env: []string{"TERM=xterm-256color"}, tty: true, wantWrites: 1},
		{name: "item_delete", args: []string{"project", "item-delete", "1", "--owner", "Acme", "--id", "PVTI_3"}, wantWrites: 1},
		{name: "item_delete_json", args: []string{"project", "item-delete", "1", "--owner", "Acme", "--id", "PVTI_3", "--format", "json"}, wantWrites: 1},
		{name: "item_delete_tty", args: []string{"project", "item-delete", "1", "--owner", "Acme", "--id", "PVTI_3"}, env: []string{"TERM=xterm-256color"}, tty: true, wantWrites: 1},
		// item-edit by ID and by name
		{name: "item_edit_text_ids", args: []string{"project", "item-edit", "--id", "PVTI_1", "--project-id", "PVT_acme1", "--field-id", "PVTF_notes", "--text", "hello"}, wantWrites: 1},
		{name: "item_edit_number_json", args: []string{"project", "item-edit", "--id", "PVTI_1", "--project-id", "PVT_acme1", "--field-id", "PVTF_points", "--number", "2.25", "--format", "json"}, wantWrites: 1},
		{name: "item_edit_date_tty", args: []string{"project", "item-edit", "--id", "PVTI_1", "--project-id", "PVT_acme1", "--field-id", "PVTF_due", "--date", "2024-05-06"}, env: []string{"TERM=xterm-256color"}, tty: true, wantWrites: 1},
		{name: "item_edit_option", args: []string{"project", "item-edit", "--id", "PVTI_1", "--project-id", "PVT_acme1", "--field-id", "PVTSSF_status", "--single-select-option-id", "OPT_done"}, wantWrites: 1},
		{name: "item_edit_iteration", args: []string{"project", "item-edit", "--id", "PVTI_1", "--project-id", "PVT_acme1", "--field-id", "PVTIF_sprint", "--iteration-id", "ITER_1"}, wantWrites: 1},
		{name: "item_edit_clear_tty", args: []string{"project", "item-edit", "--id", "PVTI_2", "--project-id", "PVT_acme1", "--field-id", "PVTF_notes", "--clear"}, env: []string{"TERM=xterm-256color"}, tty: true, wantWrites: 1},
		{name: "item_edit_by_name_option", args: []string{"project", "item-edit", "1", "--owner", "Acme", "--url", "https://github.com/Acme/widgets/issues/7", "--field", "status", "--value", "done"}, wantWrites: 1},
		{name: "item_edit_by_name_number_json", args: []string{"project", "item-edit", "1", "--owner", "Acme", "--url", "https://github.com/Acme/widgets/pull/42", "--field", "Story Points", "--value", "8", "--format", "json"}, wantWrites: 1},
		{name: "item_edit_by_name_text", args: []string{"project", "item-edit", "1", "--owner", "Acme", "--url", "https://github.com/Acme/widgets/issues/7", "--field", "Notes", "--value", "a note"}, wantWrites: 1},
		{name: "item_edit_draft_title", args: []string{"project", "item-edit", "--id", "DI_3", "--title", "Renamed"}, wantWrites: 1},
		{name: "item_edit_draft_body_json", args: []string{"project", "item-edit", "--id", "DI_3", "--body", "New body", "--format", "json"}, wantWrites: 1},
		{name: "item_edit_draft_tty", args: []string{"project", "item-edit", "--id", "DI_3", "--title", "Renamed", "--body", "B"}, env: []string{"TERM=xterm-256color"}, tty: true, wantWrites: 1},
		// project edit and close
		{name: "edit_title", args: []string{"project", "edit", "1", "--owner", "Acme", "--title", "Renamed board"}, wantWrites: 1},
		{name: "edit_json", args: []string{"project", "edit", "1", "--owner", "Acme", "-d", "New description", "--readme", "New readme", "--visibility", "PUBLIC", "--format", "json"}, wantWrites: 1},
		{name: "edit_lowercase_visibility_noop", args: []string{"project", "edit", "1", "--owner", "Acme", "--visibility", "public", "--format", "json"}, wantWrites: 1},
		{name: "edit_tty", args: []string{"project", "edit", "1", "--owner", "Acme", "--visibility", "PRIVATE"}, env: []string{"TERM=xterm-256color"}, tty: true, wantWrites: 1},
		{name: "close", args: []string{"project", "close", "1", "--owner", "Acme"}, wantWrites: 1},
		{name: "close_undo_json", args: []string{"project", "close", "1", "--owner", "Acme", "--undo", "--format", "json"}, wantWrites: 1},
		{name: "close_tty", args: []string{"project", "close", "1", "--owner", "Acme"}, env: []string{"TERM=xterm-256color"}, tty: true, wantWrites: 1},
		{name: "close_user_project", args: []string{"project", "close", "5", "--owner", "octo", "--format", "json", "--jq", ".closed"}, wantWrites: 1},

		// gh's own refusals, checked before any request.
		{name: "err_jq_without_format", args: []string{"project", "list", "--owner", "Acme", "--jq", ".x"}, wantCode: 1},
		{name: "err_template_without_format", args: []string{"project", "view", "1", "--owner", "Acme", "-t", "x"}, wantCode: 1},
		{name: "err_invalid_number", args: []string{"project", "view", "x1", "--owner", "Acme"}, wantCode: 1},
		// A flag error is followed by the usage, or by the full help when
		// gh detects an agent; colored titles on a terminal.
		{name: "err_flag_usage_list", args: []string{"project", "list", "--owner", "Acme", "--limit", "x"}, native: true, wantCode: 1},
		{name: "err_flag_agent_claudecode", args: []string{"project", "view", "x1", "--owner", "Acme"}, env: []string{"CLAUDECODE=1"}, wantCode: 1},
		{name: "err_flag_agent_ai_agent", args: []string{"project", "item-edit", "--id", "X", "--text", "a", "--date", "2024-01-01"}, env: []string{"AI_AGENT=some-agent"}, wantCode: 1},
		{name: "err_flag_agent_invalid_name", args: []string{"project", "item-list", "1", "--owner", "Acme", "--field", "a", "--field-id", "b"}, env: []string{"AI_AGENT=not valid"}, wantCode: 1},
		{name: "err_flag_agent_cursor_role", args: []string{"project", "field-list", "x", "--owner", "Acme"}, env: []string{"CURSOR_EXTENSION_HOST_ROLE=agent-exec"}, wantCode: 1},
		{name: "err_flag_agent_runtime", args: []string{"project", "item-edit", "1", "--owner", "Acme", "--url", "https://github.com/Acme/widgets/issues/7", "--field", "Sprint", "--value", "Sprint 2"}, env: []string{"GOOSE_PROVIDER=x"}, wantCode: 1},
		{name: "err_flag_agent_tty", args: []string{"project", "view", "x1", "--owner", "Acme"}, env: []string{"CLAUDECODE=1", "TERM=xterm-256color"}, tty: true, wantCode: 1},
		{name: "err_flag_usage_tty", args: []string{"project", "close", "x1", "--owner", "Acme"}, env: []string{"TERM=xterm-256color"}, tty: true, wantCode: 1},
		{name: "err_item_delete_unknown_id", args: []string{"project", "item-delete", "1", "--owner", "Acme", "--id", "PVTI_999"}, wantCode: 1, wantWrites: 1},
		{name: "err_item_unarchive_unknown_id", args: []string{"project", "item-archive", "1", "--owner", "Acme", "--id", "PVTI_999", "--undo"}, wantCode: 1, wantWrites: 1},
		{name: "err_item_edit_unknown_url_clear", args: []string{"project", "item-edit", "1", "--owner", "Acme", "--url", "https://github.com/Acme/widgets/pull/999", "--field", "Notes", "--clear"}, wantCode: 1},
		{name: "missingowner_item_list", args: []string{"project", "item-list", "1", "--owner", "Acme"}, wantCode: 1},
		{name: "err_user_project_not_found", args: []string{"project", "view", "77", "--owner", "octo"}, wantCode: 1},
		{name: "err_project_not_found_item_list", args: []string{"project", "item-list", "99", "--owner", "Acme"}, wantCode: 1},
		{name: "err_owner_required", args: []string{"project", "view", "1"}, wantCode: 1},
		{name: "err_owner_required_item_list", args: []string{"project", "item-list", "1"}, wantCode: 1},
		{name: "err_field_and_field_id", args: []string{"project", "item-list", "1", "--owner", "Acme", "--field", "a", "--field-id", "b"}, wantCode: 1},
		{name: "err_format_with_field", args: []string{"project", "item-list", "1", "--owner", "Acme", "--field", "a", "--format", "json"}, wantCode: 1},
		{name: "err_unknown_field_name", args: []string{"project", "item-list", "1", "--owner", "Acme", "--field", "Nope"}, wantCode: 1},
		{name: "err_unknown_field_id", args: []string{"project", "item-list", "1", "--owner", "Acme", "--field-id", "PVTF_nope"}, wantCode: 1},
		{name: "err_edit_no_fields", args: []string{"project", "edit", "1", "--owner", "Acme"}, wantCode: 1},
		{name: "err_item_edit_two_values", args: []string{"project", "item-edit", "--id", "X", "--text", "a", "--date", "2024-01-01"}, wantCode: 1},
		{name: "err_item_edit_no_item", args: []string{"project", "item-edit", "--text", "a"}, wantCode: 1},
		{name: "err_item_edit_value_without_field", args: []string{"project", "item-edit", "1", "--url", "https://github.com/Acme/widgets/issues/7", "--value", "a"}, wantCode: 1},
		{name: "err_item_edit_field_with_id", args: []string{"project", "item-edit", "1", "--id", "PVTI_1", "--field", "Status"}, wantCode: 1},
		{name: "err_item_edit_no_project_number", args: []string{"project", "item-edit", "--url", "https://github.com/Acme/widgets/issues/7", "--field", "Status", "--value", "Done"}, wantCode: 1},
		{name: "err_item_edit_clear_with_value", args: []string{"project", "item-edit", "--id", "X", "--clear", "--text", "a"}, wantCode: 1},
		{name: "err_item_edit_no_changes", args: []string{"project", "item-edit", "--id", "PVTI_1"}, wantCode: 1},
		{name: "err_item_edit_missing_ids", args: []string{"project", "item-edit", "--id", "PVTI_1", "--text", "x"}, wantCode: 1},
		{name: "err_item_edit_missing_project_id", args: []string{"project", "item-edit", "--id", "PVTI_1", "--field-id", "F", "--text", "x"}, wantCode: 1},
		{name: "err_item_edit_draft_not_di", args: []string{"project", "item-edit", "--id", "PVTI_3", "--title", "x"}, wantCode: 1},
		{name: "err_item_edit_bad_date", args: []string{"project", "item-edit", "--id", "PVTI_1", "--project-id", "PVT_acme1", "--field-id", "PVTF_due", "--date", "2024-13-01"}, wantCode: 1},
		{name: "err_item_edit_unknown_option", args: []string{"project", "item-edit", "1", "--owner", "Acme", "--url", "https://github.com/Acme/widgets/issues/7", "--field", "Status", "--value", "Blocked"}, wantCode: 1},
		{name: "err_item_edit_iteration_by_name", args: []string{"project", "item-edit", "1", "--owner", "Acme", "--url", "https://github.com/Acme/widgets/issues/7", "--field", "Sprint", "--value", "Sprint 2"}, wantCode: 1},
		{name: "err_item_edit_bad_number_value", args: []string{"project", "item-edit", "1", "--owner", "Acme", "--url", "https://github.com/Acme/widgets/issues/7", "--field", "Story Points", "--value", "lots"}, wantCode: 1},
		{name: "err_item_edit_unsupported_type", args: []string{"project", "item-edit", "1", "--owner", "Acme", "--url", "https://github.com/Acme/widgets/issues/7", "--field", "Labels", "--value", "x"}, wantCode: 1},
		{name: "err_item_edit_not_in_project", args: []string{"project", "item-edit", "1", "--owner", "Acme", "--url", "https://github.com/Acme/widgets/issues/9", "--field", "Notes", "--value", "x"}, wantCode: 1},
		{name: "err_bad_jq", args: []string{"project", "list", "--owner", "Acme", "--format", "json", "--jq", ".projects["}, wantCode: 1},
		{name: "err_bad_template", args: []string{"project", "list", "--owner", "Acme", "--format", "json", "--template", "{{.nope"}, wantCode: 1},
		{name: "err_project_not_found", args: []string{"project", "view", "99", "--owner", "Acme"}, wantCode: 1},

		// Native gh: refused by cobra before gh's credential check, or not
		// routed.
		{name: "native_too_many_args", args: []string{"project", "view", "1", "2", "--owner", "Acme"}, native: true, wantCode: 1},
		{name: "native_item_add_no_url", args: []string{"project", "item-add", "1", "--owner", "Acme"}, native: true, wantCode: 1},
		{name: "native_unknown_flag", args: []string{"project", "list", "--owner", "Acme", "--bogus"}, native: true, wantCode: 1},
		{name: "native_bad_format", args: []string{"project", "list", "--owner", "Acme", "--format", "yaml"}, native: true, wantCode: 1},
		{name: "native_create", args: []string{"project", "create", "--owner", "Acme", "--title", "X"}, native: true},
	}
	cases = append(cases, ghProjectCase{name: "more_standing", args: []string{"project", "list", "--owner", "largeorg", "--limit", "1", "--format", "json"}})
	for _, tc := range cases {
		if tc.wantCode == 0 && !tc.native && !tc.tty && strings.HasSuffix(tc.name, "_json") && !strings.HasPrefix(tc.name, "review_") {
			for _, flag := range []string{"--jq", "--template"} {
				selector := "."
				if flag == "--template" {
					selector = "{{.}}"
				}
				x := tc
				x.name = "more_" + tc.name + "_" + flag
				x.args = append(slices.Clone(tc.args), flag, selector)
				cases = append(cases, x)
			}
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { e.runCase(t, tc) })
	}
}

// TestGHProjectRefusesWithoutGrant: without a project grant, bx gh names
// the pair to add and GitHub is not asked.
func TestGHProjectRefusesWithoutGrant(t *testing.T) {
	e := newGHProjectEnv(t, "github:issues:read=Acme/widgets")
	calls := e.h.upstream.state.calls.Load()
	g := runCapturedSubprocess(t, e.dir, e.gwEnv(), nil, e.gw, "gh", "project", "item-list", "1", "--owner", "Acme")
	if exitCode(g.code) != exitGHError || !strings.Contains(string(g.stderr), "bx add 'github:projects:read=acme/1'") {
		t.Fatalf("item-list without grant: code=%d err=%q", g.code, g.stderr)
	}
	l := runCapturedSubprocess(t, e.dir, e.gwEnv(), nil, e.gw, "gh", "project", "list", "--owner", "Acme")
	if exitCode(l.code) != exitGHError || !strings.Contains(string(l.stderr), "permission_denied") && !strings.Contains(string(l.stderr), "project") {
		t.Fatalf("list without grant: code=%d err=%q", l.code, l.stderr)
	}
	if e.h.upstream.state.calls.Load() != calls {
		t.Fatalf("GitHub called without a project grant")
	}
}

// TestGHProjectItemAddNeedsRepoRead: item-add of an issue in a repository
// the agent may not read fails and changes nothing.
func TestGHProjectItemAddNeedsRepoRead(t *testing.T) {
	e := newGHProjectEnv(t, "github:projects:write=Acme/1")
	g := runCapturedSubprocess(t, e.dir, e.gwEnv(), nil, e.gw, "gh", "project", "item-add", "1", "--owner", "Acme", "--url", "https://github.com/Acme/secret/issues/3")
	if exitCode(g.code) != exitGHError || !strings.Contains(string(g.stderr), "github:issues:read=Acme/secret") {
		t.Fatalf("item-add without repo read: code=%d err=%q", g.code, g.stderr)
	}
	if e.fixture.writes.Load() != 0 {
		t.Fatal("item-add without repo read reached GitHub's mutation")
	}
}

// TestGHIssueViewProjectItemsFiltered: issue view --json projectItems lists
// only the projects the agent may read.
func TestGHIssueViewProjectItemsFiltered(t *testing.T) {
	e := newGHProjectEnv(t, "github:issues:read=Acme/widgets", "github:projects:read=Acme/1")
	st := e.h.upstream.state
	st.mu.Lock()
	st.issueMode = "populated"
	st.mu.Unlock()
	g := runCapturedSubprocess(t, e.dir, e.gwEnv(), nil, e.gw, "gh", "issue", "view", "7", "-R", "Acme/widgets", "--json", "projectItems")
	if g.code != 0 {
		t.Fatalf("issue view: code=%d err=%q", g.code, g.stderr)
	}
	var out struct {
		ProjectItems []struct {
			Title string `json:"title"`
		} `json:"projectItems"`
	}
	if err := json.Unmarshal(g.stdout, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.ProjectItems) != 1 || out.ProjectItems[0].Title != "Roadmap" {
		t.Fatalf("projectItems = %+v, want only Roadmap (Acme/1)", out.ProjectItems)
	}
}

// TestGHItemProjectFlagsOracle compares --project on issue create and
// --add-project/--remove-project on issue and pr edit with gh 2.107.0:
// output, and the projects each adds the item to or removes it from.
func TestGHItemProjectFlagsOracle(t *testing.T) {
	t.Parallel()
	e := newGHProjectEnv(t,
		"github:issues:write=Acme/widgets", "github:pull-requests:write=Acme/widgets",
		"github:projects:write=Acme/1", "github:projects:write=Acme/3")
	st := e.h.upstream.state
	cases := []struct {
		name                 string
		args                 []string
		wantCode             int
		wantAdded, wantRemov []string
	}{
		{name: "review_pr_create_project", args: []string{"pr", "create", "-R", "Acme/widgets", "--title", "Fix widget", "--body", "", "--head", "agent/agent/fix", "--base", "main", "-p", "Roadmap"}, wantAdded: []string{"PVT_acme1"}},
		{name: "review_duplicate_remove", args: []string{"issue", "edit", "7", "-R", "Acme/widgets", "--remove-project", "Roadmap", "--remove-project", "roadmap"}, wantRemov: []string{"PVT_acme1"}},
		{name: "review_duplicate_add", args: []string{"pr", "edit", "42", "-R", "Acme/widgets", "--add-project", "Mixed", "--add-project", "Mixed"}, wantAdded: []string{"PVT_acme3"}},
		{name: "review_large_org", args: []string{"issue", "edit", "7", "-R", "Acme/widgets", "--add-project", "Mixed"}, wantAdded: []string{"PVT_acme3"}},
		{name: "issue_create_project", args: []string{"issue", "create", "-R", "Acme/widgets", "--title", "T", "--body", "B", "--project", "roadmap"}, wantAdded: []string{"PVT_acme1"}},
		{name: "issue_create_two_projects", args: []string{"issue", "create", "-R", "Acme/widgets", "-t", "T", "-b", "B", "-p", "Roadmap", "-p", "Mixed"}, wantAdded: []string{"PVT_acme1", "PVT_acme3"}},
		{name: "issue_create_unknown_project", args: []string{"issue", "create", "-R", "Acme/widgets", "-t", "T", "-b", "B", "-p", "Nope"}, wantCode: 1},
		{name: "issue_create_second_unknown", args: []string{"issue", "create", "-R", "Acme/widgets", "-t", "T", "-b", "B", "-p", "Roadmap", "-p", "Nope 'x'"}, wantCode: 1},
		{name: "pr_create_unknown_project", args: []string{"pr", "create", "-R", "Acme/widgets", "--title", "Fix widget", "--body", "", "--head", "agent/agent/fix", "--base", "main", "-p", "Nope"}, wantCode: 1},
		{name: "issue_edit_unknown_project", args: []string{"issue", "edit", "7", "-R", "Acme/widgets", "--add-project", "Nope"}, wantCode: 1},
		{name: "pr_edit_unknown_project", args: []string{"pr", "edit", "42", "-R", "Acme/widgets", "--remove-project", "Nope"}, wantCode: 1},
		{name: "issue_edit_add_project", args: []string{"issue", "edit", "7", "-R", "Acme/widgets", "--add-project", "Mixed"}, wantAdded: []string{"PVT_acme3"}},
		{name: "issue_edit_remove_project", args: []string{"issue", "edit", "7", "-R", "Acme/widgets", "--remove-project", "Roadmap"}, wantRemov: []string{"PVT_acme1"}},
		{name: "pr_edit_add_project", args: []string{"pr", "edit", "42", "-R", "Acme/widgets", "--add-project", "Mixed"}, wantAdded: []string{"PVT_acme3"}},
		{name: "pr_edit_remove_project", args: []string{"pr", "edit", "42", "-R", "Acme/widgets", "--remove-project", "Roadmap"}, wantRemov: []string{"PVT_acme1"}},
	}
	sorted := func(s []string) []string {
		out := append([]string(nil), s...)
		slices.Sort(out)
		return out
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setModes := func() {
				e.reset(false)
				st.mu.Lock()
				st.issueMode, st.prMode = "populated", "populated"
				if tc.name == "review_pr_create_project" || tc.name == "pr_create_unknown_project" {
					st.prMode = "list_empty"
				}
				st.mu.Unlock()
				st.resetCounters()
				if tc.name == "review_large_org" {
					e.fixture.mu.Lock()
					o := e.fixture.owners["acme"]
					ps := o["_projects"].([]any)[:3]
					for i := 4; i < 106; i++ {
						p := map[string]any{}
						for k, v := range ps[0].(map[string]any) {
							p[k] = v
						}
						p["number"] = i
						p["id"] = fmt.Sprintf("PVT_acme%d", i)
						p["title"] = fmt.Sprintf("Project %d", i)
						ps = append(ps, p)
					}
					o["_projects"] = ps
					e.fixture.mu.Unlock()
				}
			}
			setModes()
			o := runCapturedSubprocess(t, e.dir, e.oracleEnv(), nil, e.oracle, tc.args...)
			oAdded, oRemoved, oIssueWrites := sorted(e.fixture.added), sorted(e.fixture.removed), st.writes.Load()
			setModes()
			hits := e.h.gatewayHits.Load()
			g := runCapturedSubprocess(t, e.dir, e.gwEnv(), nil, e.gw, append([]string{"gh"}, tc.args...)...)
			gAdded, gRemoved, gIssueWrites := sorted(e.fixture.added), sorted(e.fixture.removed), st.writes.Load()
			if e.h.gatewayHits.Load() == hits {
				t.Fatal("bx gh did not use Bxtion")
			}
			if o.code != tc.wantCode || g.code != o.code {
				t.Fatalf("exit codes: gw=%d oracle=%d want=%d\n  gw err=%q\n  oracle err=%q", g.code, o.code, tc.wantCode, g.stderr, o.stderr)
			}
			if !bytes.Equal(g.stdout, o.stdout) {
				t.Fatalf("stdout differs:\n  gw    =%q\n  oracle=%q", g.stdout, o.stdout)
			}
			if !bytes.Equal(g.stderr, o.stderr) {
				t.Fatalf("stderr differs:\n  gw    =%q\n  oracle=%q", g.stderr, o.stderr)
			}
			if !slices.Equal(oAdded, sorted(tc.wantAdded)) || !slices.Equal(gAdded, oAdded) ||
				!slices.Equal(oRemoved, sorted(tc.wantRemov)) || !slices.Equal(gRemoved, oRemoved) {
				t.Fatalf("project changes: bx added %v removed %v, oracle added %v removed %v", gAdded, gRemoved, oAdded, oRemoved)
			}
			// gh's edit also sends a no-op updateIssue or
			// updatePullRequest; compare only whether an issue was created.
			if tc.args[1] == "create" && (gIssueWrites == 0) != (oIssueWrites == 0) {
				t.Fatalf("issue writes: gw=%d oracle=%d", gIssueWrites, oIssueWrites)
			}
		})
	}
}

// TestGHItemProjectFlagNeedsProjectWrite: --project on a project without
// github:projects:write names the pair and creates nothing.
func TestGHItemProjectFlagNeedsProjectWrite(t *testing.T) {
	e := newGHProjectEnv(t, "github:issues:write=Acme/widgets", "github:projects:read=Acme/3")
	st := e.h.upstream.state
	st.resetCounters()
	g := runCapturedSubprocess(t, e.dir, e.gwEnv(), nil, e.gw, "gh", "issue", "create", "-R", "Acme/widgets", "-t", "T", "-b", "B", "-p", "Mixed")
	if exitCode(g.code) != exitGHError || !strings.Contains(string(g.stderr), "bx add 'github:projects:write=acme/3'") {
		t.Fatalf("issue create --project without project write: code=%d err=%q", g.code, g.stderr)
	}
	if st.writes.Load() != 0 || e.fixture.writes.Load() != 0 {
		t.Fatalf("writes reached GitHub: issue=%d project=%d", st.writes.Load(), e.fixture.writes.Load())
	}
}

func TestReviewProjectCapsAndAdd(t *testing.T) {
	e := newGHProjectEnv(t, "github:projects:write=ACME/1")
	g := runCapturedSubprocess(t, e.dir, e.gwEnv(), nil, e.gw, "caps", "--full")
	for _, s := range []string{"github:projects:read=<owner>/<project-number>", "github:projects:write=<owner>/<project-number>", "acme/1", "largeorg/*"} {
		if g.code != 0 || !strings.Contains(string(g.stdout), s) {
			t.Errorf("caps: code %d missing %q", g.code, s)
		}
	}
	for _, target := range []string{"Acme/*", "Acme/01", "Acme/board", "Acme/-1"} {
		g := runCapturedSubprocess(t, e.dir, e.gwEnv(), nil, e.gw, "add", "github:projects:write="+target)
		if g.code == 0 || !strings.Contains(string(g.stderr), "OWNER/NUMBER") {
			t.Errorf("add %s: code %d %q", target, g.code, g.stderr)
		}
	}
}

func TestReviewProjectUnsupported(t *testing.T) {
	e := newGHProjectEnv(t, "github:projects:write=Acme/1")
	for _, sub := range []string{"create", "delete", "copy", "link", "unlink", "mark-template", "field-create", "field-delete"} {
		before := e.h.gatewayHits.Load()
		g := runCapturedSubprocess(t, e.dir, e.gwEnv(), nil, e.gw, "gh", "project", sub, "1", "--owner", "Acme")
		if g.code != 99 || e.h.gatewayHits.Load() != before {
			t.Errorf("%s unexpectedly routed, code %d", sub, g.code)
		}
	}
}

func TestReviewEdges(t *testing.T) {
	t.Parallel()
	e := newGHProjectEnv(t, "github:projects:write=Acme/1", "github:projects:write=Acme/2", "github:projects:write=Acme/3", "github:projects:write=Acme/99", "github:projects:write=octo/5", "github:issues:read=Acme/widgets", "github:pull-requests:read=Acme/widgets")
	for _, row := range []string{
		"many list --owner largeorg -L1 --format json", "many list --owner largeorg -L1", "missingowner list --owner Acme", "missingowner view 1 --owner Acme",
		"emptyowner list --owner Acme", "emptyowner list --owner Acme --format json", "emptyfields field-list 1 --owner Acme", "emptyfields field-list 1 --owner Acme --format json", "emptyfields item-list 1 --owner Acme --field Nope",
		"missing field-list 99 --owner Acme", "missing item-list 99 --owner Acme", "missing item-add 99 --owner Acme --url https://github.com/Acme/widgets/issues/7", "missing item-create 99 --owner Acme --title X", "missing item-archive 99 --owner Acme --id PVTI_1", "missing item-delete 99 --owner Acme --id PVTI_1", "missing edit 99 --owner Acme --title T", "missing close 99 --owner Acme",
		"missing item-edit 1 --owner Acme --url https://github.com/Acme/widgets/issues/999 --field Notes --value Text", "missing item-add 1 --owner Acme --url https://github.com/Acme/widgets/issues/999", "missing item-archive 1 --owner Acme --id PVTI_999", "missing item-edit --id DI_999 --title X",
		"zero field-list 0 --owner Acme", "zero item-list 0 --owner Acme", "zero item-list --owner Acme", "zero field-list --owner Acme", "zero view --owner Acme", "zero item-create --owner Acme --title Test",
		"bad item-list 1 --owner Acme --field Notes --field-id PVTF_notes", "bad item-list 1 --owner Acme --field Notes --format json", "bad item-list 1 --owner Acme --field Notes --field Notes", "bad item-edit 1 --owner Acme --url https://github.com/Acme/widgets/issues/7 --field Nope --value X",
		"bad item-edit 1 --owner Acme --url https://github.com/Acme/widgets/issues/7 --field Notes --value=", "bad item-edit --id PVTI_1 --project-id PVT_acme1 --field-id PVTF_due --date foo", "bad item-edit --id PVTI_1 --project-id PVT_acme1 --field-id PVTF_notes --text=",
		"bad item-edit --id DI_3 --title=", "bad item-create 1 --owner Acme --title=",
		"bad list --owner Acme --format json --jq . --template {{.title}}", "bad list --owner Acme --format json --jq .[]|.x", "bad list --owner Acme --format json --template {{.missing.x}}", "bad list --owner Acme --format json --jq .projects[]|error(.title)",
		"bad view x --owner Acme", "bad field-list x --owner Acme", "bad item-list x --owner Acme", "bad item-add x --owner Acme --url https://github.com/Acme/widgets/issues/7", "bad item-create x --owner Acme --title Test", "bad item-edit x --id PVTI_1", "bad item-archive x --owner Acme --id PVTI_1", "bad item-delete x --owner Acme --id PVTI_1", "bad edit x --owner Acme --title Test", "bad close x --owner Acme",
	} {
		a := strings.Fields(row)
		for _, mode := range []string{"pipe", "term", "agent"} {
			tc := ghProjectCase{name: row + "__" + mode, args: append([]string{"project"}, a[1:]...), wantWrites: -1, wantCode: -1, tty: mode == "term"}
			if tc.tty {
				tc.env = []string{"TERM=xterm-256color"}
			}
			if mode == "agent" {
				tc.env = []string{"CODEX_THREAD_ID=1"}
			}
			if tc.tty && a[0] == "zero" {
				continue
			}
			t.Run(tc.name, func(t *testing.T) { e.runCase(t, tc) })
		}
	}
}

func TestReviewMatrix(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"pipe", "term", "dumb"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			testReviewMatrix(t, mode)
		})
	}
}

func testReviewMatrix(t *testing.T, mode string) {
	t.Helper()
	e := newGHProjectEnv(t, "github:projects:write=Acme/1", "github:projects:write=Acme/2", "github:projects:write=Acme/3", "github:projects:write=Acme/99", "github:projects:write=octo/5", "github:issues:read=Acme/widgets", "github:pull-requests:read=Acme/widgets")
	for _, row := range []string{
		"list --owner Acme", "ls --owner octo --closed -L1", "view 1 --owner Acme", "field-list 1 --owner Acme -L3", "item-list 1 --owner Acme -L2", "item-list 3 --owner Acme", "item-list 2 --owner Acme",
		"item-add 1 --owner Acme --url https://github.com/Acme/widgets/issues/9", "item-add 1 --owner Acme --url https://github.com/Acme/widgets/pull/42",
		"item-create 1 --owner Acme --title Hello🌎 --body Test<&>", "item-edit --id DI_3 --title Label --body Hello", "item-edit --id DI_3 --body=",
		"item-edit 1 --owner Acme --url https://github.com/Acme/widgets/issues/7 --field Status --value Done", "item-edit 1 --owner Acme --url https://github.com/Acme/widgets/issues/7 --field Notes --clear",
		"item-edit --id PVTI_1 --project-id PVT_acme1 --field-id PVTF_points --number 0", "item-edit --id PVTI_1 --project-id PVT_acme1 --field-id PVTF_notes --text Test", "item-edit --id PVTI_1 --project-id PVT_acme1 --field-id PVTF_due --date 2024-01-03", "item-edit --id PVTI_1 --project-id PVT_acme1 --field-id PVTSSF_status --single-select-option-id OPT_done", "item-edit --id PVTI_1 --project-id PVT_acme1 --field-id PVTIF_sprint --iteration-id ITER_1", "item-edit --id PVTI_1 --project-id PVT_acme1 --field-id PVTF_due --clear",
		"item-archive 1 --owner Acme --id PVTI_1", "item-archive 1 --owner Acme --id PVTI_2 --undo", "item-delete 1 --owner Acme --id PVTI_3",
		"edit 1 --owner Acme --visibility PUBLIC -d Hi --title Hello --readme Hello", "close 1 --owner Acme", "close 5 --owner octo --undo",
	} {
		for _, fmtArgs := range [][]string{nil, {"--format", "json"}, {"--format", "json", "-q", "."}, {"--format", "json", "-t", "{{.}}\n"}} {
			tc := ghProjectCase{name: fmt.Sprintf("%s__%s", row, strings.Join(fmtArgs, "_")), args: append(strings.Fields("project "+row), fmtArgs...), wantWrites: -1, tty: mode != "pipe"}
			if tc.tty {
				tc.env = []string{"TERM=xterm-256color"}
				if mode == "dumb" {
					tc.native = true
					tc.env = []string{"TERM=dumb"}
				}
			}
			t.Run(tc.name, func(t *testing.T) { e.runCase(t, tc) })
		}
	}
}

// TestGHProjectLimitRows checks the row counts of limited listings on their
// own, not only against gh: the fixture must honour first and after.
func TestGHProjectLimitRows(t *testing.T) {
	e := newGHProjectEnv(t, "github:projects:read=Acme/1", "github:projects:read=Acme/2", "github:projects:read=Acme/3")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"project", "item-list", "1", "--owner", "Acme", "-L", "2", "--format", "json", "--jq", ".items | length"}, "2\n"},
		{[]string{"project", "field-list", "1", "--owner", "Acme", "-L", "3", "--format", "json", "--jq", ".fields | length"}, "3\n"},
		{[]string{"project", "list", "--owner", "Acme", "-L", "1", "--closed", "--format", "json", "--jq", ".projects | length"}, "1\n"},
	} {
		e.reset(false)
		o := runCapturedSubprocess(t, e.dir, e.oracleEnv(), nil, e.oracle, tc.args...)
		e.reset(false)
		g := runCapturedSubprocess(t, e.dir, e.gwEnv(), nil, e.gw, append([]string{"gh"}, tc.args...)...)
		if string(o.stdout) != tc.want || string(g.stdout) != tc.want {
			t.Errorf("%v: gw=%q (%q) oracle=%q (%q), want %q", tc.args, g.stdout, g.stderr, o.stdout, o.stderr, tc.want)
		}
	}
}

func TestReviewPages(t *testing.T) {
	t.Parallel()
	e := newGHProjectEnv(t, "github:projects:write=Acme/1", "github:projects:write=Acme/2", "github:projects:write=Acme/3", "github:issues:read=Acme/widgets", "github:pull-requests:read=Acme/widgets")
	for _, row := range []string{
		"list --owner Acme -L1", "list --owner Acme -L1 --format json", "list --owner Acme -L2 --format json",
		"view 1 --owner Acme", "view 1 --owner Acme --format json",
		"field-list 1 --owner Acme", "field-list 1 --owner Acme -L35 --format json",
		"item-list 1 --owner Acme -L100 --format json -q .items|length", "item-list 1 --owner Acme -L101 --format json -q .items|length",
		"item-list 1 --owner Acme -L131 --format json -q .items|length", "item-list 1 --owner Acme -L500 --format json -q .items|length",
		"item-list 1 --owner Acme -L2 --field-id PVTF_new25",
		"item-edit 1 --owner Acme --field Status --value Bad --url https://github.com/Acme/widgets/issues/7",
		"item-edit 1 --owner Acme --field Due --value 2024-12-01 --url https://github.com/Acme/widgets/issues/7",
		"item-edit 1 --owner Acme --field Due --value 2024-12-01 --url https://github.com/Acme/widgets/issues/9",
		"item-edit 1 --owner Acme --field Notes --value Hello --url https://github.com/Acme/widgets/issues/7",
	} {
		for _, tty := range []bool{false, true} {
			tc := ghProjectCase{name: fmt.Sprintf("pages_%s__tty%t", row, tty), args: strings.Fields("project " + row), wantWrites: -1, wantCode: -1, tty: tty}
			if tty {
				tc.env = []string{"TERM=xterm-256color"}
			}
			t.Run(tc.name, func(t *testing.T) { e.runCase(t, tc) })
		}
	}
}
