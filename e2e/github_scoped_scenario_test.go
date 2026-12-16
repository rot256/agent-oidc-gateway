//go:build e2e

package e2e_test

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/policy"
)

// Both the native oracle and the live canary run this scenario with the same
// commands. Only the fixtures and the time needed for reads to converge differ.
type scopedGitHubScenario struct {
	repo, readmeRef, readmeMarker, releaseTag               string
	head, base, title, body                                 string
	workflowFile, workflowName, ref, suite, job, annotation string
	workflowID                                              int64
	wait                                                    time.Duration
	created                                                 func(kind string, number int)
	run                                                     func(...string) commandResult
}

func (s scopedGitHubScenario) exercise(t *testing.T) {
	t.Helper()
	seen := map[policy.Operation]bool{}
	gh := func(op policy.Operation, args ...string) string {
		t.Helper()
		if args[0] != "repo" && args[0] != "api" {
			args = append(args, "-R", s.repo)
		}
		if !seen[op] {
			t.Logf("bx gh %s", op)
		}
		res := s.run(args...)
		if res.code != 0 {
			t.Fatalf("%s: bx gh exited %d: %s", op, res.code, res.err)
		}
		seen[op] = true
		return strings.TrimSpace(res.out)
	}
	// Only reads may be retried. Repeating an ambiguous write could leave
	// another issue, pull request, comment or workflow run behind.
	until := func(what string, check func() bool) {
		t.Helper()
		for deadline := time.Now().Add(s.wait); !check(); {
			if !time.Now().Before(deadline) {
				t.Fatalf("did not observe %s within %v", what, s.wait)
			}
			select {
			case <-t.Context().Done():
				t.Fatal(t.Context().Err())
			case <-time.After(3 * time.Second):
			}
		}
	}
	if !strings.EqualFold(gh(policy.RepositoryView, "repo", "view", s.repo, "--json", "nameWithOwner", "--jq", ".nameWithOwner"), s.repo) {
		t.Fatal("repo view returned a different repository")
	}
	if !strings.Contains(gh(policy.RepositoryREADME, "repo", "view", s.repo, "--branch", s.readmeRef), s.readmeMarker) {
		t.Fatal("repo view did not return the branch README")
	}
	if gh(policy.ReleaseView, "release", "view", s.releaseTag, "--json", "tagName,isDraft", "--jq", "select(.isDraft) | .tagName") != s.releaseTag {
		t.Fatal("release view did not return the fixture draft")
	}

	for _, item := range []struct {
		kind, path                  string
		create, list, view, comment policy.Operation
	}{
		{"issue", "issues", policy.IssueCreate, policy.IssueList, policy.IssueView, policy.IssueComment},
		{"pr", "pull", policy.PullRequestCreate, policy.PullRequestList, policy.PullRequestView, policy.PullRequestComment},
	} {
		args := []string{item.kind, "create", "-t", s.title, "-b", s.body}
		if item.kind == "pr" {
			args = append(args, "--head", s.head, "--base", s.base)
		}
		link := gh(item.create, args...)
		prefix := "https://github.com/" + s.repo + "/" + item.path + "/"
		num, _ := strings.CutPrefix(strings.ToLower(link), strings.ToLower(prefix))
		n, err := strconv.Atoi(num)
		if err != nil || n <= 0 || strconv.Itoa(n) != num || !strings.EqualFold(link, prefix+num) {
			t.Fatalf("%s did not return a URL in %s", item.create, s.repo)
		}
		if s.created != nil {
			s.created(item.kind, n)
		}
		until("created "+item.kind+" in list", func() bool {
			return gh(item.list, item.kind, "list", "--json", "number,title", "--jq", ".[] | select(.number == "+num+") | .title") == s.title
		})
		fields := "number,title,body"
		if item.kind == "pr" {
			fields += ",headRefName,baseRefName"
		}
		var view struct {
			Number                                int
			Title, Body, HeadRefName, BaseRefName string
		}
		got := gh(item.view, item.kind, "view", num, "--json", fields)
		if json.Unmarshal([]byte(got), &view) != nil || view.Number != n || view.Title != s.title || view.Body != s.body ||
			item.kind == "pr" && (view.HeadRefName != s.head || view.BaseRefName != s.base) {
			t.Fatalf("%s did not return the newly created object", item.view)
		}
		gh(item.comment, item.kind, "comment", num, "-b", s.body)
		until("one comment on "+item.kind, func() bool {
			return gh(item.view, item.kind, "view", num, "--json", "comments", "--jq", ".comments[].body") == s.body
		})
	}

	workflow := strconv.FormatInt(s.workflowID, 10)
	if gh(policy.WorkflowList, "workflow", "list", "--all", "--json", "id,name", "--jq", ".[] | select(.id == "+workflow+") | .name") != s.workflowName {
		t.Fatal("workflow list did not return the configured workflow")
	}
	if !strings.Contains(gh(policy.WorkflowView, "workflow", "view", s.workflowFile), s.workflowName) {
		t.Fatal("workflow view returned a different workflow")
	}
	gh(policy.WorkflowDispatch, "workflow", "run", s.workflowFile, "--ref", s.ref, "-f", "suite="+s.suite)
	// Pick the exact dispatch by its unique run-name. Never rerun "latest".
	title := "baxter-" + s.suite
	var run string
	until("our workflow dispatch", func() bool {
		out := gh(policy.RunList, "run", "list", "--workflow", workflow, "--event", "workflow_dispatch", "--limit", "2", "--json", "databaseId,displayTitle,workflowDatabaseId,event,headBranch")
		var rows []struct {
			DatabaseID, WorkflowDatabaseID  int64
			DisplayTitle, Event, HeadBranch string
		}
		if json.Unmarshal([]byte(out), &rows) != nil {
			t.Fatal("run list returned invalid JSON")
		}
		for _, row := range rows {
			if row.DisplayTitle != title {
				continue
			}
			if run != "" || row.DatabaseID <= 0 || row.WorkflowDatabaseID != s.workflowID || row.Event != "workflow_dispatch" || row.HeadBranch != s.ref {
				t.Fatal("ambiguous or mismatched dispatch")
			}
			run = strconv.FormatInt(row.DatabaseID, 10)
		}
		return run != ""
	})
	completed := func(attempt int) {
		t.Helper()
		until(fmt.Sprintf("successful run %s attempt %d", run, attempt), func() bool {
			var v struct {
				Attempt                                      int
				WorkflowDatabaseID                           int64
				Status, Conclusion, DisplayTitle, HeadBranch string
			}
			out := gh(policy.RunView, "run", "view", run, "--json", "attempt,status,conclusion,displayTitle,workflowDatabaseId,headBranch")
			if json.Unmarshal([]byte(out), &v) != nil || v.DisplayTitle != title || v.WorkflowDatabaseID != s.workflowID || v.HeadBranch != s.ref || v.Attempt > attempt {
				t.Fatalf("run view returned an unexpected workflow or attempt for %s", run)
			}
			if v.Status != "completed" || v.Attempt < attempt {
				return false
			}
			if v.Conclusion != "success" {
				t.Fatalf("workflow run %s attempt %d concluded %s", run, attempt, v.Conclusion)
			}
			return true
		})
	}
	completed(1)
	job := gh(policy.RunJobs, "run", "view", run, "--json", "jobs", "--jq", ".jobs[] | select(.name == "+strconv.Quote(s.job)+") | .databaseId")
	if id, err := strconv.ParseInt(job, 10, 64); err != nil || id <= 0 {
		t.Fatalf("run %s did not return one probe job", run)
	}
	if !strings.Contains(gh(policy.RunJob, "run", "view", "--job", job), s.job) {
		t.Fatal("run view --job did not show the probe job")
	}
	api := "repos/" + s.repo + "/"
	until("probe annotation", func() bool {
		return strings.Contains(gh(policy.RunAnnotations, "api", api+"check-runs/"+job+"/annotations", "--jq", ".[].message"), s.annotation)
	})
	if gh(policy.RunArtifacts, "api", api+"actions/runs/"+run+"/artifacts", "--jq", "(.artifacts | length) == .total_count") != "true" {
		t.Fatal("run artifacts did not return a complete list")
	}
	gh(policy.RunRerun, "run", "rerun", run)
	completed(2)
	checkScopedOperations(t, seen)
}

// A new policy operation must have a successful command in the shared
// scenario. Derive the inventory from the typed constants, independently of
// the command list, so an omission cannot quietly pass both suites.
func checkScopedOperations(t *testing.T, seen map[policy.Operation]bool) {
	t.Helper()
	files, err := filepath.Glob("../internal/ghproxy/policy/*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("cannot find the GitHub policy source: %v", err)
	}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for decl := range ast.Preorder(file) {
			spec, ok := decl.(*ast.ValueSpec)
			if !ok || !ast.IsExported(spec.Names[0].Name) {
				continue
			}
			if typ, ok := spec.Type.(*ast.Ident); !ok || typ.Name != "Operation" {
				continue
			}
			for _, value := range spec.Values {
				literal, ok := value.(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					t.Fatalf("expected literal operation name in %s", path)
				}
				name, err := strconv.Unquote(literal.Value)
				if err != nil || !seen[policy.Operation(name)] {
					t.Errorf("missing scoped bx gh coverage for %s", literal.Value)
				}
				delete(seen, policy.Operation(name))
			}
		}
	}
	if len(seen) != 0 {
		t.Errorf("commands with no matching policy operation: %v", seen)
	}
}
