//go:build e2e

package e2e_test

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

const (
	canaryWorkflowFile = "baxter-canary.yml"
	canaryWorkflowName = "Baxter scoped probe"
	canaryDraftTag     = "baxter-e2e-draft"
	canaryDraftName    = "Baxter release view fixture"
)

//go:embed testdata/baxter-canary.yml
var canaryWorkflow []byte

type canaryProbe struct {
	workflowID int64
	ref, suite string
}

// GitHub requires workflow_dispatch workflows on the default branch. The
// runner provisions the two reusable fixtures on the private canary, never
// on the collaborator. Existing files and releases are never overwritten.
func prepareCanaryProbe(ctx context.Context, client *http.Client, base, token, slug, branch string) (int64, error) {
	pre, err := fetchGitHubRepoPreflight(ctx, client, base, token, slug)
	if err != nil {
		return 0, err
	}
	if err := validatePreflightRepo(pre, expectedCanaryBranchPrefix, expectedCanaryHeartbeatBranch); err != nil {
		return 0, err
	}
	if pre.DefaultBranch != branch {
		return 0, errors.New("canary default branch changed after preflight")
	}
	root := "/repos/" + slug
	const path = ".github/workflows/" + canaryWorkflowFile
	var file struct{ Content, Encoding, Type string }
	status, err := githubAPIGetJSON(ctx, client, base, token, root+"/contents/"+path+"?ref="+url.QueryEscape(branch), &file)
	switch {
	case status == http.StatusNotFound:
		input := map[string]string{
			"message": "Install Baxter canary workflow", "branch": branch,
			"content": base64.StdEncoding.EncodeToString(canaryWorkflow),
		}
		if _, err := githubAPIJSON(ctx, client, http.MethodPut, base, token, root+"/contents/"+path, input, http.StatusCreated, nil); err != nil {
			return 0, fmt.Errorf("install %s: %w", path, err)
		}
	case err != nil:
		return 0, fmt.Errorf("read %s: %w", path, err)
	default:
		content, err := base64.StdEncoding.DecodeString(file.Content)
		if err != nil || file.Type != "file" || file.Encoding != "base64" || string(content) != string(canaryWorkflow) {
			return 0, fmt.Errorf("refusing to replace or dispatch an unexpected %s", path)
		}
	}

	var workflow struct {
		ID                int64
		Name, State, Path string
	}
	for {
		status, err := githubAPIGetJSON(ctx, client, base, token, root+"/actions/workflows/"+canaryWorkflowFile, &workflow)
		if status != http.StatusNotFound {
			if err != nil {
				return 0, fmt.Errorf("inspect canary workflow: %w", err)
			}
			break
		}
		select {
		case <-ctx.Done():
			return 0, fmt.Errorf("canary workflow did not register: %w", ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
	if workflow.ID <= 0 || workflow.Path != path || workflow.Name != canaryWorkflowName || workflow.State != "active" {
		return 0, errors.New("expected an active Baxter canary workflow")
	}

	type release struct {
		Tag   string `json:"tag_name"`
		Name  string `json:"name"`
		Draft bool   `json:"draft"`
	}
	var releases []release
	if _, err := githubAPIGetJSON(ctx, client, base, token, root+"/releases?per_page=100", &releases); err != nil {
		return 0, fmt.Errorf("list canary releases: %w", err)
	}
	for _, r := range releases {
		if r.Tag == canaryDraftTag {
			if !r.Draft || r.Name != canaryDraftName {
				return 0, errors.New("canary draft tag is already in use")
			}
			return workflow.ID, nil
		}
	}
	if releases == nil || len(releases) >= 100 {
		return 0, errors.New("cannot establish that the draft fixture is absent")
	}
	draft := release{Tag: canaryDraftTag, Name: canaryDraftName, Draft: true}
	var created release
	if _, err := githubAPIJSON(ctx, client, http.MethodPost, base, token, root+"/releases", draft, http.StatusCreated, &created); err != nil {
		return 0, fmt.Errorf("create canary draft: %w", err)
	}
	if created != draft {
		return 0, errors.New("unexpected draft fixture response")
	}
	return workflow.ID, nil
}

// Use one new commit on top of the current default branch. The head, issue
// and PR are recorded before their writes so the existing cleanup paths can
// also recover from a lost command response.
func (w realGitHubWrites) scopedCommands(t *testing.T, probe canaryProbe) {
	const step = "scoped-gh"
	head := w.ns.branch("head")
	ref := "heads/" + head
	title := "Baxter canary " + w.ns.runID + " " + w.ns.nonce
	marker := "Baxter scoped probe " + probe.suite
	w.git(t, step, w.cloneDir, "checkout", "--detach", "refs/remotes/origin/"+w.defaultBranch)
	file := "canary-" + w.ns.nonce + ".txt"
	if err := os.WriteFile(filepath.Join(w.cloneDir, file), []byte(marker+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	w.git(t, step, w.cloneDir, "add", file)
	w.gw(t, step, w.cloneDir, "git", "commit", "-m", title)
	oid := w.plain(t, step, w.cloneDir, "rev-parse", "HEAD")
	w.cleaner.prepareRef(t, ref, head, false, oid)
	w.gw(t, step, w.cloneDir, "git", "push", "origin", "HEAD:refs/"+ref)
	eventually(t, step, "PR head does not match the test commit", func() bool {
		return w.refSHA(t, step, ref) == oid
	})

	m := w.cleaner.manifest
	m.recordIssue(t, manifestIssueEntry{
		Repo: w.repoSlug, TokenKind: w.ns.tokenKind, Title: title,
		BodyMarker: marker, Author: w.cleaner.author,
	})
	m.recordPR(t, manifestPREntry{
		ID: head, Repo: w.repoSlug, TokenKind: w.ns.tokenKind, HeadBranch: head,
		HeadRef: ref, BaseBranch: w.defaultBranch, TitlePrefix: title, Author: w.cleaner.author,
	})
	scopedGitHubScenario{
		repo: w.repoSlug, readmeRef: w.heartbeatBranch, readmeMarker: w.ns.nonce,
		releaseTag: canaryDraftTag, head: head, base: w.defaultBranch, title: title, body: marker,
		workflowFile: canaryWorkflowFile, workflowID: probe.workflowID, workflowName: canaryWorkflowName,
		ref: probe.ref, suite: probe.suite, job: "probe", annotation: "baxter-canary-annotation",
		wait: 3 * time.Minute,
		run: func(args ...string) commandResult {
			return w.gw(t, step, w.wsDir, append([]string{"gh"}, args...)...)
		},
		created: func(kind string, number int) {
			// Confirm ownership through GitHub directly before recording the
			// number or using it for a comment.
			route := "/issues/"
			if kind == "pr" {
				route = "/pulls/"
			}
			var raw json.RawMessage
			eventually(t, step, "missing created "+kind, func() bool {
				status, err := w.rest(t.Context(), http.MethodGet, route+strconv.Itoa(number), nil, http.StatusOK, &raw)
				if status == http.StatusNotFound {
					return false
				}
				if err != nil {
					t.Fatalf("read created %s: %v", kind, err)
				}
				return true
			})
			if kind == "pr" {
				pr, err := validatePRResponse(raw, number, true)
				if err != nil || pr.State != "open" || !pr.matchesNumbered(number, head, w.defaultBranch, title, w.cleaner.author) {
					t.Fatalf("unexpected canary PR #%d: %v", number, err)
				}
			} else {
				issue, err := validateIssueResponse(raw, number)
				if err != nil || issue.State != "open" || !issue.matches(title, marker, w.cleaner.author) {
					t.Fatalf("unexpected canary issue #%d: %v", number, err)
				}
			}
			m.numberCreated(t, kind, head, marker, number)
		},
	}.exercise(t)
}

func (m *canaryCleanupManifest) numberCreated(t *testing.T, kind, head, marker string, n int) {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	var dst *int
	switch kind {
	case "pr":
		for i := range m.data.PRs {
			if m.data.PRs[i].ID == head {
				dst = &m.data.PRs[i].Number
			}
		}
	case "issue":
		for i := range m.data.Issues {
			if m.data.Issues[i].BodyMarker == marker {
				dst = &m.data.Issues[i].Number
			}
		}
	}
	if dst == nil || *dst != 0 || n <= 0 {
		t.Fatalf("missing or already numbered canary %s", kind)
	}
	*dst = n
	if err := m.flushLocked(); err != nil {
		t.Fatalf("record %s #%d for cleanup: %v", kind, n, err)
	}
}

func TestRealGitHubScopedFixtures(t *testing.T) {
	const root = "/repos/" + defaultRealGitHubRepo
	const file = ".github/workflows/" + canaryWorkflowFile
	const route = root + "/contents/" + file
	for _, tc := range []struct {
		name       string
		wantWrites int32
		wantErr    bool
	}{
		{"empty", 2, false},
		{"provisioned", 0, false},
		{"public", 0, true},
		{"different default branch", 0, true},
		{"different workflow", 0, true},
		{"disabled workflow", 0, true},
		{"published release", 0, true},
		{"different draft", 0, true},
		{"unavailable", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writes atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					writes.Add(1)
				}
				encode := json.NewEncoder(w).Encode
				switch r.Method + " " + r.URL.Path {
				case "GET " + root:
					branch := "main"
					if tc.name == "different default branch" {
						branch = "stable"
					}
					_ = encode(githubRepoPreflight{FullName: defaultRealGitHubRepo, Private: tc.name != "public", DefaultBranch: branch})
				case "GET " + route:
					if r.URL.Query().Get("ref") != "main" {
						t.Error("did not inspect the dispatch ref")
					}
					if tc.name == "empty" {
						w.WriteHeader(404)
						return
					}
					if tc.name == "unavailable" {
						w.WriteHeader(503)
						return
					}
					body := canaryWorkflow
					if tc.name == "different workflow" {
						body = []byte("name: another workflow")
					}
					_ = encode(map[string]any{"content": body, "encoding": "base64", "type": "file"})
				case "PUT " + route:
					var req map[string]string
					if json.NewDecoder(r.Body).Decode(&req) != nil || req["branch"] != "main" ||
						req["content"] != base64.StdEncoding.EncodeToString(canaryWorkflow) || req["sha"] != "" {
						t.Error("expected a create-only workflow installation")
					}
					w.WriteHeader(201)
				case "GET " + root + "/actions/workflows/" + canaryWorkflowFile:
					state := "active"
					if tc.name == "disabled workflow" {
						state = "disabled_manually"
					}
					_ = encode(map[string]any{"id": 45, "name": canaryWorkflowName, "state": state, "path": file})
				case "GET " + root + "/releases":
					if tc.name == "empty" {
						fmt.Fprint(w, "[]")
						return
					}
					name := canaryDraftName
					if tc.name == "different draft" {
						name = "other"
					}
					_ = encode([]map[string]any{{"tag_name": canaryDraftTag, "name": name, "draft": tc.name != "published release"}})
				case "POST " + root + "/releases":
					var draft map[string]any
					if json.NewDecoder(r.Body).Decode(&draft) != nil || draft["draft"] != true || draft["tag_name"] != canaryDraftTag || draft["name"] != canaryDraftName {
						t.Error("expected a named draft release")
					}
					w.WriteHeader(201)
					_ = encode(draft)
				default:
					t.Errorf("unexpected canary setup request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(400)
				}
			}))
			t.Cleanup(server.Close)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			id, err := prepareCanaryProbe(ctx, server.Client(), server.URL, "fixture", defaultRealGitHubRepo, "main")
			if (err != nil) != tc.wantErr || (!tc.wantErr && id != 45) || writes.Load() != tc.wantWrites {
				t.Fatalf("workflow=%d, error=%v, writes=%d", id, err, writes.Load())
			}
		})
	}
}
