//go:build e2e

package e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// TestRealGitHubProjectsE2E runs bx gh project, and --project on issue
// edit, against real GitHub through an ephemeral Bxtion whose GitHub
// credential is the classic PAT GW_E2E_GITHUB_PAT of the canary account
// (scopes repo, project, read:org, workflow): GitHub Projects need the
// project scope, which the fine-grained GW_E2E_GITHUB_TOKEN of
// TestRealGitHubE2E does not have. The project is user-owned, by the
// owner of GW_E2E_GITHUB_REPO (gw-test-user for gw-test-user/GW-Canary):
// the test finds the open project titled canaryProjectTitle, creating it
// on the first run, reopening it if closed and linking it to the
// repository, and reuses it on later runs. It never runs as a debugging
// tool (rule 67): CI starts it with TestRealGitHubE2E.
func TestRealGitHubProjectsE2E(t *testing.T) {
	envCfg, optedIn, err := loadRealGitHubEnv(os.Getenv)
	if !optedIn {
		t.Skip("real-GitHub e2e test skipped; set GW_E2E_REAL_GITHUB=1 to opt in")
	}
	if err != nil {
		t.Fatalf("step config: %v", err)
	}
	pat := strings.TrimSpace(os.Getenv("GW_E2E_GITHUB_PAT"))
	if pat == "" {
		t.Fatal("step config: GW_E2E_REAL_GITHUB=1 is set but GW_E2E_GITHUB_PAT is missing")
	}
	t.Setenv("E2E_LOG_DIR", "")

	client := newGitHubAPIClient()
	api := githubpolicy.DefaultGitHubAPIBaseURL
	project, err := ensureCanaryProject(t.Context(), client, api, pat, envCfg.repoSlug)
	if err != nil {
		t.Fatalf("step setup: find or create the canary project: %v", err)
	}
	issueNumber, err := ensureCanaryIssue(t.Context(), client, api, pat, envCfg.repoSlug)
	if err != nil {
		t.Fatalf("step setup: find or create the canary issue: %v", err)
	}
	owner := envCfg.repoOwner
	target := owner + "/" + strconv.Itoa(project.Number)
	issueURL := fmt.Sprintf("https://github.com/%s/issues/%d", envCfg.repoSlug, issueNumber)

	runGW, cleanup := startRealGitHubProjectsGateway(t, envCfg, pat, []string{
		"github:projects:write " + owner + "/*",
	})
	defer cleanup()
	mustGW := func(step string, args ...string) string {
		t.Helper()
		res := runGW(t, args...)
		if res.code == nativeGHStubExit {
			t.Fatalf("step %s: gw %v ran native gh instead of Bxtion\nstderr:\n%s", step, args, res.err)
		}
		if res.code != 0 {
			t.Fatalf("step %s: gw %v failed (exit %d)\nstdout:\n%s\nstderr:\n%s", step, args, res.code, res.out, res.err)
		}
		return res.out
	}
	mustJSON := func(step string, out any, args ...string) {
		t.Helper()
		raw := mustGW(step, args...)
		if err := json.Unmarshal([]byte(raw), out); err != nil {
			t.Fatalf("step %s: decode gw %v: %v\n%s", step, args, err, raw)
		}
	}
	num := strconv.Itoa(project.Number)

	// Standing access under the canary rules: bx add approves at once.
	mustGW("add-grants", "add", "github:projects:write="+target, "github:issues:write="+envCfg.repoSlug)

	var list struct {
		Projects []struct {
			Number int    `json:"number"`
			Title  string `json:"title"`
			Owner  struct {
				Type, Login string
			} `json:"owner"`
		} `json:"projects"`
	}
	mustJSON("project-list", &list, "gh", "project", "list", "--owner", owner, "--format", "json")
	if !slices.ContainsFunc(list.Projects, func(p struct {
		Number int    `json:"number"`
		Title  string `json:"title"`
		Owner  struct {
			Type, Login string
		} `json:"owner"`
	}) bool {
		return p.Number == project.Number && p.Title == canaryProjectTitle && p.Owner.Type == "User"
	}) {
		t.Fatalf("step project-list: %+v lacks project %d %q owned by a user", list.Projects, project.Number, canaryProjectTitle)
	}

	var view struct {
		Title string `json:"title"`
		URL   string `json:"url"`
	}
	mustJSON("project-view", &view, "gh", "project", "view", num, "--owner", owner, "--format", "json")
	if view.Title != canaryProjectTitle || !strings.HasSuffix(view.URL, "/projects/"+num) {
		t.Fatalf("step project-view: %+v", view)
	}
	if md := mustGW("project-view-text", "gh", "project", "view", num, "--owner", owner); !strings.Contains(md, canaryProjectTitle) {
		t.Fatalf("step project-view-text: output lacks the title:\n%s", md)
	}

	var fields struct {
		Fields []struct{ ID, Name, Type string } `json:"fields"`
	}
	mustJSON("field-list", &fields, "gh", "project", "field-list", num, "--owner", owner, "--format", "json")
	if !slices.ContainsFunc(fields.Fields, func(f struct{ ID, Name, Type string }) bool { return f.Name == "Status" }) {
		t.Fatalf("step field-list: no Status field in %+v", fields.Fields)
	}

	// Add the canary issue, find it in the item list, set its status by
	// name, then remove it again so every run starts from the same board.
	itemID := strings.TrimSpace(mustGW("item-add", "gh", "project", "item-add", num, "--owner", owner, "--url", issueURL))
	if !strings.HasPrefix(itemID, "PVTI_") {
		t.Fatalf("step item-add: printed %q, want an item ID", itemID)
	}
	// The next token profiles compare this issue against native gh. Even a
	// failed assertion must leave it off the project before those reads.
	removeItem := func() {
		mustGW("item-delete", "gh", "project", "item-delete", num, "--owner", owner, "--id", itemID)
	}
	attached := true
	defer func() {
		if attached {
			removeItem()
		}
	}()
	eventually(t, "item-list", fmt.Sprintf("item %s for issue #%d not listed", itemID, issueNumber), func() bool {
		var items struct {
			Items []struct {
				ID      string `json:"id"`
				Content *struct {
					Type   string `json:"type"`
					Number int    `json:"number"`
				} `json:"content"`
			} `json:"items"`
		}
		mustJSON("item-list", &items, "gh", "project", "item-list", num, "--owner", owner, "--limit", "100", "--format", "json")
		for _, it := range items.Items {
			if it.ID == itemID {
				if it.Content == nil || it.Content.Type != "Issue" || it.Content.Number != issueNumber {
					t.Fatalf("step item-list: unexpected content for %s: %+v", itemID, it.Content)
				}
				return true
			}
		}
		return false
	})
	mustGW("item-edit", "gh", "project", "item-edit", num, "--owner", owner, "--url", issueURL, "--field", "Status", "--value", "Done")
	eventually(t, "issue-view-projects", "project status did not change to Done", func() bool {
		var issue struct {
			ProjectItems []struct {
				Title  string `json:"title"`
				Status struct {
					Name string `json:"name"`
				} `json:"status"`
			} `json:"projectItems"`
		}
		mustJSON("issue-view-projects", &issue, "gh", "issue", "view", strconv.Itoa(issueNumber), "-R", envCfg.repoSlug, "--json", "projectItems")
		for _, item := range issue.ProjectItems {
			if item.Title == canaryProjectTitle && item.Status.Name == "Done" {
				return true
			}
		}
		return false
	})
	removeItem()
	attached = false

	// --project by title on issue edit, then the same through remove.
	mustGW("issue-edit-add-project", "gh", "issue", "edit", strconv.Itoa(issueNumber), "-R", envCfg.repoSlug, "--add-project", canaryProjectTitle)
	mustGW("issue-edit-remove-project", "gh", "issue", "edit", strconv.Itoa(issueNumber), "-R", envCfg.repoSlug, "--remove-project", canaryProjectTitle)

	// A draft issue: create, archive and unarchive, delete.
	var draft struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	}
	mustJSON("item-create", &draft, "gh", "project", "item-create", num, "--owner", owner, "--title", "gw canary draft", "--format", "json")
	if draft.Type != "DraftIssue" || draft.ID == "" {
		t.Fatalf("step item-create: %+v", draft)
	}
	mustGW("item-archive", "gh", "project", "item-archive", num, "--owner", owner, "--id", draft.ID)
	mustGW("item-unarchive", "gh", "project", "item-archive", num, "--owner", owner, "--id", draft.ID, "--undo")
	mustGW("item-delete-draft", "gh", "project", "item-delete", num, "--owner", owner, "--id", draft.ID)

	// Project edit with the description it always has.
	mustGW("project-edit", "gh", "project", "edit", num, "--owner", owner, "--description", canaryProjectDescription)

	// Without a grant on another project number Bxtion refuses
	// without asking GitHub.
	res := runGW(t, "gh", "project", "view", strconv.Itoa(project.Number+1000000), "--owner", "octocat")
	if res.code == 0 || !strings.Contains(res.err, "grant_missing") && !strings.Contains(res.err, "permission_denied") {
		t.Fatalf("step refusal: exit %d stderr %q", res.code, res.err)
	}
}

// canaryProjectTitle names the user-owned project the canary keeps; it is
// created once and reused.
const (
	canaryProjectTitle       = "gw-canary project probe"
	canaryProjectDescription = "Used by the real-GitHub e2e test through bx gh project."
)

type canaryProject struct {
	ID     string
	Number int
}

func githubGraphQL(ctx context.Context, client *http.Client, apiBaseURL, token, query string, vars map[string]any, out any) error {
	var env struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Type string `json:"type"`
		} `json:"errors"`
	}
	if _, err := githubAPIJSON(ctx, client, http.MethodPost, apiBaseURL, token, "/graphql",
		map[string]any{"query": query, "variables": vars}, http.StatusOK, &env); err != nil {
		return err
	}
	if len(env.Errors) > 0 {
		return fmt.Errorf("GitHub GraphQL error types %v", env.Errors)
	}
	return json.Unmarshal(env.Data, out)
}

// ensureCanaryProject finds the open project titled canaryProjectTitle of
// the repository's owner (a user), creating it if there is none, reopening
// it if closed, and links it to the repository.
func ensureCanaryProject(ctx context.Context, client *http.Client, apiBaseURL, token, repoSlug string) (canaryProject, error) {
	owner, repo, ok := strings.Cut(repoSlug, "/")
	if !ok {
		return canaryProject{}, fmt.Errorf("invalid repo slug %q", repoSlug)
	}
	var found struct {
		User *struct {
			ID         string `json:"id"`
			ProjectsV2 struct {
				Nodes []struct {
					ID     string `json:"id"`
					Number int    `json:"number"`
					Title  string `json:"title"`
					Closed bool   `json:"closed"`
				} `json:"nodes"`
			} `json:"projectsV2"`
		} `json:"user"`
		Repository *struct {
			ID string `json:"id"`
		} `json:"repository"`
	}
	const q = `query($login: String!, $repo: String!, $title: String!) {
		user(login: $login) { id projectsV2(first: 100, query: $title) { nodes { id number title closed } } }
		repository(owner: $login, name: $repo) { id } }`
	if err := githubGraphQL(ctx, client, apiBaseURL, token, q, map[string]any{"login": owner, "repo": repo, "title": canaryProjectTitle}, &found); err != nil {
		return canaryProject{}, err
	}
	if found.User == nil || found.Repository == nil {
		return canaryProject{}, errors.New("the repository owner is not a user")
	}
	var p canaryProject
	closed := false
	for _, n := range found.User.ProjectsV2.Nodes {
		if n.Title == canaryProjectTitle && (p.ID == "" || n.Number < p.Number) {
			p, closed = canaryProject{ID: n.ID, Number: n.Number}, n.Closed
		}
	}
	if p.ID == "" {
		var created struct {
			Create struct {
				Project struct {
					ID     string `json:"id"`
					Number int    `json:"number"`
				} `json:"projectV2"`
			} `json:"createProjectV2"`
		}
		const m = `mutation($input: CreateProjectV2Input!) { createProjectV2(input: $input) { projectV2 { id number } } }`
		if err := githubGraphQL(ctx, client, apiBaseURL, token, m, map[string]any{"input": map[string]any{
			"ownerId": found.User.ID, "title": canaryProjectTitle, "repositoryId": found.Repository.ID}}, &created); err != nil {
			return canaryProject{}, fmt.Errorf("create project: %w", err)
		}
		p = canaryProject{ID: created.Create.Project.ID, Number: created.Create.Project.Number}
	}
	if p.ID == "" || p.Number <= 0 {
		return canaryProject{}, errors.New("GitHub returned no project")
	}
	if closed {
		const m = `mutation($input: UpdateProjectV2Input!) { updateProjectV2(input: $input) { projectV2 { id } } }`
		if err := githubGraphQL(ctx, client, apiBaseURL, token, m, map[string]any{"input": map[string]any{"projectId": p.ID, "closed": false}}, &json.RawMessage{}); err != nil {
			return canaryProject{}, fmt.Errorf("reopen project: %w", err)
		}
	}
	const link = `mutation($input: LinkProjectV2ToRepositoryInput!) { linkProjectV2ToRepository(input: $input) { repository { id } } }`
	if err := githubGraphQL(ctx, client, apiBaseURL, token, link, map[string]any{"input": map[string]any{"projectId": p.ID, "repositoryId": found.Repository.ID}}, &json.RawMessage{}); err != nil {
		return canaryProject{}, fmt.Errorf("link project: %w", err)
	}
	return p, nil
}

// startRealGitHubProjectsGateway starts an ephemeral Bxtion like
// TestRealGitHubE2E's, with token as its GitHub credential and extraRules
// approval-free, enrolls an agent and returns how to run gw.
func startRealGitHubProjectsGateway(t *testing.T, envCfg realGitHubEnvConfig, token string, extraRules []string) (func(*testing.T, ...string) commandResult, func()) {
	t.Helper()
	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	wsDir := filepath.Join(root, "ws")
	gwStateDir := filepath.Join(root, "gw-state")
	for _, d := range []string{homeDir, wsDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatalf("step setup: mkdir %s: %v", d, err)
		}
	}
	gatewayBin := buildGatewayBinary(t)
	gwBin := buildRunGW(t, root)
	pki := newE2EPKI(t, root)
	combinedCA := buildCombinedCABundle(t, root, pki.caPEM)
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	sshPort := f.sshPort(t)
	sshAddr := fmt.Sprintf("127.0.0.1:%d", sshPort)
	gwHost := makeSSHKeyPair(t)
	gwCA := makeSSHKeyPair(t)
	ca := enrolled.Namespace(t, time.Now())
	knownHostsPath := filepath.Join(root, "known_hosts")
	enrolled.WritePrivateFile(t, knownHostsPath, []byte(fmt.Sprintf("[127.0.0.1]:%d %s\n", sshPort, gwHost.pubAuth)))
	commitName, commitEmail := envCfg.commitName, envCfg.commitEmail
	if commitName == "" {
		commitName = envCfg.repoOwner
	}
	if commitEmail == "" {
		commitEmail = envCfg.repoOwner + "@users.noreply.github.com"
	}
	plainYAML := renderRealGitHubGatewayConfig(realGitHubGatewayParams{
		lifecycle: f, sshAddr: sshAddr, sshPort: sshPort, knownHostsPath: knownHostsPath,
		gwHostPrivPEM: gwHost.privPEM, gwCAPrivPEM: gwCA.privPEM, signingKeyPEM: envCfg.signingKeyPEM,
		githubToken: token, githubSSHKey: envCfg.githubSSHKeyPEM, commitName: commitName, commitEmail: commitEmail,
		repoSlug: envCfg.repoSlug, issuerURL: issuer,
		clientToken: enrolled.Token, ca: ca, extraRules: extraRules,
	})
	if _, err := config.ParseStrict([]byte(plainYAML)); err != nil {
		t.Fatalf("step setup: ParseStrict Bxtion config: %v", err)
	}
	ageIdent := agekey.NewX25519(t)
	ageKeyPath := filepath.Join(root, "identity.age")
	cfgPath := filepath.Join(root, "bxtion.sops.yaml")
	enrolled.WritePrivateFile(t, ageKeyPath, []byte(ageIdent.String()+"\n"))
	recipient := ageIdent.Recipient().String()
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plainYAML), []string{recipient}, nil))
	proc := startRealGitHubGateway(t, gatewayBin, f, homeDir, root, combinedCA, cfgPath, []string{recipient}, ageKeyPath)
	secrets := []string{token, envCfg.githubSSHKeyPEM, envCfg.signingKeyPEM, enrolled.Token, "BEGIN OPENSSH PRIVATE KEY", "BEGIN PRIVATE KEY"}
	f.wait(t)
	waitForSSHListener(t, sshAddr)
	if err := wipeAndRemoveFile(ageKeyPath); err != nil {
		t.Fatalf("step setup: remove age identity file: %v", err)
	}
	if err := wipeAndRemoveFile(cfgPath); err != nil {
		t.Fatalf("step setup: remove encrypted config file: %v", err)
	}
	stubDir := filepath.Join(root, "native-stub")
	writeNativeGHStub(t, stubDir)
	env := []string{
		"PATH=" + stubDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + homeDir, "TMPDIR=" + root, "LC_ALL=C", "TZ=UTC", "TERM=dumb",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"BX_DIR=" + gwStateDir, "BX_ORIGIN=" + f.agentOrigin, "BX_SERVER_CERT=" + pki.leafCertFn, "BX_CA_FILE=" + pki.caFile,
	}
	run := func(t *testing.T, args ...string) commandResult {
		t.Helper()
		return runCommand(t, wsDir, env, gwBin, args...)
	}
	if res := runCommand(t, wsDir, append(slices.Clone(env), "BX_CLIENT_TOKEN="+enrolled.Token), gwBin, "init"); res.code != 0 {
		t.Fatalf("step enroll: bx init failed (exit %d): %s", res.code, res.err)
	}
	cleanup := func() {
		if !t.Failed() {
			return
		}
		proc.stop()
		if logOutput := proc.logs.String(); logLeaksSecret(logOutput, secrets) {
			t.Error("Bxtion log withheld: it contains a secret")
		} else {
			t.Logf("Bxtion log:\n%s", logOutput)
		}
	}
	return run, cleanup
}
