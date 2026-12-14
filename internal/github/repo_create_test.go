package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// creationGitHub is a GitHub fake for repository creation that answers as
// GitHub documents and does: names match case-insensitively and answers
// carry the canonical spelling, a taken name answers 422 with GitHub's
// validation error body, /user/repos creates for the authenticated user
// only, and created repositories exist afterwards.
type creationGitHub struct {
	t      *testing.T
	mu     sync.Mutex
	nextID int64
	repos  map[string]map[string]any // lowercase full name -> repository
	posts  []string                  // "METHOD PATH BODY" of every write
}

// The fake's accounts: an organization, the credential's own user, and
// another user. Logins are canonical (mixed case).
var creationAccounts = map[string]map[string]any{
	"acme":     {"login": "Acme", "type": "Organization"},
	"gw-bot":   {"login": "GW-Bot", "type": "User"},
	"stranger": {"login": "Stranger", "type": "User"},
}

const creationTemplateID = 4242

func newCreationGitHub(t *testing.T) (*creationGitHub, *httptest.Server) {
	gh := &creationGitHub{t: t, nextID: 9000, repos: map[string]map[string]any{}}
	gh.repos["acme/existing"] = gh.repo("Acme", "Existing", "private")
	gh.repos["acme/template"] = gh.repo("Acme", "Template", "private")
	gh.repos["acme/template"]["id"] = creationTemplateID
	srv := httptest.NewTLSServer(gh)
	t.Cleanup(srv.Close)
	return gh, srv
}

func (gh *creationGitHub) repo(owner, name, visibility string) map[string]any {
	gh.nextID++
	return map[string]any{
		"id": gh.nextID, "name": name, "full_name": owner + "/" + name,
		"owner":   map[string]any{"login": owner},
		"private": visibility != "public", "visibility": visibility,
		"html_url": "https://github.com/" + owner + "/" + name,
	}
}

func (gh *creationGitHub) writes() []string {
	gh.mu.Lock()
	defer gh.mu.Unlock()
	return append([]string(nil), gh.posts...)
}

func ghJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func ghNotFound(w http.ResponseWriter) {
	ghJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found", "documentation_url": "https://docs.github.com/rest", "status": "404"})
}

func (gh *creationGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	gh.mu.Lock()
	defer gh.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+liveGitHubToken {
		ghJSON(w, http.StatusUnauthorized, map[string]any{"message": "Bad credentials"})
		return
	}
	body, _ := io.ReadAll(r.Body)
	if r.Method != http.MethodGet {
		gh.posts = append(gh.posts, r.Method+" "+r.URL.Path+" "+strings.TrimSpace(string(body)))
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	create := func(owner string, visibility string, name string) {
		key := strings.ToLower(owner + "/" + name)
		if _, taken := gh.repos[key]; taken {
			ghJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"message":           "Repository creation failed.",
				"errors":            []any{map[string]any{"resource": "Repository", "code": "custom", "field": "name", "message": "name already exists on this account"}},
				"documentation_url": "https://docs.github.com/rest/repos/repos#create-an-organization-repository", "status": "422",
			})
			return
		}
		repo := gh.repo(owner, name, visibility)
		gh.repos[key] = repo
		ghJSON(w, http.StatusCreated, repo)
	}
	switch {
	case r.Method == http.MethodGet && len(parts) == 1 && parts[0] == "user":
		ghJSON(w, http.StatusOK, creationAccounts["gw-bot"])
	case r.Method == http.MethodGet && len(parts) == 2 && parts[0] == "users":
		account, ok := creationAccounts[strings.ToLower(parts[1])]
		if !ok {
			ghNotFound(w)
			return
		}
		ghJSON(w, http.StatusOK, account)
	case r.Method == http.MethodGet && len(parts) == 3 && parts[0] == "repos":
		repo, ok := gh.repos[strings.ToLower(parts[1]+"/"+parts[2])]
		if !ok {
			ghNotFound(w)
			return
		}
		ghJSON(w, http.StatusOK, repo)
	case r.Method == http.MethodGet && len(parts) == 4 && parts[0] == "orgs" && parts[2] == "teams":
		if !strings.EqualFold(parts[1], "acme") || parts[3] != "core" {
			ghNotFound(w)
			return
		}
		ghJSON(w, http.StatusOK, map[string]any{"id": 77, "slug": "core"})
	case r.Method == http.MethodPost && r.URL.Path == "/user/repos":
		var in createRepoBody
		if err := json.Unmarshal(body, &in); err != nil {
			gh.t.Errorf("POST /user/repos body: %v", err)
		}
		vis := "public"
		if in.IsPrivate {
			vis = "private"
		}
		create("GW-Bot", vis, in.Name)
	case r.Method == http.MethodPost && len(parts) == 3 && parts[0] == "orgs" && parts[2] == "repos":
		account, ok := creationAccounts[strings.ToLower(parts[1])]
		if !ok || account["type"] != "Organization" {
			ghNotFound(w)
			return
		}
		var in createRepoBody
		if err := json.Unmarshal(body, &in); err != nil {
			gh.t.Errorf("POST orgs repos body: %v", err)
		}
		create(account["login"].(string), in.Visibility, in.Name)
	case r.Method == http.MethodPost && r.URL.Path == "/repositories/"+strconv.Itoa(creationTemplateID)+"/generate":
		var in generateRepoBody
		if err := json.Unmarshal(body, &in); err != nil {
			gh.t.Errorf("generate body: %v", err)
		}
		account, ok := creationAccounts[strings.ToLower(in.Owner)]
		if !ok {
			ghNotFound(w)
			return
		}
		vis := "public"
		if in.Private {
			vis = "private"
		}
		create(account["login"].(string), vis, in.Name)
	case r.Method == http.MethodPatch && len(parts) == 2 && parts[0] == "repositories":
		ghJSON(w, http.StatusOK, map[string]any{"id": parts[1]})
	default:
		gh.t.Errorf("unexpected GitHub request %s %s", r.Method, r.URL.Path)
		ghNotFound(w)
	}
}

func newCreationService(t *testing.T, rules []string, approvalFree bool) (*Service, *credservice.Manager, *creationGitHub, *bytes.Buffer) {
	t.Helper()
	gh, srv := newCreationGitHub(t)
	access := &config.AccessEntry{Principals: []string{"user:" + liveApprover}}
	if approvalFree {
		access = &config.AccessEntry{None: true}
	}
	cfg := &config.Config{
		Instance:         "gw1",
		CredentialGroups: map[string][]string{"creators": rules},
		Access:           map[string]*config.AccessEntry{"creators": access},
		Lifetimes:        config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(12 * time.Hour))}},
		GitHub:           githubpolicy.GitHubConfig{Token: secret.New(liveGitHubToken)},
		LoadedAt:         time.Now().UTC(),
	}
	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(&bytes.Buffer{}, 50),
		credservice.WithGitHubRepoResolver(func(_ context.Context, slug string) (int64, error) {
			if strings.EqualFold(slug, "acme/template") {
				return creationTemplateID, nil
			}
			return 0, githubpolicy.ErrRepoNotFound
		}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	var logs bytes.Buffer
	svc := NewService(mgr, auditlog.New(&logs, 50), WithBaseURL(srv.URL), WithHTTPClient(srv.Client()))
	return svc, mgr, gh, &logs
}

func missingTargets(t *testing.T, err error) []string {
	t.Helper()
	var missing *credservice.MissingGrantError
	if !errors.As(err, &missing) {
		t.Fatalf("error %v is not a missing grant", err)
	}
	var out []string
	for _, need := range missing.Needs() {
		out = append(out, need.Permission+" "+need.Target)
	}
	return out
}

func TestRepoCreateForUserSpendsGrant(t *testing.T) {
	svc, mgr, gh, logs := newCreationService(t, []string{"github:repos:create *"}, false)
	grant := grantLive(t, mgr, credservice.Identity{}, [2]string{githubpolicy.PermReposCreate, "gw-bot/new-tool"})
	in := func(repo string) RepoCreateInput {
		return RepoCreateInput{Identity: grant.identity, RepoCreateInput: api.RepoCreateInput{
			Repo: repo, Visibility: "private", Description: "caller supplied text",
		}}
	}
	res, err := svc.RepoCreate(context.Background(), in("gw-bot/New-Tool"))
	if err != nil {
		t.Fatal(err)
	}
	// GitHub's canonical owner, the name as the agent spelled it.
	if res.Owner != "GW-Bot" || res.Name != "New-Tool" || res.HTMLURL != "https://github.com/GW-Bot/New-Tool" || res.ID <= 0 {
		t.Fatalf("result = %+v", res)
	}
	want := []string{`POST /user/repos {"name":"New-Tool","description":"caller supplied text","private":true,"has_issues":true,"has_wiki":true}`}
	if got := gh.writes(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("GitHub writes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	line := logs.String()
	for _, field := range []string{`"msg":"github_repo_created"`, `"owner":"GW-Bot"`, `"repo":"New-Tool"`, `"visibility":"private"`, `"repo_id":` + strconv.FormatInt(res.ID, 10), `"approver":"` + liveApprover + `"`} {
		if !strings.Contains(line, field) {
			t.Errorf("audit log lacks %s:\n%s", field, line)
		}
	}
	if strings.Contains(line, "caller supplied text") {
		t.Errorf("audit log records the caller's description:\n%s", line)
	}

	// The grant created the repository once: the same request again is
	// refused by the gateway without reaching GitHub.
	_, err = svc.RepoCreate(context.Background(), in("gw-bot/new-tool"))
	if got := missingTargets(t, err); len(got) != 1 || got[0] != "github:repos:create gw-bot/new-tool private" {
		t.Fatalf("second create: %v", got)
	}
	if n := len(gh.writes()); n != 1 {
		t.Fatalf("GitHub saw %d writes, want 1", n)
	}
}

func TestRepoCreateForOrganization(t *testing.T) {
	svc, mgr, gh, _ := newCreationService(t, []string{"github:repos:create acme public"}, false)
	grant := grantLive(t, mgr, credservice.Identity{}, [2]string{githubpolicy.PermReposCreate, "acme/widget-api public init"})
	res, err := svc.RepoCreate(context.Background(), RepoCreateInput{Identity: grant.identity, RepoCreateInput: api.RepoCreateInput{
		Repo: "acme/Widget-API", Visibility: "public", Description: "d", Homepage: "https://example.com", Team: "core",
		DisableWiki: true, AddReadme: true, LicenseTemplate: "mit", GitignoreTemplate: "Go", HashAlgorithm: "sha256",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Owner != "Acme" || res.Name != "Widget-API" || res.HTMLURL != "https://github.com/Acme/Widget-API" {
		t.Fatalf("result = %+v", res)
	}
	want := `POST /orgs/acme/repos {"name":"Widget-API","homepage":"https://example.com","description":"d","hash_algorithm":"sha256","private":false,"visibility":"public","team_id":77,"has_issues":true,"has_wiki":false,"gitignore_template":"Go","license_template":"mit","auto_init":true}`
	if got := gh.writes(); len(got) != 1 || got[0] != want {
		t.Fatalf("GitHub writes:\n%s\nwant:\n%s", strings.Join(got, "\n"), want)
	}
}

func TestRepoCreateRefusals(t *testing.T) {
	svc, mgr, gh, _ := newCreationService(t, []string{"github:repos:create * public internal template", "github:contents:read acme/template"}, false)
	grant := grantLive(t, mgr, credservice.Identity{},
		[2]string{githubpolicy.PermReposCreate, "acme/existing"},
		[2]string{githubpolicy.PermReposCreate, "stranger/x"},
		[2]string{githubpolicy.PermReposCreate, "gw-bot/inner internal"},
		[2]string{githubpolicy.PermReposCreate, "acme/private-only"},
		[2]string{githubpolicy.PermReposCreate, "nobody-here/x"},
	)
	create := func(repo, visibility string) error {
		_, err := svc.RepoCreate(context.Background(), RepoCreateInput{Identity: grant.identity, RepoCreateInput: api.RepoCreateInput{Repo: repo, Visibility: visibility}})
		return err
	}
	problem := func(err error) credservice.AgentProblem {
		return githubProblem(err, githubpolicy.PermReposCreate, "", "")
	}

	// A taken name (GitHub's canonical spelling differs): GitHub's 422,
	// told apart from other invalid input by looking the name up. The
	// grant is not spent: nothing was created.
	for range 2 {
		err := create("ACME/EXISTING", "private")
		if !errors.Is(err, errRepoExists) || problem(err).Code != errcode.RepoExists || problem(err).Status != http.StatusConflict {
			t.Fatalf("existing name: %v (%+v)", err, problem(err))
		}
	}
	// Another user's account: /user/repos would create it under the
	// credential's own account, so nothing is posted.
	if err := create("stranger/x", "private"); !errors.Is(err, errRepoOwnerUnsupported) || problem(err).Code != errcode.RepoOwnerUnsupported {
		t.Fatalf("another user: %v", err)
	}
	if err := create("gw-bot/inner", "internal"); !errors.Is(err, errInternalNeedsOrg) || problem(err).Code != errcode.RepoInternalUnsupported {
		t.Fatalf("internal for a user: %v", err)
	}
	if err := create("nobody-here/x", "private"); !errors.Is(err, errOwnerNotFound) || problem(err).Code != errcode.NotFound {
		t.Fatalf("unknown owner: %v", err)
	}
	if got := gh.writes(); len(got) != 2 {
		t.Fatalf("GitHub writes: %q, want the two refused creations of acme/existing", got)
	}

	// The grant names a private repository: a public one needs its own.
	if got := missingTargets(t, create("acme/private-only", "public")); len(got) != 1 || got[0] != "github:repos:create acme/private-only public" {
		t.Fatalf("visibility outside the grant: %v", got)
	}
	// Names GitHub would rewrite are refused before any grant is looked up.
	for _, repo := range []string{"acme/a b", "acme/x.git", "acme/ü"} {
		if err := create(repo, "private"); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("create %q: %v, want invalid input", repo, err)
		}
	}
}

func TestRepoCreateFromTemplateNeedsTemplateRead(t *testing.T) {
	svc, mgr, gh, _ := newCreationService(t, []string{"github:repos:create acme template", "github:contents:read acme/template"}, false)
	in := func(identity credservice.Identity) RepoCreateInput {
		return RepoCreateInput{Identity: identity, RepoCreateInput: api.RepoCreateInput{
			Repo: "acme/from-template", Visibility: "private", Template: "acme/template", IncludeAllBranches: true, DisableIssues: true,
		}}
	}
	grant := grantLive(t, mgr, credservice.Identity{}, [2]string{githubpolicy.PermReposCreate, "acme/from-template template=acme/template"})
	// Copying a template copies its content: without reading the template
	// the creation is refused.
	_, err := svc.RepoCreate(context.Background(), in(grant.identity))
	if got := missingTargets(t, err); len(got) != 1 || got[0] != "github:contents:read acme/template" {
		t.Fatalf("template without read: %v", got)
	}
	if got := gh.writes(); len(got) != 0 {
		t.Fatalf("GitHub writes: %q", got)
	}
	grantLive(t, mgr, grant.identity, [2]string{githubpolicy.PermContentsRead, "acme/template"})
	res, err := svc.RepoCreate(context.Background(), in(grant.identity))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		`POST /repositories/4242/generate {"owner":"acme","name":"from-template","include_all_branches":true,"private":true}`,
		`PATCH /repositories/` + strconv.FormatInt(res.ID, 10) + ` {"has_issues":false,"has_wiki":true}`,
	}
	if got := gh.writes(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("GitHub writes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// An approval-free rule is standing access: no grant, nothing to spend,
// and each creation is checked against the rule's name pattern.
func TestRepoCreateStanding(t *testing.T) {
	svc, mgr, gh, logs := newCreationService(t, []string{"github:repos:create acme/{agent}-*"}, true)
	identity := enrollGitHub(t, mgr)
	agent := strings.TrimSuffix(strings.TrimPrefix(identity.BranchPrefix().String(), "agent/"), "/")
	for _, name := range []string{agent + "-one", agent + "-two"} {
		if _, err := svc.RepoCreate(context.Background(), RepoCreateInput{Identity: identity, RepoCreateInput: api.RepoCreateInput{Repo: "acme/" + name, Visibility: "private"}}); err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
	}
	if n := len(gh.writes()); n != 2 {
		t.Fatalf("GitHub writes: %d", n)
	}
	if !strings.Contains(logs.String(), `"approver":"policy:standing"`) {
		t.Fatalf("audit log lacks the standing approver:\n%s", logs.String())
	}
	_, err := svc.RepoCreate(context.Background(), RepoCreateInput{Identity: identity, RepoCreateInput: api.RepoCreateInput{Repo: "acme/other", Visibility: "private"}})
	var missing *credservice.MissingGrantError
	if !errors.As(err, &missing) {
		t.Fatalf("name outside the rule: %v", err)
	}
}

// Through the agent HTTP route, the creation's result is published although
// the creation spent the grant that authorized it; the operation's fence
// only refuses results of grants that something else ended.
func TestRepoCreateHTTPPublishesResultOfSpentGrant(t *testing.T) {
	svc, mgr, gh, _ := newCreationService(t, []string{"github:repos:create acme"}, false)
	peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "creator")
	identity, err := mgr.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	grantLive(t, mgr, identity, [2]string{githubpolicy.PermReposCreate, "acme/over-http"})
	h := mgr.AgentHandler(svc.AgentOperations())
	send := func() *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, enrolled.Origin+api.Prefix+api.RepoCreate,
			strings.NewReader(`{"repo":"acme/over-http","visibility":"private"}`))
		r.TLS = peer.TLS
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := send()
	var res api.RepoCreateResult
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &res) != nil || res.Owner != "Acme" || res.Name != "over-http" {
		t.Fatalf("creation: HTTP %d %s", w.Code, w.Body)
	}
	if w := send(); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"grant_missing"`) {
		t.Fatalf("second creation: HTTP %d %s", w.Code, w.Body)
	}
	if n := len(gh.writes()); n != 1 {
		t.Fatalf("GitHub saw %d writes", n)
	}
}
