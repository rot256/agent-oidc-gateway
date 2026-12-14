package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

const (
	testGHTemplateRepo   = "Acme/template"
	testGHTemplateRepoID = int64(4300)
)

// createdRepo is what a creation asked GitHub for, the same whether gh
// asked with GraphQL or REST and gw gh (through the gateway) with REST.
type createdRepo struct {
	Owner, Name, Visibility  string
	Description, Homepage    string
	HasIssues, HasWiki       bool
	Readme                   bool
	License, Gitignore, Hash string
	Template                 string
	IncludeAllBranches       bool
	Team                     int64
}

// ghCreationFixture answers repository creation as GitHub does, over REST
// (POST /user/repos, POST /orgs/{org}/repos, POST .../generate, PATCH) and
// GraphQL (createRepository, cloneTemplateRepository, updateRepository and
// the lookups gh makes before them). Names match case-insensitively and
// answers carry GitHub's canonical spelling; a taken name answers 422
// (REST) or an UNPROCESSABLE error (GraphQL). Acme is an organization with
// team core; GW-Bot is the user both tokens authenticate as.
type ghCreationFixture struct {
	mu      sync.Mutex
	nextID  int64
	repos   map[string]*createdRepo // lowercase owner/name
	ids     map[int64]string        // database ID -> lowercase owner/name
	created []*createdRepo
}

var ghCreationAccounts = map[string]struct{ login, kind, node string }{
	"acme":   {"Acme", "Organization", "O_acme"},
	"gw-bot": {"GW-Bot", "User", "U_gwbot"},
}

func newGHCreationFixture() *ghCreationFixture {
	f := &ghCreationFixture{}
	f.reset()
	return f
}

func (f *ghCreationFixture) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID = 5000
	f.repos = map[string]*createdRepo{
		"acme/existing": {Owner: "Acme", Name: "Existing", Visibility: "private", HasIssues: true, HasWiki: true},
		"acme/template": {Owner: "Acme", Name: "template", Visibility: "private", HasIssues: true, HasWiki: true},
	}
	f.ids = map[int64]string{testGHTemplateRepoID: "acme/template", 4301: "acme/existing"}
	f.created = nil
}

func (f *ghCreationFixture) last() []createdRepo {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]createdRepo, len(f.created))
	for i, c := range f.created {
		out[i] = *c
	}
	return out
}

func ownerByNode(node string) string {
	for _, a := range ghCreationAccounts {
		if a.node == node {
			return a.login
		}
	}
	return ""
}

func (f *ghCreationFixture) create(c *createdRepo) (int64, bool) {
	key := strings.ToLower(c.Owner + "/" + c.Name)
	if _, taken := f.repos[key]; taken {
		return 0, false
	}
	f.nextID++
	f.repos[key] = c
	f.ids[f.nextID] = key
	f.created = append(f.created, c)
	return f.nextID, true
}

func restRepo(id int64, c *createdRepo) map[string]any {
	return map[string]any{
		"id": id, "node_id": "R_" + strconv.FormatInt(id, 10), "name": c.Name, "full_name": c.Owner + "/" + c.Name,
		"owner":   map[string]any{"login": c.Owner},
		"private": c.Visibility != "public", "visibility": c.Visibility,
		"html_url": "https://github.com/" + c.Owner + "/" + c.Name,
	}
}

func writeGHJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// serve answers the requests the fixture owns and reports whether it did.
func (f *ghCreationFixture) serve(w http.ResponseWriter, r *http.Request) bool {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	f.mu.Lock()
	defer f.mu.Unlock()
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	taken := func() {
		writeGHJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"message":           "Repository creation failed.",
			"errors":            []any{map[string]any{"resource": "Repository", "code": "custom", "field": "name", "message": "name already exists on this account"}},
			"documentation_url": "https://docs.github.com/rest/repos/repos#create-a-repository-for-the-authenticated-user", "status": "422",
		})
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/user":
		writeGHJSON(w, http.StatusOK, map[string]any{"login": "GW-Bot", "type": "User", "node_id": "U_gwbot"})
	case r.Method == http.MethodGet && len(parts) == 2 && parts[0] == "users":
		a, ok := ghCreationAccounts[strings.ToLower(parts[1])]
		if !ok {
			return false
		}
		writeGHJSON(w, http.StatusOK, map[string]any{"login": a.login, "type": a.kind, "node_id": a.node})
	case r.Method == http.MethodGet && len(parts) == 4 && parts[0] == "orgs" && parts[2] == "teams":
		if !strings.EqualFold(parts[1], "acme") || parts[3] != "core" {
			writeGHJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
			return true
		}
		writeGHJSON(w, http.StatusOK, map[string]any{"id": 77, "node_id": "T_core", "organization": map[string]any{"node_id": "O_acme"}})
	case r.Method == http.MethodGet && len(parts) == 3 && parts[0] == "repos":
		key := strings.ToLower(parts[1] + "/" + parts[2])
		c, ok := f.repos[key]
		if !ok {
			return false
		}
		var id int64
		for i, k := range f.ids {
			if k == key {
				id = i
			}
		}
		writeGHJSON(w, http.StatusOK, restRepo(id, c))
	case r.Method == http.MethodPost && (r.URL.Path == "/user/repos" || len(parts) == 3 && parts[0] == "orgs" && parts[2] == "repos"):
		var in struct {
			Name, Homepage, Description, Visibility string
			HashAlgorithm                           string `json:"hash_algorithm"`
			Private                                 bool
			TeamID                                  int64  `json:"team_id"`
			HasIssues                               bool   `json:"has_issues"`
			HasWiki                                 bool   `json:"has_wiki"`
			Gitignore                               string `json:"gitignore_template"`
			License                                 string `json:"license_template"`
			AutoInit                                bool   `json:"auto_init"`
		}
		_ = json.Unmarshal(body, &in)
		owner := "GW-Bot"
		vis := "public"
		if in.Private {
			vis = "private"
		}
		if r.URL.Path != "/user/repos" {
			a, ok := ghCreationAccounts[strings.ToLower(parts[1])]
			if !ok || a.kind != "Organization" {
				writeGHJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
				return true
			}
			owner = a.login
			if in.Visibility != "" {
				vis = in.Visibility
			}
		}
		c := &createdRepo{Owner: owner, Name: in.Name, Visibility: vis, Description: in.Description, Homepage: in.Homepage,
			HasIssues: in.HasIssues, HasWiki: in.HasWiki, Readme: in.AutoInit, License: in.License, Gitignore: in.Gitignore,
			Hash: in.HashAlgorithm, Team: in.TeamID}
		id, ok := f.create(c)
		if !ok {
			taken()
			return true
		}
		writeGHJSON(w, http.StatusCreated, restRepo(id, c))
	case r.Method == http.MethodPost && r.URL.Path == "/repositories/"+strconv.FormatInt(testGHTemplateRepoID, 10)+"/generate":
		var in struct {
			Owner, Name, Description string
			IncludeAllBranches       bool `json:"include_all_branches"`
			Private                  bool
		}
		_ = json.Unmarshal(body, &in)
		a := ghCreationAccounts[strings.ToLower(in.Owner)]
		vis := "public"
		if in.Private {
			vis = "private"
		}
		c := &createdRepo{Owner: a.login, Name: in.Name, Visibility: vis, Description: in.Description, HasIssues: true, HasWiki: true,
			Template: "Acme/template", IncludeAllBranches: in.IncludeAllBranches}
		id, ok := f.create(c)
		if !ok {
			taken()
			return true
		}
		writeGHJSON(w, http.StatusCreated, restRepo(id, c))
	case r.Method == http.MethodPatch && len(parts) == 2 && parts[0] == "repositories":
		id, _ := strconv.ParseInt(parts[1], 10, 64)
		c, ok := f.repos[f.ids[id]]
		if !ok {
			writeGHJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
			return true
		}
		var in struct {
			HasIssues *bool `json:"has_issues"`
			HasWiki   *bool `json:"has_wiki"`
			Homepage  string
		}
		_ = json.Unmarshal(body, &in)
		if in.HasIssues != nil {
			c.HasIssues = *in.HasIssues
		}
		if in.HasWiki != nil {
			c.HasWiki = *in.HasWiki
		}
		if in.Homepage != "" {
			c.Homepage = in.Homepage
		}
		writeGHJSON(w, http.StatusOK, restRepo(id, c))
	case r.Method == http.MethodPost && r.URL.Path == "/graphql":
		return f.serveGraphQL(w, body)
	default:
		return false
	}
	return true
}

func (f *ghCreationFixture) serveGraphQL(w http.ResponseWriter, body []byte) bool {
	var req struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}
	if json.Unmarshal(body, &req) != nil {
		return false
	}
	input, _ := req.Variables["input"].(map[string]any)
	str := func(k string) string { s, _ := input[k].(string); return s }
	boolean := func(k string) bool { b, _ := input[k].(bool); return b }
	node := func(id int64, c *createdRepo) map[string]any {
		return map[string]any{"id": "R_" + strconv.FormatInt(id, 10), "name": c.Name, "owner": map[string]any{"login": c.Owner},
			"url": "https://github.com/" + c.Owner + "/" + c.Name}
	}
	unprocessable := func(field string) {
		writeGHJSON(w, http.StatusOK, map[string]any{"data": map[string]any{field: nil}, "errors": []any{map[string]any{
			"type": "UNPROCESSABLE", "path": []any{field}, "message": "Name already exists on this account",
		}}})
	}
	var data map[string]any
	switch {
	case strings.Contains(req.Query, "createRepository("):
		team := int64(0)
		if str("teamId") == "T_core" {
			team = 77
		}
		c := &createdRepo{Owner: ownerByNode(str("ownerId")), Name: str("name"), Visibility: strings.ToLower(str("visibility")),
			Description: str("description"), Homepage: str("homepageUrl"), HasIssues: boolean("hasIssuesEnabled"), HasWiki: boolean("hasWikiEnabled"), Team: team}
		id, ok := f.create(c)
		if !ok {
			unprocessable("createRepository")
			return true
		}
		data = map[string]any{"createRepository": map[string]any{"repository": node(id, c)}}
	case strings.Contains(req.Query, "cloneTemplateRepository("):
		if str("repositoryId") != "R_template" {
			return false
		}
		c := &createdRepo{Owner: ownerByNode(str("ownerId")), Name: str("name"), Visibility: strings.ToLower(str("visibility")),
			Description: str("description"), HasIssues: true, HasWiki: true, Template: "Acme/template", IncludeAllBranches: boolean("includeAllBranches")}
		id, ok := f.create(c)
		if !ok {
			unprocessable("cloneTemplateRepository")
			return true
		}
		data = map[string]any{"cloneTemplateRepository": map[string]any{"repository": node(id, c)}}
	case strings.Contains(req.Query, "updateRepository("):
		id, _ := strconv.ParseInt(strings.TrimPrefix(str("repositoryId"), "R_"), 10, 64)
		c, ok := f.repos[f.ids[id]]
		if !ok {
			return false
		}
		c.HasIssues, c.HasWiki = boolean("hasIssuesEnabled"), boolean("hasWikiEnabled")
		if h := str("homepageUrl"); h != "" {
			c.Homepage = h
		}
		data = map[string]any{"updateRepository": map[string]any{"repository": map[string]any{"id": str("repositoryId")}}}
	case strings.Contains(req.Query, "query RepositoryInfo"):
		owner, _ := req.Variables["owner"].(string)
		name, _ := req.Variables["name"].(string)
		if !strings.EqualFold(owner+"/"+name, testGHTemplateRepo) {
			return false
		}
		data = map[string]any{"repository": map[string]any{
			"id": "R_template", "databaseId": testGHTemplateRepoID, "name": "template", "owner": map[string]any{"login": "Acme"},
			"sshUrl": "git@github.com:Acme/template.git", "hasIssuesEnabled": true, "description": "", "hasWikiEnabled": true,
			"viewerPermission": "ADMIN", "defaultBranchRef": map[string]any{"name": "main"}, "parent": nil,
			"mergeCommitAllowed": true, "rebaseMergeAllowed": true, "squashMergeAllowed": true,
		}}
	case strings.Contains(req.Query, "UserCurrent"):
		data = map[string]any{"viewer": map[string]any{"login": "GW-Bot", "id": "U_gwbot"}}
	default:
		return false
	}
	frags, sel := parseTestGQLSelection(req.Query)
	writeGHJSON(w, http.StatusOK, map[string]any{"data": projectTestGQL(data, sel, frags)})
	return true
}

// gwRepoCreateNote is what gw gh prints on stderr after a creation.
func gwRepoCreateNote(full string) string {
	return "gw gh repo create: github:repos:create gives no access to " + full +
		"; reading and pushing it need grants or standing access as for any repository (see gw caps).\n"
}

// TestGHRepoCreateMatchesOracle runs every non-interactive form of gh
// 2.107.0's repo create that gw gh serves, with the oracle against GitHub
// directly and with gw gh through the gateway, against the same GitHub
// fixture: the same repository is created, stdout is byte for byte the
// same, and gw gh's stderr is gh's plus its access note. gh's own usage
// errors are gh's messages without contacting the gateway, and what the
// gateway cannot serve fails with one gw gh error, never native gh.
func TestGHRepoCreateMatchesOracle(t *testing.T) {
	ghOracle := requireGHOracle(t)
	now := time.Now().UTC().Truncate(time.Second)
	h := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)
	fixture := newGHCreationFixture()
	serve := fixture.serve
	h.upstream.state.extra.Store(&serve)

	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	gwStateDir := filepath.Join(root, "gw-state")
	work := filepath.Join(root, "work")
	homeOracle := filepath.Join(root, "home-oracle")
	poisonDir := filepath.Join(root, "poison")
	for _, d := range []string{gwStateDir, work, homeOracle, poisonDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	requireNoGHTelemetry(t, homeOracle)
	poisonMarker := installPoisonGH(t, poisonDir)
	if _, err := gwclient.Init(t.Context(), gwclient.InitOptions{Cwd: root, Slug: "agent", Now: h.Now, Getenv: func(k string) string {
		return map[string]string{gwclient.EnvDir: gwStateDir, gwclient.EnvOrigin: h.origin, gwclient.EnvServerCert: h.pinFile, gwclient.EnvClientToken: h.token}[k]
	}}); err != nil {
		t.Fatal(err)
	}
	oracleEnv := func(extra []string) []string {
		return slices.Concat([]string{
			"PATH=/usr/bin:/bin", "HOME=" + homeOracle, "GH_CONFIG_DIR=" + filepath.Join(homeOracle, "ghcfg"),
			"GH_TOKEN=" + testGHOracleToken, ghTelemetryOff,
			"HTTPS_PROXY=" + h.upstream.proxyURL, "HTTP_PROXY=" + h.upstream.proxyURL, "SSL_CERT_FILE=" + h.upstream.caFile,
			"LC_ALL=C", "TZ=UTC",
		}, extra)
	}
	gwEnv := func(extra []string) []string {
		return slices.Concat([]string{
			"PATH=" + poisonDir + ":/usr/bin:/bin", "HOME=" + root,
			gwclient.EnvDir + "=" + gwStateDir, gwclient.EnvOrigin + "=" + h.origin, gwclient.EnvServerCert + "=" + h.pinFile,
			"LC_ALL=C", "TZ=UTC",
		}, extra)
	}
	checkNoNative := func(t *testing.T) {
		t.Helper()
		if _, err := os.Stat(poisonMarker); err == nil {
			t.Fatal("gw gh ran native gh")
		}
	}

	type createCase struct {
		name   string
		args   []string
		env    []string
		stdout string // the stdout both print
	}
	url := func(full string) string { return "https://github.com/" + full + "\n" }
	creations := []createCase{
		{name: "org_private", args: []string{"repo", "create", "acme/new-a", "--private"}, stdout: url("Acme/new-a")},
		{name: "org_public_details", args: []string{"repo", "create", "Acme/New-B", "--public", "-d", "A description", "-h", "https://example.com", "--disable-issues", "--disable-wiki"}, stdout: url("Acme/New-B")},
		{name: "org_internal_team", args: []string{"repo", "create", "acme/new-c", "--internal", "--team", "core"}, stdout: url("Acme/new-c")},
		{name: "user_init_files", args: []string{"repo", "create", "gw-bot/new-d", "--private", "--add-readme", "--license", "mit", "--gitignore", "Go"}, stdout: url("GW-Bot/new-d")},
		{name: "template", args: []string{"repo", "create", "acme/new-e", "--public", "--template", "acme/template", "--include-all-branches", "--disable-wiki", "--homepage", "https://example.org"}, stdout: url("Acme/new-e")},
		{name: "host_prefix_hash", args: []string{"repo", "create", "github.com/acme/new-f", "--private", "--hash-algorithm", "SHA256"}, stdout: url("Acme/new-f")},
		{name: "alias_deprecated_flags", args: []string{"repo", "new", "acme/new-g", "--private", "-y", "--enable-issues=false"}, stdout: url("Acme/new-g")},
		{name: "force_tty_color", env: []string{"GH_FORCE_TTY=1"}, args: []string{"repo", "create", "acme/new-h", "--private"},
			stdout: "\x1b[0;32m✓\x1b[0m Created repository Acme/new-h on github.com\n  https://github.com/Acme/new-h\n"},
		{name: "force_tty_no_color", env: []string{"GH_FORCE_TTY=1", "NO_COLOR=1"}, args: []string{"repo", "create", "acme/new-i", "--private"},
			stdout: "✓ Created repository Acme/new-i on github.com\n  https://github.com/Acme/new-i\n"},
		{name: "color_forced_pipe", env: []string{"CLICOLOR_FORCE=1"}, args: []string{"repo", "create", "acme/new-j", "--private"}, stdout: url("Acme/new-j")},
	}
	for _, tc := range creations {
		t.Run(tc.name, func(t *testing.T) {
			fixture.reset()
			oCode, oOut, oErr := runSubprocess(t, work, oracleEnv(tc.env), nil, ghOracle, tc.args...)
			oracleMade := fixture.last()
			if oCode != 0 || string(oOut) != tc.stdout || len(oracleMade) != 1 {
				t.Fatalf("oracle gh: code=%d stdout=%q stderr=%q created=%+v", oCode, oOut, oErr, oracleMade)
			}
			fixture.reset()
			code, out, errOut := runSubprocess(t, work, gwEnv(tc.env), nil, gwBin, append([]string{"gh"}, tc.args...)...)
			checkNoNative(t)
			gwMade := fixture.last()
			full := oracleMade[0].Owner + "/" + oracleMade[0].Name
			if code != 0 || string(out) != string(oOut) || string(errOut) != string(oErr)+gwRepoCreateNote(full) {
				t.Fatalf("gw gh: code=%d\nstdout=%q (gh %q)\nstderr=%q (gh %q)", code, out, oOut, errOut, oErr)
			}
			if len(gwMade) != 1 || gwMade[0] != oracleMade[0] {
				t.Fatalf("created repositories differ:\n  gw gh: %+v\n  gh:    %+v", gwMade, oracleMade)
			}
		})
	}

	t.Run("existing_name", func(t *testing.T) {
		fixture.reset()
		args := []string{"repo", "create", "acme/existing", "--private"}
		oCode, _, oErr := runSubprocess(t, work, oracleEnv(nil), nil, ghOracle, args...)
		if oCode != 1 || !strings.Contains(string(oErr), "Name already exists on this account") {
			t.Fatalf("oracle gh: code=%d stderr=%q", oCode, oErr)
		}
		code, out, errOut := runSubprocess(t, work, gwEnv(nil), nil, gwBin, append([]string{"gh"}, args...)...)
		checkNoNative(t)
		if code != 1 || len(out) != 0 || !strings.HasPrefix(string(errOut), "gw gh: gateway error (409 repo_exists): ") {
			t.Fatalf("gw gh: code=%d stdout=%q stderr=%q", code, out, errOut)
		}
		if made := fixture.last(); len(made) != 0 {
			t.Fatalf("created %+v", made)
		}
	})

	// gh's own usage errors: gh's message (gh follows a flag error with a
	// blank line and usage), exit 1, nothing sent to the gateway.
	usage := []struct {
		name string
		args []string
		want string
		// plain: gh prints only the message.
		plain bool
	}{
		{"two_names", []string{"a/b", "a/c", "--public"}, "accepts at most 1 arg(s), received 2", true},
		{"no_args_not_tty", nil, "at least one argument required in non-interactive mode", false},
		{"no_visibility", []string{"acme/x"}, "`--public`, `--private`, or `--internal` required when not running interactively", false},
		{"unknown_flag", []string{"--foo", "acme/x"}, "unknown flag: --foo", false},
		{"missing_value", []string{"acme/x", "-d"}, "flag needs an argument: 'd' in -d", false},
		{"bad_hash", []string{"acme/x", "--public", "--hash-algorithm", "md5"}, `invalid argument "md5" for "--hash-algorithm" flag: valid values are {sha1|sha256}`, false},
		{"two_visibilities", []string{"acme/x", "--public", "--private"}, "expected exactly one of `--public`, `--private`, or `--internal`", false},
		{"remote_without_source", []string{"acme/x", "--public", "--remote", "r"}, "the `--remote` option can only be used with `--source`", false},
		{"push_without_source", []string{"acme/x", "--public", "--push"}, "the `--push` option can only be used with `--source`", false},
		{"source_and_clone", []string{"acme/x", "--public", "--source", ".", "--clone"}, "the `--source` option is not supported with `--clone`, `--template`, `--license`, or `--gitignore`", false},
		{"template_and_license", []string{"acme/x", "--public", "--template", "acme/t", "--license", "mit"}, ".gitignore and license templates are not added when template is provided", false},
		{"template_and_readme", []string{"acme/x", "--public", "--template", "acme/t", "--add-readme"}, "the `--add-readme` option is not supported with `--template`", false},
		{"template_and_hash", []string{"acme/x", "--public", "--template", "acme/t", "--hash-algorithm", "sha1"}, "the `--hash-algorithm` option is not supported with `--template`", false},
		{"template_and_team", []string{"acme/x", "--public", "--template", "acme/t", "--team", "core"}, "the `--template` option is not supported with `--team`", false},
		{"all_branches_without_template", []string{"acme/x", "--public", "--include-all-branches"}, "the `--include-all-branches` option is only supported when using `--template`", false},
		{"no_name", []string{"--public"}, "name argument required to create new remote repository", false},
		{"bad_name_format", []string{"a/b/c/d", "--public"}, `argument error: expected the "[HOST/]OWNER/REPO" format, got "a/b/c/d"`, true},
	}
	for _, tc := range usage {
		t.Run("usage_"+tc.name, func(t *testing.T) {
			args := append([]string{"repo", "create"}, tc.args...)
			oCode, oOut, oErr := runSubprocess(t, work, oracleEnv(nil), nil, ghOracle, args...)
			want := tc.want + "\n"
			if oCode != 1 || len(oOut) != 0 || tc.plain && string(oErr) != want || !tc.plain && !bytes.HasPrefix(oErr, []byte(want+"\n")) {
				t.Fatalf("oracle gh: code=%d stdout=%q stderr=%q, want %q", oCode, oOut, oErr, want)
			}
			hits := h.gatewayHits.Load()
			code, out, errOut := runSubprocess(t, work, gwEnv(nil), nil, gwBin, append([]string{"gh"}, args...)...)
			checkNoNative(t)
			if code != 1 || len(out) != 0 || string(errOut) != want {
				t.Fatalf("gw gh: code=%d stdout=%q stderr=%q, want %q", code, out, errOut, want)
			}
			if n := h.gatewayHits.Load() - hits; n != 0 {
				t.Fatalf("gw gh contacted the gateway %d times", n)
			}
		})
	}

	// What the gateway cannot serve: one gw gh error, never native gh,
	// nothing sent to the gateway.
	unsupported := []struct {
		name string
		args []string
		want string
	}{
		{"clone", []string{"acme/x", "--private", "--clone"}, "gw gh repo create: --clone is not supported through the gateway. Create the repository without --clone, then clone it with gw git clone https://github.com/OWNER/NAME.git (cloning needs github:contents:read on it)\n"},
		{"source", []string{"--private", "--source", "."}, "gw gh repo create: --source is not supported through the gateway. Create the repository without --source, then add it as a remote and push with gw git (pushing needs github:contents:write on it)\n"},
		{"source_push", []string{"acme/x", "--private", "--source", ".", "--push", "--remote", "up"}, "gw gh repo create: --source is not supported through the gateway. Create the repository without --source, then add it as a remote and push with gw git (pushing needs github:contents:write on it)\n"},
		{"bare_name", []string{"tool", "--private"}, "gw gh repo create: A repository name without OWNER/ is not supported through the gateway. Name the owner: gw gh repo create OWNER/tool\n"},
		{"bare_template", []string{"acme/x", "--private", "--template", "base"}, "gw gh repo create: A template without OWNER/ is not supported through the gateway. Name the template's owner: --template OWNER/base\n"},
		{"internal_template", []string{"acme/x", "--internal", "--template", "acme/template"}, "gw gh repo create: --internal with --template is not supported through the gateway. Use --private or --public with --template\n"},
		{"renamed_name", []string{"acme/my repo", "--private"}, "gw gh repo create: The repository name \"my repo\" is not supported through the gateway. GitHub would rename it; use only letters, digits, '.', '-' and '_'\n"},
	}
	for _, tc := range unsupported {
		t.Run("unsupported_"+tc.name, func(t *testing.T) {
			hits := h.gatewayHits.Load()
			code, out, errOut := runSubprocess(t, work, gwEnv(nil), nil, gwBin, append([]string{"gh", "repo", "create"}, tc.args...)...)
			checkNoNative(t)
			if code != exitGHUnsupported || len(out) != 0 || string(errOut) != tc.want {
				t.Fatalf("gw gh: code=%d stdout=%q stderr=%q\nwant %q", code, out, errOut, tc.want)
			}
			if n := h.gatewayHits.Load() - hits; n != 0 {
				t.Fatalf("gw gh contacted the gateway %d times", n)
			}
		})
	}
}

// Interactive mode needs a terminal, so it is tested in process: gw gh
// refuses it instead of prompting or running native gh, and so does
// --help without an argument never reach native gh.
func TestGHRepoCreateInteractiveAndHelp(t *testing.T) {
	master, slave, err := openTestPTY()
	if err != nil {
		t.Skipf("no pty: %v", err)
	}
	defer master.Close()
	defer slave.Close()
	var stderr bytes.Buffer
	opts := cliOptions{stdin: slave, stdout: slave, stderr: &stderr, getenv: func(string) string { return "" }, invokedAs: "gh"}
	if code := runGH(context.Background(), []string{"repo", "create"}, opts); code != exitGHUnsupported {
		t.Fatalf("interactive repo create: exit %d, stderr %q", code, stderr.String())
	}
	want := "gw gh repo create: Interactive mode is not supported through the gateway. Name the repository and its visibility, for example: gw gh repo create OWNER/NAME --private\n"
	if stderr.String() != want {
		t.Fatalf("stderr %q, want %q", stderr.String(), want)
	}

	for _, args := range [][]string{{"repo", "create", "--help"}, {"repo", "new", "--help"}, {"help", "repo", "create"}} {
		var out, errOut bytes.Buffer
		opts := cliOptions{stdout: &out, stderr: &errOut, getenv: func(string) string { return "" }}
		if code := runGH(context.Background(), args, opts); code != exitOK || !strings.Contains(out.String(), "gw gh repo create <owner/name>") {
			t.Fatalf("gw gh %v: exit %d stdout %q stderr %q", args, code, out.String(), errOut.String())
		}
	}
	var out bytes.Buffer
	if code := runGH(context.Background(), []string{"repo", "--help"}, cliOptions{stdout: &out, stderr: io.Discard, getenv: func(string) string { return "" }}); code != exitOK ||
		!strings.Contains(out.String(), "create (new):  Create a new repository") {
		t.Fatalf("gw gh repo --help: %d %q", code, out.String())
	}
}
