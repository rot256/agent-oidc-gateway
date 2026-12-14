//go:build e2e

package e2e_test

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// creationGitHubFake answers repository creation as GitHub does: Acme is
// an organization, GW-Bot the credential's user; names match
// case-insensitively and answers carry GitHub's spelling; a taken name
// answers 422 and a created repository exists afterwards.
type creationGitHubFake struct {
	t     *testing.T
	mu    sync.Mutex
	repos map[string]string // lowercase owner/name -> canonical owner/name
	posts []string
}

func (gh *creationGitHubFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	gh.mu.Lock()
	defer gh.mu.Unlock()
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	if r.Header.Get("Authorization") != "Bearer "+githubToken {
		reply(http.StatusUnauthorized, map[string]any{"message": "Bad credentials"})
		return
	}
	body, _ := io.ReadAll(r.Body)
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/users/acme":
		reply(http.StatusOK, map[string]any{"login": "Acme", "type": "Organization"})
	case r.Method == http.MethodGet && len(parts) == 3 && parts[0] == "repos":
		full, ok := gh.repos[strings.ToLower(parts[1]+"/"+parts[2])]
		if !ok {
			reply(http.StatusNotFound, map[string]any{"message": "Not Found"})
			return
		}
		reply(http.StatusOK, map[string]any{"id": 700, "full_name": full})
	case r.Method == http.MethodPost && r.URL.Path == "/orgs/acme/repos":
		gh.posts = append(gh.posts, string(body))
		var in struct {
			Name       string `json:"name"`
			Visibility string `json:"visibility"`
		}
		_ = json.Unmarshal(body, &in)
		key := strings.ToLower("acme/" + in.Name)
		if _, taken := gh.repos[key]; taken {
			reply(http.StatusUnprocessableEntity, map[string]any{"message": "Repository creation failed.",
				"errors": []any{map[string]any{"resource": "Repository", "code": "custom", "field": "name", "message": "name already exists on this account"}}})
			return
		}
		gh.repos[key] = "Acme/" + in.Name
		id := 800 + len(gh.repos)
		reply(http.StatusCreated, map[string]any{"id": id, "name": in.Name, "full_name": "Acme/" + in.Name, "owner": map[string]any{"login": "Acme"},
			"private": in.Visibility != "public", "visibility": in.Visibility, "html_url": "https://github.com/Acme/" + in.Name})
	default:
		gh.t.Errorf("unexpected GitHub request %s %s", r.Method, r.URL.Path)
		reply(http.StatusNotFound, map[string]any{"message": "Not Found"})
	}
}

func (gh *creationGitHubFake) writes() []string {
	gh.mu.Lock()
	defer gh.mu.Unlock()
	return slices.Clone(gh.posts)
}

// TestIntegrationGWGHRepoCreate drives the real gw binary against the real
// gateway process: gw gh repo create is refused with the gw add command to
// run, creates the repository once the grant is approved, prints what gh
// prints, spends the grant, reports a taken name as repo_exists, never runs
// native gh, and the gateway logs the creation with its approver and
// without the caller's description.
func TestIntegrationGWGHRepoCreate(t *testing.T) {
	root := t.TempDir()
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	gwBin := buildRunGW(t, root)
	gatewayBin := buildGatewayBinary(t)

	gh := &creationGitHubFake{t: t, repos: map[string]string{"acme/existing": "Acme/Existing"}}
	srv := httptest.NewUnstartedServer(gh)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pki.leafCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	const acl = "idp:ops"
	plain := f.yaml(issuer, "gateway-enrollment", "groups", acl, "", enrolled.Namespace(t, time.Now()), enrolled.Token, "")
	plain = strings.Replace(plain, "  token: ghp_enrollment_fixture\n  ssh_key: enrollment-fixture", fmt.Sprintf("  token: %q\n  api_base_url: %q\n  ssh_key: enrollment-fixture", githubToken, srv.URL), 1)
	plain = strings.Replace(plain, "credential_groups:\n", "credential_groups:\n  creators: [\"github:repos:create acme\"]\n", 1)
	plain = strings.Replace(plain, "access:\n", "access:\n  creators: [\""+acl+"\"]\n", 1)
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()
	cfgPath := filepath.Join(root, "gateway.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	gateway := startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	login := loadForm(t, ui, f.uiOrigin+"/", "/login")
	submitForm(t, ui, f.uiOrigin, login, http.StatusOK)

	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	stubDir := filepath.Join(root, "native-stub")
	writeNativeGHStub(t, stubDir)
	env := runTestEnv(root, f)
	for i, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			env[i] = "PATH=" + stubDir + string(os.PathListSeparator) + strings.TrimPrefix(kv, "PATH=")
		}
	}
	gw := func(extra []string, args ...string) commandResult {
		t.Helper()
		res := runCommand(t, work, append(slices.Clone(env), extra...), gwBin, args...)
		if res.code == nativeGHStubExit {
			t.Fatalf("gw %v ran native gh\nstderr:\n%s", args, res.err)
		}
		return res
	}
	if got := gw([]string{"GW_CLIENT_TOKEN=" + enrolled.Token}, "init", "--name", "workspace"); got.code != 0 {
		t.Fatalf("gw init: %+v", got)
	}

	create := []string{"gh", "repo", "create", "acme/tool", "--private", "--description", "secret plans"}
	refused := func(when string) {
		t.Helper()
		got := gw(nil, create...)
		if got.code != 1 || got.out != "" || !strings.Contains(got.err, "(403 grant_missing)") ||
			!strings.Contains(got.err, "run: gw add 'github:repos:create=acme/tool private'") {
			t.Fatalf("gw gh repo create %s: %+v", when, got)
		}
	}
	refused("without a grant")

	add := gw(nil, "add", "github:repos:create=acme/tool")
	if add.code != 10 {
		t.Fatalf("gw add: %+v", add)
	}
	link := extractCLIField(t, add.out, "approval_url: ")
	id := strings.TrimPrefix(link, f.uiOrigin+"/approve/")
	form := loadForm(t, ui, link, "/approve/"+id+"/continue")
	if body := submitForm(t, ui, f.uiOrigin, form, http.StatusOK); !strings.Contains(body, "Access Approved") {
		t.Fatal("approval page did not confirm approval")
	}
	if got := gw(nil, "wait"); got.code != 0 || !strings.Contains(got.out, "github:repos:create") {
		t.Fatalf("gw wait: %+v", got)
	}

	got := gw(nil, create...)
	if got.code != 0 || got.out != "https://github.com/Acme/tool\n" ||
		got.err != "gw gh repo create: github:repos:create gives no access to Acme/tool; reading and pushing it need grants or standing access as for any repository (see gw caps).\n" {
		t.Fatalf("gw gh repo create: %+v", got)
	}
	if posts := gh.writes(); len(posts) != 1 || strings.TrimSpace(posts[0]) != `{"name":"tool","description":"secret plans","private":true,"visibility":"private","has_issues":true,"has_wiki":true}` {
		t.Fatalf("GitHub writes: %q", posts)
	}

	// The grant created its repository once.
	refused("after the creation")
	if n := len(gh.writes()); n != 1 {
		t.Fatalf("GitHub saw %d creations", n)
	}

	// A taken name: GitHub refuses, nothing changes, the grant stays.
	if add := gw(nil, "add", "github:repos:create=acme/existing"); add.code != 10 {
		t.Fatalf("gw add existing: %+v", add)
	} else {
		link := extractCLIField(t, add.out, "approval_url: ")
		id := strings.TrimPrefix(link, f.uiOrigin+"/approve/")
		submitForm(t, ui, f.uiOrigin, loadForm(t, ui, link, "/approve/"+id+"/continue"), http.StatusOK)
	}
	for range 2 {
		got := gw(nil, "gh", "repo", "create", "acme/existing", "--private")
		if got.code != 1 || got.out != "" || !strings.HasPrefix(got.err, "gw gh: gateway error (409 repo_exists): ") {
			t.Fatalf("gw gh repo create existing: %+v", got)
		}
	}

	// What the gateway cannot serve fails without native gh.
	if got := gw(nil, "gh", "repo", "create", "acme/other", "--private", "--clone"); got.code != 1 || !strings.HasPrefix(got.err, "gw gh repo create: --clone is not supported through the gateway.") {
		t.Fatalf("gw gh repo create --clone: %+v", got)
	}

	var created map[string]any
	for line := range strings.SplitSeq(gateway.logs.String(), "\n") {
		if strings.Contains(line, `"msg":"github_repo_created"`) {
			if created != nil {
				t.Fatalf("more than one creation logged:\n%s", gateway.logs.String())
			}
			if err := json.Unmarshal([]byte(line), &created); err != nil {
				t.Fatal(err)
			}
		}
	}
	if created == nil || created["owner"] != "Acme" || created["repo"] != "tool" || created["visibility"] != "private" || created["approver"] == "" || created["approver"] == nil {
		t.Fatalf("creation log entry: %v\n%s", created, gateway.logs.String())
	}
	if strings.Contains(gateway.logs.String(), "secret plans") {
		t.Fatal("the gateway logged the caller's description")
	}
}
