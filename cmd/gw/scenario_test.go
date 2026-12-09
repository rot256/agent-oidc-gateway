package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/gitgw"
	"github.com/rot256/agent-oidc-gateway/internal/github"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	scenarioRepoSlug = "octo/widgets"
	scenarioRepoID   = int64(123)
	scenarioGHToken  = "ghp_scenario_fixture_token_0123456789"
	scenarioDate     = "2026-12-07T00:00:00Z"
)

type scenarioPR struct {
	Number  int
	Title   string
	Body    string
	HeadRef string
	HeadSHA string
	BaseRef string
	State   string
	Merged  bool
}

type scenarioFakeGitHubAPI struct {
	t      *testing.T
	gitBin string
	upBare string

	mu  sync.Mutex
	prs map[int]*scenarioPR
}

func startScenarioFakeGitHubAPI(t *testing.T, gitBin, upBare string) (*scenarioFakeGitHubAPI, *httptest.Server) {
	t.Helper()
	api := &scenarioFakeGitHubAPI{
		t:      t,
		gitBin: gitBin,
		upBare: upBare,
		prs:    make(map[int]*scenarioPR),
	}
	srv := httptest.NewTLSServer(api)
	t.Cleanup(srv.Close)
	return api, srv
}

func (f *scenarioFakeGitHubAPI) refSHA(ref string) string {
	env := []string{"PATH=" + filepath.Dir(f.gitBin) + ":/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "LC_ALL=C"}
	code, out, _ := runSubprocess(f.t, f.upBare, env, nil, f.gitBin, "rev-parse", "refs/heads/"+ref)
	if code != 0 {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (f *scenarioFakeGitHubAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+scenarioGHToken {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	writeJSON := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	repoObj := map[string]any{
		"id":             scenarioRepoID,
		"full_name":      scenarioRepoSlug,
		"default_branch": "main",
	}
	idPrefix := fmt.Sprintf("/repositories/%d", scenarioRepoID)

	switch {
	case r.Method == http.MethodGet && (r.URL.Path == "/repos/"+scenarioRepoSlug || r.URL.Path == idPrefix):
		writeJSON(http.StatusOK, repoObj)

	case r.Method == http.MethodPost && r.URL.Path == idPrefix+"/pulls":
		var in struct {
			Title string `json:"title"`
			Body  string `json:"body"`
			Head  string `json:"head"`
			Base  string `json:"base"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		headSHA := f.refSHA(in.Head)
		if headSHA == "" {
			http.Error(w, "head branch not found", http.StatusUnprocessableEntity)
			return
		}
		f.mu.Lock()
		num := len(f.prs) + 1
		pr := &scenarioPR{
			Number:  num,
			Title:   in.Title,
			Body:    in.Body,
			HeadRef: in.Head,
			HeadSHA: headSHA,
			BaseRef: in.Base,
			State:   "open",
		}
		f.prs[num] = pr
		f.mu.Unlock()
		writeJSON(http.StatusCreated, f.restPR(pr, repoObj))

	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, idPrefix+"/pulls/"):
		rest := strings.TrimPrefix(r.URL.Path, idPrefix+"/pulls/")
		if strings.HasSuffix(rest, "/comments") {
			writeJSON(http.StatusOK, []any{})
			return
		}
		num, err := strconv.Atoi(rest)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		f.mu.Lock()
		pr := f.prs[num]
		f.mu.Unlock()
		if pr == nil {
			http.NotFound(w, r)
			return
		}
		writeJSON(http.StatusOK, f.restPR(pr, repoObj))

	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, idPrefix+"/pulls/") && strings.HasSuffix(r.URL.Path, "/merge"):
		numStr := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, idPrefix+"/pulls/"), "/merge")
		num, err := strconv.Atoi(numStr)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		var in struct {
			SHA    string `json:"sha"`
			Method string `json:"merge_method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		pr := f.prs[num]
		if pr == nil {
			http.NotFound(w, r)
			return
		}
		if in.SHA != pr.HeadSHA {
			writeJSON(http.StatusConflict, map[string]any{"message": "Head branch was modified"})
			return
		}
		pr.Merged = true
		pr.State = "closed"
		writeJSON(http.StatusOK, map[string]any{"merged": true, "sha": pr.HeadSHA})

	case r.Method == http.MethodPost && r.URL.Path == "/graphql":
		writeJSON(http.StatusOK, f.handleGraphQL(r))

	default:
		f.t.Errorf("unexpected fake GitHub API call: %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

func (f *scenarioFakeGitHubAPI) restPR(pr *scenarioPR, repoObj map[string]any) map[string]any {
	baseSHA := f.refSHA(pr.BaseRef)
	return map[string]any{
		"number":   pr.Number,
		"node_id":  fmt.Sprintf("PR%d", pr.Number),
		"title":    pr.Title,
		"body":     pr.Body,
		"state":    pr.State,
		"draft":    false,
		"html_url": fmt.Sprintf("https://github.com/%s/pull/%d", scenarioRepoSlug, pr.Number),
		"head":     map[string]any{"ref": pr.HeadRef, "sha": pr.HeadSHA, "repo": repoObj},
		"base":     map[string]any{"ref": pr.BaseRef, "sha": baseSHA, "repo": repoObj},
	}
}

func (f *scenarioFakeGitHubAPI) handleGraphQL(r *http.Request) map[string]any {
	var in struct {
		Query     string `json:"query"`
		Variables struct {
			Number int `json:"number"`
		} `json:"variables"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		f.t.Errorf("decode graphql: %v", err)
		return nil
	}
	f.mu.Lock()
	pr := f.prs[in.Variables.Number]
	var prCopy scenarioPR
	if pr != nil {
		prCopy = *pr
	}
	f.mu.Unlock()
	if pr == nil {
		return map[string]any{"data": map[string]any{"repository": map[string]any{
			"databaseId": strconv.FormatInt(scenarioRepoID, 10), "nameWithOwner": scenarioRepoSlug, "item": nil,
		}}}
	}

	emptyPage := map[string]any{
		"nodes":      []any{},
		"totalCount": 0,
		"pageInfo":   map[string]any{"hasNextPage": false, "endCursor": ""},
	}
	state := "OPEN"
	if prCopy.Merged {
		state = "MERGED"
	} else if prCopy.State == "closed" {
		state = "CLOSED"
	}
	repoIDStr := strconv.FormatInt(scenarioRepoID, 10)
	repoRef := map[string]any{"databaseId": repoIDStr}

	if strings.Contains(in.Query, "GatewayMergeGuard") {
		return map[string]any{"data": map[string]any{"repository": map[string]any{
			"databaseId":    repoIDStr,
			"nameWithOwner": scenarioRepoSlug,
			"item": map[string]any{
				"number":              prCopy.Number,
				"baseRefName":         prCopy.BaseRef,
				"headRefName":         prCopy.HeadRef,
				"headRefOid":          prCopy.HeadSHA,
				"isInMergeQueue":      false,
				"isMergeQueueEnabled": false,
				"baseRepository":      repoRef,
				"headRepository":      repoRef,
			},
		}}}
	}

	baseSHA := f.refSHA(prCopy.BaseRef)
	item := map[string]any{
		"id":                  fmt.Sprintf("PR%d", prCopy.Number),
		"number":              prCopy.Number,
		"title":               prCopy.Title,
		"body":                prCopy.Body,
		"state":               state,
		"url":                 fmt.Sprintf("https://github.com/%s/pull/%d", scenarioRepoSlug, prCopy.Number),
		"closed":              prCopy.State == "closed",
		"authorAssociation":   "OWNER",
		"createdAt":           scenarioDate,
		"updatedAt":           scenarioDate,
		"reactionGroups":      []any{},
		"changedFiles":        1,
		"isDraft":             false,
		"merged":              prCopy.Merged,
		"isCrossRepository":   false,
		"maintainerCanModify": false,
		"baseRefName":         prCopy.BaseRef,
		"baseRefOid":          baseSHA,
		"headRefName":         prCopy.HeadRef,
		"headRefOid":          prCopy.HeadSHA,
		"mergeable":           "MERGEABLE",
		"mergeStateStatus":    "CLEAN",
		"checks":              map[string]any{"nodes": []any{}},
		"assigneePage":        emptyPage,
		"labelPage":           emptyPage,
		"projectPage":         emptyPage,
		"milestone":           nil,
		"commentPage":         emptyPage,
		"additions":           1,
		"deletions":           0,
		"reviewDecision":      "APPROVED",
		"reviewPage":          emptyPage,
		"requestPage":         emptyPage,
		"filesPage":           emptyPage,
		"repository":          map[string]any{"databaseId": scenarioRepoID, "nameWithOwner": scenarioRepoSlug},
	}
	repo := map[string]any{
		"databaseId":       repoIDStr,
		"nameWithOwner":    scenarioRepoSlug,
		"hasIssuesEnabled": true,
		"item":             item,
	}
	if strings.Contains(in.Query, "scope:pullRequest") {
		repo["scope"] = map[string]any{
			"id":          fmt.Sprintf("PR%d", prCopy.Number),
			"headRefName": prCopy.HeadRef,
			"scope":       map[string]any{"databaseId": scenarioRepoID, "nameWithOwner": scenarioRepoSlug},
		}
	}
	return map[string]any{"data": map[string]any{"repository": repo}}
}

type scenarioContext struct {
	gwBin      string
	gitBin     string
	wsDir      string
	cloneDir   string
	env        []string
	origin     string
	pinFile    string
	branchName string
	headSHA    string
}

// TestGitScenarioEndToEnd runs a full offline agent workflow against an
// in-process gateway, real gw binary, real git, local bare upstream repo, and
// fake GitHub API: init -> auto-approved request -> clone -> signed commit +
// git verify-commit -> push under agent/<name>/ -> refused pushes (outside
// prefix, force push, branch delete) and wrong-author commit -> upstream change
// + fetch/pull -> PR create/view/merge with expected head SHA -> mid-session
// grant revocation causing subsequent push and signing to fail with gw request hints.
func TestGitScenarioEndToEnd(t *testing.T) {
	gitBin, _ := requireGitBinary(t)
	sshKeygen := requireSSHKeygenBinary(t)
	fullPATH := oracleToolPATH(t, gitBin, sshKeygen)

	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	homeDir := filepath.Join(root, "home")
	if err := os.Mkdir(homeDir, 0o700); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	nsDir := filepath.Join(root, "ns")
	if err := os.Mkdir(nsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rep, err := namestore.Init(nsDir)
	if err != nil {
		t.Fatal(err)
	}
	clientCA, err := agentpki.GenerateCA("scenario CA", now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// Upstream bare Git repository served over loopback SSH.
	upBare := seedBareGitRepo(t, gitBin, root, "upstream-scenario", map[string]string{
		"README.md": "hello scenario\n",
	})
	upOwnerKey, upOwnerPEM, _ := sshTestKeyPair(t)
	upHostKey, _, upHostPub := sshTestKeyPair(t)
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upSSHCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != "git" || !bytes.Equal(key.Marshal(), upOwnerKey.PublicKey().Marshal()) {
				return nil, errors.New("unauthorized upstream key")
			}
			return &ssh.Permissions{}, nil
		},
	}
	upSSHCfg.AddHostKey(upHostKey)

	upCtx, cancelUp := context.WithCancel(context.Background())
	var upWG sync.WaitGroup
	go func() {
		for {
			raw, err := upLn.Accept()
			if err != nil {
				return
			}
			upWG.Add(1)
			go func(c net.Conn) {
				defer upWG.Done()
				defer c.Close()
				stop := context.AfterFunc(upCtx, func() { _ = c.Close() })
				defer stop()
				sc, chans, reqs, err := ssh.NewServerConn(c, upSSHCfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.Prohibited, "session required")
						continue
					}
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					serveUpstreamBareGit(upCtx, gitBin, upBare, "'"+scenarioRepoSlug+".git'", ch, chReqs)
				}
			}(raw)
		}
	}()
	t.Cleanup(func() {
		cancelUp()
		_ = upLn.Close()
		upWG.Wait()
	})

	// Fake GitHub REST + GraphQL API backed by the local bare repo.
	_, fakeGH := startScenarioFakeGitHubAPI(t, gitBin, upBare)

	gwHostSigner, gwHostPEM, _ := sshTestKeyPair(t)
	_, gwCAPEM, _ := sshTestKeyPair(t)
	_, signKeyPEM, signPub := sshTestKeyPair(t)

	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sshPort := sshLn.Addr().(*net.TCPAddr).Port
	khFile := filepath.Join(root, "known_hosts")
	khLine := knownhosts.Line([]string{net.JoinHostPort("127.0.0.1", strconv.Itoa(sshPort))}, gwHostSigner.PublicKey()) + "\n"
	if err := os.WriteFile(khFile, []byte(khLine), 0o600); err != nil {
		t.Fatal(err)
	}

	srvTLSCert, pinFile := sshTestServerCert(t, root, now)
	var mgrMu sync.RWMutex
	var mgr *credservice.Manager
	httpsLn, err := tlsutil.ListenAgent("127.0.0.1:0", srvTLSCert, tlsutil.AgentTLSOptions{
		ClientCAs: func() *x509.CertPool {
			mgrMu.RLock()
			m := mgr
			mgrMu.RUnlock()
			if m == nil {
				return x509.NewCertPool()
			}
			return m.AgentTLSOptions().ClientCAs()
		},
		Time: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + httpsLn.Addr().String()
	token := "gwc_scenario_e2e_token_0123456789abcdef_______A"

	gitDataDir := filepath.Join(root, "git-data")
	cfg := &config.Config{
		Instance: "scenario-e2e",
		Agent: config.AgentConfig{
			HTTPSOrigin:    origin,
			SSHHost:        "127.0.0.1",
			SSHPort:        config.AgentPort(sshPort),
			KnownHostsPath: khFile,
		},
		Lifetimes: config.LifetimesConfig{Access: config.Duration(time.Hour)},
		SSH: sshpolicy.SSHConfig{
			Addr:    sshLn.Addr().String(),
			HostKey: gwHostPEM,
			CAKey:   gwCAPEM,
		},
		Signing: sshpolicy.SigningConfig{
			Key: signKeyPEM,
		},
		GitHub: githubpolicy.GitHubConfig{
			Token:           scenarioGHToken,
			SSHKey:          upOwnerPEM,
			SSHUpstreamAddr: upLn.Addr().String(),
			HostKeys:        []string{upHostPub},
			Identity: githubpolicy.GitIdentity{
				Name:  "Scenario Owner",
				Email: "scenario@example.com",
			},
			Repos: map[string]githubpolicy.RepoPolicy{
				scenarioRepoSlug: {AllowedBases: []string{"main"}},
			},
		},
		CredentialGroups: map[string][]string{
			"scenario-auto": {"github:read", "github:write", "github:pr", "github:merge", "sign:commit"},
		},
		Access: map[string]*config.AccessEntry{
			"scenario-auto":          {None: true},
			config.BuiltinPermRevoke: {Principals: []string{"user:operator"}},
		},
		Clients: map[string]config.ClientConfig{
			"dev": {TokenHash: config.HashClientToken(token)},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			NameStateDir: nsDir,
			NamespaceID:  rep.NamespaceID,
			CACert:       string(clientCA.CertPEM),
			CAKey:        string(clientCA.KeyPEM),
		},
	}

	log := auditlog.New(io.Discard, 200)
	unlocked, err := credservice.NewUnlocked(cfg, log,
		credservice.WithClock(func() time.Time { return now }),
		credservice.WithGitHubRepoResolver(func(_ context.Context, slug string) (int64, error) {
			if strings.EqualFold(slug, scenarioRepoSlug) {
				return scenarioRepoID, nil
			}
			return 0, githubpolicy.ErrRepoNotFound
		}),
	)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	mgrMu.Lock()
	mgr = unlocked
	mgrMu.Unlock()

	helperBin := fastGitGWHelperBinary(t)
	gitHandler, err := gitgw.New(gitgw.Config{
		DataDir:      gitDataDir,
		SSHKeyPEM:    upOwnerPEM,
		UpstreamAddr: upLn.Addr().String(),
		HostKeys:     []string{upHostPub},
		BinaryPath:   helperBin,
		GitBin:       gitBin,
		Repos:        cfg.GitHub.Repos,
		Push:         cfg.GitHub.Push,
		Now:          func() time.Time { return now },
	}, unlocked, log)
	if err != nil {
		t.Fatalf("gitgw.New: %v", err)
	}

	sshSrv, err := sshgw.NewServer(sshgw.Config{
		HostKeyPEM: gwHostPEM,
		CAKeyPEM:   gwCAPEM,
		Now:        func() time.Time { return now },
		GitHandler: gitHandler,
	}, unlocked, log)
	if err != nil {
		t.Fatalf("sshgw.NewServer: %v", err)
	}

	ghSvc := github.NewService(unlocked, log,
		github.WithBaseURL(fakeGH.URL),
		github.WithHTTPClient(fakeGH.Client()),
	)
	httpSrv := &http.Server{Handler: unlocked.AgentHandler(ghSvc.AgentOperations())}
	go func() { _ = httpSrv.Serve(httpsLn) }()
	go func() { _ = sshSrv.Serve(sshLn) }()
	t.Cleanup(func() {
		_ = sshSrv.Close()
		_ = sshLn.Close()
		_ = gitHandler.Close()
		_ = httpSrv.Close()
		_ = httpsLn.Close()
		_ = unlocked.Close()
	})

	wsDir := filepath.Join(root, "ws")
	if err := os.Mkdir(wsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	env := signBaseEnv(homeDir, fullPATH, "/dev/null",
		"GW_ORIGIN="+origin,
		"GW_SERVER_CERT="+pinFile,
	)

	// 1. gw init
	code, initOut, errOut := runSubprocess(t, wsDir, append(slices.Clone(env), "GW_CLIENT_TOKEN="+token), nil, gwBin, "init", "--name", "scenario")
	if code != 0 {
		t.Fatalf("gw init failed: %s", errOut)
	}
	agentName := "scenario-00000000"
	if !strings.Contains(string(initOut), "name: "+agentName) {
		t.Fatalf("unexpected gw init output:\n%s", initOut)
	}

	// 2. gw request with auto-approve rule
	code, _, errOut = runSubprocess(t, wsDir, env, nil, gwBin, "request",
		"github:read="+scenarioRepoSlug,
		"github:write="+scenarioRepoSlug,
		"github:pr="+scenarioRepoSlug,
		"github:merge="+scenarioRepoSlug,
		"sign:commit",
	)
	if code != 0 {
		t.Fatalf("gw request failed (code=%d): %s", code, errOut)
	}

	// Verify capabilities advertise signing key and commit identity.
	code, capsOut, errOut := runSubprocess(t, wsDir, env, nil, gwBin, "caps", "--json")
	if code != 0 {
		t.Fatalf("gw caps --json failed: %s", errOut)
	}
	var caps gwclient.CapabilitiesResponse
	if err := json.Unmarshal(capsOut, &caps); err != nil {
		t.Fatalf("decode caps: %v", err)
	}
	if caps.SigningPublicKey != signPub || caps.CommitIdentity == nil || caps.CommitIdentity.Email != "scenario@example.com" {
		t.Fatalf("unexpected signing capabilities: pub=%q ident=%+v", caps.SigningPublicKey, caps.CommitIdentity)
	}

	// 3. gw git clone
	cloneDir := filepath.Join(wsDir, "widgets")
	if code, _, errOut := runGitMirrorSubprocess(t, wsDir, env, gwBin, "git", "clone", "https://github.com/"+scenarioRepoSlug+".git", cloneDir); code != 0 {
		t.Fatalf("gw git clone failed: %s", errOut)
	}

	// 4. Commit on agent/<name>/... with user identity, gateway signing opt-in, and commit.gpgSign=true and verify signature with git verify-commit
	mustRunGitBin(t, gitBin, cloneDir, env, "config", "user.name", caps.CommitIdentity.Name)
	mustRunGitBin(t, gitBin, cloneDir, env, "config", "user.email", caps.CommitIdentity.Email)
	mustRunGitBin(t, gitBin, cloneDir, env, "config", "gpg.format", "ssh")
	mustRunGitBin(t, gitBin, cloneDir, env, "config", "user.signingKey", gwclient.GitSigningKeySentinel)
	mustRunGitBin(t, gitBin, cloneDir, env, "config", "commit.gpgSign", "true")
	ownBranch := "agent/" + agentName + "/feature"
	mustRunGitBin(t, gitBin, cloneDir, env, "checkout", "-b", ownBranch)
	if err := os.WriteFile(filepath.Join(cloneDir, "feature.txt"), []byte("signed feature\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, cloneDir, env, "add", "feature.txt")
	if code, _, errOut := runSubprocess(t, cloneDir, env, nil, gwBin, "git", "commit", "-m", "Add signed feature"); code != 0 {
		t.Fatalf("gw git commit failed: %s", errOut)
	}
	featOID := strings.TrimSpace(mustRunGitBin(t, gitBin, cloneDir, env, "rev-parse", "HEAD"))

	// Verify signed commit using both plain `git verify-commit` and `gw git`
	// (`verify-commit` and `log --show-signature`, exercising `gw -Y` verification pass-through).
	allowedSigners := filepath.Join(root, "allowed_signers")
	if err := os.WriteFile(allowedSigners, []byte(caps.CommitIdentity.Email+" "+caps.SigningPublicKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, cloneDir, env, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")
	if code, _, errOut := runSubprocess(t, cloneDir, env, nil, gwBin, "git",
		"-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD"); code != 0 {
		t.Fatalf("gw git verify-commit failed: code=%d err=%s", code, errOut)
	}
	if code, logOut, errOut := runSubprocess(t, cloneDir, env, nil, gwBin, "git",
		"-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "log", "-n", "1", "--show-signature"); code != 0 || !strings.Contains(string(logOut), `Good "git" signature`) {
		t.Fatalf("gw git log --show-signature failed: code=%d out=%q err=%q", code, logOut, errOut)
	}
	if _, err := os.Lstat(filepath.Join(wsDir, ".gw", "bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(".gw/bin unexpectedly exists after gw git commit: err=%v", err)
	}

	// 5. gw git push to agent/<name>/...
	if code, _, errOut := runGitMirrorSubprocess(t, cloneDir, env, gwBin, "git", "push", "origin", "HEAD:refs/heads/"+ownBranch); code != 0 {
		t.Fatalf("gw git push failed: %s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, upBare, env, "rev-parse", "refs/heads/"+ownBranch)); got != featOID {
		t.Fatalf("upstream %s = %q, want %q", ownBranch, got, featOID)
	}

	// 6. Refused operations:
	// (a) Push outside prefix
	for _, disallowed := range []string{"refs/heads/main", "refs/heads/agent/other-00000000/feature"} {
		if code, _, _ := runGitMirrorSubprocess(t, cloneDir, env, gwBin, "git", "push", "origin", "HEAD:"+disallowed); code == 0 {
			t.Fatalf("disallowed push to %s unexpectedly succeeded", disallowed)
		}
	}
	// (b) Force push (amend to diverge from upstream tip, then force push -> refused)
	if code, _, errOut := runSubprocess(t, cloneDir, env, nil, gwBin, "git", "commit", "--amend", "-m", "Diverged commit"); code != 0 {
		t.Fatalf("amend failed: %s", errOut)
	}
	if code, _, errOut := runGitMirrorSubprocess(t, cloneDir, env, gwBin, "git", "push", "--force", "origin", "HEAD:refs/heads/"+ownBranch); code == 0 {
		t.Fatalf("force push unexpectedly succeeded")
	} else if !strings.Contains(string(errOut), "non-fast-forward") {
		t.Fatalf("force push missing non-fast-forward message:\n%s", errOut)
	}
	// Restore local branch tip to the pushed commit.
	mustRunGitBin(t, gitBin, cloneDir, env, "reset", "--hard", featOID)

	// (c) Branch delete -> refused
	if code, _, _ := runGitMirrorSubprocess(t, cloneDir, env, gwBin, "git", "push", "origin", "--delete", ownBranch); code == 0 {
		t.Fatalf("branch delete unexpectedly succeeded")
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, upBare, env, "rev-parse", "refs/heads/"+ownBranch)); got != featOID {
		t.Fatalf("upstream branch was altered after refused delete: %q", got)
	}

	// (d) Protected path push (.github/workflows/ci.yml) -> refused, upstream unchanged
	wfDir := filepath.Join(cloneDir, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "ci.yml"), []byte("name: bad\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, cloneDir, env, "add", ".github/workflows/ci.yml")
	if code, _, errOut := runSubprocess(t, cloneDir, env, nil, gwBin, "git", "commit", "-m", "touch workflow"); code != 0 {
		t.Fatalf("commit touching .github failed: %s", errOut)
	}
	if code, _, errOut := runGitMirrorSubprocess(t, cloneDir, env, gwBin, "git", "push", "origin", "HEAD:refs/heads/"+ownBranch); code == 0 {
		t.Fatal("push touching .github/workflows/ci.yml unexpectedly succeeded")
	} else if !strings.Contains(string(errOut), "protected path") {
		t.Fatalf("protected path push missing policy message:\n%s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, upBare, env, "rev-parse", "refs/heads/"+ownBranch)); got != featOID {
		t.Fatalf("upstream branch moved after protected-path refusal: %q", got)
	}
	mustRunGitBin(t, gitBin, cloneDir, env, "reset", "--hard", featOID)

	// (e) Commit with wrong author (--author, inherited GIT_AUTHOR_*, and directly
	// against sign@ over gw ssh) -> refused both locally and server-side.
	if err := os.WriteFile(filepath.Join(cloneDir, "wrong.txt"), []byte("wrong\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, cloneDir, env, "add", "wrong.txt")
	if code, _, errOut := runSubprocess(t, cloneDir, env, nil, gwBin, "git", "commit", "--author=Wrong Person <wrong@example.com>", "-m", "wrong author"); code == 0 {
		t.Fatal("commit with wrong --author unexpectedly succeeded")
	} else if !strings.Contains(string(errOut), "does not match gateway commit identity") {
		t.Fatalf("wrong --author missing identity message:\n%s", errOut)
	}
	badAuthorEnv := append(slices.Clone(env), "GIT_AUTHOR_NAME=Wrong Person", "GIT_AUTHOR_EMAIL=wrong@example.com")
	if code, _, errOut := runSubprocess(t, cloneDir, badAuthorEnv, nil, gwBin, "git", "commit", "-m", "wrong env author"); code == 0 {
		t.Fatal("commit with wrong GIT_AUTHOR_* unexpectedly succeeded")
	} else if !strings.Contains(string(errOut), "does not match gateway commit identity") {
		t.Fatalf("wrong GIT_AUTHOR_* missing identity message:\n%s", errOut)
	}
	// Also verify the gateway's sign@ endpoint refuses a wrong-author payload directly.
	wrongServerPayload := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
		"author Wrong Person <wrong@example.com> 1700000000 +0000\n" +
		"committer Scenario Owner <scenario@example.com> 1700000000 +0000\n\nwrong\n")
	if code, _, errOut := runSubprocess(t, wsDir, env, wrongServerPayload, gwBin, "ssh", "sign@127.0.0.1", "sign"); code == 0 {
		t.Fatal("sign@ unexpectedly signed wrong-author payload")
	} else if !strings.Contains(string(errOut), "does not match configured commit identity") {
		t.Fatalf("sign@ wrong-author missing clear identity error:\n%s", errOut)
	}
	mustRunGitBin(t, gitBin, cloneDir, env, "reset", "--hard", featOID)

	// 7. Upstream change then gw git fetch and gw git pull
	upWork := filepath.Join(root, "up-work")
	upEnv := gitTestBaseEnv(homeDir, fullPATH, "/dev/null")
	mustRunGitBin(t, gitBin, root, upEnv, "clone", upBare, upWork)
	if err := os.WriteFile(filepath.Join(upWork, "upstream.txt"), []byte("upstream change\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, upWork, upEnv, "add", "upstream.txt")
	mustRunGitBin(t, gitBin, upWork, upEnv, "commit", "-m", "Upstream update")
	mustRunGitBin(t, gitBin, upWork, upEnv, "push", "origin", "HEAD:refs/heads/main")
	upMainOID := strings.TrimSpace(mustRunGitBin(t, gitBin, upBare, upEnv, "rev-parse", "refs/heads/main"))

	if code, _, errOut := runGitMirrorSubprocess(t, cloneDir, env, gwBin, "git", "fetch", "origin"); code != 0 {
		t.Fatalf("gw git fetch failed: %s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, cloneDir, env, "rev-parse", "refs/remotes/origin/main")); got != upMainOID {
		t.Fatalf("after gw git fetch, origin/main = %q, want %q", got, upMainOID)
	}
	mustRunGitBin(t, gitBin, cloneDir, env, "checkout", "main")
	if code, _, errOut := runGitMirrorSubprocess(t, cloneDir, env, gwBin, "git", "pull", "--ff-only", "origin", "main"); code != 0 {
		t.Fatalf("gw git pull failed: %s", errOut)
	}
	if got := strings.TrimSpace(mustRunGitBin(t, gitBin, cloneDir, env, "rev-parse", "HEAD")); got != upMainOID {
		t.Fatalf("after gw git pull, HEAD = %q, want %q", got, upMainOID)
	}
	mustRunGitBin(t, gitBin, cloneDir, env, "checkout", ownBranch)

	// 8. PR create / view / merge with expected head SHA (uses gw gh under -tags=gw_gh,
	// or gateway typed GitHub API endpoints while #107 is pending).
	runScenarioPRLifecycle(t, scenarioContext{
		gwBin:      gwBin,
		gitBin:     gitBin,
		wsDir:      wsDir,
		cloneDir:   cloneDir,
		env:        env,
		origin:     origin,
		pinFile:    pinFile,
		branchName: ownBranch,
		headSHA:    featOID,
	})

	// 9. Revoke grants mid-session -> next push and next signing fail with gw request hints,
	// while plain `gw git commit` (without -S) behaves like plain git and prints nothing.
	snap, err := unlocked.StatusSnapshot(context.Background())
	if err != nil {
		t.Fatalf("StatusSnapshot: %v", err)
	}
	revoked := 0
	for _, sv := range snap.Sessions {
		for _, g := range sv.Grants {
			if err := unlocked.RevokeGrant(context.Background(), sv.ID, g.ID, "operator", []string{"admins"}); err != nil {
				t.Fatalf("RevokeGrant(%s): %v", g.ID, err)
			}
			revoked++
		}
	}
	if revoked == 0 {
		t.Fatal("expected at least one grant to revoke mid-session")
	}

	// Next push fails with `gw request github:write=octo/widgets` hint.
	if err := os.WriteFile(filepath.Join(cloneDir, "post-revoke.txt"), []byte("after revoke\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, cloneDir, env, "add", "post-revoke.txt")

	// Next signing through gw as gpg.ssh.program fails with `gw request sign:commit`
	// and unsigned-commit remedies (respecting commit.gpgSign=true without -c overrides).
	if code, _, errOut := runSubprocess(t, cloneDir, env, nil, gwBin, "git",
		"commit", "-m", "signed after revoke"); code == 0 {
		t.Fatal("signing after revoke unexpectedly succeeded")
	} else if !strings.Contains(string(errOut), "gw request sign:commit") ||
		!strings.Contains(string(errOut), "git commit --no-gpg-sign") {
		t.Fatalf("signing after revoke missing gw request and --no-gpg-sign hints:\n%s", errOut)
	}

	// Explicit --no-gpg-sign creates an unsigned commit after revoke without contacting the gateway.
	plainPostEnv := append(slices.Clone(env),
		"GIT_AUTHOR_NAME=Local Dev", "GIT_AUTHOR_EMAIL=local@example.com",
		"GIT_COMMITTER_NAME=Local Dev", "GIT_COMMITTER_EMAIL=local@example.com",
	)
	if code, _, errOut := runSubprocess(t, cloneDir, plainPostEnv, nil, gwBin, "git", "commit", "--no-gpg-sign", "-m", "plain after revoke"); code != 0 || len(errOut) != 0 {
		t.Fatalf("unsigned gw git commit after revoke: code=%d err=%q", code, errOut)
	}

	// Next push fails with `gw request github:write=octo/widgets` hint.
	if code, _, errOut := runGitMirrorSubprocess(t, cloneDir, env, gwBin, "git", "push", "origin", "HEAD:refs/heads/"+ownBranch); code == 0 {
		t.Fatal("gw git push after revoke unexpectedly succeeded")
	} else if !strings.Contains(string(errOut), "gw request github:write="+scenarioRepoSlug) {
		t.Fatalf("push after revoke missing gw request hint:\n%s", errOut)
	}
}
