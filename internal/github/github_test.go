package github

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

type stubAuth struct {
	branchPrefix agentpki.BranchPrefix
	mu           sync.Mutex
	locked       bool
	revoked      bool
	done         chan struct{}
	sessionID    string
	grantID      string
	pairs        []grants.Pair
	cfg          *config.Config
}

func (s *stubAuth) IsLocked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.locked
}

func (s *stubAuth) Config() *config.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

func (s *stubAuth) revoke() {
	s.mu.Lock()
	s.revoked = true
	done := s.done
	s.done = nil
	s.mu.Unlock()
	if done != nil {
		close(done)
	}
}

func (s *stubAuth) Authorize(_ context.Context, _ credservice.Identity, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked {
		return nil, credservice.ErrAccessDenied
	}
	for _, held := range s.pairs {
		if grants.Covers(held, pair) {
			return &credservice.AuthorizationResult{BranchPrefix: s.branchPrefix,
				SessionID: s.sessionID,
				GrantID:   s.grantID,
				RepoID:    1001,
				ExpiresAt: time.Now().Add(time.Hour),
				Done:      s.done,
			}, nil
		}
	}
	return nil, &credservice.MissingGrantError{Pair: pair}
}

func (s *stubAuth) Capabilities(_ context.Context, _ credservice.Identity) (*credservice.CapabilitiesResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var live []credservice.GrantView
	if !s.revoked {
		live = []credservice.GrantView{{ID: s.grantID, Pairs: s.pairs}}
	}
	return &credservice.CapabilitiesResult{
		BranchPrefix:        s.branchPrefix.String(),
		AuthorityGeneration: s.sessionID,
		LiveGrants:          live,
	}, nil
}

func makeZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestValidateRepo_RejectsPathInjection(t *testing.T) {
	bad := []string{
		"",
		"../widgets",
		"acme/..",
		"acme/.",
		"acme/../other",
		"acme/widgets/extra",
		"acme%2Fwidgets/repo",
		"acme/widgets%2Fextra",
		"acme/widgets%2f..%2fsecret",
		"acme/widgets@main",
		"acme/widgets#12",
		"acme/widgets?foo=bar",
		"acme/widgets.git",
		"-acme/widgets",
		"acme/widgets\n",
		"acme/wid\u202egets",
	}
	for _, raw := range bad {
		if _, _, err := ValidateRepo(raw); err == nil {
			t.Errorf("ValidateRepo(%q) unexpectedly succeeded", raw)
		}
	}

	owner, repo, err := ValidateRepo("Acme/Widgets-1.0_test")
	if err != nil {
		t.Fatalf("ValidateRepo valid repo failed: %v", err)
	}
	if owner != "Acme" || repo != "Widgets-1.0_test" {
		t.Errorf("ValidateRepo = (%q, %q), want (Acme, Widgets-1.0_test)", owner, repo)
	}
}

func TestCILog_CompressedAndExpandedSizeLimits(t *testing.T) {
	const testToken = "ghp_unit_test_secret_token"

	// Create a highly compressible zip (~200 bytes compressed, 10 KiB expanded).
	bigLog := strings.Repeat("INFO passing line\n", 600) // ~10.8 KiB
	zipBomb := makeZip(t, map[string]string{
		"0_test.txt": bigLog + "##[error] boom\n",
	})
	if len(zipBomb) > 2048 {
		t.Fatalf("expected small compressed zip, got %d bytes", len(zipBomb))
	}

	blobSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("blob redirect target received Authorization header: %q", got)
		}
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(zipBomb)
	}))
	defer blobSrv.Close()

	apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, blobSrv.URL+"/logs.zip?sig=secret-sas-sig", http.StatusFound)
	}))
	defer apiSrv.Close()
	tlsClient := tlsServerClient(apiSrv, blobSrv)

	readPair, _ := grants.ParsePair("github:actions:read", "acme/widgets", nil)
	auth := &stubAuth{
		branchPrefix: enrolled.BranchPrefix(t, "workspace"),
		sessionID:    "sess1234",
		grantID:      "grant5678",
		pairs:        []grants.Pair{readPair},
		cfg: &config.Config{
			GitHub: githubpolicy.GitHubConfig{Token: secret.New(testToken)},
		},
	}

	// 1. Expanded limit exceeded (compressed fits, expanded does not).
	svcExpanded := NewService(auth, auditlog.New(&bytes.Buffer{}, 20),
		WithBaseURL(apiSrv.URL),
		WithHTTPClient(tlsClient),
		WithLogLimits(4096, 1024, 512),
	)
	if _, err := svcExpanded.CILog(context.Background(), CILogInput{
		Identity: credservice.Identity{},
		Repo:     "acme/widgets",
		JobID:    100,
	}); err == nil || !strings.Contains(err.Error(), "expanded size limit") {
		t.Fatalf("expected expanded size limit error, got: %v", err)
	}

	// 2. Compressed limit exceeded.
	svcCompressed := NewService(auth, auditlog.New(&bytes.Buffer{}, 20),
		WithBaseURL(apiSrv.URL),
		WithHTTPClient(tlsClient),
		WithLogLimits(64, 65536, 512),
	)
	if _, err := svcCompressed.CILog(context.Background(), CILogInput{
		Identity: credservice.Identity{},
		Repo:     "acme/widgets",
		JobID:    100,
	}); err == nil || !strings.Contains(err.Error(), "compressed size limit") {
		t.Fatalf("expected compressed size limit error, got: %v", err)
	}

	// 3. Within limits: selects failed job and truncates excerpt to maxExcerpt.
	svcOK := NewService(auth, auditlog.New(&bytes.Buffer{}, 20),
		WithBaseURL(apiSrv.URL),
		WithHTTPClient(tlsClient),
		WithLogLimits(65536, 65536, 128),
	)
	res, err := svcOK.CILog(context.Background(), CILogInput{
		Identity: credservice.Identity{},
		Repo:     "acme/widgets",
		JobID:    100,
	})
	if err != nil {
		t.Fatalf("CILog within limits failed: %v", err)
	}
	if !res.Truncated || len(res.Excerpt) > 128 || !strings.Contains(res.Excerpt, "##[error] boom") {
		t.Fatalf("unexpected excerpt result: %+v", res)
	}
}

func TestCIRerun_RequiresActionsWrite(t *testing.T) {
	var rerunCalled atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/repositories/1001/actions/runs/99/rerun" {
			rerunCalled.Store(true)
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	// actions:read alone must NOT allow rerun.
	readSvc, _ := newTestService(t, srv, nil, [2]string{"github:actions:read", "acme/widgets"})
	if _, err := readSvc.CIRerun(context.Background(), CIRerunInput{Repo: "acme/widgets", RunID: 99}); !errors.Is(err, credservice.ErrAccessDenied) || rerunCalled.Load() {
		t.Fatalf("CIRerun with actions:read only = %v (called=%v), want ErrAccessDenied", err, rerunCalled.Load())
	}

	// actions:write allows rerun directly without branch checks.
	writeSvc, _ := newTestService(t, srv, nil, [2]string{"github:actions:write", "acme/widgets"})
	res, err := writeSvc.CIRerun(context.Background(), CIRerunInput{Repo: "acme/widgets", RunID: 99})
	if err != nil || !rerunCalled.Load() || !res.RerunRequested {
		t.Fatalf("CIRerun with actions:write = (%+v, %v, called=%v), want success", res, err, rerunCalled.Load())
	}
}

func TestReadTool_BlocksUnexpectedRedirect(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.example.com/steal", http.StatusFound)
	}))
	defer srv.Close()

	pair, _ := grants.ParsePair("github:issues:read", "acme/widgets", nil)
	auth := &stubAuth{
		branchPrefix: enrolled.BranchPrefix(t, "workspace"),
		sessionID:    "sess1234",
		grantID:      "grant5678",
		pairs:        []grants.Pair{pair},
		cfg:          &config.Config{GitHub: githubpolicy.GitHubConfig{Token: secret.New("ghp_secret")}},
	}
	svc := NewService(auth, auditlog.New(&bytes.Buffer{}, 20),
		WithBaseURL(srv.URL),
		WithHTTPClient(srv.Client()),
	)
	_, err := svc.IssueView(context.Background(), IssueViewInput{
		Identity: credservice.Identity{},
		Repo:     "acme/widgets",
		Number:   1,
	})
	if !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("expected ErrRedirectBlocked, got: %v", err)
	}
}

func TestBaseURL_RequiresHTTPSByDefault(t *testing.T) {
	pair, _ := grants.ParsePair("github:issues:read", "acme/widgets", nil)
	auth := &stubAuth{
		branchPrefix: enrolled.BranchPrefix(t, "workspace"),
		sessionID:    "sess1234",
		grantID:      "grant5678",
		pairs:        []grants.Pair{pair},
		cfg: &config.Config{
			GitHub: githubpolicy.GitHubConfig{
				Token:      secret.New("ghp_secret"),
				APIBaseURL: "http://127.0.0.1:9999",
			},
		},
	}
	svc := NewService(auth, auditlog.New(&bytes.Buffer{}, 20))
	_, err := svc.IssueView(context.Background(), IssueViewInput{
		Identity: credservice.Identity{},
		Repo:     "acme/widgets",
		Number:   1,
	})
	if !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("expected ErrNotConfigured for http base URL, got: %v", err)
	}

	apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:9999/logs.zip", http.StatusFound)
	}))
	defer apiSrv.Close()
	svcRedirect, _ := newTestService(t, apiSrv, nil, [2]string{"github:actions:read", "acme/widgets"})
	if _, err := svcRedirect.CILog(context.Background(), CILogInput{
		Identity: credservice.Identity{},
		Repo:     "acme/widgets",
		JobID:    100,
	}); !errors.Is(err, ErrUpstream) || !strings.Contains(err.Error(), "https") {
		t.Fatalf("expected ErrUpstream for http log redirect target, got: %v", err)
	}
}

func tlsServerClient(srvs ...*httptest.Server) *http.Client {
	pool := x509.NewCertPool()
	for _, srv := range srvs {
		pool.AddCert(srv.Certificate())
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsutil.OutboundClientConfig()
	tr.TLSClientConfig.RootCAs = pool
	return &http.Client{Transport: tr}
}

func newTestService(t *testing.T, srv *httptest.Server, cfg *config.Config, rawPairs ...[2]string) (*Service, *stubAuth) {
	t.Helper()
	pairs := make([]grants.Pair, 0, len(rawPairs))
	for _, rp := range rawPairs {
		p, err := grants.ParsePair(rp[0], rp[1], nil)
		if err != nil {
			t.Fatalf("ParsePair(%q, %q): %v", rp[0], rp[1], err)
		}
		pairs = append(pairs, p)
	}
	if cfg == nil {
		cfg = &config.Config{GitHub: githubpolicy.GitHubConfig{Token: secret.New("ghp_secret")}}
	}
	auth := &stubAuth{
		branchPrefix: enrolled.BranchPrefix(t, "workspace"),
		sessionID:    "sess1234",
		grantID:      "grant5678",
		done:         make(chan struct{}),
		pairs:        pairs,
		cfg:          cfg,
	}
	svc := NewService(auth, auditlog.New(&bytes.Buffer{}, 50),
		WithBaseURL(srv.URL),
		WithHTTPClient(srv.Client()),
	)
	return svc, auth
}

// Regression test for issue_set_state and issue_comment refusing pull request numbers.
func TestIssueTools_RefusePullRequests(t *testing.T) {
	var (
		mu       sync.Mutex
		mutCalls []string
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			mu.Lock()
			mutCalls = append(mutCalls, r.Method+" "+r.URL.Path)
			mu.Unlock()
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repositories/1001/issues/77":
			// Real GitHub shape for a PR fetched through the issues endpoint.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 77,
				"title":  "Some PR",
				"state":  "open",
				"pull_request": map[string]any{
					"url":       "https://api.github.com/repos/acme/widgets/pulls/77",
					"html_url":  "https://github.com/acme/widgets/pull/77",
					"diff_url":  "https://github.com/acme/widgets/pull/77.diff",
					"patch_url": "https://github.com/acme/widgets/pull/77.patch",
					"merged_at": nil,
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repositories/1001/issues/78":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 78,
				"title":  "Real issue",
				"state":  "open",
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/repositories/1001/issues/78":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 78,
				"title":  "Real issue",
				"state":  "closed",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repositories/1001/issues/78/comments":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                 501,
				"user":               map[string]any{"login": "owner"},
				"author_association": "OWNER",
				"body":               "hello",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	svc, _ := newTestService(t, srv, nil,
		[2]string{"github:issues:write", "acme/widgets"},
	)

	// The refusal names the pull request command that does it instead.
	wantDenied := func(what string, err error, want string) {
		t.Helper()
		if !errors.Is(err, ErrPolicyDenied) {
			t.Fatalf("%s on PR: err = %v, want ErrPolicyDenied", what, err)
		}
		p := githubProblem(err, githubpolicy.PermIssuesWrite, "acme/widgets", "invalid")
		if p.Status != http.StatusForbidden || p.Code != errcode.PermissionDenied || p.Message != want {
			t.Fatalf("%s problem = %+v, want message %q", what, p, want)
		}
	}
	_, err := svc.IssueSetState(context.Background(), IssueSetStateInput{
		Identity: credservice.Identity{},
		Repo:     "acme/widgets",
		Number:   77,
		State:    "closed",
	})
	wantDenied("IssueSetState", err, "#77 is a pull request, not an issue. Use gw gh pr close 77 -R acme/widgets (needs github:pull-requests:write=acme/widgets).")
	_, err = svc.IssueComment(context.Background(), IssueCommentInput{
		Identity: credservice.Identity{},
		Repo:     "acme/widgets",
		Number:   77,
		Body:     "lgtm",
	})
	wantDenied("IssueComment", err, "#77 is a pull request, not an issue. Use gw gh pr comment 77 -R acme/widgets (needs github:pull-requests:write=acme/widgets).")
	mu.Lock()
	if len(mutCalls) != 0 {
		t.Fatalf("PR number triggered mutating calls: %v", mutCalls)
	}
	mu.Unlock()

	// Real issue #78 succeeds for both tools.
	if _, err := svc.IssueSetState(context.Background(), IssueSetStateInput{
		Identity: credservice.Identity{},
		Repo:     "acme/widgets",
		Number:   78,
		State:    "closed",
	}); err != nil {
		t.Fatalf("IssueSetState on issue failed: %v", err)
	}
	if _, err := svc.IssueComment(context.Background(), IssueCommentInput{
		Identity: credservice.Identity{},
		Repo:     "acme/widgets",
		Number:   78,
		Body:     "hello",
	}); err != nil {
		t.Fatalf("IssueComment on issue failed: %v", err)
	}
}

// Regression test for branch-scoped pr_merge re-fetching PR base and head SHA immediately before PUT.
func TestPRMergeGuards(t *testing.T) {
	const (
		sha1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		sha2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)
	for _, tc := range []struct {
		name, defaultBranch, initialBase, secondBase, freshSHA, expected string
		queue, prWrite, contentsWrite                                    bool
		allowedBases                                                     []string
		wantErr                                                          error
		wantReads                                                        int32
	}{
		{name: "missing reviewed SHA", defaultBranch: "main", prWrite: true, contentsWrite: true, wantErr: ErrInvalidInput},
		{name: "contents write alone is insufficient", defaultBranch: "main", expected: sha1, contentsWrite: true, wantErr: credservice.ErrAccessDenied},
		{name: "pull-requests write alone is insufficient", defaultBranch: "main", initialBase: "main", secondBase: "main", freshSHA: sha1, expected: sha1, prWrite: true, wantErr: credservice.ErrAccessDenied, wantReads: 1},
		{name: "non-default base outside contents grant", defaultBranch: "main", initialBase: "release", secondBase: "release", freshSHA: sha1, expected: sha1, prWrite: true, contentsWrite: true, wantErr: credservice.ErrAccessDenied, wantReads: 1},
		{name: "base not in allowed_bases rejected by policy", defaultBranch: "main", initialBase: "main", secondBase: "main", freshSHA: sha1, expected: sha1, prWrite: true, contentsWrite: true, allowedBases: []string{"release"}, wantErr: ErrPolicyDenied, wantReads: 1},
		{name: "base outside contents grant", defaultBranch: "release", initialBase: "release", secondBase: "release", freshSHA: sha1, expected: sha1, prWrite: true, contentsWrite: true, wantErr: credservice.ErrAccessDenied, wantReads: 1},
		{name: "base retargeted between check and merge", defaultBranch: "main", initialBase: "main", secondBase: "release", freshSHA: sha1, expected: sha1, prWrite: true, contentsWrite: true, wantErr: errBaseChanged, wantReads: 2},
		{name: "head moved", defaultBranch: "main", initialBase: "main", secondBase: "main", freshSHA: sha2, expected: sha1, prWrite: true, contentsWrite: true, wantErr: errStaleHead, wantReads: 2},
		{name: "merge queue", defaultBranch: "main", initialBase: "main", secondBase: "main", freshSHA: sha1, expected: sha1, queue: true, prWrite: true, contentsWrite: true, wantErr: errMergeQueue, wantReads: 2},
		{name: "guarded merge on any head branch", defaultBranch: "main", initialBase: "main", secondBase: "main", freshSHA: sha1, expected: strings.ToUpper(sha1), prWrite: true, contentsWrite: true, allowedBases: []string{"main"}, wantReads: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{
				Instance:  "test-gw",
				Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
				CredentialGroups: map[string][]string{
					"all-github": {"github:* *", "github:contents:write *@*"},
				},
				Access: map[string]*config.AccessEntry{
					"all-github": {Principals: []string{"user:alice"}},
				},
				GitHub: githubpolicy.GitHubConfig{
					Token: secret.New(liveGitHubToken),
				},
			}
			if len(tc.allowedBases) > 0 {
				cfg.GitHub.Repos = map[string]githubpolicy.RepoPolicy{
					"acme/widgets": {AllowedBases: tc.allowedBases},
				}
			}
			mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), nil, credservice.WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
				return 1001, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = mgr.Close() })
			id := enrollGitHub(t, mgr)
			head := "external-contributor-branch"
			var reads, writes atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.Method + " " + r.URL.Path {
				case "POST /graphql":
					n := reads.Add(1)
					base := tc.initialBase
					if n > 1 && tc.secondBase != "" {
						base = tc.secondBase
					}
					_ = json.NewEncoder(w).Encode(graphMergeResponseWithDefault(42, 1001, tc.defaultBranch, head, base, tc.freshSHA, tc.queue))
				case "PUT /repositories/1001/pulls/42/merge":
					writes.Add(1)
					var body struct {
						SHA    string
						Method string `json:"merge_method"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.SHA != tc.expected || body.Method != "squash" {
						t.Errorf("unexpected merge body: %+v, %v", body, err)
					}
					_ = json.NewEncoder(w).Encode(ghMergeResp{Merged: true, SHA: sha2})
				default:
					t.Errorf("unexpected upstream route: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			var pairs [][2]string
			if tc.prWrite {
				pairs = append(pairs, [2]string{"github:pull-requests:write", "acme/widgets"})
			}
			if tc.contentsWrite {
				pairs = append(pairs, [2]string{"github:contents:write", "acme/widgets@main"})
			}
			if len(pairs) > 0 {
				grantLive(t, mgr, id, pairs...)
			}
			svc := NewService(mgr, nil, WithBaseURL(srv.URL), WithHTTPClient(srv.Client()))
			res, err := svc.PRMerge(context.Background(), PRMergeInput{Identity: id, Repo: "acme/widgets", Number: 42, Method: "squash", ExpectedHeadSHA: tc.expected})
			if !errors.Is(err, tc.wantErr) || reads.Load() != tc.wantReads {
				t.Fatalf("merge: %+v, %v, %d reads; want error %v and %d reads", res, err, reads.Load(), tc.wantErr, tc.wantReads)
			}
			if tc.wantErr != nil && writes.Load() != 0 || tc.wantErr == nil && (writes.Load() != 1 || res == nil || !res.Merged || res.SHA != sha2) {
				t.Fatalf("unexpected merge result: %+v, %d writes", res, writes.Load())
			}
			if errors.Is(tc.wantErr, errBaseChanged) {
				prob := githubProblem(err, githubpolicy.PermPullRequestsWrite, "acme/widgets", "invalid")
				if prob.Status != http.StatusConflict || prob.Code != errcode.BaseChanged {
					t.Fatalf("base_changed problem = %+v, want 409 base_changed", prob)
				}
			}
		})
	}
}

func TestPRWriteTools_CoverAnyPRAndNeverEditBase(t *testing.T) {
	var (
		mu          sync.Mutex
		patchBodies []string
		commentSent bool
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repositories/1001":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":             1001,
				"full_name":      "acme/widgets",
				"default_branch": "main",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repositories/1001/pulls":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 100,
				"title":  "Initial",
				"state":  "open",
				"head": map[string]any{
					"ref":  "feature/external",
					"sha":  "1111111111111111111111111111111111111111",
					"repo": map[string]any{"id": 1001, "full_name": "acme/widgets"},
				},
				"base": map[string]any{
					"ref":  "main",
					"sha":  "2222222222222222222222222222222222222222",
					"repo": map[string]any{"id": 1001, "full_name": "acme/widgets"},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repositories/1001/pulls/100":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 100,
				"title":  "Initial",
				"state":  "open",
				"head": map[string]any{
					"ref":  "someone-else/branch",
					"sha":  "1111111111111111111111111111111111111111",
					"repo": map[string]any{"id": 9999, "full_name": "fork/widgets"},
				},
				"base": map[string]any{
					"ref":  "release",
					"sha":  "2222222222222222222222222222222222222222",
					"repo": map[string]any{"id": 1001, "full_name": "acme/widgets"},
				},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/repositories/1001/pulls/100":
			mu.Lock()
			patchBodies = append(patchBodies, string(body))
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 100,
				"title":  "Updated",
				"state":  "open",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repositories/1001/issues/100/comments":
			mu.Lock()
			commentSent = true
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":   901,
				"user": map[string]any{"login": "owner"},
				"body": "ok",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	svc, _ := newTestService(t, srv, nil, [2]string{"github:pull-requests:write", "acme/widgets"})
	if _, err := svc.PRCreate(context.Background(), PRCreateInput{
		Identity: credservice.Identity{},
		Repo:     "acme/widgets",
		Title:    "Initial",
		Head:     "feature/external",
	}); err != nil {
		t.Fatalf("PRCreate: %v", err)
	}

	title := "Updated"
	if _, err := svc.PREdit(context.Background(), PREditInput{
		Identity: credservice.Identity{},
		Repo:     "acme/widgets",
		Number:   100,
		Title:    &title,
	}); err != nil {
		t.Fatalf("PREdit: %v", err)
	}
	if _, err := svc.PRComment(context.Background(), PRCommentInput{
		Identity: credservice.Identity{},
		Repo:     "acme/widgets",
		Number:   100,
		Body:     "looks good",
	}); err != nil {
		t.Fatalf("PRComment: %v", err)
	}
	mu.Lock()
	if len(patchBodies) != 1 || strings.Contains(patchBodies[0], `"base"`) || !commentSent {
		t.Fatalf("unexpected PATCH/comment state: patches=%v commentSent=%v", patchBodies, commentSent)
	}
	mu.Unlock()
}

// Regression test for re-checking the grant before every follow-up GitHub API call.
func TestMultiCallTools_StopWhenGrantRevokedMidway(t *testing.T) {
	t.Run("pr_create stops before POST when revoked during repo GET", func(t *testing.T) {
		var (
			auth       *stubAuth
			postCalled atomic.Bool
		)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodGet && r.URL.Path == "/repositories/1001" {
				auth.revoke()
				_ = json.NewEncoder(w).Encode(map[string]any{"id": 1001, "full_name": "acme/widgets", "default_branch": "main"})
				return
			}
			if r.Method == http.MethodPost && r.URL.Path == "/repositories/1001/pulls" {
				postCalled.Store(true)
				w.WriteHeader(http.StatusCreated)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		var svc *Service
		svc, auth = newTestService(t, srv, nil, [2]string{"github:pull-requests:write", "acme/widgets"})
		_, err := svc.PRCreate(context.Background(), PRCreateInput{
			Identity: credservice.Identity{},
			Repo:     "acme/widgets",
			Title:    "Fix",
			Head:     "agent/workspace/fix",
		})
		if !errors.Is(err, credservice.ErrAccessDenied) {
			t.Fatalf("PRCreate err = %v, want ErrAccessDenied", err)
		}
		if postCalled.Load() {
			t.Fatalf("POST /pulls called after grant was revoked")
		}
	})

	t.Run("issue_set_state stops before PATCH when revoked during issue GET", func(t *testing.T) {
		var (
			auth        *stubAuth
			patchCalled atomic.Bool
		)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodGet && r.URL.Path == "/repositories/1001/issues/78" {
				auth.revoke()
				_ = json.NewEncoder(w).Encode(map[string]any{"number": 78, "state": "open"})
				return
			}
			if r.Method == http.MethodPatch {
				patchCalled.Store(true)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		var svc *Service
		svc, auth = newTestService(t, srv, nil, [2]string{"github:issues:write", "acme/widgets"})
		_, err := svc.IssueSetState(context.Background(), IssueSetStateInput{
			Identity: credservice.Identity{},
			Repo:     "acme/widgets",
			Number:   78,
			State:    "closed",
		})
		if !errors.Is(err, credservice.ErrAccessDenied) {
			t.Fatalf("IssueSetState err = %v, want ErrAccessDenied", err)
		}
		if patchCalled.Load() {
			t.Fatalf("PATCH /issues/78 called after grant was revoked")
		}
	})

	t.Run("issue_comment stops before POST when revoked during issue GET", func(t *testing.T) {
		var (
			auth       *stubAuth
			postCalled atomic.Bool
		)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodGet && r.URL.Path == "/repositories/1001/issues/78" {
				auth.revoke()
				_ = json.NewEncoder(w).Encode(map[string]any{"number": 78, "state": "open"})
				return
			}
			if r.Method == http.MethodPost {
				postCalled.Store(true)
			}
			w.WriteHeader(http.StatusCreated)
		}))
		defer srv.Close()

		var svc *Service
		svc, auth = newTestService(t, srv, nil, [2]string{"github:issues:write", "acme/widgets"})
		_, err := svc.IssueComment(context.Background(), IssueCommentInput{
			Identity: credservice.Identity{},
			Repo:     "acme/widgets",
			Number:   78,
			Body:     "note",
		})
		if !errors.Is(err, credservice.ErrAccessDenied) {
			t.Fatalf("IssueComment err = %v, want ErrAccessDenied", err)
		}
		if postCalled.Load() {
			t.Fatalf("POST /issues/78/comments called after grant was revoked")
		}
	})

	t.Run("issue_view stops paging when revoked during the first page", func(t *testing.T) {
		var (
			auth           *stubAuth
			commentsCalled atomic.Bool
		)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/graphql" && testGraphRequest(r).Variables.Cursor == "" {
				auth.revoke()
				_ = json.NewEncoder(w).Encode(graphViewResponse(testGraphRequest(r), 1001))
				return
			}
			if r.URL.Path == "/graphql" {
				commentsCalled.Store(true)
			}
			_ = json.NewEncoder(w).Encode([]any{})
		}))
		defer srv.Close()

		var svc *Service
		svc, auth = newTestService(t, srv, nil, [2]string{"github:issues:read", "acme/widgets"})
		_, err := svc.IssueView(context.Background(), IssueViewInput{
			Identity:        credservice.Identity{},
			Repo:            "acme/widgets",
			Number:          78,
			IncludeComments: true,
		})
		if !errors.Is(err, credservice.ErrAccessDenied) {
			t.Fatalf("IssueView err = %v, want ErrAccessDenied", err)
		}
		if commentsCalled.Load() {
			t.Fatalf("Comment page requested after grant was revoked")
		}
	})

	t.Run("ci_log stops before redirect download when revoked during API GET", func(t *testing.T) {
		var (
			auth       *stubAuth
			blobCalled atomic.Bool
		)
		blobSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			blobCalled.Store(true)
			_, _ = w.Write([]byte("log"))
		}))
		defer blobSrv.Close()

		apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth.revoke()
			http.Redirect(w, r, blobSrv.URL+"/logs.zip", http.StatusFound)
		}))
		defer apiSrv.Close()

		var svc *Service
		svc, auth = newTestService(t, apiSrv, nil, [2]string{"github:actions:read", "acme/widgets"})
		_, err := svc.CILog(context.Background(), CILogInput{
			Identity: credservice.Identity{},
			Repo:     "acme/widgets",
			JobID:    100,
		})
		if !errors.Is(err, credservice.ErrAccessDenied) {
			t.Fatalf("CILog err = %v, want ErrAccessDenied", err)
		}
		if blobCalled.Load() {
			t.Fatalf("redirect target contacted after grant was revoked")
		}
	})

	t.Run("in-flight HTTP request cancels when auth.Done closes", func(t *testing.T) {
		var auth *stubAuth
		started := make(chan struct{})
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			close(started)
			<-r.Context().Done()
		}))
		defer srv.Close()

		var svc *Service
		svc, auth = newTestService(t, srv, nil, [2]string{"github:issues:read", "acme/widgets"})
		go func() {
			<-started
			auth.revoke()
		}()
		_, err := svc.IssueView(context.Background(), IssueViewInput{
			Identity: credservice.Identity{},
			Repo:     "acme/widgets",
			Number:   1,
		})
		if !errors.Is(err, credservice.ErrAccessDenied) {
			t.Fatalf("IssueView err = %v, want ErrAccessDenied on auth.Done close", err)
		}
	})
}

func TestBranchWithHash_PRCreateEditAndMerge(t *testing.T) {
	const (
		sha1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		sha2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)
	for _, tc := range []struct {
		name          string
		defaultBranch string
		head          string
		base          string
		explicitBase  string
		contentsGrant string
		allowedBases  []string
	}{
		{
			name:          "fix#42 as head branch",
			defaultBranch: "main",
			head:          "fix#42",
			base:          "main",
			explicitBase:  "main",
			contentsGrant: "acme/widgets@main",
			allowedBases:  []string{"main"},
		},
		{
			name:          "fix#42 as explicit base and default branch",
			defaultBranch: "fix#42",
			head:          "feature/work",
			base:          "fix#42",
			explicitBase:  "fix#42",
			contentsGrant: "acme/widgets@fix#42",
			allowedBases:  []string{"fix#42"},
		},
		{
			name:          "fix#42 as omitted base (default branch) and head",
			defaultBranch: "fix#42",
			head:          "fix#42",
			base:          "fix#42",
			explicitBase:  "",
			contentsGrant: "acme/widgets@fix#42",
			allowedBases:  []string{"fix#42"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{
				Instance:  "test-gw",
				Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
				CredentialGroups: map[string][]string{
					"all-github": {"github:* *", "github:contents:write *@*"},
				},
				Access: map[string]*config.AccessEntry{
					"all-github": {Principals: []string{"user:alice"}},
				},
				GitHub: githubpolicy.GitHubConfig{
					Token: secret.New(liveGitHubToken),
					Repos: map[string]githubpolicy.RepoPolicy{
						"acme/widgets": {AllowedBases: tc.allowedBases},
					},
				},
			}
			mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), nil, credservice.WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
				return 1001, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = mgr.Close() })
			id := enrollGitHub(t, mgr)
			grantLive(t, mgr, id,
				[2]string{"github:pull-requests:write", "acme/widgets"},
				[2]string{"github:contents:write", tc.contentsGrant},
			)

			var gotCreateHead, gotCreateBase string
			var merged atomic.Bool
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.Method + " " + r.URL.Path {
				case "GET /repositories/1001":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"id":             1001,
						"full_name":      "acme/widgets",
						"default_branch": tc.defaultBranch,
					})
				case "POST /repositories/1001/pulls":
					var body struct {
						Head string `json:"head"`
						Base string `json:"base"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Errorf("decode create body: %v", err)
					}
					gotCreateHead, gotCreateBase = body.Head, body.Base
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"number": 42,
						"title":  "Fix #42",
						"state":  "open",
						"head":   map[string]any{"ref": body.Head, "sha": sha1, "repo": map[string]any{"id": 1001, "full_name": "acme/widgets"}},
						"base":   map[string]any{"ref": body.Base, "sha": sha2, "repo": map[string]any{"id": 1001, "full_name": "acme/widgets"}},
					})
				case "GET /repositories/1001/pulls/42":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"number": 42,
						"title":  "Fix #42",
						"state":  "open",
						"head":   map[string]any{"ref": tc.head, "sha": sha1, "repo": map[string]any{"id": 1001, "full_name": "acme/widgets"}},
						"base":   map[string]any{"ref": tc.base, "sha": sha2, "repo": map[string]any{"id": 1001, "full_name": "acme/widgets"}},
					})
				case "PATCH /repositories/1001/pulls/42":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"number": 42,
						"title":  "Updated Fix #42",
						"state":  "open",
						"head":   map[string]any{"ref": tc.head, "sha": sha1, "repo": map[string]any{"id": 1001, "full_name": "acme/widgets"}},
						"base":   map[string]any{"ref": tc.base, "sha": sha2, "repo": map[string]any{"id": 1001, "full_name": "acme/widgets"}},
					})
				case "POST /graphql":
					_ = json.NewEncoder(w).Encode(graphMergeResponseWithDefault(42, 1001, tc.defaultBranch, tc.head, tc.base, sha1, false))
				case "PUT /repositories/1001/pulls/42/merge":
					merged.Store(true)
					_ = json.NewEncoder(w).Encode(ghMergeResp{Merged: true, SHA: sha2})
				default:
					t.Errorf("unexpected upstream route: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			svc := NewService(mgr, nil, WithBaseURL(srv.URL), WithHTTPClient(srv.Client()))

			created, err := svc.PRCreate(context.Background(), PRCreateInput{
				Identity: id,
				Repo:     "acme/widgets",
				Title:    "Fix #42",
				Head:     tc.head,
				Base:     tc.explicitBase,
			})
			if err != nil {
				t.Fatalf("PRCreate: %v", err)
			}
			if gotCreateHead != tc.head || gotCreateBase != tc.base || created.HeadRef != tc.head || created.BaseRef != tc.base {
				t.Fatalf("PRCreate refs = (%q -> %q), result=(%q -> %q), want (%q -> %q)",
					gotCreateHead, gotCreateBase, created.HeadRef, created.BaseRef, tc.head, tc.base)
			}

			newTitle := "Updated Fix #42"
			edited, err := svc.PREdit(context.Background(), PREditInput{
				Identity: id,
				Repo:     "acme/widgets",
				Number:   42,
				Title:    &newTitle,
			})
			if err != nil {
				t.Fatalf("PREdit: %v", err)
			}
			if edited.HeadRef != tc.head || edited.BaseRef != tc.base {
				t.Fatalf("PREdit refs = (%q -> %q), want (%q -> %q)", edited.HeadRef, edited.BaseRef, tc.head, tc.base)
			}

			mergeRes, err := svc.PRMerge(context.Background(), PRMergeInput{
				Identity:        id,
				Repo:            "acme/widgets",
				Number:          42,
				Method:          "squash",
				ExpectedHeadSHA: sha1,
			})
			if err != nil {
				t.Fatalf("PRMerge: %v", err)
			}
			if !merged.Load() || !mergeRes.Merged || mergeRes.SHA != sha2 {
				t.Fatalf("PRMerge result = %+v (merged=%v)", mergeRes, merged.Load())
			}
		})
	}
}

func TestPRAllowedNonDefaultBases(t *testing.T) {
	const (
		sha1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		sha2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)

	newFixture := func(t *testing.T, allowedBases []string, contentsGrant string, prBase, secondBase string) (*Service, credservice.Identity, *atomic.Int32, *atomic.Int32) {
		t.Helper()
		cfg := &config.Config{
			Instance:  "test-gw",
			Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
			CredentialGroups: map[string][]string{
				"all-github": {"github:* *", "github:contents:write *@*"},
			},
			Access: map[string]*config.AccessEntry{
				"all-github": {Principals: []string{"user:alice"}},
			},
			GitHub: githubpolicy.GitHubConfig{
				Token: secret.New(liveGitHubToken),
			},
		}
		if len(allowedBases) > 0 {
			cfg.GitHub.Repos = map[string]githubpolicy.RepoPolicy{
				"acme/widgets": {AllowedBases: allowedBases},
			}
		}
		mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), nil, credservice.WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
			return 1001, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = mgr.Close() })
		id := enrollGitHub(t, mgr)
		pairs := [][2]string{{"github:pull-requests:write", "acme/widgets"}}
		if contentsGrant != "" {
			pairs = append(pairs, [2]string{"github:contents:write", contentsGrant})
		}
		grantLive(t, mgr, id, pairs...)

		var creates, merges, graphReads atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.Method + " " + r.URL.Path {
			case "GET /repositories/1001":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":             1001,
					"full_name":      "acme/widgets",
					"default_branch": "main",
				})
			case "POST /repositories/1001/pulls":
				creates.Add(1)
				var body struct {
					Head string `json:"head"`
					Base string `json:"base"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Errorf("decode create body: %v", err)
				}
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number": 42,
					"title":  "Release PR",
					"state":  "open",
					"head":   map[string]any{"ref": body.Head, "sha": sha1, "repo": map[string]any{"id": 1001, "full_name": "acme/widgets"}},
					"base":   map[string]any{"ref": body.Base, "sha": sha2, "repo": map[string]any{"id": 1001, "full_name": "acme/widgets"}},
				})
			case "POST /graphql":
				n := graphReads.Add(1)
				base := prBase
				if n > 1 && secondBase != "" {
					base = secondBase
				}
				_ = json.NewEncoder(w).Encode(graphMergeResponseWithDefault(42, 1001, "main", "feature/work", base, sha1, false))
			case "PUT /repositories/1001/pulls/42/merge":
				merges.Add(1)
				_ = json.NewEncoder(w).Encode(ghMergeResp{Merged: true, SHA: sha2})
			default:
				t.Errorf("unexpected upstream route: %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)
		return NewService(mgr, nil, WithBaseURL(srv.URL), WithHTTPClient(srv.Client())), id, &creates, &merges
	}

	t.Run("unset_allowed_bases_create_and_merge_non_default_succeed", func(t *testing.T) {
		svc, id, creates, merges := newFixture(t, nil, "acme/widgets@release", "release", "release")
		created, err := svc.PRCreate(context.Background(), PRCreateInput{
			Identity: id,
			Repo:     "acme/widgets",
			Title:    "Release PR",
			Head:     "feature/work",
			Base:     "release",
		})
		if err != nil {
			t.Fatalf("PRCreate(--base release, unset allowed_bases): %v", err)
		}
		if created.BaseRef != "release" || creates.Load() != 1 {
			t.Fatalf("PRCreate = %+v (creates=%d), want base release", created, creates.Load())
		}

		merged, err := svc.PRMerge(context.Background(), PRMergeInput{
			Identity:        id,
			Repo:            "acme/widgets",
			Number:          42,
			Method:          "squash",
			ExpectedHeadSHA: sha1,
		})
		if err != nil {
			t.Fatalf("PRMerge(release, unset allowed_bases): %v", err)
		}
		if !merged.Merged || merged.SHA != sha2 || merges.Load() != 1 {
			t.Fatalf("PRMerge = %+v (merges=%d)", merged, merges.Load())
		}
	})

	t.Run("unset_allowed_bases_merge_without_contents_write_denied", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			contentsGrant string
		}{
			{name: "no_contents_write", contentsGrant: ""},
			{name: "contents_write_on_default_only", contentsGrant: "acme/widgets@main"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				svc, id, _, merges := newFixture(t, nil, tc.contentsGrant, "release", "release")
				_, err := svc.PRMerge(context.Background(), PRMergeInput{
					Identity:        id,
					Repo:            "acme/widgets",
					Number:          42,
					Method:          "squash",
					ExpectedHeadSHA: sha1,
				})
				if !errors.Is(err, credservice.ErrAccessDenied) {
					t.Fatalf("PRMerge(release, unset allowed_bases) = %v, want ErrAccessDenied", err)
				}
				var grantErr *credservice.MissingGrantError
				if !errors.As(err, &grantErr) || grantErr.Pair.Target.String() != "acme/widgets@release" {
					t.Fatalf("PRMerge err = %v, want *MissingGrantError for acme/widgets@release", err)
				}
				if merges.Load() != 0 {
					t.Fatalf("expected 0 merges, got %d", merges.Load())
				}
			})
		}
	})

	t.Run("create_and_merge_into_allowed_non_default_base", func(t *testing.T) {
		svc, id, creates, merges := newFixture(t, []string{"release"}, "acme/widgets@release", "release", "release")
		created, err := svc.PRCreate(context.Background(), PRCreateInput{
			Identity: id,
			Repo:     "acme/widgets",
			Title:    "Release PR",
			Head:     "feature/work",
			Base:     "release",
		})
		if err != nil {
			t.Fatalf("PRCreate(--base release): %v", err)
		}
		if created.BaseRef != "release" || creates.Load() != 1 {
			t.Fatalf("PRCreate = %+v (creates=%d), want base release", created, creates.Load())
		}

		merged, err := svc.PRMerge(context.Background(), PRMergeInput{
			Identity:        id,
			Repo:            "acme/widgets",
			Number:          42,
			Method:          "squash",
			ExpectedHeadSHA: sha1,
		})
		if err != nil {
			t.Fatalf("PRMerge(release): %v", err)
		}
		if !merged.Merged || merged.SHA != sha2 || merges.Load() != 1 {
			t.Fatalf("PRMerge = %+v (merges=%d)", merged, merges.Load())
		}
	})

	t.Run("create_omitted_base_uses_default_and_checks_allowed_bases", func(t *testing.T) {
		svc, id, creates, _ := newFixture(t, []string{"release"}, "acme/widgets@release", "release", "release")
		_, err := svc.PRCreate(context.Background(), PRCreateInput{
			Identity: id,
			Repo:     "acme/widgets",
			Title:    "Default base PR",
			Head:     "feature/work",
		})
		if !errors.Is(err, ErrPolicyDenied) {
			t.Fatalf("PRCreate(omitted base with allowed_bases=[release]) = %v, want ErrPolicyDenied", err)
		}
		if creates.Load() != 0 {
			t.Fatalf("expected no upstream PR creation, got %d", creates.Load())
		}
	})

	t.Run("create_and_merge_base_not_in_allowed_bases_denied", func(t *testing.T) {
		svc, id, creates, merges := newFixture(t, []string{"release"}, "acme/widgets@main", "main", "main")
		_, err := svc.PRCreate(context.Background(), PRCreateInput{
			Identity: id,
			Repo:     "acme/widgets",
			Title:    "Disallowed base PR",
			Head:     "feature/work",
			Base:     "main",
		})
		if !errors.Is(err, ErrPolicyDenied) {
			t.Fatalf("PRCreate(--base main) = %v, want ErrPolicyDenied", err)
		}
		// The refusal names the bases policy allows.
		want := `Base branch "main" is not allowed for acme/widgets; allowed bases: release. Ask the human to allow another base.`
		if p := githubProblem(err, githubpolicy.PermPullRequestsWrite, "acme/widgets", "invalid"); p.Code != errcode.PermissionDenied || p.Message != want {
			t.Fatalf("base refusal = %+v, want message %q", p, want)
		}
		if _, err := svc.PRMerge(context.Background(), PRMergeInput{
			Identity:        id,
			Repo:            "acme/widgets",
			Number:          42,
			Method:          "squash",
			ExpectedHeadSHA: sha1,
		}); !errors.Is(err, ErrPolicyDenied) {
			t.Fatalf("PRMerge(main) = %v, want ErrPolicyDenied", err)
		}
		if creates.Load() != 0 || merges.Load() != 0 {
			t.Fatalf("expected 0 creates and 0 merges, got %d/%d", creates.Load(), merges.Load())
		}
	})

	t.Run("merge_into_allowed_base_without_contents_write_denied", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			contentsGrant string
		}{
			{name: "no_contents_write", contentsGrant: ""},
			{name: "contents_write_on_different_branch", contentsGrant: "acme/widgets@main"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				svc, id, _, merges := newFixture(t, []string{"release"}, tc.contentsGrant, "release", "release")
				_, err := svc.PRMerge(context.Background(), PRMergeInput{
					Identity:        id,
					Repo:            "acme/widgets",
					Number:          42,
					Method:          "squash",
					ExpectedHeadSHA: sha1,
				})
				if !errors.Is(err, credservice.ErrAccessDenied) {
					t.Fatalf("PRMerge = %v, want ErrAccessDenied", err)
				}
				var grantErr *credservice.MissingGrantError
				if !errors.As(err, &grantErr) || grantErr.Pair.Target.String() != "acme/widgets@release" {
					t.Fatalf("PRMerge err = %v, want *MissingGrantError for acme/widgets@release", err)
				}
				if merges.Load() != 0 {
					t.Fatalf("expected 0 merges, got %d", merges.Load())
				}
			})
		}
	})

	t.Run("merge_refuses_retarget_between_check_and_merge", func(t *testing.T) {
		svc, id, _, merges := newFixture(t, []string{"release", "release-2"}, "acme/widgets@*", "release", "release-2")
		_, err := svc.PRMerge(context.Background(), PRMergeInput{
			Identity:        id,
			Repo:            "acme/widgets",
			Number:          42,
			Method:          "squash",
			ExpectedHeadSHA: sha1,
		})
		if !errors.Is(err, errBaseChanged) {
			t.Fatalf("PRMerge(retargeted release -> release-2) = %v, want errBaseChanged", err)
		}
		if merges.Load() != 0 {
			t.Fatalf("expected 0 merges, got %d", merges.Load())
		}
	})
}

func TestPRCreateWrapsTypedRefErrors(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected upstream request: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	svc, _ := newTestService(t, srv, nil, [2]string{"github:pull-requests:write", "acme/widgets"})
	for _, tc := range []struct {
		name         string
		head         string
		base         string
		wantReason   githubpolicy.RefNameReason
		wantValue    string
		wantReserved bool
	}{
		{
			name:         "reserved_head_HEAD",
			head:         "HEAD",
			wantReason:   githubpolicy.RefNameReserved,
			wantValue:    "HEAD",
			wantReserved: true,
		},
		{
			name:         "reserved_base_leading_dash",
			head:         "feature/ok",
			base:         "-main",
			wantReason:   githubpolicy.RefNameReserved,
			wantValue:    "-main",
			wantReserved: true,
		},
		{
			name:       "invalid_head_double_dot",
			head:       "foo..bar",
			wantReason: githubpolicy.RefNameDoubleDot,
			wantValue:  "foo..bar",
		},
		{
			name:       "invalid_base_lock_suffix",
			head:       "feature/ok",
			base:       "release.lock",
			wantReason: githubpolicy.RefNameLockSuffix,
			wantValue:  "release.lock",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := svc.PRCreate(context.Background(), PRCreateInput{
				Repo:  "acme/widgets",
				Title: "Test PR",
				Head:  tc.head,
				Base:  tc.base,
			})
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("PRCreate err = %v, want errors.Is(ErrInvalidInput)", err)
			}
			if !errors.Is(err, githubpolicy.ErrInvalidRefName) {
				t.Fatalf("PRCreate err = %v, want errors.Is(ErrInvalidRefName)", err)
			}
			if got := errors.Is(err, githubpolicy.ErrReservedBranchName); got != tc.wantReserved {
				t.Fatalf("PRCreate err = %v, errors.Is(ErrReservedBranchName) = %v, want %v", err, got, tc.wantReserved)
			}
			var refErr *githubpolicy.RefNameError
			if !errors.As(err, &refErr) {
				t.Fatalf("PRCreate err = %v, want errors.As(*githubpolicy.RefNameError)", err)
			}
			if refErr.Kind != githubpolicy.RefKindBranch || refErr.Reason != tc.wantReason || refErr.Value != tc.wantValue {
				t.Fatalf("RefNameError = %+v, want {Kind:branch Reason:%s Value:%q}", refErr, tc.wantReason, tc.wantValue)
			}
		})
	}
}

func TestRejectsNonUTF8JSONBranchValues(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected upstream request: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	svc, _ := newTestService(t, srv, nil,
		[2]string{"github:pull-requests:write", "acme/widgets"},
		[2]string{"github:actions:read", "acme/widgets"},
		[2]string{"github:contents:read", "acme/widgets"},
	)

	const raw = "work-\xff"
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"pr_create_head", func() error {
			_, err := svc.PRCreate(context.Background(), PRCreateInput{Repo: "acme/widgets", Title: "T", Head: raw})
			return err
		}},
		{"pr_create_base", func() error {
			_, err := svc.PRCreate(context.Background(), PRCreateInput{Repo: "acme/widgets", Title: "T", Head: "feat", Base: raw})
			return err
		}},
		{"pr_list_head", func() error {
			_, err := svc.PRList(context.Background(), credservice.Identity{}, api.PRListInput{Repo: "acme/widgets", Head: raw})
			return err
		}},
		{"pr_list_base", func() error {
			_, err := svc.PRList(context.Background(), credservice.Identity{}, api.PRListInput{Repo: "acme/widgets", Base: raw})
			return err
		}},
		{"ci_runs_branch", func() error {
			_, err := svc.CIRuns(context.Background(), CIRunsInput{Repo: "acme/widgets", Branch: raw})
			return err
		}},
		{"repo_view_branch", func() error {
			_, err := svc.RepoView(context.Background(), credservice.Identity{}, api.RepoViewInput{Repo: "acme/widgets", IncludeReadme: true, Branch: raw})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("%s err = %v, want errors.Is(ErrInvalidInput)", tc.name, err)
			}
			if !errors.Is(err, githubpolicy.ErrInvalidRefName) {
				t.Fatalf("%s err = %v, want errors.Is(ErrInvalidRefName)", tc.name, err)
			}
			var refErr *githubpolicy.RefNameError
			if !errors.As(err, &refErr) || refErr.Kind != githubpolicy.RefKindBranch || refErr.Reason != githubpolicy.RefNameInvalidUTF8 || refErr.Value != raw {
				t.Fatalf("%s RefNameError = %+v, want {Kind:branch Reason:invalid_utf8 Value:%q}", tc.name, refErr, raw)
			}
		})
	}
}

func TestBranchNamesPreservedByteForByte(t *testing.T) {
	const (
		sha1      = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		sha2      = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		nbspBase  = "release\u00a0"
		plainBase = "release"
	)

	newFixture := func(t *testing.T, allowedBases []string, contentsGrant, initialBase, secondBase string) (*Service, credservice.Identity, *string, *atomic.Int32) {
		t.Helper()
		cfg := &config.Config{
			Instance:  "test-gw",
			Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
			CredentialGroups: map[string][]string{
				"all-github": {"github:* *", "github:contents:write *@*"},
			},
			Access: map[string]*config.AccessEntry{
				"all-github": {Principals: []string{"user:alice"}},
			},
			GitHub: githubpolicy.GitHubConfig{
				Token: secret.New(liveGitHubToken),
			},
		}
		if len(allowedBases) > 0 {
			cfg.GitHub.Repos = map[string]githubpolicy.RepoPolicy{
				"acme/widgets": {AllowedBases: allowedBases},
			}
		}
		mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), nil, credservice.WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
			return 1001, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = mgr.Close() })
		id := enrollGitHub(t, mgr)
		pairs := [][2]string{{"github:pull-requests:write", "acme/widgets"}}
		if contentsGrant != "" {
			pairs = append(pairs, [2]string{"github:contents:write", contentsGrant})
		}
		grantLive(t, mgr, id, pairs...)

		var sentBase string
		var graphReads, merges atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.Method + " " + r.URL.Path {
			case "GET /repositories/1001":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":             1001,
					"full_name":      "acme/widgets",
					"default_branch": nbspBase,
				})
			case "POST /repositories/1001/pulls":
				var body struct {
					Head string `json:"head"`
					Base string `json:"base"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Errorf("decode create body: %v", err)
				}
				sentBase = body.Base
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number": 42,
					"title":  "NBSP PR",
					"state":  "open",
					"head":   map[string]any{"ref": body.Head, "sha": sha1, "repo": map[string]any{"id": 1001, "full_name": "acme/widgets"}},
					"base":   map[string]any{"ref": body.Base, "sha": sha2, "repo": map[string]any{"id": 1001, "full_name": "acme/widgets"}},
				})
			case "POST /graphql":
				n := graphReads.Add(1)
				base := initialBase
				if n > 1 && secondBase != "" {
					base = secondBase
				}
				_ = json.NewEncoder(w).Encode(graphMergeResponseWithDefault(42, 1001, nbspBase, "feature/work", base, sha1, false))
			case "PUT /repositories/1001/pulls/42/merge":
				merges.Add(1)
				_ = json.NewEncoder(w).Encode(ghMergeResp{Merged: true, SHA: sha2})
			default:
				t.Errorf("unexpected upstream route: %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)
		return NewService(mgr, nil, WithBaseURL(srv.URL), WithHTTPClient(srv.Client())), id, &sentBase, &merges
	}

	t.Run("create_and_merge_preserve_trailing_nbsp", func(t *testing.T) {
		svc, id, sentBase, merges := newFixture(t, nil, "acme/widgets@"+nbspBase, nbspBase, nbspBase)
		created, err := svc.PRCreate(context.Background(), PRCreateInput{
			Identity: id,
			Repo:     "acme/widgets",
			Title:    "NBSP PR",
			Head:     "feature/work",
		})
		if err != nil {
			t.Fatalf("PRCreate: %v", err)
		}
		if *sentBase != nbspBase || created.BaseRef != nbspBase {
			t.Fatalf("PRCreate base = sent:%q result:%q, want %q", *sentBase, created.BaseRef, nbspBase)
		}

		res, err := svc.PRMerge(context.Background(), PRMergeInput{
			Identity:        id,
			Repo:            "acme/widgets",
			Number:          42,
			Method:          "squash",
			ExpectedHeadSHA: sha1,
		})
		if err != nil {
			t.Fatalf("PRMerge: %v", err)
		}
		if !res.Merged || merges.Load() != 1 {
			t.Fatalf("PRMerge = %+v (merges=%d)", res, merges.Load())
		}
	})

	t.Run("create_does_not_trim_default_to_match_allowed_bases", func(t *testing.T) {
		svc, id, _, _ := newFixture(t, []string{plainBase}, "acme/widgets@"+plainBase, nbspBase, nbspBase)
		if _, err := svc.PRCreate(context.Background(), PRCreateInput{
			Identity: id,
			Repo:     "acme/widgets",
			Title:    "NBSP PR",
			Head:     "feature/work",
		}); !errors.Is(err, ErrPolicyDenied) {
			t.Fatalf("PRCreate(default=%q, allowed_bases=[%q]) = %v, want ErrPolicyDenied", nbspBase, plainBase, err)
		}
	})

	t.Run("merge_grant_check_distinguishes_trailing_nbsp", func(t *testing.T) {
		svc, id, _, merges := newFixture(t, nil, "acme/widgets@"+plainBase, nbspBase, nbspBase)
		_, err := svc.PRMerge(context.Background(), PRMergeInput{
			Identity:        id,
			Repo:            "acme/widgets",
			Number:          42,
			Method:          "squash",
			ExpectedHeadSHA: sha1,
		})
		if !errors.Is(err, credservice.ErrAccessDenied) {
			t.Fatalf("PRMerge(grant=%q, base=%q) = %v, want ErrAccessDenied", plainBase, nbspBase, err)
		}
		var grantErr *credservice.MissingGrantError
		if !errors.As(err, &grantErr) || grantErr.Pair.Target.String() != "acme/widgets@"+nbspBase {
			t.Fatalf("PRMerge err = %v, want *MissingGrantError for %q", err, "acme/widgets@"+nbspBase)
		}
		if merges.Load() != 0 {
			t.Fatalf("expected 0 merges, got %d", merges.Load())
		}
	})

	t.Run("merge_guard_detects_retarget_dropping_nbsp", func(t *testing.T) {
		svc, id, _, merges := newFixture(t, nil, "acme/widgets@*", nbspBase, plainBase)
		_, err := svc.PRMerge(context.Background(), PRMergeInput{
			Identity:        id,
			Repo:            "acme/widgets",
			Number:          42,
			Method:          "squash",
			ExpectedHeadSHA: sha1,
		})
		if !errors.Is(err, errBaseChanged) {
			t.Fatalf("PRMerge(retargeted %q -> %q) = %v, want errBaseChanged", nbspBase, plainBase, err)
		}
		if merges.Load() != 0 {
			t.Fatalf("expected 0 merges, got %d", merges.Load())
		}
	})
}

func TestGitHubResponsesRejectInvalidUTF8AndUnpairedSurrogates(t *testing.T) {
	const sha1 = "1111111111111111111111111111111111111111"

	cases := []struct {
		name      string
		rawBranch string
	}{
		{name: "raw_invalid_utf8", rawBranch: "main\xff"},
		{name: "unpaired_surrogate", rawBranch: `\ud800`},
	}

	for _, tc := range cases {
		t.Run("pr_create_default_branch_"+tc.name, func(t *testing.T) {
			cfg := &config.Config{
				Instance:  "test-gw",
				Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
				CredentialGroups: map[string][]string{
					"all-github": {"github:* *", "github:contents:write *@*"},
				},
				Access: map[string]*config.AccessEntry{
					"all-github": {Principals: []string{"user:alice"}},
				},
				GitHub: githubpolicy.GitHubConfig{
					Token: secret.New(liveGitHubToken),
				},
			}
			mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), nil, credservice.WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
				return 1001, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = mgr.Close() })
			id := enrollGitHub(t, mgr)
			grantLive(t, mgr, id, [2]string{"github:pull-requests:write", "acme/widgets"})

			var writes atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.Method + " " + r.URL.Path {
				case "GET /repositories/1001":
					_, _ = w.Write([]byte(`{"id":1001,"full_name":"acme/widgets","default_branch":"` + tc.rawBranch + `"}`))
				case "POST /repositories/1001/pulls":
					writes.Add(1)
					http.Error(w, "unexpected write", http.StatusInternalServerError)
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)

			svc := NewService(mgr, nil, WithBaseURL(srv.URL), WithHTTPClient(srv.Client()))
			_, err = svc.PRCreate(context.Background(), PRCreateInput{
				Identity: id,
				Repo:     "acme/widgets",
				Title:    "Strict JSON PR",
				Head:     "feature/work",
			})
			if !errors.Is(err, ErrUpstream) {
				t.Fatalf("PRCreate(%s) = %v, want ErrUpstream", tc.name, err)
			}
			var synErr *jsontext.SyntacticError
			if !errors.As(err, &synErr) {
				t.Fatalf("PRCreate(%s) = %v, want *jsontext.SyntacticError", tc.name, err)
			}
			if writes.Load() != 0 {
				t.Fatalf("expected 0 API writes, got %d", writes.Load())
			}
		})

		t.Run("pr_merge_baseRefName_"+tc.name, func(t *testing.T) {
			cfg := &config.Config{
				Instance:  "test-gw",
				Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
				CredentialGroups: map[string][]string{
					"all-github": {"github:* *", "github:contents:write *@*"},
				},
				Access: map[string]*config.AccessEntry{
					"all-github": {Principals: []string{"user:alice"}},
				},
				GitHub: githubpolicy.GitHubConfig{
					Token: secret.New(liveGitHubToken),
				},
			}
			mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), nil, credservice.WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
				return 1001, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = mgr.Close() })
			id := enrollGitHub(t, mgr)
			grantLive(t, mgr, id,
				[2]string{"github:pull-requests:write", "acme/widgets"},
				[2]string{"github:contents:write", "acme/widgets@*"},
			)

			var writes atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.Method + " " + r.URL.Path {
				case "POST /graphql":
					_, _ = w.Write([]byte(`{"data":{"repository":{"databaseId":"1001","nameWithOwner":"acme/widgets","item":{"number":42,"baseRefName":"` + tc.rawBranch + `","headRefName":"feature/work","headRefOid":"` + sha1 + `","isInMergeQueue":false,"isMergeQueueEnabled":false,"baseRepository":{"databaseId":"1001"},"headRepository":{"databaseId":"1001"}}}}}`))
				case "PUT /repositories/1001/pulls/42/merge":
					writes.Add(1)
					http.Error(w, "unexpected write", http.StatusInternalServerError)
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)

			svc := NewService(mgr, nil, WithBaseURL(srv.URL), WithHTTPClient(srv.Client()))
			_, err = svc.PRMerge(context.Background(), PRMergeInput{
				Identity:        id,
				Repo:            "acme/widgets",
				Number:          42,
				Method:          "squash",
				ExpectedHeadSHA: sha1,
			})
			if !errors.Is(err, ErrUpstream) {
				t.Fatalf("PRMerge(%s) = %v, want ErrUpstream", tc.name, err)
			}
			var synErr *jsontext.SyntacticError
			if !errors.As(err, &synErr) {
				t.Fatalf("PRMerge(%s) = %v, want *jsontext.SyntacticError", tc.name, err)
			}
			if writes.Load() != 0 {
				t.Fatalf("expected 0 API writes, got %d", writes.Load())
			}
		})
	}
}

func TestOutgoingRequestDistinguishesUTF8FromInvalidJSON(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"number":7,"title":"Valid","state":"open","html_url":"https://github.com/acme/widgets/issues/7"}`))
	}))
	t.Cleanup(srv.Close)

	svc, _ := newTestService(t, srv, nil, [2]string{"github:issues:write", "acme/widgets"})

	t.Run("issue_create_invalid_utf8_body", func(t *testing.T) {
		before := hits.Load()
		_, err := svc.IssueCreate(context.Background(), IssueCreateInput{
			Repo:  "acme/widgets",
			Title: "Valid title",
			Body:  "bad\xffbody",
		})
		if !errors.Is(err, ErrInvalidUTF8) {
			t.Fatalf("IssueCreate(invalid UTF-8 body) = %v, want ErrInvalidUTF8", err)
		}
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("IssueCreate(invalid UTF-8 body) = %v, want ErrInvalidInput", err)
		}
		if errors.Is(err, ErrInvalidJSON) {
			t.Fatalf("IssueCreate(invalid UTF-8 body) unexpectedly matched ErrInvalidJSON: %v", err)
		}
		if hits.Load() != before {
			t.Fatalf("expected 0 upstream requests, got %d", hits.Load()-before)
		}
	})

	t.Run("issue_create_invalid_utf8_title", func(t *testing.T) {
		before := hits.Load()
		_, err := svc.IssueCreate(context.Background(), IssueCreateInput{
			Repo:  "acme/widgets",
			Title: "bad\xfftitle",
			Body:  "ok",
		})
		if !errors.Is(err, ErrInvalidUTF8) {
			t.Fatalf("IssueCreate(invalid UTF-8 title) = %v, want ErrInvalidUTF8", err)
		}
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("IssueCreate(invalid UTF-8 title) = %v, want ErrInvalidInput", err)
		}
		if errors.Is(err, ErrInvalidJSON) {
			t.Fatalf("IssueCreate(invalid UTF-8 title) unexpectedly matched ErrInvalidJSON: %v", err)
		}
		if hits.Load() != before {
			t.Fatalf("expected 0 upstream requests, got %d", hits.Load()-before)
		}
	})

	t.Run("issue_create_valid_utf8", func(t *testing.T) {
		before := hits.Load()
		out, err := svc.IssueCreate(context.Background(), IssueCreateInput{
			Repo:  "acme/widgets",
			Title: "Valid",
			Body:  "hello — 世界",
		})
		if err != nil {
			t.Fatalf("IssueCreate(valid UTF-8) = %v, want nil", err)
		}
		if out == nil || out.Number != 7 {
			t.Fatalf("IssueCreate(valid UTF-8) = %+v, want issue #7", out)
		}
		if hits.Load() != before+1 {
			t.Fatalf("expected 1 upstream request, got %d", hits.Load()-before)
		}
	})

	auth := &credservice.AuthorizationResult{
		SessionID: "sess-1",
		GrantID:   "grant-1",
		RepoID:    1001,
		ExpiresAt: time.Now().Add(time.Hour),
	}

	for _, tc := range []struct {
		name string
		body any
	}{
		{name: "duplicate_keys_raw_message", body: json.RawMessage(`{"a":1,"a":2}`)},
		{name: "duplicate_keys_jsontext_value", body: jsontext.Value(`{"a":1,"a":2}`)},
		{name: "duplicate_keys_nested_map", body: map[string]any{"body": json.RawMessage(`{"a":1,"a":2}`)}},
		{name: "truncated_raw_message", body: json.RawMessage(`{`)},
	} {
		t.Run("dojson_"+tc.name, func(t *testing.T) {
			before := hits.Load()
			_, err := svc.doJSON(context.Background(), auth, "issue_create", "acme", "widgets",
				http.MethodPost, []string{"repositories", "1001", "issues"}, nil, tc.body, nil)
			if !errors.Is(err, ErrInvalidJSON) {
				t.Fatalf("doJSON(%s) = %v, want ErrInvalidJSON", tc.name, err)
			}
			if errors.Is(err, ErrInvalidUTF8) {
				t.Fatalf("doJSON(%s) misclassified ASCII syntax error as ErrInvalidUTF8: %v", tc.name, err)
			}
			if errors.Is(err, ErrInvalidInput) {
				t.Fatalf("doJSON(%s) unexpectedly matched ErrInvalidInput: %v", tc.name, err)
			}
			if strings.Contains(err.Error(), "invalid UTF-8") {
				t.Fatalf("doJSON(%s) emitted UTF-8 diagnostic for ASCII JSON syntax error: %v", tc.name, err)
			}
			var synErr *jsontext.SyntacticError
			if !errors.As(err, &synErr) {
				t.Fatalf("doJSON(%s) = %v, want wrapped *jsontext.SyntacticError", tc.name, err)
			}
			if hits.Load() != before {
				t.Fatalf("expected 0 upstream requests, got %d", hits.Load()-before)
			}
		})
	}

	for _, tc := range []struct {
		name string
		body any
	}{
		{name: "invalid_utf8_raw_message", body: json.RawMessage("\"bad\xff\"")},
		{name: "invalid_utf8_jsontext_value", body: jsontext.Value("\"bad\xff\"")},
		{name: "invalid_utf8_nested_raw_message", body: map[string]any{"body": json.RawMessage("\"bad\xff\"")}},
	} {
		t.Run("dojson_"+tc.name, func(t *testing.T) {
			before := hits.Load()
			_, err := svc.doJSON(context.Background(), auth, "issue_create", "acme", "widgets",
				http.MethodPost, []string{"repositories", "1001", "issues"}, nil, tc.body, nil)
			if !errors.Is(err, ErrInvalidUTF8) {
				t.Fatalf("doJSON(%s) = %v, want ErrInvalidUTF8", tc.name, err)
			}
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("doJSON(%s) = %v, want ErrInvalidInput", tc.name, err)
			}
			if errors.Is(err, ErrInvalidJSON) {
				t.Fatalf("doJSON(%s) unexpectedly matched ErrInvalidJSON: %v", tc.name, err)
			}
			if hits.Load() != before {
				t.Fatalf("expected 0 upstream requests, got %d", hits.Load()-before)
			}
		})
	}

	t.Run("dojson_unmarshalable_type", func(t *testing.T) {
		before := hits.Load()
		_, err := svc.doJSON(context.Background(), auth, "issue_create", "acme", "widgets",
			http.MethodPost, []string{"repositories", "1001", "issues"}, nil, make(chan int), nil)
		if !errors.Is(err, ErrInvalidJSON) {
			t.Fatalf("doJSON(chan) = %v, want ErrInvalidJSON", err)
		}
		if errors.Is(err, ErrInvalidUTF8) {
			t.Fatalf("doJSON(chan) unexpectedly matched ErrInvalidUTF8: %v", err)
		}
		if hits.Load() != before {
			t.Fatalf("expected 0 upstream requests, got %d", hits.Load()-before)
		}
	})
}
