package github

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

type stubAuth struct {
	mu        sync.Mutex
	locked    bool
	revoked   bool
	done      chan struct{}
	sessionID string
	grantID   string
	pairs     []grants.Pair
	cfg       *config.Config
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

func (s *stubAuth) Authorize(_ context.Context, _, _ string, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked {
		return nil, credservice.ErrAccessDenied
	}
	for _, held := range s.pairs {
		if grants.Covers(held, pair) {
			return &credservice.AuthorizationResult{
				SessionID: s.sessionID,
				GrantID:   s.grantID,
				ExpiresAt: time.Now().Add(time.Hour),
				Done:      s.done,
			}, nil
		}
	}
	return nil, credservice.ErrAccessDenied
}

func (s *stubAuth) Capabilities(_ context.Context, _, _ string) (*credservice.CapabilitiesResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var live []credservice.GrantView
	if !s.revoked {
		live = []credservice.GrantView{{ID: s.grantID, Pairs: s.pairs}}
	}
	return &credservice.CapabilitiesResult{
		BranchPrefix: "agent/" + s.sessionID + "/",
		LiveGrants:   live,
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

	blobSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("blob redirect target received Authorization header: %q", got)
		}
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(zipBomb)
	}))
	defer blobSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, blobSrv.URL+"/logs.zip?sig=secret-sas-sig", http.StatusFound)
	}))
	defer apiSrv.Close()

	readPair, _ := grants.ParsePair("github:read", "acme/widgets", nil)
	auth := &stubAuth{
		sessionID: "sess1234",
		grantID:   "grant5678",
		pairs:     []grants.Pair{readPair},
		cfg: &config.Config{
			GitHub: githubpolicy.GitHubConfig{Token: testToken},
		},
	}

	// 1. Expanded limit exceeded (compressed fits, expanded does not).
	svcExpanded := NewService(auth, auditlog.New(&bytes.Buffer{}, 20),
		WithBaseURL(apiSrv.URL),
		WithAllowInsecureHTTP(),
		WithLogLimits(4096, 1024, 512),
	)
	if _, err := svcExpanded.CILog(context.Background(), CILogInput{
		SessionKey: "gws_test",
		Repo:       "acme/widgets",
		RunID:      100,
	}); err == nil || !strings.Contains(err.Error(), "expanded size limit") {
		t.Fatalf("expected expanded size limit error, got: %v", err)
	}

	// 2. Compressed limit exceeded.
	svcCompressed := NewService(auth, auditlog.New(&bytes.Buffer{}, 20),
		WithBaseURL(apiSrv.URL),
		WithAllowInsecureHTTP(),
		WithLogLimits(64, 65536, 512),
	)
	if _, err := svcCompressed.CILog(context.Background(), CILogInput{
		SessionKey: "gws_test",
		Repo:       "acme/widgets",
		RunID:      100,
	}); err == nil || !strings.Contains(err.Error(), "compressed size limit") {
		t.Fatalf("expected compressed size limit error, got: %v", err)
	}

	// 3. Within limits: selects failed job and truncates excerpt to maxExcerpt.
	svcOK := NewService(auth, auditlog.New(&bytes.Buffer{}, 20),
		WithBaseURL(apiSrv.URL),
		WithAllowInsecureHTTP(),
		WithLogLimits(65536, 65536, 128),
	)
	res, err := svcOK.CILog(context.Background(), CILogInput{
		SessionKey: "gws_test",
		Repo:       "acme/widgets",
		RunID:      100,
	})
	if err != nil {
		t.Fatalf("CILog within limits failed: %v", err)
	}
	if !res.Truncated || len(res.Excerpt) > 128 || !strings.Contains(res.Excerpt, "##[error] boom") {
		t.Fatalf("unexpected excerpt result: %+v", res)
	}
}

func TestCILog_SelectsFailedJobFromZip(t *testing.T) {
	z := makeZip(t, map[string]string{
		"0_lint.txt":  "lint ok\n",
		"1_test.txt":  "running tests\n--- FAIL: TestWidget (0.01s)\n    widget_test.go:42: expected 2, got 3\n",
		"2_build.txt": "build ok\n",
	})
	jobName, excerpt, truncated, err := extractFailedLogExcerpt(z, DefaultMaxExpandedLogBytes, DefaultMaxLogExcerptBytes)
	if err != nil {
		t.Fatalf("extractFailedLogExcerpt: %v", err)
	}
	if jobName != "1_test.txt" || truncated || !strings.Contains(excerpt, "TestWidget") || strings.Contains(excerpt, "lint ok") {
		t.Fatalf("unexpected failed job selection: job=%q truncated=%v excerpt=%q", jobName, truncated, excerpt)
	}
}

func TestCIRerun_RefusesForbiddenTriggers(t *testing.T) {
	cases := []struct {
		name string
		run  ghWorkflowRun
	}{
		{"workflow_dispatch", ghWorkflowRun{ID: 1, Event: "workflow_dispatch", HeadBranch: "main"}},
		{"schedule", ghWorkflowRun{ID: 2, Event: "schedule", HeadBranch: "main"}},
		{"release", ghWorkflowRun{ID: 3, Event: "release", HeadBranch: "main"}},
		{"tag event", ghWorkflowRun{ID: 4, Event: "tag", HeadBranch: "v1.0.0"}},
		{"tag ref_type", ghWorkflowRun{ID: 5, Event: "push", RefType: "tag", HeadBranch: "v1.0.0"}},
		{"refs/tags prefix", ghWorkflowRun{ID: 6, Event: "push", HeadBranch: "refs/tags/v1.0.0"}},
		{"no branch or pr", ghWorkflowRun{ID: 7, Event: "push"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rerunCalled := false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/rerun") {
					rerunCalled = true
					w.WriteHeader(http.StatusCreated)
					return
				}
				_ = json.NewEncoder(w).Encode(tc.run)
			}))
			defer srv.Close()

			pair, _ := grants.ParsePair("github:ci-rerun", "acme/widgets", nil)
			auth := &stubAuth{
				sessionID: "sess1234",
				grantID:   "grant5678",
				pairs:     []grants.Pair{pair},
				cfg:       &config.Config{GitHub: githubpolicy.GitHubConfig{Token: "ghp_secret"}},
			}
			svc := NewService(auth, auditlog.New(&bytes.Buffer{}, 20),
				WithBaseURL(srv.URL),
				WithAllowInsecureHTTP(),
			)
			_, err := svc.CIRerun(context.Background(), CIRerunInput{
				SessionKey: "gws_test",
				Repo:       "acme/widgets",
				RunID:      tc.run.ID,
			})
			if !errors.Is(err, ErrPolicyDenied) {
				t.Fatalf("expected ErrPolicyDenied for %s, got: %v", tc.name, err)
			}
			if rerunCalled {
				t.Fatalf("POST /rerun was called despite forbidden trigger %s", tc.name)
			}
		})
	}
}

func TestReadTool_BlocksUnexpectedRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.example.com/steal", http.StatusFound)
	}))
	defer srv.Close()

	pair, _ := grants.ParsePair("github:read", "acme/widgets", nil)
	auth := &stubAuth{
		sessionID: "sess1234",
		grantID:   "grant5678",
		pairs:     []grants.Pair{pair},
		cfg:       &config.Config{GitHub: githubpolicy.GitHubConfig{Token: "ghp_secret"}},
	}
	svc := NewService(auth, auditlog.New(&bytes.Buffer{}, 20),
		WithBaseURL(srv.URL),
		WithAllowInsecureHTTP(),
	)
	_, err := svc.IssueView(context.Background(), IssueViewInput{
		SessionKey: "gws_test",
		Repo:       "acme/widgets",
		Number:     1,
	})
	if !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("expected ErrRedirectBlocked, got: %v", err)
	}
}

func TestBaseURL_RequiresHTTPSByDefault(t *testing.T) {
	pair, _ := grants.ParsePair("github:read", "acme/widgets", nil)
	auth := &stubAuth{
		sessionID: "sess1234",
		grantID:   "grant5678",
		pairs:     []grants.Pair{pair},
		cfg: &config.Config{
			GitHub: githubpolicy.GitHubConfig{
				Token:      "ghp_secret",
				APIBaseURL: "http://127.0.0.1:9999",
			},
		},
	}
	svc := NewService(auth, auditlog.New(&bytes.Buffer{}, 20))
	_, err := svc.IssueView(context.Background(), IssueViewInput{
		SessionKey: "gws_test",
		Repo:       "acme/widgets",
		Number:     1,
	})
	if !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("expected ErrNotConfigured for http base URL without AllowInsecureHTTP, got: %v", err)
	}
}

func newTestService(t *testing.T, baseURL string, cfg *config.Config, rawPairs ...[2]string) (*Service, *stubAuth) {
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
		cfg = &config.Config{GitHub: githubpolicy.GitHubConfig{Token: "ghp_secret"}}
	}
	auth := &stubAuth{
		sessionID: "sess1234",
		grantID:   "grant5678",
		done:      make(chan struct{}),
		pairs:     pairs,
		cfg:       cfg,
	}
	svc := NewService(auth, auditlog.New(&bytes.Buffer{}, 50),
		WithBaseURL(baseURL),
		WithAllowInsecureHTTP(),
	)
	return svc, auth
}

// Regression test for tag-push workflow runs: api.github.com returns event="push",
// bare tag name in head_branch, and no ref/ref_type fields.
func TestCIRerun_RefusesTagPushAndMissingBranch(t *testing.T) {
	const sha = "0123456789012345678901234567890123456789"
	cases := []struct {
		name       string
		headBranch string
		tagExists  bool
		headExists bool
		wantErr    error
	}{
		{
			name:       "existing tag push",
			headBranch: "v2.20.4",
			tagExists:  true,
			headExists: false,
			wantErr:    ErrPolicyDenied,
		},
		{
			name:       "deleted tag (neither tag nor branch exists)",
			headBranch: "v2.20.4",
			tagExists:  false,
			headExists: false,
			wantErr:    ErrPolicyDenied,
		},
		{
			name:       "ambiguous name matching both tag and branch",
			headBranch: "v2.20.4",
			tagExists:  true,
			headExists: true,
			wantErr:    ErrPolicyDenied,
		},
		{
			name:       "real branch push",
			headBranch: "agent/sess1234/fix",
			tagExists:  false,
			headExists: true,
			wantErr:    nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rerunCalled atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/actions/runs/47261401479":
					// Real GitHub REST API shape (no ref or ref_type fields).
					_ = json.NewEncoder(w).Encode(map[string]any{
						"id":              47261401479,
						"name":            "release",
						"event":           "push",
						"status":          "completed",
						"conclusion":      "success",
						"head_branch":     tc.headBranch,
						"head_sha":        sha,
						"path":            ".github/workflows/release.yml",
						"pull_requests":   []any{},
						"head_repository": map[string]any{"id": 1001, "full_name": "acme/widgets"},
						"repository":      map[string]any{"id": 1001, "full_name": "acme/widgets"},
					})
				case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/git/ref/tags/"+tc.headBranch:
					if !tc.tagExists {
						w.WriteHeader(http.StatusNotFound)
						_ = json.NewEncoder(w).Encode(map[string]any{"message": "Not Found"})
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"ref":    "refs/tags/" + tc.headBranch,
						"object": map[string]any{"type": "commit", "sha": sha},
					})
				case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/git/ref/heads/"+tc.headBranch:
					if !tc.headExists {
						w.WriteHeader(http.StatusNotFound)
						_ = json.NewEncoder(w).Encode(map[string]any{"message": "Not Found"})
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"ref":    "refs/heads/" + tc.headBranch,
						"object": map[string]any{"type": "commit", "sha": sha},
					})
				case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/widgets/actions/runs/47261401479/rerun":
					rerunCalled.Store(true)
					w.WriteHeader(http.StatusCreated)
				default:
					w.WriteHeader(http.StatusNotFound)
					_ = json.NewEncoder(w).Encode(map[string]any{"message": "Not Found"})
				}
			}))
			defer srv.Close()

			svc, _ := newTestService(t, srv.URL, nil, [2]string{"github:ci-rerun", "acme/widgets"})
			_, err := svc.CIRerun(context.Background(), CIRerunInput{
				SessionKey: "gws_test",
				Repo:       "acme/widgets",
				RunID:      47261401479,
			})
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("CIRerun err = %v, want %v", err, tc.wantErr)
				}
				if rerunCalled.Load() {
					t.Fatalf("POST /rerun must not be called for %s", tc.name)
				}
				return
			}
			if err != nil {
				t.Fatalf("CIRerun unexpected error: %v", err)
			}
			if !rerunCalled.Load() {
				t.Fatalf("expected POST /rerun to be called for real branch push")
			}
		})
	}
}

// Regression test for branch-scoped ci_rerun against fork PR runs sharing a branch name.
func TestCIRerun_BranchGrantChecksHeadRepository(t *testing.T) {
	cases := []struct {
		name     string
		headRepo any
		wantOK   bool
	}{
		{
			name:     "fork repo with same branch name refused",
			headRepo: map[string]any{"id": 9999, "full_name": "mallory/widgets"},
			wantOK:   false,
		},
		{
			name:     "missing head_repository refused",
			headRepo: nil,
			wantOK:   false,
		},
		{
			name:     "same repo different case allowed",
			headRepo: map[string]any{"id": 1001, "full_name": "ACME/Widgets"},
			wantOK:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rerunCalled atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/actions/runs/9":
					run := map[string]any{
						"id":            9,
						"event":         "pull_request",
						"head_branch":   "agent/sess1234/fix",
						"pull_requests": []any{},
						"repository":    map[string]any{"id": 1001, "full_name": "acme/widgets"},
					}
					if tc.headRepo != nil {
						run["head_repository"] = tc.headRepo
					}
					_ = json.NewEncoder(w).Encode(run)
				case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/widgets/actions/runs/9/rerun":
					rerunCalled.Store(true)
					w.WriteHeader(http.StatusCreated)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			svc, _ := newTestService(t, srv.URL, nil, [2]string{"github:ci-rerun", "acme/widgets@agent/sess1234/fix"})
			_, err := svc.CIRerun(context.Background(), CIRerunInput{
				SessionKey: "gws_test",
				Repo:       "acme/widgets",
				RunID:      9,
			})
			if tc.wantOK {
				if err != nil || !rerunCalled.Load() {
					t.Fatalf("expected rerun to succeed; err=%v rerun=%v", err, rerunCalled.Load())
				}
				return
			}
			if !errors.Is(err, credservice.ErrAccessDenied) {
				t.Fatalf("CIRerun err = %v, want ErrAccessDenied", err)
			}
			if rerunCalled.Load() {
				t.Fatalf("POST /rerun must not be called for %s", tc.name)
			}
		})
	}
}

// Regression test for issue_set_state and issue_comment refusing pull request numbers.
func TestIssueTools_RefusePullRequests(t *testing.T) {
	var (
		mu       sync.Mutex
		mutCalls []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			mu.Lock()
			mutCalls = append(mutCalls, r.Method+" "+r.URL.Path)
			mu.Unlock()
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/issues/77":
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
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/issues/78":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 78,
				"title":  "Real issue",
				"state":  "open",
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/widgets/issues/78":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 78,
				"title":  "Real issue",
				"state":  "closed",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/widgets/issues/78/comments":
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

	svc, _ := newTestService(t, srv.URL, nil,
		[2]string{"github:issue", "acme/widgets"},
		[2]string{"github:comment", "acme/widgets"},
	)

	if _, err := svc.IssueSetState(context.Background(), IssueSetStateInput{
		SessionKey: "gws_test",
		Repo:       "acme/widgets",
		Number:     77,
		State:      "closed",
	}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("IssueSetState on PR: err = %v, want ErrPolicyDenied", err)
	}
	if _, err := svc.IssueComment(context.Background(), IssueCommentInput{
		SessionKey: "gws_test",
		Repo:       "acme/widgets",
		Number:     77,
		Body:       "lgtm",
	}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("IssueComment on PR: err = %v, want ErrPolicyDenied", err)
	}
	mu.Lock()
	if len(mutCalls) != 0 {
		t.Fatalf("PR number triggered mutating calls: %v", mutCalls)
	}
	mu.Unlock()

	// Real issue #78 succeeds for both tools.
	if _, err := svc.IssueSetState(context.Background(), IssueSetStateInput{
		SessionKey: "gws_test",
		Repo:       "acme/widgets",
		Number:     78,
		State:      "closed",
	}); err != nil {
		t.Fatalf("IssueSetState on issue failed: %v", err)
	}
	if _, err := svc.IssueComment(context.Background(), IssueCommentInput{
		SessionKey: "gws_test",
		Repo:       "acme/widgets",
		Number:     78,
		Body:       "hello",
	}); err != nil {
		t.Fatalf("IssueComment on issue failed: %v", err)
	}
}

// Regression test for branch-scoped pr_merge re-fetching PR base and head SHA immediately before PUT.
func TestPRMerge_BranchGrantRefetchesBaseAndHeadSHA(t *testing.T) {
	const (
		sha1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		sha2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)

	cases := []struct {
		name       string
		secondBase string
		secondSHA  string
		wantErr    error
	}{
		{
			name:       "base retargeted outside grant between fetches",
			secondBase: "release",
			secondSHA:  sha1,
			wantErr:    credservice.ErrAccessDenied,
		},
		{
			name:       "head SHA moved between fetches",
			secondBase: "main",
			secondSHA:  sha2,
			wantErr:    ErrPolicyDenied,
		},
		{
			name:       "base and SHA unchanged",
			secondBase: "main",
			secondSHA:  sha1,
			wantErr:    nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				getCount  atomic.Int32
				putCalled atomic.Bool
			)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/pulls/42":
					n := getCount.Add(1)
					baseRef := "main"
					headSHA := sha1
					if n >= 2 {
						baseRef = tc.secondBase
						headSHA = tc.secondSHA
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"number": 42,
						"state":  "open",
						"head": map[string]any{
							"ref":  "agent/sess1234/fix",
							"sha":  headSHA,
							"repo": map[string]any{"id": 1001, "full_name": "acme/widgets"},
						},
						"base": map[string]any{
							"ref":  baseRef,
							"sha":  "cccccccccccccccccccccccccccccccccccccccc",
							"repo": map[string]any{"id": 1001, "full_name": "acme/widgets"},
						},
					})
				case r.Method == http.MethodPut && r.URL.Path == "/repos/acme/widgets/pulls/42/merge":
					putCalled.Store(true)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"merged":  true,
						"sha":     "dddddddddddddddddddddddddddddddddddddddd",
						"message": "Pull Request successfully merged",
					})
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			svc, _ := newTestService(t, srv.URL, nil, [2]string{"github:merge", "acme/widgets@main"})
			res, err := svc.PRMerge(context.Background(), PRMergeInput{
				SessionKey:      "gws_test",
				Repo:            "acme/widgets",
				Number:          42,
				Method:          "squash",
				ExpectedHeadSHA: sha1,
			})
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("PRMerge err = %v, want %v", err, tc.wantErr)
				}
				if putCalled.Load() {
					t.Fatalf("PUT /merge must not be called for %s", tc.name)
				}
				if getCount.Load() != 2 {
					t.Fatalf("expected 2 PR GETs (initial + re-fetch), got %d", getCount.Load())
				}
				return
			}
			if err != nil || !res.Merged || !putCalled.Load() || getCount.Load() != 2 {
				t.Fatalf("unexpected merge result: res=%+v err=%v put=%v gets=%d", res, err, putCalled.Load(), getCount.Load())
			}
		})
	}
}

// Regression test for pr_edit and pr_comment revalidating current PR base from GitHub
// (not creation-time metadata) and ensuring pr_edit never sends a base field.
func TestOwnedPRTools_UseCurrentBaseFromGitHubAndNeverEditBase(t *testing.T) {
	var (
		mu          sync.Mutex
		currentBase = "main"
		patchBodies []string
		commentSent bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"full_name":      "acme/widgets",
				"default_branch": "main",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/widgets/pulls":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 100,
				"title":  "Initial",
				"state":  "open",
				"head": map[string]any{
					"ref":  "agent/sess1234/fix",
					"sha":  "1111111111111111111111111111111111111111",
					"repo": map[string]any{"id": 1001, "full_name": "acme/widgets"},
				},
				"base": map[string]any{
					"ref":  "main",
					"sha":  "2222222222222222222222222222222222222222",
					"repo": map[string]any{"id": 1001, "full_name": "acme/widgets"},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/pulls/100":
			mu.Lock()
			base := currentBase
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 100,
				"title":  "Initial",
				"state":  "open",
				"head": map[string]any{
					"ref":  "agent/sess1234/fix",
					"sha":  "1111111111111111111111111111111111111111",
					"repo": map[string]any{"id": 1001, "full_name": "acme/widgets"},
				},
				"base": map[string]any{
					"ref":  base,
					"sha":  "2222222222222222222222222222222222222222",
					"repo": map[string]any{"id": 1001, "full_name": "acme/widgets"},
				},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/widgets/pulls/100":
			mu.Lock()
			patchBodies = append(patchBodies, string(body))
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 100,
				"title":  "Updated",
				"state":  "open",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/widgets/issues/100/comments":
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

	svc, _ := newTestService(t, srv.URL, nil, [2]string{"github:pr", "acme/widgets"})
	if _, err := svc.PRCreate(context.Background(), PRCreateInput{
		SessionKey: "gws_test",
		Repo:       "acme/widgets",
		Title:      "Initial",
		Head:       "agent/sess1234/fix",
	}); err != nil {
		t.Fatalf("PRCreate: %v", err)
	}

	// While base is still main, pr_edit succeeds and sends no "base" field.
	title := "Updated"
	if _, err := svc.PREdit(context.Background(), PREditInput{
		SessionKey: "gws_test",
		Repo:       "acme/widgets",
		Number:     100,
		Title:      &title,
	}); err != nil {
		t.Fatalf("PREdit on default base: %v", err)
	}
	mu.Lock()
	if len(patchBodies) != 1 || strings.Contains(patchBodies[0], `"base"`) {
		t.Fatalf("unexpected PATCH bodies: %v", patchBodies)
	}
	// Collaborator retargets PR #100 away from main to release on GitHub.
	currentBase = "release"
	patchBodies = nil
	commentSent = false
	mu.Unlock()

	if _, err := svc.PREdit(context.Background(), PREditInput{
		SessionKey: "gws_test",
		Repo:       "acme/widgets",
		Number:     100,
		Title:      &title,
	}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("PREdit after retarget: err = %v, want ErrPolicyDenied", err)
	}
	if _, err := svc.PRComment(context.Background(), PRCommentInput{
		SessionKey: "gws_test",
		Repo:       "acme/widgets",
		Number:     100,
		Body:       "comment after retarget",
	}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("PRComment after retarget: err = %v, want ErrPolicyDenied", err)
	}
	mu.Lock()
	if len(patchBodies) != 0 || commentSent {
		t.Fatalf("retargeted PR must not be mutated: patches=%v commentSent=%v", patchBodies, commentSent)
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
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets" {
				auth.revoke()
				_ = json.NewEncoder(w).Encode(map[string]any{"full_name": "acme/widgets", "default_branch": "main"})
				return
			}
			if r.Method == http.MethodPost && r.URL.Path == "/repos/acme/widgets/pulls" {
				postCalled.Store(true)
				w.WriteHeader(http.StatusCreated)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		var svc *Service
		svc, auth = newTestService(t, srv.URL, nil, [2]string{"github:pr", "acme/widgets"})
		_, err := svc.PRCreate(context.Background(), PRCreateInput{
			SessionKey: "gws_test",
			Repo:       "acme/widgets",
			Title:      "Fix",
			Head:       "agent/sess1234/fix",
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
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/issues/78" {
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
		svc, auth = newTestService(t, srv.URL, nil, [2]string{"github:issue", "acme/widgets"})
		_, err := svc.IssueSetState(context.Background(), IssueSetStateInput{
			SessionKey: "gws_test",
			Repo:       "acme/widgets",
			Number:     78,
			State:      "closed",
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
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/issues/78" {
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
		svc, auth = newTestService(t, srv.URL, nil, [2]string{"github:comment", "acme/widgets"})
		_, err := svc.IssueComment(context.Background(), IssueCommentInput{
			SessionKey: "gws_test",
			Repo:       "acme/widgets",
			Number:     78,
			Body:       "note",
		})
		if !errors.Is(err, credservice.ErrAccessDenied) {
			t.Fatalf("IssueComment err = %v, want ErrAccessDenied", err)
		}
		if postCalled.Load() {
			t.Fatalf("POST /issues/78/comments called after grant was revoked")
		}
	})

	t.Run("issue_view stops before comments GET when revoked during issue GET", func(t *testing.T) {
		var (
			auth           *stubAuth
			commentsCalled atomic.Bool
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/repos/acme/widgets/issues/78" {
				auth.revoke()
				_ = json.NewEncoder(w).Encode(map[string]any{"number": 78, "title": "t", "state": "open"})
				return
			}
			if strings.HasSuffix(r.URL.Path, "/comments") {
				commentsCalled.Store(true)
			}
			_ = json.NewEncoder(w).Encode([]any{})
		}))
		defer srv.Close()

		var svc *Service
		svc, auth = newTestService(t, srv.URL, nil, [2]string{"github:read", "acme/widgets"})
		_, err := svc.IssueView(context.Background(), IssueViewInput{
			SessionKey:      "gws_test",
			Repo:            "acme/widgets",
			Number:          78,
			IncludeComments: true,
		})
		if !errors.Is(err, credservice.ErrAccessDenied) {
			t.Fatalf("IssueView err = %v, want ErrAccessDenied", err)
		}
		if commentsCalled.Load() {
			t.Fatalf("GET /comments called after grant was revoked")
		}
	})

	t.Run("ci_log stops before redirect download when revoked during API GET", func(t *testing.T) {
		var (
			auth       *stubAuth
			blobCalled atomic.Bool
		)
		blobSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			blobCalled.Store(true)
			_, _ = w.Write([]byte("log"))
		}))
		defer blobSrv.Close()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth.revoke()
			http.Redirect(w, r, blobSrv.URL+"/logs.zip", http.StatusFound)
		}))
		defer apiSrv.Close()

		var svc *Service
		svc, auth = newTestService(t, apiSrv.URL, nil, [2]string{"github:read", "acme/widgets"})
		_, err := svc.CILog(context.Background(), CILogInput{
			SessionKey: "gws_test",
			Repo:       "acme/widgets",
			RunID:      100,
		})
		if !errors.Is(err, credservice.ErrAccessDenied) {
			t.Fatalf("CILog err = %v, want ErrAccessDenied", err)
		}
		if blobCalled.Load() {
			t.Fatalf("redirect target contacted after grant was revoked")
		}
	})

	t.Run("ci_rerun stops before POST when revoked during branch ref check", func(t *testing.T) {
		const sha = "0123456789012345678901234567890123456789"
		var (
			auth        *stubAuth
			rerunCalled atomic.Bool
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/actions/runs/55":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":              55,
					"event":           "push",
					"head_branch":     "main",
					"head_sha":        sha,
					"head_repository": map[string]any{"id": 1001, "full_name": "acme/widgets"},
					"repository":      map[string]any{"id": 1001, "full_name": "acme/widgets"},
				})
			case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/git/ref/tags/main":
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"message": "Not Found"})
			case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/widgets/git/ref/heads/main":
				auth.revoke()
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ref":    "refs/heads/main",
					"object": map[string]any{"type": "commit", "sha": sha},
				})
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rerun"):
				rerunCalled.Store(true)
				w.WriteHeader(http.StatusCreated)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		var svc *Service
		svc, auth = newTestService(t, srv.URL, nil, [2]string{"github:ci-rerun", "acme/widgets"})
		_, err := svc.CIRerun(context.Background(), CIRerunInput{
			SessionKey: "gws_test",
			Repo:       "acme/widgets",
			RunID:      55,
		})
		if !errors.Is(err, credservice.ErrAccessDenied) {
			t.Fatalf("CIRerun err = %v, want ErrAccessDenied", err)
		}
		if rerunCalled.Load() {
			t.Fatalf("POST /rerun called after grant was revoked")
		}
	})

	t.Run("in-flight HTTP request cancels when auth.Done closes", func(t *testing.T) {
		var auth *stubAuth
		started := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-r.Context().Done()
		}))
		defer srv.Close()

		var svc *Service
		svc, auth = newTestService(t, srv.URL, nil, [2]string{"github:read", "acme/widgets"})
		go func() {
			<-started
			auth.revoke()
		}()
		_, err := svc.IssueView(context.Background(), IssueViewInput{
			SessionKey: "gws_test",
			Repo:       "acme/widgets",
			Number:     1,
		})
		if !errors.Is(err, credservice.ErrAccessDenied) {
			t.Fatalf("IssueView err = %v, want ErrAccessDenied on auth.Done close", err)
		}
	})
}
