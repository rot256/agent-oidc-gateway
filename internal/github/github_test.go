package github

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

type stubAuth struct {
	locked    bool
	sessionID string
	grantID   string
	pairs     []grants.Pair
	cfg       *config.Config
}

func (s *stubAuth) IsLocked() bool { return s.locked }

func (s *stubAuth) Config() *config.Config { return s.cfg }

func (s *stubAuth) Authorize(_ context.Context, _, _ string, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	for _, held := range s.pairs {
		if grants.Covers(held, pair) {
			return &credservice.AuthorizationResult{
				SessionID: s.sessionID,
				GrantID:   s.grantID,
				ExpiresAt: time.Now().Add(time.Hour),
			}, nil
		}
	}
	return nil, credservice.ErrAccessDenied
}

func (s *stubAuth) Capabilities(_ context.Context, _, _ string) (*credservice.CapabilitiesResult, error) {
	return &credservice.CapabilitiesResult{
		BranchPrefix: "agent/" + s.sessionID + "/",
		LiveGrants: []credservice.GrantView{
			{ID: s.grantID, Pairs: s.pairs},
		},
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
	if owner != "acme" || repo != "widgets-1.0_test" {
		t.Errorf("ValidateRepo = (%q, %q), want (acme, widgets-1.0_test)", owner, repo)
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
			GitHub: config.GitHubConfig{Token: testToken},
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
				cfg:       &config.Config{GitHub: config.GitHubConfig{Token: "ghp_secret"}},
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
		cfg:       &config.Config{GitHub: config.GitHubConfig{Token: "ghp_secret"}},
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
			GitHub: config.GitHubConfig{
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
