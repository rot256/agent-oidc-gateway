package statuspage

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
)

// TestGenerateAgentsPreviews writes standalone collapsed and expanded HTML
// previews of the Agents page (with style.css and both logos inlined) when
// STATUSPAGE_PREVIEW_DIR is set. Skipped during normal test runs.
func TestGenerateAgentsPreviews(t *testing.T) {
	outDir := os.Getenv("STATUSPAGE_PREVIEW_DIR")
	if outDir == "" {
		t.Skip("set STATUSPAGE_PREVIEW_DIR to regenerate Agents page previews")
	}
	prefix := os.Getenv("STATUSPAGE_PREVIEW_PREFIX")
	if prefix == "" {
		prefix = "agents"
	}

	base := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	remOne := 1
	gatewayRepo := grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "agent-oidc-gateway"}
	infraRepo := grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "infra-deploy"}

	workerBranches := []string{
		"agent/worker-auth-01/fix-oidc-callback",
		"agent/worker-auth-01/add-session-tests",
		"agent/worker-auth-01/tighten-csrf",
		"agent/worker-auth-01/audit-log-events",
		"agent/worker-auth-01/ci-workflow",
		"agent/worker-auth-01/update-docs",
	}
	mkWorkerGrant := func(id string, p grants.Pair, repoName string, repoID int64) credservice.GrantView {
		return credservice.GrantView{
			ID: id, ApprovedBy: "approver-1", ApprovedAt: base, ExpiresAt: base.Add(12 * time.Hour),
			AccessDuration: 12 * time.Hour, Refreshable: true, OwnedByActor: true,
			ReviewPairs: []credservice.ApprovePairView{{
				Pair: p, RepoFullName: repoName, RepoID: repoID, AccessDuration: 12 * time.Hour, Refresh: true,
			}},
		}
	}
	workerGrants := []credservice.GrantView{
		mkWorkerGrant("gr-a1-read", grants.Pair{Permission: "github:contents:read", Target: gatewayRepo}, "acme/agent-oidc-gateway", 101),
		mkWorkerGrant("gr-a1-pr", grants.Pair{Permission: "github:pr", Target: gatewayRepo}, "acme/agent-oidc-gateway", 101),
	}
	for i, br := range workerBranches {
		p := grants.Pair{
			Permission: "github:write",
			Target:     grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "agent-oidc-gateway", Branch: br},
		}
		workerGrants = append(workerGrants, mkWorkerGrant("gr-a1-br-"+string(rune('1'+i)), p, "acme/agent-oidc-gateway", 101))
	}
	workerGrants = append(workerGrants, mkWorkerGrant("gr-a1-sign", grants.Pair{Permission: "sign:commit"}, "", 0))

	awsPair := grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS}}
	awsPair.Target.AWS.Template = "deploy"
	awsPair.Target.AWS.Resource = "arn:aws:s3:::prod-releases/*"
	rawPair := grants.Pair{Permission: "token:raw", Target: grants.Target{Kind: grants.TargetRawSecret, Secret: "webhook-signing-key"}}

	releaseGrants := []credservice.GrantView{
		{
			ID: "gr-a2-r1-read", AutoApproved: true, ApprovedBy: "policy:none", ApprovedAt: base,
			Lifetime: "never", OwnedByActor: true,
			ReviewPairs: []credservice.ApprovePairView{{
				Pair: grants.Pair{Permission: "github:contents:read", Target: gatewayRepo}, RepoFullName: "acme/agent-oidc-gateway", RepoID: 101,
				Lifetime: "never",
			}},
		},
		{
			ID: "gr-a2-r1-main-w", ApprovedBy: "approver-1", ApprovedAt: base,
			ExpiresAt: base.Add(30 * time.Minute), AccessDuration: 30 * time.Minute, OwnedByActor: true,
			ReviewPairs: []credservice.ApprovePairView{{
				Pair:         grants.Pair{Permission: "github:write", Target: grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "agent-oidc-gateway", Branch: "main"}},
				RepoFullName: "acme/agent-oidc-gateway", RepoID: 101,
				AccessDuration: 30 * time.Minute, OutsideAgentPrefix: true, DefaultBranch: credservice.DefaultBranchConfirmedDefault,
			}},
		},
		{
			ID: "gr-a2-r1-main-m", ApprovedBy: "approver-1", ApprovedAt: base,
			ExpiresAt: base.Add(30 * time.Minute), AccessDuration: 30 * time.Minute, OwnedByActor: true,
			ReviewPairs: []credservice.ApprovePairView{{
				Pair:         grants.Pair{Permission: "github:merge", Target: grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "agent-oidc-gateway", Branch: "main"}},
				RepoFullName: "acme/agent-oidc-gateway", RepoID: 101,
				AccessDuration: 30 * time.Minute,
			}},
		},
		{
			ID: "gr-a2-r2-read", ApprovedBy: "approver-1", ApprovedAt: base,
			ExpiresAt: base.Add(time.Hour), AccessDuration: time.Hour, OwnedByActor: true,
			ReviewPairs: []credservice.ApprovePairView{{
				Pair: grants.Pair{Permission: "github:contents:read", Target: infraRepo}, RepoFullName: "acme/infra-deploy", RepoID: 202,
				AccessDuration: time.Hour,
			}},
		},
		{
			ID: "gr-a2-r2-pr", ApprovedBy: "approver-1", ApprovedAt: base,
			ExpiresAt: base.Add(time.Hour), AccessDuration: time.Hour, OwnedByActor: true,
			ReviewPairs: []credservice.ApprovePairView{{
				Pair: grants.Pair{Permission: "github:pr", Target: infraRepo}, RepoFullName: "acme/infra-deploy", RepoID: 202,
				AccessDuration: time.Hour,
			}},
		},
		{
			ID: "gr-a2-r2-br", ApprovedBy: "approver-1", ApprovedAt: base,
			ExpiresAt: base.Add(time.Hour), AccessDuration: time.Hour, OwnedByActor: true,
			ReviewPairs: []credservice.ApprovePairView{{
				Pair:         grants.Pair{Permission: "github:write", Target: grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "infra-deploy", Branch: "agent/release-bot-02/bump-v0.3"}},
				RepoFullName: "acme/infra-deploy", RepoID: 202,
				AccessDuration: time.Hour,
			}},
		},
		{
			ID: "gr-a2-aws", ApprovedBy: "approver-1", ApprovedAt: base,
			ExpiresAt: base.Add(time.Hour), AccessDuration: time.Hour, OwnedByActor: true,
			ReviewPairs: []credservice.ApprovePairView{{
				Pair: awsPair, AccessDuration: time.Hour,
				AWSIPLocked: true, AWSSourceIPs: []string{"198.51.100.0/24"}, AWSSourceIP: "198.51.100.42",
			}},
		},
		{
			ID: "gr-a2-raw", ApprovedBy: "approver-1", ApprovedAt: base,
			ExpiresAt: base.Add(15 * time.Minute), AccessDuration: 15 * time.Minute, OwnedByActor: true,
			ReviewPairs: []credservice.ApprovePairView{{
				Pair: rawPair, AccessDuration: 15 * time.Minute,
				MaxRedemptions: 1, RemainingRedemptions: &remOne,
			}},
		},
	}

	svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{
		Sessions: []credservice.SessionView{
			{
				ID: "auth-worker-01", PrincipalID: "sha256:p1",
				Identity: credservice.IdentityView{
					Name: "worker-auth-01", Client: "dev-laptop",
					Fingerprint:        "sha256:9f4c2b81a0e3d7564c1f8a2b9d0e4f6a1c3b5d7e9f0a2b4c6d8e0f1a2b3c4d5e",
					EnrolledAt:         time.Date(2026, 12, 6, 9, 12, 0, 0, time.UTC),
					CertificateExpires: time.Date(2026, 12, 13, 9, 12, 0, 0, time.UTC),
					EnrollmentExpires:  time.Date(2027, 1, 5, 9, 12, 0, 0, time.UTC),
				},
				LastUsedAt:       time.Date(2026, 12, 9, 8, 54, 0, 0, time.UTC),
				AuthorityExpires: base.Add(12 * time.Hour),
				Grants:           workerGrants,
			},
			{
				ID: "auth-release-02", PrincipalID: "sha256:p2",
				Identity: credservice.IdentityView{
					Name: "release-bot-02", Client: "ci-runner",
					Fingerprint:        "sha256:3a7e1d4c8b2f609e5a1d3c7b9e0f2a4c6d8e1f3a5b7c9d0e2f4a6b8c0d1e2f3a",
					EnrolledAt:         time.Date(2026, 12, 8, 14, 0, 0, 0, time.UTC),
					CertificateExpires: time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC),
				},
				LastUsedAt:       time.Date(2026, 12, 9, 8, 58, 0, 0, time.UTC),
				AuthorityExpires: base.Add(12 * time.Hour),
				Grants:           releaseGrants,
			},
			{
				ID: "auth-triage-03", PrincipalID: "sha256:p3",
				Identity: credservice.IdentityView{
					Name: "triage-helper", Client: "dev-workstation",
					Fingerprint:        "sha256:7b1c4e8a2f6d903e5b1c4e8a2f6d903e5b1c4e8a2f6d903e5b1c4e8a2f6d903e",
					EnrolledAt:         time.Date(2026, 12, 9, 8, 30, 0, 0, time.UTC),
					CertificateExpires: time.Date(2026, 12, 16, 8, 30, 0, 0, time.UTC),
				},
				PendingRequests:   1,
				HasSSHCertificate: true,
				AuthorityExpires:  base.Add(3 * time.Hour),
			},
		},
	}}

	h := NewHandler(svc, &stubUIAuth{}, nil, "preview", WithBaseURL("https://ui.example"))
	sessW := httptest.NewRecorder()
	if err := h.createSession(sessW, "https://idp.example", idp.User{Sub: "s1", Username: "approver-1", DisplayName: "Alice"}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://ui.example/", nil)
	req.AddCookie(sessW.Result().Cookies()[0])
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", rec.Code)
	}

	iconDataURI := "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(staticAssets["/static/icon.svg"].body)
	iconDarkDataURI := "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(staticAssets["/static/icon-dark.svg"].body)
	html := rec.Body.String()
	html = strings.ReplaceAll(html, `  <link rel="icon" href="/favicon.ico" sizes="16x16 32x32 48x48">`+"\n", "")
	html = strings.ReplaceAll(html, `  <link rel="icon" href="/static/icon.svg" type="image/svg+xml">`+"\n", "")
	html = strings.ReplaceAll(html, `  <link rel="icon" href="/static/icon-dark.svg" type="image/svg+xml" media="(prefers-color-scheme: dark)">`+"\n", "")
	html = strings.ReplaceAll(html, `  <link rel="apple-touch-icon" href="/apple-touch-icon.png">`+"\n", "")
	html = strings.Replace(html, `<link rel="stylesheet" href="`+styleAssetURL+`">`, "<style>\n"+statusCSS+"\n</style>", 1)
	html = strings.Replace(html, `<script defer src="`+swipeRevokeAssetURL+`"></script>`, "", 1)
	html = strings.ReplaceAll(html, `src="/static/icon.svg"`, `src="`+iconDataURI+`"`)
	html = strings.ReplaceAll(html, `srcset="/static/icon-dark.svg"`, `srcset="`+iconDarkDataURI+`"`)

	expanded := strings.ReplaceAll(html, `<details class="card agent">`, `<details class="card agent" open>`)

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", outDir, err)
	}
	collapsedPath := filepath.Join(outDir, prefix+"-collapsed.html")
	expandedPath := filepath.Join(outDir, prefix+"-expanded.html")
	if err := os.WriteFile(collapsedPath, []byte(html), 0o644); err != nil {
		t.Fatalf("write %s: %v", collapsedPath, err)
	}
	if err := os.WriteFile(expandedPath, []byte(expanded), 0o644); err != nil {
		t.Fatalf("write %s: %v", expandedPath, err)
	}
}
