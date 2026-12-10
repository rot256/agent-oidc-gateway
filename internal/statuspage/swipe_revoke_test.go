package statuspage

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

func TestSwipeRevokeScriptUpToDate(t *testing.T) {
	tsSrc, err := os.ReadFile(filepath.Join("ts", "swipe-revoke.ts"))
	if err != nil {
		t.Fatalf("read ts/swipe-revoke.ts: %v", err)
	}
	tsCfg, err := os.ReadFile(filepath.Join("ts", "tsconfig.json"))
	if err != nil {
		t.Fatalf("read ts/tsconfig.json: %v", err)
	}
	srcSum := sha256.New()
	srcSum.Write(tsSrc)
	srcSum.Write(tsCfg)
	srcHash := hex.EncodeToString(srcSum.Sum(nil))

	jsSrc, err := os.ReadFile("swipe-revoke.js")
	if err != nil {
		t.Fatalf("read swipe-revoke.js: %v", err)
	}
	firstLine, body, found := strings.Cut(string(jsSrc), "\n")
	if !found || body == "" {
		t.Fatal("swipe-revoke.js is missing generated header or body")
	}
	normalizedBody := bytes.ReplaceAll([]byte(body), []byte("\r\n"), []byte("\n"))
	outSum := sha256.Sum256(normalizedBody)
	outHash := hex.EncodeToString(outSum[:])

	wantHeader := "// Code generated from ts/swipe-revoke.ts (src:sha256:" + srcHash + " out:sha256:" + outHash + "); DO NOT EDIT."
	if strings.TrimRight(firstLine, "\r") != wantHeader {
		t.Fatalf("swipe-revoke.js is out of date or hand-edited (run `go generate ./internal/statuspage`)\ngot:  %s\nwant: %s", firstLine, wantHeader)
	}
	if len(swipeRevokeJS) == 0 {
		t.Fatal("embedded swipeRevokeJS is empty")
	}
	if !bytes.Equal(swipeRevokeJS, jsSrc) {
		t.Fatal("embedded swipeRevokeJS does not match swipe-revoke.js on disk")
	}
}

func TestSwipeRevokeAssetRouteAndCSP(t *testing.T) {
	if !strings.Contains(swipeRevokeAssetURL, "?v=") {
		t.Fatalf("swipeRevokeAssetURL %q is missing content-hash query param", swipeRevokeAssetURL)
	}
	h := NewHandler(&reviewRenderService{}, &stubUIAuth{}, nil, "test", WithBaseURL("https://ui.example"))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://ui.example"+swipeRevokeAssetURL, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", swipeRevokeAssetURL, w.Code)
	}
	if got := w.Header().Get("Content-Type"); got != "text/javascript; charset=utf-8" {
		t.Fatalf("GET %s Content-Type = %q, want text/javascript; charset=utf-8", swipeRevokeAssetURL, got)
	}
	if got := w.Header().Get("Cache-Control"); !strings.Contains(got, "max-age=") || strings.Contains(got, "no-store") {
		t.Fatalf("GET %s Cache-Control = %q, want cacheable directive", swipeRevokeAssetURL, got)
	}
	if got := w.Header().Get("Content-Security-Policy"); got != cspHeaderValue {
		t.Fatalf("GET %s CSP = %q, want %q", swipeRevokeAssetURL, got, cspHeaderValue)
	}

	body := w.Body.String()
	for _, want := range []string{
		"data-swipe-revoke",
		"prefers-reduced-motion",
		"pointerType",
		"requestSubmit",
		`"Escape"`,
		"aria-label",
		"--swipe-x",
		`direction === "rtl"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("swipe-revoke.js missing %q:\n%s", want, body)
		}
	}
	for _, forbid := range []string{`setAttribute("style"`, "innerHTML", "eval("} {
		if strings.Contains(body, forbid) {
			t.Fatalf("swipe-revoke.js must not contain %q:\n%s", forbid, body)
		}
	}
}

type nonAdminReviewService struct {
	*reviewRenderService
}

func (s *nonAdminReviewService) CanRevokeAll(string, []string) bool { return false }

func TestAgentsPageSwipeRevokeMarkupAndScript(t *testing.T) {
	base := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	repoCompact := grants.Target{Kind: grants.TargetRepo, Owner: "rot256", Repo: "compact-repo"}
	repoDetailed := grants.Target{Kind: grants.TargetRepo, Owner: "rot256", Repo: "detailed-repo"}
	branchTarget := grants.Target{Kind: grants.TargetRepoBranch, Owner: "rot256", Repo: "compact-repo", Branch: "agent/worker-01/fix"}

	// Agent 1: compact repo-right chips + repo-branch + top-level permission-row.
	agent1 := credservice.SessionView{
		ID: "auth-1", PrincipalID: "pid-1",
		Identity: credservice.IdentityView{Name: "worker-01", Client: "cli"},
		Grants: []credservice.GrantView{
			{
				ID: "gr-chip-own", ApprovedBy: "approver-1", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
				AccessDuration: time.Hour, OwnedByActor: true,
				ReviewPairs: []credservice.ApprovePairView{{
					Pair: grants.Pair{Permission: "github:contents:read", Target: repoCompact}, RepoFullName: "rot256/compact-repo", RepoID: 1, AccessDuration: time.Hour,
				}},
			},
			{
				ID: "gr-chip-other", ApprovedBy: "approver-1", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
				AccessDuration: time.Hour, OwnedByActor: false,
				ReviewPairs: []credservice.ApprovePairView{{
					Pair: grants.Pair{Permission: "github:pull-requests:read", Target: repoCompact}, RepoFullName: "rot256/compact-repo", RepoID: 1, AccessDuration: time.Hour,
				}},
			},
			{
				ID: "gr-branch-own", ApprovedBy: "approver-1", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
				AccessDuration: time.Hour, OwnedByActor: true,
				ReviewPairs: []credservice.ApprovePairView{{
					Pair: grants.Pair{Permission: "github:contents:write", Target: branchTarget}, RepoFullName: "rot256/compact-repo", RepoID: 1, AccessDuration: time.Hour,
				}},
			},
			{
				ID: "gr-sign-own", ApprovedBy: "approver-1", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
				AccessDuration: time.Hour, OwnedByActor: true,
				ReviewPairs: []credservice.ApprovePairView{{
					Pair: grants.Pair{Permission: "sign:commit"}, AccessDuration: time.Hour,
				}},
			},
		},
	}

	// Agent 2: detailed repo-rights list (differing expiries force DetailedRepoRights) + non-revokable permission-row.
	agent2 := credservice.SessionView{
		ID: "auth-2", PrincipalID: "pid-2",
		Identity: credservice.IdentityView{Name: "worker-02", Client: "cli"},
		Grants: []credservice.GrantView{
			{
				ID: "gr-det-own", ApprovedBy: "approver-1", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
				AccessDuration: time.Hour, OwnedByActor: true,
				ReviewPairs: []credservice.ApprovePairView{{
					Pair: grants.Pair{Permission: "github:contents:read", Target: repoDetailed}, RepoFullName: "rot256/detailed-repo", RepoID: 2, AccessDuration: time.Hour,
				}},
			},
			{
				ID: "gr-det-other", ApprovedBy: "other-approver", ApprovedAt: base, ExpiresAt: base.Add(30 * time.Minute),
				AccessDuration: 30 * time.Minute, OwnedByActor: false,
				ReviewPairs: []credservice.ApprovePairView{{
					Pair: grants.Pair{Permission: "github:issues:write", Target: repoDetailed}, RepoFullName: "rot256/detailed-repo", RepoID: 2, AccessDuration: 30 * time.Minute,
				}},
			},
			{
				ID: "gr-sign-other", ApprovedBy: "other-approver", ApprovedAt: base, ExpiresAt: base.Add(30 * time.Minute),
				AccessDuration: 30 * time.Minute, OwnedByActor: false,
				ReviewPairs: []credservice.ApprovePairView{{
					Pair: grants.Pair{Permission: "sign:commit"}, AccessDuration: 30 * time.Minute,
				}},
			},
		},
	}

	baseSvc := &reviewRenderService{
		snapshot: credservice.StatusSnapshot{Sessions: []credservice.SessionView{agent1, agent2}},
		view: credservice.ApprovePageView{
			RequestID:    "deadbeef",
			RequestNonce: "nonce-swipe-1",
			State:        credservice.RequestPending,
			ExpiresIn:    5 * time.Minute,
			Identity:     testReviewIdentity(),
			Terms:        "abcd",
			Pairs:        []grants.Pair{{Permission: "sign:commit"}},
			PairViews:    []credservice.ApprovePairView{{Pair: grants.Pair{Permission: "sign:commit"}, AccessDuration: time.Hour}},
		},
	}
	svc := &nonAdminReviewService{reviewRenderService: baseSvc}
	request := renderTestUI(t, svc, nil)

	agentsPage := request(http.MethodGet, "/", nil)
	if got := agentsPage.Header().Get("Content-Security-Policy"); got != cspHeaderValue {
		t.Fatalf("Agents page CSP = %q, want %q", got, cspHeaderValue)
	}
	body := agentsPage.Body.String()
	// Ordinary, fully described grants never raise the Unknown summary marker.
	if strings.Contains(body, `<span class="pill danger">Unknown</span>`) {
		t.Errorf("Agents page with ordinary grants shows the Unknown marker")
	}
	expectPage(t, agentsPage, http.StatusOK, []string{
		`<script defer src="` + swipeRevokeAssetURL + `"></script>`,
		// All 4 revokable row types carry data-swipe-revoke:
		`<li class="repo-right-chip" data-swipe-revoke="Revoke">`,
		`<li class="repo-branch has-aside" data-swipe-revoke="Revoke">`,
		`<li class="permission-row has-aside" data-swipe-revoke="Revoke">`,
		`<li class="has-aside" data-swipe-revoke="Revoke">`,
		// Non-revokable rows do NOT carry data-swipe-revoke:
		`<li class="repo-right-chip">` + "\n",
		`<li class="permission-row has-aside">` + "\n",
		`<li class="has-aside">` + "\n",
	}, []string{
		`style=`,
		`countdown.js`,
		`<li class="permission-row permission-group" data-swipe-revoke="Revoke">`,
	})

	// Exactly 4 grants are OwnedByActor (revokable): one of each row type.
	if got := strings.Count(body, ` data-swipe-revoke`); got != 4 {
		t.Fatalf("got %d data-swipe-revoke rows, want 4\n%s", got, body)
	}
	if got := strings.Count(body, `<form class="revoke-form"`); got != 4 {
		t.Fatalf("got %d revoke forms, want 4\n%s", got, body)
	}

	// Other pages must not load swipe-revoke.js or emit data-swipe-revoke.
	logPage := request(http.MethodGet, "/log", nil)
	expectPage(t, logPage, http.StatusOK, nil, []string{"swipe-revoke.js", "data-swipe-revoke", "<script"})

	approvePage := request(http.MethodGet, "/approve/deadbeef", nil)
	expectPage(t, approvePage, http.StatusOK, []string{countdownAssetURL}, []string{"swipe-revoke.js", "data-swipe-revoke"})

	// CSS guarantees: touch-action: pan-y, reduced motion, and uniform tag height.
	for _, cssWant := range []string{
		"touch-action: pan-y pinch-zoom;",
		"@media (prefers-reduced-motion: reduce)",
		".swipe-revoke-btn",
		"block-size: 1.5rem;",
	} {
		if !strings.Contains(statusCSS, cssWant) {
			t.Errorf("style.css missing %q", cssWant)
		}
	}
}

func TestSwipeRevokeInheritsUpdatedAriaLabels(t *testing.T) {
	base := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	appRepo := grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "app"}
	svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{
		Sessions: []credservice.SessionView{{
			ID: "auth-1", PrincipalID: "pid-1",
			Identity: credservice.IdentityView{Name: "worker-01", Client: "cli"},
			Grants: []credservice.GrantView{
				{
					ID: "gr-multi", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
					AccessDuration: time.Hour, OwnedByActor: true,
					ReviewPairs: []credservice.ApprovePairView{
						{Pair: grants.Pair{Permission: "github:contents:read", Target: appRepo}, RepoFullName: "acme/app", RepoID: 1, AccessDuration: time.Hour},
						{Pair: grants.Pair{Permission: "github:pull-requests:read", Target: appRepo}, RepoFullName: "acme/app", RepoID: 1, AccessDuration: time.Hour},
					},
				},
				{
					ID: "gr-recreated", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
					AccessDuration: time.Hour, OwnedByActor: true,
					ReviewPairs: []credservice.ApprovePairView{{
						Pair: grants.Pair{Permission: "github:contents:read", Target: appRepo}, RepoFullName: "acme/app", RepoID: 2, AccessDuration: time.Hour,
					}},
				},
				{
					ID: "gr_deadbeef12345678", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
					AccessDuration: time.Hour, OwnedByActor: true,
				},
			},
		}},
	}}
	request := renderTestUI(t, svc, nil)
	page := request(http.MethodGet, "/", nil)
	body := page.Body.String()

	// swipe-revoke.js copies the submit button's aria-label inside form.revoke-form onto .swipe-revoke-btn.
	jsBody := string(swipeRevokeJS)
	for _, wantJS := range []string{
		`row.querySelector("form.revoke-form button[type='submit']")`,
		`xBtn?.getAttribute("aria-label")`,
		`btn.setAttribute("aria-label", label)`,
		// Multi-permission grants say so on the visible swipe button.
		`row.dataset["swipeRevoke"] === "Revoke Grant" ? "Revoke Grant" : "Revoke"`,
		// A re-dragged open row cannot submit until it is fully open again.
		`!row.classList.contains("swipe-open")`,
	} {
		if !strings.Contains(jsBody, wantJS) {
			t.Fatalf("swipe-revoke.js missing %q", wantJS)
		}
	}

	// Each data-swipe-revoke row carries the updated aria-label on its revoke submit button.
	wantMulti := `Revoke grant: GitHub Contents Read acme/app (ID 1), GitHub Pull Requests Read acme/app (ID 1) for worker-01`
	wantRecreated := `Revoke GitHub Contents Read acme/app (ID 2) for worker-01`
	wantUnavail := `Revoke Permission Details Unavailable (gr_deadbeef) for worker-01`
	expectPage(t, page, http.StatusOK, []string{
		`<li class="repo-right-chip" data-swipe-revoke="Revoke Grant">`,
		`<li class="permission-row has-aside" data-swipe-revoke="Revoke">`,
		// A grant the page cannot describe is flagged in the collapsed summary.
		`<span class="pill danger">Unknown</span>`,
		`type="submit" aria-label="` + wantMulti + `"`,
		`type="submit" aria-label="` + wantRecreated + `"`,
		`type="submit" aria-label="` + wantUnavail + `"`,
	}, nil)
	if got := strings.Count(body, `type="submit" aria-label="`+wantMulti+`"`); got != 2 {
		t.Fatalf("got %d swipeable chips with multi-pair label, want 2\n%s", got, body)
	}
}
