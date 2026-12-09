package statuspage

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

func TestCountdownScriptUpToDate(t *testing.T) {
	tsSrc, err := os.ReadFile(filepath.Join("ts", "countdown.ts"))
	if err != nil {
		t.Fatalf("read ts/countdown.ts: %v", err)
	}
	tsCfg, err := os.ReadFile(filepath.Join("ts", "tsconfig.json"))
	if err != nil {
		t.Fatalf("read ts/tsconfig.json: %v", err)
	}
	sum := sha256.New()
	sum.Write(tsSrc)
	sum.Write(tsCfg)
	wantHeader := "// Code generated from ts/countdown.ts (sha256:" + hex.EncodeToString(sum.Sum(nil)) + "); DO NOT EDIT."

	jsSrc, err := os.ReadFile("countdown.js")
	if err != nil {
		t.Fatalf("read countdown.js: %v", err)
	}
	firstLine, _, _ := strings.Cut(string(jsSrc), "\n")
	if strings.TrimRight(firstLine, "\r") != wantHeader {
		t.Fatalf("countdown.js is out of date with ts/countdown.ts (run `go generate ./internal/statuspage`)\ngot:  %s\nwant: %s", firstLine, wantHeader)
	}
	if len(countdownJS) == 0 {
		t.Fatal("embedded countdownJS is empty")
	}
}

func TestCountdownAssetRouteAndCSP(t *testing.T) {
	h := NewHandler(&reviewRenderService{}, &stubUIAuth{}, nil, "test", WithBaseURL("https://ui.example"))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://ui.example/static/countdown.js", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /static/countdown.js = %d, want 200", w.Code)
	}
	if got := w.Header().Get("Content-Type"); got != "text/javascript; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want text/javascript; charset=utf-8", got)
	}
	if got := w.Header().Get("Cache-Control"); !strings.Contains(got, "max-age=") || strings.Contains(got, "no-store") {
		t.Fatalf("Cache-Control = %q, want cacheable directive", got)
	}
	if got := w.Header().Get("Content-Security-Policy"); got != cspHeaderValue {
		t.Fatalf("CSP = %q, want %q", got, cspHeaderValue)
	}
	if !strings.Contains(w.Body.String(), "data-expires-at") || !strings.Contains(w.Body.String(), "window.close()") {
		t.Fatalf("countdown.js body does not look like the approval script:\n%s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "window.open") {
		t.Fatalf("countdown.js must not use window.open hacks:\n%s", w.Body.String())
	}
}

func TestApprovePageCountdownAttributeAndPendingOnly(t *testing.T) {
	deadline := time.Date(2026, 12, 9, 1, 15, 30, 0, time.UTC)
	pair := grants.Pair{Permission: "sign:commit"}
	svc := &reviewRenderService{view: credservice.ApprovePageView{
		RequestID:    "deadbeef",
		RequestNonce: "11223344",
		State:        credservice.RequestPending,
		ExpiresAt:    deadline,
		ExpiresIn:    11 * time.Minute,
		Identity:     testReviewIdentity(),
		Terms:        "abcd",
		Pairs:        []grants.Pair{pair},
		PairViews:    []credservice.ApprovePairView{{Pair: pair, AccessDuration: time.Hour}},
	}}
	request := renderTestUI(t, svc, nil)

	pending := request(http.MethodGet, "/approve/deadbeef", nil)
	if got := pending.Header().Get("Content-Security-Policy"); got != cspHeaderValue {
		t.Fatalf("pending approval CSP = %q, want %q", got, cspHeaderValue)
	}
	if got := pending.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("pending approval Cache-Control = %q, want no-store", got)
	}
	wantTS := deadline.Format(time.RFC3339)
	expectPage(t, pending, http.StatusOK, []string{
		`<script defer src="/static/countdown.js"></script>`,
		`data-expires-at="` + wantTS + `"`,
		`aria-label="Request expires in 11 min"`,
		`<time class="countdown-clock" datetime="` + wantTS + `">11 min</time>`,
	}, []string{"aria-live"})

	for _, state := range []credservice.RequestState{
		credservice.RequestApproved,
		credservice.RequestDeclined,
		credservice.RequestExpired,
		credservice.RequestCanceled,
	} {
		t.Run(string(state), func(t *testing.T) {
			svc.view.State = state
			page := request(http.MethodGet, "/approve/deadbeef", nil)
			expectPage(t, page, http.StatusOK, nil, []string{"data-expires-at", "data-close-tab", "You can close this tab.", "<script", "countdown.js"})
		})
	}
}

func TestApproveAndDeclineRenderCloseTabConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name         string
		action       string
		wantHeading  string
		wantConfirm  string
		includeTerms bool
	}{
		{"approve", "continue", "<h1>Access Approved</h1>", "Approved. You can close this tab.", true},
		{"decline", "decline", "<h1>Request Declined</h1>", "Declined. You can close this tab.", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := grants.Pair{Permission: "sign:commit"}
			svc := &reviewRenderService{view: credservice.ApprovePageView{
				RequestID:    "deadbeef",
				RequestNonce: "11223344",
				State:        credservice.RequestPending,
				ExpiresIn:    10 * time.Minute,
				Identity:     testReviewIdentity(),
				Terms:        "abcd",
				Pairs:        []grants.Pair{pair},
				PairViews:    []credservice.ApprovePairView{{Pair: pair, AccessDuration: time.Hour}},
			}}
			request := renderTestUI(t, svc, nil)
			page := request(http.MethodGet, "/approve/deadbeef", nil)
			form := url.Values{
				"csrf_token":    {extractCSRF(t, page.Body.String())},
				"request_nonce": {svc.view.RequestNonce},
			}
			if tc.includeTerms {
				form.Set("approval_terms", svc.view.Terms)
			}
			result := request(http.MethodPost, "/approve/deadbeef/"+tc.action, form)
			if got := result.Header().Get("Content-Security-Policy"); got != cspHeaderValue {
				t.Fatalf("decision CSP = %q, want %q", got, cspHeaderValue)
			}
			expectPage(t, result, http.StatusOK, []string{
				tc.wantHeading,
				tc.wantConfirm,
				`<main class="wrap review" data-close-tab>`,
				`<script defer src="/static/countdown.js"></script>`,
			}, []string{"data-expires-at"})

			// Revisiting the decided request via GET must not attempt to close the tab.
			revisit := request(http.MethodGet, "/approve/deadbeef", nil)
			expectPage(t, revisit, http.StatusOK, []string{tc.wantHeading},
				[]string{"data-close-tab", "You can close this tab.", "<script", "countdown.js"})
		})
	}
}
