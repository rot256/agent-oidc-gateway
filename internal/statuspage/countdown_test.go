package statuspage

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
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
	srcSum := sha256.New()
	srcSum.Write(tsSrc)
	srcSum.Write(tsCfg)
	srcHash := hex.EncodeToString(srcSum.Sum(nil))

	jsSrc, err := os.ReadFile("countdown.js")
	if err != nil {
		t.Fatalf("read countdown.js: %v", err)
	}
	firstLine, body, found := strings.Cut(string(jsSrc), "\n")
	if !found || body == "" {
		t.Fatal("countdown.js is missing generated header or body")
	}
	normalizedBody := bytes.ReplaceAll([]byte(body), []byte("\r\n"), []byte("\n"))
	outSum := sha256.Sum256(normalizedBody)
	outHash := hex.EncodeToString(outSum[:])

	wantHeader := "// Code generated from ts/countdown.ts (src:sha256:" + srcHash + " out:sha256:" + outHash + "); DO NOT EDIT."
	if strings.TrimRight(firstLine, "\r") != wantHeader {
		t.Fatalf("countdown.js is out of date or hand-edited (run `go generate ./internal/statuspage`)\ngot:  %s\nwant: %s", firstLine, wantHeader)
	}
	if len(countdownJS) == 0 {
		t.Fatal("embedded countdownJS is empty")
	}
	if !bytes.Equal(countdownJS, jsSrc) {
		t.Fatal("embedded countdownJS does not match countdown.js on disk")
	}
}

func TestCountdownAssetRouteAndCSP(t *testing.T) {
	h := NewHandler(&reviewRenderService{}, &stubUIAuth{}, nil, "test", WithBaseURL("https://ui.example"))
	for _, tc := range []struct {
		url         string
		contentType string
	}{
		{countdownAssetURL, "text/javascript; charset=utf-8"},
		{styleAssetURL, "text/css; charset=utf-8"},
	} {
		if !strings.Contains(tc.url, "?v=") {
			t.Fatalf("asset URL %q is missing content-hash query param", tc.url)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://ui.example"+tc.url, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", tc.url, w.Code)
		}
		if got := w.Header().Get("Content-Type"); got != tc.contentType {
			t.Fatalf("GET %s Content-Type = %q, want %q", tc.url, got, tc.contentType)
		}
		if got := w.Header().Get("Cache-Control"); !strings.Contains(got, "max-age=") || strings.Contains(got, "no-store") {
			t.Fatalf("GET %s Cache-Control = %q, want cacheable directive", tc.url, got)
		}
		if got := w.Header().Get("Content-Security-Policy"); got != cspHeaderValue {
			t.Fatalf("GET %s CSP = %q, want %q", tc.url, got, cspHeaderValue)
		}
	}

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://ui.example"+countdownAssetURL, nil))
	body := w.Body.String()
	for _, want := range []string{
		"data-remaining-seconds",
		`dataset["refreshUrl"]`,
		"performance.now()",
		"window.location.replace(refreshUrl)",
		"window.close()",
		`"submit"`,
		`"pageshow"`,
		"submitPauseMs",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("countdown.js missing %q:\n%s", want, body)
		}
	}
	for _, forbid := range []string{"window.open", "Date.now()", "Date.parse", "window.location.reload()", `location.replace("/")`, "aria-label"} {
		if strings.Contains(body, forbid) {
			t.Fatalf("countdown.js must not contain %q:\n%s", forbid, body)
		}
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
		`<link rel="stylesheet" href="` + styleAssetURL + `">`,
		`<script defer src="` + countdownAssetURL + `"></script>`,
		`data-remaining-seconds="660"`,
		`data-refresh-url="/approve/deadbeef"`,
		`<time class="countdown-clock" datetime="` + wantTS + `">11 min</time>`,
	}, []string{"aria-live", "aria-label=\"Request expires", "data-expires-at"})

	// A failed Approve POST still points expiry navigation at the canonical GET URL.
	svc.approveErr = credservice.ErrApprovalTermsChanged
	failedPost := request(http.MethodPost, "/approve/deadbeef/continue", url.Values{
		"csrf_token":     {extractCSRF(t, pending.Body.String())},
		"approval_terms": {svc.view.Terms},
		"request_nonce":  {svc.view.RequestNonce},
	})
	expectPage(t, failedPost, http.StatusConflict, []string{
		`data-remaining-seconds="660"`,
		`data-refresh-url="/approve/deadbeef"`,
	}, []string{`data-refresh-url="/approve/deadbeef/continue"`})
	svc.approveErr = nil

	for _, state := range []credservice.RequestState{
		credservice.RequestApproved,
		credservice.RequestDeclined,
		credservice.RequestExpired,
		credservice.RequestCanceled,
	} {
		t.Run(string(state), func(t *testing.T) {
			svc.view.State = state
			page := request(http.MethodGet, "/approve/deadbeef", nil)
			expectPage(t, page, http.StatusOK, nil, []string{"data-remaining-seconds", "data-refresh-url", "data-close-tab", "You can close this tab.", "<script", "countdown.js"})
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
				`<script defer src="` + countdownAssetURL + `"></script>`,
			}, []string{"data-remaining-seconds"})

			// Revisiting the decided request via GET must not attempt to close the tab.
			revisit := request(http.MethodGet, "/approve/deadbeef", nil)
			expectPage(t, revisit, http.StatusOK, []string{tc.wantHeading},
				[]string{"data-close-tab", "You can close this tab.", "<script", "countdown.js"})
		})
	}
}

// The expiry navigation target must stay a same-origin /approve/ path. It is
// resolved with URL() rather than prefix checks, because browsers strip tabs
// and newlines and treat "\\" like "/" ("/\t/host", "/\\host").
func TestCountdownRejectsProtocolRelativeRefreshURL(t *testing.T) {
	js := string(countdownJS)
	for _, want := range []string{
		`new URL(raw, window.location.href)`,
		`resolved.origin !== window.location.origin`,
		`!resolved.pathname.startsWith("/approve/")`,
	} {
		if !strings.Contains(js, want) {
			t.Fatalf("countdown.js missing %q", want)
		}
	}
}

// TestCountdownRefreshURLBehaviour runs the compiled helper under node, when
// available, against hostile refresh URLs.
func TestCountdownRefreshURLBehaviour(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available")
	}
	const script = `
const src = require("fs").readFileSync(0, "utf8");
const m = src.match(/function sameOriginApprovePath[\s\S]*?\n    }\n/);
if (!m) { console.log("missing"); process.exit(0); }
const f = new Function("window", m[0] + "; return sameOriginApprovePath;")({
  location: { href: "https://gw.example/approve/abcd2345/continue", origin: "https://gw.example" },
});
const cases = {
  "/approve/abcd2345": "/approve/abcd2345",
  "//evil.example/approve/x": "",
  "/\\evil.example/approve/x": "",
  "/\t/evil.example/approve/x": "",
  "/\n\\evil.example/approve/x": "",
  "javascript:alert(1)": "",
  "https://evil.example/approve/x": "",
  "/other": "",
  "": "",
};
const bad = Object.entries(cases).filter(([in_, want]) => f(in_) !== want);
console.log(bad.length === 0 ? "ok" : JSON.stringify(bad));
`
	cmd := exec.Command(node, "-e", script)
	cmd.Stdin = strings.NewReader(string(countdownJS))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "ok" {
		t.Fatalf("sameOriginApprovePath mismatches: %s", got)
	}
}
