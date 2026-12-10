package statuspage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
)

var errDiscoveryUnavailable = errors.New("discovery unavailable")

// discoveryFailingAuth fails to build the identity provider's authorize URL,
// as when discovery cannot reach the provider.
type discoveryFailingAuth struct{ *stubUIAuth }

func (discoveryFailingAuth) LoginAuthorizeURL(context.Context, string, string, string, string) (string, error) {
	return "", errDiscoveryUnavailable
}

// startLoginFlow runs GET /login and POST /login, and returns the POST
// response with its body closed.
func startLoginFlow(t *testing.T, client *http.Client, baseURL string) *http.Response {
	t.Helper()
	resp, err := client.Get(baseURL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	csrf := extractCSRF(t, string(body))
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/login", strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	for _, c := range resp.Cookies() {
		if c.Name == loginCSRFCookieName {
			req.AddCookie(c)
		}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", baseURL)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

// finishLoginFlow sends the identity provider's redirect back to
// /login/callback with the given extra query parameters.
func finishLoginFlow(t *testing.T, client *http.Client, baseURL string, started *http.Response, query url.Values) int {
	t.Helper()
	if started.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /login = %d, want 303", started.StatusCode)
	}
	loc, err := url.Parse(started.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	query.Set("state", loc.Query().Get("state"))
	req, _ := http.NewRequest(http.MethodGet, baseURL+"/login/callback?"+query.Encode(), nil)
	for _, c := range started.Cookies() {
		if c.Name == loginTxCookieName {
			req.AddCookie(c)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// Failed sign-ins come from people the gateway has not authenticated, so
// they go to the output stream but stay out of the gateway log window.
func TestFailedLoginsStayOutOfWindow(t *testing.T) {
	for _, tc := range []struct {
		event, code string
		status      int
	}{
		{"ui_login_start_failed", "discovery_failed", http.StatusBadGateway},
		{"ui_login_failed", "provider_denied", http.StatusForbidden},
		{"ui_login_failed", "exchange_failed", http.StatusForbidden},
		{"ui_login_failed", "session_capacity", http.StatusServiceUnavailable},
	} {
		t.Run(tc.code, func(t *testing.T) {
			cfg := testStatusConfig()
			cfg.Access[config.BuiltinPermSessions] = &config.AccessEntry{Principals: []string{"user:approver-1", "user:approver-2"}}
			svc, err := credservice.NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 50))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = svc.Close() })

			var out bytes.Buffer
			log := auditlog.New(&out, 50)
			stub := &stubUIAuth{failExchange: tc.code == "exchange_failed"}
			var auth UIAuthClient = stub
			if tc.code == "discovery_failed" {
				auth = discoveryFailingAuth{stub}
			}
			h := NewHandler(svc, auth, log, "gw1")
			if tc.code == "session_capacity" {
				// Another approver holds the only session slot.
				h.maxSessions = 1
				if err := h.createSession(httptest.NewRecorder(), stub.Issuer(), idp.User{Sub: "approver-2", Username: "approver-2"}); err != nil {
					t.Fatal(err)
				}
			}
			ts, client := newStatusTLSServer(t, h)

			started := startLoginFlow(t, client, ts.URL)
			status := started.StatusCode
			switch tc.code {
			case "provider_denied":
				status = finishLoginFlow(t, client, ts.URL, started, url.Values{"error": {"access_denied"}})
			case "exchange_failed", "session_capacity":
				status = finishLoginFlow(t, client, ts.URL, started, url.Values{"code": {"ok"}})
			}
			if status != tc.status {
				t.Fatalf("sign-in status = %d, want %d", status, tc.status)
			}
			got := out.String()
			if !strings.Contains(got, `"msg":"`+tc.event+`"`) || !strings.Contains(got, `"code":"`+tc.code+`"`) || strings.Contains(got, "unauthenticated") {
				t.Fatalf("output stream = %s, want %s %s without the window marker", got, tc.event, tc.code)
			}
			for _, line := range log.Window().Lines {
				if strings.Contains(string(line), `"code":"`+tc.code+`"`) {
					t.Fatalf("a failed sign-in entered the gateway log window: %s", line)
				}
			}
		})
	}
}
