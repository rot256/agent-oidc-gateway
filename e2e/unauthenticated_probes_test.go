//go:build e2e

package e2e_test

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/enroll"
)

var probeCSRFPattern = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

// runUnauthenticatedProbes exercises the deployed gateway over its real
// TLS listeners. It intentionally stays black-box: all assertions are made on
// network responses, not on handler internals.
func runUnauthenticatedProbes(t *testing.T, f lifecycle, bearer string, secrets []string) {
	t.Helper()
	uiURL := f.uiOrigin

	t.Run("UI authentication CSRF and framing", func(t *testing.T) {
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		client := f.pki.httpClient(t, "localhost")
		client.Jar = jar
		client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }

		resp, err := client.Get(uiURL + "/login")
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /login returned %d", resp.StatusCode)
		}
		for header, want := range map[string]string{
			"Content-Security-Policy": "frame-ancestors 'none'",
			"X-Content-Type-Options":  "nosniff",
			"Referrer-Policy":         "same-origin",
			"Cache-Control":           "no-store",
		} {
			if !strings.Contains(resp.Header.Get(header), want) {
				t.Errorf("%s = %q, want it to contain %q", header, resp.Header.Get(header), want)
			}
		}
		assertResponseDoesNotLeak(t, resp, body, secrets)

		match := probeCSRFPattern.FindSubmatch(body)
		if len(match) != 2 {
			t.Fatal("login page did not contain a CSRF token")
		}
		form := url.Values{"csrf_token": {string(match[1])}}
		req, err := http.NewRequest(http.MethodPost, uiURL+"/login", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://attacker.invalid")
		resp, err = client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("cross-origin login POST returned %d, want 403", resp.StatusCode)
		}
		assertResponseDoesNotLeak(t, resp, body, secrets)

		resp, err = client.Get(uiURL + "/")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
			t.Errorf("unauthenticated UI root returned %d Location=%q, want 303 /login", resp.StatusCode, resp.Header.Get("Location"))
		}

		req, err = http.NewRequest(http.MethodPost, uiURL+"/revoke/all", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err = client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("unauthenticated revoke returned %d, want 401", resp.StatusCode)
		}
		assertResponseDoesNotLeak(t, resp, body, secrets)
	})

	t.Run("malformed request isolation", func(t *testing.T) {
		client := f.agent(t, nil)
		client.Timeout = 5 * time.Second
		req, err := http.NewRequest(http.MethodPost, f.agentOrigin+enroll.RouteEnroll, strings.NewReader(strings.Repeat("{", (64<<10)+1)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+bearer)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("oversized enrollment request did not terminate: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(body), "body_too_large") {
			t.Errorf("oversized enrollment request returned %d %q, want 413 body_too_large", resp.StatusCode, body)
		}
		assertResponseDoesNotLeak(t, resp, body, secrets)

		uiClient := f.pki.httpClient(t, "localhost")
		uiClient.Timeout = 2 * time.Second
		uiResp, err := uiClient.Get(uiURL + "/login")
		if err != nil {
			t.Fatalf("UI stopped serving after malformed enrollment request: %v", err)
		}
		_ = uiResp.Body.Close()
		if uiResp.StatusCode != http.StatusOK {
			t.Errorf("UI returned %d after malformed enrollment request", uiResp.StatusCode)
		}
	})
}

func assertResponseDoesNotLeak(t *testing.T, resp *http.Response, body []byte, secrets []string) {
	t.Helper()
	if got := resp.Header.Get("Server"); got != "" {
		t.Errorf("response exposed Server header %q", got)
	}
	if got := resp.Header.Get("X-Powered-By"); got != "" {
		t.Errorf("response exposed X-Powered-By header %q", got)
	}
	text := string(body)
	for _, secret := range secrets {
		if secret != "" && strings.Contains(text, secret) {
			t.Errorf("response leaked a configured secret")
		}
	}
	for _, marker := range []string{"/home/", "runtime/debug", "goroutine ", "go1.27"} {
		if strings.Contains(text, marker) {
			t.Errorf("response exposed internal marker %q", marker)
		}
	}
}
