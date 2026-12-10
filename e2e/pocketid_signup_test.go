//go:build e2e

package e2e_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"

	"github.com/chromedp/chromedp"
)

func TestE2EPocketIDInviteIsSentInBody(t *testing.T) {
	if os.Getenv("E2E_CHROME_BIN") == "" {
		if _, chromeErr := exec.LookPath("google-chrome"); chromeErr != nil {
			if _, chromiumErr := exec.LookPath("chromium"); chromiumErr != nil {
				t.Skip("Chrome is required")
			}
		}
	}
	const token = "synthetic-invite"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/api/signup" || r.URL.RawQuery != "" {
			t.Error("Pocket ID signup must use a fixed URL with no query")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var payload struct {
			Token string `json:"token"`
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("signup content type = %q, want application/json", got)
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.Token != token {
			t.Error("Pocket ID signup body omitted the invite token")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()

	ctx, _ := newHeadlessBrowser(t, newE2EPKI(t, t.TempDir()))
	if err := chromedp.Do(ctx, chromedp.Navigate(server.URL)); err != nil {
		t.Fatal(err)
	}
	status, err := signUpPocketID(ctx, pocketIDSignup{Username: "tester", Token: token})
	if err != nil || status != http.StatusCreated {
		t.Fatalf("signup status = %d, error = %v", status, err)
	}
}
