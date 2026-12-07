//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

type pocketIDSetup struct {
	issuerURL string
	clientID  string
	aliceID   string
	bobID     string
	aliceCtx  context.Context
	bobCtx    context.Context
}

func provisionPocketID(t *testing.T, pki *e2ePKI, backendHTTP, proxyAddr, apiKey string, callbackURLs []string) *pocketIDSetup {
	t.Helper()
	issuerURL := startTLSProxy(t, pki, proxyAddr, backendHTTP)
	hc := pki.httpClient(t, "localhost")

	// Wait for Pocket ID OIDC discovery to become reachable through the TLS proxy.
	deadline := time.Now().Add(60 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		resp, err := hc.Get(issuerURL + "/.well-known/openid-configuration")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("Pocket ID discovery at %s did not become ready", issuerURL)
	}

	apiHeaders := map[string]string{
		"Content-Type": "application/json",
		"X-API-KEY":    apiKey,
	}

	// 1. Create "ops" user group.
	code, grpBody := httpJSON(t, hc, http.MethodPost, issuerURL+"/api/user-groups", apiHeaders,
		strings.NewReader(`{"name":"ops","friendlyName":"Ops"}`))
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("Pocket ID create group failed: status=%d body=%s", code, string(grpBody))
	}
	var grpResp struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(grpBody, &grpResp); err != nil || grpResp.ID == "" {
		t.Fatalf("parse Pocket ID group response: %v body=%s", err, string(grpBody))
	}

	createUser := func(username, email, firstName string, groupIDs []string) string {
		payload, _ := json.Marshal(map[string]any{
			"username":      username,
			"email":         email,
			"firstName":     firstName,
			"lastName":      "Example",
			"displayName":   firstName + " Example",
			"emailVerified": true,
			"userGroupIds":  groupIDs,
		})
		st, data := httpJSON(t, hc, http.MethodPost, issuerURL+"/api/users", apiHeaders, bytes.NewReader(payload))
		if st != http.StatusCreated && st != http.StatusOK {
			t.Fatalf("Pocket ID create user %s failed: status=%d body=%s", username, st, string(data))
		}
		var u struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(data, &u); err != nil || u.ID == "" {
			t.Fatalf("parse Pocket ID user %s: %v body=%s", username, err, string(data))
		}
		return u.ID
	}

	aliceID := createUser("alice", "alice@example.com", "Alice", []string{grpResp.ID})
	bobID := createUser("bob", "bob@example.com", "Bob", []string{})

	// 2. Register one plain OIDC login client (public PKCE, no API/PAR/scopes).
	clientPayload, _ := json.Marshal(map[string]any{
		"id":           "gateway-e2e",
		"name":         "Gateway E2E",
		"callbackURLs": callbackURLs,
		"isPublic":     true,
		"pkceEnabled":  true,
		"skipConsent":  true,
	})
	code, clientBody := httpJSON(t, hc, http.MethodPost, issuerURL+"/api/oidc/clients", apiHeaders, bytes.NewReader(clientPayload))
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("Pocket ID create OIDC client failed: status=%d body=%s", code, string(clientBody))
	}

	// 3. Enroll a real WebAuthn passkey per user in their own Chrome profile.
	enrollPasskey := func(userID, username string) context.Context {
		ctx, _ := newHeadlessBrowser(t, pki)

		st, tokBody := httpJSON(t, hc, http.MethodPost, issuerURL+"/api/users/"+userID+"/one-time-access-token", apiHeaders, strings.NewReader(`{}`))
		if st != http.StatusCreated && st != http.StatusOK {
			t.Fatalf("Pocket ID create one-time token for %s: status=%d body=%s", username, st, string(tokBody))
		}
		var tokResp struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(tokBody, &tokResp); err != nil || tokResp.Token == "" {
			t.Fatalf("parse one-time token for %s: %v body=%s", username, err, string(tokBody))
		}

		// Navigate to Pocket ID origin and exchange the one-time token for a session cookie.
		if err := chromedp.Do(ctx, chromedp.Navigate(issuerURL+"/login")); err != nil {
			t.Fatalf("navigate /login for %s: %v", username, err)
		}
		exchStatus, err := chromedp.Run(ctx, chromedp.Evaluate[int](fmt.Sprintf(`(async () => {
			const resp = await fetch('/api/one-time-access-token/' + encodeURIComponent(%q), {
				method: 'POST',
				credentials: 'include'
			});
			return resp.status;
		})()`, tokResp.Token), chromedp.EvalAwaitPromise))
		if err != nil || exchStatus != http.StatusOK {
			t.Fatalf("exchange one-time access token for %s: status=%d err=%v", username, exchStatus, err)
		}

		// Open /settings/account and register a real WebAuthn passkey via the virtual authenticator.
		if err := chromedp.Do(ctx, chromedp.Navigate(issuerURL+"/settings/account")); err != nil {
			t.Fatalf("navigate /settings/account for %s: %v", username, err)
		}
		waitAndClickButton(t, ctx, "Add Passkey", 15*time.Second)

		// Wait until Pocket ID records the new WebAuthn credential on the backend.
		credDeadline := time.Now().Add(15 * time.Second)
		enrolled := false
		for time.Now().Before(credDeadline) {
			count, cerr := chromedp.Run(ctx, chromedp.Evaluate[int](`(async () => {
				const resp = await fetch('/api/webauthn/credentials', { credentials: 'include' });
				if (!resp.ok) return -1;
				const data = await resp.json();
				return Array.isArray(data) ? data.length : 0;
			})()`, chromedp.EvalAwaitPromise))
			if cerr == nil && count > 0 {
				enrolled = true
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		if !enrolled {
			body, _ := chromedp.Run(ctx, chromedp.OuterHTML(chromedp.CSS("body")))
			t.Fatalf("passkey enrollment did not persist for %s; body: %.800s", username, body)
		}

		// Clear Pocket ID cookies so subsequent gateway logins perform real passkey auth!
		clearBrowserCookies(t, ctx)
		return ctx
	}

	aliceCtx := enrollPasskey(aliceID, "alice")
	bobCtx := enrollPasskey(bobID, "bob")

	return &pocketIDSetup{
		issuerURL: issuerURL,
		clientID:  "gateway-e2e",
		aliceID:   aliceID,
		bobID:     bobID,
		aliceCtx:  aliceCtx,
		bobCtx:    bobCtx,
	}
}

// signInViaPocketID completes gateway /login -> Pocket ID WebAuthn passkey -> /login/callback.
func signInViaPocketID(t *testing.T, ctx context.Context, startURL, uiBaseURL string, allowed bool) {
	t.Helper()
	if err := chromedp.Do(ctx, chromedp.Navigate(startURL)); err != nil {
		t.Fatalf("navigate %s: %v", startURL, err)
	}
	waitForURLContains(t, ctx, "/login", 15*time.Second)
	waitAndClickButton(t, ctx, "Sign in", 10*time.Second)

	// Pocket ID authorize/login screen: click "Sign in" or "Authenticate" to trigger passkey.
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		loc, _ := chromedp.Run(ctx, chromedp.Location())
		if allowed && strings.HasPrefix(loc, uiBaseURL) && !strings.Contains(loc, "/login") {
			return
		}
		if !allowed && strings.HasPrefix(loc, uiBaseURL+"/login/callback") {
			body, _ := chromedp.Run(ctx, chromedp.Text(chromedp.CSS("body")))
			if strings.Contains(body, "not authorized") {
				return
			}
		}
		if !strings.HasPrefix(loc, uiBaseURL) {
			if clickButtonByText(ctx, "Sign in") == nil ||
				clickButtonByText(ctx, "Authenticate") == nil ||
				clickButtonByText(ctx, "Continue") == nil {
				time.Sleep(1500 * time.Millisecond)
				continue
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	loc, _ := chromedp.Run(ctx, chromedp.Location())
	body, _ := chromedp.Run(ctx, chromedp.OuterHTML(chromedp.CSS("body")))
	t.Fatalf("Pocket ID passkey login did not return to gateway %s (last=%q)\nbody: %.800s", uiBaseURL, loc, body)
}

type keycloakSetup struct {
	issuerURL string
	clientID  string
	username  string
	password  string
}

func provisionKeycloak(t *testing.T, pki *e2ePKI, backendHTTP, proxyAddr, adminUser, adminPass string, callbackURLs []string) *keycloakSetup {
	t.Helper()
	baseURL := startTLSProxy(t, pki, proxyAddr, backendHTTP)
	hc := pki.httpClient(t, "localhost")

	// Wait for Keycloak master realm discovery to come up.
	deadline := time.Now().Add(90 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		resp, err := hc.Get(baseURL + "/realms/master/.well-known/openid-configuration")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(1 * time.Second)
	}
	if !ready {
		t.Fatalf("Keycloak at %s did not become ready", baseURL)
	}

	// Obtain admin access token.
	form := url.Values{
		"grant_type": {"password"},
		"client_id":  {"admin-cli"},
		"username":   {adminUser},
		"password":   {adminPass},
	}
	st, tokData := httpJSON(t, hc, http.MethodPost, baseURL+"/realms/master/protocol/openid-connect/token",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, strings.NewReader(form.Encode()))
	if st != http.StatusOK {
		t.Fatalf("Keycloak admin token failed: status=%d body=%s", st, string(tokData))
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(tokData, &tokResp); err != nil || tokResp.AccessToken == "" {
		t.Fatalf("parse Keycloak admin token: %v", err)
	}
	authHeaders := map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Bearer " + tokResp.AccessToken,
	}

	// Create realm "gateway" with group "ops", client "gateway-kc" (PKCE S256 + groups mapper), and user "kc-alice".
	realmPayload, _ := json.Marshal(map[string]any{
		"realm":   "gateway",
		"enabled": true,
		"groups": []map[string]any{
			{"name": "ops"},
		},
		"clients": []map[string]any{
			{
				"clientId":                  "gateway-kc",
				"enabled":                   true,
				"publicClient":              true,
				"protocol":                  "openid-connect",
				"standardFlowEnabled":       true,
				"directAccessGrantsEnabled": false,
				"redirectUris":              callbackURLs,
				"attributes": map[string]string{
					"pkce.code.challenge.method": "S256",
				},
				"protocolMappers": []map[string]any{
					{
						"name":            "groups",
						"protocol":        "openid-connect",
						"protocolMapper":  "oidc-group-membership-mapper",
						"consentRequired": false,
						"config": map[string]string{
							"claim.name":           "groups",
							"full.path":            "false",
							"id.token.claim":       "true",
							"access.token.claim":   "true",
							"userinfo.token.claim": "true",
						},
					},
				},
			},
		},
		"users": []map[string]any{
			{
				"username":      "kc-alice",
				"email":         "kc-alice@example.com",
				"firstName":     "Alice",
				"lastName":      "Keycloak",
				"enabled":       true,
				"emailVerified": true,
				"groups":        []string{"/ops"},
				"credentials": []map[string]any{
					{
						"type":      "password",
						"value":     "e2e-kc-user-pass",
						"temporary": false,
					},
				},
			},
		},
	})
	st, respBody := httpJSON(t, hc, http.MethodPost, baseURL+"/admin/realms", authHeaders, bytes.NewReader(realmPayload))
	if st != http.StatusCreated && st != http.StatusNoContent {
		t.Fatalf("Keycloak create realm failed: status=%d body=%s", st, string(respBody))
	}

	issuerURL := baseURL + "/realms/gateway"
	// Verify gateway realm discovery works.
	st, discBody := httpJSON(t, hc, http.MethodGet, issuerURL+"/.well-known/openid-configuration", nil, nil)
	if st != http.StatusOK || !strings.Contains(string(discBody), `"S256"`) {
		t.Fatalf("Keycloak realm discovery failed: status=%d body=%s", st, string(discBody))
	}

	return &keycloakSetup{
		issuerURL: issuerURL,
		clientID:  "gateway-kc",
		username:  "kc-alice",
		password:  "e2e-kc-user-pass",
	}
}

func signInViaKeycloak(t *testing.T, ctx context.Context, startURL, uiBaseURL, username, password string) {
	t.Helper()
	if err := chromedp.Do(ctx, chromedp.Navigate(startURL)); err != nil {
		t.Fatalf("navigate %s: %v", startURL, err)
	}
	waitForURLContains(t, ctx, "/login", 15*time.Second)
	waitAndClickButton(t, ctx, "Sign in", 10*time.Second)

	waitForURLContains(t, ctx, "/realms/gateway/protocol/openid-connect/auth", 20*time.Second)
	if err := chromedp.Do(ctx,
		chromedp.WaitVisible(chromedp.ID("username")),
		chromedp.SendKeys(chromedp.ID("username"), username),
		chromedp.SendKeys(chromedp.ID("password"), password),
		chromedp.Click(chromedp.ID("kc-login")),
	); err != nil {
		t.Fatalf("Keycloak login form submit failed: %v", err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		loc, _ := chromedp.Run(ctx, chromedp.Location())
		if strings.HasPrefix(loc, uiBaseURL) && !strings.Contains(loc, "/login") {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	loc, _ := chromedp.Run(ctx, chromedp.Location())
	t.Fatalf("Keycloak login did not return to %s (last=%q)", uiBaseURL, loc)
}
