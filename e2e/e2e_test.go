//go:build e2e

package e2e_test

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func envOrSkip(t *testing.T, key string) string {
	t.Helper()
	value := os.Getenv(key)
	if value == "" {
		t.Skipf("%s is required for the external identity provider tests", key)
	}
	return value
}

func TestE2E_PocketID_And_Keycloak(t *testing.T) {
	pocketBackend := envOrSkip(t, "E2E_POCKETID_URL")
	pocketAPIKey := envOrSkip(t, "E2E_POCKETID_API_KEY")
	pocketProxyPort := envOrSkip(t, "E2E_POCKETID_PROXY_PORT")
	kcBackend := envOrSkip(t, "E2E_KEYCLOAK_URL")
	kcAdminUser := envOrSkip(t, "E2E_KEYCLOAK_ADMIN_USER")
	kcAdminPass := envOrSkip(t, "E2E_KEYCLOAK_ADMIN_PASS")
	kcProxyPort := envOrSkip(t, "E2E_KEYCLOAK_PROXY_PORT")

	bin := buildGatewayBinary(t)
	pki := newE2EPKI(t, t.TempDir())

	t.Run("PocketID", func(t *testing.T) {
		f := newLifecycle(t, pki)
		pocket := provisionPocketID(t, pki, pocketBackend, "127.0.0.1:"+pocketProxyPort, pocketAPIKey, []string{f.uiOrigin + "/login/callback"})
		ca := enrolled.Namespace(t, time.Now())
		plain := f.yaml(pocket.issuerURL, pocket.clientID, "groups", "idp:ops", "unlock: [\"idp:ops\"]\n", ca, enrolled.Token, "")
		dir := t.TempDir()
		path := filepath.Join(dir, "baxter.yaml")
		enrolled.WritePrivateFile(t, path, encryptSOPSConfig(t, []byte(plain), []string{testSymRecipient}, map[string]string{testSymRecipient: lifecyclePassphrase}))
		proc := startGatewayProcess(t, bin, f, path, []string{testSymRecipient}, "")
		f.wait(t)
		bootstrap := f.agent(t, nil)
		check := enrollproto.CheckRequest{Origin: f.agentOrigin}
		f.expect(t, bootstrap, enroll.RouteEnrollCheck, enrolled.Token, check, http.StatusServiceUnavailable, nil)

		signInViaPocketID(t, pocket.bobCtx, f.uiOrigin+"/unlock", f.uiOrigin, false)
		if fields, err := chromedp.Run(pocket.bobCtx, chromedp.Evaluate[int](`document.querySelectorAll('input[name="passphrase"]').length`)); err != nil || fields != 0 {
			t.Fatalf("unauthorized user received unlock form (fields=%d, error=%v)", fields, err)
		}

		signInViaPocketID(t, pocket.aliceCtx, f.uiOrigin+"/unlock", f.uiOrigin, true)
		if err := chromedp.Do(pocket.aliceCtx,
			chromedp.SendKeys(chromedp.CSS(`input[name="passphrase"]`), lifecyclePassphrase),
			chromedp.Click(chromedp.CSS(`form[action="/unlock"] button`)),
		); err != nil {
			t.Fatal(err)
		}
		parsed, err := ca.ValidateAndParseCA()
		if err != nil {
			t.Fatal(err)
		}
		waitForCheck(t, f, bootstrap, enrolled.Token, parsed.SPKIDigest)
		_, cert := f.enroll(t, bootstrap, enrolled.Token)
		_, csr := enrolled.CSR(t)
		f.expect(t, f.agent(t, cert), enroll.RouteRenew, "", enrollproto.RenewRequest{CSR: csr}, http.StatusOK, nil)
		if strings.Contains(proc.logs.String(), lifecyclePassphrase) {
			t.Fatal("unlock passphrase appeared in logs")
		}
	})

	t.Run("Keycloak", func(t *testing.T) {
		f := newLifecycle(t, pki)
		kc := provisionKeycloak(t, pki, kcBackend, "127.0.0.1:"+kcProxyPort, kcAdminUser, kcAdminPass, []string{f.uiOrigin + "/login/callback"})
		dir := t.TempDir()
		identity := agekey.NewX25519(t)
		keyPath := filepath.Join(dir, "identity.age")
		enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
		plain := f.yaml(kc.issuerURL, kc.clientID, "", "idp:ops", "", enrolled.Namespace(t, time.Now()), enrolled.Token, "")
		path := filepath.Join(dir, "baxter.yaml")
		recipient := identity.Recipient().String()
		enrolled.WritePrivateFile(t, path, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
		startGatewayProcess(t, bin, f, path, []string{recipient}, keyPath)

		f.wait(t)
		ctx, cancel := newHeadlessBrowser(t, pki)
		defer cancel()
		signInViaKeycloak(t, ctx, f.uiOrigin+"/", f.uiOrigin, kc.username, kc.password)
		waitForBodyText(t, ctx, "Active Agents", 10*time.Second)
		issued, cert := f.enroll(t, f.agent(t, nil), enrolled.Token)
		var renewed enrollproto.RenewResponse
		_, csr := enrolled.CSR(t)
		f.expect(t, f.agent(t, cert), enroll.RouteRenew, "", enrollproto.RenewRequest{CSR: csr}, http.StatusOK, &renewed)
		if renewed.PrincipalID != issued.PrincipalID {
			t.Fatal(fmt.Errorf("renewal returned a different principal"))
		}
	})
}
