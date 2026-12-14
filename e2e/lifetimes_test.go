//go:build e2e

package e2e_test

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// TestIntegrationLifetimeMaximum drives the real gw binary against the real
// gateway with a gateway-wide maximum lifetime of 7d and a rule whose access
// entry sets a 30m idle timeout and a 1h maximum: gw caps shows both, gw add
// refuses a longer lifetime or never and prints the plain gw add, and a
// plain gw add is approved with the rule's terms and a hard deadline.
func TestIntegrationLifetimeMaximum(t *testing.T) {
	gwBin := buildRunGW(t, t.TempDir())
	gatewayBin := buildGatewayBinary(t)
	root := t.TempDir()
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)

	ca := enrolled.Namespace(t, time.Now())
	ca.MaxIdentityAge = config.Duration(30 * 24 * time.Hour)
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()

	const acl = "idp:ops"
	plain := f.yaml(issuer, "gateway-enrollment", "groups", acl, "", ca, enrolled.Token, "")
	for _, r := range [][2]string{
		{"lifetimes: {idle: 1h}\n", "lifetimes: {idle: 1h, max: 7d}\n"},
		{"  review-access: [\"" + acl + "\"]\n", "  review-access: {approvers: [\"" + acl + "\"], lifetimes: {idle: 30m, max: 1h}}\n"},
	} {
		if !strings.Contains(plain, r[0]) {
			t.Fatalf("config fixture lacks %q", r[0])
		}
		plain = strings.Replace(plain, r[0], r[1], 1)
	}
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(root, "gateway.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)

	ui := pki.httpClient(t, "localhost")
	ui.Jar, _ = cookiejar.New(nil)
	login := loadForm(t, ui, f.uiOrigin+"/", "/login")
	submitForm(t, ui, f.uiOrigin, login, http.StatusOK)

	dir := filepath.Join(root, "agent")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	env := runTestEnv(root, f)
	gw := func(extra []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, dir, append(env, extra...), gwBin, args...)
	}
	if got := gw([]string{"GW_CLIENT_TOKEN=" + enrolled.Token}, "init", "--name", "capped"); got.code != 0 || got.err != "" {
		t.Fatalf("gw init: %+v", got)
	}

	const review = "token:use=review@https://review.example.com"
	caps := gw(nil, "caps", "--full")
	for _, want := range []string{
		"lifetimes: idle=1h max=7d\n",
		"rule_lifetimes: 1\n  token:use review@https://review.example.com idle=30m max=1h\n",
	} {
		if caps.code != 0 || !strings.Contains(caps.out, want) {
			t.Fatalf("gw caps lacks %q: %+v", want, caps)
		}
	}

	for _, tc := range []struct {
		args        []string
		maximum     string
		alternative string
	}{
		{[]string{review, "--lifetime", "2h"}, "1h", "alternative: run: gw add '" + review + "'\n"},
		{[]string{review, "--lifetime", "never"}, "1h", "alternative: run: gw add '" + review + "'\n"},
		// The approval-free fixture rule is standing access with the
		// gateway-wide maximum: without --lifetime it needs no gw add.
		{[]string{"token:use=fixture@https://api.example.com", "--lifetime", "8d"}, "7d",
			"alternative: token:use=fixture@https://api.example.com (standing access: no gw add needed)\n"},
	} {
		got := gw(nil, append([]string{"add"}, tc.args...)...)
		for _, want := range []string{
			"request rejected; nothing was changed",
			"(lifetime_exceeds_maximum): The requested lifetime exceeds this pair's maximum lifetime of " + tc.maximum + ".",
			tc.alternative,
		} {
			if got.code != 1 || !strings.Contains(got.err, want) {
				t.Fatalf("gw add %v lacks %q: %+v", tc.args, want, got)
			}
		}
	}
	if got := gw(nil, "status", "--full"); got.code != 0 || !strings.Contains(got.out, "live_grants: 0\n") || !strings.Contains(got.out, "requests: 0\n") {
		t.Fatalf("refused adds left state: %+v", got)
	}

	add := gw(nil, "add", review)
	if add.code != 10 || !strings.Contains(add.out, "lifetime=default duration=30m refresh=true max_lifetime=1h") {
		t.Fatalf("plain gw add: %+v", add)
	}
	link := extractCLIField(t, add.out, "approval_url: ")
	resp, err := ui.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(page), "Extends on use, up to the maximum lifetime of 1h from approval.") {
		t.Fatal("approval page does not state the maximum lifetime")
	}
	id := strings.TrimPrefix(link, f.uiOrigin+"/approve/")
	form := loadForm(t, ui, link, "/approve/"+id+"/continue")
	if body := submitForm(t, ui, f.uiOrigin, form, http.StatusOK); !strings.Contains(body, "Access Approved") {
		t.Fatal("approval page did not confirm approval")
	}
	if got := gw(nil, "wait"); got.code != 0 {
		t.Fatalf("gw wait: %+v", got)
	}
	status := gw(nil, "status")
	if status.code != 0 || !strings.Contains(status.out, "max_lifetime=1h expires_at=") || !strings.Contains(status.out, " deadline=") {
		t.Fatalf("gw status does not show the capped grant: %+v", status)
	}
	expires := extractTerm(t, status.out, "expires_at=")
	deadline := extractTerm(t, status.out, "deadline=")
	if d := deadline.Sub(expires); d != 30*time.Minute {
		t.Fatalf("deadline %v is %v after expiry %v, want 30m (1h maximum, 30m idle timeout)", deadline, d, expires)
	}
}

// extractTerm returns the RFC 3339 time after key on a gw output line.
func extractTerm(t *testing.T, out, key string) time.Time {
	t.Helper()
	_, rest, ok := strings.Cut(out, key)
	if !ok {
		t.Fatalf("output lacks %s: %q", key, out)
	}
	value, _, _ := strings.Cut(rest, " ")
	value, _, _ = strings.Cut(value, "\n")
	at, err := time.Parse(time.RFC3339, value)
	if err != nil {
		t.Fatalf("%s%s: %v", key, value, err)
	}
	return at
}
