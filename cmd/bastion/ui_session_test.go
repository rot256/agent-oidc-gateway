package main

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

const fixtureBaseURLLine = "  base-url: https://status.internal\n"

func withUISession(block string) func([]byte) []byte {
	return func(plain []byte) []byte {
		return []byte(strings.Replace(string(plain), fixtureBaseURLLine, fixtureBaseURLLine+block, 1))
	}
}

func maxAge(d time.Duration) int { return int(d / time.Second) }

// TestReloadAppliesUISessionLifetime checks that a reload changing
// status-page.session is accepted without a restart and applies at once:
// a session older than the new maximum ends, and new sign-ins get it.
func TestReloadAppliesUISessionLifetime(t *testing.T) {
	f := startReloadFixture(t, false, func(_ *gatewayOptions, plain *string) {
		*plain = string(withUISession("  session:\n    idle: 12h\n    max: 2d\n")([]byte(*plain)))
	})
	if !strings.Contains(f.plaintext, "    max: 2d\n") {
		t.Fatal("fixture lacks status-page.session")
	}
	client := newStatusHTTPClient(t, f.caPEM)
	defer client.CloseIdleConnections()
	base := "https://" + f.gateway.statusAddr
	user := idp.User{Sub: "approver-1", Username: "approver-1"}
	if ck := signInStatusUI(t, client, base, f.uiAuth, user); ck.MaxAge != maxAge(48*time.Hour) {
		t.Fatalf("session cookie MaxAge = %d, want the configured 2d", ck.MaxAge)
	}
	get := func() *http.Response {
		t.Helper()
		resp, err := client.Get(base + "/")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp
	}
	if resp := get(); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / signed in = %d, want 200", resp.StatusCode)
	}

	time.Sleep(1100 * time.Millisecond)
	shorter := strings.Replace(f.plaintext, "    idle: 12h\n    max: 2d\n", "    idle: 1s\n    max: 1s\n", 1)
	if err := f.gateway.svc.Reload(f.encrypted(t, shorter)); err != nil {
		t.Fatalf("reload changing status-page.session: %v", err)
	}
	if resp := get(); resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/login") {
		t.Fatalf("GET / with a session older than the reloaded max = %d %q, want a redirect to /login", resp.StatusCode, resp.Header.Get("Location"))
	}
	if ck := signInStatusUI(t, client, base, f.uiAuth, user); ck.MaxAge != 1 {
		t.Fatalf("session cookie MaxAge after reload = %d, want 1", ck.MaxAge)
	}

	// The listener fields of status-page still need a restart.
	moved := strings.Replace(shorter, fixtureBaseURLLine, "  base-url: https://other.internal\n", 1)
	expectReloadError(t, f.gateway, f.encrypted(t, moved), "status-page configuration change requires restart")
}

// TestLockedStartupUsesUISessionLifetime checks that a locked Bastion instance reads
// status-page.session from the cleartext bootstrap: sign-in while locked
// gets the configured maximum, and so does sign-in after unlock.
func TestLockedStartupUsesUISessionLifetime(t *testing.T) {
	const passphrase = "gateway-unlock-passphrase"
	symRecip := testSymRecipient
	encYAML, caPEM := makeGatewayFixture(t, "https://idp.example.com", [][]string{{symRecip}}, 0,
		map[string]string{symRecip: passphrase}, withUISession("  session: {max: 3d}\n"))
	uiAuth := &e2eUIAuth{}
	gw, err := startGateway(gatewayOptions{
		rawYAML:           encYAML,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{symRecip},
		uiAuthOverride:    uiAuth,
		log:               auditlog.New(&bytes.Buffer{}, 50),
	})
	if err != nil {
		t.Fatalf("locked startup with status-page.session: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		gw.shutdown(ctx)
	})
	if !gw.svc.IsLocked() {
		t.Fatal("Bastion started unlocked")
	}
	client := newStatusHTTPClient(t, caPEM)
	defer client.CloseIdleConnections()
	base := "https://" + gw.statusAddr
	user := idp.User{Sub: "approver-1", Username: "approver-1"}
	if ck := signInStatusUI(t, client, base, uiAuth, user); ck.MaxAge != maxAge(72*time.Hour) {
		t.Fatalf("locked sign-in cookie MaxAge = %d, want the configured 3d", ck.MaxAge)
	}
	if err := gw.svc.Unlock(t.Context(), config.UnlockInput{HasPassphrase: true, Passphrase: secret.New(passphrase)}); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if ck := signInStatusUI(t, client, base, uiAuth, user); ck.MaxAge != maxAge(72*time.Hour) {
		t.Fatalf("unlocked sign-in cookie MaxAge = %d, want the configured 3d", ck.MaxAge)
	}
}

// TestStatusOverridesWithUnreadableBootstrap pins the contract of
// -status-addr, -status-cert and -status-key when the bootstrap cannot be
// read: an unattended startup takes the listen and session settings from
// the decrypted config, and a locked startup is refused.
func TestStatusOverridesWithUnreadableBootstrap(t *testing.T) {
	opts := bootstrapOptions{statusAddr: "127.0.0.1:8444", statusCert: "status.crt", statusKey: "status.key", unlockPrincipals: []string{"user:alice"}}
	// No status-page.addr: the bootstrap parse fails and is tolerated.
	bs, err := opts.parse([]byte("listen: {addr: '127.0.0.1:8443', cert: listen.crt, key: listen.key}\nstatus-page: {session: {max: 3d}}\n"))
	if err != nil {
		t.Fatalf("parse with all status overrides: %v", err)
	}
	if _, err := completeBootstrap(bs, nil, true); err == nil {
		t.Fatal("locked startup accepted an unreadable bootstrap")
	}
	var cfg config.Config
	cfg.Listen.Addr, cfg.Listen.Cert, cfg.Listen.Key = "127.0.0.1:8443", "listen.crt", secret.New("listen.key")
	maxLifetime := config.Lifetime(72 * time.Hour)
	cfg.StatusPage.Session.Max = &maxLifetime
	got, err := completeBootstrap(bs, &cfg, false)
	if err != nil {
		t.Fatalf("unattended startup: %v", err)
	}
	if got.ListenAddr != "127.0.0.1:8443" || got.Session != (config.UISessionLifetime{Idle: 24 * time.Hour, Max: 72 * time.Hour}) {
		t.Fatalf("unattended bootstrap = listen %q session %+v, want the decrypted config's", got.ListenAddr, got.Session)
	}
}
