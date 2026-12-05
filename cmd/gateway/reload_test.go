package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
)

const reloadOrigin = "https://api.example.internal"

type reloadFixture struct {
	fileKeyPath    string
	replacementKey *age.X25519Identity
	gateway        *runningGateway
	plaintext      string
	path           string
	groups         [][]string
}

func startReloadFixture(t *testing.T, watch bool, edits ...func(*gatewayOptions, *string)) *reloadFixture {
	t.Helper()
	identity := agekey.NewX25519(t)
	recipient := identity.Recipient().String()
	f := &reloadFixture{groups: [][]string{{recipient}}, replacementKey: agekey.NewX25519(t)}
	var options gatewayOptions
	raw, _ := makeGatewayFixture(t, "https://idp.example.com", f.groups, 0, nil, func(plain []byte) []byte {
		f.plaintext = strings.NewReplacer(
			"\nclients:", "\nclients:\n  removed-client:\n    token_hash: "+config.HashClientToken("gwc_removed_client"),
			"\naccess:", "\n  api: [\"token:use api\"]\n  pending: [\"token:use pending\"]\naccess:\n  api: none\n  pending: [\"user:approver-1\"]",
		).Replace(string(plain)) + `secrets:
  api:
    value: original-value
    destinations: [https://api.example.internal]
    inject: {header: "Authorization: Bearer {}"}
  pending:
    value: another-value
    destinations: [https://api.example.internal]
    inject: {header: "Authorization: Bearer {}"}
`
		for _, edit := range edits {
			edit(&options, &f.plaintext)
		}
		return []byte(f.plaintext)
	})
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "identity.age")
	f.fileKeyPath = keyPath
	if err := os.WriteFile(keyPath, []byte(identity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if watch {
		f.path = filepath.Join(dir, "gateway.sops.yaml")
		if err := os.WriteFile(f.path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	opts := gatewayOptions{
		configPath:        f.path,
		rawYAML:           raw,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{recipient, f.replacementKey.Recipient().String()},
		ageKeyFiles:       []string{keyPath},
		uiAuthOverride:    &e2eUIAuth{},
		log:               auditlog.New(io.Discard, 200),
		managerOpts:       options.managerOpts,
	}
	gw := startReloadGateway(t, opts)
	f.gateway = gw
	return f
}

func startReloadGateway(t *testing.T, opts gatewayOptions) *runningGateway {
	t.Helper()
	gw, err := startGateway(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		gw.shutdown(ctx)
	})
	return gw
}

func (f *reloadFixture) encrypted(t *testing.T, plaintext string) []byte {
	t.Helper()
	return encryptGatewayFixture(t, []byte(plaintext), f.groups, 0, nil)
}

func (f *reloadFixture) request(t *testing.T, client, session, name string) *credservice.RequestAccessResult {
	t.Helper()
	res, err := f.gateway.svc.RequestAccess(context.Background(), credservice.RequestAccessInput{
		Client:     client,
		SessionKey: session,
		Pairs:      []credservice.PairInput{{Permission: "token:use", Target: name + "@" + reloadOrigin}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func (f *reloadFixture) assertValue(t *testing.T, token, want string) {
	t.Helper()
	auth, err := f.gateway.svc.AuthorizeToken(context.Background(), token, reloadOrigin)
	if err != nil || auth.SecretValue != want {
		t.Fatalf("token did not authorize with expected secret: %v", err)
	}
}

func TestReloadConfigReconcilesSessions(t *testing.T) {
	f := startReloadFixture(t, false)
	svc := f.gateway.svc
	ctx := context.Background()
	grant := f.request(t, "test-agent", "", "api")
	token := grant.Tokens[0].Token
	removed := f.request(t, "removed-client", "", "api")
	done, live := svc.SessionLive(removed.SessionID)
	if !live {
		t.Fatal("missing second client session")
	}
	pending := f.request(t, "test-agent", grant.SessionKey, "pending")
	manual := f.request(t, "test-agent", "", "pending")
	if _, err := svc.ApproveRequest(ctx, manual.RequestID, "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	f.assertValue(t, token, "original-value")

	if err := svc.Reload([]byte(":: invalid SOPS")); err == nil {
		t.Fatal("accepted invalid replacement")
	}
	snap, err := svc.StatusSnapshot(ctx)
	if err != nil || snap.Reload.At.IsZero() || snap.Reload.Error == "" {
		t.Fatalf("missing reload failure status: %v", err)
	}
	f.assertValue(t, token, "original-value")
	restart := strings.Replace(f.plaintext, "instance: gw1", "instance: gw2", 1)
	if err := svc.Reload(f.encrypted(t, restart)); err == nil || !strings.Contains(err.Error(), "requires restart") {
		t.Fatalf("restart-only change = %v", err)
	}

	rotated := strings.Replace(f.plaintext, "original-value", "rotated-value", 1)
	if err := svc.Reload(f.encrypted(t, rotated)); err != nil {
		t.Fatal(err)
	}
	f.assertValue(t, token, "rotated-value")
	caps, err := svc.Capabilities(ctx, "test-agent", manual.SessionKey)
	if err != nil || len(caps.LiveGrants) != 1 {
		t.Fatalf("unrelated secret rotation dropped the manual grant: %v", err)
	}
	snap, err = svc.StatusSnapshot(ctx)
	if err != nil || snap.Reload.At.IsZero() || snap.Reload.Error != "" {
		t.Fatalf("missing successful reload status: %v", err)
	}

	restricted := strings.ReplaceAll(rotated, "\n  api: none\n", "\n")
	restricted = strings.ReplaceAll(restricted, "\n  pending: [\"user:approver-1\"]\n", "\n")
	restricted = strings.Replace(restricted, "\n  removed-client:\n    token_hash: "+config.HashClientToken("gwc_removed_client"), "", 1)
	if err := svc.Reload(f.encrypted(t, restricted)); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AuthorizeToken(ctx, token, reloadOrigin); err == nil {
		t.Fatal("revoked grant token still authorizes")
	}
	caps, err = svc.Capabilities(ctx, "test-agent", manual.SessionKey)
	if err != nil || len(caps.LiveGrants) != 0 {
		t.Fatalf("manual grant survived loss of approver ACL: %v", err)
	}
	if _, live := svc.SessionLive(grant.SessionID); !live {
		t.Fatal("retained client's session ended")
	}
	if _, live := svc.SessionLive(removed.SessionID); live {
		t.Fatal("removed client's session survived")
	}
	select {
	case <-done:
	default:
		t.Fatal("removed client's session context was not cancelled")
	}
	view, err := svc.ApprovePageView(ctx, pending.RequestID)
	if err != nil || view.State != credservice.RequestExpired {
		t.Fatalf("invalid pending approval survived: %+v, %v", view, err)
	}
}

func TestReloadRereadsIdentityFile(t *testing.T) {
	f := startReloadFixture(t, false)
	groups := [][]string{{f.replacementKey.Recipient().String()}}
	raw := encryptGatewayFixture(t, []byte(f.plaintext), groups, 0, nil)
	if err := f.gateway.svc.Reload(raw); err == nil {
		t.Fatal("reload succeeded before the new file identity was installed")
	}
	if err := os.WriteFile(f.fileKeyPath, []byte(f.replacementKey.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.gateway.svc.Reload(raw); err != nil {
		t.Fatalf("reload with replaced identity file: %v", err)
	}
}

func TestConcurrencyConfigReloadAndTokenRequests(t *testing.T) {
	f := startReloadFixture(t, true)
	svc := f.gateway.svc
	grant := f.request(t, "test-agent", "", "api")
	token := grant.Tokens[0].Token
	rotated := f.encrypted(t, strings.Replace(f.plaintext, "original-value", "rotated-value", 1))
	next := f.path + ".next"
	if err := os.WriteFile(next, rotated, 0o600); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	ready := make(chan struct{}, 4)
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			ready <- struct{}{}
			for {
				select {
				case <-stop:
					return
				case <-time.After(5 * time.Millisecond):
				}
				res, err := svc.AuthorizeToken(context.Background(), token, reloadOrigin)
				if err != nil || (res.SecretValue != "original-value" && res.SecretValue != "rotated-value") {
					t.Errorf("authorization during reload failed: %v", err)
					return
				}
				if _, err := svc.Capabilities(context.Background(), "test-agent", grant.SessionKey); err != nil {
					t.Errorf("session unavailable during reload: %v", err)
					return
				}
			}
		})
	}
	defer func() { close(stop); workers.Wait() }()
	for range 4 {
		<-ready
	}
	if err := os.Rename(next, f.path); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		res, err := svc.AuthorizeToken(context.Background(), token, reloadOrigin)
		if err == nil && res.SecretValue == "rotated-value" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("rename-replace did not reload config")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestReloadAfterHybridPassphraseUnlock(t *testing.T) {
	id := agekey.NewHybrid(t)
	const pass = "locked-hybrid-fixture"
	recipient := id.Recipient().String()
	groups := [][]string{{recipient}}
	blob := agekey.ArmorWithPassphrase(t, id.String(), pass)
	var plain string
	raw, _ := makeGatewayFixture(t, "https://idp.example.com", groups, 0, nil, func(input []byte) []byte {
		plain = string(input) + "age_identity: |\n  " + strings.ReplaceAll(strings.TrimSuffix(blob, "\n"), "\n", "\n  ") + "\n"
		return []byte(plain)
	})
	dir := t.TempDir()
	path := filepath.Join(dir, "gateway.sops.yaml")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	gw := startReloadGateway(t, gatewayOptions{
		configPath: path, rawYAML: raw, allowedTypes: []string{"age"}, allowedRecipients: []string{recipient},
		uiAuthOverride: &e2eUIAuth{}, log: auditlog.New(io.Discard, 200),
	})
	if !gw.svc.IsLocked() || !gw.svc.UnlockPlan().AcceptsPassphrase {
		t.Fatal("hybrid fixture did not start locked with passphrase support")
	}
	next := strings.Replace(plain, "token: ghp_test", "token: rotated-test-value", 1)
	if err := os.WriteFile(path, encryptGatewayFixture(t, []byte(next), groups, 0, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	// A forced observation while locked must leave the startup payload alone.
	gw.reloadCh <- struct{}{}
	waitForReload(t, func() bool { return len(gw.reloadCh) == 0 })
	if !gw.svc.IsLocked() || gw.svc.Config() != nil {
		t.Fatal("watcher published configuration while locked")
	}
	if err := gw.svc.Unlock(context.Background(), config.UnlockInput{Passphrase: pass}); err != nil {
		t.Fatal(err)
	}
	waitForReload(t, func() bool { return gw.svc.Config().GitHub.Token == "rotated-test-value" })
	changed := strings.Replace(next, strings.Split(blob, "\n")[1], "replaced-armor", 1)
	expectReloadError(t, gw, encryptGatewayFixture(t, []byte(changed), groups, 0, nil), "age_identity change requires restart")
}

func expectReloadError(t *testing.T, gw *runningGateway, raw []byte, diagnostic string) {
	t.Helper()
	old := gw.svc.Config()
	err := gw.svc.Reload(raw)
	if err == nil || !strings.Contains(err.Error(), diagnostic) {
		t.Fatalf("reload error = %v, want %q", err, diagnostic)
	}
	if gw.svc.Config() != old {
		t.Fatal("failed reload replaced the active config")
	}
}

func TestReloadChecksBootstrapAndReportsSafeDiagnostics(t *testing.T) {
	f := startReloadFixture(t, false)
	raw := encryptGatewayFixture(t, []byte(f.plaintext), f.groups, 0, nil, "^(status_page|client_secret|token|ssh_key|value)$")
	expectReloadError(t, f.gateway, raw, "status_page.addr must be unencrypted")
	missing := strings.Replace(f.plaintext, ", email: owner@example.com", "", 1)
	expectReloadError(t, f.gateway, f.encrypted(t, missing), "github.identity.email is required")
	const value = "sensitive-value-must-not-be-in-reload-error"
	bad := strings.Replace(f.plaintext, "issuer: https://idp.example.com", "issuer: "+value, 1)
	err := f.gateway.svc.Reload(f.encrypted(t, bad))
	if err == nil || !strings.Contains(err.Error(), "idp.issuer") || strings.Contains(err.Error(), value) {
		t.Fatalf("unsafe or imprecise reload error: %v", err)
	}
}

func TestReloadRejectsRestartOnlyFields(t *testing.T) {
	f := startReloadFixture(t, false)
	for _, tc := range []struct{ field, old, next string }{
		{"unlock principals", "unlock:\n  - \"user:approver-1\"", "unlock:\n  - \"user:other\""},
		{"github.api_base_url", "\ngithub:", "\ngithub:\n  api_base_url: https://example.net"},
		{"listen address", "listen:\n  addr: 127.0.0.1:0", "listen:\n  addr: 127.0.0.1:1234"},
		{"status_page", "status_page:\n  addr: 127.0.0.1:0", "status_page:\n  addr: 127.0.0.1:1234"},
		{"idp", "client_id: gateway-gw1", "client_id: other-gateway"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			changed := strings.Replace(f.plaintext, tc.old, tc.next, 1)
			if changed == f.plaintext {
				t.Fatal("fixture field missing")
			}
			expectReloadError(t, f.gateway, f.encrypted(t, changed), tc.field)
		})
	}
}

func TestReloadNoopAndRotatedClient(t *testing.T) {
	f := startReloadFixture(t, false)
	gw := f.gateway
	ctx := context.Background()
	grant := f.request(t, "test-agent", "", "api")
	old := gw.svc.Config()
	if err := gw.svc.Reload(f.encrypted(t, f.plaintext)); err != nil || gw.svc.Config() != old {
		t.Fatalf("reencrypting unchanged config replaced the snapshot: %v", err)
	}
	oldHash := config.HashClientToken(testMCPClientToken)
	next := strings.Replace(f.plaintext, oldHash, config.HashClientToken("gwc_new_test_token"), 1)
	if err := gw.svc.Reload(f.encrypted(t, next)); err != nil {
		t.Fatal(err)
	}
	if _, live := gw.svc.SessionLive(grant.SessionID); live {
		t.Fatal("session survived client token rotation")
	}
	if _, err := gw.svc.AuthorizeToken(ctx, grant.Tokens[0].Token, reloadOrigin); err == nil {
		t.Fatal("forwarding token survived client token rotation")
	}
	if _, err := gw.svc.RequestAccess(ctx, credservice.RequestAccessInput{
		Client: "test-agent", ClientTokenHash: oldHash, Pairs: []credservice.PairInput{{Permission: "token:use", Target: "api@" + reloadOrigin}},
	}); !errors.Is(err, credservice.ErrInvalidClientToken) {
		t.Fatalf("request authenticated before rotation could create a new session: %v", err)
	}
}

func TestReloadPrunesExpiredSessionsAtOldDeadline(t *testing.T) {
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	now := func() time.Time { return time.Unix(0, clock.Load()) }
	f := startReloadFixture(t, false, func(opts *gatewayOptions, plain *string) {
		opts.managerOpts = append(opts.managerOpts, credservice.WithClock(now), credservice.WithSweeperInterval(time.Hour))
		*plain = strings.Replace(*plain, "session_idle: 60m", "session_idle: 2s", 1)
	})
	pending := f.request(t, "test-agent", "", "pending")
	done, live := f.gateway.svc.SessionLive(pending.SessionID)
	if !live {
		t.Fatal("fixture session was not live")
	}
	clock.Add(int64(3 * time.Second))
	if err := f.gateway.svc.Reload(f.encrypted(t, strings.Replace(f.plaintext, "session_idle: 2s", "session_idle: 30s", 1))); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	default:
		t.Fatal("reload failed to prune the expired session")
	}
	if _, live := f.gateway.svc.SessionLive(pending.SessionID); live {
		t.Fatal("reload revived an expired session")
	}
}

func waitForReload(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for config watcher")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestConfigWatcherRetriesConfigBeforeIdentityAndUnreadablePath(t *testing.T) {
	f := startReloadFixture(t, true)
	svc := f.gateway.svc
	ctx := context.Background()
	if err := os.Remove(f.path); err != nil {
		t.Fatal(err)
	}
	waitForReload(t, func() bool {
		s, _ := svc.StatusSnapshot(ctx)
		return strings.Contains(s.Reload.Error, "could not read")
	})
	next := strings.Replace(f.plaintext, "original-value", "rotated-value", 1)
	pending := encryptGatewayFixture(t, []byte(next), [][]string{{f.replacementKey.Recipient().String()}}, 0, nil)
	if err := os.WriteFile(f.path, pending, 0o600); err != nil {
		t.Fatal(err)
	}
	// Force a retry through the same channel SIGHUP uses.
	f.gateway.reloadCh <- struct{}{}
	waitForReload(t, func() bool {
		s, _ := svc.StatusSnapshot(ctx)
		return strings.Contains(s.Reload.Error, "SOPS decryption")
	})
	if err := os.WriteFile(f.fileKeyPath, []byte(f.replacementKey.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitForReload(t, func() bool { return svc.Config().Secrets["api"].Value == "rotated-value" })
}

func TestReloadNarrowsGrantAndPreservesLifetime(t *testing.T) {
	f := startReloadFixture(t, false, func(_ *gatewayOptions, plain *string) {
		*plain = strings.Replace(*plain, "pending: [\"user:approver-1\"]", "pending: none", 1)
	})
	ctx := context.Background()
	svc := f.gateway.svc
	res, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{Client: "test-agent", Pairs: []credservice.PairInput{
		{Permission: "token:use", Target: "api@" + reloadOrigin},
		{Permission: "token:use", Target: "pending@" + reloadOrigin},
	}})
	if err != nil || len(res.Tokens) != 2 {
		t.Fatalf("request for two forwarding tokens: %v", err)
	}
	tokens := map[string]string{}
	for _, token := range res.Tokens {
		tokens[token.Secret] = token.Token
	}
	before, err := svc.Capabilities(ctx, "test-agent", res.SessionKey)
	if err != nil || len(before.LiveGrants) != 1 {
		t.Fatalf("expected one combined grant: %v", err)
	}
	next := strings.NewReplacer(
		"\n  pending: none\n", "\n",
		"access: 12h", "access: 10m",
		"refresh_window: 24h", "refresh_window: 1h",
		"\ngithub:", "\ngithub:\n  repos: {acme/unrelated: {protected_paths: [ops]}}",
	).Replace(f.plaintext) + `  newly-added:
    value: unrelated
    destinations: [https://api.example.internal]
    inject: {header: "Authorization: Bearer {}"}
`
	if err := svc.Reload(f.encrypted(t, next)); err != nil {
		t.Fatal(err)
	}
	f.assertValue(t, tokens["api"], "original-value")
	if _, err := svc.AuthorizeToken(ctx, tokens["pending"], reloadOrigin); err == nil {
		t.Fatal("removed pair's token still authorizes")
	}
	after, err := svc.Capabilities(ctx, "test-agent", res.SessionKey)
	beforeGrant := before.LiveGrants[0]
	if err != nil || len(after.LiveGrants) != 1 || after.LiveGrants[0].ID != beforeGrant.ID ||
		!after.LiveGrants[0].ExpiresAt.Equal(beforeGrant.ExpiresAt) || len(after.LiveGrants[0].Pairs) != 1 {
		t.Fatalf("surviving grant changed identity or lifetime: %v", err)
	}
}

func TestConfigWatcherDebouncesAndBacksOffFailedCandidates(t *testing.T) {
	before := configObservation{digest: [32]byte{1}}
	next := configObservation{digest: [32]byte{2}}
	s := configReloadSchedule{applied: before, previous: before}
	now := time.Unix(100, 0)
	if s.ready(next, now, false) || !s.ready(next, now.Add(configPollInterval), false) {
		t.Fatal("candidate did not require two stable observations")
	}
	wantErr := errors.New("unavailable identity")
	for range 20 {
		s.finish(next, now, wantErr)
		if s.applied != before || s.delay > configRetryMax || s.ready(next, s.retryAt.Add(-time.Nanosecond), false) ||
			!s.ready(next, s.retryAt, false) {
			t.Fatal("failed candidate was marked applied or retried at the wrong time")
		}
		now = s.retryAt
	}
	s.finish(next, now, nil)
	if s.ready(next, now, false) || !s.ready(next, now, true) {
		t.Fatal("forced reload did not bypass the unchanged-file check")
	}
}
