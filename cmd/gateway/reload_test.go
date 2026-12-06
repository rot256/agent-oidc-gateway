package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/getsops/sops/v3"
	sopsage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/hcvault"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/statusform"
)

const reloadOrigin = "https://api.example.internal"

type reloadFixture struct {
	caPEM          []byte
	uiAuth         *e2eUIAuth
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
	raw, caPEM := makeGatewayFixture(t, "https://idp.example.com", f.groups, 0, nil, func(plain []byte) []byte {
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
	f.caPEM = caPEM
	f.uiAuth = &e2eUIAuth{}
	opts := gatewayOptions{
		configPath:        f.path,
		rawYAML:           raw,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{recipient, f.replacementKey.Recipient().String()},
		ageKeyFiles:       append([]string{keyPath}, options.ageKeyFiles...),
		uiAuthOverride:    f.uiAuth,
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
	if view, err := svc.ApprovePageView(ctx, manual.RequestID); err != nil {
		t.Fatal(err)
	} else if _, err := svc.ApproveRequest(credservice.WithApprovalTerms(ctx, view.Terms), manual.RequestID, "approver-1", nil); err != nil {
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
	hard := false
	res, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{Client: "test-agent", Refresh: &hard, Pairs: []credservice.PairInput{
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
	if err != nil || len(before.LiveGrants) != 2 {
		t.Fatalf("expected two independently expiring grants: %v", err)
	}
	next := strings.NewReplacer(
		"\n  pending: none\n", "\n",
		"access: 12h", "access: 10m",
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

func TestReloadWithdrawsOnlyRemovedSecretOrigin(t *testing.T) {
	const sibling = "https://other.example.internal"
	f := startReloadFixture(t, false, func(_ *gatewayOptions, plain *string) {
		*plain = strings.Replace(*plain, "destinations: [https://api.example.internal]", "destinations: ["+reloadOrigin+", "+sibling+"]", 1)
		*plain = strings.Replace(*plain, "api: none", `api: ["user:approver-1"]`, 1)
	})
	svc := f.gateway.svc
	ctx := context.Background()
	request := func(origins ...string) *credservice.RequestAccessResult {
		t.Helper()
		req := credservice.RequestAccessInput{Client: "test-agent"}
		for _, origin := range origins {
			req.Pairs = append(req.Pairs, credservice.PairInput{Permission: "token:use", Target: "api@" + origin})
		}
		r, err := svc.RequestAccess(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	active := request(reloadOrigin, sibling)
	if view, err := svc.ApprovePageView(ctx, active.RequestID); err != nil {
		t.Fatal(err)
	} else if _, err := svc.ApproveRequest(credservice.WithApprovalTerms(ctx, view.Terms), active.RequestID, "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	status, err := svc.AccessStatus(ctx, credservice.AccessStatusInput{Client: "test-agent", SessionKey: active.SessionKey, RequestID: active.RequestID})
	if err != nil || len(status.Tokens) != 2 {
		t.Fatalf("approval tokens: %v", err)
	}
	tokens := map[string]string{}
	for _, tok := range status.Tokens {
		tokens[tok.Destination] = tok.Token
		if _, err := svc.AuthorizeToken(ctx, tok.Token, tok.Destination); err != nil {
			t.Fatal(err)
		}
	}
	withdrawn := request(reloadOrigin)
	retained := request(sibling)
	next := strings.Replace(f.plaintext, "["+reloadOrigin+", "+sibling+"]", "["+sibling+"]", 1)
	if err := svc.Reload(f.encrypted(t, next)); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AuthorizeToken(ctx, tokens[reloadOrigin], reloadOrigin); err == nil {
		t.Fatal("withdrawn origin still accepted the existing forwarding token")
	}
	if _, err := svc.AuthorizeToken(ctx, tokens[sibling], sibling); err != nil {
		t.Fatalf("sibling origin lost its token: %v", err)
	}
	caps, err := svc.Capabilities(ctx, "test-agent", active.SessionKey)
	if err != nil || len(caps.LiveGrants) != 1 || len(caps.LiveGrants[0].Pairs) != 1 ||
		caps.LiveGrants[0].Pairs[0].Target.Destination != sibling {
		t.Fatalf("active grant did not retain only the sibling origin: %v", err)
	}
	if view, err := svc.ApprovePageView(ctx, withdrawn.RequestID); err != nil || view.State != credservice.RequestExpired {
		t.Fatalf("withdrawn origin's request should be expired: %v", err)
	}
	if _, err := svc.ApproveRequest(ctx, withdrawn.RequestID, "approver-1", nil); !errors.Is(err, credservice.ErrRequestNotPending) {
		t.Fatalf("withdrawn origin's request was still approvable: %v", err)
	}
	if view, err := svc.ApprovePageView(ctx, retained.RequestID); err != nil {
		t.Fatal(err)
	} else if _, err := svc.ApproveRequest(credservice.WithApprovalTerms(ctx, view.Terms), retained.RequestID, "approver-1", nil); err != nil {
		t.Fatalf("sibling origin's pending request did not survive: %v", err)
	}
}

func TestReloadResolvesPendingDefaultLifetimeAtApproval(t *testing.T) {
	now := time.Now().UTC()
	f := startReloadFixture(t, false, func(opts *gatewayOptions, _ *string) {
		opts.managerOpts = append(opts.managerOpts, credservice.WithClock(func() time.Time { return now }))
	})
	ctx := context.Background()
	svc := f.gateway.svc
	request := func(lifetime string) *credservice.RequestAccessResult {
		t.Helper()
		r, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
			Client: "test-agent", Lifetime: lifetime,
			Pairs: []credservice.PairInput{{Permission: "token:use", Target: "pending@" + reloadOrigin}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	pending := request("default")
	implicit := request("")
	explicit := request("12h")
	threeDays := request("3d")
	if err := svc.Reload(f.encrypted(t, strings.Replace(f.plaintext, "access: 12h", "access: 10m", 1))); err != nil {
		t.Fatal(err)
	}
	client := newStatusHTTPClient(t, f.caPEM)
	defer client.CloseIdleConnections()
	statusBase := "https://" + f.gateway.statusAddr
	signInStatusUI(t, client, statusBase, f.uiAuth, idp.User{Sub: "approver-1", Username: "approver-1"})
	resp, err := client.Get(statusBase + "/approve/" + pending.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	html, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || !strings.Contains(string(html), ">10m</span>") || strings.Contains(string(html), ">12h</span>") {
		view, viewErr := svc.ApprovePageView(ctx, pending.RequestID)
		t.Fatalf("approval page did not display the new default (HTTP %d): %v, view=%+v viewErr=%v, allowed=%v", resp.StatusCode, err, view, viewErr, strings.Contains(string(html), "not allowed"))
	}
	for _, tc := range []struct {
		req    *credservice.RequestAccessResult
		access time.Duration
	}{
		{pending, 10 * time.Minute}, {implicit, 10 * time.Minute}, {explicit, 12 * time.Hour},
		{threeDays, 72 * time.Hour},
	} {
		view, err := svc.ApprovePageView(ctx, tc.req.RequestID)
		if err != nil || len(view.PairViews) != 1 || view.PairViews[0].AccessDuration != tc.access {
			t.Fatalf("unexpected approval duration: %+v, %v", view, err)
		}
		res, err := svc.ApproveRequest(credservice.WithApprovalTerms(ctx, view.Terms), tc.req.RequestID, "approver-1", nil)
		if err != nil || !res.ExpiresAt.Equal(now.Add(tc.access)) {
			t.Fatalf("grant expiry did not match approval view: %+v, %v", res, err)
		}
	}
	if err := svc.Reload(f.encrypted(t, strings.Replace(f.plaintext, "access: 12h", "access: 5m", 1))); err != nil {
		t.Fatal(err)
	}
	view, err := svc.ApprovePageView(ctx, pending.RequestID)
	if err != nil || view.PairViews[0].AccessDuration != 10*time.Minute {
		t.Fatalf("approved request did not retain its recorded terms: %v", err)
	}
}

func TestReloadRejectsApprovalOfStaleLifetimePills(t *testing.T) {
	now := time.Now().UTC()
	f := startReloadFixture(t, false, func(opts *gatewayOptions, plain *string) {
		opts.managerOpts = append(opts.managerOpts, credservice.WithClock(func() time.Time { return now }))
		*plain = strings.NewReplacer(
			"access: 12h", "access: 10m",
			"api: none", `api: ["user:approver-1"]`,
		).Replace(*plain)
	})
	svc := f.gateway.svc
	ctx := t.Context()
	refresh := true
	req, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
		Client: "test-agent", Lifetime: "default", Refresh: &refresh,
		Pairs: []credservice.PairInput{
			{Permission: "token:use", Target: "api@" + reloadOrigin, Lifetime: "never"},
			{Permission: "token:use", Target: "pending@" + reloadOrigin},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	client := newStatusHTTPClient(t, f.caPEM)
	defer client.CloseIdleConnections()
	base := "https://" + f.gateway.statusAddr
	signInStatusUI(t, client, base, f.uiAuth, idp.User{Sub: "approver-1", Username: "approver-1"})
	page := base + "/approve/" + req.RequestID

	open := func(lifetime string) url.Values {
		t.Helper()
		resp, err := client.Get(page)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		html := string(body)
		if err != nil || resp.StatusCode != http.StatusOK ||
			!strings.Contains(html, `title="Expires after `+lifetime+` without use">`+lifetime+`</span>`) ||
			!strings.Contains(html, `class="pill life never"`) ||
			strings.Count(html, `class="pill refresh"`) != 1 {
			t.Fatalf("GET approval did not show %q, never and one refresh pill (HTTP %d): %v", lifetime, resp.StatusCode, err)
		}
		return statusform.Approval(t, html)
	}
	submit := func(form url.Values, wantStatus int, wantText string) {
		t.Helper()
		post, err := http.NewRequestWithContext(ctx, http.MethodPost, page+"/continue", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		post.Header.Set("Origin", "https://status.internal")
		resp, err := client.Do(post)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != wantStatus || !strings.Contains(string(body), wantText) {
			t.Fatalf("POST approval = %d, want %d with %q, read error %v", resp.StatusCode, wantStatus, wantText, err)
		}
	}

	missing := open("10m")
	missing.Del("approval_terms")
	const termsChanged = "Approval terms changed. Reload the page before approving."
	submit(missing, http.StatusConflict, termsChanged)
	stale := open("10m")
	if err := svc.Reload(f.encrypted(t, strings.Replace(f.plaintext, "access: 10m", "access: 12h", 1))); err != nil {
		t.Fatal(err)
	}
	submit(stale, http.StatusConflict, termsChanged)
	view, err := svc.ApprovePageView(ctx, req.RequestID)
	if err != nil || view.State != credservice.RequestPending {
		t.Fatalf("stale form changed request state: %+v, %v", view, err)
	}

	submit(open("12h"), http.StatusOK, `<span class="ap-exp">approved</span>`)
	caps, err := svc.Capabilities(ctx, "test-agent", req.SessionKey)
	if err != nil || len(caps.LiveGrants) != 2 {
		t.Fatalf("expected two approved grants: %+v, %v", caps, err)
	}
	for _, g := range caps.LiveGrants {
		switch g.Pairs[0].Target.Secret {
		case "api":
			if g.Lifetime != "never" || g.Refreshable || !g.ExpiresAt.IsZero() {
				t.Fatalf("never grant differs from its approval pill: %+v", g)
			}
		case "pending":
			if !g.Refreshable || !g.ExpiresAt.Equal(now.Add(12*time.Hour)) {
				t.Fatalf("sliding grant differs from its approval pills: %+v", g)
			}
		default:
			t.Fatalf("unexpected approved pair: %+v", g.Pairs)
		}
	}
}

func TestReloadRequiresUnlockPrincipalsWithVaultAndNoUnattendedAgeIdentity(t *testing.T) {
	// This local Transit fixture makes the SOPS data key available without age.
	t.Setenv("VAULT_TOKEN", "test-token")
	var decrypts atomic.Int32
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "bad fixture request", http.StatusBadRequest)
			return
		}
		var out map[string]string
		switch r.URL.Path {
		case "/v1/transit/encrypt/gateway":
			out = map[string]string{"ciphertext": "vault:v1:" + in["plaintext"]}
		case "/v1/transit/decrypt/gateway":
			decrypts.Add(1)
			out = map[string]string{"plaintext": strings.TrimPrefix(in["ciphertext"], "vault:v1:")}
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": out})
	}))
	defer vault.Close()
	masterKey := hcvault.NewMasterKey(vault.URL, "transit", "gateway")
	recipient := agekey.NewX25519(t).Recipient().String()
	var plaintext string
	_, _ = makeGatewayFixture(t, "https://idp.example.com", [][]string{{recipient}}, 0, nil, func(plain []byte) []byte {
		plaintext = strings.Replace(string(plain), "unlock:\n  - \"user:approver-1\"\n", "", 1)
		return []byte(plaintext)
	})
	fields := "^(client_secret|token|ssh_key|value)$"
	opts := gatewayOptions{
		rawYAML:           encryptGatewayFixtureWithKeys(t, []byte(plaintext), []sops.KeyGroup{{masterKey}}, 0, nil, fields),
		allowedTypes:      []string{"age", hcvault.KeyTypeIdentifier},
		allowedRecipients: []string{testSymRecipient, masterKey.ToString()},
		uiAuthOverride:    &e2eUIAuth{},
		log:               auditlog.New(io.Discard, 200),
	}
	gw := startReloadGateway(t, opts)
	if gw.svc.IsLocked() {
		t.Fatal("Vault alone should allow unattended startup")
	}
	candidate := []byte(strings.Replace(plaintext, "ghp_test", "ghp_reloaded", 1))
	opts.rawYAML = encryptGatewayFixtureWithKeys(t, candidate, []sops.KeyGroup{{masterKey, &sopsage.MasterKey{Recipient: testSymRecipient}}}, 0, map[string]string{testSymRecipient: "test-passphrase"}, fields)
	if _, err := config.DecryptAndLoad(opts.rawYAML, config.LoadOptions{
		Policy: config.LoadPolicy{AllowedKeyTypes: opts.allowedTypes, AllowedRecipients: opts.allowedRecipients},
	}); err != nil {
		t.Fatalf("Vault could not decrypt the candidate with interactive mode disabled: %v", err)
	}

	const diagnostic = "locked startup requires unlock principals"
	before := decrypts.Load()
	if restarted, err := startGateway(opts); err == nil {
		restarted.shutdown(context.Background())
		t.Fatal("candidate unexpectedly started without raw unlock principals")
	} else if !strings.Contains(err.Error(), diagnostic) {
		t.Fatalf("restart error = %v, want %q", err, diagnostic)
	}
	expectReloadError(t, gw, opts.rawYAML, "requires interactive unlock")
	if decrypts.Load() != before {
		t.Fatal("startup or reload tried Vault despite requiring interactive unlock")
	}
}

func TestReloadRejectsFileProviderFailureLikeStartup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secondary.age")
	if err := os.WriteFile(path, []byte(agekey.NewX25519(t).String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := startReloadFixture(t, false, func(opts *gatewayOptions, _ *string) {
		opts.ageKeyFiles = []string{path}
	})
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	next := strings.Replace(f.plaintext, "original-value", "new-value", 1)
	expectReloadError(t, f.gateway, f.encrypted(t, next), "configured identity provider could not load its key")
}

func TestReloadReportsDistinctAWSFailuresWithoutValues(t *testing.T) {
	f := startReloadFixture(t, false)
	for _, tc := range []struct{ field, yaml string }{
		{"aws.access_key_id and aws.secret_access_key", "  access_key_id: confidential-fixture\n"},
		{"aws.templates.*.session_policy", `  templates:
    read:
      role_arn: arn:aws:iam::123456789012:role/fixture
      session_policy: confidential-fixture
`},
	} {
		t.Run(tc.field, func(t *testing.T) {
			old := f.gateway.svc.Config()
			err := f.gateway.svc.Reload(f.encrypted(t, f.plaintext+"aws:\n"+tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.field) || strings.Contains(err.Error(), "confidential-fixture") {
				t.Fatalf("missing or unsafe diagnostic: %v", err)
			}
			if f.gateway.svc.Config() != old {
				t.Fatal("invalid AWS config was published")
			}
		})
	}
}

func TestReloadPreservesPairLifetimesAndToken(t *testing.T) {
	f := startReloadFixture(t, false)
	svc := f.gateway.svc
	ctx := t.Context()
	hard := false
	original, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
		Client: "test-agent",
		Pairs: []credservice.PairInput{
			{Permission: "token:use", Target: "api@" + reloadOrigin, Lifetime: "1h", Refresh: &hard},
			{Permission: "token:use", Target: "pending@" + reloadOrigin, Lifetime: "2h"},
		},
	})
	if err != nil || len(original.Tokens) != 1 {
		t.Fatalf("request: %+v, %v", original, err)
	}
	if view, err := svc.ApprovePageView(ctx, original.RequestID); err != nil {
		t.Fatal(err)
	} else if _, err := svc.ApproveRequest(credservice.WithApprovalTerms(ctx, view.Terms), original.RequestID, "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	upgrade, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
		Client: "test-agent", SessionKey: original.SessionKey,
		Pairs: []credservice.PairInput{{Permission: "token:use", Target: "api@" + reloadOrigin, Lifetime: "never"}},
	})
	if err != nil || !upgrade.GrantedImmediately || len(upgrade.Tokens) != 0 {
		t.Fatalf("upgrade: %+v, %v", upgrade, err)
	}

	caps := func() []credservice.GrantView {
		t.Helper()
		result, err := svc.Capabilities(ctx, "test-agent", original.SessionKey)
		if err != nil {
			t.Fatal(err)
		}
		return result.LiveGrants
	}
	before := caps()
	rotated := strings.NewReplacer(
		"original-value", "rotated-value",
		"access: 12h", "access: 4h",
	).Replace(f.plaintext)
	if err := svc.Reload(f.encrypted(t, rotated)); err != nil {
		t.Fatal(err)
	}
	after := caps()
	if len(before) != 3 || len(after) != len(before) {
		t.Fatalf("reload retained %d of %d grants, want 3", len(after), len(before))
	}
	for i, g := range before {
		got := after[i]
		if got.ID != g.ID || !got.ExpiresAt.Equal(g.ExpiresAt) || got.Refreshable != g.Refreshable {
			t.Fatalf("reload changed grant settings: before=%+v after=%+v", g, got)
		}
	}
	token := original.Tokens[0].Token
	f.assertValue(t, token, "rotated-value")
	if auth, err := svc.AuthorizeToken(ctx, token, reloadOrigin); err != nil || !auth.ExpiresAt.IsZero() {
		t.Fatalf("never grant after reload: %+v, %v", auth, err)
	}

	restricted := strings.ReplaceAll(rotated, "\n  api: none\n", "\n")
	if err := svc.Reload(f.encrypted(t, restricted)); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AuthorizeToken(ctx, token, reloadOrigin); err == nil {
		t.Fatal("token stayed usable after all corresponding grants lost approval policy")
	}
	if live := caps(); len(live) != 1 || live[0].Lifetime != "2h" {
		t.Fatalf("independent approved pair was not retained: %+v", live)
	}
}
