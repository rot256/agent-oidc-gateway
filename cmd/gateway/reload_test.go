package main

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/statusform"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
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
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

type reloadFixture struct {
	log            *auditlog.Logger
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
			"\nclients:", "\nclients:\n  removed-client:\n    token_hash: "+config.HashClientToken("gwc_removed_client____________________________A"),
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
	f.log = auditlog.New(io.Discard, 200)
	f.caPEM = caPEM
	f.uiAuth = &e2eUIAuth{}
	opts := gatewayOptions{
		configPath:        f.path,
		rawYAML:           raw,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{recipient, f.replacementKey.Recipient().String()},
		ageKeyFiles:       append([]string{keyPath}, options.ageKeyFiles...),
		uiAuthOverride:    f.uiAuth,
		log:               f.log,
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

func TestReloadAfterHybridPassphraseUnlock(t *testing.T) {
	id := agekey.NewHybrid(t)
	const pass = "locked-hybrid-fixture"
	recipient := id.Recipient().String()
	groups := [][]string{{recipient}}
	blob := agekey.ArmorWithPassphrase(t, id.String(), pass)
	var plain string
	raw, _ := makeGatewayFixture(t, "https://idp.example.com", groups, 0, nil, func(input []byte) []byte {
		plain = string(input) + "# gateway-bootstrap\nage_identity: |\n  " + strings.ReplaceAll(strings.TrimSuffix(blob, "\n"), "\n", "\n  ") + "\n"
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
	if err := gw.svc.Unlock(context.Background(), config.UnlockInput{Passphrase: secret.New(pass)}); err != nil {
		t.Fatal(err)
	}
	waitForReload(t, func() bool { return gw.svc.Config().GitHub.Token.Reveal() == "rotated-test-value" })
	// Reloading an interactive-unlock config that accidentally encrypted agent_identity.ca_cert must fail.
	noCAMarker := strings.Replace(next, "  # gateway-bootstrap\n  ca_cert:", "  ca_cert:", 1)
	if noCAMarker == next {
		t.Fatal("fixture missing # gateway-bootstrap above ca_cert")
	}
	encryptedCA := encryptGatewayFixture(t, []byte(noCAMarker), groups, 0, nil)
	expectReloadError(t, gw, encryptedCA, "agent_identity.ca_cert must be unencrypted")
	changed := strings.Replace(next, strings.Split(blob, "\n")[1], "cmVwbGFjZWQtYXJtb3I=", 1) // still valid base64 armor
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
	noStatusMarker := strings.Replace(f.plaintext, "# gateway-bootstrap\nstatus_page:", "status_page:", 1)
	if noStatusMarker == f.plaintext {
		t.Fatal("fixture missing # gateway-bootstrap above status_page")
	}
	raw := encryptGatewayFixture(t, []byte(noStatusMarker), f.groups, 0, nil)
	expectReloadError(t, f.gateway, raw, "status_page.addr must be unencrypted")
	misplacedAI := strings.Replace(f.plaintext, "\nagent_identity:\n", "\n# gateway-bootstrap\nagent_identity:\n", 1)
	if misplacedAI == f.plaintext {
		t.Fatal("fixture missing agent_identity section")
	}
	cleartextCAKey := encryptGatewayFixture(t, []byte(misplacedAI), f.groups, 0, nil)
	var ce *config.CleartextValueError
	if err := f.gateway.svc.Reload(cleartextCAKey); !errors.Is(err, config.ErrCleartextValue) || !errors.As(err, &ce) || !strings.HasPrefix(ce.Path, "agent_identity.") || strings.Contains(err.Error(), "BEGIN PRIVATE KEY") {
		t.Fatalf("reload with cleartext agent_identity = %v, want CleartextValueError under agent_identity without key leak", err)
	}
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

func TestReloadNoopAndRotatedBootstrap(t *testing.T) {
	f := startReloadFixture(t, false)
	svc := f.gateway.svc
	old := svc.Config()
	if err := svc.Reload(f.encrypted(t, f.plaintext)); err != nil || svc.Config() != old {
		t.Fatalf("reencrypting unchanged config replaced the snapshot: %v", err)
	}
	request, _ := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, testBootstrapToken, "rotation")
	before, err := svc.Admit(request)
	if err != nil {
		t.Fatal(err)
	}
	oldHash := config.HashClientToken(testBootstrapToken)
	const newBearer = "gwc_rotated_bootstrap_token_0123456789________A"
	next := strings.Replace(f.plaintext, oldHash, config.HashClientToken(newBearer), 1)
	if err := svc.Reload(f.encrypted(t, next)); err != nil {
		t.Fatal(err)
	}
	after, err := svc.Admit(request)
	if err != nil || before.ID() != after.ID() {
		t.Fatalf("bootstrap rotation retired enrollment: %v", err)
	}
	checkEnrollment(t, f.gateway, f.caPEM, http.StatusUnauthorized)
	enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, newBearer, "rotation")
}

func TestReloadUnchangedConfigAfterNamespaceWriteFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"fenced", namestore.ErrFenced},
		{"write refused", namestore.ErrWriteRefused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startReloadFixture(t, false)
			svc := f.gateway.svc
			dir := svc.Config().AgentIdentity.NameStateDir
			if tc.want == namestore.ErrFenced {
				// A dirty marker fences the next namespace write.
				if err := os.WriteFile(filepath.Join(dir, namestore.FencedFilename), []byte("dirty\n"), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				// A missing directory refuses the write before the marker is created.
				if err := os.Rename(dir, dir+".offline"); err != nil {
					t.Fatal(err)
				}
			}
			changed := strings.Replace(f.plaintext, "  removed-client:\n", "  removed-client:\n    identities_not_before: 2026-01-01T00:00:00Z\n", 1)
			if err := svc.Reload(f.encrypted(t, changed)); !errors.Is(err, tc.want) {
				t.Fatalf("reload with cutoff = %v, want %v", err, tc.want)
			}
			if tc.want == namestore.ErrWriteRefused {
				if err := os.Rename(dir+".offline", dir); err != nil {
					t.Fatal(err)
				}
			}

			err := svc.Reload(f.encrypted(t, f.plaintext))
			if !errors.Is(err, enroll.ErrLocked) {
				t.Fatalf("reload of last accepted config = %v, want enrollment locked", err)
			}
			snapshot, snapErr := svc.StatusSnapshot(t.Context())
			if snapErr != nil || snapshot.Reload.Error != credservice.ReloadFailureEnrollment.Message() {
				t.Fatalf("owner reload status = %+v, error %v", snapshot, snapErr)
			}
			var events []string
			waitForReload(t, func() bool {
				events = events[:0]
				for _, entry := range f.log.Tail() {
					if entry.Message == "config_reload_failed" || entry.Message == "config_reloaded" {
						events = append(events, entry.Message)
					}
				}
				return len(events) >= 2
			})
			if !slices.Equal(events, []string{"config_reload_failed", "config_reload_failed"}) {
				t.Fatalf("reload audit events = %v", events)
			}
			checkEnrollment(t, f.gateway, f.caPEM, http.StatusServiceUnavailable)
		})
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
	waitForReload(t, func() bool { return svc.Config().Secrets["api"].Value.Reveal() == "rotated-value" })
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
		plaintext = strings.Replace(string(plain), "# gateway-bootstrap\nunlock:\n  - \"user:approver-1\"\n", "", 1)
		return []byte(plaintext)
	})
	opts := gatewayOptions{
		rawYAML:           encryptGatewayFixtureWithKeys(t, []byte(plaintext), []sops.KeyGroup{{masterKey}}, 0, nil, ""),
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
	opts.rawYAML = encryptGatewayFixtureWithKeys(t, candidate, []sops.KeyGroup{{masterKey, &sopsage.MasterKey{Recipient: testSymRecipient}}}, 0, map[string]string{testSymRecipient: "test-passphrase"}, "")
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

func TestReloadResolvesPendingDefaultLifetimeAtApproval(t *testing.T) {
	var clockMu sync.Mutex
	now := time.Now().UTC()
	f := startReloadFixture(t, false, func(opts *gatewayOptions, _ *string) {
		opts.managerOpts = append(opts.managerOpts, credservice.WithClock(func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}))
	})
	ctx := context.Background()
	svc := f.gateway.svc
	request := func(slug, lifetime string) *credservice.RequestAccessResult {
		t.Helper()
		clockMu.Lock()
		now = now.Add(time.Second)
		clockMu.Unlock()
		_, identity := reloadIdentity(t, svc, testBootstrapToken, slug)
		r, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
			Identity: identity, Lifetime: lifetime,
			Pairs: []credservice.PairInput{{Permission: "token:use", Target: "pending@" + reloadOrigin}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	pending := request("default-lifetime", "default")
	implicit := request("implicit-lifetime", "")
	explicit := request("explicit-lifetime", "12h")
	threeDays := request("three-days", "3d")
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
	if err != nil || resp.StatusCode != 200 || !strings.Contains(string(html), ">10m Idle</span>") || strings.Contains(string(html), ">12h Idle</span>") {
		view, viewErr := svc.ApprovePageView(ctx, pending.RequestID)
		t.Fatalf("approval page did not display the new default (HTTP %d): %v, view=%+v viewErr=%v, allowed=%v", resp.StatusCode, err, view, viewErr, !strings.Contains(string(html), "Not authorized"))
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
		res, err := svc.ApproveRequest(credservice.WithRequestNonce(credservice.WithApprovalTerms(ctx, view.Terms), view.RequestNonce), tc.req.RequestID, "approver-1", nil)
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

func TestReloadRejectsApprovalOfStaleLifetime(t *testing.T) {
	now := time.Now().UTC()
	f := startReloadFixture(t, false, func(opts *gatewayOptions, plain *string) {
		opts.managerOpts = append(opts.managerOpts, credservice.WithClock(func() time.Time { return now }))
		*plain = strings.NewReplacer(
			"access: 12h", "access: 10m",
			"api: none", `api: ["user:approver-1"]`,
		).Replace(*plain)
	})
	svc := f.gateway.svc
	peer, identity := reloadIdentity(t, svc, testBootstrapToken, "stale-lifetimes")
	ctx := t.Context()
	refresh := true
	req, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
		Identity: identity, Lifetime: "default", Refresh: &refresh,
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
			!strings.Contains(html, `>`+lifetime+` Idle</span>`) ||
			!strings.Contains(html, "No Expiry") ||
			strings.Count(html, "Extends on use.") != 1 {
			t.Fatalf("GET approval did not show %q, no expiry and one idle explanation (HTTP %d): %v", lifetime, resp.StatusCode, err)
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
	const termsChanged = "Approval terms changed while you were reviewing. Check the updated items below before approving."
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

	submit(open("12h"), http.StatusOK, `<h1>Access Approved</h1>`)
	caps, err := svc.Capabilities(ctx, readmitReloadIdentity(t, svc, peer))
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

func reloadIdentity(t *testing.T, svc *credservice.Manager, token, slug string) (*http.Request, credservice.Identity) {
	t.Helper()
	peer, _ := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, token, slug)
	return peer, readmitReloadIdentity(t, svc, peer)
}

func readmitReloadIdentity(t *testing.T, svc *credservice.Manager, peer *http.Request) credservice.Identity {
	t.Helper()
	identity, err := svc.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

const reloadOrigin = "https://api.example.internal"

func TestReloadConfigReconcilesSessions(t *testing.T) {
	f := startReloadFixture(t, false)
	svc, ctx := f.gateway.svc, t.Context()
	peer, identity := reloadIdentity(t, svc, testBootstrapToken, "retained")
	removedPeer, other := reloadIdentity(t, svc, "gwc_removed_client____________________________A", "removed")
	request := func(identity credservice.Identity, secret string, lifetime string) *credservice.RequestAccessResult {
		t.Helper()
		res, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity, Lifetime: lifetime,
			Pairs: []credservice.PairInput{{Permission: "token:use", Target: secret + "@" + reloadOrigin}}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	grant := request(identity, "api", "never")
	removed := request(other, "api", "never")
	done, live := svc.SessionLive(removed.SessionID)
	if !live {
		t.Fatal("missing second client authority")
	}
	manual := request(identity, "pending", "")
	if view, err := svc.ApprovePageView(ctx, manual.RequestID); err != nil {
		t.Fatal(err)
	} else if _, err := svc.ApproveRequest(credservice.WithRequestNonce(credservice.WithApprovalTerms(ctx, view.Terms), view.RequestNonce), manual.RequestID, "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	pending := request(identity, "pending", "never")
	before, err := svc.Authorize(ctx, identity, grant.Pairs[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Reload([]byte(":: invalid SOPS")); err == nil {
		t.Fatal("accepted invalid replacement")
	}
	snap, err := svc.StatusSnapshot(ctx)
	if err != nil || snap.Reload.At.IsZero() || snap.Reload.Error == "" {
		t.Fatalf("missing reload failure status: %v", err)
	}
	if _, err := svc.Authorize(ctx, identity, grant.Pairs[0]); err != nil {
		t.Fatalf("invalid reload retired live authority: %v", err)
	}
	restart := strings.Replace(f.plaintext, "instance: gw1", "instance: gw2", 1)
	if err := svc.Reload(f.encrypted(t, restart)); err == nil || !strings.Contains(err.Error(), "requires restart") {
		t.Fatalf("restart-only change = %v", err)
	}

	rotated := strings.Replace(f.plaintext, "original-value", "rotated-value", 1)
	if err := svc.Reload(f.encrypted(t, rotated)); err != nil {
		t.Fatal(err)
	}
	identity = readmitReloadIdentity(t, svc, peer)
	after, err := svc.Authorize(ctx, identity, grant.Pairs[0])
	if err != nil || after.GrantID != before.GrantID || svc.Config().Secrets["api"].Value.Reveal() != "rotated-value" {
		t.Fatalf("secret value rotation changed grant authority or failed to update config: %v", err)
	}
	caps, err := svc.Capabilities(ctx, identity)
	if err != nil || len(caps.LiveGrants) != 2 {
		t.Fatalf("unrelated secret rotation dropped the manual grant: %v", err)
	}
	snap, err = svc.StatusSnapshot(ctx)
	if err != nil || snap.Reload.At.IsZero() || snap.Reload.Error != "" {
		t.Fatalf("missing successful reload status: %v", err)
	}

	restricted := strings.ReplaceAll(rotated, "\n  api: none\n", "\n")
	restricted = strings.ReplaceAll(restricted, "\n  pending: [\"user:approver-1\"]\n", "\n")
	restricted = strings.Replace(restricted, "\n  removed-client:\n    token_hash: "+config.HashClientToken("gwc_removed_client____________________________A"), "", 1)
	if err := svc.Reload(f.encrypted(t, restricted)); err != nil {
		t.Fatal(err)
	}
	identity = readmitReloadIdentity(t, svc, peer)
	caps, err = svc.Capabilities(ctx, identity)
	if err != nil || len(caps.LiveGrants) != 0 {
		t.Fatalf("grants survived loss of ACL: %+v, %v", caps, err)
	}
	if _, err := svc.Admit(removedPeer); err == nil {
		t.Fatal("removed client's enrollment was admitted")
	}
	if _, live := svc.SessionLive(removed.SessionID); live {
		t.Fatal("removed client's authority survived")
	}
	select {
	case <-done:
	default:
		t.Fatal("removed client's context was not cancelled")
	}
	view, err := svc.ApprovePageView(ctx, pending.RequestID)
	if err != nil || view.State != credservice.RequestExpired {
		t.Fatalf("invalid pending approval survived: %+v, %v", view, err)
	}
}

func TestReloadNarrowsGrantAndPreservesLifetime(t *testing.T) {
	f := startReloadFixture(t, false, func(_ *gatewayOptions, plain *string) {
		*plain = strings.Replace(*plain, "pending: [\"user:approver-1\"]", "pending: none", 1)
	})
	svc, ctx := f.gateway.svc, t.Context()
	peer, identity := reloadIdentity(t, svc, testBootstrapToken, "narrowing")
	hard := false
	res, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity, Refresh: &hard, Pairs: []credservice.PairInput{
		{Permission: "token:use", Target: "api@" + reloadOrigin},
		{Permission: "token:use", Target: "pending@" + reloadOrigin},
	}})
	if err != nil || len(res.AutoGrantedPairs) != 2 {
		t.Fatalf("request for two forwarding grants: %+v, %v", res, err)
	}
	byTarget := map[string]grants.Pair{}
	for _, pair := range res.Pairs {
		byTarget[pair.Target.Secret] = pair
	}
	before, err := svc.Authorize(ctx, identity, byTarget["api"])
	if err != nil {
		t.Fatal(err)
	}
	removed, err := svc.Authorize(ctx, identity, byTarget["pending"])
	if err != nil {
		t.Fatal(err)
	}
	next := strings.NewReplacer(
		"\n  pending: none\n", "\n",
		"access: 12h", "access: 10m",
		"\ngithub:", "\ngithub:\n  repos: {acme/unrelated: {allowed_bases: [main]}}",
	).Replace(f.plaintext)
	if err := svc.Reload(f.encrypted(t, next)); err != nil {
		t.Fatal(err)
	}
	identity = readmitReloadIdentity(t, svc, peer)
	if _, err := svc.Authorize(ctx, identity, byTarget["pending"]); err == nil {
		t.Fatal("removed pair still authorizes")
	}
	select {
	case <-removed.Done:
	default:
		t.Fatal("removed grant context is still active")
	}
	after, err := svc.Authorize(ctx, identity, byTarget["api"])
	if err != nil || after.GrantID != before.GrantID || !after.ExpiresAt.Equal(before.ExpiresAt) {
		t.Fatalf("surviving grant changed identity or lifetime: %+v, %v", after, err)
	}
}

func TestConcurrencyConfigReloadAndIdentityRequests(t *testing.T) {
	f := startReloadFixture(t, true)
	svc, ctx := f.gateway.svc, t.Context()
	peer, identity := reloadIdentity(t, svc, testBootstrapToken, "concurrent-reload")
	grant, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity, Pairs: []credservice.PairInput{
		{Permission: "token:use", Target: "api@" + reloadOrigin},
	}})
	if err != nil || !grant.GrantedImmediately {
		t.Fatalf("establish authority: %+v, %v", grant, err)
	}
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
			ticker := time.NewTicker(5 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-stop:
					return
				case <-ticker.C:
				}
				current, err := svc.Admit(peer)
				if err != nil {
					t.Errorf("enrollment unavailable during reload: %v", err)
					return
				}
				use, err := svc.Authorize(ctx, current, grant.Pairs[0])
				if errors.Is(err, credservice.ErrConfigChanged) {
					continue
				}
				if err != nil || use.GrantID != grant.GrantID {
					t.Errorf("unchanged grant unavailable during reload: %+v, %v", use, err)
					return
				}
				caps, err := svc.Capabilities(ctx, current)
				if errors.Is(err, credservice.ErrConfigChanged) {
					continue
				}
				if err != nil || len(caps.LiveGrants) != 1 || caps.AuthorityGeneration != grant.SessionID {
					t.Errorf("authority changed during reload: %+v, %v", caps, err)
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
	waitForReload(t, func() bool {
		return svc.Config().Secrets["api"].Value.Reveal() == "rotated-value"
	})
	use, err := svc.Authorize(ctx, readmitReloadIdentity(t, svc, peer), grant.Pairs[0])
	if err != nil || use.GrantID != grant.GrantID {
		t.Fatalf("watcher reload changed established authority: %+v, %v", use, err)
	}
}

func TestReloadDoesNotReviveExpiredAuthority(t *testing.T) {
	var clock atomic.Int64
	clock.Store(time.Now().Truncate(time.Second).UnixNano())
	now := func() time.Time { return time.Unix(0, clock.Load()) }
	f := startReloadFixture(t, false, func(opts *gatewayOptions, _ *string) {
		opts.managerOpts = append(opts.managerOpts, credservice.WithClock(now), credservice.WithSweeperInterval(time.Hour))
	})
	svc, ctx := f.gateway.svc, t.Context()
	peer, identity := reloadIdentity(t, svc, testBootstrapToken, "old-deadline")
	res, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity, Pairs: []credservice.PairInput{
		{Permission: "token:use", Target: "pending@" + reloadOrigin},
	}})
	if err != nil || res.Status != credservice.RequestPending {
		t.Fatalf("pending request: %+v, %v", res, err)
	}
	done, live := svc.SessionLive(res.SessionID)
	if !live {
		t.Fatal("fixture authority was not live")
	}
	short := strings.Replace(f.plaintext, "\n  name_state_dir:", "\n  max_identity_age: 2s\n  name_state_dir:", 1)
	if err := svc.Reload(f.encrypted(t, short)); err != nil {
		t.Fatal(err)
	}
	clock.Add(int64(3 * time.Second))
	if err := svc.Reload(f.encrypted(t, f.plaintext)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	default:
		t.Fatal("reload revived expired authority")
	}
	caps, err := svc.Capabilities(ctx, readmitReloadIdentity(t, svc, peer))
	if err != nil || caps.AuthorityGeneration != "" {
		t.Fatalf("fresh admission recovered an old generation: %+v, %v", caps, err)
	}
	view, err := svc.ApprovePageView(ctx, res.RequestID)
	if !errors.Is(err, credservice.ErrRequestNotFound) {
		t.Fatalf("reload revived expired pending approval: %+v, %v (want ErrRequestNotFound)", view, err)
	}
}
