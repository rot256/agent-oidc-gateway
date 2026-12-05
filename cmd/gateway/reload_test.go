package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func startReloadFixture(t *testing.T, watch bool) *reloadFixture {
	t.Helper()
	identity := agekey.NewX25519(t)
	recipient := identity.Recipient().String()
	f := &reloadFixture{groups: [][]string{{recipient}}, replacementKey: agekey.NewX25519(t)}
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
	gw, err := startGateway(gatewayOptions{
		configPath:        f.path,
		rawYAML:           raw,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{recipient, f.replacementKey.Recipient().String()},
		ageKeyFiles:       []string{keyPath},
		uiAuthOverride:    &e2eUIAuth{},
		log:               auditlog.New(io.Discard, 200),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		gw.shutdown(ctx)
	})
	f.gateway = gw
	return f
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
	caps, err := svc.Capabilities(ctx, "test-agent", manual.SessionKey)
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
