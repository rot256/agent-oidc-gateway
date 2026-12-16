package credservice

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func TestTokenizeRequiresKey(t *testing.T) {
	cfg := storedConfig()
	cfg.Tokenize.EncryptionKey = secret.New("  \n\t")
	m, _ := reloadTestCore(t, cfg)
	peer, _ := enrollTestPeer(t, m)
	problem := controlProblem(t, control(m, t.Context(), peer, http.MethodPost, routeTokenize, `{"value":"no plaintext fallback"}`), http.StatusServiceUnavailable)
	if problem.Code != errcode.TokenizeDisabled || len(listStored(t, m, peer)) != 0 || len(storedGrantTerms(t, m, peer)) != 0 {
		t.Fatal("tokenization without a key must issue no reference or grants")
	}
	if _, err := os.Stat(filepath.Join(cfg.AgentIdentity.NameStateDir, "tokenized.v1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("disabled storage must not create a file")
	}
}

func reopenStore(t *testing.T, cfg *config.Config) *Manager {
	t.Helper()
	m, err := NewUnlocked(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func TestTokenizedSnapshot(t *testing.T) {
	cfg := storedConfig()
	cfg.Tokenize.EncryptionKey = secret.New(" \n\t" + enrolled.TokenizeKey.Reveal() + " \n")
	m, c := reloadTestCore(t, cfg)
	peer, owner := enrollTestPeer(t, m)
	const description = "private staging account"
	id, ref := storeSecret(t, m, peer, storedCanary, description)
	path := c.tokenized.path
	read := func() []byte {
		data, err := os.ReadFile(path)
		if err != nil || len(data) < 40 {
			t.Fatal("missing or short encrypted snapshot")
		}
		return data
	}
	initial := read()
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("secret file must be private")
	}
	for _, s := range []string{"StoredSecretCanary", base64.StdEncoding.EncodeToString([]byte(storedCanary)), description, id, owner.ID(), owner.principal().Name(), enrolled.TokenizeKey.Reveal()} {
		if bytes.Contains(initial, []byte(s)) {
			t.Fatal("snapshot exposed secret material or metadata")
		}
	}
	other, _ := storeSecret(t, m, peer, "second", "")
	if rec := deleteStored(m, t.Context(), peer, other); rec.Code != http.StatusNoContent {
		t.Fatal("delete failed")
	}
	saved := read()
	if bytes.Equal(initial[:24], saved[:24]) {
		t.Fatal("reused nonce on rewrite")
	}

	next := *cfg
	next.Tokenize.EncryptionKey = secret.New("different")
	if err := m.applyConfig(c, &next, nil); !errors.Is(err, errReloadRestartRequired) {
		t.Fatal("changing the key on reload must leave the running store alone")
	}
	if redeemStored(t, m, peer, id) != storedCanary {
		t.Fatal("rejected reload changed the stored value")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	refuse := func(reason string, cfg *config.Config) {
		t.Helper()
		if opened, err := NewUnlocked(cfg, nil); err == nil {
			_ = opened.Close()
			t.Fatal("unexpected success with " + reason)
		}
	}
	refuse("wrong key", &next)
	next = *cfg
	next.Instance += "-other"
	refuse("another instance", &next)
	next = *cfg
	next.Tokenize.EncryptionKey = secret.String{}
	disabled := reopenStore(t, &next)
	if len(listStored(t, disabled, peer)) != 0 {
		t.Fatal("previous store opened without the key")
	}
	if err := disabled.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(saved, read()) {
		t.Fatal("failed or disabled opens changed the snapshot")
	}

	setFile := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	damaged := bytes.Clone(saved)
	damaged[len(damaged)-1] ^= 1
	setFile(damaged)
	refuse("corrupt ciphertext", cfg)
	setFile(saved[:20])
	refuse("truncated file", cfg)
	setFile(saved)
	cfg.Tokenize.EncryptionKey = enrolled.TokenizeKey
	cfg.Access = nil
	restored := reopenStore(t, cfg)
	view := listStored(t, restored, peer)
	if len(view) != 1 || view[0].Ref != ref.Ref || view[0].Description != description {
		t.Fatal("config edits lost secrets or restored a deleted reference")
	}
}

func TestTokenizedStoreWriteFailures(t *testing.T) {
	cfg := storedConfig()
	m, c := reloadTestCore(t, cfg)
	peer, owner := enrollTestPeer(t, m)
	id, _ := storeSecret(t, m, peer, storedCanary, "")
	reader, _ := enrollTestPeer(t, m)
	sub := rawRequest(t, m, reader, fmt.Sprintf(`{"permission":"token:redeem","target":"bxref:stored/%s"}`, id), http.StatusOK)
	approveRequest(t, m, sub.PendingID)
	c.mu.Lock()
	path := c.tokenized.path
	c.tokenized.path = filepath.Join(t.TempDir(), "missing", "tokenized.v1")
	c.mu.Unlock()

	create := control(m, t.Context(), peer, http.MethodPost, routeTokenize, `{"value":"failed creation"}`)
	all := control(m, t.Context(), peer, http.MethodDelete, routeTokenize, "")
	for _, r := range []*httptest.ResponseRecorder{create, deleteStored(m, t.Context(), peer, id), all} {
		if p := controlProblem(t, r, http.StatusServiceUnavailable); p.Code != errcode.TokenizeUnavailable || strings.Contains(p.Message, path) {
			t.Fatal("unsafe or unclear storage error")
		}
	}
	if n, err := m.DeleteStoredSecrets(t.Context(), owner.ID(), "", concApprover, nil); n != 0 || err == nil {
		t.Fatal("failed batch deletion reported success")
	}
	if len(listStored(t, m, peer)) != 1 || len(storedGrantTerms(t, m, peer)) != 2 || redeemStored(t, m, reader, id) != storedCanary {
		t.Fatal("failed writes affected the live secret or grants")
	}

	c.mu.Lock()
	c.tokenized.path = path
	c.mu.Unlock()
	approvals, err := os.ReadFile(c.approvals.path)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := m.DeleteStoredSecrets(t.Context(), owner.ID(), "", concApprover, nil); n != 1 || err != nil {
		t.Fatal("retry failed")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	// A crash can leave an older approval snapshot beside the committed delete.
	if err := os.WriteFile(filepath.Join(cfg.AgentIdentity.NameStateDir, "approvals.v1"), approvals, 0600); err != nil {
		t.Fatal(err)
	}
	restored := reopenStore(t, cfg)
	if len(listStored(t, restored, peer)) != 0 || len(storedGrantTerms(t, restored, reader)) != 0 {
		t.Fatal("deleted secret or its grant returned")
	}
	redeemStoredProblem(t, restored, reader, id, http.StatusNotFound)
}
