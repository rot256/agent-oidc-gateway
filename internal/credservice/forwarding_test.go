package credservice

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
)

func TestTimingForwardingUsePinsGrantAndActivity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		cfg.CredentialGroups["forwarding"] = []string{"token:use openai"}
		cfg.Access["forwarding"] = &config.AccessEntry{None: true}
		mgr, err := newTestManager(t, cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()
		id := newTestIdentity(t, mgr)
		grant := func(lifetime string) *RequestAccessResult {
			t.Helper()
			res, err := mgr.RequestAccess(t.Context(), RequestAccessInput{Identity: id, Pairs: []PairInput{
				{Permission: "token:use", Target: "https://api.openai.com", Lifetime: lifetime},
			}})
			if err != nil || !res.GrantedImmediately {
				t.Fatalf("grant: %+v, %v", res, err)
			}
			return res
		}
		first := grant("1h")
		pair := first.Pairs[0]
		selection, err := mgr.AuthorizeForwardingGrant(t.Context(), id, pair, "")
		if err != nil || selection.GrantID != first.GrantID {
			t.Fatalf("initial selection: %+v, %v", selection, err)
		}
		second := grant("2h")
		preferred, err := mgr.AuthorizeForwardingGrant(t.Context(), id, pair, "")
		if err != nil || preferred.GrantID != second.GrantID {
			t.Fatalf("new preferred selection: %+v, %v", preferred, err)
		}
		time.Sleep(time.Second)
		pinned, err := mgr.AuthorizeForwardingGrant(WithoutGrantActivity(t.Context()), id, pair, selection.GrantID)
		if err != nil || pinned.GrantID != first.GrantID || !pinned.ExpiresAt.Equal(selection.ExpiresAt) {
			t.Fatalf("pinned liveness: %+v, %v", pinned, err)
		}
		committed, err := mgr.AuthorizeForwardingGrant(t.Context(), id, pair, first.GrantID)
		if err != nil || !committed.ExpiresAt.After(selection.ExpiresAt) {
			t.Fatalf("pinned use: %+v, %v", committed, err)
		}
		if err := mgr.RevokeGrant(t.Context(), first.SessionID, first.GrantID, "approver-1", nil); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		if _, err := mgr.AuthorizeForwardingGrant(t.Context(), id, pair, first.GrantID); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("revoked grant recheck: %v", err)
		}
		unselected, err := mgr.AuthorizeForwardingGrant(WithoutGrantActivity(t.Context()), id, pair, second.GrantID)
		if err != nil || !unselected.ExpiresAt.Equal(preferred.ExpiresAt) {
			t.Fatalf("unselected grant activity changed: %+v, %v", unselected, err)
		}
	})
}
