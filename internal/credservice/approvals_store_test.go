package credservice

import (
	"bytes"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func TestHumanApprovalsAcrossRestart(t *testing.T) {
	for _, mode := range []string{"live", "revoked", "expired", "disabled", "damaged"} {
		t.Run(mode, func(t *testing.T) {
			srv, calls := newFakeDeciderServer(t, func(*http.Request, []byte) (int, string) { return 200, jevApproveJSON(.95, "systemone-v1") })
			now, advance := reviewTestClock()
			cfg := enrolled.Config(t, intentTestConfig(t, srv.URL+"/v1/systemone", srv.URL+"/v1/chat/completions"), now())
			open := func() *Manager {
				m, err := NewUnlocked(cfg, nil, WithClock(now), WithDeciderHTTPClient(srv.Client()), WithGitHubRepoResolver(githubrepo.Resolve))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = m.Close() })
				return m
			}
			m := open()
			req, id := enrollTestPeer(t, m)
			const text = "Inspect repository state for the release"
			input := RequestAccessInput{Identity: id, Intent: &CreateIntentInput{Text: text, Lifetime: "1h", Refresh: new(false)}, Pairs: []PairInput{{Permission: "github:contents:read", Target: "acme/manual"}}, Lifetime: "1h", Refresh: new(false), public: true}
			pending, err := m.RequestAccess(t.Context(), input)
			if err != nil {
				t.Fatal(err)
			}
			approved := approveIntentForTest(t, m, pending.RequestID, "alice")
			automatic, err := authorizeTool(t, m, id, "github:contents:read", "acme/implicit")
			if err != nil || calls.callCount() != 1 {
				t.Fatalf("automatic grant: %v", err)
			}
			path := m.core.approvals.path
			data, err := os.ReadFile(path)
			if err != nil || bytes.Contains(data, []byte(text)) || bytes.Contains(data, []byte(automatic.GrantID)) {
				t.Fatalf("snapshot: %v", err)
			}
			advance(5 * time.Minute)
			original := req
			if mode == "live" {
				advance(10 * time.Minute)
				req = stageReplacement(t, m, req, id)
				// Recover a staged replacement before the first use.
				if err := m.Close(); err != nil {
					t.Fatal(err)
				}
				m = open()
				admitTestPeer(t, m, req)
			}
			if mode == "revoked" {
				ctx := WithActorIdentity(t.Context(), "https://idp.example.com", "alice")
				if err := m.RevokeGrant(ctx, pending.SessionID, approved.GrantID, "alice", nil); err != nil {
					t.Fatal(err)
				}
				if err := m.RevokeIntent(ctx, pending.SessionID, approved.IntentID, "alice", nil); err != nil {
					t.Fatal(err)
				}
			}
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "expired":
				advance(time.Hour)
			case "disabled":
				cfg.Intents = new(false)
			case "damaged":
				data[len(data)-1] ^= 1
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			m = open()
			if mode == "live" {
				if _, err := m.Admit(original); err == nil {
					t.Fatal("restart accepted retired key")
				}
			}
			id = admitTestPeer(t, m, req)
			list, err := m.ListIntents(t.Context(), id)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "live" {
				if len(list.Intents) != 1 || list.Intents[0].ID != approved.IntentID || !list.Intents[0].ExpiresAt.Equal(approved.ExpiresAt) {
					t.Fatalf("restored intents: %+v", list)
				}
			} else if len(list.Intents) != 0 {
				t.Fatal("unexpected restored intent")
			}
			manual, err := authorizeTool(t, m, id, "github:contents:read", "acme/manual")
			if mode == "live" || mode == "disabled" {
				if err != nil || manual.GrantID != approved.GrantID || !manual.ExpiresAt.Equal(approved.ExpiresAt) {
					t.Fatalf("manual: %+v %v", manual, err)
				}
			} else if err == nil {
				t.Fatal("invalid manual grant restored")
			}
			fresh, err := authorizeTool(t, m, id, "github:contents:read", "acme/implicit")
			if mode == "live" {
				if err != nil || fresh.GrantID == automatic.GrantID || calls.callCount() != 2 {
					t.Fatalf("new decision: %v calls=%d", err, calls.callCount())
				}
			} else if err == nil || calls.callCount() != 1 {
				t.Fatal("automatic authority survived restart")
			}
		})
	}
}

func TestExplicitAddBypassesIntent(t *testing.T) {
	srv, calls := newFakeDeciderServer(t, func(*http.Request, []byte) (int, string) { return 200, jevApproveJSON(.95, "systemone-v1") })
	cfg := intentTestConfig(t, srv.URL+"/v1/systemone", srv.URL+"/v1/chat/completions")
	m, _, id := newIntentTestManager(t, cfg, srv.Client(), nil)
	request, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Read acme/app"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, request.RequestID, "alice")
	add := func(wantCalls int) {
		res, err := m.RequestAccess(t.Context(), RequestAccessInput{Identity: id, Pairs: []PairInput{{Permission: "github:contents:read", Target: "acme/app"}}, Lifetime: "5m", public: true})
		if err != nil || res.Status != RequestPending || calls.callCount() != wantCalls {
			t.Fatalf("explicit request: %+v %v calls=%d", res, err, calls.callCount())
		}
		clearPendingForTest(t, m, id)
	}
	add(0)
	grant, err := authorizeTool(t, m, id, "github:contents:read", "acme/app")
	if err != nil {
		t.Fatal(err)
	}
	add(1)
	if _, err := m.core.release(t.Context(), id, releaseInput{GrantIDs: []string{grant.GrantID}}); err != nil {
		t.Fatal(err)
	}
	add(1)
}

func TestDisableIntentsDuringDecision(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	srv, _ := newFakeDeciderServer(t, func(*http.Request, []byte) (int, string) {
		close(started)
		<-finish
		return 200, jevApproveJSON(.95, "systemone-v1")
	})
	cfg := intentTestConfig(t, srv.URL+"/v1/systemone", srv.URL+"/v1/chat/completions")
	m, _, _ := newIntentTestManager(t, cfg, srv.Client(), nil)
	peer, id := enrollTestPeer(t, m)
	first, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Read acme/app"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, m, first.RequestID, "alice")
	if _, err := m.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Read acme/other"}); err != nil {
		t.Fatal(err)
	}
	pair, err := grants.ParsePair("github:contents:read", "acme/app", nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := m.Authorize(t.Context(), id, pair); done <- err }()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("decision never started: %v", err)
	case <-time.After(5 * time.Second):
		close(finish)
		t.Fatal("decision timed out")
	}
	next := *m.core.cfg
	next.Intents = new(false)
	err = m.applyConfig(m.core, &next, nil)
	close(finish)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Fatal("decision survived policy change")
	}
	id = admitTestPeer(t, m, peer)
	if _, err := m.RequestAccess(t.Context(), RequestAccessInput{Identity: id, Intent: &CreateIntentInput{Text: "Denied"}, Pairs: []PairInput{{Permission: pair.Permission, Target: pair.Target.String()}}}); err == nil {
		t.Fatal("combined request accepted")
	}
	next.Intents = nil
	if err := m.applyConfig(m.core, &next, nil); err != nil {
		t.Fatal(err)
	}
	id = admitTestPeer(t, m, peer)
	list, err := m.ListIntents(t.Context(), id)
	if err != nil || len(list.Intents) != 0 {
		t.Fatalf("intent revived: %+v %v", list, err)
	}
}

func TestRestartPreservesRemainingRedemptions(t *testing.T) {
	cfg := enrolled.Config(t, rawConfig(), time.Now())
	cfg.Access["raw-auto"] = &config.AccessEntry{Principals: []string{"user:approver-1"}, MaxRedemptions: new(int32(2))}
	open := func() *Manager {
		m, err := NewUnlocked(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		return m
	}
	m := open()
	peer, _ := enrollTestPeer(t, m)
	pending := rawRequest(t, m, peer, `{"permission":"token:raw","target":"deploy","max_redemptions":2}`, http.StatusOK)
	approveRequest(t, m, pending.RequestID)
	const item = `{"secret":"deploy","max_value_bytes":1024}`
	for range 2 {
		redeemItems(t, m, peer, item, false, 1024, http.StatusOK)
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		m = open()
	}
	redeemItems(t, m, peer, item, false, 1024, http.StatusForbidden)
}
