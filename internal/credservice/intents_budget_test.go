package credservice

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

type budgetTestRoundTripper func(*http.Request) (*http.Response, error)

func (f budgetTestRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestExplicitAddDeciderBudget verifies that bx add (POST /gw/v1/requests,
// bounded by a 25s request context) budgets explicit decider calls inside the
// request deadline minus reserve, escalating remaining pairs to a pending human
// request (HTTP 200) instead of failing with 502 request_interrupted.
func TestExplicitAddDeciderBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls, canceled atomic.Int32
		dec := &http.Client{Transport: budgetTestRoundTripper(func(r *http.Request) (*http.Response, error) {
			_, _ = io.ReadAll(r.Body)
			calls.Add(1)
			select {
			case <-time.After(6 * time.Second):
			case <-r.Context().Done():
				canceled.Add(1)
				return nil, r.Context().Err()
			}
			body := jevApproveJSON(0.95, "systemone-v1-2026-12-14")
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
				Request:    r,
			}, nil
		})}
		cfg := intentTestConfig(t, "https://jev.invalid/v1/systemone", "https://openai.invalid/v1/chat/completions")
		d := cfg.Deciders["jev-main"]
		sixty := config.Duration(60 * time.Second)
		d.Timeout = &sixty
		cfg.Deciders["jev-main"] = d
		abuf := &lockedAuditBuffer{}
		log := auditlog.New(abuf, 200)
		mgr, err := newTestManager(t, cfg, log, WithGitHubRepoResolver(githubrepo.Resolve), WithDeciderHTTPClient(dec))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = mgr.Close() })
		peer, id := enrollTestPeer(t, mgr)

		created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "read the acme repos and fix CI"})
		if err != nil {
			t.Fatal(err)
		}
		approveIntentForTest(t, mgr, created.RequestID, "alice")

		var pairs []string
		for _, r := range []string{"a", "b", "c", "d", "e", "f"} {
			pairs = append(pairs, `{"permission":"github:contents:read","target":"acme/`+r+`"}`)
		}
		body := `{"pairs":[` + strings.Join(pairs, ",") + `]}`
		start := time.Now()
		out := control(mgr, context.Background(), peer, http.MethodPost, routeRequests, body)
		elapsed := time.Since(start)
		t.Logf("HTTP %d after %s, decider calls=%d canceled=%d body=%s", out.Code, elapsed, calls.Load(), canceled.Load(), strings.TrimSpace(out.Body.String()))
		if out.Code != http.StatusOK {
			p := controlProblem(t, out, out.Code)
			t.Fatalf("bx add with 6 auto pairs at 6s each (decider timeout 60s) failed: HTTP %d %s (%s); want HTTP 200", out.Code, p.Code, p.Message)
		}
		if elapsed >= 25*time.Second {
			t.Fatalf("elapsed = %s, want < 25s request budget", elapsed)
		}
		if calls.Load() != 3 || canceled.Load() != 0 {
			t.Fatalf("calls=%d canceled=%d, want 3 calls (3 approved; remaining 3 skipped once <5s budget left)", calls.Load(), canceled.Load())
		}
		auditText := abuf.String()
		if got := strings.Count(auditText, `"msg":"auto_decision"`); got != 6 {
			t.Fatalf("auto_decision audit count = %d, want 6:\n%s", got, auditText)
		}
		if !strings.Contains(auditText, `"decided_by":"budget"`) || !strings.Contains(auditText, `"decision":"timeout"`) {
			t.Fatalf("expected budget timeout audit entries, got:\n%s", auditText)
		}
	})
}

// TestHungDeciderEscalatesAndAudits verifies that with the default 30s decider
// timeout and a hung decider, bx add classifies the bounded per-call expiration
// as a decider timeout, emits auto_decision, and applies auto-fallback escalate.
func TestHungDeciderEscalatesAndAudits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dec := &http.Client{Transport: budgetTestRoundTripper(func(r *http.Request) (*http.Response, error) {
			_, _ = io.ReadAll(r.Body)
			<-r.Context().Done()
			return nil, r.Context().Err()
		})}
		cfg := intentTestConfig(t, "https://jev.invalid/v1/systemone", "https://openai.invalid/v1/chat/completions")
		abuf := &lockedAuditBuffer{}
		log := auditlog.New(abuf, 200)
		mgr, err := newTestManager(t, cfg, log, WithGitHubRepoResolver(githubrepo.Resolve), WithDeciderHTTPClient(dec))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = mgr.Close() })
		peer, id := enrollTestPeer(t, mgr)
		created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "read the acme repos and fix CI"})
		if err != nil {
			t.Fatal(err)
		}
		approveIntentForTest(t, mgr, created.RequestID, "alice")
		body := `{"pairs":[{"permission":"github:contents:read","target":"acme/app"}]}`
		for i := 0; i < 2; i++ {
			out := control(mgr, context.Background(), peer, http.MethodPost, routeRequests, body)
			t.Logf("attempt %d: HTTP %d %s", i, out.Code, strings.TrimSpace(out.Body.String()))
			if out.Code != http.StatusOK || !strings.Contains(out.Body.String(), `"pending"`) {
				t.Errorf("attempt %d: want escalation to a pending human request (auto-fallback: escalate), got HTTP %d %s", i, out.Code, out.Body.String())
			}
		}
		auditText := abuf.String()
		if got := strings.Count(auditText, `"msg":"auto_decision"`); got != 2 {
			t.Errorf("auto_decision audit count = %d, want 2:\n%s", got, auditText)
		}
		if got := strings.Count(auditText, `"decision":"timeout"`); got != 2 {
			t.Errorf("timeout audit count = %d, want 2:\n%s", got, auditText)
		}
	})
}

// TestHungDeciderFallbackMatrix covers decider timeouts shorter than, longer
// than, and multi-pair combinations exceeding the 25s bx add request budget.
func TestHungDeciderFallbackMatrix(t *testing.T) {
	cases := []struct {
		name    string
		timeout time.Duration // 0 = default 30s
		pairs   []string
	}{
		{"timeout10s_1pair", 10 * time.Second, []string{"app"}},
		{"default30s_1pair", 0, []string{"app"}},
		{"timeout15s_2pairs", 15 * time.Second, []string{"app", "lib"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dec := &http.Client{Transport: budgetTestRoundTripper(func(r *http.Request) (*http.Response, error) {
					_, _ = io.ReadAll(r.Body)
					<-r.Context().Done()
					return nil, r.Context().Err()
				})}
				cfg := intentTestConfig(t, "https://jev.invalid/v1/systemone", "https://openai.invalid/v1/chat/completions")
				if tc.timeout != 0 {
					d := cfg.Deciders["jev-main"]
					v := config.Duration(tc.timeout)
					d.Timeout = &v
					cfg.Deciders["jev-main"] = d
				}
				abuf := &lockedAuditBuffer{}
				mgr, err := newTestManager(t, cfg, auditlog.New(abuf, 200), WithGitHubRepoResolver(githubrepo.Resolve), WithDeciderHTTPClient(dec))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = mgr.Close() })
				peer, id := enrollTestPeer(t, mgr)
				created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "read the acme repos and fix CI"})
				if err != nil {
					t.Fatal(err)
				}
				approveIntentForTest(t, mgr, created.RequestID, "alice")
				var ps []string
				for _, r := range tc.pairs {
					ps = append(ps, `{"permission":"github:contents:read","target":"acme/`+r+`"}`)
				}
				start := time.Now()
				out := control(mgr, context.Background(), peer, http.MethodPost, routeRequests, `{"pairs":[`+strings.Join(ps, ",")+`]}`)
				t.Logf("HTTP %d after %s; auto_decision lines=%d; body=%s", out.Code, time.Since(start), strings.Count(abuf.String(), `"msg":"auto_decision"`), strings.TrimSpace(out.Body.String()))
				if out.Code != http.StatusOK || !strings.Contains(out.Body.String(), `"pending"`) {
					t.Errorf("want escalation to pending human request, got HTTP %d %s", out.Code, out.Body.String())
				}
				if got := strings.Count(abuf.String(), `"msg":"auto_decision"`); got != len(tc.pairs) {
					t.Errorf("auto_decision audit count = %d, want %d:\n%s", got, len(tc.pairs), abuf.String())
				}
			})
		})
	}
}

// TestHungDeciderRefuseFallback verifies that auto-fallback: refuse returns
// permission_denied (HTTP 403) instead of 502 request_interrupted when the
// decider hangs past the request budget.
func TestHungDeciderRefuseFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dec := &http.Client{Transport: budgetTestRoundTripper(func(r *http.Request) (*http.Response, error) {
			_, _ = io.ReadAll(r.Body)
			<-r.Context().Done()
			return nil, r.Context().Err()
		})}
		cfg := intentTestConfig(t, "https://jev.invalid/v1/systemone", "https://openai.invalid/v1/chat/completions")
		cfg.Access["auto-read"].AutoFallback = config.AutoFallbackRefuse
		abuf := &lockedAuditBuffer{}
		mgr, err := newTestManager(t, cfg, auditlog.New(abuf, 200), WithGitHubRepoResolver(githubrepo.Resolve), WithDeciderHTTPClient(dec))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = mgr.Close() })
		peer, id := enrollTestPeer(t, mgr)
		created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "read acme/app"})
		if err != nil {
			t.Fatal(err)
		}
		approveIntentForTest(t, mgr, created.RequestID, "alice")
		out := control(mgr, context.Background(), peer, http.MethodPost, routeRequests, `{"pairs":[{"permission":"github:contents:read","target":"acme/app"}]}`)
		p := controlProblem(t, out, http.StatusForbidden)
		if p.Code != errcode.PermissionDenied {
			t.Fatalf("error code = %q, want %q", p.Code, errcode.PermissionDenied)
		}
		auditText := abuf.String()
		if !strings.Contains(auditText, `"msg":"auto_decision"`) || !strings.Contains(auditText, `"decision":"timeout"`) || !strings.Contains(auditText, `"fallback":"refuse"`) {
			t.Fatalf("expected audited timeout with refuse fallback, got:\n%s", auditText)
		}
	})
}

// TestExplicitDeciderAuditBeforeReloadError verifies that a completed decider
// call emits auto_decision even when config reloads while the call was in flight
// and refreshExplicitAfterUnlockLocked returns errOperationFenced.
func TestExplicitDeciderAuditBeforeReloadError(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	dec := &http.Client{Transport: budgetTestRoundTripper(func(r *http.Request) (*http.Response, error) {
		_, _ = io.ReadAll(r.Body)
		close(started)
		<-release
		body := jevApproveJSON(0.95, "systemone-v1-2026-12-14")
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    r,
		}, nil
	})}
	cfg := intentTestConfig(t, "https://jev.invalid/v1/systemone", "https://openai.invalid/v1/chat/completions")
	abuf := &lockedAuditBuffer{}
	mgr, err := newTestManager(t, cfg, auditlog.New(abuf, 200), WithGitHubRepoResolver(githubrepo.Resolve), WithDeciderHTTPClient(dec))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	_, id := enrollTestPeer(t, mgr)
	created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "read acme/app"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, mgr, created.RequestID, "alice")

	done := make(chan error, 1)
	go func() {
		_, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
			Identity: id,
			Pairs:    []PairInput{{Permission: "github:contents:read", Target: "acme/app"}},
			public:   true,
		})
		done <- err
	}()
	<-started
	nextCfg := intentTestConfig(t, "https://jev.invalid/v1/systemone", "https://openai.invalid/v1/chat/completions")
	core, err := mgr.getCore()
	if err != nil {
		t.Fatal(err)
	}
	core.mu.Lock()
	oldCfg := core.cfg
	nextCfg.AgentIdentity = oldCfg.AgentIdentity
	nextCfg.Clients = oldCfg.Clients
	nextCfg.Signing = oldCfg.Signing
	core.cfg = nextCfg
	core.reconcileLocked(oldCfg, nextCfg, core.now().UTC())
	core.unlock()
	close(release)
	if err := <-done; err == nil {
		t.Fatalf("expected fenced/reload error from RequestAccess, got nil")
	}
	auditText := abuf.String()
	if !strings.Contains(auditText, `"msg":"auto_decision"`) || !strings.Contains(auditText, `"decision":"approve"`) {
		t.Fatalf("expected auto_decision audit line even after config reload fence, got:\n%s", auditText)
	}
}
