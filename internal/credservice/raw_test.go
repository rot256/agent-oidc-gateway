package credservice

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const rawTestValue = "private-raw-canary"

func rawConfig() *config.Config {
	cfg := testConfig()
	cfg.Secrets["deploy"] = secretpolicy.SecretConfig{Raw: true, Value: secret.New(rawTestValue)}
	cfg.Secrets["backup"] = secretpolicy.SecretConfig{Raw: true, Value: secret.New("backup-canary")}
	cfg.CredentialGroups["raw-auto"] = []string{"token:raw deploy", "token:raw backup"}
	cfg.Access["raw-auto"] = &config.AccessEntry{None: true, MaxRedemptions: new(int32(8))}
	return cfg
}

func rawRequest(t *testing.T, m *Manager, p *http.Request, pairs string, status int) submission {
	t.Helper()
	r := control(m, t.Context(), p, http.MethodPost, routeRequests, `{"pairs":[`+pairs+`]}`)
	if strings.Contains(r.Body.String(), rawTestValue) {
		t.Fatal("request response disclosed the raw value")
	}
	if status != http.StatusOK {
		controlProblem(t, r, status)
		return submission{}
	}
	return controlResult[submission](t, r, status)
}

func redeemItems(t *testing.T, m *Manager, p *http.Request, items string, allowMissing bool, available, status int) []rawRedeemResult {
	t.Helper()
	body := fmt.Sprintf(`{"items":[%s],"allow_missing":%t,"available_value_bytes":%d}`, items, allowMissing, available)
	r := control(m, t.Context(), p, http.MethodPost, routeRawRedeem, body)
	if status != http.StatusOK {
		if strings.Contains(r.Body.String(), rawTestValue) {
			t.Fatal("error disclosed the raw value")
		}
		controlProblem(t, r, status)
		return nil
	}
	if !r.Flushed || r.Header().Get("Content-Length") != strconv.Itoa(r.Body.Len()) {
		t.Fatal("redemption did not flush a complete length-delimited response")
	}
	return controlResult[struct {
		Results []rawRedeemResult `json:"results"`
	}](t, r, status).Results
}

func TestRawRedemptionAtomicBatchAndAliases(t *testing.T) {
	m := newConcManager(t, rawConfig())
	p, _ := enrollTestPeer(t, m)
	other, _ := enrollTestPeer(t, m)
	sub := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","lifetime":"never","max_redemptions":2}`, http.StatusOK)
	g := sub.Pairs[0]
	if g.GrantID == "" || g.MaxRedemptions != 2 || g.RemainingRedemptions == nil || *g.RemainingRedemptions != 2 {
		t.Fatalf("initial budget = %+v", g)
	}

	unpinned := `{"secret":"deploy","max_value_bytes":1024}`
	pinned := fmt.Sprintf(`{"secret":"deploy","grant":%q,"max_value_bytes":1024}`, g.GrantID)
	missing := `{"secret":"missing","max_value_bytes":1024}`
	undersized := fmt.Sprintf(`{"secret":"deploy","grant":%q,"max_value_bytes":1}`, g.GrantID)

	for _, tc := range []struct {
		items        string
		allowMissing bool
		want         int
	}{
		{pinned, false, http.StatusUpgradeRequired},
		{undersized, false, http.StatusUpgradeRequired},
		{undersized + "," + missing, false, http.StatusForbidden},
		{undersized + "," + missing, true, http.StatusUpgradeRequired},
	} {
		body := fmt.Sprintf(`{"items":[%s],"allow_missing":%t,"available_value_bytes":1024}`, tc.items, tc.allowMissing)
		old := httptest.NewRequestWithContext(t.Context(), http.MethodPost, enrolled.Origin+routeRawRedeem, strings.NewReader(body))
		old.TLS = p.TLS
		old.Header.Set("User-Agent", "gw/v0.1.0")
		out := httptest.NewRecorder()
		m.AgentHandler().ServeHTTP(out, old)
		if out.Code != tc.want || strings.Contains(out.Body.String(), rawTestValue) {
			t.Fatalf("outdated client redemption: HTTP %d %q, want %d", out.Code, out.Body, tc.want)
		}
		if tc.want == http.StatusForbidden {
			problem := controlProblem(t, out, tc.want)
			if problem.Code != errcode.GrantMissing || len(problem.Pairs) != 1 || problem.Pairs[0].Index != 1 || out.Header().Get("X-Min-Gw-Version") != "" {
				t.Fatalf("missing required grant: %#v %v", problem, out.Header())
			}
		}
	}
	// The successful batch below must still have both uses available.

	redeemItems(t, m, nil, pinned, false, 1024, http.StatusUnauthorized)
	redeemItems(t, m, other, pinned, false, 1024, http.StatusForbidden)
	redeemItems(t, m, p, unpinned+","+missing, false, 1024, http.StatusForbidden)
	for _, partial := range []bool{false, true} {
		redeemItems(t, m, p, unpinned+","+pinned, partial, len(rawTestValue)*2-1, http.StatusRequestEntityTooLarge)
		redeemItems(t, m, p, unpinned+","+undersized, partial, 1024, http.StatusRequestEntityTooLarge)
	}
	for i, r := range redeemItems(t, m, p, pinned+","+missing+","+unpinned, true, len(rawTestValue)*2, http.StatusOK) {
		if r.Index != i || (i == 1 && (r.Value != nil || r.Error == nil || r.Error.Code != errcode.GrantMissing)) ||
			(i != 1 && (r.Value == nil || *r.Value != rawTestValue || r.Error != nil)) {
			t.Fatalf("wrong indexed result at %d", i)
		}
	}

	held := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","lifetime":"never","max_redemptions":1}`, http.StatusOK).Pairs[0]
	if held.Outcome != "held" || held.GrantID != g.GrantID || held.RemainingRedemptions == nil || *held.RemainingRedemptions != 1 {
		t.Fatalf("held alias budget = %+v", held)
	}
	extended := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","lifetime":"never","max_redemptions":2}`, http.StatusOK).Pairs[0]
	if extended.Outcome != "extension" || extended.GrantID == g.GrantID {
		t.Fatalf("budget shortfall = %+v", extended)
	}
	extension := fmt.Sprintf(`{"secret":"deploy","grant":%q,"max_value_bytes":1024}`, extended.GrantID)
	redeemItems(t, m, p, pinned+","+extension, false, 1024, http.StatusOK)
	redeemItems(t, m, p, pinned, true, 1024, http.StatusOK)
	redeemItems(t, m, p, pinned, false, 1024, http.StatusForbidden)
	redeemItems(t, m, p, extension, false, 1024, http.StatusOK)
	redeemItems(t, m, p, unpinned, false, 1024, http.StatusForbidden)
}

func TestRawRedeemBoundsAndFinalSpendRace(t *testing.T) {
	cfg := rawConfig()
	cfg.Secrets["backup"] = secretpolicy.SecretConfig{Raw: true, Value: secret.New(strings.Repeat("\x01", secretpolicy.MaxRawValueBytes))}
	m := newConcManager(t, cfg)
	p, _ := enrollTestPeer(t, m)
	sub := rawRequest(t, m, p, `{"permission":"token:raw","target":"backup","max_redemptions":1}`, http.StatusOK)
	pin := fmt.Sprintf(`{"secret":"backup","grant":%q,"max_value_bytes":65536}`, sub.Pairs[0].GrantID)
	for _, bad := range []string{
		`{}`,
		`{"items":[],"available_value_bytes":0}`,
		`{"items":[{"secret":"backup","max_value_bytes":1}],"available_value_bytes":-1}`,
		`{"items":[{"secret":"backup","max_value_bytes":0}],"available_value_bytes":1}`,
		`{"items":[{"secret":"backup","max_value_bytes":1.5}],"available_value_bytes":1}`,
		`{"items":[{"secret":"backup","max_value_bytes":null}],"available_value_bytes":1}`,
		`{"items":[{"secret":"backup","max_value_bytes":1,"grant":""}],"available_value_bytes":1}`,
		`{"items":[{"secret":"backup","max_value_bytes":1,"variable":"KEY"}],"available_value_bytes":1}`,
		`{"items":[{"secret":"gwref:raw/backup","max_value_bytes":1}],"available_value_bytes":1}`,
		`{"items":[{"secret":"backup","max_value_bytes":1}],"available_value_bytes":1,"available_value_bytes":2}`,
		`{"items":[` + strings.Repeat(pin+",", 128) + pin + `],"available_value_bytes":65536}`,
	} {
		controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRawRedeem, bad), http.StatusBadRequest)
	}
	controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRawRedeem, strings.Repeat(" ", maxRawRequestBytes+1)), http.StatusRequestEntityTooLarge)
	redeemItems(t, m, p, strings.Join([]string{pin, pin, pin}, ","), true, 3*secretpolicy.MaxRawValueBytes, http.StatusRequestEntityTooLarge)

	const competitors = 12
	statuses := make(chan int, competitors)
	var wg sync.WaitGroup
	for range competitors {
		wg.Go(func() {
			r := control(m, t.Context(), p, http.MethodPost, routeRawRedeem, `{"items":[`+pin+`],"available_value_bytes":65536}`)
			statuses <- r.Code
		})
	}
	wg.Wait()
	close(statuses)
	n := 0
	for status := range statuses {
		switch status {
		case http.StatusOK:
			n++
		case http.StatusForbidden:
		default:
			t.Fatalf("redemption returned %d", status)
		}
	}
	if n != 1 {
		t.Fatalf("final budget was delivered %d times", n)
	}
}

func TestRawPolicyReloadAndReviewDigest(t *testing.T) {
	cfg := rawConfig()
	cfg.CredentialGroups["raw-manual"] = []string{"token:raw deploy"}
	cfg.Access["raw-manual"] = &config.AccessEntry{Principals: []string{"user:approver-1"}, MaxRedemptions: new(int32(12))}
	m, c := reloadTestCore(t, cfg)
	p, _ := enrollTestPeer(t, m)
	rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy"}`, http.StatusForbidden)
	rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":0}`, http.StatusBadRequest)
	rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":1},{"permission":"token:raw","target":"deploy","max_redemptions":2}`, http.StatusBadRequest)
	rawRequest(t, m, p, `{"permission":"token:use","target":"deploy@https://api.example.com"}`, http.StatusBadRequest)

	sub := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":9}`, http.StatusOK)
	if sub.Status != RequestPending || sub.RequestID == "" || sub.Pairs[0].GrantID != "" {
		t.Fatalf("over-cap automatic path did not go to human review: %+v", sub)
	}
	view, err := m.ReviewRequest(t.Context(), sub.RequestID, "approver-1", nil)
	if err != nil || len(view.PairViews) != 1 || !view.PairViews[0].RawDeliverable || view.PairViews[0].MaxRedemptions != 9 {
		t.Fatalf("raw terms not shown: %+v, %v", view, err)
	}

	next := *c.cfg
	next.Access = maps.Clone(next.Access)
	next.Access["raw-manual"] = &config.AccessEntry{Principals: []string{"user:approver-1"}, MaxRedemptions: new(int32(11))}
	if err := m.applyConfig(c, &next, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ApproveRequest(viewApproveCtx(t.Context(), view), sub.RequestID, "approver-1", nil); !errors.Is(err, ErrApprovalTermsChanged) {
		t.Fatalf("old cap terms accepted: %v", err)
	}
	g := approveRequest(t, m, sub.RequestID).GrantID
	pin := fmt.Sprintf(`{"secret":"deploy","grant":%q,"max_value_bytes":32}`, g)
	redeemItems(t, m, p, pin, false, 32, http.StatusOK)
	status := controlResult[requestView](t, control(m, t.Context(), p, http.MethodGet, routeRequests+"/"+sub.RequestID, ""), http.StatusOK)
	if n := status.Pairs[0].RemainingRedemptions; n == nil || *n != 8 {
		t.Fatal("request status did not show the current remaining budget")
	}
	wider := next
	wider.Access = maps.Clone(next.Access)
	wider.Access["raw-manual"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}
	if err := m.applyConfig(c, &wider, nil); err != nil {
		t.Fatal(err)
	}
	caps := controlResult[CapabilitiesResult](t, control(m, t.Context(), p, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	if len(caps.LiveGrantTerms) != 1 || caps.LiveGrantTerms[0].MaxRedemptions != 9 || *caps.LiveGrantTerms[0].RemainingRedemptions != 8 {
		t.Fatalf("widened ACL resized the budget: %+v", caps.LiveGrantTerms)
	}
	unlimited := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy"}`, http.StatusOK)
	if unlimited.Status != RequestPending {
		t.Fatalf("unlimited request should need human approval: %+v", unlimited)
	}
	tighter := wider
	tighter.Access = maps.Clone(wider.Access)
	tighter.Access["raw-manual"] = &config.AccessEntry{Principals: []string{"user:approver-1"}, MaxRedemptions: new(int32(8))}
	if err := m.applyConfig(c, &tighter, nil); err != nil {
		t.Fatal(err)
	}
	redeemItems(t, m, p, pin, false, 32, http.StatusForbidden)
	status = controlResult[requestView](t, control(m, t.Context(), p, http.MethodGet, routeRequests+"/"+unlimited.RequestID, ""), http.StatusOK)
	if status.Status != RequestExpired || status.TerminalReason != "config_changed" {
		t.Fatalf("tightened cap did not withdraw unlimited request: %+v", status)
	}
}

func TestRawBackingReloadWithdrawsPendingAndActive(t *testing.T) {
	cfg := rawConfig()
	cfg.CredentialGroups["raw-manual"] = []string{"token:raw deploy"}
	cfg.Access["raw-manual"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}
	sec := cfg.Secrets["deploy"]
	sec.Destinations = []string{"https://api.example.com"}
	sec.Inject.Header = "Authorization: Bearer {}"
	cfg.Secrets["deploy"] = sec
	m, c := reloadTestCore(t, cfg)
	p, _ := enrollTestPeer(t, m)
	rawPair := `{"permission":"token:raw","target":"deploy","max_redemptions":2}`
	forwardPair := `{"permission":"token:use","target":"deploy@https://api.example.com"}`
	rawRequest(t, m, p, rawPair, http.StatusOK)
	forward := rawRequest(t, m, p, forwardPair, http.StatusOK)
	view, err := m.ReviewRequest(t.Context(), forward.RequestID, "approver-1", nil)
	if err != nil || !view.PairViews[0].RawDeliverable {
		t.Fatal("forward-only review hid raw deliverability")
	}
	forwardID := approveRequest(t, m, forward.RequestID).GrantID
	pending := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy"}`, http.StatusOK)

	next := *c.cfg
	next.Secrets = maps.Clone(next.Secrets)
	sec.Value = secret.New("rotated-canary")
	next.Secrets["deploy"] = sec
	if err := m.applyConfig(c, &next, nil); err != nil {
		t.Fatal(err)
	}
	available := controlResult[CapabilitiesResult](t, control(m, t.Context(), p, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	if len(available.LiveGrantTerms) != 1 || available.LiveGrantTerms[0].GrantID != forwardID {
		t.Fatalf("rotation did not withdraw only raw authority: %+v", available.LiveGrantTerms)
	}
	status := controlResult[requestView](t, control(m, t.Context(), p, http.MethodGet, routeRequests+"/"+pending.RequestID, ""), http.StatusOK)
	if status.Status != RequestExpired {
		t.Fatalf("rotation left pending raw request usable: %+v", status)
	}

	rawRequest(t, m, p, rawPair, http.StatusOK)
	pendingForward := rawRequest(t, m, p, `{"permission":"token:use","target":"deploy@https://api.example.com","lifetime":"never"}`, http.StatusOK)
	toggled := next
	toggled.Secrets = maps.Clone(toggled.Secrets)
	sec.Raw = false
	toggled.Secrets["deploy"] = sec
	if err := m.applyConfig(c, &toggled, nil); err != nil {
		t.Fatal(err)
	}
	available = controlResult[CapabilitiesResult](t, control(m, t.Context(), p, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	status = controlResult[requestView](t, control(m, t.Context(), p, http.MethodGet, routeRequests+"/"+pendingForward.RequestID, ""), http.StatusOK)
	if len(available.LiveGrantTerms) != 0 || status.Status != RequestExpired {
		t.Fatalf("toggle left forwarding or raw authority: %+v, %+v", available.LiveGrantTerms, status)
	}
}

type lostRawReply struct {
	*httptest.ResponseRecorder
	writes int
}

func (w *lostRawReply) Write([]byte) (int, error) {
	w.writes++
	return 0, errors.New("connection closed")
}

func TestRawLostResponseSpendsAndRestartClears(t *testing.T) {
	cfg := enrolled.Config(t, rawConfig(), time.Now())
	var logs bytes.Buffer
	log := auditlog.New(&logs, 32)
	m, err := NewUnlocked(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	p, _ := enrollTestPeer(t, m)
	g := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":2}`, http.StatusOK).Pairs[0]
	body := `{"items":[{"secret":"deploy","max_value_bytes":32}],"available_value_bytes":32}`
	r := httptest.NewRequest(http.MethodPost, enrolled.Origin+routeRawRedeem, strings.NewReader(body))
	r.TLS = p.TLS
	w := &lostRawReply{ResponseRecorder: httptest.NewRecorder()}
	m.AgentHandler().ServeHTTP(w, r)
	caps := controlResult[CapabilitiesResult](t, control(m, t.Context(), p, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	if w.writes != 1 || w.Code != http.StatusOK || len(caps.LiveGrantTerms) != 1 || *caps.LiveGrantTerms[0].RemainingRedemptions != 1 {
		t.Fatal("lost response did not consume one redemption")
	}
	if strings.Contains(logs.String(), rawTestValue) || strings.Contains(logs.String(), body) {
		t.Fatal("raw credential or request body reached logs")
	}
	count := 0
	for _, event := range log.Tail() {
		wire, _ := json.Marshal(event)
		if bytes.Contains(wire, []byte(rawTestValue)) {
			t.Fatal("raw credential reached audit tail")
		}
		if bytes.Contains(wire, []byte("raw_redeemed")) && bytes.Contains(wire, []byte(g.GrantID)) {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("lost response audit events = %d, want 1", count)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewUnlocked(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	controlProblem(t, control(restarted, t.Context(), p, http.MethodPost, routeRawRedeem, body), http.StatusForbidden)
}

func TestRawSelectionAndSlidingUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newConcManager(t, rawConfig())
		p, _ := enrollTestPeer(t, m)
		first := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":2,"lifetime":"10m"}`, http.StatusOK).Pairs[0]
		second := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":4,"lifetime":"20m"}`, http.StatusOK).Pairs[0]
		time.Sleep(time.Minute)
		redeemItems(t, m, p, `{"secret":"deploy","max_value_bytes":32}`, false, 32, http.StatusOK)
		caps := controlResult[CapabilitiesResult](t, control(m, t.Context(), p, http.MethodGet, routeCapabilities, ""), http.StatusOK)
		for _, grant := range caps.LiveGrantTerms {
			switch grant.GrantID {
			case first.GrantID:
				if *grant.RemainingRedemptions != 1 || !grant.ExpiresAt.Equal(first.ExpiresAt.Add(time.Minute)) {
					t.Fatalf("earliest sliding grant not debited and refreshed: %+v", grant)
				}
			case second.GrantID:
				if *grant.RemainingRedemptions != 4 || !grant.ExpiresAt.Equal(*second.ExpiresAt) {
					t.Fatalf("unselected grant changed: %+v", grant)
				}
			}
		}
	})
}

func TestRawSelectionTieBreaks(t *testing.T) {
	at := time.Now()
	small := &grantState{id: "b", approvedAt: at, accessDuration: time.Minute, maxRedemptions: 8, rawRemaining: 2}
	large := &grantState{id: "a", approvedAt: at, accessDuration: time.Minute, maxRedemptions: 3, rawRemaining: 3}
	unlimited := &grantState{id: "a", approvedAt: at, accessDuration: time.Minute}
	olderID := &grantState{id: "0", approvedAt: at, accessDuration: time.Minute, maxRedemptions: 3, rawRemaining: 3}
	deadline := at.Add(time.Hour)
	if !rawGrantBefore(small, large, deadline) || !rawGrantBefore(large, unlimited, deadline) || !rawGrantBefore(olderID, large, deadline) {
		t.Fatal("raw grant order does not break ties by remaining budget, then by ID")
	}
}

func TestRawReloadDoesNotExchangeAutomaticPathForHumanPath(t *testing.T) {
	cfg := rawConfig()
	cfg.CredentialGroups["raw-manual"] = []string{"token:raw deploy"}
	cfg.Access["raw-manual"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}
	m, c := reloadTestCore(t, cfg)
	p, _ := enrollTestPeer(t, m)
	g := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":2}`, http.StatusOK).Pairs[0]
	pin := fmt.Sprintf(`{"secret":"deploy","grant":%q,"max_value_bytes":32}`, g.GrantID)
	redeemItems(t, m, p, pin, false, 32, http.StatusOK)

	next := *c.cfg
	next.Access = maps.Clone(next.Access)
	next.Access["raw-auto"] = &config.AccessEntry{None: true, MaxRedemptions: new(int32(1))}
	if err := m.applyConfig(c, &next, nil); err != nil {
		t.Fatal(err)
	}
	redeemItems(t, m, p, pin, false, 32, http.StatusForbidden)
	request := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":2}`, http.StatusOK)
	if request.Status != RequestPending {
		t.Fatal("human path revived an automatic grant")
	}
}

func TestRawExplicitNullCannotInstallOrSpendGrant(t *testing.T) {
	cfg := rawConfig()
	cfg.Secrets["null-safe"] = secretpolicy.SecretConfig{Value: secret.New("null-safe-secret"), Raw: true}
	cfg.CredentialGroups["raw-auto"] = append(cfg.CredentialGroups["raw-auto"], "token:raw null-safe")
	cfg.CredentialGroups["raw-manual"] = []string{"token:raw deploy"}
	cfg.Access["raw-manual"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}
	m := newConcManager(t, cfg)
	p, _ := enrollTestPeer(t, m)
	for _, body := range []string{
		`{"pairs":[{"permission":"token:raw","target":"deploy","max_redemptions":null}]}`,
		`{"pairs":[{"permission":"token:raw","target":"deploy","max_redemptions":1}],"defaults":{"max_redemptions":null}}`,
		`{"pairs":[{"permission":"token:raw","target":"deploy"}],"defaults":{"max_redemptions":null}}`,
		`{"pairs":[{"permission":"token:raw","target":"deploy","max_redemptions":null}],"defaults":{"max_redemptions":1}}`,
		`{"pairs":[{"permission":"token:raw","target":"deploy","max_redemptions":1}],"defaults":null}`,
		`{"pairs":[{"permission":"token:raw","target":"deploy","max_redemptions":1,"refresh":null}]}`,
		`{"pairs":[{"permission":"token:raw","target":"deploy","max_redemptions":1},null]}`,
		`{"pairs":[{"permission":"token:raw","target":"deploy","max_redemptions":1}],"reason":null}`,
	} {
		controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRequests, body), http.StatusBadRequest)
	}
	history := controlResult[requestPage](t, control(m, t.Context(), p, http.MethodGet, routeRequests, ""), http.StatusOK)
	caps := func() CapabilitiesResult {
		return controlResult[CapabilitiesResult](t, control(m, t.Context(), p, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	}
	if len(history.Requests) != 0 || len(caps().LiveGrantTerms) != 0 {
		t.Fatal("explicit null left a pending or live grant")
	}

	// The word "null" in a string is not a JSON null token.
	result := controlResult[submission](t, control(m, t.Context(), p, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"token:raw","target":"null-safe","max_redemptions":1}]}`), http.StatusOK)
	if result.Status != RequestApproved {
		t.Fatal("string containing null was not accepted")
	}
	item := `{"secret":"null-safe","max_value_bytes":128}`
	badPin := `{"secret":"null-safe","grant":null,"max_value_bytes":128}`
	for _, body := range []string{
		`{"items":[` + item + `,` + badPin + `],"available_value_bytes":256}`,
		`{"items":[` + item + `,` + badPin + `],"available_value_bytes":256,"allow_missing":true}`,
		`{"items":[` + item + `],"available_value_bytes":128,"allow_missing":null}`,
		`{"items":[` + item + `],"available_value_bytes":null}`,
		`{"items":[` + item + `,null],"available_value_bytes":128,"allow_missing":true}`,
		`{"items":[` + item + `,{"secret":"deploy","max_value_bytes":null}],"available_value_bytes":128}`,
		`{"items":[` + item + `,{"secret":null,"max_value_bytes":128}],"available_value_bytes":128}`,
	} {
		controlProblem(t, control(m, t.Context(), p, http.MethodPost, routeRawRedeem, body), http.StatusBadRequest)
	}
	live := caps().LiveGrantTerms
	if len(live) != 1 || live[0].GrantID != result.Pairs[0].GrantID ||
		live[0].RemainingRedemptions == nil || *live[0].RemainingRedemptions != 1 {
		t.Fatal("explicit null spent a redemption")
	}
	redeemItems(t, m, p, item, false, 128, http.StatusOK)
}

func TestRawDestinationReorderPreservesLiveAndPending(t *testing.T) {
	cfg := rawConfig()
	cfg.CredentialGroups["raw-manual"] = []string{"token:raw deploy"}
	cfg.Access["raw-manual"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}
	sec := cfg.Secrets["deploy"]
	sec.Destinations = []string{"https://one.example", "https://two.example"}
	sec.Inject.Header = "Authorization: Bearer {}"
	sec.DestinationCAs = map[string]string{"https://one.example": "same-ca"}
	cfg.Secrets["deploy"] = sec
	m, c := reloadTestCore(t, cfg)
	p, _ := enrollTestPeer(t, m)
	issued := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":2}`, http.StatusOK).Pairs[0]
	pending := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy"}`, http.StatusOK)
	pin := fmt.Sprintf(`{"secret":"deploy","grant":%q,"max_value_bytes":32}`, issued.GrantID)
	redeemItems(t, m, p, pin, false, 32, http.StatusOK)
	before, err := m.ReviewRequest(t.Context(), pending.RequestID, concApprover, nil)
	if err != nil || before.State != RequestPending {
		t.Fatal("expected a pending raw review")
	}
	next := *m.Config()
	next.Secrets = maps.Clone(next.Secrets)
	sec.Destinations = []string{"https://two.example", "https://one.example"}
	next.Secrets["deploy"] = sec
	if err := m.applyConfig(c, &next, nil); err != nil {
		t.Fatal(err)
	}
	caps := controlResult[CapabilitiesResult](t, control(m, t.Context(), p, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	grants := caps.LiveGrantTerms
	if len(grants) != 1 || grants[0].GrantID != issued.GrantID || grants[0].MaxRedemptions != 2 ||
		grants[0].RemainingRedemptions == nil || *grants[0].RemainingRedemptions != 1 {
		t.Fatal("destination reorder revoked or resized a live raw grant")
	}
	after, err := m.ReviewRequest(t.Context(), pending.RequestID, concApprover, nil)
	if err != nil || after.State != RequestPending || after.Terms != before.Terms {
		t.Fatal("destination reorder changed pending raw review")
	}
	redeemItems(t, m, p, pin, false, 32, http.StatusOK)
}

func TestRawMissingNeedAndCrossSecretPin(t *testing.T) {
	m := newConcManager(t, rawConfig())
	p, _ := enrollTestPeer(t, m)
	want := []GrantNeed{{Permission: "token:raw", Target: "backup", MaxRedemptions: 8}}
	item := `{"secret":"backup","max_value_bytes":32}`

	// A valid identity with no active slot still gets indexed missing items.
	missing := redeemItems(t, m, p, item, true, 32, http.StatusOK)
	if len(missing) != 1 || missing[0].Index != 0 || missing[0].Value != nil ||
		missing[0].Error == nil || missing[0].Error.Code != errcode.GrantMissing || !slices.Equal(missing[0].Error.Need, want) {
		t.Fatal("allow_missing without a slot did not return the exact missing grant")
	}

	issued := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":1},{"permission":"token:raw","target":"backup","max_redemptions":1}`, http.StatusOK)
	// The identity owns both secrets, but the ID selects deploy only.
	cross := fmt.Sprintf(`{"items":[{"secret":"backup","grant":%q,"max_value_bytes":32}],"available_value_bytes":32}`, issued.Pairs[0].GrantID)
	r := control(m, t.Context(), p, http.MethodPost, routeRawRedeem, cross)
	problem := controlProblem(t, r, http.StatusForbidden)
	if problem.Code != errcode.GrantMissing || !slices.Equal(problem.Need, want) ||
		len(problem.Pairs) != 1 || problem.Pairs[0].Index != 0 ||
		strings.Contains(r.Body.String(), `"usage"`) || strings.Contains(r.Body.String(), `"suggestion"`) {
		t.Fatalf("cross-secret pin returned the wrong safe problem: %+v", problem)
	}
	caps := controlResult[CapabilitiesResult](t, control(m, t.Context(), p, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	if len(caps.LiveGrantTerms) != 2 {
		t.Fatal("a cross-secret pin consumed a grant")
	}
}

func TestRawInvalidUTF8AbortsPartialBatchWithoutSpending(t *testing.T) {
	cfg := rawConfig()
	// A programmatic fixture bypasses YAML validation to exercise the runtime guard.
	cfg.Secrets["backup"] = secretpolicy.SecretConfig{Raw: true, Value: secret.New("\xff")}
	m := newConcManager(t, cfg)
	p, _ := enrollTestPeer(t, m)
	rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":1},{"permission":"token:raw","target":"backup","max_redemptions":1}`, http.StatusOK)
	valid := `{"secret":"deploy","max_value_bytes":32}`
	bad := `{"secret":"backup","max_value_bytes":32}`
	r := control(m, t.Context(), p, http.MethodPost, routeRawRedeem,
		`{"items":[`+valid+`,`+bad+`],"available_value_bytes":64,"allow_missing":true}`)
	if problem := controlProblem(t, r, http.StatusInternalServerError); problem.Code != errcode.InvalidRawValue ||
		strings.Contains(r.Body.String(), rawTestValue) || strings.Contains(r.Body.String(), `"value"`) {
		t.Fatal("invalid UTF-8 did not abort delivery safely")
	}
	caps := controlResult[CapabilitiesResult](t, control(m, t.Context(), p, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	if len(caps.LiveGrantTerms) != 2 {
		t.Fatal("invalid UTF-8 consumed a grant")
	}
	redeemItems(t, m, p, valid, false, 32, http.StatusOK)
}

func TestRawCannotRedeemAfterWithdrawal(t *testing.T) {
	for _, mode := range []string{"release pair", "release grant", "revoke grant", "revoke identity", "cutoff", "lock", "leaf expiry"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, c := reloadTestCore(t, rawConfig())
				p, owner := enrollTestPeer(t, m)
				g := rawRequest(t, m, p, `{"permission":"token:raw","target":"deploy","max_redemptions":2,"lifetime":"never"}`, http.StatusOK).Pairs[0]
				pin := fmt.Sprintf(`{"secret":"deploy","grant":%q,"max_value_bytes":32}`, g.GrantID)
				redeemItems(t, m, p, pin, false, 32, http.StatusOK)
				c.mu.Lock()
				sid := c.active[owner.ID()].id
				c.mu.Unlock()
				status := http.StatusForbidden
				ctx := t.Context()
				var err error
				switch mode {
				case "release pair":
					released := controlResult[releaseResult](t, control(m, ctx, p, http.MethodPost, routeRelease, `{"pairs":[{"permission":"token:raw","target":"deploy"}]}`), http.StatusOK)
					if !slices.Equal(released.ReleasedGrantIDs, []string{g.GrantID}) {
						t.Fatal("pair release did not select the grant")
					}
				case "release grant":
					released := controlResult[releaseResult](t, control(m, ctx, p, http.MethodPost, routeRelease, fmt.Sprintf(`{"grant_ids":[%q]}`, g.GrantID)), http.StatusOK)
					if !slices.Equal(released.ReleasedGrantIDs, []string{g.GrantID}) {
						t.Fatal("ID release did not select the grant")
					}
				case "revoke grant":
					err = m.RevokeGrant(ctx, sid, g.GrantID, concApprover, nil)
				case "revoke identity":
					err = m.RevokeSession(ctx, sid, concApprover, nil)
				case "cutoff":
					next := *m.Config()
					next.Clients = maps.Clone(next.Clients)
					client := next.Clients[enrolled.Client]
					client.IdentitiesNotBefore = config.NewUTCTimestamp(owner.principal().EnrolledAt())
					next.Clients[enrolled.Client] = client
					err = m.applyConfig(c, &next, nil)
				case "lock":
					m.enrollment.Lock()
					status = http.StatusServiceUnavailable
				case "leaf expiry":
					time.Sleep(time.Until(owner.principal().NotAfter()))
					status = http.StatusUnauthorized
				}
				if err != nil {
					t.Fatal(err)
				}
				redeemItems(t, m, p, pin, false, 32, status)
			})
		})
	}
}
