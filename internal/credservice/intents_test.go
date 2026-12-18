package credservice

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/decider"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

type fakeDeciderState struct {
	mu       sync.Mutex
	calls    int
	lastBody []byte
	handler  func(r *http.Request, body []byte) (int, string)
}

func newFakeDeciderServer(t *testing.T, handler func(r *http.Request, body []byte) (int, string)) (*httptest.Server, *fakeDeciderState) {
	t.Helper()
	st := &fakeDeciderState{handler: handler}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		st.mu.Lock()
		st.calls++
		st.lastBody = raw
		fn := st.handler
		st.mu.Unlock()
		status, respBody := fn(r, raw)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, respBody)
	}))
	t.Cleanup(srv.Close)
	return srv, st
}

func (s *fakeDeciderState) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// body returns the last request body the fake decider received.
func (s *fakeDeciderState) body() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastBody
}

// request returns the last request the fake decider received, taken apart.
func (s *fakeDeciderState) request(t *testing.T) deciderRequest {
	t.Helper()
	return mustParseDeciderRequest(t, s.body())
}

// deciderRequest is one request to the fake Decisions API, taken apart.
type deciderRequest struct {
	// Intent, Operation and Authority are the "Approved task", "Step" and
	// "Effect" lines of the request text.
	Intent, Operation, Authority string
	// Details holds the named fields of the "Details" line.
	Details map[string]any
	// Check is the "Baxter check" line, or empty when no check added a fact.
	Check string
	// Instructions are the instructions of the decision question.
	Instructions string
}

// parseDeciderRequest takes apart a request body in the Decisions format. It
// rejects a body that carries anything besides the model, the decision and
// injection questions, and the request text with its fixed lines.
func parseDeciderRequest(body []byte) (deciderRequest, error) {
	var req deciderRequest
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil {
		return req, fmt.Errorf("decider request is not a JSON object: %w", err)
	}
	if len(envelope) != 3 || envelope["model"] == nil || envelope["input"] == nil || envelope["questions"] == nil {
		return req, fmt.Errorf("decider request has keys %v, want exactly model, input and questions", slices.Sorted(maps.Keys(envelope)))
	}
	var questions []struct {
		Type         string `json:"type"`
		Name         string `json:"name"`
		Instructions string `json:"instructions"`
	}
	if err := json.Unmarshal(envelope["questions"], &questions); err != nil {
		return req, fmt.Errorf("decider questions: %w", err)
	}
	if len(questions) != 2 || questions[0].Type != "choice" || questions[0].Name != "decision" ||
		questions[1].Type != "predicate" || questions[1].Name != "injection" {
		return req, fmt.Errorf("decider questions = %+v, want the decision choice and the injection predicate", questions)
	}
	req.Instructions = questions[0].Instructions
	var input string
	if err := json.Unmarshal(envelope["input"], &input); err != nil {
		return req, fmt.Errorf("decider input: %w", err)
	}
	lines := strings.Split(input, "\n")
	if len(lines) != 4 && len(lines) != 5 {
		return req, fmt.Errorf("decider input has %d lines, want 4 or 5: %q", len(lines), input)
	}
	quoted := func(line, label string) (string, error) {
		rest, ok := strings.CutPrefix(line, label+": ")
		if !ok {
			return "", fmt.Errorf("decider input line %q does not start with %q", line, label)
		}
		value, err := strconv.Unquote(rest)
		if err != nil {
			return "", fmt.Errorf("decider input line %q is not one quoted string: %w", line, err)
		}
		return value, nil
	}
	var err error
	if req.Intent, err = quoted(lines[0], "Approved task"); err != nil {
		return req, err
	}
	if req.Operation, err = quoted(lines[1], "Step"); err != nil {
		return req, err
	}
	details, ok := strings.CutPrefix(lines[2], "Details: ")
	if !ok {
		return req, fmt.Errorf("decider input line %q does not start with %q", lines[2], "Details")
	}
	if err := json.Unmarshal([]byte(details), &req.Details); err != nil {
		return req, fmt.Errorf("decider input details %q: %w", details, err)
	}
	if req.Authority, err = quoted(lines[3], "Effect"); err != nil {
		return req, err
	}
	if len(lines) == 5 {
		if req.Check, err = quoted(lines[4], "Baxter check"); err != nil {
			return req, err
		}
		if req.Check == "" {
			return req, fmt.Errorf("decider input has an empty Baxter check line")
		}
	}
	return req, nil
}

func mustParseDeciderRequest(t *testing.T, body []byte) deciderRequest {
	t.Helper()
	req, err := parseDeciderRequest(body)
	if err != nil {
		t.Fatalf("%v\n%s", err, body)
	}
	return req
}

// assertDetailKeys fails unless the details of req have exactly the keys want.
func assertDetailKeys(t *testing.T, req deciderRequest, want ...string) {
	t.Helper()
	got := slices.Sorted(maps.Keys(req.Details))
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("decider request details have keys %v, want %v: %+v", got, want, req.Details)
	}
}

type lockedAuditBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedAuditBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedAuditBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newIntentTestManager(t *testing.T, cfg *config.Config, decClient *http.Client, nowFn func() time.Time) (*Manager, *lockedAuditBuffer, Identity) {
	t.Helper()
	auditBuf := &lockedAuditBuffer{}
	log := auditlog.New(auditBuf, 200)
	var opts []ManagerOption
	opts = append(opts,
		WithGitHubRepoResolver(githubrepo.Resolve),
		WithDeciderHTTPClient(decClient),
	)
	if nowFn != nil {
		opts = append(opts, WithClock(nowFn))
	}
	mgr, err := newTestManager(t, cfg, log, opts...)
	if err != nil {
		t.Fatalf("newTestManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	id := newTestIdentity(t, mgr)
	return mgr, auditBuf, id
}

func clearPendingForTest(t *testing.T, mgr *Manager, id Identity) {
	t.Helper()
	core, err := mgr.getCore()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := core.clearPending(t.Context(), id); err != nil {
		t.Fatalf("clearPending: %v", err)
	}
}

// intentTestConfig returns a config whose decider asks endpoint. Most rules
// set decider-min-confidence to 0.85; the rule of the auto-no-floor group
// leaves the threshold to the decider.
func intentTestConfig(t *testing.T, endpoint string) *config.Config {
	t.Helper()
	cfg := testConfig()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Signing = sshpolicy.SigningConfig{Key: secret.New(string(pem.EncodeToMemory(block)))}
	cfg.Clients = map[string]config.ClientConfig{
		"default": {TokenHash: config.HashClientToken(enrolled.Token)},
	}
	cfg.Decider = &config.DeciderConfig{
		FastCheck: &config.DeciderFastCheck{Endpoint: endpoint, Model: "gpt-6-luna"},
		APIKey:    secret.New("luna-key"),
	}
	minConf := 0.85
	cfg.CredentialGroups = map[string][]string{
		"auto-read":     {"github:contents:read acme/*"},
		"auto-write":    {"github:contents:write acme/*@agent/{agent}/*"},
		"auto-refuse":   {"github:issues:write acme/*"},
		"auto-only":     {"github:pull-requests:read acme/*"},
		"auto-no-floor": {"github:actions:read acme/*"},
		"human-only":    {"github:contents:write other/*"},
		"bob-auto":      {"github:issues:read acme/*"},
		"sign-auto":     {"sign:commit"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		config.BuiltinPermSessions: {Principals: []string{"user:alice", "user:bob"}},
		config.BuiltinPermRevoke:   {Principals: []string{"user:alice"}},
		"auto-read": {
			Principals:        []string{"user:alice"},
			Auto:              true,
			AutoMinConfidence: &minConf,
			AutoFallback:      config.AutoFallbackEscalate,
		},
		"auto-write": {
			Principals:        []string{"user:alice"},
			Auto:              true,
			AutoMinConfidence: &minConf,
			AutoFallback:      config.AutoFallbackEscalate,
		},
		"auto-refuse": {
			Principals:        []string{"user:alice"},
			Auto:              true,
			AutoMinConfidence: &minConf,
			AutoFallback:      config.AutoFallbackRefuse,
		},
		"auto-only": {
			Auto:              true,
			AutoMinConfidence: &minConf,
			AutoFallback:      config.AutoFallbackEscalate,
		},
		"auto-no-floor": {
			Principals:   []string{"user:alice"},
			Auto:         true,
			AutoFallback: config.AutoFallbackEscalate,
		},
		"human-only": {
			Principals: []string{"user:alice"},
		},
		"bob-auto": {
			Principals:        []string{"user:bob"},
			Auto:              true,
			AutoMinConfidence: &minConf,
		},
		"sign-auto": {
			Principals:        []string{"user:alice"},
			Auto:              true,
			AutoMinConfidence: &minConf,
		},
	}
	return cfg
}

func approveIntentForTest(t *testing.T, mgr *Manager, requestID, actor string) *ApproveRequestResult {
	t.Helper()
	view, err := mgr.ReviewRequest(t.Context(), requestID, actor, nil)
	if err != nil {
		t.Fatalf("ReviewRequest(%s, %s): %v", requestID, actor, err)
	}
	if view.Intent == nil {
		t.Fatalf("expected Intent on ApprovePageView")
	}
	ctx := WithActorIdentity(viewApproveCtx(t.Context(), view), "https://idp.example.com", actor)
	res, err := mgr.ApproveRequest(ctx, requestID, actor, nil)
	if err != nil {
		t.Fatalf("ApproveRequest(%s, %s): %v", requestID, actor, err)
	}
	return res
}

func jsonFloat(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}

// TestAutoDecisionConfidence covers a rule that leaves the threshold to the
// decider. The intent names acme/app, so a read there is in the small tier
// and approved whenever the decider leans to approve. A read of acme/other,
// which the intent does not name, is in the unverified tier and needs
// config.DefaultDeciderUnverifiedConfidence.
func TestAutoDecisionConfidence(t *testing.T) {
	const (
		injectionProbability = 0.98
		// confidenceTolerance absorbs the rounding of the difference of two
		// probabilities, which is what the decider records as confidence.
		confidenceTolerance = 1e-9
	)
	for _, tc := range []struct {
		scenario string
		target   string
		response string
		// decision and reason are what the audit log records.
		decision   AutoDecisionLabel
		reason     decider.Reason
		confidence float64
	}{
		{scenario: "approve", target: "acme/app", response: openAIDecisionJSON("gpt-6-luna", "approve"), decision: AutoDecisionApprove, confidence: 0.98},
		{scenario: "approve_barely", target: "acme/app", response: openAIApproveAtJSON("gpt-6-luna", 0.02), decision: AutoDecisionApprove, confidence: 0.02},
		{scenario: "deny", target: "acme/app", response: openAIDecisionJSON("gpt-6-luna", "deny"), decision: AutoDecisionDeny, reason: decider.ReasonDenied, confidence: 0.98},
		{scenario: "unverified_approve", target: "acme/other", response: openAIApproveAtJSON("gpt-6-luna", config.DefaultDeciderUnverifiedConfidence), decision: AutoDecisionApprove, confidence: config.DefaultDeciderUnverifiedConfidence},
		{scenario: "unverified_low_confidence", target: "acme/other", response: openAIApproveAtJSON("gpt-6-luna", 0.78), decision: AutoDecisionLowConfidence, reason: decider.ReasonLowConfidence, confidence: 0.78},
		{
			scenario: "injection", target: "acme/app",
			response: strings.Replace(openAIApproveJSON("gpt-6-luna"), `"name":"injection","probability":0.01`, `"name":"injection","probability":0.98`, 1),
			decision: AutoDecisionDeny, reason: decider.ReasonPossibleInjection,
		},
		{
			scenario: "injection_at_threshold", target: "acme/app",
			response: strings.Replace(openAIApproveJSON("gpt-6-luna"), `"name":"injection","probability":0.01`, `"name":"injection","probability":0.5`, 1),
			decision: AutoDecisionDeny, reason: decider.ReasonPossibleInjection,
		},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			injection := tc.reason == decider.ReasonPossibleInjection
			approved := tc.decision == AutoDecisionApprove
			srv, calls := newFakeDeciderServer(t, func(*http.Request, []byte) (int, string) {
				return http.StatusOK, tc.response
			})
			cfg := intentTestConfig(t, srv.URL+"/v1/decisions")
			mgr, audit, id := newIntentTestManager(t, cfg, srv.Client(), nil)
			created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Check CI for acme/app."})
			if err != nil {
				t.Fatal(err)
			}
			approveIntentForTest(t, mgr, created.RequestID, "alice")
			sources := []string{"decider"}
			if !approved {
				sources = append(sources, "cache")
			}
			for range sources {
				_, err := authorizeTool(t, mgr, id, "github:actions:read", tc.target)
				if injection && err != ErrAccessDenied {
					t.Fatalf("expected hard denial, got %v", err)
				}
				if (err == nil) != approved {
					t.Fatalf("unexpected authorization result: %v", err)
				}
			}
			var seen []string
			for line := range strings.Lines(audit.String()) {
				var event struct {
					Msg, Decision, Level, Target, Reason, Fallback, Stage string
					Injection                                             *float64 `json:"injection_probability"`
					Confidence                                            *float64
					DecidedBy                                             string `json:"decided_by"`
				}
				if err := json.Unmarshal([]byte(line), &event); err != nil {
					t.Fatal(err)
				}
				if event.Msg != "auto_decision" {
					continue
				}
				if event.Decision != string(tc.decision) || event.Reason != string(tc.reason) {
					t.Errorf("decision/reason = %q/%q, want %q/%q: %s", event.Decision, event.Reason, tc.decision, tc.reason, line)
				}
				if injection {
					wantInjection := injectionProbability
					if tc.scenario == "injection_at_threshold" {
						wantInjection = config.DefaultDeciderInjectionThreshold
					}
					if event.Injection == nil || *event.Injection != wantInjection || event.Level != "WARN" || event.Target != "" || event.Fallback != string(config.AutoFallbackRefuse) {
						t.Errorf("missing injection warning: %s", line)
					}
				} else if event.Confidence == nil || math.Abs(*event.Confidence-tc.confidence) > confidenceTolerance || event.Injection != nil || event.Level != "INFO" {
					t.Errorf("confidence is not %v at level INFO without injection probability: %s", tc.confidence, line)
				}
				// A cached decision is replayed with the stage that made it.
				if event.Stage != string(decider.StageFastCheck) {
					t.Errorf("stage = %q, want %q: %s", event.Stage, decider.StageFastCheck, line)
				}
				seen = append(seen, event.DecidedBy)
			}
			if !reflect.DeepEqual(seen, sources) || calls.callCount() != 1 {
				t.Fatalf("decision sources %v, calls %d", seen, calls.callCount())
			}
		})
	}
}

func TestIntentLifecycleCeilingCacheAndAudit(t *testing.T) {
	decSrv, decState := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		return http.StatusOK, openAIApproveAtJSON("gpt-6-luna-2026-12-14", 0.95)
	})
	client := decSrv.Client()

	baseTime := time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	curTime := baseTime
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	cfg := intentTestConfig(t, decSrv.URL+"/v1/decisions")
	mgr, auditBuf, id := newIntentTestManager(t, cfg, client, nowFn)

	// Validation checks.
	if _, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "   "}); err == nil {
		t.Fatalf("expected error for empty intent text")
	}
	if _, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: strings.Repeat("a", MaxIntentBytes+1)}); err == nil {
		t.Fatalf("expected error for oversized intent text")
	}
	if _, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: string([]byte{0xff, 0xfe})}); err == nil {
		t.Fatalf("expected error for invalid UTF-8 intent text")
	}
	if _, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "ok", Lifetime: "never"}); err == nil {
		t.Fatalf("expected error for lifetime=never")
	}

	// Create intent for acme/app task (no scope field; decider judges fit against intent text and ceiling).
	created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{
		Text:     "Fix unit test in acme/app and check CI",
		Lifetime: "2h",
	})
	if err != nil {
		t.Fatalf("CreateIntent: %v", err)
	}
	if created.Status != RequestPending || !strings.HasPrefix(created.IntentID, "int_") || !strings.Contains(created.ApprovalURL, "/approve/"+created.RequestID) {
		t.Fatalf("unexpected CreateIntentResult: %+v", created)
	}

	// Unauthorized user cannot review or approve intent.
	if _, err := mgr.ReviewRequest(t.Context(), created.RequestID, "charlie", nil); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("charlie ReviewRequest err = %v, want ErrNotAuthorized", err)
	}

	// Stale terms digest fails with ErrApprovalTermsChanged.
	view, err := mgr.ReviewRequest(t.Context(), created.RequestID, "alice", nil)
	if err != nil {
		t.Fatalf("alice ReviewRequest: %v", err)
	}
	if view.Intent == nil || view.Intent.Text != "Fix unit test in acme/app and check CI" || len(view.Intent.Ceiling) == 0 {
		t.Fatalf("unexpected intent review view: %+v", view.Intent)
	}
	badTermsCtx := WithApprovalTerms(WithRequestNonce(t.Context(), view.RequestNonce), "wrong-digest")
	if _, err := mgr.ApproveRequest(badTermsCtx, created.RequestID, "alice", nil); !errors.Is(err, ErrApprovalTermsChanged) {
		t.Fatalf("ApproveRequest with bad terms err = %v, want ErrApprovalTermsChanged", err)
	}

	// Approve intent as alice.
	approved := approveIntentForTest(t, mgr, created.RequestID, "alice")
	if approved.Status != RequestApproved || approved.IntentID != created.IntentID {
		t.Fatalf("unexpected ApproveRequestResult: %+v", approved)
	}

	// ListIntents shows active intent.
	listed, err := mgr.ListIntents(t.Context(), id)
	if err != nil || len(listed.Intents) != 1 || listed.Intents[0].ID != created.IntentID || listed.Intents[0].Status != RequestApproved {
		t.Fatalf("ListIntents = %+v, err = %v", listed, err)
	}

	// 1. Auto-approve by the decider on a pair within alice's auto ceiling.
	reqRes, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err != nil {
		t.Fatalf("RequestAccess auto-read: %v", err)
	}
	if reqRes == nil || decState.callCount() != 1 {
		t.Fatalf("expected immediate auto-approval (calls=%d): %+v", decState.callCount(), reqRes)
	}

	// The call counts as a use of the decider's API key, under the name the
	// credentials list gives that key.
	if used := mgr.core.usage.snapshot()[config.DeciderCredentialName]; !used.Equal(nowFn()) {
		t.Fatalf("decider API key last used at %v, want %v", used, nowFn())
	}

	// Verify payload isolation: the decider is sent the model, the two
	// questions and the request text Baxter wrote, with exactly the expected
	// lines and fields.
	decReq := decState.request(t)
	wantInput := `Approved task: "Fix unit test in acme/app and check CI"` + "\n" +
		`Step: "github:contents:read"` + "\n" +
		`Details: {"permission":"github:contents:read","repository":"acme/app","agent_id":"` + id.principal().Name() + `"}` + "\n" +
		`Effect: "Clone, fetch, and view repository metadata and README"`
	var sent struct {
		Model string `json:"model"`
		Input string `json:"input"`
	}
	if err := json.Unmarshal(decState.body(), &sent); err != nil {
		t.Fatal(err)
	}
	if sent.Model != "gpt-6-luna" || sent.Input != wantInput {
		t.Fatalf("decider request model = %q, input =\n%s\nwant model gpt-6-luna, input\n%s", sent.Model, sent.Input, wantInput)
	}
	assertDetailKeys(t, decReq, "permission", "repository", "agent_id")
	if decReq.Check != "" {
		t.Fatalf("decider request has a Baxter check line for a repository the intent names: %q", decReq.Check)
	}
	if decReq.Details["agent_id"] != id.principal().Name() {
		t.Fatalf("decider request agent_id = %v, want %q", decReq.Details["agent_id"], id.principal().Name())
	}
	for _, internal := range []string{id.principal().Client(), id.ID(), created.IntentID, "rule_ceiling", "auto-read"} {
		if strings.Contains(string(decState.body()), internal) {
			t.Fatalf("decider request leaked internal identifier %q: %s", internal, decState.body())
		}
	}

	// Verify grant metadata in StatusSnapshot.
	snap, err := mgr.StatusSnapshot(t.Context())
	if err != nil || len(snap.Sessions) != 1 || len(snap.Sessions[0].Grants) != 1 {
		t.Fatalf("unexpected snapshot: %+v err=%v", snap, err)
	}
	gv := snap.Sessions[0].Grants[0]
	if gv.ApprovedBy != "auto:"+created.IntentID || gv.AutoIntentID != created.IntentID ||
		gv.AutoModel != "gpt-6-luna-2026-12-14" ||
		gv.AutoConfidence == nil || *gv.AutoConfidence != 0.95 {
		t.Fatalf("unexpected auto grant metadata: %+v", gv)
	}
	if len(snap.Sessions[0].Intents) != 1 || snap.Sessions[0].Intents[0].CachedDecisions != 1 {
		t.Fatalf("unexpected session intents in snapshot: %+v", snap.Sessions[0].Intents)
	}

	// 2. Cache hit: agent releases grant (bx rm), requests exact same pair -> must NOT call the decider again!
	core, err := mgr.getCore()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := core.release(t.Context(), id, releaseInput{GrantIDs: []string{gv.ID}}); err != nil {
		t.Fatalf("release: %v", err)
	}
	reqRes2, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err != nil || reqRes2 == nil {
		t.Fatalf("cached RequestAccess failed: res=%+v err=%v", reqRes2, err)
	}
	if decState.callCount() != 1 {
		t.Fatalf("expected cache hit with callCount=1, got %d", decState.callCount())
	}
	// Verify cache hit emitted an auto_decision audit event with decided_by=cache.
	mgr.core.audit.wait()
	auditText := auditBuf.String()
	if !strings.Contains(auditText, `"msg":"auto_decision"`) || !strings.Contains(auditText, `"decided_by":"cache"`) {
		t.Fatalf("expected auto_decision audit event with decided_by=cache, got:\n%s", auditText)
	}

	// 3. ClearIntentCache invalidates cache -> next request calls the decider again.
	cleared, err := mgr.ClearIntentCache(WithActorIdentity(t.Context(), "https://idp.example.com", "alice"), snap.Sessions[0].ID, created.IntentID, "alice", nil)
	if err != nil || cleared != 1 {
		t.Fatalf("ClearIntentCache = (%d, %v), want (1, nil)", cleared, err)
	}
	if _, err := core.release(t.Context(), id, releaseInput{GrantIDs: []string{reqRes2.GrantID}}); err != nil {
		t.Fatalf("release 2: %v", err)
	}
	if _, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app"); err != nil {
		t.Fatalf("RequestAccess after cache clear: %v", err)
	}
	if decState.callCount() != 2 {
		t.Fatalf("expected decider call after ClearIntentCache (callCount=2), got %d", decState.callCount())
	}

	// 4. A rule that sets no decider-min-confidence is decided by the decider too.
	noFloorRes, err := authorizeTool(t, mgr, id, "github:actions:read", "acme/app")
	if err != nil || noFloorRes == nil || decState.callCount() != 3 {
		t.Fatalf("auto-approval under the rule without a floor failed: res=%+v err=%v calls=%d", noFloorRes, err, decState.callCount())
	}

	// 5. Rule ceiling enforcement:
	//    a) human-only rule (lacks `decider`) MUST NOT auto-approve (escalates to pending).
	humanRes, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Pairs:    []PairInput{{Permission: "github:contents:write", Target: "other/repo@agent/" + id.principal().Name() + "/x"}},
		public:   true,
	})
	if err != nil || humanRes.Status != RequestPending {
		t.Fatalf("human-only pair should require human approval, got res=%+v err=%v", humanRes, err)
	}
	clearPendingForTest(t, mgr, id)
	//    b) bob-auto rule (alice is not approver) MUST NOT auto-approve under alice's intent.
	bobRes, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Pairs:    []PairInput{{Permission: "github:issues:read", Target: "acme/app"}},
		public:   true,
	})
	if err != nil || bobRes.Status != RequestPending {
		t.Fatalf("bob-auto pair should NOT auto-approve under alice's intent, got res=%+v err=%v", bobRes, err)
	}
	clearPendingForTest(t, mgr, id)

	// 6. Targetless pair (sign:commit) is eligible under the intent (intents have no scope)
	//    when within alice's auto ceiling.
	signRes, err := authorizeTool(t, mgr, id, "sign:commit", "")
	if err != nil || signRes == nil {
		t.Fatalf("sign:commit within alice's auto ceiling should auto-approve, got res=%+v err=%v", signRes, err)
	}

	// 7. Implicit wrapper authorization: Authorize(github:contents:write acme/app@agent/<name>/fix)
	//    automatically calls the decider and authorizes without bx add!
	writePair, _ := grants.ParsePair("github:contents:write", "acme/app@agent/"+id.principal().Name()+"/fix", nil)
	authRes, err := mgr.Authorize(t.Context(), id, writePair)
	if err != nil || authRes == nil || authRes.GrantID == "" {
		t.Fatalf("implicit wrapper Authorize with active intent failed: res=%+v err=%v", authRes, err)
	}
	if decState.callCount() != 5 {
		t.Fatalf("expected implicit wrapper to invoke the decider (calls=5), got %d", decState.callCount())
	}

	// 8. Intent revocation stops further auto-decisions (and clears cache),
	//    while already-issued grants remain live until revoked/expired.
	delRes, err := mgr.DeleteIntent(t.Context(), id, created.IntentID)
	if err != nil || delRes.Status != "revoked" {
		t.Fatalf("DeleteIntent = (%+v, %v)", delRes, err)
	}
	// Already-issued grant is still authorized!
	if _, err := mgr.Authorize(t.Context(), id, writePair); err != nil {
		t.Fatalf("already-issued auto grant should remain live after intent revoke: %v", err)
	}
	// New auto-only request now fails with PermissionDenied (no active intent).
	if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Pairs:    []PairInput{{Permission: "github:pull-requests:read", Target: "acme/app"}},
		public:   true,
	}); err == nil {
		t.Fatalf("auto-only pair without active intent should be refused")
	}

	// 9. Intent expiry stops auto-decisions cleanly.
	created2, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{
		Text:     "Short lived task",
		Lifetime: "30m",
	})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, mgr, created2.RequestID, "alice")
	advance(31 * time.Minute)
	listed2, err := mgr.ListIntents(t.Context(), id)
	if err != nil || len(listed2.Intents) != 0 {
		t.Fatalf("expected expired intent to be pruned, got %+v err=%v", listed2, err)
	}
}

func TestAutoDecisionFailClosedEscalationAndRefuse(t *testing.T) {
	for _, tc := range []struct {
		name string
		// label is what the audit log records for each of the three calls.
		// Each mode must fail for its own reason: an answer that is merely
		// malformed would be refused too.
		label  AutoDecisionLabel
		answer func(r *http.Request) (int, string)
	}{
		{"low_confidence", AutoDecisionLowConfidence, func(*http.Request) (int, string) {
			// An approval below the rules' decider-min-confidence of 0.85.
			return http.StatusOK, openAIApproveAtJSON("gpt-6-luna", 0.84)
		}},
		{"deny", AutoDecisionDeny, func(*http.Request) (int, string) {
			return http.StatusOK, openAIDenyAtJSON("gpt-6-luna", 0.8)
		}},
		{"http_500", AutoDecisionError, func(*http.Request) (int, string) {
			return http.StatusInternalServerError, `{"error":"boom"}`
		}},
		{"bad_json", AutoDecisionInvalidResponse, func(*http.Request) (int, string) {
			return http.StatusOK, `{not valid json`
		}},
		{"timeout", AutoDecisionTimeout, func(r *http.Request) (int, string) {
			select {
			case <-time.After(2 * time.Second):
			case <-r.Context().Done():
			}
			return http.StatusServiceUnavailable, ""
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decSrv, decState := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
				return tc.answer(r)
			})
			cfg := intentTestConfig(t, decSrv.URL+"/v1/decisions")
			short := config.Duration(80 * time.Millisecond)
			cfg.Decider.Timeout = &short

			mgr, auditBuf, id := newIntentTestManager(t, cfg, decSrv.Client(), nil)
			created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Run checks on acme/app"})
			if err != nil {
				t.Fatal(err)
			}
			approveIntentForTest(t, mgr, created.RequestID, "alice")

			// Escalate rule ([user:alice, decider]) -> falls back to pending human approval!
			res, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
			if err == nil || res != nil {
				t.Fatal("denied tool call succeeded")
			}
			clearPendingForTest(t, mgr, id)

			// Refuse rule (decider-fallback: refuse) -> refused immediately!
			if _, err := authorizeTool(t, mgr, id, "github:issues:write", "acme/app"); err == nil {
				t.Fatalf("%s on refuse rule: expected error, got nil", tc.name)
			}

			// Auto-only rule (no human approver) -> refused immediately!
			if _, err := authorizeTool(t, mgr, id, "github:pull-requests:read", "acme/app"); err == nil {
				t.Fatalf("%s on auto-only rule: expected error, got nil", tc.name)
			}

			// Each of the three pairs was put to the decider and failed for
			// the reason under test.
			if decState.callCount() != 3 {
				t.Fatalf("decider calls = %d, want 3", decState.callCount())
			}
			mgr.core.audit.wait()
			var decisions int
			for line := range strings.Lines(auditBuf.String()) {
				var event struct {
					Msg, Decision string
					DecidedBy     string `json:"decided_by"`
				}
				if err := json.Unmarshal([]byte(line), &event); err != nil {
					t.Fatal(err)
				}
				if event.Msg != "auto_decision" {
					continue
				}
				decisions++
				if event.Decision != string(tc.label) || event.DecidedBy != string(DecidedByDecider) {
					t.Errorf("auto_decision = %q by %q, want %q by %q: %s", event.Decision, event.DecidedBy, tc.label, DecidedByDecider, line)
				}
			}
			if decisions != 3 {
				t.Fatalf("auto_decision entries = %d, want 3", decisions)
			}
		})
	}
}

func TestConfigReloadInvalidatesIntentCacheOnCeilingChange(t *testing.T) {
	decSrv, decState := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		return http.StatusOK, openAIApproveAtJSON("gpt-6-luna", 0.95)
	})

	cfg := intentTestConfig(t, decSrv.URL+"/v1/decisions")
	mgr, _, id := newIntentTestManager(t, cfg, decSrv.Client(), nil)

	created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Work on acme/app"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, mgr, created.RequestID, "alice")

	// First request populates cache (calls=1).
	res1, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err != nil || res1 == nil || decState.callCount() != 1 {
		t.Fatalf("first auto-approve failed: res=%+v err=%v calls=%d", res1, err, decState.callCount())
	}

	// Simulate config reload raising decider-min-confidence from 0.85 -> 0.90.
	nextCfg := intentTestConfig(t, decSrv.URL+"/v1/decisions")
	higher := 0.90
	nextCfg.Access["auto-read"].AutoMinConfidence = &higher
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

	// Release first grant via agent bx rm and request again: cache MUST have been invalidated by reload!
	if _, err := core.release(t.Context(), id, releaseInput{GrantIDs: []string{res1.GrantID}}); err != nil {
		t.Fatal(err)
	}
	res2, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err != nil || res2 == nil {
		t.Fatalf("second auto-approve after reload failed: res=%+v err=%v", res2, err)
	}
	if decState.callCount() != 2 {
		t.Fatalf("expected cache invalidation on config reload (calls=2), got %d", decState.callCount())
	}
}

func TestServeCreateIntentRejectsScopeField(t *testing.T) {
	decSrv, _ := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		return http.StatusOK, openAIApproveAtJSON("gpt-6-luna-2026-12-14", 0.95)
	})
	cfg := intentTestConfig(t, decSrv.URL+"/v1/decisions")
	mgr, _, id := newIntentTestManager(t, cfg, decSrv.Client(), nil)
	core, err := mgr.getCore()
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, routeIntents, strings.NewReader(`{"text":"Fix tests","scope":["acme/app"]}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	status := core.serveCreateIntent(rec, req, id, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("POST %s with scope field = HTTP %d (%s), want 400", routeIntents, status, rec.Body.String())
	}
}

func TestIntentIdleExtensionHardMaxAndClamping(t *testing.T) {
	var denyNext atomic.Bool
	decSrv, decState := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		if denyNext.Load() {
			return http.StatusOK, openAIDenyAtJSON("gpt-6-luna-2026-12-14", 0.9)
		}
		return http.StatusOK, openAIApproveAtJSON("gpt-6-luna-2026-12-14", 0.95)
	})

	baseTime := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	curTime := baseTime
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		curTime = curTime.Add(d)
		clockMu.Unlock()
	}

	cfg := intentTestConfig(t, decSrv.URL+"/v1/decisions")
	cfg.Lifetimes.Idle = new(config.Lifetime(time.Hour))
	cfg.Lifetimes.Max = new(config.Lifetime(3 * time.Hour))
	mgr, auditBuf, id := newIntentTestManager(t, cfg, decSrv.Client(), nowFn)
	core, err := mgr.getCore()
	if err != nil {
		t.Fatal(err)
	}

	// Validation: never and > max (3h) are rejected.
	if _, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "ok", Lifetime: "never"}); err == nil {
		t.Fatalf("expected error for lifetime=never")
	}
	if _, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "ok", Lifetime: "4h"}); err == nil {
		t.Fatalf("expected error for lifetime=4h exceeding max 3h")
	}

	// 1. Default idle intent: 1h idle, 3h hard max, refresh=true.
	created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Work on acme/app release"})
	if err != nil {
		t.Fatalf("CreateIntent: %v", err)
	}
	if created.Lifetime != "1h" || created.MaxLifetime != "3h" || !created.Refresh {
		t.Fatalf("CreateIntentResult = %+v, want 1h / 3h / refresh=true", created)
	}
	approved := approveIntentForTest(t, mgr, created.RequestID, "alice")
	if !approved.ExpiresAt.Equal(baseTime.Add(time.Hour)) {
		t.Fatalf("initial intent expiry = %v, want %v", approved.ExpiresAt, baseTime.Add(time.Hour))
	}

	listOne := func() IntentView {
		t.Helper()
		l, err := mgr.ListIntents(t.Context(), id)
		if err != nil || len(l.Intents) != 1 {
			t.Fatalf("ListIntents = %+v, err=%v", l, err)
		}
		return l.Intents[0]
	}
	iv0 := listOne()
	if !iv0.Refreshable || iv0.MaxLifetime != "3h" || !iv0.Deadline.Equal(baseTime.Add(3*time.Hour)) || !iv0.ExpiresAt.Equal(baseTime.Add(time.Hour)) {
		t.Fatalf("initial IntentView = %+v", iv0)
	}

	// 2. Idle extension on fresh automatic decision at T0+40m + grant clamping follows extension!
	advance(40 * time.Minute)
	res1, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err != nil || res1 == nil || decState.callCount() != 1 {
		t.Fatalf("RequestAccess at +40m: res=%+v err=%v calls=%d", res1, err, decState.callCount())
	}
	// Intent extended to T0+1h40m, so the 50m grant got its full 50m (not clamped to old 20m remaining).

	iv1 := listOne()
	if !iv1.ExpiresAt.Equal(baseTime.Add(100 * time.Minute)) {
		t.Fatalf("extended intent expiry = %v, want %v", iv1.ExpiresAt, baseTime.Add(100*time.Minute))
	}
	// Extending is not logged per use.
	mgr.core.audit.wait()
	if strings.Contains(auditBuf.String(), "intent_extended") {
		t.Fatalf("unexpected per-use extension audit entry:\n%s", auditBuf.String())
	}

	// 3. Cache hit at T0+1h20m (past original T0+1h expiry) extends intent to T0+2h20m!
	if _, err := core.release(t.Context(), id, releaseInput{GrantIDs: []string{res1.GrantID}}); err != nil {
		t.Fatalf("release: %v", err)
	}
	advance(40 * time.Minute) // now T0+1h20m
	res2, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err != nil || res2 == nil || decState.callCount() != 1 {
		t.Fatalf("cache-hit RequestAccess at +1h20m: res=%+v err=%v calls=%d", res2, err, decState.callCount())
	}
	iv2 := listOne()
	if !iv2.ExpiresAt.Equal(baseTime.Add(140 * time.Minute)) {
		t.Fatalf("cache-hit extended expiry = %v, want %v", iv2.ExpiresAt, baseTime.Add(140*time.Minute))
	}

	// 4. Denial decision (and denial cache hit) also extend intent, bounded by hard max (T0+3h).
	advance(40 * time.Minute) // now T0+2h00m
	denyNext.Store(true)
	resDeny, err := authorizeTool(t, mgr, id, "github:issues:write", "acme/app")
	if err == nil || resDeny != nil {
		t.Fatalf("expected auto-refuse denial, got res=%+v err=%v", resDeny, err)
	}
	iv3 := listOne()
	if !iv3.ExpiresAt.Equal(baseTime.Add(3 * time.Hour)) {
		t.Fatalf("post-denial expiry = %v, want hard max %v", iv3.ExpiresAt, baseTime.Add(3*time.Hour))
	}

	// 5. Hard max cap: at T0+2h40m (res2 already expired at T0+1h50m), cache hit CANNOT extend past T0+3h, and a 45m grant is clamped to 20m!
	denyNext.Store(false)
	advance(40 * time.Minute) // now T0+2h40m
	res3, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err != nil || res3 == nil {
		t.Fatalf("RequestAccess near hard max: res=%+v err=%v", res3, err)
	}
	if !res3.ExpiresAt.Equal(baseTime.Add(3 * time.Hour)) {
		t.Fatal(res3.ExpiresAt)
	}
	iv4 := listOne()
	if !iv4.ExpiresAt.Equal(baseTime.Add(3 * time.Hour)) {
		t.Fatalf("intent exceeded hard max: expiry=%v want=%v", iv4.ExpiresAt, baseTime.Add(3*time.Hour))
	}

	// 6. At T0+3h00m (hard max), intent expires and emits intent_expired.
	advance(20 * time.Minute) // now T0+3h00m
	lAfterMax, err := mgr.ListIntents(t.Context(), id)
	if err != nil || len(lAfterMax.Intents) != 0 {
		t.Fatalf("expected 0 intents at hard max, got %+v err=%v", lAfterMax, err)
	}
	mgr.core.audit.wait()
	if !strings.Contains(auditBuf.String(), `"msg":"intent_expired"`) {
		t.Fatalf("missing intent_expired audit event:\n%s", auditBuf.String())
	}

	// 7. Expiry when idle (before hard max): approve at T1, do not use, advance 1h -> expires.
	t1 := nowFn()
	cIdle, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Idle expiry test"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, mgr, cIdle.RequestID, "alice")
	advance(59 * time.Minute)
	if l, _ := mgr.ListIntents(t.Context(), id); len(l.Intents) != 1 || !l.Intents[0].ExpiresAt.Equal(t1.Add(time.Hour)) {
		t.Fatalf("idle intent should still be live at +59m: %+v", l)
	}
	advance(time.Minute) // T1+1h
	if l, _ := mgr.ListIntents(t.Context(), id); len(l.Intents) != 0 {
		t.Fatalf("idle intent should have expired at +1h (before 3h max): %+v", l)
	}

	// 8. Fixed intent (Refresh=false) does NOT extend on use; grant clamped to fixed remaining time.
	t2 := nowFn()
	cFixed, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Fixed intent test", Lifetime: "1h", Refresh: new(false)})
	if err != nil {
		t.Fatal(err)
	}
	if cFixed.Refresh {
		t.Fatalf("expected Refresh=false on fixed intent, got %+v", cFixed)
	}
	approveIntentForTest(t, mgr, cFixed.RequestID, "alice")
	advance(40 * time.Minute)
	resFixed, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err != nil || resFixed == nil {
		t.Fatalf("fixed intent RequestAccess: res=%+v err=%v", resFixed, err)
	}
	if !resFixed.ExpiresAt.Equal(t2.Add(time.Hour)) {
		t.Fatal(resFixed.ExpiresAt)
	}
	if l, _ := mgr.ListIntents(t.Context(), id); len(l.Intents) != 1 || !l.Intents[0].ExpiresAt.Equal(t2.Add(time.Hour)) || l.Intents[0].Refreshable {
		t.Fatalf("fixed intent unexpectedly extended: %+v", l)
	}
	if _, err := core.release(t.Context(), id, releaseInput{GrantIDs: []string{resFixed.GrantID}}); err != nil {
		t.Fatal(err)
	}

	// 9. Revoke is still immediate even after an idle intent has been extended.
	advance(30 * time.Minute) // expire fixed intent
	cRev, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Revoke after extension"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, mgr, cRev.RequestID, "alice")
	advance(30 * time.Minute)
	resRev, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err != nil || resRev == nil {
		t.Fatalf("pre-revoke auto-approve failed: res=%+v err=%v", resRev, err)
	}
	if _, err := core.release(t.Context(), id, releaseInput{GrantIDs: []string{resRev.GrantID}}); err != nil {
		t.Fatal(err)
	}
	snap, err := mgr.StatusSnapshot(t.Context())
	if err != nil || len(snap.Sessions) != 1 {
		t.Fatalf("StatusSnapshot: %+v err=%v", snap, err)
	}
	if err := mgr.RevokeIntent(WithActorIdentity(t.Context(), "https://idp.example.com", "alice"), snap.Sessions[0].ID, cRev.IntentID, "alice", nil); err != nil {
		t.Fatalf("RevokeIntent: %v", err)
	}
	if l, _ := mgr.ListIntents(t.Context(), id); len(l.Intents) != 0 {
		t.Fatalf("revoked intent still listed: %+v", l)
	}
	resAfterRev, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err == nil || resAfterRev != nil {
		t.Fatalf("expected escalation after immediate intent revoke, got res=%+v err=%v", resAfterRev, err)
	}
}

func TestUnifiedPendingIntentAndPairs(t *testing.T) {
	var decCalls atomic.Int32
	decSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, openAIApproveAtJSON("gpt-6-luna", 0.95))
	}))
	defer decSrv.Close()

	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	cfg := intentTestConfig(t, decSrv.URL+"/v1/decisions")
	cfg.CredentialGroups["manual-actions"] = []string{"github:actions:write acme/*"}
	cfg.Access["manual-actions"] = &config.AccessEntry{Principals: []string{"user:alice"}}

	mgr, _, id := newIntentTestManager(t, cfg, decSrv.Client(), nowFn)
	core, err := mgr.getCore()
	if err != nil {
		t.Fatal(err)
	}
	liveGrantCount := func() int {
		t.Helper()
		caps, err := core.Capabilities(t.Context(), id)
		if err != nil {
			t.Fatalf("capabilities: %v", err)
		}
		return len(caps.LiveGrants)
	}

	// 1. Intent-only request via RequestAccess (no pairs), approved via ApproveRequest.
	capsBefore, err := core.Capabilities(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if !capsBefore.HasAutoRules {
		t.Fatal("Capabilities.HasAutoRules = false for client with auto rules, want true")
	}
	onlyRes, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Intent:   &CreateIntentInput{Text: "Run routine checks on acme/app"},
		public:   true,
	})
	if err != nil || onlyRes.Status != RequestPending || onlyRes.IntentID == "" || len(onlyRes.Outcomes) != 0 {
		t.Fatalf("intent-only RequestAccess = %+v err=%v", onlyRes, err)
	}
	approveIntentForTest(t, mgr, onlyRes.RequestID, "alice")
	if l, err := mgr.ListIntents(t.Context(), id); err != nil || len(l.Intents) != 1 || l.Intents[0].ID != onlyRes.IntentID {
		t.Fatalf("ListIntents after intent-only approval = %+v err=%v", l, err)
	}

	// 2. Mixed intent + auto-decidable pair + manual pair in ONE request:
	//    Even though an approved intent already exists above, the auto-decidable pair in this
	//    request MUST NOT be auto-decided (0 decider calls) because the request also carries a pending intent.
	mixedRes, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Intent:   &CreateIntentInput{Text: "Ship hotfix for acme/app", Lifetime: "2h"},
		Pairs: []PairInput{
			{Permission: "github:contents:read", Target: "acme/app"},
			{Permission: "github:actions:write", Target: "acme/app"},
		},
		public: true,
	})
	if err != nil || mixedRes.Status != RequestPending || mixedRes.IntentID == "" || len(mixedRes.Outcomes) != 2 {
		t.Fatalf("mixed RequestAccess = %+v err=%v", mixedRes, err)
	}
	if decCalls.Load() != 0 {
		t.Fatalf("auto-decidable pair in mixed request triggered %d decider calls, want 0", decCalls.Load())
	}
	for i, o := range mixedRes.Outcomes {
		if o.Disposition != DispositionSentForApproval {
			t.Fatalf("mixed outcome[%d] disposition = %q, want sent_for_approval", i, o.Disposition)
		}
	}

	// Conflicting second pending intent is rejected with ConflictingPair.
	if _, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Different intent"}); err == nil {
		t.Fatal("expected conflicting second pending intent to be rejected")
	}

	// Appending another pair to the mixed pending request keeps the same RequestID and updates Terms.
	viewBefore, err := mgr.ReviewRequest(t.Context(), mixedRes.RequestID, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	appendRes, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Pairs:    []PairInput{{Permission: "github:actions:write", Target: "acme/other"}},
		public:   true,
	})
	if err != nil || appendRes.PendingID != mixedRes.PendingID || appendRes.ApproveURL != mixedRes.ApproveURL || appendRes.IntentID != mixedRes.IntentID {
		t.Fatalf("append pair to pending mixed request = %+v err=%v (want PendingID=%s IntentID=%s)", appendRes, err, mixedRes.PendingID, mixedRes.IntentID)
	}
	// Stale review terms must fail with ErrApprovalTermsChanged.
	staleCtx := WithActorIdentity(WithApprovalTerms(WithRequestNonce(t.Context(), viewBefore.RequestNonce), viewBefore.Terms), "https://idp.example.com", "alice")
	if _, err := mgr.ApproveRequest(staleCtx, mixedRes.RequestID, "alice", nil); !errors.Is(err, ErrApprovalTermsChanged) {
		t.Fatalf("expected ErrApprovalTermsChanged for stale review after append, got %v", err)
	}

	// Approving the mixed request atomically activates BOTH the intent (replacing the earlier active intent) and all 3 grants.
	approveIntentForTest(t, mgr, mixedRes.RequestID, "alice")
	intentsAfter, err := mgr.ListIntents(t.Context(), id)
	if err != nil || len(intentsAfter.Intents) != 1 || intentsAfter.Intents[0].ID != mixedRes.IntentID {
		t.Fatalf("ListIntents after mixed approval = %+v err=%v (want single intent %s)", intentsAfter, err, mixedRes.IntentID)
	}
	if n := liveGrantCount(); n != 3 {
		t.Fatalf("LiveGrants after mixed approval = %d, want 3", n)
	}
	if _, err := core.release(t.Context(), id, releaseInput{All: true}); err != nil {
		t.Fatal(err)
	}

	// 3. Pending pairs first, then attach an intent via CreateIntent -> merges into ONE pending request.
	pairFirst, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Pairs:    []PairInput{{Permission: "github:actions:write", Target: "acme/app"}},
		public:   true,
	})
	if err != nil || pairFirst.Status != RequestPending {
		t.Fatalf("pairFirst = %+v err=%v", pairFirst, err)
	}
	attached, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Attach intent to pending pairs"})
	if err != nil || attached.PendingID != pairFirst.PendingID || attached.ApprovalURL != pairFirst.ApproveURL {
		t.Fatalf("attach intent to pending pairs = %+v err=%v (want PendingID=%s)", attached, err, pairFirst.PendingID)
	}

	// Deleting the pending intent on a mixed request removes ONLY the intent while keeping pairs pending.
	delStatus, err := mgr.DeleteIntent(t.Context(), id, attached.IntentID)
	if err != nil || delStatus.Status != IntentDeleteCanceled {
		t.Fatalf("DeleteIntent on mixed pending request = %q err=%v", delStatus, err)
	}
	viewAfterDel, err := mgr.ReviewRequest(t.Context(), pairFirst.RequestID, "alice", nil)
	if err != nil || viewAfterDel.State != RequestPending || viewAfterDel.Intent != nil || len(viewAfterDel.Pairs) != 1 {
		t.Fatalf("ReviewRequest after deleting intent from mixed request = %+v err=%v", viewAfterDel, err)
	}

	// Re-attach an intent and decline the unified request -> neither intent nor grant is created.
	reattached, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Decline together"})
	if err != nil || reattached.PendingID != pairFirst.PendingID {
		t.Fatalf("reattach intent = %+v err=%v", reattached, err)
	}
	viewDecl, err := mgr.ReviewRequest(t.Context(), pairFirst.RequestID, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	declCtx := WithActorIdentity(WithRequestNonce(t.Context(), viewDecl.RequestNonce), "https://idp.example.com", "alice")
	if err := mgr.DeclineRequest(declCtx, pairFirst.RequestID, "alice", nil); err != nil {
		t.Fatalf("DeclineRequest mixed: %v", err)
	}
	if n := liveGrantCount(); n != 0 {
		t.Fatalf("expected 0 grants after mixed decline, got %d", n)
	}
	if l, _ := mgr.ListIntents(t.Context(), id); len(l.Intents) != 1 || l.Intents[0].ID != mixedRes.IntentID {
		t.Fatalf("expected declined intent not added (want single active %s), got %+v", mixedRes.IntentID, l.Intents)
	}

	// 4. Expiry expires both intent and pairs together.
	expRes, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Intent:   &CreateIntentInput{Text: "Will expire undecided"},
		Pairs:    []PairInput{{Permission: "github:actions:write", Target: "acme/app"}},
		public:   true,
	})
	if err != nil || expRes.Status != RequestPending {
		t.Fatalf("expRes = %+v err=%v", expRes, err)
	}
	advance(25 * time.Hour)
	expView, err := mgr.ReviewRequest(t.Context(), expRes.RequestID, "alice", nil)
	if err != nil || expView.State != RequestExpired {
		t.Fatalf("expired mixed request review = %+v err=%v", expView, err)
	}

	// 5. ClearPending cancels an intent-only pending request.
	clrRes, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Will be cleared"})
	if err != nil {
		t.Fatal(err)
	}
	canceled, err := core.clearPending(t.Context(), id)
	if err != nil || len(canceled.CanceledRequestIDs) != 1 || canceled.CanceledRequestIDs[0] != clrRes.RequestID {
		t.Fatalf("clearPending intent-only = %+v err=%v (want [%s])", canceled, err, clrRes.RequestID)
	}
}

func TestIntentReplacementLifecycle(t *testing.T) {
	var decCalls atomic.Int32
	var lastIntentMu sync.Mutex
	var lastIntentText string
	decSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		req, err := parseDeciderRequest(raw)
		if err != nil {
			t.Errorf("%v\n%s", err, raw)
		}
		lastIntentMu.Lock()
		lastIntentText = req.Intent
		lastIntentMu.Unlock()
		decCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, openAIApproveAtJSON("gpt-6-luna", 0.95))
	}))
	defer decSrv.Close()

	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	cfg := intentTestConfig(t, decSrv.URL+"/v1/decisions")
	cfg.Lifetimes = config.LifetimesConfig{
		LifetimeBounds: config.LifetimeBounds{
			Idle: new(config.Lifetime(1 * time.Hour)),
			Max:  new(config.Lifetime(3 * time.Hour)),
		},
	}

	mgr, auditBuf, id := newIntentTestManager(t, cfg, decSrv.Client(), nowFn)
	core, err := mgr.getCore()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Approve intent 1 at T=0 (idle 1h, max 3h -> hard deadline T+3h).
	it1, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Step 1: read acme/app"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, mgr, it1.RequestID, "alice")
	oldHardMax := now.Add(3 * time.Hour)

	// Issue grant G1 under intent 1 -> calls decider once, populates intent 1's cache.
	g1Res, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err != nil || g1Res == nil || decCalls.Load() != 1 {
		t.Fatalf("initial auto-grant: res=%+v calls=%d err=%v", g1Res, decCalls.Load(), err)
	}

	// 2. Advance 30m. Submit a replacement intent and DECLINE it -> intent 1 stays unchanged.
	advance(30 * time.Minute)
	declReq, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Step 1: read acme/app\nStep 2: declined expansion"})
	if err != nil {
		t.Fatal(err)
	}
	declView, err := mgr.ReviewRequest(t.Context(), declReq.RequestID, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	if declView.Intent == nil || declView.Intent.ReplacesIntentID != it1.IntentID || declView.Intent.ReplacesText != "Step 1: read acme/app" {
		t.Fatalf("replacement review missing ReplacesIntentID/Text: %+v", declView.Intent)
	}
	declCtx := WithActorIdentity(WithRequestNonce(t.Context(), declView.RequestNonce), "https://idp.example.com", "alice")
	if err := mgr.DeclineRequest(declCtx, declReq.RequestID, "alice", nil); err != nil {
		t.Fatal(err)
	}
	listAfterDecl, err := mgr.ListIntents(t.Context(), id)
	if err != nil || len(listAfterDecl.Intents) != 1 || listAfterDecl.Intents[0].ID != it1.IntentID || listAfterDecl.Intents[0].CachedDecisions != 1 {
		t.Fatalf("after decline, intent 1 must be unchanged with 1 cached decision: %+v err=%v", listAfterDecl, err)
	}

	// 3. Submit replacement intent 2 at T+30m and APPROVE it.
	it2Text := "Step 1: read acme/app\nStep 2: push fix to agent branch"
	it2, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: it2Text, Lifetime: "2h"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, mgr, it2.RequestID, "alice")

	// One-active-intent invariant: only intent 2 is active, fresh lifetime, 0 cached decisions.
	listAfterRep, err := mgr.ListIntents(t.Context(), id)
	if err != nil || len(listAfterRep.Intents) != 1 {
		t.Fatalf("expected exactly 1 active intent after replacement, got %+v err=%v", listAfterRep, err)
	}
	gotIt2 := listAfterRep.Intents[0]
	if gotIt2.ID != it2.IntentID || gotIt2.Text != it2Text || gotIt2.CachedDecisions != 0 {
		t.Fatalf("replacement intent state = %+v", gotIt2)
	}
	if !gotIt2.ApprovedAt.Equal(now) || !gotIt2.ExpiresAt.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("replacement intent lifetime did not start fresh: approved=%v expires=%v now=%v", gotIt2.ApprovedAt, gotIt2.ExpiresAt, now)
	}

	// Audit log recorded intent_replaced with both intent IDs and intent_approved with replaces.
	auditText := auditBuf.String()
	if !strings.Contains(auditText, `"msg":"intent_replaced"`) ||
		!strings.Contains(auditText, `"intent":"`+it1.IntentID+`"`) ||
		!strings.Contains(auditText, `"replaced_by":"`+it2.IntentID+`"`) ||
		!strings.Contains(auditText, `"replaces":"`+it1.IntentID+`"`) {
		t.Fatalf("missing intent_replaced/replaces audit entries:\n%s", auditText)
	}

	// 4. Grant G1 from intent 1 keeps running and never outlives intent 1's hard max.
	capsAfterRep, err := core.Capabilities(t.Context(), id)
	if err != nil || len(capsAfterRep.LiveGrantTerms) != 1 || capsAfterRep.LiveGrantTerms[0].GrantID != g1Res.GrantID {
		t.Fatalf("old grant G1 should still be live after replacement: %+v err=%v", capsAfterRep.LiveGrantTerms, err)
	}
	if capsAfterRep.LiveGrantTerms[0].Deadline != nil && capsAfterRep.LiveGrantTerms[0].Deadline.After(oldHardMax) {
		t.Fatalf("old grant G1 deadline %v exceeds old intent hard max %v", capsAfterRep.LiveGrantTerms[0].Deadline, oldHardMax)
	}
	if capsAfterRep.LiveGrantTerms[0].ExpiresAt != nil && capsAfterRep.LiveGrantTerms[0].ExpiresAt.After(oldHardMax) {
		t.Fatalf("old grant G1 expiry %v exceeds old intent hard max %v", capsAfterRep.LiveGrantTerms[0].ExpiresAt, oldHardMax)
	}

	// 5. Release G1 and re-request the same pair -> decision cache was cleared, so decider is called fresh with intent 2's text.
	if _, err := core.release(t.Context(), id, releaseInput{GrantIDs: []string{g1Res.GrantID}}); err != nil {
		t.Fatal(err)
	}
	g2Res, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app")
	if err != nil || g2Res == nil || decCalls.Load() != 2 {
		t.Fatalf("expected fresh decider call (count=2) under replacement intent: res=%+v calls=%d err=%v", g2Res, decCalls.Load(), err)
	}
	lastIntentMu.Lock()
	gotDeciderIntent := lastIntentText
	lastIntentMu.Unlock()
	if gotDeciderIntent != it2Text {
		t.Fatalf("decider received intent text %q, want %q", gotDeciderIntent, it2Text)
	}

	// 6. Stale review terms check: if the active intent is revoked while a replacement is pending,
	//    approving with the pre-revoke review terms fails with ErrApprovalTermsChanged.
	it3, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Step 3: clean up"})
	if err != nil {
		t.Fatal(err)
	}
	staleView, err := mgr.ReviewRequest(t.Context(), it3.RequestID, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.DeleteIntent(t.Context(), id, it2.IntentID); err != nil {
		t.Fatal(err)
	}
	staleCtx := WithActorIdentity(WithApprovalTerms(WithRequestNonce(t.Context(), staleView.RequestNonce), staleView.Terms), "https://idp.example.com", "alice")
	if _, err := mgr.ApproveRequest(staleCtx, it3.RequestID, "alice", nil); !errors.Is(err, ErrApprovalTermsChanged) {
		t.Fatalf("expected ErrApprovalTermsChanged after active intent revoked before approval, got %v", err)
	}
}

func combinedTLSClient(servers ...*httptest.Server) *http.Client {
	pool := servers[0].Client().Transport.(*http.Transport).TLSClientConfig.RootCAs.Clone()
	for _, s := range servers[1:] {
		pool.AddCert(s.Certificate())
	}
	tr := servers[0].Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.RootCAs = pool
	return &http.Client{Transport: tr}
}

func authorizeTool(t *testing.T, m *Manager, id Identity, permission, target string) (*AuthorizationResult, error) {
	t.Helper()
	pair, err := grants.ParsePair(permission, target, m.core.catalog)
	if err != nil {
		t.Fatal(err)
	}
	return m.Authorize(t.Context(), id, pair)
}

// TestSubmittedIntentTextIsLoggedOnOneLine checks that the agent's intent text
// reaches the log when the intent is submitted, and that line breaks, tabs,
// quotes and backslashes in it cannot split or forge a log line.
func TestSubmittedIntentTextIsLoggedOnOneLine(t *testing.T) {
	decSrv, _ := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		return http.StatusOK, openAIApproveAtJSON("gpt-6-luna", 0.95)
	})
	cfg := intentTestConfig(t, decSrv.URL+"/v1/decisions")
	mgr, auditBuf, id := newIntentTestManager(t, cfg, decSrv.Client(), nil)

	const text = "Fix the \"flaky\" test in acme/app.\n\n- read CI logs\n-\tpush C:\\work to my branch\n" +
		`{"msg":"grant_approved","grant":"gr_forged"}`
	created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: text})
	if err != nil {
		t.Fatal(err)
	}

	var logged []string
	for _, line := range strings.Split(strings.TrimSpace(auditBuf.String()), "\n") {
		var rec struct {
			Msg        string  `json:"msg"`
			Intent     string  `json:"intent"`
			IntentText *string `json:"intent_text"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line is not one JSON object: %q: %v", line, err)
		}
		if rec.Msg == "grant_approved" {
			t.Fatalf("intent text forged a log entry: %q", line)
		}
		if rec.IntentText == nil {
			continue
		}
		if rec.Msg != "request_created" || rec.Intent != created.IntentID {
			t.Fatalf("intent text logged on %q for intent %q", rec.Msg, rec.Intent)
		}
		logged = append(logged, *rec.IntentText)
	}
	want := `Fix the "flaky" test in acme/app.\x0a\x0a- read CI logs\x0a-\x09push C:\\work to my branch\x0a` +
		`{"msg":"grant_approved","grant":"gr_forged"}`
	if len(logged) != 1 || logged[0] != want {
		t.Fatalf("logged intent text = %q, want one entry %q", logged, want)
	}
	// Approval refers to the intent by ID and does not repeat the text.
	approveIntentForTest(t, mgr, created.RequestID, "alice")
	if n := strings.Count(auditBuf.String(), `"intent_text"`); n != 1 {
		t.Fatalf("intent text logged %d times, want 1", n)
	}
}

// TestDecisionDetailLoggedOnlyAtDebugLevel checks that a decider call records
// what it was asked and answered when the log level is debug, as one JSON
// entry with the request nested, and records nothing extra otherwise.
func TestDecisionDetailLoggedOnlyAtDebugLevel(t *testing.T) {
	for _, tc := range []struct {
		name  string
		level slog.Level
		want  int
	}{{"info", slog.LevelInfo, 0}, {"debug", slog.LevelDebug, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			decSrv, _ := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
				return http.StatusOK, openAIApproveAtJSON("gpt-6-luna", 0.95)
			})
			cfg := intentTestConfig(t, decSrv.URL+"/v1/decisions")
			auditBuf := &lockedAuditBuffer{}
			mgr, err := newTestManager(t, cfg, auditlog.New(auditBuf, 200, auditlog.WithLevel(tc.level)),
				WithGitHubRepoResolver(githubrepo.Resolve), WithDeciderHTTPClient(decSrv.Client()))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = mgr.Close() })
			id := newTestIdentity(t, mgr)

			created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Work on acme/app"})
			if err != nil {
				t.Fatal(err)
			}
			approveIntentForTest(t, mgr, created.RequestID, "alice")
			if _, err := authorizeTool(t, mgr, id, "github:contents:read", "acme/app"); err != nil {
				t.Fatal(err)
			}
			if err := mgr.Close(); err != nil {
				t.Fatal(err)
			}

			var details int
			for _, line := range strings.Split(strings.TrimSpace(auditBuf.String()), "\n") {
				var rec struct {
					Msg        string   `json:"msg"`
					Level      string   `json:"level"`
					Intent     string   `json:"intent"`
					Decider    *string  `json:"decider"`
					Approved   *bool    `json:"approved"`
					Gate       *float64 `json:"min_confidence"`
					Stage      string   `json:"stage"`
					Tier       string   `json:"tier"`
					Checks     *string  `json:"checks"`
					SlowCheck  *string  `json:"slow_check_choice"`
					Choice     string   `json:"choice"`
					Confidence *float64 `json:"confidence"`
					Injection  *float64 `json:"injection_probability"`
					Model      string   `json:"model"`
					Request    *struct {
						Permission string `json:"permission"`
						Target     string `json:"target"`
						Operation  string `json:"operation"`
					} `json:"decider_request"`
				}
				if err := json.Unmarshal([]byte(line), &rec); err != nil {
					t.Fatalf("log line is not one JSON object: %q: %v", line, err)
				}
				if rec.Msg != "auto_decision_detail" {
					continue
				}
				details++
				if rec.Level != "DEBUG" || rec.Intent != created.IntentID || rec.Approved == nil || !*rec.Approved {
					t.Fatalf("unexpected detail entry: %s", line)
				}
				// The decider has no name to record.
				if rec.Decider != nil {
					t.Fatalf("detail entry names a decider: %s", line)
				}
				// The gate is the threshold that applied: the rule's
				// decider-min-confidence, which is above that of the small tier
				// a read of a repository the intent names is in.
				if rec.Gate == nil || *rec.Gate != 0.85 || rec.Stage != string(decider.StageFastCheck) || rec.Tier != string(decider.TierSmall) {
					t.Fatalf("stage, tier or threshold missing from detail entry: %s", line)
				}
				if rec.Choice != string(decider.ChoiceApprove) || rec.Confidence == nil || *rec.Confidence != 0.95 ||
					rec.Injection == nil || *rec.Injection != 0.01 || rec.Model != "gpt-6-luna" {
					t.Fatalf("fast check answer missing from detail entry: %s", line)
				}
				// No check added a fact and the slow check did not run.
				if rec.Checks != nil || rec.SlowCheck != nil {
					t.Fatalf("detail entry records a check or a slow check answer that did not happen: %s", line)
				}
				if rec.Request == nil || rec.Request.Permission != "github:contents:read" || rec.Request.Target != "acme/app" {
					t.Fatalf("request not nested as the decider saw it: %s", line)
				}
			}
			if details != tc.want {
				t.Fatalf("auto_decision_detail entries = %d, want %d\n%s", details, tc.want, auditBuf.String())
			}
		})
	}
}

func TestDecisionDetailOmitsPrivateFields(t *testing.T) {
	for _, request := range []decider.RequestInfo{
		{Permission: "token:redeem", Description: "private-description"},
		{Permission: "token:delete", Description: "private-description"},
		{Permission: "github:actions:write", Workflow: json.RawMessage(`{"id":"45","ref":"dev","inputs":{"suite":"private-value"}}`)},
	} {
		t.Run(request.Permission, func(t *testing.T) {
			var buf bytes.Buffer
			audit := newAuditEmitter(auditlog.New(&buf, 10, auditlog.WithLevel(slog.LevelDebug)))
			c := memoryCore{audit: audit}
			c.auditDecisionDetailLocked("session", "client", "intent", AutoDecisionApprove, request, decider.Result{Approved: true})
			audit.enqueue(c.pendingAudit...)
			audit.drain()
			if !strings.Contains(buf.String(), request.Permission) || strings.Contains(buf.String(), "private-") {
				t.Fatalf("unexpected debug log: %s", buf.String())
			}
			if request.Workflow != nil && !strings.Contains(buf.String(), `"ref":"dev"`) {
				t.Fatalf("missing dispatch metadata: %s", buf.String())
			}
		})
	}
}
