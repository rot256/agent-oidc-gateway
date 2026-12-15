package credservice

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

type fakeDeciderState struct {
	mu          sync.Mutex
	calls       int
	lastPayload map[string]any
	handler     func(r *http.Request, body []byte) (int, string)
}

func newFakeDeciderServer(t *testing.T, handler func(r *http.Request, body []byte) (int, string)) (*httptest.Server, *fakeDeciderState) {
	t.Helper()
	st := &fakeDeciderState{handler: handler}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		_ = json.Unmarshal(raw, &decoded)
		st.mu.Lock()
		st.calls++
		st.lastPayload = decoded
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

func (s *fakeDeciderState) payload() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastPayload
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

func intentTestConfig(t *testing.T, jevEndpoint, openaiEndpoint string) *config.Config {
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
	cfg.Deciders = map[string]config.DeciderConfig{
		"jev-main": {
			Kind:     config.DeciderKindJev,
			Endpoint: jevEndpoint,
			Model:    "systemone-v1",
			APIKey:   secret.New("jev-key"),
		},
		"openai-main": {
			Kind:     config.DeciderKindOpenAI,
			Endpoint: openaiEndpoint,
			Model:    "gpt-4o-mini",
			APIKey:   secret.New("openai-key"),
		},
	}
	minConf := 0.85
	cfg.CredentialGroups = map[string][]string{
		"auto-read":   {"github:contents:read acme/*"},
		"auto-write":  {"github:contents:write acme/*@agent/{agent}/*"},
		"auto-refuse": {"github:issues:write acme/*"},
		"auto-only":   {"github:pull-requests:read acme/*"},
		"auto-openai": {"github:actions:read acme/*"},
		"human-only":  {"github:contents:write other/*"},
		"bob-auto":    {"github:issues:read acme/*"},
		"sign-auto":   {"sign:commit"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		config.BuiltinPermSessions: {Principals: []string{"user:alice", "user:bob"}},
		config.BuiltinPermRevoke:   {Principals: []string{"user:alice"}},
		"auto-read": {
			Principals:        []string{"user:alice"},
			Auto:              true,
			Decider:           "jev-main",
			AutoMinConfidence: &minConf,
			AutoFallback:      config.AutoFallbackEscalate,
		},
		"auto-write": {
			Principals:        []string{"user:alice"},
			Auto:              true,
			Decider:           "jev-main",
			AutoMinConfidence: &minConf,
			AutoFallback:      config.AutoFallbackEscalate,
		},
		"auto-refuse": {
			Principals:        []string{"user:alice"},
			Auto:              true,
			Decider:           "jev-main",
			AutoMinConfidence: &minConf,
			AutoFallback:      config.AutoFallbackRefuse,
		},
		"auto-only": {
			Auto:              true,
			Decider:           "jev-main",
			AutoMinConfidence: &minConf,
			AutoFallback:      config.AutoFallbackEscalate,
		},
		"auto-openai": {
			Principals:   []string{"user:alice"},
			Auto:         true,
			Decider:      "openai-main",
			AutoFallback: config.AutoFallbackEscalate,
		},
		"human-only": {
			Principals: []string{"user:alice"},
		},
		"bob-auto": {
			Principals:        []string{"user:bob"},
			Auto:              true,
			Decider:           "jev-main",
			AutoMinConfidence: &minConf,
		},
		"sign-auto": {
			Principals:        []string{"user:alice"},
			Auto:              true,
			Decider:           "jev-main",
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

func jevApproveJSON(conf float64, model string) string {
	return `{"answers":{"decision":{"choice":"approve","probabilities":{"approve":` +
		jsonFloat(conf) + `,"deny":` + jsonFloat(1-conf) + `},"confidence":` + jsonFloat(conf) + `}},"model":"` + model + `"}`
}

func jsonFloat(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}

func TestIntentLifecycleCeilingCacheAndAudit(t *testing.T) {
	jevSrv, jevState := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		return http.StatusOK, jevApproveJSON(0.95, "systemone-v1-2026-12-14")
	})
	openAISrv, openAIState := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		return http.StatusOK, `{"model":"gpt-4o-mini-2026-12-14","choices":[{"message":{"content":"{\"decision\":\"approve\",\"reason\":\"within intent\"}"}}]}`
	})

	// Both TLS servers use httptest's generated CA; build a combined transport.
	client := combinedTLSClient(jevSrv, openAISrv)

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

	cfg := intentTestConfig(t, jevSrv.URL+"/v1/systemone", openAISrv.URL+"/v1/chat/completions")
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

	// 1. Auto-approve via Jev on pair within alice's auto ceiling.
	reqRes, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Pairs:    []PairInput{{Permission: "github:contents:read", Target: "acme/app"}},
		public:   true,
	})
	if err != nil {
		t.Fatalf("RequestAccess auto-read: %v", err)
	}
	if reqRes.Status != RequestApproved || !reqRes.GrantedImmediately || jevState.callCount() != 1 {
		t.Fatalf("expected immediate Jev auto-approval (calls=%d): %+v", jevState.callCount(), reqRes)
	}

	// Verify exact Jev payload isolation: ONLY expected state keys.
	payload := jevState.payload()
	stateObj, ok := payload["state"].(map[string]any)
	if !ok {
		t.Fatalf("expected state object in Jev payload: %+v", payload)
	}
	wantStateKeys := map[string]bool{"intent": true, "request": true}
	gotStateKeys := make(map[string]bool, len(stateObj))
	for k := range stateObj {
		gotStateKeys[k] = true
	}
	if !reflect.DeepEqual(gotStateKeys, wantStateKeys) {
		t.Fatalf("Jev state keys = %v, want %v", gotStateKeys, wantStateKeys)
	}
	reqObj := stateObj["request"].(map[string]any)
	wantReqKeys := map[string]bool{"permission": true, "target": true, "agent_id": true}
	gotReqKeys := make(map[string]bool, len(reqObj))
	for k := range reqObj {
		gotReqKeys[k] = true
	}
	if !reflect.DeepEqual(gotReqKeys, wantReqKeys) {
		t.Fatalf("Jev state.request keys = %v, want %v", gotReqKeys, wantReqKeys)
	}
	if reqObj["agent_id"] != id.principal().Name() {
		t.Fatalf("Jev state.request.agent_id = %v, want %q", reqObj["agent_id"], id.principal().Name())
	}
	rawPayload, _ := json.Marshal(payload)
	if strings.Contains(string(rawPayload), id.principal().Client()) {
		t.Fatalf("Jev payload leaked client name %q: %s", id.principal().Client(), string(rawPayload))
	}

	// Verify grant metadata in StatusSnapshot.
	snap, err := mgr.StatusSnapshot(t.Context())
	if err != nil || len(snap.Sessions) != 1 || len(snap.Sessions[0].Grants) != 1 {
		t.Fatalf("unexpected snapshot: %+v err=%v", snap, err)
	}
	gv := snap.Sessions[0].Grants[0]
	if gv.ApprovedBy != "auto:"+created.IntentID || gv.AutoIntentID != created.IntentID ||
		gv.AutoDecider != "jev-main" || gv.AutoModel != "systemone-v1-2026-12-14" ||
		gv.AutoConfidence == nil || *gv.AutoConfidence != 0.95 {
		t.Fatalf("unexpected auto grant metadata: %+v", gv)
	}
	if len(snap.Sessions[0].Intents) != 1 || snap.Sessions[0].Intents[0].CachedDecisions != 1 {
		t.Fatalf("unexpected session intents in snapshot: %+v", snap.Sessions[0].Intents)
	}

	// 2. Cache hit: agent releases grant (bx rm), requests exact same pair -> must NOT call Jev again!
	core, err := mgr.getCore()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := core.release(t.Context(), id, releaseInput{GrantIDs: []string{gv.ID}}); err != nil {
		t.Fatalf("release: %v", err)
	}
	reqRes2, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Pairs:    []PairInput{{Permission: "github:contents:read", Target: "acme/app"}},
		public:   true,
	})
	if err != nil || reqRes2.Status != RequestApproved || !reqRes2.GrantedImmediately {
		t.Fatalf("cached RequestAccess failed: res=%+v err=%v", reqRes2, err)
	}
	if jevState.callCount() != 1 {
		t.Fatalf("expected cache hit with callCount=1, got %d", jevState.callCount())
	}
	// Verify cache hit emitted an auto_decision audit event with decided_by=cache.
	mgr.core.audit.wait()
	auditText := auditBuf.String()
	if !strings.Contains(auditText, `"msg":"auto_decision"`) || !strings.Contains(auditText, `"decided_by":"cache"`) {
		t.Fatalf("expected auto_decision audit event with decided_by=cache, got:\n%s", auditText)
	}

	// 3. ClearIntentCache invalidates cache -> next request calls Jev again.
	cleared, err := mgr.ClearIntentCache(WithActorIdentity(t.Context(), "https://idp.example.com", "alice"), snap.Sessions[0].ID, created.IntentID, "alice", nil)
	if err != nil || cleared != 1 {
		t.Fatalf("ClearIntentCache = (%d, %v), want (1, nil)", cleared, err)
	}
	if _, err := core.release(t.Context(), id, releaseInput{GrantIDs: []string{reqRes2.GrantID}}); err != nil {
		t.Fatalf("release 2: %v", err)
	}
	if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Pairs:    []PairInput{{Permission: "github:contents:read", Target: "acme/app"}},
		public:   true,
	}); err != nil {
		t.Fatalf("RequestAccess after cache clear: %v", err)
	}
	if jevState.callCount() != 2 {
		t.Fatalf("expected decider call after ClearIntentCache (callCount=2), got %d", jevState.callCount())
	}

	// 4. OpenAI decider works for auto-openai rule.
	oaRes, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Pairs:    []PairInput{{Permission: "github:actions:read", Target: "acme/app"}},
		public:   true,
	})
	if err != nil || oaRes.Status != RequestApproved || !oaRes.GrantedImmediately || openAIState.callCount() != 1 {
		t.Fatalf("OpenAI auto-approval failed: res=%+v err=%v calls=%d", oaRes, err, openAIState.callCount())
	}

	// 5. Rule ceiling enforcement:
	//    a) human-only rule (lacks `auto`) MUST NOT auto-approve (escalates to pending).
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
	signRes, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Pairs:    []PairInput{{Permission: "sign:commit", Target: ""}},
		public:   true,
	})
	if err != nil || signRes.Status != RequestApproved || !signRes.GrantedImmediately {
		t.Fatalf("sign:commit within alice's auto ceiling should auto-approve, got res=%+v err=%v", signRes, err)
	}

	// 7. Implicit wrapper authorization: Authorize(github:contents:write acme/app@agent/<name>/fix)
	//    automatically calls Jev and authorizes without bx add!
	writePair, _ := grants.ParsePair("github:contents:write", "acme/app@agent/"+id.principal().Name()+"/fix", nil)
	authRes, err := mgr.Authorize(t.Context(), id, writePair)
	if err != nil || authRes == nil || authRes.GrantID == "" {
		t.Fatalf("implicit wrapper Authorize with active intent failed: res=%+v err=%v", authRes, err)
	}
	if jevState.callCount() != 4 {
		t.Fatalf("expected implicit wrapper to invoke Jev (calls=4), got %d", jevState.callCount())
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
	var mode atomic.Int32 // 0=low_conf, 1=deny, 2=http500, 3=bad_json, 4=timeout
	jevSrv, _ := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		switch mode.Load() {
		case 0:
			return http.StatusOK, jevApproveJSON(0.50, "systemone-v1")
		case 1:
			return http.StatusOK, `{"answers":{"decision":{"choice":"deny","probabilities":{"approve":0.1,"deny":0.9},"confidence":0.9}},"model":"systemone-v1"}`
		case 2:
			return http.StatusInternalServerError, `{"error":"boom"}`
		case 3:
			return http.StatusOK, `{not valid json`
		default:
			select {
			case <-time.After(2 * time.Second):
			case <-r.Context().Done():
			}
			return http.StatusServiceUnavailable, ""
		}
	})

	cfg := intentTestConfig(t, jevSrv.URL+"/v1/systemone", jevSrv.URL+"/v1/chat/completions")
	short := config.Duration(80 * time.Millisecond)
	d := cfg.Deciders["jev-main"]
	d.Timeout = &short
	cfg.Deciders["jev-main"] = d

	mgr, _, id := newIntentTestManager(t, cfg, jevSrv.Client(), nil)
	created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Run checks on acme/app"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, mgr, created.RequestID, "alice")

	for tcIdx, name := range []string{"low_confidence", "deny", "http_500", "bad_json", "timeout"} {
		t.Run(name, func(t *testing.T) {
			mode.Store(int32(tcIdx))
			// Escalate rule ([user:alice, auto]) -> falls back to pending human approval!
			res, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
				Identity: id,
				Pairs:    []PairInput{{Permission: "github:contents:read", Target: "acme/app"}},
				public:   true,
			})
			if err != nil || res.Status != RequestPending {
				t.Fatalf("%s on escalate rule: want RequestPending, got res=%+v err=%v", name, res, err)
			}
			clearPendingForTest(t, mgr, id)

			// Refuse rule (auto-fallback: refuse) -> refused immediately!
			if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
				Identity: id,
				Pairs:    []PairInput{{Permission: "github:issues:write", Target: "acme/app"}},
				public:   true,
			}); err == nil {
				t.Fatalf("%s on refuse rule: expected error, got nil", name)
			}

			// Auto-only rule (no human approver) -> refused immediately!
			if _, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
				Identity: id,
				Pairs:    []PairInput{{Permission: "github:pull-requests:read", Target: "acme/app"}},
				public:   true,
			}); err == nil {
				t.Fatalf("%s on auto-only rule: expected error, got nil", name)
			}
		})
	}
}

func TestConfigReloadInvalidatesIntentCacheOnCeilingChange(t *testing.T) {
	jevSrv, jevState := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		return http.StatusOK, jevApproveJSON(0.95, "systemone-v1")
	})

	cfg := intentTestConfig(t, jevSrv.URL+"/v1/systemone", jevSrv.URL+"/v1/chat/completions")
	mgr, _, id := newIntentTestManager(t, cfg, jevSrv.Client(), nil)

	created, err := mgr.CreateIntent(t.Context(), id, CreateIntentInput{Text: "Work on acme/app"})
	if err != nil {
		t.Fatal(err)
	}
	approveIntentForTest(t, mgr, created.RequestID, "alice")

	// First request populates cache (calls=1).
	res1, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Pairs:    []PairInput{{Permission: "github:contents:read", Target: "acme/app"}},
		public:   true,
	})
	if err != nil || !res1.GrantedImmediately || jevState.callCount() != 1 {
		t.Fatalf("first auto-approve failed: res=%+v err=%v calls=%d", res1, err, jevState.callCount())
	}

	// Simulate config reload raising auto-min-confidence from 0.85 -> 0.90.
	nextCfg := intentTestConfig(t, jevSrv.URL+"/v1/systemone", jevSrv.URL+"/v1/chat/completions")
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
	res2, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
		Identity: id,
		Pairs:    []PairInput{{Permission: "github:contents:read", Target: "acme/app"}},
		public:   true,
	})
	if err != nil || !res2.GrantedImmediately {
		t.Fatalf("second auto-approve after reload failed: res=%+v err=%v", res2, err)
	}
	if jevState.callCount() != 2 {
		t.Fatalf("expected cache invalidation on config reload (calls=2), got %d", jevState.callCount())
	}
}

func TestServeCreateIntentRejectsScopeField(t *testing.T) {
	jevSrv, _ := newFakeDeciderServer(t, func(r *http.Request, body []byte) (int, string) {
		return http.StatusOK, jevApproveJSON(0.95, "systemone-v1-2026-12-14")
	})
	cfg := intentTestConfig(t, jevSrv.URL+"/v1/systemone", jevSrv.URL+"/v1/chat/completions")
	mgr, _, id := newIntentTestManager(t, cfg, jevSrv.Client(), nil)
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

func combinedTLSClient(servers ...*httptest.Server) *http.Client {
	pool := servers[0].Client().Transport.(*http.Transport).TLSClientConfig.RootCAs.Clone()
	for _, s := range servers[1:] {
		pool.AddCert(s.Certificate())
	}
	tr := servers[0].Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.RootCAs = pool
	return &http.Client{Transport: tr}
}
