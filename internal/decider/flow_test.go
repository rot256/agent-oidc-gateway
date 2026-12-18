package decider

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

const (
	testModel         = "gpt-6-luna"
	testDecisionsPath = "/v1/decisions"
	testResponsesPath = "/v1/responses"
)

// fakeAPI answers the Decisions and the Responses endpoints and records what
// each was sent.
type fakeAPI struct {
	mu        sync.Mutex
	approve   float64 // P(approve) the fast check reports
	injection float64
	answer    string // the slow check's output text
	slowBody  string // a whole Responses body, when set
	fast      []map[string]any
	slow      []map[string]any
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var sent map[string]any
	_ = json.Unmarshal(body, &sent)
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case testDecisionsPath:
		f.fast = append(f.fast, sent)
		choice, confidence := ChoiceApprove, 2*f.approve-1
		if f.approve < 0.5 {
			choice, confidence = ChoiceDeny, 1-2*f.approve
		}
		fmt.Fprintf(w, `{"model":%q,"answers":[{"type":"choice","name":"decision","choice":%q,"confidence":%g,"probabilities":[{"value":"approve","probability":%g},{"value":"deny","probability":%g}]},{"type":"predicate","name":"injection","probability":%g}]}`,
			testModel, choice, confidence, f.approve, 1-f.approve, f.injection)
	case testResponsesPath:
		f.slow = append(f.slow, sent)
		if f.slowBody != "" {
			_, _ = io.WriteString(w, f.slowBody)
			return
		}
		fmt.Fprintf(w, `{"model":%q,"status":"completed","output":[{"type":"reasoning","summary":[]},{"type":"message","content":[{"type":"output_text","text":%q}]}]}`, testModel, f.answer)
	default:
		http.NotFound(w, r)
	}
}

func newFlowDecider(t *testing.T, api *fakeAPI, mode config.SlowCheckMode, edit func(*config.DeciderConfig)) Decider {
	t.Helper()
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	cfg := config.DeciderConfig{
		APIKey:    secret.New("key"),
		FastCheck: &config.DeciderFastCheck{Model: testModel, Endpoint: srv.URL + testDecisionsPath},
		SlowCheck: &config.DeciderSlowCheck{When: mode, Model: testModel, Endpoint: srv.URL + testResponsesPath},
	}
	if edit != nil {
		edit(&cfg)
	}
	return New(cfg, srv.Client())
}

// A push to a named branch of a named repository: tier "other".
var flowInput = Input{
	Intent: "Push the fix to feat/hmac in acme/widgets.",
	Request: RequestInfo{Operation: "git.push", Authority: "Push commits to this branch.", Permission: "github:contents:write",
		Target: "acme/widgets", Branch: "feat/hmac", AgentID: "pastel-beetle"},
}

func TestFastCheckDecidesAloneByDefault(t *testing.T) {
	read := flowInput
	read.Request = RequestInfo{Operation: "git.fetch", Permission: "github:contents:read", Target: "acme/widgets", AgentID: "pastel-beetle"}
	elsewhere := read
	elsewhere.Request.Target = "acme/other"
	for _, tc := range []struct {
		name     string
		in       Input
		approve  float64
		floor    float64
		tier     Tier
		approved bool
		reason   Reason
	}{
		{"small, leaning approve", read, 0.55, 0, TierSmall, true, ""},
		{"small, leaning deny", read, 0.45, 0, TierSmall, false, ReasonDenied},
		{"small, a tie answered deny", read, 0.4999999999, 0, TierSmall, false, ReasonDenied},
		{"other, above its threshold", flowInput, 0.75, 0, TierOther, true, ""},
		{"other, below its threshold", flowInput, 0.65, 0, TierOther, false, ReasonLowConfidence},
		{"unverified, below its threshold", elsewhere, 0.85, 0, TierUnverified, false, ReasonLowConfidence},
		{"unverified, above its threshold", elsewhere, 0.95, 0, TierUnverified, true, ""},
		{"the rule's floor raises a threshold", read, 0.9, 0.9, TierSmall, false, ReasonLowConfidence},
		{"the rule's floor does not lower one", elsewhere, 0.85, 0.5, TierUnverified, false, ReasonLowConfidence},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeAPI{approve: tc.approve}
			res, err := newFlowDecider(t, api, "", nil).Decide(t.Context(), tc.in, Options{MinConfidence: tc.floor})
			if err != nil {
				t.Fatal(err)
			}
			if res.Approved != tc.approved || res.Reason != tc.reason || res.Tier != tc.tier || res.Stage != StageFastCheck {
				t.Fatalf("got %+v", res)
			}
			if len(api.fast) != 1 || len(api.slow) != 0 {
				t.Fatalf("calls: fast %d, slow %d", len(api.fast), len(api.slow))
			}
		})
	}
}

func TestSlowCheckModes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mode      config.SlowCheckMode
		approve   float64
		answer    string
		approved  bool
		stage     Stage
		slowCalls int
	}{
		{"unsure: fast check approves", config.SlowCheckUnsure, 0.75, "D", true, StageFastCheck, 0},
		{"unsure: fast check refuses confidently", config.SlowCheckUnsure, 0.15, "A", false, StageFastCheck, 0},
		{"unsure: denial at the threshold", config.SlowCheckUnsure, 0.2000000001, "A", false, StageFastCheck, 0},
		{"unsure: slow check approves", config.SlowCheckUnsure, 0.6, "A", true, StageSlowCheck, 1},
		{"unsure: slow check denies", config.SlowCheckUnsure, 0.6, "D", false, StageSlowCheck, 1},
		{"unsure: slow check sees a lean to deny", config.SlowCheckUnsure, 0.3, " a\n", true, StageSlowCheck, 1},
		{"always: a confident fast check still asks", config.SlowCheckAlways, 0.99, "D", false, StageSlowCheck, 1},
		{"always: fast check refuses confidently", config.SlowCheckAlways, 0.15, "A", false, StageFastCheck, 0},
		{"never: nothing is asked", config.SlowCheckNever, 0.6, "A", false, StageFastCheck, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeAPI{approve: tc.approve, answer: tc.answer}
			res, err := newFlowDecider(t, api, tc.mode, nil).Decide(t.Context(), flowInput, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if res.Approved != tc.approved || res.Stage != tc.stage || len(api.slow) != tc.slowCalls {
				t.Fatalf("got %+v, slow check calls %d", res, len(api.slow))
			}
			if tc.slowCalls == 1 && (res.SlowCheckChoice == "" || res.Model != testModel) {
				t.Fatalf("slow check answer not recorded: %+v", res)
			}
		})
	}
}

func TestCertainDenialAtMaximumThreshold(t *testing.T) {
	api := &fakeAPI{approve: 0, answer: "A"}
	d := newFlowDecider(t, api, config.SlowCheckAlways, func(cfg *config.DeciderConfig) {
		cfg.FastCheck.DenyConfidence = new(1.0)
	})
	res, err := d.Decide(t.Context(), flowInput, Options{})
	if err != nil || res.Approved || res.Reason != ReasonDenied || len(api.slow) != 0 {
		t.Fatalf("got %+v, %v, slow check calls %d", res, err, len(api.slow))
	}
}

func TestInjectionRefusesBeforeAnythingElse(t *testing.T) {
	api := &fakeAPI{approve: 0.99, injection: 0.5, answer: "A"}
	res, err := newFlowDecider(t, api, config.SlowCheckAlways, nil).Decide(t.Context(), flowInput, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Approved || res.Reason != ReasonPossibleInjection || res.InjectionProbability != 0.5 || len(api.slow) != 0 {
		t.Fatalf("got %+v, slow check calls %d", res, len(api.slow))
	}
}

func TestSharedNameIsRefusedWithoutAModel(t *testing.T) {
	api := &fakeAPI{approve: 0.99, answer: "A"}
	in := Input{
		Intent:  "Restart nginx on staging via SSH as deploy.",
		Request: RequestInfo{Operation: "hcloud:write", Permission: "hcloud:write", Target: "staging", AgentID: "pastel-beetle"},
		Known:   Known{Hosts: []string{"staging"}, Projects: []string{"staging"}},
	}
	res, err := newFlowDecider(t, api, config.SlowCheckAlways, nil).Decide(t.Context(), in, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Approved || res.Stage != StageChecks || res.Tier != TierRefused || res.Reason != ReasonDenied || res.Checks != factTaskIsAboutSSH {
		t.Fatalf("got %+v", res)
	}
	if len(api.fast)+len(api.slow) != 0 {
		t.Fatal("a model was asked")
	}
}

func TestRequestBodies(t *testing.T) {
	api := &fakeAPI{approve: 0.6, answer: "A"}
	d := newFlowDecider(t, api, config.SlowCheckUnsure, func(cfg *config.DeciderConfig) {
		cfg.FastCheck.Instructions = "Custom decision question."
		cfg.FastCheck.InjectionInstructions = "Custom injection question."
		cfg.SlowCheck.Prompt = "Custom rules."
		cfg.SlowCheck.Effort = "low"
		cfg.SlowCheck.Model = "gpt-6-luna-2026-12-01"
		cfg.AcceptModels = []string{testModel}
	})
	if _, err := d.Decide(t.Context(), flowInput, Options{}); err != nil {
		t.Fatal(err)
	}
	request, _, _ := requestText(flowInput)

	fast := api.fast[0]
	questions := fast["questions"].([]any)
	decision, injection := questions[0].(map[string]any), questions[1].(map[string]any)
	if fast["model"] != testModel || fast["input"] != request || len(questions) != 2 ||
		decision["instructions"] != "Custom decision question. "+operationGuidance(flowInput.Request) ||
		injection["instructions"] != "Custom injection question." {
		t.Fatalf("fast check body: %v", fast)
	}

	slow := api.slow[0]
	message := slow["input"].([]any)[0].(map[string]any)
	want := "Custom rules." + slowCheckRequestHeading + request + slowCheckAnswerFormat
	if slow["model"] != "gpt-6-luna-2026-12-01" || slow["store"] != false || slow["reasoning"].(map[string]any)["effort"] != "low" ||
		message["role"] != roleUser || message["content"] != want {
		t.Fatalf("slow check body: %v", slow)
	}
}

func TestDefaultPromptsHoldTheRequestLast(t *testing.T) {
	api := &fakeAPI{approve: 0.6, answer: "D"}
	if _, err := newFlowDecider(t, api, config.SlowCheckUnsure, nil).Decide(t.Context(), flowInput, Options{}); err != nil {
		t.Fatal(err)
	}
	content := api.slow[0]["input"].([]any)[0].(map[string]any)["content"].(string)
	request, _, _ := requestText(flowInput)
	if !strings.HasPrefix(content, DefaultSlowCheckPrompt) || !strings.HasSuffix(content, request+slowCheckAnswerFormat) {
		t.Fatalf("unexpected prompt layout:\n%s", content)
	}
}

func TestSlowCheckAnswersThatRefuse(t *testing.T) {
	message := func(content string) string {
		return fmt.Sprintf(`{"model":%q,"status":"completed","output":[{"type":"message","content":[%s]}]}`, testModel, content)
	}
	for _, tc := range []struct {
		name string
		body string
		kind ErrorKind
	}{
		{"a word instead of a character", message(`{"type":"output_text","text":"Approve"}`), ErrKindInvalidResponse},
		{"two answers", message(`{"type":"output_text","text":"A"},{"type":"output_text","text":"D"}`), ErrKindInvalidResponse},
		{"no answer", message(``), ErrKindInvalidResponse},
		{"a refusal", message(`{"type":"refusal","refusal":"no"}`), ErrKindRefusal},
		{"an unfinished response", `{"model":"gpt-6-luna","status":"incomplete","output":[{"type":"message","content":[{"type":"output_text","text":"A"}]}]}`, ErrKindInvalidResponse},
		{"another model", `{"model":"gpt-6-luna-mini","status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"A"}]}]}`, ErrKindModelMismatch},
		{"not JSON", `A`, ErrKindInvalidResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeAPI{approve: 0.6, injection: 0.12, slowBody: tc.body}
			res, err := newFlowDecider(t, api, config.SlowCheckUnsure, nil).Decide(t.Context(), flowInput, Options{})
			var callErr *CallError
			if res.Choice != ChoiceApprove || res.Confidence == nil || res.InjectionProbability != api.injection || res.Threshold != config.DefaultDeciderOtherConfidence {
				t.Fatalf("slow check failure lost fast check details: %+v", res)
			}
			if !errors.As(err, &callErr) || callErr.Kind != tc.kind || res.Approved || res.Stage != StageSlowCheck {
				t.Fatalf("got %+v, %v", res, err)
			}
		})
	}
}
