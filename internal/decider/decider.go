// Package decider implements the automatic decider that judges whether a
// requested Baxter permission fits an owner-approved intent.
//
// A decision takes up to two checks, both by a model that only sees text
// Baxter wrote (see requestText):
//
//   - The fast check asks two questions in one Decisions API call: does the
//     approved task cover the request, and does the request try to steer the
//     decision. It refuses a request that looks like steering. It approves
//     when it is confident enough for the request's Tier, which Baxter
//     derives in code from the names in the request.
//   - The reasoning check asks the model, with reasoning, and answers with
//     one character. It is off unless the operator turns it on, for the
//     requests the fast check is unsure about or for all of them
//     (config.ReasoningMode).
//
// Every failure refuses.
package decider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// Choice is the binary answer of one check.
type Choice string

// Reason describes why a decision did not approve.
type Reason string

// Stage names the check that settled a decision.
type Stage string

const (
	// ChoiceApprove and ChoiceDeny are the two valid answers of a check.
	ChoiceApprove Choice = "approve"
	ChoiceDeny    Choice = "deny"

	// ReasonLowConfidence is set when the fast check alone decides and chose
	// "approve" below the rule's threshold.
	ReasonLowConfidence Reason = "low_confidence"
	// ReasonDenied is set when a check chose "deny".
	ReasonDenied Reason = "denied"
	// ReasonPossibleInjection is set when the request appears to steer the
	// decision. It refuses whatever the checks would otherwise answer.
	ReasonPossibleInjection Reason = "Possible prompt injection"

	// StageChecks is Baxter's own comparison of names, which settles a
	// decision only by refusing. StageFastCheck and StageReasoning are the
	// two checks a model makes.
	StageChecks    Stage = "checks"
	StageFastCheck Stage = "fast_check"
	StageReasoning Stage = "reasoning"

	maxResponseBytes = 256 << 10
	maxModelBytes    = 128
	// thresholdSlack absorbs rounding in probabilities reported by the API.
	thresholdSlack = 1e-9
)

// Input is the complete state a decision is made on: the owner-approved
// intent text, the request, and what the operator configured around it.
// Baxter enforces the rule ceiling and all lifetime, refresh,
// redemption-budget, and AWS source-IP constraints itself.
type Input struct {
	Intent  string      `json:"intent"`
	Request RequestInfo `json:"request"`
	// Known feeds the comparisons Baxter makes in code. It is not sent to
	// the model as is.
	Known Known `json:"-"`
}

// RequestInfo is the minimal structured permission request being evaluated.
// For stored-secret targets Target is omitted (the stored reference stays
// internal) and Description carries the credential's description as plain text.
type RequestInfo struct {
	Operation   string          `json:"operation,omitempty"`
	Authority   string          `json:"authority,omitempty"`
	Workflow    json.RawMessage `json:"workflow,omitempty"`
	Permission  string          `json:"permission"`
	Target      string          `json:"target,omitempty"`
	Branch      string          `json:"branch,omitempty"`
	Tag         string          `json:"tag,omitempty"`
	AllowDelete bool            `json:"allow_delete,omitempty"`
	AllowUpdate bool            `json:"allow_update,omitempty"`
	GitHubTarget
	Description        string `json:"description,omitempty"`
	AgentID            string `json:"agent_id"`
	HetznerScope       string `json:"hetzner_scope,omitempty"`
	CloudflareResource string `json:"cloudflare_resource,omitempty"`
	AWSResource        string `json:"aws_resource,omitempty"`
}

// GitHubTarget qualifies a write with the validated branches of a new PR,
// the issue or PR receiving a comment, or the Actions run being rerun.
type GitHubTarget struct {
	Head   string `json:"head,omitempty"`
	Base   string `json:"base,omitempty"`
	Number string `json:"number,omitempty"`
	Jobs   string `json:"jobs,omitempty"`
}

// Workflow describes an operator-validated dispatch.
type Workflow struct {
	ID     string            `json:"id"`
	Ref    string            `json:"ref"`
	Inputs map[string]string `json:"inputs"`
}

// Known lists the names the operator configured that a request's names can
// be confused with. Baxter only issues credentials for configured names, so
// these are closed sets.
type Known struct {
	// Roles are the configured AWS roles.
	Roles []string
	// Accounts are the login accounts configured on the requested SSH host.
	Accounts []string
	// Secrets are the configured secrets.
	Secrets []string
	// Hosts are the configured SSH hosts.
	Hosts []string
	// Projects are the configured Hetzner Cloud projects.
	Projects []string
}

// Options carries per-rule decision options.
type Options struct {
	// MinConfidence, when above 0, is a floor under the confidence the fast
	// check needs to approve on its own.
	MinConfidence float64
}

// Result is the structured outcome of a decision.
type Result struct {
	Approved bool
	// Stage is the check that settled the decision.
	Stage Stage
	// Tier is where Baxter's checks put the request, and Threshold the
	// confidence the fast check needed to approve it on its own.
	Tier      Tier
	Threshold float64
	// Checks is the "Baxter check" line of the request text, or empty.
	Checks string
	// Reason is empty for an approval.
	Reason Reason
	// Model is the answering model of the check that settled the decision.
	Model string
	// Choice, Confidence, Probabilities and InjectionProbability are the
	// fast check's answers. Confidence is P(Choice) minus P(the other).
	Choice               Choice
	Confidence           *float64
	Probabilities        map[string]float64
	InjectionProbability float64
	// ReasoningChoice is the reasoning check's answer, or empty when it did
	// not run.
	ReasoningChoice Choice
}

// ErrorKind classifies a decider call failure.
type ErrorKind string

const (
	ErrKindTransport       ErrorKind = "transport"
	ErrKindTimeout         ErrorKind = "timeout"
	ErrKindHTTPStatus      ErrorKind = "http_status"
	ErrKindInvalidResponse ErrorKind = "invalid_response"
	ErrKindModelMismatch   ErrorKind = "model_mismatch"
	ErrKindRefusal         ErrorKind = "refusal"
)

// ErrDeciderFailed is unwrapped by every *CallError.
var ErrDeciderFailed = errors.New("decider call failed")

// CallError reports a fail-closed decider call failure without leaking secrets
// or raw upstream response bodies.
type CallError struct {
	Kind       ErrorKind
	StatusCode int
	Model      string
	Err        error
}

func (e *CallError) Error() string {
	switch e.Kind {
	case ErrKindTimeout:
		return "decider request timed out"
	case ErrKindHTTPStatus:
		return fmt.Sprintf("decider returned HTTP %d", e.StatusCode)
	case ErrKindInvalidResponse:
		return "decider returned an unparseable or invalid response"
	case ErrKindModelMismatch:
		if e.Model != "" {
			return fmt.Sprintf("decider answered with unexpected model %q", e.Model)
		}
		return "decider answered with an unexpected model"
	case ErrKindRefusal:
		return "decider refused to answer"
	default:
		return "decider request failed"
	}
}

func (e *CallError) Unwrap() error { return ErrDeciderFailed }

// Decider evaluates whether a structured request fits an approved intent.
type Decider interface {
	Decide(ctx context.Context, in Input, opts Options) (Result, error)
}

// New constructs a Decider from validated config. If baseClient is nil, a
// default HTTP client is used. Redirects are always refused so API keys are
// never forwarded to a redirected host.
func New(cfg config.DeciderConfig, baseClient *http.Client) (Decider, error) {
	if cfg.Kind != "" && cfg.Kind != config.DeciderKindOpenAI {
		return nil, fmt.Errorf("unsupported decider kind %q", cfg.Kind)
	}
	small, other, unverified := cfg.EffectiveApproveConfidence()
	d := &OpenAIDecider{
		endpoint:           cfg.EffectiveEndpoint(),
		model:              cfg.Model,
		acceptModels:       slices.Clone(cfg.AcceptModels),
		apiKey:             cfg.APIKey,
		timeout:            cfg.EffectiveTimeout(),
		client:             cloneNoRedirectClient(baseClient),
		approveConfidence:  map[Tier]float64{TierSmall: small, TierOther: other, TierUnverified: unverified},
		denyConfidence:     cfg.EffectiveDenyConfidence(),
		injectionThreshold: cfg.EffectiveInjectionThreshold(),
		instructions:       DefaultDecisionInstructions,
		injectionQuestion:  DefaultInjectionInstructions,
		mode:               cfg.EffectiveReasoningMode(),
		reasoningEndpoint:  cfg.EffectiveReasoningEndpoint(),
		reasoningModel:     cfg.EffectiveReasoningModel(),
		effort:             cfg.EffectiveReasoningEffort(),
		prompt:             DefaultReasoningPrompt,
	}
	if f := cfg.FastCheck; f != nil {
		if f.Instructions != "" {
			d.instructions = strings.TrimSpace(f.Instructions)
		}
		if f.InjectionInstructions != "" {
			d.injectionQuestion = strings.TrimSpace(f.InjectionInstructions)
		}
	}
	if r := cfg.Reasoning; r != nil && r.Prompt != "" {
		d.prompt = strings.TrimSpace(r.Prompt)
	}
	return d, nil
}

func cloneNoRedirectClient(base *http.Client) *http.Client {
	var c http.Client
	if base != nil {
		c = *base
	}
	// Never follow HTTP redirects with an Authorization bearer header.
	c.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &c
}

func withTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		timeout = config.DefaultDeciderTimeout
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= timeout {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, timeout)
}

func classifyTransportErr(ctx context.Context, err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return &CallError{Kind: ErrKindTimeout, Err: err}
	}
	return &CallError{Kind: ErrKindTransport, Err: err}
}

// validateAndMatchModel checks that raw is a well-formed model name and
// satisfies the configured model policy or one of acceptModels. A missing or
// malformed model returns ErrKindInvalidResponse; a well-formed model that does
// not match returns the sanitized model along with ErrKindModelMismatch.
func validateAndMatchModel(raw, configured string, acceptModels []string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s != raw || !utf8.ValidString(s) || len(s) > maxModelBytes || grantval.ContainsDisallowedRune(s) {
		return "", &CallError{Kind: ErrKindInvalidResponse}
	}
	if modelMatchesPolicy(configured, s) {
		return s, nil
	}
	for _, allowed := range acceptModels {
		if modelMatchesPolicy(allowed, s) {
			return s, nil
		}
	}
	return s, &CallError{Kind: ErrKindModelMismatch, Model: s}
}

// modelMatchesPolicy implements the explicit answering-model matching policy:
//  1. Exact match (actual == pattern).
//  2. Dated snapshot suffix: "<pattern>-YYYY-MM-DD" or "<pattern>-YYYYMMDD".
//  3. Dotted version under a versioned family: "<pattern>.<digits[.digits...]>"
//     when pattern ends in a numeric version segment (e.g., "luna-1" -> "luna-1.14.0",
//     never "luna-10.0").
//  4. "-latest" alias: "<family>-latest" matches "<family>-<version>" or
//     "<family>-<date>" (e.g., "luna-latest" -> "luna-1.14.0" or "luna-2026-12-01",
//     never sibling suffixes like "luna-latest-mini" or "luna-mini").
//
// Sibling models such as "gpt-5" -> "gpt-5-mini" never match.
func modelMatchesPolicy(pattern, actual string) bool {
	if pattern == "" || actual == "" {
		return false
	}
	if actual == pattern {
		return true
	}
	if rest, ok := strings.CutPrefix(actual, pattern+"-"); ok && isDateSnapshotSuffix(rest) {
		return true
	}
	if rest, ok := strings.CutPrefix(actual, pattern+"."); ok && endsWithVersionSegment(pattern) && isDottedNumericVersion(rest) {
		return true
	}
	if family, ok := strings.CutSuffix(pattern, "-latest"); ok && family != "" {
		if rest, ok := strings.CutPrefix(actual, family+"-"); ok {
			if isDateSnapshotSuffix(rest) || isVersionSuffix(rest) {
				return true
			}
		}
	}
	return false
}

func isASCIIAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// isDateSnapshotSuffix matches YYYYMMDD or YYYY-MM-DD.
func isDateSnapshotSuffix(s string) bool {
	if len(s) == 8 {
		return isASCIIAllDigits(s)
	}
	if len(s) == 10 && s[4] == '-' && s[7] == '-' {
		return isASCIIAllDigits(s[0:4]) && isASCIIAllDigits(s[5:7]) && isASCIIAllDigits(s[8:10])
	}
	return false
}

// isDottedNumericVersion matches "<digits>(.<digits>)*" (e.g., "14.0", "0", "1.2.3").
func isDottedNumericVersion(s string) bool {
	if s == "" {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if !isASCIIAllDigits(part) {
			return false
		}
	}
	return true
}

// isVersionSuffix matches a version token such as "1.14.0", "1", or "v1.14.0".
func isVersionSuffix(s string) bool {
	if len(s) > 1 && s[0] == 'v' {
		s = s[1:]
	}
	return isDottedNumericVersion(s)
}

// endsWithVersionSegment reports whether pattern ends in a hyphen-separated
// numeric version segment (e.g., "luna-1", "luna-1.14", "luna-v1").
func endsWithVersionSegment(pattern string) bool {
	idx := strings.LastIndexByte(pattern, '-')
	if idx < 0 || idx+1 >= len(pattern) {
		return false
	}
	return isVersionSuffix(pattern[idx+1:])
}

func setAuthHeader(req *http.Request, key secret.String) {
	req.Header.Set("Authorization", "Bearer "+key.Reveal())
	req.Header.Set("Content-Type", "application/json")
}
