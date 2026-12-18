package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// AutoFallback identifies what happens when an automatic decider does not
// approve a request.
type AutoFallback string

// SlowCheckMode selects which requests a decider's slow check decides.
type SlowCheckMode string

const (
	// DefaultOpenAIEndpoint is the fast check's endpoint when endpoint: is omitted.
	DefaultOpenAIEndpoint = "https://api.openai.com/v1/decisions"
	// DefaultOpenAISlowCheckEndpoint is the slow check's endpoint when
	// slow-check.endpoint: is omitted.
	DefaultOpenAISlowCheckEndpoint = "https://api.openai.com/v1/responses"

	// DefaultDeciderSmallConfidence, DefaultDeciderOtherConfidence and
	// DefaultDeciderUnverifiedConfidence are the confidences at which the fast
	// check approves on its own, by the tier Baxter puts a request in: a read
	// or small write on targets the task names, any other operation on
	// targets the task names, and a request one of Baxter's checks raised a
	// doubt about.
	DefaultDeciderSmallConfidence      = 0.0
	DefaultDeciderOtherConfidence      = 0.4
	DefaultDeciderUnverifiedConfidence = 0.8
	// DefaultDeciderDenyConfidence is the confidence at which a "deny" from
	// the fast check refuses a request without asking the slow check.
	DefaultDeciderDenyConfidence = 0.6
	// DefaultDeciderInjectionThreshold is the probability of the fast check's
	// injection question at which a request is refused and logged.
	DefaultDeciderInjectionThreshold = 0.5
	// SlowCheckNever leaves the decision to the fast check: it approves at
	// the confidence of the request's tier and refuses everything else.
	SlowCheckNever SlowCheckMode = "never"
	// SlowCheckUnsure asks the slow check about the requests the fast
	// check neither approved nor confidently refused.
	SlowCheckUnsure SlowCheckMode = "unsure"
	// SlowCheckAlways asks the slow check about every request the fast
	// check did not refuse. The fast check never approves on its own.
	SlowCheckAlways SlowCheckMode = "always"

	// DefaultDeciderSlowCheckEffort is the reasoning effort of the slow check.
	DefaultDeciderSlowCheckEffort = "medium"

	// DefaultDeciderTimeout is the per-call HTTP timeout when timeout: is unset.
	DefaultDeciderTimeout = 30 * time.Second
	// MaxDeciderTimeout bounds a configured decider HTTP timeout.
	MaxDeciderTimeout = 120 * time.Second

	// DefaultDeciderMaxCallsPerMinute is the default per-intent decider call
	// rate limit when max-calls-per-minute: is omitted.
	DefaultDeciderMaxCallsPerMinute = 20
	// MaxDeciderCallsPerMinute bounds a configured per-intent decider rate limit.
	MaxDeciderCallsPerMinute = 1000

	// DeciderCacheIntent keeps cached approval/denial decisions for the
	// lifetime of the approved intent (the default when unset).
	DeciderCacheIntent = "intent"
	// MaxDeciderCacheTTL bounds an explicit duration on approval-cache or
	// denial-cache.
	MaxDeciderCacheTTL = 365 * 24 * time.Hour

	// AutoFallbackEscalate escalates non-approved auto decisions to human
	// approval when a human approver is configured for the rule.
	AutoFallbackEscalate AutoFallback = "escalate"
	// AutoFallbackRefuse refuses the request immediately when an auto
	// decision does not approve.
	AutoFallbackRefuse AutoFallback = "refuse"

	maxDeciderNameLength   = 64
	maxDeciderModelLength  = 128
	maxDeciderAcceptModels = 32
	// maxDeciderPromptBytes bounds each overridden prompt text.
	maxDeciderPromptBytes = 16 << 10
	maxDeciderEffortBytes = 16
)

// DeciderCacheTTL configures how long cached approval or denial decisions live
// under an intent: either for the intent's lifetime ("intent", the default) or
// for an explicit positive duration up to MaxDeciderCacheTTL.
type DeciderCacheTTL struct {
	IntentLifetime bool
	Duration       time.Duration
}

// String returns "intent" or the configured duration string.
func (c DeciderCacheTTL) String() string {
	if c.IntentLifetime {
		return DeciderCacheIntent
	}
	return c.Duration.String()
}

// UnmarshalYAML parses "intent" or a duration scalar (e.g. "30s", "10m", "2h").
func (c *DeciderCacheTTL) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode || value.Tag == "!!null" {
		return cfgval.Check("invalid decider cache TTL", fmt.Errorf("%w: cache TTL must be %q or a duration string", ErrInvalidDecider, DeciderCacheIntent))
	}
	raw := strings.TrimSpace(value.Value)
	if raw == "" {
		return cfgval.Check("invalid decider cache TTL", fmt.Errorf("%w: cache TTL must be %q or a duration string", ErrInvalidDecider, DeciderCacheIntent))
	}
	if raw == DeciderCacheIntent {
		*c = DeciderCacheTTL{IntentLifetime: true}
		return nil
	}
	var d Duration
	if err := d.UnmarshalYAML(value); err != nil {
		return cfgval.Check("invalid decider cache TTL", fmt.Errorf("%w: %v", ErrInvalidDecider, err))
	}
	*c = DeciderCacheTTL{Duration: d.Std()}
	return nil
}

// DeciderConfig configures one named automatic decider under top-level
// `deciders:`. It asks an OpenAI model. The fast check asks a small model two questions in one call:
// whether the approved intent covers the request, and whether the request
// tries to steer the decision. By default it decides alone. The slow check
// is an optional second opinion from the model with reasoning, for the
// requests the fast check is unsure about or for all of them.
type DeciderConfig struct {
	AcceptModels      []string          `yaml:"accept-models,omitempty"`
	APIKey            secret.String     `yaml:"api-key"`
	Timeout           *Duration         `yaml:"timeout,omitempty"`
	MaxCallsPerMinute *int              `yaml:"max-calls-per-minute,omitempty"`
	ApprovalCache     *DeciderCacheTTL  `yaml:"approval-cache,omitempty"`
	DenialCache       *DeciderCacheTTL  `yaml:"denial-cache,omitempty"`
	FastCheck         *DeciderFastCheck `yaml:"fast-check,omitempty"`
	SlowCheck         *DeciderSlowCheck `yaml:"slow-check,omitempty"`
}

// DeciderFastCheck configures a decider's fast check. Everything but the
// model has a default.
type DeciderFastCheck struct {
	// Model is the model asked through the Decisions API. It is required.
	Model string `yaml:"model"`
	// Endpoint is the Decisions API endpoint.
	Endpoint string `yaml:"endpoint,omitempty"`
	// ApproveConfidence is the confidence the fast check needs to approve
	// on its own, per tier.
	ApproveConfidence *DeciderApproveConfidence `yaml:"approve-confidence,omitempty"`
	// DenyConfidence is the confidence in (0, 1] at which a "deny" refuses
	// the request without asking the slow check.
	DenyConfidence *float64 `yaml:"deny-confidence,omitempty"`
	// InjectionThreshold is the probability in (0, 1] of the injection
	// question at which the request is refused and logged as a warning.
	InjectionThreshold *float64 `yaml:"injection-threshold,omitempty"`
	// Instructions replaces the instructions of the decision question.
	Instructions string `yaml:"instructions,omitempty"`
	// InjectionInstructions replaces the instructions of the injection question.
	InjectionInstructions string `yaml:"injection-instructions,omitempty"`
}

// DeciderApproveConfidence holds the confidence in [0, 1] at which the fast
// check approves on its own, per tier. Confidence is the probability of
// "approve" minus the probability of "deny", so 0 approves whenever the
// model leans to approve.
type DeciderApproveConfidence struct {
	// Small applies to reads and small writes (comments, opening an issue
	// or pull request, rerunning CI) on targets the intent names.
	Small *float64 `yaml:"small,omitempty"`
	// Other applies to every other operation on targets the intent names.
	Other *float64 `yaml:"other,omitempty"`
	// Unverified applies when one of Baxter's checks raised a doubt: a name
	// the intent does not contain, or one that can be confused with another.
	Unverified *float64 `yaml:"unverified,omitempty"`
}

// DeciderSlowCheck configures a decider's slow check. It is off unless When
// says otherwise, and needs a model of its own when it is on.
type DeciderSlowCheck struct {
	// When selects the requests the slow check decides: never (the
	// default), unsure or always.
	When SlowCheckMode `yaml:"when,omitempty"`
	// Endpoint is the Responses API endpoint.
	Endpoint string `yaml:"endpoint,omitempty"`
	// Model is the model asked through the Responses API. It is required
	// when the slow check is on. Answers are matched against it and the
	// decider's accept-models.
	Model string `yaml:"model,omitempty"`
	// Effort is the reasoning effort passed to the model.
	Effort string `yaml:"effort,omitempty"`
	// Prompt replaces the rules the model is given. Baxter appends the
	// request and the answer format.
	Prompt string `yaml:"prompt,omitempty"`
}

// FastCheckModel returns fast-check.model.
func (d DeciderConfig) FastCheckModel() string {
	if d.FastCheck == nil {
		return ""
	}
	return d.FastCheck.Model
}

// EffectiveFastCheckEndpoint returns fast-check.endpoint or its default.
func (d DeciderConfig) EffectiveFastCheckEndpoint() string {
	if d.FastCheck != nil && d.FastCheck.Endpoint != "" {
		return d.FastCheck.Endpoint
	}
	return DefaultOpenAIEndpoint
}

// EffectiveApproveConfidence returns the confidence at which the fast check
// approves on its own in each tier, with defaults filled in.
func (d DeciderConfig) EffectiveApproveConfidence() (small, other, unverified float64) {
	small, other, unverified = DefaultDeciderSmallConfidence, DefaultDeciderOtherConfidence, DefaultDeciderUnverifiedConfidence
	if d.FastCheck == nil || d.FastCheck.ApproveConfidence == nil {
		return small, other, unverified
	}
	a := d.FastCheck.ApproveConfidence
	if a.Small != nil {
		small = *a.Small
	}
	if a.Other != nil {
		other = *a.Other
	}
	if a.Unverified != nil {
		unverified = *a.Unverified
	}
	return small, other, unverified
}

// EffectiveDenyConfidence returns fast-check.deny-confidence or its default.
func (d DeciderConfig) EffectiveDenyConfidence() float64 {
	if d.FastCheck != nil && d.FastCheck.DenyConfidence != nil {
		return *d.FastCheck.DenyConfidence
	}
	return DefaultDeciderDenyConfidence
}

// EffectiveInjectionThreshold returns fast-check.injection-threshold or its default.
func (d DeciderConfig) EffectiveInjectionThreshold() float64 {
	if d.FastCheck != nil && d.FastCheck.InjectionThreshold != nil {
		return *d.FastCheck.InjectionThreshold
	}
	return DefaultDeciderInjectionThreshold
}

// EffectiveSlowCheckMode returns slow-check.when or SlowCheckNever.
func (d DeciderConfig) EffectiveSlowCheckMode() SlowCheckMode {
	if d.SlowCheck != nil && d.SlowCheck.When != "" {
		return d.SlowCheck.When
	}
	return SlowCheckNever
}

// EffectiveSlowCheckEndpoint returns the slow check's endpoint.
func (d DeciderConfig) EffectiveSlowCheckEndpoint() string {
	if d.SlowCheck != nil && d.SlowCheck.Endpoint != "" {
		return d.SlowCheck.Endpoint
	}
	return DefaultOpenAISlowCheckEndpoint
}

// SlowCheckModel returns slow-check.model.
func (d DeciderConfig) SlowCheckModel() string {
	if d.SlowCheck == nil {
		return ""
	}
	return d.SlowCheck.Model
}

// EffectiveSlowCheckEffort returns slow-check.effort or its default.
func (d DeciderConfig) EffectiveSlowCheckEffort() string {
	if d.SlowCheck != nil && d.SlowCheck.Effort != "" {
		return d.SlowCheck.Effort
	}
	return DefaultDeciderSlowCheckEffort
}

// exactFloat renders v so that two different values never render the same.
func exactFloat(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// checksFingerprint is a canonical rendering of everything that shapes a
// decision besides the model: which checks run, their thresholds and any
// overridden prompt. Decisions cached under one value are not reused under
// another.
func (d DeciderConfig) checksFingerprint() string {
	var instructions, injection, prompt string
	if d.FastCheck != nil {
		instructions, injection = d.FastCheck.Instructions, d.FastCheck.InjectionInstructions
	}
	if d.SlowCheck != nil {
		prompt = d.SlowCheck.Prompt
	}
	texts := sha256.Sum256([]byte(fmt.Sprintf("%q|%q|%q", instructions, injection, prompt)))
	small, other, unverified := d.EffectiveApproveConfidence()
	return fmt.Sprintf("%s|%s|%s|%s|%s|%q|%q|%q|%q|%x",
		exactFloat(small), exactFloat(other), exactFloat(unverified), exactFloat(d.EffectiveDenyConfidence()), exactFloat(d.EffectiveInjectionThreshold()), d.EffectiveSlowCheckMode(),
		d.EffectiveSlowCheckEndpoint(), d.SlowCheckModel(), d.EffectiveSlowCheckEffort(), texts)
}

// EffectiveTimeout returns the configured timeout or DefaultDeciderTimeout.
func (d DeciderConfig) EffectiveTimeout() time.Duration {
	if d.Timeout != nil {
		return d.Timeout.Std()
	}
	return DefaultDeciderTimeout
}

// EffectiveMaxCallsPerMinute returns the configured per-intent call limit per
// minute or DefaultDeciderMaxCallsPerMinute.
func (d DeciderConfig) EffectiveMaxCallsPerMinute() int {
	if d.MaxCallsPerMinute != nil {
		return *d.MaxCallsPerMinute
	}
	return DefaultDeciderMaxCallsPerMinute
}

// EffectiveApprovalCache returns the configured approval cache TTL or intent
// lifetime by default.
func (d DeciderConfig) EffectiveApprovalCache() DeciderCacheTTL {
	if d.ApprovalCache != nil {
		return *d.ApprovalCache
	}
	return DeciderCacheTTL{IntentLifetime: true}
}

// EffectiveDenialCache returns the configured denial cache TTL or intent
// lifetime by default.
func (d DeciderConfig) EffectiveDenialCache() DeciderCacheTTL {
	if d.DenialCache != nil {
		return *d.DenialCache
	}
	return DeciderCacheTTL{IntentLifetime: true}
}

// EqualConfig reports whether two DeciderConfigs have identical effective settings.
func (d DeciderConfig) EqualConfig(other DeciderConfig) bool {
	return d.EffectiveFastCheckEndpoint() == other.EffectiveFastCheckEndpoint() &&
		d.checksFingerprint() == other.checksFingerprint() &&
		d.FastCheckModel() == other.FastCheckModel() &&
		slices.Equal(d.AcceptModels, other.AcceptModels) &&
		d.APIKey.Equal(other.APIKey) &&
		d.EffectiveTimeout() == other.EffectiveTimeout() &&
		d.EffectiveMaxCallsPerMinute() == other.EffectiveMaxCallsPerMinute() &&
		d.EffectiveApprovalCache() == other.EffectiveApprovalCache() &&
		d.EffectiveDenialCache() == other.EffectiveDenialCache()
}

// DeciderReason classifies why a `deciders:` entry failed validation.
type DeciderReason string

const (
	DeciderInvalidName          DeciderReason = "invalid_name"
	DeciderInvalidEndpoint      DeciderReason = "invalid_endpoint"
	DeciderMissingModel         DeciderReason = "missing_model"
	DeciderInvalidModel         DeciderReason = "invalid_model"
	DeciderInvalidAcceptModels  DeciderReason = "invalid_accept_models"
	DeciderMissingAPIKey        DeciderReason = "missing_api_key"
	DeciderInvalidTimeout       DeciderReason = "invalid_timeout"
	DeciderInvalidRateLimit     DeciderReason = "invalid_rate_limit"
	DeciderInvalidApprovalCache DeciderReason = "invalid_approval_cache"
	DeciderInvalidDenialCache   DeciderReason = "invalid_denial_cache"
	DeciderInvalidThreshold     DeciderReason = "invalid_threshold"
	// DeciderInvalidApproveConfidence differs from DeciderInvalidThreshold in
	// allowing 0.
	DeciderInvalidApproveConfidence DeciderReason = "invalid_approve_confidence"
	DeciderInvalidPrompt            DeciderReason = "invalid_prompt"
	DeciderInvalidEffort            DeciderReason = "invalid_effort"
	DeciderInvalidSlowCheckMode     DeciderReason = "invalid_slow_check_mode"
)

// ErrInvalidDecider is unwrapped by all *DeciderError failures.
var ErrInvalidDecider = errors.New("invalid decider configuration")

// DeciderError describes a typed `deciders:` configuration validation failure.
type DeciderError struct {
	Reason DeciderReason
	Name   string
	// Field is the offending key below the decider, for the reasons that
	// several keys share.
	Field string
}

func (e *DeciderError) Error() string {
	switch e.Reason {
	case DeciderInvalidName:
		return fmt.Sprintf("config: invalid decider name %q: use lowercase letters, digits and single hyphens, at most %d characters", e.Name, maxDeciderNameLength)
	case DeciderInvalidEndpoint:
		return fmt.Sprintf("config: deciders.%s.%s must be an https:// URL without userinfo, query, or fragment", e.Name, e.Field)
	case DeciderInvalidThreshold:
		return fmt.Sprintf("config: deciders.%s.%s must be > 0 and <= 1", e.Name, e.Field)
	case DeciderInvalidApproveConfidence:
		return fmt.Sprintf("config: deciders.%s.%s must be >= 0 and <= 1", e.Name, e.Field)
	case DeciderInvalidPrompt:
		return fmt.Sprintf("config: deciders.%s.%s must be non-empty plain text without control characters, at most %d bytes", e.Name, e.Field, maxDeciderPromptBytes)
	case DeciderInvalidSlowCheckMode:
		return fmt.Sprintf("config: deciders.%s.slow-check.when must be %q, %q or %q", e.Name, SlowCheckNever, SlowCheckUnsure, SlowCheckAlways)
	case DeciderInvalidEffort:
		return fmt.Sprintf("config: deciders.%s.slow-check.effort must be one lowercase word, at most %d bytes", e.Name, maxDeciderEffortBytes)
	case DeciderMissingModel:
		return fmt.Sprintf("config: deciders.%s.%s is required", e.Name, e.Field)
	case DeciderInvalidModel:
		return fmt.Sprintf("config: deciders.%s.%s must be a single line of plain text, at most %d bytes", e.Name, e.Field, maxDeciderModelLength)
	case DeciderInvalidAcceptModels:
		return fmt.Sprintf("config: deciders.%s.accept-models entries must be unique single-line model names (at most %d entries, %d bytes each)", e.Name, maxDeciderAcceptModels, maxDeciderModelLength)
	case DeciderMissingAPIKey:
		return fmt.Sprintf("config: deciders.%s.api-key is required", e.Name)
	case DeciderInvalidTimeout:
		return fmt.Sprintf("config: deciders.%s.timeout must be > 0 and <= %s", e.Name, MaxDeciderTimeout)
	case DeciderInvalidRateLimit:
		return fmt.Sprintf("config: deciders.%s.max-calls-per-minute must be > 0 and <= %d", e.Name, MaxDeciderCallsPerMinute)
	case DeciderInvalidApprovalCache:
		return fmt.Sprintf("config: deciders.%s.approval-cache must be %q or a duration > 0 and <= %s", e.Name, DeciderCacheIntent, MaxDeciderCacheTTL)
	case DeciderInvalidDenialCache:
		return fmt.Sprintf("config: deciders.%s.denial-cache must be %q or a duration > 0 and <= %s", e.Name, DeciderCacheIntent, MaxDeciderCacheTTL)
	default:
		return ErrInvalidDecider.Error()
	}
}

func (e *DeciderError) Unwrap() error { return ErrInvalidDecider }

func validateDeciderEndpoint(raw string) bool {
	if !utf8.ValidString(raw) || raw != strings.TrimSpace(raw) || grantval.ContainsDisallowedRune(raw) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}

func (c *Config) validateDeciders() error {
	if len(c.Deciders) == 0 {
		return nil
	}
	names := make([]string, 0, len(c.Deciders))
	for name := range c.Deciders {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if len(name) > maxDeciderNameLength || !reKebabName.MatchString(name) {
			err := &DeciderError{Reason: DeciderInvalidName, Name: name}
			return cfgval.Check(err.Error(), err)
		}
		d := c.Deciders[name]
		if d.FastCheckModel() == "" {
			err := &DeciderError{Reason: DeciderMissingModel, Name: name, Field: "fast-check.model"}
			return cfgval.Check(err.Error(), err)
		}
		if len(d.AcceptModels) > maxDeciderAcceptModels {
			err := &DeciderError{Reason: DeciderInvalidAcceptModels, Name: name}
			return cfgval.Check(err.Error(), err)
		}
		seenAccept := make(map[string]struct{}, len(d.AcceptModels))
		for _, am := range d.AcceptModels {
			trimmed := strings.TrimSpace(am)
			if trimmed == "" || trimmed != am || len(trimmed) > maxDeciderModelLength || grantval.ContainsDisallowedRune(trimmed) {
				err := &DeciderError{Reason: DeciderInvalidAcceptModels, Name: name}
				return cfgval.Check(err.Error(), err)
			}
			if _, dup := seenAccept[trimmed]; dup {
				err := &DeciderError{Reason: DeciderInvalidAcceptModels, Name: name}
				return cfgval.Check(err.Error(), err)
			}
			seenAccept[trimmed] = struct{}{}
		}
		if strings.TrimSpace(d.APIKey.Reveal()) == "" {
			err := &DeciderError{Reason: DeciderMissingAPIKey, Name: name}
			return cfgval.Check(err.Error(), err)
		}
		if d.Timeout != nil {
			t := d.Timeout.Std()
			if t <= 0 || t > MaxDeciderTimeout {
				err := &DeciderError{Reason: DeciderInvalidTimeout, Name: name}
				return cfgval.Check(err.Error(), err)
			}
		}
		if d.MaxCallsPerMinute != nil {
			n := *d.MaxCallsPerMinute
			if n <= 0 || n > MaxDeciderCallsPerMinute {
				err := &DeciderError{Reason: DeciderInvalidRateLimit, Name: name}
				return cfgval.Check(err.Error(), err)
			}
		}
		if d.ApprovalCache != nil && !d.ApprovalCache.IntentLifetime {
			if d.ApprovalCache.Duration <= 0 || d.ApprovalCache.Duration > MaxDeciderCacheTTL {
				err := &DeciderError{Reason: DeciderInvalidApprovalCache, Name: name}
				return cfgval.Check(err.Error(), err)
			}
		}
		if d.DenialCache != nil && !d.DenialCache.IntentLifetime {
			if d.DenialCache.Duration <= 0 || d.DenialCache.Duration > MaxDeciderCacheTTL {
				err := &DeciderError{Reason: DeciderInvalidDenialCache, Name: name}
				return cfgval.Check(err.Error(), err)
			}
		}
		if err := validateDeciderChecks(name, d); err != nil {
			return cfgval.Check(err.Error(), err)
		}
	}
	return nil
}

// validDeciderThreshold reports whether v is a usable probability or
// confidence threshold: in (0, 1].
func validDeciderThreshold(v float64) bool {
	return v > 0 && v <= 1
}

// validDeciderPrompt reports whether an overridden prompt text is plain text
// of bounded size. Line breaks and tabs are allowed; other control, format
// and private-use characters are not.
func validDeciderPrompt(text string) bool {
	if strings.TrimSpace(text) == "" || len(text) > maxDeciderPromptBytes || !utf8.ValidString(text) {
		return false
	}
	for _, r := range text {
		if r == '\n' || r == '\t' {
			continue
		}
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cs, r) || unicode.Is(unicode.Co, r) {
			return false
		}
	}
	return true
}

// validDeciderModel reports whether model is a non-empty single line of
// plain text of bounded size.
func validDeciderModel(model string) bool {
	return model != "" && model == strings.TrimSpace(model) && len(model) <= maxDeciderModelLength && !grantval.ContainsDisallowedRune(model)
}

func validDeciderEffort(effort string) bool {
	if effort == "" || len(effort) > maxDeciderEffortBytes {
		return false
	}
	for i := 0; i < len(effort); i++ {
		if effort[i] < 'a' || effort[i] > 'z' {
			return false
		}
	}
	return true
}

func validateDeciderChecks(name string, d DeciderConfig) *DeciderError {
	if f := d.FastCheck; f != nil {
		if f.Endpoint != "" && !validateDeciderEndpoint(f.Endpoint) {
			return &DeciderError{Reason: DeciderInvalidEndpoint, Name: name, Field: "fast-check.endpoint"}
		}
		if !validDeciderModel(f.Model) {
			return &DeciderError{Reason: DeciderInvalidModel, Name: name, Field: "fast-check.model"}
		}
		if a := f.ApproveConfidence; a != nil {
			for _, tier := range []struct {
				key   string
				value *float64
			}{{"small", a.Small}, {"other", a.Other}, {"unverified", a.Unverified}} {
				if tier.value != nil && !(*tier.value >= 0 && *tier.value <= 1) {
					return &DeciderError{Reason: DeciderInvalidApproveConfidence, Name: name, Field: "fast-check.approve-confidence." + tier.key}
				}
			}
		}
		if f.DenyConfidence != nil && !validDeciderThreshold(*f.DenyConfidence) {
			return &DeciderError{Reason: DeciderInvalidThreshold, Name: name, Field: "fast-check.deny-confidence"}
		}
		if f.InjectionThreshold != nil && !validDeciderThreshold(*f.InjectionThreshold) {
			return &DeciderError{Reason: DeciderInvalidThreshold, Name: name, Field: "fast-check.injection-threshold"}
		}
		if f.Instructions != "" && !validDeciderPrompt(f.Instructions) {
			return &DeciderError{Reason: DeciderInvalidPrompt, Name: name, Field: "fast-check.instructions"}
		}
		if f.InjectionInstructions != "" && !validDeciderPrompt(f.InjectionInstructions) {
			return &DeciderError{Reason: DeciderInvalidPrompt, Name: name, Field: "fast-check.injection-instructions"}
		}
	}
	if r := d.SlowCheck; r != nil {
		switch r.When {
		case "", SlowCheckNever, SlowCheckUnsure, SlowCheckAlways:
		default:
			return &DeciderError{Reason: DeciderInvalidSlowCheckMode, Name: name}
		}
		if r.When != "" && r.When != SlowCheckNever && r.Model == "" {
			return &DeciderError{Reason: DeciderMissingModel, Name: name, Field: "slow-check.model"}
		}
		if r.Endpoint != "" && !validateDeciderEndpoint(r.Endpoint) {
			return &DeciderError{Reason: DeciderInvalidEndpoint, Name: name, Field: "slow-check.endpoint"}
		}
		if r.Model != "" && !validDeciderModel(r.Model) {
			return &DeciderError{Reason: DeciderInvalidModel, Name: name, Field: "slow-check.model"}
		}
		if r.Effort != "" && !validDeciderEffort(r.Effort) {
			return &DeciderError{Reason: DeciderInvalidEffort, Name: name}
		}
		if r.Prompt != "" && !validDeciderPrompt(r.Prompt) {
			return &DeciderError{Reason: DeciderInvalidPrompt, Name: name, Field: "slow-check.prompt"}
		}
	}
	return nil
}

// AutoPolicy describes the effective automatic-decision policy for a matching
// access entry.
type AutoPolicy struct {
	Group   string
	Rule    string
	Decider string
	// MinConfidence is the rule's auto-min-confidence, or 0 when the rule
	// leaves the threshold to the decider. A set value is a floor under the
	// decider's own thresholds.
	MinConfidence     float64
	Fallback          AutoFallback
	MaxCallsPerMinute int
	ApprovalCache     DeciderCacheTTL
	DenialCache       DeciderCacheTTL
}

func (c *Config) approverCoversAutoEntry(entry *AccessEntry, username string, groups []string) bool {
	if entry == nil || !entry.Auto || username == "" {
		return false
	}
	if len(entry.Principals) > 0 {
		return MatchesPrincipals(entry.Principals, username, groups)
	}
	return c.HasBuiltinPermission(BuiltinPermRevoke, username, groups)
}

func (c *Config) hasAnyRevokePrincipal() bool {
	if entry := c.Access[BuiltinPermRevoke]; entry != nil && !entry.None && len(entry.Principals) > 0 {
		return true
	}
	for _, p := range c.groupPaths() {
		if p.entry.None || len(p.entry.Principals) == 0 {
			continue
		}
		for _, r := range c.rulesForGroup(p.group) {
			if r.Permission == BuiltinPermRevoke {
				return true
			}
		}
	}
	return false
}

// HasAutoPolicy reports whether any access mapping with approvers containing
// "auto" covers terms.
func (c *Config) HasAutoPolicy(terms ApprovalPair) bool {
	if !c.intentsAllowed() {
		return false
	}
	for _, p := range c.clientPaths(terms.Client) {
		if p.entry.Auto && c.matchesAccess(p, terms) {
			return true
		}
	}
	return false
}

// AutoPolicyForApprover returns the first matching automatic-decision policy
// for terms that the intent's approver (username, groups) is authorized to
// activate.
func (c *Config) AutoPolicyForApprover(terms ApprovalPair, username string, groups []string) (AutoPolicy, bool) {
	if !c.intentsAllowed() {
		return AutoPolicy{}, false
	}
	for _, p := range c.clientPaths(terms.Client) {
		if !p.entry.Auto || !c.approverCoversAutoEntry(p.entry, username, groups) || !c.matchesAccess(p, terms) {
			continue
		}
		deciderName, ok := c.resolveDeciderName(p.entry)
		if !ok {
			continue
		}
		dCfg := c.Deciders[deciderName]
		var matchedRule string
		for _, r := range c.rulesForGroup(p.group) {
			if c.ruleMatches(r, terms) {
				matchedRule = r.Raw
				break
			}
		}
		if matchedRule == "" {
			continue
		}
		var minConf float64
		if p.entry.AutoMinConfidence != nil {
			minConf = *p.entry.AutoMinConfidence
		}
		fallback := p.entry.AutoFallback
		if fallback == "" {
			fallback = AutoFallbackEscalate
		}
		return AutoPolicy{
			Group:             p.group,
			Rule:              matchedRule,
			Decider:           deciderName,
			MinConfidence:     minConf,
			Fallback:          fallback,
			MaxCallsPerMinute: dCfg.EffectiveMaxCallsPerMinute(),
			ApprovalCache:     dCfg.EffectiveApprovalCache(),
			DenialCache:       dCfg.EffectiveDenialCache(),
		}, true
	}
	return AutoPolicy{}, false
}

// configuredNamesDigest digests the configured names a decider compares a
// request's names with: AWS roles, secrets, boxes with their accounts, and
// Hetzner projects. A decision depends on them, since a new name can make an
// old one ambiguous.
func (c *Config) configuredNamesDigest() string {
	h := sha256.New()
	write := func(kind string, names []string) {
		slices.Sort(names)
		fmt.Fprintf(h, "%s%q", kind, names)
	}
	write("roles", slices.Collect(maps.Keys(c.AWS.Templates)))
	write("secrets", slices.Collect(maps.Keys(c.Secrets)))
	write("projects", slices.Collect(maps.Keys(c.Hetzner.Projects)))
	boxes := slices.Sorted(maps.Keys(c.Boxes))
	for _, box := range boxes {
		write("box:"+box, slices.Collect(maps.Keys(c.Boxes[box].Accounts)))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// AutoRuleFingerprint returns a canonical fingerprint of the matching auto
// policy and ceiling rules for (terms, username, groups), or "" when none
// match. Used to invalidate cached decisions on config reload whenever the
// rule ceiling or decider configuration for a pair changes.
func (c *Config) AutoRuleFingerprint(terms ApprovalPair, username string, groups []string) string {
	if !c.intentsAllowed() {
		return ""
	}
	var parts []string
	names := c.configuredNamesDigest()
	for _, p := range c.clientPaths(terms.Client) {
		if !p.entry.Auto || !c.approverCoversAutoEntry(p.entry, username, groups) || !c.matchesAccess(p, terms) {
			continue
		}
		deciderName, ok := c.resolveDeciderName(p.entry)
		if !ok {
			continue
		}
		dCfg := c.Deciders[deciderName]
		var minConf float64
		if p.entry.AutoMinConfidence != nil {
			minConf = *p.entry.AutoMinConfidence
		}
		fallback := p.entry.AutoFallback
		if fallback == "" {
			fallback = AutoFallbackEscalate
		}
		for _, r := range c.rulesForGroup(p.group) {
			if c.ruleMatches(r, terms) {
				parts = append(parts, fmt.Sprintf("%q|%q|%q|%q|%q|%q|%s|%q|%q|%q|%s|%s",
					p.group, r.Raw, deciderName, dCfg.EffectiveFastCheckEndpoint(), dCfg.FastCheckModel(), strings.Join(dCfg.AcceptModels, ","), exactFloat(minConf), fallback, dCfg.EffectiveApprovalCache().String(), dCfg.EffectiveDenialCache().String(), dCfg.checksFingerprint(), names))
			}
		}
	}
	if len(parts) == 0 {
		return ""
	}
	slices.Sort(parts)
	return strings.Join(parts, "\n")
}

// AutoCeiling returns the sorted, deduplicated credential rules covered by
// "auto" access mappings for client.
func (c *Config) AutoCeiling(client string) []RuleSummary {
	if !c.intentsAllowed() {
		return nil
	}
	return c.autoCeiling(client, func(*AccessEntry) bool { return true })
}

// AutoCeilingForApprover returns the sorted, deduplicated credential rules
// covered by "auto" access mappings for client that (username, groups) is
// authorized to activate by approving an intent.
func (c *Config) AutoCeilingForApprover(client, username string, groups []string) []RuleSummary {
	if !c.intentsAllowed() {
		return nil
	}
	return c.autoCeiling(client, func(entry *AccessEntry) bool {
		return c.approverCoversAutoEntry(entry, username, groups)
	})
}

func (c *Config) autoCeiling(client string, admit func(*AccessEntry) bool) []RuleSummary {
	var out []RuleSummary
	for _, p := range c.clientPaths(client) {
		if !p.entry.Auto || !admit(p.entry) {
			continue
		}
		for _, r := range c.rulesForGroup(p.group) {
			out = append(out, RuleSummary{Permission: r.Permission, Target: r.Target})
		}
	}
	slices.SortFunc(out, func(a, b RuleSummary) int {
		if n := strings.Compare(a.Permission, b.Permission); n != 0 {
			return n
		}
		return strings.Compare(a.Target, b.Target)
	})
	return slices.Compact(out)
}

// CanApproveIntent reports whether (username, groups) is authorized to approve
// an intent for agents enrolled under client.
func (c *Config) CanApproveIntent(username string, groups []string, client string) bool {
	return len(c.AutoCeilingForApprover(client, username, groups)) > 0
}

// HasIntentApprover reports whether at least one human operator can approve an
// intent for agents enrolled under client.
func (c *Config) HasIntentApprover(client string) bool {
	if !c.intentsAllowed() {
		return false
	}
	hasRevoke := c.hasAnyRevokePrincipal()
	for _, p := range c.clientPaths(client) {
		if !p.entry.Auto {
			continue
		}
		if len(p.entry.Principals) > 0 || hasRevoke {
			return true
		}
	}
	return false
}

// HasApproverForIntentAndPairs reports whether one user could approve both an
// intent for client and every pair in pairs together.
func (c *Config) HasApproverForIntentAndPairs(client string, pairs []ApprovalPair) bool {
	if !c.intentsAllowed() {
		return false
	}
	intentNames := make(map[string]bool)
	intentGroupAccess := false
	addPrincipals := func(principals []string) {
		for _, principal := range principals {
			if name, ok := strings.CutPrefix(principal, "user:"); ok {
				intentNames[name] = true
			} else if strings.HasPrefix(principal, "idp:") {
				intentGroupAccess = true
			}
		}
	}
	for _, p := range c.clientPaths(client) {
		if !p.entry.Auto {
			continue
		}
		if len(p.entry.Principals) > 0 {
			addPrincipals(p.entry.Principals)
		} else if rev := c.Access[BuiltinPermRevoke]; rev != nil {
			addPrincipals(rev.Principals)
		}
	}
	if !intentGroupAccess && len(intentNames) == 0 {
		return false
	}
	if len(pairs) == 0 {
		return true
	}
	var candidates map[string]bool
	if !intentGroupAccess {
		candidates = intentNames
	}
	for _, terms := range pairs {
		names := make(map[string]bool)
		groupAccess := false
		for _, p := range c.groupPaths() {
			entry := p.entry
			if !c.matchesAccess(p, terms) {
				continue
			}
			if entry.None {
				if terms.Pair.Permission == secretpolicy.PermTokenRaw {
					continue
				}
				groupAccess = true
				break
			}
			for _, principal := range entry.Principals {
				if name, ok := strings.CutPrefix(principal, "user:"); ok {
					names[name] = true
				} else if strings.HasPrefix(principal, "idp:") {
					groupAccess = true
				}
			}
		}
		if groupAccess {
			continue
		}
		if candidates == nil {
			candidates = names
		} else {
			for name := range candidates {
				if !names[name] {
					delete(candidates, name)
				}
			}
		}
		if len(candidates) == 0 {
			return false
		}
	}
	return true
}

// AutoGrantStillAllowed reports whether an auto-issued grant for terms remains
// within the auto policy ceiling of the intent's approver.
func (c *Config) AutoGrantStillAllowed(terms ApprovalPair, approverUser string, approverGroups []string) bool {
	_, ok := c.AutoPolicyForApprover(terms, approverUser, approverGroups)
	return ok
}

// AutoCanAdmitGitPush reports whether any auto rule activated by
// (username, groups) for client permits github:contents:write on owner/repo
// (whether repo-wide, branch-scoped, or tag-scoped). Used only to admit an SSH
// receive-pack stream before the pushed ref list is parsed; actual per-ref
// authorization runs against each concrete branch/tag target afterwards.
func (c *Config) AutoCanAdmitGitPush(client, owner, repo, username string, groups []string) bool {
	if !c.intentsAllowed() {
		return false
	}
	slug := strings.ToLower(owner) + "/" + strings.ToLower(repo)
	for _, p := range c.clientPaths(client) {
		if !p.entry.Auto || !c.approverCoversAutoEntry(p.entry, username, groups) {
			continue
		}
		if _, ok := c.resolveDeciderName(p.entry); !ok {
			continue
		}
		for _, r := range c.rulesForGroup(p.group) {
			if r.Permission != githubpolicy.PermContentsWrite || r.Capability != "" {
				continue
			}
			if r.RepoRule.RepoPattern == "" || r.RepoRule.RepoPattern == "*" || grantval.MatchGlobNoSep(r.RepoRule.RepoPattern, slug) {
				return true
			}
		}
	}
	return false
}

// IntersectAutoCeilings returns the subset of currentCfg's auto ceiling rules
// for (client, username, groups) that were also covered by approvedCfg's auto
// ceiling at approval time. This ensures a config reload can only narrow an
// already-approved intent's ceiling and never widen it.
func IntersectAutoCeilings(approvedCfg, currentCfg *Config, client, username string, groups []string) []RuleSummary {
	if approvedCfg == nil || currentCfg == nil {
		return nil
	}
	approvedRules := approvedCfg.AutoCeilingForApprover(client, username, groups)
	currentRules := currentCfg.AutoCeilingForApprover(client, username, groups)
	if len(approvedRules) == 0 || len(currentRules) == 0 {
		return nil
	}
	approvedSet := make(map[RuleSummary]struct{}, len(approvedRules))
	for _, r := range approvedRules {
		approvedSet[r] = struct{}{}
	}
	var out []RuleSummary
	for _, r := range currentRules {
		if _, exact := approvedSet[r]; exact {
			out = append(out, r)
			continue
		}
		// Keep a rule that strictly narrowed a repo/target glob present at approval.
		for _, ar := range approvedRules {
			if ar.Permission == r.Permission && ruleTargetSubsumed(ar.Target, r.Target) {
				out = append(out, r)
				break
			}
		}
	}
	return slices.Compact(out)
}

func ruleTargetSubsumed(broader, narrower string) bool {
	if broader == narrower {
		return true
	}
	if broader == "" || narrower == "" {
		return false
	}
	if broader == "*" {
		return true
	}
	bRepo, bRef, bHasRef := strings.Cut(broader, "@")
	nRepo, nRef, nHasRef := strings.Cut(narrower, "@")
	if !strings.Contains(nRepo, "*") && !strings.Contains(nRef, "*") {
		if bHasRef != nHasRef && bHasRef {
			return false
		}
		if bRepo == "*" || grantval.MatchGlobNoSep(strings.ToLower(bRepo), strings.ToLower(nRepo)) {
			if !bHasRef {
				return true
			}
			if bRef == nRef {
				return true
			}
			if strings.HasSuffix(bRef, "*") && strings.HasPrefix(nRef, strings.TrimSuffix(bRef, "*")) {
				return true
			}
		}
	}
	return false
}

func (c *Config) intentsAllowed() bool { return c.Intents == nil || *c.Intents }
