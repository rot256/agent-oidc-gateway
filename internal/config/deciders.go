package config

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

const (
	// DeciderKindJev selects the Jev (SystemOne) HTTP decision API.
	DeciderKindJev = "jev"
	// DeciderKindOpenAI selects an OpenAI-compatible chat completions API
	// with structured JSON schema output.
	DeciderKindOpenAI = "openai"

	// DefaultJevEndpoint is used when a Jev decider omits endpoint:.
	DefaultJevEndpoint = "https://api.typesafe.ai/v1/systemone"
	// DefaultOpenAIEndpoint is used when an OpenAI decider omits endpoint:.
	DefaultOpenAIEndpoint = "https://api.openai.com/v1/chat/completions"

	// DefaultDeciderTimeout is the per-call HTTP timeout when timeout: is unset.
	DefaultDeciderTimeout = 30 * time.Second
	// MaxDeciderTimeout bounds a configured decider HTTP timeout.
	MaxDeciderTimeout = 120 * time.Second

	// DefaultDeciderMaxCallsPerMinute is the default per-intent decider call
	// rate limit when max-calls-per-minute: is omitted.
	DefaultDeciderMaxCallsPerMinute = 20
	// MaxDeciderCallsPerMinute bounds a configured per-intent decider rate limit.
	MaxDeciderCallsPerMinute = 1000

	// DefaultAutoMinConfidence is the default Jev confidence threshold when
	// auto-min-confidence is omitted on an access rule.
	DefaultAutoMinConfidence = 0.8

	// AutoFallbackEscalate escalates non-approved auto decisions to human
	// approval when a human approver is configured for the rule.
	AutoFallbackEscalate = "escalate"
	// AutoFallbackRefuse refuses the request immediately when an auto
	// decision does not approve.
	AutoFallbackRefuse = "refuse"

	maxDeciderNameLength   = 64
	maxDeciderModelLength  = 128
	maxDeciderAcceptModels = 32
)

// DeciderConfig configures one named automatic decider under top-level `deciders:`.
type DeciderConfig struct {
	Kind              string        `yaml:"kind"`
	Endpoint          string        `yaml:"endpoint,omitempty"`
	Model             string        `yaml:"model"`
	AcceptModels      []string      `yaml:"accept-models,omitempty"`
	APIKey            secret.String `yaml:"api-key"`
	Timeout           *Duration     `yaml:"timeout,omitempty"`
	MaxCallsPerMinute *int          `yaml:"max-calls-per-minute,omitempty"`
}

// EffectiveEndpoint returns the configured endpoint or the default for Kind.
func (d DeciderConfig) EffectiveEndpoint() string {
	if s := strings.TrimSpace(d.Endpoint); s != "" {
		return s
	}
	switch d.Kind {
	case DeciderKindJev:
		return DefaultJevEndpoint
	case DeciderKindOpenAI:
		return DefaultOpenAIEndpoint
	default:
		return ""
	}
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

// EqualConfig reports whether two DeciderConfigs have identical effective settings.
func (d DeciderConfig) EqualConfig(other DeciderConfig) bool {
	return d.Kind == other.Kind &&
		d.EffectiveEndpoint() == other.EffectiveEndpoint() &&
		d.Model == other.Model &&
		slices.Equal(d.AcceptModels, other.AcceptModels) &&
		d.APIKey.Equal(other.APIKey) &&
		d.EffectiveTimeout() == other.EffectiveTimeout() &&
		d.EffectiveMaxCallsPerMinute() == other.EffectiveMaxCallsPerMinute()
}

// DeciderReason classifies why a `deciders:` entry failed validation.
type DeciderReason string

const (
	DeciderInvalidName         DeciderReason = "invalid_name"
	DeciderInvalidKind         DeciderReason = "invalid_kind"
	DeciderInvalidEndpoint     DeciderReason = "invalid_endpoint"
	DeciderMissingModel        DeciderReason = "missing_model"
	DeciderInvalidModel        DeciderReason = "invalid_model"
	DeciderInvalidAcceptModels DeciderReason = "invalid_accept_models"
	DeciderMissingAPIKey       DeciderReason = "missing_api_key"
	DeciderInvalidTimeout      DeciderReason = "invalid_timeout"
	DeciderInvalidRateLimit    DeciderReason = "invalid_rate_limit"
)

// ErrInvalidDecider is unwrapped by all *DeciderError failures.
var ErrInvalidDecider = errors.New("invalid decider configuration")

// DeciderError describes a typed `deciders:` configuration validation failure.
type DeciderError struct {
	Reason DeciderReason
	Name   string
}

func (e *DeciderError) Error() string {
	switch e.Reason {
	case DeciderInvalidName:
		return fmt.Sprintf("config: invalid decider name %q: use lowercase letters, digits and single hyphens, at most %d characters", e.Name, maxDeciderNameLength)
	case DeciderInvalidKind:
		return fmt.Sprintf("config: deciders.%s.kind must be %q or %q", e.Name, DeciderKindJev, DeciderKindOpenAI)
	case DeciderInvalidEndpoint:
		return fmt.Sprintf("config: deciders.%s.endpoint must be an https:// URL without userinfo, query, or fragment", e.Name)
	case DeciderMissingModel:
		return fmt.Sprintf("config: deciders.%s.model is required", e.Name)
	case DeciderInvalidModel:
		return fmt.Sprintf("config: deciders.%s.model must be a single line of plain text, at most %d bytes", e.Name, maxDeciderModelLength)
	case DeciderInvalidAcceptModels:
		return fmt.Sprintf("config: deciders.%s.accept-models entries must be unique single-line model names (at most %d entries, %d bytes each)", e.Name, maxDeciderAcceptModels, maxDeciderModelLength)
	case DeciderMissingAPIKey:
		return fmt.Sprintf("config: deciders.%s.api-key is required", e.Name)
	case DeciderInvalidTimeout:
		return fmt.Sprintf("config: deciders.%s.timeout must be > 0 and <= %s", e.Name, MaxDeciderTimeout)
	case DeciderInvalidRateLimit:
		return fmt.Sprintf("config: deciders.%s.max-calls-per-minute must be > 0 and <= %d", e.Name, MaxDeciderCallsPerMinute)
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
		if d.Kind != DeciderKindJev && d.Kind != DeciderKindOpenAI {
			err := &DeciderError{Reason: DeciderInvalidKind, Name: name}
			return cfgval.Check(err.Error(), err)
		}
		if d.Endpoint != "" && !validateDeciderEndpoint(d.Endpoint) {
			err := &DeciderError{Reason: DeciderInvalidEndpoint, Name: name}
			return cfgval.Check(err.Error(), err)
		}
		model := strings.TrimSpace(d.Model)
		if model == "" {
			err := &DeciderError{Reason: DeciderMissingModel, Name: name}
			return cfgval.Check(err.Error(), err)
		}
		if model != d.Model || len(model) > maxDeciderModelLength || grantval.ContainsDisallowedRune(model) {
			err := &DeciderError{Reason: DeciderInvalidModel, Name: name}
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
	}
	return nil
}

// AutoPolicy describes the effective automatic-decision policy for a matching
// access entry.
type AutoPolicy struct {
	Group             string
	Rule              string
	Decider           string
	DeciderKind       string
	MinConfidence     float64
	Fallback          string
	MaxCallsPerMinute int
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
		minConf := 0.0
		if dCfg.Kind == DeciderKindJev {
			minConf = DefaultAutoMinConfidence
			if p.entry.AutoMinConfidence != nil {
				minConf = *p.entry.AutoMinConfidence
			}
		}
		fallback := p.entry.AutoFallback
		if fallback == "" {
			fallback = AutoFallbackEscalate
		}
		return AutoPolicy{
			Group:             p.group,
			Rule:              matchedRule,
			Decider:           deciderName,
			DeciderKind:       dCfg.Kind,
			MinConfidence:     minConf,
			Fallback:          fallback,
			MaxCallsPerMinute: dCfg.EffectiveMaxCallsPerMinute(),
		}, true
	}
	return AutoPolicy{}, false
}

// AutoRuleFingerprint returns a canonical fingerprint of the matching auto
// policy and ceiling rules for (terms, username, groups), or "" when none
// match. Used to invalidate cached decisions on config reload whenever the
// rule ceiling or decider configuration for a pair changes.
func (c *Config) AutoRuleFingerprint(terms ApprovalPair, username string, groups []string) string {
	var parts []string
	for _, p := range c.clientPaths(terms.Client) {
		if !p.entry.Auto || !c.approverCoversAutoEntry(p.entry, username, groups) || !c.matchesAccess(p, terms) {
			continue
		}
		deciderName, ok := c.resolveDeciderName(p.entry)
		if !ok {
			continue
		}
		dCfg := c.Deciders[deciderName]
		minConf := 0.0
		if dCfg.Kind == DeciderKindJev {
			minConf = DefaultAutoMinConfidence
			if p.entry.AutoMinConfidence != nil {
				minConf = *p.entry.AutoMinConfidence
			}
		}
		fallback := p.entry.AutoFallback
		if fallback == "" {
			fallback = AutoFallbackEscalate
		}
		for _, r := range c.rulesForGroup(p.group) {
			if c.ruleMatches(r, terms) {
				parts = append(parts, fmt.Sprintf("%q|%q|%q|%q|%q|%q|%q|%.6f|%q",
					p.group, r.Raw, deciderName, dCfg.Kind, dCfg.EffectiveEndpoint(), dCfg.Model, strings.Join(dCfg.AcceptModels, ","), minConf, fallback))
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
	return c.autoCeiling(client, func(*AccessEntry) bool { return true })
}

// AutoCeilingForApprover returns the sorted, deduplicated credential rules
// covered by "auto" access mappings for client that (username, groups) is
// authorized to activate by approving an intent.
func (c *Config) AutoCeilingForApprover(client, username string, groups []string) []RuleSummary {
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
