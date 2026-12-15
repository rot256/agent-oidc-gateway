package credservice

import (
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/termtext"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// PairAdvice says what an agent can do about a pair it lacks.
type PairAdvice struct {
	// Refused is set when Bxtion policy would refuse a request for the
	// pair: no rule approves it automatically and no approver may approve it.
	Refused bool
	// RequiresIntent is set when the pair is reachable only through an
	// approvers: auto rule (no standing access, no approval-free rule, no
	// human approver) and the session has no live approved intent covering it.
	RequiresIntent bool
	// MaxRedemptions is the redemption budget to request a raw secret
	// with: zero (no budget) unless only access entries that configure
	// max-redemptions would grant it, then one of their caps.
	MaxRedemptions int
	// Alternative is an allowed pair that serves the same purpose when the
	// pair is refused, such as a branch under the agent's own prefix or the
	// same raw secret with a redemption budget. It is the zero Pair when
	// there is none.
	Alternative grants.Pair
	// AlternativeMaxRedemptions is the redemption budget to request
	// Alternative with; zero for anything but a raw secret.
	AlternativeMaxRedemptions int
	// AlternativeStanding is set when standing access covers Alternative:
	// the agent uses it without gw add.
	AlternativeStanding bool
}

// HasAlternative reports whether a names an allowed alternative pair.
func (a PairAdvice) HasAlternative() bool { return a.Alternative.Permission != "" }

// NeedFor returns the wire form of a missing pair with the policy advice
// for it: the pair to `gw add`, or, when policy refuses it, that the agent
// must ask the human and the allowed alternative if there is one. A raw
// secret is named with the redemption budget the configured rule needs.
func NeedFor(pair grants.Pair, advice PairAdvice) GrantNeed {
	need := GrantNeed{
		Permission:     pair.Permission,
		Target:         pair.Target.String(),
		Refused:        advice.Refused,
		RequiresIntent: advice.RequiresIntent,
		MaxRedemptions: advice.MaxRedemptions,
	}
	if advice.Refused && advice.HasAlternative() {
		alt := advice.Alternative
		need.Alternative = &GrantNeed{
			Permission:     alt.Permission,
			Target:         alt.Target.String(),
			MaxRedemptions: advice.AlternativeMaxRedemptions,
			Standing:       advice.AlternativeStanding,
		}
	}
	return need
}

// AdviceText says what to do about n, for Bxtion messages shown to the
// agent: the gw add command, or, when policy refuses the pair, to ask the
// human and the allowed alternative if there is one.
func (n GrantNeed) AdviceText() string {
	if !n.Refused {
		if n.RequiresIntent {
			return "submit an intent with bx intent \"...\" first, then " + grantval.FormatRequestHint([]grantval.HintPair{n.hintPair()})
		}
		return grantval.FormatRequestHint([]grantval.HintPair{n.hintPair()})
	}
	msg := "Bxtion policy does not allow it: ask the human"
	if alt := n.Alternative; alt != nil {
		msg += ", or use " + termtext.EscapeDisplayName(alt.Permission+"="+alt.Target) + " instead (" + alt.useText() + ")"
	}
	return msg
}

// useText says how to get the allowed alternative n: nothing to add for
// standing access, otherwise its gw add command.
func (n GrantNeed) useText() string {
	if n.Standing {
		return standingUseText
	}
	return grantval.FormatRequestHint([]grantval.HintPair{n.hintPair()})
}

// standingUseText says that a pair is standing access, usable at once.
const standingUseText = "standing access: no bx add needed"

func (n GrantNeed) hintPair() grantval.HintPair {
	return grantval.HintPair{Permission: n.Permission, Target: n.Target, SourceIP: n.SourceIP, MaxRedemptions: n.MaxRedemptions}
}

// Needs returns the wire form of every pair e names, with its advice.
func (e *MissingGrantError) Needs() []GrantNeed {
	pairs := e.MissingPairs()
	needs := make([]GrantNeed, len(pairs))
	for i, p := range pairs {
		needs[i] = NeedFor(p, e.AdviceFor(i))
	}
	return needs
}

// adviseLocked returns the advice for one pair the principal lacks under
// the current config. Callers hold c.mu.
func (c *memoryCore) adviseLocked(p agentpki.SealedPrincipal, pair grants.Pair) PairAdvice {
	terms := config.ApprovalPair{Pair: pair, AgentName: p.Name(), BranchPrefix: p.BranchPrefix(), Client: p.Client()}
	var advice PairAdvice
	if pair.Permission == secretpolicy.PermTokenRaw && c.cfg != nil {
		budget, ok := rawBudget(c.cfg, terms)
		advice = PairAdvice{Refused: !ok, MaxRedemptions: budget}
		terms.MaxRedemptions = budget
	} else {
		advice = advisePair(c.cfg, terms)
	}
	if !advice.Refused && c.cfg != nil && isAutoOnlyTerms(c.cfg, terms) && !c.hasLiveIntentForPairLocked(p.ID(), terms, c.now().UTC()) {
		advice.RequiresIntent = true
	}
	return advice
}

func isAutoOnlyTerms(cfg *config.Config, terms config.ApprovalPair) bool {
	if _, ok := cfg.StandingAccess(terms); ok {
		return false
	}
	if cfg.IsAutoApproved(terms) || cfg.HasApprover([]config.ApprovalPair{terms}) {
		return false
	}
	return cfg.HasAutoPolicy(terms)
}

func (c *memoryCore) hasLiveIntentForPairLocked(principalID string, terms config.ApprovalPair, now time.Time) bool {
	s := c.active[principalID]
	if s == nil || len(s.intentOrder) == 0 {
		return false
	}
	for _, id := range s.intentOrder {
		it := s.intents[id]
		if !it.isLive(now) || !intentCoversPair(it.scope, terms.Pair) {
			continue
		}
		if _, ok := c.autoPolicyForIntentLocked(it, terms); ok {
			return true
		}
	}
	return false
}

// rawBudget returns the redemption budget a request for the raw secret in
// terms needs under cfg, preferring the path that approves it at once:
// zero when a path takes a request without a budget, otherwise the
// max-redemptions of the access entry on that path that would grant it
// (the largest when several would). ok is false when policy refuses every
// budget.
func rawBudget(cfg *config.Config, terms config.ApprovalPair) (budget int, ok bool) {
	for _, path := range []struct {
		approvalFree bool
		admits       func(config.ApprovalPair) bool
	}{
		{true, cfg.IsAutoApproved},
		{false, func(t config.ApprovalPair) bool {
			return cfg.HasApprover([]config.ApprovalPair{t}) || cfg.HasAutoPolicy(t)
		}},
	} {
		for _, n := range append([]int{0}, cfg.RawRedemptionCaps(terms, path.approvalFree)...) {
			terms.MaxRedemptions = n
			if path.admits(terms) {
				return n, true
			}
		}
	}
	return 0, false
}

// refusedLocked reports whether policy refuses the principal a request for
// permission on target. Callers hold c.mu.
func (c *memoryCore) refusedLocked(p agentpki.SealedPrincipal, permission, target string) bool {
	pair, err := grants.ParsePair(permission, target, nil)
	return err == nil && c.adviseLocked(p, pair).Refused
}

// hetznerMarksLocked returns what policy allows the principal on the
// Hetzner project: the permissions it refuses on the whole project, in
// hetznerpolicy.ProjectPermissions order, and the narrower grants a rule on
// any access path allows (label-restricted targets for a permission
// refused on the whole project, with only the project's scope label keys,
// and DNS zones or records). Callers hold c.mu.
func (c *memoryCore) hetznerMarksLocked(p agentpki.SealedPrincipal, project string) (refused, allowed []string) {
	for _, perm := range hetznerpolicy.ProjectPermissions() {
		if c.refusedLocked(p, perm, project) {
			refused = append(refused, perm)
		}
	}
	for _, rule := range c.cfg.PolicyRules(p.Client()) {
		if !hetznerpolicy.IsRulePermission(rule.Permission) {
			continue
		}
		for _, grant := range rule.ProjectRule.GrantsOn(rule.Permission, rule.Target, project, c.catalog.HetznerProjects[project]) {
			perm, target, _ := strings.Cut(grant, "=")
			if target == project || perm != hetznerpolicy.PermHCloudDNS && !slices.Contains(refused, perm) {
				continue
			}
			allowed = append(allowed, grant)
		}
	}
	slices.Sort(allowed)
	return refused, slices.Compact(allowed)
}

// awsAllowedTargetsLocked returns, sorted, the resource-restricted targets
// of template that a rule on any access path names and policy allows the
// principal. Callers hold c.mu.
func (c *memoryCore) awsAllowedTargetsLocked(p agentpki.SealedPrincipal, template string) []string {
	var out []string
	for _, rule := range c.cfg.PolicyRules(p.Client()) {
		if !aws.IsPermission(rule.Permission) {
			continue
		}
		t, err := aws.ParseTarget(rule.Target)
		if err != nil || t.Template != template || t.Resource == "" || c.refusedLocked(p, aws.Permission, t.String()) {
			continue
		}
		out = append(out, t.String())
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// needLocked returns the wire form of a pair the principal lacks, with
// policy advice. Callers hold c.mu.
func (c *memoryCore) needLocked(p agentpki.SealedPrincipal, pair grants.Pair) GrantNeed {
	return NeedFor(pair, c.adviseLocked(p, pair))
}

// AdviseSession returns the policy advice for a pair the agent of the live
// session sessionID lacks, or no advice when the session is gone.
func (m *Manager) AdviseSession(sessionID string, pair grants.Pair) PairAdvice {
	c, err := m.getCore()
	if err != nil {
		return PairAdvice{}
	}
	c.mu.Lock()
	defer c.unlock()
	s := c.sessionsByID[sessionID]
	if s == nil {
		return PairAdvice{}
	}
	return c.adviseLocked(s.principal, pair)
}

// missingGrantLocked builds the MissingGrantError for pairs the session
// lacks, with policy advice for each. Callers hold c.mu.
func (c *memoryCore) missingGrantLocked(s *sessionState, pairs []grants.Pair) *MissingGrantError {
	return c.principalMissingGrantLocked(s.principal, pairs)
}

// principalMissingGrantLocked builds the MissingGrantError for pairs the
// principal lacks, with policy advice for each. Callers hold c.mu.
func (c *memoryCore) principalMissingGrantLocked(principal agentpki.SealedPrincipal, pairs []grants.Pair) *MissingGrantError {
	e := &MissingGrantError{Pair: pairs[0], Pairs: pairs, Advice: make([]PairAdvice, len(pairs))}
	for i, p := range pairs {
		e.Advice[i] = c.adviseLocked(principal, p)
	}
	return e
}

// advisePair reports whether policy refuses a request with terms and, if it
// does, an allowed alternative: the same raw secret with the budget a
// configured rule admits, or a branch under the agent's own prefix for
// Contents write on another branch of the same repository.
func advisePair(cfg *config.Config, terms config.ApprovalPair) PairAdvice {
	if cfg == nil || requestable(cfg, terms) {
		return PairAdvice{}
	}
	advice := PairAdvice{Refused: true}
	pair := terms.Pair
	if pair.Permission == secretpolicy.PermTokenRaw {
		if budget, ok := rawBudget(cfg, terms); ok && budget != terms.MaxRedemptions {
			advice.Alternative, advice.AlternativeMaxRedemptions = pair, budget
		}
		return advice
	}
	if alt, ok := ownBranchPair(pair, terms.BranchPrefix); ok {
		own := terms
		own.Pair = alt
		if requestable(cfg, own) {
			advice.Alternative = alt
			_, advice.AlternativeStanding = cfg.StandingAccess(own)
		}
	}
	return advice
}

// requestable reports whether the agent can have terms: by standing access,
// at once by an approval-free rule, by some approver, or by an automatic
// decision policy.
func requestable(cfg *config.Config, terms config.ApprovalPair) bool {
	if _, ok := cfg.StandingAccess(terms); ok {
		return true
	}
	return cfg.IsAutoApproved(terms) || cfg.HasApprover([]config.ApprovalPair{terms}) || cfg.HasAutoPolicy(terms)
}

// ownBranchPair returns Contents write on the agent's own branches of the
// repository pair names, if pair is Contents write on a branch outside them.
func ownBranchPair(pair grants.Pair, prefix agentpki.BranchPrefix) (grants.Pair, bool) {
	t := pair.Target
	if pair.Permission != githubpolicy.PermContentsWrite || t.Kind != grants.TargetRepoBranch || prefix.IsZero() ||
		strings.HasPrefix(t.Branch, prefix.String()) {
		return grants.Pair{}, false
	}
	return grants.Pair{
		Permission: pair.Permission,
		Target: grants.Target{
			Kind:        grants.TargetRepoBranch,
			Owner:       t.Owner,
			Repo:        t.Repo,
			Branch:      prefix.String() + "*",
			AllowDelete: t.AllowDelete,
		},
	}, true
}

// MissingGrantMessage formats Bxtion's stderr line for a pair an agent
// lacks on an SSH channel (git push or fetch, box exec, signing): the exact
// gw add command, or, when policy refuses the pair, that the agent must ask
// the human and the allowed alternative if there is one.
func MissingGrantMessage(pair grants.Pair, advice PairAdvice) string {
	msg := errcode.AccessDeniedMissingPrefix + termtext.EscapeDisplayName(pair.String())
	switch {
	case !advice.Refused && advice.RequiresIntent:
		return msg + "; submit an intent with bx intent \"...\" first, then " + pair.RequestHint()
	case !advice.Refused:
		return msg + "; " + pair.RequestHint()
	case advice.HasAlternative():
		alt := advice.Alternative
		use := alt.RequestHint()
		if advice.AlternativeStanding {
			use = standingUseText
		}
		return msg + "; " + errcode.PolicyRefusedText + ": ask the human, or use " +
			termtext.EscapeDisplayName(alt.String()) + " instead (" + use + ")"
	default:
		return msg + "; " + errcode.PolicyRefusedText + ": ask the human"
	}
}

// WithoutAlternatives returns a copy of e naming no alternative pairs, for
// pairs whose target the operation fixes (such as the base branch of a
// merge), where an allowed pair on another target would not serve.
func (e *MissingGrantError) WithoutAlternatives() *MissingGrantError {
	pairs := e.MissingPairs()
	out := &MissingGrantError{Pair: e.Pair, Pairs: slices.Clone(pairs), Advice: make([]PairAdvice, len(pairs))}
	for i := range pairs {
		a := e.AdviceFor(i)
		out.Advice[i] = PairAdvice{Refused: a.Refused, MaxRedemptions: a.MaxRedemptions}
	}
	return out
}

// WithRepoSpelling returns a copy of e with every pair and alternative
// naming the repository as the agent wrote it, for errors shown back to the
// agent.
func (e *MissingGrantError) WithRepoSpelling(owner, repo string) *MissingGrantError {
	pairs := e.MissingPairs()
	out := &MissingGrantError{Pairs: make([]grants.Pair, len(pairs)), Advice: make([]PairAdvice, len(pairs))}
	for i, p := range pairs {
		out.Pairs[i], out.Advice[i] = WithRepoSpelling(p, e.AdviceFor(i), owner, repo)
	}
	out.Pair = out.Pairs[0]
	return out
}

// WithRepoSpelling returns pair and advice with the repository spelled as
// the agent wrote it, for messages shown back to the agent.
func WithRepoSpelling(pair grants.Pair, advice PairAdvice, owner, repo string) (grants.Pair, PairAdvice) {
	pair.Target.Owner, pair.Target.Repo = owner, repo
	if advice.HasAlternative() {
		advice.Alternative.Target.Owner, advice.Alternative.Target.Repo = owner, repo
	}
	return pair, advice
}
