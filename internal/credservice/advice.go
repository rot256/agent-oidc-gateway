package credservice

import (
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/termtext"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// PairAdvice says what an agent can do about a pair it lacks.
type PairAdvice struct {
	// Refused is set when gateway policy would refuse a request for the
	// pair: no rule approves it automatically and no approver may approve it.
	Refused bool
	// Alternative is an allowed pair that serves the same purpose when the
	// pair is refused, such as a branch under the agent's own prefix. It is
	// the zero Pair when there is none.
	Alternative grants.Pair
}

// HasAlternative reports whether a names an allowed alternative pair.
func (a PairAdvice) HasAlternative() bool { return a.Alternative.Permission != "" }

// adviseLocked returns the advice for one missing pair of the session's
// identity under the current config. Callers hold c.mu.
func (c *memoryCore) adviseLocked(s *sessionState, pair grants.Pair) PairAdvice {
	return advisePair(c.cfg, pair, s.principal.Name(), s.principal.BranchPrefix())
}

// missingGrantLocked builds the MissingGrantError for pairs the session
// lacks, with policy advice for each. Callers hold c.mu.
func (c *memoryCore) missingGrantLocked(s *sessionState, pairs []grants.Pair) *MissingGrantError {
	e := &MissingGrantError{Pair: pairs[0], Pairs: pairs, Advice: make([]PairAdvice, len(pairs))}
	for i, p := range pairs {
		e.Advice[i] = c.adviseLocked(s, p)
	}
	return e
}

// advisePair reports whether policy refuses pair for the named agent and,
// if it does, an allowed alternative. The only alternative the gateway can
// derive is a branch under the agent's own prefix for Contents write on
// another branch of the same repository.
func advisePair(cfg *config.Config, pair grants.Pair, agentName string, prefix agentpki.BranchPrefix) PairAdvice {
	if cfg == nil || requestable(cfg, pair, agentName, prefix) {
		return PairAdvice{}
	}
	advice := PairAdvice{Refused: true}
	if alt, ok := ownBranchPair(pair, prefix); ok && requestable(cfg, alt, agentName, prefix) {
		advice.Alternative = alt
	}
	return advice
}

// requestable reports whether a request for pair could be granted, either
// at once by an approval-free rule or by some approver. A raw secret is
// judged with the smallest budget, which every budgeted rule admits.
func requestable(cfg *config.Config, pair grants.Pair, agentName string, prefix agentpki.BranchPrefix) bool {
	terms := config.ApprovalPair{Pair: pair, BranchPrefix: prefix, AgentName: agentName}
	if pair.Permission == secretpolicy.PermTokenRaw {
		terms.MaxRedemptions = 1
	}
	return cfg.IsAutoApproved(terms) || cfg.HasApprover([]config.ApprovalPair{terms})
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

// MissingGrantMessage formats the gateway's stderr line for a pair an agent
// lacks on an SSH channel (git push or fetch, box exec, signing): the exact
// gw add command, or, when policy refuses the pair, that the agent must ask
// the human and the allowed alternative if there is one.
func MissingGrantMessage(pair grants.Pair, advice PairAdvice) string {
	msg := "gateway: access denied: missing " + termtext.EscapeDisplayName(pair.String())
	switch {
	case !advice.Refused:
		return msg + "; " + pair.RequestHint()
	case advice.HasAlternative():
		alt := advice.Alternative
		return msg + "; gateway policy does not allow it: ask the human, or use " +
			termtext.EscapeDisplayName(alt.String()) + " instead (" + alt.RequestHint() + ")"
	default:
		return msg + "; gateway policy does not allow it: ask the human"
	}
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
