package credservice

import (
	"context"
	"slices"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// deferredMint holds a token reservation and the grant values captured under c.mu.
type deferredMint struct {
	cf     *cloudflare.Manager
	grant  *grantState
	pair   grants.Pair
	ctx    context.Context
	end    time.Time
	token  string // the gwt_ token issued for the pair
	record *tokenRecord
	hash   [32]byte
}

// runDeferredMints mints upstream credentials behind freshly issued gwt_
// tokens. A pair whose token cannot be created (after retries of transient
// errors) has its grant revoked and is reported as a failure with a gateway-written
// reason. Other grants are unaffected.
func (c *memoryCore) runDeferredMints(ctx context.Context, jobs []deferredMint) []PairFailure {
	var failures []PairFailure
	for _, j := range jobs {
		_, err := j.cf.TokenForPair(ctx, j.ctx, j.grant.id, j.pair, j.end)
		c.mu.Lock()
		if c.tokensByHash[j.hash] != j.record || j.record.backing[j.grant.id] != j.grant {
			failures = append(failures, PairFailure{Pair: j.pair, Reason: "grant ended"})
		} else if err != nil && j.cf == c.cf && j.ctx == j.grant.ctx {
			c.dropFailedPairLocked(j, cloudflare.MintFailureAuditReason)
			failures = append(failures, PairFailure{Pair: j.pair, Reason: cloudflare.MintFailureReason(err)})
		}
		c.mu.Unlock()
	}
	return failures
}

// dropFailedPairLocked withdraws the failed approval. A previously issued
// resource token retains any other backing grants.
func (c *memoryCore) dropFailedPairLocked(j deferredMint, reason string) {
	g := j.grant
	if g.revoked || c.sessionsByID[g.sessionID] == nil {
		return
	}
	c.log.Warn("grant_pair_dropped",
		"session", g.sessionID, "grant", g.id, "pair", j.pair.String(), "reason", reason)
	if j.record != nil && j.token == "" {
		c.detachTokenLocked(g, j.record, false)
		g.tokens = nil
	}
	c.revokeGrantLocked(g)
	c.log.Warn("grant_revoked", "session", g.sessionID, "grant", g.id, "reason", "no_pairs_left")
}

// describeSurvivingGrantsLocked rebuilds an immediate grant's metadata from
// the grants that survived issuance, so a grant revoked for lack of pairs is
// never reported.
func describeSurvivingGrantsLocked(res *RequestAccessResult, created []*grantState) {
	res.GrantID, res.Lifetime, res.ExpiresAt, res.Refresh = "", "", time.Time{}, true
	for _, g := range created {
		if g.revoked {
			continue
		}
		if res.GrantID == "" {
			res.GrantID, res.Lifetime = g.id, g.lifetime
		}
		if res.Lifetime != g.lifetime {
			res.Lifetime = "mixed"
		}
		res.ExpiresAt = earliestDeadline(res.ExpiresAt, g.expiry())
		res.Refresh = res.Refresh && g.refreshable
	}
	if res.GrantID == "" {
		res.Refresh = false
	}
}

func withoutPairs(pairs []grants.Pair, failures []PairFailure) []grants.Pair {
	return slices.DeleteFunc(slices.Clone(pairs), func(p grants.Pair) bool {
		return slices.ContainsFunc(failures, func(f PairFailure) bool { return f.Pair == p })
	})
}

// withoutFailed filters out the gwt_ tokens of failed pairs.
func withoutFailed(tokens []IssuedToken, jobs []deferredMint, failures []PairFailure) []IssuedToken {
	if len(failures) == 0 {
		return tokens
	}
	drop := make(map[string]bool)
	for _, j := range jobs {
		for _, f := range failures {
			if f.Pair == j.pair {
				drop[j.token] = true
			}
		}
	}
	return slices.DeleteFunc(tokens, func(t IssuedToken) bool { return drop[t.Token] })
}

func failuresError(failures []PairFailure) error {
	parts := make([]string, len(failures))
	for i, f := range failures {
		parts[i] = f.Pair.String() + ": " + f.Reason
	}
	return cloudflare.MintFailuresError(parts)
}
