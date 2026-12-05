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
	cf    *cloudflare.Manager
	grant *grantState
	pair  grants.Pair
	ctx   context.Context
	end   time.Time
	token string   // the gwt_ token issued for the pair
	hash  [32]byte // its record in tokensByHash
}

// issueCloudflareTokenLocked binds a new gwt_ token to a granted Cloudflare
// pair and returns the mint job to run after unlocking.
func (c *memoryCore) issueCloudflareTokenLocked(g *grantState, p grants.Pair) (IssuedToken, deferredMint, error) {
	if c.cf == nil {
		return IssuedToken{}, deferredMint{}, cloudflare.UnconfiguredMintError(p)
	}
	tok, err := c.mintGrantTokenLocked(g, p)
	if err != nil {
		return IssuedToken{}, deferredMint{}, err
	}
	hash := g.tokenHashes[len(g.tokenHashes)-1]
	rec := c.tokensByHash[hash]
	rec.cloudflare = p
	rec.secretName = p.String()
	rec.destination = c.cf.Origin()
	tok.Secret, tok.Destination = rec.secretName, rec.destination
	return tok, deferredMint{cf: c.cf, grant: g, pair: p, ctx: g.ctx, end: g.expiresAt, token: tok.Token, hash: hash}, nil
}

// runDeferredMints mints upstream credentials behind freshly issued gwt_
// tokens. A pair whose token cannot be created (after retries of transient
// errors) is dropped from its grant, its gwt_ token is withdrawn, and it is
// reported as a failure with a gateway-written reason. Other pairs, in the
// same grant or not, are unaffected.
func (c *memoryCore) runDeferredMints(ctx context.Context, jobs []deferredMint) []PairFailure {
	var failures []PairFailure
	for _, j := range jobs {
		_, err := j.cf.TokenForPair(ctx, j.ctx, j.grant.id, j.pair, j.end)
		c.mu.Lock()
		if c.tokensByHash[j.hash] == nil {
			failures = append(failures, PairFailure{Pair: j.pair, Reason: "grant ended"})
		} else if err != nil && j.cf == c.cf && j.ctx == j.grant.ctx {
			c.dropFailedPairLocked(j, cloudflare.MintFailureAuditReason)
			failures = append(failures, PairFailure{Pair: j.pair, Reason: cloudflare.MintFailureReason(err)})
		}
		c.mu.Unlock()
	}
	return failures
}

// dropFailedPairLocked withdraws a failed pair from its grant. A grant
// left without pairs is revoked.
func (c *memoryCore) dropFailedPairLocked(j deferredMint, reason string) {
	g := j.grant
	delete(c.tokensByHash, j.hash)
	g.tokenHashes = slices.DeleteFunc(g.tokenHashes, func(h [32]byte) bool { return h == j.hash })
	if g.revoked {
		return
	}
	s, ok := c.sessionsByID[g.sessionID]
	if !ok {
		return
	}
	c.log.Warn("grant_pair_dropped",
		"session", g.sessionID, "grant", g.id, "pair", j.pair.String(), "reason", reason)
	if len(g.pairs) <= 1 {
		c.revokeGrantLocked(g)
		c.log.Warn("grant_revoked", "session", g.sessionID, "grant", g.id, "reason", "no_pairs_left")
		return
	}
	c.unindexGrantLocked(s, g)
	g.pairs = slices.DeleteFunc(g.pairs, func(p grants.Pair) bool { return p == j.pair })
	c.indexGrantLocked(s, g)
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
		if res.ExpiresAt.IsZero() || g.expiresAt.Before(res.ExpiresAt) {
			res.ExpiresAt = g.expiresAt
		}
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

// extendCloudflareLocked moves the expiry of a refreshed grant's Cloudflare
// tokens to the grant's new access expiry.
func (c *memoryCore) extendCloudflareLocked(g *grantState) {
	if c.cf == nil {
		return
	}
	for _, p := range g.pairs {
		if p.Target.Kind == grants.TargetCloudflare {
			c.cf.Extend(g.id, g.expiresAt)
			return
		}
	}
}
