package credservice

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// ErrCloudflareMint indicates the gateway could not create the Cloudflare
// token for a granted cloudflare:<scope> pair. Only that pair is dropped from
// its grant; the grant's other pairs stay.
var ErrCloudflareMint = errors.New("cloudflare token could not be created")

// PairFailure is a pair that was approved but could not be issued.
type PairFailure struct {
	Pair   grants.Pair
	Reason string
}

// cloudflareJob is a Cloudflare token to mint once c.mu is released.
type cloudflareJob struct {
	grant *grantState
	pair  grants.Pair
	ctx   context.Context
	end   time.Time
	token string   // the gwt_ token issued for the pair
	hash  [32]byte // its record in tokensByHash
}

func newCloudflare(cfg *config.Config, log *auditlog.Logger, opts []cloudflare.Option) *cloudflare.Manager {
	if cfg.Cloudflare == nil {
		return nil
	}
	opts = append([]cloudflare.Option{cloudflare.WithInstance(cfg.Instance)}, opts...)
	m, err := cloudflare.New(cfg.Cloudflare, log, opts...)
	if err != nil {
		log.Error("cloudflare_disabled", "error", err.Error())
		return nil
	}
	m.Start()
	return m
}

func cloudflareScope(p grants.Pair) string {
	return strings.TrimPrefix(p.Permission, cloudflare.PermissionPrefix)
}

// checkCloudflarePairs refuses Cloudflare pairs whose scope is disabled or
// does not fit the target, before anything is granted.
func (c *memoryCore) checkCloudflarePairs(ctx context.Context, pairs []grants.Pair) error {
	for _, p := range pairs {
		if p.Target.Kind != grants.TargetCloudflare {
			continue
		}
		if c.cf == nil {
			return fmt.Errorf("%s: cloudflare is not configured", p)
		}
		if err := c.cf.CheckTarget(ctx, cloudflareScope(p), p.Target.Cloudflare); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	return nil
}

// issueCloudflareTokenLocked binds a new gwt_ token to a granted Cloudflare
// pair and returns the mint job to run after unlocking.
func (c *memoryCore) issueCloudflareTokenLocked(g *grantState, p grants.Pair) (IssuedToken, cloudflareJob, error) {
	if c.cf == nil {
		return IssuedToken{}, cloudflareJob{}, fmt.Errorf("%w for %s: cloudflare is not configured", ErrCloudflareMint, p)
	}
	tok, err := c.mintGrantTokenLocked(g, p)
	if err != nil {
		return IssuedToken{}, cloudflareJob{}, err
	}
	hash := g.tokenHashes[len(g.tokenHashes)-1]
	rec := c.tokensByHash[hash]
	rec.cloudflare = p
	rec.secretName = p.String()
	rec.destination = c.cf.Origin()
	tok.Secret, tok.Destination = rec.secretName, rec.destination
	return tok, cloudflareJob{grant: g, pair: p, ctx: g.ctx, end: g.expiresAt, token: tok.Token, hash: hash}, nil
}

// runCloudflareJobs mints the Cloudflare tokens behind freshly issued gwt_
// tokens. A pair whose token cannot be created (after retries of transient
// errors) is dropped from its grant, its gwt_ token is withdrawn, and it is
// reported as a failure with a gateway-written reason. Other pairs, in the
// same grant or not, are unaffected.
func (c *memoryCore) runCloudflareJobs(ctx context.Context, jobs []cloudflareJob) []PairFailure {
	var failures []PairFailure
	for _, j := range jobs {
		_, err := c.cf.Token(ctx, j.ctx, j.grant.id, cloudflareScope(j.pair), j.pair.Target.Cloudflare, j.end)
		if err == nil {
			continue
		}
		reason := "the grant ended"
		var cfErr *cloudflare.Error
		if errors.As(err, &cfErr) {
			reason = cfErr.Error()
		}
		c.mu.Lock()
		c.dropCloudflarePairLocked(j)
		c.mu.Unlock()
		failures = append(failures, PairFailure{Pair: j.pair, Reason: reason})
	}
	return failures
}

// dropCloudflarePairLocked withdraws a failed pair from its grant. A grant
// left without pairs is revoked.
func (c *memoryCore) dropCloudflarePairLocked(j cloudflareJob) {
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
		"session", g.sessionID, "grant", g.id, "pair", j.pair.String(), "reason", "cloudflare_mint_failed")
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
func withoutFailed(tokens []IssuedToken, jobs []cloudflareJob, failures []PairFailure) []IssuedToken {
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
	return fmt.Errorf("%w (%s); request the pair again", ErrCloudflareMint, strings.Join(parts, "; "))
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

func (c *memoryCore) cloudflareCapabilities(res *CapabilitiesResult) {
	if c.cf == nil {
		return
	}
	res.Cloudflare = c.cf.Capability()
	for _, s := range res.Cloudflare.Scopes {
		desc := s.Description
		if desc == "" {
			desc = "Cloudflare API access through a token the gateway mints for this scope"
		}
		res.Permissions = append(res.Permissions, PermissionCapability{
			Permission:   cloudflare.PermissionPrefix + s.Name,
			Description:  desc,
			TargetFormat: `zone name (e.g. example.com) or "account", depending on the scope`,
		})
	}
}
