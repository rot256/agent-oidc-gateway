package credservice

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	routeBearers = "/gw/v1/bearers"
	maxBearers   = 64
)

var (
	errBearerNotFound = errors.New("bearer not found")
	errBearerSelector = errors.New("select an exact backing grant")

	// ErrBearerUpstream reports a failure to prepare a provider credential.
	ErrBearerUpstream = errors.New("upstream credential unavailable")
)

type bearerAudience struct {
	pair    grants.Pair
	project string
}

// Parse the same selectors used by forwarding references. Hetzner selects
// a project, with the backing grant determining the usable API and scope.
func parseBearerAudience(value string) (bearerAudience, bool) {
	kind, target, ok := strings.Cut(value, "/")
	if !ok {
		return bearerAudience{}, false
	}
	switch kind {
	case "hetzner":
		return bearerAudience{project: target}, hetznerpolicy.ValidHetznerProjectName(target)
	case "token":
		pair, err := grants.ParsePair("token:use", target, nil)
		return bearerAudience{pair: pair}, err == nil && pair.Target.Secret != ""
	case "cloudflare":
		scope, name, ok := strings.Cut(target, "@")
		if !ok {
			return bearerAudience{}, false
		}
		pair, err := grants.ParsePair(cloudflare.PermissionPrefix+scope, name, nil)
		return bearerAudience{pair: pair}, err == nil
	default:
		return bearerAudience{}, false
	}
}

type bearerInput struct {
	Audience string `json:"audience"`
	GrantID  string `json:"grant_id,omitempty"`
}

type bearerOutput struct {
	ID        string    `json:"id"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

type derivedBearer struct {
	id        string
	hash      [32]byte
	slot      *sessionState
	grant     *grantState
	audience  bearerAudience
	origin    string
	peer      netip.Addr
	expiresAt time.Time

	ctx    context.Context
	cancel context.CancelFunc
	timer  *time.Timer
}

// A bearer is held in two indexes, both protected by the core lock. Its
// public ID is owner-scoped; the digest is sufficient for transport lookup.
func (c *memoryCore) removeBearerLocked(b *derivedBearer) {
	if b.timer != nil {
		b.timer.Stop()
	}
	delete(c.bearers, b.hash)
	delete(b.slot.bearers, b.id)
	b.cancel()
}

func (c *memoryCore) removeGrantBearersLocked(s *sessionState, g *grantState) {
	for _, b := range s.bearers {
		if b.grant == g {
			c.removeBearerLocked(b)
		}
	}
}

func (c *memoryCore) scheduleBearerExpiryLocked(b *derivedBearer, now time.Time) {
	b.timer = time.AfterFunc(b.expiresAt.Sub(now), func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.bearers[b.hash] != b {
			return
		}
		now := c.now().UTC()
		if now.Before(b.expiresAt) {
			c.scheduleBearerExpiryLocked(b, now)
			return
		}
		c.removeBearerLocked(b)
	})
}

func (c *memoryCore) bearerGrantLocked(s *sessionState, aud bearerAudience, id string) (*grantState, error) {
	var best *grantState
	for _, g := range s.grants {
		if (id != "" && g.id != id) || !c.approvalStillAllowed(c.cfg, g.approval()) {
			continue
		}
		pair := g.pairs[0]
		if aud.project == "" {
			if pair != aud.pair {
				continue
			}
		} else if pair.Target.Project != aud.project || !hetznerpolicy.IsPermission(pair.Permission) || len(g.projectPairs()) == 0 {
			continue
		}
		if best != nil && aud.project != "" && !slices.Equal(best.projectPairs(), g.projectPairs()) {
			return nil, errBearerSelector
		}
		if preferredGrant(g, best) {
			best = g
		}
	}
	return best, nil
}

func (c *memoryCore) issueBearerLocked(ctx context.Context, identity Identity, aud bearerAudience, grantID, id string, hash [32]byte) (*derivedBearer, int, error) {
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, 0, err
	}
	s := c.active[identity.ID()]
	if s == nil || !c.pruneSessionLocked(s, now) {
		return nil, 0, ErrAccessDenied
	}
	g, err := c.bearerGrantLocked(s, aud, grantID)
	if err != nil {
		return nil, 0, err
	}
	if g == nil {
		return nil, 0, ErrAccessDenied
	}
	var origin string
	switch {
	case aud.project != "":
		if _, ok := c.cfg.Hetzner.Projects[aud.project]; !ok {
			return nil, 0, ErrAccessDenied
		}
	case aud.pair.Target.Kind == grants.TargetCloudflare:
		if c.cf == nil || g.cloudflareResource == "" {
			return nil, 0, ErrAccessDenied
		}
		origin = c.cf.Origin()
	default:
		origin = aud.pair.Target.Destination
		if _, ok := secretpolicy.Resolve(c.cfg.Secrets, aud.pair.Target.Secret, origin); !ok {
			return nil, 0, ErrAccessDenied
		}
	}

	var first time.Time
	for _, b := range s.bearers {
		if !now.Before(b.expiresAt) {
			c.removeBearerLocked(b)
		} else {
			first = earliestDeadline(first, b.expiresAt)
		}
	}
	if len(s.bearers) >= maxBearers {
		return nil, max(1, int((first.Sub(now)+time.Second-1)/time.Second)), nil
	}
	if c.bearers[hash] != nil || s.bearers[id] != nil {
		return nil, 0, errors.New("bearer collision")
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	expires := earliestDeadline(now.Add(c.cfg.Lifetimes.EffectiveDerivedTTL()), identity.principal().NotAfter())
	expires = earliestDeadline(expires, earliestDeadline(g.expiry(), s.deadline))
	if !now.Before(expires) {
		return nil, 0, ErrAccessDenied
	}
	b := &derivedBearer{id: id, hash: hash, slot: s, grant: g, audience: aud, origin: origin,
		peer: bearer.PeerIP(ctx), expiresAt: expires}
	b.ctx, b.cancel = context.WithCancel(s.ctx)
	if s.bearers == nil {
		s.bearers = make(map[string]*derivedBearer)
	}
	s.bearers[id], c.bearers[hash] = b, b
	c.scheduleBearerExpiryLocked(b, now)
	return b, 0, nil
}

func (c *memoryCore) serveIssueBearer(w http.ResponseWriter, r *http.Request, identity Identity) int {
	var input bearerInput
	if status := readControlJSON(w, r, &input); status != 0 {
		return status
	}
	aud, ok := parseBearerAudience(input.Audience)
	if !ok || (input.GrantID != "" && !validGrantID(input.GrantID)) {
		return writeControlError(w, http.StatusBadRequest, "invalid_audience", "Specify an exact audience and a grant ID when needed. See /gw/v1/docs/bearers.", nil)
	}
	ctx := bearer.RequestContext(r)
	if !bearer.PeerIP(ctx).IsValid() {
		return writeControlError(w, http.StatusUnauthorized, "invalid_peer", "A TLS transport peer address is required.", nil)
	}
	prefix, size := bearer.ForwardPrefix, 32
	if aud.project != "" {
		prefix, size = bearer.HetznerPrefix, 45
	}
	var raw [45]byte
	if _, err := rand.Read(raw[:size]); err != nil {
		return writeOperationError(w, err)
	}
	token := prefix + base64.RawURLEncoding.EncodeToString(raw[:size])
	id, err := generateRandomID("")
	if err != nil {
		return writeOperationError(w, err)
	}
	c.mu.Lock()
	b, retry, err := c.issueBearerLocked(ctx, identity, aud, input.GrantID, id, sha256.Sum256([]byte(token)))
	c.mu.Unlock()
	switch {
	case errors.Is(err, errBearerSelector):
		return writeControlError(w, http.StatusConflict, "grant_required", "More than one grant applies. Specify the grant ID to use.", nil)
	case errors.Is(err, ErrAccessDenied):
		return writeControlError(w, http.StatusForbidden, "grant_missing", "Request a grant for this exact audience.", nil)
	case err != nil:
		return writeOperationError(w, err)
	case retry > 0:
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		return writeControlError(w, http.StatusTooManyRequests, "bearer_limit", "This identity has 64 live bearers. Wait for one to expire or delete an unused bearer.", nil)
	}
	// The operation committed under the authority lock. Revocation after
	// commit cancels the credential even if its response is still in flight.
	status := jsonResponse(w, http.StatusOK, bearerOutput{ID: id, Token: token, ExpiresAt: b.expiresAt})
	_ = http.NewResponseController(w).Flush()
	c.log.Info("bearer_issued", "bearer_id", id, "grant", b.grant.id, "principal_id", identity.ID())
	return status
}

func validGrantID(id string) bool {
	suffix, ok := strings.CutPrefix(id, "gr_")
	return ok && validHandle(suffix)
}

func (c *memoryCore) deleteBearer(identity Identity, id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return err
	}
	s := c.active[identity.ID()]
	if s == nil || !c.pruneSessionLocked(s, now) {
		return errBearerNotFound
	}
	b := s.bearers[id]
	if b == nil || !now.Before(b.expiresAt) {
		return errBearerNotFound
	}
	c.removeBearerLocked(b)
	return nil
}

func (c *memoryCore) serveDeleteBearer(w http.ResponseWriter, r *http.Request, identity Identity) int {
	id := strings.TrimPrefix(r.URL.Path, routeBearers+"/")
	if !validHandle(id) {
		return writeControlError(w, http.StatusNotFound, "bearer_not_found", "Bearer not found.", nil)
	}
	if err := c.deleteBearer(identity, id); err != nil {
		if errors.Is(err, errBearerNotFound) {
			return writeControlError(w, http.StatusNotFound, "bearer_not_found", "Bearer not found.", nil)
		}
		return writeOperationError(w, err)
	}
	w.WriteHeader(http.StatusNoContent)
	c.log.Info("bearer_deleted", "bearer_id", id, "principal_id", identity.ID())
	return http.StatusNoContent
}

func (c *memoryCore) bearerLiveLocked(b *derivedBearer, now time.Time) bool {
	if b == nil || !now.Before(b.expiresAt) || c.bearers[b.hash] != b {
		return false
	}
	s := b.slot
	return c.active[s.principal.ID()] == s && c.pruneSessionLocked(s, now) &&
		s.grants[b.grant.id] == b.grant && c.approvalStillAllowed(c.cfg, b.grant.approval())
}

func (c *memoryCore) lookupBearerLocked(ctx context.Context, raw string) (*derivedBearer, error) {
	if c.closed {
		return nil, ErrClosed
	}
	b := c.bearers[sha256.Sum256([]byte(raw))]
	if b == nil || b.peer != bearer.PeerIP(ctx) || !c.bearerLiveLocked(b, c.now().UTC()) {
		return nil, ErrInvalidToken
	}
	return b, nil
}

func (c *memoryCore) commitBearerUse(ctx context.Context, b *derivedBearer, current func() bool) (time.Time, error) {
	c.mu.Lock()
	now := c.now().UTC()
	if ctx.Err() != nil || c.closed || b.peer != bearer.PeerIP(ctx) || !c.bearerLiveLocked(b, now) || !current() {
		c.mu.Unlock()
		return time.Time{}, ErrInvalidToken
	}
	b.grant.use(b.slot, now)
	end := earliestDeadline(b.expiresAt, earliestDeadline(b.grant.expiry(), b.slot.deadline))
	c.mu.Unlock()
	c.log.Info("bearer_used", "bearer_id", b.id, "grant", b.grant.id, "principal_id", b.slot.principal.ID())
	return end, nil
}
