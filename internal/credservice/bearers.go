package credservice

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	routeBearers = "/gw/v1/bearers"
	maxBearers   = 64
)

var (
	errBearerNotFound = errors.New("bearer not found")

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
	Reuse    bool   `json:"reuse,omitempty"`
}

type bearerOutput struct {
	ID        string    `json:"id"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

type bearerStatus struct {
	Token     string    `json:"token,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

type derivedBearer struct {
	id        string
	hash      [32]byte
	token     secret.String // retained only in Baxter memory for owner retrieval
	slot      *sessionState
	grant     *grantState // nil for a project-wide Hetzner bearer
	cfUse     *cloudflareUse
	audience  bearerAudience
	origin    string
	peer      netip.Addr
	expiresAt time.Time
	// ceiling excludes the grant deadline and only moves on explicit reuse.
	ceiling time.Time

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
	if lease := b.cfUse; lease != nil {
		b.cfUse = nil
		lease.users--
		if lease.users == 0 {
			b.grant.cfUse = nil
			lease.cancel()
		}
	}
}

func (c *memoryCore) removeGrantBearersLocked(s *sessionState, g *grantState) {
	if len(s.bearers) == 0 {
		return
	}
	now := c.now().UTC()
	project := g.pairs[0].Target.Project
	var bestProject *grantState
	if project != "" {
		bestProject = c.findBearerGrantLocked(s, bearerAudience{project: project}, "", now)
	}
	for _, b := range s.bearers {
		if b.grant == g {
			c.removeBearerLocked(b)
			continue
		}
		if project == "" || b.grant != nil || b.audience.project != project {
			continue
		}
		if bestProject == nil {
			c.removeBearerLocked(b)
			continue
		}
		if end := bestProject.expiry(); !end.IsZero() && b.expiresAt.After(end) {
			b.expiresAt = end
			c.scheduleBearerExpiryLocked(b, now)
		}
	}
}

// extendHetznerBearerLocked lets the bearer and its in-flight request follow
// a refreshed grant, without moving the ceiling set at issuance or reuse.
// Project-wide bearers follow the latest live grant for their project.
func (c *memoryCore) extendHetznerBearerLocked(b *derivedBearer, now time.Time) {
	backing := b.grant
	if backing == nil && b.audience.project != "" {
		backing = c.findBearerGrantLocked(b.slot, bearerAudience{project: b.audience.project}, "", now)
	}
	if backing == nil {
		return
	}
	end := earliestDeadline(b.ceiling, b.slot.deadline)
	end = earliestDeadline(end, backing.expiry())
	if end.After(b.expiresAt) {
		b.expiresAt = end
		c.scheduleBearerExpiryLocked(b, now)
	}
}

func (c *memoryCore) scheduleBearerExpiryLocked(b *derivedBearer, now time.Time) {
	if b.timer != nil {
		b.timer.Stop()
	}
	b.timer = time.AfterFunc(max(0, b.expiresAt.Sub(now)), func() {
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

func (c *memoryCore) findBearerGrantLocked(s *sessionState, aud bearerAudience, id string, now time.Time) *grantState {
	var best *grantState
	for _, g := range s.grants {
		if (id != "" && g.id != id) || !c.isGrantLiveLocked(g, now) {
			continue
		}
		pair := g.pairs[0]
		if aud.project == "" {
			if pair != aud.pair {
				continue
			}
		} else if !matchesHetznerProject(g, aud.project) {
			continue
		}
		if preferredGrant(g, best) {
			best = g
		}
	}
	return best
}

func (c *memoryCore) findReusableBearerLocked(ctx context.Context, s *sessionState, aud bearerAudience, targetGrant *grantState, origin string, peer netip.Addr, now time.Time) *derivedBearer {
	var best *derivedBearer
	for _, b := range s.bearers {
		if b.audience != aud || b.grant != targetGrant || b.origin != origin || b.peer != peer {
			continue
		}
		if !c.canUseBearerLocked(ctx, b, now) {
			continue
		}
		if best == nil || b.expiresAt.After(best.expiresAt) || (b.expiresAt.Equal(best.expiresAt) && b.id < best.id) {
			best = b
		}
	}
	return best
}

func (c *memoryCore) issueBearerLocked(ctx context.Context, identity Identity, aud bearerAudience, grantID string, reuse bool, id, token, cloudflareResource string) (*derivedBearer, int, bool, error) {
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, 0, false, err
	}
	s := c.active[identity.ID()]
	if s != nil && !c.pruneSessionLocked(s, now) {
		s = nil
	}
	// Check that the audience can be served before standing access records
	// anything for it.
	var origin string
	switch {
	case aud.project != "":
		if _, ok := c.cfg.Hetzner.Projects[aud.project]; !ok {
			return nil, 0, false, ErrAccessDenied
		}
	case aud.pair.Target.Kind == grants.TargetCloudflare:
		if c.cf == nil {
			return nil, 0, false, ErrAccessDenied
		}
		origin = c.cf.Origin()
	default:
		origin = aud.pair.Target.Destination
		if _, ok := secretpolicy.Resolve(c.cfg.Secrets, aud.pair.Target.Secret, origin); !ok {
			return nil, 0, false, ErrAccessDenied
		}
	}
	var g *grantState
	if s != nil {
		g = c.findBearerGrantLocked(s, aud, grantID, now)
	}
	if g == nil && grantID == "" {
		var err error
		if s, g, err = c.standingBearerGrantLocked(identity, s, aud, cloudflareResource, now); err != nil {
			return nil, 0, false, err
		}
	}
	if g == nil && grantID == "" && s != nil && aud.project == "" && aud.pair.Permission != "" {
		terms := config.ApprovalPair{
			Pair:         aud.pair,
			BranchPrefix: s.principal.BranchPrefix(),
			AgentName:    s.principal.Name(),
			Client:       s.client,
		}
		ps := pairWithSpec{pair: aud.pair, spec: pairGrantSpec{accessDur: time.Minute}, cloudflareResource: cloudflareResource}
		if it, _, _, _, _ := c.findEligibleIntentLocked(s, terms, ps, now); it != nil {
			if aud.pair.Target.Kind == grants.TargetCloudflare && cloudflareResource == "" {
				return nil, 0, false, errCloudflareResolve
			}
			var err error
			g, err = c.tryAutoDecideImplicitLocked(ctx, s, aud.pair, repoBinding{}, "", cloudflareResource, now)
			if err != nil {
				return nil, 0, false, err
			}
			if g != nil {
				now = c.now().UTC()
			}
		}
	}
	if g == nil || (aud.pair.Target.Kind == grants.TargetCloudflare && g.cloudflareResource == "") {
		return nil, 0, false, ErrAccessDenied
	}

	var first time.Time
	for _, b := range s.bearers {
		if !now.Before(b.expiresAt) {
			c.removeBearerLocked(b)
		} else {
			first = earliestDeadline(first, b.expiresAt)
		}
	}
	grantEnd := g.expiry()
	if aud.project != "" && grantID == "" {
		g = nil
	}
	ceiling := earliestDeadline(now.Add(c.cfg.Lifetimes.EffectiveDerivedTTL()), identity.principal().NotAfter())
	ceiling = earliestDeadline(ceiling, s.deadline)
	expires := earliestDeadline(ceiling, grantEnd)
	if !now.Before(expires) {
		return nil, 0, false, ErrAccessDenied
	}
	if reuse {
		if existing := c.findReusableBearerLocked(ctx, s, aud, g, origin, bearer.PeerIP(ctx), now); existing != nil {
			if err := ctx.Err(); err != nil {
				return nil, 0, false, err
			}
			if err := gwcompat.Check(ctx); err != nil {
				return nil, 0, false, err
			}
			if ceiling.After(existing.ceiling) {
				existing.ceiling = ceiling
			}
			if expires.After(existing.expiresAt) {
				existing.expiresAt = expires
				c.scheduleBearerExpiryLocked(existing, now)
			}
			return existing, 0, true, nil
		}
	}
	if len(s.bearers) >= maxBearers {
		return nil, max(1, int((first.Sub(now)+time.Second-1)/time.Second)), false, nil
	}
	hash := sha256.Sum256([]byte(token))
	if c.bearers[hash] != nil || s.bearers[id] != nil {
		return nil, 0, false, errors.New("bearer collision")
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, false, err
	}
	if err := gwcompat.Check(ctx); err != nil {
		return nil, 0, false, err
	}
	b := &derivedBearer{id: id, hash: hash, token: secret.New(token), slot: s, grant: g, audience: aud, origin: origin,
		peer: bearer.PeerIP(ctx), expiresAt: expires, ceiling: ceiling}
	b.ctx, b.cancel = context.WithCancel(s.ctx)
	if s.bearers == nil {
		s.bearers = make(map[string]*derivedBearer)
	}
	s.bearers[id], c.bearers[hash] = b, b
	c.scheduleBearerExpiryLocked(b, now)
	return b, 0, false, nil
}

func (c *memoryCore) serveIssueBearer(w http.ResponseWriter, r *http.Request, identity Identity) int {
	var input bearerInput
	if status := readControlJSON(w, r, &input); status != 0 {
		return status
	}
	aud, ok := parseBearerAudience(input.Audience)
	if !ok || (input.GrantID != "" && !validGrantID(input.GrantID)) {
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidAudience, "Specify an exact audience and a grant ID when needed. See /gw/v1/docs/bearers.", nil)
	}
	ctx := forwardingContext(bearer.RequestContext(r), identity)
	if !bearer.PeerIP(ctx).IsValid() {
		return writeControlError(w, http.StatusUnauthorized, errcode.InvalidPeer, "A TLS transport peer address is required.", nil)
	}
	out, retry, err := c.issueBearer(ctx, identity, aud, input.GrantID, input.Reuse)
	var lookup *cloudflareLookupError
	switch {
	case errors.Is(err, ErrAccessDenied):
		return writeControlProblem(w, http.StatusForbidden, c.bearerGrantMissing(identity, aud, input.GrantID))
	case errors.As(err, &lookup) && lookup.scope():
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidTarget, "The Cloudflare scope does not fit this target: "+lookup.public()+". Check the scope and whether it takes a zone or account target.", nil)
	case errors.As(err, &lookup):
		return writeControlError(w, http.StatusBadGateway, errcode.UpstreamUnavailable, "Baxter could not look up the Cloudflare target: "+lookup.public()+". Try again later.", nil)
	case err != nil:
		return writeOperationError(w, err)
	case retry > 0:
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		return writeControlError(w, http.StatusTooManyRequests, errcode.BearerLimit, "This identity has 64 live bearers. Wait for one to expire or delete an unused bearer.", nil)
	}
	// The operation committed under the authority lock. Revocation after
	// commit cancels the credential even if its response is still in flight.
	status := jsonResponse(w, http.StatusOK, out)
	_ = http.NewResponseController(w).Flush()
	return status
}

// NativeCloudflareBearer selects a forwarding lease for the enrolled peer.
// It stays inside Baxter and follows the same lifetime and revocation rules as
// an SDK lease. A selector names a request and conveys no authority.
func (m *Manager) NativeCloudflareBearer(ctx context.Context, selector string) (string, int, error) {
	identity, ok := ctx.Value(forwardingIdentityKey{}).(Identity)
	if !ok || !bearer.PeerIP(ctx).IsValid() {
		return "", 0, ErrInvalidToken
	}
	aud, ok := parseBearerAudience("cloudflare/" + selector)
	if !ok {
		return "", 0, ErrAccessDenied
	}
	c, err := m.getCore()
	if err != nil {
		return "", 0, err
	}
	out, retry, err := c.issueBearer(ctx, identity, aud, "", true)
	return out.Token, retry, err
}

func (c *memoryCore) issueBearer(ctx context.Context, identity Identity, aud bearerAudience, grantID string, reuse bool) (bearerOutput, int, error) {
	prefix, size := bearer.ForwardPrefix, 32
	if aud.project != "" {
		prefix, size = bearer.HetznerPrefix, 45
	}
	var raw [45]byte
	if _, err := rand.Read(raw[:size]); err != nil {
		return bearerOutput{}, 0, err
	}
	token := prefix + base64.RawURLEncoding.EncodeToString(raw[:size])
	id, err := generateRandomID("")
	if err != nil {
		return bearerOutput{}, 0, err
	}
	c.mu.Lock()
	b, retry, reused, err := c.issueBearerLocked(ctx, identity, aud, grantID, reuse, id, token, "")
	if errors.Is(err, errCloudflareResolve) {
		// Standing Cloudflare access names a zone or account; resolve it
		// outside the lock, as a request does, then authorize again.
		cf := c.cf
		c.unlock()
		resource, resolveErr := cf.ResolveGrantTarget(ctx, aud.pair)
		c.mu.Lock()
		if resolveErr != nil {
			err = &cloudflareLookupError{err: resolveErr}
		} else if c.cf != cf {
			err = ErrConfigChanged
		} else {
			b, retry, reused, err = c.issueBearerLocked(ctx, identity, aud, grantID, reuse, id, token, resource)
		}
	}
	var out bearerOutput
	var lookup *cloudflareLookupError
	switch {
	case errors.Is(err, ErrAccessDenied):
		c.queueWarnLocked("bearer_issue_denied", "reason", auditlog.DenialGrantMissing, "principal_id", identity.ID(), "client", identity.principal().Client())
	case errors.As(err, &lookup):
		c.queueWarnLocked("bearer_issue_denied", "reason", lookup.reason(), "principal_id", identity.ID(), "client", identity.principal().Client())
	case err == nil && retry == 0:
		out = bearerOutput{ID: b.id, Token: b.token.Reveal(), ExpiresAt: b.expiresAt}
		fields := []any{
			"bearer_id", b.id,
			"principal_id", identity.ID(),
			"client", identity.principal().Client(),
			"expires_at", b.expiresAt.UTC().Format(time.RFC3339Nano),
		}
		if b.grant != nil {
			fields = append(fields, "grant", b.grant.id)
		}
		if aud.project != "" {
			fields = append(fields, "project", aud.project)
		}
		if reused {
			c.queueInfoLocked("bearer_reused", fields...)
		} else {
			c.queueInfoLocked("bearer_issued", fields...)
		}
	}
	c.unlock()
	return out, retry, err
}

// cloudflareLookupError reports that standing Cloudflare access could not be
// used because the target could not be resolved: a scope that does not fit
// it (cloudflare.ErrScope) or a failed Cloudflare API lookup. err is a
// *cloudflare.Error, whose message is written by Baxter.
type cloudflareLookupError struct{ err error }

func (e *cloudflareLookupError) Error() string { return "cloudflare target lookup: " + e.public() }
func (e *cloudflareLookupError) Unwrap() error { return e.err }

// public returns Baxter-written message of the lookup failure.
func (e *cloudflareLookupError) public() string {
	var cfErr *cloudflare.Error
	if errors.As(e.err, &cfErr) {
		return cfErr.Error()
	}
	return "lookup failed"
}

func (e *cloudflareLookupError) scope() bool { return errors.Is(e.err, cloudflare.ErrScope) }

func (e *cloudflareLookupError) reason() auditlog.DenialCode {
	if e.scope() {
		return auditlog.DenialCloudflareScope
	}
	return auditlog.DenialCloudflareLookup
}

func (c *memoryCore) bearerGrantMissing(identity Identity, aud bearerAudience, grantID string) apiProblem {
	problem := apiProblem{Code: errcode.GrantMissing, Message: "Request a grant for this exact audience."}
	if grantID != "" {
		problem.Message = "The selected grant is unavailable or does not match this audience."
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var need GrantNeed
	switch {
	case aud.project != "":
		if _, ok := c.cfg.Hetzner.Projects[aud.project]; ok && grantID == "" {
			problem.Message = "Request a Hetzner permission for this project."
		}
	case aud.pair.Target.Kind == grants.TargetCloudflare:
		if _, ok := cloudflare.CatalogScopes(c.cfg.Cloudflare)[strings.TrimPrefix(aud.pair.Permission, cloudflare.PermissionPrefix)]; ok {
			need = c.needLocked(identity.principal(), aud.pair)
		}
	default:
		if _, ok := secretpolicy.Resolve(c.cfg.Secrets, aud.pair.Target.Secret, aud.pair.Target.Destination); ok {
			need = c.needLocked(identity.principal(), aud.pair)
		}
	}
	if need.Permission != "" {
		problem.Need = []GrantNeed{need}
	}
	return problem
}

func validGrantID(id string) bool {
	suffix, ok := strings.CutPrefix(id, "gr_")
	return ok && validHandle(suffix)
}

func (c *memoryCore) getBearerStatus(ctx context.Context, identity Identity, id string, aud bearerAudience, includeValue bool) (bearerStatus, error) {
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return bearerStatus{}, err
	}
	s := c.active[identity.ID()]
	if s == nil {
		return bearerStatus{}, errBearerNotFound
	}
	b := s.bearers[id]
	if b == nil || b.audience != aud || !c.canUseBearerLocked(ctx, b, now) {
		return bearerStatus{}, errBearerNotFound
	}
	if err := gwcompat.Check(ctx); err != nil {
		return bearerStatus{}, err
	}
	status := bearerStatus{ExpiresAt: b.expiresAt}
	if includeValue {
		status.Token = b.token.Reveal()
	}
	return status, nil
}

func (c *memoryCore) serveBearerStatus(w http.ResponseWriter, r *http.Request, identity Identity, audience string, includeValue bool) int {
	id := strings.TrimPrefix(r.URL.Path, routeBearers+"/")
	if !validHandle(id) {
		return writeControlError(w, http.StatusNotFound, errcode.BearerNotFound, "Bearer not found.", nil)
	}
	aud, ok := parseBearerAudience(audience)
	if !ok {
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidAudience, "Specify an exact audience. See /gw/v1/docs/bearers.", nil)
	}
	status, err := c.getBearerStatus(forwardingContext(bearer.RequestContext(r), identity), identity, id, aud, includeValue)
	if errors.Is(err, errBearerNotFound) {
		return writeControlError(w, http.StatusNotFound, errcode.BearerNotFound, "Bearer not found.", nil)
	}
	if err != nil {
		return writeOperationError(w, err)
	}
	return jsonResponse(w, http.StatusOK, status)
}

func (c *memoryCore) deleteBearer(ctx context.Context, identity Identity, id string) error {
	c.mu.Lock()
	defer c.unlock()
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
	if err := gwcompat.Check(ctx); err != nil {
		return err
	}
	c.removeBearerLocked(b)
	c.queueInfoLocked("bearer_deleted", "bearer_id", id, "principal_id", identity.ID(), "client", identity.principal().Client())
	return nil
}

func (c *memoryCore) serveDeleteBearer(w http.ResponseWriter, r *http.Request, identity Identity) int {
	id := strings.TrimPrefix(r.URL.Path, routeBearers+"/")
	if !validHandle(id) {
		return writeControlError(w, http.StatusNotFound, errcode.BearerNotFound, "Bearer not found.", nil)
	}
	if err := c.deleteBearer(r.Context(), identity, id); err != nil {
		if errors.Is(err, errBearerNotFound) {
			return writeControlError(w, http.StatusNotFound, errcode.BearerNotFound, "Bearer not found.", nil)
		}
		return writeOperationError(w, err)
	}
	w.WriteHeader(http.StatusNoContent)
	return http.StatusNoContent
}

func (c *memoryCore) bearerLiveLocked(b *derivedBearer, now time.Time) bool {
	if b == nil || !now.Before(b.expiresAt) || c.bearers[b.hash] != b {
		return false
	}
	s := b.slot
	if c.active[s.principal.ID()] != s || !c.pruneSessionLocked(s, now) || c.bearers[b.hash] != b {
		return false
	}
	if b.grant == nil {
		if c.findBearerGrantLocked(s, b.audience, "", now) != nil {
			return true
		}
		// A project-wide bearer also follows standing access.
		if c.standingHetznerLocked(s, b.audience.project, now) == nil &&
			c.findBearerGrantLocked(s, b.audience, "", now) != nil {
			return true
		}
		c.removeBearerLocked(b)
		return false
	}
	return s.grants[b.grant.id] == b.grant
}

type forwardingIdentityKey struct{}

func forwardingContext(ctx context.Context, identity Identity) context.Context {
	return context.WithValue(ctx, forwardingIdentityKey{}, identity)
}

// AdmitForwarding authenticates the QUIC peer before any provider routing.
// A local tool's forwarding selector never substitutes for the enrolled agent.
func (m *Manager) AdmitForwarding(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	identity, err := m.Admit(r)
	if err != nil {
		writeOperationError(w, err)
		return nil, false
	}
	return r.WithContext(forwardingContext(r.Context(), identity)), true
}

func (c *memoryCore) bearerOwnerLocked(ctx context.Context, b *derivedBearer, now time.Time) bool {
	identity, ok := ctx.Value(forwardingIdentityKey{}).(Identity)
	return ok && c.checkIdentityLocked(identity, now) == nil && identity.ID() == b.slot.principal.ID()
}

func (c *memoryCore) lookupBearerLocked(ctx context.Context, raw string) (*derivedBearer, error) {
	if c.isClosedLocked() {
		return nil, ErrClosed
	}
	b := c.bearers[sha256.Sum256([]byte(raw))]
	now := c.now().UTC()
	if !c.bearerLiveLocked(b, now) || !c.bearerOwnerLocked(ctx, b, now) {
		return nil, ErrInvalidToken
	}
	if b.peer != bearer.PeerIP(ctx) {
		c.queueWarnLocked("bearer_peer_mismatch", "bearer_id", b.id, "principal_id", b.slot.principal.ID(), "client", b.slot.client)
		return nil, ErrInvalidToken
	}
	return b, nil
}

func (c *memoryCore) canUseBearerLocked(ctx context.Context, b *derivedBearer, now time.Time) bool {
	return ctx.Err() == nil && !c.isClosedLocked() && b.peer == bearer.PeerIP(ctx) && c.bearerLiveLocked(b, now) && c.bearerOwnerLocked(ctx, b, now)
}

func (c *memoryCore) recordBearerUseLocked(b *derivedBearer, g *grantState, now time.Time) {
	g.use(b.slot, now)
	c.queueInfoLocked("bearer_used", "bearer_id", b.id, "grant", g.id, "principal_id", b.slot.principal.ID(), "client", b.slot.client)
}
