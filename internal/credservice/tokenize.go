package credservice

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	routeTokenize = "/gw/v1/tokenize"
	// Accommodate a 64 KiB UTF-8 string under worst-case JSON escaping
	// (\uXXXX) plus a description.
	maxTokenizeRequestBytes   = 512 << 10
	maxStoredPerIdentity      = secretpolicy.MaxStoredPerIdentity
	maxStoredBytesPerIdentity = 1 << 20
	maxStoredTotalBytes       = 64 << 20
	// storedCreatorApprover is the approved_by of the grants bx tokenize
	// gives the storing agent.
	storedCreatorApprover = "bx tokenize"
)

// ErrStoredSecretGone refuses approving a request whose token:redeem or
// token:delete pair names a stored secret deleted since it was made.
var ErrStoredSecretGone = errors.New("the stored secret in this request has been deleted")

// storedSecret survives its creator and grants. The creator name is display
// metadata, and cannot authorize access after a restart.
type storedSecret struct {
	id          string
	creatorName string
	creatorID   string
	client      string
	description string // agent-supplied, display-only, never logged
	value       []byte
	createdAt   time.Time
	lastUsedAt  time.Time
}

// storedUsage is what one identity has stored and not yet deleted, for the
// per-identity caps.
type storedUsage struct {
	count int
	bytes int
}

type secretBytes []byte

func (b *secretBytes) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() != '"' {
		return errors.New("expected JSON string")
	}
	raw, err := dec.ReadValue()
	if err != nil {
		return err
	}
	unquoted, err := jsontext.AppendUnquote(nil, raw)
	if err != nil {
		clear(unquoted[:cap(unquoted)])
		return err
	}
	*b = unquoted
	return nil
}

type tokenizeInput struct {
	Value       secretBytes `json:"value"`
	Description string      `json:"description,omitzero"`
}

type tokenizeOutput struct {
	Ref         string `json:"ref"`
	RedeemGrant string `json:"redeem_grant"`
	DeleteGrant string `json:"delete_grant"`
	// GrantsExpireAt is when both grants end unless used; zero for never.
	GrantsExpireAt time.Time `json:"grants_expire_at,omitzero"`
}

// StoredGrantView is one live grant on a stored secret.
type StoredGrantView struct {
	Agent       string    `json:"agent"`
	PrincipalID string    `json:"-"`
	SessionID   string    `json:"-"`
	GrantID     string    `json:"grant_id,omitempty"`
	Permission  string    `json:"permission"`
	Creator     bool      `json:"creator,omitzero"` // given by bx tokenize
	Refresh     bool      `json:"refresh,omitzero"`
	ExpiresAt   time.Time `json:"expires_at,omitzero"`
	Deadline    time.Time `json:"deadline,omitzero"`
}

// StoredSecretView describes a stored secret without its value.
type StoredSecretView struct {
	Ref           string            `json:"ref"`
	StoredBy      string            `json:"stored_by"`
	CreatorID     string            `json:"-"`
	CreatorClient string            `json:"-"`
	Description   string            `json:"description,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
	LastUsedAt    time.Time         `json:"last_used_at,omitzero"`
	Size          int               `json:"size"`
	Grants        []StoredGrantView `json:"grants,omitempty"`
}

type storedListOutput struct {
	Secrets []StoredSecretView `json:"secrets"`
}

func (c *memoryCore) maxStoredBytesForClientLocked() int {
	clients := max(1, len(c.cfg.Clients))
	return max(1, c.maxStoredBytes/clients)
}

// storedGrantLocked returns a live grant of permission on the stored secret
// id held under s, or nil.
func (c *memoryCore) storedGrantLocked(s *sessionState, permission, id string, now time.Time) *grantState {
	if s == nil {
		return nil
	}
	var best *grantState
	for _, g := range s.grantIndex[pairIndexKey(secretpolicy.StoredPair(permission, id))] {
		if !c.isGrantLiveLocked(g, now) {
			continue
		}
		if best == nil || earliestDeadline(g.expiry(), s.deadline).After(earliestDeadline(best.expiry(), s.deadline)) {
			best = g
		}
	}
	return best
}

// endStoredGrantsLocked revokes every grant on the stored secret id.
func (c *memoryCore) endStoredGrantsLocked(id string, now time.Time) {
	for _, s := range c.sessionsByID {
		ended := false
		for _, perm := range []string{secretpolicy.PermTokenRedeem, secretpolicy.PermTokenDelete} {
			for _, g := range slices.Clone(s.grantIndex[pairIndexKey(secretpolicy.StoredPair(perm, id))]) {
				c.revokeGrantLocked(g)
				ended = true
			}
		}
		if ended {
			c.pruneSessionLocked(s, now)
		}
	}
}

// removeStoredLocked deletes sec, wipes its value and ends every grant on it.
func (c *memoryCore) removeStoredLocked(sec *storedSecret, now time.Time) {
	delete(c.stored, sec.id)
	c.storedBytes -= len(sec.value)
	c.storedBytesByClient[sec.client] -= len(sec.value)
	if c.storedBytesByClient[sec.client] <= 0 {
		delete(c.storedBytesByClient, sec.client)
	}
	usage := c.storedByCreator[sec.creatorID]
	usage.count--
	usage.bytes -= len(sec.value)
	if usage.count <= 0 {
		delete(c.storedByCreator, sec.creatorID)
	} else {
		c.storedByCreator[sec.creatorID] = usage
	}
	clear(sec.value[:cap(sec.value)])
	sec.value = nil
	c.endStoredGrantsLocked(sec.id, now)
	target := grantval.StoredRefPrefix + sec.id
	for _, s := range c.sessionsByID {
		for _, it := range s.intents {
			for k := range it.cache {
				if k.target == target {
					delete(it.cache, k)
				}
			}
			for k := range it.denyCache {
				if k.target == target {
					delete(it.denyCache, k)
				}
			}
		}
	}
}

// clearAllStoredLocked wipes the decrypted values and working key on lock.
func (c *memoryCore) clearAllStoredLocked() {
	if c.tokenized != nil {
		clear(c.tokenized.key[:])
		c.tokenized = nil
	}
	for id, sec := range c.stored {
		clear(sec.value[:cap(sec.value)])
		sec.value = nil
		delete(c.stored, id)
	}
	c.storedBytes = 0
	clear(c.storedBytesByClient)
	clear(c.storedByCreator)
}

// ensureGrantSlotLocked returns the identity's live slot, starting one or
// moving an SSH-only slot into max-sessions, for grants about to be added.
func (c *memoryCore) ensureGrantSlotLocked(identity Identity, now time.Time) (*sessionState, error) {
	s := c.active[identity.ID()]
	if s != nil && !c.pruneSessionLocked(s, now) {
		s = nil
	}
	if s == nil {
		return c.startSlotLocked(identity, now, slotForGrant)
	}
	if !s.countedSlot {
		if err := c.checkSlotCapacityLocked(s.client, slotForGrant, now); err != nil {
			return nil, err
		}
		s.countedSlot = true
	}
	return s, nil
}

func (c *memoryCore) serveTokenize(w http.ResponseWriter, r *http.Request, identity Identity, fence *requestFence) int {
	var in tokenizeInput
	if status := readBoundedControlJSON(w, r, &in, maxTokenizeRequestBytes, true); status != 0 {
		clear(in.Value[:cap(in.Value)])
		return status
	}
	defer func() {
		clear(in.Value[:cap(in.Value)])
		in.Value = nil
	}()

	if len(in.Value) == 0 {
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Secret value must not be empty.", nil)
	}
	if len(in.Value) > secretpolicy.MaxStoredValueBytes {
		return writeControlError(w, http.StatusRequestEntityTooLarge, errcode.ValueTooLarge, "Secret value exceeds the 64 KiB limit.", nil)
	}
	if !utf8.Valid(in.Value) || bytes.IndexByte(in.Value, 0) >= 0 {
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Secret value must be valid UTF-8 without NUL bytes.", nil)
	}
	if err := secretpolicy.ValidateDescription(in.Description); err != nil {
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Invalid description: "+err.Error()+".", nil)
	}

	var idBytes [secretpolicy.StoredIDBytes]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return writeOperationError(w, err)
	}
	id := hex.EncodeToString(idBytes[:])
	var grantIDs [2]string
	for i := range grantIDs {
		gid, err := generateRandomID("gr_")
		if err != nil {
			return writeOperationError(w, err)
		}
		grantIDs[i] = gid
	}

	// Copy decoded bytes into an exact-sized slice so escaped wire encodings
	// never retain oversized decoder capacity in memory.
	storedValue := make([]byte, len(in.Value))
	copy(storedValue, in.Value)
	stored := false
	defer func() {
		if !stored {
			clear(storedValue[:cap(storedValue)])
		}
	}()

	c.mu.Lock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	if fence != nil && (fence.ctx.Err() != nil || c.operations[identity.ID()] != fence) {
		c.mu.Unlock()
		return writeOperationError(w, errOperationFenced)
	}
	if err := r.Context().Err(); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	if err := gwcompat.Check(r.Context()); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	if c.tokenized == nil {
		c.unlock()
		return writeControlError(w, http.StatusServiceUnavailable, errcode.TokenizeDisabled, "Configure tokenize.encryption-key before storing secrets.", nil)
	}
	p := identity.principal()
	client := p.Client()
	if c.storedBytes+len(storedValue) > c.maxStoredBytes ||
		c.storedBytesByClient[client]+len(storedValue) > c.maxStoredBytesForClientLocked() {
		c.unlock()
		return writeControlError(w, http.StatusTooManyRequests, errcode.TokenizeCapacity, "The stored secret memory cap for this client or Baxter has been reached. Delete unused secrets with \"bx tokenize --delete\", or ask the human to delete them on the Stored secrets page, and try again.", nil)
	}
	owner := identity.ID()
	usage := c.storedByCreator[owner]
	if usage.count >= maxStoredPerIdentity {
		c.unlock()
		return writeControlError(w, http.StatusTooManyRequests, errcode.TokenizeLimit, "This identity already has 64 stored secrets. Delete unused secrets with \"bx tokenize --delete\" and try again.", nil)
	}
	if usage.bytes+len(storedValue) > maxStoredBytesPerIdentity {
		c.unlock()
		return writeControlError(w, http.StatusTooManyRequests, errcode.TokenizeCapacity, "This identity's stored secret memory limit has been reached. Delete unused secrets with \"bx tokenize --delete\" and try again.", nil)
	}
	if c.stored[id] != nil {
		c.unlock()
		return writeControlError(w, http.StatusInternalServerError, errcode.InternalError, "Baxter could not complete this request.", nil)
	}
	if s := c.active[owner]; s != nil && c.pruneSessionLocked(s, now) && s.grantCount()+len(grantIDs) > maxLiveGrantsPerIdentity {
		c.unlock()
		return writeOperationError(w, errLiveGrantLimit)
	}
	s, err := c.ensureGrantSlotLocked(identity, now)
	if err != nil {
		c.unlock()
		return writeOperationError(w, err)
	}

	spec, err := parseGrantSpec("", nil, c.cfg.StoredCreatorLifetime())
	if err != nil {
		c.pruneSessionLocked(s, now)
		c.unlock()
		return writeOperationError(w, err)
	}
	sec := &storedSecret{
		id: id, creatorName: p.Name(), creatorID: owner, client: client,
		description: in.Description, value: storedValue, createdAt: now,
	}
	if err := c.updateStoredLocked(sec, nil, now); err != nil {
		stored = c.stored[id] != nil
		c.pruneSessionLocked(s, now)
		c.unlock()
		return writeControlError(w, http.StatusServiceUnavailable, errcode.TokenizeUnavailable, err.Error(), nil)
	}
	stored = true

	// These initial grants live only in this process.
	var expiresAt time.Time
	for i, perm := range []string{secretpolicy.PermTokenRedeem, secretpolicy.PermTokenDelete} {
		pair := secretpolicy.StoredPair(perm, id)
		gCtx, gCancel := context.WithCancel(s.ctx)
		g := &grantState{
			id: grantIDs[i], branchPrefix: p.BranchPrefix(), agentName: p.Name(),
			sessionID: s.id, pairs: []grants.Pair{pair}, approvedBy: storedCreatorApprover,
			lifetime: spec.lifetimeLabel, accessDuration: spec.accessDur, maxLifetime: spec.maxDur,
			approvedAt: now, refreshable: spec.refresh, autoApproved: true, storedCreator: true,
			ctx: gCtx, cancel: gCancel,
		}
		s.grants[g.id] = g
		s.grantOrder = append(s.grantOrder, g.id)
		c.indexGrantLocked(s, g)
		c.scheduleGrantExpiryLocked(g, now)
		expiresAt = g.expiry()
		c.queueInfoLocked("grant_auto_approved", append([]any{"session", s.id, "grant", g.id, "client", s.client}, g.termLogArgs()...)...)
	}
	s.lastUsedAt.record(now)
	c.queueInfoLocked("secret_stored", "principal_id", owner, "ref", id, "redeem_grant", grantIDs[0], "delete_grant", grantIDs[1], "client", client)
	c.unlock()

	status := jsonResponse(w, http.StatusOK, tokenizeOutput{
		Ref:            grantval.StoredRefPrefix + id,
		RedeemGrant:    grantIDs[0],
		DeleteGrant:    grantIDs[1],
		GrantsExpireAt: expiresAt,
	})
	_ = http.NewResponseController(w).Flush()
	return status
}

// storedMissing is the refusal for a reference that names no stored secret.
func storedMissing() apiProblem {
	return apiProblem{Code: errcode.StoredMissing, Message: "No stored secret matches this reference."}
}

// deleteStoredLocked checks the whole batch and commits one encrypted snapshot.
func (c *memoryCore) deleteStoredLocked(identity Identity, s *sessionState, ids []string, now time.Time) (apiProblem, int) {
	doomed := make([]*storedSecret, len(ids))
	grantIDs := make([]string, len(ids))
	for i, id := range ids {
		sec := c.stored[id]
		if sec == nil {
			return storedMissing(), http.StatusNotFound
		}
		g := c.storedGrantLocked(s, secretpolicy.PermTokenDelete, id, now)
		if g == nil {
			pair := secretpolicy.StoredPair(secretpolicy.PermTokenDelete, id)
			return apiProblem{
				Code: errcode.GrantMissing, Message: "Deleting this stored secret needs a token:delete grant on it.",
				Need: []GrantNeed{c.needLocked(identity.principal(), pair)},
			}, http.StatusForbidden
		}
		doomed[i], grantIDs[i] = sec, g.id
	}
	if len(doomed) != 0 {
		if err := c.updateStoredLocked(nil, doomed, now); err != nil {
			return apiProblem{Code: errcode.TokenizeUnavailable, Message: err.Error()}, http.StatusServiceUnavailable
		}
	}
	for i, sec := range doomed {
		c.queueInfoLocked("stored_secret_deleted", "ref", sec.id, "owner", sec.creatorID, "principal_id", identity.ID(), "grant", grantIDs[i], "client", identity.principal().Client())
	}
	return apiProblem{}, http.StatusNoContent
}

func (c *memoryCore) serveDeleteTokenize(w http.ResponseWriter, r *http.Request, identity Identity) int {
	id := strings.TrimPrefix(r.URL.Path, routeTokenize+"/")
	if err := secretpolicy.ValidateStoredID(id); err != nil {
		return writeControlProblem(w, http.StatusNotFound, storedMissing())
	}
	c.mu.Lock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	if err := gwcompat.Check(r.Context()); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	s := c.active[identity.ID()]
	if s != nil && !c.pruneSessionLocked(s, now) {
		s = nil
	}
	if s != nil && c.stored[id] != nil && c.storedGrantLocked(s, secretpolicy.PermTokenDelete, id, now) == nil {
		if _, err := c.tryAutoDecideImplicitLocked(r.Context(), s, secretpolicy.StoredPair(secretpolicy.PermTokenDelete, id), repoBinding{}, "", "", now); err != nil {
			c.unlock()
			return writeOperationError(w, err)
		}
		now = c.now().UTC()
		if err := c.checkIdentityLocked(identity, now); err != nil {
			c.unlock()
			return writeOperationError(w, err)
		}
		s = c.active[identity.ID()]
		if s != nil && !c.pruneSessionLocked(s, now) {
			s = nil
		}
	}
	problem, status := c.deleteStoredLocked(identity, s, []string{id}, now)
	c.unlock()
	if status != http.StatusNoContent {
		return writeControlProblem(w, status, problem)
	}
	w.WriteHeader(http.StatusNoContent)
	return http.StatusNoContent
}

// serveDeleteAllTokenize deletes every stored secret the caller holds a
// live token:delete grant on.
func (c *memoryCore) serveDeleteAllTokenize(w http.ResponseWriter, r *http.Request, identity Identity) int {
	c.mu.Lock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	if err := gwcompat.Check(r.Context()); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	var ids []string
	s := c.active[identity.ID()]
	if s != nil && c.pruneSessionLocked(s, now) {
		for _, g := range s.grants {
			if p := g.pairs[0]; p.Permission == secretpolicy.PermTokenDelete && c.isGrantLiveLocked(g, now) {
				ids = append(ids, p.Target.Secret)
			}
		}
		slices.Sort(ids)
	}
	problem, status := c.deleteStoredLocked(identity, s, slices.Compact(ids), now)
	c.unlock()
	if status != http.StatusNoContent {
		return writeControlProblem(w, status, problem)
	}
	w.WriteHeader(http.StatusNoContent)
	return http.StatusNoContent
}

// storedGrantViewsLocked returns the live grants on stored secrets, by id.
// Callers prune every session first (pruneAllLocked), so sessions past
// their deadline are gone.
func (c *memoryCore) storedGrantViewsLocked(now time.Time) map[string][]StoredGrantView {
	out := make(map[string][]StoredGrantView)
	for _, s := range c.sessionsByID {
		for _, gid := range s.grantOrder {
			g := s.grants[gid]
			if g == nil || g.isStanding() || g.pairs[0].Target.Kind != grants.TargetStoredSecret || !c.isGrantLiveLocked(g, now) {
				continue
			}
			p := g.pairs[0]
			out[p.Target.Secret] = append(out[p.Target.Secret], StoredGrantView{
				Agent: s.principal.Name(), PrincipalID: s.principal.ID(), SessionID: s.id, GrantID: g.id,
				Permission: p.Permission, Creator: g.storedCreator, Refresh: g.refreshable,
				ExpiresAt: earliestDeadline(g.expiry(), s.deadline), Deadline: g.hardDeadline(),
			})
		}
	}
	for id := range out {
		slices.SortFunc(out[id], func(a, b StoredGrantView) int {
			if n := cmp.Compare(a.Agent, b.Agent); n != 0 {
				return n
			}
			if n := cmp.Compare(a.Permission, b.Permission); n != 0 {
				return n
			}
			return cmp.Compare(a.GrantID, b.GrantID)
		})
	}
	return out
}

func storedView(sec *storedSecret, holders []StoredGrantView) StoredSecretView {
	return StoredSecretView{
		Ref: grantval.StoredRefPrefix + sec.id, StoredBy: sec.creatorName, CreatorID: sec.creatorID,
		CreatorClient: sec.client, Description: sec.description, CreatedAt: sec.createdAt,
		LastUsedAt: sec.lastUsedAt, Size: len(sec.value), Grants: holders,
	}
}

func sortStoredViews(views []StoredSecretView) {
	slices.SortFunc(views, func(a, b StoredSecretView) int {
		if n := a.CreatedAt.Compare(b.CreatedAt); n != 0 {
			return n
		}
		return cmp.Compare(a.Ref, b.Ref)
	})
}

// serveListTokenize lists the stored secrets the caller stored or holds a
// grant on, without values. Other agents' grants are listed without their
// grant IDs.
func (c *memoryCore) serveListTokenize(w http.ResponseWriter, r *http.Request, identity Identity) int {
	c.mu.Lock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	if err := gwcompat.Check(r.Context()); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	// Grants of every session are listed, so every session must be
	// pruned: one past its deadline holds no live grant.
	c.pruneAllLocked(now)
	holders := c.storedGrantViewsLocked(now)
	out := storedListOutput{Secrets: []StoredSecretView{}}
	for id, sec := range c.stored {
		mine := sec.creatorID == identity.ID()
		views := slices.Clone(holders[id])
		for i := range views {
			if views[i].PrincipalID == identity.ID() {
				mine = true
			} else {
				views[i].GrantID = ""
			}
		}
		if mine {
			out.Secrets = append(out.Secrets, storedView(sec, views))
		}
	}
	c.unlock()
	sortStoredViews(out.Secrets)
	return jsonResponse(w, http.StatusOK, out)
}

// StoredSecrets lists every stored secret, without values, for the owner
// UI's Stored secrets page (gateway:sessions).
func (c *memoryCore) StoredSecrets(ctx context.Context) ([]StoredSecretView, error) {
	c.mu.Lock()
	defer c.unlock()
	if c.isClosedLocked() {
		return nil, ErrClosed
	}
	now := c.now().UTC()
	c.pruneAllLocked(now)
	holders := c.storedGrantViewsLocked(now)
	views := make([]StoredSecretView, 0, len(c.stored))
	for id, sec := range c.stored {
		views = append(views, storedView(sec, holders[id]))
	}
	sortStoredViews(views)
	return views, nil
}

// DeleteStoredSecrets deletes, for an owner with gateway:revoke, one stored
// secret (id set) or every secret creatorID stored (id empty), ending every
// grant on them. It returns how many were deleted; deleting what is
// already gone deletes nothing and is no error.
func (c *memoryCore) DeleteStoredSecrets(ctx context.Context, creatorID, id, actorUsername string, actorGroups []string) (int, error) {
	c.mu.Lock()
	defer c.unlockAsync()
	if c.isClosedLocked() {
		return 0, ErrClosed
	}
	liveGroups, releaseSession, err := acquireActorSession(ctx, actorGroups)
	if err != nil {
		return 0, err
	}
	defer releaseSession()
	if !c.canRevokeAll(actorUsername, liveGroups) {
		c.queueWarnLocked("stored_secret_delete_denied", "actor", actorUsername)
		return 0, ErrNotAuthorized
	}
	now := c.now().UTC()
	var doomed []*storedSecret
	for _, sec := range c.stored {
		if sec.creatorID == creatorID && (id == "" || sec.id == id) {
			doomed = append(doomed, sec)
		}
	}
	if len(doomed) == 0 {
		return 0, nil
	}
	if err := c.updateStoredLocked(nil, doomed, now); err != nil {
		return 0, err
	}
	slices.SortFunc(doomed, func(a, b *storedSecret) int { return cmp.Compare(a.id, b.id) })
	for _, sec := range doomed {
		c.queueInfoLocked("stored_secret_deleted_by_owner", "ref", sec.id, "owner", sec.creatorID, "actor", actorUsername)
	}
	return len(doomed), nil
}
