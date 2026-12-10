package credservice

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	routeTokenize = "/gw/v1/tokenize"
	// Accommodate a 64 KiB UTF-8 string under worst-case JSON escaping (\uXXXX).
	maxTokenizeRequestBytes     = 512 << 10
	maxOwnTokensPerIdentity     = secretpolicy.MaxOwnTokensPerIdentity
	maxOwnTokenBytesPerIdentity = 1 << 20
	maxOwnTokenTotalBytes       = 64 << 20
)

// ownTokenBucket holds agent-tokenized secrets keyed by certificate identity
// (principal.ID()), independent of the grant/pending sessionState slot so
// gw release --all and max_sessions reloads never disturb stored secrets.
type ownTokenBucket struct {
	principal     agentpki.SealedPrincipal
	peer          enroll.Peer
	client        string
	createdAt     time.Time
	lastUsedAt    time.Time
	minLeafStart  time.Time
	maxLeafExpiry time.Time
	deadline      time.Time
	expiryTimer   *time.Timer
	tokens        map[string][]byte
	bytes         int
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
	Value secretBytes `json:"value"`
}

type tokenizeOutput struct {
	Ref       string    `json:"ref"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (c *memoryCore) scheduleOwnBucketExpiryLocked(b *ownTokenBucket, now time.Time) {
	if b.expiryTimer != nil {
		b.expiryTimer.Stop()
		b.expiryTimer = nil
	}
	if c.isClosedLocked() {
		return
	}
	owner := b.principal.ID()
	b.expiryTimer = time.AfterFunc(max(0, b.deadline.Sub(now)), func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		now := c.now().UTC()
		if cur := c.ownTokens[owner]; cur == b && c.pruneOwnBucketLocked(cur, now) {
			c.scheduleOwnBucketExpiryLocked(cur, now)
		}
	})
}

func (c *memoryCore) maxOwnTokenBytesForClientLocked() int {
	clients := max(1, len(c.cfg.Clients))
	return max(1, c.maxOwnTokenBytes/clients)
}

func (c *memoryCore) clearOwnBucketLocked(owner string) bool {
	b, ok := c.ownTokens[owner]
	if !ok {
		return false
	}
	if b.expiryTimer != nil {
		b.expiryTimer.Stop()
		b.expiryTimer = nil
	}
	for ref, value := range b.tokens {
		c.ownTokenBytes -= len(value)
		c.ownTokenBytesByClient[b.client] -= len(value)
		b.bytes -= len(value)
		clear(value[:cap(value)])
		delete(b.tokens, ref)
	}
	if c.ownTokenBytesByClient[b.client] <= 0 {
		delete(c.ownTokenBytesByClient, b.client)
	}
	delete(c.ownTokens, owner)
	return true
}

func (c *memoryCore) clearAllOwnTokensLocked() {
	for owner := range c.ownTokens {
		c.clearOwnBucketLocked(owner)
	}
}

func (c *memoryCore) pruneOwnBucketLocked(b *ownTokenBucket, now time.Time) bool {
	if b == nil {
		return false
	}
	if len(b.tokens) == 0 || now.Before(b.minLeafStart) || now.Before(c.issuer.NotBefore) ||
		!now.Before(b.deadline) || !b.peer.CurrentEnrollment() {
		c.clearOwnBucketLocked(b.principal.ID())
		return false
	}
	return true
}

func (c *memoryCore) observeOwnLeafLocked(owner string, minStart, maxExpiry, identityDeadline, now time.Time) {
	b := c.ownTokens[owner]
	if b == nil || !c.pruneOwnBucketLocked(b, now) {
		return
	}
	if minStart.Before(b.minLeafStart) {
		b.minLeafStart = minStart
	}
	if maxExpiry.After(b.maxLeafExpiry) {
		b.maxLeafExpiry = maxExpiry
		b.deadline = earliestDeadline(b.maxLeafExpiry, identityDeadline)
		c.scheduleOwnBucketExpiryLocked(b, now)
	}
}

func (c *memoryCore) reconcileOwnTokensLocked(now time.Time) {
	for owner, b := range c.ownTokens {
		deadline := c.identityDeadlineLocked(b.principal, now)
		if !now.Before(deadline) {
			c.clearOwnBucketLocked(owner)
			continue
		}
		b.deadline = earliestDeadline(b.maxLeafExpiry, deadline)
		if c.pruneOwnBucketLocked(b, now) {
			c.scheduleOwnBucketExpiryLocked(b, now)
		}
	}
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
	if len(in.Value) > secretpolicy.MaxOwnTokenValueBytes {
		return writeControlError(w, http.StatusRequestEntityTooLarge, errcode.ValueTooLarge, "Secret value exceeds the 64 KiB limit.", nil)
	}
	if !utf8.Valid(in.Value) || bytes.IndexByte(in.Value, 0) >= 0 {
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Secret value must be valid UTF-8 without NUL bytes.", nil)
	}

	var idBytes [secretpolicy.OwnTokenIDBytes]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return writeOperationError(w, err)
	}
	ref := hex.EncodeToString(idBytes[:])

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
	client := identity.principal().Client()
	clientLimit := c.maxOwnTokenBytesForClientLocked()
	if c.ownTokenBytes+len(storedValue) > c.maxOwnTokenBytes ||
		c.ownTokenBytesByClient[client]+len(storedValue) > clientLimit {
		c.pruneAllLocked(now)
	}
	if c.ownTokenBytes+len(storedValue) > c.maxOwnTokenBytes ||
		c.ownTokenBytesByClient[client]+len(storedValue) > clientLimit {
		c.unlock()
		return writeControlError(w, http.StatusTooManyRequests, errcode.TokenizeCapacity, "The stored secret memory cap for this client or gateway has been reached. Delete unused secrets with \"gw tokenize --delete\", wait for existing secrets to expire, or revoke unused identities and try again.", nil)
	}

	owner := identity.ID()
	b := c.ownTokens[owner]
	if b != nil && !c.pruneOwnBucketLocked(b, now) {
		b = nil
	}
	if b != nil && len(b.tokens) >= maxOwnTokensPerIdentity {
		c.unlock()
		return writeControlError(w, http.StatusTooManyRequests, errcode.TokenizeLimit, "This identity already has 64 stored secrets. Delete unused secrets with \"gw tokenize --delete\" and try again.", nil)
	}
	if b != nil && b.bytes+len(storedValue) > maxOwnTokenBytesPerIdentity {
		c.unlock()
		return writeControlError(w, http.StatusTooManyRequests, errcode.TokenizeCapacity, "This identity's stored secret memory limit has been reached. Delete unused secrets with \"gw tokenize --delete\" and try again.", nil)
	}
	if b != nil && b.tokens[ref] != nil {
		c.unlock()
		return writeControlError(w, http.StatusInternalServerError, errcode.InternalError, "The gateway could not complete this request.", nil)
	}
	if b == nil {
		p := identity.principal()
		minLeafStart, maxLeafExpiry := c.observedLeafWindowLocked(p, now)
		b = &ownTokenBucket{
			principal:     p,
			peer:          identity.peer,
			client:        p.Client(),
			createdAt:     now,
			lastUsedAt:    now,
			minLeafStart:  minLeafStart,
			maxLeafExpiry: maxLeafExpiry,
			deadline:      earliestDeadline(maxLeafExpiry, c.identityDeadlineLocked(p, now)),
			tokens:        make(map[string][]byte),
		}
		if c.ownTokens == nil {
			c.ownTokens = make(map[string]*ownTokenBucket)
		}
		c.ownTokens[owner] = b
		c.scheduleOwnBucketExpiryLocked(b, now)
	}
	b.tokens[ref] = storedValue
	b.bytes += len(storedValue)
	c.ownTokenBytes += len(storedValue)
	if c.ownTokenBytesByClient == nil {
		c.ownTokenBytesByClient = make(map[string]int)
	}
	c.ownTokenBytesByClient[b.client] += len(storedValue)
	stored = true
	b.lastUsedAt = now
	expiresAt := b.deadline
	c.unlock()

	status := jsonResponse(w, http.StatusOK, tokenizeOutput{
		Ref:       secretpolicy.OwnRefPrefix + ref,
		ExpiresAt: expiresAt,
	})
	_ = http.NewResponseController(w).Flush()
	return status
}

func (c *memoryCore) serveDeleteTokenize(w http.ResponseWriter, r *http.Request, identity Identity) int {
	ref := strings.TrimPrefix(r.URL.Path, routeTokenize+"/")
	if err := secretpolicy.ValidateOwnTokenRef(ref); err != nil {
		return writeControlError(w, http.StatusNotFound, errcode.TokenizeNotFound, "Stored secret not found.", nil)
	}
	c.mu.Lock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	owner := identity.ID()
	b := c.ownTokens[owner]
	if b == nil || !c.pruneOwnBucketLocked(b, now) {
		c.mu.Unlock()
		return writeControlError(w, http.StatusNotFound, errcode.TokenizeNotFound, "Stored secret not found.", nil)
	}
	value, ok := b.tokens[ref]
	if !ok {
		c.mu.Unlock()
		return writeControlError(w, http.StatusNotFound, errcode.TokenizeNotFound, "Stored secret not found.", nil)
	}
	if err := gwcompat.Check(r.Context()); err != nil {
		c.mu.Unlock()
		return writeOperationError(w, err)
	}
	c.ownTokenBytes -= len(value)
	c.ownTokenBytesByClient[b.client] -= len(value)
	b.bytes -= len(value)
	if c.ownTokenBytesByClient[b.client] <= 0 {
		delete(c.ownTokenBytesByClient, b.client)
	}
	clear(value[:cap(value)])
	delete(b.tokens, ref)
	if len(b.tokens) == 0 {
		c.clearOwnBucketLocked(owner)
	}
	c.mu.Unlock()

	w.WriteHeader(http.StatusNoContent)
	return http.StatusNoContent
}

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
	c.clearOwnBucketLocked(identity.ID())
	c.mu.Unlock()

	w.WriteHeader(http.StatusNoContent)
	return http.StatusNoContent
}
