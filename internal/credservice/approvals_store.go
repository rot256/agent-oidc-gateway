package credservice

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// Only human decisions cross restarts. Session IDs, provider leases, bearers,
// pending requests, automatic grants and decision caches are process-local.
type approvalStore struct {
	path string
	seal cipher.AEAD
}
type savedSession struct {
	Leaf     []byte
	Deadline time.Time
	Grants   []savedGrant
	Intents  []savedIntent
}
type savedApproval struct {
	ID, Actor, Issuer, Subject, Lifetime string
	Groups                               []string
	Approved, Used                       time.Time
	Duration, Maximum                    time.Duration
	Refresh                              bool
}
type savedGrant struct {
	savedApproval
	Pair                                        grants.Pair
	RepoID                                      int64
	Capability                                  config.CapabilityRef
	Description, Definition, SourceIP, Resource string
	Members, Scope                              []grants.Pair
	Limit, Remaining                            int
}
type savedIntent struct {
	savedApproval
	Request, Text string
	Created       time.Time
	Deadline      time.Time
}

func (g *grantState) manual() bool {
	return g.standing == nil && !g.revoked && !g.autoApproved && g.autoIntentID == "" && !g.storedCreator && g.approvedBy != "" && len(g.pairs) == 1
}

func (c *memoryCore) snapshotLocked() []savedSession {
	var out []savedSession
	for _, s := range c.active {
		row := savedSession{Deadline: s.deadline}
		for _, id := range s.grantOrder {
			g := s.grants[id]
			if g == nil || !g.manual() {
				continue
			}
			row.Grants = append(row.Grants, savedGrant{
				savedApproval: savedApproval{g.id, g.approvedBy, g.approverIssuer, g.approverSub, g.lifetime, g.approverGroups, g.approvedAt, g.lastUsedAt.at(), g.accessDuration, g.maxLifetime, g.refreshable},
				Pair:          g.pairs[0], RepoID: g.repoBindings[repoSlug(g.pairs[0])].id, Capability: g.capability, Description: g.capabilityDescription, Definition: g.capabilityDefID, SourceIP: g.awsSourceIP(), Resource: g.cloudflareResource, Members: g.capabilityPairs, Scope: g.hetznerScope, Limit: g.maxRedemptions, Remaining: g.rawRemaining,
			})
		}
		for _, it := range s.intents {
			if it.revoked || it.approvedBy == "" || it.approvedCfg == nil || it.approvedCfg.SourceDigest() != c.cfg.SourceDigest() {
				continue
			}
			row.Intents = append(row.Intents, savedIntent{savedApproval{it.id, it.approvedBy, it.approverIssuer, it.approverSub, it.lifetimeLabel, it.approverGroups, it.approvedAt, it.lastUsedAt.at(), it.accessDuration, it.maxLifetime, it.refreshable}, it.requestID, it.text, it.createdAt, it.sessionDeadline})
		}
		if len(row.Grants)+len(row.Intents) > 0 {
			row.Leaf = s.principal.LeafDER()
			if obs, ok := c.observedLeaves[s.principal.ID()]; ok && obs.maxExpiry.Equal(s.maxLeafExpiry) {
				row.Leaf = obs.principal.LeafDER()
			}
			out = append(out, row)
		}
	}
	return out
}

// Include the effective signer and identity even when the configuration
// was constructed directly without a YAML source.
func (c *memoryCore) approvalDigestLocked() [32]byte {
	data, _ := json.Marshal(struct {
		Source                  [32]byte
		SigningKey, Name, Email string
	}{c.cfg.SourceDigest(), c.signingPubKey, c.cfg.GitHub.Identity.Name, c.cfg.GitHub.Identity.Email})
	return sha256.Sum256(data)
}

func (c *memoryCore) restoreApprovals(service *enroll.Service) {
	cfg := c.cfg
	a := cfg.AgentIdentity
	if a == nil || a.NameStateDir == "" || a.CAKey == "" {
		return
	}
	key := sha256.Sum256([]byte("baxter/approvals/v1\x00" + cfg.Instance + "\x00" + a.NamespaceID + "\x00" + a.CAKey))
	block, _ := aes.NewCipher(key[:])
	seal, _ := cipher.NewGCMWithRandomNonce(block)
	store := &approvalStore{filepath.Join(a.NameStateDir, "approvals.v1"), seal}
	data, err := os.ReadFile(store.path)
	var rows []savedSession
	if err == nil {
		digest := c.approvalDigestLocked()
		data, err = seal.Open(nil, nil, data, digest[:])
		if err == nil {
			err = json.Unmarshal(data, &rows)
		}
	}
	// Keep enrollment -> core lock ordering. No restored record can be
	// used before activation releases the manager lock.
	peers := make(map[int]enroll.Peer)
	if err == nil {
		for i, row := range rows {
			if peer, ok := service.RestorePeer(row.Leaf); ok {
				peers[i] = peer
			}
		}
	}
	c.mu.Lock()
	defer c.unlockAsync()
	c.approvals = store
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		c.queueWarnLocked("approval_snapshot_rejected")
	}
	now := c.now().UTC()
	for i, peer := range peers {
		row := rows[i]
		if !now.Before(row.Deadline) {
			continue
		}
		s, err := c.startSlotLocked(Identity{core: c, peer: peer}, now, slotForGrant)
		if err != nil {
			continue
		}
		s.deadline = earliestDeadline(s.deadline, row.Deadline)
		c.scheduleSlotExpiryLocked(s, now)
		for _, v := range row.Grants {
			c.restoreGrantLocked(s, v, now)
		}
		for _, v := range row.Intents {
			c.restoreIntentLocked(s, v, now)
		}
		if len(s.grants)+len(s.intents) == 0 {
			c.endSlotLocked(s, reasonIdentityRetired, now)
		}
	}
	c.approvalsDirty.Store(true)
}

func (c *memoryCore) restoreGrantLocked(s *sessionState, v savedGrant, now time.Time) {
	g := &grantState{id: v.ID, sessionID: s.id, branchPrefix: s.principal.BranchPrefix(), agentName: s.principal.Name(), client: s.client,
		approvedBy: v.Actor, approverGroups: v.Groups, approverIssuer: v.Issuer, approverSub: v.Subject,
		pairs: []grants.Pair{v.Pair}, lifetime: v.Lifetime, approvedAt: v.Approved, accessDuration: v.Duration, maxLifetime: v.Maximum, refreshable: v.Refresh,
		capability: v.Capability, capabilityDescription: v.Description, capabilityPairs: v.Members, capabilityDefID: v.Definition,
		maxRedemptions: v.Limit, rawRemaining: v.Remaining, hetznerScope: v.Scope, cloudflareResource: v.Resource}
	if !v.Used.IsZero() {
		g.lastUsedAt.record(v.Used)
	}
	switch v.Pair.Target.Kind {
	case grants.TargetStoredSecret:
		if c.stored[v.Pair.Target.Secret] == nil {
			return
		}
	case grants.TargetRepo, grants.TargetRepoBranch, grants.TargetRepoTag:
		slug := repoSlug(v.Pair)
		if v.RepoID <= 0 {
			return
		}
		g.repoBindings = map[string]repoBinding{slug: {slug, v.RepoID}}
	}
	if aws.IsPermission(v.Pair.Permission) {
		g.awsLease = aws.NewLease(v.Pair.Target.AWS, v.SourceIP)
	}
	if !g.manual() || !grantStillAllowed(c.cfg, g) || v.Limit > 0 && v.Remaining <= 0 {
		return
	}
	g.ctx, g.cancel = context.WithCancel(s.ctx)
	if !c.isGrantLiveLocked(g, now) {
		g.cancel()
		return
	}
	s.grants[g.id] = g
	s.grantOrder = append(s.grantOrder, g.id)
	c.indexGrantLocked(s, g)
	c.scheduleGrantExpiryLocked(g, now)
}

func (c *memoryCore) restoreIntentLocked(s *sessionState, v savedIntent, now time.Time) {
	ceiling := c.cfg.AutoCeilingForApprover(s.client, v.Actor, v.Groups)
	if len(ceiling) == 0 {
		return
	}
	it := &intentState{id: v.ID, requestID: v.Request, sessionID: s.id, principalID: s.principal.ID(), client: s.client, text: v.Text,
		lifetimeLabel: v.Lifetime, accessDuration: v.Duration, maxLifetime: v.Maximum, refreshable: v.Refresh, createdAt: v.Created, approvedAt: v.Approved, sessionDeadline: earliestDeadline(v.Deadline, s.deadline),
		approvedBy: v.Actor, approverGroups: v.Groups, approverIssuer: v.Issuer, approverSub: v.Subject, approvedCfg: c.cfg, approvedCeiling: ceiling, ceiling: ceiling,
		cache: make(map[decisionCacheKey]cachedDecision), denyCache: make(map[decisionCacheKey]cachedDenial), inflight: make(map[decisionCacheKey]*inflightDecision)}
	if !v.Used.IsZero() {
		it.lastUsedAt.record(v.Used)
	}
	it.ctx, it.cancel = context.WithCancel(s.ctx)
	if !it.isLive(now) {
		it.cancel()
		return
	}
	s.intents = map[string]*intentState{it.id: it}
	s.intentOrder = []string{it.id}
	c.scheduleIntentExpiryLocked(s, it, now)
}

func (c *memoryCore) flushApprovalsLocked() {
	if c.closed || c.approvals == nil || !c.approvalsDirty.Swap(false) {
		return
	}
	if err := c.approvals.write(c.snapshotLocked(), c.approvalDigestLocked()); err != nil {
		// Never leave an older snapshot in place after revocation or redemption.
		if err := os.Remove(c.approvals.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			c.queueWarnLocked("approval_snapshot_removal_failed")
		}
		c.queueWarnLocked("approval_snapshot_write_failed")
		c.approvalsDirty.Store(true)
	}
}

func (a *approvalStore) write(rows []savedSession, digest [32]byte) error {
	var data []byte
	if len(rows) != 0 {
		plain, err := json.Marshal(rows)
		if err != nil {
			return err
		}
		defer clear(plain)
		data = a.seal.Seal(nil, nil, plain, digest[:])
	}
	_, err := replaceSnapshot(a.path, data)
	return err
}

// replaceSnapshot commits a ciphertext file (nil removes it). Once renamed,
// the new contents are visible even if the directory sync subsequently fails.
func replaceSnapshot(path string, data []byte) (changed bool, err error) {
	dir := filepath.Dir(path)
	d, err := os.Open(dir)
	if err != nil {
		return false, err
	}
	defer d.Close()
	if data == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	} else {
		f, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*")
		if err != nil {
			return false, err
		}
		defer os.Remove(f.Name())
		_, err = f.Write(data)
		if err == nil {
			err = f.Sync()
		}
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return false, err
		}
		if err := os.Rename(f.Name(), path); err != nil {
			return false, err
		}
	}
	return true, d.Sync()
}
