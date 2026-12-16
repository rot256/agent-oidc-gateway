package credservice

import (
	"context"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

func (c *memoryCore) IssueSSHCertificate(ctx context.Context, identity Identity, publicKey string) (*sshpolicy.SSHCertificateResult, error) {
	return c.issueSSHCertificate(ctx, identity, publicKey, nil)
}

func (c *memoryCore) issueSSHCertificate(ctx context.Context, identity Identity, publicKey string, fence *requestFence) (*sshpolicy.SSHCertificateResult, error) {
	pub, err := sshpolicy.CheckIssueCertificate(c.sshCASigner, publicKey)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, err
	}
	if fence != nil && fence.ctx.Err() != nil {
		return nil, errOperationFenced
	}
	if err := gwcompat.Check(ctx); err != nil {
		return nil, err
	}
	s := c.active[identity.ID()]
	if s == nil || !c.pruneSessionLocked(s, now) {
		s, err = c.startSlotLocked(identity, now, slotForSSHOnly)
		if err != nil {
			return nil, err
		}
	}
	// The signer is a local key. Publish the certificate and its live slot
	// together, ordered against configuration changes and authority reset.
	validAfter := now.Truncate(time.Second)
	deadline := earliestDeadline(s.deadline, identity.principal().NotAfter())
	if maxTTL := now.Add(sshCertificateTTL); maxTTL.Before(deadline) {
		deadline = maxTTL
	}
	validBefore := deadline.Truncate(time.Second)
	if !validBefore.After(validAfter) {
		c.pruneSessionLocked(s, now)
		return nil, errCertificateValidity
	}
	res, serial, err := sshpolicy.IssueCertificate(c.sshCASigner, pub, s.id, validAfter, validBefore.Sub(validAfter))
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = c.checkIdentityLocked(identity, c.now().UTC())
	}
	if err != nil {
		c.pruneSessionLocked(s, c.now().UTC())
		return nil, err
	}
	if res.ValidBefore.After(s.sshUntil) {
		s.sshUntil = res.ValidBefore
	}
	c.usage.record("ssh_ca_key", now)
	s.lastUsedAt.record(now)
	c.scheduleSlotExpiryLocked(s, now)
	c.queueInfoLocked("ssh_certificate_issued",
		"session", s.id,
		"client", s.client,
		"serial", serial,
		"valid_before", res.ValidBefore.Format(time.RFC3339),
	)
	return res, nil
}

func (c *memoryCore) BoxCredentials(box, account string) (*sshpolicy.BoxCredentials, error) {
	c.mu.Lock()
	defer c.unlock()
	return sshpolicy.LookupBoxCredentials(c.cfg.Boxes, box, account)
}
