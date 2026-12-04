package credservice

import (
	"crypto/sha256"
	"net/http"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
)

func (m *Manager) ServeAWSCredentials(w http.ResponseWriter, r *http.Request) {
	c, err := m.getCore()
	if err != nil {
		http.Error(w, "locked", http.StatusServiceUnavailable)
		return
	}
	c.awsCredentials.ServeHTTP(w, r)
}

func (c *memoryCore) authorizeAWSToken(raw, template string) (aws.Authorization, bool) {
	if !strings.HasPrefix(raw, tokenPrefix) {
		return aws.Authorization{}, false
	}
	hash := sha256.Sum256([]byte(raw))
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now().UTC()
	rec, ok := c.tokensByHash[hash]
	if !ok || rec.awsLease == nil || rec.awsLease.Target.Template != template {
		return aws.Authorization{}, false
	}
	s, ok := c.sessionsByID[rec.sessionID]
	if !ok || !c.pruneSessionLocked(s, now) {
		return aws.Authorization{}, false
	}
	g, ok := s.grants[rec.grantID]
	if !ok || !c.isGrantLiveLocked(g, now) || g.ctx.Err() != nil {
		return aws.Authorization{}, false
	}
	s.lastUsedAt = now
	g.lastUsedAt = now
	return aws.Authorization{
		SessionID: rec.sessionID,
		GrantID:   rec.grantID,
		ExpiresAt: g.expiresAt,
		Context:   g.ctx,
		Lease:     rec.awsLease,
	}, true
}
