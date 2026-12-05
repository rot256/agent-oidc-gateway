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
	c.mu.RLock()
	handler := c.awsCredentials
	c.mu.RUnlock()
	handler.ServeHTTP(w, r)
}

func (c *memoryCore) authorizeAWSTokenFor(handler *aws.Handler, raw, template string) (aws.Authorization, bool) {
	if !strings.HasPrefix(raw, tokenPrefix) {
		return aws.Authorization{}, false
	}
	hash := sha256.Sum256([]byte(raw))
	c.mu.RLock()
	defer c.mu.RUnlock()

	if handler != c.awsCredentials {
		return aws.Authorization{}, false
	}
	now := c.now().UTC()
	rec := c.tokensByHash[hash]
	if rec == nil || !aws.IsPermission(rec.key.pair.Permission) || rec.key.pair.Target.AWS.Template != template {
		return aws.Authorization{}, false
	}
	s := c.sessionsByID[rec.sessionID]
	g := c.bestTokenGrantLocked(rec, now)
	if s == nil || g == nil {
		return aws.Authorization{}, false
	}
	c.useTokenLocked(s, rec, now)
	g = c.bestTokenGrantLocked(rec, now)
	return aws.Authorization{
		SessionID:    s.id,
		GrantID:      g.id,
		ExpiresAt:    g.expiry(),
		Context:      g.ctx,
		TokenContext: rec.ctx,
		Lease:        g.awsLease,
	}, true
}

// buildAWS binds the handler's policy snapshot to the token lookup so a
// request holding a retired handler cannot redeem a newly minted token.
func (c *memoryCore) buildAWS(cfg aws.Config) *aws.Handler {
	var handler *aws.Handler
	handler = aws.NewHandler(cfg, func(raw, template string) (aws.Authorization, bool) {
		return c.authorizeAWSTokenFor(handler, raw, template)
	}, c.log, c.now)
	return handler
}
