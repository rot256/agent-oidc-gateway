package credservice

import (
	"sync"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
)

// credentialUsage is observational only. Backend work can finish outside the
// authority lock, so it has its own lock and only accepts configured names.
type credentialUsage struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (u *credentialUsage) configure(rows []cfgval.CredentialSummary) {
	u.mu.Lock()
	defer u.mu.Unlock()
	next := make(map[string]time.Time, len(rows))
	for _, row := range rows {
		next[row.Name] = u.last[row.Name]
	}
	u.last = next
}
func (u *credentialUsage) record(name string, at time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if prev, ok := u.last[name]; ok && at.After(prev) {
		u.last[name] = at.UTC()
	}
}
func (u *credentialUsage) snapshot() map[string]time.Time {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make(map[string]time.Time, len(u.last))
	for k, v := range u.last {
		out[k] = v
	}
	return out
}

// RecordCredentialUse lets connection handlers report completed handshakes
// without exposing credential material or tying usage to any particular grant.
func (m *Manager) RecordCredentialUse(name string) {
	if c, err := m.getCore(); err == nil {
		c.usage.record(name, c.now())
	}
}
