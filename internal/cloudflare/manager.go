package cloudflare

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	// tokenNamePrefix starts the name of every minted token. Grant IDs start
	// with "gr_", so minted tokens are named gateway-gr_<hex>. Orphan cleanup
	// only ever deletes tokens with this prefix.
	tokenNamePrefix = "gateway-gr_"

	apiTimeout           = 30 * time.Second
	defaultSweepInterval = 15 * time.Minute
	defaultRetryBase     = time.Second
	defaultRetryAttempts = 8
	maxRetryDelay        = time.Minute
	closeGrace           = 10 * time.Second
)

// ErrGrantEnded is returned when the grant ended before a token was ready.
var ErrGrantEnded = errors.New("grant ended")

// Option customizes a Manager (for tests).
type Option func(*Manager)

// WithBaseURL points the manager at another API base URL, such as a fake.
// Forwarded agent traffic goes to the same origin.
func WithBaseURL(u string) Option { return func(m *Manager) { m.baseURL = u } }

// WithUpstreamCA trusts only this CA PEM for API calls and forwarding.
func WithUpstreamCA(pem string) Option { return func(m *Manager) { m.upstreamCA = pem } }

// WithClock overrides the clock used for not_before.
func WithClock(now func() time.Time) Option {
	return func(m *Manager) {
		if now != nil {
			m.now = now
		}
	}
}

// WithSweepInterval overrides how often leftover tokens are cleaned up.
func WithSweepInterval(d time.Duration) Option {
	return func(m *Manager) {
		if d > 0 {
			m.sweepEvery = d
		}
	}
}

// WithRetry overrides the delete retry backoff.
func WithRetry(base time.Duration, attempts int) Option {
	return func(m *Manager) {
		if base > 0 {
			m.retryBase = base
		}
		if attempts > 0 {
			m.retryAttempts = attempts
		}
	}
}

type key struct {
	grant  string
	scope  string
	target string
}

type token struct {
	id        string
	value     string
	expiresOn time.Time
	req       tokenRequest
	released  bool
}

// Manager mints, extends and deletes per-grant Cloudflare tokens. Token values
// live only in its memory.
type Manager struct {
	cfg           *Config
	log           *auditlog.Logger
	api           *client
	now           func() time.Time
	baseURL       string
	origin        string
	upstreamCA    string
	sweepEvery    time.Duration
	retryBase     time.Duration
	retryAttempts int

	ctx      context.Context
	cancel   context.CancelFunc
	stopping chan struct{} // closed when Close starts
	wg       sync.WaitGroup

	// opMu serializes mint and extend calls so concurrent requests for one
	// grant never mint twice.
	opMu sync.Mutex

	mu      sync.Mutex
	closed  bool
	groups  map[string][]string // scope -> permission group IDs; nil until resolved
	zones   map[string]string   // zone name -> zone ID
	tokens  map[key]*token
	pending map[string]int // names of tokens being created
}

// New builds a Manager for cfg. Call Start to begin background cleanup.
func New(cfg *Config, log *auditlog.Logger, opts ...Option) (*Manager, error) {
	if log == nil {
		log = auditlog.New(nil, 200)
	}
	m := &Manager{
		cfg:           cfg,
		log:           log,
		now:           time.Now,
		baseURL:       DefaultAPIBaseURL,
		sweepEvery:    defaultSweepInterval,
		retryBase:     defaultRetryBase,
		retryAttempts: defaultRetryAttempts,
		zones:         make(map[string]string),
		tokens:        make(map[key]*token),
		pending:       make(map[string]int),
	}
	for _, o := range opts {
		o(m)
	}
	u, err := url.Parse(strings.TrimRight(m.baseURL, "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("cloudflare: invalid API base URL %q", m.baseURL)
	}
	m.baseURL = u.String()
	m.origin = "https://" + strings.ToLower(u.Host)
	if strings.HasSuffix(m.origin, ":443") {
		m.origin = strings.TrimSuffix(m.origin, ":443")
	}

	tlsCfg := tlsutil.OutboundClientConfig()
	if strings.TrimSpace(m.upstreamCA) != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(m.upstreamCA)) {
			return nil, errors.New("cloudflare: invalid upstream CA PEM")
		}
		tlsCfg.RootCAs = pool
	}
	m.api = &client{
		base:      m.baseURL,
		accountID: cfg.AccountID,
		token:     cfg.APIToken,
		http: &http.Client{
			Timeout: apiTimeout,
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				DialContext:         (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
				TLSClientConfig:     tlsCfg,
				ForceAttemptHTTP2:   true,
				TLSHandshakeTimeout: 10 * time.Second,
				IdleConnTimeout:     90 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	if groups, ok := groupsWithoutLookup(cfg); ok {
		m.groups = groups
	}
	m.ctx, m.cancel = context.WithCancel(context.Background())
	m.stopping = make(chan struct{})
	return m, nil
}

// groupsWithoutLookup returns the scope groups when every entry is an ID.
func groupsWithoutLookup(cfg *Config) (map[string][]string, bool) {
	out := make(map[string][]string, len(cfg.Scopes))
	for name, s := range cfg.Scopes {
		for _, g := range s.PermissionGroups {
			if !reGroupID.MatchString(g) {
				return nil, false
			}
		}
		out[name] = slices.Clone(s.PermissionGroups)
	}
	return out, true
}

// Start resolves permission group names and deletes leftover gateway tokens
// now and periodically. The gateway keeps no state across restarts, so every
// gateway-gr_* token that this process did not mint is an orphan.
func (m *Manager) Start() {
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.ensureGroups()
		m.sweep()
		t := time.NewTicker(m.sweepEvery)
		defer t.Stop()
		for {
			select {
			case <-m.stopping:
				return
			case <-t.C:
				m.ensureGroups()
				m.sweep()
			}
		}
	}()
}

// Close deletes every live token, waits briefly for deletes to finish and
// stops background work.
func (m *Manager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	close(m.stopping)
	var live []struct {
		k key
		t *token
	}
	for k, t := range m.tokens {
		live = append(live, struct {
			k key
			t *token
		}{k, t})
	}
	m.mu.Unlock()
	for _, e := range live {
		m.release(e.k, e.t, "gateway_shutdown")
	}

	done := make(chan struct{})
	go func() {
		// Taking opMu waits for an in-flight mint to record its token
		// before waiting on the deletes.
		m.opMu.Lock()
		m.opMu.Unlock()
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(closeGrace):
	}
	m.cancel()
	<-done
}

// Origin is the https origin agents forward to, e.g. https://api.cloudflare.com.
func (m *Manager) Origin() string { return m.origin }

// UpstreamCA is the pinned CA for forwarding, empty for the public API.
func (m *Manager) UpstreamCA() string { return m.upstreamCA }

func ceilSecond(t time.Time) time.Time {
	tr := t.Truncate(time.Second)
	if tr.Before(t) {
		tr = tr.Add(time.Second)
	}
	return tr.UTC()
}

// Token returns a Cloudflare token for (grantID, scope, target) that is valid
// until at least end, minting one or extending the existing one as needed.
// grantCtx is the grant's lifetime: once it ends the token is deleted.
func (m *Manager) Token(ctx, grantCtx context.Context, grantID, scope, target string, end time.Time) (string, error) {
	k := key{grantID, scope, target}
	need := ceilSecond(end)
	if v, ok := m.cached(k, need); ok {
		return v, nil
	}
	if grantCtx.Err() != nil {
		return "", ErrGrantEnded
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()
	if v, ok := m.cached(k, need); ok {
		return v, nil
	}
	// Finish the API call even if the caller goes away, so a created token is
	// always recorded (and later deleted), but stop at shutdown.
	callCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), apiTimeout)
	defer cancel()
	defer context.AfterFunc(m.ctx, cancel)()

	m.mu.Lock()
	cur := m.tokens[k]
	m.mu.Unlock()
	if cur != nil {
		if err := m.extend(callCtx, k, cur, need); err == nil {
			return cur.value, nil
		}
		// Fall through: replace the token with a fresh one.
	}
	return m.mint(callCtx, grantCtx, k, need)
}

func (m *Manager) cached(k key, need time.Time) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t := m.tokens[k]; t != nil && !t.released && !t.expiresOn.Before(need) {
		return t.value, true
	}
	return "", false
}

// Extend moves the expiry of the grant's existing tokens to at least end. It
// runs in the background; a failed extension is retried on next use.
func (m *Manager) Extend(grantID string, end time.Time) {
	need := ceilSecond(end)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	var stale []key
	for k, t := range m.tokens {
		if k.grant == grantID && t.expiresOn.Before(need) {
			stale = append(stale, k)
		}
	}
	if len(stale) == 0 {
		m.mu.Unlock()
		return
	}
	m.wg.Add(1)
	m.mu.Unlock()
	go func() {
		defer m.wg.Done()
		m.opMu.Lock()
		defer m.opMu.Unlock()
		for _, k := range stale {
			m.mu.Lock()
			t := m.tokens[k]
			m.mu.Unlock()
			if t == nil || !t.expiresOn.Before(need) {
				continue
			}
			ctx, cancel := context.WithTimeout(m.ctx, apiTimeout)
			_ = m.extend(ctx, k, t, need)
			cancel()
		}
	}()
}

func (m *Manager) extend(ctx context.Context, k key, t *token, need time.Time) error {
	req := t.req
	req.ExpiresOn = formatTime(need)
	if err := m.api.updateToken(ctx, t.id, req); err != nil {
		m.log.Warn("cloudflare_token_extend_failed",
			"grant", k.grant, "scope", k.scope, "target", k.target,
			"cloudflare_id", t.id, "error", err.Error())
		return err
	}
	m.mu.Lock()
	t.req = req
	t.expiresOn = need
	m.mu.Unlock()
	m.log.Info("cloudflare_token_extended",
		"grant", k.grant, "scope", k.scope, "target", k.target,
		"cloudflare_id", t.id, "expires_on", req.ExpiresOn)
	return nil
}

func (m *Manager) mint(ctx, grantCtx context.Context, k key, need time.Time) (string, error) {
	req, err := m.buildRequest(ctx, k, need)
	if err != nil {
		m.log.Warn("cloudflare_token_mint_failed",
			"grant", k.grant, "scope", k.scope, "target", k.target, "error", err.Error())
		return "", err
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return "", errors.New("gateway is shutting down")
	}
	m.pending[req.Name]++
	m.mu.Unlock()

	info, err := m.api.createToken(ctx, req)

	m.mu.Lock()
	if m.pending[req.Name]--; m.pending[req.Name] <= 0 {
		delete(m.pending, req.Name)
	}
	if err != nil {
		m.mu.Unlock()
		m.log.Warn("cloudflare_token_mint_failed",
			"grant", k.grant, "scope", k.scope, "target", k.target, "error", err.Error())
		return "", err
	}
	t := &token{id: info.ID, value: info.Value, expiresOn: need, req: req}
	if grantCtx.Err() != nil || m.closed {
		// The grant ended while minting: never hand the token out.
		t.released = true
		m.wg.Add(1)
		m.mu.Unlock()
		m.log.Info("cloudflare_token_minted",
			"grant", k.grant, "scope", k.scope, "target", k.target,
			"cloudflare_id", info.ID, "expires_on", req.ExpiresOn)
		go m.deleteWithRetry(k, t.id, "grant_ended_during_mint")
		return "", ErrGrantEnded
	}
	old := m.tokens[k]
	m.tokens[k] = t
	m.wg.Add(1)
	m.mu.Unlock()

	m.log.Info("cloudflare_token_minted",
		"grant", k.grant, "scope", k.scope, "target", k.target,
		"cloudflare_id", info.ID, "not_before", req.NotBefore, "expires_on", req.ExpiresOn)

	if old != nil {
		m.release(k, old, "replaced")
	}
	go func() {
		defer m.wg.Done()
		select {
		case <-grantCtx.Done():
			m.release(k, t, "grant_ended")
		case <-m.stopping: // Close releases every live token itself.
		}
	}()
	return info.Value, nil
}

func (m *Manager) buildRequest(ctx context.Context, k key, need time.Time) (tokenRequest, error) {
	groups, err := m.groupIDs(ctx, k.scope)
	if err != nil {
		return tokenRequest{}, err
	}
	var resource string
	if k.target == AccountTarget {
		resource = "com.cloudflare.api.account." + m.cfg.AccountID
	} else {
		zid, err := m.zoneID(ctx, k.target)
		if err != nil {
			return tokenRequest{}, err
		}
		resource = "com.cloudflare.api.account.zone." + zid
	}
	refs := make([]permissionRef, len(groups))
	for i, g := range groups {
		refs[i] = permissionRef{ID: g}
	}
	return tokenRequest{
		Name: "gateway-" + k.grant,
		Policies: []tokenPolicy{{
			Effect:           "allow",
			PermissionGroups: refs,
			Resources:        map[string]string{resource: "*"},
		}},
		Condition: &tokenCondition{RequestIP: ipCondition{In: slices.Clone(m.cfg.EgressIPs)}},
		NotBefore: formatTime(m.now().Truncate(time.Second)),
		ExpiresOn: formatTime(need),
	}, nil
}

func (m *Manager) zoneID(ctx context.Context, name string) (string, error) {
	m.mu.Lock()
	id, ok := m.zones[name]
	m.mu.Unlock()
	if ok {
		return id, nil
	}
	id, err := m.api.zoneID(ctx, name)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	m.zones[name] = id
	m.mu.Unlock()
	return id, nil
}

// release forgets t and deletes it in the background, once.
func (m *Manager) release(k key, t *token, reason string) {
	m.mu.Lock()
	if m.tokens[k] == t {
		delete(m.tokens, k)
	}
	if t.released {
		m.mu.Unlock()
		return
	}
	t.released = true
	m.wg.Add(1)
	m.mu.Unlock()
	go m.deleteWithRetry(k, t.id, reason)
}

// deleteWithRetry deletes a token, retrying with exponential backoff and
// logging every attempt. If every attempt fails, the periodic sweep retries.
// The caller must have called m.wg.Add(1).
func (m *Manager) deleteWithRetry(k key, id, reason string) {
	defer m.wg.Done()
	delay := m.retryBase
	for attempt := 1; attempt <= m.retryAttempts; attempt++ {
		ctx, cancel := context.WithTimeout(m.ctx, apiTimeout)
		err := m.api.deleteToken(ctx, id)
		cancel()
		if err == nil || isNotFound(err) {
			m.log.Info("cloudflare_token_deleted",
				"grant", k.grant, "scope", k.scope, "target", k.target,
				"cloudflare_id", id, "reason", reason, "attempt", attempt,
				"already_gone", err != nil)
			return
		}
		m.log.Warn("cloudflare_token_delete_failed",
			"grant", k.grant, "scope", k.scope, "target", k.target,
			"cloudflare_id", id, "reason", reason, "attempt", attempt, "error", err.Error())
		if attempt == m.retryAttempts {
			break
		}
		select {
		case <-m.ctx.Done():
			m.log.Warn("cloudflare_token_delete_abandoned",
				"grant", k.grant, "cloudflare_id", id, "reason", "gateway_shutdown")
			return
		case <-time.After(delay):
		}
		delay = min(delay*2, maxRetryDelay)
	}
	m.log.Warn("cloudflare_token_delete_abandoned",
		"grant", k.grant, "cloudflare_id", id, "reason", "retries_exhausted")
}

// sweep deletes gateway-gr_* tokens this process does not hold.
func (m *Manager) sweep() {
	ctx, cancel := context.WithTimeout(m.ctx, 2*apiTimeout)
	defer cancel()
	list, err := m.api.listTokens(ctx)
	if err != nil {
		m.log.Warn("cloudflare_orphan_sweep_failed", "error", err.Error())
		return
	}
	for _, t := range list {
		if !strings.HasPrefix(t.Name, tokenNamePrefix) {
			continue
		}
		m.mu.Lock()
		_, busy := m.pending[t.Name]
		held := false
		for _, tok := range m.tokens {
			if tok.id == t.ID {
				held = true
				break
			}
		}
		m.mu.Unlock()
		if busy || held {
			continue
		}
		grant := strings.TrimPrefix(t.Name, "gateway-")
		dctx, dcancel := context.WithTimeout(m.ctx, apiTimeout)
		err := m.api.deleteToken(dctx, t.ID)
		dcancel()
		if err != nil && !isNotFound(err) {
			m.log.Warn("cloudflare_orphan_delete_failed",
				"grant", grant, "cloudflare_id", t.ID, "status", t.Status, "error", err.Error())
			continue
		}
		m.log.Info("cloudflare_orphan_deleted", "grant", grant, "cloudflare_id", t.ID, "status", t.Status)
	}
}

func (m *Manager) groupIDs(ctx context.Context, scope string) ([]string, error) {
	m.mu.Lock()
	groups := m.groups
	m.mu.Unlock()
	if groups == nil {
		if err := m.resolveGroups(ctx); err != nil {
			return nil, err
		}
		m.mu.Lock()
		groups = m.groups
		m.mu.Unlock()
	}
	ids, ok := groups[scope]
	if !ok {
		return nil, fmt.Errorf("unknown cloudflare scope %q", scope)
	}
	return ids, nil
}

func (m *Manager) ensureGroups() {
	m.mu.Lock()
	done := m.groups != nil
	m.mu.Unlock()
	if done {
		return
	}
	ctx, cancel := context.WithTimeout(m.ctx, apiTimeout)
	defer cancel()
	if err := m.resolveGroups(ctx); err != nil {
		m.log.Warn("cloudflare_permission_groups_failed", "error", err.Error())
	}
}

// resolveGroups maps permission group names to IDs through the API.
func (m *Manager) resolveGroups(ctx context.Context) error {
	list, err := m.api.permissionGroups(ctx)
	if err != nil {
		return fmt.Errorf("resolve cloudflare permission groups: %w", err)
	}
	byName := make(map[string][]string, len(list))
	for _, g := range list {
		n := strings.ToLower(strings.TrimSpace(g.Name))
		byName[n] = append(byName[n], g.ID)
	}
	out := make(map[string][]string, len(m.cfg.Scopes))
	for scope, s := range m.cfg.Scopes {
		ids := make([]string, 0, len(s.PermissionGroups))
		for _, g := range s.PermissionGroups {
			if reGroupID.MatchString(g) {
				ids = append(ids, g)
				continue
			}
			matches := byName[strings.ToLower(strings.TrimSpace(g))]
			switch len(matches) {
			case 0:
				return fmt.Errorf("cloudflare scope %q: unknown permission group %q", scope, g)
			case 1:
				ids = append(ids, matches[0])
			default:
				return fmt.Errorf("cloudflare scope %q: permission group name %q is ambiguous (%s); use an ID", scope, g, strings.Join(matches, ", "))
			}
		}
		out[scope] = ids
	}
	m.mu.Lock()
	m.groups = out
	m.mu.Unlock()
	m.log.Info("cloudflare_permission_groups_resolved", "scopes", len(out))
	return nil
}
