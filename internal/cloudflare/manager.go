package cloudflare

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/logtext"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	apiTimeout           = 30 * time.Second
	defaultSweepInterval = 15 * time.Minute
	defaultRetryBase     = time.Second
	defaultRetryAttempts = 8
	maxMintAttempts      = 3
	maxRetryDelay        = time.Minute
	closeGrace           = 10 * time.Second
	verifyInterval       = 30 * time.Second
	expirySkew           = 5 * time.Second
	maxTokenName         = 120

	// Cloudflare resource scopes of zone-level and account-level groups.
	zoneLevel    = "com.cloudflare.api.account.zone"
	accountLevel = "com.cloudflare.api.account"
)

// Option customizes a Manager.
type Option func(*Manager)

// WithInstance sets the gateway instance name used in token names, so that
// gateways sharing an account only ever sweep their own tokens.
func WithInstance(name string) Option { return func(m *Manager) { m.instance = name } }

// WithBaseURL points the manager at another API base URL, such as a fake.
// Forwarded agent traffic goes to the same origin.
func WithBaseURL(u string) Option { return func(m *Manager) { m.baseURL = u } }

// WithUpstreamCA trusts only this CA PEM for API calls and forwarding.
func WithUpstreamCA(pem string) Option { return func(m *Manager) { m.upstreamCA = pem } }

// WithClock overrides the clock used for not_before and expiry checks.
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

// WithRetry overrides the retry backoff for deletes and mints.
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
	lease  string
}

type token struct {
	id         string
	value      secret.String
	client     string
	expiresOn  time.Time
	span       time.Duration
	req        tokenRequest
	released   bool
	done       chan struct{}
	lastVerify time.Time
}

type auditClientKey struct{}

// WithAuditClient attaches the authenticated enrolled client name for token
// lifecycle audit records.
func WithAuditClient(ctx context.Context, client string) context.Context {
	return context.WithValue(ctx, auditClientKey{}, client)
}

func auditClientFromContext(ctx context.Context) string {
	client, _ := ctx.Value(auditClientKey{}).(string)
	return client
}

func appendClientAttr(client string, args ...any) []any {
	if client == "" {
		return args
	}
	return append(args, "client", client)
}

// scopeInfo is a scope's resolved permission groups and resource level, or
// why the scope is refused.
type scopeInfo struct {
	ids    []string
	level  string // zoneLevel or accountLevel
	reason string // gateway-defined refusal enum for audit logs
	err    *Error
}

type keyLock struct {
	mu   sync.Mutex
	refs int
}

// Manager mints, extends and deletes per-grant Cloudflare tokens. Token values
// live only in its memory.
type Manager struct {
	cfg           *Config
	log           *auditlog.Logger
	api           *client
	now           func() time.Time
	instance      string
	namePrefix    string
	sweepName     *regexp.Regexp
	baseURL       string
	origin        string
	upstreamCA    string
	sweepEvery    time.Duration
	retryBase     time.Duration
	retryAttempts int

	ctx         context.Context // cancelled during retirement
	cancel      context.CancelFunc
	stopping    chan struct{} // closed when Close starts
	wg          sync.WaitGroup
	sweepCancel context.CancelFunc
	sweepDone   chan struct{}
	retired     chan struct{}
	mintReady   <-chan struct{} // predecessor sweeps have stopped
	sweepReady  <-chan struct{} // predecessor managers have retired

	mu            sync.Mutex
	closed        bool
	tokenLifetime time.Duration
	tokens        map[key]*token
	locks         map[key]*keyLock
	pending       map[string]int // names of tokens being created
}

var (
	// ErrInvalidBaseURL indicates an invalid Cloudflare API base URL.
	ErrInvalidBaseURL = errors.New("cloudflare: invalid API base URL")
	// ErrInstanceNameTooLong indicates the instance name exceeds the token name budget.
	ErrInstanceNameTooLong = errors.New("cloudflare: instance name is too long for token names")
	// ErrInvalidUpstreamCA indicates the configured upstream CA PEM could not be parsed.
	ErrInvalidUpstreamCA = errors.New("cloudflare: invalid upstream CA PEM")
)

const maxLoggedCloudflareFieldLen = 64

func safeCloudflareID(id string) string {
	return logtext.EscapeHashed(id, maxLoggedCloudflareFieldLen)
}

func safeCloudflareStatus(status string) string {
	return logtext.EscapeHashed(status, maxLoggedCloudflareFieldLen)
}

// New builds a Manager for cfg. Call Start to begin background cleanup.
func New(cfg *Config, log *auditlog.Logger, opts ...Option) (*Manager, error) {
	if log == nil {
		log = auditlog.New(nil, 200)
	}
	lifetime := cfg.EffectiveTokenLifetime()
	if lifetime < MinTokenLifetime || lifetime > MaxTokenLifetime {
		return nil, ErrInvalidTokenLifetime
	}
	m := &Manager{
		cfg:           cfg,
		log:           log,
		now:           time.Now,
		instance:      "default",
		baseURL:       DefaultAPIBaseURL,
		sweepEvery:    defaultSweepInterval,
		retryBase:     defaultRetryBase,
		retryAttempts: defaultRetryAttempts,
		tokenLifetime: lifetime,
		tokens:        make(map[key]*token),
		locks:         make(map[key]*keyLock),
		pending:       make(map[string]int),
	}
	for _, o := range opts {
		o(m)
	}
	u, err := url.Parse(strings.TrimRight(m.baseURL, "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, ErrInvalidBaseURL
	}
	m.baseURL = u.String()
	m.origin = "https://" + strings.ToLower(u.Host)
	m.origin = strings.TrimSuffix(m.origin, ":443")

	m.namePrefix = "gateway-" + m.instance + "-"
	if len(m.namePrefix)+len("gr_")+64 > maxTokenName {
		return nil, ErrInstanceNameTooLong
	}
	// Grant IDs are gr_ plus 64 hex digits. Matching the whole name keeps an
	// instance from sweeping one whose name merely starts with its own.
	m.sweepName = regexp.MustCompile("^" + regexp.QuoteMeta(m.namePrefix) + "gr_[0-9a-f]{64}$")

	tlsCfg := tlsutil.OutboundClientConfig()
	if strings.TrimSpace(m.upstreamCA) != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(m.upstreamCA)) {
			return nil, ErrInvalidUpstreamCA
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
	m.ctx, m.cancel = context.WithCancel(context.Background())
	m.stopping = make(chan struct{})
	m.retired = make(chan struct{})

	for _, p := range cfg.EgressIPs {
		if AnyAddress(p) {
			m.log.Warn("cloudflare_egress_unrestricted",
				"egress", p, "note", "minted tokens accept requests from any address; IP pinning is effectively off")
		}
	}
	return m, nil
}

// Start validates configured scopes once and deletes leftover tokens of this
// instance now and periodically. The gateway keeps no state across restarts,
// so every token named for this instance that this process did not mint is an
// orphan. Start runs when the config is decrypted, i.e. after unlock or reload.
func (m *Manager) Start() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.sweepDone != nil {
		return
	}
	ctx, cancel := context.WithCancel(m.ctx)
	done, ready := make(chan struct{}), m.sweepReady
	m.sweepCancel, m.sweepDone = cancel, done
	go func() {
		defer close(done)
		m.validateScopes(ctx)
		if ready != nil {
			select {
			case <-ready:
			case <-ctx.Done():
				return
			}
		}
		ticker := time.NewTicker(m.sweepEvery)
		defer ticker.Stop()
		for ctx.Err() == nil {
			m.sweep(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

// enter registers an operation that Close must wait for. It fails once Close
// has started.
func (m *Manager) enter() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false
	}
	m.wg.Add(1)
	return true
}

// retire closes admission and stops sweep work. The two barriers distinguish
// when a replacement can mint and when it can start its own sweep.
func (m *Manager) retire() (sweep, retired <-chan struct{}) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed {
		m.closed = true
		close(m.stopping)
		if m.sweepCancel != nil {
			m.sweepCancel()
		}
		go m.finishRetirement()
	}
	return m.sweepDone, m.retired
}

func (m *Manager) finishRetirement() {
	defer close(m.retired)
	m.mu.Lock()
	type held struct {
		k key
		t *token
	}
	var live []held
	for k, t := range m.tokens {
		live = append(live, held{k, t})
	}
	sweep := m.sweepDone
	m.mu.Unlock()
	for _, e := range live {
		m.release(e.k, e.t, "gateway_shutdown")
	}

	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		if sweep != nil {
			<-sweep
		}
		close(done)
	}()
	timer := time.NewTimer(closeGrace)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		m.log.Warn("cloudflare_retirement_waiting")
	}
	m.cancel()
	<-done
	m.api.http.CloseIdleConnections()
}

// Close retires this manager and joins all of its work.
func (m *Manager) Close() {
	_, done := m.retire()
	<-done
}

// Origin is the https origin agents forward to, e.g. https://api.cloudflare.com.
func (m *Manager) Origin() string { return m.origin }

// UpstreamCA is the pinned CA for forwarding, empty for the public API.
func (m *Manager) UpstreamCA() string { return m.upstreamCA }

// SetTokenLifetime updates the lifetime cap applied to subsequent token mints
// and extensions.
func (m *Manager) SetTokenLifetime(d time.Duration) error {
	if d < MinTokenLifetime || d > MaxTokenLifetime {
		return ErrInvalidTokenLifetime
	}
	m.mu.Lock()
	m.tokenLifetime = d
	m.mu.Unlock()
	return nil
}

func (m *Manager) currentTokenLifetime() time.Duration {
	m.mu.Lock()
	d := m.tokenLifetime
	m.mu.Unlock()
	return d
}

func targetExpiry(now, end time.Time, lifetime time.Duration, hasLease bool) time.Time {
	cap := now.Add(lifetime)
	if end.IsZero() || end.After(cap) {
		end = cap
	}
	need := floorSecond(end)
	// Cloudflare accepts whole seconds. A bearer with less than one
	// second left still needs a credential, which its lease will delete.
	if hasLease && !need.After(now) && end.After(now) {
		need = need.Add(time.Second)
	}
	return need
}

func (m *Manager) lockKey(k key) func() {
	m.mu.Lock()
	l := m.locks[k]
	if l == nil {
		l = &keyLock{}
		m.locks[k] = l
	}
	l.refs++
	m.mu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		m.mu.Lock()
		if l.refs--; l.refs == 0 {
			delete(m.locks, k)
		}
		m.mu.Unlock()
	}
}

func floorSecond(t time.Time) time.Time {
	return t.Truncate(time.Second).UTC()
}

// CheckTarget refuses a scope that is disabled or does not fit the target:
// zone-level scopes need a zone, account-level scopes need "account".
func (m *Manager) CheckTarget(ctx context.Context, scope, target string) error {
	info, err := m.scopeInfo(ctx, scope)
	if err != nil {
		return err
	}
	return checkTargetLevel(scope, target, info)
}

func checkTargetLevel(scope, target string, info scopeInfo) error {
	switch {
	case info.level == zoneLevel && target == AccountTarget:
		return scopeError("cloudflare scope %q holds zone-level permission groups and needs a zone target, not %q", scope, AccountTarget)
	case info.level == accountLevel && target != AccountTarget:
		return scopeError("cloudflare scope %q holds account-level permission groups and needs target %q", scope, AccountTarget)
	}
	return nil
}

// Token returns a valid Cloudflare token for (grantID, scope, target).
// It mints or extends up to min(end, now + token_lifetime). grantCtx is the
// grant's lifetime: once it ends the token is deleted.
func (m *Manager) Token(ctx, grantCtx context.Context, grantID, scope, target string, end time.Time) (string, error) {
	return m.token(ctx, grantCtx, key{grant: grantID, scope: scope, target: target}, "", end)
}

func (m *Manager) token(ctx, grantCtx context.Context, k key, resource string, end time.Time) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !m.enter() {
		return "", ErrGrantEnded
	}
	defer m.wg.Done()
	if m.mintReady != nil {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-grantCtx.Done():
			return "", ErrGrantEnded
		case <-m.stopping:
			return "", ErrGrantEnded
		case <-m.mintReady:
		}
	}
	now := m.now()
	lifetime := m.currentTokenLifetime()
	need := targetExpiry(now, end, lifetime, k.lease != "")
	if grantCtx.Err() != nil {
		return "", ErrGrantEnded
	}
	if v, ok := m.cached(grantCtx, k, now, need, lifetime); ok {
		return v, nil
	}
	if !need.After(m.now()) {
		return "", scopeError("the grant ends too soon for a Cloudflare token")
	}
	unlock := m.lockKey(k)
	defer unlock()
	now = m.now()
	lifetime = m.currentTokenLifetime()
	need = targetExpiry(now, end, lifetime, k.lease != "")
	if v, ok := m.cached(grantCtx, k, now, need, lifetime); ok {
		return v, nil
	}
	if !need.After(now) {
		return "", scopeError("the grant ends too soon for a Cloudflare token")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// Finish the API calls even if the caller goes away, so a created token is
	// always recorded (and later deleted), but stop at shutdown.
	callCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*apiTimeout)
	defer cancel()
	defer context.AfterFunc(m.ctx, cancel)()

	m.mu.Lock()
	cur, closed := m.tokens[k], m.closed
	var curExpires time.Time
	if cur != nil {
		curExpires = cur.expiresOn
	}
	m.mu.Unlock()
	if closed || grantCtx.Err() != nil {
		return "", ErrGrantEnded
	}
	// Extend a token that is still live; once expired, mint a fresh token
	// instead of extending it.
	if cur != nil && m.now().Before(curExpires) {
		err := m.extend(callCtx, k, cur, now, need)
		m.mu.Lock()
		closedNow := m.closed
		stillHeld := m.tokens[k] == cur && !cur.released
		expiresOn := cur.expiresOn
		m.mu.Unlock()
		if closedNow || grantCtx.Err() != nil {
			return "", ErrGrantEnded
		}
		if err == nil && stillHeld && m.now().Before(expiresOn) {
			return cur.value.Reveal(), nil
		}
		// Keep serving a live token after a failed extension so a transient
		// update error never replaces or breaks an active token before expiry;
		// later requests retry the extension. Mint early only if Cloudflare
		// confirmed the token is gone (404), it was invalidated, or it expired
		// while the update was in flight.
		if err != nil && stillHeld && !isNotFound(err) && m.now().Before(expiresOn) {
			return cur.value.Reveal(), nil
		}
		// Recompute the target expiry after the obsolete/failed update before
		// minting a replacement.
		now = m.now()
		lifetime = m.currentTokenLifetime()
		need = targetExpiry(now, end, lifetime, k.lease != "")
		if !need.After(now) {
			return "", scopeError("the grant ends too soon for a Cloudflare token")
		}
	}
	return m.mint(callCtx, grantCtx, k, resource, now, need)
}

// cached serves a still-valid token until at most half of min(token span,
// token_lifetime) (at least expirySkew) remains when a longer deadline is
// available, so active use extends before expiry without updating on every
// request. Tokens are never renewed in the background.
func (m *Manager) cached(grantCtx context.Context, k key, now, need time.Time, lifetime time.Duration) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tokens[k]
	if m.closed || t == nil || t.released || !now.Before(t.expiresOn) || !now.Before(need) || grantCtx.Err() != nil {
		return "", false
	}
	threshold := max(min(t.span, lifetime)/2, expirySkew)
	if need.After(t.expiresOn) && !now.Add(threshold).Before(t.expiresOn) {
		return "", false
	}
	return t.value.Reveal(), true
}

func (m *Manager) extend(ctx context.Context, k key, t *token, now, need time.Time) error {
	req := t.req
	req.ExpiresOn = formatTime(need)
	if err := m.api.updateToken(ctx, t.id, req); err != nil {
		m.log.Warn("cloudflare_token_extend_failed",
			"grant", k.grant, "scope", k.scope, "target", k.target,
			"cloudflare_id", safeCloudflareID(t.id), "error", auditError(err))
		return err
	}
	m.mu.Lock()
	t.req = req
	t.expiresOn = need
	t.span = need.Sub(floorSecond(now))
	m.mu.Unlock()
	m.log.Info("cloudflare_token_extended",
		appendClientAttr(t.client, "grant", k.grant, "scope", k.scope, "target", k.target,
			"cloudflare_id", safeCloudflareID(t.id), "expires_on", req.ExpiresOn)...)
	return nil
}

// Rejected reports that the upstream answered status to a request carrying
// value. On 401 or 403 the manager verifies the cached bearer itself with
// Cloudflare (at most every 30 s per token): if Cloudflare no longer accepts
// it, or it now names another or an inactive token (deleted, deactivated or
// rolled out of band), the token is dropped so the next request mints a new
// one. Verifying instead of trusting the status keeps an agent from forcing
// token churn with requests that are merely forbidden.
func (m *Manager) Rejected(grantID, scope, target, value string, status int) {
	m.rejected(key{grant: grantID, scope: scope, target: target}, value, status)
}

func (m *Manager) rejected(k key, value string, status int) {
	if status != http.StatusUnauthorized && status != http.StatusForbidden {
		return
	}
	now := m.now()
	m.mu.Lock()
	t := m.tokens[k]
	if t == nil || t.value.Reveal() != value || t.released || now.Sub(t.lastVerify) < verifyInterval {
		m.mu.Unlock()
		return
	}
	t.lastVerify = now
	m.mu.Unlock()
	if !m.enter() {
		return
	}
	go func() {
		defer m.wg.Done()
		ctx, cancel := context.WithTimeout(m.ctx, apiTimeout)
		defer cancel()
		info, err := m.api.verifyToken(ctx, t.value.Reveal())
		var apiErr *APIError
		switch {
		case err == nil && info.ID == t.id && info.Status == "active":
			return
		case err != nil && !(errors.As(err, &apiErr) && apiErr.Status >= 400 && apiErr.Status < 500 && apiErr.Status != http.StatusTooManyRequests):
			m.log.Warn("cloudflare_token_check_failed",
				"grant", k.grant, "cloudflare_id", safeCloudflareID(t.id), "error", auditError(err))
			return
		}
		m.log.Warn("cloudflare_token_gone",
			"grant", k.grant, "scope", k.scope, "target", k.target,
			"cloudflare_id", safeCloudflareID(t.id), "status", safeCloudflareStatus(info.Status), "upstream_status", status)
		m.release(k, t, "rejected_upstream")
	}()
}

// retry runs fn up to maxMintAttempts times while it fails transiently.
func (m *Manager) retry(ctx context.Context, op string, k key, fn func() error) error {
	delay := m.retryBase
	attempts := min(maxMintAttempts, m.retryAttempts)
	var err error
	for attempt := 1; attempt <= attempts; attempt++ {
		if err = fn(); err == nil || !isTransient(err) {
			return err
		}
		attrs := []any{"op", op, "grant", k.grant, "scope", k.scope, "attempt", attempt, "error", auditError(err)}
		if k.target != "" {
			attrs = append(attrs, "target", k.target)
		}
		m.log.Warn("cloudflare_api_retry", attrs...)
		if attempt == attempts {
			break
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(delay):
		}
		delay = min(delay*2, maxRetryDelay)
	}
	return err
}

func (m *Manager) mint(ctx, grantCtx context.Context, k key, resource string, now, need time.Time) (string, error) {
	auditClient := auditClientFromContext(ctx)
	req, err := m.buildRequest(ctx, k, resource, need)
	if err != nil {
		m.log.Warn("cloudflare_token_mint_failed",
			appendClientAttr(auditClient, "grant", k.grant, "error", auditError(err))...)
		return "", err
	}

	m.mu.Lock()
	if m.closed || grantCtx.Err() != nil {
		m.mu.Unlock()
		return "", ErrGrantEnded
	}
	m.pending[req.Name]++
	m.mu.Unlock()

	var info tokenInfo
	err = m.retry(ctx, "create_token", k, func() error {
		var cerr error
		info, cerr = m.api.createToken(ctx, req)
		return cerr
	})

	m.mu.Lock()
	if m.pending[req.Name]--; m.pending[req.Name] <= 0 {
		delete(m.pending, req.Name)
	}
	if err != nil {
		m.mu.Unlock()
		m.log.Warn("cloudflare_token_mint_failed",
			appendClientAttr(auditClient, "grant", k.grant, "scope", k.scope, "target", k.target, "error", auditError(err))...)
		return "", apiFailure("create the token", err)
	}
	t := &token{id: info.ID, value: info.Value, client: auditClient, expiresOn: need, span: need.Sub(floorSecond(now)), req: req, done: make(chan struct{})}
	if !sameCondition(info.Condition, req.Condition) {
		// Never use a token whose IP condition Cloudflare did not confirm.
		t.released = true
		m.wg.Add(1)
		m.mu.Unlock()
		m.log.Warn("cloudflare_token_condition_unconfirmed",
			appendClientAttr(auditClient, "grant", k.grant, "scope", k.scope, "target", k.target, "cloudflare_id", safeCloudflareID(info.ID))...)
		go m.deleteWithRetry(k, t, "ip_condition_unconfirmed")
		return "", mintError("Cloudflare did not confirm the IP condition on the new token", nil)
	}
	if grantCtx.Err() != nil || m.closed {
		// The grant ended while minting: never hand the token out.
		t.released = true
		m.wg.Add(1)
		m.mu.Unlock()
		m.log.Info("cloudflare_token_minted",
			appendClientAttr(auditClient, "grant", k.grant, "scope", k.scope, "target", k.target,
				"cloudflare_id", safeCloudflareID(info.ID), "expires_on", req.ExpiresOn)...)
		go m.deleteWithRetry(k, t, "grant_ended_during_mint")
		return "", ErrGrantEnded
	}
	old := m.tokens[k]
	m.tokens[k] = t
	m.wg.Add(1)
	m.mu.Unlock()

	m.log.Info("cloudflare_token_minted",
		appendClientAttr(auditClient, "grant", k.grant, "scope", k.scope, "target", k.target,
			"cloudflare_id", safeCloudflareID(info.ID), "not_before", req.NotBefore, "expires_on", req.ExpiresOn)...)

	if old != nil {
		m.release(k, old, "replaced")
	}
	go func() {
		defer m.wg.Done()
		select {
		case <-grantCtx.Done():
			m.release(k, t, "grant_ended")
		case <-t.done:
		case <-m.stopping: // Close releases every live token itself.
		}
	}()
	return info.Value.Reveal(), nil
}

// sameCondition reports whether Cloudflare echoed exactly the requested IP
// condition.
func sameCondition(got, want *tokenCondition) bool {
	if got == nil || want == nil {
		return got == want
	}
	norm := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, s := range in {
			if p, err := parsePrefix(s); err == nil {
				out = append(out, p.String())
			} else {
				out = append(out, s)
			}
		}
		slices.Sort(out)
		return out
	}
	return slices.Equal(norm(got.RequestIP.In), norm(want.RequestIP.In))
}

func (m *Manager) buildRequest(ctx context.Context, k key, approvedResource string, need time.Time) (tokenRequest, error) {
	info, err := m.scopeInfo(ctx, k.scope)
	if err != nil {
		return tokenRequest{}, err
	}
	if err := checkTargetLevel(k.scope, k.target, info); err != nil {
		return tokenRequest{}, err
	}
	var resource string
	if k.target == AccountTarget {
		resource = "com.cloudflare.api.account." + m.cfg.AccountID
	} else {
		zone := approvedResource
		if zone == "" {
			var err error
			zone, err = m.zoneID(ctx, k)
			if err != nil {
				return tokenRequest{}, err
			}
		}
		resource = "com.cloudflare.api.account.zone." + zone
	}
	refs := make([]permissionRef, len(info.ids))
	for i, g := range info.ids {
		refs[i] = permissionRef{ID: g}
	}
	return tokenRequest{
		Name: m.namePrefix + k.grant,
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

func (m *Manager) zoneID(ctx context.Context, k key) (string, error) {
	name := k.target
	var id string
	// Do not put the zone name in retry records until the lookup confirms it.
	err := m.retry(ctx, "lookup_zone", key{grant: k.grant, scope: k.scope}, func() error {
		var zerr error
		id, zerr = m.api.zoneID(ctx, name)
		return zerr
	})
	switch {
	case errors.Is(err, errZoneNotFound):
		return "", mintError(fmt.Sprintf("zone %q is not in the Cloudflare account", name), err)
	case err != nil:
		return "", apiFailure("look up the zone", err)
	}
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
	if t.done != nil {
		close(t.done)
	}
	m.wg.Add(1)
	m.mu.Unlock()
	go m.deleteWithRetry(k, t, reason)
}

// deleteWithRetry deletes a token, retrying with exponential backoff and
// logging every attempt. If every attempt fails, the periodic sweep retries.
// The caller must have called m.wg.Add(1).
func (m *Manager) deleteWithRetry(k key, t *token, reason string) {
	defer m.wg.Done()
	delay := m.retryBase
	for attempt := 1; attempt <= m.retryAttempts; attempt++ {
		ctx, cancel := context.WithTimeout(m.ctx, apiTimeout)
		err := m.api.deleteToken(ctx, t.id)
		cancel()
		if err == nil || isNotFound(err) {
			m.log.Info("cloudflare_token_deleted",
				appendClientAttr(t.client, "grant", k.grant, "scope", k.scope, "target", k.target,
					"cloudflare_id", safeCloudflareID(t.id), "reason", reason, "attempt", attempt,
					"already_gone", err != nil)...)
			return
		}
		m.log.Warn("cloudflare_token_delete_failed",
			"grant", k.grant, "scope", k.scope, "target", k.target,
			"cloudflare_id", safeCloudflareID(t.id), "reason", reason, "attempt", attempt, "error", auditError(err))
		if attempt == m.retryAttempts {
			break
		}
		select {
		case <-m.ctx.Done():
			m.log.Warn("cloudflare_token_delete_abandoned",
				appendClientAttr(t.client, "grant", k.grant, "cloudflare_id", safeCloudflareID(t.id), "reason", "gateway_shutdown")...)
			return
		case <-time.After(delay):
		}
		delay = min(delay*2, maxRetryDelay)
	}
	m.log.Warn("cloudflare_token_delete_abandoned",
		appendClientAttr(t.client, "grant", k.grant, "cloudflare_id", safeCloudflareID(t.id), "reason", "retries_exhausted")...)
}

// sweep deletes this instance's tokens that this process does not hold.
func (m *Manager) sweep(parent context.Context) {
	if parent.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 4*apiTimeout)
	defer cancel()
	list, err := m.api.listTokens(ctx)
	if err != nil {
		m.log.Warn("cloudflare_orphan_sweep_failed", "error", auditError(err))
		return
	}
	for _, t := range list {
		if ctx.Err() != nil {
			return
		}
		if !m.sweepName.MatchString(t.Name) {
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
		grant := strings.TrimPrefix(t.Name, m.namePrefix)
		dctx, dcancel := context.WithTimeout(ctx, apiTimeout)
		err := m.api.deleteToken(dctx, t.ID)
		dcancel()
		if err != nil && !isNotFound(err) {
			m.log.Warn("cloudflare_orphan_delete_failed",
				"grant", grant, "cloudflare_id", safeCloudflareID(t.ID), "status", safeCloudflareStatus(t.Status), "error", auditError(err))
			continue
		}
		m.log.Info("cloudflare_orphan_deleted", "grant", grant, "cloudflare_id", safeCloudflareID(t.ID), "status", safeCloudflareStatus(t.Status))
	}
}

// validateScopes checks every configured scope once at startup/reload without
// caching permission groups so misconfigured scopes are reported to the
// operator immediately.
func (m *Manager) validateScopes(parent context.Context) {
	if parent.Err() != nil || len(m.cfg.Scopes) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(parent, apiTimeout)
	defer cancel()
	byID, byName, err := m.fetchPermissionGroups(ctx, "")
	if err != nil {
		m.log.Warn("cloudflare_permission_groups_failed", "error", auditError(err))
		return
	}
	names := make([]string, 0, len(m.cfg.Scopes))
	for name := range m.cfg.Scopes {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		info := resolveScope(name, m.cfg.Scopes[name], byID, byName)
		if info.err != nil {
			m.log.Error("cloudflare_scope_refused", "scope", name, "reason", info.err.public)
		}
	}
}

func (m *Manager) fetchPermissionGroups(ctx context.Context, scope string) (map[string]permissionGroup, map[string][]permissionGroup, error) {
	var list []permissionGroup
	err := m.retry(ctx, "list_permission_groups", key{scope: scope}, func() error {
		var lerr error
		list, lerr = m.api.permissionGroups(ctx)
		return lerr
	})
	if err != nil {
		return nil, nil, apiFailure("list permission groups", err)
	}
	byID := make(map[string]permissionGroup, len(list))
	byName := make(map[string][]permissionGroup, len(list))
	for _, g := range list {
		byID[g.ID] = g
		n := strings.ToLower(strings.TrimSpace(g.Name))
		byName[n] = append(byName[n], g)
	}
	return byID, byName, nil
}

// scopeInfo fetches Cloudflare's permission groups for this request and checks
// the requested scope: each entry (ID or name) must exist, must not manage
// tokens or members, and must apply to zones or to the account without mixing.
func (m *Manager) scopeInfo(ctx context.Context, scope string) (scopeInfo, error) {
	s, ok := m.cfg.Scopes[scope]
	if !ok {
		return scopeInfo{}, scopeError("unknown cloudflare scope %q", scope)
	}
	byID, byName, err := m.fetchPermissionGroups(ctx, scope)
	if err != nil {
		return scopeInfo{}, err
	}
	info := resolveScope(scope, s, byID, byName)
	if info.err != nil {
		m.log.Warn("cloudflare_scope_refused", "scope", scope, "reason", info.reason)
		return scopeInfo{}, info.err
	}
	return info, nil
}

func resolveScope(name string, s Scope, byID map[string]permissionGroup, byName map[string][]permissionGroup) scopeInfo {
	var info scopeInfo
	for _, entry := range s.PermissionGroups {
		var g permissionGroup
		if reHexID.MatchString(entry) {
			found, ok := byID[entry]
			if !ok {
				info.reason = "missing_group"
				info.err = scopeError("cloudflare scope %q is disabled: permission group %s does not exist", name, entry)
				return info
			}
			g = found
		} else {
			matches := byName[strings.ToLower(strings.TrimSpace(entry))]
			switch len(matches) {
			case 0:
				info.reason = "unknown_group"
				info.err = scopeError("cloudflare scope %q is disabled: unknown permission group %q", name, entry)
				return info
			case 1:
				g = matches[0]
			default:
				info.reason = "ambiguous_group"
				info.err = scopeError("cloudflare scope %q is disabled: permission group name %q is ambiguous; use its ID", name, entry)
				return info
			}
		}
		if ForbiddenGroup(g.Name) {
			info.reason = "forbidden_group"
			info.err = scopeError("cloudflare scope %q is disabled: permission group %q is forbidden (token, member, role, user, billing or account administration)", name, g.Name)
			return info
		}
		var level string
		switch {
		case len(g.Scopes) == 1 && g.Scopes[0] == zoneLevel:
			level = zoneLevel
		case len(g.Scopes) == 1 && g.Scopes[0] == accountLevel:
			level = accountLevel
		default:
			info.reason = "unsupported_scope"
			info.err = scopeError("cloudflare scope %q is disabled: permission group %q applies to %s, not to zones or the account", name, g.Name, strings.Join(g.Scopes, ", "))
			return info
		}
		if info.level != "" && info.level != level {
			info.reason = "mixed_scope"
			info.err = scopeError("cloudflare scope %q is disabled: it mixes zone-level and account-level permission groups", name)
			return info
		}
		info.level = level
		info.ids = append(info.ids, g.ID)
	}
	return info
}
