// Package enroll implements the gw v3.1 client enrollment, nonallocating
// bootstrap issuer check, on-demand renewal, runtime publication fence, and
// per-request mTLS principal authority checks.
package enroll

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	enrollRateWindow = time.Minute
	// Match the client's 15-minute cadence, allowing for whole-second
	// rounding of the signed issuance time.
	renewThrottleTTL = 15*time.Minute - time.Second
	maxTrackedRenew  = 65536
)

var (
	ErrRestartRequired     = errors.New("enroll: agent-identity name-state-dir and namespace-id changes require restart")
	ErrLocked              = errors.New("enrollment is locked")
	ErrConfigRetired       = errors.New("enroll: activation retired while reload was in flight")
	ErrAlreadyUnlocked     = errors.New("enroll: Baxter is already unlocked")
	ErrBootstrapCAMismatch = errors.New("enroll: decrypted client CA does not match bootstrap client CA")
)

// RuntimeConfig holds the validated configuration inputs needed to activate or
// reload the enrollment runtime.
type RuntimeConfig struct {
	Clients          map[string]config.ClientConfig
	AgentIdentity    *config.AgentIdentityConfig
	AdvertisedOrigin string
}

// RuntimeConfigFromConfig extracts a RuntimeConfig from a parsed Baxter Config.
func RuntimeConfigFromConfig(cfg *config.Config) RuntimeConfig {
	if cfg == nil {
		return RuntimeConfig{}
	}
	clientsCopy := make(map[string]config.ClientConfig, len(cfg.Clients))
	maps.Copy(clientsCopy, cfg.Clients)
	return RuntimeConfig{
		Clients:          clientsCopy,
		AgentIdentity:    cfg.AgentIdentity,
		AdvertisedOrigin: cfg.Agent.HTTPSOrigin,
	}
}

type runtimeState struct {
	nameStateDir     string
	namespaceID      string
	epoch            uint64
	lockSeq          uint64
	locked           bool
	ca               *agentpki.CA
	clients          map[string]config.ClientConfig
	advertisedOrigin string
	certLifetime     time.Duration
	maxIdentityAge   time.Duration
	enrollRateLimit  int
}

// APIError is a structured JSON control error returned by enrollment routes.
type APIError struct {
	Status     int
	Code       errcode.Code
	Message    string
	RetryAfter int
}

func (e *APIError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message)
}

// Option customizes Service (clock, audit logger, renewal and lock hooks).
type Option func(*Service)

// WithClock overrides the clock used for enrollment, renewal, and rate limits.
func WithClock(now func() time.Time) Option {
	return func(s *Service) {
		if now != nil {
			s.now = now
		}
	}
}

// WithLogger sets the structured audit logger.
func WithLogger(log *auditlog.Logger) Option {
	return func(s *Service) {
		if log != nil {
			s.log = log
		}
	}
}

type publishedAuthority struct {
	pool   *x509.CertPool
	live   bool
	fenced bool
	closed bool
}

var closedAuthority = &publishedAuthority{
	pool:   x509.NewCertPool(),
	live:   false,
	closed: true,
}

// Service coordinates client PKI issuance, durable name and enrollment-record
// storage, cutoff and removal commits, runtime publication fencing, and
// per-request mTLS authorization.
//
// All identity state transitions (Lock, Unlock, UnlockRecovered, Reload, Close,
// AuthenticateRequest, ServeEnroll, ServeEnrollCheck, ServeRenew) serialize on
// a single mutex (mu) with strict lock ordering mu -> store.mu, eliminating
// cross-lock deadlocks and post-persistence publication races. Published
// authority (ClientCAPool, liveness, and terminal closed state) is read
// lock-free via a single atomic pointer.
type Service struct {
	lastIssue    time.Time
	renewalGate  func(Peer, func() (time.Time, *APIError)) (*APIError, func())
	onLock       func() func()
	auditEnqueue func(level slog.Level, msg string, args ...any)
	auditDrain   func()
	now          func() time.Time
	log          *auditlog.Logger
	namePicker   func() (string, error)

	published atomic.Pointer[publishedAuthority]

	mu              sync.Mutex
	postUnlock      []func()
	store           *namestore.Store
	state           runtimeState
	lastIssuerCert  *x509.Certificate
	lockedCACert    *x509.Certificate
	bootstrapCACert *x509.Certificate
	enrollWindows   map[string][]time.Time
	renewLast       map[string]time.Time
	maxTrackedRenew int

	// Test-only hooks for deterministic race, expiry, and fence tests.
	afterEnrollDecodeHook func(ctx context.Context)
	afterCheckDecodeHook  func(ctx context.Context)
	afterPersistHook      func(ctx context.Context)
	afterSignHook         func(ctx context.Context)
	beforeCommitHook      func()
	beforePublishHook     func()
}

// WithRenewalGate lets the authority consumer hold its state lock while commit
// checks freshness and publishes the renewal. The gate runs under the enrollment
// lock and must invoke commit synchronously, before observing the replacement.
// Any returned callback runs immediately after the enrollment lock is released.
func WithRenewalGate(gate func(Peer, func() (time.Time, *APIError)) (*APIError, func())) Option {
	return func(s *Service) { s.renewalGate = gate }
}

// WithLockObserver retires consumer authority synchronously under the publication
// lock, including when a namespace write fences the enrollment service. Any
// returned callback runs immediately after the enrollment lock is released.
func WithLockObserver(observe func() func()) Option {
	return func(s *Service) { s.onLock = observe }
}

// WithAuditSink routes enrollment outcomes through a non-blocking queue under
// the enrollment publication lock, invoking drain only after locks release.
func WithAuditSink(enqueue func(level slog.Level, msg string, args ...any), drain func()) Option {
	return func(s *Service) {
		s.auditEnqueue = enqueue
		s.auditDrain = drain
	}
}

// WithBootstrapCACert configures the public client CA certificate trusted for
// mTLS handshakes while the service starts locked before SOPS unlock. No
// signing key or encrypted state is held; requests over that CA receive only
// HTTP 503 locked until Activate publishes the full unlocked authority.
func WithBootstrapCACert(cert *x509.Certificate) Option {
	return func(s *Service) {
		s.lockedCACert = cert
		s.lastIssuerCert = cert
		s.bootstrapCACert = cert
	}
}

// WithNamePicker replaces the source of candidate agent names the namespace
// store draws from (agentname.Random by default); see namestore.Reserve.
func WithNamePicker(pick func() (string, error)) Option {
	return func(s *Service) { s.namePicker = pick }
}

// NewService constructs a Service starting in the locked state. Its ClientCAs
// pool contains only the configured bootstrap CA certificate (or is empty when
// none was supplied), and live authority is false until Activate succeeds.
func NewService(opts ...Option) *Service {
	s := &Service{
		now:             time.Now,
		log:             auditlog.New(nil, 200),
		enrollWindows:   make(map[string][]time.Time),
		renewLast:       make(map[string]time.Time),
		maxTrackedRenew: maxTrackedRenew,
		state: runtimeState{
			epoch:  1,
			locked: true,
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	s.published.Store(&publishedAuthority{pool: s.lockedPool()})
	return s
}

func (s *Service) lockedPool() *x509.CertPool {
	pool := x509.NewCertPool()
	if s.lockedCACert != nil {
		pool.AddCert(s.lockedCACert)
	}
	return pool
}

func (s *Service) unlock() {
	var fns []func()
	if len(s.postUnlock) != 0 {
		fns = s.postUnlock
		s.postUnlock = nil
	}
	s.mu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

// Close withdraws authority permanently, releases the underlying namespace
// store, and transitions the service to locked.
func (s *Service) Close() error {
	s.WithdrawAuthority()
	s.mu.Lock()
	defer s.unlock()
	s.lockLocked()
	if s.store != nil {
		err := s.store.Close()
		s.store = nil
		return err
	}
	return nil
}

func (s *Service) isClosing() bool {
	pub := s.published.Load()
	return pub != nil && pub.closed
}

// publishLocked atomically replaces s.published unless terminal withdrawal
// (closedAuthority) has already occurred.
func (s *Service) publishLocked(next *publishedAuthority) bool {
	for {
		cur := s.published.Load()
		if cur == closedAuthority || (cur != nil && cur.closed) {
			return false
		}
		if s.published.CompareAndSwap(cur, next) {
			return true
		}
	}
}

// WithdrawAuthority permanently transitions published authority to the terminal
// closed sentinel (empty CA pool, live=false, closed=true) in a single atomic
// store so shutdown can fence in-flight peers and prevent any concurrent
// Activate from restoring authority.
func (s *Service) WithdrawAuthority() {
	s.published.Store(closedAuthority)
}

// Lock transitions the enrollment service into the locked state, immediately
// retiring live authority, releasing the private client CA signing key while
// retaining only its public certificate so enrolled agents can still complete
// mTLS handshakes and receive HTTP 503 locked (and for subsequent same-key CA
// checks), and bumping lockSeq and epoch so any in-flight reload cannot undo
// the lock. Terminal shutdown via WithdrawAuthority/Close still empties the
// pool permanently via closedAuthority.
func (s *Service) Lock() {
	s.mu.Lock()
	defer s.unlock()
	s.lockLocked()
}

func (s *Service) lockLocked() {
	if s.state.ca != nil && s.state.ca.Cert != nil {
		s.lastIssuerCert = s.state.ca.Cert
		s.lockedCACert = s.state.ca.Cert
	}
	fenced := s.store != nil && s.store.IsFenced()
	s.publishLocked(&publishedAuthority{pool: s.lockedPool(), fenced: fenced})
	s.state = runtimeState{
		epoch:   s.state.epoch + 1,
		lockSeq: s.state.lockSeq + 1,
		locked:  true,
	}
	if s.onLock != nil {
		if after := s.onLock(); after != nil {
			s.postUnlock = append(s.postUnlock, after)
		}
	}
}

func (s *Service) fencedLocked() bool {
	if s.store == nil || !s.store.IsFenced() {
		return false
	}
	if !s.state.locked {
		s.lockLocked()
	}
	return true
}

// A refused or uncertain namespace write must retire the previously published
// policy even when the store knows that no snapshot bytes changed.
func (s *Service) handleWriteFailureLocked(err error) {
	if s.store.IsFenced() || errors.Is(err, namestore.ErrFenced) || errors.Is(err, namestore.ErrWriteRefused) {
		s.lockLocked()
	}
}

// IsLocked reports whether the service is currently locked.
func (s *Service) IsLocked() bool {
	s.mu.Lock()
	locked := s.state.locked
	s.mu.Unlock()
	return locked
}

// PublishedLocked reports whether the published enrollment authority is
// currently locked (neither live, fenced, nor terminally closed), without acquiring s.mu.
func (s *Service) PublishedLocked() bool {
	pub := s.published.Load()
	return pub == nil || (!pub.live && !pub.fenced && !pub.closed)
}

// PublishedFenced reports whether the published enrollment authority is
// currently fenced (and not terminally closed), without acquiring s.mu.
func (s *Service) PublishedFenced() bool {
	pub := s.published.Load()
	return pub != nil && pub.fenced && !pub.closed
}

func (s *Service) availabilityError() *APIError {
	pub := s.published.Load()
	if pub == nil {
		return &APIError{Status: http.StatusServiceUnavailable, Code: errcode.Locked, Message: "Baxter is locked"}
	}
	switch {
	case pub.closed:
		return &APIError{Status: http.StatusServiceUnavailable, Code: errcode.ShuttingDown, Message: "Baxter is shutting down"}
	case pub.fenced:
		return &APIError{Status: http.StatusServiceUnavailable, Code: errcode.StoreFenced, Message: "namespace store is fenced pending operator verification"}
	case !pub.live:
		return &APIError{Status: http.StatusServiceUnavailable, Code: errcode.Locked, Message: "Baxter is locked"}
	default:
		return nil
	}
}

// ClientCAPool returns a non-nil *x509.CertPool containing solely the current
// client CA (the public bootstrap/last CA when locked, or empty when closed or
// unconfigured). Suitable for tlsutil.AgentTLSOptions.ClientCAs.
func (s *Service) ClientCAPool() *x509.CertPool {
	if pub := s.published.Load(); pub != nil && pub.pool != nil {
		return pub.pool
	}
	return x509.NewCertPool()
}

// Unlock activates an uninterrupted namespace store and transitions the
// service from locked to unlocked. It refuses if the store is fenced (use
// UnlockRecovered with an independent final checkpoint) or if Lock() ran
// concurrently during unlock.
func (s *Service) Unlock(rc RuntimeConfig) error {
	return s.activate(rc, false, nil, nil, nil)
}

// UnlockRecovered activates a restored or previously fenced namespace store
// ONLY after verifying all three independent final-checkpoint values under the
// exact same writer flock that the service retains (both when opening a fresh
// handle and when recovering an already-retained handle).
func (s *Service) UnlockRecovered(rc RuntimeConfig, checkpoint namestore.Checkpoint) error {
	return s.activate(rc, false, &checkpoint, nil, nil)
}

// Reload applies an updated configuration to an already-unlocked service. If
// Lock() or another reload retires the epoch that started this reload before
// it enters the serialized commit section, activation is rejected without
// mutating durable state or undoing the lock/newer epoch.
func (s *Service) Reload(rc RuntimeConfig) error {
	return s.activate(rc, true, nil, nil, nil)
}

// Issuer identifies the active CA and bounds enrollment authority.
type Issuer struct {
	SPKI      string
	NotBefore time.Time
	NotAfter  time.Time
}

// Activate publishes enrollment and its consumer's configuration after durable
// cutoff validation. prepare may read other state under the namespace lock
// before committing cutoffs. publish must do no I/O and cannot fail.
func (s *Service) Activate(rc RuntimeConfig, reload bool, prepare func() error, publish func(Issuer)) error {
	return s.activate(rc, reload, nil, prepare, publish)
}

func (s *Service) activate(rc RuntimeConfig, isReload bool, recoveryCP *namestore.Checkpoint, prepare func() error, onPublish func(Issuer)) error {
	s.mu.Lock()
	startEpoch := s.state.epoch
	startLockSeq := s.state.lockSeq
	startLocked := s.state.locked
	s.mu.Unlock()

	if isReload {
		if startLocked {
			return ErrLocked
		}
	} else {
		if !startLocked {
			return ErrAlreadyUnlocked
		}
	}

	// Validate configuration and parse CA outside s.mu (pure read-only work).
	clientsCopy := make(map[string]config.ClientConfig, len(rc.Clients))
	maps.Copy(clientsCopy, rc.Clients)
	if err := config.ValidateClientMap(clientsCopy); err != nil {
		return err
	}
	if len(clientsCopy) > 0 && rc.AgentIdentity == nil {
		return errors.New("enroll: agent-identity is required when clients is nonempty")
	}

	var advertised string
	if strings.TrimSpace(rc.AdvertisedOrigin) != "" {
		co, err := tlsutil.CanonicalizeOrigin(rc.AdvertisedOrigin)
		if err != nil {
			return fmt.Errorf("enroll: invalid agent.https-origin: %w", err)
		}
		advertised = co.Canonical
	}

	var (
		ca       *agentpki.CA
		pool     = x509.NewCertPool()
		certLife = config.DefaultLeafCertLifetime
		maxAge   = config.DefaultMaxIdentityAge
		rateCap  = config.DefaultEnrollRateLimit
		stateDir string
		nsID     string
	)
	if rc.AgentIdentity != nil {
		var err error
		ca, err = rc.AgentIdentity.ValidateAndParseCA()
		if err != nil {
			return err
		}
		pool = ca.CertPool()
		certLife = rc.AgentIdentity.EffectiveCertLifetime()
		maxAge = rc.AgentIdentity.EffectiveMaxIdentityAge()
		rateCap = rc.AgentIdentity.EffectiveEnrollRateLimit()
		stateDir = rc.AgentIdentity.NameStateDir
		nsID = rc.AgentIdentity.NamespaceID
	}

	if recoveryCP != nil && rc.AgentIdentity == nil {
		return errors.New("enroll: recovery checkpoint requires agent-identity configuration")
	}
	if recoveryCP != nil && recoveryCP.NamespaceID != nsID {
		return fmt.Errorf("%w: config namespace-id %q != checkpoint %q", namestore.ErrNamespaceMismatch, nsID, recoveryCP.NamespaceID)
	}

	if s.beforeCommitHook != nil {
		s.beforeCommitHook()
	}

	// Serialize preconditions, store opening/recovery, durable config commit,
	// and runtime publication under s.mu so a rejected reload never writes
	// durable state and a successful durable write always publishes atomically.
	s.mu.Lock()
	defer s.unlock()

	if s.isClosing() {
		return ErrLocked
	}
	if isReload {
		if s.state.locked {
			return ErrLocked
		}
		if s.state.epoch != startEpoch {
			return ErrConfigRetired
		}
	} else {
		if !s.state.locked {
			return ErrAlreadyUnlocked
		}
		if s.state.lockSeq != startLockSeq {
			return ErrLocked
		}
	}

	if isReload && (stateDir != s.state.nameStateDir || nsID != s.state.namespaceID) {
		return ErrRestartRequired
	}

	now := s.now().UTC()
	if !isReload && s.bootstrapCACert != nil {
		if rc.AgentIdentity == nil {
			return ErrBootstrapCAMismatch
		}
		if err := agentpki.ValidateSameKeyCARenewalCert(s.bootstrapCACert, ca.Cert); err != nil {
			return fmt.Errorf("%w: %w", ErrBootstrapCAMismatch, err)
		}
		if !bytes.Equal(s.bootstrapCACert.Raw, ca.Cert.Raw) {
			return ErrBootstrapCAMismatch
		}
	}
	if rc.AgentIdentity != nil {
		if err := agentpki.ValidateCAForIssuance(ca, now); err != nil {
			return err
		}
		var prevCert *x509.Certificate
		if s.state.ca != nil {
			prevCert = s.state.ca.Cert
		} else {
			prevCert = s.lastIssuerCert
		}
		if err := agentpki.ValidateSameKeyCARenewalCert(prevCert, ca.Cert); err != nil {
			return err
		}

		if s.store == nil {
			var (
				opened *namestore.Store
				err    error
			)
			var storeOpts []namestore.Option
			if s.namePicker != nil {
				storeOpts = append(storeOpts, namestore.WithNamePicker(s.namePicker))
			}
			if recoveryCP != nil {
				opened, err = namestore.OpenRecovered(stateDir, *recoveryCP, storeOpts...)
			} else {
				opened, err = namestore.Open(stateDir, nsID, storeOpts...)
			}
			if err != nil {
				return fmt.Errorf("enroll: open namespace store: %w", err)
			}
			s.store = opened
		} else {
			if s.store.Dir() != stateDir || s.store.NamespaceID() != nsID {
				return ErrRestartRequired
			}
			if recoveryCP != nil {
				if err := s.store.RecoverWithCheckpoint(*recoveryCP); err != nil {
					return fmt.Errorf("enroll: recover namespace store: %w", err)
				}
			} else if s.store.IsFenced() {
				return fmt.Errorf("enroll: open namespace store: %w", namestore.ErrFenced)
			}
		}
	}

	if s.store != nil {
		if s.isClosing() {
			return ErrLocked
		}
		if prepare != nil {
			if err := prepare(); err != nil {
				return err
			}
		}
		specs := make(map[string]namestore.ClientCutoffSpec, len(clientsCopy))
		for name, c := range clientsCopy {
			var spec namestore.ClientCutoffSpec
			if c.IdentitiesNotBefore != nil {
				spec.HasCutoff = true
				spec.CutoffUnixNano = c.IdentitiesNotBefore.UnixNano()
			}
			specs[name] = spec
		}
		if err := s.store.CommitConfigState(specs); err != nil {
			s.handleWriteFailureLocked(err)
			return err
		}
	}

	if s.isClosing() {
		return ErrLocked
	}
	s.state = runtimeState{
		nameStateDir:     stateDir,
		namespaceID:      nsID,
		epoch:            s.state.epoch + 1,
		lockSeq:          s.state.lockSeq,
		locked:           false,
		ca:               ca,
		clients:          clientsCopy,
		advertisedOrigin: advertised,
		certLifetime:     certLife,
		maxIdentityAge:   maxAge,
		enrollRateLimit:  rateCap,
	}
	if ca != nil && ca.Cert != nil {
		s.lastIssuerCert = ca.Cert
		s.lockedCACert = ca.Cert
	} else {
		s.lockedCACert = nil
	}
	s.bootstrapCACert = nil
	if onPublish != nil {
		var issuer Issuer
		if ca != nil {
			issuer = Issuer{SPKI: ca.SPKIDigest, NotBefore: ca.Cert.NotBefore, NotAfter: ca.Cert.NotAfter}
		}
		onPublish(issuer)
	}
	if s.beforePublishHook != nil {
		s.beforePublishHook()
	}
	if !s.publishLocked(&publishedAuthority{pool: pool, live: true}) {
		// Terminal withdrawal won the atomic publication CAS; never restore authority or CA pool.
		s.lockLocked()
		return ErrLocked
	}
	return nil
}

// AuthenticateRequest derives a SealedPrincipal solely from the verified TLS
// peer certificate and its durable namestore record (CN, leaf SPKI, and issuer
// SPKI), then rechecks lock state, active CA, client presence, strict
// nanosecond cutoff, leaf validity, and configured maximum age against the
// active runtime (including on keep-alive connections).
func (s *Service) AuthenticateRequest(r *http.Request) (agentpki.SealedPrincipal, *APIError) {
	s.mu.Lock()
	defer s.unlock()
	return s.authenticateLocked(r, s.now().UTC())
}

// Peer is a certificate authenticated by this service against the active
// runtime and durable enrollment record.
type Peer struct {
	principal agentpki.SealedPrincipal
	store     *namestore.Store
	published *atomic.Pointer[publishedAuthority]
}

func (p Peer) Principal() agentpki.SealedPrincipal { return p.principal }

// AuthorityAvailable reports whether the peer's enrollment authority is
// unlocked and its durable namespace is usable, without taking the service lock.
func (p Peer) AuthorityAvailable() bool {
	if p.store == nil || p.published == nil {
		return false
	}
	pub := p.published.Load()
	return pub != nil && pub.live && !pub.closed && !p.store.IsFenced()
}

// AuthorityClosed reports whether the peer's enrollment authority was
// withdrawn for terminal shutdown, without taking the service lock.
func (p Peer) AuthorityClosed() bool {
	if p.published == nil {
		return false
	}
	pub := p.published.Load()
	return pub != nil && pub.closed
}

// AuthorityFenced reports whether the peer's enrollment authority is fenced
// (and not terminally closed), without taking the service lock.
func (p Peer) AuthorityFenced() bool {
	if p.published != nil {
		if pub := p.published.Load(); pub != nil {
			if pub.closed {
				return false
			}
			if pub.fenced {
				return true
			}
		}
	}
	return p.store != nil && p.store.IsFenced()
}

// CurrentEnrollment checks the durable identity binding again at authority
// commit. A retired key can no longer authorize new work.
func (p Peer) CurrentEnrollment() bool {
	if !p.AuthorityAvailable() {
		return false
	}
	claims, ok := p.store.LookupEnrollment(p.principal.Name())
	return ok && claims.Client == p.principal.Client() &&
		claims.EnrolledAtUnixNano == p.principal.EnrolledAtUnixNano() &&
		claims.Nonce == p.principal.Nonce() &&
		claims.LeafSPKIDigest == p.principal.LeafSPKIDigest() &&
		claims.IssuerSPKIDigest == p.principal.IssuerSPKIDigest()
}

// Admit binds the caller's authority to the same runtime that verified its
// peer. The callback runs under the publication gate and must do no I/O.
func (s *Service) Admit(r *http.Request, capture func(Peer) error) error {
	if r == nil {
		return s.AdmitTLS(nil, capture)
	}
	return s.AdmitTLS(r.TLS, capture)
}

// AdmitTLS admits the authenticated transport peer and captures the active
// authority generation under the same lock as HTTP enrollment.
func (s *Service) AdmitTLS(state *tls.ConnectionState, capture func(Peer) error) error {
	s.mu.Lock()
	defer s.unlock()
	principal, apiErr := s.authenticateTLSLocked(state, s.now().UTC())
	if apiErr != nil {
		return apiErr
	}
	return capture(Peer{principal: principal, store: s.store, published: &s.published})
}

// authenticateLocked verifies a peer leaf certificate ONCE against the active
// CA and durable namestore record while holding s.mu. Identity is bound to the
// leaf public key and CN; certificate serials are not tracked.
func (s *Service) authenticateLocked(r *http.Request, now time.Time) (agentpki.SealedPrincipal, *APIError) {
	if r == nil {
		return s.authenticateTLSLocked(nil, now)
	}
	return s.authenticateTLSLocked(r.TLS, now)
}

func (s *Service) authenticateTLSLocked(state *tls.ConnectionState, now time.Time) (agentpki.SealedPrincipal, *APIError) {
	if state == nil || len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return agentpki.SealedPrincipal{}, &APIError{
			Status:  http.StatusUnauthorized,
			Code:    errcode.Unauthorized,
			Message: "verified client certificate is required",
		}
	}
	if s.isClosing() {
		return agentpki.SealedPrincipal{}, &APIError{
			Status:  http.StatusServiceUnavailable,
			Code:    errcode.ShuttingDown,
			Message: "Baxter is shutting down",
		}
	}
	if s.fencedLocked() {
		return agentpki.SealedPrincipal{}, &APIError{
			Status:  http.StatusServiceUnavailable,
			Code:    errcode.StoreFenced,
			Message: "namespace store is fenced pending operator verification",
		}
	}
	if s.state.locked {
		return agentpki.SealedPrincipal{}, &APIError{
			Status:  http.StatusServiceUnavailable,
			Code:    errcode.Locked,
			Message: "Baxter is locked",
		}
	}
	if s.state.ca == nil {
		return agentpki.SealedPrincipal{}, &APIError{
			Status:  http.StatusForbidden,
			Code:    errcode.ClientDisabled,
			Message: "client identity authority is not active",
		}
	}
	return s.verifyEnrollmentLocked(state.PeerCertificates[0], now, true)
}

// RestorePeer revalidates the public certificate in a sealed approval record.
// The caller still requires a fresh mTLS admission for every incoming request.
func (s *Service) RestorePeer(der []byte) (Peer, bool) {
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return Peer{}, false
	}
	s.mu.Lock()
	defer s.unlock()
	if s.state.locked || s.state.ca == nil || s.isClosing() {
		return Peer{}, false
	}
	p, apiErr := s.verifyEnrollmentLocked(leaf, s.now().UTC(), false)
	if apiErr != nil {
		return Peer{}, false
	}
	return Peer{principal: p, store: s.store, published: &s.published}, true
}

// CheckLeaf is read-only. The TLS verifier can run before proof of key possession.
func (s *Service) CheckLeaf(leaf *x509.Certificate) error {
	s.mu.Lock()
	defer s.unlock()
	// A cold locked server has only the public CA. It can return its locked
	// status, but admission still requires a current enrollment after unlock.
	if s.state.locked && (s.store == nil || s.store.IsFenced()) {
		return nil
	}
	if s.store != nil {
		claims, ok := s.store.LookupEnrollment(leaf.Subject.CommonName)
		key := agentpki.SPKIDigest(leaf.RawSubjectPublicKeyInfo)
		if ok && (claims.LeafSPKIDigest == key || claims.PendingSPKI == key) {
			return nil
		}
	}
	return errors.New("unrecognized client key")
}

func (s *Service) publishRotationLocked(p agentpki.SealedPrincipal, commit func() (time.Time, *APIError)) *APIError {
	var result *APIError
	if s.renewalGate == nil {
		_, result = commit()
	} else {
		var after func()
		result, after = s.renewalGate(Peer{principal: p, store: s.store, published: &s.published}, commit)
		if after != nil {
			s.postUnlock = append(s.postUnlock, after)
		}
	}
	// The lock observer takes the authority lock held by the gate.
	if s.store != nil && s.store.IsFenced() {
		s.lockLocked()
	}
	return result
}

func (s *Service) verifyEnrollmentLocked(leaf *x509.Certificate, now time.Time, authenticated bool) (agentpki.SealedPrincipal, *APIError) {

	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return agentpki.SealedPrincipal{}, &APIError{
			Status:  http.StatusUnauthorized,
			Code:    errcode.CertificateExpired,
			Message: "client certificate is outside its validity period",
		}
	}
	if s.store == nil {
		return agentpki.SealedPrincipal{}, &APIError{
			Status:  http.StatusServiceUnavailable,
			Code:    errcode.StoreUnavailable,
			Message: "namespace store is not available",
		}
	}
	if s.fencedLocked() {
		return agentpki.SealedPrincipal{}, &APIError{
			Status:  http.StatusServiceUnavailable,
			Code:    errcode.StoreFenced,
			Message: "namespace store is fenced pending operator verification",
		}
	}

	claims, ok := s.store.LookupEnrollment(leaf.Subject.CommonName)
	if !ok {
		if err := agentpki.VerifyLeafChain(leaf, s.state.ca.Cert, now); err != nil {
			return agentpki.SealedPrincipal{}, &APIError{
				Status:  http.StatusUnauthorized,
				Code:    errcode.IssuerChanged,
				Message: "client certificate is not valid under the current client CA",
			}
		}
		return agentpki.SealedPrincipal{}, &APIError{
			Status:  http.StatusForbidden,
			Code:    errcode.ClientDisabled,
			Message: "enrollment record not found",
		}
	}

	activate := authenticated && claims.PendingSPKI != "" && claims.PendingSPKI == agentpki.SPKIDigest(leaf.RawSubjectPublicKeyInfo)
	if activate {
		claims.LeafSPKIDigest = claims.PendingSPKI
	}
	principal, err := agentpki.VerifyLeafIdentity(leaf, s.state.ca.Cert, claims, now)
	if err != nil {
		if !agentpki.EqualSPKIDigest(s.state.ca.SPKIDigest, claims.IssuerSPKIDigest) {
			return agentpki.SealedPrincipal{}, &APIError{
				Status:  http.StatusUnauthorized,
				Code:    errcode.IssuerChanged,
				Message: "client certificate is not valid under the current client CA",
			}
		}
		return agentpki.SealedPrincipal{}, &APIError{
			Status:  http.StatusUnauthorized,
			Code:    errcode.CertificateInvalid,
			Message: "client certificate does not match active enrollment record",
		}
	}

	clientCfg, ok := s.state.clients[principal.Client()]
	if !ok {
		return agentpki.SealedPrincipal{}, &APIError{
			Status:  http.StatusForbidden,
			Code:    errcode.ClientDisabled,
			Message: "enrolled client is no longer enabled",
		}
	}
	if clientCfg.IdentitiesNotBefore != nil {
		if principal.EnrolledAtUnixNano() <= clientCfg.IdentitiesNotBefore.UnixNano() {
			return agentpki.SealedPrincipal{}, &APIError{
				Status:  http.StatusForbidden,
				Code:    errcode.ClientDisabled,
				Message: "enrollment predates client cutoff",
			}
		}
	}
	enrollmentExpiresAt := computeEnrollmentExpiresAt(principal.EnrolledAtUnixNano(), s.state.maxIdentityAge, s.state.ca.Cert.NotAfter)
	if !now.Before(enrollmentExpiresAt) {
		return agentpki.SealedPrincipal{}, &APIError{
			Status:  http.StatusForbidden,
			Code:    errcode.EnrollmentExpired,
			Message: "enrollment has exceeded maximum age",
		}
	}
	if activate {
		apiErr := s.publishRotationLocked(principal, func() (time.Time, *APIError) {
			at := s.now().UTC()
			if s.isClosing() {
				return at, &APIError{Status: http.StatusServiceUnavailable, Code: errcode.ShuttingDown, Message: "Baxter is shutting down"}
			}
			if !at.Before(leaf.NotAfter) || at.Before(leaf.NotBefore) || !at.Before(enrollmentExpiresAt) {
				return at, &APIError{Status: http.StatusUnauthorized, Code: errcode.CertificateExpired, Message: "replacement certificate expired"}
			}
			if err := s.store.RotateKey(principal, ""); err != nil {
				return at, &APIError{Status: http.StatusServiceUnavailable, Code: errcode.StoreUnavailable, Message: "could not activate replacement key"}
			}
			return at, nil
		})
		if apiErr != nil {
			return agentpki.SealedPrincipal{}, apiErr
		}
	}
	return principal, nil
}

func computeEnrollmentExpiresAt(enrolledAtUnixNano int64, maxAge time.Duration, issuerNotAfter time.Time) time.Time {
	exp := time.Unix(0, enrolledAtUnixNano).UTC().Add(maxAge)
	if issuerNotAfter.UTC().Before(exp) {
		return issuerNotAfter.UTC()
	}
	return exp
}

func (s *Service) allowEnrollRateLocked(client string, limit int, now time.Time, record bool) (bool, int) {
	if limit <= 0 {
		limit = config.DefaultEnrollRateLimit
	}
	cutoff := now.Add(-enrollRateWindow)
	ts := s.enrollWindows[client]
	var count int
	var oldest time.Time
	for _, t := range ts {
		if t.After(cutoff) {
			if count == 0 {
				oldest = t
			}
			count++
		}
	}
	if count >= limit {
		return false, max(1, int(oldest.Add(enrollRateWindow).Sub(now).Seconds())+1)
	}
	if record {
		kept := slices.DeleteFunc(ts, func(t time.Time) bool { return !t.After(cutoff) })
		s.enrollWindows[client] = append(kept, now)
	}
	return true, 0
}

// checkRenewThrottleLocked verifies the per-principal cooldown and hard
// table bound without recording a timestamp; ServeRenew records the timestamp
// only after signing and final validity checks succeed.
func (s *Service) checkRenewThrottleLocked(principalID string, now time.Time) (bool, int) {
	if last, ok := s.renewLast[principalID]; ok {
		if elapsed := now.Sub(last); elapsed < renewThrottleTTL {
			wait := int((renewThrottleTTL - elapsed).Seconds()) + 1
			if wait < 1 {
				wait = 1
			}
			return false, wait
		}
		return true, 0
	}
	if len(s.renewLast) >= s.maxTrackedRenew {
		cutoff := now.Add(-renewThrottleTTL)
		for k, last := range s.renewLast {
			if !last.After(cutoff) {
				delete(s.renewLast, k)
			}
		}
		if len(s.renewLast) >= s.maxTrackedRenew {
			return false, 1
		}
	}
	return true, 0
}

// WithOperatorStore serializes operator changes with enrollment, renewal
// and publication. Callers must acquire the core lock after this gate.
func (s *Service) WithOperatorStore(fn func(*namestore.Store) error) error {
	s.mu.Lock()
	defer s.unlock()
	if s.isClosing() || s.store == nil || s.state.locked || s.fencedLocked() {
		return namestore.ErrClosed
	}
	err := fn(s.store)
	if err != nil {
		s.handleWriteFailureLocked(err)
	}
	return err
}

// LastIssue returns the most recent leaf signing time during this process.
func (s *Service) LastIssue() time.Time {
	s.mu.Lock()
	defer s.unlock()
	return s.lastIssue
}
