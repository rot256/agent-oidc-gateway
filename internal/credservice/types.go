package credservice

import (
	"context"
	"errors"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

var (
	// ErrLocked is returned by every operation while the gateway is waiting for
	// the owner's unlock passphrase (§10b, §12a).
	ErrLocked = errors.New("locked")
	// ErrAlreadyUnlocked is returned if Unlock is called when already ready.
	ErrAlreadyUnlocked = errors.New("already unlocked")
	// ErrInvalidSession indicates an inactive authority generation.
	ErrInvalidSession = errors.New("identity authority is inactive")
	// ErrRequestNotFound indicates the request handle does not exist.
	ErrRequestNotFound = errors.New("request not found")
	// ErrRequestNotPending indicates the request is already approved, declined, or expired.
	ErrRequestNotPending = errors.New("request is no longer pending")
	// ErrApprovalTermsChanged means issuance would differ from the terms in the submitted form.
	ErrApprovalTermsChanged = errors.New("approval terms changed")
	// ErrGrantNotFound indicates the target grant or session was not found.
	ErrGrantNotFound = errors.New("grant or session not found")
	// ErrAccessDenied indicates the session lacks a valid live grant for the requested pair.
	ErrAccessDenied = errors.New("access denied")
	// ErrRequestExpired indicates the pending approval request expired.
	ErrRequestExpired = errors.New("request_expired")
	// ErrRequestDeclined indicates the owner declined the approval request.
	ErrRequestDeclined = errors.New("request_declined")
	// ErrNotAuthorized indicates the signed-in user lacks permission for the requested UI action or pair.
	ErrNotAuthorized = errors.New("not authorized")

	// ErrTooManyPairs indicates a single request_access call exceeded the pair limit.
	ErrTooManyPairs = errors.New("too many pairs in request")
	// ErrInvalidToken indicates an unknown, malformed, or revoked secret token (§6a).
	ErrInvalidToken = errors.New("invalid token")
	// ErrDestinationMismatch indicates a secret token was presented for a destination other than its approved origin (§6a).
	ErrDestinationMismatch = errors.New("destination mismatch")

	// ErrClosed indicates the credential service has been shut down by Close.
	ErrConfigChanged = errors.New("configuration changed during request; retry")
	ErrClosed        = errors.New("credential service closed")
)

// Service is the credential-service boundary owned by this package (§2).
// In Phase 1 it runs in-process; in later phases the front and git worker will
// call it across a private IPC socket.
type Service interface {
	IsLocked() bool
	HasUnlock() bool
	Unlock(ctx context.Context, in config.UnlockInput) error
	UnlockPlan() *config.UnlockPlan

	// Login-recorded group membership keyed by (issuer, subject) (§5.4, §5.6).
	RecordUserIdentity(issuer, subject, username string, groups []string)
	UserIdentity(issuer, subject string) (string, []string, bool)

	// ACL checks for UI and approval access (§5.7, §10b).
	CanAccessUI(username string, groups []string) bool
	CanUnlock(username string, groups []string) bool
	CanViewSessions(username string, groups []string) bool
	CanRevokeAll(username string, groups []string) bool
	CanApprovePair(username string, groups []string, pair grants.Pair) bool

	// Approver operations served on the UI listener (§5.2, §5.6, §5.7, §10b).
	ReviewRequest(ctx context.Context, requestID, actor string, groups []string) (*ApprovePageView, error)
	ApproveRequest(ctx context.Context, requestID, actorUsername string, actorGroups []string) (*ApproveRequestResult, error)
	DeclineRequest(ctx context.Context, requestID, actorUsername string, actorGroups []string) error

	// Revocation and read-only status operations governed by gateway:sessions,
	// gateway:revoke, and self-revoke (§5.7, §10b).
	RevokeGrant(ctx context.Context, sessionID, grantID, actorUsername string, actorGroups []string) error
	RevokeSession(ctx context.Context, sessionID, actorUsername string, actorGroups []string) error
	RevokeIdentity(ctx context.Context, principalID, actorUsername string, actorGroups []string) error
	RevokeAll(ctx context.Context, actorUsername string, actorGroups []string) (int, error)
	StatusSnapshot(ctx context.Context) (*StatusSnapshot, error)

	// TODO(phase-2): add GitHub REST/SSH operation recording (§6.4), commit signing (§7),
	// box SSH session dialling (§8), and tokenized secret substitution (§6a).
	// TODO(phase-2): add live connection closer hooks invoked on revoke (§5.4).

	Close() error
}

// LifetimesCapability describes the instance's grant lifetime and refresh policy.
type LifetimesCapability struct {
	Default string   `json:"default"`
	Maximum string   `json:"maximum"`
	Options []string `json:"options"`
}

// AgentCapability holds the agent-facing connection facts the operator set in
// the `agent` config section. It never carries secrets. Unset fields are
// omitted.
type AgentCapability struct {
	// HTTPSOrigin is the HTTPS origin for enrollment.
	HTTPSOrigin string `json:"https_origin,omitempty"`
	// SSHHost and SSHPort locate the direct SSH listener.
	SSHHost string `json:"ssh_host,omitempty"`
	SSHPort int    `json:"ssh_port,omitempty"`
	// KnownHostsPath pins the gateway SSH host key on the agent machine.
	KnownHostsPath string `json:"known_hosts_path,omitempty"`
}

// CapabilitiesResult is the in-process provider and grant inventory.
type CapabilitiesResult struct {
	GatewayVersion      string                                   `json:"gateway_version"`
	MinGWVersion        string                                   `json:"min_gw_version"`
	PrincipalID         string                                   `json:"principal_id"`
	Name                string                                   `json:"name"`
	Client              string                                   `json:"client"`
	EnrolledAt          time.Time                                `json:"enrolled_at"`
	NotBefore           time.Time                                `json:"not_before"`
	NotAfter            time.Time                                `json:"not_after"`
	EnrollmentExpiresAt time.Time                                `json:"enrollment_expires_at"`
	AuthorityGeneration string                                   `json:"-"`
	Permissions         []grantval.PermissionCapability          `json:"permissions"`
	GitHubScope         string                                   `json:"github_scope"`
	RepoPolicies        []githubpolicy.RepoPolicyCapability      `json:"repo_policies"`
	Boxes               []sshpolicy.BoxCapability                `json:"boxes"`
	AWSTemplates        []aws.TemplateDescription                `json:"aws_templates,omitempty"`
	Secrets             []secretpolicy.SecretCapability          `json:"secrets"`
	HetznerProjects     []hetznerpolicy.HetznerProjectCapability `json:"hetzner_projects,omitempty"`
	ApprovalFree        []string                                 `json:"approval_free,omitempty"`
	SigningPublicKey    string                                   `json:"signing_public_key,omitempty"`
	// CommitIdentity is the author and committer identity of commits the
	// gateway signs (github.identity). Present only when signing is configured.
	CommitIdentity *sshpolicy.CommitIdentityCapability `json:"commit_identity,omitempty"`
	Lifetimes      LifetimesCapability                 `json:"lifetimes"`
	Agent          *AgentCapability                    `json:"agent,omitempty"`
	// SSHCertificateLifetime is the configured maximum for SSH certificates.
	SSHCertificateLifetime string                 `json:"ssh_certificate_lifetime,omitempty"`
	BranchPrefix           string                 `json:"branch_prefix,omitempty"`
	LiveGrants             []GrantView            `json:"-"`
	LiveGrantTerms         []RequestPairResult    `json:"live_grants"`
	Cloudflare             *cloudflare.Capability `json:"cloudflare,omitempty"`
}

// PairInput is an unparsed (permission, target) pair submitted by an agent.
type PairInput struct {
	Permission     string `json:"permission"`
	Target         string `json:"target"`
	Lifetime       string `json:"lifetime,omitempty"`
	Refresh        *bool  `json:"refresh,omitempty"`
	SourceIP       string `json:"source_ip,omitempty"`
	MaxRedemptions *int   `json:"max_redemptions,omitempty"`
}

// RequestAccessInput is the request payload for RequestAccess.
type RequestAccessInput struct {
	Identity Identity

	Pairs          []PairInput
	Lifetime       string // default, a positive duration, or never
	Refresh        *bool  // nil defaults to true (§5.3)
	SourceIP       string
	MaxRedemptions *int
	Reason         string
	public         bool // applies the public agent API permission restrictions
}

// RequestState represents the lifecycle state of a pending approval request (§5.2).
type RequestState string

const (
	RequestPending  RequestState = "pending"
	RequestApproved RequestState = "approved"
	RequestDeclined RequestState = "declined"
	RequestExpired  RequestState = "expired"
	RequestCanceled RequestState = "canceled"
)

// TokenAuthResult holds the authorized secret configuration for one forwarded
// tokenized-secret request (§6a). SecretValue is populated only on success.
// Ctx is cancelled when this token is invalidated. Done closes when the
// authorizing grant ends.
type TokenAuthResult struct {
	SessionID   string
	GrantID     string
	SecretName  string
	Destination string
	SecretValue string
	Inject      secretpolicy.InjectConfig
	UpstreamCA  string
	Upgrade     bool
	ExpiresAt   time.Time
	Ctx         context.Context
	Done        <-chan struct{}
	// LoadSecret supplies the provider credential after placement and request
	// checks. It is omitted for configured static secrets.
	LoadSecret func(context.Context) (string, func(int), error)
	// ConfirmUse validates the selected backing immediately before dispatch.
	ConfirmUse func(context.Context) (time.Time, error)
	// RecordUse rechecks the backing and records activity after upstream acceptance.
	RecordUse func(context.Context) error
	// OnUpstreamStatus, when set, is called with the upstream response status
	// (used to notice a minted credential the provider no longer accepts).
	OnUpstreamStatus func(status int)
}

// RequestAccessResult holds the result returned to request_access (§5.2 step 2).
type RequestAccessResult struct {
	AlreadyGranted     bool
	GrantedImmediately bool
	GrantID            string

	SessionID        string
	RequestID        string
	ApproveURL       string
	Status           RequestState
	Pairs            []grants.Pair
	AutoGrantedPairs []grants.Pair

	Lifetime  string
	Refresh   bool
	ExpiresAt time.Time
	Outcomes  []RequestPairResult
}

// ApprovePairView describes one pair on `/approve/<request_id>` with the exact
// lifetime and refresh setting that will be issued for it.
// IdentityView contains public enrollment details for the owner UI.
type IdentityView struct {
	Name               string
	Client             string
	Fingerprint        string
	KeyType            string
	EnrolledAt         time.Time
	CertificateExpires time.Time
	EnrollmentExpires  time.Time
}

type ApprovePairView struct {
	CloudflareResource   string
	RepoFullName         string
	RepoID               int64
	Pair                 grants.Pair
	AccessDuration       time.Duration
	Lifetime             string
	Refresh              bool
	AWSIPLocked          bool
	AWSSourceIPs         []string
	AWSSourceIP          string
	Scope                []grants.Pair
	Extension            bool
	RawDeliverable       bool
	MaxRedemptions       int // Zero is unlimited for token:raw.
	RemainingRedemptions *int
}

// ApprovePageView holds all non-secret details rendered on `/approve/<request_id>` (§5.2 step 4).
type ApprovePageView struct {
	Identity             IdentityView
	ActiveGrants         int
	ApprovedGrantsActive bool
	Terms                string // Digest of the grant terms shown on this page.
	Instance             string
	RequestID            string
	ShortID              string
	State                RequestState
	Reason               string
	SessionID            string
	SessionShort         string
	Pairs                []grants.Pair
	PairViews            []ApprovePairView
	Lifetime             string
	Refresh              bool
	PrivateRead          bool
	CreatedAt            time.Time
	ExpiresAt            time.Time
	ExpiresIn            time.Duration
}

// ApproveRequestResult summarizes the outcome of approving a pending request (§5.2, §5.6).
type ApproveRequestResult struct {
	RequestID string
	Status    RequestState
	GrantID   string
	GrantIDs  []string
	Pairs     []grants.Pair
	ExpiresAt time.Time
	Reason    string
}

// AuthorizationResult confirms a live grant authorized a specific pair.
// Done is closed immediately when the authorizing grant or its session ends or is revoked.
// Ctx is the grant's context (Done is Ctx.Done()); a context derived from it
// is cancelled before the revoking call returns, which Done alone cannot
// guarantee to a watcher. Ctx may be nil for results not produced by the
// credential service.
type AuthorizationResult struct {
	core         *memoryCore
	BranchPrefix agentpki.BranchPrefix
	SessionID    string
	GrantID      string
	RepoID       int64 // immutable repository ID for GitHub pairs, otherwise zero
	ExpiresAt    time.Time
	Ctx          context.Context
	Done         <-chan struct{}
}

// StatusSnapshot is the non-secret read-only view displayed on the owner status page (§10b).
type StatusSnapshot struct {
	Reload      ReloadStatus
	Instance    string
	GeneratedAt time.Time
	Sessions    []SessionView
	Credentials []cfgval.CredentialSummary
	Secrets     []secretpolicy.SecretSummary
	Boxes       []sshpolicy.BoxSummary
}

// SessionView is a non-secret view of one live session.
type SessionView struct {
	PendingRequests   int
	TokenizedSecrets  int
	HasSSHCertificate bool
	Identity          IdentityView
	AuthorityExpires  time.Time
	PrincipalID       string
	ID                string
	ShortID           string
	Client            string
	CreatedAt         time.Time
	LastUsedAt        time.Time
	IdleFor           time.Duration
	Grants            []GrantView
}

// GrantView is a non-secret view of one grant.
type GrantView struct {
	ReviewPairs    []ApprovePairView `json:"-"` // Captured evidence and constraints for the owner UI.
	ID             string
	ApprovedBy     string
	Pairs          []grants.Pair
	Lifetime       string
	ApprovedAt     time.Time
	LastUsedAt     time.Time
	ExpiresAt      time.Time
	AccessDuration time.Duration
	Refreshable    bool
	AutoApproved   bool
	SourceIP       string        `json:"source_ip,omitempty"`
	Scope          []grants.Pair `json:"-"` // Additional restrictions shown in the owner UI.
	OwnedByActor   bool          `json:"-"` // Set only on status snapshots for a verified actor.
}
