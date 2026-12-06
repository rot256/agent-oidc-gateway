package credservice

import (
	"context"
	"errors"
	"time"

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
	// ErrInvalidSession indicates an unknown or expired session key.
	ErrInvalidSession = errors.New("invalid or expired session key")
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
	// ErrTooManyPolls indicates too many concurrent access_status long-polls are active.
	ErrTooManyPolls = errors.New("too many concurrent access_status polls")
	// ErrTooManyPairs indicates a single request_access call exceeded the pair limit.
	ErrTooManyPairs = errors.New("too many pairs in request")
	// ErrInvalidToken indicates an unknown, malformed, or revoked secret token (§6a).
	ErrInvalidToken = errors.New("invalid token")
	// ErrDestinationMismatch indicates a secret token was presented for a destination other than its approved origin (§6a).
	ErrDestinationMismatch = errors.New("destination mismatch")
	// ErrInvalidClientToken indicates a missing or unknown MCP client bearer token (§3b).
	ErrInvalidClientToken = errors.New("invalid client token")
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

	// MCP client authentication (§3b).
	AuthenticateClient(token string) (string, error)

	// Agent-facing MCP operations (§3b, §4, §5.1a, §5.2, §5.3).
	Capabilities(ctx context.Context, client, sessionKey string) (*CapabilitiesResult, error)
	RequestAccess(ctx context.Context, req RequestAccessInput) (*RequestAccessResult, error)
	AccessStatus(ctx context.Context, req AccessStatusInput) (*AccessStatusResult, error)
	ReleaseAccess(ctx context.Context, client, sessionKey string) error
	RotateToken(client, clientHash, sessionKey string, pair PairInput) (IssuedToken, error)

	// Authorize checks whether the session holds a live grant covering pair.
	Authorize(ctx context.Context, client, sessionKey string, pair grants.Pair) (*AuthorizationResult, error)

	// Direct SSH session certificates, session liveness, bastion credentials, and commit signing (§3a, §7, §8).
	IssueSSHCertificate(ctx context.Context, client, sessionKey, publicKey string) (*sshpolicy.SSHCertificateResult, error)
	SessionLive(sessionID string) (done <-chan struct{}, ok bool)
	AuthorizeSession(ctx context.Context, sessionID string, pair grants.Pair) (*AuthorizationResult, error)
	BoxCredentials(box, account string) (*sshpolicy.BoxCredentials, error)
	SigningPublicKey() string
	SignCommit(ctx context.Context, sessionID string, payload []byte) (*SignCommitResult, error)

	// Approver operations served on the UI listener (§5.2, §5.6, §5.7, §10b).
	ApprovePageView(ctx context.Context, requestID string) (*ApprovePageView, error)
	ApproveRequest(ctx context.Context, requestID, actorUsername string, actorGroups []string) (*ApproveRequestResult, error)
	DeclineRequest(ctx context.Context, requestID, actorUsername string, actorGroups []string) error

	// Revocation and read-only status operations governed by gateway:sessions,
	// gateway:revoke, and self-revoke (§5.7, §10b).
	RevokeGrant(ctx context.Context, sessionID, grantID, actorUsername string, actorGroups []string) error
	RevokeSession(ctx context.Context, sessionID, actorUsername string, actorGroups []string) error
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
	// HTTPSOrigin is the origin of the agent listener (/mcp, /fwd, /aws, ...).
	HTTPSOrigin string `json:"https_origin,omitempty"`
	// SSHHost and SSHPort locate the direct SSH listener.
	SSHHost string `json:"ssh_host,omitempty"`
	SSHPort int    `json:"ssh_port,omitempty"`
	// KnownHostsPath pins the gateway SSH host key on the agent machine.
	KnownHostsPath string `json:"known_hosts_path,omitempty"`
	// CACertPath is the CA certificate, on the agent machine, that signs the
	// agent listener's TLS certificate.
	CACertPath string `json:"ca_cert_path,omitempty"`
}

// CapabilitiesResult is the inventory returned by the MCP capabilities() tool (§5.1a).
type CapabilitiesResult struct {
	Permissions      []grantval.PermissionCapability          `json:"permissions"`
	GitHubScope      string                                   `json:"github_scope"`
	RepoPolicies     []githubpolicy.RepoPolicyCapability      `json:"repo_policies"`
	Boxes            []sshpolicy.BoxCapability                `json:"boxes"`
	AWSTemplates     []aws.TemplateDescription                `json:"aws_templates,omitempty"`
	Secrets          []secretpolicy.SecretCapability          `json:"secrets"`
	HetznerProjects  []hetznerpolicy.HetznerProjectCapability `json:"hetzner_projects,omitempty"`
	ApprovalFree     []string                                 `json:"approval_free,omitempty"`
	SigningPublicKey string                                   `json:"signing_public_key,omitempty"`
	// CommitIdentity is the author and committer identity of commits the
	// gateway signs (github.identity). Present only when signing is configured.
	CommitIdentity *sshpolicy.CommitIdentityCapability `json:"commit_identity,omitempty"`
	Lifetimes      LifetimesCapability                 `json:"lifetimes"`
	Agent          *AgentCapability                    `json:"agent,omitempty"`
	// SSHCertificateLifetime is how long ssh_certificate certificates stay
	// valid: the session's idle timeout. With a session key it is that
	// session's own value (fixed when the session was created); without one it
	// is the current lifetimes.session_idle that new sessions get. Empty when
	// SSH is not configured.
	SSHCertificateLifetime string                 `json:"ssh_certificate_lifetime,omitempty"`
	BranchPrefix           string                 `json:"branch_prefix,omitempty"`
	LiveGrants             []GrantView            `json:"live_grants,omitempty"`
	Cloudflare             *cloudflare.Capability `json:"cloudflare,omitempty"`
}

// PairInput is an unparsed (permission, target) pair submitted by an agent.
type PairInput struct {
	Permission string
	Target     string
	Lifetime   string
	Refresh    *bool
	SourceIP   string
}

// PairFailure is a pair that was approved but could not be issued.
type PairFailure struct {
	Pair   grants.Pair
	Reason string
}

// RequestAccessInput is the request payload for RequestAccess.
type RequestAccessInput struct {
	ClientTokenHash string // digest from the authenticated HTTP request
	Client          string // authenticated MCP client name (§3b)
	SessionKey      string // empty on first call; creates a new session
	Pairs           []PairInput
	Lifetime        string // default, a positive duration, or never
	Refresh         *bool  // nil defaults to true (§5.3)
}

// RequestState represents the lifecycle state of a pending approval request (§5.2).
type RequestState string

const (
	RequestPending  RequestState = "pending"
	RequestApproved RequestState = "approved"
	RequestDeclined RequestState = "declined"
	RequestExpired  RequestState = "expired"
)

// IssuedToken is a grant token shown once to the agent. The gateway stores only
// its SHA-256 hash.
type IssuedToken struct {
	AWSTarget   string `json:"aws_target,omitempty"`
	SourceIP    string `json:"source_ip,omitempty"`
	Secret      string `json:"secret,omitempty"`
	Destination string `json:"destination"`
	Token       string `json:"token"`
}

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
	// OnUpstreamStatus, when set, is called with the upstream response status
	// (used to notice a minted credential the provider no longer accepts).
	OnUpstreamStatus func(status int)
}

// RequestAccessResult holds the result returned to request_access (§5.2 step 2).
type RequestAccessResult struct {
	AlreadyGranted     bool
	GrantedImmediately bool
	GrantID            string
	SessionKey         string // populated ONLY when a new session was created
	SessionID          string
	RequestID          string
	ApproveURL         string
	Status             RequestState
	Pairs              []grants.Pair
	AutoGrantedPairs   []grants.Pair
	Tokens             []IssuedToken
	ReusedTokens       []IssuedToken
	Lifetime           string
	Refresh            bool
	ExpiresAt          time.Time
	Failures           []PairFailure // approved pairs that could not be issued
}

// AccessStatusInput queries or long-polls a pending request (§5.2 step 7).
type AccessStatusInput struct {
	Client      string // authenticated MCP client name (§3b)
	SessionKey  string
	RequestID   string
	WaitSeconds int
}

// AccessStatusResult reports the state of a pending request.
type AccessStatusResult struct {
	RequestID    string
	Status       RequestState
	Pairs        []grants.Pair
	Tokens       []IssuedToken
	ReusedTokens []IssuedToken
	ExpiresAt    time.Time
	Reason       string
	Failures     []PairFailure // approved pairs that could not be issued
}

// ApprovePairView describes one pair on `/approve/<request_id>` with the exact
// lifetime and refresh setting that will be issued for it.
type ApprovePairView struct {
	RepoFullName   string
	RepoID         int64
	Pair           grants.Pair
	AccessDuration time.Duration
	Lifetime       string
	Refresh        bool
	AWSIPLocked    bool
	AWSSourceIPs   []string
	AWSSourceIP    string
}

// ApprovePageView holds all non-secret details rendered on `/approve/<request_id>` (§5.2 step 4).
type ApprovePageView struct {
	Terms        string // Digest of the grant terms shown on this page.
	Instance     string
	RequestID    string
	ShortID      string
	State        RequestState
	Reason       string
	SessionID    string
	SessionShort string
	Pairs        []grants.Pair
	PairViews    []ApprovePairView
	Lifetime     string
	Refresh      bool
	PrivateRead  bool
	CreatedAt    time.Time
	ExpiresAt    time.Time
	ExpiresIn    time.Duration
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
	SessionID string
	GrantID   string
	RepoID    int64 // immutable repository ID for GitHub pairs, otherwise zero
	ExpiresAt time.Time
	Ctx       context.Context
	Done      <-chan struct{}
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
	ID         string
	ShortID    string
	Client     string
	CreatedAt  time.Time
	LastUsedAt time.Time
	IdleFor    time.Duration
	Grants     []GrantView
	Pending    []PendingView
}

// GrantView is a non-secret view of one grant.
type GrantView struct {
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
	SourceIP       string `json:"source_ip,omitempty"`
	OwnedByActor   bool   `json:"-"` // Set only on status snapshots for a verified actor.
}

// PendingView is a non-secret view of one pending approval request.
type PendingView struct {
	RequestID string
	ShortID   string
	Pairs     []grants.Pair
	CreatedAt time.Time
	ExpiresAt time.Time
	ExpiresIn time.Duration
}
