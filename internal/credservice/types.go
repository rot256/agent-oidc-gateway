package credservice

import (
	"context"
	"errors"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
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
	// ErrGrantNotFound indicates the target grant or session was not found.
	ErrGrantNotFound = errors.New("grant or session not found")
	// ErrAccessDenied indicates the session lacks a valid live grant for the requested pair.
	ErrAccessDenied = errors.New("access denied")
	// ErrRequestExpired indicates the pending approval request expired.
	ErrRequestExpired = errors.New("request_expired")
	// ErrRequestDeclined indicates the owner declined the approval request.
	ErrRequestDeclined = errors.New("request_declined")
	// ErrGrantNotRefreshable indicates no grants in the session can be refreshed.
	ErrGrantNotRefreshable = errors.New("no refreshable grants")
	// ErrNotAuthorized indicates the signed-in user lacks permission for the requested UI action or pair.
	ErrNotAuthorized = errors.New("not authorized")
	// ErrTooManyPolls indicates too many concurrent access_status long-polls are active.
	ErrTooManyPolls = errors.New("too many concurrent access_status polls")
	// ErrTooManyPairs indicates a single request_access call exceeded the pair limit.
	ErrTooManyPairs = errors.New("too many pairs in request")
	// ErrSSHNotConfigured indicates the gateway has no SSH listener/CA configured.
	ErrSSHNotConfigured = errors.New("ssh is not configured")
	// ErrInvalidPublicKey indicates an invalid or unsupported SSH public key.
	ErrInvalidPublicKey = errors.New("invalid ssh public key")
	// ErrBoxNotFound indicates the requested SSH box or account is not configured.
	ErrBoxNotFound = errors.New("box or account not found")
	// ErrInvalidToken indicates an unknown, malformed, or revoked secret token (§6a).
	ErrInvalidToken = errors.New("invalid token")
	// ErrDestinationMismatch indicates a secret token was presented for a destination other than its approved origin (§6a).
	ErrDestinationMismatch = errors.New("destination mismatch")
	// ErrSigningNotConfigured indicates the gateway has no SSH commit-signing key configured.
	ErrSigningNotConfigured = errors.New("commit signing is not configured")
	// ErrPayloadTooLarge indicates a commit-signing payload exceeded MaxSignPayloadBytes.
	ErrPayloadTooLarge = errors.New("signing payload exceeds maximum size")
	// ErrInvalidClientToken indicates a missing or unknown MCP client bearer token (§3b).
	ErrInvalidClientToken = errors.New("invalid client token")
	// ErrClosed indicates the credential service has been shut down by Close.
	ErrClosed = errors.New("credential service closed")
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
	RecordUserGroups(issuer, subject string, groups []string)
	UserGroups(issuer, subject string) ([]string, bool)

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
	RefreshAccess(ctx context.Context, client, sessionKey string) (*RefreshAccessResult, error)
	ReleaseAccess(ctx context.Context, client, sessionKey string) error

	// Authorize checks whether the session holds a live grant covering pair.
	Authorize(ctx context.Context, client, sessionKey string, pair grants.Pair) (*AuthorizationResult, error)

	// Direct SSH session certificates, session liveness, bastion credentials, and commit signing (§3a, §7, §8).
	IssueSSHCertificate(ctx context.Context, client, sessionKey, publicKey string) (*SSHCertificateResult, error)
	SessionLive(sessionID string) (done <-chan struct{}, ok bool)
	AuthorizeSession(ctx context.Context, sessionID string, pair grants.Pair) (*AuthorizationResult, error)
	BoxCredentials(box, account string) (*BoxCredentials, error)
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

// PermissionCapability describes one grantable permission class (§5.1a).
type PermissionCapability struct {
	Permission   string `json:"permission"`
	Description  string `json:"description"`
	TargetFormat string `json:"target_format"`
}

// RepoPolicyCapability describes per-repo push rules configured on this instance.
type RepoPolicyCapability struct {
	Repo           string   `json:"repo"`
	ProtectedPaths []string `json:"protected_paths,omitempty"`
	AllowedBases   []string `json:"allowed_bases,omitempty"`
}

// BoxCapability describes a configured SSH box and its grantable accounts.
type BoxCapability struct {
	Name        string   `json:"name"`
	Host        string   `json:"host,omitempty"`
	Accounts    []string `json:"accounts"`
	Description string   `json:"description,omitempty"`
}

// SecretCapability describes a registered tokenized secret without its value.
type SecretCapability struct {
	Name         string   `json:"name"`
	Destinations []string `json:"destinations"`
	Description  string   `json:"description,omitempty"`
	Upgrade      bool     `json:"upgrade,omitempty"`
}

// HetznerProjectCapability describes a configured Hetzner project without its token.
type HetznerProjectCapability struct {
	Name           string   `json:"name"`
	Description    string   `json:"description,omitempty"`
	AgentLabelKeys []string `json:"agent_label_keys,omitempty"`
}

// LifetimesCapability describes the instance's grant lifetime and refresh policy.
type LifetimesCapability struct {
	Default         string   `json:"default"`
	RefreshWindow   string   `json:"refresh_window"`
	LongerLifetimes []string `json:"longer_lifetimes"`
}

// CapabilitiesResult is the inventory returned by the MCP capabilities() tool (§5.1a).
type CapabilitiesResult struct {
	Permissions      []PermissionCapability     `json:"permissions"`
	GitHubScope      string                     `json:"github_scope"`
	RepoPolicies     []RepoPolicyCapability     `json:"repo_policies"`
	Boxes            []BoxCapability            `json:"boxes"`
	AWSTemplates     []aws.TemplateDescription  `json:"aws_templates,omitempty"`
	Secrets          []SecretCapability         `json:"secrets"`
	HetznerProjects  []HetznerProjectCapability `json:"hetzner_projects,omitempty"`
	ApprovalFree     []string                   `json:"approval_free,omitempty"`
	SigningPublicKey string                     `json:"signing_public_key,omitempty"`
	Lifetimes        LifetimesCapability        `json:"lifetimes"`
	BranchPrefix     string                     `json:"branch_prefix,omitempty"`
	LiveGrants       []GrantView                `json:"live_grants,omitempty"`
	Cloudflare       *cloudflare.Capability     `json:"cloudflare,omitempty"`
}

// PairInput is an unparsed (permission, target) pair submitted by an agent.
type PairInput struct {
	Permission string
	Target     string
}

// RequestAccessInput is the request payload for RequestAccess.
type RequestAccessInput struct {
	Client     string // authenticated MCP client name (§3b)
	SessionKey string // empty on first call; creates a new session
	Pairs      []PairInput
	Lifetime   string // "", "default", "3d", "7d"
	Refresh    *bool  // nil defaults to true (§5.3)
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
	Secret      string `json:"secret,omitempty"`
	Destination string `json:"destination"`
	Token       string `json:"token"`
}

// TokenAuthResult holds the authorized secret configuration for one forwarded
// tokenized-secret request (§6a). SecretValue is populated only on success.
// Ctx is cancelled (and Done closed) when the authorizing grant is revoked or
// expires, or when its session ends.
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

// HetznerAuthResult holds the authorized project token and grant pairs for one
// policy-proxied Hetzner API request. TokenValue is populated only on success.
// Ctx is cancelled (and Done closed) when the authorizing grant is revoked or
// expires, or when its session ends.
type HetznerAuthResult struct {
	SessionID      string
	GrantID        string
	Project        string
	TokenValue     string
	AgentLabelKeys []string
	Pairs          []grants.Pair
	SessionPairs   []grants.Pair // Hetzner pairs of every live grant in the session for this project
	// DispatchTimeout bounds the wait for upstream response headers while the
	// project mutation lock is held; zero means the proxy default.
	DispatchTimeout time.Duration
	ExpiresAt       time.Time
	Ctx             context.Context
	Done            <-chan struct{}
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
	RequestID string
	Status    RequestState
	Pairs     []grants.Pair
	Tokens    []IssuedToken
	ExpiresAt time.Time
	Reason    string
	Failures  []PairFailure // approved pairs that could not be issued
}

// ApprovePairView describes one pair on `/approve/<request_id>` with the exact
// lifetime and refresh setting that will be issued for it.
type ApprovePairView struct {
	Pair           grants.Pair
	AccessDuration time.Duration
	LeaseDuration  time.Duration
	Refresh        bool
}

// ApprovePageView holds all non-secret details rendered on `/approve/<request_id>` (§5.2 step 4).
type ApprovePageView struct {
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
	Pairs     []grants.Pair
	ExpiresAt time.Time
	Reason    string
}

// RefreshAccessResult summarizes grants refreshed for a session (§5.3).
type RefreshAccessResult struct {
	RefreshedCount int
	Grants         []GrantView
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
	ExpiresAt time.Time
	Ctx       context.Context
	Done      <-chan struct{}
}

// SSHCertificateResult holds an OpenSSH user certificate bound to a live session (§3a).
type SSHCertificateResult struct {
	Certificate string
	SessionID   string
	KeyID       string
	Principal   string
	ValidAfter  time.Time
	ValidBefore time.Time
}

// BoxCredentials holds upstream SSH connection details for a configured box account (§8).
type BoxCredentials struct {
	Box        string
	Account    string
	Addr       string
	HostKey    string
	PrivateKey string
}

// SignCommitResult holds an armored SSHSIG signature and non-secret audit metadata (§7).
type SignCommitResult struct {
	Signature     string
	GrantID       string
	PayloadBytes  int
	PayloadSHA256 string
}

// StatusSnapshot is the non-secret read-only view displayed on the owner status page (§10b).
type StatusSnapshot struct {
	Instance    string
	GeneratedAt time.Time
	Sessions    []SessionView
	Credentials []config.CredentialSummary
	Secrets     []secretpolicy.SecretSummary
	Boxes       []config.BoxSummary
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
	ID               string
	ApprovedBy       string
	Pairs            []grants.Pair
	Lifetime         string
	ApprovedAt       time.Time
	LastUsedAt       time.Time
	ExpiresAt        time.Time
	LeaseEnd         time.Time
	Refreshable      bool
	RefreshWindowEnd time.Time
	AutoApproved     bool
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
