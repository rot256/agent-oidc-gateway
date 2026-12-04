package credservice

import (
	"context"
	"errors"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/pocketid"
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
	// ErrInvalidState indicates an unknown, expired, or already-used OAuth callback state.
	ErrInvalidState = errors.New("invalid or expired callback state")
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
	// ErrRefreshFailed indicates an upstream Pocket ID token refresh or verification failed.
	ErrRefreshFailed = errors.New("refresh_failed")
	// ErrUpstreamError indicates an upstream identity provider error whose raw details must not be sent to agents.
	ErrUpstreamError = errors.New("upstream_error")
)

// UIRole identifies the access role of a Pocket ID user signed in to the owner UI (§10b).
type UIRole int

const (
	RoleNone UIRole = iota
	RoleApprover
	RoleOwner
)

// OIDCClient is the subset of pocketid.Client used by the credential service (§5.2, §5.3).
type OIDCClient interface {
	PushAuthorizationRequest(ctx context.Context, in pocketid.PARInput) (*pocketid.PARResponse, error)
	AuthorizeURL(requestURI string) string
	ExchangeCode(ctx context.Context, in pocketid.ExchangeCodeInput) (*pocketid.TokenResponse, *pocketid.IntrospectionResult, error)
	Introspect(ctx context.Context, accessToken string, expectedScopes []string) (*pocketid.IntrospectionResult, error)
	RefreshTokenOnly(ctx context.Context, refreshToken string, expectedScopes []string) (*pocketid.TokenResponse, error)
	InvalidateToken(accessToken string)
}

// Service is the credential-service boundary owned by this package (§2).
// In Phase 1 it runs in-process; in later phases the front and git worker will
// call it across a private IPC socket.
type Service interface {
	IsLocked() bool
	HasUnlock() bool
	Unlock(ctx context.Context, in config.UnlockInput) error
	UnlockPlan() *config.UnlockPlan

	// UI role and per-pair approver checks (§6a, §10b).
	UserRole(sub string, groups []string) UIRole
	CanApprovePair(sub string, groups []string, pair grants.Pair) bool

	// Agent-facing MCP operations (§4, §5.1a, §5.2, §5.3).
	Capabilities(ctx context.Context, sessionKey string) (*CapabilitiesResult, error)
	RequestAccess(ctx context.Context, req RequestAccessInput) (*RequestAccessResult, error)
	AccessStatus(ctx context.Context, req AccessStatusInput) (*AccessStatusResult, error)
	RefreshAccess(ctx context.Context, sessionKey string) (*RefreshAccessResult, error)
	ReleaseAccess(ctx context.Context, sessionKey string) error

	// Authorize checks whether the session holds a live grant covering pair and
	// verifies the backing Pocket ID token via introspection.
	Authorize(ctx context.Context, sessionKey string, pair grants.Pair) (*AuthorizationResult, error)

	// Owner/approver operations served on the status listener (§5.2, §6a, §10b).
	ApprovePageView(ctx context.Context, requestID string) (*ApprovePageView, error)
	StartApproval(ctx context.Context, requestID, redirectURI, actorSub string, actorGroups []string) (authorizeURL string, err error)
	DeclineRequest(ctx context.Context, requestID, actorSub string, actorGroups []string) error
	CompleteApproval(ctx context.Context, state, code, oauthErr, oauthErrDesc string) (*CompleteApprovalResult, error)

	// Owner-only revocation and read-only status operations (§10b).
	RevokeGrant(ctx context.Context, sessionID, grantID, actor string) error
	RevokeSession(ctx context.Context, sessionID, actor string) error
	RevokeAll(ctx context.Context, actor string) int
	StatusSnapshot(ctx context.Context) (*StatusSnapshot, error)

	// TODO(phase-2): add SubAgentDelegate (read-only subset grant, §4),
	// GitHub REST/SSH operation recording (§6.4), commit signing (§7),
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
	Name     string   `json:"name"`
	Accounts []string `json:"accounts"`
}

// SecretCapability describes a registered tokenized secret without its value.
type SecretCapability struct {
	Name         string   `json:"name"`
	Destinations []string `json:"destinations"`
	Profile      string   `json:"profile,omitempty"`
	Models       []string `json:"models,omitempty"`
}

// LifetimesCapability describes the instance's grant lifetime and refresh policy.
type LifetimesCapability struct {
	Default         string   `json:"default"`
	RefreshWindow   string   `json:"refresh_window"`
	LongerLifetimes []string `json:"longer_lifetimes"`
}

// CapabilitiesResult is the inventory returned by the MCP capabilities() tool (§5.1a).
type CapabilitiesResult struct {
	Permissions  []PermissionCapability `json:"permissions"`
	GitHubScope  string                 `json:"github_scope"`
	RepoPolicies []RepoPolicyCapability `json:"repo_policies"`
	Boxes        []BoxCapability        `json:"boxes"`
	Secrets      []SecretCapability     `json:"secrets"`
	Lifetimes    LifetimesCapability    `json:"lifetimes"`
	LiveGrants   []GrantView            `json:"live_grants,omitempty"`
}

// PairInput is an unparsed (permission, target) pair submitted by an agent.
type PairInput struct {
	Permission string
	Target     string
}

// RequestAccessInput is the request payload for RequestAccess.
type RequestAccessInput struct {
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
	Lifetime           string
	Refresh            bool
	ExpiresAt          time.Time
}

// AccessStatusInput queries or long-polls a pending request (§5.2 step 7).
type AccessStatusInput struct {
	SessionKey  string
	RequestID   string
	WaitSeconds int
}

// AccessStatusResult reports the state of a pending request.
type AccessStatusResult struct {
	RequestID string
	Status    RequestState
	Pairs     []grants.Pair
	ExpiresAt time.Time
	Reason    string
}

// ApprovePageView holds all non-secret details rendered on `/approve/<request_id>` (§5.2 step 4).
type ApprovePageView struct {
	Instance      string
	RequestID     string
	ShortID       string
	State         RequestState
	Reason        string
	SessionID     string
	SessionShort  string
	Pairs         []grants.Pair
	Lifetime      string
	Refresh       bool
	PrivateRead   bool
	CurrentGrants []grants.Pair
	RecentCalls   []string
	CreatedAt     time.Time
	ExpiresAt     time.Time
	ExpiresIn     time.Duration
}

// CompleteApprovalResult summarizes the outcome of Pocket ID's `/callback` (§5.2 step 6).
type CompleteApprovalResult struct {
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
type AuthorizationResult struct {
	SessionID string
	GrantID   string
	ExpiresAt time.Time
}

// StatusSnapshot is the non-secret read-only view displayed on the owner status page (§10b).
type StatusSnapshot struct {
	Instance    string
	GeneratedAt time.Time
	Sessions    []SessionView
	Credentials []config.CredentialSummary
	Secrets     []config.SecretSummary
	Boxes       []config.BoxSummary
}

// SessionView is a non-secret view of one live session.
type SessionView struct {
	ID         string
	ShortID    string
	CreatedAt  time.Time
	LastUsedAt time.Time
	IdleFor    time.Duration
	Grants     []GrantView
	Pending    []PendingView
}

// GrantView is a non-secret view of one grant.
type GrantView struct {
	ID               string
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
