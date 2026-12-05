package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/docs"
	"github.com/rot256/agent-oidc-gateway/internal/github"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	serverName    = "agent-oidc-gateway"
	serverVersion = "0.1.0"

	// maxMCPRequestBodyBytes caps each incoming MCP JSON-RPC HTTP request body
	// so an agent cannot send multi-megabyte payloads to exhaust memory.
	maxMCPRequestBodyBytes = 64 << 10
)

var sdkDiscardLogger = slog.New(slog.DiscardHandler)

func clientNameFromRequest(ctx context.Context, reqCtx context.Context, req *mcp.CallToolRequest) string {
	if req != nil && req.Extra != nil && req.Extra.TokenInfo != nil && req.Extra.TokenInfo.UserID != "" {
		return req.Extra.TokenInfo.UserID
	}
	if ti := auth.TokenInfoFromContext(ctx); ti != nil && ti.UserID != "" {
		return ti.UserID
	}
	if reqCtx != nil {
		if ti := auth.TokenInfoFromContext(reqCtx); ti != nil && ti.UserID != "" {
			return ti.UserID
		}
	}
	return ""
}

// CapabilitiesArgs accepts an optional session key (§5.1a).
type CapabilitiesArgs struct {
	SessionKey string `json:"session_key,omitempty" jsonschema:"Optional session key (gws_...). When provided, includes your own live grants."`
}

// LiveGrantOutput summarizes one live grant belonging to the caller's session.
type LiveGrantOutput struct {
	Pairs            []string `json:"pairs"`
	ApprovedAt       string   `json:"approved_at"`
	ExpiresAt        string   `json:"expires_at"`
	Refreshable      bool     `json:"refreshable"`
	RefreshWindowEnd string   `json:"refresh_window_end,omitempty"`
}

// CapabilitiesOutput is the structured inventory returned by capabilities() (§5.1a).
type CapabilitiesOutput struct {
	Permissions      []credservice.PermissionCapability     `json:"permissions"`
	GitHubScope      string                                 `json:"github_scope"`
	RepoPolicies     []credservice.RepoPolicyCapability     `json:"repo_policies"`
	Boxes            []credservice.BoxCapability            `json:"boxes"`
	AWSTemplates     []aws.TemplateDescription              `json:"aws_templates,omitempty"`
	Secrets          []secretpolicy.SecretCapability        `json:"secrets"`
	HetznerProjects  []credservice.HetznerProjectCapability `json:"hetzner_projects,omitempty"`
	ApprovalFree     []string                               `json:"approval_free,omitempty"`
	SigningPublicKey string                                 `json:"signing_public_key,omitempty"`
	Lifetimes        credservice.LifetimesCapability        `json:"lifetimes"`
	BranchPrefix     string                                 `json:"branch_prefix,omitempty"`
	LiveGrants       []LiveGrantOutput                      `json:"live_grants,omitempty"`
	Cloudflare       *cloudflare.Capability                 `json:"cloudflare,omitempty"`
}

// PairArg is one (permission, target) pair passed to request_access.
type PairArg struct {
	Permission string `json:"permission" jsonschema:"Gateway permission name, e.g. github:read, github:write, github:pr, sign:commit, token:use, aws:assume, ssh:<box>:<account>"`
	Target     string `json:"target,omitempty" jsonschema:"Target in canonical form: owner/name, owner/name@branch, owner/name#123, box name, https://host[:port], AWS template optionally followed by @ and an exact ARN, or empty for sign:commit"`
}

// RequestAccessArgs are the input arguments to the request_access tool (§5.2).
type RequestAccessArgs struct {
	SessionKey string    `json:"session_key,omitempty" jsonschema:"Session key (gws_...) returned on your first request_access call. Omit on first use to create a session."`
	Pairs      []PairArg `json:"pairs" jsonschema:"All (permission, target) pairs needed for the task"`
	Lifetime   string    `json:"lifetime,omitempty" jsonschema:"Grant lifetime: default (12h), 3d, or 7d"`
	Refresh    *bool     `json:"refresh,omitempty" jsonschema:"Include gateway:refresh so the grant can be renewed within its refresh window (default true)"`
}

// IssuedTokenOutput is a grant token shown once to the agent.
type IssuedTokenOutput struct {
	AWSTarget   string `json:"aws_target,omitempty"`
	Secret      string `json:"secret,omitempty"`
	Destination string `json:"destination"`
	Token       string `json:"token"`
}

// RequestAccessOutput is the structured output of request_access (§5.2 step 2).
type RequestAccessOutput struct {
	RequestID          string              `json:"request_id,omitempty"`
	ApproveURL         string              `json:"approve_url,omitempty"`
	Status             string              `json:"status"`
	SessionKey         string              `json:"session_key,omitempty"`
	BranchPrefix       string              `json:"branch_prefix,omitempty"`
	AlreadyGranted     bool                `json:"already_granted,omitempty"`
	GrantedImmediately bool                `json:"granted_immediately,omitempty"`
	Pairs              []string            `json:"pairs"`
	AutoGrantedPairs   []string            `json:"auto_granted_pairs,omitempty"`
	Tokens             []IssuedTokenOutput `json:"tokens,omitempty"`
	FailedPairs        []string            `json:"failed_pairs,omitempty"`
	Lifetime           string              `json:"lifetime"`
	Refresh            bool                `json:"refresh"`
	ExpiresAt          string              `json:"expires_at,omitempty"`
}

// AccessStatusArgs are the input arguments to access_status (§5.2 step 7).
type AccessStatusArgs struct {
	SessionKey  string `json:"session_key" jsonschema:"Your session key (gws_...)"`
	Request     string `json:"request" jsonschema:"Request ID returned by request_access"`
	WaitSeconds int    `json:"wait_seconds,omitempty" jsonschema:"Maximum seconds to long-poll waiting for approval, decline, or expiry (0 to 900)"`
}

// AccessStatusOutput is the structured output of access_status.
type AccessStatusOutput struct {
	Request   string              `json:"request"`
	Status    string              `json:"status"`
	Pairs     []string            `json:"pairs"`
	Tokens    []IssuedTokenOutput `json:"tokens,omitempty"`
	ExpiresAt string              `json:"expires_at"`
	Reason    string              `json:"reason,omitempty"`
	// FailedPairs lists approved pairs that could not be issued, with why.
	FailedPairs []string `json:"failed_pairs,omitempty"`
}

// SessionKeyArgs takes only the caller's session key.
type SessionKeyArgs struct {
	SessionKey string `json:"session_key" jsonschema:"Your session key (gws_...)"`
}

// RefreshAccessOutput summarizes refreshed grants.
type RefreshAccessOutput struct {
	Refreshed int      `json:"refreshed"`
	ExpiresAt []string `json:"expires_at"`
}

// ReleaseAccessOutput confirms release_access.
type ReleaseAccessOutput struct {
	Released bool `json:"released"`
}

// SSHCertificateArgs are the input arguments to the ssh_certificate tool (§3a).
type SSHCertificateArgs struct {
	SessionKey string `json:"session_key" jsonschema:"Your session key (gws_...)"`
	PublicKey  string `json:"public_key" jsonschema:"OpenSSH public key (e.g. ssh-ed25519 AAAA...) to certify for this session"`
}

// SSHCertificateOutput is the structured output of ssh_certificate (§3a).
type SSHCertificateOutput struct {
	Certificate string `json:"certificate"`
	KeyID       string `json:"key_id"`
	Principal   string `json:"principal"`
	ValidAfter  string `json:"valid_after"`
	ValidBefore string `json:"valid_before"`
}

// DocsArgs selects a documentation topic.
type DocsArgs struct {
	Topic string `json:"topic,omitempty" jsonschema:"Documentation topic: index, setup, tools, permissions, flow, errors, limits, secret:<name>, box:<name>, aws:<template>, cloudflare, or hetzner:<project>"`
}

// DocsOutput returns documentation text.
type DocsOutput struct {
	Topic   string `json:"topic"`
	Content string `json:"content"`
}

// Option customizes MCP server construction.
type Option func(*serverOptions)

type serverOptions struct {
	githubService *github.Service
	githubOpts    []github.Option
}

// WithGitHubService supplies a pre-built GitHub typed-tools service.
func WithGitHubService(gh *github.Service) Option {
	return func(o *serverOptions) { o.githubService = gh }
}

// WithGitHubOptions forwards options to the default GitHub typed-tools service
// (primarily for pointing tests at a fake GitHub API).
func WithGitHubOptions(opts ...github.Option) Option {
	return func(o *serverOptions) { o.githubOpts = append(o.githubOpts, opts...) }
}

func resolveGitHubService(svc credservice.Service, log *auditlog.Logger, opts []Option) *github.Service {
	var o serverOptions
	for _, fn := range opts {
		if fn != nil {
			fn(&o)
		}
	}
	if o.githubService != nil {
		return o.githubService
	}
	return github.NewService(svc, log, o.githubOpts...)
}

// NewServer constructs the gateway's MCP server backed by svc (§4, §5.2, §10a).
func NewServer(svc credservice.Service, log *auditlog.Logger, opts ...Option) *mcp.Server {
	ghSvc := resolveGitHubService(svc, log, opts)
	return newServer(svc, ghSvc, log, nil, nil)
}

func newServer(svc credservice.Service, ghSvc *github.Service, log *auditlog.Logger, schemaCache *mcp.SchemaCache, reqCtx context.Context) *mcp.Server {
	opts := &mcp.ServerOptions{
		Instructions: docs.Instructions(),
		SchemaCache:  schemaCache,
		// Keep MCP SDK session lifecycle logs out of the gateway's audit tail.
		Logger: sdkDiscardLogger,
	}

	srv := mcp.NewServer(&mcp.Implementation{
		Name:    serverName,
		Version: serverVersion,
	}, opts)

	// Contain panics raised inside tool/resource handlers, which run on the
	// SDK's own request goroutine rather than the outer HTTP handler goroutine.
	srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (res mcp.Result, err error) {
			defer func() {
				if rec := recover(); rec != nil {
					if log != nil {
						log.Warn("mcp_handler_panic", "method", method)
					}
					res = nil
					err = errors.New("internal error")
				}
			}()
			return next(ctx, method, req)
		}
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "capabilities",
		Description: "Inspect grantable permissions, target formats, GitHub repo policies, configured boxes and accounts, registered tokenized secrets, lifetimes, and (when session_key is provided) your own live grants. Callable without a grant.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in CapabilitiesArgs) (*mcp.CallToolResult, CapabilitiesOutput, error) {
		if svc.IsLocked() {
			return nil, CapabilitiesOutput{}, credservice.ErrLocked
		}
		clientName := clientNameFromRequest(ctx, reqCtx, req)
		res, err := svc.Capabilities(ctx, clientName, in.SessionKey)
		if err != nil {
			return nil, CapabilitiesOutput{}, mapServiceError(err)
		}
		live := make([]LiveGrantOutput, 0, len(res.LiveGrants))
		for _, g := range res.LiveGrants {
			item := LiveGrantOutput{
				Pairs:       formatPairs(g.Pairs),
				ApprovedAt:  g.ApprovedAt.UTC().Format(time.RFC3339),
				ExpiresAt:   g.ExpiresAt.UTC().Format(time.RFC3339),
				Refreshable: g.Refreshable,
			}
			if !g.RefreshWindowEnd.IsZero() {
				item.RefreshWindowEnd = g.RefreshWindowEnd.UTC().Format(time.RFC3339)
			}
			live = append(live, item)
		}
		out := CapabilitiesOutput{
			Permissions:      res.Permissions,
			GitHubScope:      res.GitHubScope,
			RepoPolicies:     res.RepoPolicies,
			Boxes:            res.Boxes,
			Secrets:          res.Secrets,
			AWSTemplates:     res.AWSTemplates,
			HetznerProjects:  res.HetznerProjects,
			ApprovalFree:     res.ApprovalFree,
			SigningPublicKey: res.SigningPublicKey,
			Lifetimes:        res.Lifetimes,
			BranchPrefix:     res.BranchPrefix,
			LiveGrants:       live,
			Cloudflare:       res.Cloudflare,
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: renderCapabilities(out)},
			},
		}, out, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "request_access",
		Description: "Request approval for (permission, target) pairs. Request everything needed for the task up front; returns request_id, approve_url, status, and (on first use) session_key.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in RequestAccessArgs) (*mcp.CallToolResult, RequestAccessOutput, error) {
		if svc.IsLocked() {
			return nil, RequestAccessOutput{}, credservice.ErrLocked
		}
		pairs := make([]credservice.PairInput, len(in.Pairs))
		for i, p := range in.Pairs {
			pairs[i] = credservice.PairInput{Permission: p.Permission, Target: p.Target}
		}
		clientName := clientNameFromRequest(ctx, reqCtx, req)
		res, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
			Client:     clientName,
			SessionKey: in.SessionKey,
			Pairs:      pairs,
			Lifetime:   in.Lifetime,
			Refresh:    in.Refresh,
		})
		if err != nil {
			return nil, RequestAccessOutput{}, mapServiceError(err)
		}

		out := RequestAccessOutput{
			RequestID:          res.RequestID,
			ApproveURL:         res.ApproveURL,
			Status:             string(res.Status),
			SessionKey:         res.SessionKey,
			AlreadyGranted:     res.AlreadyGranted,
			GrantedImmediately: res.GrantedImmediately,
			Pairs:              formatPairs(res.Pairs),
			Lifetime:           res.Lifetime,
			Refresh:            res.Refresh,
		}
		if res.SessionID != "" {
			out.BranchPrefix = "agent/" + res.SessionID + "/"
		}
		if len(res.AutoGrantedPairs) > 0 {
			out.AutoGrantedPairs = formatPairs(res.AutoGrantedPairs)
		}
		if len(res.Tokens) > 0 {
			out.Tokens = formatIssuedTokens(res.Tokens)
		}
		out.FailedPairs = formatFailures(res.Failures)
		if !res.ExpiresAt.IsZero() {
			out.ExpiresAt = res.ExpiresAt.UTC().Format(time.RFC3339)
		}

		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: renderRequestResult(res)},
			},
		}, out, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "access_status",
		Description: "Check or long-poll the status of a pending access request (approved, declined, expired, or pending).",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in AccessStatusArgs) (*mcp.CallToolResult, AccessStatusOutput, error) {
		if svc.IsLocked() {
			return nil, AccessStatusOutput{}, credservice.ErrLocked
		}
		if reqCtx != nil {
			var cancel context.CancelFunc
			ctx, cancel = context.WithCancel(ctx)
			stop := context.AfterFunc(reqCtx, cancel)
			defer func() {
				stop()
				cancel()
			}()
		}
		clientName := clientNameFromRequest(ctx, reqCtx, req)
		res, err := svc.AccessStatus(ctx, credservice.AccessStatusInput{
			Client:      clientName,
			SessionKey:  in.SessionKey,
			RequestID:   in.Request,
			WaitSeconds: in.WaitSeconds,
		})
		if err != nil {
			return nil, AccessStatusOutput{}, mapServiceError(err)
		}
		out := AccessStatusOutput{
			Request:     res.RequestID,
			Status:      string(res.Status),
			Pairs:       formatPairs(res.Pairs),
			Tokens:      formatIssuedTokens(res.Tokens),
			ExpiresAt:   res.ExpiresAt.UTC().Format(time.RFC3339),
			Reason:      res.Reason,
			FailedPairs: formatFailures(res.Failures),
		}
		return nil, out, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "refresh_access",
		Description: "Refresh this session's refreshable grants that are within their refresh window.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in SessionKeyArgs) (*mcp.CallToolResult, RefreshAccessOutput, error) {
		if svc.IsLocked() {
			return nil, RefreshAccessOutput{}, credservice.ErrLocked
		}
		clientName := clientNameFromRequest(ctx, reqCtx, req)
		res, err := svc.RefreshAccess(ctx, clientName, in.SessionKey)
		if err != nil {
			return nil, RefreshAccessOutput{}, mapServiceError(err)
		}
		exp := make([]string, len(res.Grants))
		for i, g := range res.Grants {
			exp[i] = g.ExpiresAt.UTC().Format(time.RFC3339)
		}
		return nil, RefreshAccessOutput{
			Refreshed: res.RefreshedCount,
			ExpiresAt: exp,
		}, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "release_access",
		Description: "Immediately end all grants and pending requests for your session.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in SessionKeyArgs) (*mcp.CallToolResult, ReleaseAccessOutput, error) {
		if svc.IsLocked() {
			return nil, ReleaseAccessOutput{}, credservice.ErrLocked
		}
		clientName := clientNameFromRequest(ctx, reqCtx, req)
		if err := svc.ReleaseAccess(ctx, clientName, in.SessionKey); err != nil {
			return nil, ReleaseAccessOutput{}, mapServiceError(err)
		}
		return nil, ReleaseAccessOutput{Released: true}, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "ssh_certificate",
		Description: "Issue a short-lived OpenSSH user certificate signed by the gateway's SSH CA and bound to your live session. Save it to CertificateFile to authenticate to the gateway's direct SSH listener.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in SSHCertificateArgs) (*mcp.CallToolResult, SSHCertificateOutput, error) {
		if svc.IsLocked() {
			return nil, SSHCertificateOutput{}, credservice.ErrLocked
		}
		clientName := clientNameFromRequest(ctx, reqCtx, req)
		res, err := svc.IssueSSHCertificate(ctx, clientName, in.SessionKey, in.PublicKey)
		if err != nil {
			return nil, SSHCertificateOutput{}, mapServiceError(err)
		}
		out := SSHCertificateOutput{
			Certificate: res.Certificate,
			KeyID:       res.KeyID,
			Principal:   res.Principal,
			ValidAfter:  res.ValidAfter.UTC().Format(time.RFC3339),
			ValidBefore: res.ValidBefore.UTC().Format(time.RFC3339),
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: res.Certificate},
			},
		}, out, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "docs",
		Description: "Read gateway documentation for a topic (index, setup, tools, permissions, flow, errors, limits, secret:<name>, box:<name>, aws:<template>, cloudflare, or hetzner:<project>). Requires no session key or grant.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in DocsArgs) (*mcp.CallToolResult, DocsOutput, error) {
		if svc.IsLocked() {
			return nil, DocsOutput{}, credservice.ErrLocked
		}
		topic := strings.TrimSpace(in.Topic)
		if topic == "" {
			topic = "index"
		}
		var (
			content string
			err     error
		)
		if docs.NeedsCatalog(topic) {
			clientName := clientNameFromRequest(ctx, reqCtx, req)
			caps, capErr := svc.Capabilities(ctx, clientName, "")
			if capErr != nil {
				return nil, DocsOutput{}, mapServiceError(capErr)
			}
			content, err = docs.TopicWithCatalog(topic, docsCatalogFromCapabilities(caps))
		} else {
			content, err = docs.Topic(topic)
		}
		if err != nil {
			return nil, DocsOutput{}, err
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: content},
			},
		}, DocsOutput{Topic: topic, Content: content}, nil
	})

	registerGitHubTools(srv, ghSvc, reqCtx)

	// Expose every static documentation topic as an MCP resource as well (§10a).
	for _, topic := range docs.Topics {
		tName := topic
		uri := "gateway://docs/" + tName
		srv.AddResource(&mcp.Resource{
			URI:      uri,
			Name:     "docs-" + tName,
			Title:    "Gateway docs: " + tName,
			MIMEType: "text/markdown",
		}, func(ctx context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			if svc.IsLocked() {
				return nil, credservice.ErrLocked
			}
			var (
				content string
				err     error
			)
			if tName == "index" {
				clientName := clientNameFromRequest(ctx, reqCtx, nil)
				caps, capErr := svc.Capabilities(ctx, clientName, "")
				if capErr != nil {
					return nil, mapServiceError(capErr)
				}
				content, err = docs.TopicWithCatalog("index", docsCatalogFromCapabilities(caps))
			} else {
				content, err = docs.Topic(tName)
			}
			if err != nil {
				return nil, mcp.ResourceNotFoundError(uri)
			}
			return &mcp.ReadResourceResult{
				Contents: []*mcp.ResourceContents{
					{
						URI:      uri,
						MIMEType: "text/markdown",
						Text:     content,
					},
				},
			}, nil
		})
	}

	return srv
}

// NewHTTPHandler builds the Streamable HTTP handler for the MCP server,
// requiring a configured client bearer token (Authorization: Bearer gwc_...)
// on every request before any MCP method or tool runs (§3b, §4, §10a).
func NewHTTPHandler(svc credservice.Service, log *auditlog.Logger, opts ...Option) http.Handler {
	schemaCache := mcp.NewSchemaCache()
	ghSvc := resolveGitHubService(svc, log, opts)
	inner := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		return newServer(svc, ghSvc, log, schemaCache, r.Context())
	}, &mcp.StreamableHTTPOptions{
		Stateless:                    true,
		PropagateRequestCancellation: true,
		// Keep MCP SDK session lifecycle logs out of the gateway's audit tail.
		Logger: sdkDiscardLogger,
	})
	verifier := func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		clientName, err := svc.AuthenticateClient(token)
		if err != nil {
			if log != nil {
				log.Warn("mcp_client_auth_failed")
			}
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{UserID: clientName}, nil
	}
	authed := auth.RequireBearerToken(verifier, &auth.RequireBearerTokenOptions{
		AllowMissingExpiration: true,
	})(inner)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				if log != nil {
					log.Warn("mcp_handler_panic")
				}
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxMCPRequestBodyBytes)
		}
		// While locked, do not authenticate against unencrypted bootstrap config:
		// require a Bearer gwc_... Authorization header (401 otherwise) and return
		// 503 "locked" until the SOPS config is decrypted (§3b, §12a).
		if svc.IsLocked() {
			if !hasClientBearerPrefix(r.Header.Get("Authorization")) {
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("locked\n"))
			return
		}
		authed.ServeHTTP(w, r)
	})
}

func hasClientBearerPrefix(authHeader string) bool {
	fields := strings.Fields(authHeader)
	if len(fields) != 2 {
		return false
	}
	return strings.EqualFold(fields[0], "Bearer") && strings.HasPrefix(fields[1], config.ClientTokenPrefix)
}

func mapServiceError(err error) error {
	var urlErr *url.Error
	switch {
	case errors.Is(err, credservice.ErrLocked):
		return errors.New("locked")
	case errors.Is(err, credservice.ErrInvalidSession):
		return errors.New("invalid or expired session key")
	case errors.Is(err, credservice.ErrRequestNotFound):
		return errors.New("request not found")
	case errors.Is(err, credservice.ErrRequestDeclined):
		return errors.New("request_declined")
	case errors.Is(err, credservice.ErrRequestExpired):
		return errors.New("request_expired")
	case errors.Is(err, credservice.ErrGrantNotRefreshable):
		return errors.New("no refreshable grants")
	case errors.Is(err, credservice.ErrAccessDenied):
		return errors.New("access denied")
	case errors.Is(err, credservice.ErrTooManyPolls):
		return errors.New("too many concurrent access_status polls")
	case errors.Is(err, credservice.ErrTooManyPairs):
		return errors.New("too many pairs in request")
	case errors.Is(err, credservice.ErrSSHNotConfigured):
		return errors.New("ssh is not configured")
	case errors.Is(err, credservice.ErrInvalidPublicKey):
		return errors.New("invalid ssh public key")
	case errors.Is(err, github.ErrRedirectBlocked),
		errors.As(err, &urlErr):
		return errors.New("upstream_error")
	case errors.Is(err, github.ErrUpstream):
		// Preserve safe bounded size-limit messages; map raw transport errors to upstream_error.
		if strings.Contains(err.Error(), "exceeds") {
			return err
		}
		return errors.New("upstream_error")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return errors.New("request cancelled")
	default:
		return err
	}
}

// renderRequestResult produces the text content for request_access including
// the fixed instruction sentence with approve_url verbatim (§5.2 step 3).
func renderRequestResult(res *credservice.RequestAccessResult) string {
	var b strings.Builder
	if res.AlreadyGranted {
		b.WriteString("Access already granted for this session (no approval required).\n")
		if res.SessionKey != "" {
			fmt.Fprintf(&b, "session_key: %s\n", res.SessionKey)
		}
		return strings.TrimRight(b.String(), "\n")
	}
	if res.GrantedImmediately {
		b.WriteString("Access granted immediately (no owner approval required).\n")
		fmt.Fprintf(&b, "status: %s\n", res.Status)
		if res.SessionKey != "" {
			fmt.Fprintf(&b, "session_key (save to .gw/session; shown once): %s\n", res.SessionKey)
		}
		for _, tok := range res.Tokens {
			writeIssuedToken(&b, tok)
		}
		for _, f := range formatFailures(res.Failures) {
			fmt.Fprintf(&b, "not granted: %s\n", f)
		}
		return strings.TrimRight(b.String(), "\n")
	}

	if len(res.AutoGrantedPairs) > 0 {
		fmt.Fprintf(&b, "Granted immediately (no approval required): %s\n", strings.Join(formatPairs(res.AutoGrantedPairs), ", "))
	}
	for _, tok := range res.Tokens {
		writeIssuedToken(&b, tok)
	}
	for _, f := range formatFailures(res.Failures) {
		fmt.Fprintf(&b, "not granted: %s\n", f)
	}
	fmt.Fprintf(&b, "Ask the owner to approve this request: %s\n", res.ApproveURL)
	fmt.Fprintf(&b, "request_id: %s\n", res.RequestID)
	fmt.Fprintf(&b, "status: %s\n", res.Status)
	if res.SessionKey != "" {
		fmt.Fprintf(&b, "session_key (save to .gw/session; shown once): %s\n", res.SessionKey)
	}
	return strings.TrimRight(b.String(), "\n")
}

func writeIssuedToken(b *strings.Builder, token credservice.IssuedToken) {
	if token.AWSTarget != "" {
		fmt.Fprintf(b, "token (%s %s, %s; shown once): %s\n", aws.Permission, token.AWSTarget, token.Destination, token.Token)
		return
	}
	fmt.Fprintf(b, "token (%s@%s; shown once): %s\n", token.Secret, token.Destination, token.Token)
}

func renderCapabilities(out CapabilitiesOutput) string {
	var b strings.Builder
	b.WriteString("Permissions:\n")
	for _, p := range out.Permissions {
		fmt.Fprintf(&b, "  - %s (%s): %s\n", p.Permission, p.TargetFormat, p.Description)
	}
	fmt.Fprintf(&b, "\nGitHub targets: %s\n", out.GitHubScope)
	b.WriteString("Target matching: owner/repo covers all branches and PRs; owner/repo@branch covers that branch only (and PRs targeting that base for merge/ci-rerun); owner/repo#123 covers that PR only. Owner/repo is case-insensitive; branch names are exact and case-sensitive. Wildcards are not allowed in request_access.\n")
	if len(out.ApprovalFree) > 0 {
		b.WriteString("\nApproval-free (granted immediately by request_access without human approval):\n")
		for _, rule := range out.ApprovalFree {
			fmt.Fprintf(&b, "  - %s\n", rule)
		}
	}
	if len(out.RepoPolicies) > 0 {
		b.WriteString("Configured repo policies:\n")
		for _, rp := range out.RepoPolicies {
			fmt.Fprintf(&b, "  - %s (allowed_bases: %s; protected_paths: %s)\n",
				rp.Repo,
				strings.Join(rp.AllowedBases, ", "),
				strings.Join(rp.ProtectedPaths, ", "),
			)
		}
	}
	if len(out.Boxes) > 0 {
		b.WriteString("\nConfigured boxes:\n")
		for _, box := range out.Boxes {
			if box.Host != "" {
				fmt.Fprintf(&b, "  - %s -> %s (accounts: %s)\n", box.Name, box.Host, strings.Join(box.Accounts, ", "))
			} else {
				fmt.Fprintf(&b, "  - %s (accounts: %s)\n", box.Name, strings.Join(box.Accounts, ", "))
			}
			writeIndentedDescription(&b, box.Description, "    ")
		}
	}
	if len(out.Secrets) > 0 {
		b.WriteString("\nRegistered tokenized secrets:\n")
		for _, sec := range out.Secrets {
			if sec.Upgrade {
				fmt.Fprintf(&b, "  - %s -> %s (upgrade)\n", sec.Name, strings.Join(sec.Destinations, ", "))
			} else {
				fmt.Fprintf(&b, "  - %s -> %s\n", sec.Name, strings.Join(sec.Destinations, ", "))
			}
			writeIndentedDescription(&b, sec.Description, "    ")
		}
	}
	if len(out.AWSTemplates) > 0 {
		b.WriteString("\nAWS role templates:\n")
		for _, template := range out.AWSTemplates {
			fmt.Fprintf(&b, "  - %s %s (docs: aws:%s)\n", aws.Permission, template.Name, template.Name)
			writeIndentedDescription(&b, template.Description, "    ")
		}
	}
	if out.Cloudflare != nil {
		fmt.Fprintf(&b, "\n%s\n", out.Cloudflare.Render())
	}
	if len(out.HetznerProjects) > 0 {
		b.WriteString("\nConfigured Hetzner projects:\n")
		for _, proj := range out.HetznerProjects {
			fmt.Fprintf(&b, "  - %s (endpoints: /hcloud/%s/v1, /hetzner/%s/v1)\n", proj.Name, proj.Name, proj.Name)
			writeIndentedDescription(&b, proj.Description, "    ")
		}
	}
	if out.SigningPublicKey != "" {
		fmt.Fprintf(&b, "\nCommit signing public key:\n  %s\n", out.SigningPublicKey)
	}
	fmt.Fprintf(&b, "\nLifetimes: default %s, refresh window %s, longer: %s\n",
		out.Lifetimes.Default,
		out.Lifetimes.RefreshWindow,
		strings.Join(out.Lifetimes.LongerLifetimes, ", "),
	)
	if len(out.LiveGrants) > 0 {
		b.WriteString("\nYour live grants:\n")
		for _, g := range out.LiveGrants {
			fmt.Fprintf(&b, "  - [%s] expires %s\n", strings.Join(g.Pairs, ", "), g.ExpiresAt)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func writeIndentedDescription(b *strings.Builder, desc, indent string) {
	trimmed := strings.TrimRight(desc, "\r\n")
	if strings.TrimSpace(trimmed) == "" {
		return
	}
	for line := range strings.SplitSeq(trimmed, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			b.WriteByte('\n')
			continue
		}
		fmt.Fprintf(b, "%s%s\n", indent, line)
	}
}

func docsCatalogFromCapabilities(caps *credservice.CapabilitiesResult) docs.Catalog {
	if caps == nil {
		return docs.Catalog{}
	}
	cat := docs.Catalog{
		AWSTemplates:    caps.AWSTemplates,
		Secrets:         make([]docs.SecretDoc, len(caps.Secrets)),
		Boxes:           make([]docs.BoxDoc, len(caps.Boxes)),
		HetznerProjects: make([]docs.HetznerProjectDoc, len(caps.HetznerProjects)),
	}
	for i, sec := range caps.Secrets {
		cat.Secrets[i] = docs.SecretDoc{
			Name:         sec.Name,
			Destinations: sec.Destinations,
			Description:  sec.Description,
		}
	}
	for i, box := range caps.Boxes {
		cat.Boxes[i] = docs.BoxDoc{
			Name:        box.Name,
			Host:        box.Host,
			Accounts:    box.Accounts,
			Description: box.Description,
		}
	}
	if caps.Cloudflare != nil {
		cat.Cloudflare = caps.Cloudflare.Docs()
	}
	for i, proj := range caps.HetznerProjects {
		cat.HetznerProjects[i] = docs.HetznerProjectDoc{
			Name:        proj.Name,
			Description: proj.Description,
		}
	}
	return cat
}

func formatPairs(pairs []grants.Pair) []string {
	out := make([]string, len(pairs))
	for i, p := range pairs {
		out[i] = p.String()
	}
	return out
}

// formatFailures renders approved pairs that could not be issued.
func formatFailures(failures []credservice.PairFailure) []string {
	if len(failures) == 0 {
		return nil
	}
	out := make([]string, len(failures))
	for i, f := range failures {
		out[i] = f.Pair.String() + ": " + f.Reason + " (request it again)"
	}
	return out
}

func formatIssuedTokens(tokens []credservice.IssuedToken) []IssuedTokenOutput {
	if len(tokens) == 0 {
		return nil
	}
	out := make([]IssuedTokenOutput, len(tokens))
	for i, t := range tokens {
		out[i] = IssuedTokenOutput{
			AWSTarget:   t.AWSTarget,
			Secret:      t.Secret,
			Destination: t.Destination,
			Token:       t.Token,
		}
	}
	return out
}
