package aws

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go/logging"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
)

const (
	refreshBefore   = 30 * time.Second
	maxScopeSeconds = 900
)

// Lease stores AWS credentials for one grant target. The gateway drops it with
// the grant's token. Its gate lets concurrent requests share a refresh.
type Lease struct {
	Target Target
	gate   chan struct{}
	cached response
}

func NewLease(target Target) *Lease {
	return &Lease{Target: target, gate: make(chan struct{}, 1)}
}

type Authorization struct {
	SessionID string
	GrantID   string
	ExpiresAt time.Time
	Context   context.Context
	Lease     *Lease
}

// Authorize checks a token against the named template and the live grant.
type Authorize func(token, template string) (Authorization, bool)

type Handler struct {
	cfg       Config
	authorize Authorize
	log       *auditlog.Logger
	now       func() time.Time

	mu     sync.Mutex
	client *sts.Client
}

func NewHandler(cfg Config, authorize Authorize, log *auditlog.Logger, now func() time.Time) *Handler {
	return &Handler{cfg: cfg, authorize: authorize, log: log, now: now}
}

type response struct {
	Code            string
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string
	Token           string
	Expiration      time.Time
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	template, ok := strings.CutPrefix(r.URL.Path, Endpoint)
	if !ok || !templateName.MatchString(template) {
		http.NotFound(w, r)
		return
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	grant, ok := h.authorize(token, template)
	if !ok {
		http.Error(w, "AWS grant required", http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	stop := context.AfterFunc(grant.Context, cancel)
	defer stop()
	gate := grant.Lease.gate
	select {
	case gate <- struct{}{}:
		defer func() { <-gate }()
	case <-ctx.Done():
		if grant.Context.Err() != nil {
			http.Error(w, "AWS grant required", http.StatusForbidden)
		} else {
			http.Error(w, "AWS credentials unavailable", http.StatusServiceUnavailable)
		}
		return
	}

	// Recheck after waiting for any concurrent refresh.
	grant, ok = h.authorize(token, template)
	if !ok {
		http.Error(w, "AWS grant required", http.StatusForbidden)
		return
	}
	now := h.now()
	result := grant.Lease.cached
	remaining := grant.ExpiresAt.Truncate(time.Second).Sub(now)
	if result.Expiration.Sub(now) <= refreshBefore && remaining >= minDurationSeconds*time.Second {
		if refreshed, issued := h.issue(ctx, grant); issued {
			result = refreshed
			grant.Lease.cached = refreshed
		}
	}

	// An STS call can complete concurrently with revocation or expiry.
	current, ok := h.authorize(token, template)
	if !ok || current.Context.Err() != nil {
		http.Error(w, "AWS grant required", http.StatusForbidden)
		return
	}
	if !h.now().Before(result.Expiration) || result.Expiration.After(current.ExpiresAt) {
		http.Error(w, "AWS credentials unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

func (h *Handler) stsClient(ctx context.Context) (*sts.Client, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.client != nil {
		return h.client, nil
	}
	opts := []func(*awsconfig.LoadOptions) error{awsconfig.WithLogger(logging.Nop{})}
	if h.cfg.Region != "" {
		opts = append(opts, awsconfig.WithRegion(h.cfg.Region))
	} else {
		opts = append(opts, awsconfig.WithDefaultRegion("us-east-1"))
	}
	if h.cfg.AccessKeyID != "" {
		opts = append(opts, awsconfig.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(h.cfg.AccessKeyID, h.cfg.SecretAccessKey, ""),
		))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, err
	}
	h.client = sts.NewFromConfig(cfg)
	return h.client, nil
}

func (h *Handler) issue(ctx context.Context, grant Authorization) (response, bool) {
	target := grant.Lease.Target
	template := h.cfg.Templates[target.Template]
	// SourceIdentity excludes colons. RoleSessionName is limited to 64 characters.
	source := "gateway-" + grant.GrantID
	name := "grant-" + grant.GrantID[:min(len(grant.GrantID), 58)]
	audit := []any{"session", grant.SessionID, "grant", grant.GrantID, "template",
		target.Template, "role_arn", template.RoleARN, "source_identity", source, "role_session_name", name}
	fail := func(stage string) (response, bool) {
		// SDK errors can include upstream response bodies. Log only the stage.
		h.log.Warn("aws_credentials_unavailable", append(audit, "stage", stage)...)
		return response{}, false
	}

	expiry := grant.ExpiresAt.UTC().Truncate(time.Second)
	parentPolicy, err := sessionPolicy(template, target, expiry, true)
	if err != nil {
		return fail("assume_role_policy")
	}
	scopePolicy, err := sessionPolicy(template, target, expiry, false)
	if err != nil {
		return fail("scope_down_policy")
	}
	client, err := h.stsClient(ctx)
	if err != nil {
		return fail("load_config")
	}
	duration := min(template.durationLimit(), int(expiry.Sub(h.now())/time.Second))
	if duration < minDurationSeconds {
		return fail("grant_lifetime")
	}
	input := &sts.AssumeRoleInput{
		RoleArn: sdk.String(template.RoleARN), RoleSessionName: sdk.String(name),
		SourceIdentity: sdk.String(source), Policy: sdk.String(parentPolicy),
		DurationSeconds: sdk.Int32(int32(duration)),
	}
	if template.ExternalID != "" {
		input.ExternalId = sdk.String(template.ExternalID)
	}
	parent, err := client.AssumeRole(ctx, input)
	if err != nil || !validCredentials(parent.Credentials) {
		return fail("assume_role")
	}

	// Leave room for transmission and clock skew when STS checks remaining
	// parent lifetime. Both policies also enforce the absolute grant deadline.
	bound := minTime(*parent.Credentials.Expiration, expiry)
	duration = min(maxScopeSeconds, int((bound.Sub(h.now())-5*time.Second)/time.Second))
	if duration < 1 {
		return fail("parent_lifetime")
	}
	child, err := client.GetScopedCredentials(ctx, &sts.GetScopedCredentialsInput{
		Policy: sdk.String(scopePolicy), DurationSeconds: sdk.Int32(int32(duration)),
	}, func(o *sts.Options) {
		o.Credentials = credentials.NewStaticCredentialsProvider(sdk.ToString(parent.Credentials.AccessKeyId),
			sdk.ToString(parent.Credentials.SecretAccessKey), sdk.ToString(parent.Credentials.SessionToken))
	})
	if err != nil || !validCredentials(child.Credentials) {
		return fail("get_scoped_credentials")
	}
	if ctx.Err() != nil || grant.Context.Err() != nil {
		return response{}, false
	}
	result := response{
		Code: "Success", AccessKeyID: sdk.ToString(child.Credentials.AccessKeyId),
		SecretAccessKey: sdk.ToString(child.Credentials.SecretAccessKey),
		Token:           sdk.ToString(child.Credentials.SessionToken),
		Expiration:      minTime(*child.Credentials.Expiration, bound).UTC(),
	}
	h.log.Info("aws_credentials_issued", append(audit, "expires_at", result.Expiration.Format(time.RFC3339),
		"assume_role_session_utilization", sdk.ToInt32(parent.SessionTokenUtilization),
		"scoped_session_utilization", sdk.ToInt32(child.SessionTokenUtilization))...)
	return result, true
}

func validCredentials(c *types.Credentials) bool {
	return c != nil && c.Expiration != nil && sdk.ToString(c.AccessKeyId) != "" &&
		sdk.ToString(c.SecretAccessKey) != "" && sdk.ToString(c.SessionToken) != ""
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
