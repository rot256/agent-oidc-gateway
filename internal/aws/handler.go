package aws

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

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
	initialBackoff  = 5 * time.Second
	maxBackoff      = time.Minute
)

// Lease stores AWS credentials for one grant target. The gateway drops it with
// the grant's token. Its gate lets concurrent requests share a refresh.
type Lease struct {
	Target     Target
	SourceIP   string
	gate       chan struct{}
	cached     response
	retryAfter time.Time
	backoff    time.Duration
}

func NewLease(target Target, sourceIP string) *Lease {
	return &Lease{Target: target, SourceIP: sourceIP, gate: make(chan struct{}, 1)}
}

type Authorization struct {
	SessionID    string
	GrantID      string
	ExpiresAt    time.Time
	Context      context.Context
	TokenContext context.Context
	Lease        *Lease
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
	if log != nil {
		warnOversizedUnlockedTemplates(cfg, log)
	}
	return &Handler{cfg: cfg, authorize: authorize, log: log, now: now}
}

func warnOversizedUnlockedTemplates(cfg Config, log *auditlog.Logger) {
	names := make([]string, 0, len(cfg.Templates))
	for name := range cfg.Templates {
		names = append(names, name)
	}
	slices.Sort(names)
	sampleExpiry := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, name := range names {
		tmpl := cfg.Templates[name]
		if tmpl.IsIPLocked() {
			continue
		}
		if n := utf8.RuneCountInString(tmpl.SessionPolicy); n > maxInlinePolicyLength {
			log.Warn("aws_template_policy_size_warning", "template", name, "kind", "session_policy", "chars", n, "limit", maxInlinePolicyLength)
		}
		worstTarget := Target{Template: name, Resource: maxResourcePlaceholder(name)}
		if n := utf8.RuneCountInString(grantPolicy(tmpl, worstTarget, sampleExpiry, nil)); n > maxInlinePolicyLength {
			log.Warn("aws_template_policy_size_warning", "template", name, "kind", "grant_policy", "chars", n, "limit", maxInlinePolicyLength)
		}
	}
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
	if grant.TokenContext != nil {
		defer context.AfterFunc(grant.TokenContext, cancel)()
	}
	lease := grant.Lease
	gate := lease.gate
	select {
	case gate <- struct{}{}:
		defer func() { <-gate }()
	case <-ctx.Done():
		if grant.Context.Err() != nil || (grant.TokenContext != nil && grant.TokenContext.Err() != nil) {
			http.Error(w, "AWS grant required", http.StatusForbidden)
		} else {
			http.Error(w, "AWS credentials unavailable", http.StatusServiceUnavailable)
		}
		return
	}

	// A stable gateway token can switch to a different grant during approval.
	// Only read or update the lease whose gate this request acquired.
	grant, ok = h.authorize(token, template)
	if !ok {
		http.Error(w, "AWS grant required", http.StatusForbidden)
		return
	}
	if grant.Lease != lease {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "AWS grant changed; retry", http.StatusServiceUnavailable)
		return
	}
	now := h.now()
	if lease.cached.Expiration.Sub(now) <= refreshBefore && !now.Before(lease.retryAfter) {
		if refreshed, issued := h.issue(ctx, grant); issued {
			lease.cached = refreshed
			lease.retryAfter = time.Time{}
			lease.backoff = 0
		} else {
			lease.backoff = min(maxBackoff, max(initialBackoff, lease.backoff*2))
			lease.retryAfter = h.now().Add(lease.backoff)
		}
	}

	// An STS call can complete concurrently with revocation or expiry.
	current, ok := h.authorize(token, template)
	if !ok || current.Context.Err() != nil {
		http.Error(w, "AWS grant required", http.StatusForbidden)
		return
	}
	if current.Lease != lease {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "AWS grant changed; retry", http.StatusServiceUnavailable)
		return
	}
	result := lease.cached
	if now := h.now(); !now.Before(result.Expiration) {
		if remaining := lease.retryAfter.Sub(now); remaining > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(int64((remaining+time.Second-1)/time.Second), 10))
		}
		http.Error(w, "AWS credential issuance failed; retry later", http.StatusServiceUnavailable)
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
	if grant.Lease.SourceIP != "" {
		audit = append(audit, "source_ip", grant.Lease.SourceIP)
	}
	fail := func(stage string) (response, bool) {
		// SDK errors can include upstream response bodies. Log only the stage.
		h.log.Warn(AuditCredentialsUnavailable, append(audit, "stage", stage)...)
		return response{}, false
	}

	client, err := h.stsClient(ctx)
	if err != nil {
		return fail("load_config")
	}
	duration := template.durationLimit()
	if !grant.ExpiresAt.IsZero() {
		duration = min(duration, max(minDurationSeconds, int(grant.ExpiresAt.Sub(h.now())/time.Second)))
	}
	input := &sts.AssumeRoleInput{
		RoleArn: sdk.String(template.RoleARN), RoleSessionName: sdk.String(name),
		SourceIdentity: sdk.String(source), Policy: sdk.String(template.SessionPolicy),
		DurationSeconds: sdk.Int32(int32(duration)),
	}
	if template.ExternalID != "" {
		input.ExternalId = sdk.String(template.ExternalID)
	}
	parent, err := client.AssumeRole(ctx, input)
	if err != nil || !validCredentials(parent.Credentials) {
		return fail("assume_role")
	}

	// The session policy alone cannot limit some same-account resource policies.
	// Reapply the verbatim template as a scope-down layer before adding the
	// grant's restrictions. Each GetScopedCredentials call accepts one policy.
	base, err := scopeCredentials(ctx, client, parent.Credentials, template.SessionPolicy, nil)
	if err != nil || !validCredentials(base.Credentials) {
		return fail("scope_template")
	}

	// Leave room for STS to check the remaining lifetime of its input.
	bound := minTime(*parent.Credentials.Expiration, *base.Credentials.Expiration)
	duration = min(maxScopeSeconds, int((bound.Sub(h.now())-5*time.Second)/time.Second))
	if duration < 1 {
		return fail("parent_lifetime")
	}
	policyEnd := grant.ExpiresAt
	if policyEnd.IsZero() {
		policyEnd = h.now().Add(time.Duration(duration) * time.Second)
	}
	ipLock, err := template.EffectiveSourceCIDRs(grant.Lease.SourceIP)
	if err != nil {
		return fail("source_ip")
	}
	scopePolicy := grantPolicy(template, target, policyEnd.Truncate(time.Second), ipLock)
	if utf8.RuneCountInString(scopePolicy) > maxInlinePolicyLength {
		return fail("scope_policy_size")
	}
	child, err := scopeCredentials(ctx, client, base.Credentials,
		scopePolicy, sdk.Int32(int32(duration)))
	if err != nil || !validCredentials(child.Credentials) {
		return fail("scope_grant")
	}
	if ctx.Err() != nil || grant.Context.Err() != nil {
		return response{}, false
	}
	result := response{
		Code: "Success", AccessKeyID: sdk.ToString(child.Credentials.AccessKeyId),
		SecretAccessKey: sdk.ToString(child.Credentials.SecretAccessKey),
		Token:           sdk.ToString(child.Credentials.SessionToken),
		Expiration:      minTime(minTime(*child.Credentials.Expiration, bound), policyEnd.Truncate(time.Second)).UTC(),
	}
	h.log.Info(AuditCredentialsIssued, append(audit, "expires_at", result.Expiration.Format(time.RFC3339),
		"assume_role_session_utilization", sdk.ToInt32(parent.SessionTokenUtilization),
		"scoped_session_utilization", sdk.ToInt32(child.SessionTokenUtilization))...)
	return result, true
}

func scopeCredentials(ctx context.Context, client *sts.Client, input *types.Credentials, policy string, duration *int32) (*sts.GetScopedCredentialsOutput, error) {
	return client.GetScopedCredentials(ctx, &sts.GetScopedCredentialsInput{
		Policy: sdk.String(policy), DurationSeconds: duration,
	}, func(o *sts.Options) {
		o.Credentials = credentials.NewStaticCredentialsProvider(sdk.ToString(input.AccessKeyId),
			sdk.ToString(input.SecretAccessKey), sdk.ToString(input.SessionToken))
	})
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
