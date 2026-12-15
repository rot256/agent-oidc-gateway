package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/logging"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	refreshBefore        time.Duration = 30 * time.Second
	scopeHeadroom        time.Duration = 5 * time.Second
	stsTimeout                         = 15 * time.Second
	initialBackoff                     = 5 * time.Second
	maxBackoff                         = time.Minute
	unionPolicySizeStage               = "union_policy_size"
	// GetScopedCredentials accepts up to 36 hours, subject to the parent session.
	maxSTSScopeSeconds int = 129600
)

type stsErrorCode string

const (
	stsValidationError      stsErrorCode = "ValidationError"
	stsPackedPolicyTooLarge stsErrorCode = "PackedPolicyTooLarge"
)

// Lease holds the cache for one grant or a fixed set of grants.
// Its gate serializes refresh without holding Bxtion's authority lock.
type Lease struct {
	Target   Target
	SourceIP string
	union    *unionPlan

	gate        chan struct{}
	cached      Credentials
	policyEnd   time.Time
	skew        skewBounds
	retryAfter  time.Time
	backoff     time.Duration
	failedStage string
	failedCause error
}

func NewLease(target Target, sourceIP string) *Lease {
	return &Lease{Target: target, SourceIP: sourceIP, gate: make(chan struct{}, 1)}
}

type Vendor struct {
	cfg            Config
	log            *auditlog.Logger
	now            func() time.Time
	attemptTimeout time.Duration

	mu     sync.Mutex
	client *sts.Client
}

func NewVendor(cfg Config, log *auditlog.Logger, now func() time.Time) *Vendor {
	if log != nil {
		warnOversizedUnlockedTemplates(cfg, log)
	}
	return &Vendor{cfg: cfg, log: log, now: now, attemptTimeout: stsTimeout}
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

// Credentials is the response to an authenticated AWS vend.
type Credentials struct {
	AccessKeyID     string        `json:"AccessKeyId"`
	SecretAccessKey secret.String `json:"SecretAccessKey"`
	Token           secret.String `json:"Token"`
	Expiration      time.Time     `json:"Expiration"`
	// ReportedSourceIP is the address gw reported that standing access
	// bound these credentials to, so gw knows to report a new one when AWS
	// refuses them. It is empty for credentials bound to no address, to a
	// grant's address or to the mTLS peer.
	ReportedSourceIP string `json:"ReportedSourceIP,omitempty"`
}

// MarshalWireJSON encodes Credentials with plaintext secret fields for the
// authenticated mTLS response to gw. Standard json.Marshal redacts them.
func (c Credentials) MarshalWireJSON() ([]byte, error) {
	return json.Marshal(struct {
		AccessKeyID      string    `json:"AccessKeyId"`
		SecretAccessKey  string    `json:"SecretAccessKey"`
		Token            string    `json:"Token"`
		Expiration       time.Time `json:"Expiration"`
		ReportedSourceIP string    `json:"ReportedSourceIP,omitempty"`
	}{
		AccessKeyID:      c.AccessKeyID,
		SecretAccessKey:  c.SecretAccessKey.Reveal(),
		Token:            c.Token.Reveal(),
		Expiration:       c.Expiration,
		ReportedSourceIP: c.ReportedSourceIP,
	})
}

// Unavailable reports a sanitized issuance failure and any refresh backoff.
type Unavailable struct {
	RetryAfter int
	cause      error
}

func (*Unavailable) Error() string   { return "AWS credentials unavailable" }
func (u *Unavailable) Unwrap() error { return u.cause }

// AssumeRoleDurationError reports an STS validation refusal on a request
// longer than one hour. STS uses the same code for other validation errors.
type AssumeRoleDurationError struct {
	RequestedSeconds int
}

func (e *AssumeRoleDurationError) Error() string {
	return fmt.Sprintf("AWS rejected the %d-second AssumeRole request. Check the role's MaxSessionDuration and the one-hour role-chaining limit", e.RequestedSeconds)
}

// ErrGrantExpiring means the current authority leaves too little time to
// issue new STS credentials, and there is no usable cached credential.
var ErrGrantExpiring = errors.New("AWS credential authority expires too soon")

// ErrClockSkew means clock skew between Bxtion and AWS leaves too little
// time before the authority deadline to issue usable STS credentials.
var ErrClockSkew = fmt.Errorf("clock skew between Bxtion and AWS: %w", ErrGrantExpiring)

type auditCallerKey struct{}

type auditCaller struct {
	sessionID string
	client    string
}

// WithAuditCaller attaches trusted authority and client identifiers from the
// authenticated control-plane caller to Vend audit records.
func WithAuditCaller(ctx context.Context, sessionID, client string) context.Context {
	return context.WithValue(ctx, auditCallerKey{}, auditCaller{sessionID: sessionID, client: client})
}

func auditCallerFromContext(ctx context.Context) auditCaller {
	caller, _ := ctx.Value(auditCallerKey{}).(auditCaller)
	return caller
}

// Vend prepares a credential for publication. authorize checks the backing grants
// and returns its prospective deadline, without recording use for a nil result.
// With a result, authorize must check its policy cutoff and actual expiry and
// commit publication before returning nil. Invoke the returned audit function,
// if any, only after delivering the response, outside the lease and core locks.
func (v *Vendor) Vend(ctx context.Context, lease *Lease, grantID string, authorize func(*Credentials, time.Time) (time.Time, error)) (audit func(), err error) {
	check := func() (time.Time, error) { return authorize(nil, time.Time{}) }
	select {
	case lease.gate <- struct{}{}:
		defer func() { <-lease.gate }()
	case <-ctx.Done():
		if _, err := check(); err != nil {
			return nil, err
		}
		return nil, ctx.Err()
	}
	deadline, err := check()
	if err != nil {
		return nil, err
	}
	deadline = deadline.UTC().Truncate(time.Second)
	now := v.now()
	template, hasTemplate := v.cfg.Templates[lease.Target.Template]
	if lease.union != nil {
		template, hasTemplate = lease.union.template, true
	}
	scopeEnd := template.scopeDeadline(now, deadline)
	// Never rely on shortening the returned date of a wider cached credential.
	result, policyEnd, skew := lease.cached, lease.policyEnd, lease.skew
	if policyEnd.After(scopeEnd) {
		result, policyEnd, skew = Credentials{}, time.Time{}, skewBounds{}
	}
	effNow := effectiveNow(now, skew.max)
	valid := effNow.Before(result.Expiration)
	backingOff := now.Before(lease.retryAfter)
	packedPolicyBackoff := backingOff && lease.failedStage == unionPolicySizeStage
	if !valid && !packedPolicyBackoff && scopedDuration(now, scopeEnd) < 1 {
		return nil, ErrGrantExpiring
	}
	// Don't refresh in the last few seconds of a fixed authority bound when
	// a fresh credential would have no useful additional lifetime.
	achievableEnd := scopeEnd
	if skew.min < 0 {
		achievableEnd = scopeEnd.Add(skew.min)
	}
	refresh := !valid || (result.Expiration.Sub(effNow) <= refreshBefore &&
		achievableEnd.Sub(result.Expiration) > scopeHeadroom+time.Second)
	var issued bool
	var failedStage string
	var issueErr error
	if refresh && !backingOff {
		if !hasTemplate {
			failedStage = "template"
		} else {
			fresh, freshSkew, stage, err := v.issue(ctx, lease, template, grantID, scopeEnd)
			failedStage, issueErr = stage, err
			if stage == "" && err == nil {
				result, policyEnd, skew, issued = fresh, scopeEnd, freshSkew, true
			}
		}
	}

	now = v.now()
	effNow = effectiveNow(now, skew.max)
	valid = effNow.Before(result.Expiration)
	if valid {
		// The authority check, freshness check and response decision are
		// serialized in the caller's publication gate. No I/O follows here.
		if _, err := authorize(&result, policyEnd); err != nil {
			return nil, err
		}
	} else if _, err := check(); err != nil {
		return nil, err
	}
	memberIDs := []string{grantID}
	if lease.union != nil {
		memberIDs = lease.union.memberIDs
	}
	caller := auditCallerFromContext(ctx)
	auditPrefix := func() []any {
		args := make([]any, 0, 12)
		if caller.sessionID != "" {
			args = append(args, "session", caller.sessionID)
		}
		if caller.client != "" {
			args = append(args, "client", caller.client)
		}
		return args
	}
	var durationErr *AssumeRoleDurationError
	durationRefused := errors.As(issueErr, &durationErr)
	if issued && valid {
		lease.cached, lease.policyEnd, lease.skew = result, policyEnd, skew
		lease.retryAfter, lease.backoff = time.Time{}, 0
		lease.failedStage, lease.failedCause = "", nil
		if v.log != nil {
			expiry := result.Expiration.Format(time.RFC3339)
			audit = func() {
				args := append(auditPrefix(), "grant", grantID, "grants", memberIDs, "source_identity", sourceIdentity(grantID), "expires_at", expiry)
				v.log.Info(AuditCredentialsIssued, args...)
			}
		}
	} else if failedStage != "" {
		if issueErr == nil || durationRefused {
			now = v.now()
			lease.backoff = min(maxBackoff, max(initialBackoff, lease.backoff*2))
			lease.retryAfter = now.Add(lease.backoff)
			lease.failedStage, lease.failedCause = failedStage, issueErr
		}
		if v.log != nil {
			audit = func() {
				args := append(auditPrefix(), "grant", grantID, "grants", memberIDs, "source_identity", sourceIdentity(grantID), "stage", failedStage)
				v.log.Warn(AuditCredentialsUnavailable, args...)
			}
		}
	}
	if !valid {
		if issueErr != nil && !durationRefused {
			return audit, issueErr
		}
		retry := max(0, lease.retryAfter.Sub(now))
		unavailable := &Unavailable{RetryAfter: int((retry + time.Second - 1) / time.Second), cause: lease.failedCause}
		if lease.failedStage == unionPolicySizeStage {
			unavailable.cause = ErrUnionPolicySize
		}
		return audit, unavailable
	}
	return audit, nil
}

func newSTSHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSClientConfig:     tlsutil.OutboundClientConfig(),
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: 10 * time.Second,
			IdleConnTimeout:     90 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (v *Vendor) stsClient(ctx context.Context) (*sts.Client, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.client != nil {
		return v.client, nil
	}
	region := strings.TrimSpace(v.cfg.Region)
	endpointURL := strings.TrimRight(strings.TrimSpace(v.cfg.STSEndpointURL), "/")
	httpClient := newSTSHTTPClient()

	if v.cfg.AccessKeyID != "" {
		if region == "" {
			region = "us-east-1"
		}
		opts := sts.Options{
			Region:      region,
			Credentials: credentials.NewStaticCredentialsProvider(v.cfg.AccessKeyID, v.cfg.SecretAccessKey.Reveal(), ""),
			HTTPClient:  httpClient,
			Logger:      logging.Nop{},
		}
		if endpointURL != "" {
			opts.BaseEndpoint = sdk.String(endpointURL)
		}
		v.client = sts.New(opts)
		return v.client, nil
	}

	var baseEndpoint *string
	if endpointURL != "" {
		baseEndpoint = sdk.String(endpointURL)
	}
	hardenSTSOptions := func(o *sts.Options) {
		o.HTTPClient = httpClient
		o.BaseEndpoint = baseEndpoint
	}
	hardenSTSClient := func(c *sts.Client) *sts.Client {
		opts := c.Options()
		hardenSTSOptions(&opts)
		return sts.New(opts)
	}

	// Without static keys, resolve Bxtion's own base credentials using the
	// standard AWS SDK default chain (env, shared config/credentials, web
	// identity, ECS container credentials, EC2 IMDS) over the hardened direct
	// HTTP transport, while keeping all STS endpoints (vending and provider-
	// internal AssumeRole/AssumeRoleWithWebIdentity) bound to aws.sts_endpoint_url
	// or the standard regional STS endpoint.
	loadOpts := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithLogger(logging.Nop{}),
		awsconfig.WithHTTPClient(httpClient),
		awsconfig.WithEndpointCredentialOptions(func(o *endpointcreds.Options) {
			o.HTTPClient = httpClient
		}),
		awsconfig.WithAssumeRoleCredentialOptions(func(o *stscreds.AssumeRoleOptions) {
			if c, ok := o.Client.(*sts.Client); ok {
				o.Client = hardenSTSClient(c)
			}
		}),
		awsconfig.WithWebIdentityRoleCredentialOptions(func(o *stscreds.WebIdentityRoleOptions) {
			if c, ok := o.Client.(*sts.Client); ok {
				o.Client = hardenSTSClient(c)
			}
		}),
		awsconfig.WithServiceOptions(func(serviceID string, opts any) {
			if serviceID == sts.ServiceID {
				if o, ok := opts.(*sts.Options); ok {
					hardenSTSOptions(o)
				}
			}
		}),
	}
	if region != "" {
		loadOpts = append(loadOpts, awsconfig.WithRegion(region))
	} else {
		loadOpts = append(loadOpts, awsconfig.WithDefaultRegion("us-east-1"))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, loadOpts...)
	if err != nil {
		return nil, err
	}
	cfg.BaseEndpoint = nil
	v.client = sts.NewFromConfig(cfg)
	return v.client, nil
}

const (
	sourceIdentityPrefix  = "gateway-"
	maxSourceIdentityLen  = 64
	roleSessionNamePrefix = "grant-"
	maxRoleSessionNameLen = 64
)

func sourceIdentity(grantID string) string {
	return sourceIdentityPrefix + grantID[:min(len(grantID), maxSourceIdentityLen-len(sourceIdentityPrefix))]
}

func roleSessionName(grantID string) string {
	return roleSessionNamePrefix + grantID[:min(len(grantID), maxRoleSessionNameLen-len(roleSessionNamePrefix))]
}

func scopedDuration(now, bound time.Time) int {
	remaining := bound.Sub(now)
	if remaining <= scopeHeadroom {
		return 0
	}
	return min(maxSTSScopeSeconds, int((remaining-scopeHeadroom)/time.Second))
}

// skewBounds holds the lower and upper bounds on (aws_clock - local_clock)
// inferred from STS response timestamps and local send/receive intervals.
type skewBounds struct {
	min time.Duration
	max time.Duration
}

// observeSkew bounds (aws_clock - local_clock) from an STS response whose
// Expiration is STS's clock plus durationSec, truncated to whole seconds.
// Because STS stamped Expiration at some instant t in [reqStart, reqEnd] with
// awsStamp <= t + skew < awsStamp + 1s, true skew lies in
// [awsStamp - reqEnd, (awsStamp + 1s) - reqStart).
func observeSkew(reqStart, reqEnd, expiration time.Time, durationSec int) skewBounds {
	if reqEnd.Before(reqStart) {
		reqStart = reqEnd
	}
	awsStamp := expiration.UTC().Add(-time.Duration(durationSec) * time.Second)
	return skewBounds{
		min: awsStamp.Sub(reqEnd),
		max: awsStamp.Add(time.Second).Sub(reqStart),
	}
}

// narrowSkew intersects two skew intervals from the same issuance attempt.
// If the intervals do not overlap (e.g. a local clock step between RPCs),
// the fresher observation wins.
func narrowSkew(prev, next skewBounds) skewBounds {
	lo := max(prev.min, next.min)
	hi := min(prev.max, next.max)
	if lo <= hi {
		return skewBounds{min: lo, max: hi}
	}
	return next
}

func effectiveNow(now time.Time, maxSkew time.Duration) time.Time {
	if maxSkew > 0 {
		return now.Add(maxSkew)
	}
	return now
}

func (v *Vendor) issue(ctx context.Context, lease *Lease, template Template, grantID string, policyEnd time.Time) (Credentials, skewBounds, string, error) {
	// Keep the STS attempt deadline separate from request cancellation. An
	// upstream timeout is an issuance failure while the caller remains live.
	ctx, cancel := context.WithTimeout(ctx, v.attemptTimeout)
	defer cancel()
	var scopePolicy string
	if lease.union != nil {
		scopePolicy = lease.union.policy(policyEnd)
	} else {
		ipLock, err := template.EffectiveSourceCIDRs(lease.SourceIP)
		if err != nil {
			return Credentials{}, skewBounds{}, "source_ip", nil
		}
		scopePolicy = grantPolicy(template, lease.Target, policyEnd, ipLock)
	}
	if !fitsInlinePolicy(scopePolicy) {
		return Credentials{}, skewBounds{}, "scope_policy_size", nil
	}

	client, err := v.stsClient(ctx)
	if err != nil {
		return Credentials{}, skewBounds{}, "load_config", nil
	}
	assumeStart := v.now()
	assumeDuration := min(template.durationLimit(), max(minDurationSeconds, int(policyEnd.Sub(assumeStart)/time.Second)))
	name := roleSessionName(grantID)
	input := &sts.AssumeRoleInput{
		RoleArn: sdk.String(template.RoleARN), RoleSessionName: sdk.String(name),
		SourceIdentity: sdk.String(sourceIdentity(grantID)), Policy: sdk.String(template.SessionPolicy),
		DurationSeconds: sdk.Int32(int32(assumeDuration)),
	}
	if template.ExternalID != "" {
		input.ExternalId = sdk.String(template.ExternalID)
	}
	parent, err := client.AssumeRole(ctx, input)
	assumeEnd := v.now()
	if err != nil || !validCredentials(parent.Credentials) {
		var api smithy.APIError
		if assumeDuration > roleChainingMaxSeconds && errors.As(err, &api) && stsErrorCode(api.ErrorCode()) == stsValidationError {
			return Credentials{}, skewBounds{}, "assume_role", &AssumeRoleDurationError{RequestedSeconds: assumeDuration}
		}
		return Credentials{}, skewBounds{}, lease.stsFailure(err, "assume_role"), nil
	}

	parentExp := parent.Credentials.Expiration.UTC()
	skew := observeSkew(assumeStart, assumeEnd, parentExp, assumeDuration)

	// The session policy alone cannot limit some same-account resource policies.
	// Reapply the verbatim template as a scope-down layer before adding the
	// grant's restrictions. Each GetScopedCredentials call accepts one policy.
	base, err := scopeCredentials(ctx, client, parent.Credentials, template.SessionPolicy, nil)
	if err != nil || !validCredentials(base.Credentials) {
		return Credentials{}, skew, lease.stsFailure(err, "scope_template"), nil
	}

	// Size the child credential so its AWS expiration fits within parentExp,
	// baseExp, and policyEnd, and its AWS validity never exceeds the remaining
	// Bxtion grant (even when Bxtion clock runs ahead of AWS). Prefer the
	// conservative upper skew bound, falling back to the lower (provable) skew
	// bound when tight so AssumeRole latency is not mistaken for clock skew.
	baseExp := base.Credentials.Expiration.UTC()
	bound := minTime(minTime(parentExp, baseExp), policyEnd)
	localNow := v.now()
	localDuration := scopedDuration(localNow, policyEnd)
	awsUpper := localNow.Add(skew.max)
	awsLower := localNow.Add(skew.min)
	duration := min(scopedDuration(awsUpper, bound), localDuration)
	if duration < 1 {
		duration = min(scopedDuration(awsLower, bound), localDuration)
	}
	if duration < 1 {
		if localDuration < 1 {
			return Credentials{}, skew, "grant_expiring", ErrGrantExpiring
		}
		if scopedDuration(awsLower, policyEnd) < 1 {
			return Credentials{}, skew, "clock_skew", ErrClockSkew
		}
		return Credentials{}, skew, "credential_lifetime", nil
	}
	scopeStart := localNow
	child, err := scopeCredentials(ctx, client, base.Credentials,
		scopePolicy, sdk.Int32(int32(duration)))
	scopeEnd := v.now()
	if err != nil || !validCredentials(child.Credentials) || ctx.Err() != nil {
		return Credentials{}, skew, lease.stsFailure(err, "scope_grant"), nil
	}
	expiration := child.Credentials.Expiration.UTC()
	skew = narrowSkew(skew, observeSkew(scopeStart, scopeEnd, expiration, duration))
	localNow = scopeEnd
	if expiration.After(bound) {
		return Credentials{}, skew, "credential_lifetime", nil
	}
	if !localNow.Before(expiration) {
		if skew.max < 0 {
			return Credentials{}, skew, "clock_skew", ErrClockSkew
		}
		return Credentials{}, skew, "credential_lifetime", nil
	}
	if !localNow.Add(skew.max).Before(expiration) || expiration.Sub(localNow.Add(skew.min)) > policyEnd.Sub(localNow) {
		return Credentials{}, skew, "credential_lifetime", nil
	}
	return Credentials{
		AccessKeyID:     sdk.ToString(child.Credentials.AccessKeyId),
		SecretAccessKey: secret.New(sdk.ToString(child.Credentials.SecretAccessKey)),
		Token:           secret.New(sdk.ToString(child.Credentials.SessionToken)),
		Expiration:      expiration,
	}, skew, "", nil
}

func (l *Lease) stsFailure(err error, stage string) string {
	var api smithy.APIError
	if l.union != nil && errors.As(err, &api) && stsErrorCode(api.ErrorCode()) == stsPackedPolicyTooLarge {
		return unionPolicySizeStage
	}
	return stage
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
