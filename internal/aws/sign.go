package aws

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

var errSigning = errors.New("aws: signing unavailable")

const (
	minDurationSeconds    = 900
	maxInlinePolicyLength = 2048
)

// SigningLease is held by a single grant. Concurrent upload parts share a refresh.
type SigningLease struct {
	gate              chan struct{}
	grant, permission string
	target            Target
	cached            sdk.Credentials
	until             time.Time
}

func NewSigningLease(grant, permission string, target Target) *SigningLease {
	return &SigningLease{gate: make(chan struct{}, 1), grant: grant, permission: permission, target: target}
}

// The IAM role and the operator's rules form two independent ceilings.
// Explicit denies also restrict grants from resource-based policies.
func (l *SigningLease) policy(until time.Time) string {
	action := strings.TrimPrefix(l.permission, "aws:")
	p := policy{Version: "2012-10-17", Statement: []statement{
		{Effect: "Allow", Action: action, Resource: "*"},
		{Effect: "Deny", NotAction: action, Resource: "*"},
		{Effect: "Deny", Action: "*", Resource: "*", Condition: map[string]map[string]string{
			"StringNotEquals": {"aws:RequestedRegion": l.target.Region},
		}},
		{Effect: "Deny", Action: "*", Resource: "*", Condition: map[string]map[string]string{
			"DateGreaterThanEquals": {"aws:CurrentTime": until.UTC().Format(time.RFC3339)},
		}},
	}}
	if l.target.Resource != "" {
		p.Statement = append(p.Statement, statement{Effect: "Deny", Action: "*", NotResource: l.target.Resource})
	}
	encoded, _ := json.Marshal(p)
	return string(encoded)
}

// Sign signs one validated request. Even if the grant ends sooner than the
// minimum STS duration, its policy carries the earlier cutoff.
func (l *SigningLease) Sign(ctx context.Context, v *Signer, c *Call, deadline time.Time) error {
	if c.Target != l.target || c.Permission != l.permission || c.request == nil || v.cfg.RoleARN == "" {
		return errSigning
	}
	select {
	case l.gate <- struct{}{}:
		defer func() { <-l.gate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	now := v.now().UTC()
	deadline = deadline.UTC().Truncate(time.Second)
	if !now.Before(deadline) || ctx.Err() != nil {
		return errSigning
	}
	if !now.Before(l.until) || l.until.After(deadline) {
		attempt, cancel := context.WithTimeout(ctx, v.attemptTimeout)
		defer cancel()
		client, err := v.stsClient(attempt)
		if err != nil {
			return errSigning
		}
		end := minTime(deadline, now.Add(time.Duration(minDurationSeconds)*time.Second).Truncate(time.Second))
		policy := l.policy(end)
		if len(policy) > maxInlinePolicyLength {
			return errSigning
		}
		result, err := client.AssumeRole(attempt, &sts.AssumeRoleInput{
			RoleArn: sdk.String(v.cfg.RoleARN), RoleSessionName: sdk.String(roleSessionName(l.grant)),
			SourceIdentity: sdk.String(sourceIdentity(l.grant)), Policy: sdk.String(policy),
			DurationSeconds: sdk.Int32(int32(minDurationSeconds)),
		})
		if err != nil || result == nil || !validCredentials(result.Credentials) {
			return errSigning
		}
		cred := result.Credentials
		l.cached = sdk.Credentials{AccessKeyID: *cred.AccessKeyId, SecretAccessKey: *cred.SecretAccessKey, SessionToken: *cred.SessionToken}
		l.until = minTime(end, *cred.Expiration)
	}
	now = v.now().UTC()
	if !now.Before(l.until) || ctx.Err() != nil {
		return errSigning
	}
	if err := v4.NewSigner().SignHTTP(ctx, l.cached, c.request, c.hash, c.service, c.Target.Region, now, func(o *v4.SignerOptions) {
		o.DisableURIPathEscaping = c.service == "s3"
	}); err != nil {
		return errSigning
	}
	return nil
}
