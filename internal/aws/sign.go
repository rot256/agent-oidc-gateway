package aws

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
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
	gate       chan struct{}
	grant      string
	scope      Scope
	additional []Scope
	cached     sdk.Credentials
	until      time.Time
}

func NewSigningLease(grant, permission string, target Target, additional ...Scope) *SigningLease {
	return &SigningLease{gate: make(chan struct{}, 1), grant: grant, scope: Scope{permission, target}, additional: slices.Clone(additional)}
}

// The IAM role and the operator's rules form two independent ceilings.
// Explicit denies also restrict grants from resource-based policies.
func (l *SigningLease) policy(until time.Time) string {
	p := policy{Version: "2012-10-17"}
	all := append([]Scope{l.scope}, l.additional...)
	names := make([]string, len(all))
	for i, s := range all {
		names[i] = strings.TrimPrefix(s.Permission, "aws:")
	}
	denyUnless := func(action, operator, key, value string) {
		p.Statement = append(p.Statement, statement{Effect: "Deny", Action: action, Resource: "*", Condition: map[string]map[string]string{
			operator: {key: value},
		}})
	}
	if l.scope.Permission == PermFull {
		p.Statement = append(p.Statement, statement{Effect: "Allow", Action: "*", Resource: "*"})
		denyUnless("*", "DateGreaterThanEquals", "aws:CurrentTime", until.UTC().Format(time.RFC3339))
		encoded, _ := json.Marshal(p)
		return string(encoded)
	}
	p.Statement = append(p.Statement, statement{Effect: "Deny", NotAction: names, Resource: "*"})
	denyUnless("*", "StringNotEquals", "aws:RequestedRegion", l.scope.Target.Region)
	denyUnless("*", "DateGreaterThanEquals", "aws:CurrentTime", until.UTC().Format(time.RFC3339))
	for i, s := range all {
		action := names[i]
		p.Statement = append(p.Statement, statement{Effect: "Allow", Action: action, Resource: "*"})
		// Scope each action separately. A role ARN must never become an
		// alternative resource for a function action or vice versa.
		if s.Target.Resource != "" && action != "lambda:CreateEventSourceMapping" {
			p.Statement = append(p.Statement, statement{Effect: "Deny", Action: action, NotResource: s.Target.Resource})
		}
		if action == "iam:PassRole" {
			denyUnless(action, "StringNotEquals", "iam:PassedToService", "lambda.amazonaws.com")
		}
		if s.Target.FunctionARN != "" {
			// Creation has no mapping ARN yet. IAM can enforce the function
			// condition and Baxter independently binds the source ARN.
			denyUnless(action, "ArnNotEquals", "lambda:FunctionArn", s.Target.FunctionARN)
		}
	}
	encoded, _ := json.Marshal(p)
	return string(encoded)
}

// Sign signs one validated request. Even if the grant ends sooner than the
// minimum STS duration, its policy carries the earlier cutoff.
func (l *SigningLease) Sign(ctx context.Context, v *Signer, c *Call, deadline time.Time) error {
	if c.Scope != l.scope || !slices.Equal(c.Additional, l.additional) || c.request == nil || v.cfg.RoleFor(c.Permission) == "" {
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
			RoleArn: sdk.String(v.cfg.RoleFor(c.Permission)), RoleSessionName: sdk.String(roleSessionName(l.grant)),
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
	if err := v4.NewSigner().SignHTTP(ctx, l.cached, c.request, c.hash, c.service, c.region, now, func(o *v4.SignerOptions) {
		o.DisableURIPathEscaping = c.service == "s3"
	}); err != nil {
		return errSigning
	}
	return nil
}
