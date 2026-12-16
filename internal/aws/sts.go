package aws

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go/logging"

	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const stsTimeout = 15 * time.Second

// Signer owns the server's STS client. Each grant has its own signing lease.
type Signer struct {
	cfg Config

	now            func() time.Time
	attemptTimeout time.Duration

	mu     sync.Mutex
	client *sts.Client
}

func NewSigner(cfg Config, now func() time.Time) *Signer {
	return &Signer{cfg: cfg, now: now, attemptTimeout: stsTimeout}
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

func (v *Signer) stsClient(ctx context.Context) (*sts.Client, error) {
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

	// Without static keys, resolve Baxter's own base credentials using the
	// standard AWS SDK default chain (env, shared config/credentials, web
	// identity, ECS container credentials, EC2 IMDS) over the hardened direct
	// HTTP transport, while pinning every STS call to the configured endpoint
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
