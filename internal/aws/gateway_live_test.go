//go:build awslive

package aws

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/middleware"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
)

const (
	liveAllowed   = "allowed.txt"
	liveSibling   = "sibling.txt"
	liveLayerOnly = "layer-only.txt"
)

type liveSandbox struct {
	ctx                   context.Context
	cfg                   sdk.Config
	role, bucket, account string
}

func newLiveSandbox(t *testing.T, flag string) liveSandbox {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)
	cfg := liveAWSConfig(t, ctx, flag)
	role, bucket := os.Getenv("GATEWAY_AWS_LIVE_ROLE_ARN"), os.Getenv("GATEWAY_AWS_LIVE_BUCKET")
	if !roleARN.MatchString(role) || !strings.HasPrefix(role, "arn:aws:iam::") ||
		!regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`).MatchString(bucket) {
		t.Fatal("set GATEWAY_AWS_LIVE_ROLE_ARN (commercial partition) and GATEWAY_AWS_LIVE_BUCKET (DNS label without dots)")
	}
	return liveSandbox{ctx: ctx, cfg: cfg, role: role, bucket: bucket, account: strings.Split(role, ":")[4]}
}

func (s liveSandbox) objectARN(key string) string { return "arn:aws:s3:::" + s.bucket + "/" + key }

func (s liveSandbox) template(t *testing.T, vpce string) Template {
	t.Helper()
	object := map[string]any{
		"Effect": "Allow", "Action": "s3:GetObject",
		"Resource": []string{s.objectARN(liveAllowed), s.objectARN(liveSibling)},
	}
	if vpce != "" {
		// The unlocked positive control now proves this request actually used
		// the named endpoint, rather than a NAT or public fallback route.
		object["Condition"] = map[string]any{"StringEquals": map[string]string{"aws:SourceVpce": vpce}}
	}
	raw, err := json.Marshal(map[string]any{
		"Version": "2012-10-17",
		"Statement": []map[string]any{
			object,
			{"Effect": "Allow", "Action": "sts:GetScopedCredentials", "Resource": "*"},
		},
	})
	if err != nil {
		t.Fatalf("encode fixture template: %s", awsLiveError(err))
	}
	return Template{RoleARN: s.role, SessionPolicy: string(raw), AllowedRegions: []string{s.cfg.Region}}
}

type liveVend struct {
	parent   *sts.AssumeRoleOutput
	layers   []*sts.GetScopedCredentialsOutput
	response response
}

// Run the production handler, observing only the decoded STS responses so the
// parent and first layer can act as independent positive/negative controls.
func (s liveSandbox) vend(t *testing.T, tmpl Template, resource, sourceIP string, deadline time.Time) liveVend {
	t.Helper()
	const name = "live"
	cfg := Config{Region: s.cfg.Region, Templates: map[string]Template{name: tmpl}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate fixture template: %s", awsLiveError(err))
	}
	var id [32]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatalf("allocate fixture grant ID: %s", awsLiveError(err))
	}
	// Mirror real grant ID length and exercise the 64-character session name.
	grantID := "gr_" + hex.EncodeToString(id[:])
	grant := Authorization{SessionID: "test", GrantID: grantID, ExpiresAt: deadline, Context: s.ctx,
		Lease: NewLease(Target{Template: name, Resource: resource}, sourceIP)}
	var packed liveVend
	var stsErr error
	audit := auditlog.New(io.Discard, 8)
	handler := NewHandler(cfg, func(token, template string) (Authorization, bool) {
		return grant, token == "live-test-token" && template == name && time.Now().Before(deadline)
	}, audit, time.Now)
	handler.client = sts.NewFromConfig(s.cfg, func(o *sts.Options) {
		o.APIOptions = append(o.APIOptions, func(stack *middleware.Stack) error {
			return stack.Initialize.Add(middleware.InitializeMiddlewareFunc("ObserveLiveSTS", func(
				ctx context.Context, in middleware.InitializeInput, next middleware.InitializeHandler,
			) (middleware.InitializeOutput, middleware.Metadata, error) {
				out, meta, err := next.HandleInitialize(ctx, in)
				if err != nil {
					stsErr = err
				}
				switch v := out.Result.(type) {
				case *sts.AssumeRoleOutput:
					packed.parent = v
				case *sts.GetScopedCredentialsOutput:
					packed.layers = append(packed.layers, v)
				}
				return out, meta, err
			}), middleware.Before)
		})
	})
	req := httptest.NewRequestWithContext(s.ctx, http.MethodGet, Endpoint+name, nil)
	req.Header.Set("Authorization", "Bearer live-test-token")
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, req)
	if out.Code != http.StatusOK {
		stage := "unknown"
		for _, entry := range audit.Tail() {
			if entry.Message != AuditCredentialsUnavailable {
				continue
			}
			for _, attr := range entry.Attrs {
				if attr.Key == "stage" {
					switch attr.Value {
					case "load_config", "assume_role", "scope_template", "parent_lifetime", "source_ip", "scope_policy_size", "scope_grant":
						stage = attr.Value
					}
				}
			}
		}
		t.Fatalf("gateway credential vend returned HTTP %d at %s: %s", out.Code, stage, awsLiveError(stsErr))
	}
	if err := json.Unmarshal(out.Body.Bytes(), &packed.response); err != nil {
		t.Fatalf("decode credential endpoint response: %s", awsLiveError(err))
	}
	if packed.parent == nil || packed.parent.AssumedRoleUser == nil || len(packed.layers) != 2 {
		t.Fatal("gateway did not complete AssumeRole and two scope-down layers")
	}
	parentARN := sdk.ToString(packed.parent.AssumedRoleUser.Arn)
	wantSource, wantName := "gateway-"+grantID, "/grant-"+grantID[:58]
	if sdk.ToString(packed.parent.SourceIdentity) != wantSource || !strings.HasSuffix(parentARN, wantName) {
		t.Fatal("unexpected role session name or source identity")
	}
	for i, layer := range packed.layers {
		if sdk.ToInt32(layer.ScopedPoliciesCount) != int32(i+1) || layer.SessionInfo == nil ||
			sdk.ToString(layer.SessionInfo.Arn) != parentARN || sdk.ToString(layer.SourceIdentity) != wantSource {
			t.Fatalf("STS layer %d did not add one scoped policy and preserve the session identity", i+1)
		}
	}
	first, last := packed.layers[0].Credentials, packed.layers[1].Credentials
	if !first.Expiration.Equal(*packed.parent.Credentials.Expiration) || !last.Expiration.Before(*first.Expiration) ||
		last.Expiration.After(time.Now().Add(15*time.Minute)) {
		t.Fatal("expected the first STS layer to inherit the parent expiry and the final layer to shorten it")
	}
	if packed.response.AccessKeyID != sdk.ToString(last.AccessKeyId) ||
		packed.response.SecretAccessKey != sdk.ToString(last.SecretAccessKey) ||
		packed.response.Token != sdk.ToString(last.SessionToken) {
		t.Fatal("gateway did not return the final STS credentials")
	}
	return packed
}

func liveCredentials(c *ststypes.Credentials) sdk.CredentialsProvider {
	return credentials.NewStaticCredentialsProvider(sdk.ToString(c.AccessKeyId), sdk.ToString(c.SecretAccessKey), sdk.ToString(c.SessionToken))
}

func requireAWSDecision(t *testing.T, err error, allowed bool) {
	t.Helper()
	if allowed {
		if err != nil {
			t.Fatalf("expected request to succeed: %s", awsLiveError(err))
		}
		return
	}
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) || (apiErr.ErrorCode() != "AccessDenied" && apiErr.ErrorCode() != "AccessDeniedException") {
		t.Fatalf("expected an AWS authorization denial, got %s", awsLiveError(err))
	}
}

func (s liveSandbox) get(t *testing.T, c *ststypes.Credentials, key string, allowed bool) {
	t.Helper()
	client := s3.NewFromConfig(s.cfg, func(o *s3.Options) { o.Credentials = liveCredentials(c) })
	out, err := client.GetObject(s.ctx, &s3.GetObjectInput{
		Bucket: sdk.String(s.bucket), Key: sdk.String(key), ExpectedBucketOwner: sdk.String(s.account),
	})
	if out != nil && out.Body != nil {
		_ = out.Body.Close()
	}
	requireAWSDecision(t, err, allowed)
}

func livePublicIP(t *testing.T, ctx context.Context) netip.Addr {
	t.Helper()
	raw := os.Getenv("GATEWAY_AWS_LIVE_SOURCE_IP")
	if raw == "" {
		transport := &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
		}}
		defer transport.CloseIdleConnections()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://checkip.amazonaws.com", nil)
		if err != nil {
			t.Fatalf("prepare egress discovery: %s", awsLiveError(err))
		}
		out, err := (&http.Client{Transport: transport, Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			t.Fatalf("discover runner IPv4: %s", awsLiveError(err))
		}
		defer out.Body.Close()
		body, err := io.ReadAll(io.LimitReader(out.Body, 128))
		if err != nil || out.StatusCode != http.StatusOK {
			t.Fatalf("discover runner IPv4: status %d, %s", out.StatusCode, awsLiveError(err))
		}
		raw = strings.TrimSpace(string(body))
	}
	ip, err := ParseAgentSourceIP(raw)
	if err != nil {
		t.Fatal("egress discovery or GATEWAY_AWS_LIVE_SOURCE_IP did not supply a public IP")
	}
	return ip
}

func TestAWSLiveSandbox(t *testing.T) {
	s := newLiveSandbox(t, "GATEWAY_AWS_LIVE_SANDBOX")
	base := s.template(t, "")
	ip := livePublicIP(t, s.ctx)
	locked := base
	locked.SourceIPs = []string{netip.PrefixFrom(ip, ip.BitLen()).String()}
	other := netip.MustParseAddr("1.1.1.1")
	if ip == other {
		other = netip.MustParseAddr("8.8.8.8")
	}
	otherCIDR := netip.PrefixFrom(other, other.BitLen()).String()
	deadline := time.Now().Add(5 * time.Minute).Truncate(time.Second)

	t.Run("layering-and-sts-deny", func(t *testing.T) {
		v := s.vend(t, locked, "", "", deadline)
		parent, first, final := v.parent.Credentials, v.layers[0].Credentials, v.layers[1].Credentials
		s.get(t, final, liveAllowed, true)
		s.get(t, final, liveSibling, true)
		// Dedicated bucket policy grants this key to the role session even
		// though it is absent from the verbatim AssumeRole session policy.
		s.get(t, parent, liveLayerOnly, true)
		s.get(t, first, liveLayerOnly, false)
		s.get(t, final, liveLayerOnly, false)

		// The earlier successful scope-down calls establish that this role
		// can use GetScopedCredentials. Do not probe with GetCallerIdentity.
		client := sts.NewFromConfig(s.cfg, func(o *sts.Options) { o.Credentials = liveCredentials(final) })
		_, err := client.GetScopedCredentials(s.ctx, &sts.GetScopedCredentialsInput{DurationSeconds: sdk.Int32(40)})
		requireAWSDecision(t, err, false)
	})
	t.Run("resource", func(t *testing.T) {
		v := s.vend(t, locked, s.objectARN(liveAllowed), "", deadline)
		s.get(t, v.layers[1].Credentials, liveAllowed, true)
		s.get(t, v.layers[0].Credentials, liveSibling, true)
		s.get(t, v.layers[1].Credentials, liveSibling, false)
	})
	t.Run("region", func(t *testing.T) {
		wrong := locked
		wrong.AllowedRegions = []string{"us-west-2"}
		if s.cfg.Region == "us-west-2" {
			wrong.AllowedRegions = []string{"us-east-1"}
		}
		v := s.vend(t, wrong, "", "", deadline)
		// The same regional endpoint works for the first layer, ruling out
		// wrong-region redirects and signature failures as explanations.
		s.get(t, v.layers[0].Credentials, liveAllowed, true)
		s.get(t, v.layers[1].Credentials, liveAllowed, false)
	})
	t.Run("wrong-source-ip", func(t *testing.T) {
		wrong := locked
		wrong.SourceIPs = []string{otherCIDR}
		v := s.vend(t, wrong, "", "", deadline)
		s.get(t, v.layers[0].Credentials, liveAllowed, true)
		s.get(t, v.layers[1].Credentials, liveAllowed, false)
	})
	t.Run("agent-ip-with-ceiling", func(t *testing.T) {
		agent := locked
		agent.SourceIPFromAgent = true
		agent.SourceIPs = []string{locked.SourceIPs[0], otherCIDR}
		v := s.vend(t, agent, "", ip.String(), deadline)
		s.get(t, v.layers[1].Credentials, liveAllowed, true)
		// Both addresses are inside the ceiling. Binding the other address
		// must still deny this runner, even though its IP is also in the list.
		wrong := s.vend(t, agent, "", other.String(), deadline)
		s.get(t, wrong.layers[1].Credentials, liveAllowed, false)
	})
	t.Run("grant-deadline-before-sts-expiration", func(t *testing.T) {
		cutoff := time.Now().Add(25 * time.Second).Truncate(time.Second)
		v := s.vend(t, locked, "", "", cutoff)
		final := v.layers[1].Credentials
		if !v.response.Expiration.Equal(cutoff) || !final.Expiration.After(cutoff.Add(time.Minute)) {
			t.Fatal("expected endpoint expiry at grant deadline and underlying STS expiry well after")
		}
		s.get(t, final, liveAllowed, true)
		timer := time.NewTimer(time.Until(cutoff.Add(2 * time.Second)))
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-s.ctx.Done():
			t.Fatalf("wait for grant deadline: %s", awsLiveError(s.ctx.Err()))
		}
		// Retain the same static STS credentials across the grant deadline.
		// A gateway 403 or an SDK refresh error would not prove the policy.
		s.get(t, final, liveAllowed, false)
		s.get(t, v.layers[0].Credentials, liveAllowed, true)
	})
}

func TestAWSLiveVPCEndpoint(t *testing.T) {
	s := newLiveSandbox(t, "GATEWAY_AWS_LIVE_VPCE")
	vpce := os.Getenv("GATEWAY_AWS_LIVE_VPCE_ID")
	if !regexp.MustCompile(`^vpce-[0-9a-f]+$`).MatchString(vpce) {
		t.Fatal("set GATEWAY_AWS_LIVE_VPCE_ID to the S3 gateway endpoint ID")
	}
	base := s.template(t, vpce)
	locked := base
	locked.SourceIPs = []string{"1.1.1.1/32"}
	deadline := time.Now().Add(5 * time.Minute).Truncate(time.Second)
	control := s.vend(t, base, "", "", deadline)
	s.get(t, control.layers[1].Credentials, liveAllowed, true)
	v := s.vend(t, locked, "", "", deadline)
	s.get(t, v.layers[1].Credentials, liveAllowed, false)
}
